//! TPM 2.0 backend for EnclaveMe.
//!
//! **EXPERIMENT. This project is an experiment. It has not been audited or
//! reviewed. Do not use it to protect anything that matters.**
//!
//! A TPM cannot run ML-DSA or ML-KEM, but it can hold an HMAC key that never
//! leaves it. This backend derives each key's 32-byte seed as an HMAC under
//! such a key, and [`SeededKeys`] does the rest: the seed is expanded and
//! used in this process, then forgotten.
//!
//! - Nothing secret is stored. The key store holds a public key and a random
//!   nonce per key; the seed is recomputed by the TPM at each use.
//! - Keys reach [`Protection::HardwareSealed`]: they cannot be used without
//!   this TPM, but they are in process memory while in use.
//! - Keys cannot be backed up or moved, and clearing the TPM destroys them.
//! - Everything is symmetric (HMAC-SHA-256, and a TPM-internal key
//!   derivation), so a quantum computer does not help an attacker who has the
//!   stored records but not the TPM.
//!
//! Most applications use this through the `enclaveme` crate, whose `detect()`
//! finds the TPM by itself.
//!
//! # What this protects against, and what it does not
//!
//! It protects against a copied or stolen disk, and against keys being used
//! on another machine. It does **not** separate one process from another on
//! the same machine: the TPM-held key is the same for every process that
//! may use the TPM, and the stored nonce is not a secret, so a process with
//! TPM access that obtains another application's key record can have the
//! TPM recompute that key. Between local processes, the only protection is
//! the file permissions on the key store.
//!
//! # Limits of this version
//!
//! - Linux only (`/dev/tpmrm0`). Windows is planned.
//! - The owner hierarchy must have no password. A machine that Windows has
//!   provisioned usually has one, and opening then fails with
//!   [`Error::AuthRequired`].
//! - Commands are not encrypted on their way to the TPM. Someone who can
//!   read the bus of a discrete TPM while a key is used sees its seed.
//! - Keys are not bound to the boot state (PCRs).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod tpm;
mod transport;

use std::fs::OpenOptions;
use std::io;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use enclaveme_core::seeded::{SeedSource, SeededKeys, Use};
use enclaveme_core::soft::{self, Seed};
use enclaveme_core::{Error, Protection, Provider, Result};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use tpm::Tpm;
pub use transport::{MAX_FRAME, Transport};

/// A key enclave whose keys are derived inside a TPM.
pub type TpmEnclave = SeededKeys<TpmSeeds>;

/// The TPM as a source of seeds. Combine with a key store to get a
/// [`TpmEnclave`].
pub struct TpmSeeds {
    tpm: Mutex<Tpm>,
}

/// The device Linux offers for sharing a TPM between programs.
const DEVICE: &str = "/dev/tpmrm0";

/// What the stored bytes of a seed are: this, then a random nonce.
const VERSION: u8 = 1;
const NONCE_LEN: usize = 32;

impl TpmSeeds {
    /// Opens this machine's TPM.
    ///
    /// Fails with [`Error::NoEnclave`] if there is none, and with
    /// [`Error::AuthRequired`] if its owner hierarchy has a password.
    pub fn open() -> Result<Self> {
        if !cfg!(target_os = "linux") {
            return Err(Error::NoEnclave);
        }
        Self::device(DEVICE)
    }

    /// Opens a TPM character device by path.
    ///
    /// Use a device with a resource manager behind it (`/dev/tpmrm0`, not
    /// `/dev/tpm0`), so that other programs can use the TPM at the same time.
    pub fn device(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| match e.kind() {
                io::ErrorKind::NotFound => Error::NoEnclave,
                io::ErrorKind::PermissionDenied => Error::Backend(
                    format!(
                        "no permission to use the TPM at {}; on most systems the user \
                         has to be in the tss group",
                        path.display()
                    )
                    .into(),
                ),
                _ => Error::Backend(format!("opening {}: {e}", path.display()).into()),
            })?;
        Self::with_transport(transport::Device(file))
    }

    /// Connects to a TPM that takes bare commands on a Unix socket, which is
    /// how the `swtpm` software TPM is used in tests.
    #[cfg(unix)]
    pub fn socket(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let stream = std::os::unix::net::UnixStream::connect(path)
            .map_err(|e| Error::Backend(format!("connecting to {}: {e}", path.display()).into()))?;
        Self::with_transport(transport::Stream(stream))
    }

    /// Uses a TPM reached in some other way.
    pub fn with_transport(transport: impl Transport + 'static) -> Result<Self> {
        let tpm = Tpm::new(Box::new(transport))?;
        Ok(TpmSeeds {
            tpm: Mutex::new(tpm),
        })
    }

    fn derive(&self, context: &[u8], nonce: &[u8]) -> Result<Seed> {
        // Hashed first so that the TPM gets a fixed, small input whatever the
        // context. The nonce has a fixed length, so the split is unambiguous.
        let input = Zeroizing::new(
            Sha512::new()
                .chain_update(b"enclaveme/v1/tpm/seed")
                .chain_update(nonce)
                .chain_update(context)
                .finalize(),
        );
        // A panic elsewhere cannot leave the connection half-used: every
        // command is one complete exchange.
        let mut tpm = self.tpm.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(tpm.hmac(&input)?)
    }
}

impl SeedSource for TpmSeeds {
    fn provider(&self) -> Provider {
        Provider::Tpm
    }

    fn protection(&self) -> Protection {
        Protection::HardwareSealed
    }

    fn create(&self, context: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Seed)> {
        // The nonce is what makes a key deleted and created again under the
        // same name a different key.
        let nonce = soft::random::<NONCE_LEN>()?;
        let seed = self.derive(context, nonce.as_slice())?;
        let mut stored = Zeroizing::new(Vec::with_capacity(1 + NONCE_LEN));
        stored.push(VERSION);
        stored.extend_from_slice(nonce.as_slice());
        Ok((stored, seed))
    }

    fn recover(&self, context: &[u8], stored: &[u8], _wanted: Use<'_>) -> Result<Seed> {
        match stored.split_first() {
            Some((&VERSION, nonce)) if nonce.len() == NONCE_LEN => self.derive(context, nonce),
            _ => Err(Error::Store(
                "a TPM key record is damaged or from a newer version".to_owned(),
            )),
        }
    }
}
