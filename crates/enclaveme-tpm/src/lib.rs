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
//! the file permissions on the key store, unless the application has a
//! secret of its own to mix in.
//!
//! # An application secret
//!
//! An application that holds a high-entropy secret from somewhere else (one
//! its service manager hands it, such as a systemd credential, or one a
//! user types) can give it to [`TpmSeeds::with_app_secret`]. It is mixed
//! into every key created afterwards, so a key's record and the TPM
//! together are no longer enough to use it: the secret is needed too. Keys
//! created without a secret keep working without one.
//!
//! It has to be at least 32 bytes and high-entropy. It is not a PIN: the TPM
//! does not count wrong guesses at it, so a short one could be guessed by
//! anyone who has a key's record and the TPM.
//!
//! # When the owner hierarchy has a password
//!
//! The TPM-held key is normally a primary key that the TPM derives from its
//! owner hierarchy, which needs the owner hierarchy's password. A machine
//! that Windows (BitLocker) or an administrator has provisioned usually has
//! one. Then keys are made under the storage root key the operating system
//! has already set up at `0x81000001` instead: each key gets its own
//! HMAC-SHA-256 key, made by the TPM and kept in the key record wrapped
//! (encrypted, symmetrically) by the storage root key, so that only this TPM
//! can load it. Opening fails with [`Error::AuthRequired`] only if there is
//! no storage root key either. Keys made from the primary key need an owner
//! hierarchy without a password to be used; keys made under the storage
//! root key need that same storage root key.
//!
//! # Limits of this version
//!
//! - Linux only (`/dev/tpmrm0`). Windows is planned.
//! - The storage root key, where it is used, must have no password, as is
//!   usual.
//! - Keys made under the storage root key while the owner hierarchy has a
//!   password stop working if the storage root key is replaced, for
//!   example when the TPM is cleared or re-provisioned.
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
use hmac::{Hmac, KeyInit, Mac};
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
    secret: Option<Zeroizing<Vec<u8>>>,
}

/// The device Linux offers for sharing a TPM between programs.
const DEVICE: &str = "/dev/tpmrm0";

/// The stored bytes of a seed made under the derived primary key with no
/// application secret: this, then a random nonce.
const VERSION: u8 = 1;
/// Every other record: this, a byte of flags, the nonce, then a check value
/// for the application secret if [`APP_SECRET`] is set, then the wrapped key
/// if [`WRAPPED`] is set.
const VERSION_2: u8 = 2;
/// The seed depends on an application secret.
const APP_SECRET: u8 = 0x01;
/// The seed comes from a wrapped key kept in the record, not from the
/// derived primary key.
const WRAPPED: u8 = 0x02;
const NONCE_LEN: usize = 32;
const CHECK_LEN: usize = 16;
/// The shortest application secret accepted.
pub const MIN_APP_SECRET: usize = 32;

/// Which TPM key a seed comes from.
enum Root<'a> {
    Primary,
    Wrapped(&'a [u8]),
}

impl TpmSeeds {
    /// Opens this machine's TPM.
    ///
    /// Fails with [`Error::NoEnclave`] if there is none, and with
    /// [`Error::AuthRequired`] if its owner hierarchy has a password and
    /// there is no storage root key to make keys under instead.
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
            secret: None,
        })
    }

    /// Mixes an application secret into every key created from now on, so
    /// that a key's record and the TPM are not enough to use it without the
    /// secret. Keys created with a secret then need the same secret.
    ///
    /// The secret must be high-entropy and at least [`MIN_APP_SECRET`]
    /// bytes, or this fails with [`Error::InvalidInput`]: the TPM does not
    /// limit guesses at it.
    pub fn with_app_secret(mut self, secret: &[u8]) -> Result<Self> {
        if secret.len() < MIN_APP_SECRET {
            return Err(Error::InvalidInput(
                "an application secret must be at least 32 bytes",
            ));
        }
        self.secret = Some(Zeroizing::new(secret.to_vec()));
        Ok(self)
    }

    fn app_secret(&self) -> Option<&[u8]> {
        self.secret.as_ref().map(|secret| secret.as_slice())
    }

    fn mac(secret: &[u8]) -> Hmac<Sha512> {
        <Hmac<Sha512> as KeyInit>::new_from_slice(secret).expect("HMAC takes any key length")
    }

    /// What tells the right secret from a wrong one, for a key's nonce.
    fn check(secret: &[u8], nonce: &[u8]) -> [u8; CHECK_LEN] {
        let tag = Self::mac(secret)
            .chain_update(b"enclaveme/v2/tpm/secret-check")
            .chain_update(nonce)
            .finalize()
            .into_bytes();
        let mut check = [0u8; CHECK_LEN];
        check.copy_from_slice(&tag[..CHECK_LEN]);
        check
    }

    fn derive(
        &self,
        context: &[u8],
        nonce: &[u8],
        secret: Option<&[u8]>,
        root: Root<'_>,
    ) -> Result<Seed> {
        // Hashed first so that the TPM gets a fixed, small input whatever the
        // context. The nonce has a fixed length, so the split is unambiguous.
        let input = Zeroizing::new(match secret {
            None => Sha512::new()
                .chain_update(b"enclaveme/v1/tpm/seed")
                .chain_update(nonce)
                .chain_update(context)
                .finalize(),
            // Keyed by the secret, so that without it no one can say what to
            // ask the TPM for.
            Some(secret) => Self::mac(secret)
                .chain_update(b"enclaveme/v2/tpm/seed")
                .chain_update(nonce)
                .chain_update(context)
                .finalize()
                .into_bytes(),
        });
        // A panic elsewhere cannot leave the connection half-used: every
        // command is one complete exchange.
        let mut tpm = self.tpm.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(match root {
            Root::Primary => tpm.hmac(&input)?,
            Root::Wrapped(key) => tpm.hmac_wrapped(key, &input)?,
        })
    }

    /// The secret a record needs, checked against the record.
    fn secret_for(&self, nonce: &[u8], check: &[u8]) -> Result<&[u8]> {
        let secret = self.app_secret().ok_or(Error::AuthRequired)?;
        // Compared without stopping at the first difference.
        let expected = Self::check(secret, nonce);
        let differs = expected
            .iter()
            .zip(check)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if differs != 0 {
            return Err(Error::AuthRequired);
        }
        Ok(secret)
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
        let primary = self
            .tpm
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .has_primary();
        if primary && self.secret.is_none() {
            let seed = self.derive(context, nonce.as_slice(), None, Root::Primary)?;
            let mut stored = Zeroizing::new(Vec::with_capacity(1 + NONCE_LEN));
            stored.push(VERSION);
            stored.extend_from_slice(nonce.as_slice());
            return Ok((stored, seed));
        }

        let mut stored = Zeroizing::new(vec![VERSION_2, 0]);
        stored.extend_from_slice(nonce.as_slice());
        if let Some(secret) = &self.secret {
            stored[1] |= APP_SECRET;
            stored.extend_from_slice(&Self::check(secret, nonce.as_slice()));
        }
        let seed = if primary {
            self.derive(context, nonce.as_slice(), self.app_secret(), Root::Primary)?
        } else {
            stored[1] |= WRAPPED;
            let wrapped = self
                .tpm
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .create_wrapped()?;
            stored.extend_from_slice(&wrapped);
            self.derive(
                context,
                nonce.as_slice(),
                self.app_secret(),
                Root::Wrapped(&wrapped),
            )?
        };
        Ok((stored, seed))
    }

    fn recover(&self, context: &[u8], stored: &[u8], _wanted: Use<'_>) -> Result<Seed> {
        let damaged =
            || Error::Store("a TPM key record is damaged or from a newer version".to_owned());
        match stored.split_first() {
            Some((&VERSION, nonce)) if nonce.len() == NONCE_LEN => {
                self.derive(context, nonce, None, Root::Primary)
            }
            Some((&VERSION_2, rest)) => {
                let (&flags, rest) = rest.split_first().ok_or_else(damaged)?;
                if flags & !(APP_SECRET | WRAPPED) != 0 || rest.len() < NONCE_LEN {
                    return Err(damaged());
                }
                let (nonce, rest) = rest.split_at(NONCE_LEN);
                let (secret, rest) = if flags & APP_SECRET != 0 {
                    if rest.len() < CHECK_LEN {
                        return Err(damaged());
                    }
                    let (check, rest) = rest.split_at(CHECK_LEN);
                    (Some(self.secret_for(nonce, check)?), rest)
                } else {
                    (None, rest)
                };
                let root = if flags & WRAPPED != 0 {
                    Root::Wrapped(rest)
                } else if rest.is_empty() {
                    Root::Primary
                } else {
                    return Err(damaged());
                };
                self.derive(context, nonce, secret, root)
            }
            _ => Err(damaged()),
        }
    }
}
