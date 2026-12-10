//! Security keys over USB, for EnclaveMe: CTAP2's `hmac-secret`, the
//! secret behind WebAuthn's `prf` extension, without a browser.
//!
//! A FIDO2 security key such as a YubiKey can keep, for each credential, a
//! secret that never leaves it, and give HMAC-SHA-256 of a salt under it
//! to whoever knows the PIN and touches it. That is what an approver's
//! key is derived from (`enclaveme_mpc::approval::PasskeyApprover`; the
//! MPC specification, 13.9). This crate talks to the key:
//!
//! ```no_run
//! # fn main() -> Result<(), enclaveme_fido::Error> {
//! # let (pin, salt): (String, [u8; 32]) = todo!();
//! use enclaveme_fido::SecurityKey;
//!
//! let mut key = SecurityKey::only()?;                 // the one plugged in
//! key.on_waiting(|_| eprintln!("Touch your security key."));
//! let credential = key.make_credential("enclaveme.example", &pin)?;
//! // Later, with the same key: 32 bytes, the same each time.
//! let output = key.hmac_secret("enclaveme.example", &credential, &salt, &pin)?;
//! # Ok(()) }
//! ```
//!
//! The credential's id is not secret: it is useless without the key.
//!
//! On top of this, [`person`] signs as a person: an ML-DSA signature with
//! the security key's own evidence that it verified the user. [`agent`]
//! signs as an AI agent, under a person's mandate, saying which model and
//! prompt it ran with. The
//! `enclaveme-passkey` program (feature `cli`) registers, signs, checks and
//! approves with it.
//!
//! # What it does and does not do
//!
//! - **Every evaluation verifies the user,** by the PIN, and asks for a
//!   touch. An authenticator keeps a second secret for evaluations without
//!   verification; this crate never asks for it, and refuses an answer
//!   that does not say the user was verified.
//! - **PIN/UV auth protocols one and two;** two where the key has it.
//! - **Linux only so far,** through `/dev/hidraw*`, which needs the usual
//!   udev rule for FIDO keys (most distributions ship it). macOS and
//!   Windows need their own HID calls, not written yet.
//! - **USB only.** No NFC or Bluetooth.
//! - **Attestation is checked only by [`person`]**, against roots the
//!   checker gives. [`SecurityKey`] itself does not tell a genuine YubiKey
//!   from anything else that speaks CTAP2 on USB.
//! - Pure Rust: the HID device is read and written as a file.

pub mod agent;
mod attestation;
mod cbor;
mod ctap;
mod hid;
pub mod person;
mod pin;

#[cfg(test)]
mod fake;

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

pub use hid::{REPORT_LEN, Reports, Waiting};

/// What went wrong.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The device could not be found, opened, read or written.
    Io(io::Error),
    /// No security key is plugged in.
    NoDevice,
    /// More than one security key is plugged in; these are their paths.
    SeveralDevices(Vec<PathBuf>),
    /// The security key has no PIN set. Set one with its maker's tool.
    NoPin,
    /// The security key cannot do this.
    Unsupported(&'static str),
    /// The authenticator refused, with this CTAP2 status.
    Ctap(u8),
    /// CTAPHID failed, with this error code.
    Transport(u8),
    /// The device sent something that does not follow the protocol.
    Protocol(&'static str),
    /// A signature, a registration or an attestation does not check out.
    Rejected(&'static str),
    /// An agent's enclave evidence did not meet the checker's policy.
    Enclave(enclaveme_verify::Rejection),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(error) => write!(f, "the security key could not be reached: {error}"),
            Error::NoDevice => f.write_str("no security key is plugged in"),
            Error::SeveralDevices(paths) => {
                f.write_str("more than one security key is plugged in:")?;
                for path in paths {
                    write!(f, " {}", path.display())?;
                }
                Ok(())
            }
            Error::NoPin => f.write_str("the security key has no PIN; set one first"),
            Error::Unsupported(what) => write!(f, "the security key does not support {what}"),
            Error::Ctap(status) => f.write_str(match status {
                0x27 => "the request was refused on the security key",
                0x2e => "this security key does not hold that credential",
                0x2f => "the security key was not touched in time",
                0x31 => "wrong PIN",
                0x32 => "the PIN is blocked; the security key must be reset",
                0x34 => "too many wrong PINs; unplug the security key and try again",
                0x35 => "the security key has no PIN; set one first",
                0x36 => "the security key wants a PIN",
                _ => {
                    return write!(
                        f,
                        "the security key refused, with CTAP2 status {status:#04x}"
                    );
                }
            }),
            Error::Transport(code) => {
                write!(f, "the USB channel failed, with CTAPHID error {code:#04x}")
            }
            Error::Protocol(what) | Error::Rejected(what) => f.write_str(what),
            Error::Enclave(rejection) => write!(f, "the agent's enclave: {rejection}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Error::Io(error)
    }
}

/// This crate's results.
pub type Result<T> = core::result::Result<T, Error>;

/// A FIDO2 security key.
pub struct SecurityKey {
    ctap: Box<dyn ctap::Ctap>,
    info: ctap::Info,
    waiting: Box<dyn FnMut(Waiting) + Send>,
}

impl fmt::Debug for SecurityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityKey")
            .field("extensions", &self.info.extensions)
            .field("pin", &self.info.client_pin)
            .finish_non_exhaustive()
    }
}

impl SecurityKey {
    /// The paths of the FIDO devices plugged in.
    pub fn list() -> Result<Vec<PathBuf>> {
        #[cfg(target_os = "linux")]
        {
            Ok(hid::linux::devices()?)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(Error::Unsupported(
                "USB security keys on this operating system yet",
            ))
        }
    }

    /// The one security key plugged in. Fails if there are none, or more
    /// than one.
    pub fn only() -> Result<Self> {
        let mut found = Self::list()?;
        match found.len() {
            0 => Err(Error::NoDevice),
            1 => Self::open(&found.remove(0)),
            _ => Err(Error::SeveralDevices(found)),
        }
    }

    /// The security key at `path`, such as `/dev/hidraw3`.
    pub fn open(path: &Path) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            Self::over(hid::linux::Hidraw::open(path)?)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = path;
            Err(Error::Unsupported(
                "USB security keys on this operating system yet",
            ))
        }
    }

    /// A security key reached through `reports`: for a HID transport
    /// this crate does not have.
    pub fn over(reports: impl Reports + 'static) -> Result<Self> {
        Self::with(Box::new(hid::Channel::open(reports)?))
    }

    fn with(mut ctap: Box<dyn ctap::Ctap>) -> Result<Self> {
        let info = ctap::get_info(ctap.as_mut())?;
        Ok(Self {
            ctap,
            info,
            waiting: Box::new(|_| {}),
        })
    }

    /// Calls `waiting` when the key waits for a touch, so the user can be
    /// told.
    pub fn on_waiting(&mut self, waiting: impl FnMut(Waiting) + Send + 'static) {
        self.waiting = Box::new(waiting);
    }

    /// Whether the key has `hmac-secret`.
    pub fn has_hmac_secret(&self) -> bool {
        self.info
            .extensions
            .iter()
            .any(|name| name == "hmac-secret")
    }

    /// Whether the key has a PIN set.
    pub fn has_pin(&self) -> bool {
        self.info.client_pin == Some(true)
    }

    /// Makes a credential for the relying party `rp_id` with
    /// `hmac-secret`, after the PIN and a touch. Returns its id, to keep.
    ///
    /// It is not discoverable: the key keeps nothing for it, and the id is
    /// needed to use it.
    pub fn make_credential(&mut self, rp_id: &str, pin: &str) -> Result<Vec<u8>> {
        // Nothing checks the attestation here, so what it signs is random.
        let client_data_hash = pin::random::<32>()?;
        Ok(self.register(rp_id, &client_data_hash, pin)?.id)
    }

    /// Makes a credential as [`make_credential`](Self::make_credential)
    /// does, with its attestation over `client_data_hash`.
    pub fn register(
        &mut self,
        rp_id: &str,
        client_data_hash: &[u8; 32],
        pin: &str,
    ) -> Result<Registered> {
        let made = ctap::make_credential(
            self.ctap.as_mut(),
            &self.info,
            rp_id,
            client_data_hash,
            pin,
            &mut self.waiting,
        )?;
        Ok(Registered {
            id: made.id,
            auth_data: made.auth_data,
            format: made.format,
            statement: made.statement.encode(),
        })
    }

    /// The `hmac-secret` output of `credential` for `salt`, with the user
    /// verified by the PIN, after a touch. The same credential and salt
    /// give the same output each time.
    pub fn hmac_secret(
        &mut self,
        rp_id: &str,
        credential: &[u8],
        salt: &[u8; 32],
        pin: &str,
    ) -> Result<Zeroizing<[u8; 32]>> {
        // Nothing checks the signature here, so what it signs is random.
        let client_data_hash = pin::random::<32>()?;
        let asserted = self.assert(rp_id, credential, &client_data_hash, Some(salt), pin)?;
        Ok(asserted.prf.expect("asked for"))
    }

    /// An assertion by `credential` over `client_data_hash`, with the user
    /// verified by the PIN, after a touch; with the `hmac-secret` output
    /// for `salt` if one is given. An answer that does not say the user
    /// was verified is refused.
    pub fn assert(
        &mut self,
        rp_id: &str,
        credential: &[u8],
        client_data_hash: &[u8; 32],
        salt: Option<&[u8; 32]>,
        pin: &str,
    ) -> Result<Assertion> {
        let asserted = ctap::get_assertion(
            self.ctap.as_mut(),
            &self.info,
            rp_id,
            credential,
            client_data_hash,
            salt,
            pin,
            &mut self.waiting,
        )?;
        Ok(Assertion {
            auth_data: asserted.auth_data,
            signature: asserted.signature,
            prf: asserted.output,
        })
    }
}

/// A credential as it was made.
#[derive(Clone, Debug)]
pub struct Registered {
    /// The credential's id.
    pub id: Vec<u8>,
    /// The authenticator data, with the credential's public key.
    pub auth_data: Vec<u8>,
    /// The attestation statement's format, such as `packed` or `none`.
    pub format: String,
    /// The attestation statement, in CBOR.
    pub statement: Vec<u8>,
}

/// What a getAssertion gave.
pub struct Assertion {
    /// The authenticator data: the relying party's hash, the flags, the
    /// signature counter and any extensions' outputs.
    pub auth_data: Vec<u8>,
    /// The credential's signature (ECDSA, DER) over the authenticator data
    /// followed by the client data hash.
    pub signature: Vec<u8>,
    /// The `hmac-secret` output, if a salt was given.
    pub prf: Option<Zeroizing<[u8; 32]>>,
}
