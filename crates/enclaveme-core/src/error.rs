use alloc::boxed::Box;
use alloc::string::String;
use core::fmt;

use crate::{Axis, Level, Protection};

/// Result alias used throughout EnclaveMe.
pub type Result<T> = core::result::Result<T, Error>;

/// Errors a caller can act on.
///
/// Backend-specific error types never appear here; a backend failure that has
/// no more precise variant is reported as [`Error::Backend`].
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// No hardware enclave or TEE was found on this machine.
    NoEnclave,
    /// The provider cannot do what was asked.
    Unsupported {
        /// What is missing, for example `"hybrid KEM"` or `"sealing"`.
        capability: &'static str,
    },
    /// The user dismissed an authentication prompt.
    UserCancelled,
    /// The operation needs user authentication that was not supplied.
    AuthRequired,
    /// No key with that name exists.
    KeyNotFound,
    /// A key with that name already exists.
    KeyExists,
    /// The key exists but is not of the requested algorithm.
    AlgorithmMismatch {
        /// Name of the algorithm the stored key actually has.
        existing: &'static str,
    },
    /// The provider cannot give the key the protection the caller required.
    ProtectionUnavailable {
        /// What the caller asked for.
        required: Protection,
        /// The best this provider offers for that algorithm.
        available: Protection,
    },
    /// This process is not running in a place as good as the caller required.
    LevelUnavailable {
        /// Which requirement was not met.
        axis: Axis,
        /// What the caller asked for.
        required: Level,
        /// What this place offers.
        available: Level,
    },
    /// A key name is empty, too long, or contains characters that are not allowed.
    InvalidName,
    /// An input (public key, ciphertext, signature, blob) is malformed.
    InvalidInput(&'static str),
    /// A signature did not verify.
    VerificationFailed,
    /// A sealed blob could not be opened: wrong machine, wrong associated
    /// data, or the blob was modified.
    UnsealFailed,
    /// Not enough virtual-enclave parties are reachable.
    QuorumUnavailable {
        /// Parties currently reachable.
        have: u8,
        /// Parties needed.
        need: u8,
    },
    /// A party's share of a secret does not belong to the dealing it was
    /// checked against: it was changed, or it comes from another dealing.
    ShareRejected {
        /// The party the share claims to come from.
        party: u8,
    },
    /// A stored state is not the latest that was recorded: the storage
    /// was put back to an older copy, or the state was changed from
    /// somewhere else.
    RolledBack,
    /// A budget has less left than was asked for.
    LimitReached,
    /// The other side of a protocol answered, and its answer was no.
    Refused {
        /// Which of its checks failed, in a few words.
        reason: &'static str,
    },
    /// An external tool the operation depends on is not installed.
    ToolMissing {
        /// The tool's name.
        tool: &'static str,
        /// How to get it.
        hint: &'static str,
    },
    /// The key store failed.
    Store(String),
    /// The backend failed in a way that has no more specific variant.
    Backend(Box<dyn core::error::Error + Send + Sync + 'static>),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NoEnclave => f.write_str("no hardware enclave or TEE was found"),
            Error::Unsupported { capability } => write!(f, "not supported: {capability}"),
            Error::UserCancelled => f.write_str("cancelled by the user"),
            Error::AuthRequired => f.write_str("user authentication is required"),
            Error::KeyNotFound => f.write_str("key not found"),
            Error::KeyExists => f.write_str("a key with that name already exists"),
            Error::AlgorithmMismatch { existing } => {
                write!(f, "the key exists with a different algorithm ({existing})")
            }
            Error::ProtectionUnavailable {
                required,
                available,
            } => write!(
                f,
                "required protection {required:?} is not available (best available: {available:?})"
            ),
            Error::LevelUnavailable {
                axis,
                required,
                available,
            } => write!(
                f,
                "required {axis:?} level {required:?} is not available here (this place: {available:?})"
            ),
            Error::InvalidName => f.write_str("invalid key name"),
            Error::InvalidInput(what) => write!(f, "invalid input: {what}"),
            Error::VerificationFailed => f.write_str("signature verification failed"),
            Error::UnsealFailed => f.write_str("the sealed blob could not be opened"),
            Error::QuorumUnavailable { have, need } => {
                write!(
                    f,
                    "only {have} of the {need} required parties are reachable"
                )
            }
            Error::RolledBack => {
                f.write_str("the stored state is not the latest that was recorded")
            }
            Error::LimitReached => f.write_str("the budget has less left than was asked for"),
            Error::ShareRejected { party } => {
                write!(f, "the share from party {party} does not match the dealing")
            }
            Error::Refused { reason } => write!(f, "the other side refused: {reason}"),
            Error::ToolMissing { tool, hint } => write!(f, "{tool} is not installed: {hint}"),
            Error::Store(message) => write!(f, "key store error: {message}"),
            Error::Backend(source) => write!(f, "backend error: {source}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Error::Backend(source) => Some(source.as_ref()),
            _ => None,
        }
    }
}
