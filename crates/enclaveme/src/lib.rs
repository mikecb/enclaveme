//! Detect and use whatever hardware enclave or TEE is available, with
//! post-quantum defaults.
//!
//! **EXPERIMENT. This project is an experiment. It has not been audited or
//! reviewed. Do not use it to protect anything that matters.**
//!
//! Keys are addressed by name, created on first use, and stored by the
//! library:
//!
//! ```no_run
//! # fn main() -> enclaveme::Result<()> {
//! let enclave = enclaveme::detect()?; // best available, or Error::NoEnclave
//!
//! let key = enclave.signing_key("release")?; // ML-DSA-87; created if absent
//! let signature = key.sign(b"message")?;
//! key.public_key().verify(b"message", &signature)?;
//! println!("{:?}", key.protection()); // how the private key is protected
//!
//! let inbox = enclave.kem_key("inbox")?; // P-384 + ML-KEM-1024 hybrid
//! let (ciphertext, sent) = inbox.public_key().encapsulate()?;
//! let received = inbox.decapsulate(&ciphertext)?;
//! assert_eq!(sent.as_bytes(), received.as_bytes());
//!
//! let blob = enclave.seal(b"api token")?; // only this enclave can open it
//! let plain = enclave.unseal(&blob)?;
//! # Ok(())
//! # }
//! ```
//!
//! # Status
//!
//! [`detect`] works on Linux and returns [`Error::NoEnclave`] everywhere else
//! for now. It finds:
//!
//! - an AMD SEV-SNP or Intel TDX confidential VM the process runs in. Keys
//!   are then used in the VM's protected memory ([`Protection::TeeMemory`])
//!   and results can be attested ([`Enclave::at_least`]). In an SEV-SNP VM
//!   that can derive keys, they are derived from the hardware's key for
//!   this VM and kept across restarts ([`TeeDerivedEnclave`]); otherwise,
//!   as in TDX, they last as long as the process;
//! - otherwise a TPM 2.0, where keys reach [`Protection::HardwareSealed`].
//!
//! The other backend is the software one, behind the `software` cargo
//! feature: it has no hardware protection and reports
//! [`Protection::Software`] on every key. It is never chosen automatically;
//! code that wants it as a fallback says so:
//!
//! ```ignore
//! let enclave = enclaveme::detect().or_else(|_| enclaveme::software())?;
//! ```
//!
//! With the `mpc` cargo feature, keys can also be held as shares by a
//! group of machines and used through the same types: see the `mpc`
//! module. Its TLS library needs a C compiler to build.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod config;
mod enclave;
mod keys;
#[cfg(feature = "mpc")]
pub mod mpc;
mod place;
#[cfg(feature = "software")]
mod software;
mod store;
mod tee;

pub use enclaveme_core::{
    Algorithm, Attestation, AttestationEvidence, Axis, ComputeEnclave, Error, EvidenceKind,
    KemAlgorithm, KeyCapabilities, KeyEnclave, KeyInfo, KeyName, KeyPolicy, KeyStore, Level,
    Levels, Protection, Provider, Result, SharedSecret, SigAlgorithm, TeeKind,
};
pub use zeroize::Zeroizing;

pub use config::Config;
pub use enclave::{Enclave, KemKeyBuilder, SigningKeyBuilder};
pub use keys::{EncapsulationKey, KemKey, SigningKey, VerifyingKey};
pub use place::{Attested, Place};
#[cfg(feature = "software")]
pub use software::{SoftwareEnclave, SoftwareSeeds};
pub use store::{FileStore, MemoryStore};
pub use tee::{TeeDerivedEnclave, TeeDerivedSeeds, TeeMemoryEnclave, TeeMemorySeeds};

/// Finds the best enclave available to this process.
///
/// Fails with [`Error::NoEnclave`] if there is none. It never falls back to
/// software. Shorthand for [`Config::new().detect()`](Config::detect).
pub fn detect() -> Result<Enclave> {
    Config::new().detect()
}

/// An enclave in name only: keys held by ordinary software, stored
/// unencrypted in the key store, reported as [`Protection::Software`].
///
/// Shorthand for [`Config::new().software()`](Config::software).
#[cfg(feature = "software")]
pub fn software() -> Result<Enclave> {
    Config::new().software()
}
