//! Core traits, algorithm and error types for EnclaveMe.
//!
//! **EXPERIMENT.** This project is an experiment. It has not been audited or
//! reviewed. Do not use it to protect anything that matters.
//!
//! This crate is `no_std` (with `alloc`). It defines what a key provider and a
//! compute enclave are ([`KeyEnclave`], [`ComputeEnclave`]), the algorithms and
//! protection modes they report, the sealed-blob and key-record formats, and,
//! behind the default `soft` feature, pure-Rust implementations of the
//! algorithms for backends that hold key material in memory.
//!
//! Most users want the `enclaveme` facade crate instead.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

mod algorithm;
pub mod blob;
mod compute;
mod error;
#[cfg(feature = "soft")]
mod hybrid;
mod key;
mod level;
mod name;
#[cfg(feature = "soft")]
pub mod passkey;
mod protection;
pub mod record;
#[cfg(feature = "soft")]
pub mod seeded;
#[cfg(feature = "soft")]
pub mod soft;
mod store;

pub use algorithm::{Algorithm, KemAlgorithm, SigAlgorithm};
pub use compute::{
    Attestation, AttestationEvidence, ComputeEnclave, DIGEST_LEN, Endorsements, EvidenceKind,
    ReferenceValues, TeeKind, digest,
};
pub use error::{Error, Result};
pub use key::{KeyCapabilities, KeyEnclave, KeyInfo, KeyPolicy, Provider, SharedSecret};
pub use level::{Axis, Level, Levels};
pub use name::KeyName;
pub use protection::Protection;
pub use store::KeyStore;
