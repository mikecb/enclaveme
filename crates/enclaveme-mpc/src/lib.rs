//! MPC virtual enclave backend for EnclaveMe.
//!
//! **EXPERIMENT. This project is an experiment. It has not been audited or
//! reviewed. Do not use it to protect anything that matters.**
//!
//! A virtual enclave protects a secret by never having it in one place:
//! each of *n* parties holds a share, and any *t* of them can bring the
//! secret back. This crate is being built in steps. So far it has two:
//!
//! - [`sharing`] splits a secret into shares that each party can check.
//! - [`release`] lets a party give its share only to an enclave that proves,
//!   with evidence from its hardware, that it is running the code the party
//!   accepts.
//!
//! Every protocol here is written down in the crate's `SPEC.md` before it is
//! implemented.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod release;
pub mod sharing;
