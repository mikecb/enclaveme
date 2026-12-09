//! MPC virtual enclave backend for EnclaveMe.
//!
//! **EXPERIMENT. This project is an experiment. It has not been audited or
//! reviewed. Do not use it to protect anything that matters.**
//!
//! A virtual enclave protects a secret by never having it in one place:
//! each of *n* parties holds a share, and any *t* of them can bring the
//! secret back. This crate is being built in steps. So far it has:
//!
//! - [`sharing`] splits a secret into shares that each party can check.
//! - [`group`] names the parties, gets each one its share, and collects
//!   their signed acceptances.
//! - [`release`] lets a party give its share only to an enclave that proves,
//!   with evidence from its hardware, that it is running the code the party
//!   accepts.
//! - [`channel`] carries all of this between machines, encrypted and
//!   authenticated with post-quantum algorithms.
//! - [`vouch`] lets an enclave show, on a channel, that its identity key is
//!   held by the code the other side expects.
//! - [`member`] is a machine that holds a share of each of a group's keys.
//! - [`purpose`] is what a share is asked for, so that a member can approve
//!   each use of a key and keep to its role.
//! - [`approval`] is a ready-made check for that: signatures by enough
//!   of a list of named people over each use, until a time and for a
//!   number of uses they set.
//! - [`combiner`] puts those keys behind the ordinary key API: a
//!   [`combiner::VirtualEnclave`] signs, decapsulates and seals by
//!   collecting enough shares for each use. It also deals the keys again:
//!   to the same group to refresh the shares, to another to change who
//!   holds them, or to a second one as a backup.
//! - [`state`] has the members remember which version of an enclave's
//!   state is the latest, so that an old copy put back in its storage is
//!   noticed.
//!
//! Every protocol here is written down in the crate's `SPEC.md` before it is
//! implemented.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod approval;
pub mod channel;
pub mod combiner;
pub mod group;
pub mod member;
pub mod purpose;
pub mod release;
pub mod sharing;
pub mod state;
pub mod vouch;
