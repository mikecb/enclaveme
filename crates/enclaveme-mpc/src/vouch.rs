//! Vouching for an identity key with an enclave's evidence: `SPEC.md`,
//! section 7.
//!
//! An [`Identity`] says who is at the other end of a [`Channel`]. It does
//! not say what code they run or where. Either side can add that with
//! [`statement`]: an attestation that its identity key is held in the
//! enclave it runs in, made for this channel. The other side judges it
//! with [`check`]. The side that opened the channel can then be known by
//! what it is, without having been told its key beforehand; the side that
//! accepted it, which is always known by its key, can show what it runs
//! as well (7.3).
//!
//! [`Combiner`](crate::combiner::Combiner) and
//! [`Member`](crate::member::Member) do both for themselves.
//!
//! # Rules for using it
//!
//! - Vouch only for a key the enclave made itself and keeps in its
//!   protected memory. The statement is only as true as the code that
//!   makes it.
//! - Check against a policy that names a level above none and the code.
//!   With no evidence at all, the statement passes a policy that asks for
//!   nothing, and proves nothing.

use std::io::{Read, Write};

use enclaveme_core::{Attestation, ComputeEnclave, Result, SigAlgorithm};
use enclaveme_verify::{Policy, Rejection, Verified, verify};

use crate::channel::{Channel, Identity};

/// The statement that `identity`'s key is held in this place, made for
/// `channel`, with the evidence of `tee` if this process runs in one.
///
/// `identity` must be the one this side proved in opening or accepting
/// the channel.
pub fn statement<S: Read + Write>(
    channel: &Channel<S>,
    identity: &Identity,
    tee: Option<&dyn ComputeEnclave>,
) -> Result<Attestation> {
    make(identity, channel.binding(), tee)
}

/// [`statement`], for the channel with this binding.
pub(crate) fn make(
    identity: &Identity,
    binding: &[u8],
    tee: Option<&dyn ComputeEnclave>,
) -> Result<Attestation> {
    let mut attestation =
        Attestation::of_signing_key(SigAlgorithm::MlDsa87, identity.public_key(), binding);
    if let Some(tee) = tee {
        attestation.evidence = Some(tee.attest(&attestation.report_data())?);
    }
    Ok(attestation)
}

/// Judges a statement that arrived over `channel` from the other side
/// (7.3, step 2, and 7.4, step 2).
///
/// On success the other end of this channel is code and a place that
/// `policy` accepts, for as long as the channel lasts.
pub fn check<S: Read + Write>(
    channel: &Channel<S>,
    attestation: &Attestation,
    policy: &Policy,
) -> core::result::Result<Verified, Rejection> {
    judge(attestation, policy, channel.peer(), channel.binding())
}

/// [`check`], from what the channel established: the identity key the
/// other side proved, if any, and the channel's binding.
pub(crate) fn judge(
    attestation: &Attestation,
    policy: &Policy,
    sender: Option<&[u8]>,
    binding: &[u8],
) -> core::result::Result<Verified, Rejection> {
    let verified = verify(attestation, &policy.clone().nonce(binding))?;
    // Someone who proved no key has none to vouch for.
    let key = sender.ok_or(Rejection::Mismatch)?;
    verified.signing_key(SigAlgorithm::MlDsa87, key)?;
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use enclaveme_core::Level;

    use super::*;
    use crate::channel::testing::{identity, pair};

    #[test]
    fn a_statement_holds_on_its_own_channel_only() {
        let (caller, answerer) = (identity(), identity());
        let (near, far) = pair(Some(&caller), &answerer);
        let attestation = statement(&near, &caller, None).unwrap();
        // A test process has no evidence; a policy that asks for none
        // lets the rest be checked.
        let verified = check(&far, &attestation, &Policy::new()).unwrap();
        assert_eq!(verified.nonce(), far.binding());

        // The same statement, shown on another channel by the same caller.
        let (_, other) = pair(Some(&caller), &answerer);
        assert_eq!(
            check(&other, &attestation, &Policy::new()).unwrap_err(),
            Rejection::Nonce
        );
    }

    #[test]
    fn a_statement_is_about_the_key_the_caller_proved() {
        let (caller, answerer, someone) = (identity(), identity(), identity());
        let (near, far) = pair(Some(&caller), &answerer);

        // A statement about a key other than the caller's own.
        let attestation = statement(&near, &someone, None).unwrap();
        assert_eq!(
            check(&far, &attestation, &Policy::new()).unwrap_err(),
            Rejection::Mismatch
        );

        // A statement about some other kind of thing.
        let mut attestation = statement(&near, &caller, None).unwrap();
        attestation.label = b"enclaveme/v1/kem-key".to_vec();
        assert_eq!(
            check(&far, &attestation, &Policy::new()).unwrap_err(),
            Rejection::Mismatch
        );

        // A caller that proved no key has none to vouch for.
        let (near, far) = pair(None, &answerer);
        let attestation = statement(&near, &caller, None).unwrap();
        assert_eq!(
            check(&far, &attestation, &Policy::new()).unwrap_err(),
            Rejection::Mismatch
        );
    }

    #[test]
    fn the_side_that_accepted_can_vouch_too() {
        let (caller, answerer) = (identity(), identity());
        let (near, far) = pair(Some(&caller), &answerer);
        let attestation = statement(&far, &answerer, None).unwrap();
        check(&near, &attestation, &Policy::new()).unwrap();

        // Sent back the other way, it is about the wrong key.
        let attestation = statement(&near, &caller, None).unwrap();
        assert_eq!(
            check(&near, &attestation, &Policy::new()).unwrap_err(),
            Rejection::Mismatch
        );
    }

    #[test]
    fn a_statement_without_evidence_does_not_meet_a_real_policy() {
        let (caller, answerer) = (identity(), identity());
        let (near, far) = pair(Some(&caller), &answerer);
        let attestation = statement(&near, &caller, None).unwrap();
        let policy = Policy::at_least(Level::Hardware).measurement(&[7; 48]);
        assert!(check(&far, &attestation, &policy).is_err());
    }
}
