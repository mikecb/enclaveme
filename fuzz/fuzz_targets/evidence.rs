//! Hardware evidence, as a verifier receives it from a machine it does not
//! trust yet: an SEV-SNP report, a TDX quote or a Nitro attestation
//! document, with whatever certificates came with it.
//!
//! Input: one byte for the kind of hardware, then the evidence and up to
//! three pieces of collateral, each behind a two-byte length.
#![no_main]

mod parts;

use std::time::{Duration, SystemTime};

use enclaveme_core::{Attestation, AttestationEvidence, DIGEST_LEN, TeeKind};
use enclaveme_verify::{Policy, verify};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&kind, mut rest)) = data.split_first() else {
        return;
    };
    let tee = match kind % 4 {
        0 => TeeKind::SevSnp,
        1 => TeeKind::Tdx,
        2 => TeeKind::Nitro,
        _ => TeeKind::Sgx,
    };
    let mut evidence = AttestationEvidence::environment(tee, parts::part(&mut rest).to_vec());
    while !rest.is_empty() && evidence.collateral.len() < 3 {
        evidence.collateral.push(parts::part(&mut rest).to_vec());
    }
    let mut attestation = Attestation::new(b"fuzz", [0; DIGEST_LEN], [0; DIGEST_LEN], b"nonce");
    attestation.evidence = Some(evidence);

    // 1 January 2027, inside the validity of the certificates in the seeds.
    let time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_798_761_600);
    let policy = Policy::new().at_time(time).any_measurement();
    if let Ok(verified) = verify(&attestation, &policy) {
        // Mutated evidence should never verify, but if it does, everything a
        // caller would read from it must be readable.
        verified.levels();
        verified.measurement();
        verified.machine();
        verified.later_measurements();
    }

    // The attestation's own encoding has one form.
    let bytes = attestation.to_bytes();
    let again = Attestation::from_bytes(&bytes).expect("an attestation reads back");
    assert_eq!(again.to_bytes(), bytes, "an attestation has one encoding");
});
