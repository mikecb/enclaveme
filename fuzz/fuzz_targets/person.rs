//! A person's signer file and signature, as a checker receives them from
//! whoever wants a signature believed.
//!
//! Input: the signer file behind a two-byte length, then the signature.
#![no_main]

mod parts;

use std::time::{Duration, SystemTime};

use enclaveme_fido::person::{PersonSignature, Policy, Signer};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    let signer = Signer::from_bytes(parts::part(&mut rest));
    let signature = PersonSignature::from_bytes(rest);

    if let Ok(signature) = &signature {
        let bytes = signature.to_bytes();
        let again = PersonSignature::from_bytes(&bytes).expect("a signature reads back");
        assert_eq!(again.to_bytes(), bytes, "a signature has one encoding");
    }
    let Ok(signer) = signer else {
        return;
    };
    let bytes = signer.to_bytes();
    let again = Signer::from_bytes(&bytes).expect("a signer reads back");
    assert_eq!(again.to_bytes(), bytes, "a signer has one encoding");

    // Unattested signers are let through here so that the checks behind the
    // attestation are reached too.
    let time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_798_761_600);
    let Ok(trusted) = signer.check(&Policy::unattested(), time) else {
        return;
    };
    if let Ok(signature) = &signature {
        let _ = trusted.verify(b"git-commit", b"tree 1234", signature);
    }
});
