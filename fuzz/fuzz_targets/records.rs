//! The formats enclaveme stores and exchanges: sealed blobs, key records
//! and attestations. A stored file can be replaced by anyone who can write
//! to the store.
#![no_main]

use enclaveme_core::Attestation;
use enclaveme_core::blob::SealedBlob;
use enclaveme_core::record::KeyRecord;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = SealedBlob::decode(data);
    let _ = KeyRecord::decode(data);
    if let Ok(attestation) = Attestation::from_bytes(data) {
        assert_eq!(
            attestation.to_bytes(),
            data,
            "an attestation has one encoding"
        );
    }
});
