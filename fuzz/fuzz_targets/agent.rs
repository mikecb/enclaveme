//! An agent's mandate, terms and signature, as a checker receives them.
#![no_main]

use enclaveme_fido::agent::{AgentSignature, Kind, Mandate, Terms};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    Kind::of(data);
    if let Ok(terms) = Terms::from_bytes(data) {
        // Terms are signed as bytes, so they must have exactly one encoding.
        assert_eq!(terms.to_bytes(), data, "terms have one encoding");
    }
    if let Ok(mandate) = Mandate::from_bytes(data) {
        let bytes = mandate.to_bytes();
        let again = Mandate::from_bytes(&bytes).expect("a mandate reads back");
        assert_eq!(again.to_bytes(), bytes, "a mandate has one encoding");
        mandate.sponsor();
    }
    if let Ok(signature) = AgentSignature::from_bytes(data) {
        let bytes = signature.to_bytes();
        let again = AgentSignature::from_bytes(&bytes).expect("a signature reads back");
        assert_eq!(again.to_bytes(), bytes, "a signature has one encoding");
    }
});
