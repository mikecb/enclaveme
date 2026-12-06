//! Encrypting to an attested enclave: the enclave attests one of its keys,
//! someone verifies the attestation and encapsulates to the key, and only
//! the enclave can open the secret.
#![cfg(feature = "software")]

use std::sync::Arc;

use enclaveme::{
    Attestation, EncapsulationKey, Enclave, KemAlgorithm, Level, MemoryStore, SoftwareEnclave,
    SoftwareSeeds,
};
use enclaveme_verify::{Policy, Rejection, verify};

fn enclave() -> Enclave {
    let keys = SoftwareEnclave::new(SoftwareSeeds, Arc::new(MemoryStore::new()));
    Enclave::from_parts(Arc::new(keys), None)
}

#[test]
fn a_verifier_encrypts_to_the_attested_key() {
    // In the enclave. An ordinary process has no evidence to give, so the
    // level here is None; the steps are the same in a TEE.
    let enclave = enclave();
    let attested = enclave
        .at_least(Level::None)
        .unwrap()
        .nonce(b"challenge")
        .kem_key("inbox")
        .unwrap();
    let sent = (
        attested.output.algorithm(),
        attested.output.as_bytes().to_vec(),
        attested.attestation.to_bytes(),
    );

    // At the verifier, from the three things sent.
    let (algorithm, public_key, attestation) = sent;
    let attestation = Attestation::from_bytes(&attestation).unwrap();
    let verified = verify(&attestation, &Policy::new().nonce(b"challenge")).unwrap();
    verified.kem_key(algorithm, &public_key).unwrap();
    let (ciphertext, secret) = EncapsulationKey::new(algorithm, public_key)
        .encapsulate()
        .unwrap();

    // Back in the enclave.
    let opened = enclave
        .kem_key("inbox")
        .unwrap()
        .decapsulate(&ciphertext)
        .unwrap();
    assert_eq!(opened.as_bytes(), secret.as_bytes());
}

#[test]
fn the_attestation_is_about_that_key_only() {
    let enclave = enclave();
    let place = enclave.at_least(Level::None).unwrap();
    let inbox = place.kem_key("inbox").unwrap();
    let other = place.kem_key("other").unwrap();
    assert_eq!(inbox.output, enclave.kem_key("inbox").unwrap().public_key());

    let verified = verify(&inbox.attestation, &Policy::new()).unwrap();
    assert_eq!(
        verified.kem_key(other.output.algorithm(), other.output.as_bytes()),
        Err(Rejection::Mismatch)
    );
    assert_eq!(
        verified.kem_key(KemAlgorithm::MlKem768, inbox.output.as_bytes()),
        Err(Rejection::Mismatch)
    );
    // And a policy that asks for a protected place refuses it outright.
    assert!(matches!(
        verify(&inbox.attestation, &Policy::at_least(Level::Operator)),
        Err(Rejection::Level { .. })
    ));
}
