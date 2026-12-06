//! Attested secret release, end to end: a secret is split among parties,
//! and an enclave collects enough shares to bring it back by showing each
//! party an attestation of one of its keys.
#![cfg(feature = "software")]

use std::sync::Arc;

use enclaveme::{Enclave, Level, MemoryStore, SoftwareEnclave, SoftwareSeeds};
use enclaveme_mpc::release::{self, Party, Refusal};
use enclaveme_mpc::sharing::deal;
use enclaveme_verify::Policy;

fn enclave() -> Enclave {
    let keys = SoftwareEnclave::new(SoftwareSeeds, Arc::new(MemoryStore::new()));
    Enclave::from_parts(Arc::new(keys), None)
}

#[test]
fn an_enclave_asks_parties_for_their_shares() {
    // The owner of the secret: any two of three parties can release it.
    let secret = [0x5a; 32];
    let (dealing, shares) = deal(&secret, 2, 3, b"model weights key").unwrap();

    // Each party. An ordinary process has no evidence to give, so the
    // policy here asks for no level; the steps are the same in a TEE, with
    // `Policy::at_least(Level::Hardware).measurement(..)`.
    let mut parties: Vec<Party> = shares
        .into_iter()
        .map(|share| {
            Party::new(dealing.clone(), share, Policy::new())
                .unwrap()
                .approve(|asking| asking.payload() == b"serve model v3")
        })
        .collect();

    // In the enclave, which was built with the dealing it should ask for.
    let enclave = enclave();
    let place = enclave.at_least(Level::None).unwrap();
    let key = enclave.kem_key("release").unwrap();
    let payload = b"serve model v3";

    let mut collected = Vec::new();
    for party in &mut parties[..2] {
        let challenge = party.challenge().unwrap(); // from the party
        let binding = release::binding(&challenge, &dealing, payload);
        let attested = place.clone().nonce(&binding).kem_key("release").unwrap();
        let request = release::request(
            &challenge,
            &dealing,
            payload,
            attested.output.algorithm(),
            attested.output.as_bytes(),
            &attested.attestation,
        )
        .unwrap();

        let response = party.release(&request).unwrap(); // at the party

        let share = release::open(&response, &challenge, &dealing, payload, |ciphertext| {
            key.decapsulate(ciphertext)
        })
        .unwrap();
        collected.push(share);
    }
    assert_eq!(*dealing.combine(&collected).unwrap(), secret);

    // A request the application's check does not approve gets nothing.
    let party = &mut parties[2];
    let challenge = party.challenge().unwrap();
    let binding = release::binding(&challenge, &dealing, b"export everything");
    let attested = place.nonce(&binding).kem_key("release").unwrap();
    let request = release::request(
        &challenge,
        &dealing,
        b"export everything",
        attested.output.algorithm(),
        attested.output.as_bytes(),
        &attested.attestation,
    )
    .unwrap();
    assert!(matches!(party.release(&request), Err(Refusal::NotApproved)));
}
