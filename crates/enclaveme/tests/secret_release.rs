//! Attested secret release, end to end: a secret is split among parties,
//! and an enclave collects enough shares to bring it back by showing each
//! party an attestation of one of its keys.
#![cfg(feature = "software")]

use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use enclaveme::{Enclave, Error, Level, MemoryStore, SoftwareEnclave, SoftwareSeeds};
use enclaveme_mpc::channel::{Channel, Identity};
use enclaveme_mpc::group::Group;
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

/// An identity whose private key is held by `enclave`.
fn identity(enclave: &Enclave) -> Identity {
    let key = enclave.signing_key("identity").unwrap(); // ML-DSA-87
    Identity::new(key.public_key().as_bytes(), move |message| {
        key.sign(message)
    })
    .unwrap()
}

/// The whole of attested secret release over the network: a dealer gives
/// three parties their shares, they accept, and an enclave later asks them
/// for the secret.
#[test]
fn shares_are_delivered_and_released_over_tcp() {
    let secret = [0x5a; 32];

    // Everyone has an identity key, kept by their own machine's enclave.
    let dealer = identity(&enclave());
    let parties: Vec<Identity> = (0..3).map(|_| identity(&enclave())).collect();
    let keys: Vec<&[u8]> = parties.iter().map(Identity::public_key).collect();
    let group = Group::new(2, &keys).unwrap();

    std::thread::scope(|scope| {
        // Each party listens. Its first caller is its dealer, with its
        // share. After that it serves whoever asks for the share.
        let mut addresses = Vec::new();
        for party in &parties {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            addresses.push(listener.local_addr().unwrap());
            let (group, dealer) = (&group, dealer.public_key());
            scope.spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let mut channel = Channel::accept(stream, party).unwrap();
                let (dealing, share) = group.receive(&mut channel, party, dealer).unwrap();

                let mut serving = Party::new(dealing, share, Policy::new())
                    .unwrap()
                    .approve(|asking| asking.payload() == b"serve model v3");
                let (stream, _) = listener.accept().unwrap();
                let mut channel = Channel::accept(stream, party).unwrap();
                serving.serve(&mut channel).unwrap();
            });
        }

        // The dealer.
        let (dealing, shares) = deal(&secret, group.threshold(), group.parties(), b"").unwrap();
        let acceptances: Vec<_> = shares
            .iter()
            .zip(&addresses)
            .map(|(share, address)| {
                let party = group.member(share.party()).unwrap();
                let stream = TcpStream::connect(address).unwrap();
                let mut channel = Channel::connect(stream, party, Some(&dealer)).unwrap();
                group.deliver(&mut channel, &dealing, share).unwrap()
            })
            .collect();
        group.accepted(&dealing, &acceptances).unwrap();
        drop(shares);

        // The enclave, built with the group and the dealing. It has no
        // identity; the parties go by its evidence.
        let enclave = enclave();
        let place = enclave.at_least(Level::None).unwrap();
        let key = enclave.kem_key("release").unwrap();
        let ask = |party: u8, payload: &[u8]| {
            let stream = TcpStream::connect(addresses[usize::from(party) - 1]).unwrap();
            let mut channel = Channel::connect(stream, group.member(party).unwrap(), None)?;
            release::ask(
                &mut channel,
                &dealing,
                payload,
                |binding| {
                    let attested = place.clone().nonce(binding).kem_key("release")?;
                    Ok((
                        attested.output.algorithm(),
                        attested.output.as_bytes().to_vec(),
                        attested.attestation,
                    ))
                },
                |ciphertext| key.decapsulate(ciphertext),
            )
        };

        let refused = ask(2, b"export everything");
        assert!(matches!(refused, Err(Error::Refused { .. })));
        let collected = [
            ask(1, b"serve model v3").unwrap(),
            ask(3, b"serve model v3").unwrap(),
        ];
        assert_eq!(*dealing.combine(&collected).unwrap(), secret);
    });
}
