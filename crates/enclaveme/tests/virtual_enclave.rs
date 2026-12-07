//! A virtual enclave, end to end: three machines hold a share each of
//! every key, and a fourth uses the keys through the ordinary API.
#![cfg(feature = "software")]

use std::net::TcpListener;
use std::sync::Arc;

use enclaveme::{
    Enclave, Error, FileStore, KeyEnclave, KeyName, KeyStore, MemoryStore, Protection,
    SoftwareEnclave, SoftwareSeeds,
};
use enclaveme_mpc::channel::Identity;
use enclaveme_mpc::combiner::{Combiner, VirtualEnclave};
use enclaveme_mpc::group::Group;
use enclaveme_mpc::member::Member;
use enclaveme_verify::Policy;

/// One machine's own enclave. A test has no hardware, so it is the
/// software one; with `enclaveme::detect()` nothing else changes.
fn local(store: Arc<dyn KeyStore>) -> Arc<dyn KeyEnclave> {
    Arc::new(SoftwareEnclave::new(SoftwareSeeds, store))
}

fn identity(keys: &Arc<dyn KeyEnclave>) -> Identity {
    Identity::from_key(keys.clone(), &KeyName::new("identity").unwrap()).unwrap()
}

#[test]
fn keys_held_by_a_group_are_used_like_any_others() {
    // The machine that will use the keys: the combiner.
    let combiner_keys = local(Arc::new(MemoryStore::new()));
    let combiner = identity(&combiner_keys);

    // Three machines that will hold the shares. Each keeps its own in
    // files, sealed by its own enclave.
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let machines: Vec<(Arc<dyn KeyEnclave>, Arc<dyn KeyStore>)> = dirs
        .iter()
        .map(|dir| {
            let store: Arc<dyn KeyStore> = Arc::new(FileStore::new(dir.path()));
            (local(store.clone()), store)
        })
        .collect();
    let identities: Vec<Identity> = machines.iter().map(|(keys, _)| identity(keys)).collect();

    // Everyone agrees on the group: any two of the three.
    let members: Vec<&[u8]> = identities.iter().map(Identity::public_key).collect();
    let group = Group::new(2, &members).unwrap();

    // Each member starts listening. An ordinary process has no evidence to
    // give, so the policy asks for no level; with the combiner in a TEE it
    // would be `Policy::at_least(Level::Hardware).measurement(..)`.
    let mut addresses = Vec::new();
    for ((keys, store), identity) in machines.iter().zip(&identities) {
        let member = Member::new(
            group.clone(),
            identity.clone(),
            combiner.public_key(),
            Policy::new(),
            keys.clone(),
            store.clone(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        addresses.push(listener.local_addr().unwrap().to_string());
        std::thread::spawn(move || member.listen(&listener));
    }

    // The combiner's side: a key enclave like any other.
    let records = Arc::new(MemoryStore::new());
    let source = Combiner::tcp(group, combiner, combiner_keys, None, &addresses).unwrap();
    let enclave = Enclave::from_parts(Arc::new(VirtualEnclave::new(source, records)), None);

    let key = enclave.signing_key("release").unwrap();
    assert_eq!(key.protection(), Protection::SharedAtRest);
    let signature = key.sign(b"message").unwrap();
    key.public_key().verify(b"message", &signature).unwrap();

    // Asking for the key again finds the same one.
    let again = enclave.signing_key("release").unwrap();
    assert_eq!(again.public_key().as_bytes(), key.public_key().as_bytes());

    let inbox = enclave.kem_key("inbox").unwrap();
    assert_eq!(inbox.protection(), Protection::SharedAtRest);
    let (ciphertext, sent) = inbox.public_key().encapsulate().unwrap();
    let received = inbox.decapsulate(&ciphertext).unwrap();
    assert_eq!(sent.as_bytes(), received.as_bytes());

    let blob = enclave.seal(b"api token").unwrap();
    assert_eq!(*enclave.unseal(&blob).unwrap(), *b"api token");

    // Each member's files hold a share of each of the three secrets (two
    // keys and the one that seals), and nothing a reader could use.
    let shares = |store: &Arc<dyn KeyStore>| {
        let names = store.list().unwrap();
        names
            .iter()
            .filter(|name| name.as_str().starts_with("_share-"))
            .count()
    };
    for (_, store) in &machines {
        assert_eq!(shares(store), 3);
    }

    // A deleted key is gone from the group too.
    enclave.delete_key("release").unwrap();
    assert!(matches!(key.sign(b"message"), Err(Error::KeyNotFound)));
    for (_, store) in &machines {
        assert_eq!(shares(store), 2);
    }
}
