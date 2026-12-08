//! Keys derived from a TEE's own key, which outlast the process: what
//! `detect()` uses in an SEV-SNP VM, through `Config::tee`.

use std::sync::Arc;

use enclaveme::{
    AttestationEvidence, ComputeEnclave, Config, Enclave, Error, Protection, Provider, Result,
    TeeKind, Zeroizing,
};
use sha2::{Digest, Sha512};

/// A stand-in for a TEE that derives keys from a key of its own, as an
/// SEV-SNP VM derives them from the chip's key and its measurement. Two
/// with the same root are the same code on the same machine.
struct Fake {
    root: Option<[u8; 32]>,
}

impl Fake {
    fn with_root(root: u8) -> Arc<dyn ComputeEnclave> {
        Arc::new(Fake {
            root: Some([root; 32]),
        })
    }
}

impl ComputeEnclave for Fake {
    fn kind(&self) -> TeeKind {
        TeeKind::SevSnp
    }

    fn attest(&self, report_data: &[u8]) -> Result<AttestationEvidence> {
        Ok(AttestationEvidence::environment(
            TeeKind::SevSnp,
            report_data.to_vec(),
        ))
    }

    fn derive_key(&self, context: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        let root = self.root.ok_or(Error::Unsupported {
            capability: "derived keys",
        })?;
        let digest = Sha512::new()
            .chain_update(root)
            .chain_update(context)
            .finalize();
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&digest[..32]);
        Ok(key)
    }
}

fn open(dir: &std::path::Path, tee: &Arc<dyn ComputeEnclave>) -> Enclave {
    Config::new().store_dir(dir).tee(tee.clone()).unwrap()
}

#[test]
fn keys_and_sealed_data_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let tee = Fake::with_root(1);

    let first = open(dir.path(), &tee);
    let capabilities = first.capabilities();
    assert_eq!(capabilities.provider, Provider::ComputeTee);
    assert!(capabilities.persistent);
    assert!(first.compute().is_some());
    let key = first.signing_key("identity").unwrap();
    assert_eq!(key.protection(), Protection::TeeMemory);
    let signature = key.sign(b"message").unwrap();
    let inbox = first.kem_key("inbox").unwrap();
    let (ciphertext, sent) = inbox.public_key().encapsulate().unwrap();
    let blob = first.seal(b"api token").unwrap();
    drop((first, key, inbox));

    // The process restarts in the same TEE: the same keys, found again.
    let second = open(dir.path(), &Fake::with_root(1));
    let key = second.signing_key("identity").unwrap();
    key.public_key().verify(b"message", &signature).unwrap();
    let again = key.sign(b"message").unwrap();
    key.public_key().verify(b"message", &again).unwrap();
    let inbox = second.kem_key("inbox").unwrap();
    assert_eq!(
        inbox.decapsulate(&ciphertext).unwrap().as_bytes(),
        sent.as_bytes()
    );
    assert_eq!(second.unseal(&blob).unwrap().as_slice(), b"api token");
}

#[test]
fn the_store_is_no_use_to_another_tee() {
    let dir = tempfile::tempdir().unwrap();
    let first = open(dir.path(), &Fake::with_root(1));
    let public = first.signing_key("identity").unwrap().public_key();
    let blob = first.seal(b"api token").unwrap();

    // Other code, or another machine, over the same records: the public
    // key is there to read, and nothing private can be had from it.
    let other = open(dir.path(), &Fake::with_root(2));
    let key = other.signing_key("identity").unwrap();
    assert_eq!(key.public_key(), public);
    assert!(matches!(key.sign(b"message"), Err(Error::UnsealFailed)));
    assert!(other.unseal(&blob).is_err());

    // Nothing secret is stored: a record is a version, a nonce and a
    // check value, beside the public key.
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        assert!(bytes.len() < public.as_bytes().len() + 200);
    }
}

#[test]
fn a_tee_that_cannot_derive_keys_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let tee: Arc<dyn ComputeEnclave> = Arc::new(Fake { root: None });
    assert!(matches!(
        Config::new().store_dir(dir.path()).tee(tee),
        Err(Error::Unsupported { .. })
    ));
}

#[cfg(all(feature = "mpc", feature = "software"))]
mod member {
    use std::net::{SocketAddr, TcpListener};
    use std::path::Path;

    use enclaveme::{Config, Enclave, mpc};

    use super::*;

    fn write_file(path: &Path, members: &[(&Enclave, SocketAddr)], combiner: &Enclave) {
        let mut text = "threshold = 2\n\n".to_owned();
        for (local, address) in members {
            let key = mpc::identity(local).unwrap();
            text += &format!("[[member]]\naddress = \"{address}\"\nkey = \"{key}\"\n\n");
        }
        let key = mpc::identity(combiner).unwrap();
        text += &format!("[combiner]\nlevel = \"none\"\nkey = \"{key}\"\n");
        std::fs::write(path, text).unwrap();
    }

    fn serve(local: &Enclave, file: &Path, listener: TcpListener) {
        let member = mpc::Member::open(local, file).unwrap();
        std::thread::spawn(move || member.listen(&listener));
    }

    #[test]
    fn a_member_in_a_tee_keeps_its_shares_across_a_restart() {
        let dirs: Vec<_> = (0..5).map(|_| tempfile::tempdir().unwrap()).collect();
        let tees: Vec<_> = (1..=3).map(Fake::with_root).collect();
        let members: Vec<Enclave> = (0..3).map(|i| open(dirs[i].path(), &tees[i])).collect();
        let combiner = Config::new().store_dir(dirs[3].path()).software().unwrap();
        let listeners: Vec<_> = (0..3)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let addresses: Vec<_> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
        let file = dirs[4].path().join("group.toml");
        let pairs: Vec<_> = members.iter().zip(addresses.iter().copied()).collect();
        write_file(&file, &pairs, &combiner);
        for (local, listener) in members.iter().zip(listeners) {
            serve(local, &file, listener);
        }

        let enclave = mpc::connect(&combiner, &file).unwrap();
        let key = enclave.signing_key("release").unwrap();
        let public = key.public_key();
        drop((enclave, key));

        // The first member restarts, in the same TEE, somewhere new. The
        // third is gone, so the key needs the first's share.
        let restarted = open(dirs[0].path(), &Fake::with_root(1));
        let moved = TcpListener::bind("127.0.0.1:0").unwrap();
        let gone = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let file = dirs[4].path().join("after.toml");
        write_file(
            &file,
            &[
                (&restarted, moved.local_addr().unwrap()),
                (&members[1], addresses[1]),
                (&members[2], gone),
            ],
            &combiner,
        );
        serve(&restarted, &file, moved);

        let enclave = mpc::connect(&combiner, &file).unwrap();
        let key = enclave.signing_key("release").unwrap();
        assert_eq!(key.public_key(), public);
        let signature = key.sign(b"message").unwrap();
        public.verify(b"message", &signature).unwrap();
    }
}
