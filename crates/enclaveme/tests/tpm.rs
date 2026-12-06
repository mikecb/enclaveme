//! The simple API, end to end, on the TPM backend with the `swtpm` software
//! TPM standing in for the hardware.
//!
//! Skipped when `swtpm` is not installed, unless `ENCLAVEME_REQUIRE_SWTPM`
//! is set, as it is in CI.
#![cfg(target_os = "linux")]

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use enclaveme::{Enclave, Error, FileStore, KemAlgorithm, Protection, Provider, SigAlgorithm};
use enclaveme_tpm::{TpmEnclave, TpmSeeds};

/// A software TPM and a key store, both in one temporary directory.
struct Machine {
    dir: tempfile::TempDir,
    swtpm: Child,
}

impl Machine {
    fn start() -> Option<Self> {
        let dir = tempfile::tempdir().unwrap();
        match spawn(dir.path()) {
            Some(swtpm) => Some(Machine { dir, swtpm }),
            None if std::env::var_os("ENCLAVEME_REQUIRE_SWTPM").is_some() => {
                panic!("swtpm is required but not installed")
            }
            None => {
                eprintln!("skipped: swtpm is not installed");
                None
            }
        }
    }

    /// What `detect()` builds on a machine with this TPM.
    fn enclave(&self) -> Enclave {
        let seeds = TpmSeeds::socket(self.dir.path().join("tpm.sock")).unwrap();
        let store = Arc::new(FileStore::new(self.dir.path().join("keys")));
        Enclave::from_parts(Arc::new(TpmEnclave::new(seeds, store)), None)
    }

    /// Replaces the TPM with a new one, keeping the key store.
    fn replace_tpm(&mut self) {
        let _ = self.swtpm.kill();
        let _ = self.swtpm.wait();
        for entry in std::fs::read_dir(self.dir.path()).unwrap() {
            let path = entry.unwrap().path();
            // Everything but the key store is the old TPM's.
            if !path.is_dir() {
                std::fs::remove_file(path).unwrap();
            }
        }
        self.swtpm = spawn(self.dir.path()).unwrap();
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = self.swtpm.kill();
        let _ = self.swtpm.wait();
    }
}

fn spawn(dir: &Path) -> Option<Child> {
    let socket = dir.join("tpm.sock");
    let _ = std::fs::remove_file(&socket);
    let child = Command::new("swtpm")
        .arg("socket")
        .arg("--tpm2")
        .arg("--tpmstate")
        .arg(format!("dir={}", dir.display()))
        .arg("--server")
        .arg(format!("type=unixio,path={}", socket.display()))
        .arg("--ctrl")
        .arg(format!(
            "type=unixio,path={}",
            dir.join("ctrl.sock").display()
        ))
        .arg("--flags")
        .arg("not-need-init,startup-clear")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_secs(10);
    while UnixStream::connect(&socket).is_err() {
        assert!(Instant::now() < deadline, "swtpm did not start");
        std::thread::sleep(Duration::from_millis(10));
    }
    Some(child)
}

#[test]
fn keys_and_sealing_work_and_persist() {
    let Some(machine) = Machine::start() else {
        return;
    };
    let enclave = machine.enclave();
    let capabilities = enclave.capabilities();
    assert_eq!(capabilities.provider, Provider::Tpm);
    assert!(capabilities.persistent && capabilities.sealing);

    let signer = enclave.signing_key("release").unwrap();
    assert_eq!(signer.algorithm(), SigAlgorithm::MlDsa87);
    assert_eq!(signer.protection(), Protection::HardwareSealed);
    let signature = signer.sign(b"message").unwrap();
    signer.public_key().verify(b"message", &signature).unwrap();

    let inbox = enclave.kem_key("inbox").unwrap();
    assert_eq!(inbox.algorithm(), KemAlgorithm::HybridP384MlKem1024);
    let (ciphertext, sent) = inbox.public_key().encapsulate().unwrap();
    assert_eq!(
        inbox.decapsulate(&ciphertext).unwrap().as_bytes(),
        sent.as_bytes()
    );

    let blob = enclave.seal(b"api token").unwrap();
    assert_eq!(*enclave.unseal(&blob).unwrap(), *b"api token");

    // A second program on the same machine finds the same keys.
    drop((signer, inbox, enclave));
    let enclave = machine.enclave();
    let signer = enclave.signing_key("release").unwrap();
    signer.public_key().verify(b"message", &signature).unwrap();
    signer
        .public_key()
        .verify(b"again", &signer.sign(b"again").unwrap())
        .unwrap();
    let inbox = enclave.kem_key("inbox").unwrap();
    assert_eq!(
        inbox.decapsulate(&ciphertext).unwrap().as_bytes(),
        sent.as_bytes()
    );
    assert_eq!(*enclave.unseal(&blob).unwrap(), *b"api token");
}

#[test]
fn stored_records_hold_no_secrets() {
    let Some(machine) = Machine::start() else {
        return;
    };
    let enclave = machine.enclave();
    let signer = enclave.signing_key("release").unwrap();
    let blob = enclave.seal(b"api token").unwrap();
    drop((signer, enclave));

    // Someone who copies the key store but has another TPM gets nothing: the
    // records open no blob and sign nothing that verifies.
    let mut machine = machine;
    machine.replace_tpm();
    let enclave = machine.enclave();
    assert!(matches!(enclave.unseal(&blob), Err(Error::UnsealFailed)));
    let impostor = enclave.signing_key("release").unwrap();
    let forged = impostor.sign(b"message").unwrap();
    assert!(impostor.public_key().verify(b"message", &forged).is_err());
}

#[test]
fn a_deleted_key_does_not_come_back() {
    let Some(machine) = Machine::start() else {
        return;
    };
    let enclave = machine.enclave();
    let first = enclave.signing_key("release").unwrap();
    let public = first.public_key();
    drop(first);
    enclave.delete_key("release").unwrap();
    let second = enclave.signing_key("release").unwrap();
    assert_ne!(second.public_key(), public);
}
