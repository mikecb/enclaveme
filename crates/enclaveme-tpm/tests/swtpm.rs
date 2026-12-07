//! Tests against the `swtpm` software TPM.
//!
//! They are skipped when `swtpm` is not installed, unless
//! `ENCLAVEME_REQUIRE_SWTPM` is set, as it is in CI.
#![cfg(unix)]

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use enclaveme_core::Error;
use enclaveme_core::seeded::{SeedSource, Use};
use enclaveme_tpm::{TpmSeeds, Transport};

/// A running software TPM. Its state lives in a directory, so it can be
/// stopped and started again as the same TPM.
struct Swtpm {
    dir: tempfile::TempDir,
    child: Child,
}

impl Swtpm {
    /// A new TPM, or `None` if `swtpm` is not installed.
    fn start() -> Option<Self> {
        let dir = tempfile::tempdir().unwrap();
        match spawn(dir.path()) {
            Some(child) => Some(Swtpm { dir, child }),
            None if std::env::var_os("ENCLAVEME_REQUIRE_SWTPM").is_some() => {
                panic!("swtpm is required but not installed")
            }
            None => {
                eprintln!("skipped: swtpm is not installed");
                None
            }
        }
    }

    fn socket(&self) -> PathBuf {
        socket(self.dir.path())
    }

    /// Turns the TPM off and on again.
    fn restart(&mut self) {
        self.stop();
        self.child = spawn(self.dir.path()).unwrap();
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        self.stop();
    }
}

fn socket(dir: &Path) -> PathBuf {
    dir.join("tpm.sock")
}

fn spawn(dir: &Path) -> Option<Child> {
    let socket = socket(dir);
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

/// Sets the owner hierarchy's password to `pass`, as an administrator might.
fn set_owner_password(socket: &Path) {
    let command: &[u8] = &[
        0x80, 0x02, 0, 0, 0, 0x21, // sessions tag, length
        0, 0, 0x01, 0x29, // TPM2_HierarchyChangeAuth
        0x40, 0, 0, 0x01, // owner
        0, 0, 0, 9, 0x40, 0, 0, 0x09, 0, 0, 0, 0, 0, // empty password session
        0, 4, b'p', b'a', b's', b's', // the new password
    ];
    let mut stream = UnixStream::connect(socket).unwrap();
    stream.write_all(command).unwrap();
    let mut header = [0u8; 10];
    stream.read_exact(&mut header).unwrap();
    assert_eq!(header[6..], [0, 0, 0, 0], "setting the owner password");
}

#[test]
fn seeds_come_back_and_differ() {
    let Some(mut swtpm) = Swtpm::start() else {
        return;
    };
    let seeds = TpmSeeds::socket(swtpm.socket()).unwrap();

    let (stored, seed) = seeds.create(b"key/one").unwrap();
    assert_eq!(stored.len(), 33);
    assert_ne!(*seed, [0u8; 32]);
    assert_eq!(seeds.recover(b"key/one", &stored, Use::Seal).unwrap(), seed);

    // Bound to the context, and new every time.
    assert_ne!(seeds.recover(b"key/two", &stored, Use::Seal).unwrap(), seed);
    let (stored_again, seed_again) = seeds.create(b"key/one").unwrap();
    assert_ne!(stored_again, stored);
    assert_ne!(seed_again, seed);

    // Nothing but the stored bytes is needed after reconnecting, or after
    // the TPM has been powered off and on.
    drop(seeds);
    let seeds = TpmSeeds::socket(swtpm.socket()).unwrap();
    assert_eq!(seeds.recover(b"key/one", &stored, Use::Seal).unwrap(), seed);
    drop(seeds);
    swtpm.restart();
    let seeds = TpmSeeds::socket(swtpm.socket()).unwrap();
    assert_eq!(seeds.recover(b"key/one", &stored, Use::Seal).unwrap(), seed);
}

#[test]
fn another_tpm_gives_other_seeds() {
    let (Some(first), Some(second)) = (Swtpm::start(), Swtpm::start()) else {
        return;
    };
    let seeds = TpmSeeds::socket(first.socket()).unwrap();
    let (stored, seed) = seeds.create(b"key/one").unwrap();
    let elsewhere = TpmSeeds::socket(second.socket()).unwrap();
    assert_ne!(
        elsewhere.recover(b"key/one", &stored, Use::Seal).unwrap(),
        seed
    );
}

#[test]
fn connections_do_not_use_up_key_slots() {
    let Some(swtpm) = Swtpm::start() else {
        return;
    };
    let first = TpmSeeds::socket(swtpm.socket()).unwrap();
    let (stored, seed) = first.create(b"key/one").unwrap();
    drop(first);

    // A TPM has room for only a few loaded keys.
    for _ in 0..8 {
        let seeds = TpmSeeds::socket(swtpm.socket()).unwrap();
        assert_eq!(seeds.recover(b"key/one", &stored, Use::Seal).unwrap(), seed);
    }
}

/// A connection on which the TPM can be made to forget its loaded keys, as
/// happens to a long-running program when the TPM is reset.
struct Forgetful {
    stream: UnixStream,
    forget: Arc<AtomicBool>,
}

impl Forgetful {
    fn exchange(&mut self, command: &[u8], response: &mut [u8]) -> std::io::Result<usize> {
        self.stream.write_all(command)?;
        self.stream.read_exact(&mut response[..10])?;
        let size = u32::from_be_bytes(response[2..6].try_into().unwrap()) as usize;
        self.stream.read_exact(&mut response[10..size])?;
        Ok(size)
    }
}

impl Transport for Forgetful {
    fn transact(&mut self, command: &[u8], response: &mut [u8]) -> std::io::Result<usize> {
        if self.forget.swap(false, Ordering::SeqCst) {
            // TPM2_FlushContext of the first loaded key.
            let flush = [0x80, 0x01, 0, 0, 0, 14, 0, 0, 0x01, 0x65, 0x80, 0, 0, 0];
            let size = self.exchange(&flush, response)?;
            assert_eq!(response[6..size], [0, 0, 0, 0], "flushing the key");
        }
        self.exchange(command, response)
    }
}

#[test]
fn a_key_the_tpm_forgot_is_loaded_again() {
    let Some(swtpm) = Swtpm::start() else {
        return;
    };
    let forget = Arc::new(AtomicBool::new(false));
    let seeds = TpmSeeds::with_transport(Forgetful {
        stream: UnixStream::connect(swtpm.socket()).unwrap(),
        forget: forget.clone(),
    })
    .unwrap();
    let (stored, seed) = seeds.create(b"key/one").unwrap();

    forget.store(true, Ordering::SeqCst);
    assert_eq!(seeds.recover(b"key/one", &stored, Use::Seal).unwrap(), seed);
    assert!(!forget.load(Ordering::SeqCst));
}

#[test]
fn damaged_records_are_refused() {
    let Some(swtpm) = Swtpm::start() else {
        return;
    };
    let seeds = TpmSeeds::socket(swtpm.socket()).unwrap();
    let (stored, _) = seeds.create(b"key/one").unwrap();
    let mut newer = stored.to_vec();
    newer[0] = 2;
    for bad in [&[][..], &stored[..32], &newer] {
        assert!(matches!(
            seeds.recover(b"key/one", bad, Use::Seal),
            Err(Error::Store(_))
        ));
    }
}

#[test]
fn an_owner_password_is_reported() {
    let Some(swtpm) = Swtpm::start() else {
        return;
    };
    set_owner_password(&swtpm.socket());
    assert!(matches!(
        TpmSeeds::socket(swtpm.socket()),
        Err(Error::AuthRequired)
    ));
}

#[test]
fn no_device_is_no_enclave() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        TpmSeeds::device(dir.path().join("tpmrm0")),
        Err(Error::NoEnclave)
    ));
}
