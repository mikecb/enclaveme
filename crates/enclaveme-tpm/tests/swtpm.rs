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
use tpm2_protocol::TpmWriter;
use tpm2_protocol::basic::{TpmHandle, TpmUint16};
use tpm2_protocol::data::{
    Tpm2bAuth, Tpm2bData, Tpm2bDigest, Tpm2bNonce, Tpm2bSensitiveData, Tpm2bSymKey, TpmAlgId,
    TpmRh, TpmSt, TpmaObject, TpmaSession, TpmlPcrSelection, TpmsAuthCommand, TpmsSensitiveCreate,
    TpmsSymcipherParms, TpmtPublic, TpmtSymDef, TpmuPublicId, TpmuPublicParms, TpmuSymKeyBits,
    TpmuSymMode,
};
use tpm2_protocol::frame::{
    TpmCreatePrimaryCommand, TpmEvictControlCommand, TpmFrame, tpm_marshal_command,
};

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

/// Sends one command authorised by the empty password and returns the
/// handle in its response, if any.
fn send(socket: &Path, command: &impl TpmFrame) -> u32 {
    let mut out = [0u8; 4096];
    let mut writer = TpmWriter::new(&mut out);
    let password = TpmsAuthCommand {
        session_handle: TpmHandle::new(TpmRh::Pw.value()),
        nonce: Tpm2bNonce::default(),
        session_attributes: TpmaSession::empty(),
        hmac: Tpm2bAuth::default(),
    };
    tpm_marshal_command(command, TpmSt::Sessions, &[password], &mut writer).unwrap();
    let len = writer.len();
    let mut stream = UnixStream::connect(socket).unwrap();
    stream.write_all(&out[..len]).unwrap();
    let mut response = [0u8; 4096];
    stream.read_exact(&mut response[..10]).unwrap();
    let size = u32::from_be_bytes(response[2..6].try_into().unwrap()) as usize;
    stream.read_exact(&mut response[10..size]).unwrap();
    assert_eq!(response[6..10], [0, 0, 0, 0], "TPM command failed");
    u32::from_be_bytes(response[10..14].try_into().unwrap())
}

/// Sets up a storage root key at 0x81000001, as an operating system does
/// when it takes ownership of the TPM. This one is an AES key; Windows uses
/// RSA, which makes no difference to keys made under it.
fn make_storage_root_key(socket: &Path) {
    let mut attributes = TpmaObject::empty();
    attributes.set_bits(
        (TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::USER_WITH_AUTH
            | TpmaObject::NO_DA
            | TpmaObject::RESTRICTED
            | TpmaObject::DECRYPT)
            .bits(),
    );
    let template = TpmtPublic {
        object_type: TpmAlgId::SymCipher,
        name_alg: TpmAlgId::Sha256,
        object_attributes: attributes,
        auth_policy: Tpm2bDigest::default(),
        parameters: TpmuPublicParms::SymCipher(TpmsSymcipherParms {
            sym: TpmtSymDef {
                algorithm: TpmAlgId::Aes,
                key_bits: TpmuSymKeyBits::Aes(TpmUint16::new(128)),
                mode: TpmuSymMode::Aes(TpmAlgId::Cfb),
            },
        }),
        unique: TpmuPublicId::SymCipher(Tpm2bSymKey::default()),
    };
    let key = send(
        socket,
        &TpmCreatePrimaryCommand {
            handles: [TpmHandle::new(TpmRh::Owner.value())],
            in_sensitive: TpmsSensitiveCreate {
                user_auth: Tpm2bAuth::default(),
                data: Tpm2bSensitiveData::default(),
            }
            .into(),
            in_public: template.into(),
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
        },
    );
    send(
        socket,
        &TpmEvictControlCommand {
            handles: [TpmHandle::new(TpmRh::Owner.value()), TpmHandle::new(key)],
            persistent_handle: TpmHandle::new(0x8100_0001),
        },
    );
}

const SECRET: &[u8; 32] = b"0123456789abcdef0123456789abcdef";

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
    newer[0] = 3;
    let seeds = seeds.with_app_secret(SECRET).unwrap();
    let (stored_2, _) = seeds.create(b"key/one").unwrap();
    let mut unknown_flag = stored_2.to_vec();
    unknown_flag[1] |= 0x80;
    let mut trailing = stored_2.to_vec();
    trailing.push(0);
    for bad in [
        &[][..],
        &stored[..32],
        &newer,
        &stored_2[..40],
        &unknown_flag,
        &trailing,
    ] {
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

// swtpm serves one connection at a time, so each connection below is closed
// before the next is opened.

#[test]
fn an_app_secret_is_needed_for_its_keys() {
    let Some(swtpm) = Swtpm::start() else {
        return;
    };
    let open = |secret: Option<&[u8]>| {
        let seeds = TpmSeeds::socket(swtpm.socket()).unwrap();
        match secret {
            Some(secret) => seeds.with_app_secret(secret).unwrap(),
            None => seeds,
        }
    };
    let (old, old_seed) = open(None).create(b"key/one").unwrap();

    let seeds = open(Some(SECRET));
    let (stored, seed) = seeds.create(b"key/one").unwrap();
    assert_eq!(stored[..2], [2, 1]);
    assert_eq!(seeds.recover(b"key/one", &stored, Use::Seal).unwrap(), seed);
    // Keys made before the secret was given keep working.
    assert_eq!(
        seeds.recover(b"key/one", &old, Use::Seal).unwrap(),
        old_seed
    );
    // The seed differs from one made without a secret, even with the same
    // nonce.
    let mut as_old = vec![1];
    as_old.extend_from_slice(&stored[2..34]);
    assert_ne!(seeds.recover(b"key/one", &as_old, Use::Seal).unwrap(), seed);
    drop(seeds);

    // The record and the TPM are not enough without the right secret.
    assert!(matches!(
        open(None).recover(b"key/one", &stored, Use::Seal),
        Err(Error::AuthRequired)
    ));
    let mut other = *SECRET;
    other[0] ^= 1;
    assert!(matches!(
        open(Some(&other)).recover(b"key/one", &stored, Use::Seal),
        Err(Error::AuthRequired)
    ));

    assert!(matches!(
        open(None).with_app_secret(&SECRET[..31]),
        Err(Error::InvalidInput(_))
    ));
}

#[test]
fn an_owner_password_falls_back_to_the_storage_root_key() {
    let Some(mut swtpm) = Swtpm::start() else {
        return;
    };
    let (old, _) = TpmSeeds::socket(swtpm.socket())
        .unwrap()
        .create(b"key/one")
        .unwrap();
    make_storage_root_key(&swtpm.socket());
    set_owner_password(&swtpm.socket());

    let seeds = TpmSeeds::socket(swtpm.socket()).unwrap();
    let (stored, seed) = seeds.create(b"key/one").unwrap();
    assert_eq!(stored[..2], [2, 2]);
    assert_eq!(seeds.recover(b"key/one", &stored, Use::Seal).unwrap(), seed);
    assert_ne!(seeds.recover(b"key/two", &stored, Use::Seal).unwrap(), seed);
    let (_, seed_again) = seeds.create(b"key/one").unwrap();
    assert_ne!(seed_again, seed);

    // Keys made under the derived primary key need the owner password.
    assert!(matches!(
        seeds.recover(b"key/one", &old, Use::Seal),
        Err(Error::AuthRequired)
    ));

    // A wrapped key that was changed is refused by the TPM, and one cut
    // short is refused before it gets there.
    let mut tampered = stored.to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(seeds.recover(b"key/one", &tampered, Use::Seal).is_err());
    assert!(matches!(
        seeds.recover(b"key/one", &stored[..stored.len() - 1], Use::Seal),
        Err(Error::Store(_))
    ));

    // Loading wrapped keys leaves no slots taken.
    for _ in 0..8 {
        assert_eq!(seeds.recover(b"key/one", &stored, Use::Seal).unwrap(), seed);
    }

    // The record is all that is needed after the TPM restarts.
    drop(seeds);
    swtpm.restart();
    let seeds = TpmSeeds::socket(swtpm.socket()).unwrap();
    assert_eq!(seeds.recover(b"key/one", &stored, Use::Seal).unwrap(), seed);

    // With an application secret as well.
    let seeds = seeds.with_app_secret(SECRET).unwrap();
    let (stored, seed) = seeds.create(b"key/one").unwrap();
    assert_eq!(stored[..2], [2, 3]);
    assert_eq!(seeds.recover(b"key/one", &stored, Use::Seal).unwrap(), seed);
    drop(seeds);
    assert!(matches!(
        TpmSeeds::socket(swtpm.socket())
            .unwrap()
            .recover(b"key/one", &stored, Use::Seal),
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
