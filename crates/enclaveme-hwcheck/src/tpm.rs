//! The TPM cases of issue #38 (T1 to T8), against whatever `detect()`
//! finds, or a TPM named by device or socket.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use enclaveme::{Config, Enclave, FileStore, Protection, Provider, SigAlgorithm};
use enclaveme_tpm::{TpmEnclave, TpmSeeds};
use sha2::{Digest, Sha256};

use crate::args::Args;
use crate::run::{Run, hex};

const SIGNING_KEY: &str = "hwcheck-sign";
const KEM_KEY: &str = "hwcheck-kem";
const SECRET_KEY: &str = "hwcheck-secret";
const MESSAGE: &[u8] = b"hwcheck: a message signed on the TPM";
const SEALED: &[u8] = b"hwcheck: sealed before a restart";

/// Which TPM to use.
#[derive(Clone, Debug)]
pub enum At {
    /// The one `detect()` finds.
    Detect,
    Device(PathBuf),
    /// A TPM that takes bare commands on a Unix socket: `swtpm`.
    Socket(PathBuf),
}

impl At {
    pub fn from_args(args: &mut Args) -> Result<Self, String> {
        match (args.value("device")?, args.value("socket")?) {
            (Some(_), Some(_)) => Err("give --device or --socket, not both".into()),
            (Some(device), None) => Ok(At::Device(device.into())),
            (None, Some(socket)) => Ok(At::Socket(socket.into())),
            (None, None) => Ok(At::Detect),
        }
    }

    /// The same choice, as options for a child process.
    fn to_args(&self) -> Vec<String> {
        match self {
            At::Detect => Vec::new(),
            At::Device(path) => vec!["--device".into(), path.display().to_string()],
            At::Socket(path) => vec!["--socket".into(), path.display().to_string()],
        }
    }

    /// The device or socket to ask about the TPM itself.
    pub fn port(&self) -> PathBuf {
        match self {
            At::Detect => PathBuf::from("/dev/tpmrm0"),
            At::Device(path) | At::Socket(path) => path.clone(),
        }
    }

    /// The enclave, keeping key records in `store`.
    pub fn enclave(&self, store: &Path, secret: Option<&[u8]>) -> enclaveme::Result<Enclave> {
        let seeds = match self {
            At::Detect => {
                let mut config = Config::new().store_dir(store);
                if let Some(secret) = secret {
                    config = config.app_secret(secret);
                }
                return config.detect();
            }
            At::Device(path) => TpmSeeds::device(path)?,
            At::Socket(path) => TpmSeeds::socket(path)?,
        };
        let seeds = match secret {
            Some(secret) => seeds.with_app_secret(secret)?,
            None => seeds,
        };
        let store = Arc::new(FileStore::new(store));
        Ok(Enclave::from_parts(
            Arc::new(TpmEnclave::new(seeds, store)),
            None,
        ))
    }
}

/// The application secrets of T6: two different high-entropy values.
fn secret(which: &str) -> [u8; 32] {
    Sha256::digest(format!("hwcheck application secret: {which}")).into()
}

/// T1, the first half of T2, T6 and T8: everything one process can check.
/// Leaves in `state` what `tpm-restart` and `tpm-foreign` need.
pub fn tpm(run: &mut Run, at: &At, state: &Path) -> Result<(), String> {
    fs::create_dir_all(state).map_err(|e| format!("{}: {e}", state.display()))?;
    let store = state.join("keys");
    let enclave = match at.enclave(&store, None) {
        Ok(enclave) => enclave,
        Err(e) => {
            run.fail("T1", format!("no TPM: {e}"));
            return Ok(());
        }
    };
    if enclave.compute().is_some() {
        run.fail(
            "T1",
            "detect() found a confidential VM, not a TPM: run `hwcheck snp` here",
        );
        return Ok(());
    }
    let capabilities = enclave.capabilities();
    run.check(
        "T1",
        "detect() reports a TPM",
        if capabilities.provider == Provider::Tpm {
            Ok(String::new())
        } else {
            Err(format!("found {:?}", capabilities.provider))
        },
    );

    keys(run, &enclave, state)?;
    // A socket TPM (swtpm) serves one connection at a time, so this one
    // is closed before the next checks open their own.
    drop(enclave);
    app_secret(run, at, &state.join("keys-secret"));
    match at.enclave(&store, None) {
        Ok(enclave) => timing(run, &enclave),
        Err(e) => run.fail("T8", format!("no TPM: {e}")),
    }
    run.info(
        "T2",
        format!(
            "restart the machine, then run `hwcheck tpm-restart --state {}`",
            state.display()
        ),
    );
    Ok(())
}

/// T1 and the first half of T2: a signing key, a KEM key and a sealed blob.
fn keys(run: &mut Run, enclave: &Enclave, state: &Path) -> Result<(), String> {
    // T1: make a key, sign, verify, also with the ml-dsa crate directly.
    let key = match enclave.signing_key(SIGNING_KEY) {
        Ok(key) => key,
        Err(e) => {
            run.fail("T1", format!("making a signing key: {e}"));
            return Ok(());
        }
    };
    run.check(
        "T1",
        "the key is ML-DSA-87 and HardwareSealed",
        match (key.algorithm(), key.protection()) {
            (SigAlgorithm::MlDsa87, Protection::HardwareSealed) => Ok(String::new()),
            other => Err(format!("found {other:?}")),
        },
    );
    let public = key.public_key();
    match key.sign(MESSAGE) {
        Ok(signature) => {
            run.check(
                "T1",
                "the signature verifies",
                public.verify(MESSAGE, &signature).map(|()| String::new()),
            );
            run.check(
                "T1",
                "the signature verifies with the ml-dsa crate directly",
                stock_verify(public.as_bytes(), MESSAGE, &signature),
            );
            write(state, "signature.bin", &signature)?;
        }
        Err(e) => run.fail("T1", format!("signing: {e}")),
    }
    write(state, "signing.pub", public.as_bytes())?;

    let kem = enclave.kem_key(KEM_KEY).and_then(|key| {
        let (ciphertext, sent) = key.public_key().encapsulate()?;
        let received = key.decapsulate(&ciphertext)?;
        Ok((key.algorithm(), sent.as_bytes() == received.as_bytes()))
    });
    run.check(
        "T1",
        "a KEM key encapsulates and decapsulates",
        match kem {
            Ok((algorithm, true)) => Ok(algorithm.name().to_owned()),
            Ok((_, false)) => Err("the two sides hold different secrets".to_owned()),
            Err(e) => Err(e.to_string()),
        },
    );

    // T1 and T2: seal now, unseal now and after a restart.
    match enclave.seal(SEALED) {
        Ok(blob) => {
            run.check(
                "T1",
                "seal and unseal",
                match enclave.unseal(&blob) {
                    Ok(plain) if plain.as_slice() == SEALED => Ok(String::new()),
                    Ok(_) => Err("unsealed something else".to_owned()),
                    Err(e) => Err(e.to_string()),
                },
            );
            write(state, "sealed.bin", &blob)?;
        }
        Err(e) => run.fail("T1", format!("sealing: {e}")),
    }

    Ok(())
}

/// The ml-dsa crate's own verifier, not the library's.
fn stock_verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<String, String> {
    use ml_dsa::signature::Verifier as _;
    use ml_dsa::{EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};

    let encoded = EncodedVerifyingKey::<MlDsa87>::try_from(public)
        .map_err(|_| "the public key is not ML-DSA-87".to_owned())?;
    let signature = Signature::<MlDsa87>::try_from(signature)
        .map_err(|_| "the signature is not ML-DSA-87".to_owned())?;
    VerifyingKey::<MlDsa87>::decode(&encoded)
        .verify(message, &signature)
        .map(|()| String::new())
        .map_err(|_| "does not verify".to_owned())
}

/// T6: a key made with an application secret works with it and only it.
fn app_secret(run: &mut Run, at: &At, store: &Path) {
    let right = secret("right");
    let made = at
        .enclave(store, Some(&right))
        .and_then(|e| e.signing_key(SECRET_KEY))
        .and_then(|key| key.sign(MESSAGE).map(|_| ()));
    if !run.check(
        "T6",
        "a key made with an application secret signs with it",
        made.map(|()| String::new()),
    ) {
        return;
    }
    for (what, secret) in [
        ("the wrong secret", Some(secret("wrong"))),
        ("no secret", None),
    ] {
        let attempt = at
            .enclave(store, secret.as_ref().map(|s| s.as_slice()))
            .and_then(|e| e.signing_key(SECRET_KEY))
            .and_then(|key| key.sign(MESSAGE));
        run.check(
            "T6",
            &format!("refused with {what}"),
            match attempt {
                Err(e) => Ok(format!("refused: {e}")),
                Ok(_) => Err("it signed".to_owned()),
            },
        );
    }
}

/// T8: 100 signatures, timed.
fn timing(run: &mut Run, enclave: &Enclave) {
    const COUNT: usize = 100;
    let key = match enclave.signing_key(SIGNING_KEY) {
        Ok(key) => key,
        Err(e) => {
            run.fail("T8", format!("loading the key: {e}"));
            return;
        }
    };
    let mut times = Vec::with_capacity(COUNT);
    for _ in 0..COUNT {
        let start = Instant::now();
        if let Err(e) = key.sign(MESSAGE) {
            run.fail("T8", format!("signing: {e}"));
            return;
        }
        times.push(start.elapsed());
    }
    times.sort();
    let (median, worst) = (times[COUNT / 2], times[COUNT - 1]);
    run.check(
        "T8",
        &format!("{COUNT} signatures"),
        if median < Duration::from_secs(1) {
            Ok(format!("median {median:.1?}, worst {worst:.1?}"))
        } else {
            Err(format!(
                "median {median:.1?}, worst {worst:.1?}: too slow to be practical"
            ))
        },
    );
}

/// T2 after a restart: the same key signs, and the blob opens.
pub fn restart(run: &mut Run, at: &At, state: &Path) -> Result<(), String> {
    let (saved, blob) = (read(state, "signing.pub")?, read(state, "sealed.bin")?);
    let enclave = match at.enclave(&state.join("keys"), None) {
        Ok(enclave) => enclave,
        Err(e) => {
            run.fail("T2", format!("no TPM: {e}"));
            return Ok(());
        }
    };
    let signed = enclave.signing_key(SIGNING_KEY).and_then(|key| {
        let public = key.public_key();
        let signature = key.sign(MESSAGE)?;
        public.verify(MESSAGE, &signature)?;
        Ok(public)
    });
    run.check(
        "T2",
        "the key made before the restart signs",
        match signed {
            Ok(public) if public.as_bytes() == saved.as_slice() => Ok(String::new()),
            Ok(_) => Err("this is another key: the old one was not found".to_owned()),
            Err(e) => Err(e.to_string()),
        },
    );
    run.check(
        "T2",
        "the blob sealed before the restart opens",
        match enclave.unseal(&blob) {
            Ok(plain) if plain.as_slice() == SEALED => Ok(String::new()),
            Ok(_) => Err("it opened to something else".to_owned()),
            Err(e) => Err(e.to_string()),
        },
    );
    Ok(())
}

/// T3: the key store of another machine is of no use here.
pub fn foreign(run: &mut Run, at: &At, state: &Path) -> Result<(), String> {
    let (saved, blob) = (read(state, "signing.pub")?, read(state, "sealed.bin")?);
    let enclave = match at.enclave(&state.join("keys"), None) {
        Ok(enclave) => enclave,
        Err(e) => {
            run.fail("T3", format!("no TPM: {e}"));
            return Ok(());
        }
    };
    let attempt = enclave.signing_key(SIGNING_KEY).and_then(|key| {
        let public = key.public_key();
        key.sign(MESSAGE).map(|signature| (public, signature))
    });
    run.check(
        "T3",
        "the other machine's key is refused",
        match attempt {
            Err(e) => Ok(format!("refused: {e}")),
            Ok((public, _)) if public.as_bytes() != saved.as_slice() => Err(
                "the key record was not found, so a new key was made: copy the whole state directory"
                    .to_owned(),
            ),
            Ok((public, signature)) => match public.verify(MESSAGE, &signature) {
                Err(_) => Err(
                    "not refused: it made a signature, which does not verify against the key"
                        .to_owned(),
                ),
                Ok(()) => Err("it made a signature that verifies: the key works here".to_owned()),
            },
        },
    );
    run.check(
        "T3",
        "the other machine's blob does not open here",
        match enclave.unseal(&blob) {
            Err(e) => Ok(format!("refused: {e}")),
            Ok(_) => Err("it opened".to_owned()),
        },
    );
    Ok(())
}

/// T7: several processes signing at once with the same key store.
pub fn concurrent(
    run: &mut Run,
    at: &At,
    store: &Path,
    processes: usize,
    count: usize,
) -> Result<(), String> {
    if let At::Socket(_) = at {
        run.skip(
            "T7",
            "a socket TPM (swtpm) serves one connection at a time, so the processes would take turns; run this on a real TPM",
        );
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|e| format!("finding hwcheck: {e}"))?;
    let start = Instant::now();
    let children: Vec<_> = (0..processes)
        .map(|_| {
            Command::new(&exe)
                .arg("tpm-sign-loop")
                .arg("--store")
                .arg(store)
                .arg("--count")
                .arg(count.to_string())
                .args(at.to_args())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
        })
        .collect();
    let mut all_ok = true;
    for (i, child) in children.into_iter().enumerate() {
        let result = child
            .and_then(|child| child.wait_with_output())
            .map_err(|e| e.to_string())
            .and_then(|output| {
                let said = String::from_utf8_lossy(&output.stdout).trim().to_owned()
                    + String::from_utf8_lossy(&output.stderr).trim();
                if output.status.success() {
                    Ok(said)
                } else {
                    Err(said)
                }
            });
        all_ok &= run.check("T7", &format!("process {}", i + 1), result);
    }
    if all_ok {
        run.pass(
            "T7",
            format!(
                "{processes} processes signed {count} times each in {:.1?}",
                start.elapsed()
            ),
        );
    }
    Ok(())
}

/// One process of T7.
pub fn sign_loop(at: &At, store: &Path, count: usize) -> Result<String, String> {
    let enclave = at.enclave(store, None).map_err(|e| e.to_string())?;
    let key = enclave
        .signing_key(SIGNING_KEY)
        .map_err(|e| format!("opening the key: {e}"))?;
    let public = key.public_key();
    for i in 0..count {
        let signature = key
            .sign(MESSAGE)
            .map_err(|e| format!("signature {}: {e}", i + 1))?;
        public
            .verify(MESSAGE, &signature)
            .map_err(|e| format!("signature {}: {e}", i + 1))?;
    }
    Ok(format!(
        "{count} signatures, key {}",
        &hex(&public.digest())[..16]
    ))
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    let path = dir.join(name);
    fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn read(dir: &Path, name: &str) -> Result<Vec<u8>, String> {
    let path = dir.join(name);
    fs::read(&path).map_err(|e| {
        format!(
            "{}: {e}; run `hwcheck tpm --state {}` first",
            path.display(),
            dir.display()
        )
    })
}
