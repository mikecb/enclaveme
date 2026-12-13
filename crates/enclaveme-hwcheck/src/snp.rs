//! The SEV-SNP cases of issue #39, the half that runs inside the VM: S1,
//! S2, S5, S7 and S8. The verifier's half is in `verifier`.

use std::fs;
use std::path::Path;

use enclaveme::{Config, Enclave, Error, Level, TeeKind};
use sha2::{Digest, Sha256};

use crate::run::{Run, hex};
use crate::snp_report::Fields;
use crate::verifier::{INPUT, LABEL, compute, encode_kem_key};

const S7_KEY: &str = "hwcheck-s7";
const S8_KEY: &str = "inbox";
const MESSAGE: &[u8] = b"hwcheck: signed in an SEV-SNP VM";

fn effective_uid() -> Option<u32> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|line| line.starts_with("Uid:"))?;
    line.split_whitespace().nth(2)?.parse().ok()
}

fn detect(store: &Path) -> enclaveme::Result<Enclave> {
    Config::new().store_dir(store).detect()
}

/// S1, for whichever user runs it: what `detect()` finds, and whether this
/// user may ask for evidence.
pub fn detect_case(run: &mut Run, store: &Path) {
    let uid = effective_uid();
    let root = uid == Some(0);
    run.info(
        "S1",
        format!(
            "running as uid {}",
            uid.map_or("?".into(), |u| u.to_string())
        ),
    );
    let enclave = match detect(store) {
        Ok(enclave) => enclave,
        Err(Error::NoEnclave) => {
            run.fail("S1", "detect() found nothing (NoEnclave)");
            return;
        }
        Err(e) => {
            run.fail("S1", format!("detect() failed: {e}"));
            return;
        }
    };
    let kind = enclave.compute().map(|tee| tee.kind());
    run.check(
        "S1",
        "detect() finds SEV-SNP",
        if kind == Some(TeeKind::SevSnp) {
            Ok(String::new())
        } else {
            Err(format!("found {kind:?}"))
        },
    );
    run.info(
        "S1",
        format!(
            "keys are {}",
            if enclave.capabilities().persistent {
                "derived from the VM's key and kept across restarts"
            } else {
                "in memory only, lost when the process ends"
            }
        ),
    );
    let attempt = enclave
        .at_least(Level::Hardware)
        .and_then(|place| place.run(LABEL, INPUT, compute));
    match (root, attempt) {
        (true, Ok(_)) => run.pass("S1", "root can ask for evidence"),
        (true, Err(e)) => run.fail("S1", format!("root cannot ask for evidence: {e}")),
        (false, Err(e)) if e.to_string().contains("permission") => {
            run.pass("S1", format!("an ordinary user gets a clear error: {e}"))
        }
        (false, Err(e)) => run.fail("S1", format!("an ordinary user gets an unclear error: {e}")),
        (false, Ok(_)) => run.info("S1", "an ordinary user can ask for evidence here"),
    }
}

/// S2, the first half of S5, S7 and S8, as root. Writes the attestations
/// for the verifier into `run`'s directory and what later runs need into
/// `state`.
pub fn snp(run: &mut Run, state: &Path, nonce: &[u8]) -> Result<(), String> {
    fs::create_dir_all(state).map_err(|e| format!("{}: {e}", state.display()))?;
    let enclave = match detect(&state.join("keys")) {
        Ok(enclave) if enclave.compute().map(|t| t.kind()) == Some(TeeKind::SevSnp) => enclave,
        Ok(_) => {
            run.fail("S2", "detect() did not find SEV-SNP");
            return Ok(());
        }
        Err(e) => {
            run.fail("S2", format!("detect() failed: {e}"));
            return Ok(());
        }
    };
    run.check(
        "S7",
        "keys are derived from the VM's key, so they can outlast the process",
        if enclave.capabilities().persistent {
            Ok(String::new())
        } else {
            Err("they are not: derived keys are unavailable here".to_owned())
        },
    );

    // S2: an attested computation with the verifier's nonce.
    let attested = enclave
        .at_least(Level::Hardware)
        .map(|place| place.nonce(nonce))
        .and_then(|place| place.run(LABEL, INPUT, compute));
    match attested {
        Ok(attested) => {
            run.pass(
                "S2",
                "attested a computation; verify s2.attestation outside the VM",
            );
            put(run, "s2.attestation", &attested.attestation.to_bytes())?;
            if let Some(evidence) = &attested.attestation.evidence {
                put(run, "s2.report.bin", &evidence.raw)?;
                for (i, item) in evidence.collateral.iter().enumerate() {
                    put(run, &format!("s2.collateral-{i}.bin"), item)?;
                }
                if let Ok(fields) = Fields::read(&evidence.raw) {
                    write(
                        state,
                        "measurement.hex",
                        hex(&fields.measurement).as_bytes(),
                    )?;
                    write(state, "chip-id.hex", hex(&fields.chip_id).as_bytes())?;
                    run.info("S5", format!("measurement {}", hex(&fields.measurement)));
                }
            }
        }
        Err(e) => run.fail("S2", format!("attesting: {e}")),
    }

    // S7: a key to find again after a restart.
    match enclave.signing_key(S7_KEY).and_then(|key| {
        let signature = key.sign(MESSAGE)?;
        key.public_key().verify(MESSAGE, &signature)?;
        Ok(key.public_key())
    }) {
        Ok(public) => {
            write(state, "s7.pub", public.as_bytes())?;
            run.pass(
                "S7",
                "made and used a key; restart the VM, then run `hwcheck snp-restart`",
            );
        }
        Err(e) => run.fail("S7", format!("making a key: {e}")),
    }

    // S8: an attested KEM key.
    let attested = enclave
        .at_least(Level::Hardware)
        .map(|place| place.nonce(nonce))
        .and_then(|place| place.kem_key(S8_KEY));
    match attested {
        Ok(attested) => {
            put(run, "s8.attestation", &attested.attestation.to_bytes())?;
            put(run, "s8.kem-key", &encode_kem_key(&attested.output))?;
            run.pass(
                "S8",
                format!(
                    "attested a {} key; encapsulate to it outside the VM",
                    attested.output.algorithm().name()
                ),
            );
        }
        Err(e) => run.fail("S8", format!("attesting a KEM key: {e}")),
    }
    Ok(())
}

/// S8 in the VM: open what the verifier encapsulated.
pub fn decapsulate(run: &mut Run, state: &Path, ciphertext: &[u8]) -> Result<(), String> {
    let result = detect(&state.join("keys"))
        .and_then(|enclave| enclave.kem_key(S8_KEY))
        .and_then(|key| key.decapsulate(ciphertext));
    match result {
        Ok(secret) => {
            let digest = hex(&Sha256::digest(secret.as_bytes()));
            put(run, "s8.secret-sha256", digest.as_bytes())?;
            run.pass("S8", format!("decapsulated; shared secret digest {digest}"));
        }
        Err(e) => run.fail("S8", format!("decapsulating: {e}")),
    }
    Ok(())
}

/// S7 after a reboot or a stop and start, and a new attestation for S5
/// and S6, written as `<tag>.attestation`.
pub fn restart(run: &mut Run, state: &Path, nonce: &[u8], tag: &str) -> Result<(), String> {
    let saved = read(state, "s7.pub")?;
    let enclave = match detect(&state.join("keys")) {
        Ok(enclave) => enclave,
        Err(e) => {
            run.fail("S7", format!("detect() failed: {e}"));
            return Ok(());
        }
    };
    let used = enclave.signing_key(S7_KEY).and_then(|key| {
        let signature = key.sign(MESSAGE)?;
        key.public_key().verify(MESSAGE, &signature)?;
        Ok(key.public_key())
    });
    run.check(
        "S7",
        &format!("the key made before the {tag} still works"),
        match used {
            Ok(public) if public.as_bytes() == saved.as_slice() => Ok(String::new()),
            Ok(_) => Err("the old key was not found, so a new one was made".to_owned()),
            Err(e) => Err(e.to_string()),
        },
    );

    let attested = enclave
        .at_least(Level::Hardware)
        .map(|place| place.nonce(nonce))
        .and_then(|place| place.run(LABEL, INPUT, compute));
    let attestation = match attested {
        Ok(attested) => attested.attestation,
        Err(e) => {
            run.fail("S5", format!("attesting after the {tag}: {e}"));
            return Ok(());
        }
    };
    put(run, &format!("{tag}.attestation"), &attestation.to_bytes())?;
    let Some(fields) = attestation
        .evidence
        .as_ref()
        .and_then(|evidence| Fields::read(&evidence.raw).ok())
    else {
        run.fail("S5", "no SEV-SNP report");
        return Ok(());
    };
    let before = String::from_utf8_lossy(&read(state, "measurement.hex")?).into_owned();
    run.check(
        "S5",
        &format!("the measurement is unchanged after the {tag}"),
        if hex(&fields.measurement) == before.trim() {
            Ok(String::new())
        } else {
            Err(format!(
                "was {}, now {}",
                before.trim(),
                hex(&fields.measurement)
            ))
        },
    );
    let chip = String::from_utf8_lossy(&read(state, "chip-id.hex")?).into_owned();
    run.info(
        "S6",
        if hex(&fields.chip_id) == chip.trim() {
            format!("same machine after the {tag}")
        } else {
            format!("another machine after the {tag}")
        },
    );
    Ok(())
}

/// Writes a file for the verifier, into the run's directory.
fn put(run: &mut Run, name: &str, bytes: &[u8]) -> Result<(), String> {
    write(run.dir(), name, bytes)
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    let path = dir.join(name);
    fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn read(dir: &Path, name: &str) -> Result<Vec<u8>, String> {
    let path = dir.join(name);
    fs::read(&path).map_err(|e| {
        format!(
            "{}: {e}; run `hwcheck snp --state {}` first",
            path.display(),
            dir.display()
        )
    })
}
