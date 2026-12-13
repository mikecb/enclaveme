//! `hwcheck` run end to end against the `swtpm` software TPM, so that the
//! harness itself is known to work before it meets real hardware.
//!
//! Skipped when `swtpm` is not installed, unless `ENCLAVEME_REQUIRE_SWTPM`
//! is set, as it is in CI.
#![cfg(target_os = "linux")]

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

/// A software TPM in a directory of its own.
struct Swtpm {
    dir: tempfile::TempDir,
    child: Child,
}

impl Swtpm {
    fn start() -> Option<Self> {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("tpm.sock");
        let child = Command::new("swtpm")
            .arg("socket")
            .arg("--tpm2")
            .arg("--tpmstate")
            .arg(format!("dir={}", dir.path().display()))
            .arg("--server")
            .arg(format!("type=unixio,path={}", socket.display()))
            .arg("--flags")
            .arg("not-need-init,startup-clear")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        let child = match child {
            Ok(child) => child,
            Err(_) if std::env::var_os("ENCLAVEME_REQUIRE_SWTPM").is_some() => {
                panic!("swtpm is required but not installed")
            }
            Err(_) => {
                eprintln!("skipped: swtpm is not installed");
                return None;
            }
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        // Each probe is a connection swtpm serves and closes again.
        while UnixStream::connect(&socket).is_err() {
            assert!(Instant::now() < deadline, "swtpm did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
        Some(Swtpm { dir, child })
    }

    fn socket(&self) -> PathBuf {
        self.dir.path().join("tpm.sock")
    }
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn hwcheck(work: &Path, args: &[&str], tpm: &Swtpm) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hwcheck"))
        .current_dir(work)
        .args(args)
        .arg("--socket")
        .arg(tpm.socket())
        .output()
        .unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn the_tpm_plan_runs_against_swtpm() {
    let Some(tpm) = Swtpm::start() else {
        return;
    };
    let work = tempfile::tempdir().unwrap();

    let info = hwcheck(work.path(), &["info"], &tpm);
    assert!(info.status.success());
    assert!(stdout(&info).contains("INFO ENV  TPM manufacturer: IBM"));

    let first = hwcheck(work.path(), &["tpm"], &tpm);
    let text = stdout(&first);
    assert!(first.status.success(), "{text}");
    for id in ["T1", "T6", "T8"] {
        assert!(
            text.contains(&format!("PASS {id}")),
            "{id} did not pass:\n{text}"
        );
    }
    assert!(!text.contains("FAIL"), "{text}");
    assert!(text.contains("refused with the wrong secret"));
    assert!(text.contains("refused with no secret"));

    // T2 as though the machine had restarted.
    let restart = hwcheck(work.path(), &["tpm-restart"], &tpm);
    assert!(restart.status.success(), "{}", stdout(&restart));
    assert_eq!(stdout(&restart).matches("PASS T2").count(), 2);

    // T7 cannot be run against a TPM that serves one connection at a time.
    let concurrent = hwcheck(work.path(), &["tpm-concurrent"], &tpm);
    assert!(concurrent.status.success());
    assert!(stdout(&concurrent).contains("SKIP T7"));

    // Everything went into the results file.
    let results = std::fs::read_to_string(work.path().join("hwcheck-out/results.txt")).unwrap();
    assert!(results.contains("PASS T1") && results.contains("PASS T2"));
}

#[test]
fn another_tpm_cannot_use_the_key_store() {
    let Some(first) = Swtpm::start() else {
        return;
    };
    let Some(second) = Swtpm::start() else {
        return;
    };
    let work = tempfile::tempdir().unwrap();
    assert!(hwcheck(work.path(), &["tpm"], &first).status.success());

    let foreign = hwcheck(work.path(), &["tpm-foreign"], &second);
    let text = stdout(&foreign);
    assert!(
        text.contains("PASS T3   the other machine's blob does not open here"),
        "{text}"
    );
    // The library does not refuse to sign with a key whose seed this TPM
    // derives differently; it makes a signature that does not verify. T3
    // asks for a refusal, so hwcheck reports it as a failure.
    assert!(
        text.contains("FAIL T3   the other machine's key is refused: not refused"),
        "{text}"
    );
    assert!(!foreign.status.success());
}

#[test]
fn a_tpm_loop_signs() {
    let Some(tpm) = Swtpm::start() else {
        return;
    };
    let work = tempfile::tempdir().unwrap();
    let output = hwcheck(
        work.path(),
        &["tpm-sign-loop", "--count", "3", "--store", "keys"],
        &tpm,
    );
    assert!(output.status.success());
    assert!(stdout(&output).starts_with("3 signatures, key "));
}
