//! The record of one run: a line per check, on the screen and in
//! `results.txt`, and the raw evidence beside it.

use std::fmt::Display;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

/// What became of one check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail,
    /// Something recorded, not judged.
    Info,
    /// Not run here, and why.
    Skip,
}

impl Status {
    fn word(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Fail => "FAIL",
            Status::Info => "INFO",
            Status::Skip => "SKIP",
        }
    }
}

/// The output of one `hwcheck` command.
pub struct Run {
    dir: PathBuf,
    results: File,
    failures: usize,
}

impl Run {
    /// Writes into `dir`, creating it; results are appended to what is
    /// there, so several commands can share one directory.
    pub fn new(dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let results = OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("results.txt"))?;
        Ok(Run {
            dir: dir.to_owned(),
            results,
            failures: 0,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn line(&mut self, status: Status, id: &str, message: impl Display) {
        if status == Status::Fail {
            self.failures += 1;
        }
        let line = format!("{:<4} {:<4} {message}", status.word(), id);
        println!("{line}");
        // The screen has it even if the file cannot be written.
        let _ = writeln!(self.results, "{line}");
    }

    pub fn pass(&mut self, id: &str, message: impl Display) {
        self.line(Status::Pass, id, message);
    }

    pub fn fail(&mut self, id: &str, message: impl Display) {
        self.line(Status::Fail, id, message);
    }

    pub fn info(&mut self, id: &str, message: impl Display) {
        self.line(Status::Info, id, message);
    }

    pub fn skip(&mut self, id: &str, message: impl Display) {
        self.line(Status::Skip, id, message);
    }

    /// Passes or fails on `result`, whose text says what was found.
    pub fn check<E: Display>(&mut self, id: &str, what: &str, result: Result<String, E>) -> bool {
        match result {
            Ok(found) if found.is_empty() => {
                self.pass(id, what);
                true
            }
            Ok(found) => {
                self.pass(id, format!("{what}: {found}"));
                true
            }
            Err(e) => {
                self.fail(id, format!("{what}: {e}"));
                false
            }
        }
    }

    /// Keeps `bytes` as `evidence/<name>`, for a fixture or a bug report.
    pub fn save(&mut self, name: &str, bytes: &[u8]) {
        let dir = self.dir.join("evidence");
        let path = dir.join(name);
        match fs::create_dir_all(&dir).and_then(|()| fs::write(&path, bytes)) {
            Ok(()) => self.info("", format!("saved {}", path.display())),
            Err(e) => self.fail("", format!("saving {}: {e}", path.display())),
        }
    }

    pub fn failures(&self) -> usize {
        self.failures
    }
}

/// Lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Reads hex, ignoring white space.
pub fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !digits.len().is_multiple_of(2) {
        return Err("hex: odd number of digits".into());
    }
    digits
        .chunks(2)
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or_else(|| "hex: not a hex digit".to_owned())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips() {
        assert_eq!(hex(&[0, 0xab, 0x10]), "00ab10");
        assert_eq!(unhex("00AB10\n").unwrap(), [0, 0xab, 0x10]);
        assert!(unhex("abc").is_err());
        assert!(unhex("zz").is_err());
    }

    #[test]
    fn failures_are_counted_and_written() {
        let dir = tempfile::tempdir().unwrap();
        let mut run = Run::new(dir.path()).unwrap();
        run.pass("T1", "fine");
        run.check::<String>("T2", "broken", Err("no".into()));
        run.save("x.bin", b"raw");
        assert_eq!(run.failures(), 1);
        let text = fs::read_to_string(dir.path().join("results.txt")).unwrap();
        assert!(text.contains("PASS T1   fine"));
        assert!(text.contains("FAIL T2   broken: no"));
        assert_eq!(fs::read(dir.path().join("evidence/x.bin")).unwrap(), b"raw");
    }
}
