//! Files carried over a serial port: the only way out of a cloud VM that
//! has no network credentials and no SSH.
//!
//! Each file is a block of text that survives other output around it:
//!
//! ```text
//! HWCHECK-FILE <name> <length> <sha-256 in hex>
//! <base64, 76 characters a line>
//! HWCHECK-END
//! ```
//!
//! A block whose length or digest does not match is reported and dropped.

use sha2::{Digest, Sha256};

use crate::run::hex;

const BEGIN: &str = "HWCHECK-FILE ";
const END: &str = "HWCHECK-END";

/// The block for one file.
pub fn pack(name: &str, bytes: &[u8]) -> Result<String, String> {
    check_name(name)?;
    let mut out = format!(
        "{BEGIN}{name} {} {}\n",
        bytes.len(),
        hex(&Sha256::digest(bytes))
    );
    let encoded = base64(bytes);
    for line in encoded.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(END);
    out.push('\n');
    Ok(out)
}

/// Every intact block in `log`: (name, bytes), the last copy winning, and
/// a description of each block that was not intact.
pub fn unpack(log: &str) -> (Vec<(String, Vec<u8>)>, Vec<String>) {
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut problems = Vec::new();
    let mut lines = log.lines().map(|line| line.trim_end_matches('\r'));
    while let Some(line) = lines.next() {
        // Other output can share the line before the marker.
        let Some(at) = line.find(BEGIN) else {
            continue;
        };
        let header: Vec<&str> = line[at + BEGIN.len()..].split_whitespace().collect();
        let [name, len, digest] = header[..] else {
            problems.push(format!("unreadable header: {line}"));
            continue;
        };
        let mut body = String::new();
        let mut ended = false;
        for line in lines.by_ref() {
            if line.trim() == END {
                ended = true;
                break;
            }
            body.push_str(line.trim());
        }
        let result = (|| {
            check_name(name)?;
            if !ended {
                return Err("no end marker".to_owned());
            }
            let bytes = unbase64(&body)?;
            if len.parse::<usize>().ok() != Some(bytes.len()) {
                return Err(format!("{} bytes, header says {len}", bytes.len()));
            }
            if hex(&Sha256::digest(&bytes)) != digest {
                return Err("digest does not match".to_owned());
            }
            Ok(bytes)
        })();
        match result {
            Ok(bytes) => {
                files.retain(|(existing, _)| existing != name);
                files.push((name.to_owned(), bytes));
            }
            Err(e) => problems.push(format!("{name}: {e}")),
        }
    }
    (files, problems)
}

/// Names are file names, so they cannot climb out of the directory they
/// are unpacked into.
fn check_name(name: &str) -> Result<(), String> {
    let fine = !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if fine {
        Ok(())
    } else {
        Err(format!("not a plain file name: {name:?}"))
    }
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &b)| acc | (b as u32) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                let index = (n >> (18 - 6 * i)) & 0x3F;
                out.push(ALPHABET[index as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn unbase64(text: &str) -> Result<Vec<u8>, String> {
    let text = text.trim_end_matches('=');
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let value = ALPHABET
            .iter()
            .position(|&a| a == c)
            .ok_or_else(|| format!("not base64: {:?}", c as char))?;
        acc = (acc << 6) | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_the_standard() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(unbase64("Zm9vYg==").unwrap(), b"foob");
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(unbase64(&base64(&all)).unwrap(), all);
    }

    #[test]
    fn files_survive_noise_around_them() {
        let big: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
        let log = format!(
            "[   12.3] kernel noise\r\nboot: {}garbage\n{}",
            pack("report.bin", &big).unwrap().replace('\n', "\r\n"),
            pack("empty", b"").unwrap()
        );
        let (files, problems) = unpack(&log);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(files.len(), 2);
        assert_eq!(files[0], ("report.bin".to_owned(), big));
        assert_eq!(files[1], ("empty".to_owned(), Vec::new()));
    }

    #[test]
    fn damaged_blocks_are_dropped() {
        let block = pack("a.bin", b"hello world").unwrap();
        let damaged = block.replacen("aGVsbG8", "aGVsbG9", 1);
        let truncated = block.replace(END, "");
        for log in [damaged, truncated] {
            let (files, problems) = unpack(&log);
            assert!(files.is_empty());
            assert_eq!(problems.len(), 1);
        }
    }

    #[test]
    fn names_stay_in_their_directory() {
        assert!(pack("../etc/passwd", b"").is_err());
        assert!(pack(".hidden", b"").is_err());
        let forged = "HWCHECK-FILE ../x 0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\nHWCHECK-END\n";
        let (files, problems) = unpack(forged);
        assert!(files.is_empty());
        assert_eq!(problems.len(), 1);
    }

    #[test]
    fn the_last_copy_wins() {
        let log = pack("x", b"one").unwrap() + &pack("x", b"two").unwrap();
        let (files, _) = unpack(&log);
        assert_eq!(files, [("x".to_owned(), b"two".to_vec())]);
    }
}
