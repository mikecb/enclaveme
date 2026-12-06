use alloc::string::String;
use core::fmt;

use crate::{Error, Result};

/// The name a key is stored and looked up under.
///
/// Names are 1 to 64 characters from `a-z 0-9 . _ -`, start with a letter or
/// digit and do not end with a dot. Upper case is not allowed, so that two
/// names never differ only by case: they would be the same file on macOS and
/// Windows.
/// Names starting with `_` are reserved for the library's own records.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyName(String);

impl KeyName {
    /// Longest allowed name, in bytes.
    pub const MAX_LEN: usize = 64;

    /// Validates a caller-chosen key name.
    pub fn new(name: &str) -> Result<Self> {
        let first = name.bytes().next().ok_or(Error::InvalidName)?;
        if !Self::alphanumeric(first) || !Self::chars_ok(name) {
            return Err(Error::InvalidName);
        }
        Ok(KeyName(String::from(name)))
    }

    /// A name reserved for the library's own records. It always starts with
    /// `_` and so can never collide with a caller's key.
    pub fn internal(suffix: &str) -> Result<Self> {
        let mut name = String::from("_");
        name.push_str(suffix);
        if suffix.is_empty() || !Self::chars_ok(&name) {
            return Err(Error::InvalidName);
        }
        Ok(KeyName(name))
    }

    /// Parses a name read back from a store: either kind is accepted.
    pub fn from_stored(name: &str) -> Result<Self> {
        match name.strip_prefix('_') {
            Some(suffix) => Self::internal(suffix),
            None => Self::new(name),
        }
    }

    /// Whether this is one of the library's own records.
    pub fn is_internal(&self) -> bool {
        self.0.starts_with('_')
    }

    /// The name as a string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn alphanumeric(byte: u8) -> bool {
        byte.is_ascii_lowercase() || byte.is_ascii_digit()
    }

    fn chars_ok(name: &str) -> bool {
        name.len() <= Self::MAX_LEN
            && !name.ends_with('.')
            && name
                .bytes()
                .all(|b| Self::alphanumeric(b) || matches!(b, b'.' | b'_' | b'-'))
    }
}

impl fmt::Display for KeyName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_ordinary_names() {
        for ok in ["release", "a", "inbox-2026", "team.signing_key", "0"] {
            assert_eq!(KeyName::new(ok).unwrap().as_str(), ok);
        }
        assert!(KeyName::new(&"a".repeat(64)).is_ok());
    }

    #[test]
    fn rejects_unsafe_names() {
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "_internal",
            "-dash",
            "a/b",
            "a\\b",
            "a b",
            "naïve",
            "a:b",
            "a\0b",
            "Release",
            "aB",
            "trailing.",
        ] {
            assert!(KeyName::new(bad).is_err(), "{bad:?} should be rejected");
        }
        assert!(KeyName::new(&"a".repeat(65)).is_err());
    }

    #[test]
    fn internal_names_are_separate() {
        let n = KeyName::internal("seal-root").unwrap();
        assert_eq!(n.as_str(), "_seal-root");
        assert!(n.is_internal());
        assert!(KeyName::internal("").is_err());
        assert!(KeyName::internal("a/b").is_err());
        assert_eq!(KeyName::from_stored("_seal-root").unwrap(), n);
        assert!(!KeyName::from_stored("release").unwrap().is_internal());
    }
}
