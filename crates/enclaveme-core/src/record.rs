//! The stored form of a key.
//!
//! ```text
//! magic "EMKR" | version | algorithm (u16) | protection | provider
//!   | public key length (u32) | public key | private length (u32) | private
//! ```
//!
//! Integers are big-endian. What `private` holds depends on the provider: a
//! seed, a sealed blob, a hardware key reference, or a derivation counter.

use alloc::vec::Vec;
use core::fmt;

use zeroize::Zeroizing;

use crate::{Algorithm, Error, Protection, Provider, Result};

const MAGIC: &[u8; 4] = b"EMKR";
const VERSION: u8 = 1;

/// A key as it is written to a [`crate::KeyStore`].
#[derive(Clone, PartialEq, Eq)]
pub struct KeyRecord {
    /// The key's algorithm.
    pub algorithm: Algorithm,
    /// How the private part is protected.
    pub protection: Protection,
    /// The kind of provider that owns the key.
    pub provider: Provider,
    /// The encoded public key.
    pub public_key: Vec<u8>,
    /// Provider-specific private material or reference. Zeroized when dropped.
    pub private: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for KeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyRecord")
            .field("algorithm", &self.algorithm)
            .field("protection", &self.protection)
            .field("provider", &self.provider)
            .field("public_key_len", &self.public_key.len())
            .finish_non_exhaustive()
    }
}

impl KeyRecord {
    /// Serializes the record.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        const TOO_LONG: Error = Error::InvalidInput("key record field too long");
        let public_len = u32::try_from(self.public_key.len()).map_err(|_| TOO_LONG)?;
        let private_len = u32::try_from(self.private.len()).map_err(|_| TOO_LONG)?;
        let mut out = Zeroizing::new(Vec::with_capacity(
            17 + self.public_key.len() + self.private.len(),
        ));
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&self.algorithm.id().to_be_bytes());
        out.push(self.protection.id());
        out.push(self.provider.id());
        out.extend_from_slice(&public_len.to_be_bytes());
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&private_len.to_be_bytes());
        out.extend_from_slice(&self.private);
        Ok(out)
    }

    /// Parses a record. Trailing bytes are an error.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        const BAD: Error = Error::InvalidInput("key record");
        let mut rest = bytes;
        let mut take = |n: usize| -> Result<&[u8]> {
            if rest.len() < n {
                return Err(BAD);
            }
            let (head, tail) = rest.split_at(n);
            rest = tail;
            Ok(head)
        };
        if take(4)? != MAGIC || take(1)? != [VERSION] {
            return Err(BAD);
        }
        let algorithm = take(2)?;
        let algorithm =
            Algorithm::from_id(u16::from_be_bytes([algorithm[0], algorithm[1]])).ok_or(BAD)?;
        let protection = Protection::from_id(take(1)?[0]).ok_or(BAD)?;
        let provider = Provider::from_id(take(1)?[0]).ok_or(BAD)?;
        let mut field = || -> Result<&[u8]> {
            let len = take(4)?;
            let len = u32::from_be_bytes([len[0], len[1], len[2], len[3]]);
            take(usize::try_from(len).map_err(|_| BAD)?)
        };
        let public_key = field()?.to_vec();
        let private = Zeroizing::new(field()?.to_vec());
        if !rest.is_empty() {
            return Err(BAD);
        }
        Ok(KeyRecord {
            algorithm,
            protection,
            provider,
            public_key,
            private,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SigAlgorithm;
    use alloc::format;
    use alloc::vec;

    fn sample() -> KeyRecord {
        KeyRecord {
            algorithm: SigAlgorithm::MlDsa87.into(),
            protection: Protection::HardwareSealed,
            provider: Provider::Tpm,
            public_key: vec![1, 2, 3, 4, 5],
            private: Zeroizing::new(vec![9; 40]),
        }
    }

    #[test]
    fn round_trip() {
        let record = sample();
        let bytes = record.encode().unwrap();
        assert_eq!(KeyRecord::decode(&bytes).unwrap(), record);
    }

    #[test]
    fn empty_fields_round_trip() {
        let mut record = sample();
        record.public_key.clear();
        record.private.clear();
        let bytes = record.encode().unwrap();
        assert_eq!(KeyRecord::decode(&bytes).unwrap(), record);
    }

    #[test]
    fn rejects_truncation_trailing_bytes_and_bad_fields() {
        let bytes = sample().encode().unwrap();
        for len in 0..bytes.len() {
            assert!(KeyRecord::decode(&bytes[..len]).is_err(), "length {len}");
        }
        let mut longer = bytes.to_vec();
        longer.push(0);
        assert!(KeyRecord::decode(&longer).is_err());
        for (index, value) in [(0, b'X'), (4, 9), (5, 0xff), (7, 0), (8, 0)] {
            let mut bad = bytes.to_vec();
            bad[index] = value;
            assert!(KeyRecord::decode(&bad).is_err(), "byte {index}");
        }
    }

    #[test]
    fn debug_does_not_print_private_material() {
        let text = format!("{:?}", sample());
        assert!(!text.contains("9, 9"));
        assert!(text.contains("public_key_len"));
    }
}
