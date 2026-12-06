//! The sealed-blob envelope.
//!
//! ```text
//! magic "EMSB" | version | provider | aead | kek-id length | kek-id | salt (32) | ciphertext + tag
//! ```
//!
//! Everything before the salt is authenticated together with the caller's
//! associated data. Blobs are not portable across machines by design.

use alloc::vec::Vec;

use crate::{Error, Provider, Result};

const MAGIC: &[u8; 4] = b"EMSB";
const VERSION: u8 = 1;

/// Length of the per-blob salt.
pub const SALT_LEN: usize = 32;

/// AEAD constructions a blob can use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Aead {
    /// AES-256-GCM under a per-blob key derived from the key-encryption key
    /// and the salt with HKDF-SHA-512, with an all-zero nonce.
    Aes256GcmHkdfSha512,
}

impl Aead {
    const fn id(self) -> u8 {
        match self {
            Aead::Aes256GcmHkdfSha512 => 1,
        }
    }

    const fn from_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Aead::Aes256GcmHkdfSha512),
            _ => None,
        }
    }
}

/// A parsed sealed blob, borrowing from the encoded bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealedBlob<'a> {
    /// The kind of provider that sealed it.
    pub provider: Provider,
    /// The AEAD construction.
    pub aead: Aead,
    /// Identifies the key-encryption key within the provider. May be empty.
    pub kek_id: &'a [u8],
    /// The per-blob salt.
    pub salt: &'a [u8; SALT_LEN],
    /// Ciphertext followed by the authentication tag.
    pub ciphertext: &'a [u8],
    header: &'a [u8],
}

impl<'a> SealedBlob<'a> {
    /// Parses an encoded blob.
    pub fn decode(bytes: &'a [u8]) -> Result<Self> {
        const BAD: Error = Error::InvalidInput("sealed blob");
        let fixed = bytes.get(..8).ok_or(BAD)?;
        if &fixed[..4] != MAGIC || fixed[4] != VERSION {
            return Err(BAD);
        }
        let provider = Provider::from_id(fixed[5]).ok_or(BAD)?;
        let aead = Aead::from_id(fixed[6]).ok_or(BAD)?;
        let header_len = 8 + usize::from(fixed[7]);
        let header = bytes.get(..header_len).ok_or(BAD)?;
        let rest = &bytes[header_len..];
        let salt = rest.get(..SALT_LEN).ok_or(BAD)?;
        Ok(SealedBlob {
            provider,
            aead,
            kek_id: &header[8..],
            salt: salt.try_into().map_err(|_| BAD)?,
            ciphertext: &rest[SALT_LEN..],
            header,
        })
    }

    /// The bytes that are authenticated ahead of the caller's associated data.
    pub fn header(&self) -> &'a [u8] {
        self.header
    }
}

/// Encodes the authenticated header of a blob.
pub fn encode_header(provider: Provider, aead: Aead, kek_id: &[u8]) -> Result<Vec<u8>> {
    let kek_len = u8::try_from(kek_id.len()).map_err(|_| Error::InvalidInput("kek-id length"))?;
    let mut out = Vec::with_capacity(8 + kek_id.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&[VERSION, provider.id(), aead.id(), kek_len]);
    out.extend_from_slice(kek_id);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sample() -> Vec<u8> {
        let mut b = encode_header(Provider::Tpm, Aead::Aes256GcmHkdfSha512, b"srk").unwrap();
        b.extend_from_slice(&[7u8; SALT_LEN]);
        b.extend_from_slice(b"ciphertext-and-tag");
        b
    }

    #[test]
    fn round_trip() {
        let bytes = sample();
        let blob = SealedBlob::decode(&bytes).unwrap();
        assert_eq!(blob.provider, Provider::Tpm);
        assert_eq!(blob.aead, Aead::Aes256GcmHkdfSha512);
        assert_eq!(blob.kek_id, b"srk");
        assert_eq!(blob.salt, &[7u8; SALT_LEN]);
        assert_eq!(blob.ciphertext, b"ciphertext-and-tag");
        assert_eq!(blob.header(), &bytes[..11]);
    }

    #[test]
    fn rejects_malformed() {
        let good = sample();
        for len in 0..(8 + 3 + SALT_LEN) {
            assert!(SealedBlob::decode(&good[..len]).is_err(), "length {len}");
        }
        for (index, value) in [(0, b'X'), (4, 2), (5, 0), (6, 0)] {
            let mut bad = good.clone();
            bad[index] = value;
            assert!(SealedBlob::decode(&bad).is_err(), "byte {index}");
        }
        assert!(encode_header(Provider::Tpm, Aead::Aes256GcmHkdfSha512, &vec![0; 256]).is_err());
    }
}
