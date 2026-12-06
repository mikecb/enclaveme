use std::fmt;
use std::sync::Arc;

use enclaveme_core::{
    KemAlgorithm, KeyEnclave, KeyInfo, Protection, Result, SharedSecret, SigAlgorithm, soft,
};
use sha2::{Digest as _, Sha512};

/// A private signing key held by an enclave.
#[derive(Clone)]
pub struct SigningKey {
    keys: Arc<dyn KeyEnclave>,
    info: KeyInfo,
    algorithm: SigAlgorithm,
}

impl SigningKey {
    pub(crate) fn new(keys: Arc<dyn KeyEnclave>, info: KeyInfo, algorithm: SigAlgorithm) -> Self {
        SigningKey {
            keys,
            info,
            algorithm,
        }
    }

    /// The name the key is stored under.
    pub fn name(&self) -> &str {
        self.info.name.as_str()
    }

    /// The key's algorithm.
    pub fn algorithm(&self) -> SigAlgorithm {
        self.algorithm
    }

    /// How the private key is protected.
    pub fn protection(&self) -> Protection {
        self.info.protection
    }

    /// The public half, for whoever verifies the signatures.
    pub fn public_key(&self) -> VerifyingKey {
        VerifyingKey::new(self.algorithm, self.info.public_key.clone())
    }

    /// Signs `message`.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.keys.sign(&self.info.name, message)
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("name", &self.name())
            .field("algorithm", &self.algorithm)
            .field("protection", &self.info.protection)
            .finish_non_exhaustive()
    }
}

/// A private key-encapsulation key held by an enclave.
#[derive(Clone)]
pub struct KemKey {
    keys: Arc<dyn KeyEnclave>,
    info: KeyInfo,
    algorithm: KemAlgorithm,
}

impl KemKey {
    pub(crate) fn new(keys: Arc<dyn KeyEnclave>, info: KeyInfo, algorithm: KemAlgorithm) -> Self {
        KemKey {
            keys,
            info,
            algorithm,
        }
    }

    /// The name the key is stored under.
    pub fn name(&self) -> &str {
        self.info.name.as_str()
    }

    /// The key's algorithm.
    pub fn algorithm(&self) -> KemAlgorithm {
        self.algorithm
    }

    /// How the private key is protected.
    pub fn protection(&self) -> Protection {
        self.info.protection
    }

    /// The public half, for whoever sends to this key.
    pub fn public_key(&self) -> EncapsulationKey {
        EncapsulationKey::new(self.algorithm, self.info.public_key.clone())
    }

    /// Recovers the shared secret from a ciphertext made by
    /// [`EncapsulationKey::encapsulate`].
    ///
    /// A ciphertext of the right length that was made for another key, or
    /// altered on the way, does not fail: it gives a secret the sender does
    /// not have. Whatever the secret is used for next is what detects that.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret> {
        self.keys.decapsulate(&self.info.name, ciphertext)
    }
}

impl fmt::Debug for KemKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KemKey")
            .field("name", &self.name())
            .field("algorithm", &self.algorithm)
            .field("protection", &self.info.protection)
            .finish_non_exhaustive()
    }
}

fn digest(bytes: &[u8]) -> [u8; 64] {
    Sha512::digest(bytes).into()
}

/// A public signature-verification key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifyingKey {
    algorithm: SigAlgorithm,
    bytes: Vec<u8>,
}

impl VerifyingKey {
    /// A key received from elsewhere, in the algorithm's standard encoding.
    /// The bytes are checked when the key is used.
    pub fn new(algorithm: SigAlgorithm, bytes: impl Into<Vec<u8>>) -> Self {
        VerifyingKey {
            algorithm,
            bytes: bytes.into(),
        }
    }

    /// The key's algorithm.
    pub fn algorithm(&self) -> SigAlgorithm {
        self.algorithm
    }

    /// The key in the algorithm's standard encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// SHA-512 of the encoded key: the right size to bind the key into an
    /// attestation report.
    pub fn digest(&self) -> [u8; 64] {
        digest(&self.bytes)
    }

    /// Checks `signature` over `message`. Fails with
    /// [`Error::VerificationFailed`](crate::Error::VerificationFailed).
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        soft::verify(self.algorithm, &self.bytes, message, signature)
    }
}

/// A public key-encapsulation key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EncapsulationKey {
    algorithm: KemAlgorithm,
    bytes: Vec<u8>,
}

impl EncapsulationKey {
    /// A key received from elsewhere, in the algorithm's standard encoding.
    /// The bytes are checked when the key is used.
    pub fn new(algorithm: KemAlgorithm, bytes: impl Into<Vec<u8>>) -> Self {
        EncapsulationKey {
            algorithm,
            bytes: bytes.into(),
        }
    }

    /// The key's algorithm.
    pub fn algorithm(&self) -> KemAlgorithm {
        self.algorithm
    }

    /// The key in the algorithm's standard encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// SHA-512 of the encoded key: the right size to bind the key into an
    /// attestation report.
    pub fn digest(&self) -> [u8; 64] {
        digest(&self.bytes)
    }

    /// Makes a fresh shared secret for the holder of the private key.
    /// Returns the ciphertext to send them, and the secret.
    pub fn encapsulate(&self) -> Result<(Vec<u8>, SharedSecret)> {
        soft::encapsulate(self.algorithm, &self.bytes)
    }
}
