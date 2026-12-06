use std::sync::Arc;

use enclaveme_core::blob::SealedBlob;
use enclaveme_core::record::KeyRecord;
use enclaveme_core::soft::{self, Seed};
use enclaveme_core::{
    Algorithm, Error, KeyCapabilities, KeyEnclave, KeyInfo, KeyName, KeyPolicy, KeyStore,
    Protection, Provider, Result, SharedSecret,
};
use zeroize::Zeroizing;

const PROVIDER: Provider = Provider::Software;
const SEAL_ROOT: &str = "seal-root";
const CORRUPT: &str = "a stored key record is corrupt";

/// Keys held by ordinary software: no hardware, no isolation.
///
/// Private keys sit unencrypted in the key store and are in this process's
/// memory while in use. Anything that can read the store can copy them. It
/// exists for development, tests, and machines with nothing better, and is
/// never chosen by [`detect`](crate::detect).
pub struct SoftwareEnclave {
    store: Arc<dyn KeyStore>,
}

impl SoftwareEnclave {
    /// A software backend keeping its keys in `store`.
    pub fn new(store: Arc<dyn KeyStore>) -> Self {
        SoftwareEnclave { store }
    }

    fn record(&self, name: &KeyName) -> Result<KeyRecord> {
        let bytes = self.store.get(name)?.ok_or(Error::KeyNotFound)?;
        let record = KeyRecord::decode(&bytes)?;
        if record.provider != PROVIDER {
            return Err(Error::Store(format!(
                "key {name} belongs to another backend ({:?})",
                record.provider
            )));
        }
        Ok(record)
    }

    fn seed(record: &KeyRecord) -> Result<Seed> {
        let seed = record.private.as_slice().try_into();
        Ok(Zeroizing::new(
            seed.map_err(|_| Error::Store(CORRUPT.into()))?,
        ))
    }

    /// The key that seals blobs: random, made on first use, kept in the store.
    fn seal_root(&self, create: bool) -> Result<Zeroizing<[u8; 32]>> {
        let name = KeyName::internal(SEAL_ROOT)?;
        loop {
            if let Some(bytes) = self.store.get(&name)? {
                let root = bytes.as_slice().try_into();
                return Ok(Zeroizing::new(
                    root.map_err(|_| Error::Store(CORRUPT.into()))?,
                ));
            }
            if !create {
                return Err(Error::UnsealFailed);
            }
            match self.store.create(&name, soft::random::<32>()?.as_slice()) {
                // Created, or someone else just did: read it back either way.
                Ok(()) | Err(Error::KeyExists) => {}
                Err(e) => return Err(e),
            }
        }
    }
}

fn info(name: &KeyName, record: KeyRecord) -> KeyInfo {
    KeyInfo {
        name: name.clone(),
        algorithm: record.algorithm,
        protection: record.protection,
        public_key: record.public_key,
    }
}

impl KeyEnclave for SoftwareEnclave {
    fn capabilities(&self) -> KeyCapabilities {
        let mut capabilities = KeyCapabilities::new(PROVIDER);
        capabilities.persistent = true;
        capabilities.sealing = true;
        capabilities
    }

    fn protection_for(&self, algorithm: Algorithm) -> Option<Protection> {
        soft::supports(algorithm).then_some(Protection::Software)
    }

    fn generate(
        &self,
        name: &KeyName,
        algorithm: Algorithm,
        policy: &KeyPolicy,
    ) -> Result<KeyInfo> {
        if policy.user_presence {
            return Err(Error::Unsupported {
                capability: "user presence",
            });
        }
        if let Some(required) = policy.require
            && !Protection::Software.at_least(required)
        {
            return Err(Error::ProtectionUnavailable {
                required,
                available: Protection::Software,
            });
        }
        let seed = soft::random_seed()?;
        let record = KeyRecord {
            algorithm,
            protection: Protection::Software,
            provider: PROVIDER,
            public_key: soft::public_key(algorithm, &seed)?,
            private: Zeroizing::new(seed.to_vec()),
        };
        self.store.create(name, &record.encode()?)?;
        Ok(info(name, record))
    }

    fn load(&self, name: &KeyName) -> Result<KeyInfo> {
        Ok(info(name, self.record(name)?))
    }

    fn delete(&self, name: &KeyName) -> Result<()> {
        if self.store.delete(name)? {
            Ok(())
        } else {
            Err(Error::KeyNotFound)
        }
    }

    fn sign(&self, name: &KeyName, message: &[u8]) -> Result<Vec<u8>> {
        let record = self.record(name)?;
        match record.algorithm {
            Algorithm::Sig(algorithm) => {
                let seed = Self::seed(&record)?;
                soft::sign(algorithm, &seed, message)
            }
            other => Err(Error::AlgorithmMismatch {
                existing: other.name(),
            }),
        }
    }

    fn decapsulate(&self, name: &KeyName, ciphertext: &[u8]) -> Result<SharedSecret> {
        let record = self.record(name)?;
        match record.algorithm {
            Algorithm::Kem(algorithm) => {
                let seed = Self::seed(&record)?;
                soft::decapsulate(algorithm, &seed, ciphertext)
            }
            other => Err(Error::AlgorithmMismatch {
                existing: other.name(),
            }),
        }
    }

    fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let root = self.seal_root(true)?;
        soft::seal(&root, PROVIDER, &[], plaintext, aad)
    }

    fn unseal(&self, blob: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let blob = SealedBlob::decode(blob).map_err(|_| Error::UnsealFailed)?;
        if blob.provider != PROVIDER {
            return Err(Error::UnsealFailed);
        }
        let root = self.seal_root(false)?;
        soft::unseal(&root, &blob, aad)
    }
}
