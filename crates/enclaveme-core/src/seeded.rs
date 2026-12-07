//! A [`KeyEnclave`] for backends whose keys are 32-byte seeds.
//!
//! Most backends cannot run ML-DSA or ML-KEM inside their hardware. What they
//! can do is protect a small secret: derive it from a hardware key, seal it,
//! or hold it in memory that is itself protected. [`SeededKeys`] turns any
//! such [`SeedSource`] into a full key enclave: it keeps the records, expands
//! each seed into the key the algorithm needs ([`crate::soft`]), and does the
//! signing, decapsulation and sealing in this process.
//!
//! The private key is therefore in process memory while it is used. How the
//! seed is protected the rest of the time is the source's business, and is
//! what [`SeedSource::protection`] reports.

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;

use zeroize::Zeroizing;

use crate::blob::SealedBlob;
use crate::record::KeyRecord;
use crate::soft::{self, Seed};
use crate::{
    Algorithm, Error, KeyCapabilities, KeyEnclave, KeyInfo, KeyName, KeyPolicy, KeyStore,
    Protection, Provider, Result, SharedSecret,
};

const SEAL_ROOT: &str = "seal-root";

/// What a secret is wanted for: the one operation about to be done with it.
///
/// A source that has the secret to hand ignores this. One that has to ask
/// others for it, as a group's combiner asks the members for their shares,
/// tells them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Use<'a> {
    /// Signing this message.
    Sign(&'a [u8]),
    /// Decapsulating this ciphertext.
    Decapsulate(&'a [u8]),
    /// Sealing data. What is sealed is not said.
    Seal,
    /// Unsealing this blob.
    Unseal(&'a [u8]),
}

/// Something that can make 32-byte secrets and produce them again later.
pub trait SeedSource: Send + Sync {
    /// What this is.
    fn provider(&self) -> Provider;

    /// How a secret is protected while it is not in use.
    fn protection(&self) -> Protection;

    /// Makes a new secret bound to `context`.
    ///
    /// Returns the bytes to keep in the key store and the secret itself.
    /// What the stored bytes are is up to the source: the secret, a sealed
    /// copy of it, or only what is needed to derive it again.
    fn create(&self, context: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Seed)>;

    /// Produces a secret again from the bytes [`create`](Self::create)
    /// returned for the same `context`, for the one use `wanted`.
    fn recover(&self, context: &[u8], stored: &[u8], wanted: Use<'_>) -> Result<Seed>;

    /// Destroys whatever this source keeps elsewhere for a secret, given
    /// what [`create`](Self::create) returned for it. Called when a key is
    /// deleted, and when a new secret turns out not to be needed.
    ///
    /// Most sources keep nothing but the stored bytes and have nothing to
    /// do, which is the default.
    fn forget(&self, _context: &[u8], _stored: &[u8]) -> Result<()> {
        Ok(())
    }

    /// Protects a secret afresh, for sources that can: the secret stays the
    /// same and what is kept for it changes.
    ///
    /// `stored` is what the key store holds for the secret now. The source
    /// calls `save` with what the store should hold instead, each time that
    /// changes, which may be more than once. When `save` returns, the new
    /// bytes have taken the place of the old.
    ///
    /// Most sources have nothing to renew, and the default says so with
    /// [`Error::Unsupported`].
    fn renew(
        &self,
        _context: &[u8],
        _stored: &[u8],
        _save: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        Err(Error::Unsupported {
            capability: "renewing how a key is protected",
        })
    }
}

/// A key enclave over a [`SeedSource`] and a [`KeyStore`].
pub struct SeededKeys<S> {
    source: S,
    store: Arc<dyn KeyStore>,
}

/// What a key's secret is bound to: its algorithm and its name.
fn key_context(name: &KeyName, algorithm: Algorithm) -> Vec<u8> {
    let mut context = Vec::with_capacity(6 + name.as_str().len());
    context.extend_from_slice(b"key/");
    context.extend_from_slice(&algorithm.id().to_be_bytes());
    context.extend_from_slice(name.as_str().as_bytes());
    context
}

const SEAL_CONTEXT: &[u8] = b"seal";

impl<S: SeedSource> SeededKeys<S> {
    /// A key enclave taking its secrets from `source` and keeping its records
    /// in `store`.
    pub fn new(source: S, store: Arc<dyn KeyStore>) -> Self {
        SeededKeys { source, store }
    }

    /// The seed source.
    pub fn source(&self) -> &S {
        &self.source
    }

    /// Has the source protect every secret afresh
    /// ([`SeedSource::renew`]): each key's, and the one that seals. The
    /// keys stay the same.
    ///
    /// Records in the store that are not this source's are left alone.
    /// Stops at the first secret that cannot be renewed; calling it again
    /// carries on. A record that the source cannot work from
    /// ([`Error::Store`]) does not stop the rest: the others are renewed,
    /// and the first such error is returned at the end.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] if there is a secret and the source cannot
    /// renew it, and otherwise whatever the source or the store fails
    /// with.
    pub fn renew(&self) -> Result<()> {
        let seal_root = KeyName::internal(SEAL_ROOT)?;
        let mut unusable = None;
        for name in self.store.list()? {
            let Some(bytes) = self.store.get(&name)? else {
                continue;
            };
            let renewed = if name == seal_root {
                self.source.renew(SEAL_CONTEXT, &bytes, &mut |stored| {
                    self.store.replace(&name, stored)
                })
            } else {
                let mut record = match KeyRecord::decode(&bytes) {
                    Ok(record) if record.provider == self.source.provider() => record,
                    _ => continue,
                };
                let context = key_context(&name, record.algorithm);
                let private = core::mem::take(&mut record.private);
                self.source.renew(&context, &private, &mut |stored| {
                    record.private = Zeroizing::new(stored.to_vec());
                    self.store.replace(&name, &record.encode()?)
                })
            };
            match renewed {
                Err(error @ Error::Store(_)) => {
                    unusable.get_or_insert(error);
                }
                other => other?,
            }
        }
        unusable.map_or(Ok(()), Err)
    }

    fn record(&self, name: &KeyName) -> Result<KeyRecord> {
        let bytes = self.store.get(name)?.ok_or(Error::KeyNotFound)?;
        let record = KeyRecord::decode(&bytes)?;
        if record.provider != self.source.provider() {
            return Err(Error::Store(format!(
                "key {name} belongs to another backend ({:?})",
                record.provider
            )));
        }
        Ok(record)
    }

    fn seed(&self, name: &KeyName, record: &KeyRecord, wanted: Use<'_>) -> Result<Seed> {
        let context = key_context(name, record.algorithm);
        self.source.recover(&context, &record.private, wanted)
    }

    /// Drops a secret that was made and will not be used. There is nothing
    /// to do about a failure: the secret was never anyone's key.
    fn discard(&self, context: &[u8], stored: &[u8]) {
        let _ = self.source.forget(context, stored);
    }

    /// The key that seals blobs, made the first time something is sealed.
    fn seal_root(&self, wanted: Use<'_>) -> Result<Seed> {
        let name = KeyName::internal(SEAL_ROOT)?;
        loop {
            if let Some(stored) = self.store.get(&name)? {
                return self.source.recover(SEAL_CONTEXT, &stored, wanted);
            }
            if wanted != Use::Seal {
                // Nothing was ever sealed here, so nothing can be unsealed.
                return Err(Error::UnsealFailed);
            }
            let (stored, _) = self.source.create(SEAL_CONTEXT)?;
            match self.store.create(&name, &stored) {
                Ok(()) => {}
                // Someone else just made one: drop ours and read theirs.
                Err(Error::KeyExists) => self.discard(SEAL_CONTEXT, &stored),
                Err(e) => {
                    self.discard(SEAL_CONTEXT, &stored);
                    return Err(e);
                }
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

impl<S: SeedSource> KeyEnclave for SeededKeys<S> {
    fn capabilities(&self) -> KeyCapabilities {
        let mut capabilities = KeyCapabilities::new(self.source.provider());
        capabilities.persistent = self.store.persistent();
        capabilities.sealing = true;
        capabilities
    }

    fn protection_for(&self, algorithm: Algorithm) -> Option<Protection> {
        soft::supports(algorithm).then_some(self.source.protection())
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
        if !soft::supports(algorithm) {
            return Err(Error::Unsupported {
                capability: algorithm.name(),
            });
        }
        let protection = self.source.protection();
        if let Some(required) = policy.require
            && !protection.at_least(required)
        {
            return Err(Error::ProtectionUnavailable {
                required,
                available: protection,
            });
        }
        // Making a secret can be costly, so look before making one that
        // would only be thrown away. The store still decides races.
        if self.store.get(name)?.is_some() {
            return Err(Error::KeyExists);
        }
        let context = key_context(name, algorithm);
        let (private, seed) = self.source.create(&context)?;
        let made = soft::public_key(algorithm, &seed).and_then(|public_key| {
            let record = KeyRecord {
                algorithm,
                protection,
                provider: self.source.provider(),
                public_key,
                private: private.clone(),
            };
            self.store.create(name, &record.encode()?)?;
            Ok(record)
        });
        if made.is_err() {
            self.discard(&context, &private);
        }
        Ok(info(name, made?))
    }

    fn load(&self, name: &KeyName) -> Result<KeyInfo> {
        Ok(info(name, self.record(name)?))
    }

    fn delete(&self, name: &KeyName) -> Result<()> {
        match self.record(name) {
            Ok(record) => self
                .source
                .forget(&key_context(name, record.algorithm), &record.private)?,
            Err(Error::KeyNotFound) => return Err(Error::KeyNotFound),
            // Unreadable, or another backend's: nothing of this source's
            // to forget, and the caller still wants the record gone.
            Err(_) => {}
        }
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
                let seed = self.seed(name, &record, Use::Sign(message))?;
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
                let seed = self.seed(name, &record, Use::Decapsulate(ciphertext))?;
                soft::decapsulate(algorithm, &seed, ciphertext)
            }
            other => Err(Error::AlgorithmMismatch {
                existing: other.name(),
            }),
        }
    }

    fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let root = self.seal_root(Use::Seal)?;
        soft::seal(&root, self.source.provider(), &[], plaintext, aad)
    }

    fn unseal(&self, blob: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let wanted = Use::Unseal(blob);
        let blob = SealedBlob::decode(blob).map_err(|_| Error::UnsealFailed)?;
        if blob.provider != self.source.provider() {
            return Err(Error::UnsealFailed);
        }
        let root = self.seal_root(wanted)?;
        soft::unseal(&root, &blob, aad)
    }
}
