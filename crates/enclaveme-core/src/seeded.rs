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

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::RefCell;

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

    /// The contexts of the secrets this source holds somewhere other than
    /// the key store, for sources that keep them elsewhere: what
    /// [`rebuild`](Self::rebuild) can be asked about when the store has
    /// been lost.
    ///
    /// Most sources keep nothing elsewhere, and the default says so with
    /// [`Error::Unsupported`].
    fn contexts(&self) -> Result<Vec<Vec<u8>>> {
        Err(Error::Unsupported {
            capability: "rebuilding key records",
        })
    }

    /// Makes again what the key store should hold for the secret with this
    /// context, from what the source holds elsewhere.
    ///
    /// `stored` is what the store holds now, if anything, and may be old
    /// or lost. The source calls `found` with the secret once it has it,
    /// before anything is saved, and `save` with what the store should
    /// hold, each time that changes. A source that finds `stored` is
    /// still right may call neither.
    ///
    /// The default says the source cannot, with [`Error::Unsupported`].
    fn rebuild(
        &self,
        _context: &[u8],
        _stored: Option<&[u8]>,
        _found: &mut dyn FnMut(&Seed) -> Result<()>,
        _save: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<Rebuild> {
        Err(Error::Unsupported {
            capability: "rebuilding key records",
        })
    }
}

/// What [`SeedSource::rebuild`] found for a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Rebuild {
    /// What was stored is right, and is kept.
    Current,
    /// What is stored was made again: it was missing, old, or named
    /// something that could not be used.
    Rebuilt,
    /// The source holds no such secret any more. What is stored for it
    /// names a secret that is gone.
    Gone,
}

/// What [`SeededKeys::rebuild`] did, key by key. The key that seals is
/// listed under its own internal name.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct Rebuilt {
    /// Keys whose records were right already.
    pub current: Vec<KeyName>,
    /// Keys whose records were missing or out of date, and were made
    /// again.
    pub rebuilt: Vec<KeyName>,
    /// Keys whose records were removed: the secret they named is gone.
    pub removed: Vec<KeyName>,
    /// Keys that could not be rebuilt, each with why. Their records are
    /// as they were.
    pub failed: Vec<(KeyName, Error)>,
}

impl Rebuilt {
    /// Whether every key was dealt with.
    pub fn is_complete(&self) -> bool {
        self.failed.is_empty()
    }
}

/// A key enclave over a [`SeedSource`] and a [`KeyStore`].
pub struct SeededKeys<S> {
    source: S,
    store: Arc<dyn KeyStore>,
}

/// What a key's secret is bound to: its algorithm and its name. This is
/// the context a [`SeedSource`] is given for the key, and so the context
/// of a virtual enclave's dealing of it.
pub fn key_context(name: &KeyName, algorithm: Algorithm) -> Vec<u8> {
    let mut context = Vec::with_capacity(6 + name.as_str().len());
    context.extend_from_slice(b"key/");
    context.extend_from_slice(&algorithm.id().to_be_bytes());
    context.extend_from_slice(name.as_str().as_bytes());
    context
}

/// The context of the secret that seals.
pub const SEAL_CONTEXT: &[u8] = b"seal";

/// The record name and algorithm a context is for, if it is one this
/// type makes: a key's, or the one that seals, which has no algorithm.
fn named(context: &[u8]) -> Option<(KeyName, Option<Algorithm>)> {
    if context == SEAL_CONTEXT {
        return Some((KeyName::internal(SEAL_ROOT).ok()?, None));
    }
    let rest = context.strip_prefix(b"key/")?;
    let (algorithm, name) = rest.split_first_chunk::<2>()?;
    let algorithm = Algorithm::from_id(u16::from_be_bytes(*algorithm))?;
    let name = KeyName::from_stored(core::str::from_utf8(name).ok()?).ok()?;
    // Only a context this type would have made for that name.
    (key_context(&name, algorithm) == context).then_some((name, Some(algorithm)))
}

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

    /// Makes the records of the source's secrets again from what the source
    /// holds elsewhere ([`SeedSource::rebuild`]), such as the shares a
    /// group's members hold: after the store was lost, or put back from an
    /// old copy.
    ///
    /// Every secret the source holds is looked at, and every record in the
    /// store that is the source's. A record that is missing is made; one
    /// that is out of date is replaced; one whose secret is gone is
    /// removed. A record whose public key is not that of the secret the
    /// source holds under its name is left as it is, and listed as failed.
    ///
    /// One key that fails does not stop the rest. Running it again is
    /// harmless, and finds nothing to do once everything is current.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] if the source keeps nothing elsewhere, and
    /// otherwise whatever listing the source's secrets or the store fails
    /// with. What happened to each key is in the [`Rebuilt`].
    pub fn rebuild(&self) -> Result<Rebuilt> {
        let mut contexts: BTreeSet<Vec<u8>> = self.source.contexts()?.into_iter().collect();
        let seal_root = KeyName::internal(SEAL_ROOT)?;
        for name in self.store.list()? {
            if name == seal_root {
                contexts.insert(SEAL_CONTEXT.to_vec());
            } else if let Some(bytes) = self.store.get(&name)?
                && let Ok(record) = KeyRecord::decode(&bytes)
                && record.provider == self.source.provider()
            {
                contexts.insert(key_context(&name, record.algorithm));
            }
        }

        let mut done = Rebuilt::default();
        for context in contexts {
            // A context of somebody else's making is not a record of ours.
            let Some((name, algorithm)) = named(&context) else {
                continue;
            };
            match self.rebuild_one(&name, algorithm, &context) {
                Ok(Rebuild::Current) => done.current.push(name),
                Ok(Rebuild::Rebuilt) => done.rebuilt.push(name),
                Ok(Rebuild::Gone) => done.removed.push(name),
                Err(error) => done.failed.push((name, error)),
            }
        }
        Ok(done)
    }

    /// [`rebuild`](Self::rebuild) for one record.
    fn rebuild_one(
        &self,
        name: &KeyName,
        algorithm: Option<Algorithm>,
        context: &[u8],
    ) -> Result<Rebuild> {
        let bytes = self.store.get(name)?;
        // What is stored now, if it is ours: the key's record, and what
        // the source keeps for the secret.
        let (record, private) = match (algorithm, &bytes) {
            (_, None) => (None, None),
            (None, Some(bytes)) => (None, Some(bytes.clone())),
            (Some(_), Some(bytes)) => match KeyRecord::decode(bytes) {
                Ok(record)
                    if record.provider == self.source.provider()
                        && Some(record.algorithm) == algorithm =>
                {
                    let private = record.private.clone();
                    (Some(record), Some(private))
                }
                _ => {
                    return Err(Error::Store(format!(
                        "the record of {name} is another backend's or another algorithm's"
                    )));
                }
            },
        };

        let public_key = RefCell::new(record.as_ref().map(|record| record.public_key.clone()));
        let mut found = |seed: &Seed| {
            let Some(algorithm) = algorithm else {
                return Ok(());
            };
            let public = soft::public_key(algorithm, seed)?;
            let mut known = public_key.borrow_mut();
            match &*known {
                Some(known) if *known != public => Err(Error::Store(format!(
                    "the secret held for {name} is not that of its record's public key"
                ))),
                _ => {
                    *known = Some(public);
                    Ok(())
                }
            }
        };
        let mut exists = bytes.is_some();
        let mut save = |stored: &[u8]| {
            let bytes = match algorithm {
                None => Zeroizing::new(stored.to_vec()),
                Some(algorithm) => KeyRecord {
                    algorithm,
                    protection: self.source.protection(),
                    provider: self.source.provider(),
                    // `found` is called before anything is saved, unless
                    // there was a record to begin with.
                    public_key: public_key.borrow().clone().ok_or(Error::InvalidInput(
                        "a source saved a record before it found the secret",
                    ))?,
                    private: Zeroizing::new(stored.to_vec()),
                }
                .encode()?,
            };
            if exists {
                self.store.replace(name, &bytes)
            } else {
                self.store.create(name, &bytes)?;
                exists = true;
                Ok(())
            }
        };
        let outcome = self.source.rebuild(
            context,
            private.as_deref().map(|p| &p[..]),
            &mut found,
            &mut save,
        )?;
        if outcome == Rebuild::Gone && exists {
            self.store.delete(name)?;
        }
        Ok(outcome)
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
