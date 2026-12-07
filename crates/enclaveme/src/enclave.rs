use std::sync::Arc;

use enclaveme_core::{
    Algorithm, ComputeEnclave, Error, KemAlgorithm, KeyCapabilities, KeyEnclave, KeyInfo, KeyName,
    KeyPolicy, KeyStore, Protection, Result, SigAlgorithm,
};
use zeroize::Zeroizing;

use crate::{KemKey, SigningKey};

/// Preferred algorithm for a new signing key: the first one the enclave
/// supports.
const DEFAULT_SIG: &[SigAlgorithm] = &[SigAlgorithm::MlDsa87];

/// Preferred algorithm for a new KEM key: the first one the enclave supports.
const DEFAULT_KEM: &[KemAlgorithm] = &[KemAlgorithm::HybridP384MlKem1024, KemAlgorithm::MlKem1024];

/// The enclave this process can use: somewhere to keep keys and, when the
/// process itself runs inside a TEE, the means to prove it.
#[derive(Clone)]
pub struct Enclave {
    keys: Arc<dyn KeyEnclave>,
    compute: Option<Arc<dyn ComputeEnclave>>,
    /// Where this application keeps records on this machine, if the
    /// enclave was made with somewhere to keep them.
    #[cfg_attr(not(feature = "mpc"), allow(dead_code))]
    store: Option<Arc<dyn KeyStore>>,
}

impl Enclave {
    /// Wraps a key backend and, optionally, the TEE the process runs in.
    /// [`detect`](crate::detect) does this for you.
    pub fn from_parts(keys: Arc<dyn KeyEnclave>, compute: Option<Arc<dyn ComputeEnclave>>) -> Self {
        Enclave {
            keys,
            compute,
            store: None,
        }
    }

    /// Says where this application's records are kept on this machine.
    // Used by the backends that keep records, where there is one.
    #[cfg_attr(not(any(feature = "software", target_os = "linux")), allow(dead_code))]
    pub(crate) fn with_store(mut self, store: Option<Arc<dyn KeyStore>>) -> Self {
        self.store = store;
        self
    }

    /// What holds this enclave's keys.
    #[cfg(feature = "mpc")]
    pub(crate) fn keys(&self) -> &Arc<dyn KeyEnclave> {
        &self.keys
    }

    /// The TEE this process runs in, if any, to share.
    #[cfg(feature = "mpc")]
    pub(crate) fn tee(&self) -> Option<&Arc<dyn ComputeEnclave>> {
        self.compute.as_ref()
    }

    /// Where this application's records are kept on this machine.
    #[cfg(feature = "mpc")]
    pub(crate) fn store(&self) -> Option<&Arc<dyn KeyStore>> {
        self.store.as_ref()
    }

    /// The signing key called `name`, created if it does not exist yet. New
    /// keys are ML-DSA-87.
    pub fn signing_key(&self, name: &str) -> Result<SigningKey> {
        self.build_signing_key(name).open()
    }

    /// Like [`signing_key`](Self::signing_key), with options.
    pub fn build_signing_key<'a>(&'a self, name: &'a str) -> SigningKeyBuilder<'a> {
        SigningKeyBuilder {
            enclave: self,
            name,
            algorithm: None,
            policy: KeyPolicy::new(),
        }
    }

    /// The key-encapsulation key called `name`, created if it does not exist
    /// yet. New keys are the hybrid of P-384 and ML-KEM-1024 where the
    /// enclave can hold one, otherwise ML-KEM-1024.
    pub fn kem_key(&self, name: &str) -> Result<KemKey> {
        self.build_kem_key(name).open()
    }

    /// Like [`kem_key`](Self::kem_key), with options.
    pub fn build_kem_key<'a>(&'a self, name: &'a str) -> KemKeyBuilder<'a> {
        KemKeyBuilder {
            enclave: self,
            name,
            algorithm: None,
            policy: KeyPolicy::new(),
        }
    }

    /// Destroys the key called `name`. Fails with [`Error::KeyNotFound`] if
    /// there is none.
    pub fn delete_key(&self, name: &str) -> Result<()> {
        self.keys.delete(&KeyName::new(name)?)
    }

    /// Encrypts `plaintext` so that only this enclave can recover it.
    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.keys.seal(plaintext, &[])
    }

    /// Like [`seal`](Self::seal), also binding `aad`: data that is not
    /// encrypted but must be presented unchanged to unseal.
    pub fn seal_with_aad(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        self.keys.seal(plaintext, aad)
    }

    /// Recovers what [`seal`](Self::seal) encrypted. Fails with
    /// [`Error::UnsealFailed`] for a blob this enclave did not make or that
    /// has been altered.
    pub fn unseal(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.keys.unseal(blob, &[])
    }

    /// Recovers what [`seal_with_aad`](Self::seal_with_aad) encrypted.
    pub fn unseal_with_aad(&self, blob: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.keys.unseal(blob, aad)
    }

    /// The TEE this process is running inside, if any.
    pub fn compute(&self) -> Option<&dyn ComputeEnclave> {
        self.compute.as_deref()
    }

    /// What holds the keys and what it can do.
    pub fn capabilities(&self) -> KeyCapabilities {
        self.keys.capabilities()
    }

    /// How a new key of `algorithm` would be protected, or `None` if the
    /// enclave cannot hold one.
    pub fn protection_for(&self, algorithm: impl Into<Algorithm>) -> Option<Protection> {
        self.keys.protection_for(algorithm.into())
    }

    /// Loads the key called `name`, or creates it.
    ///
    /// An existing key is returned whatever its algorithm when the caller did
    /// not ask for one, so a change of default never orphans a key.
    fn open(
        &self,
        name: &str,
        requested: Option<Algorithm>,
        defaults: &[Algorithm],
        policy: KeyPolicy,
    ) -> Result<KeyInfo> {
        let name = KeyName::new(name)?;
        let info = match self.keys.load(&name) {
            Err(Error::KeyNotFound) => {
                let algorithm = requested
                    .or_else(|| {
                        defaults
                            .iter()
                            .copied()
                            .find(|a| self.keys.protection_for(*a).is_some())
                    })
                    .ok_or(Error::Unsupported {
                        capability: "keys of this kind",
                    })?;
                let available = self
                    .keys
                    .protection_for(algorithm)
                    .ok_or(Error::Unsupported {
                        capability: algorithm.name(),
                    })?;
                check_protection(&policy, available)?;
                match self.keys.generate(&name, algorithm, &policy) {
                    // Another thread or process created it first.
                    Err(Error::KeyExists) => self.keys.load(&name)?,
                    other => other?,
                }
            }
            other => other?,
        };
        if requested.is_some_and(|algorithm| algorithm != info.algorithm) {
            return Err(Error::AlgorithmMismatch {
                existing: info.algorithm.name(),
            });
        }
        check_protection(&policy, info.protection)?;
        Ok(info)
    }
}

fn check_protection(policy: &KeyPolicy, available: Protection) -> Result<()> {
    match policy.require {
        Some(required) if !available.at_least(required) => Err(Error::ProtectionUnavailable {
            required,
            available,
        }),
        _ => Ok(()),
    }
}

macro_rules! builder {
    ($builder:ident, $key:ident, $algorithm:ident, $variant:ident, $defaults:ident, $what:literal) => {
        #[doc = concat!("Options for opening ", $what, ". Made by [`Enclave`].")]
        #[must_use = "call .open() to get the key"]
        pub struct $builder<'a> {
            enclave: &'a Enclave,
            name: &'a str,
            algorithm: Option<$algorithm>,
            policy: KeyPolicy,
        }

        impl $builder<'_> {
            /// Asks for a specific algorithm. Opening fails with
            /// [`Error::AlgorithmMismatch`] if the key already exists with a
            /// different one.
            pub fn algorithm(mut self, algorithm: $algorithm) -> Self {
                self.algorithm = Some(algorithm);
                self
            }

            /// Refuses, with [`Error::ProtectionUnavailable`], a key
            /// protected less well than `minimum`.
            pub fn require(mut self, minimum: Protection) -> Self {
                self.policy = self.policy.require(minimum);
                self
            }

            /// For a new key: require the user to be present (biometric,
            /// PIN or touch) each time it is used.
            pub fn user_presence(mut self, required: bool) -> Self {
                self.policy = self.policy.user_presence(required);
                self
            }

            /// Loads the key, or creates it if it does not exist yet.
            pub fn open(self) -> Result<$key> {
                let defaults: Vec<Algorithm> =
                    $defaults.iter().map(|a| Algorithm::from(*a)).collect();
                let info = self.enclave.open(
                    self.name,
                    self.algorithm.map(Algorithm::from),
                    &defaults,
                    self.policy,
                )?;
                match info.algorithm {
                    Algorithm::$variant(algorithm) => {
                        Ok($key::new(self.enclave.keys.clone(), info, algorithm))
                    }
                    other => Err(Error::AlgorithmMismatch {
                        existing: other.name(),
                    }),
                }
            }
        }
    };
}

builder!(
    SigningKeyBuilder,
    SigningKey,
    SigAlgorithm,
    Sig,
    DEFAULT_SIG,
    "a signing key"
);
builder!(
    KemKeyBuilder,
    KemKey,
    KemAlgorithm,
    Kem,
    DEFAULT_KEM,
    "a key-encapsulation key"
);
