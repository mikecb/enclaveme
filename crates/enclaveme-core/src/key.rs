use alloc::vec::Vec;
use core::fmt;

use zeroize::Zeroizing;

use crate::{Algorithm, KeyName, Protection, Result};

/// Which kind of provider holds a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Provider {
    /// The opt-in software backend (development and CI only).
    Software,
    /// TPM 2.0.
    Tpm,
    /// Apple Secure Enclave.
    AppleSecureEnclave,
    /// Windows CNG platform provider.
    WindowsCng,
    /// Android Keystore.
    AndroidKeystore,
    /// Keys held in the memory of the compute enclave this process runs in.
    ComputeTee,
    /// The key agent running in a separate compute enclave.
    KeyAgent,
    /// Reserved: keys held by a group of machines. Nothing makes such
    /// keys at present.
    VirtualEnclave,
}

impl Provider {
    pub(crate) const fn id(self) -> u8 {
        match self {
            Provider::Software => 1,
            Provider::Tpm => 2,
            Provider::AppleSecureEnclave => 3,
            Provider::WindowsCng => 4,
            Provider::AndroidKeystore => 5,
            Provider::ComputeTee => 6,
            Provider::KeyAgent => 7,
            Provider::VirtualEnclave => 8,
        }
    }

    pub(crate) const fn from_id(id: u8) -> Option<Self> {
        Some(match id {
            1 => Provider::Software,
            2 => Provider::Tpm,
            3 => Provider::AppleSecureEnclave,
            4 => Provider::WindowsCng,
            5 => Provider::AndroidKeystore,
            6 => Provider::ComputeTee,
            7 => Provider::KeyAgent,
            8 => Provider::VirtualEnclave,
            _ => return None,
        })
    }
}

/// What a provider can do, independent of any particular key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyCapabilities {
    /// Which kind of provider this is.
    pub provider: Provider,
    /// Whether keys survive a restart of the process or machine.
    pub persistent: bool,
    /// Whether [`KeyEnclave::seal`] is available.
    pub sealing: bool,
    /// Whether a key can be gated on user presence (biometrics, PIN).
    pub user_presence: bool,
}

impl KeyCapabilities {
    /// Capabilities of `provider` with everything else switched off.
    pub const fn new(provider: Provider) -> Self {
        KeyCapabilities {
            provider,
            persistent: false,
            sealing: false,
            user_presence: false,
        }
    }
}

/// Requirements a caller places on a key when it is created.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyPolicy {
    /// Refuse to create the key unless it gets at least this protection.
    pub require: Option<Protection>,
    /// Gate every use of the key on user presence.
    pub user_presence: bool,
}

impl KeyPolicy {
    /// No requirements.
    pub const fn new() -> Self {
        KeyPolicy {
            require: None,
            user_presence: false,
        }
    }

    /// Require at least this protection.
    pub const fn require(mut self, minimum: Protection) -> Self {
        self.require = Some(minimum);
        self
    }

    /// Gate every use of the key on user presence.
    pub const fn user_presence(mut self, required: bool) -> Self {
        self.user_presence = required;
        self
    }
}

/// The public facts about a stored key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyInfo {
    /// The key's name.
    pub name: KeyName,
    /// Its algorithm.
    pub algorithm: Algorithm,
    /// How its private part is protected.
    pub protection: Protection,
    /// The encoded public key.
    pub public_key: Vec<u8>,
}

/// A 32-byte shared secret produced by a KEM. Zeroized when dropped.
#[derive(Clone)]
pub struct SharedSecret(Zeroizing<[u8; 32]>);

impl SharedSecret {
    /// Wraps raw secret bytes.
    pub fn new(bytes: [u8; 32]) -> Self {
        SharedSecret(Zeroizing::new(bytes))
    }

    /// The secret bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSecret(..)")
    }
}

/// Something that holds or wraps keys on behalf of the calling process.
///
/// Keys are addressed by name. Implementations are responsible for storing
/// whatever they need to find a key again.
pub trait KeyEnclave: Send + Sync {
    /// What this provider can do.
    fn capabilities(&self) -> KeyCapabilities;

    /// The protection a new key of `algorithm` would get, or `None` if this
    /// provider cannot hold keys of that algorithm at all.
    fn protection_for(&self, algorithm: Algorithm) -> Option<Protection>;

    /// Creates a new key. Fails with [`crate::Error::KeyExists`] if the name
    /// is taken.
    fn generate(&self, name: &KeyName, algorithm: Algorithm, policy: &KeyPolicy)
    -> Result<KeyInfo>;

    /// Looks up an existing key. Fails with [`crate::Error::KeyNotFound`].
    fn load(&self, name: &KeyName) -> Result<KeyInfo>;

    /// Deletes a key. Fails with [`crate::Error::KeyNotFound`].
    fn delete(&self, name: &KeyName) -> Result<()>;

    /// Signs `message` with the named signing key.
    fn sign(&self, name: &KeyName, message: &[u8]) -> Result<Vec<u8>>;

    /// Recovers the shared secret from a KEM ciphertext.
    fn decapsulate(&self, name: &KeyName, ciphertext: &[u8]) -> Result<SharedSecret>;

    /// Encrypts `plaintext` so that only this provider, on this machine, can
    /// open it. `aad` is authenticated but not stored; the same value must be
    /// given to [`KeyEnclave::unseal`].
    fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>>;

    /// Opens a blob produced by [`KeyEnclave::seal`].
    fn unseal(&self, blob: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
}
