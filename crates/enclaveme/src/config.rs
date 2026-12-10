use std::path::PathBuf;
use std::sync::Arc;

use enclaveme_core::{ComputeEnclave, Error, KeyName, KeyStore, Result};
use zeroize::Zeroizing;

use crate::Enclave;
use crate::store::FileStore;

/// Settings for finding an enclave. Everything has a default.
///
/// ```no_run
/// # fn main() -> enclaveme::Result<()> {
/// let enclave = enclaveme::Config::new().app_id("my-app").detect()?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Default)]
pub struct Config {
    app_id: Option<String>,
    dir: Option<PathBuf>,
    store: Option<Arc<dyn KeyStore>>,
    app_secret: Option<Arc<Zeroizing<Vec<u8>>>>,
}

impl Config {
    /// The defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// The application's name, which keeps its keys apart from those of other
    /// applications that use this library. Same rules as a key name.
    ///
    /// The default is the name of the running executable, so set this if the
    /// executable might ever be renamed.
    pub fn app_id(mut self, id: &str) -> Self {
        self.app_id = Some(id.to_owned());
        self
    }

    /// Keeps keys in this directory instead of the default one for the
    /// operating system. The application id is not used.
    pub fn store_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.dir = Some(dir.into());
        self
    }

    /// Keeps keys in a store of the caller's own instead of in files.
    pub fn store(mut self, store: impl KeyStore + 'static) -> Self {
        self.store = Some(Arc::new(store));
        self
    }

    /// A secret of the application's own to mix into every key it creates,
    /// so that a key's record and the hardware are not enough to use the key
    /// without it. Use it where other local processes can reach the same
    /// hardware, as any process with TPM access can. It has to be
    /// high-entropy and at least 32 bytes: a secret the service manager
    /// hands the application (a systemd credential, say), not a PIN.
    ///
    /// Only the TPM backend uses one today. Rather than leave it out
    /// silently, [`detect`](Self::detect) fails with [`Error::Unsupported`]
    /// if it finds an enclave that cannot use it, as [`tee`](Self::tee) and
    /// `software` always do. It fails with [`Error::InvalidInput`] if the
    /// secret is too short.
    pub fn app_secret(mut self, secret: &[u8]) -> Self {
        self.app_secret = Some(Arc::new(Zeroizing::new(secret.to_vec())));
        self
    }

    /// Finds the best enclave available to this process.
    ///
    /// Fails with [`Error::NoEnclave`] if there is none. It never falls back
    /// to software. Today it looks, on Linux, for:
    ///
    /// 1. A confidential VM the process runs in (SEV-SNP or TDX). Keys are
    ///    then used in the VM's protected memory. Where the VM can derive
    ///    keys from the hardware's key for it, as an SEV-SNP VM can, they
    ///    are derived from it and their records kept in the store, so they
    ///    outlast the process ([`Config::tee`]). Otherwise, as in TDX, they
    ///    are **not stored** and last as long as the process. A TPM is
    ///    deliberately not used for keys there, because a confidential
    ///    VM's TPM is usually run by the host the VM is protected from.
    /// 2. Otherwise a TPM 2.0, with key records in the store.
    ///
    /// Other backends add their probes here as they land.
    pub fn detect(self) -> Result<Enclave> {
        #[cfg(target_os = "linux")]
        {
            if let Some(vm) = enclaveme_cvm::Cvm::detect() {
                self.no_app_secret()?;
                let vm: Arc<dyn ComputeEnclave> = Arc::new(vm);
                if let Ok(enclave) = self.clone().tee(vm.clone()) {
                    return Ok(enclave);
                }
                let keys = crate::TeeMemoryEnclave::new(
                    crate::TeeMemorySeeds,
                    Arc::new(crate::MemoryStore::new()),
                );
                // The VM's keys are not stored, but what an application
                // keeps beside them still has somewhere to go.
                return Ok(
                    Enclave::from_parts(Arc::new(keys), Some(vm)).with_store(self.key_store().ok())
                );
            }
            let mut seeds = enclaveme_tpm::TpmSeeds::open()?;
            if let Some(secret) = &self.app_secret {
                seeds = seeds.with_app_secret(secret)?;
            }
            let store = self.key_store()?;
            let keys = enclaveme_tpm::TpmEnclave::new(seeds, store.clone());
            Ok(Enclave::from_parts(Arc::new(keys), None).with_store(Some(store)))
        }
        #[cfg(not(target_os = "linux"))]
        Err(Error::NoEnclave)
    }

    /// Keys derived from `tee`'s own key, the TEE this process runs in,
    /// with their records in the store, so that they outlast the process
    /// ([`TeeDerivedEnclave`](crate::TeeDerivedEnclave)).
    ///
    /// [`detect`](Self::detect) does this by itself in an SEV-SNP VM. It is
    /// here for a TEE of the application's own, and for tests.
    ///
    /// Fails if `tee` cannot derive keys (often [`Error::Unsupported`]) or
    /// there is nowhere to keep the records.
    pub fn tee(self, tee: Arc<dyn ComputeEnclave>) -> Result<Enclave> {
        self.no_app_secret()?;
        // Asked once now, so that a TEE that cannot derive keys is found
        // out here and not at the first key.
        tee.derive_key(b"enclaveme probe")?;
        let store = self.key_store()?;
        let keys =
            crate::TeeDerivedEnclave::new(crate::TeeDerivedSeeds::new(tee.clone()), store.clone());
        Ok(Enclave::from_parts(Arc::new(keys), Some(tee)).with_store(Some(store)))
    }

    /// An enclave in name only: keys held by ordinary software, stored
    /// unencrypted in the key store, reported as
    /// [`Protection::Software`](crate::Protection::Software).
    #[cfg(feature = "software")]
    pub fn software(self) -> Result<Enclave> {
        self.no_app_secret()?;
        let store = self.key_store()?;
        let keys = crate::SoftwareEnclave::new(crate::SoftwareSeeds, store.clone());
        Ok(Enclave::from_parts(Arc::new(keys), None).with_store(Some(store)))
    }

    /// For backends that cannot mix in an application secret.
    fn no_app_secret(&self) -> Result<()> {
        match self.app_secret {
            Some(_) => Err(Error::Unsupported {
                capability: "application secret",
            }),
            None => Ok(()),
        }
    }

    // Used by backends that keep records in the library's store.
    #[cfg_attr(not(any(feature = "software", target_os = "linux")), allow(dead_code))]
    pub(crate) fn key_store(&self) -> Result<Arc<dyn KeyStore>> {
        if let Some(store) = &self.store {
            return Ok(store.clone());
        }
        let dir = match &self.dir {
            Some(dir) => dir.clone(),
            None => {
                let app_id = match &self.app_id {
                    Some(id) => KeyName::new(id).map_err(|_| INVALID_APP_ID)?,
                    None => executable_name()?,
                };
                data_dir()?.join("enclaveme").join(app_id.as_str())
            }
        };
        Ok(Arc::new(FileStore::new(dir)))
    }
}

const INVALID_APP_ID: Error = Error::InvalidInput(
    "application id: use 1 to 64 of a-z 0-9 . _ - starting with a letter or digit",
);

/// The running executable's name, made to fit the rules for an application id.
#[cfg_attr(not(any(feature = "software", target_os = "linux")), allow(dead_code))]
fn executable_name() -> Result<KeyName> {
    const UNKNOWN: Error = Error::InvalidInput("cannot name this application; set Config::app_id");
    let path = std::env::current_exe().map_err(|_| UNKNOWN)?;
    let stem = path.file_stem().and_then(|s| s.to_str()).ok_or(UNKNOWN)?;
    let cleaned: String = stem
        .chars()
        .map(|c| match c.to_ascii_lowercase() {
            c @ ('a'..='z' | '0'..='9' | '.' | '_' | '-') => c,
            _ => '-',
        })
        .take(KeyName::MAX_LEN)
        .collect();
    let trimmed = cleaned
        .trim_start_matches(['.', '_', '-'])
        .trim_end_matches('.');
    KeyName::new(trimmed).map_err(|_| UNKNOWN)
}

/// Where applications keep their data on this operating system.
#[cfg_attr(not(any(feature = "software", target_os = "linux")), allow(dead_code))]
fn data_dir() -> Result<PathBuf> {
    let absolute = |path: PathBuf| path.is_absolute().then_some(path);
    let dir = if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .and_then(absolute)
    } else if cfg!(any(target_os = "macos", target_os = "ios")) {
        std::env::home_dir().map(|home| home.join("Library").join("Application Support"))
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .and_then(absolute)
            .or_else(|| std::env::home_dir().map(|home| home.join(".local").join("share")))
    };
    dir.ok_or_else(|| {
        Error::Store("cannot find a data directory; set Config::store_dir".to_owned())
    })
}
