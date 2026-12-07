use std::path::PathBuf;
use std::sync::Arc;

use enclaveme_core::{Error, KeyName, KeyStore, Result};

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

    /// Finds the best enclave available to this process.
    ///
    /// Fails with [`Error::NoEnclave`] if there is none. It never falls back
    /// to software. Today it looks, on Linux, for:
    ///
    /// 1. A confidential VM the process runs in (SEV-SNP or TDX). Keys are
    ///    then held in the VM's protected memory and are **not stored**:
    ///    they last as long as the process, and the store settings here are
    ///    not used. A TPM is deliberately not used for keys there, because a
    ///    confidential VM's TPM is usually run by the host the VM is
    ///    protected from.
    /// 2. Otherwise a TPM 2.0, with key records in the store.
    ///
    /// Other backends add their probes here as they land.
    pub fn detect(self) -> Result<Enclave> {
        #[cfg(target_os = "linux")]
        {
            if let Some(vm) = enclaveme_cvm::Cvm::detect() {
                let keys = crate::TeeMemoryEnclave::new(
                    crate::TeeMemorySeeds,
                    Arc::new(crate::MemoryStore::new()),
                );
                // The VM's keys are not stored, but what an application
                // keeps beside them still has somewhere to go.
                return Ok(Enclave::from_parts(Arc::new(keys), Some(Arc::new(vm)))
                    .with_store(self.key_store().ok()));
            }
            let seeds = enclaveme_tpm::TpmSeeds::open()?;
            let store = self.key_store()?;
            let keys = enclaveme_tpm::TpmEnclave::new(seeds, store.clone());
            Ok(Enclave::from_parts(Arc::new(keys), None).with_store(Some(store)))
        }
        #[cfg(not(target_os = "linux"))]
        Err(Error::NoEnclave)
    }

    /// An enclave in name only: keys held by ordinary software, stored
    /// unencrypted in the key store, reported as
    /// [`Protection::Software`](crate::Protection::Software).
    #[cfg(feature = "software")]
    pub fn software(self) -> Result<Enclave> {
        let store = self.key_store()?;
        let keys = crate::SoftwareEnclave::new(crate::SoftwareSeeds, store.clone());
        Ok(Enclave::from_parts(Arc::new(keys), None).with_store(Some(store)))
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
