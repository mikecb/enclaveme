use alloc::vec::Vec;

use zeroize::Zeroizing;

use crate::{KeyName, Result};

/// Where key records are kept.
///
/// The library manages storage itself; this trait is the escape hatch for
/// callers who need records somewhere else (a database, object storage).
/// Records are opaque bytes in the format of [`crate::record::KeyRecord`] and
/// may contain private key material.
pub trait KeyStore: Send + Sync {
    /// Reads a record, or `None` if there is no record under that name.
    fn get(&self, name: &KeyName) -> Result<Option<Zeroizing<Vec<u8>>>>;

    /// Writes a new record. Fails with [`crate::Error::KeyExists`] if there
    /// is already one under that name.
    ///
    /// Must be atomic: of several concurrent callers exactly one succeeds,
    /// and a reader sees the whole record or none of it.
    fn create(&self, name: &KeyName, record: &[u8]) -> Result<()>;

    /// Puts a new record in place of the one under that name. Fails with
    /// [`crate::Error::KeyNotFound`] if there is none.
    ///
    /// Must be atomic: a reader sees the old record or the new one, whole,
    /// and so does whoever looks after a crash.
    fn replace(&self, name: &KeyName, record: &[u8]) -> Result<()>;

    /// Removes a record. Returns whether one existed.
    fn delete(&self, name: &KeyName) -> Result<bool>;

    /// Names of all records, including the library's own.
    fn list(&self) -> Result<Vec<KeyName>>;

    /// Whether records outlive this process. Keys kept in a store that
    /// forgets are reported as not persistent.
    fn persistent(&self) -> bool {
        true
    }
}
