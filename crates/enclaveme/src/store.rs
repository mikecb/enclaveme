use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use enclaveme_core::{Error, KeyName, KeyStore, Result, soft};
use zeroize::Zeroizing;

const PREFIX: &str = "key-";
const SUFFIX: &str = ".bin";

fn failed(action: &str, path: &Path, error: io::Error) -> Error {
    Error::Store(format!("cannot {action} {}: {error}", path.display()))
}

/// Keeps each key record in its own file in one directory.
///
/// This is the default store. Files are named `key-<name>.bin`, are written
/// whole or not at all, and on Unix are readable only by their owner. On
/// Windows they inherit the directory's permissions, which under
/// `%LOCALAPPDATA%` means the current user.
#[derive(Clone, Debug)]
pub struct FileStore {
    dir: PathBuf,
}

impl FileStore {
    /// A store in `dir`. The directory is created when the first key is.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        FileStore { dir: dir.into() }
    }

    /// The directory the records are in.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path(&self, name: &KeyName) -> PathBuf {
        self.dir.join(format!("{PREFIX}{name}{SUFFIX}"))
    }

    fn create_dir(&self) -> Result<()> {
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
            .create(&self.dir)
            .map_err(|e| failed("create", &self.dir, e))
    }
}

impl FileStore {
    /// A name in the directory that no other file has.
    fn temporary(&self) -> Result<PathBuf> {
        let tag: String = soft::random::<8>()?
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(self.dir.join(format!("tmp-{tag}")))
    }

    /// Makes a change of names durable. Directories cannot be flushed this
    /// way on Windows.
    fn flush_dir(&self) -> Result<()> {
        #[cfg(unix)]
        fs::File::open(&self.dir)
            .and_then(|dir| dir.sync_all())
            .map_err(|e| failed("flush", &self.dir, e))?;
        Ok(())
    }
}

/// Writes a file that must not exist yet, and flushes it to disk.
fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

impl KeyStore for FileStore {
    fn get(&self, name: &KeyName) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let path = self.path(name);
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(failed("read", &path, e)),
        }
    }

    fn create(&self, name: &KeyName, record: &[u8]) -> Result<()> {
        self.create_dir()?;
        let path = self.path(name);

        // Write the record under a temporary name, then give it its real name
        // with a hard link: that fails if the name is taken and never shows a
        // reader half a record.
        let temp = self.temporary()?;
        write_new(&temp, record).map_err(|e| failed("write", &temp, e))?;
        let linked = match fs::hard_link(&temp, &path) {
            // A filesystem without hard links: create the file in place.
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => write_new(&path, record),
            other => other,
        };
        let _ = fs::remove_file(&temp);

        match linked {
            Ok(()) => self.flush_dir(),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(Error::KeyExists),
            Err(e) => Err(failed("create", &path, e)),
        }
    }

    fn replace(&self, name: &KeyName, record: &[u8]) -> Result<()> {
        let path = self.path(name);
        match fs::metadata(&path) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Error::KeyNotFound),
            Err(e) => return Err(failed("read", &path, e)),
        }
        // Write the record under a temporary name and rename it over the
        // old one: a reader sees one or the other, never half.
        let temp = self.temporary()?;
        let renamed = write_new(&temp, record).and_then(|()| fs::rename(&temp, &path));
        if let Err(e) = renamed {
            let _ = fs::remove_file(&temp);
            return Err(failed("replace", &path, e));
        }
        self.flush_dir()
    }

    fn delete(&self, name: &KeyName) -> Result<bool> {
        let path = self.path(name);
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(failed("delete", &path, e)),
        }
    }

    fn list(&self) -> Result<Vec<KeyName>> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(failed("list", &self.dir, e)),
        };
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| failed("list", &self.dir, e))?;
            // Anything that is not one of our files is left alone.
            let file_name = entry.file_name();
            let name = file_name
                .to_str()
                .and_then(|name| name.strip_prefix(PREFIX)?.strip_suffix(SUFFIX))
                .and_then(|name| KeyName::from_stored(name).ok());
            names.extend(name);
        }
        names.sort();
        Ok(names)
    }
}

/// Keeps key records in memory. They are gone when the store is dropped.
///
/// For tests, and for environments with no disk.
#[derive(Default)]
pub struct MemoryStore {
    records: Mutex<BTreeMap<KeyName, Zeroizing<Vec<u8>>>>,
}

impl MemoryStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn records(&self) -> std::sync::MutexGuard<'_, BTreeMap<KeyName, Zeroizing<Vec<u8>>>> {
        // Nothing here can panic while holding the lock, so a poisoned lock
        // still guards consistent data.
        self.records.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl KeyStore for MemoryStore {
    fn get(&self, name: &KeyName) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self.records().get(name).cloned())
    }

    fn create(&self, name: &KeyName, record: &[u8]) -> Result<()> {
        let mut records = self.records();
        if records.contains_key(name) {
            return Err(Error::KeyExists);
        }
        records.insert(name.clone(), Zeroizing::new(record.to_vec()));
        Ok(())
    }

    fn replace(&self, name: &KeyName, record: &[u8]) -> Result<()> {
        match self.records().get_mut(name) {
            Some(held) => {
                *held = Zeroizing::new(record.to_vec());
                Ok(())
            }
            None => Err(Error::KeyNotFound),
        }
    }

    fn delete(&self, name: &KeyName) -> Result<bool> {
        Ok(self.records().remove(name).is_some())
    }

    fn list(&self) -> Result<Vec<KeyName>> {
        Ok(self.records().keys().cloned().collect())
    }

    fn persistent(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(name: &str) -> KeyName {
        KeyName::from_stored(name).unwrap()
    }

    fn exercise(store: &dyn KeyStore) {
        assert!(store.list().unwrap().is_empty());
        assert!(store.get(&name("a")).unwrap().is_none());
        assert!(!store.delete(&name("a")).unwrap());

        store.create(&name("b"), b"two").unwrap();
        store.create(&name("a"), b"one").unwrap();
        store.create(&name("_internal"), b"").unwrap();
        assert!(matches!(
            store.create(&name("a"), b"other"),
            Err(Error::KeyExists)
        ));
        assert_eq!(store.get(&name("a")).unwrap().unwrap().as_slice(), b"one");
        assert_eq!(
            store.get(&name("_internal")).unwrap().unwrap().as_slice(),
            b""
        );
        assert_eq!(
            store.list().unwrap(),
            [name("_internal"), name("a"), name("b")]
        );

        assert!(store.delete(&name("a")).unwrap());
        assert!(store.get(&name("a")).unwrap().is_none());
        assert_eq!(store.list().unwrap(), [name("_internal"), name("b")]);
        store.create(&name("a"), b"again").unwrap();
        assert_eq!(store.get(&name("a")).unwrap().unwrap().as_slice(), b"again");

        // A record is replaced whole, and only if it is there.
        store.replace(&name("a"), b"a longer record").unwrap();
        assert_eq!(
            store.get(&name("a")).unwrap().unwrap().as_slice(),
            b"a longer record"
        );
        store.replace(&name("a"), b"").unwrap();
        assert_eq!(store.get(&name("a")).unwrap().unwrap().as_slice(), b"");
        assert!(matches!(
            store.replace(&name("c"), b"three"),
            Err(Error::KeyNotFound)
        ));
        assert!(store.get(&name("c")).unwrap().is_none());
        assert_eq!(
            store.list().unwrap(),
            [name("_internal"), name("a"), name("b")]
        );
    }

    #[test]
    fn memory_store() {
        exercise(&MemoryStore::new());
    }

    #[test]
    fn file_store() {
        let dir = tempfile::tempdir().unwrap();
        // The directory does not exist until the first key is created.
        let store = FileStore::new(dir.path().join("nested").join("keys"));
        exercise(&store);

        // Only our own files are listed, and no temporary files are left.
        fs::write(store.dir().join("notes.txt"), b"").unwrap();
        fs::write(store.dir().join("key-Not A Name.bin"), b"").unwrap();
        let mut files: Vec<_> = fs::read_dir(store.dir())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        files.sort();
        assert_eq!(
            files,
            [
                "key-Not A Name.bin",
                "key-_internal.bin",
                "key-a.bin",
                "key-b.bin",
                "notes.txt"
            ]
        );
        assert_eq!(
            store.list().unwrap(),
            [name("_internal"), name("a"), name("b")]
        );
    }

    #[cfg(unix)]
    #[test]
    fn files_are_private_to_the_owner() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let store = FileStore::new(dir.path().join("keys"));
        store.create(&name("a"), b"one").unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(store.dir()), 0o700);
        assert_eq!(mode(&store.path(&name("a"))), 0o600);
    }

    #[test]
    fn only_one_concurrent_create_wins() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileStore::new(dir.path());
        let outcomes: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0u8..8)
                .map(|i| {
                    let store = &store;
                    scope.spawn(move || store.create(&name("a"), &[i; 64]))
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(outcomes.iter().filter(|o| o.is_ok()).count(), 1);
        assert!(
            outcomes
                .iter()
                .all(|o| matches!(o, Ok(()) | Err(Error::KeyExists)))
        );
        let winner = outcomes.iter().position(|o| o.is_ok()).unwrap() as u8;
        assert_eq!(
            store.get(&name("a")).unwrap().unwrap().as_slice(),
            [winner; 64]
        );
    }
}
