//! State that cannot be put back: `SPEC.md`, section 11.
//!
//! An enclave keeps state on storage it does not control. Sealing shows
//! that the enclave wrote a state, and not that it is the latest one:
//! whoever runs the machine can put an old copy back. Here the members of
//! a group remember, for each state of their combiner, the number and the
//! digest of its latest [`Version`]. The combiner
//! [records](crate::combiner::Combiner::record_state) each change with
//! more than half of them before it acts on it, and
//! [checks](crate::combiner::Combiner::check_state) what it finds in its
//! storage when it starts.
//!
//! The members see ids, numbers and digests, and never a state.
//!
//! # Rules for using it
//!
//! - Store a new state before recording it, and act on it only once it is
//!   recorded.
//! - Seal what is stored, with the state's id and its number under the
//!   seal, so that nobody else can make a state that passes.
//! - Take the digest of what is stored, not of the state itself: a digest
//!   of a counter can be guessed.
//! - A state that fails the check stays refused. What a fresh start means
//!   is for the application, under a new name.
//! - The members hold no state. This notices one that was put back and
//!   does not bring one back.

use enclaveme_core::{Error, KeyName, KeyStore, Result};
use sha2::{Digest, Sha512};

use crate::sharing::ID_LEN;

/// The length of a version's digest.
pub const DIGEST_LEN: usize = 64;

const ID_LABEL: &[u8] = b"enclaveme/v1/state";
const STORE_LABEL: &[u8] = b"enclaveme/v1/member/state";
/// Version of the record a member keeps for each state.
const RECORD_VERSION: u8 = 1;
/// The length of a version as it is sent: its number and its digest.
pub(crate) const VERSION_LEN: usize = 8 + DIGEST_LEN;

/// The id of the state with this name (11.8). The members are told the
/// id, not the name.
pub fn id(name: &[u8]) -> [u8; ID_LEN] {
    Sha512::new()
        .chain_update(ID_LABEL)
        .chain_update(name)
        .finalize()
        .into()
}

/// One version of a state: a number that only goes up, and a digest of
/// what was stored.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Version {
    number: u64,
    digest: [u8; DIGEST_LEN],
}

impl Version {
    /// The version with this number of a state that is stored as
    /// `stored`: the bytes as they are kept, sealed.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if the number is 0, which is the number of
    /// a state that does not exist.
    pub fn of(number: u64, stored: &[u8]) -> Result<Self> {
        Self::new(number, Sha512::digest(stored).into())
    }

    /// The version with this number and this digest.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if the number is 0.
    pub fn new(number: u64, digest: [u8; DIGEST_LEN]) -> Result<Self> {
        if number == 0 {
            return Err(Error::InvalidInput("a state's versions count from 1"));
        }
        Ok(Version { number, digest })
    }

    /// Its number.
    pub fn number(&self) -> u64 {
        self.number
    }

    /// The digest of what was stored.
    pub fn digest(&self) -> &[u8; DIGEST_LEN] {
        &self.digest
    }

    pub(crate) fn to_bytes(self) -> [u8; VERSION_LEN] {
        let mut bytes = [0; VERSION_LEN];
        bytes[..8].copy_from_slice(&self.number.to_be_bytes());
        bytes[8..].copy_from_slice(&self.digest);
        bytes
    }

    /// Reads a version as it is sent. A number of 0 is no version.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Option<Self>> {
        let bytes: &[u8; VERSION_LEN] = bytes.try_into().ok()?;
        let (number, digest) = bytes.split_first_chunk::<8>()?;
        Some(Version::new(u64::from_be_bytes(*number), digest.try_into().ok()?).ok())
    }

    /// Whether a state stored at `stored` is still the latest, given that
    /// a member holds this version of it (11.4, step 3).
    pub(crate) fn overtakes(&self, stored: Option<&Version>) -> bool {
        match stored {
            None => true,
            Some(stored) => {
                self.number > stored.number
                    || (self.number == stored.number && self.digest != stored.digest)
            }
        }
    }
}

impl core::fmt::Debug for Version {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Version")
            .field("number", &self.number)
            .finish_non_exhaustive()
    }
}

/// The versions a member holds for its group's combiner (11.2), in the
/// member's store. None of it is secret.
pub(crate) struct Versions<'a> {
    pub(crate) store: &'a dyn KeyStore,
    /// The member's own group. Versions are kept apart for each.
    pub(crate) group: &'a [u8; ID_LEN],
}

impl Versions<'_> {
    /// The version held of a state, if any.
    pub(crate) fn held(&self, state: &[u8; ID_LEN]) -> Result<Option<Version>> {
        let Some(record) = self.store.get(&self.name(state))? else {
            return Ok(None);
        };
        let version = match record.split_first() {
            Some((&RECORD_VERSION, rest)) => rest
                .split_first_chunk::<ID_LEN>()
                .filter(|(id, _)| *id == state)
                .and_then(|(_, version)| Version::from_bytes(version)),
            _ => None,
        };
        match version {
            Some(Some(version)) => Ok(Some(version)),
            _ => Err(Error::Store(
                "a stored version of a state is corrupt".into(),
            )),
        }
    }

    /// Takes a version if it is newer than the one held, or the same.
    /// Returns whether this member now holds it. The caller sees to it
    /// that one version is taken at a time.
    pub(crate) fn take(&self, state: &[u8; ID_LEN], version: &Version) -> Result<bool> {
        let held = self.held(state)?;
        if held.as_ref() == Some(version) {
            return Ok(true);
        }
        if held.is_some_and(|held| held.number >= version.number) {
            return Ok(false);
        }
        let record = [&[RECORD_VERSION][..], state, &version.to_bytes()].concat();
        let name = self.name(state);
        match held {
            Some(_) => self.store.replace(&name, &record)?,
            None => self.store.create(&name, &record)?,
        }
        Ok(true)
    }

    /// Where the version of a state is kept: a name of the library's own,
    /// from a digest of the group and the state's id. The whole id is
    /// checked when the record is read.
    fn name(&self, state: &[u8; ID_LEN]) -> KeyName {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let digest = Sha512::new()
            .chain_update(STORE_LABEL)
            .chain_update(self.group)
            .chain_update(state)
            .finalize();
        let mut name = String::from("state-");
        for byte in &digest[..28] {
            name.push(char::from(HEX[usize::from(byte >> 4)]));
            name.push(char::from(HEX[usize::from(byte & 15)]));
        }
        KeyName::internal(&name).expect("the name is short and of allowed characters")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::member::testing::MemoryStore;

    fn version(number: u64, digest: u8) -> Version {
        Version::new(number, [digest; DIGEST_LEN]).unwrap()
    }

    #[test]
    fn a_state_id_is_a_digest_of_its_name() {
        let expected: [u8; 64] = Sha512::digest(b"enclaveme/v1/stateattempts").into();
        assert_eq!(id(b"attempts"), expected);
        assert_ne!(id(b"attempts"), id(b"attempt"));
    }

    #[test]
    fn a_version_reads_back() {
        let version = Version::of(7, b"what is stored").unwrap();
        assert_eq!(version.number(), 7);
        let digest: [u8; 64] = Sha512::digest(b"what is stored").into();
        assert_eq!(version.digest(), &digest);
        let bytes = version.to_bytes();
        assert_eq!(bytes[..8], 7u64.to_be_bytes());
        assert_eq!(bytes[8..], digest);
        assert_eq!(Version::from_bytes(&bytes), Some(Some(version)));

        // Number 0 is no version, and cannot be made into one.
        assert_eq!(Version::from_bytes(&[0; VERSION_LEN]), Some(None));
        assert!(matches!(Version::of(0, b""), Err(Error::InvalidInput(_))));
        // Anything of another length is not a version.
        assert_eq!(Version::from_bytes(&bytes[1..]), None);
        assert_eq!(Version::from_bytes(&[&bytes[..], &[0]].concat()), None);
    }

    #[test]
    fn a_newer_version_or_another_at_the_same_number_overtakes() {
        let stored = version(5, 1);
        assert!(!version(4, 2).overtakes(Some(&stored)));
        assert!(!version(5, 1).overtakes(Some(&stored)));
        assert!(version(5, 2).overtakes(Some(&stored)));
        assert!(version(6, 1).overtakes(Some(&stored)));
        // Any version at all overtakes a state that is not there.
        assert!(version(1, 1).overtakes(None));
    }

    #[test]
    fn a_member_takes_only_newer_versions() {
        let store = MemoryStore::default();
        let (group, other_group) = ([1; ID_LEN], [2; ID_LEN]);
        let versions = Versions {
            store: &store,
            group: &group,
        };
        let (state, other) = (id(b"attempts"), id(b"budget"));

        assert_eq!(versions.held(&state).unwrap(), None);
        assert!(versions.take(&state, &version(1, 1)).unwrap());
        // The same again is held already.
        assert!(versions.take(&state, &version(1, 1)).unwrap());
        // Another state with that number is not taken.
        assert!(!versions.take(&state, &version(1, 2)).unwrap());
        assert_eq!(versions.held(&state).unwrap(), Some(version(1, 1)));

        // Numbers may skip, and never go back.
        assert!(versions.take(&state, &version(4, 4)).unwrap());
        for older in [version(1, 1), version(3, 3), version(4, 5)] {
            assert!(!versions.take(&state, &older).unwrap());
        }
        assert_eq!(versions.held(&state).unwrap(), Some(version(4, 4)));

        // Each state has its own, and so has each group.
        assert_eq!(versions.held(&other).unwrap(), None);
        assert!(versions.take(&other, &version(1, 9)).unwrap());
        let elsewhere = Versions {
            store: &store,
            group: &other_group,
        };
        assert_eq!(elsewhere.held(&state).unwrap(), None);
        assert!(elsewhere.take(&state, &version(2, 2)).unwrap());
        assert_eq!(versions.held(&state).unwrap(), Some(version(4, 4)));
    }

    #[test]
    fn a_damaged_record_is_not_a_version() {
        let store = MemoryStore::default();
        let group = [1; ID_LEN];
        let versions = Versions {
            store: &store,
            group: &group,
        };
        let state = id(b"attempts");
        versions.take(&state, &version(3, 3)).unwrap();
        let name = versions.name(&state);
        let record = store.get(&name).unwrap().unwrap();
        assert_eq!(record.len(), 1 + 64 + 8 + 64);

        // Cut short, of another version, of another state, or with the
        // number that means none.
        let mut renamed = record.to_vec();
        renamed[1] ^= 1;
        let mut zero = record.to_vec();
        zero[65..73].fill(0);
        let mut versioned = record.to_vec();
        versioned[0] = 2;
        for damaged in [&record[..record.len() - 1], &renamed, &zero, &versioned] {
            store.put(&name, damaged);
            assert!(matches!(versions.held(&state), Err(Error::Store(_))));
            assert!(versions.take(&state, &version(9, 9)).is_err());
        }
    }
}
