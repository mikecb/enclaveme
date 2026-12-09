//! What a share is asked for: `SPEC.md`, section 9.
//!
//! Each time a [`Combiner`](crate::combiner::Combiner) asks a member for a
//! share, it says what the share is wanted for: a [`Purpose`]. The member
//! refuses what its [`Role`] does not allow, and shows the rest to the
//! application's check ([`Member::approve`](crate::member::Member::approve)),
//! which can then approve each use of a key and not only the key.
//!
//! # Rules for using it
//!
//! - A purpose is the combiner's word. It is the truth if the combiner's
//!   code tells it, which is what a member's policy names code for. Once
//!   the combiner holds enough shares it holds the key, whatever it said.
//! - The [subject](Purpose::subject) of a signature is a digest of the
//!   message. To let members see what is signed, the application puts the
//!   message in the [note](Purpose::note) and the member's check uses
//!   [`Purpose::is_about`].
//! - The note is not secret from the members, and proves nothing by being
//!   there. What must be believed has to prove itself: a signature that
//!   the check verifies, for example.

use enclaveme_core::seeded::Use;
use enclaveme_core::{Error, Result};
use sha2::{Digest, Sha512};

use crate::release::MAX_PAYLOAD_LEN;
use crate::sharing::ID_LEN;

const VERSION: u8 = 1;
/// The length of a purpose's subject.
pub const SUBJECT_LEN: usize = 64;
/// The length of a purpose before its note: version, operation, subject.
const HEADER_LEN: usize = 2 + SUBJECT_LEN;
/// The most bytes a note can have: whatever a request's payload holds
/// after the rest of the purpose, 65,469.
pub const MAX_NOTE_LEN: usize = MAX_PAYLOAD_LEN - HEADER_LEN;

/// What a combiner means to do with the key whose share it asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Operation {
    /// Sign a message.
    Sign,
    /// Decapsulate a ciphertext.
    Decapsulate,
    /// Seal data.
    Seal,
    /// Unseal a blob.
    Unseal,
    /// Deal the key again: a refresh, or a reshare to another group.
    DealAgain,
}

impl Operation {
    pub(crate) fn code(self) -> u8 {
        match self {
            Operation::Sign => 1,
            Operation::Decapsulate => 2,
            Operation::Seal => 3,
            Operation::Unseal => 4,
            Operation::DealAgain => 5,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Operation::Sign,
            2 => Operation::Decapsulate,
            3 => Operation::Seal,
            4 => Operation::Unseal,
            5 => Operation::DealAgain,
            _ => return None,
        })
    }
}

/// What a member gives its share for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Role {
    /// Any operation.
    #[default]
    Full,
    /// Only for the key to be dealt again, never for it to be used: a
    /// share kept for recovering from the loss of another.
    Recovery,
}

impl Role {
    /// Whether a member with this role gives its share for `operation`.
    pub fn allows(self, operation: Operation) -> bool {
        match self {
            Role::Full => true,
            Role::Recovery => operation == Operation::DealAgain,
        }
    }
}

/// What a share is asked for: the operation, what it is done on, and
/// whatever the application added.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Purpose<'a> {
    operation: Operation,
    subject: [u8; SUBJECT_LEN],
    note: &'a [u8],
}

impl<'a> Purpose<'a> {
    /// The purpose of one use of a key.
    pub(crate) fn of(wanted: Use<'_>) -> Result<Purpose<'static>> {
        let (operation, subject) = match wanted {
            Use::Sign(message) => (Operation::Sign, digest(message)),
            Use::Decapsulate(ciphertext) => (Operation::Decapsulate, digest(ciphertext)),
            Use::Seal => (Operation::Seal, [0; SUBJECT_LEN]),
            Use::Unseal(blob) => (Operation::Unseal, digest(blob)),
            _ => {
                return Err(Error::Unsupported {
                    capability: "this use of a key held by a group",
                });
            }
        };
        Ok(Purpose {
            operation,
            subject,
            note: &[],
        })
    }

    /// The purpose of dealing a key again to the group with this id.
    pub(crate) fn dealing_to(group: &[u8; ID_LEN]) -> Purpose<'static> {
        Purpose {
            operation: Operation::DealAgain,
            subject: *group,
            note: &[],
        }
    }

    /// This purpose with the application's note.
    pub(crate) fn with_note(self, note: &[u8]) -> Purpose<'_> {
        Purpose {
            operation: self.operation,
            subject: self.subject,
            note,
        }
    }

    /// What the combiner means to do.
    pub fn operation(&self) -> Operation {
        self.operation
    }

    /// What it means to do it on: the SHA-512 digest of the message to
    /// sign, of the ciphertext to decapsulate or of the blob to unseal;
    /// the id of the group a key is dealt to; zeros for sealing.
    pub fn subject(&self) -> &[u8; SUBJECT_LEN] {
        &self.subject
    }

    /// What the application on the combiner's side added, as it sent it.
    pub fn note(&self) -> &'a [u8] {
        self.note
    }

    /// Whether the subject is the digest of `bytes`: whether this is the
    /// message that is signed, the ciphertext that is decapsulated or the
    /// blob that is unsealed.
    pub fn is_about(&self, bytes: &[u8]) -> bool {
        matches!(
            self.operation,
            Operation::Sign | Operation::Decapsulate | Operation::Unseal
        ) && self.subject == digest(bytes)
    }

    /// The purpose's encoding (9.2).
    pub(crate) fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.note.len() > MAX_NOTE_LEN {
            return Err(Error::InvalidInput("the note is too long"));
        }
        let mut bytes = vec![VERSION, self.operation.code()];
        bytes.extend_from_slice(&self.subject);
        bytes.extend_from_slice(self.note);
        Ok(bytes)
    }

    /// Reads a purpose. `None` for anything else, including an operation
    /// this version does not know.
    pub(crate) fn from_bytes(bytes: &'a [u8]) -> Option<Self> {
        let [VERSION, operation, rest @ ..] = bytes else {
            return None;
        };
        let (subject, note) = rest.split_first_chunk::<SUBJECT_LEN>()?;
        if note.len() > MAX_NOTE_LEN {
            return None;
        }
        Some(Purpose {
            operation: Operation::from_code(*operation)?,
            subject: *subject,
            note,
        })
    }
}

fn digest(bytes: &[u8]) -> [u8; SUBJECT_LEN] {
    Sha512::digest(bytes).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_purpose_reads_back() {
        for wanted in [
            Use::Sign(b"message"),
            Use::Decapsulate(b"ciphertext"),
            Use::Seal,
            Use::Unseal(b"blob"),
        ] {
            let purpose = Purpose::of(wanted).unwrap().with_note(b"ticket 4711");
            let bytes = purpose.to_bytes().unwrap();
            assert_eq!(bytes.len(), 2 + 64 + 11);
            assert_eq!(Purpose::from_bytes(&bytes).unwrap(), purpose);
        }
        let purpose = Purpose::dealing_to(&[9; ID_LEN]);
        let bytes = purpose.to_bytes().unwrap();
        let read = Purpose::from_bytes(&bytes).unwrap();
        assert_eq!(read.operation(), Operation::DealAgain);
        assert_eq!(read.subject(), &[9; ID_LEN]);
        assert_eq!(read.note(), b"");
    }

    #[test]
    fn the_subject_is_the_digest_of_what_is_used() {
        // SHA-512 of "abc", from FIPS 180-4.
        let abc = [
            0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20,
            0x41, 0x31, 0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6,
            0x4b, 0x55, 0xd3, 0x9a, 0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba,
            0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd, 0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e,
            0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f,
        ];
        let signing = Purpose::of(Use::Sign(b"abc")).unwrap();
        assert_eq!(signing.operation(), Operation::Sign);
        assert_eq!(signing.subject(), &abc);
        assert!(signing.is_about(b"abc"));
        assert!(!signing.is_about(b"abd"));

        // Sealing says nothing of what is sealed, and a group's id is not
        // the digest of anything a caller holds.
        let sealing = Purpose::of(Use::Seal).unwrap();
        assert_eq!(sealing.subject(), &[0; SUBJECT_LEN]);
        assert!(!sealing.is_about(b""));
        assert!(!Purpose::dealing_to(&abc).is_about(b"abc"));
    }

    #[test]
    fn anything_else_is_not_a_purpose() {
        let bytes = Purpose::of(Use::Seal).unwrap().to_bytes().unwrap();
        assert!(Purpose::from_bytes(&[]).is_none());
        assert!(Purpose::from_bytes(&bytes[..65]).is_none());
        for (at, value) in [(0, 2), (1, 0), (1, 6)] {
            let mut other = bytes.clone();
            other[at] = value;
            assert!(Purpose::from_bytes(&other).is_none(), "{at} {value}");
        }

        // A note has a longest length, on both sides.
        let longest = vec![0; MAX_NOTE_LEN];
        let purpose = Purpose::of(Use::Seal).unwrap();
        let bytes = purpose.clone().with_note(&longest).to_bytes().unwrap();
        assert!(Purpose::from_bytes(&bytes).is_some());
        assert!(Purpose::from_bytes(&[&bytes[..], &[0]].concat()).is_none());
        let longer = vec![0; MAX_NOTE_LEN + 1];
        assert!(matches!(
            purpose.with_note(&longer).to_bytes(),
            Err(Error::InvalidInput(_))
        ));
    }

    #[test]
    fn a_recovery_share_is_only_for_dealing_again() {
        for operation in [
            Operation::Sign,
            Operation::Decapsulate,
            Operation::Seal,
            Operation::Unseal,
        ] {
            assert!(Role::Full.allows(operation));
            assert!(!Role::Recovery.allows(operation));
        }
        assert!(Role::Full.allows(Operation::DealAgain));
        assert!(Role::Recovery.allows(Operation::DealAgain));
        assert_eq!(Role::default(), Role::Full);
    }
}
