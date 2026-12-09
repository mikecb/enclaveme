//! A ready-made check for signed approvals: `SPEC.md`, section 13.
//!
//! A member's own check ([`Member::approve`](crate::member::Member::approve))
//! can ask for anything in the [note](crate::purpose::Purpose::note). The
//! check here asks for one thing: signatures by enough of a list of named
//! people, each over this use of this key. A member that has it gives its
//! share only when *k* of its [`Approvers`] signed the [`statement`] for
//! the operation, its subject, the key's context and the member's group.
//!
//! ```no_run
//! use enclaveme_core::SigAlgorithm;
//! use enclaveme_mpc::approval::{self, Approval, Approver, Approvers};
//! use enclaveme_mpc::member::Member;
//! use enclaveme_mpc::purpose::Operation;
//!
//! # fn main() -> enclaveme_core::Result<()> {
//! # let (member, alice, bob, carol): (Member, Vec<u8>, Vec<u8>, Vec<u8>) = todo!();
//! // On each member: two of these three sign every use; a refresh needs none.
//! let approvers = Approvers::new(2, [
//!     Approver::new(SigAlgorithm::MlDsa87, &alice)?,
//!     Approver::new(SigAlgorithm::MlDsa87, &bob)?,
//!     Approver::new(SigAlgorithm::MlDsa87, &carol)?,
//! ])?
//! .not_for(Operation::DealAgain);
//! let member = member.approved_by(approvers);
//! # Ok(()) }
//! ```
//!
//! Each approver signs, with a key of their own, the [`statement`] for the
//! use; the application on the combiner's side puts the signatures in the
//! note with [`note`] (see
//! [`Combiner::noting`](crate::combiner::Combiner::noting)).
//!
//! # Rules for using it
//!
//! - The approvers' public keys come to each member from somewhere it
//!   trusts, as its policy does. Whoever can change a member's list can
//!   approve anything that member gives a share for.
//! - An approval is for one subject: one message, ciphertext or blob, or
//!   one group a key is dealt to. It does not expire, and it can be used
//!   again for the same subject. Sealing has no subject, so an approval to
//!   seal with a key is an approval to seal anything with it.
//! - A note holds at most fourteen ML-DSA-87 approvals, or nineteen
//!   ML-DSA-65. The list of approvers can be longer; only the number
//!   needed has to fit.
//! - Approvals are signatures of people, and say nothing of the combiner.
//!   With *t* shares the combiner has the key, approved or not (`SPEC.md`,
//!   9.7).

use std::collections::BTreeSet;

use enclaveme_core::{Error, Result, SigAlgorithm, soft};
use sha2::{Digest, Sha512};

use crate::purpose::{MAX_NOTE_LEN, Operation, Purpose, SUBJECT_LEN};
use crate::release::Asking;
use crate::sharing::ID_LEN;

const VERSION: u8 = 1;
const STATEMENT_LABEL: &[u8] = b"enclaveme/v1/approval";
const APPROVER_LABEL: &[u8] = b"enclaveme/v1/approver";
/// The length of an approver's id.
pub const APPROVER_ID_LEN: usize = 32;

/// The algorithms an approver's key may have, with their codes (13.3)
/// and the lengths of their public keys and signatures.
const ALGORITHMS: [(SigAlgorithm, u8, usize, usize); 2] = [
    (SigAlgorithm::MlDsa87, 1, 2592, 4627),
    (SigAlgorithm::MlDsa65, 2, 1952, 3309),
];

fn algorithm(algorithm: SigAlgorithm) -> Option<(u8, usize, usize)> {
    ALGORITHMS
        .iter()
        .find(|(known, ..)| *known == algorithm)
        .map(|&(_, code, key, signature)| (code, key, signature))
}

fn by_code(code: u8) -> Option<(SigAlgorithm, usize)> {
    ALGORITHMS
        .iter()
        .find(|(_, known, ..)| *known == code)
        .map(|&(algorithm, _, _, signature)| (algorithm, signature))
}

/// What an approver signs to approve one use of one key (13.2).
///
/// `group` is the id of the group whose members are asked: the group that
/// holds the key, or the backup a restore takes it from. `context` is the
/// key's, as its dealing says (for a key of a virtual enclave,
/// [`seeded::key_context`](enclaveme_core::seeded::key_context)).
/// `operation` and `subject` are the purpose's.
pub fn statement(
    group: &[u8; ID_LEN],
    context: &[u8],
    operation: Operation,
    subject: &[u8; SUBJECT_LEN],
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(STATEMENT_LABEL.len() + 1 + ID_LEN + 1 + 64 + context.len());
    bytes.extend_from_slice(STATEMENT_LABEL);
    bytes.push(VERSION);
    bytes.extend_from_slice(group);
    bytes.push(operation.code());
    bytes.extend_from_slice(subject);
    bytes.extend_from_slice(context);
    bytes
}

/// Someone whose signature can approve a use: their algorithm and public
/// key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approver {
    algorithm: SigAlgorithm,
    public_key: Vec<u8>,
}

impl Approver {
    /// An approver with this public key. ML-DSA-87 or ML-DSA-65.
    pub fn new(algorithm: SigAlgorithm, public_key: &[u8]) -> Result<Self> {
        let (_, key_len, _) = self::algorithm(algorithm).ok_or(Error::Unsupported {
            capability: "approvals with this algorithm",
        })?;
        if public_key.len() != key_len {
            return Err(Error::InvalidInput(
                "the approver's key has the wrong length",
            ));
        }
        Ok(Self {
            algorithm,
            public_key: public_key.to_vec(),
        })
    }

    /// The approver's algorithm.
    pub fn algorithm(&self) -> SigAlgorithm {
        self.algorithm
    }

    /// The approver's public key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// What names the approver in a note (13.3): the first 32 bytes of a
    /// SHA-512 digest of the algorithm and the key.
    pub fn id(&self) -> [u8; APPROVER_ID_LEN] {
        let (code, ..) = algorithm(self.algorithm).expect("checked when made");
        let mut hash = Sha512::new();
        hash.update(APPROVER_LABEL);
        hash.update([code]);
        hash.update(&self.public_key);
        let digest: [u8; 64] = hash.finalize().into();
        let mut id = [0; APPROVER_ID_LEN];
        id.copy_from_slice(&digest[..APPROVER_ID_LEN]);
        id
    }

    fn signature_len(&self) -> usize {
        algorithm(self.algorithm).expect("checked when made").2
    }
}

/// One approver's signature over a [`statement`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    approver: [u8; APPROVER_ID_LEN],
    algorithm: SigAlgorithm,
    signature: Vec<u8>,
}

impl Approval {
    /// `approver`'s signature over the statement for one use.
    pub fn new(approver: &Approver, signature: &[u8]) -> Result<Self> {
        if signature.len() != approver.signature_len() {
            return Err(Error::InvalidInput("the signature has the wrong length"));
        }
        Ok(Self {
            approver: approver.id(),
            algorithm: approver.algorithm,
            signature: signature.to_vec(),
        })
    }

    /// Who signed it.
    pub fn approver(&self) -> &[u8; APPROVER_ID_LEN] {
        &self.approver
    }
}

/// The note that carries these approvals (13.3), for
/// [`Combiner::noting`](crate::combiner::Combiner::noting).
///
/// The application may add bytes of its own after it. The check reads
/// only the approvals.
pub fn note(approvals: &[Approval]) -> Result<Vec<u8>> {
    let count = u8::try_from(approvals.len())
        .map_err(|_| Error::InvalidInput("too many approvals for one note"))?;
    let mut bytes = vec![VERSION, count];
    for approval in approvals {
        let (code, ..) = algorithm(approval.algorithm).expect("checked when made");
        bytes.extend_from_slice(&approval.approver);
        bytes.push(code);
        bytes.extend_from_slice(&approval.signature);
    }
    if bytes.len() > MAX_NOTE_LEN {
        return Err(Error::InvalidInput("too many approvals for one note"));
    }
    Ok(bytes)
}

/// An approval as a note has it: who, with what, and the signature.
type Entry<'a> = ([u8; APPROVER_ID_LEN], SigAlgorithm, &'a [u8]);

/// Reads the approvals at the start of a note. `None` if they are not
/// well formed.
fn read(note: &[u8]) -> Option<Vec<Entry<'_>>> {
    let [VERSION, count, rest @ ..] = note else {
        return None;
    };
    let mut rest: &[u8] = rest;
    let mut entries = Vec::with_capacity(usize::from(*count));
    for _ in 0..*count {
        let (approver, after) = rest.split_first_chunk::<APPROVER_ID_LEN>()?;
        let (code, after) = after.split_first()?;
        let (algorithm, signature_len) = by_code(*code)?;
        if after.len() < signature_len {
            return None;
        }
        let (signature, after) = after.split_at(signature_len);
        entries.push((*approver, algorithm, signature));
        rest = after;
    }
    Some(entries)
}

/// A member's list of approvers, and how many of them must approve each
/// use (13.4).
#[derive(Clone, Debug)]
pub struct Approvers {
    needed: usize,
    approvers: Vec<Approver>,
    exempt: Vec<Operation>,
}

impl Approvers {
    /// Any `needed` of `approvers` approve a use; fewer do not.
    ///
    /// The same key given twice counts once. Fails if `needed` is zero, is
    /// more than the approvers, or is more approvals than one note holds.
    pub fn new(needed: usize, approvers: impl IntoIterator<Item = Approver>) -> Result<Self> {
        let mut seen = BTreeSet::new();
        let approvers: Vec<Approver> = approvers
            .into_iter()
            .filter(|approver| seen.insert(approver.id()))
            .collect();
        if needed == 0 || needed > approvers.len() {
            return Err(Error::InvalidInput(
                "the approvals needed must be between one and the number of approvers",
            ));
        }
        // The smallest note `needed` of them can make.
        let mut lengths: Vec<usize> = approvers
            .iter()
            .map(|approver| APPROVER_ID_LEN + 1 + approver.signature_len())
            .collect();
        lengths.sort_unstable();
        if 2 + lengths[..needed].iter().sum::<usize>() > MAX_NOTE_LEN {
            return Err(Error::InvalidInput(
                "that many approvals do not fit in one note",
            ));
        }
        Ok(Self {
            needed,
            approvers,
            exempt: Vec::new(),
        })
    }

    /// Lets `operation` through without approvals: usually
    /// [`Operation::DealAgain`], so that keys can be refreshed, moved and
    /// backed up without anyone signing each time. The member's role and
    /// the groups it knows still decide those (`SPEC.md`, 9.4).
    #[must_use]
    pub fn not_for(mut self, operation: Operation) -> Self {
        if !self.exempt.contains(&operation) {
            self.exempt.push(operation);
        }
        self
    }

    /// How many approvals a use needs.
    pub fn needed(&self) -> usize {
        self.needed
    }

    /// Whether this request has the approvals it needs, for a member of
    /// the group with id `group` (13.4). A request with no purpose has
    /// none.
    ///
    /// [`Member::approved_by`](crate::member::Member::approved_by) uses
    /// this as the member's check. An application that checks more calls
    /// it from its own.
    pub fn approve(&self, group: &[u8; ID_LEN], asking: &Asking<'_>) -> bool {
        asking
            .purpose()
            .is_some_and(|purpose| self.approves(group, asking.dealing().context(), &purpose))
    }

    /// Whether `purpose` has the approvals it needs for the key with this
    /// context, held by the group with id `group`.
    pub fn approves(&self, group: &[u8; ID_LEN], context: &[u8], purpose: &Purpose<'_>) -> bool {
        let operation = purpose.operation();
        if self.exempt.contains(&operation) {
            return true;
        }
        let Some(entries) = read(purpose.note()) else {
            return false;
        };
        let statement = statement(group, context, operation, purpose.subject());
        let mut counted = BTreeSet::new();
        for (id, algorithm, signature) in entries {
            if counted.contains(&id) {
                continue;
            }
            let Some(approver) = self.approvers.iter().find(|approver| approver.id() == id) else {
                continue;
            };
            if approver.algorithm != algorithm {
                continue;
            }
            if soft::verify(algorithm, &approver.public_key, &statement, signature).is_ok() {
                counted.insert(id);
                if counted.len() >= self.needed {
                    return true;
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use enclaveme_core::seeded::Use;

    const GROUP: [u8; ID_LEN] = [3; ID_LEN];
    const CONTEXT: &[u8] = b"key/release";

    struct Person {
        seed: [u8; 32],
        approver: Approver,
    }

    fn person(algorithm: SigAlgorithm, byte: u8) -> Person {
        let seed = [byte; 32];
        let public_key = soft::public_key(algorithm.into(), &seed).unwrap();
        Person {
            seed,
            approver: Approver::new(algorithm, &public_key).unwrap(),
        }
    }

    impl Person {
        fn approve(&self, group: &[u8; ID_LEN], context: &[u8], purpose: &Purpose<'_>) -> Approval {
            let statement = statement(group, context, purpose.operation(), purpose.subject());
            let signature = soft::sign(self.approver.algorithm, &self.seed, &statement).unwrap();
            Approval::new(&self.approver, &signature).unwrap()
        }
    }

    fn people() -> [Person; 3] {
        [
            person(SigAlgorithm::MlDsa87, 1),
            person(SigAlgorithm::MlDsa87, 2),
            person(SigAlgorithm::MlDsa65, 3),
        ]
    }

    fn two_of(people: &[Person]) -> Approvers {
        Approvers::new(2, people.iter().map(|person| person.approver.clone())).unwrap()
    }

    #[test]
    fn enough_named_approvers_approve_one_use() {
        let people = people();
        let approvers = two_of(&people);
        let signing = Purpose::of(Use::Sign(b"release 1.2.3")).unwrap();
        let approvals: Vec<_> = people
            .iter()
            .map(|person| person.approve(&GROUP, CONTEXT, &signing))
            .collect();
        let with = |approvals: &[Approval]| note(approvals).unwrap();

        for pair in [[0, 1], [0, 2], [1, 2]] {
            let note = with(&[approvals[pair[0]].clone(), approvals[pair[1]].clone()]);
            assert!(approvers.approves(&GROUP, CONTEXT, &signing.clone().with_note(&note)));
        }
        // One is not enough, nor is one twice,
        let one = with(&approvals[..1]);
        assert!(!approvers.approves(&GROUP, CONTEXT, &signing.clone().with_note(&one)));
        let twice = with(&[approvals[0].clone(), approvals[0].clone()]);
        assert!(!approvers.approves(&GROUP, CONTEXT, &signing.clone().with_note(&twice)));
        // nor nothing.
        assert!(!approvers.approves(&GROUP, CONTEXT, &signing));

        // The application's own bytes may follow.
        let mut more = with(&approvals[..2]);
        more.extend_from_slice(b"ticket 4711");
        assert!(approvers.approves(&GROUP, CONTEXT, &signing.clone().with_note(&more)));
    }

    #[test]
    fn a_full_note_goes_through_a_purpose() {
        // Fourteen ML-DSA-87 approvals, all needed, in the longest note a
        // purpose carries.
        let people: Vec<_> = (20..34).map(|b| person(SigAlgorithm::MlDsa87, b)).collect();
        let approvers =
            Approvers::new(14, people.iter().map(|person| person.approver.clone())).unwrap();
        let signing = Purpose::of(Use::Sign(b"release 1.2.3")).unwrap();
        let approvals: Vec<_> = people
            .iter()
            .map(|person| person.approve(&GROUP, CONTEXT, &signing))
            .collect();
        let mut full = note(&approvals).unwrap();
        full.resize(MAX_NOTE_LEN, 0);
        let bytes = signing.clone().with_note(&full).to_bytes().unwrap();
        let read = Purpose::from_bytes(&bytes).unwrap();
        assert!(approvers.approves(&GROUP, CONTEXT, &read));
        // Thirteen are not enough.
        let short = note(&approvals[..13]).unwrap();
        assert!(!approvers.approves(&GROUP, CONTEXT, &signing.with_note(&short)));
        // Fifteen do not fit.
        let extra = person(SigAlgorithm::MlDsa87, 40);
        let mut too_many = approvals.clone();
        too_many.push(extra.approve(&GROUP, CONTEXT, &Purpose::of(Use::Seal).unwrap()));
        assert!(note(&too_many).is_err());
    }

    #[test]
    fn an_approval_is_for_that_use_of_that_key_in_that_group() {
        let people = people();
        let approvers = two_of(&people);
        let signing = Purpose::of(Use::Sign(b"release 1.2.3")).unwrap();
        let note = note(&[
            people[0].approve(&GROUP, CONTEXT, &signing),
            people[1].approve(&GROUP, CONTEXT, &signing),
        ])
        .unwrap();
        let shown = |purpose: Purpose<'static>| purpose.with_note(&note);

        assert!(approvers.approves(&GROUP, CONTEXT, &shown(signing.clone())));
        // Another message,
        let other = Purpose::of(Use::Sign(b"release 1.2.4")).unwrap();
        assert!(!approvers.approves(&GROUP, CONTEXT, &shown(other)));
        // another operation on the same bytes,
        let unsealing = Purpose::of(Use::Unseal(b"release 1.2.3")).unwrap();
        assert!(!approvers.approves(&GROUP, CONTEXT, &shown(unsealing)));
        // another key,
        assert!(!approvers.approves(&GROUP, b"key/test", &shown(signing.clone())));
        // another group.
        assert!(!approvers.approves(&[4; ID_LEN], CONTEXT, &shown(signing)));
    }

    #[test]
    fn only_the_listed_approvers_count() {
        let people = people();
        let stranger = person(SigAlgorithm::MlDsa87, 9);
        let approvers = two_of(&people);
        let signing = Purpose::of(Use::Sign(b"m")).unwrap();
        let note_of = |approvals: Vec<Approval>| note(&approvals).unwrap();

        let with_stranger = note_of(vec![
            people[0].approve(&GROUP, CONTEXT, &signing),
            stranger.approve(&GROUP, CONTEXT, &signing),
        ]);
        assert!(!approvers.approves(&GROUP, CONTEXT, &signing.clone().with_note(&with_stranger)));

        // A stranger's signature under a listed approver's id is refused.
        let mut forged = stranger.approve(&GROUP, CONTEXT, &signing);
        forged.approver = people[1].approver.id();
        let forged = note_of(vec![people[0].approve(&GROUP, CONTEXT, &signing), forged]);
        assert!(!approvers.approves(&GROUP, CONTEXT, &signing.clone().with_note(&forged)));

        // So is a damaged signature.
        let mut damaged = people[1].approve(&GROUP, CONTEXT, &signing);
        damaged.signature[10] ^= 1;
        let damaged = note_of(vec![people[0].approve(&GROUP, CONTEXT, &signing), damaged]);
        assert!(!approvers.approves(&GROUP, CONTEXT, &signing.with_note(&damaged)));
    }

    #[test]
    fn an_exempt_operation_needs_no_approvals() {
        let people = people();
        let approvers = two_of(&people).not_for(Operation::DealAgain);
        assert!(approvers.approves(&GROUP, CONTEXT, &Purpose::dealing_to(&GROUP)));
        let signing = Purpose::of(Use::Sign(b"m")).unwrap();
        assert!(!approvers.approves(&GROUP, CONTEXT, &signing));
        // Without the exemption a refresh needs approving too.
        assert!(!two_of(&people).approves(&GROUP, CONTEXT, &Purpose::dealing_to(&GROUP)));
    }

    #[test]
    fn a_note_that_is_not_approvals_approves_nothing() {
        let people = people();
        let approvers = two_of(&people);
        let signing = Purpose::of(Use::Sign(b"m")).unwrap();
        let good = note(&[
            people[0].approve(&GROUP, CONTEXT, &signing),
            people[2].approve(&GROUP, CONTEXT, &signing),
        ])
        .unwrap();
        assert!(approvers.approves(&GROUP, CONTEXT, &signing.clone().with_note(&good)));
        // Cut short, another version, an unknown algorithm, a count too high.
        let mut bad = vec![good[..good.len() - 1].to_vec()];
        for (at, value) in [(0, 2), (2 + APPROVER_ID_LEN, 7), (1, 3)] {
            let mut other = good.clone();
            other[at] = value;
            bad.push(other);
        }
        for note in bad {
            assert!(read(&note).is_none());
            assert!(!approvers.approves(&GROUP, CONTEXT, &signing.clone().with_note(&note)));
        }
    }

    #[test]
    fn the_list_has_to_make_sense() {
        let people = people();
        let keys = || people.iter().map(|person| person.approver.clone());
        assert!(Approvers::new(0, keys()).is_err());
        assert!(Approvers::new(4, keys()).is_err());
        // The same key twice is one approver.
        let doubled = keys().chain(keys());
        assert!(Approvers::new(4, doubled).is_err());
        assert!(Approvers::new(3, keys()).is_ok());

        // Fourteen ML-DSA-87 signatures fit in a note and fifteen do not;
        // nineteen ML-DSA-65 fit and twenty do not.
        for (algorithm, most) in [(SigAlgorithm::MlDsa87, 14), (SigAlgorithm::MlDsa65, 19)] {
            let many: Vec<_> = (0..=most)
                .map(|b| person(algorithm, 10 + b as u8).approver)
                .collect();
            assert!(Approvers::new(most, many.clone()).is_ok(), "{most}");
            assert!(Approvers::new(most + 1, many).is_err(), "{most}");
        }
        // A list longer than fits is fine; only the number needed counts.
        let long: Vec<_> = (10..40)
            .map(|b| person(SigAlgorithm::MlDsa87, b).approver)
            .collect();
        assert!(Approvers::new(2, long).is_ok());

        // Keys of the wrong length or algorithm.
        assert!(Approver::new(SigAlgorithm::MlDsa87, &[0; 1952]).is_err());
        assert!(Approver::new(SigAlgorithm::LegacyP256HardwareOnly, &[0; 65]).is_err());
        let approver = &people[0].approver;
        assert!(Approval::new(approver, &[0; 3309]).is_err());
    }
}
