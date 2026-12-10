//! A ready-made check for signed approvals: `SPEC.md`, section 13.
//!
//! A member's own check ([`Member::approve`](crate::member::Member::approve))
//! can ask for anything in the [note](crate::purpose::Purpose::note). The
//! check here asks for one thing: signatures by enough of a list of named
//! people, each over this use of this key, on [`Terms`] they set. A member
//! that has it gives its share only when *k* of its [`Approvers`] signed the
//! [`statement`] for the operation, its subject, the key's context, the
//! member's group and the terms, and only while the terms allow.
//!
//! ```no_run
//! use std::time::{Duration, SystemTime};
//!
//! use enclaveme_core::SigAlgorithm;
//! use enclaveme_mpc::approval::{self, Approval, Approver, Approvers, Terms};
//! use enclaveme_mpc::member::Member;
//! use enclaveme_mpc::purpose::Operation;
//!
//! # fn main() -> enclaveme_core::Result<()> {
//! # let (member, alice, bob, carol): (Member, Vec<u8>, Vec<u8>, Vec<u8>) = todo!();
//! // On each member: two of these three sign every use, each approval
//! // lasts a day at most; a refresh needs none.
//! let approvers = Approvers::new(2, [
//!     Approver::new(SigAlgorithm::MlDsa87, &alice)?,
//!     Approver::new(SigAlgorithm::MlDsa87, &bob)?,
//!     Approver::new(SigAlgorithm::MlDsa87, &carol)?,
//! ])?
//! .lasting_at_most(Duration::from_secs(24 * 60 * 60))
//! .not_for(Operation::DealAgain);
//! let member = member.approved_by(approvers);
//!
//! // Whoever asks the approvers: good for one use, for the next hour.
//! let terms = Terms::new()?
//!     .until(SystemTime::now() + Duration::from_secs(60 * 60))?
//!     .uses(1)?;
//! # Ok(()) }
//! ```
//!
//! Each approver signs, with a key of their own, the [`statement`] for the
//! use and the terms; the application on the combiner's side puts the
//! terms and the signatures in the note with [`note`] (see
//! [`Combiner::noting`](crate::combiner::Combiner::noting)).
//!
//! # Rules for using it
//!
//! - The approvers' public keys come to each member from somewhere it
//!   trusts, as its policy does. Whoever can change a member's list can
//!   approve anything that member gives a share for.
//! - An approval is for one subject: one message, ciphertext or blob, or
//!   one group a key is dealt to. Sealing has no subject, so an approval
//!   to seal with a key is an approval to seal anything with it, until it
//!   expires or is used up.
//! - An expiry is read on each member's own clock, which is whoever runs
//!   the member's machine. To use an approval after it expires, the
//!   threshold of members' clocks have to be set back.
//! - A limit on uses is counted by each member, in its store: a member
//!   gives its share at most that many times for one approval. The
//!   combiner needs *t* shares a use, so a group of *n* gives at most
//!   ⌊*n* × uses / *t*⌋ uses; with *t* more than half of *n*, an approval
//!   for one use is used once.
//! - A note holds at most fourteen ML-DSA-87 approvals, or nineteen
//!   ML-DSA-65. The list of approvers can be longer; only the number
//!   needed has to fit.
//! - Approvals are signatures of people, and say nothing of the combiner.
//!   With *t* shares the combiner has the key, approved or not (`SPEC.md`,
//!   9.7).

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use enclaveme_core::{Error, KeyName, KeyStore, Result, SigAlgorithm, soft};
use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::purpose::{MAX_NOTE_LEN, Operation, Purpose, SUBJECT_LEN};
use crate::release::Asking;
use crate::sharing::ID_LEN;

const VERSION: u8 = 2;
const STATEMENT_LABEL: &[u8] = b"enclaveme/v1/approval";
const APPROVER_LABEL: &[u8] = b"enclaveme/v1/approver";
const COUNT_LABEL: &[u8] = b"enclaveme/v1/approval-count";
/// Begins what a passkey's PRF is asked for (13.9).
const PASSKEY_INPUT_LABEL: &[u8] = b"enclaveme/v1/approver-passkey";
/// The salt with which a PRF output becomes an approver's seed (13.9).
const PASSKEY_KEY_LABEL: &[u8] = b"enclaveme/v1/approver-passkey-key";
/// Where a member keeps its count of an approval's uses.
const COUNT_PREFIX: &str = "approval-";
const COUNT_VERSION: u8 = 1;
/// The length of an approver's id.
pub const APPROVER_ID_LEN: usize = 32;
/// The length of an approval's id (13.2).
pub const APPROVAL_ID_LEN: usize = 16;
/// The length of the terms: expiry, uses and id.
const TERMS_LEN: usize = 8 + 4 + APPROVAL_ID_LEN;
/// A count kept by a member: version, digest of the statement, expiry,
/// uses made.
const COUNT_LEN: usize = 1 + 64 + 8 + 4;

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

fn seconds(time: SystemTime) -> Option<u64> {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .map(|since| since.as_secs())
}

/// How long an approval lasts and how often it may be used (13.2). Every
/// approver of one use signs the same terms.
///
/// The id tells apart approvals of the same use on the same terms, so
/// that each has its own count. [`Terms::new`] picks one at random.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Terms {
    /// Seconds since 1970 at which the approval stops counting; 0 for
    /// never.
    until: u64,
    /// How many times each member gives its share for it; 0 for no limit.
    uses: u32,
    id: [u8; APPROVAL_ID_LEN],
}

impl Terms {
    /// Terms with a fresh random id, no expiry and no limit on uses.
    ///
    /// # Errors
    ///
    /// Only if the system's random source fails.
    pub fn new() -> Result<Self> {
        Ok(Self::with_id(*soft::random::<APPROVAL_ID_LEN>()?))
    }

    /// Terms with this id, no expiry and no limit on uses. Two approvals
    /// of the same use on the same terms and id share one count.
    pub fn with_id(id: [u8; APPROVAL_ID_LEN]) -> Self {
        Self {
            until: 0,
            uses: 0,
            id,
        }
    }

    /// The approval stops counting at `time`, to the second, on each
    /// member's clock.
    ///
    /// # Errors
    ///
    /// If `time` is not after the start of 1970.
    pub fn until(mut self, time: SystemTime) -> Result<Self> {
        self.until = seconds(time)
            .filter(|&seconds| seconds > 0)
            .ok_or(Error::InvalidInput("an approval must expire after 1970"))?;
        Ok(self)
    }

    /// Each member gives its share for the approval at most `uses` times.
    ///
    /// # Errors
    ///
    /// If `uses` is zero.
    pub fn uses(mut self, uses: u32) -> Result<Self> {
        if uses == 0 {
            return Err(Error::InvalidInput("an approval must allow a use"));
        }
        self.uses = uses;
        Ok(self)
    }

    /// When the approval stops counting, if ever.
    pub fn expires(&self) -> Option<SystemTime> {
        (self.until != 0).then(|| UNIX_EPOCH + Duration::from_secs(self.until))
    }

    /// How many times each member gives its share for it, if limited.
    pub fn limit(&self) -> Option<u32> {
        (self.uses != 0).then_some(self.uses)
    }

    /// The approval's id.
    pub fn id(&self) -> &[u8; APPROVAL_ID_LEN] {
        &self.id
    }

    fn to_bytes(self) -> [u8; TERMS_LEN] {
        let mut bytes = [0; TERMS_LEN];
        bytes[..8].copy_from_slice(&self.until.to_be_bytes());
        bytes[8..12].copy_from_slice(&self.uses.to_be_bytes());
        bytes[12..].copy_from_slice(&self.id);
        bytes
    }

    fn from_bytes(bytes: &[u8; TERMS_LEN]) -> Self {
        let (until, rest) = bytes.split_first_chunk::<8>().expect("long enough");
        let (uses, id) = rest.split_first_chunk::<4>().expect("long enough");
        Self {
            until: u64::from_be_bytes(*until),
            uses: u32::from_be_bytes(*uses),
            id: id.try_into().expect("the rest is the id"),
        }
    }
}

/// What an approver signs to approve one use of one key, on `terms`
/// (13.2).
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
    terms: &Terms,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(
        STATEMENT_LABEL.len() + 1 + ID_LEN + 1 + SUBJECT_LEN + TERMS_LEN + context.len(),
    );
    bytes.extend_from_slice(STATEMENT_LABEL);
    bytes.push(VERSION);
    bytes.extend_from_slice(group);
    bytes.push(operation.code());
    bytes.extend_from_slice(subject);
    bytes.extend_from_slice(&terms.to_bytes());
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

    /// The approval as a note holds it (13.3): the approver's id, the
    /// algorithm's code and the signature. For carrying one approval from
    /// an approver to whoever makes the note.
    pub fn to_bytes(&self) -> Vec<u8> {
        let (code, ..) = algorithm(self.algorithm).expect("checked when made");
        let mut bytes = Vec::with_capacity(APPROVER_ID_LEN + 1 + self.signature.len());
        bytes.extend_from_slice(&self.approver);
        bytes.push(code);
        bytes.extend_from_slice(&self.signature);
        bytes
    }

    /// Reads what [`to_bytes`](Self::to_bytes) wrote. The signature is
    /// checked only when a member reads the note.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bad = Error::InvalidInput("not an approval");
        let (approver, rest) = bytes.split_first_chunk::<APPROVER_ID_LEN>().ok_or(bad)?;
        let (code, signature) = rest
            .split_first()
            .ok_or(Error::InvalidInput("not an approval"))?;
        let (algorithm, signature_len) =
            by_code(*code).ok_or(Error::InvalidInput("not an approval"))?;
        if signature.len() != signature_len {
            return Err(Error::InvalidInput("not an approval"));
        }
        Ok(Self {
            approver: *approver,
            algorithm,
            signature: signature.to_vec(),
        })
    }
}

/// The longest name a passkey approver's key may have (13.9).
pub const MAX_PASSKEY_NAME_LEN: usize = 64;
/// The length of a PRF output, from WebAuthn's `prf` extension or CTAP2's
/// `hmac-secret`.
pub const PRF_OUTPUT_LEN: usize = 32;

/// What a passkey's PRF is asked for: the input WebAuthn's `prf`
/// extension takes as `eval.first` (13.9).
///
/// `name` tells apart the approver keys one passkey can give; most
/// people need one, and any fixed name will do. At most
/// [`MAX_PASSKEY_NAME_LEN`] bytes.
pub fn passkey_prf_input(name: &[u8]) -> Result<Vec<u8>> {
    if name.len() > MAX_PASSKEY_NAME_LEN {
        return Err(Error::InvalidInput("the passkey key's name is too long"));
    }
    let mut input = Vec::with_capacity(PASSKEY_INPUT_LABEL.len() + 1 + name.len());
    input.extend_from_slice(PASSKEY_INPUT_LABEL);
    input.push(0);
    input.extend_from_slice(name);
    Ok(input)
}

/// The salt to give CTAP2's `hmac-secret` for the same output as
/// WebAuthn's `prf` gives for [`passkey_prf_input`]: SHA-256 of
/// `"WebAuthn PRF"`, a zero byte and the input, as browsers make it.
///
/// For talking to a security key directly, without a browser.
pub fn passkey_hmac_secret_salt(name: &[u8]) -> Result<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(b"WebAuthn PRF\0");
    hash.update(passkey_prf_input(name)?);
    Ok(hash.finalize().into())
}

/// An approver whose key comes from a passkey: a security key such as a
/// YubiKey, or any authenticator with WebAuthn's `prf` extension (13.9).
///
/// The passkey's PRF, asked for [`passkey_prf_input`], gives 32 bytes
/// only to someone who has the passkey and passes its check; the ML-DSA
/// key is derived from them. Nothing is stored: the same passkey, asked
/// the same way, gives the same key again. The key is in this process's
/// memory while this value lives, and is wiped when it is dropped, so
/// make one, approve, and drop it.
///
/// Approvals made with it are ordinary ML-DSA approvals: members check
/// them against [`approver`](Self::approver)'s public key like any other,
/// and need not know a passkey was involved.
///
/// Always ask the PRF with user verification (a PIN or biometric).
/// CTAP2 keeps two secrets per credential, one for each, so asking
/// without it gives a different key, which no member has on its list.
pub struct PasskeyApprover {
    seed: soft::Seed,
    approver: Approver,
}

impl core::fmt::Debug for PasskeyApprover {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PasskeyApprover")
            .field("approver", &self.approver)
            .finish_non_exhaustive()
    }
}

impl PasskeyApprover {
    /// The approver for this PRF output, with a key of `algorithm`
    /// (ML-DSA-87 or ML-DSA-65). One output gives a different key for
    /// each algorithm.
    pub fn from_prf(algorithm: SigAlgorithm, prf_output: &[u8]) -> Result<Self> {
        let (code, ..) = self::algorithm(algorithm).ok_or(Error::Unsupported {
            capability: "approvals with this algorithm",
        })?;
        if prf_output.len() != PRF_OUTPUT_LEN {
            return Err(Error::InvalidInput("a PRF output is 32 bytes"));
        }
        let mut seed: soft::Seed = Zeroizing::new([0; soft::SEED_LEN]);
        Hkdf::<Sha512>::new(Some(PASSKEY_KEY_LABEL), prf_output)
            .expand(&[code], seed.as_mut_slice())
            .expect("32 bytes is a valid length");
        let public_key = soft::public_key(algorithm.into(), &seed)?;
        let approver = Approver::new(algorithm, &public_key)?;
        Ok(Self { seed, approver })
    }

    /// Who this is, for members' lists: the algorithm and public key.
    pub fn approver(&self) -> &Approver {
        &self.approver
    }

    /// Signs a statement made elsewhere, as by the facade's
    /// `enclaveme::mpc::statement`. Give the signature to
    /// [`Approval::new`] with [`approver`](Self::approver).
    pub fn sign(&self, statement: &[u8]) -> Result<Vec<u8>> {
        soft::sign(self.approver.algorithm, &self.seed, statement)
    }

    /// Signs the [`statement`] for one use on `terms`, for the note.
    pub fn approve(
        &self,
        group: &[u8; ID_LEN],
        context: &[u8],
        operation: Operation,
        subject: &[u8; SUBJECT_LEN],
        terms: &Terms,
    ) -> Result<Approval> {
        let signature = self.sign(&statement(group, context, operation, subject, terms))?;
        Approval::new(&self.approver, &signature)
    }
}

/// The note that carries the terms and these approvals of them (13.3),
/// for [`Combiner::noting`](crate::combiner::Combiner::noting).
///
/// The application may add bytes of its own after it. The check reads
/// only the terms and the approvals.
pub fn note(terms: &Terms, approvals: &[Approval]) -> Result<Vec<u8>> {
    let count = u8::try_from(approvals.len())
        .map_err(|_| Error::InvalidInput("too many approvals for one note"))?;
    let mut bytes = vec![VERSION];
    bytes.extend_from_slice(&terms.to_bytes());
    bytes.push(count);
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

/// Reads the terms and the approvals at the start of a note. `None` if
/// they are not well formed.
fn read(note: &[u8]) -> Option<(Terms, Vec<Entry<'_>>)> {
    let [VERSION, rest @ ..] = note else {
        return None;
    };
    let (terms, rest) = rest.split_first_chunk::<TERMS_LEN>()?;
    let (count, mut rest) = rest.split_first()?;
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
    Some((Terms::from_bytes(terms), entries))
}

type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// A member's list of approvers, how many of them must approve each use,
/// and what terms it accepts (13.4).
#[derive(Clone)]
pub struct Approvers {
    needed: usize,
    approvers: Vec<Approver>,
    exempt: Vec<Operation>,
    /// The longest an approval may last from now, if limited.
    lasting: Option<Duration>,
    /// The most uses an approval may allow, if limited.
    most_uses: Option<u32>,
    clock: Clock,
    /// Where uses are counted, if anywhere.
    counts: Option<Arc<dyn KeyStore>>,
    /// Held while a count is read and written, by every clone.
    counting: Arc<Mutex<()>>,
}

impl core::fmt::Debug for Approvers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Approvers")
            .field("needed", &self.needed)
            .field("approvers", &self.approvers)
            .field("exempt", &self.exempt)
            .field("lasting", &self.lasting)
            .field("most_uses", &self.most_uses)
            .field("counting", &self.counts.is_some())
            .finish_non_exhaustive()
    }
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
        if 2 + TERMS_LEN + lengths[..needed].iter().sum::<usize>() > MAX_NOTE_LEN {
            return Err(Error::InvalidInput(
                "that many approvals do not fit in one note",
            ));
        }
        Ok(Self {
            needed,
            approvers,
            exempt: Vec::new(),
            lasting: None,
            most_uses: None,
            clock: Arc::new(SystemTime::now),
            counts: None,
            counting: Arc::new(Mutex::new(())),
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

    /// Accepts only approvals that expire, and no later than `lasting`
    /// from the moment they are used. Without this, the approvers' terms
    /// decide, and an approval with no expiry is good for ever.
    #[must_use]
    pub fn lasting_at_most(mut self, lasting: Duration) -> Self {
        self.lasting = Some(lasting);
        self
    }

    /// Accepts only approvals limited to at most `uses` uses. Without
    /// this, the approvers' terms decide, and an approval with no limit
    /// can be used again for its subject as often as asked.
    ///
    /// Zero is taken as one.
    #[must_use]
    pub fn used_at_most(mut self, uses: u32) -> Self {
        self.most_uses = Some(uses.max(1));
        self
    }

    /// Reads the time from `clock` instead of the system's clock. For a
    /// member with a time source it trusts more than its host's clock.
    #[must_use]
    pub fn clock(mut self, clock: impl Fn() -> SystemTime + Send + Sync + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// Counts the uses of approvals in `store`, so that a limit holds
    /// across restarts. [`Member::approved_by`](crate::member::Member::approved_by)
    /// gives the member's own store if none was given. Without a store,
    /// an approval with a limit approves nothing.
    #[must_use]
    pub fn counting_in(mut self, store: Arc<dyn KeyStore>) -> Self {
        self.counts = Some(store);
        self
    }

    /// Whether uses are counted somewhere.
    pub(crate) fn counts(&self) -> bool {
        self.counts.is_some()
    }

    /// How many approvals a use needs.
    pub fn needed(&self) -> usize {
        self.needed
    }

    /// Whether this request has the approvals it needs, for a member of
    /// the group with id `group` (13.4), and if so, counts the use. A
    /// request with no purpose has none.
    ///
    /// [`Member::approved_by`](crate::member::Member::approved_by) uses
    /// this as the member's check. An application that checks more calls
    /// it from its own, and calls it last: a use that is approved is
    /// counted, whether the share is then given or not.
    pub fn approve(&self, group: &[u8; ID_LEN], asking: &Asking<'_>) -> bool {
        asking
            .purpose()
            .is_some_and(|purpose| self.approves(group, asking.dealing().context(), &purpose))
    }

    /// Whether `purpose` has the approvals it needs for the key with this
    /// context, held by the group with id `group`, and if so, counts the
    /// use.
    pub fn approves(&self, group: &[u8; ID_LEN], context: &[u8], purpose: &Purpose<'_>) -> bool {
        let operation = purpose.operation();
        if self.exempt.contains(&operation) {
            return true;
        }
        let Some((terms, entries)) = read(purpose.note()) else {
            return false;
        };
        let Some(now) = seconds((self.clock)()) else {
            return false;
        };
        if !self.accepts(&terms, now) {
            return false;
        }
        let statement = statement(group, context, operation, purpose.subject(), &terms);
        if !self.signed(&statement, entries) {
            return false;
        }
        match terms.limit() {
            None => true,
            Some(limit) => self.count(&statement, &terms, limit, now).unwrap_or(false),
        }
    }

    /// Whether the terms are good now and are terms this member takes.
    fn accepts(&self, terms: &Terms, now: u64) -> bool {
        if terms.until != 0 && now >= terms.until {
            return false;
        }
        if let Some(lasting) = self.lasting
            && (terms.until == 0 || terms.until - now > lasting.as_secs())
        {
            return false;
        }
        if let Some(most) = self.most_uses
            && (terms.uses == 0 || terms.uses > most)
        {
            return false;
        }
        true
    }

    /// Whether `needed` distinct listed approvers signed the statement.
    fn signed(&self, statement: &[u8], entries: Vec<Entry<'_>>) -> bool {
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
            if soft::verify(algorithm, &approver.public_key, statement, signature).is_ok() {
                counted.insert(id);
                if counted.len() >= self.needed {
                    return true;
                }
            }
        }
        false
    }

    /// Counts one use of the approval of `statement` (13.4, step 4), if
    /// fewer than `limit` have been. The count is written before this
    /// returns.
    fn count(&self, statement: &[u8], terms: &Terms, limit: u32, now: u64) -> Result<bool> {
        let Some(store) = self.counts.as_deref() else {
            return Ok(false);
        };
        let digest: [u8; 64] = Sha512::new()
            .chain_update(COUNT_LABEL)
            .chain_update(statement)
            .finalize()
            .into();
        let name = count_name(&digest);
        let _one_at_a_time = self.counting.lock().unwrap_or_else(PoisonError::into_inner);
        let used = match store.get(&name)? {
            None => None,
            Some(record) => Some(
                read_count(&record)
                    .filter(|(held, ..)| *held == digest)
                    .map(|(_, _, used)| used)
                    .ok_or_else(|| {
                        Error::Store("a count of an approval's uses is corrupt".into())
                    })?,
            ),
        };
        let now_used = used.unwrap_or(0);
        if now_used >= limit {
            return Ok(false);
        }
        let mut record = Vec::with_capacity(COUNT_LEN);
        record.push(COUNT_VERSION);
        record.extend_from_slice(&digest);
        record.extend_from_slice(&terms.until.to_be_bytes());
        record.extend_from_slice(&(now_used + 1).to_be_bytes());
        match used {
            Some(_) => store.replace(&name, &record)?,
            None => store.create(&name, &record)?,
        }
        forget_expired(store, now);
        Ok(true)
    }
}

/// Where a member keeps the count of the approval whose digest this is.
fn count_name(digest: &[u8; 64]) -> KeyName {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut name = String::from(COUNT_PREFIX);
    // 52 digits, within the 64 characters of a name. The whole digest is
    // checked when the count is read.
    for byte in &digest[..26] {
        name.push(char::from(HEX[usize::from(byte >> 4)]));
        name.push(char::from(HEX[usize::from(byte & 15)]));
    }
    KeyName::internal(&name).expect("the name is short and of allowed characters")
}

/// A count as kept: the statement's digest, the expiry and the uses made.
fn read_count(record: &[u8]) -> Option<([u8; 64], u64, u32)> {
    let [COUNT_VERSION, rest @ ..] = record else {
        return None;
    };
    let (digest, rest) = rest.split_first_chunk::<64>()?;
    let (until, rest) = rest.split_first_chunk::<8>()?;
    let used: &[u8; 4] = rest.try_into().ok()?;
    Some((
        *digest,
        u64::from_be_bytes(*until),
        u32::from_be_bytes(*used),
    ))
}

/// Removes the counts of approvals that have expired: they approve
/// nothing more. Counts of approvals that never expire are kept. A count
/// that cannot be read is left alone.
fn forget_expired(store: &dyn KeyStore, now: u64) {
    let Ok(names) = store.list() else {
        return;
    };
    let prefix = format!("_{COUNT_PREFIX}");
    for name in names {
        if !name.as_str().starts_with(&prefix) {
            continue;
        }
        let expired = store
            .get(&name)
            .ok()
            .flatten()
            .and_then(|record| read_count(&record))
            .is_some_and(|(_, until, _)| until != 0 && until <= now);
        if expired {
            let _ = store.delete(&name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::member::testing::MemoryStore;
    use enclaveme_core::seeded::Use;

    const GROUP: [u8; ID_LEN] = [3; ID_LEN];
    const CONTEXT: &[u8] = b"key/release";
    /// Some time in 2026, for a clock that tests set.
    const NOW: u64 = 1_796_000_000;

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
        fn approve_on(
            &self,
            group: &[u8; ID_LEN],
            context: &[u8],
            purpose: &Purpose<'_>,
            terms: &Terms,
        ) -> Approval {
            let statement = statement(
                group,
                context,
                purpose.operation(),
                purpose.subject(),
                terms,
            );
            let signature = soft::sign(self.approver.algorithm, &self.seed, &statement).unwrap();
            Approval::new(&self.approver, &signature).unwrap()
        }

        fn approve(&self, group: &[u8; ID_LEN], context: &[u8], purpose: &Purpose<'_>) -> Approval {
            self.approve_on(group, context, purpose, &open())
        }
    }

    /// Terms with no expiry and no limit.
    fn open() -> Terms {
        Terms::with_id([7; APPROVAL_ID_LEN])
    }

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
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

    /// A note of two people's approvals of `purpose` on `terms`.
    fn two_approve(people: &[Person], purpose: &Purpose<'_>, terms: &Terms) -> Vec<u8> {
        note(
            terms,
            &[
                people[0].approve_on(&GROUP, CONTEXT, purpose, terms),
                people[1].approve_on(&GROUP, CONTEXT, purpose, terms),
            ],
        )
        .unwrap()
    }

    /// A clock the test moves.
    fn clock() -> (
        Arc<Mutex<u64>>,
        impl Fn() -> SystemTime + Send + Sync + 'static,
    ) {
        let time = Arc::new(Mutex::new(NOW));
        let read = time.clone();
        (time, move || at(*read.lock().unwrap()))
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn passkey_input_and_salt_are_as_written() {
        // Worked out apart from this code (13.9).
        assert_eq!(
            hex(&passkey_prf_input(b"approvals").unwrap()),
            "656e636c6176656d652f76312f617070726f7665722d706173736b657900617070726f76616c73"
        );
        assert_eq!(
            hex(&passkey_hmac_secret_salt(b"approvals").unwrap()),
            "95ac089abb8b710e77362c12763e4069c24c13e4ef834c763d982ae0a39b0be1"
        );
        assert!(passkey_prf_input(&[b'a'; MAX_PASSKEY_NAME_LEN]).is_ok());
        assert!(passkey_prf_input(&[b'a'; MAX_PASSKEY_NAME_LEN + 1]).is_err());
        assert!(passkey_hmac_secret_salt(&[b'a'; MAX_PASSKEY_NAME_LEN + 1]).is_err());
    }

    #[test]
    fn a_passkey_gives_the_same_key_each_time() {
        let output = [0x42; PRF_OUTPUT_LEN];
        let first = PasskeyApprover::from_prf(SigAlgorithm::MlDsa87, &output).unwrap();
        let again = PasskeyApprover::from_prf(SigAlgorithm::MlDsa87, &output).unwrap();
        assert_eq!(first.approver(), again.approver());
        // Seeds worked out apart from this code: HKDF-SHA-512 (13.9).
        assert_eq!(
            hex(first.seed.as_slice()),
            "f4ef6ac695bbb9cbed56ad18897659371fe660572ded1964990ec6d326e4c48e"
        );
        let other = PasskeyApprover::from_prf(SigAlgorithm::MlDsa65, &output).unwrap();
        assert_eq!(
            hex(other.seed.as_slice()),
            "5aec5492421b8d5e0730404dfc62297bbee6f656da2fb5a6f50f690ff68c1a2c"
        );
        assert_eq!(other.approver().algorithm(), SigAlgorithm::MlDsa65);
        // Another passkey, another key.
        let elsewhere = PasskeyApprover::from_prf(SigAlgorithm::MlDsa87, &[0x43; 32]).unwrap();
        assert_ne!(first.approver(), elsewhere.approver());
        // The key itself is not shown.
        assert!(!format!("{first:?}").contains("seed"));

        assert!(PasskeyApprover::from_prf(SigAlgorithm::MlDsa87, &[0; 31]).is_err());
        assert!(PasskeyApprover::from_prf(SigAlgorithm::MlDsa87, &[0; 33]).is_err());
        assert!(PasskeyApprover::from_prf(SigAlgorithm::LegacyP256HardwareOnly, &output).is_err());
    }

    #[test]
    fn an_approval_travels_as_its_bytes_in_the_note() {
        let people = people();
        let signing = Purpose::of(Use::Sign(b"release 1.2.3")).unwrap();
        for person in &people {
            let approval = person.approve(&GROUP, CONTEXT, &signing);
            let bytes = approval.to_bytes();
            assert_eq!(Approval::from_bytes(&bytes).unwrap(), approval);
            // The same bytes as in a note, after its version, terms and count.
            let note = note(&open(), &[approval]).unwrap();
            assert_eq!(&note[2 + TERMS_LEN..], &bytes[..]);
            assert!(Approval::from_bytes(&bytes[..bytes.len() - 1]).is_err());
            assert!(Approval::from_bytes(&[bytes.as_slice(), &[0]].concat()).is_err());
        }
        let mut unknown = people[0].approve(&GROUP, CONTEXT, &signing).to_bytes();
        unknown[APPROVER_ID_LEN] = 9;
        assert!(Approval::from_bytes(&unknown).is_err());
        assert!(Approval::from_bytes(&[]).is_err());
    }

    #[test]
    fn passkey_approvals_count_like_any_other() {
        let people = people();
        let passkey = PasskeyApprover::from_prf(SigAlgorithm::MlDsa87, &[0x42; 32]).unwrap();
        let approvers =
            Approvers::new(2, [people[0].approver.clone(), passkey.approver().clone()]).unwrap();
        let signing = Purpose::of(Use::Sign(b"release 1.2.3")).unwrap();
        let terms = open();
        let approval = |subject: &[u8; SUBJECT_LEN]| {
            passkey
                .approve(&GROUP, CONTEXT, signing.operation(), subject, &terms)
                .unwrap()
        };
        let with = |approvals: &[Approval]| note(&terms, approvals).unwrap();

        let both = with(&[
            people[0].approve_on(&GROUP, CONTEXT, &signing, &terms),
            approval(signing.subject()),
        ]);
        assert!(approvers.approves(&GROUP, CONTEXT, &signing.clone().with_note(&both)));
        // Alone it is one of two,
        let alone = with(&[approval(signing.subject())]);
        assert!(!approvers.approves(&GROUP, CONTEXT, &signing.clone().with_note(&alone)));
        // and for another message it approves nothing.
        let other = with(&[
            people[0].approve_on(&GROUP, CONTEXT, &signing, &terms),
            approval(&[9; SUBJECT_LEN]),
        ]);
        assert!(!approvers.approves(&GROUP, CONTEXT, &signing.clone().with_note(&other)));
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
        let with = |approvals: &[Approval]| note(&open(), approvals).unwrap();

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
        let mut full = note(&open(), &approvals).unwrap();
        full.resize(MAX_NOTE_LEN, 0);
        let bytes = signing.clone().with_note(&full).to_bytes().unwrap();
        let read = Purpose::from_bytes(&bytes).unwrap();
        assert!(approvers.approves(&GROUP, CONTEXT, &read));
        // Thirteen are not enough.
        let short = note(&open(), &approvals[..13]).unwrap();
        assert!(!approvers.approves(&GROUP, CONTEXT, &signing.with_note(&short)));
        // Fifteen do not fit.
        let extra = person(SigAlgorithm::MlDsa87, 40);
        let mut too_many = approvals.clone();
        too_many.push(extra.approve(&GROUP, CONTEXT, &Purpose::of(Use::Seal).unwrap()));
        assert!(note(&open(), &too_many).is_err());
    }

    #[test]
    fn an_approval_is_for_that_use_of_that_key_in_that_group() {
        let people = people();
        let approvers = two_of(&people);
        let signing = Purpose::of(Use::Sign(b"release 1.2.3")).unwrap();
        let note = two_approve(&people, &signing, &open());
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
    fn the_terms_are_signed() {
        let people = people();
        let (_, clock) = clock();
        let approvers = two_of(&people)
            .clock(clock)
            .counting_in(Arc::new(MemoryStore::default()));
        let signing = Purpose::of(Use::Sign(b"m")).unwrap();
        let terms = open().until(at(NOW + 60)).unwrap().uses(1).unwrap();
        let good = two_approve(&people, &signing, &terms);
        let terms_at = 1;

        // Each part of the terms changed in the note: later, more uses,
        // another id.
        for (at, value) in [(terms_at + 4, 0xff), (terms_at + 11, 2), (terms_at + 12, 8)] {
            let mut changed = good.clone();
            changed[at] = value;
            assert!(read(&changed).is_some());
            assert!(!approvers.approves(&GROUP, CONTEXT, &signing.clone().with_note(&changed)));
        }
        assert!(approvers.approves(&GROUP, CONTEXT, &signing.with_note(&good)));
    }

    #[test]
    fn an_approval_expires() {
        let people = people();
        let (time, clock) = clock();
        let approvers = two_of(&people).clock(clock);
        let signing = Purpose::of(Use::Sign(b"m")).unwrap();
        let terms = Terms::new().unwrap().until(at(NOW + 60)).unwrap();
        let note = two_approve(&people, &signing, &terms);
        let shown = signing.with_note(&note);

        assert!(approvers.approves(&GROUP, CONTEXT, &shown));
        *time.lock().unwrap() = NOW + 59;
        assert!(approvers.approves(&GROUP, CONTEXT, &shown));
        *time.lock().unwrap() = NOW + 60;
        assert!(!approvers.approves(&GROUP, CONTEXT, &shown));
        // A clock set back is believed: the member's clock is its host's.
        *time.lock().unwrap() = NOW;
        assert!(approvers.approves(&GROUP, CONTEXT, &shown));

        assert_eq!(terms.expires(), Some(at(NOW + 60)));
        assert!(Terms::new().unwrap().until(UNIX_EPOCH).is_err());
    }

    #[test]
    fn an_approval_is_used_as_often_as_it_says() {
        let people = people();
        let store = Arc::new(MemoryStore::default());
        let approvers = two_of(&people).counting_in(store.clone());
        let signing = Purpose::of(Use::Sign(b"m")).unwrap();
        let twice = Terms::new().unwrap().uses(2).unwrap();
        let note = two_approve(&people, &signing, &twice);
        let shown = signing.clone().with_note(&note);

        assert!(approvers.approves(&GROUP, CONTEXT, &shown));
        assert!(approvers.approves(&GROUP, CONTEXT, &shown));
        assert!(!approvers.approves(&GROUP, CONTEXT, &shown));

        // The count is in the store: a member made again from it, as after
        // a restart, still refuses.
        let again = two_of(&people).counting_in(store.clone());
        assert!(!again.approves(&GROUP, CONTEXT, &shown));

        // A new approval of the same use has its own count.
        let other = Terms::new().unwrap().uses(1).unwrap();
        let note = two_approve(&people, &signing, &other);
        assert!(approvers.approves(&GROUP, CONTEXT, &signing.clone().with_note(&note)));
        assert!(!approvers.approves(&GROUP, CONTEXT, &signing.clone().with_note(&note)));

        // A limit with nowhere to count approves nothing.
        let nowhere = two_of(&people);
        let note = two_approve(&people, &signing, &Terms::new().unwrap().uses(5).unwrap());
        assert!(!nowhere.approves(&GROUP, CONTEXT, &signing.clone().with_note(&note)));

        // No limit, no count.
        let before = store.list().unwrap().len();
        let note = two_approve(&people, &signing, &open());
        assert!(approvers.approves(&GROUP, CONTEXT, &signing.with_note(&note)));
        assert_eq!(store.list().unwrap().len(), before);

        assert!(Terms::new().unwrap().uses(0).is_err());
        assert_eq!(twice.limit(), Some(2));
    }

    #[test]
    fn counts_of_expired_approvals_are_forgotten() {
        let people = people();
        let store = Arc::new(MemoryStore::default());
        let (time, clock) = clock();
        let approvers = two_of(&people).clock(clock).counting_in(store.clone());
        let signing = Purpose::of(Use::Sign(b"m")).unwrap();
        let soon = Terms::new()
            .unwrap()
            .until(at(NOW + 10))
            .unwrap()
            .uses(3)
            .unwrap();
        let note = two_approve(&people, &signing, &soon);
        assert!(approvers.approves(&GROUP, CONTEXT, &signing.clone().with_note(&note)));
        let forever = Terms::new().unwrap().uses(3).unwrap();
        let note = two_approve(&people, &signing, &forever);
        assert!(approvers.approves(&GROUP, CONTEXT, &signing.clone().with_note(&note)));
        assert_eq!(store.list().unwrap().len(), 2);

        // The next count after the first expires removes it.
        *time.lock().unwrap() = NOW + 10;
        let later = Terms::new()
            .unwrap()
            .until(at(NOW + 100))
            .unwrap()
            .uses(1)
            .unwrap();
        let note = two_approve(&people, &signing, &later);
        assert!(approvers.approves(&GROUP, CONTEXT, &signing.with_note(&note)));
        assert_eq!(store.list().unwrap().len(), 2);
    }

    #[test]
    fn a_member_can_require_short_and_limited_approvals() {
        let people = people();
        let (_, clock) = clock();
        let store = Arc::new(MemoryStore::default());
        let strict = two_of(&people)
            .clock(clock)
            .counting_in(store)
            .lasting_at_most(Duration::from_secs(3600))
            .used_at_most(1);
        let signing = Purpose::of(Use::Sign(b"m")).unwrap();
        let shown_on = |terms: Terms| {
            let note = two_approve(&people, &signing, &terms);
            strict.approves(&GROUP, CONTEXT, &signing.clone().with_note(&note))
        };
        let terms = || Terms::new().unwrap();

        assert!(shown_on(
            terms().until(at(NOW + 3600)).unwrap().uses(1).unwrap()
        ));
        // Too long, no expiry, too many uses, no limit.
        assert!(!shown_on(
            terms().until(at(NOW + 3601)).unwrap().uses(1).unwrap()
        ));
        assert!(!shown_on(terms().uses(1).unwrap()));
        assert!(!shown_on(
            terms().until(at(NOW + 60)).unwrap().uses(2).unwrap()
        ));
        assert!(!shown_on(terms().until(at(NOW + 60)).unwrap()));
    }

    #[test]
    fn only_the_listed_approvers_count() {
        let people = people();
        let stranger = person(SigAlgorithm::MlDsa87, 9);
        let approvers = two_of(&people);
        let signing = Purpose::of(Use::Sign(b"m")).unwrap();
        let note_of = |approvals: Vec<Approval>| note(&open(), &approvals).unwrap();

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
        let good = note(
            &open(),
            &[
                people[0].approve(&GROUP, CONTEXT, &signing),
                people[2].approve(&GROUP, CONTEXT, &signing),
            ],
        )
        .unwrap();
        assert!(approvers.approves(&GROUP, CONTEXT, &signing.clone().with_note(&good)));
        // Cut short, version 1 or another, an unknown algorithm, a count
        // too high.
        let count_at = 1 + TERMS_LEN;
        let mut bad = vec![good[..good.len() - 1].to_vec()];
        for (at, value) in [
            (0, 1),
            (0, 3),
            (count_at + 1 + APPROVER_ID_LEN, 7),
            (count_at, 3),
        ] {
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

    #[test]
    fn the_statement_and_the_note_are_laid_out_as_specified() {
        let terms = Terms::with_id([0xab; APPROVAL_ID_LEN])
            .until(at(0x0102_0304))
            .unwrap()
            .uses(5)
            .unwrap();
        let made = statement(&GROUP, CONTEXT, Operation::Sign, &[9; SUBJECT_LEN], &terms);
        let expected = [
            &b"enclaveme/v1/approval"[..],
            &[2],
            &GROUP,
            &[1],
            &[9; SUBJECT_LEN],
            &[0, 0, 0, 0, 1, 2, 3, 4],
            &[0, 0, 0, 5],
            &[0xab; APPROVAL_ID_LEN],
            CONTEXT,
        ]
        .concat();
        assert_eq!(made, expected);

        let empty = note(&terms, &[]).unwrap();
        assert_eq!(empty, [&[2][..], &terms.to_bytes(), &[0]].concat());
        let (read_terms, entries) = read(&empty).unwrap();
        assert_eq!(read_terms, terms);
        assert!(entries.is_empty());
    }
}
