//! Keys held by a group, behind the ordinary key API: `SPEC.md`,
//! sections 6 and 8 to 12.
//!
//! A [`VirtualEnclave`] is a [`KeyEnclave`] whose keys no one machine holds.
//! Each key's secret is split across the [`Member`]s of a [`Group`]. The
//! [`Combiner`] makes a secret, deals it out and forgets it; for every
//! signature or decryption it collects enough shares to put the secret back
//! together, uses it once and forgets it again. Keys report
//! [`Protection::SharedAtRest`].
//!
//! ```no_run
//! use std::sync::Arc;
//! use enclaveme_core::{ComputeEnclave, KeyEnclave, KeyName, KeyPolicy, KeyStore, SigAlgorithm};
//! use enclaveme_mpc::channel::Identity;
//! use enclaveme_mpc::combiner::{Combiner, VirtualEnclave};
//! use enclaveme_mpc::group::Group;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let (keys, tee, store, group):
//! #     (Arc<dyn KeyEnclave>, Option<Arc<dyn ComputeEnclave>>, Arc<dyn KeyStore>, Group) = todo!();
//! // This machine's own enclave holds the combiner's identity key, and
//! // the key the members encrypt shares to.
//! let identity = Identity::from_key(keys.clone(), &KeyName::new("identity")?)?;
//! let addresses = ["a.example:7000", "b.example:7000", "c.example:7000"];
//! let combiner = Combiner::tcp(group, identity, keys, tee, &addresses)?;
//!
//! let enclave = VirtualEnclave::new(combiner, store);
//! let name = KeyName::new("release")?;
//! enclave.generate(&name, SigAlgorithm::MlDsa87.into(), &KeyPolicy::new())?;
//! let signature = enclave.sign(&name, b"message")?; // asks the members
//! # Ok(())
//! # }
//! ```
//!
//! # Rules for using it
//!
//! - The secret is in this process while a key is made and each time it is
//!   used. Run the combiner in an attested enclave, and give the members a
//!   policy that asks for it, unless the group has decided otherwise.
//! - With a compute enclave, the combiner shows every member the evidence
//!   for its identity key ([`vouch`]), and members set up
//!   with [`Member::attested`](crate::member::Member::attested) need
//!   nothing else to know it. Its keys must then live inside that enclave.
//! - Without one, the members know the combiner by its identity key
//!   alone. Keep that key in this machine's own enclave.
//! - The members are known by their identity keys. Where they run in
//!   enclaves of their own, [`Combiner::members_attested`] has each show
//!   its evidence as well, before it is sent or asked anything.
//! - The store holds nothing secret, only what was dealt in public. If it
//!   is lost, or put back from an older copy,
//!   [`rebuild`](SeededKeys::rebuild) makes it again from what the members
//!   hold (section 12). A key is not made again under a name the members
//!   hold a share of.
//! - [`renew`](SeededKeys::renew) deals every key again, which gives each
//!   member a new share and has the old ones forgotten (section 8). It
//!   needs every member. Afterwards a copy of the store from before it
//!   names shares that are gone, until it is rebuilt.
//! - A second group can hold a backup of every key
//!   ([`Combiner::backing_up`], section 10), and a new group can be dealt
//!   the keys from it. That needs a copy of the store, taken after the
//!   backup was made.
//! - One process deals a key again at a time.
//! - Each request for a share tells the member what the share is for
//!   (section 9). [`Combiner::noting`] adds what the application has to
//!   show for it, such as who approved.
//! - The members also remember the latest version of a state the
//!   combiner keeps ([`Combiner::record_state`], section 11), so that an
//!   older copy of it is refused ([`Combiner::check_state`]).
//!
//! [`Member`]: crate::member::Member
//! [`Protection::SharedAtRest`]: enclaveme_core::Protection::SharedAtRest

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use enclaveme_core::seeded::{Rebuild, SeedSource, SeededKeys, Use};
use enclaveme_core::soft::{self, Seed};
use enclaveme_core::{
    Algorithm, Attestation, ComputeEnclave, Error, KemAlgorithm, KeyEnclave, KeyName, KeyPolicy,
    Protection, Provider, Result,
};
use enclaveme_verify::Policy;
use zeroize::Zeroizing;

use crate::channel::{Channel, Identity};
use crate::group::Group;
use crate::member::{
    KIND_CONTEXTS, KIND_DEALINGS, KIND_FORGET, KIND_HELD, KIND_RECORD, KIND_SHOW, KIND_TAKE,
    KIND_VOUCH,
};
use crate::purpose::{Purpose, Role};
use crate::release;
use crate::sharing::{Dealing, ID_LEN, MAX_CONTEXT_LEN, Share, deal};
use crate::state::Version;
use crate::vouch;

/// A key enclave whose keys are held by a group: a [`Combiner`] and
/// somewhere to keep what it deals in public.
pub type VirtualEnclave = SeededKeys<Combiner>;

/// A connection to a member.
pub trait Stream: Read + Write + Send {}

impl<S: Read + Write + Send> Stream for S {}

type Dial = dyn Fn(u8) -> io::Result<Box<dyn Stream>> + Send + Sync;
type Note = dyn Fn(&Purpose<'_>) -> Vec<u8> + Send + Sync;

/// This machine's key that members encrypt shares to.
const RELEASE_KEY: &str = "release";
/// Which algorithm that key gets: the first this machine's enclave holds.
const RELEASE_ALGORITHMS: [KemAlgorithm; 2] =
    [KemAlgorithm::HybridP384MlKem1024, KemAlgorithm::MlKem1024];
/// How long a member may take to connect or to answer.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Version of the record kept for each key (10.9).
const RECORD_VERSION: u8 = 2;

/// A group, and how to reach its members.
struct Holders {
    group: Group,
    id: [u8; ID_LEN],
    /// What each member gives its share for, where that is known: one for
    /// each member, or none.
    roles: Vec<Role>,
    /// What each member's evidence must meet, if they are to show it
    /// (7.4).
    evidence: Option<Policy>,
    dial: Box<Dial>,
}

/// What is kept for a key (8.2, 10.2). None of it is secret.
struct Record {
    /// The id of the group that holds the key.
    group: [u8; ID_LEN],
    /// The dealing in use.
    dealing: Dealing,
    /// The key's backups: at most one for a group, and none for the group
    /// that holds the key.
    backups: Vec<Backup>,
    /// Dealings of the same secret that are not in use, and of which a
    /// member may still hold a share.
    retired: Vec<[u8; ID_LEN]>,
}

/// A second dealing of a key's secret, held by another group (10.1).
struct Backup {
    /// The id of the group that holds it.
    group: [u8; ID_LEN],
    dealing: Dealing,
}

/// What the members of a group said they hold for one context (12.4).
struct Survey {
    /// How many members answered.
    answered: u8,
    /// Each dealing some member holds a share of, with the members that
    /// said so, most held first.
    found: Vec<Found>,
}

struct Found {
    dealing: Dealing,
    holders: Vec<u8>,
}

impl Survey {
    /// The ids of every dealing found.
    fn ids(&self) -> impl Iterator<Item = [u8; ID_LEN]> + '_ {
        self.found.iter().map(|found| found.dealing.id())
    }

    /// The dealings found that a group could put a secret back together
    /// from: of its shape, and held by at least its threshold of members.
    fn usable<'a>(&'a self, group: &'a Group) -> impl Iterator<Item = &'a Found> + 'a {
        self.found.iter().filter(move |found| {
            group.fits(&found.dealing).is_ok()
                && found.holders.len() >= usize::from(group.threshold())
        })
    }
}

impl Record {
    fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        /// Adds a group's id and the dealing it holds.
        fn held(bytes: &mut Vec<u8>, group: &[u8; ID_LEN], dealing: &Dealing) -> Result<()> {
            let dealing = dealing.to_bytes();
            let len = u16::try_from(dealing.len())
                .map_err(|_| Error::InvalidInput("the dealing is too long"))?;
            bytes.extend_from_slice(group);
            bytes.extend_from_slice(&len.to_be_bytes());
            bytes.extend_from_slice(&dealing);
            Ok(())
        }

        let mut bytes = vec![RECORD_VERSION];
        held(&mut bytes, &self.group, &self.dealing)?;
        let backups = u8::try_from(self.backups.len())
            .map_err(|_| Error::InvalidInput("the key has too many backups"))?;
        bytes.push(backups);
        for backup in &self.backups {
            held(&mut bytes, &backup.group, &backup.dealing)?;
        }
        bytes.extend(self.retired.iter().flatten());
        Ok(Zeroizing::new(bytes))
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        /// A group's id and the dealing it holds, and what follows them.
        fn held(bytes: &[u8]) -> Option<([u8; ID_LEN], Dealing, &[u8])> {
            let (group, rest) = bytes.split_first_chunk::<ID_LEN>()?;
            let (len, rest) = rest.split_first_chunk::<2>()?;
            let (dealing, rest) = rest.split_at_checked(usize::from(u16::from_be_bytes(*len)))?;
            Some((*group, Dealing::from_bytes(dealing).ok()?, rest))
        }

        let (&RECORD_VERSION, rest) = bytes.split_first()? else {
            return None;
        };
        let (group, dealing, rest) = held(rest)?;
        let (&count, mut rest) = rest.split_first()?;
        let mut backups = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let (group, dealing, after) = held(rest)?;
            backups.push(Backup { group, dealing });
            rest = after;
        }
        let (retired, []) = rest.as_chunks::<ID_LEN>() else {
            return None;
        };
        Some(Record {
            group,
            dealing,
            backups,
            retired: retired.to_vec(),
        })
    }

    /// The backup this group holds, by where it is in the list.
    fn backup_of(&self, group: &[u8; ID_LEN]) -> Option<usize> {
        self.backups
            .iter()
            .position(|backup| backup.group == *group)
    }
}

/// What [`SeedSource::renew`] does with each key.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Task {
    /// Deals it again to this combiner's group (8.3).
    Move,
    /// Gives this combiner's group a backup of it (10.3).
    BackUp,
    /// Has this combiner's group forget its backup of it (10.5).
    ForgetBackup,
}

/// Makes, uses and removes the secrets a group holds, and deals them
/// again.
///
/// It is the [`SeedSource`] of a [`VirtualEnclave`], and is rarely used
/// any other way.
///
/// # Refresh and reshare
///
/// [`VirtualEnclave::renew`](SeededKeys::renew) deals every key again
/// (`SPEC.md`, section 8). The keys stay the same; every member gets a new
/// share and forgets its old one, and old shares and new do not add up.
/// That is a **refresh**. It needs every member.
///
/// A combiner that is [`moving_from`](Self::moving_from) another group
/// deals to its own group the keys the other holds: a **reshare**, which
/// adds, removes or replaces members or changes how many are needed. It
/// needs the threshold of the old members and every one of the new.
///
/// # Rebuilding the records
///
/// [`VirtualEnclave::rebuild`](SeededKeys::rebuild) makes the records of
/// the keys again from what the members say they hold (`SPEC.md`,
/// section 12): after the store was lost, or put back from an older copy.
/// It needs the threshold of the members. A key whose record is not right
/// is put together and dealt again, as in a refresh, and whatever else
/// was found is forgotten. A combiner that is moving keys or backing them
/// up does not rebuild.
///
/// # Backups
///
/// A combiner that is [`backing_up`](Self::backing_up) another group
/// gives its own group a **backup** of each key the other holds
/// (`SPEC.md`, section 10): a second set of shares, which do not add up
/// with the first. The keys stay where they are. The backup's members
/// are needed when it is made and when it is used, and can be switched
/// off in between.
///
/// To **restore**, a combiner for a new group is
/// [`moving_from`](Self::moving_from) the backup's group. It needs the
/// threshold of the backup's members and every member of the new group.
/// A copy of the store is needed too, taken at any time since the backup
/// was made.
///
/// A key that has a backup is not deleted until the backup has been
/// forgotten ([`forgetting_backups`](Self::forgetting_backups)).
pub struct Combiner {
    /// The group keys are dealt to.
    now: Holders,
    /// A group whose keys are being moved to this one, or backed up by it.
    former: Option<Holders>,
    /// Groups that hold backups of this group's keys, whose backups a
    /// rebuild finds and makes again (12.4, step 7).
    backups: Vec<Holders>,
    /// What `renew` does.
    task: Task,
    /// What the application adds to each request for a share.
    note: Option<Box<Note>>,
    identity: Identity,
    keys: Arc<dyn KeyEnclave>,
    tee: Option<Arc<dyn ComputeEnclave>>,
    /// Whether to vouch for the identity key on each channel (7.3).
    vouches: bool,
}

impl Combiner {
    /// A combiner for `group`, known to its members by `identity`.
    ///
    /// `keys` is this machine's own enclave. `tee` is the compute enclave
    /// this process runs in, if any. With one, the combiner vouches for its
    /// identity key to every member, and its evidence goes with every
    /// request for a share; `keys` must then hold its keys inside that
    /// enclave and nowhere else, as an enclave that `enclaveme::detect()`
    /// finds in a confidential VM does. `dial` opens a connection to the
    /// member with the given number, counting from 1.
    pub fn new<S: Stream + 'static>(
        group: Group,
        identity: Identity,
        keys: Arc<dyn KeyEnclave>,
        tee: Option<Arc<dyn ComputeEnclave>>,
        dial: impl Fn(u8) -> io::Result<S> + Send + Sync + 'static,
    ) -> Self {
        Combiner {
            now: Holders {
                id: group.id(),
                group,
                roles: Vec::new(),
                evidence: None,
                dial: Box::new(move |member| Ok(Box::new(dial(member)?) as Box<dyn Stream>)),
            },
            former: None,
            backups: Vec::new(),
            task: Task::Move,
            note: None,
            identity,
            keys,
            vouches: tee.is_some(),
            tee,
        }
    }

    /// A combiner that reaches its members over TCP. `addresses` has one
    /// entry for each member, in the group's order, such as
    /// `"party1.example:7000"`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] unless there is one address for each member.
    pub fn tcp<A: AsRef<str>>(
        group: Group,
        identity: Identity,
        keys: Arc<dyn KeyEnclave>,
        tee: Option<Arc<dyn ComputeEnclave>>,
        addresses: &[A],
    ) -> Result<Self> {
        if addresses.len() != usize::from(group.parties()) {
            return Err(Error::InvalidInput(
                "there must be one address for each member of the group",
            ));
        }
        let addresses: Vec<String> = addresses.iter().map(|a| a.as_ref().to_owned()).collect();
        let dial = move |member: u8| connect(&addresses[usize::from(member) - 1]);
        Ok(Self::new(group, identity, keys, tee, dial))
    }

    /// This combiner, also reaching the group that `former` was for: the
    /// one its keys are held by until they are moved.
    ///
    /// Keys the former group holds can still be used.
    /// [`VirtualEnclave::renew`](SeededKeys::renew) deals each of them to
    /// this combiner's group and has the former group forget it. New keys
    /// go to this combiner's group.
    ///
    /// Members that are in both groups must be running with the new group
    /// before a key is moved: a member takes shares only for the group it
    /// was started with. It goes on giving out the shares it already has.
    ///
    /// If the former group holds a backup of a key
    /// ([`backing_up`](Self::backing_up)) and the group that holds the key
    /// is not one this combiner reaches, the key is restored from the
    /// backup: dealt to this combiner's group from the backup's shares.
    /// The backup stays.
    #[must_use]
    pub fn moving_from(mut self, former: Combiner) -> Self {
        self.former = Some(former.now);
        self.task = Task::Move;
        self
    }

    /// This combiner, for a group that is to hold a backup of the keys
    /// that `holding`'s group holds (`SPEC.md`, section 10).
    ///
    /// [`VirtualEnclave::renew`](SeededKeys::renew) then gives this
    /// combiner's group a share of each of those keys, of a dealing of its
    /// own, and leaves the keys where they are. A backup the group already
    /// had of a key is replaced and forgotten. No key can be made with
    /// this combiner.
    ///
    /// The members of `holding`'s group must know this group
    /// ([`Member::moving_to`](crate::member::Member::moving_to)), and
    /// every member of this group must be running. Afterwards they can be
    /// switched off until the backup is needed.
    #[must_use]
    pub fn backing_up(mut self, holding: Combiner) -> Self {
        self.former = Some(holding.now);
        self.task = Task::BackUp;
        self
    }

    /// This combiner, also reaching the group that `backup` is for: one
    /// that holds backups of this combiner's group's keys.
    ///
    /// Only [`VirtualEnclave::rebuild`](SeededKeys::rebuild) uses it
    /// (`SPEC.md`, 12.4, step 7). For each key it asks the backup's
    /// members which dealings of it they hold. Where they hold one that
    /// the threshold of them could use and the record does not name, the
    /// key's backup is made again, as
    /// [`backing_up`](Self::backing_up) makes it, and what they held is
    /// forgotten. A record made from nothing gets its backup back this
    /// way. A key whose backup's members hold nothing usable has no
    /// backup there, and is given none.
    ///
    /// The members of this combiner's group must know the backup's
    /// group ([`Member::moving_to`](crate::member::Member::moving_to)),
    /// the threshold of the backup's members must answer, and every one
    /// of them must be running for a backup to be made again. Call it
    /// once for each group that holds backups.
    #[must_use]
    pub fn with_backup_group(mut self, backup: Combiner) -> Self {
        self.backups.push(backup.now);
        self
    }

    /// This combiner, for a group whose backups are to be forgotten.
    ///
    /// [`VirtualEnclave::renew`](SeededKeys::renew) then has this
    /// combiner's group forget its backup of every key in the store, and
    /// fails with [`Error::QuorumUnavailable`] at the first whose backup
    /// so few members forgot that the threshold of them could still hold
    /// it. No key can be made with this combiner.
    #[must_use]
    pub fn forgetting_backups(mut self) -> Self {
        self.task = Task::ForgetBackup;
        self
    }

    /// Tells the combiner each member's [`Role`], in the group's order, so
    /// that it does not ask a member for what its role rules out. Without
    /// this it asks, and is refused.
    ///
    /// A group with fewer [`Role::Full`] members than its threshold can
    /// hold keys and cannot use them. That is what the group of a backup
    /// is for ([`backing_up`](Self::backing_up)).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] unless there is one role for each member.
    pub fn roles(mut self, roles: &[Role]) -> Result<Self> {
        if roles.len() != usize::from(self.now.group.parties()) {
            return Err(Error::InvalidInput(
                "there must be one role for each member of the group",
            ));
        }
        self.now.roles = roles.to_vec();
        Ok(self)
    }

    /// Requires every member of this combiner's group to show evidence for
    /// its identity key that meets `policy` (`SPEC.md`, 7.4), on every
    /// channel, before it is sent or asked anything. A member that does
    /// not is treated as one that cannot be reached: it is given no
    /// share, and none is asked of it.
    ///
    /// The members are still known by their identity keys, from the
    /// group; this says what they must be as well. For the evidence to
    /// mean anything the policy names a level above none and the code,
    /// and the members run in enclaves of their own
    /// ([`Member::showing`](crate::member::Member::showing)). It names
    /// what every member must be, not which member is on which machine.
    ///
    /// A combiner for another group, given to
    /// [`moving_from`](Self::moving_from),
    /// [`backing_up`](Self::backing_up) or
    /// [`with_backup_group`](Self::with_backup_group), brings what it
    /// requires of its own members with it.
    #[must_use]
    pub fn members_attested(mut self, policy: Policy) -> Self {
        self.now.evidence = Some(policy);
        self
    }

    /// Has the application add a note to each request for a share
    /// (`SPEC.md`, 9.2): whatever the members' own checks
    /// ([`Member::approve`](crate::member::Member::approve)) want to see
    /// before they agree to this use. A ticket, a warrant, signatures of
    /// the people who approved, the message itself.
    ///
    /// `note` is called once for each operation, with the purpose the
    /// members will be shown: the operation and the digest of what it is
    /// done on. What it returns goes to every member asked, and can be
    /// read by each of them. At most
    /// [`MAX_NOTE_LEN`](crate::purpose::MAX_NOTE_LEN) bytes.
    #[must_use]
    pub fn noting(
        mut self,
        note: impl Fn(&Purpose<'_>) -> Vec<u8> + Send + Sync + 'static,
    ) -> Self {
        self.note = Some(Box::new(note));
        self
    }

    /// The group whose members new shares go to.
    pub fn group(&self) -> &Group {
        &self.now.group
    }

    /// The groups this combiner reaches.
    fn everyone(&self) -> impl Iterator<Item = &Holders> {
        core::iter::once(&self.now)
            .chain(&self.former)
            .chain(&self.backups)
    }

    /// A channel to member `member` of a group, which must prove that
    /// group's key for the number. If this combiner runs in an enclave,
    /// the member is shown the evidence for its identity key first. If
    /// the group's members are to show theirs, the member's is then
    /// asked for and checked.
    fn channel(&self, holders: &Holders, member: u8) -> Result<Channel<Box<dyn Stream>>> {
        let key = holders
            .group
            .member(member)
            .ok_or(Error::InvalidInput("no such member"))?;
        let stream = (holders.dial)(member).map_err(|error| Error::Backend(Box::new(error)))?;
        let mut channel = Channel::connect(stream, key, Some(&self.identity))?;
        if self.vouches {
            let statement = vouch::statement(&channel, &self.identity, self.tee.as_deref())?;
            let request = [&[KIND_VOUCH][..], &statement.to_bytes()].concat();
            release::exchange(&mut channel, &request)?;
        }
        if let Some(policy) = &holders.evidence {
            let statement = release::exchange(&mut channel, &[KIND_SHOW])?;
            let statement = Attestation::from_bytes(&statement).map_err(|_| {
                Error::InvalidInput("a member's evidence for its identity key cannot be read")
            })?;
            vouch::judge(&statement, policy, Some(key), channel.binding())
                .map_err(|rejection| Error::Backend(Box::new(rejection)))?;
        }
        Ok(channel)
    }

    /// The record of the secret with this context, from what was stored
    /// for it (6.4, step 1).
    fn record(&self, context: &[u8], stored: &[u8]) -> Result<Record> {
        let mut record = Record::from_bytes(stored).ok_or_else(corrupt)?;
        // Whatever the record says, the dealing in use and the backups
        // are not for forgetting (8.5, 10.7).
        let kept: Vec<_> = core::iter::once(&record.dealing)
            .chain(record.backups.iter().map(|backup| &backup.dealing))
            .map(Dealing::id)
            .collect();
        record.retired.retain(|id| !kept.contains(id));
        let dealings =
            core::iter::once(&record.dealing).chain(record.backups.iter().map(|b| &b.dealing));
        for dealing in dealings {
            if dealing.context() != context {
                return Err(Error::Store(
                    "a stored key record is for another key".to_owned(),
                ));
            }
        }
        Ok(record)
    }

    /// The group that holds the key of a record, which must be one this
    /// combiner reaches.
    fn holders(&self, record: &Record) -> Result<&Holders> {
        let holders = self
            .everyone()
            .find(|holders| holders.id == record.group)
            .ok_or_else(|| {
                Error::Store("a stored key record is for a key another group holds".to_owned())
            })?;
        if holders.group.fits(&record.dealing).is_err() {
            return Err(corrupt());
        }
        Ok(holders)
    }

    /// The record of the secret with this context, and the group that
    /// holds it.
    fn held(&self, context: &[u8], stored: &[u8]) -> Result<(Record, &Holders)> {
        let record = self.record(context, stored)?;
        let holders = self.holders(&record)?;
        Ok((record, holders))
    }

    /// This machine's key for receiving shares, made on first use.
    fn release_key(&self) -> Result<(KeyName, KemAlgorithm, Vec<u8>)> {
        let name = KeyName::internal(RELEASE_KEY)?;
        let info = match self.keys.load(&name) {
            Err(Error::KeyNotFound) => {
                let algorithm = RELEASE_ALGORITHMS
                    .into_iter()
                    .map(Algorithm::Kem)
                    .find(|algorithm| self.keys.protection_for(*algorithm).is_some())
                    .ok_or(Error::Unsupported {
                        capability: "a key to receive shares with",
                    })?;
                match self.keys.generate(&name, algorithm, &KeyPolicy::new()) {
                    Err(Error::KeyExists) => self.keys.load(&name)?,
                    other => other?,
                }
            }
            other => other?,
        };
        match info.algorithm {
            Algorithm::Kem(algorithm) => Ok((name, algorithm, info.public_key)),
            other => Err(Error::AlgorithmMismatch {
                existing: other.name(),
            }),
        }
    }

    /// Asks one member for its share (6.4, step 2), saying what for.
    fn ask(
        &self,
        holders: &Holders,
        member: u8,
        dealing: &Dealing,
        purpose: &[u8],
    ) -> Result<Share> {
        let (name, algorithm, public_key) = self.release_key()?;
        let mut channel = self.channel(holders, member)?;
        let share = release::ask(
            &mut channel,
            dealing,
            purpose,
            |binding| {
                let mut attestation = Attestation::of_kem_key(algorithm, &public_key, binding);
                if let Some(tee) = &self.tee {
                    attestation.evidence = Some(tee.attest(&attestation.report_data())?);
                }
                Ok((algorithm, public_key.clone(), attestation))
            },
            |ciphertext| self.keys.decapsulate(&name, ciphertext),
        )?;
        if share.party() != member {
            return Err(Error::ShareRejected {
                party: share.party(),
            });
        }
        Ok(share)
    }

    /// Collects enough shares to put a secret back together (6.4, steps 2
    /// and 3), telling each member asked what it is wanted for (9.3).
    fn collect(&self, holders: &Holders, dealing: &Dealing, purpose: Purpose<'_>) -> Result<Seed> {
        let note = self.note.as_ref().map(|note| note(&purpose));
        let operation = purpose.operation();
        let purpose = purpose
            .with_note(note.as_deref().unwrap_or_default())
            .to_bytes()?;
        let need = holders.group.threshold();
        let mut shares = Vec::with_capacity(usize::from(need));
        for member in 1..=holders.group.parties() {
            if shares.len() == usize::from(need) {
                break;
            }
            // A member whose role rules this out would only refuse.
            let role = holders.roles.get(usize::from(member) - 1);
            if role.is_some_and(|role| !role.allows(operation)) {
                continue;
            }
            if let Ok(share) = self.ask(holders, member, dealing, &purpose) {
                shares.push(share);
            }
        }
        if shares.len() < usize::from(need) {
            return Err(Error::QuorumUnavailable {
                have: shares.len() as u8,
                need,
            });
        }
        dealing.combine(&shares)
    }

    /// Gives every member of this combiner's group its share (6.3, step
    /// 3). The error is that of the first member that did not take one.
    fn deliver(&self, dealing: &Dealing, shares: &[Share]) -> Result<()> {
        self.deliver_to(&self.now, dealing, shares)
    }

    /// Gives every member of a group its share.
    fn deliver_to(&self, holders: &Holders, dealing: &Dealing, shares: &[Share]) -> Result<()> {
        shares.iter().try_for_each(|share| {
            let mut channel = self.channel(holders, share.party())?;
            holders
                .group
                .deliver_as(&mut channel, dealing, share, &[KIND_TAKE])
                .map(drop)
        })
    }

    /// Tells every member of a group to forget its shares of these
    /// dealings. Returns, for each dealing, how many members now hold
    /// none.
    fn forget_among(&self, holders: &Holders, dealings: &[[u8; ID_LEN]]) -> Vec<u8> {
        let mut gone = vec![0; dealings.len()];
        if dealings.is_empty() {
            return gone;
        }
        for member in 1..=holders.group.parties() {
            let Ok(mut channel) = self.channel(holders, member) else {
                continue;
            };
            for (dealing, gone) in dealings.iter().zip(&mut gone) {
                let request = [&[KIND_FORGET][..], dealing].concat();
                if release::exchange(&mut channel, &request).is_ok() {
                    *gone += 1;
                }
            }
        }
        gone
    }

    /// Asks every member of a group which dealings with this context it
    /// holds shares of (12.4).
    fn survey(&self, holders: &Holders, context: &[u8]) -> Result<Survey> {
        if context.len() > MAX_CONTEXT_LEN {
            return Err(Error::InvalidInput("the context is too long"));
        }
        let request = [&[KIND_DEALINGS][..], context].concat();
        let mut answered = 0;
        let mut found: Vec<Found> = Vec::new();
        for member in 1..=holders.group.parties() {
            let Ok(mut channel) = self.channel(holders, member) else {
                continue;
            };
            let Ok(answer) = release::exchange(&mut channel, &request) else {
                continue;
            };
            let Some(dealings) = read_dealings(&answer) else {
                continue;
            };
            answered += 1;
            for dealing in dealings {
                if dealing.context() != context {
                    continue;
                }
                match found.iter_mut().find(|found| found.dealing == dealing) {
                    Some(found) if !found.holders.contains(&member) => found.holders.push(member),
                    Some(_) => {}
                    None => found.push(Found {
                        dealing,
                        holders: vec![member],
                    }),
                }
            }
        }
        found.sort_by_key(|found| core::cmp::Reverse(found.holders.len()));
        Ok(Survey { answered, found })
    }

    /// Has every member this combiner reaches forget the retired dealings
    /// of a record, and strikes off the ones that they all did (8.4).
    /// Returns whether the record changed.
    fn clear_up(&self, record: &mut Record) -> bool {
        let mut everywhere = vec![true; record.retired.len()];
        for holders in self.everyone() {
            let gone = self.forget_among(holders, &record.retired);
            for (everywhere, gone) in everywhere.iter_mut().zip(gone) {
                *everywhere &= gone == holders.group.parties();
            }
        }
        let before = record.retired.len();
        let mut everywhere = everywhere.into_iter();
        record
            .retired
            .retain(|_| !everywhere.next().unwrap_or(false));
        record.retired.len() != before
    }
}

impl SeedSource for Combiner {
    fn provider(&self) -> Provider {
        Provider::VirtualEnclave
    }

    fn protection(&self) -> Protection {
        Protection::SharedAtRest
    }

    /// Makes a secret and deals it to the group (6.3). What is stored is
    /// the record of 8.8: the group, the dealing, and nothing secret.
    ///
    /// Every member has to take its share. If one refuses or cannot be
    /// reached, the error is that member's, and the others are told to
    /// forget theirs.
    fn create(&self, context: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Seed)> {
        if self.task != Task::Move {
            return Err(Error::Unsupported {
                capability: "making a key in a group that holds backups",
            });
        }
        // A secret the members hold already under this context is a key
        // whose record was lost: it is rebuilt, not made again (12.5).
        let group = &self.now.group;
        // A member that does not answer will not take a share either, and
        // the delivery below says why.
        let survey = self.survey(&self.now, context)?;
        if survey.usable(group).next().is_some() {
            return Err(Error::KeyExists);
        }
        // What is left is of a key that was removed: fewer than the
        // threshold hold it.
        let left: Vec<_> = survey.ids().collect();
        self.forget_among(&self.now, &left);

        let seed = soft::random_seed()?;
        let (dealing, shares) = deal(&seed, group.threshold(), group.parties(), context)?;
        if let Err(error) = self.deliver(&dealing, &shares) {
            // Nobody will use this secret, so what is left of it is no
            // one's key.
            self.forget_among(&self.now, &[dealing.id()]);
            return Err(error);
        }
        let record = Record {
            group: self.now.id,
            dealing,
            backups: Vec::new(),
            retired: Vec::new(),
        };
        Ok((record.to_bytes()?, seed))
    }

    /// Collects enough shares to put the secret back together (6.4).
    ///
    /// Fails with [`Error::QuorumUnavailable`] if too few members give
    /// theirs.
    fn recover(&self, context: &[u8], stored: &[u8], wanted: Use<'_>) -> Result<Seed> {
        let (record, holders) = self.held(context, stored)?;
        self.collect(holders, &record.dealing, Purpose::of(wanted)?)
    }

    /// Has the members forget their shares (6.5).
    ///
    /// Fails with [`Error::QuorumUnavailable`] unless so many did that
    /// fewer than the threshold are left, and with
    /// [`Error::InvalidInput`] if the key has a backup: that has to be
    /// forgotten first (10.5).
    fn forget(&self, context: &[u8], stored: &[u8]) -> Result<()> {
        let (mut record, holders) = self.held(context, stored)?;
        if !record.backups.is_empty() {
            return Err(Error::InvalidInput(
                "the key has a backup, which has to be forgotten first",
            ));
        }
        let have = self.forget_among(holders, &[record.dealing.id()])[0];
        let need = holders.group.parties() - holders.group.threshold() + 1;
        if have < need {
            return Err(Error::QuorumUnavailable { have, need });
        }
        // Whatever an earlier refresh left behind goes too, as far as the
        // members can be reached.
        self.clear_up(&mut record);
        Ok(())
    }

    /// The contexts of every dealing the members of this combiner's group
    /// hold shares of (12.3).
    ///
    /// Fails with [`Error::QuorumUnavailable`] unless at least the
    /// threshold of the members answer: fewer could leave out a key that
    /// can still be used.
    fn contexts(&self) -> Result<Vec<Vec<u8>>> {
        self.plain("rebuilding records while moving or backing up keys")?;
        let group = &self.now.group;
        let mut contexts = std::collections::BTreeSet::new();
        let mut answered = 0;
        for member in 1..=group.parties() {
            if let Ok(theirs) = self.contexts_of(member) {
                answered += 1;
                contexts.extend(theirs);
            }
        }
        if answered < group.threshold() {
            return Err(Error::QuorumUnavailable {
                have: answered,
                need: group.threshold(),
            });
        }
        Ok(contexts.into_iter().collect())
    }

    /// Makes the record of a key again from what the members of this
    /// combiner's group hold (12.4).
    ///
    /// A record that names a dealing the threshold of members hold, and
    /// lists every other dealing that they could use, is kept. Otherwise
    /// the combiner puts the secret together from the dealing the most
    /// members hold, as "deal again" to its own group, and deals it again:
    /// the record names the new dealing if every member took it, and the
    /// one it was put together from if not. Every other dealing found, and
    /// whatever the old record named, is retired and cleared up.
    ///
    /// The key is gone if every member answered and no dealing is held by
    /// the threshold of them, and the record names no backup.
    ///
    /// Then, for each group [`with_backup_group`](Combiner::with_backup_group),
    /// the key's backup there is found and, if the record does not name
    /// it, made again (12.4, step 7).
    fn rebuild(
        &self,
        context: &[u8],
        stored: Option<&[u8]>,
        found: &mut dyn FnMut(&Seed) -> Result<()>,
        save: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<Rebuild> {
        self.plain("rebuilding records while moving or backing up keys")?;
        if self.backups.iter().any(|backup| backup.id == self.now.id) {
            return Err(Error::InvalidInput(
                "a backup has to be held by another group than the key",
            ));
        }
        let kept = stored
            .map(|stored| self.record(context, stored))
            .transpose()?;
        if kept
            .as_ref()
            .is_some_and(|kept| kept.backup_of(&self.now.id).is_some())
        {
            return Err(Error::InvalidInput(
                "this group holds a backup of the key, and cannot hold the key too",
            ));
        }
        let group = &self.now.group;
        let survey = self.survey(&self.now, context)?;
        if survey.answered < group.threshold() {
            return Err(Error::QuorumUnavailable {
                have: survey.answered,
                need: group.threshold(),
            });
        }
        // What the backups' members hold, asked before anything changes.
        let mut backups = Vec::with_capacity(self.backups.len());
        for holders in &self.backups {
            let survey = self.survey(holders, context)?;
            if survey.answered < holders.group.threshold() {
                return Err(Error::QuorumUnavailable {
                    have: survey.answered,
                    need: holders.group.threshold(),
                });
            }
            backups.push((holders, survey));
        }

        // The record is current if the members can use the dealing it
        // names and it lists every other they could.
        let current = kept.as_ref().is_some_and(|kept| {
            let in_use = kept.dealing.id();
            let named = survey
                .usable(group)
                .any(|found| found.dealing.id() == in_use);
            let listed = survey.usable(group).all(|found| {
                let id = found.dealing.id();
                id == in_use || kept.retired.contains(&id)
            });
            kept.group == self.now.id && named && listed
        });

        let mut record = match kept {
            Some(kept) if current => kept,
            kept => {
                let Some(record) =
                    self.rebuild_held(context, kept, &survey, &backups, found, save)?
                else {
                    return Ok(Rebuild::Gone);
                };
                record
            }
        };

        let mut changed = !current;
        for (holders, survey) in &backups {
            changed |= self.rebuild_backup(context, &mut record, holders, survey, found, save)?;
        }
        Ok(if changed {
            Rebuild::Rebuilt
        } else {
            Rebuild::Current
        })
    }

    /// Deals the secret again, to this combiner's group (8.3): a refresh
    /// if that group holds it already, a reshare if the group this
    /// combiner is [`moving_from`](Combiner::moving_from) does, and a
    /// restore if that group holds a backup of it (10.4).
    ///
    /// Every member of the group has to take its new share. If one refuses
    /// or cannot be reached, the error is that member's and the key stays
    /// as it was. Old shares that a member could not be told to forget are
    /// kept on the record, and it is asked again next time.
    ///
    /// A combiner that is [`backing_up`](Combiner::backing_up) gives its
    /// group a backup of the secret instead (10.3), and one that is
    /// [`forgetting_backups`](Combiner::forgetting_backups) has its group
    /// forget the one it holds (10.5).
    fn renew(
        &self,
        context: &[u8],
        stored: &[u8],
        save: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let mut record = self.record(context, stored)?;
        if self.task == Task::ForgetBackup {
            return self.forget_backup(&mut record, save);
        }

        // Where the secret comes from: the group that holds the key or,
        // to restore, a backup.
        let backup = record.backup_of(&self.now.id);
        let (holders, source) = match self.task {
            Task::BackUp if record.group == self.now.id => {
                return Err(Error::InvalidInput(
                    "a backup has to be held by another group than the key",
                ));
            }
            Task::Move if backup.is_some() => {
                return Err(Error::InvalidInput(
                    "this group holds a backup of the key, and cannot hold the key too",
                ));
            }
            Task::Move => match (self.holders(&record), &self.former) {
                (Ok(holders), _) => (holders, &record.dealing),
                (Err(unreached), Some(former)) => {
                    let Some(at) = record.backup_of(&former.id) else {
                        return Err(unreached);
                    };
                    let dealing = &record.backups[at].dealing;
                    former.group.fits(dealing).map_err(|_| corrupt())?;
                    (former, dealing)
                }
                (Err(unreached), None) => return Err(unreached),
            },
            _ => (self.holders(&record)?, &record.dealing),
        };
        let purpose = Purpose::dealing_to(&self.now.id);
        let seed = self.collect(holders, source, purpose)?;
        let group = &self.now.group;
        let (dealing, shares) = deal(&seed, group.threshold(), group.parties(), context)?;
        drop(seed);

        // A group that is to hold a backup may hold dealings of the key
        // that no record names: a backup whose record was made again from
        // nothing (12.6). They go on the record, to be forgotten.
        if self.task == Task::BackUp {
            let kept: Vec<_> = core::iter::once(&record.dealing)
                .chain(record.backups.iter().map(|backup| &backup.dealing))
                .map(Dealing::id)
                .collect();
            for id in self.survey(&self.now, context)?.ids() {
                if !kept.contains(&id) && !record.retired.contains(&id) {
                    record.retired.push(id);
                }
            }
        }

        // Written down before any share of it leaves.
        record.retired.push(dealing.id());
        save(&record.to_bytes()?)?;

        let delivered = self.deliver(&dealing, &shares);
        drop(shares);
        if delivered.is_ok() {
            let new = dealing.id();
            record.retired.retain(|id| *id != new);
            let replaced = if self.task == Task::BackUp {
                let backup = Backup {
                    group: self.now.id,
                    dealing,
                };
                match backup_at(backup, &mut record.backups) {
                    Some(old) => old.dealing.id(),
                    None => new,
                }
            } else {
                record.group = self.now.id;
                core::mem::replace(&mut record.dealing, dealing).id()
            };
            if replaced != new {
                record.retired.push(replaced);
            }
            save(&record.to_bytes()?)?;
        }
        if self.clear_up(&mut record) {
            save(&record.to_bytes()?)?;
        }
        delivered
    }
}

impl Combiner {
    /// Fails unless this combiner works with its own group alone.
    fn plain(&self, capability: &'static str) -> Result<()> {
        if self.task != Task::Move || self.former.is_some() {
            return Err(Error::Unsupported { capability });
        }
        Ok(())
    }

    /// Every context one member holds a dealing with, asked for a page at
    /// a time (12.3).
    fn contexts_of(&self, member: u8) -> Result<Vec<Vec<u8>>> {
        let mut channel = self.channel(&self.now, member)?;
        let mut contexts: Vec<Vec<u8>> = Vec::new();
        loop {
            let request = match contexts.last() {
                None => vec![KIND_CONTEXTS, 0],
                Some(last) => [&[KIND_CONTEXTS, 1][..], last].concat(),
            };
            let answer = release::exchange(&mut channel, &request)?;
            let page = read_contexts(&answer).ok_or(Error::InvalidInput(
                "a member's list of keys could not be read",
            ))?;
            // Each page must carry on from the last, or the member is
            // going round in circles.
            if page.is_empty() {
                return Ok(contexts);
            }
            if page
                .first()
                .zip(contexts.last())
                .is_some_and(|(first, last)| first <= last)
            {
                return Err(Error::InvalidInput(
                    "a member's list of keys is out of order",
                ));
            }
            contexts.extend(page);
        }
    }

    /// Has this combiner's group forget its backup of a key, if it holds
    /// one (10.5).
    fn forget_backup(
        &self,
        record: &mut Record,
        save: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let Some(at) = record.backup_of(&self.now.id) else {
            return Ok(());
        };
        let group = &self.now.group;
        let id = record.backups[at].dealing.id();
        let have = self.forget_among(&self.now, &[id])[0];
        let need = group.parties() - group.threshold() + 1;
        if have < need {
            return Err(Error::QuorumUnavailable { have, need });
        }
        record.backups.remove(at);
        // Whoever did not answer is asked again when the key is next
        // dealt again.
        if have < group.parties() {
            record.retired.push(id);
        }
        save(&record.to_bytes()?)
    }

    /// 12.4, steps 3 to 6: the record of a key whose record is missing or
    /// not current, made again from what the group's members hold. `None`
    /// if the key is gone.
    fn rebuild_held(
        &self,
        context: &[u8],
        kept: Option<Record>,
        survey: &Survey,
        backups: &[(&Holders, Survey)],
        found: &mut dyn FnMut(&Seed) -> Result<()>,
        save: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<Option<Record>> {
        let group = &self.now.group;
        // Most held first; of those held as widely, the one the record
        // names.
        let named = kept.as_ref().map(|kept| kept.dealing.id());
        let mut usable: Vec<&Found> = survey.usable(group).collect();
        usable.sort_by_key(|found| {
            (
                core::cmp::Reverse(found.holders.len()),
                Some(found.dealing.id()) != named,
            )
        });
        if usable.is_empty() {
            // Another group may still hold it: this one cannot say.
            if kept.as_ref().is_some_and(|kept| kept.group != self.now.id) {
                return Err(Error::Store(
                    "a stored key record is for a key another group holds".to_owned(),
                ));
            }
            let backed_up = backups
                .iter()
                .any(|(holders, survey)| survey.usable(&holders.group).next().is_some());
            if backed_up || kept.as_ref().is_some_and(|kept| !kept.backups.is_empty()) {
                return Err(Error::Store(
                    "the group holds no usable share of the key: restore it from its backup"
                        .to_owned(),
                ));
            }
            if survey.answered < group.parties() {
                return Err(Error::QuorumUnavailable {
                    have: survey.answered,
                    need: group.parties(),
                });
            }
            // What is left, fewer than the threshold hold.
            let mut left: Vec<_> = survey.ids().collect();
            if let Some(kept) = &kept {
                left.push(kept.dealing.id());
                left.extend(&kept.retired);
            }
            left.sort_unstable();
            left.dedup();
            self.forget_among(&self.now, &left);
            for (holders, survey) in backups {
                self.forget_among(holders, &survey.ids().collect::<Vec<_>>());
            }
            return Ok(None);
        }

        let mut failure = None;
        let mut collected = None;
        for candidate in usable {
            let purpose = Purpose::dealing_to(&self.now.id);
            match self.collect(&self.now, &candidate.dealing, purpose) {
                Ok(seed) => {
                    collected = Some((seed, candidate.dealing.clone()));
                    break;
                }
                Err(error) => failure = Some(error),
            }
        }
        let Some((seed, source)) = collected else {
            return Err(failure.unwrap_or(Error::QuorumUnavailable {
                have: 0,
                need: group.threshold(),
            }));
        };
        found(&seed)?;
        let (dealing, shares) = deal(&seed, group.threshold(), group.parties(), context)?;
        drop(seed);

        // Everything else found, and whatever the old record named, is
        // retired; so is the new dealing, until every member has it.
        let mut retired: Vec<[u8; ID_LEN]> = survey.ids().collect();
        let mut backups = Vec::new();
        if let Some(kept) = kept {
            retired.push(kept.dealing.id());
            retired.extend(kept.retired);
            backups = kept.backups;
        }
        retired.push(dealing.id());
        let source_id = source.id();
        retired.retain(|id| *id != source_id);
        retired.sort_unstable();
        retired.dedup();
        let mut record = Record {
            group: self.now.id,
            dealing: source,
            backups,
            retired,
        };
        // Written down before any share of it leaves.
        save(&record.to_bytes()?)?;

        let delivered = self.deliver(&dealing, &shares);
        drop(shares);
        if delivered.is_ok() {
            let new = dealing.id();
            record.retired.retain(|id| *id != new);
            let replaced = core::mem::replace(&mut record.dealing, dealing).id();
            record.retired.push(replaced);
            save(&record.to_bytes()?)?;
        }
        if self.clear_up(&mut record) {
            save(&record.to_bytes()?)?;
        }
        Ok(Some(record))
    }

    /// 12.4, step 7: the key's backup in one group that holds backups,
    /// found from what that group's members hold (`survey`) and made
    /// again if the record does not name it. Returns whether the record
    /// changed.
    ///
    /// The backup's members are the authority on whether there is one: a
    /// dealing the threshold of them hold is one. It is not taken on their
    /// word, which no public key could check, but made again from the
    /// group that holds the key, and what they held is forgotten.
    fn rebuild_backup(
        &self,
        context: &[u8],
        record: &mut Record,
        holders: &Holders,
        survey: &Survey,
        found: &mut dyn FnMut(&Seed) -> Result<()>,
        save: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<bool> {
        let named = record
            .backup_of(&holders.id)
            .map(|at| record.backups[at].dealing.id());
        let usable = survey.usable(&holders.group).next().is_some();
        let named_usable = named.is_some_and(|named| {
            survey
                .usable(&holders.group)
                .any(|found| found.dealing.id() == named)
        });
        // Dealings the members hold that the record does not list.
        let unlisted = |record: &Record| -> Vec<[u8; ID_LEN]> {
            survey
                .ids()
                .filter(|id| Some(*id) != named && !record.retired.contains(id))
                .collect()
        };

        if named_usable || (!usable && survey.answered < holders.group.parties()) {
            // The backup on record is good, or the members that did not
            // answer may hold it: whatever else turned up is cleared up.
            let unlisted = unlisted(record);
            if unlisted.is_empty() {
                return Ok(false);
            }
            record.retired.extend(unlisted);
            save(&record.to_bytes()?)?;
            if self.clear_up(record) {
                save(&record.to_bytes()?)?;
            }
            return Ok(true);
        }

        if !usable {
            // Every member answered and fewer than the threshold hold
            // anything: there is no backup here, whatever the record says.
            let mut unlisted = unlisted(record);
            if let Some(at) = record.backup_of(&holders.id) {
                unlisted.push(record.backups.remove(at).dealing.id());
            }
            if unlisted.is_empty() {
                return Ok(false);
            }
            record.retired.extend(unlisted);
            save(&record.to_bytes()?)?;
            if self.clear_up(record) {
                save(&record.to_bytes()?)?;
            }
            return Ok(true);
        }

        // The members hold a backup the record does not name: it is made
        // again from the group that holds the key, as in 10.3.
        let purpose = Purpose::dealing_to(&holders.id);
        let seed = self.collect(&self.now, &record.dealing, purpose)?;
        found(&seed)?;
        let backup_group = &holders.group;
        let (dealing, shares) = deal(
            &seed,
            backup_group.threshold(),
            backup_group.parties(),
            context,
        )?;
        drop(seed);

        // What they hold, and the new dealing until they all have it, are
        // retired before any share of it leaves. The backup on record, if
        // any, stays one until then.
        let new = dealing.id();
        record.retired.extend(unlisted(record));
        record.retired.push(new);
        save(&record.to_bytes()?)?;

        let delivered = self.deliver_to(holders, &dealing, &shares);
        drop(shares);
        if delivered.is_ok() {
            record.retired.retain(|id| *id != new);
            let backup = Backup {
                group: holders.id,
                dealing,
            };
            if let Some(old) = backup_at(backup, &mut record.backups) {
                record.retired.push(old.dealing.id());
            }
            save(&record.to_bytes()?)?;
        }
        if self.clear_up(record) {
            save(&record.to_bytes()?)?;
        }
        delivered.map(|()| true)
    }
}

/// State that cannot be put back (`SPEC.md`, section 11): the members of
/// this combiner's group remember which version of a state is the
/// latest.
impl Combiner {
    /// More than half of the members: how many must hold a version for
    /// it to be recorded, and how many must answer at a start.
    fn majority(&self) -> u8 {
        self.now.group.parties() / 2 + 1
    }

    /// Records a version of the state with this [id](crate::state::id)
    /// with the members (11.3, steps 2 and 3). Store the state before
    /// calling this, and act on it only if this returns `Ok`.
    ///
    /// Every member is asked. Recording the same version again does no
    /// harm.
    ///
    /// # Errors
    ///
    /// [`Error::RolledBack`] if a member holds a newer version, or
    /// another with this number: the state is not the latest, and must
    /// not be used. [`Error::QuorumUnavailable`] if no more than half of
    /// the members took the version; it can be tried again.
    pub fn record_state(&self, state: &[u8; ID_LEN], version: &Version) -> Result<()> {
        let request = [&[KIND_RECORD][..], state, &version.to_bytes()].concat();
        let mut have = 0;
        let mut overtaken = false;
        for member in 1..=self.now.group.parties() {
            let Ok(mut channel) = self.channel(&self.now, member) else {
                continue;
            };
            match release::exchange(&mut channel, &request) {
                Ok(_) => have += 1,
                Err(Error::Refused { reason }) if reason == release::HOLDS_NEWER => {
                    overtaken = true;
                }
                Err(_) => {}
            }
        }
        let need = self.majority();
        match () {
            () if overtaken => Err(Error::RolledBack),
            () if have < need => Err(Error::QuorumUnavailable { have, need }),
            () => Ok(()),
        }
    }

    /// Checks that a state read from storage is the latest the members
    /// know of (11.4, steps 2 and 3). `stored` is the version of what was
    /// found, or `None` if there was no state.
    ///
    /// A state that passes is then recorded
    /// ([`record_state`](Self::record_state)) before it is acted on,
    /// which finishes a change that was cut short.
    ///
    /// # Errors
    ///
    /// [`Error::RolledBack`] if a member holds a newer version, or
    /// another with the same number: the storage was put back, or
    /// changed from somewhere else, and the state must not be used.
    /// [`Error::QuorumUnavailable`] if no more than half of the members
    /// answered.
    pub fn check_state(&self, state: &[u8; ID_LEN], stored: Option<&Version>) -> Result<()> {
        let request = [&[KIND_HELD][..], state].concat();
        let mut have = 0;
        for member in 1..=self.now.group.parties() {
            let Ok(mut channel) = self.channel(&self.now, member) else {
                continue;
            };
            let Ok(answer) = release::exchange(&mut channel, &request) else {
                continue;
            };
            match Version::from_bytes(&answer) {
                Some(Some(held)) if held.overtakes(stored) => return Err(Error::RolledBack),
                Some(_) => have += 1,
                None => {}
            }
        }
        let need = self.majority();
        if have < need {
            return Err(Error::QuorumUnavailable { have, need });
        }
        Ok(())
    }
}

/// The dealings of a member's answer to `09` (12.3).
fn read_dealings(mut answer: &[u8]) -> Option<Vec<Dealing>> {
    let mut dealings = Vec::new();
    while !answer.is_empty() {
        let (len, rest) = answer.split_first_chunk::<2>()?;
        let (dealing, rest) = rest.split_at_checked(usize::from(u16::from_be_bytes(*len)))?;
        dealings.push(Dealing::from_bytes(dealing).ok()?);
        answer = rest;
    }
    Some(dealings)
}

/// The contexts of a member's answer to `08` (12.3), which must be in
/// order.
fn read_contexts(mut answer: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut contexts: Vec<Vec<u8>> = Vec::new();
    while let Some((&len, rest)) = answer.split_first() {
        let (context, rest) = rest.split_at_checked(usize::from(len))?;
        if contexts
            .last()
            .is_some_and(|last| last.as_slice() >= context)
        {
            return None;
        }
        contexts.push(context.to_vec());
        answer = rest;
    }
    Some(contexts)
}

/// Puts a backup on the list, in the place of the one its group held
/// before, which is returned.
fn backup_at(backup: Backup, backups: &mut Vec<Backup>) -> Option<Backup> {
    match backups.iter().position(|old| old.group == backup.group) {
        Some(at) => Some(core::mem::replace(&mut backups[at], backup)),
        None => {
            backups.push(backup);
            None
        }
    }
}

fn corrupt() -> Error {
    Error::Store("a stored key record is corrupt".to_owned())
}

impl fmt::Debug for Combiner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Combiner")
            .field("group", &self.now.group)
            .field(
                "moving",
                &(self.task == Task::Move && self.former.is_some()),
            )
            .field("backing_up", &(self.task == Task::BackUp))
            .field("attested", &self.tee.is_some())
            .field("members_attested", &self.now.evidence.is_some())
            .finish_non_exhaustive()
    }
}

/// Opens a TCP connection that gives up on a member that stays silent.
fn connect(address: &str) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "the address names no host");
    for address in address.to_socket_addrs()? {
        match TcpStream::connect_timeout(&address, TIMEOUT) {
            Ok(stream) => {
                stream.set_read_timeout(Some(TIMEOUT))?;
                stream.set_write_timeout(Some(TIMEOUT))?;
                return Ok(stream);
            }
            Err(error) => last = error,
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::net::{SocketAddr, TcpListener};
    use std::sync::Mutex;

    use enclaveme_core::{KeyStore, SigAlgorithm};
    use enclaveme_verify::Policy;

    use super::*;
    use crate::member::Member;
    use crate::member::testing::{Machine, MemoryStore, machine};
    use crate::purpose::Operation;

    /// Three members listening on this machine, any two of which are
    /// enough, and a combiner that reaches them.
    struct Setup {
        group: Group,
        members: Vec<Arc<Member>>,
        machines: Vec<Machine>,
        addresses: Vec<SocketAddr>,
        combiner: Machine,
        /// Members the combiner cannot reach, by number.
        down: Arc<Mutex<HashSet<u8>>>,
        /// How many more connections a member takes before the combiner
        /// can no longer reach it. No entry is no limit.
        allowed: Arc<Mutex<HashMap<u8, usize>>>,
        /// What the combiner keeps: nothing secret.
        records: Arc<MemoryStore>,
    }

    fn setup() -> Setup {
        setup_with(Policy::new(), |member| member)
    }

    fn setup_with(policy: Policy, configure: impl Fn(Member) -> Member) -> Setup {
        setup_from(|group, machine, combiner| {
            let member = Member::new(
                group,
                machine.identity.clone(),
                combiner,
                policy.clone(),
                machine.keys.clone(),
                machine.store.clone(),
            );
            configure(member.unwrap())
        })
    }

    /// Members that know their combiner by its vouching alone. With no
    /// hardware to give evidence, their policy asks for none; the messages
    /// are the same.
    fn setup_vouching() -> Setup {
        setup_from(|group, machine, _| {
            Member::vouched_for_tests(
                group,
                machine.identity.clone(),
                Policy::new(),
                machine.keys.clone(),
                machine.store.clone(),
            )
        })
    }

    /// `make` is given the group, a member's machine and the combiner's
    /// identity key.
    fn setup_from(make: impl Fn(Group, &Machine, &[u8]) -> Member) -> Setup {
        let combiner = machine();
        let machines: Vec<Machine> = (0..3).map(|_| machine()).collect();
        let keys: Vec<&[u8]> = machines.iter().map(|m| m.identity.public_key()).collect();
        let group = Group::new(2, &keys).unwrap();

        let mut members = Vec::new();
        let mut addresses = Vec::new();
        for machine in &machines {
            let member = make(group.clone(), machine, combiner.identity.public_key());
            let member = Arc::new(member);
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            addresses.push(listener.local_addr().unwrap());
            let serving = member.clone();
            std::thread::spawn(move || serving.listen(&listener));
            members.push(member);
        }
        Setup {
            group,
            members,
            machines,
            addresses,
            combiner,
            down: Arc::default(),
            allowed: Arc::default(),
            records: Arc::default(),
        }
    }

    /// The same machine again: what a process that starts again finds.
    fn same(machine: &Machine) -> Machine {
        Machine {
            keys: machine.keys.clone(),
            store: machine.store.clone(),
            identity: machine.identity.clone(),
        }
    }

    /// Starts a member of the group on each machine, in the group's
    /// order, each knowing its combiner by the identity key given.
    fn start(threshold: u8, machines: &[Machine], combiner: &[u8]) -> Started {
        start_with(threshold, machines, combiner, |member| member)
    }

    /// [`start`], with each member set up further before it starts.
    fn start_with(
        threshold: u8,
        machines: &[Machine],
        combiner: &[u8],
        configure: impl Fn(Member) -> Member,
    ) -> Started {
        let keys: Vec<&[u8]> = machines.iter().map(|m| m.identity.public_key()).collect();
        let group = Group::new(threshold, &keys).unwrap();
        let (members, addresses) = machines
            .iter()
            .map(|machine| serve_with(&group, machine, combiner, &configure))
            .unzip();
        Started {
            group,
            members,
            addresses,
        }
    }

    /// Starts this machine as a member of the group, and says where it
    /// listens.
    fn serve(group: &Group, machine: &Machine, combiner: &[u8]) -> (Arc<Member>, SocketAddr) {
        serve_with(group, machine, combiner, |member| member)
    }

    /// [`serve`], with the member set up further before it starts.
    fn serve_with(
        group: &Group,
        machine: &Machine,
        combiner: &[u8],
        configure: impl FnOnce(Member) -> Member,
    ) -> (Arc<Member>, SocketAddr) {
        let member = Member::new(
            group.clone(),
            machine.identity.clone(),
            combiner,
            Policy::new(),
            machine.keys.clone(),
            machine.store.clone(),
        );
        let member = Arc::new(configure(member.unwrap()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let serving = member.clone();
        std::thread::spawn(move || serving.listen(&listener));
        (member, address)
    }

    /// A group whose members are listening.
    struct Started {
        group: Group,
        members: Vec<Arc<Member>>,
        addresses: Vec<SocketAddr>,
    }

    impl Started {
        /// A combiner on `machine` that reaches these members.
        fn combiner(&self, machine: &Machine) -> Combiner {
            combiner_at(&self.group, machine, self.addresses.clone())
        }
    }

    /// A combiner on `machine` for `group`, which reaches the members at
    /// these addresses.
    fn combiner_at(group: &Group, machine: &Machine, addresses: Vec<SocketAddr>) -> Combiner {
        Combiner::new(
            group.clone(),
            machine.identity.clone(),
            machine.keys.clone(),
            None,
            move |member| TcpStream::connect(addresses[usize::from(member) - 1]),
        )
    }

    /// An address where nobody listens: a machine that is gone.
    fn nowhere() -> SocketAddr {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    }

    /// Which of these members hold a share of the dealing, by number.
    fn holding(members: &[Arc<Member>], dealing: &[u8; ID_LEN]) -> Vec<u8> {
        members
            .iter()
            .filter(|member| member.holds(dealing).unwrap())
            .map(|member| member.number())
            .collect()
    }

    /// How many shares these machines hold between them, of anything.
    fn shares_on(machines: &[Machine]) -> usize {
        let shares = |machine: &Machine| {
            let names = machine.store.list().unwrap();
            names
                .iter()
                .filter(|name| name.as_str().starts_with("_share-"))
                .count()
        };
        machines.iter().map(shares).sum()
    }

    impl Setup {
        fn combiner_as(&self, machine: &Machine) -> Combiner {
            self.combiner_for(self.group.clone(), machine)
        }

        /// A combiner on `machine` that takes these members for the
        /// members of `group`.
        fn combiner_for(&self, group: Group, machine: &Machine) -> Combiner {
            let addresses = self.addresses.clone();
            let down = self.down.clone();
            let allowed = self.allowed.clone();
            Combiner::new(
                group,
                machine.identity.clone(),
                machine.keys.clone(),
                None,
                move |member| {
                    let refused = Err(io::Error::from(io::ErrorKind::ConnectionRefused));
                    if down.lock().unwrap().contains(&member) {
                        return refused;
                    }
                    match allowed.lock().unwrap().get_mut(&member) {
                        Some(0) => return refused,
                        Some(left) => *left -= 1,
                        None => {}
                    }
                    TcpStream::connect(addresses[usize::from(member) - 1])
                },
            )
        }

        /// The virtual enclave. Calling it again is the combiner's process
        /// starting again: the same machine and records, nothing else.
        fn enclave(&self) -> VirtualEnclave {
            VirtualEnclave::new(self.combiner_as(&self.combiner), self.records.clone())
        }

        fn set_down(&self, members: &[u8]) {
            *self.down.lock().unwrap() = members.iter().copied().collect();
        }

        /// Lets the combiner reach a member `connections` more times and
        /// then no more.
        fn allow(&self, member: u8, connections: usize) {
            self.allowed.lock().unwrap().insert(member, connections);
        }

        fn allow_all(&self) {
            self.allowed.lock().unwrap().clear();
        }

        /// What the combiner keeps for a key.
        fn record(&self, name: &KeyName) -> Record {
            let record = self.records.get(name).unwrap().unwrap();
            let record = enclaveme_core::record::KeyRecord::decode(&record).unwrap();
            Record::from_bytes(&record.private).unwrap()
        }

        /// The dealing behind a key, from the combiner's records.
        fn dealing(&self, name: &KeyName) -> Dealing {
            self.record(name).dealing
        }

        /// How many shares the members hold between them, of anything.
        fn shares_held(&self) -> usize {
            shares_on(&self.machines)
        }

        fn holders(&self, dealing: &Dealing) -> Vec<u8> {
            holding(&self.members, &dealing.id())
        }
    }

    fn name(name: &str) -> KeyName {
        KeyName::new(name).unwrap()
    }

    const SIG: Algorithm = Algorithm::Sig(SigAlgorithm::MlDsa87);

    #[test]
    fn a_group_holds_a_signing_key() {
        let setup = setup();
        let enclave = setup.enclave();
        let release = name("release");

        assert_eq!(enclave.protection_for(SIG), Some(Protection::SharedAtRest));
        let info = enclave.generate(&release, SIG, &KeyPolicy::new()).unwrap();
        assert_eq!(info.protection, Protection::SharedAtRest);
        assert_eq!(enclave.capabilities().provider, Provider::VirtualEnclave);

        let signature = enclave.sign(&release, b"message").unwrap();
        soft::verify(
            SigAlgorithm::MlDsa87,
            &info.public_key,
            b"message",
            &signature,
        )
        .unwrap();

        // Every member holds a share, and the combiner's record holds no
        // part of the key: only the dealing.
        let dealing = setup.dealing(&release);
        assert_eq!(setup.holders(&dealing), [1, 2, 3]);
        assert_eq!(dealing.threshold(), 2);

        // The combiner starts again and still has the key.
        let again = setup.enclave();
        assert_eq!(again.load(&release).unwrap(), info);
        let signature = again.sign(&release, b"again").unwrap();
        soft::verify(
            SigAlgorithm::MlDsa87,
            &info.public_key,
            b"again",
            &signature,
        )
        .unwrap();
    }

    #[test]
    fn a_group_holds_a_kem_key_and_seals() {
        let setup = setup();
        let enclave = setup.enclave();
        let inbox = name("inbox");
        let algorithm = KemAlgorithm::HybridP384MlKem1024;

        let info = enclave
            .generate(&inbox, algorithm.into(), &KeyPolicy::new())
            .unwrap();
        let (ciphertext, sent) = soft::encapsulate(algorithm, &info.public_key).unwrap();
        let received = enclave.decapsulate(&inbox, &ciphertext).unwrap();
        assert_eq!(sent.as_bytes(), received.as_bytes());

        let blob = enclave.seal(b"api token", b"aad").unwrap();
        assert_eq!(
            *setup.enclave().unseal(&blob, b"aad").unwrap(),
            *b"api token"
        );
        assert!(matches!(
            enclave.unseal(&blob, b"other"),
            Err(Error::UnsealFailed)
        ));

        // The wrong kind of key for the operation.
        assert!(matches!(
            enclave.sign(&inbox, b"message"),
            Err(Error::AlgorithmMismatch { .. })
        ));
    }

    #[test]
    fn any_threshold_of_members_is_enough_and_fewer_is_not() {
        let setup = setup();
        let enclave = setup.enclave();
        let key = name("key");
        let info = enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();

        for down in [[1], [2], [3]] {
            setup.set_down(&down);
            let signature = enclave.sign(&key, b"message").unwrap();
            soft::verify(
                SigAlgorithm::MlDsa87,
                &info.public_key,
                b"message",
                &signature,
            )
            .unwrap();
        }

        setup.set_down(&[1, 3]);
        assert!(matches!(
            enclave.sign(&key, b"message"),
            Err(Error::QuorumUnavailable { have: 1, need: 2 })
        ));
        setup.set_down(&[1, 2, 3]);
        assert!(matches!(
            enclave.sign(&key, b"message"),
            Err(Error::QuorumUnavailable { have: 0, need: 2 })
        ));
    }

    #[test]
    fn a_key_needs_every_member_to_be_made() {
        let setup = setup();
        let enclave = setup.enclave();
        let key = name("key");

        setup.set_down(&[3]);
        assert!(matches!(
            enclave.generate(&key, SIG, &KeyPolicy::new()),
            Err(Error::Backend(_))
        ));
        assert!(matches!(enclave.load(&key), Err(Error::KeyNotFound)));
        assert!(setup.records.list().unwrap().is_empty());
        // The members that did take a share were told to forget it.
        assert_eq!(setup.shares_held(), 0);

        setup.set_down(&[]);
        enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        assert!(matches!(
            enclave.generate(&key, SIG, &KeyPolicy::new()),
            Err(Error::KeyExists)
        ));
        assert_eq!(setup.holders(&setup.dealing(&key)), [1, 2, 3]);
    }

    #[test]
    fn a_deleted_key_is_forgotten_by_the_members() {
        let setup = setup();
        let enclave = setup.enclave();
        let key = name("key");
        let kept = name("kept");
        enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        enclave.generate(&kept, SIG, &KeyPolicy::new()).unwrap();
        let dealing = setup.dealing(&key);

        // With only one member reachable, a threshold of shares would be
        // left: the key is not deleted.
        setup.set_down(&[2, 3]);
        assert!(matches!(
            enclave.delete(&key),
            Err(Error::QuorumUnavailable { have: 1, need: 2 })
        ));
        assert!(enclave.load(&key).is_ok());
        assert_eq!(setup.holders(&dealing), [2, 3]);

        // With two, fewer than the threshold are left: it is.
        setup.set_down(&[3]);
        enclave.delete(&key).unwrap();
        assert!(matches!(enclave.load(&key), Err(Error::KeyNotFound)));
        assert!(matches!(enclave.delete(&key), Err(Error::KeyNotFound)));
        assert_eq!(setup.holders(&dealing), [3]);

        // The other key is untouched.
        setup.set_down(&[]);
        assert_eq!(setup.holders(&setup.dealing(&kept)), [1, 2, 3]);
        enclave.sign(&kept, b"message").unwrap();
    }

    #[test]
    fn members_take_shares_only_from_their_combiner() {
        let setup = setup();
        let impostor = machine();
        let enclave = VirtualEnclave::new(setup.combiner_as(&impostor), setup.records.clone());
        assert!(matches!(
            enclave.generate(&name("key"), SIG, &KeyPolicy::new()),
            Err(Error::Refused { .. })
        ));
        assert!(setup.records.list().unwrap().is_empty());
        assert_eq!(setup.shares_held(), 0);
    }

    #[test]
    fn only_the_groups_combiner_can_use_a_key() {
        let setup = setup();
        let key = name("key");
        setup
            .enclave()
            .generate(&key, SIG, &KeyPolicy::new())
            .unwrap();

        // Another machine with a copy of the combiner's records.
        let thief = machine();
        let enclave = VirtualEnclave::new(setup.combiner_as(&thief), setup.records.clone());
        assert!(enclave.load(&key).is_ok()); // public
        assert!(matches!(
            enclave.sign(&key, b"message"),
            Err(Error::QuorumUnavailable { have: 0, need: 2 })
        ));
        assert!(matches!(
            enclave.delete(&key),
            Err(Error::QuorumUnavailable { have: 0, need: 2 })
        ));
        assert_eq!(setup.holders(&setup.dealing(&key)), [1, 2, 3]);
    }

    #[test]
    fn the_members_policy_decides_who_combines() {
        // Members that insist on a hardware-protected combiner. This test
        // process is not one, so its identity key gets it nowhere.
        let hardware = Policy::at_least(enclaveme_core::Level::Hardware).any_measurement();
        let setup = setup_with(hardware, |member| member);
        let enclave = setup.enclave();
        assert!(matches!(
            enclave.generate(&name("key"), SIG, &KeyPolicy::new()),
            Err(Error::Refused { .. })
        ));

        // Nor does vouching with no evidence to show.
        let mut combiner = setup.combiner_as(&setup.combiner);
        combiner.vouches = true;
        let enclave = VirtualEnclave::new(combiner, setup.records.clone());
        assert!(matches!(
            enclave.generate(&name("key"), SIG, &KeyPolicy::new()),
            Err(Error::Refused { .. })
        ));
        assert_eq!(setup.shares_held(), 0);
    }

    #[test]
    fn a_combiner_known_by_evidence_needs_no_key_set_up() {
        let setup = setup_vouching();
        let vouching = |machine: &Machine| {
            let mut combiner = setup.combiner_as(machine);
            combiner.vouches = true;
            VirtualEnclave::new(combiner, setup.records.clone())
        };
        let key = name("key");
        let enclave = vouching(&setup.combiner);
        let info = enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let signature = enclave.sign(&key, b"message").unwrap();
        soft::verify(
            SigAlgorithm::MlDsa87,
            &info.public_key,
            b"message",
            &signature,
        )
        .unwrap();

        // The combiner starts again with new keys of its own, as an
        // enclave whose keys live in its memory does. Nobody tells the
        // members: it vouches for the new identity key itself.
        let restarted = machine();
        let enclave = vouching(&restarted);
        let signature = enclave.sign(&key, b"again").unwrap();
        soft::verify(
            SigAlgorithm::MlDsa87,
            &info.public_key,
            b"again",
            &signature,
        )
        .unwrap();
        let blob = enclave.seal(b"api token", b"").unwrap();
        assert_eq!(*enclave.unseal(&blob, b"").unwrap(), *b"api token");

        // A combiner that does not vouch is nobody to these members.
        let silent = VirtualEnclave::new(setup.combiner_as(&setup.combiner), setup.records.clone());
        assert!(matches!(
            silent.sign(&key, b"message"),
            Err(Error::QuorumUnavailable { have: 0, need: 2 })
        ));
        assert!(matches!(
            silent.generate(&name("other"), SIG, &KeyPolicy::new()),
            Err(Error::Refused { .. })
        ));

        // What is left with the members is the key that seals.
        enclave.delete(&key).unwrap();
        assert_eq!(setup.shares_held(), 3);
    }

    #[test]
    fn members_that_show_evidence_are_dealt_to_and_asked() {
        let setup = setup();
        // A test process has no evidence to give, so a policy that asks
        // for none lets the messages be checked.
        let attested = |policy: Policy| {
            let combiner = setup.combiner_as(&setup.combiner).members_attested(policy);
            VirtualEnclave::new(combiner, setup.records.clone())
        };
        let enclave = attested(Policy::new());
        let key = name("key");
        let info = enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let signature = enclave.sign(&key, b"message").unwrap();
        soft::verify(
            SigAlgorithm::MlDsa87,
            &info.public_key,
            b"message",
            &signature,
        )
        .unwrap();
        let held = setup.shares_held();

        // A combiner that wants members in hardware-protected enclaves
        // gives these none and asks them nothing.
        let hardware = Policy::at_least(enclaveme_core::Level::Hardware).any_measurement();
        let enclave = attested(hardware);
        assert!(matches!(
            enclave.sign(&key, b"message"),
            Err(Error::QuorumUnavailable { have: 0, need: 2 })
        ));
        assert!(
            enclave
                .generate(&name("other"), SIG, &KeyPolicy::new())
                .is_err()
        );
        assert_eq!(setup.shares_held(), held);
    }

    #[test]
    fn a_member_that_cannot_show_evidence_is_not_counted() {
        let setup = setup_with(Policy::new(), |member| match member.number() {
            3 => member.showing(Arc::new(crate::member::testing::Silent)),
            _ => member,
        });
        let attested = || {
            let combiner = setup
                .combiner_as(&setup.combiner)
                .members_attested(Policy::new());
            VirtualEnclave::new(combiner, setup.records.clone())
        };

        // Making a key needs every member, and one is not what is asked.
        assert!(matches!(
            attested().generate(&name("key"), SIG, &KeyPolicy::new()),
            Err(Error::Refused { .. })
        ));
        assert_eq!(setup.shares_held(), 0);

        // A combiner that asks for no evidence makes it.
        let key = name("key");
        setup
            .enclave()
            .generate(&key, SIG, &KeyPolicy::new())
            .unwrap();

        // Two members show theirs, which is enough to use it.
        attested().sign(&key, b"message").unwrap();
        setup.set_down(&[1]);
        assert!(matches!(
            attested().sign(&key, b"message"),
            Err(Error::QuorumUnavailable { have: 1, need: 2 })
        ));
    }

    #[test]
    fn vouching_does_no_harm_where_the_key_is_enough() {
        // Members that know their combiner by key, with a policy that
        // asks for nothing. A combiner that vouches all the same is
        // answered as before.
        let setup = setup();
        let mut combiner = setup.combiner_as(&setup.combiner);
        combiner.vouches = true;
        let enclave = VirtualEnclave::new(combiner, setup.records.clone());
        let key = name("key");
        enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        enclave.sign(&key, b"message").unwrap();
    }

    #[test]
    fn a_members_check_can_allow_one_key_and_not_another() {
        let setup = setup_with(Policy::new(), |member| {
            member.approve(|asking| asking.dealing().context().ends_with(b"allowed"))
        });
        let enclave = setup.enclave();
        let (allowed, other) = (name("allowed"), name("other"));
        enclave.generate(&allowed, SIG, &KeyPolicy::new()).unwrap();
        enclave.generate(&other, SIG, &KeyPolicy::new()).unwrap();

        enclave.sign(&allowed, b"message").unwrap();
        assert!(matches!(
            enclave.sign(&other, b"message"),
            Err(Error::QuorumUnavailable { have: 0, need: 2 })
        ));
    }

    #[test]
    fn a_member_that_listens_knows_where_a_caller_is() {
        // The combiner in these tests connects from this machine.
        let near = setup_with(Policy::new(), |member| {
            member.admit(|caller| caller.address().is_some_and(|from| from.ip().is_loopback()))
        });
        let enclave = near.enclave();
        enclave
            .generate(&name("key"), SIG, &KeyPolicy::new())
            .unwrap();
        enclave.sign(&name("key"), b"message").unwrap();

        // Members that answer only callers from somewhere else turn it
        // away, and keep nothing of what it tried to give them.
        let far = setup_with(Policy::new(), |member| {
            member.admit(|caller| {
                caller
                    .address()
                    .is_some_and(|from| !from.ip().is_loopback())
            })
        });
        let refused = far.enclave().generate(&name("key"), SIG, &KeyPolicy::new());
        assert!(matches!(refused, Err(Error::Refused { .. })));
        assert_eq!(far.shares_held(), 0);
    }

    #[test]
    fn records_cannot_be_swapped_between_keys() {
        let setup = setup();
        let enclave = setup.enclave();
        let (first, second) = (name("first"), name("second"));
        enclave.generate(&first, SIG, &KeyPolicy::new()).unwrap();
        enclave.generate(&second, SIG, &KeyPolicy::new()).unwrap();

        // Someone who can write the combiner's storage puts the second
        // key's record under the first key's name.
        let record = setup.records.get(&second).unwrap().unwrap();
        setup.records.put(&first, &record);
        assert!(matches!(
            enclave.sign(&first, b"message"),
            Err(Error::Store(_))
        ));
        // Deleting under the wrong name must not make the members forget
        // the second key.
        assert!(matches!(enclave.delete(&first), Err(Error::Store(_))));
        assert_eq!(setup.holders(&setup.dealing(&second)), [1, 2, 3]);
        enclave.sign(&second, b"message").unwrap();
    }

    #[test]
    fn a_record_for_another_group_is_refused() {
        let setup = setup();
        let enclave = setup.enclave();
        let key = name("key");
        enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();

        // The same records, with a combiner set up for a 3-of-3 group.
        let keys: Vec<&[u8]> = (1..=3)
            .map(|member| setup.group.member(member).unwrap())
            .collect();
        let combiner = setup.combiner_for(Group::new(3, &keys).unwrap(), &setup.combiner);
        let other = VirtualEnclave::new(combiner, setup.records.clone());
        assert!(matches!(other.sign(&key, b"message"), Err(Error::Store(_))));
        assert!(matches!(other.renew(), Err(Error::Store(_))));
        assert!(matches!(other.delete(&key), Err(Error::Store(_))));
        assert_eq!(setup.holders(&setup.dealing(&key)), [1, 2, 3]);
    }

    fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) {
        soft::verify(SigAlgorithm::MlDsa87, public_key, message, signature).unwrap();
    }

    #[test]
    fn a_refresh_gives_every_member_a_new_share_of_the_same_key() {
        let setup = setup();
        let enclave = setup.enclave();
        let (key, inbox) = (name("key"), name("inbox"));
        let kem = KemAlgorithm::HybridP384MlKem1024;
        let info = enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let inbox_info = enclave
            .generate(&inbox, kem.into(), &KeyPolicy::new())
            .unwrap();
        let blob = enclave.seal(b"secret", b"label").unwrap();
        let (ciphertext, sent) = soft::encapsulate(kem, &inbox_info.public_key).unwrap();
        let before = setup.dealing(&key);
        assert_eq!(setup.shares_held(), 9);

        enclave.renew().unwrap();

        // The keys are the same keys.
        assert_eq!(enclave.load(&key).unwrap(), info);
        assert_eq!(enclave.load(&inbox).unwrap(), inbox_info);
        verify(
            &info.public_key,
            b"message",
            &enclave.sign(&key, b"message").unwrap(),
        );
        let received = enclave.decapsulate(&inbox, &ciphertext).unwrap();
        assert_eq!(sent.as_bytes(), received.as_bytes());
        assert_eq!(
            enclave.unseal(&blob, b"label").unwrap().as_slice(),
            b"secret"
        );

        // Every share is a new one, of a new dealing with the same
        // context, and the old ones are gone.
        let record = setup.record(&key);
        assert_ne!(record.dealing.id(), before.id());
        assert_eq!(record.dealing.context(), before.context());
        assert_eq!(record.group, setup.group.id());
        assert!(record.retired.is_empty());
        assert_eq!(setup.holders(&record.dealing), [1, 2, 3]);
        assert_eq!(setup.holders(&before), [0u8; 0]);
        assert_eq!(setup.shares_held(), 9);

        // The combiner starts again and finds the refreshed keys, and
        // they can be refreshed again.
        let again = setup.enclave();
        again.renew().unwrap();
        assert_eq!(again.load(&key).unwrap(), info);
        verify(
            &info.public_key,
            b"again",
            &again.sign(&key, b"again").unwrap(),
        );
        assert_eq!(setup.holders(&record.dealing), [0u8; 0]);
        assert_eq!(setup.shares_held(), 9);
    }

    #[test]
    fn a_refresh_needs_every_member() {
        let setup = setup();
        let enclave = setup.enclave();
        let key = name("key");
        let info = enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let before = setup.dealing(&key);

        // One member cannot be reached: nothing changes.
        setup.set_down(&[3]);
        assert!(matches!(enclave.renew(), Err(Error::Backend(_))));
        let record = setup.record(&key);
        assert_eq!(record.dealing.id(), before.id());
        verify(
            &info.public_key,
            b"message",
            &enclave.sign(&key, b"message").unwrap(),
        );
        // The members that took a share of the dealing that came to
        // nothing have forgotten it. The one that could not be asked
        // stays on the record.
        assert_eq!(setup.shares_held(), 3);
        let [abandoned] = record.retired[..] else {
            panic!("one dealing was abandoned");
        };
        assert_ne!(abandoned, before.id());

        // With everyone back the refresh goes through, and the record is
        // clean.
        setup.set_down(&[]);
        enclave.renew().unwrap();
        let record = setup.record(&key);
        assert_ne!(record.dealing.id(), before.id());
        assert_ne!(record.dealing.id(), abandoned);
        assert!(record.retired.is_empty());
        assert_eq!(setup.holders(&record.dealing), [1, 2, 3]);
        assert_eq!(setup.shares_held(), 3);
        verify(
            &info.public_key,
            b"message",
            &enclave.sign(&key, b"message").unwrap(),
        );
    }

    #[test]
    fn a_member_that_missed_the_forgetting_is_asked_again() {
        let setup = setup();
        let enclave = setup.enclave();
        let key = name("key");
        let info = enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let before = setup.dealing(&key);

        // Member 3 takes its new share and then cannot be reached. (The
        // first two members give the old shares, so the one connection is
        // the delivery.)
        setup.allow(3, 1);
        enclave.renew().unwrap();
        let record = setup.record(&key);
        assert_ne!(record.dealing.id(), before.id());
        assert_eq!(record.retired, [before.id()]);
        assert_eq!(setup.holders(&record.dealing), [1, 2, 3]);
        assert_eq!(setup.holders(&before), [3]);
        // The key is in use under the new dealing all the same.
        verify(
            &info.public_key,
            b"message",
            &enclave.sign(&key, b"message").unwrap(),
        );

        // The next refresh asks it again.
        setup.allow_all();
        enclave.renew().unwrap();
        assert!(setup.record(&key).retired.is_empty());
        assert_eq!(setup.holders(&before), [0u8; 0]);
        assert_eq!(setup.shares_held(), 3);
    }

    #[test]
    fn deleting_a_key_clears_up_what_a_refresh_left() {
        let setup = setup();
        let enclave = setup.enclave();
        let key = name("key");
        enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        setup.allow(3, 1);
        enclave.renew().unwrap();
        assert_eq!(setup.shares_held(), 4);

        setup.allow_all();
        enclave.delete(&key).unwrap();
        assert_eq!(setup.shares_held(), 0);
    }

    #[test]
    fn a_refresh_cut_short_is_cleared_up_by_the_next() {
        let setup = setup();
        let combiner = setup.combiner_as(&setup.combiner);
        let (stored, seed) = combiner.create(b"context").unwrap();
        let before = Record::from_bytes(&stored).unwrap().dealing.id();

        // The combiner stops after the new shares are out and before its
        // record says they are the ones in use.
        let mut kept = stored.to_vec();
        let mut writes = 0;
        let stopped = combiner.renew(b"context", &stored, &mut |record| {
            writes += 1;
            if writes > 1 {
                return Err(Error::Store("the combiner stopped".into()));
            }
            kept = record.to_vec();
            Ok(())
        });
        assert!(matches!(stopped, Err(Error::Store(_))));
        assert_eq!(setup.shares_held(), 6);

        // What it finds when it starts again is the key as it was, and a
        // note of the dealing it had begun.
        let record = Record::from_bytes(&kept).unwrap();
        assert_eq!(record.dealing.id(), before);
        let [begun] = record.retired[..] else {
            panic!("one dealing was begun");
        };
        assert_eq!(holding(&setup.members, &begun), [1, 2, 3]);
        let again = setup.combiner_as(&setup.combiner);
        assert_eq!(again.recover(b"context", &kept, Use::Seal).unwrap(), seed);

        // The next refresh leaves one share with each member, of the same
        // secret.
        let mut last = Vec::new();
        again
            .renew(b"context", &kept, &mut |record| {
                last = record.to_vec();
                Ok(())
            })
            .unwrap();
        let record = Record::from_bytes(&last).unwrap();
        assert!(record.retired.is_empty());
        assert_eq!(holding(&setup.members, &record.dealing.id()), [1, 2, 3]);
        assert_eq!(setup.shares_held(), 3);
        assert_eq!(again.recover(b"context", &last, Use::Seal).unwrap(), seed);
        // The record from before the refresh is of no use any more.
        assert!(matches!(
            again.recover(b"context", &kept, Use::Seal),
            Err(Error::QuorumUnavailable { have: 0, need: 2 })
        ));
    }

    #[test]
    fn a_record_cannot_have_the_dealing_in_use_forgotten() {
        let setup = setup();
        let combiner = setup.combiner_as(&setup.combiner);
        let (stored, seed) = combiner.create(b"context").unwrap();

        // Someone who can write the combiner's storage lists the dealing
        // in use among those to clear up, and a refresh then fails.
        let mut record = Record::from_bytes(&stored).unwrap();
        record.retired.push(record.dealing.id());
        let tampered = record.to_bytes().unwrap();
        setup.set_down(&[3]);
        let mut kept = tampered.to_vec();
        let failed = combiner.renew(b"context", &tampered, &mut |record| {
            kept = record.to_vec();
            Ok(())
        });
        assert!(failed.is_err());

        // The members still hold the key.
        setup.set_down(&[]);
        assert_eq!(holding(&setup.members, &record.dealing.id()), [1, 2, 3]);
        assert_eq!(
            combiner.recover(b"context", &kept, Use::Seal).unwrap(),
            seed
        );
        assert_eq!(
            combiner.recover(b"context", &tampered, Use::Seal).unwrap(),
            seed
        );
    }

    #[test]
    fn a_reshare_moves_keys_to_another_group() {
        let setup = setup();
        let old = setup.enclave();
        let key = name("key");
        let info = old.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let blob = old.seal(b"secret", b"label").unwrap();
        let before = setup.dealing(&key);

        // Member 3 leaves, two machines join, and three are now needed.
        // The members that stay start again with the new group, under
        // other numbers.
        let joining = [machine(), machine()];
        let machines = [
            same(&joining[0]),
            same(&setup.machines[1]),
            same(&setup.machines[0]),
            same(&joining[1]),
        ];
        let new = start(3, &machines, setup.combiner.identity.public_key());
        // The old group as it is reached now: the members that stayed at
        // their new places, and member 3 where it was. Member 3 was not
        // told of the new group, and gives nothing for the move.
        let old_group = combiner_at(
            &setup.group,
            &setup.combiner,
            vec![new.addresses[2], new.addresses[1], setup.addresses[2]],
        );
        let combiner = new.combiner(&setup.combiner).moving_from(old_group);
        let moving = VirtualEnclave::new(combiner, setup.records.clone());

        // Until a key is moved it is used where it is.
        verify(
            &info.public_key,
            b"before",
            &moving.sign(&key, b"before").unwrap(),
        );
        assert_eq!(setup.record(&key).group, setup.group.id());

        moving.renew().unwrap();

        // The same keys, now held by the new group and by nobody else.
        assert_eq!(moving.load(&key).unwrap(), info);
        let record = setup.record(&key);
        assert_eq!(record.group, new.group.id());
        assert_eq!(record.dealing.threshold(), 3);
        assert_eq!(record.dealing.parties(), 4);
        assert!(record.retired.is_empty());
        assert_eq!(holding(&new.members, &record.dealing.id()), [1, 2, 3, 4]);
        assert_eq!(setup.holders(&before), [0u8; 0]);
        assert_eq!(holding(&new.members, &before.id()), [0u8; 0]);
        assert_eq!(shares_on(&setup.machines[2..]), 0);
        assert_eq!(shares_on(&machines), 8);

        // A combiner that knows only the new group uses them. One that
        // knows only the old group cannot.
        let settled = VirtualEnclave::new(new.combiner(&setup.combiner), setup.records.clone());
        verify(
            &info.public_key,
            b"after",
            &settled.sign(&key, b"after").unwrap(),
        );
        assert_eq!(
            settled.unseal(&blob, b"label").unwrap().as_slice(),
            b"secret"
        );
        assert!(matches!(old.sign(&key, b"after"), Err(Error::Store(_))));

        // Keys made while moving go to the new group.
        let later = name("later");
        moving.generate(&later, SIG, &KeyPolicy::new()).unwrap();
        assert_eq!(setup.record(&later).group, new.group.id());
        settled.sign(&later, b"message").unwrap();
    }

    #[test]
    fn a_reshare_replaces_a_member_that_is_gone() {
        let setup = setup();
        let old = setup.enclave();
        let key = name("key");
        let info = old.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let before = setup.dealing(&key);

        // Member 3 is gone for good, and a new machine takes its place.
        setup.set_down(&[3]);
        let machines = [
            same(&setup.machines[0]),
            same(&setup.machines[1]),
            machine(),
        ];
        let new = start(2, &machines, setup.combiner.identity.public_key());
        let old_group = combiner_at(
            &setup.group,
            &setup.combiner,
            vec![new.addresses[0], new.addresses[1], nowhere()],
        );
        let combiner = new.combiner(&setup.combiner).moving_from(old_group);
        let moving = VirtualEnclave::new(combiner, setup.records.clone());
        moving.renew().unwrap();

        let record = setup.record(&key);
        assert_eq!(record.group, new.group.id());
        assert_eq!(holding(&new.members, &record.dealing.id()), [1, 2, 3]);
        verify(
            &info.public_key,
            b"message",
            &moving.sign(&key, b"message").unwrap(),
        );
        // The members that stayed have forgotten their old shares. The
        // one that is gone could not be asked, and what it holds is one
        // share of a dealing that needs two.
        assert_eq!(setup.holders(&before), [3]);
        assert_eq!(record.retired, [before.id()]);

        // From here on the group is the new one, and its next refresh
        // has nobody left to ask about the old dealing.
        let settled = VirtualEnclave::new(new.combiner(&setup.combiner), setup.records.clone());
        settled.renew().unwrap();
        assert!(setup.record(&key).retired.is_empty());
        verify(
            &info.public_key,
            b"message",
            &settled.sign(&key, b"message").unwrap(),
        );
    }

    #[test]
    fn a_member_takes_new_shares_only_for_the_group_it_runs_with() {
        let setup = setup();
        let old = setup.enclave();
        let key = name("key");
        let info = old.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let before = setup.dealing(&key);

        // The same three machines, with all three needed from now on.
        // Members 1 and 2 have started again with the new group; member
        // 3 is still running with the old one.
        let keys: Vec<&[u8]> = (1..=3)
            .map(|member| setup.group.member(member).unwrap())
            .collect();
        let group = Group::new(3, &keys).unwrap();
        let combiner = setup.combiner.identity.public_key();
        let (members, mut addresses): (Vec<_>, Vec<_>) = setup.machines[..2]
            .iter()
            .map(|machine| serve(&group, machine, combiner))
            .unzip();
        addresses.push(setup.addresses[2]);
        let new = Started {
            group,
            members,
            addresses,
        };
        // Members 1 and 2 know the new group and give their shares for
        // the move. Member 3 does not, and will not take a share for it.
        let old_group = combiner_at(&setup.group, &setup.combiner, new.addresses.clone());
        let combiner = new.combiner(&setup.combiner).moving_from(old_group);
        let moving = VirtualEnclave::new(combiner, setup.records.clone());

        assert!(matches!(moving.renew(), Err(Error::Refused { .. })));

        // The key is where it was, and the shares that members 1 and 2
        // took of the new dealing are forgotten.
        let record = setup.record(&key);
        assert_eq!(record.group, setup.group.id());
        assert_eq!(record.dealing.id(), before.id());
        assert!(record.retired.is_empty());
        assert_eq!(setup.shares_held(), 3);
        verify(
            &info.public_key,
            b"message",
            &moving.sign(&key, b"message").unwrap(),
        );
    }

    #[test]
    fn a_key_moves_only_to_a_group_its_members_know() {
        let setup = setup();
        let old = setup.enclave();
        let key = name("key");
        let info = old.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let before = setup.dealing(&key);

        // Whoever runs the combiner points it at three machines of their
        // own. Nobody has told the members.
        let machines = [machine(), machine(), machine()];
        let new = start(2, &machines, setup.combiner.identity.public_key());
        let combiner = new
            .combiner(&setup.combiner)
            .moving_from(setup.combiner_as(&setup.combiner));
        let moving = VirtualEnclave::new(combiner, setup.records.clone());
        assert!(matches!(
            moving.renew(),
            Err(Error::QuorumUnavailable { have: 0, need: 2 })
        ));
        // The key has not moved, and the new machines hold nothing.
        let record = setup.record(&key);
        assert_eq!(record.group, setup.group.id());
        assert_eq!(record.dealing.id(), before.id());
        assert!(record.retired.is_empty());
        assert_eq!(shares_on(&machines), 0);
        verify(
            &info.public_key,
            b"message",
            &old.sign(&key, b"message").unwrap(),
        );

        // Two of the members are told that the key may move there. They
        // are not in the new group themselves.
        let combiner_key = setup.combiner.identity.public_key();
        let told: Vec<SocketAddr> = setup.machines[..2]
            .iter()
            .map(|machine| {
                let tell = |member: Member| member.moving_to(&new.group);
                serve_with(&setup.group, machine, combiner_key, tell).1
            })
            .collect();
        let old_group = combiner_at(
            &setup.group,
            &setup.combiner,
            vec![told[0], told[1], setup.addresses[2]],
        );
        let combiner = new.combiner(&setup.combiner).moving_from(old_group);
        let moving = VirtualEnclave::new(combiner, setup.records.clone());
        moving.renew().unwrap();

        let record = setup.record(&key);
        assert_eq!(record.group, new.group.id());
        assert_eq!(holding(&new.members, &record.dealing.id()), [1, 2, 3]);
        assert_eq!(setup.shares_held(), 0);
        verify(
            &info.public_key,
            b"moved",
            &moving.sign(&key, b"moved").unwrap(),
        );
    }

    #[test]
    fn a_recovery_member_helps_to_move_a_key_and_not_to_use_it() {
        // Any two of three, where the third member's share is kept for
        // recovery. Every time it is asked for anything, it counts.
        let combiner = machine();
        let combiner_key = combiner.identity.public_key();
        let machines = [machine(), machine(), machine()];
        let keys: Vec<&[u8]> = machines.iter().map(|m| m.identity.public_key()).collect();
        let group = Group::new(2, &keys).unwrap();
        let roles = [Role::Full, Role::Full, Role::Recovery];
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let serve_all = |group: &Group, machines: &[&Machine], roles: &[Role]| -> Started {
            let (members, addresses) = machines
                .iter()
                .zip(roles)
                .map(|(machine, role)| {
                    let (asked, role) = (asked.clone(), *role);
                    serve_with(group, machine, combiner_key, move |member| {
                        member.role(role).admit(move |_| {
                            if role == Role::Recovery {
                                asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            }
                            true
                        })
                    })
                })
                .unzip();
            Started {
                group: group.clone(),
                members,
                addresses,
            }
        };
        let old = serve_all(&group, &[&machines[0], &machines[1], &machines[2]], &roles);
        let records = Arc::new(MemoryStore::default());
        let enclave = VirtualEnclave::new(old.combiner(&combiner), records.clone());
        let key = name("key");
        let info = enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        verify(
            &info.public_key,
            b"message",
            &enclave.sign(&key, b"message").unwrap(),
        );

        // The first member is lost. The two that are left are a quorum,
        // but one of them does not give its share for a signature.
        let reach = vec![nowhere(), old.addresses[1], old.addresses[2]];
        let short = || combiner_at(&group, &combiner, reach.clone());
        let count = || asked.swap(0, std::sync::atomic::Ordering::SeqCst);
        count();
        let unaware = VirtualEnclave::new(short(), records.clone());
        assert!(matches!(
            unaware.sign(&key, b"message"),
            Err(Error::QuorumUnavailable { have: 1, need: 2 })
        ));
        assert!(count() > 0);
        // A combiner that knows the roles does not even ask it.
        let aware = VirtualEnclave::new(short().roles(&roles).unwrap(), records.clone());
        assert!(matches!(
            aware.sign(&key, b"message"),
            Err(Error::QuorumUnavailable { have: 1, need: 2 })
        ));
        assert_eq!(count(), 0);

        // What the recovery share is for: a new machine takes the lost
        // one's place, and the key is dealt to the new group.
        let newcomer = machine();
        let new_group = {
            let keys = [
                newcomer.identity.public_key(),
                machines[1].identity.public_key(),
                machines[2].identity.public_key(),
            ];
            Group::new(2, &keys).unwrap()
        };
        let new = serve_all(&new_group, &[&newcomer, &machines[1], &machines[2]], &roles);
        let old_group = combiner_at(
            &group,
            &combiner,
            vec![nowhere(), new.addresses[1], new.addresses[2]],
        )
        .roles(&roles)
        .unwrap();
        let moving = new.combiner(&combiner).roles(&roles).unwrap();
        let moving = VirtualEnclave::new(moving.moving_from(old_group), records.clone());
        moving.renew().unwrap();
        assert!(count() > 0);
        verify(
            &info.public_key,
            b"recovered",
            &moving.sign(&key, b"recovered").unwrap(),
        );
        assert_eq!(count(), 0);

        // A combiner is told every member's role or none.
        assert!(matches!(
            old.combiner(&combiner).roles(&roles[..2]),
            Err(Error::InvalidInput(_))
        ));
    }

    /// Three machines started as a group that is to hold backups for
    /// `setup`'s combiner. Any two are enough, and each gives its share
    /// only for a key to be dealt again.
    fn backup_group(setup: &Setup, machines: &[Machine]) -> Started {
        let combiner = setup.combiner.identity.public_key();
        start_with(2, machines, combiner, |member| member.role(Role::Recovery))
    }

    /// The members of `setup`'s group, started again knowing that their
    /// keys may be dealt to `group`, and a combiner that reaches them.
    fn told(setup: &Setup, group: &Group) -> Combiner {
        let combiner = setup.combiner.identity.public_key();
        let tell = |member: Member| member.moving_to(group);
        let addresses = setup
            .machines
            .iter()
            .map(|machine| serve_with(&setup.group, machine, combiner, tell).1)
            .collect();
        combiner_at(&setup.group, &setup.combiner, addresses)
    }

    /// Makes a backup of every key of `setup`'s group, held by `backup`.
    fn back_up(setup: &Setup, backup: &Started) -> Result<()> {
        let combiner = backup
            .combiner(&setup.combiner)
            .backing_up(told(setup, &backup.group));
        VirtualEnclave::new(combiner, setup.records.clone()).renew()
    }

    /// What is kept for a key in a store.
    fn record_in(records: &MemoryStore, name: &KeyName) -> Record {
        let record = records.get(name).unwrap().unwrap();
        let record = enclaveme_core::record::KeyRecord::decode(&record).unwrap();
        Record::from_bytes(&record.private).unwrap()
    }

    /// A copy of a store, as it is now.
    fn copy_of(records: &MemoryStore) -> Arc<MemoryStore> {
        let copy = MemoryStore::default();
        for name in records.list().unwrap() {
            copy.put(&name, &records.get(&name).unwrap().unwrap());
        }
        Arc::new(copy)
    }

    #[test]
    fn a_backup_is_a_second_set_of_shares_of_the_same_key() {
        let setup = setup();
        let enclave = setup.enclave();
        let key = name("key");
        let info = enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let in_use = setup.dealing(&key).id();

        let machines = [machine(), machine(), machine()];
        let backup = backup_group(&setup, &machines);
        back_up(&setup, &backup).unwrap();

        // The key is where it was, and the backup's members each hold a
        // share of a dealing of their own.
        let record = setup.record(&key);
        assert_eq!(record.group, setup.group.id());
        assert_eq!(record.dealing.id(), in_use);
        assert!(record.retired.is_empty());
        let [held] = &record.backups[..] else {
            panic!("one backup");
        };
        assert_eq!(held.group, backup.group.id());
        assert_ne!(held.dealing.id(), in_use);
        assert_eq!(held.dealing.context(), record.dealing.context());
        assert_eq!(holding(&backup.members, &held.dealing.id()), [1, 2, 3]);
        assert_eq!(holding(&setup.members, &in_use), [1, 2, 3]);
        assert_eq!(holding(&setup.members, &held.dealing.id()), [0u8; 0]);
        assert_eq!(shares_on(&machines), 3);
        let signature = enclave.sign(&key, b"message").unwrap();
        verify(&info.public_key, b"message", &signature);

        // A refresh of the key leaves the backup alone.
        enclave.renew().unwrap();
        let record = setup.record(&key);
        assert_ne!(record.dealing.id(), in_use);
        assert_eq!(record.backups[0].dealing.id(), held.dealing.id());
        assert_eq!(holding(&backup.members, &held.dealing.id()), [1, 2, 3]);

        // Making the backup again replaces it: new shares, and the old
        // ones forgotten. A key made since is now backed up too.
        let later = name("later");
        enclave.generate(&later, SIG, &KeyPolicy::new()).unwrap();
        assert!(setup.record(&later).backups.is_empty());
        back_up(&setup, &backup).unwrap();
        let record = setup.record(&key);
        assert_eq!(record.backups.len(), 1);
        assert_ne!(record.backups[0].dealing.id(), held.dealing.id());
        assert!(record.retired.is_empty());
        assert_eq!(
            holding(&backup.members, &record.backups[0].dealing.id()),
            [1, 2, 3]
        );
        assert_eq!(holding(&backup.members, &held.dealing.id()), [0u8; 0]);
        assert_eq!(setup.record(&later).backups.len(), 1);
        assert_eq!(shares_on(&machines), 6);

        // The backup's group holds the key for no one to use.
        let through_backup =
            VirtualEnclave::new(backup.combiner(&setup.combiner), setup.records.clone());
        assert!(matches!(
            through_backup.sign(&key, b"message"),
            Err(Error::Store(_))
        ));
    }

    #[test]
    fn a_key_is_restored_from_its_backup() {
        let setup = setup();
        let enclave = setup.enclave();
        let (key, inbox) = (name("key"), name("inbox"));
        let info = enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let kem = Algorithm::Kem(KemAlgorithm::MlKem1024);
        let inbox_info = enclave.generate(&inbox, kem, &KeyPolicy::new()).unwrap();
        let sealed = enclave.seal(b"kept", b"").unwrap();

        let backup_machines = [machine(), machine(), machine()];
        let backup = backup_group(&setup, &backup_machines);
        back_up(&setup, &backup).unwrap();
        // The records are copied once the backup is made. The keys are
        // refreshed afterwards, so the copy names shares that are gone.
        let copy = copy_of(&setup.records);
        enclave.renew().unwrap();
        let backed_up = record_in(&copy, &key).backups[0].dealing.id();

        // Every machine of the group is lost, and the combiner's records
        // with them. Three new machines take their place, and the
        // backup's members are switched on and told of them.
        drop(enclave);
        let combiner = setup.combiner.identity.public_key();
        let machines = [machine(), machine(), machine()];
        let new = start(2, &machines, combiner);
        let mut addresses: Vec<SocketAddr> = backup_machines
            .iter()
            .map(|machine| {
                let tell = |member: Member| member.role(Role::Recovery).moving_to(&new.group);
                serve_with(&backup.group, machine, combiner, tell).1
            })
            .collect();
        // Two of the backup's three are enough.
        addresses[0] = nowhere();
        let from_backup = combiner_at(&backup.group, &setup.combiner, addresses);
        let restoring = new.combiner(&setup.combiner).moving_from(from_backup);
        let restored = VirtualEnclave::new(restoring, copy.clone());
        restored.renew().unwrap();

        // The same keys, held by the new group, and the backup is still
        // a backup.
        let record = record_in(&copy, &key);
        assert_eq!(record.group, new.group.id());
        assert_eq!(holding(&new.members, &record.dealing.id()), [1, 2, 3]);
        assert_eq!(record.backups.len(), 1);
        assert_eq!(record.backups[0].dealing.id(), backed_up);
        assert_eq!(holding(&backup.members, &backed_up), [1, 2, 3]);
        assert_eq!(restored.load(&key).unwrap(), info);
        let signature = restored.sign(&key, b"after").unwrap();
        verify(&info.public_key, b"after", &signature);
        let (ciphertext, secret) =
            soft::encapsulate(KemAlgorithm::MlKem1024, &inbox_info.public_key).unwrap();
        let opened = restored.decapsulate(&inbox, &ciphertext).unwrap();
        assert_eq!(opened.as_bytes(), secret.as_bytes());
        assert_eq!(&*restored.unseal(&sealed, b"").unwrap(), b"kept");

        // From here on it is a group like any other.
        let after = VirtualEnclave::new(new.combiner(&setup.combiner), copy.clone());
        after.renew().unwrap();
        verify(
            &info.public_key,
            b"later",
            &after.sign(&key, b"later").unwrap(),
        );
        assert_eq!(record_in(&copy, &key).backups[0].dealing.id(), backed_up);
    }

    #[test]
    fn a_key_without_a_backup_does_not_stop_the_others_being_restored() {
        let setup = setup();
        let enclave = setup.enclave();
        let policy = KeyPolicy::new();
        let backed_up = [name("a"), name("b"), name("c")];
        let made_since = [name("x"), name("y"), name("z")];
        for key in &backed_up {
            enclave.generate(key, SIG, &policy).unwrap();
        }
        let machines = [machine(), machine(), machine()];
        let backup = backup_group(&setup, &machines);
        back_up(&setup, &backup).unwrap();
        for key in &made_since {
            enclave.generate(key, SIG, &policy).unwrap();
        }

        let combiner = setup.combiner.identity.public_key();
        let new_machines = [machine(), machine(), machine()];
        let new = start(2, &new_machines, combiner);
        let addresses = machines
            .iter()
            .map(|machine| {
                let tell = |member: Member| member.moving_to(&new.group);
                serve_with(&backup.group, machine, combiner, tell).1
            })
            .collect();
        let from_backup = combiner_at(&backup.group, &setup.combiner, addresses);
        let restoring = new.combiner(&setup.combiner).moving_from(from_backup);
        let restored = VirtualEnclave::new(restoring, setup.records.clone());

        // The keys that were backed up are all brought back, whatever
        // order the records come in, and the caller is told that
        // something was not.
        assert!(matches!(restored.renew(), Err(Error::Store(_))));
        for key in &backed_up {
            assert_eq!(setup.record(key).group, new.group.id());
            restored.sign(key, b"message").unwrap();
        }
        for key in &made_since {
            assert_eq!(setup.record(key).group, setup.group.id());
            assert!(matches!(
                restored.sign(key, b"message"),
                Err(Error::Store(_))
            ));
        }
    }

    #[test]
    fn a_backup_goes_only_to_a_group_the_members_know() {
        let setup = setup();
        let enclave = setup.enclave();
        let key = name("key");
        enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();

        // Nobody has told the members of this group.
        let machines = [machine(), machine(), machine()];
        let backup = backup_group(&setup, &machines);
        let combiner = backup
            .combiner(&setup.combiner)
            .backing_up(setup.combiner_as(&setup.combiner));
        let backing_up = VirtualEnclave::new(combiner, setup.records.clone());
        assert!(matches!(
            backing_up.renew(),
            Err(Error::QuorumUnavailable { have: 0, need: 2 })
        ));
        let record = setup.record(&key);
        assert!(record.backups.is_empty() && record.retired.is_empty());
        assert_eq!(shares_on(&machines), 0);

        // And the backup's members give their shares only to restore the
        // key to a group they know, and never to use it.
        back_up(&setup, &backup).unwrap();
        let strangers = [machine(), machine(), machine()];
        let new = start(2, &strangers, setup.combiner.identity.public_key());
        let restoring = new
            .combiner(&setup.combiner)
            .moving_from(backup.combiner(&setup.combiner));
        let copy = copy_of(&setup.records);
        assert!(matches!(
            VirtualEnclave::new(restoring, copy.clone()).renew(),
            Err(Error::QuorumUnavailable { have: 0, need: 2 })
        ));
        assert_eq!(record_in(&copy, &key).group, setup.group.id());
        assert_eq!(shares_on(&strangers), 0);
    }

    #[test]
    fn a_backup_needs_every_one_of_its_members() {
        let setup = setup();
        let enclave = setup.enclave();
        let key = name("key");
        let info = enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let machines = [machine(), machine(), machine()];
        let backup = backup_group(&setup, &machines);

        // The third member of the backup's group cannot be reached.
        let mut addresses = backup.addresses.clone();
        addresses[2] = nowhere();
        let combiner = combiner_at(&backup.group, &setup.combiner, addresses)
            .backing_up(told(&setup, &backup.group));
        let failed = VirtualEnclave::new(combiner, setup.records.clone()).renew();
        assert!(matches!(failed, Err(Error::Backend(_))));

        // There is no backup. What two members took is written down, and
        // the key is as it was.
        let record = setup.record(&key);
        assert!(record.backups.is_empty());
        assert_eq!(record.retired.len(), 1);
        let signature = enclave.sign(&key, b"message").unwrap();
        verify(&info.public_key, b"message", &signature);

        // With all three, it is made, and what was left is cleared up.
        back_up(&setup, &backup).unwrap();
        let record = setup.record(&key);
        assert_eq!(record.backups.len(), 1);
        assert!(record.retired.is_empty());
        assert_eq!(shares_on(&machines), 3);
    }

    #[test]
    fn a_key_with_a_backup_is_deleted_after_the_backup_is_forgotten() {
        let setup = setup();
        let enclave = setup.enclave();
        let (key, other) = (name("key"), name("other"));
        let info = enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let machines = [machine(), machine(), machine()];
        let backup = backup_group(&setup, &machines);
        back_up(&setup, &backup).unwrap();
        // A key made since has no backup, and that is no obstacle.
        enclave.generate(&other, SIG, &KeyPolicy::new()).unwrap();

        // Deleting the key would leave it with the backup's members.
        assert!(matches!(enclave.delete(&key), Err(Error::InvalidInput(_))));
        let signature = enclave.sign(&key, b"message").unwrap();
        verify(&info.public_key, b"message", &signature);
        assert_eq!(shares_on(&machines), 3);

        // With one member of three the backup cannot be counted gone:
        // the other two could hold it between them.
        let forgetting = |reached: &[usize]| {
            let mut addresses = vec![nowhere(); 3];
            for member in reached {
                addresses[*member] = backup.addresses[*member];
            }
            let combiner =
                combiner_at(&backup.group, &setup.combiner, addresses).forgetting_backups();
            VirtualEnclave::new(combiner, setup.records.clone()).renew()
        };
        assert!(matches!(
            forgetting(&[0]),
            Err(Error::QuorumUnavailable { have: 1, need: 2 })
        ));
        assert_eq!(setup.record(&key).backups.len(), 1);

        // With two it can. The third is still to be told.
        let backed_up = setup.record(&key).backups[0].dealing.id();
        forgetting(&[0, 1]).unwrap();
        let record = setup.record(&key);
        assert!(record.backups.is_empty());
        assert_eq!(record.retired, [backed_up]);
        assert_eq!(holding(&backup.members, &backed_up), [3]);

        // Now the key can be deleted.
        enclave.delete(&key).unwrap();
        assert!(matches!(enclave.load(&key), Err(Error::KeyNotFound)));
    }

    #[test]
    fn a_group_holds_a_key_or_a_backup_of_it_and_not_both() {
        let setup = setup();
        let enclave = setup.enclave();
        let key = name("key");
        enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let records = || setup.records.clone();

        // The group that holds a key is not its own backup.
        let own = setup
            .combiner_as(&setup.combiner)
            .backing_up(setup.combiner_as(&setup.combiner));
        assert!(matches!(
            VirtualEnclave::new(own, records()).renew(),
            Err(Error::InvalidInput(_))
        ));

        let machines = [machine(), machine(), machine()];
        let backup = backup_group(&setup, &machines);
        back_up(&setup, &backup).unwrap();
        let before = setup.record(&key);

        // The key is not moved to the group that holds its backup, and
        // that group does not refresh it.
        let moving = backup
            .combiner(&setup.combiner)
            .moving_from(told(&setup, &backup.group));
        let alone = backup.combiner(&setup.combiner);
        for combiner in [moving, alone] {
            assert!(matches!(
                VirtualEnclave::new(combiner, records()).renew(),
                Err(Error::InvalidInput(_))
            ));
        }
        let record = setup.record(&key);
        assert_eq!(record.group, before.group);
        assert_eq!(record.dealing.id(), before.dealing.id());
        assert_eq!(
            record.backups[0].dealing.id(),
            before.backups[0].dealing.id()
        );
        assert_eq!(shares_on(&machines), 3);

        // No key is made in a group that holds backups.
        let combiner = backup
            .combiner(&setup.combiner)
            .backing_up(setup.combiner_as(&setup.combiner));
        assert!(matches!(
            VirtualEnclave::new(combiner, records()).generate(&name("new"), SIG, &KeyPolicy::new()),
            Err(Error::Unsupported { .. })
        ));
    }

    #[test]
    fn a_record_cannot_have_a_backup_forgotten() {
        let setup = setup();
        let combiner = setup.combiner_as(&setup.combiner);
        let (stored, seed) = combiner.create(b"context").unwrap();
        let machines = [machine(), machine(), machine()];
        let backup = backup_group(&setup, &machines);
        let backing_up = backup
            .combiner(&setup.combiner)
            .backing_up(told(&setup, &backup.group));
        let mut kept = stored.to_vec();
        let mut save = |record: &[u8]| {
            kept = record.to_vec();
            Ok(())
        };
        backing_up.renew(b"context", &stored, &mut save).unwrap();

        // Someone who can write the combiner's storage lists the backup
        // among the dealings to clear up. The key is then restored from
        // it, which has the backup's members asked to forget whatever is
        // listed there.
        let mut record = Record::from_bytes(&kept).unwrap();
        let backed_up = record.backups[0].dealing.id();
        record.retired.push(backed_up);
        let tampered = record.to_bytes().unwrap();
        let new_machines = [machine(), machine(), machine()];
        let key = setup.combiner.identity.public_key();
        let new = start(2, &new_machines, key);
        let addresses = machines
            .iter()
            .map(|machine| {
                let tell = |member: Member| member.moving_to(&new.group);
                serve_with(&backup.group, machine, key, tell).1
            })
            .collect();
        let restoring = new.combiner(&setup.combiner).moving_from(combiner_at(
            &backup.group,
            &setup.combiner,
            addresses,
        ));
        let mut restored = Vec::new();
        let mut save = |record: &[u8]| {
            restored = record.to_vec();
            Ok(())
        };
        restoring.renew(b"context", &tampered, &mut save).unwrap();

        // The backup's members still hold it, and the key is the same.
        assert_eq!(holding(&backup.members, &backed_up), [1, 2, 3]);
        let record = Record::from_bytes(&restored).unwrap();
        assert_eq!(record.backups[0].dealing.id(), backed_up);
        assert!(record.retired.is_empty());
        let recovered = new
            .combiner(&setup.combiner)
            .recover(b"context", &restored, Use::Seal);
        assert_eq!(recovered.unwrap(), seed);
    }

    #[test]
    fn members_approve_each_use_from_what_the_application_shows() {
        // The members sign release notes they are shown, and let the key
        // be dealt again. Nothing else.
        let setup = setup_with(Policy::new(), |member| {
            member.approve(|asking| {
                let Some(purpose) = asking.purpose() else {
                    return false;
                };
                match purpose.operation() {
                    Operation::Sign => {
                        purpose.is_about(purpose.note()) && purpose.note().starts_with(b"release ")
                    }
                    Operation::DealAgain => true,
                    _ => false,
                }
            })
        });
        // The application on the combiner's side shows each member the
        // message it is about to sign.
        let signing: Arc<Mutex<Vec<u8>>> = Arc::default();
        let shown = signing.clone();
        let combiner = setup.combiner_as(&setup.combiner).noting(move |purpose| {
            let message = shown.lock().unwrap();
            if purpose.is_about(&message) {
                message.clone()
            } else {
                Vec::new()
            }
        });
        let enclave = VirtualEnclave::new(combiner, setup.records.clone());
        let sign = |enclave: &VirtualEnclave, name: &KeyName, message: &[u8]| {
            *signing.lock().unwrap() = message.to_vec();
            enclave.sign(name, message)
        };
        let (key, inbox) = (name("key"), name("inbox"));
        let kem = KemAlgorithm::HybridP384MlKem1024;
        let info = enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let inbox_info = enclave
            .generate(&inbox, kem.into(), &KeyPolicy::new())
            .unwrap();

        let signature = sign(&enclave, &key, b"release 1.2.3").unwrap();
        verify(&info.public_key, b"release 1.2.3", &signature);
        // The same key is not given for anything else,
        let nobody = |outcome: Result<_>| {
            matches!(outcome, Err(Error::QuorumUnavailable { have: 0, need: 2 }))
        };
        assert!(nobody(sign(&enclave, &key, b"transfer")));
        // nor to a combiner that shows nothing,
        let silent = setup.enclave();
        assert!(nobody(sign(&silent, &key, b"release 1.2.4")));
        // nor is another key given for what these members do not do.
        let (ciphertext, _) = soft::encapsulate(kem, &inbox_info.public_key).unwrap();
        let outcome = enclave.decapsulate(&inbox, &ciphertext);
        assert!(nobody(outcome.map(|_| Vec::new())));

        // A refresh is something they do allow.
        enclave.renew().unwrap();
        let signature = sign(&enclave, &key, b"release 1.2.4").unwrap();
        verify(&info.public_key, b"release 1.2.4", &signature);
    }

    #[test]
    fn people_approve_each_signature_with_a_key_held_by_the_group() {
        use crate::approval::{self, Approval, Approver, Approvers, Terms};
        use enclaveme_core::seeded::key_context;
        use sha2::Digest;

        // Two of three people sign off each use; refreshing needs nobody.
        let seeds = [[1u8; 32], [2; 32], [3; 32]];
        let people: Vec<Approver> = seeds
            .iter()
            .map(|seed| {
                let key = soft::public_key(SIG, seed).unwrap();
                Approver::new(SigAlgorithm::MlDsa87, &key).unwrap()
            })
            .collect();
        let approvers = Approvers::new(2, people.clone())
            .unwrap()
            .not_for(Operation::DealAgain);
        let setup = setup_with(Policy::new(), |member| {
            member.approved_by(approvers.clone())
        });

        // The application on the combiner's side sends whatever approvals
        // it has collected for the message.
        let collected: Arc<Mutex<Vec<u8>>> = Arc::default();
        let shown = collected.clone();
        let combiner = setup
            .combiner_as(&setup.combiner)
            .noting(move |_| shown.lock().unwrap().clone());
        let enclave = VirtualEnclave::new(combiner, setup.records.clone());
        let key = name("release");
        let info = enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();

        // What each person signs: this group, this key, signing, this
        // message, on these terms.
        let approve_on = |terms: &Terms, who: &[usize], key: &KeyName, message: &[u8]| {
            let digest: [u8; 64] = sha2::Sha512::digest(message).into();
            let statement = approval::statement(
                &setup.group.id(),
                &key_context(key, SIG),
                Operation::Sign,
                &digest,
                terms,
            );
            let approvals: Vec<Approval> = who
                .iter()
                .map(|&person| {
                    let signature =
                        soft::sign(SigAlgorithm::MlDsa87, &seeds[person], &statement).unwrap();
                    Approval::new(&people[person], &signature).unwrap()
                })
                .collect();
            *collected.lock().unwrap() = approval::note(terms, &approvals).unwrap();
        };
        let standing = Terms::new().unwrap();
        let approve =
            |who: &[usize], key: &KeyName, message: &[u8]| approve_on(&standing, who, key, message);
        let nobody = |outcome: Result<Vec<u8>>| {
            matches!(outcome, Err(Error::QuorumUnavailable { have: 0, need: 2 }))
        };

        approve(&[0, 2], &key, b"release 1.2.3");
        let signature = enclave.sign(&key, b"release 1.2.3").unwrap();
        verify(&info.public_key, b"release 1.2.3", &signature);
        // Not another message with the same approvals,
        assert!(nobody(enclave.sign(&key, b"release 6.6.6")));
        // nor with one person's,
        approve(&[1], &key, b"release 1.2.4");
        assert!(nobody(enclave.sign(&key, b"release 1.2.4")));
        // nor with approvals for another key.
        approve(&[0, 1], &name("test"), b"release 1.2.4");
        assert!(nobody(enclave.sign(&key, b"release 1.2.4")));

        // A refresh goes ahead, and the approvals still hold after it.
        enclave.renew().unwrap();
        approve(&[1, 2], &key, b"release 1.2.4");
        let signature = enclave.sign(&key, b"release 1.2.4").unwrap();
        verify(&info.public_key, b"release 1.2.4", &signature);

        // An approval for one use signs once. Two of three members are
        // needed, so no two can be found that have not given their share
        // for it.
        let once = Terms::new().unwrap().uses(1).unwrap();
        approve_on(&once, &[0, 1], &key, b"release 1.2.5");
        enclave.sign(&key, b"release 1.2.5").unwrap();
        assert!(matches!(
            enclave.sign(&key, b"release 1.2.5"),
            Err(Error::QuorumUnavailable { have: 1, need: 2 })
        ));
    }

    #[test]
    fn only_the_groups_own_records_are_renewed() {
        // The group's records are kept beside those of a software
        // enclave, which has nothing to renew.
        let setup = setup();
        let enclave = setup.enclave();
        let software = SeededKeys::new(crate::member::testing::Seeds, setup.records.clone());
        software.renew().unwrap();
        let (held, plain) = (name("held"), name("plain"));
        let info = software.generate(&plain, SIG, &KeyPolicy::new()).unwrap();
        let record = setup.records.get(&plain).unwrap().unwrap();
        assert!(matches!(software.renew(), Err(Error::Unsupported { .. })));

        enclave.generate(&held, SIG, &KeyPolicy::new()).unwrap();
        let before = setup.dealing(&held);
        enclave.renew().unwrap();
        assert_ne!(setup.dealing(&held).id(), before.id());
        assert_eq!(setup.records.get(&plain).unwrap().unwrap(), record);
        assert_eq!(software.load(&plain).unwrap(), info);
    }

    #[test]
    fn the_record_of_a_key_reads_back() {
        let (dealing, _) = deal(&[7; 32], 2, 3, b"context").unwrap();
        let record = Record {
            group: [1; ID_LEN],
            dealing,
            backups: Vec::new(),
            retired: vec![[2; ID_LEN], [3; ID_LEN]],
        };
        let bytes = record.to_bytes().unwrap();
        let read = Record::from_bytes(&bytes).unwrap();
        assert_eq!(read.group, record.group);
        assert_eq!(read.dealing.id(), record.dealing.id());
        assert_eq!(read.retired, record.retired);
        assert!(read.backups.is_empty());
        assert_eq!(
            bytes.len(),
            1 + 64 + 2 + record.dealing.to_bytes().len() + 1 + 128
        );

        // With backups, each is a group and its dealing.
        let (first, _) = deal(&[7; 32], 2, 2, b"context").unwrap();
        let (second, _) = deal(&[7; 32], 3, 5, b"context").unwrap();
        let ids = [first.id(), second.id()];
        let lens = first.to_bytes().len() + second.to_bytes().len();
        let backed_up = Record {
            backups: vec![
                Backup {
                    group: [4; ID_LEN],
                    dealing: first,
                },
                Backup {
                    group: [5; ID_LEN],
                    dealing: second,
                },
            ],
            ..read
        };
        let with_backups = backed_up.to_bytes().unwrap();
        assert_eq!(with_backups.len(), bytes.len() + 2 * (64 + 2) + lens);
        let read = Record::from_bytes(&with_backups).unwrap();
        assert_eq!(read.retired, record.retired);
        assert_eq!(read.backups[0].group, [4; ID_LEN]);
        assert_eq!(read.backups[1].group, [5; ID_LEN]);
        assert_eq!(
            read.backups
                .iter()
                .map(|b| b.dealing.id())
                .collect::<Vec<_>>(),
            ids
        );
        assert_eq!(read.backup_of(&[5; ID_LEN]), Some(1));
        assert_eq!(read.backup_of(&[1; ID_LEN]), None);
        // A record that says it has more backups than it has is none.
        let mut short = with_backups.to_vec();
        short[1 + 64 + 2 + record.dealing.to_bytes().len()] = 3;
        assert!(Record::from_bytes(&short).is_none());

        // Anything else is not a record: cut short, with bytes left
        // over, of another version, or a bare dealing.
        for cut in [
            0,
            1,
            64,
            66,
            bytes.len() - 130,
            bytes.len() - 129,
            bytes.len() - 1,
        ] {
            assert!(Record::from_bytes(&bytes[..cut]).is_none(), "{cut}");
        }
        assert!(Record::from_bytes(&[&bytes[..], &[0]].concat()).is_none());
        let mut other = bytes.to_vec();
        other[0] = 1;
        assert!(Record::from_bytes(&other).is_none());
        assert!(Record::from_bytes(&record.dealing.to_bytes()).is_none());
    }

    #[test]
    fn a_combiner_reaches_members_by_address() {
        let setup = setup();
        let combiner = |addresses: &[String]| {
            Combiner::tcp(
                setup.group.clone(),
                setup.combiner.identity.clone(),
                setup.combiner.keys.clone(),
                None,
                addresses,
            )
        };
        let addresses: Vec<String> = setup.addresses.iter().map(|a| a.to_string()).collect();

        // One address for each member, no more and no fewer.
        assert!(matches!(
            combiner(&addresses[..2]),
            Err(Error::InvalidInput(_))
        ));
        let enclave = VirtualEnclave::new(combiner(&addresses).unwrap(), setup.records.clone());
        let key = name("key");
        let info = enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let signature = enclave.sign(&key, b"message").unwrap();
        soft::verify(
            SigAlgorithm::MlDsa87,
            &info.public_key,
            b"message",
            &signature,
        )
        .unwrap();
    }

    fn version(number: u64, stored: &[u8]) -> Version {
        Version::of(number, stored).unwrap()
    }

    #[test]
    fn a_state_is_recorded_and_an_older_one_is_refused() {
        let setup = setup();
        let combiner = setup.combiner_as(&setup.combiner);
        let state = crate::state::id(b"attempts");
        let (first, second) = (version(1, b"one used"), version(2, b"two used"));

        // A state that was never recorded: nothing stored passes, and
        // then so does the first version, before any member has it.
        combiner.check_state(&state, None).unwrap();
        combiner.check_state(&state, Some(&first)).unwrap();
        combiner.record_state(&state, &first).unwrap();
        combiner.check_state(&state, Some(&first)).unwrap();
        // Recording it again does no harm.
        combiner.record_state(&state, &first).unwrap();

        combiner.record_state(&state, &second).unwrap();
        combiner.check_state(&state, Some(&second)).unwrap();
        // The storage is put back to the first version, or emptied.
        for stored in [Some(&first), None] {
            assert!(matches!(
                combiner.check_state(&state, stored),
                Err(Error::RolledBack)
            ));
        }
        // And an old state cannot be recorded over the new one.
        assert!(matches!(
            combiner.record_state(&state, &first),
            Err(Error::RolledBack)
        ));
        // Nor can another state take the number of the one recorded:
        // the storage was put back and then written again.
        let other = version(2, b"one used, differently");
        for refused in [
            combiner.check_state(&state, Some(&other)),
            combiner.record_state(&state, &other),
        ] {
            assert!(matches!(refused, Err(Error::RolledBack)));
        }
        combiner.check_state(&state, Some(&second)).unwrap();

        // Each state has versions of its own.
        let budget = crate::state::id(b"budget");
        combiner.check_state(&budget, None).unwrap();
        combiner.record_state(&budget, &first).unwrap();
        combiner.check_state(&state, Some(&second)).unwrap();
    }

    #[test]
    fn a_state_needs_more_than_half_of_the_members() {
        let setup = setup();
        let combiner = setup.combiner_as(&setup.combiner);
        let state = crate::state::id(b"attempts");
        let (first, second) = (version(1, b"one used"), version(2, b"two used"));
        combiner.record_state(&state, &first).unwrap();

        // With one of three it is neither recorded nor checked.
        setup.set_down(&[2, 3]);
        for unavailable in [
            combiner.record_state(&state, &second),
            combiner.check_state(&state, Some(&second)),
        ] {
            assert!(matches!(
                unavailable,
                Err(Error::QuorumUnavailable { have: 1, need: 2 })
            ));
        }

        // The combiner stopped there, with the second version stored and
        // one member told of it. When it starts again, what it stored is
        // at least as new as what any member holds, and it finishes.
        setup.set_down(&[]);
        combiner.check_state(&state, Some(&second)).unwrap();
        combiner.record_state(&state, &second).unwrap();

        // Two of three are enough for both.
        let third = version(3, b"three used");
        setup.set_down(&[3]);
        combiner.record_state(&state, &third).unwrap();
        combiner.check_state(&state, Some(&third)).unwrap();

        // Whichever two answer at a start, one of them was among the two
        // that took the third version. The member that missed it cannot
        // vouch for the second.
        setup.set_down(&[1]);
        assert!(matches!(
            combiner.check_state(&state, Some(&second)),
            Err(Error::RolledBack)
        ));
        combiner.check_state(&state, Some(&third)).unwrap();
        setup.set_down(&[2]);
        assert!(matches!(
            combiner.check_state(&state, Some(&second)),
            Err(Error::RolledBack)
        ));
    }

    #[test]
    fn only_the_groups_combiner_records_a_state() {
        let setup = setup();
        let state = crate::state::id(b"attempts");
        let first = version(1, b"one used");
        let stranger = machine();
        let combiner = setup.combiner_as(&stranger);
        assert!(matches!(
            combiner.record_state(&state, &first),
            Err(Error::QuorumUnavailable { have: 0, need: 2 })
        ));
        assert!(matches!(
            combiner.check_state(&state, None),
            Err(Error::QuorumUnavailable { have: 0, need: 2 })
        ));
        // Nothing was recorded.
        let combiner = setup.combiner_as(&setup.combiner);
        combiner.check_state(&state, None).unwrap();
    }

    /// The combiner on a machine whose records are these: the same
    /// combiner, with whatever its disk holds now.
    fn enclave_with(setup: &Setup, records: &Arc<MemoryStore>) -> VirtualEnclave {
        VirtualEnclave::new(setup.combiner_as(&setup.combiner), records.clone())
    }

    #[test]
    fn records_lost_with_the_combiners_disk_are_rebuilt_from_the_members() {
        let setup = setup();
        let enclave = setup.enclave();
        let (key, inbox) = (name("key"), name("inbox"));
        let info = enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let kem = Algorithm::Kem(KemAlgorithm::MlKem1024);
        let inbox_info = enclave.generate(&inbox, kem, &KeyPolicy::new()).unwrap();
        let sealed = enclave.seal(b"kept", b"").unwrap();
        assert_eq!(setup.shares_held(), 9);

        // The combiner's disk is lost. A new one has nothing on it.
        drop(enclave);
        let records = Arc::new(MemoryStore::default());
        let enclave = enclave_with(&setup, &records);
        assert!(matches!(enclave.load(&key), Err(Error::KeyNotFound)));

        // Nothing can be made again under a name the members still hold:
        // not the key, and not a second key to seal with.
        assert!(matches!(
            enclave.generate(&key, SIG, &KeyPolicy::new()),
            Err(Error::KeyExists)
        ));
        assert!(matches!(enclave.seal(b"new", b""), Err(Error::KeyExists)));
        assert_eq!(setup.shares_held(), 9);

        let done = enclave.rebuild().unwrap();
        assert!(done.is_complete(), "{:?}", done.failed);
        let seal_root = KeyName::internal("seal-root").unwrap();
        let mut rebuilt = done.rebuilt.clone();
        rebuilt.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        assert_eq!(rebuilt, [seal_root, inbox.clone(), key.clone()]);

        // The same keys, dealt again: every member holds one share of
        // each, and nothing else.
        assert_eq!(enclave.load(&key).unwrap(), info);
        assert_eq!(enclave.load(&inbox).unwrap(), inbox_info);
        verify(
            &info.public_key,
            b"after",
            &enclave.sign(&key, b"after").unwrap(),
        );
        let (ciphertext, secret) =
            soft::encapsulate(KemAlgorithm::MlKem1024, &inbox_info.public_key).unwrap();
        let opened = enclave.decapsulate(&inbox, &ciphertext).unwrap();
        assert_eq!(opened.as_bytes(), secret.as_bytes());
        assert_eq!(&*enclave.unseal(&sealed, b"").unwrap(), b"kept");
        assert_eq!(setup.shares_held(), 9);
        assert!(record_in(&records, &key).retired.is_empty());

        // Doing it again finds nothing to do.
        let again = enclave.rebuild().unwrap();
        assert_eq!(again.current.len(), 3);
        assert!(again.rebuilt.is_empty() && again.removed.is_empty());
    }

    #[test]
    fn an_old_copy_of_the_records_is_brought_up_to_date() {
        let setup = setup();
        let enclave = setup.enclave();
        let (key, gone, later) = (name("key"), name("gone"), name("later"));
        let info = enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        enclave.generate(&gone, SIG, &KeyPolicy::new()).unwrap();
        let sealed = enclave.seal(b"kept", b"").unwrap();

        // A copy of the disk is taken. Since then every key was
        // refreshed, one was deleted, and one was made.
        let copy = copy_of(&setup.records);
        enclave.renew().unwrap();
        enclave.delete(&gone).unwrap();
        let later_info = enclave.generate(&later, SIG, &KeyPolicy::new()).unwrap();

        // The copy is put back. Its records name shares the members have
        // forgotten, and a key that was deleted.
        drop(enclave);
        let enclave = enclave_with(&setup, &copy);
        assert!(matches!(
            enclave.sign(&key, b"stale"),
            Err(Error::QuorumUnavailable { have: 0, .. })
        ));

        let done = enclave.rebuild().unwrap();
        assert!(done.is_complete(), "{:?}", done.failed);
        assert_eq!(done.removed, std::slice::from_ref(&gone));
        assert_eq!(done.rebuilt.len(), 3);

        // The keys are as the members hold them, not as the copy had them.
        assert!(matches!(enclave.load(&gone), Err(Error::KeyNotFound)));
        assert_eq!(enclave.load(&later).unwrap(), later_info);
        verify(
            &info.public_key,
            b"now",
            &enclave.sign(&key, b"now").unwrap(),
        );
        assert_eq!(&*enclave.unseal(&sealed, b"").unwrap(), b"kept");
        assert_eq!(setup.shares_held(), 9);
        // And the name of the key that was deleted is free again.
        enclave.generate(&gone, SIG, &KeyPolicy::new()).unwrap();
    }

    #[test]
    fn a_copy_that_is_still_right_is_left_as_it_is() {
        let setup = setup();
        let enclave = setup.enclave();
        let key = name("key");
        enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let before = setup.records.get(&key).unwrap().unwrap();

        let done = enclave.rebuild().unwrap();
        assert_eq!(done.current, std::slice::from_ref(&key));
        assert_eq!(setup.records.get(&key).unwrap().unwrap(), before);

        // A refresh that could not clear up leaves the old dealing with
        // two members, who could still use it. The record lists it, so
        // it is still right. (Member 2 gives its old share and takes its
        // new one; member 3 only takes its new one.)
        let old = setup.dealing(&key);
        setup.allow(2, 2);
        setup.allow(3, 1);
        enclave.renew().unwrap();
        setup.allow_all();
        assert_eq!(setup.record(&key).retired, [old.id()]);
        assert_eq!(setup.holders(&old), [2, 3]);
        assert_eq!(enclave.rebuild().unwrap().current, [key]);
    }

    #[test]
    fn a_rebuild_needs_the_threshold_and_deals_again_when_it_can() {
        let setup = setup();
        let enclave = setup.enclave();
        let key = name("key");
        let info = enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let first = setup.dealing(&key);

        let records = Arc::new(MemoryStore::default());
        let rebuilding = enclave_with(&setup, &records);
        // One member is not enough to say what the group holds.
        setup.set_down(&[1, 2]);
        assert!(matches!(
            rebuilding.rebuild(),
            Err(Error::QuorumUnavailable { have: 1, need: 2 })
        ));

        // Two are. The key cannot be dealt again without the third, so
        // the record names the dealing it was put together from.
        setup.set_down(&[3]);
        let done = rebuilding.rebuild().unwrap();
        assert_eq!(done.rebuilt, std::slice::from_ref(&key));
        assert_eq!(record_in(&records, &key).dealing, first);
        verify(
            &info.public_key,
            b"two",
            &rebuilding.sign(&key, b"two").unwrap(),
        );

        // With every member back it is current, and the next refresh
        // clears up the dealing that two of them took.
        setup.set_down(&[]);
        assert_eq!(
            rebuilding.rebuild().unwrap().current,
            std::slice::from_ref(&key)
        );
        rebuilding.renew().unwrap();
        assert_eq!(setup.shares_held(), 3);
        assert!(record_in(&records, &key).retired.is_empty());
    }

    #[test]
    fn a_rebuild_keeps_to_the_public_key_on_record() {
        let setup = setup();
        let enclave = setup.enclave();
        let key = name("key");
        enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let copy = copy_of(&setup.records);
        enclave.renew().unwrap();

        // An old copy whose public key was changed: the members' secret
        // is not that key's, and the record is left as it was.
        let stored = copy.get(&key).unwrap().unwrap();
        let mut record = enclaveme_core::record::KeyRecord::decode(&stored).unwrap();
        record.public_key[0] ^= 1;
        copy.put(&key, &record.encode().unwrap());
        let tampered = copy.get(&key).unwrap().unwrap();
        let done = enclave_with(&setup, &copy).rebuild().unwrap();
        assert!(matches!(done.failed.as_slice(), [(failed, Error::Store(_))] if *failed == key));
        assert_eq!(copy.get(&key).unwrap().unwrap(), tampered);
        assert_eq!(setup.shares_held(), 3);
    }

    #[test]
    fn a_group_that_holds_a_backup_does_not_rebuild_the_key_as_its_own() {
        let setup = setup();
        let enclave = setup.enclave();
        let key = name("key");
        enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let backup_machines = [machine(), machine(), machine()];
        let backup = backup_group(&setup, &backup_machines);
        back_up(&setup, &backup).unwrap();

        let combiner = combiner_at(&backup.group, &setup.combiner, backup.addresses.clone());
        let done = VirtualEnclave::new(combiner, setup.records.clone())
            .rebuild()
            .unwrap();
        assert!(matches!(
            done.failed.as_slice(),
            [(failed, Error::InvalidInput(_))] if *failed == key
        ));
        // Rebuilding is for the group that holds the keys alone.
        let moving = setup.combiner_as(&setup.combiner).moving_from(combiner_at(
            &backup.group,
            &setup.combiner,
            backup.addresses.clone(),
        ));
        assert!(matches!(
            VirtualEnclave::new(moving, setup.records.clone()).rebuild(),
            Err(Error::Unsupported { .. })
        ));
    }

    #[test]
    fn a_key_another_group_holds_is_not_taken_for_gone() {
        let setup = setup();
        let enclave = setup.enclave();
        let key = name("key");
        enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let before = setup.records.get(&key).unwrap().unwrap();

        // A combiner for a group of other machines, with the same records:
        // its members hold nothing of the key, and say so.
        let machines = [machine(), machine(), machine()];
        let other = start(2, &machines, setup.combiner.identity.public_key());
        let done = VirtualEnclave::new(other.combiner(&setup.combiner), setup.records.clone())
            .rebuild()
            .unwrap();
        assert!(matches!(
            done.failed.as_slice(),
            [(failed, Error::Store(_))] if *failed == key
        ));
        assert_eq!(setup.records.get(&key).unwrap().unwrap(), before);
        assert_eq!(setup.holders(&setup.dealing(&key)), [1, 2, 3]);
    }

    /// A combiner for `setup`'s group whose members know `backup`'s
    /// group, and that reaches `backup`'s group as one holding backups.
    fn rebuilding_with(setup: &Setup, backup: &Started) -> Combiner {
        told(setup, &backup.group).with_backup_group(backup.combiner(&setup.combiner))
    }

    #[test]
    fn a_rebuild_finds_a_keys_backup_and_makes_it_again() {
        let setup = setup();
        let enclave = setup.enclave();
        let (key, later) = (name("key"), name("later"));
        let info = enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let backup_machines = [machine(), machine(), machine()];
        let backup = backup_group(&setup, &backup_machines);
        back_up(&setup, &backup).unwrap();
        let held = setup.record(&key).backups[0].dealing.id();
        // A key made after the backup has none.
        enclave.generate(&later, SIG, &KeyPolicy::new()).unwrap();

        // The combiner's disk is lost. Rebuilt from the group alone, the
        // record names no backup, though the backup's members hold one.
        drop(enclave);
        let records = Arc::new(MemoryStore::default());
        let done = enclave_with(&setup, &records).rebuild().unwrap();
        assert!(done.is_complete(), "{:?}", done.failed);
        assert!(record_in(&records, &key).backups.is_empty());
        assert_eq!(holding(&backup.members, &held), [1, 2, 3]);

        // Rebuilt knowing the backup's group, the backup is made again:
        // new shares for its members, and the old ones forgotten.
        let enclave = VirtualEnclave::new(rebuilding_with(&setup, &backup), records.clone());
        let done = enclave.rebuild().unwrap();
        assert!(done.is_complete(), "{:?}", done.failed);
        assert_eq!(done.rebuilt, std::slice::from_ref(&key));
        assert_eq!(done.current, std::slice::from_ref(&later));
        let record = record_in(&records, &key);
        let [again] = &record.backups[..] else {
            panic!("one backup");
        };
        assert_eq!(again.group, backup.group.id());
        assert_ne!(again.dealing.id(), held);
        assert_eq!(holding(&backup.members, &again.dealing.id()), [1, 2, 3]);
        assert_eq!(holding(&backup.members, &held), [0u8; 0]);
        assert!(record.retired.is_empty());
        // The key made after the backup is still without one, and the
        // backup's members were given nothing of it.
        assert!(record_in(&records, &later).backups.is_empty());
        assert_eq!(shares_on(&backup_machines), 3);
        assert_eq!(enclave.load(&key).unwrap(), info);

        // Once found, it is current.
        let again = enclave.rebuild().unwrap();
        assert_eq!(again.current.len(), 2);
        assert!(again.rebuilt.is_empty());

        // And it is a backup the key can be restored from.
        let combiner = setup.combiner.identity.public_key();
        let machines = [machine(), machine(), machine()];
        let new = start(2, &machines, combiner);
        let addresses: Vec<SocketAddr> = backup_machines
            .iter()
            .map(|machine| {
                let tell = |member: Member| member.role(Role::Recovery).moving_to(&new.group);
                serve_with(&backup.group, machine, combiner, tell).1
            })
            .collect();
        let from_backup = combiner_at(&backup.group, &setup.combiner, addresses);
        let restoring = new.combiner(&setup.combiner).moving_from(from_backup);
        let restored = VirtualEnclave::new(restoring, records.clone());
        // The key made after the backup is left where it is.
        assert!(restored.renew().is_err());
        assert_eq!(record_in(&records, &key).group, new.group.id());
        verify(
            &info.public_key,
            b"restored",
            &restored.sign(&key, b"restored").unwrap(),
        );
    }

    #[test]
    fn a_rebuild_replaces_a_backup_an_old_copy_names() {
        let setup = setup();
        let enclave = setup.enclave();
        let key = name("key");
        enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let backup_machines = [machine(), machine(), machine()];
        let backup = backup_group(&setup, &backup_machines);
        back_up(&setup, &backup).unwrap();
        // A copy is taken, and the backup is made again since.
        let copy = copy_of(&setup.records);
        let old = record_in(&copy, &key).backups[0].dealing.id();
        back_up(&setup, &backup).unwrap();
        let newer = setup.record(&key).backups[0].dealing.id();
        assert_eq!(holding(&backup.members, &old), [0u8; 0]);

        // The copy names a backup nobody holds. The group's record is
        // current; the backup is not, and is made again.
        let enclave = VirtualEnclave::new(rebuilding_with(&setup, &backup), copy.clone());
        let done = enclave.rebuild().unwrap();
        assert_eq!(done.rebuilt, std::slice::from_ref(&key));
        let record = record_in(&copy, &key);
        let made = record.backups[0].dealing.id();
        assert!(made != old && made != newer);
        assert_eq!(holding(&backup.members, &made), [1, 2, 3]);
        assert_eq!(holding(&backup.members, &newer), [0u8; 0]);
        assert_eq!(shares_on(&backup_machines), 3);
        assert!(record.retired.is_empty());
    }

    #[test]
    fn a_forgotten_backup_is_not_made_again() {
        let setup = setup();
        let enclave = setup.enclave();
        let key = name("key");
        enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let backup_machines = [machine(), machine(), machine()];
        let backup = backup_group(&setup, &backup_machines);
        back_up(&setup, &backup).unwrap();
        let copy = copy_of(&setup.records);
        let forgetting = backup.combiner(&setup.combiner).forgetting_backups();
        VirtualEnclave::new(forgetting, setup.records.clone())
            .renew()
            .unwrap();
        assert_eq!(shares_on(&backup_machines), 0);

        // The copy from before still names the backup. Every member of
        // the backup's group says it holds nothing, so there is none.
        let enclave = VirtualEnclave::new(rebuilding_with(&setup, &backup), copy.clone());
        let done = enclave.rebuild().unwrap();
        assert_eq!(done.rebuilt, std::slice::from_ref(&key));
        assert!(record_in(&copy, &key).backups.is_empty());
        assert_eq!(shares_on(&backup_machines), 0);
        // And the key can be deleted again.
        enclave.delete(&key).unwrap();
    }

    #[test]
    fn a_rebuild_needs_the_threshold_of_the_backups_members() {
        let setup = setup();
        let enclave = setup.enclave();
        let key = name("key");
        enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let backup_machines = [machine(), machine(), machine()];
        let backup = backup_group(&setup, &backup_machines);
        back_up(&setup, &backup).unwrap();
        let held = setup.record(&key).backups[0].dealing.id();

        // Only one of the backup's members can be reached: whether the
        // key has a backup cannot be told, and nothing is changed.
        let records = Arc::new(MemoryStore::default());
        let mut addresses = backup.addresses.clone();
        addresses[0] = nowhere();
        addresses[1] = nowhere();
        let unreached = combiner_at(&backup.group, &setup.combiner, addresses);
        let combiner = told(&setup, &backup.group).with_backup_group(unreached);
        let done = VirtualEnclave::new(combiner, records.clone())
            .rebuild()
            .unwrap();
        assert!(matches!(
            done.failed.as_slice(),
            [(failed, Error::QuorumUnavailable { have: 1, need: 2 })] if *failed == key
        ));
        assert!(records.get(&key).unwrap().is_none());
        assert_eq!(setup.shares_held(), 3);
        assert_eq!(holding(&backup.members, &held), [1, 2, 3]);

        // A group that holds the keys is not one of their backups.
        let combiner = setup
            .combiner_as(&setup.combiner)
            .with_backup_group(setup.combiner_as(&setup.combiner));
        let done = VirtualEnclave::new(combiner, records.clone())
            .rebuild()
            .unwrap();
        assert!(matches!(
            done.failed.as_slice(),
            [(failed, Error::InvalidInput(_))] if *failed == key
        ));
    }

    #[test]
    fn making_a_backup_again_forgets_one_no_record_names() {
        let setup = setup();
        let enclave = setup.enclave();
        let key = name("key");
        enclave.generate(&key, SIG, &KeyPolicy::new()).unwrap();
        let backup_machines = [machine(), machine(), machine()];
        let backup = backup_group(&setup, &backup_machines);
        back_up(&setup, &backup).unwrap();
        let held = setup.record(&key).backups[0].dealing.id();

        // Rebuilt without the backup's group, the record names none.
        let records = Arc::new(MemoryStore::default());
        enclave_with(&setup, &records).rebuild().unwrap();
        assert!(record_in(&records, &key).backups.is_empty());

        // Making the backup again has the one nobody named forgotten.
        let combiner = backup
            .combiner(&setup.combiner)
            .backing_up(told(&setup, &backup.group));
        VirtualEnclave::new(combiner, records.clone())
            .renew()
            .unwrap();
        let record = record_in(&records, &key);
        assert_eq!(record.backups.len(), 1);
        assert_eq!(holding(&backup.members, &held), [0u8; 0]);
        assert_eq!(shares_on(&backup_machines), 3);
        assert!(record.retired.is_empty());
    }
}
