//! Keys held by a group, behind the ordinary key API: `SPEC.md`,
//! sections 6, 8 and 9.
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
//! - The store holds nothing secret, only what was dealt in public. Losing
//!   it loses the keys all the same.
//! - [`renew`](SeededKeys::renew) deals every key again, which gives each
//!   member a new share and has the old ones forgotten (section 8). It
//!   needs every member. Afterwards a copy of the store from before it is
//!   as good as lost: it names shares that are gone.
//! - One process deals a key again at a time.
//! - Each request for a share tells the member what the share is for
//!   (section 9). [`Combiner::noting`] adds what the application has to
//!   show for it, such as who approved.
//!
//! [`Member`]: crate::member::Member
//! [`Protection::SharedAtRest`]: enclaveme_core::Protection::SharedAtRest

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use enclaveme_core::seeded::{SeedSource, SeededKeys, Use};
use enclaveme_core::soft::{self, Seed};
use enclaveme_core::{
    Algorithm, Attestation, ComputeEnclave, Error, KemAlgorithm, KeyEnclave, KeyName, KeyPolicy,
    Protection, Provider, Result,
};
use zeroize::Zeroizing;

use crate::channel::{Channel, Identity};
use crate::group::Group;
use crate::member::{KIND_FORGET, KIND_TAKE, KIND_VOUCH};
use crate::purpose::{Purpose, Role};
use crate::release;
use crate::sharing::{Dealing, ID_LEN, Share, deal};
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

/// Version of the record kept for each key (8.8).
const RECORD_VERSION: u8 = 1;

/// A group, and how to reach its members.
struct Holders {
    group: Group,
    id: [u8; ID_LEN],
    /// What each member gives its share for, where that is known: one for
    /// each member, or none.
    roles: Vec<Role>,
    dial: Box<Dial>,
}

/// What is kept for a key (8.2). None of it is secret.
struct Record {
    /// The id of the group that holds the key.
    group: [u8; ID_LEN],
    /// The dealing in use.
    dealing: Dealing,
    /// Dealings of the same secret that are not in use, and of which a
    /// member may still hold a share.
    retired: Vec<[u8; ID_LEN]>,
}

impl Record {
    fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let dealing = self.dealing.to_bytes();
        let len = u16::try_from(dealing.len())
            .map_err(|_| Error::InvalidInput("the dealing is too long"))?;
        let mut bytes = vec![RECORD_VERSION];
        bytes.extend_from_slice(&self.group);
        bytes.extend_from_slice(&len.to_be_bytes());
        bytes.extend_from_slice(&dealing);
        bytes.extend(self.retired.iter().flatten());
        Ok(Zeroizing::new(bytes))
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (&RECORD_VERSION, rest) = bytes.split_first()? else {
            return None;
        };
        let (group, rest) = rest.split_first_chunk::<ID_LEN>()?;
        let (len, rest) = rest.split_first_chunk::<2>()?;
        let (dealing, retired) = rest.split_at_checked(usize::from(u16::from_be_bytes(*len)))?;
        let (retired, []) = retired.as_chunks::<ID_LEN>() else {
            return None;
        };
        Some(Record {
            group: *group,
            dealing: Dealing::from_bytes(dealing).ok()?,
            retired: retired.to_vec(),
        })
    }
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
pub struct Combiner {
    /// The group keys are dealt to.
    now: Holders,
    /// A group whose keys are being moved to this one.
    former: Option<Holders>,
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
                dial: Box::new(move |member| Ok(Box::new(dial(member)?) as Box<dyn Stream>)),
            },
            former: None,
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
    #[must_use]
    pub fn moving_from(mut self, former: Combiner) -> Self {
        self.former = Some(former.now);
        self
    }

    /// Tells the combiner each member's [`Role`], in the group's order, so
    /// that it does not ask a member for what its role rules out. Without
    /// this it asks, and is refused.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] unless there is one role for each member
    /// and at least the threshold of them are [`Role::Full`]: with fewer,
    /// no key could be used.
    pub fn roles(mut self, roles: &[Role]) -> Result<Self> {
        let group = &self.now.group;
        if roles.len() != usize::from(group.parties()) {
            return Err(Error::InvalidInput(
                "there must be one role for each member of the group",
            ));
        }
        let full = roles.iter().filter(|role| **role == Role::Full).count();
        if full < usize::from(group.threshold()) {
            return Err(Error::InvalidInput(
                "fewer members have the full role than the threshold needs",
            ));
        }
        self.now.roles = roles.to_vec();
        Ok(self)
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
        core::iter::once(&self.now).chain(&self.former)
    }

    /// A channel to member `member` of a group, which must prove that
    /// group's key for the number. If this combiner runs in an enclave,
    /// the member is shown the evidence for its identity key first.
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
        Ok(channel)
    }

    /// The record of the secret with this context, from what was stored
    /// for it, and the group that holds it (6.4, step 1).
    fn held(&self, context: &[u8], stored: &[u8]) -> Result<(Record, &Holders)> {
        let wrong = |what: &str| Error::Store(what.to_owned());
        let mut record =
            Record::from_bytes(stored).ok_or_else(|| wrong("a stored key record is corrupt"))?;
        // Whatever the record says, the dealing in use is not one to have
        // forgotten (8.5).
        let in_use = record.dealing.id();
        record.retired.retain(|id| *id != in_use);
        let holders = self
            .everyone()
            .find(|holders| holders.id == record.group)
            .ok_or_else(|| wrong("a stored key record is for a key another group holds"))?;
        if holders.group.fits(&record.dealing).is_err() {
            return Err(wrong("a stored key record is corrupt"));
        }
        if record.dealing.context() != context {
            return Err(wrong("a stored key record is for another key"));
        }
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
        shares.iter().try_for_each(|share| {
            let mut channel = self.channel(&self.now, share.party())?;
            self.now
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
        let seed = soft::random_seed()?;
        let group = &self.now.group;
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
    /// fewer than the threshold are left.
    fn forget(&self, context: &[u8], stored: &[u8]) -> Result<()> {
        let (mut record, holders) = self.held(context, stored)?;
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

    /// Deals the secret again, to this combiner's group (8.3): a refresh
    /// if that group holds it already, a reshare if the group this
    /// combiner is [`moving_from`](Combiner::moving_from) does.
    ///
    /// Every member of the group has to take its new share. If one refuses
    /// or cannot be reached, the error is that member's and the key stays
    /// as it was. Old shares that a member could not be told to forget are
    /// kept on the record, and it is asked again next time.
    fn renew(
        &self,
        context: &[u8],
        stored: &[u8],
        save: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let (mut record, holders) = self.held(context, stored)?;
        let purpose = Purpose::dealing_to(&self.now.id);
        let seed = self.collect(holders, &record.dealing, purpose)?;
        let group = &self.now.group;
        let (dealing, shares) = deal(&seed, group.threshold(), group.parties(), context)?;
        drop(seed);

        // Written down before any share of it leaves.
        record.retired.push(dealing.id());
        save(&record.to_bytes()?)?;

        let delivered = self.deliver(&dealing, &shares);
        drop(shares);
        if delivered.is_ok() {
            let new = dealing.id();
            let old = core::mem::replace(&mut record.dealing, dealing).id();
            record.group = self.now.id;
            record.retired.retain(|id| *id != new);
            record.retired.push(old);
            save(&record.to_bytes()?)?;
        }
        if self.clear_up(&mut record) {
            save(&record.to_bytes()?)?;
        }
        delivered
    }
}

impl fmt::Debug for Combiner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Combiner")
            .field("group", &self.now.group)
            .field("moving", &self.former.is_some())
            .field("attested", &self.tee.is_some())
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
        let keys: Vec<&[u8]> = machines.iter().map(|m| m.identity.public_key()).collect();
        let group = Group::new(threshold, &keys).unwrap();
        let (members, addresses) = machines
            .iter()
            .map(|machine| serve(&group, machine, combiner))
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

        // A combiner is told every member's role, and enough of them
        // must be full ones for a key to be usable at all.
        let too_few = [Role::Full, Role::Recovery, Role::Recovery];
        for wrong in [&roles[..2], &too_few[..]] {
            assert!(matches!(
                old.combiner(&combiner).roles(wrong),
                Err(Error::InvalidInput(_))
            ));
        }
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
            retired: vec![[2; ID_LEN], [3; ID_LEN]],
        };
        let bytes = record.to_bytes().unwrap();
        let read = Record::from_bytes(&bytes).unwrap();
        assert_eq!(read.group, record.group);
        assert_eq!(read.dealing.id(), record.dealing.id());
        assert_eq!(read.retired, record.retired);
        assert_eq!(
            bytes.len(),
            1 + 64 + 2 + record.dealing.to_bytes().len() + 128
        );

        // Anything else is not a record: cut short, with bytes left
        // over, of another version, or a bare dealing.
        for cut in [0, 1, 64, 66, bytes.len() - 129, bytes.len() - 1] {
            assert!(Record::from_bytes(&bytes[..cut]).is_none(), "{cut}");
        }
        assert!(Record::from_bytes(&[&bytes[..], &[0]].concat()).is_none());
        let mut other = bytes.to_vec();
        other[0] = 2;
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
}
