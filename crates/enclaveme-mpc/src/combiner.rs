//! Keys held by a group, behind the ordinary key API: `SPEC.md`,
//! section 6.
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
//!
//! [`Member`]: crate::member::Member
//! [`Protection::SharedAtRest`]: enclaveme_core::Protection::SharedAtRest

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use enclaveme_core::seeded::{SeedSource, SeededKeys};
use enclaveme_core::soft::{self, Seed};
use enclaveme_core::{
    Algorithm, Attestation, ComputeEnclave, Error, KemAlgorithm, KeyEnclave, KeyName, KeyPolicy,
    Protection, Provider, Result,
};
use zeroize::Zeroizing;

use crate::channel::{Channel, Identity};
use crate::group::Group;
use crate::member::{KIND_FORGET, KIND_TAKE, KIND_VOUCH};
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

/// This machine's key that members encrypt shares to.
const RELEASE_KEY: &str = "release";
/// Which algorithm that key gets: the first this machine's enclave holds.
const RELEASE_ALGORITHMS: [KemAlgorithm; 2] =
    [KemAlgorithm::HybridP384MlKem1024, KemAlgorithm::MlKem1024];
/// How long a member may take to connect or to answer.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Makes, uses and removes the secrets a group holds.
///
/// It is the [`SeedSource`] of a [`VirtualEnclave`], and is rarely used
/// any other way.
pub struct Combiner {
    group: Group,
    identity: Identity,
    keys: Arc<dyn KeyEnclave>,
    tee: Option<Arc<dyn ComputeEnclave>>,
    /// Whether to vouch for the identity key on each channel (7.3).
    vouches: bool,
    dial: Box<Dial>,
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
            group,
            identity,
            keys,
            vouches: tee.is_some(),
            tee,
            dial: Box::new(move |member| Ok(Box::new(dial(member)?) as Box<dyn Stream>)),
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

    /// The group whose members hold the shares.
    pub fn group(&self) -> &Group {
        &self.group
    }

    /// A channel to member `member`, which must prove the group's key for
    /// that number. If this combiner runs in an enclave, the member is
    /// shown the evidence for its identity key first.
    fn channel(&self, member: u8) -> Result<Channel<Box<dyn Stream>>> {
        let key = self
            .group
            .member(member)
            .ok_or(Error::InvalidInput("no such member"))?;
        let stream = (self.dial)(member).map_err(|error| Error::Backend(Box::new(error)))?;
        let mut channel = Channel::connect(stream, key, Some(&self.identity))?;
        if self.vouches {
            let statement = vouch::statement(&channel, &self.identity, self.tee.as_deref())?;
            let request = [&[KIND_VOUCH][..], &statement.to_bytes()].concat();
            release::exchange(&mut channel, &request)?;
        }
        Ok(channel)
    }

    /// What was dealt for the secret with this context, from what was
    /// stored for it (6.4, step 1).
    fn dealing(&self, context: &[u8], stored: &[u8]) -> Result<Dealing> {
        let wrong = |what: &str| Error::Store(what.to_owned());
        let dealing =
            Dealing::from_bytes(stored).map_err(|_| wrong("a stored key record is corrupt"))?;
        if self.group.fits(&dealing).is_err() {
            return Err(wrong("a stored key record is for another group"));
        }
        if dealing.context() != context {
            return Err(wrong("a stored key record is for another key"));
        }
        Ok(dealing)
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

    /// Asks one member for its share (6.4, step 2).
    fn ask(&self, member: u8, dealing: &Dealing) -> Result<Share> {
        let (name, algorithm, public_key) = self.release_key()?;
        let mut channel = self.channel(member)?;
        let share = release::ask(
            &mut channel,
            dealing,
            &[],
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

    /// Tells every member to forget its share of a dealing. Returns how
    /// many now hold none.
    fn forget_everywhere(&self, dealing: &[u8; ID_LEN]) -> u8 {
        let request = [&[KIND_FORGET][..], dealing].concat();
        (1..=self.group.parties())
            .filter(|member| {
                self.channel(*member)
                    .and_then(|mut channel| release::exchange(&mut channel, &request))
                    .is_ok()
            })
            .count() as u8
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
    /// the dealing.
    ///
    /// Every member has to take its share. If one refuses or cannot be
    /// reached, the error is that member's, and the others are told to
    /// forget theirs.
    fn create(&self, context: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Seed)> {
        let seed = soft::random_seed()?;
        let (dealing, shares) = deal(&seed, self.group.threshold(), self.group.parties(), context)?;
        let delivered = shares.iter().try_for_each(|share| {
            let mut channel = self.channel(share.party())?;
            self.group
                .deliver_as(&mut channel, &dealing, share, &[KIND_TAKE])
                .map(drop)
        });
        if let Err(error) = delivered {
            self.forget_everywhere(&dealing.id());
            return Err(error);
        }
        Ok((Zeroizing::new(dealing.to_bytes()), seed))
    }

    /// Collects enough shares to put the secret back together (6.4).
    ///
    /// Fails with [`Error::QuorumUnavailable`] if too few members give
    /// theirs.
    fn recover(&self, context: &[u8], stored: &[u8]) -> Result<Seed> {
        let dealing = self.dealing(context, stored)?;
        let need = self.group.threshold();
        let mut shares = Vec::with_capacity(usize::from(need));
        for member in 1..=self.group.parties() {
            if shares.len() == usize::from(need) {
                break;
            }
            if let Ok(share) = self.ask(member, &dealing) {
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

    /// Has the members forget their shares (6.5).
    ///
    /// Fails with [`Error::QuorumUnavailable`] unless so many did that
    /// fewer than the threshold are left.
    fn forget(&self, context: &[u8], stored: &[u8]) -> Result<()> {
        let dealing = self.dealing(context, stored)?;
        let have = self.forget_everywhere(&dealing.id());
        let need = self.group.parties() - self.group.threshold() + 1;
        if have < need {
            return Err(Error::QuorumUnavailable { have, need });
        }
        Ok(())
    }
}

impl fmt::Debug for Combiner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Combiner")
            .field("group", &self.group)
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
    use std::collections::HashSet;
    use std::net::{SocketAddr, TcpListener};
    use std::sync::Mutex;

    use enclaveme_core::{KeyStore, SigAlgorithm};
    use enclaveme_verify::Policy;

    use super::*;
    use crate::member::Member;
    use crate::member::testing::{Machine, MemoryStore, machine};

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
            records: Arc::default(),
        }
    }

    impl Setup {
        fn combiner_as(&self, machine: &Machine) -> Combiner {
            let addresses = self.addresses.clone();
            let down = self.down.clone();
            Combiner::new(
                self.group.clone(),
                machine.identity.clone(),
                machine.keys.clone(),
                None,
                move |member| {
                    if down.lock().unwrap().contains(&member) {
                        return Err(io::Error::from(io::ErrorKind::ConnectionRefused));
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

        /// The dealing behind a key, from the combiner's records.
        fn dealing(&self, name: &KeyName) -> Dealing {
            let record = self.records.get(name).unwrap().unwrap();
            let record = enclaveme_core::record::KeyRecord::decode(&record).unwrap();
            Dealing::from_bytes(&record.private).unwrap()
        }

        /// How many shares the members hold between them, of anything.
        fn shares_held(&self) -> usize {
            let shares = |machine: &Machine| {
                let names = machine.store.list().unwrap();
                names
                    .iter()
                    .filter(|name| name.as_str().starts_with("_share-"))
                    .count()
            };
            self.machines.iter().map(shares).sum()
        }

        fn holders(&self, dealing: &Dealing) -> Vec<u8> {
            self.members
                .iter()
                .filter(|member| member.holds(&dealing.id()).unwrap())
                .map(|member| member.number())
                .collect()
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
        let mut combiner = setup.combiner_as(&setup.combiner);
        combiner.group = Group::new(3, &keys).unwrap();
        let other = VirtualEnclave::new(combiner, setup.records.clone());
        assert!(matches!(other.sign(&key, b"message"), Err(Error::Store(_))));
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
