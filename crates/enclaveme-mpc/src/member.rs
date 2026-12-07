//! A member of a group, holding its share of each of the group's keys:
//! `SPEC.md`, section 6.
//!
//! A [`Member`] is the long-running side of a virtual enclave. It takes
//! shares from the group's combiner, keeps them sealed by this machine's
//! own enclave, and gives one back only to that combiner, and only when the
//! combiner's evidence meets the member's [`Policy`].
//!
//! ```no_run
//! use std::net::TcpListener;
//! use std::sync::Arc;
//! use enclaveme_core::{KeyEnclave, KeyName, KeyStore, Level};
//! use enclaveme_mpc::channel::Identity;
//! use enclaveme_mpc::group::Group;
//! use enclaveme_mpc::member::Member;
//! use enclaveme_verify::Policy;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let (keys, store, group, combiner, measurement):
//! #     (Arc<dyn KeyEnclave>, Arc<dyn KeyStore>, Group, Vec<u8>, [u8; 48]) = todo!();
//! // This machine's own enclave holds the identity key and seals the shares.
//! let identity = Identity::from_key(keys.clone(), &KeyName::new("identity")?)?;
//! // The combiner must be a hardware-protected enclave running this code.
//! let policy = Policy::at_least(Level::Hardware).measurement(&measurement);
//!
//! let member = Member::new(group, identity, &combiner, policy, keys, store)?;
//! member.listen(&TcpListener::bind("0.0.0.0:7000")?);
//! # }
//! ```
//!
//! # Rules for using it
//!
//! - The group and the combiner's identity key come from somewhere this
//!   member trusts.
//! - The policy says what the combiner must be. A policy that asks for no
//!   level lets a combiner with no TEE have the shares; then the combiner's
//!   identity key is all that protects them.
//! - Anyone who can reach the listener can open connections. Limits on
//!   that are the network's and the application's.

use std::fmt;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use enclaveme_core::{Error, KeyEnclave, KeyName, KeyStore, Result};
use enclaveme_verify::Policy;
use zeroize::Zeroizing;

use crate::channel::{Channel, Identity};
use crate::group::Group;
use crate::release::{
    Asking, Challenges, Check, KIND_CHALLENGE, KIND_RELEASE, Refusal, Request, respond,
};
use crate::sharing::{Dealing, ID_LEN, Share};

/// Kinds of request only a group's member answers (6.2).
pub(crate) const KIND_TAKE: u8 = 3;
pub(crate) const KIND_FORGET: u8 = 4;

const DONE: u8 = 0;
const MALFORMED: u8 = 1;
const FAILED: u8 = 6;
const NOT_THE_COMBINER: u8 = 7;

/// Version of the record a member keeps for each share.
const RECORD_VERSION: u8 = 1;
const SEAL_LABEL: &[u8] = b"enclaveme/v1/member/share";
/// How long a connection may stay silent before the member drops it.
const TIMEOUT: Duration = Duration::from_secs(30);
/// How many connections a member serves at once. Others are dropped.
const MAX_CONNECTIONS: usize = 64;

/// One party of a group: it holds a share of each key the group's combiner
/// has made.
pub struct Member {
    group: Group,
    number: u8,
    identity: Identity,
    combiner: Vec<u8>,
    policy: Policy,
    check: Option<Check>,
    keys: Arc<dyn KeyEnclave>,
    store: Arc<dyn KeyStore>,
    challenges: Mutex<Challenges>,
}

impl Member {
    /// The member of `group` with this `identity`.
    ///
    /// It takes shares from, and releases them to, the holder of the
    /// `combiner` identity key alone, and releases only when the combiner's
    /// evidence meets `policy`. Shares are sealed with `keys`, this
    /// machine's own enclave, and kept in `store`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if the identity is not one of the group's.
    pub fn new(
        group: Group,
        identity: Identity,
        combiner: &[u8],
        policy: Policy,
        keys: Arc<dyn KeyEnclave>,
        store: Arc<dyn KeyStore>,
    ) -> Result<Self> {
        let number = group
            .party(identity.public_key())
            .ok_or(Error::InvalidInput(
                "this identity is not a member of the group",
            ))?;
        Ok(Member {
            group,
            number,
            identity,
            combiner: combiner.to_vec(),
            policy,
            check: None,
            keys,
            store,
            challenges: Mutex::new(Challenges::new()),
        })
    }

    /// Adds the application's own check. It runs after the combiner's
    /// evidence has met the policy, and the share is released only if it
    /// returns `true`.
    ///
    /// [`Asking::dealing`] says which key is asked for: the dealing's
    /// context names it.
    pub fn approve(mut self, check: impl Fn(&Asking<'_>) -> bool + Send + Sync + 'static) -> Self {
        self.check = Some(Box::new(check));
        self
    }

    /// This member's number in the group, counting from 1.
    pub fn number(&self) -> u8 {
        self.number
    }

    /// Whether this member holds a share of the dealing with this id.
    pub fn holds(&self, dealing: &[u8; ID_LEN]) -> Result<bool> {
        Ok(self.load(dealing)?.is_some())
    }

    /// Serves connections to `listener` for as long as the process runs,
    /// each on a thread of its own.
    pub fn listen(&self, listener: &TcpListener) -> ! {
        let active = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            loop {
                let Ok((stream, _)) = listener.accept() else {
                    // Out of sockets, most likely. Let some finish.
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                };
                if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                    active.fetch_sub(1, Ordering::SeqCst);
                    continue;
                }
                let active = &active;
                scope.spawn(move || {
                    // A connection that fails is the other side's problem.
                    let _ = self.connection(stream);
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
        })
    }

    fn connection(&self, stream: TcpStream) -> Result<()> {
        let io = |error: std::io::Error| Error::Backend(Box::new(error));
        stream.set_read_timeout(Some(TIMEOUT)).map_err(io)?;
        stream.set_write_timeout(Some(TIMEOUT)).map_err(io)?;
        let mut channel = Channel::accept(stream, &self.identity)?;
        self.serve(&mut channel)
    }

    /// Answers the requests that arrive over `channel` until it ends.
    pub fn serve<S: Read + Write>(&self, channel: &mut Channel<S>) -> Result<()> {
        while let Some(request) = channel.receive()? {
            let answer = self.answer(channel.peer(), &request);
            channel.send(&answer)?;
        }
        Ok(())
    }

    /// Answers one request: `SPEC.md`, 6.2. `sender` is the identity key
    /// the other side of the channel proved, if it proved one.
    ///
    /// [`serve`](Self::serve) does this for every message of a channel.
    pub fn answer(&self, sender: Option<&[u8]>, request: &[u8]) -> Vec<u8> {
        if sender != Some(self.combiner.as_slice()) {
            return vec![NOT_THE_COMBINER];
        }
        let answer = match request {
            [KIND_CHALLENGE] => self
                .challenges()
                .issue()
                .map(|challenge| challenge.to_vec())
                .map_err(|_| FAILED),
            [KIND_RELEASE, request @ ..] => self.release(request).map_err(|no| no.status()),
            [KIND_TAKE, delivery @ ..] => self.take(delivery),
            [KIND_FORGET, dealing @ ..] => self.forget(dealing).map(|()| Vec::new()),
            _ => Err(MALFORMED),
        };
        match answer {
            Ok(body) => [&[DONE][..], &body].concat(),
            Err(status) => vec![status],
        }
    }

    fn challenges(&self) -> std::sync::MutexGuard<'_, Challenges> {
        // Nothing done under this lock can leave the list half changed.
        self.challenges
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// 2.3, step 3, for whichever dealing the request names.
    fn release(&self, request: &[u8]) -> core::result::Result<Vec<u8>, Refusal> {
        let request = Request::read(request).ok_or(Refusal::Malformed)?;
        if !self.challenges().redeem(request.challenge) {
            return Err(Refusal::Challenge);
        }
        let (dealing, share) = self
            .load(request.dealing_id)
            .map_err(Refusal::Failed)?
            .ok_or(Refusal::Dealing)?;
        respond(
            &request,
            &dealing,
            &share,
            &self.policy,
            self.check.as_ref(),
        )
    }

    /// 5.3, steps 3 and 4, with the share kept before the answer is given.
    fn take(&self, delivery: &[u8]) -> core::result::Result<Vec<u8>, u8> {
        let (dealing, share) = self
            .group
            .consider(delivery, Some(&self.combiner), &self.combiner, self.number)
            .map_err(|(status, _)| status)?;
        self.keep(&dealing, &share).map_err(|_| FAILED)?;
        self.group
            .accept(&self.identity, &dealing, self.number)
            .map_err(|_| FAILED)
    }

    fn forget(&self, dealing: &[u8]) -> core::result::Result<(), u8> {
        let dealing: &[u8; ID_LEN] = dealing.try_into().map_err(|_| MALFORMED)?;
        self.store.delete(&name(dealing)).map_err(|_| FAILED)?;
        Ok(())
    }

    /// Stores a share that has been checked, unless one is already there.
    fn keep(&self, dealing: &Dealing, share: &Share) -> Result<()> {
        let id = dealing.id();
        let sealed = self.keys.seal(share.to_bytes().as_slice(), &aad(&id))?;
        let dealing_bytes = dealing.to_bytes();
        let dealing_len = u16::try_from(dealing_bytes.len())
            .map_err(|_| Error::InvalidInput("the dealing is too long"))?;
        let mut record = vec![RECORD_VERSION];
        record.extend_from_slice(&dealing_len.to_be_bytes());
        record.extend_from_slice(&dealing_bytes);
        record.extend_from_slice(&sealed);
        match self.store.create(&name(&id), &record) {
            // Given twice. A share that checks against a dealing is the
            // same share, so what is held already is as good.
            Err(Error::KeyExists) if self.load(&id)?.is_some() => Ok(()),
            other => other,
        }
    }

    /// The share of the dealing with this id, and the dealing, if held.
    fn load(&self, id: &[u8; ID_LEN]) -> Result<Option<(Dealing, Share)>> {
        const CORRUPT: &str = "a stored share is corrupt";
        let corrupt = || Error::Store(CORRUPT.into());
        let Some(record) = self.store.get(&name(id))? else {
            return Ok(None);
        };
        let [RECORD_VERSION, high, low, rest @ ..] = record.as_slice() else {
            return Err(corrupt());
        };
        let (dealing, sealed) = rest
            .split_at_checked(usize::from(u16::from_be_bytes([*high, *low])))
            .ok_or_else(corrupt)?;
        let dealing = Dealing::from_bytes(dealing).map_err(|_| corrupt())?;
        if dealing.id() != *id {
            // Stored under the same name by chance, which does not happen.
            return Ok(None);
        }
        let share: Zeroizing<Vec<u8>> = self.keys.unseal(sealed, &aad(id))?;
        let share = Share::from_bytes(&share).map_err(|_| corrupt())?;
        dealing.check(&share)?;
        Ok(Some((dealing, share)))
    }
}

impl fmt::Debug for Member {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Member")
            .field("number", &self.number)
            .field("group", &self.group)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

/// Where a member keeps its share of a dealing: a name of the library's own
/// made from the start of the dealing's id. The whole id is checked when
/// the record is read.
fn name(dealing: &[u8; ID_LEN]) -> KeyName {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut name = String::from("share-");
    for byte in &dealing[..28] {
        name.push(char::from(HEX[usize::from(byte >> 4)]));
        name.push(char::from(HEX[usize::from(byte & 15)]));
    }
    KeyName::internal(&name).expect("the name is short and of allowed characters")
}

/// What a stored share is sealed to: this use, and its dealing.
fn aad(dealing: &[u8; ID_LEN]) -> Vec<u8> {
    [SEAL_LABEL, &dealing[..]].concat()
}

#[cfg(test)]
pub(crate) mod testing {
    //! A machine's own enclave for tests: software keys in memory.

    use std::collections::HashMap;
    use std::sync::Mutex;

    use enclaveme_core::seeded::{SeedSource, SeededKeys};
    use enclaveme_core::soft::{self, Seed};
    use enclaveme_core::{Protection, Provider};

    use super::*;

    #[derive(Default)]
    pub(crate) struct MemoryStore(Mutex<HashMap<KeyName, Vec<u8>>>);

    impl KeyStore for MemoryStore {
        fn get(&self, name: &KeyName) -> Result<Option<Zeroizing<Vec<u8>>>> {
            let records = self.0.lock().unwrap();
            Ok(records.get(name).cloned().map(Zeroizing::new))
        }

        fn create(&self, name: &KeyName, record: &[u8]) -> Result<()> {
            let mut records = self.0.lock().unwrap();
            if records.contains_key(name) {
                return Err(Error::KeyExists);
            }
            records.insert(name.clone(), record.to_vec());
            Ok(())
        }

        fn delete(&self, name: &KeyName) -> Result<bool> {
            Ok(self.0.lock().unwrap().remove(name).is_some())
        }

        fn list(&self) -> Result<Vec<KeyName>> {
            Ok(self.0.lock().unwrap().keys().cloned().collect())
        }
    }

    impl MemoryStore {
        /// Overwrites a record, as someone with access to the storage could.
        pub(crate) fn put(&self, name: &KeyName, record: &[u8]) {
            let mut records = self.0.lock().unwrap();
            records.insert(name.clone(), record.to_vec());
        }
    }

    pub(crate) struct Seeds;

    impl SeedSource for Seeds {
        fn provider(&self) -> Provider {
            Provider::Software
        }

        fn protection(&self) -> Protection {
            Protection::Software
        }

        fn create(&self, _context: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Seed)> {
            let seed = soft::random_seed()?;
            Ok((Zeroizing::new(seed.to_vec()), seed))
        }

        fn recover(&self, _context: &[u8], stored: &[u8]) -> Result<Seed> {
            let seed = stored.try_into().map_err(|_| Error::UnsealFailed)?;
            Ok(Zeroizing::new(seed))
        }
    }

    /// A software enclave over `store`.
    pub(crate) fn enclave(store: Arc<MemoryStore>) -> Arc<dyn KeyEnclave> {
        Arc::new(SeededKeys::new(Seeds, store))
    }

    /// One machine: its enclave, its storage and its identity.
    pub(crate) struct Machine {
        pub(crate) keys: Arc<dyn KeyEnclave>,
        pub(crate) store: Arc<MemoryStore>,
        pub(crate) identity: Identity,
    }

    pub(crate) fn machine() -> Machine {
        let store = Arc::new(MemoryStore::default());
        let keys = enclave(store.clone());
        let identity =
            Identity::from_key(keys.clone(), &KeyName::new("identity").unwrap()).unwrap();
        Machine {
            keys,
            store,
            identity,
        }
    }
}

#[cfg(test)]
mod tests {
    use enclaveme_core::{Attestation, KemAlgorithm, Level, soft};

    use super::testing::{Machine, enclave, machine};
    use super::*;
    use crate::channel::testing::pair;
    use crate::release;
    use crate::sharing::deal;

    const SECRET: [u8; 32] = [0x42; 32];

    struct Setup {
        group: Group,
        machines: Vec<Machine>,
        combiner: Machine,
    }

    fn setup() -> Setup {
        let machines: Vec<Machine> = (0..3).map(|_| machine()).collect();
        let keys: Vec<&[u8]> = machines.iter().map(|m| m.identity.public_key()).collect();
        Setup {
            group: Group::new(2, &keys).unwrap(),
            machines,
            combiner: machine(),
        }
    }

    impl Setup {
        fn member_with(&self, number: u8, policy: Policy) -> Member {
            let machine = &self.machines[usize::from(number) - 1];
            Member::new(
                self.group.clone(),
                machine.identity.clone(),
                self.combiner.identity.public_key(),
                policy,
                machine.keys.clone(),
                machine.store.clone(),
            )
            .unwrap()
        }

        fn member(&self, number: u8) -> Member {
            self.member_with(number, Policy::new())
        }

        fn combiner(&self) -> Option<&[u8]> {
            Some(self.combiner.identity.public_key())
        }

        fn deal(&self, context: &[u8]) -> (Dealing, Vec<Share>) {
            deal(&SECRET, 2, 3, context).unwrap()
        }

        /// The `03` request that gives `share` to its party.
        fn delivery(&self, dealing: &Dealing, share: &Share) -> Vec<u8> {
            let mut request = vec![KIND_TAKE, 1];
            request.extend_from_slice(&self.group.id());
            request.extend_from_slice(share.to_bytes().as_slice());
            request.extend_from_slice(&dealing.to_bytes());
            request
        }

        /// Gives `member` its share of a new dealing.
        fn give(&self, member: &Member, context: &[u8]) -> (Dealing, Share) {
            let (dealing, mut shares) = self.deal(context);
            let share = shares.swap_remove(usize::from(member.number()) - 1);
            let answer = member.answer(self.combiner(), &self.delivery(&dealing, &share));
            assert_eq!(answer[0], DONE);
            (dealing, share)
        }
    }

    /// Stands in for the combiner's own enclave when it asks for a share.
    struct Asker {
        seed: soft::Seed,
        public_key: Vec<u8>,
    }

    const KEM: KemAlgorithm = KemAlgorithm::MlKem1024;

    impl Asker {
        fn new() -> Self {
            let seed = soft::random_seed().unwrap();
            let public_key = soft::public_key(KEM.into(), &seed).unwrap();
            Asker { seed, public_key }
        }

        /// Asks `member` for its share of `dealing`, as `sender`.
        fn ask(
            &self,
            member: &Member,
            sender: Option<&[u8]>,
            dealing: &Dealing,
        ) -> core::result::Result<Share, u8> {
            let challenge = member.answer(sender, &[KIND_CHALLENGE]);
            let [DONE, challenge @ ..] = challenge.as_slice() else {
                return Err(challenge[0]);
            };
            let challenge: release::Challenge = challenge.try_into().unwrap();
            let attestation = Attestation::of_kem_key(
                KEM,
                &self.public_key,
                &release::binding(&challenge, dealing, b""),
            );
            let request = release::request(
                &challenge,
                dealing,
                b"",
                KEM,
                &self.public_key,
                &attestation,
            )
            .unwrap();
            let answer = member.answer(sender, &[&[KIND_RELEASE][..], &request].concat());
            let [DONE, response @ ..] = answer.as_slice() else {
                return Err(answer[0]);
            };
            let share = release::open(response, &challenge, dealing, b"", |ciphertext| {
                soft::decapsulate(KEM, &self.seed, ciphertext)
            })
            .unwrap();
            Ok(share)
        }
    }

    #[test]
    fn a_member_takes_a_share_and_gives_it_back_to_the_combiner() {
        let setup = setup();
        let member = setup.member(2);
        let (dealing, share) = setup.give(&member, b"key");
        assert!(member.holds(&dealing.id()).unwrap());

        let released = Asker::new()
            .ask(&member, setup.combiner(), &dealing)
            .unwrap();
        assert_eq!(released.to_bytes().as_slice(), share.to_bytes().as_slice());
    }

    #[test]
    fn the_acceptance_is_the_members_signature_for_that_dealing() {
        let setup = setup();
        let member = setup.member(1);
        let (dealing, shares) = setup.deal(b"key");
        let answer = member.answer(setup.combiner(), &setup.delivery(&dealing, &shares[0]));
        let acceptance =
            crate::group::Acceptance::from_bytes(&[&[1, 1][..], &answer[1..]].concat()).unwrap();
        // Not enough for the whole group, but this one counts.
        let error = setup.group.accepted(&dealing, &[acceptance]).unwrap_err();
        assert!(matches!(
            error,
            Error::QuorumUnavailable { have: 1, need: 3 }
        ));
    }

    #[test]
    fn nobody_but_the_combiner_is_answered() {
        let setup = setup();
        let member = setup.member(1);
        let (dealing, shares) = setup.deal(b"key");
        let stranger = machine();
        let other_member = setup.machines[1].identity.public_key();

        for sender in [
            None,
            Some(stranger.identity.public_key()),
            Some(other_member),
        ] {
            for request in [
                vec![KIND_CHALLENGE],
                setup.delivery(&dealing, &shares[0]),
                [&[KIND_FORGET][..], &dealing.id()].concat(),
                vec![KIND_RELEASE],
                vec![9],
                vec![],
            ] {
                assert_eq!(member.answer(sender, &request), [NOT_THE_COMBINER]);
            }
        }
        assert!(!member.holds(&dealing.id()).unwrap());

        // And a share that is held does not leave.
        let (dealing, _) = setup.give(&member, b"other");
        let asker = Asker::new();
        assert_eq!(
            asker
                .ask(&member, Some(other_member), &dealing)
                .unwrap_err(),
            NOT_THE_COMBINER
        );
    }

    #[test]
    fn a_member_holds_many_shares_and_releases_the_one_asked_for() {
        let setup = setup();
        let member = setup.member(3);
        let (first, first_share) = setup.give(&member, b"first");
        let (second, second_share) = setup.give(&member, b"second");
        let asker = Asker::new();

        let released = asker.ask(&member, setup.combiner(), &second).unwrap();
        assert_eq!(
            released.to_bytes().as_slice(),
            second_share.to_bytes().as_slice()
        );
        let released = asker.ask(&member, setup.combiner(), &first).unwrap();
        assert_eq!(
            released.to_bytes().as_slice(),
            first_share.to_bytes().as_slice()
        );

        // A dealing it was never given.
        let (unknown, _) = setup.deal(b"third");
        assert_eq!(
            asker.ask(&member, setup.combiner(), &unknown).unwrap_err(),
            3
        );
    }

    #[test]
    fn a_share_given_twice_is_accepted_twice_and_kept_once() {
        let setup = setup();
        let member = setup.member(1);
        let (dealing, shares) = setup.deal(b"key");
        let request = setup.delivery(&dealing, &shares[0]);
        assert_eq!(member.answer(setup.combiner(), &request)[0], DONE);
        assert_eq!(member.answer(setup.combiner(), &request)[0], DONE);
        // The identity key, the key that seals, and one share.
        assert_eq!(setup.machines[0].store.list().unwrap().len(), 3);
    }

    #[test]
    fn a_share_that_is_not_the_members_is_not_kept() {
        let setup = setup();
        let member = setup.member(1);
        let (dealing, shares) = setup.deal(b"key");

        // Another party's share.
        let request = setup.delivery(&dealing, &shares[1]);
        assert_eq!(member.answer(setup.combiner(), &request), [4]);

        // Its own number, but of another dealing.
        let (_, other_shares) = setup.deal(b"key");
        let request = setup.delivery(&dealing, &other_shares[0]);
        assert_eq!(member.answer(setup.combiner(), &request), [4]);

        // For another group.
        let mut request = setup.delivery(&dealing, &shares[0]);
        request[2] ^= 1;
        assert_eq!(member.answer(setup.combiner(), &request), [3]);

        // A dealing with another threshold.
        let (wide, wide_shares) = deal(&SECRET, 3, 3, b"key").unwrap();
        let request = setup.delivery(&wide, &wide_shares[0]);
        assert_eq!(member.answer(setup.combiner(), &request), [3]);

        // Not a delivery at all.
        assert_eq!(member.answer(setup.combiner(), &[KIND_TAKE, 1, 2]), [1]);

        assert!(!member.holds(&dealing.id()).unwrap());
        assert!(!member.holds(&wide.id()).unwrap());
    }

    #[test]
    fn a_forgotten_share_is_gone() {
        let setup = setup();
        let member = setup.member(1);
        let (dealing, _) = setup.give(&member, b"key");
        let (kept, _) = setup.give(&member, b"kept");
        let forget = [&[KIND_FORGET][..], &dealing.id()].concat();

        assert_eq!(member.answer(setup.combiner(), &forget), [DONE]);
        assert!(!member.holds(&dealing.id()).unwrap());
        assert!(member.holds(&kept.id()).unwrap());
        let asker = Asker::new();
        assert_eq!(
            asker.ask(&member, setup.combiner(), &dealing).unwrap_err(),
            3
        );

        // Forgetting what is not held is done already.
        assert_eq!(member.answer(setup.combiner(), &forget), [DONE]);
        // Not an id.
        assert_eq!(
            member.answer(setup.combiner(), &forget[..forget.len() - 1]),
            [MALFORMED]
        );
    }

    #[test]
    fn unknown_requests_are_malformed() {
        let setup = setup();
        let member = setup.member(1);
        for request in [&[][..], &[0], &[5], &[KIND_CHALLENGE, 0], &[KIND_RELEASE]] {
            assert_eq!(member.answer(setup.combiner(), request), [MALFORMED]);
        }
    }

    #[test]
    fn a_challenge_is_good_once() {
        let setup = setup();
        let member = setup.member(1);
        let (dealing, _) = setup.give(&member, b"key");
        let asker = Asker::new();

        let challenge = member.answer(setup.combiner(), &[KIND_CHALLENGE]);
        let challenge: release::Challenge = challenge[1..].try_into().unwrap();
        let attestation = Attestation::of_kem_key(
            KEM,
            &asker.public_key,
            &release::binding(&challenge, &dealing, b""),
        );
        let request = release::request(
            &challenge,
            &dealing,
            b"",
            KEM,
            &asker.public_key,
            &attestation,
        )
        .unwrap();
        let request = [&[KIND_RELEASE][..], &request].concat();
        assert_eq!(member.answer(setup.combiner(), &request)[0], DONE);
        assert_eq!(member.answer(setup.combiner(), &request), [2]);
    }

    #[test]
    fn the_policy_and_the_check_still_decide() {
        let setup = setup();
        let asker = Asker::new();

        // A test process has no hardware evidence to show.
        let strict = setup.member_with(1, Policy::at_least(Level::Hardware).any_measurement());
        let (dealing, _) = setup.give(&strict, b"key");
        assert_eq!(
            asker.ask(&strict, setup.combiner(), &dealing).unwrap_err(),
            4
        );

        // The application's check is shown which key is asked for.
        let choosy = setup
            .member(2)
            .approve(|asking| asking.dealing().context() == b"allowed");
        let (allowed, _) = setup.give(&choosy, b"allowed");
        let (other, _) = setup.give(&choosy, b"other");
        assert!(asker.ask(&choosy, setup.combiner(), &allowed).is_ok());
        assert_eq!(asker.ask(&choosy, setup.combiner(), &other).unwrap_err(), 5);
    }

    #[test]
    fn shares_outlast_the_member_and_are_sealed_to_its_machine() {
        let setup = setup();
        let (dealing, share) = setup.give(&setup.member(1), b"key");
        let asker = Asker::new();

        // The process restarts: a new member over the same enclave.
        let again = setup.member(1);
        let released = asker.ask(&again, setup.combiner(), &dealing).unwrap();
        assert_eq!(released.to_bytes().as_slice(), share.to_bytes().as_slice());

        // The stored record does not hold the share in the clear.
        let machine = &setup.machines[0];
        let record = machine.store.get(&name(&dealing.id())).unwrap().unwrap();
        let share = share.to_bytes();
        assert!(!record.windows(32).any(|window| share.ends_with(window)));

        // The storage moves to another machine, whose enclave cannot open it.
        let elsewhere = Member::new(
            setup.group.clone(),
            machine.identity.clone(),
            setup.combiner.identity.public_key(),
            Policy::new(),
            enclave(Arc::default()),
            machine.store.clone(),
        )
        .unwrap();
        assert_eq!(
            asker
                .ask(&elsewhere, setup.combiner(), &dealing)
                .unwrap_err(),
            FAILED
        );
    }

    #[test]
    fn only_a_member_of_the_group_can_be_one() {
        let setup = setup();
        let outsider = machine();
        let error = Member::new(
            setup.group.clone(),
            outsider.identity.clone(),
            setup.combiner.identity.public_key(),
            Policy::new(),
            outsider.keys.clone(),
            outsider.store.clone(),
        )
        .unwrap_err();
        assert!(matches!(error, Error::InvalidInput(_)));
    }

    #[test]
    fn a_member_serves_a_channel() {
        let setup = setup();
        let member = setup.member(1);
        let (dealing, shares) = setup.deal(b"key");
        let (mut near, mut far) = pair(Some(&setup.combiner.identity), &setup.machines[0].identity);
        std::thread::scope(|scope| {
            let serving = scope.spawn(|| member.serve(&mut far));
            let acceptance = setup
                .group
                .deliver_as(&mut near, &dealing, &shares[0], &[KIND_TAKE])
                .unwrap();
            assert_eq!(acceptance.party(), 1);
            let forget = [&[KIND_FORGET][..], &dealing.id()].concat();
            assert!(release::exchange(&mut near, &forget).unwrap().is_empty());
            drop(near);
            serving.join().unwrap().unwrap();
        });
        assert!(!member.holds(&dealing.id()).unwrap());
    }
}
