//! A member of a group, holding its share of each of the group's keys:
//! `SPEC.md`, sections 6, 9 and 11.
//!
//! A [`Member`] is the long-running side of a virtual enclave. It takes
//! shares from the group's combiner, keeps them sealed by this machine's
//! own enclave, and gives one back only to that combiner, and only when the
//! combiner's evidence meets the member's [`Policy`].
//!
//! It also remembers the latest version of each state its combiner keeps
//! ([`state`](crate::state)), so that the combiner can tell an old copy
//! of its own storage from the latest.
//!
//! A member knows its combiner by the evidence of the enclave it runs in
//! ([`Member::attested`]), by an identity key it was given
//! ([`Member::new`]), or both.
//!
//! A member that runs in an enclave of its own can show the combiner the
//! evidence for its identity key as well ([`Member::showing`]), so that
//! the combiner deals shares only to members that are what it requires.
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
//! # let (keys, store, group, measurement):
//! #     (Arc<dyn KeyEnclave>, Arc<dyn KeyStore>, Group, [u8; 48]) = todo!();
//! // This machine's own enclave holds the identity key and seals the shares.
//! let identity = Identity::from_key(keys.clone(), &KeyName::new("identity")?)?;
//! // The combiner is whatever hardware-protected enclave runs this code.
//! let policy = Policy::at_least(Level::Hardware).measurement(&measurement);
//!
//! let member = Member::attested(group, identity, policy, keys, store)?;
//! member.listen(&TcpListener::bind("0.0.0.0:7000")?);
//! # }
//! ```
//!
//! # Rules for using it
//!
//! - The group, and the combiner's identity key if there is one, come from
//!   somewhere this member trusts.
//! - The policy says what the combiner must be. A policy that asks for no
//!   level lets a combiner with no TEE have the shares; then the combiner's
//!   identity key is all that protects them.
//! - Known by evidence alone, the combiner is any machine that runs the
//!   named code in a good enough place, whoever operates it.
//!   [`Member::admit`] can narrow that, for example to one machine where
//!   the hardware says which it is.
//! - The address a connection comes from proves nothing. Use it to narrow
//!   who is answered, alongside the key or the evidence.
//! - Every request for a share says what it is for, and
//!   [`Member::approve`] sees it. That is the combiner's word: it is true
//!   if the combiner's code is what the policy names.
//! - A member gives its share for a key to move only to its own group or
//!   one it was told of ([`Member::moving_to`]). A member with the role
//!   [`Role::Recovery`] gives its share for nothing else.
//! - A member that shows evidence must keep its identity key inside the
//!   enclave that makes the evidence. The evidence is only as true as
//!   that.
//! - Anyone who can reach the listener can open connections. Limits on
//!   that are the network's and the application's.

use std::collections::BTreeSet;
use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use enclaveme_core::{
    Attestation, ComputeEnclave, Error, KeyEnclave, KeyName, KeyStore, Level, Result,
};
use enclaveme_verify::Policy;
use zeroize::Zeroizing;

use crate::approval::Approvers;
use crate::channel::{Caller, Channel, Identity};
use crate::group::Group;
use crate::purpose::{Operation, Role};
use crate::release::{
    Asking, Challenges, Check, KIND_CHALLENGE, KIND_RELEASE, Refusal, Request, approved, respond,
};
use crate::sharing::{Dealing, ID_LEN, MAX_CONTEXT_LEN, Share};
use crate::state::{VERSION_LEN, Version, Versions};
use crate::vouch;

/// Kinds of request only a group's member answers (6.2).
pub(crate) const KIND_TAKE: u8 = 3;
pub(crate) const KIND_FORGET: u8 = 4;
pub(crate) const KIND_VOUCH: u8 = 5;
pub(crate) const KIND_RECORD: u8 = 6;
pub(crate) const KIND_HELD: u8 = 7;
pub(crate) const KIND_CONTEXTS: u8 = 8;
pub(crate) const KIND_DEALINGS: u8 = 9;
pub(crate) const KIND_SHOW: u8 = 10;

/// How many bytes of contexts a member puts in one answer to `08` (12.3).
pub(crate) const CONTEXTS_PAGE: usize = 1 << 16;
/// The name a member keeps each share under starts with this.
const SHARE_PREFIX: &str = "share-";

const DONE: u8 = 0;
const MALFORMED: u8 = 1;
const EVIDENCE: u8 = 4;
const FAILED: u8 = 6;
const NOT_THE_COMBINER: u8 = 7;
const HOLDS_NEWER: u8 = 9;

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
    group_id: [u8; ID_LEN],
    number: u8,
    identity: Identity,
    /// The combiner's identity key, if the member knows it by one.
    combiner: Option<Vec<u8>>,
    /// Whether the combiner must vouch for its key with evidence.
    vouching: bool,
    policy: Policy,
    /// The application's check on the sender.
    admit: Option<Admit>,
    /// The application's check on each release.
    check: Option<Check>,
    /// What this member gives its share for.
    role: Role,
    /// Groups, besides its own, that its keys may be dealt to.
    moves: Vec<[u8; ID_LEN]>,
    keys: Arc<dyn KeyEnclave>,
    store: Arc<dyn KeyStore>,
    /// The compute enclave this member runs in, if it shows its evidence.
    tee: Option<Arc<dyn ComputeEnclave>>,
    challenges: Mutex<Challenges>,
    /// Held while a version of a state is taken, so that two are not
    /// compared with what is held at once.
    recording: Mutex<()>,
}

type Admit = Box<dyn Fn(&Caller) -> bool + Send + Sync>;

impl Member {
    /// The member of `group` with this `identity`, whose combiner is the
    /// holder of the `combiner` identity key.
    ///
    /// It takes shares from, and releases them to, that one alone, and
    /// releases only when the combiner's evidence meets `policy`. If the
    /// policy cannot be met without evidence, the combiner must also vouch
    /// for its identity key with such evidence before the member answers
    /// it at all. Shares are sealed with `keys`, this machine's own
    /// enclave, and kept in `store`.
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
        let vouching = policy.requires_evidence();
        let combiner = Some(combiner.to_vec());
        Self::build(group, identity, combiner, vouching, policy, keys, store)
    }

    /// The member of `group` with this `identity`, whose combiner is
    /// whatever enclave shows evidence that meets `policy`.
    ///
    /// The member needs no key of the combiner's: the combiner vouches for
    /// its own on every channel. So a combiner that starts again with new
    /// keys is still the combiner, and so is any other machine that runs
    /// the same code in as good a place.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if the identity is not one of the group's,
    /// or if the policy would let anyone be the combiner: it must ask for
    /// a level above none on both axes and name the code it accepts.
    pub fn attested(
        group: Group,
        identity: Identity,
        policy: Policy,
        keys: Arc<dyn KeyEnclave>,
        store: Arc<dyn KeyStore>,
    ) -> Result<Self> {
        let minimum = policy.minimum();
        if minimum.confidentiality == Level::None
            || minimum.integrity == Level::None
            || !policy.names_code()
        {
            return Err(Error::InvalidInput(
                "the policy must ask for a level above none and name the combiner's code",
            ));
        }
        Self::build(group, identity, None, true, policy, keys, store)
    }

    /// A member that knows its combiner by vouching alone, without the
    /// demand on the policy that makes vouching mean something. A test
    /// process has no evidence to give, so this is how tests reach the
    /// messages.
    #[cfg(test)]
    pub(crate) fn vouched_for_tests(
        group: Group,
        identity: Identity,
        policy: Policy,
        keys: Arc<dyn KeyEnclave>,
        store: Arc<dyn KeyStore>,
    ) -> Self {
        Self::build(group, identity, None, true, policy, keys, store).unwrap()
    }

    fn build(
        group: Group,
        identity: Identity,
        combiner: Option<Vec<u8>>,
        vouching: bool,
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
            group_id: group.id(),
            group,
            number,
            identity,
            combiner,
            vouching,
            policy,
            admit: None,
            check: None,
            role: Role::Full,
            moves: Vec::new(),
            keys,
            store,
            tee: None,
            challenges: Mutex::new(Challenges::new()),
            recording: Mutex::new(()),
        })
    }

    /// Adds the application's own check on whoever is asking. It runs on
    /// every request from a caller that has passed for the combiner, and
    /// the caller is answered only if it returns `true`.
    ///
    /// The check sees the caller's [identity key](Caller::key), the
    /// [address](Caller::address) its connection came from, and, if it
    /// vouched for itself, [what its evidence showed](Caller::evidence).
    /// So it can hold the combiner to one machine, or to one network:
    ///
    /// ```no_run
    /// # use enclaveme_mpc::member::Member;
    /// # let (member, chip): (Member, [u8; 64]) = todo!();
    /// let member = member.admit(move |caller| {
    ///     let machine = caller.evidence().and_then(|evidence| evidence.machine());
    ///     let near = caller.address().is_some_and(|from| from.ip().is_loopback());
    ///     machine == Some(&chip[..]) && near
    /// });
    /// ```
    ///
    /// It can only narrow who the combiner is. The key, the evidence or
    /// both still say who that is.
    pub fn admit(mut self, check: impl Fn(&Caller) -> bool + Send + Sync + 'static) -> Self {
        self.admit = Some(Box::new(check));
        self
    }

    /// Says what this member gives its share for (`SPEC.md`, 9.4). The
    /// default is [`Role::Full`]: anything.
    ///
    /// A member with [`Role::Recovery`] gives its share only for a key to
    /// be dealt again, a refresh or a reshare, and never for it to be
    /// used. Its share is one kept for when another is lost. A group needs
    /// as many full members as its threshold, or its keys cannot be used.
    ///
    /// A role is this member's own rule, kept by this member. It is not a
    /// property of the share: a member that does not keep to it is not
    /// stopped by anything here.
    #[must_use]
    pub fn role(mut self, role: Role) -> Self {
        self.role = role;
        self
    }

    /// Lets this member's keys be dealt to `group` as well as to its own.
    ///
    /// A member gives its share for a reshare only if the receiving group
    /// is one it knows. A member that stays was started with the new
    /// group, and needs nothing more. This is for a member that is left
    /// out of the new group and whose share is still needed to make the
    /// move.
    ///
    /// A backup (`SPEC.md`, section 10) is dealt the same way. The members
    /// of a group that is to have one are told of the backup's group, and
    /// the members of a backup are told of the group the keys are brought
    /// back to.
    #[must_use]
    pub fn moving_to(mut self, group: &Group) -> Self {
        self.moves.push(group.id());
        self
    }

    /// Adds the application's own check on each release. It runs after the
    /// combiner's evidence has met the policy and the member's role has
    /// allowed the request, and the share is released only if it returns
    /// `true`.
    ///
    /// [`Asking::purpose`] says what the share is wanted for: which
    /// operation, on what, and the note the application on the combiner's
    /// side sent with it. [`Asking::dealing`] says which key: the
    /// dealing's context names it. [`Asking::caller`] is the caller that
    /// [`admit`](Self::admit) sees.
    ///
    /// ```no_run
    /// # use enclaveme_mpc::member::Member;
    /// # use enclaveme_mpc::purpose::Operation;
    /// # let (member, expected): (Member, Vec<u8>) = todo!();
    /// // Sign only what this member has been shown, and nothing else.
    /// let member = member.approve(move |asking| {
    ///     let Some(purpose) = asking.purpose() else {
    ///         return false;
    ///     };
    ///     match purpose.operation() {
    ///         Operation::Sign => purpose.note() == expected && purpose.is_about(&expected),
    ///         Operation::DealAgain => true,
    ///         _ => false,
    ///     }
    /// });
    /// ```
    ///
    /// The purpose is what the combiner says it will do. It is the truth
    /// if the combiner's code tells it, which is what the policy names
    /// that code for.
    pub fn approve(mut self, check: impl Fn(&Asking<'_>) -> bool + Send + Sync + 'static) -> Self {
        self.check = Some(Box::new(check));
        self
    }

    /// Gives the share only for a use that enough of `approvers` signed
    /// (`SPEC.md`, section 13): the ready-made [`approve`](Self::approve).
    /// It replaces any check given before. An application that checks more
    /// calls [`Approvers::approve`] from its own check instead.
    ///
    /// Each approval is for this member's group, the key's context, the
    /// operation and its subject, on the terms the approvers signed. The
    /// combiner's application sends the terms and the approvals in the
    /// note ([`approval::note`](crate::approval::note)). Uses of approvals
    /// with a limit are counted in this member's store, unless the
    /// approvers were given another
    /// ([`Approvers::counting_in`]).
    pub fn approved_by(self, approvers: Approvers) -> Self {
        let group = self.group_id;
        let approvers = if approvers.counts() {
            approvers
        } else {
            approvers.counting_in(self.store.clone())
        };
        self.approve(move |asking| approvers.approve(&group, asking))
    }

    /// Has this member show the evidence of `tee`, the compute enclave it
    /// runs in, for its identity key whenever its combiner asks
    /// (`SPEC.md`, 7.4). The combiner can then deal shares only to
    /// members that are code and a place it accepts
    /// ([`Combiner::members_attested`](crate::combiner::Combiner::members_attested)).
    ///
    /// The identity key, and `keys`, must be held inside that enclave and
    /// nowhere else. The evidence says the key is there; it is the truth
    /// only if the code makes it so.
    ///
    /// A member without one still answers when asked, with no evidence:
    /// that passes only a combiner that requires nothing.
    #[must_use]
    pub fn showing(mut self, tee: Arc<dyn ComputeEnclave>) -> Self {
        self.tee = Some(tee);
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
                let Ok((stream, address)) = listener.accept() else {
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
                    let _ = self.connection(stream, address);
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
        })
    }

    fn connection(&self, stream: TcpStream, address: SocketAddr) -> Result<()> {
        let io = |error: std::io::Error| Error::Backend(Box::new(error));
        stream.set_read_timeout(Some(TIMEOUT)).map_err(io)?;
        stream.set_write_timeout(Some(TIMEOUT)).map_err(io)?;
        let mut channel = Channel::accept(stream, &self.identity)?;
        let caller = Caller::of(&channel).at(address);
        self.serve_caller(&mut channel, caller)
    }

    /// Answers the requests that arrive over `channel` until it ends.
    ///
    /// The address the connection came from is not known here.
    /// [`listen`](Self::listen) knows it; so does an application that
    /// accepts connections itself, which can make the [`Caller`] and call
    /// [`answer`](Self::answer) for each message.
    pub fn serve<S: Read + Write>(&self, channel: &mut Channel<S>) -> Result<()> {
        let caller = Caller::of(channel);
        self.serve_caller(channel, caller)
    }

    fn serve_caller<S: Read + Write>(
        &self,
        channel: &mut Channel<S>,
        mut caller: Caller,
    ) -> Result<()> {
        while let Some(request) = channel.receive()? {
            let answer = self.answer(&mut caller, &request);
            channel.send(&answer)?;
        }
        Ok(())
    }

    /// Answers one request from `caller`: `SPEC.md`, 6.2.
    ///
    /// [`serve`](Self::serve) does this for every message of a channel.
    /// Keep one [`Caller`] for each channel: it remembers what the other
    /// side vouched for itself with.
    pub fn answer(&self, caller: &mut Caller, request: &[u8]) -> Vec<u8> {
        // The sender rule. A caller that passes has proved a key.
        if self
            .combiner
            .as_deref()
            .is_some_and(|key| caller.key() != Some(key))
        {
            return vec![NOT_THE_COMBINER];
        }
        if let [KIND_VOUCH, attestation @ ..] = request {
            return vec![self.vouched(caller, attestation)];
        }
        let caller = &*caller;
        let sender = match caller.key() {
            Some(key) if caller.evidence().is_some() || !self.vouching => key,
            _ => return vec![NOT_THE_COMBINER],
        };
        if self.admit.as_ref().is_some_and(|admit| !admit(caller)) {
            return vec![NOT_THE_COMBINER];
        }

        let answer = match request {
            [KIND_CHALLENGE] => self
                .challenges()
                .issue()
                .map(|challenge| challenge.to_vec())
                .map_err(|_| FAILED),
            [KIND_RELEASE, request @ ..] => self.release(caller, request).map_err(|no| no.status()),
            [KIND_TAKE, delivery @ ..] => self.take(sender, delivery),
            [KIND_FORGET, dealing @ ..] => self.forget(dealing).map(|()| Vec::new()),
            [KIND_RECORD, version @ ..] => self.record(version).map(|()| Vec::new()),
            [KIND_HELD, state @ ..] => self.held(state),
            [KIND_CONTEXTS, after @ ..] => self.contexts(after),
            [KIND_DEALINGS, context @ ..] => self.dealings_with(context),
            [KIND_SHOW] => self.show(caller),
            _ => Err(MALFORMED),
        };
        match answer {
            Ok(body) => [&[DONE][..], &body].concat(),
            Err(status) => vec![status],
        }
    }

    /// 7.3, step 2: the status to answer a caller's evidence with.
    fn vouched(&self, caller: &mut Caller, attestation: &[u8]) -> u8 {
        let Ok(attestation) = Attestation::from_bytes(attestation) else {
            return MALFORMED;
        };
        match vouch::judge(&attestation, &self.policy, caller.key(), caller.binding()) {
            Ok(evidence) => {
                caller.vouched(evidence);
                DONE
            }
            Err(_) => EVIDENCE,
        }
    }

    /// 7.4, step 2: the statement for this member's identity key, made
    /// for the caller's channel.
    fn show(&self, caller: &Caller) -> core::result::Result<Vec<u8>, u8> {
        vouch::make(&self.identity, caller.binding(), self.tee.as_deref())
            .map(|statement| statement.to_bytes())
            .map_err(|_| FAILED)
    }

    fn challenges(&self) -> std::sync::MutexGuard<'_, Challenges> {
        // Nothing done under this lock can leave the list half changed.
        self.challenges
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// 2.3, step 3, for whichever dealing the request names.
    fn release(&self, caller: &Caller, request: &[u8]) -> core::result::Result<Vec<u8>, Refusal> {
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
            |asking| self.judge(asking),
            Some(caller),
        )
    }

    /// 9.4: whether this member gives its share for what is asked, and
    /// then whether the application approves.
    fn judge(&self, asking: &Asking<'_>) -> core::result::Result<(), Refusal> {
        let purpose = asking.purpose().ok_or(Refusal::Malformed)?;
        if !self.role.allows(purpose.operation()) {
            return Err(Refusal::Purpose);
        }
        let known = |group: &[u8; ID_LEN]| *group == self.group_id || self.moves.contains(group);
        if purpose.operation() == Operation::DealAgain && !known(purpose.subject()) {
            return Err(Refusal::Purpose);
        }
        approved(self.check.as_ref(), asking)
    }

    /// 5.3, steps 3 and 4, with the share kept before the answer is given.
    fn take(&self, sender: &[u8], delivery: &[u8]) -> core::result::Result<Vec<u8>, u8> {
        // The sender has passed for the combiner, which is the dealer.
        let (dealing, share) = self
            .group
            .consider(delivery, Some(sender), sender, self.number)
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

    /// The versions of its combiner's states that this member holds.
    fn versions(&self) -> Versions<'_> {
        Versions {
            store: &*self.store,
            group: &self.group_id,
        }
    }

    /// 11.2: takes a version of a state if it is newer than the one held.
    fn record(&self, request: &[u8]) -> core::result::Result<(), u8> {
        let (state, version) = request.split_first_chunk::<ID_LEN>().ok_or(MALFORMED)?;
        let version = Version::from_bytes(version).flatten().ok_or(MALFORMED)?;
        // Nothing done under this lock can leave a version half taken.
        let _one_at_a_time = self
            .recording
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match self.versions().take(state, &version) {
            Ok(true) => Ok(()),
            Ok(false) => Err(HOLDS_NEWER),
            Err(_) => Err(FAILED),
        }
    }

    /// 11.8: the version of a state this member holds, or number 0.
    fn held(&self, state: &[u8]) -> core::result::Result<Vec<u8>, u8> {
        let state: &[u8; ID_LEN] = state.try_into().map_err(|_| MALFORMED)?;
        match self.versions().held(state) {
            Ok(Some(version)) => Ok(version.to_bytes().to_vec()),
            Ok(None) => Ok(vec![0; VERSION_LEN]),
            Err(_) => Err(FAILED),
        }
    }

    /// Every dealing this member holds a share of, read from its store
    /// without unsealing anything.
    fn dealings(&self) -> Result<Vec<Dealing>> {
        let prefix = format!("_{SHARE_PREFIX}");
        let mut dealings = Vec::new();
        for stored in self.store.list()? {
            if !stored.as_str().starts_with(&prefix) {
                continue;
            }
            let Some(record) = self.store.get(&stored)? else {
                continue;
            };
            if let Some(dealing) = stored_dealing(&record)
                && name(&dealing.id()) == stored
            {
                dealings.push(dealing);
            }
        }
        Ok(dealings)
    }

    /// 12.3: the contexts of the dealings this member holds shares of, in
    /// order, from the one after `after`.
    fn contexts(&self, after: &[u8]) -> core::result::Result<Vec<u8>, u8> {
        let after = match after {
            [0] => None,
            [1, context @ ..] if context.len() <= MAX_CONTEXT_LEN => Some(context),
            _ => return Err(MALFORMED),
        };
        let contexts: BTreeSet<Vec<u8>> = self
            .dealings()
            .map_err(|_| FAILED)?
            .into_iter()
            .map(|dealing| dealing.context().to_vec())
            .filter(|context| after.is_none_or(|after| context.as_slice() > after))
            .collect();
        let mut answer = Vec::new();
        for context in contexts {
            if answer.len() + 1 + context.len() > CONTEXTS_PAGE {
                break;
            }
            answer.push(context.len() as u8);
            answer.extend_from_slice(&context);
        }
        Ok(answer)
    }

    /// 12.3: the dealings with this context that this member holds shares
    /// of.
    fn dealings_with(&self, context: &[u8]) -> core::result::Result<Vec<u8>, u8> {
        if context.len() > MAX_CONTEXT_LEN {
            return Err(MALFORMED);
        }
        let mut answer = Vec::new();
        for dealing in self.dealings().map_err(|_| FAILED)? {
            if dealing.context() != context {
                continue;
            }
            let bytes = dealing.to_bytes();
            let len = u16::try_from(bytes.len()).map_err(|_| FAILED)?;
            answer.extend_from_slice(&len.to_be_bytes());
            answer.extend_from_slice(&bytes);
        }
        Ok(answer)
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
            .field("role", &self.role)
            .field("group", &self.group)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

/// The dealing at the start of a stored share's record.
fn stored_dealing(record: &[u8]) -> Option<Dealing> {
    let [RECORD_VERSION, high, low, rest @ ..] = record else {
        return None;
    };
    let (dealing, _) = rest.split_at_checked(usize::from(u16::from_be_bytes([*high, *low])))?;
    Dealing::from_bytes(dealing).ok()
}

/// Where a member keeps its share of a dealing: a name of the library's own
/// made from the start of the dealing's id. The whole id is checked when
/// the record is read.
fn name(dealing: &[u8; ID_LEN]) -> KeyName {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut name = String::from(SHARE_PREFIX);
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

    use enclaveme_core::seeded::{SeedSource, SeededKeys, Use};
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

        fn replace(&self, name: &KeyName, record: &[u8]) -> Result<()> {
            match self.0.lock().unwrap().get_mut(name) {
                Some(held) => {
                    *held = record.to_vec();
                    Ok(())
                }
                None => Err(Error::KeyNotFound),
            }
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

        fn recover(&self, _context: &[u8], stored: &[u8], _wanted: Use<'_>) -> Result<Seed> {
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

    /// A compute enclave that cannot make evidence, as hardware that is
    /// busy or limited by its host cannot.
    pub(crate) struct Silent;

    impl ComputeEnclave for Silent {
        fn kind(&self) -> enclaveme_core::TeeKind {
            enclaveme_core::TeeKind::SevSnp
        }

        fn attest(&self, _report_data: &[u8]) -> Result<enclaveme_core::AttestationEvidence> {
            Err(Error::Unsupported {
                capability: "evidence, just now",
            })
        }

        fn derive_key(&self, _context: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
            Err(Error::Unsupported {
                capability: "derived keys",
            })
        }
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
    use enclaveme_core::seeded::Use;
    use enclaveme_core::{KemAlgorithm, SigAlgorithm, soft};

    use enclaveme_verify::Verified;

    use super::testing::{Machine, enclave, machine};
    use super::*;
    use crate::channel::BINDING_LEN;
    use crate::channel::testing::pair;
    use crate::purpose::Purpose;
    use crate::release;
    use crate::sharing::deal;

    const SECRET: [u8; 32] = [0x42; 32];

    impl Member {
        /// Answers one request as if it were the only one on its channel.
        fn answer_as(&self, sender: Option<&[u8]>, request: &[u8]) -> Vec<u8> {
            self.answer(&mut Caller::new(sender, [0; BINDING_LEN]), request)
        }
    }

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

        /// A member put together by hand: which key it expects of its
        /// combiner, if any, and whether the combiner has to vouch.
        fn member_built(&self, number: u8, key: bool, vouching: bool, policy: Policy) -> Member {
            let machine = &self.machines[usize::from(number) - 1];
            let combiner = key.then(|| self.combiner.identity.public_key().to_vec());
            Member::build(
                self.group.clone(),
                machine.identity.clone(),
                combiner,
                vouching,
                policy,
                machine.keys.clone(),
                machine.store.clone(),
            )
            .unwrap()
        }

        /// A caller on a channel of its own, as the combiner's machine.
        fn caller(&self, binding: u8) -> Caller {
            Caller::new(self.combiner(), [binding; BINDING_LEN])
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
            let answer = member.answer_as(self.combiner(), &self.delivery(&dealing, &share));
            assert_eq!(answer[0], DONE);
            (dealing, share)
        }
    }

    /// What a caller sends to vouch for `key` on the channel with this
    /// binding. A test process has no evidence to put in it.
    fn vouching(key: &[u8], binding: u8) -> Vec<u8> {
        let statement =
            Attestation::of_signing_key(SigAlgorithm::MlDsa87, key, &[binding; BINDING_LEN]);
        [&[KIND_VOUCH][..], &statement.to_bytes()].concat()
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
            self.ask_as(member, &mut Caller::new(sender, [0; BINDING_LEN]), dealing)
        }

        /// Asks `member` for its share of `dealing`, on `caller`'s channel,
        /// to seal something with.
        fn ask_as(
            &self,
            member: &Member,
            caller: &mut Caller,
            dealing: &Dealing,
        ) -> core::result::Result<Share, u8> {
            let purpose = Purpose::of(Use::Seal).unwrap().to_bytes().unwrap();
            self.ask_for(member, caller, dealing, &purpose)
        }

        /// Asks `member` for its share of `dealing` with this payload.
        fn ask_for(
            &self,
            member: &Member,
            caller: &mut Caller,
            dealing: &Dealing,
            payload: &[u8],
        ) -> core::result::Result<Share, u8> {
            let challenge = member.answer(caller, &[KIND_CHALLENGE]);
            let [DONE, challenge @ ..] = challenge.as_slice() else {
                return Err(challenge[0]);
            };
            let challenge: release::Challenge = challenge.try_into().unwrap();
            let attestation = Attestation::of_kem_key(
                KEM,
                &self.public_key,
                &release::binding(&challenge, dealing, payload),
            );
            let request = release::request(
                &challenge,
                dealing,
                payload,
                KEM,
                &self.public_key,
                &attestation,
            )
            .unwrap();
            let answer = member.answer(caller, &[&[KIND_RELEASE][..], &request].concat());
            let [DONE, response @ ..] = answer.as_slice() else {
                return Err(answer[0]);
            };
            let share = release::open(response, &challenge, dealing, payload, |ciphertext| {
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
        let answer = member.answer_as(setup.combiner(), &setup.delivery(&dealing, &shares[0]));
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
                assert_eq!(member.answer_as(sender, &request), [NOT_THE_COMBINER]);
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
    fn a_member_says_which_keys_and_dealings_it_holds() {
        let setup = setup();
        let member = setup.member(2);
        let (first, _) = setup.give(&member, b"b-key");
        let (second, _) = setup.give(&member, b"a-key");
        let (third, _) = setup.give(&member, b"b-key");
        let combiner = setup.combiner();

        // Which keys: their contexts, in order, each once.
        let contexts = member.answer_as(combiner, &[KIND_CONTEXTS, 0]);
        assert_eq!(contexts, b"\x00\x05a-key\x05b-key");
        let after = member.answer_as(combiner, &[&[KIND_CONTEXTS, 1][..], b"a-key"].concat());
        assert_eq!(after, b"\x00\x05b-key");
        let done = member.answer_as(combiner, &[&[KIND_CONTEXTS, 1][..], b"b-key"].concat());
        assert_eq!(done, [DONE]);

        // Which dealings of one key.
        let answer = member.answer_as(combiner, &[&[KIND_DEALINGS][..], b"b-key"].concat());
        let (&status, mut rest) = answer.split_first().unwrap();
        assert_eq!(status, DONE);
        let mut found = Vec::new();
        while let Some((len, after)) = rest.split_first_chunk::<2>() {
            let (dealing, after) = after.split_at(usize::from(u16::from_be_bytes(*len)));
            found.push(Dealing::from_bytes(dealing).unwrap().id());
            rest = after;
        }
        found.sort_unstable();
        let mut expected = vec![first.id(), third.id()];
        expected.sort_unstable();
        assert_eq!(found, expected);
        let one = member.answer_as(combiner, &[&[KIND_DEALINGS][..], b"a-key"].concat());
        assert_eq!(one[3..], second.to_bytes()[..]);
        assert_eq!(member.answer_as(combiner, &[KIND_DEALINGS]), [DONE]);

        // A forgotten share is not listed.
        member.answer_as(combiner, &[&[KIND_FORGET][..], &second.id()].concat());
        assert_eq!(
            member.answer_as(combiner, &[KIND_CONTEXTS, 0]),
            b"\x00\x05b-key"
        );

        // Malformed requests, and anyone but the combiner.
        for request in [
            vec![KIND_CONTEXTS],
            vec![KIND_CONTEXTS, 2],
            vec![KIND_DEALINGS; 257],
        ] {
            assert_eq!(member.answer_as(combiner, &request), [MALFORMED]);
        }
        let stranger = machine();
        for request in [vec![KIND_CONTEXTS, 0], vec![KIND_DEALINGS]] {
            assert_eq!(
                member.answer_as(Some(stranger.identity.public_key()), &request),
                [NOT_THE_COMBINER]
            );
        }
    }

    #[test]
    fn a_share_given_twice_is_accepted_twice_and_kept_once() {
        let setup = setup();
        let member = setup.member(1);
        let (dealing, shares) = setup.deal(b"key");
        let request = setup.delivery(&dealing, &shares[0]);
        assert_eq!(member.answer_as(setup.combiner(), &request)[0], DONE);
        assert_eq!(member.answer_as(setup.combiner(), &request)[0], DONE);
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
        assert_eq!(member.answer_as(setup.combiner(), &request), [4]);

        // Its own number, but of another dealing.
        let (_, other_shares) = setup.deal(b"key");
        let request = setup.delivery(&dealing, &other_shares[0]);
        assert_eq!(member.answer_as(setup.combiner(), &request), [4]);

        // For another group.
        let mut request = setup.delivery(&dealing, &shares[0]);
        request[2] ^= 1;
        assert_eq!(member.answer_as(setup.combiner(), &request), [3]);

        // A dealing with another threshold.
        let (wide, wide_shares) = deal(&SECRET, 3, 3, b"key").unwrap();
        let request = setup.delivery(&wide, &wide_shares[0]);
        assert_eq!(member.answer_as(setup.combiner(), &request), [3]);

        // Not a delivery at all.
        assert_eq!(member.answer_as(setup.combiner(), &[KIND_TAKE, 1, 2]), [1]);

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

        assert_eq!(member.answer_as(setup.combiner(), &forget), [DONE]);
        assert!(!member.holds(&dealing.id()).unwrap());
        assert!(member.holds(&kept.id()).unwrap());
        let asker = Asker::new();
        assert_eq!(
            asker.ask(&member, setup.combiner(), &dealing).unwrap_err(),
            3
        );

        // Forgetting what is not held is done already.
        assert_eq!(member.answer_as(setup.combiner(), &forget), [DONE]);
        // Not an id.
        assert_eq!(
            member.answer_as(setup.combiner(), &forget[..forget.len() - 1]),
            [MALFORMED]
        );
    }

    #[test]
    fn unknown_requests_are_malformed() {
        let setup = setup();
        let member = setup.member(1);
        for request in [&[][..], &[0], &[5], &[KIND_CHALLENGE, 0], &[KIND_RELEASE]] {
            assert_eq!(member.answer_as(setup.combiner(), request), [MALFORMED]);
        }
    }

    #[test]
    fn a_challenge_is_good_once() {
        let setup = setup();
        let member = setup.member(1);
        let (dealing, _) = setup.give(&member, b"key");
        let asker = Asker::new();

        let challenge = member.answer_as(setup.combiner(), &[KIND_CHALLENGE]);
        let challenge: release::Challenge = challenge[1..].try_into().unwrap();
        let purpose = Purpose::of(Use::Seal).unwrap().to_bytes().unwrap();
        let attestation = Attestation::of_kem_key(
            KEM,
            &asker.public_key,
            &release::binding(&challenge, &dealing, &purpose),
        );
        let request = release::request(
            &challenge,
            &dealing,
            &purpose,
            KEM,
            &asker.public_key,
            &attestation,
        )
        .unwrap();
        let request = [&[KIND_RELEASE][..], &request].concat();
        assert_eq!(member.answer_as(setup.combiner(), &request)[0], DONE);
        assert_eq!(member.answer_as(setup.combiner(), &request), [2]);
    }

    #[test]
    fn a_share_is_given_only_for_a_purpose() {
        let setup = setup();
        let member = setup.member(1);
        let (dealing, _) = setup.give(&member, b"key");
        let asker = Asker::new();
        let ask = |member: &Member, payload: &[u8]| {
            let mut caller = Caller::new(setup.combiner(), [0; BINDING_LEN]);
            asker
                .ask_for(member, &mut caller, &dealing, payload)
                .map(drop)
        };
        let purpose = |wanted| Purpose::of(wanted).unwrap().to_bytes().unwrap();

        // A request that does not say what the share is for is not one a
        // member answers, and nor is one for something it has not heard
        // of.
        assert_eq!(ask(&member, b""), Err(1));
        assert_eq!(ask(&member, b"restore"), Err(1));
        let mut unknown = purpose(Use::Seal);
        unknown[1] = 9;
        assert_eq!(ask(&member, &unknown), Err(1));
        for wanted in [
            Use::Sign(b"message"),
            Use::Decapsulate(b"ciphertext"),
            Use::Seal,
            Use::Unseal(b"blob"),
        ] {
            assert_eq!(ask(&member, &purpose(wanted)), Ok(()));
        }
    }

    #[test]
    fn a_key_is_dealt_again_only_to_a_group_the_member_knows() {
        let setup = setup();
        let member = setup.member(1);
        let (dealing, _) = setup.give(&member, b"key");
        let asker = Asker::new();
        let ask = |member: &Member, group: &Group| {
            let mut caller = Caller::new(setup.combiner(), [0; BINDING_LEN]);
            let purpose = Purpose::dealing_to(&group.id()).to_bytes().unwrap();
            asker
                .ask_for(member, &mut caller, &dealing, &purpose)
                .map(drop)
        };
        // Another group: the same machines, with all three needed.
        let keys: Vec<&[u8]> = (1..=3).map(|n| setup.group.member(n).unwrap()).collect();
        let other = Group::new(3, &keys).unwrap();

        // Its own group, for a refresh, and no other.
        assert_eq!(ask(&member, &setup.group), Ok(()));
        assert_eq!(ask(&member, &other), Err(8));
        // Unless it was told the keys may move there.
        let told = setup.member(1).moving_to(&other);
        assert_eq!(ask(&told, &setup.group), Ok(()));
        assert_eq!(ask(&told, &other), Ok(()));
    }

    #[test]
    fn a_recovery_member_gives_its_share_only_to_deal_again() {
        let setup = setup();
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = asked.clone();
        let member = setup.member(1).role(Role::Recovery).approve(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
            true
        });
        let (dealing, _) = setup.give(&member, b"key");
        let asker = Asker::new();
        let ask = |payload: Vec<u8>| {
            let mut caller = Caller::new(setup.combiner(), [0; BINDING_LEN]);
            asker
                .ask_for(&member, &mut caller, &dealing, &payload)
                .map(drop)
        };

        for wanted in [
            Use::Sign(b"message"),
            Use::Decapsulate(b"ciphertext"),
            Use::Seal,
            Use::Unseal(b"blob"),
        ] {
            assert_eq!(
                ask(Purpose::of(wanted).unwrap().to_bytes().unwrap()),
                Err(8)
            );
        }
        // The application is not asked about what the role rules out.
        assert_eq!(asked.load(Ordering::SeqCst), 0);

        let own = Purpose::dealing_to(&setup.group.id());
        assert_eq!(ask(own.to_bytes().unwrap()), Ok(()));
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        let elsewhere = Purpose::dealing_to(&[7; ID_LEN]);
        assert_eq!(ask(elsewhere.to_bytes().unwrap()), Err(8));
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn the_application_approves_each_use() {
        let setup = setup();
        // This member signs what it is shown, if it reads as a payment of
        // no more than 100, and does nothing else with the key.
        let member = setup.member(1).approve(|asking| {
            let Some(purpose) = asking.purpose() else {
                return false;
            };
            let amount = || {
                let text = core::str::from_utf8(purpose.note()).ok()?;
                text.strip_prefix("pay ")?.parse::<u32>().ok()
            };
            purpose.operation() == Operation::Sign
                && purpose.is_about(purpose.note())
                && amount().is_some_and(|amount| amount <= 100)
        });
        let (dealing, _) = setup.give(&member, b"key");
        let asker = Asker::new();
        let ask = |wanted: Use<'_>, note: &[u8]| {
            let mut caller = Caller::new(setup.combiner(), [0; BINDING_LEN]);
            let purpose = Purpose::of(wanted).unwrap().with_note(note);
            let payload = purpose.to_bytes().unwrap();
            asker
                .ask_for(&member, &mut caller, &dealing, &payload)
                .map(drop)
        };

        assert_eq!(ask(Use::Sign(b"pay 100"), b"pay 100"), Ok(()));
        assert_eq!(ask(Use::Sign(b"pay 101"), b"pay 101"), Err(5));
        // The note has to be the message that is signed.
        assert_eq!(ask(Use::Sign(b"pay 9000"), b"pay 90"), Err(5));
        assert_eq!(ask(Use::Sign(b"pay 100"), b""), Err(5));
        assert_eq!(ask(Use::Unseal(b"pay 100"), b"pay 100"), Err(5));
    }

    #[test]
    fn a_member_approved_by_people_needs_their_signatures() {
        use crate::approval::{self, Approval, Approver, Approvers, Terms};
        use sha2::Digest;

        let setup = setup();
        let seeds = [[1u8; 32], [2; 32], [3; 32]];
        let approvers: Vec<Approver> = seeds
            .iter()
            .map(|seed| {
                let key = soft::public_key(SigAlgorithm::MlDsa87.into(), seed).unwrap();
                Approver::new(SigAlgorithm::MlDsa87, &key).unwrap()
            })
            .collect();
        let member = setup.member(1).approved_by(
            Approvers::new(2, approvers.clone())
                .unwrap()
                .not_for(Operation::DealAgain),
        );
        let (dealing, _) = setup.give(&member, b"key");
        let group = setup.group.id();
        let terms = Terms::new().unwrap();
        let sign_on = |terms: &Terms, who: usize, group: &[u8; ID_LEN], message: &[u8]| {
            let digest: [u8; 64] = sha2::Sha512::digest(message).into();
            let statement =
                approval::statement(group, dealing.context(), Operation::Sign, &digest, terms);
            let signature = soft::sign(SigAlgorithm::MlDsa87, &seeds[who], &statement).unwrap();
            Approval::new(&approvers[who], &signature).unwrap()
        };
        let sign = |who, group, message| sign_on(&terms, who, group, message);
        let asker = Asker::new();
        let ask = |purpose: Purpose<'_>| {
            let mut caller = Caller::new(setup.combiner(), [0; BINDING_LEN]);
            let payload = purpose.to_bytes().unwrap();
            asker
                .ask_for(&member, &mut caller, &dealing, &payload)
                .map(drop)
        };
        let signing = |message: &'static [u8], note: Vec<u8>| {
            ask(Purpose::of(Use::Sign(message)).unwrap().with_note(&note))
        };

        let two = approval::note(&terms, &[sign(0, &group, b"m"), sign(2, &group, b"m")]).unwrap();
        assert_eq!(signing(b"m", two.clone()), Ok(()));
        assert_eq!(signing(b"n", two), Err(5));
        let one = approval::note(&terms, &[sign(1, &group, b"m")]).unwrap();
        assert_eq!(signing(b"m", one), Err(5));
        // Approvals for another group's member do not count here.
        let elsewhere = [9; ID_LEN];
        let theirs = approval::note(
            &terms,
            &[sign(0, &elsewhere, b"m"), sign(1, &elsewhere, b"m")],
        )
        .unwrap();
        assert_eq!(signing(b"m", theirs), Err(5));
        // An approval for one use is counted in the member's own store.
        let once = Terms::new().unwrap().uses(1).unwrap();
        let note = approval::note(
            &once,
            &[
                sign_on(&once, 0, &group, b"m"),
                sign_on(&once, 1, &group, b"m"),
            ],
        )
        .unwrap();
        let before = setup.machines[0].store.list().unwrap().len();
        assert_eq!(signing(b"m", note.clone()), Ok(()));
        assert_eq!(signing(b"m", note), Err(5));
        assert_eq!(setup.machines[0].store.list().unwrap().len(), before + 1);
        // A refresh needs nobody's.
        assert_eq!(ask(Purpose::dealing_to(&group)), Ok(()));
    }

    #[test]
    fn the_policy_and_the_check_still_decide() {
        let setup = setup();
        let asker = Asker::new();

        // A member whose policy a test process cannot meet: it has no
        // hardware evidence to show.
        let hardware = Policy::at_least(Level::Hardware).any_measurement();
        let strict = setup.member_built(1, true, false, hardware);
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
    fn a_check_on_the_caller_narrows_who_is_answered() {
        let setup = setup();
        let inside: SocketAddr = "10.0.0.7:4000".parse().unwrap();
        let outside: SocketAddr = "192.0.2.9:4000".parse().unwrap();
        let member = setup.member(1).admit(move |caller| {
            caller
                .address()
                .is_some_and(|from| from.ip() == inside.ip())
        });
        let (dealing, shares) = setup.deal(b"key");
        let delivery = setup.delivery(&dealing, &shares[0]);
        let forget = [&[KIND_FORGET][..], &dealing.id()].concat();

        // The combiner's key from somewhere else, or from nowhere the
        // member knows of, is not the combiner.
        for mut caller in [setup.caller(1).at(outside), setup.caller(2)] {
            for request in [&vec![KIND_CHALLENGE], &delivery, &forget] {
                assert_eq!(member.answer(&mut caller, request), [NOT_THE_COMBINER]);
            }
        }
        assert!(!member.holds(&dealing.id()).unwrap());

        let mut welcome = setup.caller(3).at(inside);
        assert_eq!(member.answer(&mut welcome, &delivery)[0], DONE);
        assert_eq!(member.answer(&mut welcome, &[KIND_CHALLENGE])[0], DONE);
        // From outside the share can be neither had nor wiped.
        let mut caller = setup.caller(4).at(outside);
        assert_eq!(member.answer(&mut caller, &forget), [NOT_THE_COMBINER]);
        assert!(member.holds(&dealing.id()).unwrap());

        // The right address does not stand in for the key.
        let stranger = machine();
        let stranger = Some(stranger.identity.public_key());
        let mut caller = Caller::new(stranger, [5; BINDING_LEN]).at(inside);
        assert_eq!(
            member.answer(&mut caller, &[KIND_CHALLENGE]),
            [NOT_THE_COMBINER]
        );
    }

    #[test]
    fn the_check_on_the_caller_sees_what_it_vouched_with() {
        let setup = setup();
        let key = setup.combiner.identity.public_key().to_vec();
        let expected = key.clone();
        let member = setup
            .member_built(1, false, true, Policy::new())
            .admit(move |caller| {
                // Asked only about a caller that has passed the rules
                // before it, so one that has vouched.
                let evidence = caller.evidence().unwrap();
                // A test process has no hardware to say anything of it.
                evidence.tee().is_none() && caller.key() == Some(&expected[..])
            });
        let mut caller = setup.caller(1);
        assert_eq!(
            member.answer(&mut caller, &[KIND_CHALLENGE]),
            [NOT_THE_COMBINER]
        );
        assert_eq!(member.answer(&mut caller, &vouching(&key, 1)), [DONE]);
        assert_eq!(member.answer(&mut caller, &[KIND_CHALLENGE])[0], DONE);

        // A member that wants one machine turns away a caller whose
        // evidence names none: its statement is accepted for what it is,
        // and then nothing it asks is answered.
        let chip = [0xC1; 64];
        let pinned = setup
            .member_built(2, false, true, Policy::new())
            .admit(move |caller| caller.evidence().and_then(Verified::machine) == Some(&chip[..]));
        let mut caller = setup.caller(2);
        assert_eq!(pinned.answer(&mut caller, &vouching(&key, 2)), [DONE]);
        assert_eq!(
            pinned.answer(&mut caller, &[KIND_CHALLENGE]),
            [NOT_THE_COMBINER]
        );
    }

    #[test]
    fn the_check_on_a_release_sees_the_caller() {
        let setup = setup();
        let home: SocketAddr = "10.0.0.7:4000".parse().unwrap();
        let member = setup.member(1).approve(move |asking| {
            // A member's requests all come over channels.
            let caller = asking.caller().unwrap();
            asking.dealing().context() != b"guarded" || caller.address() == Some(home)
        });
        let (guarded, _) = setup.give(&member, b"guarded");
        let (open, _) = setup.give(&member, b"open");
        let asker = Asker::new();

        let mut elsewhere = setup.caller(1);
        assert!(asker.ask_as(&member, &mut elsewhere, &open).is_ok());
        assert_eq!(
            asker.ask_as(&member, &mut elsewhere, &guarded).unwrap_err(),
            5
        );
        let mut at_home = setup.caller(2).at(home);
        assert!(asker.ask_as(&member, &mut at_home, &guarded).is_ok());
    }

    #[test]
    fn a_combiner_known_by_evidence_vouches_before_anything_else() {
        let setup = setup();
        let member = setup.member_built(1, false, true, Policy::new());
        let (dealing, shares) = setup.deal(b"key");
        let key = setup.combiner.identity.public_key();
        let mut caller = setup.caller(1);

        // Until it has vouched, it is nobody.
        for request in [
            vec![KIND_CHALLENGE],
            setup.delivery(&dealing, &shares[0]),
            [&[KIND_FORGET][..], &dealing.id()].concat(),
            vec![9],
        ] {
            assert_eq!(member.answer(&mut caller, &request), [NOT_THE_COMBINER]);
        }
        assert!(!member.holds(&dealing.id()).unwrap());

        // Then it is the combiner, on this channel.
        assert_eq!(member.answer(&mut caller, &vouching(key, 1)), [DONE]);
        let delivery = setup.delivery(&dealing, &shares[0]);
        assert_eq!(member.answer(&mut caller, &delivery)[0], DONE);
        assert_eq!(member.answer(&mut caller, &[KIND_CHALLENGE])[0], DONE);
        assert!(member.holds(&dealing.id()).unwrap());

        // On another channel it starts as nobody again.
        let mut elsewhere = setup.caller(2);
        assert_eq!(
            member.answer(&mut elsewhere, &[KIND_CHALLENGE]),
            [NOT_THE_COMBINER]
        );
    }

    #[test]
    fn a_combiner_known_by_evidence_can_be_any_machine() {
        let setup = setup();
        let member = setup.member_built(1, false, true, Policy::new());
        // A machine the member has never heard of.
        let stranger = machine();
        let key = stranger.identity.public_key();
        let mut caller = Caller::new(Some(key), [3; BINDING_LEN]);
        assert_eq!(member.answer(&mut caller, &vouching(key, 3)), [DONE]);
        assert_eq!(member.answer(&mut caller, &[KIND_CHALLENGE])[0], DONE);
    }

    #[test]
    fn evidence_for_another_channel_or_another_key_is_refused() {
        let setup = setup();
        let member = setup.member_built(1, false, true, Policy::new());
        let key = setup.combiner.identity.public_key();
        let other = setup.machines[1].identity.public_key();

        // Made for another channel.
        let mut caller = setup.caller(1);
        assert_eq!(member.answer(&mut caller, &vouching(key, 2)), [EVIDENCE]);
        // About a key the caller did not prove.
        assert_eq!(member.answer(&mut caller, &vouching(other, 1)), [EVIDENCE]);
        // Not an attestation.
        assert_eq!(member.answer(&mut caller, &[KIND_VOUCH, 1, 2]), [MALFORMED]);
        // None of that made it the combiner.
        assert_eq!(
            member.answer(&mut caller, &[KIND_CHALLENGE]),
            [NOT_THE_COMBINER]
        );

        // A caller that proved no key has none to vouch for.
        let mut anonymous = Caller::new(None, [1; BINDING_LEN]);
        assert_eq!(member.answer(&mut anonymous, &vouching(key, 1)), [EVIDENCE]);
        assert_eq!(
            member.answer(&mut anonymous, &[KIND_CHALLENGE]),
            [NOT_THE_COMBINER]
        );
    }

    #[test]
    fn a_member_shows_its_combiner_the_statement_for_its_own_key() {
        let setup = setup();
        let member = setup.member(1);
        let own = setup.machines[0].identity.public_key();

        let mut caller = setup.caller(4);
        let answer = member.answer(&mut caller, &[KIND_SHOW]);
        assert_eq!(answer[0], DONE);
        let statement = Attestation::from_bytes(&answer[1..]).unwrap();
        // About this member's key, for this channel. A test process has
        // no evidence to put in it.
        vouch::judge(&statement, &Policy::new(), Some(own), &[4; BINDING_LEN]).unwrap();
        assert!(statement.evidence.is_none());
        assert!(vouch::judge(&statement, &Policy::new(), Some(own), &[5; BINDING_LEN]).is_err());

        // A request with anything after the kind is not this one.
        assert_eq!(member.answer(&mut caller, &[KIND_SHOW, 0]), [MALFORMED]);

        // A member whose enclave cannot make evidence says so.
        let silent = setup.member(2).showing(Arc::new(testing::Silent));
        assert_eq!(silent.answer(&mut setup.caller(4), &[KIND_SHOW]), [FAILED]);
    }

    #[test]
    fn a_member_shows_nothing_to_a_stranger() {
        let setup = setup();
        // Evidence can say which machine a member is on, and hardware
        // makes it slowly. Only the combiner is shown it.
        let member = setup.member(1).showing(Arc::new(testing::Silent));
        let stranger = machine();
        let mut caller = Caller::new(Some(stranger.identity.public_key()), [4; BINDING_LEN]);
        assert_eq!(member.answer(&mut caller, &[KIND_SHOW]), [NOT_THE_COMBINER]);

        let attested = setup.member_built(2, false, true, Policy::new());
        let mut caller = setup.caller(4);
        assert_eq!(
            attested.answer(&mut caller, &[KIND_SHOW]),
            [NOT_THE_COMBINER]
        );
        let key = setup.combiner.identity.public_key();
        assert_eq!(attested.answer(&mut caller, &vouching(key, 4)), [DONE]);
        assert_eq!(attested.answer(&mut caller, &[KIND_SHOW])[0], DONE);
    }

    #[test]
    fn a_member_can_ask_for_the_key_and_the_evidence() {
        let setup = setup();
        let member = setup.member_built(1, true, true, Policy::new());
        let key = setup.combiner.identity.public_key();

        // The right evidence from a machine with another key.
        let stranger = machine();
        let strange = stranger.identity.public_key();
        let mut caller = Caller::new(Some(strange), [1; BINDING_LEN]);
        assert_eq!(
            member.answer(&mut caller, &vouching(strange, 1)),
            [NOT_THE_COMBINER]
        );

        // The right key without the evidence.
        let mut caller = setup.caller(1);
        assert_eq!(
            member.answer(&mut caller, &[KIND_CHALLENGE]),
            [NOT_THE_COMBINER]
        );
        // Both.
        assert_eq!(member.answer(&mut caller, &vouching(key, 1)), [DONE]);
        assert_eq!(member.answer(&mut caller, &[KIND_CHALLENGE])[0], DONE);
    }

    #[test]
    fn a_policy_that_needs_evidence_makes_the_combiner_vouch() {
        let setup = setup();
        let key = setup.combiner.identity.public_key();
        let (dealing, shares) = setup.deal(b"key");
        for policy in [
            Policy::at_least(Level::Hardware).any_measurement(),
            Policy::new().integrity(Level::Operator).any_measurement(),
            Policy::new().measurement(&[7; 48]),
        ] {
            // The member is given the combiner's key, and that is not
            // enough: this process has no evidence that meets the policy.
            let member = setup.member_with(1, policy);
            let mut caller = setup.caller(1);
            let delivery = setup.delivery(&dealing, &shares[0]);
            assert_eq!(member.answer(&mut caller, &delivery), [NOT_THE_COMBINER]);
            assert_eq!(member.answer(&mut caller, &vouching(key, 1)), [EVIDENCE]);
            assert_eq!(member.answer(&mut caller, &delivery), [NOT_THE_COMBINER]);
        }
        assert!(!setup.member(1).holds(&dealing.id()).unwrap());

        // A policy that asks for nothing is the group's way of allowing a
        // combiner with no TEE: the key alone will do.
        let member = setup.member_with(1, Policy::new().any_measurement());
        let delivery = setup.delivery(&dealing, &shares[0]);
        assert_eq!(member.answer(&mut setup.caller(1), &delivery)[0], DONE);
    }

    #[test]
    fn a_member_without_a_key_needs_a_policy_worth_passing() {
        let setup = setup();
        let machine = &setup.machines[0];
        let attested = |policy: Policy| {
            Member::attested(
                setup.group.clone(),
                machine.identity.clone(),
                policy,
                machine.keys.clone(),
                machine.store.clone(),
            )
        };
        let code = [7; 48];
        for anyone_passes in [
            Policy::new(),
            Policy::new().measurement(&code),
            Policy::at_least(Level::Hardware),
            Policy::at_least(Level::Hardware).any_measurement(),
            Policy::new().integrity(Level::Hardware).measurement(&code),
            Policy::new()
                .confidentiality(Level::Hardware)
                .measurement(&code),
        ] {
            assert!(matches!(
                attested(anyone_passes),
                Err(Error::InvalidInput(_))
            ));
        }
        let member = attested(Policy::at_least(Level::Operator).measurement(&code)).unwrap();

        // It knows no key, and this process cannot meet its policy.
        let key = setup.combiner.identity.public_key();
        let mut caller = setup.caller(1);
        assert_eq!(member.answer(&mut caller, &vouching(key, 1)), [EVIDENCE]);
        assert_eq!(
            member.answer(&mut caller, &[KIND_CHALLENGE]),
            [NOT_THE_COMBINER]
        );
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

    #[test]
    fn a_member_remembers_the_latest_version_of_a_state() {
        let setup = setup();
        let member = setup.member(1);
        let state = crate::state::id(b"attempts");
        let record = |number: u64, digest: u8| {
            let version = Version::new(number, [digest; 64]).unwrap();
            let request = [&[KIND_RECORD][..], &state, &version.to_bytes()].concat();
            member.answer_as(setup.combiner(), &request)
        };
        let held = || member.answer_as(setup.combiner(), &[&[KIND_HELD][..], &state].concat());

        // Nothing yet: number 0.
        assert_eq!(held(), [&[DONE][..], &[0; VERSION_LEN]].concat());
        assert_eq!(record(1, 1), [DONE]);
        assert_eq!(record(1, 1), [DONE]);
        assert_eq!(record(1, 2), [HOLDS_NEWER]);
        assert_eq!(record(3, 3), [DONE]);
        assert_eq!(record(2, 2), [HOLDS_NEWER]);
        let version = Version::new(3, [3; 64]).unwrap();
        assert_eq!(held(), [&[DONE][..], &version.to_bytes()].concat());

        // What cannot be read: number 0, and anything of another length.
        let zero = [&[KIND_RECORD][..], &state, &[0; VERSION_LEN]].concat();
        let short = [&[KIND_RECORD][..], &state, &version.to_bytes()[1..]].concat();
        let long = [&[KIND_HELD][..], &state, &[0]].concat();
        for request in [&zero, &short, &long, &vec![KIND_RECORD], &vec![KIND_HELD]] {
            assert_eq!(member.answer_as(setup.combiner(), request), [MALFORMED]);
        }

        // Only the combiner is answered, to either request.
        let stranger = machine();
        let stranger = Some(stranger.identity.public_key());
        let request = [&[KIND_RECORD][..], &state, &version.to_bytes()].concat();
        assert_eq!(member.answer_as(stranger, &request), [NOT_THE_COMBINER]);
        let request = [&[KIND_HELD][..], &state].concat();
        assert_eq!(member.answer_as(stranger, &request), [NOT_THE_COMBINER]);

        // The same machine, started again, has not forgotten.
        let again = setup.member(1);
        let request = [&[KIND_HELD][..], &state].concat();
        assert_eq!(
            again.answer_as(setup.combiner(), &request),
            [&[DONE][..], &version.to_bytes()].concat()
        );
    }
}
