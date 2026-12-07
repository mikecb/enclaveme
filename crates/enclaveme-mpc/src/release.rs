//! Releasing a share to an attested enclave: `SPEC.md`, section 2.
//!
//! A [`Party`] holds one share of a [`Dealing`]. It gives the share up only
//! to an enclave whose evidence meets the party's [`Policy`], and only if
//! the application's own check approves the request. The share is encrypted
//! to a key the same evidence vouches for, so nothing in between can read
//! it. The messages are plain bytes and need no secure channel.
//!
//! This [`Party`] holds a single share and answers anyone who shows the
//! right evidence. A machine that holds a share of each of a group's keys,
//! for the group's combiner alone, is a
//! [`Member`](crate::member::Member).
//!
//! Over a [`Channel`] the two sides are one call each: the party calls
//! [`Party::serve`] and the enclave calls [`ask`]. The channel adds that
//! the enclave knows which party answered, and that the request cannot be
//! read on the way.
//!
//! The party's side:
//!
//! ```
//! # use enclaveme_mpc::sharing::deal;
//! use enclaveme_core::Level;
//! use enclaveme_mpc::release::Party;
//! use enclaveme_verify::Policy;
//!
//! # fn main() -> enclaveme_core::Result<()> {
//! # let (dealing, mut shares) = deal(&[7; 32], 2, 3, b"")?;
//! # let (share, measurement) = (shares.remove(0), [0u8; 48]);
//! // Who may have the share: a hardware-protected enclave running this code.
//! let policy = Policy::at_least(Level::Hardware).measurement(&measurement);
//! let mut party = Party::new(dealing, share, policy)?
//!     // And only for requests the application approves.
//!     .approve(|asking| asking.payload() == b"nightly restore");
//!
//! let challenge = party.challenge()?; // send to whoever is asking
//! # let request = [];
//! match party.release(&request) {
//!     Ok(response) => { /* send it back */ }
//!     Err(refusal) => eprintln!("refused: {refusal}"),
//! }
//! # Ok(())
//! # }
//! ```
//!
//! The enclave's side, with `enclaveme` for its key and its evidence:
//!
//! ```ignore
//! let binding = release::binding(&challenge, &dealing, payload);
//! let attested = enclave.at_least(Level::Hardware)?.nonce(&binding).kem_key("release")?;
//! let request = release::request(
//!     &challenge, &dealing, payload,
//!     attested.output.algorithm(), attested.output.as_bytes(), &attested.attestation,
//! )?;
//! // ... send the request, receive the response ...
//! let key = enclave.kem_key("release")?;
//! let share = release::open(&response, &challenge, &dealing, payload, |ciphertext| {
//!     key.decapsulate(ciphertext)
//! })?;
//! // With enough shares: dealing.combine(&shares)?
//! ```
//!
//! # Rules for using it
//!
//! - The enclave must get the dealing from somewhere it trusts, such as its
//!   own measured image. Shares are accepted because they check against the
//!   dealing, not because of who sent them.
//! - The party's policy must name the code it accepts and a level above
//!   [`Level::None`](enclaveme_core::Level::None). Otherwise anyone can ask.
//! - The payload is authenticated but not secret, unless it travels over a
//!   channel.

use std::collections::VecDeque;
use std::fmt;
use std::io::{Read, Write};
use std::time::{Duration, Instant};

use enclaveme_core::blob::SealedBlob;
use enclaveme_core::{
    Algorithm, Attestation, Error, KemAlgorithm, Provider, Result, SharedSecret, soft,
};
use enclaveme_verify::{Policy, Rejection, Verified, verify};
use sha2::{Digest, Sha512};

use crate::channel::{Caller, Channel};
use crate::purpose::Purpose;
use crate::sharing::{Dealing, ID_LEN, Share};

/// Length of a challenge, in bytes.
pub const CHALLENGE_LEN: usize = 32;
/// Length of a binding, in bytes.
pub const BINDING_LEN: usize = 64;
/// The longest payload a request can carry, in bytes.
pub const MAX_PAYLOAD_LEN: usize = u16::MAX as usize;

/// What a party hands out before it will look at a request.
pub type Challenge = [u8; CHALLENGE_LEN];

const VERSION: u8 = 1;
const REQUEST_LABEL: &[u8] = b"enclaveme/v1/release/request";
/// Kinds of request a party answers over a channel (4.2).
pub(crate) const KIND_CHALLENGE: u8 = 1;
pub(crate) const KIND_RELEASE: u8 = 2;
/// How many challenges a party remembers. Beyond this the oldest is dropped.
const MAX_CHALLENGES: usize = 64;
const CHALLENGE_LIFETIME: Duration = Duration::from_secs(300);

/// Ties one request together: the party's challenge, the dealing asked
/// for, and the payload.
///
/// The enclave puts this in its attestation as the nonce, so the hardware's
/// evidence covers the whole request.
pub fn binding(challenge: &Challenge, dealing: &Dealing, payload: &[u8]) -> [u8; BINDING_LEN] {
    binding_for(challenge, &dealing.id(), payload)
}

fn binding_for(
    challenge: &Challenge,
    dealing_id: &[u8; ID_LEN],
    payload: &[u8],
) -> [u8; BINDING_LEN] {
    let mut hash = Sha512::new();
    hash.update(REQUEST_LABEL);
    hash.update(challenge);
    hash.update(dealing_id);
    hash.update(payload);
    hash.finalize().into()
}

/// Builds the request an enclave sends to a party.
///
/// `attestation` must be the enclave's attestation of the KEM key
/// (`algorithm`, `public_key`), made with [`binding`] as its nonce.
///
/// # Errors
///
/// [`Error::InvalidInput`] if the payload or the public key is too long.
pub fn request(
    challenge: &Challenge,
    dealing: &Dealing,
    payload: &[u8],
    algorithm: KemAlgorithm,
    public_key: &[u8],
    attestation: &Attestation,
) -> Result<Vec<u8>> {
    let payload_len =
        u16::try_from(payload.len()).map_err(|_| Error::InvalidInput("the payload is too long"))?;
    let key_len = u16::try_from(public_key.len())
        .map_err(|_| Error::InvalidInput("the public key is too long"))?;
    let mut out = vec![VERSION];
    out.extend_from_slice(challenge);
    out.extend_from_slice(&dealing.id());
    out.extend_from_slice(&Algorithm::Kem(algorithm).id().to_be_bytes());
    out.extend_from_slice(&key_len.to_be_bytes());
    out.extend_from_slice(public_key);
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&attestation.to_bytes());
    Ok(out)
}

/// Opens a party's response inside the enclave and checks the share in it.
///
/// `challenge`, `dealing` and `payload` are the ones the request was built
/// from. `decapsulate` turns the KEM ciphertext into the shared secret with
/// the private half of the attested key.
///
/// # Errors
///
/// - [`Error::InvalidInput`] if the response cannot be read.
/// - [`Error::UnsealFailed`] if it was not made for this request and key.
/// - [`Error::ShareRejected`] if the share in it does not belong to the
///   dealing.
pub fn open(
    response: &[u8],
    challenge: &Challenge,
    dealing: &Dealing,
    payload: &[u8],
    decapsulate: impl FnOnce(&[u8]) -> Result<SharedSecret>,
) -> Result<Share> {
    const MALFORMED: Error = Error::InvalidInput("malformed response");
    let mut reader = Reader(response);
    match reader.byte() {
        Some(VERSION) => {}
        Some(_) => return Err(Error::InvalidInput("unknown response version")),
        None => return Err(MALFORMED),
    }
    let ciphertext = reader.prefixed().ok_or(MALFORMED)?;
    let blob = SealedBlob::decode(reader.0).map_err(|_| MALFORMED)?;

    let secret = decapsulate(ciphertext)?;
    let binding = binding(challenge, dealing, payload);
    let share = soft::unseal(secret.as_bytes(), &blob, &binding)?;
    let share = Share::from_bytes(&share)?;
    dealing.check(&share)?;
    Ok(share)
}

/// What a party's application check is shown before a share is released.
pub struct Asking<'a> {
    evidence: &'a Verified,
    payload: &'a [u8],
    dealing: &'a Dealing,
    caller: Option<&'a Caller>,
}

impl Asking<'_> {
    /// What the enclave's evidence showed: its levels, its kind and the
    /// measurement of its code. It has already met the party's policy.
    pub fn evidence(&self) -> &Verified {
        self.evidence
    }

    /// The request's payload, exactly as the enclave's code chose it.
    pub fn payload(&self) -> &[u8] {
        self.payload
    }

    /// What the share is wanted for, when the request is a combiner's to
    /// a member of its group: the operation, what it is done on, and the
    /// application's note (`SPEC.md`, section 9). It is the payload, read.
    ///
    /// A [`Member`](crate::member::Member) has already refused a request
    /// whose payload is not a purpose or that its role does not allow, so
    /// its check always finds one. `None` from a [`Party`] whose
    /// application puts something else in the payload.
    pub fn purpose(&self) -> Option<Purpose<'_>> {
        Purpose::from_bytes(self.payload)
    }

    /// The dealing whose share is asked for. Its
    /// [`context`](Dealing::context) says what the secret is.
    pub fn dealing(&self) -> &Dealing {
        self.dealing
    }

    /// What is known of whoever sent the request, if it came over a
    /// channel: the identity key it proved, the address its connection
    /// came from, and what it vouched for itself with. `None` for a
    /// request that was handed over some other way.
    ///
    /// [`evidence`](Self::evidence) is what this request showed. A
    /// caller's own evidence is what it showed when it opened the channel.
    pub fn caller(&self) -> Option<&Caller> {
        self.caller
    }
}

pub(crate) type Check = Box<dyn Fn(&Asking<'_>) -> bool + Send + Sync>;

/// The challenges a party has given out and not yet seen used.
pub(crate) struct Challenges {
    issued: VecDeque<(Challenge, Instant)>,
    lifetime: Duration,
}

impl Challenges {
    pub(crate) fn new() -> Self {
        Challenges {
            issued: VecDeque::new(),
            lifetime: CHALLENGE_LIFETIME,
        }
    }

    /// A fresh challenge, remembered until it is used or too old.
    pub(crate) fn issue(&mut self) -> Result<Challenge> {
        let challenge = *soft::random::<CHALLENGE_LEN>()?;
        if self.issued.len() == MAX_CHALLENGES {
            self.issued.pop_front();
        }
        self.issued.push_back((challenge, Instant::now()));
        Ok(challenge)
    }

    /// Uses up `challenge`. Whether it was one of these and still good.
    pub(crate) fn redeem(&mut self, challenge: &Challenge) -> bool {
        let Some(position) = self.issued.iter().position(|(known, _)| known == challenge) else {
            return false;
        };
        let (_, issued) = self
            .issued
            .remove(position)
            .expect("the position was just found");
        issued.elapsed() < self.lifetime
    }
}

/// The party's checks of 2.3, step 3, from the evidence on, and the
/// response that carries `share` if they all hold.
pub(crate) fn respond(
    request: &Request<'_>,
    dealing: &Dealing,
    share: &Share,
    policy: &Policy,
    judge: impl FnOnce(&Asking<'_>) -> core::result::Result<(), Refusal>,
    caller: Option<&Caller>,
) -> core::result::Result<Vec<u8>, Refusal> {
    let binding = binding_for(request.challenge, request.dealing_id, request.payload);
    let policy = policy.clone().nonce(&binding);
    let verified = verify(&request.attestation, &policy).map_err(Refusal::Evidence)?;
    verified
        .kem_key(request.algorithm, request.public_key)
        .map_err(Refusal::Evidence)?;

    let asking = Asking {
        evidence: &verified,
        payload: request.payload,
        dealing,
        caller,
    };
    judge(&asking)?;

    let (ciphertext, secret) =
        soft::encapsulate(request.algorithm, request.public_key).map_err(|_| Refusal::Malformed)?;
    let ciphertext_len = u16::try_from(ciphertext.len()).map_err(|_| Refusal::Malformed)?;
    let blob = soft::seal(
        secret.as_bytes(),
        Provider::VirtualEnclave,
        &[],
        share.to_bytes().as_slice(),
        &binding,
    )
    .map_err(Refusal::Failed)?;

    let mut response = vec![VERSION];
    response.extend_from_slice(&ciphertext_len.to_be_bytes());
    response.extend_from_slice(&ciphertext);
    response.extend_from_slice(&blob);
    Ok(response)
}

/// One holder of a share, deciding who may have it.
pub struct Party {
    dealing: Dealing,
    share: Share,
    policy: Policy,
    check: Option<Check>,
    challenges: Challenges,
}

impl Party {
    /// A party holding `share` of `dealing`, which releases it only to an
    /// enclave whose evidence meets `policy`.
    ///
    /// The policy should name the code that may have the share
    /// ([`Policy::measurement`]) and a level above none. Any nonce set on
    /// it is replaced for each request.
    ///
    /// # Errors
    ///
    /// [`Error::ShareRejected`] if the share does not belong to the dealing.
    pub fn new(dealing: Dealing, share: Share, policy: Policy) -> Result<Self> {
        dealing.check(&share)?;
        Ok(Self {
            dealing,
            share,
            policy,
            check: None,
            challenges: Challenges::new(),
        })
    }

    /// Adds the application's own check. It runs after the evidence has met
    /// the policy, and the share is released only if it returns `true`.
    ///
    /// This is where an application decides who may ask for what: tokens,
    /// approvals, limits. This crate evaluates none of that itself.
    pub fn approve(mut self, check: impl Fn(&Asking<'_>) -> bool + Send + Sync + 'static) -> Self {
        self.check = Some(Box::new(check));
        self
    }

    /// Sets how long a challenge stays good. The default is five minutes.
    pub fn challenge_lifetime(mut self, lifetime: Duration) -> Self {
        self.challenges.lifetime = lifetime;
        self
    }

    /// The dealing this party holds a share of.
    pub fn dealing(&self) -> &Dealing {
        &self.dealing
    }

    /// A fresh challenge for whoever wants to make a request. It is good
    /// for one request.
    ///
    /// # Errors
    ///
    /// Only if the system's random source fails.
    pub fn challenge(&mut self) -> Result<Challenge> {
        self.challenges.issue()
    }

    /// Decides on a request and, if everything holds, returns the response
    /// that carries this party's share to the enclave that asked.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] saying which check failed. Nothing about the share is
    /// in it, so it can be sent back as it is.
    pub fn release(&mut self, request: &[u8]) -> core::result::Result<Vec<u8>, Refusal> {
        self.release_to(None, request)
    }

    fn release_to(
        &mut self,
        caller: Option<&Caller>,
        request: &[u8],
    ) -> core::result::Result<Vec<u8>, Refusal> {
        let request = Request::read(request).ok_or(Refusal::Malformed)?;

        if !self.challenges.redeem(request.challenge) {
            return Err(Refusal::Challenge);
        }
        if *request.dealing_id != self.dealing.id() {
            return Err(Refusal::Dealing);
        }
        respond(
            &request,
            &self.dealing,
            &self.share,
            &self.policy,
            |asking| approved(self.check.as_ref(), asking),
            caller,
        )
    }
}

/// The application's check, if there is one, on a request that has passed
/// everything else.
pub(crate) fn approved(
    check: Option<&Check>,
    asking: &Asking<'_>,
) -> core::result::Result<(), Refusal> {
    match check {
        Some(check) if !check(asking) => Err(Refusal::NotApproved),
        _ => Ok(()),
    }
}

impl Party {
    /// Answers one request that arrived over a channel: `SPEC.md`, 4.2.
    ///
    /// [`serve`](Self::serve) does this for every message of one channel.
    /// A party that talks to several at once calls this itself, for each
    /// message as it arrives.
    pub fn answer(&mut self, request: &[u8]) -> Vec<u8> {
        self.answer_to(None, request)
    }

    fn answer_to(&mut self, caller: Option<&Caller>, request: &[u8]) -> Vec<u8> {
        let answer = match request {
            [KIND_CHALLENGE] => self
                .challenge()
                .map(|challenge| challenge.to_vec())
                .map_err(Refusal::Failed),
            [KIND_RELEASE, request @ ..] => self.release_to(caller, request),
            _ => Err(Refusal::Malformed),
        };
        match answer {
            Ok(body) => [&[0][..], &body].concat(),
            Err(refusal) => vec![refusal.status()],
        }
    }

    /// Answers the requests that arrive over `channel` until it ends.
    ///
    /// The channel only carries the requests. Who may have the share is
    /// decided exactly as in [`release`](Self::release), on evidence, so it
    /// does not matter whether the other side proved an identity. If it
    /// did, the application's check can see which ([`Asking::caller`]).
    pub fn serve<S: Read + Write>(&mut self, channel: &mut Channel<S>) -> Result<()> {
        let caller = Caller::of(channel);
        while let Some(request) = channel.receive()? {
            channel.send(&self.answer_to(Some(&caller), &request))?;
        }
        Ok(())
    }
}

/// Asks the party at the other end of `channel` for its share of
/// `dealing`: `SPEC.md`, section 4.
///
/// Open the channel to the party's identity key first; then the share that
/// comes back is known to be from that party. `attest` is given the
/// request's binding and returns a KEM key of this enclave's with an
/// attestation of it whose nonce is that binding. `decapsulate` opens what
/// the party encapsulates to that key.
///
/// Fails with [`Error::Refused`] if the party refuses, and with
/// [`Error::ShareRejected`] if what it sends does not check against the
/// dealing.
///
/// With `enclaveme`:
///
/// ```ignore
/// let key = enclave.kem_key("release")?;
/// let place = enclave.at_least(Level::Hardware)?;
/// let share = release::ask(
///     &mut channel, &dealing, payload,
///     |binding| {
///         let attested = place.nonce(binding).kem_key("release")?;
///         Ok((attested.output.algorithm(), attested.output.as_bytes().to_vec(), attested.attestation))
///     },
///     |ciphertext| key.decapsulate(ciphertext),
/// )?;
/// ```
pub fn ask<S: Read + Write>(
    channel: &mut Channel<S>,
    dealing: &Dealing,
    payload: &[u8],
    attest: impl FnOnce(&[u8; BINDING_LEN]) -> Result<(KemAlgorithm, Vec<u8>, Attestation)>,
    decapsulate: impl FnOnce(&[u8]) -> Result<SharedSecret>,
) -> Result<Share> {
    let challenge = exchange(channel, &[KIND_CHALLENGE])?;
    let challenge: Challenge = challenge
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidInput("malformed challenge"))?;

    let (algorithm, public_key, attestation) = attest(&binding(&challenge, dealing, payload))?;
    let request = request(
        &challenge,
        dealing,
        payload,
        algorithm,
        &public_key,
        &attestation,
    )?;
    let response = exchange(channel, &[&[KIND_RELEASE][..], &request].concat())?;
    open(&response, &challenge, dealing, payload, decapsulate)
}

/// What a party's refusal to record a version of a state reads as
/// (`SPEC.md`, 11.8, status `09`).
pub(crate) const HOLDS_NEWER: &str = "it holds a newer version of that state";

/// Sends one request and returns the body of the answer, or the party's
/// refusal.
pub(crate) fn exchange<S: Read + Write>(
    channel: &mut Channel<S>,
    request: &[u8],
) -> Result<Vec<u8>> {
    channel.send(request)?;
    let answer = channel.receive()?.ok_or(Error::InvalidInput(
        "the channel ended before the party answered",
    ))?;
    let reason = match answer.split_first() {
        Some((0, body)) => return Ok(body.to_vec()),
        Some((1, [])) => "it could not read the request",
        Some((2, [])) => "the challenge is unknown, used or too old",
        Some((3, [])) => "it holds no share of that dealing",
        Some((4, [])) => "the evidence does not meet its policy",
        Some((5, [])) => "its application did not approve the request",
        Some((6, [])) => "it could not complete the release",
        Some((7, [])) => "it does not answer this sender",
        Some((8, [])) => "it does not give its share for this purpose",
        Some((9, [])) => HOLDS_NEWER,
        _ => "for a reason this version does not know",
    };
    Err(Error::Refused { reason })
}

impl fmt::Debug for Party {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Party")
            .field("party", &self.share.party())
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

/// Why a party did not release its share.
#[derive(Debug)]
#[non_exhaustive]
pub enum Refusal {
    /// The request cannot be read, or its key cannot be used.
    Malformed,
    /// The challenge is not one this party gave out, was used before, or
    /// is too old.
    Challenge,
    /// The request is for a dealing this party holds no share of.
    Dealing,
    /// The enclave's evidence does not meet the party's policy.
    Evidence(Rejection),
    /// The application's check did not approve the request.
    NotApproved,
    /// The party itself failed, for example its random source.
    Failed(Error),
    /// The party does not give its share for what the request says it is
    /// wanted for: its role rules it out, or the key would move to a group
    /// the party does not know (`SPEC.md`, 9.4).
    Purpose,
}

impl Refusal {
    /// The status a party answers with over a channel (4.2).
    pub(crate) fn status(&self) -> u8 {
        match self {
            Refusal::Malformed => 1,
            Refusal::Challenge => 2,
            Refusal::Dealing => 3,
            Refusal::Evidence(_) => 4,
            Refusal::NotApproved => 5,
            Refusal::Failed(_) => 6,
            Refusal::Purpose => 8,
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Malformed => f.write_str("the request is malformed"),
            Refusal::Challenge => f.write_str("the challenge is unknown, used or too old"),
            Refusal::Dealing => f.write_str("the request is for another dealing"),
            Refusal::Evidence(rejection) => write!(f, "the evidence was not accepted: {rejection}"),
            Refusal::NotApproved => f.write_str("the request was not approved"),
            Refusal::Failed(error) => write!(f, "the party failed: {error}"),
            Refusal::Purpose => f.write_str("the share is not given for this purpose"),
        }
    }
}

impl std::error::Error for Refusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Refusal::Evidence(rejection) => Some(rejection),
            Refusal::Failed(error) => Some(error),
            _ => None,
        }
    }
}

/// A request as the party reads it.
pub(crate) struct Request<'a> {
    pub(crate) challenge: &'a Challenge,
    pub(crate) dealing_id: &'a [u8; ID_LEN],
    algorithm: KemAlgorithm,
    public_key: &'a [u8],
    payload: &'a [u8],
    attestation: Attestation,
}

impl<'a> Request<'a> {
    pub(crate) fn read(bytes: &'a [u8]) -> Option<Self> {
        let mut reader = Reader(bytes);
        if reader.byte()? != VERSION {
            return None;
        }
        let challenge = reader.array()?;
        let dealing_id = reader.array()?;
        let Algorithm::Kem(algorithm) = Algorithm::from_id(u16::from_be_bytes(*reader.array()?))?
        else {
            return None;
        };
        let public_key = reader.prefixed()?;
        let payload = reader.prefixed()?;
        let attestation = Attestation::from_bytes(reader.0).ok()?;
        Some(Self {
            challenge,
            dealing_id,
            algorithm,
            public_key,
            payload,
            attestation,
        })
    }
}

/// Takes fields off the front of a message.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn array<const N: usize>(&mut self) -> Option<&'a [u8; N]> {
        let (head, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(head)
    }

    fn byte(&mut self) -> Option<u8> {
        self.array::<1>().map(|byte| byte[0])
    }

    /// A field with its length in two bytes before it.
    fn prefixed(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(u16::from_be_bytes(*self.array()?));
        let (head, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(head)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use enclaveme_core::Level;

    use super::*;
    use crate::channel::testing::{End, identity, pair};
    use crate::sharing::deal;

    const SECRET: [u8; 32] = [0x42; 32];

    /// Stands in for the enclave: a KEM key and attestations of it. A test
    /// process has no hardware evidence to give, so its level is none; the
    /// messages are the same in a TEE.
    struct Enclave {
        algorithm: KemAlgorithm,
        seed: soft::Seed,
        public_key: Vec<u8>,
    }

    impl Enclave {
        fn new(algorithm: KemAlgorithm) -> Self {
            let seed = soft::random_seed().unwrap();
            let public_key = soft::public_key(algorithm.into(), &seed).unwrap();
            Self {
                algorithm,
                seed,
                public_key,
            }
        }

        fn request(&self, challenge: &Challenge, dealing: &Dealing, payload: &[u8]) -> Vec<u8> {
            let attestation = Attestation::of_kem_key(
                self.algorithm,
                &self.public_key,
                &binding(challenge, dealing, payload),
            );
            request(
                challenge,
                dealing,
                payload,
                self.algorithm,
                &self.public_key,
                &attestation,
            )
            .unwrap()
        }

        fn open(
            &self,
            response: &[u8],
            challenge: &Challenge,
            dealing: &Dealing,
            payload: &[u8],
        ) -> Result<Share> {
            open(response, challenge, dealing, payload, |ciphertext| {
                soft::decapsulate(self.algorithm, &self.seed, ciphertext)
            })
        }
    }

    fn parties(threshold: u8, count: u8) -> (Dealing, Vec<Party>) {
        let (dealing, shares) = deal(&SECRET, threshold, count, b"release tests").unwrap();
        let parties = shares
            .into_iter()
            .map(|share| Party::new(dealing.clone(), share, Policy::new()).unwrap())
            .collect();
        (dealing, parties)
    }

    #[test]
    fn an_enclave_collects_shares_and_recovers_the_secret() {
        let (dealing, mut parties) = parties(2, 3);
        let enclave = Enclave::new(KemAlgorithm::HybridP384MlKem1024);

        let mut shares = Vec::new();
        for party in [0, 2] {
            let challenge = parties[party].challenge().unwrap();
            let request = enclave.request(&challenge, &dealing, b"restore");
            let response = parties[party].release(&request).unwrap();
            shares.push(
                enclave
                    .open(&response, &challenge, &dealing, b"restore")
                    .unwrap(),
            );
        }
        assert_eq!(shares[0].party(), 1);
        assert_eq!(shares[1].party(), 3);
        assert_eq!(*dealing.combine(&shares).unwrap(), SECRET);
    }

    impl Enclave {
        fn ask(
            &self,
            channel: &mut Channel<End>,
            dealing: &Dealing,
            payload: &[u8],
        ) -> Result<Share> {
            ask(
                channel,
                dealing,
                payload,
                |binding| {
                    let attestation =
                        Attestation::of_kem_key(self.algorithm, &self.public_key, binding);
                    Ok((self.algorithm, self.public_key.clone(), attestation))
                },
                |ciphertext| soft::decapsulate(self.algorithm, &self.seed, ciphertext),
            )
        }
    }

    /// Runs `enclave` against `party` serving at the other end of a
    /// channel, until the enclave hangs up.
    fn over_a_channel<T>(party: &mut Party, enclave: impl FnOnce(&mut Channel<End>) -> T) -> T {
        let (mut near, mut far) = pair(None, &identity());
        std::thread::scope(|scope| {
            let serving = scope.spawn(|| party.serve(&mut far));
            let outcome = enclave(&mut near);
            drop(near);
            serving.join().unwrap().unwrap();
            outcome
        })
    }

    #[test]
    fn an_enclave_asks_parties_over_channels() {
        let (dealing, mut parties) = parties(2, 3);
        let enclave = Enclave::new(KemAlgorithm::HybridP384MlKem1024);

        let shares: Vec<Share> = parties
            .iter_mut()
            .skip(1)
            .map(|party| {
                over_a_channel(party, |channel| {
                    enclave.ask(channel, &dealing, b"restore").unwrap()
                })
            })
            .collect();
        assert_eq!(shares[0].party(), 2);
        assert_eq!(shares[1].party(), 3);
        assert_eq!(*dealing.combine(&shares).unwrap(), SECRET);
    }

    #[test]
    fn a_refusal_reaches_the_enclave_and_the_channel_goes_on() {
        let (dealing, mut shares) = deal(&SECRET, 2, 3, b"").unwrap();
        let mut party = Party::new(dealing.clone(), shares.remove(0), Policy::new())
            .unwrap()
            .approve(|asking| asking.payload() == b"allowed");
        let enclave = Enclave::new(KemAlgorithm::MlKem1024);
        let (other, _) = deal(&SECRET, 2, 3, b"another dealing").unwrap();

        over_a_channel(&mut party, |channel| {
            let refused = enclave.ask(channel, &dealing, b"something else");
            assert!(
                matches!(refused, Err(Error::Refused { reason }) if reason.contains("approve"))
            );
            let refused = enclave.ask(channel, &other, b"allowed");
            assert!(
                matches!(refused, Err(Error::Refused { reason }) if reason.contains("dealing"))
            );
            let share = enclave.ask(channel, &dealing, b"allowed").unwrap();
            assert_eq!(share.party(), 1);
        });
    }

    #[test]
    fn each_refusal_has_its_status() {
        let enclave = Enclave::new(KemAlgorithm::MlKem768);
        let (dealing, mut shares) = deal(&SECRET, 2, 3, b"").unwrap();
        let (other, _) = deal(&SECRET, 2, 3, b"another dealing").unwrap();
        let mut party = Party::new(dealing.clone(), shares.remove(0), Policy::new())
            .unwrap()
            .approve(|asking| asking.payload() != b"forbidden");
        let asking = |party: &mut Party, dealing: &Dealing, payload: &[u8]| {
            let challenge = party.answer(&[KIND_CHALLENGE]);
            assert_eq!((challenge[0], challenge.len()), (0, 1 + CHALLENGE_LEN));
            let challenge: Challenge = challenge[1..].try_into().unwrap();
            [
                &[KIND_RELEASE][..],
                &enclave.request(&challenge, dealing, payload),
            ]
            .concat()
        };

        // Could not be read: nothing, an unknown kind, a challenge request
        // with something after it, a release request with nothing in it.
        for request in [&[][..], &[9], &[KIND_CHALLENGE, 0], &[KIND_RELEASE]] {
            assert_eq!(party.answer(request), [1]);
        }
        // A good request is answered once; its challenge is then spent.
        let request = asking(&mut party, &dealing, b"");
        let answer = party.answer(&request);
        assert_eq!(answer[0], 0);
        assert!(answer.len() > 1);
        assert_eq!(party.answer(&request), [2]);
        // Another dealing.
        let request = asking(&mut party, &other, b"");
        assert_eq!(party.answer(&request), [3]);
        // The application says no.
        let request = asking(&mut party, &dealing, b"forbidden");
        assert_eq!(party.answer(&request), [5]);
        // Evidence that does not meet the policy.
        let policy = Policy::at_least(Level::Hardware).any_measurement();
        let mut party = Party::new(dealing.clone(), shares.remove(0), policy).unwrap();
        let request = asking(&mut party, &dealing, b"");
        assert_eq!(party.answer(&request), [4]);
    }

    #[test]
    fn a_party_that_hangs_up_or_talks_nonsense_gives_no_share() {
        let enclave = Enclave::new(KemAlgorithm::MlKem768);
        let (dealing, _) = deal(&SECRET, 2, 3, b"").unwrap();

        let (mut near, far) = pair(None, &identity());
        drop(far);
        assert!(enclave.ask(&mut near, &dealing, b"").is_err());

        // A status this version does not know, an empty answer, and a
        // challenge of the wrong length.
        for answer in [&[7][..], &[], &[0, 1, 2, 3]] {
            let (mut near, mut far) = pair(None, &identity());
            far.send(answer).unwrap();
            assert!(enclave.ask(&mut near, &dealing, b"").is_err());
        }
    }

    #[test]
    fn every_kem_works() {
        for algorithm in [
            KemAlgorithm::MlKem1024,
            KemAlgorithm::MlKem768,
            KemAlgorithm::HybridP384MlKem1024,
            KemAlgorithm::HybridP256MlKem768,
            KemAlgorithm::HybridX25519MlKem768,
        ] {
            let (dealing, mut parties) = parties(2, 2);
            let enclave = Enclave::new(algorithm);
            let challenge = parties[0].challenge().unwrap();
            let response = parties[0]
                .release(&enclave.request(&challenge, &dealing, b""))
                .unwrap();
            let share = enclave.open(&response, &challenge, &dealing, b"").unwrap();
            assert_eq!(share.party(), 1, "{algorithm:?}");
        }
    }

    #[test]
    fn a_place_below_the_policy_is_refused() {
        // A process with no evidence, asking parties that want a
        // hardware-protected enclave: one for particular code, one for any.
        let enclave = Enclave::new(KemAlgorithm::HybridP384MlKem1024);
        let (dealing, mut shares) = deal(&SECRET, 2, 3, b"").unwrap();

        let policy = Policy::at_least(Level::Hardware).measurement(&[0x11; 48]);
        let mut party = Party::new(dealing.clone(), shares.remove(0), policy).unwrap();
        let challenge = party.challenge().unwrap();
        let refusal = party.release(&enclave.request(&challenge, &dealing, b""));
        assert!(matches!(
            refusal,
            Err(Refusal::Evidence(Rejection::Measurement))
        ));

        let policy = Policy::at_least(Level::Hardware).any_measurement();
        let mut party = Party::new(dealing.clone(), shares.remove(0), policy).unwrap();
        let challenge = party.challenge().unwrap();
        let refusal = party.release(&enclave.request(&challenge, &dealing, b""));
        assert!(matches!(
            refusal,
            Err(Refusal::Evidence(Rejection::Level { .. }))
        ));
    }

    #[test]
    fn a_challenge_is_good_once() {
        let (dealing, mut parties) = parties(2, 3);
        let party = &mut parties[0];
        let enclave = Enclave::new(KemAlgorithm::MlKem768);

        let challenge = party.challenge().unwrap();
        let request = enclave.request(&challenge, &dealing, b"");
        party.release(&request).unwrap();
        assert!(matches!(party.release(&request), Err(Refusal::Challenge)));
    }

    #[test]
    fn a_challenge_from_elsewhere_is_refused() {
        let (dealing, mut parties) = parties(2, 3);
        let enclave = Enclave::new(KemAlgorithm::MlKem768);

        // One the party never gave out, and one another party gave out.
        let invented = enclave.request(&[7; CHALLENGE_LEN], &dealing, b"");
        assert!(matches!(
            parties[0].release(&invented),
            Err(Refusal::Challenge)
        ));
        let other = parties[1].challenge().unwrap();
        let request = enclave.request(&other, &dealing, b"");
        assert!(matches!(
            parties[0].release(&request),
            Err(Refusal::Challenge)
        ));
        // It is still good where it came from.
        parties[1].release(&request).unwrap();
    }

    #[test]
    fn an_old_challenge_is_refused() {
        let (dealing, mut shares) = deal(&SECRET, 2, 3, b"").unwrap();
        let mut party = Party::new(dealing.clone(), shares.remove(0), Policy::new())
            .unwrap()
            .challenge_lifetime(Duration::ZERO);
        let enclave = Enclave::new(KemAlgorithm::MlKem768);

        let challenge = party.challenge().unwrap();
        let request = enclave.request(&challenge, &dealing, b"");
        assert!(matches!(party.release(&request), Err(Refusal::Challenge)));
    }

    #[test]
    fn only_so_many_challenges_are_remembered() {
        let (dealing, mut parties) = parties(2, 3);
        let party = &mut parties[0];
        let enclave = Enclave::new(KemAlgorithm::MlKem768);

        let first = party.challenge().unwrap();
        let second = party.challenge().unwrap();
        for _ in 0..MAX_CHALLENGES - 1 {
            party.challenge().unwrap();
        }
        // The first has been pushed out; the second is the oldest left.
        let request = enclave.request(&first, &dealing, b"");
        assert!(matches!(party.release(&request), Err(Refusal::Challenge)));
        party
            .release(&enclave.request(&second, &dealing, b""))
            .unwrap();
    }

    #[test]
    fn a_request_for_another_dealing_is_refused() {
        let (_, mut parties) = parties(2, 3);
        let (other, _) = deal(&SECRET, 2, 3, b"another").unwrap();
        let enclave = Enclave::new(KemAlgorithm::MlKem768);

        let challenge = parties[0].challenge().unwrap();
        let request = enclave.request(&challenge, &other, b"");
        assert!(matches!(
            parties[0].release(&request),
            Err(Refusal::Dealing)
        ));
    }

    /// Where the payload sits in a request for a key of this length.
    fn payload_start(enclave: &Enclave) -> usize {
        1 + CHALLENGE_LEN + ID_LEN + 2 + 2 + enclave.public_key.len() + 2
    }

    #[test]
    fn a_payload_changed_on_the_way_is_refused() {
        let (dealing, mut parties) = parties(2, 3);
        let enclave = Enclave::new(KemAlgorithm::MlKem768);

        let challenge = parties[0].challenge().unwrap();
        let mut request = enclave.request(&challenge, &dealing, b"read record 17");
        let position = payload_start(&enclave) + 12;
        assert_eq!(&request[position..position + 2], b"17");
        request[position + 1] = b'8';
        assert!(matches!(
            parties[0].release(&request),
            Err(Refusal::Evidence(Rejection::Nonce))
        ));
    }

    #[test]
    fn a_key_swapped_on_the_way_is_refused() {
        let (dealing, mut parties) = parties(2, 3);
        let enclave = Enclave::new(KemAlgorithm::MlKem768);
        let thief = Enclave::new(KemAlgorithm::MlKem768);

        // The enclave's attestation, with someone else's key beside it.
        let challenge = parties[0].challenge().unwrap();
        let attestation = Attestation::of_kem_key(
            enclave.algorithm,
            &enclave.public_key,
            &binding(&challenge, &dealing, b""),
        );
        let swapped = request(
            &challenge,
            &dealing,
            b"",
            thief.algorithm,
            &thief.public_key,
            &attestation,
        )
        .unwrap();
        assert!(matches!(
            parties[0].release(&swapped),
            Err(Refusal::Evidence(Rejection::Mismatch))
        ));
    }

    #[test]
    fn the_application_decides() {
        let (dealing, mut shares) = deal(&SECRET, 2, 3, b"").unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let mut party = Party::new(dealing.clone(), shares.remove(0), Policy::new())
            .unwrap()
            .approve(move |asking| {
                counter.fetch_add(1, Ordering::Relaxed);
                assert_eq!(asking.evidence().confidentiality(), Level::None);
                asking.payload() == b"allowed"
            });
        let enclave = Enclave::new(KemAlgorithm::MlKem768);

        let challenge = party.challenge().unwrap();
        let refusal = party.release(&enclave.request(&challenge, &dealing, b"other"));
        assert!(matches!(refusal, Err(Refusal::NotApproved)));

        let challenge = party.challenge().unwrap();
        party
            .release(&enclave.request(&challenge, &dealing, b"allowed"))
            .unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        // A request that fails before the check never reaches it.
        let stale = enclave.request(&challenge, &dealing, b"allowed");
        assert!(matches!(party.release(&stale), Err(Refusal::Challenge)));
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn the_application_sees_who_asked() {
        let (dealing, mut shares) = deal(&SECRET, 2, 3, b"").unwrap();
        let known = identity();
        let key = known.public_key().to_vec();
        let mut party = Party::new(dealing.clone(), shares.remove(0), Policy::new())
            .unwrap()
            .approve(move |asking| asking.caller().and_then(Caller::key) == Some(&key[..]));
        let enclave = Enclave::new(KemAlgorithm::MlKem768);

        // Over a channel, the key the enclave proved in opening it.
        for (initiator, welcome) in [(Some(&known), true), (None, false)] {
            let (mut near, mut far) = pair(initiator, &identity());
            std::thread::scope(|scope| {
                let serving = scope.spawn(|| party.serve(&mut far));
                let outcome = enclave.ask(&mut near, &dealing, b"");
                assert_eq!(outcome.is_ok(), welcome);
                drop(near);
                serving.join().unwrap().unwrap();
            });
        }

        // Handed over some other way, a request has no caller.
        let challenge = party.challenge().unwrap();
        let refusal = party.release(&enclave.request(&challenge, &dealing, b""));
        assert!(matches!(refusal, Err(Refusal::NotApproved)));
    }

    #[test]
    fn a_response_opens_only_for_its_request_and_key() {
        let (dealing, mut parties) = parties(2, 3);
        let enclave = Enclave::new(KemAlgorithm::MlKem768);
        let other = Enclave::new(KemAlgorithm::MlKem768);

        let challenge = parties[0].challenge().unwrap();
        let response = parties[0]
            .release(&enclave.request(&challenge, &dealing, b"this"))
            .unwrap();

        let opened = |enclave: &Enclave, challenge: &Challenge, payload: &[u8]| {
            enclave.open(&response, challenge, &dealing, payload)
        };
        assert!(matches!(
            opened(&enclave, &challenge, b"that"),
            Err(Error::UnsealFailed)
        ));
        assert!(matches!(
            opened(&enclave, &[0; CHALLENGE_LEN], b"this"),
            Err(Error::UnsealFailed)
        ));
        assert!(matches!(
            opened(&other, &challenge, b"this"),
            Err(Error::UnsealFailed)
        ));
        opened(&enclave, &challenge, b"this").unwrap();
    }

    #[test]
    fn a_changed_response_is_refused() {
        let (dealing, mut parties) = parties(2, 3);
        let enclave = Enclave::new(KemAlgorithm::MlKem768);
        let challenge = parties[0].challenge().unwrap();
        let response = parties[0]
            .release(&enclave.request(&challenge, &dealing, b""))
            .unwrap();

        for position in [3, response.len() / 2, response.len() - 1] {
            let mut changed = response.clone();
            changed[position] ^= 1;
            assert!(
                enclave.open(&changed, &challenge, &dealing, b"").is_err(),
                "{position}"
            );
        }
        for length in 0..response.len() {
            assert!(
                enclave
                    .open(&response[..length], &challenge, &dealing, b"")
                    .is_err(),
                "{length}"
            );
        }
        let mut version = response.clone();
        version[0] = 2;
        assert!(matches!(
            enclave.open(&version, &challenge, &dealing, b""),
            Err(Error::InvalidInput("unknown response version"))
        ));
    }

    #[test]
    fn a_share_of_another_dealing_is_caught_on_opening() {
        // A party that answers with a share of a different dealing of the
        // same secret. It can seal anything it likes under the right
        // binding; the check against the dealing is what catches it.
        let (dealing, _) = parties(2, 3);
        let (_, foreign) = deal(&SECRET, 2, 3, b"release tests").unwrap();
        let enclave = Enclave::new(KemAlgorithm::MlKem768);
        let challenge = [9; CHALLENGE_LEN];

        let (ciphertext, secret) =
            soft::encapsulate(enclave.algorithm, &enclave.public_key).unwrap();
        let blob = soft::seal(
            secret.as_bytes(),
            Provider::VirtualEnclave,
            &[],
            foreign[1].to_bytes().as_slice(),
            &binding(&challenge, &dealing, b""),
        )
        .unwrap();
        let mut response = vec![VERSION];
        response.extend_from_slice(&u16::try_from(ciphertext.len()).unwrap().to_be_bytes());
        response.extend_from_slice(&ciphertext);
        response.extend_from_slice(&blob);

        assert!(matches!(
            enclave.open(&response, &challenge, &dealing, b""),
            Err(Error::ShareRejected { party: 2 })
        ));
    }

    #[test]
    fn a_malformed_request_is_refused() {
        let (dealing, mut parties) = parties(2, 3);
        let party = &mut parties[0];
        let enclave = Enclave::new(KemAlgorithm::MlKem768);
        let challenge = party.challenge().unwrap();
        let good = enclave.request(&challenge, &dealing, b"payload");

        for length in 0..good.len() {
            assert!(
                matches!(party.release(&good[..length]), Err(Refusal::Malformed)),
                "{length}"
            );
        }
        let mut longer = good.clone();
        longer.push(0);
        assert!(matches!(party.release(&longer), Err(Refusal::Malformed)));

        let mut version = good.clone();
        version[0] = 2;
        assert!(matches!(party.release(&version), Err(Refusal::Malformed)));

        // A signature algorithm, and one that does not exist, where the
        // KEM should be named.
        let algorithm = 1 + CHALLENGE_LEN + ID_LEN;
        for id in [0x0101u16, 0xffff] {
            let mut wrong = good.clone();
            wrong[algorithm..algorithm + 2].copy_from_slice(&id.to_be_bytes());
            assert!(matches!(party.release(&wrong), Err(Refusal::Malformed)));
        }

        // None of that used the challenge up.
        party.release(&good).unwrap();
    }

    #[test]
    fn a_key_that_cannot_be_used_is_refused() {
        // An attestation of bytes that are not a key of the named kind.
        let (dealing, mut parties) = parties(2, 3);
        let challenge = parties[0].challenge().unwrap();
        let attestation = Attestation::of_kem_key(
            KemAlgorithm::MlKem768,
            b"not a key",
            &binding(&challenge, &dealing, b""),
        );
        let bad = request(
            &challenge,
            &dealing,
            b"",
            KemAlgorithm::MlKem768,
            b"not a key",
            &attestation,
        )
        .unwrap();
        assert!(matches!(parties[0].release(&bad), Err(Refusal::Malformed)));
    }

    #[test]
    fn a_party_needs_its_own_share() {
        let (dealing, _) = deal(&SECRET, 2, 3, b"").unwrap();
        let (_, mut foreign) = deal(&SECRET, 2, 3, b"").unwrap();
        assert!(matches!(
            Party::new(dealing, foreign.remove(0), Policy::new()),
            Err(Error::ShareRejected { party: 1 })
        ));
    }

    #[test]
    fn oversized_fields_are_refused() {
        let (dealing, _) = deal(&SECRET, 2, 3, b"").unwrap();
        let attestation = Attestation::of_kem_key(KemAlgorithm::MlKem768, b"", b"");
        let build = |payload: &[u8], key: &[u8]| {
            request(
                &[0; CHALLENGE_LEN],
                &dealing,
                payload,
                KemAlgorithm::MlKem768,
                key,
                &attestation,
            )
        };
        assert!(build(&vec![0; MAX_PAYLOAD_LEN], b"").is_ok());
        assert!(matches!(
            build(&vec![0; MAX_PAYLOAD_LEN + 1], b""),
            Err(Error::InvalidInput("the payload is too long"))
        ));
        assert!(matches!(
            build(b"", &vec![0; usize::from(u16::MAX) + 1]),
            Err(Error::InvalidInput("the public key is too long"))
        ));
    }
}
