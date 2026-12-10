//! Signed by an agent: an AI agent signs as itself, saying which model it
//! runs and which prompt it works under, with a person's mandate behind it
//! and, where it runs in an enclave, the hardware's word for its code
//! (`SPEC.md` in this crate, sections 8 to 13).
//!
//! The [`person`] profile shows that a person acted. This
//! one shows that an agent did, and which person answers for it:
//!
//! - The agent has its own ML-DSA key ([`AgentKey`]), in software.
//! - A person who signs with a security key ([`person::Signer`]) issues a
//!   [`Mandate`]: a person's signature, with the user verified, over
//!   [`Terms`] that name the agent's key and limit what it may claim and
//!   sign: which models, which prompts, which contexts, and when.
//! - Each [`AgentSignature`] is an ML-DSA signature by the agent's key over
//!   the message, the context, the mandate, the model, the prompt's
//!   SHA-512 and the time. Every claim is signed with the message.
//! - Optionally, the agent's key is made inside an enclave (SEV-SNP, TDX or
//!   Nitro), and the terms carry the enclave's attestation of it
//!   ([`Terms::attested`]): the hardware's word that the key is held by the
//!   measured code, which is then what makes the claims.
//!
//! A checker first checks the person ([`person::Signer::check`]), then the
//! mandate ([`Mandate::check`]), optionally requires the enclave
//! ([`Checked::require_enclave`]), then checks each signature
//! ([`Checked::verify`]).
//!
//! ```no_run
//! # fn main() -> Result<(), enclaveme_fido::Error> {
//! # let (pin, roots_pem, message, prompt): (String, Vec<u8>, Vec<u8>, Vec<u8>) = todo!();
//! # let (person, from, until): (enclaveme_fido::person::Signer, std::time::SystemTime, std::time::SystemTime) = todo!();
//! use enclaveme_core::SigAlgorithm;
//! use enclaveme_fido::SecurityKey;
//! use enclaveme_fido::agent::{Agent, AgentKey, Claim, Mandate, Terms, prompt_digest};
//! use enclaveme_fido::person::Policy;
//!
//! // The agent makes a key; the person mandates it, with the PIN and a touch.
//! let agent_key = AgentKey::generate(SigAlgorithm::MlDsa65)?;
//! let terms = Terms::new(&agent_key, "release-bot", from, until)?
//!     .models(["claude-opus-5-5"])?
//!     .prompts([prompt_digest(&prompt)])
//!     .contexts([b"git-commit".as_slice()])?;
//! let mut key = SecurityKey::only()?;
//! let mandate = Mandate::issue(&person, &mut key, &terms, &pin)?;
//!
//! // The agent signs, with no person there.
//! let agent = Agent::new(agent_key, mandate.clone())?;
//! let claim = Claim::new("claude-opus-5-5", prompt_digest(&prompt))?;
//! let signature = agent.sign(b"git-commit", &message, &claim, std::time::SystemTime::now())?;
//!
//! // The checker.
//! let sponsor = person.check(&Policy::trusting_pem(&roots_pem)?, std::time::SystemTime::now())?;
//! let checked = mandate.check(&sponsor)?;
//! let verified = checked.verify(b"git-commit", &message, &signature)?;
//! assert_eq!(verified.model, "claude-opus-5-5");
//! # Ok(()) }
//! ```
//!
//! # What it does not give
//!
//! - **Without an enclave, the model and the prompt are claims.** The
//!   agent's key says them, and the mandate limits which it may say;
//!   nothing measures them. Whoever has the key can claim any model and
//!   prompt the mandate allows.
//! - **With an enclave, they are the measured code's claims.** The key
//!   never left code whose measurement the checker accepted, so the claims
//!   are as true as that code makes them. The enclave cannot see inside a
//!   model provider: that the provider ran the model named is still the
//!   provider's word.
//! - **The time is the agent's word.** Whoever has the agent's key can sign
//!   with a time inside the mandate's window after the window has passed.
//!   A checker that sees signatures as they are made can refuse old times.
//! - **No revocation.** A mandate holds until it ends; keep them short.
//! - **Without an enclave, the agent's key is in software,** wherever the
//!   agent keeps it.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use enclaveme_core::{Attestation, SigAlgorithm, passkey, soft};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::cbor::Value;
use crate::person::{self, PersonSignature};
use crate::{Error, Result, SecurityKey};

const STATEMENT_LABEL: &[u8] = b"enclaveme/v1/agent-signature";
const MANDATE_LABEL: &[u8] = b"enclaveme/v1/agent-mandate";
/// The context a person's signature over a mandate's terms is made in.
pub const MANDATE_CONTEXT: &[u8] = b"enclaveme/agent-mandate";
const VERSION: i128 = 1;
/// The length of a mandate's id.
pub const ID_LEN: usize = 32;
/// The longest model name, agent name or context.
pub const MAX_TEXT_LEN: usize = 255;

/// SHA-512 of a prompt (a system prompt, the agent's instructions): how a
/// prompt is named in a mandate and a signature. Publish the prompt, or
/// keep it, for whoever needs to see what the digest stands for.
pub fn prompt_digest(prompt: &[u8]) -> [u8; 64] {
    Sha512::digest(prompt).into()
}

fn short(bytes: &[u8], what: &'static str) -> Result<u8> {
    u8::try_from(bytes.len()).map_err(|_| Error::Rejected(what))
}

fn seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn algorithm_by_code(code: i128) -> Option<SigAlgorithm> {
    [SigAlgorithm::MlDsa87, SigAlgorithm::MlDsa65]
        .into_iter()
        .find(|algorithm| passkey::code(*algorithm).map(i128::from) == Some(code))
}

/// What the agent's ML-DSA signature is over (`SPEC.md`, 11).
pub fn statement(
    mandate: &[u8; ID_LEN],
    context: &[u8],
    message: &[u8],
    claim: &Claim,
    time: u64,
) -> Result<Vec<u8>> {
    let context_len = short(context, "the context is longer than 255 bytes")?;
    let model_len = short(claim.model.as_bytes(), "the model is longer than 255 bytes")?;
    let mut statement = Vec::new();
    statement.extend_from_slice(STATEMENT_LABEL);
    statement.push(0);
    statement.extend_from_slice(mandate);
    statement.push(context_len);
    statement.extend_from_slice(context);
    statement.push(model_len);
    statement.extend_from_slice(claim.model.as_bytes());
    statement.extend_from_slice(&claim.prompt);
    statement.extend_from_slice(&time.to_be_bytes());
    statement.extend_from_slice(&Sha512::digest(message));
    Ok(statement)
}

/// An agent's ML-DSA key. Secret.
pub struct AgentKey {
    algorithm: SigAlgorithm,
    seed: soft::Seed,
    public_key: Vec<u8>,
}

impl AgentKey {
    /// A new key, ML-DSA-87 or 65.
    pub fn generate(algorithm: SigAlgorithm) -> Result<Self> {
        let seed = soft::random_seed().map_err(|_| Error::Rejected("no randomness"))?;
        Self::from_seed(algorithm, &seed)
    }

    /// The key for a kept seed.
    pub fn from_seed(algorithm: SigAlgorithm, seed: &[u8; soft::SEED_LEN]) -> Result<Self> {
        if passkey::code(algorithm).is_none() {
            return Err(Error::Unsupported("a key of that algorithm"));
        }
        let public_key = soft::public_key(algorithm.into(), seed)
            .map_err(|_| Error::Rejected("ML-DSA key generation failed"))?;
        Ok(Self {
            algorithm,
            seed: Zeroizing::new(*seed),
            public_key,
        })
    }

    /// The seed, to keep where the agent can reach it and nobody else.
    pub fn seed(&self) -> &[u8; soft::SEED_LEN] {
        &self.seed
    }

    /// The algorithm.
    pub fn algorithm(&self) -> SigAlgorithm {
        self.algorithm
    }

    /// The public key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }
}

impl std::fmt::Debug for AgentKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// What a person allows an agent (`SPEC.md`, 9). An empty list of models,
/// prompts or contexts allows any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terms {
    algorithm: SigAlgorithm,
    public_key: Vec<u8>,
    name: String,
    models: Vec<String>,
    prompts: Vec<[u8; 64]>,
    contexts: Vec<Vec<u8>>,
    not_before: u64,
    not_after: u64,
    attestation: Option<Attestation>,
}

impl Terms {
    /// Terms for `key`'s agent, called `name` (who or what it is, for
    /// people to read), from `from` until `until`, to the second.
    pub fn new(key: &AgentKey, name: &str, from: SystemTime, until: SystemTime) -> Result<Self> {
        Self::for_public_key(key.algorithm, key.public_key(), name, from, until)
    }

    /// The same, from the agent's public key alone.
    pub fn for_public_key(
        algorithm: SigAlgorithm,
        public_key: &[u8],
        name: &str,
        from: SystemTime,
        until: SystemTime,
    ) -> Result<Self> {
        if passkey::code(algorithm).is_none() {
            return Err(Error::Unsupported("a key of that algorithm"));
        }
        short(name.as_bytes(), "the agent's name is longer than 255 bytes")?;
        let (not_before, not_after) = (seconds(from), seconds(until));
        if not_after < not_before {
            return Err(Error::Rejected("the mandate ends before it starts"));
        }
        Ok(Self {
            algorithm,
            public_key: public_key.to_vec(),
            name: name.to_owned(),
            models: Vec::new(),
            prompts: Vec::new(),
            contexts: Vec::new(),
            not_before,
            not_after,
            attestation: None,
        })
    }

    /// Adds the attestation of the agent's key from the enclave it was made
    /// in: `Attestation::of_signing_key` for this key, with the hardware's
    /// evidence, as `Place::signing_key` in the `enclaveme` crate makes it.
    /// Refused if it is about another key. Its evidence is checked by
    /// [`Checked::require_enclave`].
    pub fn attested(mut self, attestation: Attestation) -> Result<Self> {
        if !attestation.matches_signing_key(self.algorithm, &self.public_key) {
            return Err(Error::Rejected("the attestation is not of the agent's key"));
        }
        self.attestation = Some(attestation);
        Ok(self)
    }

    /// The attestation of the agent's key, if the terms carry one.
    pub fn attestation(&self) -> Option<&Attestation> {
        self.attestation.as_ref()
    }

    /// Allows only these models, named as their makers name them, such as
    /// `claude-opus-5-5`.
    pub fn models<'a>(mut self, models: impl IntoIterator<Item = &'a str>) -> Result<Self> {
        self.models = models.into_iter().map(str::to_owned).collect();
        for model in &self.models {
            short(model.as_bytes(), "a model is longer than 255 bytes")?;
        }
        Ok(self)
    }

    /// Allows only these prompts, by [`prompt_digest`].
    #[must_use]
    pub fn prompts(mut self, prompts: impl IntoIterator<Item = [u8; 64]>) -> Self {
        self.prompts = prompts.into_iter().collect();
        self
    }

    /// Allows only these contexts, such as `b"git-commit"`.
    pub fn contexts<'a>(mut self, contexts: impl IntoIterator<Item = &'a [u8]>) -> Result<Self> {
        self.contexts = contexts.into_iter().map(<[u8]>::to_vec).collect();
        for context in &self.contexts {
            short(context, "a context is longer than 255 bytes")?;
        }
        Ok(self)
    }

    /// The agent's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The agent's algorithm.
    pub fn algorithm(&self) -> SigAlgorithm {
        self.algorithm
    }

    /// The agent's public key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The models allowed; empty for any.
    pub fn allowed_models(&self) -> &[String] {
        &self.models
    }

    /// The prompts allowed; empty for any.
    pub fn allowed_prompts(&self) -> &[[u8; 64]] {
        &self.prompts
    }

    /// The contexts allowed; empty for any.
    pub fn allowed_contexts(&self) -> &[Vec<u8>] {
        &self.contexts
    }

    /// When the mandate starts.
    pub fn not_before(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(self.not_before)
    }

    /// When it ends: the last second it holds.
    pub fn not_after(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(self.not_after)
    }

    /// Whether the terms allow signing `context` with `claim` at `time`.
    fn allow(&self, context: &[u8], claim: &Claim, time: u64) -> Result<()> {
        if time < self.not_before || time > self.not_after {
            return Err(Error::Rejected(
                "the signature's time is outside the mandate",
            ));
        }
        if !self.contexts.is_empty() && !self.contexts.iter().any(|c| c == context) {
            return Err(Error::Rejected("the mandate does not allow this context"));
        }
        if !self.models.is_empty() && !self.models.contains(&claim.model) {
            return Err(Error::Rejected("the mandate does not allow this model"));
        }
        if !self.prompts.is_empty() && !self.prompts.contains(&claim.prompt) {
            return Err(Error::Rejected("the mandate does not allow this prompt"));
        }
        Ok(())
    }

    /// The terms as bytes: what the person signs.
    pub fn to_bytes(&self) -> Vec<u8> {
        Value::map(
            [
                (Value::Int(1), Value::Int(VERSION)),
                (
                    Value::Int(2),
                    Value::Int(i128::from(passkey::code(self.algorithm).expect("checked"))),
                ),
                (Value::Int(3), Value::bytes(&self.public_key)),
                (Value::Int(4), Value::text(&self.name)),
                (
                    Value::Int(5),
                    Value::Array(self.models.iter().map(|m| Value::text(m)).collect()),
                ),
                (
                    Value::Int(6),
                    Value::Array(self.prompts.iter().map(|p| Value::bytes(p)).collect()),
                ),
                (
                    Value::Int(7),
                    Value::Array(self.contexts.iter().map(|c| Value::bytes(c)).collect()),
                ),
                (Value::Int(8), Value::Int(i128::from(self.not_before))),
                (Value::Int(9), Value::Int(i128::from(self.not_after))),
            ]
            .into_iter()
            .chain(
                self.attestation
                    .iter()
                    .map(|a| (Value::Int(10), Value::bytes(&a.to_bytes()))),
            ),
        )
        .encode()
    }

    /// Reads what [`to_bytes`](Self::to_bytes) wrote, which must be
    /// exactly as `to_bytes` writes it.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bad = || Error::Rejected("not a mandate's terms");
        let value = Value::decode_all(bytes).map_err(|_| bad())?;
        if value.at(1).and_then(Value::as_int) != Some(VERSION) {
            return Err(bad());
        }
        let array = |key| value.at(key).and_then(Value::as_array).ok_or_else(bad);
        let time = |key| {
            value
                .at(key)
                .and_then(Value::as_int)
                .and_then(|t| u64::try_from(t).ok())
                .ok_or_else(bad)
        };
        let algorithm = value
            .at(2)
            .and_then(Value::as_int)
            .and_then(algorithm_by_code)
            .ok_or_else(bad)?;
        let public_key = value.at(3).and_then(Value::as_bytes).ok_or_else(bad)?;
        let name = value.at(4).and_then(Value::as_text).ok_or_else(bad)?;
        let models: Option<Vec<&str>> = array(5)?.iter().map(Value::as_text).collect();
        let prompts: Option<Vec<[u8; 64]>> = array(6)?
            .iter()
            .map(|p| p.as_bytes().and_then(|p| p.try_into().ok()))
            .collect();
        let contexts: Option<Vec<&[u8]>> = array(7)?.iter().map(Value::as_bytes).collect();
        let (Some(models), Some(prompts), Some(contexts)) = (models, prompts, contexts) else {
            return Err(bad());
        };
        let terms = Self {
            algorithm,
            public_key: public_key.to_vec(),
            name: name.to_owned(),
            models: Vec::new(),
            prompts,
            contexts: Vec::new(),
            not_before: time(8)?,
            not_after: time(9)?,
            attestation: None,
        }
        .models(models)?
        .contexts(contexts)?;
        let terms = match value.at(10) {
            None => terms,
            Some(attestation) => {
                let attestation = attestation
                    .as_bytes()
                    .and_then(|a| Attestation::from_bytes(a).ok())
                    .ok_or_else(bad)?;
                terms.attested(attestation)?
            }
        };
        // One encoding only, so that a mandate's id names one set of terms.
        if terms.to_bytes() != bytes || terms.not_after < terms.not_before {
            return Err(bad());
        }
        short(name.as_bytes(), "the agent's name is longer than 255 bytes")?;
        Ok(terms)
    }
}

/// What the agent says produced a signature: the model, and the prompt by
/// its [`prompt_digest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    model: String,
    prompt: [u8; 64],
}

impl Claim {
    /// A claim of `model` (at most 255 bytes) and the prompt whose
    /// [`prompt_digest`] is `prompt`.
    pub fn new(model: &str, prompt: [u8; 64]) -> Result<Self> {
        short(model.as_bytes(), "the model is longer than 255 bytes")?;
        Ok(Self {
            model: model.to_owned(),
            prompt,
        })
    }

    /// The model.
    pub fn model(&self) -> &str {
        &self.model
    }

    /// The prompt's digest.
    pub fn prompt(&self) -> &[u8; 64] {
        &self.prompt
    }
}

/// A person's mandate for an agent: the terms and the person's signature
/// over them, with the user verified (`SPEC.md`, 10). Not secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mandate {
    terms: Terms,
    signature: PersonSignature,
}

impl Mandate {
    /// The person `sponsor` signs `terms` on their security key: the PIN
    /// and a touch.
    pub fn issue(
        sponsor: &person::Signer,
        key: &mut SecurityKey,
        terms: &Terms,
        pin: &str,
    ) -> Result<Self> {
        if terms.algorithm == sponsor.algorithm() && terms.public_key == sponsor.public_key() {
            return Err(Error::Rejected("an agent cannot have the person's own key"));
        }
        let signature = sponsor.sign(key, MANDATE_CONTEXT, &terms.to_bytes(), pin)?;
        Ok(Self {
            terms: terms.clone(),
            signature,
        })
    }

    /// The mandate's id: the first 32 bytes of SHA-512 over a label and
    /// the terms.
    pub fn id(&self) -> [u8; ID_LEN] {
        let mut hash = Sha512::new();
        hash.update(MANDATE_LABEL);
        hash.update([0]);
        hash.update(self.terms.to_bytes());
        hash.finalize()[..ID_LEN].try_into().expect("32 bytes")
    }

    /// The terms.
    pub fn terms(&self) -> &Terms {
        &self.terms
    }

    /// The id of the person who signed it.
    pub fn sponsor(&self) -> &[u8; person::ID_LEN] {
        self.signature.signer()
    }

    /// Checks the mandate against its person, who passed
    /// [`person::Signer::check`]: the person's signature, with the user
    /// verified, over the terms.
    pub fn check(&self, sponsor: &person::Trusted) -> Result<Checked> {
        if sponsor.signer().algorithm() == self.terms.algorithm
            && sponsor.signer().public_key() == self.terms.public_key
        {
            return Err(Error::Rejected("an agent cannot have the person's own key"));
        }
        sponsor.verify(MANDATE_CONTEXT, &self.terms.to_bytes(), &self.signature)?;
        Ok(Checked {
            mandate: self.clone(),
            id: self.id(),
            enclave: None,
        })
    }

    /// The mandate as bytes, for the agent and its checkers.
    pub fn to_bytes(&self) -> Vec<u8> {
        Value::map([
            (Value::Int(1), Value::Int(VERSION)),
            (Value::Int(2), Value::bytes(&self.terms.to_bytes())),
            (Value::Int(3), Value::bytes(&self.signature.to_bytes())),
        ])
        .encode()
    }

    /// Reads what [`to_bytes`](Self::to_bytes) wrote. Checks nothing but
    /// the layout: [`check`](Self::check) before trusting it.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bad = || Error::Rejected("not a mandate");
        let value = Value::decode_all(bytes).map_err(|_| bad())?;
        if value.at(1).and_then(Value::as_int) != Some(VERSION) {
            return Err(bad());
        }
        let (Some(terms), Some(signature)) = (
            value.at(2).and_then(Value::as_bytes),
            value.at(3).and_then(Value::as_bytes),
        ) else {
            return Err(bad());
        };
        Ok(Self {
            terms: Terms::from_bytes(terms)?,
            signature: PersonSignature::from_bytes(signature)?,
        })
    }
}

/// A mandate that passed [`Mandate::check`].
#[derive(Clone, Debug)]
pub struct Checked {
    mandate: Mandate,
    id: [u8; ID_LEN],
    enclave: Option<enclaveme_verify::Verified>,
}

/// What a good agent signature showed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Verified {
    /// The agent's name, from the mandate.
    pub agent: String,
    /// The model it claimed.
    pub model: String,
    /// The digest of the prompt it claimed.
    pub prompt: [u8; 64],
    /// The time it claimed to sign at.
    pub time: SystemTime,
    /// The person whose mandate it signed under.
    pub sponsor: [u8; person::ID_LEN],
    /// The measurement of the enclave code that holds the agent's key,
    /// where [`Checked::require_enclave`] checked it.
    pub enclave: Option<Vec<u8>>,
}

impl Checked {
    /// The mandate.
    pub fn mandate(&self) -> &Mandate {
        &self.mandate
    }

    /// Requires the agent's key to be held in an enclave that meets
    /// `policy`: the terms' attestation is of the agent's key, and its
    /// evidence meets `policy`, which must ask for some (a level above
    /// none, or a measurement). Name the agent's code with
    /// [`enclaveme_verify::Policy::measurement`].
    pub fn require_enclave(mut self, policy: &enclaveme_verify::Policy) -> Result<Self> {
        if !policy.requires_evidence() {
            return Err(Error::Rejected(
                "a policy that asks for no evidence shows no enclave",
            ));
        }
        let terms = &self.mandate.terms;
        let attestation = terms.attestation.as_ref().ok_or(Error::Rejected(
            "the mandate has no attestation of the agent's key",
        ))?;
        let verified = enclaveme_verify::verify(attestation, policy).map_err(Error::Enclave)?;
        verified
            .signing_key(terms.algorithm, &terms.public_key)
            .map_err(Error::Enclave)?;
        self.enclave = Some(verified);
        Ok(self)
    }

    /// What the enclave's evidence showed, after
    /// [`require_enclave`](Self::require_enclave).
    pub fn enclave(&self) -> Option<&enclaveme_verify::Verified> {
        self.enclave.as_ref()
    }

    /// Checks `signature` over `message` in `context`: that it names this
    /// mandate, that the mandate allows its context, model, prompt and
    /// time, and the agent's ML-DSA signature. All must hold.
    pub fn verify(
        &self,
        context: &[u8],
        message: &[u8],
        signature: &AgentSignature,
    ) -> Result<Verified> {
        if signature.mandate != self.id {
            return Err(Error::Rejected("the signature is under another mandate"));
        }
        let terms = &self.mandate.terms;
        terms.allow(context, &signature.claim, signature.time)?;
        let statement = statement(&self.id, context, message, &signature.claim, signature.time)?;
        soft::verify(
            terms.algorithm,
            &terms.public_key,
            &statement,
            &signature.ml_dsa,
        )
        .map_err(|_| Error::Rejected("the agent's signature does not verify"))?;
        Ok(Verified {
            agent: terms.name.clone(),
            model: signature.claim.model.clone(),
            prompt: signature.claim.prompt,
            time: UNIX_EPOCH + Duration::from_secs(signature.time),
            sponsor: *self.mandate.sponsor(),
            enclave: self
                .enclave
                .as_ref()
                .map(|enclave| enclave.measurement().to_vec()),
        })
    }
}

/// An agent that can sign: its key and its mandate.
#[derive(Debug)]
pub struct Agent {
    key: AgentKey,
    mandate: Mandate,
    id: [u8; ID_LEN],
}

impl Agent {
    /// The agent with `key` under `mandate`, which must name that key.
    pub fn new(key: AgentKey, mandate: Mandate) -> Result<Self> {
        if mandate.terms.algorithm != key.algorithm || mandate.terms.public_key != key.public_key {
            return Err(Error::Rejected("the mandate is for another key"));
        }
        let id = mandate.id();
        Ok(Self { key, mandate, id })
    }

    /// The mandate.
    pub fn mandate(&self) -> &Mandate {
        &self.mandate
    }

    /// Signs `message` in `context`, claiming `claim`, at `time`. Refuses
    /// what the mandate does not allow, as a checker would.
    pub fn sign(
        &self,
        context: &[u8],
        message: &[u8],
        claim: &Claim,
        time: SystemTime,
    ) -> Result<AgentSignature> {
        let time = seconds(time);
        self.mandate.terms.allow(context, claim, time)?;
        let statement = statement(&self.id, context, message, claim, time)?;
        let ml_dsa = soft::sign(self.key.algorithm, &self.key.seed, &statement)
            .map_err(|_| Error::Rejected("ML-DSA signing failed"))?;
        Ok(AgentSignature {
            mandate: self.id,
            claim: claim.clone(),
            time,
            ml_dsa,
        })
    }
}

/// A signature by an agent (`SPEC.md`, 11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentSignature {
    mandate: [u8; ID_LEN],
    claim: Claim,
    time: u64,
    ml_dsa: Vec<u8>,
}

/// The kind marker in an agent signature's bytes (key 0).
const AGENT_KIND: &str = "agent";

impl AgentSignature {
    /// The mandate it was made under.
    pub fn mandate(&self) -> &[u8; ID_LEN] {
        &self.mandate
    }

    /// What the agent claimed. Not checked until [`Checked::verify`].
    pub fn claim(&self) -> &Claim {
        &self.claim
    }

    /// The signature as bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        Value::map([
            (Value::Int(0), Value::text(AGENT_KIND)),
            (Value::Int(1), Value::Int(VERSION)),
            (Value::Int(2), Value::bytes(&self.mandate)),
            (Value::Int(3), Value::text(&self.claim.model)),
            (Value::Int(4), Value::bytes(&self.claim.prompt)),
            (Value::Int(5), Value::Int(i128::from(self.time))),
            (Value::Int(6), Value::bytes(&self.ml_dsa)),
        ])
        .encode()
    }

    /// Reads what [`to_bytes`](Self::to_bytes) wrote.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bad = || Error::Rejected("not an agent's signature");
        let value = Value::decode_all(bytes).map_err(|_| bad())?;
        if value.at(0).and_then(Value::as_text) != Some(AGENT_KIND)
            || value.at(1).and_then(Value::as_int) != Some(VERSION)
        {
            return Err(bad());
        }
        let (Some(mandate), Some(model), Some(prompt), Some(time), Some(ml_dsa)) = (
            value.at(2).and_then(Value::as_bytes),
            value.at(3).and_then(Value::as_text),
            value.at(4).and_then(Value::as_bytes),
            value.at(5).and_then(Value::as_int),
            value.at(6).and_then(Value::as_bytes),
        ) else {
            return Err(bad());
        };
        Ok(Self {
            mandate: mandate.try_into().map_err(|_| bad())?,
            claim: Claim::new(model, prompt.try_into().map_err(|_| bad())?)?,
            time: u64::try_from(time).map_err(|_| bad())?,
            ml_dsa: ml_dsa.to_vec(),
        })
    }
}

/// Who a signature says signed it: a person or an agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A [`PersonSignature`].
    Person,
    /// An [`AgentSignature`].
    Agent,
}

impl Kind {
    /// The kind of a signature's bytes, if they are one. Only the layout:
    /// verify it as that kind before believing it.
    pub fn of(bytes: &[u8]) -> Option<Kind> {
        if AgentSignature::from_bytes(bytes).is_ok() {
            Some(Kind::Agent)
        } else if PersonSignature::from_bytes(bytes).is_ok() {
            Some(Kind::Person)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{Fake, testdata};
    use crate::person::{Policy, Signer};

    const RP: &str = "sign.example.org";
    const PIN: &str = "123456";
    const MODEL: &str = "claude-opus-5-5";

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn now() -> SystemTime {
        at(1_800_000_000)
    }

    fn person() -> (SecurityKey, Signer) {
        let mut key = SecurityKey::with(Box::new(Fake::new())).unwrap();
        let signer = Signer::register(&mut key, RP, "commits", SigAlgorithm::MlDsa87, PIN).unwrap();
        (key, signer)
    }

    fn trusted(signer: &Signer) -> person::Trusted {
        let roots = Policy::trusting_der([testdata("root.der").as_slice()]).unwrap();
        signer.check(&roots, now()).unwrap()
    }

    fn prompt() -> [u8; 64] {
        prompt_digest(b"You review and sign release commits.")
    }

    /// A person mandates a new agent for commits by MODEL with prompt().
    fn mandated() -> (Signer, Agent) {
        let (mut key, person) = person();
        let agent_key = AgentKey::generate(SigAlgorithm::MlDsa65).unwrap();
        let terms = Terms::new(
            &agent_key,
            "release-bot",
            at(1_799_000_000),
            at(1_801_000_000),
        )
        .unwrap()
        .models([MODEL])
        .unwrap()
        .prompts([prompt()])
        .contexts([b"git-commit".as_slice()])
        .unwrap();
        let mandate = Mandate::issue(&person, &mut key, &terms, PIN).unwrap();
        (person, Agent::new(agent_key, mandate).unwrap())
    }

    fn claim() -> Claim {
        Claim::new(MODEL, prompt()).unwrap()
    }

    #[test]
    fn an_agent_signs_and_the_checker_sees_its_model_prompt_and_person() {
        let (person, agent) = mandated();
        let signature = agent
            .sign(b"git-commit", b"tree 1234", &claim(), now())
            .unwrap();

        // The checker has only bytes: the person, the mandate, the signature.
        let person = Signer::from_bytes(&person.to_bytes()).unwrap();
        let mandate = Mandate::from_bytes(&agent.mandate().to_bytes()).unwrap();
        let signature = AgentSignature::from_bytes(&signature.to_bytes()).unwrap();
        let checked = mandate.check(&trusted(&person)).unwrap();
        let verified = checked
            .verify(b"git-commit", b"tree 1234", &signature)
            .unwrap();
        assert_eq!(verified.agent, "release-bot");
        assert_eq!(verified.model, MODEL);
        assert_eq!(verified.prompt, prompt());
        assert_eq!(verified.time, now());
        assert_eq!(verified.sponsor, person.id());

        assert!(
            checked
                .verify(b"git-commit", b"tree 1235", &signature)
                .is_err()
        );
    }

    #[test]
    fn every_claim_is_signed() {
        let (person, agent) = mandated();
        let checked = agent.mandate().check(&trusted(&person)).unwrap();
        let good = agent.sign(b"git-commit", b"m", &claim(), now()).unwrap();

        let mut other_time = good.clone();
        other_time.time += 1;
        let mut other_prompt = good.clone();
        other_prompt.claim.prompt[0] ^= 1;
        let mut other_model = good.clone();
        other_model.claim.model = "another-model".to_owned();
        for forged in [other_time, other_prompt, other_model] {
            assert!(checked.verify(b"git-commit", b"m", &forged).is_err());
        }
        assert!(checked.verify(b"git-commit", b"m", &good).is_ok());
    }

    #[test]
    fn the_mandate_limits_what_the_agent_may_claim_and_sign() {
        let (person, agent) = mandated();
        let checked = agent.mandate().check(&trusted(&person)).unwrap();
        let refused = |context: &[u8], claim: Claim, time| {
            // The agent will not sign it,
            assert!(agent.sign(context, b"m", &claim, time).is_err());
            // and a signature made anyway, by the key alone, is refused.
            let seconds = seconds(time);
            let statement = statement(&agent.id, context, b"m", &claim, seconds).unwrap();
            let forged = AgentSignature {
                mandate: agent.id,
                ml_dsa: soft::sign(agent.key.algorithm, &agent.key.seed, &statement).unwrap(),
                claim,
                time: seconds,
            };
            checked.verify(context, b"m", &forged).unwrap_err()
        };
        assert!(matches!(
            refused(b"approval", claim(), now()),
            Error::Rejected("the mandate does not allow this context")
        ));
        assert!(matches!(
            refused(b"git-commit", Claim::new("other", prompt()).unwrap(), now()),
            Error::Rejected("the mandate does not allow this model")
        ));
        assert!(matches!(
            refused(b"git-commit", Claim::new(MODEL, [7; 64]).unwrap(), now()),
            Error::Rejected("the mandate does not allow this prompt")
        ));
        assert!(matches!(
            refused(b"git-commit", claim(), at(1_801_000_001)),
            Error::Rejected("the signature's time is outside the mandate")
        ));
        assert!(matches!(
            refused(b"git-commit", claim(), at(1_798_999_999)),
            Error::Rejected("the signature's time is outside the mandate")
        ));
    }

    #[test]
    fn open_terms_allow_any_model_prompt_and_context() {
        let (mut key, person) = person();
        let agent_key = AgentKey::generate(SigAlgorithm::MlDsa87).unwrap();
        let terms = Terms::new(&agent_key, "helper", at(0), at(u64::from(u32::MAX))).unwrap();
        let mandate = Mandate::issue(&person, &mut key, &terms, PIN).unwrap();
        let agent = Agent::new(agent_key, mandate).unwrap();
        let checked = agent.mandate().check(&trusted(&person)).unwrap();
        let claim = Claim::new("any-model", [3; 64]).unwrap();
        let signature = agent.sign(b"anything", b"m", &claim, now()).unwrap();
        assert!(checked.verify(b"anything", b"m", &signature).is_ok());
    }

    #[test]
    fn the_mandate_must_be_the_persons() {
        let (person, agent) = mandated();
        // Another person cannot vouch for this mandate,
        let (_, stranger) = self::person();
        assert!(agent.mandate().check(&trusted(&stranger)).is_err());
        // nor can the terms be changed under the person's signature.
        let mut widened = agent.mandate().clone();
        widened.terms.models.clear();
        assert!(widened.check(&trusted(&person)).is_err());
        let mut longer = agent.mandate().clone();
        longer.terms.not_after += 1;
        assert!(longer.check(&trusted(&person)).is_err());
        // And a signature under one mandate does not pass under another.
        let (other_person, other_agent) = mandated();
        let checked = other_agent
            .mandate()
            .check(&trusted(&other_person))
            .unwrap();
        let signature = agent.sign(b"git-commit", b"m", &claim(), now()).unwrap();
        assert!(matches!(
            checked.verify(b"git-commit", b"m", &signature),
            Err(Error::Rejected("the signature is under another mandate"))
        ));
    }

    #[test]
    fn an_agent_needs_its_own_key() {
        let (mut key, person) = person();
        // A mandate naming the person's own ML-DSA key is refused.
        let terms = Terms::for_public_key(
            person.algorithm(),
            person.public_key(),
            "me",
            at(0),
            at(u64::from(u32::MAX)),
        )
        .unwrap();
        assert!(Mandate::issue(&person, &mut key, &terms, PIN).is_err());
        // And an agent's key does not fit another's mandate.
        let (_, agent) = mandated();
        let other = AgentKey::generate(SigAlgorithm::MlDsa65).unwrap();
        assert!(Agent::new(other, agent.mandate().clone()).is_err());
    }

    #[test]
    fn person_and_agent_signatures_are_told_apart() {
        let (mut key, person) = person();
        let as_person = person.sign(&mut key, b"git-commit", b"m", PIN).unwrap();
        let (_, agent) = mandated();
        let as_agent = agent.sign(b"git-commit", b"m", &claim(), now()).unwrap();
        assert_eq!(Kind::of(&as_person.to_bytes()), Some(Kind::Person));
        assert_eq!(Kind::of(&as_agent.to_bytes()), Some(Kind::Agent));
        assert_eq!(Kind::of(b"neither"), None);
        assert!(PersonSignature::from_bytes(&as_agent.to_bytes()).is_err());
        assert!(AgentSignature::from_bytes(&as_person.to_bytes()).is_err());
    }

    #[test]
    fn an_enclave_attestation_travels_in_the_terms_and_is_checked() {
        use enclaveme_core::Level;
        use enclaveme_verify::{Policy as Enclave, Rejection};

        let (mut key, person) = person();
        let agent_key = AgentKey::generate(SigAlgorithm::MlDsa87).unwrap();
        let of_key =
            Attestation::of_signing_key(SigAlgorithm::MlDsa87, agent_key.public_key(), b"n");
        let terms = Terms::new(&agent_key, "enclaved", at(0), at(u64::from(u32::MAX)))
            .unwrap()
            .attested(of_key.clone())
            .unwrap();
        // An attestation of another key is refused.
        let other = AgentKey::generate(SigAlgorithm::MlDsa87).unwrap();
        assert!(
            Terms::new(&other, "x", at(0), at(1))
                .unwrap()
                .attested(of_key.clone())
                .is_err()
        );

        let mandate = Mandate::issue(&person, &mut key, &terms, PIN).unwrap();
        let mandate = Mandate::from_bytes(&mandate.to_bytes()).unwrap();
        assert_eq!(mandate.terms().attestation(), Some(&of_key));
        let checked = mandate.check(&trusted(&person)).unwrap();

        // The attestation is under the person's signature: it cannot be
        // taken out or swapped.
        let mut stripped = mandate.clone();
        stripped.terms.attestation = None;
        assert!(stripped.check(&trusted(&person)).is_err());

        // This one has no hardware evidence, so no policy that asks for an
        // enclave accepts it, and a policy that asks for nothing is refused.
        assert!(matches!(
            checked
                .clone()
                .require_enclave(&Enclave::at_least(Level::Hardware).any_measurement()),
            Err(Error::Enclave(Rejection::Level { .. }))
        ));
        assert!(checked.clone().require_enclave(&Enclave::new()).is_err());

        // Without enclave requirements, it signs and verifies as any agent.
        let agent = Agent::new(agent_key, mandate).unwrap();
        let signature = agent.sign(b"c", b"m", &claim(), now()).unwrap();
        let verified = checked.verify(b"c", b"m", &signature).unwrap();
        assert_eq!(verified.enclave, None);

        // A mandate without an attestation cannot meet an enclave policy.
        let (person, plain) = mandated();
        let plain = plain.mandate().check(&trusted(&person)).unwrap();
        assert!(matches!(
            plain.require_enclave(&Enclave::at_least(Level::Operator).any_measurement()),
            Err(Error::Rejected(
                "the mandate has no attestation of the agent's key"
            ))
        ));
    }

    #[test]
    fn terms_have_one_encoding() {
        let (_, agent) = mandated();
        let bytes = agent.mandate().terms().to_bytes();
        assert_eq!(Terms::from_bytes(&bytes).unwrap(), *agent.mandate().terms());
        // The same map, keys out of order, is not read.
        let value = Value::decode_all(&bytes).unwrap();
        let Value::Map(mut entries) = value else {
            panic!()
        };
        entries.reverse();
        let mut reordered = Vec::new();
        reordered.push(0xa0 | entries.len() as u8);
        for (key, value) in entries {
            reordered.extend(key.encode());
            reordered.extend(value.encode());
        }
        assert!(Terms::from_bytes(&reordered).is_err());
    }
}
