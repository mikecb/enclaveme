//! Signed by a person: a post-quantum signature that also shows a person
//! was there (`SPEC.md` in this crate).
//!
//! A [`Signer`] is made once, on a security key: a credential, its
//! attestation, and an ML-DSA key derived from the credential's
//! `hmac-secret` (the MPC specification, 13.9), which the security key
//! then vouches for. Each [`PersonSignature`] has two signatures over the
//! same statement of the message:
//!
//! - **ML-DSA**, by the derived key: the signature itself, post-quantum.
//! - **The security key's own** (ECDSA P-256), over authenticator data
//!   whose flags say the user was present (a touch) and verified (the
//!   PIN). This is what shows a person did it, and not a program that has
//!   the ML-DSA key or the security key alone.
//!
//! A checker trusts a signer only after [`Signer::check`]: its attestation
//! chains to roots the checker trusts, which says the credential is in
//! genuine hardware, so that its flags mean something. Then
//! [`Trusted::verify`] checks each signature.
//!
//! ```no_run
//! # fn main() -> Result<(), enclaveme_fido::Error> {
//! # let (pin, roots_pem, message): (String, Vec<u8>, Vec<u8>) = todo!();
//! use enclaveme_fido::SecurityKey;
//! use enclaveme_fido::person::{Policy, Signer};
//! use enclaveme_core::SigAlgorithm;
//!
//! let mut key = SecurityKey::only()?;
//! let signer = Signer::register(&mut key, "sign.example.org", "commits", SigAlgorithm::MlDsa87, &pin)?;
//! let signature = signer.sign(&mut key, b"git-commit", &message, &pin)?;
//!
//! // The checker, with the security key maker's root certificates:
//! let trusted = signer.check(&Policy::trusting_pem(&roots_pem)?, std::time::SystemTime::now())?;
//! trusted.verify(b"git-commit", &message, &signature)?;
//! # Ok(()) }
//! ```
//!
//! # What it does not give
//!
//! - **The person's part is classical.** The flags are signed with ECDSA
//!   P-256. Whoever can break P-256 can forge that a person was there; the
//!   ML-DSA signature still holds, and still needs the derived key.
//! - **The flags are the authenticator's word.** They mean a person only
//!   when the attestation shows the credential is in hardware that asks
//!   for the PIN and a touch. With [`Policy::unattested`] they are anyone's.
//! - **Which person** is not shown: whoever knows the PIN and holds the key.
//! - **No revocation, and no counter check.** [`Verified::counter`] gives
//!   the security key's signature counter for a checker that keeps the
//!   last one it saw.

use std::time::SystemTime;

use enclaveme_core::{SigAlgorithm, passkey, soft};
use p256::ecdsa::signature::Verifier as _;
use sha2::{Digest, Sha256, Sha512};

use crate::attestation::{self, Cert, Shown};
use crate::cbor::Value;
use crate::ctap::{self, AuthData};
use crate::{Error, Registered, Result, SecurityKey, pin};

const STATEMENT_LABEL: &[u8] = b"enclaveme/v1/person-signature";
const BINDING_LABEL: &[u8] = b"enclaveme/v1/person-key";
const ID_LABEL: &[u8] = b"enclaveme/v1/person";
const VERSION: i128 = 1;
/// The length of a signer's id.
pub const ID_LEN: usize = 32;
/// The longest context a signature may have.
pub const MAX_CONTEXT_LEN: usize = 255;

/// What both signatures are over: the label, the context and the
/// message's SHA-512 digest.
pub fn statement(context: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let length = u8::try_from(context.len())
        .map_err(|_| Error::Rejected("the context is longer than 255 bytes"))?;
    let mut statement = Vec::with_capacity(STATEMENT_LABEL.len() + 2 + context.len() + 64);
    statement.extend_from_slice(STATEMENT_LABEL);
    statement.push(0);
    statement.push(length);
    statement.extend_from_slice(context);
    statement.extend_from_slice(&Sha512::digest(message));
    Ok(statement)
}

/// What the security key signs, as its client data hash, to vouch for the
/// ML-DSA key.
fn binding(algorithm: SigAlgorithm, public_key: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(BINDING_LABEL);
    hash.update([0, passkey::code(algorithm).expect("checked")]);
    hash.update(public_key);
    hash.finalize().into()
}

fn algorithm_by_code(code: i128) -> Option<SigAlgorithm> {
    [SigAlgorithm::MlDsa87, SigAlgorithm::MlDsa65]
        .into_iter()
        .find(|algorithm| passkey::code(*algorithm).map(i128::from) == Some(code))
}

/// A credential's ES256 public key, from its COSE_Key.
fn es256_key(cose: &Value) -> Result<p256::ecdsa::VerifyingKey> {
    let bad = Error::Rejected("the credential's key is not an ES256 key");
    if cose.at(1).and_then(Value::as_int) != Some(2)
        || cose.at(3).and_then(Value::as_int) != Some(-7)
        || cose.at(-1).and_then(Value::as_int) != Some(1)
    {
        return Err(bad);
    }
    let coordinate = |label| {
        cose.at(label)
            .and_then(Value::as_bytes)
            .filter(|bytes| bytes.len() == 32)
    };
    let (Some(x), Some(y)) = (coordinate(-2), coordinate(-3)) else {
        return Err(bad);
    };
    p256::ecdsa::VerifyingKey::from_sec1_bytes(&[&[4u8][..], x, y].concat()).map_err(|_| bad)
}

/// Checks an assertion: authenticator data for `rp_id` with the user
/// present and verified, signed with `client_data_hash` by `key`.
fn check_assertion(
    key: &p256::ecdsa::VerifyingKey,
    rp_id: &str,
    auth_data: &[u8],
    client_data_hash: &[u8; 32],
    signature: &[u8],
) -> Result<AuthData> {
    let data = ctap::auth_data(auth_data, rp_id)
        .map_err(|_| Error::Rejected("the authenticator data is not for this signer"))?;
    let signature = p256::ecdsa::Signature::from_der(signature)
        .map_err(|_| Error::Rejected("the security key's signature is malformed"))?;
    let signed = [auth_data, client_data_hash.as_slice()].concat();
    if key.verify(&signed, &signature).is_err() {
        return Err(Error::Rejected(
            "the security key's signature does not verify",
        ));
    }
    if !ctap::verified(&data) {
        return Err(Error::Rejected("the security key did not verify the user"));
    }
    Ok(data)
}

/// Someone who signs with a security key: the security key's credential,
/// its attestation, and the ML-DSA key it vouched for. Not secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signer {
    algorithm: SigAlgorithm,
    public_key: Vec<u8>,
    name: String,
    rp_id: String,
    registered: Registered,
    client_data_hash: [u8; 32],
    binding_auth_data: Vec<u8>,
    binding_signature: Vec<u8>,
}

impl PartialEq for Registered {
    fn eq(&self, other: &Self) -> bool {
        (&self.id, &self.auth_data, &self.format, &self.statement)
            == (&other.id, &other.auth_data, &other.format, &other.statement)
    }
}

impl Eq for Registered {}

impl Signer {
    /// Makes a signer on `key` for the relying party `rp_id`: a credential,
    /// then the ML-DSA key named `name` (`algorithm`, ML-DSA-87 or 65)
    /// derived from it, then the security key's signature vouching for
    /// that key. The PIN once, and three touches.
    pub fn register(
        key: &mut SecurityKey,
        rp_id: &str,
        name: &str,
        algorithm: SigAlgorithm,
        pin: &str,
    ) -> Result<Self> {
        if passkey::code(algorithm).is_none() {
            return Err(Error::Unsupported("a key of that algorithm"));
        }
        let salt = salt(name)?;
        let client_data_hash = pin::random::<32>()?;
        let registered = key.register(rp_id, &client_data_hash, pin)?;
        let (_, public_key) = derive(
            key,
            rp_id,
            &registered.id,
            &salt,
            algorithm,
            pin,
            &pin::random()?,
        )?;
        let bound = key.assert(
            rp_id,
            &registered.id,
            &binding(algorithm, &public_key),
            None,
            pin,
        )?;
        Ok(Self {
            algorithm,
            public_key,
            name: name.to_owned(),
            rp_id: rp_id.to_owned(),
            registered,
            client_data_hash,
            binding_auth_data: bound.auth_data,
            binding_signature: bound.signature,
        })
    }

    /// Signs `message` in `context` (at most 255 bytes, saying what kind
    /// of thing is signed, such as `b"git-commit"`), after the PIN and a
    /// touch. Fails if `key` is not this signer's security key.
    pub fn sign(
        &self,
        key: &mut SecurityKey,
        context: &[u8],
        message: &[u8],
        pin: &str,
    ) -> Result<PersonSignature> {
        let statement = statement(context, message)?;
        let client_data_hash: [u8; 32] = Sha256::digest(&statement).into();
        let (assertion, public_key) = derive(
            key,
            &self.rp_id,
            &self.registered.id,
            &salt(&self.name)?,
            self.algorithm,
            pin,
            &client_data_hash,
        )?;
        if public_key != self.public_key {
            return Err(Error::Rejected("this security key gives another key"));
        }
        let seed = passkey::seed(self.algorithm, &assertion.0[..])
            .map_err(|_| Error::Rejected("bad PRF output"))?;
        let ml_dsa = soft::sign(self.algorithm, &seed, &statement)
            .map_err(|_| Error::Rejected("ML-DSA signing failed"))?;
        Ok(PersonSignature {
            signer: self.id(),
            ml_dsa,
            auth_data: assertion.1,
            signature: assertion.2,
        })
    }

    /// The signer's id: the first 32 bytes of SHA-512 over a label, the
    /// algorithm, the ML-DSA public key and the credential's public key.
    pub fn id(&self) -> [u8; ID_LEN] {
        let mut hash = Sha512::new();
        hash.update(ID_LABEL);
        hash.update([0, passkey::code(self.algorithm).expect("checked")]);
        hash.update((self.public_key.len() as u32).to_be_bytes());
        hash.update(&self.public_key);
        hash.update(&self.registered.auth_data);
        let digest = hash.finalize();
        digest[..ID_LEN].try_into().expect("32 bytes")
    }

    /// The ML-DSA algorithm.
    pub fn algorithm(&self) -> SigAlgorithm {
        self.algorithm
    }

    /// The ML-DSA public key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The relying party the credential is for.
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// The credential's id on the security key.
    pub fn credential_id(&self) -> &[u8] {
        &self.registered.id
    }

    /// The name the ML-DSA key is derived under (the PRF input's name).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Checks the signer once, before trusting it: its attestation under
    /// `policy` at `time`, and the security key's signature, with the user
    /// verified, vouching for the ML-DSA key.
    pub fn check(&self, policy: &Policy, time: SystemTime) -> Result<Trusted> {
        let data = ctap::auth_data(&self.registered.auth_data, &self.rp_id)
            .map_err(|_| Error::Rejected("the registration is not for this relying party"))?;
        let (Some(aaguid), Some(cose)) = (data.aaguid, data.key.as_ref()) else {
            return Err(Error::Rejected("the registration has no credential"));
        };
        if !ctap::verified(&data) {
            return Err(Error::Rejected("the registration did not verify the user"));
        }
        let key = es256_key(cose)?;
        let statement = Value::decode_all(&self.registered.statement)
            .map_err(|_| Error::Rejected("the attestation is malformed"))?;
        let shown = if policy.roots.is_empty() {
            Shown::Nothing
        } else {
            attestation::check(
                &self.registered.format,
                &statement,
                &self.registered.auth_data,
                &self.client_data_hash,
                aaguid,
                &policy.roots,
                time,
            )?
        };
        match shown {
            Shown::Vouched(aaguid) => {
                if !policy.models.is_empty() && !policy.models.contains(&aaguid) {
                    return Err(Error::Rejected(
                        "the security key is not of a model allowed",
                    ));
                }
            }
            Shown::Nothing if !policy.unattested => {
                return Err(Error::Rejected(
                    "no trusted root vouches for the security key",
                ));
            }
            Shown::Nothing => {}
        }
        check_assertion(
            &key,
            &self.rp_id,
            &self.binding_auth_data,
            &binding(self.algorithm, &self.public_key),
            &self.binding_signature,
        )?;
        Ok(Trusted {
            signer: self.clone(),
            id: self.id(),
            key,
            model: match shown {
                Shown::Vouched(aaguid) => Some(aaguid),
                Shown::Nothing => None,
            },
        })
    }

    /// The signer as bytes, to keep and to give checkers (`SPEC.md`, 2).
    pub fn to_bytes(&self) -> Vec<u8> {
        Value::map([
            (Value::Int(1), Value::Int(VERSION)),
            (
                Value::Int(2),
                Value::Int(i128::from(passkey::code(self.algorithm).expect("checked"))),
            ),
            (Value::Int(3), Value::bytes(&self.public_key)),
            (Value::Int(4), Value::text(&self.name)),
            (Value::Int(5), Value::text(&self.rp_id)),
            (Value::Int(6), Value::bytes(&self.registered.auth_data)),
            (Value::Int(7), Value::text(&self.registered.format)),
            (Value::Int(8), Value::bytes(&self.registered.statement)),
            (Value::Int(9), Value::bytes(&self.client_data_hash)),
            (Value::Int(10), Value::bytes(&self.binding_auth_data)),
            (Value::Int(11), Value::bytes(&self.binding_signature)),
        ])
        .encode()
    }

    /// Reads what [`to_bytes`](Self::to_bytes) wrote. Checks nothing but
    /// the layout: [`check`](Self::check) before trusting it.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bad = Error::Rejected("not a signer");
        let value = Value::decode_all(bytes).map_err(|_| Error::Rejected("not a signer"))?;
        let bytes_at = |key| value.at(key).and_then(Value::as_bytes).map(<[u8]>::to_vec);
        let text_at = |key| value.at(key).and_then(Value::as_text).map(str::to_owned);
        if value.at(1).and_then(Value::as_int) != Some(VERSION) {
            return Err(Error::Rejected("not a signer of a version this reads"));
        }
        let algorithm = value
            .at(2)
            .and_then(Value::as_int)
            .and_then(algorithm_by_code)
            .ok_or(Error::Rejected("not a signer"))?;
        let (Some(public_key), Some(name), Some(rp_id), Some(auth_data), Some(format)) =
            (bytes_at(3), text_at(4), text_at(5), bytes_at(6), text_at(7))
        else {
            return Err(bad);
        };
        let (
            Some(statement),
            Some(client_data_hash),
            Some(binding_auth_data),
            Some(binding_signature),
        ) = (bytes_at(8), bytes_at(9), bytes_at(10), bytes_at(11))
        else {
            return Err(bad);
        };
        let id = ctap::auth_data(&auth_data, &rp_id)
            .ok()
            .and_then(|data| data.credential)
            .ok_or(Error::Rejected("not a signer"))?;
        Ok(Self {
            algorithm,
            public_key,
            name,
            rp_id,
            registered: Registered {
                id,
                auth_data,
                format,
                statement,
            },
            client_data_hash: client_data_hash
                .try_into()
                .map_err(|_| Error::Rejected("not a signer"))?,
            binding_auth_data,
            binding_signature,
        })
    }
}

fn salt(name: &str) -> Result<[u8; 32]> {
    passkey::hmac_secret_salt(name.as_bytes())
        .map_err(|_| Error::Rejected("the key's name is too long"))
}

/// One getAssertion over `client_data_hash` that also gives the
/// `hmac-secret` output: returns that output, the authenticator data and
/// the signature, and the ML-DSA public key derived from the output.
#[allow(clippy::type_complexity)]
fn derive(
    key: &mut SecurityKey,
    rp_id: &str,
    credential: &[u8],
    salt: &[u8; 32],
    algorithm: SigAlgorithm,
    pin: &str,
    client_data_hash: &[u8; 32],
) -> Result<((zeroize::Zeroizing<[u8; 32]>, Vec<u8>, Vec<u8>), Vec<u8>)> {
    let assertion = key.assert(rp_id, credential, client_data_hash, Some(salt), pin)?;
    let output = assertion.prf.expect("asked for");
    let seed =
        passkey::seed(algorithm, &output[..]).map_err(|_| Error::Rejected("bad PRF output"))?;
    let public_key = soft::public_key(algorithm.into(), &seed)
        .map_err(|_| Error::Rejected("ML-DSA key generation failed"))?;
    Ok((
        (output, assertion.auth_data, assertion.signature),
        public_key,
    ))
}

/// What a checker requires of a signer's security key.
#[derive(Clone, Debug, Default)]
pub struct Policy {
    roots: Vec<Cert>,
    models: Vec<[u8; 16]>,
    unattested: bool,
}

impl Policy {
    /// Trusts security keys whose attestation chains to one of the
    /// certificates in `pem`: their makers' attestation roots, such as
    /// Yubico's, from the makers.
    pub fn trusting_pem(pem: &[u8]) -> Result<Self> {
        let roots = Cert::from_pem(pem);
        if roots.is_empty() {
            return Err(Error::Rejected("no certificates in the roots given"));
        }
        Ok(Self {
            roots,
            ..Self::default()
        })
    }

    /// Trusts security keys whose attestation chains to one of these
    /// certificates, in DER.
    pub fn trusting_der<'a>(roots: impl IntoIterator<Item = &'a [u8]>) -> Result<Self> {
        let roots: Option<Vec<Cert>> = roots.into_iter().map(Cert::from_der).collect();
        match roots {
            Some(roots) if !roots.is_empty() => Ok(Self {
                roots,
                ..Self::default()
            }),
            _ => Err(Error::Rejected("the roots given are not certificates")),
        }
    }

    /// Accepts only these models, by AAGUID.
    #[must_use]
    pub fn only_models(mut self, aaguids: impl IntoIterator<Item = [u8; 16]>) -> Self {
        self.models = aaguids.into_iter().collect();
        self
    }

    /// Accepts security keys that nobody vouches for. Their flags are then
    /// only their own word: anything that speaks CTAP2 can say a person
    /// was there. For testing, or where the signers' keys were handed out
    /// in person.
    pub fn unattested() -> Self {
        Self {
            unattested: true,
            ..Self::default()
        }
    }
}

/// A signer that passed [`Signer::check`].
#[derive(Clone, Debug)]
pub struct Trusted {
    signer: Signer,
    id: [u8; ID_LEN],
    key: p256::ecdsa::VerifyingKey,
    model: Option<[u8; 16]>,
}

/// What a good signature showed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Verified {
    /// The security key's signature counter, which a checker that keeps
    /// the last one seen can require to go up.
    pub counter: u32,
}

impl Trusted {
    /// The signer.
    pub fn signer(&self) -> &Signer {
        &self.signer
    }

    /// The security key's model (AAGUID), where its attestation vouched
    /// for one.
    pub fn model(&self) -> Option<[u8; 16]> {
        self.model
    }

    /// Checks `signature` over `message` in `context`: the signer's id,
    /// the ML-DSA signature, and the security key's signature with the
    /// user present and verified. All must hold.
    pub fn verify(
        &self,
        context: &[u8],
        message: &[u8],
        signature: &PersonSignature,
    ) -> Result<Verified> {
        if signature.signer != self.id {
            return Err(Error::Rejected("the signature is by another signer"));
        }
        let statement = statement(context, message)?;
        soft::verify(
            self.signer.algorithm,
            &self.signer.public_key,
            &statement,
            &signature.ml_dsa,
        )
        .map_err(|_| Error::Rejected("the ML-DSA signature does not verify"))?;
        let data = check_assertion(
            &self.key,
            &self.signer.rp_id,
            &signature.auth_data,
            &Sha256::digest(&statement).into(),
            &signature.signature,
        )?;
        Ok(Verified {
            counter: data.counter,
        })
    }
}

/// A signature by a person: ML-DSA, and the security key's own with the
/// user verified (`SPEC.md`, 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonSignature {
    signer: [u8; ID_LEN],
    ml_dsa: Vec<u8>,
    auth_data: Vec<u8>,
    signature: Vec<u8>,
}

impl PersonSignature {
    /// Who signed: the signer's id.
    pub fn signer(&self) -> &[u8; ID_LEN] {
        &self.signer
    }

    /// The signature as bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        Value::map([
            (Value::Int(1), Value::Int(VERSION)),
            (Value::Int(2), Value::bytes(&self.signer)),
            (Value::Int(3), Value::bytes(&self.ml_dsa)),
            (Value::Int(4), Value::bytes(&self.auth_data)),
            (Value::Int(5), Value::bytes(&self.signature)),
        ])
        .encode()
    }

    /// Reads what [`to_bytes`](Self::to_bytes) wrote.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bad = || Error::Rejected("not a person's signature");
        let value = Value::decode_all(bytes).map_err(|_| bad())?;
        if value.at(1).and_then(Value::as_int) != Some(VERSION) {
            return Err(bad());
        }
        let bytes_at = |key| value.at(key).and_then(Value::as_bytes).map(<[u8]>::to_vec);
        let (Some(signer), Some(ml_dsa), Some(auth_data), Some(signature)) =
            (bytes_at(2), bytes_at(3), bytes_at(4), bytes_at(5))
        else {
            return Err(bad());
        };
        Ok(Self {
            signer: signer.try_into().map_err(|_| bad())?,
            ml_dsa,
            auth_data,
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;
    use crate::fake::{AAGUID, Fake, shared, testdata};

    const RP: &str = "sign.example.org";
    const PIN: &str = "123456";

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    fn security_key(fake: Fake) -> SecurityKey {
        SecurityKey::with(Box::new(fake)).unwrap()
    }

    fn roots() -> Policy {
        Policy::trusting_der([testdata("root.der").as_slice()]).unwrap()
    }

    fn registered(fake: Fake) -> (SecurityKey, Signer) {
        let mut key = security_key(fake);
        let signer = Signer::register(&mut key, RP, "commits", SigAlgorithm::MlDsa87, PIN).unwrap();
        (key, signer)
    }

    #[test]
    fn a_person_signs_and_the_checker_sees_it() {
        let (mut key, signer) = registered(Fake::new());
        let signature = signer
            .sign(&mut key, b"git-commit", b"tree 1234", PIN)
            .unwrap();

        // The checker has only the bytes and the roots.
        let signer = Signer::from_bytes(&signer.to_bytes()).unwrap();
        let signature = PersonSignature::from_bytes(&signature.to_bytes()).unwrap();
        let trusted = signer.check(&roots(), now()).unwrap();
        assert_eq!(trusted.model(), Some(AAGUID));
        let verified = trusted
            .verify(b"git-commit", b"tree 1234", &signature)
            .unwrap();
        // Two touches at registration came before.
        assert_eq!(verified.counter, 3);

        // Another message, context or signer is refused.
        assert!(
            trusted
                .verify(b"git-commit", b"tree 1235", &signature)
                .is_err()
        );
        assert!(
            trusted
                .verify(b"approval", b"tree 1234", &signature)
                .is_err()
        );
        let (_, other) = registered(Fake::new());
        let other = other.check(&roots(), now()).unwrap();
        assert!(
            other
                .verify(b"git-commit", b"tree 1234", &signature)
                .is_err()
        );
    }

    #[test]
    fn both_signatures_must_hold() {
        let (mut key, signer) = registered(Fake::new());
        let trusted = signer.check(&roots(), now()).unwrap();
        let good = signer.sign(&mut key, b"c", b"m", PIN).unwrap();
        let other = signer.sign(&mut key, b"c", b"another", PIN).unwrap();

        // The ML-DSA signature of one message with the assertion of another,
        let mixed = PersonSignature {
            ml_dsa: good.ml_dsa.clone(),
            ..other.clone()
        };
        assert!(trusted.verify(b"c", b"another", &mixed).is_err());
        let mixed = PersonSignature {
            auth_data: other.auth_data.clone(),
            signature: other.signature.clone(),
            ..good.clone()
        };
        assert!(trusted.verify(b"c", b"m", &mixed).is_err());
        // or a flag changed,
        let mut flipped = good.clone();
        flipped.auth_data[32] &= !0x04;
        assert!(matches!(
            trusted.verify(b"c", b"m", &flipped),
            Err(Error::Rejected(
                "the security key's signature does not verify"
            ))
        ));
        // is refused.
        assert!(trusted.verify(b"c", b"m", &good).is_ok());
    }

    #[test]
    fn a_signature_without_user_verification_is_refused() {
        let (mut key, fake) = shared(Fake::new());
        let signer = Signer::register(&mut key, RP, "commits", SigAlgorithm::MlDsa87, PIN).unwrap();
        let trusted = signer.check(&roots(), now()).unwrap();
        let good = signer.sign(&mut key, b"c", b"m", PIN).unwrap();
        // What a security key that was only touched, with no PIN, would
        // sign: the same statement, the UV flag clear.
        let credential_key = fake.0.lock().unwrap().credentials[0].key.clone();
        let mut data = Sha256::digest(RP.as_bytes()).to_vec();
        data.push(0x01);
        data.extend_from_slice(&9u32.to_be_bytes());
        let client_data_hash = Sha256::digest(statement(b"c", b"m").unwrap());
        let signature: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::sign(
            &credential_key,
            &[data.as_slice(), &client_data_hash].concat(),
        );
        let touched_only = PersonSignature {
            auth_data: data,
            signature: signature.to_der().as_bytes().to_vec(),
            ..good
        };
        assert!(matches!(
            trusted.verify(b"c", b"m", &touched_only),
            Err(Error::Rejected("the security key did not verify the user"))
        ));

        // And the client will not sign where the key leaves it out.
        fake.0.lock().unwrap().forget_uv = true;
        assert!(signer.sign(&mut key, b"c", b"m", PIN).is_err());
    }

    #[test]
    fn the_checker_decides_whose_keys_to_trust() {
        let (_, signer) = registered(Fake::new());
        let other_roots = Policy::trusting_der([testdata("other-root.der").as_slice()]).unwrap();
        assert!(signer.check(&other_roots, now()).is_err());
        assert!(
            signer
                .check(&roots().only_models([[9; 16]]), now())
                .is_err()
        );
        assert!(signer.check(&roots().only_models([AAGUID]), now()).is_ok());
        assert!(
            signer
                .check(&roots(), UNIX_EPOCH + Duration::from_secs(3_000_000_000))
                .is_err()
        );
        // With no attestation, only a checker that says so takes it.
        let (_, bare) = registered(Fake {
            attest: false,
            ..Fake::new()
        });
        assert!(matches!(
            bare.check(&roots(), now()),
            Err(Error::Rejected(
                "no trusted root vouches for the security key"
            ))
        ));
        let trusted = bare.check(&Policy::unattested(), now()).unwrap();
        assert_eq!(trusted.model(), None);
        assert!(Policy::trusting_pem(b"not a certificate").is_err());
    }

    #[test]
    fn the_security_key_vouches_for_the_ml_dsa_key() {
        let (_, signer) = registered(Fake::new());
        // Another ML-DSA key put in the signer's place is refused, even
        // with a fresh id.
        let (_, other) = registered(Fake::new());
        let swapped = Signer {
            public_key: other.public_key.clone(),
            ..signer.clone()
        };
        assert!(matches!(
            swapped.check(&roots(), now()),
            Err(Error::Rejected(
                "the security key's signature does not verify"
            ))
        ));
        // A signer with another key's attestation is refused.
        let mixed = Signer {
            registered: other.registered.clone(),
            ..signer.clone()
        };
        assert!(mixed.check(&roots(), now()).is_err());
    }

    #[test]
    fn signing_with_another_security_key_fails() {
        let (_, signer) = registered(Fake::new());
        let (mut key, _) = registered(Fake::new());
        // The credential is not on this key at all.
        assert!(signer.sign(&mut key, b"c", b"m", PIN).is_err());
    }

    #[test]
    fn an_assertion_made_by_python_is_checked() {
        // reference/attestation.py: credential key 0x6001, the user
        // present and verified, over SHA-256("assertion").
        let registration = ctap::auth_data(
            &testdata("python-registration-auth-data.bin"),
            "enclaveme.example",
        )
        .unwrap();
        let key = es256_key(registration.key.as_ref().unwrap()).unwrap();
        let cdh: [u8; 32] = Sha256::digest(b"assertion").into();
        let data = testdata("python-assertion-auth-data.bin");
        let signature = testdata("python-assertion-signature.der");
        let checked = check_assertion(&key, "enclaveme.example", &data, &cdh, &signature).unwrap();
        assert_eq!(checked.counter, 7);
        assert!(check_assertion(&key, "enclaveme.example", &data, &[0; 32], &signature).is_err());
        assert!(check_assertion(&key, "other.example", &data, &cdh, &signature).is_err());
    }

    #[test]
    fn malformed_bytes_are_refused() {
        let (_, signer) = registered(Fake::new());
        let bytes = signer.to_bytes();
        assert!(Signer::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        assert!(Signer::from_bytes(&[0xa0]).is_err());
        assert!(PersonSignature::from_bytes(&[0xa0]).is_err());
        assert!(statement(&[0; 256], b"m").is_err());
        assert_eq!(
            statement(&[0; 255], b"m").unwrap().len(),
            STATEMENT_LABEL.len() + 2 + 255 + 64
        );
    }
}
