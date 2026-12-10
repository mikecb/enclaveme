//! A pretend security key, for tests: enough of CTAP2 and CTAPHID to make
//! credentials and answer `hmac-secret`, following CTAP 2.1 from the
//! authenticator's side.

use std::collections::VecDeque;
use std::io;

use hmac::{Hmac, KeyInit, Mac};
use p256::SecretKey;
use p256::ecdsa::signature::Signer as _;
use sha2::{Digest, Sha256};

use crate::cbor::Value;
use crate::ctap::{Ctap, PERMISSION_GA, PERMISSION_MC};
use crate::hid::{REPORT_LEN, Reports, Waiting};
use crate::pin::{self, Protocol};
use crate::{Error, Result};

pub(crate) struct Credential {
    pub(crate) id: Vec<u8>,
    pub(crate) key: p256::ecdsa::SigningKey,
    rp_hash: [u8; 32],
    pub(crate) with_uv: [u8; 32],
    pub(crate) without_uv: [u8; 32],
}

pub(crate) struct Fake {
    pub(crate) protocols: Vec<i128>,
    /// Takes getPinUvAuthTokenUsingPinWithPermissions (CTAP 2.1).
    pub(crate) permissions: bool,
    pub(crate) pin: Option<String>,
    pub(crate) hmac_secret: bool,
    /// Leaves the UV flag out of assertions, as a broken key might.
    pub(crate) forget_uv: bool,
    /// Makes packed attestations with the test certificates; otherwise
    /// `none`.
    pub(crate) attest: bool,
    pub(crate) counter: u32,
    pub(crate) key: SecretKey,
    pub(crate) token: Option<(Vec<u8>, i128)>,
    pub(crate) credentials: Vec<Credential>,
    pub(crate) touches: usize,
}

/// The fake's AAGUID, which the test attestation certificate names.
pub(crate) const AAGUID: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
];

pub(crate) fn testdata(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/src/testdata/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// An ES256 public key as a COSE_Key.
pub(crate) fn es256_cose(key: &p256::ecdsa::VerifyingKey) -> Value {
    let point = key.to_sec1_point(false);
    let bytes = point.as_bytes();
    Value::map([
        (Value::Int(1), Value::Int(2)),
        (Value::Int(3), Value::Int(-7)),
        (Value::Int(-1), Value::Int(1)),
        (Value::Int(-2), Value::bytes(&bytes[1..33])),
        (Value::Int(-3), Value::bytes(&bytes[33..65])),
    ])
}

fn protocol(number: Option<i128>) -> Result<Protocol> {
    match number {
        Some(1) | None => Ok(Protocol::One),
        Some(2) => Ok(Protocol::Two),
        _ => Err(Error::Ctap(0x02)),
    }
}

fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
    mac.update(message);
    mac.finalize().into_bytes().into()
}

impl Fake {
    pub(crate) fn new() -> Self {
        Self {
            protocols: vec![2, 1],
            permissions: true,
            pin: Some("123456".to_owned()),
            hmac_secret: true,
            forget_uv: false,
            attest: true,
            counter: 0,
            key: SecretKey::from_slice(&[0x22; 32]).unwrap(),
            token: None,
            credentials: Vec::new(),
            touches: 0,
        }
    }

    /// Checks the pinUvAuthParam over the client data hash.
    fn verified(&self, request: &Value, param: i128, needed: i128) -> Result<()> {
        let protocol = protocol(request.at(param + 1).and_then(Value::as_int))?;
        let (token, permissions) = self.token.as_ref().ok_or(Error::Ctap(0x33))?;
        if self.permissions && permissions & needed == 0 {
            return Err(Error::Ctap(0x33));
        }
        let hash = request
            .at(if param == 8 { 1 } else { 2 })
            .and_then(Value::as_bytes);
        let given = request.at(param).and_then(Value::as_bytes);
        match (hash, given) {
            (Some(hash), Some(given)) if protocol.authenticate(token, hash) == given => Ok(()),
            _ => Err(Error::Ctap(0x33)),
        }
    }

    fn client_pin(&mut self, request: &Value) -> Result<Value> {
        let protocol = protocol(request.at(1).and_then(Value::as_int))?;
        match request.at(2).and_then(Value::as_int) {
            Some(2) => Ok(Value::map([(
                Value::Int(1),
                pin::cose_key(&self.key.public_key()),
            )])),
            Some(sub @ (5 | 9)) => {
                if sub == 9 && !self.permissions {
                    return Err(Error::Ctap(0x01));
                }
                let platform = request.at(3).ok_or(Error::Ctap(0x14))?;
                let secret = pin::agree_with(protocol, &self.key, platform)?.secret;
                let given = request
                    .at(6)
                    .and_then(Value::as_bytes)
                    .ok_or(Error::Ctap(0x14))?;
                let pin_hash = protocol.decrypt(&secret, given)?;
                let expected = Sha256::digest(self.pin.as_deref().ok_or(Error::Ctap(0x35))?);
                if pin_hash[..] != expected[..16] {
                    return Err(Error::Ctap(0x31));
                }
                let token = pin::random::<32>()?.to_vec();
                let permissions = request.at(9).and_then(Value::as_int).unwrap_or(0);
                let encrypted = protocol.encrypt(&secret, &token)?;
                self.token = Some((token, permissions));
                Ok(Value::map([(Value::Int(2), Value::Bytes(encrypted))]))
            }
            _ => Err(Error::Ctap(0x01)),
        }
    }

    fn make_credential(
        &mut self,
        request: &Value,
        waiting: &mut dyn FnMut(Waiting),
    ) -> Result<Value> {
        self.verified(request, 8, PERMISSION_MC)?;
        let rp_id = request
            .at(2)
            .and_then(|rp| rp.field("id"))
            .and_then(Value::as_text)
            .ok_or(Error::Ctap(0x14))?;
        waiting(Waiting::Touch);
        self.touches += 1;
        let credential = Credential {
            id: pin::random::<16>()?.to_vec(),
            key: p256::ecdsa::SigningKey::from_slice(&pin::random::<32>()?).unwrap(),
            rp_hash: Sha256::digest(rp_id.as_bytes()).into(),
            with_uv: pin::random()?,
            without_uv: pin::random()?,
        };
        let asked = request
            .at(6)
            .and_then(|extensions| extensions.field("hmac-secret"))
            .and_then(Value::as_bool)
            == Some(true);
        let mut data = credential.rp_hash.to_vec();
        data.push(0x01 | 0x04 | 0x40 | if asked { 0x80 } else { 0 });
        data.extend_from_slice(&[0, 0, 0, 1]);
        data.extend_from_slice(&AAGUID);
        data.extend_from_slice(&u16::try_from(credential.id.len()).unwrap().to_be_bytes());
        data.extend_from_slice(&credential.id);
        data.extend_from_slice(&es256_cose(credential.key.verifying_key()).encode());
        if asked {
            let enabled = Value::map([(Value::text("hmac-secret"), Value::Bool(self.hmac_secret))]);
            data.extend_from_slice(&enabled.encode());
        }
        self.credentials.push(credential);
        let client_data_hash = request
            .at(1)
            .and_then(Value::as_bytes)
            .ok_or(Error::Ctap(0x14))?;
        let (format, statement) = if self.attest {
            let leaf_key = p256::ecdsa::SigningKey::from_slice(&testdata("leaf-key.bin")).unwrap();
            let signature: p256::ecdsa::Signature =
                leaf_key.sign(&[data.as_slice(), client_data_hash].concat());
            let statement = Value::map([
                (Value::text("alg"), Value::Int(-7)),
                (
                    Value::text("sig"),
                    Value::bytes(signature.to_der().as_bytes()),
                ),
                (
                    Value::text("x5c"),
                    Value::Array(vec![
                        Value::Bytes(testdata("leaf.der")),
                        Value::Bytes(testdata("intermediate.der")),
                    ]),
                ),
            ]);
            ("packed", statement)
        } else {
            ("none", Value::map([]))
        };
        Ok(Value::map([
            (Value::Int(1), Value::text(format)),
            (Value::Int(2), Value::Bytes(data)),
            (Value::Int(3), statement),
        ]))
    }

    fn get_assertion(
        &mut self,
        request: &Value,
        waiting: &mut dyn FnMut(Waiting),
    ) -> Result<Value> {
        let rp_id = request
            .at(1)
            .and_then(Value::as_text)
            .ok_or(Error::Ctap(0x14))?;
        let rp_hash: [u8; 32] = Sha256::digest(rp_id.as_bytes()).into();
        let allowed: Vec<&[u8]> = request
            .at(3)
            .and_then(Value::as_array)
            .unwrap_or_default()
            .iter()
            .filter_map(|descriptor| descriptor.field("id").and_then(Value::as_bytes))
            .collect();
        let credential = self
            .credentials
            .iter()
            .find(|credential| {
                credential.rp_hash == rp_hash && allowed.contains(&&credential.id[..])
            })
            .ok_or(Error::Ctap(0x2e))?;
        let uv = request.at(6).is_some();
        if uv {
            self.verified(request, 6, PERMISSION_GA)?;
        }
        let mut extensions = Vec::new();
        if let Some(input) = request
            .at(4)
            .and_then(|extensions| extensions.field("hmac-secret"))
        {
            let protocol = protocol(input.at(4).and_then(Value::as_int))?;
            let platform = input.at(1).ok_or(Error::Ctap(0x14))?;
            let secret = pin::agree_with(protocol, &self.key, platform)?.secret;
            let salt_enc = input
                .at(2)
                .and_then(Value::as_bytes)
                .ok_or(Error::Ctap(0x14))?;
            let salt_auth = input
                .at(3)
                .and_then(Value::as_bytes)
                .ok_or(Error::Ctap(0x14))?;
            if protocol.authenticate(&secret, salt_enc) != salt_auth {
                return Err(Error::Ctap(0x33));
            }
            let salt = protocol.decrypt(&secret, salt_enc)?;
            let random = if uv {
                credential.with_uv
            } else {
                credential.without_uv
            };
            let output = hmac(&random, &salt);
            extensions.push((
                Value::text("hmac-secret"),
                Value::Bytes(protocol.encrypt(&secret, &output)?),
            ));
        }
        let credential_id = credential.id.clone();
        let signing_key = credential.key.clone();
        waiting(Waiting::Touch);
        self.touches += 1;
        self.counter += 1;
        let mut data = rp_hash.to_vec();
        let uv_flag = if uv && !self.forget_uv { 0x04 } else { 0 };
        let ed_flag = if extensions.is_empty() { 0 } else { 0x80 };
        data.push(0x01 | uv_flag | ed_flag);
        data.extend_from_slice(&self.counter.to_be_bytes());
        if !extensions.is_empty() {
            data.extend_from_slice(&Value::map(extensions).encode());
        }
        let client_data_hash = request
            .at(2)
            .and_then(Value::as_bytes)
            .ok_or(Error::Ctap(0x14))?;
        let signature: p256::ecdsa::Signature =
            signing_key.sign(&[data.as_slice(), client_data_hash].concat());
        Ok(Value::map([
            (
                Value::Int(1),
                Value::map([
                    (Value::text("id"), Value::bytes(&credential_id)),
                    (Value::text("type"), Value::text("public-key")),
                ]),
            ),
            (Value::Int(2), Value::Bytes(data)),
            (Value::Int(3), Value::bytes(signature.to_der().as_bytes())),
        ]))
    }
}

impl Ctap for Fake {
    fn call(
        &mut self,
        command: u8,
        parameters: Option<&Value>,
        waiting: &mut dyn FnMut(Waiting),
    ) -> Result<Option<Value>> {
        let empty = Value::map([]);
        let request = parameters.unwrap_or(&empty);
        let answer = match command {
            0x04 => {
                let mut options = vec![(Value::text("rk"), Value::Bool(true))];
                if let Some(pin) = &self.pin {
                    options.push((Value::text("clientPin"), Value::Bool(!pin.is_empty())));
                }
                if self.permissions {
                    options.push((Value::text("pinUvAuthToken"), Value::Bool(true)));
                }
                let extensions = if self.hmac_secret {
                    vec![Value::text("hmac-secret")]
                } else {
                    vec![]
                };
                Value::map([
                    (Value::Int(1), Value::Array(vec![Value::text("FIDO_2_0")])),
                    (Value::Int(2), Value::Array(extensions)),
                    (Value::Int(3), Value::bytes(&[0xaa; 16])),
                    (Value::Int(4), Value::Map(options)),
                    (
                        Value::Int(6),
                        Value::Array(self.protocols.iter().map(|n| Value::Int(*n)).collect()),
                    ),
                ])
            }
            0x06 => self.client_pin(request)?,
            0x01 => self.make_credential(request, waiting)?,
            0x02 => self.get_assertion(request, waiting)?,
            _ => return Err(Error::Ctap(0x01)),
        };
        Ok(Some(answer))
    }
}

/// A fake a test can still look into once a key has it.
#[derive(Clone)]
pub(crate) struct Shared(pub(crate) std::sync::Arc<std::sync::Mutex<Fake>>);

impl Ctap for Shared {
    fn call(
        &mut self,
        command: u8,
        parameters: Option<&Value>,
        waiting: &mut dyn FnMut(Waiting),
    ) -> Result<Option<Value>> {
        self.0.lock().unwrap().call(command, parameters, waiting)
    }
}

/// A security key over `fake`, and a way into the fake.
pub(crate) fn shared(fake: Fake) -> (crate::SecurityKey, Shared) {
    let shared = Shared(std::sync::Arc::new(std::sync::Mutex::new(fake)));
    (
        crate::SecurityKey::with(Box::new(shared.clone())).unwrap(),
        shared,
    )
}

/// The fake behind CTAPHID reports, as a USB key would be.
pub(crate) struct Usb {
    fake: Fake,
    incoming: Vec<[u8; REPORT_LEN]>,
    outgoing: VecDeque<[u8; REPORT_LEN]>,
}

impl Usb {
    pub(crate) fn new(fake: Fake) -> Self {
        Self {
            fake,
            incoming: Vec::new(),
            outgoing: VecDeque::new(),
        }
    }

    fn reply(&mut self, cid: [u8; 4], command: u8, data: &[u8]) {
        let mut report = [0; REPORT_LEN];
        report[..4].copy_from_slice(&cid);
        report[4] = command;
        report[5..7].copy_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        let first = data.len().min(57);
        report[7..7 + first].copy_from_slice(&data[..first]);
        self.outgoing.push_back(report);
        for (sequence, chunk) in data[first..].chunks(59).enumerate() {
            let mut report = [0; REPORT_LEN];
            report[..4].copy_from_slice(&cid);
            report[4] = u8::try_from(sequence).unwrap();
            report[5..5 + chunk.len()].copy_from_slice(chunk);
            self.outgoing.push_back(report);
        }
    }
}

impl Reports for Usb {
    fn write_report(&mut self, report: &[u8; REPORT_LEN]) -> io::Result<()> {
        self.incoming.push(*report);
        let first = self.incoming[0];
        let length = usize::from(u16::from_be_bytes([first[5], first[6]]));
        let mut data = first[7..].to_vec();
        for more in &self.incoming[1..] {
            data.extend_from_slice(&more[5..]);
        }
        if data.len() < length {
            return Ok(());
        }
        data.truncate(length);
        self.incoming.clear();
        let cid: [u8; 4] = first[..4].try_into().unwrap();
        match first[4] {
            0x86 => {
                // An answer to someone else's INIT first, which is skipped.
                self.reply([0xff; 4], 0x86, &[9; 17]);
                let mut answer = data.clone();
                answer.extend_from_slice(&[0, 0, 0, 7, 2, 5, 8, 0, 0x05]);
                self.reply(cid, 0x86, &answer);
            }
            0x90 => {
                let parameters = match Value::decode_all(&data[1..]) {
                    Ok(value) => Some(value),
                    Err(_) if data.len() == 1 => None,
                    Err(_) => return Err(io::Error::other("bad CBOR")),
                };
                let mut touched = false;
                let answer = self
                    .fake
                    .call(data[0], parameters.as_ref(), &mut |_| touched = true);
                if touched {
                    self.reply(cid, 0xbb, &[2]);
                }
                let bytes = match answer {
                    Ok(Some(value)) => [&[0u8][..], &value.encode()].concat(),
                    Ok(None) => vec![0],
                    Err(Error::Ctap(status)) => vec![status],
                    Err(_) => vec![0x7f],
                };
                self.reply(cid, 0x90, &bytes);
            }
            _ => self.reply(cid, 0xbf, &[1]),
        }
        Ok(())
    }

    fn read_report(&mut self) -> io::Result<[u8; REPORT_LEN]> {
        self.outgoing
            .pop_front()
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "nothing to read"))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::SecurityKey;

    const RP: &str = "enclaveme.example";
    const PIN: &str = "123456";

    fn key(fake: Fake) -> (SecurityKey, Shared) {
        shared(fake)
    }

    #[test]
    fn a_credential_gives_the_same_secret_each_time() {
        for (protocols, permissions) in [(vec![2, 1], true), (vec![1], false), (vec![1], true)] {
            let (mut security_key, fake) = key(Fake {
                protocols,
                permissions,
                ..Fake::new()
            });
            assert!(security_key.has_hmac_secret() && security_key.has_pin());
            let credential = security_key.make_credential(RP, PIN).unwrap();
            let salt = [5; 32];
            let first = security_key
                .hmac_secret(RP, &credential, &salt, PIN)
                .unwrap();
            let again = security_key
                .hmac_secret(RP, &credential, &salt, PIN)
                .unwrap();
            assert_eq!(first, again);
            // It is the secret for evaluations with user verification.
            let fake = fake.0.lock().unwrap();
            let held = &fake.credentials[0];
            assert_eq!(*first, hmac(&held.with_uv, &salt));
            assert_ne!(*first, hmac(&held.without_uv, &salt));
            assert_eq!(fake.touches, 3);
            drop(fake);
            let other = security_key
                .hmac_secret(RP, &credential, &[6; 32], PIN)
                .unwrap();
            assert_ne!(first, other);
        }
    }

    #[test]
    fn refusals_say_why() {
        let (mut security_key, _) = key(Fake::new());
        let wrong = security_key.make_credential(RP, "000000").unwrap_err();
        assert!(matches!(wrong, Error::Ctap(0x31)));
        assert_eq!(wrong.to_string(), "wrong PIN");

        let credential = security_key.make_credential(RP, PIN).unwrap();
        // Another relying party does not have it.
        let elsewhere = security_key.hmac_secret("elsewhere.example", &credential, &[0; 32], PIN);
        assert!(matches!(elsewhere, Err(Error::Ctap(0x2e))));

        let no_pin = key(Fake {
            pin: Some(String::new()),
            ..Fake::new()
        })
        .0
        .make_credential(RP, PIN);
        assert!(matches!(no_pin, Err(Error::NoPin)));
        let no_pin_ever = key(Fake {
            pin: None,
            ..Fake::new()
        })
        .0
        .make_credential(RP, PIN);
        assert!(matches!(no_pin_ever, Err(Error::Unsupported(_))));
        let (mut without, _) = key(Fake {
            hmac_secret: false,
            ..Fake::new()
        });
        assert!(!without.has_hmac_secret());
        assert!(matches!(
            without.make_credential(RP, PIN),
            Err(Error::Unsupported(_))
        ));
        let (mut old, _) = key(Fake {
            protocols: vec![3],
            ..Fake::new()
        });
        assert!(matches!(
            old.make_credential(RP, PIN),
            Err(Error::Unsupported(_))
        ));
    }

    #[test]
    fn an_answer_without_user_verification_is_refused() {
        let (mut security_key, fake) = key(Fake::new());
        let credential = security_key.make_credential(RP, PIN).unwrap();
        fake.0.lock().unwrap().forget_uv = true;
        let answer = security_key.hmac_secret(RP, &credential, &[0; 32], PIN);
        assert!(matches!(answer, Err(Error::Protocol(_))));
    }

    #[test]
    fn it_works_over_ctaphid_and_says_when_to_touch() {
        let mut security_key = SecurityKey::over(Usb::new(Fake::new())).unwrap();
        let told = Arc::new(Mutex::new(Vec::new()));
        let log = told.clone();
        security_key.on_waiting(move |waiting| log.lock().unwrap().push(waiting));
        let credential = security_key.make_credential(RP, PIN).unwrap();
        let first = security_key
            .hmac_secret(RP, &credential, &[1; 32], PIN)
            .unwrap();
        let again = security_key
            .hmac_secret(RP, &credential, &[1; 32], PIN)
            .unwrap();
        assert_eq!(first, again);
        assert_eq!(*told.lock().unwrap(), vec![Waiting::Touch; 3]);
    }

    #[test]
    fn the_key_gives_the_approver_key_each_time() {
        use enclaveme_core::{SigAlgorithm, soft};
        use enclaveme_mpc::approval::{self, PasskeyApprover, Terms};
        use enclaveme_mpc::purpose::Operation;

        let (mut security_key, _) = key(Fake::new());
        let credential = security_key.make_credential(RP, PIN).unwrap();
        let salt = approval::passkey_hmac_secret_salt(b"approvals").unwrap();
        let mut approver = || {
            let output = security_key
                .hmac_secret(RP, &credential, &salt, PIN)
                .unwrap();
            PasskeyApprover::from_prf(SigAlgorithm::MlDsa87, &output[..]).unwrap()
        };
        // Registered once; the members list this.
        let listed = approver().approver().clone();
        // Later, approving one use: the members check it against that key.
        let statement = approval::statement(
            &[4; 64],
            b"key/release",
            Operation::Sign,
            &[5; 64],
            &Terms::with_id([6; 16]),
        );
        let later = approver();
        assert_eq!(later.approver(), &listed);
        let signature = later.sign(&statement).unwrap();
        soft::verify(
            SigAlgorithm::MlDsa87,
            listed.public_key(),
            &statement,
            &signature,
        )
        .unwrap();
    }
}
