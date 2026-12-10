//! The CTAP2 commands an approver needs: getInfo, the PIN commands,
//! makeCredential and getAssertion with `hmac-secret` (CTAP 2.1, 6).

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::cbor::Value;
use crate::hid::{Channel, Reports, Waiting};
use crate::pin::{self, Agreement, Protocol};
use crate::{Error, Result};

const MAKE_CREDENTIAL: u8 = 0x01;
const GET_ASSERTION: u8 = 0x02;
const GET_INFO: u8 = 0x04;
const CLIENT_PIN: u8 = 0x06;

const GET_KEY_AGREEMENT: i128 = 2;
const GET_PIN_TOKEN: i128 = 5;
const GET_TOKEN_WITH_PERMISSIONS: i128 = 9;
/// Permissions of a PIN/UV auth token (6.5.5.7).
pub(crate) const PERMISSION_MC: i128 = 0x01;
pub(crate) const PERMISSION_GA: i128 = 0x02;

/// Flags in authenticator data.
const UP: u8 = 0x01;
const UV: u8 = 0x04;
const AT: u8 = 0x40;
const ED: u8 = 0x80;

const HMAC_SECRET: &str = "hmac-secret";

/// Something that answers CTAP2 commands: an authenticator over USB, or a
/// pretend one in tests.
pub(crate) trait Ctap: Send {
    /// Sends `command` with `parameters` and returns the answer's CBOR, if
    /// any. A status other than success is an error.
    fn call(
        &mut self,
        command: u8,
        parameters: Option<&Value>,
        waiting: &mut dyn FnMut(Waiting),
    ) -> Result<Option<Value>>;
}

impl<R: Reports> Ctap for Channel<R> {
    fn call(
        &mut self,
        command: u8,
        parameters: Option<&Value>,
        waiting: &mut dyn FnMut(Waiting),
    ) -> Result<Option<Value>> {
        let mut request = vec![command];
        if let Some(parameters) = parameters {
            request.extend_from_slice(&parameters.encode());
        }
        let answer = self.cbor(&request, waiting)?;
        match answer.split_first() {
            Some((0, [])) => Ok(None),
            Some((0, cbor)) => Value::decode_all(cbor).map(Some),
            Some((&status, _)) => Err(Error::Ctap(status)),
            None => Err(Error::Protocol("the authenticator sent an empty answer")),
        }
    }
}

/// What getInfo says, as far as it matters here.
#[derive(Clone, Debug, Default)]
pub(crate) struct Info {
    pub(crate) extensions: Vec<String>,
    /// `clientPin`: `None` if the authenticator cannot have a PIN,
    /// `Some(false)` if it has none set.
    pub(crate) client_pin: Option<bool>,
    /// `pinUvAuthToken`: it takes getPinUvAuthTokenUsingPinWithPermissions.
    pub(crate) permissions: bool,
    pub(crate) protocols: Vec<i128>,
}

impl Info {
    pub(crate) fn read(answer: &Value) -> Self {
        let option = |name| {
            answer
                .at(4)
                .and_then(|options| options.field(name))
                .and_then(Value::as_bool)
        };
        let client_pin = option("clientPin");
        let mut protocols: Vec<i128> = answer
            .at(6)
            .and_then(Value::as_array)
            .unwrap_or_default()
            .iter()
            .filter_map(Value::as_int)
            .collect();
        // A CTAP 2.0 authenticator with a PIN may not list them; it has one.
        if protocols.is_empty() && client_pin.is_some() {
            protocols.push(1);
        }
        Self {
            extensions: answer
                .at(2)
                .and_then(Value::as_array)
                .unwrap_or_default()
                .iter()
                .filter_map(Value::as_text)
                .map(str::to_owned)
                .collect(),
            client_pin,
            permissions: option("pinUvAuthToken") == Some(true),
            protocols,
        }
    }

    pub(crate) fn protocol(&self) -> Option<Protocol> {
        if self.protocols.contains(&2) {
            Some(Protocol::Two)
        } else if self.protocols.contains(&1) {
            Some(Protocol::One)
        } else {
            None
        }
    }
}

pub(crate) fn get_info(ctap: &mut dyn Ctap) -> Result<Info> {
    let answer = ctap
        .call(GET_INFO, None, &mut |_| {})?
        .ok_or(Error::Protocol("the authenticator sent no getInfo"))?;
    Ok(Info::read(&answer))
}

fn key_agreement(ctap: &mut dyn Ctap, protocol: Protocol) -> Result<Agreement> {
    let request = Value::map([
        (Value::Int(1), Value::Int(protocol.number())),
        (Value::Int(2), Value::Int(GET_KEY_AGREEMENT)),
    ]);
    let answer = ctap
        .call(CLIENT_PIN, Some(&request), &mut |_| {})?
        .ok_or(Error::Protocol(
            "the authenticator sent no key agreement key",
        ))?;
    let peer = answer.at(1).ok_or(Error::Protocol(
        "the authenticator sent no key agreement key",
    ))?;
    pin::agree(protocol, peer)
}

/// A PIN/UV auth token for `permissions` on `rp_id`, from the PIN.
fn pin_token(
    ctap: &mut dyn Ctap,
    info: &Info,
    protocol: Protocol,
    pin: &str,
    permissions: i128,
    rp_id: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let agreement = key_agreement(ctap, protocol)?;
    let pin_hash = Zeroizing::new(Sha256::digest(pin.as_bytes()));
    let pin_hash_enc = protocol.encrypt(&agreement.secret, &pin_hash[..16])?;
    let mut entries = vec![
        (Value::Int(1), Value::Int(protocol.number())),
        (Value::Int(3), agreement.key.clone()),
        (Value::Int(6), Value::Bytes(pin_hash_enc)),
    ];
    if info.permissions {
        entries.push((Value::Int(2), Value::Int(GET_TOKEN_WITH_PERMISSIONS)));
        entries.push((Value::Int(9), Value::Int(permissions)));
        entries.push((Value::Int(10), Value::text(rp_id)));
    } else {
        entries.push((Value::Int(2), Value::Int(GET_PIN_TOKEN)));
    }
    let answer = ctap
        .call(CLIENT_PIN, Some(&Value::map(entries)), &mut |_| {})?
        .ok_or(Error::Protocol("the authenticator sent no PIN token"))?;
    let encrypted = answer
        .at(2)
        .and_then(Value::as_bytes)
        .ok_or(Error::Protocol("the authenticator sent no PIN token"))?;
    let token = protocol.decrypt(&agreement.secret, encrypted)?;
    let good = match protocol {
        Protocol::One => matches!(token.len(), 16 | 32),
        Protocol::Two => token.len() == 32,
    };
    if !good {
        return Err(Error::Protocol("the PIN token has the wrong length"));
    }
    Ok(token)
}

/// Authenticator data (WebAuthn 6.1). Checked to be for the relying party
/// it was parsed for.
pub(crate) struct AuthData {
    pub(crate) flags: u8,
    pub(crate) counter: u32,
    /// With attested credential data: the AAGUID, the id and the key.
    pub(crate) aaguid: Option<[u8; 16]>,
    pub(crate) credential: Option<Vec<u8>>,
    pub(crate) key: Option<Value>,
    pub(crate) extensions: Option<Value>,
}

pub(crate) fn auth_data(bytes: &[u8], rp_id: &str) -> Result<AuthData> {
    let bad = Error::Protocol("the authenticator data is malformed");
    if bytes.len() < 37 {
        return Err(bad);
    }
    if bytes[..32] != Sha256::digest(rp_id.as_bytes())[..] {
        return Err(Error::Protocol(
            "the authenticator answered for another relying party",
        ));
    }
    let flags = bytes[32];
    let counter = u32::from_be_bytes(bytes[33..37].try_into().expect("4 bytes"));
    let mut rest = &bytes[37..];
    let (mut aaguid, mut credential, mut key) = (None, None, None);
    if flags & AT != 0 {
        // AAGUID, the credential id's length and the id, then its key.
        if rest.len() < 18 {
            return Err(bad);
        }
        aaguid = Some(rest[..16].try_into().expect("16 bytes"));
        let length = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
        let after = &rest[18..];
        let id = after
            .get(..length)
            .ok_or(Error::Protocol("the credential id is cut short"))?;
        credential = Some(id.to_vec());
        let (public_key, after) = Value::decode(&after[length..])?;
        key = Some(public_key);
        rest = after;
    }
    let extensions = if flags & ED != 0 {
        Some(Value::decode_all(rest)?)
    } else if rest.is_empty() {
        None
    } else {
        return Err(Error::Protocol(
            "the authenticator data has bytes left over",
        ));
    };
    Ok(AuthData {
        flags,
        counter,
        aaguid,
        credential,
        key,
        extensions,
    })
}

/// Whether authenticator data says the user was present and verified.
pub(crate) fn verified(data: &AuthData) -> bool {
    data.flags & UP != 0 && data.flags & UV != 0
}

/// A new credential, as makeCredential gives it.
pub(crate) struct Made {
    pub(crate) id: Vec<u8>,
    pub(crate) auth_data: Vec<u8>,
    pub(crate) format: String,
    pub(crate) statement: Value,
}

/// Makes a credential for `rp_id` with `hmac-secret` enabled, verified
/// with the PIN, over `client_data_hash`.
pub(crate) fn make_credential(
    ctap: &mut dyn Ctap,
    info: &Info,
    rp_id: &str,
    client_data_hash: &[u8; 32],
    pin: &str,
    waiting: &mut dyn FnMut(Waiting),
) -> Result<Made> {
    let protocol = ready(info)?;
    let token = pin_token(ctap, info, protocol, pin, PERMISSION_MC, rp_id)?;
    let user_id = pin::random::<16>()?;
    let request = Value::map([
        (Value::Int(1), Value::bytes(client_data_hash)),
        (
            Value::Int(2),
            Value::map([(Value::text("id"), Value::text(rp_id))]),
        ),
        (
            Value::Int(3),
            Value::map([
                (Value::text("id"), Value::bytes(&user_id)),
                (Value::text("name"), Value::text("EnclaveMe approver")),
            ]),
        ),
        (
            Value::Int(4),
            Value::Array(vec![Value::map([
                (Value::text("alg"), Value::Int(-7)),
                (Value::text("type"), Value::text("public-key")),
            ])]),
        ),
        (
            Value::Int(6),
            Value::map([(Value::text(HMAC_SECRET), Value::Bool(true))]),
        ),
        (
            Value::Int(8),
            Value::Bytes(protocol.authenticate(&token, client_data_hash)),
        ),
        (Value::Int(9), Value::Int(protocol.number())),
    ]);
    let answer = ctap
        .call(MAKE_CREDENTIAL, Some(&request), waiting)?
        .ok_or(Error::Protocol("the authenticator sent no credential"))?;
    let bytes = answer
        .at(2)
        .and_then(Value::as_bytes)
        .ok_or(Error::Protocol(
            "the authenticator sent no authenticator data",
        ))?;
    let data = auth_data(bytes, rp_id)?;
    let enabled = data
        .extensions
        .as_ref()
        .and_then(|extensions| extensions.field(HMAC_SECRET))
        .and_then(Value::as_bool);
    if enabled != Some(true) {
        return Err(Error::Unsupported("hmac-secret on this credential"));
    }
    Ok(Made {
        id: data
            .credential
            .ok_or(Error::Protocol("the authenticator sent no credential id"))?,
        auth_data: bytes.to_vec(),
        format: answer
            .at(1)
            .and_then(Value::as_text)
            .unwrap_or("none")
            .to_owned(),
        statement: answer.at(3).cloned().unwrap_or(Value::map([])),
    })
}

/// The request for getAssertion with `hmac-secret`, apart from the
/// randomness, which is given.
#[allow(clippy::too_many_arguments)]
pub(crate) fn assertion_request(
    protocol: Protocol,
    rp_id: &str,
    client_data_hash: &[u8; 32],
    credential: &[u8],
    agreement: Option<(&Agreement, Vec<u8>)>,
    token: &[u8],
) -> Value {
    let mut entries = vec![
        (Value::Int(1), Value::text(rp_id)),
        (Value::Int(2), Value::bytes(client_data_hash)),
        (
            Value::Int(3),
            Value::Array(vec![Value::map([
                (Value::text("id"), Value::bytes(credential)),
                (Value::text("type"), Value::text("public-key")),
            ])]),
        ),
        (
            Value::Int(6),
            Value::Bytes(protocol.authenticate(token, client_data_hash)),
        ),
        (Value::Int(7), Value::Int(protocol.number())),
    ];
    if let Some((agreement, salt_enc)) = agreement {
        let salt_auth = protocol.authenticate(&agreement.secret, &salt_enc);
        entries.push((
            Value::Int(4),
            Value::map([(
                Value::text(HMAC_SECRET),
                Value::map([
                    (Value::Int(1), agreement.key.clone()),
                    (Value::Int(2), Value::Bytes(salt_enc)),
                    (Value::Int(3), Value::Bytes(salt_auth)),
                    (Value::Int(4), Value::Int(protocol.number())),
                ]),
            )]),
        ));
    }
    Value::map(entries)
}

/// A getAssertion's answer: the authenticator data, the credential's
/// signature over it and the client data hash, and the `hmac-secret`
/// output if a salt was given.
pub(crate) struct Asserted {
    pub(crate) auth_data: Vec<u8>,
    pub(crate) signature: Vec<u8>,
    pub(crate) output: Option<Zeroizing<[u8; 32]>>,
}

/// An assertion by `credential` over `client_data_hash`, with the user
/// verified by the PIN and a touch, and the `hmac-secret` output for
/// `salt` if one is given.
#[allow(clippy::too_many_arguments)]
pub(crate) fn get_assertion(
    ctap: &mut dyn Ctap,
    info: &Info,
    rp_id: &str,
    credential: &[u8],
    client_data_hash: &[u8; 32],
    salt: Option<&[u8; 32]>,
    pin: &str,
    waiting: &mut dyn FnMut(Waiting),
) -> Result<Asserted> {
    let protocol = ready(info)?;
    let token = pin_token(ctap, info, protocol, pin, PERMISSION_GA, rp_id)?;
    let agreement = match salt {
        Some(salt) => {
            let agreement = key_agreement(ctap, protocol)?;
            let salt_enc = protocol.encrypt(&agreement.secret, salt)?;
            Some((agreement, salt_enc))
        }
        None => None,
    };
    let request = assertion_request(
        protocol,
        rp_id,
        client_data_hash,
        credential,
        agreement
            .as_ref()
            .map(|(agreement, salt_enc)| (agreement, salt_enc.clone())),
        &token,
    );
    let answer = ctap
        .call(GET_ASSERTION, Some(&request), waiting)?
        .ok_or(Error::Protocol("the authenticator sent no assertion"))?;
    let bytes = answer
        .at(2)
        .and_then(Value::as_bytes)
        .ok_or(Error::Protocol(
            "the authenticator sent no authenticator data",
        ))?;
    let data = auth_data(bytes, rp_id)?;
    // Without both, the output would be the other secret (13.9 of the
    // MPC specification), or the touch would not have been asked for.
    if !verified(&data) {
        return Err(Error::Protocol("the authenticator did not verify the user"));
    }
    let signature = answer
        .at(3)
        .and_then(Value::as_bytes)
        .ok_or(Error::Protocol("the authenticator sent no signature"))?
        .to_vec();
    let output = match &agreement {
        None => None,
        Some((agreement, _)) => {
            let encrypted = data
                .extensions
                .as_ref()
                .and_then(|extensions| extensions.field(HMAC_SECRET))
                .and_then(Value::as_bytes)
                .ok_or(Error::Unsupported("hmac-secret on this credential"))?;
            let output = protocol.decrypt(&agreement.secret, encrypted)?;
            let output: [u8; 32] = output
                .as_slice()
                .try_into()
                .map_err(|_| Error::Protocol("the hmac-secret output has the wrong length"))?;
            Some(Zeroizing::new(output))
        }
    };
    Ok(Asserted {
        auth_data: bytes.to_vec(),
        signature,
        output,
    })
}

fn ready(info: &Info) -> Result<Protocol> {
    if !info.extensions.iter().any(|name| name == HMAC_SECRET) {
        return Err(Error::Unsupported("hmac-secret"));
    }
    match info.client_pin {
        None => Err(Error::Unsupported("a PIN")),
        Some(false) => Err(Error::NoPin),
        Some(true) => info
            .protocol()
            .ok_or(Error::Unsupported("PIN protocol one or two")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pin::tests::{hex, scalar, unhex};

    #[test]
    fn the_assertion_request_matches_python_fido2() {
        let authenticator = Value::decode_all(&unhex(
            "a501020338182001215820a62f048f367359809c2d46c2049d7d7bf268c3c073c472753cb18a24a8ad20b1\
             225820caccf8104b666795c7f35dac9dc444b3c2c61978198c49859955b99956da5edb",
        ))
        .unwrap();
        let agreement = pin::agree_with(Protocol::Two, &scalar(0x1111), &authenticator).unwrap();
        let mut request = assertion_request(
            Protocol::Two,
            "example.org",
            &Sha256::digest(b"cdh").into(),
            &[7; 16],
            Some((&agreement, vec![1; 48])),
            &[0; 32],
        );
        // The MACs are made from the secret; reference/vectors.py gives
        // fixed bytes in their place, to check the layout alone.
        if let Value::Map(entries) = &mut request {
            for (key, value) in entries.iter_mut() {
                match key {
                    Value::Int(6) => *value = Value::bytes(&[3; 32]),
                    Value::Int(4) => {
                        if let Value::Map(outer) = value
                            && let Value::Map(inner) = &mut outer[0].1
                        {
                            inner[2].1 = Value::bytes(&[2; 32]);
                        }
                    }
                    _ => {}
                }
            }
        }
        let mut bytes = vec![GET_ASSERTION];
        bytes.extend_from_slice(&request.encode());
        assert_eq!(
            hex(&bytes),
            "02a6016b6578616d706c652e6f72670258208d2879f8b70960bb38cb9eeb42d50003ddf169edbd660194ce\
             9952b8fb33668d0381a2626964500707070707070707070707070707070764747970656a7075626c6963\
             2d6b657904a16b686d61632d736563726574a401a5010203381820012158200dcc7648c78a3118f26128\
             66fe83ef19f40304f623399e1211a10f2b3d1c05cf22582030e8027677bcb912943e99ff71140ea9bc24\
             713be1b75c31ff4054724c4f9d00025830010101010101010101010101010101010101010101010101010\
             10101010101010101010101010101010101010101010103582002020202020202020202020202020202\
             02020202020202020202020202020202040206582003030303030303030303030303030303030303030303\
             030303030303030303030702"
        );
    }

    #[test]
    fn get_info_is_read() {
        let answer = Value::map([
            (
                Value::Int(2),
                Value::Array(vec![Value::text("credProtect"), Value::text("hmac-secret")]),
            ),
            (
                Value::Int(4),
                Value::map([
                    (Value::text("clientPin"), Value::Bool(true)),
                    (Value::text("pinUvAuthToken"), Value::Bool(true)),
                ]),
            ),
            (
                Value::Int(6),
                Value::Array(vec![Value::Int(2), Value::Int(1)]),
            ),
        ]);
        let info = Info::read(&answer);
        assert_eq!(info.client_pin, Some(true));
        assert!(info.permissions);
        assert_eq!(info.protocol(), Some(Protocol::Two));
        // A CTAP 2.0 key with a PIN and no list of protocols has the first.
        let old = Info::read(&Value::map([(
            Value::Int(4),
            Value::map([(Value::text("clientPin"), Value::Bool(false))]),
        )]));
        assert_eq!(
            (old.client_pin, old.protocol()),
            (Some(false), Some(Protocol::One))
        );
    }
}
