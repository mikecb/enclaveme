//! The TPM commands this backend needs.

use std::fmt;
use std::io;

use enclaveme_core::Error;
use enclaveme_core::soft::Seed;
use tpm2_protocol::basic::TpmHandle;
use tpm2_protocol::data::{
    Tpm2bAuth, Tpm2bData, Tpm2bDigest, Tpm2bMaxBuffer, Tpm2bNonce, Tpm2bSensitiveData, TpmAlgId,
    TpmRc, TpmRcBase, TpmRh, TpmSt, TpmaObject, TpmaSession, TpmlPcrSelection, TpmsAuthCommand,
    TpmsKeyedhashParms, TpmsSchemeHash, TpmsSensitiveCreate, TpmtKeyedhashScheme, TpmtPublic,
    TpmuKeyedhashScheme, TpmuPublicId, TpmuPublicParms,
};
use tpm2_protocol::data::{Tpm2bPrivate, Tpm2bPublic};
use tpm2_protocol::frame::{
    TpmCreateCommand, TpmCreatePrimaryCommand, TpmCreatePrimaryResponse, TpmCreateResponse,
    TpmFlushContextCommand, TpmFlushContextResponse, TpmFrame, TpmHmacCommand, TpmLoadCommand,
    TpmLoadResponse, TpmReadPublicCommand, TpmReadPublicResponse, TpmResponse, TpmUnmarshalBody,
    tpm_marshal_command,
};
use tpm2_protocol::{TpmError, TpmMarshal, TpmUnmarshal, TpmWriter};
use zeroize::Zeroizing;

use crate::transport::{MAX_FRAME, Transport};

/// Why a command did not produce a result.
#[derive(Debug)]
pub(crate) enum Failure {
    /// The transport failed.
    Io(io::Error),
    /// A command could not be encoded or a response could not be decoded.
    Protocol(TpmError),
    /// The TPM refused the command.
    Refused(&'static str, TpmRc),
    /// The TPM answered with something other than what was asked for.
    Unexpected(&'static str),
    /// The owner hierarchy has a password, and there is no storage root key
    /// to fall back on.
    OwnerPassword,
    /// A stored wrapped key could not be decoded.
    Damaged,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::Io(e) => write!(f, "talking to the TPM: {e}"),
            Failure::Protocol(e) => write!(f, "TPM message: {e}"),
            Failure::Refused(command, rc) => write!(f, "{command}: {rc}"),
            Failure::Unexpected(what) => write!(f, "the TPM returned {what}"),
            Failure::OwnerPassword => f.write_str(
                "the owner hierarchy has a password and there is no storage root key at 0x81000001",
            ),
            Failure::Damaged => f.write_str("a wrapped TPM key in a key record is damaged"),
        }
    }
}

impl std::error::Error for Failure {}

impl From<TpmError> for Failure {
    fn from(e: TpmError) -> Self {
        Failure::Protocol(e)
    }
}

impl From<Failure> for Error {
    fn from(failure: Failure) -> Self {
        match &failure {
            // The owner hierarchy, or the storage root key, has a password.
            // Supplying one is not supported.
            Failure::Refused(_, rc) if is_auth(*rc) => Error::AuthRequired,
            Failure::OwnerPassword => Error::AuthRequired,
            Failure::Damaged => Error::Store(failure.to_string()),
            _ => Error::Backend(Box::new(failure)),
        }
    }
}

fn is_auth(rc: TpmRc) -> bool {
    matches!(rc.base(), TpmRcBase::BadAuth | TpmRcBase::AuthFail)
}

/// Where operating systems keep the storage root key (SRK), by TCG
/// convention. Windows and `systemd-cryptenroll` both put one here.
const SRK: u32 = 0x8100_0001;

/// An open TPM, holding this library's HMAC key where it can.
pub(crate) struct Tpm {
    transport: Box<dyn Transport>,
    /// The derived primary HMAC key, or `None` if the owner hierarchy has a
    /// password. Keys are then made under the storage root key instead.
    key: Option<TpmHandle>,
}

impl Tpm {
    /// Takes over a connection and loads the HMAC key, or, if the owner
    /// hierarchy has a password, checks that there is a storage root key to
    /// make keys under instead.
    pub fn new(mut transport: Box<dyn Transport>) -> Result<Self, Failure> {
        let key = match create_key(transport.as_mut()) {
            Ok(key) => Some(key),
            Err(Failure::Refused(_, rc)) if is_auth(rc) => {
                if !storage_root_present(transport.as_mut())? {
                    return Err(Failure::OwnerPassword);
                }
                None
            }
            Err(e) => return Err(e),
        };
        Ok(Tpm { transport, key })
    }

    /// Whether the derived primary key is available. If not, keys are made
    /// with [`Tpm::create_wrapped`].
    pub fn has_primary(&self) -> bool {
        self.key.is_some()
    }

    /// HMAC-SHA-256 of `data` under the derived primary key, computed by the
    /// TPM.
    pub fn hmac(&mut self, data: &[u8]) -> Result<Seed, Failure> {
        let key = self.key.ok_or(Failure::OwnerPassword)?;
        match hmac(self.transport.as_mut(), key, data) {
            // The TPM no longer has the key loaded, for example after it was
            // reset. The key is derived from the TPM's own seed, so creating
            // it again gives the same key.
            Err(Failure::Refused(_, rc))
                if matches!(rc.base(), TpmRcBase::Handle | TpmRcBase::ReferenceH0) =>
            {
                let key = create_key(self.transport.as_mut())?;
                self.key = Some(key);
                hmac(self.transport.as_mut(), key, data)
            }
            result => result,
        }
    }

    /// Has the TPM make a new HMAC-SHA-256 key under the storage root key,
    /// and returns it wrapped: its public area, then its private area, which
    /// the TPM has encrypted with the storage root key's symmetric key. Only
    /// this TPM can load it again.
    pub fn create_wrapped(&mut self) -> Result<Vec<u8>, Failure> {
        let command = TpmCreateCommand {
            handles: [TpmHandle::new(SRK)],
            in_sensitive: TpmsSensitiveCreate {
                user_auth: Tpm2bAuth::default(),
                data: Tpm2bSensitiveData::default(),
            }
            .into(),
            in_public: hmac_template(&[])?.into(),
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
        };
        let response: TpmCreateResponse =
            run(self.transport.as_mut(), "TPM2_Create", &command, true)?;
        let mut buffer = [0u8; MAX_FRAME];
        let mut writer = TpmWriter::new(&mut buffer);
        response.out_public.marshal(&mut writer)?;
        response.out_private.marshal(&mut writer)?;
        let len = writer.len();
        Ok(buffer[..len].to_vec())
    }

    /// HMAC-SHA-256 of `data` under a key from [`Tpm::create_wrapped`].
    pub fn hmac_wrapped(&mut self, wrapped: &[u8], data: &[u8]) -> Result<Seed, Failure> {
        let (public, rest) = Tpm2bPublic::unmarshal(wrapped).map_err(|_| Failure::Damaged)?;
        let (private, rest) = Tpm2bPrivate::unmarshal(rest).map_err(|_| Failure::Damaged)?;
        if !rest.is_empty() {
            return Err(Failure::Damaged);
        }
        let command = TpmLoadCommand {
            handles: [TpmHandle::new(SRK)],
            in_private: private,
            in_public: public,
        };
        let response: TpmLoadResponse = run(self.transport.as_mut(), "TPM2_Load", &command, true)?;
        let key = response.handles[0];
        let result = hmac(self.transport.as_mut(), key, data);
        flush(self.transport.as_mut(), key);
        result
    }
}

impl Drop for Tpm {
    fn drop(&mut self) {
        // Frees the key's slot. A resource manager does this anyway when the
        // connection closes; a bare TPM does not.
        if let Some(key) = self.key {
            flush(self.transport.as_mut(), key);
        }
    }
}

fn flush(transport: &mut dyn Transport, key: TpmHandle) {
    let command = TpmFlushContextCommand {
        handles: [],
        flush_handle: key,
    };
    let _ = run::<_, TpmFlushContextResponse>(transport, "TPM2_FlushContext", &command, false);
}

/// Whether there is a storage root key that keys can be made under: a
/// restricted decryption key at [`SRK`].
fn storage_root_present(transport: &mut dyn Transport) -> Result<bool, Failure> {
    let command = TpmReadPublicCommand {
        handles: [TpmHandle::new(SRK)],
    };
    match run::<_, TpmReadPublicResponse>(transport, "TPM2_ReadPublic", &command, false) {
        Ok(response) => {
            let attributes = response.out_public.inner.object_attributes;
            Ok(attributes.contains(TpmaObject::RESTRICTED)
                && attributes.contains(TpmaObject::DECRYPT))
        }
        Err(Failure::Refused(_, rc)) if matches!(rc.base(), TpmRcBase::Handle) => Ok(false),
        Err(e) => Err(e),
    }
}

/// The template of every HMAC key this library has the TPM make: an
/// HMAC-SHA-256 key that cannot leave the TPM and needs no password.
fn hmac_template(unique: &[u8]) -> Result<TpmtPublic, Failure> {
    let mut attributes = TpmaObject::empty();
    attributes.set_bits(
        (TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::USER_WITH_AUTH
            | TpmaObject::NO_DA
            | TpmaObject::SIGN_ENCRYPT)
            .bits(),
    );
    Ok(TpmtPublic {
        object_type: TpmAlgId::KeyedHash,
        name_alg: TpmAlgId::Sha256,
        object_attributes: attributes,
        auth_policy: Tpm2bDigest::default(),
        parameters: TpmuPublicParms::KeyedHash(TpmsKeyedhashParms {
            scheme: TpmtKeyedhashScheme {
                scheme: TpmAlgId::Hmac,
                details: TpmuKeyedhashScheme::Hmac(TpmsSchemeHash {
                    hash_alg: TpmAlgId::Sha256,
                }),
            },
        }),
        unique: TpmuPublicId::KeyedHash(Tpm2bDigest::try_from(unique)?),
    })
}

/// Makes the key every seed comes from: an HMAC-SHA-256 key that never
/// leaves the TPM.
///
/// It is a primary key, which the TPM derives from the owner hierarchy's
/// seed and this template. The same template gives the same key every time,
/// so nothing needs storing, and clearing the TPM destroys it.
fn create_key(transport: &mut dyn Transport) -> Result<TpmHandle, Failure> {
    /// Part of the template, so part of what the key is derived from.
    /// Changing it gives a different key.
    const LABEL: &[u8; 32] = b"enclaveme/v1/tpm/hmac-key\0\0\0\0\0\0\0";

    let command = TpmCreatePrimaryCommand {
        handles: [TpmHandle::new(TpmRh::Owner.value())],
        in_sensitive: TpmsSensitiveCreate {
            user_auth: Tpm2bAuth::default(),
            data: Tpm2bSensitiveData::default(),
        }
        .into(),
        in_public: hmac_template(LABEL)?.into(),
        outside_info: Tpm2bData::default(),
        creation_pcr: TpmlPcrSelection::default(),
    };
    let response: TpmCreatePrimaryResponse = run(transport, "TPM2_CreatePrimary", &command, true)?;
    Ok(response.handles[0])
}

fn hmac(transport: &mut dyn Transport, key: TpmHandle, data: &[u8]) -> Result<Seed, Failure> {
    let command = TpmHmacCommand {
        handles: [key],
        buffer: Tpm2bMaxBuffer::try_from(data)?,
        hash_alg: TpmAlgId::Sha256,
    };
    let reply = exchange(transport, "TPM2_HMAC", &command, true)?;
    // Read in place rather than decoded into a value of its own, so that the
    // only copies of the seed are the reply, wiped when dropped, and the one
    // returned. The body is a 4-byte parameter size, then the HMAC with a
    // 2-byte length, then the session area.
    let mut seed = Seed::default();
    let hmac = reply
        .frame()?
        .body()
        .get(4..6 + seed.len())
        .filter(|sized| sized[..2] == [0, 32])
        .map(|sized| &sized[2..])
        .ok_or(Failure::Unexpected("an HMAC of the wrong length"))?;
    seed.copy_from_slice(hmac);
    Ok(seed)
}

/// A successful response, wiped when dropped.
struct Reply {
    buffer: Zeroizing<[u8; MAX_FRAME]>,
    len: usize,
}

impl Reply {
    fn frame(&self) -> Result<&TpmResponse, Failure> {
        Ok(TpmResponse::cast(&self.buffer[..self.len])?)
    }
}

/// Sends one command and decodes its response.
fn run<C: TpmFrame, R: TpmUnmarshalBody>(
    transport: &mut dyn Transport,
    name: &'static str,
    command: &C,
    authorized: bool,
) -> Result<R, Failure> {
    let reply = exchange(transport, name, command, authorized)?;
    Ok(reply.frame()?.unmarshal::<R>()?)
}

/// Sends one command and returns the response if the TPM accepted it.
/// `authorized` commands carry the empty password for their first handle.
fn exchange<C: TpmFrame>(
    transport: &mut dyn Transport,
    name: &'static str,
    command: &C,
    authorized: bool,
) -> Result<Reply, Failure> {
    let mut out = Zeroizing::new([0u8; MAX_FRAME]);
    let mut writer = TpmWriter::new(out.as_mut_slice());
    if authorized {
        let password = TpmsAuthCommand {
            session_handle: TpmHandle::new(TpmRh::Pw.value()),
            nonce: Tpm2bNonce::default(),
            session_attributes: TpmaSession::empty(),
            hmac: Tpm2bAuth::default(),
        };
        tpm_marshal_command(command, TpmSt::Sessions, &[password], &mut writer)?;
    } else {
        tpm_marshal_command(command, TpmSt::NoSessions, &[], &mut writer)?;
    }
    let sent = writer.len();

    let mut reply = Reply {
        buffer: Zeroizing::new([0u8; MAX_FRAME]),
        len: 0,
    };
    reply.len = transport
        .transact(&out[..sent], reply.buffer.as_mut_slice())
        .map_err(Failure::Io)?;
    if reply.len > MAX_FRAME {
        return Err(Failure::Unexpected("more than fits in a response"));
    }
    let rc = reply.frame()?.rc()?;
    if rc.base() != TpmRcBase::Success {
        return Err(Failure::Refused(name, rc));
    }
    Ok(reply)
}
