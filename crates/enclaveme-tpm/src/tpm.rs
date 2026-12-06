//! The three TPM commands this backend needs.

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
use tpm2_protocol::frame::{
    TpmCreatePrimaryCommand, TpmCreatePrimaryResponse, TpmFlushContextCommand,
    TpmFlushContextResponse, TpmFrame, TpmHmacCommand, TpmResponse, TpmUnmarshalBody,
    tpm_marshal_command,
};
use tpm2_protocol::{TpmError, TpmWriter};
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
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::Io(e) => write!(f, "talking to the TPM: {e}"),
            Failure::Protocol(e) => write!(f, "TPM message: {e}"),
            Failure::Refused(command, rc) => write!(f, "{command}: {rc}"),
            Failure::Unexpected(what) => write!(f, "the TPM returned {what}"),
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
            // The owner hierarchy has a password. Supplying one is not
            // supported yet.
            Failure::Refused(_, rc)
                if matches!(rc.base(), TpmRcBase::BadAuth | TpmRcBase::AuthFail) =>
            {
                Error::AuthRequired
            }
            _ => Error::Backend(Box::new(failure)),
        }
    }
}

/// An open TPM holding this library's HMAC key.
pub(crate) struct Tpm {
    transport: Box<dyn Transport>,
    key: TpmHandle,
}

impl Tpm {
    /// Takes over a connection and loads the HMAC key.
    pub fn new(mut transport: Box<dyn Transport>) -> Result<Self, Failure> {
        let key = create_key(transport.as_mut())?;
        Ok(Tpm { transport, key })
    }

    /// HMAC-SHA-256 of `data` under the key, computed by the TPM.
    pub fn hmac(&mut self, data: &[u8]) -> Result<Seed, Failure> {
        match hmac(self.transport.as_mut(), self.key, data) {
            // The TPM no longer has the key loaded, for example after it was
            // reset. The key is derived from the TPM's own seed, so creating
            // it again gives the same key.
            Err(Failure::Refused(_, rc))
                if matches!(rc.base(), TpmRcBase::Handle | TpmRcBase::ReferenceH0) =>
            {
                self.key = create_key(self.transport.as_mut())?;
                hmac(self.transport.as_mut(), self.key, data)
            }
            result => result,
        }
    }
}

impl Drop for Tpm {
    fn drop(&mut self) {
        // Frees the key's slot. A resource manager does this anyway when the
        // connection closes; a bare TPM does not.
        let command = TpmFlushContextCommand {
            handles: [],
            flush_handle: self.key,
        };
        let _ = run::<_, TpmFlushContextResponse>(
            self.transport.as_mut(),
            "TPM2_FlushContext",
            &command,
            false,
        );
    }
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
    let template = TpmtPublic {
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
        unique: TpmuPublicId::KeyedHash(Tpm2bDigest::try_from(LABEL.as_slice())?),
    };
    let command = TpmCreatePrimaryCommand {
        handles: [TpmHandle::new(TpmRh::Owner.value())],
        in_sensitive: TpmsSensitiveCreate {
            user_auth: Tpm2bAuth::default(),
            data: Tpm2bSensitiveData::default(),
        }
        .into(),
        in_public: template.into(),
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
