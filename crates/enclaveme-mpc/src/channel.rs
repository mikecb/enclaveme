//! An encrypted, authenticated channel between two programs: `SPEC.md`,
//! section 3.
//!
//! A [`Channel`] carries messages over any connection that delivers bytes
//! in order, such as a `TcpStream`. Nobody in between can read, change,
//! replay or reorder them, including someone who records the traffic now
//! and has a quantum computer later.
//!
//! It is TLS 1.3, by `rustls`, with every choice fixed: X25519 and
//! ML-KEM-768 together for the keys, ML-DSA-87 identity keys used directly
//! in place of certificates, and AES-256-GCM. This module is the
//! configuration and the check that the other side holds the expected key;
//! the cryptography is the library's.
//!
//! The side that opens the connection calls [`Channel::connect`] with the
//! identity key it expects the other side to have. The other side calls
//! [`Channel::accept`] with its [`Identity`]. The side that connects may
//! prove an identity of its own or stay anonymous.
//!
//! ```no_run
//! use std::net::{TcpListener, TcpStream};
//! use enclaveme_mpc::channel::{Channel, Identity};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let (identity, their_key): (Identity, Vec<u8>) = todo!();
//! // One side:
//! let (stream, _) = TcpListener::bind("0.0.0.0:7000")?.accept()?;
//! let mut channel = Channel::accept(stream, &identity)?;
//! while let Some(message) = channel.receive()? {
//!     channel.send(&message)?;
//! }
//!
//! // The other:
//! let stream = TcpStream::connect("party-1.example:7000")?;
//! let mut channel = Channel::connect(stream, &their_key, None)?;
//! channel.send(b"hello")?;
//! # Ok(())
//! # }
//! ```
//!
//! # Rules for using it
//!
//! - Get the other side's identity key from somewhere you trust.
//! - Use an identity key for nothing else.
//! - Time limits are yours to set, on the connection underneath.

use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;

use enclaveme_core::{Algorithm, Error, KeyEnclave, KeyName, KeyPolicy, Result, SigAlgorithm};
use enclaveme_verify::Verified;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{AlwaysResolvesClientRawPublicKeys, ResolvesClientCert, Resumption};
use rustls::crypto::{CryptoProvider, aws_lc_rs, verify_tls13_signature_with_raw_key};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{AlwaysResolvesServerRawPublicKeys, NoServerSessionStorage};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, ConnectionCommon, DigitallySignedStruct,
    DistinguishedName, NamedGroup, PeerMisbehaved, ServerConfig, ServerConnection,
    SignatureAlgorithm, SignatureScheme, StreamOwned,
};
use zeroize::Zeroizing;

/// Length of an identity public key (ML-DSA-87), in bytes.
pub const IDENTITY_KEY_LEN: usize = 2592;
/// Length of a signature made with an identity key, in bytes.
pub const SIGNATURE_LEN: usize = 4627;
/// The longest message a channel carries, in bytes.
pub const MAX_MESSAGE_LEN: usize = 1 << 20;
/// Length of a channel's binding, in bytes.
pub const BINDING_LEN: usize = 32;

/// What comes before an ML-DSA-87 public key in its SubjectPublicKeyInfo.
const SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x13, 0x03, 0x82, 0x0a, 0x21, 0x00,
];
const SCHEME: SignatureScheme = SignatureScheme::ML_DSA_87;
const GROUP: NamedGroup = NamedGroup::X25519MLKEM768;
const ALPN: &[u8] = b"enclaveme/1";

type Sign = dyn Fn(&[u8]) -> Result<Vec<u8>> + Send + Sync;

/// A long-term identity: an ML-DSA-87 public key and something that signs
/// with its private half.
///
/// Use the key for nothing else. Everything this crate has it sign starts
/// with a fixed text of its own; a key that also signs other things could
/// be led into signing something that reads as one of these messages.
///
/// The private key can live anywhere, for example in the machine's own
/// enclave:
///
/// ```ignore
/// let key = enclaveme::detect()?.signing_key("identity")?; // ML-DSA-87
/// let identity = Identity::new(key.public_key().as_bytes(), move |message| key.sign(message))?;
/// ```
#[derive(Clone)]
pub struct Identity {
    public_key: Arc<[u8]>,
    sign: Arc<Sign>,
}

impl Identity {
    /// An identity with this ML-DSA-87 public key, whose signatures `sign`
    /// makes. Signatures are over the message as given, with an empty
    /// context string.
    pub fn new(
        public_key: &[u8],
        sign: impl Fn(&[u8]) -> Result<Vec<u8>> + Send + Sync + 'static,
    ) -> Result<Self> {
        if public_key.len() != IDENTITY_KEY_LEN {
            return Err(NOT_A_KEY);
        }
        Ok(Identity {
            public_key: public_key.into(),
            sign: Arc::new(sign),
        })
    }

    /// The identity whose key is the ML-DSA-87 signing key called `name`
    /// in `keys`, which is made if it does not exist yet.
    ///
    /// The private key stays wherever `keys` holds it: in a TPM-sealed
    /// record, in an enclave's memory, or split across a group.
    pub fn from_key(keys: Arc<dyn KeyEnclave>, name: &KeyName) -> Result<Self> {
        let algorithm = Algorithm::Sig(SigAlgorithm::MlDsa87);
        let info = match keys.load(name) {
            Err(Error::KeyNotFound) => match keys.generate(name, algorithm, &KeyPolicy::new()) {
                // Someone else made it in the meantime.
                Err(Error::KeyExists) => keys.load(name)?,
                other => other?,
            },
            other => other?,
        };
        if info.algorithm != algorithm {
            return Err(Error::AlgorithmMismatch {
                existing: info.algorithm.name(),
            });
        }
        let name = name.clone();
        Identity::new(&info.public_key, move |message| keys.sign(&name, message))
    }

    /// The public key others know this identity by.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let signature = (self.sign)(message)?;
        if signature.len() != SIGNATURE_LEN {
            return Err(Error::InvalidInput(
                "the identity did not make an ML-DSA-87 signature",
            ));
        }
        Ok(signature)
    }

    /// The identity as TLS presents it: its key, and the means to sign.
    fn certified(&self) -> Arc<CertifiedKey> {
        let key = CertificateDer::from(spki(&self.public_key));
        Arc::new(CertifiedKey::new(vec![key], Arc::new(TlsKey(self.clone()))))
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identity(..)")
    }
}

const NOT_A_KEY: Error = Error::InvalidInput("an identity key is an ML-DSA-87 public key");

/// An identity public key as it travels in TLS (3.2).
fn spki(public_key: &[u8]) -> Vec<u8> {
    [&SPKI_PREFIX[..], public_key].concat()
}

/// The identity public key in what a TLS peer presented, if that is what
/// it is.
fn identity_key(presented: &[u8]) -> Option<&[u8]> {
    let key = presented.strip_prefix(&SPKI_PREFIX)?;
    (key.len() == IDENTITY_KEY_LEN).then_some(key)
}

/// An [`Identity`] signing a TLS handshake.
#[derive(Debug)]
struct TlsKey(Identity);

impl SigningKey for TlsKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SCHEME)
            .then(|| Box::new(TlsKey(self.0.clone())) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(spki(&self.0.public_key)))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0) // as rustls's own ML-DSA keys report
    }
}

impl Signer for TlsKey {
    fn sign(&self, message: &[u8]) -> core::result::Result<Vec<u8>, rustls::Error> {
        self.0
            .sign(message)
            .map_err(|error| rustls::Error::General(error.to_string()))
    }

    fn scheme(&self) -> SignatureScheme {
        SCHEME
    }
}

/// Checks a signature made by the identity with this public key over the
/// concatenation of `parts`.
pub(crate) fn verify(public_key: &[u8], parts: &[&[u8]], signature: &[u8]) -> Result<()> {
    enclaveme_core::soft::verify(
        enclaveme_core::SigAlgorithm::MlDsa87,
        public_key,
        &parts.concat(),
        signature,
    )
}

/// The one choice of algorithms a channel allows (3.3).
fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    })
}

/// Verifies a TLS 1.3 handshake signature made with an identity key.
fn handshake_signature(
    message: &[u8],
    key: &CertificateDer<'_>,
    signature: &DigitallySignedStruct,
) -> core::result::Result<HandshakeSignatureValid, rustls::Error> {
    if signature.scheme != SCHEME {
        return Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
    }
    verify_tls13_signature_with_raw_key(
        message,
        &SubjectPublicKeyInfoDer::from(key.as_ref()),
        signature,
        &aws_lc_rs::default_provider().signature_verification_algorithms,
    )
}

fn no_tls12() -> core::result::Result<HandshakeSignatureValid, rustls::Error> {
    Err(rustls::Error::General("TLS 1.2 is not used".into()))
}

/// The initiator's check of the responder: it presents exactly the key the
/// initiator expects.
#[derive(Debug)]
struct ExpectedResponder(Vec<u8>);

impl ServerCertVerifier for ExpectedResponder {
    fn verify_server_cert(
        &self,
        presented: &CertificateDer<'_>,
        others: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> core::result::Result<ServerCertVerified, rustls::Error> {
        if presented.as_ref() != self.0 || !others.is_empty() {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> core::result::Result<HandshakeSignatureValid, rustls::Error> {
        no_tls12()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        key: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> core::result::Result<HandshakeSignatureValid, rustls::Error> {
        handshake_signature(message, key, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SCHEME]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// The responder's check of an initiator that presents a key: it is an
/// identity key, and (by the signature TLS then requires) the initiator
/// holds it. Whose key it is, is for the application.
#[derive(Debug)]
struct AnyInitiator;

impl ClientCertVerifier for AnyInitiator {
    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        presented: &CertificateDer<'_>,
        others: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> core::result::Result<ClientCertVerified, rustls::Error> {
        if identity_key(presented).is_none() || !others.is_empty() {
            return Err(CertificateError::BadEncoding.into());
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> core::result::Result<HandshakeSignatureValid, rustls::Error> {
        no_tls12()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        key: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> core::result::Result<HandshakeSignatureValid, rustls::Error> {
        handshake_signature(message, key, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SCHEME]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// An initiator with no identity. It still says that a raw public key is
/// the only kind it could present, as the responder requires, and then
/// presents none.
#[derive(Debug)]
struct Anonymous;

impl ResolvesClientCert for Anonymous {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        None
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }

    fn has_certs(&self) -> bool {
        false
    }
}

fn client_config(responder: &[u8], identity: Option<&Identity>) -> Result<ClientConfig> {
    let config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls)?
        .dangerous() // "dangerous" because the check of the server is ours: see ExpectedResponder
        .with_custom_certificate_verifier(Arc::new(ExpectedResponder(spki(responder))));
    let mut config = match identity {
        Some(identity) => config.with_client_cert_resolver(Arc::new(
            AlwaysResolvesClientRawPublicKeys::new(identity.certified()),
        )),
        None => config.with_client_cert_resolver(Arc::new(Anonymous)),
    };
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.enable_sni = false;
    config.resumption = Resumption::disabled();
    Ok(config)
}

fn server_config(identity: &Identity) -> Result<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls)?
        .with_client_cert_verifier(Arc::new(AnyInitiator))
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(
            identity.certified(),
        )));
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    Ok(config)
}

/// Runs the TLS handshake to its end and checks that it settled on what
/// the profile says.
fn handshake<D>(connection: &mut ConnectionCommon<D>, stream: &mut impl ReadWrite) -> Result<()> {
    while connection.is_handshaking() {
        connection.complete_io(stream).map_err(io)?;
    }
    while connection.wants_write() {
        connection.write_tls(stream).map_err(io)?;
    }
    stream.flush().map_err(io)?;

    let group = connection
        .negotiated_key_exchange_group()
        .map(|group| group.name());
    if group != Some(GROUP) || connection.alpn_protocol() != Some(ALPN) {
        return Err(Error::InvalidInput(
            "the other side is not speaking this channel's protocol",
        ));
    }
    Ok(())
}

/// The `tls-exporter` channel binding of RFC 9266 (3.9).
fn binding<D>(connection: &ConnectionCommon<D>) -> Result<[u8; BINDING_LEN]> {
    connection
        .export_keying_material([0; BINDING_LEN], b"EXPORTER-Channel-Binding", Some(&[]))
        .map_err(tls)
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// Something rustls or the connection under it reported.
fn io(error: std::io::Error) -> Error {
    if error
        .get_ref()
        .is_some_and(|inner| inner.is::<rustls::Error>())
    {
        let inner = error.into_inner().expect("checked just above");
        return tls(*inner.downcast().expect("checked just above"));
    }
    Error::Backend(Box::new(error))
}

fn tls(error: rustls::Error) -> Error {
    match error {
        // The other side is not who it should be, or cannot prove it.
        rustls::Error::InvalidCertificate(_) => Error::VerificationFailed,
        other => Error::Backend(Box::new(other)),
    }
}

/// The TLS connection of either side.
enum Tls<S: Read + Write> {
    Initiator(StreamOwned<ClientConnection, S>),
    Responder(StreamOwned<ServerConnection, S>),
}

impl<S: Read + Write> Tls<S> {
    fn stream(&mut self) -> &mut dyn ReadWrite {
        match self {
            Tls::Initiator(stream) => stream,
            Tls::Responder(stream) => stream,
        }
    }

    /// Says goodbye, without waiting for an answer.
    fn close(&mut self) {
        fn close<D>(connection: &mut ConnectionCommon<D>, stream: &mut impl ReadWrite) {
            connection.send_close_notify();
            while connection.wants_write() && connection.write_tls(stream).is_ok() {}
            let _ = stream.flush();
        }
        match self {
            Tls::Initiator(stream) => close(&mut stream.conn, &mut stream.sock),
            Tls::Responder(stream) => close(&mut stream.conn, &mut stream.sock),
        }
    }
}

/// What the side that accepted a channel knows of the side that opened
/// it: `SPEC.md`, 6.2.
///
/// The key and the evidence are proved. The address is not: it is the
/// last hop's, and whatever the network in between makes it. Use it to
/// narrow who is welcome, never as the only thing that says who they are.
#[derive(Clone, Debug)]
pub struct Caller {
    key: Option<Vec<u8>>,
    binding: [u8; BINDING_LEN],
    address: Option<SocketAddr>,
    evidence: Option<Verified>,
}

impl Caller {
    /// Whoever opened `channel`.
    pub fn of<S: Read + Write>(channel: &Channel<S>) -> Self {
        Self::new(channel.peer(), *channel.binding())
    }

    pub(crate) fn new(key: Option<&[u8]>, binding: [u8; BINDING_LEN]) -> Self {
        Caller {
            key: key.map(<[u8]>::to_vec),
            binding,
            address: None,
            evidence: None,
        }
    }

    /// Says where the channel's connection came from, for whoever accepted
    /// it and knows.
    pub fn at(mut self, address: SocketAddr) -> Self {
        self.address = Some(address);
        self
    }

    /// The identity key the caller proved in opening the channel; `None`
    /// if it proved none.
    pub fn key(&self) -> Option<&[u8]> {
        self.key.as_deref()
    }

    /// The network address the connection came from, if known.
    pub fn address(&self) -> Option<SocketAddr> {
        self.address
    }

    /// What the caller's evidence showed, once it has vouched for its
    /// identity key on this channel (`SPEC.md`, section 7): its levels,
    /// the measurement of its code, and what else the hardware says of the
    /// place, such as [which machine](Verified::machine) it is on.
    pub fn evidence(&self) -> Option<&Verified> {
        self.evidence.as_ref()
    }

    pub(crate) fn binding(&self) -> &[u8; BINDING_LEN] {
        &self.binding
    }

    /// Records that the caller has vouched, and what its evidence showed.
    pub(crate) fn vouched(&mut self, evidence: Verified) {
        self.evidence = Some(evidence);
    }
}

const CLOSED: Error = Error::InvalidInput("the channel has failed and cannot be used");

/// An open channel over the connection `S`.
///
/// Dropping it tells the other side that it has ended.
pub struct Channel<S: Read + Write> {
    tls: Tls<S>,
    peer: Option<Vec<u8>>,
    binding: [u8; BINDING_LEN],
    failed: bool,
}

impl<S: Read + Write> Channel<S> {
    /// Opens a channel over `stream` to the holder of the identity key
    /// `responder`, proving `identity` to it, or nothing if there is none.
    ///
    /// Fails with [`Error::VerificationFailed`] if the other side is not
    /// the holder of that key.
    pub fn connect(mut stream: S, responder: &[u8], identity: Option<&Identity>) -> Result<Self> {
        if responder.len() != IDENTITY_KEY_LEN {
            return Err(NOT_A_KEY);
        }
        let config = client_config(responder, identity)?;
        // TLS wants a name for the server. None is sent or checked: the
        // server is known by its key.
        let name = ServerName::try_from("responder.invalid").expect("a valid DNS name");
        let mut connection = ClientConnection::new(Arc::new(config), name).map_err(tls)?;
        handshake(&mut connection, &mut stream)?;
        Ok(Channel {
            binding: binding(&connection)?,
            tls: Tls::Initiator(StreamOwned::new(connection, stream)),
            peer: Some(responder.to_vec()),
            failed: false,
        })
    }

    /// Answers a channel opened over `stream`, proving `identity` to the
    /// other side.
    ///
    /// Afterwards [`peer`](Self::peer) says which identity the other side
    /// proved, if any. Whether that one is welcome is for the caller to
    /// decide.
    pub fn accept(mut stream: S, identity: &Identity) -> Result<Self> {
        let config = server_config(identity)?;
        let mut connection = ServerConnection::new(Arc::new(config)).map_err(tls)?;
        handshake(&mut connection, &mut stream)?;
        let peer = connection
            .peer_certificates()
            .and_then(|presented| identity_key(presented.first()?))
            .map(<[u8]>::to_vec);
        Ok(Channel {
            binding: binding(&connection)?,
            tls: Tls::Responder(StreamOwned::new(connection, stream)),
            peer,
            failed: false,
        })
    }

    /// The identity key the other side proved. Always present on the side
    /// that connected; on the side that accepted, `None` means the other
    /// side is anonymous.
    pub fn peer(&self) -> Option<&[u8]> {
        self.peer.as_deref()
    }

    /// The channel's binding: bytes that both ends of this channel get and
    /// no other channel has (`SPEC.md`, 3.9).
    ///
    /// Something signed over it was made for this channel, after it was
    /// opened.
    pub fn binding(&self) -> &[u8; BINDING_LEN] {
        &self.binding
    }

    /// Sends one message of at most [`MAX_MESSAGE_LEN`] bytes.
    pub fn send(&mut self, message: &[u8]) -> Result<()> {
        if self.failed {
            return Err(CLOSED);
        }
        if message.len() > MAX_MESSAGE_LEN {
            return Err(Error::InvalidInput("the message is too long for a channel"));
        }
        let stream = self.tls.stream();
        let sent = stream
            .write_all(&(message.len() as u32).to_be_bytes())
            .and_then(|()| stream.write_all(message))
            .and_then(|()| stream.flush());
        sent.map_err(|error| {
            self.failed = true;
            io(error)
        })
    }

    /// Waits for the next message. `None` means the other side ended the
    /// channel. A connection that is cut instead is an error.
    pub fn receive(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        if self.failed {
            return Err(CLOSED);
        }
        let received = self.read_message();
        if received.is_err() {
            self.failed = true;
        }
        received
    }

    fn read_message(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let stream = self.tls.stream();
        let mut length = [0u8; 4];
        let mut have = 0;
        while have < length.len() {
            match stream.read(&mut length[have..]) {
                Ok(0) if have == 0 => return Ok(None),
                Ok(0) => return Err(io(ErrorKind::UnexpectedEof.into())),
                Ok(count) => have += count,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(io(error)),
            }
        }
        let length = u32::from_be_bytes(length) as usize;
        if length > MAX_MESSAGE_LEN {
            return Err(Error::InvalidInput("a channel message is too long"));
        }
        let mut message = Zeroizing::new(vec![0u8; length]);
        stream.read_exact(&mut message).map_err(io)?;
        Ok(Some(message))
    }
}

impl<S: Read + Write> Drop for Channel<S> {
    fn drop(&mut self) {
        if !self.failed {
            self.tls.close();
        }
    }
}

impl<S: Read + Write> fmt::Debug for Channel<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Channel")
            .field("authenticated_peer", &self.peer.is_some())
            .finish_non_exhaustive()
    }
}

/// What this crate's tests share: identities and connections in memory.
#[cfg(test)]
pub(crate) mod testing {
    use std::collections::VecDeque;
    use std::io;
    use std::sync::mpsc::{Receiver, Sender, channel};

    use enclaveme_core::{SigAlgorithm, soft};

    use super::*;

    /// A fresh identity whose private key is in this process.
    pub(crate) fn identity() -> Identity {
        let seed = soft::random_seed().unwrap();
        let public_key = soft::public_key(SigAlgorithm::MlDsa87.into(), &seed).unwrap();
        Identity::new(&public_key, move |message| {
            soft::sign(SigAlgorithm::MlDsa87, &seed, message)
        })
        .unwrap()
    }

    type Meddle = Box<dyn FnMut(usize, &mut Vec<u8>) + Send>;

    /// One end of a connection in memory.
    pub(crate) struct End {
        incoming: Receiver<Vec<u8>>,
        outgoing: Sender<Vec<u8>>,
        unread: VecDeque<u8>,
        written: usize,
        meddle: Option<Meddle>,
    }

    impl End {
        /// Changes what this end writes on its way to the other. The
        /// function is given the number of each write, from 0, and its
        /// bytes. Writing nothing looks, to the other end, like the
        /// connection being cut.
        pub(crate) fn meddling(
            mut self,
            meddle: impl FnMut(usize, &mut Vec<u8>) + Send + 'static,
        ) -> Self {
            self.meddle = Some(Box::new(meddle));
            self
        }
    }

    impl Read for End {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.unread.is_empty() {
                match self.incoming.recv() {
                    Ok(bytes) => self.unread.extend(bytes),
                    Err(_) => return Ok(0), // the other end is gone
                }
            }
            let count = out.len().min(self.unread.len());
            for (slot, byte) in out.iter_mut().zip(self.unread.drain(..count)) {
                *slot = byte;
            }
            Ok(count)
        }
    }

    impl Write for End {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let mut sent = bytes.to_vec();
            if let Some(meddle) = &mut self.meddle {
                meddle(self.written, &mut sent);
            }
            self.written += 1;
            self.outgoing
                .send(sent)
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A connection in memory: its two ends.
    pub(crate) fn connection() -> (End, End) {
        let (to_far, from_near) = channel();
        let (to_near, from_far) = channel();
        let end = |incoming, outgoing| End {
            incoming,
            outgoing,
            unread: VecDeque::new(),
            written: 0,
            meddle: None,
        };
        (end(from_far, to_far), end(from_near, to_near))
    }

    /// Opens a channel in memory and returns both sides' results: the
    /// initiator's, then the responder's.
    pub(crate) fn open_over(
        (near, far): (End, End),
        expected: &[u8],
        initiator: Option<&Identity>,
        responder: &Identity,
    ) -> (Result<Channel<End>>, Result<Channel<End>>) {
        std::thread::scope(|scope| {
            let accepting = scope.spawn(move || Channel::accept(far, responder));
            let connected = Channel::connect(near, expected, initiator);
            (connected, accepting.join().unwrap())
        })
    }

    /// An open channel in memory: the initiator's side, then the
    /// responder's.
    pub(crate) fn pair(
        initiator: Option<&Identity>,
        responder: &Identity,
    ) -> (Channel<End>, Channel<End>) {
        let (near, far) = open_over(connection(), responder.public_key(), initiator, responder);
        (near.unwrap(), far.unwrap())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::testing::{End, connection, identity, open_over, pair};
    use super::*;

    fn common(channel: &Channel<End>) -> &rustls::CommonState {
        match &channel.tls {
            Tls::Initiator(stream) => &stream.conn,
            Tls::Responder(stream) => &stream.conn,
        }
    }

    #[test]
    fn a_key_travels_as_the_specification_says() {
        let hex: String = SPKI_PREFIX.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "30820a32300b060960864801650304031303820a2100");
        let key = [7u8; IDENTITY_KEY_LEN];
        let presented = spki(&key);
        // The two lengths inside the prefix are those of what follows them.
        assert_eq!(presented.len() - 4, 0x0a32);
        assert_eq!(key.len() + 1, 0x0a21);
        assert_eq!(identity_key(&presented), Some(&key[..]));
        assert_eq!(identity_key(&presented[1..]), None);
        assert_eq!(identity_key(&presented[..presented.len() - 1]), None);
        assert_eq!(identity_key(&[&presented[..], &[0]].concat()), None);
    }

    #[test]
    fn a_channel_is_what_the_profile_says() {
        let party = identity();
        let (near, far) = pair(None, &party);
        for side in [&near, &far] {
            let side = common(side);
            assert_eq!(
                side.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            assert_eq!(
                side.negotiated_key_exchange_group().unwrap().name(),
                NamedGroup::X25519MLKEM768
            );
            assert_eq!(
                side.negotiated_cipher_suite().unwrap().suite(),
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
            );
            assert_eq!(side.alpn_protocol(), Some(&b"enclaveme/1"[..]));
        }
    }

    #[test]
    fn both_sides_talk() {
        let party = identity();
        let (mut near, mut far) = pair(None, &party);
        assert_eq!(near.peer(), Some(party.public_key()));
        assert_eq!(far.peer(), None);

        near.send(b"one").unwrap();
        near.send(b"").unwrap();
        far.send(b"two").unwrap();
        assert_eq!(**far.receive().unwrap().unwrap(), *b"one");
        assert_eq!(**far.receive().unwrap().unwrap(), *b"");
        assert_eq!(**near.receive().unwrap().unwrap(), *b"two");

        let longest = vec![0xa5; MAX_MESSAGE_LEN];
        std::thread::scope(|scope| {
            scope.spawn(|| far.send(&longest).unwrap());
            assert_eq!(**near.receive().unwrap().unwrap(), *longest);
        });
        assert!(far.send(&[0; MAX_MESSAGE_LEN + 1]).is_err());

        drop(near);
        assert!(far.receive().unwrap().is_none());
    }

    #[test]
    fn a_channel_has_a_binding_of_its_own() {
        let (initiator, responder) = (identity(), identity());
        let (near, far) = pair(Some(&initiator), &responder);
        assert_eq!(near.binding(), far.binding());
        assert_ne!(near.binding(), &[0; BINDING_LEN]);

        // The same two, a second time.
        let (again, _) = pair(Some(&initiator), &responder);
        assert_ne!(again.binding(), near.binding());
    }

    #[test]
    fn an_initiator_can_prove_who_it_is() {
        let (dealer, party) = (identity(), identity());
        let (mut near, mut far) = pair(Some(&dealer), &party);
        assert_eq!(far.peer(), Some(dealer.public_key()));
        near.send(b"from the dealer").unwrap();
        assert_eq!(**far.receive().unwrap().unwrap(), *b"from the dealer");
    }

    #[test]
    fn another_responder_is_caught() {
        let (expected, actual) = (identity(), identity());
        let (near, far) = open_over(connection(), expected.public_key(), None, &actual);
        assert!(matches!(near, Err(Error::VerificationFailed)));
        assert!(far.is_err());
    }

    /// Claims `claimed`'s public key and signs with its own.
    fn impostor(claimed: &Identity) -> Identity {
        let own = identity();
        Identity::new(claimed.public_key(), move |message| own.sign(message)).unwrap()
    }

    #[test]
    fn a_responder_without_the_private_key_is_caught() {
        let party = identity();
        let (near, _) = open_over(connection(), party.public_key(), None, &impostor(&party));
        assert!(matches!(near, Err(Error::VerificationFailed)));
    }

    #[test]
    fn an_initiator_without_the_private_key_is_caught() {
        let (dealer, party) = (identity(), identity());
        let (near, far) = open_over(
            connection(),
            party.public_key(),
            Some(&impostor(&dealer)),
            &party,
        );
        assert!(matches!(far, Err(Error::VerificationFailed)));
        // The initiator finds out when it next listens.
        assert!(near.is_err() || near.unwrap().receive().is_err());
    }

    #[test]
    fn a_handshake_changed_on_the_way_fails() {
        let party = identity();
        // The first thing each side sends, changed in its last byte.
        for from_initiator in [true, false] {
            let (near, far) = connection();
            let change = |write: usize, bytes: &mut Vec<u8>| {
                if write == 0 {
                    *bytes.last_mut().unwrap() ^= 1;
                }
            };
            let ends = if from_initiator {
                (near.meddling(change), far)
            } else {
                (near, far.meddling(change))
            };
            let (near, far) = open_over(ends, party.public_key(), None, &party);
            assert!(near.is_err(), "from the initiator: {from_initiator}");
            assert!(far.is_err(), "from the initiator: {from_initiator}");
        }
    }

    /// A channel whose near end changes what it writes once `armed` is set.
    fn meddled(
        change: impl Fn(&mut Vec<u8>) + Send + 'static,
    ) -> (Channel<End>, Channel<End>, Arc<AtomicBool>) {
        let party = identity();
        let armed = Arc::new(AtomicBool::new(false));
        let now = armed.clone();
        let (near, far) = connection();
        let near = near.meddling(move |_, bytes| {
            if now.load(Ordering::Relaxed) {
                change(bytes);
            }
        });
        let (near, far) = open_over((near, far), party.public_key(), None, &party);
        (near.unwrap(), far.unwrap(), armed)
    }

    #[test]
    fn a_message_changed_on_the_way_ends_the_channel() {
        let (mut near, mut far, armed) = meddled(|bytes| *bytes.last_mut().unwrap() ^= 1);
        near.send(b"intact").unwrap();
        assert_eq!(**far.receive().unwrap().unwrap(), *b"intact");

        armed.store(true, Ordering::Relaxed);
        near.send(b"changed").unwrap();
        assert!(far.receive().is_err());
        assert!(far.receive().is_err());
        assert!(far.send(b"anything").is_err());
    }

    #[test]
    fn a_cut_connection_is_not_a_clean_end() {
        // Everything after the handshake is lost, the goodbye included.
        let (mut near, mut far, armed) = meddled(Vec::clear);
        armed.store(true, Ordering::Relaxed);
        near.send(b"lost").unwrap();
        drop(near);
        assert!(far.receive().is_err());
    }

    /// Writes bytes into the channel as they are, with no length before
    /// them.
    fn write_raw(channel: &mut Channel<End>, bytes: &[u8]) {
        let stream = channel.tls.stream();
        stream.write_all(bytes).unwrap();
        stream.flush().unwrap();
    }

    #[test]
    fn a_message_too_long_or_cut_short_is_refused() {
        let party = identity();
        for length in [MAX_MESSAGE_LEN as u32 + 1, u32::MAX] {
            let (mut near, mut far) = pair(None, &party);
            write_raw(&mut near, &length.to_be_bytes());
            assert!(matches!(far.receive(), Err(Error::InvalidInput(_))));
        }
        // An ending in the middle of a message, however politely.
        for sent in [&[0u8, 0][..], &[0, 0, 0, 9, 1, 2, 3]] {
            let (mut near, mut far) = pair(None, &party);
            write_raw(&mut near, sent);
            drop(near);
            assert!(far.receive().is_err());
        }
    }

    /// An initiator like ours in every way but what `change` does to its
    /// configuration.
    fn other_initiator(
        party: &Identity,
        change: impl FnOnce(&mut ClientConfig),
    ) -> (bool, Result<Channel<End>>) {
        let (mut near, far) = connection();
        let mut config = client_config(party.public_key(), None).unwrap();
        change(&mut config);
        std::thread::scope(|scope| {
            let accepting = scope.spawn(move || Channel::accept(far, party));
            let name = ServerName::try_from("responder.invalid").unwrap();
            let mut connection = ClientConnection::new(Arc::new(config), name).unwrap();
            let mut opened = true;
            while connection.is_handshaking() {
                if connection.complete_io(&mut near).is_err() {
                    opened = false;
                    break;
                }
            }
            drop(near);
            (opened, accepting.join().unwrap())
        })
    }

    #[test]
    fn only_this_profile_is_answered() {
        let party = identity();
        // The same configuration is answered: the helper is sound.
        let (opened, far) = other_initiator(&party, |_| {});
        assert!(opened && far.is_ok());

        // Another application protocol, or none.
        let (_, far) = other_initiator(&party, |config| {
            config.alpn_protocols = vec![b"h2".to_vec()];
        });
        assert!(far.is_err());
        let (_, far) = other_initiator(&party, |config| config.alpn_protocols.clear());
        assert!(far.is_err());
    }

    #[test]
    fn a_classical_key_exchange_is_not_answered() {
        let party = identity();
        let (mut near, far) = connection();
        let classical = CryptoProvider {
            kx_groups: vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP384R1],
            ..aws_lc_rs::default_provider()
        };
        let mut config = ClientConfig::builder_with_provider(Arc::new(classical))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ExpectedResponder(spki(party.public_key()))))
            .with_client_cert_resolver(Arc::new(Anonymous));
        config.alpn_protocols = vec![ALPN.to_vec()];
        std::thread::scope(|scope| {
            let accepting = scope.spawn(|| Channel::accept(far, &party));
            let name = ServerName::try_from("responder.invalid").unwrap();
            let mut connection = ClientConnection::new(Arc::new(config), name).unwrap();
            let mut failed = false;
            while connection.is_handshaking() && !failed {
                failed = connection.complete_io(&mut near).is_err();
            }
            assert!(failed);
            drop(near);
            assert!(accepting.join().unwrap().is_err());
        });
    }

    #[test]
    fn what_is_not_tls_is_refused() {
        let party = identity();
        let (mut near, far) = connection();
        near.write_all(&[0x5a; 64]).unwrap();
        assert!(Channel::accept(far, &party).is_err());
    }

    #[test]
    fn identities_are_checked() {
        assert!(Identity::new(&[0; 32], |_| Ok(Vec::new())).is_err());
        let (near, _) = connection();
        assert!(Channel::connect(near, &[0; 32], None).is_err());

        // An identity that cannot sign properly opens no channel.
        let party = identity();
        let broken = Identity::new(party.public_key(), |_| Ok(vec![0; 3])).unwrap();
        let (near, far) = open_over(connection(), party.public_key(), None, &broken);
        assert!(near.is_err() && far.is_err());
    }
}
