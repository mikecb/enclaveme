//! An encrypted, authenticated channel between two programs: `SPEC.md`,
//! section 3.
//!
//! A [`Channel`] carries messages over any connection that delivers bytes
//! in order, such as a `TcpStream`. Nobody in between can read, change,
//! replay or reorder them, including someone who records the traffic now
//! and has a quantum computer later.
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
//! - The end of a channel means nothing: a cut connection looks the same as
//!   a closed one. Never treat "no more messages" as an answer.
//! - Time limits are yours to set, on the connection underneath.

use std::fmt;
use std::io::{ErrorKind, Read, Write};

use aes_gcm::aead::{Aead as _, KeyInit as _};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use enclaveme_core::{Algorithm, Error, KemAlgorithm, Result, SigAlgorithm, soft};
use hkdf::Hkdf;
use sha2::{Digest as _, Sha512};
use zeroize::Zeroizing;

/// Length of an identity public key (ML-DSA-87), in bytes.
pub const IDENTITY_KEY_LEN: usize = 2592;
/// Length of a signature made with an identity key, in bytes.
pub const SIGNATURE_LEN: usize = 4627;
/// The longest message a channel carries, in bytes.
pub const MAX_MESSAGE_LEN: usize = 1 << 20;

const VERSION: u8 = 1;
const SIGNATURE: SigAlgorithm = SigAlgorithm::MlDsa87;
const KEM: KemAlgorithm = KemAlgorithm::HybridP384MlKem1024;
const KEM_LEN: usize = 1665; // public key and ciphertext alike
const HELLO_LEN: usize = 2 + KEM_LEN;
const TAG_LEN: usize = 16;
const MAX_RECORDS: u64 = 1 << 16;

const HANDSHAKE_LABEL: &[u8] = b"enclaveme/v1/channel/handshake";
const INITIATOR_KEY_LABEL: &[u8] = b"enclaveme/v1/channel/key/initiator";
const RESPONDER_KEY_LABEL: &[u8] = b"enclaveme/v1/channel/key/responder";
const INITIATOR_LABEL: &[u8] = b"enclaveme/v1/channel/initiator";
const RESPONDER_LABEL: &[u8] = b"enclaveme/v1/channel/responder";

type Signer = dyn Fn(&[u8]) -> Result<Vec<u8>> + Send + Sync;

/// A long-term identity: an ML-DSA-87 public key and something that signs
/// with its private half.
///
/// Use the key for nothing else. Everything this crate signs with it starts
/// with a label of its own; a key that also signs other things could be
/// led into signing something that reads as one of these messages.
///
/// The private key can live anywhere, for example in the machine's own
/// enclave:
///
/// ```ignore
/// let key = enclaveme::detect()?.signing_key("identity")?; // ML-DSA-87
/// let identity = Identity::new(key.public_key().as_bytes(), move |message| key.sign(message))?;
/// ```
pub struct Identity {
    public_key: Vec<u8>,
    sign: Box<Signer>,
}

impl Identity {
    /// An identity with this ML-DSA-87 public key, whose signatures `sign`
    /// makes.
    pub fn new(
        public_key: &[u8],
        sign: impl Fn(&[u8]) -> Result<Vec<u8>> + Send + Sync + 'static,
    ) -> Result<Self> {
        if public_key.len() != IDENTITY_KEY_LEN {
            return Err(Error::InvalidInput(
                "an identity key is an ML-DSA-87 public key",
            ));
        }
        Ok(Identity {
            public_key: public_key.to_vec(),
            sign: Box::new(sign),
        })
    }

    /// The public key others know this identity by.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    pub(crate) fn sign(&self, parts: &[&[u8]]) -> Result<Vec<u8>> {
        let signature = (self.sign)(&parts.concat())?;
        if signature.len() != SIGNATURE_LEN {
            return Err(Error::InvalidInput(
                "the identity did not make an ML-DSA-87 signature",
            ));
        }
        Ok(signature)
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identity(..)")
    }
}

/// Checks a signature made by the identity with this public key.
pub(crate) fn verify(public_key: &[u8], parts: &[&[u8]], signature: &[u8]) -> Result<()> {
    soft::verify(SIGNATURE, public_key, &parts.concat(), signature)
}

/// One direction of a channel: its key and how many records it has carried.
struct Half {
    cipher: Aes256Gcm,
    records: u64,
}

impl Half {
    fn new(key: &[u8; 32]) -> Self {
        Half {
            cipher: Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key)),
            records: 0,
        }
    }

    /// The nonce of the next record, which is then counted as used.
    fn next(&mut self) -> Result<[u8; 12]> {
        if self.records >= MAX_RECORDS {
            return Err(Error::InvalidInput(
                "the channel has carried all the messages it may",
            ));
        }
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.records.to_be_bytes());
        self.records += 1;
        Ok(nonce)
    }

    fn seal(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        if message.len() > MAX_MESSAGE_LEN {
            return Err(Error::InvalidInput("the message is too long for a channel"));
        }
        let nonce = self.next()?;
        let ciphertext = self
            .cipher
            .encrypt(&Nonce::from(nonce), message)
            .map_err(|_| Error::InvalidInput("the message could not be encrypted"))?;
        let mut record = Vec::with_capacity(4 + ciphertext.len());
        record.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
        record.extend_from_slice(&ciphertext);
        Ok(record)
    }

    fn open(&mut self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let nonce = self.next()?;
        self.cipher
            .decrypt(&Nonce::from(nonce), ciphertext)
            .map(Zeroizing::new)
            .map_err(|_| BROKEN)
    }
}

const BROKEN: Error = Error::InvalidInput("a channel record did not open");
const CLOSED: Error = Error::InvalidInput("the channel has failed and cannot be used");

/// The transcript digest of a handshake (3.3).
fn transcript(hello: &[u8], ciphertext: &[u8], responder: &[u8]) -> [u8; 64] {
    let mut hash = Sha512::new();
    hash.update(HANDSHAKE_LABEL);
    hash.update(hello);
    hash.update(ciphertext);
    hash.update(responder);
    hash.finalize().into()
}

/// The two directions' keys: the initiator's, then the responder's.
fn keys(th: &[u8; 64], shared: &[u8; 32]) -> [Zeroizing<[u8; 32]>; 2] {
    let kdf = Hkdf::<Sha512>::new(Some(th), shared);
    [INITIATOR_KEY_LABEL, RESPONDER_KEY_LABEL].map(|label| {
        let mut key = Zeroizing::new([0u8; 32]);
        kdf.expand(label, key.as_mut_slice())
            .expect("32 bytes is far below the HKDF length limit");
        key
    })
}

/// The two directions: the initiator's, then the responder's.
fn halves(th: &[u8; 64], shared: &[u8; 32]) -> (Half, Half) {
    let [initiator, responder] = keys(th, shared);
    (Half::new(&initiator), Half::new(&responder))
}

fn io(error: std::io::Error) -> Error {
    Error::Backend(Box::new(error))
}

/// An open channel over the connection `S`.
pub struct Channel<S> {
    stream: S,
    sending: Half,
    receiving: Half,
    peer: Option<Vec<u8>>,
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
            return Err(Error::InvalidInput(
                "an identity key is an ML-DSA-87 public key",
            ));
        }
        let seed = soft::random_seed()?;
        let mut hello = Vec::with_capacity(HELLO_LEN);
        hello.push(VERSION);
        hello.push(u8::from(identity.is_some()));
        hello.extend_from_slice(&soft::public_key(Algorithm::Kem(KEM), &seed)?);
        stream.write_all(&hello).map_err(io)?;
        stream.flush().map_err(io)?;

        let mut ciphertext = [0u8; KEM_LEN];
        stream.read_exact(&mut ciphertext).map_err(io)?;
        // A ciphertext that cannot be used did not come from the responder.
        let shared =
            soft::decapsulate(KEM, &seed, &ciphertext).map_err(|_| Error::VerificationFailed)?;
        let th = transcript(&hello, &ciphertext, responder);
        let (sending, receiving) = halves(&th, shared.as_bytes());
        let mut channel = Channel {
            stream,
            sending,
            receiving,
            peer: Some(responder.to_vec()),
            failed: false,
        };

        let signature = channel.proof()?;
        verify(responder, &[RESPONDER_LABEL, &th], &signature)?;

        if let Some(identity) = identity {
            let signature = identity.sign(&[INITIATOR_LABEL, &th, identity.public_key()])?;
            channel.send(&[identity.public_key(), &signature].concat())?;
        }
        Ok(channel)
    }

    /// Answers a channel opened over `stream`, proving `identity` to the
    /// other side.
    ///
    /// Afterwards [`peer`](Self::peer) says which identity the other side
    /// proved, if any. Whether that one is welcome is for the caller to
    /// decide.
    pub fn accept(mut stream: S, identity: &Identity) -> Result<Self> {
        let mut hello = [0u8; HELLO_LEN];
        stream.read_exact(&mut hello).map_err(io)?;
        if hello[0] != VERSION {
            return Err(Error::InvalidInput("unknown channel version"));
        }
        let proves = match hello[1] {
            0 => false,
            1 => true,
            _ => return Err(Error::InvalidInput("malformed channel hello")),
        };
        let (ciphertext, shared) = soft::encapsulate(KEM, &hello[2..])?;
        let th = transcript(&hello, &ciphertext, identity.public_key());
        let (receiving, sending) = halves(&th, shared.as_bytes());
        let signature = identity.sign(&[RESPONDER_LABEL, &th])?;

        stream.write_all(&ciphertext).map_err(io)?;
        let mut channel = Channel {
            stream,
            sending,
            receiving,
            peer: None,
            failed: false,
        };
        channel.send(&signature)?;

        if proves {
            let proof = channel.proof()?;
            let (key, signature) = proof
                .split_at_checked(IDENTITY_KEY_LEN)
                .ok_or(Error::VerificationFailed)?;
            verify(key, &[INITIATOR_LABEL, &th, key], signature)?;
            channel.peer = Some(key.to_vec());
        }
        Ok(channel)
    }

    /// The identity key the other side proved. Always present on the side
    /// that connected; on the side that accepted, `None` means the other
    /// side is anonymous.
    pub fn peer(&self) -> Option<&[u8]> {
        self.peer.as_deref()
    }

    /// Sends one message of at most [`MAX_MESSAGE_LEN`] bytes.
    pub fn send(&mut self, message: &[u8]) -> Result<()> {
        if self.failed {
            return Err(CLOSED);
        }
        let record = self.sending.seal(message)?;
        let sent = self
            .stream
            .write_all(&record)
            .and_then(|()| self.stream.flush());
        sent.map_err(|error| {
            self.failed = true;
            io(error)
        })
    }

    /// Waits for the next message. `None` means the connection ended
    /// between messages, which says nothing about why.
    pub fn receive(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        if self.failed {
            return Err(CLOSED);
        }
        let received = self.read_record();
        if received.is_err() {
            self.failed = true;
        }
        received
    }

    /// A record of the handshake. If it is missing or does not open, the
    /// other side is not who it should be.
    fn proof(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        match self.receive() {
            Ok(Some(proof)) => Ok(proof),
            Ok(None) | Err(Error::InvalidInput(_)) => Err(Error::VerificationFailed),
            Err(other) => Err(other),
        }
    }

    fn read_record(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let mut length = [0u8; 4];
        let mut have = 0;
        while have < length.len() {
            match self.stream.read(&mut length[have..]) {
                Ok(0) if have == 0 => return Ok(None),
                Ok(0) => return Err(io(ErrorKind::UnexpectedEof.into())),
                Ok(count) => have += count,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(io(error)),
            }
        }
        let length = u32::from_be_bytes(length) as usize;
        if !(TAG_LEN..=MAX_MESSAGE_LEN + TAG_LEN).contains(&length) {
            return Err(BROKEN);
        }
        let mut ciphertext = vec![0u8; length];
        self.stream.read_exact(&mut ciphertext).map_err(io)?;
        self.receiving.open(&ciphertext).map(Some)
    }
}

impl<S> fmt::Debug for Channel<S> {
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

    use super::*;

    /// A fresh identity whose private key is in this process.
    pub(crate) fn identity() -> Identity {
        let seed = soft::random_seed().unwrap();
        let public_key = soft::public_key(SIGNATURE.into(), &seed).unwrap();
        Identity::new(&public_key, move |message| {
            soft::sign(SIGNATURE, &seed, message)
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
        /// bytes.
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
    use std::io::Cursor;

    use super::testing::{connection, identity, open_over, pair};
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// The byte stream of SPEC.md, 3.8.
    fn stream(mut length: usize) -> impl FnMut(usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut block = 0u64;
        while bytes.len() < length {
            let mut hash = Sha512::new();
            hash.update(b"enclaveme/v1/channel/test");
            hash.update(block.to_be_bytes());
            bytes.extend_from_slice(&hash.finalize());
            block += 1;
        }
        length = 0;
        move |count| {
            length += count;
            bytes[length - count..length].to_vec()
        }
    }

    #[test]
    fn matches_the_specification_vector() {
        let mut take = stream(2 * KEM_LEN + IDENTITY_KEY_LEN + 32);
        let (kem_key, ciphertext, responder) =
            (take(KEM_LEN), take(KEM_LEN), take(IDENTITY_KEY_LEN));
        let shared: [u8; 32] = take(32).try_into().unwrap();

        let hello = [&[VERSION, 0][..], &kem_key].concat();
        let th = transcript(&hello, &ciphertext, &responder);
        assert_eq!(
            hex(&th),
            "ea8f7e675d7287c96eea2c18805e5a46b640dbaf28a3fdcbf27e2549df236b3c\
             ed64ecc07baa75b8b890f2711d81676de1cf4d8d9309c8ab62a85bbe0761de3e"
        );

        let [initiator, responder] = keys(&th, &shared);
        assert_eq!(
            hex(initiator.as_slice()),
            "96f5574035c75c53ee787feb1eaa7d7b45189745ce6bc65a42d1aa002c19a370"
        );
        assert_eq!(
            hex(responder.as_slice()),
            "e7750fe84b4aec7b36fdba102ac348a947ebc21ac9e01d1c7e65c080b9a043d0"
        );

        let mut initiator = Half::new(&initiator);
        assert_eq!(
            hex(&initiator.seal(b"enclaveme").unwrap()),
            "000000199f41981ac2200e7d9506d45455aa966c673e4eef024a63af92"
        );
        let mut responder = Half::new(&responder);
        responder.records = 1;
        assert_eq!(
            hex(&responder.seal(b"").unwrap()),
            "0000001069ec98bdcecb6556bd93c9097eff4ee8"
        );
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
        far.send(&longest).unwrap();
        assert_eq!(**near.receive().unwrap().unwrap(), *longest);
        assert!(far.send(&[0; MAX_MESSAGE_LEN + 1]).is_err());

        drop(near);
        assert!(far.receive().unwrap().is_none());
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
        let (near, _) = open_over(connection(), expected.public_key(), None, &actual);
        assert!(matches!(near, Err(Error::VerificationFailed)));
    }

    /// Claims `claimed`'s public key and signs with its own.
    fn impostor(claimed: &Identity) -> Identity {
        let own = identity();
        Identity::new(claimed.public_key(), move |message| own.sign(&[message])).unwrap()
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
        let (_, far) = open_over(
            connection(),
            party.public_key(),
            Some(&impostor(&dealer)),
            &party,
        );
        assert!(matches!(far, Err(Error::VerificationFailed)));
    }

    #[test]
    fn a_hello_changed_on_the_way_is_caught() {
        let party = identity();
        let (near, far) = connection();
        // Someone in between claims the initiator will prove an identity.
        let near = near.meddling(|write, bytes| {
            if write == 0 {
                bytes[1] = 1;
            }
        });
        let (near, far) = open_over((near, far), party.public_key(), None, &party);
        assert!(matches!(near, Err(Error::VerificationFailed)));
        assert!(matches!(far, Err(Error::VerificationFailed)));
    }

    #[test]
    fn a_ciphertext_changed_on_the_way_is_caught() {
        let party = identity();
        // One byte in each half of the hybrid ciphertext.
        for index in [1, KEM_LEN - 1] {
            let (near, far) = connection();
            let far = far.meddling(move |write, bytes| {
                if write == 0 {
                    bytes[index] ^= 1;
                }
            });
            let (near, _) = open_over((near, far), party.public_key(), None, &party);
            assert!(matches!(near, Err(Error::VerificationFailed)));
        }
    }

    #[test]
    fn an_unknown_hello_is_refused() {
        let party = identity();
        for (index, value) in [(0, 2), (1, 2)] {
            let (mut near, far) = connection();
            let mut hello = [0u8; HELLO_LEN];
            hello[0] = VERSION;
            hello[index] = value;
            near.write_all(&hello).unwrap();
            assert!(matches!(
                Channel::accept(far, &party),
                Err(Error::InvalidInput(_))
            ));
        }
        // And one that ends early.
        let (mut near, far) = connection();
        near.write_all(&[VERSION, 0, 0]).unwrap();
        drop(near);
        assert!(Channel::accept(far, &party).is_err());
    }

    #[test]
    fn identities_are_checked() {
        assert!(Identity::new(&[0; 32], |_| Ok(Vec::new())).is_err());
        assert!(Channel::connect(Cursor::new(Vec::new()), &[0; 32], None).is_err());

        // An identity that cannot sign properly opens no channel.
        let party = identity();
        let broken = Identity::new(party.public_key(), |_| Ok(vec![0; 3])).unwrap();
        let (near, far) = open_over(connection(), party.public_key(), None, &broken);
        assert!(near.is_err() && far.is_err());
    }

    /// A connection that plays back what it was given and keeps what is
    /// written to it.
    struct Wire {
        incoming: Cursor<Vec<u8>>,
        outgoing: Vec<u8>,
    }

    impl Read for Wire {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            self.incoming.read(out)
        }
    }

    impl Write for Wire {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.outgoing.write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The two sides of an open channel, with nothing between them: what
    /// one wrote is handed to the other with `carry`.
    fn sides() -> (Channel<Wire>, Channel<Wire>) {
        let side = |flip: bool| {
            let (a, b) = halves(&[7; 64], &[9; 32]);
            let (sending, receiving) = if flip { (b, a) } else { (a, b) };
            Channel {
                stream: Wire {
                    incoming: Cursor::new(Vec::new()),
                    outgoing: Vec::new(),
                },
                sending,
                receiving,
                peer: None,
                failed: false,
            }
        };
        (side(false), side(true))
    }

    /// The records `from` has written, one by one.
    fn written(from: &mut Channel<Wire>) -> Vec<Vec<u8>> {
        let bytes = std::mem::take(&mut from.stream.outgoing);
        let mut rest = bytes.as_slice();
        let mut records = Vec::new();
        while !rest.is_empty() {
            let length = 4 + u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            records.push(rest[..length].to_vec());
            rest = &rest[length..];
        }
        records
    }

    fn give(to: &mut Channel<Wire>, bytes: &[u8]) {
        to.stream.incoming = Cursor::new(bytes.to_vec());
    }

    fn three_records() -> (Channel<Wire>, Channel<Wire>, Vec<Vec<u8>>) {
        let (mut near, far) = sides();
        for message in [&b"first"[..], b"second", b"third"] {
            near.send(message).unwrap();
        }
        let records = written(&mut near);
        (near, far, records)
    }

    #[test]
    fn records_arrive_in_order() {
        let (_, mut far, records) = three_records();
        give(&mut far, &records.concat());
        for message in [&b"first"[..], b"second", b"third"] {
            assert_eq!(**far.receive().unwrap().unwrap(), *message);
        }
        assert!(far.receive().unwrap().is_none());
    }

    #[test]
    fn a_record_out_of_place_does_not_open() {
        // Reordered.
        let (_, mut far, records) = three_records();
        give(&mut far, &[&records[1][..], &records[0]].concat());
        assert!(far.receive().is_err());

        // Replayed.
        let (_, mut far, records) = three_records();
        give(&mut far, &[&records[0][..], &records[0]].concat());
        assert!(far.receive().unwrap().is_some());
        assert!(far.receive().is_err());

        // One dropped from the middle.
        let (_, mut far, records) = three_records();
        give(&mut far, &[&records[0][..], &records[2]].concat());
        assert!(far.receive().unwrap().is_some());
        assert!(far.receive().is_err());

        // Sent back the way it came.
        let (mut near, _, records) = three_records();
        give(&mut near, &records[0]);
        assert!(near.receive().is_err());
    }

    #[test]
    fn a_changed_record_does_not_open_and_ends_the_channel() {
        let (_, _, records) = three_records();
        for index in 4..records[0].len() {
            let (_, mut far, mut records) = three_records();
            records[0][index] ^= 1;
            give(&mut far, &records.concat());
            assert!(far.receive().is_err(), "byte {index}");
            // The records after it are good, but the channel is finished.
            assert!(far.receive().is_err());
            assert!(far.send(b"anything").is_err());
        }
    }

    #[test]
    fn a_record_cut_short_is_an_error() {
        let (_, _, records) = three_records();
        for length in 1..records[0].len() {
            let (_, mut far, records) = three_records();
            give(&mut far, &records[0][..length]);
            assert!(far.receive().is_err(), "{length} bytes");
        }
    }

    #[test]
    fn a_length_out_of_range_is_refused_before_reading_on() {
        for length in [0u32, 15, (MAX_MESSAGE_LEN + TAG_LEN + 1) as u32, u32::MAX] {
            let (_, mut far) = sides();
            give(&mut far, &length.to_be_bytes());
            assert!(matches!(far.receive(), Err(Error::InvalidInput(_))));
        }
    }

    #[test]
    fn a_channel_carries_only_so_many_records() {
        let (mut near, mut far) = sides();
        near.sending.records = MAX_RECORDS - 1;
        far.receiving.records = MAX_RECORDS - 1;
        near.send(b"the last").unwrap();
        let records = written(&mut near);
        assert!(near.send(b"one too many").is_err());

        give(&mut far, &[&records[0][..], &records[0]].concat());
        assert_eq!(**far.receive().unwrap().unwrap(), *b"the last");
        assert!(far.receive().is_err());
    }
}
