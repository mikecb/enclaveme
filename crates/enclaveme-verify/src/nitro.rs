//! AWS Nitro Enclaves attestation documents.
//!
//! Format from AWS's "Verifying the root of trust". A document is a CBOR
//! map inside a COSE_Sign1 envelope (RFC 9052), signed by a key the Nitro
//! hypervisor makes for the enclave. The map carries that key's
//! certificate and the chain from it to AWS's root.
//!
//! The 64 bytes that tie evidence to an attestation travel in the
//! document's `user_data` field.

use std::time::SystemTime;

use enclaveme_core::AttestationEvidence;
use p384::ecdsa::Signature;

use crate::chain::Cert;
use crate::{Claims, Details, Rejection, given};

/// AWS's root certificate for Nitro Enclaves, as published by AWS
/// (aws-nitro-enclaves.amazonaws.com).
const AWS_ROOT: &str = include_str!("roots/aws/aws-nitro-root.pem");

/// The only protected header accepted: `{1: -35}`, "signed with ECDSA
/// P-384 and SHA-384".
const PROTECTED_ES384: [u8; 4] = [0xA1, 0x01, 0x38, 0x22];

const BAD: Rejection = Rejection::Malformed("Nitro attestation document");

/// AWS's root certificate.
pub(crate) fn aws() -> Vec<Cert> {
    Cert::from_pem(AWS_ROOT.as_bytes())
}

/// Checks a document's signature and the chain from its signing key to
/// one of `roots`, and returns what it says.
pub(crate) fn verify(
    evidence: &AttestationEvidence,
    roots: &[Cert],
    time: SystemTime,
) -> Result<Claims, Rejection> {
    // The envelope: [protected header, unprotected header, payload,
    // signature], which may carry the COSE_Sign1 tag.
    let mut envelope = Cbor(&evidence.raw);
    if envelope.0.first() == Some(&0xD2) {
        envelope.0 = &envelope.0[1..];
    }
    if envelope.expect(ARRAY)? != 4 {
        return Err(BAD);
    }
    let protected = envelope.bytes()?;
    envelope.skip(4)?;
    let payload = envelope.bytes()?;
    let signature = envelope.bytes()?;
    if !envelope.0.is_empty() {
        return Err(BAD);
    }
    if protected != PROTECTED_ES384 {
        return Err(Rejection::Unsupported("Nitro signature algorithm"));
    }

    let mut document = Cbor(payload);
    let mut certificate = None;
    let mut bundle = Vec::new();
    let (mut image, mut role, mut instance) = (None, None, None);
    let mut user_data: &[u8] = &[];
    for _ in 0..document.expect(MAP)? {
        let field = document.text()?;
        // A field given twice is ambiguous.
        let again = match field {
            b"certificate" => certificate.replace(document.bytes()?).is_some(),
            b"cabundle" => {
                for _ in 0..document.expect(ARRAY)? {
                    bundle.push(document.bytes()?);
                }
                false
            }
            b"pcrs" => {
                let mut again = false;
                for _ in 0..document.expect(MAP)? {
                    let register = document.expect(UNSIGNED)?;
                    let value = document.bytes()?;
                    let kept = match register {
                        0 => &mut image,
                        3 => &mut role,
                        4 => &mut instance,
                        _ => continue,
                    };
                    again |= kept.replace(value).is_some();
                }
                again
            }
            b"user_data" => {
                user_data = document.optional_bytes()?;
                false
            }
            _ => {
                document.skip(4)?;
                false
            }
        };
        if again {
            return Err(BAD);
        }
    }
    if !document.0.is_empty() {
        return Err(BAD);
    }
    let certificate = certificate.and_then(Cert::from_der).ok_or(BAD)?;
    let image = image.ok_or(BAD)?;

    // The enclave's key signed the document. What is signed is the
    // "Sig_structure" of RFC 9052: ["Signature1", protected header, no
    // extra data, payload].
    let mut signed = vec![0x84, 0x6A];
    signed.extend(b"Signature1");
    signed.extend(head(BYTES, protected.len() as u64));
    signed.extend(protected);
    signed.extend(head(BYTES, 0));
    signed.extend(head(BYTES, payload.len() as u64));
    signed.extend(payload);
    let good = Signature::from_slice(signature)
        .is_ok_and(|signature| certificate.signed_p384(&signed, &signature));
    if !good {
        return Err(Rejection::Untrusted("Nitro document signature"));
    }
    // AWS certified that key.
    let bundle: Vec<Cert> = bundle.into_iter().filter_map(Cert::from_der).collect();
    if !certificate.chains_to(&bundle, roots, time) {
        return Err(Rejection::Untrusted(
            "the Nitro enclave's key does not chain to AWS's root in date",
        ));
    }

    Ok(Claims {
        report_data: user_data.to_vec(),
        // PCR0: the enclave image.
        measurement: image.to_vec(),
        // An enclave started in debug mode has all-zero measurements.
        debug: image.iter().all(|&byte| byte == 0),
        details: Details {
            // PCR4: the id of the instance that started the enclave.
            machine: instance.and_then(given),
            // PCR3: that instance's IAM role.
            launcher: role.and_then(given),
            ..Details::default()
        },
    })
}

// CBOR major types (RFC 8949).
const UNSIGNED: u8 = 0;
const BYTES: u8 = 2;
const TEXT: u8 = 3;
const ARRAY: u8 = 4;
const MAP: u8 = 5;
const TAG: u8 = 6;

/// The start of a CBOR item: its major type and its value or length, in
/// the shortest form.
fn head(major: u8, value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let (code, tail): (u8, &[u8]) = match value {
        0..24 => (value as u8, &[]),
        24..0x100 => (24, &bytes[7..]),
        0x100..0x1_0000 => (25, &bytes[6..]),
        0x1_0000..0x1_0000_0000 => (26, &bytes[4..]),
        _ => (27, &bytes),
    };
    let mut head = vec![major << 5 | code];
    head.extend(tail);
    head
}

/// Reads CBOR items off the front of a buffer. Only what a document needs:
/// lengths must be given up front.
struct Cbor<'a>(&'a [u8]);

impl<'a> Cbor<'a> {
    /// The next item's major type and its value or length.
    fn head(&mut self) -> Result<(u8, u64), Rejection> {
        let (&first, rest) = self.0.split_first().ok_or(BAD)?;
        let length = match first & 0x1F {
            0..24 => 0,
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => return Err(BAD),
        };
        let (bytes, rest) = rest.split_at_checked(length).ok_or(BAD)?;
        let value = match length {
            0 => u64::from(first & 0x1F),
            _ => bytes
                .iter()
                .fold(0, |value, &byte| value << 8 | u64::from(byte)),
        };
        self.0 = rest;
        Ok((first >> 5, value))
    }

    /// The value or length of the next item, which must be of this type.
    fn expect(&mut self, major: u8) -> Result<u64, Rejection> {
        match self.head()? {
            (found, value) if found == major => Ok(value),
            _ => Err(BAD),
        }
    }

    fn take(&mut self, length: u64) -> Result<&'a [u8], Rejection> {
        let length = usize::try_from(length).map_err(|_| BAD)?;
        let (taken, rest) = self.0.split_at_checked(length).ok_or(BAD)?;
        self.0 = rest;
        Ok(taken)
    }

    fn bytes(&mut self) -> Result<&'a [u8], Rejection> {
        let length = self.expect(BYTES)?;
        self.take(length)
    }

    fn text(&mut self) -> Result<&'a [u8], Rejection> {
        let length = self.expect(TEXT)?;
        self.take(length)
    }

    /// A byte string, or nothing if the item is null.
    fn optional_bytes(&mut self) -> Result<&'a [u8], Rejection> {
        const NULL: u8 = 0xF6;
        if self.0.first() == Some(&NULL) {
            self.0 = &self.0[1..];
            return Ok(&[]);
        }
        self.bytes()
    }

    /// Passes over one item, whatever it is, nested at most `depth` deep.
    fn skip(&mut self, depth: u8) -> Result<(), Rejection> {
        let (major, value) = self.head()?;
        let inside = match major {
            BYTES | TEXT => return self.take(value).map(drop),
            ARRAY => value,
            MAP => value.checked_mul(2).ok_or(BAD)?,
            TAG => 1,
            _ => return Ok(()),
        };
        let depth = depth.checked_sub(1).ok_or(BAD)?;
        // Every item takes at least a byte, so a false count runs out of
        // input rather than time.
        for _ in 0..inside {
            self.skip(depth)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use enclaveme_core::{Attestation, Level, Levels, TeeKind, digest};
    use p384::ecdsa::SigningKey;
    use p384::ecdsa::signature::Signer;
    use sha2::{Digest, Sha384};

    use super::*;
    use crate::{Policy, Trust, Verified, verify_with};

    /// A genuine document from an enclave on AWS, from the test data of
    /// Evervault's attestation-doc-validation project. The enclave was
    /// started in debug mode.
    const REAL_DOCUMENT: &[u8] = include_bytes!("../tests/data/nitro/attestation.bin");
    /// When it was made: 18 September 2023, 15:03:30 UTC. Its certificate
    /// lasted three hours.
    const REAL_TIME: u64 = 1_695_049_410;

    /// A stand-in for AWS's chain, so that tests can sign documents of
    /// their own. Its root is trusted only here.
    const TEST_ROOT: &[u8] = include_bytes!("../tests/data/synthetic/nitro/root.der");
    const TEST_INTERMEDIATE: &[u8] =
        include_bytes!("../tests/data/synthetic/nitro/intermediate.der");
    const TEST_ENCLAVE: &[u8] = include_bytes!("../tests/data/synthetic/nitro/enclave.der");

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }

    /// 1 January 2027: inside the validity of the stand-in certificates.
    fn test_time() -> SystemTime {
        at(1_798_761_600)
    }

    fn real(document: &[u8], time: SystemTime) -> Result<Claims, Rejection> {
        let evidence = AttestationEvidence::environment(TeeKind::Nitro, document.to_vec());
        verify(&evidence, &aws(), time)
    }

    #[test]
    fn a_real_document_verifies_against_awss_root() {
        let claims = real(REAL_DOCUMENT, at(REAL_TIME)).unwrap_or_else(|no| panic!("{no}"));
        assert_eq!(claims.report_data.len(), 91);
        assert_eq!(claims.report_data[..4], [0x30, 0x59, 0x30, 0x13]);
        assert_eq!(claims.measurement, [0; 48]);
        assert!(claims.debug);
        assert_eq!(claims.levels(TeeKind::Nitro), Levels::both(Level::None));
    }

    #[test]
    fn a_real_document_says_which_instance_started_it() {
        let details = real(REAL_DOCUMENT, at(REAL_TIME)).unwrap().details;
        // PCR4 is one step of measuring the parent instance's id, which
        // the document also gives in the clear as the start of its
        // module id.
        let instance = Sha384::new()
            .chain_update([0; 48])
            .chain_update(b"i-0918f6c55e3b61d89")
            .finalize();
        assert_eq!(details.machine.unwrap(), instance[..]);
        // The instance had an IAM role.
        assert_eq!(details.launcher.unwrap()[..4], [0x4a, 0x93, 0x29, 0xd6]);
        assert_eq!(details.configuration, None);
        assert_eq!(details.firmware, None);
        assert!(details.later.is_empty());
    }

    #[test]
    fn a_real_document_altered_anywhere_is_refused() {
        for place in (0..REAL_DOCUMENT.len()).step_by(41) {
            let mut document = REAL_DOCUMENT.to_vec();
            document[place] ^= 0x04;
            assert!(real(&document, at(REAL_TIME)).is_err(), "byte {place}");
        }
    }

    #[test]
    fn a_real_document_needs_its_certificates_in_date() {
        // An hour before the enclave's certificate began, and a day after
        // it ended.
        for time in [REAL_TIME - 3600, REAL_TIME + 86_400] {
            assert!(matches!(
                real(REAL_DOCUMENT, at(time)),
                Err(Rejection::Untrusted(_))
            ));
        }
    }

    #[test]
    fn a_real_document_is_refused_under_another_root() {
        let evidence = AttestationEvidence::environment(TeeKind::Nitro, REAL_DOCUMENT.to_vec());
        let roots: Vec<Cert> = Cert::from_der(TEST_ROOT).into_iter().collect();
        assert!(matches!(
            verify(&evidence, &roots, at(REAL_TIME)),
            Err(Rejection::Untrusted(_))
        ));
    }

    // From here on: documents signed by the stand-in chain.

    struct Document {
        image: [u8; 48],
        /// Registers after the image and the kernel: (number, value).
        registers: Vec<(u64, [u8; 48])>,
        protected: Vec<u8>,
        bound: bool,
    }

    impl Default for Document {
        fn default() -> Self {
            Document {
                image: [0x4D; 48],
                registers: Vec::new(),
                protected: PROTECTED_ES384.to_vec(),
                bound: true,
            }
        }
    }

    fn bytes(value: &[u8]) -> Vec<u8> {
        [&head(BYTES, value.len() as u64), value].concat()
    }

    fn text(value: &str) -> Vec<u8> {
        [&head(TEXT, value.len() as u64), value.as_bytes()].concat()
    }

    impl Document {
        /// An attestation of "double" whose evidence is this document.
        fn attest(&self, nonce: &[u8]) -> Attestation {
            const NULL: u8 = 0xF6;
            let mut attestation =
                Attestation::new(b"double/v1", digest(&[1, 2]), digest(&[2, 4]), nonce);

            let mut payload = head(MAP, 9);
            payload.extend(text("module_id"));
            payload.extend(text("i-0123456789abcdef0-enc0123456789abcdef"));
            payload.extend(text("digest"));
            payload.extend(text("SHA384"));
            payload.extend(text("timestamp"));
            payload.extend(head(UNSIGNED, 1_798_761_600_000));
            payload.extend(text("pcrs"));
            payload.extend(head(MAP, 2 + self.registers.len() as u64));
            payload.extend(head(UNSIGNED, 0));
            payload.extend(bytes(&self.image));
            payload.extend(head(UNSIGNED, 1));
            payload.extend(bytes(&[0x11; 48]));
            for (register, value) in &self.registers {
                payload.extend(head(UNSIGNED, *register));
                payload.extend(bytes(value));
            }
            payload.extend(text("certificate"));
            payload.extend(bytes(TEST_ENCLAVE));
            payload.extend(text("cabundle"));
            payload.extend(head(ARRAY, 2));
            payload.extend(bytes(TEST_ROOT));
            payload.extend(bytes(TEST_INTERMEDIATE));
            payload.extend(text("public_key"));
            payload.push(NULL);
            payload.extend(text("user_data"));
            if self.bound {
                payload.extend(bytes(&attestation.report_data()));
            } else {
                payload.push(NULL);
            }
            payload.extend(text("nonce"));
            payload.push(NULL);

            let mut signed = head(ARRAY, 4);
            signed.extend(text("Signature1"));
            signed.extend(bytes(&self.protected));
            signed.extend(bytes(&[]));
            signed.extend(bytes(&payload));
            let key = Sha384::digest(b"enclaveme test Nitro enclave key");
            let key = SigningKey::from_slice(&key).unwrap();
            let signature: Signature = key.sign(&signed);

            let mut document = head(ARRAY, 4);
            document.extend(bytes(&self.protected));
            document.extend(head(MAP, 0));
            document.extend(bytes(&payload));
            document.extend(bytes(&signature.to_bytes()));
            attestation.evidence = Some(AttestationEvidence::environment(TeeKind::Nitro, document));
            attestation
        }
    }

    fn check(attestation: &Attestation, policy: &Policy) -> Result<Verified, Rejection> {
        let trust = Trust {
            aws_roots: Cert::from_der(TEST_ROOT).into_iter().collect(),
            ..Trust::default()
        };
        verify_with(attestation, policy, &trust)
    }

    fn operator() -> Policy {
        Policy::at_least(Level::Operator)
            .at_time(test_time())
            .nonce(b"challenge")
            .measurement(&[0x4D; 48])
    }

    #[test]
    fn a_good_attestation_is_accepted_at_operator_level() {
        let attestation = Document::default().attest(b"challenge");
        let attestation = Attestation::from_bytes(&attestation.to_bytes()).unwrap();
        let verified = check(&attestation, &operator()).unwrap_or_else(|no| panic!("{no}"));
        assert_eq!(verified.confidentiality(), Level::Operator);
        assert_eq!(verified.integrity(), Level::Operator);
        assert_eq!(verified.tee(), Some(TeeKind::Nitro));
        assert_eq!(verified.measurement(), [0x4D; 48]);
        verified.matches(b"double/v1", &[1, 2], &[2, 4]).unwrap();

        // The operator's hypervisor is what protects a Nitro enclave, so
        // it never meets a policy that asks for hardware.
        assert_eq!(
            check(&attestation, &operator().confidentiality(Level::Hardware)).unwrap_err(),
            Rejection::Level {
                axis: enclaveme_core::Axis::Confidentiality,
                required: Level::Hardware,
                found: Level::Operator,
            }
        );
    }

    #[test]
    fn the_evidence_says_more_about_the_place() {
        // An enclave whose document carries neither register.
        let plain = check(&Document::default().attest(b"challenge"), &operator()).unwrap();
        assert_eq!(plain.machine(), None);
        assert_eq!(plain.launcher(), None);
        assert_eq!(plain.configuration(), None);
        assert_eq!(plain.firmware(), None);
        assert!(plain.later_measurements().is_empty());

        let with = |registers: &[(u64, [u8; 48])]| {
            let document = Document {
                registers: registers.to_vec(),
                ..Document::default()
            };
            check(&document.attest(b"challenge"), &operator())
        };
        let verified = with(&[(3, [0x33; 48]), (4, [0x44; 48]), (8, [0x88; 48])]).unwrap();
        assert_eq!(verified.launcher(), Some(&[0x33; 48][..]));
        assert_eq!(verified.machine(), Some(&[0x44; 48][..]));
        // An instance with no role has an all-zero register.
        let verified = with(&[(3, [0; 48]), (4, [0x44; 48])]).unwrap();
        assert_eq!(verified.launcher(), None);
        // A register given twice is ambiguous.
        assert!(matches!(
            with(&[(4, [0x44; 48]), (4, [0x45; 48])]),
            Err(Rejection::Malformed(_))
        ));
    }

    #[test]
    fn a_tagged_document_is_understood() {
        let mut attestation = Document::default().attest(b"challenge");
        attestation.evidence.as_mut().unwrap().raw.insert(0, 0xD2);
        check(&attestation, &operator()).unwrap();
    }

    #[test]
    fn the_stand_in_root_is_not_trusted_for_real() {
        let attestation = Document::default().attest(b"challenge");
        assert!(matches!(
            crate::verify(&attestation, &operator()),
            Err(Rejection::Untrusted(_))
        ));
    }

    #[test]
    fn evidence_must_be_about_this_attestation() {
        let mut attestation = Document::default().attest(b"challenge");
        attestation.output_digest = digest(&[2, 5]);
        assert_eq!(
            check(&attestation, &operator()).unwrap_err(),
            Rejection::NotBound
        );

        let unbound = Document {
            bound: false,
            ..Document::default()
        };
        assert_eq!(
            check(&unbound.attest(b"challenge"), &operator()).unwrap_err(),
            Rejection::NotBound
        );
    }

    #[test]
    fn the_measurement_must_be_accepted() {
        let document = Document {
            image: [0x66; 48],
            ..Document::default()
        };
        assert_eq!(
            check(&document.attest(b"challenge"), &operator()).unwrap_err(),
            Rejection::Measurement
        );
    }

    #[test]
    fn debug_counts_as_no_protection() {
        let document = Document {
            image: [0; 48],
            ..Document::default()
        };
        let attestation = document.attest(b"challenge");
        let zeros = operator().measurement(&[0; 48]);
        assert!(matches!(
            check(&attestation, &zeros),
            Err(Rejection::Level {
                found: Level::None,
                ..
            })
        ));
    }

    #[test]
    fn other_signature_algorithms_are_refused() {
        // {1: -7}: ECDSA with SHA-256.
        let document = Document {
            protected: vec![0xA1, 0x01, 0x26],
            ..Document::default()
        };
        assert_eq!(
            check(&document.attest(b"challenge"), &operator()).unwrap_err(),
            Rejection::Unsupported("Nitro signature algorithm")
        );
    }

    #[test]
    fn a_cut_off_document_is_malformed() {
        let whole = Document::default().attest(b"challenge");
        let length = whole.evidence.as_ref().unwrap().raw.len();
        for length in 0..length {
            let mut attestation = whole.clone();
            attestation.evidence.as_mut().unwrap().raw.truncate(length);
            assert_eq!(
                check(&attestation, &operator()).unwrap_err(),
                BAD,
                "cut to {length} bytes"
            );
        }
    }

    #[test]
    fn nesting_and_false_lengths_do_not_run_away() {
        // An array that claims more items than there are bytes.
        let mut greedy = Cbor(&[0x9B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
        assert_eq!(greedy.skip(4), Err(BAD));
        // Arrays inside arrays, deeper than anything a document holds.
        let mut deep = Cbor(&[0x81; 64]);
        assert_eq!(deep.skip(4), Err(BAD));
        // Lengths with no end given are not read.
        let mut endless = Cbor(&[0x9F, 0x00, 0xFF]);
        assert_eq!(endless.skip(4), Err(BAD));
    }
}
