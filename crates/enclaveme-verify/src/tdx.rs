//! Intel TDX quotes.
//!
//! Layout from Intel's "TDX DCAP Quoting Library API", quote format 4. A
//! quote is a header and a report of the VM, signed by an attestation key.
//! That key is vouched for by Intel's quoting enclave, whose own report is
//! signed by the platform's key, which has a certificate from Intel.

use std::time::SystemTime;

use enclaveme_core::AttestationEvidence;
use p256::ecdsa::Signature;
use p256::ecdsa::signature::Verifier;
use sha2::{Digest, Sha256};

use crate::chain::Cert;
use crate::{Claims, Details, Rejection, given};

/// Intel's root certificate for platform keys, as served by Intel
/// (certificates.trustedservices.intel.com).
const INTEL_ROOT: &str = include_str!("roots/intel/intel-sgx-root.pem");

/// The header and the VM's report: what the attestation key signs.
const SIGNED_LEN: usize = 48 + 584;
/// "ECDSA P-256" in the header.
const KEY_TYPE_P256: u16 = 2;
/// "TDX" in the header.
const TEE_TYPE_TDX: u32 = 0x81;
/// Intel's quoting enclave, as the header names it.
const INTEL_QE_VENDOR: [u8; 16] = [
    0x93, 0x9a, 0x72, 0x33, 0xf7, 0x9c, 0x4c, 0xa9, 0x94, 0x0a, 0x0d, 0xb3, 0x95, 0x7f, 0x06, 0x07,
];
/// The key Intel signs its TDX quoting enclave with (its MRSIGNER). Only
/// that enclave is trusted to vouch for attestation keys: the platform's
/// key will sign the report of other enclaves too.
const INTEL_QE_SIGNER: [u8; 32] = [
    0xdc, 0x9e, 0x2a, 0x7c, 0x6f, 0x94, 0x8f, 0x17, 0x47, 0x4e, 0x34, 0xa7, 0xfc, 0x43, 0xed, 0x03,
    0x0f, 0x7c, 0x15, 0x63, 0xf1, 0xba, 0xbd, 0xdf, 0x63, 0x40, 0xc8, 0x2e, 0x0e, 0x54, 0xa8, 0xc5,
];
/// Certification data holding the quoting enclave's report.
const CERTIFICATION_QE_REPORT: u16 = 6;
/// Certification data holding the platform key's certificate chain, PEM.
const CERTIFICATION_PEM_CHAIN: u16 = 5;

/// Intel's root certificate.
pub(crate) fn intel() -> Vec<Cert> {
    Cert::from_pem(INTEL_ROOT.as_bytes())
}

/// Checks a quote's signatures, from the quote back to one of `roots`,
/// and returns what it says.
pub(crate) fn verify(
    evidence: &AttestationEvidence,
    roots: &[Cert],
    time: SystemTime,
) -> Result<Claims, Rejection> {
    let mut quote = Reader(&evidence.raw);
    let signed = quote.peek(SIGNED_LEN)?;
    let header = quote.take(48)?;
    let body = quote.take(584)?;
    if u16::from_le_bytes([header[0], header[1]]) != 4 {
        return Err(Rejection::Unsupported("TDX quote version"));
    }
    if u16::from_le_bytes([header[2], header[3]]) != KEY_TYPE_P256 {
        return Err(Rejection::Unsupported("TDX attestation key type"));
    }
    if u32::from_le_bytes(header[4..8].try_into().unwrap()) != TEE_TYPE_TDX {
        return Err(Rejection::Malformed("not a TDX quote"));
    }
    if header[12..28] != INTEL_QE_VENDOR {
        return Err(Rejection::Untrusted(
            "the TDX quote is not from Intel's quoting enclave",
        ));
    }

    let length = quote.u32()?;
    let mut data = Reader(quote.take(length)?);
    let quote_signature = signature(data.take(64)?)?;
    let attestation_key = data.take(64)?;
    if data.u16()? != CERTIFICATION_QE_REPORT {
        return Err(Rejection::Unsupported("TDX certification data"));
    }
    let length = data.u32()?;
    let mut certification = Reader(data.take(length)?);
    let qe_report = certification.take(384)?;
    let qe_signature = signature(certification.take(64)?)?;
    let length = certification.u16()?;
    let qe_extra = certification.take(length.into())?;
    if certification.u16()? != CERTIFICATION_PEM_CHAIN {
        return Err(Rejection::Unsupported("TDX certification data"));
    }
    let length = certification.u32()?;
    let pem = certification.take(length)?;

    // Intel certified the platform's key.
    let end = pem
        .iter()
        .rposition(|&byte| byte != 0)
        .map_or(0, |at| at + 1);
    let certificates = Cert::from_pem(&pem[..end]);
    let (platform, others) = certificates
        .split_first()
        .ok_or(Rejection::Malformed("TDX quote certificates"))?;
    if !platform.chains_to(others, roots, time) {
        return Err(Rejection::Untrusted(
            "the TDX platform key does not chain to Intel's root in date",
        ));
    }
    // The platform's key signed the quoting enclave's report.
    if !platform.signed_p256(qe_report, &qe_signature) {
        return Err(Rejection::Untrusted("TDX quoting enclave report signature"));
    }
    // That enclave is Intel's, and not one being debugged.
    const QE_DEBUG: u8 = 0x02;
    if qe_report[0x80..0xA0] != INTEL_QE_SIGNER || qe_report[0x30] & QE_DEBUG != 0 {
        return Err(Rejection::Untrusted(
            "the TDX quote is not from Intel's quoting enclave",
        ));
    }
    // It vouches for the attestation key: its report carries the key's hash.
    let vouched = Sha256::new()
        .chain_update(attestation_key)
        .chain_update(qe_extra)
        .finalize();
    if qe_report[0x140..0x160] != vouched[..] {
        return Err(Rejection::Untrusted("TDX attestation key"));
    }
    // The attestation key signed the quote.
    let mut point = [4u8; 65];
    point[1..].copy_from_slice(attestation_key);
    let signed_quote = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point)
        .is_ok_and(|key| key.verify(signed, &quote_signature).is_ok());
    if !signed_quote {
        return Err(Rejection::Untrusted("TDX quote signature"));
    }

    // The TDX module that made the report is Intel's own: its signer and
    // attributes are all zero.
    if body[0x40..0x78].iter().any(|&byte| byte != 0) {
        return Err(Rejection::Untrusted("the TDX module is not Intel's"));
    }
    const ATTRIBUTE_DEBUG: u8 = 0x01;
    Ok(Claims {
        report_data: body[0x208..0x248].to_vec(),
        // MRTD: the VM's contents when it was started.
        measurement: body[0x88..0xB8].to_vec(),
        debug: body[0x78] & ATTRIBUTE_DEBUG != 0,
        details: Details {
            // The platform key's certificate names the machine, but in a
            // form this version does not read.
            machine: None,
            // MROWNER.
            launcher: given(&body[0xE8..0x118]),
            // MRCONFIGID.
            configuration: given(&body[0xB8..0xE8]),
            // TEE_TCB_SVN.
            firmware: Some(body[..0x10].to_vec()),
            // RTMR0 to RTMR3.
            later: body[0x148..0x208].chunks(48).map(<[u8]>::to_vec).collect(),
        },
    })
}

/// An ECDSA P-256 signature as the quote holds it: r then s, big-endian.
fn signature(bytes: &[u8]) -> Result<Signature, Rejection> {
    Signature::from_slice(bytes).map_err(|_| Rejection::Malformed("TDX quote signature"))
}

/// Reads fields off the front of a quote. Lengths are little-endian.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    const SHORT: Rejection = Rejection::Malformed("TDX quote length");

    fn peek(&self, length: usize) -> Result<&'a [u8], Rejection> {
        self.0.get(..length).ok_or(Self::SHORT)
    }

    fn take(&mut self, length: u32) -> Result<&'a [u8], Rejection> {
        let (taken, rest) = self
            .0
            .split_at_checked(length as usize)
            .ok_or(Self::SHORT)?;
        self.0 = rest;
        Ok(taken)
    }

    fn u16(&mut self) -> Result<u16, Rejection> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32, Rejection> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use enclaveme_core::{Attestation, Level, TeeKind, digest};
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer;

    use super::*;
    use crate::{Policy, Trust, Verified, verify_with};

    /// A genuine quote from an Intel Sapphire Rapids machine, from the
    /// go-tdx-guest project's test data.
    const REAL_QUOTE: &[u8] = include_bytes!("../tests/data/tdx/quote.bin");
    /// Where things are in it.
    const REAL_QE_REPORT: usize = 0x27C + 64 + 64 + 6;
    const REAL_PEM: usize = REAL_QE_REPORT + 384 + 64 + 2 + 32 + 6;

    /// A stand-in for Intel's chain, so that tests can sign quotes of
    /// their own. Its root is trusted only here.
    const TEST_ROOT: &[u8] = include_bytes!("../tests/data/synthetic/tdx/root.pem");
    const TEST_CHAIN: &[u8] = include_bytes!("../tests/data/synthetic/tdx/chain.pem");

    /// 1 January 2027: inside the validity of every certificate used here.
    fn test_time() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_798_761_600)
    }

    fn real(quote: &[u8], time: SystemTime) -> Result<Claims, Rejection> {
        let evidence = AttestationEvidence::environment(TeeKind::Tdx, quote.to_vec());
        verify(&evidence, &intel(), time)
    }

    #[test]
    fn a_real_quote_verifies_against_intels_root() {
        let claims = real(REAL_QUOTE, test_time()).unwrap_or_else(|no| panic!("{no}"));
        assert_eq!(claims.report_data[..4], [0x6c, 0x62, 0xde, 0xc1]);
        assert_eq!(claims.measurement[..4], [0x63, 0x63, 0xb8, 0x04]);
        assert_eq!(claims.measurement.len(), 48);
        assert!(!claims.debug);
        assert_eq!(
            claims.levels(TeeKind::Tdx),
            enclaveme_core::Levels::both(Level::Hardware)
        );
    }

    #[test]
    fn a_real_quote_says_what_booted_and_which_firmware() {
        let details = real(REAL_QUOTE, test_time()).unwrap().details;
        let mut firmware = [0u8; 16];
        firmware[..3].copy_from_slice(&[3, 0, 4]);
        assert_eq!(details.firmware.unwrap(), firmware);
        // Four registers. The first three were added to as the VM booted;
        // nothing has touched the last.
        assert_eq!(details.later.len(), 4);
        assert_eq!(details.later[0][..4], [0x29, 0x27, 0xda, 0x70]);
        assert_eq!(details.later[1][..4], [0x2c, 0x70, 0x0b, 0x8b]);
        assert_eq!(details.later[2][..4], [0x86, 0x52, 0xf0, 0xca]);
        assert_eq!(details.later[3], [0; 48]);
        // Its host named no owner and no configuration.
        assert_eq!(details.launcher, None);
        assert_eq!(details.configuration, None);
        assert_eq!(details.machine, None);
    }

    #[test]
    fn a_real_quote_altered_anywhere_is_refused() {
        let places = [
            ("header", 0x1C),
            ("measurement", 0x30 + 0x88),
            ("report data", 0x30 + 0x208),
            ("quote signature", 0x27C),
            ("attestation key", 0x27C + 64),
            ("quoting enclave report", REAL_QE_REPORT + 0x10),
            ("quoting enclave signer", REAL_QE_REPORT + 0x80),
            ("quoting enclave signature", REAL_QE_REPORT + 384),
            ("quoting enclave data", REAL_QE_REPORT + 384 + 64 + 2),
            ("platform certificate", REAL_PEM + 100),
            ("intermediate certificate", REAL_PEM + 2200),
        ];
        for (what, at) in places {
            let mut quote = REAL_QUOTE.to_vec();
            quote[at] ^= 0x04;
            assert!(real(&quote, test_time()).is_err(), "{what}");
        }
    }

    #[test]
    fn a_real_quote_needs_its_certificates_in_date() {
        for year in [2020, 2031] {
            let time = SystemTime::UNIX_EPOCH + Duration::from_secs((year - 1970) * 31_557_600);
            assert!(matches!(
                real(REAL_QUOTE, time),
                Err(Rejection::Untrusted(_))
            ));
        }
    }

    #[test]
    fn a_real_quote_is_refused_under_another_root() {
        let evidence = AttestationEvidence::environment(TeeKind::Tdx, REAL_QUOTE.to_vec());
        assert!(matches!(
            verify(&evidence, &Cert::from_pem(TEST_ROOT), test_time()),
            Err(Rejection::Untrusted(_))
        ));
    }

    // From here on: quotes signed by the stand-in chain.

    struct Quote {
        version: u16,
        debug: bool,
        measurement: [u8; 48],
        module_signer: u8,
        qe_signer: [u8; 32],
        qe_attributes: u8,
        owner: [u8; 48],
        config: [u8; 48],
    }

    impl Default for Quote {
        fn default() -> Self {
            Quote {
                version: 4,
                debug: false,
                measurement: [0x4D; 48],
                module_signer: 0,
                qe_signer: INTEL_QE_SIGNER,
                qe_attributes: 0x15,
                owner: [0; 48],
                config: [0; 48],
            }
        }
    }

    impl Quote {
        /// An attestation of "double" whose evidence is this quote.
        fn attest(&self, nonce: &[u8]) -> Attestation {
            let mut attestation =
                Attestation::new(b"double/v1", digest(&[1, 2]), digest(&[2, 4]), nonce);
            let key = |label: &[u8]| SigningKey::from_slice(&Sha256::digest(label)).unwrap();
            let platform_key = key(b"enclaveme test TDX platform key");
            let attestation_key = key(b"enclaveme test TDX attestation key");
            let public = attestation_key.verifying_key().to_sec1_point(false);
            let public = &public.as_bytes()[1..];
            let extra = [0xEE; 32];

            let mut quote = vec![0u8; SIGNED_LEN];
            quote[0..2].copy_from_slice(&self.version.to_le_bytes());
            quote[2..4].copy_from_slice(&KEY_TYPE_P256.to_le_bytes());
            quote[4..8].copy_from_slice(&TEE_TYPE_TDX.to_le_bytes());
            quote[12..28].copy_from_slice(&INTEL_QE_VENDOR);
            let body = &mut quote[48..];
            body[0x40] = self.module_signer;
            body[0x78] = self.debug.into();
            body[0x88..0xB8].copy_from_slice(&self.measurement);
            body[0xB8..0xE8].copy_from_slice(&self.config);
            body[0xE8..0x118].copy_from_slice(&self.owner);
            body[0x1A8..0x1D8].copy_from_slice(&[0x22; 48]);
            body[0x208..0x248].copy_from_slice(&attestation.report_data());
            let quote_signature: Signature = attestation_key.sign(&quote);

            let mut qe_report = [0u8; 384];
            qe_report[0x30] = self.qe_attributes;
            qe_report[0x80..0xA0].copy_from_slice(&self.qe_signer);
            let vouched = Sha256::new()
                .chain_update(public)
                .chain_update(extra)
                .finalize();
            qe_report[0x140..0x160].copy_from_slice(&vouched);
            let qe_signature: Signature = platform_key.sign(&qe_report);

            let mut certification = qe_report.to_vec();
            certification.extend(qe_signature.to_bytes());
            certification.extend((extra.len() as u16).to_le_bytes());
            certification.extend(extra);
            certification.extend(CERTIFICATION_PEM_CHAIN.to_le_bytes());
            certification.extend((TEST_CHAIN.len() as u32).to_le_bytes());
            certification.extend(TEST_CHAIN);

            let mut data = quote_signature.to_bytes().to_vec();
            data.extend(public);
            data.extend(CERTIFICATION_QE_REPORT.to_le_bytes());
            data.extend((certification.len() as u32).to_le_bytes());
            data.extend(certification);

            quote.extend((data.len() as u32).to_le_bytes());
            quote.extend(data);
            attestation.evidence = Some(AttestationEvidence::environment(TeeKind::Tdx, quote));
            attestation
        }
    }

    fn check(attestation: &Attestation, policy: &Policy) -> Result<Verified, Rejection> {
        let trust = Trust {
            intel_roots: Cert::from_pem(TEST_ROOT),
            ..Trust::default()
        };
        verify_with(attestation, policy, &trust)
    }

    fn hardware() -> Policy {
        Policy::at_least(Level::Hardware)
            .at_time(test_time())
            .nonce(b"challenge")
            .measurement(&[0x4D; 48])
    }

    #[test]
    fn a_good_attestation_is_accepted() {
        let attestation = Quote::default().attest(b"challenge");
        let attestation = Attestation::from_bytes(&attestation.to_bytes()).unwrap();
        let verified = check(&attestation, &hardware()).unwrap_or_else(|no| panic!("{no}"));
        assert_eq!(verified.confidentiality(), Level::Hardware);
        assert_eq!(verified.integrity(), Level::Hardware);
        assert_eq!(verified.tee(), Some(TeeKind::Tdx));
        assert_eq!(verified.measurement(), [0x4D; 48]);
        verified.matches(b"double/v1", &[1, 2], &[2, 4]).unwrap();
    }

    #[test]
    fn the_evidence_says_more_about_the_place() {
        let plain = check(&Quote::default().attest(b"challenge"), &hardware()).unwrap();
        assert_eq!(plain.machine(), None);
        assert_eq!(plain.launcher(), None);
        assert_eq!(plain.configuration(), None);
        assert_eq!(plain.firmware(), Some(&[0; 16][..]));
        let later = plain.later_measurements();
        assert_eq!(later.len(), 4);
        assert_eq!(later[2], [0x22; 48]);
        assert_eq!(later[3], [0; 48]);

        let quote = Quote {
            owner: [0x0E; 48],
            config: [0x0C; 48],
            ..Quote::default()
        };
        let verified = check(&quote.attest(b"challenge"), &hardware()).unwrap();
        assert_eq!(verified.launcher(), Some(&[0x0E; 48][..]));
        assert_eq!(verified.configuration(), Some(&[0x0C; 48][..]));
    }

    #[test]
    fn the_stand_in_root_is_not_trusted_for_real() {
        let attestation = Quote::default().attest(b"challenge");
        assert!(matches!(
            crate::verify(&attestation, &hardware()),
            Err(Rejection::Untrusted(_))
        ));
    }

    #[test]
    fn evidence_must_be_about_this_attestation() {
        let mut attestation = Quote::default().attest(b"challenge");
        attestation.output_digest = digest(&[2, 5]);
        assert_eq!(
            check(&attestation, &hardware()).unwrap_err(),
            Rejection::NotBound
        );
    }

    #[test]
    fn the_measurement_must_be_accepted() {
        let quote = Quote {
            measurement: [0x66; 48],
            ..Quote::default()
        };
        assert_eq!(
            check(&quote.attest(b"challenge"), &hardware()).unwrap_err(),
            Rejection::Measurement
        );
    }

    #[test]
    fn debug_counts_as_no_protection() {
        let quote = Quote {
            debug: true,
            ..Quote::default()
        };
        let attestation = quote.attest(b"challenge");
        assert!(matches!(
            check(&attestation, &hardware()),
            Err(Rejection::Level {
                found: Level::None,
                ..
            })
        ));
        let anything = Policy::new().at_time(test_time()).any_measurement();
        let verified = check(&attestation, &anything).unwrap();
        assert_eq!(verified.confidentiality(), Level::None);
        assert_eq!(verified.integrity(), Level::None);
    }

    #[test]
    fn only_intels_quoting_enclave_may_vouch_for_a_key() {
        // The platform's key signs the reports of other enclaves too, so
        // a chain to Intel is not enough.
        let another = Quote {
            qe_signer: [0x77; 32],
            ..Quote::default()
        };
        let debugged = Quote {
            qe_attributes: 0x17,
            ..Quote::default()
        };
        for quote in [another, debugged] {
            assert_eq!(
                check(&quote.attest(b"challenge"), &hardware()).unwrap_err(),
                Rejection::Untrusted("the TDX quote is not from Intel's quoting enclave")
            );
        }
    }

    #[test]
    fn the_tdx_module_must_be_intels() {
        let quote = Quote {
            module_signer: 1,
            ..Quote::default()
        };
        assert_eq!(
            check(&quote.attest(b"challenge"), &hardware()).unwrap_err(),
            Rejection::Untrusted("the TDX module is not Intel's")
        );
    }

    #[test]
    fn other_quote_versions_are_refused() {
        let quote = Quote {
            version: 5,
            ..Quote::default()
        };
        assert_eq!(
            check(&quote.attest(b"challenge"), &hardware()).unwrap_err(),
            Rejection::Unsupported("TDX quote version")
        );
    }

    #[test]
    fn a_cut_off_quote_is_malformed() {
        let whole = Quote::default().attest(b"challenge");
        let quote = &whole.evidence.as_ref().unwrap().raw;
        for length in 0..quote.len() {
            let mut attestation = whole.clone();
            attestation.evidence.as_mut().unwrap().raw.truncate(length);
            assert!(
                matches!(
                    check(&attestation, &hardware()),
                    Err(Rejection::Malformed(_))
                ),
                "cut to {length} bytes"
            );
        }
    }
}
