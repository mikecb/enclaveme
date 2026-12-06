//! Certificates: parsing, validity, and one link of a chain.

use std::time::{SystemTime, UNIX_EPOCH};

use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
use sha2::Sha384;
use x509_cert::Certificate;
use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::BasicConstraints;

use crate::Rejection;

const RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");

/// A parsed certificate, with the bytes its issuer signed.
pub(crate) struct Cert {
    inner: Certificate,
    signed: Vec<u8>,
}

impl Cert {
    pub fn from_der(der: &[u8]) -> Option<Self> {
        Self::new(Certificate::from_der(der).ok()?)
    }

    /// Every certificate in a PEM file.
    pub fn from_pem(pem: &[u8]) -> Vec<Self> {
        Certificate::load_pem_chain(pem)
            .map(|chain| chain.into_iter().filter_map(Self::new).collect())
            .unwrap_or_default()
    }

    fn new(inner: Certificate) -> Option<Self> {
        // A signature is over the DER encoding. If the certificate was not
        // DER to begin with, this differs from what was signed and the
        // signature check fails, which is the safe outcome.
        let signed = inner.tbs_certificate().to_der().ok()?;
        Some(Cert { inner, signed })
    }

    pub fn valid_at(&self, time: SystemTime) -> bool {
        let Ok(time) = time.duration_since(UNIX_EPOCH) else {
            return false;
        };
        let validity = self.inner.tbs_certificate().validity();
        validity.not_before.to_unix_duration() <= time
            && time <= validity.not_after.to_unix_duration()
    }

    /// The raw public key: for an elliptic-curve key, the encoded point.
    pub fn public_key_bytes(&self) -> &[u8] {
        self.inner
            .tbs_certificate()
            .subject_public_key_info()
            .subject_public_key
            .raw_bytes()
    }

    /// Whether this certificate may sign other certificates.
    fn is_authority(&self) -> bool {
        self.inner
            .tbs_certificate()
            .get_extension::<BasicConstraints>()
            .is_ok_and(|found| found.is_some_and(|(_, constraints)| constraints.ca))
    }

    /// Checks that `issuer` issued this certificate: the names match, the
    /// issuer is a certificate authority, and the signature verifies
    /// under the issuer's key.
    ///
    /// Only the schemes the hardware makers use are accepted: RSASSA-PSS
    /// with SHA-384 and a 48-byte salt (AMD), ECDSA P-256 with SHA-256
    /// (Intel) and ECDSA P-384 with SHA-384.
    pub fn issued_by(&self, issuer: &Cert) -> Result<(), Rejection> {
        const BAD: Rejection = Rejection::Untrusted("certificate chain");
        let tbs = self.inner.tbs_certificate();
        if tbs.issuer() != issuer.inner.tbs_certificate().subject() || !issuer.is_authority() {
            return Err(BAD);
        }
        let signature = self.inner.signature().raw_bytes();
        let scheme = self.inner.signature_algorithm().oid;
        let good = if scheme == RSASSA_PSS {
            let key = issuer
                .inner
                .tbs_certificate()
                .subject_public_key_info()
                .to_der()
                .ok()
                .and_then(|der| rsa::PublicKey::from_public_key_der(&der).ok())
                .ok_or(BAD)?;
            let key = rsa::pss::VerifyingKey::<Sha384>::new_with_salt_len(key, 48);
            rsa::pss::Signature::try_from(signature)
                .is_ok_and(|signature| key.verify(&self.signed, &signature).is_ok())
        } else if scheme == ECDSA_SHA256 {
            p256::ecdsa::Signature::from_der(signature)
                .is_ok_and(|signature| issuer.signed_p256(&self.signed, &signature))
        } else if scheme == ECDSA_SHA384 {
            p384::ecdsa::Signature::from_der(signature)
                .is_ok_and(|signature| issuer.signed_p384(&self.signed, &signature))
        } else {
            false
        };
        if good { Ok(()) } else { Err(BAD) }
    }

    /// Whether this certificate's key, a P-256 key, made `signature` over
    /// `message` (ECDSA with SHA-256).
    pub fn signed_p256(&self, message: &[u8], signature: &p256::ecdsa::Signature) -> bool {
        p256::ecdsa::VerifyingKey::from_sec1_bytes(self.public_key_bytes())
            .is_ok_and(|key| key.verify(message, signature).is_ok())
    }

    /// Whether this certificate's key, a P-384 key, made `signature` over
    /// `message` (ECDSA with SHA-384).
    pub fn signed_p384(&self, message: &[u8], signature: &p384::ecdsa::Signature) -> bool {
        p384::ecdsa::VerifyingKey::from_sec1_bytes(self.public_key_bytes())
            .is_ok_and(|key| key.verify(message, signature).is_ok())
    }

    /// Whether this certificate chains to one of `roots`, directly or
    /// through some of `others`, with every certificate on the way valid
    /// at `time`.
    pub fn chains_to<'a>(
        &self,
        others: impl IntoIterator<Item = &'a Cert>,
        roots: &[Cert],
        time: SystemTime,
    ) -> bool {
        let mut others: Vec<&Cert> = others.into_iter().collect();
        let mut current = self;
        loop {
            if !current.valid_at(time) {
                return false;
            }
            let rooted = |root: &Cert| current.issued_by(root).is_ok() && root.valid_at(time);
            if roots.iter().any(rooted) {
                return true;
            }
            // Each certificate is used at most once, so this ends.
            let Some(issuer) = others
                .iter()
                .position(|other| current.issued_by(other).is_ok())
            else {
                return false;
            };
            current = others.swap_remove(issuer);
        }
    }
}
