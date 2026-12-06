//! Certificates: parsing, validity, and one link of a chain.

use std::time::{SystemTime, UNIX_EPOCH};

use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
use sha2::Sha384;
use x509_cert::Certificate;
use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::der::{Decode, Encode};

use crate::Rejection;

const RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");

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

    /// Checks that `issuer` issued this certificate: the names match and
    /// the signature verifies under the issuer's key.
    ///
    /// Only the one scheme AMD uses is accepted so far: RSASSA-PSS with
    /// SHA-384 and a 48-byte salt.
    pub fn issued_by(&self, issuer: &Cert) -> Result<(), Rejection> {
        const BAD: Rejection = Rejection::Untrusted("certificate chain");
        let tbs = self.inner.tbs_certificate();
        if tbs.issuer() != issuer.inner.tbs_certificate().subject() {
            return Err(BAD);
        }
        if self.inner.signature_algorithm().oid != RSASSA_PSS {
            return Err(BAD);
        }
        let key = issuer
            .inner
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .ok()
            .and_then(|der| rsa::PublicKey::from_public_key_der(&der).ok())
            .ok_or(BAD)?;
        let key = rsa::pss::VerifyingKey::<Sha384>::new_with_salt_len(key, 48);
        let signature =
            rsa::pss::Signature::try_from(self.inner.signature().raw_bytes()).map_err(|_| BAD)?;
        key.verify(&self.signed, &signature).map_err(|_| BAD)
    }
}
