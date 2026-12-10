//! Checking an authenticator's attestation: a `packed` statement (WebAuthn
//! 8.2) with a certificate chain to roots the checker trusts.

use std::time::{SystemTime, UNIX_EPOCH};

use p256::ecdsa::signature::Verifier as _;
use rsa::pkcs1v15;
use rsa::pkcs8::DecodePublicKey as _;
use sha2::Sha256;
use x509_cert::Certificate;
use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::BasicConstraints;

use crate::cbor::Value;
use crate::{Error, Result};

const ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
/// id-fido-gen-ce-aaguid (WebAuthn 8.2.1).
const AAGUID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.45724.1.1.4");

/// A parsed certificate, with the bytes its issuer signed.
#[derive(Clone)]
pub(crate) struct Cert {
    inner: Certificate,
    signed: Vec<u8>,
}

impl std::fmt::Debug for Cert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Cert({})", self.inner.tbs_certificate().subject())
    }
}

impl Cert {
    pub(crate) fn from_der(der: &[u8]) -> Option<Self> {
        let inner = Certificate::from_der(der).ok()?;
        // The issuer signed the DER encoding; if this was not DER to begin
        // with, the signature check fails, which is the safe outcome.
        let signed = inner.tbs_certificate().to_der().ok()?;
        Some(Self { inner, signed })
    }

    pub(crate) fn from_pem(pem: &[u8]) -> Vec<Self> {
        Certificate::load_pem_chain(pem)
            .map(|chain| {
                chain
                    .into_iter()
                    .filter_map(|cert| Self::from_der(&cert.to_der().ok()?))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn valid_at(&self, time: SystemTime) -> bool {
        let Ok(time) = time.duration_since(UNIX_EPOCH) else {
            return false;
        };
        let validity = self.inner.tbs_certificate().validity();
        validity.not_before.to_unix_duration() <= time
            && time <= validity.not_after.to_unix_duration()
    }

    fn public_key_bytes(&self) -> &[u8] {
        self.inner
            .tbs_certificate()
            .subject_public_key_info()
            .subject_public_key
            .raw_bytes()
    }

    fn is_authority(&self) -> bool {
        self.inner
            .tbs_certificate()
            .get_extension::<BasicConstraints>()
            .is_ok_and(|found| found.is_some_and(|(_, constraints)| constraints.ca))
    }

    /// The AAGUID the certificate names, if it names one; `Err` if the
    /// extension is there and malformed.
    fn aaguid(&self) -> std::result::Result<Option<[u8; 16]>, ()> {
        let Some(extensions) = self.inner.tbs_certificate().extensions() else {
            return Ok(None);
        };
        let Some(extension) = extensions.iter().find(|ext| ext.extn_id == AAGUID) else {
            return Ok(None);
        };
        match extension.extn_value.as_bytes() {
            [0x04, 0x10, aaguid @ ..] if aaguid.len() == 16 && !extension.critical => {
                Ok(Some(aaguid.try_into().expect("16 bytes")))
            }
            _ => Err(()),
        }
    }

    /// Whether this certificate's P-256 key made the ECDSA signature
    /// (DER) over `message`.
    pub(crate) fn signed_p256(&self, message: &[u8], signature: &[u8]) -> bool {
        let Ok(signature) = p256::ecdsa::Signature::from_der(signature) else {
            return false;
        };
        p256::ecdsa::VerifyingKey::from_sec1_bytes(self.public_key_bytes())
            .is_ok_and(|key| key.verify(message, &signature).is_ok())
    }

    /// Whether `issuer` issued this certificate: names match, the issuer
    /// is an authority, and the signature verifies. ECDSA P-256 with
    /// SHA-256, ECDSA P-384 with SHA-384 and RSA PKCS #1 v1.5 with SHA-256,
    /// which is what FIDO makers' roots use.
    fn issued_by(&self, issuer: &Cert) -> bool {
        let tbs = self.inner.tbs_certificate();
        if tbs.issuer() != issuer.inner.tbs_certificate().subject() || !issuer.is_authority() {
            return false;
        }
        let signature = self.inner.signature().raw_bytes();
        let scheme = self.inner.signature_algorithm().oid;
        if scheme == ECDSA_SHA256 {
            issuer.signed_p256(&self.signed, signature)
        } else if scheme == ECDSA_SHA384 {
            p384::ecdsa::Signature::from_der(signature).is_ok_and(|signature| {
                p384::ecdsa::VerifyingKey::from_sec1_bytes(issuer.public_key_bytes())
                    .is_ok_and(|key| key.verify(&self.signed, &signature).is_ok())
            })
        } else if scheme == RSA_SHA256 {
            let key = issuer
                .inner
                .tbs_certificate()
                .subject_public_key_info()
                .to_der()
                .ok()
                .and_then(|der| rsa::PublicKey::from_public_key_der(&der).ok());
            key.is_some_and(|key| {
                pkcs1v15::Signature::try_from(signature).is_ok_and(|signature| {
                    pkcs1v15::VerifyingKey::<Sha256>::new(key)
                        .verify(&self.signed, &signature)
                        .is_ok()
                })
            })
        } else {
            false
        }
    }

    /// Whether this certificate chains to one of `roots`, directly or
    /// through some of `others`, every certificate valid at `time`.
    fn chains_to(&self, others: &[Cert], roots: &[Cert], time: SystemTime) -> bool {
        let mut others: Vec<&Cert> = others.iter().collect();
        let mut current = self;
        loop {
            if !current.valid_at(time) {
                return false;
            }
            if roots
                .iter()
                .any(|root| current.issued_by(root) && root.valid_at(time))
            {
                return true;
            }
            // Each certificate is used at most once, so this ends.
            let Some(issuer) = others.iter().position(|other| current.issued_by(other)) else {
                return false;
            };
            current = others.swap_remove(issuer);
        }
    }
}

/// What an attestation showed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shown {
    /// A certificate chain to a trusted root vouched for the key, made by
    /// an authenticator of this AAGUID.
    Vouched([u8; 16]),
    /// Nothing that a root vouches for: no statement, or one by the
    /// credential's own key.
    Nothing,
}

/// Checks the attestation `statement` of format `format` over
/// `auth_data` and `client_data_hash`. `aaguid` is the one in the
/// authenticator data.
pub(crate) fn check(
    format: &str,
    statement: &Value,
    auth_data: &[u8],
    client_data_hash: &[u8; 32],
    aaguid: [u8; 16],
    roots: &[Cert],
    time: SystemTime,
) -> Result<Shown> {
    let bad = |why| Err(Error::Rejected(why));
    match format {
        "none" => return Ok(Shown::Nothing),
        "packed" => {}
        _ => return bad("the attestation is in a format this does not read"),
    }
    let Some(chain) = statement.field("x5c") else {
        // Self attestation: signed by the credential's own key, which says
        // nothing about where the key is.
        return Ok(Shown::Nothing);
    };
    if statement.field("alg").and_then(Value::as_int) != Some(-7) {
        return bad("the attestation is not ES256");
    }
    let Some(signature) = statement.field("sig").and_then(Value::as_bytes) else {
        return bad("the attestation has no signature");
    };
    let certs: Option<Vec<Cert>> = chain
        .as_array()
        .unwrap_or_default()
        .iter()
        .map(|der| der.as_bytes().and_then(Cert::from_der))
        .collect();
    let Some((leaf, others)) = certs.as_deref().and_then(<[Cert]>::split_first) else {
        return bad("the attestation's certificates cannot be read");
    };
    let signed = [auth_data, client_data_hash.as_slice()].concat();
    if !leaf.signed_p256(&signed, signature) {
        return bad("the attestation's signature does not verify");
    }
    if leaf.is_authority() {
        return bad("the attestation certificate is a certificate authority");
    }
    match leaf.aaguid() {
        Ok(Some(named)) if named != aaguid => {
            return bad("the attestation certificate names another AAGUID");
        }
        Err(()) => return bad("the attestation certificate's AAGUID is malformed"),
        _ => {}
    }
    if !leaf.chains_to(others, roots, time) {
        return bad("the attestation does not chain to a trusted root");
    }
    Ok(Shown::Vouched(aaguid))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn testdata(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/src/testdata/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    fn cert(name: &str) -> Cert {
        Cert::from_der(&testdata(name)).unwrap()
    }

    fn now() -> SystemTime {
        UNIX_EPOCH + std::time::Duration::from_secs(1_800_000_000)
    }

    const AAGUID_BYTES: [u8; 16] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ];

    #[test]
    fn chains_of_both_kinds_are_followed() {
        let (root, intermediate, leaf) = (
            vec![cert("root.der")],
            vec![cert("intermediate.der")],
            cert("leaf.der"),
        );
        assert!(leaf.chains_to(&intermediate, &root, now()));
        // Not without the intermediate, nor to another root,
        assert!(!leaf.chains_to(&[], &root, now()));
        assert!(!leaf.chains_to(&intermediate, &[cert("other-root.der")], now()));
        // nor outside the certificates' lifetimes.
        assert!(!leaf.chains_to(&intermediate, &root, UNIX_EPOCH));
        // An older key's chain: one RSA root.
        assert!(cert("rsa-leaf.der").chains_to(&[], &[cert("rsa-root.der")], now()));
        assert_eq!(leaf.aaguid(), Ok(Some(AAGUID_BYTES)));
        assert_eq!(cert("root.der").aaguid(), Ok(None));
    }

    #[test]
    fn a_packed_attestation_made_by_python_fido2_is_read() {
        let auth_data = testdata("python-registration-auth-data.bin");
        let statement = Value::decode_all(&testdata("python-registration-statement.cbor")).unwrap();
        let cdh: [u8; 32] = <Sha256 as sha2::Digest>::digest(b"registration").into();
        let roots = [cert("root.der")];
        let shown = check(
            "packed",
            &statement,
            &auth_data,
            &cdh,
            AAGUID_BYTES,
            &roots,
            now(),
        );
        assert_eq!(shown.unwrap(), Shown::Vouched(AAGUID_BYTES));

        // Anything changed is refused.
        let other_roots = [cert("other-root.der")];
        assert!(
            check(
                "packed",
                &statement,
                &auth_data,
                &cdh,
                AAGUID_BYTES,
                &other_roots,
                now()
            )
            .is_err()
        );
        assert!(
            check(
                "packed",
                &statement,
                &auth_data,
                &[0; 32],
                AAGUID_BYTES,
                &roots,
                now()
            )
            .is_err()
        );
        assert!(
            check(
                "packed",
                &statement,
                &auth_data,
                &cdh,
                [0; 16],
                &roots,
                now()
            )
            .is_err()
        );
        assert!(
            check(
                "tpm",
                &statement,
                &auth_data,
                &cdh,
                AAGUID_BYTES,
                &roots,
                now()
            )
            .is_err()
        );
        let mut changed = auth_data.clone();
        changed[33] ^= 1;
        assert!(
            check(
                "packed",
                &statement,
                &changed,
                &cdh,
                AAGUID_BYTES,
                &roots,
                now()
            )
            .is_err()
        );
        assert_eq!(
            check(
                "none",
                &Value::map([]),
                &auth_data,
                &cdh,
                AAGUID_BYTES,
                &roots,
                now()
            )
            .unwrap(),
            Shown::Nothing
        );
    }
}
