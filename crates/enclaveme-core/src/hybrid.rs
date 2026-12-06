//! Hybrid KEMs: ML-KEM combined with an elliptic-curve Diffie-Hellman group.
//!
//! This is the "CG" framework of draft-irtf-cfrg-hybrid-kems-12 with the
//! three instances of draft-irtf-cfrg-concrete-hybrid-kems-04:
//! MLKEM768-P256, MLKEM768-X25519 (identical to X-Wing) and MLKEM1024-P384.
//! Function and variable names follow the drafts so the two can be read side
//! by side. The private key is the 32-byte seed.

use alloc::vec;
use alloc::vec::Vec;
use core::marker::PhantomData;

use ml_kem::{MlKem768, MlKem1024};
use sha3::{Digest as _, Sha3_256};
use shake::{ExtendableOutput as _, Shake256, Update as _, XofReader as _};
use zeroize::Zeroizing;

use crate::soft::{MlKem, failure, fill_random};
use crate::{Error, Result, SharedSecret};

/// Length of a hybrid KEM seed (`Nseed`), which is also its decapsulation key.
pub(crate) const NSEED: usize = 32;

/// Randomness ML-KEM encapsulation consumes (`Nrandom`).
const MLKEM_NRANDOM: usize = 32;
/// Length of an ML-KEM seed (`KEM_PQ.Nseed`).
const MLKEM_NSEED: usize = 64;

/// The element was not a valid encoding of a point on the curve.
pub(crate) struct InvalidElement;

/// A "nominal group": what the drafts need from the elliptic curve.
pub(crate) trait Group {
    /// Length of the seed `random_scalar` takes.
    const NSEED: usize;
    /// Length of an encoded group element.
    const NELEM: usize;
    /// A private scalar.
    type Scalar;

    /// `RandomScalar(seed)`.
    fn random_scalar(seed: &[u8]) -> Result<Self::Scalar>;

    /// `Exp(g, scalar)`, encoded.
    fn element(scalar: &Self::Scalar) -> Vec<u8>;

    /// `ElementToSharedSecret(Exp(element, scalar))`.
    fn shared(
        scalar: &Self::Scalar,
        element: &[u8],
    ) -> core::result::Result<Zeroizing<Vec<u8>>, InvalidElement>;
}

/// Curve25519, as in RFC 7748. Every 32-byte string is a scalar and an
/// element.
pub(crate) struct X25519;

impl Group for X25519 {
    const NSEED: usize = 32;
    const NELEM: usize = 32;
    type Scalar = Zeroizing<[u8; 32]>;

    fn random_scalar(seed: &[u8]) -> Result<Self::Scalar> {
        let scalar = seed.try_into();
        Ok(Zeroizing::new(
            scalar.map_err(|_| failure("X25519 seed length"))?,
        ))
    }

    fn element(scalar: &Self::Scalar) -> Vec<u8> {
        x25519_dalek::x25519(**scalar, x25519_dalek::X25519_BASEPOINT_BYTES).to_vec()
    }

    fn shared(
        scalar: &Self::Scalar,
        element: &[u8],
    ) -> core::result::Result<Zeroizing<Vec<u8>>, InvalidElement> {
        let element: [u8; 32] = element.try_into().map_err(|_| InvalidElement)?;
        Ok(Zeroizing::new(
            x25519_dalek::x25519(**scalar, element).to_vec(),
        ))
    }
}

/// The NIST curves: uncompressed SEC1 points, scalars by rejection sampling,
/// and the x-coordinate as the shared secret.
macro_rules! nist_group {
    ($name:ident, $curve:ident, nseed = $nseed:expr, nscalar = $nscalar:expr, nelem = $nelem:expr) => {
        pub(crate) struct $name;

        impl Group for $name {
            const NSEED: usize = $nseed;
            const NELEM: usize = $nelem;
            type Scalar = $curve::SecretKey;

            fn random_scalar(seed: &[u8]) -> Result<Self::Scalar> {
                // The first Nscalar-byte chunk that is a scalar in [1, order).
                // A chunk is rejected with probability below 2^-32.
                seed.chunks_exact($nscalar)
                    .find_map(|chunk| $curve::SecretKey::from_slice(chunk).ok())
                    .ok_or_else(|| failure("no valid scalar in the seed"))
            }

            fn element(scalar: &Self::Scalar) -> Vec<u8> {
                use $curve::elliptic_curve::sec1::ToSec1Point as _;
                scalar.public_key().to_sec1_point(false).as_bytes().to_vec()
            }

            fn shared(
                scalar: &Self::Scalar,
                element: &[u8],
            ) -> core::result::Result<Zeroizing<Vec<u8>>, InvalidElement> {
                // Only the uncompressed encoding is an element of this group.
                if element.len() != Self::NELEM || element[0] != 0x04 {
                    return Err(InvalidElement);
                }
                let point =
                    $curve::PublicKey::from_sec1_bytes(element).map_err(|_| InvalidElement)?;
                let shared = scalar.diffie_hellman(&point);
                Ok(Zeroizing::new(shared.raw_secret_bytes().to_vec()))
            }
        }
    };
}

nist_group!(P256, p256, nseed = 128, nscalar = 32, nelem = 65);
nist_group!(P384, p384, nseed = 48, nscalar = 48, nelem = 97);

/// One concrete hybrid KEM.
pub(crate) trait Suite {
    /// `KEM_PQ`.
    type Kem: MlKem;
    /// `Group_T`.
    type Group: Group;
    /// `Label`, which separates the instances from one another.
    const LABEL: &'static [u8];
}

pub(crate) struct Instance<K, G>(PhantomData<(K, G)>);

/// MLKEM768-P256.
pub(crate) type MlKem768P256 = Instance<MlKem768, P256>;
/// MLKEM768-X25519, also known as X-Wing.
pub(crate) type MlKem768X25519 = Instance<MlKem768, X25519>;
/// MLKEM1024-P384.
pub(crate) type MlKem1024P384 = Instance<MlKem1024, P384>;

impl Suite for MlKem768P256 {
    type Kem = MlKem768;
    type Group = P256;
    const LABEL: &'static [u8] = b"MLKEM768-P256";
}

impl Suite for MlKem768X25519 {
    type Kem = MlKem768;
    type Group = X25519;
    const LABEL: &'static [u8] = b"\\.//^\\";
}

impl Suite for MlKem1024P384 {
    type Kem = MlKem1024;
    type Group = P384;
    const LABEL: &'static [u8] = b"MLKEM1024-P384";
}

type Scalar<S> = <<S as Suite>::Group as Group>::Scalar;

/// `expandDecapsKeyG`, without the encapsulation keys: SHAKE256 stretches the
/// seed into an ML-KEM seed and a group seed.
fn expand_decaps_key<S: Suite>(
    seed: &[u8; NSEED],
) -> Result<(Zeroizing<[u8; MLKEM_NSEED]>, Scalar<S>)> {
    let mut seed_full = Zeroizing::new(vec![0u8; MLKEM_NSEED + S::Group::NSEED]);
    let mut prg = Shake256::default();
    prg.update(seed);
    prg.finalize_xof().read(&mut seed_full);

    let (seed_pq, seed_t) = seed_full.split_at(MLKEM_NSEED);
    let mut dk_pq = Zeroizing::new([0u8; MLKEM_NSEED]);
    dk_pq.copy_from_slice(seed_pq);
    Ok((dk_pq, S::Group::random_scalar(seed_t)?))
}

/// `C2PRICombiner`: SHA3-256 over both shared secrets, the group ciphertext,
/// the group public key and the label.
fn combine<S: Suite>(ss_pq: &[u8], ss_t: &[u8], ct_t: &[u8], ek_t: &[u8]) -> SharedSecret {
    let mut kdf = Sha3_256::new();
    for part in [ss_pq, ss_t, ct_t, ek_t, S::LABEL] {
        sha3::Digest::update(&mut kdf, part);
    }
    SharedSecret::new(kdf.finalize().into())
}

/// The encapsulation key for a seed: `ek_PQ || ek_T`.
pub(crate) fn public_key<S: Suite>(seed: &[u8; NSEED]) -> Result<Vec<u8>> {
    let (dk_pq, dk_t) = expand_decaps_key::<S>(seed)?;
    let mut ek = S::Kem::public(&dk_pq);
    ek.extend_from_slice(&S::Group::element(&dk_t));
    Ok(ek)
}

/// `EncapsDerand`: encapsulation with the caller's randomness, which is the
/// ML-KEM randomness followed by the seed of the ephemeral scalar.
fn encapsulate_derand<S: Suite>(ek: &[u8], randomness: &[u8]) -> Result<(Vec<u8>, SharedSecret)> {
    if ek.len() != S::Kem::NEK + S::Group::NELEM {
        return Err(Error::InvalidInput("public key length"));
    }
    let (ek_pq, ek_t) = ek.split_at(S::Kem::NEK);
    let (m, seed_e) = randomness.split_at(MLKEM_NRANDOM);
    let m: &[u8; MLKEM_NRANDOM] = m.try_into().expect("split at this length");

    let (mut ct, ss_pq) = S::Kem::encapsulate(ek_pq, m)?;
    let sk_e = S::Group::random_scalar(seed_e)?;
    let ct_t = S::Group::element(&sk_e);
    let ss_t = S::Group::shared(&sk_e, ek_t)
        .map_err(|InvalidElement| Error::InvalidInput("public key"))?;

    let ss = combine::<S>(ss_pq.as_slice(), &ss_t, &ct_t, ek_t);
    ct.extend_from_slice(&ct_t);
    Ok((ct, ss))
}

/// Encapsulates a fresh shared secret to `ek`. Returns `ct_PQ || ct_T` and
/// the secret.
pub(crate) fn encapsulate<S: Suite>(ek: &[u8]) -> Result<(Vec<u8>, SharedSecret)> {
    let mut randomness = Zeroizing::new(vec![0u8; MLKEM_NRANDOM + S::Group::NSEED]);
    fill_random(&mut randomness)?;
    encapsulate_derand::<S>(ek, &randomness)
}

/// Recovers the shared secret from `ct` with the key for `seed`.
pub(crate) fn decapsulate<S: Suite>(seed: &[u8; NSEED], ct: &[u8]) -> Result<SharedSecret> {
    if ct.len() != S::Kem::NCT + S::Group::NELEM {
        return Err(Error::InvalidInput("ciphertext length"));
    }
    let (ct_pq, ct_t) = ct.split_at(S::Kem::NCT);
    let (dk_pq, dk_t) = expand_decaps_key::<S>(seed)?;
    let ek_t = S::Group::element(&dk_t);

    let ss_pq = S::Kem::decapsulate(&dk_pq, ct_pq)?;
    let ss_t = S::Group::shared(&dk_t, ct_t)
        .map_err(|InvalidElement| Error::InvalidInput("ciphertext"))?;
    Ok(combine::<S>(ss_pq.as_slice(), &ss_t, ct_t, &ek_t))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::string::String;

    /// The vectors of draft-irtf-cfrg-concrete-hybrid-kems-04, Appendix B.
    const VECTORS: &str = include_str!("testdata/hybrid-kems-04.txt");

    fn unhex(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Every vector for the KEM called `name`, as field name to bytes.
    fn vectors(name: &str) -> Vec<BTreeMap<String, Vec<u8>>> {
        let mut out = Vec::new();
        let mut wanted = false;
        for line in VECTORS.lines() {
            if let Some(header) = line.strip_prefix('[') {
                wanted = header.strip_suffix(']').unwrap() == name;
                if wanted {
                    out.push(BTreeMap::new());
                }
            } else if let (true, Some((field, hex))) = (wanted, line.split_once(" = ")) {
                out.last_mut().unwrap().insert(field.into(), unhex(hex));
            }
        }
        out
    }

    fn check<S: Suite>(name: &str, scalar_bytes: impl Fn(&Scalar<S>) -> Vec<u8>) {
        let vectors = vectors(name);
        assert_eq!(vectors.len(), 10, "{name}");
        for vector in vectors {
            let seed: [u8; NSEED] = vector["seed"].as_slice().try_into().unwrap();
            assert_eq!(vector["decapsulation_key"], seed);

            let (_, dk_t) = expand_decaps_key::<S>(&seed).unwrap();
            assert_eq!(scalar_bytes(&dk_t), vector["decapsulation_key_t"], "{name}");

            let ek = public_key::<S>(&seed).unwrap();
            assert_eq!(ek, vector["encapsulation_key"], "{name}");

            let (ct, ss) = encapsulate_derand::<S>(&ek, &vector["randomness"]).unwrap();
            assert_eq!(ct, vector["ciphertext"], "{name}");
            assert_eq!(ss.as_bytes().as_slice(), vector["shared_secret"], "{name}");

            let ss = decapsulate::<S>(&seed, &vector["ciphertext"]).unwrap();
            assert_eq!(ss.as_bytes().as_slice(), vector["shared_secret"], "{name}");
        }
    }

    #[test]
    fn mlkem768_p256_matches_the_draft() {
        check::<MlKem768P256>("MLKEM768-P256", |scalar| scalar.to_bytes().to_vec());
    }

    #[test]
    fn mlkem768_x25519_matches_the_draft() {
        check::<MlKem768X25519>("MLKEM768-X25519", |scalar| scalar.to_vec());
    }

    #[test]
    fn mlkem1024_p384_matches_the_draft() {
        check::<MlKem1024P384>("MLKEM1024-P384", |scalar| scalar.to_bytes().to_vec());
    }

    #[test]
    fn rejection_sampling_skips_invalid_scalars() {
        // Zero and the group order are not scalars; the next chunk is used.
        let order = unhex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        let mut seed = vec![0u8; 32];
        seed.extend_from_slice(&order);
        seed.extend_from_slice(&[0xff; 32]);
        seed.extend_from_slice(&[0x01; 32]);
        assert_eq!(
            P256::random_scalar(&seed).unwrap().to_bytes().as_slice(),
            [0x01; 32]
        );

        // The largest scalar, order - 1, is accepted.
        let mut largest = order.clone();
        *largest.last_mut().unwrap() -= 1;
        assert_eq!(
            P256::random_scalar(&largest).unwrap().to_bytes().as_slice(),
            largest
        );

        // A seed with no valid chunk is an error, not a weak key.
        assert!(P256::random_scalar(&[0u8; 128]).is_err());
        assert!(P384::random_scalar(&[0xff; 48]).is_err());
    }

    #[test]
    fn invalid_curve_points_are_rejected() {
        let seed = [7u8; NSEED];
        let (nct, nek) = (1088, 1184);
        {
            let ek = public_key::<MlKem768P256>(&seed).unwrap();
            let (ct, ss) = encapsulate::<MlKem768P256>(&ek).unwrap();
            assert_eq!(
                decapsulate::<MlKem768P256>(&seed, &ct).unwrap().as_bytes(),
                ss.as_bytes()
            );

            // Not on the curve.
            let mut off_curve = ct.clone();
            *off_curve.last_mut().unwrap() ^= 1;
            assert!(decapsulate::<MlKem768P256>(&seed, &off_curve).is_err());
            let mut bad_ek = ek.clone();
            *bad_ek.last_mut().unwrap() ^= 1;
            assert!(encapsulate::<MlKem768P256>(&bad_ek).is_err());

            // A valid point in another encoding is still not an element.
            for tag in [0x00, 0x02, 0x03, 0x06, 0x07] {
                let mut other = ct.clone();
                other[nct] = tag;
                assert!(
                    decapsulate::<MlKem768P256>(&seed, &other).is_err(),
                    "tag {tag}"
                );
                let mut other = ek.clone();
                other[nek] = tag;
                assert!(encapsulate::<MlKem768P256>(&other).is_err(), "tag {tag}");
            }

            // Wrong lengths.
            assert!(decapsulate::<MlKem768P256>(&seed, &ct[..ct.len() - 1]).is_err());
            assert!(encapsulate::<MlKem768P256>(&ek[..ek.len() - 1]).is_err());
        }
    }

    #[test]
    fn altered_ciphertexts_give_other_secrets() {
        let seed = [9u8; NSEED];
        let ek = public_key::<MlKem768X25519>(&seed).unwrap();
        let (ct, ss) = encapsulate::<MlKem768X25519>(&ek).unwrap();
        for index in [0, 1087, 1088, 1119] {
            let mut altered = ct.clone();
            altered[index] ^= 1;
            let other = decapsulate::<MlKem768X25519>(&seed, &altered).unwrap();
            assert_ne!(other.as_bytes(), ss.as_bytes(), "byte {index}");
        }
    }
}
