//! Pure-Rust implementations of the supported algorithms.
//!
//! Used by every backend that holds key material in memory while it is in
//! use: the software backend, hardware-sealed keys, and keys inside a compute
//! enclave. Primitives come from the RustCrypto crates; nothing here is a new
//! construction.
//!
//! A key is represented by a 32-byte **root seed**. The material each
//! algorithm needs is expanded from it with HKDF-SHA-512 under an
//! algorithm-specific label, so a backend only ever has to store, seal or
//! derive 32 bytes.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use getrandom::SysRng;
use hkdf::Hkdf;
use ml_dsa::signature::{Keypair as _, Verifier as _};
use ml_dsa::{EncodedVerifyingKey, MlDsa65, MlDsa87, MlDsaParams};
use ml_kem::kem::{Decapsulate as _, KeyExport as _};
use ml_kem::{MlKem768, MlKem1024};
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::blob::{self, Aead, SALT_LEN, SealedBlob};
use crate::hybrid::{self, MlKem768P256, MlKem768X25519, MlKem1024P384};
use crate::{Algorithm, Error, KemAlgorithm, Provider, Result, SharedSecret, SigAlgorithm};

/// Length of a root seed.
pub const SEED_LEN: usize = 32;

/// A root seed. Zeroized when dropped.
pub type Seed = Zeroizing<[u8; SEED_LEN]>;

#[derive(Debug)]
struct Failure(&'static str);

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl core::error::Error for Failure {}

pub(crate) fn failure(what: &'static str) -> Error {
    Error::Backend(Box::new(Failure(what)))
}

/// Fills a buffer from the operating system's random source.
pub fn fill_random(out: &mut [u8]) -> Result<()> {
    getrandom::fill(out).map_err(|_| failure("the system random source failed"))
}

/// Fills a fixed-size array from the operating system's random source.
pub fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut out = Zeroizing::new([0u8; N]);
    fill_random(out.as_mut_slice())?;
    Ok(out)
}

/// A fresh random root seed.
pub fn random_seed() -> Result<Seed> {
    random()
}

fn expand(ikm: &[u8], salt: Option<&[u8]>, label: &[u8], id: u16, out: &mut [u8]) {
    let mut info = Vec::with_capacity(label.len() + 2);
    info.extend_from_slice(label);
    info.extend_from_slice(&id.to_be_bytes());
    Hkdf::<Sha512>::new(salt, ikm)
        .expand(&info, out)
        .expect("output is far below the HKDF length limit");
}

fn keygen_material<const N: usize>(
    algorithm: Algorithm,
    seed: &[u8; SEED_LEN],
) -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0u8; N]);
    expand(
        seed,
        None,
        b"enclaveme/v1/keygen/",
        algorithm.id(),
        out.as_mut_slice(),
    );
    out
}

const HARDWARE_ONLY: Error = Error::Unsupported {
    capability: "legacy P-256 keys exist only in hardware",
};

// ---------------------------------------------------------------- ML-DSA --

fn mldsa_key<P: MlDsaParams>(alg: SigAlgorithm, seed: &[u8; SEED_LEN]) -> ml_dsa::SigningKey<P> {
    let xi = keygen_material::<32>(alg.into(), seed);
    ml_dsa::SigningKey::<P>::from_seed(&ml_dsa::Seed::from(*xi))
}

fn mldsa_public<P: MlDsaParams>(alg: SigAlgorithm, seed: &[u8; SEED_LEN]) -> Vec<u8> {
    mldsa_key::<P>(alg, seed).verifying_key().encode().to_vec()
}

fn mldsa_sign<P: MlDsaParams>(
    alg: SigAlgorithm,
    seed: &[u8; SEED_LEN],
    message: &[u8],
) -> Result<Vec<u8>> {
    // Hedged (randomized) signing, the FIPS 204 default.
    let signature = mldsa_key::<P>(alg, seed)
        .expanded_key()
        .sign_randomized(message, &[], &mut SysRng)
        .map_err(|_| failure("ML-DSA signing failed"))?;
    Ok(signature.encode().to_vec())
}

fn mldsa_verify<P: MlDsaParams>(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let encoded = EncodedVerifyingKey::<P>::try_from(public_key)
        .map_err(|_| Error::InvalidInput("public key length"))?;
    let key = ml_dsa::VerifyingKey::<P>::decode(&encoded);
    let signature =
        ml_dsa::Signature::<P>::try_from(signature).map_err(|_| Error::VerificationFailed)?;
    key.verify(message, &signature)
        .map_err(|_| Error::VerificationFailed)
}

// ---------------------------------------------------------------- ML-KEM --

/// One ML-KEM parameter set, with the private key held as its 64-byte seed
/// (`d || z` in FIPS 203).
pub(crate) trait MlKem {
    /// Length of an encapsulation key.
    const NEK: usize;
    /// Length of a ciphertext.
    const NCT: usize;

    /// The encapsulation key for a seed.
    fn public(dz: &[u8; 64]) -> Vec<u8>;

    /// `Encaps_internal`: encapsulates to `public_key` using the 32 uniformly
    /// random bytes `m`.
    fn encapsulate(public_key: &[u8], m: &[u8; 32]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)>;

    /// Recovers the shared secret. Only the ciphertext's length can be wrong.
    fn decapsulate(dz: &[u8; 64], ciphertext: &[u8]) -> Result<Zeroizing<[u8; 32]>>;
}

macro_rules! mlkem {
    ($params:ty, $nek:expr, $nct:expr) => {
        impl MlKem for $params {
            const NEK: usize = $nek;
            const NCT: usize = $nct;

            fn public(dz: &[u8; 64]) -> Vec<u8> {
                ml_kem::DecapsulationKey::<$params>::from_seed(ml_kem::Seed::from(*dz))
                    .encapsulation_key()
                    .to_bytes()
                    .to_vec()
            }

            fn encapsulate(
                public_key: &[u8],
                m: &[u8; 32],
            ) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
                let encoded = public_key
                    .try_into()
                    .map_err(|_| Error::InvalidInput("public key length"))?;
                let key = ml_kem::EncapsulationKey::<$params>::new(encoded)
                    .map_err(|_| Error::InvalidInput("public key"))?;
                let (ciphertext, shared) = key.encapsulate_deterministic(&ml_kem::B32::from(*m));
                Ok((ciphertext.to_vec(), Zeroizing::new(shared.into())))
            }

            fn decapsulate(dz: &[u8; 64], ciphertext: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
                let shared =
                    ml_kem::DecapsulationKey::<$params>::from_seed(ml_kem::Seed::from(*dz))
                        .decapsulate_slice(ciphertext)
                        .map_err(|_| Error::InvalidInput("ciphertext length"))?;
                Ok(Zeroizing::new(shared.into()))
            }
        }
    };
}

mlkem!(MlKem768, 1184, 1088);
mlkem!(MlKem1024, 1568, 1568);

fn mlkem_public<P: MlKem>(alg: KemAlgorithm, seed: &[u8; SEED_LEN]) -> Vec<u8> {
    P::public(&keygen_material::<64>(alg.into(), seed))
}

fn mlkem_encapsulate<P: MlKem>(public_key: &[u8]) -> Result<(Vec<u8>, SharedSecret)> {
    let m = random::<32>()?;
    let (ciphertext, shared) = P::encapsulate(public_key, &m)?;
    Ok((ciphertext, SharedSecret::new(*shared)))
}

fn mlkem_decapsulate<P: MlKem>(
    alg: KemAlgorithm,
    seed: &[u8; SEED_LEN],
    ciphertext: &[u8],
) -> Result<SharedSecret> {
    let shared = P::decapsulate(&keygen_material::<64>(alg.into(), seed), ciphertext)?;
    Ok(SharedSecret::new(*shared))
}

/// A hybrid KEM's own 32-byte seed, which the drafts call its decapsulation
/// key.
fn hybrid_seed(alg: KemAlgorithm, seed: &[u8; SEED_LEN]) -> Zeroizing<[u8; 32]> {
    keygen_material::<32>(alg.into(), seed)
}

// ------------------------------------------------------------ public API --

/// Whether this module implements `algorithm`.
pub fn supports(algorithm: Algorithm) -> bool {
    match algorithm {
        Algorithm::Sig(SigAlgorithm::MlDsa87 | SigAlgorithm::MlDsa65) => true,
        Algorithm::Sig(SigAlgorithm::LegacyP256HardwareOnly) => false,
        Algorithm::Kem(
            KemAlgorithm::MlKem1024
            | KemAlgorithm::MlKem768
            | KemAlgorithm::HybridP384MlKem1024
            | KemAlgorithm::HybridP256MlKem768
            | KemAlgorithm::HybridX25519MlKem768,
        ) => true,
    }
}

/// The encoded public key for `seed` under `algorithm`.
pub fn public_key(algorithm: Algorithm, seed: &[u8; SEED_LEN]) -> Result<Vec<u8>> {
    Ok(match algorithm {
        Algorithm::Sig(a @ SigAlgorithm::MlDsa87) => mldsa_public::<MlDsa87>(a, seed),
        Algorithm::Sig(a @ SigAlgorithm::MlDsa65) => mldsa_public::<MlDsa65>(a, seed),
        Algorithm::Sig(SigAlgorithm::LegacyP256HardwareOnly) => return Err(HARDWARE_ONLY),
        Algorithm::Kem(a @ KemAlgorithm::MlKem1024) => mlkem_public::<MlKem1024>(a, seed),
        Algorithm::Kem(a @ KemAlgorithm::MlKem768) => mlkem_public::<MlKem768>(a, seed),
        Algorithm::Kem(a @ KemAlgorithm::HybridP384MlKem1024) => {
            hybrid::public_key::<MlKem1024P384>(&hybrid_seed(a, seed))?
        }
        Algorithm::Kem(a @ KemAlgorithm::HybridP256MlKem768) => {
            hybrid::public_key::<MlKem768P256>(&hybrid_seed(a, seed))?
        }
        Algorithm::Kem(a @ KemAlgorithm::HybridX25519MlKem768) => {
            hybrid::public_key::<MlKem768X25519>(&hybrid_seed(a, seed))?
        }
    })
}

/// Signs `message` with the key for `seed`.
pub fn sign(algorithm: SigAlgorithm, seed: &[u8; SEED_LEN], message: &[u8]) -> Result<Vec<u8>> {
    match algorithm {
        SigAlgorithm::MlDsa87 => mldsa_sign::<MlDsa87>(algorithm, seed, message),
        SigAlgorithm::MlDsa65 => mldsa_sign::<MlDsa65>(algorithm, seed, message),
        SigAlgorithm::LegacyP256HardwareOnly => Err(HARDWARE_ONLY),
    }
}

/// Verifies a signature. Fails with [`Error::VerificationFailed`].
pub fn verify(
    algorithm: SigAlgorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    match algorithm {
        SigAlgorithm::MlDsa87 => mldsa_verify::<MlDsa87>(public_key, message, signature),
        SigAlgorithm::MlDsa65 => mldsa_verify::<MlDsa65>(public_key, message, signature),
        SigAlgorithm::LegacyP256HardwareOnly => Err(Error::Unsupported {
            capability: "verifying legacy P-256 signatures",
        }),
    }
}

/// Encapsulates a fresh shared secret to `public_key`. Returns the ciphertext
/// and the secret.
pub fn encapsulate(algorithm: KemAlgorithm, public_key: &[u8]) -> Result<(Vec<u8>, SharedSecret)> {
    match algorithm {
        KemAlgorithm::MlKem1024 => mlkem_encapsulate::<MlKem1024>(public_key),
        KemAlgorithm::MlKem768 => mlkem_encapsulate::<MlKem768>(public_key),
        KemAlgorithm::HybridP384MlKem1024 => hybrid::encapsulate::<MlKem1024P384>(public_key),
        KemAlgorithm::HybridP256MlKem768 => hybrid::encapsulate::<MlKem768P256>(public_key),
        KemAlgorithm::HybridX25519MlKem768 => hybrid::encapsulate::<MlKem768X25519>(public_key),
    }
}

/// Recovers the shared secret from `ciphertext` with the key for `seed`.
///
/// As ML-KEM specifies, a ciphertext of the right length that was not made
/// for this key does not fail: it yields an unrelated secret. A hybrid
/// ciphertext whose elliptic-curve part is not a point on the curve is
/// rejected.
pub fn decapsulate(
    algorithm: KemAlgorithm,
    seed: &[u8; SEED_LEN],
    ciphertext: &[u8],
) -> Result<SharedSecret> {
    match algorithm {
        a @ KemAlgorithm::MlKem1024 => mlkem_decapsulate::<MlKem1024>(a, seed, ciphertext),
        a @ KemAlgorithm::MlKem768 => mlkem_decapsulate::<MlKem768>(a, seed, ciphertext),
        a @ KemAlgorithm::HybridP384MlKem1024 => {
            hybrid::decapsulate::<MlKem1024P384>(&hybrid_seed(a, seed), ciphertext)
        }
        a @ KemAlgorithm::HybridP256MlKem768 => {
            hybrid::decapsulate::<MlKem768P256>(&hybrid_seed(a, seed), ciphertext)
        }
        a @ KemAlgorithm::HybridX25519MlKem768 => {
            hybrid::decapsulate::<MlKem768X25519>(&hybrid_seed(a, seed), ciphertext)
        }
    }
}

fn blob_cipher(kek: &[u8; 32], salt: &[u8; SALT_LEN]) -> Aes256Gcm {
    let mut key = Zeroizing::new([0u8; 32]);
    expand(
        kek,
        Some(salt),
        b"enclaveme/v1/seal/",
        1,
        key.as_mut_slice(),
    );
    Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key))
}

fn blob_aad(header: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(header.len() + aad.len());
    out.extend_from_slice(header);
    out.extend_from_slice(aad);
    out
}

/// Seals `plaintext` under a 32-byte key-encryption key into the envelope
/// described in [`crate::blob`].
///
/// Each blob is encrypted under its own key, derived from `kek` and a fresh
/// random salt, so there is no limit on how many blobs one `kek` may seal.
pub fn seal(
    kek: &[u8; 32],
    provider: Provider,
    kek_id: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let mut out = blob::encode_header(provider, Aead::Aes256GcmHkdfSha512, kek_id)?;
    let salt = random::<SALT_LEN>()?;
    let ciphertext = blob_cipher(kek, &salt)
        .encrypt(
            &Nonce::default(),
            Payload {
                msg: plaintext,
                aad: &blob_aad(&out, aad),
            },
        )
        .map_err(|_| failure("sealing failed"))?;
    out.extend_from_slice(salt.as_slice());
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Opens a blob made by [`seal`] with the same `kek` and `aad`.
pub fn unseal(kek: &[u8; 32], blob: &SealedBlob<'_>, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let Aead::Aes256GcmHkdfSha512 = blob.aead;
    blob_cipher(kek, blob.salt)
        .decrypt(
            &Nonce::default(),
            Payload {
                msg: blob.ciphertext,
                aad: &blob_aad(blob.header(), aad),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::UnsealFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const SEED_A: [u8; SEED_LEN] = [0x11; SEED_LEN];
    const SEED_B: [u8; SEED_LEN] = [0x22; SEED_LEN];

    #[test]
    fn sign_and_verify() {
        for alg in [SigAlgorithm::MlDsa87, SigAlgorithm::MlDsa65] {
            let public = public_key(alg.into(), &SEED_A).unwrap();
            let signature = sign(alg, &SEED_A, b"message").unwrap();
            verify(alg, &public, b"message", &signature).unwrap();

            assert!(matches!(
                verify(alg, &public, b"other message", &signature),
                Err(Error::VerificationFailed)
            ));
            let other = public_key(alg.into(), &SEED_B).unwrap();
            assert!(matches!(
                verify(alg, &other, b"message", &signature),
                Err(Error::VerificationFailed)
            ));
            let mut tampered = signature.clone();
            tampered[10] ^= 1;
            assert!(verify(alg, &public, b"message", &tampered).is_err());
            assert!(verify(alg, &public, b"message", &signature[..100]).is_err());
            assert!(verify(alg, &public[..100], b"message", &signature).is_err());
        }
    }

    #[test]
    fn public_key_sizes_match_fips_204_and_203() {
        let size = |a: Algorithm| public_key(a, &SEED_A).unwrap().len();
        assert_eq!(size(SigAlgorithm::MlDsa87.into()), 2592);
        assert_eq!(size(SigAlgorithm::MlDsa65.into()), 1952);
        assert_eq!(size(KemAlgorithm::MlKem1024.into()), 1568);
        assert_eq!(size(KemAlgorithm::MlKem768.into()), 1184);
        assert_eq!(size(KemAlgorithm::HybridP384MlKem1024.into()), 1665);
        assert_eq!(size(KemAlgorithm::HybridP256MlKem768.into()), 1249);
        assert_eq!(size(KemAlgorithm::HybridX25519MlKem768.into()), 1216);
        assert_eq!(
            sign(SigAlgorithm::MlDsa87, &SEED_A, b"m").unwrap().len(),
            4627
        );
        assert_eq!(
            sign(SigAlgorithm::MlDsa65, &SEED_A, b"m").unwrap().len(),
            3309
        );
    }

    #[test]
    fn keys_are_deterministic_and_separated() {
        let a87 = public_key(SigAlgorithm::MlDsa87.into(), &SEED_A).unwrap();
        assert_eq!(
            a87,
            public_key(SigAlgorithm::MlDsa87.into(), &SEED_A).unwrap()
        );
        assert_ne!(
            a87,
            public_key(SigAlgorithm::MlDsa87.into(), &SEED_B).unwrap()
        );
        // The same root seed gives unrelated keys for different algorithms.
        let k1024 = public_key(KemAlgorithm::MlKem1024.into(), &SEED_A).unwrap();
        let k768 = public_key(KemAlgorithm::MlKem768.into(), &SEED_A).unwrap();
        assert_ne!(k1024[..32], k768[..32]);
    }

    #[test]
    fn signing_is_randomized() {
        let one = sign(SigAlgorithm::MlDsa65, &SEED_A, b"message").unwrap();
        let two = sign(SigAlgorithm::MlDsa65, &SEED_A, b"message").unwrap();
        assert_ne!(one, two);
    }

    #[test]
    fn encapsulate_and_decapsulate() {
        for (alg, ct_len) in [
            (KemAlgorithm::MlKem1024, 1568),
            (KemAlgorithm::MlKem768, 1088),
            (KemAlgorithm::HybridP384MlKem1024, 1665),
            (KemAlgorithm::HybridP256MlKem768, 1153),
            (KemAlgorithm::HybridX25519MlKem768, 1120),
        ] {
            let public = public_key(alg.into(), &SEED_A).unwrap();
            let (ciphertext, sent) = encapsulate(alg, &public).unwrap();
            assert_eq!(ciphertext.len(), ct_len);
            let received = decapsulate(alg, &SEED_A, &ciphertext).unwrap();
            assert_eq!(sent.as_bytes(), received.as_bytes());

            // Implicit rejection: the wrong key or a modified ciphertext
            // yields a different secret rather than an error.
            let wrong = decapsulate(alg, &SEED_B, &ciphertext).unwrap();
            assert_ne!(sent.as_bytes(), wrong.as_bytes());
            let mut tampered = ciphertext.clone();
            tampered[0] ^= 1;
            let other = decapsulate(alg, &SEED_A, &tampered).unwrap();
            assert_ne!(sent.as_bytes(), other.as_bytes());

            assert!(decapsulate(alg, &SEED_A, &ciphertext[..10]).is_err());
            assert!(encapsulate(alg, &public[..10]).is_err());
        }
    }

    #[test]
    fn two_encapsulations_differ() {
        for alg in [KemAlgorithm::MlKem1024, KemAlgorithm::HybridP384MlKem1024] {
            let public = public_key(alg.into(), &SEED_A).unwrap();
            let (ct_one, ss_one) = encapsulate(alg, &public).unwrap();
            let (ct_two, ss_two) = encapsulate(alg, &public).unwrap();
            assert_ne!(ct_one, ct_two);
            assert_ne!(ss_one.as_bytes(), ss_two.as_bytes());
        }
    }

    #[test]
    fn hardware_only_algorithms_say_so() {
        assert!(!supports(SigAlgorithm::LegacyP256HardwareOnly.into()));
        assert!(matches!(
            public_key(SigAlgorithm::LegacyP256HardwareOnly.into(), &SEED_A),
            Err(Error::Unsupported { .. })
        ));
        assert!(sign(SigAlgorithm::LegacyP256HardwareOnly, &SEED_A, b"m").is_err());
    }

    #[test]
    fn seal_and_unseal() {
        let kek = [0x33; 32];
        let sealed = seal(&kek, Provider::Software, b"id", b"api token", b"context").unwrap();
        let blob = SealedBlob::decode(&sealed).unwrap();
        assert_eq!(blob.provider, Provider::Software);
        assert_eq!(blob.kek_id, b"id");
        assert_eq!(
            unseal(&kek, &blob, b"context").unwrap().as_slice(),
            b"api token"
        );

        // Wrong key, wrong associated data, modified header or ciphertext.
        assert!(matches!(
            unseal(&[0x34; 32], &blob, b"context"),
            Err(Error::UnsealFailed)
        ));
        assert!(matches!(
            unseal(&kek, &blob, b"other"),
            Err(Error::UnsealFailed)
        ));
        for index in [5, 9, 12, sealed.len() - 1] {
            let mut bad = sealed.clone();
            bad[index] ^= 1;
            if let Ok(blob) = SealedBlob::decode(&bad) {
                assert!(unseal(&kek, &blob, b"context").is_err(), "byte {index}");
            }
        }
    }

    #[test]
    fn sealing_twice_gives_different_blobs() {
        let kek = [0x33; 32];
        let one = seal(&kek, Provider::Software, b"", b"same", b"").unwrap();
        let two = seal(&kek, Provider::Software, b"", b"same", b"").unwrap();
        assert_ne!(one, two);
        let empty = seal(&kek, Provider::Software, b"", b"", b"").unwrap();
        let blob = SealedBlob::decode(&empty).unwrap();
        assert_eq!(
            unseal(&kek, &blob, b"").unwrap().as_slice(),
            &vec![0u8; 0][..]
        );
    }
}
