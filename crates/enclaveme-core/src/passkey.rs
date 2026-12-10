//! Signing keys from a passkey's PRF: WebAuthn's `prf` extension, CTAP2's
//! `hmac-secret` (the `enclaveme-fido` specification, 2.1).
//!
//! A passkey, such as a security key, gives 32 bytes for an input only to
//! someone who has it and passes its check. An ML-DSA key is derived from
//! them, so that the passkey is the key: nothing is stored, and the same
//! passkey asked the same way gives the same key. The key is in memory
//! while it is used.
//!
//! The derivation is fixed here so that a browser and a program talking
//! to a security key directly make the same key. Ask the PRF with user
//! verification: an authenticator keeps a second secret for evaluations
//! without it, which gives a different key.

use alloc::vec::Vec;

use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::soft::{SEED_LEN, Seed};
use crate::{Error, Result, SigAlgorithm};

/// The longest name a passkey's key may have.
pub const MAX_NAME_LEN: usize = 64;
/// The length of a PRF output.
pub const PRF_OUTPUT_LEN: usize = 32;

/// Begins what the PRF is asked for.
const INPUT_LABEL: &[u8] = b"enclaveme/v1/approver-passkey";
/// The salt with which a PRF output becomes a seed.
const KEY_LABEL: &[u8] = b"enclaveme/v1/approver-passkey-key";

/// The algorithms a passkey's key may have, with their codes, which are
/// also their codes in an approval note.
pub fn code(algorithm: SigAlgorithm) -> Option<u8> {
    match algorithm {
        SigAlgorithm::MlDsa87 => Some(1),
        SigAlgorithm::MlDsa65 => Some(2),
        SigAlgorithm::LegacyP256HardwareOnly => None,
    }
}

/// What the PRF is asked for: the input WebAuthn's `prf` extension takes
/// as `eval.first`. `name` tells apart the keys one passkey can give; at
/// most [`MAX_NAME_LEN`] bytes.
pub fn prf_input(name: &[u8]) -> Result<Vec<u8>> {
    if name.len() > MAX_NAME_LEN {
        return Err(Error::InvalidInput("the passkey key's name is too long"));
    }
    let mut input = Vec::with_capacity(INPUT_LABEL.len() + 1 + name.len());
    input.extend_from_slice(INPUT_LABEL);
    input.push(0);
    input.extend_from_slice(name);
    Ok(input)
}

/// The salt to give CTAP2's `hmac-secret` for the output WebAuthn's `prf`
/// gives for [`prf_input`]: SHA-256 of `"WebAuthn PRF"`, a zero byte and
/// the input, as browsers make it.
pub fn hmac_secret_salt(name: &[u8]) -> Result<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(b"WebAuthn PRF\0");
    hash.update(prf_input(name)?);
    Ok(hash.finalize().into())
}

/// The seed of the `algorithm` key for this PRF output: HKDF-SHA-512 with
/// a fixed salt and the algorithm's [`code`] as info. One output gives a
/// different key for each algorithm.
pub fn seed(algorithm: SigAlgorithm, prf_output: &[u8]) -> Result<Seed> {
    let code = code(algorithm).ok_or(Error::Unsupported {
        capability: "passkey keys of this algorithm",
    })?;
    if prf_output.len() != PRF_OUTPUT_LEN {
        return Err(Error::InvalidInput("a PRF output is 32 bytes"));
    }
    let mut seed: Seed = Zeroizing::new([0; SEED_LEN]);
    Hkdf::<Sha512>::new(Some(KEY_LABEL), prf_output)
        .expand(&[code], seed.as_mut_slice())
        .expect("32 bytes is a valid length");
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> alloc::string::String {
        bytes.iter().map(|b| alloc::format!("{b:02x}")).collect()
    }

    #[test]
    fn the_input_and_the_salt_are_as_specified() {
        // Worked out apart from this code (the `enclaveme-fido`
        // specification, 2.1).
        assert_eq!(
            hex(&prf_input(b"approvals").unwrap()),
            "656e636c6176656d652f76312f617070726f7665722d706173736b657900617070726f76616c73"
        );
        assert_eq!(
            hex(&hmac_secret_salt(b"approvals").unwrap()),
            "95ac089abb8b710e77362c12763e4069c24c13e4ef834c763d982ae0a39b0be1"
        );
        assert!(prf_input(&[b'a'; MAX_NAME_LEN]).is_ok());
        assert!(prf_input(&[b'a'; MAX_NAME_LEN + 1]).is_err());
        assert!(hmac_secret_salt(&[b'a'; MAX_NAME_LEN + 1]).is_err());
    }

    #[test]
    fn one_output_gives_one_seed_for_each_algorithm() {
        let output = [0x42; PRF_OUTPUT_LEN];
        let seed87 = seed(SigAlgorithm::MlDsa87, &output).unwrap();
        assert_eq!(seed87, seed(SigAlgorithm::MlDsa87, &output).unwrap());
        assert_ne!(seed87, seed(SigAlgorithm::MlDsa65, &output).unwrap());
        assert!(seed(SigAlgorithm::MlDsa87, &output[..31]).is_err());
        assert!(seed(SigAlgorithm::LegacyP256HardwareOnly, &output).is_err());
    }
}
