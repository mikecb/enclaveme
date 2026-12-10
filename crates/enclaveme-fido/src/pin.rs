//! CTAP2's PIN/UV auth protocols, one and two: the shared secret with the
//! authenticator, and how things are encrypted and authenticated under it
//! (CTAP 2.1, 6.5.6 and 6.5.7).

use aes::Aes256;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::NoPadding};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use p256::elliptic_curve::sec1::ToSec1Point as _;
use p256::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::cbor::Value;
use crate::{Error, Result};

/// Which PIN/UV auth protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Protocol {
    One,
    Two,
}

impl Protocol {
    pub(crate) fn number(self) -> i128 {
        match self {
            Protocol::One => 1,
            Protocol::Two => 2,
        }
    }

    /// The shared secret from the ECDH shared point's x-coordinate.
    pub(crate) fn kdf(self, z: &[u8; 32]) -> Zeroizing<Vec<u8>> {
        match self {
            Protocol::One => Zeroizing::new(Sha256::digest(z).to_vec()),
            Protocol::Two => {
                let hkdf = Hkdf::<Sha256>::new(Some(&[0; 32]), z);
                let mut secret = Zeroizing::new(vec![0; 64]);
                let (hmac_key, aes_key) = secret.split_at_mut(32);
                hkdf.expand(b"CTAP2 HMAC key", hmac_key).expect("32 bytes");
                hkdf.expand(b"CTAP2 AES key", aes_key).expect("32 bytes");
                secret
            }
        }
    }

    fn aes_key(self, secret: &[u8]) -> &[u8] {
        match self {
            Protocol::One => secret,
            Protocol::Two => &secret[32..],
        }
    }

    /// Encrypts whole AES blocks. Protocol one uses a zero IV; protocol
    /// two a random one, written first.
    pub(crate) fn encrypt(self, secret: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let iv = match self {
            Protocol::One => [0; 16],
            Protocol::Two => random::<16>()?,
        };
        Ok(self.encrypt_with(secret, &iv, plaintext))
    }

    pub(crate) fn encrypt_with(self, secret: &[u8], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
        assert!(plaintext.len().is_multiple_of(16), "whole blocks only");
        let cipher = cbc::Encryptor::<Aes256>::new_from_slices(self.aes_key(secret), iv)
            .expect("32-byte key, 16-byte IV");
        let mut buffer = plaintext.to_vec();
        cipher
            .encrypt_padded::<NoPadding>(&mut buffer, plaintext.len())
            .expect("whole blocks");
        match self {
            Protocol::One => buffer,
            Protocol::Two => [iv.as_slice(), &buffer].concat(),
        }
    }

    pub(crate) fn decrypt(self, secret: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (iv, body) = match self {
            Protocol::One => (&[0u8; 16][..], ciphertext),
            Protocol::Two if ciphertext.len() >= 16 => ciphertext.split_at(16),
            Protocol::Two => return Err(Error::Protocol("an encrypted answer is too short")),
        };
        if body.is_empty() || !body.len().is_multiple_of(16) {
            return Err(Error::Protocol("an encrypted answer is not whole blocks"));
        }
        let cipher = cbc::Decryptor::<Aes256>::new_from_slices(self.aes_key(secret), iv)
            .expect("32-byte key, 16-byte IV");
        let mut buffer = Zeroizing::new(body.to_vec());
        let length = cipher
            .decrypt_padded::<NoPadding>(&mut buffer)
            .map_err(|_| Error::Protocol("an encrypted answer is not whole blocks"))?
            .len();
        buffer.truncate(length);
        Ok(buffer)
    }

    /// The MAC of `message` under `key`: a shared secret, or a PIN/UV auth
    /// token.
    pub(crate) fn authenticate(self, key: &[u8], message: &[u8]) -> Vec<u8> {
        let key = match self {
            Protocol::Two if key.len() == 64 => &key[..32],
            _ => key,
        };
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any length");
        mac.update(message);
        let tag = mac.finalize().into_bytes().to_vec();
        match self {
            Protocol::One => tag[..16].to_vec(),
            Protocol::Two => tag,
        }
    }
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0; N];
    getrandom::fill(&mut out).map_err(|_| Error::Protocol("the system random source failed"))?;
    Ok(out)
}

/// The platform's half of a key agreement: its COSE key, and the shared
/// secret with the authenticator.
pub(crate) struct Agreement {
    pub(crate) key: Value,
    pub(crate) secret: Zeroizing<Vec<u8>>,
}

/// A fresh key agreement with the authenticator whose key is `peer`, a
/// COSE_Key of type EC2 on P-256.
pub(crate) fn agree(protocol: Protocol, peer: &Value) -> Result<Agreement> {
    // A random 32 bytes is a scalar but with probability about 2^-32.
    let ours = loop {
        if let Ok(key) = SecretKey::from_slice(&Zeroizing::new(random::<32>()?)[..]) {
            break key;
        }
    };
    agree_with(protocol, &ours, peer)
}

pub(crate) fn agree_with(protocol: Protocol, ours: &SecretKey, peer: &Value) -> Result<Agreement> {
    let peer = public_key(peer)?;
    let shared = ours.diffie_hellman(&peer);
    let z: [u8; 32] = shared.raw_secret_bytes().as_slice().try_into().expect("32");
    let z = Zeroizing::new(z);
    Ok(Agreement {
        key: cose_key(&ours.public_key()),
        secret: protocol.kdf(&z),
    })
}

/// A P-256 public key as a COSE_Key, as the PIN protocols send it.
pub(crate) fn cose_key(key: &PublicKey) -> Value {
    let point = key.to_sec1_point(false);
    let bytes = point.as_bytes();
    Value::map([
        (Value::Int(1), Value::Int(2)),
        // "ECDH-ES + HKDF-256", although it is not what is done (6.5.6).
        (Value::Int(3), Value::Int(-25)),
        (Value::Int(-1), Value::Int(1)),
        (Value::Int(-2), Value::bytes(&bytes[1..33])),
        (Value::Int(-3), Value::bytes(&bytes[33..65])),
    ])
}

pub(crate) fn public_key(cose: &Value) -> Result<PublicKey> {
    let bad = Error::Protocol("the authenticator's key agreement key is not a P-256 key");
    if cose.at(1).and_then(Value::as_int) != Some(2)
        || cose.at(-1).and_then(Value::as_int) != Some(1)
    {
        return Err(bad);
    }
    let coordinate = |label| {
        cose.at(label)
            .and_then(Value::as_bytes)
            .filter(|bytes| bytes.len() == 32)
    };
    let (Some(x), Some(y)) = (coordinate(-2), coordinate(-3)) else {
        return Err(bad);
    };
    let point = [&[4u8][..], x, y].concat();
    PublicKey::from_sec1_bytes(&point).map_err(|_| bad)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    pub(crate) fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The scalar 0x1111 or 0x2222, as `reference/vectors.py` uses.
    pub(crate) fn scalar(value: u16) -> SecretKey {
        let mut bytes = [0; 32];
        bytes[30..].copy_from_slice(&value.to_be_bytes());
        SecretKey::from_slice(&bytes).unwrap()
    }

    // From reference/vectors.py, worked out with python-fido2.
    pub(crate) const PLATFORM_KEY: &str = "a5010203381820012158200dcc7648c78a3118f2612866fe83ef19f40304f623399e1211a10f2b3d1c05cf22582030e8027677bcb912943e99ff71140ea9bc24713be1b75c31ff4054724c4f9d00";
    const AUTHENTICATOR_KEY: &str = "a501020338182001215820a62f048f367359809c2d46c2049d7d7bf268c3c073c472753cb18a24a8ad20b1225820caccf8104b666795c7f35dac9dc444b3c2c61978198c49859955b99956da5edb";

    fn authenticator() -> Value {
        Value::decode_all(&unhex(AUTHENTICATOR_KEY)).unwrap()
    }

    #[test]
    fn the_key_agreement_matches_python_fido2() {
        let agreement = agree_with(Protocol::One, &scalar(0x1111), &authenticator()).unwrap();
        assert_eq!(hex(&agreement.key.encode()), PLATFORM_KEY);
        assert_eq!(
            hex(&agreement.secret),
            "48e8c6f209e1d6dd0dcde7b8e168d149cba4bee8f24bb6f7b644d06559f539be"
        );
        let agreement = agree_with(Protocol::Two, &scalar(0x1111), &authenticator()).unwrap();
        assert_eq!(
            hex(&agreement.secret),
            "6d7ccab35d0015f1f3bd1f1487e2d9b157174ad73cc2da407b9aa9f4a572e18c\
             9655d3abfd148a5fcd775183514327141c7d204c890bbcadafd18df084ed36f0"
        );
        // Both sides get the same secret.
        let platform = Value::decode_all(&unhex(PLATFORM_KEY)).unwrap();
        let theirs = agree_with(Protocol::Two, &scalar(0x2222), &platform).unwrap();
        assert_eq!(theirs.secret, agreement.secret);
    }

    #[test]
    fn encryption_and_macs_match_python_fido2() {
        let salt: Vec<u8> = (0..32).collect();
        let token: Vec<u8> = (100..132).collect();
        let cdh = Sha256::digest(b"cdh");
        for (protocol, salt_enc, salt_auth, token_auth) in [
            (
                Protocol::One,
                "cf2f3709971ce81ae1d516a6f05620cd5a58d3f37a8daa5a20111d56b99252a3",
                "b496a568ffd137cb3fbcc12ea025ff77",
                "aafcdb42a1a5a9ab39c6bb5d80ee9045",
            ),
            (
                Protocol::Two,
                "00000000000000000000000000000000\
                 355769a94cd4e307292f51a359006fd4a3d44bef82521e1b1c4034dbe22e49f5",
                "05795fb611fefd5c7362017fed6984ba74bffec689ec96919d11f20cbe767cf5",
                "aafcdb42a1a5a9ab39c6bb5d80ee90457795af3155392a3277c7b2513ebce443",
            ),
        ] {
            let secret = agree_with(protocol, &scalar(0x1111), &authenticator())
                .unwrap()
                .secret;
            let encrypted = protocol.encrypt_with(&secret, &[0; 16], &salt);
            assert_eq!(hex(&encrypted), salt_enc);
            assert_eq!(*protocol.decrypt(&secret, &encrypted).unwrap(), salt);
            assert_eq!(hex(&protocol.authenticate(&secret, &encrypted)), salt_auth);
            assert_eq!(hex(&protocol.authenticate(&token, &cdh)), token_auth);
        }
        // Protocol two picks a fresh IV each time.
        let secret = agree_with(Protocol::Two, &scalar(0x1111), &authenticator())
            .unwrap()
            .secret;
        let once = Protocol::Two.encrypt(&secret, &salt).unwrap();
        assert_ne!(once, Protocol::Two.encrypt(&secret, &salt).unwrap());
        assert_eq!(*Protocol::Two.decrypt(&secret, &once).unwrap(), salt);
    }

    #[test]
    fn bad_keys_and_ciphertexts_are_refused() {
        let mut bad = authenticator();
        if let Value::Map(entries) = &mut bad {
            entries[4].1 = Value::bytes(&[0; 32]); // not on the curve
        }
        assert!(public_key(&bad).is_err());
        assert!(public_key(&Value::map([(Value::Int(1), Value::Int(1))])).is_err());
        let secret = vec![0; 64];
        assert!(Protocol::Two.decrypt(&secret, &[0; 15]).is_err());
        assert!(Protocol::Two.decrypt(&secret, &[0; 16]).is_err());
        assert!(Protocol::One.decrypt(&secret[..32], &[0; 20]).is_err());
    }
}
