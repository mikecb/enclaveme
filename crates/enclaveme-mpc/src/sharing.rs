//! Verifiable secret sharing: `SPEC.md`, section 1.
//!
//! A dealer splits a 32-byte secret among *n* parties so that any *t* of
//! them can bring it back and fewer learn nothing. The dealer also publishes
//! a [`Dealing`], which every party checks its own [`Share`] against. Shares
//! that pass all belong to one secret, so it does not matter which *t* are
//! later combined, and a share that was changed is caught and its party
//! named.
//!
//! ```
//! use enclaveme_mpc::sharing::{Dealing, Share, deal};
//!
//! # fn main() -> enclaveme_core::Result<()> {
//! let secret = [7u8; 32];
//!
//! // The dealer: any 2 of 3 parties.
//! let (dealing, shares) = deal(&secret, 2, 3, b"backups/2026")?;
//!
//! // Each party, on receiving the public dealing and its own share:
//! let dealing = Dealing::from_bytes(&dealing.to_bytes())?;
//! let share = Share::from_bytes(shares[0].to_bytes().as_slice())?;
//! dealing.check(&share)?;
//!
//! // Later, whoever is given two shares:
//! let recovered = dealing.combine(&[shares[2].clone(), shares[0].clone()])?;
//! assert_eq!(*recovered, secret);
//! # Ok(())
//! # }
//! ```
//!
//! # Rules for using it
//!
//! - A dealing comes into use only once **every** party has checked its
//!   share against the same [`Dealing::id`]. If one cannot, deal again.
//! - Shares are secret. Send each one only to its party, over a private
//!   channel.
//! - The dealer sees the secret, and so does whoever combines. This module
//!   does not protect them; an enclave around each is what does.
//!
//! The specification says why the scheme holds and what has, and has not,
//! been checked about it.

use enclaveme_core::{Error, Result, soft};
use p384::elliptic_curve::ops::Reduce;
use p384::{FieldBytes, Scalar};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

/// Length of a secret, in bytes.
pub const SECRET_LEN: usize = 32;
/// Length of a dealing's id, in bytes.
pub const ID_LEN: usize = 64;
/// Length of an encoded share, in bytes.
pub const SHARE_LEN: usize = 2 + ELEMENT_LEN + SALT_LEN;
/// The longest context a dealing can carry, in bytes.
pub const MAX_CONTEXT_LEN: usize = 255;

/// A secret that is wiped when dropped.
pub type Secret = Zeroizing<[u8; SECRET_LEN]>;

const VERSION: u8 = 1;
const ELEMENT_LEN: usize = 48;
const SALT_LEN: usize = 32;
const COMMITMENT_LEN: usize = 64;
const COMMIT_LABEL: &[u8] = b"enclaveme/v1/sharing/commit";
const CHALLENGE_LABEL: &[u8] = b"enclaveme/v1/sharing/challenge";
const ID_LABEL: &[u8] = b"enclaveme/v1/sharing/id";

/// Where random bytes come from. Always the system's source outside tests.
type Random<'a> = &'a mut dyn FnMut(&mut [u8]) -> Result<()>;

/// Splits `secret` among `parties` parties so that any `threshold` of them
/// can bring it back.
///
/// `context` says what the secret is for. It is public, at most
/// [`MAX_CONTEXT_LEN`] bytes, and part of the dealing: a share will not
/// check against a dealing made for a different context.
///
/// Returns the public dealing and one share per party, in party order. Give
/// each party the dealing and its own share, and keep nothing.
///
/// # Errors
///
/// [`Error::InvalidInput`] unless 2 ≤ `threshold` ≤ `parties` and the
/// context is short enough.
pub fn deal(
    secret: &[u8; SECRET_LEN],
    threshold: u8,
    parties: u8,
    context: &[u8],
) -> Result<(Dealing, Vec<Share>)> {
    deal_with(secret, threshold, parties, context, &mut soft::fill_random)
}

fn deal_with(
    secret: &[u8; SECRET_LEN],
    threshold: u8,
    parties: u8,
    context: &[u8],
    random: Random<'_>,
) -> Result<(Dealing, Vec<Share>)> {
    check_parameters(threshold, parties, context)?;
    let header = header(threshold, parties, context);

    // The secret's polynomial, with the secret as its constant term, and
    // the mask, which is random throughout.
    let mut polynomial = Zeroizing::new(Vec::with_capacity(usize::from(threshold)));
    polynomial.push(secret_element(secret));
    for _ in 1..threshold {
        polynomial.push(random_element(random)?);
    }
    let mut mask = Zeroizing::new(Vec::with_capacity(usize::from(threshold)));
    for _ in 0..threshold {
        mask.push(random_element(random)?);
    }

    let mut shares = Vec::with_capacity(usize::from(parties));
    let mut commitments = Vec::with_capacity(usize::from(parties));
    for party in 1..=parties {
        let value = Zeroizing::new(evaluate(&polynomial, party));
        let masked = Zeroizing::new(evaluate(&mask, party));
        let mut salt = Zeroizing::new([0u8; SALT_LEN]);
        random(salt.as_mut_slice())?;
        commitments.push(commitment(&header, party, &value, &masked, &salt));
        shares.push(Share { party, value, salt });
    }

    let challenge = challenge(&header, &commitments);
    let response = polynomial
        .iter()
        .zip(mask.iter())
        .map(|(coefficient, masking)| *masking + challenge * *coefficient)
        .collect();

    let dealing = Dealing {
        threshold,
        parties,
        context: context.to_vec(),
        commitments,
        response,
    };
    Ok((dealing, shares))
}

/// The public record of one sharing of a secret.
///
/// It holds nothing secret and is the same for every party.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dealing {
    threshold: u8,
    parties: u8,
    context: Vec<u8>,
    commitments: Vec<[u8; COMMITMENT_LEN]>,
    response: Vec<Scalar>,
}

impl Dealing {
    /// How many shares bring the secret back.
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// How many parties hold a share.
    pub fn parties(&self) -> u8 {
        self.parties
    }

    /// What the dealer said the secret is for.
    pub fn context(&self) -> &[u8] {
        &self.context
    }

    /// A digest of the whole dealing, which names it.
    ///
    /// Parties compare ids to be sure they all hold the same dealing.
    pub fn id(&self) -> [u8; ID_LEN] {
        let mut hash = Sha512::new();
        hash.update(ID_LABEL);
        hash.update(self.to_bytes());
        hash.finalize().into()
    }

    /// Checks that `share` belongs to this dealing.
    ///
    /// A party runs this on its own share when it receives it. Whoever
    /// combines shares runs it on every share, through [`Dealing::combine`].
    ///
    /// # Errors
    ///
    /// [`Error::ShareRejected`], naming the share's party, if the share was
    /// changed or comes from another dealing.
    pub fn check(&self, share: &Share) -> Result<()> {
        let rejected = Error::ShareRejected { party: share.party };
        if share.party == 0 || share.party > self.parties {
            return Err(rejected);
        }
        let header = header(self.threshold, self.parties, &self.context);
        let challenge = challenge(&header, &self.commitments);
        let masked =
            Zeroizing::new(evaluate(&self.response, share.party) - challenge * *share.value);
        let expected = commitment(&header, share.party, &share.value, &masked, &share.salt);
        if expected == self.commitments[usize::from(share.party) - 1] {
            Ok(())
        } else {
            Err(rejected)
        }
    }

    /// Brings the secret back from at least [`Dealing::threshold`] shares.
    ///
    /// Every share given is checked first, so a wrong share is never used,
    /// and which shares are given does not change the result.
    ///
    /// # Errors
    ///
    /// - [`Error::ShareRejected`] for the first share that does not belong
    ///   to this dealing.
    /// - [`Error::QuorumUnavailable`] if there are too few shares.
    /// - [`Error::InvalidInput`] if two shares come from the same party, or
    ///   if what the dealer shared was not a 32-byte secret.
    pub fn combine(&self, shares: &[Share]) -> Result<Secret> {
        let mut seen = [false; 256];
        for share in shares {
            self.check(share)?;
            if core::mem::replace(&mut seen[usize::from(share.party)], true) {
                return Err(Error::InvalidInput("two shares come from the same party"));
            }
        }
        let Some(quorum) = shares.get(..usize::from(self.threshold)) else {
            return Err(Error::QuorumUnavailable {
                have: u8::try_from(shares.len()).unwrap_or(u8::MAX),
                need: self.threshold,
            });
        };

        // The polynomial through the quorum's points, evaluated at zero.
        let mut sum = Zeroizing::new(Scalar::ZERO);
        for share in quorum {
            let x = Scalar::from(u64::from(share.party));
            let mut numerator = Scalar::ONE;
            let mut denominator = Scalar::ONE;
            for other in quorum.iter().filter(|other| other.party != share.party) {
                let other_x = Scalar::from(u64::from(other.party));
                numerator *= other_x;
                denominator *= other_x - x;
            }
            let weight = numerator
                * denominator
                    .invert()
                    .expect("party numbers differ, so no factor is zero");
            *sum += *share.value * weight;
        }

        let bytes = Zeroizing::new(encode(&sum));
        let (high, low) = bytes.split_at(ELEMENT_LEN - SECRET_LEN);
        if high.iter().any(|byte| *byte != 0) {
            return Err(Error::InvalidInput(
                "what the dealer shared is not a 32-byte secret",
            ));
        }
        let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
        secret.copy_from_slice(low);
        Ok(secret)
    }

    /// The dealing's encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = header(self.threshold, self.parties, &self.context);
        for commitment in &self.commitments {
            out.extend_from_slice(commitment);
        }
        for coefficient in &self.response {
            out.extend_from_slice(&encode(coefficient));
        }
        out
    }

    /// Reads an encoded dealing.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if it is not exactly one well-formed dealing
    /// of a version this crate knows.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        const MALFORMED: Error = Error::InvalidInput("malformed dealing");
        let (&[version, threshold, parties, context_len], rest) =
            bytes.split_first_chunk().ok_or(MALFORMED)?;
        if version != VERSION {
            return Err(Error::InvalidInput("unknown dealing version"));
        }
        let (context, rest) = rest
            .split_at_checked(usize::from(context_len))
            .ok_or(MALFORMED)?;
        check_parameters(threshold, parties, context)?;
        let (commitments, response) = rest
            .split_at_checked(usize::from(parties) * COMMITMENT_LEN)
            .ok_or(MALFORMED)?;
        if response.len() != usize::from(threshold) * ELEMENT_LEN {
            return Err(MALFORMED);
        }
        Ok(Self {
            threshold,
            parties,
            context: context.to_vec(),
            commitments: commitments.as_chunks().0.to_vec(),
            response: response
                .as_chunks::<ELEMENT_LEN>()
                .0
                .iter()
                .map(|chunk| Scalar::from_slice(chunk).ok_or(MALFORMED))
                .collect::<Result<_>>()?,
        })
    }
}

/// One party's share of a secret. It is secret, and wiped when dropped.
#[derive(Clone)]
pub struct Share {
    party: u8,
    value: Zeroizing<Scalar>,
    salt: Zeroizing<[u8; SALT_LEN]>,
}

impl Share {
    /// The number of the party this share belongs to, from 1.
    pub fn party(&self) -> u8 {
        self.party
    }

    /// The share's encoding. It is as secret as the share.
    pub fn to_bytes(&self) -> Zeroizing<[u8; SHARE_LEN]> {
        let mut out = Zeroizing::new([0u8; SHARE_LEN]);
        out[0] = VERSION;
        out[1] = self.party;
        out[2..2 + ELEMENT_LEN].copy_from_slice(Zeroizing::new(encode(&self.value)).as_slice());
        out[2 + ELEMENT_LEN..].copy_from_slice(self.salt.as_slice());
        out
    }

    /// Reads an encoded share.
    ///
    /// This only checks the form. Whether the share belongs to a dealing is
    /// for [`Dealing::check`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if it is not exactly one well-formed share of
    /// a version this crate knows.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        const MALFORMED: Error = Error::InvalidInput("malformed share");
        let bytes: &[u8; SHARE_LEN] = bytes.try_into().map_err(|_| MALFORMED)?;
        let (&[version, party], rest) = bytes.split_first_chunk().ok_or(MALFORMED)?;
        if version != VERSION {
            return Err(Error::InvalidInput("unknown share version"));
        }
        let (value, salt) = rest.split_at(ELEMENT_LEN);
        if party == 0 {
            return Err(MALFORMED);
        }
        let mut share = Self {
            party,
            value: Zeroizing::new(Scalar::from_slice(value).ok_or(MALFORMED)?),
            salt: Zeroizing::new([0u8; SALT_LEN]),
        };
        share.salt.copy_from_slice(salt);
        Ok(share)
    }
}

impl core::fmt::Debug for Share {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Share")
            .field("party", &self.party)
            .finish_non_exhaustive()
    }
}

fn check_parameters(threshold: u8, parties: u8, context: &[u8]) -> Result<()> {
    if threshold < 2 {
        return Err(Error::InvalidInput("the threshold must be at least 2"));
    }
    if threshold > parties {
        return Err(Error::InvalidInput(
            "the threshold is larger than the number of parties",
        ));
    }
    if context.len() > MAX_CONTEXT_LEN {
        return Err(Error::InvalidInput("the context is too long"));
    }
    Ok(())
}

/// The bytes that every hash in a dealing starts from, after its label.
fn header(threshold: u8, parties: u8, context: &[u8]) -> Vec<u8> {
    let context_len = u8::try_from(context.len()).expect("the context's length was checked");
    let mut out = vec![VERSION, threshold, parties, context_len];
    out.extend_from_slice(context);
    out
}

fn commitment(
    header: &[u8],
    party: u8,
    value: &Scalar,
    masked: &Scalar,
    salt: &[u8; SALT_LEN],
) -> [u8; COMMITMENT_LEN] {
    let mut hash = Sha512::new();
    hash.update(COMMIT_LABEL);
    hash.update(header);
    hash.update([party]);
    hash.update(Zeroizing::new(encode(value)).as_slice());
    hash.update(Zeroizing::new(encode(masked)).as_slice());
    hash.update(salt);
    hash.finalize().into()
}

fn challenge(header: &[u8], commitments: &[[u8; COMMITMENT_LEN]]) -> Scalar {
    let mut hash = Sha512::new();
    hash.update(CHALLENGE_LABEL);
    hash.update(header);
    for commitment in commitments {
        hash.update(commitment);
    }
    let digest: [u8; 64] = hash.finalize().into();
    let (wide, _) = digest
        .split_first_chunk::<ELEMENT_LEN>()
        .expect("a digest is longer than a field element");
    reduce(wide)
}

/// The polynomial with these coefficients, lowest power first, at `x`.
fn evaluate(coefficients: &[Scalar], x: u8) -> Scalar {
    let x = Scalar::from(u64::from(x));
    coefficients
        .iter()
        .rev()
        .fold(Scalar::ZERO, |sum, coefficient| sum * x + coefficient)
}

fn secret_element(secret: &[u8; SECRET_LEN]) -> Scalar {
    let mut bytes = Zeroizing::new([0u8; ELEMENT_LEN]);
    bytes[ELEMENT_LEN - SECRET_LEN..].copy_from_slice(secret);
    reduce(&bytes) // 32 bytes are far below the modulus, so nothing is reduced.
}

fn random_element(random: Random<'_>) -> Result<Scalar> {
    let mut bytes = Zeroizing::new([0u8; ELEMENT_LEN]);
    random(bytes.as_mut_slice())?;
    Ok(reduce(&bytes))
}

/// 48 big-endian bytes, reduced modulo the field's prime.
fn reduce(bytes: &[u8; ELEMENT_LEN]) -> Scalar {
    <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(*bytes))
}

fn encode(element: &Scalar) -> [u8; ELEMENT_LEN] {
    element.to_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; SECRET_LEN] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];

    /// The byte stream of SPEC.md section 1.12.
    fn test_stream() -> impl FnMut(&mut [u8]) -> Result<()> {
        let mut block = 0u64;
        let mut buffer = Vec::new();
        move |out: &mut [u8]| {
            while buffer.len() < out.len() {
                let mut hash = Sha512::new();
                hash.update(b"enclaveme/v1/sharing/test");
                hash.update(block.to_be_bytes());
                buffer.extend_from_slice(&hash.finalize());
                block += 1;
            }
            out.copy_from_slice(&buffer[..out.len()]);
            buffer.drain(..out.len());
            Ok(())
        }
    }

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text
            .chars()
            .filter(|c| !c.is_whitespace())
            .map(|c| c.to_digit(16).expect("a hex digit") as u8)
            .collect();
        let (pairs, _) = digits.as_chunks::<2>();
        pairs.iter().map(|pair| pair[0] << 4 | pair[1]).collect()
    }

    fn rejected(result: Result<impl core::fmt::Debug>) -> u8 {
        match result {
            Err(Error::ShareRejected { party }) => party,
            other => panic!("expected a rejected share, got {other:?}"),
        }
    }

    fn invalid(result: Result<impl core::fmt::Debug>) -> &'static str {
        match result {
            Err(Error::InvalidInput(what)) => what,
            other => panic!("expected invalid input, got {other:?}"),
        }
    }

    /// A dealer who follows the scheme except in what it chooses to share:
    /// any polynomials, and any change to the value each party is given.
    fn dishonest_deal(
        threshold: u8,
        parties: u8,
        polynomial: &[Scalar],
        mask: &[Scalar],
        given: impl Fn(u8, Scalar) -> Scalar,
    ) -> (Dealing, Vec<Share>) {
        let header = header(threshold, parties, b"");
        let mut shares = Vec::new();
        let mut commitments = Vec::new();
        for party in 1..=parties {
            let value = given(party, evaluate(polynomial, party));
            let masked = evaluate(mask, party);
            let salt = Zeroizing::new([party; SALT_LEN]);
            commitments.push(commitment(&header, party, &value, &masked, &salt));
            shares.push(Share {
                party,
                value: Zeroizing::new(value),
                salt,
            });
        }
        let challenge = challenge(&header, &commitments);
        let response = (0..usize::from(threshold))
            .map(|k| mask[k] + challenge * polynomial[k])
            .collect();
        let dealing = Dealing {
            threshold,
            parties,
            context: Vec::new(),
            commitments,
            response,
        };
        (dealing, shares)
    }

    fn elements(count: u64) -> Vec<Scalar> {
        (1..=count).map(|k| Scalar::from(k * 1_000_003)).collect()
    }

    #[test]
    fn matches_the_specification_vector() {
        let (dealing, shares) =
            deal_with(&SECRET, 2, 3, b"test vector", &mut test_stream()).unwrap();
        assert_eq!(
            dealing.to_bytes(),
            hex(
                "0102030b7465737420766563746f7248404a35dbdcd24019777948c1bb2d8133
                 56d58edf18b08f719796cbf549017020c400a387ded8f82d7ddf648f6634d463
                 45d038e1b04ba8542991976c6b06047bf6efde0b2c13c17dccd4b13c3eb6fa5a
                 436a949b5e46811a39ba421c2a0a597abaae114d312e79569755ba54db8a59fb
                 5c21331d524cdab7311163e7fd3148d86a5a48b3568b8222ee945085713eb229
                 da4d96fbaad81d75ee92d732ee77e27ff0904e194fe23c36c5e62706c16229b1
                 2edf2d7cd4f628f2135a2b52c99d4416e9d690ea53aa05d81ae2831c993a29f1
                 fb391377343053cc286da59b6bf4872423e031f9f3470245f964165a125991d5
                 2048f8842eec0324b8f45513bd06d93811a08c48709992c3bb0905845e802815
                 56713e2b238983f4221bed95e467fd"
            )
        );
        let expected = [
            "0101c275be162a4876af7a234c2933451220ea10d37fcf24c5ed76423ac5e6fc
             3051a1f858a84cd3dd3e76733b1226b0cb02a8bdd0d94834fc98d53850e0a1f2
             e50040e11da0431782f2df05f343065e0b5e",
            "010284eb7c2c5490ed5ef4469852668a2441d420a4fc9a4485d41d181dfecdb4
             24b4dbc5918b3ce1fceae7e1429e647f4e72b37d4d35d750910ae81cf29f5680
             b89bb694df941b7b802ed98ef84c7337992b",
            "010347613a427ed9640e6e69e47b99cf3662be307679656445bac3ee0137b46c
             19181592ca6e2cf01c97594f4a2aa24dd1e2a7adb4b141d92524a395cd518102
             646ea3ed2ab0392e0f64a640b558e3279b02",
        ];
        for (share, expected) in shares.iter().zip(expected) {
            assert_eq!(share.to_bytes().as_slice(), hex(expected));
        }
        assert_eq!(
            dealing.id().as_slice(),
            hex(
                "0a1202198ef1de334330e54de714ac902ae9ce28e5b2ba35ff295df8abd24ef7
                 beae4d7e3a73f387193080d9bd0861559ef0b028536558822389c332140e5c8a"
            )
        );
    }

    #[test]
    fn any_quorum_brings_the_secret_back() {
        for (threshold, parties) in [(2, 2), (2, 3), (3, 5), (5, 5), (4, 9)] {
            let (dealing, shares) = deal(&SECRET, threshold, parties, b"round trip").unwrap();
            assert_eq!(shares.len(), usize::from(parties));
            for share in &shares {
                dealing.check(share).unwrap();
            }
            // Every run of `threshold` neighbours, wrapping round, in both orders.
            for start in 0..shares.len() {
                let mut quorum: Vec<Share> = (0..usize::from(threshold))
                    .map(|k| shares[(start + k) % shares.len()].clone())
                    .collect();
                assert_eq!(*dealing.combine(&quorum).unwrap(), SECRET);
                quorum.reverse();
                assert_eq!(*dealing.combine(&quorum).unwrap(), SECRET);
            }
            // More shares than needed is fine.
            assert_eq!(*dealing.combine(&shares).unwrap(), SECRET);
        }
    }

    #[test]
    fn every_subset_of_three_from_five_agrees() {
        let (dealing, shares) = deal(&SECRET, 3, 5, b"").unwrap();
        for a in 0..5 {
            for b in a + 1..5 {
                for c in b + 1..5 {
                    let quorum = [shares[a].clone(), shares[b].clone(), shares[c].clone()];
                    assert_eq!(*dealing.combine(&quorum).unwrap(), SECRET);
                }
            }
        }
    }

    #[test]
    fn the_largest_group_works() {
        let secret = [0xff; SECRET_LEN];
        let (dealing, shares) = deal(&secret, 255, 255, &[0x5a; MAX_CONTEXT_LEN]).unwrap();
        assert_eq!(*dealing.combine(&shares).unwrap(), secret);
        let again = Dealing::from_bytes(&dealing.to_bytes()).unwrap();
        assert_eq!(again, dealing);
    }

    #[test]
    fn too_few_shares_are_refused() {
        let (dealing, shares) = deal(&SECRET, 3, 5, b"").unwrap();
        assert!(matches!(
            dealing.combine(&shares[..2]),
            Err(Error::QuorumUnavailable { have: 2, need: 3 })
        ));
        assert!(matches!(
            dealing.combine(&[]),
            Err(Error::QuorumUnavailable { have: 0, need: 3 })
        ));
    }

    #[test]
    fn the_same_party_twice_is_refused() {
        let (dealing, shares) = deal(&SECRET, 2, 3, b"").unwrap();
        let twice = [shares[1].clone(), shares[1].clone()];
        assert_eq!(
            invalid(dealing.combine(&twice)),
            "two shares come from the same party"
        );
    }

    #[test]
    fn a_changed_share_is_rejected_and_its_party_named() {
        let (dealing, shares) = deal(&SECRET, 2, 3, b"").unwrap();
        let good = shares[1].to_bytes();
        // Every byte of the value and the salt matters.
        for position in 2..SHARE_LEN {
            let mut bytes = *good;
            bytes[position] ^= 1;
            let Ok(changed) = Share::from_bytes(&bytes) else {
                continue; // no longer a field element
            };
            assert_eq!(rejected(dealing.check(&changed)), 2);
            assert_eq!(
                rejected(dealing.combine(&[shares[0].clone(), changed, shares[2].clone()])),
                2
            );
        }
    }

    #[test]
    fn a_share_cannot_be_passed_off_as_another_partys() {
        let (dealing, shares) = deal(&SECRET, 2, 3, b"").unwrap();
        let mut bytes = *shares[0].to_bytes();
        bytes[1] = 3;
        let relabelled = Share::from_bytes(&bytes).unwrap();
        assert_eq!(rejected(dealing.check(&relabelled)), 3);
        // Nor as a party the dealing does not have.
        bytes[1] = 4;
        let outside = Share::from_bytes(&bytes).unwrap();
        assert_eq!(rejected(dealing.check(&outside)), 4);
    }

    #[test]
    fn a_share_belongs_to_one_dealing_only() {
        let (first, first_shares) = deal(&SECRET, 2, 3, b"one").unwrap();
        // The same secret dealt again, and dealt for another purpose.
        let (second, second_shares) = deal(&SECRET, 2, 3, b"one").unwrap();
        let (other, _) = deal(&SECRET, 2, 3, b"two").unwrap();
        assert_ne!(first.id(), second.id());
        assert_ne!(first_shares[0].to_bytes(), second_shares[0].to_bytes());
        assert_eq!(rejected(second.check(&first_shares[0])), 1);
        assert_eq!(rejected(other.check(&first_shares[0])), 1);
        // Shares from two dealings of the same secret do not combine.
        let mixed = [first_shares[0].clone(), second_shares[1].clone()];
        assert_eq!(rejected(first.combine(&mixed)), 2);
    }

    #[test]
    fn a_dealing_changed_after_the_fact_rejects_the_shares() {
        let (dealing, shares) = deal(&SECRET, 2, 3, b"context").unwrap();
        let good = dealing.to_bytes();
        // Flip one bit in the context, in a commitment and in the response.
        for position in [5, 4 + 7 + 10, good.len() - 1] {
            let mut bytes = good.clone();
            bytes[position] ^= 1;
            let changed = Dealing::from_bytes(&bytes).unwrap();
            assert_ne!(changed.id(), dealing.id());
            assert!(shares.iter().any(|share| changed.check(share).is_err()));
        }
    }

    #[test]
    fn an_honest_looking_dealer_passes() {
        // The helper below is trusted by the next three tests, so check
        // that it produces a good dealing when it does not cheat.
        let (dealing, shares) = dishonest_deal(3, 5, &elements(3), &elements(3), |_, v| v);
        for share in &shares {
            dealing.check(share).unwrap();
        }
        let secret = dealing.combine(&shares[2..]).unwrap();
        assert_eq!(secret[SECRET_LEN - 8..], 1_000_003u64.to_be_bytes());
    }

    #[test]
    fn a_dealer_cannot_give_one_party_a_wrong_share() {
        let (dealing, shares) = dishonest_deal(3, 5, &elements(3), &elements(3), |party, v| {
            if party == 4 { v + Scalar::ONE } else { v }
        });
        for share in &shares {
            match share.party() {
                4 => assert_eq!(rejected(dealing.check(share)), 4),
                _ => dealing.check(share).unwrap(),
            }
        }
        assert_eq!(rejected(dealing.combine(&shares)), 4);
    }

    #[test]
    fn a_dealer_cannot_hide_a_polynomial_of_higher_degree() {
        // With one coefficient too many, three shares would no longer fix
        // the secret: different quorums would get different answers. The
        // response has room for three coefficients only, so the shares
        // cannot all pass.
        let (dealing, shares) = dishonest_deal(3, 5, &elements(4), &elements(4), |_, v| v);
        let passing = shares
            .iter()
            .filter(|share| dealing.check(share).is_ok())
            .count();
        assert!(passing < 3, "{passing} shares passed");
    }

    #[test]
    fn a_shared_value_that_is_not_a_secret_is_refused() {
        let mut polynomial = elements(2);
        polynomial[0] = -Scalar::ONE; // far above 2^256
        let (dealing, shares) = dishonest_deal(2, 3, &polynomial, &elements(2), |_, v| v);
        for share in &shares {
            dealing.check(share).unwrap();
        }
        assert_eq!(
            invalid(dealing.combine(&shares)),
            "what the dealer shared is not a 32-byte secret"
        );
    }

    #[test]
    fn parameters_are_checked() {
        assert_eq!(
            invalid(deal(&SECRET, 1, 3, b"")),
            "the threshold must be at least 2"
        );
        assert_eq!(
            invalid(deal(&SECRET, 0, 0, b"")),
            "the threshold must be at least 2"
        );
        assert_eq!(
            invalid(deal(&SECRET, 4, 3, b"")),
            "the threshold is larger than the number of parties"
        );
        assert_eq!(
            invalid(deal(&SECRET, 2, 3, &[0; MAX_CONTEXT_LEN + 1])),
            "the context is too long"
        );
    }

    #[test]
    fn a_dealing_survives_encoding() {
        let (dealing, shares) = deal(&SECRET, 3, 4, b"encoding").unwrap();
        let bytes = dealing.to_bytes();
        assert_eq!(bytes.len(), 4 + 8 + 4 * 64 + 3 * 48);
        let again = Dealing::from_bytes(&bytes).unwrap();
        assert_eq!(again, dealing);
        assert_eq!(again.id(), dealing.id());
        assert_eq!((again.threshold(), again.parties()), (3, 4));
        assert_eq!(again.context(), b"encoding");
        assert_eq!(*again.combine(&shares[1..]).unwrap(), SECRET);
    }

    #[test]
    fn a_malformed_dealing_is_refused() {
        let (dealing, _) = deal(&SECRET, 2, 3, b"context").unwrap();
        let good = dealing.to_bytes();

        for length in 0..good.len() {
            assert!(Dealing::from_bytes(&good[..length]).is_err(), "{length}");
        }
        let mut longer = good.clone();
        longer.push(0);
        assert_eq!(invalid(Dealing::from_bytes(&longer)), "malformed dealing");

        let mut version = good.clone();
        version[0] = 2;
        assert_eq!(
            invalid(Dealing::from_bytes(&version)),
            "unknown dealing version"
        );

        // A threshold of one, and one above the number of parties, with the
        // length adjusted to match.
        let mut low = good.clone();
        low[1] = 1;
        low.truncate(good.len() - ELEMENT_LEN);
        assert_eq!(
            invalid(Dealing::from_bytes(&low)),
            "the threshold must be at least 2"
        );
        let mut high = good.clone();
        high[1] = 4;
        high.extend_from_slice(&[0; 2 * ELEMENT_LEN]);
        assert_eq!(
            invalid(Dealing::from_bytes(&high)),
            "the threshold is larger than the number of parties"
        );

        // A response coefficient that is not below the modulus.
        let mut large = good.clone();
        let start = good.len() - ELEMENT_LEN;
        large[start..].fill(0xff);
        assert_eq!(invalid(Dealing::from_bytes(&large)), "malformed dealing");
    }

    #[test]
    fn a_share_survives_encoding() {
        let (dealing, shares) = deal(&SECRET, 2, 3, b"").unwrap();
        let bytes = shares[2].to_bytes();
        assert_eq!(bytes.len(), 82);
        let again = Share::from_bytes(bytes.as_slice()).unwrap();
        assert_eq!(again.party(), 3);
        assert_eq!(again.to_bytes(), bytes);
        dealing.check(&again).unwrap();
    }

    #[test]
    fn a_malformed_share_is_refused() {
        let (_, shares) = deal(&SECRET, 2, 3, b"").unwrap();
        let good = *shares[0].to_bytes();

        for length in 0..SHARE_LEN {
            assert_eq!(
                invalid(Share::from_bytes(&good[..length])),
                "malformed share"
            );
        }
        let mut longer = good.to_vec();
        longer.push(0);
        assert_eq!(invalid(Share::from_bytes(&longer)), "malformed share");

        let mut version = good;
        version[0] = 0;
        assert_eq!(
            invalid(Share::from_bytes(&version)),
            "unknown share version"
        );

        let mut nobody = good;
        nobody[1] = 0;
        assert_eq!(invalid(Share::from_bytes(&nobody)), "malformed share");

        let mut large = good;
        large[2..2 + ELEMENT_LEN].fill(0xff);
        assert_eq!(invalid(Share::from_bytes(&large)), "malformed share");
    }

    #[test]
    fn two_dealings_of_one_secret_have_nothing_else_in_common() {
        // What a refresh relies on (section 8): dealt again, the same
        // secret gets new shares, and old and new are not used together.
        let (first, old) = deal(&SECRET, 2, 3, b"key").unwrap();
        let (second, new) = deal(&SECRET, 2, 3, b"key").unwrap();
        assert_ne!(first.id(), second.id());
        for (old, new) in old.iter().zip(&new) {
            assert_ne!(old.to_bytes()[..], new.to_bytes()[..]);
            assert!(matches!(
                second.check(old),
                Err(Error::ShareRejected { .. })
            ));
            assert!(matches!(first.check(new), Err(Error::ShareRejected { .. })));
        }
        let mixed = [old[0].clone(), new[1].clone()];
        assert!(first.combine(&mixed).is_err());
        assert!(second.combine(&mixed).is_err());
        assert_eq!(first.combine(&old[..2]).unwrap(), Zeroizing::new(SECRET));
        assert_eq!(second.combine(&new[1..]).unwrap(), Zeroizing::new(SECRET));
    }

    #[test]
    fn a_share_does_not_print_its_value() {
        let (_, shares) = deal(&SECRET, 2, 3, b"").unwrap();
        assert_eq!(format!("{:?}", shares[0]), "Share { party: 1, .. }");
    }
}
