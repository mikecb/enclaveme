use std::fmt;
use std::sync::Arc;

use enclaveme_core::seeded::{SeedSource, SeededKeys, Use};
use enclaveme_core::soft::{self, Seed};
use enclaveme_core::{ComputeEnclave, Error, Protection, Provider, Result};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

/// Keys held in the memory of the compute enclave this process runs in.
///
/// The hardware keeps that memory from the host, so nothing more is done to
/// the keys. They are never written anywhere: used with a [`MemoryStore`],
/// which is what [`detect`](crate::detect) does, they last as long as the
/// process.
///
/// [`MemoryStore`]: crate::MemoryStore
pub type TeeMemoryEnclave = SeededKeys<TeeMemorySeeds>;

/// The seed source of [`TeeMemoryEnclave`]: random seeds, kept as they are.
/// Only as good as the place the process runs in.
#[derive(Clone, Copy, Debug, Default)]
pub struct TeeMemorySeeds;

impl SeedSource for TeeMemorySeeds {
    fn provider(&self) -> Provider {
        Provider::ComputeTee
    }

    fn protection(&self) -> Protection {
        Protection::TeeMemory
    }

    fn create(&self, _context: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Seed)> {
        new_seed()
    }

    fn recover(&self, _context: &[u8], stored: &[u8], _wanted: Use<'_>) -> Result<Seed> {
        stored_seed(stored)
    }
}

/// A random seed, stored as itself.
pub(crate) fn new_seed() -> Result<(Zeroizing<Vec<u8>>, Seed)> {
    let seed = soft::random_seed()?;
    Ok((Zeroizing::new(seed.to_vec()), seed))
}

/// Reads back a seed stored as itself.
pub(crate) fn stored_seed(stored: &[u8]) -> Result<Seed> {
    let seed = stored
        .try_into()
        .map_err(|_| Error::Store("a stored key record is corrupt".into()))?;
    Ok(Zeroizing::new(seed))
}

/// Keys derived from the key of the compute enclave this process runs in,
/// so they outlast the process.
///
/// Each key's secret is derived again, at every use, from the TEE's own
/// key ([`ComputeEnclave::derive_key`]) and a random nonce made when the
/// key was. Only the nonce and a check value are stored, beside the public
/// key: nothing in the store is secret, and the store is no use anywhere
/// else. In an SEV-SNP VM the TEE's key is bound to the chip and to the
/// VM's launch measurement, so the same code on the same machine finds its
/// keys again after a restart, and other code, or another machine, cannot
/// derive them.
///
/// [`detect`](crate::detect) uses it in an SEV-SNP VM that can derive
/// keys, and [`Config::tee`](crate::Config::tee) builds one over any TEE.
pub type TeeDerivedEnclave = SeededKeys<TeeDerivedSeeds>;

/// The seed source of [`TeeDerivedEnclave`]: seeds derived from a TEE's
/// own key.
#[derive(Clone)]
pub struct TeeDerivedSeeds {
    tee: Arc<dyn ComputeEnclave>,
}

impl TeeDerivedSeeds {
    /// Seeds derived from `tee`'s key.
    pub fn new(tee: Arc<dyn ComputeEnclave>) -> Self {
        TeeDerivedSeeds { tee }
    }

    /// The seed and the check value for `context` and `nonce`.
    fn derive(&self, context: &[u8], nonce: &[u8; NONCE_LEN]) -> Result<(Seed, [u8; CHECK_LEN])> {
        let mut input = Vec::with_capacity(DERIVED_LABEL.len() + NONCE_LEN + context.len());
        input.extend_from_slice(DERIVED_LABEL);
        input.extend_from_slice(nonce);
        input.extend_from_slice(context);
        let key = self.tee.derive_key(&input)?;
        let part = |label: &[u8]| {
            let mut digest = Sha512::new();
            digest.update(label);
            digest.update(key.as_slice());
            Zeroizing::new(<[u8; 64]>::from(digest.finalize()))
        };
        let mut seed = Seed::default();
        seed.copy_from_slice(&part(b"seed")[..soft::SEED_LEN]);
        let mut check = [0u8; CHECK_LEN];
        check.copy_from_slice(&part(b"check")[..CHECK_LEN]);
        Ok((seed, check))
    }
}

impl fmt::Debug for TeeDerivedSeeds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TeeDerivedSeeds")
            .field("tee", &self.tee.kind())
            .finish()
    }
}

/// What the TEE is asked to derive each key from, before the nonce and the
/// key's context.
const DERIVED_LABEL: &[u8] = b"enclaveme tee-derived seed v1\0";
/// The first byte of a stored record: how the rest is to be read.
const DERIVED_VERSION: u8 = 1;
const NONCE_LEN: usize = 32;
const CHECK_LEN: usize = 32;

impl SeedSource for TeeDerivedSeeds {
    fn provider(&self) -> Provider {
        Provider::ComputeTee
    }

    fn protection(&self) -> Protection {
        Protection::TeeMemory
    }

    fn create(&self, context: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Seed)> {
        let nonce = soft::random::<NONCE_LEN>()?;
        let (seed, check) = self.derive(context, &nonce)?;
        let mut stored = Zeroizing::new(Vec::with_capacity(1 + NONCE_LEN + CHECK_LEN));
        stored.push(DERIVED_VERSION);
        stored.extend_from_slice(nonce.as_slice());
        stored.extend_from_slice(&check);
        Ok((stored, seed))
    }

    /// Fails with [`Error::UnsealFailed`] when this TEE derives another
    /// key than the one the record was made with: another machine, or
    /// other code.
    fn recover(&self, context: &[u8], stored: &[u8], _wanted: Use<'_>) -> Result<Seed> {
        let corrupt = || Error::Store("a stored key record is corrupt".into());
        let (&version, rest) = stored.split_first().ok_or_else(corrupt)?;
        if version != DERIVED_VERSION || rest.len() != NONCE_LEN + CHECK_LEN {
            return Err(corrupt());
        }
        let (nonce, expected) = rest.split_at(NONCE_LEN);
        let nonce: &[u8; NONCE_LEN] = nonce.try_into().map_err(|_| corrupt())?;
        let (seed, check) = self.derive(context, nonce)?;
        // Not secret, but compared in constant time all the same.
        let differs = check
            .iter()
            .zip(expected)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if differs != 0 {
            return Err(Error::UnsealFailed);
        }
        Ok(seed)
    }
}
