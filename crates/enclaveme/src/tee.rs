use enclaveme_core::seeded::{SeedSource, SeededKeys, Use};
use enclaveme_core::soft::{self, Seed};
use enclaveme_core::{Error, Protection, Provider, Result};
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
