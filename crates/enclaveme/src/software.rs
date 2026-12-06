use enclaveme_core::seeded::{SeedSource, SeededKeys};
use enclaveme_core::soft::{self, Seed};
use enclaveme_core::{Error, Protection, Provider, Result};
use zeroize::Zeroizing;

/// Keys held by ordinary software: no hardware, no isolation.
///
/// Private keys sit unencrypted in the key store and are in this process's
/// memory while in use. Anything that can read the store can copy them. It
/// exists for development, tests, and machines with nothing better, and is
/// never chosen by [`detect`](crate::detect).
pub type SoftwareEnclave = SeededKeys<SoftwareSeeds>;

/// The seed source of [`SoftwareEnclave`]: random seeds, stored as they are.
#[derive(Clone, Copy, Debug, Default)]
pub struct SoftwareSeeds;

impl SeedSource for SoftwareSeeds {
    fn provider(&self) -> Provider {
        Provider::Software
    }

    fn protection(&self) -> Protection {
        Protection::Software
    }

    fn create(&self, _context: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Seed)> {
        let seed = soft::random_seed()?;
        Ok((Zeroizing::new(seed.to_vec()), seed))
    }

    fn recover(&self, _context: &[u8], stored: &[u8]) -> Result<Seed> {
        let seed = stored
            .try_into()
            .map_err(|_| Error::Store("a stored key record is corrupt".into()))?;
        Ok(Zeroizing::new(seed))
    }
}
