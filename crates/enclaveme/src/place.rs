use enclaveme_core::{Attestation, Axis, Error, Level, Levels, Result, digest};

use crate::{EncapsulationKey, Enclave, VerifyingKey};

/// The place this process runs in, checked to be at least as good as the
/// caller asked. Made by [`Enclave::at_least`] and its relatives.
///
/// ```no_run
/// # fn resize(input: &[u8]) -> Vec<u8> { input.to_vec() }
/// # fn main() -> enclaveme::Result<()> {
/// # let (enclave, challenge, input) = (enclaveme::detect()?, [0u8; 32], [0u8; 4]);
/// use enclaveme::Level;
///
/// let attested = enclave
///     .at_least(Level::Hardware)? // fails here if this is not such a place
///     .nonce(&challenge) // from whoever will check the result
///     .run(b"resize/v1", &input, resize)?;
///
/// attested.output; // what `resize` returned
/// attested.attestation.to_bytes(); // send this to whoever needs convincing
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Place<'a> {
    enclave: &'a Enclave,
    nonce: Vec<u8>,
}

/// The result of a computation and the attestation that goes with it.
#[derive(Clone, Debug)]
pub struct Attested<O> {
    /// What the computation returned.
    pub output: O,
    /// The statement, with the hardware's evidence where there is any, that
    /// this output came from that computation on that input in this place.
    pub attestation: Attestation,
}

impl Enclave {
    /// What the place this process runs in offers on each axis, as far as
    /// can be told from the inside: the kind of TEE, or nothing.
    pub fn levels(&self) -> Levels {
        self.compute().map(|tee| tee.levels()).unwrap_or_default()
    }

    /// Requires this place to be at least `level` both for keeping secrets
    /// and for the integrity of its results.
    ///
    /// Fails with [`Error::LevelUnavailable`] otherwise, before anything
    /// runs. `Level::None` always succeeds, so the same code runs on a
    /// laptop and in production; the attestation tells the two apart.
    pub fn at_least(&self, level: Level) -> Result<Place<'_>> {
        self.place().confidentiality(level)?.integrity(level)
    }

    /// Requires this place to be at least `level` for keeping secrets: who
    /// could read the inputs, keys and intermediate data.
    pub fn confidentiality(&self, level: Level) -> Result<Place<'_>> {
        self.place().confidentiality(level)
    }

    /// Requires this place to be at least `level` for the integrity of its
    /// results: who vouches that an output came from the stated code and
    /// input.
    pub fn integrity(&self, level: Level) -> Result<Place<'_>> {
        self.place().integrity(level)
    }

    fn place(&self) -> Place<'_> {
        Place {
            enclave: self,
            nonce: Vec::new(),
        }
    }
}

impl Place<'_> {
    /// Also requires at least `level` for keeping secrets.
    pub fn confidentiality(self, level: Level) -> Result<Self> {
        self.require(Axis::Confidentiality, level)
    }

    /// Also requires at least `level` for the integrity of results.
    pub fn integrity(self, level: Level) -> Result<Self> {
        self.require(Axis::Integrity, level)
    }

    fn require(self, axis: Axis, required: Level) -> Result<Self> {
        let available = self.enclave.levels().on(axis);
        if available < required {
            return Err(Error::LevelUnavailable {
                axis,
                required,
                available,
            });
        }
        Ok(self)
    }

    /// A value from whoever will check the attestation, which shows them it
    /// was made after they asked.
    pub fn nonce(mut self, nonce: &[u8]) -> Self {
        self.nonce = nonce.to_vec();
        self
    }

    /// Runs `computation` on `input` here and attests to the result.
    ///
    /// `label` says which computation this is, so that an attestation for
    /// one cannot be passed off as an attestation for another. The
    /// attestation carries digests of the input and output, not the data.
    ///
    /// The check made when this `Place` was created is a convenience. The
    /// proof is the attestation, and only once someone has verified it.
    pub fn run<O: AsRef<[u8]>>(
        &self,
        label: &[u8],
        input: &[u8],
        computation: impl FnOnce(&[u8]) -> O,
    ) -> Result<Attested<O>> {
        let output = computation(input);
        let attestation =
            Attestation::new(label, digest(input), digest(output.as_ref()), &self.nonce);
        Ok(Attested {
            output,
            attestation: self.evidence(attestation)?,
        })
    }

    /// Attests that the key-agreement key called `name` is held here,
    /// creating the key if it does not exist yet.
    ///
    /// Someone who verifies the attestation can then encrypt to this place
    /// and to nowhere else: they check it with `Verified::kem_key` in
    /// `enclaveme-verify`, and call
    /// [`encapsulate`](EncapsulationKey::encapsulate) on the key.
    ///
    /// ```no_run
    /// # fn main() -> enclaveme::Result<()> {
    /// # let (enclave, challenge) = (enclaveme::detect()?, [0u8; 32]);
    /// use enclaveme::Level;
    ///
    /// let attested = enclave
    ///     .at_least(Level::Hardware)?
    ///     .nonce(&challenge)
    ///     .kem_key("inbox")?;
    ///
    /// // Send all three to whoever wants to encrypt to this place.
    /// attested.output.algorithm();
    /// attested.output.as_bytes();
    /// attested.attestation.to_bytes();
    /// # Ok(())
    /// # }
    /// ```
    pub fn kem_key(&self, name: &str) -> Result<Attested<EncapsulationKey>> {
        let key = self.enclave.kem_key(name)?.public_key();
        let attestation = Attestation::of_kem_key(key.algorithm(), key.as_bytes(), &self.nonce);
        Ok(Attested {
            output: key,
            attestation: self.evidence(attestation)?,
        })
    }

    /// Attests that the signing key called `name` is held here, creating
    /// the key if it does not exist yet.
    ///
    /// Someone who verifies the attestation then knows that what the key
    /// signs comes from this place and the code in it: they check it with
    /// `Verified::signing_key` in `enclaveme-verify`.
    pub fn signing_key(&self, name: &str) -> Result<Attested<VerifyingKey>> {
        let key = self.enclave.signing_key(name)?.public_key();
        let attestation = Attestation::of_signing_key(key.algorithm(), key.as_bytes(), &self.nonce);
        Ok(Attested {
            output: key,
            attestation: self.evidence(attestation)?,
        })
    }

    /// Adds this place's evidence, if it can give any.
    fn evidence(&self, mut attestation: Attestation) -> Result<Attestation> {
        if let Some(tee) = self.enclave.compute() {
            attestation.evidence = Some(tee.attest(&attestation.report_data())?);
        }
        Ok(attestation)
    }
}
