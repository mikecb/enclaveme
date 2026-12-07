use alloc::vec::Vec;

use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::{Algorithm, Error, KemAlgorithm, Levels, Result, SigAlgorithm};

/// The kind of compute enclave a process is running in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TeeKind {
    /// AMD SEV-SNP confidential VM.
    SevSnp,
    /// Intel TDX confidential VM.
    Tdx,
    /// AWS Nitro Enclave.
    Nitro,
    /// Intel SGX enclave.
    Sgx,
}

impl TeeKind {
    const fn id(self) -> u8 {
        match self {
            TeeKind::SevSnp => 1,
            TeeKind::Tdx => 2,
            TeeKind::Nitro => 3,
            TeeKind::Sgx => 4,
        }
    }

    const fn from_id(id: u8) -> Option<Self> {
        Some(match id {
            1 => TeeKind::SevSnp,
            2 => TeeKind::Tdx,
            3 => TeeKind::Nitro,
            4 => TeeKind::Sgx,
            _ => return None,
        })
    }
}

/// What a piece of evidence is a statement about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EvidenceKind {
    /// This code runs in an isolated environment with this measurement.
    Environment,
    /// An attached device, such as a GPU, is genuine and in this state.
    Device,
    /// This key lives in genuine hardware. Says nothing about the code using it.
    Key,
}

impl EvidenceKind {
    const fn id(self) -> u8 {
        match self {
            EvidenceKind::Environment => 1,
            EvidenceKind::Device => 2,
            EvidenceKind::Key => 3,
        }
    }

    const fn from_id(id: u8) -> Option<Self> {
        Some(match id {
            1 => EvidenceKind::Environment,
            2 => EvidenceKind::Device,
            3 => EvidenceKind::Key,
            _ => return None,
        })
    }
}

/// Raw evidence from the attesting side.
///
/// Normalized claims (measurement, debug flag, TCB version) are produced by a
/// verifier, not here.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AttestationEvidence {
    /// What the evidence is about.
    pub kind: EvidenceKind,
    /// Which TEE produced it.
    pub tee: TeeKind,
    /// The hardware report or quote, exactly as the platform returned it.
    pub raw: Vec<u8>,
    /// Certificates or other material the platform handed over with it.
    pub collateral: Vec<Vec<u8>>,
}

impl AttestationEvidence {
    /// Environment evidence from `tee` with no collateral.
    pub fn environment(tee: TeeKind, raw: Vec<u8>) -> Self {
        AttestationEvidence {
            kind: EvidenceKind::Environment,
            tee,
            raw,
            collateral: Vec::new(),
        }
    }
}

/// Vendor certificates and release statements that vouch for evidence.
/// Reserved for the verification crate; carries nothing yet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Endorsements {}

/// What a verifier expects evidence to show.
/// Reserved for the verification crate; carries nothing yet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReferenceValues {}

/// A TEE this process is running inside.
pub trait ComputeEnclave: Send + Sync {
    /// Which kind of TEE this is.
    fn kind(&self) -> TeeKind;

    /// What this place offers on each axis, as far as it can tell from the
    /// inside. A convenience for failing early; the proof is the evidence.
    fn levels(&self) -> Levels {
        self.kind().levels()
    }

    /// Evidence binding `report_data` (for example the hash of a public key)
    /// to the hardware measurement.
    fn attest(&self, report_data: &[u8]) -> Result<AttestationEvidence>;

    /// A key derived from the TEE's identity, where the hardware supports it.
    /// The same `context` gives the same key for the same measurement.
    fn derive_key(&self, context: &[u8]) -> Result<Zeroizing<[u8; 32]>>;
}

/// The length of the digests in an [`Attestation`] (SHA-512).
pub const DIGEST_LEN: usize = 64;

/// SHA-512, the digest used for inputs, outputs and report data.
pub fn digest(bytes: &[u8]) -> [u8; DIGEST_LEN] {
    Sha512::digest(bytes).into()
}

/// A statement that an output was computed from an input in a particular
/// place, for whoever needs convincing.
///
/// It deliberately carries no level. The side that ran the computation
/// cannot be trusted to state its own; the checking side works the levels
/// out from the evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Attestation {
    /// The hardware's word for it, binding [`report_data`](Self::report_data)
    /// to the measurement of the code. `None` from an ordinary process,
    /// which can prove nothing.
    pub evidence: Option<AttestationEvidence>,
    /// Which computation this was, chosen by the application.
    pub label: Vec<u8>,
    /// SHA-512 of the input.
    pub input_digest: [u8; DIGEST_LEN],
    /// SHA-512 of the output.
    pub output_digest: [u8; DIGEST_LEN],
    /// From whoever will check this, so that they know it is fresh.
    pub nonce: Vec<u8>,
}

/// The label of an attestation that a key-encapsulation key is held in the
/// place attested. Its input is the key's algorithm; its output is the key.
const KEM_KEY_LABEL: &[u8] = b"enclaveme/v1/kem-key";

/// The label of an attestation that a signing key is held in the place
/// attested. Its input is the key's algorithm; its output is the key.
const SIGNING_KEY_LABEL: &[u8] = b"enclaveme/v1/signing-key";

const MAGIC: &[u8; 4] = b"EMAT";
const VERSION: u8 = 1;

impl Attestation {
    /// An attestation of `label` over these digests, without evidence yet.
    pub fn new(
        label: &[u8],
        input_digest: [u8; DIGEST_LEN],
        output_digest: [u8; DIGEST_LEN],
        nonce: &[u8],
    ) -> Self {
        Attestation {
            evidence: None,
            label: label.to_vec(),
            input_digest,
            output_digest,
            nonce: nonce.to_vec(),
        }
    }

    /// What the hardware is asked to sign along with the measurement: a
    /// digest of everything else in the attestation.
    pub fn report_data(&self) -> [u8; DIGEST_LEN] {
        let mut hash = Sha512::new();
        hash.update(b"enclaveme/v1/computation");
        for field in [
            self.label.as_slice(),
            &self.input_digest,
            &self.output_digest,
            &self.nonce,
        ] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field);
        }
        hash.finalize().into()
    }

    /// Whether this is about `label` applied to `input` giving `output`.
    /// Says nothing about the evidence, which needs a verifier.
    pub fn matches(&self, label: &[u8], input: &[u8], output: &[u8]) -> bool {
        self.matches_digests(label, &digest(input), &digest(output))
    }

    /// Like [`matches`](Self::matches), for someone who holds the digests
    /// of the input and output (see [`digest`]) and not the data: a party
    /// that must not see what was computed on.
    ///
    /// A digest hides only what cannot be guessed. Where an input is short
    /// or predictable, whoever supplies it should add a random salt, so
    /// that the digest is a commitment.
    pub fn matches_digests(
        &self,
        label: &[u8],
        input_digest: &[u8; DIGEST_LEN],
        output_digest: &[u8; DIGEST_LEN],
    ) -> bool {
        self.label == label
            && self.input_digest == *input_digest
            && self.output_digest == *output_digest
    }

    /// The statement that the key-encapsulation key `public_key` is held
    /// in the place this was made. Once someone has verified it, with its
    /// evidence, they can encapsulate to the key knowing where the secret
    /// can be opened.
    pub fn of_kem_key(algorithm: KemAlgorithm, public_key: &[u8], nonce: &[u8]) -> Self {
        let algorithm = Algorithm::from(algorithm).id().to_be_bytes();
        Self::new(KEM_KEY_LABEL, digest(&algorithm), digest(public_key), nonce)
    }

    /// Whether this is the statement [`of_kem_key`](Self::of_kem_key)
    /// makes about this key. Says nothing about the evidence, which needs
    /// a verifier.
    pub fn matches_kem_key(&self, algorithm: KemAlgorithm, public_key: &[u8]) -> bool {
        let algorithm = Algorithm::from(algorithm).id().to_be_bytes();
        self.matches(KEM_KEY_LABEL, &algorithm, public_key)
    }

    /// The statement that the signing key `public_key` is held in the
    /// place this was made. Once someone has verified it, with its
    /// evidence, a signature by the key is the word of that place and the
    /// code in it.
    pub fn of_signing_key(algorithm: SigAlgorithm, public_key: &[u8], nonce: &[u8]) -> Self {
        let algorithm = Algorithm::from(algorithm).id().to_be_bytes();
        Self::new(
            SIGNING_KEY_LABEL,
            digest(&algorithm),
            digest(public_key),
            nonce,
        )
    }

    /// Whether this is the statement
    /// [`of_signing_key`](Self::of_signing_key) makes about this key. Says
    /// nothing about the evidence, which needs a verifier.
    pub fn matches_signing_key(&self, algorithm: SigAlgorithm, public_key: &[u8]) -> bool {
        let algorithm = Algorithm::from(algorithm).id().to_be_bytes();
        self.matches(SIGNING_KEY_LABEL, &algorithm, public_key)
    }

    /// The attestation as bytes, for sending.
    pub fn to_bytes(&self) -> Vec<u8> {
        fn field(out: &mut Vec<u8>, bytes: &[u8]) {
            let len = u32::try_from(bytes.len()).expect("attestation fields are far below 4 GiB");
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(bytes);
        }
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        field(&mut out, &self.label);
        out.extend_from_slice(&self.input_digest);
        out.extend_from_slice(&self.output_digest);
        field(&mut out, &self.nonce);
        match &self.evidence {
            None => out.push(0),
            Some(evidence) => {
                out.push(1);
                out.push(evidence.kind.id());
                out.push(evidence.tee.id());
                field(&mut out, &evidence.raw);
                let count = u32::try_from(evidence.collateral.len())
                    .expect("far fewer than 2^32 pieces of collateral");
                out.extend_from_slice(&count.to_be_bytes());
                for item in &evidence.collateral {
                    field(&mut out, item);
                }
            }
        }
        out
    }

    /// Parses what [`to_bytes`](Self::to_bytes) produced. Trailing bytes are
    /// an error.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        const BAD: Error = Error::InvalidInput("attestation");
        let mut rest = bytes;
        let mut take = |n: usize| -> Result<&[u8]> {
            if rest.len() < n {
                return Err(BAD);
            }
            let (head, tail) = rest.split_at(n);
            rest = tail;
            Ok(head)
        };
        if take(4)? != MAGIC || take(1)? != [VERSION] {
            return Err(BAD);
        }
        fn number(bytes: &[u8]) -> usize {
            u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize
        }
        let len = number(take(4)?);
        let label = take(len)?.to_vec();
        let input_digest = take(DIGEST_LEN)?.try_into().map_err(|_| BAD)?;
        let output_digest = take(DIGEST_LEN)?.try_into().map_err(|_| BAD)?;
        let len = number(take(4)?);
        let nonce = take(len)?.to_vec();
        let evidence = match take(1)?[0] {
            0 => None,
            1 => {
                let kind = EvidenceKind::from_id(take(1)?[0]).ok_or(BAD)?;
                let tee = TeeKind::from_id(take(1)?[0]).ok_or(BAD)?;
                let len = number(take(4)?);
                let raw = take(len)?.to_vec();
                let count = number(take(4)?);
                let mut collateral = Vec::new();
                for _ in 0..count {
                    let len = number(take(4)?);
                    collateral.push(take(len)?.to_vec());
                }
                Some(AttestationEvidence {
                    kind,
                    tee,
                    raw,
                    collateral,
                })
            }
            _ => return Err(BAD),
        };
        if !rest.is_empty() {
            return Err(BAD);
        }
        Ok(Attestation {
            evidence,
            label,
            input_digest,
            output_digest,
            nonce,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sample(evidence: Option<AttestationEvidence>) -> Attestation {
        let mut attestation =
            Attestation::new(b"resize/v1", digest(b"input"), digest(b"output"), b"nonce");
        attestation.evidence = evidence;
        attestation
    }

    #[test]
    fn report_data_covers_every_field() {
        let base = sample(None);
        let mut others = vec![
            Attestation::new(b"resize/v2", digest(b"input"), digest(b"output"), b"nonce"),
            Attestation::new(b"resize/v1", digest(b"other"), digest(b"output"), b"nonce"),
            Attestation::new(b"resize/v1", digest(b"input"), digest(b"other"), b"nonce"),
            Attestation::new(b"resize/v1", digest(b"input"), digest(b"output"), b"later"),
            // Moving a byte from one field to the next changes it too.
            Attestation::new(b"resize/v1n", digest(b"input"), digest(b"output"), b"once"),
        ];
        others.push(base.clone());
        let mut seen = vec![];
        for attestation in &others {
            let data = attestation.report_data();
            assert!(!seen.contains(&data));
            seen.push(data);
        }
        // Evidence is what signs the report data, so it is not part of it.
        let with = sample(Some(AttestationEvidence::environment(
            TeeKind::Tdx,
            vec![1],
        )));
        assert_eq!(with.report_data(), base.report_data());
    }

    #[test]
    fn matches_checks_label_input_and_output() {
        let attestation = sample(None);
        assert!(attestation.matches(b"resize/v1", b"input", b"output"));
        assert!(!attestation.matches(b"resize/v2", b"input", b"output"));
        assert!(!attestation.matches(b"resize/v1", b"other", b"output"));
        assert!(!attestation.matches(b"resize/v1", b"input", b"other"));
    }

    #[test]
    fn a_key_statement_is_about_one_key_of_one_kind() {
        let key = [0x4B; 2592];
        let signing = Attestation::of_signing_key(SigAlgorithm::MlDsa87, &key, b"n");
        assert!(signing.matches_signing_key(SigAlgorithm::MlDsa87, &key));
        assert!(!signing.matches_signing_key(SigAlgorithm::MlDsa65, &key));
        assert!(!signing.matches_signing_key(SigAlgorithm::MlDsa87, &[0x4C; 2592]));
        // A signing key is not a KEM key, whatever its bytes.
        assert!(!signing.matches_kem_key(KemAlgorithm::MlKem1024, &key));
        let kem = Attestation::of_kem_key(KemAlgorithm::MlKem1024, &key, b"n");
        assert!(!kem.matches_signing_key(SigAlgorithm::MlDsa87, &key));
        assert_ne!(signing.report_data(), kem.report_data());
    }

    #[test]
    fn bytes_round_trip() {
        let mut evidence = AttestationEvidence::environment(TeeKind::SevSnp, vec![7; 1184]);
        evidence.collateral = vec![vec![1, 2, 3], vec![], vec![9; 40]];
        for attestation in [sample(None), sample(Some(evidence))] {
            let bytes = attestation.to_bytes();
            assert_eq!(Attestation::from_bytes(&bytes).unwrap(), attestation);

            // Nothing shorter or longer parses.
            for cut in 0..bytes.len() {
                assert!(Attestation::from_bytes(&bytes[..cut]).is_err());
            }
            let mut longer = bytes.clone();
            longer.push(0);
            assert!(Attestation::from_bytes(&longer).is_err());
        }
    }

    #[test]
    fn huge_lengths_do_not_allocate() {
        let mut bytes = sample(None).to_bytes();
        // The label's length field.
        bytes[5..9].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(Attestation::from_bytes(&bytes).is_err());

        let mut evidence = AttestationEvidence::environment(TeeKind::Nitro, vec![]);
        evidence.collateral = vec![];
        let mut bytes = sample(Some(evidence)).to_bytes();
        // The collateral count is the last four bytes here.
        let end = bytes.len();
        bytes[end - 4..].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(Attestation::from_bytes(&bytes).is_err());
    }
}
