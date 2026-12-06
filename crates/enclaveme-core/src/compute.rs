use alloc::vec::Vec;

use zeroize::Zeroizing;

use crate::Result;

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

    /// Evidence binding `report_data` (for example the hash of a public key)
    /// to the hardware measurement.
    fn attest(&self, report_data: &[u8]) -> Result<AttestationEvidence>;

    /// A key derived from the TEE's identity, where the hardware supports it.
    /// The same `context` gives the same key for the same measurement.
    fn derive_key(&self, context: &[u8]) -> Result<Zeroizing<[u8; 32]>>;
}
