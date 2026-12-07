//! Attestation verification for EnclaveMe.
//!
//! **EXPERIMENT. This project is an experiment. It has not been audited or
//! reviewed. Do not use it to protect anything that matters.**
//!
//! The side that ran a computation cannot be trusted to say how well
//! protected it was. This crate is for the other side: it takes an
//! [`Attestation`], checks the hardware's evidence in it, and works out the
//! [`Level`] of the place it came from on each axis.
//!
//! ```no_run
//! # fn main() -> Result<(), enclaveme_verify::Rejection> {
//! # let (bytes, challenge, expected, input, output) = ([0u8; 0], [0u8; 32], [0u8; 48], [0u8; 4], [0u8; 4]);
//! use enclaveme_core::{Attestation, Level};
//! use enclaveme_verify::{Policy, verify};
//!
//! let attestation = Attestation::from_bytes(&bytes).expect("well-formed");
//! let policy = Policy::at_least(Level::Hardware)
//!     .nonce(&challenge) // the one we sent
//!     .measurement(&expected); // the code we expect
//!
//! let verified = verify(&attestation, &policy)?; // fails below the policy
//! verified.matches(b"resize/v1", &input, &output)?;
//! // Or, without the data: verified.matches_digests(label, &input_digest, &output_digest)?
//! # Ok(())
//! # }
//! ```
//!
//! # What is checked
//!
//! - The evidence is signed by the hardware, through a certificate chain
//!   that ends at the maker's root, which is built into this crate.
//! - The evidence is about *this* attestation: its label, input and output
//!   digests and nonce.
//! - The nonce and the measurement of the code are what the policy expects.
//! - The level on each axis is at least the policy's minimum. SEV-SNP and
//!   TDX show [`Level::Hardware`]; a Nitro enclave, which its operator's
//!   hypervisor protects, shows [`Level::Operator`]. A place launched with
//!   debugging enabled counts as [`Level::None`].
//!
//! # What else the evidence says
//!
//! Hardware signs more about a place than its code. [`Verified`] gives
//! what was found, for the caller to judge. A [`Policy`] can ask for the
//! machine ([`Policy::machine`]) and looks at none of the rest.
//!
//! | | SEV-SNP | TDX | Nitro |
//! |---|---|---|---|
//! | [`machine`](Verified::machine) | chip id, unless the host hid it | not given | PCR4: the parent instance's id |
//! | [`launcher`](Verified::launcher) | digest of the key that signed the launch (ID key) | the owner the host named (MROWNER) | PCR3: the parent instance's IAM role |
//! | [`configuration`](Verified::configuration) | HOST_DATA | MRCONFIGID | not given |
//! | [`firmware`](Verified::firmware) | REPORTED_TCB | TEE_TCB_SVN | not given |
//! | [`later_measurements`](Verified::later_measurements) | none | RTMR0 to RTMR3 | none |
//!
//! # Limits of this version
//!
//! - **AMD SEV-SNP, Intel TDX and AWS Nitro Enclaves only.**
//! - No firmware-version (TCB) policy and no certificate revocation checks:
//!   evidence from a platform with out-of-date firmware is accepted. The
//!   version is reported ([`Verified::firmware`]) for the caller to judge.
//! - The measurement is the one taken when the place was started: the
//!   SEV-SNP launch measurement, TDX's MRTD, a Nitro enclave's image
//!   (PCR0). For a VM, depending on how it boots, that may cover only its
//!   firmware. Later measurements (TDX's RTMRs) are reported
//!   ([`Verified::later_measurements`]) and not checked.
//! - SEV-SNP evidence must come with the certificate of the key that
//!   signed it (hosts normally supply it); nothing is fetched from the
//!   network. TDX and Nitro evidence carries its certificates itself.
//! - Certificates are checked at the time of verifying, and a Nitro
//!   enclave's lasts about three hours. To check older evidence, give the
//!   policy the time it was made with [`Policy::at_time`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod chain;
mod nitro;
mod snp;
mod tdx;

use std::fmt;
use std::time::SystemTime;

use enclaveme_core::{
    Attestation, Axis, DIGEST_LEN, EvidenceKind, KemAlgorithm, Level, Levels, SigAlgorithm, TeeKind,
};

use chain::Cert;

/// What a verifier requires of an attestation.
#[derive(Clone, Debug, Default)]
pub struct Policy {
    minimum: Levels,
    nonce: Option<Vec<u8>>,
    measurements: Vec<Vec<u8>>,
    any_measurement: bool,
    machines: Vec<Vec<u8>>,
    time: Option<SystemTime>,
}

impl Policy {
    /// A policy with no minimum level. It still accepts no code until told
    /// which ([`measurement`](Self::measurement)).
    pub fn new() -> Self {
        Self::default()
    }

    /// Requires at least `level` on both axes.
    pub fn at_least(level: Level) -> Self {
        Self::new().confidentiality(level).integrity(level)
    }

    /// Requires at least `level` for where the secrets were held.
    pub fn confidentiality(mut self, level: Level) -> Self {
        self.minimum.confidentiality = level;
        self
    }

    /// Requires at least `level` for the integrity of the result.
    pub fn integrity(mut self, level: Level) -> Self {
        self.minimum.integrity = level;
        self
    }

    /// Requires the attestation to carry this nonce: the one the verifier
    /// handed out, which shows the attestation was made afterwards. Without
    /// this, an old attestation is as good as a new one.
    pub fn nonce(mut self, nonce: &[u8]) -> Self {
        self.nonce = Some(nonce.to_vec());
        self
    }

    /// Accepts code with this measurement. May be called more than once.
    ///
    /// The level says how well a place is protected, not what ran there, so
    /// evidence is refused unless its measurement is one of these.
    pub fn measurement(mut self, measurement: &[u8]) -> Self {
        self.measurements.push(measurement.to_vec());
        self
    }

    /// Accepts any code. The caller then has to judge
    /// [`Verified::measurement`] itself.
    pub fn any_measurement(mut self) -> Self {
        self.any_measurement = true;
        self
    }

    /// Accepts only a place on this machine, as [`Verified::machine`]
    /// gives it. May be called more than once.
    ///
    /// Evidence that does not say which machine it is from is then
    /// refused: TDX's in this version, and SEV-SNP's from a host set to
    /// hide its chip.
    pub fn machine(mut self, machine: &[u8]) -> Self {
        self.machines.push(machine.to_vec());
        self
    }

    /// Judges certificates as of `time` instead of now.
    pub fn at_time(mut self, time: SystemTime) -> Self {
        self.time = Some(time);
        self
    }

    /// The least this policy accepts on each axis.
    pub fn minimum(&self) -> Levels {
        self.minimum
    }

    /// Whether nothing can meet this policy without evidence from
    /// hardware: it asks for a level above none, or names a measurement or
    /// a machine.
    pub fn requires_evidence(&self) -> bool {
        self.minimum != Levels::both(Level::None)
            || !self.measurements.is_empty()
            || !self.machines.is_empty()
    }

    /// Whether this policy accepts only code whose measurement it was
    /// given: it names at least one and does not accept any.
    pub fn names_code(&self) -> bool {
        !self.any_measurement && !self.measurements.is_empty()
    }
}

/// Why an attestation was not accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Rejection {
    /// The evidence cannot be read.
    Malformed(&'static str),
    /// The evidence is of a kind this version does not check.
    Unsupported(&'static str),
    /// A signature or a link in the certificate chain does not hold.
    Untrusted(&'static str),
    /// The evidence is genuine but is about something else: it was not
    /// made for this label, input, output and nonce.
    NotBound,
    /// The nonce is not the one the policy expects.
    Nonce,
    /// The code's measurement is not one the policy accepts.
    Measurement,
    /// The place is not on a machine the policy accepts, or its evidence
    /// does not say which machine it is on.
    Machine,
    /// The place is below the policy's minimum.
    Level {
        /// Which requirement was not met.
        axis: Axis,
        /// What the policy asked for.
        required: Level,
        /// What the evidence shows.
        found: Level,
    },
    /// The attestation is not about the label, input and output given.
    Mismatch,
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Rejection::Malformed(what) => write!(f, "malformed evidence: {what}"),
            Rejection::Unsupported(what) => write!(f, "evidence not supported: {what}"),
            Rejection::Untrusted(what) => write!(f, "evidence not trusted: {what}"),
            Rejection::NotBound => f.write_str("the evidence was made for something else"),
            Rejection::Nonce => f.write_str("the nonce is not the expected one"),
            Rejection::Measurement => f.write_str("the measurement is not an accepted one"),
            Rejection::Machine => f.write_str("the machine is not an accepted one"),
            Rejection::Level {
                axis,
                required,
                found,
            } => write!(
                f,
                "{axis:?} level {found:?} is below the required {required:?}"
            ),
            Rejection::Mismatch => {
                f.write_str("the attestation is about a different label, input or output")
            }
        }
    }
}

impl std::error::Error for Rejection {}

/// An attestation that met a policy, and what its evidence showed.
#[derive(Clone, Debug)]
pub struct Verified {
    attestation: Attestation,
    tee: Option<TeeKind>,
    levels: Levels,
    measurement: Vec<u8>,
    details: Details,
}

impl Verified {
    /// The level shown for where the secrets were held.
    pub fn confidentiality(&self) -> Level {
        self.levels.confidentiality
    }

    /// The level shown for the integrity of the result.
    pub fn integrity(&self) -> Level {
        self.levels.integrity
    }

    /// Both levels.
    pub fn levels(&self) -> Levels {
        self.levels
    }

    /// The kind of TEE the evidence came from; `None` if there was no
    /// evidence, which only a policy with no minimum accepts.
    pub fn tee(&self) -> Option<TeeKind> {
        self.tee
    }

    /// The measurement of the code that ran; empty if there was no evidence.
    pub fn measurement(&self) -> &[u8] {
        &self.measurement
    }

    /// Which machine the place is on, if the evidence says.
    ///
    /// - SEV-SNP: the chip's id (CHIP_ID, 64 bytes). `None` if the host
    ///   is set to hide it.
    /// - Nitro: PCR4, a digest of the id of the instance that started the
    ///   enclave. A new instance is a new machine.
    /// - TDX: not given in this version.
    pub fn machine(&self) -> Option<&[u8]> {
        self.details.machine.as_deref()
    }

    /// Who launched the place, if the evidence says.
    ///
    /// - SEV-SNP: the digest of the key that signed the identity the VM
    ///   was launched with (ID_KEY_DIGEST). The hardware checked that
    ///   signature. `None` for a VM launched without one.
    /// - Nitro: PCR3, a digest of the IAM role of the instance that
    ///   started the enclave. `None` if it has no role.
    /// - TDX: the owner the host named when it made the VM (MROWNER), or
    ///   `None` if it named none. The host can name anyone. This tells
    ///   apart the VMs of a host that is honest about it, and is worth
    ///   more where the measured code acts on it.
    pub fn launcher(&self) -> Option<&[u8]> {
        self.details.launcher.as_deref()
    }

    /// What the host gave the hardware to describe this launch, if
    /// anything: SEV-SNP's HOST_DATA, TDX's MRCONFIGID.
    ///
    /// The host chooses it and cannot change it afterwards. It means what
    /// the measured code makes of it: commonly the digest of a
    /// configuration the code checks before it uses it.
    pub fn configuration(&self) -> Option<&[u8]> {
        self.details.configuration.as_deref()
    }

    /// The version of the hardware's own firmware, in the hardware's form.
    ///
    /// - SEV-SNP: the 8 bytes of REPORTED_TCB.
    /// - TDX: the 16 bytes of TEE_TCB_SVN, the version of the TDX module.
    ///   The processor's microcode version is not in it.
    /// - Nitro: not given.
    ///
    /// Each byte is the version of one component and newer is higher, so
    /// "at least as new" is every byte at least as high. Nothing here
    /// judges it: say which versions you accept.
    pub fn firmware(&self) -> Option<&[u8]> {
        self.details.firmware.as_deref()
    }

    /// Measurements taken after the place was started: TDX's four runtime
    /// registers, RTMR0 to RTMR3, in order. Empty for other hardware.
    ///
    /// For a TDX VM these cover what booted after the firmware: by
    /// convention the boot loader, kernel and command line. A register
    /// nothing was added to is all zero.
    pub fn later_measurements(&self) -> &[Vec<u8>] {
        &self.details.later
    }

    /// The nonce the attestation carries.
    pub fn nonce(&self) -> &[u8] {
        &self.attestation.nonce
    }

    /// Checks that this is the attestation of `label` applied to `input`
    /// giving `output`.
    pub fn matches(&self, label: &[u8], input: &[u8], output: &[u8]) -> Result<(), Rejection> {
        if self.attestation.matches(label, input, output) {
            Ok(())
        } else {
            Err(Rejection::Mismatch)
        }
    }

    /// Like [`matches`](Self::matches), for a verifier who holds the
    /// digests of the input and output (`enclaveme_core::digest`) and not
    /// the data, because it must not see what was computed on.
    ///
    /// A digest hides only what cannot be guessed: where an input is short
    /// or predictable, whoever supplies it should add a random salt.
    pub fn matches_digests(
        &self,
        label: &[u8],
        input_digest: &[u8; DIGEST_LEN],
        output_digest: &[u8; DIGEST_LEN],
    ) -> Result<(), Rejection> {
        if self
            .attestation
            .matches_digests(label, input_digest, output_digest)
        {
            Ok(())
        } else {
            Err(Rejection::Mismatch)
        }
    }

    /// Checks that this is the attestation of a key-encapsulation key held
    /// in the place: what `Place::kem_key` in the `enclaveme` crate makes.
    ///
    /// After this, a secret encapsulated to `public_key` can be opened
    /// only in a place and by code the policy accepted. That is how to
    /// encrypt to an attested enclave.
    pub fn kem_key(&self, algorithm: KemAlgorithm, public_key: &[u8]) -> Result<(), Rejection> {
        if self.attestation.matches_kem_key(algorithm, public_key) {
            Ok(())
        } else {
            Err(Rejection::Mismatch)
        }
    }

    /// Checks that this is the attestation of a signing key held in the
    /// place: what `Place::signing_key` in the `enclaveme` crate makes.
    ///
    /// After this, a signature that verifies with `public_key` was made in
    /// a place and by code the policy accepted.
    pub fn signing_key(&self, algorithm: SigAlgorithm, public_key: &[u8]) -> Result<(), Rejection> {
        if self.attestation.matches_signing_key(algorithm, public_key) {
            Ok(())
        } else {
            Err(Rejection::Mismatch)
        }
    }
}

/// What verified evidence says, whichever hardware made it.
pub(crate) struct Claims {
    /// The bytes the place asked the hardware to sign.
    report_data: Vec<u8>,
    /// The measurement of the code.
    measurement: Vec<u8>,
    /// Whether the place was launched with debugging enabled.
    debug: bool,
    details: Details,
}

/// What else evidence says about a place: see the accessors of
/// [`Verified`] for what each is on each kind of hardware.
#[derive(Clone, Debug, Default)]
pub(crate) struct Details {
    machine: Option<Vec<u8>>,
    launcher: Option<Vec<u8>>,
    configuration: Option<Vec<u8>>,
    firmware: Option<Vec<u8>>,
    later: Vec<Vec<u8>>,
}

/// A field as the hardware gave it, or nothing if it is all zero: that is
/// how hardware says a field was not set.
pub(crate) fn given(field: &[u8]) -> Option<Vec<u8>> {
    field.iter().any(|&byte| byte != 0).then(|| field.to_vec())
}

impl Claims {
    fn levels(&self, tee: TeeKind) -> Levels {
        // A place launched with debugging on can be read and changed by
        // its host, so its protection counts for nothing.
        if self.debug {
            Levels::both(Level::None)
        } else {
            tee.levels()
        }
    }
}

/// The certificates everything is checked against.
#[derive(Default)]
struct Trust {
    amd_roots: Vec<Cert>,
    amd_intermediates: Vec<Cert>,
    intel_roots: Vec<Cert>,
    aws_roots: Vec<Cert>,
}

impl Trust {
    /// The hardware makers' own certificates, built into this crate.
    fn built_in() -> Self {
        let (amd_roots, amd_intermediates) = snp::amd();
        Trust {
            amd_roots,
            amd_intermediates,
            intel_roots: tdx::intel(),
            aws_roots: nitro::aws(),
        }
    }
}

/// Checks an attestation against a policy.
///
/// On success the evidence is genuine, is about this attestation, and
/// shows a place and code the policy accepts. What the attestation is
/// *about* still has to be checked with [`Verified::matches`].
pub fn verify(attestation: &Attestation, policy: &Policy) -> Result<Verified, Rejection> {
    verify_with(attestation, policy, &Trust::built_in())
}

fn verify_with(
    attestation: &Attestation,
    policy: &Policy,
    trust: &Trust,
) -> Result<Verified, Rejection> {
    let time = policy.time.unwrap_or_else(SystemTime::now);
    let (tee, levels, measurement, details) = match &attestation.evidence {
        // No evidence proves nothing, which is a fine answer to a policy
        // that asks for nothing.
        None => (
            None,
            Levels::both(Level::None),
            Vec::new(),
            Details::default(),
        ),
        Some(evidence) => {
            if evidence.kind != EvidenceKind::Environment {
                return Err(Rejection::Unsupported(
                    "evidence about something other than the environment",
                ));
            }
            let claims = match evidence.tee {
                TeeKind::SevSnp => {
                    snp::verify(evidence, &trust.amd_roots, &trust.amd_intermediates, time)?
                }
                TeeKind::Tdx => tdx::verify(evidence, &trust.intel_roots, time)?,
                TeeKind::Nitro => nitro::verify(evidence, &trust.aws_roots, time)?,
                _ => return Err(Rejection::Unsupported("this kind of TEE")),
            };
            if claims.report_data != attestation.report_data() {
                return Err(Rejection::NotBound);
            }
            let levels = claims.levels(evidence.tee);
            (
                Some(evidence.tee),
                levels,
                claims.measurement,
                claims.details,
            )
        }
    };

    if policy
        .nonce
        .as_ref()
        .is_some_and(|nonce| *nonce != attestation.nonce)
    {
        return Err(Rejection::Nonce);
    }
    let accepted = if tee.is_some() {
        policy.any_measurement || policy.measurements.contains(&measurement)
    } else {
        // Nothing was measured. That satisfies a policy only if it named
        // no measurement to insist on.
        policy.measurements.is_empty()
    };
    if !accepted {
        return Err(Rejection::Measurement);
    }
    if !policy.machines.is_empty()
        && !details
            .machine
            .as_ref()
            .is_some_and(|machine| policy.machines.contains(machine))
    {
        return Err(Rejection::Machine);
    }
    for axis in [Axis::Confidentiality, Axis::Integrity] {
        let (required, found) = (policy.minimum.on(axis), levels.on(axis));
        if found < required {
            return Err(Rejection::Level {
                axis,
                required,
                found,
            });
        }
    }
    Ok(Verified {
        attestation: attestation.clone(),
        tee,
        levels,
        measurement,
        details,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use enclaveme_core::{AttestationEvidence, digest};
    use p384::ecdsa::signature::Signer;
    use p384::ecdsa::{Signature, SigningKey};
    use sha2::{Digest, Sha384};

    use super::*;

    /// A genuine report from an AMD Milan machine and the certificate of
    /// the chip key that signed it, from the go-sev-guest project's test
    /// data. The VM was launched with debugging on.
    const REAL_REPORT: &[u8] = include_bytes!("../tests/data/snp/attestation.bin");
    const REAL_VCEK: &[u8] = include_bytes!("../tests/data/snp/vcek.der");

    /// A stand-in for AMD's chain, so that tests can sign reports of their
    /// own. Its root is trusted only here.
    const TEST_ROOT: &[u8] = include_bytes!("../tests/data/synthetic/root.pem");
    const TEST_INTERMEDIATE: &[u8] = include_bytes!("../tests/data/synthetic/intermediate.pem");
    const TEST_SIGNER: &[u8] = include_bytes!("../tests/data/synthetic/signer.der");

    /// 1 January 2027: inside the validity of every certificate used here.
    fn test_time() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_798_761_600)
    }

    fn policy() -> Policy {
        Policy::new().at_time(test_time())
    }

    fn real_evidence() -> AttestationEvidence {
        let mut evidence = AttestationEvidence::environment(TeeKind::SevSnp, REAL_REPORT.to_vec());
        evidence.collateral.push(REAL_VCEK.to_vec());
        evidence
    }

    fn real(evidence: &AttestationEvidence, time: SystemTime) -> Result<Claims, Rejection> {
        let (roots, intermediates) = snp::amd();
        snp::verify(evidence, &roots, &intermediates, time)
    }

    #[test]
    fn amd_certificates_are_all_there() {
        let (roots, intermediates) = snp::amd();
        // Milan, Genoa and Turin, each with a chip-key and a
        // provider-key chain.
        assert_eq!(roots.len(), 6);
        assert_eq!(intermediates.len(), 6);
        for (root, intermediate) in roots.iter().zip(&intermediates) {
            assert!(root.issued_by(root).is_ok());
            assert!(intermediate.issued_by(root).is_ok());
            assert!(root.valid_at(test_time()) && intermediate.valid_at(test_time()));
        }
        // A root does not vouch for another generation's intermediate.
        assert!(intermediates[0].issued_by(&roots[2]).is_err());
    }

    #[test]
    fn a_real_report_verifies_against_amds_root() {
        let claims = real(&real_evidence(), test_time()).unwrap();
        assert_eq!(claims.report_data[..5], [1, 2, 3, 4, 5]);
        assert!(claims.report_data[5..].iter().all(|&byte| byte == 0));
        assert_eq!(claims.measurement.len(), 48);
        assert_eq!(claims.measurement[..4], [0xb0, 0x7a, 0xf9, 0x62]);
        // It was launched with debugging on, so its hardware counts for
        // nothing.
        assert!(claims.debug);
        assert_eq!(claims.levels(TeeKind::SevSnp), Levels::both(Level::None));
    }

    #[test]
    fn a_real_report_says_which_chip_and_firmware() {
        let details = real(&real_evidence(), test_time()).unwrap().details;
        // AMD's certificate for the chip's key names the same chip.
        let chip = details.machine.unwrap();
        assert_eq!(chip.len(), 64);
        assert!(REAL_VCEK.windows(64).any(|window| window == chip));
        // And the same versions: boot loader 2, SNP firmware 5, microcode
        // 0x44, as the certificate's own fields say.
        assert_eq!(details.firmware.unwrap(), [2, 0, 0, 0, 0, 0, 5, 0x44]);
        // Nobody signed this launch or gave it host data.
        assert_eq!(details.launcher, None);
        assert_eq!(details.configuration, None);
        assert!(details.later.is_empty());
    }

    #[test]
    fn a_real_report_altered_anywhere_is_refused() {
        // Each of these is covered by the signature.
        for at in [0x00, 0x08, 0x50, 0x90, 0x1A0, 0x29F] {
            let mut evidence = real_evidence();
            evidence.raw[at] ^= 1;
            assert!(real(&evidence, test_time()).is_err(), "byte {at:#x}");
        }
        let mut evidence = real_evidence();
        evidence.raw[0x2A0] ^= 1; // the signature itself
        assert!(matches!(
            real(&evidence, test_time()),
            Err(Rejection::Untrusted(_))
        ));
        let mut evidence = real_evidence();
        evidence.raw.push(0);
        assert!(matches!(
            real(&evidence, test_time()),
            Err(Rejection::Malformed(_))
        ));
    }

    #[test]
    fn a_real_report_needs_its_certificate_in_date() {
        let mut evidence = real_evidence();
        evidence.collateral.clear();
        assert!(matches!(
            real(&evidence, test_time()),
            Err(Rejection::Untrusted(_))
        ));

        // The chip key's certificate runs from 2022 to 2029.
        let year =
            |year: u64| SystemTime::UNIX_EPOCH + Duration::from_secs((year - 1970) * 31_557_600);
        assert!(real(&real_evidence(), year(2023)).is_ok());
        for outside in [year(2021), year(2031)] {
            assert!(matches!(
                real(&real_evidence(), outside),
                Err(Rejection::Untrusted(_))
            ));
        }
    }

    #[test]
    fn a_real_report_is_refused_under_another_root() {
        // AMD's intermediates are at hand, but its roots are not trusted.
        let (_, intermediates) = snp::amd();
        assert!(matches!(
            snp::verify(
                &real_evidence(),
                &Cert::from_pem(TEST_ROOT),
                &intermediates,
                test_time()
            ),
            Err(Rejection::Untrusted(_))
        ));
    }

    #[test]
    fn a_real_report_is_not_about_our_attestation() {
        // Genuine evidence attached to an attestation it was not made for.
        let mut attestation = Attestation::new(b"label", digest(b"in"), digest(b"out"), b"nonce");
        attestation.evidence = Some(real_evidence());
        assert_eq!(
            verify(&attestation, &policy().any_measurement()).unwrap_err(),
            Rejection::NotBound
        );
    }

    // From here on: reports signed by the stand-in chain.

    struct Report {
        debug: bool,
        measurement: [u8; 48],
        host_data: [u8; 32],
        id_key: [u8; 48],
        tcb: [u8; 8],
        chip: [u8; 64],
    }

    impl Default for Report {
        fn default() -> Self {
            Report {
                debug: false,
                measurement: [0x4D; 48],
                host_data: [0; 32],
                id_key: [0; 48],
                tcb: [3, 0, 0, 0, 0, 0, 8, 0x4A],
                chip: [0xC1; 64],
            }
        }
    }

    impl Report {
        /// An attestation of "double" whose evidence is this report.
        fn attest(&self, nonce: &[u8]) -> Attestation {
            let mut attestation =
                Attestation::new(b"double/v1", digest(&[1, 2]), digest(&[2, 4]), nonce);
            let mut report = vec![0u8; 0x4A0];
            report[0x00..0x04].copy_from_slice(&2u32.to_le_bytes());
            let policy: u64 = 0x3_0000 | if self.debug { 1 << 19 } else { 0 };
            report[0x08..0x10].copy_from_slice(&policy.to_le_bytes());
            report[0x34..0x38].copy_from_slice(&1u32.to_le_bytes());
            report[0x50..0x90].copy_from_slice(&attestation.report_data());
            report[0x90..0xC0].copy_from_slice(&self.measurement);
            report[0xC0..0xE0].copy_from_slice(&self.host_data);
            report[0xE0..0x110].copy_from_slice(&self.id_key);
            report[0x180..0x188].copy_from_slice(&self.tcb);
            report[0x1A0..0x1E0].copy_from_slice(&self.chip);

            let key = Sha384::digest(b"enclaveme test SEV-SNP signing key");
            let key = SigningKey::from_slice(&key).unwrap();
            let signature: Signature = key.sign(&report[..0x2A0]);
            let (r, s) = signature.split_bytes();
            for (at, scalar) in [(0x2A0, r), (0x2A0 + 72, s)] {
                let mut little_endian = scalar.to_vec();
                little_endian.reverse();
                report[at..at + 48].copy_from_slice(&little_endian);
            }

            let mut evidence = AttestationEvidence::environment(TeeKind::SevSnp, report);
            evidence.collateral.push(TEST_SIGNER.to_vec());
            evidence.collateral.push(TEST_INTERMEDIATE.to_vec());
            attestation.evidence = Some(evidence);
            attestation
        }
    }

    fn check(attestation: &Attestation, policy: &Policy) -> Result<Verified, Rejection> {
        let trust = Trust {
            amd_roots: Cert::from_pem(TEST_ROOT),
            ..Trust::default()
        };
        verify_with(attestation, policy, &trust)
    }

    fn hardware() -> Policy {
        Policy::at_least(Level::Hardware)
            .at_time(test_time())
            .nonce(b"challenge")
            .measurement(&[0x4D; 48])
    }

    #[test]
    fn a_good_attestation_is_accepted() {
        let attestation = Report::default().attest(b"challenge");
        // It survives being sent.
        let attestation = Attestation::from_bytes(&attestation.to_bytes()).unwrap();
        let verified = check(&attestation, &hardware()).unwrap();
        assert_eq!(verified.confidentiality(), Level::Hardware);
        assert_eq!(verified.integrity(), Level::Hardware);
        assert_eq!(verified.tee(), Some(TeeKind::SevSnp));
        assert_eq!(verified.measurement(), [0x4D; 48]);
        assert_eq!(verified.nonce(), b"challenge");
        verified.matches(b"double/v1", &[1, 2], &[2, 4]).unwrap();
        assert_eq!(
            verified.matches(b"double/v1", &[1, 2], &[2, 5]),
            Err(Rejection::Mismatch)
        );
    }

    #[test]
    fn the_evidence_says_more_about_the_place() {
        let plain = check(&Report::default().attest(b"challenge"), &hardware()).unwrap();
        assert_eq!(plain.machine(), Some(&[0xC1; 64][..]));
        assert_eq!(plain.firmware(), Some(&[3, 0, 0, 0, 0, 0, 8, 0x4A][..]));
        // What the hardware leaves all zero was not set.
        assert_eq!(plain.launcher(), None);
        assert_eq!(plain.configuration(), None);
        assert!(plain.later_measurements().is_empty());

        let report = Report {
            host_data: [0x0D; 32],
            id_key: [0x1D; 48],
            // A host set to hide which chip it is.
            chip: [0; 64],
            ..Report::default()
        };
        let verified = check(&report.attest(b"challenge"), &hardware()).unwrap();
        assert_eq!(verified.machine(), None);
        assert_eq!(verified.launcher(), Some(&[0x1D; 48][..]));
        assert_eq!(verified.configuration(), Some(&[0x0D; 32][..]));

        // A policy can name the machines it accepts. Evidence that hides
        // its machine is then not accepted.
        let here = hardware().machine(&[0xC0; 64]).machine(&[0xC1; 64]);
        check(&Report::default().attest(b"challenge"), &here).unwrap();
        let elsewhere = hardware().machine(&[0xC0; 64]);
        for attestation in [
            Report::default().attest(b"challenge"),
            report.attest(b"challenge"),
        ] {
            assert_eq!(
                check(&attestation, &elsewhere).unwrap_err(),
                Rejection::Machine
            );
        }

        // "At least as new" is every component at least as high.
        let newer = |have: &[u8], need: &[u8]| have.iter().zip(need).all(|(h, n)| h >= n);
        let firmware = verified.firmware().unwrap();
        assert!(newer(firmware, &[3, 0, 0, 0, 0, 0, 8, 0x40]));
        assert!(!newer(firmware, &[3, 0, 0, 0, 0, 0, 9, 0x40]));
    }

    #[test]
    fn the_stand_in_root_is_not_trusted_for_real() {
        let attestation = Report::default().attest(b"challenge");
        assert!(matches!(
            verify(&attestation, &hardware()),
            Err(Rejection::Untrusted(_))
        ));
    }

    #[test]
    fn evidence_must_be_about_this_attestation() {
        let good = Report::default().attest(b"challenge");
        let alter: [fn(&mut Attestation); 4] = [
            |a| a.label = b"double/v2".to_vec(),
            |a| a.input_digest[0] ^= 1,
            |a| a.output_digest[0] ^= 1,
            |a| a.nonce = b"another".to_vec(),
        ];
        for change in alter {
            let mut attestation = good.clone();
            change(&mut attestation);
            assert_eq!(
                check(&attestation, &hardware()).unwrap_err(),
                Rejection::NotBound
            );
        }
    }

    #[test]
    fn the_nonce_must_be_the_one_expected() {
        // Properly made, but for someone else's challenge (or an old one).
        let attestation = Report::default().attest(b"stale");
        assert_eq!(
            check(&attestation, &hardware()).unwrap_err(),
            Rejection::Nonce
        );
    }

    #[test]
    fn the_measurement_must_be_accepted() {
        let attestation = Report {
            measurement: [0x66; 48],
            ..Report::default()
        }
        .attest(b"challenge");
        assert_eq!(
            check(&attestation, &hardware()).unwrap_err(),
            Rejection::Measurement
        );
        // A policy accepts no code until told which.
        let silent = Policy::at_least(Level::Hardware).at_time(test_time());
        assert_eq!(
            check(&attestation, &silent).unwrap_err(),
            Rejection::Measurement
        );
        assert!(check(&attestation, &hardware().measurement(&[0x66; 48])).is_ok());
        let verified = check(&attestation, &silent.any_measurement()).unwrap();
        assert_eq!(verified.measurement(), [0x66; 48]);
    }

    #[test]
    fn debug_counts_as_no_protection() {
        let attestation = Report {
            debug: true,
            ..Report::default()
        }
        .attest(b"challenge");
        assert_eq!(
            check(&attestation, &hardware()).unwrap_err(),
            Rejection::Level {
                axis: Axis::Confidentiality,
                required: Level::Hardware,
                found: Level::None,
            }
        );
        // Each axis is judged on its own.
        let integrity_only = policy().integrity(Level::Operator).any_measurement();
        assert_eq!(
            check(&attestation, &integrity_only).unwrap_err(),
            Rejection::Level {
                axis: Axis::Integrity,
                required: Level::Operator,
                found: Level::None,
            }
        );
        let verified = check(&attestation, &policy().any_measurement()).unwrap();
        assert_eq!(verified.levels(), Levels::both(Level::None));
    }

    #[test]
    fn a_chain_must_be_complete_and_in_date() {
        let good = Report::default().attest(b"challenge");

        let mut attestation = good.clone();
        attestation.evidence.as_mut().unwrap().collateral.pop(); // the intermediate
        assert!(matches!(
            check(&attestation, &hardware()),
            Err(Rejection::Untrusted(_))
        ));
        // Unless the verifier already knows it.
        let knowing = Trust {
            amd_roots: Cert::from_pem(TEST_ROOT),
            amd_intermediates: Cert::from_pem(TEST_INTERMEDIATE),
            ..Trust::default()
        };
        assert!(verify_with(&attestation, &hardware(), &knowing).is_ok());

        // Before the stand-in certificates existed.
        let early = hardware().at_time(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000));
        assert!(matches!(check(&good, &early), Err(Rejection::Untrusted(_))));
    }

    #[test]
    fn a_host_certificate_table_is_understood() {
        // What a guest gets from its host: a table pointing at the
        // certificates, here the signer's and then the intermediate's.
        let intermediate = pem_to_der(TEST_INTERMEDIATE);
        let mut table = Vec::new();
        let first = 24 * 3;
        for (guid, offset, cert) in [
            (0x63u8, first, TEST_SIGNER),
            (0x4Au8, first + TEST_SIGNER.len(), intermediate.as_slice()),
        ] {
            table.extend_from_slice(&[guid; 16]);
            table.extend_from_slice(&(offset as u32).to_le_bytes());
            table.extend_from_slice(&(cert.len() as u32).to_le_bytes());
        }
        table.extend_from_slice(&[0; 24]);
        table.extend_from_slice(TEST_SIGNER);
        table.extend_from_slice(&intermediate);

        let mut attestation = Report::default().attest(b"challenge");
        attestation.evidence.as_mut().unwrap().collateral = vec![table.clone()];
        assert!(check(&attestation, &hardware()).is_ok());

        // Entries pointing outside the table are ignored, not followed.
        table[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        attestation.evidence.as_mut().unwrap().collateral = vec![table];
        assert!(matches!(
            check(&attestation, &hardware()),
            Err(Rejection::Untrusted(_))
        ));
    }

    fn pem_to_der(pem: &[u8]) -> Vec<u8> {
        use x509_cert::der::{DecodePem, Encode};
        x509_cert::Certificate::from_pem(pem)
            .unwrap()
            .to_der()
            .unwrap()
    }

    #[test]
    fn no_evidence_meets_only_a_policy_that_asks_for_nothing() {
        let attestation = Attestation::new(b"double/v1", digest(&[1, 2]), digest(&[2, 4]), b"n");
        let verified = verify(&attestation, &Policy::new().nonce(b"n")).unwrap();
        assert_eq!(verified.levels(), Levels::both(Level::None));
        assert_eq!(verified.tee(), None);
        assert!(verified.measurement().is_empty());
        assert_eq!(verified.machine(), None);
        assert_eq!(verified.launcher(), None);
        assert_eq!(verified.configuration(), None);
        assert_eq!(verified.firmware(), None);
        assert!(verified.later_measurements().is_empty());
        verified.matches(b"double/v1", &[1, 2], &[2, 4]).unwrap();

        assert!(matches!(
            verify(&attestation, &Policy::at_least(Level::Operator)),
            Err(Rejection::Level { .. })
        ));
        // Naming a measurement is asking for something.
        assert_eq!(
            verify(&attestation, &Policy::new().measurement(&[1; 48])).unwrap_err(),
            Rejection::Measurement
        );
        // So is naming a machine.
        assert_eq!(
            verify(&attestation, &Policy::new().machine(&[1; 64])).unwrap_err(),
            Rejection::Machine
        );
        assert_eq!(
            verify(&attestation, &Policy::new().nonce(b"other")).unwrap_err(),
            Rejection::Nonce
        );
    }

    #[test]
    fn a_verifier_without_the_data_checks_digests() {
        // The data's owner salts a guessable input and hands out digests.
        let salted = [b"salt-from-the-owner:".as_slice(), b"yes"].concat();
        let (input, output) = (digest(&salted), digest(b"approved"));
        let attestation = Attestation::new(b"vote/v1", input, output, b"n");
        let verified = verify(&attestation, &Policy::new()).unwrap();
        verified
            .matches_digests(b"vote/v1", &input, &output)
            .unwrap();
        verified.matches(b"vote/v1", &salted, b"approved").unwrap();
        assert_eq!(
            verified.matches_digests(b"vote/v1", &digest(b"yes"), &output),
            Err(Rejection::Mismatch)
        );
        assert_eq!(
            verified.matches_digests(b"vote/v2", &input, &output),
            Err(Rejection::Mismatch)
        );
    }

    #[test]
    fn a_signing_key_attestation_is_about_one_key() {
        let key = [0x4B; 2592];
        let attestation = Attestation::of_signing_key(SigAlgorithm::MlDsa87, &key, b"n");
        let verified = verify(&attestation, &Policy::new().nonce(b"n")).unwrap();
        verified.signing_key(SigAlgorithm::MlDsa87, &key).unwrap();
        assert_eq!(
            verified.signing_key(SigAlgorithm::MlDsa87, &[0x4C; 2592]),
            Err(Rejection::Mismatch)
        );
        assert_eq!(
            verified.signing_key(SigAlgorithm::MlDsa65, &key),
            Err(Rejection::Mismatch)
        );
        // Nor is it a KEM key to encrypt to.
        assert_eq!(
            verified.kem_key(KemAlgorithm::MlKem1024, &key),
            Err(Rejection::Mismatch)
        );
    }

    #[test]
    fn a_policy_says_what_it_insists_on() {
        assert_eq!(Policy::new().minimum(), Levels::both(Level::None));
        assert!(!Policy::new().requires_evidence());
        assert!(!Policy::new().any_measurement().requires_evidence());
        assert!(Policy::new().measurement(&[1; 48]).requires_evidence());
        assert!(Policy::new().machine(&[1; 64]).requires_evidence());
        assert!(Policy::new().integrity(Level::Operator).requires_evidence());
        let policy = Policy::at_least(Level::Hardware);
        assert_eq!(policy.minimum(), Levels::both(Level::Hardware));
        assert!(!policy.names_code());
        assert!(policy.clone().measurement(&[1; 48]).names_code());
        assert!(!policy.clone().any_measurement().names_code());
        assert!(!policy.measurement(&[1; 48]).any_measurement().names_code());
    }

    #[test]
    fn a_key_attestation_is_about_one_key() {
        let key = [0x4B; 1568];
        let attestation = Attestation::of_kem_key(KemAlgorithm::MlKem1024, &key, b"n");
        let verified = verify(&attestation, &Policy::new().nonce(b"n")).unwrap();
        verified.kem_key(KemAlgorithm::MlKem1024, &key).unwrap();
        // Not another key, not the same bytes under another algorithm, and
        // not a computation that happened to output the key.
        assert_eq!(
            verified.kem_key(KemAlgorithm::MlKem1024, &[0x4C; 1568]),
            Err(Rejection::Mismatch)
        );
        assert_eq!(
            verified.kem_key(KemAlgorithm::HybridP384MlKem1024, &key),
            Err(Rejection::Mismatch)
        );
        let computed = Attestation::new(b"echo/v1", digest(&[0, 2]), digest(&key), b"n");
        let verified = verify(&computed, &Policy::new()).unwrap();
        assert_eq!(
            verified.kem_key(KemAlgorithm::MlKem1024, &key),
            Err(Rejection::Mismatch)
        );
    }

    #[test]
    fn other_evidence_is_refused_for_now() {
        let mut attestation = Attestation::new(b"l", digest(b"i"), digest(b"o"), b"n");
        attestation.evidence = Some(AttestationEvidence::environment(TeeKind::Sgx, vec![0; 16]));
        assert!(matches!(
            verify(&attestation, &Policy::new().any_measurement()),
            Err(Rejection::Unsupported(_))
        ));
    }
}
