//! The verifier's side, for a machine outside the VM: checks what `hwcheck
//! snp` wrote against a policy and says what the evidence shows (S2, S3,
//! S4, S6, S8, S10).

use std::fs;
use std::path::Path;

use enclaveme::{
    Algorithm, Attestation, EncapsulationKey, EvidenceKind, KemAlgorithm, Level, TeeKind,
};
use enclaveme_verify::{Policy, Rejection, Verified, verify};
use sha2::{Digest, Sha256};

use crate::run::{Run, hex, unhex};
use crate::snp_report::{self, Fields, Product, SigningKey, Tcb};

/// The computation `hwcheck snp` attests to, which the verifier repeats.
pub const LABEL: &[u8] = b"hwcheck/compute/v1";
pub const INPUT: &[u8] = b"hwcheck: the input of the attested computation";

pub fn compute(input: &[u8]) -> Vec<u8> {
    Sha256::digest(input).to_vec()
}

/// A KEM public key as a file: the algorithm's two-byte id, then the key.
pub fn encode_kem_key(key: &EncapsulationKey) -> Vec<u8> {
    let mut out = Algorithm::from(key.algorithm()).id().to_be_bytes().to_vec();
    out.extend_from_slice(key.as_bytes());
    out
}

pub fn decode_kem_key(bytes: &[u8]) -> Result<EncapsulationKey, String> {
    if bytes.len() < 2 {
        return Err("KEM key file too short".into());
    }
    let id = u16::from_be_bytes([bytes[0], bytes[1]]);
    let algorithm = [
        KemAlgorithm::MlKem1024,
        KemAlgorithm::MlKem768,
        KemAlgorithm::HybridP384MlKem1024,
        KemAlgorithm::HybridP256MlKem768,
        KemAlgorithm::HybridX25519MlKem768,
    ]
    .into_iter()
    .find(|a| Algorithm::from(*a).id() == id)
    .ok_or_else(|| format!("unknown KEM algorithm id {id:#06x}"))?;
    Ok(EncapsulationKey::new(algorithm, bytes[2..].to_vec()))
}

/// What the attestation is meant to be about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    Compute,
    Kem,
}

/// What the verifier was told to accept.
pub struct Options {
    pub id: String,
    pub nonce: Vec<u8>,
    pub measurements: Vec<Vec<u8>>,
    pub machines: Vec<Vec<u8>>,
    /// Extra certificates, such as a VCEK fetched from AMD.
    pub certs: Vec<Vec<u8>>,
    pub what: What,
    /// The KEM key file, for [`What::Kem`].
    pub kem_key: Option<Vec<u8>>,
    /// Where to write a ciphertext encapsulated to the attested KEM key.
    pub ciphertext_out: Option<std::path::PathBuf>,
    /// The four alterations of S3.
    pub tamper: bool,
    /// The rejection expected instead of success.
    pub expect: Option<String>,
    pub product: Option<Product>,
}

impl Options {
    fn policy(&self) -> Policy {
        let mut policy = Policy::at_least(Level::Hardware).nonce(&self.nonce);
        if self.measurements.is_empty() {
            policy = policy.any_measurement();
        }
        for measurement in &self.measurements {
            policy = policy.measurement(measurement);
        }
        for machine in &self.machines {
            policy = policy.machine(machine);
        }
        policy
    }
}

/// The name of a rejection, as `--expect` takes it.
pub fn rejection_name(rejection: &Rejection) -> &'static str {
    match rejection {
        Rejection::Malformed(_) => "malformed",
        Rejection::Unsupported(_) => "unsupported",
        Rejection::Untrusted(_) => "untrusted",
        Rejection::NotBound => "not-bound",
        Rejection::Nonce => "nonce",
        Rejection::Measurement => "measurement",
        Rejection::Machine => "machine",
        Rejection::Level { .. } => "level",
        Rejection::Mismatch => "mismatch",
        _ => "other",
    }
}

pub fn load(path: &Path) -> Result<Attestation, String> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Attestation::from_bytes(&bytes).map_err(|e| format!("{}: {e}", path.display()))
}

/// Verifies `attestation` and reports what it shows. Returns whether it
/// went as expected.
pub fn run_verify(run: &mut Run, mut attestation: Attestation, options: &Options) -> bool {
    let id = options.id.as_str();
    describe(run, id, &attestation, options.product);
    if let Some(evidence) = attestation.evidence.as_mut() {
        evidence.collateral.extend(options.certs.iter().cloned());
    }

    let verified = verify(&attestation, &options.policy()).and_then(|verified| {
        match (options.what, &options.kem_key) {
            (What::Compute, _) => verified.matches(LABEL, INPUT, &compute(INPUT))?,
            (What::Kem, Some(file)) => {
                let key = decode_kem_key(file).map_err(|_| Rejection::Mismatch)?;
                verified.kem_key(key.algorithm(), key.as_bytes())?
            }
            (What::Kem, None) => {}
        }
        Ok(verified)
    });

    if let Some(expected) = &options.expect {
        return match verified {
            Err(rejection) if rejection_name(&rejection) == expected => {
                run.pass(id, format!("refused as expected: {rejection}"));
                true
            }
            Err(rejection) => {
                run.fail(id, format!("refused, but for another reason: {rejection}"));
                save(run, id, &attestation);
                false
            }
            Ok(_) => {
                run.fail(id, format!("accepted, but {expected} was expected"));
                save(run, id, &attestation);
                false
            }
        };
    }

    let verified = match verified {
        Ok(verified) => verified,
        Err(rejection) => {
            run.fail(id, format!("refused: {rejection}"));
            if matches!(rejection, Rejection::Untrusted(_)) && options.certs.is_empty() {
                run.info(
                    id,
                    "if the VM supplied no certificates, fetch the VCEK (`hwcheck kds-url`) and pass it with --cert",
                );
            }
            save(run, id, &attestation);
            return false;
        }
    };
    run.pass(
        id,
        format!(
            "verified: {:?}, confidentiality {:?}, integrity {:?}",
            verified.tee(),
            verified.confidentiality(),
            verified.integrity()
        ),
    );
    report(run, id, &verified);
    let mut ok = true;
    if options.what == What::Kem {
        ok &= encapsulate(run, id, options);
    }
    if options.tamper {
        ok &= tamper(run, &attestation, &verified, options);
    }
    ok
}

/// What the verifier makes of the evidence.
fn report(run: &mut Run, id: &str, verified: &Verified) {
    run.info(id, format!("measurement {}", hex(verified.measurement())));
    match verified.machine() {
        Some(machine) => run.info(id, format!("machine {}", hex(machine))),
        None => run.info(id, "machine: not given (the host hides the chip id)"),
    }
    if let Some(launcher) = verified.launcher() {
        run.info(id, format!("launcher (ID key digest) {}", hex(launcher)));
    }
    if let Some(configuration) = verified.configuration() {
        run.info(id, format!("host data {}", hex(configuration)));
    }
    if let Some(firmware) = verified.firmware() {
        run.info(id, format!("firmware (REPORTED_TCB) {}", hex(firmware)));
    }
}

/// What the raw report says that the verifier does not: S4 and S10.
fn describe(run: &mut Run, id: &str, attestation: &Attestation, product: Option<Product>) {
    let Some(evidence) = &attestation.evidence else {
        run.info(id, "no hardware evidence");
        return;
    };
    if evidence.tee != TeeKind::SevSnp || evidence.kind != EvidenceKind::Environment {
        run.info(id, format!("evidence from {:?}", evidence.tee));
        return;
    }
    let fields = match Fields::read(&evidence.raw) {
        Ok(fields) => fields,
        Err(e) => {
            run.fail(id, e);
            return;
        }
    };
    let product = product.or(fields.product());
    run.info(
        id,
        format!(
            "report version {}, VMPL {}, processor {}{}",
            fields.version,
            fields.vmpl,
            product.map_or("unknown", Product::name),
            fields
                .cpuid
                .map(|(f, m, s)| format!(" (family {f:#x} model {m:#x} stepping {s})"))
                .unwrap_or_default()
        ),
    );
    if fields.debug() {
        run.info(id, "the VM was launched with debugging on");
    }
    run.info(
        id,
        format!(
            "signed by {}",
            match fields.signing_key {
                SigningKey::Vcek => "the chip's own key (VCEK)".to_owned(),
                SigningKey::Vlek => "a key AMD certified for the cloud provider (VLEK)".to_owned(),
                SigningKey::None => "nothing: the report is unsigned".to_owned(),
                SigningKey::Other(n) => format!("an unknown kind of key ({n})"),
            }
        ),
    );
    let table: Vec<String> = evidence
        .collateral
        .iter()
        .flat_map(|item| snp_report::certificate_table(item))
        .map(|entry| format!("{} ({} bytes)", entry.name, entry.len))
        .collect();
    if table.is_empty() {
        run.info(
            id,
            "the guest supplied no certificate table: the chip's certificate has to come from AMD",
        );
    } else {
        run.info(id, format!("certificate table: {}", table.join(", ")));
    }
    let tcbs = [
        ("reported", fields.reported_tcb),
        ("current", fields.current_tcb),
        ("committed", fields.committed_tcb),
        ("launch", fields.launch_tcb),
    ];
    for (name, raw) in tcbs {
        let decoded = product.map(|p| Tcb::read(&raw, p).to_string());
        run.info(
            id,
            format!(
                "{name} TCB {} {}",
                hex(&raw),
                decoded.unwrap_or_else(|| "(processor unknown: pass --product)".into())
            ),
        );
    }
    if let Some(product) = product
        && fields.signing_key == SigningKey::Vcek
    {
        match fields.vcek_url(product) {
            Ok(url) => run.info(id, format!("VCEK at {url}")),
            Err(e) => run.info(id, e),
        }
    }
}

/// S8, the verifier's half: encapsulate to the attested key.
fn encapsulate(run: &mut Run, id: &str, options: &Options) -> bool {
    let Some(file) = &options.kem_key else {
        run.fail(id, "--key is needed to encapsulate");
        return false;
    };
    let result = decode_kem_key(file).and_then(|key| key.encapsulate().map_err(|e| e.to_string()));
    match result {
        Ok((ciphertext, secret)) => {
            let digest = hex(&Sha256::digest(secret.as_bytes()));
            run.pass(id, format!("encapsulated; shared secret digest {digest}"));
            if let Some(path) = &options.ciphertext_out {
                let digest_path = path.with_extension("secret-sha256");
                if let Err(e) =
                    fs::write(path, &ciphertext).and_then(|()| fs::write(&digest_path, &digest))
                {
                    run.fail(id, format!("writing {}: {e}", path.display()));
                    return false;
                }
                run.info(id, format!("ciphertext in {}", path.display()));
            }
            true
        }
        Err(e) => {
            run.fail(id, format!("encapsulating: {e}"));
            false
        }
    }
}

/// S3: four alterations, each refused for its own reason.
fn tamper(
    run: &mut Run,
    attestation: &Attestation,
    verified: &Verified,
    options: &Options,
) -> bool {
    let mut ok = true;
    let mut expect = |run: &mut Run, what: &str, result: Result<(), Rejection>, wanted: &str| {
        let outcome = match result {
            Err(rejection) if rejection_name(&rejection) == wanted => {
                Ok(format!("refused: {rejection}"))
            }
            Err(rejection) => Err(format!("refused for the wrong reason: {rejection}")),
            Ok(()) => Err("accepted".to_owned()),
        };
        ok &= run.check("S3", what, outcome);
    };

    let mut wrong_nonce = options.nonce.clone();
    match wrong_nonce.first_mut() {
        Some(byte) => *byte ^= 1,
        None => wrong_nonce.push(1),
    }
    let policy = Policy::at_least(Level::Hardware)
        .nonce(&wrong_nonce)
        .any_measurement();
    expect(
        run,
        "a wrong nonce",
        verify(attestation, &policy).map(drop),
        "nonce",
    );

    let mut wrong_measurement = verified.measurement().to_vec();
    if let Some(byte) = wrong_measurement.first_mut() {
        *byte ^= 1;
    }
    let policy = Policy::at_least(Level::Hardware)
        .nonce(&options.nonce)
        .measurement(&wrong_measurement);
    expect(
        run,
        "a wrong measurement",
        verify(attestation, &policy).map(drop),
        "measurement",
    );

    let result = match options.what {
        What::Compute => verified.matches(LABEL, INPUT, b"another output"),
        What::Kem => verified.matches(LABEL, INPUT, &compute(INPUT)),
    };
    expect(run, "a different output", result, "mismatch");

    let mut flipped = attestation.clone();
    if let Some(evidence) = flipped.evidence.as_mut()
        && let Some(byte) = evidence.raw.get_mut(0x90)
    {
        *byte ^= 1;
    }
    expect(
        run,
        "one flipped byte in the report",
        verify(&flipped, &options.policy()).map(drop),
        "untrusted",
    );
    ok
}

/// Keeps what failed, raw, so that genuine evidence can become a fixture.
fn save(run: &mut Run, id: &str, attestation: &Attestation) {
    let id = id.to_ascii_lowercase();
    run.save(&format!("{id}.attestation"), &attestation.to_bytes());
    if let Some(evidence) = &attestation.evidence {
        run.save(&format!("{id}.report.bin"), &evidence.raw);
        for (i, item) in evidence.collateral.iter().enumerate() {
            run.save(&format!("{id}.collateral-{i}.bin"), item);
        }
    }
}

/// `hwcheck kds-url`: where AMD publishes the certificate of the chip key
/// that signed a report.
pub fn kds_url(report: &[u8], product: Option<Product>) -> Result<String, String> {
    let fields = Fields::read(report)?;
    let product = product.or(fields.product()).ok_or(
        "the report does not name the processor (version 2): pass --product Milan, Genoa or Turin",
    )?;
    fields.vcek_url(product)
}

/// The raw report in an attestation file, or the file itself if it is a
/// bare report.
pub fn raw_report(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.len() == snp_report::REPORT_LEN {
        return Ok(bytes.to_vec());
    }
    let attestation = Attestation::from_bytes(bytes).map_err(|e| e.to_string())?;
    attestation
        .evidence
        .map(|evidence| evidence.raw)
        .ok_or_else(|| "the attestation has no evidence".to_owned())
}

/// Reads a hex option.
pub fn hex_value(text: &str, what: &str) -> Result<Vec<u8>, String> {
    unhex(text).map_err(|e| format!("{what}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kem_key_files_round_trip() {
        let key = EncapsulationKey::new(KemAlgorithm::HybridP384MlKem1024, vec![1, 2, 3]);
        let decoded = decode_kem_key(&encode_kem_key(&key)).unwrap();
        assert_eq!(decoded.algorithm(), key.algorithm());
        assert_eq!(decoded.as_bytes(), key.as_bytes());
        assert!(decode_kem_key(&[0xff, 0xff]).is_err());
        assert!(decode_kem_key(&[1]).is_err());
    }

    /// Without hardware the evidence can be absent but not faked, so this
    /// checks the plumbing on an attestation with none: a hardware policy
    /// refuses it, for the reason `--expect` names.
    #[test]
    fn no_evidence_is_refused_as_expected() {
        let dir = tempfile::tempdir().unwrap();
        let mut run = Run::new(dir.path()).unwrap();
        let attestation = Attestation::new(
            LABEL,
            enclaveme_core::digest(INPUT),
            enclaveme_core::digest(&compute(INPUT)),
            b"nonce",
        );
        let mut options = Options {
            id: "S2".into(),
            nonce: b"nonce".to_vec(),
            measurements: Vec::new(),
            machines: Vec::new(),
            certs: Vec::new(),
            what: What::Compute,
            kem_key: None,
            ciphertext_out: None,
            tamper: false,
            expect: None,
            product: None,
        };
        assert!(!run_verify(&mut run, attestation.clone(), &options));
        options.expect = Some("level".into());
        assert!(run_verify(&mut run, attestation, &options));
        assert_eq!(run.failures(), 1);
    }

    #[test]
    fn the_genuine_report_has_a_url() {
        let report = include_bytes!("../../enclaveme-verify/tests/data/snp/attestation.bin");
        let url = kds_url(&raw_report(report).unwrap(), Some(Product::Milan)).unwrap();
        assert!(url.starts_with("https://kdsintf.amd.com/vcek/v1/Milan/"));
    }
}
