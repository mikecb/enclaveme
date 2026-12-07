//! Asking for a security level and getting an attestation back.
#![cfg(feature = "software")]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use enclaveme::{
    Attestation, AttestationEvidence, Axis, ComputeEnclave, Enclave, Error, Level, Levels,
    MemoryStore, Result, SoftwareEnclave, SoftwareSeeds, TeeKind, Zeroizing,
};

/// A stand-in for a TEE: its "evidence" is the report data it was given.
struct Fake {
    kind: TeeKind,
    levels: Option<Levels>,
    attested: AtomicUsize,
}

impl Fake {
    fn new(kind: TeeKind) -> Arc<Self> {
        Arc::new(Fake {
            kind,
            levels: None,
            attested: AtomicUsize::new(0),
        })
    }
}

impl ComputeEnclave for Fake {
    fn kind(&self) -> TeeKind {
        self.kind
    }

    fn levels(&self) -> Levels {
        self.levels.unwrap_or(self.kind.levels())
    }

    fn attest(&self, report_data: &[u8]) -> Result<AttestationEvidence> {
        self.attested.fetch_add(1, Ordering::SeqCst);
        Ok(AttestationEvidence::environment(
            self.kind,
            report_data.to_vec(),
        ))
    }

    fn derive_key(&self, _context: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        Err(Error::Unsupported {
            capability: "derived keys",
        })
    }
}

fn enclave(tee: Option<Arc<Fake>>) -> Enclave {
    let keys = SoftwareEnclave::new(SoftwareSeeds, Arc::new(MemoryStore::new()));
    Enclave::from_parts(
        Arc::new(keys),
        tee.map(|tee| tee as Arc<dyn ComputeEnclave>),
    )
}

fn double(input: &[u8]) -> Vec<u8> {
    input.iter().map(|byte| byte.wrapping_mul(2)).collect()
}

#[test]
fn an_ordinary_process_attests_to_nothing() {
    let enclave = enclave(None);
    assert_eq!(enclave.levels(), Levels::both(Level::None));

    // Asking for nothing works everywhere, with the same code path.
    let attested = enclave
        .at_least(Level::None)
        .unwrap()
        .nonce(b"challenge")
        .run(b"double/v1", &[1, 2, 3], double)
        .unwrap();
    assert_eq!(attested.output, [2, 4, 6]);
    assert!(attested.attestation.evidence.is_none());
    assert!(
        attested
            .attestation
            .matches(b"double/v1", &[1, 2, 3], &[2, 4, 6])
    );
    assert_eq!(attested.attestation.nonce, b"challenge");

    // Asking for more fails before anything runs.
    for level in [Level::Operator, Level::Hardware] {
        assert!(matches!(
            enclave.at_least(level),
            Err(Error::LevelUnavailable {
                axis: Axis::Confidentiality,
                required,
                available: Level::None,
            }) if required == level
        ));
        assert!(matches!(
            enclave.integrity(level),
            Err(Error::LevelUnavailable {
                axis: Axis::Integrity,
                ..
            })
        ));
    }
}

#[test]
fn a_tee_binds_a_signing_key_into_its_evidence() {
    let tee = Fake::new(TeeKind::SevSnp);
    let enclave = enclave(Some(tee.clone()));
    let attested = enclave
        .at_least(Level::Hardware)
        .unwrap()
        .nonce(b"challenge")
        .signing_key("identity")
        .unwrap();
    let key = &attested.output;
    let attestation = &attested.attestation;
    assert_eq!(key, &enclave.signing_key("identity").unwrap().public_key());
    assert!(attestation.matches_signing_key(key.algorithm(), key.as_bytes()));
    assert_eq!(attestation.nonce, b"challenge");
    let evidence = attestation.evidence.as_ref().unwrap();
    assert_eq!(evidence.raw, attestation.report_data());
    assert_eq!(tee.attested.load(Ordering::SeqCst), 1);
}

#[test]
fn a_tee_binds_a_key_into_its_evidence() {
    let tee = Fake::new(TeeKind::SevSnp);
    let enclave = enclave(Some(tee.clone()));
    let attested = enclave
        .at_least(Level::Hardware)
        .unwrap()
        .nonce(b"challenge")
        .kem_key("inbox")
        .unwrap();
    let key = &attested.output;
    let attestation = &attested.attestation;
    assert!(attestation.matches_kem_key(key.algorithm(), key.as_bytes()));
    // The fake's evidence is the report data it was asked to sign.
    let evidence = attestation.evidence.as_ref().unwrap();
    assert_eq!(evidence.raw, attestation.report_data());
    assert_eq!(tee.attested.load(Ordering::SeqCst), 1);
}

#[test]
fn a_tee_binds_the_computation_into_its_evidence() {
    let tee = Fake::new(TeeKind::SevSnp);
    let enclave = enclave(Some(tee.clone()));
    assert_eq!(enclave.levels(), Levels::both(Level::Hardware));

    let attested = enclave
        .at_least(Level::Hardware)
        .unwrap()
        .nonce(b"challenge")
        .run(b"double/v1", &[1, 2, 3], double)
        .unwrap();
    assert_eq!(attested.output, [2, 4, 6]);
    assert_eq!(tee.attested.load(Ordering::SeqCst), 1);

    // The hardware was asked to sign a digest of everything else.
    let attestation = &attested.attestation;
    let evidence = attestation.evidence.as_ref().unwrap();
    assert_eq!(evidence.tee, TeeKind::SevSnp);
    assert_eq!(evidence.raw, attestation.report_data());

    // It survives being sent, and a change to any part no longer matches
    // what the hardware signed.
    let received = Attestation::from_bytes(&attestation.to_bytes()).unwrap();
    assert_eq!(&received, attestation);
    let mut altered = received.clone();
    altered.nonce = b"another".to_vec();
    assert_ne!(altered.report_data().to_vec(), evidence.raw);
    let mut altered = received;
    altered.output_digest[0] ^= 1;
    assert_ne!(altered.report_data().to_vec(), evidence.raw);
}

#[test]
fn each_axis_is_checked_on_its_own() {
    // Nitro: protected from everyone but the operator.
    let operator = enclave(Some(Fake::new(TeeKind::Nitro)));
    assert!(operator.at_least(Level::Operator).is_ok());
    assert!(matches!(
        operator.at_least(Level::Hardware),
        Err(Error::LevelUnavailable {
            required: Level::Hardware,
            available: Level::Operator,
            ..
        })
    ));

    // A place that keeps secrets better than it vouches for results.
    let lopsided = enclave(Some(Arc::new(Fake {
        kind: TeeKind::Tdx,
        levels: Some(Levels {
            confidentiality: Level::Hardware,
            integrity: Level::None,
        }),
        attested: AtomicUsize::new(0),
    })));
    assert!(lopsided.confidentiality(Level::Hardware).is_ok());
    assert!(
        lopsided
            .confidentiality(Level::Hardware)
            .unwrap()
            .integrity(Level::None)
            .is_ok()
    );
    assert!(matches!(
        lopsided.at_least(Level::Operator),
        Err(Error::LevelUnavailable {
            axis: Axis::Integrity,
            required: Level::Operator,
            available: Level::None,
        })
    ));
}

#[test]
fn nothing_runs_when_the_level_is_not_met() {
    let enclave = enclave(None);
    let mut ran = false;
    if let Ok(place) = enclave.at_least(Level::Hardware) {
        let _ = place.run(b"label", b"", |_| {
            ran = true;
            Vec::new()
        });
    }
    assert!(!ran);
}

#[test]
fn levels_are_ordered() {
    assert!(Level::None < Level::Operator);
    assert!(Level::Operator < Level::Hardware);
}

#[test]
fn keys_in_a_tee_are_in_its_memory_and_nowhere_else() {
    use enclaveme::{Protection, Provider, TeeMemoryEnclave, TeeMemorySeeds};

    let keys = TeeMemoryEnclave::new(TeeMemorySeeds, Arc::new(MemoryStore::new()));
    let enclave = Enclave::from_parts(Arc::new(keys), Some(Fake::new(TeeKind::Tdx)));
    let capabilities = enclave.capabilities();
    assert_eq!(capabilities.provider, Provider::ComputeTee);
    assert!(!capabilities.persistent);

    let key = enclave.signing_key("session").unwrap();
    assert_eq!(key.protection(), Protection::TeeMemory);
    let signature = key.sign(b"message").unwrap();
    key.public_key().verify(b"message", &signature).unwrap();

    // The usual use: a key made here, vouched for by the place it was made.
    let public = key.public_key();
    let attested = enclave
        .at_least(Level::Hardware)
        .unwrap()
        .run(b"enclaveme/example/public-key", &[], |_| {
            public.as_bytes().to_vec()
        })
        .unwrap();
    assert!(
        attested
            .attestation
            .matches(b"enclaveme/example/public-key", &[], public.as_bytes())
    );
    assert!(attested.attestation.evidence.is_some());
}

#[test]
fn only_stores_that_remember_make_keys_persistent() {
    use enclaveme::Config;

    let forgetful = Config::new().store(MemoryStore::new()).software().unwrap();
    assert!(!forgetful.capabilities().persistent);
    let dir = tempfile::tempdir().unwrap();
    let lasting = Config::new().store_dir(dir.path()).software().unwrap();
    assert!(lasting.capabilities().persistent);
}
