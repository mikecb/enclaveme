//! The simple API, end to end, on the software backend.
#![cfg(feature = "software")]

use enclaveme::{
    Config, EncapsulationKey, Enclave, Error, KemAlgorithm, MemoryStore, Protection, Provider,
    SigAlgorithm, VerifyingKey,
};

fn in_memory() -> Enclave {
    Config::new().store(MemoryStore::new()).software().unwrap()
}

#[test]
fn detect_never_falls_back_to_software() {
    // What it finds depends on the machine, but it is never this.
    if let Ok(enclave) = enclaveme::detect() {
        assert_ne!(enclave.capabilities().provider, Provider::Software);
    }
}

#[test]
fn an_app_secret_is_not_silently_ignored() {
    let config = Config::new().store(MemoryStore::new()).app_secret(&[7; 32]);
    assert!(matches!(
        config.software(),
        Err(Error::Unsupported {
            capability: "application secret"
        })
    ));
}

#[test]
fn signing_key_is_created_on_first_use_and_reused() {
    let enclave = in_memory();
    let key = enclave.signing_key("release").unwrap();
    assert_eq!(key.name(), "release");
    assert_eq!(key.algorithm(), SigAlgorithm::MlDsa87);
    assert_eq!(key.protection(), Protection::Software);

    let signature = key.sign(b"message").unwrap();
    key.public_key().verify(b"message", &signature).unwrap();
    assert!(matches!(
        key.public_key().verify(b"another message", &signature),
        Err(Error::VerificationFailed)
    ));

    // The same name gives the same key; another name gives another key.
    let again = enclave.signing_key("release").unwrap();
    assert_eq!(again.public_key(), key.public_key());
    again.public_key().verify(b"message", &signature).unwrap();
    let other = enclave.signing_key("staging").unwrap();
    assert_ne!(other.public_key(), key.public_key());
    assert!(other.public_key().verify(b"message", &signature).is_err());

    // A verifier holding only the public bytes can check the signature.
    let public = key.public_key();
    let received = VerifyingKey::new(public.algorithm(), public.as_bytes());
    received.verify(b"message", &signature).unwrap();
    assert_eq!(received.digest(), public.digest());
}

#[test]
fn kem_key_round_trip() {
    let enclave = in_memory();
    let key = enclave.kem_key("inbox").unwrap();
    assert_eq!(key.algorithm(), KemAlgorithm::HybridP384MlKem1024);
    assert_eq!(key.protection(), Protection::Software);

    let public = key.public_key();
    let sender = EncapsulationKey::new(public.algorithm(), public.as_bytes());
    let (ciphertext, sent) = sender.encapsulate().unwrap();
    let received = key.decapsulate(&ciphertext).unwrap();
    assert_eq!(sent.as_bytes(), received.as_bytes());

    let other = enclave.kem_key("other").unwrap();
    assert_ne!(
        other.decapsulate(&ciphertext).unwrap().as_bytes(),
        sent.as_bytes()
    );
}

#[test]
fn non_default_algorithms() {
    let enclave = in_memory();
    let key = enclave
        .build_signing_key("small")
        .algorithm(SigAlgorithm::MlDsa65)
        .open()
        .unwrap();
    assert_eq!(key.algorithm(), SigAlgorithm::MlDsa65);
    let signature = key.sign(b"message").unwrap();
    key.public_key().verify(b"message", &signature).unwrap();

    // Opening without naming an algorithm takes the key as it is.
    assert_eq!(
        enclave.signing_key("small").unwrap().algorithm(),
        SigAlgorithm::MlDsa65
    );
    // Naming a different one is an error, not a silent replacement.
    assert!(matches!(
        enclave
            .build_signing_key("small")
            .algorithm(SigAlgorithm::MlDsa87)
            .open(),
        Err(Error::AlgorithmMismatch {
            existing: "ML-DSA-65"
        })
    ));

    for (name, algorithm) in [
        ("kem-a", KemAlgorithm::MlKem1024),
        ("kem-b", KemAlgorithm::MlKem768),
        ("kem-c", KemAlgorithm::HybridP384MlKem1024),
        ("kem-d", KemAlgorithm::HybridP256MlKem768),
        ("kem-e", KemAlgorithm::HybridX25519MlKem768),
    ] {
        let kem = enclave
            .build_kem_key(name)
            .algorithm(algorithm)
            .open()
            .unwrap();
        assert_eq!(kem.algorithm(), algorithm);
        let (ciphertext, sent) = kem.public_key().encapsulate().unwrap();
        assert_eq!(
            kem.decapsulate(&ciphertext).unwrap().as_bytes(),
            sent.as_bytes()
        );
        // A ciphertext for one algorithm is not one for another.
        let other = enclave.kem_key("default").unwrap();
        if other.algorithm() != algorithm {
            let (foreign, _) = other.public_key().encapsulate().unwrap();
            let outcome = kem.decapsulate(&foreign);
            assert!(outcome.is_err() || outcome.unwrap().as_bytes() != sent.as_bytes());
        }
    }
}

#[test]
fn a_name_holds_one_kind_of_key() {
    let enclave = in_memory();
    enclave.signing_key("release").unwrap();
    assert!(matches!(
        enclave.kem_key("release"),
        Err(Error::AlgorithmMismatch {
            existing: "ML-DSA-87"
        })
    ));
    enclave.kem_key("inbox").unwrap();
    assert!(matches!(
        enclave.signing_key("inbox"),
        Err(Error::AlgorithmMismatch { .. })
    ));
}

#[test]
fn unavailable_things_are_errors() {
    let enclave = in_memory();

    // Software cannot meet a hardware requirement, and no key is created.
    for name in ["new", "existing"] {
        if name == "existing" {
            enclave.signing_key(name).unwrap();
        }
        assert!(matches!(
            enclave
                .build_signing_key(name)
                .require(Protection::HardwareSealed)
                .open(),
            Err(Error::ProtectionUnavailable {
                required: Protection::HardwareSealed,
                available: Protection::Software,
            })
        ));
    }
    assert!(matches!(enclave.delete_key("new"), Err(Error::KeyNotFound)));
    enclave
        .build_signing_key("new")
        .require(Protection::Software)
        .open()
        .unwrap();

    assert!(matches!(
        enclave
            .build_signing_key("touch")
            .user_presence(true)
            .open(),
        Err(Error::Unsupported { .. })
    ));
    assert!(matches!(
        enclave
            .build_signing_key("legacy")
            .algorithm(SigAlgorithm::LegacyP256HardwareOnly)
            .open(),
        Err(Error::Unsupported { .. })
    ));
    for name in ["touch", "legacy"] {
        assert!(matches!(enclave.delete_key(name), Err(Error::KeyNotFound)));
    }

    for bad in ["", "../escape", "_seal-root", "Upper", "a/b"] {
        assert!(
            matches!(enclave.signing_key(bad), Err(Error::InvalidName)),
            "{bad:?}"
        );
        assert!(
            matches!(enclave.delete_key(bad), Err(Error::InvalidName)),
            "{bad:?}"
        );
    }
}

#[test]
fn delete_key() {
    let enclave = in_memory();
    let key = enclave.signing_key("release").unwrap();
    enclave.delete_key("release").unwrap();
    assert!(matches!(
        enclave.delete_key("release"),
        Err(Error::KeyNotFound)
    ));
    // A handle to a deleted key stops working; the name is free again.
    assert!(matches!(key.sign(b"message"), Err(Error::KeyNotFound)));
    let replacement = enclave.signing_key("release").unwrap();
    assert_ne!(replacement.public_key(), key.public_key());
}

#[test]
fn seal_and_unseal() {
    let enclave = in_memory();
    // Nothing has been sealed yet, so nothing can be unsealed.
    assert!(matches!(
        enclave.unseal(b"not a blob"),
        Err(Error::UnsealFailed)
    ));

    let blob = enclave.seal(b"api token").unwrap();
    assert_eq!(enclave.unseal(&blob).unwrap().as_slice(), b"api token");
    assert_ne!(enclave.seal(b"api token").unwrap(), blob);

    let bound = enclave.seal_with_aad(b"api token", b"service-a").unwrap();
    assert_eq!(
        enclave
            .unseal_with_aad(&bound, b"service-a")
            .unwrap()
            .as_slice(),
        b"api token"
    );
    assert!(matches!(
        enclave.unseal_with_aad(&bound, b"service-b"),
        Err(Error::UnsealFailed)
    ));
    assert!(matches!(enclave.unseal(&bound), Err(Error::UnsealFailed)));

    let mut altered = blob.clone();
    *altered.last_mut().unwrap() ^= 1;
    assert!(matches!(enclave.unseal(&altered), Err(Error::UnsealFailed)));
    assert!(matches!(
        enclave.unseal(&blob[..blob.len() - 1]),
        Err(Error::UnsealFailed)
    ));
    assert!(matches!(enclave.unseal(b""), Err(Error::UnsealFailed)));

    // Another enclave cannot open it.
    assert!(matches!(
        in_memory().unseal(&blob),
        Err(Error::UnsealFailed)
    ));
    let other = in_memory();
    other.seal(b"something").unwrap();
    assert!(matches!(other.unseal(&blob), Err(Error::UnsealFailed)));
}

#[test]
fn keys_and_sealed_data_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let open = || Config::new().store_dir(dir.path()).software().unwrap();

    let first = open();
    let key = first.signing_key("release").unwrap();
    let signature = key.sign(b"message").unwrap();
    let inbox = first.kem_key("inbox").unwrap();
    let (ciphertext, sent) = inbox.public_key().encapsulate().unwrap();
    let blob = first.seal(b"api token").unwrap();
    drop((first, key, inbox));

    let second = open();
    let key = second.signing_key("release").unwrap();
    key.public_key().verify(b"message", &signature).unwrap();
    let inbox = second.kem_key("inbox").unwrap();
    assert_eq!(
        inbox.decapsulate(&ciphertext).unwrap().as_bytes(),
        sent.as_bytes()
    );
    assert_eq!(second.unseal(&blob).unwrap().as_slice(), b"api token");
}

#[test]
fn concurrent_first_use_agrees_on_one_key() {
    let dir = tempfile::tempdir().unwrap();
    let publics: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    let enclave = Config::new().store_dir(dir.path()).software().unwrap();
                    let key = enclave.signing_key("release").unwrap();
                    (key.public_key(), enclave.seal(b"x").unwrap())
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let enclave = Config::new().store_dir(dir.path()).software().unwrap();
    for (public, blob) in &publics {
        assert_eq!(public, &publics[0].0);
        assert_eq!(enclave.unseal(blob).unwrap().as_slice(), b"x");
    }
}

#[test]
fn reports_what_it_is() {
    let enclave = in_memory();
    let capabilities = enclave.capabilities();
    assert_eq!(capabilities.provider, Provider::Software);
    assert!(capabilities.sealing);
    assert!(!capabilities.user_presence);
    assert!(enclave.compute().is_none());
    assert_eq!(
        enclave.protection_for(SigAlgorithm::MlDsa87),
        Some(Protection::Software)
    );
    assert_eq!(
        enclave.protection_for(KemAlgorithm::HybridX25519MlKem768),
        Some(Protection::Software)
    );
    assert_eq!(
        enclave.protection_for(SigAlgorithm::LegacyP256HardwareOnly),
        None
    );
}

#[test]
fn application_ids_are_checked() {
    for bad in ["", "../other", "My App", "a/b"] {
        assert!(
            matches!(
                Config::new().app_id(bad).software(),
                Err(Error::InvalidInput(_))
            ),
            "{bad:?}"
        );
    }
}
