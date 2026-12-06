# enclaveme-core

**EXPERIMENT. This project is an experiment. It has not been audited or reviewed. Do not use it to protect anything that matters.**

Core traits, algorithm and error types for EnclaveMe, the stored-key and
sealed-blob formats, and (behind the default `soft` feature) pure-Rust
ML-DSA, ML-KEM, the hybrid KEMs and sealing built on the RustCrypto crates.

Most users want the [`enclaveme`](https://crates.io/crates/enclaveme) crate
instead; this one is for writing backends.

Part of [EnclaveMe](https://github.com/mikecb/enclaveme); see the project's
DESIGN.md for what is planned.
