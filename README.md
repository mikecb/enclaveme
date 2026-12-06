# EnclaveMe

**EXPERIMENT. This project is an experiment. It has not been audited or reviewed. Do not use it to protect anything that matters.**

A cross-platform Rust library that finds whatever hardware enclave or TEE is
available and puts your keys and code in it, with post-quantum defaults.

```rust
let enclave = enclaveme::detect()?;            // best available, or Error::NoEnclave

let key = enclave.signing_key("release")?;     // ML-DSA-87; created if absent
let signature = key.sign(b"message")?;
key.public_key().verify(b"message", &signature)?;

let blob = enclave.seal(b"api token")?;        // only this enclave can open it
```

## Status

Early development towards v0.1. See [USE_CASES.md](USE_CASES.md) for what it is
meant to make possible and [DESIGN.md](DESIGN.md) for the whole plan.

| Piece | State |
| --- | --- |
| Core types, simple API, key store | working |
| Software backend (opt-in, no hardware protection) | working |
| ML-DSA-87/65, ML-KEM-1024/768 | working |
| Hybrid KEMs: ML-KEM-1024 + P-384 (default), ML-KEM-768 + P-256, ML-KEM-768 + X25519 | working |
| TPM 2.0 on Linux | working, tested against a software TPM only |
| TPM 2.0 on Windows, SEV-SNP / TDX guests, Nitro Enclaves | not started |
| Everything after v0.1 | not started |

`detect()` finds a TPM 2.0 on Linux and returns `NoEnclave` everywhere else.
The crates on crates.io are placeholders that reserve the names.

## Development

```bash
cargo test --workspace --all-features
```

The TPM tests run against [`swtpm`](https://github.com/stefanberger/swtpm)
and are skipped if it is not installed (`apt-get install swtpm`).

## Licence

Licensed under either of Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
or MIT licence ([LICENSE-MIT](LICENSE-MIT)) at your option.
