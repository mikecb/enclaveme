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
| Asking for a security level and getting an attestation back | working |
| Verifying an attestation (`enclaveme-verify`) | SEV-SNP, TDX and Nitro working, each checked against genuine evidence; reports which machine, who launched it, firmware version and later measurements where the hardware says; a policy can name the machine; no firmware-version policy or revocation checks yet |
| Encrypting to an attested enclave's key | working |
| Signing as a person: a post-quantum signature with the security key's own evidence that it asked for the PIN and a touch, checked against the maker's attestation roots (`enclaveme-fido`, `enclaveme-passkey sign` / `verify`) | working; [specified](crates/enclaveme-fido/SPEC.md); the evidence of a person is ECDSA P-256; Linux only; tested against a pretend security key and python-fido2, not a real key |
| Signing as an agent: an AI agent's own ML-DSA signature under a person's mandate, saying which model and prompt it ran with, optionally from a key held in an attested enclave (`enclaveme-fido`, `enclaveme-passkey agent-sign` / `agent-verify`) | working; [specified](crates/enclaveme-fido/SPEC.md); model and prompt are claims, the measured code's where an enclave is required, otherwise the key holder's; the enclave path is tested without hardware evidence only; no revocation |
| SEV-SNP / TDX guests: evidence | written, not yet run on real hardware |
| SEV-SNP derived keys: keys in an SEV-SNP VM kept across restarts, bound to the chip and the VM's measurement | written, not yet run on real hardware |
| Hardware test harness (`hwcheck`, [crates/enclaveme-hwcheck](crates/enclaveme-hwcheck/README.md)): the TPM and SEV-SNP checks of issues 38 and 39, with a workflow that runs the SEV-SNP ones on a Google Cloud Confidential VM | working against a software TPM; not yet run on real hardware |
| Azure confidential VMs, Nitro Enclaves, TPM 2.0 on Windows | not started |
| Quorum keys: signatures that need several independent keys, and encryption that several independent parties must open ([DESIGN.md](DESIGN.md), section 7) | designed only; left for the far future. It replaces the "virtual enclave" (`enclaveme-mpc`), which was removed |
| Everything after v0.1 | not started |

On Linux, `detect()` finds a confidential VM (SEV-SNP or TDX) or a TPM 2.0. It
returns `NoEnclave` everywhere else.

```rust
let attested = enclave
    .at_least(Level::Hardware)?                // fails here if this is not such a place
    .nonce(&challenge)                         // from whoever will check the result
    .run(b"resize/v1", &input, resize)?;
attested.attestation.to_bytes();               // send to whoever needs convincing
```

Whoever needs convincing checks it with `enclaveme-verify`, which works out the
level from the hardware's evidence instead of taking the sender's word:

```rust
let policy = Policy::at_least(Level::Hardware).nonce(&challenge).measurement(&expected);
let verified = verify(&attestation, &policy)?; // fails below the policy
verified.matches(b"resize/v1", &input, &output)?;
```

The same two steps let someone encrypt to an enclave: the enclave attests one
of its keys with `.kem_key("inbox")?`, and the verifier checks it with
`verified.kem_key(algorithm, &public_key)?` before encapsulating to the key.

The crates on crates.io are placeholders that reserve the names.

## Development

```bash
cargo test --workspace --all-features
```

The TPM tests run against [`swtpm`](https://github.com/stefanberger/swtpm)
and are skipped if it is not installed (`apt-get install swtpm`).

## Releases

EnclaveMe is a library, so a release is its source: one archive of the
tagged commit, with signed build provenance. To check that an archive was
produced in this repository, by the release workflow, from that tag:

```sh
gh attestation verify enclaveme-0.1.0.tar.gz \
  --repo mikecb/enclaveme \
  --signer-workflow mikecb/enclaveme/.github/workflows/release.yml \
  --source-ref refs/tags/v0.1.0
```

To release, set the workspace `version` in `Cargo.toml` in a pull request,
then tag the merged commit `v<version>`. The Release workflow publishes only
if the tag matches that version and is on main, CI and the fuzz targets pass
on it, the archive builds on its own, and its provenance verifies. A version
with a hyphen, such as `0.1.0-rc.1`, is published as a pre-release.

A release does not change the notice at the top of this file.

## Licence

Licensed under either of Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
or MIT licence ([LICENSE-MIT](LICENSE-MIT)) at your option.
