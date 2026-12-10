# enclaveme

**EXPERIMENT. This project is an experiment. It has not been audited or reviewed. Do not use it to protect anything that matters.**

Detect and use whatever hardware enclave or TEE is available, with post-quantum defaults.

```rust
let enclave = enclaveme::detect()?;            // best available, or Error::NoEnclave

let key = enclave.signing_key("release")?;     // ML-DSA-87; created if absent
let signature = key.sign(b"message")?;
key.public_key().verify(b"message", &signature)?;
println!("{:?}", key.protection());            // how the private key is protected

let inbox = enclave.kem_key("inbox")?;         // P-384 + ML-KEM-1024 hybrid
let (ciphertext, sent) = inbox.public_key().encapsulate()?;
let received = inbox.decapsulate(&ciphertext)?;

let blob = enclave.seal(b"api token")?;        // only this enclave can open it
let plain = enclave.unseal(&blob)?;
```

On Linux, `detect()` finds a confidential VM (SEV-SNP or TDX) or a TPM 2.0; it
returns `NoEnclave` everywhere else for now. In an SEV-SNP VM, keys are derived
from the hardware's key for the VM and kept across restarts; in a TDX VM they
last as long as the process. The `software` cargo feature adds a backend with no hardware
protection, for development and tests. It is never chosen automatically:

```rust
let enclave = enclaveme::detect().or_else(|_| enclaveme::software())?;
```

Part of [EnclaveMe](https://github.com/mikecb/enclaveme); see the project's
DESIGN.md for what is planned.
