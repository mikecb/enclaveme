# enclaveme-verify

**EXPERIMENT. This project is an experiment. It has not been audited or reviewed. Do not use it to protect anything that matters.**

Attestation verification for [EnclaveMe](https://github.com/mikecb/enclaveme).

The side that ran a computation cannot be trusted to say how well protected it
was. This crate is for the other side: it checks the hardware's evidence in an
attestation and works out the level of the place it came from.

```rust
use enclaveme_core::{Attestation, Level};
use enclaveme_verify::{Policy, verify};

let attestation = Attestation::from_bytes(&bytes)?;
let policy = Policy::at_least(Level::Hardware)
    .nonce(&challenge)          // the one we sent
    .measurement(&expected);    // the code we expect

let verified = verify(&attestation, &policy)?;   // fails below the policy
verified.matches(b"resize/v1", &input, &output)?;
```

What is checked: the evidence is signed by the hardware through a certificate
chain ending at the maker's root (built in); it is about this attestation's
label, input, output and nonce; the nonce and the code's measurement are what
the policy expects; and the level on each axis (confidentiality, integrity) is
at least the policy's minimum. A place launched with debugging enabled counts
as no protection at all.

Limits of this version:

- **AMD SEV-SNP and Intel TDX only.** Nitro evidence is refused as unsupported.
- No firmware-version (TCB) policy and no certificate revocation checks, so
  evidence from a platform with out-of-date firmware is accepted.
- The measurement is the one taken when the VM was started (for TDX, MRTD).
  Depending on how the VM boots, that may cover only its firmware. Later
  measurements (TDX's RTMRs) are not checked.
- SEV-SNP evidence must come with the certificate of the key that signed it,
  which hosts normally supply. Nothing is fetched from the network. A TDX quote
  carries its certificates itself.

Built in: AMD's root and intermediate certificates for Milan, Genoa and Turin,
as served by AMD's key distribution service, and Intel's root certificate for
platform keys, as served by Intel. A TDX quote is accepted only if Intel's own
quoting enclave vouches for it and Intel's own TDX module made the report.
