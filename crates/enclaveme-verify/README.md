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

A verifier that must not see the data checks digests instead, with
`verified.matches_digests(label, &input_digest, &output_digest)`. A digest
hides only what cannot be guessed, so whoever supplies a short or predictable
input should add a random salt.

To encrypt to an enclave, have it attest one of its keys (`Place::kem_key` in
the `enclaveme` crate) and check that instead:

```rust
let verified = verify(&attestation, &policy)?;
verified.kem_key(algorithm, &public_key)?;       // the key is held in that place
let (ciphertext, secret) = EncapsulationKey::new(algorithm, public_key).encapsulate()?;
```

What is checked: the evidence is signed by the hardware through a certificate
chain ending at the maker's root (built in); it is about this attestation's
label, input, output and nonce; the nonce and the code's measurement are what
the policy expects; and the level on each axis (confidentiality, integrity) is
at least the policy's minimum. SEV-SNP and TDX show the Hardware level; a Nitro
enclave, which its operator's hypervisor protects, shows the Operator level. A
place launched with debugging enabled counts as no protection at all.

Hardware signs more about a place than its code. `Verified` reports what
was found, for the caller to judge. A policy can ask for the machine
(`Policy::machine`) and looks at none of the rest.

| | SEV-SNP | TDX | Nitro |
|---|---|---|---|
| `machine()` | chip id, unless the host hid it | not given | PCR4: the parent instance's id |
| `launcher()` | digest of the key that signed the launch (ID key) | the owner the host named (MROWNER) | PCR3: the parent instance's IAM role |
| `configuration()` | HOST_DATA | MRCONFIGID | not given |
| `firmware()` | REPORTED_TCB | TEE_TCB_SVN | not given |
| `later_measurements()` | none | RTMR0 to RTMR3 | none |

```rust
let verified = verify(&attestation, &policy)?;
if verified.machine() != Some(&our_chip[..]) {
    // genuine, the right code, and somebody else's machine
}
```

A field the hardware left all zero is reported as not given. On TDX the
launcher is whatever the host named, so it is worth what the measured code
makes of it. The firmware version is in the hardware's own form: each byte is
the version of one component and newer is higher.

Limits of this version:

- **AMD SEV-SNP, Intel TDX and AWS Nitro Enclaves only.**
- No firmware-version (TCB) policy and no certificate revocation checks, so
  evidence from a platform with out-of-date firmware is accepted. The version
  is reported (`Verified::firmware`) for the caller to judge.
- The measurement is the one taken when the place was started: the SEV-SNP
  launch measurement, TDX's MRTD, a Nitro enclave's image (PCR0). For a VM,
  depending on how it boots, that may cover only its firmware. Later
  measurements (TDX's RTMRs) are reported (`Verified::later_measurements`)
  and not checked.
- A TDX quote does not say which machine it came from in a form this version
  reads.
- SEV-SNP evidence must come with the certificate of the key that signed it,
  which hosts normally supply. Nothing is fetched from the network. TDX and
  Nitro evidence carries its certificates itself.
- Certificates are checked at the time of verifying, and a Nitro enclave's
  lasts about three hours. To check older evidence, give the policy the time it
  was made (`Policy::at_time`).

Built in: AMD's root and intermediate certificates for Milan, Genoa and Turin,
as served by AMD's key distribution service; Intel's root certificate for
platform keys, as served by Intel; and AWS's root certificate for Nitro
Enclaves, as published by AWS. A TDX quote is accepted only if Intel's own
quoting enclave vouches for it and Intel's own TDX module made the report.
