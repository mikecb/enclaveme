# enclaveme-tpm

**EXPERIMENT. This project is an experiment. It has not been audited or reviewed. Do not use it to protect anything that matters.**

TPM 2.0 backend for [EnclaveMe](https://github.com/mikecb/enclaveme). Most
applications use it through the `enclaveme` crate, whose `detect()` finds the
TPM by itself.

A TPM cannot run ML-DSA or ML-KEM, but it can hold an HMAC key that never
leaves it. Each key's seed is an HMAC under such a key, recomputed by the TPM
at every use, so:

- nothing secret is stored, only a public key and a random nonce per key;
- a key cannot be used without this TPM, but is in process memory while in
  use (`Protection::HardwareSealed`);
- keys cannot be backed up or moved, and clearing the TPM destroys them.

**What this protects against.** A copied or stolen disk, and keys being used
on another machine. **What it does not.** Another process on the same machine:
the TPM-held key is the same for every process that may use the TPM, and the
stored nonce is not a secret, so a process with TPM access that obtains
another application's key record can have the TPM recompute that key. Between
local processes, the only protection is the file permissions on the key store.

Limits of this version:

- Linux only (`/dev/tpmrm0`; the user usually has to be in the `tss` group).
- The owner hierarchy must have no password. A machine that Windows has
  provisioned usually has one, and keys then fail with `AuthRequired`.
- Commands are not encrypted on their way to the TPM, so someone who can read
  the bus of a discrete TPM while a key is used sees its seed.
- Keys are not bound to the boot state (PCRs).
- Tested against the `swtpm` software TPM only, not yet on real hardware.

Pure Rust: no `tpm2-tss` and no C build.
