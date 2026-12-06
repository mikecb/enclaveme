# enclaveme-cvm

**EXPERIMENT. This project is an experiment. It has not been audited or reviewed. Do not use it to protect anything that matters.**

AMD SEV-SNP and Intel TDX confidential VM backend for
[EnclaveMe](https://github.com/mikecb/enclaveme). Most applications use it
through the `enclaveme` crate, whose `detect()` finds the VM by itself.

For a process running inside a confidential VM, it gets the hardware's signed
evidence about the VM with data of the caller's choice bound into it: an
SEV-SNP attestation report with its certificate table, or a TDX quote. It
uses the Linux kernel's report interface (configfs-tsm, Linux 6.7 and later),
which is a few file operations and the same for both vendors.

Limits of this version:

- **Not yet run on real hardware.** Tested against a stand-in for the kernel
  interface only.
- Asking for evidence usually needs root.
- No derived keys yet.
- Azure confidential VMs, which hand out reports through a virtual TPM, are
  not detected.
- Evidence is returned as the hardware gave it; checking it is a verifier's
  job.

Pure Rust, no `unsafe`, no dependencies beyond `enclaveme-core`.
