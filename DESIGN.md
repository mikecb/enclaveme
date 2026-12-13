# EnclaveMe Design

Status: **draft 38** — derived from the "EnclaveMe Architecture & Post-Quantum
Design Plan" doc, with the decisions made so far recorded in
[Decisions](#14-decisions). Sections marked **OPEN** are undecided; see
[Open questions](#15-open-questions).

**EXPERIMENT. This project is an experiment. Nothing described here has been
audited or reviewed.**

## 1. Summary

`enclaveme` is a cross-platform Rust library that detects whatever hardware
enclave or TEE is available (cloud confidential VMs, Linux, Windows, macOS)
and exposes it through one API. The guiding goal is that **using an enclave
should be as simple as possible**: one call to find it, one call to get a key,
and the library handles storage, algorithm choice and platform differences.

It covers three things:

- **Key operations** — hardware-bound key generation, signing, key agreement
  and sealing.
- **Confidential compute** — detecting that code is running inside a TEE,
  producing attestation evidence, and (host side) building, launching and
  talking to enclaves.
- **Quorum keys** — where one machine, person or hardware vendor should
  not be trusted alone: signatures that count only when enough independent
  keys have signed, and encryption that only enough independent parties
  can open (section 7). Designed, not built.

Algorithm defaults are post-quantum (FIPS 203 ML-KEM, FIPS 204 ML-DSA,
256-bit symmetric), targeting CNSA 2.0.

## 2. Goals and non-goals

Goals

- Simplicity first: `enclaveme::detect()?.signing_key("name")?.sign(msg)?`
  works with no further configuration. Everything else is opt-in.
- A small trait surface that is honest about what each backend can and cannot
  do. Capabilities and the protection mode of every key are queryable.
- PQC by default; classical P-256 only as an explicit, named fallback.
- An application can ask for a security level for a computation and get back
  an attestation that the place it ran was at least that good, separately
  for the secrecy of what it held and the integrity of its result (5.9).
- Backends are separate crates behind `cfg`/features, so a macOS build never
  pulls in TPM or SEV dependencies.
- Pure Rust wherever possible: no C libraries in the default dependency tree.
  OS APIs are called directly.
- `enclaveme-core` is `no_std` (+ `alloc`).
- Synchronous public API; no async runtime dependency.
- With no hardware present, `detect()` returns `NoEnclave`. A clearly
  labelled software backend exists behind a feature for dev/CI and is never
  auto-selected.

Non-goals

- Being a TLS stack, a KMS, a key-broker service, or a hosted co-signing
  service.
- Implementing standard cryptographic primitives (ML-KEM, ML-DSA, AEAD,
  hashes, curves). Those come from RustCrypto (6.5).
- Multi-party computation: threshold protocols in which one key is used
  without being assembled. Quorum keys (section 7) combine independent
  keys instead.
- Writing a LibOS, kernel or firmware. Enclave packaging wraps existing tools.
- Attestation *verification* in the main crates. It lives in the separate
  `enclaveme-verify` crate, whose first part follows v0.1 directly (5.9).

### 2.1 Target use cases

[USE_CASES.md](USE_CASES.md) describes nine applications the library is
meant to make possible. They are applications built *on* EnclaveMe, not
things it becomes: the non-goals above still hold (it is not itself a KMS, a
custody service or an identity provider).

Most of them have the same core: **something is protected by several
independent parties, and a party helps only an enclave that proves, by
attestation, that it is running the agreed code, and only when that code's
policy approves the request.** Section 7.10 says which use cases quorum
keys serve and which they do not.

What follows from this (decisions):

- **Ordering.** Every use case needs evidence to be *verified*
  (`enclaveme-verify`), and none is served by the single-machine key API
  alone. The verifier, and its proof on real hardware (issues 37 to 41),
  come before anything is built on top.
- **Policy hook.** A party must be able to run the application's own check
  before taking part: who is asking (their evidence), for what, with what
  authorisation. The library carries the request; the application decides
  (7.5).
- **State that cannot be rolled back.** Attempt counters, spend totals,
  privacy budgets and time delays are worthless if the host can restore an
  old disk image, and SNP, TDX and Nitro offer no monotonic counter. Not
  designed at present (7.8).
- **Signature schemes blockchains accept.** Use cases 3 and 7 need
  signatures a chain verifies, which today means classical schemes
  (Ed25519, Schnorr or ECDSA over secp256k1). Decision: **not for now.**
- **Encrypting to an attested enclave.** Use case 5 has users encrypt to an
  enclave's key after checking its evidence. That is attested computation
  (5.9) applied to a KEM public key, and is small. Decision: it ships with
  the minimal verifier instead of waiting for attested channels.
  *Implemented:* the enclave attests a named key with `.kem_key(name)` on
  the place it asked for; the attestation's label is fixed, its input is
  the key's algorithm and its output is the public key. The verifier
  checks it with `Verified::kem_key` and encapsulates to the key.
- **Identity protocols** (use case 2): blind signatures, OPRFs, anonymous
  credentials, accumulators. Each is its own protocol family, and none has
  a deployable post-quantum form. Decision: out of scope until the rest
  exists; an application can already hold the issuer's and user's keys in
  enclaves and run these protocols itself.
- **Left to the application:** transparency logs, passkey and KYC checks,
  alerts, the policies themselves.

## 3. Prior art

Two open-source projects were reviewed for this draft. What was read, and what
`enclaveme` takes from each:

**Project Oak** (Google, Apache-2.0, mostly Rust). A platform for "enclave
applications" on VM-based TEEs (AMD SEV-SNP and Intel TDX), shipping its own
stage-0 firmware, a minimal restricted kernel, and a containers stack.

- Attestation is split into *evidence* (from the TEE), *endorsements* (vendor
  certs plus binary-transparency statements) and *reference values* (what the
  verifier expects), following RFC 9334 roles. Evidence is layered DICE-style,
  rooted in the hardware report. → `enclaveme-core` uses the same three-way
  split for its types, so `enclaveme-verify` can be added without a break
  (5.6).
- Oak Session runs attestation first, then a Noise handshake, and each
  attesting party signs a token derived from the handshake transcript hash
  with a key that appears in its evidence. → Same binding pattern for the
  attested channel (milestone 8), with a hybrid PQ key exchange in place
  of plain Noise. The pages read did not mention post-quantum crypto.
- Transparent release: signed in-toto endorsements logged in Rekor. → Not in
  scope now; `cargo enclaveme` should emit image measurements in a form that
  could be endorsed this way later.
- Oak supports two TEEs and owns the whole guest stack. `enclaveme` is the
  opposite trade: many TEEs, no guest stack of its own.

**cb-mpc** (Coinbase, MIT, C++17). A threshold-cryptography library:
EC-DKG, ECDSA two-party and multi-party, Schnorr/EdDSA two-party and
multi-party, key refresh, HD derivation, oblivious transfer, zero-knowledge
proofs, TDH2 threshold encryption, and publicly verifiable encryption (PVE)
for share backup with pluggable KEM/HSM callbacks. Up to 64 parties. Audited
by Cure53 (December 2024).

- Its docs recommend protecting stored share blobs with "an HSM, KMS, or
  secure enclave" but leave that to the application.
- Constraints: everything it implements is classical (no ML-KEM/ML-DSA in the
  pages read); it needs a custom-patched static OpenSSL 3.6.4; Linux and macOS
  only; not thread-safe.

Drafts 1 to 36 set out to build a post-quantum counterpart of cb-mpc. That
is withdrawn (7.1): this project implements no threshold protocols.

## 4. Platform support

| Backend crate | Hardware / API | Role | Target release |
|---|---|---|---|
| `enclaveme-tpm` | TPM 2.0 on Linux (`/dev/tpmrm0`) and Windows (TBS); covers Pluton-as-TPM and cloud vTPMs | Key | v0.1 |
| `enclaveme-cvm` | AMD SEV-SNP (`/dev/sev-guest`), Intel TDX (`/dev/tdx_guest`, configfs-tsm), incl. Azure SNP via vTPM | Compute (guest) | v0.1 |
| `enclaveme-nitro` | AWS Nitro Enclaves (NSM, vsock) | Compute (guest), then host | v0.1 guest side |
| `enclaveme-apple` | Apple Secure Enclave on macOS (Apple Silicon, T2) and iOS | Key | v0.2 |
| `enclaveme-nvidia` | NVIDIA GPUs in confidential-computing mode, attached to an SNP/TDX VM | Attached device | v0.2 |
| `enclaveme-win` | Windows CNG Platform Crypto Provider; VBS enclaves | Key, then host | v0.2 key side |
| `enclaveme-android` | Android Keystore (TrustZone TEE or StrongBox) | Key | v0.3 |
| `enclaveme-quorum` | No hardware of its own; combines parties that use any of the above (section 7) | Quorum | Far future |
| `enclaveme-sgx` | Intel SGX via Gramine LibOS | Compute (guest + host) | SDK milestone |
| — | ARM CCA, IBM Secure Execution, TrustZone/OP-TEE as a compute target | — | Not planned |

Azure and Google confidential VMs are not separate backends: they are
SEV-SNP/TDX guests (`enclaveme-cvm`), usually with a vTPM (`enclaveme-tpm`).

**Azure (decision).** On Azure SNP VMs the guest normally cannot use
`/dev/sev-guest` directly; the hardware report is obtained through the vTPM.
Because `enclaveme-tpm` ships in v0.1 anyway and Azure is a large share of
real confidential VMs, the Azure SNP path is in v0.1. Azure TDX (which needs
an extra call to the instance metadata service to turn a report into a quote)
follows in v0.2. In both cases v0.1 *detects* Azure and returns a precise
error rather than a confusing device failure. Exact NV indices and report
layout to be confirmed against Azure documentation during implementation.

The vTPM of an Azure confidential VM is not like other cloud vTPMs. It runs
inside the VM's own encrypted memory, in the paravisor (the layer Microsoft
places at the VM's most privileged level, below the guest OS), and the
hardware report vouches for it. That is why evidence can be trusted when it
comes through this vTPM, and why 5.5 treats it differently from a vTPM run
by the host. It does mean trusting the paravisor, which is part of what the
hardware measures at launch.

### 4.1 Mobile

Decision: **mobile is in scope, with Swift and Kotlin bindings.** iOS arrives
with the Apple backend in v0.2; Android and the bindings are the v0.3
milestone.

Phones fit the key tier well and the compute tier not at all. Platform facts
below are from general knowledge and need confirming before implementation.

| | iOS | Android |
|---|---|---|
| Hardware | Secure Enclave, same as the Mac | Keystore backed by a TrustZone TEE, or StrongBox (a separate secure element) on devices that have one |
| Backend | `enclaveme-apple`, built for the iOS targets | New `enclaveme-android` crate |
| Access from Rust | Same frameworks as macOS; a small Swift shim if CryptoKit-only APIs are needed | Keystore is a Java API: reached through JNI, and the app must hand the library its Java VM at start-up |
| Hardware-held symmetric keys | No (Keychain data protection instead, section 8) | Yes: non-exportable AES and HMAC keys |
| PQC key default | Native Secure Enclave PQC key where the OS has one, else seed in a device-only Keychain item | Seed derived from a Keystore HMAC key, as on TPM (8.1) |
| User-presence gating | Face ID / Touch ID / passcode | Biometric / lock screen |
| Attestation | App Attest (classical signatures) | Key attestation certificate chain (classical signatures) |
| Running our code in a TEE | Not available to third-party apps | Not available to ordinary apps (TrustZone apps need the device maker's signature; protected VMs are limited to some devices and privileged apps) |

Consequences for the design:

- **`ComputeEnclave` is always absent on phones.** `detect()` returns a key
  provider only.
- **Attestation means something different.** Phone attestation proves "this
  key lives in genuine hardware, in this app", not "this code is running in
  an isolated environment". TPMs offer the same kind of statement. This
  argues for a separate `KeyEnclave::attest_key()` and a distinct evidence
  kind rather than overloading `ComputeEnclave::attest()`.
- **Language bindings.** Most mobile apps are written in Swift or Kotlin,
  not Rust. `enclaveme-ffi` exposes the simple API (5.2) through generated
  Swift and Kotlin bindings, packaged as an XCFramework / Swift package and
  an AAR. Decision: the generator is UniFFI (MPL-2.0).
  Only the simple API is bound; traits and builders stay Rust-only at first.
- **Blocking calls.** The sync API is fine, but anything that may show a
  biometric prompt must be called off the main thread; the bindings should
  expose those calls as `async` in Swift and `suspend` in Kotlin.
- **A phone as a party to a quorum** (section 7) signs or answers when its
  owner acts, and is never a listening server. Quorum keys need nothing
  more of it: entries are made offline and carried by the application.
- **Key store location** is the app's private storage (plus Keychain on iOS).
  Keys do not survive an app reinstall or move to a new phone.

### 4.2 NVIDIA GPUs

Decision: **NVIDIA confidential computing is in scope.** Details below come
from NVIDIA's attestation documentation as found by search, and need
confirming against the current SDK version.

A GPU in confidential-computing mode is not an enclave on its own. It is a
device attached to a CPU confidential VM (SEV-SNP or TDX) that extends that
VM's trust boundary: the driver encrypts traffic between the VM and the GPU,
and the GPU can prove its identity and firmware state. So it is neither a
`KeyEnclave` nor a `ComputeEnclave`; it is a third thing, an **attached
device** of a compute enclave.

How it works on the platform:

1. The guest collects GPU evidence (an attestation report bound to a nonce,
   plus a certificate chain) through the NVIDIA driver's management library.
2. A verifier checks it against NVIDIA's reference measurements and
   certificate revocation, either locally or through NVIDIA's remote
   attestation service.
3. The GPU is not usable until the guest explicitly marks it *ready*, which
   it should do only after verification succeeds.

Design:

```rust
if let Some(tee) = enclave.compute() {
    for gpu in tee.devices()? {                 // attached, attestable devices
        let evidence = gpu.attest(&nonce)?;
        // verify (enclaveme-verify, or the caller's verifier), then:
        gpu.set_ready(&verdict)?;
    }
    let all = tee.attest_with_devices(&nonce)?; // CPU + GPU evidence, one nonce
}
```

- `enclaveme-nvidia` detects confidential-mode GPUs, collects evidence and
  sets the ready state. `ComputeEnclave::devices()` is the general hook, so
  other attested devices (TEE-IO / TDISP) can be added later without a new
  concept.
- **Composite evidence.** `attest_with_devices()` binds the same caller data
  into the CPU report and every device report, so a verifier can tell the GPU
  belongs to *this* VM. This is the multiple-attester idea from Oak
  (section 3).
- **Fail closed.** `set_ready()` requires a verification result; there is no
  "mark ready without checking" in the simple API.
- **Verification** belongs in `enclaveme-verify`. Until that exists, callers
  verify with NVIDIA's own tools or remote service; `enclaveme-nvidia` only
  hands them the evidence.
- **Dependency (decision): load the driver's management library directly.**
  It is a C library that ships with NVIDIA's proprietary driver, loaded at
  run time only when this backend is enabled, so there is no build-time C or
  C++ dependency. NVIDIA's own attestation SDK is used as a reference for
  the call sequence, not linked.
- GPU attestation uses classical signatures, so 10.1 applies to it as to all
  other attestation.
- Multi-GPU and switch attestation come after single-GPU support.

## 5. Architecture

### 5.1 Workspace

```
enclaveme/          facade: detect(), simple API, feature-gated backends
enclaveme-core/     no_std traits, algorithm enums, errors, evidence types
enclaveme-tpm/
enclaveme-cvm/
enclaveme-nitro/
enclaveme-apple/    macOS and iOS
enclaveme-win/
enclaveme-nvidia/   GPU as an attached device (4.2)
enclaveme-android/
enclaveme-quorum/   quorum keys (section 7; designed, not built)
enclaveme-fido/     FIDO2 security keys over USB: signing as a person (5.10) or agent (5.11)
enclaveme-ffi/      Swift and Kotlin bindings (4.1)
enclaveme-sgx/      (SDK milestone)
enclaveme-verify/   (later; relying-party side)
enclaveme-agent/    key agent enclave application (5.8)
cargo-enclaveme/    `cargo enclaveme` packaging wrapper
```

### 5.2 Simple API

The facade is the API most users see. Keys are addressed by name, created on
first use, and stored by the library.

```rust
let enclave = enclaveme::detect()?;            // best available, or NoEnclave

let key = enclave.signing_key("release")?;     // ML-DSA-87; created if absent
let sig = key.sign(b"message")?;
let public = key.public_key();                 // a VerifyingKey
public.verify(b"message", &sig)?;
println!("{:?}", key.protection());            // e.g. HardwareSealed

let kem = enclave.kem_key("inbox")?;           // hybrid KEM by default
let (ciphertext, sent) = kem.public_key().encapsulate()?;   // the sender's side
let secret = kem.decapsulate(&ciphertext)?;

let blob = enclave.seal(b"api token")?;        // bytes only this machine can open
let plain = enclave.unseal(&blob)?;

if let Some(tee) = enclave.compute() {         // inside SNP / TDX / Nitro / SGX
    let evidence = tee.attest(&public.digest())?;
}
```

Builders exist for the non-default cases, but nothing requires them:

```rust
let key = enclave
    .build_signing_key("release")
    .algorithm(SigAlgorithm::MlDsa65)
    .require(Protection::HardwareSealed)
    .user_presence(true)
    .open()?;
```

- Opening a name without asking for an algorithm returns the key as it is,
  so a later change of default never orphans an existing key. Asking for an
  algorithm the existing key does not have is an error
  (`AlgorithmMismatch`), never a silent replacement.
- `enclaveme::Config` carries the settings `detect()` defaults: the
  application id, a different store directory, or a caller-supplied store.
- The software backend is behind the `software` cargo feature and is reached
  only by name (`enclaveme::software()`), so a fallback is always visible in
  the caller's code: `detect().or_else(|_| enclaveme::software())`.
- Key names are 1 to 64 characters of `a-z 0-9 . _ -`, starting with a letter
  or digit. Lower case only, so that two names never differ only by case
  (they would be one file on macOS and Windows).

### 5.3 Traits

The plan doc proposes `KeyEnclave` and `ComputeEnclave: KeyEnclave`.
**Decision: the supertrait is dropped**; the two traits are independent.

- TDX has no native sealing key; SNP has derived keys but no key store; a
  Nitro enclave has no persistent storage and no sealing. None of them hold
  non-exportable asymmetric keys. A compute TEE is not "a key enclave plus
  more"; it is an environment whose memory is trusted and that can prove what
  it is.

```rust
/// Something that holds or wraps keys on behalf of the calling process.
pub trait KeyEnclave: Send + Sync {
    fn capabilities(&self) -> KeyCapabilities;
    /// How a new key of this algorithm would be protected; None if it cannot be held.
    fn protection_for(&self, alg: Algorithm) -> Option<Protection>;
    fn generate(&self, name: &KeyName, alg: Algorithm, policy: &KeyPolicy) -> Result<KeyInfo>;
    fn load(&self, name: &KeyName) -> Result<KeyInfo>;
    fn delete(&self, name: &KeyName) -> Result<()>;
    fn sign(&self, name: &KeyName, msg: &[u8]) -> Result<Vec<u8>>;
    fn decapsulate(&self, name: &KeyName, ct: &[u8]) -> Result<SharedSecret>;
    fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>>;
    fn unseal(&self, blob: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
}

/// A TEE this process is running inside.
pub trait ComputeEnclave: Send + Sync {
    fn kind(&self) -> TeeKind;
    /// Evidence binding caller data (e.g. a public key hash) to the measurement.
    fn attest(&self, report_data: &[u8]) -> Result<AttestationEvidence>;
    /// Key derived from the TEE identity, where the hardware supports it.
    fn derive_key(&self, ctx: &[u8]) -> Result<Zeroizing<[u8; 32]>>;
}
```

Inside a compute TEE, key operations come from a generic
`SoftwareKeys<C: ComputeEnclave>` adapter implementing `KeyEnclave` with
in-memory PQC keys (plan doc "Pattern B"); `seal` is available only when
`derive_key` is. The facade hides this: `detect()` returns one `Enclave`
value that always offers the simple API.

### 5.4 Enclave SDK (host side)

Decision: `enclaveme` is a full enclave SDK. A host process can package,
launch and talk to an enclave. Decision: **SGX goes through a LibOS
(Gramine)**, so the program inside is an ordinary Linux binary, not code
written against an ECALL interface.

| Target | What runs inside | Packaged by (wrapped tool) | Launched by | Channel |
|---|---|---|---|---|
| AWS Nitro | Ordinary Linux binary in an EIF image | `nitro-cli build-enclave` | `nitro-cli run-enclave` | vsock |
| Intel SGX | Ordinary Linux binary under Gramine | `gramine-manifest`, `gramine-sgx-sign` | `gramine-sgx` | socket/pipe |
| Windows VBS | Purpose-built enclave DLL | MSVC + Windows SDK signing | `CreateEnclave` / `LoadEnclaveImage` | `CallEnclave` |

The LibOS choice makes Nitro and SGX the same shape: "an unmodified binary
with a byte channel to its host". Inside Gramine, `enclaveme-sgx` implements
`ComputeEnclave` through Gramine's attestation pseudo-files rather than SGX
instructions. VBS is the odd one out: there is no LibOS, the enclave must be
a specially built DLL with a restricted API surface, so it comes last and may
need a narrower contract.

```rust
/// Host side: start an enclave from a packaged image and get a channel to it.
pub trait EnclaveHost {
    type Image;
    fn launch(&self, image: &Self::Image, cfg: &LaunchConfig) -> Result<RunningEnclave>;
}

impl RunningEnclave {
    fn call(&self, request: &[u8]) -> Result<Vec<u8>>;   // vsock, socket or CallEnclave
    fn attest(&self, report_data: &[u8]) -> Result<AttestationEvidence>;
    fn terminate(self) -> Result<()>;
}
```

The enclave side calls `enclaveme::serve(handler)`; the same handler runs on
every target.

**Packaging (decision): `cargo enclaveme`**, a wrapper over the vendor tools
rather than a reimplementation:

```
cargo enclaveme build --target nitro|sgx|vbs   # image + measurement file
cargo enclaveme run   --target ...             # launch locally for development
cargo enclaveme measure                        # print expected measurements
```

It checks that the vendor tools are installed and says how to get them. Order
of work (decision): Nitro parent side, then VBS, then SGX. This milestone is
the largest and riskiest part of the project and is sequenced after the guest
and key work so the core traits are proven first.

### 5.5 Detection

`enclaveme::detect()` probes in a fixed order and never silently falls back
to software.

1. Compute TEE: CPUID leaves, `/dev/sev-guest`, `/dev/tdx_guest`,
   configfs-tsm, `/dev/nsm`, Gramine pseudo-files, Azure markers.
2. Key enclave: TPM device, Secure Enclave availability, CNG platform
   provider.

*Implemented so far (Linux):* a confidential VM is recognised by its guest
device (`/dev/sev-guest`, `/dev/tdx_guest`); otherwise the TPM is tried.
Azure markers, Nitro and `detect_all()` are not built yet.

**Keys inside a confidential VM (decision).** There, `detect()`
uses keys in the VM's memory (TeeMemory). A vTPM run by the host is
deliberately not used: the host would see every seed, lowering the keys
below the protection the VM itself gives. That is the usual arrangement on
clouds other than Azure. Persistent keys there need a root the host cannot
see: SNP's measurement-bound derived key, or key release against
attestation (2.1). Where there is none, as in TDX, keys are not stored and
last as long as the process.

**Keys derived in an SEV-SNP VM (decision).** Where the VM can get a
derived key from the secure processor, `detect()` derives every key from
it and keeps the records in the store, so keys outlast the process
(`TeeDerivedEnclave`; `Config::tee` builds one over any TEE that derives
keys). It works as the TPM backend does (8.1), with the VM's derived key in
place of the TPM's HMAC key:

- **Nothing secret is stored.** A key's seed is derived at every use from
  the VM's key, a random nonce made with the key, and the key's context.
  The record holds the nonce and a check value beside the public key, so
  a record opened by the wrong VM fails with `UnsealFailed` instead of
  giving another key. `seal()` uses one more derived seed, as on a TPM.
- **What the hardware mixes in.** The chip's own key (VCEK), the launch
  measurement, the guest policy, and the VM's privilege level (VMPL).
  Not the firmware version, the image or family ids or the guest SVN.
  So the same code launched the same way on the same machine gets the
  same keys after a restart; other code, a changed policy or another
  machine get others, and the host never sees them.
- **Bound to the exact measurement.** There is no signer to bind to
  without an ID block, so an upgrade of the VM's code loses its keys.
  Binding to an ID-block family id, which
  would survive upgrades, is a later option.
- **To be confirmed on real hardware:** that a firmware (TCB) update
  leaves the derived key unchanged, given that the VCEK depends on the
  TCB version. If it does not, keys are lost at an update.
- **Falls back, visibly.** Where no key can be derived (no permission on
  `/dev/sev-guest`, which usually needs root, or a host that withholds the
  chip key), `detect()` uses keys in memory as before, and the enclave
  reports itself as not persistent.
- **One `unsafe` block.** The derived key is one ioctl on
  `/dev/sev-guest`, the only call in `enclaveme-cvm` that is not a file
  operation. It is written there with `libc`, not taken from the `sev`
  crate (6.5), whose required `dirs` dependency brings in an MPL-2.0
  crate.

**Azure is the exception (decision).** In an Azure confidential VM the vTPM
runs inside the VM's protected memory (section 4), out of the host's reach.
There it may be used: for evidence in v0.1, and as a root for persistent
keys once Azure detection exists and the details are confirmed against
Azure's documentation (how the vTPM's own state is protected at rest, and
how the hardware report binds it). A vTPM is trusted for keys only where
the hardware's evidence vouches for it; one that merely exists is not.

A process can have both (a confidential VM with a vTPM); the returned
`Enclave` holds `compute: Option<_>` and a key provider, and
`enclaveme::detect_all()` exposes everything found for callers who want to
choose.

### 5.6 Attestation evidence

Following the RFC 9334 split (see section 3):

- `AttestationEvidence { kind, raw, collateral }` — the raw hardware
  report/quote plus any certificate chain the platform hands over. Produced
  by the attesting side in v0.1.
- `Endorsements` and `ReferenceValues` — types reserved in `enclaveme-core`,
  consumed by `enclaveme-verify` later.

Normalized claims are produced by the verifier, not the attester: the
measurement and the debug flag, which a policy judges, and what else the
hardware says about the place, which the verifier reports for the caller
to judge.

Decision: **the verifier reports what else the evidence says, under one
set of names.** Which machine the place is on (SEV-SNP's chip id; a Nitro
enclave's parent instance, PCR4), who launched it (SEV-SNP's ID key
digest; TDX's MROWNER; Nitro's IAM role, PCR3), the configuration the host
gave the launch (SEV-SNP's HOST_DATA; TDX's MRCONFIGID), the firmware
version (SEV-SNP's REPORTED_TCB; TDX's TEE_TCB_SVN) and measurements taken
after the start (TDX's RTMRs). Each is the hardware's own bytes, and a
field the hardware left all zero is reported as not given. The names are
by meaning, like the measurement's, so that a check written for one kind
of hardware reads the same for another. The meanings differ in strength
and the documentation says how: SEV-SNP's hardware checked a signature by
the launcher's key, AWS vouches for a Nitro enclave's parent, and a TDX
host names any owner it likes.

Decision: **a policy can name the machine, and nothing else of these
yet.** Naming the machine lets a policy say "this enclave" without a key
that changes at every restart, and it is an exact match with no judgement
in it. The
others wait for what they need to be done properly. A firmware version
is only worth requiring against the maker's list of which versions are
still good; later measurements need a way to say what a boot should
have measured; and the launcher and the configuration mean what the
measured code makes of them, so the application's own check (7.5) is the
place for them until a use shows otherwise.

Evidence comes in three kinds, kept distinct in the types:

- **Environment evidence** — `ComputeEnclave::attest()`: this code runs in an
  isolated environment with this measurement.
- **Device evidence** — an attached device such as a GPU (4.2); combined with
  environment evidence into composite evidence.
- **Key attestation** — `KeyEnclave::attest_key()`: this key lives in genuine
  hardware (TPM certify, Android key attestation, iOS App Attest). It says
  nothing about the code using the key (4.1).

### 5.7 Key store

Decision: **library-managed**. Callers name keys; they never handle blobs
unless they ask to.

- Default location per OS: `$XDG_DATA_HOME/enclaveme` (Linux),
  `~/Library/Application Support/enclaveme` (macOS),
  `%LOCALAPPDATA%\enclaveme` (Windows), namespaced by an application id.
- One file per key (`key-<name>.bin`) containing the sealed private key (or
  the hardware key reference, for hardware-native keys), the public key, the
  algorithm and the protection mode. Owner-only permissions. A record is
  created whole or not at all, and creating a name that exists fails, so two
  processes that first use a name at the same moment end up with one key.
- Where the platform has a better native home (macOS Keychain for Secure
  Enclave key references), the backend uses it behind the same interface.
- Environments with no persistent disk (Nitro Enclaves) get an in-memory
  store by default; keys there are per-boot unless the caller plugs in a
  store.
- A `KeyStore` trait (`get`, `create`, `replace`, `delete`, `list`) allows replacing all
  of this (database, object storage); it is the escape hatch, not the normal
  path.

### 5.8 Key agent: a compute enclave as key hardware

Whenever the hardware on a machine cannot hold a given key natively, that
key ends up HardwareSealed: protected at rest, but in the application's
memory while in use (6.3). Today that is every ML-KEM and ML-DSA key on most
machines, but it is not only PQC: it is also any classical key the local
hardware does not implement (P-384 or Ed448 on P-256-only hardware, X25519
almost everywhere), symmetric and sealing keys on platforms without
hardware-held symmetric keys, and every key on a machine with no key
hardware at all. Where the machine can run a general-purpose enclave, there
is a better place for all of them. The **key agent** is a small enclave
application, shipped by this project, that holds keys of **any supported
algorithm** and performs the operations inside the enclave. The application
talks to it over a local channel and never sees a private key. Keys held
this way are TeeMemory instead of HardwareSealed. Decision: adopted, with
the ladder below.

**Layering.** For each key, `detect()` ranks the available providers by the
protection they can give *that key's algorithm*, and picks the highest:

1. HardwareNative, where the hardware implements the algorithm (P-256 on
   most key hardware today; PQC on a current Secure Enclave or a v1.85 TPM)
2. **Key agent in a compute enclave** (TeeMemory), for any algorithm
3. HardwareSealed (TPM HMAC-derived seed, Keychain, Keystore)
4. Software (opt-in only)

The choice is per key, not per machine: on a host with a TPM and an agent, a
P-256 key can stay in the TPM while ML-DSA, P-384 and sealing keys go to the
agent. The two halves of a hybrid KEM key are placed independently by the
same rule. A caller can also pin all of an application's keys to the agent,
so they share one policy and one audit log.

Where the application itself already runs inside a confidential VM (SNP,
TDX), level 3 needs no agent: the `SoftwareKeys` adapter (5.3) already gives
TeeMemory. The agent is for hosts that can *launch* an enclave: an EC2
instance with Nitro Enclaves enabled, or a machine with SGX.

**Components.**

- `enclaveme-agent` — the enclave application. It implements the `KeyEnclave`
  operations (generate, sign, key agreement, decapsulate, seal) for every
  algorithm in 6.2, classical and post-quantum, and nothing else: no key
  export, no general computation. Built with this project's own SDK (5.4),
  which makes it the first real user of `EnclaveHost` and `serve()`.
- `AgentKeys` — the host-side backend. It implements `KeyEnclave` by calling
  the agent over vsock (Nitro) or a local socket (SGX under Gramine). The
  simple API (5.2) is unchanged; only `protection()` differs.

**How use is encouraged.** The aim is that choosing the agent costs one
command and no code:

- **`detect()` discovers; it never launches (decision).** `detect()` looks
  for a running agent and uses it. It does not start one. Starting an
  enclave reserves dedicated CPUs and memory for the whole host, usually
  needs rights an application does not have, and would race when several
  processes call `detect()` at once. None of that belongs behind a call
  that is supposed to look and report.
- **A found agent is verified before it is trusted (decision).** The
  agent's address proves nothing: any local process could be listening
  there first. `detect()` asks whatever answers for attestation evidence
  that binds the key the channel is set up with, checks it with
  `enclaveme-verify` against the measurement (or signer) of the installed
  agent image, and only then uses it. A listener that is not the agent
  cannot produce that evidence, and the application gets the next level
  down and a warning, not a channel to an impostor. The reference
  measurement comes from the installed image's signed measurement list, or
  from the application's configuration.
- **Launching is explicit.** The operator starts the agent once per host:
  `cargo enclaveme agent start`, or the service unit that
  `cargo enclaveme agent install` sets up. It is a deliberate act by
  someone with the rights to do it, it is logged, and the agent's size is
  fixed and small.
- **The library says what to do.** Where the machine could host an agent
  and none is running, or something is missing, `detect()` falls back to
  the next level and says why once, with the exact command that would fix
  it. `enclaveme::advice()` returns the same information for programs to
  show. Applications need no changes.
- **One command to install.** `cargo enclaveme agent install` fetches the
  published image, checks its measurement, and installs the service unit.
- **Prebuilt and measurable.** Agent images are published prebuilt, built
  reproducibly, with their measurements listed, so nobody has to build an
  enclave to use one and anyone can check what is running.
- **Enforceable.** `.require(Protection::TeeMemory)` or a minimum-protection
  setting turns the preference into a requirement, so a deployment fails
  loudly instead of quietly dropping a level.
- **Migration.** Existing HardwareSealed keys can be moved into the agent
  with one command; keys never need regenerating to move up a level.
- **Visible.** `protection()` and the ladder above are in the documentation
  and in `cargo enclaveme status`, so the difference is easy to see.

**Keeping keys across restarts** is the hard part, and differs per target:

| Target | Root of the agent's stored keys | Notes |
|---|---|---|
| SGX | SGX sealing key (symmetric, bound to the CPU and the enclave identity) | Sealed blobs live on the host's disk; 128-bit keys |
| SEV-SNP (inside a CVM) | SNP derived key, bound to the measurement | Via `TeeDerivedEnclave`, no agent (5.5) |
| Nitro | **None built in**: no persistent storage and no sealing key | See below |

Decision for Nitro: **per-boot keys at first**, which is enough for
transport keys and not for long-lived identities, and the library says so
when a named key is requested there. Two later milestones add persistence:

- **Cloud key release.** The agent's root key is released by the cloud's
  key service only to an enclave whose attestation matches a policy. On AWS
  this is KMS with an attestation-conditioned key policy, the standard Nitro
  pattern. The equivalents elsewhere are understood to be Azure Key Vault /
  Managed HSM secure key release and Google Cloud KMS with attestation-based
  access; these also give Intel TDX VMs, which have no sealing key of their
  own, a way to persist keys. Each ties the deployment to that cloud's key
  service and access set-up, and each is to be confirmed against current
  provider documentation.
- **Quorum release.** The agent's root key is sealed to a quorum whose
  rule is the agent's own evidence (7.5), which removes the dependence on
  one cloud's key service.

**Binding and upgrades.** Sealing to the exact measurement means an agent
upgrade loses every key; sealing to the *signer* of the image survives
upgrades but lets whoever holds the signing key produce an agent that can
open the keys on that host. Decision: **signer-bound by default, with
exact-measurement binding as an option** for those who prefer to migrate
explicitly. Published images are signed by the project, and a user can
re-sign an image with their own key so that only they can issue an agent
able to open their keys.

**What the agent does not solve.**

- **Misuse while compromised.** An attacker who controls the host cannot
  take the key, but can ask the agent to use it for as long as they are
  there. This is the same limit a TPM or HSM has. The agent can narrow it
  with per-caller authorisation, rate limits, operation policies and an
  append-only log kept inside the enclave.
- **Session secrets.** A decapsulated shared secret is returned to the
  application, which needs it. The agent protects the long-term key, not
  what is derived from it.
- **The enclave's own weaknesses.** Side channels and vendor attestation
  keys are out of scope (section 10). Attestation is classical (10.1).

**Key attestation.** The agent binds each public key into its attestation
evidence (the plan doc's Pattern B), so a remote party can check that a
given public key, of any algorithm, belongs to a key held by a specific agent
version inside a genuine enclave. This is the strongest form of
`attest_key()` (5.6) the project can offer, and needs `enclaveme-verify` on
the checking side.

**Later.** On SEV-SNP, a service module running at a more privileged level
inside the VM (SVSM) could hold keys out of reach of the guest OS, giving an
agent-like split within a confidential VM. Launching a separate SEV VM from
a bare-metal host purely as a key agent is possible but not proposed.

**Schedule.** The agent depends on the SDK milestone and ships with it as
its first application: Nitro first, then SGX. Cloud key release follows as
its own milestone (section 13).

### 5.9 Attested computation: asking for a security level

Requirement: **an application can call for a security level for some
computation, and receive an attestation that the place where it was computed
was at least as good as that level.** Section 6.3 does this for keys
(`require(Protection::..)`); this section does it for computation.

**One ladder, two axes.** A `Level` names whose protection a place relies
on (decision: three levels, in this order):

| Level | Protected from | Who signs the evidence | Platforms |
|---|---|---|---|
| **Hardware** | The host OS, the hypervisor and the machine's operator: the CPU encrypts and access-controls memory | The CPU maker's key chain | SEV-SNP, TDX, SGX |
| **Operator** | Everything else on the machine, but not the operator's own hypervisor | The operator's hypervisor | Nitro Enclaves (AWS), VBS enclaves (Windows hypervisor) |
| **None** | Nothing | Nobody; there is nothing to prove | An ordinary process |

The ladder is applied twice, because two different things can be asked of
the place where something was computed (decision):

- **Confidentiality: where the secrets were held.** Who could have read the
  inputs, keys and intermediate data while they were there.
- **Integrity: the result presented.** Who vouches that this output came
  from the stated code and input, and was not altered or made up.

On the platforms in scope today the two move together: SNP, TDX and SGX give
Hardware on both; Nitro and VBS give Operator on both. That is why one
number looked sufficient. They come apart in cases that matter:

| Case | Confidentiality | Integrity |
|---|---|---|
| A result signed by a TPM-held key, from an ordinary process | None for the data (the *key* is HardwareNative, 6.3) | None: the key being in hardware says nothing about the code that used it |
| A confidential VM whose GPU is attested but not in confidential mode | None for what went to the GPU | Hardware, if the GPU's firmware state is attested |
| Encrypted memory without integrity protection (SEV before SNP) | Hardware | None: the host can alter or replay memory |
| Measured boot with a TPM quote, no memory encryption (not offered in v0.1) | None | At best what the TPM vouches for: what booted, not what happened after |
| An application that only needs a correct, attributable result (a public computation) | Not needed | Whatever it asks for |

So an application asks for each axis on its own terms, and a verified
attestation reports each separately. Asking for "at least Hardware" with no
axis named means both.

Rules that go with it (decisions):

- **Weakest link, per axis.** A computation's level on each axis is the
  lowest level of anything it touched. A confidential VM using a GPU that is
  not attested is not Hardware on either axis (4.2).
- **Debug is None.** An enclave or VM launched with debugging enabled counts
  as None on both axes, whatever the hardware.
- **Stale firmware is the verifier's call.** Evidence showing out-of-date or
  revoked platform firmware fails verification by default; a policy may
  accept it explicitly.
- **The level says where, not what.** It describes the place. *What code
  ran* is the measurement in the same evidence, checked against reference
  values (signer-bound by default, exact measurement optional, as for the
  key agent in 5.8). An attestation always carries both.
- **Keys keep their own ladder.** How a key is held is `Protection` (6.3),
  which has rungs a place for computation cannot have (HardwareNative,
  Threshold). A request can constrain both: the key that signs a result and
  the place that computed it.

**What an attestation of a computation contains.**

```rust
pub struct Attestation {
    pub evidence: Option<AttestationEvidence>, // 5.6: hardware report + collateral; None from an ordinary process
    pub label: Vec<u8>,                  // which computation, chosen by the application
    pub input_digest: [u8; 64],          // SHA-512
    pub output_digest: [u8; 64],
    pub nonce: Vec<u8>,                  // from whoever will check it, for freshness
}
```

The hardware report's caller-data field (64 bytes on SNP and TDX) is set to
`SHA-512("enclaveme/v1/computation" || label || input_digest ||
output_digest || nonce)`, each field prefixed with its length as 8 bytes,
big-endian. So the evidence says:
*code with this measurement, in a place of this kind, vouches that this
output came from this label and input, after this nonce was issued.*

**The levels are derived, never claimed.** The side that ran the computation
cannot be trusted to state its own levels. There is deliberately no level
field in `Attestation`. The checking side computes them from the evidence:

```rust
// enclaveme-verify
let verified = enclaveme_verify::verify(&attestation, &policy)?;   // fails below the policy's minimums
verified.confidentiality(); // each from the signature chain and flags in the evidence
verified.integrity();
verified.measurement();
verified.matches(label, &input, &output)?;                 // for someone who holds the data
verified.matches_digests(label, &input_digest, &output_digest)?; // for someone who must not
```

`Policy` carries the minimum level on each axis, the accepted measurements
or signers, and the expected nonce.

**Checking without seeing the data (decision).** In a clean room or private
inference, whoever checks the attestation often must not see the inputs. An
attestation carries digests, never data, and both ways of checking are
first-class: `matches` for a party that holds the input and output, and
`matches_digests` for one that holds only digests it was given by someone
entitled to compute them. Three things follow for applications:

- **A digest hides only what cannot be guessed.** Anyone who sees the
  attestation can test guesses against `input_digest`. Where an input is
  short or predictable, the party supplying it adds a random salt and the
  digest is taken over both: a commitment. The salt stays with whoever is
  allowed to open it.
- **Several suppliers, one computation.** The input the enclave attests to
  can itself be the list of each supplier's commitment. Each supplier
  checks that its own commitment is in the list and learns nothing about
  the others' data.
- **The nonce is for freshness only.** It shows the attestation was made
  after the checker asked. It commits to nothing about the input, and is
  not a substitute for the above.

The library provides the two checks; the commitment layout is the
application's, because only it knows who may see what.

**Asking for a level.** Two situations, one result type:

```rust
// (a) The application is already running inside the TEE (confidential VM,
//     Nitro enclave, Gramine). The computation runs in place.
let attested = enclave
    .at_least(Level::Hardware)?                     // both axes; fails fast: LevelUnavailable
    .nonce(&challenge)
    .run(b"resize/v1", &input, |input| resize(input))?;

// Or each axis on its own terms:
let place = enclave.confidentiality(Level::Hardware)?.integrity(Level::Operator)?;

attested.output;        // what the closure returned
attested.attestation;   // send this to whoever needs convincing

// (b) The application is outside. The SDK (5.4) finds or launches an
//     enclave of at least that level, sends the input, and returns the same
//     type. The host checks the attestation before returning the output.
let attested = host
    .at_least(Level::Operator)?
    .call(b"resize/v1", &input)?;
```

- These fail with `LevelUnavailable { axis, required, available }` before
  anything runs, the same shape as `ProtectionUnavailable` for keys. The
  local check uses what `detect()` found; it is a convenience, not the
  proof.
- Asking for `None` (or not asking) always succeeds and returns an
  attestation with no hardware evidence, so application code has one path
  on a laptop and in production; the level tells the two apart.
- In (a) the proof is only as good as the check done by whoever receives the
  attestation. In (b) the host is that checker.

*Implemented:* form (a) in the facade (`at_least`, `confidentiality`,
`integrity`, `nonce`, `run`), `Attestation` with a byte encoding for
sending, SEV-SNP and TDX evidence through `enclaveme-cvm`, and
`enclaveme-verify` for SEV-SNP, TDX and Nitro. For SEV-SNP: the report's
signature and the chain to AMD's root (Milan, Genoa, Turin; chip and
provider keys). For TDX (quote format 4): the chain from Intel's root to
the platform's key, that key's signature on the quoting enclave's report,
that the enclave is Intel's own (by the key Intel signs it with) and not
debugged, its vouching for the attestation key, that key's signature on
the quote, and that the TDX module is Intel's. For Nitro: the document's
signature by the enclave's key and the chain from that key to AWS's root;
the 64 bytes that tie evidence to an attestation travel in the document's
`user_data` field, the measurement is the enclave image (PCR0), and an
enclave in debug mode (all-zero measurements) counts as None. For all
three: the binding to the attestation, nonce, measurement and levels. A
policy accepts no code until it is given a measurement or told to accept
any. The verifier also reports which machine, who launched the place,
its launch configuration, its firmware version and its later
measurements, where the hardware says. *Not yet:* producing Nitro
evidence (`enclaveme-nitro`), a policy on the firmware version (TCB) or
on measurements taken after launch (TDX's RTMRs), revocation checks,
which machine a TDX quote is from, signer-bound reference values, form
(b).

**Schedule (decision).** Form (a) needs only the guest crates, so it ships
in v0.1 with `enclaveme-cvm` and `enclaveme-nitro`. Form (b) needs the SDK
milestone. The requirement is not met until someone can *check* a level, so
a minimal `enclaveme-verify` (signature chains and level derivation for SNP,
TDX and Nitro; no GPU, no attested channels) follows v0.1 directly instead
of waiting for the full verification milestone (section 13).

### 5.10 Signing as a person

A signature says a key signed; it does not say a person did. An agent or a
program that has the key signs just as well. A security key can say more:
its own signature covers flags saying it asked for its PIN and a touch, and
got them. Decision: **a signature format that carries that, and is
post-quantum** (`enclaveme-fido`'s `person` module and
[specification](crates/enclaveme-fido/SPEC.md); `enclaveme-passkey sign` and
`verify`). Commits, releases and approvals
are uses of it, told apart by a context string.

- **Two signatures over one statement.** ML-DSA, by the key derived from
  the security key's `hmac-secret` (decision 86), is the signature.
  The security key's assertion, over the same statement's hash with UP and
  UV set, is the evidence of a person. A checker requires both.
- **The security key vouches for the ML-DSA key once**, at registration,
  with UV, so a signer file cannot pair someone else's ML-DSA key with a
  genuine credential.
- **Attestation is what makes the flags mean anything.** Anything that
  speaks CTAP2 can set UV. The checker gives the makers' attestation roots
  (Yubico publishes its own); the signer's `packed` attestation must chain
  to one, and may be limited to models by AAGUID. No roots are built in:
  which makers to trust is the checker's decision, and the project could
  not fetch Yubico's roots when this was written. Taking unattested keys is
  an explicit, named choice.
- **The evidence of a person is classical**, and says so: it is ECDSA
  P-256, and falls with P-256 (10.1). The signature stays post-quantum.
  Native ML-DSA passkeys would make both post-quantum.
- **For git specifically**, OpenSSH's FIDO keys (`ed25519-sk` with
  `verify-required`) already record UV in a commit signature. What this adds
  is the post-quantum signature beside it.
- **Not yet:** browsers' assertions (their client data is JSON, which would
  have to be carried and checked), a counter kept by the checker,
  and revocation.

### 5.11 Signing as an agent

An AI agent that commits code or approves a change should sign as itself,
not with a person's key, and say what produced the action. Decision: **an
agent signs with its own ML-DSA key under a person's mandate**
(`enclaveme-fido`'s `agent` module, [specification](crates/enclaveme-fido/SPEC.md)
sections 8 to 13; `enclaveme-passkey agent-key`, `mandate`, `agent-sign`,
`agent-verify`). Like 5.10, it is not tied to MPC.

- **What backs the key: always a person, and optionally an enclave.** The
  person signs the mandate as in 5.10, with UV, so every agent action
  traces to a person who was there when it was allowed. The mandate names
  the agent's key and limits its models, prompts, contexts and time; this
  works today, for commits and approvals, with no enclave. Where the agent
  runs in an enclave, it makes its key there and the mandate carries the
  enclave's attestation of the key (`Attestation::of_signing_key`), so
  a checker can require that the key is held by measured code, checked by
  `enclaveme-verify`.
- **Model and prompt: by name and by SHA-512.** Each signature claims a
  model name (as its maker names it) and the prompt's SHA-512, signed with
  the message, limited by the mandate. Without an enclave they are the key
  holder's word; with one they are the measured code's word; the checker is
  told which. That the provider ran the model named is the provider's word
  either way: no model provider signs such claims today.
- **Agent or person: never confused.** The statements have different labels
  and the signatures different layouts (an agent's carries `"agent"` at key
  0); a person's signature over a mandate is in a reserved context; and a
  mandate may not name the person's own key.
- **Not yet:** revocation, a time the checker can trust (the agent says
  when it signed), and model providers' own statements of what ran.

## 6. Cryptography

### 6.1 Defaults

| Purpose | Default | Alternative |
|---|---|---|
| Signature | ML-DSA-87 | ML-DSA-65 |
| KEM | ML-KEM-1024 | ML-KEM-768 |
| Hybrid KEM wherever P-384 is available (software, compute TEEs, quorum encryption, TPMs and Windows hardware that support it) | P-384 + ML-KEM-1024 | X25519 + ML-KEM-768, P-256 + ML-KEM-768 |
| Hybrid KEM on hardware limited to P-256 (Secure Enclave, some TPMs) | P-256 + ML-KEM-768 | — |
| Sealing AEAD | AES-256-GCM | ChaCha20-Poly1305 |

Decision: **three hybrids are supported, and P-384 + ML-KEM-1024 is the
default wherever P-384 is available.** The December 2026 NSA advisory may be
pointing at 256-bit curves (6.4, 10.1), so the default classical half is the
larger curve, paired with the larger ML-KEM parameter set. On key hardware
the classical half stays hardware-native (non-exportable ECDH) while the
ML-KEM half is sealed; hardware that only offers P-256 uses the P-256
pairing, and `capabilities()` says so. The Secure Enclave is the main such
case; on current Apple OS versions a native Secure Enclave ML-KEM key is
preferred to any hybrid there (6.4). X25519 + ML-KEM-768 remains available
for interoperability, never as a default.

Decision: **combiners follow published constructions; none is designed
here.** All three hybrids are the instances defined in the CFRG draft
*Concrete Hybrid PQ/T KEMs* (`draft-irtf-cfrg-concrete-hybrid-kems-04`, July
2026): `MLKEM1024-P384`, `MLKEM768-P256` and `MLKEM768-X25519`. They share
one construction, the "CG" framework of `draft-irtf-cfrg-hybrid-kems-12`:
SHAKE256 expands a 32-byte seed into both private keys, and the shared
secret is SHA3-256 over the two component secrets, the elliptic-curve
ciphertext and public key, and a per-instance label. `MLKEM768-X25519` is
byte-for-byte X-Wing, and the IETF HPKE post-quantum draft uses the same
three definitions.

Because they share a construction they share an implementation
(`enclaveme-core`, on the RustCrypto `ml-kem`, `p256`, `p384`, `sha3` and
`shake` crates plus `x25519-dalek`), and it is checked against all thirty
test vectors in the draft. The RustCrypto `x-wing` crate is not used: it
would be a second implementation of one of the three.

All of these are drafts and can still change. Public keys and ciphertexts
are exactly the drafts' bytes, so they interoperate with other
implementations of the same revision. A stored key's algorithm id names the
construction; if a later revision changes the bytes it gets a new id, so the
change is never a silent break.

### 6.2 Algorithm types

The plan doc has a single `EnclaveAlgorithm` enum mixing KEMs and signatures.
Here they are separate, so `sign()` cannot be called with a KEM algorithm.

```rust
#[non_exhaustive] pub enum KemAlgorithm { MlKem1024, MlKem768, HybridP384MlKem1024, HybridP256MlKem768, HybridX25519MlKem768 }
#[non_exhaustive] pub enum SigAlgorithm { MlDsa87, MlDsa65, LegacyP256HardwareOnly /* + threshold, section 7 */ }
```

### 6.3 Key protection modes

Every key reports one of these through `protection()`:

| Mode | Private key lives | Available on |
|---|---|---|
| **HardwareNative** | Only inside the hardware; non-exportable | P-256 on SEP/TPM/CNG today; PQC only where the hardware implements it (6.4) |
| **HardwareSealed** ("Pattern A") | Encrypted at rest under a hardware key; **plaintext in process memory while in use** | Any key enclave |
| **TeeMemory** ("Pattern B") | In RAM of an attested compute TEE | SNP, TDX, Nitro, SGX |
| **Threshold**, **SharedAtRest** | Reserved. They described keys split across parties in drafts 1 to 36; nothing makes such keys now (7.1) | None |
| **Software** | Process memory and plain disk | Opt-in dev/CI backend only |

Decision: use HardwareNative PQC wherever the OS or TPM offers it, fall back
to HardwareSealed, and always report the mode. Where a key agent can run in
a compute enclave, it is preferred (TeeMemory) to HardwareSealed (5.8).

HardwareSealed is a real downgrade from HardwareNative: malware running as
the user, or a memory dump, can take the PQC private key. The library never
describes sealed keys as "hardware-bound" without qualification.

### 6.4 Claims from the original plan, checked

Checked by web search on 2026-12-06. Secondary sources unless stated; where
the primary document was not read, that is said.

- **NSA advisory of 2 December 2026.** It exists: "Immediate Actions to Push
  Toward Post-Quantum" (PP-26-4956). As reported, it sets 31 December 2030
  for post-quantum key establishment and 31 December 2031 for signatures on
  high-value systems, and its inventory step flags "elliptic curves other
  than P-384 or P-521". **Whether it singles out P-256, and whether it
  signals an actual weakness in 256-bit curves (P-256, X25519, Ed25519), is
  disputed** among commentators: some read it as restating existing CNSA
  policy, others as implying a break. The primary document was not read.
  The plan's wording ("recommending immediate transition away from
  standalone 256-bit elliptic curves") is one reading, not an established
  fact; the README should describe the advisory in the cautious form above.
  Design consequences are in 10.1.
  Sources: [postquantum.com](https://postquantum.com/security-pqc/nsa-post-quantum-advisory/),
  [Bitsight](https://www.bitsight.com/blog/is-nist-p-256-elliptic-curve-broken),
  [Cyble](https://cyble.com/blog/post-quantum-cryptography-after-the-nsa-warning/).
- **Native PQC in the Secure Enclave: confirmed in part.** Apple's security
  guide says CryptoKit gained ML-KEM-768/1024 and ML-DSA-65/87 in iOS 26 and
  macOS 26. Apple's sample code uses Secure Enclave key types for
  ML-KEM-768, ML-KEM-1024 and ML-DSA-87; Secure Enclave ML-DSA-65 was not
  confirmed. CryptoKit is a Swift framework, so `enclaveme-apple` needs a
  small Swift shim to reach these keys: the one planned exception to
  "pure Rust". Older OS versions fall back as described in section 8.
  Sources: [Apple security guide](https://support.apple.com/guide/security/secc7c82e533/web),
  [Apple developer documentation](https://developer.apple.com/tutorials/data/documentation/cryptokit/enhancing-your-app-s-privacy-and-security-with-quantum-secure-workflows.md).
- **Native PQC in TPMs: specified, not yet found in hardware.** TCG published
  TPM 2.0 Library Specification v1.85 in March 2026 with ML-KEM and ML-DSA.
  No shipping TPM chip implementing it was found; a software/firmware TPM
  (wolfTPM) does, and is reported to be the practical way to test this path
  today. So on TPMs, HMAC-derived seeds (8.1) are the norm for the
  foreseeable future and HardwareNative PQC the exception.
  Sources: [TCG announcement](https://trustedcomputinggroup.org/new-computing-specification-implements-pqc-measures-to-protect-users-from-quantum-attacks/),
  [wolfSSL](https://www.wolfssl.com/wolftpm-post-quantum-cryptography-release-ml-dsa-and-ml-kem-support-via-tcg-tpm-2-0-library-specification-v1-85/).
- **Plan-doc crate suggestions** (checked on crates.io):
  - `tdx-quote` and `configfs-tsm` are **AGPL-3.0-or-later**. They cannot be
    dependencies of an `MIT OR Apache-2.0` library. `tdx-quote` also only
    parses and verifies; it does not generate quotes.
  - `rats-rs` on crates.io is an unrelated time-series library. The
    attestation project of that name is not published there. Not used.
  - `tokio-vsock` is async; the sync `vsock` crate fits this design.
  - `sev`, `aws-nitro-enclaves-nsm-api`, `kbs-types`, `security-framework`,
    `objc2-security` and `windows` exist, are permissively licensed and are
    actively maintained. `tss-esapi` is replaced by the pure-Rust approach.
### 6.5 Dependencies

- Primitives: RustCrypto — `ml-kem`, `ml-dsa`, `aes-gcm`,
  `chacha20poly1305`, `hkdf`, `sha2`/`sha3`, `p384`, `p256`, `x25519-dalek`,
  `zeroize`. Pure Rust, `no_std`. Not FIPS-validated modules; a user who
  needs a validated module cannot get one from v0.x.
- **Licence policy:** dependencies must be permissively licensed. No GPL or
  AGPL crates (this rules out `tdx-quote` and `configfs-tsm`, see 6.4).
- Confidential VMs: the kernel's configfs-tsm interface for SNP reports
  and TDX quotes, used directly (it is a few file operations), and one
  ioctl on `/dev/sev-guest` through `libc` for SNP derived keys. The `sev`
  crate (Apache-2.0) was the plan, and is not used: it requires `dirs`,
  which brings in an MPL-2.0 crate (5.5). Intel's `tdx-guest`
  (BSD-3-Clause) is an alternative for TDX.
  The MIT-licensed `az-snp-vtpm` / `az-tdx-vtpm` crates are a reference for
  the Azure path.
- Nitro: `aws-nitro-enclaves-nsm-api` and the sync `vsock` crate.
- Quorum keys (section 7): nothing beyond what `enclaveme-core` already
  uses. No crate in the project needs a C compiler.
- Security keys: our own CTAP2 client on `p256` (ECDH, ECDSA), `aes` and
  `cbc`, `hmac` and `hkdf`; the HID device is a file. Attestation chains
  with `x509-cert`, `p384` and `rsa` (PKCS #1 v1.5 verification, which
  older FIDO roots use). `rpassword`
  (Apache-2.0) reads the PIN in the `enclaveme-passkey` program.
- Bindings: UniFFI. It is MPL-2.0 (file-level copyleft: changes to UniFFI's
  own files must be shared, our code is unaffected), accepted as the one
  exception to the permissive-only rule.
- NVIDIA: `libloading` to load the driver library at run time.
- Verification: `x509-cert` for certificates; `rsa` (verification only)
  and `p384` for the signatures AMD uses, `p256` for Intel's, `p384` for
  AWS's. Vendor root certificates are fetched from the vendors and built
  in. The little CBOR a Nitro document needs is read by the crate itself,
  with no CBOR dependency.
- **TPM (decision): pure Rust**, no `tpm2-tss`. Command marshalling from the
  `tpm2-protocol` crate; `enclaveme-tpm` supplies the transport (read/write
  on `/dev/tpmrm0`; TBS on Windows through the `windows` crate) and the
  session layer (HMAC and parameter encryption) on RustCrypto. This is more
  code to own than `tss-esapi` but removes the C build and makes Windows and
  static builds straightforward. Whether `tpm2-protocol` covers the PQC
  commands is to be checked.

## 7. Quorum keys

This section replaces the "MPC virtual enclave" of drafts 1 to 36, and the
`enclaveme-mpc` crate that built it, which has been deleted. It is a design
only: none of it is built, and building it is left for the far future
(section 13). It is written from scratch and takes nothing from the old
formats.

### 7.1 What went, and why

The old design split one key's seed among *n* members with secret sharing.
To use the key, a **combiner** collected *t* shares, put the seed back
together in its own memory, used it and wiped it. The combiner was also the
dealer that made the key. Three things were wrong with it.

- **One machine held every key at every use.** A member released its share
  for a purpose the combiner stated. Once *t* shares arrived the combiner
  had the seed and could do anything with it. Purposes, roles, approvals,
  expiry, use counts, budgets and rollback-proof state were therefore only
  as strong as the combiner's honesty, which meant its attestation. A
  compromise of the combiner at one use exposed the key for good.
- **It was not multi-party computation**, and was named as if it were.
- **It was most of the project.** About 12,600 lines of protocol, a
  2,600-line specification, its own verifiable secret sharing with a
  security argument "asserted, not written out", a TLS configuration that
  brought the project's only C dependency, and recovery, backup and
  membership protocols that existed only because a long-term secret had
  been shared out and had to be kept consistent.

The requirement behind it is kept: **no single machine, person or vendor
should be able to sign or decrypt alone.** What changes is how.

### 7.2 The idea

Nothing long-lived is ever split, dealt or put back together.

**Every party has its own ordinary key, made in its own hardware, that
never leaves it.** A quorum is a public list of those keys and a threshold.
The combining that the old design did with secrets is done with public
data instead:

- For **signatures**, the verifier combines: it accepts a message when *t*
  of the *n* listed keys have each signed it (7.4).
- For **encryption**, the sender combines: it splits the one-time key of
  one message and wraps each piece to one party's key (7.5). Opening needs
  *t* parties, and what is put back together is that message's key, in the
  hands of the recipient who is entitled to the message anyway.

There is no dealer, because nobody makes a key for anybody else. There is
no combiner, because nothing secret and long-lived is ever in one place.
Each party sees the actual message or the actual request and decides for
itself, with its own key, so what a party approved is what happened: a
party's refusal cannot be overridden by any other machine.

| | Old (shared seed, combiner) | New (independent keys) |
|---|---|---|
| A long-term secret in one place | At every use, in the combiner; at generation, in the dealer | Never |
| What one compromised helper machine yields | The key, for good | Nothing long-lived: at most the messages it was itself approved to open |
| Who enforces a party's policy | The combiner, on its word | The party, with its own key |
| Post-quantum today | Yes | Yes |
| Output | One standard ML-DSA signature; standard ML-KEM ciphertext | *t* standard ML-DSA signatures in a bundle; an envelope format of our own (standard KEM ciphertexts inside) |
| Protocol between parties | Dealing, acceptance, release, refresh, reshare, backup, rebuild | None for signing. One request and one answer for opening |
| Network code, channels | TLS 1.3 with a C library | None: any transport, since every answer is encrypted to its recipient |

The cost is in the "Output" row, and it is real. A quorum signature is not
one signature that a stock verifier accepts, and it is *t* times as large.
Decision: **that cost is accepted.** A bundle of signatures and an
envelope format of our own are what applications get. Where one standard
signature is required, 7.6 gives a narrower answer, built last.

### 7.3 Parties

A party is a public key with a kind. The kinds are the signing profiles the
project already has or is building, so a quorum needs no new key types:

| Kind | Key | What its signature shows | Where |
|---|---|---|---|
| Machine | ML-DSA key held by `detect()`'s enclave (TPM, confidential VM) | That machine's key signed | 5.2 |
| Attested machine | The same, with evidence for the key | Code with that measurement, in a TEE, signed | 5.9 |
| Person | ML-DSA key from a security key, with the key's own user-verification evidence | A person with that security key and its PIN signed, not a program holding the key | 5.10, `enclaveme-fido` |
| Agent | An agent's ML-DSA key under a person's mandate, with model and prompt claims | That agent signed, under that person's authority | issue 34 |

For encryption a party also lists a KEM public key (the default hybrid,
P-384 + ML-KEM-1024, 6.1), held the same way.

This is the point of contact with the rest of the project. A quorum of
people is the "approvals" feature. A quorum of attested machines in
different vendors' TEEs is the "vendor diversity" feature. A mixed quorum
(two people and one machine) is one policy, not three mechanisms.

### 7.4 Quorum signatures

**Policy.** A policy is a threshold *t* and a list of *n* parties
(1 ≤ *t* ≤ *n* ≤ 255), each with its kind, signature algorithm, public key
and, for attested machines and people, what evidence is required of it
(a verifier policy, or attestation roots and models). Its **id** is the
SHA-512 digest of its encoding under a fixed label. A policy is public and
is not signed by anyone: whoever relies on it pins its id.

**Statement.** Every party signs the same bytes:

| Field | Bytes |
|---|---|
| `"enclaveme/v2/quorum/statement"` | 29 |
| `00` | 1 |
| policy id | 64 |
| context length, then context | 1 + 0 to 255 |
| SHA-512 of the message | 64 |

The context says what kind of thing is signed (`git-commit`, `release`,
`open-envelope`), chosen by the application. The policy id is in the
statement so that a signature made for one quorum counts in no other, even
one that lists the same key.

**Quorum signature.** A list of entries, each a party's number in the
policy, its signature over the statement, and the evidence its kind
carries. Entries are independent. They can be made at different times, on
machines that never talk to each other, and gathered by anyone over any
transport: a file, a pull request, an email. Gathering needs no trust,
because an entry cannot be altered or moved to another message.

**Verification.** Given the policy, the context, the message and the
quorum signature: compute the statement; for each entry check the
signature under the listed key and the evidence against what the policy
requires for that party; count distinct parties; accept at *t* or more.
Entries that fail are ignored, not fatal, so one bad entry cannot spoil a
good quorum.

**Size.** An ML-DSA-87 signature is 4,627 bytes, so a 3-of-5 quorum
signature is about 14 KB, plus evidence. That is acceptable for commits,
releases and approvals, and wrong for anything signed per request.

**Expiry and single use** are not properties of a signature. A message
that should be approved once or until a time says so in itself, and the
thing that acts on the approval checks it. The old design's use counts
needed state the parties shared; this design does not keep such state
(7.8).

### 7.5 Quorum encryption

**Sealing** a message to a policy, by anyone who has the policy:

1. Choose a random 32-byte message key *K* and a random 32-byte envelope
   nonce. The **envelope id** is SHA-512 over a fixed label, the policy
   id, the context and the nonce.
2. Split *K* into *n* shares with threshold *t*: Shamir's scheme over
   GF(2^8), byte by byte, the form used by long-standing tools. Secret
   sharing is information-theoretic, so fewer than *t* shares say nothing
   about *K*, to any attacker.
3. For each party, encapsulate to its KEM key and encrypt its share with
   AES-256-GCM under a key derived from the shared secret, the envelope id
   and the party's number.
4. Put in the header, for each party, the KEM ciphertext, the encrypted
   share and a commitment to the share (SHA-512 over a label, the envelope
   id, the party's number and the share), and a check value for *K*
   (SHA-512 over a label, the envelope id and *K*).
5. Encrypt the message with AES-256-GCM under a key derived from *K* and
   the digest of the whole header.

Per party the header costs about 1.8 KB (a 1,665-byte hybrid ciphertext, a
48-byte encrypted share, a 64-byte commitment), so a 3-of-5 envelope adds
about 9 KB to the message.

The sender is the only "dealer", and what it deals is the key to its own
message, which it knows anyway. There is nothing to verify about its
honesty that it could not defeat by encrypting rubbish. That is why the
verifiable secret sharing of the old design is not needed.

**The release rule.** A policy used for encryption also carries the rule
its parties apply before helping to open an envelope. The rule is part of
the policy, so it is covered by the policy id, which is covered by the
envelope id, which every encrypted share is bound to. A party therefore
applies the rule the sender chose, and cannot be handed a different one.
A rule is any combination of:

- **Evidence.** The requester is an enclave whose evidence satisfies a
  verifier policy: level, measurement, machine (5.9).
- **Approval.** A quorum signature (7.4) under a named approver policy,
  with context `open-envelope`, over the envelope id and the requester's
  key. This is how people approve one decryption.
- **The application's own check**, a hook that sees the request and
  decides, as before.

**Opening.** The requester makes a fresh KEM key pair for this request. If
the rule asks for evidence, the key is attested with `.kem_key()` (5.9),
with the envelope id bound in. It sends each party the envelope header,
its key and whatever the rule asks for. A party that is satisfied
decapsulates, decrypts its share, checks it against the commitment, and
answers with the share encrypted to the requester's fresh key. The
requester checks each share against its commitment, combines *t* of them,
checks *K* against the check value and decrypts.

This is one request and one answer per party, with no session and no
channel. The answer is encrypted to a key that exists only inside the
requester, so it can travel over anything. A replayed request earns an
answer only its original requester can read. A wrong share is caught by
its commitment and names the party that sent it.

**What a compromised requester gets** is the messages it was approved to
open while compromised, and nothing else: no party's key, and no other
envelope.

### 7.6 A gate: one standard signature behind a quorum

Some verifiers will only ever check one ordinary signature: a package
manager, a firmware loader. For them, and only for them, a **gate** is a
small enclave application that holds one ML-DSA key, made inside it and
never exported, and signs a message only when shown a quorum signature for
it under a policy fixed at the gate's launch. The gate attests its key
together with that policy's id, so anyone can check once that the key is
governed by that quorum.

This has the trust shape of the old combiner, stated plainly: break the
gate's TEE and the key is yours. It is still much less than the old
design: no shares, no dealing, no recovery, and the quorum signature that
authorised each output can be kept as a public record. A gate's key is not
backed up. Two gates with two keys, either accepted, give availability.

Decision: the gate is specified last and built only after the hardware
tests show attestation working end to end (issues 37 to 41).

### 7.7 Changing who is in a quorum

A policy never changes: a changed list is a new policy with a new id.

- **Signatures.** A *succession* is a quorum signature, under the old
  policy, over the new policy's id with context `succession`. A verifier
  that pinned the old id can follow a chain of successions to the current
  one. Old signatures stay valid under the policy they name.
- **Encryption.** An envelope stays openable by the policy it was sealed
  to. Moving data to a new group is opening it and sealing it again,
  which needs *t* of the old parties, as it should.

There is no refresh, reshare, backup or rebuild, because no party holds
anything derived from another party's secret. A party that loses its key
is replaced by a succession. A party's key is backed up, or not, by
whatever its own hardware allows.

### 7.8 What this does not do

- **No single key that no machine holds.** Threshold ML-DSA and threshold
  ML-KEM, where one standard key is used without ever being assembled,
  remain research with no production library. If that changes, such a key
  is one more kind of party or one more kind of gate. It is not planned
  and nothing waits for it.
- **No state that cannot be rolled back.** Attempt counters, spending
  budgets and privacy budgets were built on the old members' memory.
  They are a separate problem (agreed state among parties) from who may
  sign or decrypt, and are left out until a use case needs one built.
- **No proactive security for envelopes.** With shared seeds, a refresh
  made old stolen shares useless. Here an attacker who collects *t*
  parties' KEM keys over any length of time can open every envelope ever
  sealed to that policy. The defences are that those keys sit in hardware,
  and that long-lived data can be sealed again to a new policy.
- **No signatures a blockchain accepts.** As before.
- **No availability guarantee.** If more than *n* − *t* parties are gone,
  a policy can no longer sign, open or name its successor.

### 7.9 Assumptions, and after a break of elliptic curves

- Fewer than *t* parties' keys are compromised.
- Parties are independent in practice: separate machines, people,
  credentials and, ideally, hardware vendors.
- Whoever relies on a policy has its right id.
- Where a rule relies on evidence, the vendor's attestation and this
  project's verifier are sound. The verifier's known gaps (no minimum
  firmware version, no revocation) apply in full and should be closed
  before any rule relies on evidence alone.

If elliptic-curve cryptography is broken (10.1): ML-DSA signatures and the
ML-KEM half of every envelope hold, including against recorded traffic.
What falls is evidence, which vendors sign with classical keys today: a
person's user-verification evidence and a TEE's attestation both become
forgeable. A machine or person entry then counts only as "this key
signed", and a release rule made of evidence alone can be met by a forger.
Rules that also require an approval by a quorum of keys keep their force.

### 7.10 What it serves

| Use case (USE_CASES.md) | With quorum keys |
|---|---|
| 1. Policy-gated decryption | Quorum encryption with a rule of evidence and approval |
| 4. Blind backup | Quorum encryption opened only by an attested enclave. Attempt counters: not served (7.8) |
| 5. Confidential AI inference | Model or data key sealed to a policy whose rule is the inference enclave's evidence |
| 6. Data clean rooms | The same, with the agreed query's measurement. Privacy budget: not served (7.8) |
| 8. Agent credential vault | Credentials sealed to a policy; the agent's enclave opens them under a rule; approvals by people for sensitive ones |
| 9. Heterogeneous-TEE KMS | Parties in different vendors' TEEs; a release needs *t* of them |
| Signing commits, releases, approvals | Quorum signatures over the person and agent profiles |
| 2, 3, 7 (identity protocols, wallets, custody) | Not served, as before |

### 7.11 Build plan

Not scheduled: quorum keys are the last milestone (section 13). When they
are built:

One crate, `enclaveme-quorum`, depending on `enclaveme-core` and
`enclaveme-verify` only. No network code, no async, no C. A budget of
about 1,500 lines of Rust before tests: if it grows well past that, the
design has gone wrong again.

1. **Quorum signatures**: policy, statement, entries for machine and
   person parties, verification. Needs nothing that is not already built.
2. **Quorum encryption**: sealing, the release rule, a party's answer,
   opening. Evidence rules are tested against recorded evidence first and
   on real hardware once the tests in issue 39 pass.
3. **A written specification** with test vectors, before either is called
   stable, and a second implementation of the formats to check it.
4. **The gate** (7.6), last.

### 7.12 Open

- Does any near-term use need rollback-proof state? If so it is designed
  as its own piece.
- Should an existing envelope format carry the per-party wrapping (HPKE
  with the same hybrid KEMs is the candidate) instead of the construction
  in 7.5? Preferred if its post-quantum profile has settled.

## 8. Sealed blob format

- `SealedBlob` is a versioned, self-describing envelope:
  `magic | version | backend | aead | kek-id | salt | ciphertext | tag`, with
  the header and the caller's AAD bound in.
- The first AEAD suite is AES-256-GCM under a per-blob key: HKDF-SHA-512 of
  the KEK and a fresh 32-byte random salt. Each key encrypts one blob, so the
  nonce is fixed and there is no limit on how many blobs one KEK may seal.
- Per-backend KEK: TPM storage-key-wrapped secret, optionally bound to PCR
  policy; SNP derived key; on Apple and Windows whichever hardware path is
  symmetric or PQ (see below); for the virtual enclave, a key released by
  threshold.
- **A KEK must be symmetric or post-quantum, never classical-asymmetric.**
  The plan doc's "Secure Enclave ECIES" sealing wraps the PQC private key
  under a P-256 key; anyone holding the blob and the P-256 public key could
  unwrap it once P-256 is broken, which defeats the point of a PQC key
  (10.1). On Apple the preferred paths are a native Secure Enclave ML-KEM key
  where the OS has one, otherwise a Keychain item under device-only data
  protection (symmetric keys held by the Secure Enclave). P-256 ECIES is a
  last resort and is reported as such by `protection()`. Both alternatives
  need confirming on real hardware.
- Blobs are not portable across machines by design.

### 8.1 TPM: keeping everything symmetric

A TPM has more to offer here than the Secure Enclave, because it exposes
symmetric primitives directly. `enclaveme-tpm` uses one of them for
everything:

- **A hardware-held HMAC key is the root of every key (decision).** The
  backend has the TPM create an HMAC-SHA-256 key that cannot leave it, and
  derives each secret as `HMAC_tpm(key, SHA-512(label ‖ nonce ‖ context))`.
  The context is the key's algorithm and name; the nonce is random, made
  when the key is created, and is all the key store holds besides the public
  key. The seed is recomputed at each use, so no private key material is
  stored anywhere, and every use requires the TPM. It is still in process
  memory during use, so the mode is HardwareSealed.
- **The HMAC key is not stored either.** It is a primary key in the owner
  hierarchy: the TPM derives it from its own seed and a fixed template, and
  derives the same key again whenever asked. Nothing is written to the TPM's
  persistent storage, and clearing the TPM destroys every key.
- **`seal()` uses the same mechanism.** The key that encrypts sealed blobs
  is one more derived secret (context `seal`). A TPM sealed object would add
  a second mechanism for the same protection, so none is used.
- **Trade-offs.** Keys cannot be backed up or migrated. Deleting a key and
  creating it again under the same name gives a different key, because the
  nonce is new.
- **What this protects against, and what it does not (decision: say so
  plainly).** The HMAC key comes from a fixed template, so it is the same
  key for every process on the machine that may use the TPM. The stored
  nonce is not a secret. So any local process with access to the TPM that
  obtains another application's key record can have the TPM recompute that
  key's seed. TPM-derived keys therefore protect against the disk being
  copied or stolen, and tie keys to this machine. They do **not** separate
  one local process from another: that separation is only the file
  permissions on the key store, unless the application supplies a secret
  (below). Crate documentation says the same.
- **An application secret (decision).** An application that holds a
  secret from elsewhere (handed to it by its service manager, such as a
  systemd credential, or typed by a user) passes it to
  `TpmSeeds::with_app_secret` or `Config::app_secret`. The TPM's input then
  becomes `HMAC-SHA-512(secret, label ‖ nonce ‖ context)` in place of the
  plain hash, so the record and the TPM together are no longer enough. The
  record carries a flag and a 16-byte check value,
  `HMAC-SHA-512(secret, check-label ‖ nonce)` truncated, so that a missing
  or wrong secret is `AuthRequired` rather than a wrong key. Keys created
  without a secret keep working when one is given. It has to be
  high-entropy, at least 32 bytes, because nothing limits guesses: an
  authorisation value on the HMAC key itself would not help, because a
  primary key can be re-created from its template by anyone without it. A
  short PIN that the TPM defends by locking out guesses needs a stored TPM
  object in place of the derived primary key, and is a later option. The
  other backends do not take a secret yet, and `Config` refuses one
  (`Unsupported`) rather than dropping it silently.
- **When the owner hierarchy has a password (decision).** A machine that
  Windows (BitLocker) or an administrator has provisioned usually has one,
  and the derived primary key cannot then be created. The backend then
  checks for a storage root key at the TCG-reserved handle `0x81000001`
  (where Windows and `systemd-cryptenroll` put theirs): a restricted
  decryption key. If there is one, each new key gets its own HMAC-SHA-256
  key, made by the TPM under the storage root key with the same attributes
  as the primary (fixed to the TPM, no dictionary-attack counting, empty
  password). The wrapped key (its public area and its private area,
  encrypted by the TPM with the parent's symmetric key) goes in the key
  record, and is loaded, used and flushed at each use. If there is no
  storage root key, opening fails with `AuthRequired` as before. Keys made
  either way keep working while the other is in use, as far as the TPM
  allows: records from the primary key need an owner hierarchy without a
  password, and wrapped keys need the same storage root key, so they are
  lost if it is replaced. Asking for the owner password instead is not
  supported: it would mean holding a machine-wide administrator secret.
  Tested against `swtpm` with an AES storage root key; to be confirmed on
  real Windows-provisioned machines, whose storage root key is RSA-2048
  (the wrapping is symmetric either way).
- **Key records.** Version 1 is `01 ‖ nonce`, for a key from the primary
  key with no secret, as before. Version 2 is
  `02 ‖ flags ‖ nonce ‖ [check] ‖ [wrapped key]`, where the flags say
  whether there is an application secret and whether there is a wrapped
  key. Unknown flags are refused.
- **Policy gating is hash-based.** PCR policy (boot state), auth values and
  dictionary-attack lockout do not depend on elliptic curves and keep working
  after a break. These can gate the HMAC key. Not built yet.
- **Sessions.** The first version sends commands in the clear, authorised
  by the empty password. On a discrete TPM, someone who can read the bus
  while a key is used sees its seed. Encrypting the exchange needs a session
  key: salted sessions establish one with ECDH or RSA against a TPM key, so
  a recorded exchange could be decrypted after a break. Where that matters,
  sessions are to be bound to a high-entropy auth value instead, which keeps
  parameter encryption symmetric. Not relevant to firmware TPMs and vTPMs in
  the same way. Not built yet.
- **Strength.** HMAC-SHA-256 with a 256-bit key today. SHA-384 where the TPM
  offers it is a later option; the stored record carries a version so the
  derivation can change without orphaning keys.
- **Native PQC.** TCG is reported to have added ML-KEM and ML-DSA to the TPM
  2.0 library specification. Where a TPM implements them, keys become
  HardwareNative and none of the above is needed for those keys. Until
  hardware ships, this is the exception.

*Implemented:* Linux (`/dev/tpmrm0`), tested against the `swtpm` software
TPM; an application secret; the storage-root-key fallback when the owner
hierarchy has a password. *Not yet:* Windows (TBS), a TPM-defended PIN,
encrypted sessions, PCR policy, native PQC.

TPM quotes and EK/AK certificates are classical signatures and are forgeable
after a break, like all other attestation (10.1).

## 9. Error model

One `enclaveme_core::Error`, `#[non_exhaustive]`, with variants callers can
act on: `NoEnclave`, `Unsupported { capability }`, `UserCancelled`,
`AuthRequired`, `KeyNotFound`, `KeyExists`, `AlgorithmMismatch { existing }`,
`ProtectionUnavailable { required, available }`,
`LevelUnavailable { axis, required, available }` (5.9), `InvalidName`,
`InvalidInput`, `VerificationFailed`, `UnsealFailed`,
`QuorumUnavailable { have, need }`, `ShareRejected { party }`,
`RolledBack`, `LimitReached`, `Refused { reason }`, `ToolMissing { tool, hint }`, `Store`,
`Backend { source }`. No backend error types
leak into the public API.

## 10. Threat model (to be expanded)

In scope: a host OS, hypervisor or other process that can read disk and, for
compute TEEs, read or tamper with guest memory from outside; compromise of
fewer than *t* virtual-enclave parties; a harvest-now-decrypt-later adversary
with a future quantum computer.

Out of scope: physical attacks on the chip, side channels in TEE hardware, a
compromised process holding a HardwareSealed key in memory, vulnerabilities
in a vendor attestation chain, and denial of service.

### 10.1 If P-256 (classical elliptic-curve cryptography) is broken

There are two scenarios, and the December 2026 NSA advisory (6.4) makes the
second one worth planning for:

- **A quantum computer**, which breaks P-256, P-384, X25519, Ed25519 and RSA
  together, at some future date. The table below assumes this case.
- **A weakness specific to 256-bit curves** (P-256, X25519, Ed25519), which
  some commentators read into the advisory. This would leave P-384 and RSA
  standing, but could apply *now* and without a quantum computer. The
  differences are listed after the table.

What is left after a quantum break:

| Component | After the break | Why |
|---|---|---|
| ML-DSA and ML-KEM keys, AEAD sealing | Secure | No dependence on elliptic curves |
| Hybrid KEM (either pairing) | Secure, at the strength of the ML-KEM half alone | That is what the hybrid is for |
| Quorum signatures and envelopes (7.4, 7.5) | Secure, including envelopes recorded earlier | ML-DSA signatures; hybrid KEM wrapping |
| TPM and SNP sealing | Expected secure | Wrapping is symmetric (to be confirmed per backend) |
| Sealing under a P-256 key (Secure Enclave ECIES) | **Broken at rest** | Private key recoverable from the public key; see section 8 |
| `LegacyP256HardwareOnly` signatures | **Broken** | Forgeable from the public key |
| Hardware attestation (SNP, TDX, SGX, Nitro, TPM) | **Forgeable** | Vendor attestation keys are ECDSA or RSA today |

The cryptography protecting data and signatures survives. What is lost is
every protection that today exists *only* for classical keys:

- **Hardware-native protection.** The non-exportable half of a hybrid key is
  the P-256 half. Once it is derivable from the public key, the key is only
  as well protected as its ML-KEM half: HardwareSealed, i.e. in process
  memory while in use.
- **Attestation.** Anything gated on hardware attestation (a quorum's
  release rule made of evidence, attested channels, a person's
  user-verification evidence) can be fooled by forged evidence until
  vendors ship post-quantum attestation keys. That is outside this
  project's control. Forgery needs the quantum computer at the time of the
  attack, so it does not expose anything retroactively. A release rule
  that matters should therefore also require an approval by a quorum of
  keys, never evidence alone (7.9).

**If only 256-bit curves are weak.** The defaults are chosen to survive this
case: the default hybrid KEM uses P-384. What would
still be broken is
anything on P-256, X25519 or Ed25519: the P-256 and X25519 hybrid pairings'
classical halves (the ML-KEM half still holds), Secure Enclave P-256 keys,
`LegacyP256HardwareOnly`, and attestation signed with P-256 (understood to
include Intel TDX/SGX quotes, most TPM attestation keys, and phone key
attestation). Attestation signed with P-384 (understood to include AMD
SEV-SNP and AWS Nitro) would survive. The important difference from the
quantum case is timing: this could apply *today*, so nothing in this design
relies on a 256-bit curve alone for anything, even in the short term.

In short: after the break the system is as secure as its PQC keys in their
weakest location (one machine's memory during use), and no longer benefits
from hardware isolation, except where hardware-native PQC is in place. A
quorum of independent keys keeps its force (7.9).

## 11. Testing

- `enclaveme-core`: unit tests + the opt-in software backend.
- TPM: `swtpm` in CI.
- SNP/TDX/Nitro guest side: recorded-report fixtures in CI; live tests on
  cloud instances (manual or a self-hosted runner).
- Quorum keys: test vectors for every format; a second implementation of
  the formats; evidence rules against recorded evidence in CI and on real
  hardware (issues 37 to 41).
- Apple: macOS runners for build; Secure Enclave tests need real hardware and
  a signed binary with entitlements. The iOS simulator has no Secure Enclave.
- Android: emulator in CI (software-backed Keystore); StrongBox and
  TEE-backed paths need physical devices.
- NVIDIA: recorded evidence fixtures in CI; live tests need a GPU
  confidential VM from a cloud provider.
- Bindings: generated Swift and Kotlin packages built and smoke-tested in CI.
- SGX / VBS host side: real hardware or nested-virtualisation runners; plan
  TBD with the SDK milestone.

## 12. MSRV, licence and crate names

**MSRV** is the *Minimum Supported Rust Version*: the oldest compiler the
crates promise to build with, declared as `rust-version` in `Cargo.toml` so
users on an older toolchain get a clear message instead of a compile error.
A low MSRV helps distro packagers and slow-moving companies; a high one lets
the code use newer language features and newer dependencies.

Decision: **Rust 1.95, edition 2024**, for the whole workspace. The floor is
set by dependencies: `ml-kem` and `ml-dsa` need 1.87 and `tpm2-protocol`
needs 1.95. Policy: MSRV may rise in a minor release, never in a patch
release, and stays at least six months behind the current stable. CI builds
on both MSRV and stable.

Licence: `MIT OR Apache-2.0`.

**Experimental status (decision).** This project is an experiment. Every
README in the repository, the root one and each crate's, carries a bold
notice saying so as its first line after the title, and that notice stays
until an external review has been completed and the maintainers decide
otherwise. CI should fail if a README lacks it.

Crate names reserved on crates.io (as `0.0.0` placeholders):
`enclaveme`, `enclaveme-core`, `enclaveme-tpm`, `enclaveme-cvm`,
`enclaveme-nitro`, `enclaveme-apple`, `enclaveme-win`, `enclaveme-mpc`
(no longer used, 7.1),
`enclaveme-sgx`, `enclaveme-verify`, `cargo-enclaveme`, `enclaveme-android`,
`enclaveme-ffi`, `enclaveme-nvidia`, `enclaveme-agent`.

## 13. Milestones

1. **v0.1** — `enclaveme-core`, facade with the simple API and key store,
   opt-in software backend; `enclaveme-tpm` (pure Rust; keys, sealing, PQC
   native-else-sealed); `enclaveme-cvm` (SNP, TDX, Azure SNP) and
   `enclaveme-nitro` guest side.
   *Done so far:* `enclaveme-core`, the facade, the key store and the
   software backend, with ML-DSA-87/65, ML-KEM-1024/768 and the three hybrid
   KEMs; `enclaveme-tpm` on Linux (8.1); attested computation in place
   (5.9) and `enclaveme-cvm` evidence for SNP and TDX through the kernel's
   report interface, not yet run on real hardware. `detect()` finds both.
   SNP derived keys keep keys across restarts in an SEV-SNP VM (5.5), not
   yet run on real hardware either.
   *Still to do:* Azure SNP through the vTPM, and `enclaveme-nitro`.
2. **v0.1 verifier** — a minimal `enclaveme-verify`: signature chains and
   level derivation (5.9) for SNP, TDX and Nitro evidence, and encrypting
   to an attested enclave's key (2.1).
   *Done:* the policy and level derivation; SEV-SNP, TDX and Nitro, each
   checked against genuine evidence; encrypting to an attested enclave's
   key. Firmware-version and revocation checks are part of milestone 8.
3. **Hardware tests** — everything built so far, run on a real TPM, in real
   SEV-SNP VMs and with real security keys (issues 37 to 41). Nothing new
   is built on attestation until these pass.
   *Done so far:* the harness, `hwcheck` (`crates/enclaveme-hwcheck`), and
   a workflow that runs the SEV-SNP checks on a Google Cloud Confidential
   VM once credentials are set up. Not yet run on real hardware.
4. **v0.2** — `enclaveme-apple` (macOS and iOS), `enclaveme-win` key side;
   Azure TDX; `enclaveme-nvidia` evidence collection and ready-state.
5. **v0.3 (mobile)** — `enclaveme-android`, `enclaveme-ffi` Swift and Kotlin
   bindings.
6. **SDK milestone** — `cargo enclaveme` and `EnclaveHost`: Nitro parent,
   then VBS, then SGX via Gramine. Includes the key agent (5.8) as the first
   application: Nitro (per-boot keys), then SGX (sealed keys); and release
   of the agent's root key by a quorum (7.5).
7. **Cloud key release** — persistent agent keys through attestation-gated
   release from cloud key services: AWS KMS for Nitro first, then the Azure
   and Google Cloud equivalents (which also cover TDX VMs).
8. **Verification** — the rest of `enclaveme-verify` (SGX, Azure, GPU
   evidence, stale-firmware and revocation policy, measurements taken
   after launch) and attested channels.
9. **Quorum keys** (section 7), far future — quorum signatures, then quorum
   encryption, in `enclaveme-quorum`; the gate last. Replaces the "virtual
   enclave" of earlier drafts, whose crate was deleted in draft 37 (7.1). Left for
   the far future (decision 93); nothing waits for it.

Milestones 1 to 3 need no phone, no Windows or Apple hardware and no
enclave SDK.

## 14. Decisions

| # | Question | Decision |
|---|---|---|
| 1 | v0.1 backends | TPM 2.0, SEV-SNP/TDX guests, Nitro Enclaves |
| 2 | Compute scope | Full enclave SDK, sequenced after guest side |
| 3 | PQC default on key hardware | Hardware-native where available, else sealed; mode always reported |
| 4 | Attestation verification | Separate crate, later |
| 5 | Crypto provider | RustCrypto |
| 6 | API style | Sync |
| 7 | No hardware | `NoEnclave`; opt-in software backend, never auto-selected |
| 8 | Licence | MIT OR Apache-2.0 |
| 9 | `ComputeEnclave: KeyEnclave` | Dropped; independent traits + `SoftwareKeys` adapter |
| 10 | SGX authoring model | LibOS (Gramine) |
| 11 | SDK target order | Nitro parent → VBS → SGX |
| 12 | Build tooling | `cargo enclaveme` wrapper over vendor tools |
| 13 | Key storage | Library-managed, named keys; `KeyStore` trait as escape hatch |
| 14 | TPM stack | Pure Rust (`tpm2-protocol` + own transport and sessions) |
| 15 | Azure CVMs | SNP via vTPM in v0.1; TDX in v0.2 |
| 16 | Hybrid KEM | Three pairings; P-384 + ML-KEM-1024 default wherever P-384 is available, P-256 pairing on P-256-only hardware |
| 20 | Threshold ML-DSA and ML-KEM requirements | Dishonest majority, up to 5 parties |
| 21 | Sealing keys | Symmetric or post-quantum only; never classical-asymmetric |
| 22 | TPM key default | Seeds derived from a TPM-held HMAC key; nothing private on disk |
| 23 | Mobile | In scope: iOS in v0.2, Android in v0.3, with Swift and Kotlin bindings |
| 24 | NVIDIA GPUs | In scope, as attached devices of an SNP/TDX VM; driver library loaded directly at run time |
| 25 | MSRV | Rust 1.95, edition 2024 |
| 29 | Hybrid KEM combiners | Published constructions only: X-Wing and the HPKE-PQ `MLKEM768-P256` / `MLKEM1024-P384` |
| 30 | Co-signing service | None; users run all of their own parties |
| 31 | Status and review | An experiment, labelled in bold at the top of every README; external review to be commissioned |
| 32 | Dependency licences | Permissive only; no GPL/AGPL; UniFFI (MPL-2.0) accepted for bindings |
| 33 | Key agent | Adopted: holds keys of any algorithm in a compute enclave; ranks above hardware-sealed, below hardware-native |
| 34 | Starting the agent | `detect()` only discovers a running agent, and verifies its attestation before trusting it; it never launches one. Launching is explicit (`cargo enclaveme agent start` or a service unit); `advice()` says what to do (5.8) |
| 35 | Agent key binding | Signer-bound by default; exact measurement optional; users may re-sign images |
| 36 | Agent persistence on Nitro | Per-boot keys first; cloud key release (AWS KMS, then Azure and Google equivalents) as a later milestone |
| 37 | Attested computation | An application asks for a security level and gets an attestation that the place was at least that good; levels are derived by the verifier, never claimed |
| 38 | Compute levels | Three, in order: Hardware (SNP, TDX, SGX), Operator (Nitro, VBS), None |
| 39 | Level downgrades | Debug counts as None; stale firmware fails unless a policy accepts it; weakest link wins |
| 40 | First verifier | A minimal `enclaveme-verify` (SNP, TDX, Nitro) follows v0.1 directly |
| 41 | TPM keys | Every secret, the sealing key included, is an HMAC under one TPM-held primary key; nothing secret is stored and no sealed objects are used (8.1) |
| 42 | Compute level axes | Confidentiality and integrity are separate axes sharing one ladder (5.9) |
| 43 | Use cases | The nine in USE_CASES.md are the target; attested secret release is built right after the minimal verifier (2.1) |
| 46 | Blockchain signatures | None for now; added when chains move to post-quantum signatures |
| 47 | Encrypting to an attested enclave | Ships with the minimal verifier |
| 48 | Identity protocols | Blind signatures, OPRFs and credentials are out of scope for now |
| 49 | Keys inside a confidential VM | Held in VM memory; a vTPM run by the host is not used for them. Not stored where the VM has no key to derive them from; for SEV-SNP see 84 (5.5) |
| 50 | Azure vTPM | Runs inside the VM's protected memory and is vouched for by the hardware report, so it may be used, unlike a host-run vTPM (4, 5.5) |
| 51 | What TPM-derived keys protect | Disk theft and copying, and binding to the machine; not one local process from another with TPM access, unless an application secret is mixed in. Stated plainly (8.1) |
| 52 | Checking without the data | `matches_digests` is first-class beside `matches`; salted commitments for guessable inputs are the application's; the nonce is for freshness only (5.9) |
| 62 | What else evidence says | The verifier reports which machine, who launched the place, its launch configuration, firmware version and later measurements under one set of names, each as the hardware gives it. What a policy can require of them is decision 65 (5.6) |
| 65 | What a policy can require beyond the code | The machine, as an exact match. Firmware version, later measurements, launcher and configuration stay reported and unjudged until each can be required properly (5.6) |
| 84 | Keys in an SEV-SNP VM | Derived at each use from the secure processor's key for the VM (VCEK, measurement, policy, VMPL) and a stored nonce, with a check value; records in the store, so they outlast the process. Exact-measurement binding; firmware version not mixed in. `detect()` falls back to memory-only keys where none can be derived. One ioctl through `libc`, not the `sev` crate (5.5, 6.5) |
| 86 | Signing keys from passkeys | A person's ML-DSA key is derived (HKDF-SHA-512) from a passkey's PRF output, asked with user verification for a fixed input; the `hmac-secret` salt matches what browsers send. Passkeys' own ECDSA/Ed25519 signatures are evidence beside the ML-DSA signature, never the signature (5.10; `enclaveme-fido` specification, section 2) |
| 87 | Security keys over USB | Our own CTAP2 client (`enclaveme-fido`): CTAPHID over Linux hidraw, canonical CBOR, PIN/UV auth protocols one and two, makeCredential and getAssertion with `hmac-secret`, always with a PIN token and the UV flag required. Non-resident credentials, kept in a non-secret file by the `enclaveme-passkey` program. No MPL or C dependencies (5.10) |
| 88 | Signing as a person | A signature is ML-DSA by the passkey-derived key plus the security key's ES256 assertion with UP and UV over the same statement; the security key vouches for the ML-DSA key at registration; a checker trusts a signer only through its `packed` attestation chaining to roots it gives, or by explicitly taking unattested keys. Not tied to MPC; a context string says what is signed. The person's part is classical (5.10) |
| 89 | TPM application secret and owner password | A high-entropy (32+ byte) application secret keys the TPM's input, with a check value in the record; with an owner password, keys are wrapped under the storage root key at `0x81000001` and kept in their records (8.1) |
| 90 | The virtual enclave is withdrawn | `enclaveme-mpc` and decisions 17 to 19, 26 to 28, 44, 45, 53 to 61, 63, 64, 66 to 83 and 85 are withdrawn and removed from this table: a combiner that reassembled every key carried all of their trust. Quorum keys replace them: independent keys combined by the verifier (signatures) or the sender (encryption), with no dealer, no combiner and no protocol of our own between parties (section 7) |
| 91 | What a quorum produces | A bundle of *t* independent signatures, and an envelope format of our own. One standard signature is not a requirement; the gate that gives one is built last (7.2, 7.6) |
| 92 | Signing as an agent | An agent signs with its own software ML-DSA key under a mandate a person signs as in 88 (UV), which limits models, prompt digests, contexts and time. Each signature claims a model name and the prompt's SHA-512 alongside the message. Optionally the key is made in an enclave and the mandate carries its attestation, which a checker may require with an `enclaveme-verify` policy; the claims are then the measured code's, otherwise the key holder's. Agent and person signatures have distinct labels and layouts (5.11) |
| 93 | When quorum keys are built | Far future. They are the last milestone, and nothing else waits for them (section 13) |

## 15. Open questions

The open questions about quorum keys are in 7.12.

Items still to be confirmed during implementation are marked where they
occur (platform details for Android, TPM and NVIDIA; the draft status of
the hybrid KEM constructions; the cloud key-release services).
