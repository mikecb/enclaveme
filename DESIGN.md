# EnclaveMe Design

Status: **draft 36** — derived from the "EnclaveMe Architecture & Post-Quantum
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
- **Virtual enclave** — where there is no hardware, or one hardware vendor
  should not be trusted alone, the same key API backed by multi-party
  computation across several machines.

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
  auto-selected. A virtual enclave is only used when explicitly configured.

Non-goals

- Being a TLS stack, a KMS, a key-broker service, or a hosted co-signing
  service.
- Implementing standard cryptographic primitives (ML-KEM, ML-DSA, AEAD,
  hashes, curves). Those come from RustCrypto (6.5). MPC protocols are the
  exception: they are implemented in this project (7.6).
- Writing a LibOS, kernel or firmware. Enclave packaging wraps existing tools.
- Attestation *verification* in the main crates. It lives in the separate
  `enclaveme-verify` crate, whose first part follows v0.1 directly (5.9).

### 2.1 Target use cases

[USE_CASES.md](USE_CASES.md) describes nine applications the library is
meant to make possible. They are applications built *on* EnclaveMe, not
things it becomes: the non-goals above still hold (it is not itself a KMS, a
custody service or an identity provider).

All nine have the same core: **a secret is split across parties, and a party
uses or releases its share only to an enclave that proves, by attestation,
that it is running the agreed code, and only when that code's policy
approves the request.** What each needs from the library:

| Use case | Needs | Where in this design |
|---|---|---|
| 1. Policy-gated decryption | Shares released to an attested enclave; policy checks signed tokens and warrants | 7.2 SharedAtRest with attested combiner; 7.3 secret release; 7.11 approving each use |
| 2. KYC-backed identity | Enclave-held keys; blind signatures, OPRF, unlinkable presentations, revocation | Keys: 5.2. **The identity protocols: gap** |
| 3. Wallet with assisted recovery | Threshold signing a blockchain accepts; a share that can only take part in resharing; time delays | 7.4 reshare; 7.11 the recovery role; 7.12 state that cannot be put back, for a delay the application keeps. **Chain signature schemes: gap** |
| 4. Blind backup | Unwrapping only inside an attested enclave; attempt counters that cannot be rolled back; moving shares to new hardware | 5.9, 7.3 secret release, 7.4 refresh and reshare, 7.12 a budget of attempts that cannot be put back |
| 5. Confidential AI inference | Key release to an attested CPU and GPU; encrypting to an attested enclave's key | 4.2, 7.3 secret release. **Encrypt-to-enclave: planned late (attested channels)** |
| 6. Data clean rooms | Shares released only to an enclave running the agreed query; a privacy budget that cannot be rolled back | 7.3 secret release, 7.12 a budget that cannot be put back |
| 7. Institutional custody | Threshold signing across different enclaves behind an attested policy engine; export and recovery | 7.3, 7.11 backup and approving each use. **Chain signature schemes, agreed state across parties: gaps** |
| 8. Agent credential vault | A proxy enclave that holds a share of each credential and checks every request | 5.8 key agent, 7.2 SharedAtRest, 7.11 approving each use |
| 9. Heterogeneous-TEE KMS | Threshold root keys across TDX, SEV-SNP and Nitro; refresh; verifying every vendor's evidence | 7.3 *t*-of-*n* across TEEs, 7.4 refresh, `enclaveme-verify` |

What follows from this (decisions):

- **Ordering.** Every use case needs evidence to be *verified*
  (`enclaveme-verify`) and a split secret (`enclaveme-mpc`); none is served
  by the single-machine key API alone. The plan had the virtual enclave
  last. Decision: **the virtual enclave comes early.** Its simplest part,
  **attested secret release** (7.3: parties hold shares of a secret and
  release them to an enclave whose evidence matches), follows the minimal
  verifier. It needs secret sharing, the party channel (7.5) and
  verification, and none of the threshold-signing or research work. It
  serves use cases 1, 4, 5, 6, 8 and 9 directly. The rest of the engineering
  track (7.6: shared keys behind the key API, refresh, reshare, backup,
  rollback-proof state) follows it directly, ahead of the remaining
  platform backends, the mobile bindings and the enclave SDK (section 13).
  Confidential VMs, the verifier and the virtual enclave together show the
  whole architecture working end to end without any of those.
- **Policy hook.** A party must be able to run the application's own check
  before taking part: who is asking (their evidence), for what (a label and
  request the application defines), with what authorisation (tokens,
  warrants, approvals). The library carries the request and binds it into
  the session transcript, so what a party approved is what the session
  does; the application decides. Decision: a hook on `Party` (7.4).
  `enclaveme-mpc` evaluates no policy of its own and does not become a
  policy engine. Built as `Member::approve`, which is shown the purpose
  of each use (7.11).
- **Share roles.** "This share may reshare but never sign" (use case 3)
  cannot be a property of the share itself: any *t* shares can do anything.
  It is a property of the party that holds the share: that party gives it
  for nothing else. Decision: a role per party, which the party keeps to
  itself, ahead of the policy hook (7.11).
- **State that cannot be rolled back.** Attempt counters, spend totals,
  privacy budgets and time delays are worthless if the host can restore an
  old disk image. SNP, TDX and Nitro offer no monotonic counter. Decision:
  a separate, minimal primitive in `enclaveme-mpc`, not part of
  `KeyEnclave`: a monotonic counter with a state digest, kept by a quorum
  of parties who each remember the latest they were told of and refuse
  anything older (7.4; built as 7.12). TPM counters are not relied on: a TPM's non-volatile memory wears
  out and is throttled, which rules it out for anything updated per
  request, such as a privacy budget or a rate limit.
- **Signature schemes blockchains accept.** Use cases 3 and 7 need
  signatures a chain verifies, which today means classical schemes
  (Ed25519, Schnorr or ECDSA over secp256k1). Decision: **not for now.**
  They are added once the chains themselves move to post-quantum
  signatures. Until then the wallet and custody use cases are served only
  as far as the rest goes: shares, attested policy, recovery.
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
  attested channel, with a hybrid PQ key exchange in place of plain Noise
  (7.5). The pages read did not mention post-quantum crypto.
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

- It ships no network stack: the caller implements a three-method blocking
  transport (`send`, `receive`, `receive_all`) and the library assumes that
  transport is already authenticated. → `enclaveme-mpc` uses the same shape of
  caller-replaceable blocking transport, which fits the sync API (7.4).
- Its docs recommend protecting stored share blobs with "an HSM, KMS, or
  secure enclave" but leave that to the application. → That gap is exactly
  what `enclaveme` fills: each party's share is sealed by its local enclave.
- PVE-style verifiable backup of shares. → Not adopted for keys the
  combiner deals: their backup is a second dealing to a second group,
  which needs no verifiable encryption (7.11). It stays the lead for keys
  that are never put together (7.6).
- Constraints: everything it implements is classical (no ML-KEM/ML-DSA in the
  pages read); it needs a custom-patched static OpenSSL 3.6.4; Linux and macOS
  only; not thread-safe. → It cannot be the engine for a pure-Rust,
  Windows-capable, PQC-first library. It is used as a reference for scope
  and API shape, not as a dependency: `enclaveme-mpc` is our own
  implementation (7.6).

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
| `enclaveme-mpc` | No hardware required; any mix of the above per party | Key (virtual) | After the minimal verifier |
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
milestone. The phone-plus-co-signer setup arrives with that milestone too:
the virtual enclave it needs is built before it (section 13).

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
- **Phones are the natural 2-of-2 party.** A phone plus a co-signing server
  is the main mobile use for the virtual enclave (7.3). A phone cannot be a
  listening party: it initiates every protocol run, may be offline, and
  cannot run `Party::serve()` in the background. `enclaveme-mpc` needs a
  client-party role for this, and protocols with few rounds matter more on
  mobile networks.
- **Key store location** is the app's private storage (plus Keychain on iOS).
  Keys do not survive an app reinstall or move to a new phone unless the
  virtual enclave's backup (7.4) is used.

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
enclaveme-mpc/      virtual enclave (section 7)
enclaveme-fido/     FIDO2 security keys over USB: signing as a person (5.10) or agent (5.11), approvers (7.14)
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
- The virtual enclave (section 7) is the mirror case: a full `KeyEnclave`
  with no compute capability at all.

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
  For a group's member that means starting the new code as a new member
  and resharing to it (7.11). Binding to an ID-block family id, which
  would survive upgrades, is a later option.
- **To be confirmed on real hardware:** that a firmware (TCB) update
  leaves the derived key unchanged, given that the VCEK depends on the
  TCB version. If it does not, keys are lost at an update, which a member
  of a group recovers from as from a lost disk.
- **Falls back, visibly.** Where no key can be derived (no permission on
  `/dev/sev-guest`, which usually needs root, or a host that withholds the
  chip key), `detect()` uses keys in memory as before, and the enclave
  reports itself as not persistent, which a member refuses (7.4).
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
yet.** The machine is the one the configuration file (7.4) needs: it is
what lets a group say "this combiner" without a key that changes at
every restart, and it is an exact match with no judgement in it. The
others wait for what they need to be done properly. A firmware version
is only worth requiring against the maker's list of which versions are
still good; later measurements need a way to say what a boot should
have measured; and the launcher and the configuration mean what the
measured code makes of them, so a member's own check (7.11) is the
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
2. PQ Threshold, once Track B delivers it (7.6)
3. **Key agent in a compute enclave** (TeeMemory), for any algorithm
4. HardwareSealed (TPM HMAC-derived seed, Keychain, Keystore)
5. Software (opt-in only)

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
- **Virtual enclave release.** Parties release shares of the agent's root
  key against its attestation, which makes the agent the same component as
  the MPC *combiner* (7.2, 7.3) and removes the dependence on one cloud's
  key service.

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
- The virtual enclave (section 7) is not a place for general computation and
  has no compute level; its protection of keys is reported through 6.3.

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
`verify`). It is not tied to the MPC group: commits, releases and approvals
are uses of it, told apart by a context string.

- **Two signatures over one statement.** ML-DSA, by the key derived from
  the security key's `hmac-secret` (7.14, decision 86), is the signature.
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
  Native ML-DSA passkeys (7.14) would make both post-quantum.
- **For git specifically**, OpenSSH's FIDO keys (`ed25519-sk` with
  `verify-required`) already record UV in a commit signature. What this adds
  is the post-quantum signature beside it.
- **Not yet:** browsers' assertions (their client data is JSON, which would
  have to be carried and checked), a counter kept by the checker,
  revocation, and carrying this format in an MPC approval note.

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
| Hybrid KEM wherever P-384 is available (software, compute TEEs, MPC transport, TPMs and Windows hardware that support it) | P-384 + ML-KEM-1024 | X25519 + ML-KEM-768, P-256 + ML-KEM-768 |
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
| **Threshold** | Never in one place; split across parties even while in use | Virtual enclave, classical algorithms (7.2) |
| **SharedAtRest** | Split across parties at rest; reassembled in one place while in use | Virtual enclave, PQC algorithms (7.2) |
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
- **Threshold ML-DSA candidate** (not in the plan, but relied on in 7.6):
  the Celi et al. scheme ("Efficient Threshold ML-DSA", USENIX Security 2026;
  submitted to NIST's threshold call as Mithril) is described by its authors
  as secure with a dishonest majority (up to *T − 1* corrupted for any
  *T ≤ N*), for up to 6 parties, with output that verifies under standard
  ML-DSA. That matches the requirements in 7.6. Published timings are for
  the smallest parameter set, and the reference implementation is in Go;
  support and cost for ML-DSA-87 remain to be checked. The paper itself was
  not read.
  Sources: [ePrint 2026/013](https://eprint.iacr.org/2026/013),
  [USENIX Security '26](https://www.usenix.org/conference/usenixsecurity26/presentation/celi).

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
- Virtual enclave: secret sharing uses `p384` for field arithmetic only
  (7.8) and `sha2`. The channel (7.5) is TLS 1.3 from `rustls`, with
  `aws-lc-rs` as its cryptography. `aws-lc-rs` wraps AWS-LC, which is C
  and assembly: **`enclaveme-mpc` is the one crate that needs a C compiler
  to build**, an accepted exception to pure Rust (decision 54). All of it
  is permissively licensed. `frost-ed448` for the classical threshold
  half, only if Composite mode is built (7.2, 7.6).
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

## 7. MPC virtual enclave

### 7.1 Idea

A hardware enclave protects a key by putting it somewhere the host cannot
reach. A **virtual enclave** protects a key by never having it in one place:
*n* parties each hold a share, any *t* of them can jointly use the key, and
fewer than *t* learn nothing. It is exposed as an ordinary `KeyEnclave`, so
the simple API is the same.

The trust assumption changes from "the chip vendor's isolation holds" to "an
attacker does not control *t* parties at once". That is useful in three
situations:

- **No hardware** — plain VMs, containers, CI, older machines.
- **Vendor diversity** — parties run in *different* TEEs (say SEV-SNP, TDX
  and Nitro), so one hardware break does not expose the key.
- **Organisational control** — signing requires several teams, regions or
  companies to take part.

The two approaches compose: every party seals its share with whatever local
enclave `detect()` finds, which is the gap cb-mpc leaves to the application
(section 3).

### 7.2 What MPC can and cannot do for post-quantum keys

This is the main constraint on the design, and it conflicts with
"PQC by default":

| Operation | State of the art | In `enclaveme-mpc` |
|---|---|---|
| Threshold Schnorr / EdDSA | Mature (FROST) | Yes — **Threshold** mode, via the `frost-*` crates |
| Threshold ECDSA (P-256, secp256k1) | Mature (CGGMP-family, 2PC) | Not planned for now |
| Threshold classical decryption (e.g. TDH2) | Mature | Later, if needed |
| Threshold ML-DSA | Research: papers in 2026 (up to ~6 parties, or honest-majority at scale); no production library or NIST profile found | Research track (7.6) |
| Threshold ML-KEM decapsulation | Possible with generic MPC; no practical library found | Research track (7.6) |

So a key that is *never reassembled* can only be classical today. Closing
that gap is the purpose of the research track in 7.6. Until it delivers, the
virtual enclave offers a weaker but still useful mode for PQC keys, and a
combination of the two:

- **Threshold** (classical). DKG with no dealer; signing is an interactive
  protocol; the private key never exists anywhere. Quantum-vulnerable.
- **SharedAtRest** (PQC). The ML-DSA or ML-KEM seed is split with verifiable
  secret sharing (7.8). To use it, *t* parties release their shares to a
  **combiner**, which reassembles the key, performs the operation and
  zeroizes. Secret sharing itself is information-theoretic, so it is not
  weakened by a quantum computer. The exposure is the combiner's memory
  during use, and the dealer's memory at generation. **Decision: this, with
  the combiner in an attested compute TEE, is the default for
  virtual-enclave keys.** Parties release shares only against the
  combiner's attestation evidence, checked with `enclaveme-verify`; a
  combiner that is not attested has to be allowed explicitly in the
  group's configuration, because without a TEE the combiner is the calling
  process and the mode is no stronger in use than HardwareSealed. Everything
  this default rests on is built and can be tested today: secret sharing,
  ML-DSA and ML-KEM, and attestation.
- **Composite** (an option, later). Both at once: a Threshold classical
  signature *and* a SharedAtRest ML-DSA signature over the same message;
  verifiers require both. An attacker without a quantum computer must
  corrupt *t* parties, because compromising the combiner yields only the
  ML-DSA half. An attacker with one can forge the classical half but still
  needs the ML-DSA seed. This mirrors the hybrid-KEM argument in 6.1. It
  was the default in earlier drafts and is no longer, for two reasons: the
  classical half would rest on `frost-ed448`, which is lightly used and
  has not been audited (7.6), and the IETF composite-signature encodings
  it should follow are still changing. It is built when one of those
  changes: the crate is audited, the encodings settle, or Track B makes
  the classical half unnecessary.

For KEM keys the equivalent is the hybrid KEM with the ML-KEM half
SharedAtRest; a threshold classical half (threshold ECDH) is possible later.

### 7.3 Topologies

| Topology | Parties | Typical use |
|---|---|---|
| 2-of-2 | A device and a co-signing service | Client keys without client hardware |
| *t*-of-*n* servers | Machines in different regions, clouds or organisations | Service signing keys, release signing |
| *t*-of-*n* across TEEs | Each party inside a different vendor's TEE; combiner in a TEE | Highest assurance; needs `enclaveme-verify` |
| Secret release | Parties hold shares of a sealing key and release them against attestation | Attestation-gated secrets for a compute TEE, without a single trusted policy server |

### 7.4 Architecture

```rust
let local = enclaveme::detect()?;              // each machine's own enclave

// On each member's machine (long-running):
enclaveme::mpc::Member::open(&local, "group.toml")?.serve()?;

// On the machine that uses the keys:
let enclave = enclaveme::mpc::connect(&local, "group.toml")?;
let key = enclave.signing_key("release")?;     // same API as hardware
let sig = key.sign(b"message")?;               // asks t members for their shares
```

```toml
threshold = 2

[[member]]                    # once for each member, in a fixed order
address = "10.0.0.1:7000"
key = "…"                     # its identity key
# role = "recovery"           # optional: its share is only for dealing keys again

[combiner]                    # what the machine that uses the keys must be
level = "hardware"            # "hardware", "operator" or "none"
measurements = ["…"]          # the code it may run
machines = ["…"]              # optional: only on these machines
# key = "…"                   # optional: only the holder of this identity key
```

Decision: **one file, the same on every machine, says who the group is.**
`group.toml` gives the threshold, each member's address and identity key,
and what a member requires of the combiner. From it every machine works
out the same group (7.10) and each knows its own part: a member finds
itself by its identity key, and the combiner is whoever meets the
`[combiner]` section. Keys, measurements and machines are in hexadecimal.

- **The file can only say what a member can check.** At level `"none"`
  there is no evidence, so the file must give the combiner's key and may
  not name measurements or machines. Above it, the file must name the
  code. A member with no combiner key and no named code is refused
  (7.11), and so is a file that would make one.
- **A setting the file does not know is an error.** A misspelt
  `measurements` that was quietly skipped would leave a member accepting
  anything.
- **Each machine's own enclave is passed in**, not found by the front, so
  that the caller chooses it as for any other use (`detect()`, or the
  software one by name). It holds the machine's identity key under a
  reserved name. A member also seals its shares with it, so a member
  whose enclave forgets its keys when the process ends is refused: that
  is a TDX VM today. An SEV-SNP VM's keys outlast a restart (5.5).
- **The combiner keeps the group's key records in its own store**, beside
  its own keys and apart from them (each under a reserved prefix). They
  are public. A combiner in a confidential VM therefore keeps them in
  files even though its own keys are in memory only, and after a restart
  it finds the group's keys again.
- **Changing the group is a second file.** `refresh(local, file)` deals
  every key of the group again; `reshare(local, old, new)` moves every
  key from the group in one file to the group in another (7.11). The
  members in the new file are started with it first, those that stay
  included, because a member takes shares only for the group it was
  started with. A member that leaves is told of the new group
  (`Member::moving_to`), because a member gives its share for a move only
  to a group it knows (7.11). Both can be run again after a failure and
  carry on.
- **A backup is another file.** `backup(local, file, backup)` gives the
  group in the second file a backup of every key of the group in the
  first, and `reshare(local, backup, new)` brings the keys back from it
  (7.11). The backup's machines are members like any others, started
  from their file with `role = "recovery"`, and switched off when the
  backup is made. `forget_backup(local, backup)` removes it. A file whose
  members are all for recovery is accepted for this, and refused by
  `connect`, since no key could be used through it.
- **A member's role is in the file and is not part of the group.**
  `role = "recovery"` makes a member whose share is only for dealing keys
  again. Each member reads its own role and keeps to it; the combiner
  reads all of them and does not ask a member for what it would refuse.
  The group's id does not cover roles (7.11). A file with fewer than *t*
  full members can hold a backup and is refused for anything else.
- **Hexadecimal identity keys are long**: 5,184 characters each. A
  shorter form would be a digest of the key, with the keys themselves
  fetched from the machines; that needs the group and the channel to
  work from digests, and is left until the file is found too unwieldy.

Not in the file yet: reference values for the members themselves, which
do not show evidence yet (7.11).

- **`VirtualEnclave`** implements `KeyEnclave`. `capabilities()` reports the
  threshold, the party count and which modes are available.
- **`Party`** holds one share per key. The share and the party's long-term
  identity key are stored through the party's *local* `enclaveme` enclave
  (HardwareSealed / TeeMemory where available, Software otherwise), using the
  normal key store (5.7).
- **`Transport`** is a small blocking trait, the same shape cb-mpc uses, so
  it fits the sync API and callers can substitute their own:

  ```rust
  pub trait Transport {
      fn send(&mut self, to: PartyId, msg: &[u8]) -> Result<()>;
      fn receive(&mut self, from: PartyId) -> Result<Vec<u8>>;
  }
  ```

  The built-in transport is TCP with the session layer in 7.5.
- **`Scheme`** is the internal trait each protocol engine implements (keygen,
  sign, refresh rounds as a state machine), keeping engines swappable (7.6).
- **The policy hook** is a function the application gives its `Party`. It
  is called before the party takes part in anything, with who is asking
  (their verified evidence and identity), what for (the operation, a label
  and a request payload the application defines), and returns yes or no.
  The request is bound into the session transcript, so a party's approval
  cannot be reused for a different request (2.1).
- **Rollback-proof state** is a separate small primitive, not part of
  `KeyEnclave` (2.1). An enclave that keeps a counter or a budget stores
  its state itself and registers each change with the parties: an id, a
  number higher than the last, and a digest of what it stored. A party
  accepts a version only if it is newer than what it holds. A change
  counts once more than half of the parties have accepted it; after a
  restart the enclave asks them for the latest version and refuses to run
  on anything else. Quorums must overlap (more than half the parties), or
  two halves could each be shown a different history. The parties see
  numbers and digests, never the state. Built as `enclaveme::mpc::State`
  (7.12).

What exists so far is narrower than the rest of this sketch. The
long-running party is `enclaveme_mpc::member::Member`: it holds a share
of each of the group's keys, sealed by its machine's own enclave, and
answers its combiner (7.11). The virtual enclave is
`enclaveme_mpc::combiner::VirtualEnclave`, a `KeyEnclave`; the
`enclaveme::mpc` front above puts both together from the file, behind
the facade's `mpc` cargo feature, with `refresh`, `reshare`, `backup` and
`forget_backup` for the lifecycle below. The policy hook is `Member::approve`, and what it is
shown of each use is in 7.11. There is no `Transport` trait: with two sides to every
exchange, the channel of 7.5 over any byte stream is enough, and the
combiner is given a function that opens a connection to a member.
`capabilities()` does not report the threshold or the party count.

Key lifecycle:

- **Generate** — dealerless DKG for Threshold keys; dealt (by the combiner)
  and verifiably shared for SharedAtRest seeds.
- **Use** — sign / decapsulate, each run under a unique session id.
- **Refresh** — every party gets a new share of the same key and forgets
  the old one, so shares stolen at different times cannot be combined.
  For SharedAtRest keys the combiner deals the secret again (7.11). For
  Threshold keys, which are never put together, it will be dealerless.
- **Reshare** — add, remove or replace parties, or change *t*: the same
  step, dealt to another group.
- **Backup** — for SharedAtRest keys, a second dealing of the secret to a
  second group, whose members are needed only when the backup is made and
  when it is used (7.11). Each checks its share, so a backup is known to
  be good without trusting whoever holds it. For Threshold keys, where
  nobody can deal, each share would be verifiably encrypted to a backup
  key (the PVE idea from cb-mpc) with ML-KEM; that waits for a proof that
  is post-quantum sound (7.6).

### 7.5 Channels between parties

MPC protocols assume authenticated, confidential channels and are broken
without them. Shares in transit are also a harvest-now-decrypt-later target,
so the channel must be post-quantum even when the key being protected is
classical.

Specified in `crates/enclaveme-mpc/SPEC.md`, section 3, and built as
`enclaveme_mpc::channel`. In short:

- Each party has a long-term ML-DSA-87 identity key, listed in its group
  (7.10). The private half can stay in the party's own enclave: the channel
  asks only for something that signs.
- The channel is **TLS 1.3 with every choice fixed**: X25519 + ML-KEM-768
  key exchange, ML-DSA-87 signatures, AES-256-GCM, and nothing else
  offered or accepted, so there is nothing to be downgraded to.
- Identity keys are used directly, as raw public keys (RFC 7250), with no
  certificates. The side that connects must already know the other side's
  key and accepts exactly that key. It may prove an identity of its own,
  or stay anonymous: an enclave asking for a share is known by its
  evidence, not by a key (7.9).
- No resumption, tickets or early data. The key-exchange keys are fresh
  for each channel, so stealing an identity key later opens no past
  traffic.

Decision: **the channel is TLS 1.3, through `rustls`, not a protocol of our
own.** A first version was our own handshake, in the shape of SIGMA-I with
a KEM. It was replaced before it was merged: a handshake nobody else has
analysed was the largest unreviewed risk in the crate, and TLS 1.3 now has
what we need, with hybrid key exchange standardised (RFC 10024) and ML-DSA
authentication implemented. What our code adds is configuration and the
check that a key is the expected one. Three costs, all accepted:

- `rustls` takes its cryptography from `aws-lc-rs`, which is C and
  assembly. `enclaveme-mpc` therefore needs a C compiler to build, the one
  exception to pure Rust in the project (6.5).
- The key exchange is ML-KEM-768 with X25519, security category 3, where
  the project's default is category 5. RFC 10024 defines P-384 +
  ML-KEM-1024 for TLS, but `rustls` does not offer it yet; the channel
  moves to it when it does. A share released to an enclave is not
  affected, since it is also encrypted to the enclave's own key (7.9). A
  share on its way from the dealer to a party is protected by the channel
  alone.
- ML-DSA in TLS 1.3 is specified by an IETF draft that has been submitted
  for publication but is not yet an RFC.

**Identity keys vouched for by evidence.** Specified in `SPEC.md`,
section 7, and built as `enclaveme_mpc::vouch`. An identity key says who,
not what code. The side that opens a channel can add that: it sends an
attestation that its identity key is held in the enclave it runs in, with
the hardware's evidence, made for that channel. The other side checks the
evidence against its policy and that the key is the one the TLS handshake
proved. From then on it knows the caller by what it is, without having
been told its key beforehand. This is the Oak Session pattern (section 3)
over TLS.

Decision: **the evidence is tied to the channel with the standard TLS
channel binding** (`tls-exporter`, RFC 9266), used as the attestation's
nonce. Evidence for one channel is refused on any other, and nothing of
our own is added to TLS. The cost is one piece of evidence from the
hardware for each channel.

**Members that show their own evidence.** The side that answers a
channel, a member of a group, is known by its identity key, which the
combiner has from the group. Where members run in TEEs of their own, the
combiner can ask each to vouch as well (`SPEC.md`, 7.4): the member
answers with an attestation of its identity key for the channel's
binding, and the combiner checks it against a policy for the group's
members before it sends a share or asks for one. Built as
`Member::showing` and `Combiner::members_attested`, and as an optional
`[members]` section of `group.toml`.

Decision: **a member shows its evidence only when asked, and only to its
combiner.** Asking is the combiner's choice, one policy for each group
it reaches. A member that does not pass is treated as one that cannot be
reached, so a key is made only if every member passes and used only if
*t* do. The request is behind the sender rule, because evidence can name
the machine and hardware makes it slowly. The statement is the same one
the combiner makes for itself, on the same binding: each is about the
key of the end that made it, so neither can be passed off as the other.
A member's TEE must keep the identity key inside it and across restarts.
`detect()` gives such an enclave in an SEV-SNP VM, whose keys are derived
from the hardware's key for the VM (5.5, decision 84), and `Config::tee`
makes one over a TEE of the application's own. A TDX VM has no key to
derive from, so its members cannot do this until key release (2.1).

### 7.6 Implementation: our own MPC library

Decision: **`enclaveme-mpc` is our own pure-Rust implementation**, in the
role cb-mpc plays for classical cryptography but aimed at post-quantum keys.
cb-mpc is not linked or wrapped. This is the long pole of the project: it
needs research into PQ MPC primitives before it needs code, and it is the one
place where `enclaveme` implements cryptographic protocols itself.

Two tracks run in parallel so that a usable virtual enclave does not wait
for the research.

**Track A — engineering, no new cryptography.** Everything in 7.4 and 7.5
that rests on well-understood building blocks: verifiable secret sharing,
attested secret release, the SharedAtRest mode, party channels, refresh,
reshare, backup and rollback-proof state. Built on RustCrypto primitives.
Decision: this is built early, directly after the minimal verifier
(section 13), and before any Track B code. The Composite mode is the one
part of Track A that waits (7.2).

**Track B — research into PQ MPC primitives.** The goal is Threshold-mode
(never reassembled) ML-DSA and ML-KEM. Work items, each starting with a
written survey before any implementation:

| Area | Question to answer | Starting points |
|---|---|---|
| Threshold ML-DSA | Which scheme gives signatures that verify with an *unmodified* FIPS 204 verifier, with dishonest-majority security for *n* ≤ 5, at what round and abort cost? | 2026 literature: Celi et al. (USENIX Security '26, small groups), Quorus 2.0 (honest majority, any *n*), masked-Lagrange reconstruction |
| Threshold ML-KEM decapsulation | Is decapsulation under dishonest-majority MPC practical for *n* ≤ 5, including the re-encryption check? Or is a hybrid with a threshold-friendly KEM the better answer? | Generic secret-sharing MPC over the decapsulation circuit |
| Lattice DKG | Dealerless generation of ML-DSA / ML-KEM keys whose public key is standard-format | Follows from the scheme chosen above |
| PQ building blocks | PQ replacements for what cb-mpc gets from classical assumptions: base oblivious transfer, commitments, zero-knowledge proofs. Paillier-based techniques do not carry over. | Hash-based commitments; OT extension is symmetric-key and needs only PQ base OTs; lattice or hash-based proofs |
| Verifiable backup | A PVE equivalent whose encryption is ML-KEM and whose proof is PQ-sound | Cut-and-choose over hash commitments as a baseline |
| Side channels | Constant-time behaviour of rejection sampling and share arithmetic under MPC | `dudect`-style testing, as cb-mpc does |

Entries in the "starting points" column are leads to evaluate, not chosen
designs.

Rules for Track B code:

- Lives behind an `experimental` feature and a distinct protection mode
  (`ThresholdExperimental`) until reviewed. Never selected by default.
- Outputs must interoperate with standard verifiers and decapsulators; no
  custom signature or ciphertext formats.
- Each protocol has a written specification in the repo (as cb-mpc does)
  before it is implemented, and known-answer plus adversarial tests.
- Nothing from Track B is described as production-ready before an external
  cryptographic review. Decision: a review will be commissioned; until then
  the whole project is labelled an experiment (section 12).

**Requirements for threshold ML-DSA and ML-KEM (decision):** secure against a
**dishonest majority** (up to *t − 1* of *t* participants malicious, any *t ≤ n*),
for **up to 5 parties**. This rules out honest-majority schemes such as
Quorus 2.0 and makes the Celi et al. scheme the first candidate to evaluate:
its authors describe it as dishonest-majority, for up to six parties, with
standard-verifiable output (6.4). The survey must confirm that from the
paper and establish its cost at ML-DSA-87. Threshold ML-KEM decapsulation has the same two requirements,
which constrains the choice of generic MPC framework to one with
dishonest-majority (malicious) security. The 5-party cap applies to PQ
Threshold mode only; SharedAtRest has no such limit.

**Classical threshold signing (decision):** not in the default path. If
and when Composite mode is built (7.2), its classical half reuses the
existing pure-Rust `frost-*` crates rather than an in-house implementation,
on **Ed448** (`frost-ed448`), chosen over Ed25519 because the NSA advisory
may be pointing at 256-bit curves (6.4, 10.1). The Ed448 crate is much less
widely used than its Ed25519 sibling and has not been audited, which is the
main reason Composite is not the default. Threshold ECDSA is not planned
for now. FROST may be replaced by in-house code later if there is a reason
to; nothing in the `Scheme` trait depends on it.

### 7.7 Security assumptions

- Fewer than *t* parties are corrupted at the same time (between refreshes).
- **Users run all of their own parties** (decision). The project provides
  the party software, not a hosted co-signing service; a phone's co-signer is
  a server its owner or their organisation operates.
- Parties are independent in practice: separate machines, credentials and,
  ideally, operators and TEE vendors. *t*-of-*n* on one host is not a virtual
  enclave.
- Channels are authenticated (7.5) and every protocol run has a fresh session
  id.
- Availability is not guaranteed: *n − t + 1* unavailable or misbehaving
  parties stop the key from being used.
- A share is in its party's memory while a protocol runs. Sealing protects it
  at rest only, unless the party is itself in a compute TEE.
- SharedAtRest and Composite additionally trust the combiner during use and
  the dealer during generation. With an attested combiner, that trust is in
  the combiner's TEE and in the attestation that identifies it, which is
  classical today (10.1).
- Operations are network round-trips: expect milliseconds to hundreds of
  milliseconds per signature, not microseconds.

### 7.8 Verifiable secret sharing

Decision: a secret is split with **Shamir's scheme over a prime field, and
made checkable with hash commitments and one challenge derived by
hashing**. The specification, with the argument for why it holds and a test
vector, is `crates/enclaveme-mpc/SPEC.md`, section 1; it was written before
the code, as 7.6 requires of every protocol.

The usual ways to make Shamir's scheme checkable do not fit. Feldman's
publishes values from which a quantum computer recovers the secret, which
is not acceptable for a post-quantum seed. Pedersen's keeps the secret safe
regardless but lets a dealer with a quantum computer cheat, and brings an
elliptic curve into a path that otherwise has none. The scheme chosen uses a
hash function and field arithmetic, and nothing else:

- The dealer picks the secret's polynomial and a second, random polynomial
  of the same degree, the mask. For each party it publishes one hash, over
  that party's share, the mask's value at the same point, and a secret
  random salt.
- A challenge is derived by hashing all of those. The dealer publishes the
  mask plus the challenge times the secret's polynomial, as exactly as many
  coefficients as the threshold. The mask hides the secret in it.
- A party checks its own share against that polynomial and its own hash,
  alone. If a dealer hands out shares that do not lie on one polynomial of
  the right degree, the check fails for someone, except with a probability
  around 2^-256.
- The combiner runs the same check on every share it is given, so a wrong
  share is never used and its party is named. Any quorum of shares that
  pass gives the same secret.

Rules that go with it:

- **Everyone accepts, or the dealing is redone.** A dealing comes into use
  only when every party has checked its share against the same dealing.
  There is no complaint round.
- **Every dealing and every share carries a version.** A change of scheme
  is a new version, and a secret moves to it by **reshare** (7.11): a quorum
  releases to an attested enclave, which combines and deals again. This is
  the way forward if a better post-quantum scheme is standardised (NIST's
  threshold call is collecting candidates), and the way to change the
  threshold or the parties.
- **Nothing published about a secret rests on elliptic curves or
  factoring.**

The field is the integers modulo the order of the P-384 group, used purely
as a prime field because a constant-time implementation is already a
dependency; no curve point is computed. Secrets are 32 bytes, which is what
every key in `enclaveme` is derived from.

The construction is published work, not ours: it is the scheme Π_LA of
Baghery's Π framework (IACR ePrint 2023/1669), which builds on Gennaro,
Rabin and Rabin (1998). The specification has been compared with the paper
line by line; the core is identical and the differences are listed there
(SPEC 1.10). The one that matters: the paper assumes that more than half the
parties are honest and settles disputes with a public complaint round, which
guarantees that a dealing completes. We allow any threshold and redo a
dealing that anyone rejects, which keeps the guarantee that a dealing fixes
one secret and gives up the guarantee that it completes.

### 7.9 Releasing a share to an attested enclave

Specified in `crates/enclaveme-mpc/SPEC.md`, section 2, and built as
`enclaveme_mpc::release`. In short:

1. The enclave asks the party for a challenge.
2. The enclave attests one of its KEM keys (5.9), with a nonce that is a
   digest of the challenge, the dealing asked for and the request's
   payload. The hardware's evidence therefore covers the whole request.
3. The party checks the challenge is its own and unused, verifies the
   evidence against its policy with `enclaveme-verify`, checks the key is
   the attested one, and runs the application's check (the policy hook of
   7.4) on what the evidence showed and the payload.
4. The party encapsulates to the attested key and seals its share under
   the result. Only that enclave can open it.
5. The enclave checks the share against the dealing (7.8) and, with
   enough of them, combines.

This step turned out not to need the channel of 7.5. The request cannot be
altered, because the evidence covers it. The share cannot be read, because
it is encrypted to the attested key with a post-quantum KEM. And the party
does not have to prove who it is, because its share either checks against
the dealing or is thrown away. What the enclave does need is the right
dealing, from somewhere it trusts, such as its own measured image.

Carried over a channel (SPEC section 4: `Party::serve` on one side,
`release::ask` on the other), two things are added: the enclave knows
which party answered, and the request's payload, otherwise authenticated
but readable, is hidden from the network. The party's decision does not
change. The enclave opens the channel without an identity.

Decision: **roles (2.1) move to milestone 4.** With release as the only
operation there is nothing for a role to tell apart, and the application's
check already sees every request. Resharing gives the second operation.
They are built in 7.11.

### 7.10 Groups and delivering shares

Specified in `crates/enclaveme-mpc/SPEC.md`, section 5, and built as
`enclaveme_mpc::group`.

A **group** is the threshold and the parties' identity keys, in order. Its
id is a digest of all of it. The dealer opens a channel to each party,
proving its own identity key, and sends the share and the dealing. The
party checks that the sender is its dealer, that the group is its own and
that the share checks against the dealing (7.8), and answers with an
**acceptance**: its signature over the group's id, the dealing's id and
its own number. The dealing is in use when the dealer holds an acceptance
from every party, which anyone can check from the group, the dealing and
the acceptances. This is the "everyone accepts, or redo" rule of 7.8 made
concrete.

A party takes shares only from the dealer it was told to expect, so that
nobody else can replace its share. Acceptances say that the parties hold
consistent shares of one secret; they say nothing about which secret.

### 7.11 Keys held by a group

Specified in `crates/enclaveme-mpc/SPEC.md`, section 6, and built as
`enclaveme_mpc::member` and `enclaveme_mpc::combiner`. This is the
SharedAtRest mode of 7.2 behind the ordinary `KeyEnclave` API.

**The combiner** makes a 32-byte secret, deals it to the group (7.8, 7.10)
and forgets it. For every signature, decapsulation or seal it asks members
for their shares (7.9) until it has *t*, puts the secret back together,
uses it once and forgets it again. What it keeps for a key is the dealing,
which is public, and the public key.

Decision: **the combiner is a seed source.** Every backend that cannot run
ML-DSA or ML-KEM in hardware already works the same way: something
produces a 32-byte seed on demand, and `SeededKeys` in `enclaveme-core`
does the records, the algorithms and the sealing. A TPM unseals the
seed; the virtual enclave collects it from the group. So the virtual
enclave is `SeededKeys<Combiner>` and adds no key-handling code of its
own. The one change to the core is that a seed source is told when a
secret is no longer wanted, so that deleting a key reaches the members.

**A member** holds any number of shares, one for each dealing, each sealed
by its own machine's enclave and kept in its key store. It answers one
caller only, the holder of the combiner's identity key, and will take a
share, release one, or forget one.

Decision: **a member knows its combiner by evidence, by key, or both.**

- *By evidence* (`Member::attested`): the combiner vouches for its
  identity key on every channel (7.5), and the member answers whoever
  meets its policy. Nothing about the combiner is set up on the members,
  so a confidential VM whose keys last only as long as the process is
  still the combiner after a restart. This is the way to run the attested
  combiner that 7.2 makes the default. The policy has to ask for a level
  above none on both axes and name the code, or the member refuses to
  start: otherwise anyone could be its combiner.
- *By key* (`Member::new`): the member is given the combiner's identity
  key and answers only its holder. With a policy that asks for nothing,
  this is the explicit opt-in of 7.2 for a combiner with no TEE; the
  identity key is then all that guards the shares.
- *Both*: by key, with a policy that cannot be met without evidence. The
  combiner must then hold the key and vouch for it. That pins the combiner
  to one machine as well as to its code.

By evidence alone, "the combiner" is any machine that runs the named code
in a good enough place, whoever operates it. The code must decide for
itself whom it serves; the group's keys are as available as that code
makes them.

Decision: **a member's own checks see who is calling.** For each channel
a member knows the caller's identity key, the address the connection came
from, and what the caller's evidence showed when it vouched (5.6's extra
fields included). A check on the caller (`Member::admit`) is asked about
every request, so it covers taking and forgetting shares as well as
releasing them; the check on a release (`Member::approve`) is shown the
same caller next to the key that is asked for. With SEV-SNP's chip id
this holds a combiner known by evidence to one machine, with no key to
set up and nothing to redo after a restart.

These checks only narrow. A member still has to know its combiner by key
or by evidence, and a caller that fails the check is answered exactly as
any other stranger. The address in particular proves nothing: it is the
last hop's, a proxy's or a gateway's where there is one, and a Nitro
enclave has none of its own. It is there to turn away what should never
have arrived.

Decision: **deleting a key means the members forget.** The combiner asks
every member, and the key counts as deleted once *n* − *t* + 1 have
confirmed, because fewer than *t* shares are then left. Until then the
combiner keeps its record and the caller gets an error.

Decision: **making a key needs every member; using it needs *t*.** If a
member cannot be reached when a key is made, there is no key, and the
members that did take a share are told to forget it (7.8).

Decision: **refresh and reshare are the combiner dealing the secret
again.** The combiner collects *t* shares as for any use, deals the same
secret afresh, and once every member of the receiving group has accepted
the new dealing it records that dealing and has the old shares forgotten
(specification, section 8). The receiving group is the same group for a
refresh and another one for a reshare. Nothing new is sent: a member sees
a release, a share to take and a share to forget.

- **It exposes nothing that was not exposed already.** A SharedAtRest
  secret is whole at the combiner each time it is used, so dealing it
  again there adds no new place to trust. A refresh in which nobody holds
  the secret would buy nothing for these keys, and is left for Threshold
  keys, which need one.
- **Old shares and new do not add up.** Each dealing has its own random
  polynomial, so fewer than *t* shares of each of any number of dealings
  say nothing about the secret. Someone collecting shares one machine at
  a time has to get *t* of one dealing before it is replaced.
- **Everyone accepts, or nothing changes** (7.8). So a refresh needs every
  member. A member that is gone for good is replaced by a reshare, which
  needs *t* of the old members and all of the new.
- **A member that leaves is asked to forget and not relied on.** Fewer
  than *t* members that leave hold fewer than *t* shares of a dealing the
  others have forgotten.

Decision: **the combiner writes a dealing down before any share of it
leaves.** Its record for a key names the group that holds it, the dealing
in use, and the dealings that were replaced or abandoned and of which a
member may still hold a share. The record is switched to a new dealing in
one step, and only afterwards are the old shares forgotten. A combiner
that stops at any point therefore finds a key it can use and a list of
what to clear up, and a member that could not be told to forget is asked
again at the next refresh. For this the key store gained `replace`, which
swaps a record whole, and a seed source gained `renew`.

Decision: **every request for a share says what it is for.** The payload
of a release request (7.9), which the combiner's evidence already covers,
is a *purpose*: the operation (sign, decapsulate, seal, unseal, or deal
the key again), a subject, and a note (specification, section 9). The
subject is the SHA-512 digest of the message, ciphertext or blob, or the
id of the group a key is being dealt to. A member refuses a request whose
payload is not a purpose, and its check (`Member::approve`) is shown the
purpose with the caller and the key.

- **The digest, not the message.** A member is not sent what is signed or
  decrypted, which may be large or private. An application whose members
  must see more puts it in the note.
- **The note is the application's.** It is up to 64 KiB the library does
  not read: a ticket, a warrant, signatures of the people who approved.
  The application on the combiner supplies it through a function it gives
  when it connects (`connect_with`), which is shown the purpose and
  returns the note. `KeyEnclave` is unchanged: a signature is still
  `key.sign(message)`.
- **A purpose is the combiner's word.** With *t* shares the combiner has
  the key and could do something else with it. What makes the purpose
  true is the combiner's code, which the members know by its
  measurements; so per-use approval is worth what the combiner's evidence
  is worth, and nothing at level `"none"` beyond the operator's word.
- **`SeedSource::recover` is told the use**, so that a source that asks
  someone else for the secret can say why. The local sources ignore it.

Decision: **a role is the member's own setting.** A *full* member gives
its share for any purpose; a *recovery* member only for dealing the key
again. The member enforces it before the application's check, with a
status of its own (`08`: not for this purpose). The role is not part of
the group's id: it binds nobody but the member, who would have to be
trusted to keep it either way, and a role can then change without the
keys being dealt again. The combiner may be told the roles so as not to
ask in vain. A recovery share is the one to keep offline or with someone
else: it brings a key back when a full member is lost, and cannot help to
use it. More roles are left until something needs them.

Decision: **a key moves only to a group its members know.** For "deal
again" the subject is the receiving group's id, and a member gives its
share only if that is its own group or one it was told of. A combiner
alone can therefore refresh a key but not move it to members of its own
choosing: *t* of the holders must have been told of the new group, each
by its own operator. Members that stay are started with the new file and
know both; a member that leaves is told with `moving_to`.

Decision: **a backup is a second dealing, to a second group.** The
combiner collects *t* shares as for any use and deals the same secret
again to a backup group, without retiring anything (specification,
section 10). The backup's members check and accept their shares like any
member, and are needed again only to restore: a reshare that takes the
secret from the backup's shares when the group that held the key cannot
be reached. No new messages, and nothing new in a member.

- **Why not shares encrypted to a backup key** (the earlier plan, from
  cb-mpc's PVE). To let anyone but the key's holder check such a backup
  takes verifiable encryption, and a post-quantum-sound one is still
  research (7.6). A SharedAtRest secret is whole at the combiner each
  time it is used, so the combiner can simply deal it again, and each
  holder checks its own share against a hash commitment. The price is
  that the backup's machines must be running when the backup is made.
- **A backup does not go stale.** It is a dealing of the same secret, so
  refreshing or moving the key leaves it good. It is also not refreshed
  by them: making the backup again is what replaces its shares.
- **It makes an old copy of the records enough.** Restoring needs the
  combiner's records, which are public. Any copy taken since the backup
  was made will do, however often the keys were refreshed afterwards.
  That is the first answer to "an old copy of the combiner's records
  loses the keys".
- **The same say for the members.** A backup is "deal again" to the
  backup group, so the key's members must have been told of that group,
  and the backup's members of the group a restore goes to. A combiner
  alone can do neither.
- **A backup is the key.** *t* of its members with a combiner they accept
  have every key. They get the recovery role, so the shares are for
  dealing again only, and are best kept apart and offline.
- **A key with a backup is not deleted** until the backup has been
  forgotten, which needs its members. Otherwise "deleted" would mean
  "still held by the backup".

What this step leaves open, each written into the specification's "what it
does not give":

- **One approval opens the whole key for a moment.** A member that
  approves one signature gives the combiner its share of the signing key.
  Only Threshold keys (6.3), which are never put together, change that.
- **Each member decides alone.** It does not learn who else was asked,
  and nothing counts uses, limits their rate or delays them. The state
  for that is there now (7.12), and nothing is built on it yet.
- **A member does not check an approval itself.** It hands the note to
  the application's check. Signatures by named approvers over the
  purpose are now ready-made (7.14); anything else is the application's.
- **Members vouch only where a TEE keeps their keys.** A member is
  known by its identity key, listed in the group, and can show its
  evidence as well (7.5). Of the TEEs that `detect()` finds, only an
  SEV-SNP VM keeps keys across restarts (5.5), which a member needs for
  its shares; a TDX VM does not.
- **Vouching has not met real hardware.** The tests have no evidence to
  give, so they exercise the messages with a policy that asks for none.
- **The combiner's records are not backed up by this.** While the
  holding group is there they are made again from its members, and the
  backups from the backup's members (7.13). When the holding group is
  lost too, the application's copy is all that says what the backup's
  shares are of.
- **A restore does not reach the group that was lost.** Its machines are
  not asked to forget. If they were out of reach and not gone, *t* of
  them still hold the key.
- **A backup needs its members running when it is made.** A backup to
  keys alone, with nobody there, needs the verifiable encryption of 7.6.
- **An old copy of the combiner's records is out of date.** After a
  refresh, a copy from before it names shares the members have forgotten.
  Rebuilding (7.13) brings it up to date from the holding group. Restoring
  from a backup with an old copy still brings back the keys as that copy
  knew them.
- **Refreshing is not scheduled.** It happens when the application asks.
- **One connection per member per use.** Nothing is kept open or done in
  parallel.

### 7.12 State that cannot be put back

Sealing shows that an enclave wrote a state, and not that it is the
latest one it wrote: whoever runs the machine can put back last week's
file, and the attempts are unused again. The members of a group therefore
remember which version of each of their combiner's states is the latest
(specification, section 11).

```rust
let local = enclaveme::detect()?;
let mut attempts = enclaveme::mpc::State::open(&local, "group.toml", "attempts")?;
let used = attempts.get().map_or(0, |value| value[0]);
attempts.set(&[used + 1])?;                    // count the attempt, then make it
```

`open` fails with `Error::RolledBack` if the copy on this machine is not
the latest the members were told of. The members are asked nothing more
than that: they see an id, a number and a digest, never the value.

The common case is ready made. A `Budget` is a state that holds how much
has been spent of a limit the application gives:

```rust
let mut attempts = enclaveme::mpc::Budget::open(&local, "group.toml", "pin-attempts", 10)?;
attempts.spend(1)?;                            // fails with LimitReached after ten
if pin_is_right { attempts.reset()?; }
```

Decision: **more than half of the members, and stored before told.** A
version is a number that only goes up and a digest. The combiner stores a
new state, tells every member, and acts on it only once more than half
have taken it. When it starts it asks every member what they hold, needs
more than half to answer, and refuses its stored state if any answer is
newer, or has the same number and another digest. Two sets of more than
half share a member, and a member's number never goes down, so a recorded
version is always found.

- **Stored first.** Whatever a member was told of is already on the
  combiner's disk. A combiner that stops between storing and recording
  finds the new state when it starts and records it then; it is never
  locked out by its own crash.
- **Any one newer answer refuses.** The combiner does not weigh answers
  or wait for a majority to disagree with it. A member is trusted not to
  invent versions, as it is trusted to keep its share.
- **The threshold is not used.** How many members must be reached to
  record a state is about overlap, not about secrecy, so it is more than
  half whatever *t* is. Recovery members count: they remember versions
  like any other.
- **The digest is of the sealed bytes.** A digest of a counter can be
  guessed by a member; a digest of a sealed blob cannot, and it ties the
  version to that one blob.

Decision: **answers are not signed.** The earlier plan had each party
sign what it accepted. The only one who has to believe an answer is the
combiner, which hears it over a channel that already says which member is
speaking (7.5). A signature would be for showing somebody else that a
version was recorded, which nothing needs yet, and costs an ML-DSA
signature per member per change.

Decision: **the value is sealed by the group.** `State` keeps the value in
the combiner's store, sealed with the group's sealing key and with the
state's id and number under the seal. A combiner in a confidential VM,
whose own keys do not outlast the process, can therefore keep state. A
record that does not unseal is nobody's writing, and the members are not
told of it; otherwise whoever holds the disk could write a version no
member has heard of and have it recorded over the real one.

Decision: **a budget is the one limit the library makes.** Attempt
counters, privacy budgets and totals paid out are all "spend, and never
unspend", and the mistake to be made with them is to act before the
spending is recorded; `spend` returns only once it is. The limit is not
stored: the application's code gives it each time, and the members know
that code by its measurements. Limits on rate and delays need a clock
the enclave can trust, and are left to the application until there is
one.

Decision: **the combiner's records of its keys are not kept this way.**
They are public and not sealed (7.11), so whoever can put an old record
back can also write it with a newer number, and a version would catch
only an honest mistake. Sealing them would put the group's sealing key
into every use of every key, and into every restore before the keys it
restores. An old record fails: it names shares the
members have forgotten. The members say which dealings they hold, and the
record is made again from them instead (7.13).

What this step leaves open, each written into the specification's "what it
does not give":

- **One member can stop a state.** A member that answers with a version
  it was never told of makes the stored copy look old, for good. Losing
  a key takes more members than that.
- **Enough members put back too.** A member's versions are a file on its
  machine. If every member took the latest version, more than half of
  them have to be put back as well. If only just over half took it, one
  is enough (two, when the group is even).
- **It notices and does not repair.** A state that fails stays refused,
  and the members hold no copy. What a fresh start means is for the
  application, under a new name.
- **Versions do not move with the keys.** After a reshare the new group
  knows of no states. Opening each state with the new file records it
  there; until then an old copy would pass.
- **One writer.** Of two processes that change the same state, the one
  that finds the other's writing stops. If both write at the same moment
  the state is refused for both from then on.
- **A second combiner can stop the first.** Whoever passes for the
  combiner can record a higher number for a state.
- **No limit is tied to a key.** A `Budget` is spent by the
  application's code, before it uses a key or instead of using one. The
  library does not count the uses of a key itself, and has no rate
  limits or delays.
- **Not for every message.** A change is a request to every member and a
  use of the sealing key.
### 7.13 Records made again from the members

Specified in `crates/enclaveme-mpc/SPEC.md`, section 12, and built as
`SeededKeys::rebuild` (`VirtualEnclave::rebuild`) and
`enclaveme::mpc::rebuild`.

```rust
let local = enclaveme::detect()?;
let done = enclaveme::mpc::rebuild(&local, "group.toml")?;   // after a lost or restored disk
assert!(done.is_complete());
```

The combiner's records (7.11) are public, and until now they were the
only thing that said which dealing of a key is in use. Losing the
combiner's disk lost the keys; putting back an older copy lost the keys
refreshed since, kept keys deleted since and missed keys made since. Both
are now repaired from the members.

Decision: **the members are the authority on which dealings exist, and
the combiner's records are a copy.** Each member answers two new
questions from what it holds, without unsealing anything: which keys it
holds shares of, by their contexts (`08`), and which dealings of one key
(`09`). A dealing is public, so the answers reveal only which keys exist,
which a member learns anyway when it takes a share. The questions are
behind the sender rule like every other request.

Decision: **a record is current, rebuilt, or gone.**

- *Current*: it names a dealing that *t* members hold, and lists among
  its retired dealings every other dealing they could use. Nothing
  changes, so rebuilding is cheap enough to run at every start.
- *Rebuilt*: otherwise, and if some dealing of the key is held by *t*
  members, the combiner puts the secret together from the most widely
  held, as "deal again" to its own group, and deals it again. Before any
  share leaves, the record names the dealing the secret came from and
  retires everything else it found or the old record named; once every
  member has the new dealing it is in use. Then the rest is cleared up.
  So one rebuild reconciles everything, and needs only *t* members: if
  one is missing, the key is used from the old dealing until the next
  refresh.
- *Gone*: every member answered, and no dealing has *t* holders. That is
  exactly the state a removed key leaves (7.11), so the record of a key
  deleted since an old copy was taken is removed, and its name is free.
  With a member unaccounted for, nothing is decided.

Decision: **a rebuilt key must keep its public key.** Where a record
exists, the secret put back together must have the record's public key,
or the record is left as it was and the key is reported as failed. What
was signed, encrypted to or sealed under the key stays valid.

Decision: **a key is not made again under a context the members hold.**
Making a key now first asks every member which dealings of its context
they hold, and refuses with `KeyExists` if *t* hold one. Without this a
combiner that lost its records would make a second sealing key the first
time it sealed, or a second key under a name in use, and the two secrets
could not be told apart afterwards. Leftovers of a removed key, held by
fewer than *t*, are forgotten instead.

Decision: **rebuilding is for the group that uses the keys.** A combiner
that is moving keys or backing them up does not rebuild, and a record
that names its group as a backup's holder is not rebuilt as the key's.
A record naming another group is taken as one from before a reshare to
this one, and brought up to date.

Decision: **a backup is found from its members, and made again.** A
combiner `with_backup_group` (`enclaveme::mpc::rebuild_with_backups`)
asks each backup group's members the same `09` question. Where *t* of
them hold a dealing of a key, the key had a backup there. If the record
names that dealing, it is kept; if not, as for a record made from
nothing, the backup is made again exactly as `backup` makes it: the
secret is collected from the holding group as "deal again" to the backup
group, its public key checked against the record's, and dealt to the
backup's members, with everything they held retired first and forgotten
after. Where every member of the backup group answered and none holds a
usable dealing, the key has no backup there and a stale record's backup
is struck off. So a key made after the last backup, or whose backup was
forgotten, is not given one.

- **Why not adopt the dealing the backup's members report.** A dealing
  carries no public key, so nothing outside the backup's *t* members
  could check that it is of the key's secret. A record built on their
  word could make a later restore bring back a different key, which
  would only show when the holding group is already gone. Dealing again
  costs one more collection from the holding group, and ends with a
  backup known to be whole, as 7.11 requires of every backup.
- **Why not make a backup for every key.** A key with no backup may be
  one made after the last backup, or one whose backup was forgotten on
  purpose. The backup's members are the record of which keys had one.
- **Making a backup forgets what no record names.** `backup` now asks
  the backup's members what they hold of each key first, and retires
  whatever the record does not name. Run after a rebuild that did not
  ask them, it replaces the old backup and has it forgotten, instead of
  leaving shares of the key with them that no record lists.
- **Asked only when told.** Backup groups are kept switched off, so
  `rebuild` does not ask them; `rebuild_with_backups` is for after a
  loss, and needs *t* of each backup's members to answer before anything
  changes, and all of them to make a backup again.

Decision: **rebuilding gives back keys, not states.** The key that seals
comes back, so a `State` that is still on the disk opens; whether it is
the latest is still for the members' versions to say (7.12). A lost state
stays lost, and an older copy is refused after a rebuild as before. The
tests put back an older copy of the combiner's whole disk and check that
the keys come back and the budget does not.

**Why the threat assumptions are the ones the group already makes.** A
member is trusted to keep its share and to forget it when told; here it
is trusted, in the same way, to say truthfully which dealings it holds.
One member cannot mislead a rebuild: a dealing only it reports is not
usable, and a dealing it hides is reported by the others. *t* members
together could report a dealing of their own under a key's name, and
where no record remembers the public key it would be taken for the key;
*t* members could already use the key, and the public-key check closes
this wherever a record, even an old one, survives. The combiner's disk
remains untrusted for integrity: deleting it or rolling it back now costs
a rebuild and loses nothing, and a rolled-back `State` is still refused.

Decision: **a passkey gives an approver's key through its PRF, not its
signatures** (specification, 13.9; `approval::PasskeyApprover`). A
YubiKey, or any authenticator with WebAuthn's `prf` extension (CTAP2's
`hmac-secret`), returns 32 bytes for an input only after a touch and a
PIN or biometric. The approver's ML-DSA seed is derived from them, the
key made, the statement signed and the key wiped.

- **Nothing changes at the members.** The approval is ML-DSA, so the
  format, the check and the post-quantum argument are those above. A
  member cannot tell, and need not.
- **Nothing is stored.** The passkey is the key: the same passkey, asked
  the same way, gives the same key, in a browser or from a program
  talking to the security key. The specification fixes the input and the
  `hmac-secret` salt so that both agree.
- **What it costs.** The key is in the approver's process for each
  signature (`HardwareSealed`, 6.3, not `HardwareNative`), and a synced
  passkey is as safe as its sync. Native ML-DSA passkeys would remove
  both; their COSE algorithm ids are an IETF draft and YubiKey's ML-DSA
  is a beta (December 2026), so they wait.
- **Not here yet.** A member keeping its keys on a security key (a
  `SeedSource` over `hmac-secret`, as the TPM's is over its HMAC key,
  8.1). A WebAuthn assertion as an extra factor beside the ML-DSA
  signature, which would show user verification and the authenticator's
  model, needs a new note version.

Decision: **our own CTAP2 client, over USB, Linux first**
(`enclaveme-fido`, the `enclaveme-passkey` program). An approver with a
security key and no browser runs one command per approval: it shows what
is being approved, asks for the PIN and a touch, and writes the approval
(`Approval::to_bytes`, the entry of a note) for whoever collects them.

- **Why not a crate.** `webauthn-rs` and Mozilla's `authenticator` are
  MPL-2.0 (6.5). `ctap-hid-fido2` is MIT but links the C `hidapi`. What
  is needed is small: CTAPHID framing, a little canonical CBOR, the two
  PIN/UV auth protocols, makeCredential and getAssertion with
  `hmac-secret`. It is written here on RustCrypto, and the HID device is
  a file, as the TPM's is.
- **Always with the PIN.** Every evaluation asks for a PIN/UV auth token
  and fails unless the key reports the user verified, so the output is
  always from the secret for verified use (13.9, step 3).
- **Not discoverable.** The credential is made non-resident: the key
  stores nothing, and the approver keeps a small file with the relying
  party, the credential's id and the key's name. The file is not secret.
- **Checked against another implementation.** The key agreement,
  encryption, MACs and the getAssertion request are compared with values
  worked out with Yubico's python-fido2; the whole exchange runs against
  a pretend authenticator written from CTAP 2.1. It has not met a real
  key yet.
- **Linux only so far.** macOS (IOKit) and Windows (`hid.dll`) need HID
  calls of their own; `SecurityKey::over` takes any transport meanwhile.

What this step leaves open, each written into the specification's "what
it does not give":

- **A backup is found only in the groups the combiner is told of**, and
  *t* of a backup's members can hide it, or have one made where there was
  none; they hold the key either way.
- **States are not brought back.**
- **The members' word for which keys exist**, as above, where no record
  survives.
- **The secret is put together to rebuild a key**, as at every use.

### 7.14 Signed approvals

Every member's check (7.11) could already ask for anything in the note,
and the common thing to ask for is that some people agreed: two of the
three release managers signed this build, a second person approved this
payment. This step makes that check ready-made (specification, section
13; `approval::Approvers`, `Member::approved_by`).

Decision: **an approval is a signature over one use of one key in one
group.** The approver signs, under a label of its own, the group's id, the
operation, the subject (the digest of the message, ciphertext or blob, or
the id of the receiving group) and the key's context. The member builds
that statement itself from what it holds and what it was asked, so the
note carries only signatures and who made them; there is nothing in it
to misread.

- **Why the group and the key.** Without the key's context, an approval to
  sign a message with a test key would sign it with the release key.
  Without the group, an approval given for one group's key of a name would
  serve another group's key of the same name. Both are cheap to bind and
  the approver knows both.
- **Terms, signed.** Version 1 had no time and no count, so an approval
  could be replayed for ever (decision 85 replaces that). Approvers now
  sign terms with the use: an expiry, a number of uses and a random id.
  The terms travel once at the head of the note and are inside every
  signature, so the combiner cannot stretch them.
- **Why ML-DSA, and only it.** Approvers' keys are EnclaveMe signing keys,
  in whatever enclave the approver has; the library verifies ML-DSA-87
  and ML-DSA-65 in software. A passkey's own signatures (P-256 or
  Ed25519) would be convenient and are not post-quantum, so a passkey is
  used another way (decision 86, below).
- **The note's length limits the count.** A note may fill what a
  request's payload has left after the rest of the purpose, 65,469 bytes,
  which holds fourteen ML-DSA-87 signatures or nineteen ML-DSA-65. Only
  the *k* needed must fit; the list itself can be as long as wanted. More
  than that would need a longer payload length in the request (2.3), a
  change to every exchange, for a case nobody has yet. A list that needs
  more than fits is refused when it is given, not at the first use.
- **Dealing again is usually exempt.** `not_for(Operation::DealAgain)`
  lets refresh, reshare and backup go ahead with nobody signing; where a
  key may go is still the member's to decide (7.11). Without it each needs
  approvals for the receiving group's id, which suits a key that must not
  move without people agreeing.
- **The check replaces, and composes.** `Member::approved_by` is the whole
  check. An application that wants approvals and something more calls
  `Approvers::approve` from its own check.

Decision: **an expiry on each member's own clock, a count in each
member's own store** (specification, 13.3 to 13.5; `approval::Terms`,
`Approvers::lasting_at_most`, `Approvers::used_at_most`).

```rust
// Whoever asks the approvers: once, within the hour.
let terms = Terms::new()?.until(SystemTime::now() + Duration::from_secs(3600))?.uses(1)?;
// Each member: nothing that stands for more than a day.
let approvers = Approvers::new(2, people)?.lasting_at_most(Duration::from_secs(86_400));
```

- **Why the member's clock.** Nothing in a member has a clock it can
  trust (7.12), but each member's clock is a different host's. Before,
  the expiry would have been the combiner's word; now a replay after it
  needs *t* hosts to set their clocks back. `Approvers::clock` takes a
  better source where a member has one.
- **Why count at the members, and not in a `State`.** The members are
  the ones who check approvals, so they count them, and the limit holds
  whatever the combiner's application does with a note. A `State` would
  be one more request to every member, and the combiner's count, not the
  members'. The cost is that a count is per member: with *t* > *n* / 2
  an approval for one use is used once, and otherwise up to
  ⌊*n* × uses / *t*⌋ times. A group-wide count would need the members to
  agree among themselves, which they never do.
- **Counted before the share leaves.** Like a state, the count is stored
  first. A use that then fails is still spent; the other way round, a
  crash would hand out a share uncounted.
- **The member may insist.** The approvers choose the terms, but a member
  set up with `lasting_at_most` or `used_at_most` refuses terms looser
  than that, so a member's operator, not only the approvers, can rule
  out standing approvals.
- **Counts of expired approvals are dropped** at the next count, since
  they approve nothing more. Counts of approvals that never expire are
  kept for good; members that want them gone require an expiry.
- **Version 1 notes are no longer read.** The format is an experiment
  with one user; keeping version 1 would keep approvals that never
  expire, which is what this step removes.

What this step leaves open, each written into the specification's "what
it does not give":

- **No revocation.** A key taken off one member's list still counts on
  members not yet told, and an approval already signed stands until it
  expires or is used up.
- **The host's clock, and the host's store.** *t* members whose clocks
  are set back, or whose stores are put back, give a used or expired
  approval again.
- **Exact only for one use with *t* > *n* / 2.**
- **At most fourteen or nineteen approvals per use**, by the note's
  length.
- **It is about people, not the combiner.** With *t* shares the combiner
  has the key, approved or not; approvals decide what honest combiner code
  does.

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
`RolledBack` and `LimitReached` (7.12), `Refused { reason }`, `ToolMissing { tool, hint }`, `Store`,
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
| Party channels (P-384 + ML-KEM-1024, ML-DSA identities) | Secure, including traffic recorded earlier | Same |
| TPM and SNP sealing | Expected secure | Wrapping is symmetric (to be confirmed per backend) |
| Sealing under a P-256 key (Secure Enclave ECIES) | **Broken at rest** | Private key recoverable from the public key; see section 8 |
| `LegacyP256HardwareOnly` signatures | **Broken** | Forgeable from the public key |
| FROST half of a Composite signature, where one is used (7.2) | **Broken** | Forgeable from the public key |
| Hardware attestation (SNP, TDX, SGX, Nitro, TPM) | **Forgeable** | Vendor attestation keys are ECDSA or RSA today |

The cryptography protecting data and signatures survives. What is lost is
every protection that today exists *only* for classical keys:

- **Hardware-native protection.** The non-exportable half of a hybrid key is
  the P-256 half. Once it is derivable from the public key, the key is only
  as well protected as its ML-KEM half: HardwareSealed, i.e. in process
  memory while in use.
- **Never-reassembled threshold protection.** A Composite signing key falls
  back to its ML-DSA half, which is SharedAtRest: an attacker no longer needs
  *t* parties, only the combiner's memory during one signing operation (or
  the dealer's at generation). The default virtual-enclave key (7.2) is
  SharedAtRest from the start and has nothing classical to lose, but the
  attestation that guards its combiner becomes forgeable (below). Fixing
  this is the purpose of MPC Track B.
- **Attestation.** Anything gated on hardware attestation (share release to a
  combiner, attested channels, vendor-diverse parties) can be fooled by forged
  evidence until TEE vendors ship post-quantum attestation keys. That is
  outside this project's control. Forgery needs the quantum computer at the
  time of the attack, so it does not expose anything retroactively. Parties
  are therefore always authenticated by pre-provisioned ML-DSA identity keys
  as well, never by attestation alone.

**If only 256-bit curves are weak.** The defaults are chosen to survive this
case: the default hybrid KEM and the party channels use P-384, and the FROST
half of a Composite signature, where one is used, is on Ed448. What would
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
from hardware isolation or from splitting trust across parties, except where
hardware-native PQC or Track B threshold PQC is in place.

## 11. Testing

- `enclaveme-core`: unit tests + the opt-in software backend.
- TPM: `swtpm` in CI.
- SNP/TDX/Nitro guest side: recorded-report fixtures in CI; live tests on
  cloud instances (manual or a self-hosted runner).
- MPC: all parties in one process over an in-memory transport in CI;
  multi-process over TCP as an integration test; fault injection (dropped,
  reordered, malicious messages); known-answer tests; threshold outputs
  checked against unmodified `ml-dsa` / `ml-kem` verifiers; constant-time
  tests on secret-dependent code.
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
`enclaveme-nitro`, `enclaveme-apple`, `enclaveme-win`, `enclaveme-mpc`,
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
   key. Firmware-version and revocation checks are part of milestone 9.
3. **Attested secret release** — the first part of `enclaveme-mpc`
   (2.1, 7.3): verifiable secret sharing, the post-quantum party channel
   (7.5), getting shares to the parties, parties that release a share only
   to an enclave whose evidence matches, and the policy hook.
   *Done:* verifiable secret sharing (7.8), specified and checked against
   a second, independent implementation; the channel (7.5); groups,
   delivery and signed acceptances (7.10); a party releasing its share to
   an attested enclave, with the application's check, directly or served
   over a channel (7.9). Tested end to end over TCP.
   *Not done:* a release against real hardware evidence. Every test so far
   uses a process that has none, with a policy that asks for no level. The
   verifier has been checked against genuine SNP, TDX and Nitro evidence
   (milestone 2), but the two have not been run together on a real
   confidential VM.
4. **Virtual enclave, engineering track (in progress)** — the rest of
   `enclaveme-mpc` Track A (7.6).
   *Done:* SharedAtRest keys behind the `KeyEnclave` API (7.11): a group's
   members hold the shares, a combiner makes, uses and deletes the keys,
   and signing, decapsulation and sealing work through the facade's
   ordinary key types. Tested end to end over TCP.
   Identity keys vouched for by evidence (7.5): a combiner in an enclave
   shows each member the evidence for its identity key, so members need
   no key of the combiner's set up and it can restart freely.
   More context for a member's checks: the verifier reports which
   machine, who launched the place, firmware version and later
   measurements (5.6), and a member's checks see the caller's identity
   key, address and evidence (7.11).
   The `enclaveme::mpc` front and `group.toml` (7.4): one file sets up
   the members and the combiner, and a policy can name the machine.
   Refresh and reshare (7.11): the combiner deals a key again, to the
   same group or to another, and the old shares are forgotten. Old shares
   and new do not add up, and a member can be added, removed or replaced.
   Purposes and roles (7.11): every request for a share says what it is
   for, a member's check approves each use, a recovery member's share is
   only for dealing keys again, and a key moves only to a group its
   members know.
   Backup (7.11): a second set of shares of every key, held by a second
   group whose machines can be switched off, and a restore from it to a
   new group when the first is lost.
   State that cannot be put back (7.12): the members remember the latest
   version of a value the combiner keeps, and a copy that is not the
   latest is refused. A budget on top of it: an amount that is spent and
   cannot be unspent.
   Records made again from the members (7.13): after the combiner's disk
   is lost or put back from an older copy, the members say which keys and
   dealings they hold and the records are rebuilt, with rolled-back
   states still refused, and each key's backup found from the backup's
   members and made again.
   Members that show their own evidence (7.5): the combiner can require
   each member to vouch for its identity key with its TEE's evidence
   before it sends or asks anything.
   Signed approvals (7.14): a member gives its share only for a use
   that enough named people signed.
   That is all of Track A. Nothing in it is left open.
5. **v0.2** — `enclaveme-apple` (macOS and iOS), `enclaveme-win` key side;
   Azure TDX; `enclaveme-nvidia` evidence collection and ready-state.
6. **v0.3 (mobile)** — `enclaveme-android`, `enclaveme-ffi` Swift and Kotlin
   bindings, and the virtual enclave's client-party role for phones.
7. **SDK milestone** — `cargo enclaveme` and `EnclaveHost`: Nitro parent,
   then VBS, then SGX via Gramine. Includes the key agent (5.8) as the first
   application: Nitro (per-boot keys), then SGX (sealed keys); and release
   of the agent's root key by a virtual enclave.
8. **Cloud key release** — persistent agent keys through attestation-gated
   release from cloud key services: AWS KMS for Nitro first, then the Azure
   and Google Cloud equivalents (which also cover TDX VMs).
9. **Verification** — the rest of `enclaveme-verify` (SGX, Azure, GPU
   evidence, stale-firmware and revocation policy, measurements taken
   after launch) and attested channels.
10. **Virtual enclave, the rest** — Composite signatures, once the
    conditions in 7.2 are met. Then Track B (7.6): written specifications,
    experimental threshold ML-DSA, threshold ML-KEM, external review.

Milestones 1 to 4 need no phone, no Windows or Apple hardware and no
enclave SDK: confidential VMs, the verifier and the virtual enclave are
enough to show the whole architecture working for six of the nine use
cases (2.1). What is left of milestone 1 is done alongside 3 and 4 as they
need it: a Nitro enclave cannot be a combiner until `enclaveme-nitro`
produces evidence, and a combiner that survives restarts needs SNP derived
keys.

The Track B literature survey can start at any time, since it is reading
rather than code. Track B is open-ended research; no date is promised for
PQ Threshold mode.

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
| 17 | Virtual enclave | `enclaveme-mpc`, exposed as a `KeyEnclave` |
| 18 | MPC implementation | Our own pure-Rust library with a PQ research track; cb-mpc is a reference, not a dependency |
| 19 | Classical threshold signing | Reuse `frost-*` crates for now; no threshold ECDSA |
| 20 | Threshold ML-DSA and ML-KEM requirements | Dishonest majority, up to 5 parties |
| 21 | Sealing keys | Symmetric or post-quantum only; never classical-asymmetric |
| 22 | TPM key default | Seeds derived from a TPM-held HMAC key; nothing private on disk |
| 23 | Mobile | In scope: iOS in v0.2, Android in v0.3, with Swift and Kotlin bindings |
| 24 | NVIDIA GPUs | In scope, as attached devices of an SNP/TDX VM; driver library loaded directly at run time |
| 25 | MSRV | Rust 1.95, edition 2024 |
| 26 | Virtual-enclave key default | SharedAtRest with the combiner in an attested TEE. Composite (FROST + shared-at-rest ML-DSA) is a later option, waiting on an audit of `frost-ed448` or settled composite encodings (7.2) |
| 27 | FROST curve | Ed448, if and when Composite is built |
| 28 | Ordering | The virtual enclave's engineering track comes early: attested secret release, then the rest, directly after the minimal verifier and before the remaining platforms, mobile and the SDK. Composite and Track B stay last (13) |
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
| 44 | Party policy | Parties run an application check before taking part, through a hook on `Party`, with the request bound into the session transcript; for roles see 69. `enclaveme-mpc` is not a policy engine (2.1, 7.4) |
| 45 | Rollback-proof state | A separate minimal primitive, not part of `KeyEnclave`: a versioned counter and state digest kept by a quorum of parties; for signing see 74. TPM counters are not relied on (wear and throttling) (2.1, 7.4) |
| 46 | Blockchain signatures | None for now; added when chains move to post-quantum signatures |
| 47 | Encrypting to an attested enclave | Ships with the minimal verifier |
| 48 | Identity protocols | Blind signatures, OPRFs and credentials are out of scope for now |
| 49 | Keys inside a confidential VM | Held in VM memory; a vTPM run by the host is not used for them. Not stored where the VM has no key to derive them from; for SEV-SNP see 84 (5.5) |
| 50 | Azure vTPM | Runs inside the VM's protected memory and is vouched for by the hardware report, so it may be used, unlike a host-run vTPM (4, 5.5) |
| 51 | What TPM-derived keys protect | Disk theft and copying, and binding to the machine; not one local process from another with TPM access, unless an application secret is mixed in. Stated plainly (8.1) |
| 52 | Checking without the data | `matches_digests` is first-class beside `matches`; salted commitments for guessable inputs are the application's; the nonce is for freshness only (5.9) |
| 53 | Verifiable secret sharing | Shamir over a prime field with hash commitments and one hashed challenge; everyone accepts or the dealing is redone; a version on every dealing and share, with reshare as the way to another scheme; nothing curve-based is published about a secret. Feldman and Pedersen are not used (7.8) |
| 54 | Party channel | TLS 1.3 through `rustls`, with every choice fixed: X25519 + ML-KEM-768, ML-DSA-87 identity keys as raw public keys, AES-256-GCM. Not a protocol of our own. Accepted costs: a C dependency (`aws-lc-rs`) in `enclaveme-mpc`, and a key exchange one category below the default until the library offers P-384 + ML-KEM-1024 (7.5) |
| 55 | Groups and acceptances | A group is the threshold and the parties' identity keys; a party accepts a dealing by signing the group's id, the dealing's id and its number, and takes shares only from the dealer it expects (7.10) |
| 56 | Party roles | Moved from milestone 3 to milestone 4, where resharing gives a second operation for a role to tell apart (7.9) |
| 57 | Virtual enclave keys | The combiner is a seed source under the same `SeededKeys` every software-crypto backend uses; a seed source is told when a secret is no longer wanted (7.11) |
| 58 | Who a member answers | Its combiner, known by evidence, by identity key, or both; a release is always on evidence that meets the member's policy. By key with a policy that asks for nothing is how a group allows a combiner with no TEE (7.11) |
| 59 | Deleting a group's key | The members are told to forget; the key is deleted once *n* − *t* + 1 confirm (7.11) |
| 60 | Identity keys vouched for by evidence | The side that opens a channel sends an attestation of its identity key whose nonce is the channel's standard TLS binding (RFC 9266). One piece of evidence for each channel (7.5) |
| 61 | A member with no combiner key | Refused unless its policy asks for a level above none on both axes and names the code (7.11) |
| 62 | What else evidence says | The verifier reports which machine, who launched the place, its launch configuration, firmware version and later measurements under one set of names, each as the hardware gives it. What a policy can require of them is decision 65 (5.6) |
| 63 | Context in a member's checks | A member's checks see the caller's identity key, the address its connection came from and what its evidence showed. The check on the caller is asked about every request. Checks only narrow who the combiner is, and an address is never proof (7.11) |
| 64 | The group file | One `group.toml`, the same on every machine: threshold, each member's address and identity key, and what the combiner must be (level, measurements, optionally machines and identity key). Unknown settings are errors. Each machine's own enclave is passed in; a member whose enclave forgets its keys is refused (7.4) |
| 65 | What a policy can require beyond the code | The machine, as an exact match. Firmware version, later measurements, launcher and configuration stay reported and unjudged until each can be required properly (5.6) |
| 66 | Refresh and reshare | The combiner collects *t* shares, deals the same secret again and has the old shares forgotten: to the same group for a refresh, to another for a reshare. No new messages. Everyone accepts or nothing changes. A refresh in which nobody holds the secret is left for Threshold keys (7.11) |
| 67 | The combiner's record of a key | The group that holds it, the dealing in use, and the dealings that may still have shares out. A dealing is written down before any share of it leaves, and the old one is forgotten only after the record names the new. `KeyStore::replace` and `SeedSource::renew` were added for it (7.11) |
| 68 | The purpose of each use | Every request for a share carries the operation, the SHA-512 digest of what it is applied to (or the receiving group's id), and a note from the application. A member refuses a request without one and shows it to the application's check. It is the combiner's word, made true by the combiner's attested code. `SeedSource::recover` is told the use (7.11) |
| 69 | Roles | *Full* gives a share for anything, *recovery* only for dealing the key again. A role is the member's own setting, enforced by the member and not part of the group's id; `group.toml` carries it so every machine reads the same (7.4, 7.11) |
| 70 | Where a key may move | A member gives its share for a reshare only to its own group or one it was told of, so a combiner cannot move a key to members of its choosing (7.11) |
| 71 | Backup | A second dealing of the secret to a second group, made by the combiner and checked by each holder; restoring is a reshare from it. No new messages. Shares encrypted to a backup key (PVE) are left for Threshold keys, where they wait for a post-quantum-sound proof (7.4, 7.11) |
| 72 | A backup and the life of a key | A backup stays good through refreshes and moves and is replaced only by making it again; any copy of the combiner's records taken since it was made is enough to restore; a key with a backup is not deleted until the backup is forgotten (7.11) |
| 73 | Recording a state | A version is a number that only goes up and a digest of the stored bytes. The combiner stores a change, tells every member, and acts once more than half have taken it; at a start it refuses a stored state if any member holds a newer version or another with the same number (7.12) |
| 74 | Answers about a state | Not signed: the channel says which member answered, and nobody but the combiner has to believe it (7.12) |
| 75 | `mpc::State` | A value in the combiner's store, sealed by the group with its id and number under the seal; `Error::RolledBack` when the copy is not the latest. A record that does not unseal is never recorded with the members (7.12) |
| 76 | `mpc::Budget` | The one ready-made limit: an amount spent through a `State`, recorded before `spend` returns. The limit is the application's code's to give. No rate limits or delays until there is a clock to trust (7.12) |
| 77 | The combiner's key records | Not versioned by the members: unsealed records could be rewritten with any number, and sealing them would put the sealing key into every use and every restore. They are made again from the members instead (78) (7.12) |
| 78 | Rebuilding the combiner's records | The members are the authority on which dealings exist; they say which keys (`08`) and which dealings (`09`) they hold. A record is current if *t* hold its dealing and it lists every other usable one; otherwise the key is put together as "deal again" to the group and dealt again, with everything else found retired; it is gone if every member answered and none is usable. Needs *t* members (7.13) |
| 79 | Rebuilt keys | Must keep the public key of any record that survives, or the record is left alone. Making a key is refused with `KeyExists` when *t* members hold a dealing of its context, so no second secret is made under one context (7.13) |
| 80 | Rebuilding and state | Rebuilding restores keys, including the one that seals, and never a `State`: a lost state stays lost and an older copy stays refused (7.12, 7.13) |
| 81 | Rebuilding backups | With the backup groups given, a key has a backup in a group where *t* of its members hold a dealing of it. A backup the record does not name is made again from the holding group, never adopted from the members' answers, and what they held is forgotten; none is made where none is held. Making a backup retires whatever the backup's members hold that the record does not name (7.13) |
| 82 | Members' evidence | A combiner may require a policy of each group's members; on every channel it asks with `0a`, after vouching for itself, and checks a statement of the member's identity key on the channel's binding before anything else. A member answers only its combiner. One that fails counts as unreachable. `[members]` in `group.toml` (7.5) |
| 83 | Signed approvals | A ready-made check: *k* of a member's listed approvers (ML-DSA-87 or ML-DSA-65 keys) sign the group's id, the operation, the subject and the key's context, and the signatures travel in the note. Expiry and counts: see 85; dealing again may be exempted. At most fourteen ML-DSA-87 or nineteen ML-DSA-65 approvals fit in one note, the note being whatever a request's payload holds after the purpose (7.14) |
| 84 | Keys in an SEV-SNP VM | Derived at each use from the secure processor's key for the VM (VCEK, measurement, policy, VMPL) and a stored nonce, with a check value; records in the store, so they outlast the process. Exact-measurement binding; firmware version not mixed in. `detect()` falls back to memory-only keys where none can be derived. One ioctl through `libc`, not the `sev` crate (5.5, 6.5) |
| 85 | Approvals' terms | Approvers sign an expiry (Unix seconds), a number of uses and a random id with each use (statement and note version 2; version 1 no longer read). Each member reads the expiry on its own clock and counts uses in its own store, stored before the share leaves; exact for one use when *t* > *n* / 2, at most ⌊*n* × uses / *t*⌋ otherwise. A member may require an expiry within a limit and a limit on uses. Replaces "no expiry or count" in 83 (7.14) |
| 86 | Approver keys from passkeys | An approver's ML-DSA key may be derived (HKDF-SHA-512) from a passkey's PRF output, asked with user verification for a fixed input; the `hmac-secret` salt matches what browsers send. Members are unchanged. Passkeys' own ECDSA/Ed25519 signatures are not accepted as approvals (7.14; specification 13.9) |
| 87 | Security keys over USB | Our own CTAP2 client (`enclaveme-fido`): CTAPHID over Linux hidraw, canonical CBOR, PIN/UV auth protocols one and two, makeCredential and getAssertion with `hmac-secret`, always with a PIN token and the UV flag required. Non-resident credentials, kept in a non-secret file by the `enclaveme-passkey` program. No MPL or C dependencies (7.14) |
| 88 | Signing as a person | A signature is ML-DSA by the passkey-derived key plus the security key's ES256 assertion with UP and UV over the same statement; the security key vouches for the ML-DSA key at registration; a checker trusts a signer only through its `packed` attestation chaining to roots it gives, or by explicitly taking unattested keys. Not tied to MPC; a context string says what is signed. The person's part is classical (5.10) |
| 89 | TPM application secret and owner password | A high-entropy (32+ byte) application secret keys the TPM's input, with a check value in the record; with an owner password, keys are wrapped under the storage root key at `0x81000001` and kept in their records (8.1) |
| 90 | Signing as an agent | An agent signs with its own software ML-DSA key under a mandate a person signs as in 88 (UV), which limits models, prompt digests, contexts and time. Each signature claims a model name and the prompt's SHA-512 alongside the message. Optionally the key is made in an enclave and the mandate carries its attestation, which a checker may require with an `enclaveme-verify` policy; the claims are then the measured code's, otherwise the key holder's. Agent and person signatures have distinct labels and layouts (5.11) |

## 15. Open questions

None at present.

Items still to be confirmed during implementation are marked where they
occur (platform details for Android, TPM and NVIDIA; the threshold ML-DSA
candidate's cost at ML-DSA-87; audit status of the FROST crates; the draft
status of the hybrid KEM constructions; the cloud key-release services).
For the secret sharing of 7.8, the proof of security against a quantum
attacker exists for a close relative of the scheme (two commitments per
party where ours has one) and is asserted, not written out, for ours. Having
read the proofs it derives from, we expect it to carry over (SPEC 1.10);
confirming that is for the external review.
