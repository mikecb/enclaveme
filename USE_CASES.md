# EnclaveMe: Target Use Cases

**EXPERIMENT. This project is an experiment. It has not been audited or reviewed. Do not use it to protect anything that matters.**

These are the applications EnclaveMe is meant to make possible. They are
written from the application's point of view and are kept here as given; how
the design covers them, and where it does not yet, is in
[DESIGN.md](DESIGN.md), sections 2.1 and 7.10.

Combining hardware-enforced isolation (Trusted Execution Environments / Enclaves) with Multi-Party Computation (MPC) separates execution integrity from key custody. The enclave enforces deterministic policies and provides verifiable remote attestation of the running code, while MPC ensures that no single host, cloud provider, or silicon vendor—even a compromised enclave—ever holds a complete cryptographic key.

## Use Case Summary Matrix

| Use Case | Category | Core Enclave + MPC Mechanism | Primary Failure Mode to Mitigate |
|---|---|---|---|
| 1. Policy-Gated Privacy | Consumer / Compliance | Threshold key split across user, service enclave, and authority; decryption gated by attestation and signed warrants/tokens. | Service + Authority collusion; warrant replay or scope creep. |
| 2. KYC-Backed Identity | Identity / Auth | Blind-signed or enclave-verified KYC attestations paired with MPC OPRF for Sybil-resistant, unlinkable logins. | KYC provider surveillance/correlation; revocation latency. |
| 3. Non-Custodial Wallet + DR | Personal Custody | Asymmetric 2-of-3 shares where Bank/DR share can only execute proactive key resharing, not transaction signing. | Social engineering at DR provider; enclave state rollback. |
| 4. Blind DR Backup | Personal Custody | Client-side DEK wrapped via passkey/PIN-gated attested enclaves with hardware-enforced rate limiting. | Attempt-counter rollback; long-term hardware deprecation. |
| 5. Confidential AI Inference | AI / IP Protection | MPC quorum releases model weight decryption keys only to attested confidential GPUs/CPUs; prompts encrypted to enclave. | Shared-hardware side channels; unverified logging inside enclave. |
| 6. B2B Data Clean Rooms | Enterprise Analytics | Participants release MPC shares only to enclaves attested to run agreed query logic and output-privacy filters. | Differential privacy budget exhaustion / output inference attacks. |
| 7. Institutional Custody | Enterprise Finance | Attested policy engine enforces spend/whitelist rules before threshold signing (DKLs23, CGGMP24, FROST) across enclaves. | Policy state desynchronization across nodes; vendor lock-in. |
| 8. AI Agent Credential Vault | AI Security | Credentials split via MPC; attested proxy enclave validates agent tool calls against guardrails and injects secrets inline. | Confused-deputy attacks via prompt injection within allowed domains. |
| 9. Heterogeneous-TEE KMS | Cloud Infrastructure | Threshold root KEKs split across distinct silicon and cloud vendors (TDX, SEV-SNP, Nitro) with proactive share refresh. | Cross-cloud latency; attestation PKI verification drift. |

## Part 1: Consumer Privacy, Identity & Personal Custody

### 1. Policy-Gated Privacy & Conditional Decryption

**Core Mechanism:** The user encrypts or tokenizes personal data on-device to a public key whose corresponding private key is split via threshold MPC (e.g., 2-of-3 or weighted threshold) across the user's device, the service's enclave, and an independent authority or escrow node. Decryption executes only inside an attested enclave after the required quorum of policy signatures is verified.
- **User-Authorized Flows (Online Signing):** A healthcare application stores encrypted medical records. To share a specific record with a specialist, the user signs a scoped capability token on-device. The enclave verifies the signature and policy scope, participates in the MPC decryption with its share, and releases plaintext only to the authorized session.
- **Break-Glass / Lawful Access Flows (Authority Signing):** For regulated data (e.g., travel rule compliance, tax audits, or lawful intercept), the policy accepts a cryptographic warrant signed by a designated authority (or a t-of-n judicial/compliance quorum) in place of the user's share.
- **Auditability & Transparency:** Because the enclave's code is measured via remote attestation, the library can enforce that every authority-triggered decryption writes an immutable, signed entry to a transparency log (or enforces a timelock delay) before completing the MPC protocol.
- Key Failure Modes to Design Around:
  - **Service + Authority Collusion:** If the service and authority can unilaterally reconstruct the key outside the enclave, hardware policy checks are bypassed. The service's share must be sealed to the enclave's measurement (PCRs) so the host operator cannot extract it.
  - **Replay & Scope Creep:** Authority warrants must be cryptographically bound to specific ciphertext IDs, user IDs, and expiration windows inside the enclave's policy engine.

### 2. KYC-Backed Privacy-Preserving Identity & Authentication

**Core Mechanism:** An attestation provider performs official KYC once and issues a signed credential (or participates in an MPC blind-signature/issuance protocol) bound to the user's enclave-backed key. When authenticating to a relying party, the user proves identity attributes without exposing raw PII or letting the KYC provider track where the user logs in.
- **Selective Disclosure / Attribute Gating:** The user proves specific claims (e.g., "over 21 and resident of a specific jurisdiction") to a financial or gaming service. An enclave running the library verifies the KYC provider's attestation and generates a fresh, unlinkable presentation or zero-knowledge proof for the relying party.
- **Continuous / Step-Up Authentication:** For high-risk actions, the service requires both a fresh device-enclave biometric signature (e.g., WebAuthn/Passkey) and a real-time revocation check against the KYC provider's enclave—confirming the user has not been flagged or sanctioned without revealing the target service to the KYC provider.
- **Sybil Resistance:** The KYC provider and user execute an MPC-based oblivious pseudorandom function (OPRF) to derive a service-specific nullifier, enabling the relying party to confirm the user is a unique, KYC-verified human without learning their real-world identity.
- Key Failure Modes to Design Around:
  - **Provider Correlation:** If the KYC provider must be online for every login, it can build a surveillance graph unless requests are blinded or routed through an attested enclave proxy.
  - **Revocation Latency:** Stale credentials can persist if a user's KYC status is revoked. The library requires a lightweight, privacy-preserving revocation mechanism such as cryptographic accumulators or short-lived attested tokens.

### 3. Non-Custodial Wallet with Bank/DR-Assisted Recovery

**Core Mechanism:** A 2-of-3 (or 2-of-2 plus recovery) threshold signing setup where the user's device holds Share A, the application/service enclave holds Share B (enforcing spend limits and policies), and the Bank/DR service holds Share C. Crucially, Share C is asymmetric in capability: it can participate in key refresh / share rotation (proactive secret sharing), but not transaction signing.
- **Normal Transactions:** User (Share A) and Service Enclave (Share B) co-sign transactions. The Bank/DR service remains completely offline and uninvolved.
- **Device Loss Recovery:** The user authenticates to the Bank/DR service (e.g., via in-person ID check, video KYC, or hardware token). The Bank/DR service authorizes its enclave to use Share C alongside the Service Enclave's Share B to run an MPC resharing protocol, minting a new Share A' directly into the user's new device enclave and invalidating the lost Share A.
- **Preventing Unilateral DR Spending:** Even if the Bank/DR service is compromised or coerced, Share C alone is unusable. To prevent Bank/DR + Service collusion from draining funds, the enclave policy on Share B cryptographically restricts Share B + Share C quorums to execute only share-rotation ceremonies (never arbitrary transaction signing) and enforces a mandatory time delay (e.g., 48–72 hours) with out-of-band alerts to the user.
- Key Failure Modes to Design Around:
  - **Social Engineering at the Bank:** If an attacker tricks the DR provider into initiating recovery, the mandatory time delay and user-veto window serve as the primary defense.
  - **Enclave State Loss:** If the service enclave is stateless and rehydrates from sealed storage, recovery must ensure old shares cannot be replayed via a host rollback attack.

### 4. Blind / Zero-Knowledge Disaster Recovery Backup

**Core Mechanism:** The user encrypts sensitive state (seed phrases, vault data, private keys) on-device using a Data Encryption Key (DEK) and stores the encrypted blob at the DR service. The DEK is never disclosed to the DR service; instead, it is protected by a threshold key or an enclave-gated key-wrapping protocol where the DR service cannot unwrap the DEK on its own under any circumstances.
- **Passkey + Enclave-Gated Recovery:** The user wraps the DEK using a key derived from a passkey or biometric credential and stores the wrapped DEK with the DR service. On recovery, an attested enclave verifies the user's passkey/MFA proof and performs an MPC unwrapping step to return the DEK directly to the user's new device—never exposing the DEK to the DR host OS or operators.
- **Rate-Limited PIN / Password Recovery (Signal-Style SVR):** When backups are protected by a low-entropy PIN, verification executes inside an attested enclave (or across an MPC cluster of enclaves) that strictly enforces a hardware-backed attempt counter (e.g., 5 tries before wiping the key share), preventing offline brute-force attacks by the DR service.
- **Multi-Custodian Inheritance / Escrow:** The user splits the DEK across multiple independent DR providers (e.g., a bank, a cloud enclave, and a legal custodian). No single DR provider can read the backup, and a subpoena served on any single provider yields only an unusable share.
- Key Failure Modes to Design Around:
  - **Enclave Side-Channels & Rollback:** For PIN-gated recovery, if a malicious DR host can snapshot and roll back the enclave's attempt counter, it can brute-force the PIN. Mitigation requires monotonic hardware counters or distributing rate-limiting state across an MPC quorum of independent enclaves.
  - **Crypto Agility & Long-Term Durability:** Backups may remain dormant for years. If an enclave hardware generation is deprecated or a TEE vulnerability is disclosed, the library needs a clean migration path to re-seal shares to newer attested enclaves without requiring the user to be online.

## Part 2: Enterprise, AI & Multi-Cloud Infrastructure

### 5. Confidential AI Inference & Model IP Protection

**The Problem:** Standard LLM serving exposes both user prompts and proprietary model weights in plaintext in system memory. Enterprises running regulated workloads (HIPAA, PCI DSS 4.0, EU AI Act) cannot send sensitive data to untrusted hosts, and model owners cannot deploy proprietary weights onto third-party GPU clusters without risking IP theft.
- **Enclave + MPC Pattern:** Model weights are encrypted at rest under a key split via MPC across the model owner and an independent key-management quorum. When a confidential GPU/CPU node (e.g., Intel TDX + NVIDIA Confidential Computing) boots, it submits a remote attestation report. Only if the measurement matches the approved inference runtime does the MPC quorum release the decryption key directly into enclave memory. Users encrypt prompts directly to the attested enclave's ephemeral public key.
- **Why Both Matter:** Pure FHE or pure MPC inference is typically orders of magnitude too slow for large transformers; TEEs keep GPU inference overhead low, while MPC ensures no single cloud provider or KMS node can unilaterally decrypt the weights or mint fake sessions.
- **Failure Modes to Watch:** Side-channel leakage on shared hardware (e.g., cache-timing attacks against token sequences) and malicious code inside the enclave logging prompts despite valid hardware isolation—making reproducible builds and strict attestation policies mandatory.

### 6. B2B Data Clean Rooms & Cross-Institutional Analytics

**The Problem:** Competing organizations—such as banks detecting cross-institutional fraud/AML patterns, hospitals running federated clinical studies, or ad-tech partners measuring attribution—want to compute over joint datasets without exposing raw records to each other or to a central clean-room operator.
- **Enclave + MPC Pattern:** Each participant encrypts their dataset locally and uploads it to a shared confidential compute cluster. The enclave's code (the exact SQL query, join logic, or ML training loop) is hashed and agreed upon by all parties. Each party holds an MPC key share required to unlock the joint computation; shares are only released to an enclave whose remote attestation proves it is running the exact approved query and output-privacy filter (e.g., differential privacy noise or minimum aggregation thresholds).
- **Why Both Matter:** Pure MPC handles simple joins well but hits severe bandwidth bottlenecks on complex analytics or ML training. Running the heavy compute inside an attested enclave solves performance, while MPC ensures no single participant—nor the cloud host—can run an unapproved query against the pooled data.
- **Failure Modes to Watch:** Output inference attacks (running slightly modified queries repeatedly to isolate a single record). The enclave must enforce a stateful privacy budget across queries, with state integrity anchored against host rollback.

### 7. Institutional Digital Asset Custody & Policy-Engine Treasury

**The Problem:** Institutions managing large treasuries or tokenized assets need both high-velocity automated signing (for trading, settlement, or DeFi) and strict governance (spend limits, whitelists, multi-party approvals) without relying on a single custodian or HSM.
- **Enclave + MPC Pattern:** Private keys are never materialized in one place; shares are split across heterogeneous enclaves (e.g., client-managed on-prem or cloud enclaves, custodian enclaves, and cold backup shares). An attested policy engine inside the enclave evaluates every signing request against deterministic rules (destination allowlists, velocity caps, compliance/sanctions checks, and quorum approvals) before participating in the threshold signing ceremony (e.g., DKLs23, CGGMP24, or FROST).
- **Why Both Matter:** MPC removes the single point of failure for the key, while the enclave guarantees that the policy engine itself has not been tampered with by a malicious insider or compromised host OS.
- **Failure Modes to Watch:** Policy-engine desynchronization (where two enclaves disagree on cumulative daily spend) and vendor lock-in—institutions increasingly require a verifiable, vendor-independent key export or recovery path.

### 8. Scoped Credential Vaults for Autonomous AI Agents

**The Problem:** Autonomous AI agents increasingly need access to sensitive API keys, OAuth tokens, database credentials, and payment rails to act on a user's behalf. Because agents are vulnerable to prompt injection and unpredictable behavior, giving an agent raw credentials creates a severe exfiltration risk.
- **Enclave + MPC Pattern:** The agent never sees the raw API key, OAuth refresh token, or signing key. Instead, credentials are split via MPC between the user's device/policy server and an attested proxy enclave. When the agent wants to call an external API (e.g., send an email, execute a trade, or query a private repo), it sends the structured request to the enclave. The enclave validates the action against deterministic user-defined guardrails (allowed domains, spend caps, rate limits, or human-in-the-loop approval for destructive actions) and injects the credential or signs the request inline.
- **Why Both Matter:** The enclave enforces hard, non-LLM-bypassable security boundaries around tool execution, while MPC prevents the cloud provider hosting the agent runtime from harvesting stored user credentials.
- **Failure Modes to Watch:** Confused-deputy attacks where a prompt-injected agent crafts a syntactically valid request within policy limits (e.g., exfiltrating data via an allowed webhook). Policy rules must constrain both target destinations and permitted payload shapes.

### 9. Multi-Cloud / Heterogeneous-TEE Key Management (Sovereign KMS)

**The Problem:** Cloud KMS offerings tie root-of-trust to a single hyperscaler and a single hardware vendor. If a TEE vulnerability is disclosed in one CPU architecture (e.g., a microarchitectural flaw in a specific Intel or AMD generation), or if a cloud provider experiences a regional outage or legal compulsion, all keys sealed to that platform are exposed or locked.
- **Enclave + MPC Pattern:** Root Key Encryption Keys (KEKs) are generated and held as threshold MPC shares distributed across different TEE vendors and cloud providers (e.g., 2-of-3 across an Intel TDX node on Azure, an AMD SEV-SNP node on GCP, and an AWS Nitro Enclave). Proactive secret sharing periodically refreshes shares without changing the public key and allows seamless rotation off a compromised hardware generation.
- **Why Both Matter:** Hardware diversity combined with MPC means an attacker must simultaneously break multiple independent silicon architectures and cloud control planes to compromise a key.
- **Failure Modes to Watch:** Cross-cloud latency during high-throughput wrapping/unwrapping operations (mitigated by using the multi-cloud MPC cluster only to wrap short-lived local Data Encryption Keys) and attestation-verification drift across different vendor PKIs.

## Cross-Cutting Architecture Considerations

- **Attestation-Bound Key Release:** All MPC share releases and signing participations should bind directly to verifiable enclave measurements (PCRs/MRENCLAVE/measurement hashes) and reproducible build artifacts.
- **State Rollback Protection:** Any stateful policy—such as PIN attempt counters, cumulative daily spend caps, or differential privacy budgets—cannot rely solely on host-managed disk storage; it must be anchored via monotonic hardware counters or replicated across an MPC quorum of independent enclaves.
- **Proactive Secret Sharing & Crypto Agility:** Long-lived keys (DR backups, sovereign KMS roots, institutional vaults) require non-interactive or low-friction resharing protocols to rotate shares off deprecated or vulnerable TEE hardware generations without changing public keys or requiring full user re-enrollment.
