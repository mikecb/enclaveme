# Signed by a person, or by an agent: specification

**EXPERIMENT. Not audited or reviewed.** Version 1.

A signature that is post-quantum and also shows that a person was there: a
security key asked for its PIN and a touch, and got them. Used by the
`person` module of `enclaveme-fido` and the `enclaveme-passkey` program.
Sections 8 to 13 add a signature by an AI agent, under a person's mandate,
that says which model and prompt it ran with, optionally from a key held in
an attested enclave (the `agent` module).

## 1. Idea

A FIDO2 security key holds a credential: an ES256 (ECDSA P-256) key and an
`hmac-secret` secret, neither of which leaves it. When asked for an assertion
it signs *authenticator data*, whose flags say whether the user was present
(UP, a touch) and verified (UV, here the PIN), followed by a 32-byte *client
data hash* the caller chooses.

- The **ML-DSA key** is derived from the credential's `hmac-secret` output
  with user verification, as section 2.1 fixes: the same
  credential always gives the same key, and nothing is stored.
- At **registration** the security key signs the ML-DSA public key, and its
  attestation (a certificate chain from its maker) says the credential is in
  genuine hardware.
- Each **signature** carries an ML-DSA signature and an assertion, both over
  the same statement of the message, the assertion with UP and UV set.

The ML-DSA signature is the signature: it stands after elliptic curves fall.
The assertion is the evidence of a person, and is only as strong as P-256
and as the attestation behind the flags.

## 2. The signer

Made once, kept by the signer and given to checkers. Not secret. Canonical
CBOR (CTAP2's ordering), a map:

| Key | Value |
|---|---|
| 1 | version, 1 |
| 2 | ML-DSA algorithm: 1 ML-DSA-87, 2 ML-DSA-65 |
| 3 | ML-DSA public key (bytes) |
| 4 | the name the key is derived under (text, 0 to 64 bytes) |
| 5 | the relying party id (text) |
| 6 | the authenticator data from makeCredential (bytes), with the credential |
| 7 | the attestation statement's format (text): `packed` or `none` |
| 8 | the attestation statement (bytes: its CBOR) |
| 9 | the client data hash makeCredential signed (32 bytes, random) |
| 10 | the binding's authenticator data (bytes) |
| 11 | the binding's signature (bytes: ECDSA, DER) |

Making it, with one PIN and three touches:

1. makeCredential for the relying party, with `hmac-secret`, ES256, a
   PIN/UV auth token, over a random client data hash (key 9).
2. getAssertion with the PIN/UV auth token and `hmac-secret` for the salt of
   the name (2.1, steps 1 and 2); the ML-DSA key is derived from the
   output (2.1, step 4).
3. getAssertion with the PIN/UV auth token, over the **binding** client data
   hash: SHA-256(`"enclaveme/v1/person-key"` ‖ `00` ‖ algorithm ‖ ML-DSA
   public key).

The **signer id** is the first 32 bytes of SHA-512(`"enclaveme/v1/person"` ‖
`00` ‖ algorithm ‖ length of the ML-DSA public key, 4 bytes big-endian ‖
ML-DSA public key ‖ key 6).

### 2.1 The key from the passkey

The derivation is fixed so that every implementation, in a browser
(WebAuthn's `prf` extension) or talking to a security key (CTAP2's
`hmac-secret`), gets the same key from the same passkey. It is
`enclaveme_core::passkey`.

1. The PRF input, WebAuthn's `eval.first`, for a name N of 0 to 64 bytes
   (any fixed name; it tells apart several keys from one passkey):

   | Field | Bytes |
   |---|---|
   | `"enclaveme/v1/approver-passkey"` | 29 |
   | `00` | 1 |
   | N | 0 to 64 |

2. Talking to an authenticator with CTAP2 directly, the `hmac-secret`
   salt is SHA-256(`"WebAuthn PRF"` ‖ `00` ‖ input), which is what a
   browser sends for that input, so both get the same 32-byte output.
3. The PRF is always evaluated with user verification. An authenticator
   keeps one secret per credential for evaluations with it and one for
   those without, so the two give different outputs.
4. The seed is 32 bytes of HKDF-SHA-512 (RFC 5869) with the salt
   `"enclaveme/v1/approver-passkey-key"`, the PRF's 32-byte output as
   input key material, and as info one byte: the algorithm's code (key 2
   of the signer).
5. The key pair is the one EnclaveMe's software keys make from that
   seed, as for any other signing key of that algorithm.

The labels say "approver" because the derivation was first written for
approvals of a group's keys, a feature since removed. They are kept so
that keys already derived stay the same.

Test values: for the name `approvals`, the input is
`656e636c6176656d652f76312f617070726f7665722d706173736b657900617070726f76616c73`
and the `hmac-secret` salt is
`95ac089abb8b710e77362c12763e4069c24c13e4ef834c763d982ae0a39b0be1`.

A passkey kept by a password manager or a platform's keychain may give
the same PRF output on every device signed in to the account. Losing the
passkey loses the key.

## 3. The signature

For a message M in a context C (0 to 255 bytes, saying what kind of thing M
is, such as `git-commit`), the **statement** is

`"enclaveme/v1/person-signature"` ‖ `00` ‖ length of C (1 byte) ‖ C ‖ SHA-512(M)

and the signature, canonical CBOR, a map:

| Key | Value |
|---|---|
| 1 | version, 1 |
| 2 | signer id (32 bytes) |
| 3 | ML-DSA signature over the statement (empty context string) |
| 4 | the assertion's authenticator data |
| 5 | the assertion's signature (ECDSA, DER) over key 4 ‖ SHA-256(statement) |

Made with one getAssertion: the PIN/UV auth token, `hmac-secret` for the
name's salt, and SHA-256(statement) as the client data hash. The output gives
the ML-DSA key, which must be the signer's, and which signs the statement and
is wiped.

## 4. Checking a signer

A checker gives the roots it trusts (the makers' attestation root
certificates), optionally a list of allowed models (AAGUIDs), or says it takes
unattested keys.

1. Key 6 is authenticator data for SHA-256(key 5), with UP and UV set and
   attested credential data whose key is a COSE EC2 key, alg −7, curve P-256.
2. With roots: the format is `packed` with `x5c`, alg −7; `sig` verifies
   under the first certificate's key over key 6 ‖ key 9; that certificate is
   not a CA, and if it has the AAGUID extension (1.3.6.1.4.1.45724.1.1.4) it
   names the AAGUID of key 6; and it chains, through the rest of `x5c`, to a
   root, every certificate valid now. Issuers' signatures may be ECDSA P-256
   SHA-256, ECDSA P-384 SHA-384 or RSA PKCS #1 v1.5 SHA-256. With a list of
   models, the AAGUID is on it. `none`, or `packed` without `x5c`, passes
   only a checker that takes unattested keys.
3. Key 10 is authenticator data for the relying party with UP and UV set,
   and key 11 verifies under the credential's key over key 10 ‖ the binding
   client data hash (2.3).

## 5. Checking a signature

Against a signer that passed section 4:

1. Key 2 is the signer's id.
2. Key 3 verifies under the signer's ML-DSA key over the statement.
3. Key 4 is authenticator data for the relying party with **UP and UV
   set**, and key 5 verifies under the credential's key over key 4 ‖
   SHA-256(statement).

All three must hold. The authenticator data's signature counter is given to
the checker, which may require it to go up.

## 6. Why it holds

- **Without the person.** A program with the security key plugged in, but
  not the PIN, gets assertions without UV (refused, 5.3) and no
  `hmac-secret` output for the verified secret, so no ML-DSA key. A program
  that took the ML-DSA key from memory has no assertion over a new
  statement: the credential's key does not leave the security key.
- **Mixing.** Both signatures are over the same statement, which carries the
  context and the message; the assertion's client data hash is the
  statement's hash, which a browser's client data (JSON) cannot be.
- **Another key.** The binding (2.3) is the security key's signature, with
  the user verified, over the ML-DSA key; a signer file with another ML-DSA
  key fails 4.3, and its id changes.

## 7. What it does not give

- **The person's part is classical.** UP, UV and the binding are ECDSA
  P-256, and the attestation is whatever the maker signs with. Whoever can
  forge P-256 can forge that a person was there. The ML-DSA signature still
  needs the ML-DSA key, which needs the security key and its PIN.
- **The flags are the hardware's word.** With unattested keys anything that
  speaks CTAP2 can set them. With roots, they mean what the maker's hardware
  does: on a YubiKey, UV means the PIN was given.
- **Which person** is not said: whoever knows the PIN and holds the key.
- **The ML-DSA key is in the signing process's memory** while it signs.
- **No revocation, no counter kept, no browser.** A browser's assertion
  signs a hash of its JSON client data, not of the statement; reading those
  would need the JSON to be carried and checked, which version 1 does not.

## 8. Signed by an agent: idea

An agent signs with its own ML-DSA key, in software. What makes its
signature mean something is a person's **mandate**: terms naming the agent's
key and limiting what it may do, signed by a person as in section 3, with UV.
Each agent signature claims a **model** and a **prompt** and is checked
against the mandate's limits.

- A checker learns *an agent signed, and which person answers for it*,
  never that a person signed: the two kinds have different statements
  (labels `enclaveme/v1/person-signature` and
  `enclaveme/v1/agent-signature`) and different layouts (9 and 11).
- Model and prompt are **claims**, signed with the message so they cannot be
  changed afterwards, and limited by the mandate.
- Optionally the agent's key is made inside an enclave (SEV-SNP, TDX or
  Nitro), and the terms carry the enclave's **attestation** of the key. A
  checker that requires it knows the key is held by code whose measurement
  it accepted, so the claims are that code's, not merely the key holder's
  (section 13).

## 9. The terms

Canonical CBOR, a map, and only this encoding is read (so that a mandate's
id names one set of terms):

| Key | Value |
|---|---|
| 1 | version, 1 |
| 2 | the agent's ML-DSA algorithm: 1 ML-DSA-87, 2 ML-DSA-65 |
| 3 | the agent's ML-DSA public key (bytes) |
| 4 | the agent's name, for people (text, 0 to 255 bytes) |
| 5 | models allowed (array of text, each 0 to 255 bytes, such as `claude-opus-5-5`); empty allows any |
| 6 | prompts allowed (array of 64-byte SHA-512 digests of the prompts); empty allows any |
| 7 | contexts allowed (array of bytes, each 0 to 255); empty allows any |
| 8 | not before (Unix seconds) |
| 9 | not after (Unix seconds, the last second it holds), at least key 8 |
| 10 | optional: the enclave's attestation of the agent's key (bytes: `enclaveme-core`'s `Attestation`, label `enclaveme/v1/signing-key`, input digest SHA-512 of the algorithm's 2-byte id, output digest SHA-512 of key 3, with the hardware's evidence) |

Key 10 is present only where the agent's key was made in an enclave, and is
then under the person's signature with the rest: it cannot be removed or
swapped without breaking the mandate.

A prompt is named by SHA-512 of its bytes, so whoever holds or publishes the
prompt can show what a digest stands for.

## 10. The mandate

Canonical CBOR, a map:

| Key | Value |
|---|---|
| 1 | version, 1 |
| 2 | the terms (bytes: their CBOR, 9) |
| 3 | a person's signature (bytes: section 3) over the terms, in the context `enclaveme/agent-mandate` |

The **mandate id** is the first 32 bytes of
SHA-512(`"enclaveme/v1/agent-mandate"` ‖ `00` ‖ key 2).

The agent's key must not be the person's own ML-DSA key (same algorithm and
public key): such a mandate is not made, and fails 12.1.

## 11. The agent's signature

For a message M in a context C, with a claimed model D (0 to 255 bytes), a
claimed prompt digest P (64 bytes) and a time T (Unix seconds), the
**statement** is

`"enclaveme/v1/agent-signature"` ‖ `00` ‖ mandate id (32) ‖ length of C (1
byte) ‖ C ‖ length of D (1 byte) ‖ D ‖ P ‖ T (8 bytes, big-endian) ‖
SHA-512(M)

and the signature, canonical CBOR, a map:

| Key | Value |
|---|---|
| 0 | `"agent"` (text) |
| 1 | version, 1 |
| 2 | mandate id (32 bytes) |
| 3 | model D (text) |
| 4 | prompt digest P (64 bytes) |
| 5 | time T |
| 6 | ML-DSA signature by the agent's key over the statement (empty context string) |

Key 0 tells it from a person's signature (section 3), which has none; a
reader of either refuses the other.

## 12. Checking

1. **The mandate**, against a person checked as in section 4: key 3 is a
   good signature (section 5) by that person over key 2 in the context
   `enclaveme/agent-mandate`, and the terms' key is not the person's.
2. **The enclave**, where the checker requires one. Its policy must ask for
   evidence (a level above none, or a measurement), and should name the
   agent's code by measurement. Key 10 is present, is about the terms' key
   (label, algorithm and key as in section 9), and its evidence meets the
   policy as `enclaveme-verify` checks it: the hardware maker's chain, the
   report data binding the attestation, the measurement and the level.
3. **Each signature**, against a checked mandate: key 2 is the mandate's
   id; T is within keys 8 and 9; C is allowed by key 7, D by key 5 and P by
   key 6 (where those lists are not empty); and key 6 verifies under the
   agent's key over the statement. All must hold.

The checker is given the agent's name, D, P, T, the person's signer id and,
after step 2, the enclave code's measurement.

## 13. What the agent profile does not give

- **Without an enclave, model and prompt are the key holder's word.** The
  signature binds them to the message, and the mandate limits them, but
  whoever has the agent's key can claim any model and prompt the mandate
  allows. Narrow mandates (one model, one prompt digest) say the most.
- **With an enclave, they are the measured code's word.** The code is
  trusted to send the prompt it names and to name the model it asked for;
  that the model provider ran that model is still the provider's word,
  which no provider signs today. The enclave's evidence is as strong as the
  hardware (the `enclaveme-verify` crate's limits apply: no firmware-version
  policy or revocation checks); a Nitro enclave is its operator's word.
- **T is the agent's word.** After a mandate ends, whoever still has the
  agent's key can sign with an earlier T. A checker that sees signatures as
  they are made can require T to be recent.
- **No revocation.** A mandate holds until key 9; keep mandates short.
- **Without an enclave, the agent's key is in software**, wherever the
  agent keeps it.
- **The person's part is as in section 7**: classical, and the hardware's
  word for UV.
