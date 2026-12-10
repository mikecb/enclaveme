# Signed by a person: specification

**EXPERIMENT. Not audited or reviewed.** Version 1.

A signature that is post-quantum and also shows that a person was there: a
security key asked for its PIN and a touch, and got them. Used by the
`person` module of `enclaveme-fido` and the `enclaveme-passkey` program.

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
