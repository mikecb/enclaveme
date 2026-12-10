# enclaveme-fido

**EXPERIMENT. This project is an experiment. It has not been audited or reviewed. Do not use it to protect anything that matters.**

FIDO2 security keys over USB for [EnclaveMe](https://github.com/mikecb/enclaveme):
a YubiKey, or any FIDO2 key with `hmac-secret`, used from the command line
with no browser, for three things.

- **Signing as a person** ([SPEC.md](SPEC.md)). A signature that is
  post-quantum (ML-DSA) and carries the security key's own signature saying
  it asked for the PIN and a touch and got them: evidence that a person
  signed, not a program that has the key. For code commits, releases,
  approvals, anything with a context string to say which.
- **Signing as an agent** ([SPEC.md](SPEC.md), sections 8 to 13). An AI
  agent signs with its own key under a person's mandate, signed as above,
  and each signature says which model and prompt (by SHA-512) the agent ran
  with. The mandate limits the models, prompts, contexts and time, and can
  carry an enclave's attestation that the agent's key is held by measured
  code; a checker can tell an agent's signature from a person's.
- **Approving uses of a group's keys** (section 13 of the
  [MPC specification](../enclaveme-mpc/SPEC.md)). The approver's ML-DSA key
  is the same derived key; the approvals are ordinary ML-DSA ones.

The ML-DSA key is derived from the security key's `hmac-secret` (the secret
behind WebAuthn's `prf` extension), asked with the PIN, so nothing is stored:
the security key is the key.

## The program

```sh
cargo install enclaveme-fido --features cli
```

Once, to become a signer:

```sh
enclaveme-passkey register --rp sign.example.org --out alice.signer
# PIN, three touches. Writes alice.signer (not secret: give it to whoever
# checks your signatures) and alice.signer.pub, the bare ML-DSA-87 public
# key, for groups' lists of approvers.
```

Signing and checking:

```sh
enclaveme-passkey sign --signer alice.signer --context git-commit \
    --message commit.txt --out commit.sig            # PIN, one touch
enclaveme-passkey verify --signer alice.signer --context git-commit \
    --message commit.txt --signature commit.sig --roots yubico-roots.pem
```

`verify` needs no security key. `--roots` are the makers' attestation root
certificates, from the makers (Yubico publishes theirs); they are what make
the "user verified" flag mean something. `--model AAGUID` narrows it to one
model. `--unattested yes` skips the attestation, and the flag is then only
the key's own word.

Signing as an agent: the agent makes a key, a person mandates it, and the
agent signs with no person there.

```sh
enclaveme-passkey agent-key --out bot.key        # bot.key is secret; bot.key.pub is not
enclaveme-passkey mandate --signer alice.signer --agent bot.key.pub \
    --name release-bot --until 1800000000 --models claude-opus-5-5 \
    --prompts system-prompt.txt --contexts git-commit --out bot.mandate   # PIN, one touch
enclaveme-passkey agent-sign --agent bot.key --mandate bot.mandate \
    --context git-commit --message commit.txt \
    --model claude-opus-5-5 --prompt system-prompt.txt --out commit.sig
enclaveme-passkey agent-verify --signer alice.signer --mandate bot.mandate \
    --context git-commit --message commit.txt --signature commit.sig --roots yubico-roots.pem
```

The model and prompt are the agent's claims, signed with the message and
limited by the mandate (SPEC.md, 13). Where the agent makes its key in an
enclave, `mandate --attestation FILE` carries the enclave's attestation of
it, and `agent-verify --enclave-measurement HEX` requires the key to be held
by that code, so the claims are the measured code's, not just the key
holder's.

Approving one use of a group's key:

```sh
enclaveme-passkey approve --signer alice.signer \
    --group group.toml --key release --message release-1.2.3.tar.gz \
    --id 7f3a9c0e5b2d4f6a8c1e3b5d7f9a2c4e --until 1797000000 --uses 1 \
    --out alice.approval
```

The terms, `--id`, `--until` and `--uses`, come from whoever asks for the
approvals and are the same for every approver of that use. The approval file
is `Approval::to_bytes`, for `Approval::from_bytes` and `approval::note`.

## The library

```rust
let mut key = SecurityKey::only()?;
key.on_waiting(|_| eprintln!("Touch your security key."));
let signer = Signer::register(&mut key, "sign.example.org", "approvals", SigAlgorithm::MlDsa87, &pin)?;
let signature = signer.sign(&mut key, b"git-commit", &message, &pin)?;

// Whoever checks:
let trusted = signer.check(&Policy::trusting_pem(&roots)?, SystemTime::now())?;
trusted.verify(b"git-commit", &message, &signature)?;
```

`SecurityKey` also gives the raw parts: `register` (makeCredential),
`assert` (getAssertion, with `hmac-secret` if asked) and `hmac_secret`.

## What it does and does not do

- Every getAssertion verifies the user with the PIN and asks for a touch, and
  an answer that does not say the user was verified is refused.
- **The evidence of a person is classical.** The security key signs with
  ECDSA P-256; whoever can forge P-256 can forge that a person was there. The
  ML-DSA signature itself stays good.
- CTAP 2.0 and 2.1 keys; PIN/UV auth protocols one and two; `packed`
  attestation, with chains in ECDSA P-256, P-384 or RSA.
- No browser: assertions a browser makes sign its JSON client data, which
  this version does not read.
- **Linux only so far**, through `/dev/hidraw*`. Most distributions' udev
  rules let the logged-in user open FIDO keys. macOS and Windows need their own
  HID calls, not written yet; `SecurityKey::over` takes any other transport.
- USB only: no NFC or Bluetooth.
- **Tested against a pretend security key, and both ways against Yubico's
  python-fido2** (`reference/`: values and an attestation it made are read
  here, and what this crate makes passes its verifier); **not yet on a real
  key.**

Pure Rust: the HID device is read and written as a file; RustCrypto for
P-256, AES-CBC, HMAC, HKDF and ML-DSA, `x509-cert` and `rsa` for
attestation chains.
