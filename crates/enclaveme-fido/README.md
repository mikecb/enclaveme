# enclaveme-fido

**EXPERIMENT. This project is an experiment. It has not been audited or reviewed. Do not use it to protect anything that matters.**

FIDO2 security keys over USB for [EnclaveMe](https://github.com/mikecb/enclaveme),
so that an approver can use a YubiKey (or any FIDO2 key with `hmac-secret`)
from the command line, with no browser.

A group's members can require that people approve each use of a key
(section 13 of the [MPC specification](../enclaveme-mpc/SPEC.md)). An
approver's ML-DSA key can come from a passkey: the key's `hmac-secret`, the
secret behind WebAuthn's `prf` extension, gives 32 bytes after a PIN and a
touch, and the ML-DSA key is derived from them each time (13.9). This crate
asks the security key for those bytes. The approvals are ordinary ML-DSA
ones; members need nothing new.

## The program

```sh
cargo install enclaveme-fido --features cli
```

Once, to make your approver key:

```sh
enclaveme-passkey register --rp approvals.example.org --out alice.passkey
# PIN, two touches. Writes alice.passkey (not secret) and alice.passkey.pub,
# your ML-DSA-87 public key, for the members' lists.
```

Each time you are asked to approve one use of a group's key:

```sh
enclaveme-passkey approve --credential alice.passkey \
    --group group.toml --key release --message release-1.2.3.tar.gz \
    --id 7f3a9c0e5b2d4f6a8c1e3b5d7f9a2c4e --until 1797000000 --uses 1 \
    --out alice.approval
# Shows what it is signing, then the PIN and a touch.
```

The terms, `--id`, `--until` and `--uses`, come from whoever asks for the
approvals and are the same for every approver of that use. The approval file
holds the approver's id, the algorithm and the signature, laid out as in a
note; whoever collects them reads each with `Approval::from_bytes` and makes
the note with `approval::note`.

`--rp` is any name you choose, the same each time. To use the same key from a
browser as well, make it the domain of the web page that will ask for it.

## The library

```rust
let mut key = SecurityKey::only()?;
key.on_waiting(|_| eprintln!("Touch your security key."));
let credential = key.make_credential("approvals.example.org", &pin)?;
let salt = approval::passkey_hmac_secret_salt(b"approvals")?;
let output = key.hmac_secret("approvals.example.org", &credential, &salt, &pin)?;
let me = PasskeyApprover::from_prf(SigAlgorithm::MlDsa87, &output[..])?;
```

## What it does and does not do

- Every evaluation verifies the user with the PIN and asks for a touch, and an
  answer that does not say the user was verified is refused. Without
  verification the key gives a different secret.
- CTAP 2.0 and 2.1 keys; PIN/UV auth protocols one and two.
- **Linux only so far**, through `/dev/hidraw*`. Most distributions' udev
  rules let the logged-in user open FIDO keys. macOS and Windows need their own
  HID calls, not written yet; `SecurityKey::over` takes any other transport.
- USB only: no NFC or Bluetooth.
- The key's attestation is not checked.
- **Tested against a pretend security key and against values worked out with
  Yubico's python-fido2 (`reference/vectors.py`), not yet on a real key.**

Pure Rust: the HID device is read and written as a file; RustCrypto for
P-256, AES-CBC, HMAC and HKDF.
