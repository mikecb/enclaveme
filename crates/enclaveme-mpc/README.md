# enclaveme-mpc

**EXPERIMENT. This project is an experiment. It has not been audited or reviewed. Do not use it to protect anything that matters.**

MPC virtual enclave backend for [EnclaveMe](https://github.com/mikecb/enclaveme).

A virtual enclave protects a secret by never having it in one place: each of
*n* parties holds a share, and any *t* of them can bring the secret back. This
crate is being built in steps. So far it does attested secret release: a
secret is split among parties, and they give it back only to an enclave that
proves what it is.

Every protocol is written down in [SPEC.md](SPEC.md) before it is
implemented: what is computed, why it holds and what it does not give.

## Verifiable secret sharing

```rust
use enclaveme_mpc::sharing::deal;

// The dealer: any 2 of 3 parties can bring the secret back.
let (dealing, shares) = deal(&secret, 2, 3, b"backups/2026")?;

// Each party, with the public dealing and its own share:
dealing.check(&share)?;

// Later, whoever is given two shares. Every share is checked first, so a
// wrong one is refused and its party named.
let secret = dealing.combine(&[share_a, share_c])?;
```

The scheme is Shamir's, made checkable with hash commitments. It uses a hash
function and arithmetic in a prime field and nothing else, so nothing it
publishes about a secret can be undone by a quantum computer.

[SPEC.md](SPEC.md) is the specification: what is computed, why it holds, what
it does not give, and how it differs from the paper the construction comes
from (Π_LA, IACR ePrint 2023/1669). `reference/sharing_v1.py` is a second
implementation, written from the specification, that the Rust code is tested
against.

## Releasing a share to an attested enclave

A party gives its share only to an enclave whose hardware evidence meets the
party's policy, and only if the application's own check approves the request.
The share travels encrypted to a key that the same evidence vouches for.

```rust
use enclaveme_mpc::release::{self, Party};

// A party: who may have the share, and for what.
let policy = Policy::at_least(Level::Hardware).measurement(&expected);
let mut party = Party::new(dealing, share, policy)?
    .approve(|asking| asking.payload() == b"nightly restore");
let challenge = party.challenge()?;
let response = party.release(&request)?;       // or a refusal saying why

// The enclave, between those two calls and after:
let binding = release::binding(&challenge, &dealing, payload);
let attested = enclave.at_least(Level::Hardware)?.nonce(&binding).kem_key("release")?;
let request = release::request(&challenge, &dealing, payload,
    attested.output.algorithm(), attested.output.as_bytes(), &attested.attestation)?;
let share = release::open(&response, &challenge, &dealing, payload,
    |ciphertext| key.decapsulate(ciphertext))?;
```

The messages are plain bytes and need no secure channel. Section 2 of
[SPEC.md](SPEC.md) says why that is safe and what it does not cover. This has
been tested end to end only with a process that has no hardware evidence,
where the policy asks for no level.

## A channel between machines

```rust
use enclaveme_mpc::channel::{Channel, Identity};

// An identity is an ML-DSA-87 key; the private half can stay in an enclave.
let key = enclaveme::detect()?.signing_key("identity")?;
let identity = Identity::new(key.public_key().as_bytes(), move |message| key.sign(message))?;

// The side that listens proves its identity:
let mut channel = Channel::accept(stream, &identity)?;

// The side that connects names the key it expects, and may prove its own:
let mut channel = Channel::connect(stream, &their_key, None)?;
channel.send(b"hello")?;
```

It runs over anything that carries bytes in order, such as a `TcpStream`.
It is TLS 1.3, through `rustls`, with every choice fixed (section 3 of
[SPEC.md](SPEC.md)): keys are agreed with ML-KEM-768 and X25519 together,
identity keys are ML-DSA-87 and are used directly in place of certificates,
and messages are encrypted with AES-256-GCM. Two things to know:

- The key exchange is one security category below the project's default
  (ML-KEM-768 where the rest uses ML-KEM-1024), because that is what the TLS
  library offers today.
- `rustls` gets its cryptography from `aws-lc-rs`, which is C and assembly.
  This is the one crate in the project that needs a C compiler to build.

## Getting shares to the parties

A group lists the parties' identity keys and how many are needed. The dealer
gives each party its share over a channel, and each party answers with a
signed acceptance once its share checks.

```rust
use enclaveme_mpc::group::Group;

let group = Group::new(2, &[key_1, key_2, key_3])?;

// The dealer, for each party:
let mut channel = Channel::connect(stream, group.member(share.party()).unwrap(), Some(&dealer))?;
let acceptance = group.deliver(&mut channel, &dealing, &share)?;
// With all of them, the dealing is in use:
group.accepted(&dealing, &acceptances)?;

// Each party:
let mut channel = Channel::accept(stream, &identity)?;
let (dealing, share) = group.receive(&mut channel, &identity, &dealer_key)?;
```

Then release is one call on each side:

```rust
// The party:
party.serve(&mut channel)?;

// The enclave:
let share = release::ask(&mut channel, &dealing, payload,
    |binding| { /* attest a KEM key with this nonce */ },
    |ciphertext| key.decapsulate(ciphertext))?;
```

## Not here yet

Roles for parties, identity keys vouched for by hardware evidence, keys
behind the ordinary `KeyEnclave` API, refresh, reshare and backup. See the
project's DESIGN.md, section 7.
