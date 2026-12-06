# enclaveme-mpc

**EXPERIMENT. This project is an experiment. It has not been audited or reviewed. Do not use it to protect anything that matters.**

MPC virtual enclave backend for [EnclaveMe](https://github.com/mikecb/enclaveme).

A virtual enclave protects a secret by never having it in one place: each of
*n* parties holds a share, and any *t* of them can bring the secret back. This
crate is being built in steps, and so far has the first.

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
it does not give, and **what has not been checked yet**. In particular, it has
not been compared line by line with the paper the construction comes from.
`reference/sharing_v1.py` is a second implementation, written from the
specification, that the Rust code is tested against.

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

The messages are plain bytes and need no secure channel; carrying them is up
to the application for now. Section 2 of [SPEC.md](SPEC.md) says why that is
safe and what it does not cover. This has been tested end to end only with a
process that has no hardware evidence, where the policy asks for no level.

## Not here yet

Getting shares to the parties and collecting their acceptances, the channel
between parties and a party that serves requests over it, keys behind the
ordinary `KeyEnclave` API, refresh, reshare and backup. See the project's
DESIGN.md, section 7.
