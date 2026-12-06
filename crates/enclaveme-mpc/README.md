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

## Not here yet

Parties that release a share only to an attested enclave, the channel between
parties, keys behind the ordinary `KeyEnclave` API, refresh, reshare and
backup. See the project's DESIGN.md, section 7.
