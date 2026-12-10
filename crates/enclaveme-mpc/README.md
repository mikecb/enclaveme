# enclaveme-mpc

**EXPERIMENT. This project is an experiment. It has not been audited or reviewed. Do not use it to protect anything that matters.**

MPC virtual enclave backend for [EnclaveMe](https://github.com/mikecb/enclaveme).

A virtual enclave protects a secret by never having it in one place: each of
*n* parties holds a share, and any *t* of them can bring the secret back. This
crate is being built in steps. So far it does three things:

- **Keys held by a group.** A signing or decryption key is split across
  machines and used through the ordinary EnclaveMe key API. The key is put
  back together in one process, the combiner, for each use, and each
  member is told what the use is and can refuse it. The shares can be
  refreshed, the group changed, and the key backed up to a second group,
  without changing the key.
- **Attested secret release.** A secret is split among parties, and they
  give it back only to an enclave that proves what it is.
- **State that cannot be put back.** The members of a group remember
  which version of a state their combiner keeps is the latest, so an
  older copy put back in its storage is refused.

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

## Keys held by a group

Each machine that holds shares runs a member. It takes shares from the
group's combiner and nobody else, keeps them sealed by its own enclave, and
releases one only when the combiner's evidence meets its policy.

```rust
use enclaveme_mpc::member::Member;

let identity = Identity::from_key(keys.clone(), &KeyName::new("identity")?)?;
// The combiner is whatever hardware-protected enclave runs this code.
let policy = Policy::at_least(Level::Hardware).measurement(&combiner_code);
let member = Member::attested(group, identity, policy, keys, store)?;
member.listen(&TcpListener::bind("0.0.0.0:7000")?);
```

A group with no TEE for its combiner names the combiner's identity key
instead, and says so with a policy that asks for nothing:
`Member::new(group, identity, &combiner_key, Policy::new(), keys, store)`.

A member can narrow who it answers with a check of its own. The check sees
the caller's identity key, the address its connection came from, and what
its evidence showed, including which machine it is on where the hardware
says:

```rust
let member = member.admit(move |caller| {
    let machine = caller.evidence().and_then(|evidence| evidence.machine());
    machine == Some(&combiner_chip[..])
});
```

Every request for a share says what it is for (section 9 of
[SPEC.md](SPEC.md)): the operation, the SHA-512 digest of the message,
ciphertext or blob, and a note from the application on the combiner. The
check on each release (`Member::approve`) sees that, with the same caller
and the key that is asked for:

```rust
use enclaveme_mpc::purpose::{Operation, Role};

let member = member.approve(move |asking| {
    let Some(purpose) = asking.purpose() else { return false };
    match purpose.operation() {
        // The note carries whatever the application's approvers signed.
        Operation::Sign => signed_off(purpose.note(), purpose.subject()),
        Operation::DealAgain => true,
        _ => false,
    }
});

// A member whose share is only for refreshing keys and moving them:
let spare = spare.role(Role::Recovery);
```

Signatures by named people are ready-made (section 13 of
[SPEC.md](SPEC.md)). Each approver signs `approval::statement` for the
group, the key, the operation, its subject and the terms (until when, how
many uses, and a random id), with an ML-DSA key of their own, and the
combiner sends the terms and the signatures as the note:

```rust
use enclaveme_mpc::approval::{self, Approvers, Terms};

// Two of these three must sign each use, for a day at most; refreshing
// needs nobody.
let member = member.approved_by(
    Approvers::new(2, [alice, bob, carol])?
        .lasting_at_most(Duration::from_secs(86_400))
        .not_for(Operation::DealAgain),
);

// Whoever asks the approvers: once, within the hour.
let terms = Terms::new()?.until(SystemTime::now() + Duration::from_secs(3600))?.uses(1)?;

// On the combiner: the approvals collected for this message.
let combiner = combiner.noting(move |purpose| {
    let (terms, approvals) = collected.for_digest(purpose.subject());
    approval::note(&terms, &approvals).unwrap_or_default()
});
```

An approver's key can come from a passkey such as a YubiKey
(`approval::PasskeyApprover`, section 13.9 of [SPEC.md](SPEC.md)). The
passkey's PRF (WebAuthn's `prf` extension, or CTAP2 `hmac-secret` with
`approval::passkey_hmac_secret_salt`) gives 32 bytes after a touch and a
PIN, and the ML-DSA key is derived from them each time. Nothing is
stored, and the approvals are ordinary ML-DSA ones:

```rust
// Asked with user verification, for approval::passkey_prf_input(b"approvals").
let me = PasskeyApprover::from_prf(SigAlgorithm::MlDsa87, &prf_output)?;
let listed = me.approver().clone();          // once, onto members' lists
let approval = me.approve(&group, &context, Operation::Sign, &digest, &terms)?;
drop(me);                                    // the key is wiped
```

With a security key over USB and no browser, `enclaveme-passkey` (crate
`enclaveme-fido`) does all of this in one command, and writes the approval
as `Approval::to_bytes` for whoever collects them (`Approval::from_bytes`).

Each member reads the expiry on its own clock and counts uses in its own
store, before its share leaves. With *t* over half of *n*, an approval for
one use is used once; otherwise up to ⌊*n* × uses / *t*⌋ times.

The machine that uses the keys has a key enclave like any other:

```rust
use enclaveme_mpc::combiner::{Combiner, VirtualEnclave};

let combiner = Combiner::tcp(group, identity, keys, tee, &["a:7000", "b:7000", "c:7000"])?
    // What the members are shown with each request, beside its purpose.
    .noting(move |purpose| approvals.for_digest(purpose.subject()));
let held = Arc::new(VirtualEnclave::new(combiner, store));
let enclave = Enclave::from_parts(held.clone(), None);

let key = enclave.signing_key("release")?;   // dealt to the members
let signature = key.sign(b"message")?;       // any t of them are asked
key.protection();                            // Protection::SharedAtRest

// A refresh: every member gets a new share of each key and forgets the old.
held.renew()?;
// A reshare: a combiner for the new group deals itself the old group's keys.
VirtualEnclave::new(new_combiner.moving_from(old_combiner), store).renew()?;

// A backup: a second group is dealt the same keys, which stay where they are.
VirtualEnclave::new(backup_combiner.backing_up(combiner), store).renew()?;
// A restore, when the first group is lost: a reshare from the backup's group.
VirtualEnclave::new(new_combiner.moving_from(backup_combiner), copy_of_store).renew()?;
```

What to know (section 6 of [SPEC.md](SPEC.md) has the rest):

- **The key is in one place while it is used.** The combiner sees it. That
  place is as good as the enclave the combiner runs in, and no better than
  an ordinary process if it runs in none. Members whose policy asks for no
  level allow that.
- **A member is told what each use is, and takes the combiner's word for
  it.** With *t* shares the combiner has the key. What it says it will do
  is true if its code is what the members' policy names, and is worth no
  more than that. A member sees a digest, never the message.
- **A role is the member's own.** A recovery member gives its share only
  for a key to be dealt again. Nothing but that member enforces it.
- **A key moves only to a group its members know**: their own, or one they
  were told of with `Member::moving_to`. A combiner alone can refresh a
  key, and cannot move it to members of its choosing.
- **Making a key needs every member; using it needs *t*.** A refresh needs
  every member too. It deals each key again, so old shares and new do not
  add up, and a share that was lost is replaced. A reshare deals the keys
  to another group and needs *t* of the old members and all of the new
  (section 8 of [SPEC.md](SPEC.md)).
- **A backup is a second dealing to a second group** (section 10 of
  [SPEC.md](SPEC.md)). Its members check and accept their shares as any
  member does, and can then be switched off. It stays good when the key
  is refreshed or moved, it is as much the key as the first group's
  shares are, and a key that has one is not deleted until it is forgotten.
  Restoring after the group that held the key is lost needs a copy of the
  combiner's records, taken at any time since the backup was made.
- **The combiner's records are made again from the members**
  (`VirtualEnclave::rebuild`, section 12 of [SPEC.md](SPEC.md)). Each
  member says which keys it holds shares of and which dealings; a record
  that is missing is made, one that names forgotten shares is brought up
  to date, and one whose key was deleted is removed. It needs *t*
  members. A key is not made again under a name the members hold:
  rebuild instead. A combiner `with_backup_group` asks a backup's members
  the same, and makes again each backup they hold that the record does
  not name.
- **Known by evidence alone, the combiner is any machine that runs the
  named code** in a good enough place, whoever operates it. A combiner in
  an enclave shows each member the evidence for its identity key on every
  connection (section 7 of [SPEC.md](SPEC.md)), so it can restart with new
  keys and still be the combiner. `Member::admit` can hold it to one
  machine.
- **Members can show their own evidence.** A member made `showing` its
  TEE answers the combiner's request with the evidence for its identity
  key, and a combiner made `members_attested(policy)` asks every member
  for it before sending or asking anything (section 7 of
  [SPEC.md](SPEC.md)). One that does not pass counts as unreachable. The
  policy is one for the group: it names what every member must be, not
  which is on which machine.
- **An address proves nothing.** It is the last hop's, and whatever the
  network makes it. Use it to narrow who is answered, never by itself.
- Tested with processes that have no hardware evidence only.

## State that cannot be put back

An enclave's counter or budget is a file on storage it does not control.
Sealing shows the enclave wrote it, and not that it is the latest thing
the enclave wrote. The members of a group remember that:

```rust
use enclaveme_mpc::state::{self, Version};

let id = state::id(b"attempts");

// When the combiner starts: is what it found in its storage the latest?
let found = Version::of(number, &stored)?;       // `stored`: the sealed bytes
combiner.check_state(&id, Some(&found))?;        // Error::RolledBack if not
combiner.record_state(&id, &found)?;

// A change: store it, record it, and only then act on it.
let next = Version::of(number + 1, &new_stored)?;
combiner.record_state(&id, &next)?;
```

The `enclaveme` crate's `mpc::State` does the storing and sealing as
well, and its `mpc::Budget` keeps an amount that is spent and cannot be
unspent.
What to know (section 11 of [SPEC.md](SPEC.md) has the rest):

- **Stored first, acted on last.** A change is on disk before any member
  hears of it, and counts once more than half of them have taken it.
- **Seal what is stored**, with the state's id and number under the seal,
  and check that before telling the members of it. The digest is of the
  sealed bytes.
- **It notices and does not repair.** The members hold numbers and
  digests, never the state. One that fails the check stays refused.
- **A member's memory is a file on its machine.** If more than half of
  the members are put back as well, so is the state; if a change reached
  only just over half, fewer are enough.
- **The versions do not move with a reshare**, and a member's answer is
  not signed: the channel says who gave it.

## Not here yet

Limits on rate and delays, and backups that need nobody there when they
are made. See the project's DESIGN.md, section 7.

The set-up code above can be replaced by one file: the `enclaveme` crate's
`mpc` feature reads a `group.toml` and does the rest.
