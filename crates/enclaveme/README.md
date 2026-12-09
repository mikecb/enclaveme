# enclaveme

**EXPERIMENT. This project is an experiment. It has not been audited or reviewed. Do not use it to protect anything that matters.**

Detect and use whatever hardware enclave or TEE is available, with post-quantum defaults.

```rust
let enclave = enclaveme::detect()?;            // best available, or Error::NoEnclave

let key = enclave.signing_key("release")?;     // ML-DSA-87; created if absent
let signature = key.sign(b"message")?;
key.public_key().verify(b"message", &signature)?;
println!("{:?}", key.protection());            // how the private key is protected

let inbox = enclave.kem_key("inbox")?;         // P-384 + ML-KEM-1024 hybrid
let (ciphertext, sent) = inbox.public_key().encapsulate()?;
let received = inbox.decapsulate(&ciphertext)?;

let blob = enclave.seal(b"api token")?;        // only this enclave can open it
let plain = enclave.unseal(&blob)?;
```

On Linux, `detect()` finds a confidential VM (SEV-SNP or TDX) or a TPM 2.0; it
returns `NoEnclave` everywhere else for now. In an SEV-SNP VM, keys are derived
from the hardware's key for the VM and kept across restarts; in a TDX VM they
last as long as the process. The `software` cargo feature adds a backend with no hardware
protection, for development and tests. It is never chosen automatically:

```rust
let enclave = enclaveme::detect().or_else(|_| enclaveme::software())?;
```

## Keys held by a group of machines

With the `mpc` cargo feature, a key can be split across machines so that no
one of them holds it. One file, the same on every machine, says who they are:

```toml
threshold = 2                 # any 2 of the members are needed to use a key

[[member]]
address = "10.0.0.1:7000"
key = "…"                     # what enclaveme::mpc::identity prints there

[[member]]
address = "10.0.0.2:7000"
key = "…"

[[member]]
address = "10.0.0.3:7000"
key = "…"
# role = "recovery"           # optional: its share is only for refreshing and moving keys

[combiner]                    # what the machine that uses the keys must be
level = "hardware"            # "hardware", "operator" or "none"
measurements = ["…"]          # the code it may run
machines = ["…"]              # optional: only on these machines
```

```rust
let local = enclaveme::detect()?;                       // each machine's own enclave

// On each member, for as long as the group is in use:
enclaveme::mpc::Member::open(&local, "group.toml")?.serve()?;

// On the machine that uses the keys:
let enclave = enclaveme::mpc::connect(&local, "group.toml")?;
let key = enclave.signing_key("release")?;              // dealt to the members
let signature = key.sign(b"message")?;                  // any 2 of them are asked

// Now and then: new shares of the same keys, and the old ones forgotten.
enclaveme::mpc::refresh(&local, "group.toml")?;
// A member added, removed or replaced: the same keys, held by the new group.
enclaveme::mpc::reshare(&local, "old-group.toml", "group.toml")?;

// A backup: a second set of shares, on machines that are then switched off.
enclaveme::mpc::backup(&local, "group.toml", "backup.toml")?;
// If the group is lost: the same keys, from the backup, to a new group.
enclaveme::mpc::reshare(&local, "backup.toml", "new-group.toml")?;

// A budget that cannot be put back: the members remember which version of
// it is the latest, and an older copy of its file does not open.
let mut attempts = enclaveme::mpc::Budget::open(&local, "group.toml", "pin-attempts", 10)?;
attempts.spend(1)?;                                     // fails after ten; counted before it returns

// The same for any value of the application's own.
let mut state = enclaveme::mpc::State::open(&local, "group.toml", "not-before")?;
state.set(b"2027-01-01")?;
```

Each time a member is asked for its share it is told what for, and its own
check can refuse:

```rust
use enclaveme::mpc::{self, Operation};

// On a member: sign only what two people have approved.
let member = mpc::Member::open(&local, "group.toml")?.approve(move |asking| {
    let Some(purpose) = asking.purpose() else { return false };
    match purpose.operation() {
        Operation::Sign => approved_by_two(purpose.note(), purpose.subject()),
        Operation::DealAgain => true,          // refresh and reshare
        _ => false,
    }
});

// On the machine that uses the keys: send the approvals along with each request.
let enclave = mpc::connect_with(&local, "group.toml", move |purpose| {
    approvals.for_digest(purpose.subject())    // the SHA-512 digest of the message
})?;
```

Signatures by named people are ready-made. Each approver signs
`mpc::statement(...)` for the key, the operation, the digest and the terms
(until when, and how many uses) with an ML-DSA key of their own, and each
member checks them:

```rust
// Two of these three sign every use, for a day at most; refresh and reshare need nobody.
let approvers = mpc::Approvers::new(2, [alice, bob, carol])?
    .lasting_at_most(Duration::from_secs(86_400))
    .not_for(Operation::DealAgain);
let member = mpc::Member::open(&local, "group.toml")?.approved_by(approvers);
// Whoever asks the approvers picks the terms: once, within the hour.
let terms = mpc::Terms::new()?.until(SystemTime::now() + Duration::from_secs(3600))?.uses(1)?;
// The combiner sends what it collected: mpc::approval::note(&terms, &approvals).
```

An expiry is read on each member's clock, and uses are counted in each
member's store. With a `threshold` over half the members, an approval for
one use is used once; otherwise it can be used up to
members × uses / threshold times.

What to know:

- **The key is whole while it is used**, in the one process that uses it. The
  file says what that process must be, and each member checks the hardware's
  evidence for it before giving up a share. At level `"none"` it is an ordinary
  process, known only by its identity key.
- **Every machine must get the file from somewhere it trusts.** Whoever can
  change a member's copy decides who gets its shares.
- **A member needs an enclave that keeps keys across restarts**: a TPM, or an
  SEV-SNP VM, where `detect()` derives keys from the hardware's key for the VM
  and its measurement. A TDX VM has no such key, and is refused as a member.
- **The combiner can require the members' evidence too**, with a `[members]`
  section in the file: `level` and `measurements`, and optionally
  `machines`. A member that does not show evidence that meets it gets no
  share and is asked nothing. Such a member must run in a TEE that keeps its
  identity key inside and across restarts: `detect()` in an SEV-SNP VM, or
  `Config::tee` over a TEE of the application's own. Those keys are bound to
  the code, so a member whose code changes starts again as a new member.
- **Making a key needs every member; using one needs the threshold.** So does
  a refresh need every member. It gives each a new share of the same keys, and
  shares stolen before it are of no use with shares stolen after it. A member
  that is lost for good is replaced with a reshare, which needs the threshold
  of the old members and every one of the new.
- **A member takes the combiner's word for what a use is.** It sees the
  operation, a digest and the application's note, never the message. With
  the threshold of shares the combiner has the key, so this is worth what
  the evidence for the combiner's code is worth, and nothing more at level
  `"none"`.
- **A recovery member gives its share only for refreshing and moving keys.**
  It does not count towards the threshold a use needs.
- **A key moves only to a group its members know.** A member that stays is
  started with the new file. A member that leaves is told of the new group
  with `Member::moving_to` before the reshare.
- **A backup is a second group, with a file of its own.** Its machines run
  as members while the backup is made and can be switched off afterwards;
  give them `role = "recovery"`. The backup stays good when the keys are
  refreshed or moved. Any `threshold` of its members can bring every key
  back, so choose them as carefully as the group. Bringing keys back from
  it after the group is lost also needs a copy of the combiner's records,
  which are the files named `key-_g-….bin` in its store directory and are
  not secret: keep one with the backup, taken after it was made.
- **The combiner's records are made again from the members** with
  `enclaveme::mpc::rebuild`, after its disk was lost or put back from an
  older copy. It needs `threshold` of the members, brings back every key
  and the key that seals, and drops keys deleted since. Run it before
  making keys or sealing; it is safe to run at every start. It does not
  bring back a `State`, and an older copy of one is still refused. If the
  keys have a backup, `enclaveme::mpc::rebuild_with_backups` asks the
  backup's members too, and makes again each backup the records no
  longer name.
- **A key with a backup cannot be deleted** until the backup has been
  forgotten (`enclaveme::mpc::forget_backup`), which needs its members.
- **A `Budget` is spent before what it is spent on is done**, and a
  `State` is changed before the change is acted on: act only if `spend`
  or `set` succeeded. The limit of a budget is given by the application
  each time; only what was spent is kept. Opening and changing one each need more than
  half of the members. The members see that it changed, never its value.
- **A `State` that was put back stays refused**, and nobody holds another
  copy: this notices, and does not repair. Its file is `key-_s-….bin` in
  the store directory. One process changes it at a time.
- **The members' memory of a `State` is a file on each of them**, and does
  not move with a reshare. Open each `State` with the new file straight
  after one. Someone who can put back the files of more than half of the
  members as well as the combiner's can put a `State` back.
- A setting the file does not know is an error.
- Tested with processes that have no hardware evidence only. The feature's TLS
  library needs a C compiler to build.

The protocols underneath are specified in
[`enclaveme-mpc`](https://github.com/mikecb/enclaveme/blob/main/crates/enclaveme-mpc/SPEC.md).

Part of [EnclaveMe](https://github.com/mikecb/enclaveme); see the project's
DESIGN.md for what is planned.
