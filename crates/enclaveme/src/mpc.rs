//! Keys held by a group of machines, set up from one file.
//!
//! A key made here exists in one piece only while it is being used. The
//! rest of the time each machine of the group holds a share of it, and
//! fewer than the threshold of them learn nothing. The machine that uses
//! the keys, the combiner, gets an [`Enclave`] like any other.
//!
//! One file, `group.toml`, says who the machines are. It is the same file
//! on every one of them.
//!
//! ```toml
//! # Any 2 of these 3 are needed to use a key.
//! threshold = 2
//!
//! [[member]]
//! address = "10.0.0.1:7000"
//! key = "…"                    # what enclaveme::mpc::identity prints there
//!
//! [[member]]
//! address = "10.0.0.2:7000"
//! key = "…"
//!
//! [[member]]
//! address = "10.0.0.3:7000"
//! key = "…"
//! # role = "recovery"          # optional: its share is only for dealing keys again
//!
//! # What the machine that uses the keys must be.
//! [combiner]
//! level = "hardware"           # "hardware", "operator" or "none"
//! measurements = ["…"]         # the code it may run
//! machines = ["…"]             # optional: only on these machines
//! # key = "…"                  # optional: only the holder of this identity key
//!
//! # Optional: what every member must be, where they run in TEEs too.
//! # [members]
//! # level = "hardware"
//! # measurements = ["…"]
//! ```
//!
//! On every machine, once, to learn the key that goes in the file:
//!
//! ```no_run
//! # fn main() -> enclaveme::Result<()> {
//! let local = enclaveme::detect()?;
//! println!("{}", enclaveme::mpc::identity(&local)?);
//! # Ok(())
//! # }
//! ```
//!
//! On each member, for as long as the group is in use:
//!
//! ```no_run
//! # fn main() -> enclaveme::Result<()> {
//! let local = enclaveme::detect()?;
//! enclaveme::mpc::Member::open(&local, "group.toml")?.serve()?;
//! # Ok(())
//! # }
//! ```
//!
//! On the combiner:
//!
//! ```no_run
//! # fn main() -> enclaveme::Result<()> {
//! let local = enclaveme::detect()?;
//! let enclave = enclaveme::mpc::connect(&local, "group.toml")?;
//!
//! let key = enclave.signing_key("release")?; // dealt to the members
//! let signature = key.sign(b"message")?; // any `threshold` of them are asked
//! # Ok(())
//! # }
//! ```
//!
//! # Refreshing the shares, and changing the group
//!
//! On the combiner, as often as the group has decided:
//!
//! ```no_run
//! # fn main() -> enclaveme::Result<()> {
//! let local = enclaveme::detect()?;
//! enclaveme::mpc::refresh(&local, "group.toml")?;
//! # Ok(())
//! # }
//! ```
//!
//! [`refresh`] gives every member a new share of every key and has the
//! old ones forgotten. The keys stay the same. Old shares and new do not
//! add up, so shares stolen before a refresh are of no use with shares
//! stolen after it.
//!
//! [`reshare`] moves the keys to the group in another file: with a
//! member added, removed or replaced, or another threshold. A member
//! gives its share for that only to a group it knows: the one in the file
//! it was started with, or one it was told of with
//! [`Member::moving_to`].
//!
//! # Backups
//!
//! A backup is a second set of shares of every key, held by a second
//! group of machines with a file of its own. They are needed when the
//! backup is made and when it is used, and are best switched off and kept
//! somewhere else in between. On the combiner:
//!
//! ```no_run
//! # fn main() -> enclaveme::Result<()> {
//! let local = enclaveme::detect()?;
//! enclaveme::mpc::backup(&local, "group.toml", "backup.toml")?;
//! # Ok(())
//! # }
//! ```
//!
//! The members of the group must know the backup's group
//! ([`Member::moving_to`]), and every machine in `backup.toml` must be
//! running as a member. Give them `role = "recovery"`, so that their
//! shares are for bringing keys back and nothing else.
//!
//! If the group is lost, the keys are brought back to a new group with
//! [`reshare`], from the backup's file:
//!
//! ```no_run
//! # fn main() -> enclaveme::Result<()> {
//! let local = enclaveme::detect()?;
//! enclaveme::mpc::reshare(&local, "backup.toml", "new-group.toml")?;
//! let enclave = enclaveme::mpc::connect(&local, "new-group.toml")?;
//! # Ok(())
//! # }
//! ```
//!
//! That needs `threshold` of the backup's members, started knowing the
//! new group, every member of the new group, and the combiner's records
//! of the keys (see the rules below). The backup is still a backup
//! afterwards.
//!
//! # Approving each use
//!
//! Every time the combiner asks a member for a share it says what for:
//! signing, decapsulating, sealing, unsealing or dealing the key again,
//! and the digest of the message, ciphertext or blob. A member's own
//! check sees that, with whatever note the application on the combiner
//! sent along ([`connect_with`]):
//!
//! ```no_run
//! # fn main() -> enclaveme::Result<()> {
//! use enclaveme::mpc::{self, Operation};
//!
//! let local = enclaveme::detect()?;
//! # let approved_by_two_people = |_: &[u8], _: &[u8; 64]| true;
//! let member = mpc::Member::open(&local, "group.toml")?.approve(move |asking| {
//!     let Some(purpose) = asking.purpose() else {
//!         return false;
//!     };
//!     match purpose.operation() {
//!         // The note carries signatures over the digest of the message.
//!         Operation::Sign => approved_by_two_people(purpose.note(), purpose.subject()),
//!         Operation::DealAgain => true,
//!         _ => false,
//!     }
//! });
//! member.serve()?;
//! # Ok(())
//! # }
//! ```
//!
//! Signatures by named people are common enough to be ready-made
//! ([`Member::approved_by`], [`approval`]). Each person signs the
//! [`statement`] for the use, and for how long and how often it may be
//! used ([`Terms`]), with a key of their own:
//!
//! ```no_run
//! # fn main() -> enclaveme::Result<()> {
//! use enclaveme::mpc::{self, Approver, Approvers, Operation};
//! use enclaveme::SigAlgorithm;
//!
//! let local = enclaveme::detect()?;
//! # let (alice, bob, carol): (Vec<u8>, Vec<u8>, Vec<u8>) = todo!();
//! let people = [&alice, &bob, &carol].map(|key| Approver::new(SigAlgorithm::MlDsa87, key));
//! let approvers = Approvers::new(2, people.into_iter().collect::<Result<Vec<_>, _>>()?)?
//!     .lasting_at_most(std::time::Duration::from_secs(24 * 60 * 60))  // a day at most
//!     .not_for(Operation::DealAgain);    // refresh and reshare need nobody
//! mpc::Member::open(&local, "group.toml")?.approved_by(approvers).serve()?;
//! # Ok(())
//! # }
//! ```
//!
//! An approver's key can come from a passkey, such as a YubiKey
//! ([`PasskeyApprover`]): the passkey's PRF, asked with user verification
//! for [`approval::passkey_prf_input`], gives 32 bytes, and the ML-DSA key
//! is derived from them each time. Nothing is stored, and members check
//! the approvals as any others.
//!
//! ```no_run
//! # fn main() -> enclaveme::Result<()> {
//! # let (prf_output, terms, digest): ([u8; 32], enclaveme::mpc::Terms, [u8; 64]) = todo!();
//! use enclaveme::mpc::{self, Approval, Operation, PasskeyApprover};
//! use enclaveme::{Algorithm, SigAlgorithm};
//!
//! // `prf_output`: from WebAuthn's `prf` extension, or CTAP2 `hmac-secret`.
//! let me = PasskeyApprover::from_prf(SigAlgorithm::MlDsa87, &prf_output)?;
//! let public_key = me.approver().public_key();   // once, for members' lists
//! let algorithm = Algorithm::Sig(SigAlgorithm::MlDsa87);
//! let statement =
//!     mpc::statement("group.toml", "release", algorithm, Operation::Sign, &digest, &terms)?;
//! let approval = Approval::new(me.approver(), &me.sign(&statement)?)?;
//! # Ok(())
//! # }
//! ```
//!
//! What the member is told is what the combiner says it will do. That is
//! the truth if the combiner's code tells it, which is why the file names
//! that code. Once the combiner has `threshold` shares it has the key.
//!
//! # The file
//!
//! - `threshold`: how many members are needed to use a key.
//! - `[[member]]`, once for each member, in an order every copy of the
//!   file keeps: the `address` the combiner reaches it at, as `host:port`,
//!   and its identity `key`.
//!   - `role`: if `"recovery"`, the member gives its share only for keys
//!     to be refreshed or moved to another group, never for them to be
//!     used. It is a share kept for when another member is lost. Such
//!     members do not count towards the `threshold` a use needs: a group
//!     with fewer than `threshold` others can hold a backup, and no keys
//!     of its own. `"full"`, the default, is a member that gives its
//!     share for anything.
//! - `[combiner]`: what a member requires of whoever asks for its shares.
//!   - `level`: how well protected it must be. `"hardware"` is a
//!     confidential VM (SEV-SNP, TDX), `"operator"` also accepts a Nitro
//!     enclave, and `"none"` accepts an ordinary process.
//!   - `measurements`: the code it may run, as the hardware measures it.
//!     Needed unless the level is `"none"`.
//!   - `machines`: if given, the only machines it may run on, as
//!     [`Verified::machine`] names them. SEV-SNP and Nitro say which
//!     machine a place is on; TDX does not yet.
//!   - `key`: if given, the combiner's identity key. Needed at level
//!     `"none"`, where it is all that says who the combiner is.
//! - `[members]`: optional. What the combiner requires of every member,
//!   beyond its `key`: evidence for that key, on every connection, from
//!   a place and code that meet it. A member that does not show it is
//!   given no share and asked nothing, as if it could not be reached.
//!   - `level`: `"hardware"` or `"operator"`, as above.
//!   - `measurements`: the code the members may run. Needed.
//!   - `machines`: if given, the only machines a member may run on. Any
//!     member may be on any of them.
//!
//! # State that cannot be put back
//!
//! A [`State`] is a value the combiner keeps on its own machine, sealed:
//! a count of attempts, what is left of a budget. Sealing alone does not
//! stop whoever runs the machine from putting back an older copy of the
//! file. So the members remember which version is the latest, and an
//! older one does not open:
//!
//! ```no_run
//! # fn main() -> enclaveme::Result<()> {
//! let local = enclaveme::detect()?;
//! let mut attempts = enclaveme::mpc::State::open(&local, "group.toml", "attempts")?;
//! let used = attempts.get().map_or(0, |value| value[0]);
//! attempts.set(&[used + 1])?; // count the attempt, then make it
//! # Ok(())
//! # }
//! ```
//!
//! Opening and changing a value each need more than half of the members,
//! and enough of them to use the group's sealing key. The members see
//! that a value changed, and never the value.
//!
//! A [`Budget`] is the common case ready made: an amount that is spent
//! and cannot be unspent.
//!
//! ```no_run
//! # fn main() -> enclaveme::Result<()> {
//! let local = enclaveme::detect()?;
//! let mut queries = enclaveme::mpc::Budget::open(&local, "group.toml", "queries", 1000)?;
//! queries.spend(1)?; // fails once a thousand have been spent
//! # Ok(())
//! # }
//! ```
//!
//! Keys, measurements and machines are written in hexadecimal. Spaces and
//! line breaks inside them are ignored. A setting the file does not know
//! is an error, so a misspelt one cannot be silently left out.
//!
//! # Rules for using it
//!
//! - Every machine must get the file from somewhere it trusts. Whoever
//!   can change a member's copy decides who gets its shares.
//! - A member needs an enclave that keeps its keys across restarts: a
//!   TPM, or an SEV-SNP VM, whose keys `detect()` derives from the
//!   hardware's key for the VM. In a TDX VM, whose keys last only as long
//!   as the process, [`Member::open`] refuses rather than lose shares
//!   later.
//! - A member started with a file that has `[members]` must run in a
//!   TEE, and keep its identity key inside it as well as across
//!   restarts: the evidence says the key is there. `enclaveme::detect()`
//!   in an SEV-SNP VM gives such an enclave; [`Config::tee`](crate::Config::tee) makes one
//!   over a TEE of the application's own. Its keys are bound to the
//!   VM's measurement, so a member whose code changes has a new identity
//!   key and no shares: run the new code as a new member and reshare.
//! - A combiner in a confidential VM needs no `key` in the file: it
//!   proves its identity key to the members with its evidence every
//!   time. What it keeps on disk is public, and useless without the
//!   members.
//! - At level `"none"` the key is whole, in an ordinary process, every
//!   time it is used.
//! - A refresh needs every member; a reshare needs `threshold` of the old
//!   members and every one of the new.
//! - A role is each member's own rule, read from its own copy of the
//!   file. Nothing stops a member that does not keep to it, and any
//!   `threshold` shares give the key.
//! - The combiner's records are the files named `key-_g-….bin` in its
//!   enclave's store directory. None of them is secret. If they are lost,
//!   or put back from an older copy, [`rebuild`] makes them again from
//!   what the members hold, with `threshold` of them reachable. If the
//!   keys have a backup, [`rebuild_with_backups`] finds it again too.
//! - A backup is no use without a copy of the records if the group that
//!   holds the keys is lost too: keep one with the backup, taken at any
//!   time after the backup was made. Keys made after the copy are not in
//!   it, and have no backup until [`backup`] is run again.
//! - A backup is the key. Any `threshold` of its members, with a
//!   combiner their file accepts, can bring every key back. Choose them
//!   as carefully as the group itself.
//! - A key that has a backup cannot be deleted until the backup has been
//!   forgotten ([`forget_backup`]).
//! - The name of a key held by a group is at most 61 characters.
//! - Change a [`State`] before acting on the change, and act only if the
//!   change succeeded.
//! - A [`State`] that was put back stays refused, and nobody holds
//!   another copy. Keep the file `key-_s-….bin` as safe as anything else
//!   that must not be lost; what a fresh start means is for the
//!   application, under a new name.
//! - One process changes a [`State`] at a time.
//! - The members' memory of a [`State`] does not move with a
//!   [`reshare`]. Open each one with the new file straight afterwards:
//!   until then an older copy would pass.
//! - A member's memory is a file on its machine. Someone who can put
//!   back the files of more than half of the members, and the
//!   combiner's, can put a [`State`] back.

use std::convert::Infallible;
use std::fmt;
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;

use enclaveme_core::{Error, KeyEnclave, KeyName, KeyStore, Level, Result};
use enclaveme_mpc::channel::{IDENTITY_KEY_LEN, Identity};
use enclaveme_mpc::combiner::{Combiner, VirtualEnclave};
use enclaveme_mpc::group::Group;
use enclaveme_mpc::member;
use enclaveme_mpc::purpose::Role;
use enclaveme_mpc::sharing::ID_LEN;
use enclaveme_mpc::state::{self, Version};
use enclaveme_verify::Policy;
use toml::{Table, Value};
use zeroize::Zeroizing;

pub use enclaveme_core::seeded::Rebuilt;
pub use enclaveme_mpc::approval::{self, Approval, Approver, Approvers, PasskeyApprover, Terms};
pub use enclaveme_mpc::channel::Caller;
pub use enclaveme_mpc::purpose::{Operation, Purpose};
pub use enclaveme_mpc::release::Asking;
pub use enclaveme_verify::Verified;

use crate::Enclave;

/// The name, in a machine's own enclave, of the key it is known by to the
/// other machines of its groups.
const IDENTITY: &str = "mpc-identity";

const NO_STORE: Error = Error::InvalidInput(
    "this enclave has nowhere to keep records: make it with detect() or Config",
);

/// This machine's identity key, as a `group.toml` takes it. The key is
/// made in `local`, the machine's own enclave, the first time this is
/// asked, and never leaves it.
///
/// In a TDX VM the key lasts only as long as the process. That suits a
/// combiner, which proves its key with evidence instead of having it
/// written in the file, and does not suit a member. In an SEV-SNP VM it
/// is kept across restarts, bound to the VM's measurement.
pub fn identity(local: &Enclave) -> Result<String> {
    Ok(hex(own_identity(local)?.public_key()))
}

fn own_identity(local: &Enclave) -> Result<Identity> {
    Identity::from_key(local.keys().clone(), &KeyName::internal(IDENTITY)?)
}

/// The group's keys, for use from this machine: the combiner.
///
/// The [`Enclave`] that comes back is used like any other. Its keys are
/// [`Protection::SharedAtRest`](crate::Protection::SharedAtRest): each is
/// put together from the members' shares for one use and then forgotten.
/// Making a key needs every member; using one needs `threshold` of them.
///
/// `local` is this machine's own enclave. It holds the identity key, and
/// if this process runs in a TEE its evidence is what the members judge.
///
/// # Errors
///
/// Fails if the file cannot be read or says something this machine
/// cannot be: a combiner key that is not this machine's, or a level this
/// process has no evidence for.
pub fn connect(local: &Enclave, group: impl AsRef<Path>) -> Result<Enclave> {
    let keys = VirtualEnclave::new(user(local, group.as_ref())?, records(local)?);
    Ok(Enclave::from_parts(Arc::new(keys), None))
}

/// [`connect`], with a note from the application on every request for a
/// share: whatever the members' own checks ([`Member::approve`]) want to
/// see before they agree to a use. A ticket, a warrant, signatures of the
/// people who approved, the message itself.
///
/// `note` is called once for each use of a key, with what the members
/// will be told about it: the [operation](Purpose::operation) and the
/// [digest](Purpose::subject) of what it is done on. What it returns is
/// sent to every member asked. It is not secret from them, and is at
/// most 65,469 bytes; a longer one fails the use.
///
/// ```no_run
/// # fn main() -> enclaveme::Result<()> {
/// # let ticket_for = |_: &[u8; 64]| Vec::new();
/// let local = enclaveme::detect()?;
/// let enclave = enclaveme::mpc::connect_with(&local, "group.toml", move |purpose| {
///     ticket_for(purpose.subject())
/// })?;
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// As [`connect`].
pub fn connect_with(
    local: &Enclave,
    group: impl AsRef<Path>,
    note: impl Fn(&Purpose<'_>) -> Vec<u8> + Send + Sync + 'static,
) -> Result<Enclave> {
    let combiner = user(local, group.as_ref())?.noting(note);
    let keys = VirtualEnclave::new(combiner, records(local)?);
    Ok(Enclave::from_parts(Arc::new(keys), None))
}

/// What an approver signs to approve one use of the key `name` held by
/// the group in this file, on `terms` ([`approval::statement`]): the
/// group's id, the key's context, the operation, the
/// [subject](Purpose::subject), which is the SHA-512 digest of the
/// message, ciphertext or blob, and how long and how often the approval
/// may be used.
///
/// ```no_run
/// # fn main() -> enclaveme::Result<()> {
/// # let (approver_key, digest): (enclaveme::SigningKey, [u8; 64]) = todo!();
/// use std::time::{Duration, SystemTime};
///
/// use enclaveme::mpc::{self, Approval, Operation, Terms};
/// use enclaveme::{Algorithm, SigAlgorithm};
///
/// let algorithm = Algorithm::Sig(SigAlgorithm::MlDsa87);
/// // Once, within the hour. Every approver of this use signs these terms.
/// let terms = Terms::new()?.until(SystemTime::now() + Duration::from_secs(3600))?.uses(1)?;
/// let statement =
///     mpc::statement("group.toml", "release", algorithm, Operation::Sign, &digest, &terms)?;
/// let signature = approver_key.sign(&statement)?;    // the approver's own key
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Fails if the file cannot be read, or the name is not a key's.
pub fn statement(
    group: impl AsRef<Path>,
    name: &str,
    algorithm: enclaveme_core::Algorithm,
    operation: Operation,
    subject: &[u8; 64],
    terms: &Terms,
) -> Result<Vec<u8>> {
    let file = GroupFile::read(group.as_ref())?;
    let context = enclaveme_core::seeded::key_context(&KeyName::new(name)?, algorithm);
    Ok(approval::statement(
        &file.group.id(),
        &context,
        operation,
        subject,
        terms,
    ))
}

/// Makes this machine's records of the group's keys again from what the
/// members hold. Run it on the combiner after its disk was lost, or put
/// back from an older copy.
///
/// Each member is asked which keys it holds shares of, and which
/// dealings of each. A record that is missing is made, one that names
/// shares the members have since forgotten is brought up to date, and
/// one whose key was deleted since is removed. The key that seals, and
/// so every [`State`] still on the disk, comes back with the rest.
///
/// For a key whose record is not right the secret is put together from
/// `threshold` members' shares, as for any use, and dealt again: every
/// member gets a new share, and whatever else was found is forgotten. If
/// a member cannot be reached the key is used from the shares that were
/// found until the next [`refresh`].
///
/// ```no_run
/// # fn main() -> enclaveme::Result<()> {
/// let local = enclaveme::detect()?;
/// let done = enclaveme::mpc::rebuild(&local, "group.toml")?;
/// assert!(done.is_complete());
/// let enclave = enclaveme::mpc::connect(&local, "group.toml")?;
/// # Ok(())
/// # }
/// ```
///
/// Nothing else is made again. A [`State`] that was lost stays lost, and
/// one put back from an older copy is still refused: the members
/// remember its latest version, not its value. A key's [`backup`] is
/// kept if the record that is found names it; a record made from nothing
/// names none. If the group's keys have a backup, use
/// [`rebuild_with_backups`] instead, which finds it. It is safe to run at
/// every start: once the records are right it finds nothing to do.
///
/// # Errors
///
/// Fails as [`connect`] does, or with [`Error::QuorumUnavailable`] if
/// fewer than `threshold` members answer. What happened to each key is in
/// the [`Rebuilt`]; one that could not be rebuilt is listed with why, and
/// its record is as it was.
pub fn rebuild(local: &Enclave, group: impl AsRef<Path>) -> Result<Rebuilt> {
    VirtualEnclave::new(user(local, group.as_ref())?, records(local)?).rebuild()
}

/// [`rebuild`], for a group whose keys have a [`backup`] with the groups
/// in the files at `backups`: each key's backup is found again too.
///
/// The members of each backup's group are asked which keys they hold
/// shares of. Where `threshold` of them hold a share of a key that the
/// record does not say they hold, such as when the record was made from
/// nothing, the backup is made again: put together from the group's
/// shares, dealt to the backup's members as [`backup`] does, and what
/// they held before forgotten. Their word is not taken for what they
/// hold: the backup they end up with is one the combiner made. A key
/// whose backup's members hold nothing has no backup there, and is given
/// none, so a key made after the last [`backup`], or one whose backup
/// was forgotten, stays without one.
///
/// ```no_run
/// # fn main() -> enclaveme::Result<()> {
/// let local = enclaveme::detect()?;
/// let done = enclaveme::mpc::rebuild_with_backups(&local, "group.toml", &["backup.toml"])?;
/// assert!(done.is_complete());
/// # Ok(())
/// # }
/// ```
///
/// Each backup's members must be running, and the group's members must
/// know the backup's group ([`Member::moving_to`]), as for [`backup`].
/// Once the backups are found it finds nothing to do, as [`rebuild`]
/// does, but it still asks the backup's members each time: run
/// [`rebuild`] at every start and this one after a loss.
///
/// # Errors
///
/// As [`rebuild`], and for each file as [`connect`] does. A key is listed
/// as failed if fewer than `threshold` of a backup's members answer,
/// with its record as it was. It is also listed as failed if its backup
/// could not be made again, such as when one of the backup's members
/// refused: its record is then brought up to date without the backup,
/// and running this again tries the backup again.
pub fn rebuild_with_backups<P: AsRef<Path>>(
    local: &Enclave,
    group: impl AsRef<Path>,
    backups: &[P],
) -> Result<Rebuilt> {
    let mut combiner = user(local, group.as_ref())?;
    for backup in backups {
        combiner = combiner.with_backup_group(self::combiner(local, backup.as_ref())?);
    }
    VirtualEnclave::new(combiner, records(local)?).rebuild()
}

/// Gives every member a new share of each of the group's keys, and has
/// the old shares forgotten. Run it on the combiner.
///
/// The keys do not change, and nothing that uses them notices. What
/// changes is that shares from before the refresh are of no use with
/// shares from after it: someone who has been taking them one machine at
/// a time has to start again. How often to do it is for the group to
/// decide.
///
/// It needs every member, as making a key does. If one cannot be
/// reached, the keys stay as they were and the error says so; a member
/// that is gone for good is replaced with [`reshare`]. It can be run
/// again at any time, and picks up whatever an earlier run left undone.
///
/// # Errors
///
/// Fails as [`connect`] does, if a member refuses or cannot be reached,
/// or if a key is still held by another group (see [`reshare`]).
pub fn refresh(local: &Enclave, group: impl AsRef<Path>) -> Result<()> {
    VirtualEnclave::new(combiner(local, group.as_ref())?, records(local)?).renew()
}

/// Moves the group's keys to another group: the one in the file at `to`
/// takes over from the one in the file at `from`. Run it on the combiner.
///
/// This is how a member is added, removed or replaced, and how the
/// threshold is changed. The keys do not change. First give the new file
/// to every machine in it, and start the members with it: those that are
/// new, and those that stay, again. Then:
///
/// ```no_run
/// # fn main() -> enclaveme::Result<()> {
/// let local = enclaveme::detect()?;
/// enclaveme::mpc::reshare(&local, "old-group.toml", "group.toml")?;
/// let enclave = enclaveme::mpc::connect(&local, "group.toml")?;
/// # Ok(())
/// # }
/// ```
///
/// It needs `threshold` of the old members and every one of the new. A
/// member that left is asked to forget its shares, but nothing depends on
/// its answer: wipe the machine. If it stops half-way, some keys have
/// moved and some have not; run it again.
///
/// # Restoring from a backup
///
/// If `from` is the file of a group that holds a [`backup`], the keys
/// are brought back from it: dealt to the group in `to` from the
/// backup's shares. This is for when the group that held the keys is
/// lost. It needs `threshold` of the backup's members, each started
/// knowing the new group ([`Member::moving_to`]), and every member of
/// the new group. The backup stays a backup. Machines of the lost group
/// are not asked to forget anything: wipe any that turn up. A key made
/// since the backup is not in it: the others are brought back, and the
/// error says that something was left.
///
/// # Errors
///
/// Fails as [`connect`] does for either file, or if too few of the old
/// members or not all of the new can be reached and agree.
pub fn reshare(local: &Enclave, from: impl AsRef<Path>, to: impl AsRef<Path>) -> Result<()> {
    let former = combiner(local, from.as_ref())?;
    let combiner = combiner(local, to.as_ref())?.moving_from(former);
    VirtualEnclave::new(combiner, records(local)?).renew()
}

/// Gives the group in the file at `backup` a backup of every key that the
/// group in the file at `group` holds. Run it on the combiner.
///
/// A backup is a second set of shares of the same keys. They do not add
/// up with the group's own, and a refresh or a reshare of the group
/// leaves them good. The keys stay where they are and are used as
/// before. If the group is lost, [`reshare`] brings the keys back from
/// the backup.
///
/// The backup's members are ordinary members, started with their own
/// file, and every one of them must be running when this is called.
/// Afterwards they can be switched off until they are needed. The
/// members of `group` must have been told of the backup's group
/// ([`Member::moving_to`]): they give their shares for nothing else.
///
/// Running it again replaces the backup: its members get new shares,
/// forget the old ones, and get shares of the keys made since. Shares
/// they hold of a key that its record does not name as their backup,
/// such as after [`rebuild`], are forgotten too.
///
/// ```no_run
/// # fn main() -> enclaveme::Result<()> {
/// let local = enclaveme::detect()?;
/// enclaveme::mpc::backup(&local, "group.toml", "backup.toml")?;
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Fails as [`connect`] does for either file, if the two files are of
/// the same group, or if too few members of the group or not all of the
/// backup's can be reached and agree. A key whose backup could not be
/// made keeps the one it had.
pub fn backup(local: &Enclave, group: impl AsRef<Path>, backup: impl AsRef<Path>) -> Result<()> {
    let holding = combiner(local, group.as_ref())?;
    let combiner = combiner(local, backup.as_ref())?.backing_up(holding);
    VirtualEnclave::new(combiner, records(local)?).renew()
}

/// Has the group in the file at `backup` forget its backup of every key.
/// Run it on the combiner, with the backup's members running.
///
/// A backup counts as gone once so many of its members have forgotten
/// their shares that fewer than `threshold` are left. A key cannot be
/// deleted while it has a backup.
///
/// # Errors
///
/// Fails as [`connect`] does, or with [`Error::QuorumUnavailable`] at
/// the first key whose backup too few members could be told to forget.
pub fn forget_backup(local: &Enclave, backup: impl AsRef<Path>) -> Result<()> {
    let combiner = combiner(local, backup.as_ref())?.forgetting_backups();
    VirtualEnclave::new(combiner, records(local)?).renew()
}

/// A value kept on this machine that cannot be put back to an older one
/// without it being noticed: a count of attempts, what is left of a
/// budget, the time before which something may not happen.
///
/// The value is kept sealed in this machine's store. The members of the
/// group remember which version of it is the latest, and [`open`]
/// refuses a copy that is not. They never see the value.
///
/// ```no_run
/// # fn main() -> enclaveme::Result<()> {
/// let local = enclaveme::detect()?;
/// let mut attempts = enclaveme::mpc::State::open(&local, "group.toml", "attempts")?;
/// let used = attempts.get().map_or(0, |value| value[0]);
/// // Count the attempt before making it.
/// attempts.set(&[used + 1])?;
/// # Ok(())
/// # }
/// ```
///
/// [`open`]: State::open
pub struct State {
    keys: VirtualEnclave,
    store: Arc<dyn KeyStore>,
    record: KeyName,
    id: [u8; ID_LEN],
    /// The version of what is stored, as this process last read or wrote
    /// it. `None` if nothing is.
    version: Option<Version>,
    value: Option<Zeroizing<Vec<u8>>>,
}

/// Version of the record a state is stored as.
const STATE_VERSION: u8 = 1;
const STATE_PREFIX: &str = "s-";
const STATE_LABEL: &[u8] = b"enclaveme/v1/state/stored";

impl State {
    /// Opens the value called `name`, kept with the group in a file. Run
    /// it on the group's combiner. A value that has never been set is
    /// empty: [`get`](Self::get) gives `None`.
    ///
    /// # Errors
    ///
    /// [`Error::RolledBack`] if what is stored on this machine is not
    /// the latest version the members were told of: it was put back to
    /// an older copy, deleted, or changed from somewhere else. It stays
    /// refused. [`Error::UnsealFailed`] if what is stored was not
    /// written by this group's combiner.
    /// [`Error::QuorumUnavailable`] if no more than half of the members
    /// answered; it can be tried again. Otherwise as [`connect`].
    pub fn open(local: &Enclave, group: impl AsRef<Path>, name: &str) -> Result<Self> {
        let keys = VirtualEnclave::new(user(local, group.as_ref())?, records(local)?);
        let mut state = State {
            keys,
            store: local.store().ok_or(NO_STORE)?.clone(),
            record: KeyName::internal(&format!("{STATE_PREFIX}{name}"))?,
            id: state::id(name.as_bytes()),
            version: None,
            value: None,
        };
        let stored = state.store.get(&state.record)?;
        let Some(stored) = stored else {
            state.keys.source().check_state(&state.id, None)?;
            return Ok(state);
        };
        let damaged = || Error::Store("the state's record is damaged".into());
        let (number, sealed) = match stored.split_first() {
            Some((&STATE_VERSION, rest)) => rest.split_first_chunk::<8>().ok_or_else(damaged)?,
            _ => return Err(damaged()),
        };
        let number = u64::from_be_bytes(*number);
        let version = Version::of(number, &stored).map_err(|_| damaged())?;
        // Opened before any member is told of it: a record that this
        // group's combiner did not write is not a version to record.
        let value = state.keys.unseal(sealed, &state.aad(number))?;
        let combiner = state.keys.source();
        combiner.check_state(&state.id, Some(&version))?;
        // Finishes a change that was stored and then cut short.
        combiner.record_state(&state.id, &version)?;
        state.version = Some(version);
        state.value = Some(value);
        Ok(state)
    }

    /// The value, or `None` if it has never been set.
    pub fn get(&self) -> Option<&[u8]> {
        self.value.as_ref().map(|value| value.as_slice())
    }

    /// Changes the value. It is stored on this machine first, and the
    /// members are then told of the new version. Act on the change only
    /// once this has returned `Ok`: count an attempt with `set`, and
    /// only then make it.
    ///
    /// # Errors
    ///
    /// [`Error::QuorumUnavailable`] if no more than half of the members
    /// took the new version. The change is stored and not recorded: do
    /// not act on it, and call `set` again, with this value or another.
    /// [`Error::RolledBack`] if the value was changed from somewhere
    /// else; this copy is then no longer the latest, and must not be
    /// used. Otherwise whatever sealing or the store fails with, and
    /// the value is as it was.
    pub fn set(&mut self, value: &[u8]) -> Result<()> {
        // What is stored is still what this process left there. This
        // spares the record when something else has changed the state;
        // what refuses that for certain is the members' answer below.
        let found = self.store.get(&self.record)?;
        let unchanged = match (&found, &self.version) {
            (None, None) => true,
            (Some(found), Some(version)) => Version::of(version.number(), found)? == *version,
            _ => false,
        };
        if !unchanged {
            return Err(Error::RolledBack);
        }
        let number = self
            .version
            .map_or(0, |version| version.number())
            .checked_add(1)
            .ok_or(Error::InvalidInput("the state has been changed too often"))?;
        let sealed = self.keys.seal(value, &self.aad(number))?;
        let record = [&[STATE_VERSION][..], &number.to_be_bytes(), &sealed].concat();
        let version = Version::of(number, &record)?;
        let stored = match found {
            None => self.store.create(&self.record, &record),
            Some(_) => self.store.replace(&self.record, &record),
        };
        match stored {
            // Someone else made the record, or took it away, just now.
            Err(Error::KeyExists | Error::KeyNotFound) => return Err(Error::RolledBack),
            other => other?,
        }
        self.version = Some(version);
        self.value = Some(Zeroizing::new(value.to_vec()));
        self.keys.source().record_state(&self.id, &version)
    }

    /// What a stored value is sealed with beside it: which state it is,
    /// and which version.
    fn aad(&self, number: u64) -> Vec<u8> {
        [STATE_LABEL, &self.id, &number.to_be_bytes()].concat()
    }
}

/// An amount that can be spent and not unspent: attempts at a PIN, a
/// privacy budget, a total that may be paid out. It is a [`State`] that
/// holds how much has been spent, so putting an old file back does not
/// bring any of it back.
///
/// ```no_run
/// # fn main() -> enclaveme::Result<()> {
/// # let pin_is_right = true;
/// let local = enclaveme::detect()?;
/// // Ten attempts at the PIN.
/// let mut attempts = enclaveme::mpc::Budget::open(&local, "group.toml", "pin-attempts", 10)?;
/// attempts.spend(1)?; // counted before the PIN is looked at
/// if pin_is_right {
///     attempts.reset()?;
/// }
/// # Ok(())
/// # }
/// ```
pub struct Budget {
    state: State,
    limit: u64,
    spent: u64,
}

impl Budget {
    /// Opens the budget called `name`, of which `limit` may be spent in
    /// all. The limit is the application's to give, each time; what has
    /// been spent is kept. A budget shares its names with [`State`].
    ///
    /// # Errors
    ///
    /// As [`State::open`], and [`Error::InvalidInput`] if the state
    /// with this name is not a budget.
    pub fn open(local: &Enclave, group: impl AsRef<Path>, name: &str, limit: u64) -> Result<Self> {
        let state = State::open(local, group, name)?;
        let spent = Self::spent(&state)?;
        Ok(Budget {
            state,
            limit,
            spent,
        })
    }

    /// How much is left to spend.
    pub fn left(&self) -> u64 {
        self.limit.saturating_sub(self.spent)
    }

    /// Spends `amount`. Do what it is spent on only once this has
    /// returned `Ok`.
    ///
    /// # Errors
    ///
    /// [`Error::LimitReached`] if less than `amount` is left; nothing is
    /// spent. Otherwise as [`State::set`]; an amount whose spending
    /// failed there may count as spent all the same.
    pub fn spend(&mut self, amount: u64) -> Result<()> {
        let spent = self
            .spent
            .checked_add(amount)
            .filter(|spent| *spent <= self.limit)
            .ok_or(Error::LimitReached)?;
        if amount == 0 {
            return Ok(());
        }
        self.keep(spent)
    }

    /// Makes the whole budget available again: for a count of wrong
    /// attempts, after a right one.
    ///
    /// # Errors
    ///
    /// As [`State::set`].
    pub fn reset(&mut self) -> Result<()> {
        self.keep(0)
    }

    fn keep(&mut self, spent: u64) -> Result<()> {
        let kept = self.state.set(&spent.to_be_bytes());
        // Whatever the state holds now counts, recorded or not.
        self.spent = Self::spent(&self.state)?;
        kept
    }

    fn spent(state: &State) -> Result<u64> {
        match state.get() {
            None => Ok(0),
            Some(value) => value
                .try_into()
                .map(u64::from_be_bytes)
                .map_err(|_| Error::InvalidInput("the state with this name is not a budget")),
        }
    }
}

/// Where this machine keeps the records of a group's keys.
fn records(local: &Enclave) -> Result<Arc<GroupRecords>> {
    let store = local.store().ok_or(NO_STORE)?;
    Ok(Arc::new(GroupRecords(store.clone())))
}

/// This machine as the combiner of the group in a file, to make keys and
/// use them.
fn user(local: &Enclave, group: &Path) -> Result<Combiner> {
    let file = GroupFile::read(group)?;
    let threshold = usize::from(file.group.threshold());
    let full = file
        .roles
        .iter()
        .filter(|role| **role == Role::Full)
        .count();
    if full < threshold {
        return Err(problem(
            group,
            format!(
                "`threshold` is {threshold} and only {full} members are not for recovery: \
                 no key could be used"
            ),
        ));
    }
    combiner_of(local, file)
}

/// This machine as the combiner of the group in a file.
fn combiner(local: &Enclave, group: &Path) -> Result<Combiner> {
    combiner_of(local, GroupFile::read(group)?)
}

fn combiner_of(local: &Enclave, file: GroupFile) -> Result<Combiner> {
    let (keys, tee) = (local.keys(), local.tee());
    let identity = own_identity(local)?;
    if file
        .combiner
        .as_deref()
        .is_some_and(|key| key != identity.public_key())
    {
        return Err(Error::InvalidInput(
            "the group file's combiner key is not this machine's identity key",
        ));
    }
    if file.policy.requires_evidence() && tee.is_none() {
        return Err(Error::InvalidInput(
            "the group file asks for a combiner in a TEE, and this process is not in one",
        ));
    }
    let combiner = Combiner::tcp(
        file.group,
        identity,
        keys.clone(),
        tee.cloned(),
        &file.addresses,
    )?
    .roles(&file.roles)?;
    Ok(match file.members {
        Some(policy) => combiner.members_attested(policy),
        None => combiner,
    })
}

/// One of the machines that hold the shares of a group's keys.
///
/// It takes shares from the group's combiner, keeps them sealed by this
/// machine's own enclave, and gives one back only to a caller that is
/// what the file's `[combiner]` section says.
pub struct Member {
    inner: member::Member,
    port: u16,
}

impl Member {
    /// This machine as a member of the group in the file at `group`.
    ///
    /// Which member it is follows from its identity key
    /// ([`identity`]), which must be one of the file's.
    ///
    /// # Errors
    ///
    /// Fails if the file cannot be read, if this machine is not one of
    /// its members, or if `local` forgets its keys when the process ends:
    /// shares sealed by it would be lost at the next restart.
    pub fn open(local: &Enclave, group: impl AsRef<Path>) -> Result<Self> {
        let file = GroupFile::read(group.as_ref())?;
        let keys = local.keys();
        let store = local.store().ok_or(NO_STORE)?;
        if !keys.capabilities().persistent {
            return Err(Error::Unsupported {
                capability: "holding shares in an enclave that forgets its keys when the process ends",
            });
        }
        if file.members.is_some() && local.tee().is_none() {
            return Err(Error::InvalidInput(
                "the group file asks for members in a TEE, and this process is not in one",
            ));
        }
        let identity = own_identity(local)?;
        let (keys, store) = (keys.clone(), store.clone());
        let inner = match &file.combiner {
            Some(key) => member::Member::new(file.group, identity, key, file.policy, keys, store),
            None => member::Member::attested(file.group, identity, file.policy, keys, store),
        }?;
        let inner = match local.tee() {
            Some(tee) => inner.showing(tee.clone()),
            None => inner,
        };
        let number = usize::from(inner.number());
        let inner = inner.role(file.roles[number - 1]);
        let address = &file.addresses[number - 1];
        let port = port(address).ok_or(Error::InvalidInput("a member's address needs a port"))?;
        Ok(Member { inner, port })
    }

    /// Lets this member's keys be dealt to the group in the file at
    /// `group`, though this machine is not in it: moved there
    /// ([`reshare`]) or backed up there ([`backup`]).
    ///
    /// A member gives its share for that only to a group it knows. One
    /// that stays through a move is started with the new file and needs
    /// nothing more. This is for a member that is left out of the new
    /// group while its share is still needed to make the move, for the
    /// members of a group that is to have a backup, and for the members
    /// of a backup when the keys are brought back to a new group.
    ///
    /// It can be called more than once, for more than one group.
    ///
    /// # Errors
    ///
    /// Fails if the file cannot be read.
    pub fn moving_to(mut self, group: impl AsRef<Path>) -> Result<Self> {
        let file = GroupFile::read(group.as_ref())?;
        self.inner = self.inner.moving_to(&file.group);
        Ok(self)
    }

    /// Adds a check of the application's own on whoever is asking. It
    /// runs on every request from a caller that has passed for the
    /// combiner, and can only narrow who that is.
    ///
    /// The check sees the caller's [identity key](Caller::key), the
    /// [address](Caller::address) its connection came from, which proves
    /// nothing, and [what its evidence showed](Caller::evidence).
    pub fn admit(mut self, check: impl Fn(&Caller) -> bool + Send + Sync + 'static) -> Self {
        self.inner = self.inner.admit(check);
        self
    }

    /// Adds a check of the application's own on each release of a share:
    /// on each use of a key. It runs after everything the file asks for
    /// has passed.
    ///
    /// [`Asking::purpose`] says what the share is wanted for: the
    /// operation, the digest of what it is done on, and the note the
    /// application on the combiner sent ([`connect_with`]).
    /// [`Asking::dealing`] says which key is asked for, by its context.
    pub fn approve(mut self, check: impl Fn(&Asking<'_>) -> bool + Send + Sync + 'static) -> Self {
        self.inner = self.inner.approve(check);
        self
    }

    /// Gives a share only for a use that enough of `approvers` signed
    /// ([`approval`]): the ready-made [`approve`](Self::approve), which it
    /// replaces. Each person signs the [`statement`] for the use and its
    /// [`Terms`]; the application on the combiner sends the terms and the
    /// signatures in the note ([`connect_with`], [`approval::note`]).
    /// Uses of approvals with a limit are counted in this machine's store.
    pub fn approved_by(mut self, approvers: Approvers) -> Self {
        self.inner = self.inner.approved_by(approvers);
        self
    }

    /// Which member this is, counting from 1 in the file's order.
    pub fn number(&self) -> u8 {
        self.inner.number()
    }

    /// Answers the combiner for as long as the process runs, listening on
    /// every address of this machine at the port the file gives this
    /// member.
    ///
    /// # Errors
    ///
    /// Only if it cannot listen there.
    pub fn serve(&self) -> Result<Infallible> {
        let listener = TcpListener::bind(("0.0.0.0", self.port))
            .map_err(|error| Error::Backend(Box::new(error)))?;
        self.listen(&listener)
    }

    /// Like [`serve`](Self::serve), on a listener of the caller's own.
    pub fn listen(&self, listener: &TcpListener) -> ! {
        self.inner.listen(listener)
    }
}

/// The port of a `host:port` address.
fn port(address: &str) -> Option<u16> {
    address.rsplit_once(':')?.1.parse().ok()
}

/// What a group file says.
struct GroupFile {
    group: Group,
    /// Where the combiner reaches each member, in the group's order.
    addresses: Vec<String>,
    /// What a member requires of the combiner's evidence.
    policy: Policy,
    /// The combiner's identity key, if the file gives one.
    combiner: Option<Vec<u8>>,
    /// What each member gives its share for, in the group's order.
    roles: Vec<Role>,
    /// What every member's evidence must meet, if the file asks for any.
    members: Option<Policy>,
}

/// Something wrong with a group file, said so that it can be put right.
#[derive(Debug)]
struct Problem(String);

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "group file {}", self.0)
    }
}

impl std::error::Error for Problem {}

fn problem(path: &Path, what: String) -> Error {
    Error::Backend(Box::new(Problem(format!("{}: {what}", path.display()))))
}

type Parsed<T> = core::result::Result<T, String>;

impl GroupFile {
    fn read(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| problem(path, format!("cannot read: {error}")))?;
        Self::parse(&text).map_err(|what| problem(path, what))
    }

    fn parse(text: &str) -> Parsed<Self> {
        let file: Table = text.parse().map_err(|error| format!("{error}"))?;
        known(
            &file,
            "the file",
            &["threshold", "member", "combiner", "members"],
        )?;

        let threshold = match file.get("threshold") {
            Some(Value::Integer(threshold)) => u8::try_from(*threshold).ok(),
            _ => None,
        }
        .ok_or("`threshold` must be a whole number from 2 to 255")?;

        let Some(Value::Array(members)) = file.get("member") else {
            return Err("list each member under its own [[member]]".into());
        };
        let (mut keys, mut addresses, mut roles) = (Vec::new(), Vec::new(), Vec::new());
        for (index, member) in members.iter().enumerate() {
            let place = format!("member {}", index + 1);
            let Value::Table(member) = member else {
                return Err(format!("{place} must be a [[member]] table"));
            };
            known(member, &place, &["address", "key", "role"])?;
            let address = string(member, &place, "address")?;
            if port(address).is_none() {
                return Err(format!("{place}: `address` must be host:port"));
            }
            addresses.push(address.to_owned());
            keys.push(identity_key(string(member, &place, "key")?, &place)?);
            roles.push(match member.contains_key("role") {
                false => Role::Full,
                true => match string(member, &place, "role")? {
                    "full" => Role::Full,
                    "recovery" => Role::Recovery,
                    _ => return Err(format!("{place}: `role` is \"full\" or \"recovery\"")),
                },
            });
        }
        let group = Group::new(threshold, &keys).map_err(|error| error.to_string())?;

        const PLACE: &str = "[combiner]";
        let Some(Value::Table(combiner)) = file.get("combiner") else {
            return Err("say what the combiner must be under [combiner]".into());
        };
        known(
            combiner,
            PLACE,
            &["level", "measurements", "machines", "key"],
        )?;
        let level = match string(combiner, PLACE, "level")? {
            "none" => Level::None,
            "operator" => Level::Operator,
            "hardware" => Level::Hardware,
            _ => {
                return Err(format!(
                    "{PLACE}: `level` is \"hardware\", \"operator\" or \"none\""
                ));
            }
        };
        let measurements = list(combiner, PLACE, "measurements")?;
        let machines = list(combiner, PLACE, "machines")?;
        let key = match combiner.contains_key("key") {
            true => Some(identity_key(string(combiner, PLACE, "key")?, PLACE)?),
            false => None,
        };

        if level == Level::None {
            // An ordinary process shows no evidence, so nothing in the
            // file could hold it to any code or machine.
            if !measurements.is_empty() || !machines.is_empty() {
                return Err(format!(
                    "{PLACE}: at level \"none\" there is no evidence to check \
                     `measurements` or `machines` against; leave them out"
                ));
            }
            if key.is_none() {
                return Err(format!(
                    "{PLACE}: at level \"none\" give the combiner's `key`: \
                     nothing else says who the combiner is"
                ));
            }
        } else if measurements.is_empty() {
            return Err(format!(
                "{PLACE}: list the `measurements` of the code the combiner may run"
            ));
        }
        let policy = policy(level, &measurements, &machines);

        let members = match file.get("members") {
            None => None,
            Some(Value::Table(members)) => Some(Self::members(members)?),
            Some(_) => return Err("[members] must be a table".into()),
        };

        Ok(GroupFile {
            group,
            addresses,
            policy,
            combiner: key,
            roles,
            members,
        })
    }

    /// What the `[members]` section says each member must show.
    fn members(members: &Table) -> Parsed<Policy> {
        const PLACE: &str = "[members]";
        known(members, PLACE, &["level", "measurements", "machines"])?;
        let level = match string(members, PLACE, "level")? {
            "operator" => Level::Operator,
            "hardware" => Level::Hardware,
            "none" => {
                return Err(format!(
                    "{PLACE}: at level \"none\" members show nothing; \
                     leave the section out"
                ));
            }
            _ => return Err(format!("{PLACE}: `level` is \"hardware\" or \"operator\"")),
        };
        let measurements = list(members, PLACE, "measurements")?;
        let machines = list(members, PLACE, "machines")?;
        if measurements.is_empty() {
            return Err(format!(
                "{PLACE}: list the `measurements` of the code the members may run"
            ));
        }
        Ok(policy(level, &measurements, &machines))
    }
}

/// A policy that asks for `level`, one of `measurements`, and, if any are
/// given, one of `machines`.
fn policy(level: Level, measurements: &[Vec<u8>], machines: &[Vec<u8>]) -> Policy {
    let mut policy = Policy::at_least(level);
    for measurement in measurements {
        policy = policy.measurement(measurement);
    }
    for machine in machines {
        policy = policy.machine(machine);
    }
    policy
}

/// Refuses a table with a setting that is not one of `names`.
fn known(table: &Table, place: &str, names: &[&str]) -> Parsed<()> {
    match table.keys().find(|key| !names.contains(&key.as_str())) {
        Some(key) => Err(format!("{place}: `{key}` is not a setting")),
        None => Ok(()),
    }
}

fn string<'a>(table: &'a Table, place: &str, name: &str) -> Parsed<&'a str> {
    match table.get(name) {
        Some(Value::String(value)) => Ok(value),
        Some(_) => Err(format!("{place}: `{name}` must be in quotes")),
        None => Err(format!("{place}: `{name}` is missing")),
    }
}

/// A list of hexadecimal strings; none if the setting is left out.
fn list(table: &Table, place: &str, name: &str) -> Parsed<Vec<Vec<u8>>> {
    let wrong = || format!("{place}: `{name}` must be a list of hexadecimal strings");
    match table.get(name) {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| match item {
                Value::String(item) => unhex(item).filter(|bytes| !bytes.is_empty()),
                _ => None,
            })
            .collect::<Option<_>>()
            .ok_or_else(wrong),
        Some(_) => Err(wrong()),
    }
}

fn identity_key(text: &str, place: &str) -> Parsed<Vec<u8>> {
    unhex(text)
        .filter(|key| key.len() == IDENTITY_KEY_LEN)
        .ok_or_else(|| format!("{place}: `key` is not an identity key in hexadecimal"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Reads hexadecimal, passing over spaces and line breaks.
fn unhex(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = text
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| c.to_digit(16).map(|digit| digit as u8))
        .collect::<Option<_>>()?;
    let (pairs, rest) = digits.as_chunks::<2>();
    rest.is_empty()
        .then(|| pairs.iter().map(|[high, low]| high << 4 | low).collect())
}

/// The records of a group's keys, kept in this machine's store beside its
/// own keys and apart from them: each under the name `_g-` and its own.
struct GroupRecords(Arc<dyn KeyStore>);

const RECORD_PREFIX: &str = "g-";

impl GroupRecords {
    /// The name in the store beneath for the record called `name` here.
    /// A name too long to carry the prefix is not a valid name.
    fn beneath(name: &KeyName) -> Result<KeyName> {
        KeyName::internal(&format!("{RECORD_PREFIX}{name}"))
    }
}

impl KeyStore for GroupRecords {
    fn get(&self, name: &KeyName) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.0.get(&Self::beneath(name)?)
    }

    fn create(&self, name: &KeyName, record: &[u8]) -> Result<()> {
        self.0.create(&Self::beneath(name)?, record)
    }

    fn replace(&self, name: &KeyName, record: &[u8]) -> Result<()> {
        self.0.replace(&Self::beneath(name)?, record)
    }

    fn delete(&self, name: &KeyName) -> Result<bool> {
        self.0.delete(&Self::beneath(name)?)
    }

    fn list(&self) -> Result<Vec<KeyName>> {
        let prefix = format!("_{RECORD_PREFIX}");
        Ok(self
            .0
            .list()?
            .iter()
            .filter_map(|name| name.as_str().strip_prefix(&prefix))
            .filter_map(|name| KeyName::from_stored(name).ok())
            .collect())
    }

    fn persistent(&self) -> bool {
        self.0.persistent()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemoryStore;

    fn key(byte: u8) -> String {
        hex(&[byte; IDENTITY_KEY_LEN])
    }

    /// A file for three members and the combiner section given.
    fn file(combiner: &str) -> String {
        file_with(["", "", ""], combiner)
    }

    /// A file for three members, each with these further settings.
    fn file_with(settings: [&str; 3], combiner: &str) -> String {
        let members: String = (1u8..=3)
            .zip(settings)
            .map(|(n, settings)| {
                format!(
                    "[[member]]\naddress = \"10.0.0.{n}:7000\"\nkey = \"{}\"\n{settings}\n",
                    key(n)
                )
            })
            .collect();
        format!("threshold = 2\n{members}[combiner]\n{combiner}")
    }

    #[test]
    fn a_file_gives_each_member_its_role() {
        let combiner = format!("level = \"none\"\nkey = \"{}\"\n", key(9));
        let roles = |settings| GroupFile::parse(&file_with(settings, &combiner)).map(|f| f.roles);
        assert_eq!(roles(["", "", ""]).unwrap(), [Role::Full; 3]);
        assert_eq!(
            roles(["", "role = \"full\"", "role = \"recovery\""]).unwrap(),
            [Role::Full, Role::Full, Role::Recovery]
        );
        // A role the file does not know is a mistake, not a full member.
        assert!(
            roles(["role = \"spare\"", "", ""])
                .unwrap_err()
                .contains("`role`")
        );
        assert!(roles(["role = 1", "", ""]).unwrap_err().contains("role"));
        // A group of recovery members is one that holds backups.
        let recovery = "role = \"recovery\"";
        assert_eq!(
            roles([recovery, recovery, recovery]).unwrap(),
            [Role::Recovery; 3]
        );
    }

    fn problem(text: &str) -> String {
        GroupFile::parse(text)
            .err()
            .expect("the file should be refused")
    }

    #[test]
    fn a_file_says_who_the_group_is_and_what_the_combiner_must_be() {
        let measurement = "4d".repeat(48);
        let chip = "c1".repeat(64);
        let text = file(&format!(
            "level = \"hardware\"\nmeasurements = [\"{measurement}\"]\nmachines = [\"{chip}\"]\n"
        ));
        let parsed = GroupFile::parse(&text).unwrap();
        assert_eq!(parsed.group.threshold(), 2);
        assert_eq!(parsed.group.parties(), 3);
        // Members are numbered in the file's order.
        assert_eq!(parsed.group.party(&[2; IDENTITY_KEY_LEN]), Some(2));
        assert_eq!(parsed.addresses[2], "10.0.0.3:7000");
        assert_eq!(parsed.combiner, None);
        assert_eq!(parsed.policy.minimum().confidentiality, Level::Hardware);
        assert_eq!(parsed.policy.minimum().integrity, Level::Hardware);
        assert!(parsed.policy.names_code());

        // The same group, whoever reads the file.
        let again = GroupFile::parse(&text).unwrap();
        assert_eq!(again.group.id(), parsed.group.id());
    }

    #[test]
    fn a_file_can_say_what_the_members_must_be() {
        let combiner = format!("level = \"none\"\nkey = \"{}\"\n", key(9));
        let with = |members: &str| format!("{}\n[members]\n{members}", file(&combiner));

        // Without the section the members show nothing.
        assert!(
            GroupFile::parse(&file(&combiner))
                .unwrap()
                .members
                .is_none()
        );

        let measurement = "4d".repeat(48);
        let chip = "c1".repeat(64);
        let parsed = GroupFile::parse(&with(&format!(
            "level = \"operator\"\nmeasurements = [\"{measurement}\"]\nmachines = [\"{chip}\"]\n"
        )))
        .unwrap();
        let members = parsed.members.unwrap();
        assert_eq!(members.minimum().integrity, Level::Operator);
        assert!(members.names_code());
        // What the combiner must be is said apart from it.
        assert_eq!(parsed.policy.minimum().integrity, Level::None);

        for (members, said) in [
            ("level = \"none\"\n", "leave the section out"),
            ("level = \"hardware\"\n", "`measurements`"),
            ("level = \"high\"\nmeasurements = [\"4d\"]\n", "`level`"),
            (
                "level = \"hardware\"\nmeasurements = [\"4d\"]\nkey = \"00\"\n",
                "`key` is not a setting",
            ),
        ] {
            let problem = problem(&with(members));
            assert!(
                problem.contains("[members]") && problem.contains(said),
                "{problem}"
            );
        }
        let text = format!("members = 1\n{}", file(&combiner));
        assert!(problem(&text).contains("[members] must be a table"));
    }

    #[test]
    fn a_combiner_with_no_tee_is_known_by_its_key_alone() {
        let parsed =
            GroupFile::parse(&file(&format!("level = \"none\"\nkey = \"{}\"\n", key(9)))).unwrap();
        assert!(!parsed.policy.requires_evidence());
        assert_eq!(parsed.combiner, Some(vec![9; IDENTITY_KEY_LEN]));

        // Without the key anyone would be the combiner.
        assert!(problem(&file("level = \"none\"\n")).contains("`key`"));
        // And there is no evidence to hold it to code or a machine.
        let text = file(&format!(
            "level = \"none\"\nkey = \"{}\"\nmeasurements = [\"4d4d\"]\n",
            key(9)
        ));
        assert!(problem(&text).contains("no evidence"));
    }

    #[test]
    fn a_combiner_in_a_tee_needs_its_code_named() {
        assert!(problem(&file("level = \"hardware\"\n")).contains("`measurements`"));
        assert!(
            problem(&file("level = \"operator\"\nmeasurements = []\n")).contains("`measurements`")
        );
        // Key and evidence together are fine.
        let text = file(&format!(
            "level = \"operator\"\nmeasurements = [\"4d4d\"]\nkey = \"{}\"\n",
            key(9)
        ));
        let parsed = GroupFile::parse(&text).unwrap();
        assert_eq!(parsed.policy.minimum().confidentiality, Level::Operator);
        assert!(parsed.combiner.is_some());
    }

    #[test]
    fn a_file_with_anything_wrong_is_refused_and_says_what() {
        let good = "level = \"hardware\"\nmeasurements = [\"4d4d\"]\n";
        GroupFile::parse(&file(good)).unwrap();

        for (text, expected) in [
            // A misspelt setting must not be silently left out.
            (
                file(&format!("{good}machine = [\"c1\"]\n")),
                "`machine` is not a setting",
            ),
            (
                file(good).replace("threshold = 2", "treshold = 2"),
                "`treshold`",
            ),
            (file(good).replace("address =", "adress ="), "`adress`"),
            (
                file(good).replace("threshold = 2", "threshold = \"2\""),
                "`threshold`",
            ),
            (
                file(good).replace("threshold = 2", "threshold = 1"),
                "threshold",
            ),
            (
                file(good).replace("threshold = 2", "threshold = 4"),
                "threshold",
            ),
            (file(good).replace(":7000", ""), "host:port"),
            (file(good).replace(&key(2), "0102"), "member 2: `key`"),
            (file(good).replace(&key(2), &key(1)), "twice"),
            (
                file("level = \"high\"\nmeasurements = [\"4d\"]\n"),
                "`level`",
            ),
            (file("measurements = [\"4d\"]\n"), "`level` is missing"),
            (
                file("level = \"hardware\"\nmeasurements = [\"4g\"]\n"),
                "hexadecimal",
            ),
            (
                file("level = \"hardware\"\nmeasurements = [\"4d4\"]\n"),
                "hexadecimal",
            ),
            (
                file("level = \"hardware\"\nmeasurements = [\"\"]\n"),
                "hexadecimal",
            ),
            (
                file("level = \"hardware\"\nmeasurements = \"4d\"\n"),
                "list",
            ),
            (
                file(&format!("{good}key = \"0102\"\n")),
                "[combiner]: `key`",
            ),
            ("threshold = 2\n".to_owned(), "[[member]]"),
            (file(good).replace("[combiner]", "[combine]"), "`combine`"),
        ] {
            let said = problem(&text);
            assert!(
                said.contains(expected),
                "{said:?} should mention {expected:?}"
            );
        }
        // Not TOML at all.
        problem("threshold = ");
    }

    #[test]
    fn a_statement_names_the_files_group_and_the_key() {
        let text = file(&format!("level = \"none\"\nkey = \"{}\"\n", key(9)));
        let path = std::env::temp_dir().join(format!("statement-{}.toml", std::process::id()));
        std::fs::write(&path, &text).unwrap();
        let algorithm = enclaveme_core::Algorithm::Sig(enclaveme_core::SigAlgorithm::MlDsa87);
        let terms = Terms::with_id([1; 16]);
        let made = statement(
            &path,
            "release",
            algorithm,
            Operation::Sign,
            &[5; 64],
            &terms,
        );
        std::fs::remove_file(&path).unwrap();

        let group = GroupFile::parse(&text).unwrap().group.id();
        let context =
            enclaveme_core::seeded::key_context(&KeyName::new("release").unwrap(), algorithm);
        assert_eq!(
            made.unwrap(),
            approval::statement(&group, &context, Operation::Sign, &[5; 64], &terms)
        );
    }

    #[test]
    fn hexadecimal_may_be_broken_across_lines() {
        assert_eq!(unhex("0aF1\n  22"), Some(vec![0x0a, 0xf1, 0x22]));
        assert_eq!(unhex(""), Some(vec![]));
        assert_eq!(unhex("+f"), None);
        assert_eq!(unhex("abc"), None);
        assert_eq!(hex(&[0x0a, 0xf1]), "0af1");

        // A long key written over several lines reads the same.
        let long = key(1);
        let (first, second) = long.split_at(1000);
        let text = file("level = \"hardware\"\nmeasurements = [\"4d4d\"]\n").replace(
            &format!("\"{long}\""),
            &format!("'''\n{first}\n    {second}\n'''"),
        );
        let parsed = GroupFile::parse(&text).unwrap();
        assert_eq!(parsed.group.party(&[1; IDENTITY_KEY_LEN]), Some(1));
    }

    #[test]
    fn a_groups_records_are_kept_apart_from_the_machines_own() {
        let store: Arc<dyn KeyStore> = Arc::new(MemoryStore::new());
        let records = GroupRecords(store.clone());
        let (own, sealing) = (
            KeyName::new("release").unwrap(),
            KeyName::internal("seal").unwrap(),
        );

        store.create(&own, b"this machine's").unwrap();
        records.create(&own, b"the group's").unwrap();
        records.create(&sealing, b"the group's root").unwrap();
        assert_eq!(*store.get(&own).unwrap().unwrap(), *b"this machine's");
        assert_eq!(*records.get(&own).unwrap().unwrap(), *b"the group's");
        assert_eq!(store.get(&sealing).unwrap(), None);

        let mut names = records.list().unwrap();
        names.sort();
        assert_eq!(names, [sealing.clone(), own.clone()]);
        assert_eq!(store.list().unwrap().len(), 3);

        assert!(records.delete(&own).unwrap());
        assert_eq!(records.get(&own).unwrap(), None);
        assert!(store.get(&own).unwrap().is_some());

        // A name with no room for the prefix is refused, not shortened.
        let long = KeyName::new(&"k".repeat(KeyName::MAX_LEN)).unwrap();
        assert!(matches!(
            records.create(&long, b""),
            Err(Error::InvalidName)
        ));
        let fits = KeyName::new(&"k".repeat(KeyName::MAX_LEN - 3)).unwrap();
        records.create(&fits, b"").unwrap();
    }

    #[test]
    fn an_address_gives_its_port() {
        assert_eq!(port("10.0.0.1:7000"), Some(7000));
        assert_eq!(port("[::1]:7000"), Some(7000));
        assert_eq!(port("member.example:7000"), Some(7000));
        assert_eq!(port("member.example"), None);
        assert_eq!(port("member.example:port"), None);
    }
}
