//! A group set up from one file: `enclaveme::mpc`.
#![cfg(all(feature = "software", feature = "mpc"))]

use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};

use enclaveme::{Config, Enclave, Error, MemoryStore, Protection, mpc};
use tempfile::TempDir;

/// One machine's own enclave, with its records in `dir`. A test has no
/// hardware, so it is the software one; with `enclaveme::detect()` nothing
/// else changes.
fn machine(dir: &Path) -> Enclave {
    Config::new().store_dir(dir).software().unwrap()
}

struct Machines {
    dirs: Vec<TempDir>,
    members: Vec<Enclave>,
    listeners: Vec<TcpListener>,
    /// Where each member listens.
    addresses: Vec<SocketAddr>,
    combiner: Enclave,
}

impl Machines {
    /// Three machines to hold shares and one to use the keys.
    fn new() -> Self {
        let dirs: Vec<TempDir> = (0..5).map(|_| tempfile::tempdir().unwrap()).collect();
        let listeners: Vec<TcpListener> = (0..3)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        Machines {
            members: dirs[..3].iter().map(|dir| machine(dir.path())).collect(),
            addresses: listeners
                .iter()
                .map(|listener| listener.local_addr().unwrap())
                .collect(),
            listeners,
            combiner: machine(dirs[3].path()),
            dirs,
        }
    }

    /// Writes the group's file with this `[combiner]` section.
    fn file(&self, combiner: &str) -> PathBuf {
        let members: Vec<_> = self
            .members
            .iter()
            .zip(&self.addresses)
            .map(|(local, address)| (local, *address, ""))
            .collect();
        let path = self.dirs[4].path().join("group.toml");
        write_file(&path, 2, &members, combiner);
        path
    }

    /// The section for a combiner with no TEE: this one's key.
    fn plain_combiner(&self) -> String {
        let key = mpc::identity(&self.combiner).unwrap();
        format!("level = \"none\"\nkey = \"{key}\"\n")
    }

    /// Starts every member from the file.
    fn serve(&mut self, file: &Path) {
        for (number, (local, listener)) in self
            .members
            .iter()
            .zip(self.listeners.drain(..))
            .enumerate()
        {
            let member = mpc::Member::open(local, file).unwrap();
            assert_eq!(usize::from(member.number()), number + 1);
            std::thread::spawn(move || member.listen(&listener));
        }
    }
}

/// Writes a group's file: these members, each with its address and any
/// further settings, and this `[combiner]` section.
fn write_file(
    path: &Path,
    threshold: u8,
    members: &[(&Enclave, SocketAddr, &str)],
    combiner: &str,
) {
    let mut text = format!("# Any {threshold} of these.\nthreshold = {threshold}\n\n");
    for (local, address, settings) in members {
        let key = mpc::identity(local).unwrap();
        text += &format!("[[member]]\naddress = \"{address}\"\nkey = \"{key}\"\n{settings}\n\n");
    }
    text += &format!("[combiner]\n{combiner}");
    std::fs::write(path, text).unwrap();
}

/// How many shares a machine holds, from the files in its directory.
fn shares_in(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .filter(|entry| {
            let name = entry.as_ref().unwrap().file_name();
            name.to_string_lossy().starts_with("key-_share-")
        })
        .count()
}

#[test]
fn a_group_is_refreshed_and_changed_from_its_files() {
    let mut machines = Machines::new();
    let file = machines.file(&machines.plain_combiner());
    machines.serve(&file);
    let enclave = mpc::connect(&machines.combiner, &file).unwrap();
    let key = enclave.signing_key("release").unwrap();
    let blob = enclave.seal(b"api token").unwrap();
    let shares =
        |dirs: &[TempDir]| -> Vec<usize> { dirs.iter().map(|dir| shares_in(dir.path())).collect() };
    // One share of the key and one of what seals, with each member.
    assert_eq!(shares(&machines.dirs[..3]), [2, 2, 2]);

    // A refresh: the same keys, used through the handles made before it.
    mpc::refresh(&machines.combiner, &file).unwrap();
    let signature = key.sign(b"message").unwrap();
    key.public_key().verify(b"message", &signature).unwrap();
    assert_eq!(*enclave.unseal(&blob).unwrap(), *b"api token");
    assert_eq!(shares(&machines.dirs[..3]), [2, 2, 2]);

    // A new machine takes the third member's place, and all three are
    // needed from now on. The members that stay start again with the new
    // file; a test cannot stop the old ones, so they get new addresses.
    let dir = tempfile::tempdir().unwrap();
    let newcomer = machine(dir.path());
    let locals = [&newcomer, &machines.members[0], &machines.members[1]];
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addresses: Vec<SocketAddr> = listeners
        .iter()
        .map(|listener| listener.local_addr().unwrap())
        .collect();
    let members: Vec<_> = locals
        .into_iter()
        .zip(&addresses)
        .map(|(local, address)| (local, *address, ""))
        .collect();
    let new_file = machines.dirs[4].path().join("new-group.toml");
    write_file(&new_file, 3, &members, &machines.plain_combiner());
    for (local, listener) in locals.into_iter().zip(listeners) {
        let member = mpc::Member::open(local, &new_file).unwrap();
        std::thread::spawn(move || member.listen(&listener));
    }

    // Nothing has moved yet, and a refresh of the new group says so.
    assert!(matches!(
        mpc::refresh(&machines.combiner, &new_file),
        Err(Error::Store(_))
    ));

    // The members still running with the old file do not know the new
    // group, and give nothing for a move to it.
    assert!(matches!(
        mpc::reshare(&machines.combiner, &file, &new_file),
        Err(Error::QuorumUnavailable { have: 0, need: 2 })
    ));
    // The old group where it is reached now: the members that stayed at
    // their new addresses. An address is not part of who the group is.
    let old_members = [
        (&machines.members[0], addresses[1], ""),
        (&machines.members[1], addresses[2], ""),
        (&machines.members[2], machines.addresses[2], ""),
    ];
    let file = machines.dirs[4].path().join("old-group.toml");
    write_file(&file, 2, &old_members, &machines.plain_combiner());

    mpc::reshare(&machines.combiner, &file, &new_file).unwrap();
    assert_eq!(shares(&machines.dirs[..3]), [2, 2, 0]);
    assert_eq!(shares_in(dir.path()), 2);

    // The keys are the new group's now, and the same keys.
    let moved = mpc::connect(&machines.combiner, &new_file).unwrap();
    let again = moved.signing_key("release").unwrap();
    assert_eq!(again.public_key().as_bytes(), key.public_key().as_bytes());
    let signature = again.sign(b"moved").unwrap();
    key.public_key().verify(b"moved", &signature).unwrap();
    assert_eq!(*moved.unseal(&blob).unwrap(), *b"api token");
    assert!(matches!(key.sign(b"message"), Err(Error::Store(_))));

    // Doing it again does no harm: the keys are dealt to the new group
    // once more. And the new group refreshes like any other.
    mpc::reshare(&machines.combiner, &file, &new_file).unwrap();
    mpc::refresh(&machines.combiner, &new_file).unwrap();
    again.sign(b"message").unwrap();
    assert_eq!(shares(&machines.dirs[..3]), [2, 2, 0]);
    assert_eq!(shares_in(dir.path()), 2);
}

/// Machines listening as the members of a group written to `path`: any
/// two of them, each with these further settings in the file. `open`
/// starts a member from the file.
fn start_group(
    path: &Path,
    locals: &[&Enclave],
    settings: &str,
    combiner: &str,
    open: impl Fn(&Enclave) -> mpc::Member,
) {
    let listeners: Vec<TcpListener> = locals
        .iter()
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let members: Vec<_> = locals
        .iter()
        .zip(&listeners)
        .map(|(local, listener)| (*local, listener.local_addr().unwrap(), settings))
        .collect();
    write_file(path, 2, &members, combiner);
    for (local, listener) in locals.iter().zip(listeners) {
        let member = open(local);
        std::thread::spawn(move || member.listen(&listener));
    }
}

#[test]
fn keys_are_backed_up_and_brought_back_from_files() {
    let machines = Machines::new();
    let files = machines.dirs[4].path();
    let combiner = machines.plain_combiner();
    let locals: Vec<&Enclave> = machines.members.iter().collect();

    // Three machines that will hold the backup. Their shares are for
    // bringing keys back and nothing else.
    let backup_dirs: Vec<TempDir> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let backup_machines: Vec<Enclave> = backup_dirs.iter().map(|d| machine(d.path())).collect();
    let backup_locals: Vec<&Enclave> = backup_machines.iter().collect();
    let recovery = "role = \"recovery\"";
    let backup = files.join("backup.toml");
    start_group(&backup, &backup_locals, recovery, &combiner, |local| {
        mpc::Member::open(local, &backup).unwrap()
    });

    // The group, whose members know where their keys may be backed up.
    let file = files.join("group.toml");
    start_group(&file, &locals, "", &combiner, |local| {
        let member = mpc::Member::open(local, &file).unwrap();
        member.moving_to(&backup).unwrap()
    });
    let enclave = mpc::connect(&machines.combiner, &file).unwrap();
    let key = enclave.signing_key("release").unwrap();
    let blob = enclave.seal(b"api token").unwrap();

    // A group that only holds backups has no keys of its own.
    let Err(error) = mpc::connect(&machines.combiner, &backup) else {
        panic!("a backup's group should not be used");
    };
    assert!(
        error.to_string().contains("no key could be used"),
        "{error}"
    );
    // And a group is not its own backup.
    assert!(matches!(
        mpc::backup(&machines.combiner, &file, &file),
        Err(Error::InvalidInput(_))
    ));

    mpc::backup(&machines.combiner, &file, &backup).unwrap();
    let shares =
        |dirs: &[TempDir]| -> Vec<usize> { dirs.iter().map(|dir| shares_in(dir.path())).collect() };
    // One share of the key and one of what seals, with each machine.
    assert_eq!(shares(&backup_dirs), [2, 2, 2]);
    assert_eq!(shares(&machines.dirs[..3]), [2, 2, 2]);
    // The keys are used as before, and refreshed, and cannot be deleted
    // while the backup is there.
    mpc::refresh(&machines.combiner, &file).unwrap();
    let signature = key.sign(b"message").unwrap();
    key.public_key().verify(b"message", &signature).unwrap();
    assert!(matches!(
        enclave.delete_key("release"),
        Err(Error::InvalidInput(_))
    ));

    // The combiner's records are copied once the backup is made: public
    // files, kept with the backup.
    let kept = tempfile::tempdir().unwrap();
    for entry in std::fs::read_dir(machines.dirs[3].path()).unwrap() {
        let entry = entry.unwrap();
        if entry.file_name().to_string_lossy().starts_with("key-_g-") {
            std::fs::copy(entry.path(), kept.path().join(entry.file_name())).unwrap();
        }
    }
    mpc::refresh(&machines.combiner, &file).unwrap();

    // Everything is lost but the backup: the group's machines and the
    // combiner's. A new combiner starts from the copy of the records,
    // and three new machines are to hold the keys.
    let new_combiner = machine(kept.path());
    let combiner = {
        let key = mpc::identity(&new_combiner).unwrap();
        format!("level = \"none\"\nkey = \"{key}\"\n")
    };
    let new_dirs: Vec<TempDir> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let new_machines: Vec<Enclave> = new_dirs.iter().map(|d| machine(d.path())).collect();
    let new_locals: Vec<&Enclave> = new_machines.iter().collect();
    let new_file = files.join("new-group.toml");
    start_group(&new_file, &new_locals, "", &combiner, |local| {
        mpc::Member::open(local, &new_file).unwrap()
    });
    // The backup's machines are switched on, with a file that names the
    // new combiner, and told where the keys are to go.
    let restore = files.join("restore.toml");
    start_group(&restore, &backup_locals, recovery, &combiner, |local| {
        let member = mpc::Member::open(local, &restore).unwrap();
        member.moving_to(&new_file).unwrap()
    });

    mpc::reshare(&new_combiner, &restore, &new_file).unwrap();
    assert_eq!(shares(&new_dirs), [2, 2, 2]);
    assert_eq!(shares(&backup_dirs), [2, 2, 2]);

    // The same keys, held by the new group.
    let restored = mpc::connect(&new_combiner, &new_file).unwrap();
    let again = restored.signing_key("release").unwrap();
    assert_eq!(again.public_key().as_bytes(), key.public_key().as_bytes());
    let signature = again.sign(b"restored").unwrap();
    key.public_key().verify(b"restored", &signature).unwrap();
    assert_eq!(*restored.unseal(&blob).unwrap(), *b"api token");
    mpc::refresh(&new_combiner, &new_file).unwrap();
    again.sign(b"message").unwrap();

    // Once the backup is forgotten, a key can be deleted.
    mpc::forget_backup(&new_combiner, &restore).unwrap();
    assert_eq!(shares(&backup_dirs), [0, 0, 0]);
    restored.delete_key("release").unwrap();
    assert_eq!(shares(&new_dirs), [1, 1, 1]);
}

#[test]
fn a_state_that_was_put_back_is_refused() {
    let machines = Machines::new();
    let file = machines.dirs[4].path().join("group.toml");
    let locals: Vec<&Enclave> = machines.members.iter().collect();
    start_group(&file, &locals, "", &machines.plain_combiner(), |local| {
        mpc::Member::open(local, &file).unwrap()
    });
    let local = &machines.combiner;
    let open = |name: &str| mpc::State::open(local, &file, name);

    // A value that was never set is empty. It is kept across restarts
    // once it is.
    let mut attempts = open("attempts").unwrap();
    assert_eq!(attempts.get(), None);
    attempts.set(b"1").unwrap();
    attempts.set(b"2").unwrap();
    assert_eq!(attempts.get(), Some(&b"2"[..]));
    drop(attempts);

    // Whoever runs the machine keeps a copy of the file, to put back
    // once more attempts have been used.
    let stored = machines.dirs[3].path().join("key-_s-attempts.bin");
    let old = std::fs::read(&stored).unwrap();
    let mut attempts = open("attempts").unwrap();
    assert_eq!(attempts.get(), Some(&b"2"[..]));
    attempts.set(b"3").unwrap();
    drop(attempts);
    let latest = std::fs::read(&stored).unwrap();

    // The old copy is the combiner's own writing, and is refused: the
    // members know of a later one. So is no copy at all.
    std::fs::write(&stored, &old).unwrap();
    assert!(matches!(open("attempts"), Err(Error::RolledBack)));
    assert!(matches!(open("attempts"), Err(Error::RolledBack)));
    std::fs::remove_file(&stored).unwrap();
    assert!(matches!(open("attempts"), Err(Error::RolledBack)));

    // A copy that was changed is nobody's writing, and the members are
    // not told of it: the latest still opens afterwards.
    let mut changed = latest.clone();
    changed[1..9].copy_from_slice(&9u64.to_be_bytes());
    std::fs::write(&stored, &changed).unwrap();
    assert!(matches!(open("attempts"), Err(Error::UnsealFailed)));
    std::fs::write(&stored, &latest).unwrap();
    let mut attempts = open("attempts").unwrap();
    assert_eq!(attempts.get(), Some(&b"3"[..]));

    attempts.set(b"4").unwrap();
    drop(attempts);

    // Of two that change the same value, the one that is behind is
    // refused, and the value is as the other left it.
    let (mut first, mut second) = (open("budget").unwrap(), open("budget").unwrap());
    first.set(b"10").unwrap();
    assert!(matches!(second.set(b"99"), Err(Error::RolledBack)));
    let mut second = open("budget").unwrap();
    first.set(b"9").unwrap();
    assert!(matches!(second.set(b"99"), Err(Error::RolledBack)));
    assert_eq!(open("budget").unwrap().get(), Some(&b"9"[..]));

    // A name is checked like a key's.
    assert!(matches!(open("no/such"), Err(Error::InvalidName)));
}

#[test]
fn a_budget_is_spent_and_not_unspent() {
    let machines = Machines::new();
    let file = machines.dirs[4].path().join("group.toml");
    let locals: Vec<&Enclave> = machines.members.iter().collect();
    start_group(&file, &locals, "", &machines.plain_combiner(), |local| {
        mpc::Member::open(local, &file).unwrap()
    });
    let local = &machines.combiner;
    let open = |limit: u64| mpc::Budget::open(local, &file, "attempts", limit);

    let mut attempts = open(3).unwrap();
    assert_eq!(attempts.left(), 3);
    attempts.spend(1).unwrap();
    let stored = machines.dirs[3].path().join("key-_s-attempts.bin");
    let old = std::fs::read(&stored).unwrap();
    attempts.spend(1).unwrap();
    assert_eq!(attempts.left(), 1);
    // More than is left is not spent at all, and nothing costs nothing.
    assert!(matches!(attempts.spend(2), Err(Error::LimitReached)));
    assert!(matches!(attempts.spend(u64::MAX), Err(Error::LimitReached)));
    attempts.spend(0).unwrap();
    assert_eq!(attempts.left(), 1);
    attempts.spend(1).unwrap();
    assert!(matches!(attempts.spend(1), Err(Error::LimitReached)));
    drop(attempts);

    // It is spent for good: across a restart, and whatever limit the
    // application comes back with.
    assert_eq!(open(3).unwrap().left(), 0);
    assert_eq!(open(2).unwrap().left(), 0);
    assert_eq!(open(5).unwrap().left(), 2);

    // Putting back the file from when two were left brings none back.
    let latest = std::fs::read(&stored).unwrap();
    std::fs::write(&stored, &old).unwrap();
    assert!(matches!(open(3), Err(Error::RolledBack)));
    std::fs::write(&stored, &latest).unwrap();

    // After a right attempt the count starts again.
    let mut attempts = open(3).unwrap();
    attempts.reset().unwrap();
    assert_eq!(attempts.left(), 3);
    drop(attempts);
    assert_eq!(open(3).unwrap().left(), 3);

    // A state that holds something else is not a budget.
    mpc::State::open(local, &file, "notes")
        .unwrap()
        .set(b"not a number")
        .unwrap();
    assert!(matches!(
        mpc::Budget::open(local, &file, "notes", 3),
        Err(Error::InvalidInput(_))
    ));
}

#[test]
fn members_keep_to_their_roles_and_approve_each_use() {
    // Any two of three. The third member's share is for recovery only,
    // and the other two sign nothing they have not been shown a ticket
    // for.
    let machines = Machines::new();
    let members: Vec<_> = machines
        .members
        .iter()
        .zip(&machines.addresses)
        .zip(["", "", "role = \"recovery\""])
        .map(|((local, address), settings)| (local, *address, settings))
        .collect();
    let file = machines.dirs[4].path().join("group.toml");
    write_file(&file, 2, &members, &machines.plain_combiner());
    let mut listeners = machines.listeners;
    for (local, listener) in machines.members.iter().zip(listeners.drain(..)) {
        let member = mpc::Member::open(local, &file).unwrap().approve(|asking| {
            let Some(purpose) = asking.purpose() else {
                return false;
            };
            match purpose.operation() {
                mpc::Operation::Sign => purpose.note() == b"ticket 4711",
                mpc::Operation::DealAgain => true,
                _ => false,
            }
        });
        std::thread::spawn(move || member.listen(&listener));
    }

    // Without a ticket the key can be made and not used.
    let bare = mpc::connect(&machines.combiner, &file).unwrap();
    let key = bare.signing_key("release").unwrap();
    assert!(matches!(
        key.sign(b"message"),
        Err(Error::QuorumUnavailable { have: 0, need: 2 })
    ));

    // With it, the two full members give their shares for a signature.
    let message: &[u8] = b"message";
    let enclave = mpc::connect_with(&machines.combiner, &file, move |purpose| {
        match purpose.is_about(message) {
            true => b"ticket 4711".to_vec(),
            false => b"no ticket".to_vec(),
        }
    })
    .unwrap();
    let ticketed = enclave.signing_key("release").unwrap();
    let signature = ticketed.sign(message).unwrap();
    key.public_key().verify(message, &signature).unwrap();
    assert!(matches!(
        ticketed.sign(b"another message"),
        Err(Error::QuorumUnavailable { have: 0, need: 2 })
    ));

    // The recovery member holds a share like the others, and gives it
    // for a refresh.
    assert_eq!(shares_in(machines.dirs[2].path()), 1);
    mpc::refresh(&machines.combiner, &file).unwrap();
    assert_eq!(shares_in(machines.dirs[2].path()), 1);
    let signature = ticketed.sign(message).unwrap();
    key.public_key().verify(message, &signature).unwrap();
}

#[test]
fn a_group_is_set_up_from_one_file() {
    let mut machines = Machines::new();
    let file = machines.file(&machines.plain_combiner());
    machines.serve(&file);

    let enclave = mpc::connect(&machines.combiner, &file).unwrap();
    let key = enclave.signing_key("release").unwrap();
    assert_eq!(key.protection(), Protection::SharedAtRest);
    let signature = key.sign(b"message").unwrap();
    key.public_key().verify(b"message", &signature).unwrap();

    let inbox = enclave.kem_key("inbox").unwrap();
    let (ciphertext, sent) = inbox.public_key().encapsulate().unwrap();
    assert_eq!(
        inbox.decapsulate(&ciphertext).unwrap().as_bytes(),
        sent.as_bytes()
    );
    let blob = enclave.seal(b"api token").unwrap();
    assert_eq!(*enclave.unseal(&blob).unwrap(), *b"api token");

    // The combiner's own key of the same name is another key.
    let own = machines.combiner.signing_key("release").unwrap();
    assert_eq!(own.protection(), Protection::Software);
    assert_ne!(own.public_key().as_bytes(), key.public_key().as_bytes());
    assert!(machines.combiner.unseal(&blob).is_err());

    // The combiner starts again: the group's keys are still there.
    let restarted = machine(machines.dirs[3].path());
    let enclave = mpc::connect(&restarted, &file).unwrap();
    let again = enclave.signing_key("release").unwrap();
    assert_eq!(again.public_key().as_bytes(), key.public_key().as_bytes());
    let signature = again.sign(b"another message").unwrap();
    key.public_key()
        .verify(b"another message", &signature)
        .unwrap();
    assert_eq!(*enclave.unseal(&blob).unwrap(), *b"api token");

    enclave.delete_key("release").unwrap();
    assert!(matches!(key.sign(b"message"), Err(Error::KeyNotFound)));
}

#[test]
fn only_the_machines_in_the_file_take_part() {
    let mut machines = Machines::new();
    let file = machines.file(&machines.plain_combiner());
    let outsider_dir = tempfile::tempdir().unwrap();
    let outsider = machine(outsider_dir.path());

    // A machine the file does not list is not a member of the group.
    assert!(matches!(
        mpc::Member::open(&outsider, &file),
        Err(Error::InvalidInput(_))
    ));
    // Nor is it the combiner, and it is told so before it reaches anyone.
    assert!(matches!(
        mpc::connect(&outsider, &file),
        Err(Error::InvalidInput(_))
    ));

    // A member's own check has the last word on who is answered.
    let locals = machines.members.clone();
    for (local, listener) in locals.iter().zip(machines.listeners.drain(..)) {
        let member = mpc::Member::open(local, &file).unwrap().admit(|caller| {
            caller
                .address()
                .is_some_and(|from| !from.ip().is_loopback())
        });
        std::thread::spawn(move || member.listen(&listener));
    }
    let enclave = mpc::connect(&machines.combiner, &file).unwrap();
    assert!(matches!(
        enclave.signing_key("release"),
        Err(Error::Refused { .. })
    ));
}

#[test]
fn a_file_that_asks_for_a_tee_needs_one() {
    let machines = Machines::new();
    let measurement = "4d".repeat(48);
    let file = machines.file(&format!(
        "level = \"hardware\"\nmeasurements = [\"{measurement}\"]\n"
    ));

    // A member can serve such a group: what it asks of the combiner is in
    // the file, and it needs nothing of the combiner's set up.
    mpc::Member::open(&machines.members[0], &file).unwrap();
    // A process with no evidence to show cannot be its combiner.
    assert!(matches!(
        mpc::connect(&machines.combiner, &file),
        Err(Error::InvalidInput(_))
    ));
}

#[test]
fn a_file_that_asks_for_members_in_a_tee_needs_them() {
    let mut machines = Machines::new();
    let plain = machines.file(&machines.plain_combiner());
    let measurement = "4d".repeat(48);
    let members =
        format!("\n[members]\nlevel = \"hardware\"\nmeasurements = [\"{measurement}\"]\n");
    let attested = plain.with_file_name("attested.toml");
    std::fs::write(
        &attested,
        std::fs::read_to_string(&plain).unwrap() + &members,
    )
    .unwrap();

    // A process with no evidence to show cannot be such a member.
    assert!(matches!(
        mpc::Member::open(&machines.members[0], &attested),
        Err(Error::InvalidInput(_))
    ));

    // A combiner that reads it gives members without evidence nothing.
    machines.serve(&plain);
    let enclave = mpc::connect(&machines.combiner, &attested).unwrap();
    assert!(enclave.signing_key("release").is_err());
    for dir in &machines.dirs[..3] {
        assert_eq!(shares_in(dir.path()), 0);
    }
    // The same members, asked for nothing, take the key.
    let enclave = mpc::connect(&machines.combiner, &plain).unwrap();
    enclave.signing_key("release").unwrap();
}

#[test]
fn a_member_must_keep_its_keys_across_restarts() {
    let machines = Machines::new();
    let file = machines.file(&machines.plain_combiner());
    // An enclave whose keys last as long as the process, as in a
    // confidential VM, would lose every share at its next restart.
    let forgetful = Config::new().store(MemoryStore::new()).software().unwrap();
    assert!(matches!(
        mpc::Member::open(&forgetful, &file),
        Err(Error::Unsupported { .. })
    ));
}

#[test]
fn a_file_with_a_mistake_says_where() {
    let machines = Machines::new();
    let file = machines.file("level = \"none\"\nkeys = \"00\"\n");
    let Err(Error::Backend(problem)) = mpc::connect(&machines.combiner, &file) else {
        panic!("the file should be refused");
    };
    let said = problem.to_string();
    assert!(
        said.contains("group.toml") && said.contains("`keys` is not a setting"),
        "{said}"
    );

    let missing = file.with_file_name("no-such.toml");
    let Err(Error::Backend(problem)) = mpc::Member::open(&machines.members[0], &missing) else {
        panic!("a missing file should be refused");
    };
    assert!(problem.to_string().contains("cannot read"));
}

/// The files of a machine's store whose names start with one of these,
/// by name.
fn files_in(dir: &Path, prefixes: &[&str]) -> Vec<(std::ffi::OsString, Vec<u8>)> {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| {
            let name = entry.file_name();
            prefixes
                .iter()
                .any(|prefix| name.to_string_lossy().starts_with(prefix))
        })
        .map(|entry| (entry.file_name(), std::fs::read(entry.path()).unwrap()))
        .collect();
    files.sort();
    files
}

/// What the combiner keeps for the group: the records of its keys and
/// its states. The machine's own keys, its identity among them, are not
/// part of it: they live in its enclave, or, for a combiner known by its
/// evidence, are made afresh at every start.
const GROUP_FILES: [&str; 2] = ["key-_g-", "key-_s-"];

/// Puts the group's files in a store back as they were in `files`.
fn put_back(dir: &Path, files: &[(std::ffi::OsString, Vec<u8>)]) {
    for (name, _) in files_in(dir, &GROUP_FILES) {
        std::fs::remove_file(dir.join(name)).unwrap();
    }
    for (name, bytes) in files {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
}

#[test]
fn the_combiners_records_are_rebuilt_after_its_disk_is_lost() {
    let mut machines = Machines::new();
    let file = machines.file(&machines.plain_combiner());
    machines.serve(&file);
    let local = &machines.combiner;
    let enclave = mpc::connect(local, &file).unwrap();
    let key = enclave.signing_key("release").unwrap();
    let inbox = enclave.kem_key("inbox").unwrap();
    let blob = enclave.seal(b"api token").unwrap();
    let mut budget = mpc::Budget::open(local, &file, "attempts", 10).unwrap();
    budget.spend(3).unwrap();
    drop((enclave, budget));

    // The disk is lost: every record of the group's keys, and the budget.
    let dir = machines.dirs[3].path();
    put_back(dir, &[]);
    let enclave = mpc::connect(local, &file).unwrap();
    assert!(matches!(enclave.seal(b"other"), Err(Error::KeyExists)));
    assert!(enclave.signing_key("release").is_err());

    let done = mpc::rebuild(local, &file).unwrap();
    assert!(done.is_complete(), "{:?}", done.failed);
    assert_eq!(done.rebuilt.len(), 3);

    // The same keys, from what the members hold.
    let again = enclave.signing_key("release").unwrap();
    assert_eq!(again.public_key().as_bytes(), key.public_key().as_bytes());
    key.public_key()
        .verify(b"rebuilt", &again.sign(b"rebuilt").unwrap())
        .unwrap();
    let inbox_again = enclave.kem_key("inbox").unwrap();
    assert_eq!(
        inbox_again.public_key().as_bytes(),
        inbox.public_key().as_bytes()
    );
    assert_eq!(*enclave.unseal(&blob).unwrap(), *b"api token");
    // Each member holds one share of each, and nothing left over.
    for member in &machines.dirs[..3] {
        assert_eq!(shares_in(member.path()), 3);
    }

    // The budget is not: it was lost, and the members remember that it
    // was spent. A fresh start is the application's, under a new name.
    assert!(matches!(
        mpc::Budget::open(local, &file, "attempts", 10),
        Err(Error::RolledBack)
    ));
    // Run again, there is nothing to do.
    let done = mpc::rebuild(local, &file).unwrap();
    assert_eq!((done.current.len(), done.rebuilt.len()), (3, 0));
}

#[test]
fn an_old_copy_of_the_combiners_disk_is_brought_up_to_date_and_its_state_refused() {
    let mut machines = Machines::new();
    let file = machines.file(&machines.plain_combiner());
    machines.serve(&file);
    let local = &machines.combiner;
    let enclave = mpc::connect(local, &file).unwrap();
    let key = enclave.signing_key("release").unwrap();
    enclave.signing_key("retired").unwrap();
    let blob = enclave.seal(b"api token").unwrap();
    let mut budget = mpc::Budget::open(local, &file, "attempts", 10).unwrap();
    budget.spend(1).unwrap();
    drop(budget);

    // Whoever runs the machine copies its disk. Since then the keys were
    // refreshed, one was deleted and one made, and more was spent.
    let dir = machines.dirs[3].path();
    let copy = files_in(dir, &GROUP_FILES);
    mpc::refresh(local, &file).unwrap();
    enclave.delete_key("retired").unwrap();
    let later = enclave.signing_key("later").unwrap();
    let mut budget = mpc::Budget::open(local, &file, "attempts", 10).unwrap();
    budget.spend(8).unwrap();
    drop((enclave, budget));

    // The copy is put back. Its records name shares the members have
    // forgotten, so nothing opens, and nothing is lost either.
    put_back(dir, &copy);
    let enclave = mpc::connect(local, &file).unwrap();
    assert!(matches!(
        key.sign(b"stale"),
        Err(Error::QuorumUnavailable { .. })
    ));
    assert!(mpc::Budget::open(local, &file, "attempts", 10).is_err());

    let done = mpc::rebuild(local, &file).unwrap();
    assert!(done.is_complete(), "{:?}", done.failed);
    assert_eq!(
        done.removed
            .iter()
            .map(|name| name.as_str())
            .collect::<Vec<_>>(),
        ["retired"]
    );

    // The keys are as the members hold them: the deleted one is gone, the
    // new one is there, and the others work.
    key.public_key()
        .verify(b"current", &key.sign(b"current").unwrap())
        .unwrap();
    let again = enclave.signing_key("later").unwrap();
    assert_eq!(again.public_key().as_bytes(), later.public_key().as_bytes());
    assert_eq!(*enclave.unseal(&blob).unwrap(), *b"api token");
    for member in &machines.dirs[..3] {
        assert_eq!(shares_in(member.path()), 3);
    }

    // The budget opens now, as far as sealing goes, and is still refused:
    // the copy is not the latest the members were told of. Rebuilding
    // the keys gives back nothing that was spent.
    assert!(matches!(
        mpc::Budget::open(local, &file, "attempts", 10),
        Err(Error::RolledBack)
    ));
}

#[test]
fn a_rebuild_finds_the_keys_backup_again() {
    let machines = Machines::new();
    let files = machines.dirs[4].path();
    let combiner = machines.plain_combiner();
    let locals: Vec<&Enclave> = machines.members.iter().collect();
    let backup_dirs: Vec<TempDir> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let backup_machines: Vec<Enclave> = backup_dirs.iter().map(|d| machine(d.path())).collect();
    let backup_locals: Vec<&Enclave> = backup_machines.iter().collect();
    let backup = files.join("backup.toml");
    start_group(
        &backup,
        &backup_locals,
        "role = \"recovery\"",
        &combiner,
        |local| mpc::Member::open(local, &backup).unwrap(),
    );
    let file = files.join("group.toml");
    start_group(&file, &locals, "", &combiner, |local| {
        let member = mpc::Member::open(local, &file).unwrap();
        member.moving_to(&backup).unwrap()
    });
    let local = &machines.combiner;
    let enclave = mpc::connect(local, &file).unwrap();
    let key = enclave.signing_key("release").unwrap();
    let blob = enclave.seal(b"api token").unwrap();
    mpc::backup(local, &file, &backup).unwrap();
    let shares =
        |dirs: &[TempDir]| -> Vec<usize> { dirs.iter().map(|dir| shares_in(dir.path())).collect() };
    assert_eq!(shares(&backup_dirs), [2, 2, 2]);
    drop(enclave);

    // The combiner's disk is lost, and its records are made again with
    // the backup's group asked too.
    put_back(machines.dirs[3].path(), &[]);
    let done = mpc::rebuild_with_backups(local, &file, &[&backup]).unwrap();
    assert!(done.is_complete(), "{:?}", done.failed);
    assert_eq!(done.rebuilt.len(), 2);
    // Each machine of both groups holds one share of the key and one of
    // what seals: new ones, with the old forgotten.
    assert_eq!(shares(&machines.dirs[..3]), [2, 2, 2]);
    assert_eq!(shares(&backup_dirs), [2, 2, 2]);

    // The records name the backup again: the key cannot be deleted
    // until it is forgotten.
    let enclave = mpc::connect(local, &file).unwrap();
    let again = enclave.signing_key("release").unwrap();
    assert_eq!(again.public_key().as_bytes(), key.public_key().as_bytes());
    assert_eq!(*enclave.unseal(&blob).unwrap(), *b"api token");
    assert!(matches!(
        enclave.delete_key("release"),
        Err(Error::InvalidInput(_))
    ));
    let done = mpc::rebuild_with_backups(local, &file, &[&backup]).unwrap();
    assert_eq!((done.current.len(), done.rebuilt.len()), (2, 0));
    mpc::forget_backup(local, &backup).unwrap();
    assert_eq!(shares(&backup_dirs), [0, 0, 0]);
    enclave.delete_key("release").unwrap();
}
