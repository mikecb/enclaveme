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
