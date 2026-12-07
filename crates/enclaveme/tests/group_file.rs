//! A group set up from one file: `enclaveme::mpc`.
#![cfg(all(feature = "software", feature = "mpc"))]

use std::net::TcpListener;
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
    combiner: Enclave,
}

impl Machines {
    /// Three machines to hold shares and one to use the keys.
    fn new() -> Self {
        let dirs: Vec<TempDir> = (0..5).map(|_| tempfile::tempdir().unwrap()).collect();
        Machines {
            members: dirs[..3].iter().map(|dir| machine(dir.path())).collect(),
            listeners: (0..3)
                .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
                .collect(),
            combiner: machine(dirs[3].path()),
            dirs,
        }
    }

    /// Writes the group's file with this `[combiner]` section.
    fn file(&self, combiner: &str) -> PathBuf {
        let mut text = String::from("# Any two of the three.\nthreshold = 2\n\n");
        for (local, listener) in self.members.iter().zip(&self.listeners) {
            let address = listener.local_addr().unwrap();
            let key = mpc::identity(local).unwrap();
            text += &format!("[[member]]\naddress = \"{address}\"\nkey = \"{key}\"\n\n");
        }
        text += &format!("[combiner]\n{combiner}");
        let path = self.dirs[4].path().join("group.toml");
        std::fs::write(&path, text).unwrap();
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
