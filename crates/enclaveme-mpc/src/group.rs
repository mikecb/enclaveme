//! Groups of parties, and getting each party its share: `SPEC.md`,
//! section 5.
//!
//! A [`Group`] lists the parties that hold the shares of a dealing: how many
//! are needed, and each party's identity key. The dealer gives each party
//! its share over a [`Channel`]; the party checks it and answers with a
//! signed [`Acceptance`]. With an acceptance from every party the dealing is
//! in use.
//!
//! The dealer:
//!
//! ```no_run
//! use std::net::TcpStream;
//! use enclaveme_mpc::channel::{Channel, Identity};
//! use enclaveme_mpc::group::Group;
//! use enclaveme_mpc::sharing::deal;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let (group, dealer, addresses): (Group, Identity, Vec<&str>) = todo!();
//! let (dealing, shares) = deal(&[7; 32], group.threshold(), group.parties(), b"backup key")?;
//! let mut acceptances = Vec::new();
//! for (share, address) in shares.iter().zip(addresses) {
//!     let party = group.member(share.party()).expect("one share per party");
//!     let mut channel = Channel::connect(TcpStream::connect(address)?, party, Some(&dealer))?;
//!     acceptances.push(group.deliver(&mut channel, &dealing, share)?);
//! }
//! group.accepted(&dealing, &acceptances)?; // everyone has it: the dealing is in use
//! # Ok(())
//! # }
//! ```
//!
//! Each party:
//!
//! ```no_run
//! use std::net::TcpListener;
//! use enclaveme_mpc::channel::{Channel, Identity};
//! use enclaveme_mpc::group::Group;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let (group, identity, dealer_key): (Group, Identity, Vec<u8>) = todo!();
//! let (stream, _) = TcpListener::bind("0.0.0.0:7000")?.accept()?;
//! let mut channel = Channel::accept(stream, &identity)?;
//! let (dealing, share) = group.receive(&mut channel, &identity, &dealer_key)?;
//! // Keep both; seal the share with this machine's own enclave.
//! # Ok(())
//! # }
//! ```
//!
//! # Rules for using it
//!
//! - Every party holds the same group, from somewhere it trusts, and knows
//!   its dealer's identity key the same way.
//! - If any party refuses or does not answer, throw the dealing away and
//!   deal again.
//! - The dealer forgets the shares once they are delivered.

use std::fmt;
use std::io::{Read, Write};

use enclaveme_core::{Error, Result};
use sha2::{Digest as _, Sha512};

use crate::channel::{self, Channel, IDENTITY_KEY_LEN, Identity, SIGNATURE_LEN};
use crate::sharing::{Dealing, ID_LEN, SHARE_LEN, Share};

/// Length of an encoded [`Acceptance`], in bytes.
pub const ACCEPTANCE_LEN: usize = 2 + SIGNATURE_LEN;

const VERSION: u8 = 1;
const ID_LABEL: &[u8] = b"enclaveme/v1/group/id";
const ACCEPT_LABEL: &[u8] = b"enclaveme/v1/sharing/accept";

/// The parties that hold the shares of a dealing.
#[derive(Clone, PartialEq, Eq)]
pub struct Group {
    threshold: u8,
    members: Vec<Vec<u8>>,
}

impl Group {
    /// A group in which `threshold` of the holders of `members` are needed.
    /// The members are identity public keys; the first is party 1.
    pub fn new<K: AsRef<[u8]>>(threshold: u8, members: &[K]) -> Result<Self> {
        if threshold < 2 || usize::from(threshold) > members.len() || members.len() > 255 {
            return Err(Error::InvalidInput(
                "a group needs 2 <= threshold <= parties <= 255",
            ));
        }
        let members: Vec<Vec<u8>> = members.iter().map(|key| key.as_ref().to_vec()).collect();
        for (index, key) in members.iter().enumerate() {
            if key.len() != IDENTITY_KEY_LEN {
                return Err(Error::InvalidInput(
                    "an identity key is an ML-DSA-87 public key",
                ));
            }
            if members[..index].contains(key) {
                return Err(Error::InvalidInput("a party appears twice in the group"));
            }
        }
        Ok(Group { threshold, members })
    }

    /// How many shares are needed.
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// How many parties there are.
    pub fn parties(&self) -> u8 {
        self.members.len() as u8
    }

    /// The identity key of party `party`, counting from 1.
    pub fn member(&self, party: u8) -> Option<&[u8]> {
        let index = usize::from(party).checked_sub(1)?;
        self.members.get(index).map(Vec::as_slice)
    }

    /// Which party holds this identity key.
    pub fn party(&self, identity_key: &[u8]) -> Option<u8> {
        let index = self.members.iter().position(|key| key == identity_key)?;
        Some(index as u8 + 1)
    }

    /// The group's id: a digest of everything in it.
    pub fn id(&self) -> [u8; ID_LEN] {
        let mut hash = Sha512::new();
        hash.update(ID_LABEL);
        hash.update(self.to_bytes());
        hash.finalize().into()
    }

    /// The group's encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![VERSION, self.threshold, self.parties()];
        out.extend(self.members.iter().flatten());
        out
    }

    /// Reads a group from its encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let malformed = Error::InvalidInput("malformed group");
        let [VERSION, threshold, parties, keys @ ..] = bytes else {
            return Err(malformed);
        };
        let (keys, rest) = keys.as_chunks::<IDENTITY_KEY_LEN>();
        if !rest.is_empty() || keys.len() != usize::from(*parties) {
            return Err(malformed);
        }
        Group::new(*threshold, keys)
    }

    /// Gives `share` to its party over `channel`, and returns the party's
    /// acceptance of the dealing.
    ///
    /// The channel must have been opened to that party's identity key, with
    /// the dealer proving its own. Fails with [`Error::Refused`] if the
    /// party refuses.
    pub fn deliver<S: Read + Write>(
        &self,
        channel: &mut Channel<S>,
        dealing: &Dealing,
        share: &Share,
    ) -> Result<Acceptance> {
        self.deliver_as(channel, dealing, share, &[])
    }

    /// [`deliver`](Self::deliver), with `kind` in front of the message: how
    /// a party that answers several kinds of request is told which this is
    /// (6.2).
    pub(crate) fn deliver_as<S: Read + Write>(
        &self,
        channel: &mut Channel<S>,
        dealing: &Dealing,
        share: &Share,
        kind: &[u8],
    ) -> Result<Acceptance> {
        self.fits(dealing)?;
        dealing.check(share)?;
        let party = share.party();
        let key = self.member(party).expect("the dealing has the group's n");
        if channel.peer() != Some(key) {
            return Err(Error::InvalidInput(
                "the channel is not to the party whose share this is",
            ));
        }

        let mut message = zeroize::Zeroizing::new(kind.to_vec());
        message.extend_from_slice(&offer(&self.id(), share, dealing));
        channel.send(&message)?;
        let answer = channel.receive()?.ok_or(Error::InvalidInput(
            "the channel ended before the party answered",
        ))?;
        let signature = match answer.split_first() {
            Some((0, signature)) => signature,
            Some((1, [])) => return Err(refused("it could not read the delivery")),
            Some((2, [])) => return Err(refused("the sender is not its dealer")),
            Some((3, [])) => return Err(refused("the group is not its own")),
            Some((4, [])) => return Err(refused("the share is not its own or does not check")),
            Some((6, [])) => return Err(refused("it could not keep the share")),
            Some((7, [])) => return Err(refused("it does not answer this sender")),
            _ => return Err(refused("for a reason this version does not know")),
        };
        let acceptance = Acceptance {
            party,
            signature: signature.to_vec(),
        };
        self.verify(dealing, &acceptance)?;
        Ok(acceptance)
    }

    /// Takes this party's share from its dealer over `channel`, checks it,
    /// and answers with a signed acceptance. Returns the dealing and the
    /// share, which are the party's to keep.
    ///
    /// `identity` is this party's own, and must be in the group. `dealer`
    /// is the identity key the party expects of its dealer; the other side
    /// of the channel must have proved it.
    pub fn receive<S: Read + Write>(
        &self,
        channel: &mut Channel<S>,
        identity: &Identity,
        dealer: &[u8],
    ) -> Result<(Dealing, Share)> {
        let party = self
            .party(identity.public_key())
            .ok_or(Error::InvalidInput(
                "this identity is not a member of the group",
            ))?;
        let message = channel.receive()?.ok_or(Error::InvalidInput(
            "the channel ended before a share arrived",
        ))?;
        match self.consider(&message, channel.peer(), dealer, party) {
            Ok((dealing, share)) => {
                let signature = self.accept(identity, &dealing, party)?;
                channel.send(&[&[0][..], &signature].concat())?;
                Ok((dealing, share))
            }
            Err((status, error)) => {
                channel.send(&[status])?;
                Err(error)
            }
        }
    }

    /// Party `party`'s signature that it accepts `dealing` (5.3, step 4).
    pub(crate) fn accept(
        &self,
        identity: &Identity,
        dealing: &Dealing,
        party: u8,
    ) -> Result<Vec<u8>> {
        identity.sign(&[ACCEPT_LABEL, &self.id()[..], &dealing.id(), &[party]].concat())
    }

    /// The party's checks of 5.3, in order. On failure, the status to
    /// answer with and the error for the party's own caller.
    pub(crate) fn consider(
        &self,
        message: &[u8],
        sender: Option<&[u8]>,
        dealer: &[u8],
        party: u8,
    ) -> core::result::Result<(Dealing, Share), (u8, Error)> {
        let malformed = (1, Error::InvalidInput("malformed delivery"));
        let Some((&VERSION, rest)) = message.split_first() else {
            return Err(malformed);
        };
        let Some((group, rest)) = rest.split_first_chunk::<ID_LEN>() else {
            return Err(malformed);
        };
        let Some((share, dealing)) = rest.split_first_chunk::<SHARE_LEN>() else {
            return Err(malformed);
        };
        let (Ok(share), Ok(dealing)) = (Share::from_bytes(share), Dealing::from_bytes(dealing))
        else {
            return Err(malformed);
        };

        if sender != Some(dealer) {
            let error = Error::InvalidInput("the sender is not this party's dealer");
            return Err((2, error));
        }
        if *group != self.id() {
            let error = Error::InvalidInput("the delivery is for another group");
            return Err((3, error));
        }
        self.fits(&dealing).map_err(|error| (3, error))?;
        let rejected = Error::ShareRejected {
            party: share.party(),
        };
        if share.party() != party || dealing.check(&share).is_err() {
            return Err((4, rejected));
        }
        Ok((dealing, share))
    }

    /// Checks that every party of the group has accepted `dealing`.
    ///
    /// Fails with [`Error::QuorumUnavailable`] if a party's acceptance is
    /// missing or does not verify.
    pub fn accepted(&self, dealing: &Dealing, acceptances: &[Acceptance]) -> Result<()> {
        self.fits(dealing)?;
        let have = (1..=self.parties())
            .filter(|party| {
                acceptances
                    .iter()
                    .filter(|acceptance| acceptance.party == *party)
                    .any(|acceptance| self.verify(dealing, acceptance).is_ok())
            })
            .count() as u8;
        if have < self.parties() {
            return Err(Error::QuorumUnavailable {
                have,
                need: self.parties(),
            });
        }
        Ok(())
    }

    pub(crate) fn fits(&self, dealing: &Dealing) -> Result<()> {
        if dealing.threshold() != self.threshold || dealing.parties() != self.parties() {
            return Err(Error::InvalidInput(
                "the dealing's threshold and parties are not the group's",
            ));
        }
        Ok(())
    }

    fn verify(&self, dealing: &Dealing, acceptance: &Acceptance) -> Result<()> {
        let key = self
            .member(acceptance.party)
            .ok_or(Error::VerificationFailed)?;
        channel::verify(
            key,
            &[ACCEPT_LABEL, &self.id(), &dealing.id(), &[acceptance.party]],
            &acceptance.signature,
        )
    }
}

impl fmt::Debug for Group {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Group")
            .field("threshold", &self.threshold)
            .field("parties", &self.parties())
            .finish_non_exhaustive()
    }
}

fn refused(reason: &'static str) -> Error {
    Error::Refused { reason }
}

/// The dealer's message to a party (5.3).
fn offer(group: &[u8; ID_LEN], share: &Share, dealing: &Dealing) -> zeroize::Zeroizing<Vec<u8>> {
    let mut out = zeroize::Zeroizing::new(vec![VERSION]);
    out.extend_from_slice(group);
    out.extend_from_slice(share.to_bytes().as_slice());
    out.extend_from_slice(&dealing.to_bytes());
    out
}

/// A party's signed statement that it holds a share that checks against a
/// dealing. Not secret.
#[derive(Clone, PartialEq, Eq)]
pub struct Acceptance {
    party: u8,
    signature: Vec<u8>,
}

impl Acceptance {
    /// The party that accepted.
    pub fn party(&self) -> u8 {
        self.party
    }

    /// The acceptance's encoding, [`ACCEPTANCE_LEN`] bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        [&[VERSION, self.party][..], &self.signature].concat()
    }

    /// Reads an acceptance from its encoding. Whether it is genuine is for
    /// [`Group::accepted`] to say.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        match bytes {
            [VERSION, party, signature @ ..] if signature.len() == SIGNATURE_LEN => {
                Ok(Acceptance {
                    party: *party,
                    signature: signature.to_vec(),
                })
            }
            _ => Err(Error::InvalidInput("malformed acceptance")),
        }
    }
}

impl fmt::Debug for Acceptance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Acceptance(party {})", self.party)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::testing::{identity, pair};
    use crate::sharing::deal;

    const SECRET: [u8; 32] = [0x42; 32];

    struct Setup {
        group: Group,
        dealer: Identity,
        parties: Vec<Identity>,
    }

    fn setup(threshold: u8, parties: usize) -> Setup {
        let parties: Vec<Identity> = (0..parties).map(|_| identity()).collect();
        let keys: Vec<&[u8]> = parties.iter().map(Identity::public_key).collect();
        Setup {
            group: Group::new(threshold, &keys).unwrap(),
            dealer: identity(),
            parties,
        }
    }

    type Received = Result<(Dealing, Share)>;

    impl Setup {
        fn deal(&self) -> (Dealing, Vec<Share>) {
            deal(&SECRET, self.group.threshold(), self.group.parties(), b"").unwrap()
        }

        fn party(&self, number: u8) -> &Identity {
            &self.parties[usize::from(number) - 1]
        }

        /// The dealer gives `share` to its party. Both sides' results.
        fn deliver(&self, dealing: &Dealing, share: &Share) -> (Result<Acceptance>, Received) {
            let party = self.party(share.party());
            let (mut near, mut far) = pair(Some(&self.dealer), party);
            std::thread::scope(|scope| {
                let receiving = scope.spawn(|| {
                    self.group
                        .receive(&mut far, party, self.dealer.public_key())
                });
                let acceptance = self.group.deliver(&mut near, dealing, share);
                drop(near);
                (acceptance, receiving.join().unwrap())
            })
        }

        /// `sender` sends `message` to party `to`. The party's answer and
        /// its own result.
        fn send(&self, sender: Option<&Identity>, to: u8, message: &[u8]) -> (Vec<u8>, Received) {
            let party = self.party(to);
            let (mut near, mut far) = pair(sender, party);
            std::thread::scope(|scope| {
                let receiving = scope.spawn(|| {
                    self.group
                        .receive(&mut far, party, self.dealer.public_key())
                });
                near.send(message).unwrap();
                let answer = near.receive().unwrap().unwrap().to_vec();
                (answer, receiving.join().unwrap())
            })
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn matches_the_specification_vector() {
        let keys = [1u8, 2, 3].map(|byte| [byte; IDENTITY_KEY_LEN]);
        let group = Group::new(2, &keys).unwrap();
        assert_eq!(
            hex(&group.id()),
            "1a81f20862aef44a5d93be2404eaeb8d3e3ed49f463bcc3a96dc17649a610a6d\
             ebf00ffed4f034f42bdc705bf43892d2c4b44fbc587a30b81db2628a655f2364"
        );
    }

    #[test]
    fn a_group_knows_its_parties() {
        let keys = [1u8, 2, 3].map(|byte| [byte; IDENTITY_KEY_LEN]);
        let group = Group::new(2, &keys).unwrap();
        assert_eq!((group.threshold(), group.parties()), (2, 3));
        assert_eq!(group.member(1), Some(&keys[0][..]));
        assert_eq!(group.member(3), Some(&keys[2][..]));
        assert_eq!(group.member(0), None);
        assert_eq!(group.member(4), None);
        assert_eq!(group.party(&keys[1]), Some(2));
        assert_eq!(group.party(&[9; IDENTITY_KEY_LEN]), None);

        let bytes = group.to_bytes();
        assert_eq!(bytes.len(), 3 + 3 * IDENTITY_KEY_LEN);
        assert_eq!(Group::from_bytes(&bytes).unwrap(), group);

        // Everything in the group is in its id.
        let reordered = Group::new(2, &[keys[1], keys[0], keys[2]]).unwrap();
        let stricter = Group::new(3, &keys).unwrap();
        assert_ne!(reordered.id(), group.id());
        assert_ne!(stricter.id(), group.id());
    }

    #[test]
    fn a_malformed_group_is_refused() {
        let keys = [1u8, 2, 3].map(|byte| [byte; IDENTITY_KEY_LEN]);
        assert!(Group::new(1, &keys).is_err());
        assert!(Group::new(4, &keys).is_err());
        assert!(Group::new(2, &keys[..1]).is_err());
        assert!(Group::new(2, &[keys[0], keys[1], keys[0]]).is_err());
        assert!(Group::new(2, &[&keys[0][..], &keys[1][1..]]).is_err());
        let many: Vec<[u8; IDENTITY_KEY_LEN]> = (0..=255u8)
            .map(|byte| {
                let mut key = [0; IDENTITY_KEY_LEN];
                key[0] = byte;
                key
            })
            .collect();
        assert!(Group::new(2, &many).is_err());
        assert!(Group::new(2, &many[..255]).is_ok());

        let good = Group::new(2, &keys).unwrap().to_bytes();
        let change = |index: usize, value: u8| {
            let mut bytes = good.clone();
            bytes[index] = value;
            bytes
        };
        for bad in [
            &[][..],
            &good[..2],
            &good[..good.len() - 1],
            &[&good[..], &[0]].concat(),
            &change(0, 2),
            &change(1, 1),
            &change(1, 4),
            &change(2, 2),
            &change(2, 4),
        ] {
            assert!(Group::from_bytes(bad).is_err());
        }
    }

    #[test]
    fn shares_are_delivered_and_accepted() {
        let setup = setup(2, 3);
        let (dealing, shares) = setup.deal();

        let mut acceptances = Vec::new();
        let mut received = Vec::new();
        for share in &shares {
            let (acceptance, theirs) = setup.deliver(&dealing, share);
            let (their_dealing, their_share) = theirs.unwrap();
            assert_eq!(their_dealing, dealing);
            assert_eq!(their_share.to_bytes(), share.to_bytes());
            acceptances.push(acceptance.unwrap());
            received.push(their_share);
        }
        assert_eq!(acceptances[2].party(), 3);
        setup.group.accepted(&dealing, &acceptances).unwrap();
        assert_eq!(*dealing.combine(&received[1..]).unwrap(), SECRET);

        // Acceptances can be kept as bytes, in any order, with spares.
        let mut kept: Vec<Acceptance> = acceptances
            .iter()
            .rev()
            .map(|acceptance| {
                let bytes = acceptance.to_bytes();
                assert_eq!(bytes.len(), ACCEPTANCE_LEN);
                Acceptance::from_bytes(&bytes).unwrap()
            })
            .collect();
        kept.push(acceptances[0].clone());
        setup.group.accepted(&dealing, &kept).unwrap();
    }

    #[test]
    fn a_dealing_needs_every_party_to_accept_it() {
        let setup = setup(2, 3);
        let (dealing, shares) = setup.deal();
        let accept = |dealing: &Dealing, shares: &[Share]| -> Vec<Acceptance> {
            shares
                .iter()
                .map(|share| setup.deliver(dealing, share).0.unwrap())
                .collect()
        };
        let acceptances = accept(&dealing, &shares);
        let missing = |acceptances: &[Acceptance]| {
            matches!(
                setup.group.accepted(&dealing, acceptances),
                Err(Error::QuorumUnavailable { have: 2, need: 3 })
            )
        };

        // One short.
        assert!(missing(&acceptances[..2]));
        // The same party twice does not make up for another.
        let twice = [&acceptances[..2], &acceptances[..1]].concat();
        assert!(missing(&twice));
        // An acceptance of another dealing.
        let (other, other_shares) = setup.deal();
        let others = accept(&other, &other_shares);
        let mixed = [&acceptances[..2], &others[2..]].concat();
        assert!(missing(&mixed));
        // An acceptance relabelled as another party's.
        let mut relabelled = acceptances[1].to_bytes();
        relabelled[1] = 3;
        let relabelled = Acceptance::from_bytes(&relabelled).unwrap();
        let forged = [&acceptances[..2], &[relabelled]].concat();
        assert!(missing(&forged));
        // A changed signature.
        let mut changed = acceptances[2].to_bytes();
        *changed.last_mut().unwrap() ^= 1;
        let changed = Acceptance::from_bytes(&changed).unwrap();
        assert!(missing(&[&acceptances[..2], &[changed]].concat()));

        // The same parties as another group are another group.
        let keys: Vec<&[u8]> = setup.parties.iter().map(Identity::public_key).collect();
        let stricter = Group::new(3, &keys).unwrap();
        assert!(stricter.accepted(&dealing, &acceptances).is_err());
        let (strict_dealing, _) = deal(&SECRET, 3, 3, b"").unwrap();
        assert!(matches!(
            stricter.accepted(&strict_dealing, &acceptances),
            Err(Error::QuorumUnavailable { have: 0, need: 3 })
        ));

        assert!(Acceptance::from_bytes(&acceptances[0].to_bytes()[1..]).is_err());
        assert!(Acceptance::from_bytes(&[]).is_err());
    }

    #[test]
    fn a_party_takes_shares_only_from_its_dealer() {
        let setup = setup(2, 3);
        let (dealing, shares) = setup.deal();
        let message = offer(&setup.group.id(), &shares[0], &dealing);

        // From nobody in particular, and from somebody else.
        for sender in [None, Some(&identity())] {
            let (answer, received) = setup.send(sender, 1, &message);
            assert_eq!(answer, [2]);
            assert!(received.is_err());
        }
        // From its dealer.
        let (answer, received) = setup.send(Some(&setup.dealer), 1, &message);
        assert_eq!((answer[0], answer.len()), (0, 1 + SIGNATURE_LEN));
        assert!(received.is_ok());

        // And the refusal reaches whoever tried.
        let stranger = Setup {
            group: setup.group.clone(),
            dealer: identity(),
            parties: Vec::new(),
        };
        let party = setup.party(2);
        let (mut near, mut far) = pair(Some(&stranger.dealer), party);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let received = setup
                    .group
                    .receive(&mut far, party, setup.dealer.public_key());
                assert!(received.is_err());
            });
            let refused = stranger.group.deliver(&mut near, &dealing, &shares[1]);
            assert!(matches!(refused, Err(Error::Refused { .. })));
        });
    }

    #[test]
    fn a_party_refuses_what_is_not_its_own() {
        let setup = setup(2, 3);
        let (dealing, shares) = setup.deal();
        let id = setup.group.id();
        let dealer = Some(&setup.dealer);
        let refused = |message: &[u8], status: u8| {
            let (answer, received) = setup.send(dealer, 1, message);
            assert_eq!(answer, [status]);
            assert!(received.is_err());
        };

        // Could not be read.
        let good = offer(&id, &shares[0], &dealing);
        let mut another_version = good.to_vec();
        another_version[0] = 2;
        for bad in [
            &[][..],
            &another_version,
            &good[..1 + ID_LEN + SHARE_LEN],
            &good[..good.len() - 1],
        ] {
            refused(bad, 1);
        }
        // Another group.
        refused(&offer(&[0; ID_LEN], &shares[0], &dealing), 3);
        // A dealing that needs a different number of shares.
        let (stricter, strict_shares) = deal(&SECRET, 3, 3, b"").unwrap();
        refused(&offer(&id, &strict_shares[0], &stricter), 3);
        // Another party's share.
        refused(&offer(&id, &shares[1], &dealing), 4);
        // A share of another dealing.
        let (_, other_shares) = setup.deal();
        refused(&offer(&id, &other_shares[0], &dealing), 4);
    }

    #[test]
    fn the_dealer_sends_a_share_only_to_its_party() {
        let setup = setup(2, 3);
        let (dealing, shares) = setup.deal();

        // A channel to party 2 does not get party 1's share.
        let (mut near, mut far) = pair(Some(&setup.dealer), setup.party(2));
        assert!(matches!(
            setup.group.deliver(&mut near, &dealing, &shares[0]),
            Err(Error::InvalidInput(_))
        ));
        // Nor does anything go out for a dealing that is not the group's,
        // or a share that does not belong to the dealing.
        let (stricter, strict_shares) = deal(&SECRET, 3, 3, b"").unwrap();
        assert!(
            setup
                .group
                .deliver(&mut near, &stricter, &strict_shares[1])
                .is_err()
        );
        let (_, other_shares) = setup.deal();
        assert!(matches!(
            setup.group.deliver(&mut near, &dealing, &other_shares[1]),
            Err(Error::ShareRejected { party: 2 })
        ));
        drop(near);
        assert!(far.receive().unwrap().is_none());
    }

    #[test]
    fn an_acceptance_the_party_did_not_sign_is_caught() {
        let setup = setup(2, 3);
        let (dealing, shares) = setup.deal();
        for answer in [vec![0; 1 + SIGNATURE_LEN], vec![0, 1, 2], vec![9]] {
            let (mut near, mut far) = pair(Some(&setup.dealer), setup.party(1));
            far.send(&answer).unwrap();
            assert!(
                setup
                    .group
                    .deliver(&mut near, &dealing, &shares[0])
                    .is_err()
            );
        }
        // A party that hangs up.
        let (mut near, far) = pair(Some(&setup.dealer), setup.party(1));
        drop(far);
        assert!(
            setup
                .group
                .deliver(&mut near, &dealing, &shares[0])
                .is_err()
        );
    }

    #[test]
    fn only_a_member_receives() {
        let setup = setup(2, 3);
        let outsider = identity();
        let (_, mut far) = pair(Some(&setup.dealer), &outsider);
        assert!(matches!(
            setup
                .group
                .receive(&mut far, &outsider, setup.dealer.public_key()),
            Err(Error::InvalidInput(_))
        ));
    }
}
