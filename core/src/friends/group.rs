//! The MLS groups of one device (friends.md, "Groups"): RFC 9420 through
//! OpenMLS, suite 0x0003, with each device's DSK as its signature key.
//!
//! OpenMLS checks the protocol; what it cannot know is checked here, on every
//! path a leaf can come in by: that the device behind it is one the caller
//! accepts ([`Trust`]), and that only the group's owner commits.

use std::cell::RefCell;
use std::collections::HashMap;

use ed25519_dalek::SigningKey;
use openmls::prelude::tls_codec::{DeserializeBytes, Serialize};
use openmls::prelude::{
    BasicCredential, Ciphersuite, ContentType, CredentialWithKey, GroupId, KeyPackage, KeyPackageIn, LeafNode,
    MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn, OpenMlsProvider,
    PURE_CIPHERTEXT_WIRE_FORMAT_POLICY, ProcessedMessageContent, ProtocolMessage, ProtocolVersion,
    SenderRatchetConfiguration, SignatureScheme, StagedWelcome,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use zeroize::Zeroizing;

use super::social::GroupPayload;
use crate::{Error, Result};

const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
/// Messages are padded to steps of this many bytes.
const PADDING: usize = 256;
/// Messages sent just before a commit still open.
const PAST_EPOCHS: usize = 5;
const OUT_OF_ORDER: u32 = 100;
const FORWARD: u32 = 20_000;
/// The largest key package taken.
pub const MAX_KEY_PACKAGE: usize = 4 * 1024;
/// The largest commit or message taken.
pub const MAX_MESSAGE: usize = 256 * 1024;
/// The largest welcome taken.
pub const MAX_WELCOME: usize = 512 * 1024;
/// The largest saved state read.
const MAX_STATE: usize = 256 << 20;

/// This device, as a member.
pub struct Me<'a> {
    /// Its account.
    pub account_id: [u8; 16],
    /// Its id.
    pub device_id: [u8; 16],
    /// Its DSK, which signs what it sends.
    pub dsk: &'a SigningKey,
}

/// A device in a group, as its leaf says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Member {
    /// Its account.
    pub account_id: [u8; 16],
    /// Its id.
    pub device_id: [u8; 16],
    /// Its signature key, which must be its DSK.
    pub dsk: [u8; 32],
}

/// Whether a device may be in a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// It is the device it says.
    Yes,
    /// Its account's chain has to be fetched before it can be told.
    LookUp,
    /// It is not.
    No,
}

/// A commit to send, staged here until the server took it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    /// The epoch it ends.
    pub epoch: u64,
    /// The commit.
    pub commit: Vec<u8>,
    /// The welcome for the devices it adds; empty when it adds none.
    pub welcome: Vec<u8>,
}

/// What a received message or commit did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    /// A message from a member.
    Message {
        /// Who sent it.
        from: Member,
        /// What it says.
        payload: Box<GroupPayload>,
    },
    /// A commit was applied, or a welcome joined; the group is at its next
    /// epoch.
    Committed {
        /// The devices the commit added; empty for a welcome.
        added: Vec<Member>,
    },
    /// This device was taken out; the group is forgotten.
    Out,
    /// Nothing to do: this device's own, repeated, or from an epoch gone by.
    Old,
    /// From an epoch this device has not reached.
    Behind,
    /// This device needs this account's chain first; nothing changed.
    LookUp([u8; 16]),
}

fn failed<E>(_: E) -> Error {
    Error::Malformed("group state")
}

fn signer(me: &Me<'_>) -> SignatureKeyPair {
    SignatureKeyPair::from_raw(
        SignatureScheme::ED25519,
        me.dsk.to_bytes().to_vec(),
        me.dsk.verifying_key().to_bytes().to_vec(),
    )
}

fn credential(me: &Me<'_>) -> CredentialWithKey {
    CredentialWithKey {
        credential: BasicCredential::new([me.account_id, me.device_id].concat()).into(),
        signature_key: me.dsk.verifying_key().to_bytes().to_vec().into(),
    }
}

fn member(credential: &openmls::prelude::Credential, key: &[u8]) -> Result<Member> {
    let basic = BasicCredential::try_from(credential.clone()).map_err(|_| Error::Malformed("credential type"))?;
    let id = basic.identity();
    if id.len() != 32 {
        return Err(Error::Malformed("credential identity"));
    }
    Ok(Member {
        account_id: id[..16].try_into().expect("16 bytes"),
        device_id: id[16..].try_into().expect("16 bytes"),
        dsk: key.try_into().map_err(|_| Error::Malformed("signature key"))?,
    })
}

fn leaf_member(leaf: &LeafNode) -> Result<Member> {
    member(leaf.credential(), leaf.signature_key().as_slice())
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .padding_size(PADDING)
        .max_past_epochs(PAST_EPOCHS)
        .use_ratchet_tree_extension(true)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(OUT_OF_ORDER, FORWARD))
        .build()
}

fn private(message: &[u8], max: usize) -> Result<ProtocolMessage> {
    if message.len() > max {
        return Err(Error::Malformed("group message size"));
    }
    let m = MlsMessageIn::tls_deserialize_exact_bytes(message).map_err(|_| Error::Malformed("group message"))?;
    match m.extract() {
        MlsMessageBodyIn::PrivateMessage(p) => Ok(p.into()),
        _ => Err(Error::Malformed("not a private message")),
    }
}

/// Every group this device is in, with its key packages. It holds secrets:
/// what [`Groups::save`] gives must be sealed before it is kept.
#[derive(Default)]
pub struct Groups {
    provider: OpenMlsRustCrypto,
    /// What a group last read as. Reading one decodes all of it, and who is in
    /// it is asked far more often than it changes: whatever may change a group
    /// forgets this when it is done.
    seen: RefCell<HashMap<[u8; 16], Seen>>,
}

/// A group's epoch and devices.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    epoch: u64,
    members: Vec<Member>,
}

impl std::fmt::Debug for Groups {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Groups").finish_non_exhaustive()
    }
}

type Map = HashMap<Vec<u8>, Vec<u8>>;

impl Groups {
    /// No groups.
    pub fn new() -> Groups {
        Groups::default()
    }

    fn copy(&self) -> Map {
        self.provider
            .storage()
            .values
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn restore(&self, map: Map) {
        *self
            .provider
            .storage()
            .values
            .write()
            .unwrap_or_else(|e| e.into_inner()) = map;
        self.changed(());
    }

    /// Everything, to seal and keep.
    pub fn save(&self) -> Zeroizing<Vec<u8>> {
        let values = self.provider.storage().values.read().unwrap_or_else(|e| e.into_inner());
        let size = values.iter().map(|(k, v)| 8 + k.len() + v.len()).sum();
        let mut out = Zeroizing::new(Vec::with_capacity(size));
        for (k, v) in values.iter() {
            for part in [k, v] {
                out.extend_from_slice(&(part.len() as u32).to_be_bytes());
                out.extend_from_slice(part);
            }
        }
        out
    }

    /// What [`Groups::save`] gave.
    pub fn load(b: &[u8]) -> Result<Groups> {
        if b.len() > MAX_STATE {
            return Err(Error::Malformed("saved groups size"));
        }
        fn part<'a>(b: &mut &'a [u8]) -> Result<&'a [u8]> {
            let bad = Error::Malformed("saved groups");
            let (len, rest) = b.split_first_chunk::<4>().ok_or(bad.clone())?;
            let len = u32::from_be_bytes(*len) as usize;
            if len > rest.len() {
                return Err(bad);
            }
            let (part, rest) = rest.split_at(len);
            *b = rest;
            Ok(part)
        }
        let mut rest = b;
        let mut map = Map::new();
        while !rest.is_empty() {
            let k = part(&mut rest)?.to_vec();
            map.insert(k, part(&mut rest)?.to_vec());
        }
        let g = Groups::new();
        g.restore(map);
        Ok(g)
    }

    fn group(&self, id: &[u8; 16]) -> Result<MlsGroup> {
        self.find(id)?.ok_or(Error::Malformed("no such group"))
    }

    fn find(&self, id: &[u8; 16]) -> Result<Option<MlsGroup>> {
        MlsGroup::load(self.provider.storage(), &GroupId::from_slice(id)).map_err(failed)
    }

    /// Reads the group's epoch and devices from its state.
    fn look(&self, id: &[u8; 16]) -> Result<Seen> {
        let group = self.group(id)?;
        Ok(Seen {
            epoch: group.epoch().as_u64(),
            members: group
                .members()
                .map(|m| member(&m.credential, &m.signature_key))
                .collect::<Result<_>>()?,
        })
    }

    /// The same, from the last time it was read while nothing changed since.
    fn seen(&self, id: &[u8; 16]) -> Result<Seen> {
        let kept = self.seen.borrow().get(id).cloned();
        if let Some(kept) = kept {
            debug_assert_eq!(
                self.look(id).as_ref(),
                Ok(&kept),
                "a change did not forget what was seen"
            );
            return Ok(kept);
        }
        let seen = self.look(id)?;
        self.seen.borrow_mut().insert(*id, seen.clone());
        Ok(seen)
    }

    /// A group may have changed: what was read of it before no longer counts.
    fn changed<T>(&self, done: T) -> T {
        self.seen.borrow_mut().clear();
        done
    }

    /// Whether this device holds the group.
    pub fn has(&self, id: &[u8; 16]) -> bool {
        self.seen.borrow().contains_key(id) || matches!(self.find(id), Ok(Some(_)))
    }

    /// The group's epoch here.
    pub fn epoch(&self, id: &[u8; 16]) -> Option<u64> {
        self.seen(id).ok().map(|s| s.epoch)
    }

    /// The group's devices.
    pub fn members(&self, id: &[u8; 16]) -> Result<Vec<Member>> {
        self.seen(id).map(|s| s.members)
    }

    /// Whether a commit of this device waits for the server's answer.
    pub fn committing(&self, id: &[u8; 16]) -> bool {
        self.find(id)
            .is_ok_and(|g| g.is_some_and(|g| g.pending_commit().is_some()))
    }

    /// A new key package for others to add this device with.
    pub fn key_package(&self, me: &Me<'_>, last_resort: bool) -> Result<Vec<u8>> {
        let mut b = KeyPackage::builder();
        if last_resort {
            b = b.mark_as_last_resort();
        }
        let kp = b
            .build(SUITE, &self.provider, &signer(me), credential(me))
            .map_err(failed)?;
        kp.key_package().tls_serialize_detached().map_err(failed)
    }

    /// Starts a group with only this device in it.
    pub fn create(&self, me: &Me<'_>, id: &[u8; 16]) -> Result<()> {
        if self.has(id) {
            return Ok(());
        }
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(SUITE)
            .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .padding_size(PADDING)
            .max_past_epochs(PAST_EPOCHS)
            .use_ratchet_tree_extension(true)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(OUT_OF_ORDER, FORWARD))
            .build();
        MlsGroup::new_with_group_id(
            &self.provider,
            &signer(me),
            &config,
            GroupId::from_slice(id),
            credential(me),
        )
        .map_err(failed)?;
        self.changed(Ok(()))
    }

    /// Reads a claimed key package and checks it is one of `device`'s.
    fn read_key_package(&self, b: &[u8], device: &Member) -> Result<KeyPackage> {
        if b.len() > MAX_KEY_PACKAGE {
            return Err(Error::Malformed("key package size"));
        }
        let kp = KeyPackageIn::tls_deserialize_exact_bytes(b)
            .map_err(|_| Error::Malformed("key package"))?
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|_| Error::BadSignature("key package"))?;
        if kp.ciphersuite() != SUITE {
            return Err(Error::Malformed("key package suite"));
        }
        if leaf_member(kp.leaf_node())? != *device {
            return Err(Error::BadSignature("a key package of another device"));
        }
        Ok(kp)
    }

    /// Whether a claimed key package can add `device`.
    pub fn check_key_package(&self, b: &[u8], device: &Member) -> bool {
        self.read_key_package(b, device).is_ok()
    }

    /// Stages a commit that adds these devices, each with a key package it
    /// published, takes out others, and renews this device's own keys. It
    /// takes effect with [`Groups::committed`].
    pub fn commit(&self, me: &Me<'_>, id: &[u8; 16], add: &[(Member, Vec<u8>)], remove: &[[u8; 16]]) -> Result<Commit> {
        let mut group = self.group(id)?;
        if group.pending_commit().is_some() {
            return Err(Error::Conflict("a commit is already waiting"));
        }
        let adds = add
            .iter()
            .map(|(m, kp)| self.read_key_package(kp, m))
            .collect::<Result<Vec<_>>>()?;
        let mut leaves = Vec::new();
        for m in group.members() {
            let who = member(&m.credential, &m.signature_key)?;
            if remove.contains(&who.device_id) && who.device_id != me.device_id {
                leaves.push(m.index);
            }
        }
        let epoch = group.epoch().as_u64();
        let bundle = group
            .commit_builder()
            .propose_removals(leaves)
            .propose_adds(adds)
            .force_self_update(true)
            .load_psks(self.provider.storage())
            .map_err(failed)?
            .build(self.provider.rand(), self.provider.crypto(), &signer(me), |_| true)
            .map_err(failed)?
            .stage_commit(&self.provider)
            .map_err(failed)?;
        let (commit, welcome, _) = bundle.into_messages();
        Ok(Commit {
            epoch,
            commit: commit.to_bytes().map_err(failed)?,
            welcome: match welcome {
                Some(w) => w.to_bytes().map_err(failed)?,
                None => Vec::new(),
            },
        })
    }

    /// The server took this device's commit: moves to the next epoch.
    pub fn committed(&self, id: &[u8; 16]) -> Result<()> {
        let done = self.group(id)?.merge_pending_commit(&self.provider).map_err(failed);
        self.changed(done)
    }

    /// The server took another commit for the epoch: drops this device's.
    pub fn refused(&self, id: &[u8; 16]) -> Result<()> {
        self.group(id)?
            .clear_pending_commit(self.provider.storage())
            .map_err(failed)
    }

    /// Joins the group a welcome is for, if it is the group and epoch the
    /// server says, `trust` accepts every device in it, and its sender is of
    /// `owner`. A copy of the group this device held is replaced.
    pub fn join(
        &self,
        id: &[u8; 16],
        owner: &[u8; 16],
        welcome: &[u8],
        trust: &dyn Fn(&Member) -> Trust,
    ) -> Result<Received> {
        if welcome.len() > MAX_WELCOME {
            return Err(Error::Malformed("welcome size"));
        }
        let m = MlsMessageIn::tls_deserialize_exact_bytes(welcome).map_err(|_| Error::Malformed("welcome"))?;
        let MlsMessageBodyIn::Welcome(w) = m.extract() else {
            return Err(Error::Malformed("not a welcome"));
        };
        let before = self.copy();
        let done = (|| {
            let staged = StagedWelcome::build_from_welcome(&self.provider, &join_config(), w)
                .map_err(|_| Error::BadSignature("welcome does not open"))?
                .skip_lifetime_validation()
                .replace_old_group()
                .build()
                .map_err(|_| Error::BadSignature("welcome"))?;
            if staged.group_context().group_id().as_slice() != id {
                return Err(Error::BadSignature("a welcome to another group"));
            }
            let sender = leaf_member(staged.welcome_sender().map_err(failed)?)?;
            if sender.account_id != *owner {
                return Err(Error::BadSignature("a welcome from someone who is not the owner"));
            }
            for m in staged.members() {
                let who = member(&m.credential, &m.signature_key)?;
                match trust(&who) {
                    Trust::Yes => {}
                    Trust::LookUp => return Ok(Received::LookUp(who.account_id)),
                    Trust::No => return Err(Error::BadSignature("a device that is not its account's")),
                }
            }
            staged.into_group(&self.provider).map_err(failed)?;
            Ok(Received::Committed { added: Vec::new() })
        })();
        if !matches!(done, Ok(Received::Committed { .. })) {
            self.restore(before);
        }
        self.changed(done)
    }

    /// Encrypts a message to the group.
    pub fn send(&self, me: &Me<'_>, id: &[u8; 16], payload: &[u8]) -> Result<Vec<u8>> {
        self.group(id)?
            .create_message(&self.provider, &signer(me), payload)
            .map_err(failed)?
            .to_bytes()
            .map_err(failed)
    }

    /// Takes a message or commit of the group. Only `owner`'s devices may
    /// commit, and `trust` has to accept every device a commit adds.
    pub fn receive(
        &self,
        id: &[u8; 16],
        owner: &[u8; 16],
        message: &[u8],
        trust: &dyn Fn(&Member) -> Trust,
    ) -> Result<Received> {
        let m = private(message, MAX_MESSAGE)?;
        if m.group_id().as_slice() != id {
            return Err(Error::BadSignature("a message of another group"));
        }
        let mut group = self.group(id)?;
        let (epoch, at) = (m.epoch().as_u64(), group.epoch().as_u64());
        let commit = m.content_type() == ContentType::Commit;
        if epoch > at {
            return Ok(Received::Behind);
        }
        if epoch < at && (commit || at - epoch > PAST_EPOCHS as u64) {
            return Ok(Received::Old);
        }
        // Processing uses up the message's key; a commit that has to wait for
        // a chain is processed again, so everything is put back first.
        let before = commit.then(|| self.copy());
        let done = self.process(&mut group, owner, m, trust);
        if let Some(before) = before
            && !matches!(done, Ok(Received::Committed { .. } | Received::Out))
        {
            self.restore(before);
        }
        // A message leaves who is in the group as it was.
        if commit { self.changed(done) } else { done }
    }

    fn process(
        &self,
        group: &mut MlsGroup,
        owner: &[u8; 16],
        m: ProtocolMessage,
        trust: &dyn Fn(&Member) -> Trust,
    ) -> Result<Received> {
        use openmls::framing::errors::MessageDecryptionError;
        use openmls::prelude::{ProcessMessageError, Sender, ValidationError};
        let processed = match group.process_message(&self.provider, m) {
            Ok(p) => p,
            // A repeat, or one whose key this device no longer has.
            Err(ProcessMessageError::ValidationError(ValidationError::UnableToDecrypt(
                MessageDecryptionError::SecretTreeError(_),
            ))) => return Ok(Received::Old),
            Err(_) => return Err(Error::BadSignature("group message")),
        };
        // The credential the message was signed under, from the leaf of the
        // epoch it was sent in.
        let from = match processed.sender() {
            Sender::Member(_) => processed.credential().clone(),
            _ => return Err(Error::BadSignature("a message from outside the group")),
        };
        let from = BasicCredential::try_from(from).map_err(|_| Error::Malformed("credential type"))?;
        if from.identity().len() != 32 {
            return Err(Error::Malformed("credential identity"));
        }
        let from_account: [u8; 16] = from.identity()[..16].try_into().expect("16 bytes");
        let from_device: [u8; 16] = from.identity()[16..].try_into().expect("16 bytes");
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(a) => {
                let dsk = group
                    .members()
                    .filter_map(|m| member(&m.credential, &m.signature_key).ok())
                    .find(|m| m.account_id == from_account && m.device_id == from_device)
                    .map(|m| m.dsk);
                // Someone taken out since: what they sent before is dropped.
                let Some(dsk) = dsk else { return Ok(Received::Old) };
                Ok(Received::Message {
                    from: Member {
                        account_id: from_account,
                        device_id: from_device,
                        dsk,
                    },
                    payload: Box::new(GroupPayload::decode(&a.into_bytes())?),
                })
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                if from_account != *owner {
                    return Err(Error::BadSignature("a commit from someone who is not the owner"));
                }
                let mut leaves = Vec::new();
                for add in staged.add_proposals() {
                    leaves.push(leaf_member(add.add_proposal().key_package().leaf_node())?);
                }
                let added = leaves.clone();
                if let Some(leaf) = staged.update_path_leaf_node() {
                    let who = leaf_member(leaf)?;
                    if (who.account_id, who.device_id) != (from_account, from_device) {
                        return Err(Error::BadSignature("a commit that changes who sent it"));
                    }
                    leaves.push(who);
                }
                if staged.update_proposals().next().is_some() || staged.psk_proposals().next().is_some() {
                    return Err(Error::Malformed("a proposal groups do not use"));
                }
                for who in &leaves {
                    match trust(who) {
                        Trust::Yes => {}
                        Trust::LookUp => return Ok(Received::LookUp(who.account_id)),
                        Trust::No => return Err(Error::BadSignature("a device that is not its account's")),
                    }
                }
                if staged.self_removed() {
                    group.delete(self.provider.storage()).map_err(failed)?;
                    return Ok(Received::Out);
                }
                group.merge_staged_commit(&self.provider, *staged).map_err(failed)?;
                Ok(Received::Committed { added })
            }
            ProcessedMessageContent::OwnPrivateMessage | ProcessedMessageContent::OwnPendingCommit => Ok(Received::Old),
            _ => Err(Error::Malformed("a message groups do not use")),
        }
    }

    /// Drops the group's state.
    pub fn forget(&self, id: &[u8; 16]) -> Result<()> {
        if let Some(mut g) = self.find(id)? {
            let done = g.delete(self.provider.storage()).map_err(failed);
            return self.changed(done);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::friends::social::GroupBody;
    use crate::sig::signing_key;

    struct Dev {
        account: [u8; 16],
        id: [u8; 16],
        dsk: SigningKey,
        groups: Groups,
    }

    impl Dev {
        fn new(account: u8, id: u8) -> Dev {
            Dev {
                account: [account; 16],
                id: [id; 16],
                dsk: signing_key(&[id; 32]),
                groups: Groups::new(),
            }
        }
        fn me(&self) -> Me<'_> {
            Me {
                account_id: self.account,
                device_id: self.id,
                dsk: &self.dsk,
            }
        }
        fn member(&self) -> Member {
            Member {
                account_id: self.account,
                device_id: self.id,
                dsk: self.dsk.verifying_key().to_bytes(),
            }
        }
        fn package(&self) -> (Member, Vec<u8>) {
            (self.member(), self.groups.key_package(&self.me(), false).unwrap())
        }
    }

    fn yes(_: &Member) -> Trust {
        Trust::Yes
    }

    fn chat(t: &str) -> Vec<u8> {
        GroupPayload {
            sent_ms: 5,
            body: GroupBody::Chat(t.into()),
        }
        .encode()
        .unwrap()
    }

    #[test]
    fn a_group_adds_talks_and_removes() {
        let (a, b, c) = (Dev::new(1, 11), Dev::new(2, 12), Dev::new(3, 13));
        let g = [9u8; 16];
        a.groups.create(&a.me(), &g).unwrap();
        let commit = a.groups.commit(&a.me(), &g, &[b.package(), c.package()], &[]).unwrap();
        assert_eq!(commit.epoch, 0);
        assert!(a.groups.committing(&g));
        a.groups.committed(&g).unwrap();

        // A device whose chain is not known yet is looked up, and the
        // welcome still opens afterwards.
        let wait = |m: &Member| {
            if m.account_id == [3; 16] {
                Trust::LookUp
            } else {
                Trust::Yes
            }
        };
        let r = b.groups.join(&g, &a.account, &commit.welcome, &wait).unwrap();
        assert_eq!(r, Received::LookUp([3; 16]));
        assert!(!b.groups.has(&g));
        assert!(b.groups.join(&g, &c.account, &commit.welcome, &yes).is_err());
        assert_eq!(
            b.groups.join(&g, &a.account, &commit.welcome, &yes).unwrap(),
            Received::Committed { added: vec![] }
        );
        assert_eq!(
            c.groups.join(&g, &a.account, &commit.welcome, &yes).unwrap(),
            Received::Committed { added: vec![] }
        );
        assert_eq!(b.groups.members(&g).unwrap().len(), 3);

        // Messages reach everyone once, also after saving and loading.
        let m = b.groups.send(&b.me(), &g, &chat("hello")).unwrap();
        let c_groups = Groups::load(&c.groups.save()).unwrap();
        for groups in [&a.groups, &c_groups] {
            let r = groups.receive(&g, &a.account, &m, &yes).unwrap();
            let Received::Message { from, payload } = r else {
                panic!("{r:?}")
            };
            assert_eq!(from, b.member());
            assert_eq!(payload.body, GroupBody::Chat("hello".into()));
            assert_eq!(groups.receive(&g, &a.account, &m, &yes).unwrap(), Received::Old);
        }
        assert_eq!(b.groups.receive(&g, &a.account, &m, &yes).unwrap(), Received::Old);

        // B cannot commit; the owner removes B, who forgets the group.
        let bad = b.groups.commit(&b.me(), &g, &[], &[c.id]).unwrap();
        assert!(c_groups.receive(&g, &a.account, &bad.commit, &yes).is_err());
        b.groups.refused(&g).unwrap();
        let out = a.groups.commit(&a.me(), &g, &[], &[b.id]).unwrap();
        a.groups.committed(&g).unwrap();
        let after = a.groups.send(&a.me(), &g, &chat("later")).unwrap();
        assert_eq!(
            c_groups.receive(&g, &a.account, &after, &yes).unwrap(),
            Received::Behind
        );
        assert_eq!(
            b.groups.receive(&g, &a.account, &out.commit, &yes).unwrap(),
            Received::Out
        );
        assert!(!b.groups.has(&g));
        assert_eq!(
            c_groups.receive(&g, &a.account, &out.commit, &yes).unwrap(),
            Received::Committed { added: vec![] }
        );
        assert_eq!(
            c_groups.receive(&g, &a.account, &out.commit, &yes).unwrap(),
            Received::Old
        );
        assert!(matches!(
            c_groups.receive(&g, &a.account, &after, &yes).unwrap(),
            Received::Message { .. }
        ));
        assert_eq!(c_groups.members(&g).unwrap().len(), 2);
    }

    #[test]
    fn a_commit_waits_for_a_chain_and_a_foreign_device_is_refused() {
        let (a, b, c) = (Dev::new(1, 21), Dev::new(2, 22), Dev::new(3, 23));
        let g = [8u8; 16];
        a.groups.create(&a.me(), &g).unwrap();
        let first = a.groups.commit(&a.me(), &g, &[b.package()], &[]).unwrap();
        a.groups.committed(&g).unwrap();
        b.groups.join(&g, &a.account, &first.welcome, &yes).unwrap();

        // Someone else's key package under a device's name is refused.
        let fake = (c.member(), b.groups.key_package(&b.me(), false).unwrap());
        assert!(a.groups.commit(&a.me(), &g, &[fake], &[]).is_err());

        let add = a.groups.commit(&a.me(), &g, &[c.package()], &[]).unwrap();
        let wait = |m: &Member| {
            if m.account_id == [3; 16] {
                Trust::LookUp
            } else {
                Trust::Yes
            }
        };
        assert_eq!(
            b.groups.receive(&g, &a.account, &add.commit, &wait).unwrap(),
            Received::LookUp([3; 16])
        );
        let no = |m: &Member| if m.account_id == [3; 16] { Trust::No } else { Trust::Yes };
        assert!(b.groups.receive(&g, &a.account, &add.commit, &no).is_err());
        assert_eq!(
            b.groups.receive(&g, &a.account, &add.commit, &yes).unwrap(),
            Received::Committed {
                added: vec![c.member()]
            }
        );

        // A lost commit is dropped and made again on the winner's epoch.
        a.groups.refused(&g).unwrap();
        assert!(!a.groups.committing(&g));
        assert_eq!(a.groups.epoch(&g), Some(1));
        assert_eq!(b.groups.epoch(&g), Some(2));
    }
}
