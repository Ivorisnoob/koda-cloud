//! The device chain, verified from genesis (chain.md).
//!
//! A device never trusts the server's view of the account: it verifies every
//! link itself, in order, under the rules of chain.md, and keeps the state the
//! links build: the devices, the AIK in force and the key epoch at every seq.
//! The rules only the server can check (a key used anywhere on the server, the
//! plan's device limit, who submitted a link) are checked here within this
//! chain instead.

use ed25519_dalek::VerifyingKey;

mod write;
pub use write::Entry;

use crate::data::ChainView;
use crate::pb::{self, Field, Msg};
use crate::primitives::{array32, ct_eq, hash_ctx};
use crate::sig::{self, contexts};
use crate::{Error, Result};

/// The largest `signed_payload`.
pub const MAX_PAYLOAD: usize = 8 * 1024;
/// Links at or past this seq may only be removals.
pub const MAX_LINKS: u64 = 10_000;
const MAX_LABEL: usize = 512;

const DEVICE_KEYS: &[Field] = &[
    Field::bytes(1, 16),
    Field::bytes(2, 32),
    Field::bytes(3, 32),
    Field::bytes(4, MAX_LABEL),
];
const DEVICE_ENTRY: &[Field] = &[Field::bytes(1, 1024), Field::bytes(2, 64)];
const GENESIS: &[Field] = &[Field::bytes(1, 32), Field::bytes(2, 2048)];
const ADD_DEVICE: &[Field] = &[Field::bytes(1, 2048)];
const REMOVE_DEVICE: &[Field] = &[
    Field::bytes(1, 16),
    Field::varint(2),
    Field::bytes(3, 32),
    Field::bytes(4, 64),
    Field::bytes(5, 64),
];
const ROTATE_EPOCH: &[Field] = &[Field::varint(1)];
const RENAME_DEVICE: &[Field] = &[Field::bytes(1, 16), Field::bytes(2, MAX_LABEL)];
const PAYLOAD: &[Field] = &[
    Field::uint32(1),
    Field::bytes(2, 16),
    Field::varint(3),
    Field::bytes(4, 32),
    Field::varint(5),
    Field::bytes(10, 4096),
    Field::bytes(11, 4096),
    Field::bytes(12, 256),
    Field::bytes(13, 32),
    Field::bytes(14, 1024),
];
const BODIES: [u32; 5] = [10, 11, 12, 13, 14];

fn conflict<T>(why: &'static str) -> Result<T> {
    Err(Error::Conflict(why))
}

/// A link's hash: `SHA-256("koda-cloud/v1/chain-link-hash" || 0x00 || signed_payload)`.
pub fn link_hash(payload: &[u8]) -> [u8; 32] {
    hash_ctx("koda-cloud/v1/chain-link-hash", &[payload])
}

/// What a device's DSK signs to bind it: `account_id || aik_public || device_keys`.
pub fn binding_message(account_id: &[u8; 16], aik: &[u8; 32], device_keys: &[u8]) -> Vec<u8> {
    [&account_id[..], aik, device_keys].concat()
}

/// A removal's hand-over statement: `account_id || seq || prev_hash || outgoing AIK || new AIK`.
pub fn handover_message(account_id: &[u8; 16], seq: u64, prev: &[u8; 32], old: &[u8; 32], new: &[u8; 32]) -> Vec<u8> {
    [&account_id[..], &seq.to_be_bytes(), prev, old, new].concat()
}

/// The hand-over and possession signatures inside a removal's payload, to
/// show the hand-over on its own (friends.md, "The card").
pub(crate) fn removal_signatures(payload: &[u8]) -> Result<([u8; 64], [u8; 64])> {
    let (m, body) = decode_payload(payload)?;
    if body != 12 {
        return Err(Error::Malformed("not a removal"));
    }
    let r = pb::decode(m.bytes(12), REMOVE_DEVICE)?;
    let take = |b: &[u8]| b.try_into().map_err(|_| Error::Malformed("signature size"));
    Ok((take(r.bytes(4))?, take(r.bytes(5))?))
}

/// A device as a link admitted it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// The device id.
    pub id: [u8; 16],
    /// Its DSK, checked.
    pub dsk: [u8; 32],
    /// Its DXK, checked.
    pub dxk: [u8; 32],
    /// The serialized `DeviceKeys`, exact bytes.
    pub device_keys: Vec<u8>,
    /// Its binding signature.
    pub device_signature: Vec<u8>,
}

/// What a link does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// Link 0: the first AIK and device.
    Genesis {
        /// The AIK.
        aik: [u8; 32],
        /// The first device.
        device: Device,
    },
    /// Adds a device.
    AddDevice {
        /// The device.
        device: Device,
    },
    /// Removes a device, moves to the next epoch and hands over to a new AIK.
    RemoveDevice {
        /// The device removed.
        device_id: [u8; 16],
        /// The epoch it moves to.
        new_epoch: u64,
        /// The AIK in force from the next link.
        new_aik: [u8; 32],
    },
    /// Moves to the next epoch.
    RotateEpoch {
        /// The new epoch.
        epoch: u64,
    },
    /// Gives a device a new sealed label.
    RenameDevice {
        /// The device.
        device_id: [u8; 16],
        /// Its label, sealed under an account key.
        sealed_label: Vec<u8>,
    },
}

/// A verified link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// Its seq.
    pub seq: u64,
    /// Its hash.
    pub hash: [u8; 32],
    /// When its writer made it.
    pub created_ms: i64,
    /// What it does.
    pub body: Body,
    /// The exact signed bytes.
    pub payload: Vec<u8>,
    /// The AIK's signature.
    pub signature: Vec<u8>,
}

/// A device of the account and its history in the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRecord {
    /// Its keys, as admitted.
    pub device: Device,
    /// The seq of the link that added it.
    pub added_seq: u64,
    /// The seq of the link that removed it, if any.
    pub removed_seq: Option<u64>,
    /// Its newest sealed label: from its entry, or its latest rename.
    pub sealed_label: Vec<u8>,
}

impl DeviceRecord {
    /// Whether the device is active in the chain as it stood after `seq`.
    pub fn active_at(&self, seq: u64) -> bool {
        self.added_seq <= seq && self.removed_seq.is_none_or(|r| r > seq)
    }
}

/// A chain verified from genesis, and the state its links build.
#[derive(Debug, Clone)]
pub struct Chain {
    account_id: [u8; 16],
    links: Vec<Link>,
    /// Every AIK and the first seq it signs: genesis from 0, each removal's
    /// new AIK from the seq after it.
    aiks: Vec<(u64, [u8; 32])>,
    /// Every epoch and the seq whose link moved to it.
    epochs: Vec<(u64, u64)>,
    devices: Vec<DeviceRecord>,
}

fn decode_payload(payload: &[u8]) -> Result<(Msg<'_>, u32)> {
    let m = pb::decode(payload, PAYLOAD)?;
    let bodies: Vec<u32> = BODIES.into_iter().filter(|&n| m.has(n)).collect();
    let [body] = bodies[..] else {
        return Err(Error::Malformed("not exactly one body"));
    };
    if m.u32(1) != 1 {
        return Err(Error::Malformed("protocol version"));
    }
    if m.bytes(2).len() != 16 {
        return Err(Error::Malformed("account id size"));
    }
    Ok((m, body))
}

fn id16(b: &[u8]) -> Result<[u8; 16]> {
    let id: [u8; 16] = b.try_into().map_err(|_| Error::Malformed("device id"))?;
    if id == [0u8; 16] {
        return Err(Error::Malformed("device id is zero"));
    }
    Ok(id)
}

/// Checks a device entry: its keys, and its binding to this account and AIK.
fn verify_device(account_id: &[u8; 16], aik: &[u8; 32], entry: &[u8]) -> Result<Device> {
    let e = pb::decode(entry, DEVICE_ENTRY)?;
    let raw = e.bytes(1);
    let k = pb::decode(raw, DEVICE_KEYS)?;
    let id = id16(k.bytes(1))?;
    let dsk = array32(k.bytes(2), "dsk size")?;
    let dxk = array32(k.bytes(3), "dxk size")?;
    let dsk_key = sig::ed25519_public(&dsk).map_err(|_| Error::Malformed("dsk"))?;
    sig::x25519_public(&dxk).map_err(|_| Error::Malformed("dxk"))?;
    if dsk == *aik {
        return Err(Error::Malformed("dsk equals the aik"));
    }
    sig::verify(
        &dsk_key,
        contexts::DEVICE_BINDING,
        &binding_message(account_id, aik, raw),
        e.bytes(2),
    )
    .map_err(|_| Error::BadSignature("device binding"))?;
    Ok(Device {
        id,
        dsk,
        dxk,
        device_keys: raw.to_vec(),
        device_signature: e.bytes(2).to_vec(),
    })
}

fn check_envelope(payload: &[u8], signature: &[u8]) -> Result<()> {
    if payload.is_empty() || payload.len() > MAX_PAYLOAD {
        return Err(Error::Malformed("payload size"));
    }
    if signature.len() != 64 {
        return Err(Error::Malformed("signature size"));
    }
    Ok(())
}

impl Chain {
    /// Verifies link 0 of `account_id`'s chain. Its AIK is inside it, so it is
    /// decoded strictly before its signature is checked, and nothing in it is
    /// used until the signature verifies.
    pub fn genesis(account_id: &[u8; 16], payload: &[u8], signature: &[u8]) -> Result<Chain> {
        check_envelope(payload, signature)?;
        let (m, body) = decode_payload(payload)?;
        if body != 10 {
            return Err(Error::Malformed("not a genesis link"));
        }
        if m.u64(3) != 0 || !m.bytes(4).is_empty() {
            return Err(Error::Malformed("genesis seq or prev hash"));
        }
        if m.bytes(2) != account_id {
            return Err(Error::Malformed("account id"));
        }
        let g = pb::decode(m.bytes(10), GENESIS)?;
        let aik = array32(g.bytes(1), "aik size")?;
        let aik_key = sig::ed25519_public(&aik).map_err(|_| Error::Malformed("aik"))?;
        sig::verify(&aik_key, contexts::CHAIN_LINK, payload, signature)
            .map_err(|_| Error::BadSignature("genesis signature"))?;
        let device = verify_device(account_id, &aik, g.bytes(2))?;
        let link = Link {
            seq: 0,
            hash: link_hash(payload),
            created_ms: m.i64(5),
            body: Body::Genesis {
                aik,
                device: device.clone(),
            },
            payload: payload.to_vec(),
            signature: signature.to_vec(),
        };
        Ok(Chain {
            account_id: *account_id,
            links: vec![link],
            aiks: vec![(0, aik)],
            epochs: vec![(0, 0)],
            devices: vec![DeviceRecord {
                device,
                added_seq: 0,
                removed_seq: None,
                sealed_label: k_label(&m)?,
            }],
        })
    }

    /// Verifies a whole chain from genesis: `links` are `(signed_payload,
    /// signature)` in order.
    pub fn verify<'a>(account_id: &[u8; 16], links: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) -> Result<Chain> {
        let mut it = links.into_iter();
        let (p, s) = it.next().ok_or(Error::Malformed("no genesis"))?;
        let mut c = Chain::genesis(account_id, p, s)?;
        for (p, s) in it {
            c.append(p, s)?;
        }
        Ok(c)
    }

    /// Verifies the next link and applies it. On any refusal the chain is
    /// left as it was.
    pub fn append(&mut self, payload: &[u8], signature: &[u8]) -> Result<&Link> {
        let link = self.check(payload, signature)?;
        self.apply(link);
        Ok(self.links.last().expect("just pushed"))
    }

    /// Verifies the next link without applying it: what [`Chain::append`]
    /// would accept, and the link it would add.
    pub fn check(&self, payload: &[u8], signature: &[u8]) -> Result<Link> {
        check_envelope(payload, signature)?;
        let aik = self.aik();
        let aik_key = sig::ed25519_public(&aik)?;
        // The signature is verified over the received bytes before they are
        // decoded (encoding.md, "Signed payloads").
        sig::verify(&aik_key, contexts::CHAIN_LINK, payload, signature)
            .map_err(|_| Error::BadSignature("link signature"))?;
        let (m, body) = decode_payload(payload)?;
        if m.bytes(2) != self.account_id {
            return conflict("account id");
        }
        let seq = m.u64(3);
        let head = self.head_seq();
        if seq <= head {
            return conflict("seq already taken");
        }
        if seq != head + 1 {
            return conflict("seq gap");
        }
        if !ct_eq(m.bytes(4), &self.head_hash()) {
            return conflict("prev hash");
        }
        if body != 12 && seq >= MAX_LINKS {
            return Err(Error::LimitReached("chain_links"));
        }
        let epoch = self.epoch();
        let body = match body {
            10 => return conflict("second genesis"),
            11 => {
                let a = pb::decode(m.bytes(11), ADD_DEVICE)?;
                let device = verify_device(&self.account_id, &aik, a.bytes(1))?;
                // Within this chain, what the server checks across all of
                // its accounts: nothing a device has used comes back.
                if self
                    .devices
                    .iter()
                    .any(|d| d.device.id == device.id || d.device.dsk == device.dsk || d.device.dxk == device.dxk)
                {
                    return conflict("device id or key used before");
                }
                if self.aiks.iter().any(|(_, k)| *k == device.dsk) {
                    return conflict("dsk was an aik of this account");
                }
                Body::AddDevice { device }
            }
            12 => {
                let r = pb::decode(m.bytes(12), REMOVE_DEVICE)?;
                let device_id: [u8; 16] = r.bytes(1).try_into().map_err(|_| Error::Malformed("device id"))?;
                if !self
                    .devices
                    .iter()
                    .any(|d| d.device.id == device_id && d.removed_seq.is_none())
                {
                    return conflict("device not active");
                }
                if self.active_devices().count() <= 1 {
                    return conflict("last device");
                }
                if r.u64(2) != epoch + 1 {
                    return conflict("epoch");
                }
                let new_aik = array32(r.bytes(3), "new aik size")?;
                let new_key = sig::ed25519_public(&new_aik).map_err(|_| Error::Malformed("new aik"))?;
                let statement = handover_message(&self.account_id, seq, &self.head_hash(), &aik, &new_aik);
                sig::verify(&aik_key, contexts::AIK_HANDOVER, &statement, r.bytes(4))
                    .map_err(|_| Error::BadSignature("aik handover"))?;
                sig::verify(&new_key, contexts::AIK_POSSESSION, &statement, r.bytes(5))
                    .map_err(|_| Error::BadSignature("aik possession"))?;
                if self.aiks.iter().any(|(_, k)| *k == new_aik) {
                    return conflict("aik used before");
                }
                if self.devices.iter().any(|d| d.device.dsk == new_aik) {
                    return conflict("aik is a device key");
                }
                Body::RemoveDevice {
                    device_id,
                    new_epoch: epoch + 1,
                    new_aik,
                }
            }
            13 => {
                let r = pb::decode(m.bytes(13), ROTATE_EPOCH)?;
                if r.u64(1) != epoch + 1 {
                    return conflict("epoch");
                }
                Body::RotateEpoch { epoch: epoch + 1 }
            }
            _ => {
                let r = pb::decode(m.bytes(14), RENAME_DEVICE)?;
                let device_id: [u8; 16] = r.bytes(1).try_into().map_err(|_| Error::Malformed("device id"))?;
                if !self
                    .devices
                    .iter()
                    .any(|d| d.device.id == device_id && d.removed_seq.is_none())
                {
                    return conflict("device not active");
                }
                Body::RenameDevice {
                    device_id,
                    sealed_label: r.bytes(2).to_vec(),
                }
            }
        };

        Ok(Link {
            seq,
            hash: link_hash(payload),
            created_ms: m.i64(5),
            body,
            payload: payload.to_vec(),
            signature: signature.to_vec(),
        })
    }

    /// Applies a link [`Chain::check`] accepted at the current head.
    fn apply(&mut self, link: Link) {
        let seq = link.seq;
        match &link.body {
            Body::AddDevice { device } => {
                let label = pb::decode(&device.device_keys, DEVICE_KEYS)
                    .expect("decoded when the link was checked")
                    .bytes(4)
                    .to_vec();
                self.devices.push(DeviceRecord {
                    device: device.clone(),
                    added_seq: seq,
                    removed_seq: None,
                    sealed_label: label,
                });
            }
            Body::RemoveDevice {
                device_id,
                new_epoch,
                new_aik,
            } => {
                if let Some(d) = self.devices.iter_mut().find(|d| d.device.id == *device_id) {
                    d.removed_seq = Some(seq);
                }
                self.epochs.push((seq, *new_epoch));
                self.aiks.push((seq + 1, *new_aik));
            }
            Body::RotateEpoch { epoch } => self.epochs.push((seq, *epoch)),
            Body::RenameDevice {
                device_id,
                sealed_label,
            } => {
                if let Some(d) = self.devices.iter_mut().find(|d| d.device.id == *device_id) {
                    d.sealed_label = sealed_label.clone();
                }
            }
            Body::Genesis { .. } => unreachable!("check refuses a second genesis"),
        }
        self.links.push(link);
    }

    /// The account.
    pub fn account_id(&self) -> &[u8; 16] {
        &self.account_id
    }

    /// The head's seq.
    pub fn head_seq(&self) -> u64 {
        self.links.len() as u64 - 1
    }

    /// The head's hash.
    pub fn head_hash(&self) -> [u8; 32] {
        self.links.last().expect("a chain has genesis").hash
    }

    /// The AIK in force: the one that signs the next link.
    pub fn aik(&self) -> [u8; 32] {
        self.aiks.last().expect("a chain has genesis").1
    }

    /// The AIK that signs link `seq`.
    pub fn aik_signing(&self, seq: u64) -> Option<[u8; 32]> {
        if seq > self.head_seq() + 1 {
            return None;
        }
        self.aiks.iter().rev().find(|(from, _)| *from <= seq).map(|(_, k)| *k)
    }

    /// The AIK in force after applying link `seq`: the one that signs the link
    /// after it (pairing.md, `A`).
    pub fn aik_after(&self, seq: u64) -> Option<[u8; 32]> {
        if seq > self.head_seq() {
            return None;
        }
        self.aik_signing(seq + 1)
    }

    /// The current key epoch.
    pub fn epoch(&self) -> u64 {
        self.epochs.last().expect("a chain has genesis").1
    }

    /// The link at `seq`.
    pub fn link(&self, seq: u64) -> Option<&Link> {
        self.links.get(usize::try_from(seq).ok()?)
    }

    /// Every link, in order.
    pub fn links(&self) -> &[Link] {
        &self.links
    }

    /// Every device the chain has listed, in the order added.
    pub fn devices(&self) -> &[DeviceRecord] {
        &self.devices
    }

    /// The devices active now.
    pub fn active_devices(&self) -> impl Iterator<Item = &DeviceRecord> {
        self.devices.iter().filter(|d| d.removed_seq.is_none())
    }

    /// A device by id, active or not.
    pub fn device(&self, id: &[u8; 16]) -> Option<&DeviceRecord> {
        self.devices.iter().find(|d| d.device.id == *id)
    }
}

/// The genesis device's label, from inside its entry.
fn k_label(m: &Msg<'_>) -> Result<Vec<u8>> {
    let g = pb::decode(m.bytes(10), GENESIS)?;
    let e = pb::decode(g.bytes(2), DEVICE_ENTRY)?;
    Ok(pb::decode(e.bytes(1), DEVICE_KEYS)?.bytes(4).to_vec())
}

impl ChainView for Chain {
    fn link_hash(&self, seq: u64) -> Option<[u8; 32]> {
        self.link(seq).map(|l| l.hash)
    }

    fn active_dsk(&self, seq: u64, device_id: &[u8; 16]) -> Option<VerifyingKey> {
        if seq > self.head_seq() {
            return None;
        }
        let d = self.device(device_id).filter(|d| d.active_at(seq))?;
        sig::ed25519_public(&d.device.dsk).ok()
    }

    fn epoch_at(&self, seq: u64) -> Option<u64> {
        if seq > self.head_seq() {
            return None;
        }
        self.epochs.iter().rev().find(|(from, _)| *from <= seq).map(|(_, e)| *e)
    }
}
