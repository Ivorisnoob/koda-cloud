//! Ops and snapshots (data.md): their plaintext, signatures and envelopes,
//! and the receiving checks, in the order data.md lists them.
//!
//! The server stores the envelopes as opaque bytes. Every check here is the
//! device's own.

use std::collections::{HashMap, HashSet};

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use ed25519_dalek::{SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::error::refuse;
use crate::pb::{self, Enc, Field};
use crate::primitives::{array32, ct_eq, hash_ctx, hkdf, random};
use crate::sig::{self, contexts};
use crate::{Error, Result};

/// The collections of sync.md, in its order.
pub const COLLECTIONS: [&str; 14] = [
    "history",
    "likes",
    "playlists",
    "subscriptions",
    "blocklist",
    "taste",
    "video_progress",
    "search_history",
    "profile",
    "settings",
    "inbox",
    "own_playlists",
    "keep_offline",
    "friends",
];

/// Whether `c` is a collection of v1.
pub fn valid_collection(c: &str) -> bool {
    COLLECTIONS.contains(&c)
}

const SUITE_V1: u8 = 0x01;
/// The sizes an op ciphertext may have.
pub const OP_SIZES: [usize; 5] = [256, 1024, 4096, 16_384, 65_536];
/// The envelope's bytes around the padded plaintext: suite, nonce, tag.
const OP_OVERHEAD: usize = 1 + 24 + 16;
/// The largest `SignedOp`.
pub const MAX_SIGNED_OP: usize = 65_536 - OP_OVERHEAD - 4;
/// Snapshot segments of plaintext.
pub const SEGMENT: usize = 65_536;
const MAX_SEGMENTS: usize = 1023;
/// The largest `SignedSnapshot`.
pub const MAX_SIGNED_SNAPSHOT: usize = 131_072;
/// The largest snapshot ciphertext the server takes (sync.md).
pub const MAX_SNAPSHOT_CIPHERTEXT: usize = 64 << 20;
/// The most `seen` entries in an op and `heads` in a snapshot.
pub const MAX_POINTS: usize = 1000;

/// `CK(e, coll)`: one key per epoch and collection.
pub fn collection_key(ark: &[u8; 32], account_id: &[u8; 16], epoch: u64, coll: &str) -> Zeroizing<[u8; 32]> {
    let mut salt = [0u8; 24];
    salt[..16].copy_from_slice(account_id);
    salt[16..].copy_from_slice(&epoch.to_be_bytes());
    let info = format!("koda-cloud/v1/collection-key/{coll}");
    hkdf::<32>(ark, &salt, info.as_bytes())
}

fn aead(key: &[u8; 32]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new_from_slice(key).expect("32-byte key")
}

fn coll_bytes(out: &mut Vec<u8>, coll: &str) {
    out.push(coll.len() as u8);
    out.extend_from_slice(coll.as_bytes());
}

/// The op envelope's associated data.
pub fn op_aad(account_id: &[u8; 16], device_id: &[u8; 16], coll: &str, seq: u64, epoch: u64) -> Vec<u8> {
    let mut a = crate::primitives::ctx("koda-cloud/v1/op-envelope");
    a.extend_from_slice(account_id);
    a.extend_from_slice(device_id);
    coll_bytes(&mut a, coll);
    a.extend_from_slice(&seq.to_be_bytes());
    a.extend_from_slice(&epoch.to_be_bytes());
    a
}

/// The snapshot envelope's associated data.
pub fn snapshot_aad(account_id: &[u8; 16], device_id: &[u8; 16], coll: &str, epoch: u64) -> Vec<u8> {
    let mut a = crate::primitives::ctx("koda-cloud/v1/snapshot-envelope");
    a.extend_from_slice(account_id);
    a.extend_from_slice(device_id);
    coll_bytes(&mut a, coll);
    a.extend_from_slice(&epoch.to_be_bytes());
    a
}

/// An op's hash, over its payload as received.
pub fn op_hash(payload: &[u8]) -> [u8; 32] {
    hash_ctx("koda-cloud/v1/op-hash", &[payload])
}

/// A snapshot body's hash.
pub fn body_hash(body: &[u8]) -> [u8; 32] {
    hash_ctx("koda-cloud/v1/snapshot-body", &[body])
}

/// One feed of a collection, up to and including `seq`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedPoint {
    /// The feed's device.
    pub device_id: [u8; 16],
    /// The last op included.
    pub seq: u64,
    /// That op's hash.
    pub op_hash: [u8; 32],
}

const FEED_POINT: &[Field] = &[Field::bytes(1, 16), Field::varint(2), Field::bytes(3, 32)];

impl FeedPoint {
    fn encode(&self) -> Vec<u8> {
        Enc::new()
            .bytes(1, &self.device_id)
            .uint(2, self.seq)
            .bytes(3, &self.op_hash)
            .finish()
    }

    fn decode(b: &[u8]) -> Result<FeedPoint> {
        let m = pb::decode(b, FEED_POINT)?;
        Ok(FeedPoint {
            device_id: id16(m.bytes(1))?,
            seq: m.u64(2),
            op_hash: array32(m.bytes(3), "op hash is not 32 bytes")?,
        })
    }
}

fn id16(b: &[u8]) -> Result<[u8; 16]> {
    let id: [u8; 16] = b.try_into().map_err(|_| Error::Malformed("id is not 16 bytes"))?;
    if id == [0u8; 16] {
        return Err(Error::Malformed("id is all zero"));
    }
    Ok(id)
}

/// Decodes repeated feed points: within the bound, each device at most once,
/// none for `writer`, each with `seq >= 1`.
fn points<'a>(it: impl Iterator<Item = &'a [u8]>, writer: Option<&[u8; 16]>) -> Result<Vec<FeedPoint>> {
    let mut out = Vec::new();
    let mut devices = HashSet::new();
    for b in it {
        let p = FeedPoint::decode(b)?;
        if p.seq == 0 || Some(&p.device_id) == writer || !devices.insert(p.device_id) {
            return Err(Error::Malformed("feed point"));
        }
        out.push(p);
    }
    Ok(out)
}

/// An op's payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpPayload {
    /// The account.
    pub account_id: [u8; 16],
    /// The writer.
    pub device_id: [u8; 16],
    /// The collection.
    pub collection: String,
    /// The op's place in the writer's feed, from 1.
    pub seq: u64,
    /// The key epoch.
    pub epoch: u64,
    /// The hash of the feed's op at `seq - 1`; `None` at `seq` 1.
    pub prev_hash: Option<[u8; 32]>,
    /// The chain head the writer had verified.
    pub chain_seq: u64,
    /// Its link hash.
    pub chain_hash: [u8; 32],
    /// The hybrid logical clock: milliseconds.
    pub hlc_ms: i64,
    /// The counter within the millisecond.
    pub hlc_count: u32,
    /// Other devices' feeds of this collection the writer had applied.
    pub seen: Vec<FeedPoint>,
    /// The change, in the collection's encoding.
    pub change: Vec<u8>,
}

const SIGNED: fn(usize) -> [Field; 2] = |max| [Field::bytes(1, max), Field::bytes(2, 64)];

const OP_PAYLOAD: &[Field] = &[
    Field::bytes(1, 16),
    Field::bytes(2, 16),
    Field::string(3, 32),
    Field::varint(4),
    Field::varint(5),
    Field::bytes(6, 32),
    Field::varint(7),
    Field::bytes(8, 32),
    Field::varint(9),
    Field::uint32(10),
    Field::repeated(11, 64, MAX_POINTS),
    Field::bytes(12, MAX_SIGNED_OP),
];

impl OpPayload {
    /// The payload's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new()
            .bytes(1, &self.account_id)
            .bytes(2, &self.device_id)
            .bytes(3, self.collection.as_bytes())
            .uint(4, self.seq)
            .uint(5, self.epoch)
            .bytes(6, self.prev_hash.as_ref().map_or(&[][..], |h| &h[..]))
            .uint(7, self.chain_seq)
            .bytes(8, &self.chain_hash)
            .int(9, self.hlc_ms)
            .uint(10, u64::from(self.hlc_count));
        for p in &self.seen {
            e = e.bytes(11, &p.encode());
        }
        e.bytes(12, &self.change).finish()
    }

    /// Decodes a payload strictly and checks its sizes and forms.
    pub fn decode(b: &[u8]) -> Result<OpPayload> {
        let m = pb::decode(b, OP_PAYLOAD)?;
        let device_id = id16(m.bytes(2))?;
        let seq = m.u64(4);
        let prev = m.bytes(6);
        let prev_hash = match (seq, prev.len()) {
            (1, 0) => None,
            (s, 32) if s > 1 => Some(array32(prev, "prev_hash")?),
            _ => return Err(Error::Malformed("prev_hash does not fit seq")),
        };
        let hlc_ms = m.i64(9);
        if hlc_ms < 0 {
            return Err(Error::Malformed("negative clock"));
        }
        let collection = m.string(3);
        if !valid_collection(collection) {
            return Err(Error::Malformed("unknown collection"));
        }
        Ok(OpPayload {
            account_id: id16(m.bytes(1))?,
            device_id,
            collection: collection.to_owned(),
            seq,
            epoch: m.u64(5),
            prev_hash,
            chain_seq: m.u64(7),
            chain_hash: array32(m.bytes(8), "chain_hash is not 32 bytes")?,
            hlc_ms,
            hlc_count: m.u32(10),
            seen: points(m.all(11), Some(&device_id))?,
            change: m.bytes(12).to_vec(),
        })
    }
}

fn signed(payload: &[u8], signature: &[u8; 64]) -> Vec<u8> {
    Enc::new().bytes(1, payload).bytes(2, signature).finish()
}

/// Signs an op with its writer's DSK and seals it under `ck` with a fresh
/// nonce. Returns the ciphertext to push.
pub fn write_op(dsk: &SigningKey, ck: &[u8; 32], op: &OpPayload) -> Result<Vec<u8>> {
    seal_op(dsk, ck, op, &random::<24>())
}

/// [`write_op`] with a given nonce, for the vectors. A real op never reuses
/// a nonce.
#[doc(hidden)]
pub fn seal_op(dsk: &SigningKey, ck: &[u8; 32], op: &OpPayload, nonce: &[u8; 24]) -> Result<Vec<u8>> {
    if !valid_collection(&op.collection)
        || op.seq == 0
        || op.seen.len() > MAX_POINTS
        || (op.seq == 1) != op.prev_hash.is_none()
    {
        return Err(Error::Malformed("op"));
    }
    let payload = op.encode();
    let so = signed(&payload, &sig::sign(dsk, contexts::OP, &payload));
    seal_signed_op(
        ck,
        &op_aad(&op.account_id, &op.device_id, &op.collection, op.seq, op.epoch),
        &so,
        nonce,
    )
}

/// Pads and seals a `SignedOp`.
#[doc(hidden)]
pub fn seal_signed_op(ck: &[u8; 32], aad: &[u8], signed_op: &[u8], nonce: &[u8; 24]) -> Result<Vec<u8>> {
    if signed_op.len() > MAX_SIGNED_OP {
        return Err(Error::Malformed("op too large"));
    }
    let need = OP_OVERHEAD + 4 + signed_op.len();
    let size = *OP_SIZES.iter().find(|&&s| s >= need).expect("within the largest size");
    let mut padded = Zeroizing::new(vec![0u8; size - OP_OVERHEAD]);
    padded[..4].copy_from_slice(&(signed_op.len() as u32).to_be_bytes());
    padded[4..4 + signed_op.len()].copy_from_slice(signed_op);
    let ct = aead(ck)
        .encrypt(&XNonce::from(*nonce), Payload { msg: &padded, aad })
        .map_err(|_| Error::Malformed("seal"))?;
    let mut out = Vec::with_capacity(size);
    out.push(SUITE_V1);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// The keys a device holds.
pub trait Keys {
    /// The account.
    fn account_id(&self) -> &[u8; 16];
    /// The ARK of an epoch, if the device holds it.
    fn ark(&self, epoch: u64) -> Option<&[u8; 32]>;
}

/// What a device knows from its verified chain.
pub trait ChainView {
    /// The hash of the link at `seq`, if the verified chain has it.
    fn link_hash(&self, seq: u64) -> Option<[u8; 32]>;
    /// The DSK of a device active in the chain at `seq`.
    fn active_dsk(&self, seq: u64, device_id: &[u8; 16]) -> Option<VerifyingKey>;
    /// The key epoch in force at `seq`.
    fn epoch_at(&self, seq: u64) -> Option<u64>;
}

/// The values the server delivered an op or snapshot with.
#[derive(Debug, Clone, Copy)]
pub struct Delivered<'a> {
    /// The writer, as the server says.
    pub device_id: &'a [u8; 16],
    /// The collection.
    pub collection: &'a str,
    /// The op's seq; unused for snapshots.
    pub seq: u64,
    /// The epoch.
    pub epoch: u64,
}

/// The last op applied from each feed: `(device, collection)` to
/// `(seq, op hash)`.
#[derive(Debug, Default, Clone)]
pub struct Feeds {
    last: HashMap<([u8; 16], String), (u64, [u8; 32])>,
}

impl Feeds {
    /// No feed applied yet.
    pub fn new() -> Feeds {
        Feeds::default()
    }

    /// The last applied `(seq, op hash)` of a feed, `None` before any.
    pub fn last(&self, device_id: &[u8; 16], coll: &str) -> Option<(u64, [u8; 32])> {
        self.last.get(&(*device_id, coll.to_owned())).copied()
    }

    /// Every feed applied so far, as `(device, collection, seq, op hash)`, for
    /// keeping across launches and for an op's `seen`.
    pub fn entries(&self) -> Vec<([u8; 16], String, u64, [u8; 32])> {
        let mut v: Vec<_> = self
            .last
            .iter()
            .map(|((d, c), (s, h))| (*d, c.clone(), *s, *h))
            .collect();
        v.sort();
        v
    }

    /// Takes a restored snapshot's heads as the last applied.
    pub fn restore(&mut self, coll: &str, heads: &[FeedPoint]) {
        for h in heads {
            self.last.insert((h.device_id, coll.to_owned()), (h.seq, h.op_hash));
        }
    }
}

/// What came of receiving an op that verified.
#[derive(Debug)]
pub enum Received {
    /// It continues its feed and is applied: merge its change.
    Applied {
        /// The verified payload.
        op: Box<OpPayload>,
        /// Its hash.
        op_hash: [u8; 32],
    },
    /// It verified but is further ahead than the next op of its feed; keep it
    /// until the ones before it arrive.
    Waiting,
}

fn chain_check(
    chain: &impl ChainView,
    step: u8,
    device_id: &[u8; 16],
    chain_seq: u64,
    chain_hash: &[u8; 32],
    epoch: u64,
) -> Result<VerifyingKey> {
    match chain.link_hash(chain_seq) {
        Some(h) if ct_eq(&h, chain_hash) => {}
        _ => return refuse(step, "chain head is not in the verified chain"),
    }
    let dsk = match chain.active_dsk(chain_seq, device_id) {
        Some(k) => k,
        None => return refuse(step, "writer not active at its chain head"),
    };
    if chain.epoch_at(chain_seq) != Some(epoch) {
        return refuse(step, "epoch is not the chain's at its head");
    }
    Ok(dsk)
}

/// An op opened and decoded: steps 1 to 4 of "Receiving an op".
struct Opened {
    op: OpPayload,
    payload: Vec<u8>,
    signature: Vec<u8>,
}

/// Opens a device's own op, sealed and not yet pushed, to write it again
/// under a new epoch (keys.md, "After `stale_epoch`"): steps 1 to 4 of
/// "Receiving an op", without the chain and signature checks, which the
/// device made when it wrote it.
pub fn open_own_op(keys: &impl Keys, d: &Delivered, ct: &[u8]) -> Result<OpPayload> {
    open_op(keys, d, ct).map(|o| o.op)
}

fn open_op(keys: &impl Keys, d: &Delivered, ct: &[u8]) -> Result<Opened> {
    // 1
    if !OP_SIZES.contains(&ct.len()) || ct[0] != SUITE_V1 {
        return refuse(1, "size or suite");
    }
    let Some(ark) = keys.ark(d.epoch) else {
        return refuse(1, "no ARK for the epoch");
    };
    // 2
    let ck = collection_key(ark, keys.account_id(), d.epoch, d.collection);
    let aad = op_aad(keys.account_id(), d.device_id, d.collection, d.seq, d.epoch);
    let nonce = XNonce::from(<[u8; 24]>::try_from(&ct[1..25]).expect("24 bytes"));
    let Ok(padded) = aead(&ck).decrypt(
        &nonce,
        Payload {
            msg: &ct[25..],
            aad: &aad,
        },
    ) else {
        return refuse(2, "does not open");
    };
    let padded = Zeroizing::new(padded);
    // 3
    let len = u32::from_be_bytes(padded[..4].try_into().expect("4 bytes")) as usize;
    if len > padded.len() - 4 {
        return refuse(3, "length");
    }
    if padded[4 + len..].iter().any(|&b| b != 0) {
        return refuse(3, "padding not zero");
    }
    let Ok(so) = pb::decode(&padded[4..4 + len], &SIGNED(MAX_SIGNED_OP)) else {
        return refuse(3, "SignedOp");
    };
    let payload = so.bytes(1);
    let Ok(op) = OpPayload::decode(payload) else {
        return refuse(3, "OpPayload");
    };
    // 4
    if op.account_id != *keys.account_id()
        || op.device_id != *d.device_id
        || op.collection != d.collection
        || op.seq != d.seq
        || op.epoch != d.epoch
    {
        return refuse(4, "fields differ from the envelope's");
    }
    Ok(Opened {
        op,
        payload: payload.to_vec(),
        signature: so.bytes(2).to_vec(),
    })
}

/// Receives one op (data.md, "Receiving an op"). A refusal names its step;
/// at step 5, a device whose chain may be behind fetches it and tries again.
pub fn receive_op(
    keys: &impl Keys,
    chain: &impl ChainView,
    feeds: &mut Feeds,
    d: &Delivered,
    ct: &[u8],
) -> Result<Received> {
    // 1 to 4
    let Opened { op, payload, signature } = open_op(keys, d, ct)?;
    let payload = &payload[..];
    // 5
    let dsk = chain_check(chain, 5, d.device_id, op.chain_seq, &op.chain_hash, op.epoch)?;
    // 6
    if sig::verify(&dsk, contexts::OP, payload, &signature).is_err() {
        return refuse(6, "signature");
    }
    // 7
    let (last_seq, last_hash) = feeds
        .last(d.device_id, d.collection)
        .map_or((0, None), |(s, h)| (s, Some(h)));
    if op.seq > last_seq + 1 {
        return Ok(Received::Waiting);
    }
    let continues = op.seq == last_seq + 1
        && match (&op.prev_hash, &last_hash) {
            (None, None) => true,
            (Some(p), Some(h)) => ct_eq(p, h),
            _ => false,
        };
    if !continues {
        return refuse(7, "does not continue its feed");
    }
    let hash = op_hash(payload);
    feeds
        .last
        .insert((*d.device_id, d.collection.to_owned()), (op.seq, hash));
    Ok(Received::Applied {
        op: Box::new(op),
        op_hash: hash,
    })
}

/// A snapshot's payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotPayload {
    /// The account.
    pub account_id: [u8; 16],
    /// The writer.
    pub device_id: [u8; 16],
    /// The collection.
    pub collection: String,
    /// The key epoch.
    pub epoch: u64,
    /// The chain head the writer had verified.
    pub chain_seq: u64,
    /// Its link hash.
    pub chain_hash: [u8; 32],
    /// The clock, as for ops.
    pub hlc_ms: i64,
    /// The counter.
    pub hlc_count: u32,
    /// The feeds the state includes, one per device.
    pub heads: Vec<FeedPoint>,
    /// The body's length.
    pub body_size: u64,
    /// The body's hash.
    pub body_hash: [u8; 32],
}

const SNAPSHOT_PAYLOAD: &[Field] = &[
    Field::bytes(1, 16),
    Field::bytes(2, 16),
    Field::string(3, 32),
    Field::varint(4),
    Field::varint(5),
    Field::bytes(6, 32),
    Field::varint(7),
    Field::uint32(8),
    Field::repeated(9, 64, MAX_POINTS),
    Field::varint(10),
    Field::bytes(11, 32),
];

impl SnapshotPayload {
    /// The payload's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new()
            .bytes(1, &self.account_id)
            .bytes(2, &self.device_id)
            .bytes(3, self.collection.as_bytes())
            .uint(4, self.epoch)
            .uint(5, self.chain_seq)
            .bytes(6, &self.chain_hash)
            .int(7, self.hlc_ms)
            .uint(8, u64::from(self.hlc_count));
        for h in &self.heads {
            e = e.bytes(9, &h.encode());
        }
        e.uint(10, self.body_size).bytes(11, &self.body_hash).finish()
    }

    /// Decodes a payload strictly and checks its sizes and forms.
    pub fn decode(b: &[u8]) -> Result<SnapshotPayload> {
        let m = pb::decode(b, SNAPSHOT_PAYLOAD)?;
        let collection = m.string(3);
        if !valid_collection(collection) || m.i64(7) < 0 {
            return Err(Error::Malformed("snapshot payload"));
        }
        Ok(SnapshotPayload {
            account_id: id16(m.bytes(1))?,
            device_id: id16(m.bytes(2))?,
            collection: collection.to_owned(),
            epoch: m.u64(4),
            chain_seq: m.u64(5),
            chain_hash: array32(m.bytes(6), "chain_hash is not 32 bytes")?,
            hlc_ms: m.i64(7),
            hlc_count: m.u32(8),
            heads: points(m.all(9), None)?,
            body_size: m.u64(10),
            body_hash: array32(m.bytes(11), "body_hash is not 32 bytes")?,
        })
    }
}

/// The padded plaintext size for `n` bytes of snapshot plaintext.
fn snapshot_plain_size(n: usize) -> Option<usize> {
    if let Some(&s) = OP_SIZES.iter().find(|&&s| s >= n) {
        return Some(s);
    }
    let s = n.div_ceil(SEGMENT) * SEGMENT;
    (s <= MAX_SEGMENTS * SEGMENT).then_some(s)
}

fn segment_nonce(i: usize, last: bool) -> XNonce {
    let mut n = [0u8; 24];
    n[15..23].copy_from_slice(&(i as u64).to_be_bytes());
    n[23] = u8::from(last);
    XNonce::from(n)
}

fn snapshot_key(ck: &[u8; 32], salt: &[u8]) -> Zeroizing<[u8; 32]> {
    hkdf::<32>(ck, salt, b"koda-cloud/v1/snapshot-key")
}

/// Signs and seals a snapshot of `body`, filling in `body_size` and
/// `body_hash`, with a fresh salt. Returns the ciphertext to upload.
pub fn write_snapshot(dsk: &SigningKey, ck: &[u8; 32], snap: &SnapshotPayload, body: &[u8]) -> Result<Vec<u8>> {
    seal_snapshot(dsk, ck, snap, body, &random::<32>())
}

/// [`write_snapshot`] with a given salt, for the vectors.
#[doc(hidden)]
pub fn seal_snapshot(
    dsk: &SigningKey,
    ck: &[u8; 32],
    snap: &SnapshotPayload,
    body: &[u8],
    salt: &[u8; 32],
) -> Result<Vec<u8>> {
    if !valid_collection(&snap.collection) || snap.heads.len() > MAX_POINTS {
        return Err(Error::Malformed("snapshot"));
    }
    let mut snap = snap.clone();
    snap.body_size = body.len() as u64;
    snap.body_hash = body_hash(body);
    let payload = snap.encode();
    let ss = signed(&payload, &sig::sign(dsk, contexts::SNAPSHOT, &payload));
    if ss.len() > MAX_SIGNED_SNAPSHOT {
        return Err(Error::Malformed("snapshot header too large"));
    }
    let n = 4 + ss.len() + body.len();
    let size = snapshot_plain_size(n).ok_or(Error::Malformed("snapshot too large"))?;
    let mut plain = Zeroizing::new(vec![0u8; size]);
    plain[..4].copy_from_slice(&(ss.len() as u32).to_be_bytes());
    plain[4..4 + ss.len()].copy_from_slice(&ss);
    plain[4 + ss.len()..n].copy_from_slice(body);
    let aad = snapshot_aad(&snap.account_id, &snap.device_id, &snap.collection, snap.epoch);
    seal_segments(ck, salt, &aad, &plain)
}

/// Seals snapshot plaintext, already padded, in segments. Exposed so tests
/// can seal any plaintext and reach the checks behind the encryption.
#[doc(hidden)]
pub fn seal_segments(ck: &[u8; 32], salt: &[u8; 32], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let a = aead(&snapshot_key(ck, salt));
    let segments = plain.len().div_ceil(SEGMENT).max(1);
    let mut out = Vec::with_capacity(33 + plain.len() + 16 * segments);
    out.push(SUITE_V1);
    out.extend_from_slice(salt);
    for (i, chunk) in plain.chunks(SEGMENT).enumerate() {
        let ct = a
            .encrypt(&segment_nonce(i, i == segments - 1), Payload { msg: chunk, aad })
            .map_err(|_| Error::Malformed("seal"))?;
        out.extend_from_slice(&ct);
    }
    Ok(out)
}

/// A snapshot that verified.
#[derive(Debug)]
pub struct Restored {
    /// Its payload.
    pub snapshot: SnapshotPayload,
    /// The collection's state, in its encoding.
    pub body: Zeroizing<Vec<u8>>,
}

/// Receives a snapshot (data.md, "Receiving a snapshot"), with the heads
/// its listing gave as `(device_id, seq)`. On success, pass its heads to
/// [`Feeds::restore`].
pub fn receive_snapshot(
    keys: &impl Keys,
    chain: &impl ChainView,
    d: &Delivered,
    listed_heads: &[([u8; 16], u64)],
    ct: &[u8],
) -> Result<Restored> {
    // 1
    let full = SEGMENT + 16;
    if ct.len() < 33 + 17 || ct.len() > MAX_SNAPSHOT_CIPHERTEXT || ct[0] != SUITE_V1 {
        return refuse(1, "size or suite");
    }
    let tail = (ct.len() - 33) % full;
    if tail != 0 && tail < 17 {
        return refuse(1, "not whole segments");
    }
    let Some(ark) = keys.ark(d.epoch) else {
        return refuse(1, "no ARK for the epoch");
    };
    // 2
    let ck = collection_key(ark, keys.account_id(), d.epoch, d.collection);
    let a = aead(&snapshot_key(&ck, &ct[1..33]));
    let aad = snapshot_aad(keys.account_id(), d.device_id, d.collection, d.epoch);
    let segments: Vec<&[u8]> = ct[33..].chunks(full).collect();
    let mut plain = Zeroizing::new(Vec::with_capacity(ct.len() - 33));
    for (i, seg) in segments.iter().enumerate() {
        let Ok(pt) = a.decrypt(
            &segment_nonce(i, i == segments.len() - 1),
            Payload { msg: seg, aad: &aad },
        ) else {
            return refuse(2, "a segment does not open");
        };
        plain.extend_from_slice(&pt);
    }
    // 3
    if plain.len() < 4 {
        return refuse(3, "header length");
    }
    let len = u32::from_be_bytes(plain[..4].try_into().expect("4 bytes")) as usize;
    if len > MAX_SIGNED_SNAPSHOT || len > plain.len() - 4 {
        return refuse(3, "header length");
    }
    let Ok(ss) = pb::decode(&plain[4..4 + len], &SIGNED(MAX_SIGNED_SNAPSHOT)) else {
        return refuse(3, "SignedSnapshot");
    };
    let payload = ss.bytes(1);
    let Ok(snap) = SnapshotPayload::decode(payload) else {
        return refuse(3, "SnapshotPayload");
    };
    let rest = &plain[4 + len..];
    let Ok(size) = usize::try_from(snap.body_size) else {
        return refuse(3, "body size");
    };
    if size > rest.len() {
        return refuse(3, "body size");
    }
    if rest[size..].iter().any(|&b| b != 0) {
        return refuse(3, "padding not zero");
    }
    if !ct_eq(&body_hash(&rest[..size]), &snap.body_hash) {
        return refuse(3, "body hash");
    }
    // 4
    if snap.account_id != *keys.account_id()
        || snap.device_id != *d.device_id
        || snap.collection != d.collection
        || snap.epoch != d.epoch
    {
        return refuse(4, "fields differ from the listing's");
    }
    let same_heads = snap.heads.len() == listed_heads.len()
        && snap
            .heads
            .iter()
            .all(|h| listed_heads.iter().any(|(id, seq)| *id == h.device_id && *seq == h.seq));
    if !same_heads {
        return refuse(4, "heads differ from the listing's");
    }
    let dsk = chain_check(chain, 4, d.device_id, snap.chain_seq, &snap.chain_hash, snap.epoch)?;
    if sig::verify(&dsk, contexts::SNAPSHOT, payload, ss.bytes(2)).is_err() {
        return refuse(4, "signature");
    }
    let body = Zeroizing::new(rest[..size].to_vec());
    Ok(Restored { snapshot: snap, body })
}
