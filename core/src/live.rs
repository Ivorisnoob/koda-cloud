//! Self messages (live.md, "Self frames"): presence, handoff and commands
//! between one account's devices, sealed with `PK(e)` and signed by the
//! sender, and the receiving checks in the order live.md lists them.
//!
//! The server routes these as opaque bytes. Every check here is the
//! device's own.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

use crate::data::{ChainView, Keys};
use crate::error::refuse;
use crate::pb::{self, Enc, Field, Msg};
use crate::primitives::{array32, ct_eq, hkdf, random};
use crate::sig::{self, contexts};
use crate::{Error, Result};

const SUITE_V1: u8 = 0x01;

/// The sizes a sealed self message may have.
pub const SELF_SIZES: [usize; 5] = [256, 1024, 4096, 16_384, 49_152];

/// Suite, epoch, nonce and tag.
const OVERHEAD: usize = 1 + 8 + 24 + 16;

/// The largest `SignedSelf` that fits the largest size.
pub const MAX_SIGNED_SELF: usize = 49_152 - OVERHEAD - 4;

/// How far a message's `sent_ms` may be from the receiver's estimate of
/// the server's clock, either way.
pub const WINDOW_MS: i64 = 60_000;

/// The most queue entries a handoff carries.
pub const MAX_QUEUE: usize = 1000;

pub(crate) const MAX_ITEM: usize = 8192;

/// `PK(e)`: one key per epoch for every self message of the account.
pub fn presence_key(ark: &[u8; 32], account_id: &[u8; 16], epoch: u64) -> Zeroizing<[u8; 32]> {
    let mut salt = [0u8; 24];
    salt[..16].copy_from_slice(account_id);
    salt[16..].copy_from_slice(&epoch.to_be_bytes());
    hkdf::<32>(ark, &salt, b"koda-cloud/v1/presence-key")
}

/// The envelope's associated data.
pub fn self_aad(account_id: &[u8; 16], from: &[u8; 16], epoch: u64) -> Vec<u8> {
    let mut a = b"koda-cloud/v1/self-envelope\0".to_vec();
    a.extend_from_slice(account_id);
    a.extend_from_slice(from);
    a.extend_from_slice(&epoch.to_be_bytes());
    a
}

/// The counter for a device's next self message: above its last one, and
/// never below the clock, so a restart that lost the last value still
/// moves forward.
pub fn next_counter(last: u64, unix_ms: i64) -> u64 {
    let floor = u64::try_from(unix_ms).unwrap_or(0).saturating_mul(1000);
    last.saturating_add(1).max(floor)
}

fn aead(key: &[u8; 32]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new_from_slice(key).expect("32-byte key")
}

fn id16(b: &[u8], what: &'static str) -> Result<[u8; 16]> {
    b.try_into().map_err(|_| Error::Malformed(what))
}

/// An optional 16-byte id: absent, or exactly 16 bytes.
fn opt16(b: &[u8], what: &'static str) -> Result<Option<[u8; 16]>> {
    if b.is_empty() {
        Ok(None)
    } else {
        id16(b, what).map(Some)
    }
}

fn non_negative(v: i64, what: &'static str) -> Result<i64> {
    if v < 0 { Err(Error::Malformed(what)) } else { Ok(v) }
}

fn boolean(b: bool) -> u64 {
    u64::from(b)
}

macro_rules! wire_enum {
    ($(#[$m:meta])* $name:ident { $($(#[$vm:meta])* $v:ident = $n:expr),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name { $($(#[$vm])* $v = $n),+ }

        impl $name {
            /// Its number on the wire.
            pub fn number(self) -> u64 {
                self as u64
            }
            /// From its number; 0 and numbers v1 does not know are refused.
            pub fn from_number(n: u64) -> Result<$name> {
                match n {
                    $($n => Ok($name::$v),)+
                    _ => Err(Error::Malformed(concat!("unknown ", stringify!($name)))),
                }
            }
        }
    };
}

wire_enum!(
    /// What an item is.
    ItemKind {
        /** A song. */ Song = 1,
        /** A video. */ Video = 2,
        /** An album, by its browse id. */ Album = 3,
        /** A playlist, by its id without `VL`. */ Playlist = 4,
        /** An artist, by its channel id. */ Artist = 5,
    }
);

impl ItemKind {
    /// A song or video: what can play, sit in a queue or be liked. Albums,
    /// playlists and artists travel only in `play_item` and `open_item`.
    pub fn playable(self) -> bool {
        matches!(self, ItemKind::Song | ItemKind::Video)
    }
}

/// Requires `item`, when there is one, to be a song or video.
pub(crate) fn playable(item: Option<Item>) -> Result<Option<Item>> {
    match item {
        Some(i) if !i.kind.playable() => Err(Error::Malformed("an item that does not play")),
        i => Ok(i),
    }
}

wire_enum!(
    /// What a device is doing.
    PlayMode { /** Nothing playing. */ Idle = 1, /** Music. */ Music = 2, /** Video. */ Video = 3 }
);

wire_enum!(
    /// A queue's repeat mode.
    RepeatMode { /** No repeat. */ Off = 1, /** The whole queue. */ All = 2, /** The current entry. */ One = 3 }
);

wire_enum!(
    /// What a command asks for.
    Action {
        /** Play. */ Play = 1,
        /** Pause. */ Pause = 2,
        /** Next entry. */ Next = 3,
        /** Previous entry. */ Previous = 4,
        /** Seek to `position_ms`. */ Seek = 5,
        /** Set `volume_percent`. */ SetVolume = 6,
        /** Like `item`. */ Like = 7,
        /** Add `item` to the queue. */ QueueAdd = 8,
        /** Move `occurrence_id` to `to_index`. */ QueueMove = 9,
        /** Remove `occurrence_id`. */ QueueRemove = 10,
        /** Play `item` now. */ PlayItem = 11,
        /** Open `item` without playing. */ OpenItem = 12,
    }
);

/// A song or video.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// Song or video.
    pub kind: ItemKind,
    /// Its YouTube id.
    pub youtube_id: String,
    /// Its title.
    pub title: String,
    /// The artist, or a video's channel.
    pub artist: String,
    /// Its artwork's address.
    pub artwork_url: String,
    /// Its length.
    pub duration_ms: i64,
}

const ITEM: &[Field] = &[
    Field::varint(1),
    Field::string(2, 64),
    Field::string(3, 1024),
    Field::string(4, 1024),
    Field::string(5, 2048),
    Field::varint(6),
];

impl Item {
    pub(crate) fn encode(&self) -> Vec<u8> {
        Enc::new()
            .uint(1, self.kind.number())
            .bytes(2, self.youtube_id.as_bytes())
            .bytes(3, self.title.as_bytes())
            .bytes(4, self.artist.as_bytes())
            .bytes(5, self.artwork_url.as_bytes())
            .int(6, self.duration_ms)
            .finish()
    }

    pub(crate) fn decode(b: &[u8]) -> Result<Item> {
        let m = pb::decode(b, ITEM)?;
        if m.string(2).is_empty() {
            return Err(Error::Malformed("item without an id"));
        }
        Ok(Item {
            kind: ItemKind::from_number(m.u64(1))?,
            youtube_id: m.string(2).to_owned(),
            title: m.string(3).to_owned(),
            artist: m.string(4).to_owned(),
            artwork_url: m.string(5).to_owned(),
            duration_ms: non_negative(m.i64(6), "negative duration")?,
        })
    }

    pub(crate) fn optional(b: &[u8]) -> Result<Option<Item>> {
        if b.is_empty() {
            Ok(None)
        } else {
            Item::decode(b).map(Some)
        }
    }
}

pub(crate) fn opt_item(i: &Option<Item>) -> Vec<u8> {
    i.as_ref().map(Item::encode).unwrap_or_default()
}

/// What a device is playing (live.md, "Presence").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presence {
    /// Idle, music or video.
    pub mode: PlayMode,
    /// What is playing, if anything.
    pub item: Option<Item>,
    /// The position at `at_server_ms`.
    pub position_ms: i64,
    /// The server time of `position_ms`.
    pub at_server_ms: i64,
    /// Whether it is playing.
    pub playing: bool,
    /// The rate; 1000 is normal speed.
    pub rate_permille: u32,
    /// Entries left in the queue.
    pub queue_length: u32,
    /// 0 to 100.
    pub volume_percent: u32,
}

const PRESENCE: &[Field] = &[
    Field::varint(1),
    Field::bytes(2, MAX_ITEM),
    Field::varint(3),
    Field::varint(4),
    Field::boolean(5),
    Field::uint32(6),
    Field::uint32(7),
    Field::uint32(8),
];

impl Presence {
    pub(crate) fn encode(&self) -> Vec<u8> {
        Enc::new()
            .uint(1, self.mode.number())
            .bytes(2, &opt_item(&self.item))
            .int(3, self.position_ms)
            .int(4, self.at_server_ms)
            .uint(5, boolean(self.playing))
            .uint(6, u64::from(self.rate_permille))
            .uint(7, u64::from(self.queue_length))
            .uint(8, u64::from(self.volume_percent))
            .finish()
    }

    pub(crate) fn decode(b: &[u8]) -> Result<Presence> {
        let m = pb::decode(b, PRESENCE)?;
        let volume_percent = m.u32(8);
        if volume_percent > 100 {
            return Err(Error::Malformed("volume above 100"));
        }
        Ok(Presence {
            mode: PlayMode::from_number(m.u64(1))?,
            item: playable(Item::optional(m.bytes(2))?)?,
            position_ms: non_negative(m.i64(3), "negative position")?,
            at_server_ms: non_negative(m.i64(4), "negative time")?,
            playing: m.u64(5) == 1,
            rate_permille: m.u32(6),
            queue_length: m.u32(7),
            volume_percent,
        })
    }
}

/// One queue entry of a handoff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueEntry {
    /// 16 random bytes, so the same song twice stays two entries.
    pub occurrence_id: [u8; 16],
    /// Song or video.
    pub kind: ItemKind,
    /// Its YouTube id.
    pub youtube_id: String,
    /// Queued by hand rather than by the playlist or radio.
    pub hand_queued: bool,
}

const QUEUE_ENTRY: &[Field] = &[
    Field::bytes(1, 16),
    Field::varint(2),
    Field::string(3, 64),
    Field::boolean(4),
];

impl QueueEntry {
    fn encode(&self) -> Vec<u8> {
        Enc::new()
            .bytes(1, &self.occurrence_id)
            .uint(2, self.kind.number())
            .bytes(3, self.youtube_id.as_bytes())
            .uint(4, boolean(self.hand_queued))
            .finish()
    }

    fn decode(b: &[u8]) -> Result<QueueEntry> {
        let m = pb::decode(b, QUEUE_ENTRY)?;
        if m.string(3).is_empty() {
            return Err(Error::Malformed("queue entry without an id"));
        }
        Ok(QueueEntry {
            occurrence_id: id16(m.bytes(1), "occurrence id")?,
            kind: match ItemKind::from_number(m.u64(2))? {
                k if k.playable() => k,
                _ => return Err(Error::Malformed("a queue entry that does not play")),
            },
            youtube_id: m.string(3).to_owned(),
            hand_queued: m.u64(4) == 1,
        })
    }
}

/// A playing queue as a handoff carries it (live.md, "Handoff").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffState {
    /// The request's nonce.
    pub nonce: [u8; 16],
    /// The device taking over.
    pub target_device_id: [u8; 16],
    /// Up to [`MAX_QUEUE`] entries.
    pub queue: Vec<QueueEntry>,
    /// The entry playing.
    pub current_occurrence_id: Option<[u8; 16]>,
    /// The full item of the entry playing.
    pub current: Option<Item>,
    /// The position at `at_server_ms`.
    pub position_ms: i64,
    /// The server time of `position_ms`.
    pub at_server_ms: i64,
    /// Whether it was playing.
    pub playing: bool,
    /// The rate; 1000 is normal speed.
    pub rate_permille: u32,
    /// Whether the queue is shuffled.
    pub shuffle: bool,
    /// The queue's occurrence ids before shuffling, when shuffled.
    pub unshuffled_order: Vec<[u8; 16]>,
    /// The repeat mode.
    pub repeat: RepeatMode,
    /// The radio's seed, if a radio is playing.
    pub radio_seed: String,
}

const HANDOFF_STATE: &[Field] = &[
    Field::bytes(1, 16),
    Field::bytes(2, 16),
    Field::repeated(3, 128, MAX_QUEUE),
    Field::bytes(4, 16),
    Field::bytes(5, MAX_ITEM),
    Field::varint(6),
    Field::varint(7),
    Field::boolean(8),
    Field::uint32(9),
    Field::boolean(10),
    Field::repeated(11, 16, MAX_QUEUE),
    Field::varint(12),
    Field::string(13, 256),
];

impl HandoffState {
    fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new().bytes(1, &self.nonce).bytes(2, &self.target_device_id);
        for q in &self.queue {
            e = e.bytes(3, &q.encode());
        }
        e = e
            .bytes(4, self.current_occurrence_id.as_ref().map_or(&[][..], |c| &c[..]))
            .bytes(5, &opt_item(&self.current))
            .int(6, self.position_ms)
            .int(7, self.at_server_ms)
            .uint(8, boolean(self.playing))
            .uint(9, u64::from(self.rate_permille))
            .uint(10, boolean(self.shuffle));
        for o in &self.unshuffled_order {
            e = e.bytes(11, o);
        }
        e.uint(12, self.repeat.number())
            .bytes(13, self.radio_seed.as_bytes())
            .finish()
    }

    fn decode(b: &[u8]) -> Result<HandoffState> {
        let m = pb::decode(b, HANDOFF_STATE)?;
        Ok(HandoffState {
            nonce: id16(m.bytes(1), "nonce")?,
            target_device_id: id16(m.bytes(2), "target")?,
            queue: m.all(3).map(QueueEntry::decode).collect::<Result<_>>()?,
            current_occurrence_id: opt16(m.bytes(4), "current occurrence id")?,
            current: playable(Item::optional(m.bytes(5))?)?,
            position_ms: non_negative(m.i64(6), "negative position")?,
            at_server_ms: non_negative(m.i64(7), "negative time")?,
            playing: m.u64(8) == 1,
            rate_permille: m.u32(9),
            shuffle: m.u64(10) == 1,
            unshuffled_order: m.all(11).map(|b| id16(b, "occurrence id")).collect::<Result<_>>()?,
            repeat: RepeatMode::from_number(m.u64(12))?,
            radio_seed: m.string(13).to_owned(),
        })
    }
}

/// A command to one device (live.md, "Commands"). Fields an action does
/// not use are left at their defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// The device to carry it out.
    pub target_device_id: [u8; 16],
    /// What to do.
    pub action: Action,
    /// For `seek`.
    pub position_ms: i64,
    /// For `set_volume`, 0 to 100.
    pub volume_percent: u32,
    /// For `like`, `queue_add`, `play_item` and `open_item`.
    pub item: Option<Item>,
    /// For `queue_move` and `queue_remove`.
    pub occurrence_id: Option<[u8; 16]>,
    /// For `queue_move`.
    pub to_index: u32,
    /// For `queue_add`: after the current entry, else at the end.
    pub play_next: bool,
}

const COMMAND: &[Field] = &[
    Field::bytes(1, 16),
    Field::varint(2),
    Field::varint(3),
    Field::uint32(4),
    Field::bytes(5, MAX_ITEM),
    Field::bytes(6, 16),
    Field::uint32(7),
    Field::boolean(8),
];

impl Command {
    fn encode(&self) -> Vec<u8> {
        Enc::new()
            .bytes(1, &self.target_device_id)
            .uint(2, self.action.number())
            .int(3, self.position_ms)
            .uint(4, u64::from(self.volume_percent))
            .bytes(5, &opt_item(&self.item))
            .bytes(6, self.occurrence_id.as_ref().map_or(&[][..], |o| &o[..]))
            .uint(7, u64::from(self.to_index))
            .uint(8, boolean(self.play_next))
            .finish()
    }

    fn decode(b: &[u8]) -> Result<Command> {
        let m = pb::decode(b, COMMAND)?;
        let c = Command {
            target_device_id: id16(m.bytes(1), "target")?,
            action: Action::from_number(m.u64(2))?,
            position_ms: non_negative(m.i64(3), "negative position")?,
            volume_percent: m.u32(4),
            item: Item::optional(m.bytes(5))?,
            occurrence_id: opt16(m.bytes(6), "occurrence id")?,
            to_index: m.u32(7),
            play_next: m.u64(8) == 1,
        };
        c.check()?;
        Ok(c)
    }

    /// Requires what the action needs.
    fn check(&self) -> Result<()> {
        let ok = match self.action {
            Action::SetVolume => self.volume_percent <= 100,
            Action::Like | Action::QueueAdd => self.item.as_ref().is_some_and(|i| i.kind.playable()),
            Action::PlayItem | Action::OpenItem => self.item.is_some(),
            Action::QueueMove | Action::QueueRemove => self.occurrence_id.is_some(),
            Action::Play | Action::Pause | Action::Next | Action::Previous | Action::Seek => true,
        };
        if ok {
            Ok(())
        } else {
            Err(Error::Malformed("command lacks what its action needs"))
        }
    }
}

/// What a self message says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// What the sender is playing.
    Presence(Presence),
    /// The target asks `source_device_id` for its queue.
    HandoffRequest {
        /// 16 fresh random bytes.
        nonce: [u8; 16],
        /// The device asked.
        source_device_id: [u8; 16],
    },
    /// The source's answer.
    HandoffState(HandoffState),
    /// The target started playing; the source pauses.
    HandoffDone {
        /// The request's nonce.
        nonce: [u8; 16],
        /// The device that was playing.
        source_device_id: [u8; 16],
    },
    /// A command to one device.
    Command(Command),
    /// The play a handoff carries on, sent just before its state.
    HandoffPlay(HandoffPlay),
}

/// The play a handoff carries on (live.md, "Handoff"), so the target keeps
/// one history entry and one scrobble.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffPlay {
    /// The request's nonce.
    pub nonce: [u8; 16],
    /// The device taking over.
    pub target_device_id: [u8; 16],
    /// When the play started, ms since the Unix epoch: its history key's time.
    pub started_ms: i64,
    /// How long it has been heard so far.
    pub heard_ms: i64,
    /// Whether the source has scrobbled it already.
    pub scrobbled: bool,
}

const HANDOFF_PLAY: &[Field] = &[
    Field::bytes(1, 16),
    Field::bytes(2, 16),
    Field::varint(3),
    Field::varint(4),
    Field::boolean(5),
];

impl HandoffPlay {
    fn encode(&self) -> Vec<u8> {
        Enc::new()
            .bytes(1, &self.nonce)
            .bytes(2, &self.target_device_id)
            .int(3, self.started_ms)
            .int(4, self.heard_ms)
            .uint(5, boolean(self.scrobbled))
            .finish()
    }

    fn decode(b: &[u8]) -> Result<HandoffPlay> {
        let m = pb::decode(b, HANDOFF_PLAY)?;
        Ok(HandoffPlay {
            nonce: id16(m.bytes(1), "nonce")?,
            target_device_id: id16(m.bytes(2), "target")?,
            started_ms: non_negative(m.i64(3), "negative time")?,
            heard_ms: non_negative(m.i64(4), "negative heard time")?,
            scrobbled: m.u64(5) == 1,
        })
    }
}

const HANDOFF_PAIR: &[Field] = &[Field::bytes(1, 16), Field::bytes(2, 16)];

fn pair(b: &[u8]) -> Result<([u8; 16], [u8; 16])> {
    let m = pb::decode(b, HANDOFF_PAIR)?;
    Ok((id16(m.bytes(1), "nonce")?, id16(m.bytes(2), "source")?))
}

impl Body {
    /// The device the message is for, or `None` for presence, which is for
    /// every device.
    pub fn addressee(&self) -> Option<&[u8; 16]> {
        match self {
            Body::Presence(_) => None,
            Body::HandoffRequest { source_device_id, .. } | Body::HandoffDone { source_device_id, .. } => {
                Some(source_device_id)
            }
            Body::HandoffState(s) => Some(&s.target_device_id),
            Body::Command(c) => Some(&c.target_device_id),
            Body::HandoffPlay(p) => Some(&p.target_device_id),
        }
    }

    fn field(&self) -> (u32, Vec<u8>) {
        match self {
            Body::Presence(p) => (10, p.encode()),
            Body::HandoffRequest {
                nonce,
                source_device_id,
            } => (11, Enc::new().bytes(1, nonce).bytes(2, source_device_id).finish()),
            Body::HandoffState(s) => (12, s.encode()),
            Body::HandoffDone {
                nonce,
                source_device_id,
            } => (13, Enc::new().bytes(1, nonce).bytes(2, source_device_id).finish()),
            Body::Command(c) => (14, c.encode()),
            Body::HandoffPlay(p) => (15, p.encode()),
        }
    }

    fn decode(m: &Msg) -> Result<Body> {
        let set: Vec<u32> = (10..=15).filter(|&n| m.has(n)).collect();
        let [n] = set[..] else {
            return Err(Error::Malformed("not exactly one body"));
        };
        let b = m.bytes(n);
        Ok(match n {
            10 => Body::Presence(Presence::decode(b)?),
            11 => {
                let (nonce, source_device_id) = pair(b)?;
                Body::HandoffRequest {
                    nonce,
                    source_device_id,
                }
            }
            12 => Body::HandoffState(HandoffState::decode(b)?),
            13 => {
                let (nonce, source_device_id) = pair(b)?;
                Body::HandoffDone {
                    nonce,
                    source_device_id,
                }
            }
            14 => Body::Command(Command::decode(b)?),
            _ => Body::HandoffPlay(HandoffPlay::decode(b)?),
        })
    }
}

/// A self message's payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfPayload {
    /// The account.
    pub account_id: [u8; 16],
    /// The sender.
    pub device_id: [u8; 16],
    /// The key epoch.
    pub epoch: u64,
    /// The chain head the sender had verified.
    pub chain_seq: u64,
    /// Its link hash.
    pub chain_hash: [u8; 32],
    /// Above every counter the sender used before ([`next_counter`]).
    pub counter: u64,
    /// The sender's estimate of the server's clock.
    pub sent_ms: i64,
    /// What it says.
    pub body: Body,
}

const SELF_PAYLOAD: &[Field] = &[
    Field::bytes(1, 16),
    Field::bytes(2, 16),
    Field::varint(3),
    Field::varint(4),
    Field::bytes(5, 32),
    Field::varint(6),
    Field::varint(7),
    Field::bytes(10, MAX_SIGNED_SELF),
    Field::bytes(11, MAX_SIGNED_SELF),
    Field::bytes(12, MAX_SIGNED_SELF),
    Field::bytes(13, MAX_SIGNED_SELF),
    Field::bytes(14, MAX_SIGNED_SELF),
    Field::bytes(15, MAX_SIGNED_SELF),
];

const SIGNED_SELF: &[Field] = &[Field::bytes(1, MAX_SIGNED_SELF), Field::bytes(2, 64)];

impl SelfPayload {
    /// The payload's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let (n, body) = self.body.field();
        Enc::new()
            .bytes(1, &self.account_id)
            .bytes(2, &self.device_id)
            .uint(3, self.epoch)
            .uint(4, self.chain_seq)
            .bytes(5, &self.chain_hash)
            .uint(6, self.counter)
            .int(7, self.sent_ms)
            .bytes(n, &body)
            .finish()
    }

    /// Decodes a payload strictly and checks its sizes and forms.
    pub fn decode(b: &[u8]) -> Result<SelfPayload> {
        let m = pb::decode(b, SELF_PAYLOAD)?;
        let counter = m.u64(6);
        if counter == 0 {
            return Err(Error::Malformed("counter 0"));
        }
        Ok(SelfPayload {
            account_id: id16(m.bytes(1), "account id")?,
            device_id: id16(m.bytes(2), "device id")?,
            epoch: m.u64(3),
            chain_seq: m.u64(4),
            chain_hash: array32(m.bytes(5), "chain_hash is not 32 bytes")?,
            counter,
            sent_ms: non_negative(m.i64(7), "negative time")?,
            body: Body::decode(&m)?,
        })
    }
}

/// Signs a self message with the sender's DSK and seals it under `pk`
/// (its epoch's [`presence_key`]) with a fresh nonce. Returns the
/// ciphertext to send in a self frame.
pub fn write_self(dsk: &SigningKey, pk: &[u8; 32], msg: &SelfPayload) -> Result<Vec<u8>> {
    seal_self(dsk, pk, msg, &random::<24>())
}

/// [`write_self`] with a given nonce, for the vectors. A real message never
/// reuses a nonce.
#[doc(hidden)]
pub fn seal_self(dsk: &SigningKey, pk: &[u8; 32], msg: &SelfPayload, nonce: &[u8; 24]) -> Result<Vec<u8>> {
    let payload = msg.encode();
    // What is written must read back: the same checks a receiver makes.
    if SelfPayload::decode(&payload)? != *msg {
        return Err(Error::Malformed("self message"));
    }
    let signed = Enc::new()
        .bytes(1, &payload)
        .bytes(2, &sig::sign(dsk, contexts::SELF, &payload))
        .finish();
    let aad = self_aad(&msg.account_id, &msg.device_id, msg.epoch);
    seal_signed_self(pk, &aad, msg.epoch, &signed, nonce)
}

/// Pads and seals a `SignedSelf`. A message too large for the largest size
/// is `LimitReached`: a handoff then sends a smaller window of its queue.
#[doc(hidden)]
pub fn seal_signed_self(pk: &[u8; 32], aad: &[u8], epoch: u64, signed: &[u8], nonce: &[u8; 24]) -> Result<Vec<u8>> {
    if signed.len() > MAX_SIGNED_SELF {
        return Err(Error::LimitReached("self message too large"));
    }
    let need = OVERHEAD + 4 + signed.len();
    let size = *SELF_SIZES
        .iter()
        .find(|&&s| s >= need)
        .expect("within the largest size");
    let mut padded = Zeroizing::new(vec![0u8; size - OVERHEAD]);
    padded[..4].copy_from_slice(&(signed.len() as u32).to_be_bytes());
    padded[4..4 + signed.len()].copy_from_slice(signed);
    let ct = aead(pk)
        .encrypt(&XNonce::from(*nonce), Payload { msg: &padded, aad })
        .map_err(|_| Error::Malformed("seal"))?;
    let mut out = Vec::with_capacity(size);
    out.push(SUITE_V1);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Where a receiver stands when a self message arrives.
#[derive(Debug, Clone, Copy)]
pub struct Receiver<'a> {
    /// The receiving device.
    pub me: &'a [u8; 16],
    /// The head of its verified chain.
    pub head: u64,
    /// The highest counter it accepted from the sender, 0 if none.
    pub last_counter: u64,
    /// Its estimate of the server's clock.
    pub now_server_ms: i64,
}

/// Receives a self message (live.md, "Receiving"), with `from` the
/// `from_device_id` the server delivered it with. A refusal names its
/// step; at step 5 with "chain behind", a device fetches its chain and
/// tries again. On success the caller stores `counter` as the sender's
/// last before carrying out a command or handoff state.
pub fn receive_self(
    keys: &impl Keys,
    chain: &impl ChainView,
    r: &Receiver,
    from: &[u8; 16],
    ct: &[u8],
) -> Result<SelfPayload> {
    // 1
    if !SELF_SIZES.contains(&ct.len()) || ct[0] != SUITE_V1 {
        return refuse(1, "size or suite");
    }
    let epoch = u64::from_be_bytes(ct[1..9].try_into().expect("8 bytes"));
    if chain.epoch_at(r.head) != Some(epoch) {
        return refuse(1, "not the current epoch");
    }
    let Some(ark) = keys.ark(epoch) else {
        return refuse(1, "no ARK for the epoch");
    };
    // 2
    let pk = presence_key(ark, keys.account_id(), epoch);
    let aad = self_aad(keys.account_id(), from, epoch);
    let nonce = XNonce::from(<[u8; 24]>::try_from(&ct[9..33]).expect("24 bytes"));
    let Ok(padded) = aead(&pk).decrypt(
        &nonce,
        Payload {
            msg: &ct[33..],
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
    let Ok(signed) = pb::decode(&padded[4..4 + len], SIGNED_SELF) else {
        return refuse(3, "SignedSelf");
    };
    let payload = signed.bytes(1);
    let Ok(msg) = SelfPayload::decode(payload) else {
        return refuse(3, "SelfPayload");
    };
    // 4
    if msg.account_id != *keys.account_id() || msg.device_id != *from || msg.epoch != epoch {
        return refuse(4, "fields differ from the envelope's");
    }
    // 5
    if msg.chain_seq > r.head {
        return refuse(5, "chain behind");
    }
    match chain.link_hash(msg.chain_seq) {
        Some(h) if ct_eq(&h, &msg.chain_hash) => {}
        _ => return refuse(5, "chain head is not in the verified chain"),
    }
    let Some(dsk) = chain.active_dsk(r.head, from) else {
        return refuse(5, "sender not active");
    };
    if sig::verify(&dsk, contexts::SELF, payload, signed.bytes(2)).is_err() {
        return refuse(5, "signature");
    }
    // 6
    if msg.counter <= r.last_counter {
        return refuse(6, "counter not above the last");
    }
    if msg.sent_ms.abs_diff(r.now_server_ms) > WINDOW_MS as u64 {
        return refuse(6, "outside the 60 s window");
    }
    // 7
    if msg.body.addressee().is_some_and(|to| to != r.me) {
        return refuse(7, "for another device");
    }
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(kind: ItemKind) -> Item {
        Item {
            kind,
            youtube_id: "id".into(),
            title: "T".into(),
            artist: "A".into(),
            artwork_url: String::new(),
            duration_ms: 0,
        }
    }

    fn command(action: Action, kind: ItemKind) -> Command {
        Command {
            target_device_id: [1; 16],
            action,
            position_ms: 0,
            volume_percent: 0,
            item: Some(item(kind)),
            occurrence_id: None,
            to_index: 0,
            play_next: false,
        }
    }

    #[test]
    fn only_send_to_device_carries_albums_playlists_and_artists() {
        for kind in [ItemKind::Album, ItemKind::Playlist, ItemKind::Artist] {
            for action in [Action::PlayItem, Action::OpenItem] {
                let c = command(action, kind);
                assert_eq!(Command::decode(&c.encode()).unwrap(), c);
            }
            for action in [Action::Like, Action::QueueAdd] {
                assert!(Command::decode(&command(action, kind).encode()).is_err());
            }
            let p = Presence {
                mode: PlayMode::Music,
                item: Some(item(kind)),
                position_ms: 0,
                at_server_ms: 0,
                playing: true,
                rate_permille: 1000,
                queue_length: 0,
                volume_percent: 50,
            };
            assert!(Presence::decode(&p.encode()).is_err());
            let q = QueueEntry {
                occurrence_id: [2; 16],
                kind,
                youtube_id: "id".into(),
                hand_queued: false,
            };
            assert!(QueueEntry::decode(&q.encode()).is_err());
        }
        for kind in [ItemKind::Song, ItemKind::Video] {
            let c = command(Action::QueueAdd, kind);
            assert_eq!(Command::decode(&c.encode()).unwrap(), c);
        }
        assert!(ItemKind::from_number(6).is_err());
    }

    /// Every body, then each payload cut short and with bytes changed: the
    /// decoder refuses or decodes, and never panics.
    #[test]
    fn payloads_survive_mutation() {
        let presence = Presence {
            mode: PlayMode::Music,
            item: Some(item(ItemKind::Song)),
            position_ms: 1,
            at_server_ms: 2,
            playing: true,
            rate_permille: 1000,
            queue_length: 3,
            volume_percent: 40,
        };
        let state = HandoffState {
            nonce: [3; 16],
            target_device_id: [4; 16],
            queue: vec![QueueEntry {
                occurrence_id: [5; 16],
                kind: ItemKind::Video,
                youtube_id: "v".into(),
                hand_queued: true,
            }],
            current_occurrence_id: Some([5; 16]),
            current: Some(item(ItemKind::Video)),
            position_ms: 7,
            at_server_ms: 8,
            playing: true,
            rate_permille: 1000,
            shuffle: true,
            unshuffled_order: vec![[5; 16]],
            repeat: RepeatMode::All,
            radio_seed: "r".into(),
        };
        let bodies = [
            Body::Presence(presence),
            Body::HandoffRequest {
                nonce: [3; 16],
                source_device_id: [4; 16],
            },
            Body::HandoffState(state),
            Body::HandoffDone {
                nonce: [3; 16],
                source_device_id: [4; 16],
            },
            Body::Command(command(Action::OpenItem, ItemKind::Playlist)),
            Body::HandoffPlay(HandoffPlay {
                nonce: [3; 16],
                target_device_id: [4; 16],
                started_ms: 1_700_000_000_000,
                heard_ms: 61_000,
                scrobbled: true,
            }),
        ];
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for body in bodies {
            let p = SelfPayload {
                account_id: [1; 16],
                device_id: [2; 16],
                epoch: 0,
                chain_seq: 1,
                chain_hash: [6; 32],
                counter: 9,
                sent_ms: 10,
                body,
            };
            let b = p.encode();
            assert_eq!(SelfPayload::decode(&b).unwrap(), p);
            for _ in 0..2_000 {
                let mut m = b.clone();
                let r = next();
                let i = (r as usize) % m.len();
                m[i] ^= (r >> 32) as u8 | 1;
                if r & (1 << 20) != 0 {
                    m.truncate((r >> 40) as usize % (m.len() + 1));
                }
                let _ = SelfPayload::decode(&m);
            }
        }
    }
}
