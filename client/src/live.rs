//! The live connection's frames (live.md), and self message bodies as the
//! apps' JSON. The app holds the WebSocket; this module makes every frame
//! it sends and reads every frame it receives.

use std::collections::VecDeque;

use koda_core::live::{
    Action, Body, Command, HandoffPlay, HandoffState, Item, ItemKind, PlayMode, Presence,
    QueueEntry, RepeatMode,
};
use koda_core::pb::Enc;
use koda_core::{Error, Result, random};
use serde_json::{Value, json};

use crate::codec::{array, hex, read, unhex};

/// The frame types of `live.proto`.
mod kind {
    pub const HELLO: u64 = 1;
    pub const CLOCK: u64 = 2;
    pub const SYNC_HINT: u64 = 3;
    pub const SELF: u64 = 4;
    pub const CHAIN_HINT: u64 = 6;
    pub const BYE: u64 = 7;
    pub const ERROR: u64 = 8;
    pub const WELCOME: u64 = 9;
    pub const PEERS: u64 = 10;
    pub const MLS: u64 = 5;
    pub const MAIL_HINT: u64 = 11;
    pub const FRIENDS_HINT: u64 = 12;
}

/// The protocol version a hello names.
pub const PROTOCOL_VERSION: u64 = 1;

/// The most recipients a self frame names.
pub const MAX_RECIPIENTS: usize = 64;

pub(crate) fn frame(t: u64, body: &[u8]) -> Vec<u8> {
    Enc::new().uint(1, t).bytes(2, body).finish()
}

/// The hello for a session token, first on a connection and again with
/// each new session.
pub fn hello(token: &str) -> Vec<u8> {
    frame(
        kind::HELLO,
        &Enc::new()
            .bytes(1, token.as_bytes())
            .uint(2, PROTOCOL_VERSION)
            .finish(),
    )
}

/// A clock exchange's first frame, at this device's `now_ms`.
pub fn clock(now_ms: i64) -> Vec<u8> {
    frame(kind::CLOCK, &Enc::new().int(1, now_ms).finish())
}

/// A self frame: sealed `ct` to `to`, or to every other device when empty.
pub fn self_frame(to: &[[u8; 16]], ct: &[u8]) -> Result<Vec<u8>> {
    if to.len() > MAX_RECIPIENTS {
        return Err(Error::Malformed("more than 64 recipients"));
    }
    let mut e = Enc::new();
    for t in to {
        e = e.bytes(1, t);
    }
    Ok(frame(kind::SELF, &e.bytes(2, ct).finish()))
}

/// A group message passed to the members connected now (friends.md).
pub fn group_frame(group: &[u8; 16], message: &[u8]) -> Vec<u8> {
    frame(
        kind::MLS,
        &Enc::new().bytes(1, group).bytes(2, message).finish(),
    )
}

/// A frame the server sent.
#[derive(Debug, PartialEq, Eq)]
pub enum Frame {
    /// The hello was accepted.
    Welcome {
        /// This device.
        device_id: [u8; 16],
        /// The server's clock when it sent the frame.
        server_ms: i64,
        /// When the session in force ends.
        session_expires_ms: i64,
        /// The account's other connected devices.
        online: Vec<[u8; 16]>,
    },
    /// The account's other connected devices changed.
    Peers(Vec<[u8; 16]>),
    /// The server's answer to a clock frame.
    Clock {
        /// This device's clock when it sent the exchange.
        t0: i64,
        /// The server's when it read it.
        t1: i64,
        /// The server's when it answered.
        t2: i64,
    },
    /// Another device pushed: pull.
    SyncHint,
    /// A link was stored: fetch the chain.
    ChainHint(u64),
    /// A sealed message from another device.
    SelfMessage {
        /// The sender, as the server says.
        from: [u8; 16],
        /// The sealed message.
        ciphertext: Vec<u8>,
    },
    /// A frame was refused.
    Error {
        /// The error code.
        code: String,
        /// For rate_limited and maintenance.
        retry_after_ms: u64,
    },
    /// Mail waits for this device.
    MailHint,
    /// The account's friends or requests changed.
    FriendsHint,
    /// A message of a group this device is in.
    Group {
        /// The group.
        group_id: [u8; 16],
        /// The MLS message.
        message: Vec<u8>,
    },
    /// The server is closing the connection.
    Bye(String),
    /// A type this version does not know; ignored.
    Unknown(u64),
}

fn ids(all: Vec<&[u8]>) -> Result<Vec<[u8; 16]>> {
    all.into_iter().map(|b| array(b, "device id")).collect()
}

/// Reads a frame the server sent. Unknown fields are ignored, as in the
/// API's answers.
pub fn read_frame(b: &[u8]) -> Result<Frame> {
    let f = read(b)?;
    let body = read(f.bytes(2))?;
    Ok(match f.u64(1) {
        kind::WELCOME => Frame::Welcome {
            device_id: array(body.bytes(1), "device id")?,
            server_ms: body.u64(2) as i64,
            session_expires_ms: body.u64(3) as i64,
            online: ids(body.all(4))?,
        },
        kind::PEERS => Frame::Peers(ids(body.all(1))?),
        kind::CLOCK => Frame::Clock {
            t0: body.u64(1) as i64,
            t1: body.u64(2) as i64,
            t2: body.u64(3) as i64,
        },
        kind::SYNC_HINT => Frame::SyncHint,
        kind::CHAIN_HINT => Frame::ChainHint(body.u64(1)),
        kind::SELF => Frame::SelfMessage {
            from: array(body.bytes(3), "sender")?,
            ciphertext: body.bytes(2).to_vec(),
        },
        kind::ERROR => {
            let e = read(body.bytes(1))?;
            Frame::Error {
                code: e.string(1),
                retry_after_ms: e.u64(2),
            }
        }
        kind::MAIL_HINT => Frame::MailHint,
        kind::FRIENDS_HINT => Frame::FriendsHint,
        kind::MLS => Frame::Group {
            group_id: array(body.bytes(1), "group id")?,
            message: body.bytes(2).to_vec(),
        },
        kind::BYE => Frame::Bye(body.string(1)),
        t => Frame::Unknown(t),
    })
}

/// The clock offset (the server's clock minus this device's) and the round
/// trip, from a clock answer read at `t3` (protocol.md section 6).
pub fn clock_offset(t0: i64, t1: i64, t2: i64, t3: i64) -> (i64, i64) {
    let offset = ((t1 - t0) + (t2 - t3)) / 2;
    let rtt = (t3 - t0) - (t2 - t1);
    (offset, rtt.max(0))
}

/// This device's estimate of the server's clock: of the last eight exchanges,
/// the one with the shortest round trip (protocol.md section 6).
#[derive(Debug, Default)]
pub struct ServerClock {
    offset_ms: i64,
    /// Round trip and offset of each exchange, the oldest first.
    samples: VecDeque<(i64, i64)>,
}

impl ServerClock {
    const SAMPLES: usize = 8;
    /// Beyond what the round trips explain: rounding, and clocks drifting apart.
    const SLACK_MS: u64 = 50;
    /// How late a welcome may be before this device's clock must have been set.
    const WELCOME_LATE_MS: u64 = 5_000;

    /// The server's clock minus this device's.
    pub fn offset_ms(&self) -> i64 {
        self.offset_ms
    }

    /// What a welcome says. It took an unknown time to arrive, so it counts
    /// only until there is an exchange, or when this device's clock was set
    /// since the last one.
    pub fn welcomed(&mut self, offset_ms: i64) {
        let late = offset_ms.abs_diff(self.offset_ms);
        if self.samples.is_empty() || late > Self::WELCOME_LATE_MS {
            self.samples.clear();
            self.offset_ms = offset_ms;
        }
    }

    /// An exchange's offset and round trip (`clock_offset`).
    pub fn exchanged(&mut self, offset_ms: i64, rtt_ms: i64) {
        // The true offset is within half a round trip of every sample. Two
        // that can't both be right: this device's clock was set in between.
        let apart = |&(rtt, offset): &(i64, i64)| {
            offset_ms.abs_diff(offset)
                > (rtt_ms.unsigned_abs() + rtt.unsigned_abs()) / 2 + Self::SLACK_MS
        };
        if self.samples.iter().any(apart) {
            self.samples.clear();
        }
        if self.samples.len() == Self::SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back((rtt_ms, offset_ms));
        if let Some(&(_, best)) = self.samples.iter().min_by_key(|(rtt, _)| *rtt) {
            self.offset_ms = best;
        }
    }
}

// --- Bodies as JSON

pub(crate) fn get_str<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_default()
}

pub(crate) fn get_i64(v: &Value, k: &str) -> i64 {
    v[k].as_i64().unwrap_or(0)
}

pub(crate) fn get_u32(v: &Value, k: &str) -> Result<u32> {
    u32::try_from(v[k].as_u64().unwrap_or(0)).map_err(|_| Error::Malformed("a number is too large"))
}

pub(crate) fn get_bool(v: &Value, k: &str) -> bool {
    v[k].as_bool().unwrap_or(false)
}

fn id(v: &Value, k: &str) -> Result<[u8; 16]> {
    array(&unhex(get_str(v, k))?, "a 16-byte id")
}

fn opt_id(v: &Value, k: &str) -> Result<Option<[u8; 16]>> {
    match v[k].as_str() {
        None | Some("") => Ok(None),
        Some(s) => array(&unhex(s)?, "a 16-byte id").map(Some),
    }
}

fn item_kind(s: &str) -> Result<ItemKind> {
    match s {
        "song" => Ok(ItemKind::Song),
        "video" => Ok(ItemKind::Video),
        "album" => Ok(ItemKind::Album),
        "playlist" => Ok(ItemKind::Playlist),
        "artist" => Ok(ItemKind::Artist),
        _ => Err(Error::Malformed("item kind")),
    }
}

fn item_kind_name(k: ItemKind) -> &'static str {
    match k {
        ItemKind::Song => "song",
        ItemKind::Video => "video",
        ItemKind::Album => "album",
        ItemKind::Playlist => "playlist",
        ItemKind::Artist => "artist",
    }
}

pub(crate) const ACTIONS: [(Action, &str); 12] = [
    (Action::Play, "play"),
    (Action::Pause, "pause"),
    (Action::Next, "next"),
    (Action::Previous, "previous"),
    (Action::Seek, "seek"),
    (Action::SetVolume, "set_volume"),
    (Action::Like, "like"),
    (Action::QueueAdd, "queue_add"),
    (Action::QueueMove, "queue_move"),
    (Action::QueueRemove, "queue_remove"),
    (Action::PlayItem, "play_item"),
    (Action::OpenItem, "open_item"),
];

const MODES: [(PlayMode, &str); 3] = [
    (PlayMode::Idle, "idle"),
    (PlayMode::Music, "music"),
    (PlayMode::Video, "video"),
];

const REPEATS: [(RepeatMode, &str); 3] = [
    (RepeatMode::Off, "off"),
    (RepeatMode::All, "all"),
    (RepeatMode::One, "one"),
];

pub(crate) fn named<T: Copy + PartialEq>(
    table: &[(T, &'static str)],
    s: &str,
    what: &'static str,
) -> Result<T> {
    table
        .iter()
        .find(|(_, n)| *n == s)
        .map(|(t, _)| *t)
        .ok_or(Error::Malformed(what))
}

pub(crate) fn name_of<T: Copy + PartialEq>(table: &[(T, &'static str)], t: T) -> &'static str {
    table
        .iter()
        .find(|(x, _)| *x == t)
        .map(|(_, n)| *n)
        .expect("every value is named")
}

pub(crate) fn item_from(v: &Value) -> Result<Option<Item>> {
    if v.is_null() {
        return Ok(None);
    }
    Ok(Some(Item {
        kind: item_kind(get_str(v, "kind"))?,
        youtube_id: get_str(v, "youtube_id").to_owned(),
        title: get_str(v, "title").to_owned(),
        artist: get_str(v, "artist").to_owned(),
        artwork_url: get_str(v, "artwork_url").to_owned(),
        duration_ms: get_i64(v, "duration_ms"),
    }))
}

pub(crate) fn item_json(i: &Option<Item>) -> Value {
    match i {
        None => Value::Null,
        Some(i) => json!({
            "kind": item_kind_name(i.kind),
            "youtube_id": i.youtube_id,
            "title": i.title,
            "artist": i.artist,
            "artwork_url": i.artwork_url,
            "duration_ms": i.duration_ms,
        }),
    }
}

/// A body from the app's JSON (client/README.md, "Live"). A handoff
/// request without a `nonce` gets a fresh one; read it back from the
/// answer's `message`.
pub fn body_from(v: &Value) -> Result<Body> {
    Ok(match get_str(v, "kind") {
        "presence" => Body::Presence(Presence {
            mode: named(&MODES, get_str(v, "mode"), "mode")?,
            item: item_from(&v["item"])?,
            position_ms: get_i64(v, "position_ms"),
            at_server_ms: get_i64(v, "at_server_ms"),
            playing: get_bool(v, "playing"),
            rate_permille: get_u32(v, "rate_permille")?,
            queue_length: get_u32(v, "queue_length")?,
            volume_percent: get_u32(v, "volume_percent")?,
        }),
        "handoff_request" => Body::HandoffRequest {
            nonce: opt_id(v, "nonce")?.unwrap_or_else(random),
            source_device_id: id(v, "source_device_id")?,
        },
        "handoff_state" => Body::HandoffState(HandoffState {
            nonce: id(v, "nonce")?,
            target_device_id: id(v, "target_device_id")?,
            queue: v["queue"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .map(|q| {
                    Ok(QueueEntry {
                        occurrence_id: id(q, "occurrence_id")?,
                        kind: item_kind(get_str(q, "kind"))?,
                        youtube_id: get_str(q, "youtube_id").to_owned(),
                        hand_queued: get_bool(q, "hand_queued"),
                    })
                })
                .collect::<Result<_>>()?,
            current_occurrence_id: opt_id(v, "current_occurrence_id")?,
            current: item_from(&v["current"])?,
            position_ms: get_i64(v, "position_ms"),
            at_server_ms: get_i64(v, "at_server_ms"),
            playing: get_bool(v, "playing"),
            rate_permille: get_u32(v, "rate_permille")?,
            shuffle: get_bool(v, "shuffle"),
            unshuffled_order: v["unshuffled_order"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .map(|o| array(&unhex(o.as_str().unwrap_or_default())?, "occurrence id"))
                .collect::<Result<_>>()?,
            repeat: named(&REPEATS, get_str(v, "repeat"), "repeat")?,
            radio_seed: get_str(v, "radio_seed").to_owned(),
        }),
        "handoff_done" => Body::HandoffDone {
            nonce: id(v, "nonce")?,
            source_device_id: id(v, "source_device_id")?,
        },
        "handoff_play" => Body::HandoffPlay(HandoffPlay {
            nonce: id(v, "nonce")?,
            target_device_id: id(v, "target_device_id")?,
            started_ms: get_i64(v, "started_ms"),
            heard_ms: get_i64(v, "heard_ms"),
            scrobbled: get_bool(v, "scrobbled"),
        }),
        "command" => Body::Command(Command {
            target_device_id: id(v, "target_device_id")?,
            action: named(&ACTIONS, get_str(v, "action"), "action")?,
            position_ms: get_i64(v, "position_ms"),
            volume_percent: get_u32(v, "volume_percent")?,
            item: item_from(&v["item"])?,
            occurrence_id: opt_id(v, "occurrence_id")?,
            to_index: get_u32(v, "to_index")?,
            play_next: get_bool(v, "play_next"),
        }),
        _ => return Err(Error::Malformed("message kind")),
    })
}

/// A body as the app's JSON, the same form [`body_from`] reads.
pub fn body_json(b: &Body) -> Value {
    match b {
        Body::Presence(p) => json!({
            "kind": "presence",
            "mode": name_of(&MODES, p.mode),
            "item": item_json(&p.item),
            "position_ms": p.position_ms,
            "at_server_ms": p.at_server_ms,
            "playing": p.playing,
            "rate_permille": p.rate_permille,
            "queue_length": p.queue_length,
            "volume_percent": p.volume_percent,
        }),
        Body::HandoffRequest {
            nonce,
            source_device_id,
        } => json!({
            "kind": "handoff_request",
            "nonce": hex(nonce),
            "source_device_id": hex(source_device_id),
        }),
        Body::HandoffState(s) => json!({
            "kind": "handoff_state",
            "nonce": hex(&s.nonce),
            "target_device_id": hex(&s.target_device_id),
            "queue": s.queue.iter().map(|q| json!({
                "occurrence_id": hex(&q.occurrence_id),
                "kind": item_kind_name(q.kind),
                "youtube_id": q.youtube_id,
                "hand_queued": q.hand_queued,
            })).collect::<Vec<_>>(),
            "current_occurrence_id": s.current_occurrence_id.map(|c| hex(&c)),
            "current": item_json(&s.current),
            "position_ms": s.position_ms,
            "at_server_ms": s.at_server_ms,
            "playing": s.playing,
            "rate_permille": s.rate_permille,
            "shuffle": s.shuffle,
            "unshuffled_order": s.unshuffled_order.iter().map(|o| hex(o)).collect::<Vec<_>>(),
            "repeat": name_of(&REPEATS, s.repeat),
            "radio_seed": s.radio_seed,
        }),
        Body::HandoffDone {
            nonce,
            source_device_id,
        } => json!({
            "kind": "handoff_done",
            "nonce": hex(nonce),
            "source_device_id": hex(source_device_id),
        }),
        Body::HandoffPlay(p) => json!({
            "kind": "handoff_play",
            "nonce": hex(&p.nonce),
            "target_device_id": hex(&p.target_device_id),
            "started_ms": p.started_ms,
            "heard_ms": p.heard_ms,
            "scrobbled": p.scrobbled,
        }),
        Body::Command(c) => json!({
            "kind": "command",
            "target_device_id": hex(&c.target_device_id),
            "action": name_of(&ACTIONS, c.action),
            "position_ms": c.position_ms,
            "volume_percent": c.volume_percent,
            "item": item_json(&c.item),
            "occurrence_id": c.occurrence_id.map(|o| hex(&o)),
            "to_index": c.to_index,
            "play_next": c.play_next,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_read_back() {
        let me = [1u8; 16];
        let other = [2u8; 16];
        let welcome = frame(
            kind::WELCOME,
            &Enc::new()
                .bytes(1, &me)
                .uint(2, 5_000)
                .uint(3, 9_000)
                .bytes(4, &other)
                .bytes(99, b"a field from a later version")
                .finish(),
        );
        assert_eq!(
            read_frame(&welcome).unwrap(),
            Frame::Welcome {
                device_id: me,
                server_ms: 5_000,
                session_expires_ms: 9_000,
                online: vec![other],
            }
        );
        let sealed = frame(
            kind::SELF,
            &Enc::new().bytes(2, b"ct").bytes(3, &other).finish(),
        );
        assert_eq!(
            read_frame(&sealed).unwrap(),
            Frame::SelfMessage {
                from: other,
                ciphertext: b"ct".to_vec()
            }
        );
        let err = frame(
            kind::ERROR,
            &Enc::new()
                .bytes(
                    1,
                    &Enc::new().bytes(1, b"rate_limited").uint(2, 1500).finish(),
                )
                .finish(),
        );
        assert_eq!(
            read_frame(&err).unwrap(),
            Frame::Error {
                code: "rate_limited".into(),
                retry_after_ms: 1500
            }
        );
        assert_eq!(read_frame(&frame(77, b"")).unwrap(), Frame::Unknown(77));
        assert!(self_frame(&[[3u8; 16]; 65], b"x").is_err());
    }

    /// Frames from the network never panic, however they are cut or
    /// flipped: each one is read or refused.
    #[test]
    fn frames_never_panic() {
        let seeds = [
            frame(
                kind::WELCOME,
                &Enc::new()
                    .bytes(1, &[1u8; 16])
                    .uint(2, 5)
                    .bytes(4, &[2u8; 16])
                    .finish(),
            ),
            frame(
                kind::SELF,
                &Enc::new().bytes(2, b"ct").bytes(3, &[2u8; 16]).finish(),
            ),
            frame(
                kind::ERROR,
                &Enc::new()
                    .bytes(1, &Enc::new().bytes(1, b"x").finish())
                    .finish(),
            ),
            frame(kind::PEERS, &Enc::new().bytes(1, &[3u8; 16]).finish()),
            frame(
                kind::CLOCK,
                &Enc::new().uint(1, 1).uint(2, 2).uint(3, 3).finish(),
            ),
        ];
        for seed in &seeds {
            for cut in 0..=seed.len() {
                let _ = read_frame(&seed[..cut]);
            }
            for _ in 0..2_000 {
                let mut m = seed.clone();
                let r: [u8; 4] = random();
                let at = usize::from(r[0]) % m.len();
                m[at] ^= r[1] | 1;
                if r[2] & 1 == 1 {
                    m.truncate(usize::from(r[3]) % (m.len() + 1));
                }
                let _ = read_frame(&m);
            }
        }
        for _ in 0..2_000 {
            let _ = read_frame(&random::<48>());
        }
    }

    #[test]
    fn clock_offset_is_symmetric() {
        // The server is 1000 ms ahead; 100 ms each way, 20 ms at the server.
        assert_eq!(clock_offset(0, 1100, 1120, 220), (1000, 200));
    }

    #[test]
    fn the_shortest_round_trip_sets_the_clock() {
        let mut c = ServerClock::default();
        // A welcome is late by its way here: a start, and no more than that.
        c.welcomed(880);
        assert_eq!(c.offset_ms(), 880);
        c.exchanged(1_060, 400);
        c.exchanged(1_002, 40);
        c.exchanged(940, 300);
        c.welcomed(700);
        assert_eq!(c.offset_ms(), 1_002);
        // Eight later ones and it is forgotten.
        for _ in 0..8 {
            c.exchanged(1_020, 90);
        }
        assert_eq!(c.offset_ms(), 1_020);
        // The device's clock was set: what came before says nothing now.
        c.exchanged(-59_000, 500);
        assert_eq!(c.offset_ms(), -59_000);
        c.welcomed(1_000);
        assert_eq!(c.offset_ms(), 1_000);
    }

    #[test]
    fn bodies_round_trip_as_json() {
        let item = json!({"kind": "song", "youtube_id": "abc", "title": "T", "artist": "A", "artwork_url": "", "duration_ms": 1000});
        let cases = [
            json!({"kind": "presence", "mode": "music", "item": item, "position_ms": 5, "at_server_ms": 6, "playing": true, "rate_permille": 1000, "queue_length": 3, "volume_percent": 50}),
            json!({"kind": "handoff_request", "nonce": hex(&[4u8; 16]), "source_device_id": hex(&[5u8; 16])}),
            json!({"kind": "handoff_state", "nonce": hex(&[4u8; 16]), "target_device_id": hex(&[5u8; 16]),
                   "queue": [{"occurrence_id": hex(&[6u8; 16]), "kind": "video", "youtube_id": "xyz", "hand_queued": true}],
                   "current_occurrence_id": hex(&[6u8; 16]), "current": item, "position_ms": 1, "at_server_ms": 2,
                   "playing": false, "rate_permille": 1000, "shuffle": true, "unshuffled_order": [hex(&[6u8; 16])],
                   "repeat": "all", "radio_seed": "r"}),
            json!({"kind": "handoff_done", "nonce": hex(&[4u8; 16]), "source_device_id": hex(&[5u8; 16])}),
            json!({"kind": "handoff_play", "nonce": hex(&[4u8; 16]), "target_device_id": hex(&[5u8; 16]),
                   "started_ms": 1_700_000_000_000i64, "heard_ms": 61_000, "scrobbled": true}),
            json!({"kind": "command", "target_device_id": hex(&[5u8; 16]), "action": "open_item", "position_ms": 0,
                   "volume_percent": 0, "item": {"kind": "album", "youtube_id": "MPREb_x", "title": "T", "artist": "A",
                   "artwork_url": "", "duration_ms": 0}, "occurrence_id": null, "to_index": 0, "play_next": false}),
            json!({"kind": "command", "target_device_id": hex(&[5u8; 16]), "action": "queue_move", "position_ms": 0,
                   "volume_percent": 0, "item": null, "occurrence_id": hex(&[6u8; 16]), "to_index": 2, "play_next": false}),
        ];
        for c in cases {
            assert_eq!(body_json(&body_from(&c).unwrap()), c);
        }
        // A request without a nonce gets one.
        let b = body_from(&json!({"kind": "handoff_request", "source_device_id": hex(&[5u8; 16])}))
            .unwrap();
        assert!(matches!(b, Body::HandoffRequest { nonce, .. } if nonce != [0u8; 16]));
        assert!(
            body_from(
                &json!({"kind": "command", "target_device_id": hex(&[5u8; 16]), "action": "dance"})
            )
            .is_err()
        );
    }
}
