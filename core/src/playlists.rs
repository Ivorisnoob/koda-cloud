//! The listener's own playlists (collections.md, "`own_playlists`"): every
//! key a last-writer-wins register, read as playlists whose songs sit at
//! places in a tree (Fugue), so edits made on several devices at once all
//! survive; and the conversion of `playlists`, the whole-playlist registers
//! devices wrote before it.
//!
//! [`Playlists`] holds the registers of both collections as this device has
//! applied them. The app applies every change it pulls of either, reads the
//! playlists back, and asks for the changes that make a playlist read as it
//! now is on the device ([`Playlists::edit`]).

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::{Value, json};

use crate::primitives::{hash_ctx, random};
use crate::{Error, Result};

/// The collection this module merges.
pub const OWN: &str = "own_playlists";
/// The whole-playlist registers it replaces, read only to convert them.
pub const LEGACY: &str = "playlists";

/// The largest change written in one op; a larger edit is split across
/// several. An op holds at most 65,491 bytes (data.md), and this leaves room
/// for the rest of it.
pub const MAX_CHANGE: usize = 48 * 1024;
/// The most songs one playlist may be edited to hold.
pub const MAX_SONGS: usize = 20_000;
/// The most registers kept of each collection.
pub const MAX_REGISTERS: usize = 1_000_000;
/// The longest key kept.
const MAX_KEY: usize = 128;
/// 2001-01-01 in Unix seconds: what `playlists`' `created` counts from.
const REFERENCE_DATE_S: f64 = 978_307_200.0;
/// The context of a converted song's id.
const CTX_CONVERT: &str = "koda-cloud/v1/playlist-convert";
/// The root of a playlist's tree: the start of its song list.
const ROOT: &str = "";

/// A change's clock: its op's `(hlc_ms, hlc_count, device_id)`, ordered as
/// data.md orders ops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Clock {
    /// The op's `hlc_ms`.
    pub ms: i64,
    /// Its `hlc_count`.
    pub count: u32,
    /// The device that wrote it.
    pub device: [u8; 16],
}

/// One key's change.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    /// The key.
    pub key: String,
    /// Its item; `None` when removed.
    pub value: Option<Value>,
    /// Written by converting `playlists`: it loses to every item written
    /// otherwise, whatever their clocks.
    pub converted: bool,
}

impl Item {
    fn new(key: String, value: Option<Value>) -> Item {
        Item {
            key,
            value,
            converted: false,
        }
    }
}

/// How a register's changes are ordered: anything written otherwise after
/// anything converted, then by clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    edited: bool,
    clock: Clock,
}

#[derive(Debug, Clone)]
struct Register {
    item: Option<Value>,
    rank: Rank,
}

/// One collection's registers, in key order.
#[derive(Debug, Clone, Default)]
struct Registers(BTreeMap<String, Register>);

impl Registers {
    /// Takes a key's change when it is newer than the kept one; whether it
    /// was.
    fn set(&mut self, key: &str, item: Option<Value>, rank: Rank) -> Result<bool> {
        let full = self.0.len() >= MAX_REGISTERS;
        match self.0.get_mut(key) {
            Some(r) if r.rank >= rank => Ok(false),
            Some(r) => {
                *r = Register { item, rank };
                Ok(true)
            }
            None if full => Err(Error::LimitReached("playlist registers")),
            None => {
                self.0.insert(key.to_owned(), Register { item, rank });
                Ok(true)
            }
        }
    }

    /// The registers whose key starts with `prefix`, with the rest of it.
    fn under<'a>(&'a self, prefix: &'a str) -> impl Iterator<Item = (&'a str, &'a Register)> + 'a {
        self.0
            .range::<str, _>((std::ops::Bound::Included(prefix), std::ops::Bound::Unbounded))
            .take_while(move |(k, _)| k.starts_with(prefix))
            .map(move |(k, r)| (&k[prefix.len()..], r))
    }

    /// The snapshot body (collections.md, "Snapshots").
    fn body(&self) -> Value {
        let items: Vec<Value> = self
            .0
            .iter()
            .map(|(k, r)| {
                let c = r.rank.clock;
                let mut it = json!({
                    "k": k,
                    "v": r.item.clone().unwrap_or(Value::Null),
                    "c": [c.ms, c.count, hex(&c.device)],
                });
                if !r.rank.edited {
                    it["converted"] = Value::Bool(true);
                }
                it
            })
            .collect();
        json!({ "items": items })
    }

    /// Applies a snapshot body's items, skipping those it cannot read;
    /// returns the keys that changed.
    fn take_body(&mut self, body: &Value) -> Result<Vec<String>> {
        let items = body["items"].as_array().ok_or(Error::Malformed("snapshot body"))?;
        let mut changed = Vec::new();
        for it in items {
            let (Some(k), Some(c)) = (it["k"].as_str(), it["c"].as_array()) else {
                continue;
            };
            let clock = match c.as_slice() {
                [ms, count, device] => {
                    let (Some(ms), Some(count), Some(device)) = (
                        ms.as_i64(),
                        count.as_u64().and_then(|n| u32::try_from(n).ok()),
                        device.as_str().and_then(unhex16),
                    ) else {
                        continue;
                    };
                    Clock { ms, count, device }
                }
                _ => continue,
            };
            if k.len() > MAX_KEY {
                continue;
            }
            let item = match &it["v"] {
                Value::Null => None,
                v => Some(v.clone()),
            };
            let rank = Rank {
                edited: it["converted"] != Value::Bool(true),
                clock,
            };
            if self.set(k, item, rank)? {
                changed.push(k.to_owned());
            }
        }
        Ok(changed)
    }
}

/// A playlist as it reads.
#[derive(Debug, Clone, PartialEq)]
pub struct Playlist {
    /// Its UUID, uppercase.
    pub id: String,
    /// When it was made, ms since the Unix epoch.
    pub created_ms: i64,
    /// Its name; empty when none has arrived.
    pub name: String,
    /// Its description.
    pub summary: Option<String>,
    /// Whether every device keeps its songs for listening offline.
    pub offline: bool,
    /// Its songs in order, each as `likes` writes a song.
    pub songs: Vec<Value>,
}

/// A playlist as the device now has it, to make the account's match it.
#[derive(Debug, Clone, PartialEq)]
pub struct Draft {
    /// When it was made, ms since the Unix epoch; written only for a
    /// playlist the account does not have.
    pub created_ms: i64,
    /// Its name.
    pub name: String,
    /// Its description; empty is none.
    pub summary: Option<String>,
    /// Whether every device keeps its songs offline.
    pub offline: bool,
    /// Its songs in order, each an object with a non-empty `id`.
    pub songs: Vec<Value>,
}

/// Both collections' registers, as this device has applied them.
#[derive(Debug, Clone, Default)]
pub struct Playlists {
    own: Registers,
    legacy: Registers,
}

impl Playlists {
    /// Nothing applied yet.
    pub fn new() -> Playlists {
        Playlists::default()
    }

    fn registers(&mut self, collection: &str) -> Option<&mut Registers> {
        match collection {
            OWN => Some(&mut self.own),
            LEGACY => Some(&mut self.legacy),
            _ => None,
        }
    }

    /// Applies one change of `collection` with its op's clock and returns
    /// the ids of the playlists it changed. A change that cannot be read, or
    /// of another collection, is left alone (collections.md, "Encoding").
    pub fn apply(&mut self, collection: &str, change: &[u8], clock: Clock) -> Result<Vec<String>> {
        let arrays = collection == OWN;
        let Some(regs) = self.registers(collection) else {
            return Ok(Vec::new());
        };
        let Some(items) = items_of(change, arrays) else {
            return Ok(Vec::new());
        };
        let mut changed = Vec::new();
        for it in items {
            let rank = Rank {
                edited: !it.converted,
                clock,
            };
            if regs.set(&it.key, it.value, rank)? {
                changed.push(it.key);
            }
        }
        Ok(playlist_ids(changed))
    }

    /// A snapshot body of `collection` (collections.md, "Snapshots").
    pub fn snapshot(&self, collection: &str) -> Result<Vec<u8>> {
        let regs = match collection {
            OWN => &self.own,
            LEGACY => &self.legacy,
            _ => return Err(Error::Malformed("not a playlist collection")),
        };
        Ok(serde_json::to_vec(&regs.body()).expect("JSON values serialize"))
    }

    /// Applies a snapshot body of `collection`: each item as a change of its
    /// clock. Returns the ids of the playlists it changed.
    pub fn apply_snapshot(&mut self, collection: &str, body: &[u8]) -> Result<Vec<String>> {
        let body: Value = serde_json::from_slice(body).map_err(|_| Error::Malformed("snapshot body"))?;
        let regs = self
            .registers(collection)
            .ok_or(Error::Malformed("not a playlist collection"))?;
        Ok(playlist_ids(regs.take_body(&body)?))
    }

    /// This device's copy, to keep between launches.
    pub fn save(&self) -> Vec<u8> {
        serde_json::to_vec(&json!({ OWN: self.own.body(), LEGACY: self.legacy.body() })).expect("JSON values serialize")
    }

    /// A copy [`Playlists::save`] wrote.
    pub fn load(b: &[u8]) -> Result<Playlists> {
        let v: Value = serde_json::from_slice(b).map_err(|_| Error::Malformed("saved playlists"))?;
        let mut p = Playlists::new();
        p.own.take_body(&v[OWN])?;
        p.legacy.take_body(&v[LEGACY])?;
        Ok(p)
    }

    /// Every playlist shown, in id order.
    pub fn list(&self) -> Vec<Playlist> {
        self.own
            .0
            .keys()
            .filter_map(|k| k.strip_suffix("/created"))
            .filter(|id| valid_uuid(id))
            .filter_map(|id| self.get(id))
            .collect()
    }

    /// One playlist, if it is shown.
    pub fn get(&self, id: &str) -> Option<Playlist> {
        let r = read(&self.own, id);
        Some(Playlist {
            id: id.to_owned(),
            created_ms: r.created_ms?,
            name: r.name.unwrap_or_default(),
            summary: r.summary,
            offline: r.offline,
            songs: r.entries.into_iter().map(|e| e.song).collect(),
        })
    }

    /// The playlists of `playlists` that have nothing in `own_playlists`
    /// yet, each with the items that convert it (collections.md,
    /// "Converting `playlists`").
    pub fn conversions(&self) -> Vec<(String, Vec<Item>)> {
        self.legacy
            .0
            .iter()
            .filter(|(k, _)| valid_uuid(k) && !self.has_own(k))
            .filter_map(|(k, r)| Some((k.clone(), conversion(k, r.item.as_ref()?)?)))
            .collect()
    }

    fn has_own(&self, id: &str) -> bool {
        self.own.under(&format!("{id}/")).next().is_some()
    }

    /// The items that make playlist `id` read as `draft`, or deleted when it
    /// is `None`, in the order to write them: the playlist's conversion from
    /// `playlists` first when it has none, then what differs.
    pub fn edit(&self, id: &str, draft: Option<&Draft>) -> Result<Vec<Item>> {
        if !valid_uuid(id) {
            return Err(Error::Malformed("a playlist id is an uppercase UUID"));
        }
        if let Some(d) = draft {
            if d.songs.len() > MAX_SONGS {
                return Err(Error::LimitReached("songs in a playlist"));
            }
            if d.songs.iter().any(|s| song_id(s).is_none()) {
                return Err(Error::Malformed("a song without an id"));
            }
        }
        let prefix = format!("{id}/");
        let mut scratch = Registers::default();
        for (rest, r) in self.own.under(&prefix) {
            scratch.0.insert(format!("{prefix}{rest}"), r.clone());
        }
        let mut out = Vec::new();
        if scratch.0.is_empty()
            && let Some(conv) = self.legacy.0.get(id).and_then(|r| conversion(id, r.item.as_ref()?))
        {
            let top = Rank {
                edited: true,
                clock: Clock {
                    ms: i64::MAX,
                    count: u32::MAX,
                    device: [0xff; 16],
                },
            };
            for it in &conv {
                scratch.set(&it.key, it.value.clone(), top)?;
            }
            out = conv;
        }
        let cur = read(&scratch, id);
        let Some(d) = draft else {
            if cur.created_ms.is_some() {
                out.push(Item::new(format!("{prefix}created"), None));
            }
            return Ok(out);
        };

        if cur.created_ms.is_none() {
            out.push(Item::new(
                format!("{prefix}created"),
                Some(json!({"created_ms": d.created_ms})),
            ));
        }
        if cur.name.as_deref() != Some(d.name.as_str()) {
            out.push(Item::new(format!("{prefix}name"), Some(json!({"name": d.name}))));
        }
        let summary = d.summary.as_deref().filter(|s| !s.is_empty());
        if cur.summary.as_deref() != summary {
            out.push(Item::new(
                format!("{prefix}summary"),
                summary.map(|s| json!({"summary": s})),
            ));
        }
        if cur.offline != d.offline {
            out.push(Item::new(
                format!("{prefix}offline"),
                Some(json!({"offline": d.offline})),
            ));
        }
        out.extend(song_changes(id, cur, &d.songs));
        Ok(last_of_each_key(out))
    }
}

/// Each key once, at its last place: an edit that converts first may write
/// a key the conversion wrote, and a change names a key at most once.
fn last_of_each_key(items: Vec<Item>) -> Vec<Item> {
    let mut seen = HashSet::new();
    let mut out: Vec<Item> = items
        .into_iter()
        .rev()
        .filter(|it| seen.insert(it.key.clone()))
        .collect();
    out.reverse();
    out
}

/// The songs' changes: a song that stays keeps its entry (the k-th of a
/// video id in the old list matched with the k-th in the new); of those, the
/// longest run in the same order stays where it is and the rest move to new
/// places; the others are added or removed.
fn song_changes(id: &str, cur: Read, songs: &[Value]) -> Vec<Item> {
    let Read {
        entries: old, mut tree, ..
    } = cur;
    let mut seen: HashMap<&str, usize> = HashMap::new();
    let mut old_at: HashMap<(&str, usize), usize> = HashMap::new();
    for (i, e) in old.iter().enumerate() {
        let vid = song_id(&e.song).unwrap_or_default();
        let k = seen.entry(vid).or_default();
        old_at.insert((vid, *k), i);
        *k += 1;
    }
    seen.clear();
    let matched: Vec<Option<usize>> = songs
        .iter()
        .map(|s| {
            let vid = song_id(s).unwrap_or_default();
            let k = seen.entry(vid).or_default();
            let m = old_at.get(&(vid, *k)).copied();
            *k += 1;
            m
        })
        .collect();
    let keep = longest_increasing(&matched.iter().flatten().copied().collect::<Vec<_>>());

    let mut used: HashSet<String> = tree.places.keys().cloned().collect();
    used.extend(old.iter().map(|e| e.id.clone()));
    let mut out = Vec::new();
    let mut prev = ROOT.to_owned();
    for (song, m) in songs.iter().zip(&matched) {
        if let Some(oi) = m
            && keep.contains(oi)
        {
            prev = old[*oi].place.clone();
            continue;
        }
        let (parent, side) = tree.after(&prev);
        let place = fresh(&mut used);
        tree.add(place.clone(), parent.clone(), side);
        out.push(Item::new(format!("{id}/n/{place}"), Some(place_item(&parent, side))));
        let entry = match m {
            Some(oi) => old[*oi].id.clone(),
            None => fresh(&mut used),
        };
        out.push(Item::new(
            format!("{id}/e/{entry}"),
            Some(json!({"song": song, "n": place})),
        ));
        prev = place;
    }
    let moved_or_kept: HashSet<usize> = matched.iter().flatten().copied().collect();
    for (i, e) in old.iter().enumerate() {
        if !moved_or_kept.contains(&i) {
            out.push(Item::new(format!("{id}/e/{}", e.id), None));
        }
    }
    out
}

/// The values of the longest strictly increasing subsequence of `seq`.
fn longest_increasing(seq: &[usize]) -> HashSet<usize> {
    // tails[l]: index in seq of the smallest tail of a run of length l + 1.
    let mut tails: Vec<usize> = Vec::new();
    let mut prev: Vec<Option<usize>> = vec![None; seq.len()];
    for (i, &x) in seq.iter().enumerate() {
        let at = tails.partition_point(|&t| seq[t] < x);
        if at > 0 {
            prev[i] = Some(tails[at - 1]);
        }
        if at == tails.len() {
            tails.push(i);
        } else {
            tails[at] = i;
        }
    }
    let mut out = HashSet::new();
    let mut at = tails.last().copied();
    while let Some(i) = at {
        out.insert(seq[i]);
        at = prev[i];
    }
    out
}

/// A fresh random id, not among `used`.
fn fresh(used: &mut HashSet<String>) -> String {
    loop {
        let id = hex(&random::<8>());
        if used.insert(id.clone()) {
            return id;
        }
    }
}

fn place_item(parent: &str, side: Side) -> Value {
    let s = match side {
        Side::Left => "l",
        Side::Right => "r",
    };
    if parent == ROOT {
        json!({ "s": s })
    } else {
        json!({ "p": parent, "s": s })
    }
}

/// The items that convert one `playlists` item, or none when it holds no
/// playlist: ids derived from the playlist and each song, so two devices
/// converting it write the same items.
fn conversion(id: &str, item: &Value) -> Option<Vec<Item>> {
    let name = item["name"].as_str()?;
    let created_ms = item["created"]
        .as_f64()
        .map(|c| ((c + REFERENCE_DATE_S) * 1000.0).round())
        .filter(|ms| ms.is_finite() && (0.0..9.0e15).contains(ms))
        .map_or(0, |ms| ms as i64);
    let mut out = vec![
        Item::new(format!("{id}/created"), Some(json!({"created_ms": created_ms}))),
        Item::new(format!("{id}/name"), Some(json!({"name": name}))),
    ];
    if let Some(s) = item["summary"].as_str().filter(|s| !s.is_empty()) {
        out.push(Item::new(format!("{id}/summary"), Some(json!({"summary": s}))));
    }
    let mut counts: HashMap<&str, u32> = HashMap::new();
    let mut prev: Option<String> = None;
    for song in item["songs"].as_array().map(Vec::as_slice).unwrap_or_default() {
        let Some(vid) = song_id(song) else { continue };
        let k = counts.entry(vid).or_default();
        let place = converted_id(id, vid, *k);
        *k += 1;
        let parent = prev.as_deref().unwrap_or(ROOT);
        out.push(Item::new(
            format!("{id}/n/{place}"),
            Some(place_item(parent, Side::Right)),
        ));
        out.push(Item::new(
            format!("{id}/e/{place}"),
            Some(json!({"song": song, "n": place})),
        ));
        prev = Some(place);
    }
    for it in &mut out {
        it.converted = true;
    }
    Some(out)
}

/// The id of the `k`-th song with video id `vid` (from 0) of a converted
/// playlist: `hex(SHA-256(ctx("koda-cloud/v1/playlist-convert") || id ||
/// 0x00 || vid || 0x00 || u32(k))[0..8])`.
pub fn converted_id(id: &str, vid: &str, k: u32) -> String {
    hex(&hash_ctx(
        CTX_CONVERT,
        &[id.as_bytes(), &[0], vid.as_bytes(), &[0], &k.to_be_bytes()],
    )[..8])
}

/// Items as changes of at most [`MAX_CHANGE`] bytes, each a JSON array of
/// `{"k", "v"}` objects (with `"converted": true` when converted), in
/// order.
pub fn changes(items: &[Item]) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    for it in items {
        let mut o = json!({"k": it.key, "v": it.value.clone().unwrap_or(Value::Null)});
        if it.converted {
            o["converted"] = Value::Bool(true);
        }
        let one = serde_json::to_vec(&o).expect("JSON values serialize");
        if one.len() + 2 > MAX_CHANGE {
            return Err(Error::LimitReached("a song too large for an op"));
        }
        if !cur.is_empty() && cur.len() + one.len() + 2 > MAX_CHANGE {
            cur.push(b']');
            out.push(std::mem::take(&mut cur));
        }
        cur.push(if cur.is_empty() { b'[' } else { b',' });
        cur.extend_from_slice(&one);
    }
    if !cur.is_empty() {
        cur.push(b']');
        out.push(cur);
    }
    Ok(out)
}

/// The `{"k", "v"}` objects of a change: one, or in `own_playlists` an
/// array of at least one, each key once. `None` when it cannot be read.
fn items_of(change: &[u8], arrays: bool) -> Option<Vec<Item>> {
    let v: Value = serde_json::from_slice(change).ok()?;
    let list = match v {
        Value::Array(a) if arrays && !a.is_empty() => a,
        o @ Value::Object(_) => vec![o],
        _ => return None,
    };
    let mut keys = HashSet::new();
    let mut out = Vec::with_capacity(list.len());
    for it in list {
        let Value::Object(mut o) = it else { return None };
        let Some(Value::String(k)) = o.remove("k") else {
            return None;
        };
        if k.len() > MAX_KEY || !keys.insert(k.clone()) {
            return None;
        }
        let value = match o.remove("v") {
            None | Some(Value::Null) => None,
            Some(v) => Some(v),
        };
        out.push(Item {
            key: k,
            value,
            converted: o.get("converted") == Some(&Value::Bool(true)),
        });
    }
    Some(out)
}

/// The playlist ids of changed keys, each once, in order.
fn playlist_ids(keys: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    keys.into_iter()
        .map(|k| k.split('/').next().unwrap_or_default().to_owned())
        .filter(|id| valid_uuid(id) && seen.insert(id.clone()))
        .collect()
}

/// A song's video id: its non-empty `id`.
fn song_id(song: &Value) -> Option<&str> {
    song.as_object()?.get("id")?.as_str().filter(|id| !id.is_empty())
}

/// A UUID in canonical text form, uppercase.
fn valid_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_digit() || (b'A'..=b'F').contains(&c),
        })
}

/// A place's or song's id: 16 lowercase hex characters.
fn valid_id(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    b.iter()
        .flat_map(|x| [D[usize::from(x >> 4)] as char, D[usize::from(x & 15)] as char])
        .collect()
}

fn unhex16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Left,
    Right,
}

/// A playlist's places: each one's parent and side, and each place's
/// children on either side in id order.
#[derive(Debug, Clone, Default)]
struct Tree {
    places: HashMap<String, (String, Side)>,
    kids: HashMap<String, (Vec<String>, Vec<String>)>,
}

impl Tree {
    fn add(&mut self, id: String, parent: String, side: Side) {
        let k = self.kids.entry(parent.clone()).or_default();
        let list = match side {
            Side::Left => &mut k.0,
            Side::Right => &mut k.1,
        };
        let at = list.binary_search(&id).unwrap_or_else(|i| i);
        list.insert(at, id.clone());
        self.places.insert(id, (parent, side));
    }

    /// The places reachable from the root, in the tree's order: for each
    /// place, its left children, itself, its right children. Without
    /// recursion, so a long list cannot exhaust the stack.
    fn order(&self) -> Vec<&str> {
        enum Step<'a> {
            Enter(&'a str),
            Emit(&'a str),
        }
        let mut out = Vec::with_capacity(self.places.len());
        let mut stack = vec![Step::Enter(ROOT)];
        while let Some(step) = stack.pop() {
            match step {
                Step::Emit(p) => {
                    if p != ROOT {
                        out.push(p);
                    }
                }
                Step::Enter(p) => {
                    let (left, right) = match self.kids.get(p) {
                        Some((l, r)) => (l.as_slice(), r.as_slice()),
                        None => (&[][..], &[][..]),
                    };
                    stack.extend(right.iter().rev().map(|c| Step::Enter(c)));
                    stack.push(Step::Emit(p));
                    stack.extend(left.iter().rev().map(|c| Step::Enter(c)));
                }
            }
        }
        out
    }

    /// Where a new place goes to come right after `after` in the order: on
    /// its right when it has nothing there, else on the left of the place
    /// that follows it (Fugue).
    fn after(&self, after: &str) -> (String, Side) {
        let Some(first) = self.kids.get(after).and_then(|k| k.1.first()) else {
            return (after.to_owned(), Side::Right);
        };
        let mut c = first;
        for _ in 0..=self.places.len() {
            match self.kids.get(c.as_str()).and_then(|k| k.0.first()) {
                Some(l) => c = l,
                None => break,
            }
        }
        (c.clone(), Side::Left)
    }
}

/// A song at a place.
#[derive(Debug, Clone)]
struct Entry {
    id: String,
    place: String,
    song: Value,
}

/// What one playlist's registers say.
#[derive(Debug, Default)]
struct Read {
    created_ms: Option<i64>,
    name: Option<String>,
    summary: Option<String>,
    offline: bool,
    /// Its songs in order, each at a place in the tree.
    entries: Vec<Entry>,
    tree: Tree,
}

/// Reads playlist `id` from its registers. Items that cannot be read change
/// nothing shown.
fn read(regs: &Registers, id: &str) -> Read {
    let prefix = format!("{id}/");
    let mut r = Read::default();
    let mut entries: Vec<Entry> = Vec::new();
    for (rest, reg) in regs.under(&prefix) {
        let Some(item) = reg.item.as_ref() else { continue };
        match rest {
            "created" => r.created_ms = item["created_ms"].as_i64(),
            "name" => r.name = item["name"].as_str().map(str::to_owned),
            "summary" => r.summary = item["summary"].as_str().filter(|s| !s.is_empty()).map(str::to_owned),
            "offline" => r.offline = item["offline"].as_bool().unwrap_or(false),
            _ => {
                if let Some(place) = rest.strip_prefix("n/").filter(|p| valid_id(p)) {
                    let side = match item["s"].as_str() {
                        Some("l") => Side::Left,
                        Some("r") => Side::Right,
                        _ => continue,
                    };
                    let parent = match &item["p"] {
                        Value::Null => ROOT,
                        Value::String(p) if valid_id(p) => p.as_str(),
                        _ => continue,
                    };
                    r.tree.add(place.to_owned(), parent.to_owned(), side);
                } else if let Some(entry) = rest.strip_prefix("e/").filter(|e| valid_id(e)) {
                    let (Some(place), Some(_)) = (item["n"].as_str().filter(|n| valid_id(n)), song_id(&item["song"]))
                    else {
                        continue;
                    };
                    entries.push(Entry {
                        id: entry.to_owned(),
                        place: place.to_owned(),
                        song: item["song"].clone(),
                    });
                }
            }
        }
    }
    // Entries came in id order; group them by place, then lay them out in
    // the tree's order.
    let mut at: HashMap<String, Vec<Entry>> = HashMap::new();
    for e in entries {
        at.entry(e.place.clone()).or_default().push(e);
    }
    for p in r.tree.order() {
        if let Some(list) = at.remove(p) {
            r.entries.extend(list);
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    const P: &str = "0B9D3C1A-7E2F-4A5B-9C8D-1E2F3A4B5C6D";

    fn song(id: &str) -> Value {
        json!({"id": id, "title": format!("Song {id}")})
    }

    fn ids(p: &Playlist) -> Vec<String> {
        p.songs.iter().map(|s| s["id"].as_str().unwrap().to_owned()).collect()
    }

    fn draft(name: &str, songs: &[&str]) -> Draft {
        Draft {
            created_ms: 1_000,
            name: name.to_owned(),
            summary: None,
            offline: false,
            songs: songs.iter().map(|s| song(s)).collect(),
        }
    }

    /// One device: its copy, its clock, and every change it wrote.
    struct Device {
        p: Playlists,
        id: [u8; 16],
        ms: i64,
        log: Vec<(Vec<u8>, Clock)>,
    }

    impl Device {
        fn new(n: u8) -> Device {
            Device {
                p: Playlists::new(),
                id: [n; 16],
                ms: 0,
                log: Vec::new(),
            }
        }

        fn write(&mut self, items: &[Item]) {
            for c in changes(items).unwrap() {
                assert!(c.len() <= MAX_CHANGE);
                self.ms += 1;
                let clock = Clock {
                    ms: self.ms,
                    count: 0,
                    device: self.id,
                };
                self.p.apply(OWN, &c, clock).unwrap();
                self.log.push((c, clock));
            }
        }

        fn edit(&mut self, name: &str, songs: &[&str]) {
            let items = self.p.edit(P, Some(&draft(name, songs))).unwrap();
            self.write(&items);
        }

        fn take(&mut self, other: &Device) {
            for (c, clock) in &other.log {
                self.p.apply(OWN, c, *clock).unwrap();
                self.ms = self.ms.max(clock.ms);
            }
        }

        fn songs(&self) -> Vec<String> {
            ids(&self.p.get(P).unwrap())
        }
    }

    fn strs(v: &[String]) -> Vec<&str> {
        v.iter().map(String::as_str).collect()
    }

    #[test]
    fn edits_read_back() {
        let mut d = Device::new(1);
        d.edit("Mix", &["a", "b", "c"]);
        assert_eq!(d.songs(), ["a", "b", "c"]);
        d.edit("Mix", &["c", "a", "x", "b"]);
        assert_eq!(d.songs(), ["c", "a", "x", "b"]);
        d.edit("Mix", &["a", "a", "b"]);
        assert_eq!(d.songs(), ["a", "a", "b"]);
        d.edit("Mix", &["a", "b", "a"]);
        assert_eq!(d.songs(), ["a", "b", "a"]);
        // Nothing differs: nothing to write.
        assert!(d.p.edit(P, Some(&draft("Mix", &["a", "b", "a"]))).unwrap().is_empty());
        let mut with = draft("Mix", &["a"]);
        with.summary = Some("Late nights".into());
        with.offline = true;
        let items = d.p.edit(P, Some(&with)).unwrap();
        d.write(&items);
        let p = d.p.get(P).unwrap();
        assert_eq!(
            (p.summary.as_deref(), p.offline, p.created_ms),
            (Some("Late nights"), true, 1_000)
        );
        let items = d.p.edit(P, None).unwrap();
        d.write(&items);
        assert!(d.p.get(P).is_none());
        assert!(d.p.list().is_empty());
    }

    #[test]
    fn songs_added_at_one_point_on_two_devices_do_not_interleave() {
        let (mut a, mut b) = (Device::new(1), Device::new(2));
        a.edit("Mix", &["x", "y"]);
        b.take(&a);
        a.edit("Mix", &["x", "a1", "a2", "a3", "y"]);
        b.edit("Mix", &["x", "b1", "b2", "b3", "y"]);
        a.take(&b);
        b.take(&a);
        let got = a.songs();
        assert_eq!(got, b.songs());
        assert_eq!(got.len(), 8);
        assert_eq!((got[0].as_str(), got[7].as_str()), ("x", "y"));
        let joined = strs(&got).join(",");
        assert!(joined.contains("a1,a2,a3") && joined.contains("b1,b2,b3"), "{joined}");
    }

    #[test]
    fn a_song_moved_on_two_devices_is_there_once() {
        let (mut a, mut b) = (Device::new(1), Device::new(2));
        a.edit("Mix", &["a", "b", "c", "d"]);
        b.take(&a);
        a.edit("Mix", &["b", "c", "d", "a"]);
        b.edit("Mix", &["b", "a", "c", "d"]);
        a.take(&b);
        b.take(&a);
        assert_eq!(a.songs(), b.songs());
        let got = a.songs();
        assert_eq!(got.len(), 4);
        assert_eq!(got.iter().filter(|s| *s == "a").count(), 1);
    }

    #[test]
    fn a_rename_and_a_reorder_both_survive() {
        let (mut a, mut b) = (Device::new(1), Device::new(2));
        a.edit("Mix", &["a", "b", "c"]);
        b.take(&a);
        a.edit("Night mix", &["a", "b", "c"]);
        b.edit("Mix", &["c", "b", "a"]);
        a.take(&b);
        b.take(&a);
        for d in [&a, &b] {
            let p = d.p.get(P).unwrap();
            assert_eq!(
                (p.name.as_str(), ids(&p)),
                ("Night mix", vec!["c".to_owned(), "b".into(), "a".into()])
            );
        }
    }

    #[test]
    fn a_removal_and_an_add_both_survive() {
        let (mut a, mut b) = (Device::new(1), Device::new(2));
        a.edit("Mix", &["a", "b", "c", "d"]);
        b.take(&a);
        a.edit("Mix", &["a", "c", "d"]);
        b.edit("Mix", &["a", "b", "c", "d", "e"]);
        a.take(&b);
        b.take(&a);
        assert_eq!(a.songs(), ["a", "c", "d", "e"]);
        assert_eq!(b.songs(), a.songs());
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n.max(1) as u64) as usize
        }
    }

    /// Random edits on three devices that exchange changes now and then end
    /// the same on every device, and the same again when every change is
    /// applied to a new copy in another order.
    #[test]
    fn devices_converge_whatever_the_order() {
        for seed in 1..=12u64 {
            let mut r = Rng(0x9e37_79b9_7f4a_7c15 ^ seed);
            let mut devs = [Device::new(1), Device::new(2), Device::new(3)];
            devs[0].edit("Mix", &["s0", "s1", "s2", "s3"]);
            for _ in 0..120 {
                let i = r.below(3);
                if r.below(4) == 0 {
                    let j = r.below(3);
                    if i != j {
                        let (lo, hi) = devs.split_at_mut(i.max(j));
                        let (to, from) = if i < j {
                            (&mut lo[i], &hi[0])
                        } else {
                            (&mut hi[0], &lo[j])
                        };
                        to.take(from);
                    }
                    continue;
                }
                let Some(p) = devs[i].p.get(P) else { continue };
                let mut songs = ids(&p);
                let mut name = p.name.clone();
                match r.below(4) {
                    0 => {
                        let at = r.below(songs.len() + 1);
                        songs.insert(at, format!("s{}", r.below(12)));
                    }
                    1 if !songs.is_empty() => {
                        songs.remove(r.below(songs.len()));
                    }
                    2 if songs.len() > 1 => {
                        let s = songs.remove(r.below(songs.len()));
                        let at = r.below(songs.len() + 1);
                        songs.insert(at, s);
                    }
                    _ => name = format!("Mix {}", r.below(5)),
                }
                devs[i].edit(&name, &strs(&songs));
            }
            let logs: Vec<(Vec<u8>, Clock)> = devs.iter().flat_map(|d| d.log.clone()).collect();
            for d in devs.iter_mut() {
                for (c, clock) in &logs {
                    d.p.apply(OWN, c, *clock).unwrap();
                }
            }
            let want = devs[0].p.get(P);
            for d in &devs[1..] {
                assert_eq!(d.p.get(P), want, "seed {seed}");
            }
            let mut shuffled = logs.clone();
            for i in (1..shuffled.len()).rev() {
                shuffled.swap(i, r.below(i + 1));
            }
            let mut fresh = Playlists::new();
            for (c, clock) in &shuffled {
                fresh.apply(OWN, c, *clock).unwrap();
            }
            assert_eq!(fresh.get(P), want, "seed {seed}, shuffled");
        }
    }

    fn legacy_change() -> Vec<u8> {
        serde_json::to_vec(&json!({"k": P, "v": {
            "name": "Old mix",
            "summary": "From before",
            "created": 786_000_000.5,
            "songs": [song("a"), song("b"), {"title": "no id"}, song("a")],
        }}))
        .unwrap()
    }

    fn legacy_clock() -> Clock {
        Clock {
            ms: 5,
            count: 0,
            device: [9; 16],
        }
    }

    #[test]
    fn converting_gives_the_same_items_on_every_device() {
        let (mut a, mut b) = (Device::new(1), Device::new(2));
        for d in [&mut a, &mut b] {
            assert_eq!(d.p.apply(LEGACY, &legacy_change(), legacy_clock()).unwrap(), [P]);
        }
        let (ca, cb) = (a.p.conversions(), b.p.conversions());
        assert_eq!(ca, cb);
        assert_eq!(ca.len(), 1);
        a.write(&ca[0].1);
        b.write(&cb[0].1);
        a.take(&b);
        b.take(&a);
        for d in [&a, &b] {
            let p = d.p.get(P).unwrap();
            assert_eq!(ids(&p), ["a", "b", "a"]);
            assert_eq!(
                (p.name.as_str(), p.summary.as_deref()),
                ("Old mix", Some("From before"))
            );
            assert_eq!(p.created_ms, 1_764_307_200_500);
            assert!(d.p.conversions().is_empty());
        }
        // The k-th song with a video id, as the spec writes it.
        let mut h = Sha256::new();
        h.update(b"koda-cloud/v1/playlist-convert\0");
        h.update(P.as_bytes());
        h.update([0]);
        h.update(b"a");
        h.update([0, 0, 0, 0, 1]);
        assert_eq!(converted_id(P, "a", 1), hex::encode(&h.finalize()[..8]));
    }

    #[test]
    fn an_edit_converts_first() {
        let (mut a, mut b) = (Device::new(1), Device::new(2));
        for d in [&mut a, &mut b] {
            d.p.apply(LEGACY, &legacy_change(), legacy_clock()).unwrap();
        }
        // a edits before converting; b converts on its own.
        let items = a.p.edit(P, Some(&draft("Old mix", &["a", "b", "a", "c"]))).unwrap();
        assert_eq!(items[0].key, format!("{P}/created"));
        assert!(items[0].converted);
        a.write(&items);
        let conv = b.p.conversions();
        b.write(&conv[0].1);
        a.take(&b);
        b.take(&a);
        assert_eq!(a.songs(), ["a", "b", "a", "c"]);
        assert_eq!(b.songs(), a.songs());
        // The draft has no description: the edit removed the converted one.
        assert_eq!(a.p.get(P).unwrap().summary, None);
    }

    /// b converts later than a converted and edited, before they sync: the
    /// conversion is the same playlist from before, and must not undo a's
    /// rename, removal and move.
    #[test]
    fn a_late_conversion_never_undoes_an_edit() {
        let (mut a, mut b) = (Device::new(1), Device::new(2));
        for d in [&mut a, &mut b] {
            d.p.apply(LEGACY, &legacy_change(), legacy_clock()).unwrap();
        }
        let conv = a.p.conversions();
        a.write(&conv[0].1);
        a.edit("Renamed", &["a", "b"]);
        assert_eq!(a.songs(), ["a", "b"]);
        b.ms = 1_000;
        let conv = b.p.conversions();
        b.write(&conv[0].1);
        a.take(&b);
        b.take(&a);
        for d in [&a, &b] {
            let p = d.p.get(P).unwrap();
            assert_eq!(
                (p.name.as_str(), ids(&p)),
                ("Renamed", vec!["a".to_owned(), "b".into()])
            );
        }
        // The rank survives a snapshot: restored, the conversion still loses.
        let mut restored = Playlists::new();
        restored.apply_snapshot(OWN, &b.p.snapshot(OWN).unwrap()).unwrap();
        for (c, clock) in &b.log {
            restored.apply(OWN, c, *clock).unwrap();
        }
        assert_eq!(restored.get(P), a.p.get(P));
    }

    #[test]
    fn snapshots_and_saved_copies_read_the_same() {
        let mut d = Device::new(1);
        d.edit("Mix", &["a", "b", "c"]);
        d.edit("Mix", &["c", "a"]);
        d.p.apply(LEGACY, &legacy_change(), legacy_clock()).unwrap();
        let loaded = Playlists::load(&d.p.save()).unwrap();
        assert_eq!(loaded.get(P), d.p.get(P));
        assert_eq!(loaded.save(), d.p.save());
        let mut restored = Playlists::new();
        restored.apply_snapshot(OWN, &d.p.snapshot(OWN).unwrap()).unwrap();
        restored.apply_snapshot(LEGACY, &d.p.snapshot(LEGACY).unwrap()).unwrap();
        assert_eq!(restored.get(P), d.p.get(P));
        // The ops a snapshot covers change nothing when applied again.
        for (c, clock) in &d.log {
            assert!(restored.apply(OWN, c, *clock).unwrap().is_empty());
        }
        let body: Value = serde_json::from_slice(&d.p.snapshot(OWN).unwrap()).unwrap();
        let keys: Vec<&str> = body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["k"].as_str().unwrap())
            .collect();
        assert!(keys.windows(2).all(|w| w[0] < w[1]), "key order");
        assert!(d.p.snapshot("likes").is_err());
    }

    #[test]
    fn a_long_list_splits_across_ops_and_reads_without_recursion() {
        let names: Vec<String> = (0..5_000).map(|i| format!("v{i:05}")).collect();
        let mut d = Device::new(1);
        d.edit("Long", &strs(&names));
        assert!(d.log.len() > 1);
        let mut other = Device::new(2);
        other.take(&d);
        assert_eq!(other.songs(), names);
        let mut more = names.clone();
        more.insert(2_500, "middle".into());
        d.edit("Long", &strs(&more));
        assert_eq!(d.songs(), more);
        assert!(d.p.edit(P, Some(&draft("Long", &vec!["x"; MAX_SONGS + 1]))).is_err());
    }

    fn put(p: &mut Playlists, items: Value, ms: i64) -> Vec<String> {
        let clock = Clock {
            ms,
            count: 0,
            device: [7; 16],
        };
        p.apply(OWN, &serde_json::to_vec(&items).unwrap(), clock).unwrap()
    }

    #[test]
    fn songs_at_places_off_the_tree_are_not_shown() {
        let mut p = Playlists::new();
        let k = |rest: &str| format!("{P}/{rest}");
        put(
            &mut p,
            json!([
                {"k": k("created"), "v": {"created_ms": 1}},
                {"k": k("n/aaaaaaaaaaaaaaaa"), "v": {"s": "r"}},
                {"k": k("e/0000000000000001"), "v": {"song": song("root"), "n": "aaaaaaaaaaaaaaaa"}},
                {"k": k("n/bbbbbbbbbbbbbbbb"), "v": {"p": "cccccccccccccccc", "s": "r"}},
                {"k": k("e/0000000000000002"), "v": {"song": song("orphan"), "n": "bbbbbbbbbbbbbbbb"}},
                {"k": k("n/dddddddddddddddd"), "v": {"p": "dddddddddddddddd", "s": "l"}},
                {"k": k("e/0000000000000003"), "v": {"song": song("loop"), "n": "dddddddddddddddd"}},
                {"k": k("e/0000000000000004"), "v": {"song": {"title": "no id"}, "n": "aaaaaaaaaaaaaaaa"}},
                {"k": k("future/kind"), "v": {"x": 1}},
            ]),
            1,
        );
        assert_eq!(ids(&p.get(P).unwrap()), ["root"]);
        // The missing parent arrives: the orphan is placed, after its parent.
        put(
            &mut p,
            json!([{"k": k("n/cccccccccccccccc"), "v": {"p": "aaaaaaaaaaaaaaaa", "s": "r"}}]),
            2,
        );
        assert_eq!(ids(&p.get(P).unwrap()), ["root", "orphan"]);
        // A key of a kind not known yet is kept, for snapshots.
        assert!(
            String::from_utf8(p.snapshot(OWN).unwrap())
                .unwrap()
                .contains("future/kind")
        );
    }

    #[test]
    fn changes_that_cannot_be_read_are_left_alone() {
        let mut d = Device::new(1);
        d.edit("Mix", &["a"]);
        let before = d.p.save();
        let k = format!("{P}/name");
        let long = format!("{P}/{}", "x".repeat(MAX_KEY));
        for bad in [
            json!([]),
            json!([{"k": k, "v": {"name": "A"}}, {"k": k, "v": {"name": "B"}}]),
            json!([{"k": k, "v": {"name": "A"}}, 5]),
            json!([{"v": {"name": "A"}}]),
            json!([{"k": long, "v": {"name": "A"}}]),
            json!("text"),
        ] {
            assert!(put(&mut d.p, bad, 100).is_empty());
        }
        assert!(
            d.p.apply(
                OWN,
                b"{not json",
                Clock {
                    ms: 100,
                    count: 0,
                    device: [1; 16]
                }
            )
            .unwrap()
            .is_empty()
        );
        // playlists takes one object per change, never an array.
        let arr = serde_json::to_vec(&json!([{"k": P, "v": {"name": "x"}}])).unwrap();
        assert!(d.p.apply(LEGACY, &arr, legacy_clock()).unwrap().is_empty());
        assert!(d.p.apply("likes", &arr, legacy_clock()).unwrap().is_empty());
        assert_eq!(d.p.save(), before);
        // An older change than the kept one is dropped, a removal included.
        assert!(put(&mut d.p, json!({"k": format!("{P}/created"), "v": null}), 0).is_empty());
        assert!(d.p.get(P).is_some());
    }

    #[test]
    fn mutated_changes_and_bodies_never_panic() {
        let mut d = Device::new(1);
        d.edit("Mix", &["a", "b", "c"]);
        d.edit("Mix", &["c", "a", "d"]);
        let mut r = Rng(0x2545_f491_4f6c_dd1d);
        let mut inputs: Vec<Vec<u8>> = d.log.iter().map(|(c, _)| c.clone()).collect();
        inputs.push(d.p.snapshot(OWN).unwrap());
        inputs.push(d.p.save());
        for input in &inputs {
            for _ in 0..1_500 {
                let mut m = input.clone();
                let i = r.below(m.len());
                m[i] ^= (r.next() as u8) | 1;
                if r.below(3) == 0 {
                    m.truncate(r.below(m.len() + 1));
                }
                let mut p = d.p.clone();
                let clock = Clock {
                    ms: 50,
                    count: 0,
                    device: [3; 16],
                };
                let _ = p.apply(OWN, &m, clock);
                let _ = p.apply(LEGACY, &m, clock);
                let _ = p.apply_snapshot(OWN, &m);
                let _ = Playlists::load(&m);
                let _ = p.list();
                let _ = p.conversions();
            }
        }
    }

    #[test]
    fn longest_increasing_keeps_the_longest_run() {
        let got = longest_increasing(&[3, 0, 1, 4, 2]);
        assert_eq!(got.len(), 3);
        assert!(got.contains(&0) && got.contains(&1));
        assert!(longest_increasing(&[]).is_empty());
    }
}
