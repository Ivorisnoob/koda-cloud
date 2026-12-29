//! Friends, activity, rooms, shared playlists and blends (friends.md), as
//! one engine the apps drive: it says which request to send next, takes the
//! answers and live frames, and gives the whole state to draw. The apps hold
//! none of the protocol (client/README.md, "Friends").
//!
//! - this file: what is kept, the `friends` collection, and the loop of
//!   requests and answers.
//! - `act`: what the person does.
//! - `mail`: what arrives: letters, welcomes, commits and group messages.
//! - `groups`: who should be in this account's groups, and the commits that
//!   make it so.
//! - `letters`: letters as the store and the apps hold them.
//! - `view`: the state the apps draw.

mod act;
mod data;
mod groups;
mod letters;
mod mail;
#[cfg(test)]
mod room_tests;
mod view;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use koda_core::chain::Chain;
use koda_core::friends::card;
use koda_core::friends::group::{Groups, Me};
use koda_core::friends::seal;
use koda_core::friends::social::{FriendHello, Profile};
use koda_core::pb::Enc;
use koda_core::playlists::Playlists;
use koda_core::{Error, Result, random, sig};
use serde_json::{Value, json};
use x25519_dalek::StaticSecret;

use crate::account::{Account, Change, KeyState};
use crate::codec::{array, b32, b64, hex, read, unb64, unhex};
use crate::live;
use data::{
    ACTIVITY, Data, Friend, Incoming, Invite, Job, Outgoing, PLAYLIST, Pin, ROOM, Register,
};

/// The collection the account's devices share (friends.md).
pub const COLLECTION: &str = "friends";

const MINUTE: i64 = 60 * 1000;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;
/// One-time key packages kept on the server, and when to top them up.
const PACKAGES: u32 = 20;
const PACKAGES_LOW: u32 = 8;
/// Packages are valid for 84 days; new ones go up well before that.
const PACKAGES_AGE: i64 = 60 * DAY;
const LAST_RESORT_AGE: i64 = 30 * DAY;
/// The longest a failing request waits before it is tried again.
const MAX_WAIT: i64 = HOUR;
/// Letters remembered, so none is taken twice.
const LETTERS: usize = 500;
/// The most messages an app passes on between two saves is half of this
/// (client/README.md, "The loop").
const UNSAVED: u64 = 16;

type Id = [u8; 16];

fn id(s: &str) -> Result<Id> {
    array(&unhex(s)?, "a 16-byte id")
}

fn key32(s: &str) -> Result<[u8; 32]> {
    array(&unhex(s)?, "a 32-byte key")
}

/// An id in a URL.
fn url(s: &str) -> Result<String> {
    Ok(b32(&id(s)?))
}

/// Text from someone else, without the characters that could break out of
/// its line or turn the text around it.
fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(*c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{2028}' | '\u{2029}')
        })
        .collect::<String>()
        .trim()
        .to_owned()
}

/// `s` cut to at most `max` bytes, at a character.
fn cut(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// What a request is for, so its answer can be taken.
#[derive(Debug, Clone, PartialEq)]
enum What {
    Friends,
    Card,
    Packages { one_time: u32, last_resort: bool },
    Mail,
    Ack(u64),
    Chain(String),
    Hello(String),
    Job,
    MakeGroup(String),
    Commit(String),
    Claim(String, Vec<String>),
    Kept(String),
}

impl What {
    /// The name its failures are counted under.
    fn key(&self) -> String {
        match self {
            What::Friends => "friends".into(),
            What::Card => "card".into(),
            What::Packages { .. } => "packages".into(),
            What::Mail => "mail".into(),
            What::Ack(_) => "ack".into(),
            What::Chain(a) => format!("chain:{a}"),
            What::Hello(a) => format!("hello:{a}"),
            What::Job => "job".into(),
            What::MakeGroup(g) => format!("make:{g}"),
            What::Commit(g) => format!("commit:{g}"),
            What::Claim(a, _) => format!("claim:{a}"),
            What::Kept(g) => format!("kept:{g}"),
        }
    }
}

#[derive(Debug, Clone)]
struct Request {
    what: What,
    method: &'static str,
    path: String,
    body: Option<Vec<u8>>,
}

fn request(
    what: What,
    method: &'static str,
    path: impl Into<String>,
    body: Option<Vec<u8>>,
) -> Option<Request> {
    Some(Request {
        what,
        method,
        path: path.into(),
        body,
    })
}

/// A mail item as the server gave it.
#[derive(Debug, Clone)]
struct Mail {
    n: u64,
    kind: u64,
    from: String,
    from_device: String,
    letter_id: String,
    group: String,
    group_kind: u64,
    body: Vec<u8>,
}

/// One account's friends.
pub struct Friends {
    data: Data,
    groups: Groups,
    /// Shared playlists, read from `data.shared` when first needed.
    lists: HashMap<String, Playlists>,
    mail: VecDeque<Mail>,
    flight: Option<(u64, Request)>,
    next_id: u64,
    need_friends: bool,
    need_mail: bool,
    /// `mail_after` in the store last saved: what may be acknowledged.
    saved_after: u64,
    events: Vec<Value>,
    frames: Vec<String>,
    /// Key packages claimed and not used yet, by device.
    packages: HashMap<String, Vec<u8>>,
    /// Chains already fetched for a mail item.
    looked: HashSet<(u64, String)>,
    /// Who is in the groups may have changed since `met` was brought up to
    /// date.
    members_changed: bool,
    /// Groups this process has sent to, so a crash that lost the last
    /// counters skips past them.
    warm: HashSet<String>,
    /// It has skipped just now: only a save keeps the next process from
    /// skipping to the same place.
    skipped: bool,
    /// Mail waits for this account's own chain, from this head, until then.
    own_chain: Option<(u64, i64)>,
    /// When the loop first ran, when a register was last written, and when
    /// the listener last took someone out of something.
    opened_ms: Option<i64>,
    wrote_ms: i64,
    took_out_ms: i64,
    /// How many pulls had ended, and when, as another of this account's
    /// devices was last seen to change one of its groups.
    seen: HashMap<String, (u64, i64)>,
    follow: act::Follow,
}

/// What a call gives back.
pub struct Outcome {
    /// Events, in order.
    pub events: Vec<Value>,
    /// Live frames to send, in base64.
    pub frames: Vec<String>,
    /// The store has to be kept before the frames go out.
    pub save: bool,
}

fn me(a: &Account) -> Me<'_> {
    Me {
        account_id: a.account_id(),
        device_id: a.device_id(),
        dsk: a.dsk(),
    }
}

/// Whether this is the account's only device.
fn alone(a: &Account) -> bool {
    let me = a.device_id();
    a.chain()
        .is_none_or(|c| c.active_devices().all(|d| d.device.id == me))
}

impl Friends {
    /// The engine of an account, from what [`Friends::save`] gave. A store
    /// that does not open is dropped: everything in it can be fetched or
    /// made again.
    pub fn open(a: &Account, store: Option<&str>) -> Friends {
        let (mut data, groups) = store
            .and_then(|s| Friends::unseal(a, s).ok())
            .unwrap_or_default();
        // What a room was last told may have gone out after the last save, and
        // its members take only a higher version: skip as many as `encrypt`
        // does counters.
        if let Some(r) = data.room.as_mut().filter(|r| r.hosting) {
            r.version += UNSAVED;
        }
        Friends {
            saved_after: data.mail_after,
            data,
            groups,
            lists: HashMap::new(),
            mail: VecDeque::new(),
            flight: None,
            next_id: 0,
            need_friends: true,
            need_mail: true,
            events: Vec::new(),
            frames: Vec::new(),
            packages: HashMap::new(),
            looked: HashSet::new(),
            members_changed: true,
            warm: HashSet::new(),
            skipped: false,
            own_chain: None,
            opened_ms: None,
            wrote_ms: 0,
            took_out_ms: 0,
            seen: HashMap::new(),
            follow: act::Follow::default(),
        }
    }

    fn unseal(a: &Account, store: &str) -> Result<(Data, Groups)> {
        let plain = seal::open_store(a.dsk(), &a.account_id(), &a.device_id(), &unb64(store)?)?;
        let bad = || Error::Malformed("friends store");
        let (len, rest) = plain.split_first_chunk::<8>().ok_or_else(bad)?;
        let len = usize::try_from(u64::from_be_bytes(*len)).map_err(|_| bad())?;
        if len > rest.len() {
            return Err(bad());
        }
        let data = serde_json::from_slice(&rest[..len]).map_err(|_| bad())?;
        Ok((data, Groups::load(&rest[len..])?))
    }

    /// Everything, sealed under a key only this device's DSK gives.
    pub fn save(&mut self, a: &Account) -> Result<String> {
        for (g, list) in &self.lists {
            if let Some(s) = self.data.shared.get_mut(g) {
                s.state = String::from_utf8(list.save())
                    .map_err(|_| Error::Malformed("shared playlist"))?;
            }
        }
        let data = zeroize::Zeroizing::new(serde_json::to_vec(&self.data).expect("serializable"));
        let groups = self.groups.save();
        let mut plain = zeroize::Zeroizing::new(Vec::with_capacity(8 + data.len() + groups.len()));
        plain.extend_from_slice(&(data.len() as u64).to_be_bytes());
        plain.extend_from_slice(&data);
        plain.extend_from_slice(&groups);
        let sealed = seal::seal_store(a.dsk(), &a.account_id(), &a.device_id(), &plain)?;
        self.saved_after = self.data.mail_after;
        Ok(b64(&sealed))
    }

    /// The state's version, which rises with every change.
    pub fn version(&self) -> u64 {
        self.data.version
    }

    fn changed(&mut self) {
        self.data.version += 1;
        if !self.events.iter().any(|e| e["type"] == "changed") {
            self.events.push(json!({"type": "changed"}));
        }
    }

    fn event(&mut self, e: Value) {
        self.data.version += 1;
        self.events.push(e);
    }

    /// The events and frames since the last call that gave any.
    pub fn take(&mut self) -> Outcome {
        Outcome {
            events: std::mem::take(&mut self.events),
            frames: std::mem::take(&mut self.frames),
            save: std::mem::take(&mut self.skipped),
        }
    }

    /// Whether another run of the loop is worth starting.
    pub fn waiting(&self) -> bool {
        self.need_mail || self.need_friends
    }

    /// Says there may be something to fetch.
    pub fn wake(&mut self, reason: &str) {
        match reason {
            "mail" => self.need_mail = true,
            "friends" => self.need_friends = true,
            "chain" => {
                self.own_chain = None;
                self.need_friends = true;
            }
            _ => {
                self.need_friends = true;
                self.need_mail = true;
            }
        }
    }

    // --- The `friends` collection

    fn reg(&self, key: &str) -> Option<&Value> {
        self.data
            .registers
            .get(key)
            .map(|r| &r.v)
            .filter(|v| !v.is_null())
    }

    fn regs<'a>(&'a self, prefix: &'a str) -> impl Iterator<Item = (&'a str, &'a Value)> + 'a {
        self.data
            .registers
            .range(prefix.to_owned()..)
            .take_while(move |(k, _)| k.starts_with(prefix))
            .filter(|(_, r)| !r.v.is_null())
            .map(move |(k, r)| (&k[prefix.len()..], &r.v))
    }

    /// Writes a key for the account's other devices, when it changes.
    fn put(&mut self, a: &mut Account, key: &str, v: Value, now: i64) -> Result<()> {
        let same = match self.data.registers.get(key) {
            Some(r) => r.v == v,
            None => v.is_null(),
        };
        if same {
            return Ok(());
        }
        let change = serde_json::to_vec(&json!({"k": key, "v": v})).expect("serializable");
        let (ms, count) = a.write(COLLECTION, &change, now)?;
        self.wrote_ms = now;
        let c = (ms, count, hex(&a.device_id()));
        self.data
            .registers
            .insert(key.to_owned(), Register { v, c });
        Ok(())
    }

    /// A field changed in a register's object.
    fn amend(&mut self, a: &mut Account, key: &str, field: &str, v: Value, now: i64) -> Result<()> {
        let Some(mut old) = self.reg(key).cloned() else {
            return Ok(());
        };
        old[field] = v;
        self.put(a, key, old, now)
    }

    fn set_register(&mut self, key: &str, v: Value, c: (i64, u32, String)) -> bool {
        if key.len() > 128 {
            return false;
        }
        if self.data.registers.get(key).is_some_and(|r| r.c >= c) {
            return false;
        }
        self.data
            .registers
            .insert(key.to_owned(), Register { v, c });
        true
    }

    /// Applies pulled changes; those of other collections are skipped.
    pub fn apply(&mut self, a: &mut Account, changes: &[Change], now: i64) -> Result<()> {
        a.taken(COLLECTION);
        for ch in changes.iter().filter(|c| c.collection == COLLECTION) {
            let Ok(v) = serde_json::from_slice::<Value>(&unb64(&ch.change)?) else {
                continue;
            };
            let Some(k) = v["k"].as_str() else { continue };
            let c = (ch.hlc_ms, ch.hlc_count, ch.device_id.clone());
            if self.set_register(k, v["v"].clone(), c) {
                self.synced(a, k, now)?;
            }
        }
        self.pump(a, now)
    }

    /// Applies a snapshot's body.
    pub fn apply_snapshot(&mut self, a: &mut Account, body: &[u8], now: i64) -> Result<()> {
        let v: Value =
            serde_json::from_slice(body).map_err(|_| Error::Malformed("snapshot body"))?;
        for it in v["items"]
            .as_array()
            .ok_or(Error::Malformed("snapshot body"))?
        {
            let (Some(k), Some(ms), Some(n), Some(d)) = (
                it["k"].as_str(),
                it["c"][0].as_i64(),
                it["c"][1].as_u64().and_then(|n| u32::try_from(n).ok()),
                it["c"][2].as_str(),
            ) else {
                continue;
            };
            if self.set_register(k, it["v"].clone(), (ms, n, d.to_owned())) {
                self.synced(a, k, now)?;
            }
        }
        self.pump(a, now)
    }

    /// The collection's snapshot body.
    pub fn snapshot(&self) -> Vec<u8> {
        let items: Vec<Value> = self
            .data
            .registers
            .iter()
            .map(|(k, r)| json!({"k": k, "v": r.v, "c": [r.c.0, r.c.1, r.c.2]}))
            .collect();
        serde_json::to_vec(&json!({ "items": items })).expect("serializable")
    }

    /// What another of the account's devices changed.
    fn synced(&mut self, a: &mut Account, key: &str, now: i64) -> Result<()> {
        let gone = self.reg(key).is_none();
        if let Some(g) = key.strip_prefix("playlist:") {
            self.data.playlist_invites.retain(|i| i.id != g);
            if gone {
                self.leave_playlist_here(a, g);
            } else {
                self.data.shared.entry(g.to_owned()).or_default();
            }
        } else if let Some(rest) = key.strip_prefix("blend:") {
            let blend = rest.split('/').next().unwrap_or(rest).to_owned();
            self.data.blend_invites.retain(|i| i.id != blend);
            if self.reg(&format!("blend:{blend}")).is_none() {
                self.data.blended.remove(&blend);
            } else {
                self.mix(a, &blend);
            }
        } else if key.starts_with("rejoin:") && !gone {
            // One of ours has key packages now.
            let mine = hex(&a.account_id());
            self.data.backoff.remove(&format!("claim:{mine}"));
        } else if key == "hidden" && self.hidden() {
            self.hide(a, now)?;
        } else if let Some(account) = key.strip_prefix("friend:") {
            self.need_friends |= self.data.backoff.contains_key(&format!("pin:{account}"));
            let pinned = self.reg(key).map(|v| v["genesis_aik"].clone());
            if let (Some(pinned), Some(f)) = (pinned, self.data.friends.get(account))
                && let Some(first) = f.chain.links.first()
                && let Ok(c) = Chain::verify(
                    &id(account)?,
                    [(&unb64(&first[0])?[..], &unb64(&first[1])?[..])],
                )
                && pinned != hex(&card::genesis_aik(&c))
            {
                self.warn(account);
            }
        }
        self.changed();
        Ok(())
    }

    fn hidden(&self) -> bool {
        self.reg("hidden")
            .is_some_and(|v| v["on"].as_bool().unwrap_or(false))
    }

    fn shares_with(&self, account: &str) -> bool {
        self.reg(&format!("friend:{account}"))
            .is_some_and(|v| v["share"].as_bool().unwrap_or(false))
    }

    /// How to name an account, without its picture.
    fn name(&self, account: &str) -> String {
        let f = self.data.friends.get(account);
        let named = f.and_then(|f| f.profile["name"].as_str()).unwrap_or("");
        if !named.is_empty() {
            return named.to_owned();
        }
        match f.map(|f| f.username.as_str()) {
            Some(u) if !u.is_empty() => format!("@{u}"),
            _ => self.data.names.get(account).cloned().unwrap_or_default(),
        }
    }

    /// A friend's devices list changed as it must not: nothing more is sent
    /// to them.
    fn warn(&mut self, account: &str) {
        let name = self.name(account);
        let friend = self.data.friends.contains_key(account);
        if let Some(c) = self.chain_mut(account)
            && !c.forked
        {
            c.forked = true;
            if friend {
                self.event(
                    json!({"type": "security_warning", "account_id": account, "name": name}),
                );
            }
        }
    }

    /// What is verified of the chain of a friend, or of someone in a group
    /// with this account.
    fn chain(&self, k: &str) -> Option<&data::Known> {
        let friend = self.data.friends.get(k).map(|f| &f.chain);
        friend.or_else(|| self.data.met.get(k))
    }

    fn chain_mut(&mut self, k: &str) -> Option<&mut data::Known> {
        match self.data.friends.get_mut(k) {
            Some(f) => Some(&mut f.chain),
            None => self.data.met.get_mut(k),
        }
    }

    // --- Profiles and hellos

    fn profile(&self) -> Profile {
        let v = self.reg("profile").cloned().unwrap_or(Value::Null);
        letters::profile_from(&v)
    }

    fn hello(
        &self,
        a: &Account,
        to: &Id,
        note: &str,
        tag: Vec<u8>,
        now: i64,
    ) -> Result<FriendHello> {
        let chain = a.chain().ok_or(Error::Malformed("no chain"))?;
        let secrets = a.secrets().ok_or(Error::Malformed("no account secrets"))?;
        Ok(FriendHello {
            card: card::write(chain, secrets)?,
            handovers: card::handovers(chain)?,
            to_account_id: *to,
            profile: self.profile(),
            note: cut(&clean(note), 200),
            sent_ms: a.server_now(now).max(0),
            invite_tag: tag,
        })
    }

    fn seal_hello(
        &self,
        a: &Account,
        to: &str,
        axk: &[u8; 32],
        note: &str,
        tag: Vec<u8>,
        now: i64,
    ) -> Result<Vec<u8>> {
        let to = id(to)?;
        let hello = self.hello(a, &to, note, tag, now)?;
        let secrets = a.secrets().ok_or(Error::Malformed("no account secrets"))?;
        seal::seal_hello(
            &sig::signing_key(&secrets.aik_seed),
            &a.account_id(),
            axk,
            &hello,
        )
    }

    fn open_hello(
        &self,
        a: &Account,
        from: &str,
        sealed: &[u8],
    ) -> Result<(card::Card, FriendHello)> {
        let secrets = a.secrets().ok_or(Error::Malformed("no account secrets"))?;
        let axk = StaticSecret::from(*secrets.axk_private);
        seal::open_hello(&axk, &id(from)?, &a.account_id(), sealed)
    }

    /// Whether a hello proves one of this account's invite links.
    fn proves_invite(&self, a: &Account, card: &card::Card, tag: &[u8]) -> bool {
        self.regs("invite:").any(|(_, v)| {
            v["secret"]
                .as_str()
                .and_then(|s| array::<32>(&unb64(s).ok()?, "secret").ok())
                .is_some_and(|s| {
                    card::check_invite_tag(
                        &s,
                        &card.account_id,
                        &card.genesis_aik,
                        &a.account_id(),
                        tag,
                    )
                })
        })
    }

    // --- The loop

    /// The next request, or none when there is nothing to do now. A request
    /// not answered yet is given again.
    pub fn next(&mut self, a: &mut Account, now: i64) -> Result<Option<Value>> {
        self.opened_ms.get_or_insert(now);
        // Friends this device waited to be told about, and was not.
        self.need_friends |= self
            .data
            .backoff
            .iter()
            .any(|(k, (_, until))| k.starts_with("pin:") && *until <= now);
        if self.flight.is_none() {
            self.pump(a, now)?;
            self.flight = self.plan(a, now)?.map(|r| {
                self.next_id += 1;
                (self.next_id, r)
            });
        }
        Ok(self.flight.as_ref().map(|(n, r)| {
            json!({"id": n, "method": r.method, "path": r.path, "body": r.body.as_ref().map(|b| b64(b))})
        }))
    }

    /// How long until something that was held back can be tried again.
    pub fn wait_ms(&self, now: i64) -> Option<i64> {
        let due = self.data.backoff.values().map(|(_, until)| *until);
        due.filter(|until| *until > now).min().map(|t| t - now)
    }

    /// Holds a request back for a moment. Unlike [`Friends::wait`], nothing
    /// failed.
    fn pause(&mut self, key: &str, ms: i64, now: i64) {
        self.data.backoff.entry(key.to_owned()).or_insert((0, 0)).1 = now + ms;
    }

    fn held(&self, key: &str, now: i64) -> bool {
        self.data
            .backoff
            .get(key)
            .is_some_and(|(_, until)| *until > now)
    }

    fn plan(&mut self, a: &mut Account, now: i64) -> Result<Option<Request>> {
        if a.chain().is_none() || a.secrets().is_none() {
            return Ok(None);
        }
        let current = a.key_state() == KeyState::Current;
        if self.need_friends && !self.held("friends", now) {
            return Ok(request(What::Friends, "GET", "/v1/friends", None));
        }
        if !self.data.ready {
            return Ok(None);
        }
        if current && !self.data.has_card && !self.held("card", now) {
            let chain = a.chain().expect("checked");
            let card = card::write(chain, a.secrets().expect("checked"))?;
            let body = Enc::new().bytes(1, &card).finish();
            return Ok(request(What::Card, "PUT", "/v1/card", Some(body)));
        }
        if let Some(r) = self.plan_packages(a, now)? {
            return Ok(Some(r));
        }
        if self.need_mail && self.mail.is_empty() && !self.held("mail", now) {
            let path = format!("/v1/mail?after={}", self.data.mail_after);
            return Ok(request(What::Mail, "GET", path, None));
        }
        let behind: Option<(String, Option<u64>)> = self
            .data
            .friends
            .iter()
            .map(|(k, f)| (k, &f.chain))
            .chain(&self.data.met)
            .find(|(k, c)| {
                !c.forked
                    && (c.refetch || c.known_seq.is_none_or(|s| s < c.head_seq))
                    && !self.held(&format!("chain:{k}"), now)
            })
            .map(|(k, c)| (k.clone(), c.known_seq));
        if let Some((k, seq)) = behind {
            let after = seq.map(|s| format!("?after={s}")).unwrap_or_default();
            let path = format!("/v1/friends/{}/chain{after}", url(&k)?);
            return Ok(request(What::Chain(k), "GET", path, None));
        }
        if current {
            let due: Option<(String, String)> = self
                .data
                .friends
                .iter()
                .find(|(k, f)| {
                    f.hello_due && !f.axk.is_empty() && !self.held(&format!("hello:{k}"), now)
                })
                .map(|(k, f)| (k.clone(), f.axk.clone()));
            if let Some((k, axk)) = due {
                let sealed = self.seal_hello(a, &k, &key32(&axk)?, "", Vec::new(), now)?;
                let path = format!("/v1/friends/{}/hello", url(&k)?);
                let body = Enc::new().bytes(1, &sealed).finish();
                return Ok(request(What::Hello(k), "PUT", path, Some(body)));
            }
        }
        if let Some(r) = self.plan_job(a, now)? {
            return Ok(Some(r));
        }
        if let Some(r) = self.plan_groups(a, now)? {
            return Ok(Some(r));
        }
        if self.saved_after > self.data.mail_acked && !self.held("ack", now) {
            let n = self.saved_after;
            let body = Enc::new().uint(1, n).finish();
            return Ok(request(What::Ack(n), "POST", "/v1/mail/ack", Some(body)));
        }
        Ok(None)
    }

    fn plan_packages(&mut self, a: &Account, now: i64) -> Result<Option<Request>> {
        let d = &self.data;
        let last_resort = !d.last_resort || now - d.last_resort_ms > LAST_RESORT_AGE;
        let one_time = if d.key_packages < PACKAGES_LOW {
            PACKAGES - d.key_packages
        } else if now - d.packages_ms > PACKAGES_AGE {
            PACKAGES
        } else {
            0
        };
        if (!last_resort && one_time == 0) || self.held("packages", now) {
            return Ok(None);
        }
        let mut e = Enc::new();
        for _ in 0..one_time {
            e = e.bytes(1, &self.groups.key_package(&me(a), false)?);
        }
        if last_resort {
            e = e.bytes(2, &self.groups.key_package(&me(a), true)?);
        }
        let what = What::Packages {
            one_time,
            last_resort,
        };
        Ok(request(
            what,
            "POST",
            "/v1/mls/key-packages",
            Some(e.finish()),
        ))
    }

    /// The oldest job that can go now. One that cannot be made is dropped
    /// with an error.
    fn plan_job(&mut self, a: &mut Account, now: i64) -> Result<Option<Request>> {
        if self.held("job", now) {
            return Ok(None);
        }
        for _ in 0..self.data.jobs.len() {
            let job = self.data.jobs.front().cloned().expect("not empty");
            match self.job_request(a, &job, now) {
                Ok(Some(r)) => return Ok(Some(r)),
                // It waits for a chain: the others go first.
                Ok(None) => self.data.jobs.rotate_left(1),
                Err(_) => {
                    self.data.jobs.pop_front();
                    self.fail(&job, "malformed", None);
                }
            }
        }
        Ok(None)
    }

    fn job_request(&mut self, a: &mut Account, job: &Job, now: i64) -> Result<Option<Request>> {
        let r = |method, path: String, body| Ok(request(What::Job, method, path, body));
        match job {
            Job::SetUsername { username } => {
                let body = Enc::new().bytes(1, username.as_bytes()).finish();
                r("PUT", "/v1/username".into(), Some(body))
            }
            Job::ClearUsername => r("DELETE", "/v1/username".into(), None),
            Job::CreateInvite {
                invite_id,
                secret_hash,
                valid_ms,
                uses,
            } => {
                let body = Enc::new()
                    .bytes(1, &unhex(invite_id)?)
                    .bytes(2, &unhex(secret_hash)?)
                    .int(3, *valid_ms)
                    .uint(4, u64::from(*uses))
                    .finish();
                r("POST", "/v1/invites".into(), Some(body))
            }
            Job::WithdrawInvite { invite_id } => {
                r("DELETE", format!("/v1/invites/{}", url(invite_id)?), None)
            }
            Job::Lookup { username, .. } => {
                let body = Enc::new().bytes(1, username.as_bytes()).finish();
                r("POST", "/v1/usernames/lookup".into(), Some(body))
            }
            Job::ReadInvite { invite_id, .. } => {
                r("GET", format!("/v1/invites/{}", url(invite_id)?), None)
            }
            Job::Ask {
                request_id,
                to,
                username,
                invite,
                sealed,
            } => {
                let mut e = Enc::new()
                    .bytes(1, &unhex(request_id)?)
                    .bytes(2, &unhex(to)?)
                    .bytes(3, &unb64(sealed)?);
                e = match invite {
                    Some((invite_id, secret)) => {
                        let token = card::invite_token(&key32(secret)?);
                        let proof = Enc::new()
                            .bytes(1, &unhex(invite_id)?)
                            .bytes(2, token.as_slice())
                            .finish();
                        e.bytes(4, &proof)
                    }
                    None => e.bytes(5, username.as_bytes()),
                };
                r("POST", "/v1/friend-requests".into(), Some(e.finish()))
            }
            Job::Accept { request_id } => {
                let Some(i) = self
                    .data
                    .incoming
                    .iter()
                    .find(|i| i.request_id == *request_id)
                else {
                    return Err(Error::Malformed("no such request"));
                };
                let (from, axk) = (i.from.clone(), key32(&i.axk)?);
                let sealed = self.seal_hello(a, &from, &axk, "", Vec::new(), now)?;
                let body = Enc::new().bytes(1, &sealed).finish();
                r(
                    "POST",
                    format!("/v1/friend-requests/{}/accept", url(request_id)?),
                    Some(body),
                )
            }
            Job::DropRequest { request_id, .. } => r(
                "DELETE",
                format!("/v1/friend-requests/{}", url(request_id)?),
                None,
            ),
            Job::Remove { account_id, block } => {
                let block = if *block { "?block=true" } else { "" };
                r(
                    "DELETE",
                    format!("/v1/friends/{}{block}", url(account_id)?),
                    None,
                )
            }
            Job::Unblock { account_id } => {
                r("DELETE", format!("/v1/blocks/{}", url(account_id)?), None)
            }
            Job::Letter {
                letter_id,
                to,
                body,
                devices,
                own,
            } => {
                let Some(body) = self.letter(a, letter_id, to, body, devices, *own, now)? else {
                    return Ok(None);
                };
                r("POST", "/v1/letters".into(), Some(body))
            }
            Job::GiveGroup { group, to } => {
                let body = Enc::new().bytes(1, &unhex(to)?).finish();
                r(
                    "PUT",
                    format!("/v1/mls/groups/{}/owner", url(group)?),
                    Some(body),
                )
            }
            Job::LeaveGroup { group } => r(
                "DELETE",
                format!("/v1/mls/groups/{}/members/me", url(group)?),
                None,
            ),
            Job::EndGroup { group } => r("DELETE", format!("/v1/mls/groups/{}", url(group)?), None),
        }
    }

    /// No answer came: the request is made again later.
    pub fn failed(&mut self, n: u64) {
        if self.flight.as_ref().is_some_and(|(id, _)| *id == n) {
            self.flight = None;
        }
    }

    /// Takes the answer to a request.
    pub fn done(
        &mut self,
        a: &mut Account,
        n: u64,
        status: u16,
        body: &[u8],
        now: i64,
    ) -> Result<()> {
        let Some((_, r)) = self.flight.take_if(|(id, _)| *id == n) else {
            return Ok(());
        };
        let key = r.what.key();
        if (200..300).contains(&status) {
            self.data.backoff.remove(&key);
            if self.took(a, &r.what, body, now).is_err() {
                // An answer that cannot be read is asked for again, later.
                self.wait(&key, None, now);
                self.need_friends &= r.what != What::Friends;
            }
        } else {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let v = if v["error"].is_object() {
                &v["error"]
            } else {
                &v
            };
            let code = v["code"].as_str().unwrap_or("unknown").to_owned();
            let retry = v["retry_after_ms"].as_i64().filter(|ms| *ms > 0);
            let later = status >= 500 || matches!(status, 401 | 408 | 429);
            self.refused(a, r.what, &code, retry, later, now)?;
        }
        self.pump(a, now)
    }

    /// Holds a request back: for as long as the server says, or longer each
    /// time it fails.
    fn wait(&mut self, key: &str, retry: Option<i64>, now: i64) {
        let e = self.data.backoff.entry(key.to_owned()).or_insert((0, 0));
        e.0 = (e.0 + 1).min(16);
        let ms = retry.unwrap_or_else(|| (5000i64 << e.0.min(10)).min(MAX_WAIT));
        e.1 = now + ms.min(DAY);
    }

    fn took(&mut self, a: &mut Account, what: &What, body: &[u8], now: i64) -> Result<()> {
        match what {
            What::Friends => {
                self.take_friends(a, body, now)?;
                self.need_friends = false;
                self.data.ready = true;
                self.changed();
            }
            What::Card => {
                self.data.has_card = true;
            }
            What::Packages {
                one_time,
                last_resort,
            } => {
                self.data.key_packages += one_time;
                if *one_time > 0 {
                    self.data.packages_ms = now;
                }
                if *last_resort {
                    self.data.last_resort = true;
                    self.data.last_resort_ms = now;
                }
            }
            What::Mail => self.take_mail(body)?,
            What::Ack(n) => self.data.mail_acked = *n,
            What::Chain(k) => self.take_chain(k, body, now)?,
            What::Hello(k) => {
                if let Some(f) = self.data.friends.get_mut(k) {
                    f.hello_due = false;
                }
            }
            What::Job => {
                if let Some(job) = self.data.jobs.pop_front() {
                    self.job_done(a, job, body, now)?;
                }
            }
            What::MakeGroup(g) => self.group_made(g, now),
            What::Commit(g) => self.commit_done(a, &g.clone(), now)?,
            What::Claim(account, wanted) => self.take_packages(account, body, wanted, now)?,
            What::Kept(g) => {
                if let Some(g) = self.data.groups.get_mut(g) {
                    g.kept.pop_front();
                    g.sent += 1;
                }
            }
        }
        Ok(())
    }

    fn refused(
        &mut self,
        a: &mut Account,
        what: What,
        code: &str,
        retry: Option<i64>,
        later: bool,
        now: i64,
    ) -> Result<()> {
        let key = what.key();
        match what {
            What::Job => {
                let job = self.data.jobs.front().cloned();
                let Some(job) = job else { return Ok(()) };
                // What the person is waiting for is told at once; the rest
                // is tried again.
                if later && !job.answers_now() {
                    self.wait(&key, retry, now);
                    return Ok(());
                }
                self.data.jobs.pop_front();
                // Already as asked.
                if code == "not_found" && job.gone_is_done() {
                    self.need_friends = true;
                    return self.job_done(a, job, &[], now);
                }
                self.need_friends = true;
                // A device of theirs is gone: once more, to those they have
                // now.
                if let Job::Letter { letter_id, to, .. } = &job
                    && code == "not_found"
                    && let Some(f) = self.data.friends.get_mut(to)
                {
                    let tried = format!("letter:{letter_id}");
                    if self.data.backoff.remove(&tried).is_none() {
                        f.chain.refetch = true;
                        self.data.backoff.insert(tried, (1, 0));
                        self.data.jobs.push_front(job);
                        return Ok(());
                    }
                }
                self.fail(&job, code, retry);
            }
            What::Commit(g) if code == "epoch_conflict" => {
                if let Some(c) = self.data.groups.get_mut(&g).and_then(|g| g.commit.as_mut()) {
                    c.unsure = true;
                }
                self.need_mail = true;
                self.need_friends = true;
            }
            What::Commit(g) | What::Kept(g) | What::MakeGroup(g)
                if matches!(code, "not_found" | "not_a_member") && !later =>
            {
                self.group_gone(a, &g, "lost", now)?;
            }
            What::MakeGroup(g) if !later => {
                let kind = self.data.groups.get(&g).map(|g| g.kind);
                self.wait(&key, retry, now);
                if kind != Some(ACTIVITY) {
                    self.event(json!({
                        "type": "error",
                        "action": if kind == Some(ROOM) { "room_start" } else { "playlist_create" },
                        "code": code, "retry_after_ms": retry,
                    }));
                    if kind == Some(PLAYLIST) {
                        self.put(a, &format!("playlist:{g}"), Value::Null, now)?;
                        self.data.shared.remove(&g);
                        self.lists.remove(&g);
                    }
                    self.group_gone(a, &g, "ended", now)?;
                }
            }
            What::Commit(g) if !later => {
                // Refused for what it holds, such as a device removed since.
                self.groups.refused(&id(&g)?).ok();
                let commit = self.data.groups.get_mut(&g).and_then(|g| g.commit.take());
                let added = commit.map(|c| c.added).unwrap_or_default();
                self.need_friends = true;
                // One fewer may fit, and whoever is next must not wait for it.
                if code == "limit_reached" && self.turn_away(&g, &added)? {
                    self.data.backoff.remove(&key);
                } else {
                    self.wait(&key, retry, now);
                }
            }
            What::Kept(g) if code == "epoch_conflict" => {
                self.need_mail = true;
                self.wait(&format!("kept:{g}"), Some(2000), now);
            }
            What::Kept(g) if !later => {
                if let Some(g) = self.data.groups.get_mut(&g) {
                    g.kept.pop_front();
                }
            }
            What::Chain(k) if code == "not_found" => {
                if let Some(f) = self.data.friends.get_mut(&k) {
                    f.chain.refetch = false;
                    self.need_friends = true;
                } else if let Some(c) = self.data.met.get_mut(&k) {
                    c.gone = true;
                    c.refetch = false;
                }
                self.wait(&key, retry, now);
            }
            What::Hello(k) if code == "not_found" => {
                if let Some(f) = self.data.friends.get_mut(&k) {
                    f.hello_due = false;
                }
                self.need_friends = true;
            }
            _ => self.wait(&key, retry, now),
        }
        Ok(())
    }

    /// Tells the person an action failed, and undoes what was shown of it.
    fn fail(&mut self, job: &Job, code: &str, retry: Option<i64>) {
        let mut e =
            json!({"type": "error", "action": job.action(), "code": code, "retry_after_ms": retry});
        match job {
            Job::CreateInvite { invite_id, .. } | Job::WithdrawInvite { invite_id } => {
                e["invite_id"] = json!(invite_id);
            }
            Job::Accept { request_id } | Job::DropRequest { request_id, .. } => {
                e["request_id"] = json!(request_id)
            }
            Job::Remove { account_id, .. } | Job::Unblock { account_id } => {
                e["account_id"] = json!(account_id)
            }
            Job::Letter { to, .. } => e["account_id"] = json!(to),
            Job::Lookup { username, .. } | Job::SetUsername { username } => {
                e["username"] = json!(username)
            }
            Job::Ask { username, .. } if !username.is_empty() => e["username"] = json!(username),
            _ => {}
        }
        // Letters the person never asked for fail quietly.
        if matches!(job, Job::Letter { body, .. } if !letters::told(body)) {
            return;
        }
        self.event(e);
    }

    fn job_done(&mut self, a: &mut Account, job: Job, body: &[u8], now: i64) -> Result<()> {
        self.changed();
        match job {
            Job::SetUsername { username } => self.data.username = username,
            Job::ClearUsername => self.data.username.clear(),
            Job::CreateInvite { invite_id, .. } => {
                self.need_friends = true;
                self.event(json!({"type": "invite_ready", "invite_id": invite_id}));
            }
            Job::WithdrawInvite { invite_id } => {
                self.data.invites.retain(|i| i.invite_id != invite_id);
                self.put(a, &format!("invite:{invite_id}"), Value::Null, now)?;
            }
            Job::Lookup {
                ref username,
                ref note,
            } => {
                let read = self.read_card(a, body, None);
                let card = match read {
                    Ok(c) => c,
                    Err(code) => {
                        self.fail(&job, code, None);
                        return Ok(());
                    }
                };
                self.ask(a, &card, username, None, note, now)?;
            }
            Job::ReadInvite {
                ref invite_id,
                ref secret,
                ref fingerprint,
                ref note,
            } => {
                let card = match self.read_card(a, body, Some(fingerprint)) {
                    Ok(c) => c,
                    Err(code) => {
                        self.fail(&job, code, None);
                        return Ok(());
                    }
                };
                let invite = Some((invite_id.clone(), secret.clone()));
                self.ask(a, &card, "", invite, note, now)?;
            }
            Job::Ask {
                request_id,
                username,
                ..
            } => {
                self.need_friends = true;
                if read(body)?.u64(1) == 0 {
                    self.event(json!({"type": "request_sent", "request_id": request_id, "username": username}));
                }
            }
            Job::Accept { request_id } => {
                if let Some(at) = self
                    .data
                    .incoming
                    .iter()
                    .position(|i| i.request_id == request_id)
                {
                    self.data.incoming.remove(at);
                }
                self.need_friends = true;
            }
            Job::DropRequest { request_id, .. } => {
                self.data.incoming.retain(|i| i.request_id != request_id);
                self.data.outgoing.retain(|i| i.request_id != request_id);
            }
            Job::Remove { account_id, .. } => {
                self.unfriend(a, &account_id, now)?;
                self.need_friends = true;
            }
            Job::Unblock { account_id } => self.data.blocked.retain(|b| *b != account_id),
            Job::GiveGroup { group, to } => self.owner_is(a, &group, &to),
            Job::EndGroup { group } | Job::LeaveGroup { group } => {
                self.data.groups.remove(&group);
                self.groups.forget(&id(&group)?)?;
            }
            Job::Letter { letter_id, .. } => {
                self.data.backoff.remove(&format!("letter:{letter_id}"));
            }
        }
        Ok(())
    }

    /// Reads a card's answer: whose it is, and that it is no one's this
    /// account cannot ask.
    fn read_card(
        &self,
        a: &Account,
        body: &[u8],
        fingerprint: Option<&str>,
    ) -> std::result::Result<card::Card, &'static str> {
        let r = read(body).map_err(|_| "malformed")?;
        let c = card::read(r.bytes(1), &r.all(2)).map_err(|_| "bad_signature")?;
        if let Some(f) = fingerprint
            && hex(&card::fingerprint(&c.account_id, &c.genesis_aik)) != f
        {
            return Err("bad_link");
        }
        if c.account_id == a.account_id() {
            return Err("yourself");
        }
        if self.data.friends.contains_key(&hex(&c.account_id)) {
            return Err("already_friends");
        }
        Ok(c)
    }

    /// Asks an account to be a friend, and pins the key it must have.
    fn ask(
        &mut self,
        a: &mut Account,
        card: &card::Card,
        username: &str,
        invite: Option<(String, String)>,
        note: &str,
        now: i64,
    ) -> Result<()> {
        let to = hex(&card.account_id);
        let mine = card::genesis_aik(a.chain().ok_or(Error::Malformed("no chain"))?);
        let tag = match &invite {
            Some((_, secret)) => {
                card::invite_tag(&key32(secret)?, &a.account_id(), &mine, &card.account_id).to_vec()
            }
            None => Vec::new(),
        };
        let sealed = self.seal_hello(a, &to, &card.axk_public, note, tag, now)?;
        self.data.pins.insert(
            to.clone(),
            Pin {
                genesis_aik: hex(&card.genesis_aik),
                by: if invite.is_some() {
                    "invite"
                } else {
                    "username"
                }
                .into(),
                share: false,
                axk: hex(&card.axk_public),
            },
        );
        self.data.jobs.push_front(Job::Ask {
            request_id: hex(&random::<16>()),
            to,
            username: username.to_owned(),
            invite,
            sealed: b64(&sealed),
        });
        Ok(())
    }

    // --- Who the friends are

    fn take_friends(&mut self, a: &mut Account, body: &[u8], now: i64) -> Result<()> {
        let r = read(body)?;
        self.data.username = clean(&r.string(1));
        self.data.has_card = r.u64(2) != 0;
        self.data.key_packages = r.u64(8) as u32;
        self.data.last_resort = r.u64(9) != 0;

        let mut there = HashSet::new();
        for f in r.all(3) {
            let f = read(f)?;
            let k = hex(&array::<16>(f.bytes(1), "account id")?);
            there.insert(k.clone());
            // What was verified of someone met in a group stays verified.
            let met = self.data.met.remove(&k);
            let e = self.data.friends.entry(k.clone()).or_default();
            if let Some(c) = met {
                e.chain = data::Known { gone: false, ..c };
            }
            e.since_ms = f.u64(2) as i64;
            e.username = clean(&f.string(3));
            e.chain.head_seq = f.u64(4);
            let sealed = f.bytes(5).to_vec();
            self.meet(a, &k, &sealed, now)?;
        }
        let gone: Vec<String> = self
            .data
            .friends
            .keys()
            .filter(|k| !there.contains(*k))
            .cloned()
            .collect();
        for k in gone {
            self.unfriend(a, &k, now)?;
        }

        let old: BTreeMap<String, Incoming> = std::mem::take(&mut self.data.incoming)
            .into_iter()
            .map(|i| (i.request_id.clone(), i))
            .collect();
        for i in r.all(4) {
            let i = read(i)?;
            let request_id = hex(&array::<16>(i.bytes(1), "request id")?);
            let from = hex(&array::<16>(i.bytes(2), "account id")?);
            if let Some(known) = old.get(&request_id) {
                self.data.incoming.push(known.clone());
                continue;
            }
            let mut new = Incoming {
                request_id,
                from: from.clone(),
                username: clean(&i.string(3)),
                created_ms: i.u64(5) as i64,
                ..Incoming::default()
            };
            if let Ok((card, hello)) = self.open_hello(a, &from, i.bytes(4)) {
                new.readable = true;
                new.name = clean(&hello.profile.name);
                new.note = clean(&hello.note);
                new.genesis_aik = hex(&card.genesis_aik);
                new.axk = hex(&card.axk_public);
                if !hello.profile.picture.is_empty() {
                    new.picture = json!(b64(&hello.profile.picture));
                }
            }
            if self.data.ready {
                self.event(
                    json!({"type": "request_received", "request_id": new.request_id,
                    "name": new.name, "username": new.username}),
                );
            }
            self.data.incoming.push(new);
        }
        self.data.outgoing = r
            .all(5)
            .into_iter()
            .map(|o| {
                let o = read(o)?;
                Ok(Outgoing {
                    request_id: hex(o.bytes(1)),
                    username: clean(&o.string(3)),
                    created_ms: o.u64(4) as i64,
                })
            })
            .collect::<Result<_>>()?;
        self.data.blocked = r.all(6).into_iter().map(hex).collect();
        self.data.invites = r
            .all(7)
            .into_iter()
            .map(|i| {
                let i = read(i)?;
                Ok(Invite {
                    invite_id: hex(i.bytes(1)),
                    expires_ms: i.u64(3) as i64,
                    uses_left: i.u64(4) as u32,
                })
            })
            .collect::<Result<_>>()?;
        self.forget_invites(a, now)?;
        self.take_groups(a, &r.all(10), now)
    }

    /// Drops the secrets of invites that ended a day ago: a hello that used
    /// one may still be on its way until then.
    fn forget_invites(&mut self, a: &mut Account, now: i64) -> Result<()> {
        let old: Vec<String> = self
            .regs("invite:")
            .filter(|(k, v)| {
                !self.data.invites.iter().any(|i| i.invite_id == *k)
                    && v["expires_ms"].as_i64().unwrap_or(0) + DAY < now
            })
            .map(|(k, _)| format!("invite:{k}"))
            .collect();
        for k in old {
            self.put(a, &k, Value::Null, now)?;
        }
        Ok(())
    }

    /// Takes a friend the server lists: pins them, reads their hello once
    /// it is there, and answers it when they came by this account's link.
    fn meet(&mut self, a: &mut Account, k: &str, sealed: &[u8], now: i64) -> Result<()> {
        if self.data.friends.get(k).is_none_or(|f| f.hello_seen) {
            return Ok(());
        }
        let key = format!("friend:{k}");
        let pinned = self.reg(&key).cloned();
        let pin = self.data.pins.get(k).cloned();
        let hello = if sealed.is_empty() {
            None
        } else {
            self.open_hello(a, k, sealed).ok()
        };
        let expected = pinned
            .as_ref()
            .and_then(|v| v["genesis_aik"].as_str().map(str::to_owned))
            .or_else(|| pin.as_ref().map(|p| p.genesis_aik.clone()));
        let invited = hello
            .as_ref()
            .is_some_and(|(card, h)| self.proves_invite(a, card, &h.invite_tag));
        // Another of this account's devices asked them or said yes, and what
        // was chosen there is on its way. Only when it does not come does
        // this device write what it can tell itself.
        let wait = format!("pin:{k}");
        if hello.is_some() && pinned.is_none() && pin.is_none() && !invited && !alone(a) {
            match self.data.backoff.get(&wait) {
                None => {
                    self.pause(&wait, groups::HEAR_FIRST, now);
                    return Ok(());
                }
                Some((_, until)) if *until > now => return Ok(()),
                Some(_) => {}
            }
        }
        self.data.backoff.remove(&wait);
        let genesis = match &hello {
            Some((card, hello)) => {
                let genesis = hex(&card.genesis_aik);
                if expected.as_ref().is_some_and(|e| *e != genesis) {
                    self.warn(k);
                    return Ok(());
                }
                let profile = letters::profile_json(&hello.profile);
                let f = self.data.friends.get_mut(k).expect("listed");
                f.axk = hex(&card.axk_public);
                f.hello_seen = true;
                if letters::newer(&f.profile, &profile) {
                    f.profile = profile;
                }
                genesis
            }
            None => {
                let Some(g) = expected else { return Ok(()) };
                g
            }
        };
        if let Some(p) = &pin
            && let Some(f) = self.data.friends.get_mut(k)
            && f.axk.is_empty()
        {
            f.axk = p.axk.clone();
        }
        if let (Some(_), Some(p)) = (&pinned, &pin) {
            // Written by a device that could not know what was chosen here.
            if p.share {
                self.amend(a, &key, "share", json!(true), now)?;
            }
            if p.by == "invite" {
                self.amend(a, &key, "by", json!("invite"), now)?;
            }
        }
        if pinned.is_none() {
            let by = match &pin {
                Some(p) => p.by.clone(),
                None if invited => "invite".into(),
                None => "username".into(),
            };
            let share = pin.as_ref().is_some_and(|p| p.share);
            let v = json!({"genesis_aik": genesis, "verified": false, "share": share, "by": by});
            self.put(a, &key, v, now)?;
            // Someone who used this account's link has not had its hello.
            if pin.is_none()
                && let Some(f) = self.data.friends.get_mut(k)
            {
                f.hello_due = true;
            }
        }
        // Said once on each device, and not before there is a name to say.
        let name = self.name(k);
        let f = self.data.friends.get_mut(k).expect("listed");
        if !f.told && (f.hello_seen || !name.is_empty()) {
            f.told = true;
            if self.data.ready {
                self.event(json!({"type": "friend_added", "account_id": k, "name": name}));
            }
        }
        if self.data.friends.get(k).is_some_and(|f| f.hello_seen) {
            self.data.pins.remove(k);
        }
        Ok(())
    }

    /// Ends a friendship here: the server already did, or was asked to.
    fn unfriend(&mut self, a: &mut Account, k: &str, now: i64) -> Result<()> {
        let name = self.name(k);
        if !name.is_empty() {
            self.data.names.insert(k.to_owned(), name);
        }
        self.data.friends.remove(k);
        self.members_changed = true;
        self.data.pins.remove(k);
        self.data.backoff.remove(&format!("pin:{k}"));
        self.put(a, &format!("friend:{k}"), Value::Null, now)?;
        for list in [
            &mut self.data.room_invites,
            &mut self.data.playlist_invites,
            &mut self.data.blend_invites,
        ] {
            list.retain(|i| i.from != k);
        }
        let blends: Vec<String> = self
            .regs("blend:")
            .filter(|(b, v)| !b.contains('/') && v["with"] == *k)
            .map(|(b, _)| b.to_owned())
            .collect();
        for b in blends {
            self.end_blend(a, &b, now)?;
        }
        // Out of this account's rooms and playlists too.
        if let Some(room) = &mut self.data.room
            && room.hosting
        {
            room.members.remove(k);
            room.invited.retain(|i| i != k);
        }
        let mine = hex(&a.account_id());
        let lists: Vec<(String, Vec<Value>)> = self
            .regs("playlist:")
            .filter(|(_, v)| v["owner"] == mine)
            .filter_map(|(g, v)| {
                let m = v["members"].as_array()?;
                m.contains(&json!(k)).then(|| {
                    (
                        g.to_owned(),
                        m.iter().filter(|x| **x != *k).cloned().collect(),
                    )
                })
            })
            .collect();
        for (g, members) in lists {
            self.amend(a, &format!("playlist:{g}"), "members", json!(members), now)?;
        }
        self.changed();
        Ok(())
    }

    fn take_chain(&mut self, k: &str, body: &[u8], now: i64) -> Result<()> {
        let r = read(body)?;
        let pin = self
            .reg(&format!("friend:{k}"))
            .and_then(|v| v["genesis_aik"].as_str().map(str::to_owned))
            .or_else(|| self.data.pins.get(k).map(|p| p.genesis_aik.clone()));
        let friend = self.data.friends.contains_key(k);
        let Some(f) = self.chain_mut(k) else {
            return Ok(());
        };
        let mut links: Vec<(Vec<u8>, Vec<u8>)> = f
            .links
            .iter()
            .map(|[p, s]| Ok((unb64(p)?, unb64(s)?)))
            .collect::<Result<_>>()?;
        let had = links.len();
        for l in r.all(1) {
            let l = read(l)?;
            let (p, s) = (l.bytes(1).to_vec(), l.bytes(2).to_vec());
            if links.last().is_none_or(|(last, _)| *last != p) {
                links.push((p, s));
            }
        }
        f.refetch = false;
        f.gone = false;
        if links.is_empty() {
            return Err(Error::Malformed("an empty chain"));
        }
        let chain = Chain::verify(&id(k)?, links.iter().map(|(p, s)| (&p[..], &s[..])));
        let chain = match chain {
            Ok(c)
                if pin
                    .as_ref()
                    .is_none_or(|p| *p == hex(&card::genesis_aik(&c))) =>
            {
                c
            }
            _ => {
                self.warn(k);
                return Ok(());
            }
        };
        let before: Vec<String> = f.devices.iter().map(|d| d.id.clone()).collect();
        f.devices = chain
            .active_devices()
            .map(|d| data::Device {
                id: hex(&d.device.id),
                dsk: hex(&d.device.dsk),
                dxk: hex(&d.device.dxk),
            })
            .collect();
        f.links = links.iter().map(|(p, s)| [b64(p), b64(s)]).collect();
        f.known_seq = Some(chain.head_seq());
        if r.u64(2) != 0 {
            f.refetch = true;
        } else if f.head_seq > chain.head_seq() {
            // The server names a head it does not give: ask again later.
            f.head_seq = chain.head_seq();
        }
        // A device they added since has only their old hello of this
        // account: it gets the profile as it is now.
        let new: Vec<String> = f
            .devices
            .iter()
            .filter(|d| !before.contains(&d.id))
            .map(|d| d.id.clone())
            .collect();
        if friend && had > 0 && !new.is_empty() && self.reg("profile").is_some() {
            self.post(k, json!({"kind": "profile"}), new, false);
        }
        self.changed();
        let _ = now;
        Ok(())
    }

    /// Queues a letter to a friend.
    fn post(&mut self, to: &str, body: Value, devices: Vec<String>, own: bool) -> String {
        let letter_id = hex(&random::<16>());
        self.data.jobs.push_back(Job::Letter {
            letter_id: letter_id.clone(),
            to: to.to_owned(),
            body,
            devices,
            own,
        });
        letter_id
    }

    /// What can be done without a request, after anything changed: the mail
    /// that waits, groups that settled, and rooms that went quiet.
    fn pump(&mut self, a: &mut Account, now: i64) -> Result<()> {
        self.read_mail(a, now)?;
        self.settle(a, now)?;
        if let Some(room) = &self.data.room
            && !room.hosting
        {
            let quiet = if room.joined { 2 * MINUTE } else { MINUTE };
            if now - room.heard_ms > quiet {
                self.end_room(a, "lost", true)?;
            }
        }
        Ok(())
    }

    /// Queues a live frame for a group's connected members, if nobody is in
    /// it who should not be.
    fn pass(&mut self, a: &Account, g: &str, payload: &[u8]) -> Result<bool> {
        if !self.may_send(a, g) {
            return Ok(false);
        }
        let message = self.encrypt(a, g, payload)?;
        self.frames.push(b64(&live::group_frame(&id(g)?, &message)));
        if let Some(g) = self.data.groups.get_mut(g) {
            g.sent += 1;
        }
        Ok(true)
    }

    /// Queues a message for every member's mail.
    fn keep(&mut self, g: &str, payload: &[u8], slot: u32) {
        if let Some(g) = self.data.groups.get_mut(g) {
            if slot != 0 {
                g.kept.retain(|k| k.slot != slot);
            }
            g.kept.push_back(data::Kept {
                payload: b64(payload),
                slot,
            });
        }
    }

    fn encrypt(&mut self, a: &Account, g: &str, payload: &[u8]) -> Result<Vec<u8>> {
        let gid = id(g)?;
        // The first message since the store was opened skips a few counters:
        // a crash may have lost the last ones used.
        if self.warm.insert(g.to_owned()) {
            self.skipped = true;
            for _ in 0..UNSAVED {
                self.groups.send(&me(a), &gid, b"")?;
            }
        }
        self.groups.send(&me(a), &gid, payload)
    }

    /// A new group of this account.
    fn new_group(&mut self, a: &Account, kind: u64, now: i64) -> Result<String> {
        let gid: Id = random();
        self.groups.create(&me(a), &gid)?;
        let g = hex(&gid);
        self.data.groups.insert(
            g.clone(),
            data::Group {
                kind,
                owner: hex(&a.account_id()),
                created_ms: now,
                healed_ms: now,
                ..data::Group::default()
            },
        );
        Ok(g)
    }

    /// A friend this device may send to: known, and not forked.
    fn friend(&self, k: &str) -> Option<&Friend> {
        self.data.friends.get(k).filter(|f| !f.chain.forked)
    }
}

impl Job {
    /// The action it carries out, as the apps name it.
    fn action(&self) -> &'static str {
        match self {
            Job::SetUsername { .. } => "set_username",
            Job::ClearUsername => "clear_username",
            Job::CreateInvite { .. } => "create_invite",
            Job::WithdrawInvite { .. } => "withdraw_invite",
            Job::Lookup { .. } => "add_by_username",
            Job::ReadInvite { .. } => "add_by_link",
            Job::Ask { invite, .. } => {
                if invite.is_some() {
                    "add_by_link"
                } else {
                    "add_by_username"
                }
            }
            Job::Accept { .. } => "accept_request",
            Job::DropRequest { mine: true, .. } => "withdraw_request",
            Job::DropRequest { .. } => "decline_request",
            Job::Remove { .. } => "remove_friend",
            Job::Unblock { .. } => "unblock",
            Job::Letter { body, .. } => letters::action(body),
            Job::GiveGroup { .. } => "room_give_host",
            Job::LeaveGroup { .. } => "leave",
            Job::EndGroup { .. } => "end",
        }
    }

    /// Someone is looking at the screen for it: a failure is told rather
    /// than tried again behind their back.
    fn answers_now(&self) -> bool {
        matches!(
            self,
            Job::SetUsername { .. } | Job::Lookup { .. } | Job::ReadInvite { .. } | Job::Ask { .. }
        )
    }

    /// Asking for something to end that is gone already is done.
    fn gone_is_done(&self) -> bool {
        matches!(
            self,
            Job::ClearUsername
                | Job::WithdrawInvite { .. }
                | Job::DropRequest { .. }
                | Job::Remove { block: false, .. }
                | Job::Unblock { .. }
                | Job::LeaveGroup { .. }
                | Job::EndGroup { .. }
        )
    }
}
