//! What the person does (client/README.md, "Actions"). Each action changes
//! what is shown at once and queues what the server or friends have to hear.

use std::collections::BTreeMap;

use koda_core::friends::card;
use koda_core::friends::social::{
    Activity, GroupBody, GroupPayload, MAX_BIO, MAX_CHAT, MAX_HELLO_NOTE, MAX_ITEM_NOTE, MAX_NAME,
    MAX_PEOPLE, MAX_PICTURE, MAX_RECENT, MAX_ROOM_QUEUE, Person, PlaylistChange, RecentPlay,
    RoomCommand, RoomQueueItem, RoomState,
};
use koda_core::live::{Body, Presence};
use koda_core::playlists::{self, Clock, Draft};
use koda_core::{Error, Result, random};
use serde_json::{Value, json};

use super::data::{ACTIVITY, Job, PLAYLIST, Pin, ROOM, Room};
use super::groups::uuid;
use super::mail::room_state_json;
use super::{DAY, Friends, MINUTE, clean, cut, id, key32, letters};
use crate::account::Account;
use crate::codec::{b64, hex, invite_link, read_invite_link, unb64, unhex};
use crate::live::{ACTIONS, body_from, get_bool, get_i64, get_str, get_u32, named};

const WEEK: i64 = 7 * DAY;
/// A kept activity at most this often.
const KEEP_ACTIVITY: i64 = 10 * MINUTE;
/// The slot an activity and a room's state are kept in: a newer one takes
/// its place.
const SLOT: u32 = 1;

/// Off by more than this while it plays, a member's player jumps; under it, it
/// closes the gap by its speed. Every jump is heard and seen, and the time it
/// takes to load can leave the player behind again, so it is the last resort.
const JUMP_MS: i64 = 2000;
/// The same while everything stands still, when a jump disturbs nobody.
const JUMP_PAUSED_MS: i64 = 500;
/// How far off a start may land without another jump, with room to spare.
const LAND_MS: i64 = 1600;
/// A start later than this says that something hung, not how long starts take.
const START_MS: i64 = 12_000;

/// What a member's player was last told, so it is not told again at once.
#[derive(Debug, Default)]
pub struct Follow {
    occurrence: String,
    loaded_ms: i64,
    sought_ms: i64,
    /// Zero until it is said: a player may have lost it since.
    rate: u32,
    /// A load or jump whose landing has not been seen yet.
    started: Option<Start>,
}

/// Where a load or a jump aimed, to see how far behind the room it landed.
#[derive(Debug)]
struct Start {
    /// What was started, as `Data::starts` keeps them.
    kind: String,
    /// Where the room's song began on the server's clock: another line, and
    /// the landing says nothing.
    line: i64,
    at_ms: i64,
    /// How far ahead of the room it aimed.
    lead: i64,
}

/// Ids given in a list, each once.
fn accounts(v: &Value) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for a in v.as_array().map(Vec::as_slice).unwrap_or_default() {
        let a = hex(&id(a.as_str().unwrap_or(""))?);
        if !out.contains(&a) {
            out.push(a);
        }
    }
    Ok(out)
}

/// A username as it is sent: without spaces around it or a leading `@`, in
/// lower case.
fn username(p: &Value) -> String {
    let u = get_str(p, "username").trim();
    u.strip_prefix('@').unwrap_or(u).to_lowercase()
}

/// What is wrong with a username, if anything.
fn username_problem(u: &str) -> Option<&'static str> {
    if u.chars().any(|c| !matches!(c, 'a'..='z' | '0'..='9' | '_')) {
        Some("letters")
    } else if !u.is_empty() && !u.starts_with(|c: char| c.is_ascii_lowercase()) {
        Some("start")
    } else if u.len() < 3 {
        Some("short")
    } else if u.len() > 20 {
        Some("long")
    } else {
        None
    }
}

impl Friends {
    /// Carries out an action; what it answers besides events and frames.
    pub fn act(&mut self, a: &mut Account, p: &Value, now: i64) -> Result<Value> {
        // Asked every second and changes no group, so nothing has to settle.
        if get_str(p, "action") == "room_follow" {
            return Ok(self.room_follow(a, p, now));
        }
        if matches!(
            get_str(p, "action"),
            "set_sharing" | "set_hidden" | "remove_friend" | "playlist_remove_member"
        ) {
            self.took_out_ms = now;
        }
        let out = self.carry_out(a, p, now)?;
        self.settle(a, now)?;
        Ok(out)
    }

    /// An action that cannot be done, told as an event like the ones the
    /// server refuses.
    fn refuse(&mut self, p: &Value, code: &str) -> Value {
        self.event(json!({"type": "error", "action": get_str(p, "action"), "code": code, "retry_after_ms": null}));
        json!({})
    }

    fn carry_out(&mut self, a: &mut Account, p: &Value, now: i64) -> Result<Value> {
        let account = || Ok::<_, Error>(hex(&id(get_str(p, "account_id"))?));
        let request = || Ok::<_, Error>(hex(&id(get_str(p, "request_id"))?));
        let playlist = || Ok::<_, Error>(hex(&id(get_str(p, "playlist"))?));
        match get_str(p, "action") {
            "set_profile" => self.set_profile(a, p, now)?,
            "check_username" => {
                let problem = username_problem(&username(p));
                return Ok(json!({"ok": problem.is_none(), "problem": problem}));
            }
            "set_username" => {
                let username = username(p);
                if username_problem(&username).is_some() {
                    return Ok(self.refuse(p, "malformed"));
                }
                self.data
                    .jobs
                    .retain(|j| !matches!(j, Job::SetUsername { .. }));
                self.data.jobs.push_back(Job::SetUsername { username });
            }
            "clear_username" => self.data.jobs.push_back(Job::ClearUsername),
            "create_invite" => return self.create_invite(a, p, now),
            "withdraw_invite" => {
                let invite_id = hex(&id(get_str(p, "invite_id"))?);
                self.data.invites.retain(|i| i.invite_id != invite_id);
                self.data.jobs.push_back(Job::WithdrawInvite { invite_id });
            }
            "read_link" => {
                let l = read_invite_link(get_str(p, "link"))?;
                return Ok(
                    json!({"same_server": l.origin == a.origin(), "origin": l.origin,
                    "invite_id": hex(&l.invite_id)}),
                );
            }
            "add_by_link" => {
                let Ok(l) = read_invite_link(get_str(p, "link")) else {
                    return Ok(self.refuse(p, "bad_link"));
                };
                if l.origin != a.origin() {
                    return Ok(self.refuse(p, "other_server"));
                }
                self.data.jobs.push_back(Job::ReadInvite {
                    invite_id: hex(&l.invite_id),
                    secret: hex(&l.secret),
                    fingerprint: hex(&l.fingerprint),
                    note: cut(get_str(p, "note").trim(), MAX_HELLO_NOTE),
                });
            }
            "add_by_username" => {
                let username = username(p);
                if username_problem(&username).is_some() {
                    return Ok(self.refuse(p, "not_found"));
                }
                if username == self.data.username {
                    return Ok(self.refuse(p, "yourself"));
                }
                self.data.jobs.push_back(Job::Lookup {
                    username,
                    note: cut(get_str(p, "note").trim(), MAX_HELLO_NOTE),
                });
            }
            "accept_request" => {
                let request_id = request()?;
                let Some(i) = self
                    .data
                    .incoming
                    .iter()
                    .find(|i| i.request_id == request_id)
                else {
                    return Ok(self.refuse(p, "not_found"));
                };
                if !i.readable {
                    return Ok(self.refuse(p, "unreadable"));
                }
                self.data.pins.insert(
                    i.from.clone(),
                    Pin {
                        genesis_aik: i.genesis_aik.clone(),
                        by: "username".into(),
                        share: get_bool(p, "share"),
                        axk: i.axk.clone(),
                    },
                );
                self.data.jobs.push_back(Job::Accept { request_id });
            }
            "decline_request" => {
                let request_id = request()?;
                self.data.incoming.retain(|i| i.request_id != request_id);
                self.data.jobs.push_back(Job::DropRequest {
                    request_id,
                    mine: false,
                });
            }
            "withdraw_request" => {
                let request_id = request()?;
                self.data.outgoing.retain(|i| i.request_id != request_id);
                self.data.jobs.push_back(Job::DropRequest {
                    request_id,
                    mine: true,
                });
            }
            "remove_friend" => {
                let account_id = account()?;
                let block = get_bool(p, "block");
                self.data.jobs.push_back(Job::Remove { account_id, block });
            }
            "unblock" => {
                let account_id = account()?;
                self.data.jobs.push_back(Job::Unblock { account_id });
            }
            "set_sharing" => {
                let key = format!("friend:{}", account()?);
                self.amend(a, &key, "share", json!(get_bool(p, "share")), now)?;
            }
            "set_hidden" => {
                let on = get_bool(p, "hidden");
                self.put(a, "hidden", json!({ "on": on }), now)?;
                if on {
                    self.hide(a, now)?;
                }
            }
            "safety_code" => {
                let digits = self.safety_digits(a, &account()?)?;
                let qr = format!("koda-cloud://safety?v=1&d={digits}");
                return Ok(json!({"digits": digits, "qr": qr}));
            }
            "set_verified" => {
                let key = format!("friend:{}", account()?);
                self.amend(a, &key, "verified", json!(get_bool(p, "verified")), now)?;
            }
            "check_safety_qr" => {
                let account = account()?;
                let digits = self.safety_digits(a, &account)?;
                let matches =
                    get_str(p, "qr").trim() == format!("koda-cloud://safety?v=1&d={digits}");
                if matches {
                    self.amend(
                        a,
                        &format!("friend:{account}"),
                        "verified",
                        json!(true),
                        now,
                    )?;
                    self.changed();
                }
                return Ok(json!({ "match": matches }));
            }
            "activity" => self.activity(a, p, now)?,
            "send_item" => {
                let item = letters::item(&p["item"])?.ok_or(Error::Malformed("nothing to send"))?;
                let item = crate::live::item_json(&Some(item));
                let note = cut(get_str(p, "note").trim(), MAX_ITEM_NOTE);
                for to in accounts(&p["to"])? {
                    if self.friend(&to).is_some() {
                        self.post(
                            &to,
                            json!({"kind": "item", "item": item, "note": note}),
                            Vec::new(),
                            false,
                        );
                    }
                }
            }
            "seen_item" => {
                let letter = get_str(p, "letter_id");
                for i in self
                    .data
                    .received
                    .iter_mut()
                    .filter(|i| i.letter_id == letter)
                {
                    i.seen = true;
                }
            }
            "remove_item" => {
                let letter = get_str(p, "letter_id");
                self.data.received.retain(|i| i.letter_id != letter);
            }

            // --- Rooms
            "room_start" => return self.room_start(a, p, now),
            "room_invite" => {
                let to = accounts(&p["invite"])?;
                let Some(r) = self.data.room.as_mut().filter(|r| r.hosting) else {
                    return Ok(self.refuse(p, "not_hosting"));
                };
                let to: Vec<String> = to
                    .into_iter()
                    .filter(|t| !r.members.contains_key(t))
                    .collect();
                for t in &to {
                    if !r.invited.contains(t) {
                        r.invited.push(t.clone());
                    }
                }
                if self
                    .data
                    .groups
                    .get(&self.room_id())
                    .is_some_and(|g| g.made)
                {
                    self.send_room_invites(&to);
                }
            }
            "room_answer" => {
                let g = hex(&id(get_str(p, "room"))?);
                let join = get_bool(p, "join");
                if join && self.data.room.is_some() {
                    return Ok(self.refuse(p, "in_room"));
                }
                let Some(at) = self.data.room_invites.iter().position(|i| i.id == g) else {
                    return Ok(self.refuse(p, "not_found"));
                };
                let i = self.data.room_invites.remove(at);
                self.post(
                    &i.from,
                    json!({"kind": "room_join", "group": g, "join": join}),
                    Vec::new(),
                    true,
                );
                if join {
                    self.follow = Follow::default();
                    self.data.room = Some(Room {
                        id: g,
                        title: i.title,
                        host: i.from,
                        heard_ms: now,
                        ..Room::default()
                    });
                }
            }
            "room_state" => {
                if self.data.room.as_ref().is_none_or(|r| !r.hosting) {
                    return Ok(self.refuse(p, "not_hosting"));
                }
                self.room_state(a, p, now)?;
            }
            "room_command" => {
                if self
                    .data
                    .room
                    .as_ref()
                    .is_none_or(|r| r.hosting || !r.open_control)
                {
                    return Ok(self.refuse(p, "not_allowed"));
                }
                let occurrence = get_str(p, "occurrence_id");
                let c = RoomCommand {
                    action: named(&ACTIONS, get_str(p, "command"), "command")?,
                    position_ms: get_i64(p, "position_ms").max(0),
                    item: letters::playable(&p["item"])?,
                    occurrence_id: if occurrence.is_empty() {
                        None
                    } else {
                        Some(id(occurrence)?)
                    },
                    to_index: get_u32(p, "to_index")?,
                    play_next: get_bool(p, "play_next"),
                };
                c.check()?;
                self.pass_room(a, GroupBody::RoomCommand(c), now)?;
            }
            "room_react" => {
                let emoji = cut(&clean(get_str(p, "emoji")), 32);
                if !emoji.is_empty() {
                    self.pass_room(a, GroupBody::Reaction(emoji), now)?;
                }
            }
            "room_chat" => {
                let text = cut(&clean(get_str(p, "text")), MAX_CHAT);
                if !text.is_empty() && self.pass_room(a, GroupBody::Chat(text.clone()), now)? {
                    let me = hex(&a.account_id());
                    self.chat(&me, &text, a.server_now(now));
                }
            }
            "room_give_host" => {
                let to = account()?;
                let ok = self
                    .data
                    .room
                    .as_ref()
                    .is_some_and(|r| r.hosting && r.members.contains_key(&to));
                if !ok {
                    return Ok(self.refuse(p, "not_hosting"));
                }
                self.data.jobs.push_back(Job::GiveGroup {
                    group: self.room_id(),
                    to,
                });
            }
            "room_leave" | "room_end" => self.end_room(a, "left", true)?,

            // --- Shared playlists
            "playlist_create" => {
                let songs = p["songs"].as_array().cloned().unwrap_or_default();
                let invite = accounts(&p["invite"])?;
                let name = cut(get_str(p, "name").trim(), 256);
                let g =
                    self.create_playlist(a, &name, get_str(p, "summary"), songs, invite, now)?;
                return Ok(json!({ "playlist": g }));
            }
            "playlist_get" => {
                let g = playlist()?;
                let l = self.list(&g)?.get(&uuid(&g));
                let l = l.as_ref();
                return Ok(json!({
                    "name": self.playlist_name(&g),
                    "summary": l.and_then(|l| l.summary.as_deref()).map(clean),
                    "songs": l.map(|l| l.songs.clone()).unwrap_or_default(),
                }));
            }
            "playlist_edit" => {
                let g = playlist()?;
                let songs = p["songs"].as_array().cloned().unwrap_or_default();
                let name = cut(get_str(p, "name").trim(), 256);
                self.edit_playlist(a, &g, &name, get_str(p, "summary"), songs, now)?;
            }
            "playlist_invite" => {
                let g = playlist()?;
                if !self.owns_playlist(a, &g) {
                    return Ok(self.refuse(p, "not_owner"));
                }
                let members = self.playlist_list(&g, "members");
                let mut to = accounts(&p["invite"])?;
                to.retain(|t| !members.contains(t));
                let mut invited = self.playlist_list(&g, "invited");
                invited.extend(
                    to.iter()
                        .filter(|t| !invited.contains(t))
                        .cloned()
                        .collect::<Vec<_>>(),
                );
                self.amend(a, &format!("playlist:{g}"), "invited", json!(invited), now)?;
                if self.data.groups.get(&g).is_some_and(|e| e.made) {
                    self.send_playlist_invites(&g, &to);
                }
            }
            "playlist_answer" => {
                let g = playlist()?;
                let join = get_bool(p, "join");
                let Some(at) = self.data.playlist_invites.iter().position(|i| i.id == g) else {
                    return Ok(self.refuse(p, "not_found"));
                };
                let i = self.data.playlist_invites.remove(at);
                self.post(
                    &i.from,
                    json!({"kind": "playlist_answer", "group": g, "join": join}),
                    Vec::new(),
                    true,
                );
                if join {
                    let v = json!({"owner": i.from, "name": i.title, "members": []});
                    self.put(a, &format!("playlist:{g}"), v, now)?;
                    self.data.shared.entry(g).or_default().changed_ms = a.server_now(now);
                }
            }
            "playlist_remove_member" => {
                let (g, who) = (playlist()?, account()?);
                if !self.owns_playlist(a, &g) {
                    return Ok(self.refuse(p, "not_owner"));
                }
                self.playlist_answered(a, &g, &who, false, now)?;
            }
            "playlist_leave" | "playlist_delete" => {
                let g = playlist()?;
                let key = format!("playlist:{g}");
                let owner = self.reg(&key).map(|v| get_str(v, "owner").to_owned());
                if let Some(owner) = owner
                    && self.friend(&owner).is_some()
                {
                    let body = json!({"kind": "playlist_answer", "group": g, "join": false});
                    self.post(&owner, body, Vec::new(), true);
                }
                self.put(a, &key, Value::Null, now)?;
                self.leave_playlist_here(a, &g);
            }

            // --- Blends
            "blend_start" => {
                let with = account()?;
                let there = self
                    .regs("blend:")
                    .find(|(k, v)| !k.contains('/') && v["with"] == *with)
                    .map(|(k, _)| k.to_owned());
                if let Some(b) = there {
                    return Ok(json!({ "blend": b }));
                }
                if self.friend(&with).is_none() {
                    return Ok(self.refuse(p, "not_found"));
                }
                let b = hex(&random::<16>());
                self.put(
                    a,
                    &format!("blend:{b}"),
                    json!({"with": with, "asked": true}),
                    now,
                )?;
                self.post(
                    &with,
                    json!({"kind": "blend_invite", "blend": b}),
                    Vec::new(),
                    false,
                );
                self.changed();
                return Ok(json!({ "blend": b }));
            }
            "blend_answer" => {
                let b = hex(&id(get_str(p, "blend"))?);
                let Some(at) = self.data.blend_invites.iter().position(|i| i.id == b) else {
                    return Ok(self.refuse(p, "not_found"));
                };
                let i = self.data.blend_invites.remove(at);
                if get_bool(p, "join") {
                    self.put(
                        a,
                        &format!("blend:{b}"),
                        json!({"with": i.from, "asked": false}),
                        now,
                    )?;
                } else {
                    self.post(
                        &i.from,
                        json!({"kind": "blend_end", "blend": b}),
                        Vec::new(),
                        false,
                    );
                }
            }
            "blend_end" => {
                let b = hex(&id(get_str(p, "blend"))?);
                self.end_blend(a, &b, now)?;
            }
            "blend_sample" => self.blend_sample(a, p, now)?,
            _ => return Err(Error::Malformed("no such action")),
        }
        self.changed();
        Ok(json!({}))
    }

    // --- The account itself

    pub(super) fn my_name(&self) -> String {
        let name = self
            .reg("profile")
            .map(|v| get_str(v, "name"))
            .unwrap_or("");
        if !name.is_empty() {
            name.to_owned()
        } else if !self.data.username.is_empty() {
            format!("@{}", self.data.username)
        } else {
            String::new()
        }
    }

    fn set_profile(&mut self, a: &mut Account, p: &Value, now: i64) -> Result<()> {
        let mut v = self.reg("profile").cloned().unwrap_or_else(|| json!({}));
        if let Some(name) = p["name"].as_str() {
            v["name"] = json!(cut(&clean(name), MAX_NAME));
        }
        if let Some(bio) = p["bio"].as_str() {
            v["bio"] = json!(cut(&clean(bio), MAX_BIO));
        }
        if let Some(f) = p.get("favourite") {
            v["favourite"] = crate::live::item_json(&letters::playable(f)?);
        }
        if let Some(pic) = p.get("picture") {
            v["picture"] = match pic.as_str() {
                Some(s) => {
                    let b = unb64(s)?;
                    if b.len() > MAX_PICTURE || !b.starts_with(&[0xff, 0xd8, 0xff]) {
                        return Err(Error::Malformed("a picture is a JPEG of at most 24 KB"));
                    }
                    json!(b64(&b))
                }
                None => Value::Null,
            };
        }
        let last = get_i64(&v, "updated_ms");
        v["updated_ms"] = json!(a.server_now(now).max(last + 1).max(1));
        self.put(a, "profile", v, now)?;
        // One letter to each friend, with the profile as it is when it goes.
        self.data.jobs.retain(
            |j| !matches!(j, Job::Letter { body, .. } if get_str(body, "kind") == "profile"),
        );
        let to: Vec<String> = self.data.friends.keys().cloned().collect();
        for k in to {
            if self.friend(&k).is_some() {
                self.post(&k, json!({"kind": "profile"}), Vec::new(), false);
            }
        }
        Ok(())
    }

    fn create_invite(&mut self, a: &mut Account, p: &Value, now: i64) -> Result<Value> {
        let uses = p["uses"].as_u64().unwrap_or(1).clamp(1, 20) as u32;
        let valid_ms = p["valid_ms"]
            .as_i64()
            .unwrap_or(WEEK)
            .clamp(10 * MINUTE, 30 * DAY);
        let (invite_id, secret) = (random::<16>(), random::<32>());
        let chain = a.chain().ok_or(Error::Malformed("no chain"))?;
        let print = card::fingerprint(&a.account_id(), &card::genesis_aik(chain));
        let link = invite_link(a.origin(), &invite_id, &secret, &print);
        let expires = a.server_now(now) + valid_ms;
        let key = format!("invite:{}", hex(&invite_id));
        self.put(
            a,
            &key,
            json!({"secret": b64(&secret), "expires_ms": expires}),
            now,
        )?;
        self.data.jobs.push_back(Job::CreateInvite {
            invite_id: hex(&invite_id),
            secret_hash: hex(&card::invite_hash(&secret)),
            valid_ms,
            uses,
        });
        self.changed();
        Ok(json!({"invite_id": hex(&invite_id), "link": link, "expires_ms": expires}))
    }

    /// The link of one of this account's invites, when its secret is here.
    pub(super) fn link_of(&self, a: &Account, invite: &str) -> Option<String> {
        let secret = unb64(self.reg(&format!("invite:{invite}"))?["secret"].as_str()?).ok()?;
        let print = card::fingerprint(&a.account_id(), &card::genesis_aik(a.chain()?));
        Some(invite_link(
            a.origin(),
            &unhex(invite).ok()?,
            &secret,
            &print,
        ))
    }

    fn safety_digits(&self, a: &Account, account: &str) -> Result<String> {
        let chain = a.chain().ok_or(Error::Malformed("no chain"))?;
        let v = self
            .reg(&format!("friend:{account}"))
            .ok_or(Error::Malformed("not a friend"))?;
        let theirs = key32(get_str(v, "genesis_aik"))?;
        Ok(card::safety_code(
            (&a.account_id(), &card::genesis_aik(chain)),
            (&id(account)?, &theirs),
        ))
    }

    // --- Activity

    fn activity(&mut self, a: &mut Account, p: &Value, now: i64) -> Result<()> {
        self.data.mine.incognito = get_bool(p, "incognito");
        if self.data.mine.incognito || self.hidden() {
            return self.hide(a, now);
        }
        let stopped = p["presence"].is_null() && !self.data.mine.now.is_null();
        self.data.mine.now = p["presence"].clone();
        self.data.mine.recent = p["recent"]
            .as_array()
            .map(|r| r.iter().take(MAX_RECENT).cloned().collect())
            .unwrap_or_default();
        let Some(g) = self.activity_group(a) else {
            return Ok(());
        };
        let payload = self.my_activity(a, now)?;
        self.data.mine.shown |= self.pass(a, &g, &payload)?;
        let newest = self
            .data
            .mine
            .recent
            .iter()
            .map(|r| get_i64(r, "played_ms"))
            .max()
            .unwrap_or(0);
        let due = now - self.data.mine.kept_ms > KEEP_ACTIVITY;
        if due && (stopped || newest > self.data.mine.kept_play_ms) {
            self.keep(&g, &payload, SLOT);
            self.data.mine.kept_ms = now;
            self.data.mine.kept_play_ms = newest;
            self.data.mine.shown = true;
        }
        Ok(())
    }

    fn my_activity(&self, a: &Account, now: i64) -> Result<Vec<u8>> {
        let presence = match &self.data.mine.now {
            Value::Null => None,
            v => {
                let mut v = v.clone();
                v["kind"] = json!("presence");
                v["item"] = crate::live::item_json(&letters::playable(&v["item"])?);
                match body_from(&v)? {
                    Body::Presence(p) => Some(Presence {
                        // How much is queued and how loud is nobody else's.
                        queue_length: 0,
                        volume_percent: 0,
                        ..p
                    }),
                    _ => None,
                }
            }
        };
        let recent = self
            .data
            .mine
            .recent
            .iter()
            .filter_map(|r| {
                Some(RecentPlay {
                    item: letters::playable(&r["item"]).ok()??,
                    played_ms: get_i64(r, "played_ms").max(0),
                })
            })
            .collect();
        GroupPayload {
            sent_ms: a.server_now(now).max(0),
            body: GroupBody::Activity(Activity {
                hidden: false,
                now: presence.filter(|p| p.item.is_some()),
                recent,
            }),
        }
        .encode()
    }

    /// The last activity again, for a friend who was just added.
    pub(super) fn keep_activity(&mut self, a: &Account, now: i64) -> Result<()> {
        if self.hidden() || self.data.mine.incognito {
            return Ok(());
        }
        if let Some(g) = self.activity_group(a) {
            // What was playing is only news while it is.
            if now - self.data.mine.kept_ms > MINUTE
                && self.data.mine.now.is_null()
                && self.data.mine.recent.is_empty()
            {
                return Ok(());
            }
            let payload = self.my_activity(a, now)?;
            self.keep(&g, &payload, SLOT);
            self.data.mine.shown = true;
        }
        Ok(())
    }

    /// Tells friends to forget what they were shown.
    pub(super) fn hide(&mut self, a: &mut Account, now: i64) -> Result<()> {
        self.data.mine.now = Value::Null;
        self.data.mine.recent.clear();
        if !std::mem::take(&mut self.data.mine.shown) {
            return Ok(());
        }
        let Some(g) = self.activity_group(a) else {
            return Ok(());
        };
        let payload = GroupPayload {
            sent_ms: a.server_now(now).max(0),
            body: GroupBody::Activity(Activity {
                hidden: true,
                ..Activity::default()
            }),
        }
        .encode()?;
        self.pass(a, &g, &payload)?;
        self.keep(&g, &payload, SLOT);
        Ok(())
    }

    // --- Rooms

    fn room_id(&self) -> String {
        self.data
            .room
            .as_ref()
            .map(|r| r.id.clone())
            .unwrap_or_default()
    }

    fn room_start(&mut self, a: &mut Account, p: &Value, now: i64) -> Result<Value> {
        if self.data.room.is_some() {
            return Ok(self.refuse(p, "in_room"));
        }
        let item = letters::playable(&p["item"])?;
        let invited = accounts(&p["invite"])?;
        let g = self.new_group(a, ROOM, now)?;
        self.data.room = Some(Room {
            id: g.clone(),
            title: cut(&clean(get_str(p, "title")), MAX_NAME),
            host: hex(&a.account_id()),
            hosting: true,
            open_control: p["open_control"].as_bool().unwrap_or(true),
            invited,
            joined: true,
            heard_ms: now,
            first: crate::live::item_json(&item),
            ..Room::default()
        });
        self.changed();
        Ok(json!({ "room": g }))
    }

    pub(super) fn send_room_invites(&mut self, to: &[String]) {
        let Some(r) = &self.data.room else { return };
        let playing = &r.state["current"]["item"];
        let item = if playing.is_null() {
            r.first.clone()
        } else {
            playing.clone()
        };
        let body = json!({"kind": "room_invite", "group": r.id, "title": r.title, "item": item});
        for t in to {
            if self.friend(t).is_some() {
                self.post(t, body.clone(), Vec::new(), false);
            }
        }
    }

    /// Passes a message to the room's connected members.
    fn pass_room(&mut self, a: &Account, body: GroupBody, now: i64) -> Result<bool> {
        let g = self.room_id();
        if g.is_empty() {
            return Ok(false);
        }
        let payload = GroupPayload {
            sent_ms: a.server_now(now).max(0),
            body,
        }
        .encode()?;
        self.pass(a, &g, &payload)
    }

    /// The host's player as it now is.
    fn room_state(&mut self, a: &Account, p: &Value, now: i64) -> Result<()> {
        let me = a.account_id();
        let entry = |v: &Value| -> Result<Option<RoomQueueItem>> {
            let Some(item) = letters::playable(&v["item"])? else {
                return Ok(None);
            };
            let given = |k: &str| match get_str(v, k) {
                "" => Ok(None),
                s => id(s).map(Some),
            };
            Ok(Some(RoomQueueItem {
                occurrence_id: given("occurrence_id")?.unwrap_or_else(random),
                item,
                added_by: given("added_by")?.unwrap_or(me),
            }))
        };
        let mut queue = Vec::new();
        for q in p["queue"]
            .as_array()
            .into_iter()
            .flatten()
            .take(MAX_ROOM_QUEUE)
        {
            queue.extend(entry(q)?);
        }
        let current = entry(&p["current"])?;
        let people = self.room_people(a);
        let r = self.data.room.as_mut().expect("checked");
        r.version += 1;
        r.heard_ms = now;
        if let Some(open) = p["open_control"].as_bool() {
            r.open_control = open;
        }
        let s = RoomState {
            version: r.version,
            title: r.title.clone(),
            current,
            position_ms: get_i64(p, "position_ms").max(0),
            at_server_ms: a.server_now(now).max(0),
            playing: get_bool(p, "playing"),
            rate_permille: match get_u32(p, "rate_permille")? {
                0 => 1000,
                n => n,
            },
            queue,
            open_control: r.open_control,
            people,
        };
        r.state = room_state_json(&s);
        self.pass_room(a, GroupBody::RoomState(s), now)?;
        Ok(())
    }

    fn room_people(&self, a: &Account) -> Vec<Person> {
        let Some(r) = &self.data.room else {
            return Vec::new();
        };
        let mut out = vec![Person {
            account_id: a.account_id(),
            name: cut(&self.my_name(), MAX_NAME),
        }];
        for k in r.members.keys().take(MAX_PEOPLE - 1) {
            let name = match self.name(k) {
                n if n.is_empty() => r.names.get(k).cloned().unwrap_or_default(),
                n => n,
            };
            out.extend(id(k).ok().map(|account_id| Person {
                account_id,
                name: cut(&name, MAX_NAME),
            }));
        }
        out
    }

    /// The state again, for someone who was just let in: they may not be
    /// connected at this moment, so it is kept for them.
    pub(super) fn keep_room(&mut self, a: &Account, now: i64) -> Result<()> {
        let people = self.room_people(a);
        let Some(r) = &mut self.data.room else {
            return Ok(());
        };
        if r.state.is_null() {
            return Ok(());
        }
        r.version += 1;
        r.state["version"] = json!(r.version);
        let entry = |v: &Value| {
            Some(RoomQueueItem {
                occurrence_id: id(get_str(v, "occurrence_id")).ok()?,
                item: letters::playable(&v["item"]).ok()??,
                added_by: id(get_str(v, "added_by")).ok()?,
            })
        };
        let v = &r.state;
        let s = RoomState {
            version: r.version,
            title: r.title.clone(),
            current: entry(&v["current"]),
            position_ms: get_i64(v, "position_ms"),
            at_server_ms: get_i64(v, "at_server_ms"),
            playing: get_bool(v, "playing"),
            rate_permille: get_u32(v, "rate_permille")?,
            queue: v["queue"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(entry)
                .collect(),
            open_control: r.open_control,
            people,
        };
        let g = r.id.clone();
        let payload = GroupPayload {
            sent_ms: a.server_now(now).max(0),
            body: GroupBody::RoomState(s),
        }
        .encode()?;
        self.pass(a, &g, &payload)?;
        self.keep(&g, &payload, SLOT);
        self.event(json!({"type": "room_changed", "room": g}));
        Ok(())
    }

    /// What a member's player does now to stay with the room.
    ///
    /// A player falls behind by the time it takes to sound after a load or a
    /// jump, so each landing is measured and the next one aims that far ahead:
    /// always for an app that asks for it (`leads`), and for any when a jump would
    /// otherwise land so far behind that it only had to jump again.
    fn room_follow(&mut self, a: &Account, p: &Value, now: i64) -> Value {
        let nothing = json!({"do": "none"});
        let Some(r) = self
            .data
            .room
            .as_ref()
            .filter(|r| !r.hosting && !r.state.is_null())
        else {
            return nothing;
        };
        let (s, playing) = (&r.state, get_bool(p, "playing"));
        let current = &s["current"];
        let on = get_str(p, "item_id");
        if current.is_null() {
            return if on.is_empty() {
                nothing
            } else {
                json!({"do": "stop"})
            };
        }
        let plays = get_bool(s, "playing");
        let base = get_u32(s, "rate_permille").unwrap_or(1000).clamp(250, 4000);
        let mut target = get_i64(s, "position_ms");
        if plays {
            let passed = (a.server_now(now) - get_i64(s, "at_server_ms")).max(0);
            target += passed.saturating_mul(i64::from(base)) / 1000;
        }
        let length = get_i64(&current["item"], "duration_ms");
        // It is over here; the host says what comes next.
        if length > 0 && target >= length {
            return nothing;
        }
        let occurrence = get_str(current, "occurrence_id");
        let line = get_i64(s, "position_ms") - get_i64(s, "at_server_ms") * i64::from(base) / 1000;
        let kind = get_str(&current["item"], "kind");
        let starts = &mut self.data.starts;
        let leads = get_bool(p, "leads");
        let start = |what: &str, starts: &BTreeMap<String, [i64; 2]>| {
            let kind = format!("{what}:{kind}");
            // The shorter of the last two, so one slow start is not taken
            // for how it always is.
            let took = starts.get(&kind).map_or(0, |t| t[0].min(t[1]));
            // One that takes long lands a little behind, and one that turns
            // out quick a little ahead: neither has to jump for it.
            let lead = took.min(LAND_MS).max(took - LAND_MS);
            let asked = leads || (what == "seek" && took >= JUMP_MS);
            let lead = if plays && asked && (length == 0 || target + took < length) {
                lead
            } else {
                0
            };
            let start = Start {
                kind,
                line,
                at_ms: now,
                lead,
            };
            (lead, plays.then_some(start))
        };
        let f = &mut self.follow;
        if on != get_str(&current["item"], "youtube_id") {
            if f.occurrence == occurrence && now - f.loaded_ms < 5000 {
                return nothing;
            }
            let (lead, started) = start("load", starts);
            *f = Follow {
                occurrence: occurrence.to_owned(),
                loaded_ms: now,
                sought_ms: now,
                rate: 0,
                started,
            };
            return json!({"do": "load", "item": current["item"], "position_ms": target + lead, "playing": plays});
        }
        if f.occurrence != occurrence {
            f.occurrence = occurrence.to_owned();
            f.sought_ms = 0;
            f.started = None;
        }
        if plays != playing {
            f.rate = 0;
            f.started = None;
            return json!({"do": if plays { "play" } else { "pause" }});
        }
        let off = target - get_i64(p, "position_ms");
        if let Some(s) = f.started.take()
            && now - s.at_ms < START_MS
            && line.abs_diff(s.line) < 1000
        {
            let took = (s.lead + off).clamp(0, START_MS);
            let last = starts.entry(s.kind).or_default();
            *last = [last[1], took];
        }
        if off.abs() > if plays { JUMP_MS } else { JUMP_PAUSED_MS } {
            // A seek needs a moment before the position can be judged.
            if now - f.sought_ms < 3000 {
                return nothing;
            }
            f.sought_ms = now;
            let lead;
            (lead, f.started) = start("seek", starts);
            return json!({"do": "seek", "position_ms": target + lead});
        }
        if !plays {
            return nothing;
        }
        // One steady rate until in step: every change costs a player a moment.
        let normal = i64::from(base);
        let bent = match f.rate {
            0 => 0,
            rate => (i64::from(rate) - normal).signum(),
        };
        let catching_up = bent == off.signum() && off.abs() >= 20;
        let rate = if catching_up || off.abs() >= 80 {
            (normal + normal * 3 / 100 * off.signum()) as u32
        } else {
            base
        };
        if rate == f.rate {
            return nothing;
        }
        f.rate = rate;
        json!({"do": "rate", "rate_permille": rate})
    }

    /// The room is full: one of those a refused commit would have let in is
    /// told so, and stays invited for when there is space. Whether there was
    /// someone.
    pub(super) fn turn_away(&mut self, g: &str, added: &[String]) -> Result<bool> {
        let there = self.groups.members(&id(g)?).unwrap_or_default();
        let new = |d: &String| added.contains(d) && !there.iter().any(|m| hex(&m.device_id) == *d);
        let Some(r) = self.data.room.as_mut().filter(|r| r.id == g && r.hosting) else {
            return Ok(false);
        };
        let Some((who, device)) = r.members.iter().find(|(_, d)| new(d)) else {
            return Ok(false);
        };
        let (who, device) = (who.clone(), device.clone());
        r.members.remove(&who);
        if !r.invited.contains(&who) {
            r.invited.push(who.clone());
        }
        let name = self.name(&who);
        let body = json!({"kind": "room_join", "group": g, "join": false});
        self.post(&who, body, vec![device], false);
        self.event(json!({"type": "room_full", "room": g, "account_id": who, "name": name}));
        self.changed();
        Ok(true)
    }

    /// The room is over: whoever was asked and has not come is told, so no
    /// invitation is left that leads nowhere.
    fn withdraw_room(&mut self, r: &Room) {
        let there = id(&r.id)
            .and_then(|g| self.groups.members(&g))
            .unwrap_or_default();
        let waiting = r
            .members
            .iter()
            .filter(|(_, d)| !there.iter().any(|m| hex(&m.device_id) == **d));
        let mut to: Vec<String> = waiting.map(|(k, _)| k.clone()).collect();
        to.extend(
            r.invited
                .iter()
                .filter(|k| !r.members.contains_key(*k))
                .cloned(),
        );
        for k in to {
            if self.friend(&k).is_some() {
                let body = json!({"kind": "room_join", "group": r.id, "join": false});
                self.post(&k, body, Vec::new(), false);
            }
        }
    }

    /// Ends this device's part in the room; `tell` when the server and the
    /// host do not know yet.
    pub(super) fn end_room(&mut self, a: &Account, reason: &str, tell: bool) -> Result<()> {
        let Some(r) = self.data.room.take() else {
            return Ok(());
        };
        self.follow = Follow::default();
        if tell {
            let made = self.data.groups.get(&r.id).map(|g| g.made);
            match made {
                Some(true) if r.hosting => {
                    self.end_group(&r.id);
                    self.withdraw_room(&r);
                }
                Some(true) => self.leave_group(&r.id),
                Some(false) => {
                    self.data.groups.remove(&r.id);
                    self.groups.forget(&id(&r.id)?)?;
                }
                // Not let in yet: the host is told not to.
                None if r.host != hex(&a.account_id()) => {
                    let body = json!({"kind": "room_join", "group": r.id, "join": false});
                    self.post(&r.host, body, Vec::new(), false);
                }
                None => {}
            }
        }
        self.event(json!({"type": "room_ended", "room": r.id, "reason": reason}));
        Ok(())
    }

    // --- Shared playlists

    fn owns_playlist(&self, a: &Account, g: &str) -> bool {
        self.reg(&format!("playlist:{g}"))
            .is_some_and(|v| v["owner"] == *hex(&a.account_id()))
    }

    pub(super) fn create_playlist(
        &mut self,
        a: &mut Account,
        name: &str,
        summary: &str,
        songs: Vec<Value>,
        invite: Vec<String>,
        now: i64,
    ) -> Result<String> {
        let g = self.new_group(a, PLAYLIST, now)?;
        let v =
            json!({"owner": hex(&a.account_id()), "name": name, "members": [], "invited": invite});
        self.put(a, &format!("playlist:{g}"), v, now)?;
        self.data.shared.entry(g.clone()).or_default();
        self.edit_playlist(a, &g, name, summary, songs, now)?;
        Ok(g)
    }

    /// Makes a shared playlist read as the app now has it.
    fn edit_playlist(
        &mut self,
        a: &mut Account,
        g: &str,
        name: &str,
        summary: &str,
        mut songs: Vec<Value>,
        now: i64,
    ) -> Result<()> {
        if self.reg(&format!("playlist:{g}")).is_none() {
            return Err(Error::Malformed("no such playlist"));
        }
        let me = hex(&a.account_id());
        for s in &mut songs {
            if s.is_object() && s["added_by"].as_str().is_none_or(str::is_empty) {
                s["added_by"] = json!(me);
            }
        }
        let server_now = a.server_now(now).max(1);
        let draft = Draft {
            created_ms: server_now,
            name: name.to_owned(),
            summary: Some(cut(summary.trim(), 4096)),
            offline: false,
            songs,
        };
        let items = self.list(g)?.edit(&uuid(g), Some(&draft))?;
        if items.is_empty() {
            return Ok(());
        }
        let mut changes = Vec::new();
        for change in playlists::changes(&items)? {
            // Later than everything seen, however this device's clock runs.
            let (ms, count) = self.data.clock;
            self.data.clock = if server_now > ms {
                (server_now, 0)
            } else {
                (ms, count + 1)
            };
            let (hlc_ms, hlc_count) = self.data.clock;
            let clock = Clock {
                ms: hlc_ms,
                count: hlc_count,
                device: a.device_id(),
            };
            self.list(g)?.apply(playlists::OWN, &change, clock)?;
            changes.push(PlaylistChange {
                hlc_ms,
                hlc_count,
                device_id: a.device_id(),
                change,
            });
        }
        self.data.shared.entry(g.to_owned()).or_default().changed_ms = server_now;
        if self.owns_playlist(a, g) {
            self.amend(a, &format!("playlist:{g}"), "name", json!(name), now)?;
        }
        // Whoever is added later is sent the whole playlist then.
        if self.has_others(g) {
            self.keep_changes(a, g, changes, now)?;
        }
        self.changed();
        Ok(())
    }

    pub(super) fn send_playlist_invites(&mut self, g: &str, to: &[String]) {
        let name = self.playlist_name(g);
        let songs = self
            .list(g)
            .ok()
            .and_then(|l| l.get(&uuid(g)))
            .map_or(0, |l| l.songs.len());
        let body = json!({"kind": "playlist_invite", "group": g, "name": name, "songs": songs});
        for t in to {
            if self.friend(t).is_some() {
                self.post(t, body.clone(), Vec::new(), false);
            }
        }
    }

    // --- Blends

    /// This week, as samples count them.
    pub(super) fn week(a: &Account, now: i64) -> u32 {
        u32::try_from(a.server_now(now).max(0) / WEEK).unwrap_or(u32::MAX)
    }

    /// Whether a blend waits for this account's sample: a new week began, or
    /// it was accepted.
    pub(super) fn needs_sample(&self, b: &str, week: u32) -> bool {
        let Some(v) = self.reg(&format!("blend:{b}")) else {
            return false;
        };
        // Nothing of what is played goes to someone who has not said yes.
        let accepted = !get_bool(v, "asked") || self.reg(&format!("blend:{b}/theirs")).is_some();
        accepted
            && self
                .reg(&format!("blend:{b}/mine"))
                .is_none_or(|m| get_u32(m, "week").unwrap_or(0) < week)
    }

    fn blend_sample(&mut self, a: &mut Account, p: &Value, now: i64) -> Result<()> {
        let songs = p["songs"].as_array().map(Vec::as_slice).unwrap_or_default();
        let most = songs
            .iter()
            .map(|s| get_i64(s, "plays"))
            .max()
            .unwrap_or(0)
            .max(1);
        let weighed: Vec<Value> = songs
            .iter()
            .map(|s| {
                let weight = (get_i64(s, "plays").max(1) * 1000 / most).clamp(1, 1000);
                json!({"item": s["item"], "weight": weight})
            })
            .collect();
        let sample = letters::sample_json(&letters::sample_from(&Value::Array(weighed)));
        let week = Friends::week(a, now);
        let due: Vec<(String, String)> = self
            .regs("blend:")
            .filter(|(b, _)| !b.contains('/') && self.needs_sample(b, week))
            .map(|(b, v)| (b.to_owned(), get_str(v, "with").to_owned()))
            .collect();
        for (b, with) in due {
            let mine = json!({"week": week, "songs": sample});
            self.put(a, &format!("blend:{b}/mine"), mine, now)?;
            if self.friend(&with).is_some() {
                let body =
                    json!({"kind": "blend_sample", "blend": b, "week": week, "songs": sample});
                self.post(&with, body, Vec::new(), false);
            }
            self.mix(a, &b);
        }
        Ok(())
    }

    /// Ends a blend and tells the other.
    pub(super) fn end_blend(&mut self, a: &mut Account, b: &str, now: i64) -> Result<()> {
        let with = self
            .reg(&format!("blend:{b}"))
            .map(|v| get_str(v, "with").to_owned())
            .unwrap_or_default();
        if self.friend(&with).is_some() {
            self.post(
                &with,
                json!({"kind": "blend_end", "blend": b}),
                Vec::new(),
                false,
            );
        }
        self.drop_blend(a, b, now)
    }

    /// Drops a blend and both samples.
    pub(super) fn drop_blend(&mut self, a: &mut Account, b: &str, now: i64) -> Result<()> {
        for key in [
            format!("blend:{b}"),
            format!("blend:{b}/mine"),
            format!("blend:{b}/theirs"),
        ] {
            self.put(a, &key, Value::Null, now)?;
        }
        self.data.blended.remove(b);
        self.changed();
        Ok(())
    }

    /// Whether this account's activity group exists on the server, for the
    /// apps' settings.
    pub(super) fn shares_now(&self, a: &Account) -> bool {
        let mine = hex(&a.account_id());
        self.data
            .groups
            .values()
            .any(|g| g.kind == ACTIVITY && g.owner == mine && g.made)
    }
}
