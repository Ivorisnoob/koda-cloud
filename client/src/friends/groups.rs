//! Who should be in this account's groups, and the requests that make it so:
//! making a group, claiming key packages, one commit at a time, and messages
//! kept for members who are away (friends.md, "Groups").

use std::collections::{BTreeSet, HashSet};

use koda_core::Result;
use koda_core::friends::group::Member;
use koda_core::friends::social::{GroupBody, GroupPayload, MAX_PEOPLE, Person, PlaylistChange};
use koda_core::pb::Enc;
use koda_core::playlists::Playlists;
use serde_json::{Value, json};

use super::data::{ACTIVITY, Group, Job, PLAYLIST, ROOM, Waiting};
use super::{
    COLLECTION, DAY, Friends, MINUTE, Request, What, alone, clean, cut, id, key32, me, request, url,
};
use crate::account::{Account, KeyState};
use crate::codec::{array, b64, hex, read, unb64, unhex};

/// The owner renews its keys in a group after this many messages, or this
/// long.
const HEAL_SENT: u32 = 1000;
const HEAL_AFTER: i64 = 7 * DAY;
/// How long a change of who is in a group waits for the account's sync, at
/// most: to send what this device wrote, and to hear what the others did.
const SAY_FIRST: i64 = 10 * 1000;
pub(super) const HEAR_FIRST: i64 = 20 * 1000;
/// The most devices one commit adds.
const MAX_ADDS: usize = 100;
/// The most playlist changes, in bytes, in one kept message.
pub(super) const CHUNK: usize = 52 * 1024;

/// The id a shared playlist has inside `own_playlists` changes: its group's
/// id written as an uppercase UUID.
pub(super) fn uuid(g: &str) -> String {
    let g = g.to_ascii_uppercase();
    if g.len() != 32 || !g.is_ascii() {
        return String::new();
    }
    [&g[..8], &g[8..12], &g[12..16], &g[16..20], &g[20..]].join("-")
}

impl Friends {
    // --- What the server says

    /// Takes the groups the server lists for this device.
    pub(super) fn take_groups(&mut self, a: &mut Account, list: &[&[u8]], now: i64) -> Result<()> {
        let mut listed = BTreeSet::new();
        for info in list {
            let i = read(info)?;
            let gid: [u8; 16] = array(i.bytes(1), "group id")?;
            let g = hex(&gid);
            listed.insert(g.clone());
            let ours = self.groups.epoch(&gid);
            let e = self.data.groups.entry(g).or_default();
            e.kind = i.u64(2);
            e.owner = hex(i.bytes(3));
            e.server_epoch = i.u64(4);
            e.members = i.all(5).into_iter().map(hex).collect();
            e.created_ms = i.u64(6) as i64;
            e.made = true;
            if ours.is_none_or(|n| n < e.server_epoch) {
                self.need_mail = true;
            }
        }
        let gone: Vec<String> = self
            .data
            .groups
            .iter()
            .filter(|(g, e)| e.made && !listed.contains(*g))
            .map(|(g, _)| g.clone())
            .collect();
        for g in gone {
            self.group_gone(a, &g, "ended", now)?;
        }
        Ok(())
    }

    /// The group ended, or this device is out of it.
    pub(super) fn group_gone(
        &mut self,
        a: &mut Account,
        g: &str,
        reason: &str,
        now: i64,
    ) -> Result<()> {
        let kind = self.data.groups.remove(g).map_or(0, |e| e.kind);
        self.seen.remove(g);
        self.members_changed = true;
        self.groups.forget(&id(g)?)?;
        if self.agreed_activity().as_deref() == Some(g) {
            self.put(a, "activity", Value::Null, now)?;
        }
        self.drop_group(a, g, kind, reason, now)
    }

    /// What ends with a group.
    pub(super) fn drop_group(
        &mut self,
        a: &mut Account,
        g: &str,
        kind: u64,
        reason: &str,
        now: i64,
    ) -> Result<()> {
        if self.data.room.as_ref().is_some_and(|r| r.id == g) {
            self.end_room(a, reason, false)?;
        }
        if kind == ACTIVITY {
            self.sharers();
        }
        let key = format!("playlist:{g}");
        let mine = hex(&a.account_id());
        if let Some(v) = self.reg(&key).cloned()
            && v["owner"] != *mine
        {
            let name = self.playlist_name(g);
            self.put(a, &key, Value::Null, now)?;
            self.data.shared.remove(g);
            self.lists.remove(g);
            self.event(json!({"type": "playlist_gone", "playlist": g, "name": name}));
        }
        self.changed();
        Ok(())
    }

    /// Who shares what they play: the owners of the activity groups held.
    fn sharers(&mut self) {
        let owners: HashSet<String> = self
            .data
            .groups
            .values()
            .filter(|e| e.kind == ACTIVITY && !e.lost)
            .map(|e| e.owner.clone())
            .collect();
        for (k, f) in &mut self.data.friends {
            f.shares = owners.contains(k);
            if !f.shares {
                f.shown = None;
            }
        }
    }

    /// A group has a new owner.
    pub(super) fn owner_is(&mut self, a: &Account, g: &str, to: &str) {
        let mine = to == hex(&a.account_id());
        // The server names the new owner; it can only be someone in it.
        if !self.in_group(g, to) {
            return;
        }
        if let Some(e) = self.data.groups.get_mut(g) {
            e.owner = to.to_owned();
        }
        let Some(r) = self.data.room.as_mut().filter(|r| r.id == g) else {
            return;
        };
        r.host = to.to_owned();
        if r.hosting != mine {
            r.hosting = mine;
            r.invited.clear();
            self.people_from_leaves(a, g);
            self.event(json!({"type": "room_host", "room": g, "hosting": mine}));
        }
        self.changed();
    }

    /// The people of a room, from the devices in its group.
    pub(super) fn people_from_leaves(&mut self, a: &Account, g: &str) {
        let Ok(leaves) = id(g).and_then(|g| self.groups.members(&g)) else {
            return;
        };
        if let Some(r) = self.data.room.as_mut().filter(|r| r.id == g) {
            r.members = leaves
                .iter()
                .filter(|m| m.device_id != a.device_id())
                .map(|m| (hex(&m.account_id), hex(&m.device_id)))
                .collect();
        }
    }

    // --- Who should be in one

    fn device(&self, account: &str, device: &str) -> Option<Member> {
        let d = self
            .friend(account)?
            .chain
            .devices
            .iter()
            .find(|d| d.id == device)?;
        Some(Member {
            account_id: id(account).ok()?,
            device_id: id(device).ok()?,
            dsk: key32(&d.dsk).ok()?,
        })
    }

    fn devices_of(&self, account: &str) -> Vec<Member> {
        self.friend(account)
            .map(|f| {
                f.chain
                    .devices
                    .iter()
                    .filter_map(|d| self.device(account, &d.id))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The devices that should be in a group of this account.
    fn wanted(&self, a: &Account, g: &str) -> Vec<Member> {
        let Some(e) = self.data.groups.get(g) else {
            return Vec::new();
        };
        let own = || {
            a.chain()
                .map(|c| {
                    c.active_devices()
                        .map(|d| Member {
                            account_id: a.account_id(),
                            device_id: d.device.id,
                            dsk: d.device.dsk,
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        };
        let mut out = match e.kind {
            ACTIVITY => {
                let mut out = own();
                for k in self.data.friends.keys().filter(|k| self.shares_with(k)) {
                    out.extend(self.devices_of(k));
                }
                out
            }
            ROOM => {
                let mut out: Vec<Member> = own()
                    .into_iter()
                    .filter(|m| m.device_id == a.device_id())
                    .collect();
                let leaves = id(g)
                    .and_then(|g| self.groups.members(&g))
                    .unwrap_or_default();
                if let Some(r) = self.data.room.as_ref().filter(|r| r.id == g) {
                    for (account, device) in &r.members {
                        // Someone the last host let in stays, friend or not.
                        let there = || {
                            leaves
                                .iter()
                                .find(|m| {
                                    hex(&m.account_id) == *account && hex(&m.device_id) == *device
                                })
                                .copied()
                        };
                        if self.data.friends.contains_key(account) {
                            out.extend(self.device(account, device));
                        } else {
                            out.extend(there());
                        }
                    }
                }
                out
            }
            _ => {
                let mut out = own();
                if let Some(v) = self.reg(&format!("playlist:{g}")) {
                    for k in v["members"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                    {
                        out.extend(self.devices_of(k));
                    }
                }
                out
            }
        };
        out.retain(|m| m.device_id == a.device_id() || !e.left.contains(&hex(&m.device_id)));
        out
    }

    /// Whether a group of this account may be sent to: nobody is in it who
    /// should not be.
    pub(super) fn may_send(&self, a: &Account, g: &str) -> bool {
        let Some(e) = self.data.groups.get(g) else {
            return false;
        };
        if !e.made || e.lost {
            return false;
        }
        let Ok(leaves) = id(g).and_then(|g| self.groups.members(&g)) else {
            return false;
        };
        if e.owner != hex(&a.account_id()) {
            return leaves.iter().all(|m| !self.unknown(m));
        }
        let wanted: HashSet<Member> = self.wanted(a, g).into_iter().collect();
        leaves.iter().all(|m| wanted.contains(m))
    }

    /// Whether others are in the group.
    pub(super) fn has_others(&self, g: &str) -> bool {
        id(g)
            .and_then(|g| self.groups.members(&g))
            .is_ok_and(|m| m.len() > 1)
    }

    /// The activity group this account's devices agreed on.
    fn agreed_activity(&self) -> Option<String> {
        self.reg("activity")
            .and_then(|v| v["group"].as_str())
            .map(str::to_owned)
    }

    /// This account's activity group: the one its devices agreed on, or the
    /// oldest while this device is not in that one.
    pub(super) fn activity_group(&self, a: &Account) -> Option<String> {
        let mine = hex(&a.account_id());
        if let Some(g) = self.agreed_activity()
            && self
                .data
                .groups
                .get(&g)
                .is_some_and(|e| e.kind == ACTIVITY && e.owner == mine && !e.lost)
        {
            return Some(g);
        }
        self.data
            .groups
            .iter()
            .filter(|(_, e)| e.kind == ACTIVITY && e.owner == mine && !e.lost)
            .min_by_key(|(g, e)| (e.created_ms, (*g).clone()))
            .map(|(g, _)| g.clone())
    }

    // --- Requests

    pub(super) fn plan_groups(&mut self, a: &mut Account, now: i64) -> Result<Option<Request>> {
        let mine = hex(&a.account_id());
        let current = a.key_state() == KeyState::Current;
        let all: Vec<String> = self.data.groups.keys().cloned().collect();
        for g in &all {
            let e = &self.data.groups[g];
            if e.lost || self.ending(g) {
                continue;
            }
            if e.owner == mine && current {
                if !e.made {
                    if self.held(&format!("make:{g}"), now) {
                        continue;
                    }
                    let body = Enc::new().bytes(1, &unhex(g)?).uint(2, e.kind).finish();
                    return Ok(request(
                        What::MakeGroup(g.clone()),
                        "POST",
                        "/v1/mls/groups",
                        Some(body),
                    ));
                }
                if let Some(r) = self.plan_commit(a, g, now)? {
                    return Ok(Some(r));
                }
            }
            if let Some(r) = self.plan_kept(a, g, now)? {
                return Ok(Some(r));
            }
        }
        Ok(None)
    }

    /// Whether this group's end is already on its way to the server.
    fn ending(&self, g: &str) -> bool {
        self.data.jobs.iter().any(|j| match j {
            Job::EndGroup { group } | Job::LeaveGroup { group } => group == g,
            _ => false,
        })
    }

    fn plan_kept(&mut self, a: &Account, g: &str, now: i64) -> Result<Option<Request>> {
        let e = &self.data.groups[g];
        let Some(k) = e.kept.front().cloned() else {
            return Ok(None);
        };
        if !e.made
            || e.commit.is_some()
            || self.held(&format!("kept:{g}"), now)
            || !self.may_send(a, g)
        {
            return Ok(None);
        }
        let gid = id(g)?;
        let Some(epoch) = self.groups.epoch(&gid) else {
            return Ok(None);
        };
        let message = self.encrypt(a, g, &unb64(&k.payload)?)?;
        let body = Enc::new()
            .bytes(1, &message)
            .uint(2, epoch)
            .uint(3, u64::from(k.slot))
            .finish();
        let path = format!("/v1/mls/groups/{}/messages", url(g)?);
        Ok(request(What::Kept(g.to_owned()), "POST", path, Some(body)))
    }

    /// The commit that brings a group to who should be in it, or the key
    /// packages it needs first.
    fn plan_commit(&mut self, a: &mut Account, g: &str, now: i64) -> Result<Option<Request>> {
        let gid = id(g)?;
        let key = format!("commit:{g}");
        // What another of our devices committed comes first.
        if self.need_mail || !self.mail.is_empty() || self.held(&key, now) {
            return Ok(None);
        }
        let Some(epoch) = self.groups.epoch(&gid) else {
            return Ok(None);
        };
        let send = |w: &Waiting| {
            let path = format!("/v1/mls/groups/{}/commit", url(g)?);
            Ok(request(
                What::Commit(g.to_owned()),
                "POST",
                path,
                Some(unb64(&w.body)?),
            ))
        };
        if let Some(w) = self.data.groups[g].commit.clone() {
            if !self.groups.committing(&gid) {
                self.data.groups.get_mut(g).expect("listed").commit = None;
            } else if w.unsure {
                if self.need_friends {
                    return Ok(None);
                }
                // Its mail is read and nobody else's commit was in it, so
                // the commit the server has is this one.
                if self.data.groups[g].server_epoch == epoch + 1 {
                    self.commit_done(a, g, now)?;
                    return Ok(None);
                }
                self.groups.refused(&gid)?;
                self.data.groups.get_mut(g).expect("listed").commit = None;
            } else {
                return send(&w);
            }
        }
        let leaves = self.groups.members(&gid)?;
        let wanted = self.wanted(a, g);
        let again: HashSet<String> = self.data.groups[g]
            .again
            .iter()
            .cloned()
            .chain(
                self.regs("rejoin:")
                    .filter_map(|(k, _)| k.strip_prefix(g)?.strip_prefix(':').map(str::to_owned)),
            )
            .collect();
        let me_device = a.device_id();
        let again = |m: &Member| m.device_id != me_device && again.contains(&hex(&m.device_id));
        let remove: Vec<[u8; 16]> = leaves
            .iter()
            .filter(|m| m.device_id != me_device && !wanted.contains(m))
            .map(|m| m.device_id)
            .collect();
        let missing: Vec<Member> = wanted
            .iter()
            .filter(|m| again(m) || !leaves.contains(m))
            .take(MAX_ADDS)
            .copied()
            .collect();
        let e = &self.data.groups[g];
        let heal = leaves.len() > 1 && (e.sent >= HEAL_SENT || now - e.healed_ms > HEAL_AFTER);
        if remove.is_empty() && missing.is_empty() && !heal {
            return Ok(None);
        }
        if e.kind != ROOM && !self.in_step(a, g, now) {
            self.pause(&key, 300, now);
            return Ok(None);
        }
        // A package claimed for someone else's keys is of no use.
        self.packages.retain(|d, kp| {
            missing
                .iter()
                .find(|m| hex(&m.device_id) == *d)
                .is_none_or(|m| self.groups.check_key_package(kp, m))
        });
        let mut short: Option<(String, Vec<String>)> = None;
        for m in &missing {
            let account = hex(&m.account_id);
            if self.packages.contains_key(&hex(&m.device_id))
                || self.held(&format!("claim:{account}"), now)
            {
                continue;
            }
            let s = short.get_or_insert_with(|| (account.clone(), Vec::new()));
            if s.0 == account {
                s.1.push(hex(&m.device_id));
            }
        }
        // Someone who has to go goes first; the others can wait a request.
        if remove.is_empty()
            && let Some((account, devices)) = short
        {
            let mut body = Enc::new().bytes(1, &unhex(&account)?);
            for d in &devices {
                body = body.bytes(2, &unhex(d)?);
            }
            return Ok(request(
                What::Claim(account, devices),
                "POST",
                "/v1/mls/key-packages/claim",
                Some(body.finish()),
            ));
        }
        let add: Vec<(Member, Vec<u8>)> = missing
            .iter()
            .filter_map(|m| Some((*m, self.packages.get(&hex(&m.device_id))?.clone())))
            .collect();
        if add.is_empty() && remove.is_empty() && !heal {
            return Ok(None);
        }
        // A device added again leaves its old place in the same commit.
        let mut out = remove;
        out.extend(
            add.iter()
                .filter(|(m, _)| leaves.contains(m))
                .map(|(m, _)| m.device_id),
        );
        let c = match self.groups.commit(&me(a), &gid, &add, &out) {
            Ok(c) => c,
            Err(_) => {
                for (m, _) in &add {
                    self.packages.remove(&hex(&m.device_id));
                }
                self.wait(&key, None, now);
                return Ok(None);
            }
        };
        let mut body = Enc::new().uint(1, epoch).bytes(2, &c.commit);
        for (m, _) in &add {
            self.packages.remove(&hex(&m.device_id));
            body = body.bytes(3, &m.device_id);
        }
        body = body.bytes(4, &c.welcome);
        for d in &out {
            body = body.bytes(5, d);
        }
        let w = Waiting {
            body: b64(&body.finish()),
            added: add.iter().map(|(m, _)| hex(&m.device_id)).collect(),
            unsure: false,
        };
        let r = send(&w)?;
        self.data.groups.get_mut(g).expect("listed").commit = Some(w);
        Ok(r)
    }

    /// Whether this device knows what the account's others want, and they
    /// know what it wants, so far as its sync log tells: only then does it
    /// change who is in a group of theirs. Who shares with whom travels in
    /// the log and the groups in the mail, so two devices would otherwise
    /// each undo what the other just did.
    fn in_step(&self, a: &Account, g: &str, now: i64) -> bool {
        if alone(a) {
            return true;
        }
        let within = |since: i64, ms: i64| (0..ms).contains(&(now - since));
        if a.is_pending(COLLECTION) && within(self.wrote_ms, SAY_FIRST) {
            return false;
        }
        let opened = (0, self.opened_ms.unwrap_or(now));
        let (pulls, since) = self.seen.get(g).copied().unwrap_or(opened);
        // What the listener takes someone out of here is not to wait.
        let heard = a.pulls() > pulls || self.took_out_ms > since;
        (heard && !a.is_untaken(COLLECTION)) || !within(since, HEAR_FIRST)
    }

    /// Another of this account's devices changed one of its groups.
    pub(super) fn saw_change(&mut self, a: &Account, g: &str, now: i64) {
        self.seen.insert(g.to_owned(), (a.pulls(), now));
    }

    /// The server took this device's commit.
    pub(super) fn commit_done(&mut self, a: &mut Account, g: &str, now: i64) -> Result<()> {
        let gid = id(g)?;
        self.groups.committed(&gid)?;
        self.members_changed = true;
        let epoch = self.groups.epoch(&gid).unwrap_or(0);
        let Some(e) = self.data.groups.get_mut(g) else {
            return Ok(());
        };
        let added = e.commit.take().map(|w| w.added).unwrap_or_default();
        e.again.retain(|d| !added.contains(d));
        e.server_epoch = e.server_epoch.max(epoch);
        e.sent = 0;
        e.healed_ms = now;
        let kind = e.kind;
        // Who shares activity with whom is a switch: someone taken out may
        // come back. Leaving a room or playlist lasts until they ask.
        if kind == ACTIVITY {
            e.left.clear();
        }
        for d in &added {
            self.put(a, &format!("rejoin:{g}:{d}"), Value::Null, now)?;
        }
        if !added.is_empty() {
            match kind {
                ACTIVITY => self.keep_activity(a, now)?,
                ROOM => self.keep_room(a, now)?,
                _ => self.keep_playlist(a, g, now)?,
            }
        }
        self.changed();
        Ok(())
    }

    /// Takes a `ClaimKeyPackagesResponse`.
    pub(super) fn take_packages(
        &mut self,
        account: &str,
        body: &[u8],
        wanted: &[String],
        now: i64,
    ) -> Result<()> {
        for p in read(body)?.all(1) {
            let p = read(p)?;
            let device = hex(p.bytes(1));
            if wanted.contains(&device) {
                self.packages.insert(device, p.bytes(2).to_vec());
            }
        }
        // A device without packages was only just added, or runs an app
        // without friends: ask again, less often each time.
        let key = format!("claim:{account}");
        if wanted.iter().any(|d| !self.packages.contains_key(d)) {
            self.wait(&key, None, now);
        } else {
            self.data.backoff.remove(&key);
        }
        Ok(())
    }

    /// The server made a group: the invitations go out.
    pub(super) fn group_made(&mut self, g: &str, now: i64) {
        let Some(e) = self.data.groups.get_mut(g) else {
            return;
        };
        e.made = true;
        e.healed_ms = now;
        match e.kind {
            ROOM => {
                let to = self
                    .data
                    .room
                    .as_ref()
                    .filter(|r| r.id == g)
                    .map(|r| r.invited.clone());
                self.send_room_invites(&to.unwrap_or_default());
            }
            PLAYLIST => {
                let to = self.playlist_list(g, "invited");
                self.send_playlist_invites(g, &to);
            }
            _ => {}
        }
        self.changed();
    }

    // --- Keeping them in order

    /// What follows from the groups as they now are, once nothing waits to
    /// be read: groups nobody wants end, lost ones are asked for again, and
    /// the activity group exists while someone is shared with.
    pub(super) fn settle(&mut self, a: &mut Account, now: i64) -> Result<()> {
        if self.need_mail || self.need_friends || !self.mail.is_empty() || !self.data.ready {
            return Ok(());
        }
        let mine = hex(&a.account_id());
        let device = hex(&a.device_id());
        let all: Vec<String> = self.data.groups.keys().cloned().collect();
        for g in all {
            if self.ending(&g) {
                continue;
            }
            let gid = id(&g)?;
            let epoch = self.groups.epoch(&gid);
            let e = self.data.groups.get_mut(&g).expect("listed");
            if !e.made {
                continue;
            }
            let behind = epoch.is_none_or(|n| n < e.server_epoch) && e.commit.is_none();
            if !e.lost && behind {
                e.lost = true;
                self.changed();
            }
            let e = self.data.groups[&g].clone();
            let here = self.data.room.as_ref().is_some_and(|r| r.id == g);
            match e.kind {
                ROOM if !here => self.close_group(&g, &e, &mine),
                ROOM if e.lost => self.end_room(a, "lost", true)?,
                PLAYLIST
                    if self.reg(&format!("playlist:{g}")).is_none()
                        && now - e.healed_ms > 10 * MINUTE =>
                {
                    self.close_group(&g, &e, &mine);
                }
                _ if e.lost && now - e.asked_ms > DAY => {
                    self.groups.forget(&gid)?;
                    let others = a.chain().is_some_and(|c| {
                        c.active_devices().any(|d| {
                            let d = hex(&d.device.id);
                            d != device && e.members.contains(&d)
                        })
                    });
                    if e.owner != mine {
                        if self.friend(&e.owner).is_some() {
                            self.post(
                                &e.owner,
                                json!({"kind": "group_rejoin", "group": g}),
                                Vec::new(),
                                false,
                            );
                        }
                    } else if others {
                        self.put(a, &format!("rejoin:{g}:{device}"), json!({"at": now}), now)?;
                    } else if e.kind == PLAYLIST {
                        self.make_playlist_again(a, &g, now)?;
                        continue;
                    } else {
                        self.close_group(&g, &e, &mine);
                    }
                    if let Some(e) = self.data.groups.get_mut(&g) {
                        e.asked_ms = now;
                    }
                }
                _ => {}
            }
        }

        let sharing = self
            .data
            .friends
            .keys()
            .any(|k| self.friend(k).is_some() && self.shares_with(k));
        let kept = self.activity_group(a);
        let agreed = self.agreed_activity();
        // Only the group agreed on tells which others are too many: a device
        // that has not synced yet must not end what the others use.
        if agreed.is_some() && (!sharing || kept == agreed) {
            let extra: Vec<(String, Group)> = self
                .data
                .groups
                .iter()
                .filter(|(g, e)| {
                    e.kind == ACTIVITY
                        && e.owner == mine
                        && e.made
                        && (!sharing || Some(*g) != kept.as_ref())
                })
                .map(|(g, e)| (g.clone(), e.clone()))
                .collect();
            for (g, e) in &extra {
                if !self.ending(g) {
                    self.close_group(g, e, &mine);
                }
            }
            if !sharing {
                self.put(a, "activity", Value::Null, now)?;
            }
        }
        if sharing && a.key_state() == KeyState::Current {
            match (kept, agreed) {
                (Some(g), None) => self.put(a, "activity", json!({ "group": g }), now)?,
                (None, Some(g)) if self.ask_devices(a, &g, now)? => {}
                (None, _) => {
                    let g = self.new_group(a, ACTIVITY, now)?;
                    self.put(a, "activity", json!({ "group": g }), now)?;
                }
                _ => {}
            }
        }
        self.ask_for_playlists(a, now)?;
        self.meet_members(a)?;
        self.sharers();
        Ok(())
    }

    /// Whether a device belongs to someone whose chain this device cannot
    /// check it against.
    fn unknown(&self, m: &Member) -> bool {
        self.data
            .met
            .get(&hex(&m.account_id))
            .is_some_and(|c| c.gone || c.forked)
    }

    /// Keeps the chains of exactly those people who are in a group with this
    /// account and are not its friends.
    fn meet_members(&mut self, a: &Account) -> Result<()> {
        if !std::mem::take(&mut self.members_changed) {
            return Ok(());
        }
        let mine = a.account_id();
        let mut there = BTreeSet::new();
        for g in self.data.groups.keys() {
            for m in self.groups.members(&id(g)?).unwrap_or_default() {
                let k = hex(&m.account_id);
                if m.account_id != mine && !self.data.friends.contains_key(&k) {
                    there.insert(k);
                }
            }
        }
        self.data.met.retain(|k, _| there.contains(k));
        for k in there {
            let c = self.data.met.entry(k.clone()).or_default();
            // Someone whose chain was not to be had may be here anew, in
            // another group.
            if c.gone || c.known_seq.is_none() {
                c.gone = false;
                c.refetch = true;
                self.data.backoff.remove(&format!("chain:{k}"));
            }
        }
        Ok(())
    }

    /// Asks this account's other devices to add this one to a group of
    /// theirs. False when there is nobody to ask, or nobody answered.
    fn ask_devices(&mut self, a: &mut Account, g: &str, now: i64) -> Result<bool> {
        let me = a.device_id();
        let others = a
            .chain()
            .is_some_and(|c| c.active_devices().any(|d| d.device.id != me));
        if !others {
            return Ok(false);
        }
        if self.data.key_packages == 0 && !self.data.last_resort {
            // They could not add it yet.
            return Ok(true);
        }
        let rejoin = format!("rejoin:{g}:{}", hex(&me));
        let wait = format!("ask:{g}");
        if self.reg(&rejoin).is_none() {
            self.put(a, &rejoin, json!({ "at": now }), now)?;
            self.wait(&wait, Some(10 * MINUTE), now);
        }
        Ok(self.held(&wait, now))
    }

    /// A device added to the account later asks for the playlists it shares,
    /// and stops asking for what it got or what ended.
    fn ask_for_playlists(&mut self, a: &mut Account, now: i64) -> Result<()> {
        let mine = hex(&a.account_id());
        let device = hex(&a.device_id());
        let missing: Vec<String> = self
            .regs("playlist:")
            .filter(|(g, v)| v["owner"] == *mine && !self.data.groups.contains_key(*g))
            .map(|(g, _)| g.to_owned())
            .collect();
        for g in &missing {
            self.ask_devices(a, g, now)?;
        }
        let agreed = self.agreed_activity();
        let done: Vec<String> = self
            .regs("rejoin:")
            .filter_map(|(k, _)| k.strip_suffix(&device)?.strip_suffix(':'))
            .filter(|g| match self.data.groups.get(*g) {
                Some(e) => !e.lost,
                None => agreed.as_deref() != Some(g) && !missing.iter().any(|m| m == g),
            })
            .map(str::to_owned)
            .collect();
        for g in done {
            self.put(a, &format!("rejoin:{g}:{device}"), Value::Null, now)?;
            self.data.backoff.remove(&format!("ask:{g}"));
        }
        Ok(())
    }

    /// Ends a group of ours, or leaves someone else's.
    fn close_group(&mut self, g: &str, e: &Group, mine: &str) {
        if e.owner == *mine {
            self.data.jobs.push_back(Job::EndGroup {
                group: g.to_owned(),
            });
        } else {
            self.leave_group(g);
        }
    }

    pub(super) fn leave_group(&mut self, g: &str) {
        if !self.ending(g) {
            self.data.jobs.push_back(Job::LeaveGroup {
                group: g.to_owned(),
            });
        }
    }

    pub(super) fn end_group(&mut self, g: &str) {
        if !self.ending(g) {
            self.data.jobs.push_back(Job::EndGroup {
                group: g.to_owned(),
            });
        }
    }

    // --- Shared playlists

    /// A shared playlist's own list of accounts, `members` or `invited`.
    pub(super) fn playlist_list(&self, g: &str, field: &str) -> Vec<String> {
        self.reg(&format!("playlist:{g}"))
            .and_then(|v| v[field].as_array())
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect()
    }

    /// Its songs and names, read from the store once.
    pub(super) fn list(&mut self, g: &str) -> Result<&mut Playlists> {
        if !self.lists.contains_key(g) {
            let state = self
                .data
                .shared
                .get(g)
                .map(|s| s.state.as_str())
                .unwrap_or("");
            let list = if state.is_empty() {
                Playlists::new()
            } else {
                Playlists::load(state.as_bytes())?
            };
            self.lists.insert(g.to_owned(), list);
        }
        Ok(self.lists.get_mut(g).expect("inserted"))
    }

    pub(super) fn playlist_name(&mut self, g: &str) -> String {
        let named = self
            .list(g)
            .ok()
            .and_then(|l| l.get(&uuid(g)))
            .map(|p| clean(&p.name));
        named.filter(|n| !n.is_empty()).unwrap_or_else(|| {
            let v = self.reg(&format!("playlist:{g}"));
            clean(v.and_then(|v| v["name"].as_str()).unwrap_or(""))
        })
    }

    /// Everyone in a playlist of ours, for the members who do not know each
    /// other.
    fn playlist_people(&self, a: &Account, g: &str) -> Vec<Person> {
        let named = |account: [u8; 16], name: String| Person {
            account_id: account,
            name: cut(&name, 64),
        };
        let mut out = vec![named(a.account_id(), self.my_name())];
        for k in self
            .playlist_list(g, "members")
            .into_iter()
            .take(MAX_PEOPLE - 1)
        {
            if let Ok(account) = id(&k) {
                out.push(named(account, self.name(&k)));
            }
        }
        out
    }

    /// Keeps changes of a shared playlist for its members, in messages that
    /// fit.
    pub(super) fn keep_changes(
        &mut self,
        a: &Account,
        g: &str,
        changes: Vec<PlaylistChange>,
        now: i64,
    ) -> Result<()> {
        let mine = self
            .data
            .groups
            .get(g)
            .is_some_and(|e| e.owner == hex(&a.account_id()));
        let mut people = if mine {
            self.playlist_people(a, g)
        } else {
            Vec::new()
        };
        let mut batch: Vec<PlaylistChange> = Vec::new();
        let mut size = 0;
        let mut batches = Vec::new();
        for c in changes {
            let n = c.change.len() + 64;
            if !batch.is_empty() && (size + n > CHUNK || batch.len() == 1000) {
                batches.push(std::mem::take(&mut batch));
                size = 0;
            }
            size += n;
            batch.push(c);
        }
        if !batch.is_empty() || !people.is_empty() {
            batches.push(batch);
        }
        for changes in batches {
            let body = GroupBody::Playlist {
                changes,
                people: std::mem::take(&mut people),
            };
            let payload = GroupPayload {
                sent_ms: a.server_now(now).max(0),
                body,
            }
            .encode()?;
            self.keep(g, &payload, 0);
        }
        Ok(())
    }

    /// Sends a playlist's whole state, for a device that was just added.
    fn keep_playlist(&mut self, a: &Account, g: &str, now: i64) -> Result<()> {
        let body: Value =
            serde_json::from_slice(&self.list(g)?.snapshot(koda_core::playlists::OWN)?)
                .map_err(|_| koda_core::Error::Malformed("shared playlist"))?;
        // Items of one clock were one change, and stay one.
        let mut changes: Vec<PlaylistChange> = Vec::new();
        let mut parts: std::collections::BTreeMap<(i64, u32, String), Vec<Value>> =
            Default::default();
        for it in body["items"].as_array().into_iter().flatten() {
            let c = &it["c"];
            let clock = (
                c[0].as_i64().unwrap_or(0),
                c[1].as_u64().unwrap_or(0) as u32,
                c[2].as_str().unwrap_or("").to_owned(),
            );
            parts
                .entry(clock)
                .or_default()
                .push(json!({"k": it["k"], "v": it["v"]}));
        }
        for ((hlc_ms, hlc_count, device), items) in parts {
            let device_id = id(&device)?;
            let mut push = |items: &[Value]| {
                changes.push(PlaylistChange {
                    hlc_ms,
                    hlc_count,
                    device_id,
                    change: serde_json::to_vec(items).expect("serializable"),
                });
            };
            let (mut from, mut size) = (0, 0);
            for (i, it) in items.iter().enumerate() {
                let n = it.to_string().len() + 1;
                if size + n > koda_core::playlists::MAX_CHANGE && i > from {
                    push(&items[from..i]);
                    (from, size) = (i, 0);
                }
                size += n;
            }
            push(&items[from..]);
        }
        self.keep_changes(a, g, changes, now)
    }

    /// An answer to an invitation to a playlist of ours.
    pub(super) fn playlist_answered(
        &mut self,
        a: &mut Account,
        g: &str,
        from: &str,
        join: bool,
        now: i64,
    ) -> Result<()> {
        let key = format!("playlist:{g}");
        let mine = hex(&a.account_id());
        if self.reg(&key).is_none_or(|v| v["owner"] != *mine) {
            return Ok(());
        }
        let mut members = self.playlist_list(g, "members");
        let mut invited = self.playlist_list(g, "invited");
        let known = members.iter().any(|m| m == from);
        if join && !known && !invited.iter().any(|m| m == from) {
            return Ok(());
        }
        invited.retain(|m| m != from);
        members.retain(|m| m != from);
        if join {
            members.push(from.to_owned());
            // Back after leaving: none of their devices stays out.
            let devices: Vec<String> = self
                .devices_of(from)
                .iter()
                .map(|m| hex(&m.device_id))
                .collect();
            if let Some(e) = self.data.groups.get_mut(g) {
                e.left.retain(|d| !devices.contains(d));
            }
        }
        let mut v = self.reg(&key).cloned().unwrap_or(Value::Null);
        v["members"] = json!(members);
        v["invited"] = json!(invited);
        self.put(a, &key, v, now)?;
        if !join && self.has_others(g) {
            // The others see who is still in it.
            self.keep_changes(a, g, Vec::new(), now)?;
        }
        self.event(json!({"type": "playlist_changed", "playlist": g}));
        Ok(())
    }

    /// Drops this device's side of a playlist, and its place in the group.
    pub(super) fn leave_playlist_here(&mut self, a: &Account, g: &str) {
        self.data.shared.remove(g);
        self.lists.remove(g);
        match self.data.groups.get(g) {
            Some(e) if e.owner == hex(&a.account_id()) => self.end_group(g),
            Some(_) => self.leave_group(g),
            None => {}
        }
        self.changed();
    }

    /// A playlist whose group nobody of ours can read any more is made again
    /// from this device's copy, and its people are asked again.
    fn make_playlist_again(&mut self, a: &mut Account, g: &str, now: i64) -> Result<()> {
        let old = self.list(g)?.get(&uuid(g));
        let mut people = self.playlist_list(g, "members");
        people.extend(self.playlist_list(g, "invited"));
        self.put(a, &format!("playlist:{g}"), Value::Null, now)?;
        self.leave_playlist_here(a, g);
        if let Some(p) = old {
            self.create_playlist(
                a,
                &p.name,
                p.summary.as_deref().unwrap_or(""),
                p.songs,
                people,
                now,
            )?;
        }
        Ok(())
    }
}
