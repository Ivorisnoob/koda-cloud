//! What arrives: a device's mail in its order (letters, welcomes, commits,
//! kept messages, notices), and live group messages.
//!
//! An item that needs a chain this device does not have yet waits, and with
//! it everything behind it, until that chain was fetched once.

use koda_core::Result;
use koda_core::friends::group::{Member, Received, Trust};
use koda_core::friends::seal::{Envelope, open_letter};
use koda_core::friends::social::{
    Activity, GroupBody, GroupPayload, Letter, LetterBody, RoomCommand, RoomState,
};
use koda_core::live::Presence;
use koda_core::playlists::{self, Clock};
use serde_json::{Value, json};

use super::data::{ACTIVITY, Asked, Group, Item, PLAYLIST, ROOM, Room, Shown};
use super::{DAY, Friends, LETTERS, MINUTE, Mail, clean, groups, id, letters};
use crate::account::Account;
use crate::codec::{array, hex, read};
use crate::live::{ACTIONS, body_json, name_of};

/// The most received items, chat messages and invitations kept.
const RECEIVED: usize = 500;
const CHAT: usize = 200;
const ASKED: usize = 20;

const LETTER: u64 = 1;
const WELCOME: u64 = 2;
const COMMIT: u64 = 3;
const MESSAGE: u64 = 4;
const GROUP_ENDED: u64 = 5;
const MEMBER_LEFT: u64 = 6;
const OWNER_CHANGED: u64 = 7;

/// How far one item got.
enum Step {
    Done,
    /// This account's chain has to be fetched first.
    LookUp(String),
}

impl Friends {
    /// Takes a `GetMailResponse` into the queue.
    pub(super) fn take_mail(&mut self, body: &[u8]) -> Result<()> {
        let r = read(body)?;
        for m in r.all(1) {
            let m = read(m)?;
            let mail = Mail {
                n: m.u64(1),
                kind: m.u64(2),
                from: hex(m.bytes(3)),
                from_device: hex(m.bytes(4)),
                letter_id: hex(m.bytes(5)),
                group: hex(m.bytes(6)),
                group_kind: m.u64(7),
                body: m.bytes(9).to_vec(),
            };
            let last = self.mail.back().map_or(self.data.mail_after, |l| l.n);
            if mail.n > last {
                self.mail.push_back(mail);
            }
        }
        self.need_mail = r.u64(2) != 0 && !self.mail.is_empty();
        Ok(())
    }

    /// Handles the mail that waits, up to the first item that needs a chain.
    pub(super) fn read_mail(&mut self, a: &mut Account, now: i64) -> Result<()> {
        // Who sent it is only known once the friends are.
        if self.need_friends && !self.data.ready {
            return Ok(());
        }
        while let Some(m) = self.mail.front().cloned() {
            let step = match m.kind {
                LETTER => self.open_mail(a, &m, now),
                WELCOME => self.welcome(a, &m, now),
                COMMIT | MESSAGE => self.group_message(a, &m.group, &m.body, Some(&m), now),
                GROUP_ENDED => self
                    .group_gone(a, &m.group, "ended", now)
                    .map(|()| Step::Done),
                MEMBER_LEFT => {
                    self.member_left(&m.group, &m.from_device);
                    Ok(Step::Done)
                }
                OWNER_CHANGED => {
                    self.owner_is(a, &m.group, &m.from);
                    Ok(Step::Done)
                }
                _ => Ok(Step::Done),
            };
            // An item that cannot be read will not read better later.
            if let Ok(Step::LookUp(account)) = step
                && self.look_up(a, m.n, &account, now)
            {
                return Ok(());
            }
            self.mail.pop_front();
            self.data.mail_after = m.n;
        }
        self.looked.clear();
        Ok(())
    }

    /// Asks for a chain an item needs; whether it is worth waiting for.
    fn look_up(&mut self, a: &Account, n: u64, account: &str, now: i64) -> bool {
        if account == hex(&a.account_id()) {
            // The app fetches this account's own chain; it is on its way
            // when a new device of ours is in a group already.
            let head = a.chain().map_or(0, |c| c.head_seq());
            let (from, until) = *self.own_chain.get_or_insert((head, now + 10 * MINUTE));
            if head == from && now < until {
                return true;
            }
            self.own_chain = None;
            return false;
        }
        if !self.looked.insert((n, account.to_owned())) {
            return self.fetching(account);
        }
        if !self.data.friends.contains_key(account) {
            self.data.met.entry(account.to_owned()).or_default();
        }
        match self.chain_mut(account) {
            Some(c) if !c.forked => {
                c.refetch = true;
                true
            }
            _ => false,
        }
    }

    /// Whether an account's chain is still to be fetched.
    fn fetching(&self, account: &str) -> bool {
        self.chain(account).is_some_and(|c| c.refetch && !c.gone)
    }

    /// Whether `owner` may say who is in a group: a friend, or in a room
    /// whoever its host handed it to, who was let in before.
    fn vouches(&self, g: &str, owner: &str) -> bool {
        self.friend(owner).is_some()
            || (self.data.groups.get(g).is_some_and(|e| e.kind == ROOM) && self.in_group(g, owner))
    }

    /// Whether an account has a device in a group.
    pub(super) fn in_group(&self, g: &str, account: &str) -> bool {
        id(g)
            .and_then(|g| self.groups.members(&g))
            .is_ok_and(|all| all.iter().any(|m| hex(&m.account_id) == account))
    }

    /// Whether a device may be in the group `g` of `owner`.
    pub(super) fn trust(&self, a: &Account, g: &str, owner: &str, m: &Member) -> Trust {
        if m.account_id == a.account_id() {
            let known = a
                .chain()
                .and_then(|c| c.active_devices().find(|d| d.device.id == m.device_id));
            return match known {
                Some(d) if d.device.dsk == m.dsk => Trust::Yes,
                Some(_) => Trust::No,
                None => Trust::LookUp,
            };
        }
        let account = hex(&m.account_id);
        // Someone who is not a friend is in it because its owner, who is one,
        // let them in. Their device is checked against their chain all the
        // same.
        if !self.data.friends.contains_key(&account) && !self.vouches(g, owner) {
            return Trust::No;
        }
        match self.chain(&account) {
            Some(c) if c.forked || c.gone => Trust::No,
            Some(c) => match c.devices.iter().find(|d| d.id == hex(&m.device_id)) {
                Some(d) if d.dsk == hex(&m.dsk) => Trust::Yes,
                Some(_) => Trust::No,
                None => Trust::LookUp,
            },
            None => Trust::LookUp,
        }
    }

    /// The same, once a chain was fetched for it: still unknown is no.
    fn settled(&self, a: &Account, g: &str, owner: &str, m: &Member, n: Option<u64>) -> Trust {
        let account = hex(&m.account_id);
        // Who is no longer there does not keep this device from following
        // the group to where they are out of it.
        if self.data.met.get(&account).is_some_and(|c| c.gone) && self.vouches(g, owner) {
            return Trust::Yes;
        }
        match self.trust(a, g, owner, m) {
            Trust::LookUp => {
                let fetched = n.is_some_and(|n| self.looked.contains(&(n, account.clone())))
                    && !self.fetching(&account);
                if fetched { Trust::No } else { Trust::LookUp }
            }
            t => t,
        }
    }

    // --- Groups

    fn welcome(&mut self, a: &mut Account, m: &Mail, now: i64) -> Result<Step> {
        let g = id(&m.group)?;
        let owner = id(&m.from)?;
        let mine = owner == a.account_id();
        if !mine && self.friend(&m.from).is_none() {
            return Ok(Step::Done);
        }
        let room = self.data.room.as_ref().is_some_and(|r| r.id == m.group);
        if m.group_kind == ROOM && !room {
            // Left before it was added: it goes off the route again.
            self.leave_group(&m.group);
            return Ok(Step::Done);
        }
        let joined = self.groups.join(&g, &owner, &m.body, &|w| {
            self.settled(a, &m.group, &m.from, w, Some(m.n))
        });
        match joined {
            Ok(Received::LookUp(account)) => return Ok(Step::LookUp(hex(&account))),
            Ok(_) => {}
            Err(e) => {
                // A group it cannot join is one it lost.
                let e2 = self.data.groups.entry(m.group.clone()).or_default();
                e2.kind = m.group_kind;
                e2.owner = m.from.clone();
                e2.made = true;
                e2.lost = true;
                return Err(e);
            }
        }
        self.members_changed = true;
        let epoch = self.groups.epoch(&g).unwrap_or(0);
        let e = self.data.groups.entry(m.group.clone()).or_default();
        *e = Group {
            kind: m.group_kind,
            owner: m.from.clone(),
            created_ms: e.created_ms,
            made: true,
            server_epoch: epoch,
            healed_ms: now,
            kept: std::mem::take(&mut e.kept),
            ..Group::default()
        };
        // When it was made decides between two activity groups of ours.
        if mine {
            self.saw_change(a, &m.group, now);
            self.need_friends = true;
        }
        match m.group_kind {
            ACTIVITY => {
                if let Some(f) = self.data.friends.get_mut(&m.from) {
                    f.shares = true;
                }
            }
            ROOM => {
                if let Some(r) = &mut self.data.room {
                    r.joined = true;
                    r.heard_ms = now;
                }
                self.people_from_leaves(a, &m.group);
                self.event(json!({"type": "room_joined", "room": m.group}));
            }
            _ => {
                self.data.shared.entry(m.group.clone()).or_default();
            }
        }
        self.changed();
        Ok(Step::Done)
    }

    /// Takes one MLS message, from the mail or live.
    pub(super) fn group_message_step(
        &mut self,
        a: &mut Account,
        g: &str,
        message: &[u8],
        n: Option<u64>,
    ) -> Result<Received> {
        let Some(group) = self.data.groups.get(g) else {
            return Ok(Received::Old);
        };
        let gid = id(g)?;
        if group.lost || !self.groups.has(&gid) {
            return Ok(Received::Old);
        }
        let owner = group.owner.clone();
        self.groups.receive(&gid, &id(&owner)?, message, &|w| {
            self.settled(a, g, &owner, w, n)
        })
    }

    fn group_message(
        &mut self,
        a: &mut Account,
        g: &str,
        message: &[u8],
        mail: Option<&Mail>,
        now: i64,
    ) -> Result<Step> {
        let commit = mail.is_some_and(|m| m.kind == COMMIT);
        match self.group_message_step(a, g, message, mail.map(|m| m.n)) {
            Ok(Received::Message { from, payload }) => {
                // A removed device's messages end with its chain's link, not
                // with the commit that follows it.
                let owner = self
                    .data
                    .groups
                    .get(g)
                    .map(|g| g.owner.clone())
                    .unwrap_or_default();
                match self.trust(a, g, &owner, &from) {
                    Trust::Yes => {}
                    // Not a friend any more, and still in a group of someone
                    // else's: heard again once their chain is here.
                    _ => return Ok(Step::Done),
                }
                self.payload(a, g, &from, *payload, now)?;
            }
            Ok(Received::Committed { added }) => {
                self.members_changed = true;
                if self.data.groups.get(g).map(|e| &*e.owner) == Some(&*hex(&a.account_id())) {
                    self.saw_change(a, g, now);
                }
                let gid = id(g)?;
                if self.groups.committing(&gid) {
                    self.groups.refused(&gid)?;
                }
                let epoch = self.groups.epoch(&gid).unwrap_or(0);
                let added: Vec<String> = added.iter().map(|m| hex(&m.device_id)).collect();
                if let Some(e) = self.data.groups.get_mut(g) {
                    e.commit = None;
                    e.server_epoch = e.server_epoch.max(epoch);
                    e.sent = 0;
                    e.healed_ms = now;
                    e.again.retain(|d| !added.contains(d));
                    e.left.retain(|d| !added.contains(d));
                }
                if self.data.room.as_ref().is_some_and(|r| r.id == g) {
                    self.people_from_leaves(a, g);
                }
                self.changed();
            }
            Ok(Received::Out) => self.group_gone(a, g, "ended", now)?,
            Ok(Received::Old) => {}
            Ok(Received::Behind) => {
                if mail.is_none() {
                    self.need_mail = true;
                } else if let Some(e) = self.data.groups.get_mut(g) {
                    e.lost = true;
                }
            }
            Ok(Received::LookUp(account)) => return Ok(Step::LookUp(hex(&account))),
            Err(_) => {
                // A lost commit is a lost group; a lost message is one
                // message.
                if commit && let Some(e) = self.data.groups.get_mut(g) {
                    e.lost = true;
                }
            }
        }
        Ok(Step::Done)
    }

    /// Reads one live group message.
    pub fn frame(
        &mut self,
        a: &mut Account,
        group: &[u8; 16],
        message: &[u8],
        now: i64,
    ) -> Result<()> {
        self.group_message(a, &hex(group), message, None, now)?;
        self.pump(a, now)
    }

    fn member_left(&mut self, g: &str, device: &str) {
        let Some(e) = self.data.groups.get_mut(g) else {
            return;
        };
        if !e.left.iter().any(|d| d == device) {
            e.left.push(device.to_owned());
        }
        if let Some(r) = &mut self.data.room
            && r.id == g
        {
            r.members.retain(|_, d| d != device);
            self.event(json!({"type": "room_changed", "room": g}));
        }
        self.changed();
    }

    fn payload(
        &mut self,
        a: &mut Account,
        g: &str,
        from: &Member,
        p: GroupPayload,
        now: i64,
    ) -> Result<()> {
        let Some(group) = self.data.groups.get(g) else {
            return Ok(());
        };
        let (kind, owner) = (group.kind, group.owner.clone());
        let sender = hex(&from.account_id);
        match (kind, p.body) {
            (ACTIVITY, GroupBody::Activity(act)) if sender == owner => {
                self.activity_from(&sender, act, p.sent_ms, now);
            }
            (ROOM, GroupBody::RoomState(s)) if sender == owner => self.room_state_from(g, &s, now),
            (ROOM, GroupBody::RoomCommand(c)) => self.room_command_from(g, &sender, &c),
            (ROOM, GroupBody::Reaction(emoji)) if self.in_room(g) => {
                self.event(json!({"type": "room_reaction", "room": g, "from": sender, "emoji": clean(&emoji)}));
            }
            (ROOM, GroupBody::Chat(text)) if self.in_room(g) => {
                let text = clean(&text);
                if !text.is_empty() {
                    self.chat(&sender, &text, p.sent_ms);
                    self.event(
                        json!({"type": "room_message", "room": g, "from": sender, "text": text}),
                    );
                }
            }
            (PLAYLIST, GroupBody::Playlist { changes, people }) => {
                let limit = a.server_now(now) + DAY;
                let uuid = groups::uuid(g);
                let mut any = false;
                for c in changes
                    .iter()
                    .filter(|c| c.hlc_ms <= limit && own_keys(&c.change, &uuid))
                {
                    let clock = Clock {
                        ms: c.hlc_ms,
                        count: c.hlc_count,
                        device: c.device_id,
                    };
                    any |= !self
                        .list(g)?
                        .apply(playlists::OWN, &c.change, clock)?
                        .is_empty();
                    self.data.clock = self.data.clock.max((c.hlc_ms, c.hlc_count));
                }
                let shared = self.data.shared.entry(g.to_owned()).or_default();
                if sender == owner && !people.is_empty() {
                    let names = people
                        .iter()
                        .map(|p| (hex(&p.account_id), clean(&p.name)))
                        .collect();
                    any |= shared.names != names;
                    shared.names = names;
                }
                if any {
                    shared.changed_ms = p.sent_ms;
                    if self.reg(&format!("playlist:{g}")).is_some() {
                        self.event(json!({"type": "playlist_changed", "playlist": g}));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn in_room(&self, g: &str) -> bool {
        self.data.room.as_ref().is_some_and(|r| r.id == g)
    }

    pub(super) fn chat(&mut self, from: &str, text: &str, at_ms: i64) {
        if let Some(r) = &mut self.data.room {
            r.chat
                .push(json!({"from": from, "text": text, "at_ms": at_ms}));
            let over = r.chat.len().saturating_sub(CHAT);
            r.chat.drain(..over);
        }
    }

    fn activity_from(&mut self, account: &str, act: Activity, sent_ms: i64, now: i64) {
        let Some(f) = self.data.friends.get_mut(account) else {
            return;
        };
        f.shares = true;
        if f.shown.as_ref().is_some_and(|s| s.sent_ms > sent_ms) {
            return;
        }
        f.shown = Some(if act.hidden {
            Shown {
                sent_ms,
                ..Shown::default()
            }
        } else {
            Shown {
                now: act.now.as_ref().map_or(Value::Null, presence),
                recent: act
                    .recent
                    .iter()
                    .map(|r| json!({"item": letters::shown(&r.item), "played_ms": r.played_ms}))
                    .collect(),
                sent_ms,
                at_ms: now,
            }
        });
        self.changed();
    }

    fn room_state_from(&mut self, g: &str, s: &RoomState, now: i64) {
        let Some(r) = self.data.room.as_mut().filter(|r| r.id == g && !r.hosting) else {
            return;
        };
        r.heard_ms = now;
        if s.version <= r.version {
            return;
        }
        r.version = s.version;
        r.title = clean(&s.title);
        r.open_control = s.open_control;
        for p in &s.people {
            r.names.insert(hex(&p.account_id), clean(&p.name));
        }
        r.state = room_state_json(s);
        self.event(json!({"type": "room_changed", "room": g}));
    }

    fn room_command_from(&mut self, g: &str, from: &str, c: &RoomCommand) {
        let Some(r) = self.data.room.as_ref().filter(|r| r.id == g) else {
            return;
        };
        if !r.hosting || !r.open_control || c.check().is_err() {
            return;
        }
        self.event(json!({
            "type": "room_command",
            "room": g,
            "from": from,
            "command": name_of(&ACTIONS, c.action),
            "position_ms": c.position_ms,
            "item": c.item.as_ref().map_or(Value::Null, letters::shown),
            "occurrence_id": c.occurrence_id.map(|o| hex(&o)),
            "to_index": c.to_index,
            "play_next": c.play_next,
        }));
    }

    // --- Letters

    fn open_mail(&mut self, a: &mut Account, m: &Mail, now: i64) -> Result<Step> {
        if self.data.letters.contains(&m.letter_id) {
            return Ok(Step::Done);
        }
        let from = id(&m.from)?;
        let own = from == a.account_id();
        if !own && self.friend(&m.from).is_none() {
            return Ok(Step::Done);
        }
        let from_device = id(&m.from_device)?;
        let (known, dsk) = if own {
            let c = a.chain().ok_or(koda_core::Error::Malformed("no chain"))?;
            let d = c.active_devices().find(|d| d.device.id == from_device);
            (Some(c.head_seq()), d.map(|d| d.device.dsk))
        } else {
            let f = self.friend(&m.from).expect("checked");
            let d = f.chain.devices.iter().find(|d| d.id == m.from_device);
            (f.chain.known_seq, d.and_then(|d| super::key32(&d.dsk).ok()))
        };
        // Whom it was sent to is inside; the envelope of a copy to this
        // account's own devices names the friend.
        let letter = self.open_for(a, m, &from, &from_device, known, dsk)?;
        let letter = match letter {
            Ok(l) => l,
            Err(step) => return Ok(step),
        };
        self.data.letters.push_back(m.letter_id.clone());
        if self.data.letters.len() > LETTERS {
            self.data.letters.pop_front();
        }
        if own {
            self.own_letter(&letter);
        } else {
            self.friends_letter(a, m, letter, now)?;
        }
        self.changed();
        Ok(Step::Done)
    }

    /// Opens and verifies a letter, or says to fetch its sender's chain.
    #[allow(clippy::type_complexity)]
    fn open_for(
        &self,
        a: &Account,
        m: &Mail,
        from: &[u8; 16],
        from_device: &[u8; 16],
        known: Option<u64>,
        dsk: Option<[u8; 32]>,
    ) -> Result<std::result::Result<Letter, Step>> {
        let me = a.account_id();
        // A copy of an own letter was written to a friend: each is tried,
        // since the server's word on whom is not needed.
        let to: Vec<[u8; 16]> = if *from == me {
            self.data
                .friends
                .keys()
                .filter_map(|k| id(k).ok())
                .collect()
        } else {
            vec![me]
        };
        let mut last = koda_core::Error::Malformed("letter");
        for to_account_id in to {
            let envelope = Envelope {
                letter_id: array(&crate::codec::unhex(&m.letter_id)?, "letter id")?,
                from_account_id: *from,
                from_device_id: *from_device,
                to_account_id,
                to_device_id: a.device_id(),
            };
            match open_letter(a.dxk(), &envelope, &m.body) {
                Ok(o) => {
                    let behind = known.is_none_or(|k| o.chain_seq() > k) || dsk.is_none();
                    let looked =
                        self.looked.contains(&(m.n, m.from.clone())) && !self.fetching(&m.from);
                    return match dsk {
                        _ if behind && !looked => Ok(Err(Step::LookUp(m.from.clone()))),
                        Some(dsk) => o.verify(&dsk).map(Ok),
                        None => Err(koda_core::Error::BadSignature(
                            "a letter from a device that is not theirs",
                        )),
                    };
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// A copy of what another device of this account sent.
    fn own_letter(&mut self, l: &Letter) {
        match &l.body {
            LetterBody::RoomJoin { group_id, .. } => {
                let g = hex(group_id);
                self.data.room_invites.retain(|i| i.id != g);
            }
            LetterBody::PlaylistAnswer { group_id, .. } => {
                let g = hex(group_id);
                self.data.playlist_invites.retain(|i| i.id != g);
            }
            _ => {}
        }
    }

    /// The host's no: the room this device asked to join is full, and the
    /// invitation is there again for later; or one not answered yet is over.
    fn not_let_in(&mut self, a: &Account, g: &str, host: &str, sent_ms: i64) -> Result<()> {
        let asked = |r: &&Room| r.id == g && r.host == host && !r.joined;
        if let Some(r) = self.data.room.as_ref().filter(asked) {
            let again = Asked {
                id: r.id.clone(),
                from: r.host.clone(),
                title: r.title.clone(),
                sent_ms,
                ..Asked::default()
            };
            ask(&mut self.data.room_invites, again);
            self.end_room(a, "full", false)?;
        } else {
            self.data
                .room_invites
                .retain(|i| i.id != g || i.from != host);
        }
        self.changed();
        Ok(())
    }

    fn friends_letter(&mut self, a: &mut Account, m: &Mail, l: Letter, now: i64) -> Result<()> {
        let from = m.from.clone();
        let name = self.name(&from);
        let asked = |id: &[u8; 16], title: &str, item: Value, songs: u32| Asked {
            id: hex(id),
            from: from.clone(),
            title: clean(title),
            item,
            songs,
            sent_ms: l.sent_ms,
        };
        match l.body {
            LetterBody::Profile(p) => {
                let new = letters::profile_json(&p);
                if let Some(f) = self.data.friends.get_mut(&from)
                    && letters::newer(&f.profile, &new)
                {
                    f.profile = new;
                }
            }
            LetterBody::Item { ref item, ref note } => {
                let item = letters::shown(item);
                let note = clean(note);
                self.data.received.insert(
                    0,
                    Item {
                        letter_id: m.letter_id.clone(),
                        from: from.clone(),
                        item: item.clone(),
                        note: note.clone(),
                        sent_ms: l.sent_ms,
                        seen: false,
                    },
                );
                self.data.received.truncate(RECEIVED);
                self.event(
                    json!({"type": "item_received", "letter_id": m.letter_id, "from": from,
                    "name": name, "item": item, "note": note}),
                );
            }
            LetterBody::RoomInvite {
                ref group_id,
                ref title,
                ref item,
            } => {
                let item = item.as_ref().map_or(Value::Null, letters::shown);
                let i = asked(group_id, title, item, 0);
                // Late mail about a room that is long over is not worth a
                // notification.
                if a.server_now(now) - l.sent_ms < 6 * super::HOUR && !self.in_room(&i.id) {
                    let (g, title) = (i.id.clone(), i.title.clone());
                    ask(&mut self.data.room_invites, i);
                    self.event(json!({"type": "room_invited", "room": g, "from": from, "name": name, "title": title}));
                }
            }
            LetterBody::RoomJoin { group_id, join } => {
                let g = hex(&group_id);
                let Some(r) = self.data.room.as_mut().filter(|r| r.id == g && r.hosting) else {
                    if !join {
                        self.not_let_in(a, &g, &from, l.sent_ms)?;
                    }
                    return Ok(());
                };
                if join && (r.invited.contains(&from) || r.members.contains_key(&from)) {
                    r.members.insert(from.clone(), m.from_device.clone());
                    r.names.insert(from.clone(), name);
                    if let Some(e) = self.data.groups.get_mut(&g) {
                        e.left.retain(|d| *d != m.from_device);
                    }
                } else if !join {
                    r.members.remove(&from);
                }
                r.invited.retain(|i| *i != from);
                self.event(json!({"type": "room_changed", "room": g}));
            }
            LetterBody::PlaylistInvite {
                ref group_id,
                name: ref list,
                songs,
            } => {
                let i = asked(group_id, list, Value::Null, songs);
                if self.reg(&format!("playlist:{}", i.id)).is_none() {
                    let (g, title) = (i.id.clone(), i.title.clone());
                    ask(&mut self.data.playlist_invites, i);
                    self.event(
                        json!({"type": "playlist_invited", "playlist": g, "from": from,
                        "name": title, "by": name}),
                    );
                }
            }
            LetterBody::PlaylistAnswer { group_id, join } => {
                self.playlist_answered(a, &hex(&group_id), &from, join, now)?;
            }
            LetterBody::GroupRejoin { group_id } => {
                if let Some(e) = self.data.groups.get_mut(&hex(&group_id))
                    && e.owner == hex(&a.account_id())
                    && !e.again.contains(&m.from_device)
                {
                    e.left.retain(|d| *d != m.from_device);
                    e.again.push(m.from_device.clone());
                }
            }
            LetterBody::BlendInvite { ref blend_id } => {
                let i = asked(blend_id, "", Value::Null, 0);
                if self.reg(&format!("blend:{}", i.id)).is_none() {
                    let b = i.id.clone();
                    ask(&mut self.data.blend_invites, i);
                    self.event(
                        json!({"type": "blend_invited", "blend": b, "from": from, "name": name}),
                    );
                }
            }
            LetterBody::BlendSample {
                ref blend_id,
                week,
                ref songs,
            } => {
                let b = hex(blend_id);
                if self
                    .reg(&format!("blend:{b}"))
                    .is_some_and(|v| v["with"] == *from)
                {
                    let v = json!({"week": week, "songs": letters::sample_json(songs)});
                    self.put(a, &format!("blend:{b}/theirs"), v, now)?;
                    self.mix(a, &b);
                }
            }
            LetterBody::BlendEnd { blend_id } => {
                let b = hex(&blend_id);
                self.data.blend_invites.retain(|i| i.id != b);
                if self
                    .reg(&format!("blend:{b}"))
                    .is_some_and(|v| v["with"] == *from)
                {
                    self.drop_blend(a, &b, now)?;
                }
            }
        }
        Ok(())
    }
}

/// Adds an invitation, once each and newest first.
fn ask(list: &mut Vec<Asked>, i: Asked) {
    list.retain(|o| o.id != i.id);
    list.insert(0, i);
    list.truncate(ASKED);
}

/// Whether a playlist change touches only its own playlist.
fn own_keys(change: &[u8], uuid: &str) -> bool {
    let prefix = format!("{uuid}/");
    serde_json::from_slice::<Value>(change).is_ok_and(|v| {
        v.as_array().is_some_and(|items| {
            items.iter().all(|i| {
                i["k"].as_str().is_some_and(|k| k.starts_with(&prefix)) && i["converted"].is_null()
            })
        })
    })
}

/// A friend's presence, for the apps.
fn presence(p: &Presence) -> Value {
    let mut v = body_json(&koda_core::live::Body::Presence(p.clone()));
    v["item"] = p.item.as_ref().map_or(Value::Null, letters::shown);
    v
}

/// A room's state, for the store and the apps.
pub(super) fn room_state_json(s: &RoomState) -> Value {
    let entry = |q: &koda_core::friends::social::RoomQueueItem| {
        json!({
            "occurrence_id": hex(&q.occurrence_id),
            "item": letters::shown(&q.item),
            "added_by": hex(&q.added_by),
        })
    };
    json!({
        "version": s.version,
        "current": s.current.as_ref().map_or(Value::Null, entry),
        "position_ms": s.position_ms,
        "at_server_ms": s.at_server_ms,
        "playing": s.playing,
        "rate_permille": s.rate_permille,
        "queue": s.queue.iter().map(entry).collect::<Vec<_>>(),
    })
}
