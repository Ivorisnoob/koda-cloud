//! The whole state the apps draw (client/README.md, "The state").

use serde_json::{Value, json};

use super::data::Job;
use super::groups::uuid;
use super::{Friends, HOUR, id, letters};
use crate::account::Account;
use crate::codec::hex;
use crate::live::{get_bool, get_str};

/// What a friend plays is live for this long after it was last heard of.
const LIVE: i64 = 90 * 1000;
/// An invitation to a room is shown for this long.
const ROOM_INVITE: i64 = 6 * HOUR;

impl Friends {
    /// The state to draw at `now`.
    pub fn state(&mut self, a: &Account, now: i64) -> Value {
        let server_now = a.server_now(now);
        let me = hex(&a.account_id());
        let playlists = self.playlists_view(&me);
        let d = &self.data;

        let profile = self.reg("profile").cloned().unwrap_or(Value::Null);
        let mut busy: Vec<&str> = d
            .jobs
            .iter()
            .filter(|j| !matches!(j, Job::Letter { body, .. } if !letters::told(body)))
            .map(Job::action)
            .collect();
        busy.sort_unstable();
        busy.dedup();

        let mut friends: Vec<Value> = d
            .friends
            .keys()
            .map(|k| self.friend_view(k, server_now))
            .collect();
        friends.sort_by_key(|f| {
            let live = get_bool(&f["activity"], "live");
            (!live, get_str(f, "name").to_lowercase())
        });

        let mut outgoing: Vec<Value> = d
            .jobs
            .iter()
            .filter_map(|j| match j {
                Job::Lookup { username, .. } => Some((String::new(), username)),
                Job::Ask {
                    request_id,
                    username,
                    invite: None,
                    ..
                } => Some((request_id.clone(), username)),
                _ => None,
            })
            .map(|(id, username)| {
                json!({"request_id": id, "username": username, "created_ms": server_now, "sending": true})
            })
            .collect();
        outgoing.extend(d.outgoing.iter().map(|o| {
            json!({"request_id": o.request_id, "username": o.username, "created_ms": o.created_ms, "sending": false})
        }));

        let week = Friends::week(a, now);
        let blends: Vec<Value> = self
            .regs("blend:")
            .filter(|(b, _)| !b.contains('/'))
            .map(|(b, v)| {
                let done = d.blended.get(b);
                json!({
                    "blend": b,
                    "with": v["with"],
                    "status": if done.is_some() { "ready" } else { "waiting" },
                    "week": done.map_or(week, |x| x.week),
                    "songs": done.map(|x| x.songs.clone()).unwrap_or_default(),
                    "match_percent": done.map_or(0, |x| x.match_percent),
                    "needs_sample": self.needs_sample(b, week),
                })
            })
            .collect();

        json!({
            "version": d.version,
            "ready": d.ready,
            "me": {
                "account_id": me,
                "username": d.username,
                "name": get_str(&profile, "name"),
                "bio": get_str(&profile, "bio"),
                "favourite": profile["favourite"],
                "picture": profile["picture"],
                "hidden": self.hidden(),
                "sharing": self.shares_now(a),
            },
            "friends": friends,
            "incoming": d.incoming.iter().map(|i| json!({
                "request_id": i.request_id, "username": i.username, "name": i.name, "picture": i.picture,
                "note": i.note, "created_ms": i.created_ms, "readable": i.readable,
            })).collect::<Vec<_>>(),
            "outgoing": outgoing,
            "blocked": d.blocked.iter().map(|b| json!({"account_id": b, "name": self.name(b)})).collect::<Vec<_>>(),
            "invites": d.invites.iter().filter(|i| i.expires_ms > server_now && i.uses_left > 0).map(|i| json!({
                "invite_id": i.invite_id, "link": self.link_of(a, &i.invite_id),
                "expires_ms": i.expires_ms, "uses_left": i.uses_left,
            })).collect::<Vec<_>>(),
            "received": d.received.iter().map(|i| json!({
                "letter_id": i.letter_id, "from": i.from, "name": self.name(&i.from), "item": i.item,
                "note": i.note, "sent_ms": i.sent_ms, "seen": i.seen,
            })).collect::<Vec<_>>(),
            "room_invites": d.room_invites.iter().filter(|i| server_now - i.sent_ms < ROOM_INVITE).map(|i| json!({
                "room": i.id, "from": i.from, "title": i.title, "item": i.item, "sent_ms": i.sent_ms,
            })).collect::<Vec<_>>(),
            "room": self.room_view(&me),
            "playlist_invites": d.playlist_invites.iter().map(|i| json!({
                "playlist": i.id, "from": i.from, "name": i.title, "songs": i.songs, "sent_ms": i.sent_ms,
            })).collect::<Vec<_>>(),
            "playlists": playlists,
            "blend_invites": d.blend_invites.iter().map(|i| json!({
                "blend": i.id, "from": i.from, "sent_ms": i.sent_ms,
            })).collect::<Vec<_>>(),
            "blends": blends,
            "busy": busy,
        })
    }

    fn friend_view(&self, k: &str, server_now: i64) -> Value {
        let f = &self.data.friends[k];
        let null = Value::Null;
        let r = self.reg(&format!("friend:{k}")).unwrap_or(&null);
        let activity = f.shares.then(|| {
            let s = f.shown.clone().unwrap_or_default();
            json!({
                "now": s.now,
                "live": !s.now.is_null() && server_now - s.sent_ms < LIVE,
                "at_ms": s.sent_ms,
                "recent": s.recent,
            })
        });
        json!({
            "account_id": k,
            "name": self.name(k),
            "username": f.username,
            "bio": get_str(&f.profile, "bio"),
            "favourite": f.profile["favourite"],
            "picture": f.profile["picture"],
            "since_ms": f.since_ms,
            "by": r["by"].as_str().unwrap_or("username"),
            "verified": get_bool(r, "verified"),
            "warning": f.chain.forked.then_some("forked"),
            "sharing": get_bool(r, "share"),
            "shares_with_me": f.shares,
            "activity": activity,
        })
    }

    fn room_view(&self, me: &str) -> Value {
        let Some(r) = &self.data.room else {
            return Value::Null;
        };
        let person = |k: &str, mine: bool| {
            let name = if mine {
                self.my_name()
            } else {
                match self.name(k) {
                    n if n.is_empty() => r.names.get(k).cloned().unwrap_or_default(),
                    n => n,
                }
            };
            let picture = if mine {
                self.reg("profile").map(|v| v["picture"].clone())
            } else {
                self.data
                    .friends
                    .get(k)
                    .map(|f| f.profile["picture"].clone())
            };
            json!({"account_id": k, "name": name, "picture": picture, "me": mine})
        };
        // The host first, then this account, then the others.
        let mut members = Vec::new();
        if !r.hosting {
            members.push(person(&r.host, false));
        }
        if r.joined {
            members.push(person(me, true));
        }
        // The host knows who asked before they are in: not here until then.
        let there = id(&r.id)
            .and_then(|g| self.groups.members(&g))
            .unwrap_or_default();
        let is_in = |d: &str| there.iter().any(|m| hex(&m.device_id) == d);
        members.extend(
            r.members
                .iter()
                .filter(|(k, d)| **k != r.host && (!r.hosting || is_in(d)))
                .map(|(k, _)| person(k, false)),
        );
        json!({
            "room": r.id,
            "title": r.title,
            "host": r.host,
            "hosting": r.hosting,
            "joined": r.joined,
            "open_control": r.open_control,
            "members": members,
            "invited": r.invited,
            "state": r.state,
            "chat": r.chat,
            "can_control": r.hosting || r.open_control,
        })
    }

    fn playlists_view(&mut self, me: &str) -> Vec<Value> {
        let all: Vec<(String, Value)> = self
            .regs("playlist:")
            .map(|(g, v)| (g.to_owned(), v.clone()))
            .collect();
        let mut out: Vec<Value> = all
            .into_iter()
            .map(|(g, v)| {
                let mine = v["owner"] == *me;
                let name = self.playlist_name(&g);
                let l = self.list(&g).ok().and_then(|l| l.get(&uuid(&g)));
                let shared = self.data.shared.get(&g).cloned().unwrap_or_default();
                let mut names = shared.names;
                let members = if mine {
                    let members = self.playlist_list(&g, "members");
                    for m in &members {
                        names.insert(m.clone(), self.name(m));
                    }
                    members
                } else {
                    names.keys().filter(|k| v["owner"] != **k).cloned().collect()
                };
                names.insert(me.to_owned(), self.my_name());
                json!({
                    "playlist": g,
                    "name": name,
                    "summary": l.as_ref().and_then(|l| l.summary.as_deref()).map(super::clean).unwrap_or_default(),
                    "owner": v["owner"],
                    "mine": mine,
                    "members": members,
                    "invited": self.playlist_list(&g, "invited"),
                    "names": names,
                    "songs": l.map_or(0, |l| l.songs.len()),
                    "changed_ms": shared.changed_ms,
                })
            })
            .collect();
        out.sort_by_key(|p| std::cmp::Reverse(p["changed_ms"].as_i64()));
        out
    }
}
