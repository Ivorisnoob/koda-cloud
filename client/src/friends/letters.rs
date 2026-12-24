//! Letters and what they carry, as the store and the apps hold them: JSON
//! with the apps' items (client/README.md), turned into the core's types
//! when one is sent and back when one comes.

use koda_core::friends::blend;
use koda_core::friends::seal::{self, Envelope};
use koda_core::friends::social::{
    BlendSong, Letter, LetterBody, MAX_BIO, MAX_ITEM_NOTE, MAX_NAME, MAX_SAMPLE, Profile,
};
use koda_core::live::Item;
use koda_core::pb::Enc;
use koda_core::{Error, Result};
use serde_json::{Value, json};

use super::{Friends, clean, cut, id, key32};
use crate::account::Account;
use crate::codec::{b64, hex, unb64};
use crate::live::{get_i64, get_str, get_u32, item_from, item_json};

/// The largest blend sample kept or sent, as JSON: both an op and a letter
/// hold it.
const MAX_SAMPLE_JSON: usize = 40 * 1024;

/// The app's item, its texts cut to what the wire takes.
pub fn item(v: &Value) -> Result<Option<Item>> {
    let Some(mut i) = item_from(v)? else {
        return Ok(None);
    };
    if i.youtube_id.is_empty() || i.youtube_id.len() > 64 {
        return Err(Error::Malformed("item id"));
    }
    i.title = cut(&i.title, 512);
    i.artist = cut(&i.artist, 512);
    if i.artwork_url.len() > 1024 {
        i.artwork_url.clear();
    }
    i.duration_ms = i.duration_ms.max(0);
    Ok(Some(i))
}

/// A song or video, or none.
pub fn playable(v: &Value) -> Result<Option<Item>> {
    match item(v)? {
        Some(i) if !i.kind.playable() => Err(Error::Malformed("an item that does not play")),
        i => Ok(i),
    }
}

/// Someone else's item, for the apps.
pub fn shown(i: &Item) -> Value {
    let mut i = i.clone();
    i.title = clean(&i.title);
    i.artist = clean(&i.artist);
    // Nothing but an https address is ever fetched for a friend.
    if !i.artwork_url.starts_with("https://") {
        i.artwork_url.clear();
    }
    item_json(&Some(i))
}

fn shown_opt(i: &Option<Item>) -> Value {
    i.as_ref().map_or(Value::Null, shown)
}

/// The profile register as the core's type. What does not fit is left out.
pub fn profile_from(v: &Value) -> Profile {
    let picture = v["picture"]
        .as_str()
        .and_then(|p| unb64(p).ok())
        .unwrap_or_default();
    Profile {
        name: cut(get_str(v, "name"), MAX_NAME),
        bio: cut(get_str(v, "bio"), MAX_BIO),
        favourite: playable(&v["favourite"]).unwrap_or(None),
        picture,
        updated_ms: get_i64(v, "updated_ms").max(1),
    }
}

/// A friend's profile, for the store and the apps.
pub fn profile_json(p: &Profile) -> Value {
    json!({
        "name": clean(&p.name),
        "bio": clean(&p.bio),
        "favourite": shown_opt(&p.favourite),
        "picture": if p.picture.is_empty() { Value::Null } else { json!(b64(&p.picture)) },
        "updated_ms": p.updated_ms,
    })
}

/// Whether a profile replaces the one shown.
pub fn newer(old: &Value, new: &Value) -> bool {
    old.is_null() || get_i64(new, "updated_ms") > get_i64(old, "updated_ms")
}

/// Whether the person is told when a letter fails: they asked for it.
pub fn told(body: &Value) -> bool {
    !matches!(
        get_str(body, "kind"),
        "profile" | "group_rejoin" | "blend_sample" | "blend_end"
    )
}

/// The action a letter carries out, as the apps name it.
pub fn action(body: &Value) -> &'static str {
    match get_str(body, "kind") {
        "profile" => "set_profile",
        "item" => "send_item",
        "room_invite" => "room_invite",
        "room_join" => "room_answer",
        "playlist_invite" => "playlist_invite",
        "playlist_answer" => "playlist_answer",
        "group_rejoin" => "rejoin",
        "blend_invite" => "blend_start",
        "blend_sample" => "blend_sample",
        _ => "blend_end",
    }
}

/// A blend sample's songs from JSON, each `{"item", "weight"}`.
pub fn sample_from(v: &Value) -> Vec<BlendSong> {
    v.as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .take(MAX_SAMPLE)
        .filter_map(|s| {
            Some(BlendSong {
                item: playable(&s["item"]).ok()??,
                weight: get_u32(s, "weight").ok()?.clamp(1, 1000),
            })
        })
        .collect()
}

/// A sample as JSON, the least played left out until it fits.
pub fn sample_json(songs: &[BlendSong]) -> Value {
    let mut out: Vec<Value> = songs
        .iter()
        .map(|s| json!({"item": shown(&s.item), "weight": s.weight}))
        .collect();
    let mut size: usize = out.iter().map(|s| s.to_string().len() + 1).sum();
    while size > MAX_SAMPLE_JSON {
        size -= out.pop().map_or(size, |s| s.to_string().len() + 1);
    }
    Value::Array(out)
}

/// A letter's contents from the store's JSON.
fn body_from(v: &Value, profile: Profile) -> Result<LetterBody> {
    let group = || id(get_str(v, "group"));
    let blend = || id(get_str(v, "blend"));
    let join = v["join"].as_bool().unwrap_or(false);
    Ok(match get_str(v, "kind") {
        "profile" => LetterBody::Profile(profile),
        "item" => LetterBody::Item {
            item: item(&v["item"])?.ok_or(Error::Malformed("nothing to send"))?,
            note: cut(get_str(v, "note"), MAX_ITEM_NOTE),
        },
        "room_invite" => LetterBody::RoomInvite {
            group_id: group()?,
            title: cut(get_str(v, "title"), MAX_NAME),
            item: playable(&v["item"])?,
        },
        "room_join" => LetterBody::RoomJoin {
            group_id: group()?,
            join,
        },
        "playlist_invite" => LetterBody::PlaylistInvite {
            group_id: group()?,
            name: cut(get_str(v, "name"), 256),
            songs: get_u32(v, "songs")?,
        },
        "playlist_answer" => LetterBody::PlaylistAnswer {
            group_id: group()?,
            join,
        },
        "group_rejoin" => LetterBody::GroupRejoin { group_id: group()? },
        "blend_invite" => LetterBody::BlendInvite { blend_id: blend()? },
        "blend_sample" => LetterBody::BlendSample {
            blend_id: blend()?,
            week: get_u32(v, "week")?,
            songs: sample_from(&v["songs"]),
        },
        "blend_end" => LetterBody::BlendEnd { blend_id: blend()? },
        _ => return Err(Error::Malformed("letter kind")),
    })
}

impl Friends {
    /// The `SendLetterRequest` of a queued letter, one sealed copy for each
    /// device; none while the friend's devices are not known yet.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn letter(
        &self,
        a: &Account,
        letter_id: &str,
        to: &str,
        body: &Value,
        devices: &[String],
        own: bool,
        now: i64,
    ) -> Result<Option<Vec<u8>>> {
        let friend = self.friend(to).ok_or(Error::Malformed("not a friend"))?;
        if friend.chain.known_seq.is_none() {
            return Ok(None);
        }
        let chain = a.chain().ok_or(Error::Malformed("no chain"))?;
        let letter = Letter {
            letter_id: id(letter_id)?,
            from_account_id: a.account_id(),
            from_device_id: a.device_id(),
            to_account_id: id(to)?,
            chain_seq: chain.head_seq(),
            chain_hash: chain.head_hash(),
            sent_ms: a.server_now(now).max(0),
            body: body_from(body, self.profile())?,
        };
        let signed = seal::sign_letter(a.dsk(), &letter)?;
        let mut targets = Vec::new();
        for d in &friend.chain.devices {
            if devices.is_empty() || devices.contains(&d.id) {
                targets.push((id(&d.id)?, key32(&d.dxk)?));
            }
        }
        if own {
            for d in chain
                .active_devices()
                .filter(|d| d.device.id != a.device_id())
            {
                targets.push((d.device.id, d.device.dxk));
            }
        }
        if targets.is_empty() {
            return Err(Error::Malformed("no device to send to"));
        }
        let mut e = Enc::new()
            .bytes(1, &letter.letter_id)
            .bytes(2, &letter.to_account_id);
        for (device, dxk) in targets.into_iter().take(100) {
            let envelope = Envelope {
                letter_id: letter.letter_id,
                from_account_id: letter.from_account_id,
                from_device_id: letter.from_device_id,
                to_account_id: letter.to_account_id,
                to_device_id: device,
            };
            let sealed = seal::seal_letter(&dxk, &envelope, &signed)?;
            e = e.bytes(3, &Enc::new().bytes(1, &device).bytes(2, &sealed).finish());
        }
        Ok(Some(e.finish()))
    }

    /// Computes a blend again from both samples, when both are there.
    pub(super) fn mix(&mut self, a: &Account, b: &str) {
        let get = |side: &str| {
            let v = self.reg(&format!("blend:{b}/{side}"))?;
            let songs = sample_from(&v["songs"]);
            (!songs.is_empty()).then(|| (get_u32(v, "week").unwrap_or(0), songs))
        };
        let with = self
            .reg(&format!("blend:{b}"))
            .and_then(|v| id(get_str(v, "with")).ok());
        let (Some(mine), Some(theirs), Some(with), Ok(blend_id)) =
            (get("mine"), get("theirs"), with, id(b))
        else {
            return;
        };
        let week = mine.0.max(theirs.0);
        let out = blend::blend(
            &blend_id,
            week,
            (&a.account_id(), &mine.1),
            (&with, &theirs.1),
        );
        let songs: Vec<Value> = out
            .songs
            .iter()
            .map(|(i, whose)| {
                let from = match whose {
                    blend::Whose::Both => "both",
                    blend::Whose::First => "me",
                    blend::Whose::Second => "them",
                };
                json!({"item": shown(i), "from": from})
            })
            .collect();
        let new = super::data::Blended {
            week,
            songs,
            match_percent: out.match_percent,
        };
        let old = self.data.blended.insert(b.to_owned(), new);
        if self.data.blended.get(b).map(|n| &n.songs) != old.as_ref().map(|o| &o.songs) {
            self.event(json!({"type": "blend_ready", "blend": b, "with": hex(&with)}));
        }
    }
}
