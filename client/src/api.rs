//! The calls the C ABI takes: `{"method": "...", "params": {...}}` in,
//! `{"ok": {...}}` or `{"error": {"kind", "message"}}` out. Bytes travel as
//! base64, ids as hex. Accounts and pairing attempts live in a registry
//! behind numeric handles, so nothing secret crosses the ABI after it is
//! made, except the keys file the app keeps in its keystore.
//!
//! Every method is listed in `client/README.md`.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use ed25519_dalek::SigningKey;
use koda_core::chain::Link;
use koda_core::pairing::{ExistingDevice, NewDevice, Output};
use koda_core::pb::Enc;
use koda_core::playlists::{self, Clock, Draft, Playlist, Playlists};
use koda_core::{Error, Result, auth, random, recovery, sig};
use serde_json::{Value, json};
use x25519_dalek::StaticSecret;

use crate::account::{self, Account, copy_secrets};
use crate::codec::{array, b32, b64, b64url, hex, read, unb64, unhex};
use crate::friends::Friends;
use crate::live::{self, Frame};
use crate::recover::Recovering;

enum Pair {
    New {
        m: NewDevice,
        origin: String,
        device_id: [u8; 16],
        dsk: SigningKey,
        dxk: StaticSecret,
        account: Option<u64>,
    },
    Existing {
        m: ExistingDevice,
        account: u64,
        link: Option<Link>,
    },
}

#[derive(Default)]
struct Registry {
    next: u64,
    accounts: HashMap<u64, Account>,
    pairs: HashMap<u64, Pair>,
    recoveries: HashMap<u64, Recovering>,
    playlists: HashMap<u64, Playlists>,
    /// By account handle.
    friends: HashMap<u64, Friends>,
}

impl Registry {
    fn id(&mut self) -> u64 {
        self.next += 1;
        self.next
    }
}

static REGISTRY: LazyLock<Mutex<Registry>> = LazyLock::new(|| Mutex::new(Registry::default()));

/// Answers one call.
pub fn call(input: &[u8]) -> Vec<u8> {
    let reply = match serde_json::from_slice::<Value>(input) {
        Ok(v) => {
            let method = v["method"].as_str().unwrap_or_default().to_owned();
            let params = v.get("params").cloned().unwrap_or(Value::Null);
            let mut reg = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
            match dispatch(&mut reg, &method, &params) {
                Ok(ok) => json!({ "ok": ok }),
                Err(e) => error(&e),
            }
        }
        Err(_) => json!({"error": {"kind": "malformed", "message": "the call is not JSON"}}),
    };
    serde_json::to_vec(&reply).expect("serializable")
}

fn error(e: &Error) -> Value {
    let kind = match e {
        Error::Malformed(_) => "malformed",
        Error::BadKey(_) => "bad_key",
        Error::BadSignature(_) => "bad_signature",
        Error::Conflict(_) => "conflict",
        Error::LimitReached(_) => "limit_reached",
        Error::Refused { .. } => "refused",
        Error::Ended(_) => "ended",
        _ => "other",
    };
    json!({"error": {"kind": kind, "message": e.to_string()}})
}

fn s<'a>(p: &'a Value, k: &str) -> Result<&'a str> {
    p[k].as_str()
        .ok_or(Error::Malformed("a parameter is missing"))
}

fn n(p: &Value, k: &str) -> Result<u64> {
    p[k].as_u64()
        .ok_or(Error::Malformed("a parameter is missing"))
}

fn ms(p: &Value) -> Result<i64> {
    p["now_ms"]
        .as_i64()
        .ok_or(Error::Malformed("now_ms is missing"))
}

fn bytes(p: &Value, k: &str) -> Result<Vec<u8>> {
    unb64(s(p, k)?)
}

fn acct<'a>(reg: &'a mut Registry, p: &Value) -> Result<&'a mut Account> {
    reg.accounts
        .get_mut(&n(p, "account")?)
        .ok_or(Error::Malformed("no such account handle"))
}

fn lists<'a>(reg: &'a mut Registry, p: &Value) -> Result<&'a mut Playlists> {
    reg.playlists
        .get_mut(&n(p, "playlists")?)
        .ok_or(Error::Malformed("no such playlists handle"))
}

fn playlist_json(pl: &Playlist) -> Value {
    json!({
        "id": pl.id,
        "created_ms": pl.created_ms,
        "name": pl.name,
        "summary": pl.summary,
        "offline": pl.offline,
        "songs": pl.songs,
    })
}

/// A playlist as the app now has it, or `None` for one it deleted.
fn draft_from(v: &Value) -> Result<Option<Draft>> {
    if v.is_null() {
        return Ok(None);
    }
    Ok(Some(Draft {
        created_ms: v["created_ms"].as_i64().unwrap_or(0),
        name: v["name"]
            .as_str()
            .ok_or(Error::Malformed("a playlist without a name"))?
            .to_owned(),
        summary: v["summary"].as_str().map(str::to_owned),
        offline: v["offline"].as_bool().unwrap_or(false),
        songs: v["songs"]
            .as_array()
            .ok_or(Error::Malformed("a playlist without songs"))?
            .clone(),
    }))
}

/// Writes items as ops of `own_playlists`, applying each as it is written,
/// and adds the playlists they changed to `changed`. Returns how many ops.
fn write_items(
    a: &mut Account,
    pl: &mut Playlists,
    items: &[playlists::Item],
    now_ms: i64,
    changed: &mut Vec<String>,
) -> Result<usize> {
    let all = playlists::changes(items)?;
    for c in &all {
        let (ms, count) = a.write(playlists::OWN, c, now_ms)?;
        let clock = Clock {
            ms,
            count,
            device: a.device_id(),
        };
        for id in pl.apply(playlists::OWN, c, clock)? {
            if !changed.contains(&id) {
                changed.push(id);
            }
        }
    }
    Ok(all.len())
}

/// The playlists and account handles of a call that writes, both at once.
fn lists_and_account<'a>(
    reg: &'a mut Registry,
    p: &Value,
) -> Result<(&'a mut Playlists, &'a mut Account)> {
    let pl = reg
        .playlists
        .get_mut(&n(p, "playlists")?)
        .ok_or(Error::Malformed("no such playlists handle"))?;
    let a = reg
        .accounts
        .get_mut(&n(p, "account")?)
        .ok_or(Error::Malformed("no such account handle"))?;
    Ok((pl, a))
}

/// An account's friends, with the account they are of.
fn friends<'a>(reg: &'a mut Registry, p: &Value) -> Result<(&'a mut Friends, &'a mut Account)> {
    let id = n(p, "account")?;
    let a = reg
        .accounts
        .get_mut(&id)
        .ok_or(Error::Malformed("no such account handle"))?;
    let f = reg
        .friends
        .get_mut(&id)
        .ok_or(Error::Malformed("friends are not open"))?;
    Ok((f, a))
}

/// What a friends call gives back besides its own answer: events to show,
/// and live frames to send.
fn outcome(f: &mut Friends, mut answer: Value) -> Value {
    let o = f.take();
    answer["events"] = Value::Array(o.events);
    answer["frames"] = json!(o.frames);
    answer["save"] = json!(o.save);
    answer["state_version"] = json!(f.version());
    answer
}

/// Pulled changes, as `account.pull` answers them.
fn changes_from(v: &Value) -> Result<Vec<account::Change>> {
    v.as_array()
        .ok_or(Error::Malformed("changes"))?
        .iter()
        .map(|c| {
            Ok(account::Change {
                collection: s(c, "collection")?.to_owned(),
                change: s(c, "change")?.to_owned(),
                hlc_ms: c["hlc_ms"].as_i64().ok_or(Error::Malformed("hlc_ms"))?,
                hlc_count: c["hlc_count"]
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or(Error::Malformed("hlc_count"))?,
                device_id: s(c, "device_id")?.to_owned(),
            })
        })
        .collect()
}

fn friends_call(reg: &mut Registry, method: &str, p: &Value) -> Result<Value> {
    let now = ms(p);
    if method == "friends.open" {
        let id = n(p, "account")?;
        let f = Friends::open(acct(reg, p)?, p["store"].as_str());
        let version = f.version();
        reg.friends.insert(id, f);
        return Ok(json!({ "state_version": version }));
    }
    let (f, a) = friends(reg, p)?;
    match method {
        "friends.save" => Ok(json!({"store": f.save(a)?})),
        "friends.wake" => {
            f.wake(p["reason"].as_str().unwrap_or(""));
            Ok(json!({}))
        }
        "friends.next" => {
            let now = now?;
            let request = f.next(a, now)?;
            let wait = request.is_none().then(|| f.wait_ms(now)).flatten();
            Ok(outcome(f, json!({"request": request, "wait_ms": wait})))
        }
        "friends.done" => {
            let status = u16::try_from(n(p, "status")?).map_err(|_| Error::Malformed("status"))?;
            let body = unb64(p["body"].as_str().unwrap_or(""))?;
            f.done(a, n(p, "id")?, status, &body, now?)?;
            Ok(outcome(f, json!({})))
        }
        "friends.failed" => {
            f.failed(n(p, "id")?);
            Ok(json!({}))
        }
        "friends.state" => Ok(f.state(a, now?)),
        "friends.act" => {
            let answer = f.act(a, p, now?)?;
            Ok(outcome(f, answer))
        }
        "friends.apply" => {
            f.apply(a, &changes_from(&p["changes"])?, now?)?;
            Ok(outcome(f, json!({})))
        }
        "friends.apply_snapshot" => {
            f.apply_snapshot(a, &bytes(p, "body")?, now?)?;
            Ok(outcome(f, json!({})))
        }
        "friends.snapshot" => Ok(json!({"body": b64(&f.snapshot())})),
        _ => Err(Error::Malformed("unknown method")),
    }
}

fn recovering<'a>(reg: &'a mut Registry, p: &Value) -> Result<&'a mut Recovering> {
    reg.recoveries
        .get_mut(&n(p, "recovery")?)
        .ok_or(Error::Malformed("no such recovery"))
}

fn output(o: Output, link: &mut Option<Link>) -> Value {
    match o {
        Output::Post { seq, body } => json!({"type": "post", "seq": seq, "body": b64(&body)}),
        Output::ShowDigits(d) => json!({"type": "digits", "digits": d}),
        Output::Append(l) => {
            let chain_link = Enc::new()
                .bytes(1, &l.payload)
                .bytes(2, &l.signature)
                .finish();
            let body = Enc::new().bytes(1, &chain_link).finish();
            *link = Some(l);
            json!({"type": "append", "body": b64(&body)})
        }
        Output::FetchChain { account_id } => {
            json!({"type": "fetch_chain", "account_id": hex(&account_id)})
        }
        Output::Install(_) => json!({"type": "install"}),
        Output::Done => json!({"type": "done"}),
        _ => json!({"type": "unknown"}),
    }
}

fn outputs(out: Vec<Output>, link: &mut Option<Link>) -> Value {
    let v: Vec<Value> = out.into_iter().map(|o| output(o, link)).collect();
    json!({ "outputs": v })
}

fn dispatch(reg: &mut Registry, method: &str, p: &Value) -> Result<Value> {
    match method {
        "version" => Ok(json!({"protocol": 1, "client": env!("CARGO_PKG_VERSION")})),
        "origin" => Ok(json!({"origin": account::canonical_origin(s(p, "url")?)?})),

        // --- Accounts
        "account.create" => {
            // This device's name and platform, sealed into its genesis
            // entry, when given.
            let label = p["name"].as_str().map(|name| koda_core::label::Label {
                name: name.to_owned(),
                platform: p["platform"].as_str().unwrap_or("").to_owned(),
            });
            let c = Account::create_named(s(p, "origin")?, label.as_ref(), ms(p)?)?;
            let id = reg.id();
            let words = c.words.to_string();
            reg.accounts.insert(id, c.account);
            Ok(json!({"account": id, "words": words, "body": b64(&c.body)}))
        }
        "account.open" => {
            let a = Account::from_files(s(p, "keys")?, p["state"].as_str().unwrap_or(""))?;
            let id = reg.id();
            reg.accounts.insert(id, a);
            Ok(json!({ "account": id }))
        }
        "account.close" => {
            let id = n(p, "account")?;
            reg.friends.remove(&id);
            reg.accounts.remove(&id);
            Ok(json!({}))
        }
        "account.files" => {
            let (keys, state) = acct(reg, p)?.to_files();
            Ok(json!({"keys": keys, "state": state}))
        }
        "account.info" => {
            let a = acct(reg, p)?;
            let chain = a.chain();
            Ok(json!({
                "origin": a.origin(),
                "account_id": hex(&a.account_id()),
                "device_id": hex(&a.device_id()),
                "has_secrets": a.secrets().is_some(),
                "head_seq": chain.map(|c| c.head_seq()),
                "epoch": chain.map(|c| c.epoch()),
                "pending": a.pending_count(),
                "devices": a.devices(),
                "keys": a.key_state(),
            }))
        }
        "account.key_updates_after" => Ok(json!({"after": acct(reg, p)?.key_updates_after()})),
        "account.key_updates_page" => {
            let a = acct(reg, p)?;
            let more = a.take_key_updates_page(&bytes(p, "body")?)?;
            Ok(json!({"has_more": more}))
        }
        "account.apply_key_updates" => Ok(json!({"keys": acct(reg, p)?.apply_key_updates()?})),
        "account.remove_device" => {
            let device: [u8; 16] = array(&unhex(s(p, "device_id")?)?, "device id")?;
            let now = ms(p)?;
            Ok(json!({"body": b64(&acct(reg, p)?.remove_device_body(&device, now)?)}))
        }
        "account.rename" => {
            let device: [u8; 16] = array(&unhex(s(p, "device_id")?)?, "device id")?;
            let now = ms(p)?;
            let platform = p["platform"].as_str().unwrap_or("").to_owned();
            let body = acct(reg, p)?.rename_body(&device, s(p, "name")?, &platform, now)?;
            Ok(json!({ "body": b64(&body) }))
        }
        "account.rotate_epoch" => {
            let now = ms(p)?;
            Ok(json!({"body": b64(&acct(reg, p)?.rotate_epoch_body(now)?)}))
        }
        "account.chain_written" => {
            acct(reg, p)?.chain_written()?;
            Ok(json!({}))
        }
        "account.chain_refused" => {
            acct(reg, p)?.chain_refused();
            Ok(json!({}))
        }
        "account.push_stale" => Ok(json!({"rewritten": acct(reg, p)?.push_stale()?})),

        // --- Replacing the recovery key, deleting the account
        "account.replace_recovery" => {
            let (words, body) = acct(reg, p)?.replace_recovery_body()?;
            Ok(json!({"words": words.as_str(), "body": b64(&body)}))
        }
        "account.recovery_replaced" => {
            acct(reg, p)?.recovery_replaced()?;
            Ok(json!({}))
        }
        "account.delete" => {
            let body = acct(reg, p)?.delete_body(&bytes(p, "challenge")?)?;
            Ok(json!({ "body": b64(&body) }))
        }

        // --- Recovering an account from its words
        "recovery.start" => {
            let r = Recovering::start(s(p, "origin")?, s(p, "words")?)?;
            let id = reg.id();
            reg.recoveries.insert(id, r);
            Ok(json!({ "recovery": id }))
        }
        "recovery.word_list" => Ok(json!({"words": recovery::word_list().collect::<Vec<_>>()})),
        "recovery.challenge" => Ok(json!({"body": b64(&recovering(reg, p)?.challenge_body())})),
        "recovery.bundle" => {
            let body = recovering(reg, p)?.bundle_body(&bytes(p, "challenge")?)?;
            Ok(json!({ "body": b64(&body) }))
        }
        "recovery.take_bundle" => {
            let token = recovering(reg, p)?.take_bundle(&bytes(p, "body")?)?;
            Ok(json!({ "token": token }))
        }
        "recovery.chain_after" => Ok(json!({"after": recovering(reg, p)?.chain_after()})),
        "recovery.chain_page" => {
            let more = recovering(reg, p)?.take_chain_page(&bytes(p, "body")?)?;
            Ok(json!({ "has_more": more }))
        }
        "recovery.add_device" => {
            let now = ms(p)?;
            let label = p["name"].as_str().map(|name| koda_core::label::Label {
                name: name.to_owned(),
                platform: p["platform"].as_str().unwrap_or("").to_owned(),
            });
            let body = recovering(reg, p)?.add_device_body(label.as_ref(), now)?;
            Ok(json!({ "body": b64(&body) }))
        }
        "recovery.done" => {
            let r = reg
                .recoveries
                .remove(&n(p, "recovery")?)
                .ok_or(Error::Malformed("no such recovery"))?;
            let a = r.into_account()?;
            let id = reg.id();
            reg.accounts.insert(id, a);
            Ok(json!({ "account": id }))
        }
        "recovery.close" => {
            reg.recoveries.remove(&n(p, "recovery")?);
            Ok(json!({}))
        }

        // --- Snapshots
        "account.snapshot_due" => {
            let now = ms(p)?;
            Ok(json!({"collections": acct(reg, p)?.snapshot_due(now)}))
        }
        "account.snapshot" => {
            let now = ms(p)?;
            let a = acct(reg, p)?;
            let body = a.snapshot_body(s(p, "collection")?, &bytes(p, "body")?, now)?;
            Ok(json!({"body": b64(&body), "parts": a.snapshot_parts()}))
        }
        "snapshot.created" => {
            // The `CreateSnapshotResponse`: the id the parts go to, in the
            // URL form, so an app needs no protobuf of its own.
            let raw = bytes(p, "body")?;
            let r = read(&raw)?;
            let id: [u8; 16] = array(r.bytes(1), "snapshot id")?;
            Ok(json!({"snapshot_id": b32(&id), "expires_ms": r.u64(2) as i64}))
        }
        "account.snapshot_part" => {
            let part = u32::try_from(n(p, "n")?).map_err(|_| Error::Malformed("part"))?;
            Ok(json!({"body": b64(&acct(reg, p)?.snapshot_part(part)?)}))
        }
        "account.snapshot_uploaded" => {
            acct(reg, p)?.snapshot_uploaded();
            Ok(json!({}))
        }
        "account.snapshot_pick" => {
            let list = bytes(p, "body")?;
            Ok(
                match acct(reg, p)?.snapshot_pick(&list, s(p, "collection")?)? {
                    Some((id, parts)) => json!({"snapshot_id": b32(&id), "parts": parts}),
                    None => json!({"snapshot_id": null, "parts": 0}),
                },
            )
        }
        "account.snapshot_take_part" => {
            let part = u32::try_from(n(p, "n")?).map_err(|_| Error::Malformed("part"))?;
            acct(reg, p)?.snapshot_take_part(part, &bytes(p, "body")?)?;
            Ok(json!({}))
        }
        "account.snapshot_restore" => {
            let (collection, body) = acct(reg, p)?.snapshot_restore()?;
            Ok(json!({"collection": collection, "body": b64(&body)}))
        }
        "account.challenge" => Ok(json!({"body": b64(&acct(reg, p)?.challenge_body())})),
        "account.session" => {
            let body = acct(reg, p)?.session_body(&bytes(p, "challenge")?)?;
            Ok(json!({ "body": b64(&body) }))
        }
        "session.read" => {
            let (token, expires) = account::read_session(&bytes(p, "body")?)?;
            Ok(json!({"token": token, "expires_ms": expires}))
        }
        "usage.read" => {
            let u = account::read_usage(&bytes(p, "body")?)?;
            let l = &u.limits;
            Ok(json!({
                "plan": u.plan,
                "limits": {
                    "devices": l.devices,
                    "restore_days": l.restore_days,
                    "blob_bytes": l.blob_bytes,
                    "sync_bytes": l.sync_bytes,
                    "room_size": l.room_size,
                    "open_rooms": l.open_rooms,
                    "server_smart_features": l.server_smart_features,
                    "upload_alerts_channels": l.upload_alerts_channels,
                },
                "usage": {
                    "devices": u.devices,
                    "blob_bytes": u.blob_bytes,
                    "sync_bytes": u.sync_bytes,
                },
                "read_only": u.read_only,
                "devices_seen": u.seen.iter().map(|s| json!({
                    "device_id": hex(&s.device_id),
                    "last_seen_ms": s.last_seen_ms,
                })).collect::<Vec<_>>(),
            }))
        }
        "account.chain_after" => Ok(json!({"after": acct(reg, p)?.chain_after()})),
        "account.chain_page" => {
            let more = acct(reg, p)?.take_chain_page(&bytes(p, "body")?)?;
            Ok(json!({ "has_more": more }))
        }
        "account.write" => {
            let a = acct(reg, p)?;
            let (hlc_ms, hlc_count) = a.write(s(p, "collection")?, &bytes(p, "change")?, ms(p)?)?;
            Ok(json!({"hlc_ms": hlc_ms, "hlc_count": hlc_count, "device_id": hex(&a.device_id())}))
        }
        // --- Playlists (collections.md, "`own_playlists`")
        "playlists.open" => {
            let state = p["state"].as_str().unwrap_or("");
            let pl = if state.is_empty() {
                Playlists::new()
            } else {
                Playlists::load(state.as_bytes())?
            };
            let id = reg.id();
            reg.playlists.insert(id, pl);
            Ok(json!({ "playlists": id }))
        }
        "playlists.close" => {
            reg.playlists.remove(&n(p, "playlists")?);
            Ok(json!({}))
        }
        "playlists.save" => {
            let state = String::from_utf8(lists(reg, p)?.save())
                .map_err(|_| Error::Malformed("saved playlists"))?;
            Ok(json!({ "state": state }))
        }
        "playlists.apply" => {
            let pl = lists(reg, p)?;
            let mut changed: Vec<String> = Vec::new();
            for c in p["changes"]
                .as_array()
                .ok_or(Error::Malformed("changes is missing"))?
            {
                let clock = Clock {
                    ms: c["hlc_ms"].as_i64().ok_or(Error::Malformed("hlc_ms"))?,
                    count: c["hlc_count"]
                        .as_u64()
                        .and_then(|x| u32::try_from(x).ok())
                        .ok_or(Error::Malformed("hlc_count"))?,
                    device: array(&unhex(s(c, "device_id")?)?, "device id")?,
                };
                for id in pl.apply(s(c, "collection")?, &bytes(c, "change")?, clock)? {
                    if !changed.contains(&id) {
                        changed.push(id);
                    }
                }
            }
            Ok(json!({ "changed": changed }))
        }
        "playlists.apply_snapshot" => {
            let changed = lists(reg, p)?.apply_snapshot(s(p, "collection")?, &bytes(p, "body")?)?;
            Ok(json!({ "changed": changed }))
        }
        "playlists.list" => {
            let all: Vec<Value> = lists(reg, p)?.list().iter().map(playlist_json).collect();
            Ok(json!({ "playlists": all }))
        }
        "playlists.get" => {
            let id = s(p, "id")?.to_ascii_uppercase();
            Ok(json!({ "playlist": lists(reg, p)?.get(&id).as_ref().map(playlist_json) }))
        }
        "playlists.edit" => {
            let id = s(p, "id")?.to_ascii_uppercase();
            let draft = draft_from(&p["playlist"])?;
            let now = ms(p)?;
            let (pl, a) = lists_and_account(reg, p)?;
            let items = pl.edit(&id, draft.as_ref())?;
            let mut changed = Vec::new();
            let ops = write_items(a, pl, &items, now, &mut changed)?;
            Ok(json!({ "ops": ops, "changed": changed }))
        }
        "playlists.convert" => {
            let now = ms(p)?;
            let (pl, a) = lists_and_account(reg, p)?;
            let (mut ops, mut changed, mut converted) = (0, Vec::new(), Vec::new());
            for (id, items) in pl.conversions() {
                ops += write_items(a, pl, &items, now, &mut changed)?;
                converted.push(id);
            }
            Ok(json!({ "converted": converted, "ops": ops }))
        }
        "playlists.snapshot" => {
            let body = lists(reg, p)?.snapshot(s(p, "collection")?)?;
            Ok(json!({ "body": b64(&body) }))
        }
        "account.push" => Ok(match acct(reg, p)?.push_body()? {
            Some((body, count)) => json!({"body": b64(&body), "count": count}),
            None => json!({"body": null, "count": 0}),
        }),
        "account.pushed" => {
            acct(reg, p)?.pushed(usize::try_from(n(p, "count")?).unwrap_or(usize::MAX));
            Ok(json!({}))
        }
        "account.cursor" => Ok(json!({"cursor": acct(reg, p)?.cursor()})),
        "account.pull" => {
            let now = ms(p)?;
            let r = acct(reg, p)?.take_pull(&bytes(p, "body")?, now)?;
            Ok(serde_json::to_value(r).expect("serializable"))
        }
        "account.retry" => {
            let now = ms(p)?;
            Ok(serde_json::to_value(acct(reg, p)?.retry(now)?).expect("serializable"))
        }
        "account.ack" => Ok(json!({"body": acct(reg, p)?.ack_body().map(|b| b64(&b))})),
        "account.acked" => {
            acct(reg, p)?.acked();
            Ok(json!({}))
        }

        // --- Mailboxes (pairing.md, "The mailbox")
        "mailbox.open_read" => {
            let raw = bytes(p, "body")?;
            let r = read(&raw)?;
            let id = r.bytes(1);
            Ok(json!({
                "mailbox_id": b64(id),
                "mailbox_url": b32(id),
                "token": r.string(2),
                "code": r.string(3),
                "expires_ms": r.u64(4) as i64,
            }))
        }
        "mailbox.join" => {
            // By the code typed, or by the mailbox id a QR code carried.
            let token = b64url(&random::<32>());
            let body = match p["code"].as_str() {
                Some(code) => Enc::new().bytes(1, code.trim().to_ascii_lowercase().as_bytes()),
                None => Enc::new().bytes(2, &bytes(p, "mailbox_id")?),
            }
            .bytes(3, token.as_bytes())
            .finish();
            Ok(json!({"body": b64(&body), "token": token}))
        }
        "mailbox.link" => {
            let origin = account::canonical_origin(s(p, "origin")?)?;
            Ok(json!({"link": crate::codec::pair_link(&origin, &bytes(p, "mailbox_id")?)}))
        }
        "mailbox.read_link" => {
            let (origin, id) = crate::codec::read_pair_link(s(p, "link")?)?;
            Ok(json!({"origin": account::canonical_origin(&origin)?, "mailbox_id": b64(&id)}))
        }
        "mailbox.join_read" => {
            let raw = bytes(p, "body")?;
            let r = read(&raw)?;
            let id = r.bytes(1);
            Ok(
                json!({"mailbox_id": b64(id), "mailbox_url": b32(id), "expires_ms": r.u64(3) as i64}),
            )
        }
        "mailbox.post" => {
            let seq = n(p, "seq")?;
            let body = Enc::new()
                .uint(1, seq)
                .bytes(2, &bytes(p, "message")?)
                .finish();
            Ok(json!({ "body": b64(&body) }))
        }
        "mailbox.messages_read" => {
            let raw = bytes(p, "body")?;
            let r = read(&raw)?;
            let mut messages = Vec::new();
            for m in r.all(1) {
                let m = read(m)?;
                messages.push(json!({"n": m.u64(1), "body": b64(m.bytes(2))}));
            }
            Ok(
                json!({"messages": messages, "peer_joined": r.u64(2) != 0, "expires_ms": r.u64(3) as i64}),
            )
        }

        // --- Pairing (pairing.md, "The exchange")
        "pair.existing" => {
            let now = ms(p)?;
            let mailbox: [u8; 16] = array(&bytes(p, "mailbox_id")?, "mailbox id")?;
            let account = n(p, "account")?;
            let a = reg
                .accounts
                .get(&account)
                .ok_or(Error::Malformed("no such account handle"))?;
            let chain = a.chain().ok_or(Error::Malformed("no chain"))?.clone();
            let secrets = copy_secrets(a.secrets().ok_or(Error::Malformed("no account secrets"))?);
            let m =
                ExistingDevice::start(&auth::server_id(a.origin()), &mailbox, chain, secrets, now)?;
            let id = reg.id();
            reg.pairs.insert(
                id,
                Pair::Existing {
                    m,
                    account,
                    link: None,
                },
            );
            Ok(json!({ "pair": id }))
        }
        "pair.new" => {
            let now = ms(p)?;
            let origin = account::canonical_origin(s(p, "origin")?)?;
            let mailbox: [u8; 16] = array(&bytes(p, "mailbox_id")?, "mailbox id")?;
            let device_id: [u8; 16] = random();
            let dsk = sig::generate_signing_key();
            let dxk = StaticSecret::from(random::<32>());
            let (m, out) = NewDevice::start(
                &auth::server_id(&origin),
                &mailbox,
                &device_id,
                dsk.verifying_key().as_bytes(),
                &recovery::x25519_public(&dxk),
                now,
            )?;
            let id = reg.id();
            reg.pairs.insert(
                id,
                Pair::New {
                    m,
                    origin,
                    device_id,
                    dsk,
                    dxk,
                    account: None,
                },
            );
            let mut v = outputs(out, &mut None);
            v["pair"] = json!(id);
            Ok(v)
        }
        "pair.receive" => {
            let now = ms(p)?;
            let body = bytes(p, "body")?;
            let pair = reg
                .pairs
                .get_mut(&n(p, "pair")?)
                .ok_or(Error::Malformed("no such pair"))?;
            Ok(match pair {
                Pair::New { m, .. } => outputs(m.receive(&body, now)?, &mut None),
                Pair::Existing { m, link, .. } => outputs(m.receive(&body, now)?, link),
            })
        }
        "pair.confirm" => {
            let now = ms(p)?;
            let pair = reg
                .pairs
                .get_mut(&n(p, "pair")?)
                .ok_or(Error::Malformed("no such pair"))?;
            Ok(match pair {
                Pair::New { m, dsk, .. } => outputs(m.confirm(dsk, now)?, &mut None),
                Pair::Existing { m, link, .. } => outputs(m.confirm(now)?, link),
            })
        }
        "pair.appended" => {
            let now = ms(p)?;
            let id = n(p, "pair")?;
            let Some(Pair::Existing { m, account, link }) = reg.pairs.get_mut(&id) else {
                return Err(Error::Malformed("not an existing device's pairing"));
            };
            let out = m.appended(now)?;
            let l = link
                .take()
                .ok_or(Error::Malformed("no link was appended"))?;
            let account = *account;
            let v = outputs(out, &mut None);
            reg.accounts
                .get_mut(&account)
                .ok_or(Error::Malformed("no such account handle"))?
                .take_link(&l.payload, &l.signature)?;
            Ok(v)
        }
        "pair.append_refused" => {
            if let Some(Pair::Existing { m, .. }) = reg.pairs.get_mut(&n(p, "pair")?) {
                m.append_refused();
            }
            Ok(json!({}))
        }
        "pair.account" => {
            // N, after step 5: the account it is joining, to sign in with and
            // fetch the chain into.
            let id = n(p, "pair")?;
            let account_id: [u8; 16] = array(&unhex(s(p, "account_id")?)?, "account id")?;
            let handle = reg.id();
            let Some(Pair::New {
                origin,
                device_id,
                dsk,
                dxk,
                account,
                ..
            }) = reg.pairs.get_mut(&id)
            else {
                return Err(Error::Malformed("not a new device's pairing"));
            };
            let a = Account::joining(
                origin,
                account_id,
                *device_id,
                dsk.clone(),
                StaticSecret::from(dxk.to_bytes()),
            );
            *account = Some(handle);
            reg.accounts.insert(handle, a);
            Ok(json!({ "account": handle }))
        }
        "pair.chain_fetched" => {
            let now = ms(p)?;
            let id = n(p, "pair")?;
            let Some(Pair::New { m, account, .. }) = reg.pairs.get_mut(&id) else {
                return Err(Error::Malformed("not a new device's pairing"));
            };
            let handle = account.ok_or(Error::Malformed("no account yet"))?;
            let a = reg
                .accounts
                .get_mut(&handle)
                .ok_or(Error::Malformed("no such account handle"))?;
            let chain = a.chain().ok_or(Error::Malformed("no chain"))?.clone();
            let updates = a.fetched_key_updates().to_vec();
            let dxk = StaticSecret::from(a.dxk().to_bytes());
            let mut shown = Vec::new();
            for o in m.chain_fetched(&chain, &dxk, &updates, now)? {
                if let Output::Install(secrets) = o {
                    a.install(secrets);
                    shown.push(json!({"type": "install"}));
                } else {
                    shown.push(output(o, &mut None));
                }
            }
            Ok(json!({ "outputs": shown }))
        }
        "pair.installed" => {
            let now = ms(p)?;
            let Some(Pair::New { m, .. }) = reg.pairs.get_mut(&n(p, "pair")?) else {
                return Err(Error::Malformed("not a new device's pairing"));
            };
            Ok(outputs(m.installed(now)?, &mut None))
        }
        "pair.finished_again" => {
            let now = ms(p)?;
            let Some(Pair::New { m, .. }) = reg.pairs.get(&n(p, "pair")?) else {
                return Err(Error::Malformed("not a new device's pairing"));
            };
            Ok(match m.finished_post(now) {
                Some(o) => outputs(vec![o], &mut None),
                None => json!({"outputs": []}),
            })
        }
        "pair.status" => {
            let now = ms(p)?;
            let pair = reg
                .pairs
                .get(&n(p, "pair")?)
                .ok_or(Error::Malformed("no such pair"))?;
            Ok(match pair {
                Pair::New { m, .. } => {
                    json!({"ended": m.is_ended(now), "deadline_ms": m.deadline_ms()})
                }
                Pair::Existing { m, .. } => json!({
                    "ended": m.is_ended(now),
                    "done": m.is_done(),
                    "deadline_ms": m.deadline_ms(),
                    "unconfirmed_device": m.unconfirmed_device().map(|d| hex(&d)),
                }),
            })
        }
        "pair.cancel" => {
            let id = n(p, "pair")?;
            if let Some(pair) = reg.pairs.get_mut(&id) {
                match pair {
                    Pair::New { m, .. } => m.cancel(),
                    Pair::Existing { m, .. } => m.cancel(),
                }
            }
            Ok(json!({}))
        }
        "pair.close" => {
            reg.pairs.remove(&n(p, "pair")?);
            Ok(json!({}))
        }
        "live.hello" => Ok(json!({"frame": b64(&live::hello(s(p, "token")?))})),
        "live.clock" => Ok(json!({"frame": b64(&live::clock(ms(p)?))})),
        "live.server_now" => Ok(json!({"server_ms": acct(reg, p)?.server_now(ms(p)?)})),
        "live.send" => {
            let to = p["to"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .map(|v| array(&unhex(v.as_str().unwrap_or_default())?, "device id"))
                .collect::<Result<Vec<[u8; 16]>>>()?;
            if to.len() > live::MAX_RECIPIENTS {
                return Err(Error::Malformed("more than 64 recipients"));
            }
            let body = live::body_from(&p["message"])?;
            let message = live::body_json(&body);
            let now = ms(p)?;
            let ct = acct(reg, p)?.seal_self(body, now)?;
            Ok(json!({"frame": b64(&live::self_frame(&to, &ct)?), "message": message}))
        }
        "live.read" => {
            let now = ms(p)?;
            let frame = bytes(p, "frame")?;
            if let Frame::Group { group_id, message } = live::read_frame(&frame)? {
                // Without friends open, nobody is here to read it.
                let Ok((f, a)) = friends(reg, p) else {
                    return Ok(json!({"type": "unknown", "frame_type": 5}));
                };
                f.frame(a, &group_id, &message, now)?;
                let more = f.waiting();
                return Ok(outcome(f, json!({"type": "friends", "more": more})));
            }
            read_live(acct(reg, p)?, &frame, now)
        }
        m if m.starts_with("friends.") => friends_call(reg, m, p),
        _ => Err(Error::Malformed("unknown method")),
    }
}

fn ids_json(ids: &[[u8; 16]]) -> Vec<String> {
    ids.iter().map(|d| hex(d)).collect()
}

/// Reads one frame from the live connection (client/README.md, "Live").
fn read_live(a: &mut Account, frame: &[u8], now: i64) -> Result<Value> {
    Ok(match live::read_frame(frame)? {
        Frame::Welcome {
            device_id,
            server_ms,
            session_expires_ms,
            online,
        } => {
            a.server_clock().welcomed(server_ms - now);
            json!({"type": "welcome", "device_id": hex(&device_id), "server_ms": server_ms,
                   "session_expires_ms": session_expires_ms, "online": ids_json(&online)})
        }
        Frame::Peers(online) => json!({"type": "peers", "online": ids_json(&online)}),
        Frame::Clock { t0, t1, t2 } => {
            let (offset, rtt) = live::clock_offset(t0, t1, t2, now);
            a.server_clock().exchanged(offset, rtt);
            json!({"type": "clock", "offset_ms": offset, "rtt_ms": rtt})
        }
        Frame::SyncHint => json!({"type": "sync_hint"}),
        Frame::ChainHint(seq) => {
            let need = a.chain().is_none_or(|c| seq > c.head_seq());
            json!({"type": "chain_hint", "seq": seq, "need_chain": need})
        }
        Frame::SelfMessage { from, ciphertext } => match a.open_self(&from, &ciphertext, now) {
            Ok(m) => json!({"type": "self", "from": hex(&from), "sent_ms": m.sent_ms,
                            "message": live::body_json(&m.body)}),
            Err(Error::Refused { step, reason }) => json!({"type": "self", "from": hex(&from),
                "refused": {"step": step, "reason": reason},
                "need_chain": step == 5 && reason == "chain behind"}),
            Err(e) => return Err(e),
        },
        Frame::Error {
            code,
            retry_after_ms,
        } => json!({"type": "error", "code": code, "retry_after_ms": retry_after_ms}),
        Frame::MailHint => json!({"type": "mail_hint"}),
        Frame::FriendsHint => json!({"type": "friends_hint"}),
        Frame::Group { .. } => json!({"type": "unknown", "frame_type": 5}),
        Frame::Bye(reason) => json!({"type": "bye", "reason": reason}),
        Frame::Unknown(t) => json!({"type": "unknown", "frame_type": t}),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(method: &str, params: Value) -> Value {
        let req = serde_json::to_vec(&json!({"method": method, "params": params})).unwrap();
        serde_json::from_slice(&call(&req)).unwrap()
    }

    #[test]
    fn snapshot_created_reads_the_id_in_url_form() {
        let id = [7u8; 16];
        let body = Enc::new().bytes(1, &id).uint(2, 1_764_000_000_000).finish();
        let r = ask("snapshot.created", json!({"body": b64(&body)}));
        assert_eq!(r["ok"]["snapshot_id"], b32(&id));
        assert_eq!(r["ok"]["expires_ms"], 1_764_000_000_000_i64);
    }

    #[test]
    fn the_word_list_is_bip39s_and_spells_new_words() {
        let list = ask("recovery.word_list", json!({}))["ok"]["words"].clone();
        let list: Vec<&str> = list
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w.as_str().unwrap())
            .collect();
        assert_eq!((list.len(), list[0], list[2047]), (2048, "abandon", "zoo"));
        let created = ask(
            "account.create",
            json!({"origin": "http://localhost:8090", "now_ms": 1_000}),
        );
        let words = created["ok"]["words"].as_str().unwrap();
        assert!(words.split(' ').all(|w| list.contains(&w)));
    }

    #[test]
    fn playlists_are_written_as_ops_and_read_back() {
        let a = ask(
            "account.create",
            json!({"origin": "http://localhost:8090", "now_ms": 1_000}),
        )["ok"]["account"]
            .clone();
        let pl = ask("playlists.open", json!({}))["ok"]["playlists"].clone();
        let id = "0b9d3c1a-7e2f-4a5b-9c8d-1e2f3a4b5c6d";
        let upper = id.to_uppercase();
        let songs = json!([{"id": "a", "title": "A"}, {"id": "b", "title": "B"}]);
        let r = ask(
            "playlists.edit",
            json!({"playlists": pl, "account": a, "id": id, "now_ms": 2_000,
                   "playlist": {"created_ms": 1_500, "name": "Mix", "songs": songs}}),
        );
        assert_eq!(r["ok"]["ops"], 1, "{r}");
        assert_eq!(r["ok"]["changed"], json!([upper]));
        let got =
            ask("playlists.get", json!({"playlists": pl, "id": id}))["ok"]["playlist"].clone();
        assert_eq!(
            (
                got["name"].clone(),
                got["songs"].clone(),
                got["created_ms"].clone()
            ),
            (json!("Mix"), songs.clone(), json!(1_500))
        );
        // The op waits to be pushed.
        assert_eq!(ask("account.push", json!({"account": a}))["ok"]["count"], 1);

        // A pulled change of `playlists`, then converting it.
        let old = "1C2D3E4F-5A6B-4C7D-8E9F-0A1B2C3D4E5F";
        let change =
            serde_json::to_vec(&json!({"k": old, "v": {"name": "Old", "songs": [{"id": "x"}]}}))
                .unwrap();
        let r = ask(
            "playlists.apply",
            json!({"playlists": pl, "changes": [{"collection": "playlists", "change": b64(&change),
                   "hlc_ms": 10, "hlc_count": 0, "device_id": hex(&[5u8; 16])}]}),
        );
        assert_eq!(r["ok"]["changed"], json!([old]));
        let r = ask(
            "playlists.convert",
            json!({"playlists": pl, "account": a, "now_ms": 3_000}),
        );
        assert_eq!(
            (r["ok"]["converted"].clone(), r["ok"]["ops"].clone()),
            (json!([old]), json!(1))
        );
        assert_eq!(
            ask("playlists.list", json!({"playlists": pl}))["ok"]["playlists"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        // Saved and opened again, it reads the same; a snapshot restores it.
        let state = ask("playlists.save", json!({"playlists": pl}))["ok"]["state"].clone();
        let again = ask("playlists.open", json!({"state": state}))["ok"]["playlists"].clone();
        assert_eq!(
            ask("playlists.get", json!({"playlists": again, "id": id}))["ok"]["playlist"],
            got
        );
        let body = ask(
            "playlists.snapshot",
            json!({"playlists": pl, "collection": "own_playlists"}),
        )["ok"]["body"]
            .clone();
        let fresh = ask("playlists.open", json!({}))["ok"]["playlists"].clone();
        let r = ask(
            "playlists.apply_snapshot",
            json!({"playlists": fresh, "collection": "own_playlists", "body": body}),
        );
        assert_eq!(r["ok"]["changed"].as_array().unwrap().len(), 2);

        // Deleting writes one op; a playlist without songs is refused.
        let r = ask(
            "playlists.edit",
            json!({"playlists": pl, "account": a, "id": id, "now_ms": 4_000, "playlist": null}),
        );
        assert_eq!(r["ok"]["ops"], 1);
        assert!(
            ask("playlists.get", json!({"playlists": pl, "id": id}))["ok"]["playlist"].is_null()
        );
        let r = ask(
            "playlists.edit",
            json!({"playlists": pl, "account": a, "id": id, "now_ms": 5_000, "playlist": {"name": "x"}}),
        );
        assert_eq!(r["error"]["kind"], "malformed");
        for h in [pl, again, fresh] {
            ask("playlists.close", json!({ "playlists": h }));
        }
    }

    #[test]
    fn snapshot_created_refuses_a_short_id() {
        let short = Enc::new().bytes(1, &[1, 2, 3]).finish();
        let r = ask("snapshot.created", json!({"body": b64(&short)}));
        assert_eq!(r["error"]["kind"], "malformed");
    }
}
