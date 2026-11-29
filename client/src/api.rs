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
use koda_core::{Error, Result, auth, random, recovery, sig};
use serde_json::{Value, json};
use x25519_dalek::StaticSecret;

use crate::account::{self, Account, copy_secrets};
use crate::codec::{array, b32, b64, b64url, hex, read, unb64, unhex};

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
            let c = Account::create(s(p, "origin")?, ms(p)?)?;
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
            reg.accounts.remove(&n(p, "account")?);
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
            }))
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
            let mut shown = Vec::new();
            for o in m.chain_fetched(&chain, now)? {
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
        _ => Err(Error::Malformed("unknown method")),
    }
}
