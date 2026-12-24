//! Drives a running server through the client's JSON calls, exactly as an
//! app does: device A creates an account and writes, a new device B pairs
//! with it through a mailbox, both see each other online and exchange
//! presence and a command over the live connection, and each pulls what the
//! other wrote.
//!
//! ```sh
//! cargo run --example e2e -- http://localhost:8090
//! ```
//!
//! The server must speak plain HTTP on that address (a local test server), or on the address
//! given second: `cargo run --example e2e -- https://cloud.example.org 127.0.0.1:8080`.

mod support;

use koda_client::codec::{b64, unb64};
use serde_json::{Value, json};
use support::*;

/// A and B connect, see each other online, and exchange presence, a
/// command and a clock exchange (spec/v1/live.md).
fn live(http: &Http, a: u64, a_token: &str, b: u64, b_token: &str) {
    let mut wa = Ws::connect(&http.host);
    wa.send(&call("live.hello", json!({"token": a_token}))["frame"]);
    let welcome_a = wa.read(a);
    assert_eq!(welcome_a["type"], "welcome", "{welcome_a}");
    let a_id = welcome_a["device_id"].clone();

    let mut wb = Ws::connect(&http.host);
    wb.send(&call("live.hello", json!({"token": b_token}))["frame"]);
    let welcome_b = wb.read(b);
    assert_eq!(welcome_b["online"], json!([a_id]), "{welcome_b}");
    let b_id = welcome_b["device_id"].clone();
    let peers = wa.read(a);
    assert_eq!(peers, json!({"type": "peers", "online": [b_id]}));

    // A says what it is playing; B opens it.
    let presence = json!({"kind": "presence", "mode": "music",
        "item": {"kind": "song", "youtube_id": "dQw4w9WgXcQ", "title": "A song", "artist": "An artist",
                 "artwork_url": "", "duration_ms": 213_000},
        "position_ms": 61_500, "at_server_ms": now(), "playing": true, "rate_permille": 1000,
        "queue_length": 4, "volume_percent": 70});
    let sent = call(
        "live.send",
        json!({"account": a, "message": presence, "now_ms": now()}),
    );
    wa.send(&sent["frame"]);
    let got = wb.read(b);
    assert_eq!(got["type"], "self", "{got}");
    assert_eq!(got["from"], a_id);
    assert_eq!(got["message"], presence);

    // B tells A to seek; A opens it.
    let seek = json!({"kind": "command", "target_device_id": a_id, "action": "seek", "position_ms": 90_000,
        "volume_percent": 0, "item": null, "occurrence_id": null, "to_index": 0, "play_next": false});
    let sent = call(
        "live.send",
        json!({"account": b, "to": [a_id], "message": seek, "now_ms": now()}),
    );
    wb.send(&sent["frame"]);
    let got = wa.read(a);
    assert_eq!(got["message"], seek, "{got}");

    // The clock exchange.
    wa.send(&call("live.clock", json!({"now_ms": now()}))["frame"]);
    let clock = wa.read(a);
    assert_eq!(clock["type"], "clock", "{clock}");
    assert!(clock["rtt_ms"].as_i64().unwrap() >= 0);

    // B leaves; A hears it.
    wb.write(0x8, &[0x03, 0xe8]);
    drop(wb);
    assert_eq!(wa.read(a), json!({"type": "peers", "online": []}));
}

/// Appends a link that changes the secrets, written by `method`.
fn change_secrets(http: &Http, account: u64, token: &str, method: &str, params: Value) {
    let mut params = params;
    params["account"] = json!(account);
    params["now_ms"] = json!(now());
    let body = call(method, params)["body"].as_str().unwrap().to_owned();
    http.ok("POST", "/v1/chain", Some(token), &unb64(&body).unwrap());
    call("account.chain_written", json!({"account": account}));
}

/// What other devices wrote, as text.
fn pull(http: &Http, account: u64, token: &str) -> Vec<String> {
    pull_changes(http, account, token)
        .iter()
        .map(|c| String::from_utf8(unb64(c["change"].as_str().unwrap()).unwrap()).unwrap())
        .collect()
}

fn main() {
    let url = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "http://localhost:8090".into());
    let origin = call("origin", json!({"url": url}))["origin"]
        .as_str()
        .unwrap()
        .to_owned();
    // A second argument connects there instead, in plain HTTP: a server behind a TLS proxy,
    // reached on its own port, with every signature still made for its public origin.
    let http = Http {
        host: std::env::args()
            .nth(2)
            .unwrap_or_else(|| origin.trim_start_matches("http://").to_owned()),
    };

    // A creates the account and writes two likes.
    let created = call(
        "account.create",
        json!({"origin": origin, "name": "A", "platform": "ios", "now_ms": now()}),
    );
    let a = created["account"].as_u64().unwrap();
    let first_words = created["words"].as_str().unwrap().to_owned();
    assert_eq!(first_words.split(' ').count(), 24);
    http.ok(
        "POST",
        "/v1/accounts",
        None,
        &unb64(created["body"].as_str().unwrap()).unwrap(),
    );
    let a_token = sign_in(&http, a);
    for like in ["like one", "like two"] {
        call(
            "account.write",
            json!({"account": a, "collection": "likes", "change": b64(like.as_bytes()), "now_ms": now()}),
        );
    }
    push(&http, a, &a_token);
    println!("A created the account and pushed 2 likes");

    let (b, b_token) = pair_device(&http, &origin, a, &a_token, "B");

    // Both online at once: presence and a command between them.
    fetch_chain(&http, a, &a_token);
    fetch_chain(&http, b, &b_token);
    live(&http, a, &a_token, b, &b_token);
    println!("A and B saw each other online and exchanged presence and a command");

    // B reads A's likes; A reads B's.
    assert_eq!(pull(&http, b, &b_token), vec!["like one", "like two"]);
    call(
        "account.write",
        json!({"account": b, "collection": "likes", "change": b64(b"like three"), "now_ms": now()}),
    );
    push(&http, b, &b_token);
    assert_eq!(pull(&http, a, &a_token), vec!["like three"]);
    fetch_chain(&http, a, &a_token);
    let info = call("account.info", json!({"account": a}));
    let names: Vec<&str> = info["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["name"].as_str().unwrap_or("?"))
        .collect();
    assert_eq!(names, vec!["A", "B"]);
    println!("synced both ways; the account has 2 devices, named {names:?}");

    // Both keep their state and come back from it.
    let files = call("account.files", json!({"account": b}));
    let again = call(
        "account.open",
        json!({"keys": files["keys"], "state": files["state"]}),
    )["account"]
        .as_u64()
        .unwrap();
    assert!(pull(&http, again, &b_token).is_empty());
    call("account.close", json!({"account": again}));

    // B writes while A rotates the epoch: B's push is refused, B takes the
    // new chain and its key update, writes the op again and pushes it.
    call(
        "account.write",
        json!({"account": b, "collection": "likes", "change": b64(b"like four"), "now_ms": now()}),
    );
    change_secrets(&http, a, &a_token, "account.rotate_epoch", json!({}));
    push(&http, b, &b_token);
    assert_eq!(pull(&http, a, &a_token), vec!["like four"]);
    let info = call("account.info", json!({"account": b}));
    assert_eq!(
        (info["epoch"].as_u64(), info["keys"].as_str()),
        (Some(1), Some("current"))
    );
    println!("A rotated the epoch; B took the new key and its waiting like arrived");

    // A removes B: B's session ends, and A writes under the new epoch and
    // AIK.
    let b_id = call("account.info", json!({"account": b}))["device_id"].clone();
    change_secrets(
        &http,
        a,
        &a_token,
        "account.remove_device",
        json!({"device_id": b_id}),
    );
    let (status, _) = http.req("GET", "/v1/account", Some(&b_token), &[]);
    assert_eq!(status, 401, "the removed device's session is gone");
    call(
        "account.write",
        json!({"account": a, "collection": "likes", "change": b64(b"like five"), "now_ms": now()}),
    );
    push(&http, a, &a_token);
    let info = call("account.info", json!({"account": a}));
    let active = info["devices"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["active"] == true)
        .count();
    assert_eq!((info["epoch"].as_u64(), active), (Some(2), 1));
    println!("A removed B and wrote under epoch 2");

    // A plays two songs and snapshots its history (spec/v1/collections.md).
    let mut items = Vec::new();
    for (i, song) in ["dQw4w9WgXcQ", "kJQP7kiw5Fk"].iter().enumerate() {
        let at = 1_764_000_000_000_i64 + i as i64 * 60_000;
        let key = format!("play:{song}:{at}");
        let item = json!({"song": {"id": song, "title": song, "artistLine": "x", "artists": [], "isVideo": false}, "at": at, "heard_ms": 30_000});
        let change = json!({"k": key, "v": item});
        let clock = call(
            "account.write",
            json!({"account": a, "collection": "history", "change": b64(change.to_string().as_bytes()), "now_ms": now()}),
        );
        items.push(json!({"k": key, "v": item, "c": [clock["hlc_ms"], clock["hlc_count"], clock["device_id"]]}));
    }
    push(&http, a, &a_token);
    let state = json!({"items": items}).to_string();
    let s = call(
        "account.snapshot",
        json!({"account": a, "collection": "history", "body": b64(state.as_bytes()), "now_ms": now()}),
    );
    let created = http.ok(
        "POST",
        "/v1/sync/snapshots",
        Some(&a_token),
        &unb64(s["body"].as_str().unwrap()).unwrap(),
    );
    let id = call("snapshot.created", json!({"body": b64(&created)}))["snapshot_id"]
        .as_str()
        .unwrap()
        .to_owned();
    for n in 1..=s["parts"].as_u64().unwrap() {
        let part = call("account.snapshot_part", json!({"account": a, "n": n}));
        http.ok(
            "PUT",
            &format!("/v1/sync/snapshots/{id}/parts/{n}"),
            Some(&a_token),
            &unb64(part["body"].as_str().unwrap()).unwrap(),
        );
    }
    call("account.snapshot_uploaded", json!({"account": a}));
    println!("A wrote a snapshot of its history");

    // C joins, restores the snapshot, and pulls the rest: every like, and
    // no history op the snapshot covers.
    let (c, c_token) = pair_device(&http, &origin, a, &a_token, "C");
    let list = http.ok(
        "GET",
        "/v1/sync/snapshots?collection=history",
        Some(&c_token),
        &[],
    );
    let pick = call(
        "account.snapshot_pick",
        json!({"account": c, "body": b64(&list), "collection": "history"}),
    );
    let id = pick["snapshot_id"]
        .as_str()
        .expect("a snapshot to restore")
        .to_owned();
    for n in 1..=pick["parts"].as_u64().unwrap() {
        let part = http.ok(
            "GET",
            &format!("/v1/sync/snapshots/{id}/parts/{n}"),
            Some(&c_token),
            &[],
        );
        call(
            "account.snapshot_take_part",
            json!({"account": c, "n": n, "body": b64(&part)}),
        );
    }
    let restored = call("account.snapshot_restore", json!({"account": c}));
    assert_eq!(restored["collection"], "history");
    assert_eq!(
        unb64(restored["body"].as_str().unwrap()).unwrap(),
        state.as_bytes()
    );
    let got = pull(&http, c, &c_token);
    assert_eq!(
        got,
        vec![
            "like one",
            "like two",
            "like three",
            "like four",
            "like five"
        ]
    );
    println!("C restored A's history snapshot and pulled every like");

    // C replaces the recovery key; the words shown at creation stop working.
    let replaced = call("account.replace_recovery", json!({"account": c}));
    let words = replaced["words"].as_str().unwrap().to_owned();
    assert_eq!(words.split(' ').count(), 24);
    http.ok(
        "PUT",
        "/v1/recovery/bundle",
        Some(&c_token),
        &unb64(replaced["body"].as_str().unwrap()).unwrap(),
    );
    call("account.recovery_replaced", json!({"account": c}));
    let old = call(
        "recovery.start",
        json!({"origin": origin, "words": first_words}),
    )["recovery"]
        .clone();
    let ch = call("recovery.challenge", json!({"recovery": old}));
    let ch = http.ok(
        "POST",
        "/v1/recovery/challenge",
        None,
        &unb64(ch["body"].as_str().unwrap()).unwrap(),
    );
    let b = call(
        "recovery.bundle",
        json!({"recovery": old, "challenge": b64(&ch)}),
    );
    let (status, _) = http.req(
        "POST",
        "/v1/recovery/bundle",
        None,
        &unb64(b["body"].as_str().unwrap()).unwrap(),
    );
    assert_eq!(status, 400, "the replaced words are refused");
    call("recovery.close", json!({"recovery": old}));
    println!("C replaced the recovery key; the old words are refused");

    // D, a new device with nothing but the new words, recovers the account.
    let r = call("recovery.start", json!({"origin": origin, "words": words}))["recovery"].clone();
    let ch = call("recovery.challenge", json!({"recovery": r}));
    let ch = http.ok(
        "POST",
        "/v1/recovery/challenge",
        None,
        &unb64(ch["body"].as_str().unwrap()).unwrap(),
    );
    let b = call(
        "recovery.bundle",
        json!({"recovery": r, "challenge": b64(&ch)}),
    );
    let bundle = http.ok(
        "POST",
        "/v1/recovery/bundle",
        None,
        &unb64(b["body"].as_str().unwrap()).unwrap(),
    );
    let grant = call(
        "recovery.take_bundle",
        json!({"recovery": r, "body": b64(&bundle)}),
    )["token"]
        .as_str()
        .unwrap()
        .to_owned();
    loop {
        let after = &call("recovery.chain_after", json!({"recovery": r}))["after"];
        let path = match after.as_u64() {
            Some(a) => format!("/v1/recovery/chain?after={a}"),
            None => "/v1/recovery/chain".to_owned(),
        };
        let page = http.ok("GET", &path, Some(&grant), &[]);
        if call(
            "recovery.chain_page",
            json!({"recovery": r, "body": b64(&page)}),
        )["has_more"]
            != true
        {
            break;
        }
    }
    let add = call(
        "recovery.add_device",
        json!({"recovery": r, "name": "D", "platform": "macos", "now_ms": now()}),
    );
    http.ok(
        "POST",
        "/v1/recovery/device",
        Some(&grant),
        &unb64(add["body"].as_str().unwrap()).unwrap(),
    );
    let d = call("recovery.done", json!({"recovery": r}))["account"]
        .as_u64()
        .unwrap();
    let d_token = sign_in(&http, d);
    // A recovered device rotates the epoch at once (recovery.md).
    change_secrets(&http, d, &d_token, "account.rotate_epoch", json!({}));
    assert_eq!(
        pull(&http, d, &d_token)
            .iter()
            .filter(|c| c.starts_with("like"))
            .count(),
        5
    );
    println!("D recovered the account from the new words and rotated the epoch");

    // A takes the new epoch's key and writes under it; D reads it.
    fetch_chain(&http, a, &a_token);
    assert_eq!(fetch_keys(&http, a, &a_token), "current");
    call(
        "account.write",
        json!({"account": a, "collection": "likes", "change": b64(b"like six"), "now_ms": now()}),
    );
    push(&http, a, &a_token);
    assert_eq!(pull(&http, d, &d_token), vec!["like six"]);

    // D deletes the account: everything goes, and A's session with it.
    let ch = http.ok("POST", "/v1/account/delete-challenge", Some(&d_token), &[]);
    let del = call(
        "account.delete",
        json!({"account": d, "challenge": b64(&ch)}),
    );
    http.ok(
        "DELETE",
        "/v1/account",
        Some(&d_token),
        &unb64(del["body"].as_str().unwrap()).unwrap(),
    );
    let (status, _) = http.req("GET", "/v1/account", Some(&a_token), &[]);
    assert_eq!(status, 401, "the account is gone");
    println!("D deleted the account");
    println!("OK");
}
