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

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use koda_client::codec::{b64, unb64};
use serde_json::{Value, json};

fn call(method: &str, params: Value) -> Value {
    let req = serde_json::to_vec(&json!({"method": method, "params": params})).unwrap();
    let out: Value = serde_json::from_slice(&koda_client::api::call(&req)).unwrap();
    match out.get("ok") {
        Some(ok) => ok.clone(),
        None => panic!("{method}: {}", out["error"]),
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

struct Http {
    host: String,
}

impl Http {
    /// One request; returns the status and body.
    fn req(&self, method: &str, path: &str, token: Option<&str>, body: &[u8]) -> (u16, Vec<u8>) {
        let mut s = TcpStream::connect(&self.host).unwrap();
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Type: application/x-protobuf\r\nContent-Length: {}\r\n",
            self.host,
            body.len()
        );
        if let Some(t) = token {
            head.push_str(&format!("Authorization: Bearer {t}\r\n"));
        }
        head.push_str("\r\n");
        s.write_all(head.as_bytes()).unwrap();
        s.write_all(body).unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&raw[..split]).to_string();
        let status: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
        let mut body = raw[split + 4..].to_vec();
        if head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            let mut out = Vec::new();
            let mut rest = &body[..];
            loop {
                let eol = rest.windows(2).position(|w| w == b"\r\n").unwrap();
                let size =
                    usize::from_str_radix(std::str::from_utf8(&rest[..eol]).unwrap().trim(), 16)
                        .unwrap();
                if size == 0 {
                    break;
                }
                out.extend_from_slice(&rest[eol + 2..eol + 2 + size]);
                rest = &rest[eol + 4 + size..];
            }
            body = out;
        }
        (status, body)
    }

    fn ok(&self, method: &str, path: &str, token: Option<&str>, body: &[u8]) -> Vec<u8> {
        let (status, body) = self.req(method, path, token, body);
        assert!(
            (200..300).contains(&status),
            "{method} {path}: {status} {}",
            String::from_utf8_lossy(&body)
        );
        body
    }
}

/// A minimal WebSocket client (RFC 6455) for the live connection, as the
/// apps' platform WebSockets are: binary frames, masked, pongs to pings.
struct Ws {
    s: TcpStream,
}

impl Ws {
    fn connect(host: &str) -> Ws {
        let mut s = TcpStream::connect(host).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let req = format!(
            "GET /v1/live HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut b).unwrap();
            head.push(b[0]);
        }
        assert!(
            head.starts_with(b"HTTP/1.1 101"),
            "upgrade: {}",
            String::from_utf8_lossy(&head)
        );
        Ws { s }
    }

    fn write(&mut self, opcode: u8, data: &[u8]) {
        let mask = [0x5a, 0x17, 0xc3, 0x08];
        let mut f = vec![0x80 | opcode];
        match data.len() {
            n if n < 126 => f.push(0x80 | n as u8),
            n if n < 65_536 => {
                f.push(0x80 | 126);
                f.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                f.push(0x80 | 127);
                f.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        f.extend_from_slice(&mask);
        f.extend(data.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        self.s.write_all(&f).unwrap();
    }

    fn send(&mut self, frame_b64: &Value) {
        self.write(0x2, &unb64(frame_b64.as_str().unwrap()).unwrap());
    }

    /// The next binary message, answering pings on the way.
    fn recv(&mut self) -> Vec<u8> {
        loop {
            let mut h = [0u8; 2];
            self.s.read_exact(&mut h).unwrap();
            let mut len = u64::from(h[1] & 0x7f);
            if len == 126 {
                let mut b = [0u8; 2];
                self.s.read_exact(&mut b).unwrap();
                len = u64::from(u16::from_be_bytes(b));
            } else if len == 127 {
                let mut b = [0u8; 8];
                self.s.read_exact(&mut b).unwrap();
                len = u64::from_be_bytes(b);
            }
            let mut payload = vec![0u8; len as usize];
            self.s.read_exact(&mut payload).unwrap();
            match h[0] & 0x0f {
                0x2 => return payload,
                0x9 => self.write(0xa, &payload),
                0x8 => panic!("the server closed the live connection"),
                _ => {}
            }
        }
    }

    /// Reads the next frame through the client.
    fn read(&mut self, account: u64) -> Value {
        let frame = self.recv();
        call(
            "live.read",
            json!({"account": account, "frame": b64(&frame), "now_ms": now()}),
        )
    }
}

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

fn sign_in(http: &Http, account: u64) -> String {
    let c = call("account.challenge", json!({"account": account}));
    let challenge = http.ok(
        "POST",
        "/v1/auth/challenge",
        None,
        &unb64(c["body"].as_str().unwrap()).unwrap(),
    );
    let s = call(
        "account.session",
        json!({"account": account, "challenge": b64(&challenge)}),
    );
    let session = http.ok(
        "POST",
        "/v1/auth/session",
        None,
        &unb64(s["body"].as_str().unwrap()).unwrap(),
    );
    call("session.read", json!({"body": b64(&session)}))["token"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn fetch_chain(http: &Http, account: u64, token: &str) {
    loop {
        let after = &call("account.chain_after", json!({"account": account}))["after"];
        let path = match after.as_u64() {
            Some(a) => format!("/v1/chain?after={a}"),
            None => "/v1/chain".to_owned(),
        };
        let page = http.ok("GET", &path, Some(token), &[]);
        let r = call(
            "account.chain_page",
            json!({"account": account, "body": b64(&page)}),
        );
        if r["has_more"] != true {
            break;
        }
    }
}

/// Fetches and keeps this device's key updates, then applies them.
fn fetch_keys(http: &Http, account: u64, token: &str) -> Value {
    loop {
        let after = call("account.key_updates_after", json!({"account": account}))["after"].clone();
        let page = http.ok(
            "GET",
            &format!("/v1/key-updates?after={after}"),
            Some(token),
            &[],
        );
        let r = call(
            "account.key_updates_page",
            json!({"account": account, "body": b64(&page)}),
        );
        if r["has_more"] != true {
            break;
        }
    }
    call("account.apply_key_updates", json!({"account": account}))["keys"].clone()
}

/// Pushes everything waiting. On `stale_epoch` the device takes the new
/// chain and keys and writes its waiting ops again (spec/v1/keys.md).
fn push(http: &Http, account: u64, token: &str) {
    loop {
        let p = call("account.push", json!({"account": account}));
        let Some(body) = p["body"].as_str() else {
            break;
        };
        let (status, reply) = http.req("POST", "/v1/sync/push", Some(token), &unb64(body).unwrap());
        if status == 400 && String::from_utf8_lossy(&reply).contains("stale_epoch") {
            fetch_chain(http, account, token);
            assert_eq!(fetch_keys(http, account, token), "current");
            let r = call("account.push_stale", json!({"account": account}));
            println!(
                "push refused with stale_epoch; ops written again: {}",
                r["rewritten"]
            );
            continue;
        }
        assert!(
            (200..300).contains(&status),
            "push: {status} {}",
            String::from_utf8_lossy(&reply)
        );
        call(
            "account.pushed",
            json!({"account": account, "count": p["count"]}),
        );
    }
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

fn pull(http: &Http, account: u64, token: &str) -> Vec<String> {
    let mut got = Vec::new();
    loop {
        let cursor = call("account.cursor", json!({"account": account}))["cursor"]
            .as_str()
            .unwrap()
            .to_owned();
        let path = if cursor.is_empty() {
            "/v1/sync/pull".to_owned()
        } else {
            format!("/v1/sync/pull?cursor={cursor}")
        };
        let page = http.ok("GET", &path, Some(token), &[]);
        let mut r = call(
            "account.pull",
            json!({"account": account, "body": b64(&page), "now_ms": now()}),
        );
        let more = r["has_more"] == true;
        loop {
            for c in r["changes"].as_array().unwrap() {
                got.push(String::from_utf8(unb64(c["change"].as_str().unwrap()).unwrap()).unwrap());
            }
            assert_eq!(r["refused"], 0);
            // Ops written under a chain head this device has not seen yet
            // (another device's rename, say): fetch the chain and try them
            // again.
            if r["need_chain"] != true {
                break;
            }
            fetch_chain(http, account, token);
            r = call(
                "account.retry",
                json!({"account": account, "now_ms": now()}),
            );
            if r["changes"].as_array().unwrap().is_empty() && r["need_chain"] == true {
                panic!("ops name a chain head the server does not have");
            }
        }
        if !more {
            break;
        }
    }
    if let Some(body) = call("account.ack", json!({"account": account}))["body"].as_str() {
        http.ok("POST", "/v1/sync/ack", Some(token), &unb64(body).unwrap());
        call("account.acked", json!({"account": account}));
    }
    got
}

/// One side of the mailbox.
struct Side {
    pair: u64,
    token: String,
    seen: u64,
}

fn post_outputs(http: &Http, mb: &str, side: &Side, out: &Value) -> Vec<Value> {
    let mut rest = Vec::new();
    for o in out["outputs"].as_array().unwrap() {
        if o["type"] == "post" {
            let b = call(
                "mailbox.post",
                json!({"seq": o["seq"], "message": o["body"]}),
            );
            http.ok(
                "PUT",
                &format!("/v1/pairing/{mb}/messages"),
                Some(&side.token),
                &unb64(b["body"].as_str().unwrap()).unwrap(),
            );
        } else {
            rest.push(o.clone());
        }
    }
    rest
}

/// Reads the other side's next message and feeds it to this side.
fn deliver(http: &Http, mb: &str, side: &mut Side) -> Vec<Value> {
    let page = http.ok(
        "GET",
        &format!("/v1/pairing/{mb}/messages?after={}", side.seen),
        Some(&side.token),
        &[],
    );
    let m = call("mailbox.messages_read", json!({"body": b64(&page)}));
    let mut rest = Vec::new();
    for msg in m["messages"].as_array().unwrap() {
        side.seen = msg["n"].as_u64().unwrap();
        let out = call(
            "pair.receive",
            json!({"pair": side.pair, "body": msg["body"], "now_ms": now()}),
        );
        rest.extend(post_outputs(http, mb, side, &out));
    }
    rest
}

/// `a` adds a new device by pairing through a mailbox, as two apps do;
/// returns the new device's account and session token.
fn pair_device(http: &Http, origin: &str, a: u64, a_token: &str, name: &str) -> (u64, String) {
    // A opens a mailbox, the new device joins it by its code.
    let opened = http.ok("POST", "/v1/pairing", None, &[]);
    let opened = call("mailbox.open_read", json!({"body": b64(&opened)}));
    let join = call("mailbox.join", json!({"code": opened["code"]}));
    let joined = http.ok(
        "POST",
        "/v1/pairing/join",
        None,
        &unb64(join["body"].as_str().unwrap()).unwrap(),
    );
    let joined = call("mailbox.join_read", json!({"body": b64(&joined)}));
    assert_eq!(joined["mailbox_id"], opened["mailbox_id"]);
    let mb = opened["mailbox_url"].as_str().unwrap().to_owned();
    println!("{name} joined mailbox {} with code {}", mb, opened["code"]);

    let e = call(
        "pair.existing",
        json!({"account": a, "mailbox_id": opened["mailbox_id"], "now_ms": now()}),
    );
    let mut e = Side {
        pair: e["pair"].as_u64().unwrap(),
        token: opened["token"].as_str().unwrap().to_owned(),
        seen: 0,
    };
    let n = call(
        "pair.new",
        json!({"origin": origin, "mailbox_id": joined["mailbox_id"], "now_ms": now()}),
    );
    let mut nd = Side {
        pair: n["pair"].as_u64().unwrap(),
        token: join["token"].as_str().unwrap().to_owned(),
        seen: 0,
    };
    post_outputs(http, &mb, &nd, &n);

    deliver(http, &mb, &mut e); // commitment -> key share
    let on_n = deliver(http, &mb, &mut nd); // key share -> offer, digits
    let on_e = deliver(http, &mb, &mut e); // offer -> digits
    assert_eq!(on_n[0]["digits"], on_e[0]["digits"]);
    println!("both screens show {}", on_n[0]["digits"]);

    let c = call("pair.confirm", json!({"pair": nd.pair, "now_ms": now()}));
    post_outputs(http, &mb, &nd, &c);
    assert!(
        deliver(http, &mb, &mut e).is_empty(),
        "E waits for its person"
    );
    let c = call("pair.confirm", json!({"pair": e.pair, "now_ms": now()}));
    let append = &c["outputs"][0];
    assert_eq!(append["type"], "append");
    http.ok(
        "POST",
        "/v1/chain",
        Some(a_token),
        &unb64(append["body"].as_str().unwrap()).unwrap(),
    );
    let after = call("pair.appended", json!({"pair": e.pair, "now_ms": now()}));
    post_outputs(http, &mb, &e, &after);

    let fetch = deliver(http, &mb, &mut nd);
    assert_eq!(fetch[0]["type"], "fetch_chain");
    let b = call(
        "pair.account",
        json!({"pair": nd.pair, "account_id": fetch[0]["account_id"]}),
    )["account"]
        .as_u64()
        .unwrap();
    let b_token = sign_in(http, b);
    fetch_chain(http, b, &b_token);
    // Key updates for links after the one adding it, if the account
    // moved during the pairing; it has no secrets to apply them to yet.
    assert_eq!(fetch_keys(http, b, &b_token), "none");
    let installed = call(
        "pair.chain_fetched",
        json!({"pair": nd.pair, "now_ms": now()}),
    );
    assert_eq!(installed["outputs"][0]["type"], "install");
    let fin = call("pair.installed", json!({"pair": nd.pair, "now_ms": now()}));
    post_outputs(http, &mb, &nd, &fin);
    let done = deliver(http, &mb, &mut e);
    assert_eq!(done[0]["type"], "done");
    http.ok("DELETE", &format!("/v1/pairing/{mb}"), Some(&e.token), &[]);
    println!("paired: {name} is on the account");

    // The new device names itself, now that it holds the account keys.
    let r = call(
        "account.rename",
        json!({"account": b, "device_id": call("account.info", json!({"account": b}))["device_id"], "name": name, "platform": "windows", "now_ms": now()}),
    );
    http.ok(
        "POST",
        "/v1/chain",
        Some(&b_token),
        &unb64(r["body"].as_str().unwrap()).unwrap(),
    );
    call("account.chain_written", json!({"account": b}));
    (b, b_token)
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
