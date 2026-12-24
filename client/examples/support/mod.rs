//! What the examples share: the client's JSON calls, and the networking an
//! app does around them (plain HTTP and a WebSocket).
#![allow(dead_code, missing_docs)]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use koda_client::codec::{b64, unb64};
use serde_json::{Value, json};

pub fn call(method: &str, params: Value) -> Value {
    let req = serde_json::to_vec(&json!({"method": method, "params": params})).unwrap();
    let out: Value = serde_json::from_slice(&koda_client::api::call(&req)).unwrap();
    match out.get("ok") {
        Some(ok) => ok.clone(),
        None => panic!("{method}: {}", out["error"]),
    }
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

pub struct Http {
    pub host: String,
}

impl Http {
    /// One request; returns the status and body.
    pub fn req(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: &[u8],
    ) -> (u16, Vec<u8>) {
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

    pub fn ok(&self, method: &str, path: &str, token: Option<&str>, body: &[u8]) -> Vec<u8> {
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
pub struct Ws {
    pub s: TcpStream,
}

/// How long to wait for a frame. A proxy may pass a closed connection on to
/// the server only after 10 seconds.
const FRAME_WAIT: Duration = Duration::from_secs(30);

impl Ws {
    pub fn connect(host: &str) -> Ws {
        let mut s = TcpStream::connect(host).unwrap();
        s.set_read_timeout(Some(FRAME_WAIT)).unwrap();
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

    pub fn write(&mut self, opcode: u8, data: &[u8]) {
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

    pub fn send(&mut self, frame_b64: &Value) {
        self.write(0x2, &unb64(frame_b64.as_str().unwrap()).unwrap());
    }

    /// The next binary message, answering pings on the way.
    pub fn recv(&mut self) -> Vec<u8> {
        loop {
            if let Some(payload) = self.frame() {
                return payload;
            }
        }
    }

    /// One frame: its payload if it is a binary message. A ping is answered.
    fn frame(&mut self) -> Option<Vec<u8>> {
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
            0x2 => return Some(payload),
            0x9 => self.write(0xa, &payload),
            0x8 => panic!("the server closed the live connection"),
            _ => {}
        }
        None
    }

    /// The next binary message, if one is on its way within a moment.
    pub fn waiting(&mut self) -> Option<Vec<u8>> {
        loop {
            let brief = Some(Duration::from_millis(10));
            self.s.set_read_timeout(brief).unwrap();
            let there = self.s.peek(&mut [0u8; 1]).is_ok_and(|n| n > 0);
            self.s.set_read_timeout(Some(FRAME_WAIT)).unwrap();
            if !there {
                return None;
            }
            if let Some(payload) = self.frame() {
                return Some(payload);
            }
        }
    }

    /// Reads the next frame through the client.
    pub fn read(&mut self, account: u64) -> Value {
        let frame = self.recv();
        call(
            "live.read",
            json!({"account": account, "frame": b64(&frame), "now_ms": now()}),
        )
    }
}

pub fn sign_in(http: &Http, account: u64) -> String {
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

pub fn fetch_chain(http: &Http, account: u64, token: &str) {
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
pub fn fetch_keys(http: &Http, account: u64, token: &str) -> Value {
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
pub fn push(http: &Http, account: u64, token: &str) {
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

/// Pulls every op waiting, as `account.pull` answers changes.
pub fn pull_changes(http: &Http, account: u64, token: &str) -> Vec<Value> {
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
                got.push(c.clone());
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
pub struct Side {
    pub pair: u64,
    pub token: String,
    pub seen: u64,
}

pub fn post_outputs(http: &Http, mb: &str, side: &Side, out: &Value) -> Vec<Value> {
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
pub fn deliver(http: &Http, mb: &str, side: &mut Side) -> Vec<Value> {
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
pub fn pair_device(http: &Http, origin: &str, a: u64, a_token: &str, name: &str) -> (u64, String) {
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

/// The bytes of a base64 field.
pub fn bytes(v: &Value) -> Vec<u8> {
    unb64(v.as_str().unwrap()).unwrap()
}
