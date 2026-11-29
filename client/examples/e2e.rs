//! Drives a running server through the client's JSON calls, exactly as an
//! app does: device A creates an account and writes, a new device B pairs
//! with it through a mailbox, and each pulls what the other wrote.
//!
//! ```sh
//! cargo run --example e2e -- http://localhost:8090
//! ```
//!
//! The server must speak plain HTTP on that address (a local test server), or on the address
//! given second: `cargo run --example e2e -- https://cloud.example.org 127.0.0.1:8080`.

use std::io::{Read, Write};
use std::net::TcpStream;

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

fn push(http: &Http, account: u64, token: &str) {
    loop {
        let p = call("account.push", json!({"account": account}));
        let Some(body) = p["body"].as_str() else {
            break;
        };
        http.ok("POST", "/v1/sync/push", Some(token), &unb64(body).unwrap());
        call(
            "account.pushed",
            json!({"account": account, "count": p["count"]}),
        );
    }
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
        let r = call(
            "account.pull",
            json!({"account": account, "body": b64(&page), "now_ms": now()}),
        );
        for c in r["changes"].as_array().unwrap() {
            got.push(String::from_utf8(unb64(c["change"].as_str().unwrap()).unwrap()).unwrap());
        }
        assert_eq!(r["refused"], 0);
        if r["has_more"] != true {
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
    let created = call("account.create", json!({"origin": origin, "now_ms": now()}));
    let a = created["account"].as_u64().unwrap();
    assert_eq!(created["words"].as_str().unwrap().split(' ').count(), 24);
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

    // A opens a mailbox, B joins it by its code.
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
    println!("B joined mailbox {} with code {}", mb, opened["code"]);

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
    post_outputs(&http, &mb, &nd, &n);

    deliver(&http, &mb, &mut e); // commitment -> key share
    let on_n = deliver(&http, &mb, &mut nd); // key share -> offer, digits
    let on_e = deliver(&http, &mb, &mut e); // offer -> digits
    assert_eq!(on_n[0]["digits"], on_e[0]["digits"]);
    println!("both screens show {}", on_n[0]["digits"]);

    let c = call("pair.confirm", json!({"pair": nd.pair, "now_ms": now()}));
    post_outputs(&http, &mb, &nd, &c);
    assert!(
        deliver(&http, &mb, &mut e).is_empty(),
        "E waits for its person"
    );
    let c = call("pair.confirm", json!({"pair": e.pair, "now_ms": now()}));
    let append = &c["outputs"][0];
    assert_eq!(append["type"], "append");
    http.ok(
        "POST",
        "/v1/chain",
        Some(&a_token),
        &unb64(append["body"].as_str().unwrap()).unwrap(),
    );
    let after = call("pair.appended", json!({"pair": e.pair, "now_ms": now()}));
    post_outputs(&http, &mb, &e, &after);

    let fetch = deliver(&http, &mb, &mut nd);
    assert_eq!(fetch[0]["type"], "fetch_chain");
    let b = call(
        "pair.account",
        json!({"pair": nd.pair, "account_id": fetch[0]["account_id"]}),
    )["account"]
        .as_u64()
        .unwrap();
    let b_token = sign_in(&http, b);
    fetch_chain(&http, b, &b_token);
    let installed = call(
        "pair.chain_fetched",
        json!({"pair": nd.pair, "now_ms": now()}),
    );
    assert_eq!(installed["outputs"][0]["type"], "install");
    let fin = call("pair.installed", json!({"pair": nd.pair, "now_ms": now()}));
    post_outputs(&http, &mb, &nd, &fin);
    let done = deliver(&http, &mb, &mut e);
    assert_eq!(done[0]["type"], "done");
    http.ok("DELETE", &format!("/v1/pairing/{mb}"), Some(&e.token), &[]);
    println!("paired: B is on the account");

    // B reads A's likes; A reads B's.
    assert_eq!(pull(&http, b, &b_token), vec!["like one", "like two"]);
    call(
        "account.write",
        json!({"account": b, "collection": "likes", "change": b64(b"like three"), "now_ms": now()}),
    );
    push(&http, b, &b_token);
    assert_eq!(pull(&http, a, &a_token), vec!["like three"]);
    let info = call("account.info", json!({"account": a}));
    assert_eq!(info["devices"].as_array().unwrap().len(), 2);
    println!("synced both ways; the account has 2 devices");

    // Both keep their state and come back from it.
    let files = call("account.files", json!({"account": b}));
    let again = call(
        "account.open",
        json!({"keys": files["keys"], "state": files["state"]}),
    )["account"]
        .as_u64()
        .unwrap();
    assert!(pull(&http, again, &b_token).is_empty());
    println!("OK");
}
