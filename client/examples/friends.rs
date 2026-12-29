//! Drives friends (spec/v1/friends.md) through a running server exactly as
//! the apps do: Ada with two devices, Ben and Cleo become friends, share what
//! they play, send each other songs, listen together, edit a playlist and
//! make a blend; then a device is added, one is removed, and Ben blocks Ada.
//!
//! ```sh
//! cargo run --example friends -- http://localhost:8090
//! ```
//!
//! Devices learn that something happened only from the live connection, so a
//! hint the server forgets to send fails the run.

mod support;

use std::time::{Duration, Instant};

use koda_client::codec::b64;
use serde_json::{Value, json};
use support::*;

struct Dev {
    name: &'static str,
    account: u64,
    id: String,
    device: String,
    token: String,
    ws: Ws,
    events: Vec<Value>,
    requests: usize,
    commits: usize,
}

struct World {
    http: Http,
    devs: Vec<Dev>,
    /// How long nothing must move before everything has arrived.
    quiet: Duration,
}

impl World {
    fn add(&mut self, name: &'static str, account: u64, token: String) -> usize {
        let info = call("account.info", json!({ "account": account }));
        let mut ws = Ws::connect(&self.http.host);
        ws.send(&call("live.hello", json!({ "token": token }))["frame"]);
        assert_eq!(ws.read(account)["type"], "welcome");
        call(
            "friends.open",
            json!({"account": account, "store": null, "now_ms": now()}),
        );
        self.devs.push(Dev {
            name,
            account,
            id: info["account_id"].as_str().unwrap().into(),
            device: info["device_id"].as_str().unwrap().into(),
            token,
            ws,
            events: Vec::new(),
            requests: 0,
            commits: 0,
        });
        let d = self.devs.len() - 1;
        self.pull(d);
        d
    }

    /// Pulls the account's sync log to its end.
    fn pull(&mut self, d: usize) {
        let account = self.devs[d].account;
        let changes = pull_changes(&self.http, account, &self.devs[d].token);
        let r = call(
            "friends.apply",
            json!({"account": account, "changes": changes, "now_ms": now()}),
        );
        self.take(d, &r);
    }

    /// Takes a call's events and sends its frames.
    fn take(&mut self, d: usize, r: &Value) {
        let dev = &mut self.devs[d];
        dev.events
            .extend(r["events"].as_array().unwrap().iter().cloned());
        for f in r["frames"].as_array().unwrap() {
            dev.ws.send(f);
        }
    }

    /// Reads what came on the live connection; whether anything did.
    fn listen(&mut self, d: usize) -> bool {
        let mut any = false;
        while let Some(frame) = self.devs[d].ws.waiting() {
            any = true;
            let account = self.devs[d].account;
            let r = call(
                "live.read",
                json!({"account": account, "frame": b64(&frame), "now_ms": now()}),
            );
            let wake = |reason: &str| {
                call(
                    "friends.wake",
                    json!({"account": account, "reason": reason}),
                );
            };
            match r["type"].as_str().unwrap() {
                "friends" => self.take(d, &r),
                "mail_hint" => wake("mail"),
                "friends_hint" => wake("friends"),
                "sync_hint" => self.pull(d),
                "chain_hint" => {
                    fetch_chain(&self.http, account, &self.devs[d].token);
                    fetch_keys(&self.http, account, &self.devs[d].token);
                    wake("chain");
                }
                "peers" => {}
                _ => panic!("{}: {r}", self.devs[d].name),
            }
        }
        any
    }

    /// Runs a device's loop until it has nothing to ask; whether it asked.
    fn run(&mut self, d: usize) -> bool {
        let account = self.devs[d].account;
        let mut any = false;
        loop {
            let next = call("friends.next", json!({"account": account, "now_ms": now()}));
            self.take(d, &next);
            let r = next["request"].clone();
            if r.is_null() {
                break;
            }
            any = true;
            self.devs[d].requests += 1;
            assert!(
                self.devs[d].requests < 2000,
                "{} never stops asking: {r}",
                self.devs[d].name
            );
            let body = r["body"]
                .as_str()
                .map(|b| koda_client::codec::unb64(b).unwrap());
            let path = r["path"].as_str().unwrap();
            let method = r["method"].as_str().unwrap();
            self.devs[d].commits += usize::from(path.ends_with("/commit"));
            let (status, answer) = self.http.req(
                method,
                path,
                Some(&self.devs[d].token),
                &body.unwrap_or_default(),
            );
            if std::env::var_os("KODA_VERBOSE").is_some() || status >= 400 {
                let error = if status >= 400 {
                    String::from_utf8_lossy(&answer)
                } else {
                    "".into()
                };
                println!(
                    "    {} {method} {path}: {status} {error}",
                    self.devs[d].name
                );
            }
            let r = call(
                "friends.done",
                json!({"account": account, "id": r["id"], "status": status, "body": b64(&answer), "now_ms": now()}),
            );
            self.take(d, &r);
        }
        any
    }

    /// Pushes what a device wrote to the sync log; whether there was any.
    fn push(&mut self, d: usize) -> bool {
        let account = self.devs[d].account;
        let info = call("account.info", json!({ "account": account }));
        let any = info["pending"].as_u64() != Some(0);
        if any {
            push(&self.http, account, &self.devs[d].token);
        }
        any
    }

    /// Everyone listens and works until nothing moves.
    fn settle(&mut self) {
        let mut moved = Instant::now();
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(120) {
            let mut any = false;
            for d in 0..self.devs.len() {
                any |= self.listen(d);
                any |= self.run(d);
            }
            // Sync is another part of an app and may be slower than friends:
            // here it always is.
            if !any {
                for d in 0..self.devs.len() {
                    any |= self.push(d);
                }
            }
            // A frame may still be on its way through the server.
            if any {
                moved = Instant::now();
            } else if moved.elapsed() > self.quiet {
                return;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        panic!("it never settles");
    }

    fn act(&mut self, d: usize, action: &str, mut params: Value) -> Value {
        params["account"] = json!(self.devs[d].account);
        params["action"] = json!(action);
        params["now_ms"] = json!(now());
        let r = call("friends.act", params);
        self.take(d, &r);
        r
    }

    fn state(&self, d: usize) -> Value {
        call(
            "friends.state",
            json!({"account": self.devs[d].account, "now_ms": now()}),
        )
    }

    /// The first event of a type since this was last asked, which must be
    /// there.
    fn event(&mut self, d: usize, kind: &str) -> Value {
        let name = self.devs[d].name;
        let e = &mut self.devs[d].events;
        match e.iter().position(|e| e["type"] == kind) {
            Some(i) => e.remove(i),
            None => panic!("{name}: no {kind} in {e:?}"),
        }
    }

    fn clear(&mut self) {
        for d in &mut self.devs {
            let errors: Vec<&Value> = d
                .events
                .iter()
                .filter(|e| e["type"] == "error" || e["type"] == "security_warning")
                .collect();
            assert!(errors.is_empty(), "{}: {errors:?}", d.name);
            d.events.clear();
            d.requests = 0;
            d.commits = 0;
        }
    }

    fn friend(&self, d: usize, of: usize) -> Value {
        let id = &self.devs[of].id;
        self.state(d)["friends"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["account_id"] == *id)
            .cloned()
            .unwrap_or(Value::Null)
    }

    /// Saves everything, forgets it and opens it again, as an app that was
    /// closed does.
    fn restart(&mut self, d: usize) {
        let old = self.devs[d].account;
        let store = call("friends.save", json!({ "account": old }))["store"].clone();
        let files = call("account.files", json!({ "account": old }));
        let before = self.state(d);
        call("account.close", json!({ "account": old }));
        let new = call(
            "account.open",
            json!({"keys": files["keys"], "state": files["state"]}),
        )["account"]
            .clone();
        self.devs[d].account = new.as_u64().unwrap();
        call(
            "friends.open",
            json!({"account": new, "store": store, "now_ms": now()}),
        );
        let after = self.state(d);
        for part in ["friends", "playlists", "blends", "received", "room", "me"] {
            assert_eq!(
                before[part], after[part],
                "{} lost its {part}",
                self.devs[d].name
            );
        }
        self.pull(d);
    }
}

fn create(http: &Http, origin: &str, name: &str) -> (u64, String) {
    let created = call(
        "account.create",
        json!({"origin": origin, "name": name, "platform": "ios", "now_ms": now()}),
    );
    let account = created["account"].as_u64().unwrap();
    http.ok("POST", "/v1/accounts", None, &bytes(&created["body"]));
    let token = sign_in(http, account);
    (account, token)
}

fn song(id: &str) -> Value {
    json!({"kind": "song", "youtube_id": id, "title": format!("Song {id}"), "artist": format!("Artist {id}"),
           "artwork_url": "https://example.org/a.jpg", "duration_ms": 200_000})
}

fn list_song(id: &str) -> Value {
    json!({"id": id, "title": format!("Song {id}"), "artistLine": "x", "artists": [], "isVideo": false})
}

fn ids(list: &Value) -> Vec<String> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap().to_owned())
        .collect()
}

fn playing(id: &str) -> Value {
    json!({"mode": "music", "item": song(id), "position_ms": 1000, "at_server_ms": now(), "playing": true,
           "rate_permille": 1000, "queue_length": 9, "volume_percent": 50})
}

/// How long the calls of a room take on each side, with 50 songs waiting:
/// `KODA_BENCH=1`, and `--release` for numbers that mean something.
fn room_timings(w: &World, host: usize, member: usize) {
    fn time(what: &str, n: usize, mut f: impl FnMut()) {
        let mut took: Vec<f64> = (0..n)
            .map(|_| {
                let start = Instant::now();
                f();
                start.elapsed().as_secs_f64() * 1000.0
            })
            .collect();
        took.sort_by(f64::total_cmp);
        println!("  {what}: median {:.3} ms of {n}", took[n / 2]);
    }
    let (host, member) = (w.devs[host].account, w.devs[member].account);
    let act = |account: u64, action: &str, mut params: Value| {
        params["account"] = json!(account);
        params["action"] = json!(action);
        params["now_ms"] = json!(now());
        call("friends.act", params)
    };
    let queue: Vec<Value> = (0..50)
        .map(|n| json!({"occurrence_id": format!("{n:032x}"), "item": song(&format!("q{n}")), "added_by": null}))
        .collect();
    let state = json!({"current": {"occurrence_id": null, "item": song("r1"), "added_by": null}, "queue": queue,
                       "position_ms": 10_000, "playing": true, "rate_permille": 1000});
    let mut frames = Vec::new();
    time("the host says what plays", 50, || {
        frames.push(act(host, "room_state", state.clone())["frames"][0].clone());
    });
    println!("  {} bytes each", bytes(&frames[0]).len());
    let mut frames = frames.iter();
    time("a member hears it", 50, || {
        let frame = frames.next();
        let r = call(
            "live.read",
            json!({"account": member, "frame": frame, "now_ms": now()}),
        );
        assert!(!r["events"].as_array().unwrap().is_empty(), "{r}");
    });
    time("a member asks what to do, every second", 500, || {
        act(
            member,
            "room_follow",
            json!({"position_ms": 10_000, "playing": true, "item_id": "r1"}),
        );
    });
}

fn main() {
    let url = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "http://localhost:8090".into());
    let origin = call("origin", json!({ "url": url }))["origin"]
        .as_str()
        .unwrap()
        .to_owned();
    let host = std::env::args()
        .nth(2)
        .unwrap_or_else(|| origin.trim_start_matches("http://").to_owned());
    let http = Http { host };
    let asked = Instant::now();
    for _ in 0..3 {
        http.ok("GET", "/ping", None, &[]);
    }
    let mut w = World {
        http,
        devs: Vec::new(),
        quiet: Duration::from_millis(120) + asked.elapsed(),
    };
    let tag = format!("{:x}", now() & 0xff_ffff);

    let (ada, ada_token) = create(&w.http, &origin, "Ada's phone");
    let (mac, mac_token) = pair_device(&w.http, &origin, ada, &ada_token, "Ada's Mac");
    fetch_chain(&w.http, ada, &ada_token);
    let (ben, ben_token) = create(&w.http, &origin, "Ben's phone");
    let (cleo, cleo_token) = create(&w.http, &origin, "Cleo's phone");
    let a = w.add("Ada", ada, ada_token);
    let m = w.add("AdaMac", mac, mac_token);
    let b = w.add("Ben", ben, ben_token);
    let c = w.add("Cleo", cleo, cleo_token);
    w.settle();
    for d in [a, m, b, c] {
        assert_eq!(w.state(d)["ready"], true);
    }
    w.clear();

    // Usernames and profiles.
    let ada_name = format!("ada_{tag}");
    w.act(
        a,
        "set_username",
        json!({"username": format!(" @{}", ada_name.to_uppercase())}),
    );
    w.act(b, "set_username", json!({"username": format!("ben_{tag}")}));
    w.settle();
    assert_eq!(w.state(a)["me"]["username"], *ada_name);
    assert_eq!(
        w.state(m)["me"]["username"],
        *ada_name,
        "the other device hears of it"
    );
    w.act(c, "set_username", json!({ "username": ada_name }));
    w.settle();
    assert_eq!(w.event(c, "error")["code"], "username_taken");
    let jpeg = b64(&[&[0xff, 0xd8, 0xff, 0xe0][..], &[7; 20_000]].concat());
    w.act(
        a,
        "set_profile",
        json!({"name": "Ada", "bio": "Bass player", "favourite": song("fav"), "picture": jpeg}),
    );
    w.act(b, "set_profile", json!({"name": "Ben"}));
    w.act(c, "set_profile", json!({"name": "Cleo\u{202e}"}));
    w.settle();
    assert_eq!(w.state(m)["me"]["bio"], "Bass player");
    w.clear();
    println!("usernames and profiles");

    // Ben uses Ada's link.
    let invite = w.act(a, "create_invite", json!({}));
    w.settle();
    w.event(a, "invite_ready");
    assert_eq!(
        w.state(m)["invites"][0]["link"],
        invite["link"],
        "both devices show the link"
    );
    let read = w.act(b, "read_link", json!({"link": invite["link"]}));
    assert_eq!(read["same_server"], true);
    w.act(b, "add_by_link", json!({"link": invite["link"]}));
    w.settle();
    for d in [a, m] {
        assert_eq!(w.event(d, "friend_added")["name"], "Ben");
        let f = w.friend(d, b);
        assert_eq!(
            (&f["name"], &f["by"], &f["sharing"]),
            (&json!("Ben"), &json!("invite"), &json!(false))
        );
    }
    let f = w.friend(b, a);
    assert_eq!(
        (&f["name"], &f["picture"], &f["by"]),
        (&json!("Ada"), &json!(jpeg), &json!("invite"))
    );
    assert_eq!(f["favourite"]["youtube_id"], "fav");
    assert_eq!(w.state(a)["invites"], json!([]), "the link is used up");
    w.clear();
    let own = |w: &World| w.devs[a].id.clone();
    let (ada_id, ben_id, cleo_id) = (own(&w), w.devs[b].id.clone(), w.devs[c].id.clone());
    let code = w.act(a, "safety_code", json!({ "account_id": ben_id }));
    let theirs = w.act(b, "safety_code", json!({ "account_id": ada_id }));
    assert_eq!(code["digits"], theirs["digits"]);
    assert_eq!(code["digits"].as_str().unwrap().len(), 60);
    let r = w.act(
        m,
        "check_safety_qr",
        json!({"account_id": ben_id, "qr": theirs["qr"]}),
    );
    assert_eq!(r["match"], true);
    w.settle();
    assert_eq!(w.friend(a, b)["verified"], true);
    println!("Ben is a friend by link, and verified");

    // Cleo asks by username; Ada accepts on her Mac and shares.
    w.act(
        c,
        "add_by_username",
        json!({"username": ada_name, "note": "from the gig"}),
    );
    w.settle();
    w.event(c, "request_sent");
    assert_eq!(w.state(c)["outgoing"][0]["username"], *ada_name);
    let req = w.event(a, "request_received");
    assert_eq!(
        req["name"], "Cleo",
        "without the character that turns text around"
    );
    assert_eq!(w.state(m)["incoming"][0]["note"], "from the gig");
    w.act(
        m,
        "accept_request",
        json!({"request_id": req["request_id"], "share": true}),
    );
    w.settle();
    for d in [a, m] {
        let f = w.friend(d, c);
        assert_eq!(
            (&f["name"], &f["by"], &f["sharing"]),
            (&json!("Cleo"), &json!("username"), &json!(true))
        );
    }
    assert_eq!(w.friend(c, a)["bio"], "Bass player");
    assert_eq!(w.state(c)["outgoing"], json!([]));
    assert_eq!(w.friend(c, a)["shares_with_me"], true);
    assert_eq!(w.friend(b, a)["shares_with_me"], false);

    // A request that is turned down, and one to nobody.
    w.act(
        c,
        "add_by_username",
        json!({"username": format!("ben_{tag}")}),
    );
    w.settle();
    let req = w.event(b, "request_received");
    w.act(
        b,
        "decline_request",
        json!({"request_id": req["request_id"]}),
    );
    w.settle();
    assert_eq!(w.state(b)["incoming"], json!([]));
    let out = w.state(c)["outgoing"][0].clone();
    assert_eq!(out["username"], format!("ben_{tag}"), "Cleo is not told");
    w.act(
        c,
        "withdraw_request",
        json!({"request_id": out["request_id"]}),
    );
    w.clear();
    w.act(
        c,
        "add_by_username",
        json!({"username": format!("no_{tag}")}),
    );
    w.settle();
    assert_eq!(w.event(c, "error")["code"], "not_found");
    w.clear();
    println!("Cleo is a friend by username; Ben turned one request down");

    // Activity: to those shared with, from either device, until hidden. One
    // of Ada's devices adds Ben, and the other does not take him out again.
    w.act(
        a,
        "set_sharing",
        json!({"account_id": ben_id, "share": true}),
    );
    w.settle();
    assert_eq!(w.devs[a].commits + w.devs[m].commits, 1);
    w.act(
        a,
        "activity",
        json!({"presence": playing("now1"), "recent": [{"item": song("old"), "played_ms": now() - 5000}]}),
    );
    w.settle();
    for d in [b, c] {
        let f = w.friend(d, a)["activity"].clone();
        assert_eq!(
            (&f["now"]["item"]["youtube_id"], &f["live"]),
            (&json!("now1"), &json!(true)),
            "{f}"
        );
        assert_eq!(
            (&f["now"]["queue_length"], &f["now"]["volume_percent"]),
            (&json!(0), &json!(0))
        );
        assert_eq!(f["recent"][0]["item"]["youtube_id"], "old");
    }
    w.act(
        m,
        "activity",
        json!({"presence": playing("now2"), "recent": []}),
    );
    w.settle();
    assert_eq!(
        w.friend(b, a)["activity"]["now"]["item"]["youtube_id"],
        "now2"
    );
    w.act(m, "set_hidden", json!({"hidden": true}));
    w.settle();
    assert_eq!(w.state(a)["me"]["hidden"], true);
    assert_eq!(w.friend(b, a)["activity"]["now"], Value::Null);
    w.act(
        a,
        "activity",
        json!({"presence": playing("now3"), "recent": []}),
    );
    w.settle();
    assert_eq!(
        w.friend(b, a)["activity"]["now"],
        Value::Null,
        "nothing while hidden"
    );
    w.act(a, "set_hidden", json!({"hidden": false}));
    w.act(
        a,
        "set_sharing",
        json!({"account_id": cleo_id, "share": false}),
    );
    w.settle();
    w.act(
        a,
        "activity",
        json!({"presence": playing("now4"), "recent": []}),
    );
    w.settle();
    assert_eq!(
        w.friend(b, a)["activity"]["now"]["item"]["youtube_id"],
        "now4"
    );
    assert_eq!(w.friend(c, a)["activity"], Value::Null, "Cleo is out");
    w.act(
        a,
        "set_sharing",
        json!({"account_id": cleo_id, "share": true}),
    );
    w.settle();
    w.act(
        a,
        "activity",
        json!({"presence": playing("now5"), "recent": []}),
    );
    w.settle();
    assert_eq!(
        w.friend(c, a)["activity"]["now"]["item"]["youtube_id"],
        "now5",
        "and back in"
    );
    w.clear();
    println!("activity reaches those it is shared with, and nobody when hidden");

    // Something sent, to every device of the one it is for.
    let album = json!({"kind": "album", "youtube_id": "MPREb_x", "title": "An album", "artist": "Someone",
                       "artwork_url": "", "duration_ms": 0});
    w.act(
        b,
        "send_item",
        json!({"to": [ada_id], "item": album, "note": "listen to this"}),
    );
    w.settle();
    for d in [a, m] {
        let e = w.event(d, "item_received");
        assert_eq!(
            (&e["name"], &e["note"], &e["item"]["kind"]),
            (&json!("Ben"), &json!("listen to this"), &json!("album"))
        );
        assert_eq!(w.state(d)["received"][0]["seen"], false);
    }
    w.clear();
    for d in [a, m, b, c] {
        w.restart(d);
    }
    w.settle();
    println!("an album sent with a note; every device closed and opened again");

    // A room: Ben joins, Cleo later.
    let room = w.act(
        a,
        "room_start",
        json!({"title": "Friday", "item": song("r1"), "invite": [ben_id], "open_control": true}),
    )["room"]
        .clone();
    w.settle();
    assert_eq!(w.event(b, "room_invited")["title"], "Friday");
    let state = |id: &str, pos: i64, playing: bool| {
        json!({"current": {"occurrence_id": null, "item": song(id), "added_by": null}, "queue": [],
               "position_ms": pos, "playing": playing, "rate_permille": 1000})
    };
    w.act(a, "room_state", state("r1", 10_000, true));
    w.act(b, "room_answer", json!({"room": room, "join": true}));
    w.settle();
    w.event(b, "room_joined");
    let s = w.state(b)["room"].clone();
    assert_eq!(s["state"]["current"]["item"]["youtube_id"], "r1", "{s}");
    assert_eq!(s["members"].as_array().unwrap().len(), 2);
    let f = w.act(
        b,
        "room_follow",
        json!({"position_ms": 0, "playing": false, "item_id": null}),
    );
    assert_eq!(
        (&f["do"], &f["item"]["youtube_id"]),
        (&json!("load"), &json!("r1"))
    );
    assert!(f["position_ms"].as_i64().unwrap() >= 10_000);
    let at = f["position_ms"].as_i64().unwrap();
    let f = w.act(
        b,
        "room_follow",
        json!({"position_ms": at - 200, "playing": true, "item_id": "r1"}),
    );
    assert_eq!(
        (&f["do"], &f["rate_permille"]),
        (&json!("rate"), &json!(1030)),
        "{f}"
    );
    w.act(
        b,
        "room_command",
        json!({"command": "queue_add", "item": song("r2"), "play_next": true}),
    );
    w.act(b, "room_chat", json!({"text": "hello"}));
    w.act(a, "room_react", json!({"emoji": "\u{1f525}"}));
    w.settle();
    let e = w.event(a, "room_command");
    assert_eq!(
        (&e["command"], &e["from"], &e["item"]["youtube_id"]),
        (&json!("queue_add"), &json!(ben_id), &json!("r2"))
    );
    assert_eq!(w.event(a, "room_message")["text"], "hello");
    assert_eq!(w.event(b, "room_reaction")["from"], *ada_id);
    if std::env::var_os("KODA_BENCH").is_some() {
        room_timings(&w, a, b);
    }
    // Cleo and Ben are not friends: they meet here through Ada.
    w.act(a, "room_invite", json!({ "invite": [cleo_id] }));
    w.settle();
    w.act(c, "room_answer", json!({"room": room, "join": true}));
    w.settle();
    let s = w.state(c)["room"].clone();
    assert_eq!(s["members"].as_array().unwrap().len(), 3, "{s}");
    assert!(
        s["members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "Ben"),
        "{s}"
    );
    w.act(c, "room_chat", json!({"text": "hi all"}));
    w.settle();
    assert_eq!(w.event(b, "room_message")["text"], "hi all");
    // Ada hands it to Ben and leaves; it goes on.
    w.act(a, "room_give_host", json!({ "account_id": ben_id }));
    w.settle();
    assert_eq!(w.event(b, "room_host")["hosting"], true);
    assert_eq!(w.event(a, "room_host")["hosting"], false);
    w.act(b, "room_state", state("r3", 0, true));
    w.settle();
    assert_eq!(
        w.state(c)["room"]["state"]["current"]["item"]["youtube_id"],
        "r3"
    );
    w.act(a, "room_leave", json!({}));
    w.settle();
    assert_eq!(w.state(a)["room"], Value::Null);
    let s = w.state(b)["room"].clone();
    assert_eq!(s["members"].as_array().unwrap().len(), 2, "{s}");
    w.act(c, "room_chat", json!({"text": "still here"}));
    w.settle();
    assert_eq!(w.event(b, "room_message")["text"], "still here");
    w.act(b, "room_end", json!({}));
    w.settle();
    assert_eq!(w.event(c, "room_ended")["reason"], "ended");
    for d in [a, m, b, c] {
        assert_eq!(w.state(d)["room"], Value::Null);
    }
    w.clear();
    println!("a room with three people, commands, chat, a new host, and its end");

    // This server's rooms hold three: a fourth is told, and comes in once
    // there is space.
    let (dan, dan_token) = create(&w.http, &origin, "Dan's phone");
    let d = w.add("Dan", dan, dan_token);
    let dan_id = w.devs[d].id.clone();
    let invite = w.act(a, "create_invite", json!({}));
    w.settle();
    w.act(d, "add_by_link", json!({"link": invite["link"]}));
    w.settle();
    w.clear();
    let room = w.act(
        a,
        "room_start",
        json!({"title": "Small", "item": song("r4"), "invite": [ben_id, cleo_id, dan_id], "open_control": false}),
    )["room"]
        .clone();
    w.settle();
    for member in [b, c] {
        w.act(member, "room_answer", json!({"room": room, "join": true}));
        w.settle();
        w.event(member, "room_joined");
    }
    w.act(d, "room_answer", json!({"room": room, "join": true}));
    w.settle();
    assert_eq!(w.event(d, "room_ended")["reason"], "full");
    assert_eq!(w.event(a, "room_full")["account_id"], *dan_id);
    let s = w.state(d);
    assert_eq!(s["room"], Value::Null);
    assert_eq!(s["room_invites"][0]["room"], room, "still invited: {s}");
    assert_eq!(w.state(a)["room"]["members"].as_array().unwrap().len(), 3);
    w.act(c, "room_leave", json!({}));
    w.settle();
    w.act(d, "room_answer", json!({"room": room, "join": true}));
    w.settle();
    w.event(d, "room_joined");
    // Over before Cleo answers: her invitation goes with it.
    w.act(a, "room_invite", json!({ "invite": [cleo_id] }));
    w.settle();
    assert_eq!(w.state(c)["room_invites"][0]["room"], room);
    w.act(a, "room_end", json!({}));
    w.settle();
    assert_eq!(w.state(c)["room_invites"], json!([]));
    assert_eq!(w.event(d, "room_ended")["reason"], "ended");
    w.act(
        a,
        "remove_friend",
        json!({"account_id": dan_id, "block": false}),
    );
    w.settle();
    w.clear();
    w.devs.remove(d);
    println!("a full room, a place that came free, and an invitation withdrawn");

    // A shared playlist, edited by two at once.
    let list = w.act(
        a,
        "playlist_create",
        json!({"name": "Trip", "summary": "for the road", "songs": [list_song("p1"), list_song("p2")],
               "invite": [ben_id, cleo_id]}),
    )["playlist"]
        .clone();
    w.settle();
    let e = w.event(b, "playlist_invited");
    assert_eq!(
        (&e["name"], &w.state(b)["playlist_invites"][0]["songs"]),
        (&json!("Trip"), &json!(2))
    );
    w.act(
        b,
        "playlist_answer",
        json!({"playlist": list, "join": true}),
    );
    w.act(
        c,
        "playlist_answer",
        json!({"playlist": list, "join": true}),
    );
    w.settle();
    let songs = |w: &mut World, d: usize| {
        w.act(d, "playlist_get", json!({ "playlist": list }))["songs"].clone()
    };
    for d in [a, m, b, c] {
        let s = songs(&mut w, d);
        assert_eq!(ids(&s), ["p1", "p2"], "{}", w.devs[d].name);
        assert_eq!(s[0]["added_by"], *ada_id);
    }
    let p = w.state(c)["playlists"][0].clone();
    assert_eq!(
        (&p["mine"], &p["names"][&ben_id]),
        (&json!(false), &json!("Ben")),
        "{p}"
    );
    let mut by_ben = songs(&mut w, b).as_array().unwrap().clone();
    by_ben.push(list_song("p3"));
    w.act(
        b,
        "playlist_edit",
        json!({"playlist": list, "name": "Trip", "summary": "for the road", "songs": by_ben}),
    );
    let mut by_cleo = songs(&mut w, c).as_array().unwrap().clone();
    by_cleo.insert(0, list_song("p0"));
    w.act(
        c,
        "playlist_edit",
        json!({"playlist": list, "name": "Road trip", "summary": "for the road", "songs": by_cleo}),
    );
    w.settle();
    for d in [a, m, b, c] {
        let s = songs(&mut w, d);
        assert_eq!(ids(&s), ["p0", "p1", "p2", "p3"], "{}", w.devs[d].name);
        assert_eq!(
            (&s[0]["added_by"], &s[3]["added_by"]),
            (&json!(cleo_id), &json!(ben_id))
        );
        assert_eq!(w.state(d)["playlists"][0]["name"], "Road trip");
    }
    w.act(
        m,
        "playlist_remove_member",
        json!({"playlist": list, "account_id": cleo_id}),
    );
    w.settle();
    assert_eq!(w.event(c, "playlist_gone")["name"], "Road trip");
    assert_eq!(w.state(c)["playlists"], json!([]));
    assert_eq!(w.state(a)["playlists"][0]["members"], json!([ben_id]));
    w.clear();
    println!("a playlist three people edit, and one taken out");

    // A blend.
    let blend = w.act(a, "blend_start", json!({ "account_id": ben_id }))["blend"].clone();
    w.settle();
    w.event(b, "blend_invited");
    assert_eq!(
        w.state(a)["blends"][0]["needs_sample"],
        false,
        "nothing goes out before a yes"
    );
    w.act(b, "blend_answer", json!({"blend": blend, "join": true}));
    let sample = |ids: &[&str]| {
        let songs: Vec<Value> = ids
            .iter()
            .enumerate()
            .map(|(i, s)| json!({"item": song(s), "plays": 50 - i}))
            .collect();
        json!({ "songs": songs })
    };
    assert_eq!(w.state(b)["blends"][0]["needs_sample"], true);
    w.act(b, "blend_sample", sample(&["s1", "s2", "b3"]));
    w.settle();
    assert_eq!(w.state(m)["blends"][0]["needs_sample"], true);
    w.act(m, "blend_sample", sample(&["s2", "s1", "a3"]));
    w.settle();
    let of = |w: &World, d: usize| {
        let b = w.state(d)["blends"][0].clone();
        assert_eq!(b["status"], "ready", "{b}");
        let songs: Vec<String> = b["songs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["item"]["youtube_id"].as_str().unwrap().to_owned())
            .collect();
        (songs, b["match_percent"].clone())
    };
    assert_eq!(of(&w, a).0.len(), 4);
    assert_eq!(of(&w, a), of(&w, b));
    assert_eq!(of(&w, a), of(&w, m));
    w.act(b, "blend_end", json!({ "blend": blend }));
    w.settle();
    assert_eq!(w.state(m)["blends"], json!([]));
    w.clear();
    println!("a blend both sides compute alike");

    // Ada gets a third device, and loses the Mac.
    let (acc, token) = (w.devs[a].account, w.devs[a].token.clone());
    let (pad, pad_token) = pair_device(&w.http, &origin, acc, &token, "Ada's iPad");
    fetch_chain(&w.http, acc, &token);
    let p = w.add("AdaPad", pad, pad_token);
    let changes = pull_changes(&w.http, pad, &w.devs[p].token);
    let r = call(
        "friends.apply",
        json!({"account": pad, "changes": changes, "now_ms": now()}),
    );
    w.take(p, &r);
    w.settle();
    assert_eq!(
        ids(&songs(&mut w, p)),
        ["p0", "p1", "p2", "p3"],
        "the new device has the playlist"
    );
    assert_eq!(w.friend(p, b)["verified"], true);
    let gone = w.devs[m].device.clone();
    let body = call(
        "account.remove_device",
        json!({"account": acc, "device_id": gone, "now_ms": now()}),
    );
    w.http
        .ok("POST", "/v1/chain", Some(&token), &bytes(&body["body"]));
    call("account.chain_written", json!({ "account": acc }));
    call("friends.wake", json!({"account": acc, "reason": "chain"}));
    w.devs.remove(m);
    let (b, c, p) = (b - 1, c - 1, p - 1);
    w.settle();
    w.act(
        p,
        "activity",
        json!({"presence": playing("pad"), "recent": []}),
    );
    w.act(
        b,
        "send_item",
        json!({"to": [ada_id], "item": song("after"), "note": ""}),
    );
    w.settle();
    assert_eq!(
        w.friend(b, a)["activity"]["now"]["item"]["youtube_id"],
        "pad"
    );
    assert_eq!(w.friend(b, a)["warning"], Value::Null);
    assert_eq!(w.event(p, "item_received")["item"]["youtube_id"], "after");
    let mut by_pad = songs(&mut w, p).as_array().unwrap().clone();
    by_pad.pop();
    w.act(
        p,
        "playlist_edit",
        json!({"playlist": list, "name": "Road trip", "summary": "", "songs": by_pad}),
    );
    w.settle();
    assert_eq!(ids(&songs(&mut w, b)), ["p0", "p1", "p2"]);
    let code2 = w.act(p, "safety_code", json!({ "account_id": ben_id }));
    assert_eq!(
        code["digits"], code2["digits"],
        "a new key does not change who Ada is"
    );
    // Cleo still finds her card after the hand-over of the account's key.
    w.act(
        c,
        "remove_friend",
        json!({"account_id": ada_id, "block": false}),
    );
    w.settle();
    assert_eq!(w.friend(a, c), Value::Null);
    w.act(
        c,
        "add_by_username",
        json!({"username": ada_name, "note": ""}),
    );
    w.settle();
    assert_eq!(w.state(p)["incoming"][0]["name"], "Cleo");
    w.clear();
    println!("a device added, one removed, and everything goes on");

    // Ben blocks Ada: nothing of either reaches the other.
    w.act(
        b,
        "remove_friend",
        json!({"account_id": ada_id, "block": true}),
    );
    w.settle();
    assert_eq!(w.friend(a, b), Value::Null);
    assert_eq!(w.state(b)["blocked"][0]["name"], "Ada");
    assert_eq!(w.state(b)["playlists"], json!([]));
    w.act(
        a,
        "add_by_username",
        json!({"username": format!("ben_{tag}")}),
    );
    w.settle();
    assert_eq!(w.event(a, "error")["code"], "not_found");
    w.act(b, "unblock", json!({ "account_id": ada_id }));
    w.settle();
    assert_eq!(w.state(b)["blocked"], json!([]));
    println!("Ben blocked Ada, and let her back");

    for d in [a, b, c] {
        let (account, token) = (w.devs[d].account, w.devs[d].token.clone());
        let ch = w
            .http
            .ok("POST", "/v1/account/delete-challenge", Some(&token), &[]);
        let del = call(
            "account.delete",
            json!({"account": account, "challenge": b64(&ch)}),
        );
        w.http
            .ok("DELETE", "/v1/account", Some(&token), &bytes(&del["body"]));
    }
    println!("OK");
}
