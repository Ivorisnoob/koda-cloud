//! A member's player kept with a room (friends.md, "Rooms"), played through
//! against a clock: what [`Friends::act`]'s `room_follow` says once a second,
//! as the apps ask it, and what a player does with it.

use serde_json::{Value, json};

use koda_core::friends::group::{Groups, Received, Trust};
use koda_core::friends::social::{GroupBody, GroupPayload};

use super::data::Room;
use super::{Friends, id, me};
use crate::account::Account;

const SONG: &str = "aaaaaaaaaaa";
const NEXT: &str = "bbbbbbbbbbb";
const LENGTH: i64 = 200_000;

/// A room a friend hosts, and this device's player in it.
struct Scene {
    a: Account,
    f: Friends,
    now: i64,
    /// Whether the app has the client allow for how long a start takes.
    leads: bool,
    /// How long this player takes to sound after a load and after a seek.
    load_takes: i64,
    seek_takes: i64,
    on: Option<&'static str>,
    position: i64,
    playing: bool,
    rate: i64,
    sounds_at: i64,
    said: Vec<String>,
}

impl Scene {
    fn new(leads: bool) -> Scene {
        let now = 1_800_000_000_000;
        let a = Account::create("http://localhost:8090", now)
            .unwrap()
            .account;
        let mut f = Friends::open(&a, None);
        f.data.room = Some(Room {
            id: "00".repeat(16),
            host: "11".repeat(16),
            joined: true,
            ..Room::default()
        });
        Scene {
            a,
            f,
            now,
            leads,
            load_takes: 1200,
            seek_takes: 400,
            on: None,
            position: 0,
            playing: false,
            rate: 1000,
            sounds_at: 0,
            said: Vec::new(),
        }
    }

    /// The host says what plays, `ago` before now.
    fn host(&mut self, item: &str, position: i64, playing: bool, ago: i64) {
        let r = self.f.data.room.as_mut().unwrap();
        r.version += 1;
        r.state = json!({
            "version": r.version,
            "current": {"occurrence_id": if item == SONG { "22" } else { "33" }.repeat(16),
                        "item": {"kind": "song", "youtube_id": item, "duration_ms": LENGTH}},
            "position_ms": position, "at_server_ms": self.now - ago, "playing": playing,
            "rate_permille": 1000, "queue": [],
        });
    }

    /// Where the room is now.
    fn room(&self) -> i64 {
        let s = &self.f.data.room.as_ref().unwrap().state;
        let passed = if s["playing"] == true {
            self.now - s["at_server_ms"].as_i64().unwrap()
        } else {
            0
        };
        s["position_ms"].as_i64().unwrap() + passed
    }

    fn behind(&self) -> i64 {
        self.room() - self.position
    }

    fn pass(&mut self, ms: i64) {
        let from = self.now.max(self.sounds_at);
        self.now += ms;
        if self.playing && self.now > from {
            self.position += (self.now - from) * self.rate / 1000;
        }
    }

    /// What the app does once a second: nothing while the player loads, or
    /// asks and does what it is told.
    fn step(&mut self) -> Value {
        if self.now < self.sounds_at {
            return Value::Null;
        }
        let mut p = json!({"action": "room_follow", "position_ms": self.position,
                           "playing": self.playing, "item_id": self.on});
        if self.leads {
            p["leads"] = json!(true);
        }
        let r = self.f.act(&mut self.a, &p, self.now).unwrap();
        let does = r["do"].as_str().unwrap().to_owned();
        match &*does {
            "load" => {
                self.on = Some(if r["item"]["youtube_id"] == SONG {
                    SONG
                } else {
                    NEXT
                });
                self.position = r["position_ms"].as_i64().unwrap();
                self.playing = r["playing"] == true;
                self.rate = 1000;
                self.sounds_at = self.now + self.load_takes;
            }
            "seek" => {
                self.position = r["position_ms"].as_i64().unwrap();
                self.sounds_at = self.now + self.seek_takes;
            }
            "rate" => self.rate = r["rate_permille"].as_i64().unwrap(),
            "play" => self.playing = true,
            "pause" => self.playing = false,
            _ => {}
        }
        if does != "none" {
            self.said.push(does);
        }
        r
    }

    fn run(&mut self, seconds: usize) {
        for _ in 0..seconds {
            self.step();
            self.pass(1000);
        }
    }

    /// Runs until the player is within `gap` of the room; how long it took.
    fn until_within(&mut self, gap: i64) -> i64 {
        let from = self.now;
        while self.now < self.sounds_at || !self.playing || self.behind().abs() > gap {
            assert!(
                self.now - from < 120_000,
                "it never gets there: {:?}",
                self.said
            );
            self.step();
            self.pass(100);
            for _ in 0..9 {
                self.pass(100);
            }
        }
        self.now - from
    }

    fn jumps(&self) -> usize {
        self.said.iter().filter(|s| *s == "seek").count()
    }
}

#[test]
fn a_late_joiner_loads_where_the_room_is_and_closes_the_rest_without_a_jump() {
    let mut s = Scene::new(false);
    s.host(SONG, 30_000, true, 5_000);
    let r = s.step();
    assert_eq!(
        (&r["do"], &r["position_ms"]),
        (&json!("load"), &json!(35_000))
    );
    let took = s.until_within(40);
    assert_eq!(s.jumps(), 0, "{:?}", s.said);
    assert!(took < 50_000, "{took}");
    s.run(30);
    assert!(s.behind().abs() < 80, "it stays there: {}", s.behind());
}

#[test]
fn a_pause_and_going_on_reach_the_player() {
    let mut s = Scene::new(false);
    s.host(SONG, 30_000, true, 0);
    s.until_within(40);
    s.said.clear();
    // The pause arrives 300 ms after the host's.
    let at = s.room();
    s.pass(300);
    s.host(SONG, at, false, 300);
    assert_eq!(s.step()["do"], "pause");
    s.run(20);
    assert_eq!(
        s.said,
        ["pause"],
        "300 ms is left alone while it stands still"
    );
    s.host(SONG, at, true, 200);
    assert_eq!(s.step()["do"], "play");
    s.run(20);
    assert_eq!(s.jumps(), 0, "{:?}", s.said);
    assert!(s.behind().abs() < 80, "{}", s.behind());
}

#[test]
fn a_host_that_jumps_takes_the_player_along_once() {
    let mut s = Scene::new(false);
    s.host(SONG, 30_000, true, 0);
    s.until_within(40);
    s.said.clear();
    s.host(SONG, 90_000, true, 150);
    s.run(40);
    assert_eq!(s.jumps(), 1, "{:?}", s.said);
    assert!(s.behind().abs() < 80, "{}", s.behind());
}

#[test]
fn a_connection_that_was_gone_catches_up_with_the_next_word() {
    let mut s = Scene::new(false);
    s.host(SONG, 30_000, true, 0);
    s.until_within(40);
    s.said.clear();
    // Nothing is heard: the player goes on as the room last was.
    s.run(30);
    assert_eq!(s.jumps(), 0, "{:?}", s.said);
    // The host went on to another song meanwhile.
    s.host(NEXT, 12_000, true, 100);
    assert_eq!(s.step()["do"], "load");
    s.until_within(40);
    assert_eq!(s.on, Some(NEXT));
    assert_eq!(s.jumps(), 0, "{:?}", s.said);
}

#[test]
fn a_player_slow_to_sound_after_a_jump_does_not_jump_forever() {
    // On a slow connection every jump lands more than 2 seconds behind, which
    // asked for another jump, and nobody heard anything.
    for leads in [false, true] {
        let mut s = Scene::new(leads);
        s.host(SONG, 10_000, true, 0);
        s.until_within(40);
        s.said.clear();
        s.seek_takes = 5_000;
        s.host(SONG, 40_000, true, 0);
        s.run(100);
        assert!(s.jumps() <= 3, "{leads}: {:?}", s.said);
        assert!(s.behind().abs() < 80, "{leads}: {}", s.behind());
        // From then on one is enough, also after the app was opened again.
        let store = s.f.save(&s.a).unwrap();
        let room = s.f.data.room.clone();
        s.f = Friends::open(&s.a, Some(&store));
        s.f.data.room = room;
        s.said.clear();
        s.host(SONG, 20_000, true, 0);
        s.run(60);
        assert_eq!(s.jumps(), 1, "{leads}: {:?}", s.said);
    }
}

/// How long a joining player takes to be in step, having joined twice before.
fn joins(leads: bool, load_takes: i64) -> i64 {
    let mut s = Scene::new(leads);
    s.load_takes = load_takes;
    for _ in 0..2 {
        s.on = None;
        s.host(SONG, 30_000, true, 0);
        s.run(5);
    }
    s.on = None;
    s.said.clear();
    s.host(SONG, 30_000, true, 0);
    let took = s.until_within(40);
    assert_eq!(s.jumps(), 0, "{:?}", s.said);
    took
}

#[test]
fn an_app_that_asks_for_it_joins_in_step() {
    assert!(joins(false, 1_500) > 40_000);
    assert!(joins(true, 1_500) < 5_000, "{}", joins(true, 1_500));
}

#[test]
fn one_slow_start_is_not_taken_for_how_it_always_is() {
    let mut s = Scene::new(true);
    for load_takes in [600, 600, 6_000] {
        s.on = None;
        s.load_takes = load_takes;
        s.host(SONG, 30_000, true, 0);
        s.run(12);
    }
    s.on = None;
    s.load_takes = 600;
    s.host(SONG, 30_000, true, 0);
    s.step();
    assert!(s.position - s.room() <= 600, "{}", s.position - s.room());
}

#[test]
fn a_quick_start_after_slow_ones_is_not_sent_too_far_ahead() {
    // A song that has to be found takes long; the next in the queue is there.
    let mut s = Scene::new(true);
    for load_takes in [2_800, 2_800, 2_800, 200, 200, 2_800, 2_800, 200] {
        s.on = None;
        s.load_takes = load_takes;
        s.host(SONG, 30_000, true, 0);
        s.said.clear();
        s.run(12);
        let known = !s.f.data.starts["load:song"].contains(&0);
        // The first two are how it was before anything was known.
        assert!(s.jumps() <= usize::from(!known || load_takes > 2_000));
        if load_takes == 200 {
            assert_eq!(s.jumps(), 0, "{:?}", s.said);
        }
    }
}

#[test]
fn an_app_that_does_not_ask_is_told_what_it_always_was() {
    // Koda for iPhone and Mac allows for the time a load takes by itself.
    let mut s = Scene::new(false);
    for _ in 0..3 {
        s.on = None;
        s.host(SONG, 30_000, true, 0);
        let r = s.step();
        assert_eq!(r["position_ms"], 30_000);
        s.run(5);
    }
}

#[test]
fn nobody_is_sent_past_the_end_or_ahead_of_a_paused_room() {
    let mut s = Scene::new(true);
    for _ in 0..2 {
        s.on = None;
        s.host(SONG, 30_000, true, 0);
        s.run(6);
    }
    s.on = None;
    s.host(SONG, 60_000, false, 0);
    assert_eq!(s.step()["position_ms"], 60_000);
    s.on = None;
    s.pass(6_000);
    s.host(SONG, LENGTH - 500, true, 0);
    assert_eq!(s.step()["position_ms"], LENGTH - 500);
}

#[test]
fn a_song_that_is_over_waits_for_the_host() {
    let mut s = Scene::new(false);
    s.host(SONG, LENGTH - 1_000, true, 2_000);
    assert_eq!(s.step()["do"], "none");
}

/// What a member hears on slower and slower connections, for comparing two
/// versions of the client:
///
/// ```sh
/// cargo test --release room_bench -- --ignored --nocapture
/// ```
#[test]
#[ignore = "prints numbers"]
fn room_bench() {
    // How long until it is within 80 ms, and how often it jumped in a minute.
    let measure = |s: &mut Scene| {
        s.said.clear();
        let from = s.now;
        let mut there = None;
        while s.now - from < 60_000 {
            s.step();
            s.pass(1000);
            if s.now >= s.sounds_at && s.playing && s.behind().abs() <= 80 {
                there.get_or_insert((s.now - from) / 1000);
            }
        }
        let there = there.map_or("over 60 s".into(), |t| format!("{t} s"));
        format!("in step after {there}, {} jumps", s.jumps())
    };
    for leads in [false, true] {
        println!(
            "an app that {} for `leads`",
            if leads { "asks" } else { "does not ask" }
        );
        for takes in [500, 1_500, 3_000, 5_000] {
            let mut s = Scene::new(leads);
            (s.load_takes, s.seek_takes) = (takes, takes);
            println!("  each start takes {takes} ms to sound");
            for n in 1..=3 {
                s.on = None;
                s.host(SONG, 10_000, true, 0);
                println!("    join {n}: {}", measure(&mut s));
            }
            for (n, to) in [100_000, 20_000, 100_000].into_iter().enumerate() {
                s.host(SONG, to, true, 0);
                println!("    the host jumps, {}: {}", n + 1, measure(&mut s));
            }
        }
    }
}

#[test]
fn a_host_that_was_cut_off_is_still_heard() {
    // Eight states went out after the last save; members have seen them.
    let mut s = Scene::new(false);
    s.host(SONG, 1_000, true, 0);
    s.f.data.room.as_mut().unwrap().hosting = true;
    let store = s.f.save(&s.a).unwrap();
    let heard = s.f.data.room.as_ref().unwrap().version + 8;
    let f = Friends::open(&s.a, Some(&store));
    assert!(f.data.room.unwrap().version > heard);
}

#[test]
fn what_is_said_after_a_crash_is_heard() {
    let yes = |_: &_| Trust::Yes;
    let now = 1_800_000_000_000;
    let host = Account::create("http://localhost:8090", now)
        .unwrap()
        .account;
    let friend = Account::create("http://localhost:8090", now)
        .unwrap()
        .account;
    let mut f = Friends::open(&host, None);
    let g = f.new_group(&host, 1, now).unwrap();
    let gid = id(&g).unwrap();
    let theirs = Groups::new();
    let package = theirs.key_package(&me(&friend), false).unwrap();
    let who = koda_core::friends::group::Member {
        account_id: friend.account_id(),
        device_id: friend.device_id(),
        dsk: friend.dsk().verifying_key().to_bytes(),
    };
    let c = f
        .groups
        .commit(&me(&host), &gid, &[(who, package)], &[])
        .unwrap();
    f.groups.committed(&gid).unwrap();
    theirs
        .join(&gid, &host.account_id(), &c.welcome, &yes)
        .unwrap();
    let mut store = f.save(&host).unwrap();

    // Three times the app is killed after eight messages it never saved, but
    // for the save the first one asks for.
    let said = GroupPayload {
        sent_ms: now,
        body: GroupBody::Reaction("+".into()),
    }
    .encode()
    .unwrap();
    for _ in 0..3 {
        let mut f = Friends::open(&host, Some(&store));
        for n in 0..9 {
            let m = f.encrypt(&host, &g, &said).unwrap();
            let asked = f.take().save;
            assert_eq!(asked, n == 0);
            if asked {
                store = f.save(&host).unwrap();
            }
            let got = theirs.receive(&gid, &host.account_id(), &m, &yes).unwrap();
            assert!(matches!(got, Received::Message { .. }), "{n}: {got:?}");
        }
    }
}
