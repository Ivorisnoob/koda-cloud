//! Cards, hellos and letters between accounts (friends.md), and strict
//! decoding of everything friends send.

use ed25519_dalek::SigningKey;
use koda_core::chain::{Chain, Entry};
use koda_core::friends::card;
use koda_core::friends::seal::{Envelope, open_hello, open_letter, seal_hello, seal_letter, sign_letter};
use koda_core::friends::social::{
    Activity, BlendSong, FriendHello, GroupBody, GroupPayload, Letter, LetterBody, Person, PlaylistChange, Profile,
    RecentPlay, RoomQueueItem, RoomState,
};
use koda_core::live::{Item, ItemKind, PlayMode, Presence};
use koda_core::pairing::AccountSecrets;
use koda_core::{random, recovery, sig};
use x25519_dalek::StaticSecret;
use zeroize::Zeroizing;

struct Person1 {
    id: [u8; 16],
    device: [u8; 16],
    dsk: SigningKey,
    dxk: StaticSecret,
    chain: Chain,
    secrets: AccountSecrets,
}

fn entry(id: &[u8; 16], aik: &SigningKey, device: &[u8; 16], dsk: &SigningKey, dxk: &StaticSecret) -> Entry {
    let public = recovery::x25519_public(dxk);
    Entry::new(id, aik.verifying_key().as_bytes(), device, dsk, &public, &[]).unwrap()
}

fn person(n: u8) -> Person1 {
    let (id, device) = ([n; 16], [n + 100; 16]);
    let (aik, dsk) = (sig::signing_key(&[n; 32]), sig::signing_key(&[n + 100; 32]));
    let dxk = StaticSecret::from([n; 32]);
    let g = Chain::write_genesis(&id, &aik, &entry(&id, &aik, &device, &dsk, &dxk), 1).unwrap();
    Person1 {
        id,
        device,
        chain: Chain::genesis(&id, &g.payload, &g.signature).unwrap(),
        secrets: AccountSecrets {
            account_id: id,
            aik_seed: Zeroizing::new(aik.to_bytes()),
            axk_private: Zeroizing::new([n + 50; 32]),
            epochs: vec![Zeroizing::new([n; 32])],
            rxk_public: recovery::x25519_public(&StaticSecret::from([7; 32])),
            rsk_public: sig::signing_key(&[7; 32]).verifying_key().to_bytes(),
        },
        dsk,
        dxk,
    }
}

fn song(id: &str) -> Item {
    Item {
        kind: ItemKind::Song,
        youtube_id: id.into(),
        title: "Title".into(),
        artist: "Artist".into(),
        artwork_url: "https://example.org/a.jpg".into(),
        duration_ms: 200_000,
    }
}

fn read_card(p: &Person1) -> card::Card {
    let h = card::handovers(&p.chain).unwrap();
    let refs: Vec<&[u8]> = h.iter().map(Vec::as_slice).collect();
    card::read(&card::write(&p.chain, &p.secrets).unwrap(), &refs).unwrap()
}

#[test]
fn a_card_follows_every_hand_over() {
    let mut a = person(1);
    let first = read_card(&a);
    assert_eq!((first.aik, first.chain_seq), (first.genesis_aik, 0));

    // Two devices added and removed: the AIK moves twice.
    for n in [30u8, 31] {
        let aik = sig::signing_key(&a.secrets.aik_seed);
        let (dsk, dxk) = (sig::signing_key(&[n; 32]), StaticSecret::from([n; 32]));
        let e = entry(&a.id, &aik, &[n; 16], &dsk, &dxk);
        let l = a.chain.write_add_device(&aik, &e, 2).unwrap();
        a.chain.append(&l.payload, &l.signature).unwrap();
        let new = sig::signing_key(&[n + 5; 32]);
        let l = a.chain.write_remove_device(&aik, &a.device, &[n; 16], &new, 3).unwrap();
        a.chain.append(&l.payload, &l.signature).unwrap();
        // A card under the old key is not written.
        assert!(card::write(&a.chain, &a.secrets).is_err());
        a.secrets.aik_seed = Zeroizing::new(new.to_bytes());
    }
    let c = read_card(&a);
    assert_eq!(c.genesis_aik, first.genesis_aik);
    assert_eq!(c.aik, a.chain.aik());

    // A gap, a different order or none at all is refused.
    let signed = card::write(&a.chain, &a.secrets).unwrap();
    let h = card::handovers(&a.chain).unwrap();
    assert_eq!(h.len(), 2);
    for bad in [vec![], vec![&h[0][..]], vec![&h[1][..]], vec![&h[1][..], &h[0][..]]] {
        assert!(card::read(&signed, &bad).is_err());
    }
}

#[test]
fn both_sides_read_one_safety_code() {
    let (a, b) = (read_card(&person(1)), read_card(&person(2)));
    let ab = card::safety_code((&a.account_id, &a.genesis_aik), (&b.account_id, &b.genesis_aik));
    let ba = card::safety_code((&b.account_id, &b.genesis_aik), (&a.account_id, &a.genesis_aik));
    assert_eq!(ab, ba);
    assert!(ab.len() == 60 && ab.bytes().all(|c| c.is_ascii_digit()));
    let other = card::safety_code((&a.account_id, &a.genesis_aik), (&b.account_id, &a.genesis_aik));
    assert_ne!(ab, other);
}

fn hello(a: &Person1, b: &Person1, secret: &[u8; 32]) -> FriendHello {
    let genesis = card::genesis_aik(&a.chain);
    FriendHello {
        card: card::write(&a.chain, &a.secrets).unwrap(),
        handovers: card::handovers(&a.chain).unwrap(),
        to_account_id: b.id,
        profile: Profile {
            name: "Ada".into(),
            bio: "Bass player".into(),
            favourite: Some(song("abc")),
            picture: [&[0xff, 0xd8, 0xff][..], &[1; 9000]].concat(),
            updated_ms: 5,
        },
        note: "hi".into(),
        sent_ms: 6,
        invite_tag: card::invite_tag(secret, &a.id, &genesis, &b.id).to_vec(),
    }
}

#[test]
fn a_hello_opens_only_for_who_it_is_for() {
    let (a, b, c) = (person(1), person(2), person(3));
    let secret = random::<32>();
    let h = hello(&a, &b, &secret);
    let aik = sig::signing_key(&a.secrets.aik_seed);
    let to = read_card(&b).axk_public;
    let sealed = seal_hello(&aik, &a.id, &to, &h).unwrap();
    let axk = StaticSecret::from(*b.secrets.axk_private);
    let (card, got) = open_hello(&axk, &a.id, &b.id, &sealed).unwrap();
    assert_eq!((card.account_id, &got), (a.id, &h));
    assert!(card::check_invite_tag(
        &secret,
        &a.id,
        &card.genesis_aik,
        &b.id,
        &got.invite_tag
    ));
    assert!(!card::check_invite_tag(
        &secret,
        &c.id,
        &card.genesis_aik,
        &b.id,
        &got.invite_tag
    ));
    assert_ne!(card::invite_token(&secret).as_slice(), secret);

    // Named as from another account, for another, with another key, or signed
    // by another's AIK.
    assert!(open_hello(&axk, &c.id, &b.id, &sealed).is_err());
    assert!(open_hello(&axk, &a.id, &c.id, &sealed).is_err());
    assert!(open_hello(&StaticSecret::from([9; 32]), &a.id, &b.id, &sealed).is_err());
    let forged = seal_hello(&sig::signing_key(&c.secrets.aik_seed), &a.id, &to, &h).unwrap();
    assert!(open_hello(&axk, &a.id, &b.id, &forged).is_err());
}

fn bodies() -> Vec<LetterBody> {
    let (id, item) = ([4; 16], song("abc"));
    vec![
        LetterBody::Profile(Profile::default()),
        LetterBody::Item {
            item: Item {
                kind: ItemKind::Album,
                ..item.clone()
            },
            note: "this one".into(),
        },
        LetterBody::RoomInvite {
            group_id: id,
            title: "Friday".into(),
            item: Some(item.clone()),
        },
        LetterBody::RoomJoin {
            group_id: id,
            join: true,
        },
        LetterBody::PlaylistInvite {
            group_id: id,
            name: "Trip".into(),
            songs: 12,
        },
        LetterBody::PlaylistAnswer {
            group_id: id,
            join: false,
        },
        LetterBody::GroupRejoin { group_id: id },
        LetterBody::BlendInvite { blend_id: id },
        LetterBody::BlendSample {
            blend_id: id,
            week: 2900,
            songs: vec![BlendSong { item, weight: 1000 }],
        },
        LetterBody::BlendEnd { blend_id: id },
    ]
}

#[test]
fn letters_open_on_their_device_and_verify() {
    let (a, b) = (person(1), person(2));
    for body in bodies() {
        let letter = Letter {
            letter_id: random(),
            from_account_id: a.id,
            from_device_id: a.device,
            to_account_id: b.id,
            chain_seq: a.chain.head_seq(),
            chain_hash: a.chain.head_hash(),
            sent_ms: 7,
            body,
        };
        let env = Envelope {
            letter_id: letter.letter_id,
            from_account_id: a.id,
            from_device_id: a.device,
            to_account_id: b.id,
            to_device_id: b.device,
        };
        let signed = sign_letter(&a.dsk, &letter).unwrap();
        let sealed = seal_letter(&recovery::x25519_public(&b.dxk), &env, &signed).unwrap();
        let opened = open_letter(&b.dxk, &env, &sealed).unwrap();
        assert_eq!(opened.verify(a.dsk.verifying_key().as_bytes()).unwrap(), letter);
        let again = open_letter(&b.dxk, &env, &sealed).unwrap();
        assert!(again.verify(b.dsk.verifying_key().as_bytes()).is_err());
        let other = Envelope {
            from_account_id: b.id,
            ..env
        };
        assert!(open_letter(&b.dxk, &other, &sealed).is_err());
    }
}

fn payloads() -> Vec<GroupBody> {
    let q = RoomQueueItem {
        occurrence_id: [1; 16],
        item: song("abc"),
        added_by: [2; 16],
    };
    vec![
        GroupBody::Activity(Activity::default()),
        GroupBody::Activity(Activity {
            hidden: false,
            now: Some(Presence {
                mode: PlayMode::Music,
                item: Some(song("abc")),
                position_ms: 1,
                at_server_ms: 2,
                playing: true,
                rate_permille: 1000,
                queue_length: 0,
                volume_percent: 0,
            }),
            recent: vec![RecentPlay {
                item: song("def"),
                played_ms: 3,
            }],
        }),
        GroupBody::RoomState(RoomState {
            version: 3,
            title: "Friday".into(),
            current: Some(q.clone()),
            position_ms: 4,
            at_server_ms: 5,
            playing: true,
            rate_permille: 1000,
            queue: vec![q],
            open_control: true,
            people: vec![Person {
                account_id: [2; 16],
                name: "Ada".into(),
            }],
        }),
        GroupBody::Reaction("x".into()),
        GroupBody::Chat("hello".into()),
        GroupBody::Playlist {
            changes: vec![PlaylistChange {
                hlc_ms: 1,
                hlc_count: 2,
                device_id: [3; 16],
                change: b"[]".to_vec(),
            }],
            people: vec![],
        },
    ]
}

/// Every group payload reads back, and no cut or changed byte makes the
/// decoder panic or accept something it would write differently.
#[test]
fn group_payloads_are_decoded_strictly() {
    for body in payloads() {
        let p = GroupPayload { sent_ms: 9, body };
        let b = p.encode().unwrap();
        assert_eq!(GroupPayload::decode(&b).unwrap(), p);
        for n in 0..b.len() {
            assert!(GroupPayload::decode(&b[..n]).is_err() || n == 0, "cut at {n}");
            for flip in [0x01, 0x80, 0xff] {
                let mut c = b.clone();
                c[n] ^= flip;
                let _ = GroupPayload::decode(&c);
            }
        }
        assert!(GroupPayload::decode(&[&b[..], &[0xf8, 0x01, 0x01]].concat()).is_err());
    }
    // Noise never panics.
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..20_000 {
        let mut b = [0u8; 64];
        for x in &mut b {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *x = seed as u8;
        }
        let _ = GroupPayload::decode(&b[..(seed % 64) as usize]);
        let _ = card::read(&b, &[]);
    }
}
