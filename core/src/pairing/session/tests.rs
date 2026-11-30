//! The two devices run against each other: the vectors' pairing message by
//! message, every reject of the vectors, and the rules of "One attempt, one
//! guess".

use super::*;
use crate::pairing::AccountSecrets;
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../spec/vectors/v1/pairing.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn a16(v: &Value) -> [u8; 16] {
    hx(v).try_into().unwrap()
}

fn a32(v: &Value) -> [u8; 32] {
    hx(v).try_into().unwrap()
}

/// The vectors' pairing: its devices, chain and keys.
struct Fixture {
    v: Value,
    sid: [u8; 32],
    mb: [u8; 16],
    /// The `created_ms` of the link adding N, used as the time of every step.
    now: i64,
    genesis: Chain,
    joined: Chain,
}

fn fixture() -> Fixture {
    let v = vectors();
    let account_id = a16(&v["account_id"]);
    let links: Vec<_> = v["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| (hx(&l["signed_payload"]), hx(&l["signature"])))
        .collect();
    let joined = Chain::verify(&account_id, links.iter().map(|(p, s)| (&p[..], &s[..]))).unwrap();
    let genesis = Chain::genesis(&account_id, &links[0].0, &links[0].1).unwrap();
    Fixture {
        sid: a32(&v["server_id"]),
        mb: a16(&v["mailbox_id"]),
        now: joined.link(1).unwrap().created_ms,
        genesis,
        joined,
        v,
    }
}

impl Fixture {
    fn n_dsk(&self) -> SigningKey {
        sig::signing_key(&a32(&self.v["new_device"]["dsk_seed"]))
    }

    fn n_dxk(&self) -> StaticSecret {
        StaticSecret::from(a32(&self.v["new_device"]["dxk_private"]))
    }

    fn secrets(&self) -> AccountSecrets {
        AccountSecrets::decode(&hx(&self.v["account_secrets"])).unwrap()
    }

    fn start(&self) -> (NewDevice, ExistingDevice, Vec<u8>) {
        let n = &self.v["new_device"];
        let (nd, out) = NewDevice::start_with(
            &self.sid,
            &self.mb,
            &a16(&n["device_id"]),
            &a32(&n["dsk_public"]),
            &a32(&n["dxk_public"]),
            StaticSecret::from(a32(&self.v["e_n_private"])),
            a32(&self.v["offer_nonce"]),
            self.now,
        )
        .unwrap();
        let ed = ExistingDevice::start_with(
            &self.sid,
            &self.mb,
            self.genesis.clone(),
            self.secrets(),
            StaticSecret::from(a32(&self.v["e_e_private"])),
            self.now,
        )
        .unwrap();
        (nd, ed, posted(&out, 0))
    }

    fn step(&self, i: usize) -> Vec<u8> {
        hx(&self.v["steps"][i]["body"])
    }

    /// Runs the vectors' pairing to the end, delivering `swap` in place of
    /// the honest message of the step it names. Returns both devices and the
    /// first refusal.
    fn run(&self, swap: Option<(&str, Vec<u8>)>) -> (NewDevice, ExistingDevice, Result<()>) {
        let (mut n, mut e, first) = self.start();
        let r = self.drive(&mut n, &mut e, first, swap);
        (n, e, r)
    }

    fn drive(
        &self,
        n: &mut NewDevice,
        e: &mut ExistingDevice,
        first: Vec<u8>,
        swap: Option<(&str, Vec<u8>)>,
    ) -> Result<()> {
        let now = self.now;
        let pick = |name: &str, honest: Vec<u8>| match &swap {
            Some((s, b)) if *s == name => b.clone(),
            _ => honest,
        };
        let out = e.receive(&pick("commitment", first), now)?;
        let out = n.receive(&pick("key_share", posted(&out, 0)), now)?;
        let offer = posted(&out, 0);
        let Output::ShowDigits(on_n) = &out[1] else {
            panic!("no digits")
        };
        let on_n = on_n.clone();
        let out = e.receive(&pick("device_offer", offer), now)?;
        let Output::ShowDigits(on_e) = &out[0] else {
            panic!("no digits")
        };
        // The person compares the screens and declines when they differ.
        if *on_e != on_n {
            n.cancel();
            e.cancel();
            return Err(Error::Ended("the digits differ"));
        }
        let out = n.confirm(&self.n_dsk(), now)?;
        assert!(e.receive(&pick("device_binding", posted(&out, 0)), now)?.is_empty());
        let out = e.confirm(now)?;
        let Output::Append(link) = &out[0] else {
            panic!("no link")
        };
        assert_eq!(link.payload, self.joined.link(1).unwrap().payload);
        let out = e.appended(now)?;
        let out = n.receive(&pick("account_secrets", posted(&out, 0)), now)?;
        assert!(matches!(out[0], Output::FetchChain { .. }));
        let out = n.chain_fetched(&self.joined, &self.n_dxk(), &[], now)?;
        assert!(matches!(out[0], Output::Install(_)));
        let out = n.installed(now)?;
        let out = e.receive(&pick("finished", posted(&out, 0)), now)?;
        assert!(matches!(out[0], Output::Done));
        Ok(())
    }
}

fn posted(out: &[Output], i: usize) -> Vec<u8> {
    match &out[i] {
        Output::Post { body, .. } => body.clone(),
        other => panic!("not a post: {other:?}"),
    }
}

fn seq(out: &[Output], i: usize) -> u32 {
    match &out[i] {
        Output::Post { seq, .. } => *seq,
        other => panic!("not a post: {other:?}"),
    }
}

#[test]
fn the_vectors_pairing_message_by_message() {
    let f = fixture();
    let now = f.now;
    let (mut n, mut e, first) = f.start();
    assert_eq!(first, f.step(0));

    let out = e.receive(&first, now).unwrap();
    assert_eq!((seq(&out, 0), posted(&out, 0)), (1, f.step(1)));
    let out = n.receive(&f.step(1), now).unwrap();
    assert_eq!((seq(&out, 0), posted(&out, 0)), (2, f.step(2)));
    let out = e.receive(&f.step(2), now).unwrap();
    assert!(matches!(&out[0], Output::ShowDigits(d) if *d == f.v["digits"]));

    let out = n.confirm(&f.n_dsk(), now).unwrap();
    assert_eq!((seq(&out, 0), posted(&out, 0)), (3, f.step(3)));
    assert!(e.receive(&f.step(3), now).unwrap().is_empty(), "E waits for the person");
    let out = e.confirm(now).unwrap();
    let Output::Append(link) = &out[0] else {
        panic!("no link")
    };
    let want = f.joined.link(1).unwrap();
    assert_eq!((&link.payload, &link.signature), (&want.payload, &want.signature));

    // Sealing is randomized: the step carries the vectors' link hash, and N
    // opens it to the vectors' secrets.
    let out = e.appended(now).unwrap();
    assert_eq!(e.unconfirmed_device(), Some(a16(&f.v["new_device"]["device_id"])));
    let Step::AccountSecrets { link_hash, .. } = Step::decode(&posted(&out, 0)).unwrap() else {
        panic!("not step 5")
    };
    assert_eq!(link_hash, want.hash);
    let out = n.receive(&posted(&out, 0), now).unwrap();
    assert!(matches!(out[0], Output::FetchChain { account_id } if account_id == a16(&f.v["account_id"])));
    let out = n.chain_fetched(&f.joined, &f.n_dxk(), &[], now).unwrap();
    let Output::Install(s) = &out[0] else {
        panic!("no install")
    };
    assert_eq!(s.encode().as_slice(), hx(&f.v["account_secrets"]));

    let out = n.installed(now).unwrap();
    assert_eq!((seq(&out, 0), posted(&out, 0)), (4, f.step(5)));
    assert_eq!(posted(&[n.finished_post(now).unwrap()], 0), f.step(5));
    let out = e.receive(&f.step(5), now).unwrap();
    assert!(matches!(out[0], Output::Done));
    assert!(e.is_done() && e.unconfirmed_device().is_none());
}

#[test]
fn every_reject_ends_the_attempt() {
    let f = fixture();
    let (_, _, honest) = f.run(None);
    honest.unwrap();
    for rj in f.v["rejects"].as_array().unwrap() {
        let name = rj["name"].as_str().unwrap();
        let (n, e, r) = f.run(Some((rj["step"].as_str().unwrap(), hx(&rj["body"]))));
        assert!(r.is_err(), "{name} accepted");
        let to_e = rj["step"] != "account_secrets";
        assert!(
            if to_e { e.is_ended(f.now) } else { n.is_ended(f.now) },
            "{name}: the attempt goes on"
        );
        // A refused binding never reaches the chain.
        if rj["step"] == "device_binding" {
            assert!(e.unconfirmed_device().is_none(), "{name}");
        }
    }
}

#[test]
fn a_repeat_or_a_step_out_of_order_ends_it() {
    let f = fixture();
    let (_, mut e, first) = f.start();
    e.receive(&first, f.now).unwrap();
    assert_eq!(e.receive(&first, f.now).unwrap_err(), OUT_OF_ORDER);
    assert!(e.is_ended(f.now));
    assert!(matches!(e.receive(&f.step(2), f.now), Err(Error::Ended(_))));

    let (mut n, _, _) = f.start();
    assert_eq!(n.receive(&f.step(4), f.now).unwrap_err(), OUT_OF_ORDER);
    assert!(n.is_ended(f.now));

    // A person's action out of order ends it too.
    let (mut n, _, _) = f.start();
    assert_eq!(n.confirm(&f.n_dsk(), f.now).unwrap_err(), OUT_OF_ORDER);
    let (_, mut e, _) = f.start();
    assert_eq!(e.confirm(f.now).unwrap_err(), OUT_OF_ORDER);

    // E confirming twice.
    let (mut n, mut e, first) = f.start();
    let out = e.receive(&first, f.now).unwrap();
    let out = n.receive(&posted(&out, 0), f.now).unwrap();
    e.receive(&posted(&out, 0), f.now).unwrap();
    e.confirm(f.now).unwrap();
    assert_eq!(e.confirm(f.now).unwrap_err(), OUT_OF_ORDER);
}

#[test]
fn the_attempt_expires_by_its_own_clock() {
    let f = fixture();
    let (mut n, mut e, first) = f.start();
    let late = f.now + ATTEMPT_MS;
    assert!(!n.is_ended(late - 1) && n.is_ended(late));
    assert_eq!(n.deadline_ms(), late);
    assert_eq!(
        e.receive(&first, late).unwrap_err(),
        Error::Ended("the attempt has expired")
    );
    // Ended for good, even with the clock turned back.
    assert_eq!(
        e.receive(&first, f.now).unwrap_err(),
        Error::Ended("the attempt has ended")
    );
    assert!(n.receive(&f.step(1), late).is_err());
}

#[test]
fn a_device_appended_but_never_confirmed() {
    let f = fixture();
    let (mut n, mut e, first) = f.start();
    let out = e.receive(&first, f.now).unwrap();
    let out = n.receive(&posted(&out, 0), f.now).unwrap();
    e.receive(&posted(&out, 0), f.now).unwrap();
    e.confirm(f.now).unwrap();
    let out = n.confirm(&f.n_dsk(), f.now).unwrap();
    assert!(matches!(
        e.receive(&posted(&out, 0), f.now).unwrap()[0],
        Output::Append(_)
    ));
    e.appended(f.now).unwrap();
    // No step 6 before the deadline: N stays added but unconfirmed.
    assert!(e.receive(&f.step(5), f.now + ATTEMPT_MS).is_err());
    assert!(e.is_ended(f.now) && !e.is_done());
    assert_eq!(e.unconfirmed_device(), Some(a16(&f.v["new_device"]["device_id"])));
}

#[test]
fn a_refused_append_ends_it_with_nothing_added() {
    let f = fixture();
    let (mut n, mut e, first) = f.start();
    let out = e.receive(&first, f.now).unwrap();
    let out = n.receive(&posted(&out, 0), f.now).unwrap();
    e.receive(&posted(&out, 0), f.now).unwrap();
    let out = n.confirm(&f.n_dsk(), f.now).unwrap();
    e.receive(&posted(&out, 0), f.now).unwrap();
    e.confirm(f.now).unwrap();
    e.append_refused();
    assert!(e.is_ended(f.now) && e.unconfirmed_device().is_none());
    assert!(e.appended(f.now).is_err());
}

/// N's state after its confirmation, for crafting messages only a holder
/// of `K` could make.
fn n_after_confirm(f: &Fixture) -> (NewDevice, ExistingDevice) {
    let (mut n, mut e, first) = f.start();
    let out = e.receive(&first, f.now).unwrap();
    let out = n.receive(&posted(&out, 0), f.now).unwrap();
    e.receive(&posted(&out, 0), f.now).unwrap();
    n.confirm(&f.n_dsk(), f.now).unwrap();
    (n, e)
}

#[test]
fn e_refuses_an_entry_other_than_the_offer() {
    let f = fixture();
    let (n, mut e) = n_after_confirm(&f);
    let Some(NState::AwaitSecrets { agreed, .. }) = &n.state else {
        panic!("not waiting for secrets")
    };
    // N's own keys under a valid tag, but with a label: more than the
    // digits fixed.
    let labelled = Entry::new(
        &agreed.a.account_id,
        &agreed.a.aik_public,
        &n.offer.device_id,
        &f.n_dsk(),
        &n.offer.dxk_public,
        b"label",
    )
    .unwrap();
    let tag = binding_tag(
        &agreed.k,
        &n.mb,
        &n.h_n,
        &agreed.h_a,
        &labelled.device_keys,
        &labelled.device_signature,
    );
    let body = Step::DeviceBinding {
        keys: labelled.device_keys.clone(),
        signature: labelled.device_signature.to_vec(),
        tag,
    }
    .encode();
    assert_eq!(
        e.receive(&body, f.now).unwrap_err(),
        Error::Conflict("the entry is not the offer's keys")
    );
    assert!(e.is_ended(f.now));
}

#[test]
fn n_refuses_secrets_of_another_aik() {
    let f = fixture();
    let (mut n, _) = n_after_confirm(&f);
    let Some(NState::AwaitSecrets { agreed, .. }) = &n.state else {
        panic!("not waiting for secrets")
    };
    let mut other = f.secrets();
    other.aik_seed = Zeroizing::new([7; 32]);
    let link_hash = f.joined.link(1).unwrap().hash;
    let sealed = seal_secrets(&XPublic::from(n.offer.e_n), &n.mb, &n.h_n, &other.encode()).unwrap();
    let tag = confirm(&agreed.k, &n.mb, &n.h_n, &agreed.h_a, &link_hash, &sealed);
    let body = Step::AccountSecrets {
        link_hash,
        sealed,
        confirm: tag,
    }
    .encode();
    assert_eq!(
        n.receive(&body, f.now).unwrap_err(),
        Error::Conflict("secrets of another aik")
    );
    assert!(n.is_ended(f.now));
}

/// N with the secrets staged, waiting for the chain.
fn n_awaiting_chain(f: &Fixture) -> NewDevice {
    let (mut n, mut e, first) = f.start();
    let out = e.receive(&first, f.now).unwrap();
    let out = n.receive(&posted(&out, 0), f.now).unwrap();
    e.receive(&posted(&out, 0), f.now).unwrap();
    let out = n.confirm(&f.n_dsk(), f.now).unwrap();
    e.receive(&posted(&out, 0), f.now).unwrap();
    e.confirm(f.now).unwrap();
    let out = e.appended(f.now).unwrap();
    n.receive(&posted(&out, 0), f.now).unwrap();
    n
}

#[test]
fn n_installs_only_on_the_chain_it_confirmed() {
    let f = fixture();
    // Without the link adding N.
    let mut n = n_awaiting_chain(&f);
    assert!(n.chain_fetched(&f.genesis, &f.n_dxk(), &[], f.now).is_err());
    assert!(n.is_ended(f.now));

    // With a later link that moved the epoch, N takes the new ARK from its
    // key update, and installs the secrets of the chain's epoch.
    let aik = sig::signing_key(&a32(&f.v["aik_seed"]));
    let mut moved = f.joined.clone();
    let l = moved.write_rotate_epoch(&aik, f.now).unwrap();
    let ark: [u8; 32] = random();
    let sealed = crate::keys::seal_updates(&moved, &l, &ark, &aik).unwrap();
    moved.append(&l.payload, &l.signature).unwrap();
    let n_id = a16(&f.v["new_device"]["device_id"]);
    let mine = vec![(2, sealed.iter().find(|s| s.device_id == n_id).unwrap().sealed.clone())];
    let mut n = n_awaiting_chain(&f);
    let out = n.chain_fetched(&moved, &f.n_dxk(), &mine, f.now).unwrap();
    let Output::Install(s) = &out[0] else {
        panic!("no install")
    };
    assert_eq!((s.newest_epoch(), *s.epochs[1]), (1, ark));

    // Without its update, or with another device's, N starts again.
    let mut n = n_awaiting_chain(&f);
    assert_eq!(
        n.chain_fetched(&moved, &f.n_dxk(), &[], f.now).unwrap_err(),
        Error::Conflict("a key update of the account is missing")
    );
    assert!(n.is_ended(f.now));
    let theirs = vec![(2, sealed.iter().find(|s| s.device_id != n_id).unwrap().sealed.clone())];
    let mut n = n_awaiting_chain(&f);
    assert!(matches!(
        n.chain_fetched(&moved, &f.n_dxk(), &theirs, f.now),
        Err(Error::Refused { step: 1, .. })
    ));
    // Nor does N take a DXK that is not its own.
    let mut n = n_awaiting_chain(&f);
    assert!(
        n.chain_fetched(&f.joined, &StaticSecret::from([5; 32]), &[], f.now)
            .is_err()
    );

    // A later link that changes neither is fine.
    let mut n = n_awaiting_chain(&f);
    let mut renamed = f.joined.clone();
    let l = renamed
        .write_rename_device(&aik, &a16(&f.v["new_device"]["device_id"]), b"sealed", f.now)
        .unwrap();
    renamed.append(&l.payload, &l.signature).unwrap();
    assert!(matches!(
        n.chain_fetched(&renamed, &f.n_dxk(), &[], f.now).unwrap()[0],
        Output::Install(_)
    ));
}

#[test]
fn n_signs_only_with_the_dsk_it_offered() {
    let f = fixture();
    let (mut n, mut e, first) = f.start();
    let out = e.receive(&first, f.now).unwrap();
    n.receive(&posted(&out, 0), f.now).unwrap();
    assert!(matches!(
        n.confirm(&sig::generate_signing_key(), f.now),
        Err(Error::BadKey(_))
    ));
    assert!(n.is_ended(f.now));
}

#[test]
fn e_starts_only_with_secrets_of_its_head() {
    let f = fixture();
    let mut s = f.secrets();
    s.epochs.push(Zeroizing::new([1; 32]));
    assert!(ExistingDevice::start(&f.sid, &f.mb, f.genesis.clone(), s, f.now).is_err());
    let mut s = f.secrets();
    s.account_id[0] ^= 1;
    assert!(ExistingDevice::start(&f.sid, &f.mb, f.genesis.clone(), s, f.now).is_err());
}

#[test]
fn cancelling_ends_it() {
    let f = fixture();
    let (mut n, mut e, first) = f.start();
    n.cancel();
    e.cancel();
    assert!(n.is_ended(f.now) && e.is_ended(f.now));
    assert!(e.receive(&first, f.now).is_err());
    assert!(n.finished_post(f.now).is_none());
}

#[test]
fn fresh_devices_pair_with_fresh_keys() {
    // Everything random, as real attempts are, and E confirming before N's
    // step 4 arrives.
    let now = 1_800_000_000_000;
    let account_id: [u8; 16] = random();
    let aik = sig::generate_signing_key();
    let phone = sig::generate_signing_key();
    let phone_dxk = XPublic::from(&StaticSecret::from(random::<32>())).to_bytes();
    let first = Entry::new(
        &account_id,
        aik.verifying_key().as_bytes(),
        &random(),
        &phone,
        &phone_dxk,
        b"",
    )
    .unwrap();
    let g = Chain::write_genesis(&account_id, &aik, &first, now).unwrap();
    let mut chain = Chain::genesis(&account_id, &g.payload, &g.signature).unwrap();
    let s = AccountSecrets {
        account_id,
        aik_seed: Zeroizing::new(aik.to_bytes()),
        axk_private: Zeroizing::new(random()),
        epochs: vec![Zeroizing::new(random())],
        rxk_public: XPublic::from(&StaticSecret::from([3u8; 32])).to_bytes(),
        rsk_public: sig::signing_key(&[4u8; 32]).verifying_key().to_bytes(),
    };
    let sent = s.encode();
    let (sid, mb): ([u8; 32], [u8; 16]) = (random(), random());

    let n_dsk = sig::generate_signing_key();
    let n_id: [u8; 16] = random();
    let n_dxk_private = StaticSecret::from(random::<32>());
    let n_dxk = XPublic::from(&n_dxk_private).to_bytes();
    let (mut n, out) = NewDevice::start(&sid, &mb, &n_id, n_dsk.verifying_key().as_bytes(), &n_dxk, now).unwrap();
    let mut e = ExistingDevice::start(&sid, &mb, chain.clone(), s, now).unwrap();

    let out = e.receive(&posted(&out, 0), now).unwrap();
    let out = n.receive(&posted(&out, 0), now).unwrap();
    let Output::ShowDigits(on_n) = &out[1] else { panic!() };
    let on_e = e.receive(&posted(&out, 0), now).unwrap();
    assert!(matches!(&on_e[0], Output::ShowDigits(d) if d == on_n));
    assert!(e.confirm(now).unwrap().is_empty(), "E waits for step 4");
    let out = n.confirm(&n_dsk, now).unwrap();
    let out = e.receive(&posted(&out, 0), now).unwrap();
    let Output::Append(link) = &out[0] else { panic!() };
    chain.append(&link.payload, &link.signature).unwrap();
    let out = e.appended(now).unwrap();
    n.receive(&posted(&out, 0), now).unwrap();
    let out = n.chain_fetched(&chain, &n_dxk_private, &[], now).unwrap();
    let Output::Install(got) = &out[0] else { panic!() };
    assert_eq!(got.encode(), sent);
    let out = n.installed(now).unwrap();
    assert!(matches!(e.receive(&posted(&out, 0), now).unwrap()[0], Output::Done));
    assert_eq!(
        chain.device(&n_id).unwrap().device.dsk,
        n_dsk.verifying_key().to_bytes()
    );
}

#[test]
fn mutated_messages_never_panic() {
    // xorshift64*, seeded so a failure reproduces.
    let mut r = 0x7061_6972_u64;
    let mut next = move || {
        r ^= r >> 12;
        r ^= r << 25;
        r ^= r >> 27;
        r.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };
    let f = fixture();
    for round in 0..600 {
        // Which message to break: 0..=5, delivered where the honest one would
        // have been.
        let i = round % 6;
        let name = [
            "commitment",
            "key_share",
            "device_offer",
            "device_binding",
            "account_secrets",
            "finished",
        ][i];
        let mut b = f.step(i);
        for _ in 0..1 + next() % 3 {
            let at = (next() as usize) % (b.len() + 1);
            match next() % 3 {
                0 if at < b.len() => b[at] ^= 1 << (next() % 8),
                1 => b.insert(at, next() as u8),
                _ => b.truncate(at),
            }
        }
        let (n, e, _) = f.run(Some((name, b)));
        // Whatever happened, both devices still answer.
        let _ = (n.is_ended(f.now), e.is_ended(f.now), e.unconfirmed_device());
    }
}
