//! Every value in spec/vectors/v1/ that this crate computes, checked byte for
//! byte, and every reject refused where the spec says.

use std::path::PathBuf;

use koda_core::chain::{Body, Chain};
use koda_core::data::{self, ChainView, Delivered, Feeds, Keys, OpPayload, Received, SnapshotPayload};
use koda_core::friends::blend::{Whose, blend};
use koda_core::friends::card;
use koda_core::friends::seal::{Envelope, open_hello, open_letter, sign_letter};
use koda_core::friends::social::BlendSong;
use koda_core::live::{self, Item, ItemKind, Receiver, SelfPayload};
use koda_core::pairing::{self, Step};
use koda_core::{Error, auth, sig};
use serde_json::Value;
use x25519_dalek::{PublicKey as XPublic, StaticSecret};

fn vectors(name: &str) -> Value {
    let p: PathBuf = [env!("CARGO_MANIFEST_DIR"), "..", "spec", "vectors", "v1", name]
        .iter()
        .collect();
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))).unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))).unwrap()
}

fn a16(v: &Value) -> [u8; 16] {
    hx(v).try_into().unwrap()
}

fn a32(v: &Value) -> [u8; 32] {
    hx(v).try_into().unwrap()
}

#[test]
fn auth_signatures() {
    let v = vectors("auth_session.json");
    let sid = auth::server_id(v["origin"].as_str().unwrap());
    assert_eq!(sid, a32(&v["server_id"]));

    let dsk = sig::signing_key(&a32(&v["dsk_seed"]));
    assert_eq!(dsk.verifying_key().as_bytes(), &a32(&v["dsk_public"]));
    let msg = auth::session_message(&sid, &a16(&v["account_id"]), &a16(&v["device_id"]), &a32(&v["nonce"]));
    let mut full = sig::contexts::AUTH_SESSION.as_bytes().to_vec();
    full.push(0);
    full.extend_from_slice(&msg);
    assert_eq!(full, hx(&v["signed_message"]));
    assert_eq!(
        sig::sign(&dsk, sig::contexts::AUTH_SESSION, &msg).to_vec(),
        hx(&v["signature"])
    );
    let vk = sig::ed25519_public(&a32(&v["dsk_public"])).unwrap();
    sig::verify(&vk, sig::contexts::AUTH_SESSION, &msg, &hx(&v["signature"])).unwrap();

    let check = |name: &str, context: &str, msg: Vec<u8>| {
        let c = &v[name];
        assert_eq!(c["context"].as_str().unwrap(), context, "{name}");
        let k = sig::signing_key(&a32(&c["signer_seed"]));
        assert_eq!(k.verifying_key().as_bytes(), &a32(&c["signer_public"]), "{name}");
        let mut full = context.as_bytes().to_vec();
        full.push(0);
        full.extend_from_slice(&msg);
        assert_eq!(full, hx(&c["signed_message"]), "{name}");
        assert_eq!(sig::sign(&k, context, &msg).to_vec(), hx(&c["signature"]), "{name}");
    };
    let f = &v["recovery"]["fields"];
    check(
        "recovery",
        sig::contexts::RECOVERY_SESSION,
        auth::recovery_message(
            &a32(&f["server_id"]),
            &a32(&f["recovery_public_key"]),
            &a32(&f["nonce"]),
        ),
    );
    let f = &v["replace_recovery_key"]["fields"];
    check(
        "replace_recovery_key",
        sig::contexts::RECOVERY_REPLACE,
        auth::replace_message(
            &a32(&f["server_id"]),
            &a16(&f["account_id"]),
            &a32(&f["current_recovery_public_key"]),
            &a32(&f["recovery_public_key"]),
            &hx(&f["wrapped_recovery_bundle"]),
        ),
    );
    let f = &v["delete_account"]["fields"];
    check(
        "delete_account",
        sig::contexts::ACCOUNT_DELETE,
        auth::delete_message(
            &a32(&f["server_id"]),
            &a16(&f["account_id"]),
            &a16(&f["device_id"]),
            &a32(&f["nonce"]),
        ),
    );

    let r = &v["registration"];
    let msg = auth::registration_message(
        &sid,
        &a32(&r["genesis_link_hash"]),
        &a32(&r["recovery_public_key"]),
        &hx(&r["wrapped_recovery_bundle"]),
    );
    let k = sig::signing_key(&a32(&r["aik_seed"]));
    assert_eq!(
        sig::sign(&k, sig::contexts::REGISTRATION, &msg).to_vec(),
        hx(&r["signature"])
    );
}

#[test]
fn chain_link_keys_and_signatures() {
    let v = vectors("chain_links.json");
    for d in v["devices"].as_array().unwrap() {
        let k = sig::signing_key(&a32(&d["dsk_seed"]));
        assert_eq!(k.verifying_key().as_bytes(), &a32(&d["dsk_public"]));
        sig::ed25519_public(&a32(&d["dsk_public"])).unwrap();
        let x = StaticSecret::from(a32(&d["dxk_private"]));
        assert_eq!(XPublic::from(&x).as_bytes(), &a32(&d["dxk_public"]));
        sig::x25519_public(&a32(&d["dxk_public"])).unwrap();
    }
    // Every valid link verifies under the AIK in force at its seq.
    let aiks = v["aiks"].as_array().unwrap();
    for l in v["valid"].as_array().unwrap() {
        let seq = l["seq"].as_u64().unwrap();
        let aik = aiks
            .iter()
            .rev()
            .find(|a| a["from_seq"].as_u64().unwrap() <= seq)
            .unwrap();
        let vk = sig::ed25519_public(&a32(&aik["public"])).unwrap();
        sig::verify(
            &vk,
            sig::contexts::CHAIN_LINK,
            &hx(&l["signed_payload"]),
            &hx(&l["signature"]),
        )
        .unwrap_or_else(|e| panic!("{}: {e}", l["name"]));
    }
}

/// The account of pairing.json, which data.json is written on: its keys,
/// and its chain, verified from genesis.
struct Account {
    account_id: [u8; 16],
    ark: [u8; 32],
    chain: Chain,
    existing: [u8; 16],
    new: [u8; 16],
}

impl Keys for Account {
    fn account_id(&self) -> &[u8; 16] {
        &self.account_id
    }
    fn ark(&self, epoch: u64) -> Option<&[u8; 32]> {
        (epoch == 0).then_some(&self.ark)
    }
}

fn account() -> (Account, Value, Value) {
    let p = vectors("pairing.json");
    let d = vectors("data.json");
    let account_id = a16(&d["account_id"]);
    let links: Vec<(Vec<u8>, Vec<u8>)> = p["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| (hx(&l["signed_payload"]), hx(&l["signature"])))
        .collect();
    let chain = Chain::verify(&account_id, links.iter().map(|(a, b)| (a.as_slice(), b.as_slice()))).unwrap();
    let acct = Account {
        account_id,
        ark: a32(&d["ark"]),
        chain,
        existing: a16(&p["existing_device"]["device_id"]),
        new: a16(&p["new_device"]["device_id"]),
    };
    (acct, p, d)
}

fn seeds(p: &Value, name: &str) -> ed25519_dalek::SigningKey {
    sig::signing_key(&a32(&p[name]["dsk_seed"]))
}

#[test]
fn data_ops_and_snapshot() {
    let (acct, p, v) = account();
    let coll = v["collection"].as_str().unwrap();
    let ck = data::collection_key(&acct.ark, &acct.account_id, 0, coll);
    assert_eq!(ck.to_vec(), hx(&v["collection_key"]));

    let mut feeds = Feeds::new();
    for o in v["ops"].as_array().unwrap() {
        let writer = if o["writer"] == "new" {
            "new_device"
        } else {
            "existing_device"
        };
        let device_id = a16(&o["device_id"]);
        // Writing: the payload decodes and re-encodes to the same bytes, and
        // sealing it with the vector's nonce gives the vector's ciphertext.
        let payload = OpPayload::decode(&hx(&o["payload"])).unwrap();
        assert_eq!(payload.encode(), hx(&o["payload"]));
        assert_eq!(data::op_hash(&hx(&o["payload"])).to_vec(), hx(&o["op_hash"]));
        let nonce: [u8; 24] = hx(&o["nonce"]).try_into().unwrap();
        let ct = data::seal_op(&seeds(&p, writer), &ck, &payload, &nonce).unwrap();
        assert_eq!(ct, hx(&o["ciphertext"]));
        assert_eq!(
            data::op_aad(&acct.account_id, &device_id, coll, payload.seq, 0),
            hx(&o["aad"])
        );
        // Receiving.
        let d = Delivered {
            device_id: &device_id,
            collection: coll,
            seq: o["seq"].as_u64().unwrap(),
            epoch: 0,
        };
        match data::receive_op(&acct, &acct.chain, &mut feeds, &d, &ct).unwrap() {
            Received::Applied { op, op_hash } => {
                assert_eq!(*op, payload);
                assert_eq!(op_hash.to_vec(), hx(&o["op_hash"]));
            }
            Received::Waiting => panic!("op waiting"),
        }
    }

    let s = &v["snapshot"];
    let device_id = a16(&s["device_id"]);
    let payload = SnapshotPayload::decode(&hx(&s["payload"])).unwrap();
    assert_eq!(payload.encode(), hx(&s["payload"]));
    let body = hx(&s["body"]);
    let ct = data::seal_snapshot(&seeds(&p, "new_device"), &ck, &payload, &body, &a32(&s["salt"])).unwrap();
    assert_eq!(ct, hx(&s["ciphertext"]));
    let heads: Vec<([u8; 16], u64)> = payload.heads.iter().map(|h| (h.device_id, h.seq)).collect();
    let d = Delivered {
        device_id: &device_id,
        collection: coll,
        seq: 0,
        epoch: 0,
    };
    let r = data::receive_snapshot(&acct, &acct.chain, &d, &heads, &ct).unwrap();
    assert_eq!(r.body.as_slice(), body.as_slice());
    assert_eq!(r.snapshot, payload);

    // A device restored from the snapshot continues the feeds from its heads.
    let mut restored = Feeds::new();
    restored.restore(coll, &r.snapshot.heads);
    assert_eq!(restored.last(&acct.new, coll), feeds.last(&acct.new, coll));
    assert_eq!(restored.last(&acct.existing, coll), feeds.last(&acct.existing, coll));
}

#[test]
fn data_rejects() {
    let (acct, _, v) = account();
    let coll = v["collection"].as_str().unwrap();
    let snap_ct = hx(&v["snapshot"]["ciphertext"]);
    let payload = SnapshotPayload::decode(&hx(&v["snapshot"]["payload"])).unwrap();
    let heads: Vec<([u8; 16], u64)> = payload.heads.iter().map(|h| (h.device_id, h.seq)).collect();
    let ops = v["ops"].as_array().unwrap();
    for rj in v["rejects"].as_array().unwrap() {
        let name = rj["name"].as_str().unwrap();
        let device_id = a16(&rj["device_id"]);
        let seq = rj["seq"].as_u64().unwrap_or(0);
        let epoch = rj["epoch"].as_u64().unwrap();
        let d = Delivered {
            device_id: &device_id,
            collection: coll,
            seq,
            epoch,
        };
        let got = if rj["kind"] == "op" {
            let mut feeds = Feeds::new();
            for o in ops {
                if o["device_id"] == rj["device_id"] && o["seq"].as_u64().unwrap() < seq {
                    let od = Delivered {
                        device_id: &device_id,
                        collection: coll,
                        seq: o["seq"].as_u64().unwrap(),
                        epoch: 0,
                    };
                    data::receive_op(&acct, &acct.chain, &mut feeds, &od, &hx(&o["ciphertext"])).unwrap();
                }
            }
            data::receive_op(&acct, &acct.chain, &mut feeds, &d, &hx(&rj["ciphertext"])).map(|_| ())
        } else {
            let mut ct = Vec::new();
            for r in rj["ranges"].as_array().unwrap() {
                let (a, b) = (r[0].as_u64().unwrap() as usize, r[1].as_u64().unwrap() as usize);
                ct.extend_from_slice(&snap_ct[a..b]);
            }
            data::receive_snapshot(&acct, &acct.chain, &d, &heads, &ct).map(|_| ())
        };
        let want = rj["step"].as_u64().unwrap() as u8;
        match got {
            Err(Error::Refused { step, .. }) if step == want => {}
            other => panic!("{name}: got {other:?}, want a refusal at step {want}"),
        }
    }
}

#[test]
fn pairing_exchange() {
    let v = vectors("pairing.json");
    let sid = auth::server_id(v["origin"].as_str().unwrap());
    assert_eq!(sid, a32(&v["server_id"]));
    let mb = a16(&v["mailbox_id"]);
    let offer = hx(&v["device_offer"]);
    let statement = hx(&v["account_statement"]);
    let h_n = pairing::hash(&offer);
    let h_a = pairing::hash(&statement);
    assert_eq!(h_n, a32(&v["device_offer_hash"]));
    assert_eq!(h_a, a32(&v["account_statement_hash"]));
    let c = pairing::commitment(&offer);
    assert_eq!(c, a32(&v["commitment"]));

    let o = pairing::DeviceOffer::decode(&offer).unwrap();
    assert_eq!(o.e_n, a32(&v["e_n_public"]));
    assert_eq!(o.nonce, a32(&v["offer_nonce"]));
    let a = pairing::AccountStatement::decode(&statement).unwrap();
    assert_eq!(a.aik_public, a32(&v["aik_public"]));

    let e_n = StaticSecret::from(a32(&v["e_n_private"]));
    let e_e = StaticSecret::from(a32(&v["e_e_private"]));
    assert_eq!(XPublic::from(&e_e).as_bytes(), &a32(&v["e_e_public"]));
    let t = pairing::transcript(&sid, &mb, &c, &a32(&v["e_e_public"]), &h_a, &h_n);
    assert_eq!(t, a32(&v["transcript_hash"]));
    assert_eq!(pairing::digits(&t), v["digits"].as_str().unwrap());
    // Both sides reach the same shared secret and key.
    let s_n = pairing::shared_secret(&e_n, &XPublic::from(&e_e)).unwrap();
    let s_e = pairing::shared_secret(&e_e, &XPublic::from(&e_n)).unwrap();
    assert_eq!(*s_n, *s_e);
    assert_eq!(s_n.to_vec(), hx(&v["x25519_shared"]));
    let k = pairing::pairing_key(&s_n, &t);
    assert_eq!(k.to_vec(), hx(&v["pairing_key"]));

    let keys = hx(&v["device_keys"]);
    let dsig = hx(&v["device_signature"]);
    let tag = pairing::binding_tag(&k, &mb, &h_n, &h_a, &keys, &dsig);
    assert_eq!(tag, a32(&v["binding_tag"]));

    let chain = v["chain"].as_array().unwrap();
    let link_hash = a32(&chain[1]["link_hash"]);
    let sealed = hx(&v["sealed_secrets"]);
    assert_eq!(
        pairing::confirm(&k, &mb, &h_n, &h_a, &link_hash, &sealed),
        a32(&v["confirm"])
    );
    assert_eq!(
        pairing::finished_tag(&k, &mb, &h_n, &link_hash),
        a32(&v["finished_tag"])
    );
    assert_eq!(
        pairing::open_secrets(&e_n, &mb, &h_n, &sealed).unwrap().as_slice(),
        hx(&v["account_secrets"]).as_slice()
    );
    // Our own sealing opens with our own opener, and only for this mailbox.
    let mine = pairing::seal_secrets(&XPublic::from(&e_n), &mb, &h_n, b"secrets").unwrap();
    assert_eq!(
        pairing::open_secrets(&e_n, &mb, &h_n, &mine).unwrap().as_slice(),
        b"secrets"
    );
    let mut other = mb;
    other[0] ^= 1;
    assert!(pairing::open_secrets(&e_n, &other, &h_n, &mine).is_err());

    // Every step decodes, in order, to the values above.
    let steps = v["steps"].as_array().unwrap();
    let decoded: Vec<Step> = steps.iter().map(|s| Step::decode(&hx(&s["body"])).unwrap()).collect();
    assert_eq!(decoded[0], Step::Commitment { commitment: c });
    assert_eq!(
        decoded[1],
        Step::KeyShare {
            e_e: a32(&v["e_e_public"]),
            statement: statement.clone()
        }
    );
    assert_eq!(decoded[2], Step::DeviceOffer { offer: offer.clone() });
    assert_eq!(
        decoded[3],
        Step::DeviceBinding {
            keys: keys.clone(),
            signature: dsig.clone(),
            tag
        }
    );
    assert_eq!(
        decoded[4],
        Step::AccountSecrets {
            link_hash,
            sealed: sealed.clone(),
            confirm: a32(&v["confirm"])
        }
    );
    assert_eq!(
        decoded[5],
        Step::Finished {
            tag: a32(&v["finished_tag"])
        }
    );

    // N's binding signature verifies under the statement's account and AIK.
    let n_dsk = sig::ed25519_public(&o.dsk_public).unwrap();
    let mut bound = a.account_id.to_vec();
    bound.extend_from_slice(&a.aik_public);
    bound.extend_from_slice(&keys);
    sig::verify(&n_dsk, sig::contexts::DEVICE_BINDING, &bound, &dsig).unwrap();

    // E's statement comes from its verified chain at genesis, and N's step 5
    // checks pass on the chain with the link adding it, and fail on others.
    let account_id = a16(&v["account_id"]);
    let link_of = |i: usize| (hx(&chain[i]["signed_payload"]), hx(&chain[i]["signature"]));
    let (gp, gs) = link_of(0);
    let at_genesis = koda_core::chain::Chain::genesis(&account_id, &gp, &gs).unwrap();
    assert_eq!(pairing::AccountStatement::from_chain(&at_genesis).encode(), statement);
    let mut joined = at_genesis.clone();
    let (ap, asig) = link_of(1);
    joined.append(&ap, &asig).unwrap();
    pairing::check_joined(&joined, &a, &link_hash, &keys, &dsig, 0).unwrap();
    assert!(
        pairing::check_joined(&at_genesis, &a, &link_hash, &keys, &dsig, 0).is_err(),
        "no link adding N"
    );
    assert!(
        pairing::check_joined(&joined, &a, &[0u8; 32], &keys, &dsig, 0).is_err(),
        "other link hash"
    );
    assert!(
        pairing::check_joined(&joined, &a, &link_hash, &keys, &dsig, 1).is_err(),
        "other epoch"
    );
    let mut wrong_head = a.clone();
    wrong_head.head_hash[0] ^= 1;
    assert!(
        pairing::check_joined(&joined, &wrong_head, &link_hash, &keys, &dsig, 0).is_err(),
        "other head"
    );
    let mut wrong_aik = a.clone();
    wrong_aik.aik_public = a32(&v["existing_device"]["dsk_public"]);
    assert!(
        pairing::check_joined(&joined, &wrong_aik, &link_hash, &keys, &dsig, 0).is_err(),
        "other aik"
    );

    // Every reject is refused at its step.
    for rj in v["rejects"].as_array().unwrap() {
        let name = rj["name"].as_str().unwrap();
        let refused = match Step::decode(&hx(&rj["body"])) {
            Err(_) => true,
            Ok(Step::DeviceOffer { offer }) => pairing::check_commitment(&c, &offer).is_err(),
            Ok(Step::DeviceBinding { keys, signature, tag }) => {
                pairing::check_tag(&tag, &pairing::binding_tag(&k, &mb, &h_n, &h_a, &keys, &signature)).is_err()
            }
            Ok(Step::AccountSecrets {
                link_hash,
                sealed,
                confirm,
            }) => {
                pairing::check_tag(&confirm, &pairing::confirm(&k, &mb, &h_n, &h_a, &link_hash, &sealed)).is_err()
                    || pairing::open_secrets(&e_n, &mb, &h_n, &sealed).is_err()
            }
            Ok(Step::Finished { tag }) => {
                pairing::check_tag(&tag, &pairing::finished_tag(&k, &mb, &h_n, &link_hash)).is_err()
            }
            Ok(other) => panic!("{name}: unexpected step {other:?}"),
        };
        assert!(refused, "{name} accepted");
    }
}

fn error_class(e: &Error) -> &'static str {
    match e {
        Error::Malformed(_) | Error::BadKey(_) => "malformed",
        Error::BadSignature(_) => "bad_signature",
        Error::Conflict(_) => "chain_conflict",
        Error::LimitReached(_) => "limit_reached",
        _ => "other",
    }
}

#[test]
fn chain_valid_and_invalid() {
    let v = vectors("chain_links.json");
    let account_id = a16(&v["account_id"]);
    let valid = v["valid"].as_array().unwrap();
    let pair = |l: &Value| (hx(&l["signed_payload"]), hx(&l["signature"]));

    // The valid chain verifies link by link, with the same hashes.
    let (p, s) = pair(&valid[0]);
    let mut chain = Chain::genesis(&account_id, &p, &s).unwrap();
    for l in &valid[1..] {
        let (p, s) = pair(l);
        chain.append(&p, &s).unwrap_or_else(|e| panic!("{}: {e}", l["name"]));
    }
    for l in valid {
        let got = chain.link(l["seq"].as_u64().unwrap()).unwrap();
        assert_eq!(got.hash.to_vec(), hx(&l["link_hash"]), "{}", l["name"]);
    }

    // The state it builds: the AIK at every seq, the epochs, the devices.
    for a in v["aiks"].as_array().unwrap() {
        let from = a["from_seq"].as_u64().unwrap();
        assert_eq!(chain.aik_signing(from), Some(a32(&a["public"])));
        if from > 0 {
            assert_eq!(
                chain.aik_after(from - 1),
                Some(a32(&a["public"])),
                "aik after the removal"
            );
            assert_ne!(
                chain.aik_signing(from - 1),
                Some(a32(&a["public"])),
                "the removal itself is signed by the old aik"
            );
        }
    }
    assert_eq!(
        chain.aik(),
        a32(&v["aiks"].as_array().unwrap().last().unwrap()["public"])
    );
    let removal = valid.iter().find(|l| l["kind"] == "remove_device").unwrap();
    let r = removal["seq"].as_u64().unwrap();
    assert_eq!(chain.epoch_at(r - 1), Some(0));
    assert_eq!(chain.epoch_at(r), Some(1));
    assert_eq!(chain.epoch(), 2);
    let Body::RemoveDevice { device_id, .. } = &chain.link(r).unwrap().body else {
        panic!("not a removal")
    };
    let removed = chain.device(device_id).unwrap();
    assert!(removed.active_at(r - 1) && !removed.active_at(r));
    assert!(chain.active_dsk(r - 1, device_id).is_some() && chain.active_dsk(r, device_id).is_none());
    assert_eq!(chain.active_devices().count(), chain.devices().len() - 1);

    // Every invalid link is refused against the chain as it stood, with the
    // server's error class, except where a client cannot know what the
    // server knows.
    for l in v["invalid"].as_array().unwrap() {
        let name = l["name"].as_str().unwrap();
        if l["server_only"].as_bool() == Some(true) {
            continue;
        }
        let after = l["after_seq"].as_i64().unwrap();
        let (p, s) = pair(l);
        let got = if after < 0 {
            Chain::genesis(&account_id, &p, &s).map(|_| ())
        } else {
            let mut c = Chain::genesis(&account_id, &pair(&valid[0]).0, &pair(&valid[0]).1).unwrap();
            for vl in &valid[1..=after as usize] {
                let (vp, vs) = pair(vl);
                c.append(&vp, &vs).unwrap();
            }
            let before = c.head_seq();
            let r = c.append(&p, &s).map(|_| ());
            assert_eq!(c.head_seq(), before, "{name}: a refused link changed the chain");
            r
        };
        let want = l["error"].as_str().unwrap();
        // A fork by a handed-over AIK: the server, which stores the link at
        // that seq, calls it a conflict; a client, which only verifies against
        // its head, refuses it because the old AIK no longer signs.
        let also = if name == "fork_by_handed_over_aik" {
            "bad_signature"
        } else {
            want
        };
        match got {
            Err(e) if error_class(&e) == want || error_class(&e) == also => {}
            other => panic!("{name}: got {other:?}, want {want}"),
        }
    }
}

#[test]
fn chain_writing_reproduces_the_vectors() {
    use koda_core::chain::Entry;
    // chaintest's times: genesis at BaseTimeMs, each later link 1 s after.
    const BASE_MS: i64 = 1_764_000_000_000;
    let v = vectors("chain_links.json");
    let account_id = a16(&v["account_id"]);
    let valid = v["valid"].as_array().unwrap();
    let aiks: Vec<_> = v["aiks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| sig::signing_key(&a32(&a["seed"])))
        .collect();
    let dev = |label: &str| {
        let d = v["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["label"] == label)
            .unwrap();
        (
            a16(&d["device_id"]),
            sig::signing_key(&a32(&d["dsk_seed"])),
            a32(&d["dxk_public"]),
        )
    };
    let entry = |label: &str, aik: &ed25519_dalek::SigningKey| {
        let (id, dsk, dxk) = dev(label);
        let sealed = format!("sealed label {label}");
        Entry::new(
            &account_id,
            aik.verifying_key().as_bytes(),
            &id,
            &dsk,
            &dxk,
            sealed.as_bytes(),
        )
        .unwrap()
    };
    let same = |got: &koda_core::chain::Link, i: usize| {
        let want = &valid[i];
        assert_eq!(got.seq, want["seq"].as_u64().unwrap(), "{}", want["name"]);
        assert_eq!(got.payload, hx(&want["signed_payload"]), "{}", want["name"]);
        assert_eq!(got.signature, hx(&want["signature"]), "{}", want["name"]);
        assert_eq!(got.hash.to_vec(), hx(&want["link_hash"]), "{}", want["name"]);
    };

    let g = Chain::write_genesis(&account_id, &aiks[0], &entry("phone", &aiks[0]), BASE_MS).unwrap();
    same(&g, 0);
    let mut chain = Chain::genesis(&account_id, &g.payload, &g.signature).unwrap();
    let keep = |c: &mut Chain, l: koda_core::chain::Link, i: usize| {
        same(&l, i);
        c.append(&l.payload, &l.signature).unwrap();
    };
    let at = |seq: i64| BASE_MS + seq * 1000;
    let (laptop, _, _) = dev("laptop");
    let (tablet, _, _) = dev("tablet");
    let (phone, _, _) = dev("phone");

    let l = chain
        .write_add_device(&aiks[0], &entry("laptop", &aiks[0]), at(1))
        .unwrap();
    keep(&mut chain, l, 1);
    let l = chain
        .write_rename_device(&aiks[0], &laptop, b"new sealed label", at(2))
        .unwrap();
    keep(&mut chain, l, 2);
    let l = chain
        .write_add_device(&aiks[0], &entry("tablet", &aiks[0]), at(3))
        .unwrap();
    keep(&mut chain, l, 3);
    let l = chain
        .write_remove_device(&aiks[0], &phone, &tablet, &aiks[1], at(4))
        .unwrap();
    keep(&mut chain, l, 4);
    let l = chain.write_rotate_epoch(&aiks[1], at(5)).unwrap();
    keep(&mut chain, l, 5);
    assert_eq!(chain.head_seq() as usize, valid.len() - 1);
}

#[test]
fn key_updates() {
    use koda_core::keys::{self, Applied};
    use koda_core::pairing::AccountSecrets;
    use zeroize::Zeroizing;

    let v = vectors("keys.json");
    let account_id = a16(&v["account_id"]);
    let links: Vec<(Vec<u8>, Vec<u8>)> = v["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| (hx(&l["signed_payload"]), hx(&l["signature"])))
        .collect();
    let chain = Chain::verify(&account_id, links.iter().map(|(p, s)| (&p[..], &s[..]))).unwrap();
    for (l, want) in chain.links().iter().zip(v["chain"].as_array().unwrap()) {
        assert_eq!(l.hash.to_vec(), hx(&want["link_hash"]));
    }
    let arks: Vec<[u8; 32]> = v["arks"].as_array().unwrap().iter().map(a32).collect();
    let aiks: Vec<ed25519_dalek::SigningKey> = v["aiks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| sig::signing_key(&a32(&a["seed"])))
        .collect();
    let device = |name: &str| {
        let d = &v["devices"][name];
        (a16(&d["device_id"]), StaticSecret::from(a32(&d["dxk_private"])))
    };

    // Every stored update opens for its recipient, holding the epochs
    // before it, and carries that epoch's ARK and, for the removal, the new
    // AIK; its signature is the AIK in force after the link's.
    for u in v["updates"].as_array().unwrap() {
        let (id, dxk) = device(u["recipient"].as_str().unwrap());
        let seq = u["seq"].as_u64().unwrap();
        let epoch = u["epoch"].as_u64().unwrap();
        let got = keys::open_update(&chain, &id, &dxk, seq, &hx(&u["sealed"]), epoch - 1).unwrap();
        assert_eq!((got.seq, got.epoch), (seq, epoch));
        assert_eq!(*got.ark, arks[epoch as usize]);
        assert_eq!(got.aik_seed.map(|s| *s), (seq == 4).then(|| aiks[1].to_bytes()));
        let signer = sig::ed25519_public(&chain.aik_after(seq).unwrap()).unwrap();
        sig::verify(
            &signer,
            sig::contexts::KEY_UPDATE,
            &hx(&u["contents"]),
            &hx(&u["signature"]),
        )
        .unwrap();
    }

    // Every reject is refused at its step.
    for r in v["rejects"].as_array().unwrap() {
        let (id, dxk) = device(r["recipient"].as_str().unwrap());
        let seq = r["seq"].as_u64().unwrap();
        let newest = data::ChainView::epoch_at(&chain, seq - 1).unwrap();
        let step = r["step"].as_u64().unwrap() as u8;
        match keys::open_update(&chain, &id, &dxk, seq, &hx(&r["sealed"]), newest) {
            Err(Error::Refused { step: s, .. }) if s == step => {}
            other => panic!("{}: {other:?}, want step {step}", r["name"]),
        }
    }

    // The new device, holding the secrets pairing gave it, takes both of
    // its updates and ends at the chain's epoch and AIK.
    let (id, dxk) = device("new");
    let mut secrets = AccountSecrets {
        account_id,
        aik_seed: Zeroizing::new(aiks[0].to_bytes()),
        axk_private: Zeroizing::new([1; 32]),
        epochs: vec![Zeroizing::new(arks[0])],
        rxk_public: x25519_dalek::PublicKey::from(&StaticSecret::from([2; 32])).to_bytes(),
        rsk_public: aiks[0].verifying_key().to_bytes(),
    };
    let mine: Vec<(u64, Vec<u8>)> = v["updates"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|u| u["recipient"] == "new")
        .map(|u| (u["seq"].as_u64().unwrap(), hx(&u["sealed"])))
        .collect();
    assert_eq!(
        keys::apply_updates(&mut secrets, &chain, &id, &dxk, &mine[..1]).unwrap(),
        Applied::Missing(4)
    );
    assert_eq!(
        keys::apply_updates(&mut secrets, &chain, &id, &dxk, &mine).unwrap(),
        Applied::Current
    );
    assert_eq!(secrets.aik_public(), aiks[1].verifying_key().to_bytes());
    assert_eq!(secrets.epochs.iter().map(|k| **k).collect::<Vec<_>>(), arks);

    // This crate's own sealing, of the rotation at seq 2, opens for both
    // devices active after it.
    let before = Chain::verify(&account_id, links[..2].iter().map(|(p, s)| (&p[..], &s[..]))).unwrap();
    let sealed = keys::seal_updates(&before, chain.link(2).unwrap(), &arks[1], &aiks[0]).unwrap();
    assert_eq!(sealed.len(), 2);
    for s in sealed {
        let name = if s.device_id == device("existing").0 {
            "existing"
        } else {
            "new"
        };
        let (id, dxk) = device(name);
        let got = keys::open_update(&chain, &id, &dxk, 2, &s.sealed, 0).unwrap();
        assert_eq!(*got.ark, arks[1]);
    }
}

#[test]
fn device_labels() {
    use koda_core::label::{self, Label};

    struct One([u8; 16], [u8; 32]);
    impl Keys for One {
        fn account_id(&self) -> &[u8; 16] {
            &self.0
        }
        fn ark(&self, epoch: u64) -> Option<&[u8; 32]> {
            (epoch == 0).then_some(&self.1)
        }
    }

    let v = vectors("labels.json");
    let account_id = a16(&v["account_id"]);
    let device_id = a16(&v["device_id"]);
    let ark = a32(&v["ark"]);
    assert_eq!(label::label_key(&ark, &account_id, 0).to_vec(), hx(&v["label_key"]));
    let want = Label {
        name: v["name"].as_str().unwrap().to_owned(),
        platform: v["platform"].as_str().unwrap().to_owned(),
    };
    let sealed = label::seal_with(
        &ark,
        &account_id,
        0,
        &device_id,
        &want,
        &hx(&v["nonce"]).try_into().unwrap(),
    )
    .unwrap();
    assert_eq!(sealed, hx(&v["sealed_label"]));
    let keys = One(account_id, ark);
    assert_eq!(label::open(&keys, &device_id, &sealed).unwrap(), Some(want.clone()));
    assert_eq!(label::open(&keys, &device_id, &[]).unwrap(), None);
    for r in v["rejects"].as_array().unwrap() {
        assert!(
            label::open(&keys, &device_id, &hx(&r["sealed_label"])).is_err(),
            "{}",
            r["name"]
        );
    }
    // Fresh sealing opens, and is one size whatever the name.
    let short = label::seal(
        &ark,
        &account_id,
        0,
        &device_id,
        &Label {
            name: "a".into(),
            platform: String::new(),
        },
    )
    .unwrap();
    let long = label::seal(
        &ark,
        &account_id,
        0,
        &device_id,
        &Label {
            name: "x".repeat(64),
            platform: "windows".into(),
        },
    )
    .unwrap();
    assert_eq!((short.len(), long.len()), (label::SEALED, label::SEALED));
    assert_eq!(label::open(&keys, &device_id, &long).unwrap().unwrap().name.len(), 64);
    assert!(
        label::seal(
            &ark,
            &account_id,
            0,
            &device_id,
            &Label {
                name: "x".repeat(65),
                platform: String::new()
            }
        )
        .is_err()
    );
}

#[test]
fn recovery_words_keys_and_bundle() {
    use koda_core::recovery::{self, RecoveryKey};

    let v = vectors("recovery.json");
    for w in v["words"].as_array().unwrap() {
        let rk = RecoveryKey::from_bytes(a32(&w["recovery_key"]));
        assert_eq!(rk.words().as_str(), w["words"].as_str().unwrap());
        let back = RecoveryKey::from_words(w["words"].as_str().unwrap()).unwrap();
        assert_eq!(back.signing_key().to_bytes(), a32(&w["rsk_seed"]));
        assert_eq!(rk.signing_key().verifying_key().to_bytes(), a32(&w["rsk_public"]));
        assert_eq!(rk.sealing_key().to_bytes(), a32(&w["rxk_private"]));
        assert_eq!(recovery::x25519_public(&rk.sealing_key()), a32(&w["rxk_public"]));
    }
    for b in v["bad_words"].as_array().unwrap() {
        assert!(
            RecoveryKey::from_words(b["words"].as_str().unwrap()).is_err(),
            "{}",
            b["name"]
        );
    }

    let account_id = a16(&v["account_id"]);
    let links: Vec<(Vec<u8>, Vec<u8>)> = v["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| (hx(&l["signed_payload"]), hx(&l["signature"])))
        .collect();
    let chain = Chain::verify(&account_id, links.iter().map(|(p, s)| (&p[..], &s[..]))).unwrap();
    let rk = RecoveryKey::from_words(v["words"][2]["words"].as_str().unwrap()).unwrap();
    let opened = recovery::open_bundle(&rk.sealing_key(), &account_id, &hx(&v["wrapped_recovery_bundle"])).unwrap();
    opened.check(&chain).unwrap();
    assert_eq!(opened.secrets.encode().as_slice(), hx(&v["account_secrets"]));
    assert_eq!((opened.head_seq, opened.head_hash), (1, chain.head_hash()));

    // Each reject fails to open, or is refused against the chain.
    for r in v["rejects"].as_array().unwrap() {
        let refused = match recovery::open_bundle(&rk.sealing_key(), &account_id, &hx(&r["wrapped_recovery_bundle"])) {
            Err(_) => true,
            Ok(b) => b.check(&chain).is_err(),
        };
        assert!(refused, "{}", r["name"]);
    }

    // This crate's own sealing of the same secrets opens the same.
    let sealed = recovery::seal_bundle(&chain, &opened.secrets).unwrap();
    let again = recovery::open_bundle(&rk.sealing_key(), &account_id, &sealed).unwrap();
    again.check(&chain).unwrap();
    assert_eq!(again.secrets.encode(), opened.secrets.encode());
}

#[test]
fn live_self_messages() {
    let (acct, p, _) = account();
    let v = vectors("live.json");
    assert_eq!(a16(&v["account_id"]), acct.account_id);
    let pk = live::presence_key(&acct.ark, &acct.account_id, 0);
    assert_eq!(pk.to_vec(), hx(&v["presence_key"]));
    let head = v["head"].as_u64().unwrap();
    assert_eq!(head, acct.chain.head_seq());

    for c in v["next_counter"]["cases"].as_array().unwrap() {
        let (last, ms, next) = (c[0].as_u64().unwrap(), c[1].as_i64().unwrap(), c[2].as_u64().unwrap());
        assert_eq!(live::next_counter(last, ms), next);
    }

    for m in v["messages"].as_array().unwrap() {
        let name = m["name"].as_str().unwrap();
        let from = a16(&m["from"]);
        let me = a16(&m["me"]);
        let writer = if m["sender"] == "new" {
            "new_device"
        } else {
            "existing_device"
        };
        // Writing: the payload decodes and re-encodes to the same bytes, and
        // sealing it with the vector's nonce gives the vector's ciphertext.
        let payload = SelfPayload::decode(&hx(&m["payload"])).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(payload.encode(), hx(&m["payload"]), "{name}");
        assert_eq!(live::self_aad(&acct.account_id, &from, 0), hx(&m["aad"]), "{name}");
        let nonce: [u8; 24] = hx(&m["nonce"]).try_into().unwrap();
        let ct = live::seal_self(&seeds(&p, writer), &pk, &payload, &nonce).unwrap();
        assert_eq!(ct, hx(&m["ciphertext"]), "{name}");
        // Receiving.
        let r = Receiver {
            me: &me,
            head,
            last_counter: 0,
            now_server_ms: m["now_ms"].as_i64().unwrap(),
        };
        let got = live::receive_self(&acct, &acct.chain, &r, &from, &ct).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(got, payload, "{name}");
        // The same message again, once its counter is stored, is refused.
        let again = Receiver {
            last_counter: got.counter,
            ..r
        };
        assert!(
            matches!(
                live::receive_self(&acct, &acct.chain, &again, &from, &ct),
                Err(Error::Refused { step: 6, .. })
            ),
            "{name} replayed"
        );
    }
}

#[test]
fn live_rejects() {
    let (acct, _, _) = account();
    let v = vectors("live.json");
    let head = v["head"].as_u64().unwrap();
    for rj in v["rejects"].as_array().unwrap() {
        let name = rj["name"].as_str().unwrap();
        let me = a16(&rj["me"]);
        let r = Receiver {
            me: &me,
            head,
            last_counter: rj["last_counter"].as_u64().unwrap(),
            now_server_ms: rj["now_ms"].as_i64().unwrap(),
        };
        let want = rj["step"].as_u64().unwrap() as u8;
        match live::receive_self(&acct, &acct.chain, &r, &a16(&rj["from"]), &hx(&rj["ciphertext"])) {
            Err(Error::Refused { step, .. }) if step == want => {}
            other => panic!("{name}: got {other:?}, want a refusal at step {want}"),
        }
    }
}

fn blend_sample(v: &Value) -> Vec<BlendSong> {
    let song = |s: &Value| BlendSong {
        item: Item {
            kind: ItemKind::Song,
            youtube_id: s["youtube_id"].as_str().unwrap().into(),
            title: String::new(),
            artist: s["artist"].as_str().unwrap().into(),
            artwork_url: String::new(),
            duration_ms: 0,
        },
        weight: s["weight"].as_u64().unwrap() as u32,
    };
    v.as_array().into_iter().flatten().map(song).collect()
}

#[test]
fn friends_cards_hellos_letters_and_blends() {
    let v = vectors("friends.json");
    let (from, to) = (&v["from"], &v["to"]);
    let (a, b) = (a16(&from["account_id"]), a16(&to["account_id"]));
    let (a_aik, b_aik) = (a32(&from["genesis_aik"]), a32(&to["genesis_aik"]));

    let moved: Vec<Vec<u8>> = v["card"]["handovers"].as_array().unwrap().iter().map(hx).collect();
    let refs: Vec<&[u8]> = moved.iter().map(Vec::as_slice).collect();
    let c = card::read(&hx(&v["card"]["signed_card"]), &refs).unwrap();
    assert_eq!((c.account_id, c.genesis_aik, c.chain_seq), (a, a_aik, 4));
    assert_eq!(c.axk_public, a32(&from["axk_public"]));
    assert!(card::read(&hx(&v["card"]["signed_card"]), &[]).is_err());

    assert_eq!(card::fingerprint(&a, &a_aik).to_vec(), hx(&from["fingerprint"]));
    assert_eq!(card::fingerprint(&b, &b_aik).to_vec(), hx(&to["fingerprint"]));
    for code in [
        card::safety_code((&a, &a_aik), (&b, &b_aik)),
        card::safety_code((&b, &b_aik), (&a, &a_aik)),
    ] {
        assert_eq!(code, v["safety_code"].as_str().unwrap());
    }
    let secret = a32(&v["invite"]["secret"]);
    assert_eq!(card::invite_token(&secret).to_vec(), hx(&v["invite"]["token"]));
    assert_eq!(card::invite_hash(&secret).to_vec(), hx(&v["invite"]["secret_hash"]));
    let tag = hx(&v["invite"]["invite_tag"]);
    assert!(card::check_invite_tag(&secret, &a, &a_aik, &b, &tag));
    assert!(!card::check_invite_tag(&secret, &b, &a_aik, &a, &tag));

    let axk = StaticSecret::from(a32(&to["axk_private"]));
    let (card, hello) = open_hello(&axk, &a, &b, &hx(&v["hello"]["sealed"])).unwrap();
    assert_eq!(card, c);
    assert_eq!(
        (hello.profile.name.as_str(), hello.note.as_str()),
        ("Ada", "from the gig")
    );
    assert_eq!(hello.invite_tag, tag);

    let envelope = Envelope {
        letter_id: a16(&v["letter"]["letter_id"]),
        from_account_id: a,
        from_device_id: a16(&from["device"]["device_id"]),
        to_account_id: b,
        to_device_id: a16(&to["device"]["device_id"]),
    };
    let dxk = StaticSecret::from(a32(&to["device"]["dxk_private"]));
    let dsk = a32(&from["device"]["dsk_public"]);
    let letter = open_letter(&dxk, &envelope, &hx(&v["letter"]["sealed"]))
        .and_then(|o| o.verify(&dsk))
        .unwrap();
    // Ed25519 is deterministic, so writing it again gives the same bytes.
    let signer = sig::signing_key(&a32(&from["device"]["dsk_seed"]));
    assert_eq!(
        sign_letter(&signer, &letter).unwrap().to_vec(),
        hx(&v["letter"]["signed_letter"])
    );

    for r in v["rejects"].as_array().unwrap() {
        let sealed = hx(&r["sealed"]);
        let refused = match r["what"].as_str().unwrap() {
            "hello" => open_hello(&axk, &a, &b, &sealed).is_err(),
            _ => open_letter(&dxk, &envelope, &sealed)
                .and_then(|o| o.verify(&dsk))
                .is_err(),
        };
        assert!(refused, "{}", r["name"]);
    }

    for m in v["blends"].as_array().unwrap() {
        let (id, week) = (a16(&m["blend_id"]), m["week"].as_u64().unwrap() as u32);
        let (low, high) = (blend_sample(&m["low"]), blend_sample(&m["high"]));
        let want: Vec<(&str, &str)> = m["songs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| (s["youtube_id"].as_str().unwrap(), s["from"].as_str().unwrap()))
            .collect();
        // Either side may be given first.
        for (got, first) in [
            (blend(&id, week, (&[1; 16], &low), (&[2; 16], &high)), "low"),
            (blend(&id, week, (&[2; 16], &high), (&[1; 16], &low)), "high"),
        ] {
            let second = if first == "low" { "high" } else { "low" };
            let songs: Vec<(&str, &str)> = got
                .songs
                .iter()
                .map(|(item, whose)| {
                    let whose = match whose {
                        Whose::Both => "both",
                        Whose::First => first,
                        Whose::Second => second,
                    };
                    (item.youtube_id.as_str(), whose)
                })
                .collect();
            assert_eq!(songs, want, "{}", m["name"]);
            assert_eq!(u64::from(got.match_percent), m["match_percent"].as_u64().unwrap());
        }
    }
}
