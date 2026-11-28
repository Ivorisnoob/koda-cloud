//! Every value in spec/vectors/v1/ that this crate computes, checked byte for
//! byte, and every reject refused where the spec says.

use std::path::PathBuf;

use ed25519_dalek::VerifyingKey;
use koda_core::data::{self, ChainView, Delivered, Feeds, Keys, OpPayload, Received, SnapshotPayload};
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

/// The account of pairing.json, which data.json is written on.
struct Account {
    account_id: [u8; 16],
    ark: [u8; 32],
    links: Vec<[u8; 32]>,
    existing: ([u8; 16], VerifyingKey),
    new: ([u8; 16], VerifyingKey),
}

impl Keys for Account {
    fn account_id(&self) -> &[u8; 16] {
        &self.account_id
    }
    fn ark(&self, epoch: u64) -> Option<&[u8; 32]> {
        (epoch == 0).then_some(&self.ark)
    }
}

impl ChainView for Account {
    fn link_hash(&self, seq: u64) -> Option<[u8; 32]> {
        self.links.get(seq as usize).copied()
    }
    fn active_dsk(&self, seq: u64, device_id: &[u8; 16]) -> Option<VerifyingKey> {
        if *device_id == self.existing.0 && seq <= 1 {
            Some(self.existing.1)
        } else if *device_id == self.new.0 && seq == 1 {
            Some(self.new.1)
        } else {
            None
        }
    }
    fn epoch_at(&self, seq: u64) -> Option<u64> {
        (seq <= 1).then_some(0)
    }
}

fn account() -> (Account, Value, Value) {
    let p = vectors("pairing.json");
    let d = vectors("data.json");
    let dev = |x: &Value| {
        (
            a16(&x["device_id"]),
            sig::ed25519_public(&a32(&x["dsk_public"])).unwrap(),
        )
    };
    let acct = Account {
        account_id: a16(&d["account_id"]),
        ark: a32(&d["ark"]),
        links: p["chain"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| a32(&l["link_hash"]))
            .collect(),
        existing: dev(&p["existing_device"]),
        new: dev(&p["new_device"]),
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
        match data::receive_op(&acct, &acct, &mut feeds, &d, &ct).unwrap() {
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
    let r = data::receive_snapshot(&acct, &acct, &d, &heads, &ct).unwrap();
    assert_eq!(r.body.as_slice(), body.as_slice());
    assert_eq!(r.snapshot, payload);

    // A device restored from the snapshot continues the feeds from its heads.
    let mut restored = Feeds::new();
    restored.restore(coll, &r.snapshot.heads);
    assert_eq!(restored.last(&acct.new.0, coll), feeds.last(&acct.new.0, coll));
    assert_eq!(
        restored.last(&acct.existing.0, coll),
        feeds.last(&acct.existing.0, coll)
    );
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
                    data::receive_op(&acct, &acct, &mut feeds, &od, &hx(&o["ciphertext"])).unwrap();
                }
            }
            data::receive_op(&acct, &acct, &mut feeds, &d, &hx(&rj["ciphertext"])).map(|_| ())
        } else {
            let mut ct = Vec::new();
            for r in rj["ranges"].as_array().unwrap() {
                let (a, b) = (r[0].as_u64().unwrap() as usize, r[1].as_u64().unwrap() as usize);
                ct.extend_from_slice(&snap_ct[a..b]);
            }
            data::receive_snapshot(&acct, &acct, &d, &heads, &ct).map(|_| ())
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
