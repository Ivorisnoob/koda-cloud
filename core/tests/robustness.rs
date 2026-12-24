//! Every decoder and receiver refuses bad input without panicking
//! (CLAUDE.md, invariant 7). Inputs are the vectors' messages, mutated by a
//! seeded generator so any failure reproduces; ciphertexts are sealed with
//! the real keys so the mutations reach the checks behind the encryption.

use koda_core::data::{self, ChainView, Delivered, Feeds, Keys, OpPayload, SnapshotPayload};
use koda_core::pairing::{AccountStatement, DeviceOffer, Step};
use serde_json::Value;

fn vectors(name: &str) -> Value {
    let p = format!("{}/../spec/vectors/v1/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

/// xorshift64*, enough to spread mutations.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// A copy of `b` with a few random edits: flipped bits, changed, inserted or
/// removed bytes, a truncation.
fn mutate(r: &mut Rng, b: &[u8]) -> Vec<u8> {
    let mut v = b.to_vec();
    for _ in 0..1 + r.below(4) {
        match r.below(5) {
            0 if !v.is_empty() => {
                let i = r.below(v.len());
                v[i] ^= 1 << r.below(8);
            }
            1 if !v.is_empty() => {
                let i = r.below(v.len());
                v[i] = r.next() as u8;
            }
            2 => {
                let i = r.below(v.len() + 1);
                v.insert(i, r.next() as u8);
            }
            3 if !v.is_empty() => {
                let i = r.below(v.len());
                v.remove(i);
            }
            _ => v.truncate(r.below(v.len() + 1)),
        }
    }
    v
}

const ROUNDS: usize = 4000;

#[test]
fn decoders_never_panic() {
    let p = vectors("pairing.json");
    let d = vectors("data.json");
    let mut inputs: Vec<Vec<u8>> = vec![hx(&p["device_offer"]), hx(&p["account_statement"])];
    for s in p["steps"]
        .as_array()
        .unwrap()
        .iter()
        .chain(p["rejects"].as_array().unwrap())
    {
        inputs.push(hx(&s["body"]));
    }
    for o in d["ops"].as_array().unwrap() {
        inputs.push(hx(&o["payload"]));
        inputs.push(hx(&o["signed_op"]));
    }
    inputs.push(hx(&d["snapshot"]["payload"]));
    let mut r = Rng(0x6b6f_6461);
    for i in 0..ROUNDS {
        let b = mutate(&mut r, &inputs[i % inputs.len()]);
        let _ = Step::decode(&b);
        let _ = DeviceOffer::decode(&b);
        let _ = AccountStatement::decode(&b);
        let _ = OpPayload::decode(&b);
        let _ = SnapshotPayload::decode(&b);
    }
    // Random bytes too, of every short length.
    for n in 0..300 {
        let b: Vec<u8> = (0..n).map(|_| r.next() as u8).collect();
        let _ = Step::decode(&b);
        let _ = OpPayload::decode(&b);
        let _ = SnapshotPayload::decode(&b);
    }
}

struct Acct {
    id: [u8; 16],
    ark: [u8; 32],
}

impl Keys for Acct {
    fn account_id(&self) -> &[u8; 16] {
        &self.id
    }
    fn ark(&self, epoch: u64) -> Option<&[u8; 32]> {
        (epoch == 0).then_some(&self.ark)
    }
}

impl ChainView for Acct {
    fn link_hash(&self, _: u64) -> Option<[u8; 32]> {
        None
    }
    fn active_dsk(&self, _: u64, _: &[u8; 16]) -> Option<ed25519_dalek::VerifyingKey> {
        None
    }
    fn epoch_at(&self, _: u64) -> Option<u64> {
        None
    }
}

#[test]
fn receivers_never_panic() {
    let d = vectors("data.json");
    let acct = Acct {
        id: hx(&d["account_id"]).try_into().unwrap(),
        ark: hx(&d["ark"]).try_into().unwrap(),
    };
    let coll = d["collection"].as_str().unwrap();
    let ck = data::collection_key(&acct.ark, &acct.id, 0, coll);
    let ops = d["ops"].as_array().unwrap();
    let mut r = Rng(0x636f_7265);

    for i in 0..ROUNDS / 4 {
        let o = &ops[i % ops.len()];
        let device_id: [u8; 16] = hx(&o["device_id"]).try_into().unwrap();
        let seq = o["seq"].as_u64().unwrap();
        let aad = data::op_aad(&acct.id, &device_id, coll, seq, 0);
        // Mutated plaintext sealed properly reaches steps 3 to 7.
        let signed = mutate(&mut r, &hx(&o["signed_op"]));
        let dl = Delivered {
            device_id: &device_id,
            collection: coll,
            seq,
            epoch: 0,
        };
        if let Ok(ct) = data::seal_signed_op(&ck, &aad, &signed, &[7u8; 24]) {
            let _ = data::receive_op(&acct, &acct, &mut Feeds::new(), &dl, &ct);
        }
        // Mutated ciphertext.
        let ct = mutate(&mut r, &hx(&o["ciphertext"]));
        let _ = data::receive_op(&acct, &acct, &mut Feeds::new(), &dl, &ct);
    }

    let s = &d["snapshot"];
    let device_id: [u8; 16] = hx(&s["device_id"]).try_into().unwrap();
    let dl = Delivered {
        device_id: &device_id,
        collection: coll,
        seq: 0,
        epoch: 0,
    };
    let aad = data::snapshot_aad(&acct.id, &device_id, coll, 0);
    let ss = hx(&s["signed_snapshot"]);
    let body = hx(&s["body"]);
    let mut plain = (ss.len() as u32).to_be_bytes().to_vec();
    plain.extend_from_slice(&ss);
    plain.extend_from_slice(&body[..200]);
    for _ in 0..ROUNDS / 8 {
        let p = mutate(&mut r, &plain);
        if let Ok(ct) = data::seal_segments(&ck, &[3u8; 32], &aad, &p) {
            let _ = data::receive_snapshot(&acct, &acct, &dl, &[], &ct);
        }
    }
    // Plaintexts shorter than the header's length prefix.
    for n in 0..5 {
        let ct = data::seal_segments(&ck, &[3u8; 32], &aad, &vec![0u8; n]).unwrap();
        let _ = data::receive_snapshot(&acct, &acct, &dl, &[], &ct);
    }
}

#[test]
fn chain_never_panics() {
    use koda_core::chain::Chain;
    use koda_core::sig;
    let v = vectors("chain_links.json");
    let account_id: [u8; 16] = hx(&v["account_id"]).try_into().unwrap();
    let aik = sig::signing_key(&hx(&v["aik_seed"]).try_into().unwrap());
    let valid = v["valid"].as_array().unwrap();
    let genesis = (hx(&valid[0]["signed_payload"]), hx(&valid[0]["signature"]));
    let base = Chain::genesis(&account_id, &genesis.0, &genesis.1).unwrap();
    let mut inputs: Vec<Vec<u8>> = valid.iter().map(|l| hx(&l["signed_payload"])).collect();
    inputs.extend(
        v["invalid"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| hx(&l["signed_payload"])),
    );
    let mut r = Rng(0x6368_6169);
    for i in 0..ROUNDS {
        let p = mutate(&mut r, &inputs[i % inputs.len()]);
        // Signed by the genesis AIK, so appends reach the decoder behind the
        // signature check; genesis decodes before it anyway.
        let s = sig::sign(&aik, sig::contexts::CHAIN_LINK, &p);
        let _ = Chain::genesis(&account_id, &p, &s);
        let mut c = base.clone();
        let _ = c.append(&p, &s);
        assert!(c.head_seq() <= 1);
    }
}

#[test]
fn entries_never_panic() {
    use koda_core::chain::{Chain, Entry};
    use koda_core::sig;
    let v = vectors("chain_links.json");
    let account_id: [u8; 16] = hx(&v["account_id"]).try_into().unwrap();
    let aik = sig::signing_key(&hx(&v["aik_seed"]).try_into().unwrap());
    let valid = v["valid"].as_array().unwrap();
    let base = Chain::genesis(
        &account_id,
        &hx(&valid[0]["signed_payload"]),
        &hx(&valid[0]["signature"]),
    )
    .unwrap();
    let d = &v["devices"][1];
    let entry = Entry::new(
        &account_id,
        aik.verifying_key().as_bytes(),
        &hx(&d["device_id"]).try_into().unwrap(),
        &sig::signing_key(&hx(&d["dsk_seed"]).try_into().unwrap()),
        &hx(&d["dxk_public"]).try_into().unwrap(),
        b"sealed label laptop",
    )
    .unwrap();
    let mut r = Rng(0x656e_7472);
    for i in 0..ROUNDS {
        let (keys, signature) = if i % 2 == 0 {
            (mutate(&mut r, &entry.device_keys), entry.device_signature.to_vec())
        } else {
            (entry.device_keys.clone(), mutate(&mut r, &entry.device_signature))
        };
        // A received entry that decodes is still refused by the writer
        // unless it is the device's own, signed binding.
        if let Ok(e) = Entry::from_parts(&keys, &signature) {
            let written = base.write_add_device(&aik, &e, 0);
            assert!(written.is_err() || e == entry);
        }
        assert_eq!(base.head_seq(), 0);
    }
}

#[test]
fn key_updates_never_panic() {
    use koda_core::chain::Chain;
    use koda_core::keys;
    use x25519_dalek::StaticSecret;
    let v = vectors("keys.json");
    let account_id: [u8; 16] = hx(&v["account_id"]).try_into().unwrap();
    let links: Vec<(Vec<u8>, Vec<u8>)> = v["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| (hx(&l["signed_payload"]), hx(&l["signature"])))
        .collect();
    let chain = Chain::verify(&account_id, links.iter().map(|(p, s)| (&p[..], &s[..]))).unwrap();
    let d = &v["devices"]["new"];
    let id: [u8; 16] = hx(&d["device_id"]).try_into().unwrap();
    let dxk = StaticSecret::from(<[u8; 32]>::try_from(hx(&d["dxk_private"])).unwrap());
    let dxk_public: [u8; 32] = hx(&d["dxk_public"]).try_into().unwrap();
    let mine: Vec<&Value> = v["updates"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|u| u["recipient"] == "new")
        .collect();
    let mut r = Rng(0x6b65_7973);
    for i in 0..ROUNDS / 4 {
        let u = mine[i % mine.len()];
        let seq = u["seq"].as_u64().unwrap();
        let newest = u["epoch"].as_u64().unwrap() - 1;
        // Mutated plaintext, sealed properly, reaches steps 2 to 5; a
        // mutation may leave it valid only if it changed nothing.
        let signed = mutate(&mut r, &hx(&u["signed_key_update"]));
        if let Ok(sealed) = keys::seal_signed(&dxk_public, &account_id, seq, &id, &signed)
            && keys::open_update(&chain, &id, &dxk, seq, &sealed, newest).is_ok()
        {
            assert_eq!(signed, hx(&u["signed_key_update"]));
        }
        // Mutated sealed bytes, and any seq and epoch.
        let sealed = mutate(&mut r, &hx(&u["sealed"]));
        let _ = keys::open_update(&chain, &id, &dxk, r.next() % 6, &sealed, r.next() % 4);
    }
}

#[test]
fn labels_never_panic() {
    use koda_core::label;
    let v = vectors("labels.json");
    let acct = Acct {
        id: hx(&v["account_id"]).try_into().unwrap(),
        ark: hx(&v["ark"]).try_into().unwrap(),
    };
    let device_id: [u8; 16] = hx(&v["device_id"]).try_into().unwrap();
    let sealed = hx(&v["sealed_label"]);
    let mut r = Rng(0x6c61_6265);
    for _ in 0..ROUNDS {
        let m = mutate(&mut r, &sealed);
        if label::open(&acct, &device_id, &m).is_ok() {
            assert!(m == sealed || m.is_empty());
        }
    }
}

#[test]
fn account_secrets_never_panic() {
    use koda_core::pairing::AccountSecrets;
    let v = vectors("pairing.json");
    let secrets = hx(&v["account_secrets"]);
    AccountSecrets::decode(&secrets).unwrap();
    let mut r = Rng(0x7365_6372);
    for _ in 0..ROUNDS {
        let _ = AccountSecrets::decode(&mutate(&mut r, &secrets));
    }
}

/// A receiver at chain head 1, epoch 0, whose chain has every link but
/// knows no device, so mutated messages reach every check before the
/// signature's.
struct LiveAcct(Acct);

impl Keys for LiveAcct {
    fn account_id(&self) -> &[u8; 16] {
        &self.0.id
    }
    fn ark(&self, epoch: u64) -> Option<&[u8; 32]> {
        self.0.ark(epoch)
    }
}

impl ChainView for LiveAcct {
    fn link_hash(&self, seq: u64) -> Option<[u8; 32]> {
        (seq <= 1).then_some([0u8; 32])
    }
    fn active_dsk(&self, _: u64, _: &[u8; 16]) -> Option<ed25519_dalek::VerifyingKey> {
        None
    }
    fn epoch_at(&self, seq: u64) -> Option<u64> {
        (seq <= 1).then_some(0)
    }
}

#[test]
fn self_messages_never_panic() {
    use koda_core::live::{self, Receiver, SelfPayload};
    let v = vectors("live.json");
    let acct = LiveAcct(Acct {
        id: hx(&v["account_id"]).try_into().unwrap(),
        ark: hx(&v["ark"]).try_into().unwrap(),
    });
    let pk = live::presence_key(&acct.0.ark, &acct.0.id, 0);
    let msgs = v["messages"].as_array().unwrap();
    let me = [9u8; 16];
    let rcv = Receiver {
        me: &me,
        head: 1,
        last_counter: 0,
        now_server_ms: msgs[0]["now_ms"].as_i64().unwrap(),
    };
    let mut r = Rng(0x6c69_7665);
    for i in 0..ROUNDS {
        let m = &msgs[i % msgs.len()];
        let from: [u8; 16] = hx(&m["from"]).try_into().unwrap();
        // The payload alone.
        let _ = SelfPayload::decode(&mutate(&mut r, &hx(&m["payload"])));
        // Mutated plaintext sealed properly reaches steps 3 to 7.
        let signed = mutate(&mut r, &hx(&m["signed_self"]));
        if let Ok(ct) = live::seal_signed_self(&pk, &live::self_aad(&acct.0.id, &from, 0), 0, &signed, &[7u8; 24]) {
            let _ = live::receive_self(&acct, &acct, &rcv, &from, &ct);
        }
        // Mutated ciphertext.
        let ct = mutate(&mut r, &hx(&m["ciphertext"]));
        let _ = live::receive_self(&acct, &acct, &rcv, &from, &ct);
    }
    for rj in v["rejects"].as_array().unwrap() {
        let from: [u8; 16] = hx(&rj["from"]).try_into().unwrap();
        let _ = live::receive_self(&acct, &acct, &rcv, &from, &hx(&rj["ciphertext"]));
    }
    // Random bytes of every short length, and plaintexts shorter than the
    // length prefix.
    for n in 0..300 {
        let b: Vec<u8> = (0..n).map(|_| r.next() as u8).collect();
        let _ = SelfPayload::decode(&b);
        let _ = live::receive_self(&acct, &acct, &rcv, &[1u8; 16], &b);
    }
    for n in 0..5 {
        let ct = live::seal_signed_self(
            &pk,
            &live::self_aad(&acct.0.id, &[1u8; 16], 0),
            0,
            &vec![0u8; n],
            &[7u8; 24],
        )
        .unwrap();
        let _ = live::receive_self(&acct, &acct, &rcv, &[1u8; 16], &ct);
    }
}

/// Hellos, letters and cards that someone who holds every key got wrong: the
/// mutated body is signed and sealed again, so it reaches the decoder behind
/// the encryption and the signature.
#[test]
fn friends_messages_never_panic() {
    use hpke::{
        Deserializable, Kem, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256,
    };
    use koda_core::friends::card;
    use koda_core::friends::seal::{Envelope, open_hello, open_letter};
    use koda_core::pb::Enc;
    use koda_core::sig;
    use x25519_dalek::StaticSecret;

    let v = vectors("friends.json");
    let a16 = |v: &Value| <[u8; 16]>::try_from(hx(v)).unwrap();
    let a32 = |v: &Value| <[u8; 32]>::try_from(hx(v)).unwrap();
    let seal = |to: &[u8; 32], info: &str, aad: &[u8], signed: &[u8]| {
        let mut plain = (signed.len() as u32).to_be_bytes().to_vec();
        plain.extend_from_slice(signed);
        plain.resize(if plain.len() <= 1024 { 1024 } else { 4096 }, 0);
        let pk = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(to).unwrap();
        let (enc, ct) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &OpModeS::Base,
            &pk,
            info.as_bytes(),
            &plain,
            aad,
        )
        .unwrap();
        [enc.to_bytes().to_vec(), ct].concat()
    };
    let signed = |key: &ed25519_dalek::SigningKey, context: &str, body: &[u8]| {
        Enc::new()
            .bytes(1, body)
            .bytes(2, &sig::sign(key, context, body))
            .finish()
    };

    let (from, to) = (&v["from"], &v["to"]);
    let (a, b) = (a16(&from["account_id"]), a16(&to["account_id"]));
    let (hello_context, letter_context) = ("koda-cloud/v1/friend-hello", "koda-cloud/v1/letter");
    let aik = sig::signing_key(&a32(&from["aik_seed"]));
    let axk = StaticSecret::from(a32(&to["axk_private"]));
    let dsk = sig::signing_key(&a32(&from["device"]["dsk_seed"]));
    let dxk = StaticSecret::from(a32(&to["device"]["dxk_private"]));
    let envelope = Envelope {
        letter_id: a16(&v["letter"]["letter_id"]),
        from_account_id: a,
        from_device_id: a16(&from["device"]["device_id"]),
        to_account_id: b,
        to_device_id: a16(&to["device"]["device_id"]),
    };
    let (hello_aad, letter_aad) = (hx(&v["hello"]["hpke_aad"]), hx(&v["letter"]["hpke_aad"]));
    let (hello, letter) = (hx(&v["hello"]["hello"]), hx(&v["letter"]["payload"]));
    let signed_card = hx(&v["card"]["signed_card"]);
    let handover = hx(&v["card"]["handovers"][0]);

    let mut r = Rng(0x6672_6e64);
    for i in 0..ROUNDS / 4 {
        let body = signed(&aik, hello_context, &mutate(&mut r, &hello));
        let sealed = seal(&a32(&to["axk_public"]), hello_context, &hello_aad, &body);
        let _ = open_hello(&axk, &a, &b, &sealed);
        let _ = open_hello(&axk, &a, &b, &mutate(&mut r, &sealed));

        let body = signed(&dsk, letter_context, &mutate(&mut r, &letter));
        let sealed = seal(&a32(&to["device"]["dxk_public"]), letter_context, &letter_aad, &body);
        if let Ok(o) = open_letter(&dxk, &envelope, &sealed) {
            let _ = o.verify(&dsk.verifying_key().to_bytes());
        }

        let (c, h) = (mutate(&mut r, &signed_card), mutate(&mut r, &handover));
        let _ = card::read(&c, &[&handover]);
        let _ = card::read(&signed_card, &[&h]);
        // A card of random bytes, of every short length.
        let junk: Vec<u8> = (0..i % 300).map(|_| r.next() as u8).collect();
        let _ = card::read(&junk, &[&junk]);
    }
}
