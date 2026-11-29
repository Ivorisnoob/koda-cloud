//! One device's account: its keys, the account secrets, the verified chain,
//! the feeds it has applied, its own feeds and the ops waiting to be pushed,
//! and the request bodies of every call it makes.
//!
//! The app does the networking: it asks the account for a body, sends it,
//! and gives the answer back. Everything that is checked, signed, sealed or
//! opened happens here, through `koda-core`.

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;
use koda_core::chain::{Chain, Entry};
use koda_core::data::{self, Delivered, FeedPoint, Feeds, Keys, OpPayload, Received};
use koda_core::pairing::AccountSecrets;
use koda_core::pb::Enc;
use koda_core::recovery::{self, RecoveryKey};
use koda_core::{Error, Result, auth, random, sig};
use serde::{Deserialize, Serialize};
use x25519_dalek::StaticSecret;
use zeroize::Zeroizing;

use crate::codec::{self, array, b64, hex, read, unb64, unhex};

/// A peer's clock is taken in at most this far past our own (data.md, "The
/// clock").
const CLOCK_LEEWAY_MS: i64 = 5 * 60 * 1000;
/// A push stays well under the server's 1 MB body limit (sync.md, "Push").
const PUSH_BYTES: usize = 900 * 1024;
const PUSH_OPS: usize = 500;
const ACK_HEADS: usize = 2000;

/// The canonical origin of a server URL (auth.md, "Server identity"):
/// lowercase scheme and host, the port only when it is not the scheme's
/// default, no path.
pub fn canonical_origin(url: &str) -> Result<String> {
    let url = url.trim();
    let (scheme, rest) = url
        .split_once("://")
        .ok_or(Error::Malformed("server url"))?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "https" => "443",
        "http" => "80",
        _ => return Err(Error::Malformed("server url scheme")),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(Error::Malformed("server url host"));
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6
            .split_once(']')
            .ok_or(Error::Malformed("server url host"))?;
        (
            format!("[{}]", h.to_ascii_lowercase()),
            after.strip_prefix(':'),
        )
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_ascii_lowercase(), Some(p)),
            None => (authority.to_ascii_lowercase(), None),
        }
    };
    match port {
        Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
            let p = p.trim_start_matches('0');
            if p == default_port {
                Ok(format!("{scheme}://{host}"))
            } else {
                Ok(format!("{scheme}://{host}:{p}"))
            }
        }
        Some(_) => Err(Error::Malformed("server url port")),
        None => Ok(format!("{scheme}://{host}")),
    }
}

/// An op sealed and waiting to be pushed.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Pending {
    collection: String,
    seq: u64,
    epoch: u64,
    ciphertext: String,
}

/// An op pulled and not applied yet: ahead of its feed, or naming a chain
/// head or epoch this device does not have yet.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Pulled {
    device_id: String,
    collection: String,
    seq: u64,
    epoch: u64,
    ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FeedJ {
    device_id: String,
    collection: String,
    seq: u64,
    #[serde(default)]
    op_hash: String,
}

/// What is kept in the platform keystore: the device's keys and the
/// account secrets.
#[derive(Serialize, Deserialize)]
struct KeysFile {
    origin: String,
    account_id: String,
    device_id: String,
    dsk_seed: String,
    dxk_private: String,
    #[serde(default)]
    secrets: Option<String>,
}

/// What is kept beside it, holding nothing secret: the chain, feeds, own
/// feeds, waiting ops and the clock. Fields default so an older file loads.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct SyncFile {
    chain: Vec<[String; 2]>,
    feeds: Vec<FeedJ>,
    own: Vec<FeedJ>,
    pending: Vec<Pending>,
    pulled: Vec<Pulled>,
    acked: Vec<FeedJ>,
    clock_ms: i64,
    clock_count: u32,
    seen_ms: i64,
    cursor: String,
}

/// A change another device made, verified and in feed order.
#[derive(Debug, Clone, Serialize)]
pub struct Change {
    /// The collection.
    pub collection: String,
    /// The writer, in hex.
    pub device_id: String,
    /// Its clock: changes are ordered by `(hlc_ms, hlc_count, device_id)`.
    pub hlc_ms: i64,
    /// The counter within the millisecond.
    pub hlc_count: u32,
    /// The change, in base64, in the collection's encoding.
    pub change: String,
}

/// What a page of pulled ops gave.
#[derive(Debug, Default, Serialize)]
pub struct Pulls {
    /// Changes to merge, in the order they apply.
    pub changes: Vec<Change>,
    /// Another page is waiting.
    pub has_more: bool,
    /// Some ops name a chain head this device has not verified: fetch the
    /// chain, then `retry`.
    pub need_chain: bool,
    /// Ops refused (they failed a check); they are dropped.
    pub refused: usize,
}

/// One device's account.
pub struct Account {
    origin: String,
    sid: [u8; 32],
    account_id: [u8; 16],
    device_id: [u8; 16],
    dsk: SigningKey,
    dxk: StaticSecret,
    secrets: Option<AccountSecrets>,
    chain: Option<Chain>,
    feeds: Feeds,
    own: BTreeMap<String, (u64, [u8; 32])>,
    pending: Vec<Pending>,
    pulled: Vec<Pulled>,
    acked: BTreeMap<(String, String), u64>,
    clock: (i64, u32),
    seen_ms: i64,
    cursor: String,
}

struct KeyView<'a>(&'a [u8; 16], &'a AccountSecrets);

impl Keys for KeyView<'_> {
    fn account_id(&self) -> &[u8; 16] {
        self.0
    }
    fn ark(&self, epoch: u64) -> Option<&[u8; 32]> {
        self.1
            .epochs
            .get(usize::try_from(epoch).ok()?)
            .map(|k| &**k)
    }
}

/// A copy of the secrets, through their encoding (they are not `Clone`, so
/// a copy is always deliberate).
pub fn copy_secrets(s: &AccountSecrets) -> AccountSecrets {
    AccountSecrets::decode(&s.encode()).expect("secrets we encoded decode")
}

/// What a new account gives: the account, the words to show once, and the
/// `CreateAccountRequest` to send.
pub struct Created {
    /// The account, with its genesis chain.
    pub account: Account,
    /// The 24 recovery words.
    pub words: Zeroizing<String>,
    /// The body of `POST /v1/accounts`.
    pub body: Vec<u8>,
}

impl Account {
    fn blank(
        origin: String,
        account_id: [u8; 16],
        device_id: [u8; 16],
        dsk: SigningKey,
        dxk: StaticSecret,
    ) -> Account {
        Account {
            sid: auth::server_id(&origin),
            origin,
            account_id,
            device_id,
            dsk,
            dxk,
            secrets: None,
            chain: None,
            feeds: Feeds::new(),
            own: BTreeMap::new(),
            pending: Vec::new(),
            pulled: Vec::new(),
            acked: BTreeMap::new(),
            clock: (0, 0),
            seen_ms: 0,
            cursor: String::new(),
        }
    }

    /// A new account with this device as its first: fresh device keys, AIK,
    /// AXK, ARK and recovery key, the genesis link, the sealed bundle and
    /// the registration signature for the server at `origin`.
    pub fn create(origin: &str, now_ms: i64) -> Result<Created> {
        let origin = canonical_origin(origin)?;
        let account_id: [u8; 16] = random();
        let device_id: [u8; 16] = random();
        let dsk = sig::generate_signing_key();
        let dxk = StaticSecret::from(random::<32>());
        let aik = sig::generate_signing_key();
        let rk = RecoveryKey::generate();
        let rsk_public = rk.signing_key().verifying_key().to_bytes();
        let secrets = AccountSecrets {
            account_id,
            aik_seed: Zeroizing::new(aik.to_bytes()),
            axk_private: Zeroizing::new(random()),
            epochs: vec![Zeroizing::new(random())],
            rxk_public: recovery::x25519_public(&rk.sealing_key()),
            rsk_public,
        };
        let entry = Entry::new(
            &account_id,
            aik.verifying_key().as_bytes(),
            &device_id,
            &dsk,
            &recovery::x25519_public(&dxk),
            b"",
        )?;
        let g = Chain::write_genesis(&account_id, &aik, &entry, now_ms)?;
        let chain = Chain::genesis(&account_id, &g.payload, &g.signature)?;
        let wrapped = recovery::seal_bundle(&chain, &secrets)?;
        let sid = auth::server_id(&origin);
        let registration = sig::sign(
            &aik,
            sig::contexts::REGISTRATION,
            &auth::registration_message(&sid, &g.hash, &rsk_public, &wrapped),
        );
        let link = Enc::new()
            .bytes(1, &g.payload)
            .bytes(2, &g.signature)
            .finish();
        let body = Enc::new()
            .bytes(1, &account_id)
            .bytes(2, &link)
            .bytes(3, &rsk_public)
            .bytes(4, &wrapped)
            .bytes(6, &registration)
            .finish();
        let mut account = Account::blank(origin, account_id, device_id, dsk, dxk);
        account.secrets = Some(secrets);
        account.chain = Some(chain);
        Ok(Created {
            account,
            words: rk.words(),
            body,
        })
    }

    /// The account a new device joins in pairing, before it has the secrets
    /// or the chain: enough to sign in and fetch the chain.
    pub fn joining(
        origin: &str,
        account_id: [u8; 16],
        device_id: [u8; 16],
        dsk: SigningKey,
        dxk: StaticSecret,
    ) -> Account {
        Account::blank(origin.to_owned(), account_id, device_id, dsk, dxk)
    }

    /// Installs the secrets pairing delivered.
    pub fn install(&mut self, secrets: AccountSecrets) {
        self.secrets = Some(secrets);
    }

    /// The server's canonical origin.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The account id.
    pub fn account_id(&self) -> [u8; 16] {
        self.account_id
    }

    /// This device's id.
    pub fn device_id(&self) -> [u8; 16] {
        self.device_id
    }

    /// The verified chain, once there is one.
    pub fn chain(&self) -> Option<&Chain> {
        self.chain.as_ref()
    }

    /// The account secrets, once installed.
    pub fn secrets(&self) -> Option<&AccountSecrets> {
        self.secrets.as_ref()
    }

    /// Takes a link this device wrote and the server stored.
    pub fn take_link(&mut self, payload: &[u8], signature: &[u8]) -> Result<()> {
        self.chain
            .as_mut()
            .ok_or(Error::Malformed("no chain"))?
            .append(payload, signature)
            .map(|_| ())
    }

    // --- Signing in

    /// `ChallengeRequest{device_id}`.
    pub fn challenge_body(&self) -> Vec<u8> {
        Enc::new().bytes(1, &self.device_id).finish()
    }

    /// `SessionRequest` for a `ChallengeResponse`, refusing a challenge made
    /// for another server.
    pub fn session_body(&self, challenge: &[u8]) -> Result<Vec<u8>> {
        let r = read(challenge)?;
        let nonce: [u8; 32] = array(r.bytes(1), "nonce")?;
        if r.bytes(3) != self.sid {
            return Err(Error::Conflict("the challenge is for another server"));
        }
        let msg = auth::session_message(&self.sid, &self.account_id, &self.device_id, &nonce);
        let signature = sig::sign(&self.dsk, sig::contexts::AUTH_SESSION, &msg);
        Ok(Enc::new()
            .bytes(1, &self.device_id)
            .bytes(2, &nonce)
            .bytes(3, &signature)
            .finish())
    }

    // --- The chain

    /// The `after` of `GET /v1/chain`: the head, or none to read from genesis.
    pub fn chain_after(&self) -> Option<u64> {
        self.chain.as_ref().map(Chain::head_seq)
    }

    /// Takes a page of `GetChainResponse`, verifying every link. Returns
    /// whether more pages wait.
    pub fn take_chain_page(&mut self, body: &[u8]) -> Result<bool> {
        let r = read(body)?;
        for l in r.all(1) {
            let l = read(l)?;
            let (p, s) = (l.bytes(1), l.bytes(2));
            match &mut self.chain {
                None => self.chain = Some(Chain::genesis(&self.account_id, p, s)?),
                Some(c) => {
                    // A page can repeat the head if the device asked from
                    // an older one; the same link again changes nothing.
                    let seq = codec::read(p).map(|m| m.u64(3)).unwrap_or(0);
                    if seq <= c.head_seq() && c.link(seq).is_some_and(|k| k.payload == p) {
                        continue;
                    }
                    c.append(p, s)?;
                }
            }
        }
        Ok(r.u64(2) != 0)
    }

    /// The devices of the chain.
    pub fn devices(&self) -> Vec<serde_json::Value> {
        let Some(c) = &self.chain else { return vec![] };
        c.devices()
            .iter()
            .map(|d| {
                serde_json::json!({
                    "device_id": hex(&d.device.id),
                    "added_seq": d.added_seq,
                    "added_ms": c.link(d.added_seq).map_or(0, |l| l.created_ms),
                    "active": d.removed_seq.is_none(),
                    "this_device": d.device.id == self.device_id,
                })
            })
            .collect()
    }

    // --- Writing

    fn tick(&mut self, now_ms: i64) -> (i64, u32) {
        let ms = now_ms.max(self.clock.0).max(self.seen_ms);
        let count = if ms == self.clock.0 {
            self.clock.1.saturating_add(1)
        } else {
            0
        };
        self.clock = (ms, count);
        self.clock
    }

    /// Seals one change as the next op of this device's feed of
    /// `collection`, to be pushed. Returns its clock, which orders it among
    /// every device's changes.
    pub fn write(&mut self, collection: &str, change: &[u8], now_ms: i64) -> Result<(i64, u32)> {
        if !data::valid_collection(collection) {
            return Err(Error::Malformed("collection"));
        }
        let secrets = self
            .secrets
            .as_ref()
            .ok_or(Error::Malformed("no account secrets"))?;
        let chain = self.chain.as_ref().ok_or(Error::Malformed("no chain"))?;
        let epoch = chain.epoch();
        let ark = secrets
            .epochs
            .get(usize::try_from(epoch).unwrap_or(usize::MAX))
            .ok_or(Error::Malformed("no key for the current epoch"))?;
        let ck = data::collection_key(ark, &self.account_id, epoch, collection);
        let (last_seq, last_hash) = self.own.get(collection).copied().unwrap_or((0, [0; 32]));
        let seen: Vec<FeedPoint> = self
            .feeds
            .entries()
            .into_iter()
            .filter(|(d, c, _, _)| c == collection && *d != self.device_id)
            .take(1000)
            .map(|(device_id, _, seq, op_hash)| FeedPoint {
                device_id,
                seq,
                op_hash,
            })
            .collect();
        let (chain_seq, chain_hash) = (chain.head_seq(), chain.head_hash());
        let (hlc_ms, hlc_count) = self.tick(now_ms);
        let op = OpPayload {
            account_id: self.account_id,
            device_id: self.device_id,
            collection: collection.to_owned(),
            seq: last_seq + 1,
            epoch,
            prev_hash: (last_seq > 0).then_some(last_hash),
            chain_seq,
            chain_hash,
            hlc_ms,
            hlc_count,
            seen,
            change: change.to_vec(),
        };
        let ct = data::write_op(&self.dsk, &ck, &op)?;
        self.own
            .insert(collection.to_owned(), (op.seq, data::op_hash(&op.encode())));
        self.pending.push(Pending {
            collection: collection.to_owned(),
            seq: op.seq,
            epoch,
            ciphertext: b64(&ct),
        });
        Ok((hlc_ms, hlc_count))
    }

    /// The next `PushRequest` and how many ops it carries, or none when
    /// nothing waits.
    pub fn push_body(&self) -> Result<Option<(Vec<u8>, usize)>> {
        let mut e = Enc::new();
        let (mut n, mut size) = (0, 0);
        for p in &self.pending {
            let ct = unb64(&p.ciphertext)?;
            if n == PUSH_OPS || (n > 0 && size + ct.len() > PUSH_BYTES) {
                break;
            }
            size += ct.len() + 32;
            let op = Enc::new()
                .bytes(1, p.collection.as_bytes())
                .uint(2, p.seq)
                .uint(3, p.epoch)
                .bytes(4, &ct)
                .finish();
            e = e.bytes(1, &op);
            n += 1;
        }
        Ok((n > 0).then(|| (e.finish(), n)))
    }

    /// The server stored the first `count` waiting ops.
    pub fn pushed(&mut self, count: usize) {
        self.pending.drain(..count.min(self.pending.len()));
    }

    /// How many ops wait to be pushed.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    // --- Pulling

    /// The cursor to pull from.
    pub fn cursor(&self) -> &str {
        &self.cursor
    }

    /// Takes a page of `PullResponse`: verifies and applies what continues
    /// its feed, keeps what cannot be applied yet, and moves the cursor.
    pub fn take_pull(&mut self, body: &[u8], now_ms: i64) -> Result<Pulls> {
        let r = read(body)?;
        for o in r.all(1) {
            let o = read(o)?;
            self.pulled.push(Pulled {
                device_id: hex(o.bytes(1)),
                collection: o.string(2),
                seq: o.u64(3),
                epoch: o.u64(4),
                ciphertext: b64(o.bytes(5)),
            });
        }
        let cursor = r.string(2);
        if !cursor.is_empty() {
            self.cursor = cursor;
        }
        let mut out = self.retry(now_ms)?;
        out.has_more = r.u64(3) != 0;
        Ok(out)
    }

    /// Tries every op not applied yet again, until none moves: after the
    /// chain was fetched, or as ops of a feed arrive out of order.
    pub fn retry(&mut self, now_ms: i64) -> Result<Pulls> {
        let mut out = Pulls::default();
        let (Some(secrets), Some(chain)) = (&self.secrets, &self.chain) else {
            out.need_chain = self.chain.is_none();
            return Ok(out);
        };
        let keys = KeyView(&self.account_id, secrets);
        loop {
            let mut progressed = false;
            let mut keep = Vec::new();
            for p in std::mem::take(&mut self.pulled) {
                let (Ok(device), Ok(ct)) = (unhex(&p.device_id), unb64(&p.ciphertext)) else {
                    out.refused += 1;
                    continue;
                };
                let Ok(device_id) = array::<16>(&device, "device id") else {
                    out.refused += 1;
                    continue;
                };
                let d = Delivered {
                    device_id: &device_id,
                    collection: &p.collection,
                    seq: p.seq,
                    epoch: p.epoch,
                };
                match data::receive_op(&keys, chain, &mut self.feeds, &d, &ct) {
                    Ok(Received::Applied { op, .. }) => {
                        progressed = true;
                        self.seen_ms = self.seen_ms.max(op.hlc_ms.min(now_ms + CLOCK_LEEWAY_MS));
                        out.changes.push(Change {
                            collection: op.collection.clone(),
                            device_id: p.device_id.clone(),
                            hlc_ms: op.hlc_ms,
                            hlc_count: op.hlc_count,
                            change: b64(&op.change),
                        });
                    }
                    Ok(Received::Waiting) => keep.push(p),
                    // A chain head this device has not verified yet.
                    Err(Error::Refused { step: 5, .. }) => {
                        out.need_chain = true;
                        keep.push(p);
                    }
                    // An epoch whose ARK has not reached this device yet.
                    Err(Error::Refused { step: 1, reason }) if reason.contains("ARK") => {
                        keep.push(p)
                    }
                    // An op already applied, or one that fails its checks.
                    Err(_) => out.refused += 1,
                }
            }
            self.pulled = keep;
            if !progressed {
                break;
            }
        }
        Ok(out)
    }

    /// The `AckRequest` of every feed applied past what was last
    /// acknowledged, or none.
    pub fn ack_body(&self) -> Option<Vec<u8>> {
        let mut e = Enc::new();
        let mut n = 0;
        for (d, c, seq, _) in self.feeds.entries() {
            if self
                .acked
                .get(&(hex(&d), c.clone()))
                .is_some_and(|&a| a >= seq)
            {
                continue;
            }
            if n == ACK_HEADS {
                break;
            }
            let head = Enc::new()
                .bytes(1, &d)
                .bytes(2, c.as_bytes())
                .uint(3, seq)
                .finish();
            e = e.bytes(1, &head);
            n += 1;
        }
        (n > 0).then(|| e.finish())
    }

    /// The server took the acknowledgement of everything applied so far.
    pub fn acked(&mut self) {
        for (d, c, seq, _) in self.feeds.entries() {
            self.acked.insert((hex(&d), c), seq);
        }
    }

    // --- Keeping it

    /// The two files to keep: the keys (for the platform keystore) and the
    /// sync state (anywhere).
    pub fn to_files(&self) -> (String, String) {
        let keys = KeysFile {
            origin: self.origin.clone(),
            account_id: hex(&self.account_id),
            device_id: hex(&self.device_id),
            dsk_seed: b64(&self.dsk.to_bytes()),
            dxk_private: b64(&self.dxk.to_bytes()),
            secrets: self.secrets.as_ref().map(|s| b64(&s.encode())),
        };
        let feed = |(d, c, seq, h): ([u8; 16], String, u64, [u8; 32])| FeedJ {
            device_id: hex(&d),
            collection: c,
            seq,
            op_hash: hex(&h),
        };
        let state = SyncFile {
            chain: self
                .chain
                .as_ref()
                .map(|c| {
                    c.links()
                        .iter()
                        .map(|l| [b64(&l.payload), b64(&l.signature)])
                        .collect()
                })
                .unwrap_or_default(),
            feeds: self.feeds.entries().into_iter().map(feed).collect(),
            own: self
                .own
                .iter()
                .map(|(c, (seq, h))| FeedJ {
                    device_id: String::new(),
                    collection: c.clone(),
                    seq: *seq,
                    op_hash: hex(h),
                })
                .collect(),
            pending: self.pending.clone(),
            pulled: self.pulled.clone(),
            acked: self
                .acked
                .iter()
                .map(|((d, c), seq)| FeedJ {
                    device_id: d.clone(),
                    collection: c.clone(),
                    seq: *seq,
                    op_hash: String::new(),
                })
                .collect(),
            clock_ms: self.clock.0,
            clock_count: self.clock.1,
            seen_ms: self.seen_ms,
            cursor: self.cursor.clone(),
        };
        (
            serde_json::to_string(&keys).expect("serializable"),
            serde_json::to_string(&state).expect("serializable"),
        )
    }

    /// The account kept in these two files, its chain verified again from
    /// genesis.
    pub fn from_files(keys: &str, state: &str) -> Result<Account> {
        let k: KeysFile = serde_json::from_str(keys).map_err(|_| Error::Malformed("keys file"))?;
        let s: SyncFile = if state.is_empty() {
            SyncFile::default()
        } else {
            serde_json::from_str(state).map_err(|_| Error::Malformed("sync file"))?
        };
        let dsk = sig::signing_key(&array(&unb64(&k.dsk_seed)?, "dsk seed")?);
        let dxk = StaticSecret::from(array::<32>(&unb64(&k.dxk_private)?, "dxk")?);
        let mut a = Account::blank(
            canonical_origin(&k.origin)?,
            array(&unhex(&k.account_id)?, "account id")?,
            array(&unhex(&k.device_id)?, "device id")?,
            dsk,
            dxk,
        );
        if let Some(sec) = k.secrets {
            a.secrets = Some(AccountSecrets::decode(&unb64(&sec)?)?);
        }
        let links: Vec<(Vec<u8>, Vec<u8>)> = s
            .chain
            .iter()
            .map(|[p, sg]| Ok((unb64(p)?, unb64(sg)?)))
            .collect::<Result<_>>()?;
        if !links.is_empty() {
            a.chain = Some(Chain::verify(
                &a.account_id,
                links.iter().map(|(p, sg)| (&p[..], &sg[..])),
            )?);
        }
        for f in s.feeds {
            a.feeds.restore(
                &f.collection,
                &[FeedPoint {
                    device_id: array(&unhex(&f.device_id)?, "device id")?,
                    seq: f.seq,
                    op_hash: array(&unhex(&f.op_hash)?, "op hash")?,
                }],
            );
        }
        for f in s.own {
            a.own.insert(
                f.collection,
                (f.seq, array(&unhex(&f.op_hash)?, "op hash")?),
            );
        }
        for f in s.acked {
            a.acked.insert((f.device_id, f.collection), f.seq);
        }
        a.pending = s.pending;
        a.pulled = s.pulled;
        a.clock = (s.clock_ms, s.clock_count);
        a.seen_ms = s.seen_ms;
        a.cursor = s.cursor;
        Ok(a)
    }

    /// This device's DSK, for pairing.
    pub fn dsk(&self) -> &SigningKey {
        &self.dsk
    }
}

/// `SessionResponse` as `(token, expires_ms)`.
pub fn read_session(body: &[u8]) -> Result<(String, i64)> {
    let r = read(body)?;
    let token = r.string(1);
    if token.is_empty() {
        return Err(Error::Malformed("no token"));
    }
    Ok((token, r.u64(2) as i64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_are_canonical() {
        let ok = [
            ("https://Cloud.Example.org/", "https://cloud.example.org"),
            (
                "https://cloud.example.org:443/v1",
                "https://cloud.example.org",
            ),
            ("http://mac.local:8080", "http://mac.local:8080"),
            ("HTTP://192.168.1.5:80", "http://192.168.1.5"),
            ("https://[2001:DB8::1]:8443", "https://[2001:db8::1]:8443"),
        ];
        for (url, want) in ok {
            assert_eq!(canonical_origin(url).unwrap(), want, "{url}");
        }
        for bad in [
            "ftp://x",
            "https://",
            "https://u@h",
            "https://h:x",
            "cloud.example.org",
        ] {
            assert!(canonical_origin(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_account_writes_and_another_device_reads() {
        // Two devices of one account, joined by hand as pairing would, and
        // the ops travelling as the server would deliver them.
        let created = Account::create("http://localhost:8080", 1_000).unwrap();
        let mut a = created.account;
        let secrets = copy_secrets(a.secrets().unwrap());
        let aik = sig::signing_key(&secrets.aik_seed);
        let (b_id, b_dsk, b_dxk) = (
            random::<16>(),
            sig::generate_signing_key(),
            StaticSecret::from(random::<32>()),
        );
        let entry = Entry::new(
            &a.account_id,
            aik.verifying_key().as_bytes(),
            &b_id,
            &b_dsk,
            &recovery::x25519_public(&b_dxk),
            b"",
        )
        .unwrap();
        let link = a
            .chain()
            .unwrap()
            .write_add_device(&aik, &entry, 2_000)
            .unwrap();
        a.take_link(&link.payload, &link.signature).unwrap();
        let mut b = Account::joining(a.origin(), a.account_id, b_id, b_dsk, b_dxk);
        b.install(secrets);
        let page = {
            let mut e = Enc::new();
            for l in a.chain().unwrap().links() {
                e = e.bytes(
                    1,
                    &Enc::new()
                        .bytes(1, &l.payload)
                        .bytes(2, &l.signature)
                        .finish(),
                );
            }
            e.finish()
        };
        assert!(!b.take_chain_page(&page).unwrap());
        assert_eq!(
            b.chain().unwrap().head_hash(),
            a.chain().unwrap().head_hash()
        );

        a.write("likes", b"one", 3_000).unwrap();
        a.write("likes", b"two", 3_000).unwrap();
        let (push, n) = a.push_body().unwrap().unwrap();
        assert_eq!(n, 2);
        // The server's pull page, from the pushed ops, newest delivered first
        // to check feed order is restored.
        let ops: Vec<Vec<u8>> = read(&push)
            .unwrap()
            .all(1)
            .iter()
            .map(|o| o.to_vec())
            .collect();
        let mut pull = Enc::new();
        for o in ops.iter().rev() {
            let o = read(o).unwrap();
            let pulled = Enc::new()
                .bytes(1, &a.device_id)
                .bytes(2, o.bytes(1))
                .uint(3, o.u64(2))
                .uint(4, o.u64(3))
                .bytes(5, o.bytes(4))
                .finish();
            pull = pull.bytes(1, &pulled);
        }
        let pull = pull.bytes(2, b"2").finish();
        let got = b.take_pull(&pull, 4_000).unwrap();
        let changes: Vec<Vec<u8>> = got
            .changes
            .iter()
            .map(|c| unb64(&c.change).unwrap())
            .collect();
        assert_eq!(changes, vec![b"one".to_vec(), b"two".to_vec()]);
        assert!(got.changes[0].hlc_count < got.changes[1].hlc_count);
        assert_eq!(b.cursor(), "2");
        assert!(b.ack_body().is_some());
        b.acked();
        assert!(b.ack_body().is_none());
        a.pushed(n);
        assert_eq!(a.pending_count(), 0);

        // Both keep and load again as they were.
        let (k, s) = b.to_files();
        let again = Account::from_files(&k, &s).unwrap();
        assert_eq!(again.cursor(), "2");
        assert!(again.ack_body().is_none());
        assert_eq!(
            again.chain().unwrap().head_hash(),
            b.chain().unwrap().head_hash()
        );
        let (k, s) = a.to_files();
        let mut a2 = Account::from_files(&k, &s).unwrap();
        a2.write("likes", b"three", 5_000).unwrap();
        assert_eq!(a2.own["likes"].0, 3);
    }
}
