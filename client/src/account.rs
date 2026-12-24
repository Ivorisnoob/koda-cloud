//! One device's account: its keys, the account secrets, the verified chain,
//! the feeds it has applied, its own feeds and the ops waiting to be pushed,
//! and the request bodies of every call it makes.
//!
//! The app does the networking: it asks the account for a body, sends it,
//! and gives the answer back. Everything that is checked, signed, sealed or
//! opened happens here, through `koda-core`.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::SigningKey;
use koda_core::chain::{Chain, Entry, Link};
use koda_core::data::{self, Delivered, FeedPoint, Feeds, Keys, OpPayload, Received};
use koda_core::keys::{self, Applied};
use koda_core::label::{self, Label};
use koda_core::live;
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
/// Key updates fetched and not yet applied are bounded like a page of them
/// (keys.md, "Fetching"), several pages over.
const MAX_KEPT_UPDATES: usize = 4 * keys::MAX_UPDATES;

/// Senders whose self message counters are kept: an account has at most
/// 1000 active devices (server.md section 5).
const MAX_SELF_SEEN: usize = 1000;
/// A snapshot is due after this many ops of its collection, or this long
/// after the first of them (protocol.md section 4).
const SNAPSHOT_OPS: u64 = 1000;
const SNAPSHOT_AGE_MS: i64 = 7 * 24 * 60 * 60 * 1000;
/// Snapshot parts are 1 MiB, the last one less (sync.md, "Snapshots").
const SNAPSHOT_PART: usize = 1 << 20;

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

/// A key update fetched and not applied yet (keys.md). Sealed to this
/// device, so nothing secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct KeyUpdateJ {
    seq: u64,
    sealed: String,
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
    key_updates: Vec<KeyUpdateJ>,
    key_updates_after: u64,
    since_snapshot: Vec<SinceJ>,
    self_counter: u64,
    self_seen: Vec<SelfSeenJ>,
}

/// The highest self message counter accepted from one device (live.md).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SelfSeenJ {
    device_id: String,
    counter: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SinceJ {
    collection: String,
    ops: u64,
    first_ms: i64,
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
    /// Key updates fetched and not applied yet, as `(seq, sealed)`, and the
    /// seq to fetch after.
    key_updates: Vec<(u64, Vec<u8>)>,
    key_updates_after: u64,
    /// A link this device wrote that changes the secrets, and the secrets it
    /// moves to, until the server has it (or refuses it).
    staged: Option<Staged>,
    /// After `stale_epoch` on a push of several ops, push one at a time to
    /// find the first that the server did not store (keys.md).
    probe: bool,
    last_push: usize,
    /// Per collection, the ops applied or written since its last snapshot
    /// and when the first of them was.
    since_snapshot: BTreeMap<String, (u64, i64)>,
    /// A snapshot this device wrote, while its parts are uploaded.
    outgoing: Option<Outgoing>,
    /// A snapshot being restored, while its parts are downloaded.
    incoming: Option<Incoming>,
    /// The secrets with a new recovery key, until the server has it.
    replacing: Option<AccountSecrets>,
    /// The last counter this device used for a self message (live.md).
    self_counter: u64,
    /// The highest self message counter accepted from each other device.
    self_seen: BTreeMap<[u8; 16], u64>,
    /// How often a pull reached the end of the log since this was opened, and
    /// the collections it brought changes of that nobody took yet.
    pulls: u64,
    untaken: BTreeSet<String>,
    /// The server's clock minus this device's, from the live connection.
    server_offset_ms: i64,
}

struct Outgoing {
    collection: String,
    ciphertext: Vec<u8>,
}

struct Incoming {
    device_id: [u8; 16],
    collection: String,
    epoch: u64,
    heads: Vec<([u8; 16], u64)>,
    size: u64,
    parts: u32,
    data: Vec<u8>,
}

struct Staged {
    link: Link,
    /// The secrets a removal or rotation moves to; none for a rename.
    secrets: Option<AccountSecrets>,
}

/// Where this device's account secrets stand against its chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyState {
    /// The secrets are at the chain's epoch and AIK.
    Current,
    /// A link moved the epoch or the AIK and its key update has not been
    /// fetched: fetch the key updates (`GET /v1/key-updates`).
    Missing,
    /// No secrets or no chain yet.
    None,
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
            key_updates: Vec::new(),
            key_updates_after: 0,
            staged: None,
            probe: false,
            last_push: 0,
            since_snapshot: BTreeMap::new(),
            outgoing: None,
            incoming: None,
            replacing: None,
            self_counter: 0,
            self_seen: BTreeMap::new(),
            pulls: 0,
            untaken: BTreeSet::new(),
            server_offset_ms: 0,
        }
    }

    /// A new account with this device as its first: fresh device keys, AIK,
    /// AXK, ARK and recovery key, the genesis link, the sealed bundle and
    /// the registration signature for the server at `origin`.
    pub fn create(origin: &str, now_ms: i64) -> Result<Created> {
        Account::create_named(origin, None, now_ms)
    }

    /// [`Account::create`], with this device's label sealed into its genesis
    /// entry (chain.md, "Labels").
    pub fn create_named(origin: &str, label: Option<&Label>, now_ms: i64) -> Result<Created> {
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
        let sealed_label = match label {
            Some(l) => label::seal(&secrets.epochs[0], &account_id, 0, &device_id, l)?,
            None => Vec::new(),
        };
        let entry = Entry::new(
            &account_id,
            aik.verifying_key().as_bytes(),
            &device_id,
            &dsk,
            &recovery::x25519_public(&dxk),
            &sealed_label,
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

    /// Sets the chain a recovering device verified and was added to.
    pub(crate) fn set_chain(&mut self, chain: Chain) {
        self.chain = Some(chain);
    }

    // --- Replacing the recovery key, and deleting the account (recovery.md)

    /// A new recovery key for the account: its 24 words, to show once, and
    /// the `ReplaceRecoveryRequest` for `PUT /v1/recovery/bundle`, the bundle
    /// sealed to the new key and signed by the AIK, naming the key it
    /// replaces. The new words take effect with
    /// [`Account::recovery_replaced`], once the server has answered `204`.
    pub fn replace_recovery_body(&mut self) -> Result<(Zeroizing<String>, Vec<u8>)> {
        let (chain, secrets) = self.current()?;
        let rk = RecoveryKey::generate();
        let mut next = copy_secrets(secrets);
        next.rxk_public = recovery::x25519_public(&rk.sealing_key());
        next.rsk_public = rk.signing_key().verifying_key().to_bytes();
        let bundle = recovery::seal_bundle(chain, &next)?;
        let aik = sig::signing_key(&secrets.aik_seed);
        let msg = auth::replace_message(
            &self.sid,
            &self.account_id,
            &secrets.rsk_public,
            &next.rsk_public,
            &bundle,
        );
        let signature = sig::sign(&aik, sig::contexts::RECOVERY_REPLACE, &msg);
        let body = Enc::new()
            .bytes(1, &secrets.rsk_public)
            .bytes(2, &next.rsk_public)
            .bytes(3, &bundle)
            .bytes(4, &signature)
            .finish();
        self.replacing = Some(next);
        Ok((rk.words(), body))
    }

    /// The server replaced the recovery key: keep the new public halves, so
    /// later bundles are sealed to it.
    pub fn recovery_replaced(&mut self) -> Result<()> {
        let next = self
            .replacing
            .take()
            .ok_or(Error::Malformed("no recovery key is being replaced"))?;
        if let Some(s) = self.secrets.as_mut() {
            s.rxk_public = next.rxk_public;
            s.rsk_public = next.rsk_public;
        }
        Ok(())
    }

    /// The `DeleteAccountRequest` for a `ChallengeResponse` from
    /// `POST /v1/account/delete-challenge`: the challenge signed with this
    /// device's DSK, for `DELETE /v1/account`.
    pub fn delete_body(&self, challenge: &[u8]) -> Result<Vec<u8>> {
        let r = read(challenge)?;
        let nonce: [u8; 32] = array(r.bytes(1), "nonce")?;
        if r.bytes(3) != self.sid {
            return Err(Error::Conflict("the challenge is for another server"));
        }
        let msg = auth::delete_message(&self.sid, &self.account_id, &self.device_id, &nonce);
        let signature = sig::sign(&self.dsk, sig::contexts::ACCOUNT_DELETE, &msg);
        Ok(Enc::new().bytes(1, &nonce).bytes(2, &signature).finish())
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
                let label = self.label_of(&d.sealed_label, &d.device.id);
                serde_json::json!({
                    "device_id": hex(&d.device.id),
                    "name": label.as_ref().map(|l| l.name.clone()),
                    "platform": label.as_ref().map(|l| l.platform.clone()),
                    "added_seq": d.added_seq,
                    "added_ms": c.link(d.added_seq).map_or(0, |l| l.created_ms),
                    "active": d.removed_seq.is_none(),
                    "this_device": d.device.id == self.device_id,
                })
            })
            .collect()
    }

    // --- Key updates (keys.md)

    /// The `after` of `GET /v1/key-updates`.
    pub fn key_updates_after(&self) -> u64 {
        self.key_updates_after
    }

    /// Takes a page of `GetKeyUpdatesResponse` and keeps its updates for
    /// [`Account::apply_key_updates`]. Returns whether more pages wait.
    pub fn take_key_updates_page(&mut self, body: &[u8]) -> Result<bool> {
        let r = read(body)?;
        for u in r.all(1) {
            let u = read(u)?;
            let (seq, sealed) = (u.u64(1), u.bytes(2));
            if sealed.is_empty() || sealed.len() > keys::MAX_SEALED {
                return Err(Error::Malformed("key update size"));
            }
            if self.key_updates.iter().any(|(s, _)| *s == seq) {
                continue;
            }
            if self.key_updates.len() >= MAX_KEPT_UPDATES {
                return Err(Error::LimitReached("key updates waiting"));
            }
            self.key_updates.push((seq, sealed.to_vec()));
            self.key_updates_after = self.key_updates_after.max(seq);
        }
        Ok(r.u64(2) != 0)
    }

    /// Takes the fetched key updates of every link past the secrets this
    /// device holds, each checked against the verified chain. `Missing`
    /// means one is not fetched yet; fetch from
    /// [`Account::key_updates_after`] and apply again.
    pub fn apply_key_updates(&mut self) -> Result<KeyState> {
        let (Some(secrets), Some(chain)) = (self.secrets.as_mut(), self.chain.as_ref()) else {
            return Ok(KeyState::None);
        };
        match keys::apply_updates(
            secrets,
            chain,
            &self.device_id,
            &self.dxk,
            &self.key_updates,
        )? {
            Applied::Current => {
                self.key_updates.retain(|(s, _)| *s > chain.head_seq());
                Ok(KeyState::Current)
            }
            Applied::Missing(_) => Ok(KeyState::Missing),
        }
    }

    /// Where the secrets stand against the chain, without applying anything.
    pub fn key_state(&self) -> KeyState {
        match (&self.secrets, &self.chain) {
            (Some(s), Some(c)) if s.newest_epoch() == c.epoch() && s.aik_public() == c.aik() => {
                KeyState::Current
            }
            (Some(_), Some(_)) => KeyState::Missing,
            _ => KeyState::None,
        }
    }

    /// The key updates fetched, for pairing (a joining device applies them
    /// to the secrets it was given).
    pub fn fetched_key_updates(&self) -> &[(u64, Vec<u8>)] {
        &self.key_updates
    }

    /// This device's DXK, for pairing.
    pub fn dxk(&self) -> &StaticSecret {
        &self.dxk
    }

    // --- Removing a device and rotating the epoch (security.md section 9)

    fn current(&self) -> Result<(&Chain, &AccountSecrets)> {
        let chain = self.chain.as_ref().ok_or(Error::Malformed("no chain"))?;
        let secrets = self
            .secrets
            .as_ref()
            .ok_or(Error::Malformed("no account secrets"))?;
        if self.key_state() != KeyState::Current {
            return Err(Error::Conflict("take the key updates first"));
        }
        Ok((chain, secrets))
    }

    /// The `AppendChainRequest` for a link that changes the secrets: the
    /// link, the bundle re-sealed with the secrets it moves to, and one key
    /// update per device active after it. Keeps the link and those secrets
    /// staged until [`Account::chain_written`].
    fn stage(&mut self, link: Link, signer: &SigningKey, new_aik: bool) -> Result<Vec<u8>> {
        let (chain, secrets) = self.current()?;
        let ark: Zeroizing<[u8; 32]> = Zeroizing::new(random());
        let updates = keys::seal_updates(chain, &link, &ark, signer)?;
        let mut next = copy_secrets(secrets);
        next.epochs.push(ark);
        if new_aik {
            next.aik_seed = Zeroizing::new(signer.to_bytes());
        }
        let mut after = chain.clone();
        after.append(&link.payload, &link.signature)?;
        let bundle = recovery::seal_bundle(&after, &next)?;
        let chain_link = Enc::new()
            .bytes(1, &link.payload)
            .bytes(2, &link.signature)
            .finish();
        let mut body = Enc::new().bytes(1, &chain_link).bytes(2, &bundle);
        for u in updates {
            body = body.bytes(
                3,
                &Enc::new()
                    .bytes(1, &u.device_id)
                    .bytes(2, &u.sealed)
                    .finish(),
            );
        }
        self.staged = Some(Staged {
            link,
            secrets: Some(next),
        });
        Ok(body.finish())
    }

    /// The `AppendChainRequest` removing another device of the account: a
    /// fresh AIK, the next epoch's fresh ARK, the bundle and the key updates.
    /// Send it to `POST /v1/chain`, then call [`Account::chain_written`], or
    /// on any refusal [`Account::chain_refused`].
    pub fn remove_device_body(&mut self, device_id: &[u8; 16], now_ms: i64) -> Result<Vec<u8>> {
        let (chain, secrets) = self.current()?;
        let aik = sig::signing_key(&secrets.aik_seed);
        let new_aik = sig::generate_signing_key();
        let link = chain.write_remove_device(&aik, &self.device_id, device_id, &new_aik, now_ms)?;
        self.stage(link, &new_aik, true)
    }

    /// The `AppendChainRequest` moving the account to the next epoch, with a
    /// fresh ARK, as [`Account::remove_device_body`].
    pub fn rotate_epoch_body(&mut self, now_ms: i64) -> Result<Vec<u8>> {
        let (chain, secrets) = self.current()?;
        let aik = sig::signing_key(&secrets.aik_seed);
        let link = chain.write_rotate_epoch(&aik, now_ms)?;
        self.stage(link, &aik, false)
    }

    /// The server stored the staged link: append it and take the secrets it
    /// moves to. If the answer was lost, the device finds the link in the
    /// chain and its own key update on the server instead.
    pub fn chain_written(&mut self) -> Result<()> {
        let s = self
            .staged
            .take()
            .ok_or(Error::Malformed("no link is staged"))?;
        let chain = self.chain.as_mut().ok_or(Error::Malformed("no chain"))?;
        match chain.link(s.link.seq) {
            Some(l) if l.hash == s.link.hash => {}
            Some(_) => return Err(Error::Conflict("another link took the staged one's place")),
            None => {
                chain.append(&s.link.payload, &s.link.signature)?;
            }
        }
        let have = self
            .secrets
            .as_ref()
            .map_or(0, AccountSecrets::newest_epoch);
        if let Some(next) = s.secrets.filter(|n| n.newest_epoch() > have) {
            self.secrets = Some(next);
        }
        Ok(())
    }

    /// The `AppendChainRequest` giving `device_id`, an active device, the
    /// label `name` and `platform`, sealed under the current epoch (chain.md,
    /// "Labels"): this device names itself after it joins, and any device may
    /// rename another. As [`Account::remove_device_body`], it is staged until
    /// [`Account::chain_written`].
    pub fn rename_body(
        &mut self,
        device_id: &[u8; 16],
        name: &str,
        platform: &str,
        now_ms: i64,
    ) -> Result<Vec<u8>> {
        let (chain, secrets) = self.current()?;
        let epoch = chain.epoch();
        let ark = KeyView(&self.account_id, secrets)
            .ark(epoch)
            .copied()
            .ok_or(Error::Malformed("no key for the current epoch"))?;
        let sealed = label::seal(
            &ark,
            &self.account_id,
            epoch,
            device_id,
            &Label {
                name: name.to_owned(),
                platform: platform.to_owned(),
            },
        )?;
        let aik = sig::signing_key(&secrets.aik_seed);
        let link = chain.write_rename_device(&aik, device_id, &sealed, now_ms)?;
        let chain_link = Enc::new()
            .bytes(1, &link.payload)
            .bytes(2, &link.signature)
            .finish();
        let body = Enc::new().bytes(1, &chain_link).finish();
        self.staged = Some(Staged {
            link,
            secrets: None,
        });
        Ok(body)
    }

    /// A device's label, opened with the epochs this device holds; none when
    /// it has none or it cannot be read.
    fn label_of(&self, sealed: &[u8], device_id: &[u8; 16]) -> Option<Label> {
        let secrets = self.secrets.as_ref()?;
        label::open(&KeyView(&self.account_id, secrets), device_id, sealed)
            .ok()
            .flatten()
    }

    /// The server refused the staged link: drop it and the secrets it would
    /// have moved to.
    pub fn chain_refused(&mut self) {
        self.staged = None;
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
        self.count_op(collection, now_ms);
        Ok((hlc_ms, hlc_count))
    }

    /// The next `PushRequest` and how many ops it carries, or none when
    /// nothing waits. After `stale_epoch` on a push of several ops it
    /// carries one op at a time (keys.md, "After `stale_epoch`").
    pub fn push_body(&mut self) -> Result<Option<(Vec<u8>, usize)>> {
        let limit = if self.probe { 1 } else { PUSH_OPS };
        let mut e = Enc::new();
        let (mut n, mut size) = (0, 0);
        for p in &self.pending {
            let ct = unb64(&p.ciphertext)?;
            if n == limit || (n > 0 && size + ct.len() > PUSH_BYTES) {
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
        self.last_push = n;
        Ok((n > 0).then(|| (e.finish(), n)))
    }

    /// The last push was refused with `stale_epoch`: the account moved to a
    /// new epoch while ops waited. Take the chain and the key updates first.
    /// If that push carried one op, it and every op after it were never
    /// stored: they are written again under the current epoch and `true` is
    /// returned. Otherwise some of the first may be stored under the old
    /// epoch (a lost answer), so the next pushes carry one op at a time
    /// until one is refused again.
    pub fn push_stale(&mut self) -> Result<bool> {
        if self.probe || self.last_push <= 1 {
            // The server refused the first waiting op's epoch, so the chain
            // has moved past it; a chain that has not is behind.
            let epoch = self.chain.as_ref().map(Chain::epoch);
            if self.pending.first().map(|p| p.epoch) == epoch {
                return Err(Error::Conflict("fetch the chain and the key updates first"));
            }
            self.reseal()?;
            self.probe = false;
            Ok(true)
        } else {
            self.probe = true;
            Ok(false)
        }
    }

    /// Writes every waiting op again under the current epoch, from the first
    /// one of each feed that is not under it: same seq, change, clock and
    /// `seen`, the current chain head, a fresh nonce, and each `prev_hash`
    /// the hash of the op before it as written again.
    fn reseal(&mut self) -> Result<()> {
        let (chain, secrets) = self.current()?;
        let epoch = chain.epoch();
        let (head_seq, head_hash) = (chain.head_seq(), chain.head_hash());
        let view = KeyView(&self.account_id, secrets);
        let ark = view
            .ark(epoch)
            .ok_or(Error::Malformed("no key for the current epoch"))?;
        let mut rewritten: BTreeMap<String, [u8; 32]> = BTreeMap::new();
        let mut out = Vec::with_capacity(self.pending.len());
        for p in &self.pending {
            if p.epoch == epoch && !rewritten.contains_key(&p.collection) {
                out.push(p.clone());
                continue;
            }
            let ct = unb64(&p.ciphertext)?;
            let d = Delivered {
                device_id: &self.device_id,
                collection: &p.collection,
                seq: p.seq,
                epoch: p.epoch,
            };
            let old = data::open_own_op(&view, &d, &ct)?;
            let op = OpPayload {
                epoch,
                chain_seq: head_seq,
                chain_hash: head_hash,
                prev_hash: rewritten.get(&p.collection).copied().or(old.prev_hash),
                ..old
            };
            let ck = data::collection_key(ark, &self.account_id, epoch, &p.collection);
            let ct = data::write_op(&self.dsk, &ck, &op)?;
            rewritten.insert(p.collection.clone(), data::op_hash(&op.encode()));
            out.push(Pending {
                collection: p.collection.clone(),
                seq: p.seq,
                epoch,
                ciphertext: b64(&ct),
            });
        }
        for (c, h) in rewritten {
            if let Some(own) = self.own.get_mut(&c) {
                own.1 = h;
            }
        }
        self.pending = out;
        Ok(())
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
        self.pulls += u64::from(!out.has_more);
        Ok(out)
    }

    /// How often a pull reached the end of the log since this was opened.
    pub fn pulls(&self) -> u64 {
        self.pulls
    }

    /// Whether pulled changes of a collection still wait to be merged.
    pub fn is_untaken(&self, collection: &str) -> bool {
        self.untaken.contains(collection)
    }

    /// The pulled changes of a collection were merged.
    pub fn taken(&mut self, collection: &str) {
        self.untaken.remove(collection);
    }

    /// Whether changes of a collection wait to be pushed.
    pub fn is_pending(&self, collection: &str) -> bool {
        self.pending.iter().any(|p| p.collection == collection)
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
        let mut counted = Vec::new();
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
                // An op a restored snapshot covers, or one applied before
                // and delivered again: nothing to do (data.md, "Receiving a
                // snapshot").
                if self
                    .feeds
                    .last(&device_id, &p.collection)
                    .is_some_and(|(seq, _)| seq >= p.seq)
                {
                    continue;
                }
                let d = Delivered {
                    device_id: &device_id,
                    collection: &p.collection,
                    seq: p.seq,
                    epoch: p.epoch,
                };
                match data::receive_op(&keys, chain, &mut self.feeds, &d, &ct) {
                    Ok(Received::Applied { op, .. }) => {
                        progressed = true;
                        counted.push(op.collection.clone());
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
        for c in counted {
            self.count_op(&c, now_ms);
            self.untaken.insert(c);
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

    // --- Snapshots (sync.md, "Snapshots"; collections.md, "Snapshots")

    fn count_op(&mut self, collection: &str, now_ms: i64) {
        let e = self
            .since_snapshot
            .entry(collection.to_owned())
            .or_insert((0, now_ms));
        e.0 = e.0.saturating_add(1);
    }

    /// The collections due a snapshot: about 1,000 ops applied or written
    /// since the last one, or a week since the first of them.
    pub fn snapshot_due(&self, now_ms: i64) -> Vec<String> {
        self.since_snapshot
            .iter()
            .filter(|(_, (n, first))| {
                *n >= SNAPSHOT_OPS || (*n > 0 && now_ms - first >= SNAPSHOT_AGE_MS)
            })
            .map(|(c, _)| c.clone())
            .collect()
    }

    /// The `CreateSnapshotRequest` for a snapshot of `collection` whose
    /// state is `body` (collections.md, "Snapshots"), as the app holds it
    /// after merging every change this device returned and wrote. Seals it
    /// under the current epoch, with the heads of every feed of the
    /// collection this device has applied and its own, and keeps it for
    /// [`Account::snapshot_part`].
    pub fn snapshot_body(&mut self, collection: &str, body: &[u8], now_ms: i64) -> Result<Vec<u8>> {
        if !data::valid_collection(collection) {
            return Err(Error::Malformed("collection"));
        }
        if self.pending.iter().any(|p| p.collection == collection) {
            return Err(Error::Conflict("push the collection's waiting ops first"));
        }
        let mut heads: Vec<FeedPoint> = self
            .feeds
            .entries()
            .into_iter()
            .filter(|(d, c, _, _)| c == collection && *d != self.device_id)
            .map(|(device_id, _, seq, op_hash)| FeedPoint {
                device_id,
                seq,
                op_hash,
            })
            .collect();
        if let Some(&(seq, op_hash)) = self.own.get(collection) {
            heads.push(FeedPoint {
                device_id: self.device_id,
                seq,
                op_hash,
            });
        }
        if heads.is_empty() {
            return Err(Error::Conflict("nothing to snapshot"));
        }
        if heads.len() > data::MAX_POINTS {
            return Err(Error::LimitReached("snapshot heads"));
        }
        let (chain, secrets) = self.current()?;
        let epoch = chain.epoch();
        let view = KeyView(&self.account_id, secrets);
        let ark = view
            .ark(epoch)
            .ok_or(Error::Malformed("no key for the current epoch"))?;
        let ck = data::collection_key(ark, &self.account_id, epoch, collection);
        let (chain_seq, chain_hash) = (chain.head_seq(), chain.head_hash());
        let (hlc_ms, hlc_count) = self.tick(now_ms);
        let snap = data::SnapshotPayload {
            account_id: self.account_id,
            device_id: self.device_id,
            collection: collection.to_owned(),
            epoch,
            chain_seq,
            chain_hash,
            hlc_ms,
            hlc_count,
            heads: heads.clone(),
            body_size: 0,
            body_hash: [0; 32],
        };
        let ciphertext = data::write_snapshot(&self.dsk, &ck, &snap, body)?;
        let parts = ciphertext.len().div_ceil(SNAPSHOT_PART);
        let mut e = Enc::new().bytes(1, collection.as_bytes()).uint(2, epoch);
        for h in &heads {
            e = e.bytes(
                3,
                &Enc::new()
                    .bytes(1, &h.device_id)
                    .bytes(2, collection.as_bytes())
                    .uint(3, h.seq)
                    .finish(),
            );
        }
        let req = e
            .uint(4, ciphertext.len() as u64)
            .uint(5, parts as u64)
            .finish();
        self.outgoing = Some(Outgoing {
            collection: collection.to_owned(),
            ciphertext,
        });
        Ok(req)
    }

    /// How many parts the snapshot being uploaded has.
    pub fn snapshot_parts(&self) -> u32 {
        self.outgoing
            .as_ref()
            .map_or(0, |o| o.ciphertext.len().div_ceil(SNAPSHOT_PART) as u32)
    }

    /// The `SnapshotPart` body of part `n` (from 1) of the snapshot being
    /// uploaded, for `PUT /v1/sync/snapshots/{id}/parts/{n}`.
    pub fn snapshot_part(&self, n: u32) -> Result<Vec<u8>> {
        let o = self
            .outgoing
            .as_ref()
            .ok_or(Error::Malformed("no snapshot is being uploaded"))?;
        let part = o
            .ciphertext
            .chunks(SNAPSHOT_PART)
            .nth(
                (n as usize)
                    .checked_sub(1)
                    .ok_or(Error::Malformed("part"))?,
            )
            .ok_or(Error::Malformed("part"))?;
        Ok(Enc::new().bytes(1, part).finish())
    }

    /// The server completed the snapshot: the count of ops since the last
    /// one starts again.
    pub fn snapshot_uploaded(&mut self) {
        if let Some(o) = self.outgoing.take() {
            self.since_snapshot.remove(&o.collection);
        }
    }

    /// From a `ListSnapshotsResponse`, the current snapshot of `collection`
    /// to restore, as `(snapshot_id, parts)`: the newest, when this device
    /// has applied nothing of the collection from any other device. Keeps
    /// its listing for [`Account::snapshot_take_part`].
    pub fn snapshot_pick(
        &mut self,
        list: &[u8],
        collection: &str,
    ) -> Result<Option<([u8; 16], u32)>> {
        let applied = self
            .feeds
            .entries()
            .iter()
            .any(|(d, c, _, _)| c == collection && *d != self.device_id);
        if applied {
            return Ok(None);
        }
        let r = read(list)?;
        for s in r.all(1) {
            let s = read(s)?;
            if s.string(3) != collection {
                continue;
            }
            let id: [u8; 16] = array(s.bytes(1), "snapshot id")?;
            let mut heads = Vec::new();
            for h in s.all(5) {
                let h = read(h)?;
                heads.push((array::<16>(h.bytes(1), "device id")?, h.u64(3)));
            }
            let (size, parts) = (s.u64(6), s.u64(7));
            if size == 0 || size > data::MAX_SNAPSHOT_CIPHERTEXT as u64 || parts == 0 || parts > 64
            {
                return Err(Error::Malformed("snapshot listing"));
            }
            self.incoming = Some(Incoming {
                device_id: array(s.bytes(2), "device id")?,
                collection: collection.to_owned(),
                epoch: s.u64(4),
                heads,
                size,
                parts: parts as u32,
                data: Vec::new(),
            });
            return Ok(Some((id, parts as u32)));
        }
        Ok(None)
    }

    /// Takes the `SnapshotPart` of part `n` of the snapshot being restored;
    /// parts come in order, from 1.
    pub fn snapshot_take_part(&mut self, n: u32, body: &[u8]) -> Result<()> {
        let i = self
            .incoming
            .as_mut()
            .ok_or(Error::Malformed("no snapshot is being restored"))?;
        let done = i.data.len().div_ceil(SNAPSHOT_PART) as u32;
        if n != done + 1 || n > i.parts {
            return Err(Error::Malformed("snapshot part out of order"));
        }
        let data = read(body)?.bytes(1).to_vec();
        if data.is_empty()
            || data.len() > SNAPSHOT_PART
            || i.data.len() + data.len() > i.size as usize
        {
            return Err(Error::Malformed("snapshot part size"));
        }
        i.data.extend_from_slice(&data);
        Ok(())
    }

    /// Verifies the snapshot whose parts were taken (data.md, "Receiving a
    /// snapshot") and restores its heads, so ops they cover are skipped.
    /// Returns its collection and body, for the app to apply as
    /// collections.md, "Snapshots" says.
    pub fn snapshot_restore(&mut self) -> Result<(String, Zeroizing<Vec<u8>>)> {
        let i = self
            .incoming
            .take()
            .ok_or(Error::Malformed("no snapshot is being restored"))?;
        if i.data.len() as u64 != i.size {
            return Err(Error::Malformed("snapshot parts missing"));
        }
        let (secrets, chain) = (
            self.secrets
                .as_ref()
                .ok_or(Error::Malformed("no account secrets"))?,
            self.chain.as_ref().ok_or(Error::Malformed("no chain"))?,
        );
        let d = Delivered {
            device_id: &i.device_id,
            collection: &i.collection,
            seq: 0,
            epoch: i.epoch,
        };
        let r = data::receive_snapshot(
            &KeyView(&self.account_id, secrets),
            chain,
            &d,
            &i.heads,
            &i.data,
        )?;
        self.feeds.restore(&i.collection, &r.snapshot.heads);
        Ok((i.collection, r.body))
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
            key_updates: self
                .key_updates
                .iter()
                .map(|(seq, s)| KeyUpdateJ {
                    seq: *seq,
                    sealed: b64(s),
                })
                .collect(),
            key_updates_after: self.key_updates_after,
            since_snapshot: self
                .since_snapshot
                .iter()
                .map(|(c, (n, first))| SinceJ {
                    collection: c.clone(),
                    ops: *n,
                    first_ms: *first,
                })
                .collect(),
            self_counter: self.self_counter,
            self_seen: self
                .self_seen
                .iter()
                .map(|(d, counter)| SelfSeenJ {
                    device_id: hex(d),
                    counter: *counter,
                })
                .collect(),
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
        for u in s.key_updates.into_iter().take(MAX_KEPT_UPDATES) {
            a.key_updates.push((u.seq, unb64(&u.sealed)?));
        }
        a.key_updates_after = s.key_updates_after;
        for f in s.since_snapshot {
            a.since_snapshot.insert(f.collection, (f.ops, f.first_ms));
        }
        a.self_counter = s.self_counter;
        for f in s.self_seen.into_iter().take(MAX_SELF_SEEN) {
            a.self_seen
                .insert(array(&unhex(&f.device_id)?, "device id")?, f.counter);
        }
        Ok(a)
    }

    // --- The live connection (live.md)

    /// Takes the server's clock from a welcome or a clock exchange: the
    /// server's clock minus this device's.
    pub fn set_server_offset(&mut self, offset_ms: i64) {
        self.server_offset_ms = offset_ms;
    }

    /// This device's estimate of the server's clock at `now_ms`.
    pub fn server_now(&self, now_ms: i64) -> i64 {
        now_ms.saturating_add(self.server_offset_ms)
    }

    /// Signs, numbers and seals a self message under the current epoch's
    /// `PK(e)`. Keep the state file after it: it holds the counter.
    pub fn seal_self(&mut self, body: live::Body, now_ms: i64) -> Result<Vec<u8>> {
        let (chain, secrets) = self.current()?;
        let epoch = chain.epoch();
        let view = KeyView(&self.account_id, secrets);
        let ark = view
            .ark(epoch)
            .ok_or(Error::Malformed("no key for the epoch"))?;
        let pk = live::presence_key(ark, &self.account_id, epoch);
        let counter = live::next_counter(self.self_counter, now_ms);
        let msg = live::SelfPayload {
            account_id: self.account_id,
            device_id: self.device_id,
            epoch,
            chain_seq: chain.head_seq(),
            chain_hash: chain.head_hash(),
            counter,
            sent_ms: self.server_now(now_ms).max(0),
            body,
        };
        let ct = live::write_self(&self.dsk, &pk, &msg)?;
        self.self_counter = counter;
        Ok(ct)
    }

    /// Opens a self message from `from` and records its counter. Keep the
    /// state file before carrying out a command or handoff state, so it
    /// cannot be carried out twice.
    pub fn open_self(
        &mut self,
        from: &[u8; 16],
        ct: &[u8],
        now_ms: i64,
    ) -> Result<live::SelfPayload> {
        let (chain, secrets) = self.current()?;
        let r = live::Receiver {
            me: &self.device_id,
            head: chain.head_seq(),
            last_counter: self.self_seen.get(from).copied().unwrap_or(0),
            now_server_ms: self.server_now(now_ms),
        };
        let msg = live::receive_self(&KeyView(&self.account_id, secrets), chain, &r, from, ct)?;
        if self.self_seen.len() < MAX_SELF_SEEN || self.self_seen.contains_key(from) {
            self.self_seen.insert(*from, msg.counter);
        }
        Ok(msg)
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

/// What `GET /v1/account` says about the account's plan: its name, its
/// limits, what is used, and whether this device is past the device limit.
/// The apps show it as the server says it; nothing here checks a plan.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// The plan's name in the server's configuration, such as `free`.
    pub plan: String,
    /// What the plan allows.
    pub limits: Limits,
    /// Active devices in the chain.
    pub devices: u64,
    /// Blob ciphertext held.
    pub blob_bytes: u64,
    /// Op and snapshot ciphertext held.
    pub sync_bytes: u64,
    /// This device is past the device limit and may only pull.
    pub read_only: bool,
    /// Every active device, in the order added, with when it last signed in.
    pub seen: Vec<Sighting>,
}

/// When a device last opened a session, for offering to remove one not seen
/// for a long time.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Sighting {
    /// The device.
    pub device_id: [u8; 16],
    /// Milliseconds since the Unix epoch; 0 when it never has.
    pub last_seen_ms: i64,
}

/// No account has more active devices (sync.md, key updates).
const MAX_SIGHTINGS: usize = 1000;

/// `Limits` as the server sends it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Limits {
    /// Active devices.
    pub devices: u64,
    /// Days of restore points kept.
    pub restore_days: u64,
    /// Blob storage, in bytes.
    pub blob_bytes: u64,
    /// Sync storage (ops and snapshots), in bytes.
    pub sync_bytes: u64,
    /// People in one room.
    pub room_size: u64,
    /// Rooms open at once.
    pub open_rooms: u64,
    /// Whether the server's smart features are on.
    pub server_smart_features: bool,
    /// Channels watched for upload alerts.
    pub upload_alerts_channels: u64,
}

/// `AccountInfo` as a `Usage`. Unsigned, so read leniently: a newer
/// server's extra fields are skipped.
pub fn read_usage(body: &[u8]) -> Result<Usage> {
    let r = read(body)?;
    let limits = read(r.bytes(3))?;
    let usage = read(r.bytes(4))?;
    Ok(Usage {
        plan: r.string(2),
        limits: Limits {
            devices: limits.u64(1),
            restore_days: limits.u64(2),
            blob_bytes: limits.u64(3),
            sync_bytes: limits.u64(8),
            room_size: limits.u64(4),
            open_rooms: limits.u64(5),
            server_smart_features: limits.u64(6) != 0,
            upload_alerts_channels: limits.u64(7),
        },
        devices: usage.u64(1),
        blob_bytes: usage.u64(2),
        sync_bytes: usage.u64(3),
        read_only: r.u64(7) != 0,
        seen: read_sightings(&r.all(8))?,
    })
}

fn read_sightings(all: &[&[u8]]) -> Result<Vec<Sighting>> {
    if all.len() > MAX_SIGHTINGS {
        return Err(Error::Malformed("too many devices"));
    }
    all.iter()
        .map(|s| {
            let s = read(s)?;
            Ok(Sighting {
                device_id: array(s.bytes(1), "device id")?,
                last_seen_ms: i64::try_from(s.u64(2)).unwrap_or(0),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two devices of one account, joined by hand as pairing would.
    fn two_devices() -> (Account, Account) {
        let mut a = Account::create("http://localhost:8080", 1_000)
            .unwrap()
            .account;
        let b = join(&mut a);
        (a, b)
    }

    /// A new device on `a`'s account, added by `a` and given its secrets.
    fn join(a: &mut Account) -> Account {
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
        b.take_chain_page(&chain_page(a)).unwrap();
        b
    }

    fn name_of(a: &Account, id: &[u8; 16]) -> serde_json::Value {
        a.devices()
            .into_iter()
            .find(|d| d["device_id"] == hex(id))
            .unwrap()["name"]
            .clone()
    }

    #[test]
    fn usage_reads_the_account_info() {
        let limits = Enc::new()
            .uint(1, 3)
            .uint(2, 7)
            .uint(3, 50 << 20)
            .uint(4, 2)
            .uint(5, 1)
            .uint(8, 50 << 20)
            .finish();
        let usage = Enc::new().uint(1, 2).uint(3, 123_456).finish();
        let phone = Enc::new()
            .bytes(1, &[1; 16])
            .uint(2, 1_700_000_000_000)
            .finish();
        let unseen = Enc::new().bytes(1, &[2; 16]).finish();
        let body = Enc::new()
            .bytes(1, &[9; 16])
            .bytes(2, b"free")
            .bytes(3, &limits)
            .bytes(4, &usage)
            .uint(5, 4)
            .uint(6, 1)
            .uint(7, 1)
            .bytes(8, &phone)
            .bytes(8, &unseen)
            .uint(99, 5)
            .finish();
        let u = read_usage(&body).unwrap();
        assert_eq!(u.plan, "free");
        assert_eq!(u.limits.devices, 3);
        assert_eq!(u.limits.restore_days, 7);
        assert_eq!(u.limits.sync_bytes, 50 << 20);
        assert!(!u.limits.server_smart_features);
        assert_eq!((u.devices, u.blob_bytes, u.sync_bytes), (2, 0, 123_456));
        assert!(u.read_only);
        assert_eq!(
            u.seen,
            [
                Sighting {
                    device_id: [1; 16],
                    last_seen_ms: 1_700_000_000_000
                },
                Sighting {
                    device_id: [2; 16],
                    last_seen_ms: 0
                },
            ]
        );
        let short_id = Enc::new().bytes(1, &[1; 15]).finish();
        assert!(read_usage(&Enc::new().bytes(8, &short_id).finish()).is_err());
        assert_eq!(read_usage(&[]).unwrap(), Usage::default());
        assert!(read_usage(&[0x0a, 0x05]).is_err());
    }

    #[test]
    fn devices_are_named_in_the_chain() {
        let phone = Label {
            name: "Phone".into(),
            platform: "android".into(),
        };
        let mut a = Account::create_named("http://localhost:8080", Some(&phone), 1_000)
            .unwrap()
            .account;
        assert_eq!(name_of(&a, &a.device_id()), "Phone");
        let mut b = join(&mut a);
        assert!(
            name_of(&b, &b.device_id()).is_null(),
            "a new device joins unnamed"
        );

        // B names itself after it joins; A reads it from the chain.
        let body = b
            .rename_body(&b.device_id(), "Laptop", "windows", 2_000)
            .unwrap();
        assert!(
            read(&body).unwrap().bytes(2).is_empty(),
            "no bundle with a rename"
        );
        b.chain_written().unwrap();
        assert_eq!(name_of(&b, &b.device_id()), "Laptop");
        a.take_chain_page(&chain_page(&b)).unwrap();
        let shown = a.devices();
        let laptop = shown
            .iter()
            .find(|d| d["device_id"] == hex(&b.device_id()))
            .unwrap();
        assert_eq!(
            (laptop["name"].as_str(), laptop["platform"].as_str()),
            (Some("Laptop"), Some("windows"))
        );

        // Names written under epoch 0 still read after a rotation.
        a.rotate_epoch_body(3_000).unwrap();
        a.chain_written().unwrap();
        assert_eq!(name_of(&a, &b.device_id()), "Laptop");
        assert!(
            a.rename_body(&b.device_id(), "", "", 4_000).is_err(),
            "a name is not empty"
        );
        assert!(
            a.rename_body(&b.device_id(), &"x".repeat(65), "", 4_000)
                .is_err()
        );
    }

    #[test]
    fn a_new_device_restores_a_snapshot_and_pulls_what_follows() {
        let (mut a, mut b) = two_devices();
        a.write("history", b"one", 2_000).unwrap();
        a.write("history", b"two", 2_000).unwrap();
        let (a_ops, _) = a.push_body().unwrap().unwrap();
        a.pushed(2);
        b.take_pull(&pull_page(&a, &a_ops), 3_000).unwrap();
        b.write("history", b"three", 3_000).unwrap();
        let (b_ops, _) = b.push_body().unwrap().unwrap();
        b.pushed(1);
        a.take_pull(&pull_page(&b, &b_ops), 4_000).unwrap();
        assert_eq!(a.snapshot_due(4_000), Vec::<String>::new());
        assert_eq!(
            a.snapshot_due(4_000 + SNAPSHOT_AGE_MS),
            vec!["history".to_owned()]
        );

        // A snapshots: its own feed at 2 and B's at 1.
        let state = br#"{"items":[]}"#;
        let req = a.snapshot_body("history", state, 5_000).unwrap();
        let r = read(&req).unwrap();
        assert_eq!(
            (r.string(1), r.all(3).len(), a.snapshot_parts()),
            ("history".to_owned(), 2, 1)
        );
        let part = a.snapshot_part(1).unwrap();
        assert!(a.snapshot_part(2).is_err());
        a.snapshot_uploaded();
        assert!(a.snapshot_due(4_000 + SNAPSHOT_AGE_MS).is_empty());

        // The server's listing of it, as GET /v1/sync/snapshots gives it.
        let id = [0x5a; 16];
        let mut info = Enc::new()
            .bytes(1, &id)
            .bytes(2, &a.device_id)
            .bytes(3, b"history")
            .uint(4, 0);
        for h in r.all(3) {
            info = info.bytes(5, h);
        }
        let info = info.uint(6, r.u64(4)).uint(7, r.u64(5)).finish();
        let list = Enc::new().bytes(1, &info).finish();

        // C joins, restores, and skips the ops the snapshot covers.
        let mut c = join(&mut a);
        assert!(c.snapshot_pick(&list, "likes").unwrap().is_none());
        assert_eq!(c.snapshot_pick(&list, "history").unwrap(), Some((id, 1)));
        assert!(c.snapshot_restore().is_err(), "parts first");
        c.snapshot_pick(&list, "history").unwrap();
        assert!(c.snapshot_take_part(2, &part).is_err());
        c.snapshot_take_part(1, &part).unwrap();
        let (coll, body) = c.snapshot_restore().unwrap();
        assert_eq!((coll.as_str(), body.as_slice()), ("history", &state[..]));
        let mut all = pull_page(&a, &a_ops);
        all.extend(pull_page(&b, &b_ops));
        let got = c.take_pull(&all, 6_000).unwrap();
        assert_eq!((got.changes.len(), got.refused), (0, 0));
        // With history applied, C picks no snapshot of it again.
        assert!(c.snapshot_pick(&list, "history").unwrap().is_none());

        // What follows the heads applies.
        b.write("history", b"four", 7_000).unwrap();
        let (more, _) = b.push_body().unwrap().unwrap();
        let got = c.take_pull(&pull_page(&b, &more), 7_000).unwrap();
        assert_eq!((changes(&got), got.refused), (vec![b"four".to_vec()], 0));

        // A snapshot waits for the collection's own ops to be pushed.
        b.write("history", b"five", 8_000).unwrap();
        assert!(b.snapshot_body("history", state, 8_000).is_err());
    }

    /// `GetChainResponse` with every link of `a`'s chain.
    fn chain_page(a: &Account) -> Vec<u8> {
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
    }

    /// What the server keeps of an `AppendChainRequest`: the key update for
    /// `device`, as a `GetKeyUpdatesResponse`, and how many updates it had.
    fn key_page(append: &[u8], device: &[u8; 16]) -> (Vec<u8>, usize) {
        let r = read(append).unwrap();
        let seq = read(read(r.bytes(1)).unwrap().bytes(1)).unwrap().u64(3);
        assert!(!r.bytes(2).is_empty(), "the bundle travels with the link");
        let updates = r.all(3);
        let mut e = Enc::new();
        for u in &updates {
            let u = read(u).unwrap();
            if u.bytes(1) == device {
                e = e.bytes(1, &Enc::new().uint(1, seq).bytes(2, u.bytes(2)).finish());
            }
        }
        (e.finish(), updates.len())
    }

    /// The `PullResponse` the server gives another device for these ops of
    /// `writer`.
    fn pull_page(writer: &Account, push: &[u8]) -> Vec<u8> {
        let mut e = Enc::new();
        for o in read(push).unwrap().all(1) {
            let o = read(o).unwrap();
            e = e.bytes(
                1,
                &Enc::new()
                    .bytes(1, &writer.device_id)
                    .bytes(2, o.bytes(1))
                    .uint(3, o.u64(2))
                    .uint(4, o.u64(3))
                    .bytes(5, o.bytes(4))
                    .finish(),
            );
        }
        e.finish()
    }

    fn changes(p: &Pulls) -> Vec<Vec<u8>> {
        p.changes
            .iter()
            .map(|c| unb64(&c.change).unwrap())
            .collect()
    }

    #[test]
    fn rotations_reach_the_other_device_and_waiting_ops_are_written_again() {
        let (mut a, mut b) = two_devices();
        // B has an op waiting under epoch 0 when A rotates.
        b.write("likes", b"x", 3_000).unwrap();
        let rotate = a.rotate_epoch_body(3_000).unwrap();
        let (page, n) = key_page(&rotate, &b.device_id);
        assert_eq!(n, 2, "one update per device, the writer's own included");
        assert_eq!(
            a.key_state(),
            KeyState::Current,
            "nothing changes until the server has it"
        );
        a.chain_written().unwrap();
        assert_eq!(
            (a.chain().unwrap().epoch(), a.key_state()),
            (1, KeyState::Current)
        );

        // B pushes, and the server refuses it: the epoch moved. B fetches
        // the chain, then its key update, then writes the op again.
        let (_, count) = b.push_body().unwrap().unwrap();
        assert_eq!(count, 1);
        assert!(b.push_stale().is_err(), "the keys first");
        b.take_chain_page(&chain_page(&a)).unwrap();
        assert_eq!(b.key_state(), KeyState::Missing);
        assert_eq!(b.apply_key_updates().unwrap(), KeyState::Missing);
        assert_eq!(b.key_updates_after(), 0);
        assert!(!b.take_key_updates_page(&page).unwrap());
        assert_eq!(b.key_updates_after(), 2);
        assert_eq!(b.apply_key_updates().unwrap(), KeyState::Current);
        assert!(b.push_stale().unwrap());
        let (push, _) = b.push_body().unwrap().unwrap();
        b.pushed(1);
        let got = a.take_pull(&pull_page(&b, &push), 4_000).unwrap();
        assert_eq!((changes(&got), got.refused), (vec![b"x".to_vec()], 0));

        // Two more ops; the server stored the first before A rotated again,
        // and its answer was lost.
        b.write("likes", b"y", 5_000).unwrap();
        b.write("likes", b"z", 5_000).unwrap();
        let (both, count) = b.push_body().unwrap().unwrap();
        assert_eq!(count, 2);
        let stored_y = {
            let o = read(&both).unwrap().all(1)[0].to_vec();
            Enc::new().bytes(1, &o).finish()
        };
        let rotate = a.rotate_epoch_body(6_000).unwrap();
        a.chain_written().unwrap();
        // The push of both is refused: stale_epoch. B probes one at a time.
        assert!(!b.push_stale().unwrap());
        let (one, count) = b.push_body().unwrap().unwrap();
        assert_eq!((count, &one), (1, &stored_y), "the first, as it was");
        b.pushed(1); // a retry of a stored op succeeds
        let (_, count) = b.push_body().unwrap().unwrap();
        assert_eq!(count, 1);
        b.take_chain_page(&chain_page(&a)).unwrap();
        b.take_key_updates_page(&key_page(&rotate, &b.device_id).0)
            .unwrap();
        assert_eq!(b.apply_key_updates().unwrap(), KeyState::Current);
        assert!(b.push_stale().unwrap(), "z alone is written again");
        let (z, count) = b.push_body().unwrap().unwrap();
        assert_eq!(count, 1);
        assert_eq!(
            read(read(&z).unwrap().all(1)[0]).unwrap().u64(3),
            2,
            "under epoch 2"
        );
        b.pushed(1);
        // A reads y under epoch 1 and z under epoch 2, in feed order.
        let mut pages = pull_page(&b, &stored_y);
        pages.extend_from_slice(&pull_page(&b, &z));
        let got = a.take_pull(&pages, 7_000).unwrap();
        assert_eq!(
            (changes(&got), got.refused),
            (vec![b"y".to_vec(), b"z".to_vec()], 0)
        );

        // Kept and loaded again, B still has its keys.
        let (k, s) = b.to_files();
        let again = Account::from_files(&k, &s).unwrap();
        assert_eq!(again.key_state(), KeyState::Current);
    }

    #[test]
    fn a_removed_device_gets_no_new_keys() {
        let (mut a, mut b) = two_devices();
        let old_aik = a.secrets().unwrap().aik_public();
        assert!(
            a.remove_device_body(&a.device_id(), 2_000).is_err(),
            "not itself"
        );
        let body = a.remove_device_body(&b.device_id(), 3_000).unwrap();
        let (none, n) = key_page(&body, &b.device_id);
        assert_eq!(n, 1, "only the device that remains");
        a.chain_written().unwrap();
        let s = a.secrets().unwrap();
        assert_ne!(s.aik_public(), old_aik);
        assert_eq!(
            (s.newest_epoch(), a.chain().unwrap().aik()),
            (1, s.aik_public())
        );
        assert_eq!(
            a.devices().iter().filter(|d| d["active"] == true).count(),
            1
        );

        // B sees its removal and has no update to take.
        b.take_chain_page(&chain_page(&a)).unwrap();
        b.take_key_updates_page(&none).unwrap();
        assert_eq!(b.apply_key_updates().unwrap(), KeyState::Missing);
        assert!(b.write("likes", b"x", 4_000).is_err());
    }

    #[test]
    fn a_writer_that_lost_the_answer_takes_its_own_key_update() {
        let (mut a, b) = two_devices();
        let body = a.remove_device_body(&b.device_id(), 3_000).unwrap();
        let (mine, _) = key_page(&body, &a.device_id);
        // The server stored it; A stopped before chain_written, and starts
        // again from its files, with nothing staged.
        let (k, s) = a.to_files();
        let mut a = Account::from_files(&k, &s).unwrap();
        assert!(a.chain_written().is_err());
        let link = read(read(&body).unwrap().bytes(1)).unwrap();
        // The server's chain: A's, then the removal (repeated fields of a
        // message concatenate).
        let mut page = chain_page(&a);
        page.extend(
            Enc::new()
                .bytes(
                    1,
                    &Enc::new()
                        .bytes(1, link.bytes(1))
                        .bytes(2, link.bytes(2))
                        .finish(),
                )
                .finish(),
        );
        a.take_chain_page(&page).unwrap();
        assert_eq!(a.key_state(), KeyState::Missing);
        a.take_key_updates_page(&mine).unwrap();
        assert_eq!(a.apply_key_updates().unwrap(), KeyState::Current);
        assert_eq!(a.secrets().unwrap().aik_public(), a.chain().unwrap().aik());
        a.write("likes", b"after", 4_000).unwrap();
    }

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

    #[test]
    fn self_messages_between_two_devices() {
        use koda_core::live::{Action, Body, Command, PlayMode, Presence};
        let (mut a, mut b) = two_devices();
        let now = 1_764_000_000_000;
        let presence = Body::Presence(Presence {
            mode: PlayMode::Idle,
            item: None,
            position_ms: 0,
            at_server_ms: now,
            playing: false,
            rate_permille: 1000,
            queue_length: 0,
            volume_percent: 40,
        });
        let ct = a.seal_self(presence.clone(), now).unwrap();
        let got = b.open_self(&a.device_id, &ct, now + 300).unwrap();
        assert_eq!(got.body, presence);
        // Once seen, the same message is refused, even after a restart.
        let (k, s) = b.to_files();
        let mut b2 = Account::from_files(&k, &s).unwrap();
        assert!(matches!(
            b2.open_self(&a.device_id, &ct, now + 400),
            Err(Error::Refused { step: 6, .. })
        ));
        // A command for b is carried out; one for a is not b's.
        let seek = |target: [u8; 16]| {
            Body::Command(Command {
                target_device_id: target,
                action: Action::Seek,
                position_ms: 1_000,
                volume_percent: 0,
                item: None,
                occurrence_id: None,
                to_index: 0,
                play_next: false,
            })
        };
        let ct = a.seal_self(seek(b.device_id), now + 1).unwrap();
        assert_eq!(
            b2.open_self(&a.device_id, &ct, now + 500).unwrap().body,
            seek(b.device_id)
        );
        let ct = a.seal_self(seek(a.device_id), now + 2).unwrap();
        assert!(matches!(
            b2.open_self(&a.device_id, &ct, now + 600),
            Err(Error::Refused { step: 7, .. })
        ));
        // The sender's counter moves on across a restart too.
        let before = a.self_counter;
        let (k, s) = a.to_files();
        let mut a2 = Account::from_files(&k, &s).unwrap();
        a2.seal_self(presence.clone(), now).unwrap();
        assert!(a2.self_counter > before);
        // The receiver's clock offset: 2 minutes off is outside the window.
        b2.set_server_offset(120_000);
        let ct = a2.seal_self(presence, now + 10).unwrap();
        assert!(matches!(
            b2.open_self(&a.device_id, &ct, now + 10),
            Err(Error::Refused { step: 6, .. })
        ));
    }
}
