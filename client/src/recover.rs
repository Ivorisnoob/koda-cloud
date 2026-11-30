//! Recovering an account on a new device from its 24 words (recovery.md,
//! "Recovery", "What the device does"; security.md section 10).
//!
//! The app does the networking, in order: `POST /v1/recovery/challenge`
//! ([`Recovering::challenge_body`]), `POST /v1/recovery/bundle`
//! ([`Recovering::bundle_body`], [`Recovering::take_bundle`], which gives
//! the grant), `GET /v1/recovery/chain` with the grant
//! ([`Recovering::take_chain_page`]), and `POST /v1/recovery/device`
//! ([`Recovering::add_device_body`]). [`Recovering::into_account`] then
//! gives the account, which signs in as usual and rotates the epoch at once
//! (`Account::rotate_epoch_body`).
//!
//! The recovery key itself is dropped as soon as RSK and RXK are derived
//! from it; nothing here keeps it.

use ed25519_dalek::SigningKey;
use koda_core::chain::{Chain, Entry, Link};
use koda_core::label::{self, Label};
use koda_core::pb::Enc;
use koda_core::recovery::{self, OpenedBundle, RecoveryKey};
use koda_core::{Error, Result, auth, random, sig};
use x25519_dalek::StaticSecret;

use crate::account::{Account, canonical_origin, copy_secrets};
use crate::codec::{array, read};

/// A device recovering an account.
pub struct Recovering {
    origin: String,
    sid: [u8; 32],
    rsk: SigningKey,
    rxk: StaticSecret,
    device_id: [u8; 16],
    dsk: SigningKey,
    dxk: StaticSecret,
    account_id: Option<[u8; 16]>,
    bundle: Option<OpenedBundle>,
    chain: Option<Chain>,
    link: Option<Link>,
}

impl Recovering {
    /// Starts from the 24 words, for the server at `origin`, with fresh keys
    /// for this device.
    pub fn start(origin: &str, words: &str) -> Result<Recovering> {
        let origin = canonical_origin(origin)?;
        let rk = RecoveryKey::from_words(words)?;
        Ok(Recovering {
            sid: auth::server_id(&origin),
            origin,
            rsk: rk.signing_key(),
            rxk: rk.sealing_key(),
            device_id: random(),
            dsk: sig::generate_signing_key(),
            dxk: StaticSecret::from(random::<32>()),
            account_id: None,
            bundle: None,
            chain: None,
            link: None,
        })
    }

    /// `RecoveryChallengeRequest{recovery_public_key}`.
    pub fn challenge_body(&self) -> Vec<u8> {
        Enc::new()
            .bytes(1, self.rsk.verifying_key().as_bytes())
            .finish()
    }

    /// `RecoveryBundleRequest` for a `ChallengeResponse`, refusing a
    /// challenge made for another server.
    pub fn bundle_body(&self, challenge: &[u8]) -> Result<Vec<u8>> {
        let r = read(challenge)?;
        let nonce: [u8; 32] = array(r.bytes(1), "nonce")?;
        if r.bytes(3) != self.sid {
            return Err(Error::Conflict("the challenge is for another server"));
        }
        let public = self.rsk.verifying_key().to_bytes();
        let msg = auth::recovery_message(&self.sid, &public, &nonce);
        let signature = sig::sign(&self.rsk, sig::contexts::RECOVERY_SESSION, &msg);
        Ok(Enc::new()
            .bytes(1, &public)
            .bytes(2, &nonce)
            .bytes(3, &signature)
            .finish())
    }

    /// Takes the `RecoveryBundleResponse`: opens the bundle with RXK (it is
    /// trusted only once checked against the chain) and returns the grant
    /// token for the recovery endpoints.
    pub fn take_bundle(&mut self, body: &[u8]) -> Result<String> {
        let r = read(body)?;
        let account_id: [u8; 16] = array(r.bytes(1), "account id")?;
        let opened = recovery::open_bundle(&self.rxk, &account_id, r.bytes(2))?;
        let token = r.string(3);
        if token.is_empty() {
            return Err(Error::Malformed("no grant"));
        }
        self.account_id = Some(account_id);
        self.bundle = Some(opened);
        Ok(token)
    }

    /// The `after` of `GET /v1/recovery/chain`.
    pub fn chain_after(&self) -> Option<u64> {
        self.chain.as_ref().map(Chain::head_seq)
    }

    /// Takes a page of `GetChainResponse`, verifying every link from
    /// genesis. Returns whether more pages wait.
    pub fn take_chain_page(&mut self, body: &[u8]) -> Result<bool> {
        let account_id = self
            .account_id
            .ok_or(Error::Malformed("take the bundle first"))?;
        let r = read(body)?;
        for l in r.all(1) {
            let l = read(l)?;
            let (p, s) = (l.bytes(1), l.bytes(2));
            match &mut self.chain {
                None => self.chain = Some(Chain::genesis(&account_id, p, s)?),
                Some(c) => {
                    c.append(p, s)?;
                }
            }
        }
        Ok(r.u64(2) != 0)
    }

    /// Checks the bundle against the chain (security.md section 10: its AIK
    /// is the one in force, its signature verifies under it, the head it
    /// names is in the chain, and its newest epoch is the chain's), then
    /// writes the `add_device` link for this device, signed with the AIK from
    /// the bundle, and gives the `RecoveryAddDeviceRequest`. `label` is this
    /// device's name, sealed into its entry.
    pub fn add_device_body(&mut self, label: Option<&Label>, now_ms: i64) -> Result<Vec<u8>> {
        let chain = self
            .chain
            .as_ref()
            .ok_or(Error::Malformed("fetch the chain first"))?;
        let bundle = self
            .bundle
            .as_ref()
            .ok_or(Error::Malformed("take the bundle first"))?;
        bundle.check(chain)?;
        let secrets = &bundle.secrets;
        if secrets.newest_epoch() != chain.epoch() {
            return Err(Error::Conflict("the bundle is not of the chain's epoch"));
        }
        let sealed_label = match label {
            Some(l) => label::seal(
                &secrets.epochs[secrets.epochs.len() - 1],
                chain.account_id(),
                chain.epoch(),
                &self.device_id,
                l,
            )?,
            None => Vec::new(),
        };
        let aik = sig::signing_key(&secrets.aik_seed);
        let entry = Entry::new(
            chain.account_id(),
            aik.verifying_key().as_bytes(),
            &self.device_id,
            &self.dsk,
            &recovery::x25519_public(&self.dxk),
            &sealed_label,
        )?;
        let link = chain.write_add_device(&aik, &entry, now_ms)?;
        let body = Enc::new()
            .bytes(
                1,
                &Enc::new()
                    .bytes(1, &link.payload)
                    .bytes(2, &link.signature)
                    .finish(),
            )
            .finish();
        self.link = Some(link);
        Ok(body)
    }

    /// The server stored the link: the recovered account, with its chain
    /// and secrets. Sign in with it, then rotate the epoch.
    pub fn into_account(self) -> Result<Account> {
        let (Some(account_id), Some(bundle), Some(mut chain), Some(link)) =
            (self.account_id, self.bundle, self.chain, self.link)
        else {
            return Err(Error::Malformed("the device is not added yet"));
        };
        chain.append(&link.payload, &link.signature)?;
        let mut a = Account::joining(&self.origin, account_id, self.device_id, self.dsk, self.dxk);
        a.install(copy_secrets(&bundle.secrets));
        a.set_chain(chain);
        Ok(a)
    }
}
