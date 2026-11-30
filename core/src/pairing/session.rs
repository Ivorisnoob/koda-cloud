//! The pairing exchange run as one object per device and attempt
//! (pairing.md, "Steps" and "One attempt, one guess").
//!
//! [`NewDevice`] is N and [`ExistingDevice`] is E. Each takes in what the
//! mailbox delivered and what the person decided, and gives back
//! [`Output`]s: bodies to post, digits to show, a link to append, the
//! account to install. The apps draw the screens and relay the messages;
//! the rules are kept here:
//!
//! - each step's first message is accepted and anything else, a repeat or a
//!   step out of order, ends the attempt;
//! - any failed check ends the attempt, and an ended attempt accepts nothing;
//! - an attempt ends by the device's own clock [`ATTEMPT_MS`] after it began,
//!   whatever the server says;
//! - ending drops the ephemeral keys, `K` and anything staged, which are
//!   wiped as they are dropped.
//!
//! A device runs one attempt at a time and starts another only when the
//! person asks, with a fresh mailbox; the attempt objects make fresh
//! ephemeral keys and a fresh nonce every time.
//!
//! Neither object touches the network. Every call takes the time, in
//! milliseconds since the Unix epoch, so the deadline is checked on every
//! step.

use ed25519_dalek::SigningKey;
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroizing;

use super::{
    AccountSecrets, AccountStatement, DeviceOffer, Step, binding_tag, check_commitment, check_joined, check_tag,
    commitment, confirm, digits, finished_tag, hash, open_secrets, pairing_key, seal_secrets, shared_secret,
    transcript,
};
use crate::chain::{Chain, Entry, Link};
use crate::pb::Enc;
use crate::primitives::random;
use crate::sig;
use crate::{Error, Result};

/// How long an attempt lasts, by the device's own clock: 10 minutes.
pub const ATTEMPT_MS: i64 = 10 * 60 * 1000;

/// What a device does next.
#[derive(Debug)]
#[non_exhaustive]
pub enum Output {
    /// Post `body` to the mailbox as this device's message `seq`
    /// (`PUT /v1/pairing/{id}/messages`). A post that fails may be sent
    /// again as it is: the same `seq` and body are a retry.
    Post {
        /// The sender's sequence number.
        seq: u32,
        /// The `PairingStep`.
        body: Vec<u8>,
    },
    /// Show the six digits and ask the person whether the other screen shows
    /// the same ones. On a yes, call `confirm`; on a no, `cancel`.
    ShowDigits(String),
    /// E: append this link (`POST /v1/chain`, with no recovery bundle), then
    /// call [`ExistingDevice::appended`], or on `chain_conflict`
    /// [`ExistingDevice::append_refused`].
    Append(Link),
    /// N: sign in to `account_id` with this device's DSK (auth.md), fetch
    /// the chain and verify it from genesis, then fetch this device's key
    /// updates (keys.md; usually none), and pass both to
    /// [`NewDevice::chain_fetched`].
    FetchChain {
        /// The account N is joining.
        account_id: [u8; 16],
    },
    /// N: install the account with these secrets, durably, then call
    /// [`NewDevice::installed`]. Afterwards N names itself with a
    /// `rename_device` link, since only now can it seal its label.
    Install(AccountSecrets),
    /// E: show the pairing as done and close the mailbox.
    Done,
}

const OUT_OF_ORDER: Error = Error::Ended("a message or action out of order");

/// What both devices hold once the digits are computed.
struct Agreed {
    a: AccountStatement,
    h_a: [u8; 32],
    k: Zeroizing<[u8; 32]>,
}

fn post(seq: u32, step: Step) -> Output {
    Output::Post {
        seq,
        body: step.encode(),
    }
}

/// Moves the state out, leaving the attempt ended until a call puts the next
/// one back: a call that fails part way ends the attempt, and what the state
/// held is dropped.
fn take<S>(state: &mut Option<S>, deadline: i64, now_ms: i64) -> Result<S> {
    let s = state.take().ok_or(Error::Ended("the attempt has ended"))?;
    if now_ms >= deadline {
        return Err(Error::Ended("the attempt has expired"));
    }
    Ok(s)
}

// --- N

enum NState {
    /// Step 1 posted.
    AwaitKeyShare { e_n: StaticSecret },
    /// Step 3 posted and the digits shown.
    AwaitConfirm { e_n: StaticSecret, agreed: Agreed },
    /// Step 4 posted.
    AwaitSecrets {
        e_n: StaticSecret,
        agreed: Agreed,
        entry: Entry,
    },
    /// Step 5 accepted, the secrets staged.
    AwaitChain {
        agreed: Agreed,
        entry: Entry,
        link_hash: [u8; 32],
        secrets: AccountSecrets,
    },
    /// The chain checked and the secrets handed over.
    AwaitInstall {
        k: Zeroizing<[u8; 32]>,
        link_hash: [u8; 32],
    },
    /// Step 6 posted.
    Finished { body: Vec<u8> },
}

/// The new device N in one pairing attempt.
pub struct NewDevice {
    sid: [u8; 32],
    mb: [u8; 16],
    deadline: i64,
    offer: DeviceOffer,
    m_n: Vec<u8>,
    h_n: [u8; 32],
    c: [u8; 32],
    state: Option<NState>,
}

impl NewDevice {
    /// Starts an attempt in mailbox `mailbox_id` on the server whose
    /// `server_id` N computed itself (auth.md), for the device with
    /// `device_id`, `dsk_public` and `dxk_public`. Gives step 1 to post.
    pub fn start(
        server_id: &[u8; 32],
        mailbox_id: &[u8; 16],
        device_id: &[u8; 16],
        dsk_public: &[u8; 32],
        dxk_public: &[u8; 32],
        now_ms: i64,
    ) -> Result<(NewDevice, Vec<Output>)> {
        let e_n = StaticSecret::from(random::<32>());
        NewDevice::start_with(
            server_id,
            mailbox_id,
            device_id,
            dsk_public,
            dxk_public,
            e_n,
            random(),
            now_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_with(
        server_id: &[u8; 32],
        mailbox_id: &[u8; 16],
        device_id: &[u8; 16],
        dsk_public: &[u8; 32],
        dxk_public: &[u8; 32],
        e_n: StaticSecret,
        nonce: [u8; 32],
        now_ms: i64,
    ) -> Result<(NewDevice, Vec<Output>)> {
        let m_n = DeviceOffer {
            device_id: *device_id,
            dsk_public: *dsk_public,
            dxk_public: *dxk_public,
            e_n: XPublic::from(&e_n).to_bytes(),
            nonce,
        }
        .encode();
        // The checks E will make on the offer, so a bad key fails here.
        let offer = DeviceOffer::decode(&m_n)?;
        let c = commitment(&m_n);
        let n = NewDevice {
            sid: *server_id,
            mb: *mailbox_id,
            deadline: now_ms.saturating_add(ATTEMPT_MS),
            h_n: hash(&m_n),
            offer,
            m_n,
            c,
            state: Some(NState::AwaitKeyShare { e_n }),
        };
        Ok((n, vec![post(1, Step::Commitment { commitment: c })]))
    }

    /// Takes a message E posted: step 2 or step 5.
    pub fn receive(&mut self, body: &[u8], now_ms: i64) -> Result<Vec<Output>> {
        let state = take(&mut self.state, self.deadline, now_ms)?;
        let (next, out) = self.on_message(state, body)?;
        self.state = Some(next);
        Ok(out)
    }

    fn on_message(&self, state: NState, body: &[u8]) -> Result<(NState, Vec<Output>)> {
        match (state, Step::decode(body)?) {
            (NState::AwaitKeyShare { e_n }, Step::KeyShare { e_e, statement }) => {
                let a = AccountStatement::decode(&statement)?;
                let h_a = hash(&statement);
                let t = transcript(&self.sid, &self.mb, &self.c, &e_e, &h_a, &self.h_n);
                let shared = shared_secret(&e_n, &XPublic::from(e_e))?;
                let agreed = Agreed {
                    a,
                    h_a,
                    k: pairing_key(&shared, &t),
                };
                let out = vec![
                    post(
                        2,
                        Step::DeviceOffer {
                            offer: self.m_n.clone(),
                        },
                    ),
                    Output::ShowDigits(digits(&t)),
                ];
                Ok((NState::AwaitConfirm { e_n, agreed }, out))
            }
            (
                NState::AwaitSecrets { e_n, agreed, entry },
                Step::AccountSecrets {
                    link_hash,
                    sealed,
                    confirm: tag,
                },
            ) => {
                // The tag first: anyone can seal to e_N, only a holder of K
                // can produce it.
                check_tag(
                    &tag,
                    &confirm(&agreed.k, &self.mb, &self.h_n, &agreed.h_a, &link_hash, &sealed),
                )?;
                let opened = open_secrets(&e_n, &self.mb, &self.h_n, &sealed)?;
                let secrets = AccountSecrets::decode(&opened)?;
                if secrets.account_id != agreed.a.account_id {
                    return Err(Error::Conflict("secrets of another account"));
                }
                if secrets.aik_public() != agreed.a.aik_public {
                    return Err(Error::Conflict("secrets of another aik"));
                }
                let account_id = agreed.a.account_id;
                // e_N is dropped here: nothing more is sealed to it.
                let next = NState::AwaitChain {
                    agreed,
                    entry,
                    link_hash,
                    secrets,
                };
                Ok((next, vec![Output::FetchChain { account_id }]))
            }
            _ => Err(OUT_OF_ORDER),
        }
    }

    /// The person confirmed on N that the digits match. `dsk` is this
    /// device's signing key, which signs its binding to the account. Gives
    /// step 4 to post: posting it is N's confirmation.
    pub fn confirm(&mut self, dsk: &SigningKey, now_ms: i64) -> Result<Vec<Output>> {
        let NState::AwaitConfirm { e_n, agreed } = take(&mut self.state, self.deadline, now_ms)? else {
            return Err(OUT_OF_ORDER);
        };
        if dsk.verifying_key().to_bytes() != self.offer.dsk_public {
            return Err(Error::BadKey("not the dsk in the offer"));
        }
        let entry = Entry::new(
            &agreed.a.account_id,
            &agreed.a.aik_public,
            &self.offer.device_id,
            dsk,
            &self.offer.dxk_public,
            b"",
        )?;
        let tag = binding_tag(
            &agreed.k,
            &self.mb,
            &self.h_n,
            &agreed.h_a,
            &entry.device_keys,
            &entry.device_signature,
        );
        let out = vec![post(
            3,
            Step::DeviceBinding {
                keys: entry.device_keys.clone(),
                signature: entry.device_signature.to_vec(),
                tag,
            },
        )];
        self.state = Some(NState::AwaitSecrets { e_n, agreed, entry });
        Ok(out)
    }

    /// The chain N fetched after signing in, verified from genesis, and the
    /// key updates sealed to N's DXK (`dxk`) that it fetched after it, as
    /// `(seq, sealed)`. Checks that the chain is the account N confirmed,
    /// with the link adding N where E said. If later links moved the epoch
    /// or the AIK, takes those keys from the updates (keys.md, "Receiving"),
    /// and ends the attempt if one is missing or refused. Gives the secrets
    /// to install, at the chain's epoch and AIK.
    pub fn chain_fetched(
        &mut self,
        chain: &Chain,
        dxk: &StaticSecret,
        updates: &[(u64, Vec<u8>)],
        now_ms: i64,
    ) -> Result<Vec<Output>> {
        let NState::AwaitChain {
            agreed,
            entry,
            link_hash,
            mut secrets,
        } = take(&mut self.state, self.deadline, now_ms)?
        else {
            return Err(OUT_OF_ORDER);
        };
        check_joined(
            chain,
            &agreed.a,
            &link_hash,
            &entry.device_keys,
            &entry.device_signature,
            secrets.newest_epoch(),
        )?;
        if crate::recovery::x25519_public(dxk) != self.offer.dxk_public {
            return Err(Error::BadKey("not this device's DXK"));
        }
        // Later links that moved the epoch or the AIK: N takes those keys
        // from the updates sealed to its DXK. The server stores a link's
        // updates with it, so one missing from what N fetched after the
        // chain is being withheld, and the person starts again.
        match crate::keys::apply_updates(&mut secrets, chain, &self.offer.device_id, dxk, updates)? {
            crate::keys::Applied::Current => {}
            crate::keys::Applied::Missing(_) => {
                return Err(Error::Conflict("a key update of the account is missing"));
            }
        }
        self.state = Some(NState::AwaitInstall { k: agreed.k, link_hash });
        Ok(vec![Output::Install(secrets)])
    }

    /// The account is installed durably. Gives step 6 to post, and drops
    /// `K`. Post it again ([`NewDevice::finished_post`]) until E closes the
    /// mailbox or the attempt expires.
    pub fn installed(&mut self, now_ms: i64) -> Result<Vec<Output>> {
        let NState::AwaitInstall { k, link_hash } = take(&mut self.state, self.deadline, now_ms)? else {
            return Err(OUT_OF_ORDER);
        };
        let body = Step::Finished {
            tag: finished_tag(&k, &self.mb, &self.h_n, &link_hash),
        }
        .encode();
        self.state = Some(NState::Finished { body: body.clone() });
        Ok(vec![Output::Post { seq: 4, body }])
    }

    /// Step 6 again, as the same message, while the attempt lasts.
    pub fn finished_post(&self, now_ms: i64) -> Option<Output> {
        match &self.state {
            Some(NState::Finished { body }) if now_ms < self.deadline => Some(Output::Post {
                seq: 4,
                body: body.clone(),
            }),
            _ => None,
        }
    }

    /// Ends the attempt: the person declined the digits or gave up.
    pub fn cancel(&mut self) {
        self.state = None;
    }

    /// Whether the attempt has ended, by its own clock included.
    pub fn is_ended(&self, now_ms: i64) -> bool {
        self.state.is_none() || now_ms >= self.deadline
    }

    /// When the attempt ends by N's clock.
    pub fn deadline_ms(&self) -> i64 {
        self.deadline
    }
}

// --- E

enum EState {
    /// Waiting for step 1.
    AwaitCommitment { e_e: StaticSecret },
    /// Step 2 posted.
    AwaitOffer { e_e: StaticSecret, c: [u8; 32] },
    /// The digits shown; waiting for the person and for step 4, in either
    /// order.
    AwaitBinding {
        offer: DeviceOffer,
        h_n: [u8; 32],
        k: Zeroizing<[u8; 32]>,
        confirmed: bool,
        entry: Option<Entry>,
    },
    /// The link adding N handed out to be appended.
    AwaitAppend {
        offer: DeviceOffer,
        h_n: [u8; 32],
        k: Zeroizing<[u8; 32]>,
        link_hash: [u8; 32],
    },
    /// Step 5 posted.
    AwaitFinished {
        h_n: [u8; 32],
        k: Zeroizing<[u8; 32]>,
        link_hash: [u8; 32],
    },
    /// N's step 6 verified.
    Done,
}

/// The existing device E in one pairing attempt.
pub struct ExistingDevice {
    sid: [u8; 32],
    mb: [u8; 16],
    deadline: i64,
    chain: Chain,
    /// The account's secrets, until step 5 has sealed them to N.
    secrets: Option<AccountSecrets>,
    statement: Vec<u8>,
    h_a: [u8; 32],
    e_e_public: [u8; 32],
    unconfirmed: Option<[u8; 16]>,
    state: Option<EState>,
}

impl ExistingDevice {
    /// Starts an attempt in mailbox `mailbox_id` on the account's server,
    /// whose `server_id` E computed itself (auth.md). `chain` is E's chain,
    /// verified from genesis and never older than one it has seen; its head
    /// is the statement `A`. `secrets` are the account's, of that head.
    pub fn start(
        server_id: &[u8; 32],
        mailbox_id: &[u8; 16],
        chain: Chain,
        secrets: AccountSecrets,
        now_ms: i64,
    ) -> Result<ExistingDevice> {
        let e_e = StaticSecret::from(random::<32>());
        ExistingDevice::start_with(server_id, mailbox_id, chain, secrets, e_e, now_ms)
    }

    pub(crate) fn start_with(
        server_id: &[u8; 32],
        mailbox_id: &[u8; 16],
        chain: Chain,
        secrets: AccountSecrets,
        e_e: StaticSecret,
        now_ms: i64,
    ) -> Result<ExistingDevice> {
        if secrets.account_id != *chain.account_id()
            || secrets.aik_public() != chain.aik()
            || secrets.newest_epoch() != chain.epoch()
        {
            return Err(Error::Conflict("the secrets are not of this chain's head"));
        }
        let statement = AccountStatement::from_chain(&chain).encode();
        Ok(ExistingDevice {
            sid: *server_id,
            mb: *mailbox_id,
            deadline: now_ms.saturating_add(ATTEMPT_MS),
            chain,
            secrets: Some(secrets),
            h_a: hash(&statement),
            statement,
            e_e_public: XPublic::from(&e_e).to_bytes(),
            unconfirmed: None,
            state: Some(EState::AwaitCommitment { e_e }),
        })
    }

    /// Takes a message N posted: step 1, 3, 4 or 6.
    pub fn receive(&mut self, body: &[u8], now_ms: i64) -> Result<Vec<Output>> {
        let state = take(&mut self.state, self.deadline, now_ms)?;
        let (next, out) = self.on_message(state, body, now_ms)?;
        self.state = Some(next);
        Ok(out)
    }

    fn on_message(&mut self, state: EState, body: &[u8], now_ms: i64) -> Result<(EState, Vec<Output>)> {
        match (state, Step::decode(body)?) {
            (EState::AwaitCommitment { e_e }, Step::Commitment { commitment }) => {
                let out = vec![post(
                    1,
                    Step::KeyShare {
                        e_e: self.e_e_public,
                        statement: self.statement.clone(),
                    },
                )];
                Ok((EState::AwaitOffer { e_e, c: commitment }, out))
            }
            (EState::AwaitOffer { e_e, c }, Step::DeviceOffer { offer: m_n }) => {
                check_commitment(&c, &m_n)?;
                let offer = DeviceOffer::decode(&m_n)?;
                let h_n = hash(&m_n);
                let t = transcript(&self.sid, &self.mb, &c, &self.e_e_public, &self.h_a, &h_n);
                let shared = shared_secret(&e_e, &XPublic::from(offer.e_n))?;
                let k = pairing_key(&shared, &t);
                let next = EState::AwaitBinding {
                    offer,
                    h_n,
                    k,
                    confirmed: false,
                    entry: None,
                };
                Ok((next, vec![Output::ShowDigits(digits(&t))]))
            }
            (
                EState::AwaitBinding {
                    offer,
                    h_n,
                    k,
                    confirmed,
                    entry: None,
                },
                Step::DeviceBinding { keys, signature, tag },
            ) => {
                // Checked on arrival, so a bad one ends the attempt at once;
                // nothing is done with it until the person confirms.
                check_tag(&tag, &binding_tag(&k, &self.mb, &h_n, &self.h_a, &keys, &signature))?;
                // Compared as bytes with the one encoding of those values, so
                // the entry in the link is the one the digits fixed and
                // nothing more.
                let expected = Enc::new()
                    .bytes(1, &offer.device_id)
                    .bytes(2, &offer.dsk_public)
                    .bytes(3, &offer.dxk_public)
                    .finish();
                if keys != expected {
                    return Err(Error::Conflict("the entry is not the offer's keys"));
                }
                let entry = Entry::from_parts(&keys, &signature)?;
                if confirmed {
                    self.add(offer, h_n, k, entry, now_ms)
                } else {
                    let next = EState::AwaitBinding {
                        offer,
                        h_n,
                        k,
                        confirmed,
                        entry: Some(entry),
                    };
                    Ok((next, vec![]))
                }
            }
            (EState::AwaitFinished { h_n, k, link_hash }, Step::Finished { tag }) => {
                check_tag(&tag, &finished_tag(&k, &self.mb, &h_n, &link_hash))?;
                self.unconfirmed = None;
                Ok((EState::Done, vec![Output::Done]))
            }
            _ => Err(OUT_OF_ORDER),
        }
    }

    /// The person confirmed on E that the digits match, and to add the
    /// device showing them. Once N's step 4 is here too, gives the link to
    /// append.
    pub fn confirm(&mut self, now_ms: i64) -> Result<Vec<Output>> {
        let EState::AwaitBinding {
            offer,
            h_n,
            k,
            confirmed: false,
            entry,
        } = take(&mut self.state, self.deadline, now_ms)?
        else {
            return Err(OUT_OF_ORDER);
        };
        let (next, out) = match entry {
            Some(entry) => self.add(offer, h_n, k, entry, now_ms)?,
            None => {
                let next = EState::AwaitBinding {
                    offer,
                    h_n,
                    k,
                    confirmed: true,
                    entry: None,
                };
                (next, vec![])
            }
        };
        self.state = Some(next);
        Ok(out)
    }

    /// Step 4 accepted and the person confirmed: the link adding N right
    /// after the head in `A`, which the writer checks, binding signature
    /// included.
    fn add(
        &self,
        offer: DeviceOffer,
        h_n: [u8; 32],
        k: Zeroizing<[u8; 32]>,
        entry: Entry,
        now_ms: i64,
    ) -> Result<(EState, Vec<Output>)> {
        let secrets = self.secrets.as_ref().ok_or(OUT_OF_ORDER)?;
        let aik = sig::signing_key(&secrets.aik_seed);
        let link = self.chain.write_add_device(&aik, &entry, now_ms)?;
        let next = EState::AwaitAppend {
            offer,
            h_n,
            k,
            link_hash: link.hash,
        };
        Ok((next, vec![Output::Append(link)]))
    }

    /// The server stored the link. Gives step 5 to post, with the account
    /// secrets sealed to N. From here until N's step 6 verifies, N counts as
    /// added but unconfirmed ([`ExistingDevice::unconfirmed_device`]).
    pub fn appended(&mut self, now_ms: i64) -> Result<Vec<Output>> {
        let EState::AwaitAppend {
            offer,
            h_n,
            k,
            link_hash,
        } = take(&mut self.state, self.deadline, now_ms)?
        else {
            return Err(OUT_OF_ORDER);
        };
        self.unconfirmed = Some(offer.device_id);
        let secrets = self.secrets.take().ok_or(OUT_OF_ORDER)?;
        let sealed = seal_secrets(&XPublic::from(offer.e_n), &self.mb, &h_n, &secrets.encode())?;
        let tag = confirm(&k, &self.mb, &h_n, &self.h_a, &link_hash, &sealed);
        let out = vec![post(
            2,
            Step::AccountSecrets {
                link_hash,
                sealed,
                confirm: tag,
            },
        )];
        self.state = Some(EState::AwaitFinished { h_n, k, link_hash });
        Ok(out)
    }

    /// The server refused the link with `chain_conflict`: the chain moved
    /// since E wrote `A`. The attempt ends; the person starts again.
    pub fn append_refused(&mut self) {
        self.state = None;
    }

    /// Ends the attempt: the person declined the digits or gave up.
    pub fn cancel(&mut self) {
        self.state = None;
    }

    /// The device E appended whose step 6 has not been verified. If the
    /// attempt ends with one, E shows it as added but unconfirmed, and the
    /// person can remove it from the device list.
    pub fn unconfirmed_device(&self) -> Option<[u8; 16]> {
        self.unconfirmed
    }

    /// Whether the pairing finished: N's step 6 verified.
    pub fn is_done(&self) -> bool {
        matches!(self.state, Some(EState::Done))
    }

    /// Whether the attempt has ended, by its own clock included. A finished
    /// pairing has ended too.
    pub fn is_ended(&self, now_ms: i64) -> bool {
        !matches!(self.state, Some(ref s) if !matches!(s, EState::Done)) || now_ms >= self.deadline
    }

    /// When the attempt ends by E's clock.
    pub fn deadline_ms(&self) -> i64 {
        self.deadline
    }
}

#[cfg(test)]
mod tests;
