//! The pairing exchange's values (pairing.md, "The exchange"): the
//! commitment, transcript, digits, pairing key, tags, and the sealing of the
//! account secrets.
//!
//! The order of the steps and the checks each device makes on each message
//! are pairing.md's; this module gives the values those steps compute.

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroizing;

use crate::pb::{self, Field};
use crate::primitives::{ct_eq, hash_ctx, hkdf, hmac, sha256};
use crate::{Error, Result};

const COMMIT: &str = "koda-cloud/v1/pair-commit";
const TRANSCRIPT: &str = "koda-cloud/v1/pair-transcript";
const BINDING: &str = "koda-cloud/v1/pair-binding";
const CONFIRM: &str = "koda-cloud/v1/pair-confirm";
const FINISHED: &str = "koda-cloud/v1/pair-finished";
const DIGITS_INFO: &[u8] = b"koda-cloud/v1/pair-digits";
const KEY_INFO: &[u8] = b"koda-cloud/v1/pair-key";
/// The HPKE info of the sealed account secrets.
pub const SECRETS_INFO: &[u8] = b"koda-cloud/v1/pair-secrets";

/// `h = H(x)`: plain SHA-256, as `h_N = H(M_N)` and `h_A = H(A)`.
pub fn hash(x: &[u8]) -> [u8; 32] {
    sha256(&[x])
}

/// `C = H(ctx("koda-cloud/v1/pair-commit") || M_N)`.
pub fn commitment(device_offer: &[u8]) -> [u8; 32] {
    hash_ctx(COMMIT, &[device_offer])
}

/// Checks a revealed offer against the commitment, in constant time.
pub fn check_commitment(commitment_received: &[u8], device_offer: &[u8]) -> Result<()> {
    if ct_eq(commitment_received, &commitment(device_offer)) {
        Ok(())
    } else {
        Err(Error::BadSignature("offer does not match the commitment"))
    }
}

/// `T = H(ctx("koda-cloud/v1/pair-transcript") || sid || mb || C || e_E || h_A || h_N)`.
pub fn transcript(
    server_id: &[u8; 32],
    mailbox: &[u8; 16],
    commitment: &[u8; 32],
    e_e: &[u8; 32],
    h_a: &[u8; 32],
    h_n: &[u8; 32],
) -> [u8; 32] {
    hash_ctx(TRANSCRIPT, &[server_id, mailbox, commitment, e_e, h_a, h_n])
}

/// The six digits both screens show, from `T`.
pub fn digits(transcript: &[u8; 32]) -> String {
    let d = hkdf::<8>(transcript, &[], DIGITS_INFO);
    format!("{:06}", u64::from_be_bytes(*d) % 1_000_000)
}

/// `X25519(e, peer)`, refusing an all-zero result.
pub fn shared_secret(private: &StaticSecret, peer: &XPublic) -> Result<Zeroizing<[u8; 32]>> {
    let s = private.diffie_hellman(peer);
    if !s.was_contributory() {
        return Err(Error::BadKey("all-zero X25519 result"));
    }
    Ok(Zeroizing::new(s.to_bytes()))
}

/// `K = HKDF(X25519(e_N, e_E), T, "koda-cloud/v1/pair-key", 32)`.
pub fn pairing_key(shared: &[u8; 32], transcript: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    hkdf::<32>(shared, transcript, KEY_INFO)
}

/// Step 4's tag: `HMAC(K, pair-binding, mb || h_N || h_A || H(keys) || H(sig))`.
pub fn binding_tag(
    k: &[u8; 32],
    mailbox: &[u8; 16],
    h_n: &[u8; 32],
    h_a: &[u8; 32],
    keys: &[u8],
    signature: &[u8],
) -> [u8; 32] {
    hmac(k, BINDING, &[mailbox, h_n, h_a, &hash(keys), &hash(signature)])
}

/// Step 5's tag: `HMAC(K, pair-confirm, mb || h_N || h_A || link_hash || H(sealed))`.
pub fn confirm(
    k: &[u8; 32],
    mailbox: &[u8; 16],
    h_n: &[u8; 32],
    h_a: &[u8; 32],
    link_hash: &[u8; 32],
    sealed: &[u8],
) -> [u8; 32] {
    hmac(k, CONFIRM, &[mailbox, h_n, h_a, link_hash, &hash(sealed)])
}

/// Step 6's tag: `HMAC(K, pair-finished, mb || h_N || link_hash)`.
pub fn finished_tag(k: &[u8; 32], mailbox: &[u8; 16], h_n: &[u8; 32], link_hash: &[u8; 32]) -> [u8; 32] {
    hmac(k, FINISHED, &[mailbox, h_n, link_hash])
}

/// Checks a received tag against the expected one, in constant time.
pub fn check_tag(received: &[u8], expected: &[u8; 32]) -> Result<()> {
    if ct_eq(received, expected) {
        Ok(())
    } else {
        Err(Error::BadSignature("tag"))
    }
}

fn secrets_aad(mailbox: &[u8; 16], h_n: &[u8; 32]) -> [u8; 48] {
    let mut a = [0u8; 48];
    a[..16].copy_from_slice(mailbox);
    a[16..].copy_from_slice(h_n);
    a
}

/// Seals the serialized `AccountSecrets` to `e_N`: HPKE base mode, info
/// `pair-secrets`, associated data `mb || h_N`. Returns `enc || ct`.
pub fn seal_secrets(e_n: &XPublic, mailbox: &[u8; 16], h_n: &[u8; 32], secrets: &[u8]) -> Result<Vec<u8>> {
    let pk = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(e_n.as_bytes()).map_err(|_| Error::BadKey("e_N"))?;
    let (enc, ct) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeS::Base,
        &pk,
        SECRETS_INFO,
        secrets,
        &secrets_aad(mailbox, h_n),
    )
    .map_err(|_| Error::BadKey("HPKE seal"))?;
    let mut out = enc.to_bytes().to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Opens sealed account secrets with `e_N`'s private half. Check `confirm`
/// first: anyone can seal to `e_N`.
pub fn open_secrets(
    e_n: &StaticSecret,
    mailbox: &[u8; 16],
    h_n: &[u8; 32],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < 32 + 16 {
        return Err(Error::Malformed("sealed secrets too short"));
    }
    let sk = <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(&e_n.to_bytes()).map_err(|_| Error::BadKey("e_N"))?;
    let enc = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&sealed[..32]).map_err(|_| Error::BadKey("enc"))?;
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &sk,
        &enc,
        SECRETS_INFO,
        &sealed[32..],
        &secrets_aad(mailbox, h_n),
    )
    .map(Zeroizing::new)
    .map_err(|_| Error::BadSignature("sealed secrets do not open"))
}

/// The largest mailbox message body (pairing.md, "Post").
pub const MAX_BODY: usize = 69_632;

/// One decoded `PairingStep`, with each value as the exact bytes received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Step 1, from N: `C`.
    Commitment {
        /// 32 bytes.
        commitment: [u8; 32],
    },
    /// Step 2, from E: `e_E` and `A`.
    KeyShare {
        /// E's ephemeral key, checked.
        e_e: [u8; 32],
        /// The serialized `AccountStatement`.
        statement: Vec<u8>,
    },
    /// Step 3, from N: `M_N`.
    DeviceOffer {
        /// The serialized `DeviceOffer`.
        offer: Vec<u8>,
    },
    /// Step 4, from N: the device entry and its tag.
    DeviceBinding {
        /// The serialized `DeviceKeys`.
        keys: Vec<u8>,
        /// N's binding signature.
        signature: Vec<u8>,
        /// The binding tag.
        tag: [u8; 32],
    },
    /// Step 5, from E: the link adding N and the sealed secrets.
    AccountSecrets {
        /// The appended link's hash.
        link_hash: [u8; 32],
        /// `enc || ct`.
        sealed: Vec<u8>,
        /// The confirmation tag.
        confirm: [u8; 32],
    },
    /// Step 6, from N.
    Finished {
        /// The finished tag.
        tag: [u8; 32],
    },
}

fn exact32(b: &[u8], what: &'static str) -> Result<[u8; 32]> {
    b.try_into().map_err(|_| Error::Malformed(what))
}

impl Step {
    /// Decodes a mailbox body strictly: exactly one arm, every value of its
    /// size, keys passing their checks.
    pub fn decode(body: &[u8]) -> Result<Step> {
        if body.len() > MAX_BODY {
            return Err(Error::Malformed("body too large"));
        }
        let arms = [
            Field::bytes(1, 1024),
            Field::bytes(2, 64),
            Field::bytes(3, 1024),
            Field::bytes(5, 4096),
            Field::bytes(6, MAX_BODY),
            Field::bytes(7, 64),
        ];
        let m = pb::decode(body, &arms)?;
        let present: Vec<u32> = [1, 2, 3, 5, 6, 7].into_iter().filter(|&n| m.has(n)).collect();
        let [arm] = present[..] else {
            return Err(Error::Malformed("not exactly one step"));
        };
        let inner = m.bytes(arm);
        Ok(match arm {
            2 => {
                let s = pb::decode(inner, &[Field::bytes(1, 32)])?;
                Step::Commitment {
                    commitment: exact32(s.bytes(1), "commitment")?,
                }
            }
            3 => {
                let s = pb::decode(inner, &[Field::bytes(1, 32), Field::bytes(2, 256)])?;
                let e_e = exact32(s.bytes(1), "e_E")?;
                crate::sig::x25519_public(&e_e)?;
                Step::KeyShare {
                    e_e,
                    statement: s.bytes(2).to_vec(),
                }
            }
            1 => {
                let s = pb::decode(inner, &[Field::bytes(1, 512)])?;
                Step::DeviceOffer {
                    offer: s.bytes(1).to_vec(),
                }
            }
            5 => {
                let s = pb::decode(inner, &[Field::bytes(1, 2048), Field::bytes(2, 32)])?;
                let e = pb::decode(s.bytes(1), &[Field::bytes(1, 1024), Field::bytes(2, 64)])?;
                Step::DeviceBinding {
                    keys: e.bytes(1).to_vec(),
                    signature: e.bytes(2).to_vec(),
                    tag: exact32(s.bytes(2), "binding tag")?,
                }
            }
            6 => {
                let s = pb::decode(
                    inner,
                    &[Field::bytes(1, 32), Field::bytes(2, MAX_BODY), Field::bytes(3, 32)],
                )?;
                Step::AccountSecrets {
                    link_hash: exact32(s.bytes(1), "link_hash")?,
                    sealed: s.bytes(2).to_vec(),
                    confirm: exact32(s.bytes(3), "confirm")?,
                }
            }
            _ => {
                let s = pb::decode(inner, &[Field::bytes(1, 32)])?;
                Step::Finished {
                    tag: exact32(s.bytes(1), "finished tag")?,
                }
            }
        })
    }
}

/// A decoded `DeviceOffer`, keys checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceOffer {
    /// The id N will have.
    pub device_id: [u8; 16],
    /// N's DSK.
    pub dsk_public: [u8; 32],
    /// N's DXK.
    pub dxk_public: [u8; 32],
    /// `e_N`.
    pub e_n: [u8; 32],
    /// The 32-byte nonce.
    pub nonce: [u8; 32],
}

impl DeviceOffer {
    /// Decodes `M_N` strictly and checks every key and length.
    pub fn decode(b: &[u8]) -> Result<DeviceOffer> {
        let m = pb::decode(
            b,
            &[
                Field::bytes(1, 16),
                Field::bytes(2, 32),
                Field::bytes(3, 32),
                Field::bytes(4, 32),
                Field::bytes(5, 32),
            ],
        )?;
        let device_id: [u8; 16] = m.bytes(1).try_into().map_err(|_| Error::Malformed("device id"))?;
        if device_id == [0u8; 16] {
            return Err(Error::Malformed("device id"));
        }
        let o = DeviceOffer {
            device_id,
            dsk_public: exact32(m.bytes(2), "dsk")?,
            dxk_public: exact32(m.bytes(3), "dxk")?,
            e_n: exact32(m.bytes(4), "e_N")?,
            nonce: exact32(m.bytes(5), "nonce")?,
        };
        crate::sig::ed25519_public(&o.dsk_public)?;
        crate::sig::x25519_public(&o.dxk_public)?;
        crate::sig::x25519_public(&o.e_n)?;
        Ok(o)
    }
}

/// A decoded `AccountStatement`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountStatement {
    /// The account.
    pub account_id: [u8; 16],
    /// The AIK that signs the link after the head.
    pub aik_public: [u8; 32],
    /// The head E verified.
    pub head_seq: u64,
    /// Its hash.
    pub head_hash: [u8; 32],
}

impl AccountStatement {
    /// Decodes `A` strictly and checks the AIK.
    pub fn decode(b: &[u8]) -> Result<AccountStatement> {
        let m = pb::decode(
            b,
            &[
                Field::bytes(1, 16),
                Field::bytes(2, 32),
                Field::varint(3),
                Field::bytes(4, 32),
            ],
        )?;
        let a = AccountStatement {
            account_id: m.bytes(1).try_into().map_err(|_| Error::Malformed("account id"))?,
            aik_public: exact32(m.bytes(2), "aik")?,
            head_seq: m.u64(3),
            head_hash: exact32(m.bytes(4), "head hash")?,
        };
        crate::sig::ed25519_public(&a.aik_public)?;
        Ok(a)
    }
}

impl AccountStatement {
    /// E's statement `A` from its verified chain, before it adds N: the head
    /// it has verified and the AIK that signs the next link.
    pub fn from_chain(chain: &crate::chain::Chain) -> AccountStatement {
        AccountStatement {
            account_id: *chain.account_id(),
            aik_public: chain.aik(),
            head_seq: chain.head_seq(),
            head_hash: chain.head_hash(),
        }
    }

    /// The serialized statement.
    pub fn encode(&self) -> Vec<u8> {
        pb::Enc::new()
            .bytes(1, &self.account_id)
            .bytes(2, &self.aik_public)
            .uint(3, self.head_seq)
            .bytes(4, &self.head_hash)
            .finish()
    }
}

/// N's chain checks on step 5 (pairing.md), against the chain it fetched and
/// verified from genesis after signing in: the link at `head_seq` is the head
/// `A` named and `A`'s AIK is in force after it; the link at `head_seq + 1`
/// has `link_hash`, was signed by that AIK, and adds exactly `keys` and
/// `signature`; no later link removes N; and `newest_epoch`, the newest
/// epoch in the secrets, is the chain's epoch at that link.
///
/// Later links that moved the epoch or the AIK are for the caller: N takes
/// those keys from the updates sealed to its DXK before it uses the account.
pub fn check_joined(
    chain: &crate::chain::Chain,
    a: &AccountStatement,
    link_hash: &[u8; 32],
    keys: &[u8],
    signature: &[u8],
    newest_epoch: u64,
) -> Result<()> {
    use crate::chain::Body;
    use crate::data::ChainView;
    if chain.account_id() != &a.account_id {
        return Err(Error::Conflict("another account"));
    }
    let head = chain
        .link(a.head_seq)
        .ok_or(Error::Conflict("the stated head is not in the chain"))?;
    if !ct_eq(&head.hash, &a.head_hash) || chain.aik_after(a.head_seq) != Some(a.aik_public) {
        return Err(Error::Conflict("the chain differs from the statement"));
    }
    let seq = a.head_seq + 1;
    let added = chain
        .link(seq)
        .ok_or(Error::Conflict("no link after the stated head"))?;
    if !ct_eq(&added.hash, link_hash) || chain.aik_signing(seq) != Some(a.aik_public) {
        return Err(Error::Conflict("the link adding this device is not the one confirmed"));
    }
    let Body::AddDevice { device } = &added.body else {
        return Err(Error::Conflict("the link after the stated head adds no device"));
    };
    if device.device_keys != keys || device.device_signature != signature {
        return Err(Error::Conflict("the link adds another entry"));
    }
    if chain.device(&device.id).and_then(|d| d.removed_seq).is_some() {
        return Err(Error::Conflict("this device was removed"));
    }
    if chain.epoch_at(seq) != Some(newest_epoch) {
        return Err(Error::Conflict("the secrets are not of the chain's epoch"));
    }
    Ok(())
}
