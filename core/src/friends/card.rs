//! The account card and what proves it (friends.md, "The card", "Invites",
//! "Safety code").

use ed25519_dalek::VerifyingKey;
use x25519_dalek::StaticSecret;
use zeroize::Zeroizing;

use crate::chain::{Body, Chain, handover_message};
use crate::pairing::AccountSecrets;
use crate::pb::{self, Enc, Field};
use crate::primitives::{array32, ct_eq, hash_ctx, hkdf, hmac};
use crate::sig::{self, contexts};
use crate::{Error, Result};

/// The largest `SignedCard`.
pub const MAX_SIGNED_CARD: usize = 512;
/// The largest `Handover`.
pub const MAX_HANDOVER: usize = 512;
/// The most hand-overs read with a card.
pub const MAX_HANDOVERS: usize = 2000;

const CARD: &[Field] = &[
    Field::bytes(1, 16),
    Field::bytes(2, 32),
    Field::bytes(3, 32),
    Field::bytes(4, 32),
    Field::varint(5),
];
const SIGNED_CARD: &[Field] = &[Field::bytes(1, 256), Field::bytes(2, 64)];
const HANDOVER: &[Field] = &[
    Field::varint(1),
    Field::bytes(2, 32),
    Field::bytes(3, 32),
    Field::bytes(4, 32),
    Field::bytes(5, 64),
    Field::bytes(6, 64),
];

/// How others reach an account, verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    /// The account.
    pub account_id: [u8; 16],
    /// The AIK of link 0, which names the account for good.
    pub genesis_aik: [u8; 32],
    /// The account exchange key hellos are sealed to.
    pub axk_public: [u8; 32],
    /// The AIK in force when the card was written.
    pub aik: [u8; 32],
    /// The head it was written at.
    pub chain_seq: u64,
}

/// The account's own card, as the serialized `SignedCard`.
pub fn write(chain: &Chain, secrets: &AccountSecrets) -> Result<Vec<u8>> {
    let key = sig::signing_key(&secrets.aik_seed);
    let aik = chain.aik();
    if key.verifying_key().to_bytes() != aik {
        return Err(Error::Malformed("the secrets are behind the chain"));
    }
    let axk = StaticSecret::from(*secrets.axk_private);
    let card = Enc::new()
        .bytes(1, chain.account_id())
        .bytes(2, &genesis_aik(chain))
        .bytes(3, &crate::recovery::x25519_public(&axk))
        .bytes(4, &aik)
        .uint(5, chain.head_seq())
        .finish();
    let signature = sig::sign(&key, contexts::ACCOUNT_CARD, &card);
    Ok(Enc::new().bytes(1, &card).bytes(2, &signature).finish())
}

/// The AIK of a chain's link 0.
pub fn genesis_aik(chain: &Chain) -> [u8; 32] {
    chain.aik_signing(0).expect("a chain has genesis")
}

/// Every hand-over of a chain, as serialized `Handover`s in order.
pub fn handovers(chain: &Chain) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut prev = [0u8; 32];
    for link in chain.links() {
        if let Body::RemoveDevice { new_aik, .. } = &link.body {
            let old = chain
                .aik_signing(link.seq)
                .ok_or(Error::Malformed("no aik for a link"))?;
            let (handover, possession) = crate::chain::removal_signatures(&link.payload)?;
            out.push(
                Enc::new()
                    .uint(1, link.seq)
                    .bytes(2, &prev)
                    .bytes(3, &old)
                    .bytes(4, new_aik)
                    .bytes(5, &handover)
                    .bytes(6, &possession)
                    .finish(),
            );
        }
        prev = link.hash;
    }
    Ok(out)
}

/// Verifies a `SignedCard` with its account's hand-overs: an unbroken run
/// from its `genesis_aik` to its `aik`, both signatures of each, and the
/// card's own.
pub fn read(signed: &[u8], handovers: &[&[u8]]) -> Result<Card> {
    if handovers.len() > MAX_HANDOVERS {
        return Err(Error::Malformed("too many hand-overs"));
    }
    let s = pb::decode(signed, SIGNED_CARD)?;
    let c = pb::decode(s.bytes(1), CARD)?;
    let card = Card {
        account_id: c.bytes(1).try_into().map_err(|_| Error::Malformed("account id"))?,
        genesis_aik: array32(c.bytes(2), "genesis aik")?,
        axk_public: array32(c.bytes(3), "axk")?,
        aik: array32(c.bytes(4), "aik")?,
        chain_seq: c.u64(5),
    };
    let mut at: VerifyingKey = sig::ed25519_public(&card.genesis_aik)?;
    let mut last = 0;
    for h in handovers {
        let h = pb::decode(h, HANDOVER)?;
        let seq = h.u64(1);
        let prev = array32(h.bytes(2), "hand-over prev hash")?;
        let old = array32(h.bytes(3), "hand-over aik")?;
        let new = array32(h.bytes(4), "hand-over aik")?;
        if seq <= last || old != at.to_bytes() {
            return Err(Error::BadSignature("the hand-overs are not a run"));
        }
        let new_key = sig::ed25519_public(&new)?;
        let statement = handover_message(&card.account_id, seq, &prev, &old, &new);
        sig::verify(&at, contexts::AIK_HANDOVER, &statement, h.bytes(5))?;
        sig::verify(&new_key, contexts::AIK_POSSESSION, &statement, h.bytes(6))?;
        at = new_key;
        last = seq;
    }
    if at.to_bytes() != card.aik {
        return Err(Error::BadSignature("the card's aik is not the last handed to"));
    }
    sig::verify(&at, contexts::ACCOUNT_CARD, s.bytes(1), s.bytes(2))?;
    sig::x25519_public(&card.axk_public)?;
    Ok(card)
}

/// The fingerprint an invite link carries:
/// `SHA-256(ctx("koda-cloud/v1/friend-fingerprint") || account_id || genesis_aik)[0..20]`.
pub fn fingerprint(account_id: &[u8; 16], genesis_aik: &[u8; 32]) -> [u8; 20] {
    hash_ctx("koda-cloud/v1/friend-fingerprint", &[account_id, genesis_aik])[..20]
        .try_into()
        .expect("20 bytes")
}

/// What an invite's user shows the server: derived from the link's secret,
/// so the server never holds the secret itself.
pub fn invite_token(secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    hkdf::<32>(secret, &[], b"koda-cloud/v1/invite-token")
}

/// The hash of an invite's token, which the server keeps.
pub fn invite_hash(secret: &[u8; 32]) -> [u8; 32] {
    crate::primitives::sha256(&[invite_token(secret).as_slice()])
}

/// What proves to the inviter that a hello came from someone holding the
/// link: a tag under a key the server never learns, over both accounts.
pub fn invite_tag(secret: &[u8; 32], from: &[u8; 16], genesis_aik: &[u8; 32], to: &[u8; 16]) -> [u8; 32] {
    let key = hkdf::<32>(secret, &[], b"koda-cloud/v1/invite-proof");
    hmac(key.as_slice(), "koda-cloud/v1/invite-proof", &[from, genesis_aik, to])
}

/// Checks a hello's invite tag in constant time.
pub fn check_invite_tag(secret: &[u8; 32], from: &[u8; 16], genesis_aik: &[u8; 32], to: &[u8; 16], tag: &[u8]) -> bool {
    ct_eq(&invite_tag(secret, from, genesis_aik, to), tag)
}

/// The 60 digits two friends compare: the same on both sides.
pub fn safety_code(a: (&[u8; 16], &[u8; 32]), b: (&[u8; 16], &[u8; 32])) -> String {
    let a = [&a.0[..], a.1].concat();
    let b = [&b.0[..], b.1].concat();
    let (low, high) = if a <= b { (a, b) } else { (b, a) };
    let h = hash_ctx("koda-cloud/v1/safety-code", &[&low, &high]);
    let bytes = hkdf::<60>(&h, &[], b"koda-cloud/v1/safety-digits");
    bytes
        .chunks(5)
        .map(|c| {
            let n = c.iter().fold(0u64, |n, &x| (n << 8) | u64::from(x));
            format!("{:05}", n % 100_000)
        })
        .collect()
}
