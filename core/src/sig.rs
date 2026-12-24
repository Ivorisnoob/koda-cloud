//! The Ed25519 and X25519 profile (signatures.md).
//!
//! Every signature is over `context || 0x00 || message`. Public keys are
//! checked when admitted: canonical, on the curve, not of small order and in
//! the prime-order subgroup. Signatures need a canonical `R` not of small
//! order and `S < L`, under the cofactorless equation.

use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};

use crate::primitives::ctx;
use crate::{Error, Result};

/// Signing contexts (signatures.md). No context contains `0x00`.
pub mod contexts {
    /// A chain link's `signed_payload`, by the AIK in force.
    pub const CHAIN_LINK: &str = "koda-cloud/v1/chain-link";
    /// A device's binding to an account and AIK, by its DSK.
    pub const DEVICE_BINDING: &str = "koda-cloud/v1/device-binding";
    /// The session challenge, by the DSK.
    pub const AUTH_SESSION: &str = "koda-cloud/v1/auth-session";
    /// Registration, by the genesis AIK.
    pub const REGISTRATION: &str = "koda-cloud/v1/registration";
    /// A removal's hand-over statement, by the outgoing AIK.
    pub const AIK_HANDOVER: &str = "koda-cloud/v1/aik-handover";
    /// The same statement, by the new AIK.
    pub const AIK_POSSESSION: &str = "koda-cloud/v1/aik-possession";
    /// The recovery challenge, by the RSK.
    pub const RECOVERY_SESSION: &str = "koda-cloud/v1/recovery-session";
    /// Replacing the recovery key, by the AIK in force.
    pub const RECOVERY_REPLACE: &str = "koda-cloud/v1/recovery-replace";
    /// Deleting the account, by the DSK.
    pub const ACCOUNT_DELETE: &str = "koda-cloud/v1/account-delete";
    /// The recovery bundle's contents, by the AIK in force.
    pub const RECOVERY_BUNDLE: &str = "koda-cloud/v1/recovery-bundle";
    /// A key update's contents, by the AIK in force after its link.
    pub const KEY_UPDATE: &str = "koda-cloud/v1/key-update";
    /// An op's payload, by the writer's DSK.
    pub const OP: &str = "koda-cloud/v1/op";
    /// A snapshot's payload, by the writer's DSK.
    pub const SNAPSHOT: &str = "koda-cloud/v1/snapshot";
    /// A self message's payload, by the sender's DSK.
    pub const SELF: &str = "koda-cloud/v1/self";
    /// An account's card, by the AIK in force.
    pub const ACCOUNT_CARD: &str = "koda-cloud/v1/account-card";
    /// A friend hello, by the sender's AIK in force.
    pub const FRIEND_HELLO: &str = "koda-cloud/v1/friend-hello";
    /// A letter's payload, by the sending device's DSK.
    pub const LETTER: &str = "koda-cloud/v1/letter";
}

/// Checks 1 to 3 of signatures.md: canonical, on the curve, not of small
/// order. Returns the decoded point.
fn check_point(b: &[u8; 32]) -> Option<curve25519_dalek::EdwardsPoint> {
    let c = CompressedEdwardsY(*b);
    let p = c.decompress()?;
    // Re-encoding gives the same bytes only for a canonical encoding.
    if p.compress().0 != *b || p.is_small_order() {
        return None;
    }
    Some(p)
}

/// Admits an Ed25519 public key (AIK, DSK or recovery key): all four checks
/// of signatures.md.
pub fn ed25519_public(b: &[u8]) -> Result<VerifyingKey> {
    let b: [u8; 32] = b.try_into().map_err(|_| Error::BadKey("Ed25519 key is not 32 bytes"))?;
    let p = check_point(&b).ok_or(Error::BadKey("Ed25519 key is not canonical or has small order"))?;
    if !p.is_torsion_free() {
        return Err(Error::BadKey("Ed25519 key is not in the prime-order subgroup"));
    }
    VerifyingKey::from_bytes(&b).map_err(|_| Error::BadKey("Ed25519 key"))
}

/// Admits an X25519 public key (DXK or an ephemeral key): 32 bytes, top bit
/// clear, below `p`, and not of low order.
pub fn x25519_public(b: &[u8]) -> Result<XPublic> {
    let b: [u8; 32] = b.try_into().map_err(|_| Error::BadKey("X25519 key is not 32 bytes"))?;
    if b[31] & 0x80 != 0 {
        return Err(Error::BadKey("X25519 key has its top bit set"));
    }
    // Below p = 2^255 - 19: with the top bit clear, only the values from
    // p to 2^255 - 1 (ed ff .. ff 7f, ..., ff ff .. ff 7f) are not.
    if b[31] == 0x7f && b[1..31].iter().all(|&x| x == 0xff) && b[0] >= 0xed {
        return Err(Error::BadKey("X25519 key is not below p"));
    }
    let pk = XPublic::from(b);
    // A clamped scalar is a multiple of 8, so a low-order point gives zero
    // whatever the scalar.
    if !StaticSecret::from([1u8; 32]).diffie_hellman(&pk).was_contributory() {
        return Err(Error::BadKey("X25519 key has low order"));
    }
    Ok(pk)
}

/// Signs `message` under `context`.
pub fn sign(key: &SigningKey, context: &str, message: &[u8]) -> [u8; 64] {
    let mut m = ctx(context);
    m.extend_from_slice(message);
    key.sign(&m).to_bytes()
}

/// Verifies a signature over `message` under `context`, with the profile's
/// checks on `R` and `S`. `key` must already have been admitted.
pub fn verify(key: &VerifyingKey, context: &str, message: &[u8], signature: &[u8]) -> Result<()> {
    let s: [u8; 64] = signature
        .try_into()
        .map_err(|_| Error::BadSignature("signature is not 64 bytes"))?;
    let r: [u8; 32] = s[..32].try_into().expect("32 bytes");
    if check_point(&r).is_none() {
        return Err(Error::BadSignature("signature R is not canonical or has small order"));
    }
    // from_bytes refuses S >= L; verify_strict refuses a small-order R or
    // key and checks the cofactorless equation.
    let sig = Signature::from_bytes(&s);
    let mut m = ctx(context);
    m.extend_from_slice(message);
    key.verify_strict(&m, &sig)
        .map_err(|_| Error::BadSignature("signature"))
}

/// The Ed25519 key with this 32-byte seed (the RFC 8032 private key).
pub fn signing_key(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(seed)
}

/// A fresh Ed25519 key from the operating system's random source: a new
/// AIK for a genesis or a removal, or a new device's DSK.
pub fn generate_signing_key() -> SigningKey {
    let seed = zeroize::Zeroizing::new(crate::primitives::random::<32>());
    SigningKey::from_bytes(&seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_order_keys_refused() {
        // The identity, and the point of order 2 (y = -1).
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut minus_one = [0xffu8; 32];
        minus_one[0] = 0xec;
        minus_one[31] = 0x7f;
        for k in [identity, minus_one] {
            assert!(ed25519_public(&k).is_err());
        }
    }

    #[test]
    fn non_canonical_key_refused() {
        // y = p + 1, which reduces to the identity's y = 1.
        let mut k = [0xffu8; 32];
        k[0] = 0xee;
        k[31] = 0x7f;
        assert!(ed25519_public(&k).is_err());
    }

    #[test]
    fn mixed_order_key_refused() {
        let good = signing_key(&[7u8; 32]).verifying_key();
        let torsion = CompressedEdwardsY({
            let mut m = [0xffu8; 32];
            m[0] = 0xec;
            m[31] = 0x7f;
            m
        })
        .decompress()
        .unwrap();
        let mixed = (good.to_edwards() + torsion).compress().0;
        assert!(ed25519_public(&mixed).is_err());
        assert!(ed25519_public(good.as_bytes()).is_ok());
    }

    #[test]
    fn sign_verify_and_context_separation() {
        let k = signing_key(&[9u8; 32]);
        let vk = ed25519_public(k.verifying_key().as_bytes()).unwrap();
        let s = sign(&k, contexts::OP, b"m");
        assert!(verify(&vk, contexts::OP, b"m", &s).is_ok());
        assert!(verify(&vk, contexts::SNAPSHOT, b"m", &s).is_err());
        assert!(verify(&vk, contexts::OP, b"n", &s).is_err());
        // S + L is refused.
        let mut high = s;
        let l: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        let mut carry = 0u16;
        for i in 0..32 {
            let v = u16::from(high[32 + i]) + u16::from(l[i]) + carry;
            high[32 + i] = v as u8;
            carry = v >> 8;
        }
        assert!(verify(&vk, contexts::OP, b"m", &high).is_err());
    }

    #[test]
    fn x25519_checks() {
        assert!(x25519_public(&[0u8; 32]).is_err());
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(x25519_public(&one).is_err());
        let mut top = [9u8; 32];
        top[31] |= 0x80;
        assert!(x25519_public(&top).is_err());
        let mut p = [0xffu8; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        assert!(x25519_public(&p).is_err());
        let mut nine = [0u8; 32];
        nine[0] = 9;
        assert!(x25519_public(&nine).is_ok());
    }
}
