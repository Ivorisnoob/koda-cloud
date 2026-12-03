//! The recovery key, its two derived keys, and the recovery bundle
//! (recovery.md, "Keys and the bundle"; security.md section 10).
//!
//! The recovery key `RK` is 256 random bits shown once as 24 BIP-39 words.
//! No device keeps it: the device that makes it shows the words, derives RSK
//! and RXK, and drops it. The bundle is the account secrets, signed by the
//! AIK in force together with the chain head they belong to, and sealed to
//! RXK's public half, so every linked device can re-seal it and none can
//! open it.

use ed25519_dalek::SigningKey;
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroizing;

use crate::chain::Chain;
use crate::pairing::AccountSecrets;
use crate::pb::{self, Enc, Field};
use crate::primitives::{array32, ct_eq, hkdf, random, sha256};
use crate::sig::{self, contexts};
use crate::{Error, Result};

const WORDS: &str = include_str!("recovery/english.txt");
const SIGNING_INFO: &[u8] = b"koda-cloud/v1/recovery-signing-key";
const SEALING_INFO: &[u8] = b"koda-cloud/v1/recovery-sealing-key";
/// The HPKE info of the sealed bundle.
pub const BUNDLE_INFO: &[u8] = b"koda-cloud/v1/recovery-bundle";
/// The largest wrapped bundle the server stores (chain.md, "Appending").
pub const MAX_WRAPPED: usize = 64 * 1024;

/// BIP-39's English list, in order: the only words a recovery key is
/// spelt with, so an app can check and complete each word as it is typed.
pub fn word_list() -> impl Iterator<Item = &'static str> {
    WORDS.lines()
}

/// The recovery key. Dropping it wipes it.
pub struct RecoveryKey(Zeroizing<[u8; 32]>);

impl RecoveryKey {
    /// A fresh key from the operating system's random source.
    pub fn generate() -> RecoveryKey {
        RecoveryKey(Zeroizing::new(random()))
    }

    /// The key with these 32 bytes, for tests and vectors.
    pub fn from_bytes(b: [u8; 32]) -> RecoveryKey {
        RecoveryKey(Zeroizing::new(b))
    }

    /// The 24 words: the 256 bits and an 8-bit checksum, the first byte of
    /// their SHA-256, in 11-bit groups (BIP-39), separated by single spaces.
    pub fn words(&self) -> Zeroizing<String> {
        let list: Vec<&str> = word_list().collect();
        let mut bits = Zeroizing::new([0u8; 33]);
        bits[..32].copy_from_slice(self.0.as_slice());
        bits[32] = sha256(&[self.0.as_slice()])[0];
        let mut out = Zeroizing::new(String::new());
        for i in 0..24 {
            let mut index = 0usize;
            for b in 0..11 {
                let bit = i * 11 + b;
                index = (index << 1) | usize::from((bits[bit / 8] >> (7 - bit % 8)) & 1);
            }
            if i > 0 {
                out.push(' ');
            }
            out.push_str(list[index]);
        }
        out
    }

    /// Reads 24 words back, in any case and with any whitespace between
    /// them, refusing an unknown word or a wrong checksum.
    pub fn from_words(words: &str) -> Result<RecoveryKey> {
        let list: Vec<&str> = word_list().collect();
        let given: Vec<String> = words.split_whitespace().map(str::to_lowercase).collect();
        if given.len() != 24 {
            return Err(Error::Malformed("not 24 words"));
        }
        let mut bits = Zeroizing::new([0u8; 33]);
        for (i, w) in given.iter().enumerate() {
            let index = list
                .binary_search(&w.as_str())
                .map_err(|_| Error::Malformed("not a recovery word"))?;
            for b in 0..11 {
                if (index >> (10 - b)) & 1 == 1 {
                    let bit = i * 11 + b;
                    bits[bit / 8] |= 1 << (7 - bit % 8);
                }
            }
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&bits[..32]);
        if sha256(&[key.as_slice()])[0] != bits[32] {
            return Err(Error::Malformed("recovery words checksum"));
        }
        Ok(RecoveryKey(key))
    }

    /// RSK: `HKDF(RK, -, "koda-cloud/v1/recovery-signing-key", 32)` as an
    /// Ed25519 seed. Its public half is the account's `recovery_public_key`.
    pub fn signing_key(&self) -> SigningKey {
        sig::signing_key(&hkdf::<32>(self.0.as_slice(), &[], SIGNING_INFO))
    }

    /// RXK: `HKDF(RK, -, "koda-cloud/v1/recovery-sealing-key", 32)` as an
    /// X25519 private key. The bundle is sealed to its public half.
    pub fn sealing_key(&self) -> StaticSecret {
        StaticSecret::from(*hkdf::<32>(self.0.as_slice(), &[], SEALING_INFO))
    }
}

/// What the AIK signs in a bundle: the serialized `RecoveryBundleContents`.
fn contents(account_id: &[u8; 16], head_seq: u64, head_hash: &[u8; 32], secrets: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        Enc::new()
            .bytes(1, account_id)
            .uint(2, head_seq)
            .bytes(3, head_hash)
            .bytes(4, secrets)
            .finish(),
    )
}

/// Seals the account secrets as the bundle of the chain's head: signed by
/// the AIK in force, sealed to `secrets.rxk_public`, associated data the
/// account id. Returns the `wrapped_recovery_bundle` (`enc || ct`).
pub fn seal_bundle(chain: &Chain, secrets: &AccountSecrets) -> Result<Vec<u8>> {
    if secrets.account_id != *chain.account_id() || secrets.aik_public() != chain.aik() {
        return Err(Error::Conflict("the secrets are not of this chain's head"));
    }
    let aik = sig::signing_key(&secrets.aik_seed);
    let c = contents(
        &secrets.account_id,
        chain.head_seq(),
        &chain.head_hash(),
        &secrets.encode(),
    );
    let signature = sig::sign(&aik, contexts::RECOVERY_BUNDLE, &c);
    let bundle = Zeroizing::new(Enc::new().bytes(1, &c).bytes(2, &signature).finish());
    let pk = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&secrets.rxk_public).map_err(|_| Error::BadKey("rxk"))?;
    let (enc, ct) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeS::Base,
        &pk,
        BUNDLE_INFO,
        &bundle,
        &secrets.account_id,
    )
    .map_err(|_| Error::BadKey("HPKE seal"))?;
    let mut out = enc.to_bytes().to_vec();
    out.extend_from_slice(&ct);
    if out.len() > MAX_WRAPPED {
        return Err(Error::Malformed("bundle too large"));
    }
    Ok(out)
}

/// An opened bundle, not yet trusted: [`OpenedBundle::check`] ties it to a
/// verified chain.
pub struct OpenedBundle {
    /// The chain head it was sealed at.
    pub head_seq: u64,
    /// That link's hash.
    pub head_hash: [u8; 32],
    /// The account secrets.
    pub secrets: AccountSecrets,
    contents: Zeroizing<Vec<u8>>,
    signature: Vec<u8>,
}

/// Opens a wrapped bundle of `account_id` with RXK.
pub fn open_bundle(rxk: &StaticSecret, account_id: &[u8; 16], wrapped: &[u8]) -> Result<OpenedBundle> {
    if wrapped.len() < 32 + 16 || wrapped.len() > MAX_WRAPPED {
        return Err(Error::Malformed("wrapped bundle size"));
    }
    let sk = <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(&rxk.to_bytes()).map_err(|_| Error::BadKey("rxk"))?;
    let enc = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&wrapped[..32]).map_err(|_| Error::BadKey("enc"))?;
    let bundle = Zeroizing::new(
        hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &OpModeR::Base,
            &sk,
            &enc,
            BUNDLE_INFO,
            &wrapped[32..],
            account_id,
        )
        .map_err(|_| Error::BadSignature("bundle does not open"))?,
    );
    let b = pb::decode(&bundle, &[Field::bytes(1, MAX_WRAPPED), Field::bytes(2, 64)])?;
    let c = pb::decode(
        b.bytes(1),
        &[
            Field::bytes(1, 16),
            Field::varint(2),
            Field::bytes(3, 32),
            Field::bytes(4, MAX_WRAPPED),
        ],
    )?;
    if c.bytes(1) != account_id {
        return Err(Error::Conflict("bundle of another account"));
    }
    let secrets = AccountSecrets::decode(c.bytes(4))?;
    if secrets.account_id != *account_id {
        return Err(Error::Conflict("secrets of another account"));
    }
    Ok(OpenedBundle {
        head_seq: c.u64(2),
        head_hash: array32(c.bytes(3), "head hash")?,
        contents: Zeroizing::new(b.bytes(1).to_vec()),
        signature: b.bytes(2).to_vec(),
        secrets,
    })
}

impl OpenedBundle {
    /// The checks of security.md section 10, against the chain verified from
    /// genesis: the bundle's AIK is the AIK in force, its signature verifies
    /// under that key, and the head it names is in the chain.
    pub fn check(&self, chain: &Chain) -> Result<()> {
        let aik = self.secrets.aik_public();
        if aik != chain.aik() {
            return Err(Error::Conflict("the bundle's aik is not the one in force"));
        }
        let key = sig::ed25519_public(&aik)?;
        sig::verify(&key, contexts::RECOVERY_BUNDLE, &self.contents, &self.signature)
            .map_err(|_| Error::BadSignature("bundle signature"))?;
        match chain.link(self.head_seq) {
            Some(l) if ct_eq(&l.hash, &self.head_hash) => Ok(()),
            _ => Err(Error::Conflict("the bundle's head is not in the chain")),
        }
    }
}

/// The public half of an X25519 private key.
pub fn x25519_public(k: &StaticSecret) -> [u8; 32] {
    XPublic::from(k).to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::Entry;

    #[test]
    fn the_word_list_is_bip39s() {
        let list: Vec<&str> = word_list().collect();
        assert_eq!(list.len(), 2048);
        assert!(list.windows(2).all(|w| w[0] < w[1]), "sorted, for the search");
        assert_eq!((list[0], list[2047]), ("abandon", "zoo"));
    }

    #[test]
    fn words_round_trip_and_match_bip39() {
        // BIP-39's own vector: 256 bits of zeros.
        let zero = RecoveryKey::from_bytes([0; 32]);
        assert_eq!(
            zero.words().as_str(),
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
        );
        // And 0x7f repeated.
        let sevens = RecoveryKey::from_bytes([0x7f; 32]);
        assert_eq!(
            sevens.words().as_str(),
            "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth \
             useful legal winner thank year wave sausage worth title"
        );
        let k = RecoveryKey::generate();
        let back = RecoveryKey::from_words(&k.words().to_uppercase()).unwrap();
        assert_eq!(back.0.as_slice(), k.0.as_slice());
    }

    #[test]
    fn bad_words_are_refused() {
        let k = RecoveryKey::from_bytes([0x7f; 32]);
        let words = k.words();
        let mut w: Vec<&str> = words.split(' ').collect();
        assert!(RecoveryKey::from_words(&w[..23].join(" ")).is_err());
        w[23] = "legal";
        assert!(RecoveryKey::from_words(&w.join(" ")).is_err(), "checksum");
        w[23] = "notaword";
        assert!(RecoveryKey::from_words(&w.join(" ")).is_err());
    }

    #[test]
    fn a_bundle_opens_only_with_its_key_and_checks_against_its_chain() {
        let account_id = [5u8; 16];
        let aik = sig::generate_signing_key();
        let dsk = sig::generate_signing_key();
        let dxk = x25519_public(&StaticSecret::from([9u8; 32]));
        let e = Entry::new(&account_id, aik.verifying_key().as_bytes(), &[1; 16], &dsk, &dxk, b"").unwrap();
        let g = Chain::write_genesis(&account_id, &aik, &e, 1).unwrap();
        let chain = Chain::genesis(&account_id, &g.payload, &g.signature).unwrap();
        let rk = RecoveryKey::generate();
        let secrets = AccountSecrets {
            account_id,
            aik_seed: Zeroizing::new(aik.to_bytes()),
            axk_private: Zeroizing::new([2; 32]),
            epochs: vec![Zeroizing::new([3; 32])],
            rxk_public: x25519_public(&rk.sealing_key()),
            rsk_public: rk.signing_key().verifying_key().to_bytes(),
        };
        let wrapped = seal_bundle(&chain, &secrets).unwrap();
        let opened = open_bundle(&rk.sealing_key(), &account_id, &wrapped).unwrap();
        opened.check(&chain).unwrap();
        assert_eq!(opened.secrets.encode(), secrets.encode());
        assert_eq!((opened.head_seq, opened.head_hash), (0, chain.head_hash()));

        let other = RecoveryKey::generate();
        assert!(open_bundle(&other.sealing_key(), &account_id, &wrapped).is_err());
        assert!(open_bundle(&rk.sealing_key(), &[6; 16], &wrapped).is_err());
        let mut cut = wrapped.clone();
        cut.pop();
        assert!(open_bundle(&rk.sealing_key(), &account_id, &cut).is_err());

        // Against a chain whose AIK moved on, the bundle is refused.
        let tablet = sig::generate_signing_key();
        let tablet_dxk = x25519_public(&StaticSecret::from([8u8; 32]));
        let te = Entry::new(
            &account_id,
            aik.verifying_key().as_bytes(),
            &[2; 16],
            &tablet,
            &tablet_dxk,
            b"",
        )
        .unwrap();
        let mut moved = chain.clone();
        let l = moved.write_add_device(&aik, &te, 2).unwrap();
        moved.append(&l.payload, &l.signature).unwrap();
        let next = sig::generate_signing_key();
        let r = moved.write_remove_device(&aik, &[1; 16], &[2; 16], &next, 3).unwrap();
        moved.append(&r.payload, &r.signature).unwrap();
        assert!(opened.check(&moved).is_err());
    }
}
