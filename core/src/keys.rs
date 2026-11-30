//! Key updates (keys.md): a new epoch's ARK, and after a removal the new
//! AIK, sealed to each device active after a `remove_device` or
//! `rotate_epoch` link, signed by the AIK in force after it.
//!
//! The device that writes such a link seals one update per device the chain
//! lists as active after it, itself included ([`seal_updates`]). Each device
//! takes the updates of the links after the secrets it holds, in order,
//! checking every one against its verified chain ([`apply_updates`]).

use ed25519_dalek::SigningKey;
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use x25519_dalek::StaticSecret;
use zeroize::Zeroizing;

use crate::chain::{Body, Chain, Link};
use crate::error::refuse;
use crate::pairing::AccountSecrets;
use crate::pb::{self, Enc, Field};
use crate::primitives::{array32, ct_eq};
use crate::sig::{self, contexts};
use crate::{Error, Result};

/// The HPKE info of a sealed key update.
pub const UPDATE_INFO: &[u8] = b"koda-cloud/v1/key-update";
/// The largest sealed key update the server stores.
pub const MAX_SEALED: usize = 512;
/// The smallest: `enc`, an empty plaintext and the tag.
const MIN_SEALED: usize = 32 + 16;
const MAX_CONTENTS: usize = 256;
/// The most key updates one link carries: one per active device, of which
/// an account has at most 1000 (chain.md, "Bodies").
pub const MAX_UPDATES: usize = 1000;

const SIGNED: &[Field] = &[Field::bytes(1, MAX_CONTENTS), Field::bytes(2, 64)];
const CONTENTS: &[Field] = &[
    Field::bytes(1, 16),
    Field::varint(2),
    Field::bytes(3, 32),
    Field::bytes(4, 16),
    Field::varint(5),
    Field::bytes(6, 32),
    Field::bytes(7, 32),
];

/// The associated data: `account_id || u64(seq) || device_id`.
fn aad(account_id: &[u8; 16], seq: u64, device_id: &[u8; 16]) -> [u8; 40] {
    let mut a = [0u8; 40];
    a[..16].copy_from_slice(account_id);
    a[16..24].copy_from_slice(&seq.to_be_bytes());
    a[24..].copy_from_slice(device_id);
    a
}

/// What a link that changes the secrets moves to: its new epoch, and for a
/// removal its new AIK.
fn moves_to(l: &Link) -> Option<(u64, Option<[u8; 32]>)> {
    match &l.body {
        Body::RemoveDevice { new_epoch, new_aik, .. } => Some((*new_epoch, Some(*new_aik))),
        Body::RotateEpoch { epoch } => Some((*epoch, None)),
        _ => None,
    }
}

/// One device's sealed key update, to send with its link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// The recipient.
    pub device_id: [u8; 16],
    /// `enc || ct`.
    pub sealed: Vec<u8>,
}

/// Seals the key updates of `link`, the next link of `chain`: a
/// `remove_device` or `rotate_epoch` the caller wrote and has not appended.
/// `ark` is the new epoch's ARK, fresh from [`crate::random`]. `signer` is
/// the AIK in force after the link: for a removal the new AIK (its seed
/// travels in each update), for a rotation the AIK in force. Gives one update
/// per device active after the link, the writer included.
pub fn seal_updates(chain: &Chain, link: &Link, ark: &[u8; 32], signer: &SigningKey) -> Result<Vec<Sealed>> {
    let (epoch, new_aik) = moves_to(link).ok_or(Error::Conflict("the link changes no secrets"))?;
    let mut after = chain.clone();
    after.append(&link.payload, &link.signature)?;
    if signer.verifying_key().to_bytes() != after.aik() {
        return Err(Error::BadKey("not the AIK in force after the link"));
    }
    let seed = Zeroizing::new(signer.to_bytes());
    let aik_seed: &[u8] = if new_aik.is_some() { seed.as_slice() } else { &[] };
    let account_id = *chain.account_id();
    let mut out = Vec::new();
    for d in after.active_devices() {
        let contents = Zeroizing::new(
            Enc::new()
                .bytes(1, &account_id)
                .uint(2, link.seq)
                .bytes(3, &link.hash)
                .bytes(4, &d.device.id)
                .uint(5, epoch)
                .bytes(6, ark)
                .bytes(7, aik_seed)
                .finish(),
        );
        let signature = sig::sign(signer, contexts::KEY_UPDATE, &contents);
        let signed = Zeroizing::new(Enc::new().bytes(1, &contents).bytes(2, &signature).finish());
        out.push(Sealed {
            device_id: d.device.id,
            sealed: seal_signed(&d.device.dxk, &account_id, link.seq, &d.device.id, &signed)?,
        });
    }
    Ok(out)
}

/// Seals a serialized `SignedKeyUpdate` to a DXK for link `seq`, for
/// [`seal_updates`] and the robustness tests.
#[doc(hidden)]
pub fn seal_signed(
    dxk_public: &[u8; 32],
    account_id: &[u8; 16],
    seq: u64,
    device_id: &[u8; 16],
    signed: &[u8],
) -> Result<Vec<u8>> {
    let pk = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(dxk_public).map_err(|_| Error::BadKey("dxk"))?;
    let (enc, ct) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeS::Base,
        &pk,
        UPDATE_INFO,
        signed,
        &aad(account_id, seq, device_id),
    )
    .map_err(|_| Error::BadKey("HPKE seal"))?;
    let mut sealed = enc.to_bytes().to_vec();
    sealed.extend_from_slice(&ct);
    if sealed.len() > MAX_SEALED {
        return Err(Error::Malformed("key update too large"));
    }
    Ok(sealed)
}

/// An opened and checked key update.
pub struct KeyUpdate {
    /// The link it goes with.
    pub seq: u64,
    /// The epoch it moves to.
    pub epoch: u64,
    /// That epoch's ARK.
    pub ark: Zeroizing<[u8; 32]>,
    /// A removal's new AIK, as its seed.
    pub aik_seed: Option<Zeroizing<[u8; 32]>>,
}

impl std::fmt::Debug for KeyUpdate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyUpdate")
            .field("seq", &self.seq)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// Opens and checks the update delivered for link `seq` (keys.md,
/// "Receiving", steps 1 to 5), for the device `device_id` whose DXK private
/// key is `dxk`, holding the ARKs up to `newest_epoch`. A refusal names its
/// step.
pub fn open_update(
    chain: &Chain,
    device_id: &[u8; 16],
    dxk: &StaticSecret,
    seq: u64,
    sealed: &[u8],
    newest_epoch: u64,
) -> Result<KeyUpdate> {
    let account_id = chain.account_id();
    // 1
    if sealed.len() < MIN_SEALED || sealed.len() > MAX_SEALED {
        return refuse(1, "size");
    }
    let sk = <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(&dxk.to_bytes()).map_err(|_| Error::BadKey("dxk"))?;
    let Ok(enc) = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&sealed[..32]) else {
        return refuse(1, "enc");
    };
    let Ok(signed) = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &sk,
        &enc,
        UPDATE_INFO,
        &sealed[32..],
        &aad(account_id, seq, device_id),
    ) else {
        return refuse(1, "does not open");
    };
    let signed = Zeroizing::new(signed);
    // 2
    let Ok(s) = pb::decode(&signed, SIGNED) else {
        return refuse(2, "SignedKeyUpdate");
    };
    let contents = s.bytes(1);
    let Ok(c) = pb::decode(contents, CONTENTS) else {
        return refuse(2, "KeyUpdateContents");
    };
    // 3
    if c.bytes(1) != account_id || c.u64(2) != seq || c.bytes(4) != device_id {
        return refuse(3, "not for this device and link");
    }
    let Some(link) = chain.link(seq) else {
        return refuse(3, "no link at seq");
    };
    let Some((epoch, new_aik)) = moves_to(link) else {
        return refuse(3, "the link changes no secrets");
    };
    if !ct_eq(c.bytes(3), &link.hash) {
        return refuse(3, "another link");
    }
    // 4
    let signer = chain.aik_after(seq).ok_or(Error::Conflict("no AIK after the link"))?;
    let key = sig::ed25519_public(&signer)?;
    if sig::verify(&key, contexts::KEY_UPDATE, contents, s.bytes(2)).is_err() {
        return refuse(4, "signature");
    }
    // 5
    if c.u64(5) != epoch || Some(epoch) != newest_epoch.checked_add(1) {
        return refuse(5, "epoch");
    }
    let Ok(ark) = array32(c.bytes(6), "ark") else {
        return refuse(5, "ark size");
    };
    let aik_seed = match new_aik {
        Some(public) => {
            let Ok(seed) = array32(c.bytes(7), "aik seed") else {
                return refuse(5, "a removal without its AIK");
            };
            let seed = Zeroizing::new(seed);
            if sig::signing_key(&seed).verifying_key().to_bytes() != public {
                return refuse(5, "aik seed is not the new AIK's");
            }
            Some(seed)
        }
        None if c.bytes(7).is_empty() => None,
        None => return refuse(5, "a rotation carries no AIK"),
    };
    Ok(KeyUpdate {
        seq,
        epoch,
        ark: Zeroizing::new(ark),
        aik_seed,
    })
}

/// What applying key updates left to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Applied {
    /// The secrets are at the chain's epoch and AIK.
    Current,
    /// The update for the link at this seq has not been fetched: fetch the
    /// key updates again, from after the last link applied.
    Missing(u64),
}

/// Takes the updates of every link of `chain` that moves past the epochs
/// `secrets` holds, in order, each opened and checked ([`open_update`]).
/// `updates` are the device's fetched updates as `(seq, sealed)`. Stops at
/// the first link whose update is missing. When none is, requires the
/// secrets to be the chain's: its epoch and the AIK in force.
///
/// On a refusal the secrets are left as they were before that update.
pub fn apply_updates(
    secrets: &mut AccountSecrets,
    chain: &Chain,
    device_id: &[u8; 16],
    dxk: &StaticSecret,
    updates: &[(u64, Vec<u8>)],
) -> Result<Applied> {
    for link in chain.links() {
        let Some((epoch, _)) = moves_to(link) else { continue };
        if epoch <= secrets.newest_epoch() {
            continue;
        }
        let Some((_, sealed)) = updates.iter().find(|(s, _)| *s == link.seq) else {
            return Ok(Applied::Missing(link.seq));
        };
        let u = open_update(chain, device_id, dxk, link.seq, sealed, secrets.newest_epoch())?;
        secrets.epochs.push(u.ark);
        if let Some(seed) = u.aik_seed {
            secrets.aik_seed = seed;
        }
    }
    if secrets.newest_epoch() != chain.epoch() || secrets.aik_public() != chain.aik() {
        return Err(Error::Conflict("the secrets are not the chain's"));
    }
    Ok(Applied::Current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::Entry;
    use crate::primitives::random;
    use crate::recovery;

    const ACCOUNT: [u8; 16] = [0x4b; 16];

    struct Dev {
        id: [u8; 16],
        dsk: SigningKey,
        dxk: StaticSecret,
    }

    fn dev(n: u8) -> Dev {
        Dev {
            id: [n; 16],
            dsk: sig::generate_signing_key(),
            dxk: StaticSecret::from(random::<32>()),
        }
    }

    fn entry(d: &Dev, aik: &SigningKey) -> Entry {
        Entry::new(
            &ACCOUNT,
            aik.verifying_key().as_bytes(),
            &d.id,
            &d.dsk,
            &recovery::x25519_public(&d.dxk),
            b"",
        )
        .unwrap()
    }

    fn secrets(aik: &SigningKey, ark: [u8; 32]) -> AccountSecrets {
        AccountSecrets {
            account_id: ACCOUNT,
            aik_seed: Zeroizing::new(aik.to_bytes()),
            axk_private: Zeroizing::new([7; 32]),
            epochs: vec![Zeroizing::new(ark)],
            rxk_public: recovery::x25519_public(&StaticSecret::from([8; 32])),
            rsk_public: sig::generate_signing_key().verifying_key().to_bytes(),
        }
    }

    fn sealed_for(u: &[Sealed], d: &Dev, seq: u64) -> (u64, Vec<u8>) {
        (seq, u.iter().find(|s| s.device_id == d.id).unwrap().sealed.clone())
    }

    #[test]
    fn a_rotation_and_a_removal_reach_the_devices_that_remain() {
        let aik = sig::generate_signing_key();
        let (a, b, c) = (dev(1), dev(2), dev(3));
        let g = Chain::write_genesis(&ACCOUNT, &aik, &entry(&a, &aik), 1).unwrap();
        let mut chain = Chain::genesis(&ACCOUNT, &g.payload, &g.signature).unwrap();
        for d in [&b, &c] {
            let l = chain.write_add_device(&aik, &entry(d, &aik), 2).unwrap();
            chain.append(&l.payload, &l.signature).unwrap();
        }

        // A rotates: every device gets an update, A's own included.
        let rot = chain.write_rotate_epoch(&aik, 3).unwrap();
        let ark1 = random::<32>();
        let u1 = seal_updates(&chain, &rot, &ark1, &aik).unwrap();
        assert_eq!(u1.len(), 3);
        chain.append(&rot.payload, &rot.signature).unwrap();

        // B removes C and hands over: A and B get the new AIK and ARK.
        let next = sig::generate_signing_key();
        let rm = chain.write_remove_device(&aik, &b.id, &c.id, &next, 4).unwrap();
        let ark2 = random::<32>();
        assert!(
            seal_updates(&chain, &rm, &ark2, &aik).is_err(),
            "signed by the outgoing AIK"
        );
        let u2 = seal_updates(&chain, &rm, &ark2, &next).unwrap();
        assert_eq!(u2.len(), 2);
        assert!(u2.iter().all(|s| s.device_id != c.id && s.sealed.len() <= MAX_SEALED));
        chain.append(&rm.payload, &rm.signature).unwrap();

        // A, holding the secrets of the start, catches up.
        let mut s = secrets(&aik, [9; 32]);
        let mut fetched = vec![sealed_for(&u1, &a, 3)];
        assert_eq!(
            apply_updates(&mut s, &chain, &a.id, &a.dxk, &fetched).unwrap(),
            Applied::Missing(4)
        );
        assert_eq!(s.newest_epoch(), 1);
        fetched.push(sealed_for(&u2, &a, 4));
        assert_eq!(
            apply_updates(&mut s, &chain, &a.id, &a.dxk, &fetched).unwrap(),
            Applied::Current
        );
        assert_eq!(*s.epochs[1], ark1);
        assert_eq!(*s.epochs[2], ark2);
        assert_eq!(s.aik_public(), next.verifying_key().to_bytes());
        // Applying again changes nothing.
        apply_updates(&mut s, &chain, &a.id, &a.dxk, &fetched).unwrap();
        assert_eq!(s.epochs.len(), 3);

        // C, removed, has the rotation's update but none for the removal,
        // and B's update does not open for it.
        let mut sc = secrets(&aik, [9; 32]);
        let theirs = vec![sealed_for(&u1, &c, 3), (4, sealed_for(&u2, &b, 4).1)];
        assert!(matches!(
            apply_updates(&mut sc, &chain, &c.id, &c.dxk, &theirs),
            Err(Error::Refused { step: 1, .. })
        ));
        assert_eq!(sc.newest_epoch(), 1, "the rotation was taken, the removal was not");
    }

    #[test]
    fn updates_are_bound_to_their_link_and_recipient() {
        let aik = sig::generate_signing_key();
        let (a, b) = (dev(1), dev(2));
        let g = Chain::write_genesis(&ACCOUNT, &aik, &entry(&a, &aik), 1).unwrap();
        let mut chain = Chain::genesis(&ACCOUNT, &g.payload, &g.signature).unwrap();
        let l = chain.write_add_device(&aik, &entry(&b, &aik), 2).unwrap();
        chain.append(&l.payload, &l.signature).unwrap();
        let rot = chain.write_rotate_epoch(&aik, 3).unwrap();
        let u = seal_updates(&chain, &rot, &[1; 32], &aik).unwrap();
        chain.append(&rot.payload, &rot.signature).unwrap();
        let (_, mine) = sealed_for(&u, &a, 2);
        open_update(&chain, &a.id, &a.dxk, 2, &mine, 0).unwrap();
        // Delivered for another seq, to another device, at the wrong epoch,
        // cut short.
        assert!(matches!(
            open_update(&chain, &a.id, &a.dxk, 1, &mine, 0),
            Err(Error::Refused { step: 1, .. })
        ));
        assert!(matches!(
            open_update(&chain, &b.id, &b.dxk, 2, &mine, 0),
            Err(Error::Refused { step: 1, .. })
        ));
        assert!(matches!(
            open_update(&chain, &a.id, &a.dxk, 2, &mine, 1),
            Err(Error::Refused { step: 5, .. })
        ));
        assert!(matches!(
            open_update(&chain, &a.id, &a.dxk, 2, &mine[..40], 0),
            Err(Error::Refused { step: 1, .. })
        ));
        // A link that changes no secrets takes none.
        let add = chain.write_rename_device(&aik, &b.id, b"x", 4).unwrap();
        assert!(seal_updates(&chain, &add, &[1; 32], &aik).is_err());
    }
}
