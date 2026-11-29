//! Writing chain links (chain.md): genesis for a new account, and the links
//! a device appends to it.
//!
//! Every writer builds its link and then runs it through the same verifier
//! that checks links received from the server, so a link that comes out of
//! here is one every device and the server would accept at this head. None of
//! them changes the chain: the caller sends the link, and once the server has
//! stored it, appends it with [`Chain::append`] like any other.

use ed25519_dalek::SigningKey;

use super::{Chain, DEVICE_KEYS, Link, binding_message, handover_message, verify_device};
use crate::pb::{self, Enc};
use crate::sig::{self, contexts};
use crate::{Error, Result};

/// A device's entry in a chain: its `DeviceKeys` and the binding its DSK
/// signs over them for one account and AIK (chain.md, "Signatures and hash").
///
/// The device that will be listed makes it, since only it holds the DSK: the
/// first device for its genesis, a new device during pairing for the link
/// that adds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The serialized `DeviceKeys`, exactly as signed.
    pub device_keys: Vec<u8>,
    /// The DSK's signature over the binding.
    pub device_signature: [u8; 64],
}

impl Entry {
    /// Makes and checks the entry of the device with `device_id`, `dsk` and
    /// `dxk_public`, bound to `account_id` and `aik_public`, the AIK that will
    /// sign the link listing it. `sealed_label` is the device's name and
    /// platform already sealed under an account key, at most 512 bytes, or
    /// empty.
    pub fn new(
        account_id: &[u8; 16],
        aik_public: &[u8; 32],
        device_id: &[u8; 16],
        dsk: &SigningKey,
        dxk_public: &[u8; 32],
        sealed_label: &[u8],
    ) -> Result<Entry> {
        let device_keys = Enc::new()
            .bytes(1, device_id)
            .bytes(2, dsk.verifying_key().as_bytes())
            .bytes(3, dxk_public)
            .bytes(4, sealed_label)
            .finish();
        let device_signature = sig::sign(
            dsk,
            contexts::DEVICE_BINDING,
            &binding_message(account_id, aik_public, &device_keys),
        );
        let entry = Entry {
            device_keys,
            device_signature,
        };
        // The same checks a link listing it gets: id, keys, label size, and
        // the DSK not being the AIK.
        verify_device(account_id, aik_public, &entry.encode())?;
        Ok(entry)
    }

    /// The entry as one received from another device: `device_keys` and
    /// `device_signature` decoded from its message, checked when a link
    /// carrying it is written.
    pub fn from_parts(device_keys: &[u8], device_signature: &[u8]) -> Result<Entry> {
        pb::decode(device_keys, DEVICE_KEYS)?;
        Ok(Entry {
            device_keys: device_keys.to_vec(),
            device_signature: device_signature
                .try_into()
                .map_err(|_| Error::Malformed("device signature size"))?,
        })
    }

    /// The serialized `DeviceEntry`.
    pub fn encode(&self) -> Vec<u8> {
        Enc::new()
            .bytes(1, &self.device_keys)
            .bytes(2, &self.device_signature)
            .finish()
    }
}

/// A `ChainLinkPayload` with one body, in the field order every generated
/// encoder writes.
fn payload(account_id: &[u8; 16], seq: u64, prev_hash: &[u8], created_ms: i64, body: u32, b: &[u8]) -> Vec<u8> {
    Enc::new()
        .uint(1, 1)
        .bytes(2, account_id)
        .uint(3, seq)
        .bytes(4, prev_hash)
        .int(5, created_ms)
        .bytes(body, b)
        .finish()
}

impl Chain {
    /// Writes link 0 of a new account: `aik` is the account's first AIK and
    /// `first` the entry of its first device, bound to that AIK. The returned
    /// link has been verified as a genesis; [`Chain::genesis`] with its
    /// payload and signature gives the chain.
    pub fn write_genesis(account_id: &[u8; 16], aik: &SigningKey, first: &Entry, created_ms: i64) -> Result<Link> {
        let body = Enc::new()
            .bytes(1, aik.verifying_key().as_bytes())
            .bytes(2, &first.encode())
            .finish();
        let p = payload(account_id, 0, &[], created_ms, 10, &body);
        let s = sig::sign(aik, contexts::CHAIN_LINK, &p);
        let chain = Chain::genesis(account_id, &p, &s)?;
        Ok(chain.links[0].clone())
    }

    /// Writes the link adding the device of `entry`, which must be bound to
    /// this account and the AIK in force.
    pub fn write_add_device(&self, aik: &SigningKey, entry: &Entry, created_ms: i64) -> Result<Link> {
        let body = Enc::new().bytes(1, &entry.encode()).finish();
        self.sign_next(aik, created_ms, 11, &body)
    }

    /// Writes the link giving an active device a new sealed label.
    pub fn write_rename_device(
        &self,
        aik: &SigningKey,
        device_id: &[u8; 16],
        sealed_label: &[u8],
        created_ms: i64,
    ) -> Result<Link> {
        let body = Enc::new().bytes(1, device_id).bytes(2, sealed_label).finish();
        self.sign_next(aik, created_ms, 14, &body)
    }

    /// Writes the link moving the account to the next key epoch. It is sent
    /// with the recovery bundle re-sealed for the new epoch's ARK.
    pub fn write_rotate_epoch(&self, aik: &SigningKey, created_ms: i64) -> Result<Link> {
        let body = Enc::new().uint(1, self.epoch() + 1).finish();
        self.sign_next(aik, created_ms, 13, &body)
    }

    /// Writes the link in which `writer`, an active device of this account,
    /// removes another device and hands the account over to `new_aik`
    /// (security.md section 9). `new_aik` must be fresh
    /// ([`sig::generate_signing_key`]): never a key this account has had as
    /// its AIK nor any device's DSK. The link moves to the next epoch in the
    /// same step, and is sent with the recovery bundle re-sealed with the new
    /// AIK and ARK.
    ///
    /// A device cannot write its own removal, since it would learn the AIK
    /// that replaces the one it holds: another device removes it.
    pub fn write_remove_device(
        &self,
        aik: &SigningKey,
        writer: &[u8; 16],
        device_id: &[u8; 16],
        new_aik: &SigningKey,
        created_ms: i64,
    ) -> Result<Link> {
        if !self.active_devices().any(|d| d.device.id == *writer) {
            return Err(Error::Conflict("the writing device is not active"));
        }
        if writer == device_id {
            return Err(Error::Conflict("a device cannot remove itself"));
        }
        let seq = self.head_seq() + 1;
        let new_public = new_aik.verifying_key().to_bytes();
        let statement = handover_message(&self.account_id, seq, &self.head_hash(), &self.aik(), &new_public);
        let body = Enc::new()
            .bytes(1, device_id)
            .uint(2, self.epoch() + 1)
            .bytes(3, &new_public)
            .bytes(4, &sig::sign(aik, contexts::AIK_HANDOVER, &statement))
            .bytes(5, &sig::sign(new_aik, contexts::AIK_POSSESSION, &statement))
            .finish();
        self.sign_next(aik, created_ms, 12, &body)
    }

    /// Signs the link after the head with `body` and checks it as the next
    /// link.
    fn sign_next(&self, aik: &SigningKey, created_ms: i64, body: u32, b: &[u8]) -> Result<Link> {
        if aik.verifying_key().to_bytes() != self.aik() {
            return Err(Error::BadKey("not the AIK in force"));
        }
        let p = payload(
            &self.account_id,
            self.head_seq() + 1,
            &self.head_hash(),
            created_ms,
            body,
            b,
        );
        let s = sig::sign(aik, contexts::CHAIN_LINK, &p);
        self.check(&p, &s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::Body;
    use x25519_dalek::{PublicKey as XPublic, StaticSecret};

    const ACCOUNT: [u8; 16] = [0xa1; 16];

    struct Dev {
        id: [u8; 16],
        dsk: SigningKey,
        dxk: [u8; 32],
    }

    fn dev(n: u8) -> Dev {
        Dev {
            id: [n; 16],
            dsk: sig::signing_key(&[n; 32]),
            dxk: XPublic::from(&StaticSecret::from([n.wrapping_add(100); 32])).to_bytes(),
        }
    }

    fn entry(d: &Dev, aik: &SigningKey, label: &[u8]) -> Entry {
        Entry::new(&ACCOUNT, aik.verifying_key().as_bytes(), &d.id, &d.dsk, &d.dxk, label).unwrap()
    }

    fn append(c: &mut Chain, l: &Link) {
        c.append(&l.payload, &l.signature).unwrap();
    }

    /// A chain of `phone` and `laptop` under `aik`.
    fn two_devices(aik: &SigningKey) -> (Chain, Dev, Dev) {
        let (phone, laptop) = (dev(1), dev(2));
        let g = Chain::write_genesis(&ACCOUNT, aik, &entry(&phone, aik, b"phone"), 1).unwrap();
        let mut c = Chain::genesis(&ACCOUNT, &g.payload, &g.signature).unwrap();
        let l = c.write_add_device(aik, &entry(&laptop, aik, b"laptop"), 2).unwrap();
        append(&mut c, &l);
        (c, phone, laptop)
    }

    #[test]
    fn every_kind_of_link_verifies_from_genesis() {
        let aik = sig::generate_signing_key();
        let (mut c, phone, laptop) = two_devices(&aik);
        let tablet = dev(3);
        let l = c.write_rename_device(&aik, &laptop.id, b"renamed", 3).unwrap();
        append(&mut c, &l);
        let l = c.write_add_device(&aik, &entry(&tablet, &aik, b""), 4).unwrap();
        append(&mut c, &l);
        let l = c.write_rotate_epoch(&aik, 5).unwrap();
        append(&mut c, &l);
        let next = sig::generate_signing_key();
        let l = c.write_remove_device(&aik, &phone.id, &tablet.id, &next, 6).unwrap();
        append(&mut c, &l);
        let l = c.write_rotate_epoch(&next, 7).unwrap();
        append(&mut c, &l);

        assert_eq!(c.head_seq(), 6);
        assert_eq!(c.epoch(), 3);
        assert_eq!(c.aik(), next.verifying_key().to_bytes());
        assert_eq!(c.device(&laptop.id).unwrap().sealed_label, b"renamed");
        assert_eq!(c.active_devices().count(), 2);
        assert!(matches!(
            c.link(5).unwrap().body,
            Body::RemoveDevice { new_epoch: 2, .. }
        ));

        // The whole chain verifies again from its bytes, as another device
        // would receive it.
        let again = Chain::verify(&ACCOUNT, c.links().iter().map(|l| (&l.payload[..], &l.signature[..]))).unwrap();
        assert_eq!(again.head_hash(), c.head_hash());
    }

    #[test]
    fn writing_leaves_the_chain_as_it_was() {
        let aik = sig::generate_signing_key();
        let (c, _, laptop) = two_devices(&aik);
        let head = c.head_hash();
        c.write_rename_device(&aik, &laptop.id, b"x", 3).unwrap();
        assert_eq!((c.head_seq(), c.head_hash()), (1, head));
    }

    #[test]
    fn only_the_aik_in_force_signs() {
        let aik = sig::generate_signing_key();
        let (c, phone, laptop) = two_devices(&aik);
        let other = sig::generate_signing_key();
        assert_eq!(
            c.write_rotate_epoch(&other, 3),
            Err(Error::BadKey("not the AIK in force"))
        );

        // After a hand-over, the outgoing AIK writes nothing more.
        let mut c = c;
        let tablet = dev(3);
        let l = c.write_add_device(&aik, &entry(&tablet, &aik, b""), 3).unwrap();
        append(&mut c, &l);
        let next = sig::generate_signing_key();
        let l = c.write_remove_device(&aik, &phone.id, &tablet.id, &next, 4).unwrap();
        append(&mut c, &l);
        assert!(matches!(
            c.write_rename_device(&aik, &laptop.id, b"x", 5),
            Err(Error::BadKey(_))
        ));
    }

    #[test]
    fn removals_the_spec_forbids() {
        let aik = sig::generate_signing_key();
        let (mut c, phone, laptop) = two_devices(&aik);
        let next = sig::generate_signing_key();
        assert_eq!(
            c.write_remove_device(&aik, &phone.id, &phone.id, &next, 3),
            Err(Error::Conflict("a device cannot remove itself"))
        );
        assert_eq!(
            c.write_remove_device(&aik, &[9; 16], &laptop.id, &next, 3),
            Err(Error::Conflict("the writing device is not active"))
        );
        // A hand-over back to the AIK in force, or to a device's DSK.
        assert!(matches!(
            c.write_remove_device(&aik, &phone.id, &laptop.id, &aik, 3),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            c.write_remove_device(&aik, &phone.id, &laptop.id, &phone.dsk, 3),
            Err(Error::Conflict(_))
        ));

        let l = c.write_remove_device(&aik, &phone.id, &laptop.id, &next, 3).unwrap();
        append(&mut c, &l);
        // The removed laptop can neither write a removal nor be removed again.
        let third = sig::generate_signing_key();
        assert_eq!(
            c.write_remove_device(&next, &laptop.id, &phone.id, &third, 4),
            Err(Error::Conflict("the writing device is not active"))
        );
        assert!(matches!(
            c.write_rename_device(&next, &laptop.id, b"x", 4),
            Err(Error::Conflict(_))
        ));
        // Nor does a removal hand back to the outgoing AIK, which the
        // laptop still holds.
        let tablet = dev(3);
        let l = c.write_add_device(&next, &entry(&tablet, &next, b""), 4).unwrap();
        append(&mut c, &l);
        assert!(matches!(
            c.write_remove_device(&next, &phone.id, &tablet.id, &aik, 5),
            Err(Error::Conflict(_))
        ));
    }

    #[test]
    fn entries_the_chain_refuses() {
        let aik = sig::generate_signing_key();
        let (c, phone, _) = two_devices(&aik);
        // A device already listed, or one bound to another AIK.
        assert!(matches!(
            c.write_add_device(&aik, &entry(&phone, &aik, b""), 3),
            Err(Error::Conflict(_))
        ));
        let other = sig::generate_signing_key();
        assert!(matches!(
            c.write_add_device(&aik, &entry(&dev(3), &other, b""), 3),
            Err(Error::BadSignature(_))
        ));
        // Entries that are malformed in themselves are refused as they are
        // made.
        let t = dev(3);
        let pk = aik.verifying_key().to_bytes();
        assert!(Entry::new(&ACCOUNT, &pk, &[0; 16], &t.dsk, &t.dxk, b"").is_err());
        assert!(Entry::new(&ACCOUNT, &pk, &t.id, &t.dsk, &[0; 32], b"").is_err());
        assert!(Entry::new(&ACCOUNT, &pk, &t.id, &t.dsk, &t.dxk, &[0; 513]).is_err());
        assert!(Entry::new(&ACCOUNT, &pk, &t.id, &aik, &t.dxk, b"").is_err());
        Entry::new(&ACCOUNT, &pk, &t.id, &t.dsk, &t.dxk, &[0; 512]).unwrap();
        assert!(Entry::from_parts(&[0xff], &[0; 64]).is_err());
        assert!(Entry::from_parts(&[], &[0; 63]).is_err());
    }

    #[test]
    fn labels_over_their_maximum_are_refused() {
        let aik = sig::generate_signing_key();
        let (c, _, laptop) = two_devices(&aik);
        assert!(c.write_rename_device(&aik, &laptop.id, &[0; 513], 3).is_err());
        c.write_rename_device(&aik, &laptop.id, &[0; 512], 3).unwrap();
    }

    #[test]
    fn genesis_needs_an_entry_bound_to_its_aik() {
        let aik = sig::generate_signing_key();
        let other = sig::generate_signing_key();
        let e = entry(&dev(1), &other, b"");
        assert!(matches!(
            Chain::write_genesis(&ACCOUNT, &aik, &e, 1),
            Err(Error::BadSignature(_))
        ));
    }
}
