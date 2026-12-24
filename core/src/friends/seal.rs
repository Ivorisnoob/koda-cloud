//! Sealing hellos to an account and letters to a device (friends.md,
//! "Requests", "Letters"): HPKE base mode around signed, padded bytes.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use ed25519_dalek::SigningKey;
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use x25519_dalek::StaticSecret;
use zeroize::Zeroizing;

use super::card::{self, Card};
use super::social::{FriendHello, Letter};
use crate::pb::{self, Enc, Field};
use crate::primitives::{ctx, hkdf, random};
use crate::sig::{self, contexts};
use crate::{Error, Result};

const HELLO_INFO: &[u8] = b"koda-cloud/v1/friend-hello";
const LETTER_INFO: &[u8] = b"koda-cloud/v1/letter";

/// The sizes a padded plaintext may have.
pub const SIZES: [usize; 4] = [1024, 4096, 16_384, 49_152];
/// The largest signed message that fits.
pub const MAX_SIGNED: usize = 49_152 - 4;
/// `enc` and the tag.
const OVERHEAD: usize = 32 + 16;

const SIGNED: &[Field] = &[Field::bytes(1, MAX_SIGNED), Field::bytes(2, 64)];

fn pad(signed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let need = signed.len() + 4;
    let size = SIZES
        .into_iter()
        .find(|&s| s >= need)
        .ok_or(Error::LimitReached("message size"))?;
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    out.extend_from_slice(&(signed.len() as u32).to_be_bytes());
    out.extend_from_slice(signed);
    out.resize(size, 0);
    Ok(out)
}

fn unpad(plain: &[u8]) -> Result<&[u8]> {
    let (len, rest) = plain
        .split_first_chunk::<4>()
        .ok_or(Error::Malformed("padded length"))?;
    let len = u32::from_be_bytes(*len) as usize;
    if len > rest.len() {
        return Err(Error::Malformed("padded length"));
    }
    let (body, zeros) = rest.split_at(len);
    if zeros.iter().any(|&b| b != 0) {
        return Err(Error::Malformed("padding"));
    }
    Ok(body)
}

fn seal(to: &[u8; 32], info: &[u8], aad: &[u8], signed: &[u8]) -> Result<Vec<u8>> {
    sig::x25519_public(to)?;
    let pk = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(to).map_err(|_| Error::BadKey("sealing key"))?;
    let (enc, ct) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeS::Base,
        &pk,
        info,
        &pad(signed)?,
        aad,
    )
    .map_err(|_| Error::BadKey("HPKE seal"))?;
    let mut out = enc.to_bytes().to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open(key: &StaticSecret, info: &[u8], aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if !SIZES.into_iter().any(|s| s + OVERHEAD == sealed.len()) {
        return Err(Error::Malformed("sealed size"));
    }
    let sk =
        <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(&key.to_bytes()).map_err(|_| Error::BadKey("opening key"))?;
    let enc = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&sealed[..32]).map_err(|_| Error::BadKey("enc"))?;
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &sk,
        &enc,
        info,
        &sealed[32..],
        aad,
    )
    .map(Zeroizing::new)
    .map_err(|_| Error::BadSignature("sealed message does not open"))
}

/// Signs a hello with the AIK in force and seals it to the other account's
/// AXK.
pub fn seal_hello(aik: &SigningKey, from: &[u8; 16], to_axk: &[u8; 32], hello: &FriendHello) -> Result<Vec<u8>> {
    let body = hello.encode();
    let signature = sig::sign(aik, contexts::FRIEND_HELLO, &body);
    let signed = Enc::new().bytes(1, &body).bytes(2, &signature).finish();
    seal(to_axk, HELLO_INFO, &[&from[..], &hello.to_account_id].concat(), &signed)
}

/// Opens a hello from the account the server names, and checks its card, who
/// it is for and its signature.
pub fn open_hello(axk: &StaticSecret, from: &[u8; 16], to: &[u8; 16], sealed: &[u8]) -> Result<(Card, FriendHello)> {
    let plain = open(axk, HELLO_INFO, &[&from[..], to].concat(), sealed)?;
    let s = pb::decode(unpad(&plain)?, SIGNED)?;
    let hello = FriendHello::decode(s.bytes(1))?;
    let refs: Vec<&[u8]> = hello.handovers.iter().map(Vec::as_slice).collect();
    let card = card::read(&hello.card, &refs)?;
    if card.account_id != *from || hello.to_account_id != *to {
        return Err(Error::BadSignature("a hello for another account"));
    }
    let aik = sig::ed25519_public(&card.aik)?;
    sig::verify(&aik, contexts::FRIEND_HELLO, s.bytes(1), s.bytes(2))?;
    Ok((card, hello))
}

/// The devices and accounts a letter travels between, bound to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope {
    /// The letter.
    pub letter_id: [u8; 16],
    /// Who sent it.
    pub from_account_id: [u8; 16],
    /// The device that sent it.
    pub from_device_id: [u8; 16],
    /// Who it is for: the friend, also on the copies for the sender's own
    /// other devices.
    pub to_account_id: [u8; 16],
    /// The device this copy is for.
    pub to_device_id: [u8; 16],
}

impl Envelope {
    fn aad(&self) -> Vec<u8> {
        [
            self.letter_id,
            self.from_account_id,
            self.from_device_id,
            self.to_account_id,
            self.to_device_id,
        ]
        .concat()
    }
}

/// A letter signed once, to seal to each device.
pub fn sign_letter(dsk: &SigningKey, letter: &Letter) -> Result<Zeroizing<Vec<u8>>> {
    let body = letter.encode();
    let signature = sig::sign(dsk, contexts::LETTER, &body);
    let signed = Zeroizing::new(Enc::new().bytes(1, &body).bytes(2, &signature).finish());
    if signed.len() > MAX_SIGNED {
        return Err(Error::LimitReached("letter size"));
    }
    Ok(signed)
}

/// Seals a signed letter to one device's DXK.
pub fn seal_letter(to_dxk: &[u8; 32], envelope: &Envelope, signed: &[u8]) -> Result<Vec<u8>> {
    seal(to_dxk, LETTER_INFO, &envelope.aad(), signed)
}

/// An opened letter, not yet verified: its chain position says whether the
/// sender's chain has to be fetched first.
pub struct Opened {
    /// What it says, to be used only after [`Opened::verify`].
    letter: Letter,
    payload: Vec<u8>,
    signature: Vec<u8>,
}

/// Opens a letter with this device's DXK and requires its ids to be the
/// envelope's.
pub fn open_letter(dxk: &StaticSecret, envelope: &Envelope, sealed: &[u8]) -> Result<Opened> {
    let plain = open(dxk, LETTER_INFO, &envelope.aad(), sealed)?;
    let s = pb::decode(unpad(&plain)?, SIGNED)?;
    let letter = Letter::decode(s.bytes(1))?;
    if letter.letter_id != envelope.letter_id
        || letter.from_account_id != envelope.from_account_id
        || letter.from_device_id != envelope.from_device_id
        || letter.to_account_id != envelope.to_account_id
    {
        return Err(Error::BadSignature("a letter with another's ids"));
    }
    Ok(Opened {
        letter,
        payload: s.bytes(1).to_vec(),
        signature: s.bytes(2).to_vec(),
    })
}

impl Opened {
    /// The sender's chain head when it was written.
    pub fn chain_seq(&self) -> u64 {
        self.letter.chain_seq
    }

    /// The letter, once its signature verifies under the sending device's
    /// DSK from the sender's verified chain.
    pub fn verify(self, dsk: &[u8; 32]) -> Result<Letter> {
        let key = sig::ed25519_public(dsk)?;
        sig::verify(&key, contexts::LETTER, &self.payload, &self.signature)?;
        Ok(self.letter)
    }
}

/// The cipher and additional data a device keeps its friends under: a key
/// only its DSK gives, bound to the account and device.
fn store(dsk: &SigningKey, account_id: &[u8; 16], device_id: &[u8; 16]) -> (XChaCha20Poly1305, Vec<u8>) {
    let key = hkdf::<32>(dsk.as_bytes(), &[], b"koda-cloud/v1/friends-store");
    let mut aad = ctx("koda-cloud/v1/friends-store");
    aad.extend_from_slice(account_id);
    aad.extend_from_slice(device_id);
    (
        XChaCha20Poly1305::new_from_slice(key.as_slice()).expect("32-byte key"),
        aad,
    )
}

/// Seals what a device keeps of its friends between launches.
pub fn seal_store(dsk: &SigningKey, account_id: &[u8; 16], device_id: &[u8; 16], plain: &[u8]) -> Result<Vec<u8>> {
    let (key, aad) = store(dsk, account_id, device_id);
    let nonce = random::<24>();
    let ct = key
        .encrypt(&XNonce::from(nonce), Payload { msg: plain, aad: &aad })
        .map_err(|_| Error::Malformed("friends store"))?;
    Ok([&nonce[..], &ct].concat())
}

/// Opens what [`seal_store`] sealed.
pub fn open_store(
    dsk: &SigningKey,
    account_id: &[u8; 16],
    device_id: &[u8; 16],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let (nonce, ct) = sealed
        .split_first_chunk::<24>()
        .ok_or(Error::Malformed("friends store"))?;
    let (key, aad) = store(dsk, account_id, device_id);
    key.decrypt(&XNonce::from(*nonce), Payload { msg: ct, aad: &aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::BadSignature("friends store"))
}
