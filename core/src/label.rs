//! Device labels (chain.md, "Labels"): a device's name and platform, sealed
//! under the label key of the epoch they were written in, bound to the
//! account and the device they name, and padded to one size.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::data::Keys;
use crate::pb::{self, Enc, Field};
use crate::primitives::{ctx, hkdf, random};
use crate::{Error, Result};

const SUITE_V1: u8 = 0x01;
const PLAIN: usize = 192;
/// Every sealed label is this long.
pub const SEALED: usize = 1 + 8 + 24 + PLAIN + 16;
/// The longest name, in bytes of UTF-8.
pub const MAX_NAME: usize = 64;
/// The longest platform.
pub const MAX_PLATFORM: usize = 32;

/// A device's name and platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Label {
    /// What the person calls the device.
    pub name: String,
    /// The app's word for where it runs: `android`, `ios`, `macos`,
    /// `windows`.
    pub platform: String,
}

/// `LK(e) = HKDF(ARK_e, ac || u64(e), "koda-cloud/v1/label-key", 32)`.
pub fn label_key(ark: &[u8; 32], account_id: &[u8; 16], epoch: u64) -> Zeroizing<[u8; 32]> {
    let mut salt = [0u8; 24];
    salt[..16].copy_from_slice(account_id);
    salt[16..].copy_from_slice(&epoch.to_be_bytes());
    hkdf::<32>(ark, &salt, b"koda-cloud/v1/label-key")
}

fn aad(account_id: &[u8; 16], device_id: &[u8; 16]) -> Vec<u8> {
    let mut a = ctx("koda-cloud/v1/device-label");
    a.extend_from_slice(account_id);
    a.extend_from_slice(device_id);
    a
}

fn check(name: &str, platform: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_NAME || platform.len() > MAX_PLATFORM {
        return Err(Error::Malformed("label name or platform"));
    }
    Ok(())
}

/// Seals `label` for the device `device_id` under epoch `epoch`'s ARK, with
/// a fresh nonce.
pub fn seal(ark: &[u8; 32], account_id: &[u8; 16], epoch: u64, device_id: &[u8; 16], label: &Label) -> Result<Vec<u8>> {
    seal_with(ark, account_id, epoch, device_id, label, &random::<24>())
}

/// [`seal`] with a given nonce, for the vectors.
#[doc(hidden)]
pub fn seal_with(
    ark: &[u8; 32],
    account_id: &[u8; 16],
    epoch: u64,
    device_id: &[u8; 16],
    label: &Label,
    nonce: &[u8; 24],
) -> Result<Vec<u8>> {
    check(&label.name, &label.platform)?;
    let body = Enc::new()
        .bytes(1, label.name.as_bytes())
        .bytes(2, label.platform.as_bytes())
        .finish();
    let mut plain = Zeroizing::new([0u8; PLAIN]);
    plain[0] = body.len() as u8;
    plain[1..1 + body.len()].copy_from_slice(&body);
    let key = label_key(ark, account_id, epoch);
    let ct = XChaCha20Poly1305::new_from_slice(key.as_slice())
        .expect("32-byte key")
        .encrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: plain.as_slice(),
                aad: &aad(account_id, device_id),
            },
        )
        .map_err(|_| Error::Malformed("seal"))?;
    let mut out = Vec::with_capacity(SEALED);
    out.push(SUITE_V1);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Opens the label of `device_id` with the ARKs `keys` holds. `None` for an
/// empty label; an error for one the reader must refuse, whose device it
/// shows without a name.
pub fn open(keys: &impl Keys, device_id: &[u8; 16], sealed: &[u8]) -> Result<Option<Label>> {
    if sealed.is_empty() {
        return Ok(None);
    }
    if sealed.len() != SEALED || sealed[0] != SUITE_V1 {
        return Err(Error::Malformed("label size or suite"));
    }
    let epoch = u64::from_be_bytes(sealed[1..9].try_into().expect("8 bytes"));
    let ark = keys
        .ark(epoch)
        .ok_or(Error::Malformed("no ARK for the label's epoch"))?;
    let key = label_key(ark, keys.account_id(), epoch);
    let nonce = XNonce::from(<[u8; 24]>::try_from(&sealed[9..33]).expect("24 bytes"));
    let plain = Zeroizing::new(
        XChaCha20Poly1305::new_from_slice(key.as_slice())
            .expect("32-byte key")
            .decrypt(
                &nonce,
                Payload {
                    msg: &sealed[33..],
                    aad: &aad(keys.account_id(), device_id),
                },
            )
            .map_err(|_| Error::BadSignature("label does not open"))?,
    );
    let n = usize::from(plain[0]);
    if 1 + n > plain.len() || plain[1 + n..].iter().any(|&b| b != 0) {
        return Err(Error::Malformed("label length or padding"));
    }
    let m = pb::decode(
        &plain[1..1 + n],
        &[Field::string(1, MAX_NAME), Field::string(2, MAX_PLATFORM)],
    )?;
    let label = Label {
        name: m.string(1).to_owned(),
        platform: m.string(2).to_owned(),
    };
    check(&label.name, &label.platform)?;
    Ok(Some(label))
}
