//! Text forms of bytes (base64 for the C ABI's JSON, base64url for tokens,
//! base32 for ids in URLs, hex for ids shown to apps) and a lenient reader
//! for the server's responses.
//!
//! Responses are not signed, and the server may add fields to them (fields
//! are only ever added), so they are read leniently: unknown fields are
//! skipped. Everything signed or encrypted is still decoded strictly by
//! `koda-core`.

use koda_core::{Error, Result};

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

fn encode64(b: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for chunk in b.chunks(3) {
        let n = chunk.len();
        let v = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= n {
                out.push(alphabet[((v >> (18 - 6 * i)) & 63) as usize] as char);
            } else if pad {
                out.push('=');
            }
        }
    }
    out
}

fn decode64(s: &str, alphabet: &[u8; 64]) -> Result<Vec<u8>> {
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0;
    for c in s.bytes() {
        let v = alphabet
            .iter()
            .position(|&a| a == c)
            .ok_or(Error::Malformed("base64"))? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if bits >= 6 {
        return Err(Error::Malformed("base64 length"));
    }
    Ok(out)
}

/// Standard base64 with padding.
pub fn b64(b: &[u8]) -> String {
    encode64(b, B64, true)
}

/// Reads standard base64.
pub fn unb64(s: &str) -> Result<Vec<u8>> {
    decode64(s, B64)
}

/// base64url without padding, as tokens are sent.
pub fn b64url(b: &[u8]) -> String {
    encode64(b, B64URL, false)
}

/// Reads base64url without padding.
pub fn unb64url(s: &str) -> Result<Vec<u8>> {
    decode64(s, B64URL)
}

/// An id's URL form: unpadded lowercase base32 (protocol.md, "Ids").
pub fn b32(b: &[u8]) -> String {
    let mut out = String::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for &x in b {
        acc = (acc << 8) | u32::from(x);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Reads an id's URL form back.
pub fn unb32(s: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = B32
            .iter()
            .position(|&a| a == c)
            .ok_or(Error::Malformed("base32"))? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // Only an unpadded encoding's last bits may be left over, and they are zero.
    if bits >= 5 || acc != 0 {
        return Err(Error::Malformed("base32 length"));
    }
    Ok(out)
}

fn percent_decode(s: &str) -> Result<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = s
                .get(i + 1..i + 3)
                .ok_or(Error::Malformed("percent escape"))?;
            out.push(u8::from_str_radix(h, 16).map_err(|_| Error::Malformed("percent escape"))?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| Error::Malformed("percent escape"))
}

fn percent_encode(s: &str) -> String {
    s.bytes()
        .map(|c| match c {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (c as char).to_string()
            }
            _ => format!("%{c:02X}"),
        })
        .collect()
}

/// The pairing QR code's text: `koda-cloud://pair?v=1&s=<origin>&m=<mailbox id>`
/// (pairing.md, "Starting").
pub fn pair_link(origin: &str, mailbox: &[u8]) -> String {
    format!(
        "koda-cloud://pair?v=1&s={}&m={}",
        percent_encode(origin),
        b32(mailbox)
    )
}

/// Reads a pairing QR code: exactly `v`, `s` and `m`, once each, `v` 1. Returns the origin and
/// the 16-byte mailbox id.
pub fn read_pair_link(link: &str) -> Result<(String, [u8; 16])> {
    let query = link
        .strip_prefix("koda-cloud://pair?")
        .ok_or(Error::Malformed("not a pairing code"))?;
    let (mut v, mut s, mut m) = (None, None, None);
    for part in query.split('&') {
        let (k, val) = part
            .split_once('=')
            .ok_or(Error::Malformed("pairing code"))?;
        let slot = match k {
            "v" => &mut v,
            "s" => &mut s,
            "m" => &mut m,
            _ => return Err(Error::Malformed("pairing code")),
        };
        if slot.replace(val).is_some() {
            return Err(Error::Malformed("pairing code"));
        }
    }
    if v != Some("1") {
        return Err(Error::Malformed("pairing code version"));
    }
    let origin = percent_decode(s.ok_or(Error::Malformed("pairing code"))?)?;
    let id = array(
        &unb32(m.ok_or(Error::Malformed("pairing code"))?)?,
        "mailbox id",
    )?;
    Ok((origin, id))
}

/// The link a friend is invited with, also shown as a QR code
/// (friends.md, "Invites"): the secret and the fingerprint sit after the
/// `#`, which nothing sends to a server.
pub fn invite_link(origin: &str, invite: &[u8], secret: &[u8], fingerprint: &[u8]) -> String {
    format!(
        "koda-cloud://invite?v=1&s={}&i={}#{}.{}",
        percent_encode(origin),
        b32(invite),
        b64url(secret),
        b32(fingerprint)
    )
}

/// What an invite link carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteLink {
    /// The server both accounts must be on.
    pub origin: String,
    /// The invite.
    pub invite_id: [u8; 16],
    /// Its secret.
    pub secret: [u8; 32],
    /// The inviter's fingerprint.
    pub fingerprint: [u8; 20],
}

/// Reads an invite link: exactly `v`, `s` and `i`, once each, `v` 1, then
/// the secret and fingerprint.
pub fn read_invite_link(link: &str) -> Result<InviteLink> {
    let bad = Error::Malformed("not an invite link");
    let rest = link
        .trim()
        .strip_prefix("koda-cloud://invite?")
        .ok_or(bad.clone())?;
    let (query, private) = rest.split_once('#').ok_or(bad.clone())?;
    let (mut v, mut s, mut i) = (None, None, None);
    for part in query.split('&') {
        let (k, val) = part.split_once('=').ok_or(bad.clone())?;
        let slot = match k {
            "v" => &mut v,
            "s" => &mut s,
            "i" => &mut i,
            _ => return Err(bad),
        };
        if slot.replace(val).is_some() {
            return Err(bad);
        }
    }
    if v != Some("1") {
        return Err(Error::Malformed("invite link version"));
    }
    let (secret, fingerprint) = private.split_once('.').ok_or(bad.clone())?;
    Ok(InviteLink {
        origin: percent_decode(s.ok_or(bad.clone())?)?,
        invite_id: array(&unb32(i.ok_or(bad)?)?, "invite id")?,
        secret: array(&unb64url(secret)?, "invite secret")?,
        fingerprint: array(&unb32(fingerprint)?, "fingerprint")?,
    })
}

/// Lowercase hex.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Reads lowercase or uppercase hex.
pub fn unhex(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err(Error::Malformed("hex length"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| Error::Malformed("hex")))
        .collect()
}

/// A fixed-size array from bytes, or `Malformed`.
pub fn array<const N: usize>(b: &[u8], what: &'static str) -> Result<[u8; N]> {
    b.try_into().map_err(|_| Error::Malformed(what))
}

#[derive(Debug, Clone, Copy)]
enum Val<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
}

/// A response message, read leniently.
#[derive(Debug)]
pub struct Reply<'a>(Vec<(u32, Val<'a>)>);

fn varint(b: &[u8], at: &mut usize) -> Result<u64> {
    let mut v = 0u64;
    for i in 0..10 {
        let byte = *b.get(*at).ok_or(Error::Malformed("truncated varint"))?;
        *at += 1;
        v |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok(v);
        }
    }
    Err(Error::Malformed("varint"))
}

/// Reads a message, keeping varint and length-delimited fields and skipping
/// fixed-width ones.
pub fn read(b: &[u8]) -> Result<Reply<'_>> {
    let mut at = 0;
    let mut fields = Vec::new();
    while at < b.len() {
        let key = varint(b, &mut at)?;
        let num = u32::try_from(key >> 3).map_err(|_| Error::Malformed("field number"))?;
        match key & 7 {
            0 => fields.push((num, Val::Varint(varint(b, &mut at)?))),
            1 => at = at.checked_add(8).ok_or(Error::Malformed("field"))?,
            2 => {
                let len =
                    usize::try_from(varint(b, &mut at)?).map_err(|_| Error::Malformed("length"))?;
                let end = at
                    .checked_add(len)
                    .filter(|&e| e <= b.len())
                    .ok_or(Error::Malformed("truncated"))?;
                fields.push((num, Val::Bytes(&b[at..end])));
                at = end;
            }
            5 => at = at.checked_add(4).ok_or(Error::Malformed("field"))?,
            _ => return Err(Error::Malformed("wire type")),
        }
        if at > b.len() {
            return Err(Error::Malformed("truncated"));
        }
    }
    Ok(Reply(fields))
}

impl<'a> Reply<'a> {
    /// A length-delimited field; empty when absent.
    pub fn bytes(&self, num: u32) -> &'a [u8] {
        self.0
            .iter()
            .rev()
            .find_map(|(n, v)| match v {
                Val::Bytes(b) if *n == num => Some(*b),
                _ => None,
            })
            .unwrap_or(&[])
    }

    /// A string field; empty when absent or not UTF-8.
    pub fn string(&self, num: u32) -> String {
        String::from_utf8(self.bytes(num).to_vec()).unwrap_or_default()
    }

    /// A varint field; 0 when absent.
    pub fn u64(&self, num: u32) -> u64 {
        self.0
            .iter()
            .rev()
            .find_map(|(n, v)| match v {
                Val::Varint(x) if *n == num => Some(*x),
                _ => None,
            })
            .unwrap_or(0)
    }

    /// Every occurrence of a repeated length-delimited field.
    pub fn all(&self, num: u32) -> Vec<&'a [u8]> {
        self.0
            .iter()
            .filter_map(|(n, v)| match v {
                Val::Bytes(b) if *n == num => Some(*b),
                _ => None,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips() {
        for n in 0..40u8 {
            let b: Vec<u8> = (0..n).map(|i| i.wrapping_mul(37)).collect();
            assert_eq!(unb64(&b64(&b)).unwrap(), b);
            assert_eq!(unb64url(&b64url(&b)).unwrap(), b);
        }
        assert_eq!(b64(b"foobar"), "Zm9vYmFy");
        assert_eq!(b64(b"fo"), "Zm8=");
        assert_eq!(b64url(&[0xfb, 0xff]), "-_8");
        assert!(unb64("Zm9v!").is_err());
    }

    #[test]
    fn base32_is_rfc4648_lowercase() {
        assert_eq!(b32(b"foobar"), "mzxw6ytboi");
        assert_eq!(b32(&[0u8; 16]).len(), 26);
    }

    #[test]
    fn pairing_links_round_trip_strictly() {
        let id = [7u8; 16];
        let link = pair_link("https://cloud.example.org:8443", &id);
        assert_eq!(
            read_pair_link(&link).unwrap(),
            ("https://cloud.example.org:8443".into(), id)
        );
        assert_eq!(unb32(&b32(&id)).unwrap(), id);
        for bad in [
            "koda-cloud://pair?v=2&s=x&m=aa",
            "koda-cloud://pair?v=1&s=x",
            "koda-cloud://pair?v=1&v=1&s=x&m=aa",
            "koda-cloud://pair?v=1&s=x&m=aa&z=1",
            "https://pair?v=1&s=x&m=aa",
        ] {
            assert!(read_pair_link(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn invite_links_round_trip_strictly() {
        let link = invite_link("https://cloud.example.org", &[1; 16], &[2; 32], &[3; 20]);
        let read = read_invite_link(&link).unwrap();
        assert_eq!(
            (read.invite_id, read.secret, read.fingerprint),
            ([1; 16], [2; 32], [3; 20])
        );
        assert_eq!(read.origin, "https://cloud.example.org");
        for bad in [
            link.replace("v=1", "v=2"),
            link.replace("&i=", "&x="),
            link.replace('#', "&"),
            link.replace('.', ","),
            format!("{link}a"),
        ] {
            assert!(read_invite_link(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn replies_skip_unknown_fields() {
        // field 1 bytes "ab", field 9 fixed64, field 2 varint 300.
        let b = [
            0x0a, 2, b'a', b'b', 0x49, 1, 2, 3, 4, 5, 6, 7, 8, 0x10, 0xac, 0x02,
        ];
        let r = read(&b).unwrap();
        assert_eq!(r.bytes(1), b"ab");
        assert_eq!(r.u64(2), 300);
        assert!(read(&[0x0a, 5, 1]).is_err());
    }
}
