//! Strict protobuf decoding (encoding.md, "Strict rules") and the
//! deterministic encoder.
//!
//! Signed and encrypted messages are decoded against a fixed schema: every
//! field known with its wire type, each at most once unless repeated,
//! minimal varints and lengths, lengths within their maxima, `uint32` within
//! 32 bits, `bool` 0 or 1, strings valid UTF-8. Nothing is re-encoded to be
//! checked; callers hash and verify the bytes as received.

use crate::{Error, Result};

/// What a field holds, which fixes its wire type and its checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `uint64` or `int64` (varint).
    Varint,
    /// `uint32` (varint within 32 bits).
    Uint32,
    /// `bool` (varint 0 or 1).
    Bool,
    /// `bytes` or an embedded message (length-delimited).
    Bytes,
    /// `string` (length-delimited, valid UTF-8).
    String,
}

/// One field of a schema.
#[derive(Debug, Clone, Copy)]
pub struct Field {
    /// The field number.
    pub num: u32,
    /// What it holds.
    pub kind: Kind,
    /// For length-delimited fields, the largest length accepted.
    pub max_len: usize,
    /// For repeated fields, the most occurrences accepted; 1 for others.
    pub max_count: usize,
}

impl Field {
    /// A singular varint field.
    pub const fn varint(num: u32) -> Field {
        Field {
            num,
            kind: Kind::Varint,
            max_len: 0,
            max_count: 1,
        }
    }
    /// A singular `uint32` field.
    pub const fn uint32(num: u32) -> Field {
        Field {
            num,
            kind: Kind::Uint32,
            max_len: 0,
            max_count: 1,
        }
    }
    /// A singular `bool` field.
    pub const fn boolean(num: u32) -> Field {
        Field {
            num,
            kind: Kind::Bool,
            max_len: 0,
            max_count: 1,
        }
    }
    /// A singular `bytes` or message field of at most `max_len` bytes.
    pub const fn bytes(num: u32, max_len: usize) -> Field {
        Field {
            num,
            kind: Kind::Bytes,
            max_len,
            max_count: 1,
        }
    }
    /// A singular `string` field of at most `max_len` bytes.
    pub const fn string(num: u32, max_len: usize) -> Field {
        Field {
            num,
            kind: Kind::String,
            max_len,
            max_count: 1,
        }
    }
    /// A repeated `bytes` or message field.
    pub const fn repeated(num: u32, max_len: usize, max_count: usize) -> Field {
        Field {
            num,
            kind: Kind::Bytes,
            max_len,
            max_count,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Value<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
}

/// A strictly decoded message. Accessors return the field's default when it
/// is absent, as proto3 does.
#[derive(Debug)]
pub struct Msg<'a> {
    fields: Vec<(u32, Value<'a>)>,
}

/// Reads a minimal varint, returning it and the bytes it took.
fn read_varint(b: &[u8]) -> Result<(u64, usize)> {
    let mut v: u64 = 0;
    for i in 0..10 {
        let byte = *b.get(i).ok_or(Error::Malformed("truncated varint"))?;
        if i == 9 && byte > 1 {
            return Err(Error::Malformed("varint over 64 bits"));
        }
        v |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            if i > 0 && byte == 0 {
                return Err(Error::Malformed("varint not minimal"));
            }
            return Ok((v, i + 1));
        }
    }
    Err(Error::Malformed("varint over 64 bits"))
}

/// Decodes `b` strictly against `schema`.
pub fn decode<'a>(b: &'a [u8], schema: &[Field]) -> Result<Msg<'a>> {
    let mut fields: Vec<(u32, Value<'a>)> = Vec::new();
    let mut counts = vec![0usize; schema.len()];
    let mut rest = b;
    while !rest.is_empty() {
        let (key, n) = read_varint(rest)?;
        rest = &rest[n..];
        let num = u32::try_from(key >> 3).map_err(|_| Error::Malformed("field number"))?;
        let wire = key & 7;
        let i = schema
            .iter()
            .position(|f| f.num == num)
            .ok_or(Error::Malformed("unknown field"))?;
        let f = schema[i];
        counts[i] += 1;
        if counts[i] > f.max_count {
            return Err(Error::Malformed(if f.max_count == 1 {
                "field repeated"
            } else {
                "too many occurrences"
            }));
        }
        let value = match (f.kind, wire) {
            (Kind::Varint | Kind::Uint32 | Kind::Bool, 0) => {
                let (v, n) = read_varint(rest)?;
                rest = &rest[n..];
                if f.kind == Kind::Uint32 && v > u64::from(u32::MAX) {
                    return Err(Error::Malformed("uint32 over 32 bits"));
                }
                if f.kind == Kind::Bool && v > 1 {
                    return Err(Error::Malformed("bool not 0 or 1"));
                }
                Value::Varint(v)
            }
            (Kind::Bytes | Kind::String, 2) => {
                let (len, n) = read_varint(rest)?;
                rest = &rest[n..];
                if len > f.max_len as u64 {
                    return Err(Error::Malformed("field over its maximum length"));
                }
                let len = len as usize;
                if len > rest.len() {
                    return Err(Error::Malformed("truncated field"));
                }
                let v = &rest[..len];
                rest = &rest[len..];
                if f.kind == Kind::String && std::str::from_utf8(v).is_err() {
                    return Err(Error::Malformed("string not UTF-8"));
                }
                Value::Bytes(v)
            }
            _ => return Err(Error::Malformed("wrong wire type")),
        };
        fields.push((num, value));
    }
    Ok(Msg { fields })
}

impl<'a> Msg<'a> {
    fn first(&self, num: u32) -> Option<Value<'a>> {
        self.fields.iter().find(|(n, _)| *n == num).map(|(_, v)| *v)
    }

    /// A length-delimited field, empty when absent.
    pub fn bytes(&self, num: u32) -> &'a [u8] {
        match self.first(num) {
            Some(Value::Bytes(b)) => b,
            _ => &[],
        }
    }

    /// A string field, empty when absent. Decoding checked it is UTF-8.
    pub fn string(&self, num: u32) -> &'a str {
        std::str::from_utf8(self.bytes(num)).unwrap_or_default()
    }

    /// A varint field, 0 when absent.
    pub fn u64(&self, num: u32) -> u64 {
        match self.first(num) {
            Some(Value::Varint(v)) => v,
            _ => 0,
        }
    }

    /// An `int64` field, 0 when absent.
    pub fn i64(&self, num: u32) -> i64 {
        self.u64(num) as i64
    }

    /// A `uint32` field, 0 when absent. Decoding checked it fits.
    pub fn u32(&self, num: u32) -> u32 {
        self.u64(num) as u32
    }

    /// Whether a field is present.
    pub fn has(&self, num: u32) -> bool {
        self.first(num).is_some()
    }

    /// Every occurrence of a repeated length-delimited field, in order.
    pub fn all(&self, num: u32) -> impl Iterator<Item = &'a [u8]> + '_ {
        self.fields.iter().filter_map(move |(n, v)| match v {
            Value::Bytes(b) if *n == num => Some(*b),
            _ => None,
        })
    }
}

/// Writes a message field by field, in ascending field order, leaving out
/// default values as proto3 encoders do. The bytes are what the generated
/// encoders of every language write for the same values.
#[derive(Debug, Default, Clone)]
pub struct Enc(Vec<u8>);

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

impl Enc {
    /// An empty message.
    pub fn new() -> Enc {
        Enc(Vec::new())
    }

    /// A length-delimited field; left out when empty.
    pub fn bytes(mut self, num: u32, v: &[u8]) -> Enc {
        if !v.is_empty() {
            put_varint(&mut self.0, (u64::from(num) << 3) | 2);
            put_varint(&mut self.0, v.len() as u64);
            self.0.extend_from_slice(v);
        }
        self
    }

    /// A varint field; left out when 0.
    pub fn uint(mut self, num: u32, v: u64) -> Enc {
        if v != 0 {
            put_varint(&mut self.0, u64::from(num) << 3);
            put_varint(&mut self.0, v);
        }
        self
    }

    /// An `int64` field; left out when 0.
    pub fn int(self, num: u32, v: i64) -> Enc {
        self.uint(num, v as u64)
    }

    /// The encoded bytes.
    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHEMA: &[Field] = &[
        Field::bytes(1, 4),
        Field::varint(2),
        Field::uint32(3),
        Field::boolean(4),
        Field::repeated(5, 8, 2),
        Field::string(6, 8),
    ];

    #[test]
    fn round_trip() {
        let b = Enc::new()
            .bytes(1, b"ab")
            .uint(2, 300)
            .uint(3, 7)
            .uint(4, 1)
            .bytes(5, b"x")
            .bytes(5, b"y")
            .bytes(6, b"hi")
            .finish();
        let m = decode(&b, SCHEMA).unwrap();
        assert_eq!(m.bytes(1), b"ab");
        assert_eq!(m.u64(2), 300);
        assert_eq!(m.u32(3), 7);
        assert_eq!(m.u64(4), 1);
        assert_eq!(m.all(5).collect::<Vec<_>>(), vec![b"x".as_slice(), b"y".as_slice()]);
        assert_eq!(m.string(6), "hi");
        assert_eq!(m.bytes(9), b"");
    }

    #[test]
    fn refusals() {
        let cases: &[(&str, &[u8])] = &[
            ("unknown field", &[0x38, 0x01]),
            ("repeated singular", &[0x10, 0x01, 0x10, 0x02]),
            ("wrong wire type", &[0x0a ^ 0x02, 0x01]),
            ("non-minimal varint", &[0x10, 0x81, 0x00]),
            ("non-minimal tag", &[0x90, 0x00, 0x01]),
            ("non-minimal length", &[0x0a, 0x81, 0x00]),
            ("over max length", &[0x0a, 0x05, 1, 2, 3, 4, 5]),
            ("truncated", &[0x0a, 0x03, 1]),
            ("uint32 overflow", &[0x18, 0x80, 0x80, 0x80, 0x80, 0x10]),
            ("bool 2", &[0x20, 0x02]),
            ("too many repeated", &[0x2a, 0x00, 0x2a, 0x00, 0x2a, 0x00]),
            ("bad utf-8", &[0x32, 0x01, 0xff]),
            (
                "varint over 64 bits",
                &[0x10, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02],
            ),
        ];
        for (name, b) in cases {
            assert!(decode(b, SCHEMA).is_err(), "{name} accepted");
        }
    }

    #[test]
    fn any_order_and_defaults() {
        // Fields out of order and a default value present are accepted.
        let m = decode(&[0x10, 0x00, 0x0a, 0x01, 0x61], SCHEMA).unwrap();
        assert_eq!(m.bytes(1), b"a");
        assert_eq!(m.u64(2), 0);
    }
}
