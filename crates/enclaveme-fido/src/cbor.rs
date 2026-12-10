//! The little CBOR (RFC 8949) that CTAP2 needs, in CTAP2's canonical form.
//!
//! Definite lengths only, no tags and no floats: CTAP2 messages use none of
//! them. Map keys are written shortest encoding first, then byte by byte,
//! as CTAP2 requires of the platform.

use crate::{Error, Result};

/// A CBOR data item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    /// An integer, from −2⁶⁴ to 2⁶⁴ − 1 in CBOR; here as an `i128`.
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
    Bool(bool),
    Null,
}

/// How deep items may nest in what an authenticator sends.
const MAX_DEPTH: usize = 16;

impl Value {
    /// A map with these entries. Their order does not matter.
    pub(crate) fn map(entries: impl IntoIterator<Item = (Value, Value)>) -> Self {
        Value::Map(entries.into_iter().collect())
    }

    pub(crate) fn text(text: &str) -> Self {
        Value::Text(text.to_owned())
    }

    pub(crate) fn bytes(bytes: &[u8]) -> Self {
        Value::Bytes(bytes.to_vec())
    }

    /// The value at `key` in a map.
    pub(crate) fn get(&self, key: &Value) -> Option<&Value> {
        match self {
            Value::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The value at the integer key `key` in a map.
    pub(crate) fn at(&self, key: i128) -> Option<&Value> {
        self.get(&Value::Int(key))
    }

    /// The value at the text key `key` in a map.
    pub(crate) fn field(&self, key: &str) -> Option<&Value> {
        self.get(&Value::text(key))
    }

    pub(crate) fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    pub(crate) fn as_int(&self) -> Option<i128> {
        match self {
            Value::Int(int) => Some(*int),
            _ => None,
        }
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub(crate) fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    /// The canonical encoding.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Value::Int(int) if *int >= 0 => head(out, 0, u64::try_from(*int).expect("in range")),
            Value::Int(int) => head(out, 1, u64::try_from(-1 - *int).expect("in range")),
            Value::Bytes(bytes) => {
                head(out, 2, bytes.len() as u64);
                out.extend_from_slice(bytes);
            }
            Value::Text(text) => {
                head(out, 3, text.len() as u64);
                out.extend_from_slice(text.as_bytes());
            }
            Value::Array(items) => {
                head(out, 4, items.len() as u64);
                for item in items {
                    item.write(out);
                }
            }
            Value::Map(entries) => {
                let mut encoded: Vec<(Vec<u8>, Vec<u8>)> = entries
                    .iter()
                    .map(|(key, value)| (key.encode(), value.encode()))
                    .collect();
                encoded.sort_by(|(a, _), (b, _)| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
                head(out, 5, encoded.len() as u64);
                for (key, value) in encoded {
                    out.extend_from_slice(&key);
                    out.extend_from_slice(&value);
                }
            }
            Value::Bool(false) => out.push(0xf4),
            Value::Bool(true) => out.push(0xf5),
            Value::Null => out.push(0xf6),
        }
    }

    /// Reads one item from the start of `bytes`; returns it and the rest.
    pub(crate) fn decode(bytes: &[u8]) -> Result<(Value, &[u8])> {
        read(bytes, 0).ok_or(Error::Protocol("the authenticator sent malformed CBOR"))
    }

    /// Reads exactly one item, with nothing after it.
    pub(crate) fn decode_all(bytes: &[u8]) -> Result<Value> {
        match Value::decode(bytes)? {
            (value, []) => Ok(value),
            _ => Err(Error::Protocol(
                "the authenticator sent bytes after its answer",
            )),
        }
    }
}

fn head(out: &mut Vec<u8>, major: u8, value: u64) {
    let major = major << 5;
    if value < 24 {
        out.push(major | value as u8);
    } else if let Ok(value) = u8::try_from(value) {
        out.extend_from_slice(&[major | 24, value]);
    } else if let Ok(value) = u16::try_from(value) {
        out.push(major | 25);
        out.extend_from_slice(&value.to_be_bytes());
    } else if let Ok(value) = u32::try_from(value) {
        out.push(major | 26);
        out.extend_from_slice(&value.to_be_bytes());
    } else {
        out.push(major | 27);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn take(bytes: &[u8], n: usize) -> Option<(&[u8], &[u8])> {
    (bytes.len() >= n).then(|| bytes.split_at(n))
}

fn read(bytes: &[u8], depth: usize) -> Option<(Value, &[u8])> {
    if depth > MAX_DEPTH {
        return None;
    }
    let (&first, rest) = bytes.split_first()?;
    let major = first >> 5;
    let info = first & 0x1f;
    if major == 7 {
        let value = match info {
            20 => Value::Bool(false),
            21 => Value::Bool(true),
            22 => Value::Null,
            _ => return None,
        };
        return Some((value, rest));
    }
    let (argument, rest) = match info {
        0..24 => (u64::from(info), rest),
        24 => take(rest, 1).map(|(n, rest)| (u64::from(n[0]), rest))?,
        25 => take(rest, 2).map(|(n, rest)| (u64::from(u16::from_be_bytes([n[0], n[1]])), rest))?,
        26 => take(rest, 4).map(|(n, rest)| {
            (
                u64::from(u32::from_be_bytes(n.try_into().expect("4"))),
                rest,
            )
        })?,
        27 => {
            take(rest, 8).map(|(n, rest)| (u64::from_be_bytes(n.try_into().expect("8")), rest))?
        }
        _ => return None,
    };
    // Nothing can hold more items or bytes than there are bytes left.
    let length = usize::try_from(argument).ok().filter(|n| *n <= rest.len());
    match major {
        0 => Some((Value::Int(i128::from(argument)), rest)),
        1 => Some((Value::Int(-1 - i128::from(argument)), rest)),
        2 => {
            let (bytes, rest) = take(rest, length?)?;
            Some((Value::Bytes(bytes.to_vec()), rest))
        }
        3 => {
            let (bytes, rest) = take(rest, length?)?;
            Some((Value::Text(String::from_utf8(bytes.to_vec()).ok()?), rest))
        }
        4 => {
            let mut rest = rest;
            let mut items = Vec::with_capacity(length?);
            for _ in 0..length? {
                let (item, after) = read(rest, depth + 1)?;
                items.push(item);
                rest = after;
            }
            Some((Value::Array(items), rest))
        }
        5 => {
            let mut rest = rest;
            let mut entries = Vec::with_capacity(length?);
            for _ in 0..length? {
                let (key, after) = read(rest, depth + 1)?;
                let (value, after) = read(after, depth + 1)?;
                entries.push((key, value));
                rest = after;
            }
            Some((Value::Map(entries), rest))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn integers_are_encoded_as_rfc_8949_says() {
        // RFC 8949, appendix A.
        for (int, expected) in [
            (0, "00"),
            (23, "17"),
            (24, "1818"),
            (100, "1864"),
            (1000, "1903e8"),
            (1_000_000, "1a000f4240"),
            (1_000_000_000_000, "1b000000e8d4a51000"),
            (-1, "20"),
            (-25, "3818"),
            (-1000, "3903e7"),
        ] {
            assert_eq!(hex(&Value::Int(int).encode()), expected, "{int}");
            let encoded = Value::Int(int).encode();
            let (back, rest) = Value::decode(&encoded).unwrap();
            assert_eq!((back, rest.len()), (Value::Int(int), 0));
        }
    }

    #[test]
    fn map_keys_are_in_ctap2_canonical_order() {
        // A COSE key: 1, 3, -1, -2, -3 whatever order they are given in.
        let key = Value::map([
            (Value::Int(-3), Value::bytes(&[2])),
            (Value::Int(1), Value::Int(2)),
            (Value::Int(-1), Value::Int(1)),
            (Value::Int(3), Value::Int(-25)),
            (Value::Int(-2), Value::bytes(&[1])),
        ]);
        assert_eq!(hex(&key.encode()), "a501020338182001214101224102");
        // Shorter text keys first.
        let credential = Value::map([
            (Value::text("type"), Value::text("public-key")),
            (Value::text("id"), Value::bytes(&[7])),
        ]);
        assert_eq!(
            hex(&credential.encode()),
            "a2626964410764747970656a7075626c69632d6b6579"
        );
    }

    #[test]
    fn what_is_read_is_what_was_written() {
        let value = Value::map([
            (
                Value::Int(1),
                Value::Array(vec![Value::text("FIDO_2_1"), Value::Null]),
            ),
            (Value::Int(2), Value::bytes(&[0; 300])),
            // Canonical order, so that what is read back is equal.
            (Value::text("x"), Value::Bool(false)),
            (Value::text("up"), Value::Bool(true)),
        ]);
        assert_eq!(Value::decode_all(&value.encode()).unwrap(), value);
    }

    #[test]
    fn malformed_input_is_refused() {
        for bad in [
            &[][..],
            &[0x18],                                                 // a length byte missing
            &[0x42, 1], // two bytes promised, one given
            &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // a huge array
            &[0x5f],    // indefinite length
            &[0xc0, 0x00], // a tag
            &[0xf9, 0, 0], // a float
            &[0x62, 0xff, 0xfe], // text that is not UTF-8
        ] {
            assert!(Value::decode(bad).is_err(), "{bad:?}");
        }
        let mut deep = vec![0x81; MAX_DEPTH + 2];
        deep.push(0);
        assert!(Value::decode(&deep).is_err());
        assert!(Value::decode_all(&[0, 0]).is_err());
    }
}
