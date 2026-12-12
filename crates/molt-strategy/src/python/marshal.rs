//! Decoder for the subset of Python's `marshal` format used by archive
//! tables of contents: `None`, booleans, integers, strings, bytes, tuples,
//! lists, dicts, sets and back-references. Code objects are not decoded.

use crate::{Error, Result};

const FLAG_REF: u8 = 0x80;
const MAX_DEPTH: u32 = 32;
const MAX_ITEMS: usize = 1_000_000;

/// A decoded value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// `None`.
    None,
    /// `True` or `False`.
    Bool(bool),
    /// An integer that fits in 64 bits.
    Int(i64),
    /// `str`.
    Str(String),
    /// `bytes`.
    Bytes(Vec<u8>),
    /// `tuple`, `list`, `set` or `frozenset`.
    Seq(Vec<Value>),
    /// `dict`, in insertion order.
    Dict(Vec<(Value, Value)>),
}

impl Value {
    /// The string, if this is one.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    /// The integer, if this is one (booleans count as 0 and 1).
    #[must_use]
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(i) => Some(*i),
            Self::Bool(b) => Some(i64::from(*b)),
            _ => None,
        }
    }

    /// The items, if this is a sequence.
    #[must_use]
    pub fn as_seq(&self) -> Option<&[Value]> {
        match self {
            Self::Seq(v) => Some(v),
            _ => None,
        }
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
    refs: Vec<Value>,
    items: usize,
}

fn bad(why: &str) -> Error {
    Error::Malformed(format!("marshal: {why}"))
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8]> {
        let end = self.pos.checked_add(n).ok_or_else(|| bad("overflow"))?;
        let s = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| bad("truncated"))?;
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8> {
        self.take(1)?
            .first()
            .copied()
            .ok_or_else(|| bad("truncated"))
    }

    fn i32(&mut self) -> Result<i32> {
        Ok(i32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| bad("truncated"))?,
        ))
    }

    fn len(&mut self) -> Result<usize> {
        let n = usize::try_from(self.i32()?).map_err(|_| bad("negative length"))?;
        self.count(n)?;
        Ok(n)
    }

    fn count(&mut self, n: usize) -> Result<()> {
        self.items = self.items.saturating_add(n);
        if self.items > MAX_ITEMS {
            return Err(bad("too many items"));
        }
        Ok(())
    }

    fn text(&mut self, n: usize) -> Result<Value> {
        let raw = self.take(n)?;
        Ok(Value::Str(String::from_utf8_lossy(raw).into_owned()))
    }

    fn value(&mut self, depth: u32) -> Result<Value> {
        if depth > MAX_DEPTH {
            return Err(bad("nesting too deep"));
        }
        let code = self.u8()?;
        let flag = code & FLAG_REF != 0;
        // Reserve the reference slot before reading children, as CPython does.
        let slot = flag.then(|| {
            self.refs.push(Value::None);
            self.refs.len().saturating_sub(1)
        });
        let v = match code & !FLAG_REF {
            b'N' => Value::None,
            b'F' => Value::Bool(false),
            b'T' => Value::Bool(true),
            b'i' => Value::Int(i64::from(self.i32()?)),
            b'l' => self.long()?,
            b's' => {
                let n = self.len()?;
                Value::Bytes(self.take(n)?.to_vec())
            }
            b'u' | b't' | b'a' | b'A' => {
                let n = self.len()?;
                self.text(n)?
            }
            b'z' | b'Z' => {
                let n = usize::from(self.u8()?);
                self.text(n)?
            }
            b'(' | b'[' | b'<' | b'>' => {
                let n = self.len()?;
                self.seq(n, depth)?
            }
            b')' => {
                let n = usize::from(self.u8()?);
                self.count(n)?;
                self.seq(n, depth)?
            }
            b'{' => {
                let mut pairs = Vec::new();
                loop {
                    if self.data.get(self.pos) == Some(&b'0') {
                        self.pos = self.pos.saturating_add(1);
                        break;
                    }
                    self.count(1)?;
                    let k = self.value(depth.saturating_add(1))?;
                    let v = self.value(depth.saturating_add(1))?;
                    pairs.push((k, v));
                }
                Value::Dict(pairs)
            }
            b'r' => {
                let i = usize::try_from(self.i32()?).map_err(|_| bad("negative reference"))?;
                self.refs
                    .get(i)
                    .cloned()
                    .ok_or_else(|| bad("dangling reference"))?
            }
            other => return Err(bad(&format!("unsupported type {:?}", char::from(other)))),
        };
        if let Some(i) = slot {
            if let Some(r) = self.refs.get_mut(i) {
                r.clone_from(&v);
            }
        }
        Ok(v)
    }

    fn seq(&mut self, n: usize, depth: u32) -> Result<Value> {
        let mut items = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            items.push(self.value(depth.saturating_add(1))?);
        }
        Ok(Value::Seq(items))
    }

    /// Arbitrary-precision integer stored as base-2^15 digits.
    fn long(&mut self) -> Result<Value> {
        let n = self.i32()?;
        let digits = usize::try_from(n.unsigned_abs()).map_err(|_| bad("bad long"))?;
        if digits > 4 {
            return Err(bad("integer too large"));
        }
        let mut v: i64 = 0;
        for i in 0..digits {
            let d = u16::from_le_bytes(self.take(2)?.try_into().map_err(|_| bad("truncated"))?);
            let shift = u32::try_from(i.saturating_mul(15)).map_err(|_| bad("bad long"))?;
            v = v
                .checked_add(
                    i64::from(d)
                        .checked_shl(shift)
                        .ok_or_else(|| bad("integer too large"))?,
                )
                .ok_or_else(|| bad("integer too large"))?;
        }
        Ok(Value::Int(if n < 0 {
            v.checked_neg().ok_or_else(|| bad("overflow"))?
        } else {
            v
        }))
    }
}

/// Decodes one marshalled value.
///
/// # Errors
///
/// Returns an error for truncated data, unsupported types or limit
/// violations.
pub fn loads(data: &[u8]) -> Result<Value> {
    Reader {
        data,
        pos: 0,
        refs: Vec::new(),
        items: 0,
    }
    .value(0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

    use super::{Value, loads};

    #[test]
    fn decodes_pyinstaller6_toc() {
        // marshal.dumps({'app': (0, 17, 99), 'pkg': (1, 116, 5)}) with refs.
        let mut d = vec![b'{' | 0x80];
        d.extend_from_slice(&[b'Z' | 0x80, 3]);
        d.extend_from_slice(b"app");
        d.extend_from_slice(&[
            b')' | 0x80,
            3,
            b'i',
            0,
            0,
            0,
            0,
            b'i',
            17,
            0,
            0,
            0,
            b'i',
            99,
            0,
            0,
            0,
        ]);
        d.extend_from_slice(&[b'Z', 3]);
        d.extend_from_slice(b"pkg");
        d.extend_from_slice(&[
            b')', 3, b'i', 1, 0, 0, 0, b'i', 116, 0, 0, 0, b'i', 5, 0, 0, 0,
        ]);
        d.push(b'0');
        let v = loads(&d).unwrap();
        let Value::Dict(pairs) = v else { panic!() };
        assert_eq!(pairs.len(), 2);
        assert_eq!(pairs[0].0.as_str(), Some("app"));
        assert_eq!(pairs[1].1.as_seq().unwrap()[1].as_int(), Some(116));
    }

    #[test]
    fn decodes_refs_and_longs() {
        // [ 'x', r0, 2**40 ] where 'x' is flagged.
        let mut d = vec![b'[', 3, 0, 0, 0, b'z' | 0x80, 1, b'x', b'r', 0, 0, 0, 0];
        d.extend_from_slice(&[b'l', 3, 0, 0, 0, 0, 0, 0, 0, 0, 0x04]);
        let v = loads(&d).unwrap();
        let items = v.as_seq().unwrap();
        assert_eq!(items[1].as_str(), Some("x"));
        assert_eq!(items[2].as_int(), Some(1 << 40));
    }

    #[test]
    fn rejects_garbage_without_panicking() {
        assert!(loads(b"").is_err());
        assert!(loads(b"c").is_err());
        assert!(loads(&[b'[', 0xff, 0xff, 0xff, 0x7f]).is_err());
        assert!(loads(b"r\x05\x00\x00\x00").is_err());
        let deep = vec![b'['; 100];
        assert!(loads(&deep).is_err());
        for len in 0..40 {
            let _ = loads(
                &[
                    b'(', 2, 0, 0, 0, b'z', 3, b'a', b'b', b'c', b'i', 1, 0, 0, 0,
                ][..len.min(15)],
            );
        }
    }
}
