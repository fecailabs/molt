//! Bounds-checked little-endian reads over a byte slice.

use crate::{Error, Result};

/// Read-only view over the raw image bytes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Bytes<'a> {
    data: &'a [u8],
}

impl<'a> Bytes<'a> {
    pub(crate) const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub(crate) const fn len(&self) -> usize {
        self.data.len()
    }

    /// Returns `len` bytes starting at `offset`.
    pub(crate) fn slice(&self, what: &'static str, offset: usize, len: usize) -> Result<&'a [u8]> {
        offset
            .checked_add(len)
            .and_then(|end| self.data.get(offset..end))
            .ok_or(Error::Truncated {
                what,
                offset,
                needed: len,
            })
    }

    /// Returns everything from `offset` to the end of the input.
    pub(crate) fn tail(&self, what: &'static str, offset: usize) -> Result<&'a [u8]> {
        self.data.get(offset..).ok_or(Error::Truncated {
            what,
            offset,
            needed: 1,
        })
    }

    pub(crate) fn u8(&self, what: &'static str, offset: usize) -> Result<u8> {
        self.array::<1>(what, offset).map(|[b]| b)
    }

    pub(crate) fn u16(&self, what: &'static str, offset: usize) -> Result<u16> {
        self.array(what, offset).map(u16::from_le_bytes)
    }

    pub(crate) fn u32(&self, what: &'static str, offset: usize) -> Result<u32> {
        self.array(what, offset).map(u32::from_le_bytes)
    }

    pub(crate) fn u64(&self, what: &'static str, offset: usize) -> Result<u64> {
        self.array(what, offset).map(u64::from_le_bytes)
    }

    fn array<const N: usize>(&self, what: &'static str, offset: usize) -> Result<[u8; N]> {
        let bytes = self.slice(what, offset, N)?;
        let mut out = [0_u8; N];
        out.copy_from_slice(bytes);
        Ok(out)
    }

    /// Reads a NUL-terminated ASCII string of at most `max` bytes.
    pub(crate) fn cstr(&self, what: &'static str, offset: usize, max: usize) -> Result<String> {
        let tail = self.tail(what, offset)?;
        let window = tail.get(..max.min(tail.len())).unwrap_or(tail);
        let end = window
            .iter()
            .position(|&b| b == 0)
            .ok_or(Error::Malformed {
                what,
                reason: "string is not NUL-terminated",
            })?;
        let raw = window.get(..end).unwrap_or_default();
        Ok(String::from_utf8_lossy(raw).into_owned())
    }
}

/// Converts a `u32` file field to `usize`.
pub(crate) fn to_usize(value: u32) -> usize {
    // `usize` is at least 32 bits on every target molt supports.
    usize::try_from(value).unwrap_or(usize::MAX)
}

/// `base + delta` that reports an error instead of overflowing.
pub(crate) fn add(what: &'static str, base: usize, delta: usize) -> Result<usize> {
    base.checked_add(delta).ok_or(Error::Malformed {
        what,
        reason: "offset overflows",
    })
}

/// `base + index * stride` that reports an error instead of overflowing.
pub(crate) fn index(what: &'static str, base: usize, idx: usize, stride: usize) -> Result<usize> {
    idx.checked_mul(stride)
        .and_then(|d| base.checked_add(d))
        .ok_or(Error::Malformed {
            what,
            reason: "offset overflows",
        })
}

#[cfg(test)]
mod tests {
    use super::Bytes;

    #[test]
    fn reads_little_endian() {
        let b = Bytes::new(&[0x34, 0x12, 0x78, 0x56, 0, 0, 0, 0]);
        assert_eq!(b.u16("t", 0).ok(), Some(0x1234));
        assert_eq!(b.u32("t", 0).ok(), Some(0x5678_1234));
        assert_eq!(b.u64("t", 0).ok(), Some(0x5678_1234));
    }

    #[test]
    fn out_of_bounds_is_an_error() {
        let b = Bytes::new(&[1, 2, 3]);
        assert!(b.u32("t", 0).is_err());
        assert!(b.u16("t", 2).is_err());
        assert!(b.u8("t", usize::MAX).is_err());
        assert!(b.slice("t", usize::MAX, 2).is_err());
    }

    #[test]
    fn cstr_requires_terminator() {
        let b = Bytes::new(b"abc\0def");
        assert_eq!(b.cstr("t", 0, 16).ok().as_deref(), Some("abc"));
        assert!(b.cstr("t", 4, 16).is_err());
        assert!(b.cstr("t", 0, 2).is_err());
    }
}
