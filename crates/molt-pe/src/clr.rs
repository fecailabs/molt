//! CLR runtime header and metadata root.

use serde::Serialize;

use crate::read::{Bytes, add, to_usize};
use crate::{DirectoryEntry, Error, Image, Result};

/// Longest metadata version string accepted (the spec caps it at 255).
const MAX_VERSION: usize = 256;
/// Upper bound on metadata streams.
const MAX_STREAMS: u16 = 16;
/// Upper bound on strings read from the `#Strings` heap.
const MAX_STRINGS: usize = 200_000;

/// `COR20` header flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct ClrFlags(pub u32);

impl ClrFlags {
    /// Pure IL, no native code.
    pub const IL_ONLY: u32 = 0x1;
    /// Must run in a 32-bit process.
    pub const REQUIRES_32BIT: u32 = 0x2;
    /// Strong-name signed.
    pub const STRONG_NAME_SIGNED: u32 = 0x8;
    /// Entry point is native code (mixed-mode C++/CLI).
    pub const NATIVE_ENTRYPOINT: u32 = 0x10;
    /// Prefers a 32-bit process when available.
    pub const PREFERS_32BIT: u32 = 0x0002_0000;

    /// Whether every bit in `flag` is set.
    #[must_use]
    pub const fn has(self, flag: u32) -> bool {
        self.0 & flag == flag
    }
}

/// Facts about a managed (.NET) image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClrInfo {
    /// `COR20` runtime version as `(major, minor)`. 2.5 for every modern image.
    pub runtime_version: (u16, u16),
    /// `COR20` flags.
    pub flags: ClrFlags,
    /// Metadata version string, e.g. `v4.0.30319`.
    pub metadata_version: String,
    /// Names of the metadata streams.
    pub streams: Vec<String>,
    /// Identifiers from the `#Strings` heap: type, member, namespace and
    /// assembly names. Used to spot framework references such as
    /// `System.Windows.Forms` or `PresentationFramework`.
    #[serde(skip)]
    pub strings: Vec<String>,
}

impl ClrInfo {
    /// Whether the `#Strings` heap contains `name` exactly.
    #[must_use]
    pub fn references(&self, name: &str) -> bool {
        self.strings.iter().any(|s| s == name)
    }

    /// Whether the image contains native code alongside IL.
    #[must_use]
    pub const fn is_mixed_mode(&self) -> bool {
        !self.flags.has(ClrFlags::IL_ONLY)
    }
}

pub(crate) fn parse(image: &Image<'_>) -> Result<Option<ClrInfo>> {
    let Some(dir) = image.directory(DirectoryEntry::Clr) else {
        return Ok(None);
    };
    let header = image.read_rva("CLR header", dir.rva, 72)?;
    let h = Bytes::new(header);
    let runtime_version = (h.u16("CLR header", 4)?, h.u16("CLR header", 6)?);
    let metadata_rva = h.u32("CLR header", 8)?;
    let metadata_size = to_usize(h.u32("CLR header", 12)?);
    let flags = ClrFlags(h.u32("CLR header", 16)?);

    let md = Bytes::new(image.read_rva("CLR metadata", metadata_rva, metadata_size)?);
    if md.u32("metadata signature", 0)? != 0x424a_5342 {
        return Err(Error::Malformed {
            what: "CLR metadata",
            reason: "missing BSJB signature",
        });
    }
    let version_len = to_usize(md.u32("metadata version length", 12)?);
    if version_len > MAX_VERSION {
        return Err(Error::Malformed {
            what: "CLR metadata",
            reason: "version string too long",
        });
    }
    let raw_version = md.slice("metadata version", 16, version_len)?;
    let end = raw_version
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(version_len);
    let metadata_version =
        String::from_utf8_lossy(raw_version.get(..end).unwrap_or_default()).into_owned();

    let mut at = add("metadata header", 16, version_len)?;
    let stream_count = md.u16("metadata stream count", add("metadata header", at, 2)?)?;
    if stream_count > MAX_STREAMS {
        return Err(Error::Malformed {
            what: "CLR metadata",
            reason: "too many streams",
        });
    }
    at = add("metadata header", at, 4)?;

    let mut streams = Vec::new();
    let mut strings = Vec::new();
    for _ in 0..stream_count {
        let offset = to_usize(md.u32("stream header", at)?);
        let size = to_usize(md.u32("stream header", add("stream header", at, 4)?)?);
        let name_at = add("stream header", at, 8)?;
        let name = md.cstr("stream name", name_at, 32)?;
        // Name plus terminator, padded to a 4-byte boundary.
        let padded = (name.len() | 3).saturating_add(1);
        at = add("stream header", name_at, padded)?;
        if name == "#Strings" {
            strings = read_strings(md.slice("#Strings heap", offset, size)?);
        }
        streams.push(name);
    }

    Ok(Some(ClrInfo {
        runtime_version,
        flags,
        metadata_version,
        streams,
        strings,
    }))
}

fn read_strings(heap: &[u8]) -> Vec<String> {
    heap.split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .take(MAX_STRINGS)
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}
