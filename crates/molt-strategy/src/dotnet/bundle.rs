//! .NET single-file bundle manifest (`Microsoft.NET.HostModel.Bundle`).
//!
//! ```text
//! header:  u32 major, u32 minor, i32 file_count, string bundle_id,
//!          [major >= 2] i64 deps_offset, i64 deps_size,
//!                       i64 config_offset, i64 config_size, u64 flags
//! entry:   i64 offset, i64 size, [major >= 6] i64 compressed_size,
//!          u8 type, string relative_path
//! string:  7-bit encoded length, then UTF-8 bytes
//! ```

use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::payload::safe_relative;
use crate::{Error, Result};

/// Upper bound on bundled files.
const MAX_FILES: usize = 100_000;
/// Upper bound on a single extracted file.
const MAX_FILE: u64 = 2 << 30;
/// Upper bound on everything extracted.
const MAX_TOTAL: u64 = 8 << 30;
/// Longest path or id accepted.
const MAX_STRING: usize = 4096;

/// Kind of a bundled file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileKind {
    /// Anything else.
    Unknown,
    /// Managed assembly.
    Assembly,
    /// Native library.
    NativeBinary,
    /// `*.deps.json`.
    DepsJson,
    /// `*.runtimeconfig.json`.
    RuntimeConfigJson,
    /// Debug symbols.
    Symbols,
}

/// One bundled file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Entry {
    /// File offset of the data.
    pub offset: u64,
    /// Uncompressed size.
    pub size: u64,
    /// Compressed size, or 0 when stored.
    pub compressed_size: u64,
    /// Kind.
    pub kind: FileKind,
    /// Path relative to the application directory.
    pub path: String,
}

/// Parsed bundle manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Manifest {
    /// Format major version (1: .NET Core 3, 2: .NET 5, 6: .NET 6 and later).
    pub major: u32,
    /// Format minor version.
    pub minor: u32,
    /// Bundle identifier.
    pub id: String,
    /// Bundled files.
    pub files: Vec<Entry>,
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Cursor<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8]> {
        let end = self.pos.checked_add(n).ok_or_else(truncated)?;
        let s = self.data.get(self.pos..end).ok_or_else(truncated)?;
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8> {
        self.take(1)?.first().copied().ok_or_else(truncated)
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| truncated())?,
        ))
    }

    fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| truncated())?,
        ))
    }

    fn u64_nonneg(&mut self) -> Result<u64> {
        u64::try_from(self.i64()?).map_err(|_| malformed("negative offset or size"))
    }

    /// .NET `BinaryWriter` string: 7-bit encoded length, then UTF-8.
    fn string(&mut self) -> Result<String> {
        let mut len: usize = 0;
        let mut shift = 0_u32;
        loop {
            let b = self.u8()?;
            len |= usize::from(b & 0x7f)
                .checked_shl(shift)
                .ok_or_else(|| malformed("string length overflows"))?;
            if b & 0x80 == 0 {
                break;
            }
            shift = shift.saturating_add(7);
            if shift > 28 {
                return Err(malformed("string length overflows"));
            }
        }
        if len > MAX_STRING {
            return Err(malformed("string too long"));
        }
        String::from_utf8(self.take(len)?.to_vec()).map_err(|_| malformed("string is not UTF-8"))
    }
}

fn truncated() -> Error {
    Error::Malformed("single-file bundle manifest is truncated".into())
}

fn malformed(why: &str) -> Error {
    Error::Malformed(format!("single-file bundle: {why}"))
}

/// Parses the manifest that starts at `header_offset`.
///
/// # Errors
///
/// Returns an error if the manifest is truncated, uses an unknown version
/// or describes files outside the input.
pub fn parse(data: &[u8], header_offset: u64) -> Result<Manifest> {
    let pos = usize::try_from(header_offset).map_err(|_| malformed("header offset too large"))?;
    let mut c = Cursor { data, pos };
    let major = c.u32()?;
    let minor = c.u32()?;
    if !matches!(major, 1 | 2 | 6) {
        return Err(Error::Unsupported(format!(
            "single-file bundle format {major}.{minor} is not supported"
        )));
    }
    let count = usize::try_from(c.u32()?).map_err(|_| malformed("bad file count"))?;
    if count > MAX_FILES {
        return Err(malformed("too many files"));
    }
    let id = c.string()?;
    if major >= 2 {
        // deps.json and runtimeconfig.json locations, then flags. The same
        // files are also listed as entries, so the locations are skipped.
        c.take(40)?;
    }
    let mut files = Vec::with_capacity(count);
    for _ in 0..count {
        let offset = c.u64_nonneg()?;
        let size = c.u64_nonneg()?;
        let compressed_size = if major >= 6 { c.u64_nonneg()? } else { 0 };
        let kind = match c.u8()? {
            1 => FileKind::Assembly,
            2 => FileKind::NativeBinary,
            3 => FileKind::DepsJson,
            4 => FileKind::RuntimeConfigJson,
            5 => FileKind::Symbols,
            _ => FileKind::Unknown,
        };
        let path = c.string()?;
        let stored = if compressed_size == 0 {
            size
        } else {
            compressed_size
        };
        let end = offset
            .checked_add(stored)
            .ok_or_else(|| malformed("entry overflows"))?;
        if end > u64::try_from(data.len()).unwrap_or(u64::MAX) {
            return Err(malformed("entry points past the end of the file"));
        }
        files.push(Entry {
            offset,
            size,
            compressed_size,
            kind,
            path,
        });
    }
    Ok(Manifest {
        major,
        minor,
        id,
        files,
    })
}

/// Writes every bundled file under `dest`.
///
/// # Errors
///
/// Returns an error for unsafe paths, size limit violations, corrupt
/// compressed data or filesystem failures.
pub fn extract(data: &[u8], manifest: &Manifest, dest: &Path) -> Result<usize> {
    let mut total: u64 = 0;
    for entry in &manifest.files {
        let rel = safe_relative(&entry.path)
            .ok_or_else(|| malformed(&format!("unsafe path {:?}", entry.path)))?;
        if entry.size > MAX_FILE {
            return Err(malformed("file too large"));
        }
        total = total.saturating_add(entry.size);
        if total > MAX_TOTAL {
            return Err(malformed("bundle expands to more than 8 GiB"));
        }
        let start = usize::try_from(entry.offset).map_err(|_| truncated())?;
        let stored = if entry.compressed_size == 0 {
            entry.size
        } else {
            entry.compressed_size
        };
        let len = usize::try_from(stored).map_err(|_| truncated())?;
        let raw = data
            .get(start..start.checked_add(len).ok_or_else(truncated)?)
            .ok_or_else(truncated)?;
        let size = usize::try_from(entry.size).map_err(|_| truncated())?;
        let bytes = if entry.compressed_size == 0 {
            raw.to_vec()
        } else {
            let out = miniz_oxide::inflate::decompress_to_vec_with_limit(raw, size)
                .map_err(|_| malformed(&format!("cannot decompress {}", entry.path)))?;
            if out.len() != size {
                return Err(malformed(&format!("{} has the wrong size", entry.path)));
            }
            out
        };
        let target = dest.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(target, bytes)?;
    }
    Ok(manifest.files.len())
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::arithmetic_side_effects
    )]

    use super::{FileKind, extract, parse};

    use molt_testkit::dotnet_bundle as build;

    #[test]
    fn parses_and_extracts() {
        let (data, header) = build(
            b"MZ-host",
            &[
                ("App.dll", 1, b"managed code".as_slice(), true),
                ("App.runtimeconfig.json", 4, b"{}".as_slice(), false),
                ("sub/native.so", 2, b"\x7fELF".as_slice(), false),
            ],
        );
        let m = parse(&data, header).unwrap();
        assert_eq!(m.major, 6);
        assert_eq!(m.id, "bundle-id");
        assert_eq!(m.files.len(), 3);
        assert_eq!(m.files[0].kind, FileKind::Assembly);
        assert!(m.files[0].compressed_size > 0);
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(extract(&data, &m, dir.path()).unwrap(), 3);
        assert_eq!(
            std::fs::read(dir.path().join("App.dll")).unwrap(),
            b"managed code"
        );
        assert_eq!(
            std::fs::read(dir.path().join("sub/native.so")).unwrap(),
            b"\x7fELF"
        );
    }

    #[test]
    fn rejects_path_traversal() {
        let (data, header) = build(b"", &[("../escape.dll", 1, b"x".as_slice(), false)]);
        let m = parse(&data, header).unwrap();
        let dir = tempfile::tempdir().unwrap();
        assert!(extract(&data, &m, dir.path()).is_err());
        assert!(!dir.path().parent().unwrap().join("escape.dll").exists());
    }

    #[test]
    fn rejects_out_of_range_entries_and_truncation() {
        let (mut data, header) = build(b"", &[("a.dll", 1, b"abc".as_slice(), false)]);
        // Point the first entry far past the end.
        let at = usize::try_from(header).unwrap() + 12 + 10 + 40;
        data[at..at + 8].copy_from_slice(&1_000_000_i64.to_le_bytes());
        assert!(parse(&data, header).is_err());
        for len in 0..data.len() {
            let _ = parse(&data[..len], header);
        }
    }

    #[test]
    fn rejects_unknown_versions() {
        let mut data = 99_u32.to_le_bytes().to_vec();
        data.extend_from_slice(&[0; 64]);
        assert!(parse(&data, 0).is_err());
    }
}
