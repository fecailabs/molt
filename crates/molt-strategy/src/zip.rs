//! Minimal ZIP reader.
//!
//! Supports stored and deflated entries, ZIP64, and archives with data in
//! front of them (self-extracting executables, launcher-wrapped JARs): the
//! difference between where the central directory is and where the end
//! record says it is gets applied to every offset, as Java's `ZipFile` does.
//! Every entry is CRC-checked. Encrypted entries are refused.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crate::payload::safe_relative;
use crate::{Error, Result};

const EOCD: &[u8] = b"PK\x05\x06";
const EOCD64_LOCATOR: &[u8] = b"PK\x06\x07";
const EOCD64: &[u8] = b"PK\x06\x06";
const CENTRAL: &[u8] = b"PK\x01\x02";
const LOCAL: &[u8] = b"PK\x03\x04";
/// Largest trailing comment plus the end record.
const EOCD_SEARCH: usize = 0xffff + 22;
const MAX_ENTRIES: usize = 1_000_000;
const MAX_ENTRY: u64 = 4 << 30;
const MAX_TOTAL: u64 = 16 << 30;

/// One file or directory in the archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Path inside the archive, `/`-separated.
    pub name: String,
    method: u16,
    flags: u16,
    crc32: u32,
    /// Compressed size.
    pub compressed: u64,
    /// Uncompressed size.
    pub size: u64,
    local_offset: u64,
    /// Unix mode bits, when the archive was made on Unix.
    pub unix_mode: Option<u32>,
}

impl Entry {
    /// Whether this entry is a directory.
    #[must_use]
    pub fn is_dir(&self) -> bool {
        self.name.ends_with('/')
    }

    /// Whether this entry is a symbolic link.
    #[must_use]
    pub fn is_symlink(&self) -> bool {
        self.unix_mode.is_some_and(|m| m & 0o170_000 == 0o120_000)
    }
}

/// An opened archive borrowing its bytes.
#[derive(Debug, Clone)]
pub struct Archive<'a> {
    data: &'a [u8],
    shift: u64,
    entries: Vec<Entry>,
}

fn bad(why: &str) -> Error {
    Error::Malformed(format!("zip: {why}"))
}

fn u16_at(d: &[u8], at: usize) -> Result<u16> {
    let b = d
        .get(at..at.checked_add(2).ok_or_else(|| bad("offset"))?)
        .ok_or_else(|| bad("truncated"))?;
    Ok(u16::from_le_bytes(
        b.try_into().map_err(|_| bad("truncated"))?,
    ))
}

fn u32_at(d: &[u8], at: usize) -> Result<u32> {
    let b = d
        .get(at..at.checked_add(4).ok_or_else(|| bad("offset"))?)
        .ok_or_else(|| bad("truncated"))?;
    Ok(u32::from_le_bytes(
        b.try_into().map_err(|_| bad("truncated"))?,
    ))
}

fn u64_at(d: &[u8], at: usize) -> Result<u64> {
    let b = d
        .get(at..at.checked_add(8).ok_or_else(|| bad("offset"))?)
        .ok_or_else(|| bad("truncated"))?;
    Ok(u64::from_le_bytes(
        b.try_into().map_err(|_| bad("truncated"))?,
    ))
}

fn to_usize(v: u64) -> Result<usize> {
    usize::try_from(v).map_err(|_| bad("value too large"))
}

impl<'a> Archive<'a> {
    /// Reads the central directory.
    ///
    /// # Errors
    ///
    /// Returns an error if no valid end record is found or the directory is
    /// inconsistent.
    pub fn open(data: &'a [u8]) -> Result<Self> {
        let floor = data.len().saturating_sub(EOCD_SEARCH);
        let eocd = memchr::memmem::rfind(data.get(floor..).unwrap_or_default(), EOCD)
            .map(|p| p.saturating_add(floor))
            .ok_or_else(|| bad("no end of central directory record"))?;
        let mut count = u64::from(u16_at(data, eocd.saturating_add(10))?);
        let mut cd_size = u64::from(u32_at(data, eocd.saturating_add(12))?);
        let mut cd_offset = u64::from(u32_at(data, eocd.saturating_add(16))?);
        let mut cd_end = eocd;

        // ZIP64: the locator sits right before the classic end record.
        if let Some(loc) = eocd.checked_sub(20) {
            if data.get(loc..loc.saturating_add(4)) == Some(EOCD64_LOCATOR) {
                let rec = to_usize(u64_at(data, loc.saturating_add(8))?)?;
                // The recorded offset may be shifted too; search backwards.
                let rec = if data.get(rec..rec.saturating_add(4)) == Some(EOCD64) {
                    rec
                } else {
                    memchr::memmem::rfind(data.get(..loc).unwrap_or_default(), EOCD64)
                        .ok_or_else(|| bad("missing ZIP64 end record"))?
                };
                count = u64_at(data, rec.saturating_add(32))?;
                cd_size = u64_at(data, rec.saturating_add(40))?;
                cd_offset = u64_at(data, rec.saturating_add(48))?;
                cd_end = rec;
            }
        }

        let count = to_usize(count)?;
        if count > MAX_ENTRIES {
            return Err(bad("too many entries"));
        }
        let cd_start = cd_end
            .checked_sub(to_usize(cd_size)?)
            .ok_or_else(|| bad("central directory larger than the file"))?;
        let shift = u64::try_from(cd_start)
            .ok()
            .and_then(|s| s.checked_sub(cd_offset))
            .ok_or_else(|| bad("central directory offset past its position"))?;

        let mut entries = Vec::with_capacity(count);
        let mut at = cd_start;
        for _ in 0..count {
            if data.get(at..at.saturating_add(4)) != Some(CENTRAL) {
                return Err(bad("bad central directory entry"));
            }
            let f = |o: usize| at.saturating_add(o);
            let made_by = u16_at(data, f(4))?;
            let flags = u16_at(data, f(8))?;
            let method = u16_at(data, f(10))?;
            let crc32 = u32_at(data, f(16))?;
            let mut compressed = u64::from(u32_at(data, f(20))?);
            let mut size = u64::from(u32_at(data, f(24))?);
            let name_len = usize::from(u16_at(data, f(28))?);
            let extra_len = usize::from(u16_at(data, f(30))?);
            let comment_len = usize::from(u16_at(data, f(32))?);
            let external = u32_at(data, f(38))?;
            let mut local_offset = u64::from(u32_at(data, f(42))?);
            let name_bytes = data
                .get(f(46)..f(46).saturating_add(name_len))
                .ok_or_else(|| bad("truncated name"))?;
            let name = String::from_utf8_lossy(name_bytes).replace('\\', "/");
            let extra = data
                .get(
                    f(46).saturating_add(name_len)
                        ..f(46).saturating_add(name_len).saturating_add(extra_len),
                )
                .ok_or_else(|| bad("truncated extra field"))?;
            zip64_extra(extra, &mut size, &mut compressed, &mut local_offset)?;
            let unix_mode = (made_by >> 8 == 3)
                .then_some(external >> 16)
                .filter(|m| *m != 0);
            entries.push(Entry {
                name,
                method,
                flags,
                crc32,
                compressed,
                size,
                local_offset,
                unix_mode,
            });
            at = f(46)
                .checked_add(name_len)
                .and_then(|v| v.checked_add(extra_len))
                .and_then(|v| v.checked_add(comment_len))
                .ok_or_else(|| bad("offset overflow"))?;
        }
        Ok(Self {
            data,
            shift,
            entries,
        })
    }

    /// Opens the archive that starts at the first local header at or after
    /// `from`, ignoring anything before it.
    ///
    /// # Errors
    ///
    /// Returns an error if no archive is found.
    pub fn open_from(data: &'a [u8], from: usize) -> Result<Self> {
        let tail = data.get(from..).ok_or_else(|| bad("offset past the end"))?;
        let start = memchr::memmem::find(tail, LOCAL).ok_or_else(|| bad("no local header"))?;
        Self::open(tail.get(start..).unwrap_or_default())
    }

    /// Every entry, in directory order.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Finds an entry by exact name.
    #[must_use]
    pub fn find(&self, name: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.name == name)
    }

    /// Decompresses an entry and checks its CRC.
    ///
    /// # Errors
    ///
    /// Returns an error for encrypted or unsupported entries, corrupt data
    /// or a CRC mismatch.
    pub fn read(&self, e: &Entry) -> Result<Vec<u8>> {
        if e.flags & 1 != 0 {
            return Err(bad(&format!("{} is encrypted", e.name)));
        }
        if e.size > MAX_ENTRY {
            return Err(bad(&format!("{} is too large", e.name)));
        }
        let local = to_usize(
            e.local_offset
                .checked_add(self.shift)
                .ok_or_else(|| bad("offset"))?,
        )?;
        if self.data.get(local..local.saturating_add(4)) != Some(LOCAL) {
            return Err(bad(&format!("bad local header for {}", e.name)));
        }
        let name_len = usize::from(u16_at(self.data, local.saturating_add(26))?);
        let extra_len = usize::from(u16_at(self.data, local.saturating_add(28))?);
        let start = local
            .checked_add(30)
            .and_then(|v| v.checked_add(name_len))
            .and_then(|v| v.checked_add(extra_len))
            .ok_or_else(|| bad("offset overflow"))?;
        let raw = self
            .data
            .get(start..start.saturating_add(to_usize(e.compressed)?))
            .ok_or_else(|| bad(&format!("{} is truncated", e.name)))?;
        let size = to_usize(e.size)?;
        let out = match e.method {
            0 => raw.to_vec(),
            8 => miniz_oxide::inflate::decompress_to_vec_with_limit(raw, size)
                .map_err(|_| bad(&format!("cannot inflate {}", e.name)))?,
            m => return Err(bad(&format!("{} uses unsupported method {m}", e.name))),
        };
        if out.len() != size || crc32fast::hash(&out) != e.crc32 {
            return Err(bad(&format!("{} failed its CRC check", e.name)));
        }
        Ok(out)
    }

    /// Reads an entry by name.
    ///
    /// # Errors
    ///
    /// Returns an error if the entry is missing or cannot be read.
    pub fn read_name(&self, name: &str) -> Result<Vec<u8>> {
        let e = self
            .find(name)
            .ok_or_else(|| bad(&format!("{name} not found")))?;
        self.read(e)
    }

    /// Extracts every entry under `dest`. Symbolic links are skipped.
    /// Returns the number of files written.
    ///
    /// # Errors
    ///
    /// Returns an error for unsafe paths, limit violations or I/O failures.
    pub fn extract(&self, dest: &Path) -> Result<usize> {
        let mut total: u64 = 0;
        let mut files = 0_usize;
        for e in &self.entries {
            let rel = safe_relative(e.name.trim_end_matches('/'))
                .ok_or_else(|| bad(&format!("unsafe path {:?}", e.name)))?;
            let target = dest.join(rel);
            if e.is_dir() {
                fs::create_dir_all(&target)?;
                continue;
            }
            if e.is_symlink() {
                continue;
            }
            total = total.saturating_add(e.size);
            if total > MAX_TOTAL {
                return Err(bad("archive expands to more than 16 GiB"));
            }
            let bytes = self.read(e)?;
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&target, bytes)?;
            if let Some(mode) = e.unix_mode {
                // Keep execute bits, never setuid/setgid/sticky.
                let mode = if mode & 0o111 != 0 { 0o755 } else { 0o644 };
                fs::set_permissions(&target, fs::Permissions::from_mode(mode))?;
            }
            files = files.saturating_add(1);
        }
        Ok(files)
    }
}

fn zip64_extra(extra: &[u8], size: &mut u64, compressed: &mut u64, offset: &mut u64) -> Result<()> {
    let mut at = 0_usize;
    while at.saturating_add(4) <= extra.len() {
        let id = u16_at(extra, at)?;
        let len = usize::from(u16_at(extra, at.saturating_add(2))?);
        let body = extra
            .get(at.saturating_add(4)..at.saturating_add(4).saturating_add(len))
            .ok_or_else(|| bad("truncated extra field"))?;
        if id == 1 {
            let mut p = 0_usize;
            for field in [size, compressed, offset] {
                if *field == u64::from(u32::MAX) {
                    *field = u64_at(body, p)?;
                    p = p.saturating_add(8);
                }
            }
            return Ok(());
        }
        at = at.saturating_add(4).saturating_add(len);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::cast_possible_truncation,
        clippy::arithmetic_side_effects
    )]

    use std::os::unix::fs::PermissionsExt;

    use super::Archive;

    /// Builds a ZIP with `(name, data, deflate, unix_mode)` entries.
    pub(crate) fn build(entries: &[(&str, &[u8], bool, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data, deflate, mode) in entries {
            let offset = out.len() as u32;
            let stored = if *deflate {
                miniz_oxide::deflate::compress_to_vec(data, 6)
            } else {
                data.to_vec()
            };
            let crc = crc32fast::hash(data);
            let method: u16 = if *deflate { 8 } else { 0 };
            let mut local = b"PK\x03\x04".to_vec();
            local.extend_from_slice(&20_u16.to_le_bytes());
            local.extend_from_slice(&0_u16.to_le_bytes());
            local.extend_from_slice(&method.to_le_bytes());
            local.extend_from_slice(&[0; 4]);
            local.extend_from_slice(&crc.to_le_bytes());
            local.extend_from_slice(&(stored.len() as u32).to_le_bytes());
            local.extend_from_slice(&(data.len() as u32).to_le_bytes());
            local.extend_from_slice(&(name.len() as u16).to_le_bytes());
            local.extend_from_slice(&0_u16.to_le_bytes());
            local.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&local);
            out.extend_from_slice(&stored);

            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&((3_u16 << 8) | 0x14).to_le_bytes());
            central.extend_from_slice(&20_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&[0; 4]);
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(stored.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0; 8]);
            central.extend_from_slice(&(mode << 16).to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out
    }

    #[test]
    fn reads_stored_and_deflated() {
        let z = build(&[
            ("a.txt", b"hello", false, 0o100_644),
            ("dir/b.txt", b"world world world", true, 0o100_755),
        ]);
        let a = Archive::open(&z).unwrap();
        assert_eq!(a.entries().len(), 2);
        assert_eq!(a.read_name("a.txt").unwrap(), b"hello");
        assert_eq!(a.read_name("dir/b.txt").unwrap(), b"world world world");
    }

    #[test]
    fn tolerates_prepended_data() {
        let mut data = b"MZ launcher stub ......".to_vec();
        data.extend_from_slice(&build(&[(
            "META-INF/MANIFEST.MF",
            b"Main-Class: A\n",
            true,
            0,
        )]));
        let a = Archive::open(&data).unwrap();
        assert_eq!(
            a.read_name("META-INF/MANIFEST.MF").unwrap(),
            b"Main-Class: A\n"
        );
        let b = Archive::open_from(&data, 0).unwrap();
        assert_eq!(b.entries().len(), 1);
    }

    #[test]
    fn detects_corruption() {
        let mut z = build(&[("a.txt", b"hello", false, 0)]);
        let at = z.windows(5).position(|w| w == b"hello").unwrap();
        z[at] = b'j';
        let a = Archive::open(&z).unwrap();
        assert!(a.read_name("a.txt").is_err());
    }

    #[test]
    fn extracts_safely() {
        let z = build(&[
            ("bin/run", b"#!/bin/sh\n", false, 0o104_755),
            ("link", b"/etc/passwd", false, 0o120_777),
        ]);
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(Archive::open(&z).unwrap().extract(dir.path()).unwrap(), 1);
        let mode = std::fs::metadata(dir.path().join("bin/run"))
            .unwrap()
            .permissions();
        assert_eq!(mode.mode() & 0o7777, 0o755);
        assert!(!dir.path().join("link").exists());

        let evil = build(&[("../../evil", b"x", false, 0)]);
        assert!(Archive::open(&evil).unwrap().extract(dir.path()).is_err());
    }

    #[test]
    fn garbage_never_panics() {
        let z = build(&[("a", b"abc", true, 0), ("b/", b"", false, 0)]);
        for len in 0..z.len() {
            if let Ok(a) = Archive::open(&z[..len]) {
                for e in a.entries() {
                    let _ = a.read(e);
                }
            }
        }
        for i in 0..z.len() {
            let mut m = z.clone();
            m[i] ^= 0xff;
            if let Ok(a) = Archive::open(&m) {
                for e in a.entries() {
                    let _ = a.read(e);
                }
            }
        }
    }
}
