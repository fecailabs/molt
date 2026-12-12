//! PyInstaller archives: the CArchive appended to the bootloader and the
//! PYZ archive of compiled modules inside it.

use super::marshal::{self, Value};
use crate::{Error, Result};

const COOKIE_MAGIC: &[u8] = b"MEI\x0c\x0b\x0a\x0b\x0e";
/// magic(8) + package length, TOC offset, TOC length, Python version (4
/// each) + Python library name (64).
const COOKIE_LEN: usize = 88;
/// Cookie without the library name (PyInstaller before 2.1).
const COOKIE_LEN_OLD: usize = 24;
const MAX_ENTRIES: usize = 200_000;
/// Largest single entry after decompression.
const MAX_ENTRY: usize = 1 << 30;

fn bad(why: &str) -> Error {
    Error::Malformed(format!("PyInstaller archive: {why}"))
}

fn be32(d: &[u8], at: usize) -> Result<u32> {
    let b = d
        .get(at..at.checked_add(4).ok_or_else(|| bad("offset"))?)
        .ok_or_else(|| bad("truncated"))?;
    Ok(u32::from_be_bytes(
        b.try_into().map_err(|_| bad("truncated"))?,
    ))
}

fn to_usize(v: u32) -> usize {
    usize::try_from(v).unwrap_or(usize::MAX)
}

/// One CArchive table of contents entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Offset of the data inside the package.
    pub offset: usize,
    /// Stored length.
    pub length: usize,
    /// Length after decompression.
    pub uncompressed: usize,
    /// Whether the data is zlib-compressed.
    pub compressed: bool,
    /// Type code: `s` script, `z` PYZ, `b` binary, `x` data, `m`/`M`
    /// bootstrap module, `o` option, `d` dependency, `n` splash, `l` link.
    pub kind: char,
    /// Name or relative path.
    pub name: String,
}

/// A parsed CArchive.
#[derive(Debug, Clone)]
pub struct CArchive<'a> {
    package: &'a [u8],
    /// Python version as `(major, minor)`.
    pub python: (u32, u32),
    /// Table of contents.
    pub entries: Vec<Entry>,
}

impl<'a> CArchive<'a> {
    /// Finds the last cookie in `data` and parses the archive it describes.
    ///
    /// # Errors
    ///
    /// Returns an error if no consistent cookie or table of contents exists.
    pub fn find(data: &'a [u8]) -> Result<Self> {
        let cookie = memchr::memmem::rfind(data, COOKIE_MAGIC).ok_or_else(|| bad("no cookie"))?;
        let available = data.len().saturating_sub(cookie);
        let cookie_len = if available >= COOKIE_LEN {
            COOKIE_LEN
        } else {
            COOKIE_LEN_OLD
        };
        let pkg_len = to_usize(be32(data, cookie.saturating_add(8))?);
        let toc_offset = to_usize(be32(data, cookie.saturating_add(12))?);
        let toc_len = to_usize(be32(data, cookie.saturating_add(16))?);
        let pyver = be32(data, cookie.saturating_add(20))?;
        let end = cookie
            .checked_add(cookie_len)
            .filter(|e| *e <= data.len())
            .ok_or_else(|| bad("truncated cookie"))?;
        let start = end
            .checked_sub(pkg_len)
            .ok_or_else(|| bad("package larger than the file"))?;
        let package = data
            .get(start..end)
            .ok_or_else(|| bad("package outside the file"))?;
        let python = match pyver {
            100..=999 => (pyver / 100, pyver % 100),
            10..=99 => (pyver / 10, pyver % 10),
            _ => return Err(bad("unknown Python version")),
        };
        let toc = package
            .get(
                toc_offset
                    ..toc_offset
                        .checked_add(toc_len)
                        .ok_or_else(|| bad("offset"))?,
            )
            .ok_or_else(|| bad("table of contents outside the package"))?;
        let entries = parse_toc(toc)?;
        Ok(Self {
            package,
            python,
            entries,
        })
    }

    /// Returns an entry's data, decompressed.
    ///
    /// # Errors
    ///
    /// Returns an error if the entry lies outside the package or fails to
    /// decompress.
    pub fn read(&self, e: &Entry) -> Result<Vec<u8>> {
        let raw = self
            .package
            .get(
                e.offset
                    ..e.offset
                        .checked_add(e.length)
                        .ok_or_else(|| bad("offset"))?,
            )
            .ok_or_else(|| bad(&format!("{} lies outside the package", e.name)))?;
        if !e.compressed {
            return Ok(raw.to_vec());
        }
        if e.uncompressed > MAX_ENTRY {
            return Err(bad(&format!("{} is too large", e.name)));
        }
        let out = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(raw, e.uncompressed)
            .map_err(|_| bad(&format!("cannot decompress {}", e.name)))?;
        if out.len() != e.uncompressed {
            return Err(bad(&format!("{} has the wrong size", e.name)));
        }
        Ok(out)
    }
}

fn parse_toc(toc: &[u8]) -> Result<Vec<Entry>> {
    let mut entries = Vec::new();
    let mut at = 0_usize;
    while at < toc.len() {
        if entries.len() >= MAX_ENTRIES {
            return Err(bad("too many entries"));
        }
        let size = to_usize(be32(toc, at)?);
        if size < 18 {
            return Err(bad("entry too short"));
        }
        let rec = toc
            .get(at..at.checked_add(size).ok_or_else(|| bad("offset"))?)
            .ok_or_else(|| bad("entry outside the table"))?;
        let name_raw = rec.get(18..).unwrap_or_default();
        let name_len = name_raw
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_raw.len());
        entries.push(Entry {
            offset: to_usize(be32(rec, 4)?),
            length: to_usize(be32(rec, 8)?),
            uncompressed: to_usize(be32(rec, 12)?),
            compressed: rec.get(16) == Some(&1),
            kind: char::from(*rec.get(17).ok_or_else(|| bad("truncated"))?),
            name: String::from_utf8_lossy(name_raw.get(..name_len).unwrap_or_default())
                .into_owned(),
        });
        at = at.saturating_add(size);
    }
    Ok(entries)
}

/// One module in a PYZ archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PyzEntry {
    /// Dotted module name.
    pub name: String,
    /// Whether the module is a package (`__init__`).
    pub package: bool,
    /// Offset in the PYZ.
    pub offset: usize,
    /// Stored length.
    pub length: usize,
}

/// A parsed PYZ archive.
#[derive(Debug, Clone)]
pub struct Pyz {
    data: Vec<u8>,
    /// Bytecode magic of the Python that built it.
    pub pyc_magic: [u8; 4],
    /// Modules.
    pub entries: Vec<PyzEntry>,
}

impl Pyz {
    /// Parses a PYZ archive.
    ///
    /// # Errors
    ///
    /// Returns an error if the header or table of contents is malformed.
    pub fn parse(data: Vec<u8>) -> Result<Self> {
        if data.get(..4) != Some(b"PYZ\0".as_slice()) {
            return Err(bad("PYZ magic missing"));
        }
        let pyc_magic: [u8; 4] = data
            .get(4..8)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| bad("truncated PYZ header"))?;
        let toc_at = to_usize(be32(&data, 8)?);
        let toc = marshal::loads(
            data.get(toc_at..)
                .ok_or_else(|| bad("PYZ TOC outside the file"))?,
        )?;
        // PyInstaller 6: {name: (typecode, offset, length)}.
        // Earlier:       [(name, (ispkg, offset, length)), ...].
        let pairs: Vec<(Value, Value)> = match toc {
            Value::Dict(p) => p,
            Value::Seq(items) => items
                .into_iter()
                .filter_map(|i| match i {
                    Value::Seq(mut kv) if kv.len() == 2 => {
                        let v = kv.pop()?;
                        let k = kv.pop()?;
                        Some((k, v))
                    }
                    _ => None,
                })
                .collect(),
            _ => return Err(bad("unexpected PYZ TOC type")),
        };
        let mut entries = Vec::with_capacity(pairs.len());
        for (k, v) in pairs {
            let name = k
                .as_str()
                .ok_or_else(|| bad("module name is not a string"))?;
            let fields = v
                .as_seq()
                .ok_or_else(|| bad("module entry is not a tuple"))?;
            let get = |i: usize| fields.get(i).and_then(Value::as_int);
            let (Some(kind), Some(offset), Some(length)) = (get(0), get(1), get(2)) else {
                return Err(bad("module entry has missing fields"));
            };
            entries.push(PyzEntry {
                name: name.to_owned(),
                // 1 = package, 3 = namespace package (PyInstaller 6).
                package: kind == 1 || kind == 3,
                offset: usize::try_from(offset).map_err(|_| bad("negative offset"))?,
                length: usize::try_from(length).map_err(|_| bad("negative length"))?,
            });
        }
        Ok(Self {
            data,
            pyc_magic,
            entries,
        })
    }

    /// Returns a module's marshalled code object.
    ///
    /// # Errors
    ///
    /// Returns an error if the module data is outside the archive or does
    /// not decompress (for example because it is encrypted).
    pub fn code(&self, e: &PyzEntry) -> Result<Vec<u8>> {
        let raw = self
            .data
            .get(
                e.offset
                    ..e.offset
                        .checked_add(e.length)
                        .ok_or_else(|| bad("offset"))?,
            )
            .ok_or_else(|| bad(&format!("module {} lies outside the PYZ", e.name)))?;
        miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(raw, MAX_ENTRY).map_err(|_| {
            bad(&format!(
                "module {} does not decompress (encrypted?)",
                e.name
            ))
        })
    }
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

    use super::{CArchive, Pyz};

    use molt_testkit::{pyinstaller_carchive as carchive, pyinstaller_pyz};

    fn pyz(modules: &[(&str, u8, &[u8])]) -> Vec<u8> {
        pyinstaller_pyz(modules, [0xa7, 0x0d, 0x0d, 0x0a])
    }

    #[test]
    fn parses_carchive_and_pyz() {
        let py = pyz(&[("app", 0, b"code-app"), ("pkg", 1, b"code-pkg")]);
        let mut data = b"MZ bootloader".to_vec();
        data.extend_from_slice(&carchive(
            &[
                ("main", b's', b"script code", true),
                ("PYZ-00.pyz", b'z', &py, false),
                ("assets\\logo.png", b'x', b"png", true),
            ],
            311,
        ));
        let c = CArchive::find(&data).unwrap();
        assert_eq!(c.python, (3, 11));
        assert_eq!(c.entries.len(), 3);
        assert_eq!(c.entries[0].kind, 's');
        assert_eq!(c.read(&c.entries[0]).unwrap(), b"script code");
        assert_eq!(c.entries[2].name, "assets\\logo.png");

        let p = Pyz::parse(c.read(&c.entries[1]).unwrap()).unwrap();
        assert_eq!(p.pyc_magic, [0xa7, 0x0d, 0x0d, 0x0a]);
        assert_eq!(p.entries.len(), 2);
        assert!(p.entries[1].package);
        assert_eq!(p.code(&p.entries[0]).unwrap(), b"code-app");
    }

    #[test]
    fn malformed_archives_fail_cleanly() {
        let data = carchive(&[("main", b's', b"x", true)], 311);
        for len in 0..data.len() {
            let _ = CArchive::find(&data[..len]);
        }
        for i in 0..data.len() {
            let mut m = data.clone();
            m[i] ^= 0x5a;
            if let Ok(c) = CArchive::find(&m) {
                for e in &c.entries {
                    let _ = c.read(e);
                }
            }
        }
        assert!(Pyz::parse(b"nope".to_vec()).is_err());
    }
}
