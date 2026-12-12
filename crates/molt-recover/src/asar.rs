//! Electron ASAR archives.
//!
//! ```text
//! u32 4 | u32 header_size | u32 payload_size | u32 json_len | json | pad | data
//! ```
//!
//! The JSON is a tree of `{"files": {name: node}}` where a file node has
//! `size`, a string `offset` relative to the data start, and optionally
//! `unpacked` (stored in `app.asar.unpacked/` instead) or `executable`.

use std::fs;
use std::path::{Path, PathBuf};

use molt_strategy::payload::safe_relative;
use serde_json::Value;

use crate::{Error, Result};

/// Largest header accepted.
const MAX_HEADER: usize = 64 << 20;
/// Most entries accepted.
const MAX_ENTRIES: usize = 500_000;
const MAX_DEPTH: usize = 64;

/// One file in an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Path inside the archive, `/`-separated.
    pub path: String,
    /// Size in bytes.
    pub size: u64,
    /// Offset from the start of the data area (packed files only).
    pub offset: u64,
    /// Stored in `<archive>.unpacked/` next to the archive.
    pub unpacked: bool,
    /// Marked executable.
    pub executable: bool,
}

/// A parsed archive.
#[derive(Debug, Clone)]
pub struct Asar {
    /// Files, depth first.
    pub entries: Vec<Entry>,
    /// Symbolic links (`path`, `target`), which are never followed.
    pub links: Vec<(String, String)>,
    data_start: u64,
}

fn bad(why: impl Into<String>) -> Error {
    Error::Malformed(format!("asar: {}", why.into()))
}

fn u32_at(d: &[u8], at: usize) -> Result<u32> {
    let b = d
        .get(at..at.saturating_add(4))
        .ok_or_else(|| bad("truncated"))?;
    Ok(u32::from_le_bytes(
        b.try_into().map_err(|_| bad("truncated"))?,
    ))
}

impl Asar {
    /// Parses the header of an archive.
    ///
    /// # Errors
    ///
    /// Returns an error if the header is not an ASAR header.
    pub fn parse(head: &[u8]) -> Result<Self> {
        if u32_at(head, 0)? != 4 {
            return Err(bad("not an ASAR archive"));
        }
        let header_size = usize::try_from(u32_at(head, 4)?).map_err(|_| bad("header size"))?;
        let json_len = usize::try_from(u32_at(head, 12)?).map_err(|_| bad("header size"))?;
        if header_size > MAX_HEADER || json_len > header_size {
            return Err(bad("header too large"));
        }
        let json = head
            .get(16..16_usize.saturating_add(json_len))
            .ok_or_else(|| bad("truncated header"))?;
        let tree: Value = serde_json::from_slice(json).map_err(|e| bad(e.to_string()))?;
        let mut asar = Self {
            entries: Vec::new(),
            links: Vec::new(),
            data_start: 8_u64.saturating_add(u64::try_from(header_size).unwrap_or(u64::MAX)),
        };
        asar.walk(&tree, "", 0)?;
        Ok(asar)
    }

    /// Reads and parses the header of the archive at `path`.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or is not an archive.
    pub fn open(path: &Path) -> Result<Self> {
        use std::io::Read;
        let mut f = fs::File::open(path)?;
        let mut first = [0_u8; 16];
        f.read_exact(&mut first)
            .map_err(|_| bad("file too short"))?;
        let header_size = usize::try_from(u32_at(&first, 4)?).map_err(|_| bad("header size"))?;
        if header_size > MAX_HEADER {
            return Err(bad("header too large"));
        }
        let mut head = first.to_vec();
        head.resize(header_size.saturating_add(8), 0);
        f.read_exact(head.get_mut(16..).unwrap_or_default())
            .map_err(|_| bad("truncated header"))?;
        Self::parse(&head)
    }

    fn walk(&mut self, node: &Value, prefix: &str, depth: usize) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(bad("directory tree too deep"));
        }
        let files = node
            .get("files")
            .and_then(Value::as_object)
            .ok_or_else(|| bad("directory without files"))?;
        for (name, child) in files {
            if name.is_empty() || name.contains(['/', '\\']) || name == "." || name == ".." {
                return Err(bad(format!("invalid name {name:?}")));
            }
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if self.entries.len().saturating_add(self.links.len()) > MAX_ENTRIES {
                return Err(bad("too many entries"));
            }
            if child.get("files").is_some() {
                self.walk(child, &path, depth.saturating_add(1))?;
            } else if let Some(target) = child.get("link").and_then(Value::as_str) {
                self.links.push((path, target.to_owned()));
            } else {
                let size = child.get("size").and_then(Value::as_u64).unwrap_or(0);
                let unpacked = child
                    .get("unpacked")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let offset = match child.get("offset") {
                    Some(Value::String(s)) => s.parse().map_err(|_| bad("bad offset"))?,
                    Some(Value::Number(n)) => n.as_u64().ok_or_else(|| bad("bad offset"))?,
                    _ if unpacked => 0,
                    _ => return Err(bad(format!("{path} has no offset"))),
                };
                self.entries.push(Entry {
                    path,
                    size,
                    offset,
                    unpacked,
                    executable: child
                        .get("executable")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                });
            }
        }
        Ok(())
    }

    /// Extracts every file of the archive at `archive` into `dest`.
    /// Unpacked files are copied from `<archive>.unpacked/` when present.
    /// Returns the number of files written and the paths that were missing.
    ///
    /// # Errors
    ///
    /// Returns an error for unsafe paths, truncated data or I/O failures.
    pub fn extract(&self, archive: &Path, dest: &Path) -> Result<(usize, Vec<String>)> {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = fs::File::open(archive)?;
        let len = f.metadata()?.len();
        let unpacked_root = PathBuf::from(format!("{}.unpacked", archive.display()));
        let mut written = 0_usize;
        let mut missing = Vec::new();
        for e in &self.entries {
            let rel =
                safe_relative(&e.path).ok_or_else(|| bad(format!("unsafe path {:?}", e.path)))?;
            let target = dest.join(&rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            if e.unpacked {
                let source = unpacked_root.join(&rel);
                if source.is_file() {
                    fs::copy(&source, &target)?;
                    written = written.saturating_add(1);
                } else {
                    missing.push(e.path.clone());
                }
                continue;
            }
            let start = self.data_start.saturating_add(e.offset);
            if start.saturating_add(e.size) > len {
                return Err(bad(format!("{} lies past the end of the archive", e.path)));
            }
            f.seek(SeekFrom::Start(start))?;
            let mut out = fs::File::create(&target)?;
            let copied = std::io::copy(&mut (&mut f).take(e.size), &mut out)?;
            if copied != e.size {
                return Err(bad(format!("{} is truncated", e.path)));
            }
            written = written.saturating_add(1);
        }
        Ok((written, missing))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::cast_possible_truncation,
        clippy::arithmetic_side_effects
    )]

    use super::Asar;

    /// Builds an archive from `(path, data)` files.
    pub(crate) fn build(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut root = serde_json::json!({ "files": {} });
        let mut data = Vec::new();
        for (path, content) in files {
            let mut node = &mut root;
            let parts: Vec<&str> = path.split('/').collect();
            for dir in &parts[..parts.len() - 1] {
                node = node["files"]
                    .as_object_mut()
                    .unwrap()
                    .entry(dir.to_string())
                    .or_insert_with(|| serde_json::json!({ "files": {} }));
            }
            node["files"][parts[parts.len() - 1]] = serde_json::json!({
                "size": content.len(),
                "offset": data.len().to_string(),
            });
            data.extend_from_slice(content);
        }
        let json = serde_json::to_vec(&root).unwrap();
        let mut pickle = Vec::new();
        let padded = (json.len() + 3) & !3;
        pickle.extend_from_slice(&((padded + 4) as u32).to_le_bytes());
        pickle.extend_from_slice(&(json.len() as u32).to_le_bytes());
        pickle.extend_from_slice(&json);
        pickle.resize(8 + padded, 0);
        let mut out = 4_u32.to_le_bytes().to_vec();
        out.extend_from_slice(&(pickle.len() as u32).to_le_bytes());
        out.extend_from_slice(&pickle);
        out.extend_from_slice(&data);
        out
    }

    #[test]
    fn parses_and_extracts() {
        let archive = build(&[
            ("package.json", br#"{"main":"dist/main.js"}"#),
            ("dist/main.js", b"console.log(1)"),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.asar");
        std::fs::write(&path, &archive).unwrap();
        let asar = Asar::open(&path).unwrap();
        assert_eq!(asar.entries.len(), 2);
        let out = dir.path().join("out");
        let (n, missing) = asar.extract(&path, &out).unwrap();
        assert_eq!((n, missing.len()), (2, 0));
        assert_eq!(
            std::fs::read(out.join("dist/main.js")).unwrap(),
            b"console.log(1)"
        );
    }

    #[test]
    fn rejects_traversal_and_garbage() {
        let mut evil = serde_json::json!({ "files": { "..": { "size": 1, "offset": "0" } } });
        let json = serde_json::to_vec(&evil).unwrap();
        let mut head = 4_u32.to_le_bytes().to_vec();
        head.extend_from_slice(&((json.len() + 8) as u32).to_le_bytes());
        head.extend_from_slice(&((json.len() + 4) as u32).to_le_bytes());
        head.extend_from_slice(&(json.len() as u32).to_le_bytes());
        head.extend_from_slice(&json);
        assert!(Asar::parse(&head).is_err());
        evil["files"] = serde_json::json!({});
        assert!(Asar::parse(b"nope").is_err());
        let good = build(&[("a.js", b"x")]);
        for len in 0..good.len() {
            let _ = Asar::parse(&good[..len]);
        }
    }
}
