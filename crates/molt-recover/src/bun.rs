//! Bun single-file executables (`bun build --compile`).
//!
//! The `.bun` section holds a `u64` length and a payload. The payload ends
//! with an `Offsets` record and the trailer `\n---- Bun! ----\n`:
//!
//! ```text
//! Offsets: u64 byte_count, StringPointer modules, u32 entry_point_id,
//!          StringPointer exec_argv, u32 flags          (32 bytes)
//! StringPointer: u32 offset, u32 length               (into the payload)
//! module:  StringPointer name, contents, sourcemap, bytecode, ... , then
//!          u8 encoding, loader, module_format, side
//! ```
//!
//! The record size changed between Bun releases, so it is inferred: the
//! size whose records all have in-bounds pointers and `B:/~BUN/` or
//! `/$bunfs/` names wins.

use std::fs;
use std::path::Path;

use molt_pe::Image;
use molt_strategy::payload::safe_relative;
use serde::Serialize;

use crate::{Error, Result};

const TRAILER: &[u8] = b"\n---- Bun! ----\n";
const OFFSETS_LEN: usize = 32;
/// Module record sizes seen in Bun releases, newest first.
const RECORD_SIZES: &[usize] = &[52, 44, 36, 60, 68];
const PREFIXES: &[&str] = &["B:/~BUN/root/", "/$bunfs/root/", "B:/~BUN/", "/$bunfs/"];
const MAX_MODULES: usize = 100_000;

/// One embedded file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Module {
    /// Path with the virtual root removed.
    pub path: String,
    /// Size of the stored contents.
    pub size: usize,
    /// Whether precompiled bytecode is stored next to the source.
    pub has_bytecode: bool,
    #[serde(skip)]
    range: (usize, usize),
}

/// A parsed module graph.
#[derive(Debug, Clone, Serialize)]
pub struct Graph {
    /// Entry module path.
    pub entry: Option<String>,
    /// Arguments baked into the executable (`--compile-exec-argv`).
    pub exec_argv: String,
    /// Embedded files.
    pub modules: Vec<Module>,
}

fn bad(why: &str) -> Error {
    Error::Malformed(format!("bun: {why}"))
}

fn u32_at(d: &[u8], at: usize) -> Option<usize> {
    let b = d.get(at..at.checked_add(4)?)?;
    usize::try_from(u32::from_le_bytes(b.try_into().ok()?)).ok()
}

fn pointer(d: &[u8], at: usize) -> Option<(usize, usize)> {
    let offset = u32_at(d, at)?;
    let len = u32_at(d, at.checked_add(4)?)?;
    offset.checked_add(len).filter(|end| *end <= d.len())?;
    Some((offset, len))
}

/// The payload inside the `.bun` section, if the image has one.
fn payload<'a>(image: &Image<'a>) -> Option<&'a [u8]> {
    let section = image.section(".bun")?;
    let data = image.section_data(section).ok()?;
    let len = usize::try_from(u64::from_le_bytes(data.get(..8)?.try_into().ok()?)).ok()?;
    data.get(8..8_usize.checked_add(len)?)
}

/// Parses the module graph.
///
/// # Errors
///
/// Returns an error if the section is missing or its layout is not
/// recognised.
pub fn parse(image: &Image<'_>) -> Result<(Graph, Vec<u8>)> {
    let p = payload(image).ok_or_else(|| bad("no .bun section"))?;
    parse_payload(p)
}

/// Parses a module graph payload (the `.bun` section after its length).
///
/// # Errors
///
/// Returns an error if the layout is not recognised.
pub fn parse_payload(p: &[u8]) -> Result<(Graph, Vec<u8>)> {
    if !p.ends_with(TRAILER) {
        return Err(bad("trailer missing"));
    }
    let at = p
        .len()
        .checked_sub(TRAILER.len().saturating_add(OFFSETS_LEN))
        .ok_or_else(|| bad("payload too short"))?;
    let (modules_off, modules_len) =
        pointer(p, at.saturating_add(8)).ok_or_else(|| bad("module table out of range"))?;
    let entry_id = u32_at(p, at.saturating_add(16)).ok_or_else(|| bad("truncated offsets"))?;
    let argv = pointer(p, at.saturating_add(20))
        .and_then(|(o, l)| p.get(o..o.saturating_add(l)))
        .map(|b| String::from_utf8_lossy(b).trim_end_matches('\0').to_owned())
        .unwrap_or_default();
    let table = p
        .get(modules_off..modules_off.saturating_add(modules_len))
        .ok_or_else(|| bad("module table out of range"))?;

    for &size in RECORD_SIZES {
        let count = table.len().checked_div(size).unwrap_or(0);
        if table.is_empty() || table.len().checked_rem(size) != Some(0) || count > MAX_MODULES {
            continue;
        }
        if let Some(modules) = records(p, table, size) {
            let entry = modules.get(entry_id).map(|m| m.path.clone());
            return Ok((
                Graph {
                    entry,
                    exec_argv: argv,
                    modules,
                },
                p.to_vec(),
            ));
        }
    }
    Err(bad("unrecognised module table layout"))
}

fn records(p: &[u8], table: &[u8], size: usize) -> Option<Vec<Module>> {
    let mut out = Vec::with_capacity(table.len().checked_div(size).unwrap_or(0));
    for rec in table.chunks_exact(size) {
        let name_off = u32_at(rec, 0)?;
        let name_len = u32_at(rec, 4)?;
        let name = std::str::from_utf8(p.get(name_off..name_off.checked_add(name_len)?)?).ok()?;
        let prefix = PREFIXES.iter().find(|pre| name.starts_with(*pre))?;
        let contents = (u32_at(rec, 8)?, u32_at(rec, 12)?);
        contents
            .0
            .checked_add(contents.1)
            .filter(|e| *e <= p.len())?;
        let bytecode_len = u32_at(rec, 28).unwrap_or(0);
        out.push(Module {
            path: name.get(prefix.len()..)?.to_owned(),
            size: contents.1,
            has_bytecode: bytecode_len > 0,
            range: contents,
        });
    }
    Some(out)
}

/// Writes every embedded file under `dest`. The entry module, which often
/// has no extension, is also written as `<name>.js`.
///
/// # Errors
///
/// Returns an error for unsafe paths or I/O failures.
pub fn extract(graph: &Graph, payload: &[u8], dest: &Path) -> Result<usize> {
    let mut n = 0_usize;
    for m in &graph.modules {
        let rel =
            safe_relative(&m.path).ok_or_else(|| bad(&format!("unsafe path {:?}", m.path)))?;
        let data = payload
            .get(m.range.0..m.range.0.saturating_add(m.range.1))
            .ok_or_else(|| bad("module out of range"))?;
        let target = dest.join(&rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&target, data)?;
        if graph.entry.as_deref() == Some(m.path.as_str()) && target.extension().is_none() {
            fs::write(target.with_extension("js"), data)?;
        }
        n = n.saturating_add(1);
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::cast_possible_truncation,
        clippy::indexing_slicing
    )]

    use super::{extract, parse_payload};

    /// Builds a payload with 52-byte module records.
    fn payload(files: &[(&str, &[u8])], entry: u32) -> Vec<u8> {
        let mut p = Vec::new();
        let mut recs = Vec::new();
        for (name, data) in files {
            let full = format!("B:/~BUN/root/{name}");
            let name_at = p.len() as u32;
            p.extend_from_slice(full.as_bytes());
            let data_at = p.len() as u32;
            p.extend_from_slice(data);
            let mut r = Vec::new();
            for v in [
                name_at,
                full.len() as u32,
                data_at,
                data.len() as u32,
                0,
                0,
                0,
                7,
                0,
                0,
                0,
                0,
            ] {
                r.extend_from_slice(&v.to_le_bytes());
            }
            r.extend_from_slice(&[1, 1, 1, 0]);
            recs.push(r);
        }
        let table_at = p.len() as u32;
        let table: Vec<u8> = recs.concat();
        p.extend_from_slice(&table);
        let argv = b"--smol";
        let argv_at = p.len() as u32;
        p.extend_from_slice(argv);
        let byte_count = p.len() as u64;
        p.extend_from_slice(&byte_count.to_le_bytes());
        for v in [
            table_at,
            table.len() as u32,
            entry,
            argv_at,
            argv.len() as u32,
            0,
        ] {
            p.extend_from_slice(&v.to_le_bytes());
        }
        p.extend_from_slice(b"\n---- Bun! ----\n");
        p
    }

    #[test]
    fn parses_and_extracts_module_graphs() {
        let p = payload(
            &[
                ("chunk-a.js", b"export const a = 1"),
                ("app", b"import './chunk-a.js'"),
            ],
            1,
        );
        let (graph, data) = parse_payload(&p).unwrap();
        assert_eq!(graph.modules.len(), 2);
        assert_eq!(graph.entry.as_deref(), Some("app"));
        assert_eq!(graph.exec_argv, "--smol");
        assert!(graph.modules[0].has_bytecode);
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(extract(&graph, &data, dir.path()).unwrap(), 2);
        assert_eq!(
            std::fs::read(dir.path().join("app.js")).unwrap(),
            b"import './chunk-a.js'"
        );
    }

    #[test]
    fn rejects_traversal_and_garbage() {
        let p = payload(&[("../escape.js", b"x")], 0);
        let (graph, data) = parse_payload(&p).unwrap();
        let dir = tempfile::tempdir().unwrap();
        assert!(extract(&graph, &data, dir.path()).is_err());
        let good = payload(&[("a.js", b"x")], 0);
        for len in 0..good.len() {
            let _ = parse_payload(&good[..len]);
        }
        for i in 0..good.len() {
            let mut m = good.clone();
            m[i] ^= 0xff;
            let _ = parse_payload(&m);
        }
    }
}
