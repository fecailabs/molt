//! Reproducible `.tar.gz` archives of a bundle.
//!
//! Entries are written in sorted order with a fixed timestamp, owner and
//! permissions (0755 for executables and directories, 0644 otherwise), so
//! the same bundle always produces the same bytes. Symbolic links are
//! skipped. Paths longer than the ustar limits use GNU long-name records.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// Timestamp stored for every entry (2000-01-01T00:00:00Z).
const MTIME: u64 = 946_684_800;
const BLOCK: usize = 512;

/// Writes `root` as `<prefix>/...` into a gzip-compressed tarball at `out`.
///
/// # Errors
///
/// Returns an error if a file cannot be read or the archive cannot be
/// written.
pub fn write(root: &Path, prefix: &str, out: &Path) -> io::Result<u64> {
    let mut tar = Vec::new();
    append_dir(&mut tar, root, prefix)?;
    // Two zero blocks end the archive.
    tar.resize(tar.len().saturating_add(BLOCK * 2), 0);
    let gz = gzip(&tar);
    let mut f = fs::File::create(out)?;
    f.write_all(&gz)?;
    f.sync_all()?;
    Ok(u64::try_from(gz.len()).unwrap_or(u64::MAX))
}

fn append_dir(tar: &mut Vec<u8>, dir: &Path, name: &str) -> io::Result<()> {
    header(tar, &format!("{name}/"), 0, 0o755, b'5')?;
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<io::Result<_>>()?;
    entries.sort_by_key(fs::DirEntry::file_name);
    for e in entries {
        let kind = e.file_type()?;
        let child = format!("{name}/{}", e.file_name().to_string_lossy());
        if kind.is_dir() {
            append_dir(tar, &e.path(), &child)?;
        } else if kind.is_file() {
            let data = fs::read(e.path())?;
            let exec = e.metadata()?.permissions().mode() & 0o111 != 0;
            let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
            header(tar, &child, size, if exec { 0o755 } else { 0o644 }, b'0')?;
            tar.extend_from_slice(&data);
            pad(tar);
        }
    }
    Ok(())
}

fn pad(tar: &mut Vec<u8>) {
    let rem = tar.len() % BLOCK;
    if rem != 0 {
        tar.resize(tar.len().saturating_add(BLOCK.saturating_sub(rem)), 0);
    }
}

/// Writes a ustar header, preceded by a GNU long-name record when needed.
fn header(tar: &mut Vec<u8>, name: &str, size: u64, mode: u32, kind: u8) -> io::Result<()> {
    let bytes = name.as_bytes();
    let (prefix, short) = split_name(bytes).unwrap_or((&[], &[]));
    if short.is_empty() {
        // GNU extension: a `././@LongLink` entry carries the full name.
        let mut long = bytes.to_vec();
        long.push(0);
        raw_header(
            tar,
            b"././@LongLink",
            &[],
            u64::try_from(long.len()).unwrap_or(0),
            0o644,
            b'L',
        )?;
        tar.extend_from_slice(&long);
        pad(tar);
        let truncated = bytes.get(..100).unwrap_or(bytes);
        return raw_header(tar, truncated, &[], size, mode, kind);
    }
    raw_header(tar, short, prefix, size, mode, kind)
}

/// Splits a path into ustar `prefix` (155) and `name` (100) fields.
fn split_name(name: &[u8]) -> Option<(&[u8], &[u8])> {
    if name.len() <= 100 {
        return Some((&[], name));
    }
    // Split at a `/` so that the prefix fits in 155 bytes and the rest in 100.
    let limit = name.len().min(156);
    let cut = name.get(..limit)?.iter().rposition(|&b| b == b'/')?;
    let rest = name.get(cut.checked_add(1)?..)?;
    let prefix = name.get(..cut)?;
    (rest.len() <= 100 && !rest.is_empty()).then_some((prefix, rest))
}

fn raw_header(
    tar: &mut Vec<u8>,
    name: &[u8],
    prefix: &[u8],
    size: u64,
    mode: u32,
    kind: u8,
) -> io::Result<()> {
    let mut h = [0_u8; BLOCK];
    put(&mut h, 0, name);
    put(&mut h, 100, format!("{mode:07o}\0").as_bytes());
    put(&mut h, 108, b"0000000\0");
    put(&mut h, 116, b"0000000\0");
    if size > 0o77_777_777_777 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file too large for tar",
        ));
    }
    put(&mut h, 124, format!("{size:011o}\0").as_bytes());
    put(&mut h, 136, format!("{MTIME:011o}\0").as_bytes());
    put(&mut h, 148, b"        ");
    if let Some(slot) = h.get_mut(156) {
        *slot = kind;
    }
    put(&mut h, 257, b"ustar\0");
    put(&mut h, 263, b"00");
    put(&mut h, 265, b"root");
    put(&mut h, 297, b"root");
    put(&mut h, 345, prefix);
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    put(&mut h, 148, format!("{sum:06o}\0 ").as_bytes());
    tar.extend_from_slice(&h);
    Ok(())
}

fn put(h: &mut [u8; BLOCK], at: usize, v: &[u8]) {
    if let Some(dst) = h.get_mut(at..at.saturating_add(v.len())) {
        dst.copy_from_slice(v);
    }
}

/// Wraps raw deflate data in a gzip container.
fn gzip(data: &[u8]) -> Vec<u8> {
    let deflated = miniz_oxide::deflate::compress_to_vec(data, 9);
    let mut out = Vec::with_capacity(deflated.len().saturating_add(18));
    // Magic, deflate, no flags, zero mtime, max compression, Unix.
    out.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 2, 3]);
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&crc32fast::hash(data).to_le_bytes());
    // ISIZE is the input length modulo 2^32.
    let isize = u64::try_from(data.len()).unwrap_or(0) & 0xffff_ffff;
    out.extend_from_slice(&u32::try_from(isize).unwrap_or(0).to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::process::Command;

    use super::{split_name, write};

    #[test]
    fn splits_long_names() {
        assert_eq!(split_name(b"short").unwrap().1, b"short");
        let long = format!("{}/{}", "d".repeat(120), "f".repeat(50));
        let (p, n) = split_name(long.as_bytes()).unwrap();
        assert_eq!(p.len(), 120);
        assert_eq!(n.len(), 50);
        assert!(split_name("x".repeat(300).as_bytes()).is_none());
    }

    #[test]
    fn system_tar_reads_the_archive() {
        let src = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(src.path().join("bin")).unwrap();
        std::fs::write(src.path().join("bin/run"), b"#!/bin/sh\necho hi\n").unwrap();
        std::os::unix::fs::PermissionsExt::set_mode(
            &mut std::fs::metadata(src.path().join("bin/run"))
                .unwrap()
                .permissions(),
            0o755,
        );
        std::fs::set_permissions(
            src.path().join("bin/run"),
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        let deep = format!("{}/{}", "d".repeat(90), "e".repeat(90));
        std::fs::create_dir_all(src.path().join(&deep)).unwrap();
        std::fs::write(src.path().join(&deep).join("file.txt"), b"deep").unwrap();

        let out = tempfile::tempdir().unwrap();
        let a = out.path().join("a.tar.gz");
        let b = out.path().join("b.tar.gz");
        write(src.path(), "app", &a).unwrap();
        write(src.path(), "app", &b).unwrap();
        assert_eq!(std::fs::read(&a).unwrap(), std::fs::read(&b).unwrap());

        if Command::new("tar").arg("--version").output().is_err() {
            return;
        }
        let x = out.path().join("x");
        std::fs::create_dir(&x).unwrap();
        let st = Command::new("tar")
            .arg("xzf")
            .arg(&a)
            .arg("-C")
            .arg(&x)
            .status()
            .unwrap();
        assert!(st.success());
        let mode = std::fs::metadata(x.join("app/bin/run"))
            .unwrap()
            .permissions();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
            0o755
        );
        assert_eq!(
            std::fs::read(x.join("app").join(&deep).join("file.txt")).unwrap(),
            b"deep"
        );
    }
}
