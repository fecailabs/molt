//! Verified downloads of official runtimes.
//!
//! Only used when the user passes `--fetch`. Files come over HTTPS from the
//! publisher's release page, are checked against the checksum list the
//! publisher signs off in the same release, and are cached under
//! `$XDG_CACHE_HOME/molt/downloads` so a runtime is fetched once.

use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sha2::{Digest, Sha256};

use crate::{Error, Result};

/// Cache directory for downloads.
#[must_use]
pub fn cache_dir() -> PathBuf {
    std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(std::env::temp_dir)
        .join("molt")
        .join("downloads")
}

/// Hex SHA-256 of a file.
///
/// # Errors
///
/// Returns an error if the file cannot be read.
pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(buf.get(..n).unwrap_or_default());
    }
    Ok(hasher.finalize().iter().fold(String::new(), |mut acc, b| {
        let _ = write!(acc, "{b:02x}");
        acc
    }))
}

/// Downloads `url` to `dest` with `curl`, HTTPS only.
///
/// # Errors
///
/// Returns an error if `curl` is missing or the transfer fails.
pub fn download(url: &str, dest: &Path) -> Result<()> {
    if !url.starts_with("https://") {
        return Err(Error::Unsupported(format!(
            "refusing a non-HTTPS download: {url}"
        )));
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let partial = dest.with_extension("part");
    let out = Command::new("curl")
        .args(["--fail", "--silent", "--show-error", "--location"])
        .args(["--proto", "=https", "--proto-redir", "=https", "--tlsv1.2"])
        .args(["--retry", "3", "--connect-timeout", "20"])
        .arg("--output")
        .arg(&partial)
        .arg(url)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| Error::Tool {
            tool: "curl",
            message: e.to_string(),
        })?;
    if !out.status.success() {
        let _ = fs::remove_file(&partial);
        return Err(Error::Tool {
            tool: "curl",
            message: format!("{url}: {}", String::from_utf8_lossy(&out.stderr).trim()),
        });
    }
    fs::rename(&partial, dest)?;
    Ok(())
}

/// Finds the checksum of `file` in a `sha256sum`-style list
/// (`<hex> *name` or `<hex>  name`).
#[must_use]
pub fn checksum_for(list: &str, file: &str) -> Option<String> {
    list.lines().find_map(|line| {
        let (hash, name) = line.trim().split_once(char::is_whitespace)?;
        let name = name.trim_start().trim_start_matches('*');
        (name == file && hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()))
            .then(|| hash.to_ascii_lowercase())
    })
}

/// Downloads `file` from `base` (a release URL ending in `/`), verifies it
/// against `sums` (a checksum list in the same release) and returns the
/// cached path. A cached copy is re-verified before reuse.
///
/// # Errors
///
/// Returns an error if the download fails or the checksum does not match.
pub fn fetch_verified(base: &str, file: &str, sums: &str, cache_key: &str) -> Result<PathBuf> {
    let dir = cache_dir().join(cache_key);
    let sums_path = dir.join(sums);
    if !sums_path.is_file() {
        download(&format!("{base}{sums}"), &sums_path)?;
    }
    let list = fs::read_to_string(&sums_path)?;
    let expected = checksum_for(&list, file)
        .ok_or_else(|| Error::Malformed(format!("{sums} does not list {file}")))?;
    let path = dir.join(file);
    if path.is_file() && sha256_file(&path)? == expected {
        return Ok(path);
    }
    download(&format!("{base}{file}"), &path)?;
    let actual = sha256_file(&path)?;
    if actual != expected {
        let _ = fs::remove_file(&path);
        return Err(Error::Malformed(format!(
            "{file}: checksum mismatch (expected {expected}, got {actual})"
        )));
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::checksum_for;

    #[test]
    fn reads_checksum_lists() {
        let list = "\
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef *electron-v1.0.0-linux-x64.zip
fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210  other.zip
bad *short.zip
";
        assert_eq!(
            checksum_for(list, "electron-v1.0.0-linux-x64.zip").as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert!(checksum_for(list, "other.zip").is_some());
        assert_eq!(checksum_for(list, "short.zip"), None);
        assert_eq!(checksum_for(list, "missing.zip"), None);
    }
}
