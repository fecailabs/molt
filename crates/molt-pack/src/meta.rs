//! Reading a written bundle back.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde_json::Value;

use crate::shell::desktop_value;

/// What packaging needs from `molt.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleMeta {
    /// Application id (`[a-z0-9-]`).
    pub id: String,
    /// Display name.
    pub name: String,
    /// Version, if known.
    pub version: Option<String>,
    /// One-line description.
    pub comment: Option<String>,
    /// Whether the program has a GUI.
    pub gui: bool,
    /// Runner kind, e.g. `wine` or `java`.
    pub runner: String,
    /// Runner details as recorded.
    pub runner_details: Value,
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

impl BundleMeta {
    /// Reads `<bundle>/molt.json`.
    ///
    /// # Errors
    ///
    /// Returns an error if the file is missing, not JSON, or lacks the
    /// required fields.
    pub fn read(bundle: &Path) -> io::Result<Self> {
        let text = fs::read_to_string(bundle.join("molt.json"))
            .map_err(|e| invalid(format!("{} is not a molt bundle: {e}", bundle.display())))?;
        let v: Value = serde_json::from_str(&text).map_err(|e| invalid(e.to_string()))?;
        let app = v
            .get("app")
            .ok_or_else(|| invalid("molt.json has no app"))?;
        let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
        let id = s(app, "id").ok_or_else(|| invalid("molt.json has no app id"))?;
        if id.is_empty()
            || !id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(invalid("molt.json has an invalid app id"));
        }
        let runner_details = v
            .get("launch")
            .and_then(|l| l.get("runner"))
            .cloned()
            .ok_or_else(|| invalid("molt.json has no runner"))?;
        Ok(Self {
            name: s(app, "name").unwrap_or_else(|| id.clone()),
            version: s(app, "version"),
            comment: s(app, "comment"),
            gui: app.get("gui").and_then(Value::as_bool).unwrap_or(true),
            runner: s(&runner_details, "kind").unwrap_or_default(),
            runner_details,
            id,
        })
    }
}

/// Copies a directory tree, keeping execute bits and skipping links.
///
/// # Errors
///
/// Returns an error if any file cannot be copied.
pub fn copy_tree(src: &Path, dest: &Path) -> io::Result<()> {
    fs::create_dir_all(dest)?;
    for e in fs::read_dir(src)? {
        let e = e?;
        let kind = e.file_type()?;
        let target = dest.join(e.file_name());
        if kind.is_dir() {
            copy_tree(&e.path(), &target)?;
        } else if kind.is_file() {
            fs::copy(e.path(), &target)?;
            let exec = e.metadata()?.permissions().mode() & 0o111 != 0;
            fs::set_permissions(
                &target,
                fs::Permissions::from_mode(if exec { 0o755 } else { 0o644 }),
            )?;
        }
    }
    Ok(())
}

/// A neutral 64x64 PNG used when the program has no icon.
#[must_use]
pub fn placeholder_icon() -> Vec<u8> {
    const SIDE: usize = 64;
    let mut rgba = Vec::with_capacity(SIDE * SIDE * 4);
    for y in 0..SIDE {
        for x in 0..SIDE {
            let edge = x < 4 || y < 4 || x >= SIDE - 4 || y >= SIDE - 4;
            rgba.extend_from_slice(if edge {
                &[0x3a, 0x3f, 0x4b, 0xff]
            } else {
                &[0x8a, 0x93, 0xa6, 0xff]
            });
        }
    }
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, 64, 64);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    if let Ok(mut w) = enc.write_header() {
        let _ = w.write_image_data(&rgba);
        let _ = w.finish();
    }
    out
}

/// Width and height of a PNG, read from its header.
#[must_use]
pub fn png_size(png: &[u8]) -> Option<(u32, u32)> {
    if png.get(..8)? != b"\x89PNG\r\n\x1a\n" || png.get(12..16)? != b"IHDR" {
        return None;
    }
    let w = u32::from_be_bytes(png.get(16..20)?.try_into().ok()?);
    let h = u32::from_be_bytes(png.get(20..24)?.try_into().ok()?);
    Some((w, h))
}

/// The bundle's PNG icon, or the placeholder.
#[must_use]
pub fn icon(bundle: &Path, id: &str) -> Vec<u8> {
    fs::read(bundle.join(format!("share/icons/{id}.png"))).unwrap_or_else(|_| placeholder_icon())
}

/// A desktop entry that starts `exec` with icon `icon`.
#[must_use]
pub fn desktop_entry(meta: &BundleMeta, exec: &str, icon: &str) -> String {
    use std::fmt::Write as _;
    let mut d = String::from("[Desktop Entry]\nType=Application\n");
    let _ = writeln!(d, "Name={}", desktop_value(&meta.name));
    if let Some(c) = &meta.comment {
        let _ = writeln!(d, "Comment={}", desktop_value(c));
    }
    let _ = writeln!(
        d,
        "Exec={exec}\nIcon={icon}\nTerminal={}\nCategories=Utility;",
        !meta.gui
    );
    d
}
