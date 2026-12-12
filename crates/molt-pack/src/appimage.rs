//! `AppImage` packaging.
//!
//! The bundle goes to `usr/lib/<id>` inside an `AppDir`, next to an
//! `AppRun` entry point, a desktop entry and an icon. `appimagetool` turns
//! the `AppDir` into a single executable file. The runtime the bundle needs
//! (Wine, Java, ...) still comes from the host.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Serialize;

use crate::meta::{BundleMeta, copy_tree, desktop_entry, icon};

/// Result of [`build`].
#[derive(Debug, Clone, Serialize)]
pub struct AppImage {
    /// The prepared `AppDir`.
    pub app_dir: PathBuf,
    /// The `.AppImage` file, when `appimagetool` ran.
    pub image: Option<PathBuf>,
    /// Command that turns the `AppDir` into an `AppImage`.
    pub command: String,
}

/// File name of the `AppImage` for a bundle.
#[must_use]
pub fn file_name(meta: &BundleMeta) -> String {
    let version = meta
        .version
        .as_deref()
        .map(|v| {
            format!(
                "-{}",
                v.replace(|c: char| !c.is_ascii_alphanumeric() && c != '.', "_")
            )
        })
        .unwrap_or_default();
    format!("{}{version}-x86_64.AppImage", meta.id)
}

/// Prepares the `AppDir` and, when `run_tool` is set, runs `appimagetool`.
///
/// # Errors
///
/// Returns an error if files cannot be written or `appimagetool` fails.
pub fn build(
    bundle: &Path,
    out_dir: &Path,
    meta: &BundleMeta,
    run_tool: bool,
) -> io::Result<AppImage> {
    let id = &meta.id;
    let app_dir = out_dir.join(format!("{id}.AppDir"));
    if app_dir.exists() {
        fs::remove_dir_all(&app_dir)?;
    }
    copy_tree(bundle, &app_dir.join("usr/lib").join(id))?;

    let app_run = app_dir.join("AppRun");
    fs::write(
        &app_run,
        format!(
            "#!/bin/sh\nhere=$(dirname -- \"$(readlink -f -- \"$0\")\")\nexec \"$here/usr/lib/{id}/bin/{id}\" \"$@\"\n"
        ),
    )?;
    fs::set_permissions(&app_run, fs::Permissions::from_mode(0o755))?;

    let desktop = desktop_entry(meta, id, id);
    fs::write(app_dir.join(format!("{id}.desktop")), desktop)?;
    let png = icon(bundle, id);
    fs::write(app_dir.join(format!("{id}.png")), &png)?;
    fs::write(app_dir.join(".DirIcon"), &png)?;

    let image = out_dir.join(file_name(meta));
    let command = format!(
        "ARCH=x86_64 appimagetool --no-appstream {} {}",
        app_dir.display(),
        image.display()
    );
    if !run_tool {
        return Ok(AppImage {
            app_dir,
            image: None,
            command,
        });
    }
    let out = Command::new("appimagetool")
        .arg("--no-appstream")
        .arg(&app_dir)
        .arg(&image)
        .env("ARCH", "x86_64")
        .stdin(Stdio::null())
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "appimagetool failed: {}",
            String::from_utf8_lossy(&out.stderr)
                .lines()
                .last()
                .unwrap_or("unknown error")
        )));
    }
    Ok(AppImage {
        app_dir,
        image: Some(image),
        command,
    })
}
