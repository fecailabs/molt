//! Bundle directory layout.
//!
//! ```text
//! <id>/
//!   molt.json                 conversion record
//!   payload/                  program files, written by the strategy
//!   bin/<id>                  launcher
//!   share/icons/<id>.ico      icon extracted from the executable
//!   share/icons/<id>.png      the same icon as PNG, when it can be decoded
//!   install.sh                installs into the user's home directory
//!   uninstall.sh              reverses install.sh
//! ```

use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use molt_strategy::{AppMeta, Launch, PayloadInfo};
use serde::Serialize;

use crate::shell::{desktop_value, heredoc, quote};
use crate::{icon, launcher};

/// Conversion record version.
pub const MANIFEST_SCHEMA: u32 = 1;

/// The original input.
#[derive(Debug, Clone, Serialize)]
pub struct Source {
    /// File name of the executable.
    pub file: String,
    /// SHA-256 of the executable.
    pub sha256: String,
    /// Size in bytes.
    pub size: usize,
}

/// Everything needed to write a bundle around a prepared payload.
#[derive(Debug, Clone, Serialize)]
pub struct BundleSpec<'a> {
    /// Application identity.
    pub app: &'a AppMeta,
    /// Original input.
    pub source: Source,
    /// Strategy that prepared the payload.
    pub strategy: &'a str,
    /// Detected family and variant, e.g. `native/win32`.
    pub classification: String,
    /// How to start the program.
    pub launch: &'a Launch,
    /// What was copied into `payload/`.
    pub payload: &'a PayloadInfo,
    /// Icon as an `.ico` file.
    #[serde(skip)]
    pub icon: Option<Vec<u8>>,
}

#[derive(Serialize)]
struct Manifest<'a> {
    schema: u32,
    molt: &'static str,
    #[serde(flatten)]
    spec: &'a BundleSpec<'a>,
}

/// Paths of a written bundle.
#[derive(Debug, Clone, Serialize)]
pub struct Bundle {
    /// Bundle root.
    pub root: PathBuf,
    /// Launcher script.
    pub launcher: PathBuf,
    /// Installer script.
    pub install: PathBuf,
    /// PNG icon, if one was produced.
    pub icon_png: Option<PathBuf>,
}

/// Path of the payload directory inside a bundle root.
#[must_use]
pub fn payload_dir(root: &Path) -> PathBuf {
    root.join("payload")
}

/// Writes everything except the payload.
///
/// # Errors
///
/// Returns an error if any file cannot be written.
pub fn write(root: &Path, spec: &BundleSpec<'_>) -> std::io::Result<Bundle> {
    let id = &spec.app.id;
    let bin = root.join("bin");
    let icons = root.join("share/icons");
    fs::create_dir_all(&bin)?;
    fs::create_dir_all(&icons)?;

    let launcher_path = bin.join(id);
    write_exec(
        &launcher_path,
        &launcher::render(spec.app, spec.launch, &spec.source.sha256),
    )?;

    let mut icon_png = None;
    if let Some(ico) = &spec.icon {
        fs::write(icons.join(format!("{id}.ico")), ico)?;
        if let Some(png) = icon::best_png(ico) {
            let path = icons.join(format!("{id}.png"));
            fs::write(&path, png)?;
            icon_png = Some(path);
        }
    }

    let install = root.join("install.sh");
    write_exec(&install, &install_script(spec))?;
    write_exec(&root.join("uninstall.sh"), &uninstall_script(id))?;

    let manifest = Manifest {
        schema: MANIFEST_SCHEMA,
        molt: env!("CARGO_PKG_VERSION"),
        spec,
    };
    let mut f = fs::File::create(root.join("molt.json"))?;
    serde_json::to_writer_pretty(&mut f, &manifest)?;
    f.write_all(b"\n")?;

    Ok(Bundle {
        root: root.to_path_buf(),
        launcher: launcher_path,
        install,
        icon_png,
    })
}

fn write_exec(path: &Path, content: &str) -> std::io::Result<()> {
    fs::write(path, content)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
}

/// Renders the desktop entry body (without `Exec` and `Icon`, which
/// `install.sh` fills in with absolute paths).
#[must_use]
pub fn desktop_fields(spec: &BundleSpec<'_>) -> String {
    let app = spec.app;
    let mut d = String::new();
    d.push_str("[Desktop Entry]\nType=Application\n");
    let _ = writeln!(d, "Name={}", desktop_value(&app.name));
    if let Some(c) = &app.comment {
        let _ = writeln!(d, "Comment={}", desktop_value(c));
    }
    let _ = writeln!(d, "Terminal={}", !app.gui);
    d.push_str("Categories=Utility;\nStartupNotify=true\n");
    let _ = writeln!(d, "X-Molt-Source={}", spec.source.sha256);
    d
}

fn install_script(spec: &BundleSpec<'_>) -> String {
    let id = &spec.app.id;
    let qid = quote(id);
    let mut s = String::new();
    s.push_str("#!/bin/sh\n# Installs this bundle for the current user.\n# Usage: install.sh [PREFIX]\nset -eu\n");
    let _ = writeln!(s, "id={qid}");
    s.push_str(
        "src=$(cd -- \"$(dirname -- \"$0\")\" && pwd -P)\n\
         share=\"${XDG_DATA_HOME:-$HOME/.local/share}\"\n\
         prefix=\"${1:-$share/molt/apps}\"\n\
         dest=\"$prefix/$id\"\n\
         bin_dir=\"${MOLT_BIN_DIR:-$HOME/.local/bin}\"\n\
         apps=\"$share/applications\"\n\
         if [ \"$src\" != \"$dest\" ]; then\n  \
         mkdir -p -- \"$prefix\"\n  \
         rm -rf -- \"$dest.tmp\"\n  \
         cp -a -- \"$src\" \"$dest.tmp\"\n  \
         rm -rf -- \"$dest\"\n  \
         mv -- \"$dest.tmp\" \"$dest\"\n\
         fi\n\
         mkdir -p -- \"$bin_dir\" \"$apps\"\n\
         ln -sf -- \"$dest/bin/$id\" \"$bin_dir/$id\"\n\
         desktop=\"$apps/molt-$id.desktop\"\n\
         {\n",
    );
    let _ = writeln!(s, "cat <<EOF\n{}EOF", heredoc(&desktop_fields(spec)));
    s.push_str(
        "printf 'Exec=\"%s\" %%F\\n' \"$dest/bin/$id\"\n\
         if [ -f \"$dest/share/icons/$id.png\" ]; then printf 'Icon=%s\\n' \"$dest/share/icons/$id.png\"; fi\n\
         } > \"$desktop\"\n\
         command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database \"$apps\" >/dev/null 2>&1 || true\n\
         echo \"installed $id to $dest\"\n\
         echo \"run it with: $bin_dir/$id\"\n",
    );
    s
}

fn uninstall_script(id: &str) -> String {
    let mut s = String::new();
    s.push_str("#!/bin/sh\n# Removes what install.sh created. The Wine prefix and other\n# per-user data under $XDG_DATA_HOME/molt/<id> are kept unless --purge is given.\nset -eu\n");
    let _ = writeln!(s, "id={}", quote(id));
    s.push_str(
        "share=\"${XDG_DATA_HOME:-$HOME/.local/share}\"\n\
         dest=\"$share/molt/apps/$id\"\n\
         bin_dir=\"${MOLT_BIN_DIR:-$HOME/.local/bin}\"\n\
         rm -f -- \"$bin_dir/$id\" \"$share/applications/molt-$id.desktop\"\n\
         rm -rf -- \"$dest\"\n\
         if [ \"${1:-}\" = --purge ]; then rm -rf -- \"$share/molt/$id\"; fi\n\
         echo \"removed $id\"\n",
    );
    s
}
