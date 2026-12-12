//! Flatpak packaging.
//!
//! Writes a `flatpak-builder` manifest (JSON, which `flatpak-builder` reads
//! like YAML) next to a copy of the bundle. The manifest picks a base app
//! or SDK extension that provides the runner, so the sandbox carries its
//! own Wine, JVM or .NET runtime.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Serialize;
use serde_json::{Value, json};

use crate::meta::{BundleMeta, copy_tree, desktop_entry, icon, png_size};

/// Freedesktop runtime branch the manifest targets.
pub const RUNTIME_VERSION: &str = "24.08";

/// Result of [`build`].
#[derive(Debug, Clone, Serialize)]
pub struct Flatpak {
    /// Folder with the manifest and its sources.
    pub dir: PathBuf,
    /// The manifest.
    pub manifest: PathBuf,
    /// Flatpak application id.
    pub app_id: String,
    /// Single-file bundle, when it was built.
    pub bundle: Option<PathBuf>,
    /// Commands that build and export the application.
    pub commands: Vec<String>,
    /// Things the manifest cannot provide by itself.
    pub notes: Vec<String>,
}

/// Flatpak application id for a molt id: `local.molt.<id>` with `-`
/// replaced by `_` (only the last component may contain dashes, and
/// underscores are safe everywhere).
#[must_use]
pub fn app_id(id: &str) -> String {
    let mut ident: String = id.replace('-', "_");
    if ident.starts_with(|c: char| c.is_ascii_digit()) {
        ident.insert_str(0, "app_");
    }
    format!("local.molt.{ident}")
}

struct Runtime {
    base: Option<(&'static str, String)>,
    extensions: Vec<String>,
    install: Vec<String>,
    env: Vec<String>,
    notes: Vec<String>,
}

fn runtime(meta: &BundleMeta) -> Runtime {
    let mut r = Runtime {
        base: None,
        extensions: Vec::new(),
        install: Vec::new(),
        env: Vec::new(),
        notes: Vec::new(),
    };
    let d = &meta.runner_details;
    match meta.runner.as_str() {
        "wine" => {
            r.base = Some(("org.winehq.Wine", format!("stable-{RUNTIME_VERSION}")));
            r.env.push("--allow=multiarch".into());
            if d.get("proton").and_then(Value::as_bool) == Some(true) {
                r.notes.push("Proton (umu-run) is not available in the sandbox; convert on a machine without umu-run to get a plain Wine bundle for Flatpak".into());
            }
        }
        "java" => {
            r.extensions
                .push("org.freedesktop.Sdk.Extension.openjdk21".into());
            r.install.push("/usr/lib/sdk/openjdk21/install.sh".into());
            r.env
                .push("--env=PATH=/app/jre/bin:/app/bin:/usr/bin".into());
        }
        "dotnet" => {
            let major = d.get("runtime").and_then(Value::as_str).unwrap_or("8");
            let major = if major.chars().all(|c| c.is_ascii_digit()) {
                major
            } else {
                "8"
            };
            r.extensions
                .push(format!("org.freedesktop.Sdk.Extension.dotnet{major}"));
            r.install
                .push(format!("/usr/lib/sdk/dotnet{major}/bin/install.sh"));
            r.env
                .push("--env=PATH=/app/lib/dotnet:/app/bin:/usr/bin".into());
            r.env.push("--env=DOTNET_ROOT=/app/lib/dotnet".into());
        }
        "mono" => {
            r.extensions
                .push("org.freedesktop.Sdk.Extension.mono6".into());
            r.install.push("/usr/lib/sdk/mono6/install.sh".into());
        }
        "electron" => {
            r.base = Some(("org.electronjs.Electron2.BaseApp", RUNTIME_VERSION.into()));
            r.notes.push("add a module that installs the Electron binary into /app (the base app only provides zypak)".into());
        }
        "python" => {
            if let Some(v) = d.get("version").and_then(Value::as_str) {
                r.notes.push(format!(
                    "the Freedesktop {RUNTIME_VERSION} runtime ships its own Python; the bytecode needs Python {v}, so add a matching Python module if they differ"
                ));
            }
        }
        "engine" => {
            let binary = d
                .get("binary")
                .and_then(Value::as_str)
                .unwrap_or("the engine");
            r.notes
                .push(format!("add a module that installs {binary} into /app/bin"));
        }
        _ => {}
    }
    r
}

/// Writes the manifest and, when `build_it` is set, runs `flatpak-builder`.
///
/// # Errors
///
/// Returns an error if files cannot be written or the build fails.
pub fn build(
    bundle: &Path,
    out_dir: &Path,
    meta: &BundleMeta,
    build_it: bool,
) -> io::Result<Flatpak> {
    let id = &meta.id;
    let app_id = app_id(id);
    let dir = out_dir.join(format!("{app_id}.flatpak"));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    copy_tree(bundle, &dir.join("bundle"))?;

    let png = icon(bundle, id);
    let (w, h) = png_size(&png).unwrap_or((64, 64));
    fs::write(dir.join(format!("{app_id}.png")), &png)?;
    let desktop = desktop_entry(meta, id, &app_id);
    fs::write(dir.join(format!("{app_id}.desktop")), desktop)?;

    let rt = runtime(meta);
    let mut commands: Vec<String> = rt.install.clone();
    commands.extend([
        format!("mkdir -p /app/lib/{id} /app/bin"),
        format!("cp -a bundle/. /app/lib/{id}/"),
        format!("ln -s /app/lib/{id}/bin/{id} /app/bin/{id}"),
        format!("install -Dm644 {app_id}.desktop /app/share/applications/{app_id}.desktop"),
        format!("install -Dm644 {app_id}.png /app/share/icons/hicolor/{w}x{h}/apps/{app_id}.png"),
    ]);
    let mut finish = vec![
        "--share=ipc",
        "--socket=x11",
        "--socket=wayland",
        "--socket=pulseaudio",
        "--device=dri",
        "--share=network",
        "--filesystem=xdg-documents",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    finish.extend(rt.env.iter().cloned());

    let mut manifest = json!({
        "id": app_id,
        "runtime": "org.freedesktop.Platform",
        "runtime-version": RUNTIME_VERSION,
        "sdk": "org.freedesktop.Sdk",
        "command": id,
        "finish-args": finish,
        "modules": [{
            "name": id,
            "buildsystem": "simple",
            "build-commands": commands,
            "sources": [
                { "type": "dir", "path": "bundle", "dest": "bundle" },
                { "type": "file", "path": format!("{app_id}.desktop") },
                { "type": "file", "path": format!("{app_id}.png") },
            ],
        }],
    });
    if let (Some(obj), Some((base, version))) = (manifest.as_object_mut(), &rt.base) {
        obj.insert("base".into(), json!(base));
        obj.insert("base-version".into(), json!(version));
    }
    if let (Some(obj), false) = (manifest.as_object_mut(), rt.extensions.is_empty()) {
        obj.insert("sdk-extensions".into(), json!(rt.extensions));
    }
    let manifest_path = dir.join(format!("{app_id}.json"));
    let text = serde_json::to_string_pretty(&manifest).map_err(io::Error::other)?;
    fs::write(&manifest_path, format!("{text}\n"))?;

    let bundle_file = out_dir.join(format!("{id}.flatpak"));
    let commands = vec![
        format!(
            "flatpak-builder --force-clean --install-deps-from=flathub --repo={0}/repo {0}/build {1}",
            dir.display(),
            manifest_path.display()
        ),
        format!(
            "flatpak build-bundle {}/repo {} {app_id}",
            dir.display(),
            bundle_file.display()
        ),
    ];
    let mut result = Flatpak {
        dir: dir.clone(),
        manifest: manifest_path.clone(),
        app_id: app_id.clone(),
        bundle: None,
        commands,
        notes: rt.notes,
    };
    if build_it {
        run(Command::new("flatpak-builder")
            .args(["--force-clean", "--install-deps-from=flathub"])
            .arg(format!("--repo={}", dir.join("repo").display()))
            .arg(dir.join("build"))
            .arg(&manifest_path))?;
        run(Command::new("flatpak")
            .arg("build-bundle")
            .arg(dir.join("repo"))
            .arg(&bundle_file)
            .arg(&app_id))?;
        result.bundle = Some(bundle_file);
    }
    Ok(result)
}

fn run(cmd: &mut Command) -> io::Result<()> {
    let out = cmd.stdin(Stdio::null()).output()?;
    if out.status.success() {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "{} failed: {}",
        cmd.get_program().to_string_lossy(),
        String::from_utf8_lossy(&out.stderr)
            .lines()
            .last()
            .unwrap_or("unknown error")
    )))
}

#[cfg(test)]
mod tests {
    use super::app_id;

    #[test]
    fn app_ids_are_valid() {
        assert_eq!(app_id("acme-editor"), "local.molt.acme_editor");
        assert_eq!(app_id("7zip"), "local.molt.app_7zip");
    }
}
