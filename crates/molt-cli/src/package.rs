//! `molt package`.

use std::fs;
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result};
use clap::ValueEnum;
use molt_pack::{BundleMeta, appimage, flatpak, tarball};
use serde::Serialize;

use crate::report;

/// Distribution format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Format {
    /// Reproducible `.tar.gz` of the bundle.
    Tar,
    /// `AppDir`, and an `.AppImage` when `appimagetool` is installed.
    Appimage,
    /// `flatpak-builder` manifest, built with `--build`.
    Flatpak,
}

#[derive(Serialize)]
struct Subject<'a> {
    bundle: &'a str,
}

#[derive(Serialize)]
#[serde(tag = "format", rename_all = "kebab-case")]
enum Output {
    Tar { file: String, size: u64 },
    Appimage(appimage::AppImage),
    Flatpak(flatpak::Flatpak),
}

fn on_path(tool: &str) -> bool {
    molt_strategy::Environment::probe().has(tool)
}

pub(crate) fn run(
    bundle: &Path,
    format: Format,
    output: Option<&Path>,
    build: bool,
    json: bool,
    out: &mut impl Write,
) -> Result<()> {
    let meta = BundleMeta::read(bundle)?;
    let out_dir = output
        .map(Path::to_path_buf)
        .or_else(|| bundle.parent().map(Path::to_path_buf))
        .unwrap_or_default();
    fs::create_dir_all(&out_dir).with_context(|| format!("cannot create {}", out_dir.display()))?;

    let result = match format {
        Format::Tar => {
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
            let file = out_dir.join(format!("{}{version}-linux.tar.gz", meta.id));
            let size = tarball::write(bundle, &meta.id, &file)?;
            Output::Tar {
                file: file.display().to_string(),
                size,
            }
        }
        Format::Appimage => {
            let tool = build || on_path("appimagetool");
            Output::Appimage(appimage::build(bundle, &out_dir, &meta, tool)?)
        }
        Format::Flatpak => Output::Flatpak(flatpak::build(bundle, &out_dir, &meta, build)?),
    };

    if json {
        let bundle = bundle.display().to_string();
        return report::json(out, "package", &Subject { bundle: &bundle }, &result);
    }
    match &result {
        Output::Tar { file, size } => writeln!(out, "tarball     {file} ({size} bytes)")?,
        Output::Appimage(a) => {
            writeln!(out, "appdir      {}", a.app_dir.display())?;
            match &a.image {
                Some(image) => writeln!(out, "appimage    {}", image.display())?,
                None => writeln!(out, "next        {}", a.command)?,
            }
        }
        Output::Flatpak(f) => {
            writeln!(out, "manifest    {}", f.manifest.display())?;
            writeln!(out, "app id      {}", f.app_id)?;
            match &f.bundle {
                Some(b) => writeln!(out, "flatpak     {}", b.display())?,
                None => {
                    for c in &f.commands {
                        writeln!(out, "next        {c}")?;
                    }
                }
            }
            for n in &f.notes {
                writeln!(out, "note        {n}")?;
            }
        }
    }
    Ok(())
}
