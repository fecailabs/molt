//! Installers and self-extracting archives.
//!
//! The installer is unpacked without running it, the installed program is
//! picked out of the result, and that program is classified and converted
//! by whichever strategy fits it best.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use molt_detect::{Detection, Family, analyze};
use molt_pe::{Image, ResourceId};

use crate::launch::Launch;
use crate::payload::{PayloadInfo, ext_is, portable, safe_relative};
use crate::zip::Archive;
use crate::{
    Candidate, Error, Requirement, Result, Strategy, Subject, Tier, Verdict, plan, registry,
};

/// Unpacks installers, then converts the installed program.
#[derive(Debug, Clone, Copy, Default)]
pub struct Installer;

/// Largest executable inspected when looking for the main program.
const MAX_EXE: u64 = 1 << 30;
/// Deepest folder searched for the main program.
const MAX_DEPTH: usize = 4;

/// Executables that ship with installers but are never the program.
const NOT_THE_PROGRAM: &[&str] = &[
    "unins",
    "uninst",
    "setup",
    "install",
    "update",
    "crashpad",
    "crashreport",
    "crash_report",
    "helper",
    "vc_redist",
    "vcredist",
    "dxsetup",
    "dxwebsetup",
    "dotnet",
    "ndp4",
    "squirrel",
    "elevate",
    "notification_helper",
    "createdump",
    "7z",
    "launcher_updater",
    "bugreport",
];

fn detection<'a>(subject: &'a Subject<'_>) -> Option<&'a Detection> {
    subject
        .analysis
        .detections
        .iter()
        .find(|d| d.family == Family::Installer)
}

/// Tool needed to unpack a variant, or `None` when molt does it itself.
fn tool(variant: &str) -> std::result::Result<Option<&'static str>, String> {
    match variant {
        "inno-setup" => Ok(Some("innoextract")),
        "nsis" | "7z-sfx" | "rar-sfx" => Ok(Some("7z")),
        "squirrel" => Ok(None),
        "wix-burn" => Err("WiX bootstrapper bundles can only be unpacked with WiX's own tools; extract the MSI first".into()),
        "installshield" => Err("InstallShield uses several proprietary formats; install it once and pass the installed folder".into()),
        other => Err(format!("{other} installers are not handled")),
    }
}

impl Strategy for Installer {
    fn id(&self) -> &'static str {
        "installer"
    }

    fn evaluate(&self, subject: &Subject<'_>) -> Option<Verdict> {
        let d = detection(subject)?;
        let tool = match tool(d.variant) {
            Ok(t) => t,
            Err(reason) => return Some(Verdict::Rejected(reason)),
        };
        let requires = tool
            .map(|t| {
                vec![Requirement::convert(
                    t,
                    format!("unpacks the {} installer", d.variant),
                    subject.env,
                )]
            })
            .unwrap_or_default();
        Some(Verdict::Candidate(Candidate {
            strategy: self.id(),
            tier: Tier::Runtime,
            summary: format!(
                "unpack the {} installer without running it, then convert the installed program",
                d.variant
            ),
            requires,
            notes: vec!["the unpacked program is classified again during convert".into()],
        }))
    }

    fn prepare(&self, subject: &Subject<'_>, dest: &Path) -> Result<(Launch, PayloadInfo)> {
        let d = detection(subject).ok_or_else(|| Error::Unsupported("not an installer".into()))?;
        let work = dest.with_extension("unpack");
        if work.exists() {
            fs::remove_dir_all(&work)?;
        }
        fs::create_dir_all(&work)?;
        let result = unpack_and_convert(subject, d.variant, &work, dest);
        let _ = fs::remove_dir_all(&work);
        result
    }
}

/// Unpacks an installer into `work` without running it. Returns the folder
/// that holds the installed files and the main program inside it.
///
/// # Errors
///
/// Returns an error if the input is not a supported installer, the unpack
/// tool fails, or no program executable is found.
pub fn unpack_installed(subject: &Subject<'_>, work: &Path) -> Result<(PathBuf, PathBuf)> {
    let d = detection(subject).ok_or_else(|| Error::Unsupported("not an installer".into()))?;
    tool(d.variant).map_err(Error::Unsupported)?;
    let root = unpack(subject, d.variant, work)?;
    let product = subject
        .image
        .version_info()
        .ok()
        .flatten()
        .and_then(|v| v.get("ProductName").map(str::to_owned));
    let main = main_program(&root, product.as_deref())?;
    Ok((root, main))
}

fn unpack_and_convert(
    subject: &Subject<'_>,
    variant: &str,
    work: &Path,
    dest: &Path,
) -> Result<(Launch, PayloadInfo)> {
    let _ = variant;
    let (root, main) = unpack_installed(subject, work)?;
    let data = fs::read(&main)?;
    let image =
        Image::parse(&data).map_err(|e| Error::Malformed(format!("{}: {e}", main.display())))?;
    let analysis = analyze(&image);
    if analysis.is(Family::Installer) {
        return Err(Error::Unsupported(format!(
            "{} is another installer; unpack it separately",
            main.display()
        )));
    }
    let app_dir = main
        .parent()
        .map_or_else(|| root.clone(), Path::to_path_buf);
    let inner = Subject {
        path: &main,
        image: &image,
        analysis: &analysis,
        env: subject.env,
        app_dir: Some(&app_dir),
    };
    let p = plan(&inner);
    let chosen = p
        .candidates
        .iter()
        .find(|c| c.strategy != "installer" && c.can_convert())
        .ok_or_else(|| Error::Unsupported(format!("no strategy can convert {}", main.display())))?;
    let strategy = registry()
        .into_iter()
        .find(|s| s.id() == chosen.strategy)
        .ok_or_else(|| Error::Unsupported(format!("unknown strategy {}", chosen.strategy)))?;
    let (launch, mut info) = strategy.prepare(&inner, dest)?;
    let rel = main.strip_prefix(&root).map(portable).unwrap_or_default();
    info.reason = format!(
        "unpacked the {variant} installer; converted {rel} with `{}`: {}",
        chosen.strategy, info.reason
    );
    info.nested = Some(chosen.strategy.to_owned());
    info.icon = image.icon().ok().flatten();
    Ok((launch, info))
}

/// Unpacks into `work` and returns the folder that holds the installed files.
fn unpack(subject: &Subject<'_>, variant: &str, work: &Path) -> Result<PathBuf> {
    match variant {
        "inno-setup" => {
            run(
                "innoextract",
                Command::new("innoextract")
                    .args(["--silent", "--extract", "--exclude-temp", "--output-dir"])
                    .arg(work)
                    .arg(subject.path),
            )?;
            let app = work.join("app");
            Ok(if app.is_dir() {
                app
            } else {
                work.to_path_buf()
            })
        }
        "nsis" | "7z-sfx" | "rar-sfx" => {
            seven_zip(subject.path, work)?;
            // electron-builder installers keep the whole application in a
            // nested archive next to the NSIS plugins.
            let plugins = work.join("$PLUGINSDIR");
            if let Some(package) = ELECTRON_BUILDER_PACKAGES
                .iter()
                .map(|name| plugins.join(name))
                .find(|p| p.is_file())
            {
                let app = work.join(".app");
                seven_zip(&package, &app)?;
                let _ = fs::remove_dir_all(&plugins);
                return Ok(app);
            }
            for junk in ["$PLUGINSDIR", "$TEMP"] {
                let _ = fs::remove_dir_all(work.join(junk));
            }
            let instdir = work.join("$INSTDIR");
            Ok(if instdir.is_dir() {
                instdir
            } else {
                work.to_path_buf()
            })
        }
        "squirrel" => {
            squirrel(subject.image, work)?;
            Ok(work.to_path_buf())
        }
        other => Err(Error::Unsupported(format!(
            "{other} installers are not handled"
        ))),
    }
}

/// Packages inside electron-builder NSIS installers, preferred first.
const ELECTRON_BUILDER_PACKAGES: &[&str] = &["app-64.7z", "app-arm64.7z", "app-32.7z", "app.7z"];

/// Extracts `archive` into `dest` with 7-Zip.
fn seven_zip(archive: &Path, dest: &Path) -> Result<()> {
    let mut out = std::ffi::OsString::from("-o");
    out.push(dest);
    run(
        "7z",
        Command::new("7z")
            .args(["x", "-y", "-bd"])
            .arg(out)
            .arg("--")
            .arg(archive),
    )
}

fn run(tool: &'static str, cmd: &mut Command) -> Result<()> {
    let out = cmd.stdin(Stdio::null()).output().map_err(|e| Error::Tool {
        tool,
        message: e.to_string(),
    })?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let msg = stderr
        .lines()
        .chain(stdout.lines())
        .rfind(|l| !l.trim().is_empty())
        .unwrap_or("exited with an error")
        .to_owned();
    Err(Error::Tool { tool, message: msg })
}

/// Squirrel `Setup.exe`: a resource holds a ZIP with `*-full.nupkg`, whose
/// `lib/<framework>/` folder is the application.
fn squirrel(image: &Image<'_>, work: &Path) -> Result<()> {
    let resources = image
        .resources()
        .map_err(|e| Error::Malformed(e.to_string()))?;
    for r in &resources {
        if matches!(r.kind, ResourceId::Id(3 | 14 | 16 | 24)) {
            continue;
        }
        let Ok(data) = image.resource_data(r) else {
            continue;
        };
        if !data.starts_with(b"PK\x03\x04") {
            continue;
        }
        let Ok(outer) = Archive::open(data) else {
            continue;
        };
        let Some(nupkg) = outer
            .entries()
            .iter()
            .find(|e| e.name.ends_with("-full.nupkg"))
        else {
            continue;
        };
        let bytes = outer.read(nupkg)?;
        let package = Archive::open(&bytes)?;
        let mut written = 0_usize;
        for e in package.entries() {
            let Some(rest) = e.name.strip_prefix("lib/") else {
                continue;
            };
            let Some((_, inner)) = rest.split_once('/') else {
                continue;
            };
            if inner.is_empty() || e.is_dir() || e.is_symlink() {
                continue;
            }
            let rel = safe_relative(inner)
                .ok_or_else(|| Error::Malformed(format!("unsafe path {:?}", e.name)))?;
            let target = work.join(rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(target, package.read(e)?)?;
            written = written.saturating_add(1);
        }
        if written > 0 {
            return Ok(());
        }
    }
    Err(Error::Unsupported(
        "no Squirrel package found in the setup resources".into(),
    ))
}

/// Picks the installed program's main executable.
fn main_program(root: &Path, product: Option<&str>) -> Result<PathBuf> {
    let product = product.map(|p| crate::slug(p).unwrap_or_default());
    let mut best: Option<(i64, PathBuf)> = None;
    let mut stack = vec![(root.to_path_buf(), 0_usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.filter_map(std::result::Result::ok) {
            let Ok(kind) = e.file_type() else { continue };
            let path = e.path();
            if kind.is_dir() && depth < MAX_DEPTH {
                stack.push((path, depth.saturating_add(1)));
                continue;
            }
            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
            if !kind.is_file() || !ext_is(&name, "exe") {
                continue;
            }
            if NOT_THE_PROGRAM
                .iter()
                .any(|n| name.starts_with(n) || name.contains(&format!("_{n}")))
            {
                continue;
            }
            if let Some(score) = score(&path, depth, product.as_deref()) {
                if best.as_ref().is_none_or(|(s, _)| score > *s) {
                    best = Some((score, path));
                }
            }
        }
    }
    best.map(|(_, p)| p)
        .ok_or_else(|| Error::Unsupported("the installer contains no program executable".into()))
}

fn score(path: &Path, depth: usize, product: Option<&str>) -> Option<i64> {
    let len = fs::metadata(path).ok()?.len();
    if len > MAX_EXE {
        return None;
    }
    let data = fs::read(path).ok()?;
    let image = Image::parse(&data).ok()?;
    if image
        .coff()
        .characteristics
        .has(molt_pe::FileCharacteristics::DLL)
    {
        return None;
    }
    let mut score: i64 = 0;
    if image.optional().subsystem == molt_pe::Subsystem::WindowsGui {
        score = score.saturating_add(20);
    }
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let own = image
        .version_info()
        .ok()
        .flatten()
        .and_then(|v| v.get("ProductName").map(str::to_owned));
    if let Some(product) = product.filter(|p| !p.is_empty()) {
        if own.as_deref().and_then(crate::slug).as_deref() == Some(product) {
            score = score.saturating_add(30);
        }
        if crate::slug(&stem).as_deref() == Some(product) {
            score = score.saturating_add(20);
        }
    }
    // Larger programs and shallower folders win ties.
    score = score.saturating_add(i64::try_from(len / (1 << 20)).unwrap_or(0).min(15));
    score = score.saturating_sub(i64::try_from(depth).unwrap_or(0).saturating_mul(5));
    Some(score)
}

#[cfg(test)]
mod tests {
    use super::tool;

    #[test]
    fn tools_per_variant() {
        assert_eq!(tool("inno-setup"), Ok(Some("innoextract")));
        assert_eq!(tool("nsis"), Ok(Some("7z")));
        assert_eq!(tool("squirrel"), Ok(None));
        assert!(tool("wix-burn").is_err());
    }
}
