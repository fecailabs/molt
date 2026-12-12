//! .NET: Mono for .NET Framework assemblies, the `dotnet` host for .NET
//! (Core) apphosts and single-file bundles.

pub mod bundle;
pub mod config;

use std::fs;
use std::path::{Path, PathBuf};

use molt_detect::{Detection, Family};
use molt_pe::Image;

use crate::launch::{Launch, Runner};
use crate::payload::{self, PayloadInfo, safe_relative};
use crate::{Candidate, Error, Requirement, Result, Strategy, Subject, Tier, Verdict};

use bundle::FileKind;
use config::RuntimeConfig;

/// Native files shipped with every .NET runtime pack.
const RUNTIME_NATIVES: &[&str] = &[
    "coreclr.dll",
    "clrjit.dll",
    "clrgc.dll",
    "hostfxr.dll",
    "hostpolicy.dll",
    "mscordaccore.dll",
    "mscordbi.dll",
    "mscorrc.dll",
    "clrcompression.dll",
    "system.io.compression.native.dll",
    "microsoft.diasymreader.native.amd64.dll",
    "microsoft.diasymreader.native.x86.dll",
    "msquic.dll",
    "createdump.exe",
];

/// Largest DLL inspected when looking for native dependencies.
const MAX_INSPECT: u64 = 256 << 20;

/// Runs .NET programs on Mono or the `dotnet` host.
#[derive(Debug, Clone, Copy, Default)]
pub struct DotNet;

fn detection<'a>(subject: &'a Subject<'_>) -> Option<&'a Detection> {
    subject
        .analysis
        .detections
        .iter()
        .find(|d| d.family == Family::DotNet)
}

fn app_dir(subject: &Subject<'_>) -> PathBuf {
    subject.app_dir.map_or_else(
        || {
            subject
                .path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf()
        },
        Path::to_path_buf,
    )
}

fn stem(path: &Path) -> String {
    path.file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The runtime configuration of an apphost or single-file bundle, with the
/// deps.json text when there is one.
struct CoreApp {
    /// Main assembly file name, e.g. `App.dll`.
    main: String,
    config: RuntimeConfig,
    config_text: String,
    deps: Option<String>,
}

fn core_app_from_dir(dir: &Path, exe_stem: &str) -> Result<CoreApp> {
    let config_path = dir.join(format!("{exe_stem}.runtimeconfig.json"));
    let config_text = fs::read_to_string(&config_path).map_err(|_| {
        Error::Unsupported(format!(
            "{exe_stem}.runtimeconfig.json is not next to the apphost; pass --app-dir with the published folder"
        ))
    })?;
    let deps = fs::read_to_string(dir.join(format!("{exe_stem}.deps.json"))).ok();
    Ok(CoreApp {
        main: format!("{exe_stem}.dll"),
        config: RuntimeConfig::parse(&config_text)?,
        config_text,
        deps,
    })
}

fn bundle_offset(d: &Detection) -> Option<u64> {
    d.details.get("bundle_header_offset")?.parse().ok()
}

fn read_entry(data: &[u8], e: &bundle::Entry) -> Result<String> {
    let start = usize::try_from(e.offset).map_err(|_| Error::Malformed("offset".into()))?;
    let stored = if e.compressed_size == 0 {
        e.size
    } else {
        e.compressed_size
    };
    let len = usize::try_from(stored).map_err(|_| Error::Malformed("size".into()))?;
    let raw = data
        .get(start..start.saturating_add(len))
        .ok_or_else(|| Error::Malformed("bundle entry outside the file".into()))?;
    let bytes = if e.compressed_size == 0 {
        raw.to_vec()
    } else {
        let size = usize::try_from(e.size).map_err(|_| Error::Malformed("size".into()))?;
        miniz_oxide::inflate::decompress_to_vec_with_limit(raw, size)
            .map_err(|_| Error::Malformed(format!("cannot decompress {}", e.path)))?
    };
    String::from_utf8(bytes).map_err(|_| Error::Malformed(format!("{} is not UTF-8", e.path)))
}

fn core_app_from_bundle(image: &Image<'_>, offset: u64) -> Result<(CoreApp, bundle::Manifest)> {
    let data = image.data();
    let manifest = bundle::parse(data, offset)?;
    let config_entry = manifest
        .files
        .iter()
        .find(|e| e.kind == FileKind::RuntimeConfigJson)
        .ok_or_else(|| Error::Unsupported("bundle has no runtimeconfig.json".into()))?;
    let config_text = read_entry(data, config_entry)?;
    let deps = manifest
        .files
        .iter()
        .find(|e| e.kind == FileKind::DepsJson)
        .map(|e| read_entry(data, e))
        .transpose()?;
    let main = config_entry
        .path
        .rsplit(['/', '\\'])
        .next()
        .and_then(|n| n.strip_suffix(".runtimeconfig.json"))
        .map(|s| format!("{s}.dll"))
        .ok_or_else(|| Error::Malformed("unexpected runtimeconfig.json name".into()))?;
    let app = CoreApp {
        main,
        config: RuntimeConfig::parse(&config_text)?,
        config_text,
        deps,
    };
    Ok((app, manifest))
}

/// Locates the runtime configuration for a .NET (Core) program, if any.
/// Used by the Wine strategy to pick the matching Windows runtime.
#[must_use]
pub fn runtime_config(subject: &Subject<'_>) -> Option<RuntimeConfig> {
    let d = detection(subject)?;
    match d.variant {
        "single-file" => core_app_from_bundle(subject.image, bundle_offset(d)?)
            .ok()
            .map(|(a, _)| a.config),
        "apphost" => core_app_from_dir(&app_dir(subject), &stem(subject.path))
            .ok()
            .map(|a| a.config),
        _ => None,
    }
}

/// Case-insensitive file extension check.
fn ext_is(name: &str, ext: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(ext))
}

/// DLLs in `dir` (top level) that are native Windows code rather than
/// managed assemblies or .NET runtime files.
fn native_windows_dlls(dir: &Path, exclude: &[String]) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<String> = entries
        .filter_map(std::result::Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let lower = name.to_ascii_lowercase();
            if !ext_is(&lower, "dll")
                || RUNTIME_NATIVES.contains(&lower.as_str())
                || exclude.iter().any(|x| x.eq_ignore_ascii_case(&name))
                || e.metadata().map_or(true, |m| m.len() > MAX_INSPECT)
            {
                return None;
            }
            let data = fs::read(e.path()).ok()?;
            let image = Image::parse(&data).ok()?;
            image.clr().ok()?.is_none().then_some(name)
        })
        .collect();
    out.sort();
    out
}

fn judge_core(app: &CoreApp, native: &[String]) -> std::result::Result<Vec<String>, String> {
    let c = &app.config;
    if c.needs_windows_desktop() {
        return Err(
            "uses Microsoft.WindowsDesktop.App (WinForms/WPF), which .NET only ships for Windows"
                .into(),
        );
    }
    if c.self_contained && app.deps.is_none() {
        return Err("self-contained app without a deps.json cannot be rewritten safely".into());
    }
    let mut natives: Vec<String> = app
        .deps
        .as_deref()
        .map(config::native_dependencies)
        .unwrap_or_default();
    natives.extend(native.iter().cloned());
    natives.retain(|n| {
        let lower = n.rsplit('/').next().unwrap_or(n).to_ascii_lowercase();
        // Only Windows binaries are a problem; portable apps also carry
        // Linux builds under runtimes/linux-*/.
        ext_is(&lower, "dll") && !RUNTIME_NATIVES.contains(&lower.as_str()) && !n.contains("linux")
    });
    natives.sort();
    natives.dedup();
    if !natives.is_empty() {
        return Err(format!(
            "depends on native Windows libraries: {}",
            natives.join(", ")
        ));
    }
    let mut notes = Vec::new();
    if let Some(tfm) = &c.tfm {
        notes.push(format!("targets {tfm}"));
    }
    if c.self_contained {
        notes.push(
            "self-contained app is rewritten to use the shared .NET runtime installed on Linux"
                .into(),
        );
    }
    Ok(notes)
}

impl DotNet {
    fn evaluate_core(subject: &Subject<'_>, app: &CoreApp, native: &[String]) -> Verdict {
        match judge_core(app, native) {
            Err(reason) => Verdict::Rejected(reason),
            Ok(notes) => {
                let major = app.config.runtime_major().unwrap_or_else(|| "?".into());
                Verdict::Candidate(Candidate {
                    strategy: "dotnet",
                    tier: Tier::Runtime,
                    summary: format!("run {} on the Linux .NET {major} runtime", app.main),
                    requires: vec![Requirement::run(
                        "dotnet",
                        format!("runs the app on .NET {major}"),
                        subject.env,
                    )],
                    notes,
                })
            }
        }
    }

    fn evaluate_assembly(subject: &Subject<'_>, d: &Detection) -> Verdict {
        let get = |k: &str| d.details.get(k).map_or("", String::as_str);
        if get("mixed_mode") == "true" {
            return Verdict::Rejected("mixed-mode assembly contains native Windows code".into());
        }
        if get("target") == "core" {
            return match core_app_from_dir(&app_dir(subject), &stem(subject.path)) {
                Ok(app) => {
                    let native = native_windows_dlls(&app_dir(subject), &[]);
                    Self::evaluate_core(subject, &app, &native)
                }
                Err(e) => Verdict::Rejected(e.to_string()),
            };
        }
        if get("ui") == "wpf" {
            return Verdict::Rejected("WPF is not implemented by Mono".into());
        }
        let native = native_windows_dlls(&app_dir(subject), &[]);
        if !native.is_empty() && sibling_assemblies(subject) {
            return Verdict::Rejected(format!(
                "ships native Windows libraries: {}",
                native.join(", ")
            ));
        }
        let mut notes = vec![format!("metadata {}", get("metadata_version"))];
        if get("ui") == "winforms" {
            notes.push("Windows Forms on Mono needs libgdiplus".into());
        }
        if get("requires_32bit") == "true" {
            notes.push("assembly is marked 32-bit only; Mono runs it as 64-bit".into());
        }
        Verdict::Candidate(Candidate {
            strategy: "dotnet",
            tier: Tier::Runtime,
            summary: "run the .NET Framework assembly on Mono".into(),
            requires: vec![Requirement::run("mono", "runs the assembly", subject.env)],
            notes,
        })
    }
}

/// Whether the executable sits next to other assemblies or config files.
fn sibling_assemblies(subject: &Subject<'_>) -> bool {
    let dir = app_dir(subject);
    let own = subject
        .path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase());
    fs::read_dir(dir).is_ok_and(|entries| {
        entries.filter_map(std::result::Result::ok).any(|e| {
            let n = e.file_name().to_string_lossy().to_ascii_lowercase();
            Some(&n) != own.as_ref()
                && (ext_is(&n, "dll") || ext_is(&n, "config") || ext_is(&n, "exe"))
        })
    })
}

impl Strategy for DotNet {
    fn id(&self) -> &'static str {
        "dotnet"
    }

    fn evaluate(&self, subject: &Subject<'_>) -> Option<Verdict> {
        let d = detection(subject)?;
        Some(match d.variant {
            "assembly" => Self::evaluate_assembly(subject, d),
            "apphost" => match core_app_from_dir(&app_dir(subject), &stem(subject.path)) {
                Ok(app) => {
                    let native = native_windows_dlls(&app_dir(subject), &[]);
                    Self::evaluate_core(subject, &app, &native)
                }
                Err(e) => Verdict::Rejected(e.to_string()),
            },
            "single-file" => match bundle_offset(d)
                .ok_or_else(|| Error::Malformed("missing bundle offset".into()))
                .and_then(|o| core_app_from_bundle(subject.image, o))
            {
                Ok((app, manifest)) => {
                    let native: Vec<String> = manifest
                        .files
                        .iter()
                        .filter(|e| e.kind == FileKind::NativeBinary)
                        .map(|e| e.path.clone())
                        .collect();
                    Self::evaluate_core(subject, &app, &native)
                }
                Err(e) => Verdict::Rejected(e.to_string()),
            },
            _ => return None,
        })
    }

    fn prepare(&self, subject: &Subject<'_>, dest: &Path) -> Result<(Launch, PayloadInfo)> {
        let d =
            detection(subject).ok_or_else(|| Error::Unsupported("not a .NET program".into()))?;
        match d.variant {
            "assembly" if d.details.get("target").map(String::as_str) != Some("core") => {
                let dir = app_dir(subject);
                let s = Subject {
                    app_dir: (subject.app_dir.is_some() || sibling_assemblies(subject))
                        .then_some(dir.as_path()),
                    ..*subject
                };
                let info = payload::copy(&s, dest)?;
                let (workdir, program) = payload::split_exe(&info.exe);
                Ok((launch(Runner::Mono, workdir, program), info))
            }
            "single-file" => {
                let offset = bundle_offset(d)
                    .ok_or_else(|| Error::Malformed("missing bundle offset".into()))?;
                let (app, manifest) = core_app_from_bundle(subject.image, offset)?;
                let mut info = if subject.app_dir.is_some() {
                    payload::copy(subject, dest)?
                } else {
                    fs::create_dir_all(dest)?;
                    PayloadInfo {
                        whole_directory: false,
                        reason: String::new(),
                        exe: String::new(),
                        files: 0,
                        skipped_links: Vec::new(),
                    }
                };
                let n = bundle::extract(subject.image.data(), &manifest, dest)?;
                info.files = info.files.saturating_add(n);
                info.reason = format!("extracted {n} files from the single-file bundle");
                finish_core(&app, dest, info)
            }
            _ => {
                // An apphost is useless without its published folder.
                let dir = app_dir(subject);
                let s = Subject {
                    app_dir: Some(dir.as_path()),
                    ..*subject
                };
                let app = core_app_from_dir(&dir, &stem(subject.path))?;
                let info = payload::copy(&s, dest)?;
                finish_core(&app, dest, info)
            }
        }
    }
}

/// Rewrites a self-contained app if needed and points the launcher at the
/// main assembly.
fn finish_core(app: &CoreApp, dest: &Path, mut info: PayloadInfo) -> Result<(Launch, PayloadInfo)> {
    let stem = app.main.trim_end_matches(".dll");
    if app.config.self_contained {
        let deps = app
            .deps
            .as_deref()
            .ok_or_else(|| Error::Unsupported("self-contained app without deps.json".into()))?;
        let rewritten = config::make_framework_dependent(&app.config_text, deps)?;
        fs::write(
            dest.join(format!("{stem}.runtimeconfig.json")),
            rewritten.config,
        )?;
        fs::write(dest.join(format!("{stem}.deps.json")), rewritten.deps)?;
        for file in &rewritten.removed {
            if let Some(rel) = safe_relative(file) {
                let _ = fs::remove_file(dest.join(rel));
            }
        }
        info.reason = format!(
            "{}; removed {} Windows runtime files",
            info.reason,
            rewritten.removed.len()
        );
    }
    if !dest.join(&app.main).is_file() {
        return Err(Error::Unsupported(format!(
            "main assembly {} is missing from the payload",
            app.main
        )));
    }
    info.exe.clone_from(&app.main);
    let runner = Runner::Dotnet {
        runtime: app.config.runtime_major(),
    };
    Ok((launch(runner, String::new(), app.main.clone()), info))
}

fn launch(runner: Runner, workdir: String, program: String) -> Launch {
    Launch {
        runner,
        workdir,
        program,
        args: Vec::new(),
        env: [("DOTNET_CLI_TELEMETRY_OPTOUT".to_owned(), "1".to_owned())]
            .into_iter()
            .collect(),
    }
}
