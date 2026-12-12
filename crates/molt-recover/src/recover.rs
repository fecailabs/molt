//! Source recovery: getting the program's own code out of the executable,
//! in the most source-like form each family allows.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use molt_detect::Family;
use molt_pe::Image;
use molt_strategy::payload::{app_dir, ext_is, find_files, overlay_zip, portable};
use molt_strategy::zip::Archive;
use molt_strategy::{Strategy, Subject};
use serde::Serialize;

use crate::asar::Asar;
use crate::{Error, Result};

/// Largest native module inspected for exports.
const MAX_MODULE: u64 = 256 << 20;

/// A follow-up action that turns recovered material into source code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Step {
    /// Tool to use: a REA MCP tool or a command-line program.
    pub tool: String,
    /// Exact invocation or arguments.
    pub run: String,
    /// What it produces.
    pub why: String,
}

impl Step {
    fn new(tool: &str, run: impl Into<String>, why: impl Into<String>) -> Self {
        Self {
            tool: tool.to_owned(),
            run: run.into(),
            why: why.into(),
        }
    }
}

/// A compiled Node module shipped with a JavaScript application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NativeModule {
    /// Path relative to the recovered source.
    pub path: String,
    /// npm package that owns it, if any.
    pub package: Option<String>,
    /// Version of that package.
    pub version: Option<String>,
    /// `windows`, `linux`, `macos` or `unknown`, from the file header.
    pub platform: &'static str,
    /// Exported symbols of a Windows module.
    pub exports: Vec<String>,
    /// Whether the same package already carries a Linux build.
    pub linux_build_present: bool,
    /// Functions the JavaScript calls on this module.
    pub js_calls: Vec<String>,
    /// Windows API areas the module uses, with their Linux replacement:
    /// what a rewrite of the module has to provide.
    pub windows_apis: BTreeMap<&'static str, &'static str>,
    /// Name of the Linux build of a napi-rs/prebuild platform package
    /// (`x.win32-x64-msvc` → `x.linux-x64-gnu`).
    pub linux_counterpart: Option<String>,
}

/// What was recovered and how to continue.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Recovery {
    /// Form of the recovered code: `javascript`, `lua`, `python-bytecode`,
    /// `jvm-bytecode`, `cil`, `godot-pack` or `native`.
    pub kind: &'static str,
    /// Directory holding it, relative to the workspace.
    pub source_dir: Option<String>,
    /// Number of files recovered.
    pub files: usize,
    /// Entry point, when known.
    pub entry: Option<String>,
    /// Native modules of JavaScript applications.
    pub native_modules: Vec<NativeModule>,
    /// How to get from here to readable source.
    pub next_steps: Vec<Step>,
    /// Extra remarks.
    pub notes: Vec<String>,
    /// Features found in JavaScript sources.
    pub features: Option<crate::js::JsFeatures>,
}

fn family(subject: &Subject<'_>) -> (Family, &'static str) {
    subject
        .analysis
        .detections
        .iter()
        .find(|d| d.family != Family::Native)
        .or_else(|| subject.analysis.primary())
        .map_or((Family::Native, "win32"), |d| (d.family, d.variant))
}

/// Recovers the program's code into `ws/source`.
///
/// # Errors
///
/// Returns an error if extraction fails.
pub fn recover(subject: &Subject<'_>, ws: &Path, original: &str) -> Result<Recovery> {
    let source = ws.join("source");
    let (fam, variant) = family(subject);
    let mut r = match (fam, variant) {
        (Family::WebRuntime, "electron") => electron(subject, &source)?,
        (Family::WebRuntime, "bun") => bun_program(subject, &source)?,
        (Family::WebRuntime, "nwjs") => {
            zip_payload(subject, &source, "javascript", "package.json")?
        }
        (Family::GameEngine, "love2d") => zip_payload(subject, &source, "lua", "main.lua")?,
        (Family::GameEngine, "godot") => godot(subject, &source),
        (Family::Java, _) => java(subject, &source)?,
        (Family::Python, "pyinstaller") => python(subject, &source),
        (Family::DotNet, _) => dotnet(subject, &source)?,
        _ => Recovery {
            kind: "native",
            ..Recovery::default()
        },
    };
    if r.kind == "native" || fam == Family::GameEngine && r.source_dir.is_none() {
        native_steps(&mut r, original);
    }
    Ok(r)
}

fn rel(ws_dir: &Path) -> Option<String> {
    ws_dir
        .file_name()
        .map(|n| format!("source/{}", n.to_string_lossy()))
}

fn native_steps(r: &mut Recovery, original: &str) {
    r.kind = if r.kind.is_empty() { "native" } else { r.kind };
    r.next_steps.extend([
        Step::new(
            "rea:open_binary",
            format!("{{\"path\": \"{original}\"}}"),
            "load the program into Ghidra through REA",
        ),
        Step::new(
            "rea:list_procedures",
            "{}",
            "function inventory; start from WinMain/main and the window procedures",
        ),
        Step::new(
            "rea:batch_decompile",
            "{\"addresses\": [...]}",
            "pseudocode for the functions that implement each ledger feature",
        ),
        Step::new(
            "rea:build_reconstruction_obligation_ledger",
            "{}",
            "behaviours the rewrite must reproduce, with evidence",
        ),
    ]);
}

/// The npm package a module path belongs to, from its last `node_modules/`.
fn package_of(path: &str) -> Option<String> {
    let at = path.rfind("node_modules/")?;
    let rest = path.get(at.checked_add(13)?..)?;
    let mut parts = rest.split('/');
    let first = parts.next()?;
    if first.starts_with('@') {
        Some(format!("{first}/{}", parts.next()?))
    } else {
        Some(first.to_owned())
    }
}

fn platform_of(path: &Path) -> &'static str {
    let mut head = [0_u8; 4];
    let ok = fs::File::open(path)
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut head))
        .is_ok();
    match (ok, head) {
        (true, [b'M', b'Z', ..]) => "windows",
        (true, [0x7f, b'E', b'L', b'F']) => "linux",
        (true, [0xcf | 0xce, 0xfa, 0xed, 0xfe] | [0xca, 0xfe, 0xba, 0xbe]) => "macos",
        _ => "unknown",
    }
}

fn native_modules(root: &Path) -> Vec<NativeModule> {
    let files = find_files(root, "node");
    let mut with_linux_build: BTreeMap<String, bool> = BTreeMap::new();
    let mut out = Vec::new();
    for rel_path in &files {
        let path = root.join(rel_path);
        let platform = platform_of(&path);
        let package = package_of(rel_path);
        let version = package
            .as_ref()
            .and_then(|p| package_version(root, rel_path, p));
        if platform == "linux" {
            with_linux_build.insert(package.clone().unwrap_or_default(), true);
        }
        let windows = platform == "windows";
        let (exports, windows_apis) =
            if windows && fs::metadata(&path).is_ok_and(|m| m.len() <= MAX_MODULE) {
                inspect_module(&path)
            } else {
                (Vec::new(), BTreeMap::new())
            };
        let js_calls = if windows {
            crate::js::binding_calls(root, rel_path)
                .into_iter()
                .collect()
        } else {
            Vec::new()
        };
        out.push(NativeModule {
            path: rel_path.clone(),
            package,
            version,
            platform,
            exports,
            linux_build_present: false,
            js_calls,
            windows_apis,
            linux_counterpart: linux_counterpart(rel_path),
        });
    }
    for m in &mut out {
        m.linux_build_present = m
            .package
            .as_ref()
            .is_some_and(|p| with_linux_build.contains_key(p));
    }
    out
}

/// Linux name of a platform-specific build, from the napi-rs/prebuildify
/// naming convention.
fn linux_counterpart(rel_path: &str) -> Option<String> {
    let name = Path::new(rel_path)
        .file_name()?
        .to_string_lossy()
        .into_owned();
    for (win, linux) in [
        ("win32-x64-msvc", "linux-x64-gnu"),
        ("win32-arm64-msvc", "linux-arm64-gnu"),
        ("win32-ia32-msvc", "linux-x64-gnu"),
        ("win32-x64", "linux-x64"),
        ("win32-arm64", "linux-arm64"),
    ] {
        if let Some(at) = name.find(win) {
            let base = name.get(..at)?;
            return Some(format!("{base}{linux}"));
        }
    }
    None
}

fn package_version(root: &Path, rel_path: &str, package: &str) -> Option<String> {
    let at = rel_path.rfind(&format!("node_modules/{package}"))?;
    let dir = root
        .join(rel_path.get(..at)?)
        .join("node_modules")
        .join(package);
    let json: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("package.json")).ok()?).ok()?;
    json.get("version")?.as_str().map(str::to_owned)
}

/// Exported names and Windows API areas of a native module.
fn inspect_module(path: &Path) -> (Vec<String>, BTreeMap<&'static str, &'static str>) {
    let Ok(data) = fs::read(path) else {
        return (Vec::new(), BTreeMap::new());
    };
    let Ok(image) = Image::parse(&data) else {
        return (Vec::new(), BTreeMap::new());
    };
    let exports = image
        .exports()
        .ok()
        .flatten()
        .map(|e| e.functions.into_iter().filter_map(|f| f.name).collect())
        .unwrap_or_default();
    let mut apis = BTreeMap::new();
    for u in crate::winapi::map_imports(&image.imports().unwrap_or_default()) {
        // The C runtime, N-API and basic plumbing say nothing about what the
        // module does.
        if matches!(
            u.area,
            "c-runtime"
                | "third-party"
                | "memory"
                | "errors"
                | "sync"
                | "threads"
                | "handles"
                | "system"
                | "dynamic-loading"
                | "environment"
                | "text"
                | "time"
        ) {
            continue;
        }
        apis.entry(u.area)
            .or_insert_with(|| crate::winapi::area_guidance(u.area));
    }
    (exports, apis)
}

fn electron(subject: &Subject<'_>, source: &Path) -> Result<Recovery> {
    let resources = app_dir(subject).join("resources");
    let dest = source.join("app");
    let mut r = Recovery {
        kind: "javascript",
        ..Recovery::default()
    };
    let asar_path = resources.join("app.asar");
    if asar_path.is_file() {
        let asar = Asar::open(&asar_path)?;
        let (n, missing) = asar.extract(&asar_path, &dest)?;
        r.files = n;
        if !missing.is_empty() {
            r.notes.push(format!(
                "{} unpacked files listed in app.asar were not found beside it",
                missing.len()
            ));
        }
        if !asar.links.is_empty() {
            r.notes.push(format!(
                "{} symbolic links were not followed",
                asar.links.len()
            ));
        }
    } else if resources.join("app/package.json").is_file() {
        let (n, _) = molt_strategy::payload::copy_dir(&resources.join("app"), &dest)?;
        r.files = n;
    } else {
        r.notes.push(
            "resources/app.asar is not next to the executable; pass --app-dir with the installed folder"
                .into(),
        );
        return Ok(r);
    }
    r.source_dir = rel(&dest);
    r.entry = fs::read(dest.join("package.json"))
        .ok()
        .and_then(|d| serde_json::from_slice::<serde_json::Value>(&d).ok())
        .and_then(|v| v.get("main")?.as_str().map(str::to_owned));
    r.native_modules = native_modules(&dest);
    r.next_steps.push(Step::new(
        "rea:analyze_javascript_application",
        format!(
            "{{\"path\": \"<workspace>/{}\", \"detail\": \"summary\"}}",
            r.source_dir.clone().unwrap_or_default()
        ),
        "module graph, entry points, IPC channels and Electron APIs in use",
    ));
    let windows: Vec<&NativeModule> = r
        .native_modules
        .iter()
        .filter(|m| m.platform == "windows" && !m.linux_build_present)
        .collect();
    let mut packages: Vec<String> = windows
        .iter()
        .filter_map(|m| Some(format!("{}@{}", m.package.as_ref()?, m.version.as_deref()?)))
        .collect();
    packages.sort();
    packages.dedup();
    if !packages.is_empty() {
        r.next_steps.push(Step::new(
            "npm",
            format!("npm install --os=linux --cpu=x64 {}", packages.join(" ")),
            "Linux builds of the published packages, or rebuild them with @electron/rebuild against the target Electron",
        ));
    }
    let own: Vec<String> = windows
        .iter()
        .filter(|m| m.package.is_none())
        .map(|m| {
            format!(
                "<workspace>/{}/{}",
                r.source_dir.clone().unwrap_or_default(),
                m.path
            )
        })
        .collect();
    if !own.is_empty() {
        r.next_steps.push(Step::new(
            "rea:open_binary",
            format!("one session per module: {}", own.join(", ")),
            "decompile the application's own native modules and reimplement the functions the JavaScript calls (js_calls) for Linux with napi-rs, using the Linux APIs listed per module",
        ));
    }
    r.features = Some(crate::js::scan(&dest));
    Ok(r)
}

fn bun_program(subject: &Subject<'_>, source: &Path) -> Result<Recovery> {
    let dest = source.join("bun");
    let (graph, payload) = crate::bun::parse(subject.image)?;
    let mut r = Recovery {
        kind: "javascript",
        files: crate::bun::extract(&graph, &payload, &dest)?,
        source_dir: rel(&dest),
        entry: graph.entry.clone(),
        ..Recovery::default()
    };
    if !graph.exec_argv.is_empty() {
        r.notes.push(format!(
            "runtime arguments baked into the executable: {}",
            graph.exec_argv
        ));
    }
    let bytecode = graph.modules.iter().filter(|m| m.has_bytecode).count();
    if bytecode > 0 {
        r.notes.push(format!(
            "{bytecode} modules also carry precompiled bytecode; the stored source is used"
        ));
    }
    let helpers: Vec<&str> = graph
        .modules
        .iter()
        .filter(|m| ext_is(&m.path, "exe") || ext_is(&m.path, "dll"))
        .map(|m| m.path.as_str())
        .collect();
    if !helpers.is_empty() {
        r.notes.push(format!(
            "embedded Windows binaries that need Linux counterparts: {}",
            helpers.join(", ")
        ));
    }
    r.native_modules = native_modules(&dest);
    r.features = Some(crate::js::scan(&dest));
    r.next_steps.push(Step::new(
        "bun",
        format!(
            "bun run <workspace>/{}/{}",
            r.source_dir.clone().unwrap_or_default(),
            graph
                .entry
                .as_deref()
                .map_or_else(|| "<entry>".to_owned(), |e| format!("{e}.js"))
        ),
        "start the recovered program on Linux Bun to find what still needs porting",
    ));
    Ok(r)
}

fn zip_payload(
    subject: &Subject<'_>,
    source: &Path,
    kind: &'static str,
    marker: &str,
) -> Result<Recovery> {
    let dest = source.join(if kind == "lua" { "game" } else { "app" });
    let mut r = Recovery {
        kind,
        ..Recovery::default()
    };
    if let Some((_, archive)) = overlay_zip(subject.image) {
        r.files = archive.extract(&dest)?;
    } else {
        let dir = app_dir(subject);
        if dir.join("package.nw").is_file() {
            let data = fs::read(dir.join("package.nw"))?;
            r.files = Archive::open(&data)?.extract(&dest)?;
        } else if dir.join(marker).is_file() {
            r.files = molt_strategy::payload::copy_dir(&dir, &dest)?.0;
        } else {
            r.notes.push(format!("no archive with {marker} found"));
            return Ok(r);
        }
    }
    r.source_dir = rel(&dest);
    r.entry = Some(marker.to_owned());
    if kind == "javascript" {
        r.native_modules = native_modules(&dest);
        r.features = Some(crate::js::scan(&dest));
    }
    Ok(r)
}

fn godot(subject: &Subject<'_>, source: &Path) -> Recovery {
    let dest = source.join("godot");
    let mut r = Recovery {
        kind: "godot-pack",
        ..Recovery::default()
    };
    match molt_strategy::Engine.prepare(subject, &dest) {
        Ok((_, info)) => {
            r.files = info.files;
            r.source_dir = rel(&dest);
            r.entry = Some("game.pck".into());
            r.notes.push(info.reason);
            r.next_steps.push(Step::new(
                "gdre_tools",
                "gdre_tools --headless --recover=<workspace>/source/godot/game.pck --output=<workspace>/source/godot-project",
                "a Godot project with scenes and decompiled GDScript, exportable for Linux",
            ));
        }
        Err(e) => r.notes.push(e.to_string()),
    }
    r
}

fn java(subject: &Subject<'_>, source: &Path) -> Result<Recovery> {
    let dest = source.join("classes");
    let mut r = Recovery {
        kind: "jvm-bytecode",
        ..Recovery::default()
    };
    let mut jars: Vec<PathBuf> = Vec::new();
    if let Some((_, archive)) = overlay_zip(subject.image) {
        r.files = archive.extract(&dest)?;
        r.entry = archive
            .read_name("META-INF/MANIFEST.MF")
            .ok()
            .and_then(|m| {
                String::from_utf8_lossy(&m)
                    .lines()
                    .find_map(|l| l.strip_prefix("Main-Class:").map(|v| v.trim().to_owned()))
            });
    } else {
        let dir = app_dir(subject);
        for sub in ["", "lib", "jar", "app"] {
            let Ok(entries) = fs::read_dir(dir.join(sub)) else {
                continue;
            };
            jars.extend(
                entries
                    .filter_map(std::result::Result::ok)
                    .map(|e| e.path())
                    .filter(|p| ext_is(&p.to_string_lossy(), "jar")),
            );
        }
        for jar in &jars {
            let name = jar
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let data = fs::read(jar)?;
            r.files = r
                .files
                .saturating_add(Archive::open(&data)?.extract(&dest.join(name))?);
        }
    }
    if r.files == 0 {
        r.notes
            .push("no JAR found; pass --app-dir with the application folder".into());
        return Ok(r);
    }
    r.source_dir = rel(&dest);
    r.next_steps.push(Step::new(
        "vineflower",
        "java -jar vineflower.jar <workspace>/source/classes <workspace>/source/java",
        "Java sources from the class files",
    ));
    Ok(r)
}

fn python(subject: &Subject<'_>, source: &Path) -> Recovery {
    let dest = source.join("python");
    let mut r = Recovery {
        kind: "python-bytecode",
        ..Recovery::default()
    };
    match molt_strategy::Python.prepare(subject, &dest) {
        Ok((launch, info)) => {
            r.files = info.files;
            r.source_dir = rel(&dest);
            r.entry = Some("__main__.code".into());
            let version = match launch.runner {
                molt_strategy::Runner::Python { version } => version,
                _ => None,
            };
            if let Some(v) = &version {
                r.notes.push(format!("bytecode for Python {v}"));
            }
            r.next_steps.push(Step::new(
                "pycdc",
                "pycdc <workspace>/source/python/lib/<module>.pyc > <module>.py",
                "Python source per module; check each result by recompiling it",
            ));
            r.next_steps.push(Step::new(
                "rea",
                "inspect the entry code object and unresolved modules",
                "behaviour of modules the decompiler could not restore",
            ));
        }
        Err(e) => r.notes.push(e.to_string()),
    }
    r
}

fn dotnet(subject: &Subject<'_>, source: &Path) -> Result<Recovery> {
    let dest = source.join("assemblies");
    fs::create_dir_all(&dest)?;
    let mut r = Recovery {
        kind: "cil",
        ..Recovery::default()
    };
    let (_, variant) = family(subject);
    if variant == "single-file" {
        let offset = subject
            .analysis
            .detections
            .iter()
            .find_map(|d| d.details.get("bundle_header_offset")?.parse::<u64>().ok())
            .ok_or_else(|| Error::Malformed("missing bundle offset".into()))?;
        let manifest = molt_strategy::dotnet::bundle::parse(subject.image.data(), offset)?;
        r.files = molt_strategy::dotnet::bundle::extract(subject.image.data(), &manifest, &dest)?;
    } else {
        // The executable and every managed DLL beside it.
        let dir = app_dir(subject);
        let mut candidates = vec![subject.path.to_path_buf()];
        if let Ok(entries) = fs::read_dir(&dir) {
            candidates.extend(
                entries
                    .filter_map(std::result::Result::ok)
                    .map(|e| e.path())
                    .filter(|p| ext_is(&p.to_string_lossy(), "dll")),
            );
        }
        for path in candidates {
            let Ok(data) = fs::read(&path) else { continue };
            let managed = Image::parse(&data)
                .ok()
                .and_then(|i| i.clr().ok().flatten())
                .is_some();
            if managed {
                if let Some(name) = path.file_name() {
                    fs::write(dest.join(name), &data)?;
                    r.files = r.files.saturating_add(1);
                }
            }
        }
    }
    r.source_dir = rel(&dest);
    r.next_steps.push(Step::new(
        "ilspycmd",
        "ilspycmd -p -o <workspace>/source/csharp <workspace>/source/assemblies/<main>.dll",
        "a buildable C# project per assembly",
    ));
    r.next_steps.push(Step::new(
        "rea:inspect_managed_artifact",
        "{\"path\": \"<workspace>/source/assemblies/<main>.dll\"}",
        "types, members and native (P/Invoke) boundaries",
    ));
    let _ = portable;
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::package_of;

    #[test]
    fn finds_owning_packages() {
        assert_eq!(
            package_of("node_modules/node-pty/build/Release/pty.node").as_deref(),
            Some("node-pty")
        );
        assert_eq!(
            package_of("node_modules/a/node_modules/@img/sharp-win32-x64/lib/x.node").as_deref(),
            Some("@img/sharp-win32-x64")
        );
        assert_eq!(package_of("out/native/win32-x64/kimi-archive.node"), None);
    }

    #[test]
    fn names_linux_counterparts() {
        use super::linux_counterpart;
        assert_eq!(
            linux_counterpart("iroh.win32-x64-msvc-4dnd46dw.node").as_deref(),
            Some("iroh.linux-x64-gnu")
        );
        assert_eq!(
            linux_counterpart("node_modules/@img/sharp-win32-x64/lib/sharp-win32-x64.node")
                .as_deref(),
            Some("sharp-linux-x64")
        );
        assert_eq!(linux_counterpart("build/Release/pty.node"), None);
    }
}
