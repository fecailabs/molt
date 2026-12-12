//! Java behind a native launcher (`Launch4j`, `JSmooth`, `exe4j`, `WinRun4J`).

use std::fs;
use std::path::{Path, PathBuf};

use molt_detect::Family;

use crate::launch::{Launch, Runner};
use crate::payload::{self, PayloadInfo, app_dir, ext_is, overlay_zip};
use crate::zip::Archive;
use crate::{Candidate, Error, Requirement, Result, Strategy, Subject, Tier, Verdict};

/// Runs the JAR with a Linux JVM.
#[derive(Debug, Clone, Copy, Default)]
pub struct Java;

/// Facts read from a JAR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JarInfo {
    /// `Main-Class` attribute.
    pub main_class: String,
    /// Space-separated `Class-Path` entries.
    pub class_path: Vec<String>,
    /// Lowest Java release that can load the main class.
    pub java_release: Option<u16>,
    /// Whether the JAR uses `JavaFX`.
    pub javafx: bool,
    /// JNI libraries for Windows without a Linux counterpart.
    pub windows_only_natives: Vec<String>,
}

/// Reads a manifest attribute, joining continuation lines.
fn attribute(manifest: &str, key: &str) -> Option<String> {
    let mut value: Option<String> = None;
    for line in manifest.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(v) = value.as_mut() {
            if let Some(cont) = line.strip_prefix(' ') {
                v.push_str(cont);
                continue;
            }
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case(key) {
                value = Some(v.trim_start().to_owned());
            }
        }
    }
    value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

/// Inspects a JAR.
///
/// # Errors
///
/// Returns an error if the manifest is missing or has no `Main-Class`.
pub fn inspect_jar(jar: &Archive<'_>) -> Result<JarInfo> {
    let manifest = jar.read_name("META-INF/MANIFEST.MF")?;
    let manifest = String::from_utf8_lossy(&manifest);
    let main_class = attribute(&manifest, "Main-Class")
        .ok_or_else(|| Error::Unsupported("JAR manifest has no Main-Class".into()))?;
    let class_path: Vec<String> = attribute(&manifest, "Class-Path")
        .map(|cp| cp.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();
    let class_file = format!("{}.class", main_class.replace('.', "/"));
    let java_release = jar
        .read_name(&class_file)
        .ok()
        .and_then(|c| class_release(&c));
    let names: Vec<&str> = jar.entries().iter().map(|e| e.name.as_str()).collect();
    let javafx = names.iter().any(|n| n.starts_with("javafx/"))
        || class_path.iter().any(|c| c.contains("javafx"))
        || attribute(&manifest, "JavaFX-Application-Class").is_some();
    let has_linux_natives = names.iter().any(|n| ext_is(n, "so"));
    let windows_only_natives = if has_linux_natives {
        Vec::new()
    } else {
        names
            .iter()
            .filter(|n| ext_is(n, "dll"))
            .map(|n| (*n).to_owned())
            .collect()
    };
    Ok(JarInfo {
        main_class,
        class_path,
        java_release,
        javafx,
        windows_only_natives,
    })
}

/// Java release that introduced a class file's format version.
fn class_release(class: &[u8]) -> Option<u16> {
    // u4 magic, u2 minor, u2 major; release = major - 44.
    if class.get(..4)? != [0xca, 0xfe, 0xba, 0xbe] {
        return None;
    }
    u16::from_be_bytes([*class.get(6)?, *class.get(7)?]).checked_sub(44)
}

enum Source {
    /// JAR appended to the executable, starting at this file offset.
    Embedded(usize),
    /// JAR file in the application directory.
    External(PathBuf),
}

fn locate(subject: &Subject<'_>) -> std::result::Result<(Source, JarInfo), String> {
    if let Some((start, jar)) = overlay_zip(subject.image) {
        if jar.find("META-INF/MANIFEST.MF").is_some() {
            return inspect_jar(&jar)
                .map(|info| (Source::Embedded(start), info))
                .map_err(|e| e.to_string());
        }
    }
    let dir = app_dir(subject);
    let mut found = Vec::new();
    for sub in ["", "lib", "jar", "app"] {
        let Ok(entries) = fs::read_dir(dir.join(sub)) else {
            continue;
        };
        for e in entries.filter_map(std::result::Result::ok) {
            let path = e.path();
            if !ext_is(&e.file_name().to_string_lossy(), "jar") {
                continue;
            }
            let Ok(data) = fs::read(&path) else { continue };
            let Ok(jar) = Archive::open(&data) else {
                continue;
            };
            if let Ok(info) = inspect_jar(&jar) {
                found.push((path, info));
            }
        }
    }
    let stem = subject
        .path
        .file_stem()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    match found.len() {
        0 => Err("launcher has no embedded JAR and no runnable JAR next to it; pass --app-dir with the application folder".into()),
        1 => found
            .pop()
            .map(|(p, i)| (Source::External(p), i))
            .ok_or_else(String::new),
        _ => {
            let names: Vec<String> = found
                .iter()
                .filter_map(|(p, _)| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                .collect();
            let pick = found.iter().position(|(p, _)| {
                p.file_stem()
                    .is_some_and(|s| s.to_string_lossy().to_ascii_lowercase() == stem)
            });
            pick.map(|i| found.swap_remove(i))
                .map(|(p, info)| (Source::External(p), info))
                .ok_or_else(|| format!("several runnable JARs found: {}", names.join(", ")))
        }
    }
}

impl Strategy for Java {
    fn id(&self) -> &'static str {
        "java"
    }

    fn evaluate(&self, subject: &Subject<'_>) -> Option<Verdict> {
        if !subject.analysis.is(Family::Java) {
            return None;
        }
        let (source, info) = match locate(subject) {
            Ok(v) => v,
            Err(reason) => return Some(Verdict::Rejected(reason)),
        };
        if !info.windows_only_natives.is_empty() {
            return Some(Verdict::Rejected(format!(
                "JAR carries JNI libraries only for Windows: {}",
                info.windows_only_natives.join(", ")
            )));
        }
        let release = info.java_release;
        let mut notes = vec![format!("main class {}", info.main_class)];
        notes.push(match &source {
            Source::Embedded(_) => "JAR is embedded in the executable".into(),
            Source::External(p) => format!("JAR is {}", p.display()),
        });
        if info.javafx {
            notes.push("uses JavaFX; the JVM must provide it (e.g. a JDK with OpenJFX)".into());
        }
        let purpose = release.map_or_else(
            || "runs the JAR".to_owned(),
            |r| format!("runs the JAR (Java {r} or newer)"),
        );
        Some(Verdict::Candidate(Candidate {
            strategy: self.id(),
            tier: Tier::Runtime,
            summary: "run the application JAR on a Linux JVM".into(),
            requires: vec![Requirement::run("java", purpose, subject.env)],
            notes,
        }))
    }

    fn prepare(&self, subject: &Subject<'_>, dest: &Path) -> Result<(Launch, PayloadInfo)> {
        let (source, info) = locate(subject).map_err(Error::Unsupported)?;
        let dir = app_dir(subject);
        let needs_dir = subject.app_dir.is_some() || !info.class_path.is_empty();
        let program = match source {
            Source::Embedded(start) => {
                let s = Subject {
                    app_dir: needs_dir.then_some(dir.as_path()),
                    ..*subject
                };
                let mut payload_info = payload::copy(&s, dest)?;
                let overlay_end = subject.image.overlay().map_or(0, |o| o.end);
                let jar = subject
                    .image
                    .data()
                    .get(start..overlay_end)
                    .ok_or_else(|| Error::Malformed("embedded JAR outside the file".into()))?;
                let (workdir, exe) = payload::split_exe(&payload_info.exe);
                let name = format!(
                    "{}.jar",
                    Path::new(&exe)
                        .file_stem()
                        .map_or_else(|| "app".into(), |s| s.to_string_lossy())
                );
                fs::write(dest.join(&workdir).join(&name), jar)?;
                payload_info.files = payload_info.files.saturating_add(1);
                payload_info.reason =
                    format!("{}; embedded JAR written to {name}", payload_info.reason);
                return Ok((launch(workdir, name), payload_info));
            }
            Source::External(path) => path,
        };
        let s = Subject {
            app_dir: Some(dir.as_path()),
            ..*subject
        };
        let payload_info = payload::copy(&s, dest)?;
        let rel = program
            .strip_prefix(&dir)
            .map_err(|_| Error::Unsupported("JAR is outside the application directory".into()))?;
        let (workdir, jar) = payload::split_exe(&payload::portable(rel));
        Ok((launch(workdir, jar), payload_info))
    }
}

fn launch(workdir: String, jar: String) -> Launch {
    Launch {
        runner: Runner::Java,
        workdir,
        program: jar,
        args: Vec::new(),
        env: std::collections::BTreeMap::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::attribute;

    #[test]
    fn reads_manifest_attributes() {
        let m = "Manifest-Version: 1.0\r\nMain-Class: com.example.very.long.package.na\r\n me.App\r\nClass-Path: lib/a.jar\r\n  lib/b.jar\r\n";
        assert_eq!(
            attribute(m, "main-class").as_deref(),
            Some("com.example.very.long.package.name.App")
        );
        assert_eq!(
            attribute(m, "Class-Path").as_deref(),
            Some("lib/a.jar lib/b.jar")
        );
        assert_eq!(attribute(m, "Missing"), None);
    }
}
