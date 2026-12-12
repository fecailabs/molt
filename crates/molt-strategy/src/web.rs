//! Electron and NW.js applications.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use molt_detect::{Detection, Family};

use crate::launch::{Launch, Runner};
use crate::payload::{PayloadInfo, app_dir, copy_dir, find_files, overlay_zip};
use crate::{Candidate, Error, Requirement, Result, Strategy, Subject, Tier, Verdict};

/// Runs the application's JavaScript on the Linux build of its runtime.
#[derive(Debug, Clone, Copy, Default)]
pub struct Web;

fn detection<'a>(subject: &'a Subject<'_>) -> Option<&'a Detection> {
    subject
        .analysis
        .detections
        .iter()
        .find(|d| d.family == Family::WebRuntime)
}

/// Reads the Electron version from the `Electron/x.y.z` user agent string.
#[must_use]
pub(crate) fn electron_version(data: &[u8]) -> Option<String> {
    let at = memchr::memmem::find(data, b"Electron/")?.checked_add(9)?;
    let tail = data.get(at..at.saturating_add(16).min(data.len()))?;
    let len = tail
        .iter()
        .position(|b| !(b.is_ascii_digit() || *b == b'.'))
        .unwrap_or(tail.len());
    let v = std::str::from_utf8(tail.get(..len)?)
        .ok()?
        .trim_end_matches('.');
    (v.split('.').count() == 3 && !v.is_empty()).then(|| v.to_owned())
}

/// Application sources of an Electron app: `resources/app.asar` or
/// `resources/app/`, relative to the resources directory.
fn electron_entry(resources: &Path) -> Option<&'static str> {
    if resources.join("app.asar").is_file() {
        Some("app.asar")
    } else if resources.join("app/package.json").is_file() {
        Some("app")
    } else {
        None
    }
}

/// Native Node modules, which are Windows binaries in a Windows build.
fn native_modules(resources: &Path) -> Vec<String> {
    find_files(resources, "node")
}

fn evaluate_electron(subject: &Subject<'_>) -> Verdict {
    let resources = app_dir(subject).join("resources");
    let Some(entry) = electron_entry(&resources) else {
        return Verdict::Rejected(
            "resources/app.asar is not next to the executable; pass --app-dir with the installed folder".into(),
        );
    };
    let natives = native_modules(&resources);
    if !natives.is_empty() {
        return Verdict::Rejected(format!(
            "uses native Node modules built for Windows: {}",
            natives.join(", ")
        ));
    }
    let version = electron_version(subject.image.data());
    let purpose = version.as_ref().map_or_else(
        || "runs the app".to_owned(),
        |v| format!("runs the app; it was built with Electron {v}"),
    );
    Verdict::Candidate(Candidate {
        strategy: "web",
        tier: Tier::Runtime,
        summary: format!("run resources/{entry} with Linux Electron"),
        requires: vec![Requirement::run("electron", purpose, subject.env)],
        notes: vec![
            "only the application sources are kept; Linux Electron replaces the Windows runtime"
                .into(),
        ],
    })
}

enum NwSource {
    /// `package.nw` zip appended to the executable.
    Embedded(usize),
    /// `package.nw` file next to the executable.
    File(PathBuf),
    /// Unpacked sources (`package.json`) next to the executable.
    Directory(PathBuf),
}

fn nw_source(subject: &Subject<'_>) -> std::result::Result<NwSource, String> {
    if let Some((start, archive)) = overlay_zip(subject.image) {
        if archive.find("package.json").is_some() {
            return Ok(NwSource::Embedded(start));
        }
    }
    let dir = app_dir(subject);
    if dir.join("package.nw").is_file() {
        return Ok(NwSource::File(dir.join("package.nw")));
    }
    if dir.join("package.json").is_file() {
        return Ok(NwSource::Directory(dir));
    }
    Err("no package.nw or package.json found for this NW.js app".into())
}

fn evaluate_nwjs(subject: &Subject<'_>) -> Verdict {
    let source = match nw_source(subject) {
        Ok(s) => s,
        Err(reason) => return Verdict::Rejected(reason),
    };
    if let NwSource::Directory(dir) = &source {
        let natives = find_files(dir, "node");
        if !natives.is_empty() {
            return Verdict::Rejected(format!(
                "uses native Node modules built for Windows: {}",
                natives.join(", ")
            ));
        }
    }
    Verdict::Candidate(Candidate {
        strategy: "web",
        tier: Tier::Runtime,
        summary: "run the NW.js package with Linux NW.js".into(),
        requires: vec![Requirement::run("nw", "runs the package", subject.env)],
        notes: Vec::new(),
    })
}

impl Strategy for Web {
    fn id(&self) -> &'static str {
        "web"
    }

    fn evaluate(&self, subject: &Subject<'_>) -> Option<Verdict> {
        let d = detection(subject)?;
        Some(match d.variant {
            "electron" => evaluate_electron(subject),
            "nwjs" => evaluate_nwjs(subject),
            "tauri" => Verdict::Rejected(
                "Tauri apps are native code around a WebView2 UI; build the Linux version from source with `cargo tauri build`".into(),
            ),
            _ => return None,
        })
    }

    fn prepare(&self, subject: &Subject<'_>, dest: &Path) -> Result<(Launch, PayloadInfo)> {
        let d = detection(subject).ok_or_else(|| Error::Unsupported("not a web app".into()))?;
        match d.variant {
            "electron" => {
                let resources = app_dir(subject).join("resources");
                let entry = electron_entry(&resources)
                    .ok_or_else(|| Error::Unsupported("resources/app.asar not found".into()))?;
                let (files, skipped_links) = copy_dir(&resources, &dest.join("resources"))?;
                let info = PayloadInfo {
                    whole_directory: false,
                    reason:
                        "copied the resources folder; the Windows Electron runtime is not needed"
                            .into(),
                    exe: format!("resources/{entry}"),
                    files,
                    skipped_links,
                    nested: None,
                    icon: None,
                };
                let runner = Runner::Electron {
                    version: electron_version(subject.image.data()),
                    bundled: None,
                };
                Ok((launch(runner, format!("resources/{entry}")), info))
            }
            "nwjs" => {
                fs::create_dir_all(dest)?;
                let (program, files, reason, skipped_links) =
                    match nw_source(subject).map_err(Error::Unsupported)? {
                        NwSource::Embedded(start) => {
                            let end = subject.image.overlay().map_or(0, |o| o.end);
                            let bytes = subject.image.data().get(start..end).ok_or_else(|| {
                                Error::Malformed("package outside the file".into())
                            })?;
                            fs::write(dest.join("package.nw"), bytes)?;
                            (
                                "package.nw".to_owned(),
                                1,
                                "embedded package written to package.nw",
                                Vec::new(),
                            )
                        }
                        NwSource::File(path) => {
                            fs::copy(path, dest.join("package.nw"))?;
                            ("package.nw".to_owned(), 1, "copied package.nw", Vec::new())
                        }
                        NwSource::Directory(dir) => {
                            let (n, links) = copy_dir(&dir, &dest.join("app"))?;
                            (
                                "app".to_owned(),
                                n,
                                "copied the unpacked application folder",
                                links,
                            )
                        }
                    };
                let info = PayloadInfo {
                    whole_directory: false,
                    reason: reason.into(),
                    exe: program.clone(),
                    files,
                    skipped_links,
                    nested: None,
                    icon: None,
                };
                let runner = Runner::Engine {
                    binary: "nw".into(),
                    pre_args: Vec::new(),
                };
                Ok((launch(runner, program), info))
            }
            other => Err(Error::Unsupported(format!(
                "{other} apps cannot be converted"
            ))),
        }
    }
}

fn launch(runner: Runner, program: String) -> Launch {
    Launch {
        runner,
        workdir: String::new(),
        program,
        args: Vec::new(),
        env: BTreeMap::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::electron_version;

    #[test]
    fn reads_electron_version() {
        assert_eq!(
            electron_version(b"Mozilla/5.0 Chrome/124.0 Electron/30.0.1 Safari").as_deref(),
            Some("30.0.1")
        );
        assert_eq!(electron_version(b"Electron/x"), None);
        assert_eq!(electron_version(b"nothing"), None);
    }
}
