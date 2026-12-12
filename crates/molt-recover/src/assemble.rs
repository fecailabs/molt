//! Assembling a native Linux build from a dossier whose code was recovered
//! as JavaScript: the recovered sources on the Linux build of the same
//! runtime (Electron or Bun).
//!
//! The runtime comes from a local directory (`runtime_dir`) or, when the
//! caller allows downloads, from the publisher's GitHub release, verified
//! against the checksum list published with it.

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use molt_strategy::fetch;
use molt_strategy::zip::Archive;
use serde::Serialize;
use serde_json::Value;

use crate::{Error, Result};

/// Inputs to [`assemble`].
#[derive(Debug, Clone, Copy)]
pub struct Options<'a> {
    /// Dossier workspace.
    pub workspace: &'a Path,
    /// Output directory for the Linux build.
    pub output: &'a Path,
    /// Unpacked Linux runtime to use instead of downloading one.
    pub runtime_dir: Option<&'a Path>,
    /// Allow downloading the runtime.
    pub fetch: bool,
    /// Assemble even if Windows-only native modules remain.
    pub allow_missing_native: bool,
}

/// What was assembled.
#[derive(Debug, Clone, Serialize)]
pub struct Assembled {
    /// Output directory.
    pub dir: PathBuf,
    /// Entry point relative to `dir`, for `molt bundle --exec`.
    pub exec: String,
    /// Application name, for `molt bundle --name`.
    pub name: String,
    /// Runtime and version.
    pub runtime: String,
    /// Windows-only native modules still in the build.
    pub unresolved: Vec<String>,
}

fn invalid(msg: impl Into<String>) -> Error {
    Error::Malformed(msg.into())
}

fn s<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    path.iter().try_fold(v, |acc, k| acc.get(k))?.as_str()
}

/// Builds the Linux program from a dossier.
///
/// # Errors
///
/// Returns an error if the dossier was not recovered as JavaScript, the
/// runtime is unknown or unavailable, a download fails verification, or
/// Windows-only native modules remain and are not allowed.
pub fn assemble(opts: &Options<'_>) -> Result<Assembled> {
    let dossier: Value = serde_json::from_slice(&fs::read(opts.workspace.join("dossier.json"))?)?;
    if s(&dossier, &["recovery", "kind"]) != Some("javascript") {
        return Err(invalid(
            "assemble handles programs recovered as JavaScript; port other programs by rewriting them from the dossier",
        ));
    }
    let id = s(&dossier, &["app", "id"]).ok_or_else(|| invalid("dossier has no app id"))?;
    let name = s(&dossier, &["app", "name"]).unwrap_or(id).to_owned();
    let runtime =
        s(&dossier, &["runtime", "name"]).ok_or_else(|| invalid("dossier names no runtime"))?;
    let version = s(&dossier, &["runtime", "version"])
        .ok_or_else(|| invalid("dossier names no runtime version"))?;
    if !version.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return Err(invalid("runtime version is not a plain version number"));
    }
    let source_dir =
        s(&dossier, &["recovery", "source_dir"]).ok_or_else(|| invalid("nothing was recovered"))?;
    let source = opts.workspace.join(source_dir);

    let unresolved: Vec<String> = dossier
        .pointer("/recovery/native_modules")
        .and_then(Value::as_array)
        .map(|mods| {
            mods.iter()
                .filter(|m| s(m, &["platform"]) == Some("windows"))
                .filter(|m| m.get("linux_build_present").and_then(Value::as_bool) != Some(true))
                .filter_map(|m| s(m, &["path"]).map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if !unresolved.is_empty() && !opts.allow_missing_native {
        return Err(invalid(format!(
            "Windows-only native modules must be replaced first: {}",
            unresolved.join(", ")
        )));
    }

    if opts.output.exists() {
        return Err(invalid(format!("{} already exists", opts.output.display())));
    }
    let lib = opts.output.join("lib").join(id);
    let bin = opts.output.join("bin");
    fs::create_dir_all(&lib)?;
    fs::create_dir_all(&bin)?;
    let wrapper = match runtime {
        "electron" => electron(opts, version, &source, &lib, id, &name)?,
        "bun" => {
            let entry =
                s(&dossier, &["recovery", "entry"]).ok_or_else(|| invalid("no entry module"))?;
            let args = s(&dossier, &["runtime", "args"]).unwrap_or("");
            bun(opts, version, &source, &lib, id, entry, args)?
        }
        other => return Err(invalid(format!("no assembler for the {other} runtime"))),
    };
    let exec = format!("bin/{id}");
    fs::write(bin.join(id), wrapper)?;
    fs::set_permissions(bin.join(id), fs::Permissions::from_mode(0o755))?;
    Ok(Assembled {
        dir: opts.output.to_path_buf(),
        exec,
        name,
        runtime: format!("{runtime} {version}"),
        unresolved,
    })
}

/// Unpacks a runtime archive: a local directory is copied, otherwise the
/// verified download is extracted.
fn runtime_files(
    opts: &Options<'_>,
    dest: &Path,
    base: &str,
    file: &str,
    sums: &str,
    key: &str,
) -> Result<()> {
    if let Some(dir) = opts.runtime_dir {
        molt_strategy::payload::copy_dir(dir, dest)?;
        return Ok(());
    }
    if !opts.fetch {
        return Err(invalid(format!(
            "the Linux runtime is needed: pass --fetch to download {file} (verified against {sums}), or --runtime with an unpacked copy"
        )));
    }
    let archive = fetch::fetch_verified(base, file, sums, key)?;
    let data = fs::read(&archive)?;
    Archive::open(&data)?.extract(dest)?;
    Ok(())
}

fn electron(
    opts: &Options<'_>,
    version: &str,
    source: &Path,
    lib: &Path,
    id: &str,
    name: &str,
) -> Result<String> {
    let file = "electron-v{V}-linux-x64.zip".replace("{V}", version);
    runtime_files(
        opts,
        lib,
        &format!("https://github.com/electron/electron/releases/download/v{version}/"),
        &file,
        "SHASUMS256.txt",
        &format!("electron-v{version}"),
    )?;
    if !lib.join("electron").is_file() {
        return Err(invalid("the runtime has no electron binary"));
    }
    // The SUID helper cannot work from a user-owned folder or an AppImage;
    // Chromium uses user namespaces instead, and the wrapper falls back to
    // --no-sandbox where those are disabled.
    let _ = fs::remove_file(lib.join("chrome-sandbox"));
    // Electron treats a binary named `electron` as a development run
    // (`app.isPackaged` is false); packaged apps carry their own name.
    fs::rename(lib.join("electron"), lib.join(id))?;
    let _ = fs::remove_file(lib.join("resources/default_app.asar"));
    molt_strategy::payload::copy_dir(source, &lib.join("resources/app"))?;
    let mut w = String::new();
    let _ = writeln!(
        w,
        "#!/bin/sh\n# Starts {} on Linux Electron {version}.\nset -eu",
        name.replace(['\n', '\r'], " ")
    );
    let _ = writeln!(
        w,
        "app=\"$(dirname -- \"$(readlink -f -- \"$0\")\")/../lib/{id}\""
    );
    w.push_str(
        "# Chromium's sandbox needs unprivileged user namespaces.\n\
         if [ \"$(cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null || echo 1)\" = 0 ] \\\n   \
         || [ \"$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)\" = 1 ]; then\n  \
         set -- --no-sandbox \"$@\"\n\
         fi\n\
         ",
    );
    let _ = writeln!(w, "exec \"$app/{id}\" \"$@\"");
    Ok(w)
}

fn bun(
    opts: &Options<'_>,
    version: &str,
    source: &Path,
    lib: &Path,
    id: &str,
    entry: &str,
    args: &str,
) -> Result<String> {
    runtime_files(
        opts,
        &lib.join("runtime"),
        &format!("https://github.com/oven-sh/bun/releases/download/bun-v{version}/"),
        "bun-linux-x64.zip",
        "SHASUMS256.txt",
        &format!("bun-v{version}"),
    )?;
    let binary = ["runtime/bun-linux-x64/bun", "runtime/bun"]
        .iter()
        .map(|p| lib.join(p))
        .find(|p| p.is_file())
        .ok_or_else(|| invalid("the runtime has no bun binary"))?;
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755))?;
    let rel_bin = binary
        .strip_prefix(lib)
        .map_err(|_| invalid("bad runtime path"))?;
    molt_strategy::payload::copy_dir(source, &lib.join("app"))?;
    let script = if Path::new(entry).extension().is_some() {
        entry.to_owned()
    } else {
        format!("{entry}.js")
    };
    // Baked-in arguments end with "--", which separates them from the
    // program's own; the script path takes that place here.
    let flags: Vec<String> = args
        .split_whitespace()
        .filter(|a| *a != "--")
        .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
        .collect();
    let mut w = String::from("#!/bin/sh\nset -eu\n");
    let _ = writeln!(
        w,
        "app=\"$(dirname -- \"$(readlink -f -- \"$0\")\")/../lib/{id}\""
    );
    let _ = writeln!(
        w,
        "exec \"$app/{}\" {}\"$app/app/{}\" \"$@\"",
        rel_bin.display(),
        flags.iter().fold(String::new(), |mut acc, f| {
            acc.push_str(f);
            acc.push(' ');
            acc
        }),
        script.replace('"', "")
    );
    Ok(w)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::fs;
    use std::path::Path;

    use super::{Options, assemble};

    fn workspace(dir: &Path, kind: &str, runtime: &str, native: &str) {
        fs::create_dir_all(dir.join("source/app/src")).unwrap();
        fs::write(
            dir.join("source/app/package.json"),
            r#"{"main":"src/main.js"}"#,
        )
        .unwrap();
        fs::write(dir.join("source/app/src/main.js"), "console.log('hi')").unwrap();
        let dossier = format!(
            r#"{{"app":{{"id":"chat","name":"Chat"}},
               "runtime":{runtime},
               "recovery":{{"kind":"{kind}","source_dir":"source/app","entry":"src/main.js",
                            "native_modules":[{native}]}}}}"#
        );
        fs::write(dir.join("dossier.json"), dossier).unwrap();
    }

    fn fake_electron(dir: &Path) {
        fs::create_dir_all(dir.join("resources")).unwrap();
        fs::write(dir.join("electron"), "#!/bin/sh\n").unwrap();
        fs::write(dir.join("chrome-sandbox"), "").unwrap();
        fs::write(dir.join("resources/default_app.asar"), "").unwrap();
    }

    #[test]
    fn assembles_electron_apps() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        workspace(
            &ws,
            "javascript",
            r#"{"name":"electron","version":"43.6.0"}"#,
            "",
        );
        let rt = tmp.path().join("rt");
        fake_electron(&rt);
        let out = tmp.path().join("out");
        let a = assemble(&Options {
            workspace: &ws,
            output: &out,
            runtime_dir: Some(&rt),
            fetch: false,
            allow_missing_native: false,
        })
        .unwrap();
        assert_eq!(a.exec, "bin/chat");
        assert_eq!(a.runtime, "electron 43.6.0");
        assert!(out.join("lib/chat/chat").is_file());
        assert!(!out.join("lib/chat/electron").exists());
        assert!(!out.join("lib/chat/chrome-sandbox").exists());
        assert!(!out.join("lib/chat/resources/default_app.asar").exists());
        assert!(out.join("lib/chat/resources/app/src/main.js").is_file());
        let wrapper = fs::read_to_string(out.join("bin/chat")).unwrap();
        assert!(wrapper.contains("exec \"$app/chat\" \"$@\""));
        assert!(wrapper.contains("--no-sandbox"));
        let st = std::process::Command::new("sh")
            .arg("-n")
            .arg(out.join("bin/chat"))
            .status()
            .unwrap();
        assert!(st.success());
    }

    #[test]
    fn refuses_unresolved_native_modules_and_non_javascript() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        workspace(
            &ws,
            "javascript",
            r#"{"name":"electron","version":"43.6.0"}"#,
            r#"{"path":"x.node","platform":"windows","linux_build_present":false}"#,
        );
        let rt = tmp.path().join("rt");
        fake_electron(&rt);
        let opts = |out| Options {
            workspace: &ws,
            output: out,
            runtime_dir: Some(&rt),
            fetch: false,
            allow_missing_native: false,
        };
        let (o1, o2, o3) = (
            tmp.path().join("o1"),
            tmp.path().join("o2"),
            tmp.path().join("o3"),
        );
        let err = assemble(&opts(&o1)).unwrap_err().to_string();
        assert!(err.contains("x.node"), "{err}");
        let allowed = Options {
            allow_missing_native: true,
            ..opts(&o2)
        };
        assert_eq!(assemble(&allowed).unwrap().unresolved, ["x.node"]);

        let ws2 = tmp.path().join("ws2");
        workspace(&ws2, "native", "null", "");
        let err = assemble(&Options {
            workspace: &ws2,
            ..opts(&o3)
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("JavaScript"));
    }

    #[test]
    fn assembles_bun_programs_with_their_flags() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        workspace(
            &ws,
            "javascript",
            r#"{"name":"bun","version":"1.4.4","args":"--smol --user-agent=x/1 --"}"#,
            "",
        );
        let rt = tmp.path().join("rt");
        fs::create_dir_all(rt.join("bun-linux-x64")).unwrap();
        fs::write(rt.join("bun-linux-x64/bun"), "#!/bin/sh\n").unwrap();
        let out = tmp.path().join("out");
        assemble(&Options {
            workspace: &ws,
            output: &out,
            runtime_dir: Some(&rt),
            fetch: false,
            allow_missing_native: false,
        })
        .unwrap();
        let wrapper = fs::read_to_string(out.join("bin/chat")).unwrap();
        assert!(
            wrapper.contains("exec \"$app/runtime/bun-linux-x64/bun\" '--smol' '--user-agent=x/1' \"$app/app/src/main.js\" \"$@\""),
            "{wrapper}"
        );
    }

    #[test]
    fn without_fetch_or_runtime_it_explains() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        workspace(
            &ws,
            "javascript",
            r#"{"name":"electron","version":"43.6.0"}"#,
            "",
        );
        let err = assemble(&Options {
            workspace: &ws,
            output: &tmp.path().join("o"),
            runtime_dir: None,
            fetch: false,
            allow_missing_native: false,
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("--fetch"), "{err}");
    }
}
