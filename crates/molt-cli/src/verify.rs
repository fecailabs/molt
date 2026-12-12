//! `molt verify`.
//!
//! Static checks confirm the bundle is complete and its runtime is
//! installed. The smoke test then starts the launcher with a time limit:
//! a program that keeps running or exits cleanly passes, one that prints a
//! known fatal error or exits with an error fails.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use molt_pack::BundleMeta;
use molt_strategy::Environment;
use serde::Serialize;
use serde_json::Value;

use crate::report;

/// Exit status when a check fails.
pub(crate) const EXIT_FAILED: u8 = 4;
/// Output kept from the program, per stream.
const MAX_OUTPUT: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Status {
    Pass,
    Warn,
    Fail,
    Skip,
}

#[derive(Debug, Serialize)]
struct Check {
    name: &'static str,
    status: Status,
    detail: String,
}

#[derive(Serialize)]
struct Verdict<'a> {
    passed: bool,
    checks: &'a [Check],
}

#[derive(Serialize)]
struct Subject<'a> {
    bundle: &'a str,
}

pub(crate) struct Options<'a> {
    pub(crate) bundle: &'a Path,
    pub(crate) timeout: Duration,
    pub(crate) static_only: bool,
    pub(crate) args: &'a [String],
    pub(crate) json: bool,
}

/// Runs every check; returns whether all of them passed.
pub(crate) fn run(opts: &Options<'_>, out: &mut impl Write) -> Result<bool> {
    let mut checks = Vec::new();
    let meta = match BundleMeta::read(opts.bundle) {
        Ok(m) => m,
        Err(e) => {
            checks.push(Check {
                name: "manifest",
                status: Status::Fail,
                detail: e.to_string(),
            });
            return finish(opts, &checks, out);
        }
    };
    checks.push(Check {
        name: "manifest",
        status: Status::Pass,
        detail: format!("{} ({}), runner {}", meta.name, meta.id, meta.runner),
    });
    let manifest: Value = serde_json::from_slice(&fs::read(opts.bundle.join("molt.json"))?)?;
    let launcher = opts.bundle.join("bin").join(&meta.id);
    checks.push(check_launcher(&launcher));
    checks.push(check_program(opts.bundle, &manifest));
    let env = Environment::probe();
    checks.extend(check_runtime(&meta, &env));

    let ready = checks.iter().all(|c| c.status != Status::Fail);
    if opts.static_only {
        checks.push(Check {
            name: "smoke-test",
            status: Status::Skip,
            detail: "skipped (--static)".into(),
        });
    } else if ready {
        checks.push(smoke_test(&launcher, &meta, &env, opts));
    } else {
        checks.push(Check {
            name: "smoke-test",
            status: Status::Skip,
            detail: "skipped because a static check failed".into(),
        });
    }
    finish(opts, &checks, out)
}

fn finish(opts: &Options<'_>, checks: &[Check], out: &mut impl Write) -> Result<bool> {
    let passed = checks.iter().all(|c| c.status != Status::Fail);
    if opts.json {
        let bundle = opts.bundle.display().to_string();
        report::json(
            out,
            "verify",
            &Subject { bundle: &bundle },
            &Verdict { passed, checks },
        )?;
    } else {
        for c in checks {
            let tag = match c.status {
                Status::Pass => "ok  ",
                Status::Warn => "warn",
                Status::Fail => "FAIL",
                Status::Skip => "skip",
            };
            writeln!(out, "{tag}  {:<12} {}", c.name, c.detail)?;
        }
        writeln!(
            out,
            "{}",
            if passed {
                "verified"
            } else {
                "verification failed"
            }
        )?;
    }
    Ok(passed)
}

fn check_launcher(launcher: &Path) -> Check {
    let name = "launcher";
    let Ok(meta) = fs::metadata(launcher) else {
        return Check {
            name,
            status: Status::Fail,
            detail: format!("{} is missing", launcher.display()),
        };
    };
    if meta.permissions().mode() & 0o111 == 0 {
        return Check {
            name,
            status: Status::Fail,
            detail: "launcher is not executable".into(),
        };
    }
    match Command::new("sh").arg("-n").arg(launcher).output() {
        Ok(o) if o.status.success() => Check {
            name,
            status: Status::Pass,
            detail: "present, executable, valid shell syntax".into(),
        },
        Ok(o) => Check {
            name,
            status: Status::Fail,
            detail: format!(
                "syntax error: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            ),
        },
        Err(e) => Check {
            name,
            status: Status::Warn,
            detail: format!("could not run sh -n: {e}"),
        },
    }
}

fn check_program(bundle: &Path, manifest: &Value) -> Check {
    let launch = &manifest["launch"];
    let workdir = launch["workdir"].as_str().unwrap_or("");
    let program = launch["program"].as_str().unwrap_or("");
    let path: PathBuf = [
        bundle.join("payload"),
        PathBuf::from(workdir),
        PathBuf::from(program),
    ]
    .iter()
    .collect();
    if program.is_empty() || !path.exists() {
        return Check {
            name: "payload",
            status: Status::Fail,
            detail: format!("{} is missing", path.display()),
        };
    }
    Check {
        name: "payload",
        status: Status::Pass,
        detail: format!("{} present", Path::new(workdir).join(program).display()),
    }
}

/// Executables the runner needs, with a reason.
/// Tools that improve the result but are not needed to start.
fn optional_tools(meta: &BundleMeta) -> Vec<(String, &'static str)> {
    let d = &meta.runner_details;
    if meta.runner == "wine"
        && d.get("verbs")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
    {
        vec![(
            "winetricks".into(),
            "installs the recommended prefix components",
        )]
    } else {
        Vec::new()
    }
}

fn runtime_tools(meta: &BundleMeta) -> Vec<(String, &'static str)> {
    let d = &meta.runner_details;
    let flag = |k: &str| d.get(k).and_then(Value::as_bool).unwrap_or(false);
    match meta.runner.as_str() {
        "wine" if flag("proton") => vec![("umu-run".into(), "runs Proton")],
        "wine" => {
            let mut v = vec![("wine".into(), "runs the program")];
            if d.get("verbs")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
            {
                v.push(("winetricks".into(), "prepares the prefix"));
            }
            v
        }
        "dotnet" => vec![("dotnet".into(), "runs the app")],
        "mono" => vec![("mono".into(), "runs the assembly")],
        "electron" if d.get("bundled").is_some_and(|b| !b.is_null()) => Vec::new(),
        "electron" => vec![("electron".into(), "runs the app")],
        "python" => {
            let v = d.get("version").and_then(Value::as_str).unwrap_or("3");
            vec![(format!("python{v}"), "runs the bytecode")]
        }
        "java" => vec![("java".into(), "runs the JAR")],
        "engine" => vec![(
            d.get("binary")
                .and_then(Value::as_str)
                .unwrap_or("engine")
                .to_owned(),
            "runs the game data",
        )],
        _ => Vec::new(),
    }
}

fn on_path(tool: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|p| {
        std::env::split_paths(&p).any(|d| {
            fs::metadata(d.join(tool))
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
    })
}

fn check_runtime(meta: &BundleMeta, env: &Environment) -> Vec<Check> {
    let required = runtime_tools(meta).into_iter().map(|t| (t, Status::Fail));
    let optional = optional_tools(meta).into_iter().map(|t| (t, Status::Warn));
    required
        .chain(optional)
        .map(|((tool, why), missing)| {
            let found = env.has(&tool) || on_path(&tool);
            Check {
                name: "runtime",
                status: if found { Status::Pass } else { missing },
                detail: if found {
                    format!("{tool} found ({why})")
                } else {
                    format!("{tool} is not installed; it {why}")
                },
            }
        })
        .collect()
}

/// Output lines that mean the program did not start properly.
fn fatal_patterns(runner: &str) -> &'static [&'static str] {
    match runner {
        "wine" => &[
            "Unhandled page fault",
            "Unhandled exception",
            "err:module:import_dll",
            "could not load kernel32.dll",
            "wine: could not load",
            "wine client error",
        ],
        "python" => &[
            "Traceback (most recent call last)",
            "this program was built for Python",
        ],
        "java" => &[
            "Exception in thread \"main\"",
            "UnsupportedClassVersionError",
            "Error: Could not find or load main class",
            "Error: Unable to access jarfile",
        ],
        "dotnet" => &[
            "You must install or update .NET",
            "Unhandled exception.",
            "The application to execute does not exist",
        ],
        "mono" => &["Unhandled Exception:", "Cannot open assembly"],
        "electron" => &["Error: Cannot find module", "Uncaught Exception"],
        _ => &[],
    }
}

fn smoke_test(launcher: &Path, meta: &BundleMeta, env: &Environment, opts: &Options<'_>) -> Check {
    let name = "smoke-test";
    let data_home = match tempfile::Builder::new().prefix("molt-verify-").tempdir() {
        Ok(d) => d,
        Err(e) => {
            return Check {
                name,
                status: Status::Warn,
                detail: format!("cannot create a scratch data directory: {e}"),
            };
        }
    };
    let headless =
        std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none();
    let mut cmd = if meta.gui && headless && env.has("xvfb-run") {
        let mut c = Command::new("xvfb-run");
        c.arg("-a").arg(launcher);
        c
    } else {
        Command::new(launcher)
    };
    cmd.args(opts.args)
        .env("XDG_DATA_HOME", data_home.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return Check {
                name,
                status: Status::Fail,
                detail: format!("could not start the launcher: {e}"),
            };
        }
    };
    let outcome = supervise(child, opts.timeout);
    if meta.runner == "wine" {
        // Stop the Wine server of the scratch prefix.
        let _ = Command::new("wineserver")
            .arg("-k")
            .env(
                "WINEPREFIX",
                data_home.path().join("molt").join(&meta.id).join("prefix"),
            )
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    judge(
        &outcome,
        fatal_patterns(&meta.runner),
        opts.timeout,
        meta.gui,
    )
}

struct Outcome {
    exit: Option<i32>,
    timed_out: bool,
    stdout: String,
    stderr: String,
}

fn drain(mut r: impl Read + Send + 'static) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0_u8; 8192];
        while let Ok(n) = r.read(&mut chunk) {
            if n == 0 {
                break;
            }
            if buf.len() < MAX_OUTPUT {
                buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
            }
        }
        buf
    })
}

fn supervise(mut child: Child, timeout: Duration) -> Outcome {
    let stdout = child.stdout.take().map(drain);
    let stderr = child.stderr.take().map(drain);
    let start = Instant::now();
    let mut timed_out = false;
    let exit = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) if start.elapsed() >= timeout => {
                timed_out = true;
                kill_group(&child);
                let _ = child.wait();
                break None;
            }
            Ok(None) => thread::sleep(Duration::from_millis(100)),
            Err(_) => break None,
        }
    };
    let collect = |h: Option<thread::JoinHandle<Vec<u8>>>| {
        h.and_then(|h| h.join().ok())
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default()
    };
    Outcome {
        exit,
        timed_out,
        stdout: collect(stdout),
        stderr: collect(stderr),
    }
}

/// Terminates the launcher's process group, then kills what is left.
fn kill_group(child: &Child) {
    let group = format!("-{}", child.id());
    let _ = Command::new("kill").args(["-TERM", "--", &group]).status();
    thread::sleep(Duration::from_millis(500));
    let _ = Command::new("kill").args(["-KILL", "--", &group]).status();
}

fn judge(o: &Outcome, fatal: &[&str], timeout: Duration, gui: bool) -> Check {
    let name = "smoke-test";
    if let Some(line) = o
        .stdout
        .lines()
        .chain(o.stderr.lines())
        .find(|l| fatal.iter().any(|p| l.contains(p)))
    {
        return Check {
            name,
            status: Status::Fail,
            detail: format!("fatal output: {}", line.trim()),
        };
    }
    let last_line = |s: &str| {
        s.lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .map(|l| l.trim().to_owned())
    };
    let last = last_line(&o.stdout)
        .or_else(|| last_line(&o.stderr))
        .unwrap_or_default();
    match (o.timed_out, o.exit) {
        (true, _) => Check {
            name,
            status: Status::Pass,
            detail: format!(
                "still running after {}s{}",
                timeout.as_secs(),
                if gui {
                    ""
                } else {
                    " (a console program may be waiting for input)"
                }
            ),
        },
        (false, Some(0)) => Check {
            name,
            status: Status::Pass,
            detail: "exited cleanly".into(),
        },
        (false, Some(code)) if !gui => Check {
            name,
            status: Status::Warn,
            detail: format!(
                "exited with status {code}; console programs may do this without arguments. Last output: {last}"
            ),
        },
        (false, code) => Check {
            name,
            status: Status::Fail,
            detail: format!(
                "exited early with status {}. Last output: {last}",
                code.map_or_else(|| "signal".to_owned(), |c| c.to_string())
            ),
        },
    }
}

/// Whether a bundle path looks right before running anything.
pub(crate) fn check_bundle(path: &Path) -> Result<()> {
    fs::metadata(path.join("molt.json"))
        .with_context(|| format!("{} is not a molt bundle", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Outcome, Status, fatal_patterns, judge};

    fn outcome(exit: Option<i32>, timed_out: bool, output: &str) -> Outcome {
        Outcome {
            exit,
            timed_out,
            stdout: String::new(),
            stderr: output.into(),
        }
    }

    #[test]
    fn judges_outcomes() {
        let t = Duration::from_secs(5);
        let wine = fatal_patterns("wine");
        assert_eq!(
            judge(&outcome(None, true, ""), wine, t, true).status,
            Status::Pass
        );
        assert_eq!(
            judge(&outcome(Some(0), false, "ok"), wine, t, true).status,
            Status::Pass
        );
        assert_eq!(
            judge(
                &outcome(Some(0), false, "wine: Unhandled page fault on read access"),
                wine,
                t,
                true
            )
            .status,
            Status::Fail
        );
        assert_eq!(
            judge(&outcome(Some(3), false, ""), wine, t, true).status,
            Status::Fail
        );
        assert_eq!(
            judge(&outcome(Some(3), false, ""), wine, t, false).status,
            Status::Warn
        );
        let py = fatal_patterns("python");
        assert_eq!(
            judge(
                &outcome(Some(1), false, "Traceback (most recent call last):"),
                py,
                t,
                false
            )
            .status,
            Status::Fail
        );
    }
}
