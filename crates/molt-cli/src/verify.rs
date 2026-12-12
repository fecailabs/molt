//! `molt verify`.
//!
//! Static checks confirm the bundle is complete and its runtime is
//! installed. The smoke test then starts the launcher with a time limit:
//! a program that keeps running or exits cleanly passes, one that prints a
//! known fatal error or exits with an error fails.

use std::fs;
use std::io::Write;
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

use crate::display::{self, VirtualDisplay};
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
    #[serde(skip_serializing_if = "Option::is_none")]
    screenshot: Option<&'a str>,
}

#[derive(Serialize)]
struct Subject<'a> {
    bundle: &'a str,
}

pub(crate) struct Options<'a> {
    pub(crate) bundle: &'a Path,
    pub(crate) timeout: Duration,
    pub(crate) static_only: bool,
    pub(crate) visible: bool,
    pub(crate) screenshot: Option<&'a Path>,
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
            return finish(opts, &checks, None, out);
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
    let mut screenshot = None;
    if opts.static_only {
        checks.push(Check {
            name: "smoke-test",
            status: Status::Skip,
            detail: "skipped (--static)".into(),
        });
    } else if ready {
        let (result, shot) = smoke_test(&launcher, &meta, opts);
        checks.push(result);
        screenshot = shot;
    } else {
        checks.push(Check {
            name: "smoke-test",
            status: Status::Skip,
            detail: "skipped because a static check failed".into(),
        });
    }
    finish(opts, &checks, screenshot.as_deref(), out)
}

fn finish(
    opts: &Options<'_>,
    checks: &[Check],
    screenshot: Option<&str>,
    out: &mut impl Write,
) -> Result<bool> {
    let passed = checks.iter().all(|c| c.status != Status::Fail);
    if opts.json {
        let bundle = opts.bundle.display().to_string();
        report::json(
            out,
            "verify",
            &Subject { bundle: &bundle },
            &Verdict {
                passed,
                checks,
                screenshot,
            },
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
        if let Some(path) = screenshot {
            writeln!(out, "shot  {path}")?;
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

/// Result of the smoke test and the screenshot it saved, if any.
fn smoke_test(launcher: &Path, meta: &BundleMeta, opts: &Options<'_>) -> (Check, Option<String>) {
    let name = "smoke-test";
    let data_home = match tempfile::Builder::new().prefix("molt-verify-").tempdir() {
        Ok(d) => d,
        Err(e) => {
            let detail = format!("cannot create a scratch data directory: {e}");
            return (check(name, Status::Warn, detail), None);
        }
    };
    // GUI programs get a private X server so nothing opens on the user's
    // screen and the window can be captured.
    let display = (meta.gui && !opts.visible)
        .then(VirtualDisplay::start)
        .flatten();
    let mut cmd = Command::new(launcher);
    if let Some(d) = &display {
        // Chromium picks Wayland when the session says so, even without a
        // Wayland socket; the private server is X11.
        cmd.env("DISPLAY", d.name())
            .env("XDG_SESSION_TYPE", "x11")
            .env_remove("WAYLAND_DISPLAY");
    }
    cmd.args(opts.args)
        .env("XDG_DATA_HOME", data_home.path())
        .stdin(Stdio::null())
        .process_group(0);
    let shot = opts
        .screenshot
        .map_or_else(|| data_home.path().join("screen.png"), Path::to_path_buf);
    let mut captured = false;
    let outcome = match supervise(&mut cmd, data_home.path(), opts.timeout, &mut || {
        if let Some(d) = &display {
            captured = d.screenshot(&shot);
        }
    }) {
        Ok(o) => o,
        Err(e) => {
            let detail = format!("could not start the launcher: {e}");
            return (check(name, Status::Fail, detail), None);
        }
    };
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
    drop(display);
    let mut result = judge(
        &outcome,
        fatal_patterns(&meta.runner),
        opts.timeout,
        meta.gui,
    );
    if meta.gui && !opts.visible && outcome.timed_out && !captured {
        result
            .detail
            .push_str("; no screenshot (Xvfb or ImageMagick import is missing)");
    }
    if captured && result.status == Status::Pass && display::is_blank(&shot) == Some(true) {
        result.status = Status::Warn;
        result
            .detail
            .push_str("; the screen stayed blank, so the window may not have drawn");
    }
    let saved = (captured && opts.screenshot.is_some()).then(|| shot.display().to_string());
    (result, saved)
}

fn check(name: &'static str, status: Status, detail: String) -> Check {
    Check {
        name,
        status,
        detail,
    }
}

struct Outcome {
    exit: Option<i32>,
    timed_out: bool,
    stdout: String,
    stderr: String,
}

/// Reads at most [`MAX_OUTPUT`] bytes of a captured stream, keeping the end.
fn tail_of(path: &Path) -> String {
    let data = fs::read(path).unwrap_or_default();
    let start = data.len().saturating_sub(MAX_OUTPUT);
    String::from_utf8_lossy(data.get(start..).unwrap_or_default()).into_owned()
}

/// Waits for the program, stopping it after `timeout`. Output goes to
/// files rather than pipes: Windows programs under Wine (Node.js among
/// them) cannot always use pipe handles as their standard streams.
fn supervise(
    cmd: &mut Command,
    logs: &Path,
    timeout: Duration,
    before_kill: &mut dyn FnMut(),
) -> std::io::Result<Outcome> {
    let out_path = logs.join("stdout.log");
    let err_path = logs.join("stderr.log");
    let mut child = cmd
        .stdout(fs::File::create(&out_path)?)
        .stderr(fs::File::create(&err_path)?)
        .spawn()?;
    let start = Instant::now();
    let mut timed_out = false;
    let exit = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) if start.elapsed() >= timeout => {
                timed_out = true;
                before_kill();
                kill_group(&child);
                let _ = child.wait();
                break None;
            }
            Ok(None) => thread::sleep(Duration::from_millis(100)),
            Err(_) => break None,
        }
    };
    Ok(Outcome {
        exit,
        timed_out,
        stdout: tail_of(&out_path),
        stderr: tail_of(&err_path),
    })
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
