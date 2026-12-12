//! `molt convert`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use molt_pack::{Bundle, BundleSpec, Source, payload_dir};
use molt_strategy::{Candidate, PayloadInfo, Phase, Plan, Subject, by_id, plan};
use serde::Serialize;

use crate::input::{Input, InputInfo};
use crate::plan::with_subject;
use crate::report;

pub(crate) struct Options<'a> {
    pub(crate) input: &'a Path,
    pub(crate) output: &'a Path,
    pub(crate) app_dir: Option<&'a Path>,
    pub(crate) strategy: Option<&'a str>,
    pub(crate) overwrite: bool,
    pub(crate) json: bool,
}

#[derive(Serialize)]
struct ConvertReport<'a> {
    strategy: &'a Candidate,
    bundle: &'a Bundle,
    payload: &'a PayloadInfo,
    next_steps: &'a [String],
}

/// Outcome of a conversion attempt.
pub(crate) enum Outcome {
    Converted,
    Blocked(String),
}

pub(crate) fn run(opts: &Options<'_>, out: &mut impl Write) -> Result<Outcome> {
    with_subject(opts.input, opts.app_dir, |subject, input, info| {
        let p = plan(subject);
        if p.candidates.is_empty() {
            let reasons: Vec<String> = subject
                .analysis
                .blockers
                .iter()
                .map(|b| format!("{}: {}", b.code, b.message))
                .collect();
            return Ok(Outcome::Blocked(reasons.join("; ")));
        }
        let candidate = select(&p, opts.strategy)?;

        let dest = opts.output.join(&p.app.id);
        check_destination(&dest, opts.overwrite)?;
        fs::create_dir_all(opts.output)
            .with_context(|| format!("cannot create {}", opts.output.display()))?;
        let staging = opts
            .output
            .join(format!(".{}.molt-{}", p.app.id, std::process::id()));
        if staging.exists() {
            fs::remove_dir_all(&staging)?;
        }

        let (mut bundle, payload) =
            match build(opts, subject, input, &info, &p, candidate, &staging) {
                Ok(v) => v,
                Err(e) => {
                    let _ = fs::remove_dir_all(&staging);
                    return Err(e);
                }
            };
        if dest.exists() {
            fs::remove_dir_all(&dest)?;
        }
        fs::rename(&staging, &dest)
            .with_context(|| format!("cannot move bundle into {}", dest.display()))?;
        relocate(&mut bundle, &staging, &dest);

        let next_steps = vec![
            format!("run it: {}", bundle.launcher.display()),
            format!("install for this user: {}", bundle.install.display()),
            format!("check it: molt verify {}", dest.display()),
        ];
        if opts.json {
            let r = ConvertReport {
                strategy: candidate,
                bundle: &bundle,
                payload: &payload,
                next_steps: &next_steps,
            };
            report::json(out, "convert", &info, &r)?;
        } else {
            text(out, &p.app.name, candidate, &dest, &payload, &next_steps)?;
        }
        Ok(Outcome::Converted)
    })
}

fn build(
    opts: &Options<'_>,
    subject: &Subject<'_>,
    input: &Input,
    info: &InputInfo,
    p: &Plan,
    candidate: &Candidate,
    staging: &Path,
) -> Result<(Bundle, PayloadInfo)> {
    let strategy = by_id(candidate.strategy)
        .ok_or_else(|| anyhow!("unknown strategy `{}`", candidate.strategy))?;
    let (launch, payload) = strategy
        .prepare(subject, &payload_dir(staging))
        .with_context(|| format!("strategy `{}` failed", candidate.strategy))?;
    let spec = BundleSpec {
        app: &p.app,
        source: Source {
            file: opts
                .input
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default(),
            sha256: info.sha256.clone(),
            size: input.data.len(),
        },
        strategy: candidate.strategy,
        classification: subject
            .analysis
            .primary()
            .map(|d| format!("{}/{}", d.family, d.variant))
            .unwrap_or_default(),
        launch: &launch,
        payload: &payload,
        icon: payload
            .icon
            .clone()
            .or_else(|| subject.image.icon().ok().flatten()),
    };
    let bundle = molt_pack::write(staging, &spec)?;
    Ok((bundle, payload))
}

fn select<'p>(p: &'p Plan, wanted: Option<&str>) -> Result<&'p Candidate> {
    let candidate = match wanted {
        Some(id) => p.candidates.iter().find(|c| c.strategy == id).ok_or_else(|| {
            anyhow!("strategy `{id}` does not apply to this program; run `molt plan` to see the options")
        })?,
        None => p.chosen().ok_or_else(|| anyhow!("no strategy applies"))?,
    };
    if !candidate.can_convert() {
        let missing: Vec<&str> = candidate
            .requires
            .iter()
            .filter(|r| !r.available && r.phase == Phase::Convert)
            .map(|r| r.tool)
            .collect();
        bail!(
            "strategy `{}` needs {} to convert; install it or pick another strategy",
            candidate.strategy,
            missing.join(", ")
        );
    }
    Ok(candidate)
}

fn text(
    out: &mut impl Write,
    name: &str,
    candidate: &Candidate,
    dest: &Path,
    payload: &PayloadInfo,
    next_steps: &[String],
) -> Result<()> {
    writeln!(out, "converted {name} with `{}`", candidate.strategy)?;
    writeln!(out, "bundle      {}", dest.display())?;
    writeln!(
        out,
        "payload     {} file(s){}: {}",
        payload.files,
        if payload.whole_directory {
            ", whole directory"
        } else {
            ""
        },
        payload.reason
    )?;
    for link in &payload.skipped_links {
        writeln!(out, "skipped     symbolic link {link}")?;
    }
    for r in candidate.requires.iter().filter(|r| !r.available) {
        writeln!(out, "missing     {} ({})", r.tool, r.purpose)?;
    }
    for step in next_steps {
        writeln!(out, "next        {step}")?;
    }
    Ok(())
}

/// Refuses to replace anything that is not a previous molt bundle.
fn check_destination(dest: &Path, overwrite: bool) -> Result<()> {
    if !dest.exists() {
        return Ok(());
    }
    if !overwrite {
        bail!(
            "{} already exists; pass --overwrite to replace it",
            dest.display()
        );
    }
    if !dest.join("molt.json").is_file() {
        bail!(
            "{} exists and is not a molt bundle; refusing to replace it",
            dest.display()
        );
    }
    Ok(())
}

fn relocate(bundle: &mut Bundle, from: &Path, to: &Path) {
    let fix = |p: &mut PathBuf| {
        if let Ok(rel) = p.strip_prefix(from) {
            *p = if rel.as_os_str().is_empty() {
                to.to_path_buf()
            } else {
                to.join(rel)
            };
        }
    };
    fix(&mut bundle.root);
    fix(&mut bundle.launcher);
    fix(&mut bundle.install);
    if let Some(icon) = bundle.icon_png.as_mut() {
        fix(icon);
    }
}
