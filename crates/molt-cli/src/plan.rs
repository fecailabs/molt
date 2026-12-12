//! `molt plan`.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result};
use molt_detect::{Analysis, analyze};
use molt_pe::Image;
use molt_strategy::{Environment, Phase, Plan, Subject, plan};
use serde::Serialize;

use crate::input::{Input, InputInfo};
use crate::report;

/// Exit status when the input cannot be converted.
pub(crate) const EXIT_BLOCKED: u8 = 3;

#[derive(Serialize)]
pub(crate) struct PlanReport<'a> {
    pub(crate) analysis: &'a Analysis,
    pub(crate) plan: &'a Plan,
}

/// Loads, parses and analyses the input, then hands everything to `f`.
pub(crate) fn with_subject<T>(
    path: &Path,
    app_dir: Option<&Path>,
    f: impl FnOnce(&Subject<'_>, &Input, InputInfo) -> Result<T>,
) -> Result<T> {
    let input = Input::load(path)?;
    let image = Image::parse(&input.data)
        .with_context(|| format!("{} is not a valid PE image", path.display()))?;
    let analysis = analyze(&image);
    let env = Environment::probe();
    let subject = Subject {
        path,
        image: &image,
        analysis: &analysis,
        env: &env,
        app_dir,
    };
    let info = input.info();
    f(&subject, &input, info)
}

/// Runs `molt plan`; returns `true` when the input is convertible.
pub(crate) fn run(
    path: &Path,
    app_dir: Option<&Path>,
    json: bool,
    out: &mut impl Write,
) -> Result<bool> {
    with_subject(path, app_dir, |subject, _, info| {
        let p = plan(subject);
        let convertible = !p.candidates.is_empty();
        if json {
            report::json(
                out,
                "plan",
                &info,
                &PlanReport {
                    analysis: subject.analysis,
                    plan: &p,
                },
            )?;
        } else {
            text(out, subject.analysis, &p)?;
        }
        Ok(convertible)
    })
}

pub(crate) fn text(out: &mut impl Write, a: &Analysis, p: &Plan) -> Result<()> {
    writeln!(out, "program     {} ({})", p.app.name, p.app.id)?;
    if let Some(v) = &p.app.version {
        writeln!(out, "version     {v}")?;
    }
    writeln!(
        out,
        "machine     {}{}",
        a.machine,
        if a.gui { ", gui" } else { ", console" }
    )?;
    for d in &a.detections {
        writeln!(
            out,
            "class       {}/{} ({}): {}",
            d.family,
            d.variant,
            d.confidence,
            d.evidence.join("; ")
        )?;
        for (k, v) in &d.details {
            writeln!(out, "              {k} = {v}")?;
        }
    }
    for t in &a.toolchains {
        let version = t
            .version
            .as_deref()
            .map(|v| format!(" {v}"))
            .unwrap_or_default();
        writeln!(out, "toolchain   {}{version}", t.name)?;
    }
    if !a.graphics.is_empty() {
        let names: Vec<String> = a
            .graphics
            .iter()
            .map(|g| format!("{g:?}").to_ascii_lowercase())
            .collect();
        writeln!(out, "graphics    {}", names.join(", "))?;
    }
    if let Some(p) = a.packer {
        writeln!(out, "packer      {p}")?;
    }
    for b in &a.blockers {
        writeln!(out, "BLOCKED     {}: {}", b.code, b.message)?;
    }
    for w in &a.warnings {
        writeln!(out, "warning     {}: {}", w.code, w.message)?;
    }
    for r in &p.rejected {
        writeln!(out, "declined    {}: {}", r.strategy, r.reason)?;
    }
    if p.candidates.is_empty() {
        writeln!(out, "\nno strategy can convert this program")?;
        return Ok(());
    }
    writeln!(out, "\nstrategies (first is used)")?;
    for (i, c) in p.candidates.iter().enumerate() {
        writeln!(
            out,
            "  {}. {:<12} [{}] {}",
            i.saturating_add(1),
            c.strategy,
            c.tier,
            c.summary
        )?;
        for r in &c.requires {
            writeln!(
                out,
                "       needs {} at {} time: {}{}",
                r.tool,
                match r.phase {
                    Phase::Convert => "convert",
                    Phase::Run => "run",
                },
                r.purpose,
                if r.available { "" } else { " (not installed)" }
            )?;
        }
        for n in &c.notes {
            writeln!(out, "       note: {n}")?;
        }
    }
    Ok(())
}
