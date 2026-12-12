//! `molt bundle`: wraps a native Linux build (the result of a rewrite) in a
//! molt bundle so `molt package` can turn it into an AppImage, tarball or
//! Flatpak.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path};

use anyhow::{Context, Result, bail};
use molt_pack::{BundleSpec, Source, payload_dir};
use molt_strategy::{AppMeta, Launch, PayloadInfo, Runner, slug};
use serde::Serialize;

use crate::report;

pub(crate) struct Options<'a> {
    pub(crate) dir: &'a Path,
    pub(crate) exec: &'a str,
    pub(crate) name: &'a str,
    pub(crate) id: Option<&'a str>,
    pub(crate) version: Option<&'a str>,
    pub(crate) comment: Option<&'a str>,
    pub(crate) icon: Option<&'a Path>,
    pub(crate) console: bool,
    pub(crate) output: &'a Path,
    pub(crate) overwrite: bool,
    pub(crate) json: bool,
}

#[derive(Serialize)]
struct Subject<'a> {
    dir: &'a str,
}

/// What kind of file the entry point is.
fn entry_kind(path: &Path) -> Result<&'static str> {
    let mut head = [0_u8; 4];
    let n = fs::File::open(path)
        .with_context(|| format!("cannot open {}", path.display()))?
        .read(&mut head)?;
    match head.get(..n) {
        Some([0x7f, b'E', b'L', b'F']) => Ok("elf"),
        Some([b'#', b'!', ..]) => Ok("script"),
        Some([b'M', b'Z', ..]) => bail!(
            "{} is a Windows executable; molt bundle packages native Linux builds. Use `molt dossier` to rewrite it first",
            path.display()
        ),
        _ => bail!(
            "{} is neither an ELF binary nor a script with a #! line",
            path.display()
        ),
    }
}

fn copy_tree(src: &Path, dest: &Path) -> Result<usize> {
    use std::os::unix::fs::PermissionsExt;
    let mut n = 0_usize;
    fs::create_dir_all(dest)?;
    for e in fs::read_dir(src)? {
        let e = e?;
        let kind = e.file_type()?;
        let target = dest.join(e.file_name());
        if kind.is_dir() {
            n = n.saturating_add(copy_tree(&e.path(), &target)?);
        } else if kind.is_file() {
            fs::copy(e.path(), &target)?;
            let mode = e.metadata()?.permissions().mode();
            fs::set_permissions(
                &target,
                fs::Permissions::from_mode(if mode & 0o111 != 0 { 0o755 } else { 0o644 }),
            )?;
            n = n.saturating_add(1);
        }
    }
    Ok(n)
}

pub(crate) fn run(opts: &Options<'_>, out: &mut impl Write) -> Result<()> {
    let rel = Path::new(opts.exec);
    if rel.is_absolute() || rel.components().any(|c| !matches!(c, Component::Normal(_))) {
        bail!("--exec must be a path inside the build folder, like bin/app");
    }
    let entry = opts.dir.join(rel);
    let kind = entry_kind(&entry)?;
    // Names in other scripts have no ASCII form; fall back to the entry
    // point's file name.
    let id = opts
        .id
        .and_then(slug)
        .or_else(|| slug(opts.name))
        .or_else(|| rel.file_stem().and_then(|s| slug(&s.to_string_lossy())))
        .with_context(|| format!("cannot derive an id from {:?}; pass --id", opts.name))?;
    let root = opts.output.join(&id);
    if root.exists() {
        if !opts.overwrite {
            bail!(
                "{} already exists; pass --overwrite to replace it",
                root.display()
            );
        }
        if !root.join("molt.json").is_file() {
            bail!(
                "{} exists and is not a molt bundle; refusing to replace it",
                root.display()
            );
        }
        fs::remove_dir_all(&root)?;
    }

    let files = copy_tree(opts.dir, &payload_dir(&root))?;
    let app = AppMeta {
        id: id.clone(),
        name: opts.name.to_owned(),
        version: opts.version.map(str::to_owned),
        comment: opts.comment.map(str::to_owned),
        publisher: None,
        gui: !opts.console,
    };
    let (workdir, program) = molt_strategy::payload::split_exe(opts.exec);
    let launch = Launch {
        runner: Runner::Native,
        workdir,
        program,
        args: Vec::new(),
        env: BTreeMap::new(),
    };
    let payload = PayloadInfo {
        whole_directory: true,
        reason: format!("native Linux build ({kind})"),
        exe: opts.exec.to_owned(),
        files,
        skipped_links: Vec::new(),
        nested: None,
        icon: None,
    };
    let spec = BundleSpec {
        app: &app,
        source: Source {
            file: opts.exec.to_owned(),
            sha256: molt_strategy::fetch::sha256_file(&entry)?,
            size: usize::try_from(fs::metadata(&entry)?.len()).unwrap_or(usize::MAX),
        },
        strategy: "native",
        classification: format!("native/{kind}"),
        launch: &launch,
        payload: &payload,
        icon: None,
    };
    let bundle = molt_pack::write(&root, &spec)?;
    if let Some(icon) = opts.icon {
        let png = fs::read(icon).with_context(|| format!("cannot read {}", icon.display()))?;
        if molt_pack::meta::png_size(&png).is_none() {
            bail!("{} is not a PNG file", icon.display());
        }
        fs::write(root.join("share/icons").join(format!("{id}.png")), png)?;
    }

    if opts.json {
        let dir = opts.dir.display().to_string();
        return report::json(out, "bundle", &Subject { dir: &dir }, &bundle);
    }
    writeln!(out, "bundle      {}", root.display())?;
    writeln!(out, "entry       {} ({kind})", opts.exec)?;
    writeln!(out, "files       {files}")?;
    writeln!(
        out,
        "next        molt package {} --format appimage",
        root.display()
    )?;
    Ok(())
}
