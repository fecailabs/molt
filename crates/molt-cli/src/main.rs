//! `molt` command-line interface.
//!
//! Exit status: 0 on success, 1 on error, 2 on invalid usage, 3 when the
//! input cannot be converted (see the blockers in `molt plan`), 4 when
//! `molt verify` finds a problem.

mod bundle;
mod convert;
mod display;
mod dossier;
mod input;
mod inspect;
mod package;
mod plan;
mod report;
mod verify;

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

/// Rewrite Windows programs as native Linux programs: recover, assemble,
/// verify and package them.
#[derive(Debug, Parser)]
#[command(name = "molt", version, about, long_about = None)]
struct Cli {
    /// Print a machine-readable JSON report instead of text.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Read a PE file and report what it contains.
    Inspect {
        /// Path to the executable.
        input: PathBuf,
    },
    /// Classify the executable and rank conversion strategies.
    Plan {
        /// Path to the executable.
        input: PathBuf,
        /// Application directory, if the program needs files next to it.
        #[arg(long)]
        app_dir: Option<PathBuf>,
    },
    /// Run a strategy and write a Linux bundle.
    Convert {
        /// Path to the executable.
        input: PathBuf,
        /// Directory that receives the bundle.
        #[arg(short, long, default_value = "out")]
        output: PathBuf,
        /// Application directory to copy instead of guessing.
        #[arg(long)]
        app_dir: Option<PathBuf>,
        /// Use this strategy instead of the top-ranked one.
        #[arg(long)]
        strategy: Option<String>,
        /// Replace an existing bundle with the same id.
        #[arg(long)]
        overwrite: bool,
    },
    /// Build a reconstruction dossier for rewriting the program for Linux:
    /// recovered code, UI resources, Windows API map and feature ledger.
    Dossier {
        /// Path to the executable or installer.
        input: PathBuf,
        /// Workspace directory to write.
        #[arg(short, long)]
        output: PathBuf,
        /// Application directory, if the program needs files next to it.
        #[arg(long)]
        app_dir: Option<PathBuf>,
        /// Replace an existing dossier workspace.
        #[arg(long)]
        overwrite: bool,
    },
    /// Build the Linux program for a dossier recovered as JavaScript: the
    /// recovered sources on the Linux build of the same runtime.
    Assemble {
        /// Dossier workspace.
        workspace: PathBuf,
        /// Output directory for the Linux build.
        #[arg(short, long)]
        output: PathBuf,
        /// Download the runtime from its publisher (checksum-verified).
        #[arg(long)]
        fetch: bool,
        /// Use this unpacked Linux runtime instead of downloading one.
        #[arg(long)]
        runtime: Option<PathBuf>,
        /// Assemble even though Windows-only native modules remain.
        #[arg(long)]
        allow_missing_native: bool,
    },
    /// Wrap a native Linux build (for example a rewrite) in a bundle that
    /// `molt package` can turn into an AppImage, tarball or Flatpak.
    Bundle {
        /// Directory holding the Linux build.
        dir: PathBuf,
        /// Entry point inside the directory, e.g. `bin/app`.
        #[arg(long)]
        exec: String,
        /// Display name.
        #[arg(long)]
        name: String,
        /// Identifier (`[a-z0-9-]`); derived from the name when omitted.
        #[arg(long)]
        id: Option<String>,
        /// Version.
        #[arg(long)]
        version: Option<String>,
        /// One-line description.
        #[arg(long)]
        comment: Option<String>,
        /// PNG icon.
        #[arg(long)]
        icon: Option<PathBuf>,
        /// The program runs in a terminal.
        #[arg(long)]
        console: bool,
        /// Directory that receives the bundle.
        #[arg(short, long, default_value = "out")]
        output: PathBuf,
        /// Replace an existing bundle with the same id.
        #[arg(long)]
        overwrite: bool,
    },
    /// Turn a bundle into a tarball, an AppImage or a Flatpak.
    Package {
        /// Path to the bundle directory.
        bundle: PathBuf,
        /// Output format.
        #[arg(short, long, value_enum)]
        format: package::Format,
        /// Output directory (defaults to the bundle's parent).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Run the external build tool (appimagetool or flatpak-builder).
        #[arg(long)]
        build: bool,
    },
    /// Check a bundle and smoke-test it.
    Verify {
        /// Path to the bundle directory.
        bundle: PathBuf,
        /// Seconds to let the program run before the test stops it.
        #[arg(long, default_value_t = 30)]
        timeout: u64,
        /// Only run the static checks.
        #[arg(long = "static")]
        static_only: bool,
        /// Run GUI programs on the real display instead of a private Xvfb.
        #[arg(long)]
        visible: bool,
        /// Save a screenshot of the program's screen (Xvfb only).
        #[arg(long, value_name = "FILE")]
        screenshot: Option<PathBuf>,
        /// Arguments passed to the program during the smoke test.
        #[arg(last = true)]
        args: Vec<String>,
    },
}

fn dispatch(cli: &Cli, out: &mut impl Write) -> anyhow::Result<ExitCode> {
    match &cli.command {
        Command::Inspect { input } => {
            inspect::run(input, cli.json, out).map(|()| ExitCode::SUCCESS)
        }
        Command::Plan { input, app_dir } => plan::run(input, app_dir.as_deref(), cli.json, out)
            .map(|ok| {
                if ok {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(plan::EXIT_BLOCKED)
                }
            }),
        Command::Convert {
            input,
            output,
            app_dir,
            strategy,
            overwrite,
        } => {
            let opts = convert::Options {
                input,
                output,
                app_dir: app_dir.as_deref(),
                strategy: strategy.as_deref(),
                overwrite: *overwrite,
                json: cli.json,
            };
            convert::run(&opts, out).map(|outcome| match outcome {
                convert::Outcome::Converted => ExitCode::SUCCESS,
                convert::Outcome::Blocked(why) => {
                    eprintln!("molt: cannot convert: {why}");
                    ExitCode::from(plan::EXIT_BLOCKED)
                }
            })
        }
        Command::Dossier { .. }
        | Command::Assemble { .. }
        | Command::Bundle { .. }
        | Command::Package { .. } => dispatch_rewrite(cli, out),
        Command::Verify {
            bundle,
            timeout,
            static_only,
            visible,
            screenshot,
            args,
        } => verify::check_bundle(bundle).and_then(|()| {
            let opts = verify::Options {
                bundle,
                timeout: std::time::Duration::from_secs(*timeout),
                static_only: *static_only,
                visible: *visible,
                screenshot: screenshot.as_deref(),
                args,
                json: cli.json,
            };
            verify::run(&opts, out).map(exit_for_verify)
        }),
    }
}

fn assemble_cmd(
    opts: &molt_recover::assemble::Options<'_>,
    json: bool,
    out: &mut impl Write,
) -> anyhow::Result<ExitCode> {
    let a = molt_recover::assemble::assemble(opts)?;
    if json {
        #[derive(serde::Serialize)]
        struct Subject<'a> {
            workspace: &'a str,
        }
        let ws = opts.workspace.display().to_string();
        report::json(out, "assemble", &Subject { workspace: &ws }, &a)?;
    } else {
        writeln!(out, "build       {}", a.dir.display())?;
        writeln!(out, "runtime     {}", a.runtime)?;
        writeln!(out, "entry       {}", a.exec)?;
        for m in &a.unresolved {
            writeln!(
                out,
                "warning     Windows-only native module left in place: {m}"
            )?;
        }
        writeln!(
            out,
            "next        molt bundle {} --exec {} --name {:?}",
            a.dir.display(),
            a.exec,
            a.name
        )?;
    }
    Ok(ExitCode::SUCCESS)
}

/// Commands that recover, assemble and package programs.
fn dispatch_rewrite(cli: &Cli, out: &mut impl Write) -> anyhow::Result<ExitCode> {
    match &cli.command {
        Command::Dossier {
            input,
            output,
            app_dir,
            overwrite,
        } => dossier::run(input, app_dir.as_deref(), output, *overwrite, cli.json, out)
            .map(|()| ExitCode::SUCCESS),
        Command::Assemble {
            workspace,
            output,
            fetch,
            runtime,
            allow_missing_native,
        } => assemble_cmd(
            &molt_recover::assemble::Options {
                workspace,
                output,
                runtime_dir: runtime.as_deref(),
                fetch: *fetch,
                allow_missing_native: *allow_missing_native,
            },
            cli.json,
            out,
        ),
        Command::Bundle {
            dir,
            exec,
            name,
            id,
            version,
            comment,
            icon,
            console,
            output,
            overwrite,
        } => bundle::run(
            &bundle::Options {
                dir,
                exec,
                name,
                id: id.as_deref(),
                version: version.as_deref(),
                comment: comment.as_deref(),
                icon: icon.as_deref(),
                console: *console,
                output,
                overwrite: *overwrite,
                json: cli.json,
            },
            out,
        )
        .map(|()| ExitCode::SUCCESS),
        Command::Package {
            bundle,
            format,
            output,
            build,
        } => package::run(bundle, *format, output.as_deref(), *build, cli.json, out)
            .map(|()| ExitCode::SUCCESS),
        _ => unreachable!("dispatch_rewrite handles only rewrite commands"),
    }
}

fn exit_for_verify(ok: bool) -> ExitCode {
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(verify::EXIT_FAILED)
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let result = dispatch(&cli, &mut out);
    let _ = out.flush();
    match result {
        Ok(code) => code,
        // A closed pipe (`molt inspect x.exe | head`) is not an error.
        Err(e) if is_broken_pipe(&e) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("molt: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn is_broken_pipe(e: &anyhow::Error) -> bool {
    e.chain()
        .filter_map(|c| c.downcast_ref::<io::Error>())
        .any(|io| io.kind() == io::ErrorKind::BrokenPipe)
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::Cli;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }
}
