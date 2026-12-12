//! `molt` command-line interface.
//!
//! Exit status: 0 on success, 1 on error, 2 on invalid usage, 3 when the
//! input cannot be converted (see the blockers in `molt plan`), 4 when
//! `molt verify` finds a problem.

mod convert;
mod display;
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

/// Turn Windows PE executables into runnable Linux artifacts.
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let result = match &cli.command {
        Command::Inspect { input } => {
            inspect::run(input, cli.json, &mut out).map(|()| ExitCode::SUCCESS)
        }
        Command::Plan { input, app_dir } => {
            plan::run(input, app_dir.as_deref(), cli.json, &mut out).map(|ok| {
                if ok {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(plan::EXIT_BLOCKED)
                }
            })
        }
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
            convert::run(&opts, &mut out).map(|outcome| match outcome {
                convert::Outcome::Converted => ExitCode::SUCCESS,
                convert::Outcome::Blocked(why) => {
                    eprintln!("molt: cannot convert: {why}");
                    ExitCode::from(plan::EXIT_BLOCKED)
                }
            })
        }
        Command::Package {
            bundle,
            format,
            output,
            build,
        } => package::run(
            bundle,
            *format,
            output.as_deref(),
            *build,
            cli.json,
            &mut out,
        )
        .map(|()| ExitCode::SUCCESS),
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
            verify::run(&opts, &mut out).map(|ok| {
                if ok {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(verify::EXIT_FAILED)
                }
            })
        }),
    };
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
