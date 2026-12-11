//! `molt` command-line interface.

mod input;
mod inspect;
mod report;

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
    /// Classify the executable and choose a conversion strategy.
    Plan {
        /// Path to the executable.
        input: PathBuf,
    },
    /// Run the chosen strategy and write the Linux artifact.
    Convert {
        /// Path to the executable.
        input: PathBuf,
        /// Output directory.
        #[arg(short, long, default_value = "out")]
        output: PathBuf,
    },
    /// Smoke-test a converted artifact.
    Verify {
        /// Path to the converted artifact.
        artifact: PathBuf,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let result = match &cli.command {
        Command::Inspect { input } => inspect::run(input, cli.json, &mut out),
        Command::Plan { .. } | Command::Convert { .. } | Command::Verify { .. } => {
            Err(anyhow::anyhow!("this command is not available yet"))
        }
    };
    let _ = out.flush();
    match result {
        Ok(()) => ExitCode::SUCCESS,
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
