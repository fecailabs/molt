//! `molt` command-line interface.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

/// Turn Windows PE executables into runnable Linux artifacts.
#[derive(Debug, Parser)]
#[command(name = "molt", version, about, long_about = None)]
struct Cli {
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

impl Command {
    const fn name(&self) -> &'static str {
        match self {
            Self::Inspect { .. } => "inspect",
            Self::Plan { .. } => "plan",
            Self::Convert { .. } => "convert",
            Self::Verify { .. } => "verify",
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    eprintln!("molt: `{}` is not available yet", cli.command.name());
    ExitCode::from(2)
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
