//! Report envelope shared by every command.

use std::io::Write;

use anyhow::Result;
use serde::Serialize;

use crate::input::InputInfo;

/// Report format version. Bumped on breaking changes to the JSON layout.
pub(crate) const SCHEMA: u32 = 1;

#[derive(Debug, Serialize)]
struct Envelope<'a, T: Serialize> {
    schema: u32,
    molt: &'static str,
    command: &'static str,
    input: &'a InputInfo,
    result: &'a T,
}

/// Writes `result` as a JSON report.
pub(crate) fn json<T: Serialize>(
    out: &mut impl Write,
    command: &'static str,
    input: &InputInfo,
    result: &T,
) -> Result<()> {
    let envelope = Envelope {
        schema: SCHEMA,
        molt: env!("CARGO_PKG_VERSION"),
        command,
        input,
        result,
    };
    serde_json::to_writer_pretty(&mut *out, &envelope).map_err(std::io::Error::from)?;
    writeln!(out)?;
    Ok(())
}
