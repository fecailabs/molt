//! Loading input files.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// PE images cannot exceed 4 GiB; refuse anything larger before reading it.
const MAX_INPUT: u64 = 4 << 30;

/// An input file held in memory.
pub(crate) struct Input {
    pub(crate) path: PathBuf,
    pub(crate) data: Vec<u8>,
}

/// Identity of the input, included in every report.
#[derive(Debug, Serialize)]
pub(crate) struct InputInfo {
    pub(crate) path: String,
    pub(crate) size: usize,
    pub(crate) sha256: String,
}

impl Input {
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            bail!("{} is not a regular file", path.display());
        }
        if meta.len() > MAX_INPUT {
            bail!("{} is larger than 4 GiB", path.display());
        }
        let mut data = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        file.take(MAX_INPUT)
            .read_to_end(&mut data)
            .with_context(|| format!("cannot read {}", path.display()))?;
        Ok(Self {
            path: path.to_path_buf(),
            data,
        })
    }

    pub(crate) fn info(&self) -> InputInfo {
        InputInfo {
            path: self.path.display().to_string(),
            size: self.data.len(),
            sha256: hex(&Sha256::digest(&self.data)),
        }
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(
        String::with_capacity(bytes.len().saturating_mul(2)),
        |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        },
    )
}
