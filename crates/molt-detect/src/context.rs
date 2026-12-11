//! Facts gathered once and shared by every detector.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use aho_corasick::{AhoCorasick, MatchKind};
use molt_pe::{ClrInfo, Image, Import};

use crate::markers::{MARKERS, Marker};

/// Everything detectors need, computed in one pass over the file.
pub(crate) struct Context<'a> {
    pub(crate) image: &'a Image<'a>,
    pub(crate) dlls: BTreeSet<String>,
    pub(crate) clr: Option<ClrInfo>,
    pub(crate) overlay: Option<Range<usize>>,
    hits: BTreeMap<Marker, usize>,
}

impl<'a> Context<'a> {
    pub(crate) fn new(image: &'a Image<'a>) -> Self {
        let dlls = image
            .imports()
            .unwrap_or_default()
            .iter()
            .map(Import::dll_lower)
            .collect();
        let clr = image.clr().ok().flatten();
        Self {
            image,
            dlls,
            clr,
            overlay: image.overlay(),
            hits: scan(image.data()),
        }
    }

    /// Whether the image imports `dll` (case-insensitive).
    pub(crate) fn imports_dll(&self, dll: &str) -> bool {
        self.dlls.contains(&dll.to_ascii_lowercase())
    }

    /// Whether any imported DLL name starts with `prefix` (lowercase).
    pub(crate) fn imports_dll_prefix(&self, prefix: &str) -> Option<&str> {
        self.dlls
            .iter()
            .find(|d| d.starts_with(prefix))
            .map(String::as_str)
    }

    /// First file offset of a marker, if it occurs.
    pub(crate) fn hit(&self, marker: Marker) -> Option<usize> {
        self.hits.get(&marker).copied()
    }

    /// Whether a marker occurs anywhere in the file.
    pub(crate) fn has(&self, marker: Marker) -> bool {
        self.hits.contains_key(&marker)
    }

    /// Whether a marker occurs inside the overlay.
    pub(crate) fn has_in_overlay(&self, marker: Marker) -> bool {
        match (&self.overlay, self.hit(marker)) {
            (Some(o), Some(at)) => o.contains(&at),
            _ => false,
        }
    }

    /// Overlay bytes.
    pub(crate) fn overlay_bytes(&self) -> &'a [u8] {
        self.overlay
            .clone()
            .and_then(|r| self.image.data().get(r))
            .unwrap_or_default()
    }

    /// Whether a section with this name exists.
    pub(crate) fn has_section(&self, name: &str) -> bool {
        self.image.section(name).is_some()
    }
}

/// Finds the first occurrence of every marker, ASCII and UTF-16LE forms,
/// in a single pass.
fn scan(data: &[u8]) -> BTreeMap<Marker, usize> {
    let mut patterns: Vec<Vec<u8>> = Vec::new();
    let mut owners: Vec<Marker> = Vec::new();
    for (marker, bytes, wide) in MARKERS {
        patterns.push(bytes.to_vec());
        owners.push(*marker);
        if *wide {
            patterns.push(bytes.iter().flat_map(|&b| [b, 0]).collect());
            owners.push(*marker);
        }
    }
    let Ok(ac) = AhoCorasick::builder()
        .match_kind(MatchKind::Standard)
        .build(&patterns)
    else {
        return BTreeMap::new();
    };

    let mut hits = BTreeMap::new();
    for m in ac.find_overlapping_iter(data) {
        if let Some(owner) = owners.get(m.pattern().as_usize()) {
            hits.entry(*owner).or_insert(m.start());
        }
        if hits.len() == MARKERS.len() {
            break;
        }
    }
    hits
}
