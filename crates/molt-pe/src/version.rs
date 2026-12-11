//! `VS_VERSIONINFO` resource.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::read::{Bytes, add};
use crate::resources::{ResourceType, utf16le};
use crate::{Image, Result};

const FIXED_FILE_INFO_SIGNATURE: u32 = 0xfeef_04bd;
const MAX_DEPTH: u8 = 4;
const MAX_CHILDREN: usize = 1024;

/// Version metadata embedded in the image.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct VersionInfo {
    /// Binary file version from `VS_FIXEDFILEINFO`, as `a.b.c.d`.
    pub file_version: Option<String>,
    /// Binary product version from `VS_FIXEDFILEINFO`, as `a.b.c.d`.
    pub product_version: Option<String>,
    /// `StringFileInfo` entries such as `ProductName` and `CompanyName`.
    /// When several string tables exist, the first value of each key wins.
    pub strings: BTreeMap<String, String>,
}

impl VersionInfo {
    /// Returns a string entry by key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.strings.get(key).map(String::as_str)
    }
}

struct Node<'a> {
    key: String,
    value: &'a [u8],
    is_text: bool,
    children: Vec<Node<'a>>,
}

pub(crate) fn parse(image: &Image<'_>) -> Result<Option<VersionInfo>> {
    let resources = image.resources()?;
    let Some(res) = resources.iter().find(|r| r.is(ResourceType::Version)) else {
        return Ok(None);
    };
    let data = image.resource_data(res)?;
    let (root, _) = node(Bytes::new(data), 0, 0)?;
    let mut info = VersionInfo::default();

    let fixed = Bytes::new(root.value);
    if root.value.len() >= 52 && fixed.u32("VS_FIXEDFILEINFO", 0)? == FIXED_FILE_INFO_SIGNATURE {
        info.file_version = Some(quad(
            fixed.u32("VS_FIXEDFILEINFO", 8)?,
            fixed.u32("VS_FIXEDFILEINFO", 12)?,
        ));
        info.product_version = Some(quad(
            fixed.u32("VS_FIXEDFILEINFO", 16)?,
            fixed.u32("VS_FIXEDFILEINFO", 20)?,
        ));
    }

    for table in root
        .children
        .iter()
        .filter(|c| c.key == "StringFileInfo")
        .flat_map(|c| &c.children)
    {
        for entry in table.children.iter().filter(|e| e.is_text) {
            let value = utf16le(entry.value);
            let value = value.trim_end_matches('\0').trim().to_owned();
            info.strings.entry(entry.key.clone()).or_insert(value);
        }
    }
    Ok(Some(info))
}

fn quad(ms: u32, ls: u32) -> String {
    format!("{}.{}.{}.{}", ms >> 16, ms & 0xffff, ls >> 16, ls & 0xffff)
}

const fn align4(v: usize) -> usize {
    match v.checked_add(3) {
        Some(x) => x & !3,
        None => usize::MAX,
    }
}

/// Parses one version node at `offset`; returns it and the offset after it.
fn node(b: Bytes<'_>, offset: usize, depth: u8) -> Result<(Node<'_>, usize)> {
    let length = usize::from(b.u16("version node", offset)?);
    let value_len = usize::from(b.u16("version node", add("version node", offset, 2)?)?);
    let is_text = b.u16("version node", add("version node", offset, 4)?)? == 1;
    let end = add("version node", offset, length)?.min(b.len());

    // Key: UTF-16 until NUL.
    let key_at = add("version node", offset, 6)?;
    let mut cursor = key_at;
    let mut units = Vec::new();
    loop {
        let unit = b.u16("version key", cursor)?;
        cursor = add("version key", cursor, 2)?;
        if unit == 0 || cursor >= end {
            break;
        }
        units.push(unit);
    }
    let key = String::from_utf16_lossy(&units);

    let value_at = align4(cursor);
    // Text values are measured in UTF-16 units, binary values in bytes.
    let value_bytes = if is_text {
        value_len.saturating_mul(2)
    } else {
        value_len
    };
    let value_bytes = value_bytes.min(end.saturating_sub(value_at));
    let value = b.slice("version value", value_at.min(end), value_bytes)?;

    let mut children = Vec::new();
    let mut child_at = align4(add("version value", value_at, value_bytes)?);
    if depth < MAX_DEPTH {
        while child_at < end && children.len() < MAX_CHILDREN {
            let Ok((child, next)) = node(b, child_at, depth.saturating_add(1)) else {
                break;
            };
            children.push(child);
            if next <= child_at {
                break;
            }
            child_at = align4(next);
        }
    }

    Ok((
        Node {
            key,
            value,
            is_text,
            children,
        },
        end.max(add("version node", offset, 1)?),
    ))
}
