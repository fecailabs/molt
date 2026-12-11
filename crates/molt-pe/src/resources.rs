//! Resource tree, manifest and icon extraction.

use serde::Serialize;

use crate::read::{Bytes, add, index, to_usize};
use crate::{DirectoryEntry, Error, Image, Result};

/// Upper bound on resource leaves visited.
const MAX_RESOURCES: usize = 65_536;
/// Upper bound on entries in a single directory node.
const MAX_ENTRIES: usize = 16_384;
/// Longest resource name accepted, in UTF-16 units.
const MAX_NAME: usize = 1024;

/// Well-known resource types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum ResourceType {
    /// `RT_ICON`.
    Icon = 3,
    /// `RT_RCDATA`.
    RcData = 10,
    /// `RT_GROUP_ICON`.
    GroupIcon = 14,
    /// `RT_VERSION`.
    Version = 16,
    /// `RT_MANIFEST`.
    Manifest = 24,
}

/// Name or numeric identifier of a resource directory entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum ResourceId {
    /// Numeric identifier.
    Id(u16),
    /// UTF-16 name.
    Name(String),
}

impl ResourceId {
    /// Whether this is the numeric identifier `id`.
    #[must_use]
    pub fn is(&self, id: u16) -> bool {
        matches!(self, Self::Id(v) if *v == id)
    }
}

/// One leaf of the resource tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Resource {
    /// Resource type (level 1).
    pub kind: ResourceId,
    /// Resource name (level 2).
    pub name: ResourceId,
    /// Language identifier (level 3).
    pub language: u16,
    /// RVA of the data.
    pub rva: u32,
    /// Size of the data.
    pub size: u32,
}

impl Resource {
    /// Whether this resource has the well-known type `kind`.
    #[must_use]
    pub fn is(&self, kind: ResourceType) -> bool {
        self.kind.is(kind as u16)
    }
}

struct Walker<'a> {
    tree: Bytes<'a>,
    out: Vec<Resource>,
}

pub(crate) fn parse(image: &Image<'_>) -> Result<Vec<Resource>> {
    let Some(dir) = image.directory(DirectoryEntry::Resource) else {
        return Ok(Vec::new());
    };
    let start = image.rva_to_offset(dir.rva).ok_or(Error::UnmappedRva {
        what: "resource directory",
        rva: dir.rva,
    })?;
    let mut walker = Walker {
        tree: Bytes::new(image.bytes().tail("resource directory", start)?),
        out: Vec::new(),
    };
    walker.node(0, 0, &mut Vec::new())?;
    Ok(walker.out)
}

impl Walker<'_> {
    fn node(&mut self, offset: usize, depth: u8, path: &mut Vec<ResourceId>) -> Result<()> {
        let t = self.tree;
        let named =
            usize::from(t.u16("resource directory", add("resource directory", offset, 12)?)?);
        let ids = usize::from(t.u16("resource directory", add("resource directory", offset, 14)?)?);
        let count = named.saturating_add(ids);
        if count > MAX_ENTRIES {
            return Err(Error::Malformed {
                what: "resource directory",
                reason: "too many entries",
            });
        }
        let entries = add("resource directory", offset, 16)?;
        for i in 0..count {
            let at = index("resource entry", entries, i, 8)?;
            let name_field = t.u32("resource entry", at)?;
            let target = t.u32("resource entry", add("resource entry", at, 4)?)?;
            let id = if name_field & 0x8000_0000 != 0 {
                ResourceId::Name(self.name(to_usize(name_field & 0x7fff_ffff))?)
            } else {
                ResourceId::Id(u16::try_from(name_field & 0xffff).unwrap_or(u16::MAX))
            };
            let child = to_usize(target & 0x7fff_ffff);
            let is_dir = target & 0x8000_0000 != 0;
            match (depth, is_dir) {
                (0 | 1, true) => {
                    path.push(id);
                    self.node(child, depth.saturating_add(1), path)?;
                    path.pop();
                }
                (2, false) => self.leaf(child, path, &id)?,
                // Subdirectories at the leaf level and data at an inner
                // level are invalid; ignore them like the loader does.
                _ => {}
            }
        }
        Ok(())
    }

    fn leaf(&mut self, offset: usize, path: &[ResourceId], lang: &ResourceId) -> Result<()> {
        if self.out.len() >= MAX_RESOURCES {
            return Err(Error::Malformed {
                what: "resource directory",
                reason: "too many resources",
            });
        }
        let (Some(kind), Some(name)) = (path.first(), path.get(1)) else {
            return Ok(());
        };
        let t = self.tree;
        self.out.push(Resource {
            kind: kind.clone(),
            name: name.clone(),
            language: match lang {
                ResourceId::Id(v) => *v,
                ResourceId::Name(_) => 0,
            },
            rva: t.u32("resource data entry", offset)?,
            size: t.u32(
                "resource data entry",
                add("resource data entry", offset, 4)?,
            )?,
        });
        Ok(())
    }

    fn name(&self, offset: usize) -> Result<String> {
        let len = usize::from(self.tree.u16("resource name", offset)?).min(MAX_NAME);
        let raw = self.tree.slice(
            "resource name",
            add("resource name", offset, 2)?,
            len.saturating_mul(2),
        )?;
        Ok(utf16le(raw))
    }
}

/// Decodes UTF-16LE, replacing invalid sequences.
pub(crate) fn utf16le(raw: &[u8]) -> String {
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| {
            u16::from_le_bytes([
                c.first().copied().unwrap_or(0),
                c.get(1).copied().unwrap_or(0),
            ])
        })
        .collect();
    String::from_utf16_lossy(&units)
}

pub(crate) fn manifest(image: &Image<'_>) -> Result<Option<String>> {
    let resources = image.resources()?;
    let Some(res) = resources.iter().find(|r| r.is(ResourceType::Manifest)) else {
        return Ok(None);
    };
    let data = image.resource_data(res)?;
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    Ok(Some(String::from_utf8_lossy(data).into_owned()))
}

/// Rebuilds the first `RT_GROUP_ICON` as an `.ico` file.
pub(crate) fn icon(image: &Image<'_>) -> Result<Option<Vec<u8>>> {
    let resources = image.resources()?;
    let Some(group) = resources.iter().find(|r| r.is(ResourceType::GroupIcon)) else {
        return Ok(None);
    };
    let g = Bytes::new(image.resource_data(group)?);
    let count = usize::from(g.u16("icon group", 4)?);
    if count == 0 {
        return Ok(None);
    }

    // GRPICONDIRENTRY is 14 bytes; ICONDIRENTRY is 16 bytes with an offset
    // in place of the resource id.
    let mut images = Vec::with_capacity(count);
    for i in 0..count {
        let at = index("icon group entry", 6, i, 14)?;
        let entry = g.slice("icon group entry", at, 14)?;
        let id = g.u16("icon group entry", add("icon group entry", at, 12)?)?;
        let Some(res) = resources
            .iter()
            .find(|r| r.is(ResourceType::Icon) && r.name.is(id))
        else {
            continue;
        };
        images.push((
            entry.get(..12).unwrap_or_default(),
            image.resource_data(res)?,
        ));
    }
    if images.is_empty() {
        return Ok(None);
    }

    let n = u16::try_from(images.len()).map_err(|_| Error::Malformed {
        what: "icon group",
        reason: "too many images",
    })?;
    let header_len = index("icon file", 6, images.len(), 16)?;
    let total = images
        .iter()
        .try_fold(header_len, |acc, (_, data)| acc.checked_add(data.len()))
        .ok_or(Error::Malformed {
            what: "icon group",
            reason: "icon too large",
        })?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&[0, 0, 1, 0]);
    out.extend_from_slice(&n.to_le_bytes());
    let mut offset = header_len;
    for (entry, data) in &images {
        out.extend_from_slice(entry);
        let off = u32::try_from(offset).map_err(|_| Error::Malformed {
            what: "icon group",
            reason: "icon too large",
        })?;
        out.extend_from_slice(&off.to_le_bytes());
        offset = add("icon file", offset, data.len())?;
    }
    for (_, data) in &images {
        out.extend_from_slice(data);
    }
    Ok(Some(out))
}
