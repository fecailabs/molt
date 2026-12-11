//! A serialisable snapshot of everything the parser knows about an image.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::{
    ClrInfo, DllCharacteristics, FileCharacteristics, FileRange, Image, Import, Machine, PeKind,
    ResourceId, Subsystem, VersionInfo,
};

/// Everything `molt inspect` reports about an image.
#[derive(Debug, Clone, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct Summary {
    /// File size in bytes.
    pub size: usize,
    /// Target CPU.
    pub machine: Machine,
    /// PE32 or PE32+.
    pub format: PeKind,
    /// Subsystem.
    pub subsystem: Subsystem,
    /// Whether the image is a DLL.
    pub is_dll: bool,
    /// Whether a 32-bit image can use more than 2 GiB.
    pub large_address_aware: bool,
    /// COFF timestamp.
    pub timestamp: u32,
    /// Linker version as `major.minor`.
    pub linker_version: String,
    /// Minimum Windows version as `major.minor`.
    pub os_version: String,
    /// Entry point RVA.
    pub entry_point: u32,
    /// Preferred load address.
    pub image_base: u64,
    /// Names of the set `DllCharacteristics` flags.
    pub security_features: Vec<&'static str>,
    /// Section table with entropy.
    pub sections: Vec<SectionSummary>,
    /// Imported DLLs and symbols.
    pub imports: Vec<Import>,
    /// .NET metadata.
    pub clr: Option<ClrInfo>,
    /// Version resource.
    pub version: Option<VersionInfo>,
    /// Manifest facts.
    pub manifest: Option<ManifestSummary>,
    /// Resource counts keyed by type.
    pub resources: BTreeMap<String, usize>,
    /// Whether an icon can be extracted.
    pub has_icon: bool,
    /// PDB path from the debug directory.
    pub pdb_path: Option<String>,
    /// Data appended after the last section.
    pub overlay: Option<OverlaySummary>,
    /// Authenticode signature location.
    pub signature: Option<FileRange>,
    /// Whether the DOS stub has an MSVC Rich header.
    pub rich_header: bool,
    /// Problems found while parsing optional parts of the image.
    pub warnings: Vec<String>,
}

/// One section with derived facts.
#[derive(Debug, Clone, Serialize)]
pub struct SectionSummary {
    /// Section name.
    pub name: String,
    /// RVA.
    pub virtual_address: u32,
    /// Size in memory.
    pub virtual_size: u32,
    /// File offset.
    pub raw_offset: u32,
    /// Size in the file.
    pub raw_size: u32,
    /// `r`, `w` and `x` permissions.
    pub permissions: String,
    /// Shannon entropy of the raw data, 0.0 to 8.0.
    pub entropy: f64,
}

/// Overlay location and entropy.
#[derive(Debug, Clone, Serialize)]
pub struct OverlaySummary {
    /// File offset.
    pub offset: usize,
    /// Size in bytes.
    pub size: usize,
    /// Shannon entropy, 0.0 to 8.0.
    pub entropy: f64,
}

/// Facts extracted from the application manifest.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ManifestSummary {
    /// `requestedExecutionLevel`, e.g. `asInvoker` or `requireAdministrator`.
    pub execution_level: Option<String>,
    /// Whether the manifest declares DPI awareness.
    pub dpi_aware: bool,
    /// Whether the manifest depends on Common Controls v6.
    pub common_controls_v6: bool,
}

impl ManifestSummary {
    /// Extracts facts from manifest XML with plain string matching.
    #[must_use]
    pub fn from_xml(xml: &str) -> Self {
        let execution_level = xml.find("requestedExecutionLevel").and_then(|at| {
            let rest = xml.get(at..)?;
            let level = rest.find("level=")?;
            let rest = rest.get(level.checked_add(6)?..)?;
            let quote = rest.chars().next().filter(|c| *c == '"' || *c == '\'')?;
            let rest = rest.get(1..)?;
            let end = rest.find(quote)?;
            rest.get(..end).map(str::to_owned)
        });
        let lower = xml.to_ascii_lowercase();
        Self {
            execution_level,
            dpi_aware: lower.contains("<dpiaware>true") || lower.contains("<dpiawareness>"),
            common_controls_v6: lower.contains("microsoft.windows.common-controls"),
        }
    }
}

/// Shannon entropy of `data` in bits per byte.
#[must_use]
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0_u64; 256];
    for &b in data {
        if let Some(c) = counts.get_mut(usize::from(b)) {
            *c = c.saturating_add(1);
        }
    }
    #[allow(clippy::cast_precision_loss)]
    let len = data.len() as f64;
    let h: f64 = counts
        .iter()
        .filter(|&&c| c != 0)
        .map(|&c| {
            #[allow(clippy::cast_precision_loss)]
            let p = c as f64 / len;
            p * (1.0 / p).log2()
        })
        .sum();
    (h * 1000.0).round() / 1000.0
}

impl Image<'_> {
    /// Collects a [`Summary`]. Failures in optional parts are recorded as
    /// warnings instead of aborting.
    #[must_use]
    pub fn summary(&self) -> Summary {
        let mut w = Vec::new();
        let imports = take(&mut w, "imports", self.imports().map(Some)).unwrap_or_default();
        let clr = take(&mut w, "clr", self.clr());
        let version = take(&mut w, "version", self.version_info());
        let manifest =
            take(&mut w, "manifest", self.manifest()).map(|m| ManifestSummary::from_xml(&m));
        let has_icon = take(&mut w, "icon", self.icon()).is_some();
        let pdb_path = take(&mut w, "debug", self.pdb_path());
        let resources = take(&mut w, "resources", self.resources().map(Some)).unwrap_or_default();
        let warnings = w;

        let mut resource_counts = BTreeMap::new();
        for r in &resources {
            let key = match &r.kind {
                ResourceId::Id(id) => resource_type_name(*id),
                ResourceId::Name(n) => n.clone(),
            };
            let n: &mut usize = resource_counts.entry(key).or_default();
            *n = n.saturating_add(1);
        }

        let sections = self
            .sections()
            .iter()
            .map(|s| SectionSummary {
                name: s.name.clone(),
                virtual_address: s.virtual_address,
                virtual_size: s.virtual_size,
                raw_offset: s.raw_offset,
                raw_size: s.raw_size,
                permissions: format!(
                    "{}{}{}",
                    if s.characteristics & 0x4000_0000 != 0 {
                        'r'
                    } else {
                        '-'
                    },
                    if s.is_writable() { 'w' } else { '-' },
                    if s.is_executable() { 'x' } else { '-' },
                ),
                entropy: self.section_data(s).map_or(0.0, entropy),
            })
            .collect();

        let overlay = self.overlay().map(|r| OverlaySummary {
            offset: r.start,
            size: r.end.saturating_sub(r.start),
            entropy: entropy(self.data().get(r).unwrap_or_default()),
        });

        let o = self.optional();
        let c = self.coff();
        Summary {
            size: self.data().len(),
            machine: c.machine,
            format: o.kind,
            subsystem: o.subsystem,
            is_dll: c.characteristics.has(FileCharacteristics::DLL),
            large_address_aware: c
                .characteristics
                .has(FileCharacteristics::LARGE_ADDRESS_AWARE),
            timestamp: c.time_date_stamp,
            linker_version: format!("{}.{}", o.linker_version.0, o.linker_version.1),
            os_version: format!("{}.{}", o.os_version.0, o.os_version.1),
            entry_point: o.address_of_entry_point,
            image_base: o.image_base,
            security_features: security_features(o.dll_characteristics),
            sections,
            imports,
            clr,
            version,
            manifest,
            resources: resource_counts,
            has_icon,
            pdb_path,
            overlay,
            signature: self.signature().map(FileRange::from),
            rich_header: self.has_rich_header(),
            warnings,
        }
    }
}

fn take<T>(warnings: &mut Vec<String>, what: &str, r: crate::Result<Option<T>>) -> Option<T> {
    r.unwrap_or_else(|e| {
        warnings.push(format!("{what}: {e}"));
        None
    })
}

fn security_features(d: DllCharacteristics) -> Vec<&'static str> {
    [
        (DllCharacteristics::DYNAMIC_BASE, "aslr"),
        (DllCharacteristics::HIGH_ENTROPY_VA, "high-entropy-aslr"),
        (DllCharacteristics::NX_COMPAT, "dep"),
        (DllCharacteristics::GUARD_CF, "cfg"),
        (DllCharacteristics::NO_SEH, "no-seh"),
        (DllCharacteristics::APPCONTAINER, "appcontainer"),
    ]
    .into_iter()
    .filter(|(flag, _)| d.has(*flag))
    .map(|(_, name)| name)
    .collect()
}

fn resource_type_name(id: u16) -> String {
    match id {
        1 => "cursor".into(),
        2 => "bitmap".into(),
        3 => "icon".into(),
        4 => "menu".into(),
        5 => "dialog".into(),
        6 => "string".into(),
        9 => "accelerator".into(),
        10 => "rcdata".into(),
        12 => "group-cursor".into(),
        14 => "group-icon".into(),
        16 => "version".into(),
        24 => "manifest".into(),
        other => format!("#{other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::{ManifestSummary, entropy};

    #[test]
    fn entropy_bounds() {
        assert!(entropy(&[]).abs() < f64::EPSILON);
        assert!(entropy(&[7; 100]).abs() < f64::EPSILON);
        let all: Vec<u8> = (0..=255).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn manifest_facts() {
        let m = ManifestSummary::from_xml(
            r#"<requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
               <dpiAware>true</dpiAware>
               <assemblyIdentity name="Microsoft.Windows.Common-Controls"/>"#,
        );
        assert_eq!(m.execution_level.as_deref(), Some("requireAdministrator"));
        assert!(m.dpi_aware);
        assert!(m.common_controls_v6);
        let empty = ManifestSummary::from_xml("<assembly/>");
        assert_eq!(empty.execution_level, None);
        assert!(!empty.dpi_aware);
    }
}
