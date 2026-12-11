//! DOS, COFF and optional headers, and the section table.

use serde::Serialize;

use crate::read::{Bytes, add, index, to_usize};
use crate::{Error, Result};

/// Upper bound on the section count accepted by the parser.
///
/// The Windows loader refuses images with more than 96 sections; anything
/// larger is either corrupt or hostile.
const MAX_SECTIONS: u16 = 96;

const SECTION_HEADER_SIZE: usize = 40;
const COFF_HEADER_SIZE: usize = 20;

/// Target CPU of the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Machine {
    /// Intel 386 (32-bit x86).
    I386,
    /// x86-64.
    Amd64,
    /// ARM Thumb-2 (32-bit).
    Arm,
    /// `AArch64`.
    Arm64,
    /// Intel Itanium.
    Ia64,
    /// Any other machine value.
    Other(u16),
}

impl From<u16> for Machine {
    fn from(v: u16) -> Self {
        match v {
            0x014c => Self::I386,
            0x8664 => Self::Amd64,
            0x01c0 | 0x01c2 | 0x01c4 => Self::Arm,
            0xaa64 => Self::Arm64,
            0x0200 => Self::Ia64,
            other => Self::Other(other),
        }
    }
}

/// Windows subsystem the image runs under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Subsystem {
    /// Kernel-mode driver or native system process.
    Native,
    /// Graphical application.
    WindowsGui,
    /// Console application.
    WindowsCui,
    /// EFI application, boot or runtime driver.
    Efi,
    /// Any other subsystem value.
    Other(u16),
}

impl From<u16> for Subsystem {
    fn from(v: u16) -> Self {
        match v {
            1 => Self::Native,
            2 => Self::WindowsGui,
            3 => Self::WindowsCui,
            10..=13 => Self::Efi,
            other => Self::Other(other),
        }
    }
}

/// Optional header format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PeKind {
    /// 32-bit (`PE32`).
    Pe32,
    /// 64-bit (`PE32+`).
    Pe32Plus,
}

macro_rules! flags {
    ($(#[$meta:meta])* $name:ident { $($(#[$fmeta:meta])* $flag:ident = $bit:expr,)* }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
        #[serde(transparent)]
        pub struct $name(pub u16);

        impl $name {
            $($(#[$fmeta])* pub const $flag: u16 = $bit;)*

            /// Whether every bit in `flag` is set.
            #[must_use]
            pub const fn has(self, flag: u16) -> bool {
                self.0 & flag == flag
            }
        }
    };
}

flags!(
    /// COFF `Characteristics` field.
    FileCharacteristics {
        /// The image is executable.
        EXECUTABLE_IMAGE = 0x0002,
        /// The image can address more than 2 GiB.
        LARGE_ADDRESS_AWARE = 0x0020,
        /// The image targets a 32-bit word machine.
        MACHINE_32BIT = 0x0100,
        /// The image is a system file.
        SYSTEM = 0x1000,
        /// The image is a DLL.
        DLL = 0x2000,
    }
);

flags!(
    /// Optional header `DllCharacteristics` field.
    DllCharacteristics {
        /// 64-bit ASLR.
        HIGH_ENTROPY_VA = 0x0020,
        /// ASLR.
        DYNAMIC_BASE = 0x0040,
        /// DEP compatible.
        NX_COMPAT = 0x0100,
        /// No structured exception handling.
        NO_SEH = 0x0400,
        /// Must run in an `AppContainer`.
        APPCONTAINER = 0x1000,
        /// Control Flow Guard.
        GUARD_CF = 0x4000,
        /// Terminal Server aware.
        TERMINAL_SERVER_AWARE = 0x8000,
    }
);

/// Index into the data directory array.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum DirectoryEntry {
    /// Export table.
    Export = 0,
    /// Import table.
    Import = 1,
    /// Resource tree.
    Resource = 2,
    /// Exception table.
    Exception = 3,
    /// Certificate table (file offset, not RVA).
    Security = 4,
    /// Base relocations.
    BaseReloc = 5,
    /// Debug directory.
    Debug = 6,
    /// Thread-local storage.
    Tls = 9,
    /// Load configuration.
    LoadConfig = 10,
    /// Import address table.
    Iat = 12,
    /// Delay-load imports.
    DelayImport = 13,
    /// CLR runtime header.
    Clr = 14,
}

/// One entry of the data directory array.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct DataDirectory {
    /// Relative virtual address (file offset for the security directory).
    pub rva: u32,
    /// Size in bytes.
    pub size: u32,
}

/// COFF file header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoffHeader {
    /// Target CPU.
    pub machine: Machine,
    /// Raw machine value.
    pub machine_raw: u16,
    /// Number of section headers.
    pub number_of_sections: u16,
    /// Link time as a Unix timestamp. Reproducible builds store a hash here.
    pub time_date_stamp: u32,
    /// File offset of the COFF symbol table, or 0. Set by `MinGW` and
    /// other GNU toolchains; MSVC images leave it empty.
    pub pointer_to_symbol_table: u32,
    /// Number of COFF symbol records.
    pub number_of_symbols: u32,
    /// Size of the optional header.
    pub size_of_optional_header: u16,
    /// File characteristics.
    pub characteristics: FileCharacteristics,
}

/// Optional header (PE32 or PE32+).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OptionalHeader {
    /// PE32 or PE32+.
    pub kind: PeKind,
    /// Linker version as `(major, minor)`.
    pub linker_version: (u8, u8),
    /// Entry point RVA, or 0 when there is none.
    pub address_of_entry_point: u32,
    /// Preferred load address.
    pub image_base: u64,
    /// Section alignment in memory.
    pub section_alignment: u32,
    /// Section alignment in the file.
    pub file_alignment: u32,
    /// Minimum operating system version as `(major, minor)`.
    pub os_version: (u16, u16),
    /// Subsystem version as `(major, minor)`.
    pub subsystem_version: (u16, u16),
    /// Size of the mapped image.
    pub size_of_image: u32,
    /// Size of all headers, rounded to the file alignment.
    pub size_of_headers: u32,
    /// Image checksum (often 0).
    pub checksum: u32,
    /// Subsystem.
    pub subsystem: Subsystem,
    /// DLL characteristics.
    pub dll_characteristics: DllCharacteristics,
    /// Data directories; missing trailing entries are not stored.
    pub data_directories: Vec<DataDirectory>,
}

/// One entry of the section table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Section {
    /// Section name, up to 8 bytes, without trailing NULs.
    pub name: String,
    /// Size in memory.
    pub virtual_size: u32,
    /// RVA of the first byte in memory.
    pub virtual_address: u32,
    /// Size of the data stored in the file.
    pub raw_size: u32,
    /// File offset of the stored data, as written in the header.
    pub raw_offset: u32,
    /// Raw `Characteristics` value.
    pub characteristics: u32,
}

impl Section {
    /// Whether the section is executable.
    #[must_use]
    pub const fn is_executable(&self) -> bool {
        self.characteristics & 0x2000_0000 != 0
    }

    /// Whether the section is writable.
    #[must_use]
    pub const fn is_writable(&self) -> bool {
        self.characteristics & 0x8000_0000 != 0
    }

    /// File offset the Windows loader actually reads from.
    ///
    /// The loader rounds `PointerToRawData` down to a 512-byte boundary
    /// regardless of the declared file alignment.
    #[must_use]
    pub fn loader_raw_offset(&self) -> usize {
        to_usize(self.raw_offset & !0x1ff)
    }
}

pub(crate) struct Parsed {
    pub(crate) pe_offset: usize,
    pub(crate) coff: CoffHeader,
    pub(crate) optional: OptionalHeader,
    pub(crate) sections: Vec<Section>,
}

pub(crate) fn parse(b: Bytes<'_>) -> Result<Parsed> {
    if b.slice("DOS header", 0, 2).ok() != Some(b"MZ".as_slice()) {
        return Err(Error::NotMz);
    }
    let pe_offset = to_usize(b.u32("e_lfanew", 0x3c)?);
    if b.slice("PE signature", pe_offset, 4).ok() != Some(b"PE\0\0".as_slice()) {
        return Err(Error::NotPe(pe_offset));
    }

    let coff_at = add("COFF header", pe_offset, 4)?;
    let machine_raw = b.u16("COFF machine", coff_at)?;
    let number_of_sections = b.u16("COFF section count", add("COFF", coff_at, 2)?)?;
    let coff = CoffHeader {
        machine: Machine::from(machine_raw),
        machine_raw,
        number_of_sections,
        time_date_stamp: b.u32("COFF timestamp", add("COFF", coff_at, 4)?)?,
        pointer_to_symbol_table: b.u32("COFF symbol table", add("COFF", coff_at, 8)?)?,
        number_of_symbols: b.u32("COFF symbol count", add("COFF", coff_at, 12)?)?,
        size_of_optional_header: b.u16("COFF optional size", add("COFF", coff_at, 16)?)?,
        characteristics: FileCharacteristics(
            b.u16("COFF characteristics", add("COFF", coff_at, 18)?)?,
        ),
    };
    if number_of_sections > MAX_SECTIONS {
        return Err(Error::Malformed {
            what: "COFF header",
            reason: "more than 96 sections",
        });
    }

    let opt_at = add("optional header", coff_at, COFF_HEADER_SIZE)?;
    let optional = parse_optional(b, opt_at, coff.size_of_optional_header)?;

    let table_at = add(
        "section table",
        opt_at,
        usize::from(coff.size_of_optional_header),
    )?;
    let sections = (0..usize::from(number_of_sections))
        .map(|i| {
            parse_section(
                b,
                index("section header", table_at, i, SECTION_HEADER_SIZE)?,
            )
        })
        .collect::<Result<Vec<_>>>()?;

    let strings = string_table(b, &coff);
    let sections = sections
        .into_iter()
        .map(|mut sec| {
            if let Some(name) = strings.as_ref().and_then(|t| long_name(b, t, &sec.name)) {
                sec.name = name;
            }
            sec
        })
        .collect();

    Ok(Parsed {
        pe_offset,
        coff,
        optional,
        sections,
    })
}

fn parse_optional(b: Bytes<'_>, at: usize, declared: u16) -> Result<OptionalHeader> {
    let field = |off: usize| add("optional header", at, off);
    let magic = b.u16("optional magic", at)?;
    let (kind, dirs_at, count_at) = match magic {
        0x10b => (PeKind::Pe32, 96, 92),
        0x20b => (PeKind::Pe32Plus, 112, 108),
        _ => {
            return Err(Error::Malformed {
                what: "optional header",
                reason: "unknown magic",
            });
        }
    };
    if usize::from(declared) < dirs_at {
        return Err(Error::Malformed {
            what: "optional header",
            reason: "declared size is smaller than the fixed fields",
        });
    }
    let image_base = match kind {
        PeKind::Pe32 => u64::from(b.u32("image base", field(28)?)?),
        PeKind::Pe32Plus => b.u64("image base", field(24)?)?,
    };

    // Only as many directories as both the header count and the declared
    // optional header size allow.
    let declared_count = to_usize(b.u32("directory count", field(count_at)?)?);
    let room = usize::from(declared).saturating_sub(dirs_at) / 8;
    let count = declared_count.min(room).min(16);
    let data_directories = (0..count)
        .map(|i| {
            let at = index("data directory", at, i, 8)
                .and_then(|o| add("data directory", o, dirs_at))?;
            Ok(DataDirectory {
                rva: b.u32("data directory", at)?,
                size: b.u32("data directory", add("data directory", at, 4)?)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    Ok(OptionalHeader {
        kind,
        linker_version: (b.u8("linker", field(2)?)?, b.u8("linker", field(3)?)?),
        address_of_entry_point: b.u32("entry point", field(16)?)?,
        image_base,
        section_alignment: b.u32("section alignment", field(32)?)?,
        file_alignment: b.u32("file alignment", field(36)?)?,
        os_version: (
            b.u16("os version", field(40)?)?,
            b.u16("os version", field(42)?)?,
        ),
        subsystem_version: (
            b.u16("subsystem version", field(48)?)?,
            b.u16("subsystem version", field(50)?)?,
        ),
        size_of_image: b.u32("size of image", field(56)?)?,
        size_of_headers: b.u32("size of headers", field(60)?)?,
        checksum: b.u32("checksum", field(64)?)?,
        subsystem: Subsystem::from(b.u16("subsystem", field(68)?)?),
        dll_characteristics: DllCharacteristics(b.u16("dll characteristics", field(70)?)?),
        data_directories,
    })
}

fn parse_section(b: Bytes<'_>, at: usize) -> Result<Section> {
    let raw_name = b.slice("section name", at, 8)?;
    let name_len = raw_name.iter().position(|&c| c == 0).unwrap_or(8);
    let name = String::from_utf8_lossy(raw_name.get(..name_len).unwrap_or_default()).into_owned();
    let field = |off: usize| add("section header", at, off);
    Ok(Section {
        name,
        virtual_size: b.u32("section header", field(8)?)?,
        virtual_address: b.u32("section header", field(12)?)?,
        raw_size: b.u32("section header", field(16)?)?,
        raw_offset: b.u32("section header", field(20)?)?,
        characteristics: b.u32("section header", field(36)?)?,
    })
}

/// File range of the COFF symbol table plus its string table.
pub(crate) fn symbol_table(b: Bytes<'_>, coff: &CoffHeader) -> Option<std::ops::Range<usize>> {
    if coff.pointer_to_symbol_table == 0 {
        return None;
    }
    let start = to_usize(coff.pointer_to_symbol_table);
    let strings = to_usize(coff.number_of_symbols)
        .checked_mul(18)
        .and_then(|n| start.checked_add(n))?;
    let strings_len = to_usize(b.u32("COFF string table", strings).ok()?);
    let end = strings.checked_add(strings_len.max(4))?;
    (end <= b.len()).then_some(start..end)
}

fn string_table(b: Bytes<'_>, coff: &CoffHeader) -> Option<std::ops::Range<usize>> {
    let all = symbol_table(b, coff)?;
    let start = to_usize(coff.number_of_symbols)
        .checked_mul(18)
        .and_then(|n| all.start.checked_add(n))?;
    Some(start..all.end)
}

/// Resolves a `/123` section name through the COFF string table.
fn long_name(b: Bytes<'_>, table: &std::ops::Range<usize>, short: &str) -> Option<String> {
    let offset: usize = short.strip_prefix('/')?.parse().ok()?;
    let at = table.start.checked_add(offset)?;
    if at >= table.end {
        return None;
    }
    b.cstr(
        "section long name",
        at,
        table.end.saturating_sub(at).min(256),
    )
    .ok()
}

impl std::fmt::Display for Machine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::I386 => f.write_str("x86"),
            Self::Amd64 => f.write_str("x86-64"),
            Self::Arm => f.write_str("arm"),
            Self::Arm64 => f.write_str("arm64"),
            Self::Ia64 => f.write_str("ia64"),
            Self::Other(v) => write!(f, "machine {v:#06x}"),
        }
    }
}

impl std::fmt::Display for Subsystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Native => f.write_str("native"),
            Self::WindowsGui => f.write_str("gui"),
            Self::WindowsCui => f.write_str("console"),
            Self::Efi => f.write_str("efi"),
            Self::Other(v) => write!(f, "subsystem {v}"),
        }
    }
}

impl std::fmt::Display for PeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Pe32 => "PE32",
            Self::Pe32Plus => "PE32+",
        })
    }
}
