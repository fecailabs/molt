//! Builds small, valid PE images in memory for tests.
//!
//! Everything lives in a single `.rdata` section mapped at RVA `0x1000` and
//! stored at file offset `0x200`. Optional features (imports, CLR metadata,
//! resources, debug data, overlay, signature) are appended to that section
//! as they are requested.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    clippy::return_self_not_must_use,
    clippy::unwrap_used
)]

use std::collections::BTreeMap;

const SECTION_RVA: u32 = 0x1000;
const SECTION_FILE: u32 = 0x200;
const PE_OFFSET: usize = 0x80;

/// Machine value for x86-64.
pub const AMD64: u16 = 0x8664;
/// Machine value for i386.
pub const I386: u16 = 0x014c;
/// Machine value for `AArch64`.
pub const ARM64: u16 = 0xaa64;

/// An exported function: optional name and target.
type ExportEntry = (Option<String>, Export);

/// Target of an exported function for [`PeBuilder::exports`].
#[derive(Debug, Clone)]
pub enum Export {
    /// Code at this RVA.
    Code(u32),
    /// Forwarded to `DLL.Function`.
    Forward(&'static str),
}

/// An imported symbol for [`PeBuilder::import`].
#[derive(Debug, Clone)]
pub enum Sym {
    /// Import by name.
    Name(&'static str),
    /// Import by ordinal.
    Ordinal(u16),
}

/// CLR metadata for [`PeBuilder::clr`].
#[derive(Debug, Clone)]
pub struct Clr {
    /// Metadata version string, e.g. `v4.0.30319`.
    pub version: &'static str,
    /// `COR20` flags.
    pub flags: u32,
    /// Identifiers placed in the `#Strings` heap.
    pub strings: Vec<&'static str>,
}

/// Builder for a synthetic PE image.
#[derive(Debug, Clone)]
pub struct PeBuilder {
    machine: u16,
    wide: bool,
    subsystem: u16,
    characteristics: u16,
    rich: bool,
    imports: Vec<(String, Vec<Sym>)>,
    delay_imports: Vec<(String, Vec<Sym>)>,
    clr: Option<Clr>,
    version: Vec<(&'static str, &'static str)>,
    manifest: Option<String>,
    icon: bool,
    rcdata: Vec<(u16, Vec<u8>)>,
    resources: Vec<(u16, u16, Vec<u8>)>,
    exports: Option<(String, Vec<ExportEntry>)>,
    pdb: Option<String>,
    section_bytes: Vec<u8>,
    extra_sections: Vec<&'static str>,
    overlay: Vec<u8>,
    signature: Vec<u8>,
}

impl Default for PeBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl PeBuilder {
    /// A 64-bit GUI executable with no imports.
    pub fn new() -> Self {
        Self {
            machine: AMD64,
            wide: true,
            subsystem: 2,
            characteristics: 0x0022,
            rich: false,
            imports: Vec::new(),
            delay_imports: Vec::new(),
            clr: None,
            version: Vec::new(),
            manifest: None,
            icon: false,
            rcdata: Vec::new(),
            resources: Vec::new(),
            exports: None,
            pdb: None,
            section_bytes: Vec::new(),
            extra_sections: Vec::new(),
            overlay: Vec::new(),
            signature: Vec::new(),
        }
    }

    /// Switches to a 32-bit (PE32, i386) image.
    pub fn pe32(mut self) -> Self {
        self.wide = false;
        self.machine = I386;
        self.characteristics = 0x0102;
        self
    }

    /// Sets the machine value.
    pub fn machine(mut self, machine: u16) -> Self {
        self.machine = machine;
        self
    }

    /// Sets the subsystem (2 = GUI, 3 = console, 1 = native).
    pub fn subsystem(mut self, subsystem: u16) -> Self {
        self.subsystem = subsystem;
        self
    }

    /// Marks the image as a DLL.
    pub fn dll(mut self) -> Self {
        self.characteristics |= 0x2000;
        self
    }

    /// Adds a `Rich` marker to the DOS stub.
    pub fn rich(mut self) -> Self {
        self.rich = true;
        self
    }

    /// Adds an imported DLL.
    pub fn import(mut self, dll: &str, symbols: &[Sym]) -> Self {
        self.imports.push((dll.to_owned(), symbols.to_vec()));
        self
    }

    /// Adds a delay-loaded DLL.
    pub fn delay_import(mut self, dll: &str, symbols: &[Sym]) -> Self {
        self.delay_imports.push((dll.to_owned(), symbols.to_vec()));
        self
    }

    /// Adds a CLR header and metadata.
    pub fn clr(mut self, clr: Clr) -> Self {
        self.clr = Some(clr);
        self
    }

    /// Adds a `StringFileInfo` entry to the version resource.
    pub fn version_string(mut self, key: &'static str, value: &'static str) -> Self {
        self.version.push((key, value));
        self
    }

    /// Adds an application manifest.
    pub fn manifest(mut self, text: &str) -> Self {
        self.manifest = Some(text.to_owned());
        self
    }

    /// Adds a single 16x16 icon group.
    pub fn icon(mut self) -> Self {
        self.icon = true;
        self
    }

    /// Adds a resource of any type.
    pub fn resource(mut self, kind: u16, name: u16, data: &[u8]) -> Self {
        self.resources.push((kind, name, data.to_vec()));
        self
    }

    /// Adds an export table: `(name, target)` per ordinal, in order.
    pub fn exports(mut self, module: &str, functions: &[(Option<&str>, Export)]) -> Self {
        self.exports = Some((
            module.to_owned(),
            functions
                .iter()
                .map(|(n, e)| (n.map(str::to_owned), e.clone()))
                .collect(),
        ));
        self
    }

    /// Adds an `RT_RCDATA` resource.
    pub fn rcdata(mut self, id: u16, data: &[u8]) -> Self {
        self.rcdata.push((id, data.to_vec()));
        self
    }

    /// Adds a `CodeView` debug entry with this PDB path.
    pub fn pdb(mut self, path: &str) -> Self {
        self.pdb = Some(path.to_owned());
        self
    }

    /// Appends raw bytes to the section (useful for embedding markers).
    pub fn section_bytes(mut self, bytes: &[u8]) -> Self {
        self.section_bytes.extend_from_slice(bytes);
        self
    }

    /// Adds an empty section header with this name.
    pub fn extra_section(mut self, name: &'static str) -> Self {
        self.extra_sections.push(name);
        self
    }

    /// Appends overlay data after the last section.
    pub fn overlay(mut self, data: &[u8]) -> Self {
        self.overlay.extend_from_slice(data);
        self
    }

    /// Appends an Authenticode blob after the overlay.
    pub fn signature(mut self, data: &[u8]) -> Self {
        self.signature.extend_from_slice(data);
        self
    }

    /// Produces the image bytes.
    pub fn build(&self) -> Vec<u8> {
        let mut s = Section::default();
        let mut dirs = [(0_u32, 0_u32); 16];

        if !self.section_bytes.is_empty() {
            s.put(&self.section_bytes);
        }
        if !self.imports.is_empty() {
            dirs[1] = self.write_imports(&mut s);
        }
        if !self.delay_imports.is_empty() {
            dirs[13] = self.write_delay_imports(&mut s);
        }
        if let Some(clr) = &self.clr {
            dirs[14] = write_clr(&mut s, clr);
        }
        let leaves = self.resource_leaves();
        if !leaves.is_empty() {
            s.align(4);
            let rva = s.rva();
            let tree = build_resources(rva, &leaves);
            s.put(&tree);
            dirs[2] = (rva, tree.len() as u32);
        }
        if let Some((module, functions)) = &self.exports {
            dirs[0] = write_exports(&mut s, module, functions);
        }
        if let Some(pdb) = &self.pdb {
            dirs[6] = write_debug(&mut s, pdb);
        }
        if s.data.is_empty() {
            s.put(&[0xc3]);
        }

        let raw_size = align(s.data.len(), 0x200);
        let mut image = self.headers(s.data.len() as u32, raw_size as u32, &dirs);
        image.resize(SECTION_FILE as usize, 0);
        image.extend_from_slice(&s.data);
        image.resize(SECTION_FILE as usize + raw_size, 0);
        image.extend_from_slice(&self.overlay);
        if !self.signature.is_empty() {
            let at = image.len() as u32;
            image.extend_from_slice(&self.signature);
            let dir_at = self.dirs_offset() + 4 * 8;
            write_u32(&mut image, dir_at, at);
            write_u32(&mut image, dir_at + 4, self.signature.len() as u32);
        }
        image
    }

    fn optional_size(&self) -> usize {
        if self.wide { 240 } else { 224 }
    }

    fn dirs_offset(&self) -> usize {
        PE_OFFSET + 24 + if self.wide { 112 } else { 96 }
    }

    fn headers(&self, vsize: u32, raw_size: u32, dirs: &[(u32, u32); 16]) -> Vec<u8> {
        let mut h = vec![0_u8; 0x200];
        h[0..2].copy_from_slice(b"MZ");
        write_u32(&mut h, 0x3c, PE_OFFSET as u32);
        if self.rich {
            h[0x60..0x64].copy_from_slice(b"Rich");
        }
        h[PE_OFFSET..PE_OFFSET + 4].copy_from_slice(b"PE\0\0");
        let coff = PE_OFFSET + 4;
        let nsections = 1 + self.extra_sections.len() as u16;
        write_u16(&mut h, coff, self.machine);
        write_u16(&mut h, coff + 2, nsections);
        write_u32(&mut h, coff + 4, 0x6500_0000);
        write_u16(&mut h, coff + 16, self.optional_size() as u16);
        write_u16(&mut h, coff + 18, self.characteristics);

        let o = coff + 20;
        write_u16(&mut h, o, if self.wide { 0x20b } else { 0x10b });
        h[o + 2] = 14;
        h[o + 3] = 36;
        write_u32(&mut h, o + 16, SECTION_RVA);
        if self.wide {
            write_u64(&mut h, o + 24, 0x1_4000_0000);
        } else {
            write_u32(&mut h, o + 28, 0x40_0000);
        }
        write_u32(&mut h, o + 32, 0x1000);
        write_u32(&mut h, o + 36, 0x200);
        write_u16(&mut h, o + 40, 6);
        write_u16(&mut h, o + 48, 6);
        write_u32(
            &mut h,
            o + 56,
            SECTION_RVA + align(vsize as usize, 0x1000) as u32,
        );
        write_u32(&mut h, o + 60, 0x200);
        write_u16(&mut h, o + 68, self.subsystem);
        write_u16(&mut h, o + 70, 0x8160);
        let count_at = if self.wide { o + 108 } else { o + 92 };
        write_u32(&mut h, count_at, 16);
        let dirs_at = self.dirs_offset();
        for (i, (rva, size)) in dirs.iter().enumerate() {
            write_u32(&mut h, dirs_at + i * 8, *rva);
            write_u32(&mut h, dirs_at + i * 8 + 4, *size);
        }

        let table = o + self.optional_size();
        h[table..table + 6].copy_from_slice(b".rdata");
        write_u32(&mut h, table + 8, vsize);
        write_u32(&mut h, table + 12, SECTION_RVA);
        write_u32(&mut h, table + 16, raw_size);
        write_u32(&mut h, table + 20, SECTION_FILE);
        write_u32(&mut h, table + 36, 0x4000_0040);
        for (i, name) in self.extra_sections.iter().enumerate() {
            let at = table + 40 * (i + 1);
            let n = name.as_bytes();
            h[at..at + n.len().min(8)].copy_from_slice(&n[..n.len().min(8)]);
        }
        h
    }

    fn thunk(&self, s: &mut Section, symbols: &[Sym]) -> u32 {
        // Hint/name entries first, then the lookup table that points at them.
        let names: Vec<Option<u32>> = symbols
            .iter()
            .map(|sym| match sym {
                Sym::Name(n) => {
                    s.align(2);
                    let rva = s.rva();
                    s.put(&[0, 0]);
                    s.put(n.as_bytes());
                    s.put(&[0]);
                    Some(rva)
                }
                Sym::Ordinal(_) => None,
            })
            .collect();
        s.align(8);
        let table = s.rva();
        for (sym, name) in symbols.iter().zip(&names) {
            let value: u64 = match (sym, name) {
                (Sym::Ordinal(o), _) => u64::from(*o) | if self.wide { 1 << 63 } else { 1 << 31 },
                (Sym::Name(_), Some(rva)) => u64::from(*rva),
                (Sym::Name(_), None) => unreachable!(),
            };
            if self.wide {
                s.put(&value.to_le_bytes());
            } else {
                s.put(&(value as u32).to_le_bytes());
            }
        }
        s.put(if self.wide { &[0; 8] } else { &[0; 4] });
        table
    }

    fn write_imports(&self, s: &mut Section) -> (u32, u32) {
        let entries: Vec<(u32, u32)> = self
            .imports
            .iter()
            .map(|(dll, syms)| {
                let name = s.cstr(dll);
                (name, self.thunk(s, syms))
            })
            .collect();
        s.align(4);
        let table = s.rva();
        for (name, thunks) in &entries {
            let mut d = [0_u8; 20];
            d[0..4].copy_from_slice(&thunks.to_le_bytes());
            d[12..16].copy_from_slice(&name.to_le_bytes());
            d[16..20].copy_from_slice(&thunks.to_le_bytes());
            s.put(&d);
        }
        s.put(&[0; 20]);
        (table, (entries.len() as u32 + 1) * 20)
    }

    fn write_delay_imports(&self, s: &mut Section) -> (u32, u32) {
        let entries: Vec<(u32, u32)> = self
            .delay_imports
            .iter()
            .map(|(dll, syms)| {
                let name = s.cstr(dll);
                (name, self.thunk(s, syms))
            })
            .collect();
        s.align(4);
        let table = s.rva();
        for (name, names) in &entries {
            let mut d = [0_u8; 32];
            d[0..4].copy_from_slice(&1_u32.to_le_bytes());
            d[4..8].copy_from_slice(&name.to_le_bytes());
            d[16..20].copy_from_slice(&names.to_le_bytes());
            s.put(&d);
        }
        s.put(&[0; 32]);
        (table, (entries.len() as u32 + 1) * 32)
    }

    fn resource_leaves(&self) -> Vec<(u16, u16, Vec<u8>)> {
        let mut leaves = Vec::new();
        if self.icon {
            let image = b"\x28\0\0\0ICON-PIXELS".to_vec();
            let mut group = vec![0, 0, 1, 0, 1, 0];
            group.extend_from_slice(&[16, 16, 0, 0]);
            group.extend_from_slice(&1_u16.to_le_bytes());
            group.extend_from_slice(&32_u16.to_le_bytes());
            group.extend_from_slice(&(image.len() as u32).to_le_bytes());
            group.extend_from_slice(&1_u16.to_le_bytes());
            leaves.push((3, 1, image));
            leaves.push((14, 1, group));
        }
        for (kind, name, data) in &self.resources {
            leaves.push((*kind, *name, data.clone()));
        }
        for (id, data) in &self.rcdata {
            leaves.push((10, *id, data.clone()));
        }
        if !self.version.is_empty() {
            leaves.push((16, 1, version_resource(&self.version)));
        }
        if let Some(m) = &self.manifest {
            let mut data = b"\xef\xbb\xbf".to_vec();
            data.extend_from_slice(m.as_bytes());
            leaves.push((24, 1, data));
        }
        leaves
    }
}

#[derive(Default)]
struct Section {
    data: Vec<u8>,
}

impl Section {
    fn rva(&self) -> u32 {
        SECTION_RVA + self.data.len() as u32
    }

    fn put(&mut self, bytes: &[u8]) {
        self.data.extend_from_slice(bytes);
    }

    fn align(&mut self, to: usize) {
        let len = align(self.data.len(), to);
        self.data.resize(len, 0);
    }

    fn cstr(&mut self, s: &str) -> u32 {
        let rva = self.rva();
        self.put(s.as_bytes());
        self.put(&[0]);
        rva
    }
}

fn write_clr(s: &mut Section, clr: &Clr) -> (u32, u32) {
    s.align(4);
    let mut version = clr.version.as_bytes().to_vec();
    version.push(0);
    version.resize(align(version.len(), 4), 0);

    let mut strings = vec![0_u8];
    for name in &clr.strings {
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
    }
    strings.resize(align(strings.len(), 4), 0);
    let tables = vec![0_u8; 24];

    // Stream headers: "#~" (12 bytes) and "#Strings" (20 bytes).
    let headers_len = 12 + 20;
    let root_len = 16 + version.len() + 4 + headers_len;
    let tables_off = root_len;
    let strings_off = tables_off + tables.len();

    let mut md = Vec::new();
    md.extend_from_slice(&0x424a_5342_u32.to_le_bytes());
    md.extend_from_slice(&1_u16.to_le_bytes());
    md.extend_from_slice(&1_u16.to_le_bytes());
    md.extend_from_slice(&0_u32.to_le_bytes());
    md.extend_from_slice(&(version.len() as u32).to_le_bytes());
    md.extend_from_slice(&version);
    md.extend_from_slice(&0_u16.to_le_bytes());
    md.extend_from_slice(&2_u16.to_le_bytes());
    md.extend_from_slice(&(tables_off as u32).to_le_bytes());
    md.extend_from_slice(&(tables.len() as u32).to_le_bytes());
    md.extend_from_slice(b"#~\0\0");
    md.extend_from_slice(&(strings_off as u32).to_le_bytes());
    md.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    md.extend_from_slice(b"#Strings\0\0\0\0");
    md.extend_from_slice(&tables);
    md.extend_from_slice(&strings);

    let header_rva = s.rva();
    let md_rva = header_rva + 72;
    let mut h = [0_u8; 72];
    h[0..4].copy_from_slice(&72_u32.to_le_bytes());
    h[4..6].copy_from_slice(&2_u16.to_le_bytes());
    h[6..8].copy_from_slice(&5_u16.to_le_bytes());
    h[8..12].copy_from_slice(&md_rva.to_le_bytes());
    h[12..16].copy_from_slice(&(md.len() as u32).to_le_bytes());
    h[16..20].copy_from_slice(&clr.flags.to_le_bytes());
    s.put(&h);
    s.put(&md);
    (header_rva, 72)
}

fn write_exports(
    s: &mut Section,
    module: &str,
    functions: &[(Option<String>, Export)],
) -> (u32, u32) {
    s.align(4);
    let dir = s.rva();
    let n = functions.len() as u32;
    let named: Vec<(usize, &String)> = functions
        .iter()
        .enumerate()
        .filter_map(|(i, (name, _))| name.as_ref().map(|n| (i, n)))
        .collect();
    // Layout: directory (40), functions (4n), names (4m), ordinals (2m),
    // then strings. Forwarder strings must sit inside the directory range.
    let functions_rva = dir + 40;
    let names_rva = functions_rva + 4 * n;
    let ordinals_rva = names_rva + 4 * named.len() as u32;
    let mut strings: Vec<u8> = Vec::new();
    let strings_rva = ordinals_rva + 2 * named.len() as u32;
    let mut put_str = |text: &str| {
        let rva = strings_rva + strings.len() as u32;
        strings.extend_from_slice(text.as_bytes());
        strings.push(0);
        rva
    };
    let module_rva = put_str(module);
    let name_rvas: Vec<u32> = named.iter().map(|(_, n)| put_str(n)).collect();
    let targets: Vec<u32> = functions
        .iter()
        .map(|(_, e)| match e {
            Export::Code(rva) => *rva,
            Export::Forward(f) => put_str(f),
        })
        .collect();
    let mut d = [0_u8; 40];
    d[12..16].copy_from_slice(&module_rva.to_le_bytes());
    d[16..20].copy_from_slice(&1_u32.to_le_bytes());
    d[20..24].copy_from_slice(&n.to_le_bytes());
    d[24..28].copy_from_slice(&(named.len() as u32).to_le_bytes());
    d[28..32].copy_from_slice(&functions_rva.to_le_bytes());
    d[32..36].copy_from_slice(&names_rva.to_le_bytes());
    d[36..40].copy_from_slice(&ordinals_rva.to_le_bytes());
    s.put(&d);
    for t in &targets {
        s.put(&t.to_le_bytes());
    }
    for r in &name_rvas {
        s.put(&r.to_le_bytes());
    }
    for (i, _) in &named {
        s.put(&(*i as u16).to_le_bytes());
    }
    s.put(&strings);
    let size = s.rva() - dir;
    (dir, size)
}

fn write_debug(s: &mut Section, pdb: &str) -> (u32, u32) {
    s.align(4);
    let mut cv = b"RSDS".to_vec();
    cv.extend_from_slice(&[0x11; 16]);
    cv.extend_from_slice(&1_u32.to_le_bytes());
    cv.extend_from_slice(pdb.as_bytes());
    cv.push(0);
    let cv_rva = s.rva();
    let cv_file = SECTION_FILE + (cv_rva - SECTION_RVA);
    s.put(&cv);
    s.align(4);
    let dir = s.rva();
    let mut e = [0_u8; 28];
    e[12..16].copy_from_slice(&2_u32.to_le_bytes());
    e[16..20].copy_from_slice(&(cv.len() as u32).to_le_bytes());
    e[20..24].copy_from_slice(&cv_rva.to_le_bytes());
    e[24..28].copy_from_slice(&cv_file.to_le_bytes());
    s.put(&e);
    (dir, 28)
}

/// Builds a resource tree with one language (0x409) per name.
fn build_resources(base_rva: u32, leaves: &[(u16, u16, Vec<u8>)]) -> Vec<u8> {
    let mut by_type: BTreeMap<u16, Vec<(u16, &[u8])>> = BTreeMap::new();
    for (kind, name, data) in leaves {
        by_type.entry(*kind).or_default().push((*name, data));
    }

    let mut off = 16 + 8 * by_type.len();
    let mut type_dirs = Vec::new();
    for names in by_type.values() {
        type_dirs.push(off);
        off += 16 + 8 * names.len();
    }
    let mut name_dirs = Vec::new();
    for names in by_type.values() {
        let mut v = Vec::new();
        for _ in names {
            v.push(off);
            off += 16 + 8;
        }
        name_dirs.push(v);
    }
    let mut entries = Vec::new();
    for names in by_type.values() {
        let mut v = Vec::new();
        for _ in names {
            v.push(off);
            off += 16;
        }
        entries.push(v);
    }
    let mut datas = Vec::new();
    for names in by_type.values() {
        let mut v = Vec::new();
        for (_, data) in names {
            off = align(off, 4);
            v.push(off);
            off += data.len();
        }
        datas.push(v);
    }

    let mut t = vec![0_u8; off];
    let dir_header = |t: &mut Vec<u8>, at: usize, ids: usize| {
        write_u16(t, at + 14, ids as u16);
    };
    dir_header(&mut t, 0, by_type.len());
    for (ti, (kind, names)) in by_type.iter().enumerate() {
        let e = 16 + 8 * ti;
        write_u32(&mut t, e, u32::from(*kind));
        write_u32(&mut t, e + 4, 0x8000_0000 | type_dirs[ti] as u32);
        dir_header(&mut t, type_dirs[ti], names.len());
        for (ni, (name, data)) in names.iter().enumerate() {
            let e = type_dirs[ti] + 16 + 8 * ni;
            write_u32(&mut t, e, u32::from(*name));
            write_u32(&mut t, e + 4, 0x8000_0000 | name_dirs[ti][ni] as u32);
            dir_header(&mut t, name_dirs[ti][ni], 1);
            let le = name_dirs[ti][ni] + 16;
            write_u32(&mut t, le, 0x409);
            write_u32(&mut t, le + 4, entries[ti][ni] as u32);
            let de = entries[ti][ni];
            write_u32(&mut t, de, base_rva + datas[ti][ni] as u32);
            write_u32(&mut t, de + 4, data.len() as u32);
            t[datas[ti][ni]..datas[ti][ni] + data.len()].copy_from_slice(data);
        }
    }
    t
}

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn vnode(key: &str, value: &[u8], value_len: u16, text: bool, children: &[Vec<u8>]) -> Vec<u8> {
    let mut n = vec![0_u8; 6];
    write_u16(&mut n, 2, value_len);
    write_u16(&mut n, 4, u16::from(text));
    n.extend_from_slice(&utf16z(key));
    n.resize(align(n.len(), 4), 0);
    n.extend_from_slice(value);
    for child in children {
        n.resize(align(n.len(), 4), 0);
        n.extend_from_slice(child);
    }
    let len = n.len() as u16;
    write_u16(&mut n, 0, len);
    n
}

fn version_resource(strings: &[(&str, &str)]) -> Vec<u8> {
    let mut fixed = vec![0_u8; 52];
    write_u32(&mut fixed, 0, 0xfeef_04bd);
    write_u32(&mut fixed, 4, 0x0001_0000);
    write_u32(&mut fixed, 8, 0x0001_0002);
    write_u32(&mut fixed, 12, 0x0003_0004);
    write_u32(&mut fixed, 16, 0x0001_0002);
    write_u32(&mut fixed, 20, 0x0003_0000);
    let entries: Vec<Vec<u8>> = strings
        .iter()
        .map(|(k, v)| {
            let value = utf16z(v);
            vnode(k, &value, (value.len() / 2) as u16, true, &[])
        })
        .collect();
    let table = vnode("040904b0", &[], 0, true, &entries);
    let sfi = vnode("StringFileInfo", &[], 0, true, &[table]);
    vnode("VS_VERSION_INFO", &fixed, 52, false, &[sfi])
}

fn align(v: usize, to: usize) -> usize {
    v.div_ceil(to) * to
}

fn write_u16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn write_u32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn write_u64(buf: &mut [u8], at: usize, v: u64) {
    buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn dotnet_string(out: &mut Vec<u8>, s: &str) {
    let mut n = s.len();
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
    out.extend_from_slice(s.as_bytes());
}

/// Appends a .NET single-file bundle (format 6) to `prefix`.
///
/// Files are `(path, kind, data, compress)` with kind 1 = assembly,
/// 2 = native, 3 = deps.json, 4 = runtimeconfig.json. Returns the bytes and
/// the manifest offset.
pub fn dotnet_bundle(prefix: &[u8], files: &[(&str, u8, &[u8], bool)]) -> (Vec<u8>, u64) {
    let mut out = prefix.to_vec();
    let mut entries = Vec::new();
    for (path, kind, data, compress) in files {
        let offset = out.len() as i64;
        let stored = if *compress {
            miniz_oxide::deflate::compress_to_vec(data, 6)
        } else {
            data.to_vec()
        };
        out.extend_from_slice(&stored);
        let compressed = if *compress { stored.len() as i64 } else { 0 };
        entries.push((offset, data.len() as i64, compressed, *kind, *path));
    }
    let header = out.len() as u64;
    out.extend_from_slice(&6_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    dotnet_string(&mut out, "bundle-id");
    out.extend_from_slice(&[0; 40]);
    for (offset, size, compressed, kind, path) in entries {
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&compressed.to_le_bytes());
        out.push(kind);
        dotnet_string(&mut out, path);
    }
    (out, header)
}

/// The 32-byte .NET single-file bundle signature.
pub const DOTNET_BUNDLE_MARKER: [u8; 32] = [
    0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
    0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
];

/// A .NET apphost with an embedded single-file bundle.
pub fn dotnet_single_file(files: &[(&str, u8, &[u8], bool)]) -> Vec<u8> {
    let mut marker = b"hostfxr.dll\0".to_vec();
    marker.extend_from_slice(&[0; 8]);
    marker.extend_from_slice(&DOTNET_BUNDLE_MARKER);
    let host = PeBuilder::new().subsystem(3).section_bytes(&marker).build();
    let (mut data, header) = dotnet_bundle(&host, files);
    let at = data
        .windows(32)
        .position(|w| w == DOTNET_BUNDLE_MARKER)
        .unwrap();
    data[at - 8..at].copy_from_slice(&(header as i64).to_le_bytes());
    data
}

/// Builds a ZIP with `(name, data, deflate, unix_mode)` entries.
pub fn zip(entries: &[(&str, &[u8], bool, u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data, deflate, mode) in entries {
        let offset = out.len() as u32;
        let stored = if *deflate {
            miniz_oxide::deflate::compress_to_vec(data, 6)
        } else {
            data.to_vec()
        };
        let crc = crc32fast::hash(data);
        let method: u16 = if *deflate { 8 } else { 0 };
        let mut local = b"PK\x03\x04".to_vec();
        local.extend_from_slice(&20_u16.to_le_bytes());
        local.extend_from_slice(&0_u16.to_le_bytes());
        local.extend_from_slice(&method.to_le_bytes());
        local.extend_from_slice(&[0; 4]);
        local.extend_from_slice(&crc.to_le_bytes());
        local.extend_from_slice(&(stored.len() as u32).to_le_bytes());
        local.extend_from_slice(&(data.len() as u32).to_le_bytes());
        local.extend_from_slice(&(name.len() as u16).to_le_bytes());
        local.extend_from_slice(&0_u16.to_le_bytes());
        local.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&local);
        out.extend_from_slice(&stored);

        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&((3_u16 << 8) | 0x14).to_le_bytes());
        central.extend_from_slice(&20_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&[0; 4]);
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(stored.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 8]);
        central.extend_from_slice(&(mode << 16).to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out
}

fn zlib(data: &[u8]) -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec_zlib(data, 6)
}

/// Builds a PyInstaller 6 PYZ archive: `(module, kind, marshalled code)`,
/// kind 0 = module, 1 = package.
pub fn pyinstaller_pyz(modules: &[(&str, u8, &[u8])], magic: [u8; 4]) -> Vec<u8> {
    let mut out = b"PYZ\0".to_vec();
    out.extend_from_slice(&magic);
    out.extend_from_slice(&[0; 4]);
    let mut toc = vec![b'{'];
    for (name, kind, code) in modules {
        let offset = out.len() as i32;
        let stored = zlib(code);
        out.extend_from_slice(&stored);
        toc.push(b'z');
        toc.push(name.len() as u8);
        toc.extend_from_slice(name.as_bytes());
        toc.extend_from_slice(&[b')', 3, b'i', *kind, 0, 0, 0, b'i']);
        toc.extend_from_slice(&offset.to_le_bytes());
        toc.push(b'i');
        toc.extend_from_slice(&(stored.len() as i32).to_le_bytes());
    }
    toc.push(b'0');
    let toc_at = out.len() as u32;
    out[8..12].copy_from_slice(&toc_at.to_be_bytes());
    out.extend_from_slice(&toc);
    out
}

/// Builds a PyInstaller CArchive with its cookie: `(name, typecode, data,
/// compress)`.
pub fn pyinstaller_carchive(entries: &[(&str, u8, &[u8], bool)], pyver: u32) -> Vec<u8> {
    let mut pkg = Vec::new();
    let mut toc = Vec::new();
    for (name, kind, data, compress) in entries {
        let offset = pkg.len() as u32;
        let stored = if *compress { zlib(data) } else { data.to_vec() };
        pkg.extend_from_slice(&stored);
        let mut name_bytes = name.as_bytes().to_vec();
        name_bytes.push(0);
        while (18 + name_bytes.len()) % 16 != 0 {
            name_bytes.push(0);
        }
        toc.extend_from_slice(&((18 + name_bytes.len()) as u32).to_be_bytes());
        toc.extend_from_slice(&offset.to_be_bytes());
        toc.extend_from_slice(&(stored.len() as u32).to_be_bytes());
        toc.extend_from_slice(&(data.len() as u32).to_be_bytes());
        toc.push(u8::from(*compress));
        toc.push(*kind);
        toc.extend_from_slice(&name_bytes);
    }
    let toc_offset = pkg.len() as u32;
    pkg.extend_from_slice(&toc);
    let total = pkg.len() + 88;
    pkg.extend_from_slice(b"MEI\x0c\x0b\x0a\x0b\x0e");
    pkg.extend_from_slice(&(total as u32).to_be_bytes());
    pkg.extend_from_slice(&toc_offset.to_be_bytes());
    pkg.extend_from_slice(&(toc.len() as u32).to_be_bytes());
    pkg.extend_from_slice(&pyver.to_be_bytes());
    let mut lib = b"python311.dll".to_vec();
    lib.resize(64, 0);
    pkg.extend_from_slice(&lib);
    pkg
}
