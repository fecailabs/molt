//! Parser tests against synthetic images.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::range_plus_one
)]

use molt_pe::{
    ClrFlags, DirectoryEntry, Error, FileCharacteristics, Image, ImportedSymbol, Machine, PeKind,
    Subsystem,
};
use molt_testkit::{Clr, PeBuilder, Sym};

#[test]
fn reads_basic_headers_pe32_plus() {
    let data = PeBuilder::new().build();
    let img = Image::parse(&data).unwrap();
    assert_eq!(img.coff().machine, Machine::Amd64);
    assert_eq!(img.optional().kind, PeKind::Pe32Plus);
    assert_eq!(img.optional().subsystem, Subsystem::WindowsGui);
    assert_eq!(img.optional().image_base, 0x1_4000_0000);
    assert_eq!(img.optional().address_of_entry_point, 0x1000);
    assert_eq!(img.sections().len(), 1);
    assert_eq!(img.sections()[0].name, ".rdata");
    assert!(!img.coff().characteristics.has(FileCharacteristics::DLL));
    assert!(img.overlay().is_none());
    assert!(img.signature().is_none());
    assert!(!img.has_rich_header());
}

#[test]
fn reads_basic_headers_pe32() {
    let data = PeBuilder::new().pe32().subsystem(3).rich().dll().build();
    let img = Image::parse(&data).unwrap();
    assert_eq!(img.coff().machine, Machine::I386);
    assert_eq!(img.optional().kind, PeKind::Pe32);
    assert_eq!(img.optional().subsystem, Subsystem::WindowsCui);
    assert_eq!(img.optional().image_base, 0x40_0000);
    assert!(img.coff().characteristics.has(FileCharacteristics::DLL));
    assert!(img.has_rich_header());
}

#[test]
fn unknown_machine_is_preserved() {
    let data = PeBuilder::new().machine(0x5064).build();
    let img = Image::parse(&data).unwrap();
    assert_eq!(img.coff().machine, Machine::Other(0x5064));
    assert_eq!(img.coff().machine_raw, 0x5064);
}

#[test]
fn reads_imports_in_both_widths() {
    for builder in [PeBuilder::new(), PeBuilder::new().pe32()] {
        let data = builder
            .import(
                "KERNEL32.dll",
                &[Sym::Name("ExitProcess"), Sym::Name("GetModuleHandleW")],
            )
            .import("WS2_32.dll", &[Sym::Ordinal(115)])
            .delay_import("d3d11.dll", &[Sym::Name("D3D11CreateDevice")])
            .build();
        let img = Image::parse(&data).unwrap();
        let imports = img.imports().unwrap();
        assert_eq!(imports.len(), 3);
        assert_eq!(imports[0].dll, "KERNEL32.dll");
        assert_eq!(imports[0].dll_lower(), "kernel32.dll");
        assert_eq!(
            imports[0].symbols,
            vec![
                ImportedSymbol::Name("ExitProcess".into()),
                ImportedSymbol::Name("GetModuleHandleW".into())
            ]
        );
        assert_eq!(imports[1].symbols, vec![ImportedSymbol::Ordinal(115)]);
        assert!(!imports[1].delayed);
        assert_eq!(imports[2].dll, "d3d11.dll");
        assert!(imports[2].delayed);
    }
}

#[test]
fn reads_clr_metadata() {
    let data = PeBuilder::new()
        .pe32()
        .import("mscoree.dll", &[Sym::Name("_CorExeMain")])
        .clr(Clr {
            version: "v4.0.30319",
            flags: ClrFlags::IL_ONLY | ClrFlags::PREFERS_32BIT,
            strings: vec!["System.Windows.Forms", "Form1", "mscorlib"],
        })
        .build();
    let img = Image::parse(&data).unwrap();
    let clr = img.clr().unwrap().unwrap();
    assert_eq!(clr.runtime_version, (2, 5));
    assert_eq!(clr.metadata_version, "v4.0.30319");
    assert_eq!(clr.streams, vec!["#~", "#Strings"]);
    assert!(clr.references("System.Windows.Forms"));
    assert!(!clr.references("PresentationFramework"));
    assert!(!clr.is_mixed_mode());
    assert!(clr.flags.has(ClrFlags::PREFERS_32BIT));
}

#[test]
fn native_image_has_no_clr() {
    let img_data = PeBuilder::new().build();
    let img = Image::parse(&img_data).unwrap();
    assert!(img.clr().unwrap().is_none());
    assert!(img.directory(DirectoryEntry::Clr).is_none());
}

#[test]
fn reads_version_info() {
    let data = PeBuilder::new()
        .version_string("ProductName", "Acme Editor")
        .version_string("CompanyName", "Acme Corp")
        .version_string("FileDescription", "Text editor")
        .build();
    let img = Image::parse(&data).unwrap();
    let info = img.version_info().unwrap().unwrap();
    assert_eq!(info.get("ProductName"), Some("Acme Editor"));
    assert_eq!(info.get("CompanyName"), Some("Acme Corp"));
    assert_eq!(info.get("FileDescription"), Some("Text editor"));
    assert_eq!(info.file_version.as_deref(), Some("1.2.3.4"));
    assert_eq!(info.product_version.as_deref(), Some("1.2.3.0"));
}

#[test]
fn reads_manifest_without_bom() {
    let data = PeBuilder::new()
        .manifest("<assembly><dpiAware>true</dpiAware></assembly>")
        .build();
    let img = Image::parse(&data).unwrap();
    let m = img.manifest().unwrap().unwrap();
    assert!(m.starts_with("<assembly>"));
}

#[test]
fn rebuilds_icon_file() {
    let data = PeBuilder::new().icon().build();
    let img = Image::parse(&data).unwrap();
    let ico = img.icon().unwrap().unwrap();
    assert_eq!(&ico[..6], &[0, 0, 1, 0, 1, 0]);
    assert_eq!(&ico[6..10], &[16, 16, 0, 0]);
    let offset = u32::from_le_bytes(ico[18..22].try_into().unwrap());
    assert_eq!(offset, 22);
    assert_eq!(&ico[22..], b"\x28\0\0\0ICON-PIXELS");
}

#[test]
fn lists_resources() {
    let data = PeBuilder::new()
        .icon()
        .rcdata(7, b"payload")
        .manifest("<a/>")
        .build();
    let img = Image::parse(&data).unwrap();
    let res = img.resources().unwrap();
    assert_eq!(res.len(), 4);
    let rc = res.iter().find(|r| r.kind.is(10)).unwrap();
    assert!(rc.name.is(7));
    assert_eq!(rc.language, 0x409);
    assert_eq!(img.resource_data(rc).unwrap(), b"payload");
}

#[test]
fn reads_pdb_path() {
    let data = PeBuilder::new()
        .pdb(r"C:\build\app\target\release\deps\app.pdb")
        .build();
    let img = Image::parse(&data).unwrap();
    assert_eq!(
        img.pdb_path().unwrap().as_deref(),
        Some(r"C:\build\app\target\release\deps\app.pdb")
    );
}

#[test]
fn overlay_excludes_signature() {
    let data = PeBuilder::new()
        .overlay(b"OVERLAY-DATA")
        .signature(b"PKCS7-BLOB")
        .build();
    let img = Image::parse(&data).unwrap();
    let overlay = img.overlay().unwrap();
    assert_eq!(&data[overlay.clone()], b"OVERLAY-DATA");
    let sig = img.signature().unwrap();
    assert_eq!(&data[sig.clone()], b"PKCS7-BLOB");
    assert_eq!(overlay.end, sig.start);
}

#[test]
fn signature_alone_is_not_overlay() {
    let data = PeBuilder::new().signature(b"PKCS7").build();
    let img = Image::parse(&data).unwrap();
    assert!(img.signature().is_some());
    assert!(img.overlay().is_none());
}

#[test]
fn finds_byte_patterns() {
    let data = PeBuilder::new()
        .section_bytes(b"needle-in-a-haystack")
        .build();
    let img = Image::parse(&data).unwrap();
    assert!(img.contains(b"needle"));
    assert!(img.find(b"haystack").is_some());
    assert!(!img.contains(b"nothing-here"));
}

#[test]
fn rva_mapping() {
    let data = PeBuilder::new().section_bytes(b"ABCD").build();
    let img = Image::parse(&data).unwrap();
    assert_eq!(img.rva_to_offset(0x1000), Some(0x200));
    assert_eq!(img.read_rva("t", 0x1000, 4).unwrap(), b"ABCD");
    assert_eq!(img.rva_to_offset(0x10), Some(0x10));
    assert_eq!(img.rva_to_offset(0x9000_0000), None);
}

#[test]
fn rejects_non_pe_input() {
    assert_eq!(Image::parse(b"").unwrap_err(), Error::NotMz);
    assert_eq!(Image::parse(b"\x7fELF....").unwrap_err(), Error::NotMz);

    let mut data = PeBuilder::new().build();
    data[0x80] = b'X';
    assert_eq!(Image::parse(&data).unwrap_err(), Error::NotPe(0x80));

    let mut data = PeBuilder::new().build();
    data[0x3c..0x40].copy_from_slice(&0xffff_fff0_u32.to_le_bytes());
    assert!(matches!(Image::parse(&data), Err(Error::NotPe(_))));
}

#[test]
fn rejects_bad_optional_header() {
    let mut data = PeBuilder::new().build();
    data[0x98..0x9a].copy_from_slice(&0x0107_u16.to_le_bytes());
    assert!(matches!(
        Image::parse(&data),
        Err(Error::Malformed {
            what: "optional header",
            ..
        })
    ));
}

#[test]
fn rejects_too_many_sections() {
    let mut data = PeBuilder::new().build();
    data[0x86..0x88].copy_from_slice(&500_u16.to_le_bytes());
    assert!(matches!(Image::parse(&data), Err(Error::Malformed { .. })));
}

/// Calls every accessor; none of them may panic.
fn exercise(data: &[u8]) {
    if let Ok(img) = Image::parse(data) {
        let _ = img.imports();
        let _ = img.clr();
        let _ = img.resources();
        let _ = img.version_info();
        let _ = img.manifest();
        let _ = img.icon();
        let _ = img.pdb_path();
        let _ = img.overlay();
        let _ = img.signature();
        let _ = img.has_rich_header();
        let _ = img.summary();
        for s in img.sections() {
            let _ = img.section_data(s);
        }
    }
}

fn rich_sample() -> Vec<u8> {
    PeBuilder::new()
        .import("KERNEL32.dll", &[Sym::Name("ExitProcess"), Sym::Ordinal(3)])
        .delay_import("USER32.dll", &[Sym::Name("MessageBoxW")])
        .clr(Clr {
            version: "v4.0.30319",
            flags: 1,
            strings: vec!["System"],
        })
        .version_string("ProductName", "X")
        .manifest("<a/>")
        .icon()
        .pdb("x.pdb")
        .overlay(b"overlay")
        .signature(b"sig")
        .build()
}

#[test]
fn truncation_never_panics() {
    let data = rich_sample();
    for len in 0..data.len() {
        exercise(&data[..len]);
    }
}

#[test]
fn byte_mutation_never_panics() {
    let base = rich_sample();
    // xorshift64: deterministic, no external dependency.
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..4000 {
        let mut data = base.clone();
        for _ in 0..(next() % 8 + 1) {
            let at = (next() % data.len() as u64) as usize;
            data[at] = (next() & 0xff) as u8;
        }
        exercise(&data);
    }
}

#[test]
fn every_byte_flip_never_panics() {
    let base = rich_sample();
    for at in 0..base.len() {
        for v in [0x00, 0xff, 0x80, 0x7f] {
            let mut data = base.clone();
            data[at] = v;
            exercise(&data);
        }
    }
}

#[test]
fn resolves_long_section_names_and_skips_coff_symbols() {
    let mut data = PeBuilder::new().extra_section("/4").build();
    let symtab = data.len() as u32;
    data.extend_from_slice(&[0; 18]);
    let name = b".debug_info\0";
    data.extend_from_slice(&(4 + name.len() as u32).to_le_bytes());
    data.extend_from_slice(name);
    data[0x8c..0x90].copy_from_slice(&symtab.to_le_bytes());
    data[0x90..0x94].copy_from_slice(&1_u32.to_le_bytes());

    let img = Image::parse(&data).unwrap();
    assert_eq!(img.sections()[1].name, ".debug_info");
    assert_eq!(img.coff().number_of_symbols, 1);
    assert!(img.symbol_table().is_some());
    assert!(img.overlay().is_none());
}

#[test]
fn overlay_after_coff_symbols_is_kept() {
    let mut data = PeBuilder::new().build();
    let symtab = data.len() as u32;
    data.extend_from_slice(&[0; 18]);
    data.extend_from_slice(&4_u32.to_le_bytes());
    data.extend_from_slice(b"APPENDED");
    data[0x8c..0x90].copy_from_slice(&symtab.to_le_bytes());
    data[0x90..0x94].copy_from_slice(&1_u32.to_le_bytes());

    let img = Image::parse(&data).unwrap();
    let overlay = img.overlay().unwrap();
    assert_eq!(&data[overlay], b"APPENDED");
}
