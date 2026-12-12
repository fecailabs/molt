//! Export table and UI resource tests.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

use molt_pe::{Image, ResourceId};
use molt_testkit::{Export, PeBuilder};

fn w(out: &mut Vec<u8>, s: &str) {
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out.extend_from_slice(&[0, 0]);
}

fn u16le(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn u32le(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn align4(out: &mut Vec<u8>) {
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

#[test]
fn exports_by_name_ordinal_and_forwarder() {
    let data = PeBuilder::new()
        .dll()
        .exports(
            "native.node",
            &[
                (Some("napi_register_module_v1"), Export::Code(0x5010)),
                (None, Export::Code(0x5020)),
                (Some("HeapAlloc"), Export::Forward("NTDLL.RtlAllocateHeap")),
            ],
        )
        .build();
    let img = Image::parse(&data).unwrap();
    let e = img.exports().unwrap().unwrap();
    assert_eq!(e.module.as_deref(), Some("native.node"));
    assert_eq!(e.functions.len(), 3);
    assert_eq!(
        e.functions[0].name.as_deref(),
        Some("napi_register_module_v1")
    );
    assert_eq!(e.functions[0].ordinal, 1);
    assert_eq!(e.functions[0].rva, 0x5010);
    assert_eq!(e.functions[1].name, None);
    assert_eq!(e.functions[1].ordinal, 2);
    assert_eq!(
        e.functions[2].forwarder.as_deref(),
        Some("NTDLL.RtlAllocateHeap")
    );
    assert_eq!(e.functions[2].rva, 0);
    assert!(
        Image::parse(&PeBuilder::new().build())
            .unwrap()
            .exports()
            .unwrap()
            .is_none()
    );
}

fn string_block(strings: &[(usize, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for slot in 0..16 {
        match strings.iter().find(|(i, _)| *i == slot) {
            Some((_, s)) => {
                let units: Vec<u16> = s.encode_utf16().collect();
                u16le(&mut out, units.len() as u16);
                for u in units {
                    u16le(&mut out, u);
                }
            }
            None => u16le(&mut out, 0),
        }
    }
    out
}

#[test]
fn string_tables() {
    // Block 2 holds ids 16..31.
    let data = PeBuilder::new()
        .resource(6, 2, &string_block(&[(0, "Open file"), (3, "Ünïcode ✓")]))
        .build();
    let ui = Image::parse(&data).unwrap().ui_resources().unwrap();
    assert_eq!(ui.strings.len(), 2);
    assert_eq!(
        (ui.strings[0].id, ui.strings[0].text.as_str()),
        (16, "Open file")
    );
    assert_eq!(
        (ui.strings[1].id, ui.strings[1].text.as_str()),
        (19, "Ünïcode ✓")
    );
}

#[test]
fn classic_menus() {
    let mut m = Vec::new();
    u16le(&mut m, 0);
    u16le(&mut m, 0);
    // &File popup
    u16le(&mut m, 0x10);
    w(&mut m, "&File");
    u16le(&mut m, 0);
    u16le(&mut m, 100);
    w(&mut m, "&Open...\tCtrl+O");
    u16le(&mut m, 0);
    u16le(&mut m, 0);
    w(&mut m, "");
    u16le(&mut m, 0x80 | 0x08);
    u16le(&mut m, 101);
    w(&mut m, "Auto&save");
    // &Help popup, last
    u16le(&mut m, 0x10 | 0x80);
    w(&mut m, "&Help");
    u16le(&mut m, 0x80 | 0x01);
    u16le(&mut m, 200);
    w(&mut m, "&About");

    let data = PeBuilder::new().resource(4, 1, &m).build();
    let ui = Image::parse(&data).unwrap().ui_resources().unwrap();
    let menu = &ui.menus[0];
    assert_eq!(menu.name, ResourceId::Id(1));
    assert_eq!(menu.items.len(), 2);
    let file = &menu.items[0];
    assert_eq!(file.text, "&File");
    assert_eq!(file.items.len(), 3);
    assert_eq!(
        (file.items[0].id, file.items[0].text.as_str()),
        (100, "&Open...\tCtrl+O")
    );
    assert!(file.items[1].separator);
    assert!(file.items[2].checked);
    assert!(menu.items[1].items[0].disabled);
}

#[test]
fn extended_menus() {
    let mut m = Vec::new();
    u16le(&mut m, 1);
    u16le(&mut m, 4);
    u32le(&mut m, 0);
    // popup "&Edit"
    u32le(&mut m, 0);
    u32le(&mut m, 0);
    u32le(&mut m, 0);
    u16le(&mut m, 0x01 | 0x80);
    w(&mut m, "&Edit");
    align4(&mut m);
    u32le(&mut m, 0);
    // "Undo", disabled
    u32le(&mut m, 0);
    u32le(&mut m, 0x3);
    u32le(&mut m, 300);
    u16le(&mut m, 0);
    w(&mut m, "&Undo");
    align4(&mut m);
    // separator, last
    u32le(&mut m, 0x800);
    u32le(&mut m, 0);
    u32le(&mut m, 0);
    u16le(&mut m, 0x80);
    w(&mut m, "");

    let data = PeBuilder::new().resource(4, 7, &m).build();
    let ui = Image::parse(&data).unwrap().ui_resources().unwrap();
    let edit = &ui.menus[0].items[0];
    assert_eq!(edit.text, "&Edit");
    assert_eq!(edit.items[0].id, 300);
    assert!(edit.items[0].disabled);
    assert!(edit.items[1].separator);
}

/// A classic dialog with a label, an edit box, a checkbox and two buttons.
fn classic_dialog() -> Vec<u8> {
    let mut d = Vec::new();
    u32le(&mut d, 0x80C8_0040); // WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_SETFONT
    u32le(&mut d, 0);
    u16le(&mut d, 5);
    for v in [0_u16, 0, 200, 90] {
        u16le(&mut d, v);
    }
    u16le(&mut d, 0); // no menu
    u16le(&mut d, 0); // default class
    w(&mut d, "Connect");
    u16le(&mut d, 9);
    w(&mut d, "MS Shell Dlg");
    let item = |d: &mut Vec<u8>, style: u32, rect: [u16; 4], id: u16, atom: u16, text: &str| {
        align4(d);
        u32le(d, style | 0x5000_0000);
        u32le(d, 0);
        for v in rect {
            u16le(d, v);
        }
        u16le(d, id);
        u16le(d, 0xffff);
        u16le(d, atom);
        w(d, text);
        u16le(d, 0);
    };
    item(&mut d, 0, [7, 7, 50, 8], 0xffff, 0x82, "&Host:");
    item(&mut d, 0x80, [60, 5, 130, 14], 1001, 0x81, "");
    item(&mut d, 0x3, [7, 25, 100, 10], 1002, 0x80, "&Remember");
    item(&mut d, 0x1, [90, 70, 50, 14], 1, 0x80, "OK");
    item(&mut d, 0x0, [143, 70, 50, 14], 2, 0x80, "Cancel");
    d
}

#[test]
fn classic_dialogs() {
    let data = PeBuilder::new().resource(5, 101, &classic_dialog()).build();
    let ui = Image::parse(&data).unwrap().ui_resources().unwrap();
    let dlg = &ui.dialogs[0];
    assert_eq!(dlg.name, ResourceId::Id(101));
    assert_eq!(dlg.title, "Connect");
    assert_eq!((dlg.width, dlg.height), (200, 90));
    assert_eq!(dlg.font, Some(("MS Shell Dlg".into(), 9)));
    let kinds: Vec<&str> = dlg.controls.iter().map(|c| c.kind).collect();
    assert_eq!(
        kinds,
        [
            "label",
            "text-field",
            "checkbox",
            "default-button",
            "push-button"
        ]
    );
    assert_eq!(dlg.controls[2].text, "&Remember");
    assert_eq!(dlg.controls[2].id, 1002);
    assert_eq!((dlg.controls[1].x, dlg.controls[1].width), (60, 130));
}

#[test]
fn extended_dialogs_with_custom_controls() {
    let mut d = Vec::new();
    u16le(&mut d, 1);
    u16le(&mut d, 0xffff);
    u32le(&mut d, 0);
    u32le(&mut d, 0);
    u32le(&mut d, 0x80C8_0040);
    u16le(&mut d, 1);
    for v in [0_u16, 0, 300, 200] {
        u16le(&mut d, v);
    }
    u16le(&mut d, 0);
    u16le(&mut d, 0);
    w(&mut d, "Files");
    u16le(&mut d, 8);
    u16le(&mut d, 400);
    d.push(0);
    d.push(1);
    w(&mut d, "Segoe UI");
    align4(&mut d);
    u32le(&mut d, 0);
    u32le(&mut d, 0);
    u32le(&mut d, 0x5000_0001);
    for v in [5_u16, 5, 290, 180] {
        u16le(&mut d, v);
    }
    u32le(&mut d, 2000);
    w(&mut d, "SysListView32");
    w(&mut d, "");
    u16le(&mut d, 0);

    let data = PeBuilder::new().resource(5, 102, &d).build();
    let ui = Image::parse(&data).unwrap().ui_resources().unwrap();
    let dlg = &ui.dialogs[0];
    assert_eq!(dlg.title, "Files");
    assert_eq!(dlg.font, Some(("Segoe UI".into(), 8)));
    assert_eq!(dlg.controls[0].class, "SysListView32");
    assert_eq!(dlg.controls[0].kind, "table");
    assert_eq!(dlg.controls[0].id, 2000);
}

#[test]
fn corrupt_ui_resources_never_panic() {
    let base = PeBuilder::new()
        .resource(5, 101, &classic_dialog())
        .resource(6, 1, &string_block(&[(1, "x")]))
        .build();
    for i in 0..base.len() {
        for v in [0x00, 0xff] {
            let mut data = base.clone();
            data[i] = v;
            if let Ok(img) = Image::parse(&data) {
                let _ = img.ui_resources();
                let _ = img.exports();
            }
        }
    }
    for len in 0..base.len() {
        if let Ok(img) = Image::parse(&base[..len]) {
            let _ = img.ui_resources();
        }
    }
}
