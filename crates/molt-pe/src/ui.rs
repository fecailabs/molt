//! User interface resources: string tables, menus and dialog templates.
//!
//! These describe a Win32 program's interface without running it, which is
//! the starting point for rebuilding that interface with a Linux toolkit.

use serde::Serialize;

use crate::read::Bytes;
use crate::resources::utf16le;
use crate::{Image, ResourceId, Result};

const RT_MENU: u16 = 4;
const RT_DIALOG: u16 = 5;
const RT_STRING: u16 = 6;
const MAX_DEPTH: u8 = 8;
const MAX_ITEMS: usize = 4096;

/// One string from a string table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UiString {
    /// String identifier.
    pub id: u32,
    /// Language of the table.
    pub language: u16,
    /// Text.
    pub text: String,
}

/// One menu entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MenuItem {
    /// Command identifier (0 for popups and separators).
    pub id: u32,
    /// Label, with `&` marking the access key and `\t` before the shortcut.
    pub text: String,
    /// Whether this entry is a separator.
    pub separator: bool,
    /// Whether the entry starts disabled or grayed.
    pub disabled: bool,
    /// Whether the entry starts checked.
    pub checked: bool,
    /// Sub-menu entries.
    pub items: Vec<MenuItem>,
}

/// A menu resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Menu {
    /// Resource name.
    pub name: ResourceId,
    /// Top-level entries.
    pub items: Vec<MenuItem>,
}

/// A control in a dialog template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Control {
    /// Window class: a predefined class name or a custom one.
    pub class: String,
    /// What the control is, derived from class and style (`push-button`,
    /// `checkbox`, `radio`, `group-box`, `label`, `text-field`, ...).
    pub kind: &'static str,
    /// Caption or text.
    pub text: String,
    /// Control identifier.
    pub id: u32,
    /// Position and size in dialog units.
    pub x: i16,
    /// Position and size in dialog units.
    pub y: i16,
    /// Position and size in dialog units.
    pub width: i16,
    /// Position and size in dialog units.
    pub height: i16,
    /// Window style bits.
    pub style: u32,
}

/// A dialog template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Dialog {
    /// Resource name.
    pub name: ResourceId,
    /// Window title.
    pub title: String,
    /// Size in dialog units.
    pub width: i16,
    /// Size in dialog units.
    pub height: i16,
    /// Font face and point size, when set.
    pub font: Option<(String, u16)>,
    /// Controls, in tab order.
    pub controls: Vec<Control>,
}

/// Everything the UI resources describe.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct UiResources {
    /// String tables.
    pub strings: Vec<UiString>,
    /// Menus.
    pub menus: Vec<Menu>,
    /// Dialogs.
    pub dialogs: Vec<Dialog>,
}

pub(crate) fn parse(image: &Image<'_>) -> Result<UiResources> {
    let mut ui = UiResources::default();
    for r in image.resources()? {
        let Ok(data) = image.resource_data(&r) else {
            continue;
        };
        match r.kind {
            ResourceId::Id(RT_STRING) => {
                if let ResourceId::Id(block) = r.name {
                    string_block(data, block, r.language, &mut ui.strings);
                }
            }
            ResourceId::Id(RT_MENU) => {
                if let Some(items) = menu(data) {
                    ui.menus.push(Menu {
                        name: r.name.clone(),
                        items,
                    });
                }
            }
            ResourceId::Id(RT_DIALOG) => {
                if let Some(mut d) = dialog(data) {
                    d.name = r.name.clone();
                    ui.dialogs.push(d);
                }
            }
            _ => {}
        }
    }
    Ok(ui)
}

/// A string table block holds 16 strings: ids `(block - 1) * 16 ..`.
fn string_block(data: &[u8], block: u16, language: u16, out: &mut Vec<UiString>) {
    let b = Bytes::new(data);
    let first = u32::from(block.saturating_sub(1)).saturating_mul(16);
    let mut at = 0_usize;
    for i in 0..16_u32 {
        let Ok(len) = b.u16("string table", at) else {
            return;
        };
        let chars = usize::from(len).saturating_mul(2);
        at = at.saturating_add(2);
        let Ok(raw) = b.slice("string table", at, chars) else {
            return;
        };
        at = at.saturating_add(chars);
        if len > 0 {
            out.push(UiString {
                id: first.saturating_add(i),
                language,
                text: utf16le(raw),
            });
        }
    }
}

/// Reads a NUL-terminated UTF-16 string; returns it and the next offset.
fn wstr(b: Bytes<'_>, at: usize) -> Option<(String, usize)> {
    let mut units = Vec::new();
    let mut pos = at;
    loop {
        let u = b.u16("string", pos).ok()?;
        pos = pos.checked_add(2)?;
        if u == 0 {
            break;
        }
        units.push(u);
        if units.len() > 4096 {
            return None;
        }
    }
    Some((String::from_utf16_lossy(&units), pos))
}

/// `sz_Or_Ord`: 0 = none, 0xFFFF + ordinal, or a string.
fn sz_or_ord(b: Bytes<'_>, at: usize) -> Option<(Option<String>, Option<u16>, usize)> {
    match b.u16("sz_Or_Ord", at).ok()? {
        0 => Some((None, None, at.checked_add(2)?)),
        0xffff => Some((
            None,
            Some(b.u16("sz_Or_Ord", at.checked_add(2)?).ok()?),
            at.checked_add(4)?,
        )),
        _ => {
            let (s, next) = wstr(b, at)?;
            Some((Some(s), None, next))
        }
    }
}

const fn align4(v: usize) -> usize {
    match v.checked_add(3) {
        Some(x) => x & !3,
        None => usize::MAX,
    }
}

fn menu(data: &[u8]) -> Option<Vec<MenuItem>> {
    let b = Bytes::new(data);
    let version = b.u16("menu header", 0).ok()?;
    let offset = usize::from(b.u16("menu header", 2).ok()?);
    let mut count = 0_usize;
    if version == 1 {
        // MENUEX_TEMPLATE_HEADER: version, offset, help id; items follow.
        let start = 4_usize.checked_add(offset)?;
        menu_ex_items(b, start, 0, &mut count).map(|(items, _)| items)
    } else {
        menu_items(b, 4_usize.checked_add(offset)?, 0, &mut count).map(|(items, _)| items)
    }
}

fn menu_items(
    b: Bytes<'_>,
    mut at: usize,
    depth: u8,
    count: &mut usize,
) -> Option<(Vec<MenuItem>, usize)> {
    const MF_GRAYED: u16 = 0x01;
    const MF_DISABLED: u16 = 0x02;
    const MF_CHECKED: u16 = 0x08;
    const MF_POPUP: u16 = 0x10;
    const MF_END: u16 = 0x80;
    if depth > MAX_DEPTH {
        return None;
    }
    let mut items = Vec::new();
    loop {
        *count = count.saturating_add(1);
        if *count > MAX_ITEMS {
            return None;
        }
        let flags = b.u16("menu item", at).ok()?;
        at = at.checked_add(2)?;
        let mut id = 0;
        if flags & MF_POPUP == 0 {
            id = u32::from(b.u16("menu item", at).ok()?);
            at = at.checked_add(2)?;
        }
        let (text, next) = wstr(b, at)?;
        at = next;
        let mut item = MenuItem {
            id,
            separator: flags & MF_POPUP == 0 && id == 0 && text.is_empty(),
            text,
            disabled: flags & (MF_GRAYED | MF_DISABLED) != 0,
            checked: flags & MF_CHECKED != 0,
            items: Vec::new(),
        };
        if flags & MF_POPUP != 0 {
            let (sub, next) = menu_items(b, at, depth.saturating_add(1), count)?;
            item.items = sub;
            at = next;
        }
        items.push(item);
        if flags & MF_END != 0 {
            return Some((items, at));
        }
    }
}

fn menu_ex_items(
    b: Bytes<'_>,
    mut at: usize,
    depth: u8,
    count: &mut usize,
) -> Option<(Vec<MenuItem>, usize)> {
    const MFT_SEPARATOR: u32 = 0x800;
    const MFS_DISABLED: u32 = 0x3;
    const MFS_CHECKED: u32 = 0x8;
    if depth > MAX_DEPTH {
        return None;
    }
    let mut items = Vec::new();
    loop {
        *count = count.saturating_add(1);
        if *count > MAX_ITEMS {
            return None;
        }
        at = align4(at);
        let kind = b.u32("menuex item", at).ok()?;
        let state = b.u32("menuex item", at.checked_add(4)?).ok()?;
        let id = b.u32("menuex item", at.checked_add(8)?).ok()?;
        let flags = b.u16("menuex item", at.checked_add(12)?).ok()?;
        let (text, next) = wstr(b, at.checked_add(14)?)?;
        at = align4(next);
        let mut item = MenuItem {
            id,
            text,
            separator: kind & MFT_SEPARATOR != 0,
            disabled: state & MFS_DISABLED != 0,
            checked: state & MFS_CHECKED != 0,
            items: Vec::new(),
        };
        if flags & 0x01 != 0 {
            // Popup: help id, then the sub-menu.
            at = at.checked_add(4)?;
            let (sub, next) = menu_ex_items(b, at, depth.saturating_add(1), count)?;
            item.items = sub;
            at = next;
        }
        items.push(item);
        if flags & 0x80 != 0 {
            return Some((items, at));
        }
    }
}

fn predefined_class(atom: u16) -> &'static str {
    match atom {
        0x80 => "Button",
        0x81 => "Edit",
        0x82 => "Static",
        0x83 => "ListBox",
        0x84 => "ScrollBar",
        0x85 => "ComboBox",
        _ => "Unknown",
    }
}

/// Classifies a control the way a toolkit port needs it.
fn control_kind(class: &str, style: u32) -> &'static str {
    let lower = class.to_ascii_lowercase();
    match lower.as_str() {
        "button" => match style & 0xf {
            0x2 | 0x3 | 0x5 | 0x6 => "checkbox",
            0x4 | 0x9 => "radio",
            0x7 => "group-box",
            0x1 => "default-button",
            _ => "push-button",
        },
        "edit" => {
            if style & 0x4 != 0 {
                "text-area"
            } else if style & 0x20 != 0 {
                "password-field"
            } else {
                "text-field"
            }
        }
        "static" => match style & 0x1f {
            0x3 | 0xe => "image",
            0x10..=0x12 => "separator",
            _ => "label",
        },
        "listbox" => "list",
        "combobox" => "combo-box",
        "scrollbar" => "scrollbar",
        "msctls_progress32" => "progress-bar",
        "msctls_trackbar32" => "slider",
        "msctls_updown32" => "spin-button",
        "systreeview32" => "tree",
        "syslistview32" => "table",
        "systabcontrol32" => "tabs",
        "richedit20w" | "richedit50w" | "richedit20a" => "rich-text",
        "syslink" => "link",
        "sysdatetimepick32" => "date-picker",
        _ => "custom",
    }
}

#[allow(clippy::many_single_char_names)]
fn dialog(data: &[u8]) -> Option<Dialog> {
    const DS_SETFONT: u32 = 0x40;
    let b = Bytes::new(data);
    let extended = b.u16("dialog", 0).ok()? == 1 && b.u16("dialog", 2).ok()? == 0xffff;
    let (style, count, mut at);
    let (width, height);
    if extended {
        // DLGTEMPLATEEX: ver, sig, helpID, exStyle, style, cDlgItems, x, y, cx, cy.
        style = b.u32("dialog", 12).ok()?;
        count = b.u16("dialog", 16).ok()?;
        width = i16::from_le_bytes(b.u16("dialog", 22).ok()?.to_le_bytes());
        height = i16::from_le_bytes(b.u16("dialog", 24).ok()?.to_le_bytes());
        at = 26;
    } else {
        // DLGTEMPLATE: style, exStyle, cdit, x, y, cx, cy.
        style = b.u32("dialog", 0).ok()?;
        count = b.u16("dialog", 8).ok()?;
        width = i16::from_le_bytes(b.u16("dialog", 14).ok()?.to_le_bytes());
        height = i16::from_le_bytes(b.u16("dialog", 16).ok()?.to_le_bytes());
        at = 18;
    }
    let (_, _, next) = sz_or_ord(b, at)?; // menu
    let (_, _, next) = sz_or_ord(b, next)?; // window class
    let (title, next) = wstr(b, next)?;
    at = next;
    let mut font = None;
    if style & DS_SETFONT != 0 {
        let size = b.u16("dialog font", at).ok()?;
        at = at.checked_add(if extended { 6 } else { 2 })?;
        let (face, next) = wstr(b, at)?;
        font = Some((face, size));
        at = next;
    }

    let mut controls = Vec::new();
    for _ in 0..count.min(1024) {
        at = align4(at);
        let (style, x, y, w, h, id);
        if extended {
            style = b.u32("dialog item", at.checked_add(8)?).ok()?;
            x = b.u16("dialog item", at.checked_add(12)?).ok()?;
            y = b.u16("dialog item", at.checked_add(14)?).ok()?;
            w = b.u16("dialog item", at.checked_add(16)?).ok()?;
            h = b.u16("dialog item", at.checked_add(18)?).ok()?;
            id = b.u32("dialog item", at.checked_add(20)?).ok()?;
            at = at.checked_add(24)?;
        } else {
            style = b.u32("dialog item", at).ok()?;
            x = b.u16("dialog item", at.checked_add(8)?).ok()?;
            y = b.u16("dialog item", at.checked_add(10)?).ok()?;
            w = b.u16("dialog item", at.checked_add(12)?).ok()?;
            h = b.u16("dialog item", at.checked_add(14)?).ok()?;
            id = u32::from(b.u16("dialog item", at.checked_add(16)?).ok()?);
            at = at.checked_add(18)?;
        }
        let (class_name, class_atom, next) = sz_or_ord(b, at)?;
        let class =
            class_name.unwrap_or_else(|| predefined_class(class_atom.unwrap_or(0)).to_owned());
        let (text, text_ord, next) = sz_or_ord(b, next)?;
        let extra = usize::from(b.u16("dialog item", next).ok()?);
        at = next.checked_add(2)?.checked_add(extra)?;
        let signed = |v: u16| i16::from_le_bytes(v.to_le_bytes());
        controls.push(Control {
            kind: control_kind(&class, style),
            class,
            text: text.unwrap_or_else(|| text_ord.map(|o| format!("#{o}")).unwrap_or_default()),
            id,
            x: signed(x),
            y: signed(y),
            width: signed(w),
            height: signed(h),
            style,
        });
    }
    Some(Dialog {
        name: ResourceId::Id(0),
        title,
        width,
        height,
        font,
        controls,
    })
}

#[cfg(test)]
mod tests {
    use super::control_kind;

    #[test]
    fn classifies_controls() {
        assert_eq!(control_kind("Button", 0x0), "push-button");
        assert_eq!(control_kind("Button", 0x3), "checkbox");
        assert_eq!(control_kind("Button", 0x9), "radio");
        assert_eq!(control_kind("Button", 0x7), "group-box");
        assert_eq!(control_kind("Edit", 0x20), "password-field");
        assert_eq!(control_kind("Edit", 0x4), "text-area");
        assert_eq!(control_kind("SysListView32", 0), "table");
        assert_eq!(control_kind("MyWidget", 0), "custom");
    }
}
