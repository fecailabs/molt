//! `DOSSIER.md` and `LEDGER.md`.

use std::fmt::Write as _;

use molt_pe::{MenuItem, UiResources};

use crate::Dossier;
use crate::winapi::ApiUse;

/// Escapes a value for a Markdown table cell.
fn cell(s: &str) -> String {
    s.replace('|', "\\|")
        .replace(['\n', '\r'], " ")
        .replace('&', "")
        .trim()
        .to_owned()
}

/// Human- and agent-readable overview of the dossier.
#[must_use]
pub(crate) fn summary(d: &Dossier, api: &[ApiUse]) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# {} — reconstruction dossier\n", cell(&d.app.name));
    let _ = writeln!(s, "| | |\n|---|---|");
    let _ = writeln!(s, "| Input | `{}` |", cell(&d.input));
    if let Some(i) = &d.installer {
        let _ = writeln!(s, "| Installer | {i} (unpacked without running it) |");
    }
    if let Some(v) = &d.app.version {
        let _ = writeln!(s, "| Version | {} |", cell(v));
    }
    if let Some(p) = &d.app.publisher {
        let _ = writeln!(s, "| Publisher | {} |", cell(p));
    }
    let _ = writeln!(
        s,
        "| Machine | {}{} |",
        d.analysis.machine,
        if d.analysis.gui { ", GUI" } else { ", console" }
    );
    for det in &d.analysis.detections {
        let _ = writeln!(
            s,
            "| Class | {}/{} ({}) |",
            det.family, det.variant, det.confidence
        );
    }
    for t in &d.analysis.toolchains {
        let _ = writeln!(
            s,
            "| Toolchain | {}{} |",
            t.name,
            t.version
                .as_deref()
                .map(|v| format!(" {v}"))
                .unwrap_or_default()
        );
    }
    let _ = writeln!(
        s,
        "| Recovered | {} ({} files{}) |",
        d.recovery.kind,
        d.recovery.files,
        d.recovery
            .source_dir
            .as_deref()
            .map(|p| format!(" in `{p}`"))
            .unwrap_or_default()
    );

    let _ = writeln!(s, "\n## Recommended Linux stack\n");
    for (i, st) in d.stacks.iter().enumerate() {
        let _ = writeln!(s, "{}. **{}** — {}", i.saturating_add(1), st.stack, st.why);
    }

    if !d.analysis.blockers.is_empty() || !d.analysis.warnings.is_empty() {
        let _ = writeln!(s, "\n## Constraints\n");
        for f in d.analysis.blockers.iter().chain(&d.analysis.warnings) {
            let _ = writeln!(s, "- `{}`: {}", f.code, f.message);
        }
    }

    recovered(&mut s, d);
    tables(&mut s, d, api);
    s
}

fn recovered(s: &mut String, d: &Dossier) {
    let _ = writeln!(s, "\n## Recovered code\n");
    if let Some(e) = &d.recovery.entry {
        let _ = writeln!(s, "Entry point: `{}`\n", cell(e));
    }
    for n in &d.recovery.notes {
        let _ = writeln!(s, "- {n}");
    }
    let windows: Vec<_> = d
        .recovery
        .native_modules
        .iter()
        .filter(|m| m.platform == "windows")
        .collect();
    if !windows.is_empty() {
        let _ = writeln!(s, "\n### Native modules built for Windows\n");
        let _ = writeln!(
            s,
            "| Module | Package | Linux build in package | Called from JS | Windows APIs → Linux |\n|---|---|---|---|---|"
        );
        for m in windows {
            let apis: Vec<String> = m
                .windows_apis
                .iter()
                .map(|(a, l)| format!("{a} → {l}"))
                .collect();
            let package = m.package.as_deref().map_or_else(
                || "(application code)".to_owned(),
                |p| format!("{p}@{}", m.version.as_deref().unwrap_or("?")),
            );
            let calls: Vec<String> = m.js_calls.iter().take(12).cloned().collect();
            let _ = writeln!(
                s,
                "| `{}` | {package} | {} | {} | {} |",
                cell(&m.path),
                if m.linux_build_present { "yes" } else { "no" },
                cell(&calls.join(", ")),
                cell(&apis.join("; "))
            );
        }
    }
}

fn features(s: &mut String, d: &Dossier) {
    let Some(f) = &d.recovery.features else {
        return;
    };
    let _ = writeln!(s, "\n## Application features (from the JavaScript)\n");
    let _ = writeln!(
        s,
        "{} source files scanned, {} `BrowserWindow` call sites.\n",
        f.files_scanned, f.windows
    );
    let lists = [
        ("IPC handlers", &f.ipc_handlers),
        ("Preload APIs", &f.preload_apis),
        ("Global shortcuts", &f.global_shortcuts),
        ("URL schemes", &f.url_schemes),
    ];
    for (title, set) in lists {
        if set.is_empty() {
            continue;
        }
        let names: Vec<String> = set
            .iter()
            .take(30)
            .map(|n| format!("`{}`", cell(n)))
            .collect();
        let more = if set.len() > 30 {
            format!(" … {} more in LEDGER.md", set.len().saturating_sub(30))
        } else {
            String::new()
        };
        let _ = writeln!(
            s,
            "- **{title}** ({}): {}{more}",
            set.len(),
            names.join(", ")
        );
    }
    if !f.platform_apis.is_empty() {
        let _ = writeln!(s, "\n| Platform API | Uses | On Linux |\n|---|---|---|");
        for (api, n) in &f.platform_apis {
            let _ = writeln!(s, "| `{api}` | {n} | {} |", crate::js::linux_note(api));
        }
    }
}

fn tables(s: &mut String, d: &Dossier, api: &[ApiUse]) {
    features(s, d);
    let _ = writeln!(s, "\n## Next steps\n");
    for (i, step) in d.recovery.next_steps.iter().enumerate() {
        let _ = writeln!(
            s,
            "{}. `{}` — {}\n   ```\n   {}\n   ```",
            i.saturating_add(1),
            step.tool,
            step.why,
            step.run
        );
    }

    if !d.api_areas.is_empty() {
        let _ = writeln!(s, "\n## Windows API usage\n");
        let _ = writeln!(
            s,
            "{} imported functions, {} with a specific Linux mapping. Full list: `api.json`.\n",
            api.len(),
            d.api_mapped
        );
        let _ = writeln!(s, "| Area | Functions | Linux |\n|---|---|---|");
        for (area, count) in &d.api_areas {
            let linux = api.iter().find(|u| u.area == *area).map_or("", |u| u.linux);
            let _ = writeln!(s, "| {area} | {count} | {} |", cell(linux));
        }
    }

    let st = &d.strings;
    let lists: [(&str, &std::collections::BTreeSet<String>); 4] = [
        ("Services contacted", &st.urls),
        ("Settings (registry)", &st.registry),
        ("Paths", &st.paths),
        ("File types", &st.file_types),
    ];
    for (title, set) in lists {
        if set.is_empty() {
            continue;
        }
        let _ = writeln!(s, "\n## {title}\n");
        for v in set.iter().take(40) {
            let _ = writeln!(s, "- `{}`", cell(v));
        }
        if set.len() > 40 {
            let _ = writeln!(
                s,
                "- … {} more in `dossier.json`",
                set.len().saturating_sub(40)
            );
        }
    }

    if !d.components.is_empty() {
        let _ = writeln!(s, "\n## Other binaries\n");
        let _ = writeln!(s, "| File | Class |\n|---|---|");
        for c in d.components.iter().take(60) {
            let _ = writeln!(s, "| `{}` | {} |", cell(&c.path), c.class);
        }
    }

    let _ = writeln!(
        s,
        "\n## Files\n\n- `dossier.json` — everything above, machine-readable\n- `api.json` — every imported function with its Linux replacement\n- `ui.json` — dialogs, menus and string tables\n- `LEDGER.md` — features to reproduce, to fill in during the rewrite\n- `original/` — the binaries, for decompilation\n- `resources/` — icon and manifest"
    );
}

fn menu_rows(items: &[MenuItem], path: &str, out: &mut String) {
    for item in items {
        if item.separator {
            continue;
        }
        let label = cell(item.text.split('\t').next().unwrap_or(&item.text));
        let full = if path.is_empty() {
            label.clone()
        } else {
            format!("{path} › {label}")
        };
        if item.items.is_empty() {
            let shortcut = item
                .text
                .split_once('\t')
                .map(|(_, k)| format!(" ({})", cell(k)))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "| [ ] | {full}{shortcut} | menu command {} | | |",
                item.id
            );
        } else {
            menu_rows(&item.items, &full, out);
        }
    }
}

/// The feature ledger: one row per behaviour the rewrite must reproduce.
#[must_use]
pub(crate) fn ledger(d: &Dossier, ui: &UiResources) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# Feature ledger — {}\n", cell(&d.app.name));
    let _ = writeln!(
        s,
        "Each row is a behaviour of the original program. Fill in where the rewrite implements it and how it was checked. Add rows for behaviour found in the decompiled or recovered code, citing the function, module or Evidence ID.\n"
    );
    let _ = writeln!(
        s,
        "| Done | Feature | Evidence | Linux implementation | Verified by |\n|---|---|---|---|---|"
    );
    let start = s.len();
    for m in &ui.menus {
        menu_rows(&m.items, "", &mut s);
    }
    for dlg in &ui.dialogs {
        let controls: Vec<String> = dlg
            .controls
            .iter()
            .filter(|c| c.kind != "label" && c.kind != "separator" && c.kind != "group-box")
            .map(|c| format!("{} {}", c.kind, cell(&c.text)).trim().to_owned())
            .take(12)
            .collect();
        let _ = writeln!(
            s,
            "| [ ] | Dialog “{}” | dialog {} ({}×{} DLU): {} | | |",
            cell(&dlg.title),
            match &dlg.name {
                molt_pe::ResourceId::Id(i) => i.to_string(),
                molt_pe::ResourceId::Name(n) => cell(n),
            },
            dlg.width,
            dlg.height,
            controls.join(", ")
        );
    }
    for url in d.strings.urls.iter().take(60) {
        let _ = writeln!(s, "| [ ] | Talks to `{}` | string | | |", cell(url));
    }
    for key in d.strings.registry.iter().take(60) {
        let _ = writeln!(
            s,
            "| [ ] | Setting `{}` | registry key → config file | | |",
            cell(key)
        );
    }
    for ft in &d.strings.file_types {
        let _ = writeln!(
            s,
            "| [ ] | Opens or saves `{}` | file filter | | |",
            cell(ft)
        );
    }
    if let Some(f) = &d.recovery.features {
        js_rows(&mut s, f);
    }
    for m in d
        .recovery
        .native_modules
        .iter()
        .filter(|m| m.platform == "windows" && !m.linux_build_present)
    {
        let _ = writeln!(
            s,
            "| [ ] | Native module `{}` | called from JS: {} | | |",
            cell(m.package.as_deref().unwrap_or(&m.path)),
            cell(
                &m.exports
                    .iter()
                    .take(6)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        );
    }
    if s.len() == start {
        let _ = writeln!(
            s,
            "| [ ] | (no UI resources found; derive features from the decompiled code and a reference screenshot) | | | |"
        );
    }
    let _ = writeln!(
        s,
        "\n## Parity checks\n\n- [ ] Reference screenshots of the original (`molt verify <bundle> --screenshot`) compared with the rewrite\n- [ ] Every ledger row verified\n- [ ] Settings migrate from the registry keys above to the config file\n- [ ] Packaged with `molt package --from-dir` and started from the AppImage"
    );
    s
}

fn js_rows(s: &mut String, f: &crate::js::JsFeatures) {
    for h in &f.ipc_handlers {
        let _ = writeln!(s, "| [ ] | IPC `{}` | `ipcMain` handler | | |", cell(h));
    }
    for p in &f.preload_apis {
        let _ = writeln!(
            s,
            "| [ ] | Preload API `window.{}` | `contextBridge` | | |",
            cell(p)
        );
    }
    for k in &f.global_shortcuts {
        let _ = writeln!(
            s,
            "| [ ] | Global shortcut `{}` | `globalShortcut` | | |",
            cell(k)
        );
    }
    for u in &f.url_schemes {
        let _ = writeln!(
            s,
            "| [ ] | URL scheme `{}://` | protocol registration | | |",
            cell(u)
        );
    }
    for api in f.platform_apis.keys() {
        let _ = writeln!(
            s,
            "| [ ] | Platform behaviour `{api}` | {} | | |",
            crate::js::linux_note(api)
        );
    }
}
