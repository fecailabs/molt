//! Features of a JavaScript (Electron/NW.js) application, read from its
//! recovered sources: IPC channels, preload APIs, URL schemes, shortcuts
//! and the platform APIs that need attention on Linux.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use molt_strategy::payload::{ext_is, portable};
use serde::Serialize;

/// Largest source file scanned.
const MAX_FILE: u64 = 8 << 20;
/// Most files scanned.
const MAX_FILES: usize = 20_000;
/// Most names kept per kind.
const MAX_NAMES: usize = 400;

/// What the application's code does, as far as call sites show.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct JsFeatures {
    /// Main-process IPC handlers (`ipcMain.handle/on`).
    pub ipc_handlers: BTreeSet<String>,
    /// APIs exposed to pages through `contextBridge.exposeInMainWorld`.
    pub preload_apis: BTreeSet<String>,
    /// Registered global shortcuts.
    pub global_shortcuts: BTreeSet<String>,
    /// Custom URL schemes handled or registered.
    pub url_schemes: BTreeSet<String>,
    /// Number of `new BrowserWindow(` call sites.
    pub windows: usize,
    /// Electron/Node APIs in use, with call-site counts.
    pub platform_apis: BTreeMap<&'static str, usize>,
    /// Files scanned.
    pub files_scanned: usize,
}

/// Electron/Node APIs whose behaviour differs on Linux: `(needle, name)`.
const PLATFORM_APIS: &[(&str, &str)] = &[
    ("desktopCapturer", "desktopCapturer"),
    ("globalShortcut", "globalShortcut"),
    ("new Tray(", "Tray"),
    ("autoUpdater", "autoUpdater"),
    ("setAsDefaultProtocolClient", "setAsDefaultProtocolClient"),
    ("powerSaveBlocker", "powerSaveBlocker"),
    ("powerMonitor", "powerMonitor"),
    ("systemPreferences", "systemPreferences"),
    ("nativeTheme", "nativeTheme"),
    ("safeStorage", "safeStorage"),
    ("shell.openExternal", "shell.openExternal"),
    ("shell.openPath", "shell.openPath"),
    ("dialog.show", "dialog"),
    ("new Notification(", "Notification"),
    ("clipboard.", "clipboard"),
    ("screen.getAllDisplays", "screen"),
    ("setLoginItemSettings", "setLoginItemSettings"),
    ("child_process", "child_process"),
    ("process.platform", "process.platform"),
    ("win32", "win32 checks"),
    ("\\\\pipe\\\\", "Windows named pipes"),
    ("HKEY_", "registry access"),
    ("powershell", "PowerShell"),
    ("cmd.exe", "cmd.exe"),
];

/// Linux consequences of each platform API, for the dossier.
#[must_use]
pub fn linux_note(api: &str) -> &'static str {
    match api {
        "desktopCapturer" => {
            "screen capture goes through the PipeWire ScreenCast portal on Wayland"
        }
        "globalShortcut" => {
            "works on X11; on Wayland needs the GlobalShortcuts portal (Electron ≥ 33 with ozone)"
        }
        "Tray" => "needs a StatusNotifierItem host (GNOME requires the AppIndicator extension)",
        "autoUpdater" => {
            "Squirrel/NSIS updates do not apply; ship AppImage updates (AppImageUpdate, electron-updater AppImage target)"
        }
        "setAsDefaultProtocolClient" => "register x-scheme-handler/<scheme> in the .desktop file",
        "setLoginItemSettings" => "autostart is an XDG autostart .desktop file",
        "safeStorage" => "backed by libsecret/kwallet; verify a keyring is available",
        "Windows named pipes" => "use Unix domain sockets",
        "registry access" => "move to a config file under $XDG_CONFIG_HOME",
        "PowerShell" | "cmd.exe" => "replace shell invocations with POSIX equivalents",
        "win32 checks" | "process.platform" => "review platform branches for a linux case",
        "child_process" => "check spawned programs exist on Linux",
        _ => "works on Linux; check behaviour",
    }
}

/// Reads the string literal right after `at` (skipping spaces).
fn literal_after(text: &str, at: usize) -> Option<String> {
    let rest = text.get(at..)?.trim_start();
    let quote = rest
        .chars()
        .next()
        .filter(|c| matches!(c, '"' | '\'' | '`'))?;
    let body = rest.get(1..)?;
    let end = body.find(quote)?;
    let value = body.get(..end)?;
    (!value.is_empty() && value.len() < 200 && !value.contains('\n')).then(|| value.to_owned())
}

fn collect(text: &str, needle: &str, out: &mut BTreeSet<String>) {
    let mut from = 0;
    while let Some(pos) = text.get(from..).and_then(|t| t.find(needle)) {
        let at = from.saturating_add(pos).saturating_add(needle.len());
        if let Some(v) = literal_after(text, at) {
            if out.len() < MAX_NAMES {
                out.insert(v);
            }
        }
        from = at;
    }
}

fn count(text: &str, needle: &str) -> usize {
    text.matches(needle).count()
}

/// Scans the application's own code (not `node_modules`).
#[must_use]
pub fn scan(root: &Path) -> JsFeatures {
    let mut f = JsFeatures::default();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.filter_map(std::result::Result::ok) {
            let Ok(kind) = e.file_type() else { continue };
            let name = e.file_name().to_string_lossy().into_owned();
            if kind.is_dir() {
                if name != "node_modules" {
                    stack.push(e.path());
                }
                continue;
            }
            if !(ext_is(&name, "js") || ext_is(&name, "mjs") || ext_is(&name, "cjs")) {
                continue;
            }
            if f.files_scanned >= MAX_FILES || e.metadata().map_or(true, |m| m.len() > MAX_FILE) {
                continue;
            }
            let Ok(text) = fs::read_to_string(e.path()) else {
                continue;
            };
            f.files_scanned = f.files_scanned.saturating_add(1);
            for needle in [
                "ipcMain.handle(",
                "ipcMain.handleOnce(",
                "ipcMain.on(",
                "ipcMain.once(",
            ] {
                collect(&text, needle, &mut f.ipc_handlers);
            }
            collect(&text, "exposeInMainWorld(", &mut f.preload_apis);
            collect(&text, "globalShortcut.register(", &mut f.global_shortcuts);
            collect(&text, "setAsDefaultProtocolClient(", &mut f.url_schemes);
            collect(&text, "protocol.handle(", &mut f.url_schemes);
            collect(
                &text,
                "registerSchemesAsPrivileged([{scheme:",
                &mut f.url_schemes,
            );
            f.windows = f.windows.saturating_add(count(&text, "new BrowserWindow("));
            for (needle, api) in PLATFORM_APIS {
                let n = count(&text, needle);
                if n > 0 {
                    let slot: &mut usize = f.platform_apis.entry(api).or_default();
                    *slot = slot.saturating_add(n);
                }
            }
        }
    }
    f
}

/// Property names the code calls on a native module binding.
///
/// Finds `X = require("...<module>...")` (also `__non_webpack_require__`
/// and `process.dlopen`-style loaders are covered by the file-name match)
/// and collects `X.name(` call sites in the same file.
#[must_use]
pub fn binding_calls(root: &Path, module_file: &str) -> BTreeSet<String> {
    let stem = Path::new(module_file)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut out = BTreeSet::new();
    if stem.is_empty() {
        return out;
    }
    let mut stack = vec![root.to_path_buf()];
    let mut scanned = 0_usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.filter_map(std::result::Result::ok) {
            let Ok(kind) = e.file_type() else { continue };
            let name = e.file_name().to_string_lossy().into_owned();
            if kind.is_dir() {
                if name != "node_modules" {
                    stack.push(e.path());
                }
                continue;
            }
            if !ext_is(&name, "js")
                || scanned >= MAX_FILES
                || e.metadata().map_or(true, |m| m.len() > MAX_FILE)
            {
                continue;
            }
            scanned = scanned.saturating_add(1);
            let Ok(text) = fs::read_to_string(e.path()) else {
                continue;
            };
            if !text.contains(&stem) {
                continue;
            }
            for var in binding_vars(&text, &stem) {
                let needle = format!("{var}.");
                let mut from = 0;
                while let Some(pos) = text.get(from..).and_then(|t| t.find(&needle)) {
                    let start = from.saturating_add(pos);
                    let before_ok = start == 0
                        || text
                            .get(..start)
                            .and_then(|t| t.chars().last())
                            .is_none_or(|c| {
                                !(c.is_alphanumeric() || c == '_' || c == '$' || c == '.')
                            });
                    let at = start.saturating_add(needle.len());
                    let ident: String = text
                        .get(at..)
                        .unwrap_or_default()
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$')
                        .collect();
                    if before_ok && !ident.is_empty() && out.len() < MAX_NAMES {
                        out.insert(ident);
                    }
                    from = at;
                }
            }
        }
    }
    let _ = portable;
    out
}

/// Variables assigned from a `require` whose argument mentions `stem`.
fn binding_vars(text: &str, stem: &str) -> Vec<String> {
    let mut vars = Vec::new();
    let mut from = 0;
    while let Some(pos) = text.get(from..).and_then(|t| t.find(stem)) {
        let at = from.saturating_add(pos);
        // Look back for `name = require(` or `name=require(` within 120 bytes.
        let window_start = at.saturating_sub(120);
        if let Some(window) = text.get(window_start..at) {
            if let Some(req) = window.rfind("require(") {
                let before = window.get(..req).unwrap_or_default().trim_end();
                let before = before.strip_suffix('=').unwrap_or(before).trim_end();
                let var: String = before
                    .chars()
                    .rev()
                    .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$')
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                if !var.is_empty() && !var.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                    vars.push(var);
                }
            }
        }
        from = at.saturating_add(stem.len());
    }
    vars.sort();
    vars.dedup();
    vars
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::{binding_calls, scan};

    #[test]
    fn finds_features_and_binding_calls() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("out/main")).unwrap();
        std::fs::create_dir_all(dir.path().join("node_modules/x")).unwrap();
        std::fs::write(
            dir.path().join("out/main/index.js"),
            r#"const {app}=require("electron");
const a = require("../native/win32-x64/kimi-archive.node");
e.ipcMain.handle("archive:extract", async () => a.extractZip(p));
ipcMain.on('window:close', () => {});
a.listEntries(x); b.notThis();
app.setAsDefaultProtocolClient("kimi");
globalShortcut.register("Alt+Space", f);
new BrowserWindow({}); new BrowserWindow({});
desktopCapturer.getSources(); fetch("\\\\.\\pipe\\kimi");"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("out/preload.js"),
            "contextBridge.exposeInMainWorld(\"kimi\", {})",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("node_modules/x/i.js"),
            "ipcMain.handle('ignored')",
        )
        .unwrap();

        let f = scan(dir.path());
        assert!(f.ipc_handlers.contains("archive:extract"));
        assert!(f.ipc_handlers.contains("window:close"));
        assert!(!f.ipc_handlers.contains("ignored"));
        assert!(f.preload_apis.contains("kimi"));
        assert!(f.url_schemes.contains("kimi"));
        assert!(f.global_shortcuts.contains("Alt+Space"));
        assert_eq!(f.windows, 2);
        assert_eq!(f.platform_apis["desktopCapturer"], 1);
        assert_eq!(f.platform_apis["Windows named pipes"], 1);

        let calls = binding_calls(dir.path(), "out/native/win32-x64/kimi-archive.node");
        assert_eq!(
            calls.into_iter().collect::<Vec<_>>(),
            ["extractZip", "listEntries"]
        );
    }
}
