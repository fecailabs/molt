//! Copying the program and its files into the bundle.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::Serialize;

use crate::{Error, Result, Subject};

/// Upper bound on files copied from an application directory.
const MAX_FILES: usize = 200_000;

/// What was copied into the payload directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PayloadInfo {
    /// Whether the whole application directory was copied.
    pub whole_directory: bool,
    /// Why that decision was made.
    pub reason: String,
    /// Path of the executable relative to the payload root.
    pub exe: String,
    /// Number of files copied.
    pub files: usize,
    /// Symbolic links that were skipped.
    pub skipped_links: Vec<String>,
    /// Strategy that converted the program found inside an installer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nested: Option<String>,
    /// Icon (`.ico`) of the program, when it is not the input itself.
    #[serde(skip)]
    pub icon: Option<Vec<u8>>,
}

/// DLLs that ship with Windows (or Wine) and never live next to an app.
fn is_system_dll(name: &str) -> bool {
    const SYSTEM: &[&str] = &[
        "kernel32",
        "user32",
        "gdi32",
        "advapi32",
        "shell32",
        "ole32",
        "oleaut32",
        "comctl32",
        "comdlg32",
        "ws2_32",
        "winmm",
        "ntdll",
        "shlwapi",
        "version",
        "imm32",
        "uxtheme",
        "dwmapi",
        "crypt32",
        "bcrypt",
        "secur32",
        "setupapi",
        "winspool",
        "wininet",
        "winhttp",
        "msvcrt",
        "rpcrt4",
        "iphlpapi",
        "dbghelp",
        "psapi",
        "userenv",
        "wtsapi32",
        "netapi32",
        "mpr",
        "opengl32",
        "d3d9",
        "d3d11",
        "d3d12",
        "dxgi",
        "dinput8",
        "xinput1_3",
        "xinput1_4",
        "dsound",
        "mscoree",
        "gdiplus",
        "hid",
        "powrprof",
        "wintrust",
        "normaliz",
    ];
    let stem = name.to_ascii_lowercase();
    let stem = stem.strip_suffix(".dll").unwrap_or(&stem);
    SYSTEM.contains(&stem) || stem.starts_with("api-ms-win-") || stem.starts_with("ext-ms-")
}

/// Decides whether the executable needs the rest of its directory.
fn needs_directory(subject: &Subject<'_>, dir: &Path) -> Option<String> {
    let entries: BTreeSet<String> = fs::read_dir(dir)
        .ok()?
        .filter_map(std::result::Result::ok)
        .map(|e| e.file_name().to_string_lossy().to_ascii_lowercase())
        .collect();
    let imports = subject.image.imports().unwrap_or_default();
    if let Some(dll) = imports
        .iter()
        .map(molt_pe::Import::dll_lower)
        .find(|d| !is_system_dll(d) && entries.contains(d))
    {
        return Some(format!("imports {dll}, which sits next to the executable"));
    }
    let stem = subject
        .path
        .file_stem()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    for marker in [
        "resources".to_owned(),
        format!("{stem}_data"),
        format!("{stem}.dll"),
        format!("{stem}.runtimeconfig.json"),
        format!("{stem}.pck"),
        "data.win".to_owned(),
    ] {
        if entries.contains(&marker) {
            return Some(format!("found {marker} next to the executable"));
        }
    }
    None
}

/// Copies the executable, and its directory when needed, into `dest`.
///
/// # Errors
///
/// Returns an error if a file cannot be read or written, or if the
/// directory holds more than 200 000 files.
pub fn copy(subject: &Subject<'_>, dest: &Path) -> Result<PayloadInfo> {
    let exe_name = subject
        .path
        .file_name()
        .ok_or_else(|| Error::Unsupported("input has no file name".into()))?;
    fs::create_dir_all(dest)?;

    let parent = subject
        .path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let (root, whole, reason) = if let Some(dir) = subject.app_dir {
        (
            dir.to_path_buf(),
            true,
            "application directory given".to_owned(),
        )
    } else if let Some(reason) = needs_directory(subject, parent) {
        (parent.to_path_buf(), true, reason)
    } else {
        (
            parent.to_path_buf(),
            false,
            "no application files next to the executable".to_owned(),
        )
    };

    if !whole {
        fs::copy(subject.path, dest.join(exe_name))?;
        return Ok(PayloadInfo {
            whole_directory: false,
            reason,
            exe: exe_name.to_string_lossy().into_owned(),
            files: 1,
            skipped_links: Vec::new(),
            nested: None,
            icon: None,
        });
    }

    let exe_abs = fs::canonicalize(subject.path)?;
    let root_abs = fs::canonicalize(&root)?;
    let exe_rel = exe_abs.strip_prefix(&root_abs).map_err(|_| {
        Error::Unsupported(format!(
            "{} is not inside the application directory {}",
            subject.path.display(),
            root.display()
        ))
    })?;
    let mut info = PayloadInfo {
        whole_directory: true,
        reason,
        exe: portable(exe_rel),
        files: 0,
        skipped_links: Vec::new(),
        nested: None,
        icon: None,
    };
    copy_tree(&root_abs, &root_abs, dest, &mut info)?;
    Ok(info)
}

/// Copies the directory `src` to `dest`, skipping symbolic links.
/// Returns the number of files copied and the links skipped.
///
/// # Errors
///
/// Returns an error if a file cannot be copied or the tree is too large.
pub fn copy_dir(src: &Path, dest: &Path) -> Result<(usize, Vec<String>)> {
    let mut info = PayloadInfo {
        whole_directory: true,
        reason: String::new(),
        exe: String::new(),
        files: 0,
        skipped_links: Vec::new(),
        nested: None,
        icon: None,
    };
    fs::create_dir_all(dest)?;
    let root = fs::canonicalize(src)?;
    copy_tree(&root, &root, dest, &mut info)?;
    Ok((info.files, info.skipped_links))
}

/// Files with extension `ext` anywhere under `dir`, relative to `dir`.
/// Symbolic links are not followed.
#[must_use]
pub fn find_files(dir: &Path, ext: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = fs::read_dir(&d) else {
            continue;
        };
        for e in entries.filter_map(std::result::Result::ok) {
            let Ok(kind) = e.file_type() else { continue };
            let path = e.path();
            if kind.is_dir() {
                stack.push(path);
            } else if kind.is_file() && ext_is(&e.file_name().to_string_lossy(), ext) {
                if let Ok(rel) = path.strip_prefix(dir) {
                    out.push(portable(rel));
                }
            }
            if out.len() > 10_000 {
                break;
            }
        }
    }
    out.sort();
    out
}

fn copy_tree(root: &Path, dir: &Path, dest: &Path, info: &mut PayloadInfo) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let rel = path.strip_prefix(root).unwrap_or(&path);
        let kind = entry.file_type()?;
        // Links are never followed: they could point anywhere on the host.
        if kind.is_symlink() {
            info.skipped_links.push(portable(rel));
            continue;
        }
        let target = dest.join(rel);
        if kind.is_dir() {
            fs::create_dir_all(&target)?;
            copy_tree(root, &path, dest, info)?;
        } else if kind.is_file() {
            info.files = info.files.saturating_add(1);
            if info.files > MAX_FILES {
                return Err(Error::Unsupported(
                    "application directory has more than 200000 files".into(),
                ));
            }
            fs::copy(&path, &target)?;
        }
    }
    Ok(())
}

/// The directory holding the application: `--app-dir`, or the folder that
/// contains the executable.
#[must_use]
pub fn app_dir(subject: &Subject<'_>) -> PathBuf {
    subject.app_dir.map_or_else(
        || {
            subject
                .path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf()
        },
        Path::to_path_buf,
    )
}

/// The ZIP archive appended to the executable, with its first byte's
/// offset in the file.
#[must_use]
pub fn overlay_zip<'a>(image: &molt_pe::Image<'a>) -> Option<(usize, crate::zip::Archive<'a>)> {
    let overlay = image.overlay()?;
    let data = image.data().get(..overlay.end)?;
    let tail = data.get(overlay.start..)?;
    let start = overlay
        .start
        .checked_add(memchr::memmem::find(tail, b"PK\x03\x04")?)?;
    let archive = crate::zip::Archive::open(data.get(start..)?).ok()?;
    Some((start, archive))
}

/// Case-insensitive file extension check.
#[must_use]
pub fn ext_is(name: &str, ext: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(ext))
}

/// Validates a relative path taken from an archive or bundle.
///
/// Accepts `/` and `\\` as separators. Rejects absolute paths, drive
/// letters, `.` and `..` components, empty components and NUL bytes, so an
/// extracted entry can never land outside the destination directory.
#[must_use]
pub fn safe_relative(path: &str) -> Option<PathBuf> {
    if path.is_empty() || path.contains('\0') || path.starts_with(['/', '\\']) {
        return None;
    }
    let mut out = PathBuf::new();
    for part in path.split(['/', '\\']) {
        if part.is_empty() || part == "." || part == ".." || part.contains(':') {
            return None;
        }
        out.push(part);
    }
    Some(out)
}

/// Joins path components with `/`.
#[must_use]
pub fn portable(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Splits `exe` into `(workdir, program)` relative to the payload root.
#[must_use]
pub fn split_exe(exe: &str) -> (String, String) {
    let p = PathBuf::from(exe);
    let program = p
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let workdir = p.parent().map(portable).unwrap_or_default();
    (workdir, program)
}

#[cfg(test)]
mod tests {
    use super::{is_system_dll, split_exe};

    #[test]
    fn system_dlls() {
        assert!(is_system_dll("KERNEL32.dll"));
        assert!(is_system_dll("api-ms-win-crt-runtime-l1-1-0.dll"));
        assert!(!is_system_dll("Qt5Core.dll"));
        assert!(!is_system_dll("steam_api64.dll"));
    }

    #[test]
    fn safe_relative_paths() {
        use super::safe_relative;
        use std::path::PathBuf;
        assert_eq!(safe_relative("a/b.dll"), Some(PathBuf::from("a/b.dll")));
        assert_eq!(
            safe_relative(r"runtimes\win\x.dll"),
            Some(PathBuf::from("runtimes/win/x.dll"))
        );
        for bad in [
            "",
            "/etc/passwd",
            r"\x",
            "../x",
            "a/../../x",
            "a//b",
            "./a",
            "C:/x",
            "a\0b",
        ] {
            assert_eq!(safe_relative(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn splits_paths() {
        assert_eq!(split_exe("app.exe"), (String::new(), "app.exe".into()));
        assert_eq!(
            split_exe("bin/x64/app.exe"),
            ("bin/x64".into(), "app.exe".into())
        );
    }
}
