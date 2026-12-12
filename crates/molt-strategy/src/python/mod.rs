//! Frozen Python applications.
//!
//! PyInstaller bundles carry the program as bytecode for one Python
//! version. The bytecode is extracted into a `.pyc` tree and the entry
//! script is started by a small bootstrap on a Linux Python of the same
//! version. Windows builds of compiled packages are left out so the Linux
//! builds installed for that Python are used instead.

pub mod archive;
pub mod marshal;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use molt_detect::Family;

use crate::launch::{Launch, Runner};
use crate::payload::{PayloadInfo, app_dir, ext_is, find_files, safe_relative};
use crate::{Candidate, Error, Requirement, Result, Strategy, Subject, Tier, Verdict};

use archive::{CArchive, Pyz};

/// Runs PyInstaller bytecode on a Linux Python.
#[derive(Debug, Clone, Copy, Default)]
pub struct Python;

/// Top-level standard library modules (3.6 to 3.13). The Linux Python
/// provides these, so bundled copies are not extracted.
const STDLIB: &[&str] = &[
    "__future__",
    "_collections_abc",
    "_compat_pickle",
    "_compression",
    "_markupbase",
    "_osx_support",
    "_py_abc",
    "_pydecimal",
    "_pyio",
    "_sitebuiltins",
    "_strptime",
    "_threading_local",
    "_weakrefset",
    "abc",
    "aifc",
    "argparse",
    "ast",
    "asynchat",
    "asyncio",
    "asyncore",
    "base64",
    "bdb",
    "binhex",
    "bisect",
    "bz2",
    "calendar",
    "cgi",
    "cgitb",
    "chunk",
    "cmd",
    "code",
    "codecs",
    "codeop",
    "collections",
    "colorsys",
    "compileall",
    "concurrent",
    "configparser",
    "contextlib",
    "contextvars",
    "copy",
    "copyreg",
    "cProfile",
    "crypt",
    "csv",
    "ctypes",
    "curses",
    "dataclasses",
    "datetime",
    "dbm",
    "decimal",
    "difflib",
    "dis",
    "distutils",
    "doctest",
    "email",
    "encodings",
    "ensurepip",
    "enum",
    "filecmp",
    "fileinput",
    "fnmatch",
    "fractions",
    "ftplib",
    "functools",
    "genericpath",
    "getopt",
    "getpass",
    "gettext",
    "glob",
    "graphlib",
    "gzip",
    "hashlib",
    "heapq",
    "hmac",
    "html",
    "http",
    "idlelib",
    "imaplib",
    "imghdr",
    "imp",
    "importlib",
    "inspect",
    "io",
    "ipaddress",
    "json",
    "keyword",
    "lib2to3",
    "linecache",
    "locale",
    "logging",
    "lzma",
    "mailbox",
    "mailcap",
    "mimetypes",
    "modulefinder",
    "msilib",
    "multiprocessing",
    "netrc",
    "nntplib",
    "ntpath",
    "nturl2path",
    "numbers",
    "opcode",
    "operator",
    "optparse",
    "os",
    "pathlib",
    "pdb",
    "pickle",
    "pickletools",
    "pipes",
    "pkgutil",
    "platform",
    "plistlib",
    "poplib",
    "posixpath",
    "pprint",
    "profile",
    "pstats",
    "pty",
    "py_compile",
    "pyclbr",
    "pydoc",
    "pydoc_data",
    "queue",
    "quopri",
    "random",
    "re",
    "reprlib",
    "rlcompleter",
    "runpy",
    "sched",
    "secrets",
    "selectors",
    "shelve",
    "shlex",
    "shutil",
    "signal",
    "site",
    "smtpd",
    "smtplib",
    "sndhdr",
    "socket",
    "socketserver",
    "sqlite3",
    "sre_compile",
    "sre_constants",
    "sre_parse",
    "ssl",
    "stat",
    "statistics",
    "string",
    "stringprep",
    "struct",
    "subprocess",
    "sunau",
    "symtable",
    "sysconfig",
    "tabnanny",
    "tarfile",
    "telnetlib",
    "tempfile",
    "textwrap",
    "this",
    "threading",
    "timeit",
    "tkinter",
    "token",
    "tokenize",
    "tomllib",
    "trace",
    "traceback",
    "tracemalloc",
    "tty",
    "turtle",
    "types",
    "typing",
    "unittest",
    "urllib",
    "uu",
    "uuid",
    "venv",
    "warnings",
    "wave",
    "weakref",
    "webbrowser",
    "wsgiref",
    "xdrlib",
    "xml",
    "xmlrpc",
    "zipapp",
    "zipfile",
    "zipimport",
    "zoneinfo",
];

/// Extension modules and DLLs that belong to CPython itself.
const RUNTIME_BINARIES: &[&str] = &[
    "_asyncio",
    "_bz2",
    "_ctypes",
    "_decimal",
    "_elementtree",
    "_hashlib",
    "_lzma",
    "_msi",
    "_multiprocessing",
    "_overlapped",
    "_queue",
    "_socket",
    "_sqlite3",
    "_ssl",
    "_tkinter",
    "_uuid",
    "_wmi",
    "_zoneinfo",
    "pyexpat",
    "select",
    "unicodedata",
    "winsound",
    "libcrypto",
    "libssl",
    "libffi",
    "sqlite3",
    "tcl86t",
    "tk86t",
    "zlib1",
    "ucrtbase",
    "vcruntime140",
    "vcruntime140_1",
    "msvcp140",
    "concrt140",
];

/// Packages that only exist on Windows.
const WINDOWS_ONLY: &[(&str, &str)] = &[
    ("win32api", "pywin32"),
    ("win32con", "pywin32"),
    ("win32gui", "pywin32"),
    ("pythoncom", "pywin32"),
    ("pywintypes", "pywin32"),
    ("win32com", "pywin32"),
    ("comtypes", "comtypes"),
    ("wmi", "WMI"),
    ("pywinauto", "pywinauto"),
    ("winrt", "winrt"),
];

/// Import names whose distribution is named differently.
const DIST_NAMES: &[(&str, &str)] = &[
    ("PIL", "Pillow"),
    ("cv2", "opencv-python"),
    ("yaml", "PyYAML"),
    ("_cffi_backend", "cffi"),
    ("sklearn", "scikit-learn"),
    ("skimage", "scikit-image"),
    ("Crypto", "pycryptodome"),
    ("Cryptodome", "pycryptodomex"),
    ("zmq", "pyzmq"),
    ("google", "protobuf"),
    ("markupsafe", "MarkupSafe"),
    ("fitz", "PyMuPDF"),
    ("wx", "wxPython"),
    ("serial", "pyserial"),
    ("usb", "pyusb"),
    ("Levenshtein", "python-Levenshtein"),
];

/// Everything learned from the archive.
struct App {
    python: (u32, u32),
    main_script: String,
    main_code: Vec<u8>,
    pyz: Option<Pyz>,
    data_files: Vec<(String, Vec<u8>)>,
    /// Folder that plays the role of `sys._MEIPASS` for one-folder builds.
    onedir: Option<PathBuf>,
    /// Compiled third-party packages: import name to `dist==version`.
    compiled: BTreeMap<String, String>,
    windows_only: BTreeSet<&'static str>,
    tk: bool,
    encrypted: bool,
}

fn normalize(name: &str) -> String {
    name.to_ascii_lowercase().replace(['_', '.'], "-")
}

/// Import name that a bundled binary belongs to, or `None` for CPython's
/// own files.
fn owner(path: &str) -> Option<String> {
    let path = path.replace('\\', "/");
    let path = path.strip_prefix("lib-dynload/").unwrap_or(&path);
    let (first, rest) = path.split_once('/').map_or((path, ""), |(a, b)| (a, b));
    if !rest.is_empty() {
        let top = first.strip_suffix(".libs").unwrap_or(first);
        return (!top.is_empty()).then(|| top.to_owned());
    }
    let stem = first.split('.').next().unwrap_or(first);
    let lower = stem.to_ascii_lowercase();
    let runtime = lower.starts_with("python")
        || lower.starts_with("api-ms-")
        || RUNTIME_BINARIES
            .iter()
            .any(|r| lower == *r || lower.starts_with(&format!("{r}-")));
    (!runtime).then(|| stem.to_owned())
}

fn dist_versions(names: impl Iterator<Item = String>) -> BTreeMap<String, String> {
    names
        .filter_map(|n| {
            let n = n.replace('\\', "/");
            let dir = n.split('/').next()?.strip_suffix(".dist-info")?.to_owned();
            let (dist, version) = dir.rsplit_once('-')?;
            Some((normalize(dist), format!("{dist}=={version}")))
        })
        .collect()
}

fn inspect(subject: &Subject<'_>) -> std::result::Result<App, String> {
    let carchive = CArchive::find(subject.image.data()).map_err(|e| e.to_string())?;
    let mut scripts = carchive
        .entries
        .iter()
        .filter(|e| e.kind == 's')
        .filter(|e| {
            !e.name.starts_with("pyiboot")
                && !e.name.starts_with("pyi_rth_")
                && !e.name.starts_with("pyimod")
        });
    let main = scripts.next_back().ok_or("archive has no entry script")?;
    let main_code = carchive.read(main).map_err(|e| e.to_string())?;
    let mut encrypted = carchive
        .entries
        .iter()
        .any(|e| e.name.contains("pyimod00_crypto_key"));

    let pyz = carchive
        .entries
        .iter()
        .find(|e| e.kind == 'z')
        .map(|e| carchive.read(e).and_then(Pyz::parse))
        .transpose()
        .map_err(|e| e.to_string())?;
    if let Some(p) = &pyz {
        encrypted |= p
            .entries
            .iter()
            .any(|e| e.name == "pyimod00_crypto_key" || e.name == "tinyaes");
    }

    let dir = app_dir(subject);
    let onedir = [dir.join("_internal"), dir.clone()]
        .into_iter()
        .find(|d| d.join("base_library.zip").is_file());

    let mut binaries: Vec<String> = carchive
        .entries
        .iter()
        .filter(|e| e.kind == 'b')
        .map(|e| e.name.clone())
        .collect();
    let mut data_names: Vec<String> = carchive
        .entries
        .iter()
        .filter(|e| e.kind == 'x')
        .map(|e| e.name.clone())
        .collect();
    if let Some(root) = &onedir {
        binaries.extend(find_files(root, "pyd"));
        binaries.extend(find_files(root, "dll"));
        data_names.extend(
            fs::read_dir(root)
                .into_iter()
                .flatten()
                .filter_map(std::result::Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned()),
        );
    }

    let mut compiled = compiled_packages(&binaries, &data_names);
    let windows_only = windows_only_packages(pyz.as_ref(), &mut compiled);
    let tk = binaries
        .iter()
        .any(|b| b.to_ascii_lowercase().contains("_tkinter"));
    let data_files = data_files(&carchive).map_err(|e| e.to_string())?;

    Ok(App {
        python: carchive.python,
        main_script: main.name.clone(),
        main_code,
        pyz,
        data_files,
        onedir,
        compiled,
        windows_only,
        tk,
        encrypted,
    })
}

/// Compiled third-party packages: import name to a pinned requirement.
fn compiled_packages(binaries: &[String], data_names: &[String]) -> BTreeMap<String, String> {
    let versions = dist_versions(data_names.iter().cloned());
    let mut compiled = BTreeMap::new();
    for import in binaries.iter().filter_map(|b| owner(b)) {
        let dist = DIST_NAMES
            .iter()
            .find(|(i, _)| *i == import)
            .map_or(import.as_str(), |(_, d)| d);
        let pinned = versions
            .get(&normalize(dist))
            .cloned()
            .unwrap_or_else(|| dist.to_owned());
        compiled.insert(import, pinned);
    }
    compiled
}

/// Windows-only distributions in use. Their binaries are removed from
/// `compiled`, since no Linux build exists to install.
fn windows_only_packages(
    pyz: Option<&Pyz>,
    compiled: &mut BTreeMap<String, String>,
) -> BTreeSet<&'static str> {
    let module_tops: BTreeSet<&str> = pyz
        .iter()
        .flat_map(|p| p.entries.iter())
        .map(|e| e.name.split('.').next().unwrap_or(&e.name))
        .collect();
    let mut found: BTreeSet<&'static str> = WINDOWS_ONLY
        .iter()
        .filter(|(m, _)| module_tops.contains(m) || compiled.contains_key(*m))
        .map(|(_, d)| *d)
        .collect();
    let is_pywin32 =
        |k: &str| k.starts_with("win32") || k.starts_with("pywintypes") || k == "pythoncom";
    if compiled.keys().any(|k| is_pywin32(k)) {
        found.insert("pywin32");
    }
    compiled.retain(|k, _| !is_pywin32(k));
    found
}

/// Data files to extract, without the Tcl/Tk runtime and the bootstrap
/// standard library.
fn data_files(carchive: &CArchive<'_>) -> Result<Vec<(String, Vec<u8>)>> {
    carchive
        .entries
        .iter()
        .filter(|e| e.kind == 'x')
        .filter(|e| {
            let n = e.name.replace('\\', "/");
            !(n.starts_with("_tcl_data/")
                || n.starts_with("_tk_data/")
                || n.starts_with("tcl8/")
                || n == "base_library.zip")
        })
        .map(|e| carchive.read(e).map(|d| (e.name.clone(), d)))
        .collect()
}

impl Strategy for Python {
    fn id(&self) -> &'static str {
        "python"
    }

    fn evaluate(&self, subject: &Subject<'_>) -> Option<Verdict> {
        let d = subject
            .analysis
            .detections
            .iter()
            .find(|d| d.family == Family::Python)?;
        if d.variant != "pyinstaller" {
            return Some(Verdict::Rejected(match d.variant {
                "nuitka" => "Nuitka compiles Python to native Windows code".into(),
                other => format!(
                    "{other} bundles are not handled; only PyInstaller bytecode is extracted"
                ),
            }));
        }
        let app = match inspect(subject) {
            Ok(a) => a,
            Err(reason) => return Some(Verdict::Rejected(reason)),
        };
        if app.encrypted {
            return Some(Verdict::Rejected(
                "bytecode is encrypted with PyInstaller's --key option".into(),
            ));
        }
        if !app.windows_only.is_empty() {
            let names: Vec<&str> = app.windows_only.iter().copied().collect();
            return Some(Verdict::Rejected(format!(
                "uses Windows-only packages: {}",
                names.join(", ")
            )));
        }
        let version = format!("{}.{}", app.python.0, app.python.1);
        let mut notes = vec![format!("entry script {}", app.main_script)];
        if let Some(p) = &app.pyz {
            notes.push(format!("{} bundled modules", p.entries.len()));
        }
        if !app.compiled.is_empty() {
            let pins: Vec<&str> = app.compiled.values().map(String::as_str).collect();
            notes.push(format!(
                "install the Linux builds of these compiled packages for Python {version}: {}",
                pins.join(" ")
            ));
        }
        if app.tk {
            notes.push("uses Tkinter; install Tk support for Python (python3-tk)".into());
        }
        Some(Verdict::Candidate(Candidate {
            strategy: self.id(),
            tier: Tier::Runtime,
            summary: format!("run the bundled bytecode on Linux Python {version}"),
            requires: vec![Requirement::run(
                "python3",
                format!("needs Python {version} exactly; bytecode is version-specific"),
                subject.env,
            )],
            notes,
        }))
    }

    fn prepare(&self, subject: &Subject<'_>, dest: &Path) -> Result<(Launch, PayloadInfo)> {
        let app = inspect(subject).map_err(Error::Unsupported)?;
        let lib = dest.join("lib");
        fs::create_dir_all(&lib)?;
        let mut files = 0_usize;

        if let Some(pyz) = &app.pyz {
            let header = pyc_header(pyz.pyc_magic, app.python);
            for m in &pyz.entries {
                let top = m.name.split('.').next().unwrap_or(&m.name);
                if STDLIB.contains(&top) || app.compiled.contains_key(top) {
                    continue;
                }
                let Some(path) = module_path(&m.name, m.package) else {
                    return Err(Error::Malformed(format!("bad module name {:?}", m.name)));
                };
                let target = lib.join(path);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                let code = pyz.code(m)?;
                if code.is_empty() {
                    continue;
                }
                let mut pyc = header.clone();
                pyc.extend_from_slice(&code);
                fs::write(target, pyc)?;
                files = files.saturating_add(1);
            }
        }

        for (name, data) in &app.data_files {
            let rel = safe_relative(name)
                .ok_or_else(|| Error::Malformed(format!("unsafe data path {name:?}")))?;
            let target = dest.join(rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(target, data)?;
            files = files.saturating_add(1);
        }

        if let Some(root) = &app.onedir {
            files = files.saturating_add(copy_onedir_data(root, dest)?);
        }

        fs::write(dest.join("__main__.code"), &app.main_code)?;
        let exe_name = subject
            .path
            .file_name()
            .map_or_else(|| "app.exe".into(), |n| n.to_string_lossy().into_owned());
        fs::write(
            dest.join("molt_main.py"),
            bootstrap(app.python, &app.main_script, &exe_name),
        )?;
        if !app.compiled.is_empty() {
            let mut req: Vec<&str> = app.compiled.values().map(String::as_str).collect();
            req.sort_unstable();
            req.dedup();
            fs::write(
                dest.join("requirements.txt"),
                format!("{}\n", req.join("\n")),
            )?;
        }
        files = files.saturating_add(2);

        let info = PayloadInfo {
            whole_directory: app.onedir.is_some(),
            reason: format!(
                "extracted Python {}.{} bytecode; Windows binaries left out",
                app.python.0, app.python.1
            ),
            exe: "molt_main.py".into(),
            files,
            skipped_links: Vec::new(),
            nested: None,
            icon: None,
        };
        let launch = Launch {
            runner: Runner::Python {
                version: Some(format!("{}.{}", app.python.0, app.python.1)),
            },
            workdir: String::new(),
            program: "molt_main.py".into(),
            args: Vec::new(),
            env: BTreeMap::from([("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned())]),
        };
        Ok((launch, info))
    }
}

/// `.pyc` header for a sourceless module.
fn pyc_header(magic: [u8; 4], python: (u32, u32)) -> Vec<u8> {
    let mut h = magic.to_vec();
    // 3.7+: flags, mtime, size. 3.3-3.6: mtime, size. 2.x: mtime.
    let zeros = match python {
        (3, minor) if minor >= 7 => 12,
        (3, minor) if minor >= 3 => 8,
        _ => 4,
    };
    h.resize(h.len().saturating_add(zeros), 0);
    h
}

/// `pkg.sub.mod` to `pkg/sub/mod.pyc` or `pkg/sub/mod/__init__.pyc`.
fn module_path(name: &str, package: bool) -> Option<PathBuf> {
    let mut path = PathBuf::new();
    for part in name.split('.') {
        if part.is_empty() || !part.chars().all(|c| c.is_alphanumeric() || c == '_') {
            return None;
        }
        path.push(part);
    }
    if package {
        path.push("__init__.pyc");
    } else {
        path.set_extension("pyc");
    }
    Some(path)
}

/// Copies the data of a one-folder build, leaving Windows binaries behind.
fn copy_onedir_data(root: &Path, dest: &Path) -> Result<usize> {
    let mut count = 0_usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir)?.filter_map(std::result::Result::ok) {
            let kind = e.file_type()?;
            let path = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if kind.is_dir() {
                if name != "_internal" || dir != root {
                    stack.push(path);
                }
                continue;
            }
            if !kind.is_file()
                || ["pyd", "dll", "exe"].iter().any(|x| ext_is(&name, x))
                || name == "base_library.zip"
            {
                continue;
            }
            let rel = path.strip_prefix(root).unwrap_or(&path);
            let target = dest.join(rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(&path, target)?;
            count = count.saturating_add(1);
        }
    }
    Ok(count)
}

fn bootstrap(python: (u32, u32), script: &str, exe: &str) -> String {
    let (major, minor) = python;
    let script = script.replace(['"', '\\', '\n', '\r'], "_");
    let exe = exe.replace(['"', '\\', '\n', '\r'], "_");
    format!(
        r#""""Starts a PyInstaller application converted by molt."""
import marshal
import os
import sys

if sys.version_info[:2] != ({major}, {minor}):
    sys.exit(
        "this program was built for Python {major}.{minor}; "
        "set MOLT_PYTHON to a Python {major}.{minor} interpreter"
    )

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(here, "lib"))
# Applications locate their bundled files through these two attributes.
sys.frozen = True
sys._MEIPASS = here
sys.argv[0] = os.path.join(here, "{exe}")

with open(os.path.join(here, "__main__.code"), "rb") as f:
    code = marshal.load(f)

namespace = {{
    "__name__": "__main__",
    "__file__": os.path.join(here, "{script}.py"),
    "__builtins__": __builtins__,
}}
exec(code, namespace)
"#
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]

    use std::path::PathBuf;

    use super::{dist_versions, module_path, owner, pyc_header};

    #[test]
    fn maps_binaries_to_packages() {
        assert_eq!(
            owner("numpy/core/_multiarray_umath.cp311-win_amd64.pyd").as_deref(),
            Some("numpy")
        );
        assert_eq!(
            owner(r"PyQt5\Qt5\bin\Qt5Core.dll").as_deref(),
            Some("PyQt5")
        );
        assert_eq!(
            owner("numpy.libs/libopenblas.dll").as_deref(),
            Some("numpy")
        );
        assert_eq!(
            owner("_cffi_backend.cp311-win_amd64.pyd").as_deref(),
            Some("_cffi_backend")
        );
        assert_eq!(owner("python311.dll"), None);
        assert_eq!(owner("_ssl.pyd"), None);
        assert_eq!(owner("libcrypto-3.dll"), None);
        assert_eq!(owner("VCRUNTIME140.dll"), None);
    }

    #[test]
    fn reads_dist_info_versions() {
        let v = dist_versions(
            [
                "numpy-1.26.4.dist-info/METADATA".to_owned(),
                "Pillow-10.2.0.dist-info\\RECORD".to_owned(),
            ]
            .into_iter(),
        );
        assert_eq!(v["numpy"], "numpy==1.26.4");
        assert_eq!(v["pillow"], "Pillow==10.2.0");
    }

    #[test]
    fn module_paths() {
        assert_eq!(
            module_path("a.b.c", false),
            Some(PathBuf::from("a/b/c.pyc"))
        );
        assert_eq!(
            module_path("pkg", true),
            Some(PathBuf::from("pkg/__init__.pyc"))
        );
        assert_eq!(module_path("a..b", false), None);
        assert_eq!(module_path("../x", false), None);
        assert_eq!(module_path("a/b", false), None);
    }

    #[test]
    fn pyc_headers() {
        assert_eq!(pyc_header([1, 2, 3, 4], (3, 11)).len(), 16);
        assert_eq!(pyc_header([1, 2, 3, 4], (3, 6)).len(), 12);
        assert_eq!(pyc_header([1, 2, 3, 4], (2, 7)).len(), 8);
    }
}
