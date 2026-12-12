//! Detection rules.

use molt_pe::{Machine, Subsystem};

use crate::context::Context;
use crate::markers::Marker;
use crate::{Confidence, Detection, Family, Finding, GraphicsApi, Toolchain};

use Confidence::{High, Low, Medium};

pub(crate) fn families(ctx: &Context<'_>) -> Vec<Detection> {
    let mut out = Vec::new();
    installers(ctx, &mut out);
    dotnet(ctx, &mut out);
    web_runtimes(ctx, &mut out);
    python(ctx, &mut out);
    java(ctx, &mut out);
    game_engines(ctx, &mut out);
    out.push(Detection::new(Family::Native, "win32", Low).because("fallback for any PE image"));
    out
}

fn installers(ctx: &Context<'_>, out: &mut Vec<Detection>) {
    if ctx.has(Marker::InnoLoader) {
        out.push(
            Detection::new(Family::Installer, "inno-setup", High)
                .because("Inno Setup loader offset table (rDlPtS)"),
        );
    } else if ctx.has(Marker::InnoSetup) {
        out.push(
            Detection::new(Family::Installer, "inno-setup", Medium)
                .because("\"Inno Setup\" string"),
        );
    }
    if ctx.has_in_overlay(Marker::Nsis) {
        out.push(
            Detection::new(Family::Installer, "nsis", High)
                .because("NSIS first header (NullsoftInst) in the overlay"),
        );
    }
    if ctx.has_section(".wixburn") {
        out.push(
            Detection::new(Family::Installer, "wix-burn", High)
                .because(".wixburn section (WiX bootstrapper)"),
        );
    }
    if ctx.has(Marker::InstallShield) {
        out.push(
            Detection::new(Family::Installer, "installshield", Medium)
                .because("\"InstallShield\" string"),
        );
    }
    if ctx.has(Marker::Squirrel) {
        out.push(
            Detection::new(Family::Installer, "squirrel", Medium).because("Squirrel setup stub"),
        );
    }
    if ctx.has_in_overlay(Marker::SevenZip) {
        out.push(
            Detection::new(Family::Installer, "7z-sfx", High)
                .because("7-Zip archive signature in the overlay"),
        );
    }
    if ctx.has_in_overlay(Marker::Rar) {
        out.push(
            Detection::new(Family::Installer, "rar-sfx", High)
                .because("RAR archive signature in the overlay"),
        );
    }
}

fn dotnet(ctx: &Context<'_>, out: &mut Vec<Detection>) {
    if let Some(clr) = &ctx.clr {
        let target = if clr.references("System.Runtime") || clr.references("System.Private.CoreLib")
        {
            "core"
        } else if clr.references("mscorlib") {
            "framework"
        } else {
            "unknown"
        };
        let ui = [
            ("PresentationFramework", "wpf"),
            ("System.Windows.Forms", "winforms"),
            ("Avalonia", "avalonia"),
            ("Microsoft.Maui", "maui"),
            ("Eto", "eto"),
            ("Gtk", "gtk-sharp"),
        ]
        .into_iter()
        .find(|(name, _)| clr.references(name))
        .map_or("none", |(_, ui)| ui);
        out.push(
            Detection::new(Family::DotNet, "assembly", High)
                .because(format!("CLR header, metadata {}", clr.metadata_version))
                .detail("metadata_version", clr.metadata_version.clone())
                .detail("target", target)
                .detail("ui", ui)
                .detail("mixed_mode", clr.is_mixed_mode().to_string())
                .detail(
                    "requires_32bit",
                    clr.flags.has(molt_pe::ClrFlags::REQUIRES_32BIT).to_string(),
                ),
        );
        return;
    }
    if let Some(at) = ctx.hit(Marker::DotNetBundle) {
        // The marker is preceded by the bundle header offset; zero means the
        // apphost was not bundled.
        let offset = at
            .checked_sub(8)
            .and_then(|start| ctx.image.data().get(start..at))
            .and_then(|b| <[u8; 8]>::try_from(b).ok())
            .map_or(0, i64::from_le_bytes);
        if offset > 0 {
            out.push(
                Detection::new(Family::DotNet, "single-file", High)
                    .because("single-file bundle marker with a header offset")
                    .detail("bundle_header_offset", offset.to_string()),
            );
            return;
        }
    }
    if ctx.has(Marker::HostFxr) && ctx.has(Marker::DotNetBundle) {
        out.push(
            Detection::new(Family::DotNet, "apphost", High)
                .because("unbundled .NET apphost (hostfxr loader and bundle placeholder)"),
        );
    } else if ctx.has(Marker::HostFxr) {
        out.push(Detection::new(Family::DotNet, "apphost", Low).because("references hostfxr"));
    }
}

fn web_runtimes(ctx: &Context<'_>, out: &mut Vec<Detection>) {
    let run_as_node = ctx.has(Marker::ElectronRunAsNode);
    let asar = ctx.has(Marker::ElectronAsar);
    if run_as_node || asar {
        let mut d = Detection::new(
            Family::WebRuntime,
            "electron",
            if run_as_node && asar { High } else { Medium },
        );
        if run_as_node {
            d = d.because("ELECTRON_RUN_AS_NODE string");
        }
        if asar {
            d = d.because("electron.asar reference");
        }
        out.push(d);
    }
    if ctx.has(Marker::NwJs) || ctx.imports_dll("nw.dll") {
        out.push(Detection::new(Family::WebRuntime, "nwjs", Medium).because("NW.js runtime"));
    }
    if ctx.has_section(".bun") {
        out.push(
            Detection::new(Family::WebRuntime, "bun", High)
                .because(".bun section with an embedded module graph (bun build --compile)"),
        );
    }
    if ctx.has_in_overlay(Marker::DenoTrailer) || ctx.has(Marker::DenoTrailer) {
        out.push(
            Detection::new(Family::WebRuntime, "deno", Medium)
                .because("deno compile payload trailer"),
        );
    }
    if ctx.has(Marker::NodeSea) {
        out.push(
            Detection::new(Family::WebRuntime, "node-sea", High)
                .because("Node.js single executable application fuse is set"),
        );
    }
    if ctx.has(Marker::Pkg) {
        out.push(
            Detection::new(Family::WebRuntime, "pkg", Medium)
                .because("vercel/pkg payload placeholder"),
        );
    }
    if ctx.has(Marker::Tauri) {
        let mut d = Detection::new(Family::WebRuntime, "tauri", Medium).because("Tauri runtime");
        if ctx.has(Marker::WebView2) {
            d = d.because("WebView2 loader");
        }
        out.push(d);
    }
}

fn python(ctx: &Context<'_>, out: &mut Vec<Detection>) {
    let overlay = ctx.overlay_bytes();
    if let Some(at) = memchr::memmem::rfind(overlay, b"MEI\x0c\x0b\x0a\x0b\x0e") {
        let mut d = Detection::new(Family::Python, "pyinstaller", High)
            .because("PyInstaller archive cookie in the overlay");
        if let Some(version) = pyinstaller_python_version(overlay, at) {
            d = d.detail("python", version);
        }
        out.push(d);
    } else if ctx.has(Marker::PyInstallerMeipass) {
        out.push(
            Detection::new(Family::Python, "pyinstaller", Medium)
                .because("_MEIPASS bootloader string"),
        );
    }
    if ctx.has(Marker::Nuitka) {
        out.push(
            Detection::new(Family::Python, "nuitka", Medium).because("Nuitka onefile bootstrap"),
        );
    }
    if ctx.has(Marker::Py2Exe) {
        out.push(Detection::new(Family::Python, "py2exe", Medium).because("PYTHONSCRIPT resource"));
    }
    if ctx.has(Marker::CxFreeze) {
        out.push(Detection::new(Family::Python, "cx-freeze", Medium).because("cx_Freeze string"));
    }
}

/// Reads the Python version that follows the cookie magic.
fn pyinstaller_python_version(overlay: &[u8], cookie: usize) -> Option<String> {
    // magic(8) package_len(4) toc_offset(4) toc_len(4) python_version(4), big-endian.
    let at = cookie.checked_add(20)?;
    let raw = overlay.get(at..at.checked_add(4)?)?;
    let v = u32::from_be_bytes(raw.try_into().ok()?);
    match v {
        100..=999 => Some(format!("{}.{}", v / 100, v % 100)),
        10..=99 => Some(format!("{}.{}", v / 10, v % 10)),
        _ => None,
    }
}

fn java(ctx: &Context<'_>, out: &mut Vec<Detection>) {
    let jar = ctx.has_in_overlay(Marker::JarManifest);
    let launcher = [
        (Marker::Launch4j, "launch4j"),
        (Marker::Jsmooth, "jsmooth"),
        (Marker::Exe4j, "exe4j"),
        (Marker::WinRun4j, "winrun4j"),
    ]
    .into_iter()
    .find(|(m, _)| ctx.has(*m));
    match (launcher, jar) {
        (Some((_, name)), true) => out.push(
            Detection::new(Family::Java, name, High)
                .because(format!("{name} launcher"))
                .because("JAR manifest in the overlay"),
        ),
        (Some((_, name)), false) => out.push(
            Detection::new(Family::Java, name, Medium)
                .because(format!("{name} launcher; JAR is external")),
        ),
        (None, true) => out.push(
            Detection::new(Family::Java, "embedded-jar", Medium)
                .because("JAR manifest in the overlay"),
        ),
        (None, false) => {}
    }
}

fn game_engines(ctx: &Context<'_>, out: &mut Vec<Detection>) {
    if ctx.imports_dll("unityplayer.dll") {
        out.push(
            Detection::new(Family::GameEngine, "unity", High).because("imports UnityPlayer.dll"),
        );
    } else if ctx.has(Marker::UnityPlayer) {
        out.push(
            Detection::new(Family::GameEngine, "unity", Medium).because("UnityPlayer reference"),
        );
    }
    let overlay = ctx.overlay_bytes();
    if overlay.ends_with(b"GDPC") {
        out.push(
            Detection::new(Family::GameEngine, "godot", High)
                .because("embedded Godot pack (GDPC trailer)"),
        );
    } else if ctx.has(Marker::Godot) {
        out.push(
            Detection::new(Family::GameEngine, "godot", Medium).because("\"Godot Engine\" string"),
        );
    }
    if ctx.has(Marker::Unreal) {
        out.push(
            Detection::new(Family::GameEngine, "unreal", Medium).because("UnrealEngine string"),
        );
    }
    if ctx.has(Marker::GameMaker) {
        out.push(
            Detection::new(Family::GameEngine, "gamemaker", Medium).because("YoYo Games runner"),
        );
    }
    if ctx.imports_dll("love.dll") {
        out.push(Detection::new(Family::GameEngine, "love2d", High).because("imports love.dll"));
    }
}

pub(crate) fn toolchains(ctx: &Context<'_>) -> Vec<Toolchain> {
    let mut out = Vec::new();
    let image = ctx.image;
    if image.has_rich_header() {
        let (major, minor) = image.optional().linker_version;
        out.push(Toolchain {
            name: "msvc",
            version: Some(format!("link {major}.{minor}")),
            evidence: "Rich header in the DOS stub".into(),
        });
    } else if ctx.has(Marker::Gcc) || image.symbol_table().is_some() {
        out.push(Toolchain {
            name: "mingw",
            version: None,
            evidence: "GNU toolchain (GCC tag or COFF symbol table, no Rich header)".into(),
        });
    }
    if let Some(at) = ctx.hit(Marker::GoBuildInfo) {
        out.push(Toolchain {
            name: "go",
            version: go_version(image.data(), at),
            evidence: "Go build info header".into(),
        });
    }
    let pdb = image.pdb_path().ok().flatten().unwrap_or_default();
    if ctx.has(Marker::RustPanic)
        || pdb.contains(r"\target\release\")
        || pdb.contains(r"\target\debug\")
    {
        out.push(Toolchain {
            name: "rust",
            version: None,
            evidence: "Rust standard library paths".into(),
        });
    }
    if ctx.has(Marker::Delphi) || (ctx.has_section("CODE") && ctx.has_section("DATA")) {
        out.push(Toolchain {
            name: "delphi",
            version: None,
            evidence: "Delphi/C++Builder sections or signature".into(),
        });
    }
    if let Some(dll) = ctx.imports_dll_prefix("msvbvm") {
        out.push(Toolchain {
            name: "vb6",
            version: None,
            evidence: format!("imports {dll}"),
        });
    }
    if ctx.has(Marker::AutoIt) {
        out.push(Toolchain {
            name: "autoit",
            version: None,
            evidence: "AutoIt script resource".into(),
        });
    }
    for (prefix, name) in [("qt6core", "qt6"), ("qt5core", "qt5"), ("qtcore4", "qt4")] {
        if let Some(dll) = ctx.imports_dll_prefix(prefix) {
            out.push(Toolchain {
                name,
                version: None,
                evidence: format!("imports {dll}"),
            });
            break;
        }
    }
    out
}

/// Reads the inline version string of a Go build info header.
fn go_version(data: &[u8], at: usize) -> Option<String> {
    // magic(14) ptr_size(1) flags(1) padding to 32; flag bit 1 = inline strings.
    let flags = *data.get(at.checked_add(15)?)?;
    if flags & 2 == 0 {
        return None;
    }
    let mut pos = at.checked_add(32)?;
    let mut len: usize = 0;
    let mut shift = 0_u32;
    loop {
        let b = *data.get(pos)?;
        pos = pos.checked_add(1)?;
        len |= usize::from(b & 0x7f).checked_shl(shift)?;
        if b & 0x80 == 0 {
            break;
        }
        shift = shift.checked_add(7)?;
        if shift > 28 {
            return None;
        }
    }
    let raw = data.get(pos..pos.checked_add(len.min(64))?)?;
    let v = std::str::from_utf8(raw).ok()?;
    v.starts_with("go").then(|| v.to_owned())
}

pub(crate) fn graphics(ctx: &Context<'_>) -> Vec<GraphicsApi> {
    let mut out: Vec<GraphicsApi> = ctx
        .dlls
        .iter()
        .filter_map(|dll| {
            let stem = dll.strip_suffix(".dll").unwrap_or(dll);
            Some(match stem {
                "d3d8" => GraphicsApi::D3d8,
                "d3d9" => GraphicsApi::D3d9,
                "d3d10" | "d3d10_1" | "d3d11" | "dxgi" => GraphicsApi::D3d11,
                "d3d12" => GraphicsApi::D3d12,
                "opengl32" => GraphicsApi::OpenGl,
                "vulkan-1" => GraphicsApi::Vulkan,
                _ => return None,
            })
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

pub(crate) fn packer(ctx: &Context<'_>) -> Option<&'static str> {
    [
        ("UPX0", "upx"),
        (".aspack", "aspack"),
        (".MPRESS1", "mpress"),
        (".themida", "themida"),
        (".winlice", "themida"),
        (".vmp0", "vmprotect"),
        (".enigma1", "enigma"),
    ]
    .into_iter()
    .find(|(section, _)| ctx.has_section(section))
    .map(|(_, name)| name)
}

pub(crate) fn blockers(ctx: &Context<'_>) -> Vec<Finding> {
    let mut out = Vec::new();
    let image = ctx.image;
    match image.optional().subsystem {
        Subsystem::Native => out.push(Finding::new(
            "kernel-driver",
            "native subsystem: this is a driver or boot-time system binary",
        )),
        Subsystem::Efi => out.push(Finding::new("efi-binary", "EFI application or driver")),
        _ => {}
    }
    if ["ntoskrnl.exe", "hal.dll", "fltmgr.sys", "ndis.sys"]
        .iter()
        .any(|d| ctx.imports_dll(d))
    {
        out.push(Finding::new(
            "kernel-driver",
            "imports Windows kernel modules",
        ));
    }
    if image
        .coff()
        .characteristics
        .has(molt_pe::FileCharacteristics::DLL)
    {
        out.push(Finding::new(
            "not-an-executable",
            "this is a DLL; convert the program that loads it",
        ));
    }
    if matches!(image.coff().machine, Machine::Ia64 | Machine::Other(_)) {
        out.push(Finding::new(
            "unsupported-architecture",
            format!(
                "{} code cannot run on Linux desktop hardware",
                image.coff().machine
            ),
        ));
    }
    for (marker, name) in [
        (Marker::Vanguard, "Riot Vanguard"),
        (Marker::GameGuard, "nProtect GameGuard"),
        (Marker::Xigncode, "XIGNCODE3"),
        (Marker::Mhyprot, "mhyprot"),
    ] {
        if ctx.has(marker) {
            out.push(Finding::new(
                "kernel-anti-cheat",
                format!("{name} needs a Windows kernel driver"),
            ));
        }
    }
    if ctx.has(Marker::StarForce) {
        out.push(Finding::new(
            "kernel-drm",
            "StarForce copy protection installs a kernel driver",
        ));
    }
    out
}

pub(crate) fn warnings(ctx: &Context<'_>) -> Vec<Finding> {
    let mut out = Vec::new();
    for (marker, name) in [
        (Marker::EasyAntiCheat, "Easy Anti-Cheat"),
        (Marker::BattlEye, "BattlEye"),
    ] {
        if ctx.has(marker) {
            out.push(Finding::new(
                "anti-cheat",
                format!("{name} works under Proton only if the developer enabled Linux support"),
            ));
        }
    }
    if ctx.has(Marker::Denuvo) {
        out.push(Finding::new(
            "drm",
            "Denuvo may trigger re-activation limits when the environment changes",
        ));
    }
    if ctx.has(Marker::SecuRom) {
        out.push(Finding::new("drm", "SecuROM may refuse to run under Wine"));
    }
    if let Some(p @ ("themida" | "vmprotect" | "enigma")) = packer(ctx) {
        out.push(Finding::new(
            "protector",
            format!("{p} protection often detects Wine as a debugger"),
        ));
    }
    if matches!(ctx.image.coff().machine, Machine::Arm | Machine::Arm64) {
        out.push(Finding::new(
            "arm-binary",
            "ARM Windows code needs an ARM Linux host with Wine for ARM",
        ));
    }
    if ctx
        .image
        .manifest()
        .ok()
        .flatten()
        .is_some_and(|m| m.contains("requireAdministrator"))
    {
        out.push(Finding::new(
            "elevation",
            "manifest requests administrator rights; Wine grants them inside the prefix",
        ));
    }
    if let Some(clr) = &ctx.clr {
        if clr.is_mixed_mode() {
            out.push(Finding::new(
                "mixed-mode",
                "mixed-mode assembly with native code; needs Wine instead of a managed runtime",
            ));
        }
    }
    out
}
