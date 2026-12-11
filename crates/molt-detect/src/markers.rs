//! Byte signatures searched for in every input.

/// Identifier of a byte signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Marker {
    // .NET
    DotNetBundle,
    HostFxr,
    // Web runtimes
    ElectronRunAsNode,
    ElectronAsar,
    NwJs,
    Tauri,
    WebView2,
    // Python
    PyInstallerMeipass,
    Nuitka,
    Py2Exe,
    CxFreeze,
    // Java
    Launch4j,
    Jsmooth,
    Exe4j,
    WinRun4j,
    JarManifest,
    // Installers
    InnoSetup,
    InnoLoader,
    Nsis,
    InstallShield,
    SevenZip,
    Rar,
    Squirrel,
    // Game engines
    UnityPlayer,
    Godot,
    Unreal,
    GameMaker,
    // Toolchains
    GoBuildInfo,
    RustPanic,
    Delphi,
    AutoIt,
    Gcc,
    // Anti-cheat and DRM
    EasyAntiCheat,
    BattlEye,
    Vanguard,
    GameGuard,
    Xigncode,
    Mhyprot,
    Denuvo,
    StarForce,
    SecuRom,
}

/// `(marker, bytes, also search UTF-16LE)`.
pub(crate) const MARKERS: &[(Marker, &[u8], bool)] = &[
    // The 32-byte .NET single-file bundle signature (`bundle_marker.cpp`).
    (
        Marker::DotNetBundle,
        &[
            0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7,
            0xa0, 0x32, 0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce,
            0x24, 0xb3, 0x6a, 0xae,
        ],
        false,
    ),
    (Marker::HostFxr, b"hostfxr", true),
    (Marker::ElectronRunAsNode, b"ELECTRON_RUN_AS_NODE", true),
    (Marker::ElectronAsar, b"electron.asar", true),
    (Marker::NwJs, b"nw_elf.dll", true),
    (Marker::Tauri, b"__TAURI", false),
    (Marker::WebView2, b"WebView2Loader", true),
    (Marker::PyInstallerMeipass, b"_MEIPASS", true),
    (Marker::Nuitka, b"NUITKA_ONEFILE_PARENT", true),
    (Marker::Py2Exe, b"PYTHONSCRIPT", true),
    (Marker::CxFreeze, b"cx_Freeze", true),
    (Marker::Launch4j, b"launch4j", true),
    (Marker::Jsmooth, b"jsmooth", true),
    (Marker::Exe4j, b"exe4j", true),
    (Marker::WinRun4j, b"WinRun4J", true),
    (Marker::JarManifest, b"META-INF/MANIFEST.MF", false),
    (Marker::InnoSetup, b"Inno Setup", true),
    (Marker::InnoLoader, b"rDlPtS", false),
    (Marker::Nsis, b"NullsoftInst", false),
    (Marker::InstallShield, b"InstallShield", true),
    (Marker::SevenZip, b"7z\xbc\xaf\x27\x1c", false),
    (Marker::Rar, b"Rar!\x1a\x07", false),
    (Marker::Squirrel, b"SquirrelSetup", true),
    (Marker::UnityPlayer, b"UnityPlayer.dll", true),
    (Marker::Godot, b"Godot Engine", true),
    (Marker::Unreal, b"UnrealEngine", true),
    (Marker::GameMaker, b"YoYo Games", true),
    (Marker::GoBuildInfo, b"\xff Go buildinf:", false),
    (Marker::RustPanic, b"/rustc/", false),
    (Marker::Delphi, b"Embarcadero Delphi", false),
    (Marker::AutoIt, b"AU3!EA06", false),
    (Marker::Gcc, b"GCC: (GNU)", false),
    (Marker::EasyAntiCheat, b"EasyAntiCheat", true),
    (Marker::BattlEye, b"BEService", true),
    (Marker::Vanguard, b"vgk.sys", true),
    (Marker::GameGuard, b"GameGuard", true),
    (Marker::Xigncode, b"XIGNCODE", true),
    (Marker::Mhyprot, b"mhyprot", true),
    (Marker::Denuvo, b"Denuvo", true),
    (Marker::StarForce, b"StarForce", true),
    (Marker::SecuRom, b"SecuROM", true),
];
