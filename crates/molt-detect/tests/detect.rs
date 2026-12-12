//! Detector tests against synthetic images.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::needless_pass_by_value
)]

use molt_detect::{Analysis, Confidence, Family, GraphicsApi, analyze};
use molt_pe::Image;
use molt_testkit::{ARM64, Clr, PeBuilder, Sym};

fn run(builder: PeBuilder) -> Analysis {
    let data = builder.build();
    let image = Image::parse(&data).unwrap();
    analyze(&image)
}

fn primary(a: &Analysis) -> (Family, &'static str, Confidence) {
    let p = a.primary().unwrap();
    (p.family, p.variant, p.confidence)
}

fn codes(findings: &[molt_detect::Finding]) -> Vec<&'static str> {
    findings.iter().map(|f| f.code).collect()
}

#[test]
fn plain_image_falls_back_to_native() {
    let a = run(PeBuilder::new());
    assert_eq!(primary(&a), (Family::Native, "win32", Confidence::Low));
    assert!(a.gui);
    assert!(a.is_convertible());
    assert_eq!(a.toolchains, vec![]);
    assert_eq!(a.graphics, vec![]);
    assert_eq!(a.packer, None);
}

#[test]
fn rich_header_means_msvc() {
    let a = run(PeBuilder::new().rich());
    assert_eq!(a.toolchains[0].name, "msvc");
    assert_eq!(a.toolchains[0].version.as_deref(), Some("link 14.36"));
}

#[test]
fn gcc_tag_means_mingw() {
    let a = run(PeBuilder::new().section_bytes(b"GCC: (GNU) 14.2.0\0"));
    assert_eq!(a.toolchains[0].name, "mingw");
}

#[test]
fn dotnet_framework_winforms() {
    let a = run(PeBuilder::new().pe32().clr(Clr {
        version: "v4.0.30319",
        flags: 1,
        strings: vec!["mscorlib", "System.Windows.Forms", "MainForm"],
    }));
    let p = a.primary().unwrap();
    assert_eq!((p.family, p.variant), (Family::DotNet, "assembly"));
    assert_eq!(p.details["target"], "framework");
    assert_eq!(p.details["ui"], "winforms");
    assert_eq!(p.details["mixed_mode"], "false");
    assert_eq!(a.warnings, vec![]);
}

#[test]
fn dotnet_core_wpf_mixed_mode() {
    let a = run(PeBuilder::new().clr(Clr {
        version: "v4.0.30319",
        flags: 0,
        strings: vec!["System.Runtime", "PresentationFramework"],
    }));
    let p = a.primary().unwrap();
    assert_eq!(p.details["target"], "core");
    assert_eq!(p.details["ui"], "wpf");
    assert_eq!(p.details["mixed_mode"], "true");
    assert_eq!(codes(&a.warnings), vec!["mixed-mode"]);
}

const BUNDLE_MARKER: [u8; 32] = [
    0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
    0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
];

#[test]
fn dotnet_single_file_bundle() {
    let mut bytes = b"hostfxr.dll\0".to_vec();
    bytes.extend_from_slice(&0x1234_i64.to_le_bytes());
    bytes.extend_from_slice(&BUNDLE_MARKER);
    let a = run(PeBuilder::new().section_bytes(&bytes));
    let p = a.primary().unwrap();
    assert_eq!(
        (p.family, p.variant, p.confidence),
        (Family::DotNet, "single-file", Confidence::High)
    );
    assert_eq!(p.details["bundle_header_offset"], "4660");
}

#[test]
fn dotnet_unbundled_apphost() {
    let mut bytes: Vec<u8> = "hostfxr.dll\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    bytes.extend_from_slice(&0_i64.to_le_bytes());
    bytes.extend_from_slice(&BUNDLE_MARKER);
    let a = run(PeBuilder::new().section_bytes(&bytes));
    assert_eq!(primary(&a), (Family::DotNet, "apphost", Confidence::High));
}

#[test]
fn electron() {
    let a = run(PeBuilder::new().section_bytes(b"ELECTRON_RUN_AS_NODE\0electron.asar\0"));
    assert_eq!(
        primary(&a),
        (Family::WebRuntime, "electron", Confidence::High)
    );
    let a = run(PeBuilder::new().section_bytes(b"electron.asar\0"));
    assert_eq!(
        primary(&a),
        (Family::WebRuntime, "electron", Confidence::Medium)
    );
}

fn pyinstaller_overlay(version: u32) -> Vec<u8> {
    let mut o = b"PYZ-ARCHIVE-BYTES".to_vec();
    o.extend_from_slice(b"MEI\x0c\x0b\x0a\x0b\x0e");
    o.extend_from_slice(&100_u32.to_be_bytes());
    o.extend_from_slice(&10_u32.to_be_bytes());
    o.extend_from_slice(&20_u32.to_be_bytes());
    o.extend_from_slice(&version.to_be_bytes());
    o.extend_from_slice(&[0; 64]);
    o
}

#[test]
fn pyinstaller_with_version() {
    let a = run(PeBuilder::new().overlay(&pyinstaller_overlay(311)));
    let p = a.primary().unwrap();
    assert_eq!(
        (p.family, p.variant, p.confidence),
        (Family::Python, "pyinstaller", Confidence::High)
    );
    assert_eq!(p.details["python"], "3.11");

    let a = run(PeBuilder::new().overlay(&pyinstaller_overlay(27)));
    assert_eq!(a.primary().unwrap().details["python"], "2.7");
}

#[test]
fn pyinstaller_cookie_outside_overlay_is_weak() {
    // The bootloader keeps the magic as a constant in .rdata too.
    let a = run(PeBuilder::new().section_bytes(b"MEI\x0c\x0b\x0a\x0b\x0e_MEIPASS2\0"));
    assert_eq!(
        primary(&a),
        (Family::Python, "pyinstaller", Confidence::Medium)
    );
}

#[test]
fn launch4j_with_embedded_jar() {
    let a = run(PeBuilder::new()
        .section_bytes(b"launch4j\0")
        .overlay(b"PK\x03\x04....META-INF/MANIFEST.MF...."));
    assert_eq!(primary(&a), (Family::Java, "launch4j", Confidence::High));
    let a = run(PeBuilder::new().overlay(b"PK\x03\x04META-INF/MANIFEST.MF"));
    assert_eq!(
        primary(&a),
        (Family::Java, "embedded-jar", Confidence::Medium)
    );
}

#[test]
fn installers_take_priority() {
    let mut nsis = vec![0, 0, 0, 0];
    nsis.extend_from_slice(&0xdead_beef_u32.to_le_bytes());
    nsis.extend_from_slice(b"NullsoftInst");
    let a = run(PeBuilder::new()
        .section_bytes(b"electron.asar\0")
        .overlay(&nsis));
    assert_eq!(primary(&a), (Family::Installer, "nsis", Confidence::High));
    assert!(a.is(Family::WebRuntime));

    let a = run(PeBuilder::new().section_bytes(b"rDlPtS02\x87eVx Inno Setup"));
    assert_eq!(
        primary(&a),
        (Family::Installer, "inno-setup", Confidence::High)
    );

    let a = run(PeBuilder::new().overlay(b"7z\xbc\xaf\x27\x1c\0\x04"));
    assert_eq!(primary(&a), (Family::Installer, "7z-sfx", Confidence::High));

    let a = run(PeBuilder::new().extra_section(".wixburn"));
    assert_eq!(
        primary(&a),
        (Family::Installer, "wix-burn", Confidence::High)
    );
}

#[test]
fn archive_signature_outside_overlay_is_ignored() {
    let a = run(PeBuilder::new().section_bytes(b"7z\xbc\xaf\x27\x1c"));
    assert_eq!(primary(&a).0, Family::Native);
}

#[test]
fn game_engines() {
    let a = run(PeBuilder::new().import("UnityPlayer.dll", &[Sym::Name("UnityMain")]));
    assert_eq!(primary(&a), (Family::GameEngine, "unity", Confidence::High));
    let a = run(PeBuilder::new().overlay(b"GDPC....pack....GDPC"));
    assert_eq!(primary(&a), (Family::GameEngine, "godot", Confidence::High));
    let a = run(PeBuilder::new().import("love.dll", &[Sym::Ordinal(1)]));
    assert_eq!(
        primary(&a),
        (Family::GameEngine, "love2d", Confidence::High)
    );
}

#[test]
fn graphics_apis() {
    let a = run(PeBuilder::new()
        .import("d3d11.dll", &[Sym::Name("D3D11CreateDevice")])
        .import("DXGI.dll", &[Sym::Name("CreateDXGIFactory1")])
        .import("vulkan-1.dll", &[Sym::Name("vkCreateInstance")]));
    assert_eq!(a.graphics, vec![GraphicsApi::D3d11, GraphicsApi::Vulkan]);
}

#[test]
fn go_toolchain_version() {
    let mut info = b"\xff Go buildinf:".to_vec();
    info.push(8);
    info.push(2);
    info.resize(32, 0);
    info.push(8);
    info.extend_from_slice(b"go1.22.1");
    let a = run(PeBuilder::new().section_bytes(&info));
    let go = a.toolchains.iter().find(|t| t.name == "go").unwrap();
    assert_eq!(go.version.as_deref(), Some("go1.22.1"));
}

#[test]
fn rust_toolchain_from_pdb() {
    let a = run(PeBuilder::new().pdb(r"C:\src\app\target\release\deps\app.pdb"));
    assert!(a.toolchains.iter().any(|t| t.name == "rust"));
}

#[test]
fn packers() {
    let a = run(PeBuilder::new().extra_section("UPX0"));
    assert_eq!(a.packer, Some("upx"));
    assert_eq!(a.warnings, vec![]);
    let a = run(PeBuilder::new().extra_section(".vmp0"));
    assert_eq!(a.packer, Some("vmprotect"));
    assert_eq!(codes(&a.warnings), vec!["protector"]);
}

#[test]
fn drivers_are_blocked() {
    let a = run(PeBuilder::new().subsystem(1));
    assert_eq!(codes(&a.blockers), vec!["kernel-driver"]);
    let a = run(PeBuilder::new().import("ntoskrnl.exe", &[Sym::Name("IoCreateDevice")]));
    assert_eq!(codes(&a.blockers), vec!["kernel-driver"]);
    assert!(!a.is_convertible());
}

#[test]
fn dlls_and_odd_machines_are_blocked() {
    let a = run(PeBuilder::new().dll());
    assert_eq!(codes(&a.blockers), vec!["not-an-executable"]);
    let a = run(PeBuilder::new().machine(0x0200));
    assert_eq!(codes(&a.blockers), vec!["unsupported-architecture"]);
    let a = run(PeBuilder::new().machine(ARM64));
    assert!(a.is_convertible());
    assert_eq!(codes(&a.warnings), vec!["arm-binary"]);
}

#[test]
fn anti_cheat() {
    let a = run(PeBuilder::new().section_bytes(b"EasyAntiCheat_EOS.sys"));
    assert!(a.is_convertible());
    assert_eq!(codes(&a.warnings), vec!["anti-cheat"]);
    let wide: Vec<u8> = "vgk.sys"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let a = run(PeBuilder::new().section_bytes(&wide));
    assert_eq!(codes(&a.blockers), vec!["kernel-anti-cheat"]);
}

#[test]
fn elevation_warning() {
    let a = run(PeBuilder::new()
        .manifest(r#"<requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>"#));
    assert_eq!(codes(&a.warnings), vec!["elevation"]);
}

#[test]
fn javascript_runtime_executables() {
    let a = run(PeBuilder::new().extra_section(".bun"));
    assert_eq!(primary(&a), (Family::WebRuntime, "bun", Confidence::High));
    let a =
        run(PeBuilder::new().section_bytes(b"NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1"));
    assert_eq!(
        primary(&a),
        (Family::WebRuntime, "node-sea", Confidence::High)
    );
    // An unset fuse (":0") means a plain node.exe.
    let a =
        run(PeBuilder::new().section_bytes(b"NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:0"));
    assert_eq!(primary(&a).0, Family::Native);
    let a = run(PeBuilder::new().overlay(b"payload...d3n0l4nd"));
    assert_eq!(
        primary(&a),
        (Family::WebRuntime, "deno", Confidence::Medium)
    );
}
