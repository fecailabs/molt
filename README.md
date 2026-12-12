# molt

Rewrite Windows programs as native Linux programs.

molt takes a Windows `.exe` or installer, recovers what can be recovered
without running it, and gives an AI agent (or a developer) everything
needed to rebuild the program natively for Linux: the program's own code
where it survives (JavaScript, Python and JVM bytecode, .NET assemblies,
Godot packs), its interface (dialogs, menus, string tables), every Windows
API it calls with the Linux replacement, and a feature ledger to rewrite
against. It then assembles, verifies and packages the result as an
AppImage, tarball or Flatpak.

The agent workflow lives in [`skills/molt`](skills/molt/SKILL.md) and works
with the REA skill for decompilation and the impeccable skill for interface
design.

## Install

```sh
cargo install --locked --git https://github.com/fecailabs/molt molt-cli
```

Requires Rust 1.85 or newer.

## Workflow

```sh
molt dossier app.exe -o work/app             # recovered code, UI, API map, ledger
# ... rewrite or port, guided by work/app/DOSSIER.md and LEDGER.md ...
molt assemble work/app -o build/app --fetch  # JavaScript programs: recovered code on the Linux runtime
molt bundle build/app --exec bin/app --name "App" -o out
molt verify out/app --screenshot linux.png   # runs on a private Xvfb
molt package out/app --format appimage --build
```

Example: the 智谱清言 (ChatGLM) installer for Windows is an electron-builder
NSIS package. `molt dossier` unpacks it without running it and recovers the
application's JavaScript; `molt assemble --fetch` places it on the official
Linux Electron of the same version (43.6.0, SHA-256 checked); the result
starts natively on Linux and shows the application's sign-in screen.

```text
$ molt dossier chatglm_2.0.9_win32_x64.exe -o work/chatglm
dossier     work/chatglm
program     智谱清言 (chatglm)
installer   nsis, unpacked
class       web-runtime/electron
recovered   javascript (400 files) in source/app
stack       Electron for Linux (electron-builder --linux AppImage)
```

## What the dossier contains

| File | Contents |
|------|----------|
| `DOSSIER.md` | Classification, recovered code, recommended Linux stack, native modules, platform APIs, next steps |
| `LEDGER.md` | One row per behaviour to reproduce: menu commands, dialogs, IPC handlers, settings, endpoints, file types |
| `api.json` | Every imported Windows function with its Linux replacement and area |
| `ui.json` | Dialog templates, menus and string tables |
| `dossier.json` | Everything, machine-readable |
| `source/` | Recovered code |
| `original/` | The binaries, for decompilation |
| `resources/` | Icon and manifest |

Recovery by program type:

| Program | Recovered as |
|---------|--------------|
| Electron, NW.js | the application's JavaScript (ASAR extracted), native modules with the functions the code calls and the Windows APIs they use |
| Bun single-file executables | every embedded module as JavaScript, baked-in runtime flags |
| .NET (Framework, apphost, single-file) | assemblies, ready for ILSpy |
| Java behind a launcher | class files |
| PyInstaller | bytecode tree for the original Python version |
| Godot, LÖVE | game pack / Lua sources |
| Native C/C++/Delphi/VB6/Go/Rust | binaries plus UI resources and API map, for decompilation with REA |
| Installers (Inno, NSIS, electron-builder, 7-Zip, Squirrel) | unpacked first, then any of the above |

## Compatibility mode

When a program only needs to run, `molt plan` and `molt convert` produce a
bundle that runs the original on its runtime (Mono, `dotnet`, Electron,
Java, Python, Godot, LÖVE) or under Wine/Proton. See
[compatibility mode](skills/molt/references/compatibility.md).

## Exit status

| Code | Meaning |
|------|---------|
| 0 | success |
| 1 | error |
| 2 | invalid command line |
| 3 | the program cannot be converted |
| 4 | `verify` found a problem |

## Repository layout

| Path | Contents |
|------|----------|
| `crates/molt-pe` | PE/COFF parser: headers, imports, exports, CLR metadata, resources, dialogs, menus, string tables |
| `crates/molt-detect` | classification, toolchains, graphics APIs, blockers |
| `crates/molt-recover` | dossiers, ASAR and Bun extraction, Win32→Linux API map, assembly of JavaScript programs |
| `crates/molt-strategy` | compatibility-mode strategies, archive readers, verified downloads |
| `crates/molt-pack` | bundles, launchers, tarball, AppImage, Flatpak |
| `crates/molt-cli` | the `molt` command |
| `crates/molt-testkit` | synthetic PE images for tests |
| `skills/molt` | agent skill |
| `fixtures` | test programs built from source, end-to-end script |

## Safety

molt never runs the input outside `molt verify`, and installers are
unpacked, not executed. Parsers are bounds-checked and tested against
truncated and corrupted input; the workspace forbids `unsafe` code; every
path taken from an archive is validated before writing; downloads are opt-in
(`--fetch`), HTTPS only and checked against the publisher's checksums.

Rewriting a program you do not own may need the rights holder's permission
before you distribute the result.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
