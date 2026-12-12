# molt

Turn Windows executables into runnable Linux programs.

molt reads a Windows `.exe` without running it, works out what kind of
program it is, and converts it the most native way available:

- the program's own code on a Linux runtime (.NET, Mono, Java, Python,
  Electron, NW.js, Godot, LÖVE),
- or the original executable in a dedicated Wine or Proton prefix.

The result is a self-contained bundle with a launcher, desktop integration
and an install script, which can also be packaged as a tarball, an AppImage
or a Flatpak. Every step writes a JSON report, and `molt` ships as an agent
skill in [`skills/molt`](skills/molt/SKILL.md).

## Install

```sh
cargo install --locked --git https://github.com/fecailabs/molt molt-cli
```

Requires Rust 1.85 or newer. The runtimes a converted program needs (Wine,
Java, .NET, ...) are only required on the machine that runs it.

## Usage

```sh
molt inspect app.exe                 # what is inside the PE file
molt plan app.exe                    # classification and ranked strategies
molt convert app.exe -o out          # writes out/<id>/
molt verify out/<id>                 # static checks and a smoke test
molt package out/<id> --format tar   # or appimage, flatpak
```

Pass `--app-dir DIR` to `plan` and `convert` when the program needs the
files installed next to it. Add `--json` to any command for a
machine-readable report.

```text
$ molt plan Editor.exe
program     Acme Editor (acme-editor)
version     3.1
machine     x86, gui
class       dotnet/assembly (high): CLR header, metadata v4.0.30319
              metadata_version = v4.0.30319
              mixed_mode = false
              requires_32bit = false
              target = framework
              ui = winforms
class       native/win32 (low): fallback for any PE image

strategies (first is used)
  1. dotnet       [runtime] run the .NET Framework assembly on Mono
       needs mono at run time: runs the assembly
       note: metadata v4.0.30319
       note: Windows Forms on Mono needs libgdiplus
  2. wine         [compatibility] run the original executable with Wine in a dedicated prefix
       needs wine at run time: runs the program
```

## Strategies

| Strategy | Programs | Runs with |
|----------|----------|-----------|
| `installer` | Inno Setup, NSIS, 7-Zip/RAR SFX, Squirrel | unpacks, then converts the installed program |
| `dotnet` | .NET Framework assemblies, .NET apphosts, single-file bundles (also self-contained) | Mono or `dotnet` |
| `web` | Electron, NW.js | Linux Electron or NW.js |
| `java` | Launch4j, JSmooth, exe4j, WinRun4J | `java -jar` |
| `python` | PyInstaller | the matching Linux Python |
| `engine` | Godot, LÖVE | Linux Godot or LÖVE |
| `wine` | everything else | Wine, or Proton via `umu-run` for games |

Strategies that recognise a program but cannot convert it say why, and the
next one is used. Programs that need Windows kernel components (drivers,
kernel-level anti-cheat, StarForce) are reported as blocked.

See [`skills/molt/references`](skills/molt/references) for what each
strategy does and its limits.

## Bundle layout

```text
<id>/
  molt.json        conversion record: source hash, strategy, launch command
  payload/         the program
  bin/<id>         launcher
  share/icons/     icon extracted from the executable
  install.sh       installs for the current user (~/.local)
  uninstall.sh
```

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
| `crates/molt-pe` | PE/COFF parser: headers, imports, CLR metadata, resources, overlay |
| `crates/molt-detect` | classification, toolchains, graphics APIs, blockers |
| `crates/molt-strategy` | conversion strategies and archive readers |
| `crates/molt-pack` | bundles, launchers, tarball, AppImage, Flatpak |
| `crates/molt-cli` | the `molt` command |
| `crates/molt-testkit` | synthetic PE images for tests |
| `skills/molt` | agent skill |
| `fixtures` | test programs built from source, end-to-end script |

## Safety

molt never executes the input outside `molt verify`. Installers are
unpacked, not run. Parsers are bounds-checked and fuzzed against truncated
and corrupted input, the workspace forbids `unsafe` code, and every path
taken from an archive is validated before anything is written.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
