# molt

Turn Windows PE executables into runnable Linux artifacts.

molt reads an `.exe`, works out what kind of program it is, and picks the most
native way to run it on Linux: rebuild it, extract the payload and run it on a
Linux runtime, or wrap it in a tuned Wine/Proton prefix. Every decision is
written to a machine-readable report so it can be reviewed before anything
runs.

> Status: early development. The workspace layout is in place; the commands
> are not functional yet.

## How it works

```
inspect  ->  plan  ->  convert  ->  verify
```

| Step      | What it does                                                         |
|-----------|----------------------------------------------------------------------|
| `inspect` | Parses the PE file: machine, subsystem, imports, CLR header, overlay |
| `plan`    | Classifies the program and selects a strategy, with evidence         |
| `convert` | Runs the strategy and writes the Linux artifact                      |
| `verify`  | Smoke-tests the artifact                                             |

## Supported program families

| Family                         | Strategy                                          |
|--------------------------------|---------------------------------------------------|
| .NET Framework / .NET / bundle | `dotnet` or Mono runtime, retarget where possible |
| Electron                       | Extract `app.asar`, run on Linux Electron         |
| PyInstaller / Nuitka           | Extract the bundle, run on native Python          |
| Java behind a native launcher  | Extract the JAR, run with `java -jar`             |
| Inno Setup / NSIS / MSI        | Unpack, then classify the payload                 |
| Unity / Godot                  | Linux player swap or Proton profile               |
| Native Win32 / DirectX         | Wine or Proton prefix, DXVK, dependencies from imports |

Programs that need kernel drivers, kernel-level anti-cheat or DRM that refuses
to run under Wine cannot be converted. molt reports these cases instead of
producing a broken artifact.

## Repository layout

| Path                   | Contents                               |
|------------------------|----------------------------------------|
| `crates/molt-pe`       | PE/COFF parser                         |
| `crates/molt-detect`   | Program family detectors               |
| `crates/molt-strategy` | Conversion strategies                  |
| `crates/molt-pack`     | Launcher, AppImage, Flatpak, tarball   |
| `crates/molt-cli`      | The `molt` binary                      |
| `skills/molt`          | Agent skill definition                 |
| `fixtures`             | Test executables built from source     |

## Building

```sh
cargo build --release
./target/release/molt --help
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
