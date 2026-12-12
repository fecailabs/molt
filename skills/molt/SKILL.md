---
name: molt
description: Convert a Windows .exe into a runnable Linux bundle, AppImage or Flatpak. Use when the user wants to run, port, package or inspect a Windows executable on Linux. Classifies the program (.NET, Electron, NW.js, PyInstaller, Java launcher, Godot, LÖVE, installer, native Win32), picks the most native strategy, converts it without running it, and verifies the result.
---

# molt

`molt` turns a Windows PE executable into a Linux bundle: the program's own
code on a Linux runtime where possible, the original executable under Wine or
Proton otherwise. Every step prints a JSON report with `--json`; read those
reports instead of guessing.

## Install

```sh
cargo install --locked --git https://github.com/fecailabs/molt molt-cli
molt --version
```

## Workflow

Run the steps in order. Always pass `--json` and read the fields named below.

1. **Inspect** – `molt inspect --json app.exe`
   - `result.machine`, `result.subsystem`, `result.imports`, `result.clr`,
     `result.version.strings`, `result.overlay`.
2. **Plan** – `molt plan --json app.exe [--app-dir DIR]`
   - `result.analysis.detections[0]`: family, variant, confidence, evidence.
   - `result.analysis.blockers`: if non-empty, stop (exit status 3) and
     explain each `code`/`message` to the user.
   - `result.analysis.warnings`: relay them.
   - `result.plan.candidates`: ranked; the first is used by `convert`.
     Each lists `requires` with `tool`, `phase` (`convert`/`run`) and
     `available`.
   - `result.plan.rejected`: strategies that recognised the program but
     declined, with the reason. Read these before overriding a strategy.
3. **Convert** – `molt convert --json app.exe -o out [--app-dir DIR] [--strategy ID] [--overwrite]`
   - Writes `out/<id>/` and reports `result.bundle.launcher`,
     `result.bundle.install`, `result.payload`.
4. **Verify** – `molt verify --json out/<id> [--timeout 60] [-- ARGS]`
   - `result.passed` and `result.checks[]`. Exit status 4 means a check
     failed; report the failing `detail`.
5. **Package** (optional) – `molt package --json out/<id> --format tar|appimage|flatpak [--build]`

## Decisions

- **Application folder.** Most programs need the files next to them. Pass
  `--app-dir` with the installed or extracted folder whenever the user has
  one, and always for .NET apphosts, Electron, Java launchers with external
  JARs and Godot games with a separate `.pck`. A `rejected` reason that
  mentions `--app-dir` means exactly this.
- **Strategy choice.** Keep the top candidate unless the user asks
  otherwise. Candidates that can convert with the installed tools rank
  first, then the more native tier (`runtime` before `compatibility`).
  Override with `--strategy ID` only to a strategy listed in `candidates`.
- **Missing tools.** A `requires` entry with `phase: convert` and
  `available: false` blocks that candidate; install the tool or let the next
  candidate run. `phase: run` tools are needed on the machine that runs the
  bundle; tell the user which to install.
- **Never run the input** outside `molt verify`. Never execute installers;
  the `installer` strategy unpacks them.
- **Verification is mandatory** before telling the user the conversion
  works. A `warn` on a console program that exits non-zero without
  arguments is normal; pass real arguments after `--` to exercise it.
- **First Wine run** creates a prefix and can take a minute; use
  `--timeout 120` for Wine bundles.

## Exit status

| Code | Meaning |
|------|---------|
| 0 | success |
| 1 | error (unreadable input, not a PE image, filesystem failure) |
| 2 | invalid command line |
| 3 | program cannot be converted (see `blockers`) |
| 4 | `verify` found a problem |

## Strategies

| ID | Handles | Result |
|----|---------|--------|
| `installer` | Inno Setup, NSIS, 7-Zip/RAR SFX, Squirrel | unpacks, then converts the installed program with the best strategy |
| `dotnet` | .NET Framework assemblies, .NET apphosts, single-file bundles | Mono or the `dotnet` host |
| `web` | Electron, NW.js | Linux Electron / NW.js runs the app sources |
| `java` | Launch4j, JSmooth, exe4j, WinRun4J | `java -jar` |
| `python` | PyInstaller | the bytecode on the matching Linux Python |
| `engine` | Godot, LÖVE | the Linux engine runs the game data |
| `wine` | everything else | Wine prefix, or Proton through `umu-run` for games |

Details, limits and troubleshooting per strategy:

- [references/wine.md](references/wine.md)
- [references/dotnet.md](references/dotnet.md)
- [references/web.md](references/web.md)
- [references/java.md](references/java.md)
- [references/python.md](references/python.md)
- [references/engines.md](references/engines.md)
- [references/installers.md](references/installers.md)
- [references/packaging.md](references/packaging.md)
- [references/blockers.md](references/blockers.md)

## Reporting to the user

State the detected family, the chosen strategy and why, every warning, the
runtime tools they must install, the bundle path, and the verify outcome.
If the program is blocked, say which blocker applies and that no
conversion can work around it.
