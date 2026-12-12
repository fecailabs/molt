---
name: molt
description: Rewrite a Windows .exe as a native Linux program and ship it as an AppImage, tarball or Flatpak. Use when the user wants a Windows application (or its installer) to run natively on Linux, to be ported, decompiled and rebuilt, or packaged for Linux. Recovers the program's code and interface from the executable, maps every Windows API it uses to a Linux equivalent, guides the rewrite with REA decompilation and impeccable UI design, checks parity against the original, and packages the result.
---

# molt

The goal is a **native Linux program** that does what the Windows program
does, not the Windows program running under a compatibility layer. `molt`
gives the evidence for the rewrite (recovered code, interface, API map,
feature ledger), automates the parts that are mechanical, and packages the
result. Use the `reverse-engineer-anything` skill (REA) for decompilation
and the `impeccable` skill for interface work when they are installed.

Every `molt` command accepts `--json`; read those reports instead of
guessing.

## Install

```sh
cargo install --locked --git https://github.com/fecailabs/molt molt-cli
```

## 0. Scope and rights

Before decompiling, establish whose program it is and what the result is
for. Rewriting the user's own software, open-source software, or software
the user is licensed to adapt is fine. For closed third-party programs the
rewrite is for personal use or interoperability; tell the user that
redistributing a rewrite of someone else's program may need the rights
holder's permission, and do not reproduce their trademarks in a
redistributed build. Prefer a clean-room approach for third-party code: the
dossier and ledger describe behaviour; the new code is written from that
description.

## 1. Build the dossier

```sh
molt dossier --json app.exe -o work/app [--app-dir INSTALLED_FOLDER]
```

Installers (Inno, NSIS, electron-builder, 7-Zip, Squirrel) are unpacked
without running them. Read, in this order:

1. `work/app/DOSSIER.md`: classification, recovered code, recommended Linux
   stack, Windows-only native modules, platform APIs, next steps.
2. `work/app/LEDGER.md`: every behaviour to reproduce, one row each.
3. `api.json` (every imported Windows function with its Linux
   replacement), `ui.json` (dialogs, menus, string tables), `dossier.json`.

Report the classification, the recommended stack and the size of the work
(files recovered, Windows-only modules, ledger rows) before starting.

## 2. Capture reference behaviour (optional, recommended for GUI programs)

The original is the specification. To see it, run it once in compatibility
mode and keep screenshots:

```sh
molt convert app.exe -o ref && molt verify ref/<id> --timeout 120 --screenshot work/app/reference.png
```

This runs the original under Wine inside a private X server; nothing opens
on the user's screen. Look at the screenshot; text checks alone miss error
dialogs.

## 3. Recover readable source

Follow `recovery.next_steps` in the dossier. By `recovery.kind`:

| Kind | Already in `source/` | Make it readable with |
|------|----------------------|-----------------------|
| `javascript` (Electron, NW.js, Bun) | the application's JavaScript | nothing; it is source. `rea:analyze_javascript_application` maps modules, IPC and windows |
| `cil` (.NET) | the assemblies | `ilspycmd -p -o source/csharp source/assemblies/<main>.dll`; `rea:inspect_managed_artifact` |
| `jvm-bytecode` | class files | Vineflower or CFR |
| `python-bytecode` | `.pyc` tree and entry code object | pycdc / decompyle3 for the reported version |
| `godot-pack` | `game.pck` | `gdre_tools --recover` |
| `lua` | the game sources | nothing |
| `native` | the binaries in `original/` | REA with Ghidra: `open_binary`, `list_procedures`, `batch_decompile`, `build_reconstruction_obligation_ledger` |

Per-family playbooks: [JavaScript apps](references/rewrite-javascript.md),
[native Win32](references/rewrite-native.md),
[.NET](references/rewrite-dotnet.md),
[Java, Python, games](references/rewrite-other.md).

## 4. Design the Linux program

Start from `dossier.stacks[0]` unless the user wants otherwise. Write a
short plan: stack, module layout, how each ledger area maps to it. For the
interface, rebuild screens from `ui.json` and the reference screenshots
([UI reconstruction](references/ui-reconstruction.md)) and use impeccable
(`shape`, then build) so the result looks native, not like a Windows port.

## 5. Rewrite

Work ledger row by ledger row. For each Windows call, use the replacement
in `api.json` ([API mapping](references/api-mapping.md)). Keep behaviour,
data formats and settings compatible: migrate registry keys to a config file
under `$XDG_CONFIG_HOME`, keep file formats readable by both versions.

JavaScript programs are ported rather than rewritten. Once their
Windows-only native modules are replaced:

```sh
molt assemble work/app -o build/app --fetch
```

assembles the recovered code on the official Linux runtime of the same
version (Electron or Bun), downloaded from the publisher and checked
against its published SHA-256 list.

## 6. Verify parity

```sh
molt bundle build/app --exec bin/<entry> --name "App" [--id app] [--icon icon.png] -o out
molt verify out/<id> --timeout 60 --screenshot work/app/linux.png
```

Compare `linux.png` with `reference.png`, tick every ledger row with how it
was checked, and run the program's own tests. For decompiled native code,
use `rea:verify_reconstruction` and `rea:evaluate_reconstruction_coverage`.
Never report the rewrite as done while ledger rows are unchecked; list them.
See [parity](references/parity.md).

## 7. Package

```sh
molt package out/<id> --format appimage --build   # or tar, flatpak
```

`--build` runs `appimagetool` (or `flatpak-builder`); without it the
report gives the exact command. See [packaging](references/packaging.md).

## Exit status

| Code | Meaning |
|------|---------|
| 0 | success |
| 1 | error (unreadable input, not a PE image, filesystem failure) |
| 2 | invalid command line |
| 3 | program cannot be converted in compatibility mode (see `blockers`) |
| 4 | `verify` found a problem |

## Compatibility mode

When the user only wants the Windows program to run now, or a rewrite is
not possible (kernel drivers, kernel-level anti-cheat, engine games without
their project), `molt plan` and `molt convert` produce a bundle that runs
the original on its runtime or under Wine/Proton. See
[compatibility mode](references/compatibility.md) and
[blockers](references/blockers.md). Say clearly that this is not a native
rewrite.

## Reporting

State: classification, recovered code and its size, chosen stack and why,
ledger progress (done / remaining), parity evidence (screenshots, tests),
the package path, and anything the user must do (install a runtime, accept
a licence question). Separate what was observed from what was inferred.
