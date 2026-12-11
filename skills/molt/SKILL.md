---
name: molt
description: Convert a Windows .exe into a runnable Linux artifact. Use when the user wants to run, port or package a Windows executable on Linux. Inspects the PE file, classifies it (.NET, Electron, PyInstaller, Java launcher, installer, game engine, native Win32), picks the most native strategy and verifies the result.
---

# molt

Convert Windows PE executables into Linux artifacts with the `molt` CLI.

## Workflow

Always run the steps in order. Do not skip `plan`.

1. `molt inspect <file.exe>`: read the PE structure.
2. `molt plan <file.exe>`: classify the program and choose a strategy.
3. `molt convert <file.exe> -o <dir>`: build the Linux artifact.
4. `molt verify <dir>`: smoke-test the result.

## Rules

- Never run the input executable outside `molt verify`.
- If `plan` reports the program as unconvertible (kernel driver, kernel-level
  anti-cheat, DRM that blocks Wine), stop and tell the user why.
- When `plan` returns more than one candidate strategy, prefer the most native
  one: rebuild, then extracted payload on a Linux runtime, then Wine/Proton.

## References

Strategy details live in `references/` and are added per program family.
