# Wine and Proton

Used when no runtime strategy applies: native Win32/Win64 programs, Unity,
Unreal and GameMaker games, WPF and mixed-mode .NET, and anything a runtime
strategy declined.

## What the bundle does

- Copies the executable, or its whole folder when it imports DLLs that sit
  next to it or has `resources/`, `<name>_Data/`, `<name>.pck` or similar
  beside it. Symbolic links are never copied.
- Creates a 64-bit prefix on first run in
  `$XDG_DATA_HOME/molt/<id>/prefix` (override with `MOLT_WINEPREFIX`).
- Installs `winetricks` verbs derived from the import table:

| Import | Verb |
|--------|------|
| `msvcp140`, `vcruntime140*` | `vcrun2022` |
| `msvcp120`/`msvcr120` … `msvcr80` | `vcrun2013` … `vcrun2005` |
| `mfc140`, `mfc42` | `mfc140`, `mfc42` |
| `d3dx9_*`, `d3dx10*`, `d3dx11_43` | `d3dx9`, `d3dx10`, `d3dx11_43` |
| `d3dcompiler_43/47` | same name |
| `xactengine3_7`, `x3daudio1_7` | `xact` |
| `msvbvm60` | `vb6run` |
| `physxloader` | `physx` |

- Direct3D 9–11 adds `dxvk`, Direct3D 12 adds `vkd3d` (plain Wine only;
  Proton ships both).
- WPF or mixed-mode .NET Framework programs get `dotnet48`; .NET 6–9
  apphosts get `dotnetN` or `dotnetdesktopN`.
- `winemenubuilder.exe` is disabled so the prefix does not add menu entries.

## Proton

When `umu-run` is installed and the program is a game (engine detected or
Direct3D in use), the launcher runs `umu-run` with `GAMEID=umu-default` and
`PROTONPATH=GE-Proton` unless the user set them.

## Environment overrides

| Variable | Effect |
|----------|--------|
| `MOLT_WINE` | Wine binary (default `wine`) |
| `MOLT_WINEPREFIX` | prefix path |
| `WINEDEBUG` | defaults to `-all` |
| `WINEDLLOVERRIDES` | appended after molt's overrides |

## Troubleshooting

| Symptom | Action |
|---------|--------|
| `err:module:import_dll Library X.dll not found` | X is a redistributable: add its verb with `winetricks`, or pass `--app-dir` so the DLL is bundled |
| Black window, D3D errors | install Vulkan drivers; DXVK needs Vulkan |
| Prefix broken after a failed first run | delete `$XDG_DATA_HOME/molt/<id>/prefix` and run again |
| Anti-cheat warning | the game works only if its developer enabled Proton support |
