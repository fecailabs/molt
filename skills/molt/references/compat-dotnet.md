# .NET

## Variants

| Variant | Detected by | Runs with |
|---------|-------------|-----------|
| `assembly` | CLR header in the executable | Mono (`mono app.exe`) for .NET Framework; `dotnet` when a `runtimeconfig.json` targets .NET (Core) |
| `apphost` | native host with the bundle placeholder and `hostfxr` | `dotnet App.dll` |
| `single-file` | bundle marker with a header offset | bundle extracted, then `dotnet App.dll` |

## Declined (falls back to Wine)

- WPF (`PresentationFramework`) on .NET Framework: Mono does not implement it.
- Mixed-mode assemblies (C++/CLI): contain native Windows code.
- `Microsoft.WindowsDesktop.App` (WinForms/WPF on .NET 5+): Windows only.
- Native Windows libraries next to the app or listed in `deps.json`
  (for example `e_sqlite3.dll`, `SQLite.Interop.dll`).
- Apphosts without `<name>.runtimeconfig.json` beside them: pass `--app-dir`.

## Self-contained apps

`includedFrameworks` in `runtimeconfig.json` means the app shipped its own
Windows runtime. molt rewrites it to framework-dependent: the framework list
is pinned to `<major>.0.0`, every `runtimepack` library is removed from
`deps.json`, and those runtime files are deleted from the payload. The app
then runs on the shared Linux runtime of the same major version.

## Requirements

- Mono bundles: `mono`; Windows Forms also needs `libgdiplus`.
- `dotnet` bundles: the .NET runtime of the reported major version
  (`dotnet --list-runtimes`). `MOLT_DOTNET` overrides the binary.
