# Porting .NET programs

## Recover

`source/assemblies` holds the managed assemblies (single-file bundles are
extracted). Decompile to a project:

```sh
ilspycmd -p -o source/csharp source/assemblies/<Main>.dll
```

`rea:inspect_managed_artifact` lists types, members and P/Invoke
(`DllImport`) boundaries; every P/Invoke into a Windows DLL is a port item.

## Retarget

1. Change the project to `net8.0` (SDK-style csproj). Drop
   `UseWindowsForms`/`UseWPF` once the UI is ported.
2. Replace Windows-only APIs: `Microsoft.Win32.Registry` → a config file
   (`System.Text.Json` or `Microsoft.Extensions.Configuration`),
   `System.Management` → `/proc` or D-Bus, `System.Drawing` → SkiaSharp or
   ImageSharp, `ProtectedData` → libsecret through a small wrapper.
3. Replace each P/Invoke with a .NET API or a Linux library call.

## Interface

| Original | Avalonia |
|----------|----------|
| `Form` | `Window` |
| `Button`, `CheckBox`, `RadioButton` | same names |
| `TextBox` (multiline) | `TextBox` with `AcceptsReturn` |
| `ComboBox`, `ListBox` | `ComboBox`, `ListBox` |
| `DataGridView` | `DataGrid` (Avalonia.Controls.DataGrid) |
| `TreeView`, `ListView` | `TreeView`, `ListBox`/`DataGrid` |
| `MenuStrip`, `ContextMenuStrip` | `Menu`, `ContextMenu` |
| `ToolStrip`, `StatusStrip` | `StackPanel`/`DockPanel` with buttons and text |
| `TabControl`, `SplitContainer` | `TabControl`, `Grid` with `GridSplitter` |
| `OpenFileDialog`, `SaveFileDialog` | `StorageProvider.OpenFilePickerAsync` / `SaveFilePickerAsync` |
| `MessageBox` | a dialog window (or MessageBox.Avalonia) |
| WPF XAML | Avalonia XAML: mostly the same; replace `Triggers` with styles/selectors |

Absolute WinForms positions become layout panels (`Grid`, `StackPanel`,
`DockPanel`). Keep view-model and business code as is.

## Run and package

```sh
dotnet publish -c Release -r linux-x64 --self-contained -p:PublishSingleFile=true -o build/app
molt bundle build/app --exec <App> --name "App" -o out
```
