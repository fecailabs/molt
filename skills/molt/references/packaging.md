# Packaging

## Native builds

A rewritten or assembled program is a folder with a Linux entry point.
Wrap it first:

```sh
molt bundle build/app --exec bin/app --name "App" [--id app] [--version 1.0] [--icon icon.png] [--console] -o out
```

`molt bundle` accepts ELF binaries and `#!` scripts and refuses Windows
executables. The bundle can then be packaged in any format below.

`molt package <bundle> --format FORMAT [-o DIR] [--build]`

## tar

Reproducible `<id>-<version>-linux.tar.gz`: sorted entries, fixed
timestamp, root ownership, 0755/0644 modes. Unpack anywhere and run
`<id>/bin/<id>` or `<id>/install.sh`.

## appimage

Creates `<id>.AppDir` with `AppRun`, a desktop entry and an icon, and runs
`appimagetool` when it is installed (or with `--build`). Without the tool the
report contains the command to run. The runtime the bundle needs (Wine,
Java, ...) still comes from the host.

## flatpak

Creates `local.molt.<id>.flatpak/` with a JSON manifest that
`flatpak-builder` reads, a copy of the bundle, a desktop entry and an icon.
The runtime is `org.freedesktop.Platform` 24.08 plus:

| Runner | Added to the manifest |
|--------|-----------------------|
| wine | base app `org.winehq.Wine` (`stable-24.08`), `--allow=multiarch` |
| java | `org.freedesktop.Sdk.Extension.openjdk21` |
| dotnet | `org.freedesktop.Sdk.Extension.dotnetN` |
| mono | `org.freedesktop.Sdk.Extension.mono6` |
| electron | base app `org.electronjs.Electron2.BaseApp` (add Electron itself) |
| python, engine | notes on what to add |

`--build` runs `flatpak-builder` and `flatpak build-bundle`; otherwise the
report lists the commands.

## install.sh

Every bundle has `install.sh [PREFIX]`, which copies it to
`$XDG_DATA_HOME/molt/apps/<id>`, links `~/.local/bin/<id>` and writes a
desktop entry. `uninstall.sh [--purge]` reverses it; `--purge` also removes
the Wine prefix and other per-app data.
