# Installers

The installer is unpacked without running it, the installed program is
selected, classified again, and converted with the best strategy for it.
`payload.nested` in the convert report names that strategy.

| Variant | Unpacked with |
|---------|---------------|
| Inno Setup | `innoextract` (the `app/` folder) |
| NSIS | `7z` (`$INSTDIR` when present; `$PLUGINSDIR` removed) |
| 7-Zip SFX, RAR SFX | `7z` |
| Squirrel | molt itself: resource ZIP → `*-full.nupkg` → `lib/<framework>/` |

## Choosing the program

Executables named like uninstallers, updaters, crash reporters, helpers or
redistributable installers are skipped. The rest are scored: GUI subsystem,
product name matching the installer's, file name matching the product, file
size; deeper folders score lower.

## Declined

- WiX bootstrapper bundles: extract the MSI with WiX tools first.
- InstallShield: install once and pass the installed folder.
- An installer inside the installer: unpack the inner one separately.
