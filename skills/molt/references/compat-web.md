# Electron and NW.js

## Electron

- Needs the installed folder: `resources/app.asar` or `resources/app/`
  next to the executable (`--app-dir` otherwise).
- Only `resources/` is kept; the Windows Electron runtime is replaced by a
  Linux `electron` binary (`MOLT_ELECTRON` overrides it).
- The Electron version is read from the `Electron/x.y.z` string in the
  executable and reported in the plan. Use the same major version on Linux.
- Declined when `.node` native modules are present (they are Windows
  binaries); Wine is used instead.

## NW.js

- The app is read from a `package.nw` appended to the executable, a
  `package.nw` file beside it, or an unpacked folder with `package.json`.
- Runs with Linux `nw`.

## Tauri

Declined: Tauri apps are native Rust code around WebView2. Build the Linux
version from source with `cargo tauri build`.
