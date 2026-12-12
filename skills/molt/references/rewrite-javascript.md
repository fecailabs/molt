# Porting JavaScript applications (Electron, NW.js, Bun)

The dossier recovers these programs as their own JavaScript, so the port
keeps the code and replaces only what is Windows-specific.

## What the dossier gives you

- `source/app` (Electron, NW.js) or `source/bun` (Bun): the application
  code, including `node_modules`.
- `recovery.entry`: the main module.
- `runtime`: the runtime and version the program shipped with
  (`electron 43.6.0`, `bun 1.4.4`) and any arguments baked into the
  executable.
- `recovery.native_modules`: compiled `.node` modules, each with
  `platform` (read from the file header), owning `package@version`,
  `linux_build_present`, `linux_counterpart` (the napi-rs/prebuild name of
  the Linux build), `js_calls` (functions the code calls on it) and
  `windows_apis` (what it does, by area, with the Linux facility to use).
- `recovery.features`: IPC handlers, preload APIs, global shortcuts, URL
  schemes, window count and platform APIs with their Linux consequences.

## Steps

1. **Map the application.** `rea:analyze_javascript_application` on the
   source directory with `"detail": "summary"`; trace features with
   `trace_application_feature` when the ledger needs detail.
2. **Replace native modules**, one per ledger row:
   - Published packages with a Linux build: install it for the target
     runtime, e.g. `npm install --os=linux --cpu=x64 node-pty@1.0.0`, or
     rebuild with `@electron/rebuild -v <electron version>`.
   - Platform-split packages (`x.win32-x64-msvc`): install
     `linux_counterpart` at the same version.
   - The application's own modules (`package` is null): decompile with REA
     (`open_binary` on the module, find the functions registered from
     `napi_register_module_v1`, `batch_decompile` them). Reimplement the
     functions listed in `js_calls` with napi-rs, or in JavaScript when the
     Linux facility is reachable from Node (files, processes, sockets).
     Use `windows_apis` to pick Linux facilities: screen capture → PipeWire
     ScreenCast portal, global input → GlobalShortcuts portal or evdev,
     named pipes → Unix sockets, registry → config file.
3. **Fix platform branches** listed under platform APIs: `process.platform
   === "win32"` paths, `cmd.exe`/PowerShell invocations, `\\.\pipe\` paths,
   registry access, Squirrel/NSIS auto-update (switch to the AppImage
   update flow or disable).
4. **Assemble**: `molt assemble <workspace> -o build/app --fetch`. It
   refuses while Windows-only modules remain; `--allow-missing-native` is
   for trying the rest of the app early.
5. **Run it**: `molt bundle build/app --exec bin/<id> --name ...`, then
   `molt verify ... --screenshot`.

## Things that differ on Linux

| Area | Linux behaviour |
|------|-----------------|
| `app.isPackaged` | `molt assemble` renames the Electron binary to the app id so it is true, as in an electron-builder build |
| Sandbox | Chromium needs unprivileged user namespaces; the assembled launcher adds `--no-sandbox` only where they are disabled (e.g. Ubuntu's AppArmor restriction) |
| Wayland/X11 | Electron picks the platform from the session; test both |
| Tray | needs a StatusNotifierItem host (GNOME: AppIndicator extension) |
| Global shortcuts | X11 works; Wayland needs the GlobalShortcuts portal |
| Protocol handlers | declare `x-scheme-handler/<scheme>` in the desktop file |
| Auto-start | XDG autostart desktop file |
| Secrets (`safeStorage`) | libsecret or KWallet must be running |

## Bun programs

`source/bun` holds every embedded file. The entry module is also written as
`<entry>.js`. Embedded `.exe`/`.dll` helpers (ripgrep, PTY helpers, native
TUI libraries) need their Linux builds; the dossier lists them under
notes. `molt assemble` writes a launcher that passes the baked-in runtime
flags. To ship a single file again, use
`bun build --compile --target=bun-linux-x64 <entry>.js`.
