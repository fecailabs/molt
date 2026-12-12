# Using the API map

`api.json` lists every function the program imports:

```json
{ "dll": "kernel32.dll", "function": "CreateFileW", "area": "file-io",
  "linux": "open(2) / std::fs::File / GFile", "exact": true }
```

- `exact: true`: the mapping is for this function (`A`/`W` variants are
  normalised).
- `exact: false`: the DLL-level fallback; look the function up and choose
  within the named facility.
- `area` groups the work; `DOSSIER.md` counts functions per area and gives
  the general Linux facility for each.

## Areas that need design decisions

| Area | Decision |
|------|----------|
| `registry` | Config file format and location (`$XDG_CONFIG_HOME/<app>/`); keep key names; provide import from the old keys if users migrate |
| `secrets` | libsecret (GNOME) and KWallet (KDE); fall back to an encrypted file only with the user's consent |
| `gui-*` | One toolkit for the whole program; see [UI reconstruction](ui-reconstruction.md) |
| `gui-input` | Global hooks (`SetWindowsHookEx`) have no Wayland equivalent; use portals or drop the feature and record it in the ledger |
| `com` | Identify the COM class (CLSID strings in `dossier.strings`, `CoCreateInstance` call sites in REA) and use the Linux library with the same role |
| `services` | A systemd user or system unit |
| `devices` | udev rules for permissions; hidapi/libusb for access |
| `graphics` | Direct3D → Vulkan or OpenGL; consider a portable layer (SDL2, wgpu) |
| `third-party` | The Linux build of that library, if one exists, or its replacement |

## Native modules of JavaScript programs

`native_modules[].windows_apis` applies the same map to each `.node`
module, which tells what the module does and what its Linux version needs.
