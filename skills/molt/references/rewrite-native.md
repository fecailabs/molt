# Rewriting native Win32 programs

C, C++, Delphi, VB6, Go and Rust programs ship as machine code. The rewrite
is a new Linux program that reproduces the original's behaviour, written
from the dossier and the decompiled code.

## Inputs

- `original/`: the executable and the DLLs beside it (small ones copied).
- `ui.json`: every dialog (title, size in dialog units, font, controls with
  kind, text, id and position), every menu (labels, shortcuts, command ids,
  checked/disabled state) and every string table entry.
- `api.json`: every imported function → Linux replacement, with `area`.
- `dossier.json.strings`: URLs, registry keys, paths, format strings and
  file-type filters.
- `LEDGER.md`: one row per menu command, dialog, setting, endpoint and file
  type.

## Decompile with REA

1. `open_binary` with `original/<program>.exe` (Ghidra provider).
2. `binary_overview`, then `list_procedures`; find the entry
   (`WinMain`/`wWinMain`/`main`), the window procedures (functions passed to
   `RegisterClassEx`/`DialogBoxParam`/`CreateDialogParam`) and the handlers
   for each `WM_COMMAND` id from the menus.
3. For each ledger row, find the code that implements it: search strings
   (`search_strings`), follow references (`xrefs`, `find_xrefs_to_name`) from
   the menu command id or dialog control id, and `batch_decompile` the
   functions on that path.
4. Record findings with `set_comment`/`set_address_name` so later passes
   reuse them, and build the obligation ledger with
   `build_reconstruction_obligation_ledger`.
5. Close the session with `close_binary` when done.

Decompiled pseudocode is evidence of behaviour, not code to paste. Write
idiomatic code for the new stack.

## Choosing the stack

The dossier recommends one from the toolchain:

| Original | Linux rewrite |
|----------|---------------|
| C/C++ Win32/MFC | C++ with Qt 6 (closest to dialogs and menus), or Rust with GTK 4 (gtk4-rs/relm4) |
| C++ with Qt | the same Qt code, with Windows-specific parts replaced |
| Delphi/C++Builder | Free Pascal + Lazarus (LCL maps VCL forms closely) |
| VB6 | C# .NET 8 + Avalonia |
| Go | Go, recompiled for linux/amd64 after replacing Windows calls |
| Rust | Rust, replacing the `windows`/`winapi` crate parts |

## Translating the code

- System calls: follow `api.json`. Group by `area` and port one area at a
  time (file I/O, registry → config, networking, processes).
- Event loop: a window procedure's `switch (msg)` becomes toolkit signal
  handlers; `WM_COMMAND` ids become actions (`QAction`, `GAction`).
- Drawing: GDI code in `WM_PAINT` becomes a `paintEvent` with `QPainter` or
  a `GtkDrawingArea` draw function with cairo.
- Threads and synchronisation: pthreads/`std::thread` primitives.
- Text: everything is UTF-8; convert `wchar_t` code paths.
- Paths: `%APPDATA%` → `$XDG_CONFIG_HOME/<app>`, `%LOCALAPPDATA%` →
  `$XDG_DATA_HOME/<app>`, temp → `$TMPDIR`.
- Settings: each registry key from the dossier becomes a key in the config
  file; keep names so a migration tool can read an exported `.reg` file.
- File formats: keep byte-compatible readers and writers; verify with
  files produced by the original.

Interface details: [UI reconstruction](ui-reconstruction.md).
