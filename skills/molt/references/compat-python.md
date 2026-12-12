# Python (PyInstaller)

## How it works

1. The CArchive at the end of the executable is parsed (cookie, table of
   contents, zlib entries).
2. The PYZ archive's table of contents is decoded (Python `marshal`) and
   every non-standard-library module is written to `lib/` as a `.pyc` with
   the original magic number.
3. Data files are extracted with their relative paths; Tcl/Tk data and
   Windows binaries are left out.
4. The entry script's code object is saved as `__main__.code`, and
   `molt_main.py` runs it with `sys.frozen = True` and `sys._MEIPASS`
   pointing at the payload, so the app finds its bundled files.

## Requirements

- Python of exactly the version the app was frozen with (bytecode is
  version-specific). The launcher runs `python3.X`; set `MOLT_PYTHON` to
  another interpreter of the same version.
- Compiled third-party packages (numpy, PyQt5, Pillow, ...) are not
  extracted, because their Windows builds cannot load on Linux. Their
  versions are read from `*.dist-info` and written to
  `payload/requirements.txt`; install them for that Python:
  `python3.X -m pip install -r requirements.txt`.
- Tkinter apps need Tk support for that Python (`python3-tk`).

## Declined

- `--key` encrypted bytecode.
- Windows-only packages: pywin32, comtypes, WMI, pywinauto, winrt.
- Nuitka (native code), py2exe and cx_Freeze bundles.
