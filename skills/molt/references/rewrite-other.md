# Java, Python and game ports

## Java

`source/classes` holds the classes (embedded JAR or JARs from the
application folder). JVM bytecode already runs on Linux; the port is about
the Windows edges:

1. Decompile only what needs changing (Vineflower or CFR).
2. Replace JNI libraries (`.dll` in the JAR or folder) with Linux builds;
   LWJGL, JNA and SQLite drivers publish them.
3. Fix `System.getProperty("os.name")` branches, `Runtime.exec("cmd ...")`
   calls and registry access (`java.util.prefs` is portable; keep using it).
4. Package with `jpackage --type app-image`, then `molt bundle` on the
   result.

## Python (PyInstaller)

`source/python/lib` holds the bytecode of every non-standard module and
`__main__.code` the entry script, for the Python version in the notes.

1. Decompile with a decompiler that supports that version (pycdc for most;
   check every file by recompiling it). Where decompilation fails, use the
   bytecode as a behaviour reference and rewrite the function.
2. Recreate the environment: `requirements.txt` from the dossier lists the
   compiled packages with versions; install Linux wheels in a virtualenv.
3. Fix Windows-only modules (`winreg`, `msvcrt`, `pywin32`, `ctypes.windll`).
4. Package with PyInstaller on Linux (or Briefcase), then `molt bundle`.

## Godot

Recover the project with `gdre_tools --recover=source/godot/game.pck`, open
it in the Godot version from the dossier and export for Linux. GDExtension
or C# plugins need their Linux builds.

## LÖVE

`source/game` is the Lua source; it runs unchanged with Linux LÖVE. Lua C
modules (DLLs) need Linux builds.

## Engine games (Unity, Unreal, GameMaker)

The engine is compiled into the Windows player; there is no project to
recover. Behaviour can be studied (REA, reference screenshots) for a new
game, but a port needs the original project. Offer compatibility mode
(Proton) instead.
