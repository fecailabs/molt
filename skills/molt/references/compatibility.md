# Compatibility mode

Compatibility mode runs the original program without rewriting it. Use it
when the user asks for that, to capture reference behaviour before a
rewrite, or when a rewrite is impossible.

```sh
molt plan --json app.exe [--app-dir DIR]     # classification and ranked strategies
molt convert --json app.exe -o out           # writes out/<id>/
molt verify out/<id> --timeout 120 --screenshot ref.png
```

| Strategy | Programs | Runs with |
|----------|----------|-----------|
| `installer` | Inno Setup, NSIS (including electron-builder), 7-Zip/RAR SFX, Squirrel | unpacks, then converts the installed program |
| `dotnet` | .NET Framework assemblies, .NET apphosts, single-file bundles | Mono or `dotnet` ([details](compat-dotnet.md)) |
| `web` | Electron, NW.js | Linux Electron / NW.js ([details](compat-web.md)) |
| `java` | Launch4j, JSmooth, exe4j, WinRun4J | `java -jar` ([details](compat-java.md)) |
| `python` | PyInstaller | the matching Linux Python ([details](compat-python.md)) |
| `engine` | Godot, LÖVE | the Linux engine ([details](compat-engines.md)) |
| `wine` | everything else | Wine, or Proton via `umu-run` for games ([details](compat-wine.md)) |

Installers: [details](compat-installers.md). Programs that need Windows
kernel components are blocked: [blockers](blockers.md).
