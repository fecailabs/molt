# fixtures

Test programs built from source by `build.sh`; no binaries are committed.

| Fixture | Source | Toolchain | Exercises |
|---------|--------|-----------|-----------|
| `console.exe` | `src/console.c` | MinGW-w64 | `wine` |
| `java-app.exe` | `src/launcher.c` + `java/Hello.java` | MinGW-w64, JDK | `java` (embedded JAR) |
| `dotnet-fd.exe` | `dotnet/` | .NET 8 SDK | `dotnet` (framework-dependent single file) |
| `dotnet-sc.exe` | `dotnet/` | .NET 8 SDK | `dotnet` (self-contained single file, rewritten) |
| `mono-app.exe` | `mono/Hello.cs` | Mono `mcs` | `dotnet` on Mono |
| `setup.exe` | `console.exe` + 7z archive | MinGW-w64, 7-Zip | `installer`, then `wine` |

`e2e.sh` builds them, converts each with `molt`, runs the result with the
real runtime and checks the output. Missing toolchains or runtimes are
skipped, so it runs anywhere:

```sh
cargo build --release
fixtures/e2e.sh
```
