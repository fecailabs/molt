#!/usr/bin/env bash
# Builds the test executables from source into the given directory.
# Each fixture is skipped when its toolchain is missing.
set -euo pipefail

out=${1:?usage: build.sh OUT_DIR}
src=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out"
have() { command -v "$1" >/dev/null 2>&1; }

if have x86_64-w64-mingw32-gcc; then
    x86_64-w64-mingw32-windres "$src/src/console.rc" -O coff -o "$out/console.res.o"
    x86_64-w64-mingw32-gcc -O2 -s "$src/src/console.c" "$out/console.res.o" -o "$out/console.exe"
    x86_64-w64-mingw32-gcc -O2 -s "$src/src/launcher.c" -o "$out/launcher-stub.exe"
    echo "built console.exe"
fi

if have x86_64-w64-mingw32-gcc && have javac && have jar; then
    tmp=$(mktemp -d)
    javac --release 11 -d "$tmp" "$src/java/Hello.java"
    printf 'Main-Class: Hello\n' > "$tmp/manifest.txt"
    jar --create --file "$tmp/hello.jar" --manifest "$tmp/manifest.txt" -C "$tmp" Hello.class
    cat "$out/launcher-stub.exe" "$tmp/hello.jar" > "$out/java-app.exe"
    rm -rf "$tmp"
    echo "built java-app.exe"
fi

if have dotnet; then
    for mode in fd sc; do
        flag=false
        [ "$mode" = sc ] && flag=true
        dotnet publish "$src/dotnet/Hello.csproj" -c Release -r win-x64 \
            --self-contained "$flag" -p:PublishSingleFile=true \
            -p:EnableCompressionInSingleFile="$flag" \
            -o "$out/dotnet-$mode" --nologo -v quiet
        cp "$out/dotnet-$mode/Hello.exe" "$out/dotnet-$mode.exe"
    done
    echo "built dotnet-fd.exe dotnet-sc.exe"
fi

if have mcs; then
    mcs -out:"$out/mono-app.exe" "$src/mono/Hello.cs"
    echo "built mono-app.exe"
fi

if [ -f "$out/console.exe" ] && have 7z; then
    tmp=$(mktemp -d)
    mkdir -p "$tmp/app"
    cp "$out/console.exe" "$tmp/app/MoltFixture.exe"
    cp "$out/console.exe" "$tmp/app/uninstall.exe"
    (cd "$tmp/app" && 7z a -bd -y ../payload.7z . >/dev/null)
    cat "$out/console.exe" "$tmp/payload.7z" > "$out/setup.exe"
    rm -rf "$tmp"
    echo "built setup.exe"
fi
