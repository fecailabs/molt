#!/usr/bin/env bash
# End-to-end test: builds the fixtures, converts each one and runs it with
# the real runtime. Fixtures whose toolchain or runtime is missing are
# skipped, so the script works on any machine; CI installs everything.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
molt=${MOLT:-$root/target/release/molt}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export XDG_DATA_HOME="$work/data"

have() { command -v "$1" >/dev/null 2>&1; }
pass=0
skip=0

# json FILE EXPR: evaluates a Python expression against the report `r`.
json() {
    python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); sys.exit(0 if eval(sys.argv[2]) else 1)' "$1" "$2" \
        || { echo "assertion failed: $2"; cat "$1"; exit 1; }
}

# case NAME EXE STRATEGY RUNTIME EXPECTED [ARGS...]
case_() {
    local name=$1 exe=$2 strategy=$3 runtime=$4 expected=$5
    shift 5
    if [ ! -f "$exe" ]; then
        echo "skip  $name (fixture not built)"
        skip=$((skip + 1))
        return
    fi
    echo "case  $name"
    "$molt" inspect --json "$exe" > "$work/$name.inspect.json"
    json "$work/$name.inspect.json" 'r["schema"] == 1 and r["result"]["size"] > 0'

    "$molt" plan --json "$exe" > "$work/$name.plan.json"
    json "$work/$name.plan.json" "r['result']['plan']['candidates'][0]['strategy'] == '$strategy'"

    "$molt" convert --json "$exe" -o "$work/out" --overwrite > "$work/$name.convert.json"
    local bundle
    bundle=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["result"]["bundle"]["root"])' "$work/$name.convert.json")
    "$molt" verify --json --static "$bundle" > "$work/$name.static.json"
    json "$work/$name.static.json" 'r["result"]["passed"]'

    if ! have "$runtime"; then
        echo "      runtime $runtime missing; static checks only"
        pass=$((pass + 1))
        return
    fi
    local output
    output=$("$bundle/bin/$(basename "$bundle")" "$@" 2>"$work/$name.stderr") || {
        echo "launcher failed"; cat "$work/$name.stderr"; exit 1;
    }
    if ! grep -qF -- "$expected" <<<"$output"; then
        echo "expected '$expected', got:"; echo "$output"; cat "$work/$name.stderr"; exit 1
    fi
    "$molt" verify --json --timeout 180 "$bundle" -- "$@" > "$work/$name.verify.json" || true
    json "$work/$name.verify.json" 'r["result"]["passed"]'
    pass=$((pass + 1))
}

[ -x "$molt" ] || cargo build --release --manifest-path "$root/Cargo.toml"
"$root/fixtures/build.sh" "$work/fx"
fx=$work/fx

case_ wine-console   "$fx/console.exe"  wine      wine   "molt-fixture [a b] [c]" "a b" c
case_ java-launcher  "$fx/java-app.exe" java      java   "molt-java x,y" x y
case_ dotnet-fd      "$fx/dotnet-fd.exe" dotnet   dotnet "molt-dotnet 1,2" 1 2
case_ dotnet-sc      "$fx/dotnet-sc.exe" dotnet   dotnet "molt-dotnet sc" sc
case_ mono-assembly  "$fx/mono-app.exe" dotnet    mono   "molt-mono m" m
case_ installer-7z   "$fx/setup.exe"    installer wine   "molt-fixture [i]" i

# Dossiers: recovered material for rewriting.
if [ -f "$fx/console.exe" ]; then
    "$molt" dossier --json "$fx/console.exe" -o "$work/dossier-console" > "$work/dossier.json"
    json "$work/dossier.json" 'r["result"]["dossier"]["recovery"]["kind"] == "native" and r["result"]["dossier"]["api_mapped"] > 0'
    test -f "$work/dossier-console/LEDGER.md"
fi
if [ -f "$fx/java-app.exe" ]; then
    "$molt" dossier --json "$fx/java-app.exe" -o "$work/dossier-java" > "$work/dossier-java.json"
    json "$work/dossier-java.json" 'r["result"]["dossier"]["recovery"]["kind"] == "jvm-bytecode"'
    test -f "$work/dossier-java/source/classes/Hello.class"
fi
if [ -f "$fx/dotnet-fd.exe" ]; then
    "$molt" dossier --json "$fx/dotnet-fd.exe" -o "$work/dossier-dotnet" > "$work/dossier-dotnet.json"
    json "$work/dossier-dotnet.json" 'r["result"]["dossier"]["recovery"]["kind"] == "cil" and r["result"]["dossier"]["recovery"]["files"] > 0'
fi

# Packaging the console bundle.
if [ -d "$work/out/molt-fixture" ]; then
    "$molt" package --json "$work/out/molt-fixture" --format tar -o "$work/pkg" > "$work/pkg.json"
    json "$work/pkg.json" 'r["result"]["size"] > 0'
    tar tzf "$work/pkg/molt-fixture-1.0.0-linux.tar.gz" > "$work/pkg.list"
    grep -q 'molt-fixture/bin/molt-fixture' "$work/pkg.list"
    "$molt" package --json "$work/out/molt-fixture" --format flatpak -o "$work/pkg" > "$work/flatpak.json"
    json "$work/flatpak.json" 'r["result"]["app_id"] == "local.molt.molt_fixture"'
fi

echo "passed $pass, skipped $skip"
