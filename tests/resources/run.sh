#!/bin/sh
# Builds the resource and directory fixtures from tests/resources and runs the
# pe tests on them: one PE32 (i686) and one PE32+ (x86-64) image.
#
# Usage: run.sh <peTests> <dumpPE> <workdir>
#
# Everything is our own source: llvm-rc compiles fixture.rc into a .res, the
# import libraries come from our .def files (lld-link /lib), clang compiles
# entry.c, and lld-link links it all. The icon, cursor and bitmap are written
# by mkassets.py. Prints "resources: OK" on success and "SKIP: <reason>"
# (exit 0) when a tool is missing.
set -e

here=$(cd "$(dirname "$0")" && pwd)
peTests="$1"
dump="$2"
work="$3"

for tool in clang llvm-rc lld-link python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "SKIP: $tool not found, cannot build the resource fixtures"
        exit 0
    fi
done

mkdir -p "$work"
python3 -I "$here/mkassets.py" "$work"
(cd "$work" && llvm-rc /FO "$work/fixture.res" "$here/fixture.rc")

# build <name> <clang target> <lld machine>
build() {
    name="$1"; target="$2"; machine="$3"
    lld-link /lib /def:"$here/kernel32.def" /machine:"$machine" \
        /out:"$work/kernel32-$name.lib" >/dev/null
    lld-link /lib /def:"$here/user32.def" /machine:"$machine" \
        /out:"$work/user32-$name.lib" >/dev/null
    clang --target="$target" -c -ffreestanding -fno-builtin -O0 \
        "$here/entry.c" -o "$work/entry-$name.obj"
    lld-link /nologo /machine:"$machine" /subsystem:console \
        /entry:mainCRTStartup /nodefaultlib /delayload:user32.dll \
        /export:Fwd=kernel32.HeapAlloc \
        "$work/entry-$name.obj" "$work/fixture.res" \
        "$work/kernel32-$name.lib" "$work/user32-$name.lib" \
        /out:"$work/fixture-$name.exe"
}

build x86 i686-pc-windows-msvc x86
build x64 x86_64-pc-windows-msvc x64

"$peTests" "$work/fixture-x86.exe" "$work"
"$peTests" "$work/fixture-x64.exe" "$work"

# dumpPE must show the decoded tree and the delay-load and TLS tables
check() {
    out="$1"; shift
    for pat in "$@"; do
        echo "$out" | grep -qF -- "$pat" || { echo "FAIL: dumpPE output lacks: $pat"; exit 1; }
    done
}
check "$("$dump" --resources "$work/fixture-x86.exe")" \
    "RT_MENU (4)" "MENUEX" "DIALOGEX at 0,0" "[17] \"seventeen\"" \
    "hotspot=3,5" "CompanyName" "key=0041 flags=0010 command=101"
check "$("$dump" --resources "$work/fixture-x64.exe")" "RT_VERSION (16)" "\"Translation\" = 4 bytes"
check "$("$dump" --delay "$work/fixture-x86.exe")" "user32.dll (v2)" "MessageBoxA"
check "$("$dump" --delay "$work/fixture-x64.exe")" "user32.dll (v2)" "MessageBoxA"
check "$("$dump" --tls "$work/fixture-x86.exe")" "PE32" "count=1"
check "$("$dump" --tls "$work/fixture-x64.exe")" "PE32+" "count=1"
echo "resources: OK"
