#!/usr/bin/env bash
# Builds the benign MalTrace TESTCASE executables with MinGW-w64 GCC from MSYS2 (same toolchain as fixtures/pe).
#   bash "TESTCASE(TEMPORARY)/build.sh"
# Output: bin/*.exe, bin/tc-library.dll and bin/SHA256SUMS.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
msys="${MSYS2_ROOT:-/c/msys64}"
x64="$msys/ucrt64/bin/gcc.exe"; x86="$msys/mingw32/bin/gcc.exe"
out="$here/bin"; mkdir -p "$out"
export SOURCE_DATE_EPOCH=1765756800
common=(-std=c11 -Wall -Wextra -fno-ident -ffile-prefix-map="$here"=. -Wl,--no-insert-timestamp)
x(){ PATH="$msys/ucrt64/bin:$PATH" "$x64" "${common[@]}" "$@"; }
y(){ PATH="$msys/mingw32/bin:$PATH" "$x86" "${common[@]}" "$@"; }
x -O0 -g          -o "$out/tc-toolkit-x64-debug.exe"      "$here/src/tc-toolkit.c"
x -O2 -s          -o "$out/tc-toolkit-x64-release.exe"    "$here/src/tc-toolkit.c"
x -O0 -g -DTC_VARIANT=2 -o "$out/tc-toolkit-v2-x64-debug.exe" "$here/src/tc-toolkit.c"
y -O0 -g          -o "$out/tc-toolkit-x86-debug.exe"      "$here/src/tc-toolkit.c"
y -O2 -s          -o "$out/tc-toolkit-x86-release.exe"    "$here/src/tc-toolkit.c"
x -O2 -s -municode -mwindows -o "$out/tc-gui-x64.exe"     "$here/src/tc-gui.c"
x -O2 -shared -s  -o "$out/tc-library.dll"                "$here/src/tc-library.c"
x -O1 -g          -o "$out/tc-loader-x64.exe"             "$here/src/tc-loader.c"
( cd "$out" && sha256sum *.exe *.dll > SHA256SUMS )
echo "built: $(ls "$out" | tr '\n' ' ')"
