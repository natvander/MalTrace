#!/usr/bin/env bash
# Builds the benign MalTrace PE fixtures (x64 and x86, debug and release) with MinGW-w64 GCC from MSYS2.
#   Install once (MSYS2):  pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-i686-gcc
#   Build:                 bash fixtures/pe/build.sh
# Output: fixtures/pe/bin/*.exe and fixtures/pe/bin/SHA256SUMS. Builds are deterministic for a given
# compiler version (fixed timestamp via SOURCE_DATE_EPOCH, no build ID, stripped paths).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
msys="${MSYS2_ROOT:-/c/msys64}"
x64="${CC_X64:-$msys/ucrt64/bin/gcc.exe}"
x86="${CC_X86:-$msys/mingw32/bin/gcc.exe}"
src="$here/src/fixture.c"
out="$here/bin"
mkdir -p "$out"
export SOURCE_DATE_EPOCH=1764547200   # 2025-12-01T00:00:00Z, recorded in the PE header
common=(-std=c11 -Wall -Wextra -fno-ident -ffile-prefix-map="$here"=. -Wl,--no-insert-timestamp)
build(){ # compiler arch variant flags...
  local cc="$1" arch="$2" variant="$3"; shift 3
  local dir="$msys/$( [ "$arch" = x64 ] && echo ucrt64 || echo mingw32 )/bin"
  PATH="$dir:$PATH" "$cc" "${common[@]}" "$@" -o "$out/fixture-$arch-$variant.exe" "$src"
  echo "built fixture-$arch-$variant.exe"
}
build "$x64" x64 debug   -O0 -g
build "$x64" x64 release -O2 -s
build "$x86" x86 debug   -O0 -g
build "$x86" x86 release -O2 -s
# GUI fixture (x64 release only) for the benign recording: two message boxes, then exit.
PATH="$msys/ucrt64/bin:$PATH" "$x64" "${common[@]}" -municode -mwindows -O2 -s -o "$out/fixture-gui-x64.exe" "$here/src/fixture-gui.c"
echo "built fixture-gui-x64.exe"
( cd "$out" && sha256sum fixture-*.exe > SHA256SUMS )
cat "$out/SHA256SUMS"
