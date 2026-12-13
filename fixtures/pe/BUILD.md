# Benign PE fixtures

Small, harmless Windows programs for testing PE parsing, objdump disassembly, Ghidra analysis, function navigation and static evidence presentation. They are not malware and they do not imitate it.

| File | Architecture | Build | What it does |
|---|---|---|---|
| `bin/fixture-x64-debug.exe` | x64 (PE32+) | `-O0 -g`, with symbols | Console program: structures and arrays (an inventory), string normalization and reversal, nested conditions (`classify`), loops, recursion (`factorial`), `gcd`, primes, mean, insertion sort, `qsort` with a comparator, binary search, and error handling with status codes (exits with 2 on invalid input). |
| `bin/fixture-x64-release.exe` | x64 | `-O2 -s`, stripped | Same program. |
| `bin/fixture-x86-debug.exe` | x86 (PE32) | `-O0 -g` | Same program. |
| `bin/fixture-x86-release.exe` | x86 | `-O2 -s` | Same program. |
| `bin/fixture-gui-x64.exe` | x64 GUI | `-O2 -s` | Shows two message boxes, then exits. Used by the benign recorder. |

Sources are in `src/fixture.c` and `src/fixture-gui.c`.

The programs do not use files, the registry, the network, child processes or code loaded at run time. They import only the C runtime and KERNEL32, plus `MessageBoxW` from USER32 for the GUI fixture.

- **x64 builds:** the KERNEL32 imports (for example `VirtualProtect`, `VirtualQuery` and `SetUnhandledExceptionFilter`) come from MinGW-w64 start-up code.
- **x86 builds:** the start-up code also imports `LoadLibraryA`, `GetProcAddress`, `GetModuleHandleA` and `FreeLibrary`. It uses them only to look up its optional unwinder DLL.

`tests/demo-fixtures.cjs` checks the imports against an allow-list and checks that no file, environment or process functions are imported from the C runtime.

## Build (reproducible)

Install the compilers once in MSYS2:

```sh
pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-i686-gcc
```

Then build:

```sh
bash fixtures/pe/build.sh
```

The script uses `SOURCE_DATE_EPOCH`, writes no PE timestamp, uses no `.ident` and maps the source path. For the same compiler version, two builds are byte-identical; the build was checked twice with identical `SHA256SUMS`. A different GCC version produces different but equivalent binaries: rebuild them and commit the new `bin/SHA256SUMS`.

The fixtures were built with MSYS2 MinGW-w64 GCC: ucrt64 for x64 and mingw32 for x86.

## Expected output

```
fixture-x64-release.exe date
...
sorted: 3 7 14 19 25 42 50 61 88 97
mean 40.6, gcd(84,36)=12, 10!=3628800
lookup date: found
reversed: etad
```

`fixture-x64-release.exe "bad word!"` prints `lookup failed: invalid format` and exits with code 2.

## Verify

- `node --test tests/demo-fixtures.cjs` checks:
  - the headers, machine type and subsystem;
  - the hashes against `SHA256SUMS`;
  - the import allow-list;
  - the debug symbols and the `classify → is_prime` call in the disassembly;
  - the program output.
- `node tests/demo-pe-tools.cjs` sends the fixtures to MalTrace's objdump endpoint. With `MT_GHIDRA=1` and `MALTRACE_GHIDRA_HEADLESS` set, it also runs the Ghidra code index and decompiles `main`.
