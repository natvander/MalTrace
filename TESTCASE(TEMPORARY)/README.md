# TESTCASE (TEMPORARY)

Executable **benign** (aman) untuk menguji Ghidra dan fitur MalTrace lain. Semua dibuat dari kode sumber di `src/` dengan MinGW-w64 GCC (MSYS2). Program ini **tidak** menghubungi jaringan, tidak mengubah pengaturan sistem, dan hanya menulis satu file sementara di `%TEMP%\maltrace-testcase` yang langsung dihapus lagi. Registry hanya **dibaca** (`ProductName` Windows).

Build ulang: `bash "TESTCASE(TEMPORARY)/build.sh"` → `bin/` (EXE tidak ikut di-commit karena `.gitignore`; `bin/SHA256SUMS` mencatat hash hasil build).

## Isi `bin/`

| File | Isi | Untuk menguji |
|---|---|---|
| `tc-toolkit-x64-debug.exe` | Program console dengan nama fungsi (debug, `-O0 -g`): CRC32 + tabel, Adler-32, loop decode XOR, Base64, VM bytecode kecil (`switch` → jump table), binary tree rekursif, `qsort` dengan comparator, tokenizer state machine, 4 thread + critical section, file sementara, baca registry | Ghidra **Functions** (nama terlihat), **Decompile** (switch/jump table, rekursi, function pointer), **Assembly**, **Strings** (`MALTRACE-TESTCASE-MARKER`), **Code index** |
| `tc-toolkit-x64-release.exe` | Sumber sama, dioptimasi dan di-strip (`-O2 -s`) | Fungsi tanpa nama (`FUN_…`), peringatan **unnamed pairs** di Code similarity, perbandingan debug vs release |
| `tc-toolkit-v2-x64-debug.exe` | Varian: konstanta XOR/VM berbeda (`-DTC_VARIANT=2`) | **Automatic Code Compare** / **Inspect functions**: fungsi yang mirip tapi tidak identik (baris *partial* kuning, konstanta ditandai) |
| `tc-toolkit-x86-debug.exe`, `tc-toolkit-x86-release.exe` | Sumber sama, 32-bit | Arsitektur x86; Compare harus menolak pasangan x86 × x64 ("Different processor architectures") |
| `tc-gui-x64.exe` | Jendela kecil dengan hitung mundur, menutup sendiri setelah ±5 detik | Window procedure, message loop dan timer di Ghidra; screenshot / recorded session |
| `tc-library.dll` | DLL dengan 4 export (`tc_version`, `tc_fnv1a`, `tc_reverse`, `tc_is_prime`) | Tampilan **exports** di PE layout |
| `tc-loader-x64.exe` | Memuat `tc-library.dll` dari foldernya sendiri dengan `LoadLibrary`/`GetProcAddress` | Import dinamis (tidak terlihat di import table) |
| `rules/maltrace-testcase.yar` | Dua rule YARA untuk file-file di atas | **YARA scan** di Static analysis |

## Langkah uji singkat

1. **Ghidra (Static analysis):** Analysis → Static → *Open executable* → `tc-toolkit-x64-debug.exe` → *Functions* → *Index functions*. Buka `vm_run` lalu *Decompile*: Ghidra seharusnya memulihkan `switch` dengan 10 case. Buka `xor_decode`: loop XOR dengan kunci `0x3c`.
2. **Code similarity:** Compare → *Rank executables by code* → referensi `tc-toolkit-v2-x64-debug.exe`, sampel `tc-toolkit-x64-debug.exe`. Pasangan fungsi bernama (mis. `vm_run`, `crc32_calc`) harus cocok; fungsi dengan konstanta berbeda tampil *partial*.
3. **Stripped vs debug:** ulangi dengan `tc-toolkit-x64-release.exe`; banyak pasangan `FUN_…` dan muncul peringatan *unnamed functions*.
4. **Inspect functions:** Compare → *Inspect functions* → A = `tc-toolkit-x64-debug.exe`, B = `tc-toolkit-v2-x64-debug.exe`, isi RVA fungsi yang sama dari daftar *Functions*.
5. **YARA:** Static analysis → Layout → *YARA scan* dengan `rules/maltrace-testcase.yar` (butuh `yr`/`yara` terpasang). `tc-toolkit-*` cocok dengan `MalTrace_Testcase_Marker`, `tc-library.dll` dengan `MalTrace_Testcase_Library`.
6. **Drag-and-drop (V55):** seret salah satu EXE ke area Static analysis; seret file `.txt` ke pemilih file Automatic Code Compare untuk melihat pesan error jenis file.

Output program console (mis. `crc32=414fa339`, `tree nodes=8 depth=4`, `threads sum=19198908`) sama untuk debug dan release, dan berbeda pada baris `xor+base64` dan `vm2` untuk varian v2.
