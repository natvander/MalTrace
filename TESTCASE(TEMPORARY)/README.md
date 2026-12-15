# TESTCASE (TEMPORARY)

Executable **benign** (aman) untuk menguji Ghidra dan fitur MalTrace lain. Semua dibuat dari kode sumber di `src/` dengan MinGW-w64 GCC (MSYS2). Kecuali `tc-behavior-x64.exe` (lihat *Uji antar-sandbox* di bawah), program ini **tidak** menghubungi jaringan, tidak mengubah pengaturan sistem, dan hanya menulis satu file sementara di `%TEMP%\maltrace-testcase` yang langsung dihapus lagi. Registry hanya **dibaca** (`ProductName` Windows).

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
| `tc-behavior-x64.exe` | Program console yang sengaja melakukan 9 aksi "terlihat mencurigakan" tapi aman, lalu membatalkan semuanya (lihat *Uji antar-sandbox* di bawah). Ini satu-satunya program di folder ini yang menulis ke registry (Run key, langsung dihapus lagi) dan mengirim satu query DNS. | Perbandingan laporan dari beberapa sandbox dengan *ground truth* |
| `rules/maltrace-testcase.yar` | Dua rule YARA untuk file-file di atas | **YARA scan** di Static analysis |

## Langkah uji singkat

1. **Ghidra (Static analysis):** Analysis → Static → *Open executable* → `tc-toolkit-x64-debug.exe` → *Functions* → *Index functions*. Buka `vm_run` lalu *Decompile*: Ghidra seharusnya memulihkan `switch` dengan 10 case. Buka `xor_decode`: loop XOR dengan kunci `0x3c`.
2. **Code similarity:** Compare → *Rank executables by code* → referensi `tc-toolkit-v2-x64-debug.exe`, sampel `tc-toolkit-x64-debug.exe`. Pasangan fungsi bernama (mis. `vm_run`, `crc32_calc`) harus cocok; fungsi dengan konstanta berbeda tampil *partial*.
3. **Stripped vs debug:** ulangi dengan `tc-toolkit-x64-release.exe`; banyak pasangan `FUN_…` dan muncul peringatan *unnamed functions*.
4. **Inspect functions:** Compare → *Inspect functions* → A = `tc-toolkit-x64-debug.exe`, B = `tc-toolkit-v2-x64-debug.exe`, isi RVA fungsi yang sama dari daftar *Functions*.
5. **YARA:** Static analysis → Layout → *YARA scan* dengan `rules/maltrace-testcase.yar` (butuh `yr`/`yara` terpasang). `tc-toolkit-*` cocok dengan `MalTrace_Testcase_Marker`, `tc-library.dll` dengan `MalTrace_Testcase_Library`.
6. **Drag-and-drop (V55):** seret salah satu EXE ke area Static analysis; seret file `.txt` ke pemilih file Automatic Code Compare untuk melihat pesan error jenis file.

Output program console (mis. `crc32=414fa339`, `tree nodes=8 depth=4`, `threads sum=19198908`) sama untuk debug dan release, dan berbeda pada baris `xor+base64` dan `vm2` untuk varian v2.

## Uji antar-sandbox (`tc-behavior-x64.exe`)

Tujuan: mengukur seberapa sama laporan dari berbagai sandbox (CAPE, ANY.RUN, Triage, Hybrid Analysis, Joe Sandbox, ...) untuk **file yang sama**, dibandingkan dengan perilaku yang kita tahu pasti dari kode sumbernya.

**Yang dilakukan program** (`src/tc-behavior.c`; setiap langkah mencetak `ok`/`FAIL`):

| Teknik ATT&CK | Aksi | Dibatalkan? |
|---|---|---|
| T1140 | decode string Base64 dan XOR di memori | tidak perlu |
| T1082 | baca jumlah prosesor, ukuran page, ukuran memori | tidak perlu |
| T1012 | baca `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProductName` | tidak perlu |
| T1057 | daftar proses (hanya jumlahnya dicetak) | tidak perlu |
| T1083 | daftar isi `%TEMP%` (hanya jumlahnya dicetak) | tidak perlu |
| T1070.004 | buat `%TEMP%\maltrace-behavior\probe.txt`, lalu hapus file dan foldernya | ya |
| T1059.003 | jalankan `cmd.exe /c echo maltrace-testcase` | tidak perlu |
| T1547.001 | tulis `HKCU\...\CurrentVersion\Run\MalTraceTestcase` = `cmd.exe /c exit 0`, tunggu 2 detik, hapus | ya |
| T1071.004 | satu query DNS ke `maltrace-test.invalid` (nama cadangan, tidak pernah ada jawabannya) | tidak perlu |

Tidak ada koneksi jaringan lain, tidak ada yang dipasang, tidak ada yang tertinggal. Diuji di mesin ini (2026-12-16): semua langkah `ok`, value Run key dan folder `%TEMP%\maltrace-behavior` sudah tidak ada setelah program selesai. Kalau sebuah langkah gagal di tengah jalan, hapus value `MalTraceTestcase` di `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` secara manual.

**Ground truth:** `groundtruth/tc-behavior.groundtruth.json` adalah laporan `maltrace/v1` dengan 9 temuan di atas (ID `attack-t…`, sumber `dynamic`) dan SHA-256 hasil build ini. Ditandai `synthetic: true`, karena isinya **perilaku menurut desain**, bukan hasil observasi; MalTrace menampilkannya sebagai *Synthetic report*. Kalau `build.sh` atau toolchain berubah, cek hash di `bin/SHA256SUMS` dan perbarui `sha256` di file ini.

**Langkah:**
1. Build dengan `bash "TESTCASE(TEMPORARY)/build.sh"`. Binary dibangun dari folder ini, jadi tidak memuat path pribadi (dicek: tidak ada `C:\Users\…` di dalamnya).
2. Upload `bin/tc-behavior-x64.exe` **secara manual** ke tiap sandbox. Di layanan gratis, file dan laporannya biasanya **publik**; untuk file ini tidak masalah karena jinak dan milik kita sendiri. Jangan pernah upload file rahasia dengan cara ini. MalTrace sendiri tidak meng-upload apa pun.
3. Export laporan JSON dari tiap sandbox, simpan per sandbox, misalnya `sandbox-reports/<nama-sandbox>/`.
4. Di MalTrace → Compare → *Import JSON reports*: import ground truth dan laporan sandbox, lalu bandingkan. Saat ini yang bisa langsung di-import hanya laporan **CAPE**, **capa** dan **maltrace/v1**. Untuk sandbox lain dibutuhkan adapter, yang akan dibuat dari laporan asli hasil langkah 3, bukan dari format tebakan.
5. Catat per sandbox: teknik mana yang terdeteksi, mana yang tidak, dan teknik tambahan yang tidak ada di ground truth.

YARA: file ini juga cocok dengan rule `MalTrace_Testcase_Marker` di `rules/` (string `MALTRACE-TESTCASE-MARKER`).

### Konversi laporan sandbox ke MalTrace JSON

**Cara termudah (V61):** pilih atau drop file-nya langsung di MalTrace → Compare → *Import JSON reports*: `overview.md` dari Hybrid Analysis, atau `report.html` dari ANY.RUN **bersama** file matrix `.txt`-nya dalam satu import. Lewat command line, dengan kode yang sama: `tools/sandbox-to-maltrace.mjs` (offline; test: `node --test tests/sandbox-convert.cjs`, browser: `node tests/sandbox-import.cjs`):

```sh
node tools/sandbox-to-maltrace.mjs hybrid-analysis <overview.md> -o <out.json>
node tools/sandbox-to-maltrace.mjs anyrun <report.html> --attack <attack-matrix.txt> -o <out.json>
```

- **Hybrid Analysis:** halaman sampel yang disimpan sebagai Markdown ("first-layer view"). Setiap indikator dengan `(MITRE: T…)` menjadi temuan `attack-t…`; sumber *Static Analysis / Static Parser / sample.bin* menjadi `static`, sisanya `dynamic`.
- **ANY.RUN:** laporan HTML yang bisa di-download. *Behavior activities* menjadi temuan `anyrun-…`. HTML-nya tidak memuat ID ATT&CK, jadi teknik hanya diambil dari file transkripsi matrix (`--attack`, satu `T1234 nama` per baris). Tanpa file itu tidak ada temuan `attack-…`.
- Verdict sandbox hanya ditulis di nama laporan, tidak diubah menjadi severity MalTrace.

### Hasil sejauh ini (2026-12-16)

| Sandbox | Verdict sandbox | Teknik ground truth yang ditemukan | Tidak ditemukan | Teknik tambahan |
|---|---|---|---|---|
| ANY.RUN (Win10 64-bit, gratis, publik) | Suspicious activity | **4/9 (44%)**: T1547.001, T1059.003, T1012, T1082 | T1140, T1057, T1083, T1070.004, T1071.004 (query DNS dan file `probe.txt` tetap terlihat di data mentah, tanpa teknik) | T1204.002 (peluncuran manual) |
| Hybrid Analysis (Win10 64-bit) | **Malicious, 71/100** | **8/9 (89%)**: semua kecuali T1140 | T1140 (dilaporkan sebagai T1027 dari teks log program) | ±26, beberapa jelas keliru (T1486, T1003, T1068, T1543.003) |

Angka ANY.RUN dihitung dari hasil konversi (`anyrun report/tc-behavior.anyrun.maltrace.json`). Angka Hybrid Analysis dihitung manual dari overview yang ditempel di chat; hitung ulang dengan converter setelah file overview-nya disimpan. Satu file jinak dan dua sandbox gratis: ini ilustrasi, bukan pengukuran umum.
