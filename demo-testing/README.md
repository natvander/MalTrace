# demo-testing: try saved code indexes (V45) by hand

Panduan ini untuk mencoba fitur V45 sendiri di browser: index kode yang disimpan, dipakai ulang tanpa Ghidra, dan panel **Code similarity** di Compare. Semua file di folder ini **jinak** (bukan malware).

## Isi folder

| Path | Isi |
|---|---|
| `executables/` | Lima program Windows jinak: salinan persis `fixtures/pe/bin/`. Kode sumber dan cara build ada di `fixtures/pe/src` dan `fixtures/pe/BUILD.md`. `SHA256SUMS` berisi hash-nya. |
| `reports/fixture-reports.json` | Tiga laporan MalTrace kecil yang memuat SHA-256 fixture x64 debug, x64 release dan x86 release. Ditulis khusus untuk testing; isinya bukan hasil analisis. |

Program-program ini hanya membaca dan menulis file contoh di folder sementara, lalu selesai. MalTrace tidak pernah menjalankan file yang di-index. Ghidra hanya membaca isinya.

## Di mana index disimpan?

Index **tidak** disimpan sebagai file di folder MalTrace, melainkan di **browser**:

- **Lokasi:** IndexedDB, database `maltrace-code-index`. Datanya terikat ke profil browser dan alamat dashboard (`http://127.0.0.1:8765`). Kalau browser, profil atau port-nya lain, daftar index juga lain.
- **Cara melihat:** tekan F12, buka tab **Application**, lalu **IndexedDB → maltrace-code-index → indexes**. Satu baris = satu file EXE, dengan kunci SHA-256.
- **Batas:** paling banyak 40 index atau 16 MiB. Kalau penuh, index yang paling lama dihapus duluan.
- **Cara menghapus:** tombol **Delete** di Automatic Code Compare → **Saved code indexes**. Cara lain, hapus site data untuk `127.0.0.1:8765` di pengaturan browser.

Server juga punya **cache hasil Ghidra** di `%USERPROFILE%\.maltrace-v39` (atau folder `MALTRACE_DATA_DIR`). Settings → Cache and Storage → clear hanya mengosongkan cache server itu. Index di browser tidak ikut terhapus.

## Langkah testing

1. **Jalankan server.** Dari folder `MalTrace`, jalankan `.\start-maltrace.bat`, lalu buka http://127.0.0.1:8765/. Ghidra dan JDK harus terdeteksi; cek dengan `.\start-maltrace.bat --check`.
2. **Index pertama kali.** Di Compare, buka **Automatic Code Compare**.
   - Di **Reference executables**, pilih `demo-testing\executables\fixture-x64-release.exe`.
   - Di **Sample executable**, pilih `fixture-x64-debug.exe`.
   - Hasil: tiap file butuh sekitar 20 detik (Ghidra). Setelah itu muncul skor dan **Saved code indexes (2)**.
3. **Dipakai ulang setelah reload.** Tekan F5, lalu buka lagi **Automatic Code Compare** dan **Saved code indexes**.
   - Klik **Use as reference** pada release dan **Use as sample** pada debug.
   - Hasil: skor langsung muncul tanpa Ghidra.
   - Pilih lagi `fixture-x64-debug.exe` di Sample. Status harus menulis *"Reused 1 saved index without running Ghidra"*.
4. **Static Workbench.** Buka **Analysis → Expert**, buka `fixture-x64-debug.exe`, lalu tab **Functions**.
   - Hasil: daftar fungsi langsung tampil dengan *"Saved index from … UTC"*.
5. **Compare.** Import `demo-testing\reports\fixture-reports.json` lewat import laporan di Compare, lalu pilih **Fixture x64 debug**.
   - Pembanding **Fixture x64 release**: panel **Code similarity (separate measure)** menampilkan skor kode, jumlah pasangan fungsi, dan sampai 3 pasangan.
   - Pembanding **Fixture x86 release**, jika belum di-index: *"Code index unavailable …"*. Ini **bukan** berarti kodenya berbeda.
   - Skor similarity Compare tidak berubah: skor kode dihitung terpisah dan tidak pernah dicampur.
6. **Hapus.** Di **Saved code indexes**, klik **Delete** pada salah satu index. Jumlahnya berkurang, dan panel Compare untuk file itu kembali *unavailable*.

Fixture lain yang bisa dicoba:
- `fixture-x86-release.exe` dan `fixture-x86-debug.exe` (x86). Membandingkan x86 dengan x64 memberi *"Not comparable · Different processor architectures"*.
- `fixture-gui-x64.exe`: program dialog kecil dengan kode yang berbeda.
