# Dolphin Proton — Fase 0: Audit Penuh & Pemangkasan Permanen Dead-Weight Wine

- **Tanggal:** 2026-12-27
- **Branch kerja:** `exp/phase0-dead-weight` (worktree `.worktrees/phase0-dead-weight`, basis `f92ad4c`)
- **Branch target (setelah disetujui user):** `feat/deep-trim-size-optimization` (jangan sentuh `main` @ `b7fe999`)
- **Referensi roadmap:** `TODO.md` (Fase 0)

## 1. Tujuan & Alasan
Menyelesaikan **seluruh Fase 0** tanpa menyisakan komponen Wine yang tidak terpakai sebelum masuk ke Fase 1 (Rust PE64 ringan–menengah).

Alasan utama:
- `build/stage/wine` saat ini masih build lama (`Dec 27 07:34`), sehingga `shrink-shell32-icons.py` (`8.6 MiB -> ~1.1 MiB`) dan sebagian `WINE_DISABLED_MODULES` Wave-3 di `scripts/build-wine.sh` belum tercermin di `dist/dolphin-proton-0.3.0`.
- `scripts/build-wine.sh` masih memiliki `enable_riched20=no` (L163), `enable_avifil32=no` (L170), dan `enable_msftedit=no` (L175) yang **bertentangan dengan commit `c7a7165`** (dan assertion `tests/packaging_smoke.sh` L254–L258); ketiganya masih ada di `dist/` semata-mata karena `build/stage/wine` basi.
- Mengganti atau memangkas modul tanpa bukti pemakaian penuh berisiko menyebabkan regresi seperti gelombang sebelumnya (`c7a7165`: harus memulihkan `bthprops`, `odbc32`, `msftedit`, `riched20`, `avifil32`).
- Aturan user untuk Fase 0: setiap komponen yang **tidak dipakai** dibuang permanen; setiap **kandidat Fase 0 yang ternyata dipakai** langsung ditulis ulang ke Rust `#![no_std]` (shim minimal khusus pemanggilnya bila perlu; jika butuh subsistem besar seperti marshaling COM penuh, tunda ke Ember 3 dengan bukti).

## 2. Goals, Non-Goals, dan Anti-Goals
### Goals
1. **Shrink `shell32.dll` (`8.6 MiB -> ~1.1 MiB`)** dengan rebuild Wine yang menjalankan `scripts/shrink-shell32-icons.py` dan menerapkan seluruh `WINE_DISABLED_MODULES` yang sudah ada plus disable baru hasil audit.
2. **Audit penuh seluruh sisa file non-core di `dist/dolphin-proton-0.3.0/files/`:**
   - `lib/wine/x86_64-windows/`: 390 `.dll`, 48 `.exe`, 1 `.com`, 20 `.sys`, 4 `.drv`, 3 `.tlb`, 2 `.ocx`, 2 `.ax`, 1 `.cpl`
   - `lib/wine/x86_64-unix/`: 20 `.so` (plus 4 loader yang sudah jelas core)
   - `share/wine/`: 24 `nls`, 56 `fonts`, 10 `winmd`, `wine.inf`
3. **Validasi fresh-prefix untuk temuan lapangan:**
   - `actxprxy.dll` pada login webview `wuwa` (`KRWebClient.exe` / `KRWebRender.exe`) dan `hsr` (`ZFGameBrowser.exe`)
   - `c_10000.nls` pada startup + gameplay `hsr`
4. **Triage 3 ember terdokumentasi** (`docs/phase0-full-audit.md`):
   - **Ember 1 — Mati (0 hit statik 14 game, 0 hit internal Wine PE/delay-import, 0 hit runtime, tidak diwajibkan `wine.inf`/WinSxS/prefix seed):** buang permanen lewat `WINE_DISABLED_MODULES` di `scripts/build-wine.sh` (untuk DLL/EXE/OCX/TLB/AX/DRV/CPL/SYS/SO) atau script trim (`trim-wine-nls.py`, `trim-wine-fonts.py` / `trim-wine-winmd.py` bila aman) dan sinkronkan `wine.inf` + `seed.bin.zlib`.
   - **Ember 2 — Kandidat Fase 0 yang ternyata terpakai (daftar otoritatif: `TODO.md` Fase 0 di repo induk):** tulis ulang langsung ke Rust `#![no_std]` (`win32/dll/` PE64, `win32/exe/` PE64, atau `unix/` ELF Unixlib dengan `DT_NEEDED: [libc.so.6]`) sebagai **shim minimal khusus kebutuhan game/webview** (keputusan user). Jika ternyata memerlukan subsistem besar (mis. full COM proxy/stub marshaling), catat & pindahkan ke Ember 3.
   - **Ember 3 — Core / berat / late-loading konservatif:** pertahankan sementara dan catat bukti pemakaian (caller/game/ukuran) untuk Fase 1–6. Kategori late-loading konservatif (`comctl32_v6`, `windowscodecs`, `msvcp90`/`msvcr90`, `d2d1`, `mscms`, `xaudio2_7/8/9`, pipeline cutscene MP4/H.264/AAC, `riched20`, `msftedit`, `avifil32`, `odbc32`, `bthprops`, dan `.sys` aktif) **otomatis tetap di Ember 3** kecuali terbukti 0-hit di sesi gameplay/cutscene penuh.
5. **Verifikasi akhir lengkap** tanpa regresi: unit test, clippy, packaging smoke, `proton doctor`, E2E 14 game (`0 WARN, 0 FAIL`), serta validasi manual interaktif oleh user untuk login webview `wuwa` & `hsr` setelah runner Fase 0 siap.

### Non-Goals
- Menulis ulang file core/berat (`ntdll`, `kernelbase`, `kernel32`, `user32`, `gdi32`, `win32u`, `winevulkan`, `winewayland`, `winegstreamer`, `wineserver`, CRT `ucrtbase`/`msvcrt`/`msvcp140`, dll.) — tetap masuk Fase 1–6.
- Memodifikasi `dolphin-launcher` atau branch `main` (`b7fe999`).
- Menimpa instalasi live `~/.local/share/dolphin-launcher/runners/Dolphin-Proton` (kecuali user meminta secara eksplisit setelah merge).

### Anti-Goals
- Menghapus file hanya berdasarkan `rm -f` di `package-runner.sh` tanpa mematikan build-nya di `build-wine.sh` (untuk modul Wine yang masih dibangun dari source) — jika sebuah flag `configure` memang tidak ada/gagal, itu wajib didokumentasikan dan ditangani bersih.
- Menggunakan `strace` yang berkonflik `ptrace` dengan `sdkguard32` (`gfl2`/`aniimo`) atau membutuhkan `sudo`/install paket baru.
- Mengklaim modul "aman dibuang" hanya karena absen dari static import table (mengingat COM `CoCreateInstance`, `LoadLibrary`, WinSxS manifest, dan `wine.inf [RegisterDlls]`).

## 3. Batasan Lingkungan & Fakta Terverifikasi
- Toolchain tersedia: `clang`, `llvm-readobj`, `llvm-objdump`, `objdump`, `readelf`, `python3`, `zstd`, `cargo`/`rustc`.
- **`strace`, `ltrace`, `perf`, `bpftrace`, `lsof` tidak terpasang** di host; `kernel.yama.ptrace_scope = 1`.
- Release Wine dikompilasi dengan `-DWINE_NO_TRACE_MSGS`, sehingga `WINEDEBUG=+loaddll` tidak menghasilkan output.
- Karena itu, **runtime tracing** memakai kombinasi tanpa `ptrace` dan tanpa `sudo`:
  1. Sampler `/proc/<pid>/maps`, `/proc/<pid>/fd`, dan `/proc/<pid>/cmdline` (interval cepat ~50–100 ms selama seluruh proses E2E 14 game + webview) untuk menangkap semua `.dll`, `.so`, `.exe`, `.sys`, `.drv`, `.cpl`, `.ax`, `.ocx`, `.nls`, `.ttf`, `.fon`, `.winmd` yang benar-benar dimuat/dibuka.
  2. (Opsional di script audit) pencatatan read-only file-open path dari `dolphin-wineserver` (`DOLPHIN_PROTON_RUST_WINESERVER=1` — request `create_file` & `open_mapping`) bila diperlukan untuk menangkap file yang dibuka lalu langsung ditutup lebih cepat dari interval polling `/proc`.

## 4. Pendekatan yang Dipertimbangkan
1. **Pendekatan 1 — Audit Berlapis (Statik + `/proc` & optional `wineserver` runtime tracing) → Triage 3 Ember → 1× Rebuild Wine + Rust** *(Dipilih)*
   - Kelebihan: bebas konflik `ptrace` dengan anti-cheat, tidak butuh `sudo`, akurat menangkap pemakaian nyata (termasuk `LoadLibrary`, COM, font, NLS, webview), menghasilkan laporan audit permanen `docs/phase0-full-audit.md` untuk Fase 1–6.
   - Kekurangan: butuh 2× pass 14-game (1× baseline audit, 1× verifikasi pasca-pangkas) + 1× rebuild Wine.
2. **Pendekatan 2 — Pangkas langsung di `package-runner.sh`, lalu tambal yang rusak** *(Ditolak)*
   - Tetap butuh rebuild Wine untuk `shell32.dll`, dan rawan *silent break* di jalur non-startup (webview, anti-cheat, cutscene).
3. **Pendekatan 3 — Rebuild Wine hanya dengan daftar `TODO.md` sekarang** *(Ditolak)*
   - Tidak memenuhi Opsi B karena menyisakan dead-weight di `.sys`, `.drv`, `.dll`, `fonts`, `winmd`, `nls`.

## 5. Desain Implementasi (Tahapan Kerja)

### Tahap A — Script Audit Penuh (`scripts/audit-dist-usage.py`)
Menghasilkan JSON + ringkasan markdown untuk **setiap** file di `dist/dolphin-proton-0.3.0/files/{lib/wine/x86_64-windows,lib/wine/x86_64-unix,share/wine}`:
1. **Static scan:**
   - Parse PE import table **dan** delay-import table (`llvm-readobj --coff-imports` / parser Python PE) untuk:
     - semua PE binary dari 14 game yang terpasang (dibaca dari `~/.config/dolphin-launcher/config.json`)
     - semua PE internal Wine di `dist/.../x86_64-windows/` (sehingga rantai dependensi seperti `d2d1 -> d3d10_1` tidak terputus)
   - Scan referensi teks (case-insensitive) di `wine.inf`, `src/` (`dolphin-proton`), `rules/`, dan manifest WinSxS (`drive_c/windows/winsxs` dari `seed.bin.zlib`).
   - Cek khusus `winebrowser.exe` (apakah dipakai `ShellExecute` / opsi *system browser* WuWa).
2. **Runtime scan (14 game):**
   - Tambahkan mode sampling `/proc` ringan (hook di wrapper script atau subprocess monitor saat menjalankan `scripts/e2e-games-test.py`) yang memantau seluruh turunan proses game + `wineserver` + child helper (`KRWebClient`, `KRWebRender`, `ZFGameBrowser`, dll.) dan mencatat semua basename file yang muncul di `/proc/<pid>/maps`, `/proc/<pid>/fd`, dan `/proc/<pid>/cmdline`.
   - Jika ada file kandidat berstatus "0 hit `/proc` tapi mencurigakan (short-lived open seperti `.nls`/`.winmd`/`.tlb`/`.exe`)", lakukan 1 pass dengan logging file-open di `dolphin-wineserver` (`DOLPHIN_WINESERVER_TRACE_FILES=<path>`) untuk memastikan 0 hit benar-benar nol (tidak terlewat oleh interval polling).
   - Untuk login webview interaktif (`wuwa`: `actxprxy.dll` & *system browser* / `winebrowser.exe`; `hsr`: `c_10000.nls` & `ZFGameBrowser`), audit otomatis memantau boot sampai layar login awal, lalu verifikasi interaktif dilakukan oleh user di Tahap C langkah 5.
3. **Laporan Audit:** simpan di `docs/phase0-full-audit.md` lengkap dengan tabel ukuran, status hit statik/internal/wine.inf/seed/runtime, dan klasifikasi Ember 1 / 2 / 3.

### Tahap B — Eksekusi Triage (Ember 1 & Ember 2)
0. **Fix konflik `build-wine.sh` vs `c7a7165`:**
   - Hapus `enable_riched20=no` (L163), `enable_avifil32=no` (L170), dan `enable_msftedit=no` (L175) dari `WINE_DISABLED_MODULES` di `scripts/build-wine.sh` agar rebuild Wine tidak merusak WuWa (`KRSDK.dll`, `opencv_world331.dll`) dan tetap lolos `tests/packaging_smoke.sh`.
   - Sinkronkan `TODO.md` Fase 0 (dari repo induk yang belum ter-commit) ke worktree `.worktrees/phase0-dead-weight` sebagai daftar otoritatif kandidat Fase 0.
1. **Ember 1 (Mati):**
   - Tambahkan semua modul `x86_64-windows` & `x86_64-unix` yang 0-hit (termasuk sisa Wave-3/admin `.exe` seperti `winecfg.exe`, `dllhost.exe`, `regedit.exe`, `wineconsole.exe`, `tasklist.exe`, `winepath.exe`, `wuauserv.exe`, `winmgmt.exe`, `taskkill.exe`, `chcp.com`, `servicemodelreg.exe`, `getminidump.exe` bila terbukti 0-hit) ke `WINE_DISABLED_MODULES` di `scripts/build-wine.sh`.
   - Jika ada `.so` atau file yang tetap dihasilkan Wine walau DLL-nya dimatikan (orphan unixlib/helper/data), bersihkan di `scripts/package-runner.sh` disertai komentar alasannya.
   - Sinkronkan `wine.inf` (buang referensi `[RegisterDlls]`, services, atau `[NlsFiles]` untuk item yang dihapus — jangan sampai `wineboot`/seed error).
   - Untuk `share/wine/{nls,fonts,winmd}` yang terbukti 0-hit: pangkas lewat `trim-wine-nls.py` (jika ada `.nls` tambahan yang mati) dan helper baru yang kecil & teruji (mis. `trim-wine-share.py` dengan `--dry-run` dan unit test) yang menyinkronkan `wine.inf`.
2. **Ember 2 (Kandidat Fase 0 yang ternyata dipakai):**
   - Untuk setiap kandidat Fase 0 yang terbukti dibutuhkan (termasuk `actxprxy.dll` jika login webview WuWa gagal tanpa itu, atau `winebrowser.exe` / tiny DLL lain di daftar Fase 0), implementasikan pengganti **Rust `#![no_std]`** mengikuti pola yang sudah ada di:
     - `win32/dll/` + `scripts/build-rust-pe.py` (untuk PE64 DLL)
     - `win32/exe/` + `scripts/build-rust-pe.py` (jika `.exe` ringan)
     - `unix/` + `scripts/build-rust-unix.py` (jika ELF Unixlib `.so`, `DT_NEEDED: [libc.so.6]`)
   - **Bar paritas (keputusan user):** gunakan **shim Rust minimal khusus pemanggilnya** (untuk modul yang masih ada di baseline Wine, tetap cocokkan export table via `llvm-readobj --coff-exports`; untuk modul yang sudah tidak ada seperti `actxprxy.dll`, cukup implementasikan kontrak yang benar-benar dipanggil). Bila ternyata membutuhkan subsistem besar (mis. full COM proxy/stub marshaling), catat alasan dan pindahkan ke Ember 3.
3. **Isolasi Build, Shrink `shell32.dll` & Rebuild Wine:**
   - Di dalam `.worktrees/phase0-dead-weight`, siapkan `build/` & `dist/` terisolasi: symlink/reuse read-only `build/src`, `build/toolchains`, serta stage non-Wine (`build/stage/{dxvk,vkd3d,nvapi,icu,gstreamer,shim}`) dari repo induk; simpan `build/obj-wine`, `build/stage/wine`, `build/stage/rust-{pe,unix}`, dan `dist/` di dalam worktree agar output repo induk tidak berubah sebelum merge disetujui.
   - Bump `STAMP_KEY` di `scripts/build-wine.sh` (mis. `v10`).
   - Pastikan `scripts/shrink-shell32-icons.py` dijalankan (tanpa `DOLPHIN_PROTON_FULL_ICONS=1`) sehingga `shell32.dll` turun dari `~8.6 MiB` ke `~1.1 MiB`.
   - Rebuild Wine → rebuild Rust PE/Unixlib → `DOLPHIN_PROTON_GENERATE_SEED=1 bash scripts/package-runner.sh`.
   - Perbarui `TODO.md`: centang Fase 0 yang selesai, tambahkan catatan hasil audit (termasuk item Ember 3 yang tetap disimpan untuk Fase 1–6 dan penghematan ukuran nyata sebelum vs sesudah).

### Tahap C — Verifikasi Akhir
Wajib hijau semua sebelum melapor selesai (dan **tunggu persetujuan user** sebelum merge ke `feat/deep-trim-size-optimization`):
1. `cargo test --workspace` & `cargo clippy --workspace --all-targets -- -D warnings`
2. `python3 -m unittest discover -s tests -p "test_*.py" -v` (termasuk unit test untuk script trim/audit baru bila ada)
3. `bash tests/packaging_smoke.sh` & `dist/dolphin-proton-0.3.0/proton doctor`
4. `python3 scripts/e2e-games-test.py` untuk **14 game** (fresh prefix, **0 WARN, 0 FAIL**, sampai layar login / jendela boot awal).
5. **Uji login webview interaktif (manual oleh user, keputusan user):** setelah runner Fase 0 di worktree siap, jalankan `wuwa` (built-in & system browser untuk memverifikasi `actxprxy.dll` + `winebrowser.exe`) dan `hsr` (`ZFGameBrowser` + `c_10000.nls`) pada fresh prefix; bila gagal karena kandidat Fase 0, langsung ditangani di Ember 2 sebelum merge.
6. Bandingkan ukuran `dist/dolphin-proton-0.3.0` (unpacked & `.tar.zst`) dan jumlah file per direktori terhadap baseline `f92ad4c` (`125.6 MB` / `28.7 MB` tar.zst).

## 6. Yang Diserahkan ke Builder
- Implementasi detail parser PE import/delay-import (boleh pakai `llvm-readobj` atau parser Python ringan).
- Pilihan interval polling `/proc` dan apakah menambahkan env var `DOLPHIN_WINESERVER_TRACE_FILES` opsional di `wineserver-rs` untuk menangkap file-open berumur sangat pendek (`.nls`/`.winmd`/`.tlb`/`.exe`).
- Nama file/struktur helper trim `share/wine/` (`trim-wine-share.py` atau perluasan `trim-wine-nls.py`) dan unit test Python-nya.
- Pembagian commit logis di branch `exp/phase0-dead-weight`.
- Menentukan apakah `wine.inf` dibersihkan lewat script Python terpisah yang idempotent agar mudah diuji.

## 7. Keputusan & Catatan Pengembang
- *(Call)* `actxprxy.dll` dan `c_10000.nls` saat ini **sudah tidak ada** di `dist/`; kita uji keduanya di *fresh prefix*. Jika `wuwa` login webview ternyata benar-benar gagal tanpa `actxprxy.dll`, kita tulis ulang proxy stub/shim minimal yang dibutuhkan dalam Rust `#![no_std]` (bukan memulihkan DLL C Wine).
- *(Call)* `stdole2.tlb` / `stdole32.tlb` dicek hati-hati terhadap OLE Automation (`oleaut32.dll`) dan `wine.inf` sebelum diputuskan mati.
- *(Call)* Untuk `wine.inf`, seluruh baris yang merujuk file yang dihapus (termasuk `[RegisterDlls]`, `[Services]`, `[NlsFiles]`, `[Fonts]`) harus disinkronkan agar `generate-prefix-seed.py` (yang menjalankan `wineboot -u`) berjalan bersih tanpa warning/dangling entry.
- *(Call)* File `.sys` (`20` file) dan driver anti-cheat/HID/network tetap diperlakukan sangat konservatif: hanya dipangkas bila **0 hit statik, 0 hit `wine.inf`, 0 hit seed/registry services, dan 0 hit runtime 14 game** (karena beberapa `.sys` dimuat oleh `winedevice.exe` berdasarkan registry service).
- *(Call)* `TODO.md` yang saat ini berubah (*uncommitted*) di branch induk akan disinkronkan setelah hasil Fase 0 terverifikasi agar tidak terjadi konflik saat merge.
