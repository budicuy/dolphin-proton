# Changelog v0.1.3 — Sinkronisasi Font Sebelum `wineboot -u`

- **Versi:** `v0.1.3` (BETA)
- **Tanggal:** 05-12-26
- **Tipe Perubahan:** INIT
- **Referensi Perencanaan:** `Tidak ada (Systematic Debugging — Jalur A)`

## Ringkasan

Memperbaiki crash stack overflow pada WebView in-game (`KRWebClient.exe` / Chromium / CEF) yang masih terjadi pada prefix baru dengan memindahkan `sync_prefix_fonts()` agar berjalan sebelum `wineboot -u`, serta memicu `wineboot -u` otomatis saat font baru ditautkan pada prefix eksisting.

## Detail Perubahan (Keep a Changelog)

### Fixed (Diperbaiki)
- Memindahkan pemanggilan `sync_prefix_fonts()` di `ensure_prefix_ready()` (`src/main.rs`) ke sebelum `wineboot -u` agar Wine mendaftarkan font TrueType inti (`tahoma.ttf`, `arial.ttf`, `segoeui.ttf`, dll.) ke registry prefix sejak inisialisasi pertama dan mencegah rekursi fallback font tak terbatas (`virtual_setup_exception` stack overflow).
- Memicu `wineboot -u` secara otomatis saat `sync_prefix_fonts()` menautkan font baru (`fonts_linked > 0`), sehingga prefix lama yang sempat terlanjur jalan di `v0.1.2` ikut diperbaiki tanpa perlu dihapus manual.

### Changed (Diubah)
- Menaikkan versi paket di `Cargo.toml` dari `0.1.2` ke `0.1.3` dan menambahkan entri rilis `0.1.3` di `CHANGELOG.md`.

## Lokasi Commit & File Berubah

- **Branch:** `main`
- **Daftar Commit:**
  - `4702478` — `fix(prefix): run sync_prefix_fonts before wineboot -u and bump to v0.1.3`
- **File yang Berubah:**
  - `[M] CHANGELOG.md`
  - `[M] Cargo.toml`
  - `[M] src/main.rs`

## Catatan Dampak & Regresi (Untuk systematic-debugging)

- **Area / Fitur Terdampak:** Bootstrap & inisialisasi prefix (`ensure_prefix_ready`, `sync_prefix_fonts`, `wineboot -u`), rendering WebView in-game (`KRWebClient.exe` / Chromium / CEF).
- **Verifikasi:**
  - `cargo clippy --all-targets -- -D warnings` — lulus (0 warning, 0 error).
  - `cargo test` — 34/34 lulus.
  - Uji langsung `KRWebClient.exe` pada prefix baru — 0 `virtual_setup_exception` / stack overflow.
