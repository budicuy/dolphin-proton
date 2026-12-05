# Changelog v0.1.4 — Otomatis Setel `DXVK_ENABLE_NVAPI=1` Saat NVAPI Aktif

- **Versi:** `v0.1.4` (BETA)
- **Tanggal:** 06-12-26
- **Tipe Perubahan:** PATCH
- **Referensi Perencanaan:** `Tidak ada (Systematic Debugging — Jalur A)`

## Ringkasan

Memperbaiki bug di `dolphin-proton` di mana `DXVK` menyamarkan GPU NVIDIA sebagai AMD Radeon RX 6700 XT (`0x1002:0x73df`) dan menggagalkan inisialisasi `dxvk-nvapi` (`NvAPI_Initialize failed: 0xfffffffa`) meskipun `nvapi64=n` sudah aktif, dengan otomatis menyetel `DXVK_ENABLE_NVAPI=1` ketika `nvapi_enabled == true`.

## Detail Perubahan (Keep a Changelog)

### Fixed (Diperbaiki)
- Menyetel `DXVK_ENABLE_NVAPI=1` secara otomatis di `build_runtime_env_with_caps()` (`src/runtime.rs`) saat `nvapi_enabled == true` menggunakan `.entry(...).or_insert_with(...)` agar override manual user (mis. `DXVK_ENABLE_NVAPI=0`) tetap dihormati.
- Menambahkan unit test regresi `nvapi_enabled_sets_dxvk_enable_nvapi_and_respects_user_override` di `src/runtime.rs`.

## Lokasi Commit & File Berubah

- **Branch:** `main`
- **Daftar Commit:**
  - `cdd3bac` — fix(runtime): auto-set DXVK_ENABLE_NVAPI=1 when NVAPI is enabled
- **File yang Berubah:**
  - `[M] src/runtime.rs`

## Catatan Dampak & Regresi (Untuk systematic-debugging)

- **Area / Fitur Terdampak:** Environment runtime DXVK/DXGI dan inisialisasi `dxvk-nvapi` pada host dengan GPU NVIDIA (tidak mengubah perilaku host AMD/Intel atau user yang menyetel `PROTON_DISABLE_NVAPI=1` / `DXVK_ENABLE_NVAPI=0`).
- **Verifikasi:**
  - `cargo test` — 35/35 lulus (RED sebelum fix → GREEN setelah fix).
  - `cargo clippy --all-targets -- -D warnings` — lulus (0 warning).
  - Uji live pada Neverness to Everness (`GTX 1660 SUPER`, NVIDIA `620.85.02`): DXGI mengenali GPU NVIDIA asli, `NvAPI_Initialize` sukses, dan 0 error `NVRM gpu_vaspace.c`.
