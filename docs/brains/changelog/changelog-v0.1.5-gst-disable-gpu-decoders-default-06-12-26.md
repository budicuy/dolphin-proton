# Changelog v0.1.5 — Nonaktifkan Default Decoder Video GPU GStreamer Host untuk `winegstreamer`

- **Versi:** `v0.1.5` (BETA)
- **Tanggal:** 06-12-26
- **Tipe Perubahan:** PATCH
- **Referensi Perencanaan:** `Tidak ada (Systematic Debugging — Jalur A)`

## Ringkasan

Memperbaiki crash Media Foundation (`MF_E_UNSUPPORTED_BYTESTREAM_TYPE` / `0xc00d36bb`) pada game berbasis `winegstreamer` (seperti *Resident Evil Requiem* / RE Engine MP4) di mana GStreamer host memilih hardware decoder GPU (`nvh264dec`, `vulkanh264dec`, `vah264dec`, dll.) yang mengeluarkan buffer memori GPU (`memory:CUDAMemory` / `memory:VAMemory` / `memory:VulkanImage`) dan ditolak elemen downstream `winegstreamer` (`not-negotiated (-4)`). Kini `dolphin-proton` otomatis menyetel `GST_PLUGIN_FEATURE_RANK` untuk menonaktifkan decoder GPU lintas vendor agar `decodebin` selalu jatuh ke software decoder FFmpeg (`gst-libav` / `avdec_*`), sambil tetap menghormati override manual user.

## Detail Perubahan (Keep a Changelog)

### Fixed (Diperbaiki)
- Menambahkan konstanta `DEFAULT_GST_PLUGIN_FEATURE_RANK` di `src/runtime.rs` untuk menonaktifkan (`:NONE`) decoder video hardware GPU host (`nvcodec` termasuk `nvh264sldec`/`nvh265sldec`, `vulkan`, `va`, dan `vaapi`) pada `build_runtime_env_with_caps()` bila `GST_PLUGIN_FEATURE_RANK` belum diset atau kosong.
- Mempertahankan override manual user/game bila `GST_PLUGIN_FEATURE_RANK` sudah diisi secara eksplisit.
- Menambahkan unit test regresi `default_gst_plugin_feature_rank_disables_gpu_decoders_and_respects_user_override` di `src/runtime.rs`.

### Added (Ditambahkan)
- Menambahkan pengecekan `gst:isomp4` (`qtdemux`) di `src/doctor.rs` agar diagnosa `proton doctor` ikut memverifikasi ketersediaan demuxer MP4 di host di samping `uridecodebin` dan `libav`.

## Lokasi Commit & File Berubah

- **Branch:** `main`
- **Daftar Commit:**
  - `e5e0521` — fix(runtime): disable host GPU GStreamer video decoders by default for winegstreamer
- **File yang Berubah:**
  - `[M] src/runtime.rs`
  - `[M] src/doctor.rs`

## Catatan Dampak & Regresi (Untuk systematic-debugging)

- **Area / Fitur Terdampak:** Pipeline GStreamer / Media Foundation (`winegstreamer`) pada semua host GPU (NVIDIA, AMD, Intel) yang menggunakan GStreamer host, serta output diagnosa `proton doctor`.
- **Verifikasi:**
  - `cargo test` — 36/36 lulus (RED sebelum fix → GREEN setelah fix).
  - `cargo clippy --all-targets -- -D warnings` — lulus (0 warning).
  - `cargo build --release` + `proton doctor` — lulus (`gst:uridecodebin`, `gst:libav`, `gst:isomp4` semuanya `OK`).
  - Uji live pada *Resident Evil Requiem* (`re9.exe`, 2 menit penuh): 0 error `winegstreamer`, 0 `not-negotiated (-4)`, 0 `c00d36bb`, dan game melewati loading menu menuju kompilasi shader normal.
