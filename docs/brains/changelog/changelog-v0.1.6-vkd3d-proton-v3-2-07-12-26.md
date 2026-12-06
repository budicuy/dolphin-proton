# Changelog v0.1.6 — Update VKD3D-Proton ke v3.2

- **Versi:** `v0.1.6` (BETA)
- **Tanggal:** 07-12-26
- **Tipe Perubahan:** PATCH
- **Referensi Perencanaan:** Tidak ada (Jalur Cepat / Upstream Pin Bump)

## Ringkasan

Memperbarui pin komponen **VKD3D-Proton** dari `v3.1` ke rilis stabil terbaru **`v3.2`** (`2026-12-04`) dan melakukan bump rilis `dolphin-proton` ke `v0.1.6`, sehingga seluruh game DX12 mendapatkan descriptor heap + robustness default serta control-flow structurizer `dxil-spirv` hasil rewrite terbaru tanpa membatalkan cache `wine-stage` di CI.

## Detail Perubahan (Keep a Changelog)

### Changed (Diubah)
- Memperbarui `VKD3D_PROTON_REF` dari `v3.1` ke **`v3.2`** pada `versions.env`, `README.md`, dan `THIRD_PARTY_NOTICES.md`.
- Memperbarui versi rilis `dolphin-proton` ke **`v0.1.6`** (`versions.env`, `Cargo.toml`, `CHANGELOG.md`).

## Lokasi Commit & File Berubah

- **Branch:** `main`
- **Daftar Commit:**
  - `0d6a6e7` — `chore(release): update VKD3D-Proton ke v3.2 dan bump ke v0.1.6`
- **File yang Berubah:**
  - `[M] CHANGELOG.md`
  - `[M] Cargo.toml`
  - `[M] README.md`
  - `[M] THIRD_PARTY_NOTICES.md`
  - `[M] versions.env`

## Catatan Dampak & Regresi (Untuk systematic-debugging)

- **Area / Fitur Terdampak:** Build DLL DirectX 12 (`scripts/build-vkd3d.sh` → `d3d12.dll` & `d3d12core.dll`) dan tahap `win-dlls-stage` di `.github/workflows/release.yml` (catatan upstream `v3.2`: descriptor heap kini aktif default; fallback tersedia via `VKD3D_CONFIG=no_descriptor_heap`).
- **Verifikasi:** `vkd3d-proton v3.2` `meson_options.txt` diverifikasi kompatibel dengan `scripts/build-vkd3d.sh`; `cargo test` **36/36 passed**; `cargo clippy --all-targets -- -D warnings` **0 warnings**.
