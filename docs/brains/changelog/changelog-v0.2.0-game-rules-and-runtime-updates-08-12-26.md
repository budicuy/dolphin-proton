# Changelog v0.2.0 — Pembaruan Game Rules, Sinkronisasi SteamAppId, Symlink /dev/shm, & Bump Rilis v0.2.0

- **Versi:** `v0.2.0` (BETA)
- **Tanggal:** 08-12-26
- **Tipe Perubahan:** MINOR
- **Referensi Perencanaan:** `docs/brains/design/2026-12-08-game-rules-and-runtime-updates-design.md`, `docs/brains/plan/2026-12-08-game-rules-and-runtime-updates-plan.md`

## Ringkasan

Menambahkan dukungan deklaratif `unset_env` dan `prefix_symlinks` (target `/dev/shm` terisolasi `0o700` per UID & hash prefix) pada `GameRule`, memperbarui 5 built-in game rules (termasuk rule baru `arknights-endfield`, `WINE_DISABLE_VULKAN_OPWR=1` untuk Genshin Impact & ZZZ, `unset_env` `SteamOS`/`SteamDeck` untuk Wuthering Waves, serta mempertahankan `STUB_WINTRUST=1` pada Honkai: Star Rail untuk `jsproxy.dll`), menyinkronkan `SteamAppId` numerik otomatis dari `SteamGameId` efektif, menerapkan `.env_clear().envs(...)` di seluruh spawn subproses Wine/Proton, dan melakukan bump rilis ke `v0.2.0`.

## Detail Perubahan (Keep a Changelog)

### Added (Ditambahkan)
- Ekstensi skema deklaratif `GameRule` di `src/rules.rs`: `unset_env: Vec<String>` dan `prefix_symlinks: Vec<PrefixSymlinkRule>` dengan enum `SymlinkTargetRoot::DevShm`, batas ekspansi (`MAX_PREFIX_SYMLINK_EXPANSION = 256`), sanitasi anti path traversal / anti intermediate symlink-following, serta isolasi direktori `/dev/shm/dolphin-proton-<uid>/<pfx_hash16>/` berizin `0o700`.
- Built-in rule baru `arknights-endfield` yang mencocokkan `endfield.exe` dan `dolphin-endfield-bridge.exe` dengan `HG_IL2CPP_MMAP0..63` → `/dev/shm`.
- Helper `apply_prefix_symlinks` dan `apply_prefix_symlinks_with_root` di `src/rules.rs`, serta `resolve_active_user` di `src/main.rs` untuk menerapkan symlink prefix ke user aktif (`USER`/`LOGNAME`) dan seluruh profil valid di `drive_c/users/` (mengabaikan `Public`).
- Integration tests komprehensif di `tests/rules_and_runtime.rs` dan `tests/runtime_and_cli.rs` (45/45 lulus).

### Changed (Diubah)
- Built-in rule `genshin-impact` dan `zenless-zone-zero` menyetel `WINE_DISABLE_VULKAN_OPWR=1` secara default (menghormati override user).
- Built-in rule `wuthering-waves` mencabut `SteamOS` dan `SteamDeck` melalui `unset_env`.
- Built-in rule `honkai-star-rail` mempertahankan `STUB_WINTRUST=1` bersama `jsproxy=n,b` (dibaca oleh `jsproxy.dll` untuk in-memory patch `wintrust.dll`; tanpa env ini `StarRail.exe` berhenti dengan exit code `231`).
- `build_runtime_env_with_caps` di `src/runtime.rs` menerapkan `unset_env` dengan daftar proteksi (`PROTECTED_UNSET_ENV`: `PATH`, `WINEPREFIX`, `WINEARCH`, `WINEDLLPATH`, `WINEDLLOVERRIDES`), menyinkronkan `SteamAppId` dari `SteamGameId` numerik positif saat `SteamAppId` kosong/`0`, dan memastikan seluruh 6 titik spawn `Command` di `src/main.rs` menggunakan `.env_clear().envs(...)`.
- Pembaruan dokumentasi `README.md`, catatan rilis `CHANGELOG.md`, serta bump metadata rilis `v0.2.0` pada `Cargo.toml` dan `versions.env`.

### Security (Keamanan)
- Direktori `/dev/shm/dolphin-proton-<uid>/<pfx_hash16>/` dibuat berizin `0o700` milik UID aktif, memvalidasi kepemilikan & izin direktori eksisting, menolak separator `\` dan path traversal (`..`/absolut), serta menolak mengikuti symlink perantara di bawah `drive_c/users/`.
- Daftar proteksi `PROTECTED_UNSET_ENV` mencegah custom rule mencabut variabel runtime krusial (`PATH`, `WINEPREFIX`, `WINEARCH`, `WINEDLLPATH`, `WINEDLLOVERRIDES`).

## Lokasi Commit & File Berubah

- **Branch:** `main`
- **Daftar Commit:**
  - `9c11e2d` — `feat(release): v0.2.0 - game rules unset_env, prefix_symlinks /dev/shm, SteamAppId sync, & env_clear`
- **File yang Berubah:**
  - `[M] CHANGELOG.md`
  - `[M] Cargo.toml`
  - `[M] README.md`
  - `[A] docs/brains/design/2026-12-08-game-rules-and-runtime-updates-design.md`
  - `[A] docs/brains/plan/2026-12-08-game-rules-and-runtime-updates-plan.md`
  - `[M] src/main.rs`
  - `[M] src/rules.rs`
  - `[M] src/runtime.rs`
  - `[M] tests/rules_and_runtime.rs`
  - `[M] tests/runtime_and_cli.rs`
  - `[M] versions.env`

## Catatan Dampak & Regresi (Untuk systematic-debugging)

- **Area / Fitur Terdampak:** `src/rules.rs` (5 built-in rules, `unset_env`, `prefix_symlinks`), `src/runtime.rs` (`build_runtime_env_with_caps`, `PROTECTED_UNSET_ENV`, sinkronisasi `SteamAppId`), `src/main.rs` (orkestrasi symlink prefix & `.env_clear()` di 6 titik spawn), `Cargo.toml`, `versions.env`, `CHANGELOG.md`, `README.md`, serta integration tests.
- **Verifikasi:**
  - `cargo test`: **45/45 lulus** (0 gagal); `cargo clippy --all-targets -- -D warnings`: **0 warning**; `doctor`: `5 built-in + 0 custom rules loaded`.
  - Pengujian live ≥ 30 detik + verifikasi screenshot visual pada 4 game nyata:
    - **Honkai: Star Rail** (30s penuh, GPU `946 MiB`): `STUB_WINTRUST=1` aktif, `jsproxy.dll` `Patched wintrust.dll!` (3×), masuk layar *Mulai Game / Asia*.
    - **Zenless Zone Zero** (30s penuh, GPU `886 MiB`): `WINE_DISABLE_VULKAN_OPWR=1`, `SteamAppId=0`, masuk layar TV *Masuk Game / Asia*.
    - **Wuthering Waves** (30s penuh, GPU `1043 MiB`): `SteamOS`/`SteamDeck` terhapus, `SteamAppId=3513350`, VKD3D-Proton 3.2.0 `Detected SteamAppID 3513350`.
    - **Arknights: Endfield** via `dolphin-endfield-bridge.exe` (45s penuh, GPU `703 MiB`): 64 symlink `HG_IL2CPP_MMAP0..63 → /dev/shm/dolphin-proton-1000/<hash>/` izin `0700`, masuk layar *ENDFIELD INDUSTRIES*.
