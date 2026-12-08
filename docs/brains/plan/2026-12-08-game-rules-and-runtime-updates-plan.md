# Pembaruan Game Rules & Runtime `dolphin-proton` — Writing Plan

> **Untuk eksekutor:** Jalankan rencana ini menggunakan skill `swarm-executor` (Worker Neon Low, Verifier Neon High, terisolasi di `.worktree/game-rules-and-runtime-updates`). Jangan commit ke branch `main`/`master`.

**Tujuan:** Memperluas `GameRule` secara deklaratif dengan `unset_env` & `prefix_symlinks`, memperbarui built-in rules (HSR, Genshin, ZZZ, WuWa, Endfield), menyinkronkan `SteamAppId` numerik, dan menegakkan `.env_clear().envs(...)` pada seluruh subproses `src/main.rs`.
**Arsitektur:** `src/rules.rs` memegang skema deklaratif (`SymlinkTargetRoot::DevShm`, `PrefixSymlinkRule`), merge multi-rule, serta eksekutor symlink *fail-soft* dengan validasi path/symlink bertahap dan isolasi `/dev/shm` `0o700` per-UID + `pfx_hash16`. `src/runtime.rs` menerapkan `unset_env` dengan denylist proteksi eksplisit dan sinkronisasi `SteamAppId` secara murni tanpa I/O, sementara `src/main.rs` mengorkestrasi `apply_prefix_symlinks` dan menegakkan `.env_clear().envs(...)` di seluruh 6 titik spawn `Command`.
**Tech Stack:** Rust (`edition = "2024"`), `serde` / `serde_json`, `libc`, `tempfile` (dev-dependency), `cargo test`, `cargo clippy --all-targets -- -D warnings`.
**Referensi Desain:** `docs/brains/design/2026-12-08-game-rules-and-runtime-updates-design.md`

---

## Batasan Global
- Seluruh field baru pada `GameRule` (`unset_env`, `prefix_symlinks`) wajib memakai `#[serde(default)]` agar 100% kompatibel mundur dengan custom JSON lama.
- Konstanta wajib: `pub const MAX_PREFIX_SYMLINK_EXPANSION: u16 = 256;` (`src/rules.rs`) dan `const PROTECTED_UNSET_ENV: &[&str] = &["PATH", "WINEPREFIX", "WINEARCH", "WINEDLLPATH", "WINEDLLOVERRIDES"];` (`src/runtime.rs`).
- Whitelist target `prefix_symlinks` dikunci ketat pada enum `SymlinkTargetRoot::DevShm` (`#[serde(rename_all = "snake_case")]` → `"dev_shm"`), tanpa menambah crate eksternal baru di `Cargo.toml`.
- Validasi `user_dir_rel`: wajib relatif, minimal 1 `Component::Normal(_)`, tanpa `..`, `RootDir`, `Prefix`, `'\\'`, atau `'\0'`. Validasi `name_prefix`: non-empty, bukan `"."`/`".."`, tanpa `'/'`, `'\\'`, `'\0'`, semua karakter `is_ascii_graphic()`.
- Validasi anti *symlink-following*: setiap segmen `drive_c → users → <user> → user_dir_rel` yang sudah ada wajib `!is_symlink() && is_dir()`. Jangan pernah menghapus direktori nyata di `link_path`.
- Isolasi `/dev/shm`: cek `fs::metadata(dev_shm_root).map(|m| m.is_dir())` (mendukung `/dev/shm -> /run/shm`), buat `<dev_shm_root>/dolphin-proton-<euid>/<pfx_hash16>` dengan `DirBuilderExt::mode(0o700)` + `set_permissions(0o700)` dan verifikasi `!is_symlink() && is_dir() && uid() == geteuid()`. Hash `pfx_hash16` menggunakan FNV-1a 64-bit hex dari `normalize_path_for_hash(wineprefix)` (*nearest existing canonical ancestor* + sisa komponen normal).
- Seluruh operasi `apply_prefix_symlinks*` wajib *fail-soft* (mengembalikan `usize`, tidak pernah panic atau menggagalkan launch).
- Built-in rules berjumlah tepat **5** (`wuthering-waves`, `honkai-star-rail`, `genshin-impact`, `zenless-zone-zero`, `arknights-endfield`); dilarang menambah rule spekulatif untuk PGR, NTE, atau HI3.
- `active_user` di `src/main.rs` wajib diambil dari `host_env.get("USER")` fallback `host_env.get("LOGNAME")` (`.trim()`, non-empty), dan selalu disertakan dalam daftar target user bila valid (bukan nama sistem `public`/`all users`/`default`/`default user`).
- Dilarang menyentuh `scripts/build-*.sh`, `versions.env`, `patches/wine/`, `Cargo.toml`, atau repo lain.

---

## Fokus Verifikasi
1. **Proteksi `unset_env` terhadap `PATH` & `WINEDLLOVERRIDES`:** Custom rule dengan `unset_env: ["PATH", "WINEDLLOVERRIDES", "WINEPREFIX", "WINEARCH", "WINEDLLPATH"]` tidak menghapus `/usr/bin:...` pada `PATH` host maupun override DLL eksplisit user pada `WINEDLLOVERRIDES`.
2. **Efektivitas `.env_clear().envs(...)` di proses anak OS:** Peluncuran CLI nyata (`dolphin-proton run` pada WuWa dengan `SteamOS=1`, `SteamDeck=1`, dan `LD_LIBRARY_PATH=/path/steam-runtime/lib` di env proses induk) membuktikan variabel tersebut benar-benar tidak muncul di proses anak `wine`.
3. **Anti *symlink-following* & keamanan `/dev/shm` pada `apply_prefix_symlinks_with_root`:** Komponen intermediate berupa symlink keluar prefix (mis. `Documents -> /tmp/outside`) ditolak tanpa menyentuh file luar; input `../`, `'\\'`, path absolut, `count > 256`, dan direktori target di `/dev/shm` berupa symlink ditolak fail-soft; `dev_shm_root` berupa symlink direktori valid (`/dev/shm -> /run/shm`) tetap bekerja.
4. **Idempotensi hash `pfx_hash16` & prefix migrasi:** Pemanggilan ke-1 (saat `wineprefix` belum ada di bawah jalur symlink) dan pemanggilan ke-2 (setelah ada di disk) menghasilkan `pfx_hash16` identik (`0` perubahan pada run ke-2); prefix migrasi yang hanya punya `drive_c/users/steamuser` tetap membuatkan symlink untuk `active_user` (`budicuy`) sekaligus `steamuser` sambil mengabaikan `Public`.
5. **Sinkronisasi `SteamAppId` bebas *split-brain*:** `SteamGameId` dari rule (`3513350`), dari override user (`999999`), maupun berspasi tepi (`" 3513350 "`) disinkronkan ke `SteamAppId` saat `SteamAppId` kosong/`"0"`; `SteamAppId` non-nol eksplisit user tidak ditimpa; `SteamGameId` non-numerik (`"umu-3513350"`) tidak disalin.

---

## Peta Gelombang (Wave)
- **Wave 1 (Fondasi):** Task 1 (`src/rules.rs`)
- **Wave 2 (Paralel, setelah Wave 1 selesai):** Task 2 (`src/runtime.rs`), Task 3 (`src/main.rs`), Task 4 (`README.md`)
- **Wave 3 (Paralel, setelah Wave 2 selesai):** Task 5 (`tests/rules_and_runtime.rs`), Task 6 (`tests/runtime_and_cli.rs`)

---

### Task 1: Skema Deklaratif `unset_env` & `prefix_symlinks`, 5 Built-in Rules, & Eksekutor Symlink Aman (Wave 1)

**Files (Kepemilikan Eksklusif):**
- Modify: `src/rules.rs`

**Kontrak Interface:**
- Mengonsumsi: `std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink}`, `libc::geteuid` (sudah tersedia di `Cargo.toml`).
- Menghasilkan (di `pub` API `dolphin_proton::rules`):
  - `pub const MAX_PREFIX_SYMLINK_EXPANSION: u16 = 256;`
  - `#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Hash)] #[serde(rename_all = "snake_case")] pub enum SymlinkTargetRoot { DevShm }`
  - `#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Hash)] pub struct PrefixSymlinkRule { pub user_dir_rel: PathBuf, pub name_prefix: String, #[serde(default)] pub count: Option<u16>, pub target_root: SymlinkTargetRoot }`
  - Field baru pada `GameRule`: `#[serde(default)] pub unset_env: Vec<String>` dan `#[serde(default)] pub prefix_symlinks: Vec<PrefixSymlinkRule>`
  - Field baru pada `RuleEvaluation`: `pub unset_env: Vec<String>` dan `pub prefix_symlinks: Vec<PrefixSymlinkRule>`
  - `pub fn apply_prefix_symlinks(wineprefix: &Path, rules: &[PrefixSymlinkRule], active_user: Option<&str>) -> usize`
  - `pub fn apply_prefix_symlinks_with_root(wineprefix: &Path, rules: &[PrefixSymlinkRule], active_user: Option<&str>, dev_shm_root: &Path) -> usize`

**Langkah Implementasi (TDD):**
- [ ] **Langkah 1 (RED):** Tambahkan `#[cfg(test)] mod tests` di `src/rules.rs` berisi unit test:
  - `builtin_rules_have_five_entries_with_updated_opwr_unset_and_endfield`: verifikasi `builtin_rules().len() == 5`, HSR memiliki `STUB_WINTRUST=1` (untuk `jsproxy.dll`), Genshin & ZZZ memiliki `WINE_DISABLE_VULKAN_OPWR=1`, WuWa memiliki `unset_env == ["SteamOS", "SteamDeck"]`, Endfield cocok dengan `Endfield.exe` dan `dolphin-endfield-bridge.exe` (`use_steam_shim == Some(false)`, 1 `PrefixSymlinkRule` `AppData/LocalLow` / `HG_IL2CPP_MMAP` / `Some(64)` / `DevShm`).
  - `evaluate_rules_merges_unset_env_and_env_with_later_rule_precedence`: verifikasi dalam 1 rule `env` menang atas `unset_env`, antar rule later-wins (`custom` `env: {"SteamOS": "1"}` menghapus `"SteamOS"` dari `eval.unset_env`, dan `custom` `unset_env: ["WINE_DISABLE_VULKAN_OPWR"]` menghapusnya dari `eval.env`), serta dedup `prefix_symlinks`.
  - `apply_prefix_symlinks_creates_isolated_0700_links_handles_migration_and_blocks_escapes`: verifikasi via `apply_prefix_symlinks_with_root` di `tempfile::tempdir()`:
    - 64 symlink dibuat di `steamuser` + `active_user` (`budicuy`) walau dir `budicuy` belum ada; `Public` diabaikan.
    - Target di `<tmp_shm>/dolphin-proton-<euid>/<pfx_hash16>/HG_IL2CPP_MMAP{0..63}` berizin `0o700`.
    - Idempoten antar run ke-1 (sebelum prefix ada di bawah dir symlink) dan run ke-2 (sesudah prefix ada): `pfx_hash16` sama persis dan run ke-2 mengembalikan `0`.
    - File lama/dangling symlink diganti; direktori nyata di `link_path` tidak dihapus.
    - Symlink intermediate keluar prefix (`Documents -> outside_dir`) ditolak tanpa menyentuh file luar.
    - Input invalid (`../`, `'\\'`, absolut, `name_prefix` dengan `/`, `count: Some(257)`, `count: Some(0)`) ditolak (`0`).
    - `dev_shm_root` hilang / dangling symlink → `0` fail-soft; `dev_shm_root` symlink ke dir valid (`/dev/shm -> /run/shm`) → berhasil.
- [ ] **Langkah 2 (Verifikasi RED):** Jalankan `cargo test --lib rules::tests` → Expected: FAIL (kompilasi gagal karena tipe/fungsi/field baru belum ada).
- [ ] **Langkah 3 (GREEN):** Implementasikan pada `src/rules.rs`:
  - Definisikan `MAX_PREFIX_SYMLINK_EXPANSION`, `SymlinkTargetRoot`, `PrefixSymlinkRule`, perluas `GameRule` & `RuleEvaluation`.
  - Perbarui `builtin_rules()` menjadi 5 entri sesuai tabel Desain Plan Bagian 4.3.
  - Perbarui `evaluate_rules()` agar melakukan merge `unset_env` dulu lalu `env` per rule (menghapus konflik bolak-balik) serta dedup `prefix_symlinks` dengan `HashSet`.
  - Implementasikan helper validasi (`is_safe_user_dir_rel`, `is_safe_single_name`, `is_reserved_windows_user`), `normalize_path_for_hash` + FNV-1a 64-bit hex (`fnv1a_64_hex`), `prepare_shm_scope_dir` (`DirBuilderExt::mode(0o700)`, cek `!is_symlink() && is_dir() && uid() == geteuid()`, `set_permissions(0o700)`), `ensure_safe_dir_chain` (jalan bertahap `drive_c → users → <user> → user_dir_rel` menolak symlink di tiap segmen), `resolve_prefix_user_dirs`, `apply_prefix_symlinks_with_root`, dan `apply_prefix_symlinks`.
- [ ] **Langkah 4 (Verifikasi GREEN):** Jalankan `cargo test --lib rules::tests` dan `cargo clippy --lib -- -D warnings` → Expected: seluruh unit test `rules::tests` PASS dan 0 clippy warnings.

**Kriteria Selesai:**
- `cargo test --lib rules::tests` lulus 100% tanpa warning clippy.
- Seluruh 5 built-in rules, kontrak `unset_env` / `prefix_symlinks`, validasi keamanan, isolasi `0o700`, dan stabilitas `pfx_hash16` terverifikasi.

---

### Task 2: Penerapan `unset_env` Berproteksi & Sinkronisasi `SteamAppId` Numerik (Wave 2)

**Files (Kepemilikan Eksklusif):**
- Modify: `src/runtime.rs`

**Kontrak Interface:**
- Mengonsumsi: `RuleEvaluation.unset_env` dan `RuleEvaluation.steam_game_id` dari Task 1 (`src/rules.rs`).
- Menghasilkan: perilaku terbarui pada `build_runtime_env_with_caps` (dan wrapper `build_runtime_env_with_sync`), tanpa mengubah signature fungsi publik eksisting.

**Langkah Implementasi (TDD):**
- [ ] **Langkah 1 (RED):** Tambahkan unit test di `#[cfg(test)] mod tests` pada `src/runtime.rs`:
  - `unset_env_strips_host_vars_protects_runner_invariants_and_preserves_host_path_and_dll_overrides`:
    - `host_env` berisi `SteamOS=1`, `SteamDeck=1`, `PATH=/usr/bin:/bin`, `WINEDLLOVERRIDES=custom=n`.
    - `rule_eval.unset_env` berisi `["SteamOS", "SteamDeck", "PATH", "WINEPREFIX", "WINEARCH", "WINEDLLPATH", "WINEDLLOVERRIDES"]`.
    - Asertasi: `SteamOS` & `SteamDeck` hilang (`None`); `PATH` masih mengandung `"/usr/bin:/bin"` (selain prefix `<runner>/files/bin:`); `WINEDLLOVERRIDES` masih mengandung `"custom=n"`; `WINEPREFIX`, `WINEARCH`, `WINEDLLPATH` tetap utuh.
  - `steam_app_id_syncs_from_effective_numeric_steam_game_id_without_split_brain`:
    - Kasus 1: `host_env` `SteamAppId="0"`, rule `steam_game_id: Some("3513350")` → `SteamGameId="3513350"` & `SteamAppId="3513350"`.
    - Kasus 2: `host_env` `SteamGameId="999999"`, `SteamAppId=""`, rule `3513350` → keduanya `"999999"`.
    - Kasus 3: `host_env` `SteamAppId="777777"`, rule `3513350` → `SteamAppId` tetap `"777777"`.
    - Kasus 4: `host_env` `SteamGameId=" 3513350 "` (spasi tepi), `SteamAppId` hilang → `SteamAppId="3513350"`.
    - Kasus 5: `host_env` `SteamGameId="umu-3513350"` atau `"0"` → `SteamAppId` tetap `None`.
    - Kasus 6: tanpa rule matched, `host_env` `SteamGameId="1245620"`, `SteamAppId="0"` → `SteamAppId="1245620"`.
- [ ] **Langkah 2 (Verifikasi RED):** Jalankan `cargo test --lib runtime::tests` → Expected: FAIL karena `unset_env` dan sinkronisasi `SteamAppId` belum diimplementasikan.
- [ ] **Langkah 3 (GREEN):** Implementasikan di `src/runtime.rs`:
  - Definisikan `const PROTECTED_UNSET_ENV: &[&str] = &["PATH", "WINEPREFIX", "WINEARCH", "WINEDLLPATH", "WINEDLLOVERRIDES"];` dan helper `fn is_positive_numeric_app_id(raw: &str) -> bool`.
  - Di `build_runtime_env_with_caps`, tepat setelah sanitasi `LD_LIBRARY_PATH` dan sebelum loop `rule_eval.env`: hapus tiap key non-kosong di `rule_eval.unset_env` (setelah `.trim()`) yang tidak termasuk `PROTECTED_UNSET_ENV`.
  - Tepat setelah pengisian `SteamGameId`: baca `env.get("SteamGameId").map(|s| s.trim().to_string())`; jika lolos `is_positive_numeric_app_id` dan `SteamAppId` `None | Some("") | Some("0")` (setelah `.trim()`), set `env.insert("SteamAppId".to_string(), effective_id)`.
- [ ] **Langkah 4 (Verifikasi GREEN):** Jalankan `cargo test --lib runtime::tests` dan `cargo clippy --lib -- -D warnings` → Expected: seluruh unit test `runtime::tests` PASS dan 0 clippy warnings.

**Kriteria Selesai:**
- `cargo test --lib runtime::tests` lulus 100% dan 0 clippy warnings.
- Seluruh 6 skenario `SteamAppId` dan proteksi `PROTECTED_UNSET_ENV` lulus.

---

### Task 3: Orkestrasi `apply_prefix_symlinks` & Penegakan `.env_clear()` pada Seluruh Spawn Subproses (Wave 2)

**Files (Kepemilikan Eksklusif):**
- Modify: `src/main.rs`

**Kontrak Interface:**
- Mengonsumsi: `dolphin_proton::rules::apply_prefix_symlinks` dan `RuleEvaluation.prefix_symlinks` dari Task 1 (`src/rules.rs`).
- Menghasilkan: helper `resolve_active_user(host_env: &BTreeMap<String, String>) -> Option<&str>`, pemanggilan `apply_prefix_symlinks` pada `run_launch`, serta `.env_clear().envs(...)` pada seluruh 6 titik spawn `Command` di `src/main.rs` (`spawn_and_wait_with_signal_cleanup` `wineserver -k` & `-w`, `ensure_prefix_ready` `wineboot -u` & `wineserver -w`, `run_in_prefix` `wine`, dan `run_launch` `wine`).

**Langkah Implementasi (TDD):**
- [ ] **Langkah 1 (RED):** Tambahkan unit test di `#[cfg(test)] mod tests` pada `src/main.rs`:
  - `resolve_active_user_prefers_user_then_logname_and_trims`: verifikasi urutan `USER` → `LOGNAME`, trimming spasi, dan return `None` bila kosong/whitespace.
- [ ] **Langkah 2 (Verifikasi RED):** Jalankan `cargo test --bin dolphin-proton` → Expected: FAIL karena `resolve_active_user` belum ada.
- [ ] **Langkah 3 (GREEN):** Implementasikan di `src/main.rs`:
  - Import `apply_prefix_symlinks` dari `dolphin_proton::rules`.
  - Tambah `fn resolve_active_user(host_env: &BTreeMap<String, String>) -> Option<&str>` yang memeriksa `"USER"` lalu `"LOGNAME"` (`.trim()`, filter non-empty).
  - Di `run_launch`, setelah `apply_ensure_files(...)`, panggil:
    `let _ = apply_prefix_symlinks(&layout.wineprefix, &rule_eval.prefix_symlinks, resolve_active_user(&host_env));`
  - Pada seluruh 6 pemanggilan `Command::new(...)` yang memakai `.envs(...)` di `src/main.rs`, tambahkan `.env_clear()` tepat sebelum `.envs(...)`.
- [ ] **Langkah 4 (Verifikasi GREEN):** Jalankan `cargo test --bin dolphin-proton` dan `cargo clippy --bin dolphin-proton -- -D warnings` → Expected: PASS dan 0 clippy warnings.

**Kriteria Selesai:**
- `cargo test --bin dolphin-proton` lulus 100% dan 0 clippy warnings.
- Seluruh 6 titik `Command` di `src/main.rs` memakai `.env_clear().envs(...)` tanpa tersisa `.envs(...)` polos.

---

### Task 4: Pembaruan Dokumentasi `README.md` (Wave 2)

**Files (Kepemilikan Eksklusif):**
- Modify: `README.md`

**Kontrak Interface:**
- Mengonsumsi: skema JSON `unset_env` & `prefix_symlinks` dan perilaku `WINE_DISABLE_VULKAN_OPWR=1` dari Desain Plan Bagian 4.2–4.3.
- Menghasilkan: dokumentasi `README.md` yang akurat mencerminkan perilaku terbaru.

**Langkah Implementasi (Verifikasi Objektif):**
- [ ] **Langkah 1 (RED / Cek Awal):** Periksa baris `WINE_DISABLE_VULKAN_OPWR=1` dan blok contoh JSON di `README.md` (saat ini masih menyebut `unset by default` saja dan belum mencantumkan `unset_env` maupun `prefix_symlinks`).
- [ ] **Langkah 2 (GREEN):** Perbarui `README.md`:
  - Perbarui deskripsi `WINE_DISABLE_VULKAN_OPWR=1` agar menjelaskan bahwa default runner tetap unset, namun built-in rules mengaktifkannya untuk Genshin Impact & Zenless Zone Zero (dan tetap dapat di-override dengan `WINE_DISABLE_VULKAN_OPWR=0`).
  - Tambahkan field contoh `"unset_env"` dan `"prefix_symlinks"` (dengan `"target_root": "dev_shm"`) pada contoh JSON Custom Game Rules di `README.md`.
- [ ] **Langkah 3 (Verifikasi GREEN):** Validasi blok JSON contoh di `README.md` valid JSON (`python3 -c 'import json; ...'`) dan periksa `git diff README.md` ringkas & rapi.

**Kriteria Selesai:**
- `README.md` sinkron dengan skema `GameRule` baru dan perilaku `WINE_DISABLE_VULKAN_OPWR=1`.

---

### Task 5: Pembaruan & Ekspansi Integration Tests Rules + Runtime + End-to-End WuWa/Endfield (Wave 3)

**Files (Kepemilikan Eksklusif):**
- Modify: `tests/rules_and_runtime.rs`

**Kontrak Interface:**
- Mengonsumsi: seluruh perubahan publik dari Wave 1 (`src/rules.rs`) dan Wave 2 (`src/runtime.rs`, `src/main.rs`).
- Menghasilkan: integration test komprehensif di `tests/rules_and_runtime.rs` yang membuktikan seluruh kebutuhan Brainstorming & Fokus Verifikasi.

**Langkah Implementasi (TDD):**
- [ ] **Langkah 1 (RED):** Periksa kegagalan tes eksisting di `tests/rules_and_runtime.rs` akibat perubahan kontrak (`builtin_count == 4`) dengan menjalankan `cargo test --test rules_and_runtime` → Expected: FAIL pada assertion lama tersebut.
- [ ] **Langkah 2 (GREEN):** Perbarui dan tambah tes di `tests/rules_and_runtime.rs`:
  - Perbarui `builtin_rules_match_wuwa_and_hoyoverse_with_conditional_steam_shim`:
    - HSR: `assert_eq!(hsr.env.get("STUB_WINTRUST").map(String::as_str), Some("1"))` (dengan override user `0`), `jsproxy=n,b` & `use_steam_shim == Some(true)` tetap dicek.
    - ZZZ: cek `WINE_DISABLE_VULKAN_OPWR=1` & override user `0`.
    - Endfield: cek `Endfield.exe` dan `dolphin-endfield-bridge.exe` cocok rule `arknights-endfield`, `use_steam_shim == Some(false)`, `prefix_symlinks.len() == 1`.
  - Perbarui `custom_rules_support_multi_match_merge_same_id_replace_and_corrupt_json_fail_soft`: `assert_eq!(loaded.builtin_count, 5)` dan tambah verifikasi custom JSON lama tanpa `unset_env`/`prefix_symlinks` tetap valid serta custom JSON dengan `target_root` tidak valid gagal *fail-soft* dengan warning.
  - Perbarui `genshin_impact_rule_enables_wine_timeout_fix_with_user_override`: cek juga `WINE_DISABLE_VULKAN_OPWR=1` dan override user `0`.
  - Perbarui `runtime_env_respects_user_over_rule_over_defaults_for_dxvk_config_and_opwr`: cek sinkronisasi `SteamAppId` ikut cocok (`3513350` lalu `999999`).
  - Tambah tes `wuwa_unset_env_strips_steamos_and_steamdeck_in_runtime_and_cli_child_process`:
    - Unit-level: `host_env` punya `SteamOS=1`, `SteamDeck=1`, `SteamAppId=0` → `rt.env` menghilangkan `SteamOS`/`SteamDeck` dan mengisi `SteamAppId=3513350`; `DOLPHIN_PROTON_NO_RULES=1` mempertahankan `SteamOS`/`SteamDeck`; custom rule `env: {"SteamOS": "1"}` menimpa `unset_env` built-in.
    - CLI-level: jalankan `CARGO_BIN_EXE_dolphin-proton run <wuwa_exe>` dengan env induk `SteamOS=1`, `SteamDeck=1`, `SteamAppId=0`, stub `wine` mencatat nilai env aktual ke log → buktikan di proses anak `SteamOS` & `SteamDeck` kosong/tidak ada dan `SteamAppId=3513350`.
  - Tambah tes `apply_prefix_symlinks_endfield_security_migration_and_idempotency`:
    - Verifikasi Endfield `HG_IL2CPP_MMAP0..63` pada prefix migrasi (`steamuser` ada, `budicuy` belum ada, `Public` diabaikan), izin `0o700`, idempotensi lintas prefix-path symlink, penggantian file/dangling symlink, penolakan direktori nyata, anti symlink-escape (`Documents -> outside`), penolakan `../`/`'\\'`/`count > 256`, dan perilaku fail-soft `/dev/shm` tidak ada vs symlink direktori valid.
- [ ] **Langkah 3 (Verifikasi GREEN):** Jalankan `cargo test --test rules_and_runtime` → Expected: seluruh tes di `tests/rules_and_runtime.rs` PASS (0 gagal).

**Kriteria Selesai:**
- `cargo test --test rules_and_runtime` lulus 100% dan menutup Fokus Verifikasi #1, #2, #3, #4, #5.

---

### Task 6: Integration Test CLI `.env_clear()` & Sanitasi `LD_LIBRARY_PATH` (Wave 3)

**Files (Kepemilikan Eksklusif):**
- Modify: `tests/runtime_and_cli.rs`

**Kontrak Interface:**
- Mengonsumsi: perilaku `.env_clear().envs(...)` di `src/main.rs` (Task 3) dan sanitasi `LD_LIBRARY_PATH` di `src/runtime.rs`.
- Menghasilkan: integration test CLI yang memverifikasi env yang dihapus dari `RuntimeEnv` tidak pernah bocor dari proses induk ke proses anak `wine` / `wineboot`.

**Langkah Implementasi (TDD):**
- [ ] **Langkah 1 (RED / Uji Target):** Tambahkan tes `cli_env_clear_prevents_sanitized_steam_runtime_ld_library_path_leak` di `tests/runtime_and_cli.rs`:
  - Buat stub runner (`wine` mencetak `LD_LIBRARY_PATH=${LD_LIBRARY_PATH:-<UNSET>}` dan `CUSTOM_HOST_MARKER=${CUSTOM_HOST_MARKER:-<UNSET>}`).
  - Jalankan `CARGO_BIN_EXE_dolphin-proton run /tmp/fake.exe` dengan env induk `LD_LIBRARY_PATH=/home/test/.local/share/Steam/ubuntu12_32/steam-runtime/lib/x86_64-linux-gnu` (tanpa `SYSTEM_LD_LIBRARY_PATH`) dan `CUSTOM_HOST_MARKER=keep-me`.
  - Asertasi: di log proses anak `wine`, `LD_LIBRARY_PATH=<UNSET>` (tidak bocor dari proses induk!) sementara `CUSTOM_HOST_MARKER=keep-me` tetap terjaga.
- [ ] **Langkah 2 (Verifikasi GREEN):** Jalankan `cargo test --test runtime_and_cli` → Expected: PASS (0 gagal).
- [ ] **Langkah 3 (Verifikasi Suite Penuh):** Jalankan `cargo test` dan `cargo clippy --all-targets -- -D warnings` → Expected: seluruh suite tes lulus 100% dan 0 clippy warnings.

**Kriteria Selesai:**
- `cargo test --test runtime_and_cli` lulus 100%, membuktikan `.env_clear()` bekerja end-to-end tanpa merusak env host normal.
- Seluruh `cargo test` dan `cargo clippy --all-targets -- -D warnings` lulus bersih.
