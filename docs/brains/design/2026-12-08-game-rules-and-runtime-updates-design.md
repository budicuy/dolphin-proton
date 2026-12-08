# Desain Plan — Pembaruan Game Rules & Runtime `dolphin-proton`

- **Tanggal:** 2026-12-08
- **Topik:** `game-rules-and-runtime-updates`
- **Repositori:** `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`
- **Status:** Revisi Pasca Code Review 1× (Menunggu Persetujuan User)

---

## 1. Ringkasan Kebutuhan & Keputusan Brainstorming *(Pembuka Wajib)*

### Intent & Why
Memperbarui sistem aturan game (*game rules*) dan konfigurasi runtime di `dolphin-proton` berdasarkan audit langsung terhadap biner dan kode sumber upstream (`wine-cachyos`, `vkd3d-proton`, `dxvk`, `dxvk-nvapi`, `umu-protonfixes`) serta biner game/patcher lokal (`jsproxy.dll` HSR). Perubahan ini memasukkan perbaikan kompatibilitas yang terverifikasi secara nyata, mempertahankan `STUB_WINTRUST=1` pada `honkai-star-rail` (dibutuhkan oleh `jsproxy.dll` untuk in-memory patch `wintrust.dll`), menambah dukungan deklaratif `unset_env` dan `prefix_symlinks` pada `GameRule`, memperbaiki pewarisan env subproses di `src/main.rs` agar penghapusan env efektif di runtime, serta menyinkronkan `SteamAppId` dari `SteamGameId` efektif.

### Goals, Non-Goals, & Anti-Goals
- **Goals:**
  1. Memperluas `GameRule` (built-in dan custom JSON) dengan `unset_env: Vec<String>` dan `prefix_symlinks: Vec<PrefixSymlinkRule>` bervalidasi ketat dan *fail-soft*.
  2. Memastikan seluruh spawn subproses di `src/main.rs` memakai `.env_clear().envs(...)` agar penghapusan env (`unset_env` dan sanitasi `LD_LIBRARY_PATH`) benar-benar berlaku pada proses anak OS.
  3. Memperbarui built-in rules di `src/rules.rs` (4 → 5 rules):
     - `honkai-star-rail`: pertahankan `STUB_WINTRUST=1` (dibaca oleh `jsproxy.dll` yang dimuat via `jsproxy=n,b` untuk in-memory patch `wintrust.dll`; tanpa ini `StarRail.exe` gagal dengan exit code `231`).
     - `genshin-impact` & `zenless-zone-zero`: tambah `WINE_DISABLE_VULKAN_OPWR=1`.
     - `wuthering-waves`: tambah `unset_env: ["SteamOS", "SteamDeck"]`.
     - `arknights-endfield`: rule baru mencocokkan `endfield.exe` & `dolphin-endfield-bridge.exe` (`use_steam_shim: Some(false)`), dengan `prefix_symlinks` untuk `AppData/LocalLow/HG_IL2CPP_MMAP0..63` → target di bawah `/dev/shm`.
  4. Menyinkronkan `SteamAppId` dari nilai efektif `SteamGameId` akhir (jika numerik `> 0`) ketika `SteamAppId` belum disetel, kosong, atau `"0"`.
  5. Memperbarui dan menambah unit & integration test di `tests/`.
- **Non-Goals:**
  - Tidak menambah rule spekulatif untuk PGR (`PGR.exe`), NTE (`NTEGlobalGame.exe` / `HT-Win64-Shipping.exe`), atau Honkai Impact 3rd (`BH3.exe`).
  - Tidak mengubah `scripts/build-*.sh`, `versions.env`, `patches/wine/`, atau `dolphin-launcher`.
- **Anti-Goals:**
  - Dilarang mengizinkan arbitrary symlink target di luar whitelist ketat (`/dev/shm`) atau *path traversal* dari custom JSON rules.
  - Dilarang menggagalkan peluncuran game (*hard-fail*) saat `/dev/shm` tidak tersedia/writable atau symlink gagal dibuat.
  - Dilarang memecah kompatibilitas mundur custom JSON rules lama (semua field baru wajib `#[serde(default)]`).
  - Dilarang menimpa `SteamAppId` non-nol eksplisit dari user/launcher, dan dilarang membiarkan `unset_env` menghapus invariant wajib runner (`WINEPREFIX`, `WINEARCH`, `WINEDLLPATH`, `PATH`, dll.).

### Pendekatan Terpilih & Trade-off
- **Terpilih: Pendekatan A (Skema Rule Deklaratif & General)** — dipilih user atas Pendekatan B (flag khusus Endfield) dan Pendekatan C (env-only tanpa symlink Endfield).
- **Trade-off yang diterima:** Menambah desain struct deserialisasi JSON + helper validasi keamanan path & `/dev/shm`, sebagai imbalan atas konsistensi arsitektur dengan `ensure_files`, keamanan ketat, dan ekstensibilitas untuk custom rule JSON tanpa modifikasi Rust.

### Keputusan User vs Usulan Agen (Hasil Review Builder)
- **Keputusan & Koreksi Audit:** Pendekatan A; pertahankan `STUB_WINTRUST=1` HSR (terverifikasi dibaca `jsproxy.dll`); tambah `WINE_DISABLE_VULKAN_OPWR=1` Genshin & ZZZ; `unset_env` `SteamOS`/`SteamDeck` WuWa; tambah rule Endfield `HG_IL2CPP_MMAP0..63 → /dev/shm`; sinkronisasi `SteamAppId`.
- **Usulan Agen (disetujui):**
  1. `SteamAppId` disinkronkan dari nilai efektif `SteamGameId` akhir hanya jika murni digit ASCII positif (`> 0`), memakai key `SteamAppId` (mencocokkan `winewayland.so`, Steam Linux, dan Wine case-insensitive `SteamAppID` di `vkd3d-proton`).
  2. `unset_env` dieksekusi sebelum runner defaults; seluruh subproses `Command` di `src/main.rs` memakai `.env_clear().envs(...)`.
  3. Whitelist target `prefix_symlinks` dikunci ketat pada enum `SymlinkTargetRoot::DevShm` (`/dev/shm`) dengan isolasi direktori `0o700` per-UID & hash prefix.
  4. Rule Endfield mencocokkan `endfield.exe` dan `dolphin-endfield-bridge.exe` (`use_steam_shim: Some(false)`), tanpa rule untuk PGR/NTE/HI3.

---

## 2. Ringkasan Arsitektur & Alur Data

```mermaid
flowchart TD
    A["CLI launch (src/main.rs)"] --> B["load_rules(host_env)<br/>5 built-in + custom JSON"]
    B --> C["evaluate_rules(rules, exe, host_env)<br/>merge env, unset_env, ensure_files, prefix_symlinks"]
    C --> D["build_runtime_env_with_caps(...)<br/>1. clone host_env & sanitize LD_LIBRARY_PATH<br/>2. apply rule_eval.unset_env<br/>3. apply rule_eval.env (User > Rule)<br/>4. fill SteamGameId & sync numeric SteamAppId<br/>5. apply runner defaults (PATH, WINEPREFIX, sync, caches)"]
    D --> E["ensure_prefix_ready(...)<br/>Command.env_clear().envs(&rt.env) untuk wineboot/wineserver"]
    E --> F["apply_ensure_files(exe_dir, &rule_eval.ensure_files)"]
    F --> G["apply_prefix_symlinks(wineprefix, &rule_eval.prefix_symlinks, active_user)<br/>validasi path -> scope /dev/shm/dolphin-proton-<uid>/<pfx_hash> (0700)<br/>-> buat symlink fail-soft di drive_c/users/<user>/<user_dir_rel>"]
    G --> H["spawn_and_wait_with_signal_cleanup(...)<br/>Command.env_clear().envs(launch_env)"]
```

### Pemisahan Tanggung Jawab Modul
- **`src/rules.rs`:** Definisi skema `GameRule`, `SymlinkTargetRoot`, `PrefixSymlinkRule`, `RuleEvaluation`, evaluasi & merge multi-rule, validasi keamanan path, dan eksekutor filesystem `apply_ensure_files` + `apply_prefix_symlinks` (serta helper deterministik `apply_prefix_symlinks_with_root` untuk pengujian).
- **`src/runtime.rs`:** Resolusi environment murni (tanpa efek samping filesystem): sanitasi `LD_LIBRARY_PATH`, penerapan `rule_eval.unset_env`, penerapan `rule_eval.env`, pengisian `SteamGameId`, sinkronisasi `SteamAppId` numerik, dan penerapan runner defaults.
- **`src/main.rs`:** Orkestrasi peluncuran — memanggil `apply_prefix_symlinks` setelah `ensure_prefix_ready` pada jalur `run_launch`, serta menegakkan `.env_clear().envs(...)` pada seluruh `Command` yang menjalankan `wine`/`wineboot`/`wineserver`.
- **`src/doctor.rs`:** Tidak perlu diubah (sudah memakai `loaded_rules.builtin_count` secara dinamis).

---

## 3. Peta File (Create / Modify / Test)

| Aksi | Jalur File | Tanggung Jawab Tunggal |
|---|---|---|
| **Modify** | `src/rules.rs` | Tambah `SymlinkTargetRoot`, `PrefixSymlinkRule`, `MAX_PREFIX_SYMLINK_EXPANSION`; tambah `unset_env` & `prefix_symlinks` pada `GameRule` & `RuleEvaluation`; perbarui 4 built-in rule + tambah `arknights-endfield`; implementasi merge `unset_env`/`env` & `prefix_symlinks`; implementasi `apply_prefix_symlinks` + `apply_prefix_symlinks_with_root`. |
| **Modify** | `src/runtime.rs` | Terapkan `rule_eval.unset_env` sebelum `rule_eval.env` & runner defaults; tambah helper `is_positive_numeric_app_id` dan sinkronisasi `SteamAppId` dari `SteamGameId` efektif saat `SteamAppId` kosong/`"0"`; tambah unit test di modul `tests`. |
| **Modify** | `src/main.rs` | Import & panggil `apply_prefix_symlinks` di `run_launch` setelah `ensure_prefix_ready` dengan `active_user` diambil dari `host_env.get("USER")` (fallback `host_env.get("LOGNAME")`, *trimmed* & non-empty); tambahkan `.env_clear()` sebelum `.envs(...)` pada seluruh pemanggilan `Command` di `ensure_prefix_ready`, `spawn_and_wait_with_signal_cleanup`, `run_in_prefix`, dan `run_launch`. |
| **Modify** | `README.md` *(opsional/minor)* | Perbarui catatan `WINE_DISABLE_VULKAN_OPWR=1` agar mencerminkan aktif otomatis pada built-in rules Genshin & ZZZ (tetap bisa di-override user). |
| **Modify** | `tests/rules_and_runtime.rs` | Perbarui ekspektasi `builtin_count == 5` dan verifikasi `STUB_WINTRUST=1` HSR (dengan override user `0`); tambah tes integrasi untuk `WINE_DISABLE_VULKAN_OPWR`, `unset_env` WuWa + verifikasi CLI proses anak benar-benar bersih dari `SteamOS`/`SteamDeck`, rule `arknights-endfield` (`Endfield.exe` & `dolphin-endfield-bridge.exe`), `apply_prefix_symlinks_with_root` (termasuk edge cases keamanan & fail-soft), dan sinkronisasi `SteamAppId`. |
| **Modify** | `tests/runtime_and_cli.rs` | Tambah tes integrasi CLI memverifikasi `.env_clear()` pada `run`/`waitforexitandrun` (termasuk `LD_LIBRARY_PATH` hasil sanitasi & `unset_env` tidak bocor dari env induk). |

*Catatan kesiapan Swarm:* `src/rules.rs`, `src/runtime.rs`, dan `src/main.rs` memiliki tanggung jawab terpisah; `src/runtime.rs` dan `src/main.rs` bergantung pada tipe baru di `src/rules.rs`, sehingga di `writing-plan` nanti Wave 1 mengerjakan `src/rules.rs`, Wave 2 mengerjakan `src/runtime.rs` dan `src/main.rs` secara paralel, dan Wave 3 memperbarui & menjalankan `tests/rules_and_runtime.rs` + `tests/runtime_and_cli.rs` secara paralel.

---

## 4. Kontrak Interface & Skema Data

### 4.1 Skema Rule & Tipe Baru (`src/rules.rs`)

```rust
/// Batas atas aman jumlah ekspansi symlink per entri `PrefixSymlinkRule`.
pub const MAX_PREFIX_SYMLINK_EXPANSION: u16 = 256;

/// Root target symlink yang ter-whitelist.
/// Enum dapat diperluas di masa depan tanpa breaking change JSON.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum SymlinkTargetRoot {
    DevShm,
}

/// Aturan deklaratif untuk memetakan file (atau rentang berindeks `0..count`)
/// di bawah `drive_c/users/<user>/<user_dir_rel>` ke target ter-whitelist.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Hash)]
pub struct PrefixSymlinkRule {
    /// Direktori relatif aman di bawah `drive_c/users/<user>/` (contoh: `AppData/LocalLow`).
    pub user_dir_rel: PathBuf,
    /// Nama file tunggal (jika `count == None`) atau awalan nama (jika `count == Some(n)` -> `{name_prefix}0`..`{name_prefix}{n-1}`).
    pub name_prefix: String,
    /// Jumlah indeks ekspansi `0..count` (maksimum `MAX_PREFIX_SYMLINK_EXPANSION = 256`).
    #[serde(default)]
    pub count: Option<u16>,
    /// Target root ter-whitelist (saat ini hanya `"dev_shm"` -> `/dev/shm`).
    pub target_root: SymlinkTargetRoot,
}
```

Perluasan `GameRule` (seluruh field baru memakai `#[serde(default)]` agar 100% kompatibel dengan JSON lama):
```rust
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct GameRule {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub match_criteria: RuleMatch,
    #[serde(default)]
    pub steam_game_id: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub unset_env: Vec<String>,
    #[serde(default)]
    pub dll_overrides: Vec<String>,
    #[serde(default)]
    pub use_steam_shim: Option<bool>,
    #[serde(default)]
    pub ensure_files: Vec<EnsureFileRule>,
    #[serde(default)]
    pub prefix_symlinks: Vec<PrefixSymlinkRule>,
}
```

Perluasan `RuleEvaluation`:
```rust
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleEvaluation {
    pub matched_rule_ids: Vec<String>,
    pub steam_game_id: Option<String>,
    pub env: BTreeMap<String, String>,
    pub unset_env: Vec<String>,
    pub dll_overrides: Vec<String>,
    pub use_steam_shim: Option<bool>,
    pub ensure_files: Vec<EnsureFileRule>,
    pub prefix_symlinks: Vec<PrefixSymlinkRule>,
}
```

### 4.2 Contoh JSON Custom Rule Valid
```json
{
  "id": "custom-unity-shm",
  "name": "Custom Unity SHM",
  "match_criteria": { "exe_any": ["mygame.exe"] },
  "unset_env": ["SteamOS", "SteamDeck"],
  "prefix_symlinks": [
    {
      "user_dir_rel": "AppData/LocalLow",
      "name_prefix": "HG_IL2CPP_MMAP",
      "count": 64,
      "target_root": "dev_shm"
    }
  ]
}
```

### 4.3 Daftar 5 Built-In Rules (`builtin_rules()`)

| `id` | Match Criteria | `steam_game_id` | `env` | `unset_env` | `dll_overrides` | `use_steam_shim` | File / Symlink Actions |
|---|---|---|---|---|---|---|---|
| `wuthering-waves` | `exe_all: ["client-win64-shipping.exe"]`, `exe_any: ["wuwa", "wuthering"]`, `steam_app_ids: ["3513350"]` | `Some("3513350")` | `{}` | `["SteamOS", "SteamDeck"]` | `["KRSDKExternal.exe=d"]` | `Some(false)` | `ensure_files`: Global + CN `usebitmap.flag` |
| `honkai-star-rail` | `exe_any: ["starrail.exe"]` | `None` | `STUB_WINTRUST=1` *(untuk `jsproxy.dll`)* | `[]` | `["jsproxy=n,b"]` | `Some(true)` | — |
| `genshin-impact` | `exe_any: ["genshinimpact.exe", "yuanshen.exe"]` | `None` | `WINE_ENABLE_TIMEOUT_FIX=1`, `WINE_DISABLE_VULKAN_OPWR=1` | `[]` | `[]` | `Some(true)` | — |
| `zenless-zone-zero` | `exe_any: ["zenlesszonezero.exe"]` | `None` | `WINE_DISABLE_VULKAN_OPWR=1` | `[]` | `[]` | `Some(true)` | — |
| `arknights-endfield` | `exe_any: ["endfield.exe", "dolphin-endfield-bridge.exe"]` | `None` | `{}` | `[]` | `[]` | `Some(false)` | `prefix_symlinks`: `AppData/LocalLow/HG_IL2CPP_MMAP` (`count: Some(64)`, `DevShm`) |

### 4.4 Kontrak Fungsi Publik Baru (`src/rules.rs`)

```rust
/// Menerapkan seluruh `PrefixSymlinkRule` pada `wineprefix` dengan target root sistem (`/dev/shm`).
/// Mengembalikan jumlah symlink baru/diperbarui. Selalu fail-soft (tidak pernah menggagalkan launch).
pub fn apply_prefix_symlinks(
    wineprefix: &Path,
    rules: &[PrefixSymlinkRule],
    active_user: Option<&str>,
) -> usize;

/// Versi deterministik dengan `dev_shm_root` eksplisit untuk pengujian unit/integrasi
/// tanpa menyentuh `/dev/shm` sistem.
pub fn apply_prefix_symlinks_with_root(
    wineprefix: &Path,
    rules: &[PrefixSymlinkRule],
    active_user: Option<&str>,
    dev_shm_root: &Path,
) -> usize;
```

### 4.5 Aturan Evaluasi & Prioritas (`evaluate_rules` & `build_runtime_env_with_caps`)

1. **Merge multi-rule di `evaluate_rules` (`src/rules.rs`):**
   - Diproses berurutan dari rule awal ke rule akhir (`matched` = built-in diikuti custom rule sesuai urutan alfabetis file JSON).
   - Untuk tiap rule:
     1. Proses `rule.unset_env`: trim key; jika non-kosong, hapus key dari `eval.env` dan tambahkan ke `eval.unset_env` (dedup, urutan terjaga).
     2. Proses `rule.env`: untuk tiap `(k, v)`, hapus `k` dari `eval.unset_env` dan masukkan `(k, v)` ke `eval.env`.
     3. Proses `rule.prefix_symlinks`: dedup dengan `HashSet<PrefixSymlinkRule>` (preserves order).
   - Konsekuensi yang bersih:
     - Dalam 1 rule yang sama: `env` menang atas `unset_env`.
     - Antar rule (multi-match): **rule yang lebih belakangan menang** (custom rule bisa membatalkan `unset_env` built-in dengan menyetel `env`, atau membatalkan `env` built-in dengan `unset_env`).
     - Jika `DOLPHIN_PROTON_NO_RULES=1`: `evaluate_rules` mengembalikan `RuleEvaluation::default()` (seluruh `env`, `unset_env`, `prefix_symlinks`, `ensure_files` kosong).

2. **Pipeline Environment di `build_runtime_env_with_caps` (`src/runtime.rs`):**
   - Urutan eksekusi:
     1. `let mut env = host_env.clone();`
     2. Sanitasi `LD_LIBRARY_PATH` Steam Runtime.
     3. **Penerapan `rule_eval.unset_env` dengan denylist proteksi eksplisit:**
        - Definisikan konstanta `const PROTECTED_UNSET_ENV: &[&str] = &["PATH", "WINEPREFIX", "WINEARCH", "WINEDLLPATH", "WINEDLLOVERRIDES"];`.
        - Untuk tiap key di `rule_eval.unset_env`: `.trim()`; jika kosong atau termasuk `PROTECTED_UNSET_ENV`, **lewati**. Selain itu jalankan `env.remove(trimmed)`.
        - *(Dijalankan sebelum `rule_eval.env` dan sebelum runner defaults, sehingga env host seperti `SteamOS`/`SteamDeck` terhapus bersih, sementara `PATH` sistem host, override DLL eksplisit user di `WINEDLLOVERRIDES`, dan invariant runner seperti `WINEPREFIX`/`WINEARCH`/`WINEDLLPATH` tetap 100% terlindungi.)*
     4. Penerapan `rule_eval.env` dengan `.entry(key).or_insert_with(...)` (menjaga `User > Rule`).
     5. Pengisian `SteamGameId` dari `rule_eval.steam_game_id` jika `SteamGameId` tidak ada / kosong / `"0"`.
     6. **Sinkronisasi `SteamAppId`:**
        - Baca nilai efektif `SteamGameId` dari `env` (setelah langkah 5) dan lakukan `.trim()` terlebih dahulu.
        - Jika hasil `.trim()` memenuhi `is_positive_numeric_app_id(val)` (`!val.is_empty() && val.bytes().all(|b| b.is_ascii_digit()) && val.bytes().any(|b| b != b'0')`):
          - Cek `env.get("SteamAppId").map(|s| s.trim())`: jika `None | Some("") | Some("0")`, set `env.insert("SteamAppId", trimmed_effective_id)`.
          - Jika user/launcher sudah menyetel `SteamAppId` non-nol eksplisit, **jangan timpa**.
     7. Runner defaults (`PATH`, `WINEDLLPATH`, `WINEPREFIX`, `WINEARCH=wow64`, `WINE_LARGE_ADDRESS_AWARE`, `GST_PLUGIN_FEATURE_RANK`, `DXVK_ENABLE_NVAPI`, `WINEDLLOVERRIDES`, 3-tier sync, shader cache, Wayland, HDR, `PROTON_LOG`).

3. **Penegakan Environment Subproses (`src/main.rs`):**
   - Semua pemanggilan `Command::new(...)` yang meneruskan map `env` (`ensure_prefix_ready` untuk `wineboot -u` & `wineserver -w`, `spawn_and_wait_with_signal_cleanup` untuk `wineserver -k` & `wineserver -w`, `run_in_prefix` untuk `wine`, dan `run_launch` untuk `wine`) menggunakan:
     ```rust
     cmd.env_clear().envs(env)
     ```
   - Karena `rt.env` sudah merupakan hasil kloning penuh `host_env` yang telah dibersihkan, `.env_clear().envs(&rt.env)` menjamin **100% sinkron** antara `RuntimeEnv.env` dan environment aktual proses OS (memperbaiki pewarisan `SteamOS`/`SteamDeck` maupun `LD_LIBRARY_PATH` yang sebelumnya dihapus dari map tapi tetap diwarisi proses induk).

---

## 5. Penanganan Error, Edge Case, & Keamanan

### 5.1 Keamanan `PrefixSymlinkRule`
1. **Validasi `user_dir_rel`:**
   - Wajib lolos `is_safe_relative_path`: non-empty, bukan path absolut, tidak mengandung `Component::ParentDir` (`..`), `RootDir`, atau `Prefix`.
   - Tidak boleh hanya berisi `Component::CurDir` (`.`) — minimal 1 `Component::Normal(_)`.
   - Tidak boleh mengandung karakter `'\\'` (karena di Linux `'\\'` bukan separator pada `Path::components()`), segmen kosong, atau karakter NUL (`\0`).
2. **Validasi `name_prefix`:**
   - Non-empty, bukan `"."` atau `".."`, tidak mengandung `'/'`, `'\\'`, atau `'\0'`, dan seluruh karakter ASCII grafik (`is_ascii_graphic()`).
3. **Validasi `count`:**
   - Jika `Some(0)` → diabaikan (tidak membuat apa-apa).
   - Jika `Some(n)` dengan `n > MAX_PREFIX_SYMLINK_EXPANSION` (`256`) → aturan tersebut ditolak/di-skip (fail-soft) agar custom JSON tak valid tidak membanjiri inode.
4. **Isolasi Target di `/dev/shm` (Anti-Collision, Anti-Symlink Attack, & Stabilitas Hash):**
   - `dev_shm_root` divalidasi dengan `fs::metadata(dev_shm_root).map(|m| m.is_dir())` (**sengaja** memakai `metadata`, bukan `symlink_metadata`, agar distro dengan `/dev/shm -> /run/shm` tetap didukung; sedangkan *dangling symlink* atau symlink ke non-direktori otomatis gagal `is_dir()` dan kembali `0` secara fail-soft).
   - Buat direktori per-UID `<dev_shm_root>/dolphin-proton-<euid>` secara atomik memakai `fs::DirBuilder::new().mode(0o700)` (`std::os::unix::fs::DirBuilderExt`) agar bebas jendela TOCTOU umask.
   - Verifikasi via `fs::symlink_metadata`:
     - **Bukan symlink** (`!meta.file_type().is_symlink()`), berupa direktori, dan `meta.uid() == unsafe { libc::geteuid() }`. Jika tidak cocok (potensi serangan pre-created symlink/dir milik user lain di `/dev/shm`), segera abort fail-soft (`return 0`).
     - Panggil `fs::set_permissions(&uid_dir, Permissions::from_mode(0o700))` jika direktori milik `euid` sudah ada sebelumnya dengan izin lebih longgar.
   - Normalisasi path `wineprefix` secara deterministik sebelum hashing (`normalize_path_for_hash`): cari *nearest existing ancestor* lalu jalankan `fs::canonicalize` pada ancestor tersebut dan gabungkan kembali sisa komponen normalnya secara leksikal (sehingga `pfx_hash16` 100% identik baik sebelum maupun sesudah direktori prefix dibuat, termasuk bila `/tmp` atau induk adalah symlink).
   - Hitung FNV-1a 64-bit hex (`pfx_hash16`, tanpa crate eksternal baru) lalu buat subdirektori isolasi `<dev_shm_root>/dolphin-proton-<euid>/<pfx_hash16>/` dengan `DirBuilder::mode(0o700)`, verifikasi bukan symlink & owned by `euid`, serta `set_permissions(0o700)`.
   - Target akhir setiap file: `<dev_shm_root>/dolphin-proton-<euid>/<pfx_hash16>/<fname>`.
   - **Mengapa tidak perlu cleanup otomatis saat exit?** Game bisa mem-spawn child process (seperti `dolphin-endfield-bridge.exe` → `Games.exe` → `Endfield.exe`) dan mode `proton run` (tanpa wait) keluar segera; membersihkan target saat proses induk selesai berisiko memutus file mmap yang sedang dipakai. Selain itu, `tmpfs` `/dev/shm` otomatis dibersihkan saat reboot dan Endfield me-reuse slot `HG_IL2CPP_MMAP0..63` yang sama antar sesi.

### 5.2 Resolusi Direktori User Prefix (`drive_c/users/`) & Pencegahan *Symlink-Following*
- **Sumber `active_user` di `src/main.rs`:** Diambil dari `host_env.get("USER")` dengan fallback `host_env.get("LOGNAME")` (`.trim()`, non-empty) — diambil dari `host_env` agar tidak terpengaruh `unset_env` custom rule.
- **Daftar target direktori user:**
  - Pindai `wineprefix/drive_c/users/` (jika sudah ada dan bukan symlink): kumpulkan seluruh entri direktori nyata (`symlink_metadata`: `!is_symlink() && is_dir()`), **kecuali** nama khusus sistem (case-insensitive): `public`, `all users`, `default`, `default user`.
  - Jika `active_user` valid (single safe filename tanpa `/`, `\`, `\0`, bukan `.`/`..`, dan bukan nama khusus sistem di atas), **selalu sertakan** `active_user` dalam daftar target user meskipun `drive_c/users/<active_user>` belum ada di disk (menutup celah *warm launch* pada prefix migrasi yang baru memiliki `steamuser`).
  - Jika daftar target masih kosong (tidak ada user dir eksisting dan `active_user` `None`/tidak valid), gunakan fallback `["steamuser"]`.
  - Urutkan daftar user secara deterministik dan dedup.
- **Pembuatan & validasi bertahap (anti *symlink-following* ke `$HOME`):**
  - Pastikan setiap segmen jalur `drive_c` → `users` → `<user>` → setiap `Component::Normal` pada `user_dir_rel` dicek secara bertahap:
    - Jika segmen sudah ada: cek `fs::symlink_metadata(&cur)` — **wajib `!is_symlink() && is_dir()`**. Jika ternyata symlink (mis. `Documents -> $HOME/Documents`) atau bukan direktori, **segera skip target ini (fail-soft)** tanpa pernah mengikuti symlink keluar dari prefix!
    - Jika segmen belum ada: buat dengan `fs::create_dir(&cur)` (fail-soft jika gagal).
  - Untuk setiap `link_path = target_parent_dir.join(&fname)`:
    - Cek `fs::symlink_metadata(&link_path)`:
      - Jika sudah symlink dan `fs::read_link(&link_path) == Ok(target_path)` → **idempoten, skip**.
      - Jika berupa direktori nyata (`meta.is_dir()`) → **JANGAN hapus**, skip aman.
      - Jika berupa file biasa atau symlink lama/dangling → hapus dengan `fs::remove_file(&link_path)` lalu buat symlink baru `std::os::unix::fs::symlink(&target_path, &link_path)`.
  - Seluruh kegagalan I/O pada entri mana pun bersifat *fail-soft* (tidak panic, tidak menggagalkan `run_launch`).

### 5.3 Edge Case Lainnya
- **Custom JSON lama tanpa `unset_env` / `prefix_symlinks`:** tetap ter-parse mulus berkat `#[serde(default)]`.
- **Custom JSON dengan `target_root` tak dikenal (mis. `"/etc"` atau `"tmp"`):** `serde_json` menolak file tersebut secara *fail-soft* dengan warning (perilaku eksisting di `load_rules`), tidak menghentikan built-in rules.
- **Ketiadaan `SteamAppId` vs `SteamAppId=""` vs `SteamAppId="0"`:** ketiganya dianggap kosong dan disinkronkan dari `SteamGameId` efektif (jika positif numerik). Jika `SteamAppId="12345"`, nilai tersebut dipertahankan utuh.
- **`runinprefix`:** Menggunakan `RuleEvaluation::default()` (tanpa rule game), tetapi tetap memperoleh manfaat `.env_clear().envs(&rt.env)` dan sinkronisasi `SteamAppId` jika user men-set `SteamGameId` numerik.

---

## 6. Strategi Pengujian

Seluruh verifikasi dijalankan via `cargo test` dan `cargo clippy --all-targets -- -D warnings`:

1. **Built-in Rules & Evaluasi (`tests/rules_and_runtime.rs`):**
   - Verifikasi `loaded.builtin_count == 5`.
   - HSR: pastikan `STUB_WINTRUST=1` tetap ada di `eval.env` (bisa di-override user `0`); `jsproxy=n,b` & `use_steam_shim == Some(true)` tetap utuh.
   - Genshin (`GenshinImpact.exe`, `YuanShen.exe`) & ZZZ (`ZenlessZoneZero.exe`): pastikan `WINE_DISABLE_VULKAN_OPWR=1` aktif dan tetap bisa di-override oleh user (`WINE_DISABLE_VULKAN_OPWR=0`).
   - WuWa: pastikan `eval.unset_env == ["SteamOS", "SteamDeck"]`; saat `host_env` berisi `SteamOS=1` & `SteamDeck=1`, keduanya hilang dari `rt.env`; saat `DOLPHIN_PROTON_NO_RULES=1`, keduanya tetap ada; saat custom rule men-set `env: { "SteamOS": "1" }`, custom rule menang atas `unset_env` built-in.
   - Endfield: mencocokkan baik `/games/Endfield/Endfield.exe` maupun `/runtime/dolphin-endfield-bridge.exe` (case-insensitive), `use_steam_shim == Some(false)`, memiliki 1 `PrefixSymlinkRule` (`AppData/LocalLow`, `HG_IL2CPP_MMAP`, `Some(64)`, `DevShm`).
   - Custom JSON rule dengan `target_root` tidak valid gagal *fail-soft* (emit warning, tidak merusak rule lain); custom JSON lama tanpa `unset_env`/`prefix_symlinks` tetap lolos.

2. **Sinkronisasi `SteamAppId` & Proteksi Runner Defaults (`src/runtime.rs` & `tests/rules_and_runtime.rs`):**
   - WuWa + `SteamAppId="0"` → `SteamGameId="3513350"` & `SteamAppId="3513350"`.
   - User override `SteamGameId="999999"` + `SteamAppId=""` → keduanya `"999999"` (bebas *split-brain*).
   - User override `SteamAppId="777777"` + WuWa rule → `SteamAppId` tetap `"777777"`.
   - `SteamGameId="umu-3513350"` (non-numerik) atau `"0"` → `SteamAppId` tidak disetel.
   - Game non-rule dengan `SteamGameId="1245620"` & `SteamAppId="0"` → `SteamAppId="1245620"`.
   - Custom rule `unset_env: ["WINEPREFIX", "WINEARCH", "PATH", "WINEDLLPATH", "WINEDLLOVERRIDES"]` → tidak mampu menghapus invariant runner defaults **dan** mempertahankan `PATH` host (`/usr/bin:...`) serta override DLL user pada `WINEDLLOVERRIDES`.
   - Nilai `SteamGameId` berspasi tepi (`" 3513350 "`) tetap tersinkron bersih sebagai `"3513350"`.

3. **Symlink Prefix & Keamanan (`tests/rules_and_runtime.rs`):**
   - `apply_prefix_symlinks_with_root` pada `tempdir`: membuat 64 symlink (`HG_IL2CPP_MMAP0..63`) di semua user dir non-sistem (`budicuy`, `steamuser`) sambil mengabaikan `Public`, mengarah ke `<tmp_shm>/dolphin-proton-<uid>/<pfx_hash16>/HG_IL2CPP_MMAP{i}` dengan izin dir `0o700`.
   - Prefix migrasi: ketika `drive_c/users/steamuser` sudah ada tetapi `drive_c/users/budicuy` belum ada dan `active_user = Some("budicuy")`, **keduanya** (`steamuser` dan `budicuy`) dibuatkan symlink.
   - Idempotensi & stabilitas hash: pemanggilan pertama (saat `wineprefix` belum ada di disk) dan kedua (setelah ada di disk, termasuk saat berada di bawah direktori symlink) menghasilkan `pfx_hash16` identik dan pemanggilan kedua mengembalikan `0` perubahan.
   - Penggantian aman & anti *symlink-following*: file biasa atau broken symlink di lokasi link diganti symlink baru; direktori nyata di lokasi link **tidak dihapus**; komponen intermediate `user_dir_rel` berupa symlink keluar prefix (mis. `Documents -> /tmp/outside`) **ditolak & tidak menyentuh file di luar prefix**.
   - Penolakan input berbahaya: `user_dir_rel` dengan `../`, `'\\'`, path absolut, `name_prefix` mengandung `/`, dan `count > 256` semuanya ditolak (`0` symlink dibuat).
   - Fail-soft: jika `dev_shm_root` tidak ada atau merupakan *dangling symlink* / symlink ke file, mengembalikan `0` tanpa panic; sedangkan symlink direktori valid (simulasi `/dev/shm -> /run/shm`) tetap didukung.

4. **Integrasi CLI End-to-End (`tests/rules_and_runtime.rs` & `tests/runtime_and_cli.rs`):**
   - Jalankan biner `dolphin-proton run` terhadap stub `wine` yang mencetak `SteamOS`, `SteamDeck`, `SteamAppId`, `SteamGameId`, dan `LD_LIBRARY_PATH` untuk WuWa & Endfield:
     - Bukti objektif bahwa `SteamOS=1` & `SteamDeck=1` yang dipasang di proses induk **benar-benar hilang** di proses anak `wine` (memvalidasi `.env_clear().envs(...)`!).
     - Bukti bahwa `SteamAppId=3513350` sampai ke proses anak `wine`.
     - Bukti bahwa `LD_LIBRARY_PATH` Steam Runtime yang disanitasi menjadi `None` tidak bocor ke proses anak.

---

## 7. Risiko & Batasan Teknis

1. **Ketersediaan `/dev/shm` pada lingkungan kontainer/sandbox terbatas:** Pada sebagian kontainer minimal, `/dev/shm` bisa berukuran kecil (64 MiB) atau read-only. Mitigasi: mekanisme *fail-soft* memastikan game tetap berjalan walau `/dev/shm` tidak writable, dan user selalu bisa menonaktifkan rule via `DOLPHIN_PROTON_NO_RULES=1` atau override custom rule `id: "arknights-endfield"`.
2. **Dampak `.env_clear()` pada seluruh subproses di `src/main.rs`:** Memastikan seluruh variabel lingkungan yang diperlukan `wineboot`/`wineserver`/`wine` memang ada di `rt.env`. Karena `build_runtime_env_with_caps` memulai dengan `host_env.clone()`, seluruh variabel host (seperti `HOME`, `USER`, `XDG_RUNTIME_DIR`, `WAYLAND_DISPLAY`, `DISPLAY`, `DBUS_SESSION_BUS_ADDRESS`) tetap ikut terbawa secara identik, kecuali yang memang sengaja disanitasi/di-unset.
3. **Tidak menambah dependensi eksternal (`Cargo.toml` tetap bersih):** Hash per-prefix untuk subdirektori `/dev/shm` memakai fungsi FNV-1a 64-bit murni (~10 baris Rust) tanpa menambah crate baru.
