# Ultra-Slim Dolphin Proton (Micro-WoW64 & Asset Trim) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Merampingkan `dolphin-proton` dari `215.81 MiB` unpacked / `42.57 MiB` `.tar.zst` ke target `~147–152 MiB` unpacked / `~31–34 MiB` `.tar.zst` lewat Micro-WoW64 allowlist (68 file), shrink ikon desktop `shell32.dll`, trim `share/wine/nls` tersinkron dengan `wine.inf`, dan penonaktifan 20 modul non-game Wine gelombang 3.

**Architecture:** Tiga helper murni Python 3 stdlib yang dapat diuji terisolasi (`scripts/prune-wow64.py`, `scripts/shrink-shell32-icons.py`, `scripts/trim-wine-nls.py`), dihubungkan ke `scripts/build-wine.sh` dan `scripts/package-runner.sh` dengan escape hatch env var masing-masing (`DOLPHIN_PROTON_FULL_WOW64=1`, `DOLPHIN_PROTON_FULL_ICONS=1`, `DOLPHIN_PROTON_FULL_NLS=1`). Seluruh verifikasi unit dan packaging smoke masuk ke `tests/test_ultra_slim.py`, `tests/packaging_smoke.sh`, `.github/workflows/ci.yml`, dan `.github/workflows/release.yml`, sementara build lokal memakai worktree `.worktrees/ultra-slim-exp`.

**Tech Stack:** Python 3 stdlib, Bash, Clang/lld + llvm-mingw (build Wine), Cargo (tes Rust), `llvm-readobj` (opsional untuk `--verify-closure`), `zstd`.

**Spec:** `docs/superpowers/specs/2026-12-27-dolphin-proton-ultra-slim-design.md`

## Global Constraints

- Bekerja hanya di worktree `.worktrees/ultra-slim-exp` (branch `exp/ultra-slim-wow64`); **jangan** menyentuh branch `main`, `feat/deep-trim-size-optimization`, runner terpasang (`~/.local/share/dolphin-launcher/runners/Dolphin-Proton/current`), atau prefix game asli.
- Ketiga script baru wajib murni **Python 3 stdlib** (`chmod +x`) dan gagal keras (exit non-zero / `ValueError` / `FileNotFoundError`) bila validasi tidak lolos.
- Micro-WoW64 allowlist wajib tepat **68 file** (hasil trace `inotify` + PE import/forward closure yang telah lolos WuWa `AkiWorld_WP` 185.9s).
- Ikon pengganti `dlls/shell32/resources/*.ico` wajib ICO 16×16 1-bit monokrom valid berukuran tepat **`198` byte**.
- `share/wine/nls` wajib menyisakan tepat **24 file inti** dan section `[NlsFiles]` pada `wine.inf` wajib tersinkron 100% dengan disk.
- Gelombang 3 menonaktifkan tepat **20 modul** (`enable_cards=no` … `enable_control=no`); utilitas inti (`winecfg.exe`, `regedit.exe`, `cmd.exe`, `reg.exe`, `msiexec.exe`, `rundll32.exe`, `explorer.exe`, `wineboot.exe`, `services.exe`, `svchost.exe`, `rpcss.exe`, `winedevice.exe`, `plugplay.exe`, `conhost.exe`, `start.exe`) wajib tetap dipertahankan.
- Escape hatch wajib didukung: `DOLPHIN_PROTON_FULL_WOW64=1`, `DOLPHIN_PROTON_FULL_ICONS=1`, `DOLPHIN_PROTON_FULL_NLS=1`.
- Tidak mengubah `gstreamer`, DXVK, VKD3D-Proton, NVAPI, ICU 68.2, atau `x86_64-unix` (`-O2` + ThinLTO).
- **Jangan** menjalankan uji E2E 14 game atau uji masuk world WuWa secara otomatis — tunggu instruksi eksplisit dari user.

## Review Focus

1. **Case-variant atau symlink di `i386-windows/`** — pencocokan allowlist wajib case-insensitive (`name.lower()`) dan menghapus symlink/file di luar allowlist tanpa mengikuti target symlink (diuji di Task 1).
2. **Upgrade Wine menambah import / forwarded export baru di luar 68 file** — opsi `--verify-closure` wajib melaporkan dependensi yang hilang dan mengembalikan exit non-zero (diuji di Task 1 dengan mock output `llvm-readobj`).
3. **File non-`.ico` (`.svg`, `.bmp`) di `dlls/shell32/resources/` atau direktori kosong** — `shrink-shell32-icons.py` wajib membiarkan `.svg`/`.bmp` tetap utuh dan gagal keras jika tidak menemukan satu pun `.ico` (diuji di Task 2).
4. **`wine.inf` berakhiran CRLF atau menyebut `.nls` di luar `[NlsFiles]`** — `trim-wine-nls.py` hanya boleh menyaring baris di dalam section `[NlsFiles]`, mempertahankan line ending asli, dan gagal keras jika entri tersisa tidak ada di `nls/` (diuji di Task 3).
5. **Dummy stage di `tests/packaging_smoke.sh` gagal keras karena kurang file allowlist atau `[NlsFiles]`** — `tests/packaging_smoke.sh` wajib menyiapkan ke-68 dummy file `i386-windows/` dan fixture `nls/` + `wine.inf` minimal yang sinkron lalu memverifikasi hasil pruning (diuji di Task 4).

---

### Task 1: Micro-WoW64 Allowlist Pruner (`scripts/prune-wow64.py`)

**Files:**
- Create: `scripts/prune-wow64.py`
- Create: `tests/test_ultra_slim.py`

**Interfaces:**
- Produces:
  - `WOW64_ALLOWLIST: frozenset[str]` — tepat 68 nama file lowercase dari spec bagian Fase 1.
  - `prune_wow64_dir(i386_dir: Path, allowlist: frozenset[str] = WOW64_ALLOWLIST, dry_run: bool = False) -> dict[str, int]` — mengembalikan `{"kept": int, "removed": int, "missing": 0, "kept_bytes": int, "removed_bytes": int}`; gagal dengan `FileNotFoundError` jika direktori tidak ada atau ada entri `allowlist` yang hilang.
  - `parse_readobj_deps(readobj_stdout: str) -> set[str]` — mengekstrak nama DLL lowercase dari baris `Name: <x>.dll` dan `ForwardedTo: <mod>.<sym>`.
  - `verify_wow64_closure(i386_dir: Path, allowlist: frozenset[str] = WOW64_ALLOWLIST, readobj_bin: str | None = None) -> list[str]` — mengembalikan daftar sorted nama DLL dependensi yang tidak ada di `allowlist` (namun tersedia atau di-import), atau raise `RuntimeError` bila `readobj_bin` tidak tersedia.
  - CLI: `scripts/prune-wow64.py <i386_windows_dir> [--dry-run] [--verify-closure]`.

- [ ] **Step 1: Tulis unit test gagal di `tests/test_ultra_slim.py`**

Tambahkan kelas `PruneWow64Tests(unittest.TestCase)` yang menguji:
- `test_allowlist_has_exact_68_entries`: `len(mod.WOW64_ALLOWLIST) == 68`, mencakup `ntdll.dll`, `kernel32.dll`, `rundll32.exe`, `atl100.dll`, `cryptbase.dll`, `opencl.dll`, `shell32.dll`, `explorer.exe`.
- `test_prune_keeps_only_allowlist_case_insensitive_and_drops_symlink`: buat seluruh 68 file (gunakan `SHELL32.DLL` huruf besar) + `extra.dll` + symlink `badlink.dll -> target.txt`; setelah `prune_wow64_dir(d)`, `target.txt` di luar `d` tetap ada, `extra.dll` & `badlink.dll` terhapus, tepat 68 file tersisa.
- `test_prune_raises_when_required_file_missing`: hilangkan `cryptbase.dll`, assert `FileNotFoundError` (dan file lain tidak terhapus karena validasi dijalankan sebelum unlink).
- `test_parse_readobj_deps_and_verify_closure_detects_missing`: panggil `parse_readobj_deps` pada sampel teks berisi `Name: FOO.dll` dan `ForwardedTo: cryptbase.SystemFunction036` → assert `{"foo.dll", "cryptbase.dll"}`.

- [ ] **Step 2: Jalankan test dan pastikan gagal**

Run: `python3 -m unittest tests/test_ultra_slim.py -v`
Expected: FAIL (`FileNotFoundError` / gagal load `scripts/prune-wow64.py`).

- [ ] **Step 3: Implementasikan `scripts/prune-wow64.py` (`chmod +x`)**

Tulis `WOW64_ALLOWLIST` (persis 68 entri dari spec), `prune_wow64_dir`, `parse_readobj_deps`, `verify_wow64_closure`, dan `main(argv)` dengan `argparse`. Validasi keberadaan seluruh file allowlist **sebelum** menghapus file apa pun. Untuk `--verify-closure`, cari `llvm-readobj` via `shutil.which` (dengan fallback `build/toolchains/llvm-mingw/bin/llvm-readobj` bila ada), cek seluruh file PE pada allowlist, dan exit `1` jika ada dependensi hilang di direktori `i386_dir` yang ikut berada di luar `allowlist` (yakni DLL Wine yang sebenarnya tersedia sebelum pruning atau ter-import oleh allowlist).

- [ ] **Step 4: Jalankan test dan pastikan lulus**

Run: `python3 -m unittest tests/test_ultra_slim.py -v`
Expected: PASS (4/4 OK).

- [ ] **Step 5: Commit Task 1**

```bash
git add scripts/prune-wow64.py tests/test_ultra_slim.py
git commit -m "feat(wow64): add Micro-WoW64 68-file allowlist pruner"
```

---

### Task 2: `shell32.dll` Desktop Icon Shrinker (`scripts/shrink-shell32-icons.py`)

**Files:**
- Create: `scripts/shrink-shell32-icons.py`
- Modify: `tests/test_ultra_slim.py`

**Interfaces:**
- Produces:
  - `make_minimal_ico() -> bytes` — menghasilkan ICO 16×16 1-bit monokrom valid berukuran tepat `198` byte (ICONDIR 6B + ICONDIRENTRY 16B + BITMAPINFOHEADER 40B + 2×RGBQUAD 8B + XOR 64B + AND 64B).
  - `shrink_shell32_icons(resources_dir: Path, dry_run: bool = False) -> dict[str, int]` — mengganti semua `*.ico` di `resources_dir` (non-rekursif), mengembalikan `{"count": int, "before_bytes": int, "after_bytes": int}`; raise `FileNotFoundError` jika direktori tidak ada atau `ValueError` jika 0 file `.ico` ditemukan.
  - CLI: `scripts/shrink-shell32-icons.py <shell32_resources_dir> [--dry-run]`.

- [ ] **Step 1: Tambahkan `ShrinkShell32IconsTests` ke `tests/test_ultra_slim.py`**

Uji:
- `test_minimal_ico_header_and_size`: `len(ico) == 198`, `ico[:6] == b"\x00\x00\x01\x00\x01\x00"`, byte width `ico[6] == 16`, height `ico[7] == 16`, offset `struct.unpack_from("<II", ico, 14) == (176, 22)`, `BITMAPINFOHEADER` `biWidth=16, biHeight=32, biBitCount=1`.
- `test_shrink_replaces_only_ico_and_preserves_other_assets`: buat `a.ico` (2048 byte), `b.ico` (4096 byte), `c.svg` (`b"<svg/>"`), `d.bmp` (`b"BM"`); setelah `shrink_shell32_icons(d)`, `a.ico` & `b.ico` berukuran 198 byte, `c.svg` & `d.bmp` tidak berubah, `stats["count"] == 2`.
- `test_shrink_rejects_empty_dir`: direktori tanpa `.ico` → assert `ValueError`.

- [ ] **Step 2: Jalankan test dan pastikan gagal**

Run: `python3 -m unittest tests/test_ultra_slim.py -v`
Expected: FAIL (`scripts/shrink-shell32-icons.py` belum ada).

- [ ] **Step 3: Implementasikan `scripts/shrink-shell32-icons.py` (`chmod +x`)**

Gunakan `struct.pack` murni untuk `make_minimal_ico()`, iterasi `sorted(resources_dir.iterdir())` dengan filter `p.is_file() and p.suffix.lower() == ".ico"`, lewati penulisan saat `dry_run=True`.

- [ ] **Step 4: Jalankan test dan pastikan lulus**

Run: `python3 -m unittest tests/test_ultra_slim.py -v`
Expected: PASS (semua test Task 1 + Task 2 OK).

- [ ] **Step 5: Commit Task 2**

```bash
git add scripts/shrink-shell32-icons.py tests/test_ultra_slim.py
git commit -m "feat(wine): add 198-byte shell32 icon shrinker"
```

---

### Task 3: Wine NLS Trimmer & `wine.inf` Sync (`scripts/trim-wine-nls.py`)

**Files:**
- Create: `scripts/trim-wine-nls.py`
- Modify: `tests/test_ultra_slim.py`

**Interfaces:**
- Produces:
  - `KEEP_NLS_FILES: frozenset[str]` — tepat **24 file** dari spec Fase 2B:
    - 8 inti: `sortdefault.nls`, `locale.nls`, `l_intl.nls`, `normidna.nls`, `normnfc.nls`, `normnfd.nls`, `normnfkc.nls`, `normnfkd.nls`
    - 16 codepage: `c_437.nls`, `c_850.nls`, `c_866.nls`, `c_874.nls`, `c_932.nls`, `c_936.nls`, `c_949.nls`, `c_950.nls`, `c_1250.nls`, `c_1251.nls`, `c_1252.nls`, `c_1254.nls`, `c_1258.nls`, `c_20127.nls`, `c_28591.nls`, `c_28605.nls`
  - `trim_wine_nls(share_wine_dir: Path, keep_files: frozenset[str] = KEEP_NLS_FILES, dry_run: bool = False) -> dict[str, int]` — menghapus file `.nls` di `share_wine_dir/nls/` yang tidak ada di `keep_files`, menyaring section `[NlsFiles]` di `share_wine_dir/wine.inf` (mempertahankan line ending `\r\n` atau `\n`), dan memvalidasi setiap entri `[NlsFiles]` yang tersisa benar-benar ada di disk; mengembalikan `{"kept": int, "removed": int, "inf_removed": int, "removed_bytes": int}`.
  - CLI: `scripts/trim-wine-nls.py <share_wine_dir> [--dry-run]`.

- [ ] **Step 1: Tambahkan `TrimWineNlsTests` ke `tests/test_ultra_slim.py`**

Uji:
- `test_keep_nls_has_exact_24_entries`: `len(mod.KEEP_NLS_FILES) == 24`.
- `test_trim_removes_extra_nls_and_syncs_only_nlsfiles_section_preserving_crlf`: buat fixture `nls/` berisi ke-24 file wajib + `c_037.nls` + `c_10000.nls`, dan `wine.inf` berakhiran `\r\n` yang memiliki komentar `; c_037.nls` di section lain `[Other]`, plus `[NlsFiles]` berisi `c_037.nls`, `c_1252.nls`, `c_10000.nls`, `sortdefault.nls`. Setelah `trim_wine_nls`, assert: `c_037.nls` & `c_10000.nls` hilang dari `nls/` dan `[NlsFiles]`, baris di `[Other]` tetap utuh, line ending `\r\n` tetap utuh, `stats["kept"] == 24`, `stats["removed"] == 2`, `stats["inf_removed"] == 2`.
- `test_trim_raises_when_required_nls_missing_from_disk`: hilangkan `sortdefault.nls` atau cantumkan `missing.nls` di `[NlsFiles]` → assert `FileNotFoundError`.

- [ ] **Step 2: Jalankan test dan pastikan gagal**

Run: `python3 -m unittest tests/test_ultra_slim.py -v`
Expected: FAIL (`scripts/trim-wine-nls.py` belum ada).

- [ ] **Step 3: Implementasikan `scripts/trim-wine-nls.py` (`chmod +x`)**

Validasi keberadaan seluruh `keep_files` sebelum menghapus file. Saat mem-parse `wine.inf`, deteksi header section dengan regex `^\s*\[([^\]]+)\]\s*$`; hanya di dalam section `NlsFiles` (case-insensitive) saring baris nama file non-komentar (`entry.lower() not in keep_files`). Ambil nama file dengan `stripped.split(",", 1)[0].strip()`. Verifikasi setelah filter bahwa setiap entri `[NlsFiles]` yang tersisa eksis di `nls_dir`. Pertahankan line ending asli file (`newline=""` saat baca/tulis).

- [ ] **Step 4: Jalankan test dan pastikan lulus**

Run: `python3 -m unittest tests/test_ultra_slim.py -v`
Expected: PASS (semua test Task 1 + 2 + 3 OK).

- [ ] **Step 5: Commit Task 3**

```bash
git add scripts/trim-wine-nls.py tests/test_ultra_slim.py
git commit -m "feat(nls): add Wine NLS trimmer and wine.inf [NlsFiles] sync"
```

---

### Task 4: Wire Ke Build, Packaging, Smoke Test & CI Workflows

**Files:**
- Modify: `scripts/build-wine.sh`
- Modify: `scripts/package-runner.sh`
- Modify: `tests/packaging_smoke.sh`
- Modify: `.github/workflows/ci.yml`
- Modify: `.github/workflows/release.yml`

**Interfaces:**
- Consumes: `scripts/prune-wow64.py`, `scripts/shrink-shell32-icons.py`, `scripts/trim-wine-nls.py` dari Task 1–3.

- [ ] **Step 1: Update `scripts/build-wine.sh`**

1. Tambahkan flag `FULL_ICONS="${DOLPHIN_PROTON_FULL_ICONS:-0}"` dan bump `STAMP_KEY` menjadi:
   `STAMP_KEY="wine:${WINE_REF}:${DOLPHIN_MARCH}:clang-thinlto-wow64-ultra-slim-icons${FULL_ICONS}-v5:${PATCH_HASH}"`
2. Tepat sebelum `make -j"$(nproc)"` (setelah `ensure_git_checkout` dan `configure`), tambahkan hook:
   ```bash
   if [[ "$FULL_ICONS" != "1" ]]; then
       python3 "$REPO_ROOT/scripts/shrink-shell32-icons.py" "$WINE_SRC/dlls/shell32/resources"
   else
       echo "[wine] DOLPHIN_PROTON_FULL_ICONS=1 set; keeping full shell32 icons"
   fi
   ```
3. Tambahkan 20 modul gelombang 3 ke `WINE_DISABLED_MODULES`:
   `enable_cards=no enable_dplaysvr=no enable_dpnsvr=no enable_dpvsetup=no enable_aspnet_regiis=no enable_dotnetfx35=no enable_ngen=no enable_belauncher=no enable_msidb=no enable_unlodctr=no enable_setx=no enable_attrib=no enable_arp=no enable_certutil=no enable_icinfo=no enable_runas=no enable_regini=no enable_winver=no enable_taskmgr=no enable_control=no`

- [ ] **Step 2: Update `scripts/package-runner.sh`**

1. Setelah blok penyalinan `x86_64-unix x86_64-windows i386-windows` dan penghapusan `*.a` + `winedbg.exe`, tambahkan:
   ```bash
   if [[ "${DOLPHIN_PROTON_FULL_WOW64:-0}" != "1" && -d "$RUNNER_DIR/files/lib/wine/i386-windows" ]]; then
       python3 "$SCRIPTS_DIR/prune-wow64.py" "$RUNNER_DIR/files/lib/wine/i386-windows"
   elif [[ "${DOLPHIN_PROTON_FULL_WOW64:-0}" == "1" ]]; then
       echo "[package] DOLPHIN_PROTON_FULL_WOW64=1 set; skipping Micro-WoW64 prune"
   fi
   ```
2. Setelah penyalinan `files/share/wine`, tambahkan:
   ```bash
   if [[ "${DOLPHIN_PROTON_FULL_NLS:-0}" != "1" && -d "$RUNNER_DIR/files/share/wine/nls" ]]; then
       python3 "$SCRIPTS_DIR/trim-wine-nls.py" "$RUNNER_DIR/files/share/wine"
   elif [[ "${DOLPHIN_PROTON_FULL_NLS:-0}" == "1" ]]; then
       echo "[package] DOLPHIN_PROTON_FULL_NLS=1 set; skipping Wine NLS trim"
   fi
   ```

- [ ] **Step 3: Update `tests/packaging_smoke.sh`**

1. Di setup stage dummy:
   - Populasi ke-68 dummy file dari `prune-wow64.WOW64_ALLOWLIST` ke `$STAGE_DIR/wine/usr/lib/wine/i386-windows/` + tambah 1 dummy file terlarang `extra32.dll` (dan `cards.dll` di `x86_64-windows` — pastikan **tidak** disalin? `cards.dll` tidak disaring oleh `package-runner.sh`, melainkan dimatikan saat `build-wine.sh`, jadi jangan taruh dummy `cards.dll` di stage; cukup assert `cards.dll` tidak ada di hasil paket!).
   - Buat `$STAGE_DIR/wine/usr/share/wine/nls` berisi ke-24 file `trim-wine-nls.KEEP_NLS_FILES` + `c_037.nls`, serta `$STAGE_DIR/wine/usr/share/wine/wine.inf` berisi `[NlsFiles]` dengan `c_037.nls`, `c_1252.nls`, `sortdefault.nls`.
2. Di verifikasi hasil paket:
   - Assert jumlah file di `files/lib/wine/i386-windows/` adalah tepat `68` dan `extra32.dll` tidak ada.
   - Assert `cards.dll` tidak ada dan `c_037.nls` tidak ada di `files/share/wine/nls/` maupun di section `[NlsFiles]` pada `files/share/wine/wine.inf`.

- [ ] **Step 4: Update `.github/workflows/ci.yml` dan `.github/workflows/release.yml`**

- `.github/workflows/ci.yml`: tambahkan `tests/test_ultra_slim.py` ke perintah `python3 -m unittest`.
- `.github/workflows/release.yml`:
  - Masukkan `scripts/shrink-shell32-icons.py` ke `WINE_INPUT_HASH`.
  - Pastikan `python3` ada di `Install Ubuntu 22.04 Clang-23 + Wine build dependencies` pada job `build-wine`.
  - Pastikan `scripts/prune-wow64.py` & `scripts/trim-wine-nls.py` ikut tereksekusi otomatis lewat `./scripts/package-runner.sh` (`python3` sudah terinstal di `package-and-release`).

- [ ] **Step 5: Jalankan sintaks check, unit tests, Rust tests, clippy, dan packaging smoke test**

Run:
```bash
for f in scripts/*.sh packaging/arch/PKGBUILD tests/*.sh; do bash -n "$f"; done
python3 -m unittest tests/test_rules_bundle.py tests/test_trim_icudt.py tests/test_e2e_games_script.py tests/test_ultra_slim.py -v
cargo test
cargo clippy --all-targets -- -D warnings
bash tests/packaging_smoke.sh
```
Expected: semua exit `0`, 0 warning clippy, `packaging_smoke.sh: ALL CHECKS PASSED`.

- [ ] **Step 6: Commit Task 4**

```bash
git add scripts/build-wine.sh scripts/package-runner.sh tests/packaging_smoke.sh .github/workflows/ci.yml .github/workflows/release.yml
git commit -m "feat(ultra-slim): wire Micro-WoW64, shell32 icons, NLS trim, and wave-3 Wine modules"
```

---

### Task 5: Rebuild Lokal di Worktree, Verifikasi Prefix & Laporan Ukuran

**Files:**
- Tidak ada perubahan file yang di-commit (output di `build/` dan `dist/` worktree yang ter-ignore).

- [ ] **Step 1: Siapkan `build/` terisolasi di worktree (tanpa merusak `dist/` branch utama)**

Reuse toolchain dan stage non-Wine dari repo utama lewat symlink di `.worktrees/ultra-slim-exp/build/` (dan `cp -a --reflink=auto` untuk `build/src/wine-cachyos` agar `shrink-shell32-icons.py` tidak menyentuh `build/src/wine-cachyos` repo utama), sambil tetap meng-compile `obj-wine` bersih di `.worktrees/ultra-slim-exp/build` dengan `scripts/build-wine.sh` (icon shrink + 20 modul wave-3). Pastikan `stage/{dxvk,vkd3d,nvapi,icu,shim,gstreamer}` terhubung/tersedia di `.worktrees/ultra-slim-exp/build/stage` tanpa mengubah repo utama.

- [ ] **Step 2: Jalankan `scripts/build.sh --component wine` & `scripts/package-runner.sh` di worktree**

Run:
```bash
./scripts/build.sh --component wine
DOLPHIN_PROTON_REQUIRE_STRIP=1 ./scripts/package-runner.sh
```
Expected: build dan package sukses; `scripts/prune-wow64.py` menyimpan tepat `68` file di `i386-windows/`, `scripts/trim-wine-nls.py` menyimpan tepat `24` file di `share/wine/nls/`.

- [ ] **Step 3: Jalankan audit closure, `proton doctor`, dan fresh-prefix `wineboot -u`**

Run:
- `python3 scripts/prune-wow64.py --verify-closure dist/dolphin-proton-0.3.0/files/lib/wine/i386-windows` → tidak ada missing deps (atau catat bila ada warning).
- `dist/dolphin-proton-0.3.0/proton doctor` → semua `[OK]`, `0 [FAIL]`.
- `wineboot -u` di `/tmp/dolphin-proton-ultra-slim-boot-check` (lalu hapus `/tmp/dolphin-proton-ultra-slim-boot-check`) → `rc=0`, `0` error `setupapi`, `NlsFiles`, `find_forwarded_export`, atau `IRegistrar`.

- [ ] **Step 4: Ukur & laporkan perbandingan ukuran (`v0.2.4` vs `v0.3.0` Opsi 2 vs Ultra-Slim)**

Ukur unpacked per komponen (`x86_64-windows`, `i386-windows`, `share/wine`, `icu`, `gstreamer`, dll.) serta ukuran tarball `.tar.zst -19`, dan laporkan kepada user.

- [ ] **Step 5: Berhenti dan tunggu instruksi user untuk uji E2E**

Jangan menjalankan `scripts/e2e-games-test.py` atau uji masuk world WuWa sebelum user meminta secara eksplisit.
