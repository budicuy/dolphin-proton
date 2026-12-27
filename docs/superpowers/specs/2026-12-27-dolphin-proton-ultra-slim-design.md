# Desain Ultra-Slim Dolphin Proton (Micro-WoW64 & Asset Trim)

- **Tanggal:** 2026-12-27
- **Status:** Menunggu Persetujuan
- **Branch / Worktree:** `exp/ultra-slim-wow64` (`.worktrees/ultra-slim-exp`)
- **Repositori:** `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`
- **Basis:** `feat/deep-trim-size-optimization` (`141503b`, lanjutan dari [2026-12-27-dolphin-proton-deep-trim-design.md](2026-12-27-dolphin-proton-deep-trim-design.md))

## 1. Latar Belakang, Bukti Empiris Spike & Tujuan

Setelah **Opsi 2 (Deep Trim)** pada `v0.3.0` (`0e16655`), ukuran runner turun dari `387.81 MiB` unpacked / `62.61 MiB` `.tar.zst` (`v0.2.4`) menjadi **`215.81 MiB` unpacked / `42.57 MiB` `.tar.zst`**. Sisa penyumbang ukuran terbesar adalah:

| Komponen | Unpacked (MiB) | `zstd -19` (MiB) | Catatan |
| --- | ---: | ---: | --- |
| `wine/x86_64-windows` | 77.61 | 12.67 | `shell32.dll` `8.52 MiB` (`7.87 MiB` hanya `.rsrc` ikon) |
| `wine/i386-windows` (WoW64) | 73.13 | 11.93 | `510` file; `shell32.dll` `8.46 MiB` (`7.87 MiB` `.rsrc`) |
| `wine/icu` | 14.50 | 5.62 | Sudah dipangkas (`icudt68.dll` 302 item) |
| `gstreamer` + static FFmpeg | 15.60 | 4.72 | Sudah minimal decode-only (`--disable-everything`) |
| `files/share/wine` (NLS) | 10.81 | 1.78 | `76` file `.nls` (`9.85 MiB`) |
| `wine/x86_64-unix` | 7.57 | 1.89 | Host Unix `.so` (`-O2` + ThinLTO) |
| DXVK + VKD3D + NVAPI | 14.95 | 4.08 | `d3d11`, `dxgi`, `d3d12`, `d3d12core`, `nvapi64` |
| `files/bin` + `proton` + meta | 1.63 | 0.60 | Rust launcher, `wine`, `wineserver`, licenses |

### Bukti Empiris Eksperimen WoW64 pada Wuthering Waves (`AkiWorld_WP`)

Hasil scan seluruh 14 game + runtime Dolphin Launcher menunjukkan tidak ada biner game/ACE 32-bit yang dijalankan saat bermain (seluruh file di `AntiCheatExpert/` WuWa adalah 64-bit). Namun serangkaian uji fresh-prefix pada WuWa membuktikan bahwa `i386-windows` **tidak dapat dihapus 100%**, melainkan **dapat dipangkas menjadi closure minimal 68 file**:

| Skenario Uji | `i386-windows` | Hasil | Waktu | Baris Log | Temuan Utama |
| --- | ---: | --- | ---: | ---: | --- |
| Full `v0.3.0` (`inotify` trace) | 510 file (`73.13 MiB`) | **PASS** | `181.2s` | `21,800` | `wow64.dll`/`wow64cpu.dll`/`wow64win.dll` + tepat 32 DLL `syswow64` hanya dibuka di `0.3s`; `0` file dibuka setelah `0.3s` (termasuk saat masuk `AkiWorld_WP`). |
| Tanpa `i386-windows` | 0 file (`0 MiB`) | **FAIL** (`rc=5`) | `103.3s` | `13,293` | `syswow64\rundll32.exe` gagal (`c0000135`) saat boot; ACE keluar `rc=5` di `AkiWorld_WP`. |
| Micro-WoW64 33 file (tanpa transitive closure) | 33 file (`19.97 MiB`) | **FAIL** (`rc=5`) | `102.4s` | `13,390` | `bootstrap.log` gagal: `cryptbase.SystemFunction036` tidak ditemukan & `IRegistrar: 80004002`. |
| 0 `i386-windows` + 32 stub PE32 kosong (`1 KiB`) | 0 file di runner | **FAIL** (`rc=5`) | `86.1s` | `13,341` | Tidak ada error Wine baru, tetapi ACE tetap keluar `rc=5` saat `AkiWorld_WP`. |
| **Micro-WoW64 closure lengkap (68 file)** | **68 file (`25.59 MiB`)** | **PASS** | **`185.9s`** | **`22,086`** | `bootstrap.log` 51 baris bersih (0 error `find_forwarded_export`/`IRegistrar`/`failed to start`); masuk penuh ke `AkiWorld_WP` (`WorldDoneStart`, kamera `LockOn` aktif), 0 `rc=5`. |

**Tujuan:** Merampingkan `dolphin-proton` lebih jauh ke target **`~145–152 MiB` unpacked / `~31–34 MiB` `.tar.zst`** (hemat **`~65–70 MiB` raw** tambahan; total turun **~61–62% raw / ~46–50% tarball** dibandingkan `v0.2.4` `387.81 MiB` / `62.61 MiB`) tanpa mengorbankan stabilitas 14 game 64-bit DX11/DX12 dan WuWa ACE.

## 2. Pendekatan yang Dipertimbangkan

1. **Pendekatan 1 — Hapus Total WoW64 + Stub `SysWOW64`:** ditolak oleh bukti empiris. Baik 0 `i386-windows` maupun 32 stub PE32 kosong (`1 KiB`) tetap menghasilkan crash `rc=5` di `AkiWorld_WP`.
2. **Pendekatan 2 — Micro-WoW64 Saja (68 file):** aman dan membuang `442` file / `47.54 MiB` dari `i386-windows`, tetapi menyisakan `~15.7 MiB` ikon desktop `shell32.dll`, `~3.9 MiB` codepage NLS jadul, dan `~1 MiB` utilitas non-game (`cards.dll`, `dplaysvr.exe`, dll.).
3. **Pendekatan 3 — Ultra-Slim 2 Fase (Dipilih):** menggabungkan **Micro-WoW64 closure 68 file (Fase 1)** dengan **pemangkasan aset non-kode 64-bit & 32-bit (Fase 2)**: ganti ikon desktop `shell32.dll` ke 16×16 monokrom, pangkas `share/wine/nls` tersinkron dengan `wine.inf`, dan matikan 20 modul non-game tersisa.

Dipilih **Pendekatan 3** karena memberi penghematan maksimal yang didukung data spike sambil memisahkan Fase 1 (packaging/allowlist) dan Fase 2 (ikon/NLS/modul) agar mudah diaudit dan di-rollback via env var.

## 3. Batasan, Non-Goals & Anti-Goals

- **Stabilitas wajib:** seluruh 14 game 64-bit DX11/DX12 di Dolphin Launcher serta masuk world WuWa (`AkiWorld_WP`) wajib tetap berfungsi tanpa regresi.
- **Komponen yang tidak disentuh:** `gstreamer` + static FFmpeg, DXVK, VKD3D-Proton, DXVK-NVAPI, ICU 68.2 (sudah dipangkas), dan library Unix `x86_64-unix` (`-O2` + ThinLTO).
- **Utilitas prefix inti tetap dipertahankan di `x86_64-windows`:** `winecfg.exe`, `regedit.exe`, `cmd.exe`, `reg.exe`, `msiexec.exe`, `rundll32.exe`, `explorer.exe`, `wineboot.exe`, `services.exe`, `svchost.exe`, `rpcss.exe`, `winedevice.exe`, `plugplay.exe`, `conhost.exe`, dan `start.exe`.
- **Anti-goals:**
  - Tidak mengubah branch `main` produksi (semua kerja berada di `.worktrees/ultra-slim-exp` / branch `exp/ultra-slim-wow64`).
  - Tidak menimpa runner terpasang (`~/.local/share/dolphin-launcher/runners/Dolphin-Proton/current`) atau prefix game asli.
  - Tidak menjalankan uji E2E penuh 14 game tanpa instruksi eksplisit dari user.
- **Escape hatches (opt-out):**
  - `DOLPHIN_PROTON_FULL_WOW64=1` — melewati pruning `i386-windows`.
  - `DOLPHIN_PROTON_FULL_ICONS=1` — melewati penggantian ikon `shell32.dll`.
  - `DOLPHIN_PROTON_FULL_NLS=1` — melewati pemangkasan `share/wine/nls` dan `wine.inf`.

## 4. Rincian Desain (2 Fase, 4 Pilar)

### Fase 1 — Micro-WoW64 Allowlist (`scripts/prune-wow64.py`, `scripts/package-runner.sh`)

- Membuat helper `scripts/prune-wow64.py` (Python 3 stdlib) yang memangkas `<runner>/files/lib/wine/i386-windows/` agar **hanya** menyimpan **68 file** allowlist hasil trace `inotify` + transitive closure PE imports & forwarded exports:
  ```text
  advapi32.dll, advpack.dll, apisetschema.dll, atl100.dll, bcrypt.dll,
  cabinet.dll, cfgmgr32.dll, combase.dll, comctl32.dll, comdlg32.dll,
  coml2.dll, crypt32.dll, cryptbase.dll, cryptnet.dll, cryptsp.dll,
  cryptui.dll, dbghelp.dll, dhcpcsvc.dll, difxapi.dll, dinput8.dll,
  dnsapi.dll, explorer.exe, gdi32.dll, gdiplus.dll, hid.dll,
  imagehlp.dll, imm32.dll, iphlpapi.dll, kernel32.dll, kernelbase.dll,
  mlang.dll, mpr.dll, msacm32.dll, msctf.dll, msvcrt.dll,
  netapi32.dll, netutils.dll, normaliz.dll, nsi.dll, ntdll.dll,
  ole32.dll, oleaut32.dll, opencl.dll, propsys.dll, psapi.dll,
  rpcrt4.dll, rundll32.exe, sechost.dll, secur32.dll, setupapi.dll,
  shcore.dll, shell32.dll, shlwapi.dll, sspicli.dll, ucrtbase.dll,
  urlmon.dll, user32.dll, userenv.dll, version.dll, win32u.dll,
  windowscodecs.dll, winewayland.drv, winex11.drv, wininet.dll,
  winmm.dll, wintrust.dll, wldap32.dll, ws2_32.dll
  ```
- **Kontrak perilaku:**
  - Gagal keras (exit non-zero) bila ada file wajib di allowlist tidak ditemukan di `i386-windows/`.
  - Menyediakan opsi `--verify-closure` (memakai `llvm-readobj --coff-imports --coff-exports` bila tersedia) untuk mendeteksi jika upgrade `wine-cachyos` di masa depan memunculkan dependensi impor/forward baru di luar allowlist.
  - Dipanggil oleh `scripts/package-runner.sh` setelah menyalin `i386-windows/` (dilewati bila `DOLPHIN_PROTON_FULL_WOW64=1`).
- **Estimasi penghematan:** **`-47.54 MiB` raw** (`73.13` → `25.59 MiB`, 442 file dibuang).

### Fase 2A — Shrink Ikon Desktop `shell32.dll` (`scripts/shrink-shell32-icons.py`, `scripts/build-wine.sh`)

- Di sumber `wine-cachyos`, `dlls/shell32/resources/` memiliki `44` file `.ico` multi-resolusi (total `.rsrc` `shell32.dll` ~`7.87 MiB` per arsitektur, `.text` hanya `~284 KiB`).
- Membuat helper `scripts/shrink-shell32-icons.py` (Python 3 stdlib) yang mengganti seluruh `*.ico` di `$WINE_SRC/dlls/shell32/resources/` dengan **ikon valid 16×16 1-bit monokrom** berukuran **`198` byte** (header ICONDIR + ICONDIRENTRY + BITMAPINFOHEADER + palette 2 warna + XOR/AND mask).
- Semua ID resource `IDI_SHELL_*` tetap utuh sehingga pemanggilan `LoadIcon`/`ExtractIcon` oleh aplikasi atau `explorer.exe` tetap berhasil tanpa error.
- Dipanggil di `scripts/build-wine.sh` tepat sebelum `make` (dilewati bila `DOLPHIN_PROTON_FULL_ICONS=1`).
- `STAMP_KEY` di `scripts/build-wine.sh` di-bump (termasuk status flag `FULL_ICONS`), dan `scripts/shrink-shell32-icons.py` ditambahkan ke input hash build Wine di `.github/workflows/release.yml` (bersama `scripts/prune-wow64.py` dan `scripts/trim-wine-nls.py` pada langkah packaging/hash relevan).
- **Estimasi penghematan:** **`~-15.6 MiB` raw** (`~7.8 MiB` di `x86_64-windows/shell32.dll` + `~7.8 MiB` di `i386-windows/shell32.dll`).

### Fase 2B — Trim `share/wine/nls` + Sinkronisasi `wine.inf` (`scripts/trim-wine-nls.py`, `scripts/package-runner.sh`)

- Membuat helper `scripts/trim-wine-nls.py` (Python 3 stdlib) yang memangkas `<runner>/files/share/wine/nls/` dari `76` file (`9.85 MiB`) ke **24 file inti**:
  - **8 tabel inti Unicode/locale:** `sortdefault.nls`, `locale.nls`, `l_intl.nls`, `normidna.nls`, `normnfc.nls`, `normnfd.nls`, `normnfkc.nls`, `normnfkd.nls`.
  - **16 codepage Windows/OEM/ASCII/Latin/CJK/SEA/Cyrillic:** `c_437.nls`, `c_850.nls`, `c_866.nls`, `c_874.nls`, `c_932.nls`, `c_936.nls`, `c_949.nls`, `c_950.nls`, `c_1250.nls`, `c_1251.nls`, `c_1252.nls`, `c_1254.nls`, `c_1258.nls`, `c_20127.nls`, `c_28591.nls`, `c_28605.nls`.
- Membuang **52** codepage EBCDIC/Mac/DOS/ISO lawas (`c_037`, `c_500`, `c_708`, `c_720`, `c_737`, `c_775`, `c_852..865`, `c_869`, `c_875`, `c_1026`, `c_1361`, `c_10000..10082`, `c_1253`, `c_1255..1257`, `c_20866`, `c_20932`, `c_20949`, `c_21866`, `c_28592..28599`, `c_28603`).
- Menghapus entri file yang dibuang dari section `[NlsFiles]` pada `<runner>/files/share/wine/wine.inf` dan memvalidasi bahwa **setiap** entri `[NlsFiles]` yang tersisa benar-benar ada di `files/share/wine/nls/` (gagal keras bila tidak sinkron, agar `wineboot -u` tidak pernah mengeluarkan error file hilang).
- Dipanggil di `scripts/package-runner.sh` (dilewati bila `DOLPHIN_PROTON_FULL_NLS=1`).
- **Estimasi penghematan:** **`~-3.9 MiB` raw** (`9.85` → `~5.95 MiB`).

### Fase 2C — Gelombang 3 Modul Non-Game Wine (`scripts/build-wine.sh`)

Menambahkan 20 modul non-game tersisa ke array `WINE_DISABLED_MODULES`:

```text
enable_cards=no enable_dplaysvr=no enable_dpnsvr=no enable_dpvsetup=no
enable_aspnet_regiis=no enable_dotnetfx35=no enable_ngen=no enable_belauncher=no
enable_msidb=no enable_unlodctr=no enable_setx=no enable_attrib=no
enable_arp=no enable_certutil=no enable_icinfo=no enable_runas=no
enable_regini=no enable_winver=no enable_taskmgr=no enable_control=no
```

*(Catatan keputusan desain: `winecfg.exe` dan `regedit.exe` sengaja tetap dipertahankan karena berguna untuk troubleshooting prefix dan terdaftar sebagai utilitas inti pada desain Opsi 2.)*

- **Estimasi penghematan:** **`~-1.0 MiB` raw** (sebagian besar di `x86_64-windows`, tidak ada yang masuk allowlist 68 file `i386-windows`).

### Estimasi Total Hasil Akhir

| Komponen | `v0.2.4` | `v0.3.0` (Opsi 2) | Estimasi Ultra-Slim |
| --- | ---: | ---: | ---: |
| `wine/x86_64-windows` | 160.46 MiB | 77.61 MiB | ~68.8 MiB |
| `wine/i386-windows` | 144.56 MiB | 73.13 MiB | ~17.7 MiB |
| `files/share/wine` | 10.81 MiB | 10.81 MiB | ~6.9 MiB |
| Komponen lain (ICU, GST, DXVK, VKD3D, NVAPI, Unix, bin, proton) | 71.98 MiB | 54.26 MiB | ~54.3 MiB |
| **Total Unpacked** | **387.81 MiB** | **215.81 MiB** | **~147–152 MiB** |
| **Total `.tar.zst -19`** | **62.61 MiB** | **42.57 MiB** | **~31–34 MiB** |

## 5. Rencana Verifikasi & CI

- **Unit test Python baru `tests/test_ultra_slim.py`** (ditambahkan ke `.github/workflows/ci.yml`):
  - `prune-wow64.py`: menyisakan tepat 68 file allowlist, menghapus file di luar allowlist, gagal keras bila file wajib hilang.
  - `shrink-shell32-icons.py`: menulis ICO 16×16 1-bit valid (`198` byte), header `00 00 01 00 01 00`, dimensi 16×16, tidak menyentuh file non-`.ico`.
  - `trim-wine-nls.py`: menyisakan tepat 24 file NLS inti, menghapus codepage non-target dari folder `nls/` **dan** dari section `[NlsFiles]` di `wine.inf`, gagal keras bila ada entri `[NlsFiles]` yang tidak ada di disk.
- **`tests/packaging_smoke.sh`**: tambahkan verifikasi bahwa `i386-windows/` hanya berisi subset allowlist, `cards.dll` tidak ada, `c_037.nls` tidak ada dan tidak tercantum di `[NlsFiles]` `wine.inf`.
- **Checks & build lokal (di worktree `.worktrees/ultra-slim-exp`):**
  - `cargo test` dan `cargo clippy --all-targets -- -D warnings`.
  - `python3 -m unittest tests/test_rules_bundle.py tests/test_trim_icudt.py tests/test_e2e_games_script.py tests/test_ultra_slim.py -v`.
  - Rebuild Wine + package di worktree, `proton doctor` keluar `0` tanpa `[FAIL]`.
  - `wineboot -u` di fresh prefix sementara (0 error `setupapi`, `NlsFiles`, `find_forwarded_export`, `IRegistrar`).
  - Laporan perbandingan ukuran unpacked dan `.tar.zst` per komponen.
- **Uji E2E penuh 14 game & uji masuk world WuWa:** **menunggu instruksi eksplisit dari user** setelah build selesai (tidak dijalankan otomatis).

## 6. Keputusan Desain yang Diserahkan ke Builder

- Format detail CLI (`--dry-run`, flag path input/output) pada `scripts/prune-wow64.py`, `scripts/shrink-shell32-icons.py`, dan `scripts/trim-wine-nls.py`, selama masing-masing script murni Python 3 stdlib dan tetap punya kontrak gagal-keras saat validasi tidak lolos.
- Penempatan pasti baris `STAMP_KEY` di `scripts/build-wine.sh` (pastikan hash/flag `DOLPHIN_PROTON_FULL_ICONS` masuk ke `STAMP_KEY` agar toggle env var otomatis memicu rebuild).
- Reuse `build/` cache yang sudah ada atau build terpisah di worktree selama tidak merusak `dist/` pada branch `feat/deep-trim-size-optimization` utama sebelum hasil diverifikasi.
