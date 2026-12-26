# Desain Deep Trim Dolphin Proton (Opsi 2)

- **Tanggal:** 2026-12-27
- **Status:** Disetujui
- **Repositori:** `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`

## Latar Belakang & Tujuan

Hasil audit paket runner lokal `dist/dolphin-proton-0.2.4` (yang sudah menyertakan bundle GStreamer + FFmpeg statis seperti `v0.3.0`) menunjukkan total ukuran **387.81 MiB unpacked** dan **62.61 MiB terkompresi (`tar.zst -19`)**:

| Komponen | Unpacked (MiB) | % Unpacked | `zstd -19` (MiB) |
| --- | ---: | ---: | ---: |
| `wine/x86_64-windows` | 160.46 | 41.4% | 21.63 |
| `wine/i386-windows` (WoW64) | 144.56 | 37.3% | 19.09 |
| ICU 68.2 (`icudt68`/`icuin68`/`icuuc68`) | 32.16 | 8.3% | 9.43 |
| GStreamer + static FFmpeg | 15.60 | 4.0% | 4.72 |
| `wine/share` (NLS) | 10.81 | 2.8% | 1.79 |
| DXVK (`d3d11`, `dxgi`) | 7.82 | 2.0% | 1.97 |
| `wine/x86_64-unix` | 7.64 | 2.0% | 1.90 |
| VKD3D-Proton (`d3d12`, `d3d12core`) | 5.47 | 1.4% | 1.65 |
| DXVK-NVAPI (`nvapi64`) | 1.66 | 0.4% | 0.46 |
| `wine/bin` (`wine`, `wineserver`) | 0.93 | 0.2% | 0.31 |
| Proton launcher (Rust) | 0.63 | 0.2% | 0.27 |
| Metadata & licenses | 0.07 | 0.0% | 0.02 |

Selain itu, job `package-and-release` di `.github/workflows/release.yml` tidak menginstal `binutils-mingw-w64-x86-64` (`x86_64-w64-mingw32-strip`), sehingga langkah strip PE di `scripts/package-runner.sh` dilewati secara diam-diam saat rilis CI (~22 MiB unpacked simbol tersisa).

**Tujuan:** Merampingkan `dolphin-proton` ke target **~245–270 MiB unpacked** / **~42–46 MiB `.tar.zst`** (~30–35% lebih kecil di tarball) untuk kebutuhan game 64-bit DX11/DX12 di `dolphin-launcher` dengan tetap menjaga stabilitas penuh.

## Pendekatan yang Dipertimbangkan

1. **Opsi 1 — Safe Precision Trim:** hanya memangkas modul non-gaming Wine dan memperbaiki strip PE di CI (~295–310 MiB unpacked / ~54–56 MiB tarball). Tidak menyentuh ICU (15% tarball).
2. **Opsi 2 — Deep Trim (Dipilih):** Opsi 1 + trim data paket `icudt68.dll` ke locale kanonis game/OS + kompilasi Wine PE 64-bit dengan `-Os` (~245–270 MiB unpacked / ~42–46 MiB tarball). Mengurangi dua penyumbang ukuran terbesar secara deterministik dengan risiko regresi rendah.
3. **Opsi 3 — Extreme Barebone (Ditunda):** Opsi 2 + allowlist minimal `i386-windows` + menghapus `wined3d`/`opengl32` (~140–170 MiB unpacked / ~27–33 MiB tarball). Ditunda sampai Opsi 2 terbukti stabil.

## Batasan & Non-Goals

- **WoW64 (`i386-windows` / `SysWOW64`) wajib dipertahankan:** pada `v0.1.0`, build 64-bit murni membuat Wuthering Waves (AntiCheatExpert / ACE) force-close dengan exit code `5` saat world loading (`a930ccf`).
- **Transitive hard imports Wine hasil audit `Makefile.in` wajib dijaga:**
  - `d3d10_1` & `d3d10core` (di-import keras oleh `d2d1` untuk Chromium/CEF/WebView2).
  - `d3d9` (di-import keras oleh `evr` untuk Media Foundation; `evr` di-delay-import oleh `mf`).
  - `d3dcompiler_*`, `wined3d`, `opengl32` (shader compiler & fallback WebView/CEF).
  - `wininet`, `urlmon`, `winhttp`, `schannel`, `crypt32`, `wintrust` (login/WebView/AC/patch HSR).
  - `winspool.drv`, `compstui`, `odbccp32`, `msi` (hard dependency internal).
  - `rasapi32` (hard import `AntiCheatExpert/ACE-Base64.dll` di WuWa, NTE, PGR, Silver Palace, dan Stella Sora) serta `odbc32` (delay import `mfc140u.dll` di WuWa dan PGR).
  - Utilitas inti prefix: `winecfg.exe`, `regedit.exe`, `cmd.exe`, `reg.exe`, `msiexec.exe`, `rundll32.exe`, `explorer.exe`, `wineboot.exe`, `services.exe`, `svchost.exe`, `rpcss.exe`, `winedevice.exe`, `plugplay.exe`, `conhost.exe`, `start.exe`.
- **GStreamer + static FFmpeg tidak diubah** (sudah minimal decode-only, 15.60 MiB raw / 4.72 MiB zstd).
- **Performa render tetap `-O2` + ThinLTO:** Wine Unix (`x86_64-unix`), DXVK, VKD3D-Proton, dan NVAPI tidak diubah ke `-Os`.
- **Kontrak `dolphin-launcher` tetap utuh:** seluruh path `REQUIRED_PROTON_RUNTIME_FILES` (`bootstrap.rs`), `dolphin-native.json`, metadata VDF Steam/Heroic, dan `proton doctor`.

## Rincian Desain (4 Pilar)

### 1. Trim Data ICU 68.2 (`scripts/trim-icudt.py`, `scripts/build-icu.sh`, `scripts/build.sh`)
- `icuuc68.dll` dan `icuin68.dll` tetap memakai biner resmi MSVC 68.2 (100% kompatibel ABI Windows/.NET/Sharphereal).
- `icudt68.dll` hanya mengekspor satu simbol data (`icudt68_dat` @ ordinal 1, RVA `0x1000`) yang membungkus paket `UData CmnD` (`icudt68l/*`, 3.823 item / 27.24 MiB).
- `scripts/trim-icudt.py` (stdlib Python 3) mengekstrak `.rdata` dari `icudt68.dll` resmi, memfilter item ke ~302 item (~9.6 MiB raw / ~3.9 MiB `zstd -19`), mengurutkan ulang TOC secara ketat berdasarkan byte ASCII (wajib untuk binary search `strcmp` ICU), menjaga alignment 16-byte relatif terhadap `toc_off`, dan menulis `icudt68l.dat`.
- Dipertahankan: semua tabel biner inti (`*.icu`, `*.nrm`, `*.spp`, `*.cfu`), metadata non-locale root (`supplementalData.res`, `zoneinfo64.res`, `windowsZones.res`, dll.), locale kanonis (`root`, `pool`, `res_index`, `en`/`en_US`/`en_GB`/`en_001`/`en_150`/`en_US_POSIX`, `id`/`in`, `ja`, `zh`/`zh_CN`/`TW`/`HK`/`SG`/`Hans`/`Hant`, `ko`, `de`, `fr`, `es`/`es_419`, `pt`/`pt_BR`/`pt_PT`, `ru`, `vi`, `th`), `brkitr/*.brk` serta `brkitr/*.dict` (dependensi wajib `brkitr/root.res` untuk keamanan `ubrk_open` dan integritas `icupkg -l`), serta converter Windows/ISO/CJK/UTF termasuk `ibm-1373` (dependensi `ibm-950`/`windows-950`).
- Dibuang: `translit/*`, `rbnf/*`, converter EBCDIC/IBM jadul, dan >400 locale non-target.
- `scripts/build-icu.sh` mengemas ulang `icudt68l.dat` menjadi PE DLL `icudt68.dll` via `x86_64-w64-mingw32-clang` (`icudt68_dat @1 DATA`, zero DLL imports) dengan escape hatch `DOLPHIN_PROTON_FULL_ICU=1`.

### 2. Wine Build Trim & `-Os` 64-bit PE (`scripts/build-wine.sh`)
- `x86_64_CFLAGS` diubah dari `-O2` ke `-Os` (selaras dengan `i386_CFLAGS`), sementara `CFLAGS`/`CXXFLAGS`/`LDFLAGS` Unix tetap `-O2 -flto=thin`.
- Flag `./configure` tambahan: `--disable-win16`, `--without-piper`, `--without-vosk`, `--without-gssapi`, `--without-gettext`, `--without-xinerama`, `--without-xxf86vm`.
- Menonaktifkan modul non-gaming melalui array `WINE_DISABLED_MODULES` (`enable_<mod>=no`):
  - DX1–10 legacy (`d3d8`, `d3d8thk`, `d3dx9_24..43`, `d3dx10_33..43`, `d3drm`, `d3dim`, `d3dim700`, `d3dxof`, `ddraw`, `ddrawex`, `amstream`, `dxdiagn`, `dplay*`, `dpn*`, `dpvoice`, `dpwsockx`, `dmusic`, `dm*`, `dswave`).
  - IE / MSHTML / ActiveX / Help (`mshtml`, `mshtml_tlb`, `npmshtml`, `ieframe`, `iexplore`, `jscript`, `vbscript`, `hhctrl_ocx`, `hh`, `winhlp32`, `shdocvw`, `shdoclc`, `itss`, `itircl`, `inetcomm`, `actxprxy`).
  - Desktop GUI apps & debugger (`winedbg`, `wordpad`, `winemine`, `clock`, `progman`, `oleview`, `winefile`, `notepad`, `write`, `wmplayer`, `winemenubuilder`, `mshta`, `view`, `eject`, `uninstaller`, `dxdiag`, `msinfo32`, `dism`, `powershell`, `wscript`, `cscript`, `spoolsv`, `termsv`, `wevtutil`, `wmic`, `wusa`, `presentationfontcache`, `regasm`, `regsvcs`, `sdbinst`, `secedit`, `mofcomp`, `lodctr`, `pnputil`, `icacls`, `fsutil`).
  - Print/Scan/Fax/Telephony/Smartcard/Speech/ODBC/MAPI (`spoolss`, `localspl`, `printui`, `xpsprint`, `xpssvcs`, `sane_ds`, `twain_32`, `sti`, `tapi32`, `rasdlg`, `snmpapi`, `inetmib1`, `winscard`, `ctapi32`, `sapi`, `msdasql`, `msado15`, `mapi32`, `winemapi`, `irprops_cpl`; `rasapi32` dan `odbc32` dipertahankan).
  - Tema (`light_msstyles`, hemat 14.47 MiB raw).
  - **Gelombang 2 (133 modul tambahan hasil scan PE 14 game + runtime launcher, 0 hard import di semua game & internal Wine):**
    - Legacy MSVC VC6–VC2013 & ATL (`crtdll`, `msvcrtd`, `msvcirt`, `msvcrt20/40`, `msvcp60/70/71/80/100/110/120*`, `msvcr70/71/80/100/110/120*`, `vcomp*`, `atl`/`atl80`/`atl90`/`atl110`; menjaga `atl100` untuk `setupapi` `IRegistrar` saat `wineboot`, serta `msvcp90`/`msvcr90`/`140*`/`msvcrt`/`ucrtbase`).
    - Legacy XACT & XAudio2 lama (`xactengine2_0..3_7`, `xaudio2_0..2_6`, `x3daudio1_0..1_6`, `xapofx1_1..1_4`; menjaga `xaudio2_7/8/9`, `x3daudio1_7`, `xapofx1_5`).
    - Legacy `d3dcompiler_33..42/46`, `d3dx11_42/43`, `d3d10` (menjaga `d3dcompiler_43`/`47`, `d3d10_1`, `d3d10core`).
    - Legacy DirectShow & Codec/MCI (`quartz`, `qedit`, `qasf`, `qdvd`, `qcap`, `mp3dmod`, `devenum`, `l3codeca.acm`, `imaadp32.acm`, `msg711.acm`, `msgsm32.acm`, `msadp32.acm`, `wmphoto`, `mci*`, `msvidc32`, `msrle32`, `iccvid`, `midimap`; menjaga `msdmo` untuk `winegstreamer`).
    - Legacy Print PS, Old XML, Old Input, CLI & CPL (`wineps.drv`, `msxml`/`2`/`4`, `dinput`, `xinput1_1`/`1_2`, CLI Windows non-inti & `appwiz`/`desk`/`inetcpl`/`joy.cpl`; menjaga `winspool.drv`, `msxml3`/`6`, `dinput8`, `xinput1_3`/`1_4`/`9_1_0`).
- Bump `STAMP_KEY` agar rebuild Wine otomatis terpicu.

### 3. Fix PE Stripping, Pruning `winedbg.exe`, & CI (`scripts/package-runner.sh`, `.github/workflows/release.yml`, `.github/workflows/ci.yml`)
- Hapus `x86_64-windows/winedbg.exe` bersama `i386-windows/winedbg.exe`.
- Resolusi strip PE memakai `x86_64-w64-mingw32-strip` dengan fallback `llvm-strip`, plus error tegas bila `DOLPHIN_PROTON_REQUIRE_STRIP=1` dan tidak ada tool strip.
- `release.yml`: tambahkan `scripts/trim-icudt.py` ke `WIN_DLLS_INPUT_HASH`, `python3` di `build-windows-dlls`, `binutils-mingw-w64-x86-64` di `package-and-release`, dan `DOLPHIN_PROTON_REQUIRE_STRIP: '1'`.
- `ci.yml`: tambahkan `binutils-mingw-w64-x86-64` dan jalankan `tests/test_trim_icudt.py`.
- `tests/packaging_smoke.sh`: tambahkan dummy `winedbg.exe` 32/64-bit dan pastikan `winedbg.exe`, `light.msstyles`, dan `*.dll16` tidak ada di hasil paket.

### 4. Verifikasi & Kriteria Selesai
- `python3 -m unittest tests/test_rules_bundle.py tests/test_trim_icudt.py -v` lulus 100%.
- `cargo test`, `cargo clippy --all-targets -- -D warnings`, dan `bash tests/packaging_smoke.sh` lulus 100%.
- Rebuild penuh lokal (`./scripts/build.sh --component icu`, `./scripts/build.sh --component wine`, `./scripts/package-runner.sh`).
- `dist/dolphin-proton-0.3.0/proton doctor` keluar 0 tanpa `[FAIL]`.
- `wineboot -u` di prefix sementara baru sukses dan menyalin semua DLL wajib serta `syswow64/ntdll.dll`.
- Uji runtime Windows x64 `LoadLibraryA("icuuc68.dll")` / `icuin68.dll` (`u_init_68`, `ucnv_open_68`, `ucol_open_68`) sukses di bawah runner hasil build.
- Laporan perbandingan ukuran unpacked & `.tar.zst` sebelum vs sesudah per komponen.
