# Dolphin Proton — Roadmap Pure Native Rust (Lightest → 100% Bebas Wine)

**Goal:** Pure native Rust — membuang seluruh komponen C Wine secara permanen, dengan fokus utama pada **performa & low latency** (frame-pacing, input latency, IPC/syscall overhead) sambil memangkas ukuran paket bila memungkinkan.

**Target Kompatibilitas Wajib (tidak boleh regresi):**
- **14 game aktif:** `zzz`, `hi3`, `genshin`, `silver_palace`, `hsr`, `gfl2`, `pgr`, `aniimo`, `stella_sora`, `arknights`, `wuwa`, `endfield`, `nte`, `petit_planet`
- **API & runtime:** DX11 (DXVK), DX12 (VKD3D-Proton), NVAPI opt-in, Wayland, `/dev/ntsync`
- **Anti-cheat:** `ACE` (WuWa), `HoYoProtect` (Genshin/HSR/ZZZ/HI3), `sdkguard32` (GFL2/Aniimo)
- **Webview login & in-game:** `KRWebClient`/`KRWebRender` (WuWa/PGR), `ZFGameBrowser` (HSR/Genshin)

---

## Posisi Baseline Saat Ini (`exp/phase2-rust-unixlib` @ `4b9cc32`, pasca Fase 2 Selesai — menunggu merge)

### Sudah 100% Native Rust / Non-Wine (Selesai)
- [x] `proton` CLI runner (`target/release/dolphin-proton`), cold prefix bootstrapper (`seed.bin.zlib`, `316,9 KiB` / `324,458 B`, default `DOLPHIN_PROTON_GENERATE_SEED=1`, 0 panggilan `wineboot.exe`)
- [x] 3 Win32 PE64 game bridges di `files/bin/win32/` (`dolphin-endfield-bridge.exe`, `dolphin-silver-palace-bridge.exe`, `dolphin-xxmi-bridge.exe`) + `steam.exe` shim
- [x] **59 PE64 Rust `#![no_std]` (`0,49 MiB` / `516,096 B` stripped; `58` `.dll`/`.ax` + `steam.exe`):** `wined3d`, `opengl32`, `version`, `xinput1_3`, `xinput1_4`, `xinput9_1_0`, `xinputuap`, `msxml3`, `msxml6`, `oledb32`, `msdaps`, `msisip`, `mfh264enc`, `l3codecx`, `mfwmaaec`, `wmvdecod`, `wmadmod`, `mfasfsrcsnk`, `avicap32`, `difxapi`, `sensapi`, `wevtsvc`, `icmp`, `normaliz`, `security`, `sfc`, `wmi`, `usp10`, `lz32`, `shfolder`, `iprop`, `psapi`, `audioses`, `mferror`, `bcryptprimitives`, `msimg32`, `avrt`, `atlthunk`, `nsi`, `dwmapi`, `powrprof`, `cryptbase`, `userenv`, `wtsapi32`, `hid`, `pdh`, `d2d1`, `evr`, `cryptui`, `wldap32`, `mscms`, `dsound`, `cfgmgr32`, `propsys`, `bcrypt`, `iphlpapi`, `winmm`, `shlwapi` *(+ `steam.exe`)*
- [x] **15 ELF Unixlib Rust `#![no_std]` (`361,816 B` / `353,3 KiB`, `DT_NEEDED <= {libc.so.6}`, max `GLIBC <= 2.34`):** `crypt32.so`, `dnsapi.so`, `ws2_32.so`, `winspool.so`, `amd_ags_x64.so`, `msv1_0.so`, `mmdevapi.so`, `wineusb.so`, `dwrite.so`, `mountmgr.so`, `secur32.so`, `bcrypt.so`, `nsiproxy.so`, `winebus.so`, `winepipewire.so` *(`winepulse.so` & `winealsa.so` dihapus permanen)*
- [x] **32 PE32 WoW64 stubs export-exact (`0,53 MiB`)** dari generator Python murni (`scripts/shrink-wow64-stubs.py`; 0 binary C Wine 32-bit tersisa)
- [x] **`dolphin-wineserver` Fondasi + Wave 2 (`561 KiB`, opt-in `DOLPHIN_PROTON_RUST_WINESERVER=1`):** codegen 312 opcode / proto v932, wrapper `/dev/ntsync`, proxy `poll()`, engine Registry penuh (13 Registry + 8 handle opcodes), fix Yama `-f` foreground child — **14/14 E2E PASS**

### Sisa Komponen C Wine yang Harus Dibuang Permanen (`Target = 0`)
| Direktori | File Wine Tersisa | Ukuran | Catatan |
|---|---:|---:|---|
| `files/bin/` | 2 | `0,93 MiB` | `wineserver` (`939,2 KiB`), `wine` (`9,9 KiB`) |
| `files/lib/wine/x86_64-unix/` | 10 *(25 total incl. 15 Rust)* | `4,47 MiB` *(C Wine only; `5,044,552 B` total)* | 6 `.so` (`ntdll.so`, `win32u.so`, `winevulkan.so`, `winewayland.so`, `winex11.so`, `winegstreamer.so`) + 4 loader (`wine`, `wine64`, `wine-preloader`, `wine64-preloader`) |
| `files/lib/wine/x86_64-windows/` | 224 *(283 total incl. 59 Rust)* | `38,30 MiB` | 179 `.dll` (+58 Rust incl. `l3codecx.ax`), 17 `.exe` (+`steam.exe`), 20 `.sys`, 4 `.drv`, 2 `.tlb`, 1 `.cpl`, 0 `.ocx`, 0 `.com` |
| `files/share/wine/` | 81 | `6,66 MiB` | 24 NLS (`5,81 MiB`), 56 fonts (`791,9 KiB`), 0 winmd, `wine.inf` (tersinkronisasi) |

*(Total runner unpacked terukur: **`102,144,416 B` / `97,41 MiB`**, termasuk `seed.bin.zlib` `324,458 B` — turun `-21,87 MiB` dari baseline `f92ad4c`; arsip `.tar.zst`: **`25,964,501 B` / `24,76 MiB`**; `shell32.dll`: `1,265,664 B`; `i386-windows`: `32` stubs / `557,568 B`; laporan lengkap: `docs/phase1-full-report.md` & `docs/phase2-full-report.md`.)*

*(Komponen non-Wine terpisah yang tidak termasuk target penghapusan Wine: DXVK `7,82 MiB`, VKD3D-Proton `5,47 MiB`, NVAPI `1,66 MiB`, ICU 68.2 `14,50 MiB`, GStreamer fallback `15,60 MiB` — opsi pengurangan GStreamer tercatat di Fase 4B.)*

---

## Fase 0 — Quick Wins: Pemangkasan Permanen Dead-Weight Wine (`-10 s.d. -15 MiB`, Risiko Terendah)

> Buang dulu file Wine yang tidak pernah dipakai game sebelum menulis kode pengganti apa pun.

- [x] **Shrink ikon `shell32.dll` (`8,52 MiB → 1,21 MiB`, hemat `-7,31 MiB`):** Wine `v11` di-rebuild dengan `shrink-shell32-icons.py` aktif + konflik `c7a7165` diperbaiki (`riched20`, `msftedit`, `avifil32` tetap aktif).
- [x] **Audit & buang permanen `.exe`/`.com` admin/CLI Wine zero-hit (48 → 18 `.exe`, `chcp.com` dihapus = `-31` file):**
  - 30 `.exe` + `chcp.com` dinonaktifkan permanen di `scripts/build-wine.sh` (`winecfg`, `dllhost`, `taskmgr`, `regedit`, `wineconsole`, `tasklist`, `msidb`, `belauncher`, `winepath`, `wuauserv`, `winmgmt`, `taskkill`, `runas`, `winver`, `setx`, `ngen`, `dpvsetup`, `dpnsvr`, `dplaysvr`, `control`, `attrib`, `unlodctr`, `servicemodelreg`, `regini`, `icinfo`, `getminidump`, `dotnetfx35`, `certutil`, `aspnet_regiis`, `arp`, `chcp.com`).
  - `winebrowser.exe` dipertahankan sementara di Ember 3 untuk opsi *Login with system browser* (dirujuk `wine.inf` `[Classes]` untuk `http`/`https`/`mailto`).
  - Runtime core dipertahankan sementara: `services.exe`, `winedevice.exe`, `plugplay.exe`, `svchost.exe`, `rpcss.exe`, `lsass.exe`, `explorer.exe`, `tabtip.exe`, `conhost.exe`, `start.exe`, `cmd.exe`, `reg.exe`, `regsvr32.exe`, `rundll32.exe`, `wineboot.exe`, `ntoskrnl.exe`.
- [x] **Audit & buang permanen `.ocx`, `.tlb`, `.ax`, `.dll` mati + 10 `.winmd` (`188` file di `x86_64-windows` + `10` `.winmd`, total unpacked `119,28 MiB → 101,44 MiB`, `.tar.zst` `27,38 MiB → 25,30 MiB`):**
  - `.ocx`: `2 → 0` (`msisys.ocx`, `msscript.ocx`); `.tlb`: `3 → 2` (`activeds.tlb` dihapus); `.ax`: `2 → 1` (`ksproxy.ax` dihapus, tersisa Rust `l3codecx.ax`).
  - 153 DLL zero-hit (termasuk WinRT/UWP/smartcard/print/WSD/DPlay/ADSI/MAPI/legacy) dinonaktifkan permanen di `scripts/build-wine.sh`.
  - 10 file `files/share/wine/winmd/*.winmd` + 52 baris mati `wine.inf` disinkronkan via `scripts/trim-wine-share.py` (32 DLL late-load/crypto/forwarder Fase 1A, AMD GPU, `icuin.dll`, `.sys`, 24 NLS, dan 56 fonts dijaga konservatif di Ember 3).
  - **Ember 2 — 4 kandidat Fase 0 yang ternyata aktif langsung ditulis ulang ke Rust `#![no_std]` (`132 KiB → 7 KiB` stripped):** `avicap32.dll` (`wuwa`, 4 exports), `difxapi.dll` (14/14 game, 12 exports — `i386` tetap untuk stub WoW64), `sensapi.dll` (`nte`, 3 exports), `wevtsvc.dll` (14/14 game, `ServiceMain`).
  - Laporan lengkap: `docs/phase0-full-audit.md`; E2E 14 game fresh-prefix: **14/14 PASS, 0 WARN, 0 FAIL**.
- [x] **Validasi interaktif fresh-prefix (PASS):**
  - `actxprxy.dll` & `winebrowser.exe`: `wuwa` `183.4s` (`20,724` baris, `KRWebRender.exe` aktif, 0 error `actxprxy`/`import_dll`/`loader_section`).
  - `c_10000.nls`: `hsr` `183.1s` (`1,503` baris, `ZFGameBrowser.exe` aktif, 0 error `c_10000.nls`/`err:nls`/`import_dll`).

---

## Fase 1 — Rust `#![no_std]` PE64 Ringan & Menengah (`x86_64-windows` Quick-Win DLLs)

> Ganti DLL Windows kecil-menengah dengan Rust `#![no_std]` PE64 agar bebas CRT dan memangkas overhead call pada hot-path tertentu.

### 1A — Forwarder & Tiny DLL (`8–36 KiB`, paling cepat dikerjakan)
- [x] `icmp.dll`, `normaliz.dll`, `security.dll`, `sfc.dll` *(9 ordinal `NONAME` exact)*, `wmi.dll`, `usp10.dll` — Rust `#![no_std]` (`forwarder_stub`, `1,5–4 KiB`)
- [x] `lz32.dll`, `mferror.dll`, `shfolder.dll`, `msimg32.dll`, `iprop.dll`, `audioses.dll` — Rust `#![no_std]` (`1,5–2 KiB`)
- [x] **`avrt.dll` (`36K → 4,6 KiB`) — MMCSS thread priority nyata** via slot table atomik 64-slot + `kernel32!SetThreadPriority` (0 heap alloc, 0 `ucrtbase`)
- [x] `psapi.dll` (`36K → 3,0 KiB`, 27/27 forwarder ke `kernel32.K32*`)
- [x] **`atlthunk.dll` (`3,0 KiB`), `powrprof.dll` (`5,0 KiB`), `dwmapi.dll` (`4,5 KiB`, 84 export / 47 `NONAME`)** — Rust `#![no_std]` PE64 penuh (0 `ucrtbase`, spinlock atomik, layout ABI Win64 exact)
- [x] **`wtsapi32.dll` (`7,0 KiB`, 52 export), `userenv.dll` (`9,5 KiB`, 23 export / `@138` `NONAME`), `hid.dll` (`15,0 KiB`, 44 export, layout `hid_preparsed_data` binary-exact)** — Rust `#![no_std]` PE64 penuh (0 `ucrtbase`)
- [ ] `uxtheme.dll` *(ditunda ke Fase 5D)*

### 1B — Core Helper, Network, Crypto & High-Res Timer PE64
- [x] `bcryptprimitives.dll` (`32K → 2,0 KiB`) — `ProcessPrng` → `advapi32!SystemFunction036` (0 `ucrtbase`)
- [x] **`cryptbase.dll` (`6,5 KiB`)** — port penuh DES `SystemFunction001..005` + `SystemFunction036` spinlock (0 `ucrtbase`)
- [x] **`bcrypt.dll` (`96K → 35,0 KiB`, 62 export)** — pure Rust hash/HMAC/PBKDF2/RNG + ABI `WINE_UNIX_CALL` exact ke `bcrypt.so` (RustCrypto di Fase 2B)
- [x] **`shlwapi.dll` (`368K → 51,5 KiB`, 851 export / 488 `NONAME`)** — 217 PE forwarder + 232 6-byte IAT `jmp` thunk (`-import` ABI untuk kompatibilitas Stella Sora) + string/path/assoc/color/shared Rust
- [x] **`pdh.dll` (`13,0 KiB`, 163 export)** — query/counter engine penuh, `pow10_f64` murni tanpa `libm`, spinlock atomik (0 `ucrtbase`)
- [x] **`cfgmgr32.dll` (`140K → 49,5 KiB`, 276 export), `propsys.dll` (`268K → 30,5 KiB`, 208 export aktif / 420 slot)**
- [x] **`nsi.dll` (`8,0 KiB`)** — 26 export, `512 B` stack fast-path, `nsiproxy` IOCTL exact (0 `ucrtbase`)
- [x] **`iphlpapi.dll` (`272K → 53,5 KiB`, 181 export)** — di atas Rust `nsi.dll`
- [x] **`winmm.dll` (`216K → 44,0 KiB`, 189 export / 3 `NONAME`)** — timer lock-free `timeGetTime`/`timeBeginPeriod`, RIFF `mmio*`, pump MTA WASAPI async

### 1C — Audit & Penggantian/Prune DLL Berat Sekunder (`300 KiB – 1,8 MiB`)
- [x] **`cryptui.dll` (`356K → 3,5 KiB`), `evr.dll` (`360K → 3,5 KiB`), `wldap32.dll` (`352K → 8,5 KiB`, 245 aktif / 324 slot), `mscms.dll` (`316K → 6,0 KiB`)**
- [x] **`d2d1.dll` (`464K → 5,5 KiB`) & `dsound.dll` (`352K → 1,5 KiB`)** — 14/14 E2E PASS (rollback guard `dsound` lolos bersih)
- [x] **Laporan lengkap Fase 1:** `docs/phase1-full-report.md` (`36` DLL, `4,14 MiB → 0,39 MiB`, `-90,6%`, E2E `14/14` + WuWa 5 menit `303.4s PASS`)

---

## Fase 2 — Rust `#![no_std]` ELF Unixlib Ringan–Menengah (Buang 14 dari 24 `x86_64-unix/*.so`)

> Melanjutkan pola sukses `crypt32.so`, `dnsapi.so`, `ws2_32.so` (`DT_NEEDED: [libc.so.6]`, zero `ntdll.so`).

### 2A — Tiny Unixlib (`6–34 KiB`)
- [x] `winspool.so` (`6,544 B → 4,136 B`, `DT_NEEDED: []`) — stub minimal zero libc imports
- [x] `amd_ags_x64.so` (`9,216 B → 6,280 B`, `GLIBC 2.34`) — AMD AGS DRM thunk minimal (jaga kompatibilitas AMD)
- [x] `msv1_0.so` (`10,032 B → 4,520 B`, `GLIBC 2.2.5`) — NTLM auth minimal
- [x] `mmdevapi.so` (`10,752 B → 6,336 B`, `GLIBC 2.2.5`) — jembatan spatial audio Rust
- [x] `wineusb.so` (`15,808 B → 10,864 B`, `GLIBC 2.34`) — lazy `libusb` USB unixlib minimal
- [x] `dwrite.so` (`17,448 B → 14,416 B`, `GLIBC 2.34`) — lazy `libfreetype.so.6` Rust bridge
- [x] `mountmgr.so` (`28,488 B → 22,880 B`, `GLIBC 2.34`) — `/proc/mounts` + `statvfs` + `/sys/block`, zero D-Bus
- [x] `secur32.so` (`34,640 B → 24,896 B`, `GLIBC 2.34`) — `22/22` funcs TLS/Schannel lazy `libgnutls.so.30` (`calloc` + export check)

### 2B — Crypto, Netlink & Low-Latency Input (`57–86 KiB`)
- [x] `bcrypt.so` (`58,576 B → 55,496 B`, `GLIBC 2.34`) — `18/18` funcs, runtime `CPUID` AES-NI/PCLMULQDQ + constant-time SW + 3DES-CBC + lazy GnuTLS/GMP/gcrypt (`win32/dll/bcrypt/` hardened)
- [x] `nsiproxy.so` (`63,048 B → 57,520 B`, `GLIBC 2.34`) — `7/0` funcs, Linux `NETLINK_ROUTE` + `/proc/net/*` + ICMP
- [x] **`winebus.so` (`88,152 B → 39,456 B`, `-55,2%`, `GLIBC 2.14`) — zero `libudev`/SDL2:** `hidraw`→`evdev` Rust + netlink grup `1|2` (`KERNEL|UDEV` `uaccess` hotplug) + stop sysfs di `usb_device` + Xbox/DS4/DS5/Switch Pro + `FF_RUMBLE`

### 2C — Audio Low-Latency (`65–122 KiB`, buang 3 `.so` sekaligus)
- [x] Backend **`winepipewire.so` (`124,624 B → 83,680 B`, `GLIBC 2.34`)** — `39/39` funcs, PipeWire `>= 1.2.0` probe + `PW_STREAM_FLAG_RT_PROCESS` (`RLIMIT_RTTIME` guard) + clock-steered `TimerGrid` (`pw_stream_get_time_n`) + decoupled `held_bytes` / `2×` SPSC ring + Pulse/ALSA render-only fallback + empty MIDI stub + `FutexMutex`/`SigQuitGuard`
- [x] **Dibuang permanen** `winepulse.so` (`86,640 B`) & `winealsa.so` (`66,576 B`) via Wine `v15` (`--without-pulse --without-alsa`)
- [x] **Laporan lengkap Fase 2:** `docs/phase2-full-report.md` (`14` C `.so` dieliminasi, `620,544 B → 330,480 B`, `-46,7%`, E2E `14/14` + WuWa 10 menit `603.6s PASS` + `winebus`-fix sanity `PASS`)

---

## Fase 3 — Buang C `wineserver` 100% Permanen (`dolphin-wineserver` Standalone)

> **ROI Performa & Latency Tertinggi.** Data profil live Genshin 30s (`664.197` request): `select` sendiri menyumbang **75,2%** seluruh traffic (`499.152` req). Saat fase ini selesai, binary C `files/bin/wineserver` (`939 KiB`) **dihapus permanen**.

### 3A — Sync & Hot-Path (`75%+` traffic)
- [ ] Pindahkan objek sinkronisasi ke `/dev/ntsync` penuh: `create_event`, `create_semaphore`, `create_mutex`, `event_op`, `release_semaphore`, `release_mutex`, `get_inproc_sync_fd` (`8.870` req/30s)
- [ ] Implementasi penuh **`select`** (`499.152` req/30s), `set_timer`, APC queueing, dan waitable timers di Rust
- [ ] Target: >80% total request gameplay ditangani native Rust

### 3B — Object Manager, Symlinks, File, Pipe & Mapping
- [ ] `open_directory`, `get_directory_entries` (`5.241` req/30s), `open_symlink` (`4.921`), `query_symlink` (`4.920`), `create_directory`, `create_symlink`
- [ ] `create_file` (`2.981`), `get_handle_fd`, `create_mapping`, `open_mapping`, `get_mapping_info`, `map_view`, `unmap_view`, `is_same_mapping`
- [ ] `create_named_pipe`, `read`, `write`, `ioctl`, `get_async_result`, `set_named_pipe_info`, I/O completion ports (wajib lolos pipe `sdkguard32` di GFL2/Aniimo & CEF Mojo IPC)

### 3C — Process, Thread, Memory & Security
- [ ] `new_process`, `new_thread`, `init_first_thread`, `init_thread`, `terminate_process`, `terminate_thread`, `get_process_info`, `get_thread_info`
- [ ] `suspend_thread`, `resume_thread`, `get_thread_context`, `set_thread_context`, `get_process_debug_info`
- [ ] `read_process_memory` / `write_process_memory` via `process_vm_readv`/`process_vm_writev` (memenuhi syarat Yama `PR_SET_PTRACER` untuk `sdkguard32` & ACE)
- [ ] Job objects, tokens, SIDs, dan handle inheritance lintas proses penuh

### 3D — Windowing/User32 Server, Input Queue, Atom & Cutover Permanen
- [ ] `get_window_tree` (`51.612` req/30s), `create_window`, `destroy_window`, `create_desktop`, `create_winstation`, `alloc_user_handle`
- [ ] Message queues, focus/activation, timers, cursor/clipboard, rawinput, global/local atoms
- [ ] **Cutover:** jadikan `dolphin-wineserver` default (tanpa env var), **hapus permanen `files/bin/wineserver` (`939,2 KiB`)**

### 3E — Optimasi Latency `dolphin-wineserver`
- [ ] Migrasi event loop dari `poll()` → **`epoll`** (atau `io_uring` untuk batching I/O & pipe)
- [ ] Shared-memory fast-path (seq-lock) untuk read-only state panas seperti `get_window_tree`, desktop rects, & cursor pos
- [ ] Arena allocator & zero-allocation request ring (hilangkan alokasi heap di hot-path)

---

## Fase 4 — Unixlib Berat: Vulkan, Video, Wayland & `win32u` (Buang Sisa `x86_64-unix/*.so`)

- [ ] **4A — `winevulkan.so` (`651,0 KiB`):** generator thunk Vulkan Rust otomatis dari `vk.xml` (zero-copy, zero-overhead untuk memangkas CPU frame-time DXVK & VKD3D-Proton)
- [ ] **4B — `winegstreamer.so` (`244,6 KiB`) + Media Foundation (`mf`/`mfplat`/`mfreadwrite`):**
  - Decoder cutscene MP4/H.264/AAC di Rust (NVDEC/VA-API hardware decode + fallback software)
  - Setelah stabil di cutscene seluruh 14 game, **hapus permanen `files/lib/gstreamer` (`15,60 MiB`)**
- [ ] **4C — `winewayland.so` (`265,0 KiB`) & `winex11.so` (`438,8 KiB`):**
  - Driver Wayland native Rust fokus **low-latency**: `wp_tearing_control_v1`, `wp_fifo_v1`, `linux-dmabuf-v1`, `relative-pointer-v1`, `zwp_pointer_constraints_v1`, HDR color management
  - **Buang permanen `winex11.so`** & `winex11.drv` (target Wayland-only; atau pisahkan sebagai plugin opsional di luar bundle inti)
- [ ] **4D — `win32u.so` (`2.267,1 KiB`):** inti GDI/USER/font/surface/window tree/input routing di Rust (terhubung langsung ke shared-memory `dolphin-wineserver`)

---

## Fase 5 — Core User-Mode Win32, CRT, COM/RPC & System Services (`x86_64-windows` Berat)

- [ ] **5A — C/C++ Runtime:** `ucrtbase.dll` (`732K`), `msvcrt.dll` (`528K`), `msvcp140.dll` (`684K`), `vcruntime140.dll`, `vcruntime140_1.dll`, `concrt140.dll`
  - [ ] `msvcp90.dll` (`896K`) + `msvcr90.dll` (`568K`) *(dipindah dari Fase 1C)* — audit dengan `strace` gameplay+cutscene 14 game; buang jika zero-hit
- [ ] **5B — COM/OLE/RPC & Daemons:** `combase.dll` (`364K`), `rpcrt4.dll` (`616K`), `ole32.dll` (`660K`), `oleaut32.dll` (`572K`); satukan `services.exe`/`rpcss.exe`/`svchost.exe`/`lsass.exe`/`explorer.exe`/`tabtip.exe`/`conhost.exe` menjadi layanan Rust ringan
- [ ] **5C — Imaging, Audio & Rich Text:** `windowscodecs.dll` (`1.268K` — crate `image`/`png`/`jpeg`/`webp`), `gdi32.dll` (`416K`), `gdiplus.dll` (`416K`), `dwrite.dll` (`332K`), **`xaudio2_7/8/9.dll` (`1.200K` → 1 engine audio Rust bersama)**, `riched20.dll` (`468K`), `msftedit.dll`
- [ ] **5D — GUI & Shell:** `user32.dll` (`1.692K`), `shell32.dll` (`~1,1 MiB` pasca Fase 0), `setupapi.dll` (`472K`), `comdlg32.dll` (`412K`), `urlmon.dll` (`416K`), `uiautomationcore.dll` (`492K`), `dbghelp.dll` (`332K`)
  - [ ] `comctl32.dll` (`880K`) + `comctl32_v6.dll` (`1.028K`) *(dipindah dari Fase 1C)* — audit pemakaian nyata vs stub minimal

---

## Fase 6 — Inti OS NT, PE64 Loader & Driver Anti-Cheat (Tahap Final Pure Native Rust)

- [ ] **6A — Linux PE64 Loader (`files/bin/wine`, `wine-preloader`, `x86_64-unix/wine{,64}{,-preloader}`):**
  - Loader Rust murni: reservasi ruang alamat Windows (`mmap`), mapping section PE64, `arch_prctl(ARCH_SET_GS)` untuk TEB/PEB, direct syscall trampoline tanpa context-switch ganda
- [ ] **6B — `ntdll.so` (`660,8 KiB`) + `ntdll.dll` (`596 KiB`) + `wow64cpu.dll` (`32 KiB`):**
  - Dynamic PE loader & import/forwarder resolver, NT syscalls langsung ke kernel Linux / `dolphin-wineserver`, SEH/VEH x64 unwind, bridge sinyal Linux (`SIGSEGV`/`SIGILL`/`SIGFPE`) → NT exception, virtual memory manager, threadpool, low-latency slab allocator, serta WoW64 32↔64-bit trampoline (`wow64cpu.dll`)
- [ ] **6C — `kernelbase.dll` (`1.152 KiB`), `kernel32.dll` (`364 KiB`), `advapi32.dll`, `sechost.dll` & NLS (`5,81 MiB`):**
  - Win32 core APIs di Rust + tabel Unicode/case-folding/codepage kompak (menggantikan 24 file `files/share/wine/nls/`)
  - Evaluasi mengganti `files/share/wine/fonts` (`792K`) & `wine.inf` (`86K`) dengan aset/metadata bawaan Rust
- [ ] **6D — `ntoskrnl.exe` (`440 KiB`) + 20 `.sys` drivers (`1,00 MiB`):**
  - Emulasi minimal kernel driver NT di Rust (`winedevice`, `fltmgr`, `ndis`, `netio`, `hidclass`, `hidparse`, `winexinput`, `winebus`, `mountmgr`, `cng`, `ksecdd`, `tdi`, `http`)
  - Wajib lolos penuh **ACE** (`ace-base.sys` / WuWa), **HoYoProtect** (Genshin/HSR/ZZZ/HI3), dan **`sdkguard32`** (GFL2/Aniimo)

---

## Fase 7 — Pemutusan Total Wine (100% Pure Native Rust)

- [ ] Hapus `scripts/build-wine.sh` dan seluruh dependensi source/patch `wine-cachyos`
- [ ] Audit otomatis di CI: **`0`** binary/DLL/`.so` C Wine tersisa di `dist/`
- [ ] Benchmark & verifikasi akhir 14 game vs baseline `f92ad4c`:
  - `1% low` FPS & frame-time pacing (p99/p99.9)
  - Input latency (gamepad + mouse/keyboard Wayland)
  - Audio underrun / buffer latency (PipeWire Rust)
  - Cold-start fresh prefix (ms) & startup time ke layar login
  - Pemakaian RAM, VRAM, CPU server overhead, dan ukuran final runner (unpacked & `.tar.zst`)

---

## Aturan Eksekusi & Verifikasi Wajib (Setiap Fase)
- Selalu kerja di git worktree cabang eksperimen (`exp/...`); **jangan pernah menyentuh `main`**.
- Setiap PR/merge ke `feat/deep-trim-size-optimization` wajib melewati:
  1. `cargo test --workspace` & `cargo clippy --workspace --all-targets -- -D warnings`
  2. `python3 -m unittest discover -s tests -p "test_*.py" -v`
  3. `bash tests/packaging_smoke.sh` & `proton doctor`
  4. E2E 14 game (`scripts/e2e-games-test.py`, **0 WARN, 0 FAIL**) + uji login webview (`wuwa`/`hsr`) & sesi panjang untuk perubahan di jalur IPC/sync/loader/jaringan.
