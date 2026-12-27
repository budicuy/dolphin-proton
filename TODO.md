# Dolphin Proton — Roadmap Pure Native Rust (Lightest → 100% Bebas Wine)

**Goal:** Pure native Rust — membuang seluruh komponen C Wine secara permanen, dengan fokus utama pada **performa & low latency** (frame-pacing, input latency, IPC/syscall overhead) sambil memangkas ukuran paket bila memungkinkan.

**Target Kompatibilitas Wajib (tidak boleh regresi):**
- **14 game aktif:** `zzz`, `hi3`, `genshin`, `silver_palace`, `hsr`, `gfl2`, `pgr`, `aniimo`, `stella_sora`, `arknights`, `wuwa`, `endfield`, `nte`, `petit_planet`
- **API & runtime:** DX11 (DXVK), DX12 (VKD3D-Proton), NVAPI opt-in, Wayland, `/dev/ntsync`
- **Anti-cheat:** `ACE` (WuWa), `HoYoProtect` (Genshin/HSR/ZZZ/HI3), `sdkguard32` (GFL2/Aniimo)
- **Webview login & in-game:** `KRWebClient`/`KRWebRender` (WuWa/PGR), `ZFGameBrowser` (HSR/Genshin)

---

## Posisi Baseline Saat Ini (`feat/deep-trim-size-optimization` @ `f92ad4c`)

### Sudah 100% Native Rust / Non-Wine (Selesai)
- [x] `proton` CLI runner (`target/release/dolphin-proton`), cold prefix bootstrapper (`seed.bin.zlib`, `410 KiB`, 0 panggilan `wineboot.exe`)
- [x] 3 Win32 PE64 game bridges di `files/bin/win32/` (`dolphin-endfield-bridge.exe`, `dolphin-silver-palace-bridge.exe`, `dolphin-xxmi-bridge.exe`) + `steam.exe` shim
- [x] **19 PE64 DLL Rust `#![no_std]` (`0,10 MiB`):** `wined3d`, `opengl32`, `version`, `xinput1_3`, `xinput1_4`, `xinput9_1_0`, `xinputuap`, `msxml3`, `msxml6`, `oledb32`, `msdaps`, `msisip`, `mfh264enc`, `l3codecx`, `mfwmaaec`, `wmvdecod`, `wmadmod`, `mfasfsrcsnk` *(+ `steam.exe`)*
- [x] **3 ELF Unixlib Rust `#![no_std]` (`0,03 MiB`, `DT_NEEDED: [libc.so.6]`):** `crypt32.so`, `dnsapi.so`, `ws2_32.so`
- [x] **32 PE32 WoW64 stubs export-exact (`0,53 MiB`)** dari generator Python murni (`scripts/shrink-wow64-stubs.py`; 0 binary C Wine 32-bit tersisa)
- [x] **`dolphin-wineserver` Fondasi + Wave 2 (`561 KiB`, opt-in `DOLPHIN_PROTON_RUST_WINESERVER=1`):** codegen 312 opcode / proto v932, wrapper `/dev/ntsync`, proxy `poll()`, engine Registry penuh (13 Registry + 8 handle opcodes), fix Yama `-f` foreground child — **14/14 E2E PASS**

### Sisa Komponen C Wine yang Harus Dibuang Permanen (`Target = 0`)
| Direktori | File Wine Tersisa | Ukuran | Catatan |
|---|---:|---:|---|
| `files/bin/` | 2 | `0,93 MiB` | `wineserver` (`939,2 KiB`), `wine` (`9,9 KiB`) |
| `files/lib/wine/x86_64-unix/` | 24 | `5,06 MiB` | 20 `.so` + 4 loader (`wine`, `wine64`, `wine-preloader`, `wine64-preloader`) |
| `files/lib/wine/x86_64-windows/` | 452 | `59,59 MiB` | 373 `.dll` (`54,58 MiB`), 47 `.exe` (`3,46 MiB`), 20 `.sys` (`1,00 MiB`), 4 `.drv` (`0,24 MiB`), 3 `.tlb`, 2 `.ocx`, 1 `.cpl`, 1 `.ax`, 1 `.com` |
| `files/share/wine/` | 91 | `6,77 MiB` | 24 NLS (`5,81 MiB`), 56 fonts (`791,9 KiB`), 10 winmd (`108,5 KiB`), `wine.inf` (`85,9 KiB`) |

*(Komponen non-Wine terpisah yang tidak termasuk target penghapusan Wine: DXVK `7,82 MiB`, VKD3D-Proton `5,47 MiB`, NVAPI `1,66 MiB`, ICU 68.2 `14,50 MiB`, GStreamer fallback `15,60 MiB` — opsi pengurangan GStreamer tercatat di Fase 4B.)*

---

## Fase 0 — Quick Wins: Pemangkasan Permanen Dead-Weight Wine (`-10 s.d. -15 MiB`, Risiko Terendah)

> Buang dulu file Wine yang tidak pernah dipakai game sebelum menulis kode pengganti apa pun.

- [ ] **Shrink ikon `shell32.dll` (`8,6 MiB → ~1,1 MiB`, hemat `~7,5 MiB`):** jalankan ulang `scripts/build-wine.sh` agar `shrink-shell32-icons.py` aktif kembali di `build/stage/wine` dan `dist/` kembali ke `~111 MiB` (bukan `121M`).
- [ ] **Audit & buang permanen `.exe` admin/CLI Wine zero-hit (~30 dari 47 `.exe`, `~2,5 MiB`):**
  - Kandidat utama: `winecfg.exe` (`508K`), `dllhost.exe` (`200K`), `taskmgr.exe` (`188K`), `regedit.exe` (`176K`), `wineconsole.exe` (`40K`), `winebrowser.exe` (`40K`), `tasklist.exe` (`40K`), `msidb.exe` (`40K`), `belauncher.exe` (`36K`), `winepath.exe` (`36K`), `wuauserv.exe` (`32K`), `winmgmt.exe` (`32K`), `taskkill.exe` (`32K`), `runas.exe` (`32K`), `winver.exe` (`28K`), `setx.exe` (`28K`), `ngen.exe` (`28K`), `dpvsetup.exe` (`28K`), `dpnsvr.exe` (`28K`), `dplaysvr.exe` (`28K`), `control.exe` (`28K`), `attrib.exe` (`28K`), `chcp.com` (`28K`), `unlodctr.exe` (`24K`), `servicemodelreg.exe` (`24K`), `regini.exe` (`24K`), `icinfo.exe` (`24K`), `getminidump.exe` (`24K`), `dotnetfx35.exe` (`24K`), `certutil.exe` (`24K`), `aspnet_regiis.exe` (`24K`), `arp.exe` (`24K`).
  - Pertahankan sementara yang masih dibutuhkan runtime/debugging: `services.exe`, `winedevice.exe`, `plugplay.exe`, `svchost.exe`, `rpcss.exe`, `lsass.exe`, `explorer.exe`, `tabtip.exe`, `conhost.exe`, `start.exe`, `cmd.exe`, `reg.exe`, `regsvr32.exe`, `rundll32.exe`, `wineboot.exe`, `ntoskrnl.exe`.
- [ ] **Audit & buang permanen `.ocx`, `.tlb`, `.ax`, & `.dll` mati (`~1,5–3 MiB`):**
  - `msisys.ocx` (`32K`), `msscript.ocx` (`92K`), `activeds.tlb` (`52K`), `ksproxy.ax` (`40K`).
  - Tiny DLL zero-hit: `cdosys.dll` (`32K`), `difxapi.dll` (`32K`), `inkobj.dll` (`32K`), `wing32.dll` (`32K`), `vga.dll` (`28K`), `fntcache.dll` (`32K`), `sensapi.dll` (`32K`), `amsi.dll` (`36K`), `acledit.dll` (`36K`), `avicap32.dll` (`36K`), `msimsg.dll` (`8K`), `igd10iumd64.dll` (`24K`), `nvcuda.dll` (`24K`), `rsabase.dll` (`28K`), `srvsvc.dll` (`32K`), `wevtsvc.dll` (`32K`), `comcat.dll` (`36K`), `connect.dll` (`36K`), `authz.dll` (`36K`).
  - Catat hasil `strace`/PE import scan dari 14 game + webview CEF (`KRWebClient`/`ZFGameBrowser`).
- [ ] **Validasi fresh-prefix untuk temuan lapangan:**
  - `actxprxy.dll`: terpantau dimuat `KRWebClient.exe` dari prefix lama `wuwa` — uji fresh-prefix login webview WuWa untuk memastikan apakah harus dipulihkan atau aman tanpa itu.
  - `c_10000.nls`: terpantau dimuat dari prefix lama `hsr` (tabel codepage Mac Roman) — pastikan fresh-prefix HSR 100% aman tanpa `c_10000.nls`.

---

## Fase 1 — Rust `#![no_std]` PE64 Ringan & Menengah (`x86_64-windows` Quick-Win DLLs)

> Ganti DLL Windows kecil-menengah dengan Rust `#![no_std]` PE64 agar bebas CRT dan memangkas overhead call pada hot-path tertentu.

### 1A — Forwarder & Tiny DLL (`8–36 KiB`, paling cepat dikerjakan)
- [ ] `icmp.dll` (`8K`), `normaliz.dll` (`8K`), `security.dll` (`8K`), `sfc.dll` (`8K`), `wmi.dll` (`8K`), `usp10.dll` (`8K`)
- [ ] `lz32.dll` (`12K`), `mferror.dll` (`12K`), `shfolder.dll` (`28K`), `msimg32.dll` (`32K`), `atlthunk.dll` (`32K`), `iprop.dll` (`24K`), `audioses.dll` (`24K`)
- [ ] **`avrt.dll` (`36K`) — MMCSS thread priority** (prioritas audio/render game langsung ke Linux `SCHED_FIFO`/`RLIMIT_RTPRIO` atau nice ringan untuk menekan stutter/latency audio)
- [ ] `psapi.dll`, `powrprof.dll`, `wtsapi32.dll`, `userenv.dll`, `dwmapi.dll`, `uxtheme.dll`, `hid.dll`, `wow64cpu.dll` (`32K`)

### 1B — Core Helper, Network, Crypto & High-Res Timer PE64
- [ ] `cryptbase.dll` (`36K`), `bcryptprimitives.dll` (`32K`), `bcrypt.dll` (wrapper ke Unixlib Rust / RustCrypto)
- [ ] `shlwapi.dll` (`368K`) — string/path/URL/registry helper
- [ ] `cfgmgr32.dll`, `propsys.dll`, `pdh.dll`
- [ ] `iphlpapi.dll` + `nsi.dll` (dipakai game & webview untuk cek jaringan/ping)
- [ ] **`winmm.dll`** — fokus pada `timeGetTime` / `timeBeginPeriod` presisi tinggi tanpa spin overhead

### 1C — Audit & Penggantian/Prune DLL Berat Sekunder (`300 KiB – 1,8 MiB`)
- [ ] `msvcp90.dll` (`896K`) + `msvcr90.dll` (`568K`) — audit dengan `strace` gameplay+cutscene 14 game; buang jika zero-hit
- [ ] `comctl32.dll` (`880K`) + `comctl32_v6.dll` (`1.028K`) — audit pemakaian nyata vs stub minimal
- [ ] `cryptui.dll` (`356K`), `evr.dll` (`360K`), `wldap32.dll` (`352K`), `mscms.dll` (`316K`)
- [ ] `d2d1.dll` (`464K`) & `dsound.dll` (`352K`) — evaluasi kebutuhan game vs stub/wrapper ringan

---

## Fase 2 — Rust `#![no_std]` ELF Unixlib Ringan–Menengah (Buang 14 dari 24 `x86_64-unix/*.so`)

> Melanjutkan pola sukses `crypt32.so`, `dnsapi.so`, `ws2_32.so` (`DT_NEEDED: [libc.so.6]`, zero `ntdll.so`).

### 2A — Tiny Unixlib (`6–34 KiB`)
- [ ] `winspool.so` (`6,4K`) — stub minimal / prune jika tak dipakai printing
- [ ] `amd_ags_x64.so` (`9,0K`) — AMD AGS thunk minimal (GPU NVIDIA tidak membutuhkannya; jaga kompatibilitas AMD)
- [ ] `msv1_0.so` (`9,8K`) — NTLM auth minimal
- [ ] `mmdevapi.so` (`10,5K`) — jembatan enumerasi audio ke backend PipeWire Rust
- [ ] `wineusb.so` (`15,4K`) — audit zero-hit atau port minimal
- [ ] `dwrite.so` (`17,0K`) — fontconfig/freetype Rust wrapper
- [ ] `mountmgr.so` (`27,8K`) — pemetaan drive & disk metadata langsung via `/proc/mounts` + `statvfs`
- [ ] `secur32.so` (`33,8K`) — TLS/Schannel Rust (evaluasi `rustls` vs `libgnutls` sistem)

### 2B — Crypto, Netlink & Low-Latency Input (`57–86 KiB`)
- [ ] `bcrypt.so` (`57,2K`) — implementasi RustCrypto (`AES-NI`/`SHA-NI` hardware accel) untuk enkripsi login/anti-cheat cepat
- [ ] `nsiproxy.so` (`61,6K`) — Linux netlink (`NETLINK_ROUTE`) langsung di Rust, zero shell/C overhead
- [ ] **`winebus.so` (`86,1K`) — prioritas input latency:** port enumerasi gamepad ke `evdev`/`hidraw` Rust zero-copy (latency input controller minimum, integrasi penuh dengan `xinput1_3/1_4` Rust)

### 2C — Audio Low-Latency (`65–122 KiB`, buang 3 `.so` sekaligus)
- [ ] Bangun **1 backend PipeWire native Rust** menggantikan `winepipewire.so` (`121,7K`), dengan ring-buffer lock-free & buffer quantum rendah
- [ ] **Buang permanen** `winepulse.so` (`84,6K`) & `winealsa.so` (`65,0K`) setelah PipeWire Rust terverifikasi di 14 game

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
- [ ] **5B — COM/OLE/RPC & Daemons:** `combase.dll` (`364K`), `rpcrt4.dll` (`616K`), `ole32.dll` (`660K`), `oleaut32.dll` (`572K`); satukan `services.exe`/`rpcss.exe`/`svchost.exe`/`lsass.exe`/`explorer.exe`/`tabtip.exe`/`conhost.exe` menjadi layanan Rust ringan
- [ ] **5C — Imaging, Audio & Rich Text:** `windowscodecs.dll` (`1.268K` — crate `image`/`png`/`jpeg`/`webp`), `gdi32.dll` (`416K`), `gdiplus.dll` (`416K`), `dwrite.dll` (`332K`), **`xaudio2_7/8/9.dll` (`1.200K` → 1 engine audio Rust bersama)**, `riched20.dll` (`468K`), `msftedit.dll`
- [ ] **5D — GUI & Shell:** `user32.dll` (`1.692K`), `shell32.dll` (`~1,1 MiB` pasca Fase 0), `setupapi.dll` (`472K`), `comdlg32.dll` (`412K`), `urlmon.dll` (`416K`), `uiautomationcore.dll` (`492K`), `dbghelp.dll` (`332K`)

---

## Fase 6 — Inti OS NT, PE64 Loader & Driver Anti-Cheat (Tahap Final Pure Native Rust)

- [ ] **6A — Linux PE64 Loader (`files/bin/wine`, `wine-preloader`, `x86_64-unix/wine{,64}{,-preloader}`):**
  - Loader Rust murni: reservasi ruang alamat Windows (`mmap`), mapping section PE64, `arch_prctl(ARCH_SET_GS)` untuk TEB/PEB, direct syscall trampoline tanpa context-switch ganda
- [ ] **6B — `ntdll.so` (`660,8 KiB`) + `ntdll.dll` (`596 KiB`):**
  - Dynamic PE loader & import/forwarder resolver, NT syscalls langsung ke kernel Linux / `dolphin-wineserver`, SEH/VEH x64 unwind, bridge sinyal Linux (`SIGSEGV`/`SIGILL`/`SIGFPE`) → NT exception, virtual memory manager, threadpool, low-latency slab allocator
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
