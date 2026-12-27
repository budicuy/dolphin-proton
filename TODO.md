# Dolphin Proton — Wine-to-Rust Strangler Fig Roadmap

Dokumen ini mencatat rencana bertahap untuk mengurangi, mem-reverse, dan mengganti komponen Wine dengan Rust (`#![no_std]` PE64 untuk sisi Windows, dan Rust ELF untuk sisi Linux) secara aman tanpa mematahkan 14 game yang didukung.

---

## Selesai (Baseline → Cincin 1)

- [x] **Opsi 2 Deep Trim & ICU Trim:** `387,81 MiB → 215,81 MiB` unpacked (`62,61 → 42,57 MiB` `.tar.zst`)
- [x] **Ultra-Slim (Micro-WoW64 68-file + shell32 icon shrink + 24-file Wine NLS):** `215,81 → 148,67 MiB` unpacked (`42,57 → 33,45 MiB` `.tar.zst`)
- [x] **Pipeline `#![no_std]` Rust PE64 terpadu (`win32/{common,exe,dll}` + `scripts/build-rust-pe.py`)** dengan signature `Wine builtin DLL\0` di offset `0x40..0x60`
- [x] **Rust PE64 Tahap 1:** `steam.exe`, `wined3d.dll` (371 ordinal), `msxml3.dll`, hapus `winsqlite3.dll` → `143,33 MiB` unpacked (`31,49 MiB` `.tar.zst`)
- [x] **Rust PE64 Tahap 2:** shared `com_stub` (`msxml3`, `msxml6`, `oledb32`, `msdaps`), `msisip.dll`, pangkas 19 modul Wine zero-hit → `138,45 MiB` unpacked (`30,75 MiB` `.tar.zst`)
- [x] **Rust Fast Prefix Bootstrapper:** CoW golden-template cache (`FICLONE`), memangkas fresh prefix `2.824 ms → ~551 ms` (0 pemanggilan `wineboot -u` saat warm)
- [x] **Cincin 1 Cleanup (branch ini):** `opengl32.dll` (361 ordinal, `glGetError=0`), hapus `x86_64-unix/opengl32.so` (`2,38 MiB`), `mfh264enc.dll` & `l3codecx.ax` COM stubs, dan pangkas 31 modul legacy/enterprise zero-hit (`glu32`, `avifil32`, `wuapi`, `wshom.ocx`, `dx8vb`, dll.)

---

## Cincin 2 — Komponen Win32 Fungsional Nyata di Rust (`#![no_std]` PE64 + Host Rust)

- [x] **Migrasi Win32 PE64 Bridges dari `dolphin-launcher`:**
  - `dolphin-endfield-bridge.exe` (`6,0 KiB`), `dolphin-silver-palace-bridge.exe` (`7,0 KiB`), dan `dolphin-xxmi-bridge.exe` (`8,5 KiB`) kini dikompilasi di `dolphin-proton/win32/exe/` lewat `scripts/build-rust-pe.py` dan dipaketkan ke `files/bin/win32/`
  - (Sisa opsional di repo `dolphin-launcher`: arahkan launcher agar memakai bridge dari `files/bin/win32/` saat siap)
- [x] **Pure-Rust Cold Prefix Seed (`seed.bin.zlib`, `410 KiB`):**
  - `scripts/generate-prefix-seed.py` + `materialize_prefix_from_seed` (`miniz_oxide`) di `src/prefix.rs` — memangkas cold start fresh prefix **`2.712 ms → 591 ms`**, **0** pemanggilan `wineboot.exe`, **0** folder template cache
  - (Lanjutan: setelah `wineboot.exe` tidak dipakai untuk upgrade prefix lagi, audit pelepasan `wineboot.exe`, `atl100.dll`, dan bagian `setupapi.dll`)
- [x] **Rewrite fungsional nyata DLL Win32 pertama di `#![no_std]` Rust:**
  - [x] `version.dll` (`36 KiB → 2,0 KiB`, 14 forwarder `kernelbase`/`kernel32` + `VerInstallFileA`/`W` Rust)
  - [x] `xinput9_1_0.dll` (`36 KiB → 3,5 KiB`, port penuh `dlls/xinput9_1_0/main.c` via `InitOnceExecuteOnce` → `xinput1_4.dll`)
  - [x] `xinput1_3.dll` (`65.536 B → 15.360 B`, `-76,6%`), `xinput1_4.dll` (`69.632 B → 15.872 B`, `-77,2%`), & `xinputuap.dll` (`65.536 B → 15.360 B`, `-76,6%`) — port penuh HID/winexinput thread, haptics rumble/buzz, Steam Input slot pinning, overlay suppression, registry override, & `XInputGetKeystroke` di `#![no_std]` Rust (`win32/dll/xinput/lib.rs`, 0 import CRT)
  - [ ] `bcrypt.dll` (cryptography API)
  - [ ] `shlwapi.dll` (string/path helpers)
  - [ ] Subset fungsi game dari `shell32.dll` (`SHGetKnownFolderPath`, `CommandLineToArgvW`, `ShellExecuteW`, dll.)
- [x] **Audit & pangkas Cincin 2C ([docs/ring2-runtime-dll-audit.md](docs/ring2-runtime-dll-audit.md)):**
  - 4 Rust `com_stub` baru: `mfwmaaec.dll`, `wmvdecod.dll`, `wmadmod.dll`, `mfasfsrcsnk.dll` (`1.108 KiB → 6 KiB`)
  - 1 prune: `dsdmo.dll` (`-248 KiB`)
  - Konservatif tetap dijaga (butuh `strace -e trace=openat` gameplay+cutscene sebelum dipangkas): `comctl32_v6.dll`, `windowscodecs.dll`, `msvcp90`/`msvcr90`, `d2d1.dll`, `mscms.dll`, `xaudio2_7/8/9.dll`, serta pipeline cutscene MP4/H.264/AAC

---

## Cincin 3 — Lapisan Jembatan Linux (`x86_64-unix/*.so`, ABI `__wine_unix_call`)

- [x] **Pipeline `#![no_std]` Rust ELF Unixlib (`unix/common/runtime.rs`, `scripts/build-rust-unix.{py,sh}`):**
  - `DT_NEEDED` hanya `libc.so.6` (dibangun di job `build-rust` Ubuntu 22.04 agar tetap kompatibel `glibc >= 2.35`)
  - Unit & ABI test lengkap (`tests/test_rust_unix.py`) termasuk tabel 64-bit & WoW64 via `ctypes.CDLL`
- [x] **Penggantian Unixlib pertama ke Rust `#![no_std]`:**
  - [x] `crypt32.so` (`20.096 B → 9.408 B`, `-53,2%`): hapus ketergantungan `ntdll.so` & runtime `libgnutls`, tetap penuh 7-entry `__wine_unix_call_funcs`/`wow64` dan enumerasi root CA Linux (`WINE_ADDITIONAL_CERTS_DIR` ikut didukung)
  - [x] `dnsapi.so` (`8.624 B → 9.600 B`): hapus ketergantungan `ntdll.so` & `libresolv.so.2` (`dlsym(RTLD_DEFAULT, "res_query")` + fallback `dlopen("libresolv.so.2")`), parser `/etc/resolv.conf` langsung, packed `DNS_ADDR`/`DNS_ADDR_ARRAY`, dan override `resolv_set_serverlist`
- [x] **Pemangkasan 6 Unixlib mati/orphan (`-44.216 B`):**
  - `windows.media.speech.so`, `kerberos.so`, `netapi32.so`, `winedmo.so`, `avicap32.so`, `opencl.so`
  - Total runner Cincin 3: **`128,24 MiB` (`134.471.372 B`)** unpacked / **`30,13 MiB` (`31.594.199 B`)** `.tar.zst` (hemat `-53.965 B` unpacked / `-5.735 B` zstd vs Cincin 2)
  - Terverifikasi: `test_rust_unix.py` 3/3 OK, `cargo test` 48/48 OK, `clippy -D warnings` bersih, `packaging_smoke.sh` OK, `proton doctor` OK, load live `crypt32.dll`/`dnsapi.dll`, dan **5/5 smoke test game PASS** (`genshin,arknights,wuwa,endfield,nte`)
- [x] **Gelombang 2B+3B (`ws2_32.so` + prune `odbc32`/`winebth`/`bthprops`):**
  - [x] `ws2_32.so` (`19.992 B → 12.328 B`, `-38,3%`, `DT_NEEDED: [libc.so.6]`): hapus `ntdll.so`, 5-entry `__wine_unix_call_funcs`/`wow64` penuh (`getaddrinfo`, `gethostbyaddr`, `gethostbyname`, `gethostname`, `getnameinfo`), randomized `byte_hash` via `getrandom`/`/dev/urandom`
  - [x] Prune `odbc32.so` (`57.024 B`), `winebth.sys` (`139.264 B`), `winebth.so` (`55.240 B`) + hapus entri `winebth.inf` di `wine.inf`
  - [x] Pemulihan dependensi game nyata yang ditemukan saat E2E 14 game: `bthprops.cpl` (CEF/`GMESDK.dll` di 14 game), `odbc32.dll` (`mfc140u.dll` di WuWa/PGR), `msftedit.dll` + `riched20.dll` (`KRSDK.dll` di WuWa — regresi Cincin 1/Wave 2), dan `avifil32.dll` (`opencv_world331.dll` di WuWa)
  - Total runner Gelombang 2B+3B final: **`128,77 MiB` (`135.029.249 B`)** unpacked / **`30,23 MiB` (`31.699.838 B`)** `.tar.zst` (mencakup `+969 KiB` 4 DLL yang dipulihkan dari Cincin 1/Wave 2; komponen Wave 2B+3B sendiri menghemat `-413.437 B` unpacked vs Cincin 3)
  - Terverifikasi: `test_rust_pe.py` + `test_rust_unix.py` 14/14 OK, `cargo test` 48/48 OK, `clippy -D warnings` bersih, `packaging_smoke.sh` OK, `proton doctor` OK, load live `xinput1_3/1_4/9_1_0/uap` & `ws2_32`, `KRSDK.dll` `rc=4`, dan **14/14 game terverifikasi PASS** (v2 12/14 + re-run `stella_sora` & `arknights` 2/2 PASS; 0 error `import_dll`/`load sdk dlls failed`/`xinput`/`ws2_32`/`unix_call`)
- [ ] **Kandidat Unixlib lanjutan:**
  - `bcrypt.so` (`57 KiB`, gunakan crate RustCrypto) atau `nsiproxy.so` (`62 KiB`, netlink Linux)
  - `winepipewire.so` (`122 KiB`) / `winepulse.so` (`85 KiB`)
  - `winevulkan.so` (`651 KiB`, Vulkan thunking)
  - `winewayland.so` (`265 KiB`) / `winex11.so` (`439 KiB`)

---

## Cincin 4 — Inti OS Wine (Jangka Panjang / Riset)

- [ ] **`wineserver` daemon di Rust:** implementasi protokol `server/protocol.def` + integrasi langsung kernel `ntsync`
  - [x] **Cincin 4B Fondasi (`wineserver-rs`, opt-in `DOLPHIN_PROTON_RUST_WINESERVER=1`):**
    - `scripts/gen-wineserver-protocol.py` + `wineserver-rs/src/protocol_gen.rs`: codegen eksak **312 `@REQ` opcode** / `SERVER_PROTOCOL_VERSION = 932` (diverifikasi terhadap `wine-cachyos/server/protocol.def` & `server_protocol.h` via `tests/test_wineserver_protocol.py`)
    - `wineserver-rs/src/ntsync.rs`: wrapper RAII `/dev/ntsync` (`NtsyncDevice`, `NtsyncEvent`, `NtsyncMutex`, `NtsyncSemaphore`, `wait_any`, `wait_all`) — **4/4 tes kernel live PASS** (termasuk `EOWNERDEAD`)
    - `dolphin-wineserver` (`467.928 B` release binary vs `961.704 B` C `wineserver`): Strangler Fig `poll()` proxy + `SCM_RIGHTS` relay + CLI kompatibel Wine (`-d/-f/-h/-k/-p/-v/-w`) + auto pre-start di `src/main.rs` tepat setelah `ensure_prefix_ready` (mengatasi prioritas `bin_dir/wineserver` di `loader.c:612`)
    - Handler Rust native pertama: `REQ_allocate_locally_unique_id` (opcode `254`, `high_part = 1` disjoint dari C `wineserver`) — terverifikasi `rust=1` pada tes live nested `cmd.exe` (**77.605 request**, `unknown=0`, `ntsync` aktif)
    - Terverifikasi live **Genshin Impact 25s** (`rc=124`, DXVK `D3D_FEATURE_LEVEL_11_1`, swapchain `1920x1080` `FIFO`): **133.444 request**, `unknown=0`, `0` error protokol/panic; `rust_handled=0` selama 25s karena Genshin belum memanggil `allocate_locally_unique_id` pada fase tersebut
    - **Top-10 opcode empiris Genshin (prioritas migrasi Wave 2):** `close_handle` (26.340), `set_key_value` (20.372), `enum_key_value` (16.567), `create_key` (13.077), `get_key_value` (10.087), `create_file` (8.798), `get_handle_fd` (6.024), `open_key` (5.788), `enum_key` (4.276), `select` (3.905) — (`get_inproc_sync_fd` = 273) → target Wave 2: **Registry + Handle Table** di Rust
  - [x] **Cincin 4B Wave 2 — Native Rust Registry Engine + Disjoint Key Handle Table:**
    - `wineserver-rs/src/registry_format.rs` (codec `.reg` v2 teks + `serialize_registry_branch` biner) & `wineserver-rs/src/registry.rs` (arena tree UTF-16LE case-insensitive, `Wow6432Node`, symlink `CurrentControlSet`, dirty tracking + atomic flush, disjoint handle `0x2000_xxxx`, notifikasi via `event_op`)
    - 13 opcode Registry penuh + 8 opcode handle (`close_handle`, `set_handle_info`, `dup_handle`, `get_object_info`, `get_object_name`, `get_object_type`, `get_security_object`, `set_security_object`) berjalan 100% di Rust tanpa round-trip ke C `wineserver`
    - Ukuran binary `dolphin-wineserver`: **`574.672 B`** (`561,2 KiB`, masih **40,2% lebih kecil** dari C `wineserver` `961.704 B`)
    - Terverifikasi: 48 unittest Python (46 PASS, 2 skipped), `cargo test` (`dolphin-proton` 49/49 + `wineserver-rs` 16/16 PASS), `clippy -D warnings` bersih, `packaging_smoke.sh` PASS
    - **Fix Linux Yama `PR_SET_PTRACER` (`gfl2` & `aniimo` / `sdkguard32`):** upstream C `wineserver` kini dijalankan dengan `-f` sebagai child langsung `dolphin-wineserver` (`PPID = dolphin_wineserver_pid`) agar `ptrace(PTRACE_ATTACH)` / `write_process_memory` tidak ditolak Yama (`ptrace_scope = 1`), lengkap dengan retry `ECONNREFUSED` dan cleanup `SIGTERM`→`SIGKILL` saat exit
    - **E2E 14/14 game PASS** (30s/game, `DOLPHIN_PROTON_RUST_WINESERVER=1`, `0 WARN, 0 FAIL`): 12/14 PASS pada run penuh awal + `gfl2` (`33,3s`, `dxvk,swapchain`) & `aniimo` (`33,1s`, `dxvk,swapchain`) **2/2 PASS** setelah fix `-f` (nol proses `wineserver` tersisa)
    - **Live `reg.exe` + nested `cmd.exe` (zero manual pre-start):** `reg add/query` `HELLO_RUST` + `CHILD_OK` + persistensi atomik ke `user.reg` — **`24.127 / 38.220` (`63,1%`) ditangani Rust**, `unknown=0` (`enum_key_value`, `get_key_value`, `open_key`, `enum_key`, `set_key_value`, `create_key` semuanya **100% Rust**)
    - **Live Genshin Impact 30s (`rc=124`, DXVK `D3D_FEATURE_LEVEL_11_1`, swapchain `1920x1080` `FIFO`, zero manual pre-start):** **`664.197` request** (`unknown=0`, `0` error protokol/panic/`start_rpcss`), **`37.089` request Registry/key-handle (`5,6%` total, 100% dari seluruh traffic Registry!)** dilayani native di Rust (`enum_key_value` 9.321, `get_key_value` 8.007, `open_key` 6.159, `enum_key` 2.833, `close_handle` 7.096)
    - **Top-10 opcode sisa C saat gameplay 3D Genshin (peta Wave 3):** `select` (**499.152 / 75,2%**), `get_window_tree` (51.612), `close_handle` non-key (17.014), `get_inproc_sync_fd` (8.870), `create_semaphore` (6.260), `get_directory_entries` (5.241), `open_symlink` (4.921), `query_symlink` (4.920), `create_event` (3.674), `create_file` (2.981) → target Wave 3: **Sync objects (`ntsync` event/semaphore/mutex + `select`) + Object Directory/Symlinks**
- [x] **Reverse-engineering 68 DLL `i386-windows` (`18,29 MiB`) untuk AntiCheatExpert (WuWa) — Cincin 4A:**
  - `inotify` kernel trace membuktikan `i386-windows/` = 0 file disentuh runtime dan `syswow64/` = tepat **32 DLL (`12,62 MiB`)** dibaca sebagai data oleh ACE 64-bit; 36 file lainnya (`5,66 MiB`, termasuk `windowscodecs.dll`, `rundll32.exe`, `atl100.dll`, `crypt32.dll`, dll.) tidak pernah diakses
  - `scripts/shrink-wow64-stubs.py` (pure Python stdlib, zero external toolchain, otomatis di `scripts/package-runner.sh` setelah `generate-prefix-seed.py`, opt-out `DOLPHIN_PROTON_NO_WOW64_STUBS=1`): mengganti 32 DLL dengan PE32 stubs export-exact (`Wine builtin DLL\0`, EAT gaps + forwarders + sorted NPT/OT exact match via `llvm-readobj --coff-exports`), menghapus 36 file lain, dan memfilter `seed.bin.zlib` (`dropped_seed_i386=36`)
  - `i386-windows/`: **`19.173.376 B` (`18,29 MiB`, 68 file) → `557.568 B` (`544,5 KiB`, 32 stubs, `-97,1%`)**
  - Total runner Cincin 4A: **`116.413.160 B` (`111,02 MiB`)** unpacked (`-18.616.089 B` / `-17,75 MiB` vs Wave 2B+3B) / **`27.674.349 B` (`26,39 MiB`)** `.tar.zst` (`-4.025.489 B` / `-3,84 MiB`, `-12,7%`)
  - Terverifikasi: 45/45 unittest Python (termasuk validasi eksak export 32 DLL Wine asli & `strip`), `cargo test`, `clippy -D warnings`, `packaging_smoke.sh`, `proton doctor`, cold-start fresh prefix **`895 ms`** (`ntsync`), **4/4 smoke test PASS** (`genshin,arknights,endfield,nte`), dan **WuWa 3 menit (184,1s) PASS** masuk `AkiWorld_WP` (`0 WARN, 0 FAIL, 0 ACE kick/rc=5`)
- [ ] **Inti NT/Win32 (multi-tahun):**
  - `ntdll.dll` / `ntdll.so` (PE loader, NT syscalls, SEH unwind, `GS:` TEB/PEB)
  - `kernelbase.dll` / `kernel32.dll`
  - `win32u.dll` / `win32u.so` (windowing, message queue, input)
  - `ntoskrnl.exe` (emulasi driver anti-cheat untuk ACE / HoYoProtect)
