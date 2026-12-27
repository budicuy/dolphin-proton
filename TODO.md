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
- [ ] **Reverse-engineering 68 DLL `i386-windows` (`18,29 MiB`) untuk AntiCheatExpert (WuWa):**
  - Cari export/header persis mana di 32 DLL `syswow64` yang dicek ACE agar tidak memicu `rc=5` saat masuk `AkiWorld_WP`, lalu ganti dengan implementasi `#![no_std]` minimal bila aman
- [ ] **Inti NT/Win32 (multi-tahun):**
  - `ntdll.dll` / `ntdll.so` (PE loader, NT syscalls, SEH unwind, `GS:` TEB/PEB)
  - `kernelbase.dll` / `kernel32.dll`
  - `win32u.dll` / `win32u.so` (windowing, message queue, input)
  - `ntoskrnl.exe` (emulasi driver anti-cheat untuk ACE / HoYoProtect)
