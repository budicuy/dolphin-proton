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
  - [ ] `xinput1_3.dll` / `xinput1_4.dll` (gamepad HID/evdev backend)
  - [ ] `bcrypt.dll` (cryptography API)
  - [ ] `shlwapi.dll` (string/path helpers)
  - [ ] Subset fungsi game dari `shell32.dll` (`SHGetKnownFolderPath`, `CommandLineToArgvW`, `ShellExecuteW`, dll.)
- [x] **Audit & pangkas Cincin 2C ([docs/ring2-runtime-dll-audit.md](docs/ring2-runtime-dll-audit.md)):**
  - 4 Rust `com_stub` baru: `mfwmaaec.dll`, `wmvdecod.dll`, `wmadmod.dll`, `mfasfsrcsnk.dll` (`1.108 KiB → 6 KiB`)
  - 1 prune: `dsdmo.dll` (`-248 KiB`)
  - Konservatif tetap dijaga (butuh `strace -e trace=openat` gameplay+cutscene sebelum dipangkas): `comctl32_v6.dll`, `windowscodecs.dll`, `msvcp90`/`msvcr90`, `d2d1.dll`, `mscms.dll`, `xaudio2_7/8/9.dll`, serta pipeline cutscene MP4/H.264/AAC

---

## Cincin 3 — Lapisan Jembatan Linux (`x86_64-unix/*.so`, ABI `__wine_unix_call`)

- [ ] **PoC pertama Rust ELF `cdylib` yang kompatibel `__wine_unix_call`:**
  - Kandidat kecil & terisolasi: `bcrypt.so` (`57 KiB`, gunakan crate RustCrypto) atau `nsiproxy.so` (`62 KiB`, netlink Linux)
- [ ] **Target audio & grafis/WSI lanjutan:**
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
