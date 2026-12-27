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

- [ ] **Migrasi Win32 PE64 Bridges dari `dolphin-launcher`:**
  - Pindahkan `dolphin-endfield-bridge.exe`, `dolphin-silver-palace-bridge.exe`, dan `dolphin-xxmi-bridge.exe` dari `dolphin-launcher/crates/win32-bridges/` ke `dolphin-proton/win32/exe/`
  - Pakai ulang `win32/common/{cmdline.rs,runtime.rs}` dan `scripts/build-rust-pe.py`
- [ ] **Pure-Rust Prefix & Registry Generator (pengganti `wineboot.exe` saat cold start):**
  - Generate `drive_c/`, `dosdevices/`, `.update-timestamp`, dan `system.reg` / `user.reg` / `userdef.reg` langsung dari Rust (menggantikan cold `wineboot -u` sepenuhnya)
  - Setelah cold `wineboot` tidak dibutuhkan lagi, audit apakah `wineboot.exe`, `atl100.dll`, dan bagian `setupapi.dll` bisa dipangkas
- [ ] **Rewrite fungsional nyata DLL Win32 kecil–menengah di `#![no_std]` Rust:**
  - `version.dll` (query versi file PE)
  - `xinput1_3.dll` / `xinput1_4.dll` / `xinput9_1_0.dll` (gamepad input)
  - `bcrypt.dll` (cryptography API)
  - `shlwapi.dll` (string/path helpers)
  - Subset fungsi game dari `shell32.dll` (`SHGetKnownFolderPath`, `CommandLineToArgvW`, `ShellExecuteW`, dll.)
- [ ] **Audit runtime (`LoadLibrary` / `CoCreateInstance`) untuk kandidat konservatif:**
  - `comctl32_v6.dll` (`1,03 MiB`), `windowscodecs.dll` (`1,24 MiB`), `msvcp90.dll`/`msvcr90.dll` (`1,46 MiB`), `d2d1.dll` (`464 KiB`), `mscms.dll` (`316 KiB`), `xaudio2_7/8/9.dll` (`1,20 MiB`), serta decoder Media Foundation (`mf*`, `wmvdecod`, `wmadmod`, `msmpeg2vdec`, dll.)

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
