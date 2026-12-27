# Dolphin Proton — Fase 1 (Wave 1A-Quick): 15 `#![no_std]` Rust PE64 DLLs

- **Tanggal:** 2026-12-27
- **Branch kerja:** `exp/phase1a-quick` (worktree `.worktrees/phase1a-quick`, basis `23985bc`)
- **Branch target (setelah disetujui user):** `feat/deep-trim-size-optimization` (jangan sentuh `main` @ `b7fe999`)

## 1. Tujuan & Alasan
Mengganti 15 DLL C Wine paling ringan di Fase 1 plus 1 hot-path latency (`avrt.dll`) ke Rust `#![no_std]` PE64 tanpa `ucrtbase`, menaikkan Rust PE64 dari **`23 → 38`**, memangkas `~300 KiB → ~28 KiB`, dan memperbaiki `avrt.dll` yang pada C Wine saat ini hanya stub dummy (`malloc` + handle palsu `0x12345678`, tidak pernah menaikkan prioritas thread).

## 2. Pendekatan
- **Dipilih — Pendekatan 1:** pure PE64 `#![no_std]` Rust untuk seluruh 15 DLL, dengan `avrt.dll` menaikkan prioritas thread nyata via `kernel32!SetThreadPriority` (0 `.so` tambahan, kompatibel dengan C `wineserver` maupun `dolphin-wineserver`, tanpa syarat `RLIMIT_RTPRIO` host).
- **Ditolak — Pendekatan 2:** menambah ELF Unixlib baru `avrt.so` untuk `SCHED_FIFO`/`nice` Linux dan mempertahankan `mferror.dll` C Wine.

## 3. Cakupan (Goals)
1. **12 DLL zero-code berbagi `win32/dll/forwarder_stub/lib.rs`** (`_DllMainCRTStartup -> 1`, 0 imports):
   - 9 pure forwarder: `icmp`, `normaliz`, `security`, `sfc` *(mempertahankan 9 ordinal `NONAME` `@1..@9` ke `sfc_os.*`)*, `wmi`, `usp10`, `lz32`, `shfolder`, `iprop`.
   - `psapi.dll`: 27/27 export diteruskan ke `kernel32.K32*`.
   - 2 DLL 0-export: `audioses.dll`, `mferror.dll`.
2. **`bcryptprimitives.dll`**: 1 export `ProcessPrng` → loop `advapi32!SystemFunction036` (`RtlGenRandom`).
3. **`msimg32.dll`**: 3 forwarder `gdi32` (`AlphaBlend`, `GradientFill`, `TransparentBlt`) + `vSetDdrawflag` (`SetLastError(120)`) + `DllInitialize`.
4. **`avrt.dll` (MMCSS low-latency nyata)**: 14 export exact, 0 heap allocation, slot table atomik 64-slot, boost/restore via `kernel32!{GetCurrentThread,GetCurrentThreadId,GetThreadPriority,SetThreadPriority,SetLastError}`, `AvQuerySystemResponsiveness` mengembalikan `TRUE` (`20%`).
5. **Integrasi build:** `build-rust-pe.{py,sh}`, `package-runner.sh` (override semua 15 `x86_64-windows`), `build-wine.sh` (`v12`, disable 12 modul aman; pertahankan `normaliz`/`psapi` untuk `i386-windows` WoW64 dan `msimg32` untuk delay-import `uxtheme`), `test_rust_pe.py`, `packaging_smoke.sh`.

## 4. Non-Goals & Anti-Goals
- Belum menyentuh Wave 1A-Core/1B/1C (`dwmapi`, `hid`, `winmm`, `uxtheme`, dll.).
- Jangan menambah import `ucrtbase`/`msvcrt`, jangan merusak ordinal/`NONAME`, jangan menyentuh `main` atau instalasi live launcher.

## 5. Verifikasi
- `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`
- `python3 -m unittest discover -s tests -p "test_*.py" -v` (export/ordinal/`NONAME`/import/`llvm-strip` exact vs baseline Wine)
- `bash tests/packaging_smoke.sh`, `dist/dolphin-proton-0.3.0/proton doctor`
- `scripts/e2e-games-test.py --duration 30`: **14/14 PASS, 0 WARN, 0 FAIL**
