# Dolphin Proton — Fase 1 (Wave 1A-Core-1): 5 `#![no_std]` Rust PE64 DLLs

- **Tanggal:** 2026-12-27
- **Branch kerja:** `exp/phase1a-core1` (worktree `.worktrees/phase1a-core1`, basis `23e9f6b`)
- **Branch target (setelah disetujui user):** `feat/deep-trim-size-optimization` (jangan sentuh `main` @ `b7fe999`)

## 1. Tujuan & Alasan
Mengganti 5 DLL aktif ringan di Wave 1A-Core (`atlthunk.dll`, `nsi.dll`, `dwmapi.dll`, `powrprof.dll`, `cryptbase.dll` — `196 KiB` C Wine / `2,076` LOC) ke Rust `#![no_std]` PE64 bebas `ucrtbase`, menaikkan Rust PE64 dari **`38 → 43`** dan memangkas overhead IPC/alokasi hot-path.

## 2. Pendekatan
- **Dipilih — Pendekatan 1:** port 1:1 penuh `#![no_std]` Rust + optimasi hot-path ringan (stack buffer `512 B` di `nsi.dll`, hapus `CreateSemaphoreW` di `DllMain` `powrprof.dll`, DES-ECB murni di `cryptbase`, RX thunk pool `4096 B` di `atlthunk`).
- **Ditolak — Pendekatan 2:** stub parsial tanpa DES & thunk pool (berisiko merusak caller NTLM/ATL/anti-cheat).

## 3. Rincian 5 Target (`0` `ucrtbase`/`msvcrt`, exact COFF exports/ordinals/`NONAME`)
1. **`atlthunk.dll` (`4` export):** x86-64 RX thunk pool `4096 B` (`mov [rip+disp], rcx; jmp [rip+disp]`) via `kernel32!{VirtualAlloc,VirtualProtect,VirtualFree}` + spinlock atomik.
2. **`nsi.dll` (`26` export: `11` real + `15` stub):** wrapper `\\.\Nsi` via `DeviceIoControl` (`0x121000`, `0x121004`, `0x121008`, `0x121010`), stack fast-path `512 B`, fallback `HeapAlloc`/`HeapFree`.
3. **`dwmapi.dll` (`84` export incl. `47` `NONAME`):** `DwmIsCompositionEnabled`, `DwmGetWindowAttribute`, `DwmGetCompositionTimingInfo` (`cbSize=0x124`, packed), `DwmFlush` (`NtDelayExecution`).
4. **`powrprof.dll` (`34` export):** `CallNtPowerInformation`, `GetPwrCapabilities`, `IsPwr*Allowed` (`NtPowerInformation`), `GetPwrDiskSpindownRange` (parser desimal UTF-16 tanpa `wcstol`, lock in-process tanpa `CreateSemaphoreW`).
5. **`cryptbase.dll` (`11` export):** `SystemFunction036` (`RtlGenRandom` via `NtQuerySystemInformation(23)`), `SystemFunction001..005` (DES-ECB murni `#![no_std]`), `SystemFunction040/041` (`STATUS_SUCCESS`).

## 4. Build & Verifikasi
- Disable `atlthunk`, `dwmapi`, `powrprof` di `scripts/build-wine.sh` (`v13`); pertahankan `nsi` & `cryptbase` untuk `i386-windows` WoW64 (seluruh 5 `x86_64-windows` ditimpa Rust di `scripts/package-runner.sh`).
- Verifikasi: `cargo test --workspace`, `clippy -D warnings`, Python unittests (`test_rust_pe.py` + DES vector check), `packaging_smoke.sh`, `proton doctor`, dan E2E **14/14 PASS, 0 WARN, 0 FAIL**.
