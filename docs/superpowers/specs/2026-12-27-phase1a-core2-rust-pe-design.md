# Dolphin Proton — Fase 1 (Wave 1A-Core-2): 4 `#![no_std]` Rust PE64 DLLs

- **Tanggal:** 2026-12-27
- **Branch kerja:** `exp/phase1a-core2` (worktree `.worktrees/phase1a-core2`, basis `1c27cee`)
- **Branch target (setelah disetujui user):** `feat/deep-trim-size-optimization` (jangan sentuh `main` @ `b7fe999`)

## 1. Tujuan & Alasan
Mengganti 4 DLL aktif Wave 1A-Core-2 (`userenv.dll`, `wtsapi32.dll`, `hid.dll`, `pdh.dll` — `200 KiB` C Wine / `4,232` LOC / `282` export) ke Rust `#![no_std]` PE64 bebas `ucrtbase`/`msvcrt`, menaikkan Rust PE64 dari **`43 → 47`** dan C Wine PE dari **`240 → 236`**, dengan fokus pada latency input gamepad (`hid.dll`) dan pemangkasan overhead heap/CRT.

## 2. Di Luar Cakupan (Digeser)
- **`wow64cpu.dll` (`32 KiB`, 9 export):** assembly far-jump 32↔64-bit (`syscall_32to64`, `BTCpuSimulate`) yang terikat langsung ke `ntdll` TEB (`TlsSlots[WOW64_TLS_CPURESERVED]`) dan `wow64.dll` → digeser ke **Fase 6A/6B** (Loader/`ntdll`).
- **`uxtheme.dll`:** tetap ditunda ke **Fase 5D**.

## 3. Pendekatan
- **Dipilih — Opsi 1:** port 1:1 penuh `#![no_std]` keempat DLL sekaligus dalam 1 wave (`build-wine.sh` `v14`, disable `wtsapi32` & `pdh`, 1× E2E 14 game, unit test `rustc --test` untuk `hidp.rs` & helper `pdh`).
- **Ditolak — Opsi 2:** pecah 2A/2B (butuh 2× siklus build/E2E).
- **Ditolak — Opsi 3:** stub parsial `pdh.dll` (berisiko terhadap anti-cheat/telemetry).

## 4. Rincian 4 Target (`0` `ucrtbase`/`msvcrt`, exact COFF exports/ordinals/`NONAME`)
1. **`userenv.dll` (`23` export incl. `@138` `NONAME`):** `CreateEnvironmentBlock`, `DestroyEnvironmentBlock`, `ExpandEnvironmentStringsForUser{A,W}`, `Get{User,Profiles,AllUsers,DefaultUser}ProfileDirectory{A,W}`, `GetProfileType`, `LoadUserProfile{A,W}`, `UnloadUserProfile`, GP/AppContainer stubs. Impor: `advapi32`, `kernel32`, `ntdll`. *(Tetap aktif di `build-wine.sh` untuk WoW64 & `services.exe`; x64 di-override Rust.)*
2. **`wtsapi32.dll` (`52` export):** `WTSEnumerateProcesses{A,W,ExA,ExW}` (perbaiki leak `nt_info` Wine), `WTSEnumerateSessions{A,W,ExA,ExW}`, `WTSQuerySessionInformation{A,W}`, `WTSQueryUserToken`, `WTSFreeMemory{,ExA,ExW}`, dan seluruh stub eksak. Impor: `advapi32`, `kernel32`, `ntdll`. *(Disable di `build-wine.sh`: `enable_wtsapi32=no`.)*
3. **`hid.dll` (`44` export):**
   - `hidd.rs`: `sync_ioctl` ke `hidclass.sys` via `kernel32!DeviceIoControl`, `HeapAlloc`/`HeapFree`.
   - `hidp.rs`: port 1:1 `HidP_*` binary-exact terhadap `struct hid_preparsed_data` (`magic = "HidP KDR"`), `copy_bits`, `mul_div` `i64` murni. Impor: `kernel32` saja. *(Tetap aktif di `build-wine.sh` untuk link `dinput8` & WoW64; x64 di-override Rust.)*
4. **`pdh.dll` (`163` export):** query/counter engine penuh (`PdhOpenQuery{,A,W}`, `PdhCloseQuery`, `PdhAdd{,English}Counter{A,W}`, `PdhCollectQueryData{,Ex,WithTime}`, `PdhGet{Formatted,Raw}CounterValue`, `PdhCalculateCounterFromRawValue` dengan `pow10_f64` murni tanpa `libm`, `PdhLookupPerf{IndexByName,NameByIndex}{A,W}`, `PdhMakeCounterPath{A,W}`, `PdhValidatePath{,Ex}{A,W}`, `PdhVb*`, stub eksak), spinlock atomik menggantikan `CRITICAL_SECTION`. Impor: `kernel32` saja. *(Disable di `build-wine.sh`: `enable_pdh=no`.)*

## 5. Build & Verifikasi
- `scripts/build-wine.sh` bump `v13 → v14` (`enable_wtsapi32=no enable_pdh=no`).
- Verifikasi: `rustc --test` (`hidp.rs` & helper `pdh`), `cargo test --workspace`, `clippy -D warnings`, seluruh Python unittests (`test_rust_pe.py` 15/15), `tests/packaging_smoke.sh`, `proton doctor`, dan E2E **14/14 PASS, 0 WARN, 0 FAIL** (`--duration 30`), lalu stop sebelum merge.
