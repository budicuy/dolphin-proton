# Dolphin Proton — Fase 1 Full Completion & Audit Report

- **Branch:** `feat/deep-trim-size-optimization` (`23985bc..572cac5`, merged cleanly from `exp/phase1bc-rust-pe`)
- **Date:** `2026-12-28`
- **Base (`main` untouched):** `b7fe999`
- **Baseline Reference (C Wine DLLs):** `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/dist/dolphin-proton-0.3.0` (`mtime=1798366268`)
- **Total Fase 1 DLLs Replaced:** `36` (`4,341,760 B` / `4.14 MiB` C Wine → **`408,576 B` / `0.39 MiB` stripped Rust `#![no_std]` PE64**, **`-90.6%`**)
- **Total Rust PE64 Modules (`x86_64-windows`):** `59` (`516,096 B` / `504.0 KiB` stripped; `58` `.dll`/`.ax` + `steam.exe`; `0` `ucrtbase`/`msvcrt` imports; excludes 3 `files/bin/win32/` bridges)
- **Runtime E2E Status:** **`14/14 PASS`** (30s fresh-prefix batch + `zzz` re-run) & **`wuwa` 5-minute PASS (`303.4s`, `rc=143`, `43,056` lines, `dxvk,vkd3d,swapchain`)**

---

## Summary by Wave

| Wave | Commit(s) | DLLs | C Wine Size | Rust Stripped | Delta | Reduction |
|---|---|---:|---:|---:|---:|---:|
| `Wave 1A-Quick` | `98353d0..23e9f6b` | 15 | `290,816 B` (`284.0 KiB`) | `35,840 B` (`35.0 KiB`) | `-254,976 B` (`-249.0 KiB`) | `-87.7%` |
| `Wave 1A-Core-1` | `7bbd429..1c27cee` | 5 | `200,704 B` (`196.0 KiB`) | `27,648 B` (`27.0 KiB`) | `-173,056 B` (`-169.0 KiB`) | `-86.2%` |
| `Wave 1A-Core-2` | `d32cd17..7189866` | 4 | `204,800 B` (`200.0 KiB`) | `45,568 B` (`44.5 KiB`) | `-159,232 B` (`-155.5 KiB`) | `-77.8%` |
| `Batch 1C-Quick` | `3364a5e` | 6 | `2,252,800 B` (`2,200.0 KiB`) | `29,184 B` (`28.5 KiB`) | `-2,223,616 B` (`-2,171.5 KiB`) | `-98.7%` |
| `Batch 1B-Core` | `3844055..a689d3d` | 6 | `1,392,640 B` (`1,360.0 KiB`) | `270,336 B` (`264.0 KiB`) | `-1,122,304 B` (`-1,096.0 KiB`) | `-80.6%` |
| **Total Fase 1** | **`23985bc..572cac5`** | **36** | **`4,341,760 B` (`4.14 MiB`)** | **`408,576 B` (`0.39 MiB`)** | **`-3,933,184 B` (`-3.75 MiB`)** | **`-90.6%`** |

*(Measured directly via `scripts/build-rust-pe.py --target all` + `llvm-strip --strip-unneeded` against the untouched C Wine baseline `dist/dolphin-proton-0.3.0`. All 36 DLLs passed exact `(active_exports, empty_slots)` parity checks and recorded `CRT_HITS=[]`.)*

---

## Full Per-DLL Inventory (36 Fase 1 `#![no_std]` Rust PE64 DLLs)

> **Legend:** `Exports` = `active / NONAME / fwd` (`empty` slots noted where > 0). `Wine Build` = status in `scripts/build-wine.sh` (`disabled` = `enable_<mod>=no` permanently; `kept for i386/link` = built only for WoW64 stub source or Wine link dependency, x64 binary always overridden by Rust in `scripts/package-runner.sh`).

### Wave 1A-Quick (15 DLLs — `284.0 KiB` → `35.0 KiB`)

| File | C Wine | Rust Stripped | Delta | Exports (`act/nn/fwd`) | Wine Build | Implementation Notes |
|---|---:|---:|---:|---|---|---|
| `icmp.dll` | `8.0 KiB` | `1.5 KiB` | `-6.5 KiB` | `8 / 0 / 8` | `disabled` | Pure forwarder stub (`forwarder_stub`), 0 imports |
| `normaliz.dll` | `8.0 KiB` | `1.5 KiB` | `-6.5 KiB` | `5 / 0 / 5` | `kept for i386` | Pure forwarder stub (WoW64 stub source kept), 0 imports |
| `security.dll` | `8.0 KiB` | `3.5 KiB` | `-4.5 KiB` | `36 / 0 / 36` | `disabled` | Pure forwarder stub, 0 imports |
| `sfc.dll` | `8.0 KiB` | `2.0 KiB` | `-6.0 KiB` | `16 / 9 / 16` | `disabled` | Pure forwarder stub preserving 9 exact `NONAME` ordinals |
| `wmi.dll` | `8.0 KiB` | `4.0 KiB` | `-4.0 KiB` | `45 / 0 / 45` | `disabled` | Pure forwarder stub, 0 imports |
| `usp10.dll` | `8.0 KiB` | `3.5 KiB` | `-4.5 KiB` | `44 / 0 / 44` | `disabled` | Pure forwarder stub, 0 imports |
| `lz32.dll` | `12.0 KiB` | `2.0 KiB` | `-10.0 KiB` | `12 / 0 / 12` | `disabled` | Pure forwarder stub, 0 imports |
| `shfolder.dll` | `28.0 KiB` | `1.5 KiB` | `-26.5 KiB` | `2 / 0 / 2` | `disabled` | Pure forwarder stub, 0 imports |
| `iprop.dll` | `24.0 KiB` | `1.5 KiB` | `-22.5 KiB` | `8 / 0 / 8` | `disabled` | Pure forwarder stub, 0 imports |
| `psapi.dll` | `36.0 KiB` | `3.0 KiB` | `-33.0 KiB` | `27 / 0 / 27` | `kept for i386` | 27/27 forwarders to `kernel32.K32*` |
| `audioses.dll` | `24.0 KiB` | `1.5 KiB` | `-22.5 KiB` | `0 / 0 / 0` | `disabled` | Minimal DLL stub (baseline has 0 active exports, 1 empty slot) |
| `mferror.dll` | `12.0 KiB` | `1.5 KiB` | `-10.5 KiB` | `0 / 0 / 0` | `disabled` | Minimal DLL stub (resource-only in baseline, 0 exports) |
| `bcryptprimitives.dll` | `32.0 KiB` | `2.0 KiB` | `-30.0 KiB` | `1 / 0 / 0` | `disabled` | `ProcessPrng` → `advapi32!SystemFunction036` |
| `msimg32.dll` | `32.0 KiB` | `1.5 KiB` | `-30.5 KiB` | `5 / 0 / 3` | `kept for link` | `uxtheme` delay-import source kept; 3 forwarders + `kernel32` |
| `avrt.dll` | `36.0 KiB` | `4.5 KiB` | `-31.5 KiB` | `14 / 0 / 0` | `disabled` | Real MMCSS priority boost via 64-slot atomic table + `kernel32!SetThreadPriority` |

### Wave 1A-Core-1 (5 DLLs — `196.0 KiB` → `27.0 KiB`)

| File | C Wine | Rust Stripped | Delta | Exports (`act/nn/fwd`) | Wine Build | Implementation Notes |
|---|---:|---:|---:|---|---|---|
| `atlthunk.dll` | `32.0 KiB` | `3.0 KiB` | `-29.0 KiB` | `4 / 0 / 0` | `disabled` | ATL thunk pool, `kernel32` only |
| `nsi.dll` | `40.0 KiB` | `8.0 KiB` | `-32.0 KiB` | `26 / 0 / 0` | `kept for i386` | `512 B` stack fast-path, binary-exact `nsiproxy` IOCTL ABI |
| `dwmapi.dll` | `52.0 KiB` | `4.5 KiB` | `-47.5 KiB` | `84 / 47 / 0` | `disabled` | Exact 47 `NONAME` ordinals; `kernel32,ntdll,user32` |
| `powrprof.dll` | `36.0 KiB` | `5.0 KiB` | `-31.0 KiB` | `34 / 0 / 0` | `disabled` | Power scheme/info APIs; `advapi32,kernel32,ntdll` |
| `cryptbase.dll` | `36.0 KiB` | `6.5 KiB` | `-29.5 KiB` | `11 / 0 / 0` | `kept for i386` | Full DES `SystemFunction001..005` + `SystemFunction036` spinlock |

### Wave 1A-Core-2 (4 DLLs — `200.0 KiB` → `44.5 KiB`)

| File | C Wine | Rust Stripped | Delta | Exports (`act/nn/fwd`) | Wine Build | Implementation Notes |
|---|---:|---:|---:|---|---|---|
| `userenv.dll` | `36.0 KiB` | `9.5 KiB` | `-26.5 KiB` | `23 / 1 / 0` | `kept for i386/link` | Environment block & profile dirs (`@138` `NONAME`) |
| `wtsapi32.dll` | `48.0 KiB` | `7.0 KiB` | `-41.0 KiB` | `52 / 0 / 0` | `disabled` | Session query/notification stubs; `advapi32,kernel32,ntdll` |
| `hid.dll` | `48.0 KiB` | `15.0 KiB` | `-33.0 KiB` | `44 / 0 / 0` | `kept for link` | Binary-exact `hid_preparsed_data` (`HidD_*`/`HidP_*`) |
| `pdh.dll` | `68.0 KiB` | `13.0 KiB` | `-55.0 KiB` | `163 / 0 / 0` | `disabled` | Full query/counter engine, pure `pow10_f64` (no `libm`), spinlock |

### Batch 1C-Quick (6 DLLs — `2,200.0 KiB` → `28.5 KiB`)

| File | C Wine | Rust Stripped | Delta | Exports (`act/nn/fwd`) | Wine Build | Implementation Notes |
|---|---:|---:|---:|---|---|---|
| `d2d1.dll` | `464.0 KiB` | `5.5 KiB` | `-458.5 KiB` | `12 / 0 / 0` | `overridden` | Pure math helpers + `E_NOTIMPL` factories (0 game imports; 0 imports) |
| `evr.dll` | `360.0 KiB` | `3.5 KiB` | `-356.5 KiB` | `28 / 0 / 0` | `overridden` | COM lifecycle + `MFCopyImage`/`MFGetPlaneSize`/`MFGetStrideForBitmapInfoHeader`/`MFIsFormatYUV` |
| `cryptui.dll` | `356.0 KiB` | `3.5 KiB` | `-352.5 KiB` | `48 / 0 / 0` | `overridden` | Cert dialog stubs (`ERROR_CANCELLED`), `kernel32` only |
| `wldap32.dll` | `352.0 KiB` | `8.5 KiB` | `-343.5 KiB` | `245 / 0 / 0` *(79 empty)* | `overridden` | 324 ordinal slots (`245` active + `79` `RVA=0x0` gaps); 0 imports |
| `mscms.dll` | `316.0 KiB` | `6.0 KiB` | `-310.0 KiB` | `104 / 0 / 0` | `overridden` | `GetColorDirectory{A,W}` + ICC stubs, `kernel32` only |
| `dsound.dll` | `352.0 KiB` | `1.5 KiB` | `-350.5 KiB` | `14 / 0 / 0` | `overridden` | `DSERR_NODRIVER` fallback; rollback guard passed on all 14 games |

### Batch 1B-Core (6 DLLs — `1,360.0 KiB` → `264.0 KiB`)

| File | C Wine | Rust Stripped | Delta | Exports (`act/nn/fwd`) | Wine Build | Implementation Notes |
|---|---:|---:|---:|---|---|---|
| `cfgmgr32.dll` | `140.0 KiB` | `49.5 KiB` | `-90.5 KiB` | `276 / 0 / 0` | `overridden` | PnP Registry tree + DevObject query + notifications (`CM_MapCrToWin32Err` parity) |
| `propsys.dll` | `268.0 KiB` | `30.5 KiB` | `-237.5 KiB` | `208 / 21 / 0` *(212 empty)* | `overridden` | 420 slots; COM `IPropertyStore`/`IPropertyStoreCache`, `PropVariant*`, `PROPERTYKEY` |
| `bcrypt.dll` | `96.0 KiB` | `35.0 KiB` | `-61.0 KiB` | `62 / 0 / 0` | `overridden` | Pure-Rust MD2/4/5, SHA-1/256/384/512, HMAC, PBKDF2, RNG + exact `bcrypt.so` `WINE_UNIX_CALL` ABI |
| `iphlpapi.dll` | `272.0 KiB` | `53.5 KiB` | `-218.5 KiB` | `181 / 0 / 0` | `overridden` | Built on Rust `nsi.dll` (`dnsapi`, `ws2_32`, `ntdll`, `advapi32`, `kernel32`) |
| `winmm.dll` | `216.0 KiB` | `44.0 KiB` | `-172.0 KiB` | `189 / 3 / 0` | `overridden` | Lock-free `timeGetTime`/`timeBeginPeriod`, RIFF `mmio*`, dedicated MTA COM pump + async `waveOut`/`waveIn` |
| `shlwapi.dll` | `368.0 KiB` | `51.5 KiB` | `-316.5 KiB` | `851 / 488 / 217` | `overridden` | 217 PE forwarders + **232 6-byte IAT `jmp` thunks** (`-import` ABI) + string/path/assoc/color/shared/SEH varargs |

*(Note: Batch 1B-Core + 1C-Quick DLLs are packaged from `build/stage/rust-pe/x86_64-windows/` in `scripts/package-runner.sh` over Wine `v14`; disabling their C Wine configure targets is tracked alongside Fase 2/5 cleanup once `i386-windows` WoW64 stub sources and internal Wine links are decoupled.)*

---

## Deferred Modules (Out of Fase 1 Scope)

| File | C Wine Size | Deferred To | Reason |
|---|---:|---|---|
| `uxtheme.dll` | `192.0 KiB` (`196,608 B`) | Fase 5D | Visual theme/GUI coupling with `user32`/`comctl32` |
| `msvcp90.dll` | `896.0 KiB` (`917,504 B`) | Fase 5A | Requires 14-game gameplay + cutscene `strace` audit before pruning |
| `msvcr90.dll` | `568.0 KiB` (`581,632 B`) | Fase 5A | Paired legacy VC9 CRT; audit with `msvcp90.dll` |
| `comctl32.dll` | `880.0 KiB` (`901,120 B`) | Fase 5D | Heavy GUI controls; evaluate real usage vs minimal stub |
| `comctl32_v6.dll` | `1,028.0 KiB` (`1,052,672 B`) | Fase 5D | Heavy GUI controls v6; paired with `comctl32.dll` |

---

## Field Findings & Critical Root-Cause Fixes

### 1. `shlwapi.dll` `-import` ABI Regression (Fixed in `a689d3d`)
- **Symptom:** `stella_sora` crashed at `4.7s` (`Unhandled page fault on execute access to 0000000000000000`, `rc=5`).
- **Root cause:** Wine's `shlwapi.spec` marks `232` exports (`kernelbase.*` / `shcore.*`) as `-import`. Turning them into PE forwarder strings breaks callers expecting executable code RVAs.
- **Fix:** Added `win32/dll/shlwapi/imp_thunks.rs` emitting 232 6-byte Win64 IAT thunks (`jmp qword ptr [rip + __imp_<sym>]`), preserving the exact `217` PE forwarders / `634` executable code RVAs split (`+2,560 B` only). Added permanent regression assertion in `tests/test_rust_pe.py`.
- **Verification:** `stella_sora` passed cleanly (`32.7s`, `1,105` lines, `dxvk,swapchain`).

### 2. Missing Default Prefix Seed — WuWa Loading-Screen `rc=5` (Fixed in `572cac5`)
- **Symptom:** Interactive 5-minute Wuthering Waves test against the unseeded worktree runner exited silently with `rc=5` on the post-login loading screen (`90.6s`, before entering `AkiWorld_WP`).
- **Systematic 8-run bisection (proving all 36 Fase 1 Rust DLLs are clean):**

| Run | Configuration | Status | Time | RC | Lines | Markers |
|---|---|---|---:|---:|---:|---|
| Baseline (5m) | Worktree `exp/phase1bc-rust-pe` (no `seed.bin.zlib`) | FAIL | `90.6s` | `5` | `13,306` | `dxvk,swapchain` |
| Run 1 | Worktree + 6 Batch 1B-Core C Wine | FAIL | `94.3s` | `5` | `13,302` | `dxvk,swapchain` |
| Run 2b | Worktree + all 12 Batch 1B+1C C Wine | FAIL | `106.9s` | `5` | `13,302` | `dxvk,swapchain` |
| Run 3 | Worktree + 4 Wave 1A-Core-2 C Wine | FAIL | `85.1s` | `5` | `13,257` | `dxvk,swapchain` |
| Run 4b | Worktree + all 24 Wave 1A C Wine | FAIL | `85.6s` | `5` | `13,239` | `dxvk,swapchain` |
| Run 5 | Parent baseline `dist/dolphin-proton-0.3.0` (with seed) | **PASS** | `138.9s` | `143` | `20,177` | `dxvk,swapchain` |
| Run 6 | Worktree + all 36 Fase 1 DLLs C Wine (no seed) | FAIL | `87.4s` | `5` | `13,198` | `dxvk,swapchain` |
| Run 7 | Worktree + Fase 0 restored (all 36 Fase 1 Rust, no seed) | FAIL | `79.4s` | `5` | `13,281` | `dxvk,swapchain` |
| Run 8 | Worktree + parent `seed.bin.zlib` (fallback: missing `regedit.exe`) | FAIL | `94.8s` | `5` | `13,255` | `dxvk,swapchain` |
| **Seeded 5m** | **Worktree + fresh `DOLPHIN_PROTON_GENERATE_SEED=1` (all Fase 0 + 36 Rust)** | **PASS** | **`303.4s`** | **`143`** | **`43,056`** | **`dxvk,vkd3d,swapchain`** |

- **Root cause:** `scripts/package-runner.sh` defaulted `DOLPHIN_PROTON_GENERATE_SEED` to `0`, omitting `files/share/dolphin-prefix-seed/seed.bin.zlib` while `shrink-wow64-stubs.py` still trimmed `i386-windows/` to 32 stubs. Fresh prefixes fell back to `wineboot -u`, which hit `C:\windows\syswow64\rundll32.exe: c0000135` and left WoW64/prefix state incomplete for ACE. (Parent's older `seed.bin.zlib` also referenced Fase-0-pruned `regedit.exe`.)
- **Fix:** Changed default to `DOLPHIN_PROTON_GENERATE_SEED:-1` in `scripts/package-runner.sh` (`572cac5`), with explicit `DOLPHIN_PROTON_GENERATE_SEED=0` in synthetic `tests/packaging_smoke.sh`.

### 3. Empty `RVA=0x0` Ordinal Slots
- Baseline `wldap32.dll` (`324` slots = `245` active + `79` `RVA=0x0` gaps) and `propsys.dll` (`420` slots = `208` active incl. `21` `NONAME` + `212` `RVA=0x0` gaps) match Rust outputs 1:1. `_parse_exports` in `tests/test_rust_pe.py` filters empty `RVA=0x0` slots.

### 4. Minor Cleanups (Resolved Post-Merge) & Remaining Deferred Items
- **Resolved:** `win32/dll/shlwapi/lib.rs` stale doc comment and 2 `dead_code` warnings (`copy_ascii_to_u8`, `copy_u8_bounded`) cleaned up.
- **Resolved:** `win32/dll/nsi/lib.rs` 2 `unused_unsafe` and 11 `private_interfaces` warnings eliminated (`0` compiler warnings across all 62 Rust PE64 targets).
- **Resolved:** `scripts/trim-wine-share.py` now prunes `mscms.dll,-1` inside `[ColorFiles]` only (preserving `[FakeDlls]`), eliminating harmless `setupapi` `copy error 1812` in `bootstrap.log`.
- **Deferred:** `win32/dll/bcrypt/` stack-secret zeroization and `PSEUDO_ALGORITHMS` magic check (bundle with Fase 2B `bcrypt.so` RustCrypto).
- Seed generation note: harmless `00d4:err:wintrust:DllRegisterServer Failed to acquire cryptographic context: 2148073495` observed during `generate-prefix-seed.py` (no impact on 5-minute gameplay).

---

## Post-Fase-1 Verification Summary (`572cac5`)

### Test Suite Results
- `cargo test --workspace`: **PASS**
- `cargo clippy --workspace --all-targets -- -D warnings`: **0 warnings**
- Host `rustc --edition 2024 --test --crate-type lib` (8 DLLs: `d2d1`, `wldap32`, `cfgmgr32`, `propsys`, `bcrypt`, `iphlpapi`, `winmm`, `shlwapi`): **8/8 PASS**
- `python3 -m unittest discover -s tests -p "test_*.py" -v`: **`65` PASS, `2` skipped** (`test_rust_pe.py` **17/17 PASS**)
- `bash tests/packaging_smoke.sh`: **`ALL CHECKS PASSED`**
- `./dist/dolphin-proton-0.3.0/proton doctor`: **all `[OK]`** (`sync:tier: active=ntsync`)
- `scripts/e2e-games-test.py --duration 30 --keep-logs` (fresh prefix, 14 games): **`14 PASS, 0 WARN, 0 FAIL`** (`zzz` passed cleanly `32.8s, rc=143, lines=691, dxvk,swapchain` on immediate re-run after cold-prefix flake)
- Interactive fresh-prefix WuWa 5-minute run (`--duration 300 --keep-logs`, seeded): **`PASS` (`303.4s`, `rc=143`, `43,056` lines, `dxvk,vkd3d,swapchain`)** — clean 10-line `bootstrap.log`, `0` fallback warnings, `0` mentions/errors from the 12 new Fase 1B+1C DLLs, `0` `Unhandled`/`page fault`/`DEVICE_LOST`/`segfault`

### Size & File Count Trajectory vs Baseline (`f92ad4c`)

| Metric | Baseline (`f92ad4c`) | Fase 0 (`23985bc`) | Wave 1A-Core-2 (`7189866`) | Fase 1 Final (`572cac5`, seeded) | Total Delta vs `f92ad4c` |
|---|---:|---:|---:|---:|---:|
| Total unpacked | `125,069,848 B` (`119.28 MiB`) | `106,371,081 B` (`101.44 MiB`) | `105,783,693 B` (`100.88 MiB`) | **`102,434,727 B` (`97.69 MiB`)** | **`-21.59 MiB` (`-18.1%`)** |
| Tarball `.tar.zst` | `28,709,148 B` (`27.38 MiB`) | `26,529,281 B` (`25.30 MiB`) | `26,627,494 B` (`25.39 MiB`) | **`26,000,702 B` (`24.80 MiB`)** | **`-2.58 MiB` (`-9.4%`)** |
| `x86_64-windows` | `471` files (`59.69 MiB`) | `283` files (`42.05 MiB`) | `283` files (`41.49 MiB`) | `283` files (**`38.30 MiB`**) | **`-188` files (`-21.39 MiB`)** |
| `seed.bin.zlib` | `420,169 B` (`410.3 KiB`) | `328,313 B` (`320.6 KiB`) | `328,397 B` (`320.7 KiB`) | **`325,477 B` (`317.8 KiB`)** | **`-92.5 KiB` (`-22.5%`)** |
| Rust PE64 (`x86_64-windows`) | `19` modules | `23` modules | `47` modules | **`59` modules (`516,096 B`)** | **`+40` Rust PE64** |

*(Note: pre-seed `fd94db5` unpacked size was `102,108,728 B` / `97.38 MiB` and `.tar.zst` was `25,710,441 B` / `24.52 MiB`; adding the required default `seed.bin.zlib` (`325,477 B`) brings final shipped size to `102,434,727 B` / `97.69 MiB` and `26,000,702 B` / `24.80 MiB`.)*

---

## Remaining C Wine Inventory Entering Fase 2

| Directory | Wine Files Left | Size | Next Target |
|---|---:|---:|---|
| `files/bin/` | `2` | `0.93 MiB` | `wineserver` (`939.2 KiB`) → Fase 3; `wine` (`9.9 KiB`) → Fase 6A |
| `files/lib/wine/x86_64-unix/` | `24` | `5.06 MiB` | **Fase 2** (`14` `.so`: 2A tiny, 2B `bcrypt`/`nsiproxy`/`winebus`, 2C PipeWire dropping `winepulse`+`winealsa`) |
| `files/lib/wine/x86_64-windows/` | `224` *(283 incl. 59 Rust)* | `38.30 MiB` | Fase 5 (CRT/COM/GUI/imaging/audio) & Fase 6 (NT core/`.sys`) |
| `files/share/wine/` | `81` | `6.66 MiB` | 24 NLS (`5.81 MiB`), 56 fonts (`791.9 KiB`), `wine.inf` → Fase 6C |
