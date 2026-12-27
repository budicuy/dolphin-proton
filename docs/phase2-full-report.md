# Dolphin Proton — Fase 2 Full Completion & Audit Report

- **Branch:** `exp/phase2-rust-unixlib` (`495e3f4..4b9cc32`, awaiting merge approval into `feat/deep-trim-size-optimization`)
- **Date:** `2026-12-28`
- **Base (`main` untouched):** `b7fe999`
- **Baseline Reference (C Wine Unixlibs):** `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/dist/dolphin-proton-0.3.0` (`mtime=1798366268`)
- **Total Fase 2 C Wine `.so` Eliminated:** `14` (`12` replaced with `#![no_std]` Rust `cdylib` + `2` permanently deleted: `winepulse.so`, `winealsa.so`)
- **Size Reduction (14 Fase 2 Unixlibs):** `620,544 B` (`606.0 KiB`) → **`330,480 B` (`322.7 KiB`)**, **`-290,064 B` (`-46.7%`)**
- **Total Rust ELF Unixlibs (`x86_64-unix`):** `15` (`361,816 B` / `353.3 KiB`; `DT_NEEDED <= {"libc.so.6"}`, max `GLIBC <= 2.34 <= 2.35`)
- **Remaining C Wine `x86_64-unix`:** `10` files (`6` `.so`: `ntdll.so`, `win32u.so`, `winevulkan.so`, `winewayland.so`, `winex11.so`, `winegstreamer.so` + `4` loaders: `wine`, `wine64`, `wine-preloader`, `wine64-preloader`)
- **Runtime E2E Status:** **`14/14 PASS`** (30s fresh-prefix batch, `004b62b`), **`wuwa` 10-minute interactive PASS (`603.6s`, `rc=143`, `124,607` lines, smooth audio verified)**, and **`wuwa` `winebus`-fix sanity PASS (`32.7s`, `44,963` lines, `0` errors)**

---

## Summary by Batch

| Batch | Commit(s) | C `.so` Eliminated | C Wine Size | Rust Stripped | Delta | Reduction |
|---|---|---:|---:|---:|---:|---:|
| `2A-Tiny` (`winspool`, `amd_ags_x64`, `msv1_0`, `mmdevapi`, `wineusb`) | `21ce088..7d0824e` | 5 | `52,352 B` | `32,136 B` | `-20,216 B` | `-38.6%` |
| `2A-Core` (`dwrite`, `mountmgr`, `secur32`) | `8e75e4f..7e56499` *(+`4b9cc32`)* | 3 | `80,576 B` | `62,192 B` | `-18,384 B` | `-22.8%` |
| `2B-Core` (`bcrypt`, `nsiproxy`, `winebus`) | `4c0ab12..HEAD` | 3 | `209,776 B` | `152,472 B` | `-57,304 B` | `-27.3%` |
| `2C-Audio` (`winepipewire`, drop `winepulse`+`winealsa`) | `e854e1c..ba5f47a` | 3 | `277,840 B` | `83,680 B` | `-194,160 B` | `-69.9%` |
| **Total Fase 2** | **`495e3f4..HEAD`** | **14** | **`620,544 B` (`606.0 KiB`)** | **`330,480 B` (`322.7 KiB`)** | **`-290,064 B` (`-283.3 KiB`)** | **`-46.7%`** |

*(Measured directly from final packaged `dist/dolphin-proton-0.3.0/files/lib/wine/x86_64-unix/` against the untouched C Wine baseline.)*

---

## Full Per-Module Inventory (15 Rust `#![no_std]` ELF Unixlibs)

### 12 Fase 2 Replaced + 2 Permanently Deleted

| File | C Wine | Rust Stripped | Delta | `DT_NEEDED` | Max `GLIBC` | Implementation Notes |
|---|---:|---:|---:|---|---|---|
| `winspool.so` | `6,544 B` | `4,136 B` | `-2,408 B` | *(none)* | *(none)* | Minimal print stub; zero libc imports dropped by `-Wl,--as-needed` |
| `amd_ags_x64.so` | `9,216 B` | `6,280 B` | `-2,936 B` | `libc.so.6` | `2.34` | AMD AGS DRM thunk; preserves AMD GPU compatibility |
| `msv1_0.so` | `10,032 B` | `4,520 B` | `-5,512 B` | `libc.so.6` | `2.2.5` | Minimal NTLM auth unixlib |
| `mmdevapi.so` | `10,752 B` | `6,336 B` | `-4,416 B` | `libc.so.6` | `2.2.5` | `spatial.c` replacement; fixed env OOB read & null slice UB |
| `wineusb.so` | `15,808 B` | `10,864 B` | `-4,944 B` | `libc.so.6` | `2.34` | Lazy `libusb` USB unixlib; `EXIT_LOCK` & device-ref hardening |
| `dwrite.so` | `17,448 B` | `14,416 B` | `-3,032 B` | `libc.so.6` | `2.34` | Lazy `libfreetype.so.6` bridge (`FtOutline` unsigned FreeType 2.15.0 ABI) |
| `mountmgr.so` | `28,488 B` | `22,880 B` | `-5,608 B` | `libc.so.6` | `2.34` | `/proc/mounts` + `statvfs` + `/sys/block`, zero D-Bus; cached `ntdll_get_unix_file_name` |
| `secur32.so` | `34,640 B` | `24,896 B` | `-9,744 B` | `libc.so.6` | `2.34` | `22/22` funcs, lazy `libgnutls.so.30`; `calloc` + `privkey_export_x509` check (`4b9cc32`) |
| `bcrypt.so` | `58,576 B` | `55,496 B` | `-3,080 B` | `libc.so.6` | `2.34` | `18/18` funcs, runtime `CPUID` AES-NI/PCLMULQDQ + constant-time SW + 3DES-CBC + lazy GnuTLS/GMP/gcrypt |
| `nsiproxy.so` | `63,048 B` | `57,520 B` | `-5,528 B` | `libc.so.6` | `2.34` | `7/0` funcs, direct `NETLINK_ROUTE` + `/proc/net/*` + ICMP |
| `winebus.so` | `88,152 B` | `39,456 B` | `-48,696 B` | `libc.so.6` | `2.14` | `17/0` funcs, zero `libudev`/SDL2; `hidraw`→`evdev`, netlink groups `1\|2` (`KERNEL\|UDEV` + `libudev` header parse), stops sysfs walk at first `usb_device`, Xbox/DS4/DS5/Switch Pro, `FF_RUMBLE` |
| `winepipewire.so` | `124,624 B` | `83,680 B` | `-40,944 B` | `libc.so.6` | `2.34` | `39/39` funcs, PipeWire `>= 1.2.0` probe + `PW_STREAM_FLAG_RT_PROCESS` (`RLIMIT_RTTIME` guard) + clock-steered `TimerGrid` (`pw_stream_get_time_n`) + decoupled `held_bytes` / `2×` SPSC ring + render-only Pulse/ALSA fallback + empty MIDI stub |
| `winepulse.so` | `86,640 B` | **deleted** | `-86,640 B` | — | — | Permanently disabled (`--without-pulse` in Wine `v15`) |
| `winealsa.so` | `66,576 B` | **deleted** | `-66,576 B` | — | — | Permanently disabled (`--without-alsa` in Wine `v15`) |

### 3 Pre-Existing Rust Unixlibs (Retained & Verified)

| File | Rust Stripped | `DT_NEEDED` | Max `GLIBC` |
|---|---:|---|---|
| `crypt32.so` | `9,408 B` | `libc.so.6` | `2.33` |
| `dnsapi.so` | `9,600 B` | `libc.so.6` | `2.34` |
| `ws2_32.so` | `12,328 B` | `libc.so.6` | `2.25` |

*(Paired PE64 hardening: `win32/dll/bcrypt/` hardened at `36,352 B` with stack-secret zeroization and `PSEUDO_ALGORITHMS` magic check. `scripts/build-rust-unix.sh` stamp updated to check all 15 `.so` in `7fb6a13`.)*

---

## Shared Infrastructure & Build Changes

- `unix/common/runtime.rs`: `zeroize_bytes` volatile wiper.
- `unix/common/dlopen.rs`: `LibHandle` (`RTLD_LAZY|RTLD_LOCAL|RTLD_NOLOAD`) + `dl_iterate_phdr` fallback.
- `unix/common/ntdll_bridge.rs`: lock-free `cached_fns()` (`AtomicU8` `0/1/2`, leaves `0` if `ntdll.so` unloaded) + `PsCreateSystemThreadFn`/`PsTerminateSystemThreadFn` to eliminate per-call `dlsym`/`dlopen` overhead.
- `scripts/build-wine.sh`: Wine `v14 → v15` (`--without-pulse --without-alsa`).
- `scripts/package-runner.sh`: packages all 15 Rust `.so`, prunes `winepulse.so`/`winealsa.so`, preserves `DOLPHIN_PROTON_GENERATE_SEED=1` default.
- `tests/test_rust_unix.py`: added `read_max_glibc_version` (`<= (2, 35)`) gate, live `MAP_32BIT` WoW64 ABI tests for `winepipewire` slots `18..25`, `clock_lastpos` canonical-byte regression test, and `deinit_sigquit` test.

---

## Field Findings & Critical Root-Cause Fixes

### 1. WuWa `loader_section` Deadlock (`0d22296`, `004b62b`, hardened in `4b9cc32`)
- **Symptom:** Interactive 5-minute Wuthering Waves E2E hung inside `ntdll/loader.c: loader_section` (wait threads `0884`/`0900`).
- **Isolation:** `yama/ptrace_scope=1` blocked child `gdb -p`; controlled bisection swapping **only** `winepipewire.so` back to C Wine passed (`118.1s, rc=143, ZERO_LOADER_SECTION`), isolating the timing-sensitive deadlock to the new Unixlib hot paths.
- **Root causes:**
  1. Per-call `dlsym`/`dlopen` inside `ntdll_bridge` hot paths (`query_qpc`, `alloc_mem`).
  2. Allocating `staging_buf` and calling `query_qpc()` while holding `s.lock` in `winepipewire`.
  3. Busy-wait `SpinLock` on `PW_GLOBAL_LOCK` and `PW_API_STATE`.
  4. Unmasked `SIGQUIT` during PipeWire initialization/teardown.
- **Fixes:**
  - `unix/common/ntdll_bridge.rs`: lock-free `cached_fns()`.
  - `unix/winepipewire/lib.rs`: pre-resolved `ntdll` symbols in `pw_process_attach`, pre-allocated `staging_buf` with resize/free outside `s.lock`, `query_qpc()` moved outside `s.lock`.
  - `unix/winepipewire/pipewire.rs`: sleeping `#![no_std]` `SYS_futex` `FutexMutex` for `PW_GLOBAL_LOCK` and `PW_API_STATE`, raw x86_64 `rt_sigprocmask` `SigQuitGuard` across `get_api()`, `probe()`, `main_loop_start()`, and `main_loop_stop()`, `PW_WATCH_SYNC_SEQ = -1`, `PW_LOOP_GLOBAL: AtomicUsize`.
  - `unix/nsiproxy/` & `unix/mountmgr/`: eliminated per-call `resolve_ntdll_symbol`.
- **Verification:**
  - `2×120s` unattended WuWa stress runs (`004b62b`): **PASS** (`123.4s, rc=143, 57,272 lines, ZERO_LOADER_SECTION` & `123.7s, rc=143, 57,684 lines, ZERO_LOADER_SECTION`).
  - Interactive 5-minute WuWa E2E (`004b62b`): **`PASS` (`304.7s, rc=143, 86,893 lines, dxvk,vkd3d,swapchain`)** — `Speakers (Default Output)` PipeWire audio, 5/5 `IcmpCallBack` pings (`SEA`/`HMT`/`Asia`/`America`/`Europe`), `ShowSdkLogInState`, zero `loader_section` / `wine_unix_call` / `page fault` / `failed to load`.

### 2. Final Whole-Branch Review Fix Wave (`4b9cc32`, approved)
1. Verified `__wine_unix_call_wow64_funcs` slots `18..25` in `unix/winepipewire/lib.rs` (wired to `pw_wow64_*`) and added live `MAP_32BIT` ABI tests in `tests/test_rust_unix.py`.
2. Converted `PW_API_STATE` from `SpinLock` to `FutexMutex`.
3. Extended `SigQuitGuard::block()` to `get_api()`, `probe()`, and `main_loop_stop()`, and fixed `pw_main_loop_stop` asymmetry when `active_backend().is_none()`.
4. Fixed `pw_get_position` `clock_lastpos` unit mismatch (canonical bytes, dividing by `frame_size` only for exclusive/`device != 0` returns; TDD RED `2048 != 256` → GREEN).
5. Switched `malloc(tmp_cap)` → `calloc(1, tmp_cap)` and checked `gnutls_privkey_export_x509` return `< 0` in `unix/secur32/gnutls.rs`.

### 3. Audio Crackling / Underrun Fix (`winepipewire.so`)
- **Symptoms:** Game audio crackled periodically (`pecah-pecah`) under default PipeWire host settings (`clock.quantum=1024`, `48000 Hz`).
- **Root causes & fixes:**
  1. **Relative timer drift:** Added `TimerGrid` in `unix/winepipewire/ring.rs` steered by `pw_stream_get_time_n` (`CLOCK_MONOTONIC` fallback) so OS wakeup overshoot cannot accumulate drift.
  2. **Missing `PW_STREAM_FLAG_RT_PROCESS`:** Enabled `PW_STREAM_FLAG_RT_PROCESS` (`16`) for render streams guarded by raw `SYS_prlimit64` `RLIMIT_RTTIME >= 20,000 us` (both pre-connect and post-connect with disconnect/reconnect fallback) plus `WINEPIPEWIRE_RT=0` opt-out.
  3. **Unused `2×` ring jitter cushion:** Decoupled WASAPI logical `held_bytes` (`<= 1× bufsize_bytes`) from the `2× bufsize_bytes` `SpscRing` when `timer_active` is enabled (all render streams + `EVENTCALLBACK` capture), syncing pre-filled bytes on `pw_start` and keeping `s.ring.len()` fallback for standalone Linux tests without `ntdll.so`.
- **Verification:** `ring.rs` `7/7`, `test_rust_unix.py` `14/14` (including `RT_PROCESS` gating for default / `WINEPIPEWIRE_RT=0` / `RLIMIT_RTTIME=0` and live pthread timer thread test verifying `EVENTCALLBACK`, `pw_stream_get_time_n`, and decoupled `held_bytes`), and **10-minute interactive WuWa (`603.6s, rc=143, 124,607 lines, 0 audio/loader errors`)** confirmed smooth audio with zero crackling.

### 4. Hotplug `uaccess` ACL & USB Sysfs Naming Fix (`winebus.so`)
- **Symptoms:** Controllers plugged in *after* game start failed to appear when the user relies on `systemd-udevd` `uaccess` ACLs (not in the `input` group), and USB product/manufacturer strings were overwritten by the parent xHCI root hub (`xHCI Host Controller`).
- **Fixes:**
  1. Subscribed `NETLINK_KOBJECT_UEVENT` to both `KERNEL` (`1`) and `UDEV` (`2`) groups (with fallback to `1`), added `libudev\0` + `0xfeedcafe` 40-byte monitor header parsing (`extract_uevent_payload`) and `/dev/` prefix normalization (`parse_devname_base`), and raised `process_uevent_fd` buffer to `8192` bytes.
  2. Stopped `read_sysfs_device_info` at the first `DEVTYPE=usb_device` node (`break`) so parent hubs never overwrite controller strings.
- **Verification:** `mappings.rs` `8/8` (covering raw kernel uevents, valid/malformed `libudev` group-2 packets, and `/dev/input/eventN`/`/dev/hidrawN` normalization), `test_rust_unix.py` `14/14` (`GLIBC_2.14`, `DT_NEEDED=['libc.so.6']`), and live `wuwa` 30s sanity `PASS`.

### 5. Per-Task Review Fixes (All Approved)
- **Task 2 (`7d0824e`):** `mmdevapi` env OOB read & null slice UB; `wineusb` `EXIT_LOCK` & `close_all_root_handles`/`decref_device`.
- **Task 3 (`31dd02c`):** `dwrite` `FtOutline` `i16 → u16` / `*mut u16` for FreeType 2.15.0 signedness.
- **Task 6 (`d727f88`):** `bcrypt` CCM bound, AES-GCM overlapping-buffer UB, DH/ECDH `peer_k` validation, CCM `get_tag` `len==16`/single-shot & block alignment.
- **Task 7 (`30a48d4`):** `nsiproxy` packed `Ipv6AddressEx`, IPv6 unicast `scope_id`, atomic `handle_take`, null probe guard, `LISTEN_LOCK` unlock before `malloc`/`set_nt_event`.
- **Task 8 (`b6c5dc3`):** `winebus` `BUS_LOCK` around `EvdevState`/`fd` & `uevent_fd` `POLLERR|POLLHUP|POLLNVAL` spin fix.
- **Task 9 (`5fa33fd`, `f7ebab9`):** `winepipewire` core reconnect UAF, `pw_stream_new` props double-free, ALSA `pop`/`reset` race, default endpoint order, watcher `WATCH_GEN`/`WATCH_QUIT`, torn `SpscRing::len()`, partial frames, `set_sample_rate` ring reset, `tml_started` guard, and reload `raw.pw` across `tl_timed_wait`.

### 4. Ratified Ruling
- `DT_NEEDED <= {"libc.so.6"}` accepted across all 15 Rust `.so` (`winspool.so` yields `[]` under `-Wl,--as-needed` with zero libc imports).

---

## Final Verification Summary (`4b9cc32`)

### Automated Suite
- `cargo test --workspace`: **PASS** (`3 + 16 + 1 + 8 + 7 = 35 passed, 0 failed`)
- `cargo clippy --workspace --all-targets -- -D warnings`: **0 warnings**
- `python3 -m unittest discover -s tests -p "test_*.py"`: **`Ran 76 tests in 13.558s — OK (skipped=2)`**
- `bash tests/packaging_smoke.sh`: **`ALL CHECKS PASSED`**
- `./dist/dolphin-proton-0.3.0/proton doctor`: **all `[OK]`** (`sync:tier: active=ntsync`)

### E2E Game Tests
- **14-game fresh-prefix batch (`004b62b`, `--duration 30 --keep-logs`):** **`14 PASS, 0 WARN, 0 FAIL`** (`0` `loader_section` / `wine_unix_call` / `page fault` / `failed to load` errors across all logs).
  - `zzz` `32.8s` (`691`), `hi3` `33.4s` (`378`), `genshin` `32.6s` (`368`), `silver_palace` `33.2s` (`500`), `hsr` `32.9s` (`1,074`), `gfl2` `33.0s` (`812`), `pgr` `32.8s` (`796`), `aniimo` `32.7s` (`755`), `stella_sora` `33.1s` (`1,105`), `arknights` `33.9s` (`1,427`), `wuwa` `33.1s` (`44,896`), `endfield` `32.7s` (`788`), `nte` `32.5s` (`724`), `petit_planet` `32.9s` (`1,177`).
- **Interactive 10-minute WuWa (`ba5f47a`, `--duration 600 --keep-logs`):** **`PASS` (`603.6s, rc=143, 124,607 lines, dxvk,vkd3d,swapchain`, smooth audio verified, `0` errors)**.
- **Audio-fix sanity E2E (`ba5f47a`, `--games wuwa,hsr --duration 30 --keep-logs`):** **`2 PASS, 0 WARN, 0 FAIL`** (`hsr 32.6s`, `wuwa 32.7s`, `0` errors).
- **Final `winebus`-fix sanity E2E (`--games wuwa --duration 30 --keep-logs`):** **`1 PASS, 0 WARN, 0 FAIL`** (`wuwa 32.7s, rc=143, 44,963 lines, dxvk,vkd3d,swapchain`, `0` errors).

### Size Trajectory vs Baseline (`f92ad4c`)

| Metric | Baseline (`f92ad4c`) | Fase 0 (`23985bc`) | Fase 1 (`572cac5`, seeded) | Fase 2 Final (seeded) | Total Delta vs `f92ad4c` |
|---|---:|---:|---:|---:|---:|
| Total unpacked | `125,069,848 B` (`119.28 MiB`) | `106,371,081 B` (`101.44 MiB`) | `102,434,727 B` (`97.69 MiB`) | **`102,144,416 B` (`97.41 MiB`)** | **`-21.87 MiB` (`-18.3%`)** |
| Tarball `.tar.zst` | `28,709,148 B` (`27.38 MiB`) | `26,529,281 B` (`25.30 MiB`) | `26,000,702 B` (`24.80 MiB`) | **`25,964,501 B` (`24.76 MiB`)** | **`-2.62 MiB` (`-9.6%`)** |
| `x86_64-unix` | `27` files (`5,334,192 B`) | `27` files (`5,334,192 B`) | `27` files (`5,334,192 B`) | **`25` files (`5,044,552 B`)** | **`-2` files (`-289,640 B`)** |
| `x86_64-windows` | `471` files (`59.69 MiB`) | `283` files (`42.05 MiB`) | `283` files (`38.30 MiB`) | `283` files (`40,161,792 B` / `38.30 MiB`) | **`-188` files (`-21.39 MiB`)** |
| `seed.bin.zlib` | `420,169 B` (`410.3 KiB`) | `328,313 B` (`320.6 KiB`) | `325,477 B` (`317.8 KiB`) | **`324,458 B` (`316.9 KiB`)** | **`-95,711 B` (`-22.8%`)** |
| Rust ELF Unixlibs | `3` modules | `3` modules | `3` modules | **`15` modules (`361,816 B`)** | **`+12` Rust Unixlibs** |

---

## Remaining C Wine Inventory Entering Fase 3

| Directory | Wine Files Left | Size | Next Target |
|---|---:|---:|---|
| `files/bin/` | `2` | `0.93 MiB` | `wineserver` (`939.2 KiB`) → **Fase 3**; `wine` (`9.9 KiB`) → Fase 6A |
| `files/lib/wine/x86_64-unix/` | `10` *(25 incl. 15 Rust)* | `4.47 MiB` *(C Wine only)* | `winevulkan.so`, `winegstreamer.so`, `winewayland.so`, `winex11.so`, `win32u.so` → Fase 4; `ntdll.so` + 4 loaders → Fase 6 |
| `files/lib/wine/x86_64-windows/` | `224` *(283 incl. 59 Rust)* | `38.30 MiB` | Fase 5 (CRT/COM/GUI/imaging/audio) & Fase 6 (NT core/`.sys`) |
| `files/share/wine/` | `81` | `6.66 MiB` | 24 NLS (`5.81 MiB`), 56 fonts (`791.9 KiB`), `wine.inf` → Fase 6C |
