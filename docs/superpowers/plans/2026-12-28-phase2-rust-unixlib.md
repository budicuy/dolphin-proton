# Fase 2 Rust `#![no_std]` ELF Unixlibs Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace 12 C Wine ELF Unixlibs (`x86_64-unix/*.so`) with `#![no_std]` Rust native `cdylib` modules and permanently delete C Wine `winepulse.so` and `winealsa.so` in one combined wave (`exp/phase2-rust-unixlib`), preserving 14/14 game compatibility and cross-distro portability (`glibc >= 2.35`).

**Architecture:** Reuse the existing `rustc --crate-type cdylib` `#![no_std]` pipeline (`scripts/build-rust-unix.py`, `DT_NEEDED == ["libc.so.6"]`) extended with shared lazy `dlopen` (`unix/common/dlopen.rs`) and local-scope `ntdll.so` resolution (`unix/common/ntdll_bridge.rs`). Keep hot paths in pure Rust/Linux syscalls (`winebus`, `nsiproxy`, `mountmgr`, `bcrypt` `CPUID`-gated `AES-NI`/`PCLMULQDQ` + `3DES-CBC`, `winepipewire` lock-free SPSC ring-buffer) and lazily `dlopen` only universal host system libraries (`libpipewire-0.3.so.0` → render-only `libpulse.so.0`/`libasound.so.2`, `libgnutls.so.30`, `libfreetype.so.6`, optional `libdrm`/`libdrm_amdgpu`/`libusb`/`libgmp`/`libgcrypt`).

**Tech Stack:** Rust 2024 `#![no_std]` (`x86_64-unknown-linux-gnu` `cdylib`), `rustc` + `clang` (`_Static_assert` ABI checks), Python 3 `unittest` + `ctypes`, Wine `cachyos` (`v15` build flags), `bash` (`package-runner.sh`, `packaging_smoke.sh`).

**Spec:** [docs/superpowers/specs/2026-12-28-phase2-rust-unixlib-design.md](../specs/2026-12-28-phase2-rust-unixlib-design.md)

## Global Constraints

- Execute inside isolated worktree `.worktrees/phase2-rust-unixlib` on branch `exp/phase2-rust-unixlib` (branched from `feat/deep-trim-size-optimization` @ `495e3f4`); never merge without explicit user approval.
- Never touch `main` (`b7fe999`), parent baseline `dist/dolphin-proton-0.3.0` (`mtime=1798366268`), `dolphin-launcher`, or `~/.local/share/dolphin-launcher`.
- All 15 Rust `.so` modules (`crypt32`, `dnsapi`, `ws2_32` + 12 new) must be `ELF64` `DYN` with exact **`DT_NEEDED == {"libc.so.6"}`** (zero link-time dep on `ntdll.so`, `libudev`, `libusb`, `libdrm`, `libpipewire`, `libpulse`, `libasound`, `libgnutls`, `libfreetype`, `libm`, or `libpthread`).
- All 15 Rust `.so` modules must pass **`readelf --version-info` max `GLIBC_*` version `<= (2, 35)`**.
- Exact `__wine_unix_call_funcs` and `__wine_unix_call_wow64_funcs` table lengths and struct ABI layouts must match `build/src/wine-cachyos/dlls/*` (verified via Rust `const` `size_of`/`offset_of!` and `clang` `_Static_assert` checks against Wine headers).
- `ntdll.so` symbols (`mountmgr`, `nsiproxy`, `winepipewire`) must resolve via `unix/common/ntdll_bridge.rs` (`dlopen("ntdll.so", RTLD_NOLOAD | RTLD_LAZY)` + `dl_iterate_phdr` fallback), never `RTLD_DEFAULT`.
- Keep `DOLPHIN_PROTON_GENERATE_SEED=1` (default) and the 32 PE32 WoW64 stubs unchanged; do **not** modify `scripts/e2e-games-test.py`.
- Keep compiler output at **0 warnings** across all 15 Rust `.so`, all 62 Rust PE64 targets, host tests, and `cargo clippy --workspace --all-targets -- -D warnings`.

## Review Focus

1. **Host `glibc 2.44` symbol leakage (`GLIBC_2.36+`)** — pinned in Task 1 by `test_all_rust_unix_glibc_floor_le_235` running `readelf --version-info` over every built `.so`.
2. **`ntdll.so` local-scope loading (`RTLD_NOW`, not `RTLD_GLOBAL`)** — pinned in Task 1 by a host test compiling a fake `RTLD_LOCAL` shared object named `ntdll.so` and verifying `ntdll_bridge` resolves symbols via `RTLD_NOLOAD` / `dl_iterate_phdr`.
3. **PipeWire absent / pre-1.2.0 / `WINE_AUDIO_DRIVER=pulse|alsa` override** — pinned in Task 9 by backend probe and fallback unit tests verifying PipeWire → PulseAudio → ALSA render-only selection and empty `midi_get_driver` stub.
4. **`/dev/hidraw*` `EACCES` on stock distros without `steam-devices`** — pinned in Task 8 by unit tests verifying `PROTON_DISABLE_HIDRAW`/`PROTON_ENABLE_HIDRAW` precedence and `evdev` fallback mapping + HID report synthesis for Xbox/DS4/DS5/Switch Pro.
5. **CPU/VM lacking `AES-NI`/`PCLMULQDQ` or missing optional host libs (`libgmp.so.10`, `libgcrypt.so.20`, `libdrm_amdgpu.so.1`, `libusb-1.0.so.0`)** — pinned in Task 2 (`amd_ags_x64`/`wineusb` missing-lib graceful status) and Task 6 (`bcrypt` SW vs AES-NI parity vectors + missing-lib `STATUS_NOT_SUPPORTED`).

---

## File Structure

- `unix/common/runtime.rs` — *(modify)* add minimal errno/syscall helpers (`Errno`, `read_exact_fd`, `write_all_fd`, `zeroize_bytes`).
- `unix/common/dlopen.rs` — *(create)* thin `RTLD_LAZY | RTLD_LOCAL` wrapper around libc `dlopen`/`dlsym`/`dlclose`.
- `unix/common/ntdll_bridge.rs` — *(create)* lazy `ntdll.so` resolver via `RTLD_NOLOAD` + `dl_iterate_phdr` fallback.
- `unix/{winspool,amd_ags_x64,msv1_0,mmdevapi,wineusb}/lib.rs` — *(create)* Batch 2A-Tiny (5 `.so`).
- `unix/dwrite/{lib.rs,abi.rs,freetype.rs}` — *(create)* `dwrite.so` (`10/10` funcs, `libfreetype.so.6`).
- `unix/mountmgr/{lib.rs,abi.rs,mounts.rs}` — *(create)* `mountmgr.so` (`20/0` funcs, `/proc/mounts` + `statvfs` + `/sys/block`).
- `unix/secur32/{lib.rs,abi.rs,gnutls.rs}` — *(create)* `secur32.so` (`22/22` funcs, `libgnutls.so.30`).
- `unix/bcrypt/{lib.rs,abi.rs,aes.rs,aes_ni.rs,des3.rs,gnutls.rs}` — *(create)* `bcrypt.so` (`18/18` funcs, `CPUID` AES-NI/PCLMULQDQ + SW + 3DES-CBC + lazy GnuTLS/GMP/gcrypt).
- `win32/dll/bcrypt/{lib.rs,hash.rs,unix_abi.rs}` — *(modify)* deferred stack-secret zeroization + `PSEUDO_ALGORITHMS` magic check.
- `unix/nsiproxy/{lib.rs,abi.rs,netlink.rs,proc_net.rs,icmp.rs}` — *(create)* `nsiproxy.so` (`7/0` funcs, `NETLINK_ROUTE` + `/proc/net` + ICMP).
- `unix/winebus/{lib.rs,abi.rs,hidraw.rs,evdev.rs,mappings.rs,uevent.rs}` — *(create)* `winebus.so` (`17/0` funcs, zero `libudev`/SDL2).
- `unix/winepipewire/{lib.rs,abi.rs,ring.rs,pipewire.rs,pulse.rs,alsa.rs}` — *(create)* `winepipewire.so` (`39/39` funcs, full PipeWire + render-only Pulse/ALSA fallback).
- `scripts/build-rust-unix.py` — *(modify)* register all 12 new `UnixTarget` entries (total `15`).
- `scripts/build-wine.sh` — *(modify)* bump stamp `v14 → v15`, add `--without-pulse --without-alsa` (disabling C Wine `winepulse.drv` and `winealsa.drv`).
- `scripts/package-runner.sh` — *(modify)* install all `15` Rust `.so` files; prune `winepulse.so` and `winealsa.so`.
- `tests/test_rust_unix.py` — *(modify)* add `GLIBC <= 2.35` check + metadata/ABI/functional tests for all 12 new `.so`.
- `tests/packaging_smoke.sh` — *(modify)* stage all `15` Rust `.so` stubs and assert `winepulse.so` / `winealsa.so` absence.
- `TODO.md` & `docs/phase2-full-report.md` — *(modify / create)* final Fase 2 audit report and measured runner sizes.

---

### Task 1: Shared Unixlib Infrastructure (`dlopen.rs`, `ntdll_bridge.rs`) & `GLIBC <= 2.35` Gate

**Files:**
- Modify: `unix/common/runtime.rs`
- Create: `unix/common/dlopen.rs`
- Create: `unix/common/ntdll_bridge.rs`
- Modify: `tests/test_rust_unix.py`

**Interfaces:**
- Consumes: existing `unix/common/runtime.rs` (`SpinLock`, `NtStatus`, `Ptr32`, `c_strlen`, `c_streq`).
- Produces:
  - `unix::common::runtime::zeroize_bytes(buf: &mut [u8])`
  - `unix::common::dlopen::{LibHandle, load_local(soname: &CStr) -> Option<LibHandle>, sym<T: Copy>(lib: LibHandle, name: &CStr) -> Option<T>, close(lib: LibHandle)}`
  - `unix::common::ntdll_bridge::{resolve_ntdll_symbol<T: Copy>(name: &CStr) -> Option<T>, NtFns}` exposing typed pointers for `NtQueueApcThread`, `NtQueryPerformanceCounter`, `NtQuerySystemInformation`, `NtSetEvent`, `NtAllocateVirtualMemory`, `NtClose`, `NtDelayExecution`, `NtFreeVirtualMemory`, `NtSetInformationThread`, `NtWaitForSingleObject`, `RtlInitUnicodeString`, `wine_server_call`.
  - `tests/test_rust_unix.py::read_max_glibc_version(so_path: Path) -> tuple[int, int] | None`

- [ ] **Step 1: Write failing tests for `GLIBC <= 2.35` check and `ntdll_bridge` local-scope resolution**

In `tests/test_rust_unix.py`, add:
- `read_max_glibc_version(so_path)` parsing `readelf --version-info` for `GLIBC_(\d+)\.(\d+)` and returning max tuple.
- `test_existing_rust_unix_glibc_floor_le_235()` asserting `<= (2, 35)` for all built targets.
- Host test in `unix/common/ntdll_bridge.rs` (plus helper test script using `cc -shared -Wl,-soname,ntdll.so`) verifying `dlopen(..., RTLD_LOCAL)` followed by `resolve_ntdll_symbol(c"NtTestMarker")` succeeds even when `RTLD_DEFAULT` fails.

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m unittest tests.test_rust_unix -v`
Expected: FAIL (`read_max_glibc_version` / `ntdll_bridge.rs` missing).

- [ ] **Step 3: Implement `zeroize_bytes` in `unix/common/runtime.rs`, `unix/common/dlopen.rs`, and `unix/common/ntdll_bridge.rs`**

- `dlopen.rs` declares minimal `extern "C"` bindings for `dlopen`, `dlsym`, `dlclose`, `dl_iterate_phdr` (`RTLD_LAZY=1`, `RTLD_LOCAL=0`, `RTLD_NOLOAD=4` on Linux x86_64 glibc).
- `ntdll_bridge.rs` caches `AtomicUsize` handle; tries `dlopen(c"ntdll.so", RTLD_NOLOAD | RTLD_LAZY)` first, falls back to `dl_iterate_phdr` matching `dlpi_name` equal to `"ntdll.so"` or ending in `"/ntdll.so"` and re-opening with `RTLD_NOLOAD | RTLD_LAZY`.
- `zeroize_bytes` uses `core::ptr::write_volatile` + `core::sync::atomic::compiler_fence(Ordering::SeqCst)`.

- [ ] **Step 4: Run tests to verify pass with 0 warnings**

Run: `python3 -m unittest tests.test_rust_unix -v && rustc --edition 2024 --test --crate-type lib unix/common/ntdll_bridge.rs -o /tmp/test_ntdll_bridge && /tmp/test_ntdll_bridge && rm -f /tmp/test_ntdll_bridge`
Expected: PASS, 0 warnings, `crypt32.so`/`dnsapi.so`/`ws2_32.so` all `<= (2, 35)`.

- [ ] **Step 5: Commit**

```bash
git add unix/common/runtime.rs unix/common/dlopen.rs unix/common/ntdll_bridge.rs tests/test_rust_unix.py
git commit -m "feat(unix/common): add lazy dlopen, ntdll_bridge, and GLIBC<=2.35 check"
```

---

### Task 2: Batch 2A-Tiny — `winspool.so`, `amd_ags_x64.so`, `msv1_0.so`, `mmdevapi.so`, `wineusb.so`

**Files:**
- Create: `unix/winspool/lib.rs`
- Create: `unix/amd_ags_x64/lib.rs`
- Create: `unix/msv1_0/lib.rs`
- Create: `unix/mmdevapi/lib.rs`
- Create: `unix/wineusb/lib.rs`
- Modify: `scripts/build-rust-unix.py` (register 5 targets: `winspool 4/4`, `amd_ags_x64 2/0`, `msv1_0 3/3`, `mmdevapi 6/6`, `wineusb 6/0`)
- Modify: `tests/test_rust_unix.py`

**Interfaces:**
- Consumes: `unix::common::{runtime, dlopen}` from Task 1.
- Produces: 5 stripped `#![no_std]` ELF64 `cdylib` modules matching exact `__wine_unix_call_funcs` / `__wine_unix_call_wow64_funcs` slot counts against Wine `dlls/{winspool.drv/cups.c, amd_ags_x64/unixlib.c, msv1_0/unixlib.c, mmdevapi/unix/spatial.c, wineusb.sys/unixlib.c}`.

- [ ] **Step 1: Write failing tests in `tests/test_rust_unix.py`**

Add `test_batch_2a_tiny_abi_and_behavior` verifying for all 5 `.so`:
- `is_elf64_dyn`, `DT_NEEDED == {"libc.so.6"}`, `read_max_glibc_version <= (2, 35)`, exact func & wow64 table byte sizes (`n * 8`).
- `winspool.so` returns empty printer list / `STATUS_NOT_IMPLEMENTED` cleanly.
- `msv1_0.so` returns clean non-Samba failure (`STATUS_LOGON_FAILURE` / matching `msv1_0/unixlib.c`).
- `mmdevapi.so` (`spatial.c`) initializes/releases spatial handle cleanly without `libm`.
- `amd_ags_x64.so` and `wineusb.so` return clean fallback status when host lacks `libdrm_amdgpu` / `libusb` or privileged devices.

- [ ] **Step 2: Run tests to verify failure**

Run: `python3 -m unittest tests.test_rust_unix.RustUnixTests.test_batch_2a_tiny_abi_and_behavior -v`
Expected: FAIL (targets not registered).

- [ ] **Step 3: Implement all 5 modules matching exact C Wine `unixlib.h` structs & slot order**

Verify struct sizes/offsets against Wine headers with `clang` `_Static_assert` during authoring. Use lazy `dlopen` only in `amd_ags_x64` (`libdrm.so.2` + `libdrm_amdgpu.so.1`) and `wineusb` (`libusb-1.0.so.0`). Register all 5 in `scripts/build-rust-unix.py`.

- [ ] **Step 4: Build & run tests (0 warnings)**

Run: `python3 scripts/build-rust-unix.py --target all && python3 -m unittest tests.test_rust_unix -v`
Expected: PASS, 8/8 targets built with 0 warnings, `DT_NEEDED == {"libc.so.6"}`, `GLIBC <= (2, 35)`.

- [ ] **Step 5: Commit**

```bash
git add unix/winspool unix/amd_ags_x64 unix/msv1_0 unix/mmdevapi unix/wineusb scripts/build-rust-unix.py tests/test_rust_unix.py
git commit -m "feat(unix): implement 5 Batch 2A-Tiny no_std Rust Unixlibs"
```

---

### Task 3: `dwrite.so` (Thin FreeType Host Bridge)

**Files:**
- Create: `unix/dwrite/abi.rs`
- Create: `unix/dwrite/freetype.rs`
- Create: `unix/dwrite/lib.rs`
- Modify: `scripts/build-rust-unix.py` (`dwrite`: `expected_funcs=10, expected_wow64_funcs=10`)
- Modify: `tests/test_rust_unix.py`

**Interfaces:**
- Consumes: `unix::common::{runtime, dlopen}` from Task 1.
- Produces: `dwrite.so` matching `dlls/dwrite/unixlib.h` (`10/10` unix/wow64 funcs) backed by lazy `dlopen("libfreetype.so.6")`.

- [ ] **Step 1: Write failing ABI & FreeType functional tests in `tests/test_rust_unix.py`**

Verify `10/10` slot counts, `DT_NEEDED == {"libc.so.6"}`, `GLIBC <= (2, 35)`, FreeType `process_attach` succeeds via lazy `dlopen("libfreetype.so.6")`, and invalid font data / missing glyph returns clean error without crashing.

- [ ] **Step 2: Run test to verify failure**

Run: `python3 -m unittest tests.test_rust_unix -v -k dwrite`
Expected: FAIL.

- [ ] **Step 3: Implement `unix/dwrite/{abi.rs,freetype.rs,lib.rs}` and register in `scripts/build-rust-unix.py`**

Match every struct layout in `build/src/wine-cachyos/dlls/dwrite/unixlib.h` with `const` assertions cross-checked by `clang _Static_assert`. Implement all 10 entries in `dlls/dwrite/freetype.c` (matching both x64 and WoW64 structs).

- [ ] **Step 4: Build & verify (0 warnings)**

Run: `python3 scripts/build-rust-unix.py --target dwrite && python3 -m unittest tests.test_rust_unix -v`
Expected: PASS, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add unix/dwrite scripts/build-rust-unix.py tests/test_rust_unix.py
git commit -m "feat(unix/dwrite): implement no_std Rust FreeType Unixlib bridge"
```

---

### Task 4: `mountmgr.so` (Direct `/proc/mounts`, `statvfs`, `/sys/block`)

**Files:**
- Create: `unix/mountmgr/abi.rs`
- Create: `unix/mountmgr/mounts.rs`
- Create: `unix/mountmgr/lib.rs`
- Modify: `scripts/build-rust-unix.py` (`mountmgr`: `expected_funcs=20, expected_wow64_funcs=0`)
- Modify: `tests/test_rust_unix.py`

**Interfaces:**
- Consumes: `unix::common::{runtime, ntdll_bridge}` (`NtQueueApcThread`).
- Produces: `mountmgr.so` (`20/0` funcs) replacing `mountmgr.sys/{unixlib,dbus,cred}.c` with zero D-Bus dependency.

- [ ] **Step 1: Write failing host parser tests and `ctypes` ABI test**

- Host tests in `unix/mountmgr/mounts.rs`: `/proc/mounts` unescaping (`\040` spaces, `\011` tabs), mount lookup, and empty/malformed line handling.
- `tests/test_rust_unix.py`: verify `20/0` slot counts, `DT_NEEDED == {"libc.so.6"}`, `GLIBC <= (2, 35)`, safe stub responses for cred/D-Bus entries, and valid `/proc/mounts` volume enumeration.

- [ ] **Step 2: Run tests to verify failure**

Run: `python3 -m unittest tests.test_rust_unix -v -k mountmgr`
Expected: FAIL.

- [ ] **Step 3: Implement `unix/mountmgr/{abi.rs,mounts.rs,lib.rs}` and register in `scripts/build-rust-unix.py`**

Verify all 20 entries and IOCTL parameter structs against `build/src/wine-cachyos/dlls/mountmgr.sys/unixlib.h` with `clang _Static_assert`. Implement direct `/proc/mounts`, `statvfs`, `/dev/disk/by-uuid`, and `/sys/block` metadata lookup; route APC notification through `ntdll_bridge::resolve_ntdll_symbol(c"NtQueueApcThread")`.

- [ ] **Step 4: Build & verify (0 warnings)**

Run: `python3 scripts/build-rust-unix.py --target mountmgr && rustc --edition 2024 --test --crate-type lib unix/mountmgr/mounts.rs -o /tmp/test_mountmgr && /tmp/test_mountmgr && rm -f /tmp/test_mountmgr && python3 -m unittest tests.test_rust_unix -v`
Expected: PASS, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add unix/mountmgr scripts/build-rust-unix.py tests/test_rust_unix.py
git commit -m "feat(unix/mountmgr): implement no_std Rust mountmgr Unixlib without D-Bus"
```

---

### Task 5: `secur32.so` (Thin GnuTLS Schannel Bridge)

**Files:**
- Create: `unix/secur32/abi.rs`
- Create: `unix/secur32/gnutls.rs`
- Create: `unix/secur32/lib.rs`
- Modify: `scripts/build-rust-unix.py` (`secur32`: `expected_funcs=22, expected_wow64_funcs=22`)
- Modify: `tests/test_rust_unix.py`

**Interfaces:**
- Consumes: `unix::common::{runtime, dlopen}`.
- Produces: `secur32.so` (`22/22` funcs) matching `dlls/secur32/schannel_gnutls.c` over lazy `dlopen("libgnutls.so.30")`.

- [ ] **Step 1: Write failing ABI & GnuTLS attach/session tests in `tests/test_rust_unix.py`**

Verify `22/22` slot counts, `DT_NEEDED == {"libc.so.6"}`, `GLIBC <= (2, 35)`, `process_attach` succeeds against host `libgnutls.so.30`, and session alloc/free + max cipher/version query behave cleanly.

- [ ] **Step 2: Run tests to verify failure**

Run: `python3 -m unittest tests.test_rust_unix -v -k secur32`
Expected: FAIL.

- [ ] **Step 3: Implement `unix/secur32/{abi.rs,gnutls.rs,lib.rs}` and register in `scripts/build-rust-unix.py`**

Match every struct and enum in `dlls/secur32/secur32_priv.h` and `schannel_gnutls.c` (cross-checked with `clang _Static_assert`). Preserve ALPN, SNI, record encrypt/decrypt, cert chain export, and WoW64 thunk parity.

- [ ] **Step 4: Build & verify (0 warnings)**

Run: `python3 scripts/build-rust-unix.py --target secur32 && python3 -m unittest tests.test_rust_unix -v`
Expected: PASS, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add unix/secur32 scripts/build-rust-unix.py tests/test_rust_unix.py
git commit -m "feat(unix/secur32): implement no_std Rust GnuTLS Schannel Unixlib"
```

---

### Task 6: `bcrypt.so` (`CPUID` AES-NI/PCLMULQDQ + SW + 3DES-CBC + Lazy GnuTLS/GMP/gcrypt) & `win32/dll/bcrypt/` Hardening

**Files:**
- Create: `unix/bcrypt/abi.rs`
- Create: `unix/bcrypt/aes.rs`
- Create: `unix/bcrypt/aes_ni.rs`
- Create: `unix/bcrypt/des3.rs`
- Create: `unix/bcrypt/gnutls.rs`
- Create: `unix/bcrypt/lib.rs`
- Modify: `win32/dll/bcrypt/lib.rs` & `win32/dll/bcrypt/hash.rs` (deferred Fase 1 stack-secret zeroization + `PSEUDO_ALGORITHMS` magic check)
- Modify: `scripts/build-rust-unix.py` (`bcrypt`: `expected_funcs=18, expected_wow64_funcs=18`)
- Modify: `tests/test_rust_unix.py`

**Interfaces:**
- Consumes: `unix::common::{runtime, dlopen}`, DES primitive logic from `win32/dll/cryptbase/des.rs`, and exact ABI from `win32/dll/bcrypt/unix_abi.rs`.
- Produces: `bcrypt.so` (`18/18` funcs) supporting AES-ECB/CBC/CFB/GCM/CCM/KW (runtime `CPUID` AES-NI/PCLMULQDQ + constant-time SW fallback), `3DES-CBC` (`ALG_ID_3DES`), and lazy `dlopen` of `libgnutls.so.30` + optional `libgmp.so.10` (DH) + `libgcrypt.so.20` (`BCRYPT_PAD_NONE` / custom OAEP RSA).

- [ ] **Step 1: Write failing crypto parity, `CPUID` fallback, and optional-lib tests**

- Host Rust tests for `aes.rs`, `aes_ni.rs`, and `des3.rs`: NIST FIPS-197 AES-128/192/256 vectors, GCM/CCM/KW test vectors, **SW vs AES-NI bit-exact parity**, and 3DES-EDE CBC vector.
- `tests/test_rust_unix.py`: verify `18/18` slot counts, `DT_NEEDED == {"libc.so.6"}`, `GLIBC <= (2, 35)`, round-trip encrypt/decrypt through `__wine_unix_call_funcs` for AES-GCM/CBC/3DES-CBC, and clean `STATUS_NOT_SUPPORTED` when optional `libgmp`/`libgcrypt` loader returns `None`.
- Host test in `win32/dll/bcrypt/` verifying `PSEUDO_ALGORITHMS` magic check rejects bogus handles.

- [ ] **Step 2: Run tests to verify failure**

Run: `python3 -m unittest tests.test_rust_unix -v -k bcrypt`
Expected: FAIL.

- [ ] **Step 3: Implement `unix/bcrypt/*`, harden `win32/dll/bcrypt/`, and register in `scripts/build-rust-unix.py`**

Check `CPUID` leaf 1 (`ECX` bit 25 `AES` + bit 1 `PCLMULQDQ`) before dispatching to `#[target_feature(enable = "aes,pclmulqdq")]`. Zeroize key/secret stack buffers with `runtime::zeroize_bytes` on drop/exit in both `unix/bcrypt` and `win32/dll/bcrypt`. Cross-check `unix/bcrypt/abi.rs` against `win32/dll/bcrypt/unix_abi.rs` and `dlls/bcrypt/bcrypt_internal.h` via `clang _Static_assert`.

- [ ] **Step 4: Build & verify (0 warnings)**

Run: `python3 scripts/build-rust-unix.py --target bcrypt && python3 scripts/build-rust-pe.py --target bcrypt && rustc --edition 2024 --test --crate-type lib unix/bcrypt/aes.rs -o /tmp/test_bcrypt_aes && /tmp/test_bcrypt_aes && rm -f /tmp/test_bcrypt_aes && rustc --edition 2024 --test --crate-type lib win32/dll/bcrypt/lib.rs -o /tmp/test_pe_bcrypt && /tmp/test_pe_bcrypt && rm -f /tmp/test_pe_bcrypt && python3 -m unittest tests.test_rust_unix -v`
Expected: PASS, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add unix/bcrypt win32/dll/bcrypt scripts/build-rust-unix.py tests/test_rust_unix.py
git commit -m "feat(unix/bcrypt): implement AES-NI/3DES Rust Unixlib and harden win32 bcrypt"
```

---

### Task 7: `nsiproxy.so` (Direct Linux `NETLINK_ROUTE`, `/proc/net`, ICMP)

**Files:**
- Create: `unix/nsiproxy/abi.rs`
- Create: `unix/nsiproxy/netlink.rs`
- Create: `unix/nsiproxy/proc_net.rs`
- Create: `unix/nsiproxy/icmp.rs`
- Create: `unix/nsiproxy/lib.rs`
- Modify: `scripts/build-rust-unix.py` (`nsiproxy`: `expected_funcs=7, expected_wow64_funcs=0`)
- Modify: `tests/test_rust_unix.py`

**Interfaces:**
- Consumes: `unix::common::{runtime, ntdll_bridge}` (`NtQueryPerformanceCounter`, `NtQuerySystemInformation`, `NtSetEvent`, `wine_server_call`).
- Produces: `nsiproxy.so` (`7/0` funcs) backing our Rust `nsi.dll` and `iphlpapi.dll`.

- [ ] **Step 1: Write failing parser tests and `ctypes` loopback/table test**

- Host Rust tests for `netlink.rs` (`RTM_NEWLINK`/`RTM_NEWADDR`/`RTM_NEWROUTE`/`RTM_NEWNEIGH` parsing) and `proc_net.rs` (`/proc/net/{tcp,tcp6,udp,udp6,dev}` parsing).
- `tests/test_rust_unix.py`: verify `7/0` slot counts, `DT_NEEDED == {"libc.so.6"}`, `GLIBC <= (2, 35)`, and live `enumerate_all` for IPv4 loopback interface (`127.0.0.1`).

- [ ] **Step 2: Run tests to verify failure**

Run: `python3 -m unittest tests.test_rust_unix -v -k nsiproxy`
Expected: FAIL.

- [ ] **Step 3: Implement `unix/nsiproxy/*` and register in `scripts/build-rust-unix.py`**

Verify ABI structs against `dlls/nsiproxy.sys/unix_private.h` and our Rust `win32/dll/nsi/lib.rs` via `clang _Static_assert`. Implement `NETLINK_ROUTE`, `/proc/net/*`, and ICMP (`SOCK_DGRAM` `IPPROTO_ICMP` fallback if `SOCK_RAW` `EACCES`).

- [ ] **Step 4: Build & verify (0 warnings)**

Run: `python3 scripts/build-rust-unix.py --target nsiproxy && rustc --edition 2024 --test --crate-type lib unix/nsiproxy/proc_net.rs -o /tmp/test_nsi_proc && /tmp/test_nsi_proc && rm -f /tmp/test_nsi_proc && python3 -m unittest tests.test_rust_unix -v`
Expected: PASS, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add unix/nsiproxy scripts/build-rust-unix.py tests/test_rust_unix.py
git commit -m "feat(unix/nsiproxy): implement no_std Rust NETLINK_ROUTE Unixlib"
```

---

### Task 8: `winebus.so` (Zero-`libudev`/SDL2 `hidraw` → `evdev` Low-Latency Input)

**Files:**
- Create: `unix/winebus/abi.rs`
- Create: `unix/winebus/uevent.rs`
- Create: `unix/winebus/hidraw.rs`
- Create: `unix/winebus/mappings.rs`
- Create: `unix/winebus/evdev.rs`
- Create: `unix/winebus/lib.rs`
- Modify: `scripts/build-rust-unix.py` (`winebus`: `expected_funcs=17, expected_wow64_funcs=0`)
- Modify: `tests/test_rust_unix.py`

**Interfaces:**
- Consumes: `unix::common::runtime`.
- Produces: `winebus.so` (`17/0` funcs) honoring `PROTON_DISABLE_HIDRAW`/`PROTON_ENABLE_HIDRAW`, scanning `/sys/class/{hidraw,input}` + `NETLINK_KOBJECT_UEVENT`, preferring `/dev/hidraw*`, falling back cleanly on `EACCES`/`EPERM` to `/dev/input/event*` (`evdev`) with standard mappings (Xbox 360/One/Series, DS4, DualSense, Switch Pro, generic fallback) + basic `FF_RUMBLE` ioctl.

- [ ] **Step 1: Write failing unit tests for controller mapping, `hidraw` env/fallback, and ABI**

- Host Rust tests in `mappings.rs` / `evdev.rs`: HID report descriptor synthesis + button/axis/hat encoding for Xbox 360/One/Series, DS4, DualSense, Switch Pro, and generic pad; `PROTON_DISABLE_HIDRAW` / `PROTON_ENABLE_HIDRAW` precedence; simulated `EACCES` on `hidraw` falling back to `evdev`.
- `tests/test_rust_unix.py`: verify `17/0` slot counts, `DT_NEEDED == {"libc.so.6"}` (no `libudev.so.1`), and `GLIBC <= (2, 35)`.

- [ ] **Step 2: Run tests to verify failure**

Run: `python3 -m unittest tests.test_rust_unix -v -k winebus`
Expected: FAIL.

- [ ] **Step 3: Implement `unix/winebus/*` and register in `scripts/build-rust-unix.py`**

Verify all 17 slots and structs against `dlls/winebus.sys/{unixlib.h,unix_private.h}` with `clang _Static_assert`. Implement non-blocking `NETLINK_KOBJECT_UEVENT` listener and zero-copy input report buffer handling.

- [ ] **Step 4: Build & verify (0 warnings)**

Run: `python3 scripts/build-rust-unix.py --target winebus && rustc --edition 2024 --test --crate-type lib unix/winebus/mappings.rs -o /tmp/test_winebus && /tmp/test_winebus && rm -f /tmp/test_winebus && python3 -m unittest tests.test_rust_unix -v`
Expected: PASS, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add unix/winebus scripts/build-rust-unix.py tests/test_rust_unix.py
git commit -m "feat(unix/winebus): implement zero-libudev hidraw/evdev Rust Unixlib"
```

---

### Task 9: `winepipewire.so` (Lock-Free Ring-Buffer PipeWire + Pulse/ALSA Render Fallback)

**Files:**
- Create: `unix/winepipewire/abi.rs`
- Create: `unix/winepipewire/ring.rs`
- Create: `unix/winepipewire/pipewire.rs`
- Create: `unix/winepipewire/pulse.rs`
- Create: `unix/winepipewire/alsa.rs`
- Create: `unix/winepipewire/lib.rs`
- Modify: `scripts/build-rust-unix.py` (`winepipewire`: `expected_funcs=39, expected_wow64_funcs=39`)
- Modify: `tests/test_rust_unix.py`

**Interfaces:**
- Consumes: `unix::common::{runtime, dlopen, ntdll_bridge}` (all 10 `Nt*`/`Rtl*` symbols).
- Produces: `winepipewire.so` (`39/39` funcs) replacing `winepipewire.so`, `winepulse.so`, and `winealsa.so`.
  - Full 39-entry WASAPI parity on PipeWire (`256`-frame / ~5.3ms @ 48kHz quantum target when host permits; `dlsym` probe for `>= 1.2.0` symbols like `pw_stream_get_data_loop`).
  - Basic **render-only PCM** fallback via lazy `dlopen("libpulse.so.0")` → `dlopen("libasound.so.2")`.
  - Honors `WINE_AUDIO_DRIVER=pulse|alsa` (and registry value passed/read via `NtOpenKey`? — honor env override `WINE_AUDIO_DRIVER` + fallback probe in `test_connect`).
  - `midi_get_driver` returns empty/unsupported stub (`0` game MIDI hits).

- [ ] **Step 1: Write failing ring-buffer, backend-selection, and ABI tests**

- Host Rust tests in `ring.rs`: lock-free SPSC wrap-around, full/empty bounds, zero-drop push/pop, and `select_backend(env_override, pw_ok, pa_ok, alsa_ok)` decision matrix (`pipewire` primary, `pre-1.2` fallback, `WINE_AUDIO_DRIVER=pulse|alsa`, `alsa` last resort).
- `tests/test_rust_unix.py`: verify `39/39` slot counts, `DT_NEEDED == {"libc.so.6"}`, `GLIBC <= (2, 35)`, `test_connect` succeeds on host, and `midi_get_driver` returns empty stub cleanly.

- [ ] **Step 2: Run tests to verify failure**

Run: `python3 -m unittest tests.test_rust_unix -v -k winepipewire`
Expected: FAIL.

- [ ] **Step 3: Implement `unix/winepipewire/*` and register in `scripts/build-rust-unix.py`**

Cross-check all 39 function table slots and parameter structs against `build/src/wine-cachyos/dlls/mmdevapi/unixlib.h` and `dlls/winepipewire.drv/pipewire.c` using `clang _Static_assert`. Keep SPSC ring-buffer wait-free with `Acquire`/`Release` atomics.

- [ ] **Step 4: Build & verify (0 warnings)**

Run: `python3 scripts/build-rust-unix.py --target winepipewire && rustc --edition 2024 --test --crate-type lib unix/winepipewire/ring.rs -o /tmp/test_pw_ring && /tmp/test_pw_ring && rm -f /tmp/test_pw_ring && python3 -m unittest tests.test_rust_unix -v`
Expected: PASS, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add unix/winepipewire scripts/build-rust-unix.py tests/test_rust_unix.py
git commit -m "feat(unix/winepipewire): implement Rust PipeWire Unixlib with Pulse/ALSA fallback"
```

---

### Task 10: Wine `v15` Flags, Packaging Wiring & Smoke Test

**Files:**
- Modify: `scripts/build-wine.sh` (bump stamp `v14 → v15`, add `--without-pulse --without-alsa` to configure flags after checking `configure.ac`)
- Modify: `scripts/package-runner.sh` (expand `RUST_UNIX_DIR` loop to all `15` `.so`; add `winepulse.so` and `winealsa.so` to `pruned_so`)
- Modify: `tests/packaging_smoke.sh` (stage all `15` Rust `.so` stubs; assert all `15` installed and `winepulse.so`/`winealsa.so` absent)

**Interfaces:**
- Consumes: 15 built `.so` targets from Tasks 1–9 via `scripts/build-rust-unix.py`.
- Produces: packaged runner containing 15 Rust `.so` and 0 C Wine `winepulse.so`/`winealsa.so`.

- [ ] **Step 1: Update `tests/packaging_smoke.sh` first so it fails until wiring is complete**

Stage all 15 Rust `.so` files in `tests/packaging_smoke.sh`, verify each exists in `x86_64-unix/`, and assert `winepulse.so` & `winealsa.so` do **not** exist.

- [ ] **Step 2: Run smoke test to verify failure**

Run: `bash tests/packaging_smoke.sh`
Expected: FAIL (missing new `.so` overrides / unpruned `winepulse.so` or `winealsa.so`).

- [ ] **Step 3: Edit `scripts/build-wine.sh` and `scripts/package-runner.sh`**

- In `scripts/build-wine.sh`: bump `STAMP_KEY` from `-v14:` to `-v15:` and add `--without-pulse --without-alsa` to the `configure` invocation.
- In `scripts/package-runner.sh`: list all 15 `.so` in the `RUST_UNIX_DIR` loop (`crypt32.so dnsapi.so ws2_32.so winspool.so amd_ags_x64.so msv1_0.so mmdevapi.so wineusb.so dwrite.so mountmgr.so secur32.so bcrypt.so nsiproxy.so winebus.so winepipewire.so`), add `winepulse.so winealsa.so` to `pruned_so`.

- [ ] **Step 4: Run syntax check & smoke test**

Run: `bash -n scripts/build-wine.sh scripts/package-runner.sh tests/packaging_smoke.sh && bash tests/packaging_smoke.sh`
Expected: `packaging_smoke.sh: ALL CHECKS PASSED`.

- [ ] **Step 5: Commit**

```bash
git add scripts/build-wine.sh scripts/package-runner.sh tests/packaging_smoke.sh
git commit -m "build(unix): wire all 15 Rust Unixlibs and drop winepulse/winealsa (v15)"
```

---

### Task 11: Full Local Wine `v15` Build, Verification Matrix, 14-Game E2E, WuWa 5m & Report

**Files:**
- Create: `docs/phase2-full-report.md` (modeled on `docs/phase1-full-report.md` & `docs/phase0-full-audit.md`)
- Modify: `TODO.md` (check off Fase 2A/2B/2C, update remaining C Wine counts `24 → 10` `.so` & exact runner sizes)

**Interfaces:**
- Consumes: Tasks 1–10 inside `.worktrees/phase2-rust-unixlib`.
- Produces: fully verified `dist/dolphin-proton-0.3.0`, exact measured sizes, `docs/phase2-full-report.md`, and updated `TODO.md` ready for user merge approval.

- [ ] **Step 1: Build Wine `v15`, all 15 Rust `.so`, all 62 Rust PE64, release workspace, and package runner**

Symlink parent `build/toolchains` and unchanged `build/stage/{dxvk,vkd3d,nvapi,icu,gstreamer,shim,bridges}`, build Wine `v15` locally via `WINE_REPO=/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/build/src/wine-cachyos bash scripts/build-wine.sh`, then run:
`python3 scripts/build-rust-unix.py --target all && python3 scripts/build-rust-pe.py --target all && cargo build --release --workspace && bash scripts/package-runner.sh`
Confirm `seed.bin.zlib` is generated (default `DOLPHIN_PROTON_GENERATE_SEED=1`) and `winepulse.so`/`winealsa.so` are absent from `dist/dolphin-proton-0.3.0/files/lib/wine/x86_64-unix/`.

- [ ] **Step 2: Run full non-game verification suite**

Run:
`cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && python3 -m unittest discover -s tests -p "test_*.py" -v && bash tests/packaging_smoke.sh && ./dist/dolphin-proton-0.3.0/proton doctor`
Expected: all PASS, 0 warnings, all 15 `.so` `GLIBC <= (2, 35)`, `DT_NEEDED == {"libc.so.6"}`.

- [ ] **Step 3: Run 14-game fresh-prefix E2E (`--duration 30 --keep-logs`, unchanged defaults)**

Run: `python3 scripts/e2e-games-test.py --runner dist/dolphin-proton-0.3.0 --duration 30 --keep-logs`
Expected: **`14 PASS, 0 WARN, 0 FAIL`**. Inspect logs for audio init, network/TLS (`secur32`/`bcrypt`/`nsiproxy`), and zero `wine_unix_call`/loader errors. Fix any real regression cleanly before continuing.

- [ ] **Step 4: Run interactive 5-minute `wuwa` E2E (`--duration 300 --keep-logs`)**

Ask user to log in and enter world, then verify **`PASS` (`rc=143`, ~303s)**, clean `bootstrap.log`, audible audio, and zero errors from the 12 new Rust `.so`.

- [ ] **Step 5: Measure exact sizes, write `docs/phase2-full-report.md`, update `TODO.md`, commit, and STOP before merging**

Record exact byte sizes for all 12 new `.so` (C Wine vs Rust), deleted `winepulse.so`/`winealsa.so`, `x86_64-unix/`, unpacked runner, `.tar.zst`, and `seed.bin.zlib`. Commit docs on `exp/phase2-rust-unixlib` and present results requesting user merge approval.

```bash
git add docs/phase2-full-report.md TODO.md
git commit -m "docs(phase2): add Fase 2 Rust Unixlib report and measured runner sizes"
```
