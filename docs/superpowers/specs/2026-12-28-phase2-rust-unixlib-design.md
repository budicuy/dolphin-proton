# Dolphin Proton — Fase 2 Rust `#![no_std]` ELF Unixlib Design Spec

- **Date:** `2026-12-28`
- **Base Branch:** `feat/deep-trim-size-optimization` (`495e3f4`, `main` untouched @ `b7fe999`)
- **Target Worktree / Branch:** `.worktrees/phase2-rust-unixlib` / `exp/phase2-rust-unixlib`
- **Scope:** Single combined wave covering **Fase 2A + 2B + 2C** (`14` C Wine `x86_64-unix/*.so` → **`12` native `#![no_std]` Rust `.so`** + permanent deletion of `winepulse.so` and `winealsa.so`).

---

## 1. Intent & Why

Dolphin Proton aims for a **pure native Rust** runner that permanently removes C Wine components lightest-to-heaviest while **prioritizing performance and low latency** (gamepad input, hardware crypto, direct Linux netlink, low-quantum audio ring-buffer) and shrinking package size where possible.

Fase 0 eliminated dead-weight Wine assets (`-17.84 MiB`), and Fase 1 replaced 36 PE64 DLLs (`4.14 MiB → 0.39 MiB`, `-90.6%`, `59` total Rust PE64 modules). Fase 2 moves to the Linux ELF Unixlib boundary (`files/lib/wine/x86_64-unix/`), eliminating **14 of the 24 remaining C Wine `.so` modules (~`625 KiB`)** in one unified wave so only the 10 heavy/core runtime libraries remain for Fase 4 & Fase 6.

All 14 supported games must stay regression-free under the existing E2E test harness (`scripts/e2e-games-test.py` with per-game `config.json` defaults, where `wuwa` already runs on Wayland).

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- Replace **12 C Wine ELF Unixlibs** with `#![no_std]` Rust ELF64 `cdylib` modules (bringing total Rust `.so` modules from `3` → **`15`**: existing `crypt32.so`, `dnsapi.so`, `ws2_32.so` + 12 Fase 2 modules).
- Permanently delete C Wine **`winepulse.so` (`84.6 KiB`)** and **`winealsa.so` (`65.0 KiB`)** from the packaged runner and disable them in `scripts/build-wine.sh`.
- Maintain strict **`DT_NEEDED == ["libc.so.6"]`** across all 15 Rust `.so` modules (zero link-time dependency on `ntdll.so`, `libudev`, `libusb`, `libdrm`, `libpipewire`, `libpulse`, `libasound`, `libgnutls`, `libfreetype`, `libm`, or `libpthread`).
- Enforce all **4 cross-distro portability safeguards** (Section 5) covering Arch/CachyOS, Fedora, Debian 12+, Ubuntu 22.04/24.04, Linux Mint 21+, openSUSE, SteamOS, and Bazzite (`glibc >= 2.35`).
- Deliver measurable latency/hot-path wins: direct `evdev`/`hidraw` + `NETLINK_KOBJECT_UEVENT` in `winebus.so`, runtime-gated `AES-NI`/`PCLMULQDQ` in `bcrypt.so`, direct `NETLINK_ROUTE` in `nsiproxy.so`, and lock-free low-quantum audio ring-buffer in `winepipewire.so`.
- Bundle the deferred Fase 1 minor security hardening for `win32/dll/bcrypt/` (stack-secret zeroization and `PSEUDO_ALGORITHMS` magic check) alongside `unix/bcrypt`.
- Pass **14/14 fresh-prefix E2E** + **interactive 5-minute `wuwa` E2E** using the existing `scripts/e2e-games-test.py` harness (no forced `--wayland` override needed).

### Non-Goals
- Do **not** replace the 10 remaining `x86_64-unix` core/heavy modules: `ntdll.so`, `win32u.so`, `winevulkan.so`, `winewayland.so`, `winex11.so`, `winegstreamer.so`, and the 4 loaders (`wine`, `wine64`, `wine-preloader`, `wine64-preloader`) — those belong to Fase 4 and Fase 6.
- Do **not** replace PE-side C Wine DLLs (`dwrite.dll`, `secur32.dll`, `mmdevapi.dll`, `winspool.drv`, `mountmgr.sys`, `nsiproxy.sys`, `winebus.sys`, `wineusb.sys`) — those belong to Fase 5 and Fase 6.
- Do **not** touch `main` (`b7fe999`), parent baseline `dist/dolphin-proton-0.3.0` (`mtime=1798366268`), `dolphin-launcher`, or `~/.local/share/dolphin-launcher`.

### Anti-Goals
- Binary size regression larger than the `~625 KiB` C Wine baseline being replaced.
- Silent audio on PulseAudio-only distros (e.g., Ubuntu 22.04 LTS / Linux Mint 21) or ALSA-only hosts.
- Lost gamepad detection on stock distros missing `steam-devices` `/dev/hidraw*` udev permissions.
- Any hard `DT_NEEDED` edge to an optional/daemon host library or `ntdll.so`.
- Any `GLIBC_2.36+` versioned symbol leaked from a newer build host (e.g., Arch `glibc 2.44`).

---

## 3. Constraints

- **Isolated Worktree:** All Fase 2 implementation lives in `.worktrees/phase2-rust-unixlib` on `exp/phase2-rust-unixlib`. Never merge into `feat/deep-trim-size-optimization` without explicit user approval.
- **Exact Wine Unixlib ABI:** Every module exports `__wine_unix_call_funcs` (and `__wine_unix_call_wow64_funcs` where baseline defines it) with **exact slot counts** and struct layouts matching `build/src/wine-cachyos/dlls/*` (verified via Rust `const` `size_of`/`offset_of!` assertions and clang `_Static_assert` checks against Wine headers).
- **`ntdll.so` Symbol Resolution (Critical Finding):** Wine `loader/main.c:177` loads `ntdll.so` with `dlopen(path, RTLD_NOW)` (local symbol scope, **not** `RTLD_GLOBAL`). `ntdll.so` has `SONAME: [ntdll.so]`. Therefore, the 3 modules that need real `ntdll.so` functions (`mountmgr.so`, `nsiproxy.so`, `winepipewire.so`) must share a lazy resolver **`unix/common/ntdll_bridge.rs`** that uses `dlopen("ntdll.so", RTLD_NOLOAD | RTLD_LAZY)` first and falls back to `dl_iterate_phdr` (matching `dlpi_name` ending in `/ntdll.so` or equal to `ntdll.so`) + `dlopen(dlpi_name, RTLD_NOLOAD | RTLD_LAZY)` + `dlsym`. Modules needing only debug logging (`__wine_dbg_header`/`__wine_dbg_output`) drop those imports completely.
- **Prefix Seed & WoW64 Preservation:** Keep `DOLPHIN_PROTON_GENERATE_SEED=1` (default) and the 32 PE32 WoW64 stubs unchanged.
- **Compiler Flags:** Match existing `scripts/build-rust-unix.py` (`rustc --edition 2024 --crate-type cdylib --target x86_64-unknown-linux-gnu -C opt-level=z -C lto=fat -C codegen-units=1 -C panic=abort -C strip=symbols -C target-cpu=$DOLPHIN_MARCH -C link-arg=-Wl,--as-needed -C link-arg=-Wl,--gc-sections -C link-arg=-nodefaultlibs -C link-arg=-lc`). Zero compiler warnings on all targets and host tests.
- **Local Wine Build Note:** Parent `build/stage/wine` is stale (`v4`); build Wine `v15` inside the worktree using `WINE_REPO=/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/build/src/wine-cachyos` (~3 min with warm `ccache`) and symlink parent `build/toolchains` and unchanged `build/stage/*` dirs.

---

## 4. Approaches Considered

| Approach | Description | Trade-offs | Decision |
|---|---|---|---|
| **A — Hybrid `#![no_std]` + Native Linux/AES-NI + Lazy `dlopen`** | Reuse `build-rust-unix.py` (`cdylib`, `DT_NEEDED: [libc.so.6]`). Pure Rust/Linux syscalls on hot paths (`winebus`, `nsiproxy`, `mountmgr`, `bcrypt` AES-NI/PCLMULQDQ); thin lazy `dlopen` shims only for host system libs (`libpipewire`→`libpulse`→`libasound`, `libgnutls`, `libfreetype`, `libdrm_amdgpu`, `libusb`). | Removes 100% of C Wine code in all 14 `.so`, shrinks total size (`625 KiB → ~180–260 KiB`), delivers lowest latency & best distro portability, keeps build fast. | **Selected (User Approved)** |
| **B — Cargo `std` Ecosystem Crates** | Pull `RustCrypto`, `rustls`, `pipewire-rs`, `ttf-parser` via Cargo. | Bloats output by `+1.5–3.0 MiB` (larger than the `625 KiB` removed), breaks `#![no_std]` `libc.so.6` minimalism, risks Windows Schannel TLS mismatches in game launchers/anti-cheats. | Rejected |
| **C — Zero-`dlopen` `#![no_std]` From Scratch** | Reimplement PipeWire SPA wire protocol, TLS 1.2/1.3 + X.509 + RSA/ECC, and TrueType rasterizer in `#![no_std]`. | ~30k+ LOC reimplementing Linux host libraries (not Wine code); high regression risk for a single wave. | Rejected |

---

## 5. Cross-Distro Portability Safeguards (4 Mandatory Guarantees)

Target floor: 64-bit Linux with **`glibc >= 2.35`** (Arch/CachyOS, Fedora, Debian 12+, Ubuntu 22.04/24.04, Linux Mint 21+, openSUSE, SteamOS, Bazzite).

1. **Audio Backend Auto-Fallback Chain (inside 1 Rust `winepipewire.so`):**
   - **Primary (full parity, low-latency):** `dlopen("libpipewire-0.3.so.0")` with lock-free SPSC ring-buffer & low buffer quantum. Probe PipeWire `>= 1.2.0` symbols (`pw_stream_get_data_loop`, etc.) via `dlsym` so older PipeWire hosts gracefully use compatible pre-1.2 paths or fall back to PulseAudio.
   - **Fallback 1 (PulseAudio, e.g. Ubuntu 22.04 LTS / Mint 21):** **basic render-only PCM** fallback via `dlopen("libpulse.so.0")` if PipeWire is absent, too old/incompatible, or fails to connect.
   - **Fallback 2 (ALSA-only minimal hosts):** **basic render-only PCM** fallback via `dlopen("libasound.so.2")` if PulseAudio is unavailable.
   - **`WINE_AUDIO_DRIVER` override:** honor `WINE_AUDIO_DRIVER=pulse|alsa` (and registry `HKCU\Software\Wine\Drivers\Audio`) inside `winepipewire.so` to force the corresponding fallback backend when requested.
   - C Wine `winepulse.so` and `winealsa.so` are **permanently deleted**; `mmdevapi/main.c` already tries `"pipewire"` first (`default_list = "pipewire,pulse,alsa,oss,coreaudio"`).
2. **Automated `GLIBC <= 2.35` Symbol Ceiling Check:**
   - Add a mandatory test in `tests/test_rust_unix.py` running `readelf --version-info` on all 15 built Rust `.so` files and failing if any `GLIBC_X.Y` version requirement exceeds `(2, 35)`. Avoid newer glibc-only wrappers (`arc4random`, `strlcpy`/`strlcat` if glibc 2.38+, etc.) — use pure Rust or direct `syscall(...)` wrappers where needed.
3. **`winebus.so` Permission-Safe `hidraw` → `evdev` Dual Path (Zero `libudev`):**
   - Discover devices directly via `/sys/class/hidraw`, `/sys/class/input`, and `NETLINK_KOBJECT_UEVENT` (no `libudev.so.1`, no SDL2).
   - Prefer `/dev/hidraw*` when open succeeds (lowest latency, full HID/DualSense/vendor report support).
   - On `EACCES`/`EPERM` (stock Ubuntu/Debian/Mint without `steam-devices`), seamlessly fall back to `/dev/input/event*` (`evdev` managed by `systemd-logind`) so standard gamepads still work out of the box.
4. **Runtime `CPUID` Dispatch & Universal Host SONAMEs:**
   - `bcrypt.so` checks `CPUID` leaf 1 (`ECX` bit 25 `AES`, bit 1 `PCLMULQDQ`) at runtime before calling `#[target_feature(enable = "aes,pclmulqdq")]` functions; falls back cleanly to constant-time pure-Rust software AES/GHASH on CPUs/VMs lacking those instructions.
   - All host `dlopen` SONAMEs are standard across supported distros and loaded lazily (never via `DT_NEEDED`): `libgnutls.so.30` & `libfreetype.so.6` (already required by `proton doctor` and `README.md`), `libpipewire-0.3.so.0` / `libpulse.so.0` / `libasound.so.2`, and optional on-demand `libdrm.so.2` / `libdrm_amdgpu.so.1` / `libusb-1.0.so.0` / `libgmp.so.10` / `libgcrypt.so.20`.

---

## 6. Architecture of All 12 New Rust `#![no_std]` Unixlib Modules

Shared additions in `unix/common/`:
- `unix/common/runtime.rs`: extend with minimal errno/syscall helpers as needed (`SpinLock`, `NtStatus`, `Ptr32`, `c_strlen`, `c_streq` already present).
- `unix/common/ntdll_bridge.rs`: lazy singleton resolver for `ntdll.so` (`RTLD_NOLOAD | RTLD_LAZY` + `dl_iterate_phdr` fallback) exposing typed function pointers for the exact subset of `Nt*`/`Rtl*`/`wine_server_call` calls used by `mountmgr`, `nsiproxy`, and `winepipewire`.
- `unix/common/dlopen.rs`: thin `libc::dlopen`/`dlsym`/`dlclose` helpers returning `Option<NonNull<c_void>>` (using `RTLD_LAZY | RTLD_LOCAL`).

### Batch 2A-Tiny (5 `.so` — baseline `59.1 KiB`)

| Module | Baseline Size | Table (`x64 / wow64`) | `ntdll_bridge` | Host `dlopen` | Design Notes |
|---|---:|---|---|---|---|
| `winspool.so` | `6.4 KiB` | `4 / 4` | None | None | Minimal stub returning empty printer list / `STATUS_NOT_IMPLEMENTED` / `ERROR_PRINTER_NOT_FOUND` matching `cups.c` no-CUPS behavior. |
| `amd_ags_x64.so` | `9.0 KiB` | `2 / 0` | None | Lazy `libdrm.so.2` + `libdrm_amdgpu.so.1` | AMD GPU info query via `dlopen` on demand; returns clean non-AMD error when host lacks AMDGPU libs/device (NVIDIA/Intel safe). |
| `msv1_0.so` | `9.8 KiB` | `3 / 3` | None | None | Pure-Rust NTLM unixlib helper matching `msv1_0/unixlib.c` (`STATUS_LOGON_FAILURE` / stubbed `ntlm_auth` socket check when Samba absent). |
| `mmdevapi.so` | `10.5 KiB` | `6 / 6` | None | None | Matches `mmdevapi/unix/spatial.c` (spatial audio unixlib — **not** device enumeration). Pure-Rust math/lifecycle parity (no `libm`). |
| `wineusb.so` | `15.4 KiB` | `6 / 0` | None | Lazy `libusb-1.0.so.0` | USB pass-through via lazy `dlopen("libusb-1.0.so.0")`; graceful empty bus when `libusb` absent or unprivileged. |

### Batch 2A-Medium (3 `.so` — baseline `78.7 KiB`)

| Module | Baseline Size | Table (`x64 / wow64`) | `ntdll_bridge` | Host `dlopen` | Design Notes |
|---|---:|---|---|---|---|
| `dwrite.so` | `17.0 KiB` | `10 / 10` | None | `libfreetype.so.6` | Thin ABI-exact wrapper over host FreeType (`FT_Init_FreeType`, face creation, glyph metrics/outline/bitmap, variation coords) matching `dwrite/freetype.c`. |
| `mountmgr.so` | `27.8 KiB` | `20 / 0` | `NtQueueApcThread` | None | Direct `/proc/mounts`, `statvfs`, `/dev/disk/by-uuid`, `/sys/block` scanning in pure Rust (drops D-Bus/DiskArbitration); preserves Unix↔DOS drive/volume IOCTL parity and safe empty stubs for cred/credential calls. |
| `secur32.so` | `33.8 KiB` | `22 / 22` | None | `libgnutls.so.30` | Exact `schannel_gnutls.c` unixlib parity over host `libgnutls.so.30` (handshake, record encrypt/decrypt, ALPN, SNI, session params, cert chain export). Zero `rustls` TLS divergence risk. |

### Batch 2B-Core (3 `.so` — baseline `205.0 KiB`)

| Module | Baseline Size | Table (`x64 / wow64`) | `ntdll_bridge` | Host `dlopen` | Design Notes |
|---|---:|---|---|---|---|---|
| `bcrypt.so` | `57.2 KiB` | `18 / 18` | None | Lazy `libgnutls.so.30`, optional `libgmp.so.10`, `libgcrypt.so.20` | **Hot-path:** runtime `CPUID`-gated Rust `AES-NI`/`PCLMULQDQ` (AES-ECB/CBC/CFB/GCM/CCM/KW) with constant-time software fallback + pure-Rust **`3DES-CBC`** (`ALG_ID_3DES`, reusing DES from `win32/dll/cryptbase/des.rs`); exact ABI match with our Rust `win32/dll/bcrypt/unix_abi.rs`. **Asymmetric (builder call):** lazy `dlopen("libgnutls.so.30")` for RSA/ECDSA/ECDH/DSA, plus optional lazy `dlopen("libgmp.so.10")` (for DH) and `dlopen("libgcrypt.so.20")` (for `BCRYPT_PAD_NONE` / custom OAEP RSA) matching C Wine `gnutls.c` (zero `DT_NEEDED`, clean `STATUS_NOT_SUPPORTED` if absent). Also bundles deferred `win32/dll/bcrypt/` stack-secret zeroization + `PSEUDO_ALGORITHMS` magic check. |
| `nsiproxy.so` | `61.6 KiB` | `7 / 0` | `NtQueryPerformanceCounter`, `NtQuerySystemInformation`, `NtSetEvent`, `wine_server_call` | None | Direct Linux `NETLINK_ROUTE` (`RTM_GETLINK`/`RTM_GETADDR`/`RTM_GETROUTE`/`RTM_GETNEIGH`), `/proc/net/{tcp,tcp6,udp,udp6,dev}`, and ICMP/raw-or-dgram echo sockets matching `nsiproxy.sys/{ip,ndis,tcp,udp,icmp_echo,nsi}.c` — directly backing our Rust `nsi.dll` + `iphlpapi.dll`. |
| `winebus.so` | `86.1 KiB` | `17 / 0` | None | None | **Low-latency input (builder call):** zero `libudev.so.1`, zero SDL2. Honors `PROTON_DISABLE_HIDRAW` / `PROTON_ENABLE_HIDRAW`. Scans `/sys/class/{hidraw,input}` + listens on `NETLINK_KOBJECT_UEVENT` for hotplug. Prefers `/dev/hidraw*` when readable; seamlessly falls back to `/dev/input/event*` (`evdev`) with standard mappings for major controllers (Xbox 360/One/Series, DualShock 4, DualSense, Switch Pro) + generic fallback + basic `FF_RUMBLE` ioctl (no SDL2 database). |

### Batch 2C-Audio (1 Rust `.so` replacing 3 C Wine `.so` — baseline `271.3 KiB`)

| Module | Baseline Size | Table (`x64 / wow64`) | `ntdll_bridge` | Host `dlopen` | Design Notes |
|---|---:|---|---|---|---|
| `winepipewire.so` *(replaces `winepipewire.so`, `winepulse.so`, `winealsa.so`)* | `121.7 + 84.6 + 65.0 = 271.3 KiB` | `39 / 39` | `NtAllocateVirtualMemory`, `NtClose`, `NtDelayExecution`, `NtFreeVirtualMemory`, `NtQueryPerformanceCounter`, `NtQuerySystemInformation`, `NtSetEvent`, `NtSetInformationThread`, `NtWaitForSingleObject`, `RtlInitUnicodeString` | `libpipewire-0.3.so.0` (full) → fallback `libpulse.so.0` / `libasound.so.2` (render-only PCM) | Single Rust driver with **lock-free SPSC ring-buffer** and low buffer quantum target (`256` frames / ~5.3ms @ 48kHz default when host permits, respecting client period requests). **Full 39-entry WASAPI parity on PipeWire** (render, capture, loopback, event-driven mode, volumes, format negotiation, endpoint notifications, `get_prop_value`, `dlsym` probe for PipeWire `>= 1.2.0` symbols like `pw_stream_get_data_loop` so pre-1.2 hosts stay compatible or fall back). **Basic render-only PCM fallback** on PulseAudio & ALSA (honoring `WINE_AUDIO_DRIVER=pulse|alsa` / registry override). **`midi_get_driver`** returns empty/unsupported stub (0 game hits in Fase 0; ALSA MIDI dropped with `winealsa.so`). |

---

## 7. Build, Packaging & Wine Configuration

- **`scripts/build-rust-unix.py`**: add all 12 new `UnixTarget` entries (total `15`), preserving `expected_funcs` / `expected_wow64_funcs` parity metadata.
- **`scripts/build-wine.sh`**: bump Wine stamp `v14 → v15`, add `enable_winepulse_drv=no enable_winealsa_drv=no` (note: check exact configure flag names against `build/src/wine-cachyos/configure.ac` during implementation), keeping the Wine build only for PE-side DLLs and core Unixlibs not yet replaced.
- **`scripts/package-runner.sh`**:
  - Expand the `RUST_UNIX_DIR` override loop from `3` `.so` (`crypt32.so dnsapi.so ws2_32.so`) to all **`15` `.so`**.
  - Add `winepulse.so` and `winealsa.so` to the `pruned_so` removal list so they can never slip back into `dist/`.
  - Keep `DOLPHIN_PROTON_GENERATE_SEED=1` (default) and 32 WoW64 PE32 stubs.
- **`tests/packaging_smoke.sh`**: stage all 15 Rust `.so` stubs, assert all 15 land in `x86_64-unix/`, and assert `winepulse.so` & `winealsa.so` are absent.
- **`tests/test_rust_unix.py`**:
  - Verify all 15 `.so` are `ELF64` `DYN`, `DT_NEEDED == {"libc.so.6"}`, exact `__wine_unix_call_funcs` / `__wine_unix_call_wow64_funcs` symbol sizes, and **max `GLIBC_*` symbol version <= `2.35`**.
  - Add functional `ctypes` ABI tests (covering `winspool`, `msv1_0`, `mmdevapi`, `mountmgr`, `bcrypt` AES-NI vs SW parity + 3DES-CBC + SHA/HMAC, `nsiproxy` loopback/interface enumeration, `winebus` sysfs parsing + `evdev` mapping, `winepipewire` `test_connect` + backend fallback logic + empty MIDI stub).
  - Run Rust host tests for pure logic modules (`bcrypt` AES/GCM/KW/3DES, `winebus` HID report descriptor synthesis + controller mappings, `winepipewire` SPSC ring-buffer, `mountmgr` path/mount parser, `nsiproxy` netlink message parser).

---

## 8. Verification Matrix (Gate Before Merge Proposal)

1. `cargo test --workspace` & `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings).
2. `python3 scripts/build-rust-unix.py --target all` (15/15 built, 0 warnings).
3. `python3 scripts/build-rust-pe.py --target all` (0 warnings, verifying `win32/dll/bcrypt/` hardening).
4. Host unit tests for pure-Rust `unix/` modules + `win32/dll/bcrypt/` (0 warnings).
5. `python3 -m unittest discover -s tests -p "test_*.py" -v` (incl. `test_rust_unix.py` `GLIBC <= 2.35` check).
6. `bash tests/packaging_smoke.sh`, `bash scripts/package-runner.sh` (with default `DOLPHIN_PROTON_GENERATE_SEED=1`), `./dist/dolphin-proton-0.3.0/proton doctor`.
7. **14-game fresh-prefix E2E (existing harness, unchanged defaults):** `python3 scripts/e2e-games-test.py --runner dist/dolphin-proton-0.3.0 --duration 30 --keep-logs` → **`14/14 PASS, 0 WARN, 0 FAIL`**, inspecting logs for PipeWire audio init, network/TLS (`secur32`/`bcrypt`/`nsiproxy`), and zero `wine_unix_call`/loader errors.
8. **Interactive 5-minute `wuwa` E2E** (`--duration 300 --keep-logs`, Wayland per `config.json`): must enter world, play audio cleanly, and survive 300s (`PASS`, `rc=143`).
9. Record exact before/after byte sizes (`x86_64-unix`, unpacked runner, `.tar.zst`) in `TODO.md` and `docs/phase2-full-report.md`, then stop and request user approval before merging `exp/phase2-rust-unixlib`.

---

## 9. Left to the Builder

- Internal file splitting within each `unix/<name>/` directory (keep modules cohesive and testable on host Linux).
- Exact C header struct translation and `size_of`/`offset_of!` + clang `_Static_assert` scripts against `build/src/wine-cachyos/dlls/*`.
- Exact SDD task breakdown and commit granularity inside `exp/phase2-rust-unixlib`.
- Optional use of `RTLD_DEEPBIND` only if symbol collision is observed during `dlopen` testing (default to `RTLD_LAZY | RTLD_LOCAL`).
- Exact `configure` option spelling in `scripts/build-wine.sh` for disabling `winepulse.drv` / `winealsa.drv` unixlibs (`enable_winepulse_drv=no` vs `--without-pulse --without-alsa`).
