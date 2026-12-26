# Changelog

All notable changes to Dolphin Proton are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-26

### Added
- **Remote game rules:** Added standalone per-game compatibility rules that automatically publish whenever updated, so game fixes can roll out without releasing a new Dolphin Proton build.
- **Built-in video playback fallback:** Bundled a lightweight, decode-only media fallback so in-game cutscenes keep playing smoothly even on systems without system GStreamer codecs installed. System codecs are still preferred whenever available, and the fallback activates automatically only when needed.

### Changed
- **Clean, launcher-agnostic runner:** Removed built-in per-game rules so Dolphin Proton works purely as a general-purpose runner across isolated game prefixes and can be freely swapped with other Proton builds.
- **Updated core components:** Updated Wine and bundled media playback libraries to newer stable releases, and refreshed third-party license notices.
- **Opt-in compatibility workarounds:** Compatibility workarounds for *Honkai: Star Rail* are now controlled strictly via game rules rather than tied to a hardcoded game executable name.

## [0.2.4] - 2026-12-23

### Fixed
- **Wuthering Waves 4.0 startup crash (`kernel32.dll` Error 40):** Added Wine stubs for the Windows 7+ Thread Profiling APIs (`DisableThreadProfiling`, `EnableThreadProfiling`, `QueryThreadProfiling`, `ReadThreadProfilingData`) in `kernel32.dll`.
- **Wuthering Waves anti-cheat driver abort (`ntoskrnl.exe`):** Added a stub for `InbvAcquireDisplayOwnership` in `ntoskrnl.exe` so `winedevice.exe` no longer aborts during startup with `ntsync` enabled.

## [0.2.3] - 2026-12-21

### Fixed
- **Honkai: Star Rail startup compatibility:** Added built-in Wine fixes for networking and signature checks so the game launches out of the box without requiring extra helper DLLs (`jsproxy.dll`) or manual environment variables.

### Changed
- **Simplified Honkai: Star Rail game rule:** Removed the `STUB_WINTRUST=1` and `jsproxy=n,b` defaults since both workarounds are now built directly into Dolphin Proton. Both can still be toggled manually via `STUB_WINTRUST` and `BLOCK_FIRST_REQ` if needed.

## [0.2.2] - 2026-12-19

### Fixed
- **Game drive DOS path resolution (`dosdevices`):** Resolve Unix executable paths to the longest matching non-`Z:` drive letter (auto-mapping free letters in `g:`–`y:`, then `d:`–`f:` without overwriting valid drives or mapping `/`) before invoking Wine or `steam.exe`, fixing false *"Insufficient storage"* errors on multi-partition setups such as SteamOS where `Z:` (`/`) is a small rootfs separate from `/home`.
- **`steam.exe` shim Unix path resolution:** Dynamically call `wine_get_dos_file_name` from `kernel32.dll` in `helpers/steam_shim.c` before falling back to `Z:` conversion when invoked directly with a Unix path.

## [0.2.1] - 2026-12-15

### Fixed
- **Honkai Impact 3rd (`BH3.exe`) startup crash:** Added built-in `honkai-impact-3rd` rule with `use_steam_shim: true` (`src/rules.rs`) to resolve `HoYoKProtect` / `MHYPBase.dll` startup crashes (`Access Violation 0xc0000005`, `ZwLoadDriver c0000355`).

### Changed
- **Wine (`CachyOS/wine-cachyos`) update:** Updated pin from `cd14106e4fc0` (`cachyos_11.0_20261014/main`) to **`2f5e30a7f25b`** (`cachyos_11.0_20261203/main`).
- **DXVK `v3.2.1` update:** Updated bundled DXVK from `v3.2` to **`v3.2.1`** (WebView2 initialization fix, shader compiler lockup fix, Blackwell RTX 50 descriptor heap workaround, and Unity Engine crash fixes).
- **`llvm-mingw` toolchain update:** Updated build toolchain from `20261117` to **`20261202`** (LLVM 23.1.7) in `scripts/fetch-llvm-mingw.sh`.
- **Rust dependency updates:** Updated `Cargo.lock` runtime crates (`serde` `1.0.230`, `serde_json` `1.0.157`, `memchr` `2.8.4`).

## [0.2.0] - 2026-12-08

### Added
- Added declarative `unset_env` and `prefix_symlinks` (targeting UID- and prefix-isolated `0o700` `/dev/shm` directories with traversal and intermediate-symlink protection) to `GameRule` (`src/rules.rs`, `src/main.rs`).
- Added built-in **`arknights-endfield`** rule matching `endfield.exe` and `dolphin-endfield-bridge.exe` with `HG_IL2CPP_MMAP0..63` symlinked into `/dev/shm`.

### Changed
- Updated built-in **`genshin-impact`** and **`zenless-zone-zero`** rules to set `WINE_DISABLE_VULKAN_OPWR=1` by default (respecting explicit user overrides).
- Updated built-in **`wuthering-waves`** rule to strip `SteamOS` and `SteamDeck` via `unset_env`.
- Retained `STUB_WINTRUST=1` alongside `jsproxy=n,b` on **`honkai-star-rail`** (required by `jsproxy.dll` for in-memory `wintrust.dll` patching).
- Automatically synchronize numeric `SteamAppId` from effective `SteamGameId` when `SteamAppId` is missing, empty, or `0`, enabling VKD3D-Proton app-ID detection (e.g. `Detected SteamAppID 3513350` for Wuthering Waves) while respecting non-numeric `umu-*` IDs and explicit user overrides (`src/runtime.rs`).
- Enforced `.env_clear().envs(...)` across all Wine/Proton subprocess spawns in `src/main.rs` so unset or sanitized host environment variables never leak into child processes, while protecting core runner variables (`PATH`, `WINEPREFIX`, `WINEARCH`, `WINEDLLPATH`, `WINEDLLOVERRIDES`).

## [0.1.6] - 2026-12-07

### Changed
- Updated bundled **VKD3D-Proton** from `v3.1` to **`v3.2`** (`versions.env`, `README.md`, `THIRD_PARTY_NOTICES.md`), bringing default descriptor heap with robustness, the rewritten `dxil-spirv` control-flow structurizer, `precise FMA`/`WRITE_BACK`/`ClearUAV`/copy-barrier fixes, and additional NvAPI features.

## [0.1.5] - 2026-12-06

### Fixed
- Fixed Media Foundation (`winegstreamer`) video playback crashes (`not-negotiated (-4)` / `MF_E_UNSUPPORTED_BYTESTREAM_TYPE` `0xc00d36bb`, e.g. in RE Engine MP4 cutscenes/menus) caused by host GStreamer GPU hardware video decoders emitting non-system memory buffers (`memory:CUDAMemory` / `memory:VAMemory` / `memory:VulkanImage`) rejected by downstream `winegstreamer` elements, by automatically setting `GST_PLUGIN_FEATURE_RANK` in `build_runtime_env_with_caps()` (`src/runtime.rs`) to disable `nvcodec` (including `nvh264sldec`/`nvh265sldec`), `vulkan`, `va`, and `vaapi` video decoders so `decodebin` falls back cleanly to FFmpeg (`gst-libav` / `avdec_*`) system-memory decoding across NVIDIA, AMD, and Intel hosts (while preserving explicit user overrides).

### Added
- Added `gst:isomp4` (`qtdemux`) host plugin verification to `proton doctor` (`src/doctor.rs`) alongside `gst:uridecodebin` and `gst:libav`.

## [0.1.4] - 2026-12-06

### Fixed
- Fixed DXVK (`dxgi.dll`) hiding NVIDIA GPUs as AMD Radeon RX 6700 XT (`0x1002:0x73df`) and causing `dxvk-nvapi` (`nvapi64.dll`) to fail with `NvAPI_Initialize failed: 0xfffffffa` (`NVAPI_NVIDIA_DEVICE_NOT_FOUND`) even when auto-NVAPI was enabled, by automatically setting `DXVK_ENABLE_NVAPI=1` in `build_runtime_env_with_caps()` (`src/runtime.rs`) whenever `nvapi_enabled` is `true` (while preserving explicit user overrides such as `DXVK_ENABLE_NVAPI=0` or `PROTON_DISABLE_NVAPI=1`).

## [0.1.3] - 2026-12-05

### Fixed
- Fixed in-game WebView (`KRWebClient.exe` / Chromium / CEF) still hitting `virtual_setup_exception` stack overflow on newly initialized prefixes by running `sync_prefix_fonts()` **before** `wineboot -u` in `ensure_prefix_ready()` (`src/main.rs`), so Wine registers core TrueType fonts (`tahoma.ttf`, `arial.ttf`, `segoeui.ttf`, etc.) into the prefix registry on first boot.
- Automatically trigger `wineboot -u` when `sync_prefix_fonts()` links newly added fonts (`fonts_linked > 0`), repairing existing prefixes without requiring users to delete them.

## [0.1.2] - 2026-12-05

### Fixed
- Fixed in-game WebView (Chromium/CEF/WebView2) crashes across games (Wuthering Waves, Zenless Zone Zero, Honkai: Star Rail) caused by an empty `drive_c/windows/Fonts` directory triggering infinite font-fallback recursion (`uisettings2_get_TextScaleFactor` 1 MiB stack overflow). Added non-destructive `sync_prefix_fonts()` in `src/prefix.rs` (invoked during `ensure_prefix_ready()`) to link bundled Wine TrueType fonts (`files/share/wine/fonts/*.ttf`) and core Windows UI font aliases (`arial`, `segoeui`, `times`, `cour`, `verdana`, `micross`, `georgia`, `lucon`) to host Linux TrueType fonts with a safe fallback to bundled `tahoma.ttf`.
- Fixed black login WebView screens by removing the forced `WINE_DISABLE_VULKAN_OPWR=1` default in `src/runtime.rs` (remains available as an opt-in override via environment variables or custom rules).

### Changed
- Documented `WINE_DISABLE_VULKAN_OPWR=1` as an optional override in `README.md`.

## [0.1.1] - 2026-12-05

### Fixed
- Fixed Wuthering Waves force-closing with exit code `5` (AntiCheatExpert crash dump) when entering world loading by enabling full WoW64 (`--enable-archs=i386,x86_64`) in `scripts/build-wine.sh` and bundling `files/lib/wine/i386-windows` (`SysWOW64`) in `scripts/package-runner.sh`.

### Changed
- Added 32-bit `i386_CC` (`i686-w64-mingw32-clang`) and size-optimized `i386_CFLAGS` (`-Os -march=pentium4 -mtune=generic`) while keeping 64-bit Wine PE (`x86_64_CFLAGS`) and Unix libraries on `-O2 -march=x86-64-v3`.
- Upgraded PE binary stripping in `scripts/package-runner.sh` to `x86_64-w64-mingw32-strip --strip-unneeded` across `x86_64-windows`, `i386-windows`, DXVK, VKD3D-Proton, and NVAPI, and removed unused 32-bit `i386-windows/winedbg.exe`.
- Switched release tarball compression to `zstd -T0 -19`, reducing the WoW64 archive size from `86 MiB` to `57.4 MiB` (smaller than the previous `62 MiB` 64-bit-only archive; `372 MiB` installed).

## [0.1.0] - 2026-11-30

First public beta release of Dolphin Proton (`x86_64_v3`), a native Linux Proton runner written in Rust that runs directly against host libraries (`glibc >= 2.35`) without `steam-runtime`, `pressure-vessel`, or `umu-launcher`.

### Upstream Components

| Component | Version / Ref | Notes |
| :--- | :--- | :--- |
| Wine (`CachyOS/wine-cachyos`) | `cd14106e4fc0` | 64-bit WoW64, `--without-ffmpeg --without-unwind` |
| DXVK (`doitsujin/dxvk`) | `v3.2` | `d3d11.dll`, `dxgi.dll` |
| VKD3D-Proton (`HansKristian-Work/vkd3d-proton`) | `v3.1` | `d3d12.dll`, `d3d12core.dll` |
| DXVK-NVAPI (`jp7677/dxvk-nvapi`) | `v0.9.3` | `nvapi64.dll` |
| ICU (`unicode-org/icu`) | `release-68-2` | `icudt68.dll`, `icuin68.dll`, `icuuc68.dll` (`x86_64`) |
| Toolchain | Clang 23 + `llvm-mingw` `20261117` | `lld` ThinLTO, `-march=x86-64-v3 -mtune=generic -Wl,-O2` |

### Added

#### Build and Toolchain
- 64-bit-only (`x86_64`) build pipeline using Clang 23, `llvm-mingw`, and `lld` ThinLTO for Wine Unix libraries, DXVK, VKD3D-Proton, DXVK-NVAPI, and the Rust wrapper.
- Default `x86-64-v3` ISA target (`AVX2`, `FMA`, `BMI1`, `BMI2`, `F16C`, `MOVBE`) for Wine and graphics DLLs, while keeping the `proton` launcher binary on baseline `x86-64` so `proton doctor` reports unsupported CPUs cleanly.
- Release stripping for Wine, DXVK, VKD3D-Proton, and NVAPI (`-g0 -DNDEBUG -DWINE_NO_TRACE_MSGS -DWINE_NO_DEBUG_MSGS`, `--strip`, `-Db_ndebug=true`) and removal of Wine static archives (`.a`) and test binaries.
- Host-media configuration (`--without-ffmpeg --without-unwind`) using host GStreamer and `libgcc_s.so.1`, compiled against Ubuntu 22.04 to keep the `glibc` symbol ceiling at `<= 2.35`.

#### Runtime Wrapper and Prefix Management
- Native Rust `proton` CLI supporting `waitforexitandrun`, `run`, `runinprefix`, `doctor`, `version`, `getcompatpath`, and `getnativepath`.
- Automatic 3-tier kernel synchronization fallback: `ntsync` (`/dev/ntsync`) -> `fsync` (`futex_waitv`) -> `esync` (`WINEESYNC=1`) -> plain `wineserver`, with opt-outs (`PROTON_NO_NTSYNC=1`, `PROTON_NO_FSYNC=1`, `PROTON_NO_ESYNC=1`) and automatic soft `RLIMIT_NOFILE` raise to `524288`.
- Automatic GPU detection for `dxvk-nvapi`: `nvapi64.dll` is enabled by default on NVIDIA GPUs and disabled on AMD/Intel GPUs, with explicit overrides via `PROTON_DISABLE_NVAPI=1` and `PROTON_ENABLE_NVAPI=1`.
- Diagnostic logging via `PROTON_LOG=1` and `PROTON_LOG_DIR`, capturing stdout and stderr into `dolphin-proton-<executable>.log` with default `WINEDEBUG`, `DXVK_LOG_LEVEL=info`, and `VKD3D_DEBUG=warn` values unless overridden.
- HDR toggle (`PROTON_ENABLE_HDR=1` setting `DXVK_HDR=1` and `ENABLE_HDR_WSI=1`), Wayland mode (`PROTON_ENABLE_WAYLAND=1`), `WINE_LARGE_ADDRESS_AWARE=1` default, and per-prefix shader cache directory pinning for DXVK, VKD3D-Proton, NVIDIA, and Mesa.
- `SIGINT` and `SIGTERM` forwarding to child `wine` processes followed by `wineserver -k` teardown to prevent orphaned Wine processes on shutdown.
- `flock`-serialized prefix initialization, zero-copy `FICLONE` reflink DLL sync on supported filesystems, foreign-runner symlink pruning with fast warm-launch sentinel checks, atomic version stamp writes, and automatic Steam Scout `LD_LIBRARY_PATH` sanitization while keeping `LD_PRELOAD` intact.

#### Game Rules and Diagnostics
- Built-in rule engine for Wuthering Waves, Honkai: Star Rail, Genshin Impact, and Zenless Zone Zero, plus user JSON rules under `$XDG_CONFIG_HOME/dolphin-proton/rules/*.json`.
- Minimal native `steam.exe` child-launcher shim activated conditionally per game rule, `WINE_DISABLE_VULKAN_OPWR=1` default for login WebView compatibility, and the `ws2_32` timeout fix patch for Genshin Impact.
- `proton doctor` host and bundle check covering sync tier, `glibc >= 2.35`, `x86-64-v3` CPU flags, GPU NVAPI status, runner binaries, rule engine validation, host shared libraries via `dlopen`, and GStreamer plugins.

#### Packaging and CI
- Multi-launcher packaging (`dolphin-native.json`, `compatibilitytool.vdf`, `toolmanifest.vdf`, SHA-256 checksum, and `latest.json` manifest) for Dolphin Launcher, Steam, Heroic Games Launcher, and Lutris.
- Release archive naming: `Dolphin-Proton-x86_64_v3-v0.1.0-20261130.tar.zst`.
- Parallel GitHub Actions release pipeline (`build-wine`, `build-windows-dlls`, `build-rust`, `package-and-release`) with automated `readelf` checks enforcing `glibc <= 2.35` and forbidding `libav*`/`libunwind*` `DT_NEEDED` entries.
- Push and pull-request CI workflow running shell syntax checks, `cargo test`, `cargo clippy --all-targets -- -D warnings`, and `tests/packaging_smoke.sh`.

### Requirements

- 64-bit Linux distribution with `glibc >= 2.35` (Ubuntu 22.04+, Debian 12+, Fedora 39+, Arch Linux, openSUSE Tumbleweed, SteamOS 3.6+)
- `x86-64-v3` CPU with `AVX2`, `FMA`, and `BMI2` (Intel Haswell 2013+ or AMD Excavator/Ryzen 2015+)
- Vulkan 1.3+ capable GPU and host Vulkan/GStreamer/GnuTLS/Fontconfig/FreeType libraries
