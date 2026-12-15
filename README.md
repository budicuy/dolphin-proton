# Dolphin Proton

Pure native `x86-64-v3` Proton runner built in Rust for Linux (`glibc >= 2.35`), running directly on the host without `steam-runtime` / `pressure-vessel` or `umu-launcher`.

## Overview

- **`x86-64-v3` & Clang-23 ThinLTO Build:** Built 64-bit only with Clang 23 + `llvm-mingw` + `lld` ThinLTO (`-march=x86-64-v3 -mtune=generic -Wl,-O2`, zero debug/test overhead), and Wine configured `--without-ffmpeg --without-unwind` so media uses host GStreamer (`libgstreamer-1.0.so.0`) and unwinding uses standard `libgcc_s.so.1`. The Rust `proton` wrapper itself stays baseline `x86-64` so `proton doctor` can cleanly report missing `AVX2` flags on older CPUs.
- **DirectX 12 & Graphics:** `d3d12.dll` / `d3d12core.dll` via VKD3D-Proton `v3.2`, DX11/DXGI via DXVK `v3.2.1`, and `dxvk-nvapi` `v0.9.3` **auto-enabled on NVIDIA GPUs** (disabled by default on AMD/Intel; override with `PROTON_DISABLE_NVAPI=1` or `PROTON_ENABLE_NVAPI=1`).
- **3-Tier Kernel Sync:** Automatic runtime detection in priority order: `ntsync` (`/dev/ntsync`) → `fsync` (`futex_waitv`) → `esync` (`WINEESYNC=1`), with plain `wineserver` sync as final fallback.
- **Native Game Rule Engine:** Built-in rules (Wuthering Waves, Honkai: Star Rail, Honkai Impact 3rd, Genshin Impact, Zenless Zone Zero, Arknights: Endfield) with conditional `steam.exe` shim and drop-in user JSON rules (`$XDG_CONFIG_HOME/dolphin-proton/rules/*.json`).
- **Diagnostics, HDR & Graceful Shutdown:** Supports `PROTON_LOG=1` (+ `PROTON_LOG_DIR`), `PROTON_ENABLE_HDR=1` (`DXVK_HDR=1` + `ENABLE_HDR_WSI=1`), `WINE_LARGE_ADDRESS_AWARE=1` by default, atomic prefix version stamps, and `SIGINT`/`SIGTERM` forwarding with `wineserver -k` cleanup so stopped games never leave zombie processes behind.
- **Steam Scout & Prefix Compatibility:** Automatically sanitizes injected `steam-runtime` / `ubuntu12_*` `LD_LIBRARY_PATH` entries (preserving `LD_PRELOAD` for overlays/MangoHud), supports `proton runinprefix` for redistributables and prefix helpers (`protontricks`, Winecfg/Winetricks), and guards prefix DLL sync with `flock` (using Btrfs `FICLONE` reflink when available).
- **Upstream Pins:** Single source of truth in [`versions.env`](versions.env) (`v0.1.0`, `Dolphin-Proton-x86_64_v3-v0.1.0-20261130.tar.zst`). See [`CHANGELOG.md`](CHANGELOG.md) for release history.

## System Requirements

| Component | Minimum | Recommended |
| :--- | :--- | :--- |
| **CPU** | 64-bit **`x86-64-v3`** processor with AVX2/FMA/BMI2 (Intel Haswell Gen 4 2013+ / AMD Excavator or Ryzen 2015+) | 4+ physical cores (for parallel shader compilation) |
| **OS & `glibc`** | 64-bit Linux with **`glibc >= 2.35`** (see supported distros below) | Modern rolling or LTS distro (`glibc >= 2.35`) |
| **Kernel & Sync** | Linux 5.x (`WINEESYNC`) | Linux `5.16+` (`WINEFSYNC` / `futex_waitv`) or **`6.14+` (`/dev/ntsync`)** |
| **GPU & Vulkan** | Vulkan 1.3+ (**DXVK `v3.2.1` & VKD3D-Proton `v3.2`**): NVIDIA GTX 16xx/RTX 20xx+ (driver 550+), AMD RX 5000+ (Mesa RADV 23+), Intel Arc / Gen 11+ (Mesa ANV 23+) | Vulkan 1.3+ with modern Mesa RADV/ANV or NVIDIA 550+ (620.70+ for Reflex) |
| **RAM** | 8 GB | 16 GB+ |
| **Storage** | 2 GB free for runner + game prefixes | SSD / NVMe (Btrfs enables zero-copy `FICLONE` prefix sync) |

### Supported Distributions (`glibc >= 2.35`)

- **Supported:** Ubuntu 22.04+, Linux Mint 21+, Debian 12 (Bookworm)+, Fedora 39+, Nobara, Bazzite, Arch Linux, CachyOS, EndeavourOS, openSUSE Tumbleweed, SteamOS 3.6+.
- **Not Supported (Level 1 Host Builds):** Older distributions with `glibc < 2.35` (such as Ubuntu 20.04 or Debian 11). `proton doctor` checks `host:glibc` and reports `[FAIL]` if `< 2.35`.

## Host Dependencies per Distro

No `steam-runtime` or `vulkaninfo` is required. Install the host Vulkan loader, GStreamer media plugins, GnuTLS, Fontconfig, and FreeType packages for your distribution (plus your GPU's Vulkan ICD driver):

- **Arch Linux / CachyOS / EndeavourOS:**
  ```bash
  sudo pacman -S --needed vulkan-icd-loader gnutls gstreamer gst-plugins-base gst-plugins-good gst-libav fontconfig freetype2
  # Plus GPU Vulkan driver: vulkan-radeon (AMD), vulkan-intel (Intel), or nvidia-utils (NVIDIA)
  ```

- **Fedora / Nobara / Bazzite:**
  ```bash
  sudo dnf install vulkan-loader gnutls gstreamer1 gstreamer1-plugins-base gstreamer1-plugins-good gstreamer1-plugin-libav fontconfig freetype
  # Plus mesa-vulkan-drivers (AMD/Intel) or NVIDIA driver
  ```

- **Ubuntu 24.04+ / Debian 13+ / Linux Mint 22+:**
  ```bash
  sudo apt install libvulkan1 libgnutls30 libgstreamer1.0-0 gstreamer1.0-plugins-base gstreamer1.0-plugins-good gstreamer1.0-libav libfontconfig1 libfreetype6
  # Plus mesa-vulkan-drivers (AMD/Intel) or NVIDIA driver
  ```

- **openSUSE Tumbleweed:**
  ```bash
  sudo zypper install libvulkan1 libgnutls30 gstreamer gstreamer-plugins-base gstreamer-plugins-good gstreamer-plugins-libav fontconfig libfreetype6
  # Plus Mesa-vulkan-drivers (AMD/Intel) or NVIDIA driver
  ```

## Multi-Launcher Installation

After building and packaging (`./scripts/build.sh && ./scripts/package-runner.sh`), install to your preferred launcher:

- **Dolphin Launcher (default):**
  ```bash
  ./scripts/install-local.sh
  # Installs to ~/.local/share/dolphin-launcher/runners/Dolphin-Proton/current
  ```

- **Steam:**
  ```bash
  ./scripts/install-local.sh --target steam
  # Or extract the release tarball into ~/.local/share/Steam/compatibilitytools.d/
  ```
  `package-runner.sh` generates `compatibilitytool.vdf` and `toolmanifest.vdf` (without `require_tool_appid`) so Steam can launch games directly with Dolphin Proton and run redistributables via `proton runinprefix`.

- **Heroic Games Launcher:**
  ```bash
  ./scripts/install-local.sh --target heroic
  # Or extract the release tarball into ~/.config/heroic/tools/proton/
  ```

- **Lutris:**
  Extract the packaged runner directory (`dist/dolphin-proton-0.1.0`) into `~/.local/share/lutris/runners/wine/`.

## Environment Variables & Custom JSON Rules

### Key Environment Overrides

| Variable | Effect |
| :--- | :--- |
| `PROTON_NO_NTSYNC=1` | Disable `/dev/ntsync` and fall back to `fsync` (or `esync`) |
| `PROTON_NO_FSYNC=1` | Disable `WINEFSYNC` (`futex_waitv`) and fall back to `esync` |
| `PROTON_NO_ESYNC=1` | Disable `WINEESYNC` (falls back to plain `wineserver` sync if `ntsync`/`fsync` are also disabled) |
| `PROTON_DISABLE_NVAPI=1` | Disable `dxvk-nvapi` (`nvapi64.dll`), which is auto-enabled by default on NVIDIA GPUs |
| `PROTON_ENABLE_NVAPI=1` | Force-enable `dxvk-nvapi` (`nvapi64.dll`) even when auto-detection sees a non-NVIDIA GPU |
| `PROTON_ENABLE_WAYLAND=1` | Enable native Wine Wayland driver (`DISPLAY` unset) |
| `PROTON_ENABLE_HDR=1` | Enable HDR output (`DXVK_HDR=1` and `ENABLE_HDR_WSI=1` unless overridden) |
| `PROTON_LOG=1` | Capture Wine/DXVK/VKD3D diagnostic output to `dolphin-proton-<game>.log` (`WINEDEBUG`, `DXVK_LOG_LEVEL=info`, `VKD3D_DEBUG=warn` unless overridden) |
| `PROTON_LOG_DIR` | Directory where `PROTON_LOG=1` writes log files (default: `$HOME`, fallback `/tmp`) |
| `WINE_LARGE_ADDRESS_AWARE=0` | Opt out of default `WINE_LARGE_ADDRESS_AWARE=1` (32-bit WoW64 >2 GiB address space) |
| `WINE_DISABLE_VULKAN_OPWR=1` | Opt in to disabling Vulkan OPWR if a game hits login/WebView input stalls (unset by default in the runner so WebViews render without black screens; enabled automatically by built-in rules for Genshin Impact and Zenless Zone Zero, and can be overridden with `WINE_DISABLE_VULKAN_OPWR=0`) |
| `DOLPHIN_PROTON_NO_RULES=1` | Disable built-in and custom game rules |
| `DOLPHIN_PROTON_RULES_DIR` | Override custom rules directory (default: `$XDG_CONFIG_HOME/dolphin-proton/rules`) |
| `DOLPHIN_PROTON_NO_STEAM_SHIM=1` / `DOLPHIN_PROTON_FORCE_STEAM_SHIM=1` | Force-disable or force-enable the conditional `steam.exe` shim |
| `DOLPHIN_PROTON_KEEP_STEAM_RUNTIME_LD=1` | Opt out of `steam-runtime` `LD_LIBRARY_PATH` sanitization |

### Custom Game Rules (`~/.config/dolphin-proton/rules/my-game.json`)

Drop a single rule object or a JSON array of rule objects into `~/.config/dolphin-proton/rules/*.json`:

```json
{
  "id": "my-game",
  "name": "My Custom Game",
  "match_criteria": {
    "exe_all": ["mygame-win64-shipping.exe"],
    "exe_any": ["mygame"],
    "steam_app_ids": ["1234560"]
  },
  "steam_game_id": "1234560",
  "env": {
    "DXVK_HUD": "fps"
  },
  "unset_env": ["SteamOS", "SteamDeck"],
  "dll_overrides": ["example_ext=n,b"],
  "use_steam_shim": false,
  "ensure_files": [
    {
      "if_exists_rel": "Engine/Binaries/Win64/Helper.exe",
      "create_rel": "Engine/Binaries/Win64/usebitmap.flag"
    }
  ],
  "prefix_symlinks": [
    {
      "user_dir_rel": "AppData/LocalLow",
      "name_prefix": "EXAMPLE_MMAP",
      "count": 64,
      "target_root": "dev_shm"
    }
  ]
}
```

## Build & Diagnostics

```bash
# Run unit & integration tests
cargo test

# Build all components locally (with ccache & stamp cache)
./scripts/build.sh

# Package runner tarball + dolphin-native.json + Steam/Heroic VDF metadata
./scripts/package-runner.sh

# Install locally (dolphin | steam | heroic)
./scripts/install-local.sh

# Run cross-distro host & runner diagnostics
~/.local/share/dolphin-launcher/runners/Dolphin-Proton/current/proton doctor
```

## License & Credits

Original Dolphin Proton source code (Rust wrapper, build scripts, and `helpers/steam_shim.c`) is licensed under the **MIT License** ([`LICENSE`](LICENSE)). Patch files under `patches/wine/` are licensed under **LGPL-2.1-or-later** to match Wine.

Bundled upstream components (Wine / `wine-cachyos`, VKD3D-Proton, DXVK, DXVK-NVAPI, ICU 68.2, `llvm-mingw` runtime, and Rust dependencies) remain under their respective open-source licenses. Full credits, verbatim license texts (`licenses/`), and LGPL-2.1 source code availability notices are documented in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and included in every release tarball. If you notice any missing attribution or license inaccuracy, please open an issue at https://github.com/budicuy/dolphin-proton/issues so it can be corrected promptly.
