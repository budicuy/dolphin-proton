# Third-Party Notices and Credits

Dolphin Proton bundles open-source components built from upstream repositories pinned in `versions.env`. Original Dolphin Proton code (Rust wrapper, build scripts, and `helpers/steam_shim.c`) is licensed under the MIT License (see `LICENSE`). Each bundled component remains under its own upstream license listed below.

Full verbatim license texts are included in the `licenses/` directory of both the repository and every release tarball.

## Bundled Upstream Components

| Component | Version / Ref | License | Upstream Repository | License File |
| :--- | :--- | :--- | :--- | :--- |
| Wine (`wine-cachyos`) | `deb9b85fce70` | LGPL-2.1-or-later | https://github.com/CachyOS/wine-cachyos | `licenses/LGPL-2.1.txt`, `licenses/WINE-LICENSE.txt` |
| Wine patches (`patches/wine/`) | Repository tree | LGPL-2.1-or-later | https://github.com/budicuy/dolphin-proton | `licenses/LGPL-2.1.txt` |
| VKD3D-Proton | `v3.2` | LGPL-2.1-or-later | https://github.com/HansKristian-Work/vkd3d-proton | `licenses/LGPL-2.1.txt`, `licenses/VKD3D-PROTON-COPYING.txt` |
| dxil-spirv (VKD3D-Proton subproject) | Bundled in `v3.2` | MIT | https://github.com/HansKristian-Work/dxil-spirv | `licenses/DXIL-SPIRV-MIT.txt` |
| DXVK | `v3.2.1` | Zlib | https://github.com/doitsujin/dxvk | `licenses/DXVK-ZLIB.txt` |
| dxbc-spirv (DXVK subproject) | Bundled in `v3.2.1` | MIT | https://github.com/doitsujin/dxbc-spirv | `licenses/DXBC-SPIRV-MIT.txt` |
| libdisplay-info (DXVK subproject) | Bundled in `v3.2.1` | MIT | https://gitlab.freedesktop.org/emersion/libdisplay-info | `licenses/LIBDISPLAY-INFO-MIT.txt` |
| DXVK-NVAPI | `v0.9.3` | MIT | https://github.com/jp7677/dxvk-nvapi | `licenses/DXVK-NVAPI-MIT.txt` |
| NVIDIA NVAPI Headers | Bundled in `v0.9.3` | MIT | https://github.com/NVIDIA/nvapi | `licenses/NVIDIA-NVAPI-MIT.txt` |
| Microsoft DirectX-Headers | Bundled in `v0.9.3` | MIT | https://github.com/microsoft/DirectX-Headers | `licenses/DIRECTX-HEADERS-MIT.txt` |
| Khronos Vulkan-Headers | Bundled in `v0.9.3` | Apache-2.0 OR MIT | https://github.com/KhronosGroup/Vulkan-Headers | `licenses/VULKAN-HEADERS-LICENSE.txt` |
| vkroots | Bundled in `v0.9.3` | Apache-2.0 OR MIT | https://github.com/Joshua-Ashton/vkroots | `licenses/VKROOTS-LICENSE.txt` |
| ICU (`icu4c` Win64 DLLs) | `release-68-2` | Unicode-DFS-2016 (ICU License) | https://github.com/unicode-org/icu | `licenses/ICU-68.2-LICENSE.txt` |
| `llvm-mingw` / LLVM / mingw-w64 runtime | `20261215` | Apache-2.0 WITH LLVM-exception, ZPL-2.1 / MIT | https://github.com/mstorsjo/llvm-mingw | `licenses/LLVM-APACHE-2.0-EXCEPTION.txt` |
| GStreamer (optional minimal decode-only fallback) | `1.28.10` | LGPL-2.1-or-later | https://gitlab.freedesktop.org/gstreamer/gstreamer | `licenses/LGPL-2.1.txt` |
| FFmpeg (static minimal decode-only in `libgstlibav.so`, LGPL build) | `n8.1.4` | LGPL-2.1-or-later | https://github.com/FFmpeg/FFmpeg | `licenses/LGPL-2.1.txt` |

## Rust Runtime Dependencies (Compiled into `proton`)

The following crates from `Cargo.lock` are compiled into the `proton` executable. Dual-licensed `MIT OR Apache-2.0` and `Unlicense OR MIT` crates are used under their MIT terms.

| Crate | Version | License | Upstream Repository |
| :--- | :--- | :--- | :--- |
| `itoa` | `1.0.19` | MIT OR Apache-2.0 | https://github.com/dtolnay/itoa |
| `libc` | `0.2.192` | MIT OR Apache-2.0 | https://github.com/rust-lang/libc |
| `memchr` | `2.8.4` | Unlicense OR MIT | https://github.com/BurntSushi/memchr |
| `proc-macro2` | `1.0.107` | MIT OR Apache-2.0 | https://github.com/dtolnay/proc-macro2 |
| `quote` | `1.0.47` | MIT OR Apache-2.0 | https://github.com/dtolnay/quote |
| `serde` | `1.0.230` | MIT OR Apache-2.0 | https://github.com/serde-rs/serde |
| `serde_core` | `1.0.230` | MIT OR Apache-2.0 | https://github.com/serde-rs/serde |
| `serde_derive` | `1.0.230` | MIT OR Apache-2.0 | https://github.com/serde-rs/serde |
| `serde_json` | `1.0.157` | MIT OR Apache-2.0 | https://github.com/serde-rs/json |
| `syn` | `3.0.10` | MIT OR Apache-2.0 | https://github.com/dtolnay/syn |
| `unicode-ident` | `1.0.27` | (MIT OR Apache-2.0) AND Unicode-3.0 | https://github.com/dtolnay/unicode-ident |
| `zmij` | `1.0.23` | MIT | https://github.com/dtolnay/zmij |

Development-only crates (`tempfile`, `rustix`, `linux-raw-sys`, `getrandom`, `fastrand`, `bitflags`, `cfg-if`, `errno`, `once_cell`, `r-efi`, `windows-link`, `windows-sys`) are used only during `cargo test` and are not included in release binaries.

## Dynamically Linked Host Libraries (Not Bundled)

Dolphin Proton links dynamically at runtime against system libraries installed on the user's Linux distribution (`glibc`, `libgcc_s`, `libvulkan`, `GStreamer`, `GnuTLS`, `Fontconfig`, `FreeType`, `PulseAudio`, `ALSA`, `udev`, `libusb`, `Wayland`, `X11`, `libxkbcommon`, `libdrm`). None of these host shared libraries are redistributed inside the release tarball.

## LGPL-2.1 Source Code Availability

Wine (`wine-cachyos`), VKD3D-Proton, and the optional bundled minimal GStreamer + FFmpeg fallback (`libgstlibav.so`, built without `--enable-gpl`) are licensed under the GNU Lesser General Public License v2.1 or later (LGPL-2.1-or-later).

Complete corresponding source code for every release, including exact upstream commit pins (`versions.env`), Wine modification patches (`patches/wine/`), and build scripts (`scripts/`), is publicly available at:

- Repository: https://github.com/budicuy/dolphin-proton
- Wine upstream: https://github.com/CachyOS/wine-cachyos
- VKD3D-Proton upstream: https://github.com/HansKristian-Work/vkd3d-proton
- GStreamer upstream: https://gitlab.freedesktop.org/gstreamer/gstreamer
- FFmpeg upstream: https://github.com/FFmpeg/FFmpeg

Anyone who receives a binary distribution of Dolphin Proton may rebuild or replace the LGPL-2.1 Wine, VKD3D-Proton, GStreamer, and FFmpeg libraries from source using the build scripts included in the repository.

## Credits

Dolphin Proton is made possible by the Wine Project, Valve Corporation (Proton and VKD3D-Proton), the CachyOS team (`wine-cachyos`), Philip Rebohle and the DXVK contributors, Jens Peters / Krzysztof Bogacki and the `dxvk-nvapi` contributors, the GStreamer Project, the FFmpeg Project, the Unicode Consortium (ICU), Martin Storsjö (`llvm-mingw`), and the Rust ecosystem contributors.

### Attribution and License Corrections

Every bundled component in this project is intended to comply with its upstream license. If you are a copyright holder or maintainer and notice any missing attribution, inaccurate license text, or source-availability issue, please open an issue at https://github.com/budicuy/dolphin-proton/issues so it can be corrected promptly.
