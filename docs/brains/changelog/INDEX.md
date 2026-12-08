# Indeks Changelog Proyek

> Acuan cepat riwayat versi (terbaru di atas). Saat `systematic-debugging` Fase 1, pindai kolom **Area / File Utama** dan **Ringkasan** terlebih dahulu untuk menemukan versi yang menyentuh fitur bermasalah sebelum membuka file detailnya.

| Versi | Tanggal | Topik | Ringkasan | Area / File Utama | File |
|---|---|---|---|---|---|
| `v0.2.0` | 08-12-26 | `game-rules-and-runtime-updates` | Tambah unset_env & prefix_symlinks /dev/shm, update 5 built-in game rules (termasuk Endfield & pertahankan STUB_WINTRUST HSR), sinkronisasi SteamAppId, env_clear subproses, dan rilis v0.2.0 | src/rules.rs, src/runtime.rs, src/main.rs, Cargo.toml, versions.env, CHANGELOG.md, README.md, tests/ | [changelog-v0.2.0-game-rules-and-runtime-updates-08-12-26.md](./changelog-v0.2.0-game-rules-and-runtime-updates-08-12-26.md) |
| `v0.1.6` | 07-12-26 | `vkd3d-proton-v3-2` | Update VKD3D-Proton ke v3.2 (descriptor heap default & rewrite dxil-spirv) dan bump rilis v0.1.6 | versions.env, Cargo.toml, CHANGELOG.md, README.md, THIRD_PARTY_NOTICES.md | [changelog-v0.1.6-vkd3d-proton-v3-2-07-12-26.md](./changelog-v0.1.6-vkd3d-proton-v3-2-07-12-26.md) |
| `v0.1.5` | 06-12-26 | `gst-disable-gpu-decoders-default` | Nonaktifkan default decoder video GPU GStreamer host (nvcodec/vulkan/va/vaapi) agar winegstreamer memakai FFmpeg gst-libav + tambah cek gst:isomp4 di doctor | src/runtime.rs, src/doctor.rs | [changelog-v0.1.5-gst-disable-gpu-decoders-default-06-12-26.md](./changelog-v0.1.5-gst-disable-gpu-decoders-default-06-12-26.md) |
| `v0.1.4` | 06-12-26 | `dxvk-enable-nvapi-auto` | Otomatis setel DXVK_ENABLE_NVAPI=1 saat NVAPI aktif agar DXGI tidak menyamarkan GPU NVIDIA ke AMD | src/runtime.rs | [changelog-v0.1.4-dxvk-enable-nvapi-auto-06-12-26.md](./changelog-v0.1.4-dxvk-enable-nvapi-auto-06-12-26.md) |
| `v0.1.3` | 05-12-26 | `prefix-fonts-before-wineboot` | Sinkronisasi font prefix sebelum wineboot -u untuk cegah stack overflow WebView | src/main.rs, Cargo.toml, CHANGELOG.md | [changelog-v0.1.3-prefix-fonts-before-wineboot-05-12-26.md](./changelog-v0.1.3-prefix-fonts-before-wineboot-05-12-26.md) |
