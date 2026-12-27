use crate::config::PrefixLayout;
use crate::dll_overrides::merge_dll_overrides;
use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};

/// Returns whether the generic `steam.exe` shim should be prepended.
///
/// Defaults to `false`. Returns `false` if `has_steam_shim_file` is `false` or
/// `DOLPHIN_PROTON_NO_STEAM_SHIM=1` is set; returns `true` only when explicitly
/// opted in via `DOLPHIN_PROTON_FORCE_STEAM_SHIM=1`.
pub fn should_use_steam_shim(
    host_env: &BTreeMap<String, String>,
    has_steam_shim_file: bool,
) -> bool {
    if !has_steam_shim_file {
        return false;
    }
    if host_env
        .get("DOLPHIN_PROTON_NO_STEAM_SHIM")
        .is_some_and(|v| v == "1")
    {
        return false;
    }
    host_env
        .get("DOLPHIN_PROTON_FORCE_STEAM_SHIM")
        .is_some_and(|v| v == "1")
}

fn is_positive_numeric_app_id(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.bytes().all(|b| b.is_ascii_digit())
        && trimmed.bytes().any(|b| b != b'0')
}

/// Resolved runtime environment and Wine binary paths.
#[derive(Debug, Clone)]
pub struct RuntimeEnv {
    pub env: BTreeMap<String, String>,
    pub wine_bin: PathBuf,
    pub wineserver_bin: PathBuf,
    pub nvapi_enabled: bool,
}

/// Active Wine synchronization primitive tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncMode {
    Ntsync,
    Fsync,
    Esync,
    Plain,
}

impl SyncMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ntsync => "ntsync",
            Self::Fsync => "fsync",
            Self::Esync => "esync",
            Self::Plain => "plain",
        }
    }
}

/// Returns true if `/dev/ntsync` is present and openable on the host kernel.
pub fn is_ntsync_available() -> bool {
    File::open("/dev/ntsync").is_ok()
}

/// Returns true if the host kernel supports `futex_waitv` (`SYS_futex_waitv = 449` on x86_64).
pub fn is_fsync_available() -> bool {
    const SYS_FUTEX_WAITV: libc::c_long = 449;
    let ret = unsafe {
        libc::syscall(
            SYS_FUTEX_WAITV,
            std::ptr::null::<libc::c_void>(),
            0usize,
            0u32,
            std::ptr::null::<libc::c_void>(),
            0i32,
        )
    };
    if ret < 0 {
        std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS)
    } else {
        true
    }
}

/// Resolves the 3-tier synchronization fallback (`ntsync -> fsync -> esync -> plain`).
pub fn resolve_sync_mode(
    ntsync_available: bool,
    fsync_available: bool,
    no_ntsync: bool,
    no_fsync: bool,
    no_esync: bool,
) -> SyncMode {
    if ntsync_available && !no_ntsync {
        SyncMode::Ntsync
    } else if fsync_available && !no_fsync {
        SyncMode::Fsync
    } else if !no_esync {
        SyncMode::Esync
    } else {
        SyncMode::Plain
    }
}

fn is_steam_runtime_segment(seg: &str) -> bool {
    seg.contains("steam-runtime") || seg.contains("ubuntu12_32") || seg.contains("ubuntu12_64")
}

/// Strips Steam Scout Runtime segments from `LD_LIBRARY_PATH` unless opted out,
/// restoring `SYSTEM_LD_LIBRARY_PATH` when present (or removing `LD_LIBRARY_PATH` if empty).
pub fn sanitize_steam_runtime_ld_library_path(
    ld_library_path: Option<&str>,
    system_ld_library_path: Option<&str>,
    keep_steam_runtime: bool,
) -> Option<String> {
    let raw = ld_library_path?;
    if keep_steam_runtime || !raw.split(':').any(is_steam_runtime_segment) {
        return Some(raw.to_string());
    }

    if let Some(sys) = system_ld_library_path {
        if sys.trim().is_empty() {
            return None;
        }
        return Some(sys.to_string());
    }

    let kept: Vec<&str> = raw
        .split(':')
        .filter(|seg| !seg.is_empty() && !is_steam_runtime_segment(seg))
        .collect();
    if kept.is_empty() {
        None
    } else {
        Some(kept.join(":"))
    }
}

fn is_env_enabled(host_env: &BTreeMap<String, String>, key: &str) -> bool {
    host_env.get(key).map(String::as_str) == Some("1")
}

fn is_env_explicitly_disabled(host_env: &BTreeMap<String, String>, key: &str) -> bool {
    host_env.get(key).map(String::as_str) == Some("0")
}

fn is_proton_log_enabled(env: &BTreeMap<String, String>) -> bool {
    env.get("PROTON_LOG").is_some_and(|raw| {
        let trimmed = raw.trim();
        !trimmed.is_empty() && trimmed != "0" && !trimmed.eq_ignore_ascii_case("false")
    })
}

/// Detects whether an NVIDIA display controller (PCI vendor `0x10de`, class `0x03xxxx`)
/// or `/dev/nvidiactl` is present on the Linux host without spawning subprocesses.
pub fn is_nvidia_gpu_present() -> bool {
    if Path::new("/dev/nvidiactl").exists() {
        return true;
    }

    let Ok(entries) = std::fs::read_dir("/sys/bus/pci/devices") else {
        return false;
    };

    for entry in entries.flatten() {
        let dev_path = entry.path();
        let Ok(vendor) = std::fs::read_to_string(dev_path.join("vendor")) else {
            continue;
        };
        if !vendor.trim().eq_ignore_ascii_case("0x10de") {
            continue;
        }
        let Ok(class) = std::fs::read_to_string(dev_path.join("class")) else {
            continue;
        };
        if class.trim().to_ascii_lowercase().starts_with("0x03") {
            return true;
        }
    }

    false
}

/// Resolves whether `dxvk-nvapi` (`nvapi64.dll`) should be enabled.
///
/// Priority:
/// 1. Explicit opt-out (`PROTON_DISABLE_NVAPI=1`, `PROTON_ENABLE_NVAPI=0`, `DOLPHIN_PROTON_NVAPI=0`) -> `false`
/// 2. Explicit opt-in (`PROTON_ENABLE_NVAPI=1`, `DOLPHIN_PROTON_NVAPI=1`) -> `true`
/// 3. Auto-detect default: enabled when an NVIDIA GPU is present, disabled on AMD/Intel.
pub fn resolve_nvapi_enabled(
    host_env: &BTreeMap<String, String>,
    nvidia_gpu_present: bool,
) -> bool {
    if is_env_enabled(host_env, "PROTON_DISABLE_NVAPI")
        || is_env_explicitly_disabled(host_env, "PROTON_ENABLE_NVAPI")
        || is_env_explicitly_disabled(host_env, "DOLPHIN_PROTON_NVAPI")
    {
        return false;
    }

    if is_env_enabled(host_env, "PROTON_ENABLE_NVAPI")
        || is_env_enabled(host_env, "DOLPHIN_PROTON_NVAPI")
    {
        return true;
    }

    nvidia_gpu_present
}

/// Resolves the output file path when `PROTON_LOG=1` is enabled.
/// Uses `PROTON_LOG_DIR` -> `HOME` -> `/tmp`, named `dolphin-proton-<exe-stem>.log`.
pub fn resolve_proton_log_path(env: &BTreeMap<String, String>, exe: &str) -> Option<PathBuf> {
    if !is_proton_log_enabled(env) {
        return None;
    }

    let base_dir = env
        .get("PROTON_LOG_DIR")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env.get("HOME")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from("/tmp"));

    let file_name = exe.rsplit(['/', '\\']).next().unwrap_or(exe).trim();
    let raw_stem = Path::new(file_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("game");
    let sanitized: String = raw_stem
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let stem = sanitized.trim_matches('_');
    let final_stem = if stem.is_empty() { "game" } else { stem };

    Some(base_dir.join(format!("dolphin-proton-{final_stem}.log")))
}

/// Builds the Wine execution environment with explicit `ntsync` and `fsync` availability
/// (defaulting `nvidia_gpu_present` to `false` for deterministic non-GPU callers/tests).
pub fn build_runtime_env_with_sync(
    runner_root: &Path,
    layout: &PrefixLayout,
    host_env: &BTreeMap<String, String>,
    ntsync_available: bool,
    fsync_available: bool,
) -> RuntimeEnv {
    build_runtime_env_with_caps(
        runner_root,
        layout,
        host_env,
        ntsync_available,
        fsync_available,
        false,
    )
}

/// Builds the Wine execution environment with explicit `ntsync`, `fsync`, and NVIDIA GPU
/// availability, preserving host/launcher overrides while configuring 3-tier sync, Steam
/// `LD_LIBRARY_PATH` sanitization, Wayland, HDR, `PROTON_LOG`, `WINE_LARGE_ADDRESS_AWARE`,
/// `PATH`, `WINEDLLOVERRIDES`, and auto-NVIDIA NVAPI.
pub fn build_runtime_env_with_caps(
    runner_root: &Path,
    layout: &PrefixLayout,
    host_env: &BTreeMap<String, String>,
    ntsync_available: bool,
    fsync_available: bool,
    nvidia_gpu_present: bool,
) -> RuntimeEnv {
    let mut env = host_env.clone();

    let keep_steam_rt = is_env_enabled(&env, "DOLPHIN_PROTON_KEEP_STEAM_RUNTIME_LD");
    match sanitize_steam_runtime_ld_library_path(
        env.get("LD_LIBRARY_PATH").map(String::as_str),
        env.get("SYSTEM_LD_LIBRARY_PATH").map(String::as_str),
        keep_steam_rt,
    ) {
        Some(sanitized) => {
            env.insert("LD_LIBRARY_PATH".to_string(), sanitized);
        }
        None => {
            env.remove("LD_LIBRARY_PATH");
        }
    }

    if let Some(effective_id) = env.get("SteamGameId").map(|s| s.trim().to_string())
        && is_positive_numeric_app_id(&effective_id)
    {
        let should_sync_app_id = match env.get("SteamAppId").map(|s| s.trim()) {
            None | Some("") | Some("0") => true,
            Some(_) => false,
        };
        if should_sync_app_id {
            env.insert("SteamAppId".to_string(), effective_id);
        }
    }

    let runner_bin = runner_root.join("files/bin");
    let new_path = match env.get("PATH") {
        Some(existing) if !existing.is_empty() => format!("{}:{existing}", runner_bin.display()),
        _ => runner_bin.display().to_string(),
    };
    env.insert("PATH".to_string(), new_path);

    let wine_dll_path = runner_root.join("files/lib/wine");
    env.insert(
        "WINEDLLPATH".to_string(),
        wine_dll_path.display().to_string(),
    );

    env.insert(
        "WINEPREFIX".to_string(),
        layout.wineprefix.display().to_string(),
    );
    // Pure WoW64 runner (no 32-bit Unix libs): WINEARCH=wow64 tells wine-cachyos
    // loader to execute 32-bit Windows helpers via WoW64 thunks instead of
    // looking for a separate 32-bit i386-unix/wine binary.
    env.insert("WINEARCH".to_string(), "wow64".to_string());

    /// Host GStreamer GPU hardware video decoders emit non-system memory caps
    /// (`memory:CUDAMemory`, `memory:VAMemory`, `memory:VulkanImage`) that Wine's
    /// `winegstreamer` downstream elements (`videoflip`/`deinterlace`) reject with
    /// `not-negotiated (-4)` -> Media Foundation `0xc00d36bb`. Disabling their rank
    /// by default forces `decodebin` to fall back cleanly to FFmpeg (`gst-libav` /
    /// `avdec_*`) system-memory decoding across NVIDIA, AMD, and Intel hosts.
    const DEFAULT_GST_PLUGIN_FEATURE_RANK: &str = "\
nvh264dec:NONE,nvh265dec:NONE,nvh264sldec:NONE,nvh265sldec:NONE,nvav1dec:NONE,\
nvvp8dec:NONE,nvvp9dec:NONE,nvmpeg2videodec:NONE,nvmpeg4videodec:NONE,\
nvmpegvideodec:NONE,nvjpegdec:NONE,\
vulkanh264dec:NONE,vulkanh265dec:NONE,\
vah264dec:NONE,vah265dec:NONE,vavp8dec:NONE,vavp9dec:NONE,vaav1dec:NONE,\
vampeg2dec:NONE,vajpegdec:NONE,\
vaapidecodebin:NONE,vaapih264dec:NONE,vaapih265dec:NONE,vaapivp8dec:NONE,\
vaapivp9dec:NONE,vaapiav1dec:NONE,vaapimpeg2dec:NONE";

    // Allow 32-bit WoW64 processes to use >2 GiB virtual address space by default.
    env.entry("WINE_LARGE_ADDRESS_AWARE".to_string())
        .or_insert_with(|| "1".to_string());

    let should_set_gst_rank = match env.get("GST_PLUGIN_FEATURE_RANK") {
        None => true,
        Some(existing) => existing.trim().is_empty(),
    };
    if should_set_gst_rank {
        env.insert(
            "GST_PLUGIN_FEATURE_RANK".to_string(),
            DEFAULT_GST_PLUGIN_FEATURE_RANK.to_string(),
        );
    }

    let nvapi_enabled = resolve_nvapi_enabled(&env, nvidia_gpu_present);
    if nvapi_enabled {
        // DXVK hides NVIDIA GPUs as AMD 0x1002:0x73df by default unless DXVK_ENABLE_NVAPI=1
        // is set, which otherwise breaks dxvk-nvapi initialization (NVAPI_NVIDIA_DEVICE_NOT_FOUND).
        env.entry("DXVK_ENABLE_NVAPI".to_string())
            .or_insert_with(|| "1".to_string());
    }

    let merged_overrides = merge_dll_overrides(
        env.get("WINEDLLOVERRIDES").map(String::as_str),
        nvapi_enabled,
    );
    env.insert("WINEDLLOVERRIDES".to_string(), merged_overrides);

    let sync_mode = resolve_sync_mode(
        ntsync_available,
        fsync_available,
        is_env_enabled(&env, "PROTON_NO_NTSYNC"),
        is_env_enabled(&env, "PROTON_NO_FSYNC"),
        is_env_enabled(&env, "PROTON_NO_ESYNC"),
    );
    match sync_mode {
        SyncMode::Ntsync => {
            env.insert("PROTON_USE_NTSYNC".to_string(), "1".to_string());
            env.insert("WINEFSYNC".to_string(), "0".to_string());
            env.insert("WINEESYNC".to_string(), "0".to_string());
        }
        SyncMode::Fsync => {
            env.insert("PROTON_USE_NTSYNC".to_string(), "0".to_string());
            env.insert("WINEFSYNC".to_string(), "1".to_string());
            env.insert("WINEESYNC".to_string(), "0".to_string());
        }
        SyncMode::Esync => {
            env.insert("PROTON_USE_NTSYNC".to_string(), "0".to_string());
            env.insert("WINEFSYNC".to_string(), "0".to_string());
            env.insert("WINEESYNC".to_string(), "1".to_string());
        }
        SyncMode::Plain => {
            env.insert("PROTON_USE_NTSYNC".to_string(), "0".to_string());
            env.insert("WINEFSYNC".to_string(), "0".to_string());
            env.insert("WINEESYNC".to_string(), "0".to_string());
        }
    }

    // Pin GPU/DXVK/VKD3D shader caches under <compat_data>/shadercache (or
    // STEAM_COMPAT_SHADER_PATH) unless the user/rule already specified an override.
    let shader_root = env
        .get("STEAM_COMPAT_SHADER_PATH")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            layout
                .compat_data_dir
                .as_ref()
                .map(|dir| dir.join("shadercache"))
        });
    if let Some(root) = shader_root {
        env.entry("DXVK_SHADER_CACHE_PATH".to_string())
            .or_insert_with(|| root.join("dxvk").display().to_string());
        env.entry("DXVK_STATE_CACHE_PATH".to_string())
            .or_insert_with(|| root.join("dxvk").display().to_string());
        env.entry("VKD3D_SHADER_CACHE_PATH".to_string())
            .or_insert_with(|| root.join("vkd3d").display().to_string());
        env.entry("__GL_SHADER_DISK_CACHE".to_string())
            .or_insert_with(|| "1".to_string());
        env.entry("__GL_SHADER_DISK_CACHE_PATH".to_string())
            .or_insert_with(|| root.join("nvidia").display().to_string());
        env.entry("MESA_SHADER_CACHE_DISABLE".to_string())
            .or_insert_with(|| "false".to_string());
        env.entry("MESA_SHADER_CACHE_DIR".to_string())
            .or_insert_with(|| root.join("mesa").display().to_string());
    }

    if is_env_enabled(&env, "PROTON_ENABLE_WAYLAND")
        && env.get("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
    {
        env.insert("DISPLAY".to_string(), String::new());
    }

    if is_env_enabled(&env, "PROTON_ENABLE_HDR") {
        env.entry("DXVK_HDR".to_string())
            .or_insert_with(|| "1".to_string());
        env.entry("ENABLE_HDR_WSI".to_string())
            .or_insert_with(|| "1".to_string());
    }

    if is_proton_log_enabled(&env) {
        env.entry("WINEDEBUG".to_string()).or_insert_with(|| {
            "+timestamp,+pid,+tid,+seh,+unwind,+threadname,+debugstr,+loaddll,+mscoree".to_string()
        });
        env.entry("DXVK_LOG_LEVEL".to_string())
            .or_insert_with(|| "info".to_string());
        env.entry("VKD3D_DEBUG".to_string())
            .or_insert_with(|| "warn".to_string());
    }

    let upstream_wineserver = runner_bin.join("wineserver");
    let wineserver_bin = if is_env_enabled(&env, "DOLPHIN_PROTON_RUST_WINESERVER") {
        let candidate = env
            .get("DOLPHIN_PROTON_RUST_WINESERVER_BIN")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| runner_bin.join("dolphin-wineserver"));
        if candidate.is_file() {
            env.insert(
                "WINESERVER".to_string(),
                candidate.to_string_lossy().into_owned(),
            );
            env.insert(
                "DOLPHIN_WINESERVER_UPSTREAM".to_string(),
                upstream_wineserver.to_string_lossy().into_owned(),
            );
            candidate
        } else {
            upstream_wineserver
        }
    } else {
        upstream_wineserver
    };

    RuntimeEnv {
        env,
        wine_bin: runner_bin.join("wine"),
        wineserver_bin,
        nvapi_enabled,
    }
}

/// Returns the root path of the optional bundled minimal decode-only GStreamer fallback.
pub fn bundled_gstreamer_dir(runner_root: &Path) -> PathBuf {
    runner_root.join("files/lib/gstreamer")
}

/// Returns true when the runner bundle contains the minimal decode-only GStreamer fallback.
pub fn is_bundled_gstreamer_available(runner_root: &Path) -> bool {
    let gst_root = bundled_gstreamer_dir(runner_root);
    gst_root.join("lib/libgstreamer-1.0.so.0").is_file()
        && gst_root.join("lib/gstreamer-1.0").is_dir()
}

/// Fast-path directories scanned for host GStreamer 1.0 plugin `.so` files before
/// falling back to spawning `gst-inspect-1.0`.
const HOST_GST_PLUGIN_DIRS: &[&str] = &[
    "/usr/lib/gstreamer-1.0",
    "/usr/lib64/gstreamer-1.0",
    "/usr/lib/x86_64-linux-gnu/gstreamer-1.0",
];

fn host_gst_plugins_exist_on_disk(plugin_files: &[&str]) -> bool {
    HOST_GST_PLUGIN_DIRS.iter().any(|dir| {
        let base = Path::new(dir);
        base.is_dir() && plugin_files.iter().all(|file| base.join(file).is_file())
    })
}

/// Returns true when the host provides `libgstreamer-1.0.so.0` and the core decode
/// plugins (`uridecodebin`, `isomp4`, `libav`) required by `winegstreamer`.
///
/// Uses a zero-subprocess filesystem fast path across standard distro plugin directories
/// and only falls back to `gst-inspect-1.0` when plugins live in a non-standard path.
pub fn host_gstreamer_decode_ready() -> bool {
    if crate::doctor::find_host_lib("libgstreamer-1.0.so.0").is_none() {
        return false;
    }
    if host_gst_plugins_exist_on_disk(&[
        "libgstplayback.so",
        "libgstisomp4.so",
        "libgstlibav.so",
    ]) {
        return true;
    }
    ["uridecodebin", "isomp4", "libav"].iter().all(|plugin| {
        std::process::Command::new("gst-inspect-1.0")
            .arg(plugin)
            .output()
            .is_ok_and(|out| out.status.success())
    })
}

/// Decides whether to activate the bundled minimal GStreamer fallback.
///
/// Priority:
/// 1. No bundled GStreamer directory present -> `false`
/// 2. Explicit opt-out (`DOLPHIN_PROTON_NO_BUNDLED_GSTREAMER=1`) -> `false`
/// 3. Explicit opt-in (`DOLPHIN_PROTON_FORCE_BUNDLED_GSTREAMER=1`) -> `true`
/// 4. Auto fallback: activate only when host GStreamer/decode plugins are missing.
pub fn should_use_bundled_gstreamer(
    host_env: &BTreeMap<String, String>,
    host_gst_ready: bool,
    bundled_gst_available: bool,
) -> bool {
    if !bundled_gst_available {
        return false;
    }
    if is_env_enabled(host_env, "DOLPHIN_PROTON_NO_BUNDLED_GSTREAMER") {
        return false;
    }
    if is_env_enabled(host_env, "DOLPHIN_PROTON_FORCE_BUNDLED_GSTREAMER") {
        return true;
    }
    !host_gst_ready
}

/// Configures environment variables to use the bundled minimal decode-only GStreamer
/// when host GStreamer (or required decode plugins) is unavailable. Returns `true` if
/// the fallback was activated.
pub fn apply_gstreamer_fallback_env(
    env: &mut BTreeMap<String, String>,
    runner_root: &Path,
    layout: &PrefixLayout,
    host_gst_ready: bool,
) -> bool {
    let bundled_available = is_bundled_gstreamer_available(runner_root);
    if !should_use_bundled_gstreamer(env, host_gst_ready, bundled_available) {
        return false;
    }

    let gst_lib_dir = bundled_gstreamer_dir(runner_root).join("lib");
    let gst_plugin_dir = gst_lib_dir.join("gstreamer-1.0");

    // Only prepend bundled libgstreamer shared libs when the host lacks libgstreamer-1.0.so.0;
    // when the host already has GStreamer core (possibly newer, e.g. 1.28 vs 1.24), loading
    // the bundled plugins against the host core avoids symbol mismatches (e.g. gst_id_str_as_str).
    if crate::doctor::find_host_lib("libgstreamer-1.0.so.0").is_none() {
        let new_ld = match env.get("LD_LIBRARY_PATH") {
            Some(existing) if !existing.is_empty() => {
                format!("{}:{existing}", gst_lib_dir.display())
            }
            _ => gst_lib_dir.display().to_string(),
        };
        env.insert("LD_LIBRARY_PATH".to_string(), new_ld);
    }
    env.insert(
        "GST_PLUGIN_SYSTEM_PATH_1_0".to_string(),
        gst_plugin_dir.display().to_string(),
    );
    env.insert(
        "GST_PLUGIN_PATH_1_0".to_string(),
        gst_plugin_dir.display().to_string(),
    );
    env.entry("GST_REGISTRY_FORK".to_string())
        .or_insert_with(|| "no".to_string());

    if !env.contains_key("GST_REGISTRY_1_0") {
        let registry_path = layout
            .compat_data_dir
            .as_ref()
            .map(|dir| dir.join("gstreamer-registry.bin"))
            .or_else(|| {
                env.get("HOME")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .map(|home| {
                        PathBuf::from(home)
                            .join(".cache/dolphin-proton/gstreamer-registry.bin")
                    })
            });
        if let Some(path) = registry_path {
            env.insert("GST_REGISTRY_1_0".to_string(), path.display().to_string());
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_layout(compat_data_dir: Option<PathBuf>) -> PrefixLayout {
        PrefixLayout {
            wineprefix: PathBuf::from("/tmp/compat/pfx"),
            compat_data_dir,
            lock_file: PathBuf::from("/tmp/compat/prefix.lock"),
        }
    }

    #[test]
    fn shader_cache_defaults_support_dxvk3_and_do_not_force_nvidia_skip_cleanup() {
        let layout = test_layout(Some(PathBuf::from("/tmp/compat")));
        let host_env = BTreeMap::new();
        let rt = build_runtime_env_with_sync(
            Path::new("/tmp/runner"),
            &layout,
            &host_env,
            true,
            true,
        );

        assert_eq!(
            rt.env.get("DXVK_SHADER_CACHE_PATH").map(String::as_str),
            Some("/tmp/compat/shadercache/dxvk")
        );
        assert_eq!(
            rt.env.get("DXVK_STATE_CACHE_PATH").map(String::as_str),
            Some("/tmp/compat/shadercache/dxvk")
        );
        assert_eq!(
            rt.env.get("VKD3D_SHADER_CACHE_PATH").map(String::as_str),
            Some("/tmp/compat/shadercache/vkd3d")
        );
        assert_eq!(
            rt.env.get("__GL_SHADER_DISK_CACHE").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            rt.env
                .get("__GL_SHADER_DISK_CACHE_PATH")
                .map(String::as_str),
            Some("/tmp/compat/shadercache/nvidia")
        );
        assert_eq!(rt.env.get("__GL_SHADER_DISK_CACHE_SKIP_CLEANUP"), None);
        assert_eq!(
            rt.env.get("MESA_SHADER_CACHE_DISABLE").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            rt.env.get("MESA_SHADER_CACHE_DIR").map(String::as_str),
            Some("/tmp/compat/shadercache/mesa")
        );
    }

    #[test]
    fn shader_cache_respects_launcher_provided_overrides() {
        let layout = test_layout(Some(PathBuf::from("/tmp/compat")));
        let mut host_env = BTreeMap::new();
        host_env.insert(
            "STEAM_COMPAT_SHADER_PATH".to_string(),
            "/tmp/per-game/sample-game".to_string(),
        );
        host_env.insert(
            "DXVK_SHADER_CACHE_PATH".to_string(),
            "/custom/dxvk".to_string(),
        );
        host_env.insert(
            "__GL_SHADER_DISK_CACHE_SIZE".to_string(),
            "4294967296".to_string(),
        );
        host_env.insert("MESA_SHADER_CACHE_MAX_SIZE".to_string(), "4G".to_string());
        host_env.insert("MESA_SHADER_CACHE_DISABLE".to_string(), "true".to_string());

        let rt = build_runtime_env_with_sync(
            Path::new("/tmp/runner"),
            &layout,
            &host_env,
            true,
            true,
        );

        assert_eq!(
            rt.env.get("STEAM_COMPAT_SHADER_PATH").map(String::as_str),
            Some("/tmp/per-game/sample-game")
        );
        assert_eq!(
            rt.env.get("DXVK_SHADER_CACHE_PATH").map(String::as_str),
            Some("/custom/dxvk")
        );
        assert_eq!(
            rt.env.get("DXVK_STATE_CACHE_PATH").map(String::as_str),
            Some("/tmp/per-game/sample-game/dxvk")
        );
        assert_eq!(
            rt.env.get("VKD3D_SHADER_CACHE_PATH").map(String::as_str),
            Some("/tmp/per-game/sample-game/vkd3d")
        );
        assert_eq!(
            rt.env
                .get("__GL_SHADER_DISK_CACHE_PATH")
                .map(String::as_str),
            Some("/tmp/per-game/sample-game/nvidia")
        );
        assert_eq!(
            rt.env
                .get("__GL_SHADER_DISK_CACHE_SIZE")
                .map(String::as_str),
            Some("4294967296")
        );
        assert_eq!(
            rt.env.get("MESA_SHADER_CACHE_DIR").map(String::as_str),
            Some("/tmp/per-game/sample-game/mesa")
        );
        assert_eq!(
            rt.env.get("MESA_SHADER_CACHE_MAX_SIZE").map(String::as_str),
            Some("4G")
        );
        assert_eq!(
            rt.env.get("MESA_SHADER_CACHE_DISABLE").map(String::as_str),
            Some("true")
        );
    }

    #[test]
    fn nvapi_enabled_sets_dxvk_enable_nvapi_and_respects_user_override() {
        let layout = test_layout(Some(PathBuf::from("/tmp/compat")));

        // NVIDIA GPU present -> auto-enables NVAPI and sets DXVK_ENABLE_NVAPI=1
        let rt_nv = build_runtime_env_with_caps(
            Path::new("/tmp/runner"),
            &layout,
            &BTreeMap::new(),
            true,
            true,
            true,
        );
        assert!(rt_nv.nvapi_enabled);
        assert_eq!(
            rt_nv.env.get("DXVK_ENABLE_NVAPI").map(String::as_str),
            Some("1")
        );

        // Non-NVIDIA GPU -> NVAPI disabled, DXVK_ENABLE_NVAPI not set
        let rt_non_nv = build_runtime_env_with_caps(
            Path::new("/tmp/runner"),
            &layout,
            &BTreeMap::new(),
            true,
            true,
            false,
        );
        assert!(!rt_non_nv.nvapi_enabled);
        assert_eq!(rt_non_nv.env.get("DXVK_ENABLE_NVAPI"), None);

        // Explicit opt-out via PROTON_DISABLE_NVAPI=1 -> DXVK_ENABLE_NVAPI not set
        let mut opt_out = BTreeMap::new();
        opt_out.insert("PROTON_DISABLE_NVAPI".to_string(), "1".to_string());
        let rt_opt_out = build_runtime_env_with_caps(
            Path::new("/tmp/runner"),
            &layout,
            &opt_out,
            true,
            true,
            true,
        );
        assert!(!rt_opt_out.nvapi_enabled);
        assert_eq!(rt_opt_out.env.get("DXVK_ENABLE_NVAPI"), None);

        // User-provided DXVK_ENABLE_NVAPI=0 is preserved
        let mut user_override = BTreeMap::new();
        user_override.insert("DXVK_ENABLE_NVAPI".to_string(), "0".to_string());
        let rt_override = build_runtime_env_with_caps(
            Path::new("/tmp/runner"),
            &layout,
            &user_override,
            true,
            true,
            true,
        );
        assert!(rt_override.nvapi_enabled);
        assert_eq!(
            rt_override.env.get("DXVK_ENABLE_NVAPI").map(String::as_str),
            Some("0")
        );
    }

    #[test]
    fn default_gst_plugin_feature_rank_disables_gpu_decoders_and_respects_user_override() {
        let layout = test_layout(Some(PathBuf::from("/tmp/compat")));

        // Default env -> sets GST_PLUGIN_FEATURE_RANK to disable GPU video decoders
        // across NVIDIA (nvcodec), Vulkan, and AMD/Intel (va/vaapi) so winegstreamer
        // falls back to FFmpeg software decoding (gst-libav / avdec_*).
        let rt_default = build_runtime_env_with_caps(
            Path::new("/tmp/runner"),
            &layout,
            &BTreeMap::new(),
            true,
            true,
            true,
        );
        let rank = rt_default
            .env
            .get("GST_PLUGIN_FEATURE_RANK")
            .map(String::as_str)
            .expect("GST_PLUGIN_FEATURE_RANK must be set by default");
        for expected in [
            "nvh264dec:NONE",
            "nvh265dec:NONE",
            "nvh264sldec:NONE",
            "nvh265sldec:NONE",
            "vulkanh264dec:NONE",
            "vah264dec:NONE",
            "vaapidecodebin:NONE",
        ] {
            assert!(
                rank.split(',').any(|entry| entry == expected),
                "missing expected rank override {expected} in {rank}"
            );
        }

        // Empty/whitespace user env -> still populated with safe default
        let mut empty_env = BTreeMap::new();
        empty_env.insert("GST_PLUGIN_FEATURE_RANK".to_string(), "   ".to_string());
        let rt_empty = build_runtime_env_with_caps(
            Path::new("/tmp/runner"),
            &layout,
            &empty_env,
            true,
            true,
            false,
        );
        assert_eq!(
            rt_empty
                .env
                .get("GST_PLUGIN_FEATURE_RANK")
                .map(String::as_str),
            Some(rank)
        );

        // Explicit user override -> preserved verbatim
        let mut user_override = BTreeMap::new();
        user_override.insert(
            "GST_PLUGIN_FEATURE_RANK".to_string(),
            "nvh264dec:PRIMARY".to_string(),
        );
        let rt_override = build_runtime_env_with_caps(
            Path::new("/tmp/runner"),
            &layout,
            &user_override,
            true,
            true,
            true,
        );

        assert_eq!(
            rt_override
                .env
                .get("GST_PLUGIN_FEATURE_RANK")
                .map(String::as_str),
            Some("nvh264dec:PRIMARY")
        );
    }

    #[test]
    fn runtime_env_preserves_runner_invariants_and_host_path_and_dll_overrides() {
        let layout = test_layout(Some(PathBuf::from("/tmp/compat")));
        let mut host_env = BTreeMap::new();
        host_env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
        host_env.insert("WINEDLLOVERRIDES".to_string(), "custom=n".to_string());

        let rt = build_runtime_env_with_sync(
            Path::new("/tmp/runner"),
            &layout,
            &host_env,
            true,
            true,
        );

        let path = rt.env.get("PATH").map(String::as_str).unwrap_or("");
        assert!(
            path.starts_with("/tmp/runner/files/bin:"),
            "PATH must keep runner bin prefix, got: {path}"
        );
        assert!(
            path.contains("/usr/bin:/bin"),
            "PATH must preserve host PATH entries, got: {path}"
        );

        let dll_overrides = rt
            .env
            .get("WINEDLLOVERRIDES")
            .map(String::as_str)
            .unwrap_or("");
        assert!(
            dll_overrides.contains("custom=n"),
            "WINEDLLOVERRIDES must preserve host user override, got: {dll_overrides}"
        );

        assert_eq!(
            rt.env.get("WINEPREFIX").map(String::as_str),
            Some("/tmp/compat/pfx")
        );
        assert_eq!(rt.env.get("WINEARCH").map(String::as_str), Some("wow64"));
        assert_eq!(
            rt.env.get("WINEDLLPATH").map(String::as_str),
            Some("/tmp/runner/files/lib/wine")
        );
    }

    #[test]
    fn should_use_steam_shim_is_explicit_opt_in_only() {
        let empty = BTreeMap::new();
        assert!(!should_use_steam_shim(&empty, true));
        assert!(!should_use_steam_shim(&empty, false));

        let mut force = BTreeMap::new();
        force.insert("DOLPHIN_PROTON_FORCE_STEAM_SHIM".to_string(), "1".to_string());
        assert!(should_use_steam_shim(&force, true));
        assert!(!should_use_steam_shim(&force, false));

        force.insert("DOLPHIN_PROTON_NO_STEAM_SHIM".to_string(), "1".to_string());
        assert!(!should_use_steam_shim(&force, true));
    }

    #[test]
    fn steam_app_id_syncs_from_effective_numeric_steam_game_id_without_split_brain() {
        let layout = test_layout(Some(PathBuf::from("/tmp/compat")));

        // Kasus 1: host SteamGameId=" 3513350 " (spasi tepi), SteamAppId hilang -> SteamAppId="3513350"
        let mut host_case1 = BTreeMap::new();
        host_case1.insert("SteamGameId".to_string(), " 3513350 ".to_string());
        let rt1 = build_runtime_env_with_sync(
            Path::new("/tmp/runner"),
            &layout,
            &host_case1,
            true,
            true,
        );
        assert_eq!(
            rt1.env.get("SteamAppId").map(String::as_str),
            Some("3513350")
        );

        // Kasus 2: host SteamGameId="999999", SteamAppId="" -> SteamAppId="999999"
        let mut host_case2 = BTreeMap::new();
        host_case2.insert("SteamGameId".to_string(), "999999".to_string());
        host_case2.insert("SteamAppId".to_string(), "".to_string());
        let rt2 = build_runtime_env_with_sync(
            Path::new("/tmp/runner"),
            &layout,
            &host_case2,
            true,
            true,
        );
        assert_eq!(rt2.env.get("SteamAppId").map(String::as_str), Some("999999"));

        // Kasus 3: host SteamGameId="1245620", SteamAppId="777777" -> SteamAppId tetap "777777"
        let mut host_case3 = BTreeMap::new();
        host_case3.insert("SteamGameId".to_string(), "1245620".to_string());
        host_case3.insert("SteamAppId".to_string(), "777777".to_string());
        let rt3 = build_runtime_env_with_sync(
            Path::new("/tmp/runner"),
            &layout,
            &host_case3,
            true,
            true,
        );
        assert_eq!(rt3.env.get("SteamAppId").map(String::as_str), Some("777777"));

        // Kasus 4: host SteamGameId="umu-3513350" atau "0" -> SteamAppId tetap None
        for non_numeric in ["umu-3513350", "0"] {
            let mut host_case4 = BTreeMap::new();
            host_case4.insert("SteamGameId".to_string(), non_numeric.to_string());
            let rt4 = build_runtime_env_with_sync(
                Path::new("/tmp/runner"),
                &layout,
                &host_case4,
                true,
                true,
            );
            assert_eq!(
                rt4.env.get("SteamAppId"),
                None,
                "SteamAppId must remain None for SteamGameId={non_numeric:?}"
            );
        }

        // Kasus 5: host SteamGameId="1245620", SteamAppId="0" -> SteamAppId="1245620"
        let mut host_case5 = BTreeMap::new();
        host_case5.insert("SteamGameId".to_string(), "1245620".to_string());
        host_case5.insert("SteamAppId".to_string(), "0".to_string());
        let rt5 = build_runtime_env_with_sync(
            Path::new("/tmp/runner"),
            &layout,
            &host_case5,
            true,
            true,
        );
        assert_eq!(
            rt5.env.get("SteamAppId").map(String::as_str),
            Some("1245620")
        );
    }

    #[test]
    fn gstreamer_fallback_decision_matrix() {
        let empty = BTreeMap::new();
        assert!(!should_use_bundled_gstreamer(&empty, true, true));
        assert!(should_use_bundled_gstreamer(&empty, false, true));
        assert!(!should_use_bundled_gstreamer(&empty, false, false));

        let mut force = BTreeMap::new();
        force.insert(
            "DOLPHIN_PROTON_FORCE_BUNDLED_GSTREAMER".to_string(),
            "1".to_string(),
        );
        assert!(should_use_bundled_gstreamer(&force, true, true));
        assert!(!should_use_bundled_gstreamer(&force, true, false));

        let mut opt_out = BTreeMap::new();
        opt_out.insert(
            "DOLPHIN_PROTON_NO_BUNDLED_GSTREAMER".to_string(),
            "1".to_string(),
        );
        assert!(!should_use_bundled_gstreamer(&opt_out, false, true));
    }

    #[test]
    fn apply_gstreamer_fallback_sets_paths_only_when_needed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let runner_root = tmp.path();
        let gst_lib = runner_root.join("files/lib/gstreamer/lib");
        let gst_plugins = gst_lib.join("gstreamer-1.0");
        std::fs::create_dir_all(&gst_plugins).expect("create gst plugins dir");
        std::fs::write(gst_lib.join("libgstreamer-1.0.so.0"), b"stub").expect("write stub so");

        let layout = test_layout(Some(PathBuf::from("/tmp/compat")));

        let mut host_ok_env = BTreeMap::new();
        assert!(!apply_gstreamer_fallback_env(
            &mut host_ok_env,
            runner_root,
            &layout,
            true
        ));
        assert_eq!(host_ok_env.get("GST_PLUGIN_SYSTEM_PATH_1_0"), None);
        assert_eq!(host_ok_env.get("LD_LIBRARY_PATH"), None);

        let mut fallback_env = BTreeMap::new();
        fallback_env.insert("LD_LIBRARY_PATH".to_string(), "/usr/local/lib".to_string());
        assert!(apply_gstreamer_fallback_env(
            &mut fallback_env,
            runner_root,
            &layout,
            false
        ));
        let expected_ld = if crate::doctor::find_host_lib("libgstreamer-1.0.so.0").is_some() {
            "/usr/local/lib".to_string()
        } else {
            format!("{}:/usr/local/lib", gst_lib.display())
        };
        assert_eq!(
            fallback_env.get("LD_LIBRARY_PATH").map(String::as_str),
            Some(expected_ld.as_str())
        );
        assert_eq!(
            fallback_env
                .get("GST_PLUGIN_SYSTEM_PATH_1_0")
                .map(String::as_str),
            Some(gst_plugins.to_string_lossy().as_ref())
        );
        assert_eq!(
            fallback_env.get("GST_PLUGIN_PATH_1_0").map(String::as_str),
            Some(gst_plugins.to_string_lossy().as_ref())
        );
        assert_eq!(
            fallback_env.get("GST_REGISTRY_FORK").map(String::as_str),
            Some("no")
        );
        assert_eq!(
            fallback_env.get("GST_REGISTRY_1_0").map(String::as_str),
            Some("/tmp/compat/gstreamer-registry.bin")
        );
    }

    #[test]
    fn rust_wineserver_opt_in_wires_env_when_binary_exists() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let runner_root = tmp.path();
        let fake_rs = runner_root.join("dolphin-wineserver");
        std::fs::write(&fake_rs, b"stub").expect("write fake dolphin-wineserver");
        let layout = test_layout(Some(PathBuf::from("/tmp/compat")));

        // Default: unchanged C wineserver
        let empty = BTreeMap::new();
        let rt_default = build_runtime_env_with_sync(runner_root, &layout, &empty, true, true);
        assert_eq!(
            rt_default.wineserver_bin,
            runner_root.join("files/bin/wineserver")
        );
        assert_eq!(rt_default.env.get("WINESERVER"), None);

        // Opt-in with explicit binary path
        let mut opt_in = BTreeMap::new();
        opt_in.insert("DOLPHIN_PROTON_RUST_WINESERVER".to_string(), "1".to_string());
        opt_in.insert(
            "DOLPHIN_PROTON_RUST_WINESERVER_BIN".to_string(),
            fake_rs.to_string_lossy().into_owned(),
        );
        let rt_rs = build_runtime_env_with_sync(runner_root, &layout, &opt_in, true, true);
        assert_eq!(rt_rs.wineserver_bin, fake_rs);
        assert_eq!(
            rt_rs.env.get("WINESERVER").map(String::as_str),
            Some(fake_rs.to_string_lossy().as_ref())
        );
        assert_eq!(
            rt_rs
                .env
                .get("DOLPHIN_WINESERVER_UPSTREAM")
                .map(String::as_str),
            Some(
                runner_root
                    .join("files/bin/wineserver")
                    .to_string_lossy()
                    .as_ref()
            )
        );
    }
}
