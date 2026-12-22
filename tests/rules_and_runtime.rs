use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use dolphin_proton::config::resolve_prefix_layout;
use dolphin_proton::prefix::{prefix_needs_wineboot, sync_prefix_dlls};
use dolphin_proton::runtime::{
    build_runtime_env_with_caps, build_runtime_env_with_sync, resolve_nvapi_enabled,
    resolve_proton_log_path, should_use_steam_shim,
};

#[test]
fn should_use_steam_shim_defaults_false_and_respects_generic_env_flags() {
    let empty_env = BTreeMap::new();
    assert!(!should_use_steam_shim(&empty_env, true));
    assert!(!should_use_steam_shim(&empty_env, false));

    let mut force_shim = BTreeMap::new();
    force_shim.insert("DOLPHIN_PROTON_FORCE_STEAM_SHIM".to_string(), "1".to_string());
    assert!(should_use_steam_shim(&force_shim, true));
    assert!(!should_use_steam_shim(&force_shim, false));

    let mut both = force_shim.clone();
    both.insert("DOLPHIN_PROTON_NO_STEAM_SHIM".to_string(), "1".to_string());
    assert!(!should_use_steam_shim(&both, true));
}

#[test]
fn runtime_env_stays_neutral_and_supports_nvapi_opt_in() {
    let runner = std::path::Path::new("/opt/dolphin-proton");
    let layout = resolve_prefix_layout(Some(std::path::Path::new("/tmp/SHARED")), None).unwrap();

    let host_env = BTreeMap::new();
    let rt_default = build_runtime_env_with_sync(runner, &layout, &host_env, true, true);
    assert!(!rt_default.nvapi_enabled);
    assert!(
        !rt_default
            .env
            .get("WINEDLLOVERRIDES")
            .unwrap()
            .contains("nvapi64=n")
    );
    for key in [
        "DXVK_CONFIG",
        "VKD3D_WORKER_THREADS",
        "DXVK_STATE_CACHE",
        "MESA_SHADER_CACHE_MAX_SIZE",
        "__GL_SHADER_DISK_CACHE_SIZE",
        "DXVK_LOG_LEVEL",
        "VKD3D_DEBUG",
        "WINE_DISABLE_VULKAN_OPWR",
    ] {
        assert!(!rt_default.env.contains_key(key), "must not auto-inject {key}");
    }

    let mut nvapi_env = BTreeMap::new();
    nvapi_env.insert("PROTON_ENABLE_NVAPI".to_string(), "1".to_string());
    let rt_nvapi = build_runtime_env_with_sync(runner, &layout, &nvapi_env, true, true);
    assert!(rt_nvapi.nvapi_enabled);
    assert!(
        rt_nvapi
            .env
            .get("WINEDLLOVERRIDES")
            .unwrap()
            .contains("nvapi64=n")
    );

    let mut dolphin_nvapi_env = BTreeMap::new();
    dolphin_nvapi_env.insert("DOLPHIN_PROTON_NVAPI".to_string(), "1".to_string());
    let rt_dolphin_nvapi =
        build_runtime_env_with_sync(runner, &layout, &dolphin_nvapi_env, true, true);
    assert!(rt_dolphin_nvapi.nvapi_enabled);
    assert!(
        rt_dolphin_nvapi
            .env
            .get("WINEDLLOVERRIDES")
            .unwrap()
            .contains("nvapi64=n")
    );
    assert_eq!(
        rt_default
            .env
            .get("WINE_LARGE_ADDRESS_AWARE")
            .map(String::as_str),
        Some("1")
    );
}

#[test]
fn nvapi_auto_enables_on_nvidia_disables_on_amd_and_respects_overrides() {
    let runner = std::path::Path::new("/opt/dolphin-proton");
    let layout = resolve_prefix_layout(Some(std::path::Path::new("/tmp/SHARED")), None).unwrap();
    let empty = BTreeMap::new();

    assert!(resolve_nvapi_enabled(&empty, true));
    assert!(!resolve_nvapi_enabled(&empty, false));

    let rt_nvidia = build_runtime_env_with_caps(runner, &layout, &empty, true, true, true);
    assert!(rt_nvidia.nvapi_enabled);
    assert!(
        rt_nvidia
            .env
            .get("WINEDLLOVERRIDES")
            .unwrap()
            .contains("nvapi64=n")
    );

    let rt_amd = build_runtime_env_with_caps(runner, &layout, &empty, true, true, false);
    assert!(!rt_amd.nvapi_enabled);
    assert!(
        !rt_amd
            .env
            .get("WINEDLLOVERRIDES")
            .unwrap()
            .contains("nvapi64=n")
    );

    let mut disable_env = BTreeMap::new();
    disable_env.insert("PROTON_DISABLE_NVAPI".to_string(), "1".to_string());
    assert!(!resolve_nvapi_enabled(&disable_env, true));

    let mut zero_env = BTreeMap::new();
    zero_env.insert("PROTON_ENABLE_NVAPI".to_string(), "0".to_string());
    assert!(!resolve_nvapi_enabled(&zero_env, true));

    let mut force_env = BTreeMap::new();
    force_env.insert("PROTON_ENABLE_NVAPI".to_string(), "1".to_string());
    assert!(resolve_nvapi_enabled(&force_env, false));
}

#[test]
fn runtime_env_handles_hdr_proton_log_and_laa_with_user_overrides() {
    let runner = std::path::Path::new("/opt/dolphin-proton");
    let layout = resolve_prefix_layout(Some(std::path::Path::new("/tmp/SHARED")), None).unwrap();

    let mut env = BTreeMap::new();
    env.insert("PROTON_ENABLE_HDR".to_string(), "1".to_string());
    env.insert("PROTON_LOG".to_string(), "1".to_string());
    env.insert("PROTON_LOG_DIR".to_string(), "/tmp/mylogs".to_string());
    env.insert("WINE_LARGE_ADDRESS_AWARE".to_string(), "0".to_string());

    let rt = build_runtime_env_with_sync(runner, &layout, &env, true, true);
    assert_eq!(rt.env.get("DXVK_HDR").map(String::as_str), Some("1"));
    assert_eq!(rt.env.get("ENABLE_HDR_WSI").map(String::as_str), Some("1"));
    assert_eq!(
        rt.env.get("WINE_LARGE_ADDRESS_AWARE").map(String::as_str),
        Some("0")
    );
    assert_eq!(rt.env.get("DXVK_LOG_LEVEL").map(String::as_str), Some("info"));
    assert_eq!(rt.env.get("VKD3D_DEBUG").map(String::as_str), Some("warn"));
    assert!(rt.env.get("WINEDEBUG").unwrap().contains("+timestamp"));

    let log_path = resolve_proton_log_path(&rt.env, "/home/user/game/MyGame-Win64-Shipping.exe")
        .expect("PROTON_LOG=1 must resolve log path");
    assert_eq!(
        log_path,
        std::path::PathBuf::from("/tmp/mylogs/dolphin-proton-MyGame-Win64-Shipping.log")
    );

    env.insert("DXVK_HDR".to_string(), "0".to_string());
    env.insert("DXVK_LOG_LEVEL".to_string(), "error".to_string());
    env.insert("VKD3D_DEBUG".to_string(), "info".to_string());
    env.insert("WINEDEBUG".to_string(), "-all".to_string());
    let rt_override = build_runtime_env_with_sync(runner, &layout, &env, true, true);
    assert_eq!(rt_override.env.get("DXVK_HDR").map(String::as_str), Some("0"));
    assert_eq!(
        rt_override.env.get("DXVK_LOG_LEVEL").map(String::as_str),
        Some("error")
    );
    assert_eq!(
        rt_override.env.get("VKD3D_DEBUG").map(String::as_str),
        Some("info")
    );
    assert_eq!(
        rt_override.env.get("WINEDEBUG").map(String::as_str),
        Some("-all")
    );

    let mut off_env = BTreeMap::new();
    off_env.insert("PROTON_LOG".to_string(), "0".to_string());
    assert!(resolve_proton_log_path(&off_env, "/tmp/game.exe").is_none());
}

#[test]
fn runtime_env_syncs_numeric_steam_app_id_and_preserves_user_overrides() {
    let runner = std::path::Path::new("/opt/dolphin-proton");
    let layout = resolve_prefix_layout(Some(std::path::Path::new("/tmp/SHARED")), None).unwrap();

    let mut host_env = BTreeMap::new();
    host_env.insert("SteamGameId".to_string(), "999999".to_string());
    host_env.insert("SteamAppId".to_string(), "0".to_string());
    host_env.insert("DXVK_CONFIG".to_string(), "dxgi.maxFrameRate = 120".to_string());
    let rt = build_runtime_env_with_sync(runner, &layout, &host_env, true, true);
    assert_eq!(rt.env.get("SteamGameId").map(String::as_str), Some("999999"));
    assert_eq!(rt.env.get("SteamAppId").map(String::as_str), Some("999999"));
    assert_eq!(
        rt.env.get("DXVK_CONFIG").map(String::as_str),
        Some("dxgi.maxFrameRate = 120")
    );

    host_env.insert("SteamAppId".to_string(), "777777".to_string());
    let rt_explicit = build_runtime_env_with_sync(runner, &layout, &host_env, true, true);
    assert_eq!(
        rt_explicit.env.get("SteamAppId").map(String::as_str),
        Some("777777")
    );

    let mut non_numeric_env = BTreeMap::new();
    non_numeric_env.insert("SteamGameId".to_string(), "umu-3513350".to_string());
    let rt_non_numeric = build_runtime_env_with_sync(runner, &layout, &non_numeric_env, true, true);
    assert_eq!(rt_non_numeric.env.get("SteamAppId"), None);
}

#[test]
fn prefix_syncs_dlls_and_removes_stale_nvapi() {
    let tmp = tempfile::tempdir().unwrap();
    let runner = tmp.path().join("runner");
    let compat = tmp.path().join("SHARED");
    let pfx = compat.join("pfx");
    std::fs::create_dir_all(pfx.join("drive_c/windows/system32")).unwrap();
    std::fs::write(pfx.join("system.reg"), "KEEP_SYS").unwrap();
    std::fs::write(pfx.join("user.reg"), "KEEP_USER").unwrap();

    for (rel, content) in [
        ("files/lib/dxvk/x86_64-windows/d3d11.dll", b"STD_D3D11".as_slice()),
        ("files/lib/dxvk/x86_64-windows/dxgi.dll", b"STD_DXGI".as_slice()),
        (
            "files/lib/vkd3d-proton/x86_64-windows/d3d12.dll",
            b"VKD3D12".as_slice(),
        ),
        (
            "files/lib/vkd3d-proton/x86_64-windows/d3d12core.dll",
            b"VKD3DCORE".as_slice(),
        ),
        ("files/lib/nvapi/x86_64-windows/nvapi64.dll", b"NVAPI64".as_slice()),
    ] {
        let p = runner.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
    }

    let layout = resolve_prefix_layout(Some(&compat), None).unwrap();
    let r1 = sync_prefix_dlls(&runner, &layout, "v1", true).unwrap();
    assert!(r1.dlls_updated);
    assert_eq!(
        std::fs::read(pfx.join("drive_c/windows/system32/d3d11.dll")).unwrap(),
        b"STD_D3D11"
    );
    assert!(pfx.join("drive_c/windows/system32/nvapi64.dll").is_file());

    assert!(!prefix_needs_wineboot(&runner, &layout, "v1"));
    let r2 = sync_prefix_dlls(&runner, &layout, "v1", false).unwrap();
    assert!(!r2.dlls_updated);
    assert!(!r2.needs_wineboot);
    assert!(!pfx.join("drive_c/windows/system32/nvapi64.dll").exists());
    assert_eq!(
        std::fs::read_to_string(pfx.join("user.reg")).unwrap(),
        "KEEP_USER"
    );
}

#[test]
fn cli_steam_shim_is_generic_opt_in_and_maps_dos_drives() {
    let tmp = tempfile::tempdir().unwrap();
    let runner = tmp.path().join("runner");
    let compat = tmp.path().join("prefix");
    let log_file = tmp.path().join("calls.log");

    std::fs::create_dir_all(runner.join("files/bin")).unwrap();
    std::fs::write(
        runner.join("dolphin-native.json"),
        r#"{"schema_version":1,"runner_mode":"native","requires_steamrt":false,"name":"Dolphin Proton","version":"v1","arch":"x86_64"}"#,
    )
    .unwrap();
    for (rel, content) in [
        ("files/lib/dxvk/x86_64-windows/d3d11.dll", b"STD11".as_slice()),
        ("files/lib/dxvk/x86_64-windows/dxgi.dll", b"STDX".as_slice()),
        ("files/lib/vkd3d-proton/x86_64-windows/d3d12.dll", b"V12".as_slice()),
        ("files/lib/vkd3d-proton/x86_64-windows/d3d12core.dll", b"V12C".as_slice()),
        ("files/lib/wine/x86_64-windows/steam.exe", b"SHIM".as_slice()),
    ] {
        let p = runner.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
    }
    let wine_stub = runner.join("files/bin/wine");
    std::fs::write(
        &wine_stub,
        "#!/usr/bin/env bash\necho \"wine:$*\" >> \"$TEST_CALL_LOG\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&wine_stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    let ws_stub = runner.join("files/bin/wineserver");
    std::fs::write(
        &ws_stub,
        "#!/usr/bin/env bash\necho \"ws:$*\" >> \"$TEST_CALL_LOG\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&ws_stub, std::fs::Permissions::from_mode(0o755)).unwrap();

    let game_a_dir = tmp.path().join("game_a");
    let game_b_dir = tmp.path().join("game_b");
    std::fs::create_dir_all(&game_a_dir).unwrap();
    std::fs::create_dir_all(&game_b_dir).unwrap();
    let game_a_exe = game_a_dir.join("GameA.exe");
    let game_b_exe = game_b_dir.join("GameB.exe");
    std::fs::write(&game_a_exe, b"pe").unwrap();
    std::fs::write(&game_b_exe, b"pe").unwrap();

    let bin = env!("CARGO_BIN_EXE_dolphin-proton");

    // Default: NO steam.exe shim
    let st1 = Command::new(bin)
        .args(["run", game_a_exe.to_str().unwrap()])
        .env("DOLPHIN_PROTON_ROOT", &runner)
        .env("STEAM_COMPAT_DATA_PATH", &compat)
        .env("TEST_CALL_LOG", &log_file)
        .env_remove("DOLPHIN_PROTON_FORCE_STEAM_SHIM")
        .status()
        .unwrap();
    assert!(st1.success());

    // Opt-in via DOLPHIN_PROTON_FORCE_STEAM_SHIM=1: MUST prepend steam.exe shim and map H:
    let st2 = Command::new(bin)
        .args(["run", game_b_exe.to_str().unwrap()])
        .env("DOLPHIN_PROTON_ROOT", &runner)
        .env("STEAM_COMPAT_DATA_PATH", &compat)
        .env("TEST_CALL_LOG", &log_file)
        .env("DOLPHIN_PROTON_FORCE_STEAM_SHIM", "1")
        .status()
        .unwrap();
    assert!(st2.success());

    let log = std::fs::read_to_string(&log_file).unwrap();
    assert!(log.contains("wine:G:\\GameA.exe"), "log:\n{log}");
    assert!(
        !log.contains("steam.exe G:\\GameA.exe"),
        "default launch must not use steam shim:\n{log}"
    );
    assert!(
        log.contains("wine:C:\\windows\\system32\\steam.exe H:\\GameB.exe"),
        "opt-in launch must use steam shim:\n{log}"
    );
    assert_eq!(
        std::fs::canonicalize(compat.join("pfx/dosdevices/g:")).unwrap(),
        std::fs::canonicalize(&game_a_dir).unwrap()
    );
    assert_eq!(
        std::fs::canonicalize(compat.join("pfx/dosdevices/h:")).unwrap(),
        std::fs::canonicalize(&game_b_dir).unwrap()
    );

    // Doctor must NOT report rules:engine
    let doc = Command::new(bin)
        .arg("doctor")
        .env("DOLPHIN_PROTON_ROOT", &runner)
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&doc.stdout);
    assert!(
        !out.contains("rules:engine"),
        "doctor must not contain rules:engine:\n{out}"
    );
}

#[test]
fn runtime_env_pins_shader_caches_and_respects_user_overrides() {
    let runner = std::path::Path::new("/opt/dolphin-proton");
    let layout = resolve_prefix_layout(Some(std::path::Path::new("/tmp/SHARED")), None).unwrap();

    let rt_default = build_runtime_env_with_sync(runner, &layout, &BTreeMap::new(), true, true);
    assert_eq!(
        rt_default
            .env
            .get("DXVK_SHADER_CACHE_PATH")
            .map(String::as_str),
        Some("/tmp/SHARED/shadercache/dxvk")
    );
    assert_eq!(
        rt_default
            .env
            .get("DXVK_STATE_CACHE_PATH")
            .map(String::as_str),
        Some("/tmp/SHARED/shadercache/dxvk")
    );
    assert_eq!(
        rt_default
            .env
            .get("VKD3D_SHADER_CACHE_PATH")
            .map(String::as_str),
        Some("/tmp/SHARED/shadercache/vkd3d")
    );
    assert_eq!(
        rt_default
            .env
            .get("__GL_SHADER_DISK_CACHE")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(rt_default.env.get("__GL_SHADER_DISK_CACHE_SKIP_CLEANUP"), None);
    assert_eq!(
        rt_default
            .env
            .get("__GL_SHADER_DISK_CACHE_PATH")
            .map(String::as_str),
        Some("/tmp/SHARED/shadercache/nvidia")
    );
    assert_eq!(
        rt_default
            .env
            .get("MESA_SHADER_CACHE_DISABLE")
            .map(String::as_str),
        Some("false")
    );
    assert_eq!(
        rt_default
            .env
            .get("MESA_SHADER_CACHE_DIR")
            .map(String::as_str),
        Some("/tmp/SHARED/shadercache/mesa")
    );

    let mut steam_shader_env = BTreeMap::new();
    steam_shader_env.insert(
        "STEAM_COMPAT_SHADER_PATH".to_string(),
        "/nvme/custom-shader".to_string(),
    );
    let rt_steam = build_runtime_env_with_sync(runner, &layout, &steam_shader_env, true, true);
    assert_eq!(
        rt_steam.env.get("DXVK_STATE_CACHE_PATH").map(String::as_str),
        Some("/nvme/custom-shader/dxvk")
    );
    assert_eq!(
        rt_steam
            .env
            .get("VKD3D_SHADER_CACHE_PATH")
            .map(String::as_str),
        Some("/nvme/custom-shader/vkd3d")
    );
    assert_eq!(
        rt_steam
            .env
            .get("__GL_SHADER_DISK_CACHE_PATH")
            .map(String::as_str),
        Some("/nvme/custom-shader/nvidia")
    );
    assert_eq!(
        rt_steam.env.get("MESA_SHADER_CACHE_DIR").map(String::as_str),
        Some("/nvme/custom-shader/mesa")
    );

    let mut user_override_env = BTreeMap::new();
    user_override_env.insert("DXVK_STATE_CACHE_PATH".to_string(), "/user/dxvk".to_string());
    user_override_env.insert("__GL_SHADER_DISK_CACHE".to_string(), "0".to_string());
    user_override_env.insert("MESA_SHADER_CACHE_DIR".to_string(), "/user/mesa".to_string());
    let rt_override = build_runtime_env_with_sync(runner, &layout, &user_override_env, true, true);
    assert_eq!(
        rt_override
            .env
            .get("DXVK_STATE_CACHE_PATH")
            .map(String::as_str),
        Some("/user/dxvk")
    );
    assert_eq!(
        rt_override
            .env
            .get("__GL_SHADER_DISK_CACHE")
            .map(String::as_str),
        Some("0")
    );
    assert_eq!(
        rt_override
            .env
            .get("MESA_SHADER_CACHE_DIR")
            .map(String::as_str),
        Some("/user/mesa")
    );
    assert_eq!(
        rt_override
            .env
            .get("VKD3D_SHADER_CACHE_PATH")
            .map(String::as_str),
        Some("/tmp/SHARED/shadercache/vkd3d")
    );
}
