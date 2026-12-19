use std::collections::BTreeMap;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

use dolphin_proton::dll_overrides::merge_dll_overrides_with_extras;
use dolphin_proton::rules::{
    EnsureFileRule, MAX_PREFIX_SYMLINK_EXPANSION, PrefixSymlinkRule, SymlinkTargetRoot,
    apply_ensure_files, apply_prefix_symlinks_with_root, builtin_rules, evaluate_rules, load_rules,
    should_use_steam_shim,
};

#[test]
fn builtin_rules_match_wuwa_and_hoyoverse_with_conditional_steam_shim() {
    let rules = builtin_rules();
    let empty_env = BTreeMap::new();
    let runner = std::path::Path::new("/opt/dolphin-proton");
    let layout = resolve_prefix_layout(Some(std::path::Path::new("/tmp/SHARED")), None).unwrap();

    let wuwa = evaluate_rules(
        &rules,
        "/games/wuwa/Client/Binaries/Win64/Client-Win64-Shipping.exe",
        &empty_env,
    );
    assert_eq!(wuwa.matched_rule_ids, vec!["wuthering-waves"]);
    assert_eq!(wuwa.steam_game_id.as_deref(), Some("3513350"));
    assert_eq!(wuwa.unset_env, vec!["SteamOS", "SteamDeck"]);
    assert!(wuwa.dll_overrides.contains(&"KRSDKExternal.exe=d".to_string()));
    assert_eq!(wuwa.use_steam_shim, Some(false));
    assert!(!should_use_steam_shim(&wuwa, &empty_env, true));
    assert_eq!(wuwa.ensure_files.len(), 2);

    let hsr = evaluate_rules(&rules, "/games/HSR/StarRail.exe", &empty_env);
    assert_eq!(hsr.matched_rule_ids, vec!["honkai-star-rail"]);
    assert_eq!(hsr.env.get("STUB_WINTRUST").map(String::as_str), Some("1"));
    assert!(hsr.dll_overrides.contains(&"jsproxy=n,b".to_string()));
    assert_eq!(hsr.use_steam_shim, Some(true));
    assert!(should_use_steam_shim(&hsr, &empty_env, true));

    // User override STUB_WINTRUST=0 still beats the HSR rule
    let rt_hsr = build_runtime_env_with_sync(runner, &layout, &empty_env, true, true, &hsr);
    assert_eq!(rt_hsr.env.get("STUB_WINTRUST").map(String::as_str), Some("1"));
    let mut hsr_user_env = BTreeMap::new();
    hsr_user_env.insert("STUB_WINTRUST".to_string(), "0".to_string());
    let rt_hsr_override =
        build_runtime_env_with_sync(runner, &layout, &hsr_user_env, true, true, &hsr);
    assert_eq!(
        rt_hsr_override.env.get("STUB_WINTRUST").map(String::as_str),
        Some("0")
    );

    // Explicit user WINEDLLOVERRIDES still beats the HSR rule
    let merged_overrides =
        merge_dll_overrides_with_extras(Some("jsproxy=d"), &hsr.dll_overrides, true);
    assert!(merged_overrides.contains("jsproxy=d"));
    assert!(!merged_overrides.contains("jsproxy=n,b"));

    // ZZZ enables WINE_DISABLE_VULKAN_OPWR=1 with user override 0
    let zzz = evaluate_rules(&rules, "/games/ZZZ/ZenlessZoneZero.exe", &empty_env);
    assert_eq!(zzz.matched_rule_ids, vec!["zenless-zone-zero"]);
    assert_eq!(
        zzz.env.get("WINE_DISABLE_VULKAN_OPWR").map(String::as_str),
        Some("1")
    );
    assert_eq!(zzz.use_steam_shim, Some(true));
    assert!(should_use_steam_shim(&zzz, &empty_env, true));
    let rt_zzz = build_runtime_env_with_sync(runner, &layout, &empty_env, true, true, &zzz);
    assert_eq!(
        rt_zzz
            .env
            .get("WINE_DISABLE_VULKAN_OPWR")
            .map(String::as_str),
        Some("1")
    );
    let mut zzz_user_env = BTreeMap::new();
    zzz_user_env.insert("WINE_DISABLE_VULKAN_OPWR".to_string(), "0".to_string());
    let rt_zzz_override =
        build_runtime_env_with_sync(runner, &layout, &zzz_user_env, true, true, &zzz);
    assert_eq!(
        rt_zzz_override
            .env
            .get("WINE_DISABLE_VULKAN_OPWR")
            .map(String::as_str),
        Some("0")
    );

    // HI3 enables steam.exe shim for HoYoProtect anti-cheat on Linux
    let hi3 = evaluate_rules(&rules, "/games/HI3/BH3.exe", &empty_env);
    assert_eq!(hi3.matched_rule_ids, vec!["honkai-impact-3rd"]);
    assert_eq!(hi3.use_steam_shim, Some(true));
    assert!(should_use_steam_shim(&hi3, &empty_env, true));

    // Endfield matches Endfield.exe and dolphin-endfield-bridge.exe without steam shim
    for exe in [
        "/games/Endfield/Endfield.exe",
        "/games/Endfield/dolphin-endfield-bridge.exe",
    ] {
        let endfield = evaluate_rules(&rules, exe, &empty_env);
        assert_eq!(endfield.matched_rule_ids, vec!["arknights-endfield"]);
        assert_eq!(endfield.use_steam_shim, Some(false));
        assert!(!should_use_steam_shim(&endfield, &empty_env, true));
        assert_eq!(endfield.prefix_symlinks.len(), 1);
        assert_eq!(
            endfield.prefix_symlinks[0],
            PrefixSymlinkRule {
                user_dir_rel: PathBuf::from("AppData/LocalLow"),
                name_prefix: "HG_IL2CPP_MMAP".to_string(),
                count: Some(64),
                target_root: SymlinkTargetRoot::DevShm,
            }
        );
    }

    let mut no_shim = BTreeMap::new();
    no_shim.insert("DOLPHIN_PROTON_NO_STEAM_SHIM".to_string(), "1".to_string());
    assert!(!should_use_steam_shim(&hsr, &no_shim, true));

    let mut force_shim = BTreeMap::new();
    force_shim.insert("DOLPHIN_PROTON_FORCE_STEAM_SHIM".to_string(), "1".to_string());
    assert!(should_use_steam_shim(&wuwa, &force_shim, true));

    // Unknown game does NOT trigger steam shim by default
    let other = evaluate_rules(&rules, "/games/Cyberpunk/bin/x64/Cyberpunk2077.exe", &empty_env);
    assert!(other.matched_rule_ids.is_empty());
    assert!(!should_use_steam_shim(&other, &empty_env, true));
}

#[test]
fn custom_rules_support_multi_match_merge_same_id_replace_and_corrupt_json_fail_soft() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("rules");
    std::fs::create_dir_all(&rules_dir).unwrap();

    // 1. Legacy custom rule (without unset_env / prefix_symlinks) with NEW id matching WuWa
    //    -> remains valid and merges with builtin without dropping usebitmap.flag or unset_env
    std::fs::write(
        rules_dir.join("01-wuwa-tweak.json"),
        r#"{
            "id": "my-wuwa-tweak",
            "name": "My WuWa Tweak",
            "match_criteria": { "exe_any": ["client-win64-shipping.exe"] },
            "env": { "DXVK_CONFIG": "dxgi.maxFrameRate = 60" },
            "dll_overrides": ["KRSDKExternal.exe=n", "customfoo=d"]
        }"#,
    )
    .unwrap();

    // 2. Legacy array file (without unset_env / prefix_symlinks) replacing builtin genshin-impact
    std::fs::write(
        rules_dir.join("02-override-genshin.json"),
        r#"[{
            "id": "genshin-impact",
            "name": "Custom Genshin",
            "match_criteria": { "exe_any": ["genshinimpact.exe"] },
            "use_steam_shim": false
        }]"#,
    )
    .unwrap();

    // 3. Corrupt JSON must emit warning and NOT break loading
    std::fs::write(rules_dir.join("03-broken.json"), "{ invalid json").unwrap();

    // 4. Custom JSON with disallowed target_root must fail-soft with warning
    std::fs::write(
        rules_dir.join("04-invalid-target-root.json"),
        r#"{
            "id": "bad-symlink-rule",
            "name": "Bad Target Root",
            "match_criteria": { "exe_any": ["endfield.exe"] },
            "prefix_symlinks": [{
                "user_dir_rel": "AppData/LocalLow",
                "name_prefix": "TEST",
                "count": 2,
                "target_root": "etc_passwd"
            }]
        }"#,
    )
    .unwrap();

    let mut env = BTreeMap::new();
    env.insert(
        "DOLPHIN_PROTON_RULES_DIR".to_string(),
        rules_dir.display().to_string(),
    );

    let loaded = load_rules(&env);
    assert_eq!(loaded.builtin_count, 6);
    assert_eq!(loaded.custom_count, 2);
    assert_eq!(loaded.warnings.len(), 2);
    assert!(
        loaded
            .warnings
            .iter()
            .any(|w| w.contains("04-invalid-target-root.json")),
        "expected warning for invalid target_root, got: {:?}",
        loaded.warnings
    );

    let eval_wuwa = evaluate_rules(&loaded.rules, "/games/wuwa/Client-Win64-Shipping.exe", &env);
    assert_eq!(
        eval_wuwa.matched_rule_ids,
        vec!["wuthering-waves", "my-wuwa-tweak"]
    );
    assert_eq!(eval_wuwa.steam_game_id.as_deref(), Some("3513350"));
    assert_eq!(eval_wuwa.unset_env, vec!["SteamOS", "SteamDeck"]);
    assert_eq!(eval_wuwa.ensure_files.len(), 2);
    assert_eq!(
        eval_wuwa.env.get("DXVK_CONFIG").map(String::as_str),
        Some("dxgi.maxFrameRate = 60")
    );

    // Custom rule dll_override wins over built-in, user wins over both
    let merged =
        merge_dll_overrides_with_extras(Some("customfoo=b"), &eval_wuwa.dll_overrides, false);
    assert!(merged.starts_with("customfoo=b;"));
    assert!(merged.contains("KRSDKExternal.exe=n"));
    assert!(!merged.contains("KRSDKExternal.exe=d"));

    // Replaced genshin-impact rule now has use_steam_shim = false and empty new fields
    let eval_gi = evaluate_rules(&loaded.rules, "/games/GenshinImpact.exe", &env);
    assert_eq!(eval_gi.use_steam_shim, Some(false));
    assert!(eval_gi.unset_env.is_empty());
    assert!(eval_gi.prefix_symlinks.is_empty());
}

#[test]
fn apply_ensure_files_creates_valid_flag_and_rejects_path_traversal() {
    let tmp = tempfile::tempdir().unwrap();
    let exe_dir = tmp.path().join("game");
    let sdk = exe_dir.join("ThirdParty/KrPcSdk_Global/KRSDKRes/KRSDKWebViewOSR");
    std::fs::create_dir_all(&sdk).unwrap();
    std::fs::write(sdk.join("KRWebClient.exe"), b"bin").unwrap();

    let actions = vec![
        EnsureFileRule {
            if_exists_rel: "ThirdParty/KrPcSdk_Global/KRSDKRes/KRSDKWebViewOSR/KRWebClient.exe".into(),
            create_rel: "ThirdParty/KrPcSdk_Global/KRSDKRes/KRSDKWebViewOSR/usebitmap.flag".into(),
        },
        EnsureFileRule {
            if_exists_rel: "ThirdParty/KrPcSdk_Global/KRSDKRes/KRSDKWebViewOSR/KRWebClient.exe".into(),
            create_rel: "../escaped.flag".into(),
        },
        EnsureFileRule {
            if_exists_rel: "ThirdParty/KrPcSdk_Global/KRSDKRes/KRSDKWebViewOSR/KRWebClient.exe".into(),
            create_rel: tmp.path().join("abs.flag"),
        },
    ];

    let created = apply_ensure_files(&exe_dir, &actions);
    assert_eq!(created, 1);
    assert!(sdk.join("usebitmap.flag").is_file());
    assert!(!tmp.path().join("escaped.flag").exists());
    assert!(!tmp.path().join("abs.flag").exists());
}

use dolphin_proton::config::resolve_prefix_layout;
use dolphin_proton::rules::RuleEvaluation;
use dolphin_proton::runtime::{
    build_runtime_env_with_caps, build_runtime_env_with_sync, resolve_nvapi_enabled,
    resolve_proton_log_path,
};

#[test]
fn runtime_env_stays_neutral_and_supports_nvapi_opt_in() {
    let runner = std::path::Path::new("/opt/dolphin-proton");
    let layout = resolve_prefix_layout(Some(std::path::Path::new("/tmp/SHARED")), None).unwrap();

    let host_env = BTreeMap::new();
    let rt_default = build_runtime_env_with_sync(
        runner,
        &layout,
        &host_env,
        true,
        true,
        &RuleEvaluation::default(),
    );
    assert!(!rt_default.nvapi_enabled);
    assert!(!rt_default.env.get("WINEDLLOVERRIDES").unwrap().contains("nvapi64=n"));
    for key in [
        "DXVK_CONFIG",
        "VKD3D_WORKER_THREADS",
        "DXVK_STATE_CACHE",
        "MESA_SHADER_CACHE_MAX_SIZE",
        "__GL_SHADER_DISK_CACHE_SIZE",
        "DXVK_LOG_LEVEL",
        "VKD3D_DEBUG",
    ] {
        assert!(!rt_default.env.contains_key(key), "must not auto-inject {key}");
    }

    let mut nvapi_env = BTreeMap::new();
    nvapi_env.insert("PROTON_ENABLE_NVAPI".to_string(), "1".to_string());
    let rt_nvapi = build_runtime_env_with_sync(
        runner,
        &layout,
        &nvapi_env,
        true,
        true,
        &RuleEvaluation::default(),
    );
    assert!(rt_nvapi.nvapi_enabled);
    assert!(rt_nvapi.env.get("WINEDLLOVERRIDES").unwrap().contains("nvapi64=n"));

    let mut dolphin_nvapi_env = BTreeMap::new();
    dolphin_nvapi_env.insert("DOLPHIN_PROTON_NVAPI".to_string(), "1".to_string());
    let rt_dolphin_nvapi = build_runtime_env_with_sync(
        runner,
        &layout,
        &dolphin_nvapi_env,
        true,
        true,
        &RuleEvaluation::default(),
    );
    assert!(rt_dolphin_nvapi.nvapi_enabled);
    assert!(rt_dolphin_nvapi.env.get("WINEDLLOVERRIDES").unwrap().contains("nvapi64=n"));
    assert_eq!(
        rt_default.env.get("WINE_LARGE_ADDRESS_AWARE").map(String::as_str),
        Some("1")
    );
}

#[test]
fn nvapi_auto_enables_on_nvidia_disables_on_amd_and_respects_overrides() {
    let runner = std::path::Path::new("/opt/dolphin-proton");
    let layout = resolve_prefix_layout(Some(std::path::Path::new("/tmp/SHARED")), None).unwrap();
    let empty = BTreeMap::new();

    // Auto-enabled when NVIDIA GPU is present, disabled when absent (AMD/Intel)
    assert!(resolve_nvapi_enabled(&empty, true));
    assert!(!resolve_nvapi_enabled(&empty, false));

    let rt_nvidia = build_runtime_env_with_caps(
        runner,
        &layout,
        &empty,
        true,
        true,
        true,
        &RuleEvaluation::default(),
    );
    assert!(rt_nvidia.nvapi_enabled);
    assert!(
        rt_nvidia
            .env
            .get("WINEDLLOVERRIDES")
            .unwrap()
            .contains("nvapi64=n")
    );

    let rt_amd = build_runtime_env_with_caps(
        runner,
        &layout,
        &empty,
        true,
        true,
        false,
        &RuleEvaluation::default(),
    );
    assert!(!rt_amd.nvapi_enabled);
    assert!(
        !rt_amd
            .env
            .get("WINEDLLOVERRIDES")
            .unwrap()
            .contains("nvapi64=n")
    );

    // Explicit opt-out disables NVAPI even on NVIDIA
    let mut disable_env = BTreeMap::new();
    disable_env.insert("PROTON_DISABLE_NVAPI".to_string(), "1".to_string());
    assert!(!resolve_nvapi_enabled(&disable_env, true));

    let mut zero_env = BTreeMap::new();
    zero_env.insert("PROTON_ENABLE_NVAPI".to_string(), "0".to_string());
    assert!(!resolve_nvapi_enabled(&zero_env, true));

    // Explicit opt-in enables NVAPI even on non-NVIDIA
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

    let rt = build_runtime_env_with_sync(runner, &layout, &env, true, true, &RuleEvaluation::default());
    assert_eq!(rt.env.get("DXVK_HDR").map(String::as_str), Some("1"));
    assert_eq!(rt.env.get("ENABLE_HDR_WSI").map(String::as_str), Some("1"));
    assert_eq!(
        rt.env.get("WINE_LARGE_ADDRESS_AWARE").map(String::as_str),
        Some("0")
    );
    assert_eq!(rt.env.get("DXVK_LOG_LEVEL").map(String::as_str), Some("info"));
    assert_eq!(rt.env.get("VKD3D_DEBUG").map(String::as_str), Some("warn"));
    assert!(rt.env.get("WINEDEBUG").unwrap().contains("+timestamp"));

    let log_path = resolve_proton_log_path(
        &rt.env,
        "/home/user/game/wuwa/Client-Win64-Shipping.exe",
    )
    .expect("PROTON_LOG=1 must resolve log path");
    assert_eq!(
        log_path,
        std::path::PathBuf::from("/tmp/mylogs/dolphin-proton-Client-Win64-Shipping.log")
    );

    // User explicit debug/HDR overrides always win
    env.insert("DXVK_HDR".to_string(), "0".to_string());
    env.insert("DXVK_LOG_LEVEL".to_string(), "error".to_string());
    env.insert("VKD3D_DEBUG".to_string(), "info".to_string());
    env.insert("WINEDEBUG".to_string(), "-all".to_string());
    let rt_override =
        build_runtime_env_with_sync(runner, &layout, &env, true, true, &RuleEvaluation::default());
    assert_eq!(rt_override.env.get("DXVK_HDR").map(String::as_str), Some("0"));
    assert_eq!(
        rt_override.env.get("DXVK_LOG_LEVEL").map(String::as_str),
        Some("error")
    );
    assert_eq!(
        rt_override.env.get("VKD3D_DEBUG").map(String::as_str),
        Some("info")
    );
    assert_eq!(rt_override.env.get("WINEDEBUG").map(String::as_str), Some("-all"));

    // Disabled PROTON_LOG resolves to None
    let mut off_env = BTreeMap::new();
    off_env.insert("PROTON_LOG".to_string(), "0".to_string());
    assert!(resolve_proton_log_path(&off_env, "/tmp/game.exe").is_none());
}

#[test]
fn runtime_env_respects_user_over_rule_over_defaults_for_dxvk_config_and_opwr() {
    let runner = std::path::Path::new("/opt/dolphin-proton");
    let layout = resolve_prefix_layout(Some(std::path::Path::new("/tmp/SHARED")), None).unwrap();

    let mut rule_env = BTreeMap::new();
    rule_env.insert("WINE_DISABLE_VULKAN_OPWR".to_string(), "0".to_string());
    rule_env.insert("DXVK_CONFIG".to_string(), "dxgi.maxFrameRate = 60".to_string());
    let rule_eval = RuleEvaluation {
        steam_game_id: Some("3513350".to_string()),
        env: rule_env,
        ..Default::default()
    };

    // Default runtime without rule or user override does not force WINE_DISABLE_VULKAN_OPWR
    let rt_default = build_runtime_env_with_sync(
        runner,
        &layout,
        &BTreeMap::new(),
        true,
        true,
        &RuleEvaluation::default(),
    );
    assert_eq!(rt_default.env.get("WINE_DISABLE_VULKAN_OPWR"), None);

    // Without user override: rule wins over runtime defaults and DXVK_CONFIG is passed verbatim
    let mut host_env = BTreeMap::new();
    host_env.insert("SteamGameId".to_string(), "0".to_string());
    let rt = build_runtime_env_with_sync(runner, &layout, &host_env, true, true, &rule_eval);
    assert_eq!(rt.env.get("SteamGameId").map(String::as_str), Some("3513350"));
    assert_eq!(rt.env.get("SteamAppId").map(String::as_str), Some("3513350"));
    assert_eq!(rt.env.get("WINE_DISABLE_VULKAN_OPWR").map(String::as_str), Some("0"));
    assert_eq!(
        rt.env.get("DXVK_CONFIG").map(String::as_str),
        Some("dxgi.maxFrameRate = 60")
    );

    // With explicit user override: user beats rule and SteamAppId syncs to user SteamGameId
    host_env.insert("WINE_DISABLE_VULKAN_OPWR".to_string(), "1".to_string());
    host_env.insert("SteamGameId".to_string(), "999999".to_string());
    host_env.insert("DXVK_CONFIG".to_string(), "dxgi.maxFrameRate = 120".to_string());
    let rt_user = build_runtime_env_with_sync(runner, &layout, &host_env, true, true, &rule_eval);
    assert_eq!(rt_user.env.get("WINE_DISABLE_VULKAN_OPWR").map(String::as_str), Some("1"));
    assert_eq!(rt_user.env.get("SteamGameId").map(String::as_str), Some("999999"));
    assert_eq!(rt_user.env.get("SteamAppId").map(String::as_str), Some("999999"));
    assert_eq!(
        rt_user.env.get("DXVK_CONFIG").map(String::as_str),
        Some("dxgi.maxFrameRate = 120")
    );

    // Explicit non-zero user SteamAppId is preserved, and non-numeric SteamGameId is not copied
    host_env.insert("SteamAppId".to_string(), "777777".to_string());
    let rt_explicit_appid =
        build_runtime_env_with_sync(runner, &layout, &host_env, true, true, &rule_eval);
    assert_eq!(
        rt_explicit_appid.env.get("SteamAppId").map(String::as_str),
        Some("777777")
    );

    let mut non_numeric_env = BTreeMap::new();
    non_numeric_env.insert("SteamGameId".to_string(), "umu-3513350".to_string());
    let rt_non_numeric = build_runtime_env_with_sync(
        runner,
        &layout,
        &non_numeric_env,
        true,
        true,
        &RuleEvaluation::default(),
    );
    assert_eq!(rt_non_numeric.env.get("SteamAppId"), None);
}

#[test]
fn genshin_impact_rule_enables_wine_timeout_fix_with_user_override() {
    let rules = builtin_rules();
    let empty_env = BTreeMap::new();
    let runner = std::path::Path::new("/opt/dolphin-proton");
    let layout = resolve_prefix_layout(Some(std::path::Path::new("/tmp/SHARED")), None).unwrap();

    for exe in ["/games/Genshin/GenshinImpact.exe", "/games/YuanShen/YuanShen.exe"] {
        let eval = evaluate_rules(&rules, exe, &empty_env);
        assert_eq!(eval.matched_rule_ids, vec!["genshin-impact"]);
        assert_eq!(
            eval.env.get("WINE_ENABLE_TIMEOUT_FIX").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            eval.env.get("WINE_DISABLE_VULKAN_OPWR").map(String::as_str),
            Some("1")
        );

        let rt_default =
            build_runtime_env_with_sync(runner, &layout, &empty_env, true, true, &eval);
        assert_eq!(
            rt_default
                .env
                .get("WINE_ENABLE_TIMEOUT_FIX")
                .map(String::as_str),
            Some("1")
        );
        assert_eq!(
            rt_default
                .env
                .get("WINE_DISABLE_VULKAN_OPWR")
                .map(String::as_str),
            Some("1")
        );

        let mut user_env = BTreeMap::new();
        user_env.insert("WINE_ENABLE_TIMEOUT_FIX".to_string(), "0".to_string());
        user_env.insert("WINE_DISABLE_VULKAN_OPWR".to_string(), "0".to_string());
        let rt_override =
            build_runtime_env_with_sync(runner, &layout, &user_env, true, true, &eval);
        assert_eq!(
            rt_override
                .env
                .get("WINE_ENABLE_TIMEOUT_FIX")
                .map(String::as_str),
            Some("0")
        );
        assert_eq!(
            rt_override
                .env
                .get("WINE_DISABLE_VULKAN_OPWR")
                .map(String::as_str),
            Some("0")
        );
    }
}

use dolphin_proton::prefix::{prefix_needs_wineboot, sync_prefix_dlls};
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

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
        ("files/lib/vkd3d-proton/x86_64-windows/d3d12.dll", b"VKD3D12".as_slice()),
        ("files/lib/vkd3d-proton/x86_64-windows/d3d12core.dll", b"VKD3DCORE".as_slice()),
        ("files/lib/nvapi/x86_64-windows/nvapi64.dll", b"NVAPI64".as_slice()),
    ] {
        let p = runner.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
    }

    let layout = resolve_prefix_layout(Some(&compat), None).unwrap();
    let r1 = sync_prefix_dlls(&runner, &layout, "v1", true).unwrap();
    assert!(r1.dlls_updated);
    assert_eq!(std::fs::read(pfx.join("drive_c/windows/system32/d3d11.dll")).unwrap(), b"STD_D3D11");
    assert!(pfx.join("drive_c/windows/system32/nvapi64.dll").is_file());

    // Disable NVAPI: NO wineboot needed, stale nvapi64.dll deleted!
    assert!(!prefix_needs_wineboot(&runner, &layout, "v1"));
    let r2 = sync_prefix_dlls(&runner, &layout, "v1", false).unwrap();
    assert!(!r2.dlls_updated);
    assert!(!r2.needs_wineboot);
    assert!(!pfx.join("drive_c/windows/system32/nvapi64.dll").exists());
    assert_eq!(std::fs::read_to_string(pfx.join("user.reg")).unwrap(), "KEEP_USER");
}

#[test]
fn cli_launches_wuwa_without_steam_shim_and_hsr_with_steam_shim_and_doctor_reports_phase2() {
    let tmp = tempfile::tempdir().unwrap();
    let runner = tmp.path().join("runner");
    let compat = tmp.path().join("SHARED");
    let log_file = tmp.path().join("calls.log");
    let rules_dir = tmp.path().join("empty-rules");
    std::fs::create_dir_all(&rules_dir).unwrap();

    // Minimal stub runner with dxvk, vkd3d, steam.exe shim
    std::fs::create_dir_all(runner.join("files/bin")).unwrap();
    std::fs::write(
        runner.join("dolphin-native.json"),
        r#"{"schema_version":1,"runner_mode":"native","requires_steamrt":false,"name":"Dolphin Proton","version":"v1","arch":"x86_64"}"#,
    ).unwrap();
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
    std::fs::write(&wine_stub, "#!/usr/bin/env bash\necho \"wine:$*\" >> \"$TEST_CALL_LOG\"\n").unwrap();
    std::fs::set_permissions(&wine_stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    let ws_stub = runner.join("files/bin/wineserver");
    std::fs::write(&ws_stub, "#!/usr/bin/env bash\necho \"ws:$*\" >> \"$TEST_CALL_LOG\"\n").unwrap();
    std::fs::set_permissions(&ws_stub, std::fs::Permissions::from_mode(0o755)).unwrap();

    // WuWa fake directory with KRWebClient.exe
    let wuwa_dir = tmp.path().join("wuwa/Client/Binaries/Win64");
    let webview = wuwa_dir.join("ThirdParty/KrPcSdk_Global/KRSDKRes/KRSDKWebViewOSR");
    std::fs::create_dir_all(&webview).unwrap();
    std::fs::write(webview.join("KRWebClient.exe"), b"cef").unwrap();
    let wuwa_exe = wuwa_dir.join("Client-Win64-Shipping.exe");
    std::fs::write(&wuwa_exe, b"pe").unwrap();

    let bin = env!("CARGO_BIN_EXE_dolphin-proton");
    let st1 = Command::new(bin)
        .args(["run", wuwa_exe.to_str().unwrap()])
        .env("DOLPHIN_PROTON_ROOT", &runner)
        .env("STEAM_COMPAT_DATA_PATH", &compat)
        .env("DOLPHIN_PROTON_RULES_DIR", &rules_dir)
        .env("TEST_CALL_LOG", &log_file)
        .status()
        .unwrap();
    assert!(st1.success());
    assert!(webview.join("usebitmap.flag").is_file());

    // Launch HSR -> MUST prepend C:\windows\system32\steam.exe and map to H: without overwriting G:
    let hsr_dir = tmp.path().join("HSR");
    std::fs::create_dir_all(&hsr_dir).unwrap();
    let hsr_exe = hsr_dir.join("StarRail.exe");
    std::fs::write(&hsr_exe, b"pe").unwrap();
    let st2 = Command::new(bin)
        .args(["run", hsr_exe.to_str().unwrap()])
        .env("DOLPHIN_PROTON_ROOT", &runner)
        .env("STEAM_COMPAT_DATA_PATH", &compat)
        .env("DOLPHIN_PROTON_RULES_DIR", &rules_dir)
        .env("TEST_CALL_LOG", &log_file)
        .status()
        .unwrap();
    assert!(st2.success());

    let log = std::fs::read_to_string(&log_file).unwrap();
    assert!(log.contains("wine:G:\\Client-Win64-Shipping.exe"), "log:\n{log}");
    assert!(!log.contains("steam.exe G:\\Client-Win64-Shipping.exe"), "WuWa must not use steam shim:\n{log}");
    assert!(log.contains("wine:C:\\windows\\system32\\steam.exe H:\\StarRail.exe"), "HSR must use steam shim with DOS drive path:\n{log}");
    assert_eq!(
        std::fs::canonicalize(compat.join("pfx/dosdevices/g:")).unwrap(),
        std::fs::canonicalize(&wuwa_dir).unwrap()
    );
    assert_eq!(
        std::fs::canonicalize(compat.join("pfx/dosdevices/h:")).unwrap(),
        std::fs::canonicalize(&hsr_dir).unwrap()
    );

    // Doctor reports Phase 2 checks
    let doc = Command::new(bin)
        .arg("doctor")
        .env("DOLPHIN_PROTON_ROOT", &runner)
        .env("DOLPHIN_PROTON_RULES_DIR", &rules_dir)
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&doc.stdout);
    assert!(out.contains("rules:engine"), "doctor:\n{out}");
}

#[test]
fn runtime_env_pins_shader_caches_and_respects_user_overrides() {
    let runner = std::path::Path::new("/opt/dolphin-proton");
    let layout = resolve_prefix_layout(Some(std::path::Path::new("/tmp/SHARED")), None).unwrap();

    let rt_default = build_runtime_env_with_sync(
        runner,
        &layout,
        &BTreeMap::new(),
        true,
        true,
        &RuleEvaluation::default(),
    );
    assert_eq!(rt_default.env.get("DXVK_SHADER_CACHE_PATH").map(String::as_str), Some("/tmp/SHARED/shadercache/dxvk"));
    assert_eq!(rt_default.env.get("DXVK_STATE_CACHE_PATH").map(String::as_str), Some("/tmp/SHARED/shadercache/dxvk"));
    assert_eq!(rt_default.env.get("VKD3D_SHADER_CACHE_PATH").map(String::as_str), Some("/tmp/SHARED/shadercache/vkd3d"));
    assert_eq!(rt_default.env.get("__GL_SHADER_DISK_CACHE").map(String::as_str), Some("1"));
    assert_eq!(rt_default.env.get("__GL_SHADER_DISK_CACHE_SKIP_CLEANUP"), None);
    assert_eq!(rt_default.env.get("__GL_SHADER_DISK_CACHE_PATH").map(String::as_str), Some("/tmp/SHARED/shadercache/nvidia"));
    assert_eq!(rt_default.env.get("MESA_SHADER_CACHE_DISABLE").map(String::as_str), Some("false"));
    assert_eq!(rt_default.env.get("MESA_SHADER_CACHE_DIR").map(String::as_str), Some("/tmp/SHARED/shadercache/mesa"));

    let mut steam_shader_env = BTreeMap::new();
    steam_shader_env.insert("STEAM_COMPAT_SHADER_PATH".to_string(), "/nvme/custom-shader".to_string());
    let rt_steam = build_runtime_env_with_sync(
        runner,
        &layout,
        &steam_shader_env,
        true,
        true,
        &RuleEvaluation::default(),
    );
    assert_eq!(rt_steam.env.get("DXVK_STATE_CACHE_PATH").map(String::as_str), Some("/nvme/custom-shader/dxvk"));
    assert_eq!(rt_steam.env.get("VKD3D_SHADER_CACHE_PATH").map(String::as_str), Some("/nvme/custom-shader/vkd3d"));
    assert_eq!(rt_steam.env.get("__GL_SHADER_DISK_CACHE_PATH").map(String::as_str), Some("/nvme/custom-shader/nvidia"));
    assert_eq!(rt_steam.env.get("MESA_SHADER_CACHE_DIR").map(String::as_str), Some("/nvme/custom-shader/mesa"));

    let mut user_override_env = BTreeMap::new();
    user_override_env.insert("DXVK_STATE_CACHE_PATH".to_string(), "/user/dxvk".to_string());
    user_override_env.insert("__GL_SHADER_DISK_CACHE".to_string(), "0".to_string());
    user_override_env.insert("MESA_SHADER_CACHE_DIR".to_string(), "/user/mesa".to_string());
    let rt_override = build_runtime_env_with_sync(
        runner,
        &layout,
        &user_override_env,
        true,
        true,
        &RuleEvaluation::default(),
    );
    assert_eq!(rt_override.env.get("DXVK_STATE_CACHE_PATH").map(String::as_str), Some("/user/dxvk"));
    assert_eq!(rt_override.env.get("__GL_SHADER_DISK_CACHE").map(String::as_str), Some("0"));
    assert_eq!(rt_override.env.get("MESA_SHADER_CACHE_DIR").map(String::as_str), Some("/user/mesa"));
    assert_eq!(rt_override.env.get("VKD3D_SHADER_CACHE_PATH").map(String::as_str), Some("/tmp/SHARED/shadercache/vkd3d"));
}

#[test]
fn wuwa_unset_env_strips_steamos_and_steamdeck_in_runtime_and_cli_child_process() {
    let tmp = tempfile::tempdir().unwrap();
    let runner = tmp.path().join("runner");
    let compat = tmp.path().join("SHARED");
    let layout = resolve_prefix_layout(Some(&compat), None).unwrap();

    // 1. Unit-level: builtin WuWa strips SteamOS & SteamDeck and syncs SteamAppId=3513350
    let rules = builtin_rules();
    let mut host_env = BTreeMap::new();
    host_env.insert("SteamOS".to_string(), "1".to_string());
    host_env.insert("SteamDeck".to_string(), "1".to_string());
    host_env.insert("SteamAppId".to_string(), "0".to_string());
    host_env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
    host_env.insert("WINEDLLOVERRIDES".to_string(), "custom=n".to_string());

    let wuwa_eval = evaluate_rules(
        &rules,
        "/games/wuwa/Client/Binaries/Win64/Client-Win64-Shipping.exe",
        &host_env,
    );
    let rt = build_runtime_env_with_sync(&runner, &layout, &host_env, true, true, &wuwa_eval);
    assert_eq!(rt.env.get("SteamOS"), None);
    assert_eq!(rt.env.get("SteamDeck"), None);
    assert_eq!(rt.env.get("SteamGameId").map(String::as_str), Some("3513350"));
    assert_eq!(rt.env.get("SteamAppId").map(String::as_str), Some("3513350"));

    // DOLPHIN_PROTON_NO_RULES=1 preserves SteamOS & SteamDeck
    let mut no_rules_env = host_env.clone();
    no_rules_env.insert("DOLPHIN_PROTON_NO_RULES".to_string(), "1".to_string());
    let no_rules_eval = evaluate_rules(
        &rules,
        "/games/wuwa/Client/Binaries/Win64/Client-Win64-Shipping.exe",
        &no_rules_env,
    );
    assert!(no_rules_eval.matched_rule_ids.is_empty());
    let rt_no_rules =
        build_runtime_env_with_sync(&runner, &layout, &no_rules_env, true, true, &no_rules_eval);
    assert_eq!(rt_no_rules.env.get("SteamOS").map(String::as_str), Some("1"));
    assert_eq!(rt_no_rules.env.get("SteamDeck").map(String::as_str), Some("1"));

    // Custom rule setting env {"SteamOS": "1"} overrides builtin unset_env, while protected keys
    // in unset_env cannot strip runner invariants (PATH, WINEDLLOVERRIDES, WINEPREFIX, etc.)
    let custom_rules_dir = tmp.path().join("custom-rules");
    std::fs::create_dir_all(&custom_rules_dir).unwrap();
    std::fs::write(
        custom_rules_dir.join("01-wuwa-override.json"),
        r#"{
            "id": "custom-wuwa-steamos",
            "name": "Custom WuWa SteamOS Override",
            "match_criteria": { "exe_any": ["client-win64-shipping.exe"] },
            "env": { "SteamOS": "1" },
            "unset_env": ["PATH", "WINEDLLOVERRIDES", "WINEPREFIX", "WINEARCH", "WINEDLLPATH"]
        }"#,
    )
    .unwrap();
    let mut custom_host = host_env.clone();
    custom_host.insert(
        "DOLPHIN_PROTON_RULES_DIR".to_string(),
        custom_rules_dir.display().to_string(),
    );
    let loaded = load_rules(&custom_host);
    let merged_eval = evaluate_rules(
        &loaded.rules,
        "/games/wuwa/Client/Binaries/Win64/Client-Win64-Shipping.exe",
        &custom_host,
    );
    let rt_custom =
        build_runtime_env_with_sync(&runner, &layout, &custom_host, true, true, &merged_eval);
    assert_eq!(rt_custom.env.get("SteamOS").map(String::as_str), Some("1"));
    assert_eq!(rt_custom.env.get("SteamDeck"), None);
    assert!(
        rt_custom
            .env
            .get("PATH")
            .unwrap()
            .contains("/usr/bin:/bin")
    );
    assert!(
        rt_custom
            .env
            .get("WINEDLLOVERRIDES")
            .unwrap()
            .contains("custom=n")
    );
    assert!(rt_custom.env.contains_key("WINEPREFIX"));
    assert!(rt_custom.env.contains_key("WINEARCH"));
    assert!(rt_custom.env.contains_key("WINEDLLPATH"));

    // 2. CLI-level end-to-end: child wine process must NOT receive SteamOS/SteamDeck
    //    and MUST receive SteamAppId=3513350 & SteamGameId=3513350
    let empty_rules_dir = tmp.path().join("empty-rules");
    std::fs::create_dir_all(&empty_rules_dir).unwrap();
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
    ] {
        let p = runner.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
    }
    let env_log = tmp.path().join("child-env.log");
    let wine_stub = runner.join("files/bin/wine");
    std::fs::write(
        &wine_stub,
        "#!/usr/bin/env bash\nif [ \"$1\" != \"wineboot\" ]; then\n  echo \"STEAMOS=${SteamOS-<UNSET>} STEAMDECK=${SteamDeck-<UNSET>} STEAMAPPID=${SteamAppId-<UNSET>} STEAMGAMEID=${SteamGameId-<UNSET>}\" >> \"$TEST_ENV_LOG\"\nfi\n",
    )
    .unwrap();
    std::fs::set_permissions(&wine_stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    let ws_stub = runner.join("files/bin/wineserver");
    std::fs::write(&ws_stub, "#!/usr/bin/env bash\nexit 0\n").unwrap();
    std::fs::set_permissions(&ws_stub, std::fs::Permissions::from_mode(0o755)).unwrap();

    let wuwa_dir = tmp.path().join("wuwa/Client/Binaries/Win64");
    std::fs::create_dir_all(&wuwa_dir).unwrap();
    let wuwa_exe = wuwa_dir.join("Client-Win64-Shipping.exe");
    std::fs::write(&wuwa_exe, b"pe").unwrap();

    let bin = env!("CARGO_BIN_EXE_dolphin-proton");
    let status = Command::new(bin)
        .args(["run", wuwa_exe.to_str().unwrap()])
        .env("DOLPHIN_PROTON_ROOT", &runner)
        .env("STEAM_COMPAT_DATA_PATH", &compat)
        .env("DOLPHIN_PROTON_RULES_DIR", &empty_rules_dir)
        .env("TEST_ENV_LOG", &env_log)
        .env("SteamOS", "1")
        .env("SteamDeck", "1")
        .env("SteamAppId", "0")
        .status()
        .unwrap();
    assert!(status.success());

    let log = std::fs::read_to_string(&env_log).unwrap();
    assert!(
        log.contains("STEAMOS=<UNSET> STEAMDECK=<UNSET> STEAMAPPID=3513350 STEAMGAMEID=3513350"),
        "unexpected child wine env log:\n{log}"
    );
}

#[test]
fn apply_prefix_symlinks_endfield_security_migration_and_idempotency() {
    let tmp = tempfile::tempdir().unwrap();
    let rules = builtin_rules();
    let endfield = evaluate_rules(&rules, "/games/Endfield/Endfield.exe", &BTreeMap::new());
    assert_eq!(endfield.prefix_symlinks.len(), 1);

    let real_base = tmp.path().join("real_base");
    std::fs::create_dir_all(&real_base).unwrap();
    let link_base = tmp.path().join("link_base");
    symlink(&real_base, &link_base).unwrap();

    let shm_root = tmp.path().join("dev_shm");
    std::fs::create_dir_all(&shm_root).unwrap();

    // 1. Migrated prefix: steamuser & Public exist, active user "budicuy" does not exist yet
    let migrated_real = real_base.join("migrated_pfx");
    std::fs::create_dir_all(migrated_real.join("drive_c/users/steamuser")).unwrap();
    std::fs::create_dir_all(migrated_real.join("drive_c/users/Public")).unwrap();
    let migrated_via_link = link_base.join("migrated_pfx");

    let created = apply_prefix_symlinks_with_root(
        &migrated_via_link,
        &endfield.prefix_symlinks,
        Some("budicuy"),
        &shm_root,
    );
    assert_eq!(created, 128);
    assert!(
        !migrated_real
            .join("drive_c/users/Public/AppData/LocalLow")
            .exists()
    );

    let steamuser_link0 =
        migrated_real.join("drive_c/users/steamuser/AppData/LocalLow/HG_IL2CPP_MMAP0");
    let budicuy_link63 =
        migrated_real.join("drive_c/users/budicuy/AppData/LocalLow/HG_IL2CPP_MMAP63");
    let target0 = std::fs::read_link(&steamuser_link0).unwrap();
    let target63 = std::fs::read_link(&budicuy_link63).unwrap();
    assert_eq!(target0.parent(), target63.parent());

    let pfx_scope_dir = target0.parent().unwrap();
    let uid_scope_dir = pfx_scope_dir.parent().unwrap();
    assert_eq!(uid_scope_dir.parent().unwrap(), shm_root.as_path());
    assert_eq!(
        std::fs::symlink_metadata(uid_scope_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::symlink_metadata(pfx_scope_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    // Second run on migrated prefix is idempotent (0 changes)
    assert_eq!(
        apply_prefix_symlinks_with_root(
            &migrated_via_link,
            &endfield.prefix_symlinks,
            Some("budicuy"),
            &shm_root,
        ),
        0
    );

    // 2. Idempotency across symlinked parent: run 1 before prefix exists vs run 2 after it exists
    let fresh_via_link = link_base.join("fresh_pfx");
    assert!(!fresh_via_link.exists());
    let created_fresh = apply_prefix_symlinks_with_root(
        &fresh_via_link,
        &endfield.prefix_symlinks,
        Some("budicuy"),
        &shm_root,
    );
    assert_eq!(created_fresh, 64);
    let fresh_link0 = fresh_via_link.join("drive_c/users/budicuy/AppData/LocalLow/HG_IL2CPP_MMAP0");
    let fresh_target_run1 = std::fs::read_link(&fresh_link0).unwrap();
    let created_fresh_run2 = apply_prefix_symlinks_with_root(
        &fresh_via_link,
        &endfield.prefix_symlinks,
        Some("budicuy"),
        &shm_root,
    );
    assert_eq!(created_fresh_run2, 0);
    assert_eq!(std::fs::read_link(&fresh_link0).unwrap(), fresh_target_run1);

    // 3. Replaces regular file & dangling symlink, refuses to remove real directory
    let budicuy_locallow = migrated_real.join("drive_c/users/budicuy/AppData/LocalLow");
    std::fs::remove_file(budicuy_locallow.join("HG_IL2CPP_MMAP0")).unwrap();
    std::fs::write(budicuy_locallow.join("HG_IL2CPP_MMAP0"), b"stale").unwrap();

    std::fs::remove_file(budicuy_locallow.join("HG_IL2CPP_MMAP1")).unwrap();
    symlink(
        tmp.path().join("nonexistent-target"),
        budicuy_locallow.join("HG_IL2CPP_MMAP1"),
    )
    .unwrap();

    std::fs::remove_file(budicuy_locallow.join("HG_IL2CPP_MMAP2")).unwrap();
    let real_dir_at_link = budicuy_locallow.join("HG_IL2CPP_MMAP2");
    std::fs::create_dir(&real_dir_at_link).unwrap();
    std::fs::write(real_dir_at_link.join("keep.txt"), b"keep").unwrap();

    let replaced = apply_prefix_symlinks_with_root(
        &migrated_via_link,
        &endfield.prefix_symlinks,
        Some("budicuy"),
        &shm_root,
    );
    assert_eq!(replaced, 2);
    assert_eq!(
        std::fs::read_link(budicuy_locallow.join("HG_IL2CPP_MMAP0")).unwrap(),
        pfx_scope_dir.join("HG_IL2CPP_MMAP0")
    );
    assert_eq!(
        std::fs::read_link(budicuy_locallow.join("HG_IL2CPP_MMAP1")).unwrap(),
        pfx_scope_dir.join("HG_IL2CPP_MMAP1")
    );
    assert!(real_dir_at_link.is_dir());
    assert!(real_dir_at_link.join("keep.txt").is_file());

    // 4. Anti symlink-escape: Documents -> outside_dir must be rejected without touching outside
    let outside_dir = tmp.path().join("outside");
    std::fs::create_dir_all(&outside_dir).unwrap();
    symlink(
        &outside_dir,
        fresh_via_link.join("drive_c/users/budicuy/Documents"),
    )
    .unwrap();
    let escape_rule = PrefixSymlinkRule {
        user_dir_rel: PathBuf::from("Documents"),
        name_prefix: "ESCAPED".to_string(),
        count: None,
        target_root: SymlinkTargetRoot::DevShm,
    };
    assert_eq!(
        apply_prefix_symlinks_with_root(
            &fresh_via_link,
            &[escape_rule],
            Some("budicuy"),
            &shm_root,
        ),
        0
    );
    assert!(!outside_dir.join("ESCAPED").exists());

    // 5. Invalid rules (../, '\', absolute path, slash in name_prefix, count > 256, count == 0)
    let invalid_rules = vec![
        PrefixSymlinkRule {
            user_dir_rel: PathBuf::from("../escape"),
            name_prefix: "A".to_string(),
            count: None,
            target_root: SymlinkTargetRoot::DevShm,
        },
        PrefixSymlinkRule {
            user_dir_rel: PathBuf::from(r"AppData\LocalLow"),
            name_prefix: "B".to_string(),
            count: None,
            target_root: SymlinkTargetRoot::DevShm,
        },
        PrefixSymlinkRule {
            user_dir_rel: PathBuf::from("/tmp/abs"),
            name_prefix: "C".to_string(),
            count: None,
            target_root: SymlinkTargetRoot::DevShm,
        },
        PrefixSymlinkRule {
            user_dir_rel: PathBuf::from("AppData/LocalLow"),
            name_prefix: "bad/name".to_string(),
            count: None,
            target_root: SymlinkTargetRoot::DevShm,
        },
        PrefixSymlinkRule {
            user_dir_rel: PathBuf::from("AppData/LocalLow"),
            name_prefix: "TOO_MANY".to_string(),
            count: Some(MAX_PREFIX_SYMLINK_EXPANSION + 1),
            target_root: SymlinkTargetRoot::DevShm,
        },
        PrefixSymlinkRule {
            user_dir_rel: PathBuf::from("AppData/LocalLow"),
            name_prefix: "ZERO".to_string(),
            count: Some(0),
            target_root: SymlinkTargetRoot::DevShm,
        },
    ];
    assert_eq!(
        apply_prefix_symlinks_with_root(
            &migrated_via_link,
            &invalid_rules,
            Some("budicuy"),
            &shm_root,
        ),
        0
    );

    // 6. Fail-soft when /dev/shm is missing or scope dir is a symlink, vs works when /dev/shm is a symlink to a valid dir
    let missing_shm = tmp.path().join("missing_shm");
    assert_eq!(
        apply_prefix_symlinks_with_root(
            &link_base.join("pfx_missing_shm"),
            &endfield.prefix_symlinks,
            Some("budicuy"),
            &missing_shm,
        ),
        0
    );

    let hijacked_shm = tmp.path().join("hijacked_shm");
    std::fs::create_dir_all(&hijacked_shm).unwrap();
    let hijacked_target = tmp.path().join("hijacked_target");
    std::fs::create_dir_all(&hijacked_target).unwrap();
    let uid_scope_name = uid_scope_dir.file_name().unwrap();
    symlink(&hijacked_target, hijacked_shm.join(uid_scope_name)).unwrap();
    assert_eq!(
        apply_prefix_symlinks_with_root(
            &link_base.join("pfx_hijacked_shm"),
            &endfield.prefix_symlinks,
            Some("budicuy"),
            &hijacked_shm,
        ),
        0
    );

    let real_run_shm = tmp.path().join("run_shm");
    std::fs::create_dir_all(&real_run_shm).unwrap();
    let symlinked_shm = tmp.path().join("dev_shm_symlink");
    symlink(&real_run_shm, &symlinked_shm).unwrap();
    assert_eq!(
        apply_prefix_symlinks_with_root(
            &link_base.join("pfx_symlink_shm"),
            &endfield.prefix_symlinks,
            Some("budicuy"),
            &symlinked_shm,
        ),
        64
    );
}
