use dolphin_proton::prefix::{
    clone_prefix_from_template, fast_bootstrap_enabled, is_template_ready, mark_template_ready,
    resolve_prefix_template_dir,
};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

fn create_fast_boot_stub_runner(root: &Path) {
    fs::create_dir_all(root.join("files/bin")).unwrap();
    fs::create_dir_all(root.join("files/share/wine")).unwrap();
    fs::create_dir_all(root.join("files/lib/wine/x86_64-windows")).unwrap();
    fs::create_dir_all(root.join("files/lib/dxvk/x86_64-windows")).unwrap();
    fs::create_dir_all(root.join("files/lib/vkd3d-proton/x86_64-windows")).unwrap();

    fs::write(
        root.join("dolphin-native.json"),
        r#"{"schema_version":1,"runner_mode":"native","requires_steamrt":false,"name":"Dolphin Proton","version":"dolphin-proton-0.3.0-test","arch":"x86_64"}"#,
    )
    .unwrap();
    fs::write(root.join("files/share/wine/wine.inf"), b"[Version]\nSignature=$CHICAGO$\n").unwrap();
    fs::write(root.join("files/lib/wine/x86_64-windows/ntdll.dll"), b"NTDLL").unwrap();
    fs::write(root.join("files/lib/dxvk/x86_64-windows/d3d11.dll"), b"DXVK_D3D11").unwrap();
    fs::write(root.join("files/lib/dxvk/x86_64-windows/dxgi.dll"), b"DXVK_DXGI").unwrap();
    fs::write(root.join("files/lib/vkd3d-proton/x86_64-windows/d3d12.dll"), b"VKD3D_12").unwrap();
    fs::write(root.join("files/lib/vkd3d-proton/x86_64-windows/d3d12core.dll"), b"VKD3D_CORE").unwrap();

    let wine_stub = root.join("files/bin/wine");
    fs::write(
        &wine_stub,
        r#"#!/usr/bin/env bash
set -euo pipefail
echo "wine:$*:$WINEPREFIX" >> "$TEST_CALL_LOG"
if [[ "${1:-}" == "wineboot" ]]; then
  mkdir -p "$WINEPREFIX/drive_c/windows/system32" "$WINEPREFIX/dosdevices"
  ln -sfn ../drive_c "$WINEPREFIX/dosdevices/c:"
  ln -sfn / "$WINEPREFIX/dosdevices/z:"
  printf 'NTDLL_SYS32' > "$WINEPREFIX/drive_c/windows/system32/ntdll.dll"
  printf 'REG_CONTENT' > "$WINEPREFIX/system.reg"
  printf 'USER_REG' > "$WINEPREFIX/user.reg"
  printf '123456\n' > "$WINEPREFIX/.update-timestamp"
  exit 0
fi
exit 0
"#,
    )
    .unwrap();
    fs::set_permissions(&wine_stub, fs::Permissions::from_mode(0o755)).unwrap();

    let wineserver_stub = root.join("files/bin/wineserver");
    fs::write(&wineserver_stub, "#!/usr/bin/env bash\nexit 0\n").unwrap();
    fs::set_permissions(&wineserver_stub, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn fast_bootstrap_env_and_template_resolution() {
    let mut env = BTreeMap::new();
    assert!(fast_bootstrap_enabled(&env));
    env.insert("DOLPHIN_PROTON_NO_FAST_BOOTSTRAP".to_string(), "1".to_string());
    assert!(!fast_bootstrap_enabled(&env));
    env.remove("DOLPHIN_PROTON_NO_FAST_BOOTSTRAP");

    let tmp = tempfile::tempdir().unwrap();
    let runner = tmp.path().join("runner");
    let cache = tmp.path().join("cache");
    env.insert(
        "DOLPHIN_PROTON_PREFIX_CACHE_DIR".to_string(),
        cache.to_string_lossy().into_owned(),
    );

    // Missing wine.inf -> ineligible
    assert!(resolve_prefix_template_dir(&runner, "0.3.0", &env).is_none());

    create_fast_boot_stub_runner(&runner);
    let t1 = resolve_prefix_template_dir(&runner, "0.3.0", &env).expect("template dir");
    let t2 = resolve_prefix_template_dir(&runner, "0.3.0", &env).expect("deterministic");
    assert_eq!(t1, t2);
    assert!(t1.starts_with(&cache));

    // Mutating wine.inf invalidates template fingerprint
    fs::write(
        runner.join("files/share/wine/wine.inf"),
        b"[Version]\nSignature=$CHICAGO$\nExtra=1\n",
    )
    .unwrap();
    let t3 = resolve_prefix_template_dir(&runner, "0.3.0", &env).expect("updated template dir");
    assert_ne!(t1, t3);
}

#[test]
fn clone_prefix_preserves_files_and_symlinks_and_skips_markers() {
    let tmp = tempfile::tempdir().unwrap();
    let tmpl = tmp.path().join("tmpl");
    let dst = tmp.path().join("pfx");
    fs::create_dir_all(tmpl.join("drive_c/windows/system32")).unwrap();
    fs::create_dir_all(tmpl.join("dosdevices")).unwrap();
    fs::write(tmpl.join("drive_c/windows/system32/ntdll.dll"), b"ABC").unwrap();
    fs::write(tmpl.join("system.reg"), b"SYSREG").unwrap();
    fs::write(tmpl.join("user.reg"), b"USERREG").unwrap();
    std::os::unix::fs::symlink("../drive_c", tmpl.join("dosdevices/c:")).unwrap();
    std::os::unix::fs::symlink("/", tmpl.join("dosdevices/z:")).unwrap();
    fs::write(tmpl.join(".dolphin-proton-version"), b"old\n").unwrap();
    mark_template_ready(&tmpl, "0.3.0").unwrap();
    assert!(is_template_ready(&tmpl));

    let count = clone_prefix_from_template(&tmpl, &dst).unwrap();
    assert_eq!(count, 5);
    assert_eq!(fs::read_to_string(dst.join("system.reg")).unwrap(), "SYSREG");
    assert_eq!(
        fs::read_link(dst.join("dosdevices/c:")).unwrap(),
        Path::new("../drive_c")
    );
    assert_eq!(fs::read_link(dst.join("dosdevices/z:")).unwrap(), Path::new("/"));
    assert!(!dst.join(".template-ready").exists());
    assert!(!dst.join(".dolphin-proton-version").exists());
}

#[test]
fn cli_warm_template_skips_wineboot_for_fresh_prefixes() {
    let tmp = tempfile::tempdir().unwrap();
    let runner = tmp.path().join("runner");
    let cache = tmp.path().join("cache");
    let log_file = tmp.path().join("calls.log");
    create_fast_boot_stub_runner(&runner);

    let bin = env!("CARGO_BIN_EXE_dolphin-proton");
    let pfx1 = tmp.path().join("pfx1");
    let pfx2 = tmp.path().join("pfx2");
    let pfx3 = tmp.path().join("pfx3");

    // 1. First fresh prefix (cold cache): builds golden template once via wineboot -u, clones into pfx1
    let st1 = Command::new(bin)
        .args(["runinprefix", "cmd", "/c", "exit", "0"])
        .env("DOLPHIN_PROTON_ROOT", &runner)
        .env("DOLPHIN_PROTON_PREFIX_CACHE_DIR", &cache)
        .env("WINEPREFIX", &pfx1)
        .env("TEST_CALL_LOG", &log_file)
        .status()
        .unwrap();
    assert!(st1.success());
    assert!(pfx1.join("system.reg").is_file());
    assert!(pfx1.join("drive_c/windows/system32/d3d11.dll").is_file());
    let log1 = fs::read_to_string(&log_file).unwrap();
    assert_eq!(log1.matches("wineboot -u").count(), 1, "log1:\n{log1}");

    // 2. Second fresh prefix (warm cache): ZERO extra wineboot -u calls!
    let st2 = Command::new(bin)
        .args(["runinprefix", "cmd", "/c", "exit", "0"])
        .env("DOLPHIN_PROTON_ROOT", &runner)
        .env("DOLPHIN_PROTON_PREFIX_CACHE_DIR", &cache)
        .env("WINEPREFIX", &pfx2)
        .env("TEST_CALL_LOG", &log_file)
        .status()
        .unwrap();
    assert!(st2.success());
    assert!(pfx2.join("system.reg").is_file());
    assert!(pfx2.join("dosdevices/c:").symlink_metadata().is_ok());
    assert!(pfx2.join("drive_c/windows/system32/ntdll.dll").is_file());
    assert!(pfx2.join("drive_c/windows/system32/d3d11.dll").is_file());
    assert!(pfx2.join(".dolphin-proton-version").is_file());
    let log2 = fs::read_to_string(&log_file).unwrap();
    assert_eq!(log2.matches("wineboot -u").count(), 1, "log2:\n{log2}");

    // 3. Opt-out runs wineboot -u directly
    let st3 = Command::new(bin)
        .args(["runinprefix", "cmd", "/c", "exit", "0"])
        .env("DOLPHIN_PROTON_ROOT", &runner)
        .env("DOLPHIN_PROTON_PREFIX_CACHE_DIR", &cache)
        .env("DOLPHIN_PROTON_NO_FAST_BOOTSTRAP", "1")
        .env("WINEPREFIX", &pfx3)
        .env("TEST_CALL_LOG", &log_file)
        .status()
        .unwrap();
    assert!(st3.success());
    let log3 = fs::read_to_string(&log_file).unwrap();
    assert_eq!(log3.matches("wineboot -u").count(), 2, "log3:\n{log3}");

    // 4. Existing prefix with stale version stamp takes upgrade wineboot -u (never clobbers user data)
    fs::write(pfx2.join("drive_c/user-save.dat"), b"KEEP_ME").unwrap();
    fs::write(pfx2.join(".dolphin-proton-version"), b"old-version\n").unwrap();
    let st4 = Command::new(bin)
        .args(["runinprefix", "cmd", "/c", "exit", "0"])
        .env("DOLPHIN_PROTON_ROOT", &runner)
        .env("DOLPHIN_PROTON_PREFIX_CACHE_DIR", &cache)
        .env("WINEPREFIX", &pfx2)
        .env("TEST_CALL_LOG", &log_file)
        .status()
        .unwrap();
    assert!(st4.success());
    assert_eq!(
        fs::read_to_string(pfx2.join("drive_c/user-save.dat")).unwrap(),
        "KEEP_ME"
    );
    let log4 = fs::read_to_string(&log_file).unwrap();
    assert_eq!(log4.matches("wineboot -u").count(), 3, "log4:\n{log4}");
}
