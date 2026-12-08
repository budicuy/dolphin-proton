use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use dolphin_proton::config::resolve_prefix_layout;
use dolphin_proton::rules::RuleEvaluation;
use dolphin_proton::runtime::build_runtime_env_with_sync;

fn create_stub_runner(root: &Path, with_dlls: bool) {
    fs::create_dir_all(root.join("files/bin")).unwrap();
    fs::write(
        root.join("dolphin-native.json"),
        r#"{"schema_version":1,"runner_mode":"native","requires_steamrt":false,"name":"Dolphin Proton","version":"dolphin-proton-11.0-20261125","arch":"x86_64"}"#,
    )
    .unwrap();

    if with_dlls {
        fs::create_dir_all(root.join("files/lib/dxvk/x86_64-windows")).unwrap();
        fs::create_dir_all(root.join("files/lib/vkd3d-proton/x86_64-windows")).unwrap();
        fs::write(
            root.join("files/lib/dxvk/x86_64-windows/d3d11.dll"),
            b"DXVK_D3D11",
        )
        .unwrap();
        fs::write(
            root.join("files/lib/dxvk/x86_64-windows/dxgi.dll"),
            b"DXVK_DXGI",
        )
        .unwrap();
        fs::write(
            root.join("files/lib/vkd3d-proton/x86_64-windows/d3d12.dll"),
            b"VKD3D_12",
        )
        .unwrap();
        fs::write(
            root.join("files/lib/vkd3d-proton/x86_64-windows/d3d12core.dll"),
            b"VKD3D_CORE",
        )
        .unwrap();
    }

    let wine_stub = root.join("files/bin/wine");
    fs::write(
        &wine_stub,
        r#"#!/usr/bin/env bash
set -euo pipefail
echo "wine:$*" >> "$TEST_CALL_LOG"
echo "WINEPREFIX=${WINEPREFIX:-}" >> "$TEST_CALL_LOG"
echo "PROTON_USE_NTSYNC=${PROTON_USE_NTSYNC:-}" >> "$TEST_CALL_LOG"
if [[ "${1:-}" == "wineboot" ]]; then
  exit 0
fi
exit "${TEST_WINE_EXIT:-0}"
"#,
    )
    .unwrap();
    fs::set_permissions(&wine_stub, fs::Permissions::from_mode(0o755)).unwrap();

    let wineserver_stub = root.join("files/bin/wineserver");
    fs::write(
        &wineserver_stub,
        r#"#!/usr/bin/env bash
set -euo pipefail
echo "wineserver:$*" >> "$TEST_CALL_LOG"
"#,
    )
    .unwrap();
    fs::set_permissions(&wineserver_stub, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn build_runtime_env_enables_ntsync_when_device_present_and_respects_opt_out() {
    let runner = Path::new("/opt/dolphin-proton");
    let layout = resolve_prefix_layout(Some(Path::new("/tmp/SHARED")), None).unwrap();

    let mut host_env = BTreeMap::new();
    host_env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
    host_env.insert("WINEDLLOVERRIDES".to_string(), "jsproxy=n,b".to_string());
    host_env.insert("STUB_WINTRUST".to_string(), "1".to_string());
    host_env.insert("PROTON_ENABLE_WAYLAND".to_string(), "1".to_string());
    host_env.insert("PROTON_ENABLE_HDR".to_string(), "1".to_string());
    host_env.insert("__GL_SHADER_DISK_CACHE".to_string(), "1".to_string());
    host_env.insert(
        "__GL_SHADER_DISK_CACHE_PATH".to_string(),
        "/tmp/shaders".to_string(),
    );

    let rt = build_runtime_env_with_sync(runner, &layout, &host_env, true, true, &RuleEvaluation::default());
    assert_eq!(rt.env.get("WINEARCH").map(String::as_str), Some("wow64"));
    assert_eq!(rt.env.get("PROTON_USE_NTSYNC").map(String::as_str), Some("1"));
    assert_eq!(rt.env.get("WINEFSYNC").map(String::as_str), Some("0"));
    assert_eq!(rt.env.get("WINEESYNC").map(String::as_str), Some("0"));
    assert!(
        rt.env
            .get("PATH")
            .unwrap()
            .starts_with("/opt/dolphin-proton/files/bin:")
    );
    let overrides = rt.env.get("WINEDLLOVERRIDES").unwrap();
    assert!(overrides.contains("jsproxy=n,b"));
    assert!(overrides.contains("d3d11=n"));
    assert_eq!(rt.env.get("STUB_WINTRUST").map(String::as_str), Some("1"));
    assert_eq!(
        rt.env.get("PROTON_ENABLE_WAYLAND").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        rt.env.get("PROTON_ENABLE_HDR").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        rt.env.get("__GL_SHADER_DISK_CACHE").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        rt.env
            .get("__GL_SHADER_DISK_CACHE_PATH")
            .map(String::as_str),
        Some("/tmp/shaders")
    );

    // Opt-out via PROTON_NO_NTSYNC=1
    let mut opt_out_env = host_env.clone();
    opt_out_env.insert("PROTON_NO_NTSYNC".to_string(), "1".to_string());
    let rt_opt_out = build_runtime_env_with_sync(runner, &layout, &opt_out_env, true, true, &RuleEvaluation::default());
    assert_eq!(
        rt_opt_out.env.get("PROTON_USE_NTSYNC").map(String::as_str),
        Some("0")
    );
    assert_eq!(
        rt_opt_out.env.get("WINEFSYNC").map(String::as_str),
        Some("1")
    );

    // Unavailable /dev/ntsync
    let rt_no_dev = build_runtime_env_with_sync(runner, &layout, &host_env, false, true, &RuleEvaluation::default());
    assert_eq!(
        rt_no_dev.env.get("PROTON_USE_NTSYNC").map(String::as_str),
        Some("0")
    );
    assert_eq!(
        rt_no_dev.env.get("WINEFSYNC").map(String::as_str),
        Some("1")
    );
}

#[test]
fn cli_waitforexitandrun_runs_stub_wine_and_waits_for_wineserver() {
    let tmp = tempfile::tempdir().unwrap();
    let runner = tmp.path().join("runner");
    let compat = tmp.path().join("SHARED");
    let log_file = tmp.path().join("calls.log");
    create_stub_runner(&runner, true);

    let bin = env!("CARGO_BIN_EXE_dolphin-proton");
    let output = Command::new(bin)
        .args(["waitforexitandrun", "/tmp/fake.exe", "-dx11"])
        .env("DOLPHIN_PROTON_ROOT", &runner)
        .env("STEAM_COMPAT_DATA_PATH", &compat)
        .env("TEST_CALL_LOG", &log_file)
        .env("TEST_WINE_EXIT", "7")
        .output()
        .expect("run dolphin-proton");

    assert_eq!(output.status.code(), Some(7));
    let log = fs::read_to_string(&log_file).unwrap();
    assert!(log.contains("wine:wineboot -u"), "log was:\n{log}");
    assert!(log.contains("wine:/tmp/fake.exe -dx11"), "log was:\n{log}");
    assert!(log.contains("wineserver:-w"), "log was:\n{log}");
    assert!(
        compat
            .join("pfx/drive_c/windows/system32/d3d11.dll")
            .is_file()
    );
}

#[test]
fn cli_version_and_doctor_commands() {
    let tmp = tempfile::tempdir().unwrap();
    let runner = tmp.path().join("runner");
    create_stub_runner(&runner, false);

    let bin = env!("CARGO_BIN_EXE_dolphin-proton");
    let ver_out = Command::new(bin)
        .arg("version")
        .env("DOLPHIN_PROTON_ROOT", &runner)
        .output()
        .expect("run version");
    assert!(ver_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&ver_out.stdout).trim(),
        "dolphin-proton-11.0-20261125"
    );

    let doc_out = Command::new(bin)
        .arg("doctor")
        .env("DOLPHIN_PROTON_ROOT", &runner)
        .output()
        .expect("run doctor");
    assert!(!doc_out.status.success());
    let doc_text = format!(
        "{}{}",
        String::from_utf8_lossy(&doc_out.stdout),
        String::from_utf8_lossy(&doc_out.stderr)
    );
    assert!(doc_text.contains("FAIL"), "doctor output:\n{doc_text}");
}

#[test]
fn cli_proton_log_captures_stdout_and_stderr_into_log_file() {
    let tmp = tempfile::tempdir().unwrap();
    let runner = tmp.path().join("runner");
    let compat = tmp.path().join("SHARED");
    let log_dir = tmp.path().join("proton-logs");
    let call_log = tmp.path().join("calls.log");
    create_stub_runner(&runner, true);

    // Override wine stub to emit stdout & stderr when launching the game
    let wine_stub = runner.join("files/bin/wine");
    fs::write(
        &wine_stub,
        r#"#!/usr/bin/env bash
set -euo pipefail
echo "wine:$*" >> "$TEST_CALL_LOG"
if [[ "${1:-}" == "wineboot" ]]; then
  exit 0
fi
echo "STDOUT_GAME_LINE DXVK_LOG_LEVEL=${DXVK_LOG_LEVEL:-}"
echo "STDERR_GAME_LINE VKD3D_DEBUG=${VKD3D_DEBUG:-}" >&2
"#,
    )
    .unwrap();
    fs::set_permissions(&wine_stub, fs::Permissions::from_mode(0o755)).unwrap();

    let bin = env!("CARGO_BIN_EXE_dolphin-proton");
    let status = Command::new(bin)
        .args(["waitforexitandrun", "/games/MyGame/MyGame-Win64-Shipping.exe"])
        .env("DOLPHIN_PROTON_ROOT", &runner)
        .env("STEAM_COMPAT_DATA_PATH", &compat)
        .env("TEST_CALL_LOG", &call_log)
        .env("PROTON_LOG", "1")
        .env("PROTON_LOG_DIR", &log_dir)
        .status()
        .expect("run dolphin-proton with PROTON_LOG=1");
    assert!(status.success());

    let proton_log = log_dir.join("dolphin-proton-MyGame-Win64-Shipping.log");
    assert!(proton_log.is_file(), "expected {}", proton_log.display());
    let contents = fs::read_to_string(&proton_log).unwrap();
    assert!(contents.contains("Dolphin Proton: dolphin-proton-11.0-20261125"));
    assert!(contents.contains("STDOUT_GAME_LINE DXVK_LOG_LEVEL=info"));
    assert!(contents.contains("STDERR_GAME_LINE VKD3D_DEBUG=warn"));
}

#[test]
fn cli_forwards_sigterm_to_child_and_kills_wineserver_to_prevent_zombies() {
    let tmp = tempfile::tempdir().unwrap();
    let runner = tmp.path().join("runner");
    let compat = tmp.path().join("SHARED");
    let call_log = tmp.path().join("calls.log");
    let ready_flag = tmp.path().join("wine.ready");
    create_stub_runner(&runner, true);

    let wine_stub = runner.join("files/bin/wine");
    fs::write(
        &wine_stub,
        r#"#!/usr/bin/env bash
set -euo pipefail
echo "wine:$*" >> "$TEST_CALL_LOG"
if [[ "${1:-}" == "wineboot" ]]; then
  exit 0
fi
trap 'echo "child_got_sigterm" >> "$TEST_CALL_LOG"; exit 143' TERM
touch "$TEST_READY_FLAG"
sleep 15 &
wait $!
"#,
    )
    .unwrap();
    fs::set_permissions(&wine_stub, fs::Permissions::from_mode(0o755)).unwrap();

    let bin = env!("CARGO_BIN_EXE_dolphin-proton");
    let mut child = Command::new(bin)
        .args(["waitforexitandrun", "/tmp/long-running.exe"])
        .env("DOLPHIN_PROTON_ROOT", &runner)
        .env("STEAM_COMPAT_DATA_PATH", &compat)
        .env("TEST_CALL_LOG", &call_log)
        .env("TEST_READY_FLAG", &ready_flag)
        .spawn()
        .expect("spawn dolphin-proton");

    // Wait up to 3s for stub wine process to start and arm its TERM trap
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while !ready_flag.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(ready_flag.exists(), "wine stub did not start in time");

    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }

    let status = child.wait().expect("wait for dolphin-proton");
    assert_eq!(status.code(), Some(128 + libc::SIGTERM));

    let log = fs::read_to_string(&call_log).unwrap();
    assert!(log.contains("child_got_sigterm"), "log was:\n{log}");
    assert!(log.contains("wineserver:-k"), "log was:\n{log}");
}

#[test]
fn cli_env_clear_prevents_sanitized_steam_runtime_ld_library_path_leak() {
    let tmp = tempfile::tempdir().unwrap();
    let runner = tmp.path().join("runner");
    let compat = tmp.path().join("SHARED");
    let call_log = tmp.path().join("calls.log");
    create_stub_runner(&runner, true);

    let wine_stub = runner.join("files/bin/wine");
    fs::write(
        &wine_stub,
        r#"#!/usr/bin/env bash
set -euo pipefail
echo "wine:$*" >> "$TEST_CALL_LOG"
echo "LD_LIBRARY_PATH=${LD_LIBRARY_PATH:-<UNSET>}" >> "$TEST_CALL_LOG"
echo "CUSTOM_HOST_MARKER=${CUSTOM_HOST_MARKER:-<UNSET>}" >> "$TEST_CALL_LOG"
if [[ "${1:-}" == "wineboot" ]]; then
  exit 0
fi
exit 0
"#,
    )
    .unwrap();
    fs::set_permissions(&wine_stub, fs::Permissions::from_mode(0o755)).unwrap();

    let bin = env!("CARGO_BIN_EXE_dolphin-proton");
    let output = Command::new(bin)
        .args(["run", "/tmp/fake.exe"])
        .env("DOLPHIN_PROTON_ROOT", &runner)
        .env("STEAM_COMPAT_DATA_PATH", &compat)
        .env("TEST_CALL_LOG", &call_log)
        .env(
            "LD_LIBRARY_PATH",
            "/home/test/.local/share/Steam/ubuntu12_32/steam-runtime/lib/x86_64-linux-gnu",
        )
        .env_remove("SYSTEM_LD_LIBRARY_PATH")
        .env("CUSTOM_HOST_MARKER", "keep-me")
        .output()
        .expect("run dolphin-proton");

    assert!(
        output.status.success(),
        "dolphin-proton failed with status {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let log = fs::read_to_string(&call_log).unwrap();
    assert!(log.contains("wine:/tmp/fake.exe"), "log was:\n{log}");
    assert!(log.contains("LD_LIBRARY_PATH=<UNSET>"), "log was:\n{log}");
    assert!(
        !log.contains("steam-runtime"),
        "sanitized steam-runtime LD_LIBRARY_PATH leaked to child process:\n{log}"
    );
    assert!(
        log.contains("CUSTOM_HOST_MARKER=keep-me"),
        "log was:\n{log}"
    );
}
