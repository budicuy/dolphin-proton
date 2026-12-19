use dolphin_proton::config::{PrefixLayout, load_manifest, resolve_prefix_layout};
use dolphin_proton::doctor::{CheckSeverity, run_doctor};
use dolphin_proton::prefix::{
    acquire_prefix_lock, ensure_game_drive_mapping, prefix_needs_wineboot,
    prune_foreign_runner_symlinks, sync_prefix_dlls, sync_prefix_fonts,
};
use dolphin_proton::rules::{
    RuleEvaluation, apply_ensure_files, apply_prefix_symlinks, evaluate_rules, load_rules,
    should_use_steam_shim,
};
use dolphin_proton::runtime::{
    RuntimeEnv, build_runtime_env_with_caps, is_fsync_available, is_ntsync_available,
    is_nvidia_gpu_present, resolve_proton_log_path,
};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};

/// Target soft `RLIMIT_NOFILE` ceiling so `WINEESYNC=1` does not hit `EMFILE`
/// on distros that default to a 1024 soft file-descriptor limit.
const TARGET_NOFILE_SOFT: libc::rlim_t = 524_288;

static ACTIVE_CHILD_PID: AtomicI32 = AtomicI32::new(0);
static RECEIVED_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn handle_termination_signal(sig: libc::c_int) {
    RECEIVED_SIGNAL.store(sig, Ordering::SeqCst);
    let pid = ACTIVE_CHILD_PID.load(Ordering::SeqCst);
    if pid > 0 {
        unsafe {
            libc::kill(pid, sig);
        }
    }
}

fn install_signal_handlers() {
    RECEIVED_SIGNAL.store(0, Ordering::SeqCst);
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_termination_signal as *const () as usize;
        sa.sa_flags = 0;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

fn has_bundled_nvidia_nvapi(runner_root: &Path) -> bool {
    is_nvidia_gpu_present()
        && runner_root
            .join("files/lib/nvapi/x86_64-windows/nvapi64.dll")
            .is_file()
}

fn spawn_and_wait_with_signal_cleanup(
    cmd: &mut Command,
    wine_bin: &Path,
    wineserver_bin: &Path,
    env: &BTreeMap<String, String>,
    wait_for_exit: bool,
) -> Result<i32, String> {
    install_signal_handlers();

    let mut child = cmd
        .spawn()
        .map_err(|err| format!("failed to execute {}: {err}", wine_bin.display()))?;

    let pid = child.id() as i32;
    ACTIVE_CHILD_PID.store(pid, Ordering::SeqCst);
    let early_sig = RECEIVED_SIGNAL.load(Ordering::SeqCst);
    if early_sig != 0 {
        unsafe {
            libc::kill(pid, early_sig);
        }
    }

    let status = loop {
        match child.wait() {
            Ok(st) => break st,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                ACTIVE_CHILD_PID.store(0, Ordering::SeqCst);
                return Err(format!("failed to wait for {}: {err}", wine_bin.display()));
            }
        }
    };
    ACTIVE_CHILD_PID.store(0, Ordering::SeqCst);

    let sig = RECEIVED_SIGNAL.load(Ordering::SeqCst);
    if sig != 0 {
        let _ = Command::new(wineserver_bin)
            .arg("-k")
            .env_clear()
            .envs(env)
            .status();
        return Ok(128 + sig);
    }

    if wait_for_exit {
        let _ = Command::new(wineserver_bin)
            .arg("-w")
            .env_clear()
            .envs(env)
            .status();
    }

    Ok(status.code().unwrap_or(1))
}

fn raise_nofile_limit(target_soft: libc::rlim_t) -> Option<libc::rlim_t> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return None;
    }

    let desired = target_soft.min(lim.rlim_max);
    if lim.rlim_cur < desired {
        lim.rlim_cur = desired;
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) } == 0 {
            return Some(desired);
        }
    }

    Some(lim.rlim_cur)
}

fn resolve_runner_root() -> Result<PathBuf, String> {
    if let Ok(override_root) = env::var("DOLPHIN_PROTON_ROOT")
        && !override_root.trim().is_empty()
    {
        return Ok(PathBuf::from(override_root));
    }

    let exe = env::current_exe()
        .map_err(|err| format!("failed to resolve current executable path: {err}"))?;
    exe.parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "executable has no parent directory".to_string())
}

fn unix_to_wine_path(unix_path: &str) -> String {
    let normalized = unix_path.replace('/', "\\");
    if normalized.starts_with('\\') {
        format!("Z:{normalized}")
    } else {
        format!("Z:\\{normalized}")
    }
}

fn wine_to_unix_path(wine_path: &str) -> String {
    let trimmed = wine_path.trim();
    let without_drive = trimmed
        .strip_prefix("Z:")
        .or_else(|| trimmed.strip_prefix("z:"))
        .unwrap_or(trimmed);
    without_drive.replace('\\', "/")
}

fn ensure_prefix_ready(
    runner_root: &Path,
    layout: &PrefixLayout,
    manifest_version: &str,
    rt: &RuntimeEnv,
) -> Result<(), String> {
    let _lock = acquire_prefix_lock(&layout.lock_file)?;

    // Populate drive_c/windows/Fonts BEFORE wineboot -u so Wine registers the core
    // TrueType fonts (tahoma, arial, segoeui, etc.) in the prefix registry on first
    // boot and prevents Chromium/CEF/WebView2 infinite font-fallback recursion
    // (`uisettings2_get_TextScaleFactor` stack overflow).
    let fonts_linked = sync_prefix_fonts(runner_root, layout)?;
    let needs_boot =
        prefix_needs_wineboot(runner_root, layout, manifest_version) || fonts_linked > 0;

    if needs_boot {
        // Remove stale symlinks left behind by foreign Proton/Wine builds (e.g. GE-Proton)
        // before wineboot so wineboot/explorer load our matching Wine binaries cleanly.
        prune_foreign_runner_symlinks(runner_root, &layout.wineprefix)?;

        let boot_status = Command::new(&rt.wine_bin)
            .args(["wineboot", "-u"])
            .env_clear()
            .envs(&rt.env)
            .status()
            .map_err(|err| format!("failed to run wineboot: {err}"))?;
        if !boot_status.success() {
            return Err(format!(
                "wineboot -u exited with status {:?}",
                boot_status.code()
            ));
        }

        let wait_status = Command::new(&rt.wineserver_bin)
            .arg("-w")
            .env_clear()
            .envs(&rt.env)
            .status()
            .map_err(|err| format!("failed to run wineserver -w after wineboot: {err}"))?;
        if !wait_status.success() {
            return Err(format!(
                "wineserver -w after wineboot exited with status {:?}",
                wait_status.code()
            ));
        }
    }

    // Copy DX11/DX12 (and opt-in NVAPI) DLLs AFTER wineboot so wineboot cannot
    // overwrite them with Wine builtin stubs, and stamp version only on success.
    let _report = sync_prefix_dlls(
        runner_root,
        layout,
        manifest_version,
        rt.nvapi_enabled,
    )?;

    for key in [
        "DXVK_SHADER_CACHE_PATH",
        "DXVK_STATE_CACHE_PATH",
        "VKD3D_SHADER_CACHE_PATH",
        "__GL_SHADER_DISK_CACHE_PATH",
        "MESA_SHADER_CACHE_DIR",
    ] {
        if let Some(dir) = rt.env.get(key).filter(|s| !s.is_empty()) {
            let _ = std::fs::create_dir_all(dir);
        }
    }

    Ok(())
}

fn run_in_prefix(runner_root: &Path, args: &[String]) -> Result<i32, String> {
    let exe = args
        .first()
        .ok_or_else(|| "missing target executable argument".to_string())?;
    let exe_args = &args[1..];

    let manifest = load_manifest(runner_root)?;
    let compat_env = env::var_os("STEAM_COMPAT_DATA_PATH").map(PathBuf::from);
    let prefix_env = env::var_os("WINEPREFIX").map(PathBuf::from);
    let layout = resolve_prefix_layout(compat_env.as_deref(), prefix_env.as_deref())?;

    let host_env: BTreeMap<String, String> = env::vars().collect();
    let rt = build_runtime_env_with_caps(
        runner_root,
        &layout,
        &host_env,
        is_ntsync_available(),
        is_fsync_available(),
        has_bundled_nvidia_nvapi(runner_root),
        &RuleEvaluation::default(),
    );

    let _ = raise_nofile_limit(TARGET_NOFILE_SOFT);

    ensure_prefix_ready(runner_root, &layout, &manifest.version, &rt)?;

    let mut cmd = Command::new(&rt.wine_bin);
    cmd.arg(exe).args(exe_args).env_clear().envs(&rt.env);

    spawn_and_wait_with_signal_cleanup(&mut cmd, &rt.wine_bin, &rt.wineserver_bin, &rt.env, false)
}

fn attach_proton_log_file(
    cmd: &mut Command,
    log_path: &Path,
    version: &str,
    exe: &str,
    rt: &RuntimeEnv,
) -> Result<(), String> {
    if let Some(parent) = log_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "failed to create PROTON_LOG directory {}: {err}",
                parent.display()
            )
        })?;
    }

    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(log_path)
        .map_err(|err| format!("failed to open PROTON_LOG file {}: {err}", log_path.display()))?;

    let _ = writeln!(
        file,
        "======================\nDolphin Proton: {version}\nExecutable: {exe}\nWINEPREFIX: {}\nNVAPI: {}\nNTSYNC: {} | FSYNC: {} | ESYNC: {}\n======================",
        rt.env.get("WINEPREFIX").map(String::as_str).unwrap_or(""),
        if rt.nvapi_enabled { "enabled" } else { "disabled" },
        rt.env.get("PROTON_USE_NTSYNC").map(String::as_str).unwrap_or("0"),
        rt.env.get("WINEFSYNC").map(String::as_str).unwrap_or("0"),
        rt.env.get("WINEESYNC").map(String::as_str).unwrap_or("0"),
    );

    let stderr_file = file
        .try_clone()
        .map_err(|err| format!("failed to clone PROTON_LOG handle: {err}"))?;
    cmd.stdout(Stdio::from(file)).stderr(Stdio::from(stderr_file));
    Ok(())
}

fn resolve_active_user(host_env: &BTreeMap<String, String>) -> Option<&str> {
    host_env
        .get("USER")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            host_env
                .get("LOGNAME")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
        })
}

fn run_launch(runner_root: &Path, wait_for_exit: bool, args: &[String]) -> Result<i32, String> {
    let exe = args
        .first()
        .ok_or_else(|| "missing target executable argument".to_string())?;
    let exe_args = &args[1..];

    let manifest = load_manifest(runner_root)?;
    let compat_env = env::var_os("STEAM_COMPAT_DATA_PATH").map(PathBuf::from);
    let prefix_env = env::var_os("WINEPREFIX").map(PathBuf::from);
    let layout = resolve_prefix_layout(compat_env.as_deref(), prefix_env.as_deref())?;

    let host_env: BTreeMap<String, String> = env::vars().collect();
    let loaded_rules = load_rules(&host_env);
    for warn in &loaded_rules.warnings {
        eprintln!("dolphin-proton: warning: {warn}");
    }
    let rule_eval = evaluate_rules(&loaded_rules.rules, exe, &host_env);

    let rt = build_runtime_env_with_caps(
        runner_root,
        &layout,
        &host_env,
        is_ntsync_available(),
        is_fsync_available(),
        has_bundled_nvidia_nvapi(runner_root),
        &rule_eval,
    );

    let _ = raise_nofile_limit(TARGET_NOFILE_SOFT);

    ensure_prefix_ready(runner_root, &layout, &manifest.version, &rt)?;

    if let Some(exe_dir) = Path::new(exe).parent() {
        let _ = apply_ensure_files(exe_dir, &rule_eval.ensure_files);
    }
    let _ = apply_prefix_symlinks(
        &layout.wineprefix,
        &rule_eval.prefix_symlinks,
        resolve_active_user(&host_env),
    );

    let launch_exe = match ensure_game_drive_mapping(&layout.wineprefix, Path::new(exe)) {
        Ok(Some(dos_path)) => dos_path,
        Ok(None) => exe.clone(),
        Err(err) => {
            eprintln!("dolphin-proton: warning: failed to map game drive for {exe}: {err}");
            exe.clone()
        }
    };

    let launch_env = &rt.env;
    let has_steam_shim = layout
        .wineprefix
        .join("drive_c/windows/system32/steam.exe")
        .is_file();

    let mut cmd = Command::new(&rt.wine_bin);
    if should_use_steam_shim(&rule_eval, launch_env, has_steam_shim) {
        cmd.arg("C:\\windows\\system32\\steam.exe");
    }
    cmd.arg(&launch_exe)
        .args(exe_args)
        .env_clear()
        .envs(launch_env);

    if let Some(log_path) = resolve_proton_log_path(launch_env, exe) {
        attach_proton_log_file(&mut cmd, &log_path, &manifest.version, exe, &rt)?;
    }

    spawn_and_wait_with_signal_cleanup(
        &mut cmd,
        &rt.wine_bin,
        &rt.wineserver_bin,
        launch_env,
        wait_for_exit,
    )
}

fn exit_code_from_i32(code: i32) -> ExitCode {
    ExitCode::from((code & 0xff) as u8)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(verb) = args.first().map(String::as_str) else {
        eprintln!(
            "Usage: proton <waitforexitandrun|run|runinprefix|doctor|version|getcompatpath|getnativepath> [args...]"
        );
        return ExitCode::from(2);
    };

    let runner_root = match resolve_runner_root() {
        Ok(p) => p,
        Err(err) => {
            eprintln!("dolphin-proton: {err}");
            return ExitCode::from(1);
        }
    };

    match verb {
        "version" => match load_manifest(&runner_root) {
            Ok(m) => {
                println!("{}", m.version);
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("dolphin-proton: {err}");
                ExitCode::from(1)
            }
        },
        "doctor" => {
            let checks = run_doctor(&runner_root);
            let mut failed = false;
            for c in checks {
                let tag = match c.severity {
                    CheckSeverity::Ok => "OK",
                    CheckSeverity::Warn => "WARN",
                    CheckSeverity::Fail => {
                        failed = true;
                        "FAIL"
                    }
                };
                println!("[{tag}] {}: {}", c.name, c.detail);
            }
            if failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        "getcompatpath" => match args.get(1) {
            Some(path) => {
                println!("{}", unix_to_wine_path(path));
                ExitCode::SUCCESS
            }
            None => {
                eprintln!("Usage: proton getcompatpath <unix-path>");
                ExitCode::from(2)
            }
        },
        "getnativepath" => match args.get(1) {
            Some(path) => {
                println!("{}", wine_to_unix_path(path));
                ExitCode::SUCCESS
            }
            None => {
                eprintln!("Usage: proton getnativepath <wine-path>");
                ExitCode::from(2)
            }
        },
        "waitforexitandrun" => match run_launch(&runner_root, true, &args[1..]) {
            Ok(code) => exit_code_from_i32(code),
            Err(err) => {
                eprintln!("dolphin-proton: {err}");
                ExitCode::from(1)
            }
        },
        "run" => match run_launch(&runner_root, false, &args[1..]) {
            Ok(code) => exit_code_from_i32(code),
            Err(err) => {
                eprintln!("dolphin-proton: {err}");
                ExitCode::from(1)
            }
        },
        "runinprefix" => match run_in_prefix(&runner_root, &args[1..]) {
            Ok(code) => exit_code_from_i32(code),
            Err(err) => {
                eprintln!("dolphin-proton: {err}");
                ExitCode::from(1)
            }
        },
        other => {
            eprintln!("dolphin-proton: unknown verb '{other}'");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_code_from_i32_preserves_low_8_bits() {
        assert_eq!(exit_code_from_i32(0), ExitCode::from(0));
        assert_eq!(exit_code_from_i32(258), ExitCode::from(2));
        assert_eq!(exit_code_from_i32(-1), ExitCode::from(255));
    }

    #[test]
    fn resolve_active_user_prefers_user_then_logname_and_trims() {
        let mut env = BTreeMap::new();
        assert_eq!(resolve_active_user(&env), None);

        env.insert("LOGNAME".to_string(), "  fallback_user  ".to_string());
        assert_eq!(resolve_active_user(&env), Some("fallback_user"));

        env.insert("USER".to_string(), "   ".to_string());
        assert_eq!(resolve_active_user(&env), Some("fallback_user"));

        env.insert("USER".to_string(), "  budicuy \t".to_string());
        assert_eq!(resolve_active_user(&env), Some("budicuy"));

        let mut blank_env = BTreeMap::new();
        blank_env.insert("USER".to_string(), "".to_string());
        blank_env.insert("LOGNAME".to_string(), "  \n ".to_string());
        assert_eq!(resolve_active_user(&blank_env), None);
    }
}
