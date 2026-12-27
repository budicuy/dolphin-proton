use dolphin_proton::config::{PrefixLayout, load_manifest, resolve_prefix_layout};
use dolphin_proton::doctor::{CheckSeverity, run_doctor};
use dolphin_proton::prefix::{
    acquire_prefix_lock, clone_prefix_from_template, ensure_game_drive_mapping,
    fast_bootstrap_enabled, has_prefix_seed, is_template_ready, mark_template_ready,
    materialize_prefix_from_seed, prefix_needs_wineboot, prune_foreign_runner_symlinks,
    resolve_prefix_template_dir, sync_prefix_dlls, sync_prefix_fonts,
};
use dolphin_proton::runtime::{
    RuntimeEnv, apply_gstreamer_fallback_env, build_runtime_env_with_caps,
    host_gstreamer_decode_ready, is_fsync_available, is_ntsync_available, is_nvidia_gpu_present,
    resolve_proton_log_path, should_use_steam_shim,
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

fn run_wineboot_and_wait(
    wine_bin: &Path,
    wineserver_bin: &Path,
    env: &BTreeMap<String, String>,
) -> Result<(), String> {
    let boot_status = Command::new(wine_bin)
        .args(["wineboot", "-u"])
        .env_clear()
        .envs(env)
        .status()
        .map_err(|err| format!("failed to run wineboot: {err}"))?;
    if !boot_status.success() {
        return Err(format!(
            "wineboot -u exited with status {:?}",
            boot_status.code()
        ));
    }

    let wait_status = Command::new(wineserver_bin)
        .arg("-w")
        .env_clear()
        .envs(env)
        .status()
        .map_err(|err| format!("failed to run wineserver -w after wineboot: {err}"))?;
    if !wait_status.success() {
        return Err(format!(
            "wineserver -w after wineboot exited with status {:?}",
            wait_status.code()
        ));
    }

    Ok(())
}

fn ensure_golden_prefix_template(
    runner_root: &Path,
    template_dir: &Path,
    manifest_version: &str,
    rt: &RuntimeEnv,
) -> Result<(), String> {
    let lock_path = template_dir.with_extension("lock");
    let _tmpl_lock = acquire_prefix_lock(&lock_path)?;
    if is_template_ready(template_dir) {
        return Ok(());
    }

    let parent = template_dir
        .parent()
        .ok_or_else(|| "template directory has no parent".to_string())?;
    fs::create_dir_all(parent).map_err(|err| {
        format!(
            "failed to create template cache dir {}: {err}",
            parent.display()
        )
    })?;

    let file_name = template_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("template");
    let staging_dir = parent.join(format!("{file_name}.building.{}", std::process::id()));
    let _ = fs::remove_dir_all(&staging_dir);
    fs::create_dir_all(&staging_dir).map_err(|err| {
        format!(
            "failed to create template staging dir {}: {err}",
            staging_dir.display()
        )
    })?;

    let tmpl_layout = PrefixLayout {
        compat_data_dir: None,
        wineprefix: staging_dir.clone(),
        lock_file: lock_path.clone(),
    };
    let mut tmpl_env = rt.env.clone();
    tmpl_env.insert(
        "WINEPREFIX".to_string(),
        staging_dir.to_string_lossy().into_owned(),
    );

    let build_res = (|| -> Result<(), String> {
        sync_prefix_fonts(runner_root, &tmpl_layout)?;
        run_wineboot_and_wait(&rt.wine_bin, &rt.wineserver_bin, &tmpl_env)?;
        mark_template_ready(&staging_dir, manifest_version)?;
        Ok(())
    })();

    if let Err(err) = build_res {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    if template_dir.exists() {
        let _ = fs::remove_dir_all(template_dir);
    }
    fs::rename(&staging_dir, template_dir).map_err(|err| {
        let _ = fs::remove_dir_all(&staging_dir);
        format!(
            "failed to finalize prefix template {}: {err}",
            template_dir.display()
        )
    })?;

    Ok(())
}

fn ensure_prefix_ready(
    runner_root: &Path,
    layout: &PrefixLayout,
    manifest_version: &str,
    rt: &RuntimeEnv,
) -> Result<(), String> {
    let _lock = acquire_prefix_lock(&layout.lock_file)?;

    // Fast path:
    //   Tier 0: pure-Rust cold prefix seed (`seed.bin.zlib`) — ZERO `wineboot.exe` even on first run!
    //   Tier 1: CoW golden-template cache (`FICLONE`) — ~5x faster than `wineboot -u`.
    let is_fresh_prefix = !layout.wineprefix.join("system.reg").is_file();
    let mut fast_bootstrapped = false;
    if is_fresh_prefix && fast_bootstrap_enabled(&rt.env) && has_prefix_seed(runner_root) {
        match materialize_prefix_from_seed(runner_root, &layout.wineprefix) {
            Ok(_) => {
                let _ = sync_prefix_fonts(runner_root, layout)?;
                fast_bootstrapped = true;
            }
            Err(err) => {
                eprintln!(
                    "dolphin-proton: warning: pure-Rust prefix seed failed ({err}); falling back"
                );
                let _ = fs::remove_file(layout.wineprefix.join("system.reg"));
            }
        }
    }
    if !fast_bootstrapped
        && is_fresh_prefix
        && fast_bootstrap_enabled(&rt.env)
        && let Some(template_dir) =
            resolve_prefix_template_dir(runner_root, manifest_version, &rt.env)
    {
        match ensure_golden_prefix_template(runner_root, &template_dir, manifest_version, rt)
            .and_then(|()| clone_prefix_from_template(&template_dir, &layout.wineprefix))
        {
            Ok(_) => {
                // Ensure any host font aliases exist without re-triggering wineboot.
                let _ = sync_prefix_fonts(runner_root, layout)?;
                fast_bootstrapped = true;
            }
            Err(err) => {
                eprintln!(
                    "dolphin-proton: warning: fast prefix bootstrap failed ({err}); falling back to wineboot -u"
                );
                let _ = fs::remove_file(layout.wineprefix.join("system.reg"));
            }
        }
    }

    if !fast_bootstrapped {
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
            run_wineboot_and_wait(&rt.wine_bin, &rt.wineserver_bin, &rt.env)?;
        }
    }

    // Copy DX11/DX12 (and opt-in NVAPI) DLLs AFTER bootstrap so wineboot cannot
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

fn maybe_prestart_rust_wineserver(rt: &RuntimeEnv) -> Result<(), String> {
    if !rt.env.contains_key("DOLPHIN_WINESERVER_UPSTREAM") {
        return Ok(());
    }
    // Wine's ntdll (loader.c) checks bin_dir/wineserver before $WINESERVER, so
    // pre-starting dolphin-wineserver after prefix prep guarantees the Rust
    // proxy owns <server_dir>/socket before wine connects.
    let status = Command::new(&rt.wineserver_bin)
        .env_clear()
        .envs(&rt.env)
        .status()
        .map_err(|err| format!("failed to start dolphin-wineserver: {err}"))?;
    match status.code() {
        Some(0) | Some(2) => Ok(()),
        other => Err(format!("dolphin-wineserver exited with status {other:?}")),
    }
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
    let mut rt = build_runtime_env_with_caps(
        runner_root,
        &layout,
        &host_env,
        is_ntsync_available(),
        is_fsync_available(),
        has_bundled_nvidia_nvapi(runner_root),
    );
    apply_gstreamer_fallback_env(
        &mut rt.env,
        runner_root,
        &layout,
        host_gstreamer_decode_ready(),
    );

    let _ = raise_nofile_limit(TARGET_NOFILE_SOFT);

    ensure_prefix_ready(runner_root, &layout, &manifest.version, &rt)?;
    maybe_prestart_rust_wineserver(&rt)?;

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
    let mut rt = build_runtime_env_with_caps(
        runner_root,
        &layout,
        &host_env,
        is_ntsync_available(),
        is_fsync_available(),
        has_bundled_nvidia_nvapi(runner_root),
    );
    apply_gstreamer_fallback_env(
        &mut rt.env,
        runner_root,
        &layout,
        host_gstreamer_decode_ready(),
    );

    let _ = raise_nofile_limit(TARGET_NOFILE_SOFT);

    ensure_prefix_ready(runner_root, &layout, &manifest.version, &rt)?;
    maybe_prestart_rust_wineserver(&rt)?;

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
    if should_use_steam_shim(launch_env, has_steam_shim) {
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
}
