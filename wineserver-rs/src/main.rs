use std::env;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio, exit};
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use wineserver_rs::proxy::{ProxyConfig, ProxyServer, SHUTDOWN_FLAG, bind_proxy_socket};
use wineserver_rs::server_dir::{
    LockAcquisition, PROXY_LOCK_NAME, SERVER_LOCK_NAME, SERVER_SOCKET_NAME, UPSTREAM_SOCKET_NAME,
    acquire_server_lock_resilient, is_lock_held, kill_lock_owner, prepare_server_dir,
    resolve_wineprefix, try_acquire_lock, wait_for_lock,
};
use wineserver_rs::standalone::{StandaloneConfig, StandaloneServer, bind_standalone_socket};
use wineserver_rs::wire::{create_pipe_cloexec, read_exact_fd, write_all_fd};

struct CliArgs {
    debug_level: i32,
    foreground: bool,
    kill: Option<Option<i32>>,
    persistent: Option<Option<u64>>,
    wait: bool,
    version: bool,
    help: bool,
    standalone: bool,
    upstream: Option<PathBuf>,
    stats_file: Option<PathBuf>,
}

fn print_usage(prog: &str) {
    println!(
        "Usage: {prog} [options]\n\n\
         Options:\n\
            -d[n], --debug[=n]       set debug level to n or +1 if n not specified\n\
            -f,    --foreground      remain in the foreground for debugging\n\
            -h,    --help            display this help message\n\
            -k[n], --kill[=n]        kill the current wineserver, optionally with signal n\n\
            -p[n], --persistent[=n]  make server persistent, optionally for n seconds\n\
            -v,    --version         display version information and exit\n\
            -w,    --wait            wait until the current wineserver terminates\n\
                   --standalone      run native standalone Rust wineserver (Wave 3A)\n\
                   --upstream <path> path to upstream Wine C wineserver binary\n\
                   --stats-file <p>  write opcode frequency histogram JSON on exit\n"
    );
}

fn parse_args() -> Result<CliArgs, String> {
    let mut args = CliArgs {
        debug_level: 0,
        foreground: false,
        kill: None,
        persistent: None,
        wait: false,
        version: false,
        help: false,
        standalone: env::var("DOLPHIN_WINESERVER_STANDALONE")
            .ok()
            .as_deref()
            == Some("1"),
        upstream: None,
        stats_file: None,
    };

    let raw: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    while i < raw.len() {
        let arg = &raw[i];
        if arg == "--" {
            break;
        }
        if let Some(rest) = arg.strip_prefix("--") {
            let (name, val) = match rest.split_once('=') {
                Some((k, v)) => (k, Some(v.to_string())),
                None => (rest, None),
            };
            match name {
                "help" => args.help = true,
                "version" => args.version = true,
                "foreground" => args.foreground = true,
                "wait" => args.wait = true,
                "standalone" => args.standalone = true,
                "debug" => {
                    if let Some(v) = val {
                        args.debug_level = v.parse().map_err(|_| format!("invalid --debug={v}"))?;
                    } else {
                        args.debug_level += 1;
                    }
                }
                "kill" => {
                    let sig = match val {
                        Some(v) => Some(v.parse().map_err(|_| format!("invalid --kill={v}"))?),
                        None => None,
                    };
                    args.kill = Some(sig);
                }
                "persistent" => {
                    let secs = match val {
                        Some(v) => {
                            Some(v.parse().map_err(|_| format!("invalid --persistent={v}"))?)
                        }
                        None => None,
                    };
                    args.persistent = Some(secs);
                }
                "upstream" => {
                    let v = match val {
                        Some(v) => v,
                        None => {
                            i += 1;
                            raw.get(i)
                                .cloned()
                                .ok_or_else(|| "missing value for --upstream".to_string())?
                        }
                    };
                    args.upstream = Some(PathBuf::from(v));
                }
                "stats-file" => {
                    let v = match val {
                        Some(v) => v,
                        None => {
                            i += 1;
                            raw.get(i)
                                .cloned()
                                .ok_or_else(|| "missing value for --stats-file".to_string())?
                        }
                    };
                    args.stats_file = Some(PathBuf::from(v));
                }
                _ => return Err(format!("unknown option: {arg}")),
            }
        } else if let Some(short) = arg.strip_prefix('-') {
            for (idx, ch) in short.char_indices() {
                let tail = &short[idx + ch.len_utf8()..];
                match ch {
                    'h' => args.help = true,
                    'v' => args.version = true,
                    'f' => args.foreground = true,
                    'w' => args.wait = true,
                    'd' => {
                        if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
                            args.debug_level = tail
                                .parse()
                                .map_err(|_| format!("invalid -d{tail}"))?;
                            break;
                        }
                        args.debug_level += 1;
                    }
                    'k' => {
                        if !tail.is_empty() {
                            let sig = tail
                                .parse()
                                .map_err(|_| format!("invalid -k{tail}"))?;
                            args.kill = Some(Some(sig));
                            break;
                        }
                        args.kill = Some(None);
                    }
                    'p' => {
                        if !tail.is_empty() {
                            let secs = tail
                                .parse()
                                .map_err(|_| format!("invalid -p{tail}"))?;
                            args.persistent = Some(Some(secs));
                            break;
                        }
                        args.persistent = Some(None);
                    }
                    _ => return Err(format!("unknown option: -{ch}")),
                }
            }
        }
        i += 1;
    }
    Ok(args)
}

extern "C" fn handle_shutdown_sig(_sig: libc::c_int) {
    SHUTDOWN_FLAG.store(true, Ordering::SeqCst);
}

fn setup_signals() {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        libc::signal(libc::SIGTERM, handle_shutdown_sig as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, handle_shutdown_sig as *const () as libc::sighandler_t);
        libc::signal(libc::SIGHUP, handle_shutdown_sig as *const () as libc::sighandler_t);
    }
}

fn raise_nofile_limit() {
    let mut rlimit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlimit) == 0 {
            rlimit.rlim_cur = rlimit.rlim_max;
            let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &rlimit);
        }
    }
}

fn resolve_upstream_bin(cli_upstream: Option<PathBuf>) -> io::Result<PathBuf> {
    if let Some(p) = cli_upstream {
        return Ok(p);
    }
    if let Ok(p) = env::var("DOLPHIN_WINESERVER_UPSTREAM")
        && !p.is_empty()
    {
        return Ok(PathBuf::from(p));
    }
    let exe = env::current_exe()?;
    if let Some(dir) = exe.parent() {
        let sibling = dir.join("wineserver");
        if sibling.is_file() {
            return Ok(sibling);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "upstream wineserver not found (set --upstream or DOLPHIN_WINESERVER_UPSTREAM)",
    ))
}

fn spawn_upstream_foreground(
    upstream_bin: &Path,
    persistent: Option<Option<u64>>,
    debug_level: i32,
) -> io::Result<Child> {
    let mut cmd = Command::new(upstream_bin);
    // Keep upstream C wineserver as a direct child of dolphin-wineserver so Linux
    // Yama (ptrace_scope = 1) honors Wine's prctl(PR_SET_PTRACER, dolphin_wineserver_pid).
    cmd.arg("-f");
    if let Some(secs_opt) = persistent {
        match secs_opt {
            Some(secs) => {
                cmd.arg(format!("-p{secs}"));
            }
            None => {
                cmd.arg("-p");
            }
        }
    }
    if debug_level > 1 {
        cmd.arg(format!("-d{}", debug_level - 1));
    }
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::inherit());
    cmd.spawn()
}

fn terminate_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn wait_for_upstream_ready(
    child: &mut Child,
    lock_path: &Path,
    sock_path: &Path,
) -> io::Result<Option<File>> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            if status.code() == Some(2) {
                return Ok(None);
            }
            return Err(io::Error::other(format!(
                "upstream wineserver exited prematurely with {status}"
            )));
        }
        if let Ok(meta) = fs::symlink_metadata(sock_path)
            && (meta.mode() & 0o777) == 0o600
            && let Ok(lock_file) = OpenOptions::new().read(true).write(true).open(lock_path)
            && is_lock_held(&lock_file).unwrap_or(false)
        {
            return Ok(Some(lock_file));
        }
        thread::sleep(Duration::from_millis(2));
    }
    terminate_child(child);
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "timed out waiting for upstream wineserver socket",
    ))
}

fn setup_signals_standalone() {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

fn socket_is_alive(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    if !path.exists() {
        return false;
    }
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let raw = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        return false;
    }
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = cpath.as_bytes_with_nul();
    if bytes.len() > addr.sun_path.len() {
        unsafe { libc::close(raw) };
        return false;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            addr.sun_path.as_mut_ptr() as *mut u8,
            bytes.len(),
        );
    }
    let slen = (std::mem::size_of::<libc::sa_family_t>() + bytes.len()) as libc::socklen_t;
    let ret = unsafe {
        libc::connect(
            raw,
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            slen,
        )
    };
    unsafe { libc::close(raw) };
    ret == 0
}

fn run_standalone_body(
    prefix: PathBuf,
    server_dir: PathBuf,
    persistent: Option<Option<u64>>,
    debug_level: i32,
    stats_file: Option<PathBuf>,
    sync_write: Option<OwnedFd>,
) -> io::Result<i32> {
    let lock_path = server_dir.join(SERVER_LOCK_NAME);
    let sock_path = server_dir.join(SERVER_SOCKET_NAME);
    let _server_lock = match acquire_server_lock_resilient(&lock_path)? {
        LockAcquisition::Locked(f) => Some(f),
        LockAcquisition::AlreadyHeld => return Ok(2),
        LockAcquisition::NoLockFsFallback => {
            if socket_is_alive(&sock_path) {
                return Ok(2);
            }
            None
        }
    };

    let (listener, listener_ino) = bind_standalone_socket(&sock_path)?;
    let config = StandaloneConfig {
        prefix,
        server_dir,
        debug_level,
        persistent,
        stats_file,
        winearch: env::var("WINEARCH").ok(),
        no_ntsync: env::var("PROTON_NO_NTSYNC").ok().as_deref() == Some("1"),
        no_fsync: env::var("WINEFSYNC").ok().as_deref() == Some("0"),
    };
    let mut server = StandaloneServer::new(config, listener, listener_ino)?;

    if let Some(sync_fd) = sync_write {
        let _ = write_all_fd(sync_fd.as_raw_fd(), &[0u8]);
        drop(sync_fd);
    }

    server.run()?;
    Ok(0)
}

fn run_standalone_daemon(args: CliArgs) -> io::Result<i32> {
    let prefix = resolve_wineprefix()?;
    let server_dir = prepare_server_dir(&prefix)?;
    let stats_file = args.stats_file.or_else(|| {
        env::var("DOLPHIN_WINESERVER_STATS")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    });

    if !args.foreground {
        let (sync_r, sync_w) = create_pipe_cloexec()?;
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(io::Error::last_os_error());
        }
        if pid > 0 {
            drop(sync_w);
            let mut byte = [0u8; 1];
            if read_exact_fd(sync_r.as_raw_fd(), &mut byte).unwrap_or(false) {
                return Ok(0);
            }
            let mut status: libc::c_int = 0;
            unsafe {
                libc::waitpid(pid, &mut status, 0);
            }
            if libc::WIFEXITED(status) {
                return Ok(libc::WEXITSTATUS(status));
            }
            return Ok(1);
        }

        drop(sync_r);
        unsafe {
            libc::setsid();
        }
        let devnull = unsafe {
            let p = c"/dev/null".as_ptr();
            libc::open(p, libc::O_RDWR)
        };
        if devnull >= 0 {
            unsafe {
                libc::dup2(devnull, 0);
                libc::dup2(devnull, 1);
                if devnull > 2 {
                    libc::close(devnull);
                }
            }
        }
        return run_standalone_body(
            prefix,
            server_dir,
            args.persistent,
            args.debug_level,
            stats_file,
            Some(sync_w),
        );
    }

    run_standalone_body(
        prefix,
        server_dir,
        args.persistent,
        args.debug_level,
        stats_file,
        None,
    )
}

fn run_daemon(args: CliArgs) -> io::Result<i32> {
    let prefix = resolve_wineprefix()?;
    let server_dir = prepare_server_dir(&prefix)?;
    let upstream_bin = resolve_upstream_bin(args.upstream)?;
    if !upstream_bin.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("upstream wineserver missing: {}", upstream_bin.display()),
        ));
    }
    let stats_file = args.stats_file.or_else(|| {
        env::var("DOLPHIN_WINESERVER_STATS")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    });

    if !args.foreground {
        let (sync_r, sync_w) = create_pipe_cloexec()?;
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(io::Error::last_os_error());
        }
        if pid > 0 {
            drop(sync_w);
            let mut byte = [0u8; 1];
            if read_exact_fd(sync_r.as_raw_fd(), &mut byte).unwrap_or(false) {
                return Ok(0);
            }
            let mut status: libc::c_int = 0;
            unsafe {
                libc::waitpid(pid, &mut status, 0);
            }
            if libc::WIFEXITED(status) {
                return Ok(libc::WEXITSTATUS(status));
            }
            return Ok(1);
        }

        // Daemon child
        drop(sync_r);
        unsafe {
            libc::setsid();
        }
        let devnull = unsafe {
            let p = c"/dev/null".as_ptr();
            libc::open(p, libc::O_RDWR)
        };
        if devnull >= 0 {
            unsafe {
                libc::dup2(devnull, 0);
                libc::dup2(devnull, 1);
                if devnull > 2 {
                    libc::close(devnull);
                }
            }
        }
        let code = run_proxy_body(
            prefix,
            server_dir,
            upstream_bin,
            args.persistent,
            args.debug_level,
            stats_file,
            Some(sync_w),
        )?;
        return Ok(code);
    }

    run_proxy_body(
        prefix,
        server_dir,
        upstream_bin,
        args.persistent,
        args.debug_level,
        stats_file,
        None,
    )
}

fn run_proxy_body(
    prefix: PathBuf,
    server_dir: PathBuf,
    upstream_bin: PathBuf,
    persistent: Option<Option<u64>>,
    debug_level: i32,
    stats_file: Option<PathBuf>,
    sync_write: Option<OwnedFd>,
) -> io::Result<i32> {
    let proxy_lock_path = server_dir.join(PROXY_LOCK_NAME);
    let Some(_proxy_lock) = try_acquire_lock(&proxy_lock_path)? else {
        // Another dolphin-wineserver already owns this prefix.
        return Ok(2);
    };

    let lock_path = server_dir.join(SERVER_LOCK_NAME);
    if let Ok(existing_lock) = OpenOptions::new().read(true).write(true).open(&lock_path)
        && is_lock_held(&existing_lock).unwrap_or(false)
    {
        return Ok(2);
    }

    let sock_path = server_dir.join(SERVER_SOCKET_NAME);
    let up_sock_path = server_dir.join(UPSTREAM_SOCKET_NAME);
    let _ = fs::remove_file(&sock_path);
    let _ = fs::remove_file(&up_sock_path);

    let mut upstream_child = spawn_upstream_foreground(&upstream_bin, persistent, debug_level)?;
    let Some(upstream_lock) = wait_for_upstream_ready(&mut upstream_child, &lock_path, &sock_path)?
    else {
        return Ok(2);
    };

    if let Err(err) = fs::rename(&sock_path, &up_sock_path) {
        terminate_child(&mut upstream_child);
        return Err(err);
    }

    let (listener, listener_ino) = match bind_proxy_socket(&sock_path) {
        Ok(bound) => bound,
        Err(err) => {
            terminate_child(&mut upstream_child);
            return Err(err);
        }
    };

    if let Some(sync_fd) = sync_write {
        let _ = write_all_fd(sync_fd.as_raw_fd(), &[0u8]);
        drop(sync_fd);
    }

    let config = ProxyConfig {
        prefix,
        server_dir,
        debug_level,
        stats_file,
    };
    let mut server = match ProxyServer::new(
        config,
        listener,
        listener_ino,
        upstream_lock,
        upstream_child,
    ) {
        Ok(srv) => srv,
        Err((err, mut child)) => {
            terminate_child(&mut child);
            return Err(err);
        }
    };
    server.run()?;
    Ok(0)
}

fn main() {
    let prog = env::args()
        .next()
        .unwrap_or_else(|| "dolphin-wineserver".to_string());
    let args = match parse_args() {
        Ok(a) => a,
        Err(err) => {
            eprintln!("dolphin-wineserver: {err}");
            print_usage(&prog);
            exit(1);
        }
    };

    if args.help {
        print_usage(&prog);
        return;
    }
    if args.version {
        eprintln!("dolphin-wineserver {} (wineserver-rs protocol v{})", env!("CARGO_PKG_VERSION"), wineserver_rs::protocol::SERVER_PROTOCOL_VERSION);
        return;
    }

    if args.standalone {
        setup_signals_standalone();
    } else {
        setup_signals();
    }
    raise_nofile_limit();

    if args.wait {
        let prefix = resolve_wineprefix().unwrap_or_else(|e| {
            eprintln!("dolphin-wineserver: {e}");
            exit(1);
        });
        if let Err(err) = wait_for_lock(&prefix) {
            eprintln!("dolphin-wineserver: wait failed: {err}");
            exit(1);
        }
        return;
    }

    if let Some(sig) = args.kill {
        let prefix = resolve_wineprefix().unwrap_or_else(|e| {
            eprintln!("dolphin-wineserver: {e}");
            exit(1);
        });
        let ok = kill_lock_owner(&prefix, sig).unwrap_or(false);
        exit(i32::from(!ok));
    }

    let result = if args.standalone {
        run_standalone_daemon(args)
    } else {
        run_daemon(args)
    };
    match result {
        Ok(code) => exit(code),
        Err(err) => {
            eprintln!("dolphin-wineserver: {err}");
            exit(1);
        }
    }
}
