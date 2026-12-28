use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

pub const SERVER_SOCKET_NAME: &str = "socket";
pub const UPSTREAM_SOCKET_NAME: &str = "socket.upstream";
pub const SERVER_LOCK_NAME: &str = "lock";
pub const PROXY_LOCK_NAME: &str = "lock.proxy";

fn current_euid() -> u32 {
    unsafe { libc::geteuid() }
}

pub fn resolve_wineprefix() -> io::Result<PathBuf> {
    let raw = if let Ok(prefix) = std::env::var("WINEPREFIX") {
        prefix
    } else {
        let home = std::env::var("HOME").map_err(|_| {
            io::Error::new(io::ErrorKind::NotFound, "could not determine HOME directory")
        })?;
        format!("{}/.wine", home.trim_end_matches('/'))
    };
    let trimmed = raw.trim_end_matches('/');
    let path = if trimmed.is_empty() {
        PathBuf::from("/")
    } else {
        PathBuf::from(trimmed)
    };
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("WINEPREFIX is not an absolute path: {raw}"),
        ));
    }
    Ok(path)
}

pub fn server_dir_for_prefix(prefix: &Path) -> io::Result<PathBuf> {
    let meta = fs::metadata(prefix)?;
    let uid = current_euid();
    if meta.uid() != uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not owned by uid {}", prefix.display(), uid),
        ));
    }
    let base = PathBuf::from(format!("/tmp/.wine-{uid}"));
    let server = base.join(format!("server-{:x}-{:x}", meta.dev(), meta.ino()));
    Ok(server)
}

pub fn ensure_secure_dir(path: &Path) -> io::Result<()> {
    let uid = current_euid();
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Err(mk_err) = fs::create_dir(path)
                && mk_err.kind() != io::ErrorKind::AlreadyExists
            {
                return Err(mk_err);
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
        Err(err) => return Err(err),
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a directory", path.display()),
        ));
    }
    if meta.uid() != uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not owned by uid {}", path.display(), uid),
        ));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} must not be accessible by other users (mode {:o})",
                path.display(),
                meta.mode() & 0o777
            ),
        ));
    }
    Ok(())
}

pub fn prepare_server_dir(prefix: &Path) -> io::Result<PathBuf> {
    let server_dir = server_dir_for_prefix(prefix)?;
    if let Some(base) = server_dir.parent() {
        ensure_secure_dir(base)?;
    }
    ensure_secure_dir(&server_dir)?;
    Ok(server_dir)
}

fn open_lock_file(path: &Path) -> io::Result<File> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_file()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .and_then(|f| {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            Ok(f)
        })
}

fn make_flock(l_type: i16) -> libc::flock {
    libc::flock {
        l_type,
        l_whence: libc::SEEK_SET as i16,
        l_start: 0,
        l_len: 1,
        l_pid: 0,
    }
}

#[derive(Debug)]
pub enum LockAcquisition {
    Locked(File),
    NoLockFsFallback,
    AlreadyHeld,
}

/// Acquires the wineserver lock file, matching Wine C `server/request.c:810-828`:
/// - `ENOLCK` falls back to socket-existence locking (`NoLockFsFallback`).
/// - `EACCES` probes `F_GETLK`; if `F_GETLK` also fails, falls back to `NoLockFsFallback`.
/// - `EAGAIN` (or `EACCES` with working `F_GETLK`) reports `AlreadyHeld`.
pub fn acquire_server_lock_resilient(path: &Path) -> io::Result<LockAcquisition> {
    let file = open_lock_file(path)?;
    let fl = make_flock(libc::F_WRLCK as i16);
    let ret = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &fl) };
    if ret == 0 {
        return Ok(LockAcquisition::Locked(file));
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ENOLCK) => Ok(LockAcquisition::NoLockFsFallback),
        Some(libc::EACCES) => {
            let mut probe = make_flock(libc::F_WRLCK as i16);
            let getlk_ret = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut probe) };
            if getlk_ret == -1 {
                Ok(LockAcquisition::NoLockFsFallback)
            } else {
                Ok(LockAcquisition::AlreadyHeld)
            }
        }
        Some(libc::EAGAIN) => Ok(LockAcquisition::AlreadyHeld),
        _ => Err(err),
    }
}

pub fn try_acquire_lock(path: &Path) -> io::Result<Option<File>> {
    let file = open_lock_file(path)?;
    let fl = make_flock(libc::F_WRLCK as i16);
    let ret = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &fl) };
    if ret == 0 {
        return Ok(Some(file));
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::EAGAIN) | Some(libc::EACCES) => Ok(None),
        _ => Err(err),
    }
}

pub fn is_lock_held(lock_file: &File) -> io::Result<bool> {
    let mut fl = make_flock(libc::F_WRLCK as i16);
    let ret = unsafe { libc::fcntl(lock_file.as_raw_fd(), libc::F_GETLK, &mut fl) };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fl.l_type == libc::F_WRLCK as i16)
}

pub fn wait_for_lock_path(lock_path: &Path) -> io::Result<()> {
    let file = open_lock_file(lock_path)?;
    let fl = make_flock(libc::F_WRLCK as i16);
    loop {
        let ret = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLKW, &fl) };
        if ret == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(err);
    }
}

pub fn wait_for_lock(prefix: &Path) -> io::Result<()> {
    let server_dir = match server_dir_for_prefix(prefix) {
        Ok(dir) => dir,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if !server_dir.is_dir() {
        return Ok(());
    }
    wait_for_lock_path(&server_dir.join(SERVER_LOCK_NAME))?;
    let proxy_lock = server_dir.join(PROXY_LOCK_NAME);
    if proxy_lock.exists() {
        wait_for_lock_path(&proxy_lock)?;
    }
    Ok(())
}

pub fn kill_lock_owner(prefix: &Path, sig: Option<i32>) -> io::Result<bool> {
    let server_dir = match server_dir_for_prefix(prefix) {
        Ok(dir) => dir,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    if !server_dir.is_dir() {
        return Ok(false);
    }
    let lock_path = server_dir.join(SERVER_LOCK_NAME);
    let file = open_lock_file(&lock_path)?;
    let mut pid: i32 = 0;
    let mut signaled = false;

    for i in 1..=20u64 {
        let mut fl = make_flock(libc::F_WRLCK as i16);
        let ret = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut fl) };
        if ret != 0 || fl.l_type != libc::F_WRLCK as i16 {
            return Ok(signaled);
        }
        if pid == 0 {
            pid = fl.l_pid;
            if pid <= 0 {
                return Ok(false);
            }
            if let Some(explicit_sig) = sig {
                let kret = unsafe { libc::kill(pid, explicit_sig) };
                return Ok(kret == 0);
            }
            if unsafe { libc::kill(pid, libc::SIGINT) } != 0 {
                return Ok(false);
            }
            unsafe {
                libc::kill(pid, libc::SIGCONT);
            }
            signaled = true;
        } else if fl.l_pid != pid {
            return Ok(signaled);
        }
        thread::sleep(Duration::from_millis(50 * i));
    }

    if pid > 0 {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }
    Ok(signaled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_dir_and_lock_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let secure = tmp.path().join("srv");
        ensure_secure_dir(&secure).unwrap();
        let meta = fs::symlink_metadata(&secure).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o700);

        let lock_path = secure.join(SERVER_LOCK_NAME);
        let held = try_acquire_lock(&lock_path).unwrap().expect("should lock");
        // Same process holds lock, so F_GETLK sees unlocked for self; verify file exists.
        assert!(lock_path.is_file());
        drop(held);
        wait_for_lock_path(&lock_path).unwrap();
    }

    #[test]
    fn server_dir_format_matches_wine() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = server_dir_for_prefix(tmp.path()).unwrap();
        let text = dir.to_string_lossy();
        let uid = current_euid();
        assert!(text.starts_with(&format!("/tmp/.wine-{uid}/server-")));
    }

    #[test]
    fn server_lock_resilient_acquire_and_contention() {
        let tmp = tempfile::tempdir().unwrap();
        let lock_path = tmp.path().join(SERVER_LOCK_NAME);

        let acq = acquire_server_lock_resilient(&lock_path).unwrap();
        let _held = match acq {
            LockAcquisition::Locked(f) => f,
            other => panic!("expected Locked on fresh lock file, got {other:?}"),
        };

        // Fork a child so POSIX fcntl record locking sees contention from a different PID.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let code = match acquire_server_lock_resilient(&lock_path) {
                Ok(LockAcquisition::AlreadyHeld) => 0,
                Ok(LockAcquisition::Locked(_)) => 2,
                Ok(LockAcquisition::NoLockFsFallback) => 3,
                Err(_) => 4,
            };
            unsafe { libc::_exit(code) };
        }
        let mut status: libc::c_int = 0;
        let ret = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(ret, pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0, "child should observe AlreadyHeld");
    }
}
