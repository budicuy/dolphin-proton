use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

const IOC_NRBITS: u32 = 8;
const IOC_TYPEBITS: u32 = 8;
const IOC_SIZEBITS: u32 = 14;
const IOC_NRSHIFT: u32 = 0;
const IOC_TYPESHIFT: u32 = IOC_NRSHIFT + IOC_NRBITS;
const IOC_SIZESHIFT: u32 = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: u32 = IOC_SIZESHIFT + IOC_SIZEBITS;

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, ty: u8, nr: u8, size: usize) -> libc::Ioctl {
    (((dir) << IOC_DIRSHIFT)
        | ((ty as u32) << IOC_TYPESHIFT)
        | ((nr as u32) << IOC_NRSHIFT)
        | ((size as u32) << IOC_SIZESHIFT)) as libc::Ioctl
}

const fn iow<T>(ty: u8, nr: u8) -> libc::Ioctl {
    ioc(IOC_WRITE, ty, nr, std::mem::size_of::<T>())
}

const fn ior<T>(ty: u8, nr: u8) -> libc::Ioctl {
    ioc(IOC_READ, ty, nr, std::mem::size_of::<T>())
}

const fn iowr<T>(ty: u8, nr: u8) -> libc::Ioctl {
    ioc(IOC_READ | IOC_WRITE, ty, nr, std::mem::size_of::<T>())
}

pub const NTSYNC_WAIT_REALTIME: u32 = 0x1;
pub const NTSYNC_MAX_WAIT_COUNT: usize = 64;

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct NtsyncSemArgs {
    pub count: u32,
    pub max: u32,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct NtsyncMutexArgs {
    pub owner: u32,
    pub count: u32,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct NtsyncEventArgs {
    pub manual: u32,
    pub signaled: u32,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct NtsyncWaitArgs {
    pub timeout: u64,
    pub objs: u64,
    pub count: u32,
    pub index: u32,
    pub flags: u32,
    pub owner: u32,
    pub alert: u32,
    pub pad: u32,
}

const _: () = assert!(std::mem::size_of::<NtsyncSemArgs>() == 8);
const _: () = assert!(std::mem::size_of::<NtsyncMutexArgs>() == 8);
const _: () = assert!(std::mem::size_of::<NtsyncEventArgs>() == 8);
const _: () = assert!(std::mem::size_of::<NtsyncWaitArgs>() == 40);

pub const NTSYNC_IOC_CREATE_SEM: libc::Ioctl = iow::<NtsyncSemArgs>(b'N', 0x80);
pub const NTSYNC_IOC_SEM_RELEASE: libc::Ioctl = iowr::<u32>(b'N', 0x81);
pub const NTSYNC_IOC_WAIT_ANY: libc::Ioctl = iowr::<NtsyncWaitArgs>(b'N', 0x82);
pub const NTSYNC_IOC_WAIT_ALL: libc::Ioctl = iowr::<NtsyncWaitArgs>(b'N', 0x83);
pub const NTSYNC_IOC_CREATE_MUTEX: libc::Ioctl = iow::<NtsyncMutexArgs>(b'N', 0x84);
pub const NTSYNC_IOC_MUTEX_UNLOCK: libc::Ioctl = iowr::<NtsyncMutexArgs>(b'N', 0x85);
pub const NTSYNC_IOC_MUTEX_KILL: libc::Ioctl = iow::<u32>(b'N', 0x86);
pub const NTSYNC_IOC_CREATE_EVENT: libc::Ioctl = iow::<NtsyncEventArgs>(b'N', 0x87);
pub const NTSYNC_IOC_EVENT_SET: libc::Ioctl = ior::<u32>(b'N', 0x88);
pub const NTSYNC_IOC_EVENT_RESET: libc::Ioctl = ior::<u32>(b'N', 0x89);
pub const NTSYNC_IOC_EVENT_PULSE: libc::Ioctl = ior::<u32>(b'N', 0x8a);
pub const NTSYNC_IOC_SEM_READ: libc::Ioctl = ior::<NtsyncSemArgs>(b'N', 0x8b);
pub const NTSYNC_IOC_MUTEX_READ: libc::Ioctl = ior::<NtsyncMutexArgs>(b'N', 0x8c);
pub const NTSYNC_IOC_EVENT_READ: libc::Ioctl = ior::<NtsyncEventArgs>(b'N', 0x8d);

pub struct NtsyncDevice {
    fd: OwnedFd,
}

pub struct NtsyncEvent {
    fd: OwnedFd,
}

pub struct NtsyncMutex {
    fd: OwnedFd,
}

pub struct NtsyncSemaphore {
    fd: OwnedFd,
}

fn check_ret(ret: libc::c_int) -> io::Result<libc::c_int> {
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

impl NtsyncDevice {
    pub fn open() -> io::Result<Self> {
        if std::env::var("PROTON_NO_NTSYNC")
            .ok()
            .and_then(|v| v.parse::<i32>().ok())
            .is_some_and(|v| v != 0)
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "ntsync disabled by PROTON_NO_NTSYNC",
            ));
        }
        let path = CString::new("/dev/ntsync").expect("static path");
        let raw = unsafe { libc::open(path.as_ptr(), libc::O_CLOEXEC | libc::O_RDONLY) };
        let fd = check_ret(raw)?;
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }

    pub fn create_event(&self, manual: bool, signaled: bool) -> io::Result<NtsyncEvent> {
        let mut args = NtsyncEventArgs {
            manual: u32::from(manual),
            signaled: u32::from(signaled),
        };
        let raw = unsafe { libc::ioctl(self.fd.as_raw_fd(), NTSYNC_IOC_CREATE_EVENT, &mut args) };
        let fd = check_ret(raw)?;
        Ok(NtsyncEvent {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }

    pub fn create_mutex(&self, owner: u32, count: u32) -> io::Result<NtsyncMutex> {
        let mut args = NtsyncMutexArgs { owner, count };
        let raw = unsafe { libc::ioctl(self.fd.as_raw_fd(), NTSYNC_IOC_CREATE_MUTEX, &mut args) };
        let fd = check_ret(raw)?;
        Ok(NtsyncMutex {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }

    pub fn create_semaphore(&self, count: u32, max: u32) -> io::Result<NtsyncSemaphore> {
        let mut args = NtsyncSemArgs { count, max };
        let raw = unsafe { libc::ioctl(self.fd.as_raw_fd(), NTSYNC_IOC_CREATE_SEM, &mut args) };
        let fd = check_ret(raw)?;
        Ok(NtsyncSemaphore {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }

    pub fn wait_any(
        &self,
        objs: &[RawFd],
        timeout_ns: u64,
        flags: u32,
        owner: u32,
        alert: RawFd,
    ) -> io::Result<u32> {
        self.wait_inner(NTSYNC_IOC_WAIT_ANY, objs, timeout_ns, flags, owner, alert)
    }

    pub fn wait_all(
        &self,
        objs: &[RawFd],
        timeout_ns: u64,
        flags: u32,
        owner: u32,
        alert: RawFd,
    ) -> io::Result<u32> {
        self.wait_inner(NTSYNC_IOC_WAIT_ALL, objs, timeout_ns, flags, owner, alert)
    }

    fn wait_inner(
        &self,
        req: libc::Ioctl,
        objs: &[RawFd],
        timeout_ns: u64,
        flags: u32,
        owner: u32,
        alert: RawFd,
    ) -> io::Result<u32> {
        if objs.len() > NTSYNC_MAX_WAIT_COUNT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ntsync wait object count exceeds NTSYNC_MAX_WAIT_COUNT (64)",
            ));
        }
        let mut args = NtsyncWaitArgs {
            timeout: timeout_ns,
            objs: objs.as_ptr() as u64,
            count: objs.len() as u32,
            index: 0,
            flags,
            owner,
            alert: alert as u32,
            pad: 0,
        };
        let raw = unsafe { libc::ioctl(self.fd.as_raw_fd(), req, &mut args) };
        check_ret(raw)?;
        Ok(args.index)
    }
}

impl AsRawFd for NtsyncDevice {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl NtsyncEvent {
    pub fn set(&self) -> io::Result<u32> {
        let mut prev: u32 = 0;
        check_ret(unsafe { libc::ioctl(self.fd.as_raw_fd(), NTSYNC_IOC_EVENT_SET, &mut prev) })?;
        Ok(prev)
    }

    pub fn reset(&self) -> io::Result<u32> {
        let mut prev: u32 = 0;
        check_ret(unsafe { libc::ioctl(self.fd.as_raw_fd(), NTSYNC_IOC_EVENT_RESET, &mut prev) })?;
        Ok(prev)
    }

    pub fn pulse(&self) -> io::Result<u32> {
        let mut prev: u32 = 0;
        check_ret(unsafe { libc::ioctl(self.fd.as_raw_fd(), NTSYNC_IOC_EVENT_PULSE, &mut prev) })?;
        Ok(prev)
    }

    pub fn read(&self) -> io::Result<NtsyncEventArgs> {
        let mut args = NtsyncEventArgs::default();
        check_ret(unsafe { libc::ioctl(self.fd.as_raw_fd(), NTSYNC_IOC_EVENT_READ, &mut args) })?;
        Ok(args)
    }
}

impl AsRawFd for NtsyncEvent {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl NtsyncMutex {
    pub fn unlock(&self, owner: u32) -> io::Result<u32> {
        let mut args = NtsyncMutexArgs { owner, count: 0 };
        check_ret(unsafe {
            libc::ioctl(self.fd.as_raw_fd(), NTSYNC_IOC_MUTEX_UNLOCK, &mut args)
        })?;
        Ok(args.count)
    }

    pub fn kill(&self, owner: u32) -> io::Result<()> {
        let mut owner_arg = owner;
        check_ret(unsafe {
            libc::ioctl(self.fd.as_raw_fd(), NTSYNC_IOC_MUTEX_KILL, &mut owner_arg)
        })?;
        Ok(())
    }

    pub fn read(&self) -> io::Result<NtsyncMutexArgs> {
        let mut args = NtsyncMutexArgs::default();
        check_ret(unsafe { libc::ioctl(self.fd.as_raw_fd(), NTSYNC_IOC_MUTEX_READ, &mut args) })?;
        Ok(args)
    }
}

impl AsRawFd for NtsyncMutex {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl NtsyncSemaphore {
    pub fn release(&self, count: u32) -> io::Result<u32> {
        let mut arg = count;
        check_ret(unsafe { libc::ioctl(self.fd.as_raw_fd(), NTSYNC_IOC_SEM_RELEASE, &mut arg) })?;
        Ok(arg)
    }

    pub fn read(&self) -> io::Result<NtsyncSemArgs> {
        let mut args = NtsyncSemArgs::default();
        check_ret(unsafe { libc::ioctl(self.fd.as_raw_fd(), NTSYNC_IOC_SEM_READ, &mut args) })?;
        Ok(args)
    }
}

impl AsRawFd for NtsyncSemaphore {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_or_skip() -> Option<NtsyncDevice> {
        match NtsyncDevice::open() {
            Ok(dev) => Some(dev),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::PermissionDenied
                        | io::ErrorKind::Unsupported
                ) =>
            {
                eprintln!("[ntsync test] skipped: {err}");
                None
            }
            Err(err) => panic!("unexpected /dev/ntsync error: {err}"),
        }
    }

    #[test]
    fn event_create_read_set_reset_pulse_and_wait() {
        let Some(dev) = open_or_skip() else { return };
        let ev = dev.create_event(true, false).unwrap();
        assert_eq!(
            ev.read().unwrap(),
            NtsyncEventArgs {
                manual: 1,
                signaled: 0
            }
        );
        assert_eq!(ev.set().unwrap(), 0);
        assert_eq!(ev.read().unwrap().signaled, 1);
        assert_eq!(
            dev.wait_any(&[ev.as_raw_fd()], 0, 0, 1, 0).unwrap(),
            0
        );
        assert_eq!(ev.pulse().unwrap(), 1);
        assert_eq!(ev.read().unwrap().signaled, 0);
        assert_eq!(ev.set().unwrap(), 0);
        assert_eq!(ev.reset().unwrap(), 1);
        assert_eq!(ev.read().unwrap().signaled, 0);
    }

    #[test]
    fn semaphore_release_wait_and_timeout() {
        let Some(dev) = open_or_skip() else { return };
        let sem = dev.create_semaphore(0, 2).unwrap();
        assert_eq!(sem.read().unwrap(), NtsyncSemArgs { count: 0, max: 2 });
        let err = dev.wait_any(&[sem.as_raw_fd()], 0, 0, 1, 0).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ETIMEDOUT));
        assert_eq!(sem.release(2).unwrap(), 0);
        assert_eq!(sem.read().unwrap().count, 2);
        assert_eq!(dev.wait_any(&[sem.as_raw_fd()], 0, 0, 1, 0).unwrap(), 0);
        assert_eq!(sem.read().unwrap().count, 1);
    }

    #[test]
    fn mutex_lock_unlock_and_kill_owner_dead() {
        let Some(dev) = open_or_skip() else { return };
        let mtx = dev.create_mutex(0, 0).unwrap();
        assert_eq!(mtx.read().unwrap(), NtsyncMutexArgs { owner: 0, count: 0 });
        assert_eq!(dev.wait_any(&[mtx.as_raw_fd()], 0, 0, 10, 0).unwrap(), 0);
        assert_eq!(mtx.read().unwrap(), NtsyncMutexArgs { owner: 10, count: 1 });
        assert_eq!(mtx.unlock(10).unwrap(), 1);
        assert_eq!(mtx.read().unwrap(), NtsyncMutexArgs { owner: 0, count: 0 });

        assert_eq!(dev.wait_any(&[mtx.as_raw_fd()], 0, 0, 20, 0).unwrap(), 0);
        mtx.kill(20).unwrap();
        let err = dev.wait_any(&[mtx.as_raw_fd()], 0, 0, 30, 0).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EOWNERDEAD));
        assert_eq!(mtx.read().unwrap(), NtsyncMutexArgs { owner: 30, count: 1 });
    }

    #[test]
    fn wait_all_multiple_objects() {
        let Some(dev) = open_or_skip() else { return };
        let e1 = dev.create_event(true, true).unwrap();
        let e2 = dev.create_event(true, false).unwrap();
        let err = dev
            .wait_all(&[e1.as_raw_fd(), e2.as_raw_fd()], 0, 0, 1, 0)
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ETIMEDOUT));
        e2.set().unwrap();
        assert_eq!(
            dev.wait_all(&[e1.as_raw_fd(), e2.as_raw_fd()], 0, 0, 1, 0)
                .unwrap(),
            0
        );
    }
}
