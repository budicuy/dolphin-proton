use std::fs::OpenOptions;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::protocol::{
    ContextData, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386, PROCESS_VM_READ,
    SERVER_CTX_DEBUG_REGISTERS, STATUS_ACCESS_DENIED, STATUS_INVALID_HANDLE,
    STATUS_INVALID_PARAMETER, STATUS_OBJECT_TYPE_MISMATCH, STATUS_PARTIAL_COPY,
    STATUS_PROCESS_IS_TERMINATING, STATUS_SUCCESS, errno_to_ntstatus,
};
use crate::standalone::process::{PROCESS_VM_WRITE, Process, ProcessTable, StartupState, resolve_handle};
use crate::standalone::thread::ThreadTable;

/// Verified Linux x86_64 `offsetof(struct user, u_debugreg)` (see `tests/protocol_abi.rs`).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub const U_DEBUGREG_OFFSET: usize = 848;

#[cfg(all(target_os = "linux", target_arch = "x86"))]
pub const U_DEBUGREG_OFFSET: usize = 252;

/// Bounded wait timeout for `ptrace(PTRACE_ATTACH)` + `waitpid` so the epoll loop never hangs.
const PTRACE_WAIT_TIMEOUT: Duration = Duration::from_millis(200);
const PTRACE_WAIT_POLL_SLEEP: Duration = Duration::from_millis(1);

/// Sticky flag set only if the kernel returns `ENOSYS` for `process_vm_readv` / `process_vm_writev`.
/// Deliberately NOT poisoned on `EPERM` so non-restricted targets keep using the zero-ptrace fast path.
static VM_READ_UNSUPPORTED: AtomicBool = AtomicBool::new(false);
static VM_WRITE_UNSUPPORTED: AtomicBool = AtomicBool::new(false);

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
#[inline]
pub const fn dr_offset(dr: usize) -> usize {
    U_DEBUGREG_OFFSET + dr * core::mem::size_of::<usize>()
}

#[inline]
fn last_errno() -> i32 {
    unsafe { *libc::__errno_location() }
}

#[inline]
fn clear_errno() {
    unsafe { *libc::__errno_location() = 0 };
}

fn get_process_from_handle_no_store(
    procs: &ProcessTable,
    threads: &ThreadTable,
    cur_tid: u32,
    handle: u32,
    required_access: u32,
) -> Result<u32, u32> {
    let (obj, access) = resolve_handle(procs, threads, cur_tid, handle)?;
    let Some(proc) = procs.processes.values().find(|p| p.obj == obj) else {
        return Err(STATUS_OBJECT_TYPE_MISMATCH);
    };
    if required_access != 0 && (access & required_access) != required_access {
        return Err(STATUS_ACCESS_DENIED);
    }
    Ok(proc.pid)
}

/// Match Wine C `get_ptrace_thread()`: find a thread with a valid Unix pid/tid.
fn get_ptrace_thread_ids(proc: &Process, threads: &ThreadTable) -> Result<(i32, i32), u32> {
    for &tid in &proc.threads {
        if let Some(t) = threads.get(tid)
            && t.unix_pid > 0
            && t.unix_tid > 0
        {
            return Ok((t.unix_pid, t.unix_tid));
        }
    }
    Err(STATUS_PROCESS_IS_TERMINATING)
}

struct PtraceGuard {
    tid: i32,
    attached: bool,
}

impl PtraceGuard {
    fn attach(unix_tid: i32) -> Result<Self, u32> {
        if unix_tid <= 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        clear_errno();
        let rc = unsafe { libc::ptrace(libc::PTRACE_ATTACH, unix_tid, 0usize, 0usize) };
        if rc == -1 {
            return Err(STATUS_ACCESS_DENIED);
        }
        let guard = Self {
            tid: unix_tid,
            attached: true,
        };
        if !wait_for_ptrace_stop(unix_tid, libc::SIGSTOP, PTRACE_WAIT_TIMEOUT) {
            return Err(STATUS_ACCESS_DENIED);
        }
        Ok(guard)
    }

    fn detach(mut self) {
        if self.attached {
            self.attached = false;
            unsafe {
                let _ = libc::ptrace(libc::PTRACE_DETACH, self.tid, 1usize, 0usize);
            }
        }
    }
}

impl Drop for PtraceGuard {
    fn drop(&mut self) {
        if self.attached {
            self.attached = false;
            unsafe {
                let _ = libc::ptrace(libc::PTRACE_DETACH, self.tid, 1usize, 0usize);
            }
        }
    }
}

fn wait_for_ptrace_stop(unix_tid: i32, want_sig: i32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        let mut status: libc::c_int = 0;
        let ret = unsafe {
            libc::waitpid(
                unix_tid,
                &mut status,
                libc::WUNTRACED | libc::__WALL | libc::WNOHANG,
            )
        };
        if ret == unix_tid {
            if libc::WIFSTOPPED(status) {
                let sig = libc::WSTOPSIG(status);
                if sig == want_sig {
                    return true;
                }
                unsafe {
                    let _ = libc::ptrace(libc::PTRACE_CONT, unix_tid, 1usize, sig as usize);
                }
            } else if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                return false;
            }
        } else if ret == -1 {
            let err = last_errno();
            if err != libc::EINTR {
                return false;
            }
        } else if Instant::now() >= deadline {
            return false;
        } else {
            std::thread::sleep(PTRACE_WAIT_POLL_SLEEP);
            continue;
        }
        if Instant::now() >= deadline {
            return false;
        }
    }
}

#[cfg(target_os = "linux")]
fn read_process_memory_vm(unix_pid: i32, addr: usize, dest: &mut [u8]) -> Option<Result<(), u32>> {
    if VM_READ_UNSUPPORTED.load(Ordering::Relaxed) {
        return None;
    }
    let local = libc::iovec {
        iov_base: dest.as_mut_ptr().cast(),
        iov_len: dest.len(),
    };
    let remote = libc::iovec {
        iov_base: addr as *mut libc::c_void,
        iov_len: dest.len(),
    };
    clear_errno();
    let len = unsafe { libc::process_vm_readv(unix_pid, &local, 1, &remote, 1, 0) };
    if len < 0 {
        let err = last_errno();
        if err == libc::ENOSYS {
            VM_READ_UNSUPPORTED.store(true, Ordering::Relaxed);
            return None;
        }
        if err == libc::EPERM {
            return None;
        }
        if err == libc::ESRCH {
            return Some(Err(STATUS_ACCESS_DENIED));
        }
        return Some(Err(STATUS_PARTIAL_COPY));
    }
    if len as usize == dest.len() {
        Some(Ok(()))
    } else {
        Some(Err(STATUS_PARTIAL_COPY))
    }
}

#[cfg(not(target_os = "linux"))]
fn read_process_memory_vm(_unix_pid: i32, _addr: usize, _dest: &mut [u8]) -> Option<Result<(), u32>> {
    None
}

#[cfg(target_os = "linux")]
fn write_process_memory_vm(unix_pid: i32, addr: usize, src: &[u8]) -> Option<Result<u32, (u32, u32)>> {
    if VM_WRITE_UNSUPPORTED.load(Ordering::Relaxed) {
        return None;
    }
    let local = libc::iovec {
        iov_base: src.as_ptr() as *mut libc::c_void,
        iov_len: src.len(),
    };
    let remote = libc::iovec {
        iov_base: addr as *mut libc::c_void,
        iov_len: src.len(),
    };
    clear_errno();
    let len = unsafe { libc::process_vm_writev(unix_pid, &local, 1, &remote, 1, 0) };
    if len < 0 {
        let err = last_errno();
        if err == libc::ENOSYS {
            VM_WRITE_UNSUPPORTED.store(true, Ordering::Relaxed);
            return None;
        }
        if err == libc::EPERM {
            return None;
        }
        if err == libc::ESRCH {
            return Some(Err((STATUS_ACCESS_DENIED, 0)));
        }
        return Some(Err((STATUS_PARTIAL_COPY, 0)));
    }
    let written = (len as usize).min(u32::MAX as usize) as u32;
    if len as usize == src.len() {
        Some(Ok(written))
    } else {
        Some(Err((STATUS_PARTIAL_COPY, written)))
    }
}

#[cfg(not(target_os = "linux"))]
fn write_process_memory_vm(_unix_pid: i32, _addr: usize, _src: &[u8]) -> Option<Result<u32, (u32, u32)>> {
    None
}

fn read_thread_word(unix_tid: i32, addr: usize) -> Result<usize, u32> {
    clear_errno();
    let val = unsafe { libc::ptrace(libc::PTRACE_PEEKDATA, unix_tid, addr, 0usize) };
    let err = last_errno();
    if val == -1 && err != 0 {
        return Err(errno_to_ntstatus(err));
    }
    Ok(val as usize)
}

fn write_thread_word(unix_tid: i32, addr: usize, data: usize, mask: usize) -> Result<(), u32> {
    let final_data = if mask != !0usize {
        let old = read_thread_word(unix_tid, addr)?;
        (data & mask) | (old & !mask)
    } else {
        data
    };
    clear_errno();
    let rc = unsafe { libc::ptrace(libc::PTRACE_POKEDATA, unix_tid, addr, final_data) };
    if rc == -1 {
        return Err(errno_to_ntstatus(last_errno()));
    }
    Ok(())
}

fn read_process_memory_ptrace(
    unix_pid: i32,
    unix_tid: i32,
    addr: usize,
    dest: &mut [u8],
) -> Result<(), u32> {
    const WORD: usize = core::mem::size_of::<usize>();
    let size = dest.len();
    let first_offset = addr % WORD;
    let last_raw = (size + first_offset) % WORD;
    let last_offset = if last_raw == 0 { WORD } else { last_raw };
    let mut cur_addr = addr - first_offset;
    let mut len = (size + first_offset).div_ceil(WORD);

    let guard = PtraceGuard::attach(unix_tid)?;

    let res = (|| -> Result<(), u32> {
        if len > 3 {
            let path = format!("/proc/{unix_pid}/mem");
            if let Ok(file) = OpenOptions::new().read(true).open(&path)
                && file.read_exact_at(dest, addr as u64).is_ok()
            {
                return Ok(());
            }
        }

        let mut pos = 0usize;
        let mut fo = first_offset;
        if len > 1 {
            let word = read_thread_word(unix_tid, cur_addr)?.to_ne_bytes();
            let chunk = WORD - fo;
            dest[pos..pos + chunk].copy_from_slice(&word[fo..WORD]);
            pos += chunk;
            cur_addr += WORD;
            fo = 0;
            len -= 1;
        }
        while len > 1 {
            let word = read_thread_word(unix_tid, cur_addr)?.to_ne_bytes();
            dest[pos..pos + WORD].copy_from_slice(&word);
            pos += WORD;
            cur_addr += WORD;
            len -= 1;
        }
        let word = read_thread_word(unix_tid, cur_addr)?.to_ne_bytes();
        let tail = last_offset - fo;
        dest[pos..pos + tail].copy_from_slice(&word[fo..last_offset]);
        Ok(())
    })();

    guard.detach();
    res
}

fn check_process_write_access(unix_tid: i32, mut addr: usize, mut word_len: usize) -> bool {
    let page_words = (unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as usize)
        / core::mem::size_of::<usize>();
    loop {
        if write_thread_word(unix_tid, addr, 0, 0).is_err() {
            return false;
        }
        if word_len <= page_words {
            break;
        }
        addr += page_words * core::mem::size_of::<usize>();
        word_len -= page_words;
    }
    let last_addr = addr + (word_len - 1) * core::mem::size_of::<usize>();
    write_thread_word(unix_tid, last_addr, 0, 0).is_ok()
}

fn write_process_memory_ptrace(
    unix_pid: i32,
    unix_tid: i32,
    addr: usize,
    src: &[u8],
) -> Result<u32, (u32, u32)> {
    const WORD: usize = core::mem::size_of::<usize>();
    let size = src.len();
    let first_offset = addr % WORD;
    let last_raw = (size + first_offset) % WORD;
    let last_offset = if last_raw == 0 { WORD } else { last_raw };

    let mut first_mask_bytes = [0xFFu8; WORD];
    first_mask_bytes[..first_offset].fill(0);
    let first_mask = usize::from_ne_bytes(first_mask_bytes);

    let mut last_mask_bytes = [0u8; WORD];
    last_mask_bytes[..last_offset].fill(0xFF);
    let mut last_mask = usize::from_ne_bytes(last_mask_bytes);

    let mut cur_addr = addr - first_offset;
    let mut len = (size + first_offset).div_ceil(WORD);

    let guard = PtraceGuard::attach(unix_tid).map_err(|e| (e, 0))?;

    let res = (|| -> Result<(), u32> {
        if !check_process_write_access(unix_tid, cur_addr, len) {
            return Err(STATUS_ACCESS_DENIED);
        }

        if len > 3 {
            let path = format!("/proc/{unix_pid}/mem");
            if let Ok(file) = OpenOptions::new().write(true).open(&path)
                && file.write_all_at(src, addr as u64).is_ok()
            {
                return Ok(());
            }
        }

        let mut pos = 0usize;
        let mut fo = first_offset;
        if len > 1 {
            let mut word = [0u8; WORD];
            let chunk = WORD - fo;
            word[fo..WORD].copy_from_slice(&src[pos..pos + chunk]);
            write_thread_word(unix_tid, cur_addr, usize::from_ne_bytes(word), first_mask)?;
            pos += chunk;
            cur_addr += WORD;
            fo = 0;
            len -= 1;
        } else {
            last_mask &= first_mask;
        }
        while len > 1 {
            let mut word = [0u8; WORD];
            word.copy_from_slice(&src[pos..pos + WORD]);
            write_thread_word(unix_tid, cur_addr, usize::from_ne_bytes(word), !0usize)?;
            pos += WORD;
            cur_addr += WORD;
            len -= 1;
        }
        let mut word = [0u8; WORD];
        let tail = last_offset - fo;
        word[fo..last_offset].copy_from_slice(&src[pos..pos + tail]);
        write_thread_word(unix_tid, cur_addr, usize::from_ne_bytes(word), last_mask)?;
        Ok(())
    })();

    guard.detach();
    match res {
        Ok(()) => Ok(size.min(u32::MAX as usize) as u32),
        Err(e) => Err((e, 0)),
    }
}

pub fn handle_read_process_memory(
    procs: &ProcessTable,
    threads: &ThreadTable,
    cur_tid: u32,
    handle: u32,
    addr: u64,
    max_size: usize,
) -> Result<(u32, Vec<u8>), u32> {
    let pid = get_process_from_handle_no_store(procs, threads, cur_tid, handle, PROCESS_VM_READ)?;
    let proc = procs.get(pid).ok_or(STATUS_INVALID_HANDLE)?;
    if max_size == 0 {
        return Ok((STATUS_SUCCESS, Vec::new()));
    }
    let (unix_pid, unix_tid) = get_ptrace_thread_ids(proc, threads)?;
    let addr_usize = usize::try_from(addr).map_err(|_| STATUS_ACCESS_DENIED)?;
    if proc.startup_state != StartupState::Done {
        return Err(STATUS_ACCESS_DENIED);
    }

    let mut buf = vec![0u8; max_size];
    if let Some(vm_res) = read_process_memory_vm(unix_pid, addr_usize, &mut buf) {
        vm_res?;
        return Ok((STATUS_SUCCESS, buf));
    }
    read_process_memory_ptrace(unix_pid, unix_tid, addr_usize, &mut buf)?;
    Ok((STATUS_SUCCESS, buf))
}

/// Low-level `write_process_memory` returning `(status, written)` so callers can preserve
/// `WriteProcessMemoryReply::written` even on `STATUS_PARTIAL_COPY` (matching Wine C v932).
pub fn write_process_memory_raw(
    procs: &ProcessTable,
    threads: &ThreadTable,
    cur_tid: u32,
    handle: u32,
    addr: u64,
    data: &[u8],
) -> (u32, u32) {
    let pid = match get_process_from_handle_no_store(
        procs,
        threads,
        cur_tid,
        handle,
        PROCESS_VM_WRITE,
    ) {
        Ok(p) => p,
        Err(e) => return (e, 0),
    };
    let Some(proc) = procs.get(pid) else {
        return (STATUS_INVALID_HANDLE, 0);
    };
    if data.is_empty() {
        return (STATUS_SUCCESS, 0);
    }
    let (unix_pid, unix_tid) = match get_ptrace_thread_ids(proc, threads) {
        Ok(ids) => ids,
        Err(e) => return (e, 0),
    };
    let Ok(addr_usize) = usize::try_from(addr) else {
        return (STATUS_ACCESS_DENIED, 0);
    };
    if proc.startup_state != StartupState::Done {
        return (STATUS_ACCESS_DENIED, 0);
    }

    if let Some(vm_res) = write_process_memory_vm(unix_pid, addr_usize, data) {
        return match vm_res {
            Ok(written) => (STATUS_SUCCESS, written),
            Err((status, written)) => (status, written),
        };
    }
    match write_process_memory_ptrace(unix_pid, unix_tid, addr_usize, data) {
        Ok(written) => (STATUS_SUCCESS, written),
        Err((status, written)) => (status, written),
    }
}

pub fn handle_write_process_memory(
    procs: &ProcessTable,
    threads: &ThreadTable,
    cur_tid: u32,
    handle: u32,
    addr: u64,
    data: &[u8],
) -> Result<u32, u32> {
    let (status, written) = write_process_memory_raw(procs, threads, cur_tid, handle, addr, data);
    if status == STATUS_SUCCESS {
        Ok(written)
    } else {
        Err(status)
    }
}

fn zero_debug_regs(ctx: &mut ContextData) {
    if ctx.machine == IMAGE_FILE_MACHINE_I386 as u32 {
        ctx.debug.i386_regs = Default::default();
    } else {
        ctx.debug.x86_64_regs = Default::default();
    }
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
pub fn get_debug_registers(
    unix_tid: i32,
    system_regs: u32,
    ctx: &mut ContextData,
) -> Result<(), u32> {
    // Zero-ptrace fast path (Yama ptrace_scope=1 safe).
    if (system_regs & SERVER_CTX_DEBUG_REGISTERS) == 0 {
        zero_debug_regs(ctx);
        ctx.flags |= SERVER_CTX_DEBUG_REGISTERS;
        return Ok(());
    }
    if ctx.machine != IMAGE_FILE_MACHINE_I386 as u32
        && ctx.machine != IMAGE_FILE_MACHINE_AMD64 as u32
    {
        return Err(STATUS_INVALID_PARAMETER);
    }

    let guard = PtraceGuard::attach(unix_tid)?;
    let mut data = [0usize; 8];
    let res = (|| -> Result<(), u32> {
        for (i, slot) in data.iter_mut().enumerate() {
            if i == 4 || i == 5 {
                continue;
            }
            clear_errno();
            let val = unsafe { libc::ptrace(libc::PTRACE_PEEKUSER, unix_tid, dr_offset(i), 0usize) };
            let err = last_errno();
            if val == -1 && err != 0 {
                return Err(errno_to_ntstatus(err));
            }
            *slot = val as usize;
        }
        Ok(())
    })();
    guard.detach();
    res?;

    if ctx.machine == IMAGE_FILE_MACHINE_I386 as u32 {
        ctx.debug.i386_regs.dr0 = data[0] as u32;
        ctx.debug.i386_regs.dr1 = data[1] as u32;
        ctx.debug.i386_regs.dr2 = data[2] as u32;
        ctx.debug.i386_regs.dr3 = data[3] as u32;
        ctx.debug.i386_regs.dr6 = data[6] as u32;
        ctx.debug.i386_regs.dr7 = data[7] as u32;
    } else {
        ctx.debug.x86_64_regs.dr0 = data[0] as u64;
        ctx.debug.x86_64_regs.dr1 = data[1] as u64;
        ctx.debug.x86_64_regs.dr2 = data[2] as u64;
        ctx.debug.x86_64_regs.dr3 = data[3] as u64;
        ctx.debug.x86_64_regs.dr6 = data[6] as u64;
        ctx.debug.x86_64_regs.dr7 = data[7] as u64;
    }
    ctx.flags |= SERVER_CTX_DEBUG_REGISTERS;
    Ok(())
}

#[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86"))))]
pub fn get_debug_registers(
    _unix_tid: i32,
    system_regs: u32,
    ctx: &mut ContextData,
) -> Result<(), u32> {
    if (system_regs & SERVER_CTX_DEBUG_REGISTERS) == 0 {
        zero_debug_regs(ctx);
        ctx.flags |= SERVER_CTX_DEBUG_REGISTERS;
        return Ok(());
    }
    Err(STATUS_ACCESS_DENIED)
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
pub fn set_debug_registers(
    unix_tid: i32,
    system_regs: &mut u32,
    ctx: &ContextData,
) -> Result<(), u32> {
    let (dr0, dr1, dr2, dr3, dr6, dr7) = if ctx.machine == IMAGE_FILE_MACHINE_I386 as u32 {
        let r = unsafe { ctx.debug.i386_regs };
        (
            r.dr0 as usize,
            r.dr1 as usize,
            r.dr2 as usize,
            r.dr3 as usize,
            r.dr6 as usize,
            r.dr7 as usize,
        )
    } else if ctx.machine == IMAGE_FILE_MACHINE_AMD64 as u32 {
        let r = unsafe { ctx.debug.x86_64_regs };
        (
            r.dr0 as usize,
            r.dr1 as usize,
            r.dr2 as usize,
            r.dr3 as usize,
            r.dr6 as usize,
            r.dr7 as usize,
        )
    } else {
        return Err(STATUS_INVALID_PARAMETER);
    };

    let guard = PtraceGuard::attach(unix_tid)?;
    let poke = |dr: usize, val: usize| -> Result<(), u32> {
        clear_errno();
        let rc = unsafe { libc::ptrace(libc::PTRACE_POKEUSER, unix_tid, dr_offset(dr), val) };
        if rc == -1 {
            return Err(errno_to_ntstatus(last_errno()));
        }
        Ok(())
    };

    let res = (|| -> Result<(), u32> {
        poke(7, 0)?;
        poke(0, dr0)?;
        poke(1, dr1)?;
        poke(2, dr2)?;
        poke(3, dr3)?;
        poke(6, dr6)?;
        // Linux 2.6.33+ requires enable bits set briefly so PEEKUSER reflects updates later.
        unsafe {
            let _ = libc::ptrace(libc::PTRACE_POKEUSER, unix_tid, dr_offset(7), dr7 | 0x55);
        }
        poke(7, dr7)?;
        Ok(())
    })();

    guard.detach();
    res?;
    *system_regs |= SERVER_CTX_DEBUG_REGISTERS;
    Ok(())
}

#[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86"))))]
pub fn set_debug_registers(
    _unix_tid: i32,
    _system_regs: &mut u32,
    _ctx: &ContextData,
) -> Result<(), u32> {
    Err(STATUS_ACCESS_DENIED)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        IMAGE_FILE_MACHINE_AMD64, PROCESS_VM_READ, SERVER_CTX_DEBUG_REGISTERS,
        STATUS_ACCESS_DENIED, STATUS_SUCCESS,
    };
    use crate::standalone::object::ObjectStore;
    use crate::standalone::process::{PROCESS_ALL_ACCESS, PROCESS_VM_WRITE, StartupState};
    use crate::standalone::sync::SyncEngine;
    use crate::standalone::token::TokenStore;

    fn make_self_env() -> (ObjectStore, ProcessTable, ThreadTable, u32, u32, u32) {
        let mut store = ObjectStore::new();
        let mut tokens = TokenStore::new();
        let mut sync = SyncEngine::detect(0, true, true);
        let mut procs = ProcessTable::new(IMAGE_FILE_MACHINE_AMD64);
        let mut threads = ThreadTable::new();
        let (pid, proc_obj) = procs.create_bootstrap_process(
            &mut store,
            &mut sync,
            &mut tokens,
            None,
            IMAGE_FILE_MACHINE_AMD64,
        );
        let (tid, _) = threads
            .create_bootstrap_thread(&mut procs, &mut store, &mut sync, pid, None, false, false, false)
            .unwrap();
        let my_pid = std::process::id() as i32;
        if let Some(p) = procs.get_mut(pid) {
            p.unix_pid = my_pid;
            p.startup_state = StartupState::Done;
        }
        if let Some(t) = threads.get_mut(tid) {
            t.unix_pid = my_pid;
            t.unix_tid = unsafe { libc::syscall(libc::SYS_gettid) as i32 };
        }
        let h_rw = procs
            .get_mut(pid)
            .unwrap()
            .handles
            .alloc(proc_obj, PROCESS_VM_READ | PROCESS_VM_WRITE, 0)
            .unwrap();
        assert!(store.grab_for_handle(proc_obj));
        let h_none = procs
            .get_mut(pid)
            .unwrap()
            .handles
            .alloc(proc_obj, PROCESS_ALL_ACCESS & !(PROCESS_VM_READ | PROCESS_VM_WRITE), 0)
            .unwrap();
        assert!(store.grab_for_handle(proc_obj));
        (store, procs, threads, tid, h_rw, h_none)
    }

    #[test]
    fn read_and_write_process_memory_self_and_child() {
        let (_store, mut procs, mut threads, tid, h_rw, h_none) = make_self_env();
        let mut buf: [u8; 32] = *b"dolphin-proton-ptrace-init-0000!";
        let addr = buf.as_mut_ptr() as u64;

        let (st, read_data) =
            handle_read_process_memory(&procs, &threads, tid, h_rw, addr, buf.len()).unwrap();
        assert_eq!(st, STATUS_SUCCESS);
        assert_eq!(read_data.as_slice(), &buf);

        let payload = b"UPDATED-VIA-PROCESS-VM-WRITEV-!!";
        let written = handle_write_process_memory(&procs, &threads, tid, h_rw, addr, payload).unwrap();
        assert_eq!(written as usize, payload.len());
        assert_eq!(&buf, payload);

        // Missing PROCESS_VM_READ / PROCESS_VM_WRITE returns STATUS_ACCESS_DENIED.
        assert_eq!(
            handle_read_process_memory(&procs, &threads, tid, h_none, addr, 8),
            Err(STATUS_ACCESS_DENIED)
        );
        assert_eq!(
            handle_write_process_memory(&procs, &threads, tid, h_none, addr, b"nope"),
            Err(STATUS_ACCESS_DENIED)
        );

        // Cross-process read from a real spawned child's first readable ELF mapping.
        let mut child = std::process::Command::new("sleep").arg("10").spawn().unwrap();
        let child_pid = child.id() as i32;
        let maps = std::fs::read_to_string(format!("/proc/{child_pid}/maps")).unwrap();
        let elf_base = maps
            .lines()
            .find(|l| l.contains(" r--p ") || l.contains(" r-xp "))
            .and_then(|l| l.split('-').next())
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
            .unwrap();

        let pid = threads.get(tid).unwrap().pid;
        procs.get_mut(pid).unwrap().unix_pid = child_pid;
        threads.get_mut(tid).unwrap().unix_pid = child_pid;
        threads.get_mut(tid).unwrap().unix_tid = child_pid;

        let child_res = handle_read_process_memory(&procs, &threads, tid, h_rw, elf_base, 4);
        let _ = child.kill();
        let _ = child.wait();
        match child_res {
            Ok((st, hdr)) => {
                assert_eq!(st, STATUS_SUCCESS);
                assert_eq!(hdr.as_slice(), b"\x7fELF");
            }
            // If kernel/sandbox blocks cross-process vm_readv/ptrace, ensure clean error.
            Err(e) => assert_eq!(e, STATUS_ACCESS_DENIED),
        }
    }

    #[test]
    fn ptrace_exiting_target_and_fastpath_debug_regs_never_hang() {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            assert_eq!(dr_offset(0), 848);
            assert_eq!(dr_offset(6), 896);
            assert_eq!(dr_offset(7), 904);
        }

        let mut ctx = ContextData {
            machine: IMAGE_FILE_MACHINE_AMD64 as u32,
            ..Default::default()
        };
        ctx.debug.x86_64_regs.dr0 = 0xDEAD;
        ctx.debug.x86_64_regs.dr7 = 0x1;

        // Fast path: system_regs == 0 must succeed with zeroed DR0..DR7 without calling ptrace.
        assert_eq!(get_debug_registers(-1, 0, &mut ctx), Ok(()));
        assert_ne!(ctx.flags & SERVER_CTX_DEBUG_REGISTERS, 0);
        unsafe {
            assert_eq!(ctx.debug.x86_64_regs.dr0, 0);
            assert_eq!(ctx.debug.x86_64_regs.dr1, 0);
            assert_eq!(ctx.debug.x86_64_regs.dr2, 0);
            assert_eq!(ctx.debug.x86_64_regs.dr3, 0);
            assert_eq!(ctx.debug.x86_64_regs.dr6, 0);
            assert_eq!(ctx.debug.x86_64_regs.dr7, 0);
        }

        // Exited child PID must fail promptly without blocking.
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let dead_pid = child.id() as i32;
        let _ = child.wait().unwrap();

        let (_store, mut procs, mut threads, tid, h_rw, _) = make_self_env();
        let pid = threads.get(tid).unwrap().pid;
        procs.get_mut(pid).unwrap().unix_pid = dead_pid;
        threads.get_mut(tid).unwrap().unix_pid = dead_pid;
        threads.get_mut(tid).unwrap().unix_tid = dead_pid;

        let t0 = Instant::now();
        let rpm = handle_read_process_memory(&procs, &threads, tid, h_rw, 0x1000, 16);
        assert_eq!(rpm, Err(STATUS_ACCESS_DENIED));
        assert!(t0.elapsed() < Duration::from_secs(1));

        let t1 = Instant::now();
        let mut sys_regs = 0u32;
        let sdr = set_debug_registers(dead_pid, &mut sys_regs, &ctx);
        assert_eq!(sdr, Err(STATUS_ACCESS_DENIED));
        assert!(t1.elapsed() < Duration::from_secs(1));
    }
}
