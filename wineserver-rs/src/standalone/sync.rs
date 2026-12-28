use std::cmp::Ordering;
use std::collections::HashMap;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicI32, Ordering as AtomicOrdering};

use crate::ntsync::{NtsyncDevice, NtsyncEvent, NtsyncMutex, NtsyncSemaphore};
use crate::protocol::{
    EVENT_MODIFY_STATE, EVENT_OP_PULSE, EVENT_OP_RESET, EVENT_OP_SET, FSYNC_SHM_PAGE_SIZE,
    FSYNC_USED_BY_SERVER, FsyncType, HANDLE_FLAG_INHERIT, InprocSyncType, MUTANT_QUERY_STATE,
    OBJ_CASE_INSENSITIVE, OBJ_INHERIT, OBJ_OPENIF, OBJ_PERMANENT, SEMAPHORE_MODIFY_STATE,
    STATUS_ABANDONED_WAIT_0, STATUS_ACCESS_DENIED, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
    STATUS_MUTANT_NOT_OWNED, STATUS_NOT_IMPLEMENTED, STATUS_OBJECT_NAME_COLLISION,
    STATUS_OBJECT_NAME_EXISTS, STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_PATH_NOT_FOUND, STATUS_OBJECT_TYPE_MISMATCH, STATUS_SEMAPHORE_LIMIT_EXCEEDED,
    STATUS_SUCCESS, TIMER_MODIFY_STATE, TIMEOUT_INFINITE, parse_object_attributes,
};
use crate::registry::cmp_utf16_ci;
use crate::standalone::handle::HandleTable;
use crate::standalone::namespace::Namespace;
use crate::standalone::object::{ObjectId, ObjectKind, ObjectStore, ObjectTypeId};

const NR_FUTEX_WAITV: libc::c_long = 449;
const FUTEX_WAKE: libc::c_int = 1;
const FSYNC_SLOT_SIZE: usize = 16;
const FSYNC_INITIAL_MAP_WORDS: usize = 256;
const FSYNC_MAP_GROW_WORDS: usize = 256;
const FSYNC_BITS_PER_WORD: usize = 64;
const FSYNC_EVENT_UNUSED_SENTINEL: i32 = 0xdead_beef_u32 as i32;
const BACKSLASH: u16 = b'\\' as u16;

const EVENT_QUERY_STATE: u32 = 0x0001;
const SEMAPHORE_QUERY_STATE: u32 = 0x0001;
const TIMER_QUERY_STATE: u32 = 0x0001;
const STATUS_TOO_MANY_OPENED_FILES: u32 = 0xC000_011F;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SyncTier {
    Ntsync,
    Fsync,
    ServerOnly,
}

pub enum InprocSyncHandle {
    NtsyncEvent(NtsyncEvent),
    NtsyncMutex(NtsyncMutex),
    NtsyncSem(NtsyncSemaphore),
    Fsync { shm_idx: u32, ty: InprocSyncType },
}

impl InprocSyncHandle {
    pub fn as_raw_fd(&self) -> Option<RawFd> {
        match self {
            Self::NtsyncEvent(e) => Some(e.as_raw_fd()),
            Self::NtsyncMutex(m) => Some(m.as_raw_fd()),
            Self::NtsyncSem(s) => Some(s.as_raw_fd()),
            Self::Fsync { .. } => None,
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum InprocSyncTarget {
    Ntsync { ty: i32, fd: RawFd },
    Fsync { ty: i32, shm_idx: u32 },
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct CreateHandleResult {
    pub status: u32,
    pub handle: u32,
    pub obj: ObjectId,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SignalOutcome {
    pub prev_state: i32,
    pub obj: ObjectId,
    /// Number of waiters to wake (`usize::MAX` for all, `1` for single, `0` for none).
    pub wake_count: usize,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ReleaseOutcome {
    pub status: u32,
    pub prev_count: u32,
    pub wake_obj: Option<ObjectId>,
    pub wake_count: usize,
}

impl ReleaseOutcome {
    const fn err(status: u32) -> Self {
        Self {
            status,
            prev_count: 0,
            wake_obj: None,
            wake_count: 0,
        }
    }

    const fn err_with_prev(status: u32, prev_count: u32) -> Self {
        Self {
            status,
            prev_count,
            wake_obj: None,
            wake_count: 0,
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct TimerSetOutcome {
    pub prev_signaled: bool,
    pub obj: ObjectId,
    pub when: i64,
    pub deadline_mono: Option<i64>,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct TimerExpired {
    pub obj: ObjectId,
    pub when: i64,
    pub next_deadline_mono: Option<i64>,
    pub callback: u64,
    pub arg: u64,
    pub thread_tid: Option<u32>,
    pub thread_obj: Option<ObjectId>,
}

/// Formats the `/dev/shm` object name matching Wine C `server/fsync.c:96-99`.
pub fn format_fsync_shm_name(ino: u64) -> String {
    format!("/wine-{ino:x}-fsync")
}

fn probe_futex_waitv() -> bool {
    let ret = unsafe { libc::syscall(NR_FUTEX_WAITV, 0usize, 0usize, 0usize, 0usize, 0usize) };
    if ret == 0 {
        return true;
    }
    let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
    err != libc::ENOSYS && err != libc::EPERM
}

#[inline]
fn futex_wake(addr: *mut i32, val: i32) {
    // Shared memory mapping across processes: do NOT set FUTEX_PRIVATE_FLAG.
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            addr,
            FUTEX_WAKE,
            val,
            ptr::null::<libc::timespec>(),
            0usize,
            0usize,
        );
    }
}

pub struct FsyncShm {
    name: CString,
    fd: OwnedFd,
    shm_size: usize,
    pages: Vec<Option<NonNull<u8>>>,
    free_map: Vec<u64>,
    search_start_hint: usize,
    /// Per-process grab counts: `pid -> (shm_idx -> grab_count)`.
    pid_refs: HashMap<u32, HashMap<u32, u32>>,
}

impl FsyncShm {
    pub fn open(prefix_ino: u64) -> io::Result<Self> {
        let name = CString::new(format_fsync_shm_name(prefix_ino))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        // Match Wine C fsync.c: remove any stale SHM object from a crashed server.
        unsafe {
            libc::shm_unlink(name.as_ptr());
        }

        let raw_fd = unsafe {
            libc::shm_open(
                name.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
                0o600,
            )
        };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        if unsafe { libc::ftruncate(fd.as_raw_fd(), FSYNC_SHM_PAGE_SIZE as libc::off_t) } < 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::shm_unlink(name.as_ptr());
            }
            return Err(err);
        }

        let mut free_map = vec![u64::MAX; FSYNC_INITIAL_MAP_WORDS];
        free_map[0] &= !1u64; // Reserve slot index 0.

        Ok(Self {
            name,
            fd,
            shm_size: FSYNC_SHM_PAGE_SIZE,
            pages: Vec::new(),
            free_map,
            search_start_hint: 0,
            pid_refs: HashMap::new(),
        })
    }

    #[inline]
    fn is_allocated(&self, idx: u32) -> bool {
        if idx == 0 {
            return false;
        }
        let word_idx = (idx as usize) / FSYNC_BITS_PER_WORD;
        let bit = (idx as usize) % FSYNC_BITS_PER_WORD;
        self.free_map
            .get(word_idx)
            .is_some_and(|word| (*word & (1u64 << bit)) == 0)
    }

    fn ensure_page_mapped(&mut self, page_idx: usize) -> io::Result<NonNull<u8>> {
        if page_idx >= self.pages.len() {
            self.pages.resize(page_idx + 1, None);
        }
        if let Some(ptr) = self.pages[page_idx] {
            return Ok(ptr);
        }
        let offset = (page_idx * FSYNC_SHM_PAGE_SIZE) as libc::off_t;
        let addr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                FSYNC_SHM_PAGE_SIZE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                self.fd.as_raw_fd(),
                offset,
            )
        };
        if addr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let nn = NonNull::new(addr.cast::<u8>()).expect("mmap returned non-null valid pointer");
        self.pages[page_idx] = Some(nn);
        Ok(nn)
    }

    #[inline]
    fn mapped_slot_ptr(&self, idx: u32) -> Option<*mut i32> {
        if !self.is_allocated(idx) {
            return None;
        }
        let byte_off = (idx as usize).checked_mul(FSYNC_SLOT_SIZE)?;
        let page_idx = byte_off / FSYNC_SHM_PAGE_SIZE;
        let page_off = byte_off % FSYNC_SHM_PAGE_SIZE;
        let page = self.pages.get(page_idx).copied().flatten()?;
        // Safety: page is mapped for FSYNC_SHM_PAGE_SIZE bytes and FSYNC_SLOT_SIZE == 16 divides it.
        Some(unsafe { page.as_ptr().add(page_off).cast::<i32>() })
    }

    fn alloc_idx_from_word(&mut self, word_idx: usize) -> Option<u32> {
        let word = self.free_map[word_idx];
        if word == 0 {
            return None;
        }
        let bit = word.trailing_zeros() as usize;
        self.free_map[word_idx] = word & !(1u64 << bit);
        self.search_start_hint = if self.free_map[word_idx] != 0 {
            word_idx
        } else {
            word_idx + 1
        };
        Some((word_idx * FSYNC_BITS_PER_WORD + bit) as u32)
    }

    fn release_idx_bit(&mut self, idx: u32) {
        let word_idx = (idx as usize) / FSYNC_BITS_PER_WORD;
        let bit = (idx as usize) % FSYNC_BITS_PER_WORD;
        if let Some(word) = self.free_map.get_mut(word_idx) {
            *word |= 1u64 << bit;
            if word_idx < self.search_start_hint {
                self.search_start_hint = word_idx;
            }
        }
    }

    pub fn alloc_slot(&mut self, low: i32, high: i32) -> io::Result<u32> {
        let prev_hint = self.search_start_hint;
        let mut chosen = None;
        for word_idx in self.search_start_hint..self.free_map.len() {
            if let Some(idx) = self.alloc_idx_from_word(word_idx) {
                chosen = Some(idx);
                break;
            }
        }

        let idx = match chosen {
            Some(idx) => idx,
            None => {
                let old_len = self.free_map.len();
                self.free_map
                    .resize(old_len + FSYNC_MAP_GROW_WORDS, u64::MAX);
                self.alloc_idx_from_word(old_len)
                    .expect("freshly grown free_map word must have a free bit")
            }
        };

        let required_end = match (idx as usize)
            .checked_add(1)
            .and_then(|n| n.checked_mul(FSYNC_SLOT_SIZE))
        {
            Some(end) => end,
            None => {
                self.release_idx_bit(idx);
                self.search_start_hint = prev_hint.min(self.search_start_hint);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "fsync shm index overflow",
                ));
            }
        };

        if required_end > self.shm_size {
            let new_size = required_end.div_ceil(FSYNC_SHM_PAGE_SIZE) * FSYNC_SHM_PAGE_SIZE;
            if unsafe { libc::ftruncate(self.fd.as_raw_fd(), new_size as libc::off_t) } < 0 {
                let err = io::Error::last_os_error();
                self.release_idx_bit(idx);
                self.search_start_hint = prev_hint.min(self.search_start_hint);
                return Err(err);
            }
            self.shm_size = new_size;
        }

        let byte_off = (idx as usize) * FSYNC_SLOT_SIZE;
        let page_idx = byte_off / FSYNC_SHM_PAGE_SIZE;
        let page_off = byte_off % FSYNC_SHM_PAGE_SIZE;
        let page = match self.ensure_page_mapped(page_idx) {
            Ok(page) => page,
            Err(err) => {
                self.release_idx_bit(idx);
                self.search_start_hint = prev_hint.min(self.search_start_hint);
                return Err(err);
            }
        };

        // Safety: page is mapped and aligned to 4096; page_off is a multiple of 16.
        unsafe {
            let slot = page.as_ptr().add(page_off).cast::<i32>();
            AtomicI32::from_ptr(slot).store(low, AtomicOrdering::SeqCst);
            AtomicI32::from_ptr(slot.add(1)).store(high, AtomicOrdering::SeqCst);
            AtomicI32::from_ptr(slot.add(2)).store(1, AtomicOrdering::SeqCst);
            AtomicI32::from_ptr(slot.add(3)).store(0, AtomicOrdering::SeqCst);
        }

        Ok(idx)
    }

    pub fn grab_slot(&self, idx: u32) -> Result<u32, u32> {
        let Some(slot) = self.mapped_slot_ptr(idx) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        let ref_cnt = unsafe { AtomicI32::from_ptr(slot.add(2)) };
        let mut cur = ref_cnt.load(AtomicOrdering::SeqCst);
        loop {
            if cur <= 0 || cur == i32::MAX {
                return Err(STATUS_INVALID_PARAMETER);
            }
            match ref_cnt.compare_exchange_weak(
                cur,
                cur + 1,
                AtomicOrdering::SeqCst,
                AtomicOrdering::SeqCst,
            ) {
                Ok(_) => return Ok(idx),
                Err(next) => cur = next,
            }
        }
    }

    pub fn grab_slot_for_process(&mut self, idx: u32, pid: u32) -> Result<u32, u32> {
        let cur_pid_refs = self
            .pid_refs
            .get(&pid)
            .and_then(|slots| slots.get(&idx))
            .copied()
            .unwrap_or(0);
        if cur_pid_refs == u32::MAX {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let grabbed = self.grab_slot(idx)?;
        if let Some(slot) = self.mapped_slot_ptr(grabbed) {
            unsafe {
                AtomicI32::from_ptr(slot.add(3)).store(pid as i32, AtomicOrdering::SeqCst);
            }
        }
        *self
            .pid_refs
            .entry(pid)
            .or_default()
            .entry(grabbed)
            .or_insert(0) += 1;
        Ok(grabbed)
    }

    fn free_slot_n(&mut self, idx: u32, count: u32) -> Result<(), u32> {
        if count == 0 {
            return Ok(());
        }
        let Some(slot) = self.mapped_slot_ptr(idx) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        let ref_cnt = unsafe { AtomicI32::from_ptr(slot.add(2)) };
        let mut cur = ref_cnt.load(AtomicOrdering::SeqCst);
        loop {
            if cur <= 0 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let dec = i32::try_from(count).map_or(cur, |c| c.min(cur));
            let next = cur - dec;
            match ref_cnt.compare_exchange_weak(
                cur,
                next,
                AtomicOrdering::SeqCst,
                AtomicOrdering::SeqCst,
            ) {
                Ok(_) => {
                    if next == 0 {
                        self.release_idx_bit(idx);
                    }
                    return Ok(());
                }
                Err(observed) => cur = observed,
            }
        }
    }

    pub fn free_slot(&mut self, idx: u32) -> Result<(), u32> {
        self.free_slot_n(idx, 1)
    }

    pub fn free_slot_for_process(&mut self, idx: u32, pid: u32) -> Result<(), u32> {
        let held = self
            .pid_refs
            .get(&pid)
            .and_then(|slots| slots.get(&idx))
            .copied()
            .unwrap_or(0);
        if held == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.free_slot_n(idx, 1)?;
        if let Some(slots) = self.pid_refs.get_mut(&pid) {
            if held == 1 {
                slots.remove(&idx);
                if slots.is_empty() {
                    self.pid_refs.remove(&pid);
                }
            } else if let Some(entry) = slots.get_mut(&idx) {
                *entry -= 1;
            }
        }
        Ok(())
    }

    pub fn set_event(&self, idx: u32) {
        let Some(slot) = self.mapped_slot_ptr(idx) else {
            return;
        };
        let signaled = unsafe { AtomicI32::from_ptr(slot) };
        if signaled.swap(1, AtomicOrdering::SeqCst) == 0 {
            futex_wake(slot, i32::MAX);
        }
    }

    pub fn reset_event(&self, idx: u32) {
        let Some(slot) = self.mapped_slot_ptr(idx) else {
            return;
        };
        unsafe {
            AtomicI32::from_ptr(slot).store(0, AtomicOrdering::SeqCst);
        }
    }

    pub fn abandon_mutex(&self, idx: u32, tid: u32) {
        let Some(slot) = self.mapped_slot_ptr(idx) else {
            return;
        };
        let owner = unsafe { AtomicI32::from_ptr(slot) };
        let count = unsafe { AtomicI32::from_ptr(slot.add(1)) };
        let expected = tid as i32;
        if owner.load(AtomicOrdering::SeqCst) != expected {
            return;
        }
        // `tid` is dead/quiescent, so clear recursion count before publishing `-1`
        // to avoid clobbering a new owner's count after the CAS.
        count.store(0, AtomicOrdering::SeqCst);
        if owner
            .compare_exchange(
                expected,
                -1,
                AtomicOrdering::SeqCst,
                AtomicOrdering::SeqCst,
            )
            .is_ok()
        {
            futex_wake(slot, i32::MAX);
        }
    }

    /// Reclaims every SHM slot reference still held by `pid` without touching
    /// the server's own reference or references owned by other live processes.
    pub fn cleanup_process(&mut self, pid: u32) {
        let Some(owned) = self.pid_refs.remove(&pid) else {
            return;
        };
        for (idx, grab_count) in owned {
            let _ = self.free_slot_n(idx, grab_count);
        }
    }

    pub fn read_slot(&self, idx: u32) -> Option<[i32; 4]> {
        let slot = self.mapped_slot_ptr(idx)?;
        unsafe {
            Some([
                AtomicI32::from_ptr(slot).load(AtomicOrdering::SeqCst),
                AtomicI32::from_ptr(slot.add(1)).load(AtomicOrdering::SeqCst),
                AtomicI32::from_ptr(slot.add(2)).load(AtomicOrdering::SeqCst),
                AtomicI32::from_ptr(slot.add(3)).load(AtomicOrdering::SeqCst),
            ])
        }
    }
}

impl Drop for FsyncShm {
    fn drop(&mut self) {
        for ptr in self.pages.drain(..).flatten() {
            unsafe {
                libc::munmap(ptr.as_ptr().cast::<libc::c_void>(), FSYNC_SHM_PAGE_SIZE);
            }
        }
        unsafe {
            libc::shm_unlink(self.name.as_ptr());
        }
    }
}

struct EventState {
    manual: bool,
    signaled: bool,
    inproc: Option<InprocSyncHandle>,
}

struct KeyedEventState;

struct MutexState {
    obj: ObjectId,
    owner_tid: Option<u32>,
    count: u32,
    abandoned: bool,
    inproc: Option<InprocSyncHandle>,
}

struct SemaphoreState {
    count: u32,
    max: u32,
    inproc: Option<InprocSyncHandle>,
}

struct TimerState {
    manual: bool,
    signaled: bool,
    period_ms: u32,
    when: i64,
    armed: bool,
    callback: u64,
    arg: u64,
    thread_tid: Option<u32>,
    thread_obj: Option<ObjectId>,
    inproc: Option<InprocSyncHandle>,
}

struct Slab<T> {
    slots: Vec<Option<T>>,
    freelist: Vec<usize>,
}

impl<T> Default for Slab<T> {
    fn default() -> Self {
        Self {
            slots: Vec::new(),
            freelist: Vec::new(),
        }
    }
}

impl<T> Slab<T> {
    fn insert(&mut self, value: T) -> usize {
        if let Some(idx) = self.freelist.pop() {
            self.slots[idx] = Some(value);
            idx
        } else {
            let idx = self.slots.len();
            self.slots.push(Some(value));
            idx
        }
    }

    fn get(&self, idx: usize) -> Option<&T> {
        self.slots.get(idx).and_then(Option::as_ref)
    }

    fn get_mut(&mut self, idx: usize) -> Option<&mut T> {
        self.slots.get_mut(idx).and_then(Option::as_mut)
    }

    fn remove(&mut self, idx: usize) -> Option<T> {
        let val = self.slots.get_mut(idx)?.take()?;
        self.freelist.push(idx);
        Some(val)
    }
}

pub(crate) enum NamedSlot {
    Unnamed,
    Existing(ObjectId),
    New {
        parent_dir: ObjectId,
        leaf: Vec<u16>,
        case_insensitive: bool,
    },
}

fn decode_utf16_bytes(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&b| u16::from_ne_bytes(b))
        .collect()
}

fn names_match(a: &[u16], b: &[u16], case_insensitive: bool) -> bool {
    if case_insensitive {
        cmp_utf16_ci(a, b) == Ordering::Equal
    } else {
        a == b
    }
}

pub(crate) fn resolve_root_dir(handles: &HandleTable, rootdir: u32) -> Result<Option<ObjectId>, u32> {
    if rootdir == 0 {
        return Ok(None);
    }
    handles
        .get(rootdir)
        .map(|entry| Some(entry.obj))
        .ok_or(STATUS_INVALID_HANDLE)
}

pub(crate) fn prepare_named_slot(
    store: &ObjectStore,
    ns: &Namespace,
    handles: &HandleTable,
    rootdir: u32,
    attributes: u32,
    name_utf16: &[u16],
    expected_type: ObjectTypeId,
) -> Result<NamedSlot, u32> {
    if name_utf16.is_empty() {
        return Ok(NamedSlot::Unnamed);
    }
    let root_obj = resolve_root_dir(handles, rootdir)?;
    let case_insensitive = (attributes & OBJ_CASE_INSENSITIVE) != 0;

    let (parent_dir, leaf) = if let Some(dir) = root_obj {
        if name_utf16.first().copied() == Some(BACKSLASH) {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        if let Some(pos) = name_utf16.iter().rposition(|&ch| ch == BACKSLASH) {
            let parent_sub = &name_utf16[..pos];
            let leaf = &name_utf16[pos + 1..];
            let res = ns
                .resolve_path(store, Some(dir), parent_sub, case_insensitive, false)
                .map_err(|e| {
                    if e == STATUS_OBJECT_NAME_NOT_FOUND {
                        STATUS_OBJECT_PATH_NOT_FOUND
                    } else {
                        e
                    }
                })?;
            if !res.remaining.is_empty() {
                return Err(STATUS_OBJECT_TYPE_MISMATCH);
            }
            (res.object, leaf)
        } else {
            (dir, name_utf16)
        }
    } else {
        if name_utf16.first().copied() != Some(BACKSLASH) {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        let pos = name_utf16
            .iter()
            .rposition(|&ch| ch == BACKSLASH)
            .expect("leading backslash exists");
        let leaf = &name_utf16[pos + 1..];
        let parent_dir = if pos == 0 {
            ns.root
        } else {
            let parent_sub = &name_utf16[..pos];
            let res = ns
                .resolve_path(store, None, parent_sub, case_insensitive, false)
                .map_err(|e| {
                    if e == STATUS_OBJECT_NAME_NOT_FOUND {
                        STATUS_OBJECT_PATH_NOT_FOUND
                    } else {
                        e
                    }
                })?;
            if !res.remaining.is_empty() {
                return Err(STATUS_OBJECT_TYPE_MISMATCH);
            }
            res.object
        };
        (parent_dir, leaf)
    };

    if leaf.is_empty() {
        return Err(STATUS_OBJECT_NAME_INVALID);
    }

    let Some(dir_hdr) = store.get(parent_dir) else {
        return Err(STATUS_OBJECT_PATH_NOT_FOUND);
    };
    let ObjectKind::Directory(dir_data) = &dir_hdr.kind else {
        return Err(STATUS_OBJECT_TYPE_MISMATCH);
    };

    if let Some((_, existing_id)) = dir_data
        .entries
        .iter()
        .find(|(existing_name, _)| names_match(existing_name, leaf, case_insensitive))
    {
        if (attributes & OBJ_OPENIF) == 0 {
            return Err(STATUS_OBJECT_NAME_COLLISION);
        }
        let existing_hdr = store.get(*existing_id).ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
        if existing_hdr.type_id != expected_type {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        }
        return Ok(NamedSlot::Existing(*existing_id));
    }

    Ok(NamedSlot::New {
        parent_dir,
        leaf: leaf.to_vec(),
        case_insensitive,
    })
}

fn alloc_handle_for_obj(
    store: &mut ObjectStore,
    handles: &mut HandleTable,
    obj: ObjectId,
    type_id: ObjectTypeId,
    access: u32,
    attributes: u32,
) -> Result<u32, u32> {
    let mapped_access = type_id.map_access(access);
    let flags = if (attributes & OBJ_INHERIT) != 0 {
        HANDLE_FLAG_INHERIT
    } else {
        0
    };
    let handle = handles.alloc(obj, mapped_access, flags)?;
    store.grab_for_handle(obj);
    Ok(handle)
}

#[allow(clippy::too_many_arguments)]
fn open_named_object(
    store: &mut ObjectStore,
    ns: &Namespace,
    handles: &mut HandleTable,
    access: u32,
    attributes: u32,
    rootdir: u32,
    name_utf16: &[u16],
    expected_type: ObjectTypeId,
) -> Result<u32, u32> {
    let root_obj = resolve_root_dir(handles, rootdir)?;
    let case_insensitive = (attributes & OBJ_CASE_INSENSITIVE) != 0;
    let resolved = ns.resolve_path(store, root_obj, name_utf16, case_insensitive, false)?;
    if !resolved.remaining.is_empty() {
        return Err(STATUS_OBJECT_TYPE_MISMATCH);
    }
    let hdr = store
        .get(resolved.object)
        .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
    if hdr.type_id != expected_type {
        return Err(STATUS_OBJECT_TYPE_MISMATCH);
    }
    alloc_handle_for_obj(
        store,
        handles,
        resolved.object,
        expected_type,
        access,
        attributes,
    )
}

pub struct SyncEngine {
    tier: SyncTier,
    ntsync: Option<NtsyncDevice>,
    fsync: Option<FsyncShm>,
    events: Slab<EventState>,
    keyed_events: Slab<KeyedEventState>,
    mutexes: Slab<MutexState>,
    semaphores: Slab<SemaphoreState>,
    timers: Slab<TimerState>,
    /// Tracks ServerOnly owned mutexes per thread ID for fast abandonment.
    thread_mutexes: HashMap<u32, Vec<(ObjectId, usize)>>,
}

impl SyncEngine {
    pub fn detect(prefix_ino: u64, no_ntsync: bool, no_fsync: bool) -> Self {
        Self::detect_with_shm_opener(prefix_ino, no_ntsync, no_fsync, FsyncShm::open)
    }

    pub fn detect_with_shm_opener<F>(
        prefix_ino: u64,
        no_ntsync: bool,
        no_fsync: bool,
        open_shm: F,
    ) -> Self
    where
        F: FnOnce(u64) -> io::Result<FsyncShm>,
    {
        if !no_ntsync && let Ok(dev) = NtsyncDevice::open() {
            return Self::new_with_tier(SyncTier::Ntsync, Some(dev), None);
        }
        if !no_fsync
            && probe_futex_waitv()
            && let Ok(shm) = open_shm(prefix_ino)
        {
            return Self::new_with_tier(SyncTier::Fsync, None, Some(shm));
        }
        Self::new_with_tier(SyncTier::ServerOnly, None, None)
    }

    fn new_with_tier(
        tier: SyncTier,
        ntsync: Option<NtsyncDevice>,
        fsync: Option<FsyncShm>,
    ) -> Self {
        Self {
            tier,
            ntsync,
            fsync,
            events: Slab::default(),
            keyed_events: Slab::default(),
            mutexes: Slab::default(),
            semaphores: Slab::default(),
            timers: Slab::default(),
            thread_mutexes: HashMap::new(),
        }
    }

    pub fn tier(&self) -> SyncTier {
        self.tier
    }

    pub fn ntsync_device_fd(&self) -> Option<RawFd> {
        self.ntsync.as_ref().map(AsRawFd::as_raw_fd)
    }

    pub fn fsync_shm(&self) -> Option<&FsyncShm> {
        self.fsync.as_ref()
    }

    pub fn fsync_shm_mut(&mut self) -> Option<&mut FsyncShm> {
        self.fsync.as_mut()
    }

    pub fn inproc_device_handle(&self, pid: u32) -> u32 {
        match self.tier {
            SyncTier::Ntsync => pid | 1,
            SyncTier::Fsync => FSYNC_USED_BY_SERVER,
            SyncTier::ServerOnly => 0,
        }
    }

    pub fn create_internal_sync(&mut self, manual: bool, signaled: bool) -> Option<InprocSyncHandle> {
        match self.tier {
            SyncTier::Ntsync => self
                .ntsync
                .as_ref()?
                .create_event(manual, signaled)
                .ok()
                .map(InprocSyncHandle::NtsyncEvent),
            SyncTier::Fsync => self
                .fsync
                .as_mut()?
                .alloc_slot(i32::from(signaled), FSYNC_EVENT_UNUSED_SENTINEL)
                .ok()
                .map(|shm_idx| InprocSyncHandle::Fsync {
                    shm_idx,
                    ty: InprocSyncType::Internal,
                }),
            SyncTier::ServerOnly => None,
        }
    }

    pub fn destroy_inproc_sync(&mut self, h: InprocSyncHandle) {
        if let InprocSyncHandle::Fsync { shm_idx, .. } = h
            && let Some(shm) = self.fsync.as_mut()
        {
            let _ = shm.free_slot(shm_idx);
        }
    }

    fn signal_inproc_inner(fsync: Option<&FsyncShm>, h: &InprocSyncHandle) {
        match h {
            InprocSyncHandle::NtsyncEvent(ev) => {
                let _ = ev.set();
            }
            InprocSyncHandle::Fsync { shm_idx, .. } => {
                if let Some(shm) = fsync {
                    shm.set_event(*shm_idx);
                }
            }
            InprocSyncHandle::NtsyncMutex(_) | InprocSyncHandle::NtsyncSem(_) => {}
        }
    }

    fn reset_inproc_inner(fsync: Option<&FsyncShm>, h: &InprocSyncHandle) {
        match h {
            InprocSyncHandle::NtsyncEvent(ev) => {
                let _ = ev.reset();
            }
            InprocSyncHandle::Fsync { shm_idx, .. } => {
                if let Some(shm) = fsync {
                    shm.reset_event(*shm_idx);
                }
            }
            InprocSyncHandle::NtsyncMutex(_) | InprocSyncHandle::NtsyncSem(_) => {}
        }
    }

    pub fn signal_inproc(&self, h: &InprocSyncHandle) {
        Self::signal_inproc_inner(self.fsync.as_ref(), h);
    }

    pub fn reset_inproc(&self, h: &InprocSyncHandle) {
        Self::reset_inproc_inner(self.fsync.as_ref(), h);
    }

    pub fn export_inproc_sync(
        &mut self,
        h: &InprocSyncHandle,
        manual: bool,
        internal: bool,
        pid: u32,
    ) -> Result<InprocSyncTarget, u32> {
        match (self.tier, h) {
            (SyncTier::Ntsync, InprocSyncHandle::NtsyncEvent(ev)) => Ok(InprocSyncTarget::Ntsync {
                ty: if internal {
                    InprocSyncType::Internal as i32
                } else {
                    InprocSyncType::Event as i32
                },
                fd: ev.as_raw_fd(),
            }),
            (SyncTier::Ntsync, InprocSyncHandle::NtsyncMutex(m)) => Ok(InprocSyncTarget::Ntsync {
                ty: InprocSyncType::Mutex as i32,
                fd: m.as_raw_fd(),
            }),
            (SyncTier::Ntsync, InprocSyncHandle::NtsyncSem(s)) => Ok(InprocSyncTarget::Ntsync {
                ty: InprocSyncType::Semaphore as i32,
                fd: s.as_raw_fd(),
            }),
            (SyncTier::Fsync, InprocSyncHandle::Fsync { shm_idx, ty }) => {
                let shm = self.fsync.as_mut().ok_or(STATUS_NOT_IMPLEMENTED)?;
                let grabbed = shm.grab_slot_for_process(*shm_idx, pid)?;
                let wire_ty = match ty {
                    InprocSyncType::Internal => {
                        if manual {
                            FsyncType::ManualServer as i32
                        } else {
                            FsyncType::AutoServer as i32
                        }
                    }
                    InprocSyncType::Event => {
                        if manual {
                            FsyncType::ManualEvent as i32
                        } else {
                            FsyncType::AutoEvent as i32
                        }
                    }
                    InprocSyncType::Mutex => FsyncType::Mutex as i32,
                    InprocSyncType::Semaphore => FsyncType::Semaphore as i32,
                    InprocSyncType::Unknown => return Err(STATUS_NOT_IMPLEMENTED),
                };
                Ok(InprocSyncTarget::Fsync {
                    ty: wire_ty,
                    shm_idx: grabbed,
                })
            }
            _ => Err(STATUS_NOT_IMPLEMENTED),
        }
    }

    pub fn get_inproc_sync_for_obj(
        &mut self,
        obj: ObjectId,
        store: &ObjectStore,
        pid: u32,
    ) -> Result<InprocSyncTarget, u32> {
        if self.tier == SyncTier::ServerOnly {
            return Err(STATUS_NOT_IMPLEMENTED);
        }
        let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
        let (shm_idx, ty, manual, internal) = match hdr.kind {
            ObjectKind::Event(idx) => {
                let ev = self.events.get(idx).ok_or(STATUS_NOT_IMPLEMENTED)?;
                let h = ev.inproc.as_ref().ok_or(STATUS_NOT_IMPLEMENTED)?;
                match h {
                    InprocSyncHandle::Fsync { shm_idx, ty } => (*shm_idx, *ty, ev.manual, false),
                    _ => return self.export_ntsync_handle(h, false),
                }
            }
            ObjectKind::Mutex(idx) => {
                let mtx = self.mutexes.get(idx).ok_or(STATUS_NOT_IMPLEMENTED)?;
                let h = mtx.inproc.as_ref().ok_or(STATUS_NOT_IMPLEMENTED)?;
                match h {
                    InprocSyncHandle::Fsync { shm_idx, ty } => (*shm_idx, *ty, false, false),
                    _ => return self.export_ntsync_handle(h, false),
                }
            }
            ObjectKind::Semaphore(idx) => {
                let sem = self.semaphores.get(idx).ok_or(STATUS_NOT_IMPLEMENTED)?;
                let h = sem.inproc.as_ref().ok_or(STATUS_NOT_IMPLEMENTED)?;
                match h {
                    InprocSyncHandle::Fsync { shm_idx, ty } => (*shm_idx, *ty, false, false),
                    _ => return self.export_ntsync_handle(h, false),
                }
            }
            ObjectKind::Timer(idx) => {
                let tmr = self.timers.get(idx).ok_or(STATUS_NOT_IMPLEMENTED)?;
                let h = tmr.inproc.as_ref().ok_or(STATUS_NOT_IMPLEMENTED)?;
                // Timer internal sync is always a manual-reset internal event.
                match h {
                    InprocSyncHandle::Fsync { shm_idx, ty } => (*shm_idx, *ty, true, true),
                    _ => return self.export_ntsync_handle(h, true),
                }
            }
            _ => return Err(STATUS_NOT_IMPLEMENTED),
        };
        let handle = InprocSyncHandle::Fsync { shm_idx, ty };
        self.export_inproc_sync(&handle, manual, internal, pid)
    }

    fn export_ntsync_handle(
        &self,
        h: &InprocSyncHandle,
        internal: bool,
    ) -> Result<InprocSyncTarget, u32> {
        match (self.tier, h) {
            (SyncTier::Ntsync, InprocSyncHandle::NtsyncEvent(ev)) => Ok(InprocSyncTarget::Ntsync {
                ty: if internal {
                    InprocSyncType::Internal as i32
                } else {
                    InprocSyncType::Event as i32
                },
                fd: ev.as_raw_fd(),
            }),
            (SyncTier::Ntsync, InprocSyncHandle::NtsyncMutex(m)) => Ok(InprocSyncTarget::Ntsync {
                ty: InprocSyncType::Mutex as i32,
                fd: m.as_raw_fd(),
            }),
            (SyncTier::Ntsync, InprocSyncHandle::NtsyncSem(s)) => Ok(InprocSyncTarget::Ntsync {
                ty: InprocSyncType::Semaphore as i32,
                fd: s.as_raw_fd(),
            }),
            _ => Err(STATUS_NOT_IMPLEMENTED),
        }
    }

    pub fn fsync_free_shm_idx(&mut self, shm_idx: u32, pid: u32) -> u32 {
        if self.tier != SyncTier::Fsync {
            return STATUS_NOT_IMPLEMENTED;
        }
        let Some(shm) = self.fsync.as_mut() else {
            return STATUS_NOT_IMPLEMENTED;
        };
        match shm.free_slot_for_process(shm_idx, pid) {
            Ok(()) => STATUS_SUCCESS,
            Err(err) => err,
        }
    }

    fn create_event_inproc(&mut self, manual: bool, signaled: bool) -> Result<Option<InprocSyncHandle>, u32> {
        match self.tier {
            SyncTier::Ntsync => self
                .ntsync
                .as_ref()
                .ok_or(STATUS_TOO_MANY_OPENED_FILES)?
                .create_event(manual, signaled)
                .map(|ev| Some(InprocSyncHandle::NtsyncEvent(ev)))
                .map_err(|_| STATUS_TOO_MANY_OPENED_FILES),
            SyncTier::Fsync => self
                .fsync
                .as_mut()
                .ok_or(STATUS_TOO_MANY_OPENED_FILES)?
                .alloc_slot(i32::from(signaled), FSYNC_EVENT_UNUSED_SENTINEL)
                .map(|shm_idx| {
                    Some(InprocSyncHandle::Fsync {
                        shm_idx,
                        ty: InprocSyncType::Event,
                    })
                })
                .map_err(|_| STATUS_TOO_MANY_OPENED_FILES),
            SyncTier::ServerOnly => Ok(None),
        }
    }

    fn create_mutex_inproc(&mut self, owner: u32, count: u32) -> Result<Option<InprocSyncHandle>, u32> {
        match self.tier {
            SyncTier::Ntsync => self
                .ntsync
                .as_ref()
                .ok_or(STATUS_TOO_MANY_OPENED_FILES)?
                .create_mutex(owner, count)
                .map(|m| Some(InprocSyncHandle::NtsyncMutex(m)))
                .map_err(|_| STATUS_TOO_MANY_OPENED_FILES),
            SyncTier::Fsync => self
                .fsync
                .as_mut()
                .ok_or(STATUS_TOO_MANY_OPENED_FILES)?
                .alloc_slot(owner as i32, count as i32)
                .map(|shm_idx| {
                    Some(InprocSyncHandle::Fsync {
                        shm_idx,
                        ty: InprocSyncType::Mutex,
                    })
                })
                .map_err(|_| STATUS_TOO_MANY_OPENED_FILES),
            SyncTier::ServerOnly => Ok(None),
        }
    }

    fn create_semaphore_inproc(&mut self, initial: u32, max: u32) -> Result<Option<InprocSyncHandle>, u32> {
        match self.tier {
            SyncTier::Ntsync => self
                .ntsync
                .as_ref()
                .ok_or(STATUS_TOO_MANY_OPENED_FILES)?
                .create_semaphore(initial, max)
                .map(|s| Some(InprocSyncHandle::NtsyncSem(s)))
                .map_err(|_| STATUS_TOO_MANY_OPENED_FILES),
            SyncTier::Fsync => self
                .fsync
                .as_mut()
                .ok_or(STATUS_TOO_MANY_OPENED_FILES)?
                .alloc_slot(initial as i32, max as i32)
                .map(|shm_idx| {
                    Some(InprocSyncHandle::Fsync {
                        shm_idx,
                        ty: InprocSyncType::Semaphore,
                    })
                })
                .map_err(|_| STATUS_TOO_MANY_OPENED_FILES),
            SyncTier::ServerOnly => Ok(None),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_create(
        &mut self,
        store: &mut ObjectStore,
        ns: &Namespace,
        handles: &mut HandleTable,
        slot: NamedSlot,
        kind: ObjectKind,
        type_id: ObjectTypeId,
        access: u32,
        attributes: u32,
        sd: &[u8],
    ) -> Result<CreateHandleResult, u32> {
        let permanent = (attributes & OBJ_PERMANENT) != 0;
        let obj = store.insert(kind.clone(), type_id, permanent, sd.to_vec());

        if let NamedSlot::New {
            parent_dir,
            leaf,
            case_insensitive,
        } = slot
            && let Err(err) = ns.insert_named(store, parent_dir, leaf, obj, case_insensitive)
        {
            store.make_temporary(obj);
            let _ = store.release(obj);
            self.destroy_object(&kind);
            return Err(err);
        }

        let handle = match alloc_handle_for_obj(store, handles, obj, type_id, access, attributes) {
            Ok(h) => h,
            Err(err) => {
                if store.get(obj).is_some_and(|h| h.parent_dir.is_some()) {
                    ns.unlink_named(store, obj);
                }
                store.make_temporary(obj);
                let _ = store.release(obj);
                self.destroy_object(&kind);
                return Err(err);
            }
        };

        // Drop the initial creator reference so handle_count owns the live object (unless permanent).
        let _ = store.release(obj);
        Ok(CreateHandleResult {
            status: STATUS_SUCCESS,
            handle,
            obj,
        })
    }

    /// Creates an unnamed kernel-owned Event object (ref_count = 1, no handle allocated).
    pub fn create_event_object(
        &mut self,
        store: &mut ObjectStore,
        manual_reset: bool,
        initial_state: bool,
    ) -> Result<ObjectId, u32> {
        let inproc = self.create_event_inproc(manual_reset, initial_state)?;
        let idx = self.events.insert(EventState {
            manual: manual_reset,
            signaled: initial_state,
            inproc,
        });
        Ok(store.insert(
            ObjectKind::Event(idx),
            ObjectTypeId::Event,
            false,
            Vec::new(),
        ))
    }

    /// Creates an unnamed kernel-owned KeyedEvent object (ref_count = 1, no handle allocated).
    pub fn create_keyed_event_object(&mut self, store: &mut ObjectStore) -> ObjectId {
        let idx = self.keyed_events.insert(KeyedEventState);
        store.insert(
            ObjectKind::KeyedEvent(idx),
            ObjectTypeId::KeyedEvent,
            false,
            Vec::new(),
        )
    }

    /// Signals a standalone `Event` object across all sync tiers (used for
    /// server-initiated notifications such as `set_registry_notification`).
    pub fn signal_event_object(
        &mut self,
        store: &ObjectStore,
        obj: ObjectId,
    ) -> Option<SignalOutcome> {
        let hdr = store.get(obj)?;
        let ObjectKind::Event(idx) = hdr.kind else {
            return None;
        };
        let ev = self.events.get_mut(idx)?;
        let prev_state = i32::from(ev.signaled);
        ev.signaled = true;
        if let Some(ref h) = ev.inproc {
            Self::signal_inproc_inner(self.fsync.as_ref(), h);
        }
        Some(SignalOutcome {
            prev_state,
            obj,
            wake_count: if ev.manual { usize::MAX } else { 1 },
        })
    }

    /// Resets a standalone `Event` object across all sync tiers (used when arming
    /// `set_registry_notification`, matching Wine C `server/registry.c:2584`).
    pub fn reset_event_object(&mut self, store: &ObjectStore, obj: ObjectId) -> bool {
        let Some(hdr) = store.get(obj) else {
            return false;
        };
        let ObjectKind::Event(idx) = hdr.kind else {
            return false;
        };
        let Some(ev) = self.events.get_mut(idx) else {
            return false;
        };
        ev.signaled = false;
        if let Some(ref h) = ev.inproc {
            Self::reset_inproc_inner(self.fsync.as_ref(), h);
        }
        true
    }

    fn open_existing_from_create(
        store: &mut ObjectStore,
        handles: &mut HandleTable,
        existing: ObjectId,
        type_id: ObjectTypeId,
        access: u32,
        attributes: u32,
    ) -> Result<CreateHandleResult, u32> {
        let handle = alloc_handle_for_obj(store, handles, existing, type_id, access, attributes)?;
        Ok(CreateHandleResult {
            status: STATUS_OBJECT_NAME_EXISTS,
            handle,
            obj: existing,
        })
    }

    fn track_mutex_owner(&mut self, tid: u32, obj: ObjectId, idx: usize) {
        self.thread_mutexes.entry(tid).or_default().push((obj, idx));
    }

    fn untrack_mutex_owner(&mut self, tid: u32, obj: ObjectId, idx: usize) {
        if let Some(list) = self.thread_mutexes.get_mut(&tid) {
            list.retain(|&entry| entry != (obj, idx));
            if list.is_empty() {
                self.thread_mutexes.remove(&tid);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_event(
        &mut self,
        store: &mut ObjectStore,
        ns: &Namespace,
        handles: &mut HandleTable,
        access: u32,
        manual_reset: bool,
        initial_state: bool,
        obj_attr_data: &[u8],
    ) -> Result<CreateHandleResult, u32> {
        let (attr, sd, name_bytes, _) = parse_object_attributes(obj_attr_data)?;
        let name = decode_utf16_bytes(name_bytes);
        let slot = prepare_named_slot(
            store,
            ns,
            handles,
            attr.rootdir,
            attr.attributes,
            &name,
            ObjectTypeId::Event,
        )?;
        if let NamedSlot::Existing(existing) = slot {
            return Self::open_existing_from_create(
                store,
                handles,
                existing,
                ObjectTypeId::Event,
                access,
                attr.attributes,
            );
        }
        let inproc = self.create_event_inproc(manual_reset, initial_state)?;
        let idx = self.events.insert(EventState {
            manual: manual_reset,
            signaled: initial_state,
            inproc,
        });
        self.finish_create(
            store,
            ns,
            handles,
            slot,
            ObjectKind::Event(idx),
            ObjectTypeId::Event,
            access,
            attr.attributes,
            sd,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_event(
        &self,
        store: &mut ObjectStore,
        ns: &Namespace,
        handles: &mut HandleTable,
        access: u32,
        attributes: u32,
        rootdir: u32,
        name_utf16: &[u16],
    ) -> Result<u32, u32> {
        open_named_object(
            store,
            ns,
            handles,
            access,
            attributes,
            rootdir,
            name_utf16,
            ObjectTypeId::Event,
        )
    }

    pub fn event_op(
        &mut self,
        store: &ObjectStore,
        handles: &HandleTable,
        handle: u32,
        op: i32,
    ) -> Result<SignalOutcome, u32> {
        if self.tier != SyncTier::ServerOnly {
            return Err(STATUS_NOT_IMPLEMENTED);
        }
        let entry = handles.get(handle).ok_or(STATUS_INVALID_HANDLE)?;
        let hdr = store.get(entry.obj).ok_or(STATUS_INVALID_HANDLE)?;
        let ObjectKind::Event(idx) = hdr.kind else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        if (entry.access & EVENT_MODIFY_STATE) == 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        let ev = self.events.get_mut(idx).ok_or(STATUS_INVALID_HANDLE)?;
        let prev_state = i32::from(ev.signaled);
        let wake_count = match op {
            EVENT_OP_PULSE => {
                ev.signaled = false;
                if ev.manual { usize::MAX } else { 1 }
            }
            EVENT_OP_SET => {
                ev.signaled = true;
                if ev.manual { usize::MAX } else { 1 }
            }
            EVENT_OP_RESET => {
                ev.signaled = false;
                0
            }
            _ => return Err(STATUS_INVALID_PARAMETER),
        };
        Ok(SignalOutcome {
            prev_state,
            obj: entry.obj,
            wake_count,
        })
    }

    pub fn query_event(
        &self,
        store: &ObjectStore,
        handles: &HandleTable,
        handle: u32,
    ) -> Result<(bool, bool), u32> {
        if self.tier != SyncTier::ServerOnly {
            return Err(STATUS_NOT_IMPLEMENTED);
        }
        let entry = handles.get(handle).ok_or(STATUS_INVALID_HANDLE)?;
        let hdr = store.get(entry.obj).ok_or(STATUS_INVALID_HANDLE)?;
        let ObjectKind::Event(idx) = hdr.kind else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        if (entry.access & EVENT_QUERY_STATE) == 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        let ev = self.events.get(idx).ok_or(STATUS_INVALID_HANDLE)?;
        Ok((ev.manual, ev.signaled))
    }

    pub fn create_keyed_event(
        &mut self,
        store: &mut ObjectStore,
        ns: &Namespace,
        handles: &mut HandleTable,
        access: u32,
        obj_attr_data: &[u8],
    ) -> Result<CreateHandleResult, u32> {
        let (attr, sd, name_bytes, _) = parse_object_attributes(obj_attr_data)?;
        let name = decode_utf16_bytes(name_bytes);
        let slot = prepare_named_slot(
            store,
            ns,
            handles,
            attr.rootdir,
            attr.attributes,
            &name,
            ObjectTypeId::KeyedEvent,
        )?;
        if let NamedSlot::Existing(existing) = slot {
            return Self::open_existing_from_create(
                store,
                handles,
                existing,
                ObjectTypeId::KeyedEvent,
                access,
                attr.attributes,
            );
        }
        let idx = self.keyed_events.insert(KeyedEventState);
        self.finish_create(
            store,
            ns,
            handles,
            slot,
            ObjectKind::KeyedEvent(idx),
            ObjectTypeId::KeyedEvent,
            access,
            attr.attributes,
            sd,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_keyed_event(
        &self,
        store: &mut ObjectStore,
        ns: &Namespace,
        handles: &mut HandleTable,
        access: u32,
        attributes: u32,
        rootdir: u32,
        name_utf16: &[u16],
    ) -> Result<u32, u32> {
        open_named_object(
            store,
            ns,
            handles,
            access,
            attributes,
            rootdir,
            name_utf16,
            ObjectTypeId::KeyedEvent,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_mutex(
        &mut self,
        store: &mut ObjectStore,
        ns: &Namespace,
        handles: &mut HandleTable,
        access: u32,
        owned: bool,
        owner_tid: u32,
        obj_attr_data: &[u8],
    ) -> Result<CreateHandleResult, u32> {
        let (attr, sd, name_bytes, _) = parse_object_attributes(obj_attr_data)?;
        let name = decode_utf16_bytes(name_bytes);
        let slot = prepare_named_slot(
            store,
            ns,
            handles,
            attr.rootdir,
            attr.attributes,
            &name,
            ObjectTypeId::Mutant,
        )?;
        if let NamedSlot::Existing(existing) = slot {
            return Self::open_existing_from_create(
                store,
                handles,
                existing,
                ObjectTypeId::Mutant,
                access,
                attr.attributes,
            );
        }
        let inproc = self.create_mutex_inproc(if owned { owner_tid } else { 0 }, u32::from(owned))?;
        let idx = self.mutexes.insert(MutexState {
            obj: ObjectId {
                index: 0,
                generation: 0,
            },
            owner_tid: owned.then_some(owner_tid),
            count: u32::from(owned),
            abandoned: false,
            inproc,
        });
        let res = self.finish_create(
            store,
            ns,
            handles,
            slot,
            ObjectKind::Mutex(idx),
            ObjectTypeId::Mutant,
            access,
            attr.attributes,
            sd,
        )?;
        if let Some(mtx) = self.mutexes.get_mut(idx) {
            mtx.obj = res.obj;
        }
        if self.tier == SyncTier::ServerOnly && owned {
            self.track_mutex_owner(owner_tid, res.obj, idx);
        }
        Ok(res)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_mutex(
        &self,
        store: &mut ObjectStore,
        ns: &Namespace,
        handles: &mut HandleTable,
        access: u32,
        attributes: u32,
        rootdir: u32,
        name_utf16: &[u16],
    ) -> Result<u32, u32> {
        open_named_object(
            store,
            ns,
            handles,
            access,
            attributes,
            rootdir,
            name_utf16,
            ObjectTypeId::Mutant,
        )
    }

    pub fn release_mutex(
        &mut self,
        store: &ObjectStore,
        handles: &HandleTable,
        handle: u32,
        tid: u32,
    ) -> ReleaseOutcome {
        if self.tier != SyncTier::ServerOnly {
            return ReleaseOutcome::err(STATUS_NOT_IMPLEMENTED);
        }
        let Some(entry) = handles.get(handle) else {
            return ReleaseOutcome::err(STATUS_INVALID_HANDLE);
        };
        let Some(hdr) = store.get(entry.obj) else {
            return ReleaseOutcome::err(STATUS_INVALID_HANDLE);
        };
        let ObjectKind::Mutex(idx) = hdr.kind else {
            return ReleaseOutcome::err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        let Some(mtx) = self.mutexes.get_mut(idx) else {
            return ReleaseOutcome::err(STATUS_INVALID_HANDLE);
        };
        let prev_count = mtx.count;
        if mtx.count == 0 || mtx.owner_tid != Some(tid) {
            return ReleaseOutcome::err_with_prev(STATUS_MUTANT_NOT_OWNED, prev_count);
        }
        mtx.count -= 1;
        let released = mtx.count == 0;
        if released {
            mtx.owner_tid = None;
            self.untrack_mutex_owner(tid, entry.obj, idx);
        }
        ReleaseOutcome {
            status: STATUS_SUCCESS,
            prev_count,
            wake_obj: released.then_some(entry.obj),
            wake_count: usize::from(released),
        }
    }

    pub fn query_mutex(
        &self,
        store: &ObjectStore,
        handles: &HandleTable,
        handle: u32,
        tid: u32,
    ) -> Result<(u32, bool, bool), u32> {
        if self.tier != SyncTier::ServerOnly {
            return Err(STATUS_NOT_IMPLEMENTED);
        }
        let entry = handles.get(handle).ok_or(STATUS_INVALID_HANDLE)?;
        let hdr = store.get(entry.obj).ok_or(STATUS_INVALID_HANDLE)?;
        let ObjectKind::Mutex(idx) = hdr.kind else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        if (entry.access & MUTANT_QUERY_STATE) == 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        let mtx = self.mutexes.get(idx).ok_or(STATUS_INVALID_HANDLE)?;
        Ok((mtx.count, mtx.owner_tid == Some(tid), mtx.abandoned))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_semaphore(
        &mut self,
        store: &mut ObjectStore,
        ns: &Namespace,
        handles: &mut HandleTable,
        access: u32,
        initial: u32,
        max: u32,
        obj_attr_data: &[u8],
    ) -> Result<CreateHandleResult, u32> {
        if max == 0 || initial > max {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let (attr, sd, name_bytes, _) = parse_object_attributes(obj_attr_data)?;
        let name = decode_utf16_bytes(name_bytes);
        let slot = prepare_named_slot(
            store,
            ns,
            handles,
            attr.rootdir,
            attr.attributes,
            &name,
            ObjectTypeId::Semaphore,
        )?;
        if let NamedSlot::Existing(existing) = slot {
            return Self::open_existing_from_create(
                store,
                handles,
                existing,
                ObjectTypeId::Semaphore,
                access,
                attr.attributes,
            );
        }
        let inproc = self.create_semaphore_inproc(initial, max)?;
        let idx = self.semaphores.insert(SemaphoreState {
            count: initial,
            max,
            inproc,
        });
        self.finish_create(
            store,
            ns,
            handles,
            slot,
            ObjectKind::Semaphore(idx),
            ObjectTypeId::Semaphore,
            access,
            attr.attributes,
            sd,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_semaphore(
        &self,
        store: &mut ObjectStore,
        ns: &Namespace,
        handles: &mut HandleTable,
        access: u32,
        attributes: u32,
        rootdir: u32,
        name_utf16: &[u16],
    ) -> Result<u32, u32> {
        open_named_object(
            store,
            ns,
            handles,
            access,
            attributes,
            rootdir,
            name_utf16,
            ObjectTypeId::Semaphore,
        )
    }

    pub fn release_semaphore(
        &mut self,
        store: &ObjectStore,
        handles: &HandleTable,
        handle: u32,
        count: u32,
    ) -> ReleaseOutcome {
        if self.tier != SyncTier::ServerOnly {
            return ReleaseOutcome::err(STATUS_NOT_IMPLEMENTED);
        }
        let Some(entry) = handles.get(handle) else {
            return ReleaseOutcome::err(STATUS_INVALID_HANDLE);
        };
        let Some(hdr) = store.get(entry.obj) else {
            return ReleaseOutcome::err(STATUS_INVALID_HANDLE);
        };
        let ObjectKind::Semaphore(idx) = hdr.kind else {
            return ReleaseOutcome::err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        if (entry.access & SEMAPHORE_MODIFY_STATE) == 0 {
            return ReleaseOutcome::err(STATUS_ACCESS_DENIED);
        }
        let Some(sem) = self.semaphores.get_mut(idx) else {
            return ReleaseOutcome::err(STATUS_INVALID_HANDLE);
        };
        let prev_count = sem.count;
        let Some(new_count) = sem.count.checked_add(count) else {
            return ReleaseOutcome::err_with_prev(STATUS_SEMAPHORE_LIMIT_EXCEEDED, prev_count);
        };
        if new_count > sem.max {
            return ReleaseOutcome::err_with_prev(STATUS_SEMAPHORE_LIMIT_EXCEEDED, prev_count);
        }
        sem.count = new_count;
        let wake = prev_count == 0 && count > 0;
        ReleaseOutcome {
            status: STATUS_SUCCESS,
            prev_count,
            wake_obj: wake.then_some(entry.obj),
            wake_count: if wake { count as usize } else { 0 },
        }
    }

    pub fn query_semaphore(
        &self,
        store: &ObjectStore,
        handles: &HandleTable,
        handle: u32,
    ) -> Result<(u32, u32), u32> {
        if self.tier != SyncTier::ServerOnly {
            return Err(STATUS_NOT_IMPLEMENTED);
        }
        let entry = handles.get(handle).ok_or(STATUS_INVALID_HANDLE)?;
        let hdr = store.get(entry.obj).ok_or(STATUS_INVALID_HANDLE)?;
        let ObjectKind::Semaphore(idx) = hdr.kind else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        if (entry.access & SEMAPHORE_QUERY_STATE) == 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        let sem = self.semaphores.get(idx).ok_or(STATUS_INVALID_HANDLE)?;
        Ok((sem.count, sem.max))
    }

    pub fn create_timer(
        &mut self,
        store: &mut ObjectStore,
        ns: &Namespace,
        handles: &mut HandleTable,
        access: u32,
        manual: bool,
        obj_attr_data: &[u8],
    ) -> Result<CreateHandleResult, u32> {
        let (attr, sd, name_bytes, _) = parse_object_attributes(obj_attr_data)?;
        let name = decode_utf16_bytes(name_bytes);
        let slot = prepare_named_slot(
            store,
            ns,
            handles,
            attr.rootdir,
            attr.attributes,
            &name,
            ObjectTypeId::Timer,
        )?;
        if let NamedSlot::Existing(existing) = slot {
            return Self::open_existing_from_create(
                store,
                handles,
                existing,
                ObjectTypeId::Timer,
                access,
                attr.attributes,
            );
        }
        // Carry an internal manual-reset event signaled on expiration and reset on re-arm.
        let inproc = if self.tier == SyncTier::ServerOnly {
            None
        } else {
            Some(
                self.create_internal_sync(true, false)
                    .ok_or(STATUS_TOO_MANY_OPENED_FILES)?,
            )
        };
        let idx = self.timers.insert(TimerState {
            manual,
            signaled: false,
            period_ms: 0,
            when: 0,
            armed: false,
            callback: 0,
            arg: 0,
            thread_tid: None,
            thread_obj: None,
            inproc,
        });
        self.finish_create(
            store,
            ns,
            handles,
            slot,
            ObjectKind::Timer(idx),
            ObjectTypeId::Timer,
            access,
            attr.attributes,
            sd,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_timer(
        &self,
        store: &mut ObjectStore,
        ns: &Namespace,
        handles: &mut HandleTable,
        access: u32,
        attributes: u32,
        rootdir: u32,
        name_utf16: &[u16],
    ) -> Result<u32, u32> {
        open_named_object(
            store,
            ns,
            handles,
            access,
            attributes,
            rootdir,
            name_utf16,
            ObjectTypeId::Timer,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set_timer(
        &mut self,
        store: &ObjectStore,
        handles: &HandleTable,
        handle: u32,
        expire: i64,
        period_ms: u32,
        callback: u64,
        arg: u64,
        thread_tid: u32,
        thread_obj: Option<ObjectId>,
        now_mono: i64,
        now_real: i64,
    ) -> Result<TimerSetOutcome, u32> {
        let entry = handles.get(handle).ok_or(STATUS_INVALID_HANDLE)?;
        let hdr = store.get(entry.obj).ok_or(STATUS_INVALID_HANDLE)?;
        let ObjectKind::Timer(idx) = hdr.kind else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        if (entry.access & TIMER_MODIFY_STATE) == 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        let Some(tmr) = self.timers.get_mut(idx) else {
            return Err(STATUS_INVALID_HANDLE);
        };
        let prev_signaled = tmr.signaled;
        tmr.armed = false;
        tmr.thread_tid = None;
        tmr.thread_obj = None;

        let effective_period = if tmr.manual {
            tmr.signaled = false;
            if let Some(ref h) = tmr.inproc {
                Self::reset_inproc_inner(self.fsync.as_ref(), h);
            }
            0
        } else {
            period_ms
        };

        let when = if expire <= 0 {
            expire.saturating_sub(now_mono)
        } else {
            expire.max(now_real)
        };
        let deadline_mono = if expire == TIMEOUT_INFINITE {
            None
        } else if expire <= 0 {
            Some(now_mono.saturating_add(expire.saturating_neg()))
        } else {
            Some(now_mono.saturating_add(expire.saturating_sub(now_real).max(0)))
        };

        tmr.when = when;
        tmr.period_ms = effective_period;
        tmr.callback = callback;
        tmr.arg = arg;
        tmr.armed = deadline_mono.is_some();
        if callback != 0 {
            tmr.thread_tid = Some(thread_tid);
            tmr.thread_obj = thread_obj;
        }

        Ok(TimerSetOutcome {
            prev_signaled,
            obj: entry.obj,
            when,
            deadline_mono,
        })
    }

    pub fn cancel_timer(
        &mut self,
        store: &ObjectStore,
        handles: &HandleTable,
        handle: u32,
    ) -> Result<bool, u32> {
        let entry = handles.get(handle).ok_or(STATUS_INVALID_HANDLE)?;
        let hdr = store.get(entry.obj).ok_or(STATUS_INVALID_HANDLE)?;
        let ObjectKind::Timer(idx) = hdr.kind else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        if (entry.access & TIMER_MODIFY_STATE) == 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        let Some(tmr) = self.timers.get_mut(idx) else {
            return Err(STATUS_INVALID_HANDLE);
        };
        let prev_signaled = tmr.signaled;
        tmr.armed = false;
        tmr.thread_tid = None;
        tmr.thread_obj = None;
        Ok(prev_signaled)
    }

    pub fn get_timer_info(
        &self,
        store: &ObjectStore,
        handles: &HandleTable,
        handle: u32,
    ) -> Result<(i64, bool), u32> {
        let entry = handles.get(handle).ok_or(STATUS_INVALID_HANDLE)?;
        let hdr = store.get(entry.obj).ok_or(STATUS_INVALID_HANDLE)?;
        let ObjectKind::Timer(idx) = hdr.kind else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        if (entry.access & TIMER_QUERY_STATE) == 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        let tmr = self.timers.get(idx).ok_or(STATUS_INVALID_HANDLE)?;
        Ok((tmr.when, tmr.signaled))
    }

    pub fn expire_timer(
        &mut self,
        obj: ObjectId,
        store: &ObjectStore,
        now_mono: i64,
    ) -> Option<TimerExpired> {
        let hdr = store.get(obj)?;
        let ObjectKind::Timer(idx) = hdr.kind else {
            return None;
        };
        let tmr = self.timers.get_mut(idx)?;
        let callback = tmr.callback;
        let arg = tmr.arg;
        let thread_tid = tmr.thread_tid;
        let thread_obj = tmr.thread_obj;

        let next_deadline_mono = if tmr.period_ms > 0 {
            let delta = i64::from(tmr.period_ms) * 10_000;
            if tmr.when > 0 {
                tmr.when = -now_mono;
            }
            tmr.when = tmr.when.saturating_sub(delta);
            tmr.armed = true;
            Some(now_mono.saturating_add(delta))
        } else {
            tmr.armed = false;
            None
        };

        tmr.signaled = true;
        if let Some(ref h) = tmr.inproc {
            Self::signal_inproc_inner(self.fsync.as_ref(), h);
        }

        Some(TimerExpired {
            obj,
            when: tmr.when,
            next_deadline_mono,
            callback,
            arg,
            thread_tid,
            thread_obj,
        })
    }

    pub fn abandon_thread_mutexes(&mut self, tid: u32) -> Vec<ObjectId> {
        match self.tier {
            SyncTier::ServerOnly => {
                let Some(owned) = self.thread_mutexes.remove(&tid) else {
                    return Vec::new();
                };
                let mut abandoned = Vec::with_capacity(owned.len());
                for (obj, idx) in owned {
                    if let Some(mtx) = self.mutexes.get_mut(idx)
                        && mtx.obj == obj
                        && mtx.owner_tid == Some(tid)
                    {
                        mtx.abandoned = true;
                        mtx.owner_tid = None;
                        mtx.count = 0;
                        abandoned.push(obj);
                    }
                }
                abandoned
            }
            SyncTier::Ntsync => {
                for mtx in self.mutexes.slots.iter().flatten() {
                    if let Some(InprocSyncHandle::NtsyncMutex(m)) = mtx.inproc.as_ref() {
                        let _ = m.kill(tid);
                    }
                }
                Vec::new()
            }
            SyncTier::Fsync => {
                if let Some(shm) = self.fsync.as_ref() {
                    for mtx in self.mutexes.slots.iter().flatten() {
                        if let Some(InprocSyncHandle::Fsync { shm_idx, .. }) = mtx.inproc.as_ref() {
                            shm.abandon_mutex(*shm_idx, tid);
                        }
                    }
                }
                Vec::new()
            }
        }
    }

    pub fn is_signaled(&self, obj: ObjectId, store: &ObjectStore, tid: u32) -> bool {
        let Some(hdr) = store.get(obj) else {
            return false;
        };
        match hdr.kind {
            ObjectKind::Event(idx) => {
                let Some(ev) = self.events.get(idx) else {
                    return false;
                };
                match ev.inproc.as_ref() {
                    None => ev.signaled,
                    Some(InprocSyncHandle::NtsyncEvent(e)) => {
                        e.read().is_ok_and(|a| a.signaled != 0)
                    }
                    Some(InprocSyncHandle::Fsync { shm_idx, .. }) => self
                        .fsync
                        .as_ref()
                        .and_then(|s| s.read_slot(*shm_idx))
                        .is_some_and(|w| w[0] != 0),
                    Some(_) => false,
                }
            }
            ObjectKind::Mutex(idx) => {
                let Some(mtx) = self.mutexes.get(idx) else {
                    return false;
                };
                match mtx.inproc.as_ref() {
                    None => mtx.count == 0 || mtx.owner_tid == Some(tid),
                    Some(InprocSyncHandle::NtsyncMutex(m)) => m
                        .read()
                        .is_ok_and(|a| a.count == 0 || a.owner == tid),
                    Some(InprocSyncHandle::Fsync { shm_idx, .. }) => self
                        .fsync
                        .as_ref()
                        .and_then(|s| s.read_slot(*shm_idx))
                        .is_some_and(|w| w[0] == 0 || w[0] == tid as i32 || w[0] == -1),
                    Some(_) => false,
                }
            }
            ObjectKind::Semaphore(idx) => {
                let Some(sem) = self.semaphores.get(idx) else {
                    return false;
                };
                match sem.inproc.as_ref() {
                    None => sem.count > 0,
                    Some(InprocSyncHandle::NtsyncSem(s)) => s.read().is_ok_and(|a| a.count > 0),
                    Some(InprocSyncHandle::Fsync { shm_idx, .. }) => self
                        .fsync
                        .as_ref()
                        .and_then(|s| s.read_slot(*shm_idx))
                        .is_some_and(|w| w[0] > 0),
                    Some(_) => false,
                }
            }
            ObjectKind::Timer(idx) => self.timers.get(idx).is_some_and(|t| t.signaled),
            ObjectKind::KeyedEvent(_) => true,
            _ => false,
        }
    }

    pub fn satisfy_wait(&mut self, obj: ObjectId, store: &ObjectStore, tid: u32) -> u32 {
        let Some(hdr) = store.get(obj) else {
            return STATUS_SUCCESS;
        };
        match hdr.kind {
            ObjectKind::Event(idx) => {
                if let Some(ev) = self.events.get_mut(idx)
                    && ev.inproc.is_none()
                    && !ev.manual
                {
                    ev.signaled = false;
                }
                STATUS_SUCCESS
            }
            ObjectKind::Mutex(idx) => {
                let Some(mtx) = self.mutexes.get_mut(idx) else {
                    return STATUS_SUCCESS;
                };
                if mtx.inproc.is_some() {
                    return STATUS_SUCCESS;
                }
                let was_abandoned = mtx.abandoned;
                if mtx.count == 0 {
                    mtx.owner_tid = Some(tid);
                    mtx.count = 1;
                    mtx.abandoned = false;
                    self.track_mutex_owner(tid, obj, idx);
                } else if mtx.owner_tid == Some(tid) {
                    mtx.count = mtx.count.saturating_add(1);
                    mtx.abandoned = false;
                }
                if was_abandoned {
                    STATUS_ABANDONED_WAIT_0
                } else {
                    STATUS_SUCCESS
                }
            }
            ObjectKind::Semaphore(idx) => {
                if let Some(sem) = self.semaphores.get_mut(idx)
                    && sem.inproc.is_none()
                    && sem.count > 0
                {
                    sem.count -= 1;
                }
                STATUS_SUCCESS
            }
            ObjectKind::Timer(idx) => {
                if let Some(tmr) = self.timers.get_mut(idx)
                    && !tmr.manual
                {
                    tmr.signaled = false;
                    if let Some(ref h) = tmr.inproc {
                        Self::reset_inproc_inner(self.fsync.as_ref(), h);
                    }
                }
                STATUS_SUCCESS
            }
            _ => STATUS_SUCCESS,
        }
    }

    pub fn destroy_object(&mut self, kind: &ObjectKind) {
        match *kind {
            ObjectKind::Event(idx) => {
                if let Some(ev) = self.events.remove(idx)
                    && let Some(h) = ev.inproc
                {
                    self.destroy_inproc_sync(h);
                }
            }
            ObjectKind::KeyedEvent(idx) => {
                let _ = self.keyed_events.remove(idx);
            }
            ObjectKind::Mutex(idx) => {
                if let Some(mtx) = self.mutexes.remove(idx) {
                    if let Some(tid) = mtx.owner_tid {
                        self.untrack_mutex_owner(tid, mtx.obj, idx);
                    }
                    if let Some(h) = mtx.inproc {
                        self.destroy_inproc_sync(h);
                    }
                }
            }
            ObjectKind::Semaphore(idx) => {
                if let Some(sem) = self.semaphores.remove(idx)
                    && let Some(h) = sem.inproc
                {
                    self.destroy_inproc_sync(h);
                }
            }
            ObjectKind::Timer(idx) => {
                if let Some(tmr) = self.timers.remove(idx)
                    && let Some(h) = tmr.inproc
                {
                    self.destroy_inproc_sync(h);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::protocol::{
        EVENT_OP_PULSE, EVENT_OP_RESET, EVENT_OP_SET, FSYNC_USED_BY_SERVER, FsyncType,
        InprocSyncType, OBJ_CASE_INSENSITIVE, OBJ_OPENIF, STATUS_ABANDONED_WAIT_0,
        STATUS_INVALID_PARAMETER, STATUS_MUTANT_NOT_OWNED, STATUS_NOT_IMPLEMENTED,
        STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_EXISTS, STATUS_SEMAPHORE_LIMIT_EXCEEDED,
        STATUS_SUCCESS,
    };
    use crate::registry::{Registry, ascii_to_utf16};
    use crate::standalone::handle::HandleTable;
    use crate::standalone::namespace::Namespace;
    use crate::standalone::object::ObjectStore;

    static NEXT_TEST_INO: AtomicU64 = AtomicU64::new(1);

    fn unique_ino() -> u64 {
        let pid = u64::from(std::process::id());
        let seq = NEXT_TEST_INO.fetch_add(1, Ordering::Relaxed);
        (pid << 20) | 0x0008_0000 | seq
    }

    fn encode_obj_attr(rootdir: u32, attributes: u32, name: &str) -> Vec<u8> {
        let utf16 = ascii_to_utf16(name);
        let name_bytes = utf16.len() * 2;
        let mut buf = Vec::with_capacity(16 + name_bytes + 4);
        buf.extend_from_slice(&rootdir.to_ne_bytes());
        buf.extend_from_slice(&attributes.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(&(name_bytes as u32).to_ne_bytes());
        for ch in utf16 {
            buf.extend_from_slice(&ch.to_ne_bytes());
        }
        while buf.len() % 4 != 0 {
            buf.push(0);
        }
        buf
    }

    #[test]
    fn fsync_shm_name_and_fallback_to_server_only() {
        assert_eq!(format_fsync_shm_name(0x1234), "/wine-1234-fsync");
        assert_eq!(
            format_fsync_shm_name(0x1_0000_0005),
            "/wine-100000005-fsync"
        );

        let srv = SyncEngine::detect(unique_ino(), true, true);
        assert_eq!(srv.tier(), SyncTier::ServerOnly);
        assert_eq!(srv.inproc_device_handle(40), 0);
        assert!(srv.ntsync_device_fd().is_none());

        let degraded = SyncEngine::detect_with_shm_opener(unique_ino(), true, false, |_| {
            Err(io::Error::from_raw_os_error(libc::EACCES))
        });
        assert_eq!(degraded.tier(), SyncTier::ServerOnly);
        assert_eq!(degraded.inproc_device_handle(40), 0);
        assert!(degraded.ntsync_device_fd().is_none());
    }

    #[test]
    fn server_only_event_mutex_semaphore_timer_semantics() {
        let reg = Registry::new_empty();
        let mut store = ObjectStore::new();
        let ns = Namespace::init(&mut store, &reg);
        let mut handles = HandleTable::new();
        let mut sync = SyncEngine::detect(unique_ino(), true, true);
        assert_eq!(sync.tier(), SyncTier::ServerOnly);

        // Manual-reset event
        let ev_attr = encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\BaseNamedObjects\EvManual");
        let ev_res = sync
            .create_event(&mut store, &ns, &mut handles, 0x001F_0003, true, false, &ev_attr)
            .unwrap();
        assert_eq!(ev_res.status, STATUS_SUCCESS);
        assert!(!sync.is_signaled(ev_res.obj, &store, 10));

        // Duplicate name without OBJ_OPENIF collides; with OBJ_OPENIF opens existing.
        assert_eq!(
            sync.create_event(&mut store, &ns, &mut handles, 0x001F_0003, true, false, &ev_attr),
            Err(STATUS_OBJECT_NAME_COLLISION)
        );
        let ev_open_attr = encode_obj_attr(
            0,
            OBJ_CASE_INSENSITIVE | OBJ_OPENIF,
            r"\BaseNamedObjects\evmanual",
        );
        let ev_reopen = sync
            .create_event(
                &mut store,
                &ns,
                &mut handles,
                0x001F_0003,
                true,
                false,
                &ev_open_attr,
            )
            .unwrap();
        assert_eq!(ev_reopen.status, STATUS_OBJECT_NAME_EXISTS);
        assert_eq!(ev_reopen.obj, ev_res.obj);

        let ev_h2 = sync
            .open_event(
                &mut store,
                &ns,
                &mut handles,
                0x001F_0003,
                OBJ_CASE_INSENSITIVE,
                0,
                &ascii_to_utf16(r"\BaseNamedObjects\EVMANUAL"),
            )
            .unwrap();
        assert_eq!(handles.get(ev_h2).unwrap().obj, ev_res.obj);

        let set_out = sync.event_op(&store, &handles, ev_res.handle, EVENT_OP_SET).unwrap();
        assert_eq!(set_out.prev_state, 0);
        assert_eq!(set_out.wake_count, usize::MAX);
        assert_eq!(sync.query_event(&store, &handles, ev_res.handle).unwrap(), (true, true));
        assert_eq!(sync.satisfy_wait(ev_res.obj, &store, 10), STATUS_SUCCESS);
        assert!(sync.is_signaled(ev_res.obj, &store, 10));

        let pulse_out = sync.event_op(&store, &handles, ev_res.handle, EVENT_OP_PULSE).unwrap();
        assert_eq!(pulse_out.prev_state, 1);
        assert_eq!(pulse_out.wake_count, usize::MAX);
        assert!(!sync.is_signaled(ev_res.obj, &store, 10));

        sync.event_op(&store, &handles, ev_res.handle, EVENT_OP_SET).unwrap();
        let reset_out = sync.event_op(&store, &handles, ev_res.handle, EVENT_OP_RESET).unwrap();
        assert_eq!(reset_out.prev_state, 1);
        assert_eq!(reset_out.wake_count, 0);
        assert_eq!(sync.query_event(&store, &handles, ev_res.handle).unwrap(), (true, false));

        // Auto-reset event
        let auto_ev = sync
            .create_event(&mut store, &ns, &mut handles, 0x001F_0003, false, true, &[])
            .unwrap();
        assert!(sync.is_signaled(auto_ev.obj, &store, 10));
        assert_eq!(sync.satisfy_wait(auto_ev.obj, &store, 10), STATUS_SUCCESS);
        assert!(!sync.is_signaled(auto_ev.obj, &store, 10));
        let auto_set = sync.event_op(&store, &handles, auto_ev.handle, EVENT_OP_SET).unwrap();
        assert_eq!(auto_set.wake_count, 1);
        let auto_pulse = sync.event_op(&store, &handles, auto_ev.handle, EVENT_OP_PULSE).unwrap();
        assert_eq!(auto_pulse.prev_state, 1);
        assert_eq!(auto_pulse.wake_count, 1);
        assert!(!sync.is_signaled(auto_ev.obj, &store, 10));

        // KeyedEvent create + open
        let ke_attr = encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\BaseNamedObjects\Keyed1");
        let ke_res = sync
            .create_keyed_event(&mut store, &ns, &mut handles, 0x001F_0003, &ke_attr)
            .unwrap();
        let ke_h2 = sync
            .open_keyed_event(
                &mut store,
                &ns,
                &mut handles,
                0x001F_0003,
                OBJ_CASE_INSENSITIVE,
                0,
                &ascii_to_utf16(r"\BaseNamedObjects\keyed1"),
            )
            .unwrap();
        assert_eq!(handles.get(ke_h2).unwrap().obj, ke_res.obj);

        // Recursive mutex + not-owned + abandon
        let mtx_attr = encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\BaseNamedObjects\Mtx1");
        let mtx_res = sync
            .create_mutex(&mut store, &ns, &mut handles, 0x001F_0001, true, 10, &mtx_attr)
            .unwrap();
        let mtx_h2 = sync
            .open_mutex(
                &mut store,
                &ns,
                &mut handles,
                0x001F_0001,
                OBJ_CASE_INSENSITIVE,
                0,
                &ascii_to_utf16(r"\BaseNamedObjects\MTX1"),
            )
            .unwrap();
        assert_eq!(handles.get(mtx_h2).unwrap().obj, mtx_res.obj);
        assert!(sync.is_signaled(mtx_res.obj, &store, 10));
        assert!(!sync.is_signaled(mtx_res.obj, &store, 20));
        assert_eq!(sync.satisfy_wait(mtx_res.obj, &store, 10), STATUS_SUCCESS);
        assert_eq!(sync.query_mutex(&store, &handles, mtx_res.handle, 10).unwrap(), (2, true, false));
        assert_eq!(sync.query_mutex(&store, &handles, mtx_res.handle, 20).unwrap(), (2, false, false));

        let not_owned = sync.release_mutex(&store, &handles, mtx_res.handle, 20);
        assert_eq!(not_owned.status, STATUS_MUTANT_NOT_OWNED);
        assert_eq!(not_owned.prev_count, 2);
        assert_eq!(not_owned.wake_obj, None);

        let rel1 = sync.release_mutex(&store, &handles, mtx_res.handle, 10);
        assert_eq!(rel1.status, STATUS_SUCCESS);
        assert_eq!(rel1.prev_count, 2);
        assert_eq!(rel1.wake_obj, None);

        let rel2 = sync.release_mutex(&store, &handles, mtx_res.handle, 10);
        assert_eq!(rel2.status, STATUS_SUCCESS);
        assert_eq!(rel2.prev_count, 1);
        assert_eq!(rel2.wake_obj, Some(mtx_res.obj));
        assert_eq!(rel2.wake_count, 1);

        let rel3 = sync.release_mutex(&store, &handles, mtx_res.handle, 10);
        assert_eq!(rel3.status, STATUS_MUTANT_NOT_OWNED);

        assert_eq!(sync.satisfy_wait(mtx_res.obj, &store, 10), STATUS_SUCCESS);
        let abandoned = sync.abandon_thread_mutexes(10);
        assert_eq!(abandoned, vec![mtx_res.obj]);
        assert_eq!(sync.query_mutex(&store, &handles, mtx_res.handle, 20).unwrap(), (0, false, true));
        assert_eq!(sync.satisfy_wait(mtx_res.obj, &store, 20), STATUS_ABANDONED_WAIT_0);
        assert_eq!(sync.query_mutex(&store, &handles, mtx_res.handle, 20).unwrap(), (1, true, false));

        // Semaphore validation, count/max, overflow
        assert_eq!(
            sync.create_semaphore(&mut store, &ns, &mut handles, 0x001F_0003, 0, 0, &[]),
            Err(STATUS_INVALID_PARAMETER)
        );
        assert_eq!(
            sync.create_semaphore(&mut store, &ns, &mut handles, 0x001F_0003, 4, 3, &[]),
            Err(STATUS_INVALID_PARAMETER)
        );
        let sem_attr = encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\BaseNamedObjects\Sem1");
        let sem_res = sync
            .create_semaphore(&mut store, &ns, &mut handles, 0x001F_0003, 1, 3, &sem_attr)
            .unwrap();
        let sem_h2 = sync
            .open_semaphore(
                &mut store,
                &ns,
                &mut handles,
                0x001F_0003,
                OBJ_CASE_INSENSITIVE,
                0,
                &ascii_to_utf16(r"\BaseNamedObjects\sem1"),
            )
            .unwrap();
        assert_eq!(handles.get(sem_h2).unwrap().obj, sem_res.obj);
        assert!(sync.is_signaled(sem_res.obj, &store, 10));
        assert_eq!(sync.satisfy_wait(sem_res.obj, &store, 10), STATUS_SUCCESS);
        assert!(!sync.is_signaled(sem_res.obj, &store, 10));

        let srel = sync.release_semaphore(&store, &handles, sem_res.handle, 2);
        assert_eq!(srel.status, STATUS_SUCCESS);
        assert_eq!(srel.prev_count, 0);
        assert_eq!(srel.wake_obj, Some(sem_res.obj));
        assert_eq!(srel.wake_count, 2);

        let sover = sync.release_semaphore(&store, &handles, sem_res.handle, 2);
        assert_eq!(sover.status, STATUS_SEMAPHORE_LIMIT_EXCEEDED);
        assert_eq!(sover.prev_count, 2);
        let swrap = sync.release_semaphore(&store, &handles, sem_res.handle, u32::MAX);
        assert_eq!(swrap.status, STATUS_SEMAPHORE_LIMIT_EXCEEDED);
        assert_eq!(sync.query_semaphore(&store, &handles, sem_res.handle).unwrap(), (2, 3));

        // Timer due-time, period, cancel, query
        let tmr_attr = encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\BaseNamedObjects\Tmr1");
        let tmr_res = sync
            .create_timer(&mut store, &ns, &mut handles, 0x001F_0003, true, &tmr_attr)
            .unwrap();
        let tmr_h2 = sync
            .open_timer(
                &mut store,
                &ns,
                &mut handles,
                0x001F_0003,
                OBJ_CASE_INSENSITIVE,
                0,
                &ascii_to_utf16(r"\BaseNamedObjects\TMR1"),
            )
            .unwrap();
        assert_eq!(handles.get(tmr_h2).unwrap().obj, tmr_res.obj);

        let set1 = sync
            .set_timer(
                &store,
                &handles,
                tmr_res.handle,
                -500_000,
                250,
                0x1234,
                0x5678,
                10,
                None,
                1_000_000,
                2_000_000,
            )
            .unwrap();
        assert!(!set1.prev_signaled);
        assert_eq!(set1.when, -1_500_000);
        assert_eq!(set1.deadline_mono, Some(1_500_000));
        assert_eq!(sync.get_timer_info(&store, &handles, tmr_res.handle).unwrap(), (-1_500_000, false));

        let fired = sync.expire_timer(tmr_res.obj, &store, 1_500_000).unwrap();
        assert_eq!(fired.callback, 0x1234);
        assert_eq!(fired.arg, 0x5678);
        assert!(fired.next_deadline_mono.is_none()); // manual timer forces period=0
        assert!(sync.is_signaled(tmr_res.obj, &store, 10));
        assert_eq!(sync.get_timer_info(&store, &handles, tmr_res.handle).unwrap(), (-1_500_000, true));

        let canceled = sync.cancel_timer(&store, &handles, tmr_res.handle).unwrap();
        assert!(canceled);
        assert!(sync.is_signaled(tmr_res.obj, &store, 10));

        let set2 = sync
            .set_timer(
                &store,
                &handles,
                tmr_res.handle,
                -100_000,
                0,
                0,
                0,
                10,
                None,
                2_000_000,
                3_000_000,
            )
            .unwrap();
        assert!(set2.prev_signaled);
        assert!(!sync.is_signaled(tmr_res.obj, &store, 10));

        // Periodic auto-reset timer
        let atmr = sync
            .create_timer(&mut store, &ns, &mut handles, 0x001F_0003, false, &[])
            .unwrap();
        sync.set_timer(
            &store,
            &handles,
            atmr.handle,
            -200_000,
            50,
            0,
            0,
            10,
            None,
            1_000_000,
            2_000_000,
        )
        .unwrap();
        let afired = sync.expire_timer(atmr.obj, &store, 1_200_000).unwrap();
        assert_eq!(afired.next_deadline_mono, Some(1_700_000));
        assert!(sync.is_signaled(atmr.obj, &store, 10));
        assert_eq!(sync.satisfy_wait(atmr.obj, &store, 10), STATUS_SUCCESS);
        assert!(!sync.is_signaled(atmr.obj, &store, 10));
    }

    #[test]
    fn tier1_and_tier2_inproc_sync_lifecycle() {
        let reg = Registry::new_empty();

        // Tier 1 (/dev/ntsync when present)
        let mut store1 = ObjectStore::new();
        let ns1 = Namespace::init(&mut store1, &reg);
        let mut handles1 = HandleTable::new();
        let mut eng1 = SyncEngine::detect(unique_ino(), false, false);
        if eng1.tier() == SyncTier::Ntsync {
            assert!(eng1.ntsync_device_fd().is_some());
            assert_eq!(eng1.inproc_device_handle(0x10), 0x11);
            let ev = eng1
                .create_event(&mut store1, &ns1, &mut handles1, 0x001F_0003, true, false, &[])
                .unwrap();
            let mtx = eng1
                .create_mutex(&mut store1, &ns1, &mut handles1, 0x001F_0001, false, 10, &[])
                .unwrap();
            let sem = eng1
                .create_semaphore(&mut store1, &ns1, &mut handles1, 0x001F_0003, 0, 2, &[])
                .unwrap();
            let tmr = eng1
                .create_timer(&mut store1, &ns1, &mut handles1, 0x001F_0003, true, &[])
                .unwrap();

            assert!(matches!(
                eng1.get_inproc_sync_for_obj(ev.obj, &store1, 0x10).unwrap(),
                InprocSyncTarget::Ntsync { ty, fd } if ty == InprocSyncType::Event as i32 && fd >= 0
            ));
            assert!(matches!(
                eng1.get_inproc_sync_for_obj(mtx.obj, &store1, 0x10).unwrap(),
                InprocSyncTarget::Ntsync { ty, .. } if ty == InprocSyncType::Mutex as i32
            ));
            assert!(matches!(
                eng1.get_inproc_sync_for_obj(sem.obj, &store1, 0x10).unwrap(),
                InprocSyncTarget::Ntsync { ty, .. } if ty == InprocSyncType::Semaphore as i32
            ));
            assert!(matches!(
                eng1.get_inproc_sync_for_obj(tmr.obj, &store1, 0x10).unwrap(),
                InprocSyncTarget::Ntsync { ty, .. } if ty == InprocSyncType::Internal as i32
            ));

            assert_eq!(
                eng1.event_op(&store1, &handles1, ev.handle, EVENT_OP_SET),
                Err(STATUS_NOT_IMPLEMENTED)
            );
            assert_eq!(
                eng1.query_event(&store1, &handles1, ev.handle),
                Err(STATUS_NOT_IMPLEMENTED)
            );
            assert_eq!(
                eng1.release_mutex(&store1, &handles1, mtx.handle, 10).status,
                STATUS_NOT_IMPLEMENTED
            );
            assert_eq!(
                eng1.query_mutex(&store1, &handles1, mtx.handle, 10),
                Err(STATUS_NOT_IMPLEMENTED)
            );
            assert_eq!(
                eng1.release_semaphore(&store1, &handles1, sem.handle, 1).status,
                STATUS_NOT_IMPLEMENTED
            );
            assert_eq!(
                eng1.query_semaphore(&store1, &handles1, sem.handle),
                Err(STATUS_NOT_IMPLEMENTED)
            );
            let _ = eng1.abandon_thread_mutexes(10);
            eng1.set_timer(&store1, &handles1, tmr.handle, -1000, 0, 0, 0, 10, None, 100, 200)
                .unwrap();
            assert!(eng1.expire_timer(tmr.obj, &store1, 1100).is_some());
            assert!(eng1.is_signaled(tmr.obj, &store1, 10));
            eng1.set_timer(&store1, &handles1, tmr.handle, -1000, 0, 0, 0, 10, None, 1200, 1300)
                .unwrap();
            assert!(!eng1.is_signaled(tmr.obj, &store1, 10));
        } else {
            eprintln!("[sync test] /dev/ntsync absent, tier={:?}", eng1.tier());
        }

        // Tier 2 (fsync)
        let fsync_ino = unique_ino();
        let shm_path = format!("/dev/shm{}", format_fsync_shm_name(fsync_ino));
        let mut store2 = ObjectStore::new();
        let ns2 = Namespace::init(&mut store2, &reg);
        let mut handles2 = HandleTable::new();
        let mut eng2 = SyncEngine::detect(fsync_ino, true, false);
        if eng2.tier() == SyncTier::Fsync {
            assert!(Path::new(&shm_path).exists());
            assert_eq!(eng2.inproc_device_handle(0x10), FSYNC_USED_BY_SERVER);
            assert!(eng2.ntsync_device_fd().is_none());

            let ev_m = eng2
                .create_event(&mut store2, &ns2, &mut handles2, 0x001F_0003, true, false, &[])
                .unwrap();
            let ev_a = eng2
                .create_event(&mut store2, &ns2, &mut handles2, 0x001F_0003, false, true, &[])
                .unwrap();
            let mtx = eng2
                .create_mutex(&mut store2, &ns2, &mut handles2, 0x001F_0001, true, 77, &[])
                .unwrap();
            let sem = eng2
                .create_semaphore(&mut store2, &ns2, &mut handles2, 0x001F_0003, 1, 4, &[])
                .unwrap();
            let tmr = eng2
                .create_timer(&mut store2, &ns2, &mut handles2, 0x001F_0003, true, &[])
                .unwrap();

            let InprocSyncTarget::Fsync { ty: ev_m_ty, shm_idx: ev_m_idx } =
                eng2.get_inproc_sync_for_obj(ev_m.obj, &store2, 0x44).unwrap()
            else {
                panic!("expected fsync manual event");
            };
            assert_eq!(ev_m_ty, FsyncType::ManualEvent as i32);
            assert!(ev_m_idx >= 1);

            let InprocSyncTarget::Fsync { ty: ev_a_ty, shm_idx: ev_a_idx } =
                eng2.get_inproc_sync_for_obj(ev_a.obj, &store2, 0x44).unwrap()
            else {
                panic!("expected fsync auto event");
            };
            assert_eq!(ev_a_ty, FsyncType::AutoEvent as i32);
            assert!(ev_a_idx >= 1);

            let InprocSyncTarget::Fsync { ty: mtx_ty, shm_idx: mtx_idx } =
                eng2.get_inproc_sync_for_obj(mtx.obj, &store2, 0x44).unwrap()
            else {
                panic!("expected fsync mutex");
            };
            assert_eq!(mtx_ty, FsyncType::Mutex as i32);

            let InprocSyncTarget::Fsync { ty: sem_ty, shm_idx: sem_idx } =
                eng2.get_inproc_sync_for_obj(sem.obj, &store2, 0x44).unwrap()
            else {
                panic!("expected fsync semaphore");
            };
            assert_eq!(sem_ty, FsyncType::Semaphore as i32);
            assert!(sem_idx >= 1);

            let InprocSyncTarget::Fsync { ty: tmr_ty, shm_idx: tmr_idx } =
                eng2.get_inproc_sync_for_obj(tmr.obj, &store2, 0x44).unwrap()
            else {
                panic!("expected fsync timer internal sync");
            };
            assert_eq!(tmr_ty, FsyncType::ManualServer as i32);
            assert!(tmr_idx >= 1);

            // Mutex with w[0] = other_tid and w[1] = 0 must NOT report signaled.
            {
                let shm = eng2.fsync_shm().unwrap();
                let slot = shm.mapped_slot_ptr(mtx_idx).unwrap();
                unsafe {
                    AtomicI32::from_ptr(slot.add(1)).store(0, AtomicOrdering::SeqCst);
                }
                assert_eq!(shm.read_slot(mtx_idx).unwrap()[0], 77);
                assert_eq!(shm.read_slot(mtx_idx).unwrap()[1], 0);
            }
            assert!(!eng2.is_signaled(mtx.obj, &store2, 88));
            assert!(eng2.is_signaled(mtx.obj, &store2, 77));
            {
                let shm = eng2.fsync_shm().unwrap();
                let slot = shm.mapped_slot_ptr(mtx_idx).unwrap();
                unsafe {
                    AtomicI32::from_ptr(slot.add(1)).store(1, AtomicOrdering::SeqCst);
                }
            }

            // Futex word mutations on set_event / reset_event / abandon_mutex
            {
                let shm = eng2.fsync_shm().unwrap();
                assert_eq!(shm.read_slot(ev_m_idx).unwrap()[0], 0);
                shm.set_event(ev_m_idx);
                assert_eq!(shm.read_slot(ev_m_idx).unwrap()[0], 1);
                shm.reset_event(ev_m_idx);
                assert_eq!(shm.read_slot(ev_m_idx).unwrap()[0], 0);

                // Wrong tid must not abandon
                shm.abandon_mutex(mtx_idx, 99);
                assert_eq!(shm.read_slot(mtx_idx).unwrap()[0], 77);
                assert_eq!(shm.read_slot(mtx_idx).unwrap()[1], 1);
            }
            eng2.abandon_thread_mutexes(77);
            {
                let shm = eng2.fsync_shm().unwrap();
                assert_eq!(shm.read_slot(mtx_idx).unwrap()[0], -1);
                assert_eq!(shm.read_slot(mtx_idx).unwrap()[1], 0);
            }

            // Timer expiration/re-arm mutates internal fsync slot
            eng2.expire_timer(tmr.obj, &store2, 100).unwrap();
            assert_eq!(eng2.fsync_shm().unwrap().read_slot(tmr_idx).unwrap()[0], 1);
            eng2.set_timer(&store2, &handles2, tmr.handle, -100, 0, 0, 0, 10, None, 100, 200)
                .unwrap();
            assert_eq!(eng2.fsync_shm().unwrap().read_slot(tmr_idx).unwrap()[0], 0);

            // fsync_free_shm_idx valid + invalid (0 / out-of-range / wrong pid / double free)
            assert_eq!(eng2.fsync_free_shm_idx(0, 0x44), STATUS_INVALID_PARAMETER);
            assert_eq!(eng2.fsync_free_shm_idx(u32::MAX, 0x44), STATUS_INVALID_PARAMETER);
            assert_eq!(eng2.fsync_free_shm_idx(ev_m_idx, 0x99), STATUS_INVALID_PARAMETER);
            assert_eq!(eng2.fsync_free_shm_idx(ev_m_idx, 0x44), STATUS_SUCCESS);
            // Process A already freed; second free and cleanup_process must preserve server ref.
            assert_eq!(eng2.fsync_free_shm_idx(ev_m_idx, 0x44), STATUS_INVALID_PARAMETER);
            assert_eq!(eng2.fsync_shm().unwrap().read_slot(ev_m_idx).unwrap()[2], 1);
            eng2.fsync_shm_mut().unwrap().cleanup_process(0x44);
            assert!(eng2.fsync_shm().unwrap().is_allocated(ev_m_idx));
            assert_eq!(eng2.fsync_shm().unwrap().read_slot(ev_m_idx).unwrap()[2], 1);
            assert_eq!(eng2.event_op(&store2, &handles2, ev_m.handle, EVENT_OP_SET), Err(STATUS_NOT_IMPLEMENTED));

            drop(eng2);
            assert!(!Path::new(&shm_path).exists());
        } else {
            eprintln!("[sync test] futex_waitv unavailable, tier={:?}", eng2.tier());
        }

        // Direct FsyncShm per-process ref tracking and cleanup_process tests
        let direct_ino = unique_ino();
        let direct_path = format!("/dev/shm{}", format_fsync_shm_name(direct_ino));
        if let Ok(mut shm) = FsyncShm::open(direct_ino) {
            use std::os::unix::fs::PermissionsExt;
            assert!(Path::new(&direct_path).exists());
            assert_eq!(
                std::fs::metadata(&direct_path).unwrap().permissions().mode() & 0o777,
                0o600
            );

            // (a) Process A grabs, frees, and exits while server object stays live.
            let idx = shm.alloc_slot(0, 0xdead_beef_u32 as i32).unwrap();
            assert!(idx >= 1);
            assert_eq!(shm.grab_slot_for_process(idx, 555).unwrap(), idx);
            assert_eq!(shm.read_slot(idx).unwrap()[2], 2);
            assert_eq!(shm.read_slot(idx).unwrap()[3], 555);
            shm.free_slot_for_process(idx, 555).unwrap();
            assert_eq!(shm.read_slot(idx).unwrap()[2], 1);
            // Second free by 555 must fail and leave server ref intact.
            assert_eq!(
                shm.free_slot_for_process(idx, 555),
                Err(STATUS_INVALID_PARAMETER)
            );
            assert_eq!(shm.read_slot(idx).unwrap()[2], 1);
            shm.cleanup_process(555);
            assert!(shm.is_allocated(idx));
            assert_eq!(shm.read_slot(idx).unwrap()[2], 1);

            // (b) Process A (555) and Process B (666) both grab the same slot;
            // A crashes without freeing -> only A's ref is reclaimed; B & server survive.
            assert_eq!(shm.grab_slot_for_process(idx, 555).unwrap(), idx);
            assert_eq!(shm.grab_slot_for_process(idx, 666).unwrap(), idx);
            assert_eq!(shm.read_slot(idx).unwrap()[2], 3);
            shm.cleanup_process(555);
            assert!(shm.is_allocated(idx));
            assert_eq!(shm.read_slot(idx).unwrap()[2], 2);
            assert_eq!(
                shm.free_slot_for_process(idx, 555),
                Err(STATUS_INVALID_PARAMETER)
            );
            // B frees and server destroys -> slot returns to free list and is reused.
            shm.free_slot_for_process(idx, 666).unwrap();
            assert_eq!(shm.read_slot(idx).unwrap()[2], 1);
            shm.free_slot(idx).unwrap();
            assert!(!shm.is_allocated(idx));
            let idx2 = shm.alloc_slot(1, 0).unwrap();
            assert_eq!(idx2, idx);

            drop(shm);
            assert!(!Path::new(&direct_path).exists());
        }
    }
}
