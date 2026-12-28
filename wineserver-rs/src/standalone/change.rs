use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::CString;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;

use crate::protocol::{
    EVENT_MODIFY_STATE, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_REMOVED,
    FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME, FILE_NOTIFY_CHANGE_ATTRIBUTES,
    FILE_NOTIFY_CHANGE_CREATION, FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
    FILE_NOTIFY_CHANGE_LAST_ACCESS, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SECURITY,
    FILE_NOTIFY_CHANGE_SIZE, GetDirectoryCacheEntryReply, GetDirectoryCacheEntryRequest,
    ReadChangeRequest, ReadDirectoryChangesRequest, STATUS_ACCESS_DENIED, STATUS_ALERTED,
    STATUS_BUFFER_TOO_SMALL, STATUS_CANCELLED, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
    STATUS_OBJECT_TYPE_MISMATCH, STATUS_PENDING, STATUS_SHARING_VIOLATION, STATUS_SUCCESS,
};
use crate::standalone::async_io::{AsyncCompletionInfo, AsyncEngine, AsyncId, AsyncQueueType};
use crate::standalone::completion::CompletionEngine;
use crate::standalone::fd::{FdCore, FdId};
use crate::standalone::object::{ObjectId, ObjectKind, ObjectStore};
use crate::standalone::process::{ProcessTable, Slab, resolve_handle};
use crate::standalone::select::{SelectEngine, WaitWakeup};
use crate::standalone::sync::SyncEngine;
use crate::standalone::thread::ThreadTable;

pub const STATUS_NO_DATA_DETECTED: u32 = 0x8000_0022;

const INOTIFY_EVENT_HEADER_SIZE: usize = 16; // offsetof(struct inotify_event, name)
const FS_EVENT_HEADER_SIZE: usize = 8; // offsetof(struct filesystem_event, name)

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum DirCacheState {
    Free,
    InUse,
    Released,
}

#[derive(Debug, Clone)]
struct ChangeRecord {
    cookie: u32,
    action: u32,
    name: Vec<u8>,
}

struct Inode {
    dev: u64,
    ino: u64,
    wd: Option<RawFd>,
    name: Option<Vec<u8>>,
    parent: Option<usize>,
    children: Vec<usize>,
    dirs: Vec<ObjectId>,
}

struct DirState {
    unix_fd: Option<RawFd>,
    filter: u32,
    subtree: bool,
    want_data: bool,
    change_records: VecDeque<ChangeRecord>,
    inode: Option<usize>,
    client_pid: Option<u32>,
    client_entry: i32,
    pending_asyncs: VecDeque<(AsyncId, ObjectId)>,
}

fn map_flags(filter: u32) -> u32 {
    // Always watch structural events so recursive watches can track subdirectories (`server/change.c:886`).
    let mut mask = libc::IN_MOVED_FROM
        | libc::IN_MOVED_TO
        | libc::IN_DELETE
        | libc::IN_CREATE
        | libc::IN_DELETE_SELF;
    if (filter & FILE_NOTIFY_CHANGE_ATTRIBUTES) != 0 {
        mask |= libc::IN_ATTRIB;
    }
    if (filter & FILE_NOTIFY_CHANGE_SIZE) != 0 {
        mask |= libc::IN_MODIFY;
    }
    if (filter & FILE_NOTIFY_CHANGE_LAST_WRITE) != 0 {
        mask |= libc::IN_MODIFY;
    }
    if (filter & FILE_NOTIFY_CHANGE_LAST_ACCESS) != 0 {
        mask |= libc::IN_MODIFY;
    }
    if (filter & FILE_NOTIFY_CHANGE_SECURITY) != 0 {
        mask |= libc::IN_ATTRIB;
    }
    mask
}

fn filter_from_event(mask: u32) -> u32 {
    let mut filter = 0u32;
    if (mask & (libc::IN_MOVED_FROM | libc::IN_MOVED_TO | libc::IN_DELETE | libc::IN_CREATE)) != 0 {
        filter |= FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME;
    }
    if (mask & libc::IN_MODIFY) != 0 {
        filter |= FILE_NOTIFY_CHANGE_SIZE
            | FILE_NOTIFY_CHANGE_LAST_WRITE
            | FILE_NOTIFY_CHANGE_LAST_ACCESS;
    }
    if (mask & libc::IN_ATTRIB) != 0 {
        filter |= FILE_NOTIFY_CHANGE_ATTRIBUTES | FILE_NOTIFY_CHANGE_SECURITY;
    }
    if (mask & libc::IN_CREATE) != 0 {
        filter |= FILE_NOTIFY_CHANGE_CREATION;
    }
    if (mask & libc::IN_ISDIR) != 0 {
        filter &= !FILE_NOTIFY_CHANGE_FILE_NAME;
    } else {
        filter &= !FILE_NOTIFY_CHANGE_DIR_NAME;
    }
    filter
}

fn fstat_dev_ino(fd: RawFd) -> Option<(u64, u64)> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } == 0 {
        #[allow(clippy::unnecessary_cast)]
        Some((st.st_dev as u64, st.st_ino as u64))
    } else {
        None
    }
}

fn stat_dev_ino(path: &[u8]) -> Option<(u64, u64)> {
    let cpath = CString::new(path).ok()?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::stat(cpath.as_ptr(), &mut st) } == 0 {
        #[allow(clippy::unnecessary_cast)]
        Some((st.st_dev as u64, st.st_ino as u64))
    } else {
        None
    }
}

fn proc_fd_path(unix_fd: RawFd) -> Vec<u8> {
    format!("/proc/self/fd/{unix_fd}").into_bytes()
}

fn c_name_bytes(raw: &[u8]) -> &[u8] {
    match raw.iter().position(|&b| b == 0) {
        Some(pos) => &raw[..pos],
        None => raw,
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ChangeEpollOp {
    Add { fd: RawFd },
    Del { fd: RawFd },
}

/// Standalone `inotify`-backed directory change notification and client directory cache
/// broker matching Wine C v932 `server/change.c`.
///
/// Degrades gracefully if `inotify_init1` or `inotify_add_watch` fails with
/// `ENOSPC`/`EACCES`/`EOPNOTSUPP` (or other OS errors).
pub struct ChangeEngine {
    inotify_fd: Option<OwnedFd>,
    pending_epoll_ops: Vec<ChangeEpollOp>,
    pending_close_fds: Vec<OwnedFd>,
    dirs: HashMap<ObjectId, DirState>,
    watching_dirs: HashSet<ObjectId>,
    inodes: Slab<Inode>,
    inode_by_key: HashMap<(u64, u64), usize>,
    inode_by_wd: HashMap<RawFd, usize>,
    dir_caches: HashMap<u32, Vec<DirCacheState>>,
}

impl Default for ChangeEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ChangeEngine {
    pub fn new() -> Self {
        Self {
            inotify_fd: None,
            pending_epoll_ops: Vec::new(),
            pending_close_fds: Vec::new(),
            dirs: HashMap::new(),
            watching_dirs: HashSet::new(),
            inodes: Slab::default(),
            inode_by_key: HashMap::new(),
            inode_by_wd: HashMap::new(),
            dir_caches: HashMap::new(),
        }
    }

    pub fn inotify_raw_fd(&self) -> Option<RawFd> {
        self.inotify_fd.as_ref().map(AsRawFd::as_raw_fd)
    }

    pub fn drain_epoll_ops(&mut self) -> Vec<ChangeEpollOp> {
        std::mem::take(&mut self.pending_epoll_ops)
    }

    pub fn drain_closed_fds(&mut self) -> Vec<OwnedFd> {
        std::mem::take(&mut self.pending_close_fds)
    }

    fn init_inotify(&mut self) -> bool {
        if self.inotify_fd.is_some() {
            return true;
        }
        let raw = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if raw < 0 {
            return false;
        }
        self.inotify_fd = Some(unsafe { OwnedFd::from_raw_fd(raw) });
        self.pending_epoll_ops.push(ChangeEpollOp::Add { fd: raw });
        true
    }

    fn inotify_add_dir(&self, path: &[u8], filter: u32) -> Option<RawFd> {
        let ifd = self.inotify_raw_fd()?;
        let cpath = CString::new(path).ok()?;
        let wd = unsafe { libc::inotify_add_watch(ifd, cpath.as_ptr(), map_flags(filter)) };
        if wd < 0 {
            None
        } else {
            Some(wd)
        }
    }

    fn get_or_create_inode(&mut self, dev: u64, ino: u64) -> usize {
        if let Some(&idx) = self.inode_by_key.get(&(dev, ino)) {
            return idx;
        }
        let idx = self.inodes.insert(Inode {
            dev,
            ino,
            wd: None,
            name: None,
            parent: None,
            children: Vec::new(),
            dirs: Vec::new(),
        });
        self.inode_by_key.insert((dev, ino), idx);
        idx
    }

    fn inode_set_wd(&mut self, inode_idx: usize, wd: RawFd) {
        if let Some(old_wd) = self.inodes.get(inode_idx).and_then(|i| i.wd) {
            self.inode_by_wd.remove(&old_wd);
        }
        if let Some(inode) = self.inodes.get_mut(inode_idx) {
            inode.wd = Some(wd);
            self.inode_by_wd.insert(wd, inode_idx);
        }
    }

    fn inode_add_child(&mut self, parent_idx: usize, dev: u64, ino: u64, name: &[u8]) -> usize {
        let child_idx = self.get_or_create_inode(dev, ino);
        let needs_parent = self
            .inodes
            .get(child_idx)
            .is_some_and(|c| c.parent.is_none());
        if needs_parent && child_idx != parent_idx {
            if let Some(child) = self.inodes.get_mut(child_idx) {
                child.parent = Some(parent_idx);
            }
            if let Some(parent) = self.inodes.get_mut(parent_idx) {
                parent.children.push(child_idx);
            }
        }
        if let Some(child) = self.inodes.get_mut(child_idx) {
            child.name = Some(name.to_vec());
        }
        child_idx
    }

    fn inode_from_name(&self, parent_idx: usize, name: &[u8]) -> Option<usize> {
        let parent = self.inodes.get(parent_idx)?;
        parent.children.iter().copied().find(|&cid| {
            self.inodes
                .get(cid)
                .and_then(|c| c.name.as_deref())
                .is_some_and(|n| n == name)
        })
    }

    fn filter_from_inode(&self, mut inode_idx: usize, mut is_parent: bool) -> u32 {
        let mut filter = 0u32;
        let mut seen = HashSet::new();
        while seen.insert(inode_idx) {
            let Some(inode) = self.inodes.get(inode_idx) else {
                break;
            };
            for &dir_obj in &inode.dirs {
                if let Some(dir) = self.dirs.get(&dir_obj)
                    && (dir.subtree || !is_parent)
                {
                    filter |= dir.filter;
                }
            }
            is_parent = true;
            match inode.parent {
                Some(p) => inode_idx = p,
                None => break,
            }
        }
        filter
    }

    fn inode_get_path(&self, inode_idx: usize) -> Option<Vec<u8>> {
        let mut segments: Vec<Vec<u8>> = Vec::new();
        let mut cur = inode_idx;
        let mut seen = HashSet::new();
        loop {
            if !seen.insert(cur) {
                return None;
            }
            let inode = self.inodes.get(cur)?;
            for &dir_obj in &inode.dirs {
                if let Some(unix_fd) = self.dirs.get(&dir_obj).and_then(|d| d.unix_fd) {
                    let mut path = proc_fd_path(unix_fd);
                    for seg in segments.iter().rev() {
                        path.push(b'/');
                        path.extend_from_slice(seg);
                    }
                    return Some(path);
                }
            }
            let name = inode.name.as_ref()?;
            segments.push(name.clone());
            cur = inode.parent?;
        }
    }

    fn free_inode(&mut self, root_idx: usize) {
        let mut stack = vec![root_idx];
        while let Some(inode_idx) = stack.pop() {
            let Some(inode) = self.inodes.get(inode_idx) else {
                continue;
            };
            let mut subtree = false;
            let watches = inode.dirs.len();
            for &dir_obj in &inode.dirs {
                if self.dirs.get(&dir_obj).is_some_and(|d| d.subtree) {
                    subtree = true;
                }
            }
            if !subtree && inode.parent.is_none() && !inode.children.is_empty() {
                let children = self.inodes.get_mut(inode_idx).unwrap().children.clone();
                for ch in children {
                    stack.push(ch);
                }
            }
            if watches > 0 {
                continue;
            }
            let Some(inode) = self.inodes.remove(inode_idx) else {
                continue;
            };
            if let Some(parent_idx) = inode.parent
                && let Some(parent) = self.inodes.get_mut(parent_idx)
                && let Some(pos) = parent.children.iter().position(|&c| c == inode_idx)
            {
                parent.children.swap_remove(pos);
            }
            for child_idx in inode.children {
                if let Some(child) = self.inodes.get_mut(child_idx) {
                    child.parent = None;
                }
            }
            if let Some(wd) = inode.wd {
                self.inode_by_wd.remove(&wd);
                if let Some(ifd) = self.inotify_raw_fd() {
                    unsafe {
                        libc::inotify_rm_watch(ifd, wd);
                    }
                }
            }
            self.inode_by_key.remove(&(inode.dev, inode.ino));
        }
    }

    fn inode_check_dir(&mut self, parent_idx: usize, name: &[u8]) {
        let Some(mut path) = self.inode_get_path(parent_idx) else {
            return;
        };
        path.push(b'/');
        path.extend_from_slice(name);
        let Some((dev, ino)) = stat_dev_ino(&path) else {
            return;
        };
        let filter = self.filter_from_inode(parent_idx, true);
        if filter == 0 {
            return;
        }
        let child_idx = self.inode_add_child(parent_idx, dev, ino, name);
        if self.inodes.get(child_idx).is_some_and(|c| c.wd.is_some()) {
            return;
        }
        if let Some(wd) = self.inotify_add_dir(&path, filter) {
            self.inode_set_wd(child_idx, wd);
        } else {
            self.free_inode(child_idx);
        }
    }

    fn inotify_adjust_changes(&mut self, dir_obj: ObjectId) -> bool {
        if self.inotify_fd.is_none() {
            return false;
        }
        let Some(unix_fd) = self.dirs.get(&dir_obj).and_then(|d| d.unix_fd) else {
            return false;
        };
        let existing_inode = self.dirs.get(&dir_obj).and_then(|d| d.inode);
        let inode_idx = match existing_inode {
            Some(idx) => idx,
            None => {
                let Some((dev, ino)) = fstat_dev_ino(unix_fd) else {
                    return false;
                };
                let idx = self.get_or_create_inode(dev, ino);
                if let Some(inode) = self.inodes.get_mut(idx) {
                    inode.dirs.push(dir_obj);
                }
                if let Some(dir) = self.dirs.get_mut(&dir_obj) {
                    dir.inode = Some(idx);
                }
                idx
            }
        };
        let filter = self.filter_from_inode(inode_idx, false);
        let path = proc_fd_path(unix_fd);
        let Some(wd) = self.inotify_add_dir(&path, filter) else {
            return false;
        };
        self.inode_set_wd(inode_idx, wd);
        true
    }

    fn dir_add_to_existing_notify(&mut self, unix_fd: RawFd) {
        if self.inotify_fd.is_none() {
            return;
        }
        let Some((dev, ino)) = fstat_dev_ino(unix_fd) else {
            return;
        };
        if self.inode_by_key.contains_key(&(dev, ino)) {
            return;
        }
        let mut parent_path = proc_fd_path(unix_fd);
        parent_path.extend_from_slice(b"/..");
        let Some((pdev, pino)) = stat_dev_ino(&parent_path) else {
            return;
        };
        let Some(&parent_idx) = self.inode_by_key.get(&(pdev, pino)) else {
            return;
        };
        if self.inodes.get(parent_idx).and_then(|p| p.wd).is_none() {
            return;
        }
        let filter = self.filter_from_inode(parent_idx, true);
        if filter == 0 {
            return;
        }
        let link = proc_fd_path(unix_fd);
        let Ok(link_str) = std::str::from_utf8(&link) else {
            return;
        };
        let Ok(target) = fs::read_link(link_str) else {
            return;
        };
        let Some(base) = target.file_name() else {
            return;
        };
        let child_idx = self.inode_add_child(parent_idx, dev, ino, base.as_bytes());
        if let Some(wd) = self.inotify_add_dir(&link, filter) {
            self.inode_set_wd(child_idx, wd);
        }
    }

    pub fn register_dir_obj(&mut self, obj: ObjectId, fd_id: FdId, fds: &FdCore) {
        let unix_fd = fds.get_unix_fd(fd_id);
        self.dirs.insert(
            obj,
            DirState {
                unix_fd,
                filter: 0,
                subtree: false,
                want_data: false,
                change_records: VecDeque::new(),
                inode: None,
                client_pid: None,
                client_entry: -1,
                pending_asyncs: VecDeque::new(),
            },
        );
        if let Some(raw_fd) = unix_fd {
            self.dir_add_to_existing_notify(raw_fd);
        }
    }

    fn release_dir_cache_entry_inner(&mut self, obj: ObjectId) {
        let Some(dir) = self.dirs.get_mut(&obj) else {
            return;
        };
        let Some(pid) = dir.client_pid.take() else {
            return;
        };
        let entry = dir.client_entry;
        dir.client_entry = -1;
        if let Some(cache) = self.dir_caches.get_mut(&pid)
            && entry >= 0
            && (entry as usize) < cache.len()
        {
            cache[entry as usize] = DirCacheState::Released;
        }
    }

    /// Releases the client directory cache entry when closing the last handle (`server/change.c:365`).
    pub fn on_dir_handle_close(&mut self, obj: ObjectId, store: &ObjectStore) {
        if store.get(obj).is_some_and(|h| h.handle_count == 1) {
            self.release_dir_cache_entry_inner(obj);
        }
    }

    pub fn cleanup_process_cache(&mut self, pid: u32) {
        for dir in self.dirs.values_mut() {
            if dir.client_pid == Some(pid) {
                dir.client_pid = None;
                dir.client_entry = -1;
            }
        }
        self.dir_caches.remove(&pid);
    }

    #[allow(clippy::too_many_arguments)]
    fn wake_dir_asyncs(
        &mut self,
        dir_obj: ObjectId,
        status: u32,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        async_io: &mut AsyncEngine,
    ) -> Vec<WaitWakeup> {
        let pending: Vec<(AsyncId, ObjectId)> = self
            .dirs
            .get_mut(&dir_obj)
            .map(|d| d.pending_asyncs.drain(..).collect())
            .unwrap_or_default();
        let mut wakeups = Vec::new();
        for (async_id, async_obj) in pending {
            wakeups.extend(async_io.terminate_async(
                async_id,
                status,
                0,
                None,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            ));
            if !async_io.handoff_result_ref(async_id) {
                async_io.release_async_obj_ref(
                    async_obj,
                    store,
                    sync,
                    select,
                    completions,
                );
            }
        }
        wakeups
    }

    #[allow(clippy::too_many_arguments)]
    pub fn unregister_dir_obj(
        &mut self,
        obj: ObjectId,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        async_io: &mut AsyncEngine,
    ) -> Vec<WaitWakeup> {
        let wakeups = self.wake_dir_asyncs(
            obj,
            STATUS_CANCELLED,
            store,
            sync,
            select,
            completions,
            procs,
            threads,
            async_io,
        );
        self.release_dir_cache_entry_inner(obj);
        self.watching_dirs.remove(&obj);
        if let Some(dir) = self.dirs.remove(&obj)
            && let Some(inode_idx) = dir.inode
        {
            if let Some(inode) = self.inodes.get_mut(inode_idx)
                && let Some(pos) = inode.dirs.iter().position(|&d| d == obj)
            {
                inode.dirs.swap_remove(pos);
            }
            self.free_inode(inode_idx);
        }
        if self.watching_dirs.is_empty()
            && let Some(owned) = self.inotify_fd.take()
        {
            let raw = owned.as_raw_fd();
            self.pending_epoll_ops.push(ChangeEpollOp::Del { fd: raw });
            self.pending_close_fds.push(owned);
            for (_, inode_idx) in self.inode_by_wd.drain() {
                if let Some(inode) = self.inodes.get_mut(inode_idx) {
                    inode.wd = None;
                }
            }
        }
        wakeups
    }

    fn alloc_dir_cache_entry(&mut self, pid: u32) -> i32 {
        let cache = self.dir_caches.entry(pid).or_default();
        if let Some(pos) = cache.iter().position(|&s| s == DirCacheState::Free) {
            cache[pos] = DirCacheState::InUse;
            pos as i32
        } else {
            let idx = cache.len();
            cache.push(DirCacheState::InUse);
            idx as i32
        }
    }

    fn get_free_dir_cache_entries(&mut self, pid: u32, max_reply_size: usize) -> Vec<u8> {
        let limit = max_reply_size / 4;
        if limit == 0 {
            return Vec::new();
        }
        let Some(cache) = self.dir_caches.get_mut(&pid) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut count = 0usize;
        for (i, state) in cache.iter_mut().enumerate() {
            if count >= limit {
                break;
            }
            if *state == DirCacheState::Released {
                *state = DirCacheState::Free;
                out.extend_from_slice(&(i as i32).to_ne_bytes());
                count += 1;
            }
        }
        out
    }

    fn resolve_dir_handle(
        &self,
        handle: u32,
        cur_tid: u32,
        procs: &ProcessTable,
        threads: &ThreadTable,
        store: &ObjectStore,
    ) -> Result<(ObjectId, FdId), u32> {
        let (obj, _) = resolve_handle(procs, threads, cur_tid, handle)?;
        let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
        let ObjectKind::Dir(fd_id) = hdr.kind else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        if !self.dirs.contains_key(&obj) {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        }
        Ok((obj, fd_id))
    }

    /// Returns `(status, reply, free_entries_bytes)` so `free` entries are still returned
    /// even when `status == STATUS_SHARING_VIOLATION` (`server/change.c:1147`).
    pub fn handle_get_directory_cache_entry(
        &mut self,
        req: &GetDirectoryCacheEntryRequest,
        max_reply_size: usize,
        cur_tid: u32,
        procs: &ProcessTable,
        threads: &ThreadTable,
        store: &ObjectStore,
    ) -> (u32, GetDirectoryCacheEntryReply, Vec<u8>) {
        let mut reply = GetDirectoryCacheEntryReply {
            entry: -1,
            ..Default::default()
        };
        let Some(cur_pid) = threads.get(cur_tid).map(|t| t.pid) else {
            return (STATUS_INVALID_HANDLE, reply, Vec::new());
        };
        let (dir_obj, _) = match self.resolve_dir_handle(req.handle, cur_tid, procs, threads, store)
        {
            Ok(pair) => pair,
            Err(err) => return (err, reply, Vec::new()),
        };

        let existing_pid = self.dirs.get(&dir_obj).and_then(|d| d.client_pid);
        let status = match existing_pid {
            None => {
                let entry = self.alloc_dir_cache_entry(cur_pid);
                if let Some(dir) = self.dirs.get_mut(&dir_obj) {
                    dir.client_pid = Some(cur_pid);
                    dir.client_entry = entry;
                }
                reply.entry = entry;
                STATUS_SUCCESS
            }
            Some(owner_pid) if owner_pid == cur_pid => {
                reply.entry = self.dirs.get(&dir_obj).map_or(-1, |d| d.client_entry);
                STATUS_SUCCESS
            }
            Some(_) => STATUS_SHARING_VIOLATION,
        };

        let free_bytes = self.get_free_dir_cache_entries(cur_pid, max_reply_size);
        (status, reply, free_bytes)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_read_directory_changes(
        &mut self,
        req: &ReadDirectoryChangesRequest,
        cur_tid: u32,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        store: &mut ObjectStore,
        fds: &FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        async_io: &mut AsyncEngine,
    ) -> Result<(u32, Vec<WaitWakeup>), u32> {
        if req.filter == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let cur_pid = threads.get(cur_tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE)?;
        let (dir_obj, fd_id) =
            self.resolve_dir_handle(req.r#async.handle, cur_tid, procs, threads, store)?;

        let completion = fds
            .completion(fd_id)
            .map(|(port_obj, key)| AsyncCompletionInfo {
                port_obj: Some(port_obj),
                key,
                flags: fds.comp_flags(fd_id),
            });
        // Reject `completion.is_some() && data.apc != 0` before `create_async` (`server/async.c:340`).
        if completion.and_then(|c| c.port_obj).is_some() && req.r#async.apc != 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let event_obj = if req.r#async.event != 0 {
            let (ev_obj, access) = resolve_handle(procs, threads, cur_tid, req.r#async.event)?;
            match store.get(ev_obj).map(|h| &h.kind) {
                Some(ObjectKind::Event(_)) => {
                    if (access & EVENT_MODIFY_STATE) == 0 {
                        return Err(STATUS_ACCESS_DENIED);
                    }
                    Some(ev_obj)
                }
                Some(_) => return Err(STATUS_OBJECT_TYPE_MISMATCH),
                None => return Err(STATUS_INVALID_HANDLE),
            }
        } else {
            None
        };

        let (async_id, async_obj) = async_io.create_async(
            store,
            sync,
            cur_tid,
            fd_id,
            AsyncQueueType::Wait,
            req.r#async,
            Vec::new(),
            false,
            completion,
            None,
        );
        async_io.set_async_pid(async_id, cur_pid);
        if let Some(ev_obj) = event_obj {
            async_io.set_async_event(async_id, ev_obj, store, sync);
        }

        let (first_arm, has_queued_records) = {
            let Some(dir) = self.dirs.get_mut(&dir_obj) else {
                async_io.release_async_obj_ref(async_obj, store, sync, select, completions);
                return Err(STATUS_INVALID_HANDLE);
            };
            dir.pending_asyncs.push_back((async_id, async_obj));
            let first = dir.filter == 0;
            if first {
                dir.filter = req.filter;
                dir.subtree = req.subtree != 0;
                dir.want_data = req.want_data != 0;
            }
            (first, !dir.change_records.is_empty())
        };

        if first_arm {
            self.watching_dirs.insert(dir_obj);
            let _ = self.init_inotify();
        }
        let _ = self.inotify_adjust_changes(dir_obj);

        let wakeups = if has_queued_records {
            self.wake_dir_asyncs(
                dir_obj,
                STATUS_ALERTED,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
                async_io,
            )
        } else {
            Vec::new()
        };

        Ok((STATUS_PENDING, wakeups))
    }

    /// Encodes queued change records as 4-byte-aligned `struct filesystem_event` entries
    /// matching Wine C v932 `server/change.c:1200-1261` (consumed by `ntdll/unix/file.c:read_changes_apc`,
    /// which converts them into UTF-16LE `FILE_NOTIFY_INFORMATION`).
    pub fn handle_read_change(
        &mut self,
        req: &ReadChangeRequest,
        max_reply_size: usize,
        cur_tid: u32,
        procs: &ProcessTable,
        threads: &ThreadTable,
        store: &ObjectStore,
    ) -> Result<Vec<u8>, u32> {
        let (dir_obj, _) = self.resolve_dir_handle(req.handle, cur_tid, procs, threads, store)?;
        let mut events: Vec<ChangeRecord> = self
            .dirs
            .get_mut(&dir_obj)
            .map(|d| d.change_records.drain(..).collect())
            .unwrap_or_default();

        if events.is_empty() {
            return Err(STATUS_NO_DATA_DETECTED);
        }

        let total_size: usize = events
            .iter()
            .map(|r| (FS_EVENT_HEADER_SIZE + r.name.len() + 3) & !3)
            .sum();
        if total_size > max_reply_size {
            return Err(STATUS_BUFFER_TOO_SMALL);
        }

        let mut out = Vec::with_capacity(total_size);
        for i in 0..events.len() {
            let mut action = events[i].action;
            let cookie = events[i].cookie;
            if action == FILE_ACTION_RENAMED_OLD_NAME {
                if i + 1 < events.len() && cookie != 0 && events[i + 1].cookie == cookie {
                    events[i + 1].cookie = 0;
                } else {
                    action = FILE_ACTION_REMOVED;
                }
            } else if action == FILE_ACTION_RENAMED_NEW_NAME && cookie != 0 {
                action = FILE_ACTION_ADDED;
            }
            let name = &events[i].name;
            let len = name.len() as u32;
            out.extend_from_slice(&(action as i32).to_ne_bytes());
            out.extend_from_slice(&len.to_ne_bytes());
            out.extend_from_slice(name);
            while out.len() % 4 != 0 {
                out.push(0);
            }
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn inotify_notify_all(
        &mut self,
        wd: RawFd,
        mask: u32,
        cookie: u32,
        name: &[u8],
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        async_io: &mut AsyncEngine,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        let Some(&inode_idx) = self.inode_by_wd.get(&wd) else {
            return wakeups;
        };
        let filter = filter_from_event(mask);
        let action = if (mask & libc::IN_CREATE) != 0 {
            if (mask & libc::IN_ISDIR) != 0 {
                self.inode_check_dir(inode_idx, name);
            }
            FILE_ACTION_ADDED
        } else if (mask & libc::IN_DELETE) != 0 {
            FILE_ACTION_REMOVED
        } else if (mask & libc::IN_MOVED_FROM) != 0 {
            FILE_ACTION_RENAMED_OLD_NAME
        } else if (mask & libc::IN_MOVED_TO) != 0 {
            FILE_ACTION_RENAMED_NEW_NAME
        } else {
            FILE_ACTION_MODIFIED
        };

        let mut relpath = name.to_vec();
        let mut cur = inode_idx;
        let mut seen = HashSet::new();
        while seen.insert(cur) {
            let (dirs, parent_opt, self_name) = match self.inodes.get(cur) {
                Some(inode) => (inode.dirs.clone(), inode.parent, inode.name.clone()),
                None => break,
            };
            for dir_obj in dirs {
                let matched = self.dirs.get(&dir_obj).is_some_and(|d| {
                    (filter & d.filter) != 0 && (cur == inode_idx || d.subtree)
                });
                if !matched {
                    continue;
                }
                if let Some(dir) = self.dirs.get_mut(&dir_obj)
                    && dir.want_data
                {
                    dir.change_records.push_back(ChangeRecord {
                        cookie,
                        action,
                        name: relpath.clone(),
                    });
                }
                wakeups.extend(self.wake_dir_asyncs(
                    dir_obj,
                    STATUS_ALERTED,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                    async_io,
                ));
            }
            let Some(seg) = self_name else {
                break;
            };
            let mut prepended = Vec::with_capacity(seg.len() + 1 + relpath.len());
            prepended.extend_from_slice(&seg);
            prepended.push(b'/');
            prepended.extend_from_slice(&relpath);
            relpath = prepended;
            match parent_opt {
                Some(p) => cur = p,
                None => break,
            }
        }

        if (mask & libc::IN_DELETE) != 0
            && let Some(child_idx) = self.inode_from_name(inode_idx, name)
        {
            self.free_inode(child_idx);
        }

        wakeups
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_inotify_readable(
        &mut self,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        async_io: &mut AsyncEngine,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        let Some(ifd) = self.inotify_raw_fd() else {
            return wakeups;
        };
        let mut buf = [0u8; 4096];
        loop {
            let n = unsafe {
                libc::read(
                    ifd,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error().raw_os_error();
                if err == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            if n == 0 {
                break;
            }
            let r = n as usize;
            let mut ofs = 0usize;
            while ofs + INOTIFY_EVENT_HEADER_SIZE <= r {
                let wd = i32::from_ne_bytes(buf[ofs..ofs + 4].try_into().unwrap());
                let mask = u32::from_ne_bytes(buf[ofs + 4..ofs + 8].try_into().unwrap());
                let cookie = u32::from_ne_bytes(buf[ofs + 8..ofs + 12].try_into().unwrap());
                let len = u32::from_ne_bytes(buf[ofs + 12..ofs + 16].try_into().unwrap()) as usize;
                let next = ofs.saturating_add(INOTIFY_EVENT_HEADER_SIZE).saturating_add(len);
                if next > r {
                    break;
                }
                if len > 0 {
                    let name = c_name_bytes(&buf[ofs + INOTIFY_EVENT_HEADER_SIZE..next]);
                    if !name.is_empty() {
                        wakeups.extend(self.inotify_notify_all(
                            wd,
                            mask,
                            cookie,
                            name,
                            store,
                            sync,
                            select,
                            completions,
                            procs,
                            threads,
                            async_io,
                        ));
                    }
                }
                ofs = next;
            }
        }
        wakeups
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::fs;
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::protocol::{
        AsyncData, FILE_ACTION_ADDED, FILE_ACTION_REMOVED, FILE_ACTION_RENAMED_NEW_NAME,
        FILE_ACTION_RENAMED_OLD_NAME, FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
        STATUS_INVALID_PARAMETER, STATUS_PENDING, STATUS_SHARING_VIOLATION, STATUS_SUCCESS,
    };
    use crate::registry::Registry;
    use crate::standalone::fd::FdOwner;
    use crate::standalone::namespace::Namespace;
    use crate::standalone::object::{ObjectKind, ObjectTypeId};
    use crate::standalone::token::TokenStore;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "wineserver-change-{}-{}-{}",
                prefix,
                unsafe { libc::getpid() },
                nanos
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn decode_fs_events(buf: &[u8]) -> Vec<(u32, String)> {
        let mut out = Vec::new();
        let mut ofs = 0usize;
        while ofs + 8 <= buf.len() {
            let action = u32::from_ne_bytes(buf[ofs..ofs + 4].try_into().unwrap());
            let len = u32::from_ne_bytes(buf[ofs + 4..ofs + 8].try_into().unwrap()) as usize;
            let name_end = ofs + 8 + len;
            assert!(name_end <= buf.len());
            let name = String::from_utf8(buf[ofs + 8..name_end].to_vec()).unwrap();
            out.push((action, name));
            ofs = (name_end + 3) & !3;
        }
        assert_eq!(ofs, buf.len());
        out
    }

    #[test]
    fn inotify_dir_change_and_cache_entry() {
        let tmp = TempDir::new("basic");
        let registry = Registry::new_empty();
        let mut store = ObjectStore::new();
        let ns = Namespace::init(&mut store, &registry);
        let mut sync = SyncEngine::detect(0, true, true);
        let mut select = SelectEngine::new();
        let mut fds = FdCore::new();
        let mut asyncs = AsyncEngine::new();
        let mut completions = CompletionEngine::new();
        let mut tokens = TokenStore::new();
        let mut procs = ProcessTable::new(0x8664);
        let mut threads = ThreadTable::new();
        let mut change = ChangeEngine::new();

        let (pid1, _) =
            procs.create_bootstrap_process(&mut store, &mut sync, &mut tokens, None, 0x8664);
        let (tid1, _) = threads
            .create_bootstrap_thread(&mut procs, &mut store, &mut sync, pid1, None, false, false, false)
            .unwrap();
        let (pid2, _) =
            procs.create_bootstrap_process(&mut store, &mut sync, &mut tokens, None, 0x8664);
        let (tid2, _) = threads
            .create_bootstrap_thread(&mut procs, &mut store, &mut sync, pid2, None, false, false, false)
            .unwrap();

        let cpath = CString::new(tmp.0.as_os_str().as_bytes()).unwrap();
        let raw_dir_fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        assert!(raw_dir_fd >= 0);
        let dir_fd = unsafe { OwnedFd::from_raw_fd(raw_dir_fd) };
        let fd_id = fds.create_anonymous_fd(dir_fd, FdOwner::Directory(0), 0, true, &mut sync);
        fds.set_owner(fd_id, FdOwner::Directory(fd_id));
        let dir_obj = store.insert(ObjectKind::Dir(fd_id), ObjectTypeId::File, false, Vec::new());
        change.register_dir_obj(dir_obj, fd_id, &fds);

        let h1 = procs
            .get_mut(pid1)
            .unwrap()
            .handles
            .alloc(dir_obj, 0x001F_01FF, 0)
            .unwrap();
        store.grab_for_handle(dir_obj);
        let h2 = procs
            .get_mut(pid2)
            .unwrap()
            .handles
            .alloc(dir_obj, 0x001F_01FF, 0)
            .unwrap();
        store.grab_for_handle(dir_obj);
        let _ = store.release(dir_obj);

        // Cache entry allocation, reuse, and cross-process sharing violation.
        let (st_c1, rep_c1, _) = change.handle_get_directory_cache_entry(
            &GetDirectoryCacheEntryRequest {
                handle: h1,
                ..Default::default()
            },
            64,
            tid1,
            &procs,
            &threads,
            &store,
        );
        assert_eq!(st_c1, STATUS_SUCCESS);
        assert_eq!(rep_c1.entry, 0);

        let (st_c2, rep_c2, _) = change.handle_get_directory_cache_entry(
            &GetDirectoryCacheEntryRequest {
                handle: h1,
                ..Default::default()
            },
            64,
            tid1,
            &procs,
            &threads,
            &store,
        );
        assert_eq!(st_c2, STATUS_SUCCESS);
        assert_eq!(rep_c2.entry, rep_c1.entry);

        let (st_c_other, _, _) = change.handle_get_directory_cache_entry(
            &GetDirectoryCacheEntryRequest {
                handle: h2,
                ..Default::default()
            },
            64,
            tid2,
            &procs,
            &threads,
            &store,
        );
        assert_eq!(st_c_other, STATUS_SHARING_VIOLATION);

        // Reject completion + apc before create_async.
        let (port_h, _st_port) = completions
            .create_completion(
                &mut store,
                &ns,
                &mut procs,
                &threads,
                &mut sync,
                tid1,
                0x001F_0003,
                0,
                &[0u8; 16],
            )
            .expect("create completion port");
        let port_obj = procs.get(pid1).unwrap().handles.get(port_h).unwrap().obj;
        fds.set_completion_info(fd_id, port_obj, 0x1234, &mut store, &sync)
            .expect("attach completion info");
        let bad_apc = change.handle_read_directory_changes(
            &ReadDirectoryChangesRequest {
                filter: FILE_NOTIFY_CHANGE_FILE_NAME,
                subtree: 0,
                want_data: 1,
                r#async: AsyncData {
                    handle: h1,
                    apc: 0xDEAD_BEEF,
                    ..Default::default()
                },
                ..Default::default()
            },
            tid1,
            &mut procs,
            &mut threads,
            &mut store,
            &fds,
            &mut sync,
            &mut select,
            &mut completions,
            &mut asyncs,
        );
        assert_eq!(bad_apc.unwrap_err(), STATUS_INVALID_PARAMETER);

        // Queue valid read_directory_changes (no completion port conflict).
        let (st_rdc, _) = change
            .handle_read_directory_changes(
                &ReadDirectoryChangesRequest {
                    filter: FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME,
                    subtree: 0,
                    want_data: 1,
                    r#async: AsyncData {
                        handle: h1,
                        apc: 0,
                        user: 0x55,
                        iosb: 0x66,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                tid1,
                &mut procs,
                &mut threads,
                &mut store,
                &fds,
                &mut sync,
                &mut select,
                &mut completions,
                &mut asyncs,
            )
            .expect("queue read_directory_changes");
        assert_eq!(st_rdc, STATUS_PENDING);
        assert!(change.inotify_raw_fd().is_some());

        // Real filesystem operations: create, rename, remove.
        let file_a = tmp.0.join("a.txt");
        let file_b = tmp.0.join("b.txt");
        fs::write(&file_a, b"hello").unwrap();
        fs::rename(&file_a, &file_b).unwrap();
        fs::remove_file(&file_b).unwrap();

        let _wakeups = change.on_inotify_readable(
            &mut store,
            &mut sync,
            &mut select,
            &mut completions,
            &mut procs,
            &mut threads,
            &mut asyncs,
        );

        let raw_events = change
            .handle_read_change(
                &ReadChangeRequest {
                    handle: h1,
                    ..Default::default()
                },
                4096,
                tid1,
                &procs,
                &threads,
                &store,
            )
            .expect("read_change must return queued events");
        let events = decode_fs_events(&raw_events);
        assert_eq!(
            events,
            vec![
                (FILE_ACTION_ADDED, "a.txt".to_string()),
                (FILE_ACTION_RENAMED_OLD_NAME, "a.txt".to_string()),
                (FILE_ACTION_RENAMED_NEW_NAME, "b.txt".to_string()),
                (FILE_ACTION_REMOVED, "b.txt".to_string()),
            ]
        );

        // Queue is drained now.
        let empty = change.handle_read_change(
            &ReadChangeRequest {
                handle: h1,
                ..Default::default()
            },
            4096,
            tid1,
            &procs,
            &threads,
            &store,
        );
        assert_eq!(empty.unwrap_err(), STATUS_NO_DATA_DETECTED);

        let ifd_before = change.inotify_raw_fd().expect("inotify_fd active");
        assert_eq!(
            change.drain_epoll_ops(),
            vec![ChangeEpollOp::Add { fd: ifd_before }]
        );

        // Cache entry release on last handle close (`InUse -> Released`) + reuse via free list.
        let _ = procs.get_mut(pid2).unwrap().handles.close(h2).unwrap();
        let _ = store.release_from_handle(dir_obj);
        assert_eq!(store.get(dir_obj).unwrap().handle_count, 1);
        change.on_dir_handle_close(dir_obj, &store);
        let _ = procs.get_mut(pid1).unwrap().handles.close(h1).unwrap();
        let _ = store.release_from_handle(dir_obj);

        let raw_dir_fd2 = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        assert!(raw_dir_fd2 >= 0);
        let fd_id2 = fds.create_anonymous_fd(
            unsafe { OwnedFd::from_raw_fd(raw_dir_fd2) },
            FdOwner::Directory(0),
            0,
            true,
            &mut sync,
        );
        fds.set_owner(fd_id2, FdOwner::Directory(fd_id2));
        let dir_obj2 =
            store.insert(ObjectKind::Dir(fd_id2), ObjectTypeId::File, false, Vec::new());
        change.register_dir_obj(dir_obj2, fd_id2, &fds);
        let h3 = procs
            .get_mut(pid1)
            .unwrap()
            .handles
            .alloc(dir_obj2, 0x001F_01FF, 0)
            .unwrap();
        store.grab_for_handle(dir_obj2);
        let _ = store.release(dir_obj2);

        let (st_reused, rep_reused, free_bytes) = change.handle_get_directory_cache_entry(
            &GetDirectoryCacheEntryRequest {
                handle: h3,
                ..Default::default()
            },
            64,
            tid1,
            &procs,
            &threads,
            &store,
        );
        assert_eq!(st_reused, STATUS_SUCCESS);
        // The released entry 0 is reported in `free_bytes` (`server/change.c:1147`);
        // entry 1 is allocated first because `get_free_dir_cache_entries` runs after alloc.
        assert_eq!(rep_reused.entry, 1);
        assert_eq!(free_bytes, 0i32.to_ne_bytes().to_vec());

        // Subsequent request for a third dir reuses freed slot 0!
        let raw_dir_fd3 = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        assert!(raw_dir_fd3 >= 0);
        let fd_id3 = fds.create_anonymous_fd(
            unsafe { OwnedFd::from_raw_fd(raw_dir_fd3) },
            FdOwner::Directory(0),
            0,
            true,
            &mut sync,
        );
        fds.set_owner(fd_id3, FdOwner::Directory(fd_id3));
        let dir_obj3 =
            store.insert(ObjectKind::Dir(fd_id3), ObjectTypeId::File, false, Vec::new());
        change.register_dir_obj(dir_obj3, fd_id3, &fds);
        let h4 = procs
            .get_mut(pid1)
            .unwrap()
            .handles
            .alloc(dir_obj3, 0x001F_01FF, 0)
            .unwrap();
        store.grab_for_handle(dir_obj3);
        let _ = store.release(dir_obj3);
        let (st_slot0, rep_slot0, free_bytes2) = change.handle_get_directory_cache_entry(
            &GetDirectoryCacheEntryRequest {
                handle: h4,
                ..Default::default()
            },
            64,
            tid1,
            &procs,
            &threads,
            &store,
        );
        assert_eq!(st_slot0, STATUS_SUCCESS);
        assert_eq!(rep_slot0.entry, 0);
        assert!(free_bytes2.is_empty());

        // Cleanup defers closing inotify_fd until caller executes EPOLL_CTL_DEL and drains.
        let _ = change.unregister_dir_obj(
            dir_obj,
            &mut store,
            &mut sync,
            &mut select,
            &mut completions,
            &mut procs,
            &mut threads,
            &mut asyncs,
        );
        assert!(change.inotify_raw_fd().is_none());
        assert_eq!(
            change.drain_epoll_ops(),
            vec![ChangeEpollOp::Del { fd: ifd_before }]
        );
        // Old fd is still open until drain_closed_fds() drops it.
        assert_eq!(unsafe { libc::fcntl(ifd_before, libc::F_GETFD) }, libc::FD_CLOEXEC);
        let closed = change.drain_closed_fds();
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0].as_raw_fd(), ifd_before);
        drop(closed);
        assert!(change.inotify_raw_fd().is_none());

        // Verify re-arming creates a clean inotify watch without stale inode.wd.
        let (st_rearm, _) = change
            .handle_read_directory_changes(
                &ReadDirectoryChangesRequest {
                    filter: FILE_NOTIFY_CHANGE_FILE_NAME,
                    subtree: 0,
                    want_data: 1,
                    r#async: AsyncData {
                        handle: h3,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                tid1,
                &mut procs,
                &mut threads,
                &mut store,
                &fds,
                &mut sync,
                &mut select,
                &mut completions,
                &mut asyncs,
            )
            .expect("re-arm read_directory_changes");
        assert_eq!(st_rearm, STATUS_PENDING);
        assert!(change.inotify_raw_fd().is_some());
        let _ = change.unregister_dir_obj(
            dir_obj2,
            &mut store,
            &mut sync,
            &mut select,
            &mut completions,
            &mut procs,
            &mut threads,
            &mut asyncs,
        );
        let _ = change.unregister_dir_obj(
            dir_obj3,
            &mut store,
            &mut sync,
            &mut select,
            &mut completions,
            &mut procs,
            &mut threads,
            &mut asyncs,
        );
        let _ = change.drain_closed_fds();
    }

    #[test]
    fn read_directory_changes_requires_event_modify_state() {
        let dir = TempDir::new("event_access");
        let mut store = ObjectStore::new();
        let mut sync = SyncEngine::detect(0, true, true);
        let mut select = SelectEngine::new();
        let mut completions = CompletionEngine::new();
        let mut asyncs = AsyncEngine::new();
        let mut fds = FdCore::new();
        let mut procs = ProcessTable::new(0x8664);
        let mut threads = ThreadTable::new();
        let mut tokens = TokenStore::new();
        let mut change = ChangeEngine::new();

        let (pid, _) =
            procs.create_bootstrap_process(&mut store, &mut sync, &mut tokens, None, 0x8664);
        let (tid, _) = threads
            .create_bootstrap_thread(&mut procs, &mut store, &mut sync, pid, None, false, false, false)
            .unwrap();
        let cpath = CString::new(dir.0.as_os_str().as_bytes()).unwrap();
        let raw_fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        assert!(raw_fd >= 0);
        let fd_id = fds.create_anonymous_fd(
            unsafe { OwnedFd::from_raw_fd(raw_fd) },
            FdOwner::Directory(0),
            0,
            true,
            &mut sync,
        );
        fds.set_owner(fd_id, FdOwner::Directory(fd_id));
        let dir_obj = store.insert(ObjectKind::Dir(fd_id), ObjectTypeId::File, false, Vec::new());
        change.register_dir_obj(dir_obj, fd_id, &fds);
        let dir_h = procs
            .get_mut(pid)
            .unwrap()
            .handles
            .alloc(dir_obj, 0x001F_01FF, 0)
            .unwrap();
        store.grab_for_handle(dir_obj);

        let reg = Registry::new_empty();
        let ns = Namespace::init(&mut store, &reg);
        let ev_res = sync
            .create_event(
                &mut store,
                &ns,
                &mut procs.get_mut(pid).unwrap().handles,
                0x0010_0000, // SYNCHRONIZE only (no EVENT_MODIFY_STATE)
                true,
                false,
                &[0u8; core::mem::size_of::<crate::protocol::ObjectAttributes>()],
            )
            .unwrap();
        let ev_ro = ev_res.handle;
        let ev_obj = procs.get(pid).unwrap().handles.get(ev_ro).unwrap().obj;
        let err = change
            .handle_read_directory_changes(
                &ReadDirectoryChangesRequest {
                    filter: FILE_NOTIFY_CHANGE_FILE_NAME,
                    subtree: 0,
                    want_data: 0,
                    r#async: AsyncData {
                        handle: dir_h,
                        event: ev_ro,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                tid,
                &mut procs,
                &mut threads,
                &mut store,
                &fds,
                &mut sync,
                &mut select,
                &mut completions,
                &mut asyncs,
            )
            .unwrap_err();
        assert_eq!(err, STATUS_ACCESS_DENIED);

        // EVENT_MODIFY_STATE must succeed.
        let ev_rw = procs
            .get_mut(pid)
            .unwrap()
            .handles
            .alloc(ev_obj, EVENT_MODIFY_STATE, 0)
            .unwrap();
        store.grab_for_handle(ev_obj);
        let (st, _) = change
            .handle_read_directory_changes(
                &ReadDirectoryChangesRequest {
                    filter: FILE_NOTIFY_CHANGE_FILE_NAME,
                    subtree: 0,
                    want_data: 0,
                    r#async: AsyncData {
                        handle: dir_h,
                        event: ev_rw,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                tid,
                &mut procs,
                &mut threads,
                &mut store,
                &fds,
                &mut sync,
                &mut select,
                &mut completions,
                &mut asyncs,
            )
            .expect("EVENT_MODIFY_STATE should succeed");
        assert_eq!(st, STATUS_PENDING);

        let _ = change.unregister_dir_obj(
            dir_obj,
            &mut store,
            &mut sync,
            &mut select,
            &mut completions,
            &mut procs,
            &mut threads,
            &mut asyncs,
        );
        let _ = change.drain_closed_fds();
    }
}
