use std::ffi::OsStr;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::protocol::{
    AllocFileHandleRequest, CreateFileRequest, DELETE, FILE_CREATE, FILE_DELETE_CHILD,
    FILE_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF, FILE_OVERWRITE, FILE_OVERWRITE_IF,
    FILE_SUPERSEDE, FILE_SYNCHRONOUS_IO_NONALERT, FILE_WRITE_ATTRIBUTES, HANDLE_FLAG_INHERIT,
    LockFileRequest, OBJ_CASE_INSENSITIVE, OBJ_INHERIT, OpenFileObjectRequest,
    STANDARD_RIGHTS_ALL, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_TYPE_MISMATCH, STATUS_PENDING, STATUS_SUCCESS,
    SYNCHRONIZE, UnlockFileRequest, WRITE_DAC, WRITE_OWNER, errno_to_ntstatus,
    parse_object_attributes,
};
use crate::standalone::completion::CompletionEngine;
use crate::standalone::fd::{
    FD_TYPE_CHAR, FILE_ATTRIBUTE_READONLY, FdCore, FdId, FdOwner, STATUS_OBJECT_PATH_SYNTAX_BAD,
    fd_id_from_obj, is_file_executable,
};
use crate::standalone::namespace::Namespace;
use crate::standalone::object::{ObjectId, ObjectKind, ObjectStore, ObjectTypeId};
use crate::standalone::process::{ProcessTable, resolve_handle};
use crate::standalone::select::{SelectEngine, WaitWakeup};
use crate::standalone::sync::{SyncEngine, resolve_root_dir};
use crate::standalone::thread::ThreadTable;
use crate::standalone::token::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, Ace, INHERIT_ONLY_ACE, MAX_ACL_LEN,
    MAX_SID_LEN, SE_DACL_PRESENT, Sid, Token, TokenStore, acl_is_valid, encode_acl, encode_sd,
};

const OBJECT_INHERIT_ACE: u8 = 0x01;
const CONTAINER_INHERIT_ACE: u8 = 0x02;
const SD_HEADER_SIZE: usize = 20;
const ACL_HEADER_SIZE: usize = 8;
const ACE_HEADER_SIZE: usize = 8;

const FILE_GENERIC_READ: u32 = ObjectTypeId::File.generic_mapping().read;
const FILE_GENERIC_WRITE: u32 = ObjectTypeId::File.generic_mapping().write;
const FILE_GENERIC_EXECUTE: u32 = ObjectTypeId::File.generic_mapping().exec;
const FILE_ALL_ACCESS: u32 = ObjectTypeId::File.generic_mapping().all;

fn owner_rights_sid() -> Sid {
    Sid::new([0, 0, 0, 0, 0, 3], &[4])
}

fn decode_utf16_bytes(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&b| u16::from_ne_bytes(b))
        .collect()
}

fn file_access_to_mode(access: u32) -> u32 {
    let mapped = ObjectTypeId::File.map_access(access);
    let mut mode = 0u32;
    if (mapped & crate::protocol::FILE_READ_DATA) != 0 {
        mode |= 4;
    }
    if (mapped & (crate::protocol::FILE_WRITE_DATA | crate::protocol::FILE_APPEND_DATA)) != 0 {
        mode |= 2;
    }
    if (mapped & crate::protocol::FILE_EXECUTE) != 0 {
        mode |= 1;
    }
    mode
}

fn parse_sd_owner_and_dacl(sd_bytes: &[u8]) -> Option<(Option<Sid>, bool, Vec<Ace>)> {
    if sd_bytes.len() < SD_HEADER_SIZE {
        return None;
    }
    let read_u32 = |off: usize| {
        u32::from_ne_bytes([
            sd_bytes[off],
            sd_bytes[off + 1],
            sd_bytes[off + 2],
            sd_bytes[off + 3],
        ])
    };
    let control = read_u32(0);
    let owner_len = read_u32(4) as usize;
    let group_len = read_u32(8) as usize;
    let sacl_len = read_u32(12) as usize;
    let dacl_len = read_u32(16) as usize;

    let mut off = SD_HEADER_SIZE;
    if owner_len > MAX_SID_LEN || off.checked_add(owner_len)? > sd_bytes.len() {
        return None;
    }
    let owner = if owner_len > 0 {
        let (sid, consumed) = Sid::parse(&sd_bytes[off..off + owner_len])?;
        if consumed != owner_len {
            return None;
        }
        Some(sid)
    } else {
        None
    };
    off += owner_len;

    if group_len > MAX_SID_LEN || off.checked_add(group_len)? > sd_bytes.len() {
        return None;
    }
    off += group_len;

    if sacl_len > MAX_ACL_LEN || off.checked_add(sacl_len)? > sd_bytes.len() {
        return None;
    }
    off += sacl_len;

    if dacl_len > MAX_ACL_LEN || off.checked_add(dacl_len)? > sd_bytes.len() {
        return None;
    }
    let dacl_present = (control & SE_DACL_PRESENT) != 0;
    if !dacl_present || dacl_len == 0 {
        return Some((owner, false, Vec::new()));
    }
    let dacl = &sd_bytes[off..off + dacl_len];
    if !acl_is_valid(dacl) {
        return None;
    }
    let acl_size = u16::from_ne_bytes([dacl[2], dacl[3]]) as usize;
    let count = u16::from_ne_bytes([dacl[4], dacl[5]]) as usize;
    let mut aoff = ACL_HEADER_SIZE;
    let mut aces = Vec::with_capacity(count.min(32));
    for _ in 0..count {
        if aoff + ACE_HEADER_SIZE > acl_size {
            break;
        }
        let ace_type = dacl[aoff];
        let flags = dacl[aoff + 1];
        let ace_size = u16::from_ne_bytes([dacl[aoff + 2], dacl[aoff + 3]]) as usize;
        let mask = u32::from_ne_bytes([
            dacl[aoff + 4],
            dacl[aoff + 5],
            dacl[aoff + 6],
            dacl[aoff + 7],
        ]);
        if ace_size < ACE_HEADER_SIZE || aoff + ace_size > acl_size {
            break;
        }
        if let Some((sid, _)) = Sid::parse(&dacl[aoff + ACE_HEADER_SIZE..aoff + ace_size]) {
            aces.push(Ace {
                ace_type,
                flags,
                mask,
                sid,
            });
        }
        aoff += ace_size;
    }
    Some((owner, true, aces))
}

/// Converts a Wine internal security descriptor into a POSIX `rwxrwxrwx` mode,
/// matching `server/file.c:sd_to_mode`.
pub fn sd_to_mode(sd_bytes: &[u8], owner_fallback: Option<&Sid>, token: Option<&Token>) -> u32 {
    let Some((sd_owner, has_dacl, aces)) = parse_sd_owner_and_dacl(sd_bytes) else {
        return 0o777;
    };
    if !has_dacl {
        return 0o777;
    }
    let owner = sd_owner.as_ref().or(owner_fallback);
    let world = Sid::world();
    let owner_rights = owner_rights_sid();

    let mut new_mode = 0u32;
    let mut bits_to_set = !0u32;

    for ace in aces {
        if (ace.flags & INHERIT_ONLY_ACE) != 0 {
            continue;
        }
        let mode = file_access_to_mode(ace.mask);
        match ace.ace_type {
            ACCESS_DENIED_ACE_TYPE => {
                if ace.sid == world {
                    bits_to_set &= !((mode << 6) | (mode << 3) | mode);
                } else if let (Some(tok), Some(own)) = (token, owner)
                    && tok.sid_present(own, true)
                    && tok.sid_present(&ace.sid, true)
                {
                    bits_to_set &= !((mode << 6) | (mode << 3));
                } else if owner.is_some_and(|own| ace.sid == *own) || ace.sid == owner_rights {
                    bits_to_set &= !(mode << 6);
                }
            }
            ACCESS_ALLOWED_ACE_TYPE => {
                if ace.sid == world {
                    let m = (mode << 6) | (mode << 3) | mode;
                    new_mode |= m & bits_to_set;
                    bits_to_set &= !m;
                } else if let (Some(tok), Some(own)) = (token, owner)
                    && tok.sid_present(own, false)
                    && tok.sid_present(&ace.sid, false)
                {
                    let m = (mode << 6) | (mode << 3);
                    new_mode |= m & bits_to_set;
                    bits_to_set &= !m;
                } else if owner.is_some_and(|own| ace.sid == *own) || ace.sid == owner_rights {
                    let m = mode << 6;
                    new_mode |= m & bits_to_set;
                    bits_to_set &= !m;
                }
            }
            _ => {}
        }
    }

    new_mode & 0o777
}

/// Converts a POSIX mode to a Wine internal security descriptor,
/// matching `server/file.c:mode_to_sd`.
pub fn mode_to_sd(mode: u32, user: &Sid, group: &Sid) -> Vec<u8> {
    let flags = if (mode & libc::S_IFMT) == libc::S_IFDIR {
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
    } else {
        0
    };

    let mut aces = Vec::with_capacity(4);
    aces.push(Ace {
        ace_type: ACCESS_ALLOWED_ACE_TYPE,
        flags,
        mask: FILE_ALL_ACCESS,
        sid: Sid::local_system(),
    });

    if (mode & 0o700) != 0 {
        let mut mask = WRITE_DAC | WRITE_OWNER;
        if (mode & 0o400) != 0 {
            mask |= FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        }
        if (mode & 0o200) != 0 {
            mask |= FILE_GENERIC_WRITE | DELETE | FILE_DELETE_CHILD;
        }
        aces.push(Ace {
            ace_type: ACCESS_ALLOWED_ACE_TYPE,
            flags,
            mask,
            sid: user.clone(),
        });
    }

    let deny_read = (mode & 0o400) == 0 && (mode & 0o044) != 0;
    let deny_write = (mode & 0o200) == 0 && (mode & 0o022) != 0;
    let deny_exec = (mode & 0o100) == 0 && (mode & 0o011) != 0;
    if deny_read || deny_write || deny_exec {
        let mut mask = 0u32;
        if deny_read {
            mask |= FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        }
        if deny_write {
            mask |= FILE_GENERIC_WRITE | DELETE | FILE_DELETE_CHILD;
        }
        mask &= !STANDARD_RIGHTS_ALL;
        aces.push(Ace {
            ace_type: ACCESS_DENIED_ACE_TYPE,
            flags,
            mask,
            sid: user.clone(),
        });
    }

    if (mode & 0o007) != 0 {
        let mut mask = 0u32;
        if (mode & 0o004) != 0 {
            mask |= FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        }
        if (mode & 0o002) != 0 {
            mask |= FILE_GENERIC_WRITE | DELETE | FILE_DELETE_CHILD;
        }
        aces.push(Ace {
            ace_type: ACCESS_ALLOWED_ACE_TYPE,
            flags,
            mask,
            sid: Sid::world(),
        });
    }

    let dacl = encode_acl(&aces);
    encode_sd(SE_DACL_PRESENT, Some(user), Some(group), None, Some(&dacl))
}

fn alloc_file_obj_handle(
    procs: &mut ProcessTable,
    store: &mut ObjectStore,
    pid: u32,
    obj: ObjectId,
    access: u32,
    attributes: u32,
) -> Result<u32, u32> {
    let mapped = ObjectTypeId::File.map_access(access);
    let flags = if (attributes & OBJ_INHERIT) != 0 {
        HANDLE_FLAG_INHERIT
    } else {
        0
    };
    let handle = procs
        .get_mut(pid)
        .ok_or(STATUS_INVALID_HANDLE)?
        .handles
        .alloc(obj, mapped, flags)?;
    store.grab_for_handle(obj);
    Ok(handle)
}

fn process_owner_sid(procs: &ProcessTable, store: &ObjectStore, tokens: &TokenStore, pid: u32) -> Option<Sid> {
    let tok_obj = procs.get(pid)?.token?;
    let hdr = store.get(tok_obj)?;
    let ObjectKind::Token(tok_id) = hdr.kind else {
        return None;
    };
    let tok = tokens.get(tok_id)?;
    tok.groups.get(tok.owner_idx).map(|g| g.sid.clone())
}

fn process_token<'a>(
    procs: &ProcessTable,
    store: &ObjectStore,
    tokens: &'a TokenStore,
    pid: u32,
) -> Option<&'a Token> {
    let tok_obj = procs.get(pid)?.token?;
    let hdr = store.get(tok_obj)?;
    let ObjectKind::Token(tok_id) = hdr.kind else {
        return None;
    };
    tokens.get(tok_id)
}

#[allow(clippy::too_many_arguments)]
fn create_file_inner(
    cur_pid: u32,
    root_fd: Option<FdId>,
    name: &[u8],
    nt_name: Vec<u16>,
    mut access: u32,
    sharing: u32,
    create: i32,
    options: u32,
    attrs: u32,
    sd: &[u8],
    fds: &mut FdCore,
    store: &mut ObjectStore,
    sync: &mut SyncEngine,
    procs: &ProcessTable,
    tokens: &TokenStore,
) -> Result<(ObjectId, FdId), u32> {
    if name.is_empty()
        || ((name[0] == b'/') != root_fd.is_none())
        || (!nt_name.is_empty() && ((nt_name[0] == b'\\' as u16) != root_fd.is_none()))
    {
        return Err(STATUS_OBJECT_PATH_SYNTAX_BAD);
    }

    let flags = match create {
        FILE_CREATE => libc::O_CREAT | libc::O_EXCL,
        FILE_OVERWRITE_IF => {
            access |= FILE_WRITE_ATTRIBUTES;
            libc::O_CREAT | libc::O_TRUNC
        }
        FILE_SUPERSEDE => libc::O_CREAT | libc::O_TRUNC,
        FILE_OPEN => 0,
        FILE_OPEN_IF => libc::O_CREAT,
        FILE_OVERWRITE => {
            access |= FILE_WRITE_ATTRIBUTES;
            libc::O_TRUNC
        }
        _ => return Err(STATUS_INVALID_PARAMETER),
    };

    let mut mode = if !sd.is_empty() {
        let owner_fallback = process_owner_sid(procs, store, tokens, cur_pid);
        let tok = process_token(procs, store, tokens, cur_pid);
        sd_to_mode(sd, owner_fallback.as_ref(), tok)
    } else if (options & FILE_DIRECTORY_FILE) != 0 {
        if (attrs & FILE_ATTRIBUTE_READONLY) != 0 {
            0o555
        } else {
            0o777
        }
    } else if (attrs & FILE_ATTRIBUTE_READONLY) != 0 {
        0o444
    } else {
        0o666
    };

    if is_file_executable(name) {
        if (mode & 0o400) != 0 {
            mode |= 0o100;
        }
        if (mode & 0o040) != 0 {
            mode |= 0o010;
        }
        if (mode & 0o004) != 0 {
            mode |= 0o001;
        }
    }

    let mapped_access = ObjectTypeId::File.map_access(access);
    let unix_path = Path::new(OsStr::from_bytes(name));
    let fd_id = fds.open_unix_fd(
        root_fd,
        unix_path,
        nt_name,
        flags | libc::O_NONBLOCK,
        mode,
        mapped_access,
        sharing,
        options,
        FdOwner::RegularFile,
        sync,
    )?;

    let st_mode = fds.stat_mode(fd_id).unwrap_or(0);
    let is_dir = (st_mode & libc::S_IFMT) == libc::S_IFDIR;
    let kind = if is_dir {
        fds.set_owner(fd_id, FdOwner::Directory(fd_id));
        ObjectKind::Dir(fd_id)
    } else {
        ObjectKind::File(fd_id)
    };
    let obj = store.insert(kind, ObjectTypeId::File, false, sd.to_vec());
    Ok((obj, fd_id))
}

/// Handles `create_file` for regular files and directories (`server/file.c:DECL_HANDLER(create_file)`).
#[allow(clippy::too_many_arguments)]
pub fn handle_create_file(
    cur_tid: u32,
    req: &CreateFileRequest,
    obj_attr_data: &[u8],
    fds: &mut FdCore,
    store: &mut ObjectStore,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    completions: &mut CompletionEngine,
    procs: &mut ProcessTable,
    threads: &ThreadTable,
    tokens: &TokenStore,
) -> Result<u32, u32> {
    let cur_pid = threads
        .get(cur_tid)
        .map(|t| t.pid)
        .ok_or(STATUS_INVALID_HANDLE)?;
    let (attr, sd, nt_name_bytes, name_bytes) =
        parse_object_attributes(obj_attr_data).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let nt_name = decode_utf16_bytes(nt_name_bytes);

    let root_fd = if attr.rootdir != 0 {
        let (root_obj, _) = resolve_handle(procs, threads, cur_tid, attr.rootdir)?;
        let hdr = store.get(root_obj).ok_or(STATUS_INVALID_HANDLE)?;
        let ObjectKind::Dir(rid) = hdr.kind else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        Some(rid)
    } else {
        None
    };

    let (file_obj, fd_id) = create_file_inner(
        cur_pid,
        root_fd,
        name_bytes,
        nt_name,
        req.access,
        req.sharing,
        req.create,
        req.options,
        req.attrs,
        sd,
        fds,
        store,
        sync,
        procs,
        tokens,
    )?;

    let res = alloc_file_obj_handle(procs, store, cur_pid, file_obj, req.access, attr.attributes);
    if store.release(file_obj).is_some() {
        let _ = fds.close_fd(fd_id, Some(cur_pid), store, sync, select, completions);
    }
    res
}

/// Handles `alloc_file_handle` (`server/file.c:DECL_HANDLER(alloc_file_handle)`),
/// consuming the inflight `OwnedFd` from `process.take_pending_fd(req.fd)`.
#[allow(clippy::too_many_arguments)]
pub fn handle_alloc_file_handle(
    cur_tid: u32,
    req: &AllocFileHandleRequest,
    fds: &mut FdCore,
    store: &mut ObjectStore,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    completions: &mut CompletionEngine,
    procs: &mut ProcessTable,
    threads: &ThreadTable,
) -> Result<u32, u32> {
    let cur_pid = threads
        .get(cur_tid)
        .map(|t| t.pid)
        .ok_or(STATUS_INVALID_HANDLE)?;
    let unix_fd = procs
        .get_mut(cur_pid)
        .ok_or(STATUS_INVALID_HANDLE)?
        .take_pending_fd(req.fd)
        .ok_or(STATUS_INVALID_HANDLE)?;

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(unix_fd.as_raw_fd(), &mut st) } == -1 {
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        return Err(errno_to_ntstatus(err));
    }

    let fd_id = fds.create_anonymous_fd(
        unix_fd,
        FdOwner::RegularFile,
        FILE_SYNCHRONOUS_IO_NONALERT,
        true,
        sync,
    );
    let obj = store.insert(
        ObjectKind::File(fd_id),
        ObjectTypeId::File,
        false,
        Vec::new(),
    );
    let res = alloc_file_obj_handle(procs, store, cur_pid, obj, req.access, req.attributes);
    if store.release(obj).is_some() {
        let _ = fds.close_fd(fd_id, Some(cur_pid), store, sync, select, completions);
    }
    res
}

/// Opens a Unix device file (such as `\Device\Null` -> `/dev/null`) as a `File` object
/// (`ref_count == 1`).
#[allow(clippy::too_many_arguments)]
pub fn open_unix_device_file(
    unix_path: &Path,
    nt_name: Vec<u16>,
    access: u32,
    sharing: u32,
    options: u32,
    fds: &mut FdCore,
    store: &mut ObjectStore,
    sync: &mut SyncEngine,
) -> Result<ObjectId, u32> {
    let mapped = ObjectTypeId::File.map_access(access);
    let fd_id = fds.open_unix_fd(
        None,
        unix_path,
        nt_name,
        libc::O_NONBLOCK,
        0o666,
        mapped,
        sharing,
        options,
        FdOwner::RegularFile,
        sync,
    )?;
    if (fds.stat_mode(fd_id).unwrap_or(0) & libc::S_IFMT) == libc::S_IFCHR {
        fds.set_fd_type(fd_id, FD_TYPE_CHAR);
    }
    Ok(store.insert(
        ObjectKind::File(fd_id),
        ObjectTypeId::File,
        false,
        Vec::new(),
    ))
}

/// Handles `open_file_object` for regular `File`/`Dir` objects in the NT namespace.
#[allow(clippy::too_many_arguments)]
pub fn handle_open_file_object(
    cur_tid: u32,
    req: &OpenFileObjectRequest,
    name_bytes: &[u8],
    fds: &mut FdCore,
    store: &mut ObjectStore,
    ns: &Namespace,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    completions: &mut CompletionEngine,
    procs: &mut ProcessTable,
    threads: &ThreadTable,
    tokens: &TokenStore,
) -> Result<u32, u32> {
    let cur_pid = threads
        .get(cur_tid)
        .map(|t| t.pid)
        .ok_or(STATUS_INVALID_HANDLE)?;
    let name = decode_utf16_bytes(name_bytes);
    let case_insensitive = (req.attributes & OBJ_CASE_INSENSITIVE) != 0;

    let (target_fd_id, unix_name, nt_name) = {
        let cur_proc = procs.get(cur_pid).ok_or(STATUS_INVALID_HANDLE)?;
        let root_obj = resolve_root_dir(&cur_proc.handles, req.rootdir)?;
        let resolved = ns.resolve_path(store, root_obj, &name, case_insensitive, false)?;
        if !resolved.remaining.is_empty() {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        }
        let target_fd = fd_id_from_obj(store, resolved.object)?;
        let uname = fds
            .get_unix_name(target_fd)
            .ok_or(STATUS_OBJECT_TYPE_MISMATCH)?
            .to_vec();
        let nname = fds.get_nt_name(target_fd).to_vec();
        (target_fd, uname, nname)
    };
    let _ = target_fd_id;

    let (obj, new_fd_id) = create_file_inner(
        cur_pid,
        None,
        &unix_name,
        nt_name,
        req.access,
        req.sharing,
        FILE_OPEN,
        req.options,
        0,
        &[],
        fds,
        store,
        sync,
        procs,
        tokens,
    )
    .map_err(|e| {
        if e == 0 {
            STATUS_OBJECT_NAME_NOT_FOUND
        } else {
            e
        }
    })?;

    let res = alloc_file_obj_handle(procs, store, cur_pid, obj, req.access, req.attributes);
    if store.release(obj).is_some() {
        let _ = fds.close_fd(new_fd_id, Some(cur_pid), store, sync, select, completions);
    }
    res
}

/// Handles `lock_file`. Returns `(wait_handle, overlapped, status)` where `status` is
/// `STATUS_SUCCESS` or `STATUS_PENDING` (when `wait_handle != 0`).
#[allow(clippy::too_many_arguments)]
pub fn handle_lock_file(
    cur_tid: u32,
    req: &LockFileRequest,
    fds: &mut FdCore,
    store: &mut ObjectStore,
    sync: &mut SyncEngine,
    procs: &mut ProcessTable,
    threads: &ThreadTable,
) -> Result<(u32, i32, u32), u32> {
    let cur_pid = threads
        .get(cur_tid)
        .map(|t| t.pid)
        .ok_or(STATUS_INVALID_HANDLE)?;
    let (obj, _) = resolve_handle(procs, threads, cur_tid, req.handle)?;
    let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
    let ObjectKind::File(fd_id) = hdr.kind else {
        return Err(STATUS_OBJECT_TYPE_MISMATCH);
    };
    let overlapped = i32::from(fds.is_overlapped(fd_id));
    match fds.lock_fd(
        cur_pid,
        fd_id,
        req.offset,
        req.count,
        req.shared != 0,
        req.wait != 0,
        store,
        sync,
    ) {
        Ok(None) => Ok((0, overlapped, STATUS_SUCCESS)),
        Ok(Some(ev_obj)) => {
            let wait_handle = procs
                .get_mut(cur_pid)
                .ok_or(STATUS_INVALID_HANDLE)?
                .handles
                .alloc(ev_obj, SYNCHRONIZE, 0)?;
            store.grab_for_handle(ev_obj);
            Ok((wait_handle, overlapped, STATUS_PENDING))
        }
        Err(STATUS_PENDING) => Ok((0, overlapped, STATUS_PENDING)),
        Err(err) => Err(err),
    }
}

/// Handles `unlock_file`.
#[allow(clippy::too_many_arguments)]
pub fn handle_unlock_file(
    cur_tid: u32,
    req: &UnlockFileRequest,
    fds: &mut FdCore,
    store: &mut ObjectStore,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    procs: &ProcessTable,
    threads: &ThreadTable,
) -> Result<Vec<WaitWakeup>, u32> {
    let cur_pid = threads
        .get(cur_tid)
        .map(|t| t.pid)
        .ok_or(STATUS_INVALID_HANDLE)?;
    let (obj, _) = resolve_handle(procs, threads, cur_tid, req.handle)?;
    let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
    let ObjectKind::File(fd_id) = hdr.kind else {
        return Err(STATUS_OBJECT_TYPE_MISMATCH);
    };
    fds.unlock_fd(cur_pid, fd_id, req.offset, req.count, store, sync, select)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use crate::protocol::{
        FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_DATA,
        GENERIC_ALL, IMAGE_FILE_MACHINE_AMD64, STATUS_FILE_IS_A_DIRECTORY,
        STATUS_FILE_LOCK_CONFLICT, STATUS_NOT_A_DIRECTORY, STATUS_NO_SUCH_FILE,
        STATUS_OBJECT_NAME_COLLISION, STATUS_WAIT_0, SelectOp, SelectOpWait, SelectOpcode,
        TIMEOUT_INFINITE,
    };
    use crate::registry::{Registry, ascii_to_utf16, utf16_to_bytes};
    use crate::standalone::sync::SyncTier;
    use crate::wire::create_pipe_cloexec;

    struct Harness {
        store: ObjectStore,
        _ns: Namespace,
        sync: SyncEngine,
        select: SelectEngine,
        completions: CompletionEngine,
        procs: ProcessTable,
        threads: ThreadTable,
        tokens: TokenStore,
        fds: FdCore,
        pid: u32,
        tid: u32,
    }

    impl Harness {
        fn new() -> Self {
            let reg = Registry::new_empty();
            let mut store = ObjectStore::new();
            let ns = Namespace::init(&mut store, &reg);
            let mut sync = SyncEngine::detect(0, true, true);
            assert_eq!(sync.tier(), SyncTier::ServerOnly);
            let mut tokens = TokenStore::new();
            let mut procs = ProcessTable::new(IMAGE_FILE_MACHINE_AMD64);
            let mut threads = ThreadTable::new();
            let (pid, _) = procs.create_bootstrap_process(
                &mut store,
                &mut sync,
                &mut tokens,
                None,
                IMAGE_FILE_MACHINE_AMD64,
            );
            let (tid, _) = threads
                .create_bootstrap_thread(
                    &mut procs,
                    &mut store,
                    &mut sync,
                    pid,
                    None,
                    false,
                    false,
                    false,
                )
                .unwrap();
            Self {
                store,
                _ns: ns,
                sync,
                select: SelectEngine::new(),
                completions: CompletionEngine::new(),
                procs,
                threads,
                tokens,
                fds: FdCore::new(),
                pid,
                tid,
            }
        }

        fn build_objattr(&self, rootdir: u32, attrs: u32, sd: &[u8], nt_name: &str, unix_name: &str) -> Vec<u8> {
            let nt_bytes = utf16_to_bytes(&ascii_to_utf16(nt_name));
            let mut out = Vec::new();
            out.extend_from_slice(&rootdir.to_ne_bytes());
            out.extend_from_slice(&attrs.to_ne_bytes());
            out.extend_from_slice(&(sd.len() as u32).to_ne_bytes());
            out.extend_from_slice(&(nt_bytes.len() as u32).to_ne_bytes());
            out.extend_from_slice(sd);
            out.extend_from_slice(&nt_bytes);
            while !out.len().is_multiple_of(4) {
                out.push(0);
            }
            out.extend_from_slice(unix_name.as_bytes());
            out
        }

        fn close_handle(&mut self, handle: u32) {
            let obj = self
                .procs
                .get_mut(self.pid)
                .unwrap()
                .handles
                .close(handle)
                .unwrap();
            if let Some(removed) = self.store.release_from_handle(obj) {
                match removed.kind {
                    ObjectKind::File(id) | ObjectKind::Dir(id) => {
                        let _ = self.fds.close_fd(
                            id,
                            Some(self.pid),
                            &mut self.store,
                            &mut self.sync,
                            &mut self.select,
                            &mut self.completions,
                        );
                    }
                    other => self.sync.destroy_object(&other),
                }
            }
        }
    }

    #[test]
    fn create_file_dispositions_and_directory() {
        let mut h = Harness::new();
        let tmp = tempfile::tempdir().unwrap();
        let fpath = tmp.path().join("alpha.txt");
        let fstr = fpath.to_str().unwrap();

        let mk_req = |create: i32, options: u32| CreateFileRequest {
            __header: Default::default(),
            access: FILE_READ_DATA | FILE_WRITE_DATA,
            sharing: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            create,
            options,
            attrs: 0,
        };

        // FILE_OPEN on missing file fails.
        let oa = h.build_objattr(0, 0, &[], "\\??\\C:\\alpha.txt", fstr);
        assert_eq!(
            handle_create_file(
                h.tid,
                &mk_req(FILE_OPEN, 0),
                &oa,
                &mut h.fds,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &h.threads,
                &h.tokens,
            )
            .unwrap_err(),
            STATUS_NO_SUCH_FILE
        );

        // FILE_CREATE creates, second FILE_CREATE collides.
        let h1 = handle_create_file(
            h.tid,
            &mk_req(FILE_CREATE, 0),
            &oa,
            &mut h.fds,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &h.threads,
            &h.tokens,
        )
        .unwrap();
        assert!(fpath.exists());
        assert_eq!(
            handle_create_file(
                h.tid,
                &mk_req(FILE_CREATE, 0),
                &oa,
                &mut h.fds,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &h.threads,
                &h.tokens,
            )
            .unwrap_err(),
            STATUS_OBJECT_NAME_COLLISION
        );
        h.close_handle(h1);

        // Write bytes, then FILE_OVERWRITE truncates.
        fs::write(&fpath, b"hello world").unwrap();
        let h2 = handle_create_file(
            h.tid,
            &mk_req(FILE_OVERWRITE, 0),
            &oa,
            &mut h.fds,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &h.threads,
            &h.tokens,
        )
        .unwrap();
        assert_eq!(fs::metadata(&fpath).unwrap().len(), 0);
        h.close_handle(h2);

        // Opening regular file with FILE_DIRECTORY_FILE fails.
        assert_eq!(
            handle_create_file(
                h.tid,
                &mk_req(FILE_OPEN, FILE_DIRECTORY_FILE),
                &oa,
                &mut h.fds,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &h.threads,
                &h.tokens,
            )
            .unwrap_err(),
            STATUS_NOT_A_DIRECTORY
        );

        // Create and open directory.
        let dpath = tmp.path().join("subdir");
        let doa = h.build_objattr(0, 0, &[], "\\??\\C:\\subdir", dpath.to_str().unwrap());
        let hd = handle_create_file(
            h.tid,
            &mk_req(FILE_OPEN_IF, FILE_DIRECTORY_FILE),
            &doa,
            &mut h.fds,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &h.threads,
            &h.tokens,
        )
        .unwrap();
        assert!(dpath.is_dir());

        // Opening dir with FILE_NON_DIRECTORY_FILE fails.
        assert_eq!(
            handle_create_file(
                h.tid,
                &mk_req(FILE_OPEN, crate::protocol::FILE_NON_DIRECTORY_FILE),
                &doa,
                &mut h.fds,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &h.threads,
                &h.tokens,
            )
            .unwrap_err(),
            STATUS_FILE_IS_A_DIRECTORY
        );
        h.close_handle(hd);

        // FILE_SUPERSEDE creates/truncates.
        fs::write(&fpath, b"12345").unwrap();
        let h3 = handle_create_file(
            h.tid,
            &mk_req(FILE_SUPERSEDE, 0),
            &oa,
            &mut h.fds,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &h.threads,
            &h.tokens,
        )
        .unwrap();
        assert_eq!(fs::metadata(&fpath).unwrap().len(), 0);
        h.close_handle(h3);
    }

    #[test]
    fn create_file_sd_to_mode_and_mode_to_sd() {
        let user = Sid::local_user();
        let group = Sid::builtin_users();
        let sd = mode_to_sd(0o644, &user, &group);
        let mode = sd_to_mode(&sd, Some(&user), None);
        assert_eq!(mode & 0o444, 0o444);
        assert_eq!(mode & 0o200, 0o200);
        assert_eq!(mode & 0o002, 0);

        let ro_sd = mode_to_sd(0o444, &user, &group);
        let ro_mode = sd_to_mode(&ro_sd, Some(&user), None);
        assert_eq!(ro_mode & 0o222, 0);
    }

    #[test]
    fn alloc_file_handle_consumes_pending_fd() {
        let mut h = Harness::new();
        let (r, _w) = create_pipe_cloexec().unwrap();
        h.procs.get_mut(h.pid).unwrap().push_pending_fd(77, r);

        let req = AllocFileHandleRequest {
            __header: Default::default(),
            access: FILE_READ_DATA,
            attributes: 0,
            fd: 77,
        };
        let handle = handle_alloc_file_handle(
            h.tid,
            &req,
            &mut h.fds,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &h.threads,
        )
        .unwrap();
        assert!(handle != 0);

        // Second call fails because pending FD was consumed.
        assert_eq!(
            handle_alloc_file_handle(
                h.tid,
                &req,
                &mut h.fds,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &h.threads,
            )
            .unwrap_err(),
            STATUS_INVALID_HANDLE
        );
        h.close_handle(handle);
    }

    #[test]
    fn open_unix_device_file_dev_null() {
        let mut h = Harness::new();
        let obj = open_unix_device_file(
            Path::new("/dev/null"),
            ascii_to_utf16("\\Device\\Null"),
            FILE_READ_DATA | FILE_WRITE_DATA,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            0,
            &mut h.fds,
            &mut h.store,
            &mut h.sync,
        )
        .unwrap();
        let hdr = h.store.get(obj).unwrap();
        let ObjectKind::File(fd_id) = hdr.kind else {
            panic!("expected ObjectKind::File");
        };
        assert_eq!(h.fds.fd_type(fd_id), FD_TYPE_CHAR);
        assert!(!h.fds.has_inode(fd_id));
        if let Some(removed) = h.store.release(obj)
            && let ObjectKind::File(id) = removed.kind
        {
            let _ = h.fds.close_fd(
                id,
                Some(h.pid),
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
            );
        }
    }

    #[test]
    fn lock_and_unlock_file_handlers() {
        let mut h = Harness::new();
        let tmp = tempfile::tempdir().unwrap();
        let fpath = tmp.path().join("hl.bin");
        fs::write(&fpath, [0u8; 64]).unwrap();
        let oa = h.build_objattr(0, 0, &[], "\\??\\C:\\hl.bin", fpath.to_str().unwrap());
        let mk_req = CreateFileRequest {
            __header: Default::default(),
            access: GENERIC_ALL,
            sharing: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            create: FILE_OPEN,
            options: 0,
            attrs: 0,
        };
        let fh1 = handle_create_file(
            h.tid, &mk_req, &oa, &mut h.fds, &mut h.store, &mut h.sync, &mut h.select,
            &mut h.completions, &mut h.procs, &h.threads, &h.tokens,
        ).unwrap();
        let fh2 = handle_create_file(
            h.tid, &mk_req, &oa, &mut h.fds, &mut h.store, &mut h.sync, &mut h.select,
            &mut h.completions, &mut h.procs, &h.threads, &h.tokens,
        ).unwrap();

        let (wh, overlapped, st) = handle_lock_file(
            h.tid,
            &LockFileRequest {
                __header: Default::default(),
                handle: fh1,
                offset: 0,
                count: 32,
                shared: 0,
                wait: 0,
            },
            &mut h.fds,
            &mut h.store,
            &mut h.sync,
            &mut h.procs,
            &h.threads,
        )
        .unwrap();
        assert_eq!((wh, overlapped, st), (0, 1, STATUS_SUCCESS));

        assert_eq!(
            handle_lock_file(
                h.tid,
                &LockFileRequest {
                    __header: Default::default(),
                    handle: fh2,
                    offset: 16,
                    count: 16,
                    shared: 0,
                    wait: 0,
                },
                &mut h.fds,
                &mut h.store,
                &mut h.sync,
                &mut h.procs,
                &h.threads,
            )
            .unwrap_err(),
            STATUS_FILE_LOCK_CONFLICT
        );

        let (wh_wait, _, st_wait) = handle_lock_file(
            h.tid,
            &LockFileRequest {
                __header: Default::default(),
                handle: fh2,
                offset: 16,
                count: 16,
                shared: 0,
                wait: 1,
            },
            &mut h.fds,
            &mut h.store,
            &mut h.sync,
            &mut h.procs,
            &h.threads,
        )
        .unwrap();
        assert_eq!(st_wait, STATUS_PENDING);
        assert_ne!(wh_wait, 0);

        let (tid2, _) = h
            .threads
            .create_bootstrap_thread(
                &mut h.procs,
                &mut h.store,
                &mut h.sync,
                h.pid,
                None,
                false,
                false,
                false,
            )
            .unwrap();
        let mut handles = [0u32; 64];
        handles[0] = wh_wait;
        let sel_op = SelectOp {
            wait: SelectOpWait {
                op: SelectOpcode::Wait as i32,
                __pad: 0,
                handles,
            },
        };
        let sres = h.select.select_op(
            h.pid,
            tid2,
            123,
            0,
            TIMEOUT_INFINITE,
            &sel_op,
            8,
            0,
            crate::protocol::ApcResult::default(),
            &mut h.store,
            &mut h.procs.get_mut(h.pid).unwrap().handles,
            &mut h.sync,
            0,
            0,
        );
        assert_eq!(sres.status, STATUS_PENDING);

        let wakeups = handle_unlock_file(
            h.tid,
            &UnlockFileRequest {
                __header: Default::default(),
                handle: fh1,
                offset: 0,
                count: 32,
            },
            &mut h.fds,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &h.procs,
            &h.threads,
        )
        .unwrap();
        assert_eq!(wakeups.len(), 1);
        assert_eq!(wakeups[0].tid, tid2);
        assert_eq!(wakeups[0].reply.signaled, STATUS_WAIT_0 as i32);

        h.close_handle(wh_wait);
        h.close_handle(fh2);
        h.close_handle(fh1);
    }
}
