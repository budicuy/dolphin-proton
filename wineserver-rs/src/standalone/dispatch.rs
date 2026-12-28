use std::os::fd::AsRawFd;

use crate::protocol::{
    ApcCall, ApcResult, ApcType, CancelTimerReply, CancelTimerRequest, CloseHandleRequest,
    CompareObjectsRequest, CreateDirectoryReply, CreateDirectoryRequest, CreateEventReply,
    CreateEventRequest, CreateKeyReply, CreateKeyRequest, CreateKeyedEventReply,
    CreateKeyedEventRequest, CreateMutexReply, CreateMutexRequest, CreateSemaphoreReply,
    CreateSemaphoreRequest, CreateSymlinkReply, CreateSymlinkRequest, CreateTimerReply,
    CreateTimerRequest, DELETE, DELETE_KEY_REQ_HKEY_OFF, DELETE_KEY_VALUE_REQ_HKEY_OFF,
    DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, DUPLICATE_SAME_ATTRIBUTES, DeleteKeyRequest,
    DeleteKeyValueRequest, DupHandleReply, DupHandleRequest, ENUM_KEY_REQ_HKEY_OFF,
    ENUM_KEY_VALUE_REQ_HKEY_OFF, EVENT_OP_PULSE, EVENT_OP_RESET, EVENT_OP_SET, EnumKeyRequest,
    EnumKeyValueRequest, EventOpReply, EventOpRequest, FLUSH_KEY_REPLY_BRANCH_COUNT_OFF,
    FLUSH_KEY_REPLY_TOTAL_OFF, FLUSH_KEY_REPLY_TS_OFF, FlushKeyDoneRequest, FlushKeyRequest,
    FsyncFreeShmIdxRequest, GetApcResultReply, GetApcResultRequest, GetDirectoryEntriesReply,
    GetDirectoryEntriesRequest, GetInprocSyncFdReply, GetInprocSyncFdRequest, GetKeyValueRequest,
    GetObjectInfoReply, GetObjectInfoRequest, GetObjectNameReply, GetObjectNameRequest,
    GetObjectTypeRequest, GetObjectTypesReply, GetSecurityObjectReply, GetSecurityObjectRequest,
    GetSystemHandlesReply, GetTimerInfoReply, GetTimerInfoRequest, HANDLE_FLAG_INHERIT,
    IMAGE_FILE_MACHINE_I386, KEY_ENUMERATE_SUB_KEYS, KEY_NOTIFY, KEY_QUERY_VALUE, KEY_SET_VALUE,
    KEY_WRITE, OBJ_CASE_INSENSITIVE, OBJ_INHERIT, OBJ_OPENIF, OBJ_OPENLINK, OBJ_PERMANENT,
    OPEN_TOKEN_THREAD, OpenDirectoryReply, OpenDirectoryRequest, OpenEventReply, OpenEventRequest,
    OpenKeyReply, OpenKeyRequest, OpenKeyedEventReply, OpenKeyedEventRequest, OpenMutexReply,
    OpenMutexRequest, OpenSemaphoreReply, OpenSemaphoreRequest, OpenSymlinkReply,
    OpenSymlinkRequest, OpenTimerReply, OpenTimerRequest, OpenTokenRequest,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryEventReply, QueryEventRequest, QueryMutexReply,
    QueryMutexRequest, QuerySemaphoreReply, QuerySemaphoreRequest, QuerySymlinkReply,
    QuerySymlinkRequest, QueueApcReply, QueueApcRequest, READ_CONTROL, RawReply, RawRequest,
    ReleaseMutexReply, ReleaseMutexRequest, ReleaseSemaphoreReply, ReleaseSemaphoreRequest,
    RenameKeyRequest, RequestCode, STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW,
    STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_MORE_ENTRIES,
    STATUS_NOT_IMPLEMENTED, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_EXISTS,
    STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_OBJECT_TYPE_MISMATCH, STATUS_PENDING, STATUS_PREDEFINED_HANDLE,
    STATUS_PROCESS_IS_TERMINATING, STATUS_SUCCESS, SYNCHRONIZE, SaveRegistryRequest, SelectOp,
    SelectReply, SelectRequest, SetHandleInfoReply, SetHandleInfoRequest, SetKeyValueRequest,
    SetObjectPermanenceRequest, SetRegistryNotificationRequest, SetSecurityObjectRequest,
    SetTimerReply, SetTimerRequest, UnloadRegistryRequest, decode_req, encode_reply_into,
    parse_object_attributes,
};
use crate::registry::{KEY_PREDEF, KeyId, bytes_to_utf16, utf16_to_bytes};
use crate::standalone::StandaloneServer;
use crate::standalone::encode_obj_token;
use crate::standalone::handle::{
    PseudoHandleContext, is_pseudo_handle, resolve_pseudo_handle,
};
use crate::standalone::object::{DirectoryData, ObjectId, ObjectKind, ObjectTypeId, SymlinkData};
use crate::standalone::process::{
    self, PROCESS_CREATE_THREAD, PROCESS_VM_OPERATION, current_nt_time, get_process_from_handle,
    pseudo_ctx, resolve_handle,
};
use crate::standalone::select::clock_monotonic_ns;
use crate::standalone::sync::InprocSyncTarget;
use crate::standalone::thread::{
    self, THREAD_SET_CONTEXT, release_object_from_handle, release_object_ref,
};
use crate::wire::send_server_fd_to_client;

const PROCESS_DUP_HANDLE: u32 = 0x0040;
const STATUS_NOT_SAME_OBJECT: u32 = 0xC000_01AC;
const DIRECTORY_QUERY: u32 = 0x0001;
const SYMBOLIC_LINK_QUERY: u32 = 0x0001;
const SACL_SECURITY_INFORMATION: u32 = 0x0000_0008;
const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
const BACKSLASH: u16 = b'\\' as u16;
const HANDLE_INFO_WIRE_SIZE: usize = 32;
// 11 u32 fields: name_len, index, obj_count, handle_count, obj_max, handle_max,
// valid_access, and GenericMap { read, write, exec, all }.
const OBJECT_TYPE_INFO_HEADER_SIZE: usize = 44;
const DIRECTORY_ENTRY_HEADER_SIZE: usize = 8;

#[inline]
fn write_err(reply: &mut RawReply, status: u32) {
    reply.fixed.fill(0);
    reply.data.clear();
    reply.set_error(status);
}

#[inline]
fn assign_reply(dst: &mut RawReply, src: RawReply) {
    dst.fixed = src.fixed;
    let sz = src.reply_size() as usize;
    dst.data = src.data;
    if sz == 0 {
        dst.data.clear();
    }
}

fn decode_utf16_even(bytes: &[u8]) -> Vec<u16> {
    bytes_to_utf16(&bytes[..bytes.len() & !1])
}

fn release_handle_obj(server: &mut StandaloneServer, obj: ObjectId) {
    let key_id = match server.store.get(obj).map(|h| &h.kind) {
        Some(ObjectKind::Key(kid)) => Some(*kid),
        _ => None,
    };
    let before_pids = server.live_process_set();
    let before_keys = server.snapshot_process_key_handles();
    let wakeups = release_object_from_handle(
        obj,
        &mut server.store,
        &mut server.procs,
        &mut server.threads,
        &mut server.sync,
        &mut server.select,
        &mut server.tokens,
        &mut server.completions,
    );
    if let Some(kid) = key_id {
        server.registry.dec_key_handle_count(kid);
        if server.store.get(obj).is_none() {
            server.key_objects.remove(&kid);
        }
    }
    if server.store.get(obj).is_none() {
        server.cancel_timer_schedule(obj);
    }
    server.flush_wakeups(wakeups);
    server.reconcile_exited_processes(&before_keys, &before_pids);
}

fn current_pid(server: &StandaloneServer, tid: u32) -> Result<u32, u32> {
    server
        .threads
        .get(tid)
        .map(|t| t.pid)
        .ok_or(STATUS_INVALID_HANDLE)
}

fn current_is_wow64(server: &StandaloneServer, pid: u32) -> bool {
    server
        .procs
        .get(pid)
        .is_some_and(|p| p.machine == IMAGE_FILE_MACHINE_I386 && server.procs.native_machine != IMAGE_FILE_MACHINE_I386)
}

fn resolve_key_handle(
    server: &StandaloneServer,
    tid: u32,
    hkey: u32,
    required_access: u32,
) -> Result<KeyId, u32> {
    let (obj, access) = resolve_handle(&server.procs, &server.threads, tid, hkey)?;
    let hdr = server.store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
    let kid = match hdr.kind {
        ObjectKind::Key(kid) => kid,
        _ => return Err(STATUS_OBJECT_TYPE_MISMATCH),
    };
    if required_access != 0 && (access & required_access) != required_access {
        return Err(STATUS_ACCESS_DENIED);
    }
    Ok(kid)
}

fn alloc_key_handle_for_pid(
    server: &mut StandaloneServer,
    pid: u32,
    key_id: KeyId,
    access: u32,
    attributes: u32,
) -> Result<u32, u32> {
    let obj = server.get_or_create_key_object(key_id);
    let flags = if (attributes & OBJ_INHERIT) != 0 {
        HANDLE_FLAG_INHERIT
    } else {
        0
    };
    let mapped = ObjectTypeId::Key.map_access(access);
    let proc = server.procs.get_mut(pid).ok_or(STATUS_INVALID_HANDLE)?;
    let hkey = proc.handles.alloc(obj, mapped, flags)?;
    server.store.grab_for_handle(obj);
    server.registry.inc_key_handle_count(key_id);
    Ok(hkey)
}

fn append_object_type_info(
    out: &mut Vec<u8>,
    ti: &crate::standalone::object::ObjectTypeInfo,
    pad_to_4: bool,
) {
    let name_bytes = utf16_to_bytes(&crate::registry::ascii_to_utf16(ti.type_id.name()));
    out.extend_from_slice(&(name_bytes.len() as u32).to_ne_bytes());
    out.extend_from_slice(&ti.index.to_ne_bytes());
    out.extend_from_slice(&ti.obj_count.to_ne_bytes());
    out.extend_from_slice(&ti.handle_count.to_ne_bytes());
    out.extend_from_slice(&ti.obj_max.to_ne_bytes());
    out.extend_from_slice(&ti.handle_max.to_ne_bytes());
    out.extend_from_slice(&ti.valid_access.to_ne_bytes());
    out.extend_from_slice(&ti.mapping.read.to_ne_bytes());
    out.extend_from_slice(&ti.mapping.write.to_ne_bytes());
    out.extend_from_slice(&ti.mapping.exec.to_ne_bytes());
    out.extend_from_slice(&ti.mapping.all.to_ne_bytes());
    out.extend_from_slice(&name_bytes);
    if pad_to_4 {
        let rem = name_bytes.len() & 3;
        if rem != 0 {
            out.resize(out.len() + (4 - rem), 0);
        }
    }
}

fn create_named_dir_or_symlink(
    server: &mut StandaloneServer,
    tid: u32,
    access: u32,
    obj_attr_data: &[u8],
    is_symlink: bool,
) -> Result<(u32, u32), u32> {
    let pid = current_pid(server, tid)?;
    let (attr, sd, name_bytes, after_data) = parse_object_attributes(obj_attr_data)?;
    let name = decode_utf16_even(name_bytes);
    let expected_type = if is_symlink {
        ObjectTypeId::SymbolicLink
    } else {
        ObjectTypeId::Directory
    };
    let case_insensitive = (attr.attributes & OBJ_CASE_INSENSITIVE) != 0;
    let flags = if (attr.attributes & OBJ_INHERIT) != 0 {
        HANDLE_FLAG_INHERIT
    } else {
        0
    };
    let mapped_access = expected_type.map_access(access);

    let root_obj = if attr.rootdir != 0 {
        let entry = server
            .procs
            .get(pid)
            .and_then(|p| p.handles.get(attr.rootdir))
            .ok_or(STATUS_INVALID_HANDLE)?;
        Some(entry.obj)
    } else {
        None
    };

    let existing_or_slot = if name.is_empty() {
        None
    } else {
        let (parent_dir, leaf) = if let Some(dir) = root_obj {
            if name.first().copied() == Some(BACKSLASH) {
                return Err(STATUS_OBJECT_NAME_INVALID);
            }
            if let Some(pos) = name.iter().rposition(|&c| c == BACKSLASH) {
                let res = server
                    .ns
                    .resolve_path(&server.store, Some(dir), &name[..pos], case_insensitive, false)
                    .map_err(|e| {
                        if e == STATUS_OBJECT_NAME_NOT_FOUND {
                            STATUS_OBJECT_PATH_NOT_FOUND
                        } else {
                            e
                        }
                    })?;
                if !res.remaining.is_empty() {
                    return Err(STATUS_OBJECT_PATH_NOT_FOUND);
                }
                (res.object, name[pos + 1..].to_vec())
            } else {
                (dir, name)
            }
        } else {
            if name.first().copied() != Some(BACKSLASH) {
                return Err(STATUS_OBJECT_NAME_INVALID);
            }
            let body = &name[1..];
            if body.is_empty() {
                if is_symlink {
                    return Err(STATUS_OBJECT_NAME_COLLISION);
                }
                let obj = server.ns.root;
                if (attr.attributes & OBJ_OPENIF) == 0 {
                    return Err(STATUS_OBJECT_NAME_COLLISION);
                }
                let h = server
                    .procs
                    .get_mut(pid)
                    .ok_or(STATUS_INVALID_HANDLE)?
                    .handles
                    .alloc(obj, mapped_access, flags)?;
                server.store.grab_for_handle(obj);
                return Ok((h, STATUS_OBJECT_NAME_EXISTS));
            }
            if let Some(pos) = body.iter().rposition(|&c| c == BACKSLASH) {
                let res = server
                    .ns
                    .resolve_path(&server.store, None, &name[..=pos], case_insensitive, false)
                    .map_err(|e| {
                        if e == STATUS_OBJECT_NAME_NOT_FOUND {
                            STATUS_OBJECT_PATH_NOT_FOUND
                        } else {
                            e
                        }
                    })?;
                if !res.remaining.is_empty() {
                    return Err(STATUS_OBJECT_PATH_NOT_FOUND);
                }
                (res.object, body[pos + 1..].to_vec())
            } else {
                (server.ns.root, body.to_vec())
            }
        };

        if leaf.is_empty() {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }

        let parent_hdr = server.store.get(parent_dir).ok_or(STATUS_OBJECT_PATH_NOT_FOUND)?;
        let ObjectKind::Directory(dir_data) = &parent_hdr.kind else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        let found = dir_data.entries.iter().find_map(|(entry_name, id)| {
            let eq = if case_insensitive {
                crate::registry::cmp_utf16_ci(entry_name, &leaf) == std::cmp::Ordering::Equal
            } else {
                entry_name == &leaf
            };
            eq.then_some(*id)
        });
        if let Some(existing) = found {
            let ex_hdr = server.store.get(existing).ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
            if ex_hdr.type_id != expected_type {
                return Err(STATUS_OBJECT_TYPE_MISMATCH);
            }
            if (attr.attributes & OBJ_OPENIF) == 0 {
                return Err(STATUS_OBJECT_NAME_COLLISION);
            }
            let h = server
                .procs
                .get_mut(pid)
                .ok_or(STATUS_INVALID_HANDLE)?
                .handles
                .alloc(existing, mapped_access, flags)?;
            server.store.grab_for_handle(existing);
            let status = if is_symlink {
                STATUS_SUCCESS
            } else {
                STATUS_OBJECT_NAME_EXISTS
            };
            return Ok((h, status));
        }
        Some((parent_dir, leaf))
    };

    let kind = if is_symlink {
        let target = decode_utf16_even(after_data);
        ObjectKind::Symlink(SymlinkData { target })
    } else {
        ObjectKind::Directory(DirectoryData::default())
    };
    let permanent = (attr.attributes & OBJ_PERMANENT) != 0;
    let obj = server
        .store
        .insert(kind, expected_type, permanent, sd.to_vec());
    if let Some((parent_dir, leaf)) = existing_or_slot
        && let Err(err) = server
            .ns
            .insert_named(&mut server.store, parent_dir, leaf, obj, case_insensitive)
    {
        server.store.make_temporary(obj);
        server.store.release(obj);
        return Err(err);
    }

    let handle = match server
        .procs
        .get_mut(pid)
        .ok_or(STATUS_INVALID_HANDLE)
        .and_then(|p| p.handles.alloc(obj, mapped_access, flags))
    {
        Ok(h) => h,
        Err(err) => {
            server.ns.unlink_named(&mut server.store, obj);
            server.store.make_temporary(obj);
            server.store.release(obj);
            return Err(err);
        }
    };
    server.store.grab_for_handle(obj);
    // Drop creator ref if non-permanent so closing the last handle frees it.
    if !permanent {
        server.store.release(obj);
    }
    Ok((handle, STATUS_SUCCESS))
}

fn open_named_dir_or_symlink(
    server: &mut StandaloneServer,
    tid: u32,
    access: u32,
    attributes: u32,
    rootdir: u32,
    raw_name: &[u8],
    is_symlink: bool,
) -> Result<u32, u32> {
    let pid = current_pid(server, tid)?;
    let name = decode_utf16_even(raw_name);
    let expected_type = if is_symlink {
        ObjectTypeId::SymbolicLink
    } else {
        ObjectTypeId::Directory
    };
    let root_obj = if rootdir != 0 {
        let entry = server
            .procs
            .get(pid)
            .and_then(|p| p.handles.get(rootdir))
            .ok_or(STATUS_INVALID_HANDLE)?;
        Some(entry.obj)
    } else {
        None
    };
    let case_insensitive = (attributes & OBJ_CASE_INSENSITIVE) != 0;
    let open_link = is_symlink || (attributes & OBJ_OPENLINK) != 0;
    let resolved = server
        .ns
        .resolve_path(&server.store, root_obj, &name, case_insensitive, open_link)?;
    if !resolved.remaining.is_empty() {
        return Err(STATUS_OBJECT_PATH_NOT_FOUND);
    }
    let hdr = server
        .store
        .get(resolved.object)
        .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
    if hdr.type_id != expected_type {
        return Err(STATUS_OBJECT_TYPE_MISMATCH);
    }
    let mapped = expected_type.map_access(access);
    let flags = if (attributes & OBJ_INHERIT) != 0 {
        HANDLE_FLAG_INHERIT
    } else {
        0
    };
    let handle = server
        .procs
        .get_mut(pid)
        .ok_or(STATUS_INVALID_HANDLE)?
        .handles
        .alloc(resolved.object, mapped, flags)?;
    server.store.grab_for_handle(resolved.object);
    Ok(handle)
}

fn handle_close_handle(server: &mut StandaloneServer, tid: u32, req: &RawRequest, reply: &mut RawReply) {
    let body: CloseHandleRequest = decode_req(req);
    let Ok(pid) = current_pid(server, tid) else {
        write_err(reply, STATUS_INVALID_HANDLE);
        return;
    };
    let closed_obj = match server.procs.get_mut(pid).map(|p| p.handles.close(body.handle)) {
        Some(Ok(obj)) => obj,
        Some(Err(err)) => {
            write_err(reply, err);
            return;
        }
        None => {
            write_err(reply, STATUS_INVALID_HANDLE);
            return;
        }
    };
    release_handle_obj(server, closed_obj);
    reply.set_error(STATUS_SUCCESS);
}

fn handle_set_handle_info(server: &mut StandaloneServer, tid: u32, req: &RawRequest, reply: &mut RawReply) {
    let body: SetHandleInfoRequest = decode_req(req);
    let Ok(pid) = current_pid(server, tid) else {
        write_err(reply, STATUS_INVALID_HANDLE);
        return;
    };
    let res = match server.procs.get_mut(pid) {
        Some(p) => p.handles.set_info(body.handle, body.mask as u32, body.flags as u32),
        None => Err(STATUS_INVALID_HANDLE),
    };
    match res {
        Ok(old_flags) => {
            encode_reply_into(
                reply,
                &SetHandleInfoReply {
                    old_flags: old_flags as i32,
                    ..Default::default()
                },
            );
            reply.set_error(STATUS_SUCCESS);
        }
        Err(err) => write_err(reply, err),
    }
}

fn handle_dup_handle(server: &mut StandaloneServer, tid: u32, req: &RawRequest, reply: &mut RawReply) {
    let body: DupHandleRequest = decode_req(req);
    let src_pid = match get_process_from_handle(
        &server.procs,
        &server.threads,
        &server.store,
        tid,
        body.src_process,
        PROCESS_DUP_HANDLE,
    ) {
        Ok(pid) => pid,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    let dst_pid = if body.dst_process != 0 {
        match get_process_from_handle(
            &server.procs,
            &server.threads,
            &server.store,
            tid,
            body.dst_process,
            PROCESS_DUP_HANDLE,
        ) {
            Ok(pid) => Some(pid),
            Err(err) => {
                write_err(reply, err);
                return;
            }
        }
    } else {
        None
    };

    // Resolve pseudo-handles before delegating to HandleTable (Task 3 contract).
    if is_pseudo_handle(body.src_handle) {
        let Some(cur_pid) = server.threads.get(tid).map(|t| t.pid) else {
            write_err(reply, STATUS_INVALID_HANDLE);
            return;
        };
        let pctx = if src_pid == cur_pid {
            pseudo_ctx(&server.procs, &server.threads, tid).map(|(_, c)| c)
        } else {
            server.procs.get(src_pid).map(|p| PseudoHandleContext {
                process: Some(p.obj),
                thread: None,
                process_token: p.token,
                thread_token: None,
                effective_token: p.token,
            })
        };
        let Some(obj) = pctx.and_then(|c| resolve_pseudo_handle(body.src_handle, &c)) else {
            write_err(reply, STATUS_INVALID_HANDLE);
            return;
        };
        let Some(dst_pid) = dst_pid else {
            encode_reply_into(reply, &DupHandleReply { handle: 0, ..Default::default() });
            reply.set_error(STATUS_SUCCESS);
            return;
        };
        let Some(hdr) = server.store.get(obj) else {
            write_err(reply, STATUS_INVALID_HANDLE);
            return;
        };
        let type_id = hdr.type_id;
        let new_access = if (body.options & DUPLICATE_SAME_ACCESS) != 0 {
            type_id.valid_access()
        } else {
            type_id.map_access(body.access)
        };
        let new_flags = if (body.options & DUPLICATE_SAME_ATTRIBUTES) == 0
            && (body.attributes & OBJ_INHERIT) != 0
        {
            HANDLE_FLAG_INHERIT
        } else {
            0
        };
        match server
            .procs
            .get_mut(dst_pid)
            .ok_or(STATUS_INVALID_HANDLE)
            .and_then(|p| p.handles.alloc(obj, new_access, new_flags))
        {
            Ok(h) => {
                server.store.grab_for_handle(obj);
                if let Some(ObjectKind::Key(kid)) = server.store.get(obj).map(|h| &h.kind) {
                    server.registry.inc_key_handle_count(*kid);
                }
                encode_reply_into(reply, &DupHandleReply { handle: h, ..Default::default() });
                reply.set_error(STATUS_SUCCESS);
            }
            Err(err) => write_err(reply, err),
        }
        return;
    }

    // Close-only dup when dst_process == 0.
    let Some(dst_pid) = dst_pid else {
        if (body.options & DUPLICATE_CLOSE_SOURCE) != 0 {
            let closed = match server.procs.get_mut(src_pid) {
                Some(p) => match p.handles.close(body.src_handle) {
                    Ok(obj) => obj,
                    Err(err) => {
                        write_err(reply, err);
                        return;
                    }
                },
                None => {
                    write_err(reply, STATUS_INVALID_HANDLE);
                    return;
                }
            };
            release_handle_obj(server, closed);
        }
        encode_reply_into(reply, &DupHandleReply { handle: 0, ..Default::default() });
        reply.set_error(STATUS_SUCCESS);
        return;
    };

    // Snapshot source ObjectId before dup_into/dup_same so a failed dst alloc
    // with DUPLICATE_CLOSE_SOURCE still releases the source handle count.
    let src_obj = server
        .procs
        .get(src_pid)
        .and_then(|p| p.handles.get(body.src_handle).map(|e| e.obj));
    let mapped_access = match src_obj.and_then(|o| server.store.map_access(o, body.access)) {
        Some(a) => a,
        None => {
            write_err(reply, STATUS_INVALID_HANDLE);
            return;
        }
    };

    let dup_res = if src_pid == dst_pid {
        match server.procs.get_mut(src_pid) {
            Some(p) => p
                .handles
                .dup_same(body.src_handle, mapped_access, body.attributes, body.options),
            None => Err(STATUS_INVALID_HANDLE),
        }
    } else if let Some(mut dst_proc) = server.procs.processes.remove(&dst_pid) {
        let res = match server.procs.processes.get_mut(&src_pid) {
            Some(src_proc) => src_proc.handles.dup_into(
                body.src_handle,
                &mut dst_proc.handles,
                mapped_access,
                body.attributes,
                body.options,
            ),
            None => Err(STATUS_INVALID_HANDLE),
        };
        server.procs.processes.insert(dst_pid, dst_proc);
        res
    } else {
        Err(STATUS_INVALID_HANDLE)
    };

    match dup_res {
        Ok((new_handle, closed_obj)) => {
            let in_place = src_pid == dst_pid && new_handle == body.src_handle && closed_obj.is_none();
            if !in_place && let Some(obj) = src_obj {
                server.store.grab_for_handle(obj);
                if let Some(ObjectKind::Key(kid)) = server.store.get(obj).map(|h| &h.kind) {
                    server.registry.inc_key_handle_count(*kid);
                }
            }
            if let Some(closed) = closed_obj {
                release_handle_obj(server, closed);
            }
            encode_reply_into(
                reply,
                &DupHandleReply {
                    handle: new_handle,
                    ..Default::default()
                },
            );
            reply.set_error(STATUS_SUCCESS);
        }
        Err(err) => {
            if (body.options & DUPLICATE_CLOSE_SOURCE) != 0
                && let Some(so) = src_obj
                && server
                    .procs
                    .get(src_pid)
                    .is_some_and(|p| p.handles.get(body.src_handle).is_none())
            {
                release_handle_obj(server, so);
            }
            write_err(reply, err);
        }
    }
}

fn handle_compare_objects(server: &StandaloneServer, tid: u32, req: &RawRequest, reply: &mut RawReply) {
    let body: CompareObjectsRequest = decode_req(req);
    let (obj1, _) = match resolve_handle(&server.procs, &server.threads, tid, body.first) {
        Ok(v) => v,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    let (obj2, _) = match resolve_handle(&server.procs, &server.threads, tid, body.second) {
        Ok(v) => v,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    if obj1 == obj2 {
        reply.set_error(STATUS_SUCCESS);
    } else {
        write_err(reply, STATUS_NOT_SAME_OBJECT);
    }
}

fn handle_set_object_permanence(server: &mut StandaloneServer, tid: u32, req: &RawRequest, reply: &mut RawReply) {
    let body: SetObjectPermanenceRequest = decode_req(req);
    let (obj, access) = match resolve_handle(&server.procs, &server.threads, tid, body.handle) {
        Ok(v) => v,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    let want_permanent = body.permanent != 0;
    if !want_permanent && (access & DELETE) == 0 {
        write_err(reply, STATUS_ACCESS_DENIED);
        return;
    }
    let Some(was_permanent) = server.store.get(obj).map(|h| h.permanent) else {
        write_err(reply, STATUS_INVALID_HANDLE);
        return;
    };
    if want_permanent && !was_permanent {
        server.store.grab(obj);
        server.store.make_permanent(obj);
    } else if !want_permanent && was_permanent {
        server.store.make_temporary(obj);
        let wakeups = release_object_ref(
            obj,
            &mut server.store,
            &mut server.procs,
            &mut server.threads,
            &mut server.sync,
            &mut server.select,
            &mut server.tokens,
            &mut server.completions,
        );
        server.flush_wakeups(wakeups);
    }
    reply.set_error(STATUS_SUCCESS);
}

fn handle_get_security_object(server: &StandaloneServer, tid: u32, req: &RawRequest, reply: &mut RawReply) {
    let body: GetSecurityObjectRequest = decode_req(req);
    let (obj, access) = match resolve_handle(&server.procs, &server.threads, tid, body.handle) {
        Ok(v) => v,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    let mut required = READ_CONTROL;
    if (body.security_info & SACL_SECURITY_INFORMATION) != 0 {
        required |= ACCESS_SYSTEM_SECURITY;
    }
    if (access & required) != required {
        write_err(reply, STATUS_ACCESS_DENIED);
        return;
    }
    let Some(hdr) = server.store.get(obj) else {
        write_err(reply, STATUS_INVALID_HANDLE);
        return;
    };
    let sd = match hdr.kind {
        ObjectKind::Key(kid) => server.registry.key_sd(kid),
        _ => hdr.sd.clone(),
    };
    encode_reply_into(
        reply,
        &GetSecurityObjectReply {
            sd_len: sd.len() as u32,
            ..Default::default()
        },
    );
    if sd.len() > req.reply_max_size() as usize {
        reply.set_error(STATUS_BUFFER_TOO_SMALL);
        return;
    }
    reply.set_data(sd);
    reply.set_error(STATUS_SUCCESS);
}

fn handle_set_security_object(server: &mut StandaloneServer, tid: u32, req: &RawRequest, reply: &mut RawReply) {
    let body: SetSecurityObjectRequest = decode_req(req);
    let (obj, _access) = match resolve_handle(&server.procs, &server.threads, tid, body.handle) {
        Ok(v) => v,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    let key_id = match server.store.get(obj).map(|h| &h.kind) {
        Some(ObjectKind::Key(kid)) => Some(*kid),
        Some(_) => None,
        None => {
            write_err(reply, STATUS_INVALID_HANDLE);
            return;
        }
    };
    if req.data.len() >= 20 {
        if let Some(kid) = key_id {
            server.registry.set_key_sd(kid, req.data.clone());
        } else if let Some(hdr) = server.store.get_mut(obj) {
            hdr.sd = req.data.clone();
        }
    }
    reply.set_error(STATUS_SUCCESS);
}

fn handle_get_system_handles(server: &StandaloneServer, req: &RawRequest, reply: &mut RawReply) {
    let mut total: usize = 0;
    for proc in server.procs.processes.values() {
        total += proc.handle_count();
    }
    let max_handles = (req.reply_max_size() as usize) / HANDLE_INFO_WIRE_SIZE;
    encode_reply_into(
        reply,
        &GetSystemHandlesReply {
            count: total as u32,
            ..Default::default()
        },
    );
    if max_handles < total {
        reply.set_error(STATUS_BUFFER_TOO_SMALL);
        return;
    }
    let mut data = Vec::with_capacity(total * HANDLE_INFO_WIRE_SIZE);
    for (&pid, proc) in &server.procs.processes {
        for (handle, entry) in proc.handles.entries() {
            let type_idx = server
                .store
                .get(entry.obj)
                .map(|h| h.type_id.index())
                .unwrap_or(0);
            let attrs = if (entry.flags & HANDLE_FLAG_INHERIT) != 0 {
                OBJ_INHERIT
            } else {
                0
            };
            data.extend_from_slice(&encode_obj_token(entry.obj).to_ne_bytes());
            data.extend_from_slice(&pid.to_ne_bytes());
            data.extend_from_slice(&handle.to_ne_bytes());
            data.extend_from_slice(&entry.access.to_ne_bytes());
            data.extend_from_slice(&attrs.to_ne_bytes());
            data.extend_from_slice(&type_idx.to_ne_bytes());
            data.extend_from_slice(&0u32.to_ne_bytes());
        }
    }
    reply.set_data(data);
    reply.set_error(STATUS_SUCCESS);
}

fn handle_get_object_info(server: &StandaloneServer, tid: u32, req: &RawRequest, reply: &mut RawReply) {
    let body: GetObjectInfoRequest = decode_req(req);
    let (obj, access) = match resolve_handle(&server.procs, &server.threads, tid, body.handle) {
        Ok(v) => v,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    let Some(hdr) = server.store.get(obj) else {
        write_err(reply, STATUS_INVALID_HANDLE);
        return;
    };
    encode_reply_into(
        reply,
        &GetObjectInfoReply {
            access,
            // Wine C server/handle.c:713-717 holds a temporary ref from get_handle_obj.
            ref_count: hdr.ref_count.saturating_add(1),
            handle_count: hdr.handle_count,
            ..Default::default()
        },
    );
    reply.set_error(STATUS_SUCCESS);
}

fn handle_get_object_name(server: &StandaloneServer, tid: u32, req: &RawRequest, reply: &mut RawReply) {
    let body: GetObjectNameRequest = decode_req(req);
    let (obj, _access) = match resolve_handle(&server.procs, &server.threads, tid, body.handle) {
        Ok(v) => v,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    let Some(hdr) = server.store.get(obj) else {
        write_err(reply, STATUS_INVALID_HANDLE);
        return;
    };
    let name_utf16 = match hdr.kind {
        ObjectKind::Key(kid) => server.registry.query_key_full_name_utf16(kid),
        _ => server.ns.full_object_name(&server.store, obj),
    };
    let mut bytes = utf16_to_bytes(&name_utf16);
    let total = bytes.len() as u32;
    let max = req.reply_max_size() as usize;
    if bytes.len() > max {
        bytes.truncate(max);
    }
    encode_reply_into(
        reply,
        &GetObjectNameReply {
            total,
            ..Default::default()
        },
    );
    if !bytes.is_empty() {
        reply.set_data(bytes);
    }
    reply.set_error(STATUS_SUCCESS);
}

fn handle_get_directory_entries(server: &StandaloneServer, tid: u32, req: &RawRequest, reply: &mut RawReply) {
    let body: GetDirectoryEntriesRequest = decode_req(req);
    let (obj, access) = match resolve_handle(&server.procs, &server.threads, tid, body.handle) {
        Ok(v) => v,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    if (access & DIRECTORY_QUERY) == 0 {
        write_err(reply, STATUS_ACCESS_DENIED);
        return;
    }
    let entries = match server
        .ns
        .list_directory_entries(&server.store, obj, body.index as usize)
    {
        Ok(e) => e,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    let max_bytes = req.reply_max_size() as usize;
    let mut out = Vec::new();
    let mut total_len: u32 = 0;
    let mut count: u32 = 0;
    let mut status = STATUS_SUCCESS;
    for (name_u16, type_u16) in entries.into_iter().take(body.max_count as usize) {
        let name_b = utf16_to_bytes(&name_u16);
        let type_b = utf16_to_bytes(&type_u16);
        let entry_size = (DIRECTORY_ENTRY_HEADER_SIZE + name_b.len() + type_b.len() + 3) & !3;
        total_len += (name_b.len() + type_b.len()) as u32;
        if out.len() + entry_size > max_bytes {
            status = STATUS_MORE_ENTRIES;
            break;
        }
        out.extend_from_slice(&(name_b.len() as u32).to_ne_bytes());
        out.extend_from_slice(&(type_b.len() as u32).to_ne_bytes());
        out.extend_from_slice(&name_b);
        out.extend_from_slice(&type_b);
        out.resize(out.len() + (entry_size - DIRECTORY_ENTRY_HEADER_SIZE - name_b.len() - type_b.len()), 0);
        count += 1;
    }
    encode_reply_into(
        reply,
        &GetDirectoryEntriesReply {
            total_len,
            count,
            ..Default::default()
        },
    );
    if !out.is_empty() {
        reply.set_data(out);
    }
    reply.set_error(status);
}

fn handle_get_object_type(server: &StandaloneServer, tid: u32, req: &RawRequest, reply: &mut RawReply) {
    let body: GetObjectTypeRequest = decode_req(req);
    let (obj, _access) = match resolve_handle(&server.procs, &server.threads, tid, body.handle) {
        Ok(v) => v,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    let Some(hdr) = server.store.get(obj) else {
        write_err(reply, STATUS_INVALID_HANDLE);
        return;
    };
    // Task 5 contract: ThreadApc uses ObjectTypeId::Type internally; do not expose it.
    if matches!(hdr.kind, ObjectKind::ThreadApc(_)) {
        write_err(reply, STATUS_OBJECT_TYPE_MISMATCH);
        return;
    }
    let ti = server.store.type_info(hdr.type_id);
    let name_len = ti.type_id.name().len() * 2;
    if OBJECT_TYPE_INFO_HEADER_SIZE + name_len > req.reply_max_size() as usize {
        write_err(reply, STATUS_BUFFER_OVERFLOW);
        return;
    }
    let mut data = Vec::with_capacity(OBJECT_TYPE_INFO_HEADER_SIZE + name_len);
    append_object_type_info(&mut data, ti, false);
    reply.fixed.fill(0);
    reply.set_data(data);
    reply.set_error(STATUS_SUCCESS);
}

fn handle_get_object_types(server: &StandaloneServer, req: &RawRequest, reply: &mut RawReply) {
    let types = server.store.all_types();
    let total_size: usize = types
        .iter()
        .map(|ti| OBJECT_TYPE_INFO_HEADER_SIZE + (((ti.type_id.name().len() * 2) + 3) & !3))
        .sum();
    if total_size > req.reply_max_size() as usize {
        write_err(reply, STATUS_BUFFER_OVERFLOW);
        return;
    }
    let mut data = Vec::with_capacity(total_size);
    for ti in types {
        append_object_type_info(&mut data, ti, true);
    }
    encode_reply_into(
        reply,
        &GetObjectTypesReply {
            count: types.len() as i32,
            ..Default::default()
        },
    );
    reply.set_data(data);
    reply.set_error(STATUS_SUCCESS);
}

fn handle_query_symlink(server: &StandaloneServer, tid: u32, req: &RawRequest, reply: &mut RawReply) {
    let body: QuerySymlinkRequest = decode_req(req);
    let (obj, access) = match resolve_handle(&server.procs, &server.threads, tid, body.handle) {
        Ok(v) => v,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    if (access & SYMBOLIC_LINK_QUERY) == 0 {
        write_err(reply, STATUS_ACCESS_DENIED);
        return;
    }
    let Some(hdr) = server.store.get(obj) else {
        write_err(reply, STATUS_INVALID_HANDLE);
        return;
    };
    let ObjectKind::Symlink(sym) = &hdr.kind else {
        write_err(reply, STATUS_OBJECT_TYPE_MISMATCH);
        return;
    };
    let bytes = utf16_to_bytes(&sym.target);
    encode_reply_into(
        reply,
        &QuerySymlinkReply {
            total: bytes.len() as u32,
            ..Default::default()
        },
    );
    if bytes.len() > req.reply_max_size() as usize {
        reply.set_error(STATUS_BUFFER_TOO_SMALL);
        return;
    }
    if !bytes.is_empty() {
        reply.set_data(bytes);
    }
    reply.set_error(STATUS_SUCCESS);
}

fn handle_get_inproc_sync_fd(server: &mut StandaloneServer, tid: u32, req: &RawRequest, reply: &mut RawReply) {
    let body: GetInprocSyncFdRequest = decode_req(req);
    let Ok(pid) = current_pid(server, tid) else {
        write_err(reply, STATUS_INVALID_HANDLE);
        return;
    };
    let (obj, access) = match resolve_handle(&server.procs, &server.threads, tid, body.handle) {
        Ok(v) => v,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    let target_res = match server.store.get(obj).map(|h| &h.kind) {
        Some(
            ObjectKind::Event(_)
            | ObjectKind::Mutex(_)
            | ObjectKind::Semaphore(_)
            | ObjectKind::Timer(_),
        ) => server.sync.get_inproc_sync_for_obj(obj, &server.store, pid),
        Some(ObjectKind::Process(target_pid)) => match server
            .procs
            .get(*target_pid)
            .and_then(|p| p.sync.as_ref())
        {
            Some(h) => server.sync.export_inproc_sync(h, true, true, pid),
            None => Err(STATUS_NOT_IMPLEMENTED),
        },
        Some(ObjectKind::Thread(target_tid)) => match server
            .threads
            .get(*target_tid)
            .and_then(|t| t.sync.as_ref())
        {
            Some(h) => server.sync.export_inproc_sync(h, true, true, pid),
            None => Err(STATUS_NOT_IMPLEMENTED),
        },
        Some(ObjectKind::Job(idx)) => match server
            .procs
            .get_job(*idx)
            .and_then(|j| j.sync.as_ref())
        {
            Some(h) => server.sync.export_inproc_sync(h, true, true, pid),
            None => Err(STATUS_NOT_IMPLEMENTED),
        },
        Some(ObjectKind::StartupInfo(idx)) => match server
            .procs
            .get_startup_info(*idx)
            .and_then(|s| s.sync.as_ref())
        {
            Some(h) => server.sync.export_inproc_sync(h, true, true, pid),
            None => Err(STATUS_NOT_IMPLEMENTED),
        },
        Some(ObjectKind::ThreadApc(idx)) => match server.select.apc_inproc_sync(*idx) {
            Some(h) => server.sync.export_inproc_sync(h, true, true, pid),
            None => Err(STATUS_NOT_IMPLEMENTED),
        },
        Some(_) => Err(STATUS_NOT_IMPLEMENTED),
        None => Err(STATUS_INVALID_HANDLE),
    };
    match target_res {
        Ok(InprocSyncTarget::Ntsync { ty, fd }) => {
            if let Some(msg_fd) = server.procs.get(pid).and_then(|p| p.msg_fd.as_ref()) {
                let _ = send_server_fd_to_client(msg_fd.as_raw_fd(), body.handle, Some(fd));
            }
            encode_reply_into(
                reply,
                &GetInprocSyncFdReply {
                    r#type: ty,
                    access,
                    fsync_shm_idx: 0,
                    ..Default::default()
                },
            );
            reply.set_error(STATUS_SUCCESS);
        }
        Ok(InprocSyncTarget::Fsync { ty, shm_idx }) => {
            encode_reply_into(
                reply,
                &GetInprocSyncFdReply {
                    r#type: ty,
                    access,
                    fsync_shm_idx: shm_idx,
                    ..Default::default()
                },
            );
            reply.set_error(STATUS_SUCCESS);
        }
        Err(status) => {
            encode_reply_into(
                reply,
                &GetInprocSyncFdReply {
                    access,
                    ..Default::default()
                },
            );
            reply.set_error(status);
        }
    }
}

fn handle_select(server: &mut StandaloneServer, tid: u32, req: &RawRequest, reply: &mut RawReply) {
    let body: SelectRequest = decode_req(req);
    let Ok(pid) = current_pid(server, tid) else {
        write_err(reply, STATUS_INVALID_HANDLE);
        return;
    };
    let apc_res_sz = core::mem::size_of::<ApcResult>();
    let op_sz = body.size as usize;
    if req.data.len() < apc_res_sz
        || req.data.len() - apc_res_sz < op_sz
        || (op_sz & 3) != 0
        || op_sz > core::mem::size_of::<SelectOp>()
    {
        write_err(reply, STATUS_INVALID_PARAMETER);
        return;
    }
    let mut prev_result = ApcResult::default();
    unsafe {
        core::ptr::copy_nonoverlapping(
            req.data.as_ptr(),
            (&mut prev_result as *mut ApcResult).cast::<u8>(),
            apc_res_sz,
        );
    }
    let mut op = SelectOp::default();
    if op_sz > 0 {
        unsafe {
            core::ptr::copy_nonoverlapping(
                req.data[apc_res_sz..].as_ptr(),
                (&mut op as *mut SelectOp).cast::<u8>(),
                op_sz,
            );
        }
    }
    let now_mono_ns = clock_monotonic_ns();
    let now_real_ns = crate::standalone::select::clock_realtime_ns();
    let outcome = match server.procs.processes.get_mut(&pid) {
        Some(proc) => server.select.select_op(
            pid,
            tid,
            body.cookie,
            body.flags as u32,
            body.timeout,
            &op,
            op_sz,
            body.prev_apc,
            prev_result,
            &mut server.store,
            &mut proc.handles,
            &mut server.sync,
            now_mono_ns,
            now_real_ns,
        ),
        None => {
            write_err(reply, STATUS_INVALID_HANDLE);
            return;
        }
    };
    server.flush_wakeups(outcome.wakeups);
    encode_reply_into(
        reply,
        &SelectReply {
            apc_handle: outcome.apc_handle,
            signaled: outcome.signaled,
            ..Default::default()
        },
    );
    if let Some(call) = outcome.apc_call {
        let mut bytes = vec![0u8; core::mem::size_of::<ApcCall>()];
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&call as *const ApcCall).cast::<u8>(),
                bytes.as_mut_ptr(),
                bytes.len(),
            );
        }
        reply.set_data(bytes);
    }
    reply.set_error(outcome.status);
}

fn handle_queue_apc(server: &mut StandaloneServer, tid: u32, req: &RawRequest, reply: &mut RawReply) {
    let body: QueueApcRequest = decode_req(req);
    let Ok(cur_pid) = current_pid(server, tid) else {
        write_err(reply, STATUS_INVALID_HANDLE);
        return;
    };
    let mut call = ApcCall::default();
    let call_sz = core::mem::size_of::<ApcCall>();
    if req.data.len() >= call_sz {
        unsafe {
            core::ptr::copy_nonoverlapping(
                req.data.as_ptr(),
                (&mut call as *mut ApcCall).cast::<u8>(),
                call_sz,
            );
        }
    }
    let apc_type = unsafe { call.r#type };
    if apc_type == ApcType::None as i32 || apc_type == ApcType::User as i32 {
        let (obj, access) = match resolve_handle(&server.procs, &server.threads, tid, body.handle) {
            Ok(v) => v,
            Err(err) => {
                write_err(reply, err);
                return;
            }
        };
        let Some(&ObjectKind::Thread(target_tid)) = server.store.get(obj).map(|h| &h.kind)
        else {
            write_err(reply, STATUS_OBJECT_TYPE_MISMATCH);
            return;
        };
        if (access & THREAD_SET_CONTEXT) == 0
            || server.threads.get(target_tid).is_some_and(|t| t.is_system)
        {
            write_err(reply, STATUS_ACCESS_DENIED);
            return;
        }
        if apc_type == ApcType::None as i32 {
            if body.reserve_handle != 0 {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            }
            encode_reply_into(reply, &QueueApcReply::default());
            reply.set_error(STATUS_SUCCESS);
            return;
        }
        match server.select.queue_user_apc(
            target_tid,
            tid,
            call,
            body.reserve_handle,
            &mut server.store,
            &mut server.sync,
        ) {
            Ok(w_opt) => {
                if let Some(w) = w_opt {
                    server.flush_wakeups(vec![w]);
                }
                encode_reply_into(reply, &QueueApcReply::default());
                reply.set_error(STATUS_SUCCESS);
            }
            Err(err) => write_err(reply, err),
        }
        return;
    }

    // System APC targets a process.
    let required_access = match ApcType::from_i32(apc_type) {
        Some(ApcType::VirtualAlloc)
        | Some(ApcType::VirtualAllocEx)
        | Some(ApcType::VirtualFree)
        | Some(ApcType::VirtualProtect)
        | Some(ApcType::VirtualFlush)
        | Some(ApcType::VirtualLock)
        | Some(ApcType::VirtualUnlock)
        | Some(ApcType::UnmapView)
        | Some(ApcType::MapView)
        | Some(ApcType::MapViewEx) => PROCESS_VM_OPERATION,
        Some(ApcType::VirtualQuery) => PROCESS_QUERY_LIMITED_INFORMATION,
        Some(ApcType::CreateThread) => PROCESS_CREATE_THREAD,
        Some(ApcType::DupHandle) => PROCESS_DUP_HANDLE,
        _ => {
            write_err(reply, STATUS_INVALID_PARAMETER);
            return;
        }
    };
    let target_pid = match get_process_from_handle(
        &server.procs,
        &server.threads,
        &server.store,
        tid,
        body.handle,
        required_access,
    ) {
        Ok(p) => p,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    if target_pid == cur_pid {
        encode_reply_into(
            reply,
            &QueueApcReply {
                handle: 0,
                self_: 1,
                ..Default::default()
            },
        );
        reply.set_error(STATUS_SUCCESS);
        return;
    }
    let Some(target_tid) = server
        .procs
        .get(target_pid)
        .and_then(|p| p.threads.first().copied())
    else {
        write_err(reply, STATUS_PROCESS_IS_TERMINATING);
        return;
    };
    let res = match server.procs.processes.get_mut(&cur_pid) {
        Some(proc) => server.select.queue_system_apc(
            target_tid,
            tid,
            call,
            body.reserve_handle,
            &mut server.store,
            &mut proc.handles,
            &mut server.sync,
        ),
        None => Err(STATUS_INVALID_HANDLE),
    };
    match res {
        Ok((handle, w_opt)) => {
            if let Some(w) = w_opt {
                server.flush_wakeups(vec![w]);
            }
            encode_reply_into(
                reply,
                &QueueApcReply {
                    handle,
                    self_: 0,
                    ..Default::default()
                },
            );
            reply.set_error(STATUS_SUCCESS);
        }
        Err(err) => write_err(reply, err),
    }
}

fn handle_get_apc_result(server: &mut StandaloneServer, tid: u32, req: &RawRequest, reply: &mut RawReply) {
    let body: GetApcResultRequest = decode_req(req);
    let Ok(pid) = current_pid(server, tid) else {
        write_err(reply, STATUS_INVALID_HANDLE);
        return;
    };
    let res = match server.procs.processes.get_mut(&pid) {
        Some(proc) => server.select.get_apc_result(
            body.handle,
            &mut server.store,
            &mut proc.handles,
            &mut server.sync,
        ),
        None => Err(STATUS_INVALID_HANDLE),
    };
    match res {
        Ok(result) => {
            encode_reply_into(
                reply,
                &GetApcResultReply {
                    result,
                    ..Default::default()
                },
            );
            reply.set_error(STATUS_SUCCESS);
        }
        Err(err) => write_err(reply, err),
    }
}

fn handle_registry_flush_key(server: &mut StandaloneServer, tid: u32, req: &RawRequest, reply: &mut RawReply) {
    let body: FlushKeyRequest = decode_req(req);
    let kid = match resolve_key_handle(server, tid, body.hkey, 0) {
        Ok(k) => k,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    match server.registry.flush_key_core(kid) {
        Ok((ts, total, branch_count, buf)) => {
            reply.fixed.fill(0);
            reply.data.clear();
            reply.write_i64(FLUSH_KEY_REPLY_TS_OFF, ts);
            reply.write_u32(FLUSH_KEY_REPLY_TOTAL_OFF, total);
            reply.write_i32(FLUSH_KEY_REPLY_BRANCH_COUNT_OFF, branch_count as i32);
            if total as usize > req.reply_max_size() as usize {
                reply.set_error(STATUS_BUFFER_TOO_SMALL);
                return;
            }
            if !buf.is_empty() {
                reply.set_data(buf);
            }
            reply.set_error(STATUS_SUCCESS);
        }
        Err(err) => write_err(reply, err),
    }
}

/// Dispatches a single Wine `v932` request into the Wave 3A standalone subsystems.
/// All `115` Wave 3A opcodes record `stats.record_rust(code)`; the `197` deferred/DEAD
/// opcodes return `STATUS_NOT_IMPLEMENTED`.
pub fn dispatch_request(
    server: &mut StandaloneServer,
    tid: u32,
    req: &RawRequest,
    reply: &mut RawReply,
) {
    let Some(code) = req.req_code() else {
        server.stats.record_proxied(req.req_code_raw());
        write_err(reply, STATUS_INVALID_PARAMETER);
        return;
    };

    match code {
        // --- Handle & Object Info (10) ---
        RequestCode::CloseHandle => {
            server.stats.record_rust(code);
            handle_close_handle(server, tid, req, reply);
        }
        RequestCode::SetHandleInfo => {
            server.stats.record_rust(code);
            handle_set_handle_info(server, tid, req, reply);
        }
        RequestCode::DupHandle => {
            server.stats.record_rust(code);
            handle_dup_handle(server, tid, req, reply);
        }
        RequestCode::CompareObjects => {
            server.stats.record_rust(code);
            handle_compare_objects(server, tid, req, reply);
        }
        RequestCode::SetObjectPermanence => {
            server.stats.record_rust(code);
            handle_set_object_permanence(server, tid, req, reply);
        }
        RequestCode::SetSecurityObject => {
            server.stats.record_rust(code);
            handle_set_security_object(server, tid, req, reply);
        }
        RequestCode::GetSecurityObject => {
            server.stats.record_rust(code);
            handle_get_security_object(server, tid, req, reply);
        }
        RequestCode::GetSystemHandles => {
            server.stats.record_rust(code);
            handle_get_system_handles(server, req, reply);
        }
        RequestCode::GetObjectInfo => {
            server.stats.record_rust(code);
            handle_get_object_info(server, tid, req, reply);
        }
        RequestCode::GetObjectName => {
            server.stats.record_rust(code);
            handle_get_object_name(server, tid, req, reply);
        }

        // --- Namespace (8) ---
        RequestCode::CreateDirectory => {
            server.stats.record_rust(code);
            let body: CreateDirectoryRequest = decode_req(req);
            match create_named_dir_or_symlink(server, tid, body.access, &req.data, false) {
                Ok((handle, status)) => {
                    encode_reply_into(
                        reply,
                        &CreateDirectoryReply {
                            handle,
                            ..Default::default()
                        },
                    );
                    reply.set_error(status);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::OpenDirectory => {
            server.stats.record_rust(code);
            let body: OpenDirectoryRequest = decode_req(req);
            match open_named_dir_or_symlink(
                server,
                tid,
                body.access,
                body.attributes,
                body.rootdir,
                &req.data,
                false,
            ) {
                Ok(handle) => {
                    encode_reply_into(
                        reply,
                        &OpenDirectoryReply {
                            handle,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::GetDirectoryEntries => {
            server.stats.record_rust(code);
            handle_get_directory_entries(server, tid, req, reply);
        }
        RequestCode::GetObjectType => {
            server.stats.record_rust(code);
            handle_get_object_type(server, tid, req, reply);
        }
        RequestCode::GetObjectTypes => {
            server.stats.record_rust(code);
            handle_get_object_types(server, req, reply);
        }
        RequestCode::CreateSymlink => {
            server.stats.record_rust(code);
            let body: CreateSymlinkRequest = decode_req(req);
            match create_named_dir_or_symlink(server, tid, body.access, &req.data, true) {
                Ok((handle, status)) => {
                    encode_reply_into(
                        reply,
                        &CreateSymlinkReply {
                            handle,
                            ..Default::default()
                        },
                    );
                    reply.set_error(status);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::OpenSymlink => {
            server.stats.record_rust(code);
            let body: OpenSymlinkRequest = decode_req(req);
            match open_named_dir_or_symlink(
                server,
                tid,
                body.access,
                body.attributes,
                body.rootdir,
                &req.data,
                true,
            ) {
                Ok(handle) => {
                    encode_reply_into(
                        reply,
                        &OpenSymlinkReply {
                            handle,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::QuerySymlink => {
            server.stats.record_rust(code);
            handle_query_symlink(server, tid, req, reply);
        }

        // --- Sync & Timer (22) ---
        RequestCode::CreateEvent => {
            server.stats.record_rust(code);
            let body: CreateEventRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let res = match server.procs.processes.get_mut(&pid) {
                Some(proc) => server.sync.create_event(
                    &mut server.store,
                    &server.ns,
                    &mut proc.handles,
                    body.access,
                    body.manual_reset != 0,
                    body.initial_state != 0,
                    &req.data,
                ),
                None => Err(STATUS_INVALID_HANDLE),
            };
            match res {
                Ok(out) => {
                    encode_reply_into(
                        reply,
                        &CreateEventReply {
                            handle: out.handle,
                            ..Default::default()
                        },
                    );
                    reply.set_error(out.status);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::EventOp => {
            server.stats.record_rust(code);
            let body: EventOpRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let Some(proc) = server.procs.processes.get(&pid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            if body.op == EVENT_OP_PULSE {
                // Match Wine C pulse_event: set signaled -> wake waiters -> reset signaled.
                match server
                    .sync
                    .event_op(&server.store, &proc.handles, body.handle, EVENT_OP_SET)
                {
                    Ok(out) => {
                        let wakeups = server.select.notify_object_signaled(
                            out.obj,
                            out.wake_count,
                            &server.store,
                            &mut server.sync,
                        );
                        let _ = server.sync.event_op(
                            &server.store,
                            &proc.handles,
                            body.handle,
                            EVENT_OP_RESET,
                        );
                        server.flush_wakeups(wakeups);
                        encode_reply_into(
                            reply,
                            &EventOpReply {
                                state: out.prev_state,
                                ..Default::default()
                            },
                        );
                        reply.set_error(STATUS_SUCCESS);
                    }
                    Err(err) => write_err(reply, err),
                }
            } else {
                match server
                    .sync
                    .event_op(&server.store, &proc.handles, body.handle, body.op)
                {
                    Ok(out) => {
                        let wakeups = if out.wake_count > 0 {
                            server.select.notify_object_signaled(
                                out.obj,
                                out.wake_count,
                                &server.store,
                                &mut server.sync,
                            )
                        } else {
                            Vec::new()
                        };
                        server.flush_wakeups(wakeups);
                        encode_reply_into(
                            reply,
                            &EventOpReply {
                                state: out.prev_state,
                                ..Default::default()
                            },
                        );
                        reply.set_error(STATUS_SUCCESS);
                    }
                    Err(err) => write_err(reply, err),
                }
            }
        }
        RequestCode::QueryEvent => {
            server.stats.record_rust(code);
            let body: QueryEventRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let res = match server.procs.get(pid) {
                Some(proc) => server.sync.query_event(&server.store, &proc.handles, body.handle),
                None => Err(STATUS_INVALID_HANDLE),
            };
            match res {
                Ok((manual_reset, state)) => {
                    encode_reply_into(
                        reply,
                        &QueryEventReply {
                            manual_reset: i32::from(manual_reset),
                            state: i32::from(state),
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::OpenEvent => {
            server.stats.record_rust(code);
            let body: OpenEventRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let name = decode_utf16_even(&req.data);
            let res = match server.procs.processes.get_mut(&pid) {
                Some(proc) => server.sync.open_event(
                    &mut server.store,
                    &server.ns,
                    &mut proc.handles,
                    body.access,
                    body.attributes,
                    body.rootdir,
                    &name,
                ),
                None => Err(STATUS_INVALID_HANDLE),
            };
            match res {
                Ok(handle) => {
                    encode_reply_into(
                        reply,
                        &OpenEventReply {
                            handle,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::CreateKeyedEvent => {
            server.stats.record_rust(code);
            let body: CreateKeyedEventRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let res = match server.procs.processes.get_mut(&pid) {
                Some(proc) => server.sync.create_keyed_event(
                    &mut server.store,
                    &server.ns,
                    &mut proc.handles,
                    body.access,
                    &req.data,
                ),
                None => Err(STATUS_INVALID_HANDLE),
            };
            match res {
                Ok(out) => {
                    encode_reply_into(
                        reply,
                        &CreateKeyedEventReply {
                            handle: out.handle,
                            ..Default::default()
                        },
                    );
                    reply.set_error(out.status);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::OpenKeyedEvent => {
            server.stats.record_rust(code);
            let body: OpenKeyedEventRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let name = decode_utf16_even(&req.data);
            let res = match server.procs.processes.get_mut(&pid) {
                Some(proc) => server.sync.open_keyed_event(
                    &mut server.store,
                    &server.ns,
                    &mut proc.handles,
                    body.access,
                    body.attributes,
                    body.rootdir,
                    &name,
                ),
                None => Err(STATUS_INVALID_HANDLE),
            };
            match res {
                Ok(handle) => {
                    encode_reply_into(
                        reply,
                        &OpenKeyedEventReply {
                            handle,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::CreateMutex => {
            server.stats.record_rust(code);
            let body: CreateMutexRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let res = match server.procs.processes.get_mut(&pid) {
                Some(proc) => server.sync.create_mutex(
                    &mut server.store,
                    &server.ns,
                    &mut proc.handles,
                    body.access,
                    body.owned != 0,
                    tid,
                    &req.data,
                ),
                None => Err(STATUS_INVALID_HANDLE),
            };
            match res {
                Ok(out) => {
                    encode_reply_into(
                        reply,
                        &CreateMutexReply {
                            handle: out.handle,
                            ..Default::default()
                        },
                    );
                    reply.set_error(out.status);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::ReleaseMutex => {
            server.stats.record_rust(code);
            let body: ReleaseMutexRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let Some(proc) = server.procs.get(pid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let out = server
                .sync
                .release_mutex(&server.store, &proc.handles, body.handle, tid);
            if let Some(wake_obj) = out.wake_obj
                && out.wake_count > 0
            {
                let wakeups = server.select.notify_object_signaled(
                    wake_obj,
                    out.wake_count,
                    &server.store,
                    &mut server.sync,
                );
                server.flush_wakeups(wakeups);
            }
            encode_reply_into(
                reply,
                &ReleaseMutexReply {
                    prev_count: out.prev_count,
                    ..Default::default()
                },
            );
            reply.set_error(out.status);
        }
        RequestCode::OpenMutex => {
            server.stats.record_rust(code);
            let body: OpenMutexRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let name = decode_utf16_even(&req.data);
            let res = match server.procs.processes.get_mut(&pid) {
                Some(proc) => server.sync.open_mutex(
                    &mut server.store,
                    &server.ns,
                    &mut proc.handles,
                    body.access,
                    body.attributes,
                    body.rootdir,
                    &name,
                ),
                None => Err(STATUS_INVALID_HANDLE),
            };
            match res {
                Ok(handle) => {
                    encode_reply_into(
                        reply,
                        &OpenMutexReply {
                            handle,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::QueryMutex => {
            server.stats.record_rust(code);
            let body: QueryMutexRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let res = match server.procs.get(pid) {
                Some(proc) => server.sync.query_mutex(&server.store, &proc.handles, body.handle, tid),
                None => Err(STATUS_INVALID_HANDLE),
            };
            match res {
                Ok((count, owned, abandoned)) => {
                    encode_reply_into(
                        reply,
                        &QueryMutexReply {
                            count,
                            owned: i32::from(owned),
                            abandoned: i32::from(abandoned),
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::CreateSemaphore => {
            server.stats.record_rust(code);
            let body: CreateSemaphoreRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let res = match server.procs.processes.get_mut(&pid) {
                Some(proc) => server.sync.create_semaphore(
                    &mut server.store,
                    &server.ns,
                    &mut proc.handles,
                    body.access,
                    body.initial,
                    body.max,
                    &req.data,
                ),
                None => Err(STATUS_INVALID_HANDLE),
            };
            match res {
                Ok(out) => {
                    encode_reply_into(
                        reply,
                        &CreateSemaphoreReply {
                            handle: out.handle,
                            ..Default::default()
                        },
                    );
                    reply.set_error(out.status);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::ReleaseSemaphore => {
            server.stats.record_rust(code);
            let body: ReleaseSemaphoreRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let Some(proc) = server.procs.get(pid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let out = server
                .sync
                .release_semaphore(&server.store, &proc.handles, body.handle, body.count);
            if let Some(wake_obj) = out.wake_obj
                && out.wake_count > 0
            {
                let wakeups = server.select.notify_object_signaled(
                    wake_obj,
                    out.wake_count,
                    &server.store,
                    &mut server.sync,
                );
                server.flush_wakeups(wakeups);
            }
            encode_reply_into(
                reply,
                &ReleaseSemaphoreReply {
                    prev_count: out.prev_count,
                    ..Default::default()
                },
            );
            reply.set_error(out.status);
        }
        RequestCode::QuerySemaphore => {
            server.stats.record_rust(code);
            let body: QuerySemaphoreRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let res = match server.procs.get(pid) {
                Some(proc) => server.sync.query_semaphore(&server.store, &proc.handles, body.handle),
                None => Err(STATUS_INVALID_HANDLE),
            };
            match res {
                Ok((current, max)) => {
                    encode_reply_into(
                        reply,
                        &QuerySemaphoreReply {
                            current,
                            max,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::OpenSemaphore => {
            server.stats.record_rust(code);
            let body: OpenSemaphoreRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let name = decode_utf16_even(&req.data);
            let res = match server.procs.processes.get_mut(&pid) {
                Some(proc) => server.sync.open_semaphore(
                    &mut server.store,
                    &server.ns,
                    &mut proc.handles,
                    body.access,
                    body.attributes,
                    body.rootdir,
                    &name,
                ),
                None => Err(STATUS_INVALID_HANDLE),
            };
            match res {
                Ok(handle) => {
                    encode_reply_into(
                        reply,
                        &OpenSemaphoreReply {
                            handle,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::CreateTimer => {
            server.stats.record_rust(code);
            let body: CreateTimerRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let res = match server.procs.processes.get_mut(&pid) {
                Some(proc) => server.sync.create_timer(
                    &mut server.store,
                    &server.ns,
                    &mut proc.handles,
                    body.access,
                    body.manual != 0,
                    &req.data,
                ),
                None => Err(STATUS_INVALID_HANDLE),
            };
            match res {
                Ok(out) => {
                    encode_reply_into(
                        reply,
                        &CreateTimerReply {
                            handle: out.handle,
                            ..Default::default()
                        },
                    );
                    reply.set_error(out.status);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::OpenTimer => {
            server.stats.record_rust(code);
            let body: OpenTimerRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let name = decode_utf16_even(&req.data);
            let res = match server.procs.processes.get_mut(&pid) {
                Some(proc) => server.sync.open_timer(
                    &mut server.store,
                    &server.ns,
                    &mut proc.handles,
                    body.access,
                    body.attributes,
                    body.rootdir,
                    &name,
                ),
                None => Err(STATUS_INVALID_HANDLE),
            };
            match res {
                Ok(handle) => {
                    encode_reply_into(
                        reply,
                        &OpenTimerReply {
                            handle,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::SetTimer => {
            server.stats.record_rust(code);
            let body: SetTimerRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let thr_obj = server.threads.get(tid).map(|t| t.obj);
            let now_mono_ticks = clock_monotonic_ns().div_euclid(100);
            let now_real_ticks = current_nt_time();
            let res = match server.procs.get(pid) {
                Some(proc) => server.sync.set_timer(
                    &server.store,
                    &proc.handles,
                    body.handle,
                    body.expire,
                    body.period.max(0) as u32,
                    body.callback,
                    body.arg,
                    tid,
                    thr_obj,
                    now_mono_ticks,
                    now_real_ticks,
                ),
                None => Err(STATUS_INVALID_HANDLE),
            };
            match res {
                Ok(out) => {
                    server.schedule_timer(out.obj, out.deadline_mono);
                    encode_reply_into(
                        reply,
                        &SetTimerReply {
                            signaled: i32::from(out.prev_signaled),
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::CancelTimer => {
            server.stats.record_rust(code);
            let body: CancelTimerRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let timer_obj = server
                .procs
                .get(pid)
                .and_then(|p| p.handles.get(body.handle).map(|e| e.obj));
            let res = match server.procs.get(pid) {
                Some(proc) => server.sync.cancel_timer(&server.store, &proc.handles, body.handle),
                None => Err(STATUS_INVALID_HANDLE),
            };
            match res {
                Ok(signaled) => {
                    if let Some(obj) = timer_obj {
                        server.cancel_timer_schedule(obj);
                    }
                    encode_reply_into(
                        reply,
                        &CancelTimerReply {
                            signaled: i32::from(signaled),
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::GetTimerInfo => {
            server.stats.record_rust(code);
            let body: GetTimerInfoRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let res = match server.procs.get(pid) {
                Some(proc) => server.sync.get_timer_info(&server.store, &proc.handles, body.handle),
                None => Err(STATUS_INVALID_HANDLE),
            };
            match res {
                Ok((when, signaled)) => {
                    encode_reply_into(
                        reply,
                        &GetTimerInfoReply {
                            when,
                            signaled: i32::from(signaled),
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::GetInprocSyncFd => {
            server.stats.record_rust(code);
            handle_get_inproc_sync_fd(server, tid, req, reply);
        }
        RequestCode::GetInprocAlertFd => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                thread::handle_get_inproc_alert_fd(
                    &server.procs,
                    &server.threads,
                    &mut server.sync,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::FsyncFreeShmIdx => {
            server.stats.record_rust(code);
            let body: FsyncFreeShmIdxRequest = decode_req(req);
            let status = match current_pid(server, tid) {
                Ok(pid) => server.sync.fsync_free_shm_idx(body.shm_idx, pid),
                Err(err) => err,
            };
            write_err(reply, status);
        }

        // --- Thread, Select & APC (14) ---
        RequestCode::NewThread => {
            server.stats.record_rust(code);
            let (r, wakeups) = thread::handle_new_thread(
                &mut server.procs,
                &mut server.threads,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.tokens,
                &mut server.completions,
                tid,
                req,
            );
            server.flush_wakeups(wakeups);
            assign_reply(reply, r);
        }
        RequestCode::InitFirstThread => {
            server.stats.record_rust(code);
            let r = thread::handle_init_first_thread(
                &mut server.procs,
                &mut server.threads,
                &server.store,
                &server.sync,
                tid,
                server.registry.prefix_type(),
                req,
            );
            assign_reply(reply, r);
        }
        RequestCode::InitThread => {
            server.stats.record_rust(code);
            let r = thread::handle_init_thread(
                &mut server.procs,
                &mut server.threads,
                &server.select,
                tid,
                req,
            );
            assign_reply(reply, r);
        }
        RequestCode::TerminateThread => {
            server.stats.record_rust(code);
            let before_pids = server.live_process_set();
            let before_keys = server.snapshot_process_key_handles();
            let (r, wakeups) = thread::handle_terminate_thread(
                &mut server.procs,
                &mut server.threads,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.tokens,
                &mut server.completions,
                tid,
                req,
            );
            server.flush_wakeups(wakeups);
            server.reconcile_exited_processes(&before_keys, &before_pids);
            assign_reply(reply, r);
        }
        RequestCode::GetThreadInfo => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                thread::handle_get_thread_info(&server.procs, &server.threads, &server.store, tid, req),
            );
        }
        RequestCode::GetThreadTimes => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                thread::handle_get_thread_times(&server.procs, &server.threads, &server.store, tid, req),
            );
        }
        RequestCode::SetThreadInfo => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                thread::handle_set_thread_info(
                    &mut server.procs,
                    &mut server.threads,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    &mut server.tokens,
                    &mut server.completions,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::SuspendThread => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                thread::handle_suspend_thread(
                    &server.procs,
                    &mut server.threads,
                    &server.store,
                    &mut server.select,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::ResumeThread => {
            server.stats.record_rust(code);
            let (r, wakeups) = thread::handle_resume_thread(
                &server.procs,
                &mut server.threads,
                &server.store,
                &mut server.sync,
                &mut server.select,
                tid,
                req,
            );
            server.flush_wakeups(wakeups);
            assign_reply(reply, r);
        }
        RequestCode::QueueApc => {
            server.stats.record_rust(code);
            handle_queue_apc(server, tid, req, reply);
        }
        RequestCode::GetApcResult => {
            server.stats.record_rust(code);
            handle_get_apc_result(server, tid, req, reply);
        }
        RequestCode::OpenThread => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                thread::handle_open_thread(&mut server.procs, &server.threads, &mut server.store, tid, req),
            );
        }
        RequestCode::Select => {
            server.stats.record_rust(code);
            handle_select(server, tid, req, reply);
        }
        RequestCode::GetNextThread => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                thread::handle_get_next_thread(
                    &mut server.procs,
                    &server.threads,
                    &mut server.store,
                    tid,
                    req,
                ),
            );
        }

        // --- Process & Job (26) ---
        RequestCode::NewProcess => {
            server.stats.record_rust(code);
            let (r, wakeups) = process::handle_new_process(
                &mut server.procs,
                &mut server.threads,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.tokens,
                &mut server.completions,
                tid,
                req,
            );
            if r.error() == STATUS_SUCCESS {
                let child_pid = r.read_u32(crate::protocol::NEW_PROCESS_REPLY_PID_OFF);
                let inherited_keys: Vec<KeyId> = server
                    .procs
                    .get(child_pid)
                    .map(|p| {
                        p.handles
                            .entries()
                            .filter_map(|(_, e)| match server.store.get(e.obj).map(|h| &h.kind) {
                                Some(ObjectKind::Key(kid)) => Some(*kid),
                                _ => None,
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                for kid in inherited_keys {
                    server.registry.inc_key_handle_count(kid);
                }
            }
            server.flush_wakeups(wakeups);
            assign_reply(reply, r);
        }
        RequestCode::GetNewProcessInfo => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                process::handle_get_new_process_info(
                    &server.procs,
                    &server.threads,
                    &server.store,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::GetStartupInfo => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                process::handle_get_startup_info(
                    &mut server.procs,
                    &server.threads,
                    &server.store,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::InitProcessDone => {
            server.stats.record_rust(code);
            let (r, wakeups) = process::handle_init_process_done(
                &mut server.procs,
                &mut server.threads,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.tokens,
                &mut server.completions,
                tid,
                req,
            );
            server.flush_wakeups(wakeups);
            assign_reply(reply, r);
        }
        RequestCode::TerminateProcess => {
            server.stats.record_rust(code);
            let before_pids = server.live_process_set();
            let before_keys = server.snapshot_process_key_handles();
            let (r, wakeups) = process::handle_terminate_process(
                &mut server.procs,
                &mut server.threads,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.tokens,
                &mut server.completions,
                tid,
                req,
            );
            server.flush_wakeups(wakeups);
            server.reconcile_exited_processes(&before_keys, &before_pids);
            assign_reply(reply, r);
        }
        RequestCode::GetProcessInfo => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                process::handle_get_process_info(&server.procs, &server.threads, &server.store, tid, req),
            );
        }
        RequestCode::GetProcessDebugInfo => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                process::handle_get_process_debug_info(
                    &server.procs,
                    &server.threads,
                    &server.store,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::GetProcessImageName => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                process::handle_get_process_image_name(
                    &server.procs,
                    &server.threads,
                    &server.store,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::GetProcessVmCounters => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                process::handle_get_process_vm_counters(
                    &server.procs,
                    &server.threads,
                    &server.store,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::SetProcessInfo => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                process::handle_set_process_info(
                    &mut server.procs,
                    &mut server.threads,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    &mut server.tokens,
                    &mut server.completions,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::OpenProcess => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                process::handle_open_process(
                    &mut server.procs,
                    &server.threads,
                    &mut server.store,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::ListProcesses => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                process::handle_list_processes(&server.procs, &server.threads, req),
            );
        }
        RequestCode::GetProcessIdleEvent => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                process::handle_get_process_idle_event(
                    &mut server.procs,
                    &server.threads,
                    &mut server.store,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::MakeProcessSystem => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                process::handle_make_process_system(
                    &mut server.procs,
                    &server.threads,
                    &mut server.store,
                    &mut server.sync,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::GrantProcessAdminToken => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                process::handle_grant_process_admin_token(
                    &mut server.procs,
                    &mut server.threads,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    &mut server.tokens,
                    &mut server.completions,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::CreateJob => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                process::handle_create_job(
                    &mut server.procs,
                    &mut server.threads,
                    &mut server.store,
                    &server.ns,
                    &mut server.sync,
                    &mut server.select,
                    &mut server.tokens,
                    &mut server.completions,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::OpenJob => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                process::handle_open_job(
                    &mut server.procs,
                    &server.threads,
                    &mut server.store,
                    &server.ns,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::AssignJob => {
            server.stats.record_rust(code);
            let (r, wakeups) = process::handle_assign_job(
                &mut server.procs,
                &mut server.threads,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.tokens,
                &mut server.completions,
                tid,
                req,
            );
            server.flush_wakeups(wakeups);
            assign_reply(reply, r);
        }
        RequestCode::ProcessInJob => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                process::handle_process_in_job(&server.procs, &server.threads, &server.store, tid, req),
            );
        }
        RequestCode::SetJobLimits => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                process::handle_set_job_limits(
                    &mut server.procs,
                    &server.threads,
                    &server.store,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::SetJobCompletionPort => {
            server.stats.record_rust(code);
            let (r, wakeups) = process::handle_set_job_completion_port(
                &mut server.procs,
                &mut server.threads,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.tokens,
                &mut server.completions,
                tid,
                req,
            );
            server.flush_wakeups(wakeups);
            assign_reply(reply, r);
        }
        RequestCode::GetJobInfo => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                process::handle_get_job_info(&server.procs, &server.threads, &server.store, tid, req),
            );
        }
        RequestCode::TerminateJob => {
            server.stats.record_rust(code);
            let before_pids = server.live_process_set();
            let before_keys = server.snapshot_process_key_handles();
            let (r, wakeups) = process::handle_terminate_job(
                &mut server.procs,
                &mut server.threads,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.tokens,
                &mut server.completions,
                tid,
                req,
            );
            server.flush_wakeups(wakeups);
            server.reconcile_exited_processes(&before_keys, &before_pids);
            assign_reply(reply, r);
        }
        RequestCode::SuspendProcess => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                process::handle_suspend_process(
                    &mut server.procs,
                    &mut server.threads,
                    &server.store,
                    &mut server.select,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::ResumeProcess => {
            server.stats.record_rust(code);
            let (r, wakeups) = process::handle_resume_process(
                &mut server.procs,
                &mut server.threads,
                &server.store,
                &mut server.sync,
                &mut server.select,
                tid,
                req,
            );
            server.flush_wakeups(wakeups);
            assign_reply(reply, r);
        }
        RequestCode::GetNextProcess => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                process::handle_get_next_process(
                    &mut server.procs,
                    &server.threads,
                    &mut server.store,
                    tid,
                    req,
                ),
            );
        }

        // --- Registry (14) ---
        RequestCode::CreateKey => {
            server.stats.record_rust(code);
            let body: CreateKeyRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let (attr, sd, name_bytes, after_data) = match parse_object_attributes(&req.data) {
                Ok(parts) => parts,
                Err(status) => {
                    write_err(reply, status);
                    return;
                }
            };
            let parent_key = if attr.rootdir != 0 {
                match resolve_key_handle(server, tid, attr.rootdir, 0) {
                    Ok(k) => Some(k),
                    Err(err) => {
                        write_err(reply, err);
                        return;
                    }
                }
            } else {
                None
            };
            let name = bytes_to_utf16(name_bytes);
            let wow64 = current_is_wow64(server, pid);
            match server.registry.create_key_core_with_notifies(
                parent_key,
                &name,
                after_data,
                sd,
                body.access,
                body.options,
                attr.attributes,
                wow64,
            ) {
                Ok((key_id, status, notifies)) => {
                    match alloc_key_handle_for_pid(server, pid, key_id, body.access, attr.attributes)
                    {
                        Ok(hkey) => {
                            server.fire_registry_notifies(notifies);
                            encode_reply_into(
                                reply,
                                &CreateKeyReply {
                                    hkey,
                                    ..Default::default()
                                },
                            );
                            reply.set_error(status);
                        }
                        Err(err) => write_err(reply, err),
                    }
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::OpenKey => {
            server.stats.record_rust(code);
            let body: OpenKeyRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let parent_key = if body.parent != 0 {
                match resolve_key_handle(server, tid, body.parent, 0) {
                    Ok(k) => Some(k),
                    Err(err) => {
                        write_err(reply, err);
                        return;
                    }
                }
            } else {
                None
            };
            let name = bytes_to_utf16(&req.data);
            let wow64 = current_is_wow64(server, pid);
            match server
                .registry
                .open_key_core(parent_key, &name, body.access, body.attributes, wow64)
            {
                Ok(key_id) => match alloc_key_handle_for_pid(server, pid, key_id, body.access, body.attributes) {
                    Ok(hkey) => {
                        let status = if (server.registry.node(key_id).flags & KEY_PREDEF) != 0 {
                            STATUS_PREDEFINED_HANDLE
                        } else {
                            STATUS_SUCCESS
                        };
                        encode_reply_into(
                            reply,
                            &OpenKeyReply {
                                hkey,
                                ..Default::default()
                            },
                        );
                        reply.set_error(status);
                    }
                    Err(err) => write_err(reply, err),
                },
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::DeleteKey => {
            server.stats.record_rust(code);
            let _body: DeleteKeyRequest = decode_req(req);
            let hkey = req.read_u32(DELETE_KEY_REQ_HKEY_OFF);
            let kid = match resolve_key_handle(server, tid, hkey, DELETE) {
                Ok(k) => k,
                Err(err) => {
                    write_err(reply, err);
                    return;
                }
            };
            match server.registry.delete_key_core(kid) {
                Ok(notifies) => {
                    server.fire_registry_notifies(notifies);
                    reply.fixed.fill(0);
                    reply.data.clear();
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::FlushKey => {
            server.stats.record_rust(code);
            handle_registry_flush_key(server, tid, req, reply);
        }
        RequestCode::FlushKeyDone => {
            server.stats.record_rust(code);
            let body: FlushKeyDoneRequest = decode_req(req);
            if body.branch < 0 {
                write_err(reply, STATUS_INVALID_PARAMETER);
            } else {
                match server
                    .registry
                    .flush_key_done_core(body.timestamp_counter, body.branch as u32)
                {
                    Ok(()) => write_err(reply, STATUS_SUCCESS),
                    Err(err) => write_err(reply, err),
                }
            }
        }
        RequestCode::EnumKey => {
            server.stats.record_rust(code);
            let body: EnumKeyRequest = decode_req(req);
            let hkey = req.read_u32(ENUM_KEY_REQ_HKEY_OFF);
            let required = if body.index == -1 { 0 } else { KEY_ENUMERATE_SUB_KEYS };
            match resolve_key_handle(server, tid, hkey, required) {
                Ok(kid) => assign_reply(
                    reply,
                    server
                        .registry
                        .enum_key_core(kid, body.index, body.info_class, req.reply_max_size() as usize),
                ),
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::SetKeyValue => {
            server.stats.record_rust(code);
            let body: SetKeyValueRequest = decode_req(req);
            let namelen = body.namelen as usize;
            if namelen > req.data.len() {
                write_err(reply, STATUS_INVALID_PARAMETER);
                return;
            }
            let kid = match resolve_key_handle(server, tid, body.hkey, KEY_SET_VALUE) {
                Ok(k) => k,
                Err(err) => {
                    write_err(reply, err);
                    return;
                }
            };
            let name = bytes_to_utf16(&req.data[..namelen & !1]);
            let val_data = &req.data[namelen..];
            match server
                .registry
                .set_value_core(kid, &name, body.r#type as u32, val_data)
            {
                Ok(notifies) => {
                    server.fire_registry_notifies(notifies);
                    write_err(reply, STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::GetKeyValue => {
            server.stats.record_rust(code);
            let body: GetKeyValueRequest = decode_req(req);
            match resolve_key_handle(server, tid, body.hkey, KEY_QUERY_VALUE) {
                Ok(kid) => {
                    let name = bytes_to_utf16(&req.data);
                    assign_reply(
                        reply,
                        server
                            .registry
                            .get_value_core(kid, &name, req.reply_max_size() as usize),
                    );
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::EnumKeyValue => {
            server.stats.record_rust(code);
            let body: EnumKeyValueRequest = decode_req(req);
            let hkey = req.read_u32(ENUM_KEY_VALUE_REQ_HKEY_OFF);
            match resolve_key_handle(server, tid, hkey, KEY_QUERY_VALUE) {
                Ok(kid) => assign_reply(
                    reply,
                    server.registry.enum_value_core(
                        kid,
                        body.index,
                        body.info_class,
                        req.reply_max_size() as usize,
                    ),
                ),
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::DeleteKeyValue => {
            server.stats.record_rust(code);
            let _body: DeleteKeyValueRequest = decode_req(req);
            let hkey = req.read_u32(DELETE_KEY_VALUE_REQ_HKEY_OFF);
            let kid = match resolve_key_handle(server, tid, hkey, KEY_SET_VALUE) {
                Ok(k) => k,
                Err(err) => {
                    write_err(reply, err);
                    return;
                }
            };
            let name = bytes_to_utf16(&req.data);
            match server.registry.delete_value_core(kid, &name) {
                Ok(notifies) => {
                    server.fire_registry_notifies(notifies);
                    write_err(reply, STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::UnloadRegistry => {
            server.stats.record_rust(code);
            let body: UnloadRegistryRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let parent_key = if body.parent != 0 {
                match resolve_key_handle(server, tid, body.parent, 0) {
                    Ok(k) => Some(k),
                    Err(err) => {
                        write_err(reply, err);
                        return;
                    }
                }
            } else {
                None
            };
            let name = bytes_to_utf16(&req.data);
            let wow64 = current_is_wow64(server, pid);
            match server
                .registry
                .open_key_core(parent_key, &name, 0, body.attributes, wow64)
                .and_then(|kid| server.registry.unload_registry_core(kid))
            {
                Ok(()) => write_err(reply, STATUS_SUCCESS),
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::SaveRegistry => {
            server.stats.record_rust(code);
            let body: SaveRegistryRequest = decode_req(req);
            match resolve_key_handle(server, tid, body.hkey, 0) {
                Ok(kid) => assign_reply(
                    reply,
                    server
                        .registry
                        .save_registry_core(kid, req.reply_max_size() as usize),
                ),
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::SetRegistryNotification => {
            server.stats.record_rust(code);
            let body: SetRegistryNotificationRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let kid = match resolve_key_handle(server, tid, body.hkey, KEY_NOTIFY) {
                Ok(k) => k,
                Err(err) => {
                    write_err(reply, err);
                    return;
                }
            };
            let (ev_obj, ev_access) = match resolve_handle(&server.procs, &server.threads, tid, body.event) {
                Ok(v) => v,
                Err(err) => {
                    write_err(reply, err);
                    return;
                }
            };
            if !matches!(
                server.store.get(ev_obj).map(|h| &h.kind),
                Some(ObjectKind::Event(_))
            ) {
                write_err(reply, STATUS_OBJECT_TYPE_MISMATCH);
                return;
            }
            if (ev_access & SYNCHRONIZE) == 0 {
                write_err(reply, STATUS_ACCESS_DENIED);
                return;
            }
            match server.registry.set_notify_core(
                kid,
                pid as u64,
                encode_obj_token(ev_obj),
                body.subtree != 0,
                body.filter,
            ) {
                Ok(()) => {
                    server.sync.reset_event_object(&server.store, ev_obj);
                    write_err(reply, STATUS_PENDING);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::RenameKey => {
            server.stats.record_rust(code);
            let body: RenameKeyRequest = decode_req(req);
            let kid = match resolve_key_handle(server, tid, body.hkey, KEY_WRITE) {
                Ok(k) => k,
                Err(err) => {
                    write_err(reply, err);
                    return;
                }
            };
            let new_name = bytes_to_utf16(&req.data);
            match server.registry.rename_key_core(kid, &new_name) {
                Ok(notifies) => {
                    server.fire_registry_notifies(notifies);
                    write_err(reply, STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }

        // --- Token & LUID (15) ---
        RequestCode::CreateToken => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let Some(proc) = server.procs.processes.get_mut(&pid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server
                    .tokens
                    .handle_create_token(&mut server.store, &mut proc.handles, req),
            );
        }
        RequestCode::OpenToken => {
            server.stats.record_rust(code);
            let body: OpenTokenRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let target_token = resolve_handle(&server.procs, &server.threads, tid, body.handle).and_then(
                |(obj, _access)| {
                    if (body.flags & OPEN_TOKEN_THREAD) != 0 {
                        match server.store.get(obj).map(|h| &h.kind) {
                            Some(ObjectKind::Thread(t_id)) => {
                                Ok(server.threads.get(*t_id).and_then(|t| t.token))
                            }
                            _ => Err(STATUS_OBJECT_TYPE_MISMATCH),
                        }
                    } else {
                        match server.store.get(obj).map(|h| &h.kind) {
                            Some(ObjectKind::Process(p_id)) => {
                                Ok(server.procs.get(*p_id).and_then(|p| p.token))
                            }
                            _ => Err(STATUS_OBJECT_TYPE_MISMATCH),
                        }
                    }
                },
            );
            let Some(proc) = server.procs.processes.get_mut(&pid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server
                    .tokens
                    .handle_open_token(&mut server.store, &mut proc.handles, req, target_token),
            );
        }
        RequestCode::AdjustTokenPrivileges => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let Some(proc) = server.procs.get(pid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server
                    .tokens
                    .handle_adjust_token_privileges(&server.store, &proc.handles, req),
            );
        }
        RequestCode::GetTokenPrivileges => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let Some(proc) = server.procs.get(pid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server
                    .tokens
                    .handle_get_token_privileges(&server.store, &proc.handles, req),
            );
        }
        RequestCode::CheckTokenPrivileges => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let Some(proc) = server.procs.get(pid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server
                    .tokens
                    .handle_check_token_privileges(&server.store, &proc.handles, req),
            );
        }
        RequestCode::DuplicateToken => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let Some(proc) = server.procs.processes.get_mut(&pid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server
                    .tokens
                    .handle_duplicate_token(&mut server.store, &mut proc.handles, req),
            );
        }
        RequestCode::FilterToken => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let Some(proc) = server.procs.processes.get_mut(&pid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server
                    .tokens
                    .handle_filter_token(&mut server.store, &mut proc.handles, req),
            );
        }
        RequestCode::AccessCheck => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let Some(proc) = server.procs.get(pid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server
                    .tokens
                    .handle_access_check(&server.store, &proc.handles, req),
            );
        }
        RequestCode::GetTokenSid => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let Some(proc) = server.procs.get(pid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server
                    .tokens
                    .handle_get_token_sid(&server.store, &proc.handles, req),
            );
        }
        RequestCode::GetTokenGroups => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let Some(proc) = server.procs.get(pid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server
                    .tokens
                    .handle_get_token_groups(&server.store, &proc.handles, req),
            );
        }
        RequestCode::GetTokenDefaultDacl => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let Some(proc) = server.procs.get(pid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server
                    .tokens
                    .handle_get_token_default_dacl(&server.store, &proc.handles, req),
            );
        }
        RequestCode::SetTokenDefaultDacl => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let Some(proc) = server.procs.get(pid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server
                    .tokens
                    .handle_set_token_default_dacl(&server.store, &proc.handles, req),
            );
        }
        RequestCode::AllocateLocallyUniqueId => {
            server.stats.record_rust(code);
            assign_reply(reply, server.tokens.handle_allocate_locally_unique_id(req));
        }
        RequestCode::GetTokenInfo => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let Some(proc) = server.procs.get(pid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server
                    .tokens
                    .handle_get_token_info(&server.store, &proc.handles, req),
            );
        }
        RequestCode::CreateLinkedToken => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let Some(proc) = server.procs.processes.get_mut(&pid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server
                    .tokens
                    .handle_create_linked_token(&mut server.store, &mut proc.handles, req),
            );
        }

        // --- Atom (6) ---
        RequestCode::AddAtom => {
            server.stats.record_rust(code);
            assign_reply(reply, server.atoms.handle_add_atom(req));
        }
        RequestCode::DeleteAtom => {
            server.stats.record_rust(code);
            assign_reply(reply, server.atoms.handle_delete_atom(req));
        }
        RequestCode::FindAtom => {
            server.stats.record_rust(code);
            assign_reply(reply, server.atoms.handle_find_atom(req));
        }
        RequestCode::GetAtomInformation => {
            server.stats.record_rust(code);
            assign_reply(reply, server.atoms.handle_get_atom_information(req));
        }
        RequestCode::AddUserAtom => {
            server.stats.record_rust(code);
            assign_reply(reply, server.atoms.handle_add_user_atom(req));
        }
        RequestCode::GetUserAtomName => {
            server.stats.record_rust(code);
            assign_reply(reply, server.atoms.handle_get_user_atom_name(req));
        }

        // --- Deferred to Wave 3B (80) / Wave 3C (105) / DEAD (12) = 197 opcodes ---
        _ => {
            server.stats.record_proxied(code as i32);
            if server.config.debug_level > 0 {
                eprintln!(
                    "wineserver-rs: tid={tid:04x} unimplemented opcode {} ({})",
                    code as i32,
                    code.name()
                );
            }
            write_err(reply, STATUS_NOT_IMPLEMENTED);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{REQ_NB_REQUESTS, RawReply, RawRequest, RequestCode, STATUS_NOT_IMPLEMENTED};
    use crate::standalone::StandaloneServer;

    #[test]
    fn dispatch_covers_all_312_opcodes_without_panic() {
        let mut server = StandaloneServer::new_for_test();
        let tid = server.spawn_test_thread();
        let mut handled = 0usize;
        let mut not_implemented = 0usize;

        for raw_code in 0..REQ_NB_REQUESTS as i32 {
            let code = RequestCode::from_i32(raw_code).expect("valid opcode");
            let mut req = RawRequest::zeroed();
            req.write_i32(0, raw_code);
            let mut reply = RawReply::zeroed();
            let before_rust = server.stats.total_rust_handled();
            dispatch_request(&mut server, tid, &req, &mut reply);
            if server.stats.total_rust_handled() == before_rust + 1 {
                handled += 1;
            } else {
                assert_eq!(
                    reply.error(),
                    STATUS_NOT_IMPLEMENTED,
                    "unhandled opcode {} ({}) must return STATUS_NOT_IMPLEMENTED",
                    raw_code,
                    code.name()
                );
                not_implemented += 1;
            }
        }

        assert_eq!(handled, 115, "expected 115 Wave 3A handled opcodes");
        assert_eq!(not_implemented, 197, "expected 197 deferred/DEAD opcodes");
        assert_eq!(server.stats.total_rust_handled(), 115);
    }

    fn make_req<T: Copy>(code: RequestCode, body: &T, data: Vec<u8>, reply_max: u32) -> RawRequest {
        let mut req = RawRequest::zeroed();
        let sz = core::mem::size_of::<T>();
        unsafe {
            core::ptr::copy_nonoverlapping(
                (body as *const T).cast::<u8>(),
                req.fixed.as_mut_ptr(),
                sz,
            );
        }
        req.write_i32(0, code as i32);
        req.write_u32(4, data.len() as u32);
        req.write_u32(8, reply_max);
        req.data = data;
        req
    }

    fn make_obj_attr(rootdir: u32, attributes: u32, name: &str) -> Vec<u8> {
        let name_b = utf16_to_bytes(&crate::registry::ascii_to_utf16(name));
        let mut out = Vec::with_capacity(16 + name_b.len());
        out.extend_from_slice(&rootdir.to_ne_bytes());
        out.extend_from_slice(&attributes.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(&(name_b.len() as u32).to_ne_bytes());
        out.extend_from_slice(&name_b);
        out
    }

    #[test]
    fn object_type_info_header_is_44_bytes_and_checks_buffer_size() {
        assert_eq!(OBJECT_TYPE_INFO_HEADER_SIZE, 44);
        let mut server = StandaloneServer::new_for_test();
        let tid = server.spawn_test_thread();
        let mut reply = RawReply::zeroed();

        let ev_req = make_req(
            RequestCode::CreateEvent,
            &CreateEventRequest {
                access: 0x001F_0003,
                manual_reset: 1,
                initial_state: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &ev_req, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let ev_handle = decode_req::<CreateEventReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .handle;

        let ev_exact = 44 + "Event".len() * 2;
        let t_short = make_req(
            RequestCode::GetObjectType,
            &GetObjectTypeRequest {
                handle: ev_handle,
                ..Default::default()
            },
            Vec::new(),
            (ev_exact - 1) as u32,
        );
        dispatch_request(&mut server, tid, &t_short, &mut reply);
        assert_eq!(reply.error(), STATUS_BUFFER_OVERFLOW);

        let t_exact = make_req(
            RequestCode::GetObjectType,
            &GetObjectTypeRequest {
                handle: ev_handle,
                ..Default::default()
            },
            Vec::new(),
            ev_exact as u32,
        );
        dispatch_request(&mut server, tid, &t_exact, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        assert_eq!(reply.data.len(), ev_exact);

        let all_exact: usize = server
            .store
            .all_types()
            .iter()
            .map(|ti| 44 + (((ti.type_id.name().len() * 2) + 3) & !3))
            .sum();
        let ts_short = make_req(
            RequestCode::GetObjectTypes,
            &crate::protocol::GetObjectTypesRequest::default(),
            Vec::new(),
            (all_exact - 1) as u32,
        );
        dispatch_request(&mut server, tid, &ts_short, &mut reply);
        assert_eq!(reply.error(), STATUS_BUFFER_OVERFLOW);

        let ts_exact = make_req(
            RequestCode::GetObjectTypes,
            &crate::protocol::GetObjectTypesRequest::default(),
            Vec::new(),
            all_exact as u32,
        );
        dispatch_request(&mut server, tid, &ts_exact, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        assert_eq!(reply.data.len(), all_exact);
    }

    #[test]
    fn registry_access_checks_notify_pending_reset_and_predef_open() {
        let mut server = StandaloneServer::new_for_test();
        let tid = server.spawn_test_thread();
        let mut reply = RawReply::zeroed();

        // Create key with KEY_ALL_ACCESS.
        let ck = make_req(
            RequestCode::CreateKey,
            &CreateKeyRequest {
                access: crate::protocol::KEY_ALL_ACCESS,
                options: 0,
                ..Default::default()
            },
            make_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\REGISTRY\Machine\TestT8"),
            0,
        );
        dispatch_request(&mut server, tid, &ck, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let hkey_all = decode_req::<CreateKeyReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .hkey;

        // Create initially signaled manual-reset event.
        let ev_req = make_req(
            RequestCode::CreateEvent,
            &CreateEventRequest {
                access: 0x001F_0003,
                manual_reset: 1,
                initial_state: 1,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &ev_req, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let ev_all = decode_req::<CreateEventReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .handle;

        // Arm registry notification -> resets event and returns STATUS_PENDING.
        let sn = make_req(
            RequestCode::SetRegistryNotification,
            &SetRegistryNotificationRequest {
                hkey: hkey_all,
                event: ev_all,
                subtree: 0,
                filter: crate::protocol::REG_NOTIFY_CHANGE_LAST_SET,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &sn, &mut reply);
        assert_eq!(reply.error(), STATUS_PENDING);

        let qe = make_req(
            RequestCode::QueryEvent,
            &QueryEventRequest {
                handle: ev_all,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &qe, &mut reply);
        assert_eq!(
            decode_req::<QueryEventReply>(&RawRequest {
                fixed: reply.fixed,
                data: Vec::new(),
            })
            .state,
            0
        );

        // Mutating key signals event again.
        let val_name = utf16_to_bytes(&crate::registry::ascii_to_utf16("Foo"));
        let mut sv_data = val_name.clone();
        sv_data.extend_from_slice(&42u32.to_le_bytes());
        let sv = make_req(
            RequestCode::SetKeyValue,
            &SetKeyValueRequest {
                hkey: hkey_all,
                r#type: crate::protocol::REG_DWORD as i32,
                namelen: val_name.len() as u32,
                ..Default::default()
            },
            sv_data.clone(),
            0,
        );
        dispatch_request(&mut server, tid, &sv, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        dispatch_request(&mut server, tid, &qe, &mut reply);
        assert_eq!(
            decode_req::<QueryEventReply>(&RawRequest {
                fixed: reply.fixed,
                data: Vec::new(),
            })
            .state,
            1
        );

        // Open key with KEY_QUERY_VALUE only and verify access enforcement.
        let ok_ro = make_req(
            RequestCode::OpenKey,
            &OpenKeyRequest {
                parent: 0,
                access: KEY_QUERY_VALUE,
                attributes: OBJ_CASE_INSENSITIVE,
                ..Default::default()
            },
            utf16_to_bytes(&crate::registry::ascii_to_utf16(r"\REGISTRY\Machine\TestT8")),
            0,
        );
        dispatch_request(&mut server, tid, &ok_ro, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let hkey_ro = decode_req::<OpenKeyReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .hkey;

        let sv_ro = make_req(
            RequestCode::SetKeyValue,
            &SetKeyValueRequest {
                hkey: hkey_ro,
                r#type: crate::protocol::REG_DWORD as i32,
                namelen: val_name.len() as u32,
                ..Default::default()
            },
            sv_data,
            0,
        );
        dispatch_request(&mut server, tid, &sv_ro, &mut reply);
        assert_eq!(reply.error(), STATUS_ACCESS_DENIED);

        let dv_ro = make_req(
            RequestCode::DeleteKeyValue,
            &DeleteKeyValueRequest {
                hkey: hkey_ro,
                ..Default::default()
            },
            val_name.clone(),
            0,
        );
        dispatch_request(&mut server, tid, &dv_ro, &mut reply);
        assert_eq!(reply.error(), STATUS_ACCESS_DENIED);

        let dk_ro = make_req(
            RequestCode::DeleteKey,
            &DeleteKeyRequest {
                hkey: hkey_ro,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &dk_ro, &mut reply);
        assert_eq!(reply.error(), STATUS_ACCESS_DENIED);

        let rk_ro = make_req(
            RequestCode::RenameKey,
            &RenameKeyRequest {
                hkey: hkey_ro,
                ..Default::default()
            },
            utf16_to_bytes(&crate::registry::ascii_to_utf16("Renamed")),
            0,
        );
        dispatch_request(&mut server, tid, &rk_ro, &mut reply);
        assert_eq!(reply.error(), STATUS_ACCESS_DENIED);

        let ek_sub = make_req(
            RequestCode::EnumKey,
            &EnumKeyRequest {
                hkey: hkey_ro,
                index: 0,
                info_class: 0,
                ..Default::default()
            },
            Vec::new(),
            64,
        );
        dispatch_request(&mut server, tid, &ek_sub, &mut reply);
        assert_eq!(reply.error(), STATUS_ACCESS_DENIED);

        let ek_self = make_req(
            RequestCode::EnumKey,
            &EnumKeyRequest {
                hkey: hkey_ro,
                index: -1,
                info_class: crate::protocol::KEY_BASIC_INFO,
                ..Default::default()
            },
            Vec::new(),
            128,
        );
        dispatch_request(&mut server, tid, &ek_self, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);

        let gv_ro = make_req(
            RequestCode::GetKeyValue,
            &GetKeyValueRequest {
                hkey: hkey_ro,
                ..Default::default()
            },
            val_name,
            64,
        );
        dispatch_request(&mut server, tid, &gv_ro, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);

        let sn_ro = make_req(
            RequestCode::SetRegistryNotification,
            &SetRegistryNotificationRequest {
                hkey: hkey_ro,
                event: ev_all,
                subtree: 0,
                filter: crate::protocol::REG_NOTIFY_CHANGE_LAST_SET,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &sn_ro, &mut reply);
        assert_eq!(reply.error(), STATUS_ACCESS_DENIED);

        // Event lacking SYNCHRONIZE must fail SetRegistryNotification.
        let ev_nosync_req = make_req(
            RequestCode::DupHandle,
            &DupHandleRequest {
                src_process: crate::standalone::handle::PSEUDO_CURRENT_PROCESS,
                src_handle: ev_all,
                dst_process: crate::standalone::handle::PSEUDO_CURRENT_PROCESS,
                access: 0x0002,
                attributes: 0,
                options: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &ev_nosync_req, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let ev_nosync = decode_req::<DupHandleReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .handle;
        let sn_ev_denied = make_req(
            RequestCode::SetRegistryNotification,
            &SetRegistryNotificationRequest {
                hkey: hkey_all,
                event: ev_nosync,
                subtree: 0,
                filter: crate::protocol::REG_NOTIFY_CHANGE_LAST_SET,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &sn_ev_denied, &mut reply);
        assert_eq!(reply.error(), STATUS_ACCESS_DENIED);

        // set_object_permanence(0) requires DELETE; get_security_object requires READ_CONTROL / ACCESS_SYSTEM_SECURITY.
        let perm_denied = make_req(
            RequestCode::SetObjectPermanence,
            &SetObjectPermanenceRequest {
                handle: ev_nosync,
                permanent: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &perm_denied, &mut reply);
        assert_eq!(reply.error(), STATUS_ACCESS_DENIED);

        let sec_denied = make_req(
            RequestCode::GetSecurityObject,
            &GetSecurityObjectRequest {
                handle: ev_nosync,
                security_info: 0x0000_0004,
                ..Default::default()
            },
            Vec::new(),
            64,
        );
        dispatch_request(&mut server, tid, &sec_denied, &mut reply);
        assert_eq!(reply.error(), STATUS_ACCESS_DENIED);

        let sacl_denied = make_req(
            RequestCode::GetSecurityObject,
            &GetSecurityObjectRequest {
                handle: ev_all,
                security_info: SACL_SECURITY_INFORMATION,
                ..Default::default()
            },
            Vec::new(),
            64,
        );
        dispatch_request(&mut server, tid, &sacl_denied, &mut reply);
        assert_eq!(reply.error(), STATUS_ACCESS_DENIED);

        // Predefined key flag causes OpenKey to return STATUS_PREDEFINED_HANDLE.
        let kid = resolve_key_handle(&server, tid, hkey_all, 0).unwrap();
        server.registry.set_key_flag_raw(kid, KEY_PREDEF);
        let ok_predef = make_req(
            RequestCode::OpenKey,
            &OpenKeyRequest {
                parent: 0,
                access: KEY_QUERY_VALUE,
                attributes: OBJ_CASE_INSENSITIVE,
                ..Default::default()
            },
            utf16_to_bytes(&crate::registry::ascii_to_utf16(r"\REGISTRY\Machine\TestT8")),
            0,
        );
        dispatch_request(&mut server, tid, &ok_predef, &mut reply);
        assert_eq!(reply.error(), STATUS_PREDEFINED_HANDLE);
    }

    #[test]
    fn aborted_new_process_does_not_leak_key_handle_counts() {
        use crate::protocol::{
            CREATE_KEY_REPLY_HKEY_OFF, KEY_ALL_ACCESS, NewProcessRequest, REG_OPTION_VOLATILE,
        };
        let mut server = StandaloneServer::new_for_test();
        let tid = server.spawn_test_thread();
        let pid = server.threads.get(tid).unwrap().pid;
        let mut reply = RawReply::zeroed();

        let key_path = utf16_to_bytes(&crate::registry::ascii_to_utf16(
            r"\REGISTRY\Machine\AbortKeyTest",
        ));
        let mut attr = Vec::new();
        attr.extend_from_slice(&0u32.to_ne_bytes());
        attr.extend_from_slice(&(OBJ_CASE_INSENSITIVE | OBJ_INHERIT).to_ne_bytes());
        attr.extend_from_slice(&0u32.to_ne_bytes());
        attr.extend_from_slice(&(key_path.len() as u32).to_ne_bytes());
        attr.extend_from_slice(&key_path);
        let create_key_req = make_req(
            RequestCode::CreateKey,
            &CreateKeyRequest {
                access: KEY_ALL_ACCESS,
                options: REG_OPTION_VOLATILE,
                ..Default::default()
            },
            attr,
            0,
        );
        dispatch_request(&mut server, tid, &create_key_req, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let hkey = reply.read_u32(CREATE_KEY_REPLY_HKEY_OFF);
        let key_obj = server.procs.get(pid).unwrap().handles.get(hkey).unwrap().obj;
        assert_eq!(server.store.get(key_obj).unwrap().handle_count, 1);
        let type_hc_before = server.store.type_info(ObjectTypeId::Key).handle_count;
        let kid = resolve_key_handle(&server, tid, hkey, 0).unwrap();
        let reg_hc_before = server.registry.key_handle_count(kid);

        // Case 1: NewProcess fails after inheriting handles (invalid explicit job handle).
        let (r_fd, _w_fd) = crate::wire::create_pipe_cloexec().unwrap();
        server.procs.get_mut(pid).unwrap().push_pending_fd(55, r_fd);
        let mut fail_vararg = Vec::new();
        fail_vararg.extend_from_slice(&[0u8; 16]); // empty object_attributes
        fail_vararg.extend_from_slice(&0xDEADu32.to_ne_bytes()); // invalid job handle
        let fail_np = make_req(
            RequestCode::NewProcess,
            &NewProcessRequest {
                flags: crate::standalone::process::PROCESS_CREATE_FLAGS_INHERIT_HANDLES,
                socket_fd: 55,
                access: 0x001F_FFFF,
                jobs_size: 4,
                ..Default::default()
            },
            fail_vararg,
            0,
        );
        dispatch_request(&mut server, tid, &fail_np, &mut reply);
        assert_ne!(reply.error(), STATUS_SUCCESS);
        assert_eq!(server.store.get(key_obj).unwrap().handle_count, 1);
        assert_eq!(
            server.store.type_info(ObjectTypeId::Key).handle_count,
            type_hc_before
        );
        assert_eq!(server.registry.key_handle_count(kid), reg_hc_before);

        // Case 2: NewProcess succeeds, child never starts a thread, parent closes both handles.
        let (r_fd2, _w_fd2) = crate::wire::create_pipe_cloexec().unwrap();
        server.procs.get_mut(pid).unwrap().push_pending_fd(56, r_fd2);
        let ok_np = make_req(
            RequestCode::NewProcess,
            &NewProcessRequest {
                flags: crate::standalone::process::PROCESS_CREATE_FLAGS_INHERIT_HANDLES,
                socket_fd: 56,
                access: 0x001F_FFFF,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &ok_np, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let info_h = reply.read_u32(8);
        let proc_h = reply.read_u32(16);
        assert_eq!(server.store.get(key_obj).unwrap().handle_count, 2);
        assert_eq!(server.registry.key_handle_count(kid), reg_hc_before + 1);

        for h in [info_h, proc_h] {
            let close_req = make_req(
                RequestCode::CloseHandle,
                &CloseHandleRequest { handle: h, ..Default::default() },
                Vec::new(),
                0,
            );
            dispatch_request(&mut server, tid, &close_req, &mut reply);
            assert_eq!(reply.error(), STATUS_SUCCESS);
        }
        assert_eq!(
            server.store.get(key_obj).unwrap().handle_count,
            1,
            "ObjectStore handle_count must return to 1 after aborted child is destroyed"
        );
        assert_eq!(
            server.store.type_info(ObjectTypeId::Key).handle_count,
            type_hc_before,
            "ObjectTypeInfo handle_count must return to baseline after aborted child is destroyed"
        );
        assert_eq!(
            server.registry.key_handle_count(kid),
            reg_hc_before,
            "Registry key handle count must return to baseline after aborted child is destroyed"
        );
    }
}
