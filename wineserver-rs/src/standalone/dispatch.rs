use std::os::fd::AsRawFd;
use std::path::Path;

use crate::protocol::{
    AddCompletionRequest, AddFdCompletionRequest, AllocFileHandleReply, AllocFileHandleRequest,
    ApcCall, ApcResult, ApcType, AsyncData, CancelAsyncRequest, CancelSyncRequest,
    CancelTimerReply, CancelTimerRequest, CloseHandleRequest, CompareObjectsRequest,
    CreateCompletionReply, CreateCompletionRequest, CreateDeviceManagerReply,
    CreateDeviceManagerRequest, CreateDeviceReply, CreateDeviceRequest, CreateDirectoryReply,
    CreateDirectoryRequest, CreateEventReply, CreateEventRequest, CreateFileReply,
    CreateFileRequest, CreateKeyReply, CreateKeyRequest, CreateKeyedEventReply,
    CreateKeyedEventRequest, CreateMutexReply, CreateMutexRequest, CreateNamedPipeReply,
    CreateNamedPipeRequest, CreateSemaphoreReply, CreateSemaphoreRequest, CreateSymlinkReply,
    CreateSymlinkRequest, CreateTimerReply, CreateTimerRequest, D3dkmtMutexAcquireRequest,
    D3dkmtMutexReleaseRequest, D3dkmtObjectCreateRequest, D3dkmtObjectOpenNameRequest,
    D3dkmtObjectOpenRequest, D3dkmtObjectQueryRequest, D3dkmtObjectUpdateRequest,
    D3dkmtShareObjectsRequest, DELETE, DELETE_KEY_REQ_HKEY_OFF, DELETE_KEY_VALUE_REQ_HKEY_OFF,
    DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, DUPLICATE_SAME_ATTRIBUTES, DeleteDeviceRequest,
    DeleteKeyRequest, DeleteKeyValueRequest, DupHandleReply, DupHandleRequest,
    ENUM_KEY_REQ_HKEY_OFF, ENUM_KEY_VALUE_REQ_HKEY_OFF, EVENT_OP_PULSE, EVENT_OP_RESET,
    EVENT_OP_SET, EnumKeyRequest, EnumKeyValueRequest, EventOpReply, EventOpRequest,
    FILE_READ_DATA, FILE_WRITE_DATA, FLUSH_KEY_REPLY_BRANCH_COUNT_OFF, FLUSH_KEY_REPLY_TOTAL_OFF,
    FLUSH_KEY_REPLY_TS_OFF, FlushKeyDoneRequest, FlushKeyRequest, FlushReply, FlushRequest,
    FsyncFreeShmIdxRequest, GetApcResultReply, GetApcResultRequest, GetAsyncResultRequest,
    GetDirectoryCacheEntryRequest, GetDirectoryEntriesReply, GetDirectoryEntriesRequest,
    GetFileInfoRequest, GetHandleFdReply, GetHandleFdRequest, GetHandleUnixNameReply,
    GetHandleUnixNameRequest, GetInprocSyncFdReply, GetInprocSyncFdRequest,
    GetKernelObjectHandleReply, GetKernelObjectHandleRequest, GetKernelObjectPtrReply,
    GetKernelObjectPtrRequest, GetKeyValueRequest, GetNextConsoleRequestReply,
    GetNextConsoleRequestRequest, GetNextDeviceRequestReply, GetNextDeviceRequestRequest,
    GetObjectInfoReply, GetObjectInfoRequest, GetObjectNameReply, GetObjectNameRequest,
    GetObjectTypeRequest, GetObjectTypesReply, GetSecurityObjectReply, GetSecurityObjectRequest,
    GetSystemHandlesReply, GetThreadCompletionReply, GetTimerInfoReply, GetTimerInfoRequest,
    GetVolumeInfoReply, GetVolumeInfoRequest, GrabKernelObjectRequest, HANDLE_FLAG_INHERIT,
    IMAGE_FILE_MACHINE_I386, IoctlReply, IoctlRequest, KEY_ENUMERATE_SUB_KEYS, KEY_NOTIFY,
    KEY_QUERY_VALUE, KEY_SET_VALUE, KEY_WRITE, LoadRegistryRequest, LockFileReply, LockFileRequest,
    OBJ_CASE_INSENSITIVE, OBJ_INHERIT, OBJ_OPENIF, OBJ_OPENLINK, OBJ_PERMANENT, OPEN_TOKEN_THREAD,
    OpenCompletionReply, OpenCompletionRequest, OpenDirectoryReply, OpenDirectoryRequest,
    OpenEventReply, OpenEventRequest, OpenFileObjectReply, OpenFileObjectRequest, OpenKeyReply,
    OpenKeyRequest, OpenKeyedEventReply, OpenKeyedEventRequest, OpenMutexReply, OpenMutexRequest,
    OpenSemaphoreReply, OpenSemaphoreRequest, OpenSymlinkReply, OpenSymlinkRequest, OpenTimerReply,
    OpenTimerRequest, OpenTokenRequest, PROCESS_QUERY_LIMITED_INFORMATION, QueryCompletionReply,
    QueryCompletionRequest, QueryDirectoryFileReply, QueryDirectoryFileRequest, QueryEventReply,
    QueryEventRequest, QueryMutexReply, QueryMutexRequest, QuerySemaphoreReply,
    QuerySemaphoreRequest, QuerySymlinkReply, QuerySymlinkRequest, QueueApcReply, QueueApcRequest,
    READ_CONTROL, RawReply, RawRequest, ReadChangeRequest, ReadDirectoryChangesRequest,
    ReadProcessMemoryRequest, ReadReply, ReadRequest, RecvSocketRequest, RegisterAsyncRequest,
    ReleaseKernelObjectRequest, ReleaseMutexReply, ReleaseMutexRequest, ReleaseSemaphoreReply,
    ReleaseSemaphoreRequest, RemoveCompletionReply, RemoveCompletionRequest, RenameKeyRequest,
    RequestCode, STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL,
    STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_MORE_ENTRIES, STATUS_NOT_IMPLEMENTED,
    STATUS_NOT_SUPPORTED, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_EXISTS,
    STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_OBJECT_TYPE_MISMATCH, STATUS_PENDING, STATUS_PREDEFINED_HANDLE,
    STATUS_PROCESS_IS_TERMINATING, STATUS_SUCCESS, SYNCHRONIZE, SaveRegistryRequest, SelectOp,
    SelectReply, SelectRequest, SendSocketRequest, SetAsyncDirectResultReply,
    SetAsyncDirectResultRequest, SetCompletionInfoRequest, SetFdCompletionModeRequest,
    SetFdDispInfoRequest, SetFdEofInfoRequest, SetFdNameInfoRequest, SetHandleInfoReply,
    SetHandleInfoRequest, SetIrpResultRequest, SetKernelObjectPtrRequest, SetKeyValueRequest,
    SetNamedPipeInfoRequest, SetObjectPermanenceRequest, SetRegistryNotificationRequest,
    SetSecurityObjectRequest, SetTimerReply, SetTimerRequest, SocketGetEventsRequest,
    SocketGetIcmpIdRequest, SocketSendIcmpIdRequest, UnloadRegistryRequest, UnlockFileRequest,
    WriteProcessMemoryReply, WriteProcessMemoryRequest, WriteReply, WriteRequest, decode_req,
    encode_reply_into, parse_object_attributes,
};
use crate::registry::{KEY_PREDEF, KeyId, bytes_to_utf16, utf16_to_bytes};
use crate::standalone::StandaloneServer;
use crate::standalone::async_io::{AsyncCompletionInfo, AsyncQueueType};
use crate::standalone::completion::{IO_COMPLETION_MODIFY_STATE, RemoveCompletionOutcome};
use crate::standalone::console::{ConsoleAsyncInfo, ConsoleEngine, ConsoleIoOutcome, NextConsoleRequestError};
use crate::standalone::device::{DeviceIrpKind, NextDeviceRequestError};
use crate::standalone::encode_obj_token;
use crate::standalone::fd::FdId;
use crate::standalone::file;
use crate::standalone::handle::{
    PseudoHandleContext, is_pseudo_handle, resolve_pseudo_handle,
};
use crate::standalone::object::{
    DirectoryData, ObjectId, ObjectKind, ObjectTypeId, SymlinkData, object_type_descriptor,
};
use crate::standalone::process::{
    self, PROCESS_CREATE_THREAD, PROCESS_VM_OPERATION, current_nt_time, get_process_from_handle,
    pseudo_ctx, resolve_handle,
};
use crate::standalone::ptrace;
use crate::standalone::select::clock_monotonic_ns;
use crate::standalone::sync::InprocSyncTarget;
use crate::standalone::thread::{self, THREAD_SET_CONTEXT, release_object_ref};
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
    server.release_handle_obj(obj);
}

fn resolve_obj_fd_id(server: &StandaloneServer, obj: ObjectId) -> Option<FdId> {
    match server.store.get(obj)?.kind {
        ObjectKind::File(fd) | ObjectKind::Dir(fd) => Some(fd),
        ObjectKind::Mapping(map_id) => server.mappings.get_mapping_fd(map_id),
        ObjectKind::PipeServer(_) | ObjectKind::PipeEnd(_) => {
            server.pipes.fd_id_for_obj(&server.store, obj)
        }
        ObjectKind::Socket(sock_id) => server.socks.sock_fd_id(sock_id),
        ObjectKind::DeviceFile(df_idx) => server.devices.device_file_fd(df_idx),
        ObjectKind::Console(_)
        | ObjectKind::ConsoleServer(_)
        | ObjectKind::ScreenBuffer(_)
        | ObjectKind::ConsoleInput(_)
        | ObjectKind::ConsoleOutput(_) => server.consoles.object_fd(&server.store, obj),
        ObjectKind::D3dkmtObject(_)
        | ObjectKind::D3dkmtMutex(_)
        | ObjectKind::D3dkmtSharedSync(_)
        | ObjectKind::D3dkmtSharedResource(_) => server.d3dkmt.get_fd_id(&server.store, obj),
        _ => None,
    }
}

fn write_u32_reply_with_data<T: Copy>(reply: &mut RawReply, status: u32, body: &T, data: Vec<u8>) {
    encode_reply_into(reply, body);
    if !data.is_empty() {
        reply.set_data(data);
    }
    reply.set_error(status);
}

#[allow(clippy::too_many_arguments)]
fn append_object_type_desc(
    out: &mut Vec<u8>,
    name: &str,
    index: u32,
    obj_count: u32,
    handle_count: u32,
    obj_max: u32,
    handle_max: u32,
    valid_access: u32,
    mapping: &crate::protocol::GenericMap,
    pad_to_4: bool,
) {
    let name_bytes = utf16_to_bytes(&crate::registry::ascii_to_utf16(name));
    out.extend_from_slice(&(name_bytes.len() as u32).to_ne_bytes());
    out.extend_from_slice(&index.to_ne_bytes());
    out.extend_from_slice(&obj_count.to_ne_bytes());
    out.extend_from_slice(&handle_count.to_ne_bytes());
    out.extend_from_slice(&obj_max.to_ne_bytes());
    out.extend_from_slice(&handle_max.to_ne_bytes());
    out.extend_from_slice(&valid_access.to_ne_bytes());
    out.extend_from_slice(&mapping.read.to_ne_bytes());
    out.extend_from_slice(&mapping.write.to_ne_bytes());
    out.extend_from_slice(&mapping.exec.to_ne_bytes());
    out.extend_from_slice(&mapping.all.to_ne_bytes());
    out.extend_from_slice(&name_bytes);
    if pad_to_4 {
        let rem = name_bytes.len() & 3;
        if rem != 0 {
            out.resize(out.len() + (4 - rem), 0);
        }
    }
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

    // Snapshot source ObjectId and granted access before dup_into/dup_same so a
    // failed dst alloc (or access denial) with DUPLICATE_CLOSE_SOURCE still
    // releases the source handle count.
    let Some((src_obj, src_access, src_flags)) = server
        .procs
        .get(src_pid)
        .and_then(|p| p.handles.get(body.src_handle).map(|e| (e.obj, e.access, e.flags)))
    else {
        write_err(reply, STATUS_INVALID_HANDLE);
        return;
    };
    let effective_src_access = server
        .store
        .map_access(src_obj, src_access)
        .unwrap_or(src_access)
        & 0xF3FF_FFFF;
    let mapped_access = if (body.options & DUPLICATE_SAME_ACCESS) != 0 {
        src_access
    } else {
        let Some(raw_mapped) = server.store.map_access(src_obj, body.access) else {
            write_err(reply, STATUS_INVALID_HANDLE);
            return;
        };
        let requested = if (body.access & crate::standalone::token::MAXIMUM_ALLOWED) != 0 {
            raw_mapped & effective_src_access
        } else {
            raw_mapped & 0xF3FF_FFFF
        };
        // Match Wine C `server/handle.c:duplicate_handle`: deny widening access
        // beyond the source handle's granted rights (required by Chromium's
        // read-only shared memory handle check).
        if (requested & !effective_src_access) != 0 {
            if (body.options & DUPLICATE_CLOSE_SOURCE) != 0
                && (src_flags & crate::standalone::handle::HANDLE_FLAG_PROTECT_FROM_CLOSE) == 0
                && let Some(closed) = server
                    .procs
                    .get_mut(src_pid)
                    .and_then(|p| p.handles.close(body.src_handle).ok())
            {
                release_handle_obj(server, closed);
            }
            write_err(reply, STATUS_ACCESS_DENIED);
            return;
        }
        requested
    };
    let src_obj = Some(src_obj);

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
        _ => {
            let ns_name = server.ns.full_object_name(&server.store, obj);
            if !ns_name.is_empty() {
                ns_name
            } else if let Some(fd_id) = resolve_obj_fd_id(server, obj) {
                server.fds.get_nt_name(fd_id).to_vec()
            } else {
                ns_name
            }
        }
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
    let (desc_name, desc_index, desc_valid_access, desc_map) =
        object_type_descriptor(&hdr.kind, hdr.type_id);
    let name_len = desc_name.len() * 2;
    if OBJECT_TYPE_INFO_HEADER_SIZE + name_len > req.reply_max_size() as usize {
        write_err(reply, STATUS_BUFFER_OVERFLOW);
        return;
    }
    let mut data = Vec::with_capacity(OBJECT_TYPE_INFO_HEADER_SIZE + name_len);
    append_object_type_desc(
        &mut data,
        desc_name,
        desc_index,
        ti.obj_count,
        ti.handle_count,
        ti.obj_max,
        ti.handle_max,
        desc_valid_access,
        &desc_map,
        false,
    );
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
        Some(ObjectKind::ThreadContext(idx)) => match server
            .threads
            .get_context(*idx)
            .and_then(|c| c.sync.as_ref())
        {
            Some(h) => server.sync.export_inproc_sync(h, true, true, pid),
            None => Err(STATUS_NOT_IMPLEMENTED),
        },
        Some(ObjectKind::MsgQueue(_)) => match server.queues.queue_inproc_sync(obj) {
            Some(h) => server.sync.export_inproc_sync(h, true, true, pid),
            None => Err(STATUS_NOT_IMPLEMENTED),
        },
        Some(ObjectKind::DeviceManager(idx)) => match server.devices.manager_inproc_sync(*idx) {
            Some(h) => server.sync.export_inproc_sync(h, true, true, pid),
            None => Err(STATUS_NOT_IMPLEMENTED),
        },
        Some(ObjectKind::IoCompletion(idx)) => match server.completions.port_inproc_sync(*idx) {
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
        || op_sz > core::mem::size_of::<SelectOp>()
        || (op_sz & 3) != 0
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
    let ctx_bytes = &req.data[apc_res_sz + op_sz..];
    let outcome = thread::select_with_context(
        pid,
        tid,
        body.cookie,
        body.flags as u32,
        body.timeout,
        &op,
        op_sz,
        body.prev_apc,
        prev_result,
        ctx_bytes,
        req.reply_max_size() as usize,
        &mut server.procs,
        &mut server.threads,
        &mut server.store,
        &mut server.sync,
        &mut server.select,
        &mut server.tokens,
        &mut server.completions,
        now_mono_ns,
        now_real_ns,
    );
    server.flush_wakeups(outcome.wakeups);
    // Match Wine C `server/async.c:214` (`async_satisfied`): auto-close the
    // satisfied async wait handle so synchronous `read`/`write`/`ioctl` completions
    // never leak `AsyncOp` slots or collide on reused `user_arg` pointers.
    if outcome.status == 0 && op_sz >= 8 && unsafe { op.op } == crate::protocol::SelectOpcode::Wait as i32 {
        let wh = unsafe { op.wait.handles[0] };
        if wh != 0
            && let Some(obj) = server
                .procs
                .get(pid)
                .and_then(|p| p.handles.get(wh))
                .map(|e| e.obj)
            && matches!(server.store.get(obj).map(|h| &h.kind), Some(ObjectKind::Async(_)))
            && let Some(closed_obj) = server
                .procs
                .get_mut(pid)
                .and_then(|p| p.handles.close(wh).ok())
        {
            server.release_handle_obj(closed_obj);
        }
    }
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
    } else if let Some(ctx_bytes) = outcome.context_data {
        reply.set_data(ctx_bytes);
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
    // Match Wine C `server/thread.c:req_queue_apc`: duplicate caller-side handles
    // embedded in `APC_MAP_VIEW` / `APC_MAP_VIEW_EX` / `APC_DUP_HANDLE` into the
    // target process handle table before queueing the APC.
    let mut translated_handle: Option<u32> = None;
    let dup_src = match ApcType::from_i32(apc_type) {
        Some(ApcType::MapView) => Some(unsafe { call.map_view.handle }),
        Some(ApcType::MapViewEx) => Some(unsafe { call.map_view_ex.handle }),
        Some(ApcType::DupHandle) => {
            let (dst_h, opts) = unsafe { (call.dup_handle.dst_process, call.dup_handle.options) };
            if dst_h == 0 && (opts & DUPLICATE_CLOSE_SOURCE) != 0 {
                None
            } else {
                Some(dst_h)
            }
        }
        _ => None,
    };
    if let Some(src_h) = dup_src {
        match dup_handle_for_system_apc(server, tid, cur_pid, target_pid, src_h) {
            Ok(new_h) => {
                match ApcType::from_i32(apc_type) {
                    Some(ApcType::MapView) => call.map_view.handle = new_h,
                    Some(ApcType::MapViewEx) => call.map_view_ex.handle = new_h,
                    Some(ApcType::DupHandle) => call.dup_handle.dst_process = new_h,
                    _ => {}
                }
                translated_handle = Some(new_h);
            }
            Err(err) => {
                write_err(reply, err);
                return;
            }
        }
    }
    let target_unix = server.threads.get(target_tid).and_then(|t| {
        server
            .procs
            .get(t.pid)
            .filter(|p| p.startup_state == crate::standalone::process::StartupState::Done)
            .map(|p| (p.unix_pid, t.unix_tid))
    });
    let res = match server.procs.processes.get_mut(&cur_pid) {
        Some(proc) => server.select.queue_system_apc_with_signal(
            target_tid,
            target_unix,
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
        Err(err) => {
            if let Some(new_h) = translated_handle
                && let Some(closed) = server
                    .procs
                    .get_mut(target_pid)
                    .and_then(|p| p.handles.close(new_h).ok())
            {
                release_handle_obj(server, closed);
            }
            write_err(reply, err);
        }
    }
}

fn dup_handle_for_system_apc(
    server: &mut StandaloneServer,
    tid: u32,
    cur_pid: u32,
    target_pid: u32,
    src_handle: u32,
) -> Result<u32, u32> {
    let (obj, access) = if is_pseudo_handle(src_handle) {
        let obj = pseudo_ctx(&server.procs, &server.threads, tid)
            .and_then(|(_, c)| resolve_pseudo_handle(src_handle, &c))
            .ok_or(STATUS_INVALID_HANDLE)?;
        let type_id = server.store.get(obj).ok_or(STATUS_INVALID_HANDLE)?.type_id;
        (obj, type_id.valid_access())
    } else {
        let entry = server
            .procs
            .get(cur_pid)
            .and_then(|p| p.handles.get(src_handle))
            .copied()
            .ok_or(STATUS_INVALID_HANDLE)?;
        (entry.obj, entry.access)
    };
    let h = server
        .procs
        .get_mut(target_pid)
        .ok_or(STATUS_INVALID_HANDLE)?
        .handles
        .alloc(obj, access, 0)?;
    server.store.grab_for_handle(obj);
    if let Some(ObjectKind::Key(kid)) = server.store.get(obj).map(|h| &h.kind) {
        server.registry.inc_key_handle_count(*kid);
    }
    Ok(h)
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

fn resolve_handle_fd_id(
    server: &StandaloneServer,
    tid: u32,
    handle: u32,
    required_access: u32,
) -> Result<(ObjectId, FdId, u32), u32> {
    let (obj, access) = resolve_handle(&server.procs, &server.threads, tid, handle)?;
    if required_access != 0 && (access & required_access) != required_access {
        return Err(STATUS_ACCESS_DENIED);
    }
    let fd_id = resolve_obj_fd_id(server, obj).ok_or(STATUS_OBJECT_TYPE_MISMATCH)?;
    Ok((obj, fd_id, access))
}

fn alloc_obj_handle_for_pid(
    server: &mut StandaloneServer,
    pid: u32,
    obj: ObjectId,
    access: u32,
    attributes: u32,
) -> Result<u32, u32> {
    let flags = if (attributes & OBJ_INHERIT) != 0 {
        HANDLE_FLAG_INHERIT
    } else {
        0
    };
    let mapped = server
        .store
        .map_access(obj, access)
        .ok_or(STATUS_INVALID_HANDLE)?;
    let proc = server.procs.get_mut(pid).ok_or(STATUS_INVALID_HANDLE)?;
    let h = proc.handles.alloc(obj, mapped, flags)?;
    server.store.grab_for_handle(obj);
    Ok(h)
}

fn maybe_register_dir_obj(server: &mut StandaloneServer, pid: u32, handle: u32) {
    if let Some(entry) = server.procs.get(pid).and_then(|p| p.handles.get(handle)) {
        let obj = entry.obj;
        if let Some(&ObjectKind::Dir(fd_id)) = server.store.get(obj).map(|h| &h.kind) {
            server.changes.register_dir_obj(obj, fd_id, &server.fds);
            server.sync_server_fd_epoll();
        }
    }
}

fn alloc_and_consume_obj_handle(
    server: &mut StandaloneServer,
    pid: u32,
    obj: ObjectId,
    access: u32,
    attributes: u32,
) -> Result<u32, u32> {
    let res = alloc_obj_handle_for_pid(server, pid, obj, access, attributes);
    server.release_obj_ref_wave3b(obj);
    res
}

/// Matches Wine C `server/async.c:452-494`:
/// - `STATUS_PENDING`: keep `wait_h` only for synchronous fds; close & return `0` for overlapped.
/// - `!NT_ERROR(status)` (incl. `STATUS_SUCCESS` & `STATUS_BUFFER_OVERFLOW`): mark `async_obj`
///   signaled and return `wait_h` so `ntdll` calls `set_sync_iosb(io, status, info, options)`
///   before `wait_async(wait_h)`.
/// - `NT_ERROR(status)`: close `wait_h` and return `0`.
#[allow(clippy::too_many_arguments)]
fn handoff_async_wait(
    server: &mut StandaloneServer,
    pid: u32,
    wait_h: u32,
    async_id: usize,
    async_obj: ObjectId,
    options: u32,
    status: u32,
    result_len: u32,
) -> u32 {
    const SYNC_IO_MASK: u32 = crate::protocol::FILE_SYNCHRONOUS_IO_ALERT
        | crate::protocol::FILE_SYNCHRONOUS_IO_NONALERT;
    if status == STATUS_PENDING {
        server.async_io.mark_async_indirect_pending(async_id);
        server.release_obj_ref_wave3b(async_obj);
        if (options & SYNC_IO_MASK) != 0 {
            wait_h
        } else {
            if wait_h != 0
                && let Some(closed_obj) = server
                    .procs
                    .get_mut(pid)
                    .and_then(|p| p.handles.close(wait_h).ok())
            {
                server.release_handle_obj(closed_obj);
            }
            server.async_io.set_async_wait_handle(async_id, 0);
            0
        }
    } else if (status >> 30) != 3 && wait_h != 0 {
        let wakeups = server.async_io.mark_immediate_signaled(
            async_id,
            status,
            result_len,
            &mut server.store,
            &mut server.sync,
            &mut server.select,
            &mut server.completions,
            &mut server.threads,
        );
        server.flush_wakeups(wakeups);
        server.release_obj_ref_wave3b(async_obj);
        wait_h
    } else {
        cleanup_request_async(server, pid, wait_h, async_obj);
        0
    }
}

fn cleanup_request_async(
    server: &mut StandaloneServer,
    pid: u32,
    wait_h: u32,
    async_obj: ObjectId,
) {
    if wait_h != 0
        && let Some(closed_obj) = server
            .procs
            .get_mut(pid)
            .and_then(|p| p.handles.close(wait_h).ok())
    {
        server.release_handle_obj(closed_obj);
    }
    server.release_obj_ref_wave3b(async_obj);
}

fn thread_has_privilege(server: &StandaloneServer, tid: u32, luid: crate::protocol::Luid) -> bool {
    let Some((_, ctx)) = pseudo_ctx(&server.procs, &server.threads, tid) else {
        return false;
    };
    let Some(obj) = ctx.effective_token else {
        return false;
    };
    let Some(ObjectKind::Token(tok_id)) = server.store.get(obj).map(|h| &h.kind) else {
        return false;
    };
    let Some(tok) = server.tokens.get(*tok_id) else {
        return false;
    };
    tok.check_privileges(true, &[crate::protocol::LuidAttr { luid, attrs: 0 }])
        .0
}

fn handle_get_handle_fd_dispatch(
    server: &mut StandaloneServer,
    tid: u32,
    req: &RawRequest,
    reply: &mut RawReply,
) {
    let body: GetHandleFdRequest = decode_req(req);
    let Ok(pid) = current_pid(server, tid) else {
        write_err(reply, STATUS_INVALID_HANDLE);
        return;
    };
    let (obj, handle_access) = match resolve_handle(&server.procs, &server.threads, tid, body.handle)
    {
        Ok(v) => v,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    let Some(fd_id) = resolve_obj_fd_id(server, obj) else {
        write_err(reply, STATUS_OBJECT_TYPE_MISMATCH);
        return;
    };
    match server.fds.get_fd_info_for_wire(fd_id) {
        Ok((raw_fd, fd_type, cacheable, _fd_access, fd_options)) => {
            // ONLY get_handle_fd sends an SCM_RIGHTS fd_msg (id = req.handle) before its reply!
            if let Some(msg_fd) = server.procs.get(pid).and_then(|p| p.msg_fd.as_ref()) {
                let _ = send_server_fd_to_client(msg_fd.as_raw_fd(), body.handle, Some(raw_fd));
            }
            // Wine C server/fd.c:3152: reply->access is the handle's granted access mask.
            encode_reply_into(
                reply,
                &GetHandleFdReply {
                    r#type: fd_type,
                    cacheable,
                    access: handle_access,
                    options: fd_options,
                    ..Default::default()
                },
            );
            reply.set_error(STATUS_SUCCESS);
        }
        Err(err) => write_err(reply, err),
    }
}

fn make_async_completion_info(
    server: &StandaloneServer,
    fd_id: FdId,
    data: &AsyncData,
) -> Result<Option<AsyncCompletionInfo>, u32> {
    let Some((port_obj, key)) = server.fds.completion(fd_id) else {
        return Ok(None);
    };
    let flags = server.fds.comp_flags(fd_id);
    if data.apc != 0 {
        // Task 2 hint: reject completion.is_some() && data.apc != 0 before calling create_async.
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(Some(AsyncCompletionInfo {
        port_obj: Some(port_obj),
        key,
        flags,
    }))
}

fn resolve_async_event_obj(
    server: &StandaloneServer,
    tid: u32,
    event_handle: u32,
) -> Result<Option<ObjectId>, u32> {
    if event_handle == 0 {
        return Ok(None);
    }
    let (obj, access) = resolve_handle(&server.procs, &server.threads, tid, event_handle)?;
    if (access & 0x0002) == 0 && (access & SYNCHRONIZE) == 0 {
        // EVENT_MODIFY_STATE or SYNCHRONIZE
        return Err(STATUS_ACCESS_DENIED);
    }
    Ok(Some(obj))
}

#[allow(clippy::too_many_arguments)]
fn create_request_async(
    server: &mut StandaloneServer,
    tid: u32,
    pid: u32,
    fd_id: FdId,
    queue_type: AsyncQueueType,
    data: AsyncData,
    in_data: Vec<u8>,
    direct_result: bool,
    alloc_wait: bool,
) -> Result<(usize, ObjectId, u32), u32> {
    let event_obj = resolve_async_event_obj(server, tid, data.event)?;
    let comp = make_async_completion_info(server, fd_id, &data)?;
    let (async_id, async_obj) = server.async_io.create_async(
        &mut server.store,
        &mut server.sync,
        tid,
        fd_id,
        queue_type,
        data,
        in_data,
        direct_result,
        comp,
        None,
    );
    server.async_io.set_async_pid(async_id, pid);
    if let Some(ev) = event_obj {
        server
            .async_io
            .set_async_event(async_id, ev, &mut server.store, &mut server.sync);
    }
    let wait_h = if alloc_wait {
        alloc_obj_handle_for_pid(server, pid, async_obj, SYNCHRONIZE, 0).unwrap_or(0)
    } else {
        0
    };
    server.async_io.set_async_wait_handle(async_id, wait_h);
    Ok((async_id, async_obj, wait_h))
}

fn handle_create_file_dispatch(
    server: &mut StandaloneServer,
    tid: u32,
    req: &RawRequest,
    reply: &mut RawReply,
) {
    let body: CreateFileRequest = decode_req(req);
    let Ok(pid) = current_pid(server, tid) else {
        write_err(reply, STATUS_INVALID_HANDLE);
        return;
    };
    // Wine C `server/file.c:834-869` (`DECL_HANDLER(create_file)`) ALWAYS opens the trailing Unix
    // path when present and never resolves `objattr->name` in the NT namespace; only intercept
    // NT device paths when no trailing Unix path is provided (synthetic callers/tests).
    if let Ok((attr, _sd, name_bytes, after)) = parse_object_attributes(&req.data)
        && after.is_empty()
    {
        let name = decode_utf16_even(name_bytes);
        let root_obj = if attr.rootdir != 0 {
            server
                .procs
                .get(pid)
                .and_then(|p| p.handles.get(attr.rootdir))
                .map(|e| e.obj)
        } else {
            None
        };
        let ci = (attr.attributes & OBJ_CASE_INSENSITIVE) != 0;
        if let Ok(resolved) = server.ns.resolve_path(&server.store, root_obj, &name, ci, false) {
            let kind_opt = server.store.get(resolved.object).map(|h| h.kind.clone());
            match kind_opt {
                Some(ObjectKind::NamedPipeDevice) => {
                    if resolved.remaining.is_empty() {
                        let dir_obj = server.pipes.open_root_dir(
                            body.options,
                            &mut server.store,
                            &mut server.fds,
                            &mut server.sync,
                        );
                        match alloc_and_consume_obj_handle(
                            server,
                            pid,
                            dir_obj,
                            body.access,
                            attr.attributes,
                        ) {
                            Ok(handle) => {
                                encode_reply_into(
                                    reply,
                                    &CreateFileReply {
                                        handle,
                                        ..Default::default()
                                    },
                                );
                                reply.set_error(STATUS_SUCCESS);
                            }
                            Err(err) => write_err(reply, err),
                        }
                        return;
                    }
                    match server.pipes.open_pipe_client(
                        &resolved.remaining,
                        body.access,
                        body.sharing,
                        body.options,
                        tid,
                        &mut server.store,
                        &mut server.fds,
                        &mut server.async_io,
                        &mut server.sync,
                        &mut server.select,
                        &mut server.completions,
                        &mut server.procs,
                        &mut server.threads,
                    ) {
                        Ok((pipe_obj, wakeups)) => {
                            server.flush_wakeups(wakeups);
                            server.sync_server_fd_epoll();
                            match alloc_and_consume_obj_handle(
                                server,
                                pid,
                                pipe_obj,
                                body.access,
                                attr.attributes,
                            ) {
                                Ok(handle) => {
                                    encode_reply_into(
                                        reply,
                                        &CreateFileReply {
                                            handle,
                                            ..Default::default()
                                        },
                                    );
                                    reply.set_error(STATUS_SUCCESS);
                                }
                                Err(err) => write_err(reply, err),
                            }
                        }
                        Err(err) => write_err(reply, err),
                    }
                    return;
                }
                Some(ObjectKind::SocketDevice) => {
                    match server.socks.open_socket_endpoint(
                        body.options,
                        &mut server.fds,
                        &mut server.store,
                        &mut server.sync,
                    ) {
                        Ok(sock_obj) => {
                            match alloc_and_consume_obj_handle(
                                server,
                                pid,
                                sock_obj,
                                body.access,
                                attr.attributes,
                            ) {
                                Ok(handle) => {
                                    encode_reply_into(
                                        reply,
                                        &CreateFileReply {
                                            handle,
                                            ..Default::default()
                                        },
                                    );
                                    reply.set_error(STATUS_SUCCESS);
                                }
                                Err(err) => write_err(reply, err),
                            }
                        }
                        Err(err) => write_err(reply, err),
                    }
                    return;
                }
                Some(ObjectKind::ConsoleDevice) => {
                    let trimmed = resolved
                        .remaining
                        .strip_prefix(&[b'\\' as u16])
                        .unwrap_or(&resolved.remaining);
                    let subpath = if trimmed.is_empty() {
                        None
                    } else {
                        let Some(sub) = ConsoleEngine::lookup_condrv_subpath(trimmed) else {
                            write_err(reply, STATUS_OBJECT_NAME_NOT_FOUND);
                            return;
                        };
                        Some(sub)
                    };
                    match server.consoles.open_console_object(
                        resolved.object,
                        subpath,
                        body.access,
                        &mut server.store,
                        &mut server.fds,
                        &mut server.sync,
                        &mut server.select,
                        &mut server.procs,
                        pid,
                    ) {
                        Ok((con_obj, wakeups)) => {
                            server.flush_wakeups(wakeups);
                            match alloc_and_consume_obj_handle(
                                server,
                                pid,
                                con_obj,
                                body.access,
                                attr.attributes,
                            ) {
                                Ok(handle) => {
                                    encode_reply_into(
                                        reply,
                                        &CreateFileReply {
                                            handle,
                                            ..Default::default()
                                        },
                                    );
                                    reply.set_error(STATUS_SUCCESS);
                                }
                                Err(err) => write_err(reply, err),
                            }
                        }
                        Err(err) => write_err(reply, err),
                    }
                    return;
                }
                Some(ObjectKind::MailslotDevice) => {
                    write_err(reply, STATUS_NOT_SUPPORTED);
                    return;
                }
                Some(ObjectKind::Device(_)) if !resolved.remaining.is_empty() => {
                    write_err(reply, STATUS_OBJECT_PATH_NOT_FOUND);
                    return;
                }
                Some(ObjectKind::Device(_)) if Some(resolved.object) == server.null_device_obj => {
                    match file::open_unix_device_file(
                        Path::new("/dev/null"),
                        name,
                        body.access,
                        body.sharing,
                        body.options,
                        &mut server.fds,
                        &mut server.store,
                        &mut server.sync,
                    ) {
                        Ok(dev_obj) => {
                            match alloc_and_consume_obj_handle(
                                server,
                                pid,
                                dev_obj,
                                body.access,
                                attr.attributes,
                            ) {
                                Ok(handle) => {
                                    encode_reply_into(
                                        reply,
                                        &CreateFileReply {
                                            handle,
                                            ..Default::default()
                                        },
                                    );
                                    reply.set_error(STATUS_SUCCESS);
                                }
                                Err(err) => write_err(reply, err),
                            }
                        }
                        Err(err) => write_err(reply, err),
                    }
                    return;
                }
                Some(ObjectKind::Device(_)) => {
                    if server.config.debug_level >= 1 {
                        eprintln!(
                            "[ws {tid:04x}] open_device(create_file) name={:?}",
                            String::from_utf16_lossy(&name)
                        );
                    }
                    match server.devices.open_device_file(
                        resolved.object,
                        body.access,
                        body.sharing,
                        body.options,
                        &mut server.store,
                        &server.ns,
                        &mut server.fds,
                        &mut server.sync,
                        &mut server.select,
                        &mut server.async_io,
                        &mut server.completions,
                        tid,
                    ) {
                        Ok((df_obj, wakeups)) => {
                            server.flush_wakeups(wakeups);
                            match alloc_and_consume_obj_handle(
                                server,
                                pid,
                                df_obj,
                                body.access,
                                attr.attributes,
                            ) {
                                Ok(handle) => {
                                    encode_reply_into(
                                        reply,
                                        &CreateFileReply {
                                            handle,
                                            ..Default::default()
                                        },
                                    );
                                    reply.set_error(STATUS_SUCCESS);
                                }
                                Err(err) => write_err(reply, err),
                            }
                        }
                        Err(err) => write_err(reply, err),
                    }
                    return;
                }
                _ => {}
            }
        }
    }

    match file::handle_create_file(
        tid,
        &body,
        &req.data,
        &mut server.fds,
        &mut server.store,
        &mut server.sync,
        &mut server.select,
        &mut server.completions,
        &mut server.procs,
        &server.threads,
        &server.tokens,
    ) {
        Ok(handle) => {
            maybe_register_dir_obj(server, pid, handle);
            encode_reply_into(
                reply,
                &CreateFileReply {
                    handle,
                    ..Default::default()
                },
            );
            reply.set_error(STATUS_SUCCESS);
        }
        Err(err) => write_err(reply, err),
    }
}

fn handle_open_file_object_dispatch(
    server: &mut StandaloneServer,
    tid: u32,
    req: &RawRequest,
    reply: &mut RawReply,
) {
    let body: OpenFileObjectRequest = decode_req(req);
    let Ok(pid) = current_pid(server, tid) else {
        write_err(reply, STATUS_INVALID_HANDLE);
        return;
    };
    let name = decode_utf16_even(&req.data);
    let root_obj = if body.rootdir != 0 {
        server
            .procs
            .get(pid)
            .and_then(|p| p.handles.get(body.rootdir))
            .map(|e| e.obj)
    } else {
        None
    };
    let ci = (body.attributes & OBJ_CASE_INSENSITIVE) != 0;
    if let Some(robj) = root_obj
        && matches!(
            server.store.get(robj).map(|h| &h.kind),
            Some(ObjectKind::ConsoleServer(_) | ObjectKind::Console(_))
        )
    {
        let trimmed = name
            .strip_prefix(&[b'\\' as u16])
            .unwrap_or(&name);
        let subpath = if trimmed.is_empty() {
            None
        } else {
            let Some(sub) = ConsoleEngine::lookup_condrv_subpath(trimmed) else {
                write_err(reply, STATUS_OBJECT_NAME_NOT_FOUND);
                return;
            };
            Some(sub)
        };
        match server.consoles.open_console_object(
            robj,
            subpath,
            body.access,
            &mut server.store,
            &mut server.fds,
            &mut server.sync,
            &mut server.select,
            &mut server.procs,
            pid,
        ) {
            Ok((con_obj, wakeups)) => {
                server.flush_wakeups(wakeups);
                match alloc_and_consume_obj_handle(
                    server,
                    pid,
                    con_obj,
                    body.access,
                    body.attributes,
                ) {
                    Ok(handle) => {
                        encode_reply_into(
                            reply,
                            &OpenFileObjectReply {
                                handle,
                                ..Default::default()
                            },
                        );
                        reply.set_error(STATUS_SUCCESS);
                    }
                    Err(err) => write_err(reply, err),
                }
            }
            Err(err) => write_err(reply, err),
        }
        return;
    }
    if let Ok(resolved) = server.ns.resolve_path(&server.store, root_obj, &name, ci, false) {
        let kind_opt = server.store.get(resolved.object).map(|h| h.kind.clone());
        // Task 7 hint: check consoles.is_connection(obj) before matching ConsoleDevice.
        if server.consoles.is_connection(resolved.object)
            || matches!(kind_opt, Some(ObjectKind::ConsoleDevice))
        {
            let trimmed = resolved
                .remaining
                .strip_prefix(&[b'\\' as u16])
                .unwrap_or(&resolved.remaining);
            let subpath = if trimmed.is_empty() {
                None
            } else {
                let Some(sub) = ConsoleEngine::lookup_condrv_subpath(trimmed) else {
                    write_err(reply, STATUS_OBJECT_NAME_NOT_FOUND);
                    return;
                };
                Some(sub)
            };
            match server.consoles.open_console_object(
                resolved.object,
                subpath,
                body.access,
                &mut server.store,
                &mut server.fds,
                &mut server.sync,
                &mut server.select,
                &mut server.procs,
                pid,
            ) {
                Ok((con_obj, wakeups)) => {
                    server.flush_wakeups(wakeups);
                    match alloc_and_consume_obj_handle(
                        server,
                        pid,
                        con_obj,
                        body.access,
                        body.attributes,
                    ) {
                        Ok(handle) => {
                            encode_reply_into(
                                reply,
                                &OpenFileObjectReply {
                                    handle,
                                    ..Default::default()
                                },
                            );
                            reply.set_error(STATUS_SUCCESS);
                        }
                        Err(err) => write_err(reply, err),
                    }
                }
                Err(err) => write_err(reply, err),
            }
            return;
        }
        match kind_opt {
            Some(ObjectKind::NamedPipeDevice) => {
                let res = if resolved.remaining.is_empty() {
                    Ok((
                        server.pipes.open_root_dir(
                            body.options,
                            &mut server.store,
                            &mut server.fds,
                            &mut server.sync,
                        ),
                        Vec::new(),
                    ))
                } else {
                    server.pipes.open_pipe_client(
                        &resolved.remaining,
                        body.access,
                        body.sharing,
                        body.options,
                        tid,
                        &mut server.store,
                        &mut server.fds,
                        &mut server.async_io,
                        &mut server.sync,
                        &mut server.select,
                        &mut server.completions,
                        &mut server.procs,
                        &mut server.threads,
                    )
                };
                match res {
                    Ok((pipe_obj, wakeups)) => {
                        server.flush_wakeups(wakeups);
                        server.sync_server_fd_epoll();
                        match alloc_and_consume_obj_handle(
                            server,
                            pid,
                            pipe_obj,
                            body.access,
                            body.attributes,
                        ) {
                            Ok(handle) => {
                                encode_reply_into(
                                    reply,
                                    &OpenFileObjectReply {
                                        handle,
                                        ..Default::default()
                                    },
                                );
                                reply.set_error(STATUS_SUCCESS);
                            }
                            Err(err) => write_err(reply, err),
                        }
                    }
                    Err(err) => write_err(reply, err),
                }
                return;
            }
            Some(ObjectKind::SocketDevice) => {
                match server.socks.open_socket_endpoint(
                    body.options,
                    &mut server.fds,
                    &mut server.store,
                    &mut server.sync,
                ) {
                    Ok(sock_obj) => {
                        match alloc_and_consume_obj_handle(
                            server,
                            pid,
                            sock_obj,
                            body.access,
                            body.attributes,
                        ) {
                            Ok(handle) => {
                                encode_reply_into(
                                    reply,
                                    &OpenFileObjectReply {
                                        handle,
                                        ..Default::default()
                                    },
                                );
                                reply.set_error(STATUS_SUCCESS);
                            }
                            Err(err) => write_err(reply, err),
                        }
                    }
                    Err(err) => write_err(reply, err),
                }
                return;
            }
            Some(ObjectKind::MailslotDevice) => {
                write_err(reply, STATUS_NOT_SUPPORTED);
                return;
            }
            Some(ObjectKind::Device(_)) if !resolved.remaining.is_empty() => {
                write_err(reply, STATUS_OBJECT_PATH_NOT_FOUND);
                return;
            }
            Some(ObjectKind::Device(_)) if Some(resolved.object) == server.null_device_obj => {
                match file::open_unix_device_file(
                    Path::new("/dev/null"),
                    name,
                    body.access,
                    body.sharing,
                    body.options,
                    &mut server.fds,
                    &mut server.store,
                    &mut server.sync,
                ) {
                    Ok(dev_obj) => {
                        match alloc_and_consume_obj_handle(
                            server,
                            pid,
                            dev_obj,
                            body.access,
                            body.attributes,
                        ) {
                            Ok(handle) => {
                                encode_reply_into(
                                    reply,
                                    &OpenFileObjectReply {
                                        handle,
                                        ..Default::default()
                                    },
                                );
                                reply.set_error(STATUS_SUCCESS);
                            }
                            Err(err) => write_err(reply, err),
                        }
                    }
                    Err(err) => write_err(reply, err),
                }
                return;
            }
            Some(ObjectKind::Device(_)) => {
                if server.config.debug_level >= 1 {
                    eprintln!(
                        "[ws {tid:04x}] open_device(open_file_object) name={:?}",
                        String::from_utf16_lossy(&name)
                    );
                }
                match server.devices.open_device_file(
                    resolved.object,
                    body.access,
                    body.sharing,
                    body.options,
                    &mut server.store,
                    &server.ns,
                    &mut server.fds,
                    &mut server.sync,
                    &mut server.select,
                    &mut server.async_io,
                    &mut server.completions,
                    tid,
                ) {
                    Ok((df_obj, wakeups)) => {
                        server.flush_wakeups(wakeups);
                        match alloc_and_consume_obj_handle(
                            server,
                            pid,
                            df_obj,
                            body.access,
                            body.attributes,
                        ) {
                            Ok(handle) => {
                                encode_reply_into(
                                    reply,
                                    &OpenFileObjectReply {
                                        handle,
                                        ..Default::default()
                                    },
                                );
                                reply.set_error(STATUS_SUCCESS);
                            }
                            Err(err) => write_err(reply, err),
                        }
                    }
                    Err(err) => write_err(reply, err),
                }
                return;
            }
            _ => {}
        }
    }

    match file::handle_open_file_object(
        tid,
        &body,
        &req.data,
        &mut server.fds,
        &mut server.store,
        &server.ns,
        &mut server.sync,
        &mut server.select,
        &mut server.completions,
        &mut server.procs,
        &server.threads,
        &server.tokens,
    ) {
        Ok(handle) => {
            maybe_register_dir_obj(server, pid, handle);
            encode_reply_into(
                reply,
                &OpenFileObjectReply {
                    handle,
                    ..Default::default()
                },
            );
            reply.set_error(STATUS_SUCCESS);
        }
        Err(err) => write_err(reply, err),
    }
}

fn handle_read_dispatch(
    server: &mut StandaloneServer,
    tid: u32,
    req: &RawRequest,
    reply: &mut RawReply,
) {
    let body: ReadRequest = decode_req(req);
    let Ok(pid) = current_pid(server, tid) else {
        write_err(reply, STATUS_INVALID_HANDLE);
        return;
    };
    let (obj, fd_id, _) = match resolve_handle_fd_id(server, tid, body.r#async.handle, FILE_READ_DATA)
    {
        Ok(v) => v,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    let kind = match server.store.get(obj).map(|h| h.kind.clone()) {
        Some(k) => k,
        None => {
            write_err(reply, STATUS_INVALID_HANDLE);
            return;
        }
    };
    let (async_id, async_obj, wait_h) = match create_request_async(
        server,
        tid,
        pid,
        fd_id,
        AsyncQueueType::Read,
        body.r#async,
        Vec::new(),
        true,
        true,
    ) {
        Ok(v) => v,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    let options = server.fds.options(fd_id);
    match kind {
        ObjectKind::PipeServer(_) | ObjectKind::PipeEnd(_) => {
            match server.pipes.handle_pipe_read(
                obj,
                Some(async_id),
                req.reply_max_size() as usize,
                &server.fds,
                &mut server.async_io,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.completions,
                &mut server.procs,
                &mut server.threads,
            ) {
                Ok((status, data, wakeups)) => {
                    server.flush_wakeups(wakeups);
                    server.sync_server_fd_epoll();
                    let wait = handoff_async_wait(
                        server,
                        pid,
                        wait_h,
                        async_id,
                        async_obj,
                        options,
                        status,
                        data.len() as u32,
                    );
                    write_u32_reply_with_data(
                        reply,
                        status,
                        &ReadReply {
                            wait,
                            options,
                            ..Default::default()
                        },
                        data,
                    );
                }
                Err(err) => {
                    cleanup_request_async(server, pid, wait_h, async_obj);
                    write_err(reply, err);
                }
            }
        }
        ObjectKind::ConsoleInput(_) | ObjectKind::ConsoleOutput(_) | ObjectKind::ScreenBuffer(_) => {
            let con_async = Some(ConsoleAsyncInfo {
                async_id,
                async_obj,
                in_size: 0,
                out_size: req.reply_max_size(),
            });
            match server.consoles.handle_console_read(
                obj,
                req.reply_max_size() as usize,
                con_async,
                &mut server.store,
                &server.fds,
                &mut server.sync,
                &mut server.select,
                &server.procs,
                pid,
            ) {
                Ok(ConsoleIoOutcome::Immediate {
                    status,
                    data,
                    wakeups,
                    ..
                }) => {
                    server.flush_wakeups(wakeups);
                    cleanup_request_async(server, pid, wait_h, async_obj);
                    write_u32_reply_with_data(
                        reply,
                        status,
                        &ReadReply {
                            wait: 0,
                            options,
                            ..Default::default()
                        },
                        data,
                    );
                }
                Ok(ConsoleIoOutcome::Pending { wakeups }) => {
                    server.flush_wakeups(wakeups);
                    // Console grabbed its own ref to async_obj.
                    server.release_obj_ref_wave3b(async_obj);
                    encode_reply_into(
                        reply,
                        &ReadReply {
                            wait: wait_h,
                            options,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_PENDING);
                }
                Err(err) => {
                    cleanup_request_async(server, pid, wait_h, async_obj);
                    write_err(reply, err);
                }
            }
        }
        ObjectKind::DeviceFile(_) => {
            let iosb_id = server.async_io.get(async_id).map(|a| a.iosb_id).unwrap_or(0);
            let irp_kind = DeviceIrpKind::Read {
                pos: body.pos,
                out_size: req.reply_max_size(),
            };
            match server.devices.queue_device_irp(
                obj,
                irp_kind,
                async_id,
                async_obj,
                iosb_id,
                &mut server.store,
                &server.ns,
                &mut server.fds,
                &mut server.sync,
                &mut server.select,
                &mut server.async_io,
                &mut server.completions,
                tid,
            ) {
                Ok(wakeups) => {
                    server.flush_wakeups(wakeups);
                    // DeviceEngine grabbed its own ref to async_obj.
                    server.release_obj_ref_wave3b(async_obj);
                    encode_reply_into(
                        reply,
                        &ReadReply {
                            wait: wait_h,
                            options,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_PENDING);
                }
                Err(err) => {
                    cleanup_request_async(server, pid, wait_h, async_obj);
                    write_err(reply, err);
                }
            }
        }
        _ => {
            cleanup_request_async(server, pid, wait_h, async_obj);
            write_err(reply, STATUS_NOT_SUPPORTED);
        }
    }
}

fn handle_write_dispatch(
    server: &mut StandaloneServer,
    tid: u32,
    req: &RawRequest,
    reply: &mut RawReply,
) {
    let body: WriteRequest = decode_req(req);
    let Ok(pid) = current_pid(server, tid) else {
        write_err(reply, STATUS_INVALID_HANDLE);
        return;
    };
    let (obj, fd_id, _) = match resolve_handle_fd_id(server, tid, body.r#async.handle, FILE_WRITE_DATA)
    {
        Ok(v) => v,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    let kind = match server.store.get(obj).map(|h| h.kind.clone()) {
        Some(k) => k,
        None => {
            write_err(reply, STATUS_INVALID_HANDLE);
            return;
        }
    };
    let (async_id, async_obj, wait_h) = match create_request_async(
        server,
        tid,
        pid,
        fd_id,
        AsyncQueueType::Write,
        body.r#async,
        req.data.clone(),
        true,
        true,
    ) {
        Ok(v) => v,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    let options = server.fds.options(fd_id);
    match kind {
        ObjectKind::PipeServer(_) | ObjectKind::PipeEnd(_) => {
            match server.pipes.handle_pipe_write(
                obj,
                Some(async_id),
                &req.data,
                &mut server.fds,
                &mut server.async_io,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.completions,
                &mut server.procs,
                &mut server.threads,
            ) {
                Ok((status, written, wakeups)) => {
                    server.flush_wakeups(wakeups);
                    server.sync_server_fd_epoll();
                    let wait = handoff_async_wait(
                        server,
                        pid,
                        wait_h,
                        async_id,
                        async_obj,
                        options,
                        status,
                        written,
                    );
                    encode_reply_into(
                        reply,
                        &WriteReply {
                            wait,
                            options,
                            size: written,
                            ..Default::default()
                        },
                    );
                    reply.set_error(status);
                }
                Err(err) => {
                    cleanup_request_async(server, pid, wait_h, async_obj);
                    write_err(reply, err);
                }
            }
        }
        ObjectKind::ConsoleInput(_) | ObjectKind::ConsoleOutput(_) | ObjectKind::ScreenBuffer(_) => {
            let con_async = Some(ConsoleAsyncInfo {
                async_id,
                async_obj,
                in_size: req.data.len() as u32,
                out_size: 0,
            });
            match server.consoles.handle_console_write(
                obj,
                &req.data,
                con_async,
                &mut server.store,
                &server.fds,
                &mut server.sync,
                &mut server.select,
                &server.procs,
                pid,
            ) {
                Ok(ConsoleIoOutcome::Immediate {
                    status,
                    data,
                    wakeups,
                    ..
                }) => {
                    server.flush_wakeups(wakeups);
                    cleanup_request_async(server, pid, wait_h, async_obj);
                    let written = if data.len() >= 4 {
                        u32::from_ne_bytes([data[0], data[1], data[2], data[3]])
                    } else {
                        req.data.len() as u32
                    };
                    encode_reply_into(
                        reply,
                        &WriteReply {
                            wait: 0,
                            options,
                            size: written,
                            ..Default::default()
                        },
                    );
                    reply.set_error(status);
                }
                Ok(ConsoleIoOutcome::Pending { wakeups }) => {
                    server.flush_wakeups(wakeups);
                    server.release_obj_ref_wave3b(async_obj);
                    encode_reply_into(
                        reply,
                        &WriteReply {
                            wait: wait_h,
                            options,
                            size: 0,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_PENDING);
                }
                Err(err) => {
                    cleanup_request_async(server, pid, wait_h, async_obj);
                    write_err(reply, err);
                }
            }
        }
        ObjectKind::DeviceFile(_) => {
            let iosb_id = server.async_io.get(async_id).map(|a| a.iosb_id).unwrap_or(0);
            let irp_kind = DeviceIrpKind::Write {
                pos: body.pos,
            };
            match server.devices.queue_device_irp(
                obj,
                irp_kind,
                async_id,
                async_obj,
                iosb_id,
                &mut server.store,
                &server.ns,
                &mut server.fds,
                &mut server.sync,
                &mut server.select,
                &mut server.async_io,
                &mut server.completions,
                tid,
            ) {
                Ok(wakeups) => {
                    server.flush_wakeups(wakeups);
                    server.release_obj_ref_wave3b(async_obj);
                    encode_reply_into(
                        reply,
                        &WriteReply {
                            wait: wait_h,
                            options,
                            size: 0,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_PENDING);
                }
                Err(err) => {
                    cleanup_request_async(server, pid, wait_h, async_obj);
                    write_err(reply, err);
                }
            }
        }
        _ => {
            cleanup_request_async(server, pid, wait_h, async_obj);
            write_err(reply, STATUS_NOT_SUPPORTED);
        }
    }
}

fn handle_ioctl_dispatch(
    server: &mut StandaloneServer,
    tid: u32,
    req: &RawRequest,
    reply: &mut RawReply,
) {
    let body: IoctlRequest = decode_req(req);
    let Ok(pid) = current_pid(server, tid) else {
        write_err(reply, STATUS_INVALID_HANDLE);
        return;
    };
    let required = (body.code >> 14) & (FILE_READ_DATA | FILE_WRITE_DATA);
    let (obj, fd_id, _) = match resolve_handle_fd_id(server, tid, body.r#async.handle, required) {
        Ok(v) => v,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    let kind = match server.store.get(obj).map(|h| h.kind.clone()) {
        Some(k) => k,
        None => {
            write_err(reply, STATUS_INVALID_HANDLE);
            return;
        }
    };
    // Wine C server/named_pipe.c:1286-1287: ignore output buffer copy transferred
    // because of METHOD_NEITHER on FSCTL_PIPE_TRANSCEIVE (`iosb->in_size -= iosb->out_size`).
    let out_size = req.reply_max_size() as usize;
    let in_data: &[u8] = if body.code == crate::protocol::FSCTL_PIPE_TRANSCEIVE
        && req.data.len() >= out_size
    {
        &req.data[..req.data.len() - out_size]
    } else {
        &req.data
    };
    let (async_id, async_obj, wait_h) = match create_request_async(
        server,
        tid,
        pid,
        fd_id,
        AsyncQueueType::Wait,
        body.r#async,
        in_data.to_vec(),
        true,
        true,
    ) {
        Ok(v) => v,
        Err(err) => {
            write_err(reply, err);
            return;
        }
    };
    let options = server.fds.options(fd_id);
    match kind {
        ObjectKind::PipeServer(_) | ObjectKind::PipeEnd(_) | ObjectKind::NamedPipeDevice
        | ObjectKind::Dir(_)
            if !matches!(kind, ObjectKind::Dir(_)) || server.pipes.is_pipe_dir(obj) =>
        {
            match server.pipes.handle_pipe_ioctl(
                obj,
                body.code,
                Some(async_id),
                in_data,
                out_size,
                tid,
                &mut server.store,
                &mut server.fds,
                &mut server.async_io,
                &mut server.sync,
                &mut server.select,
                &mut server.completions,
                &mut server.procs,
                &mut server.threads,
                &mut server.tokens,
            ) {
                Ok((status, data, wakeups)) => {
                    server.flush_wakeups(wakeups);
                    server.sync_server_fd_epoll();
                    let wait = handoff_async_wait(
                        server,
                        pid,
                        wait_h,
                        async_id,
                        async_obj,
                        options,
                        status,
                        data.len() as u32,
                    );
                    write_u32_reply_with_data(
                        reply,
                        status,
                        &IoctlReply {
                            wait,
                            options,
                            ..Default::default()
                        },
                        data,
                    );
                }
                Err(err) => {
                    cleanup_request_async(server, pid, wait_h, async_obj);
                    write_err(reply, err);
                }
            }
        }
        ObjectKind::Socket(sock_id) => {
            match server.socks.handle_socket_ioctl(
                tid,
                sock_id,
                body.code,
                &req.data,
                out_size,
                Some(async_id),
                &mut server.fds,
                &mut server.async_io,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.completions,
                &mut server.procs,
                &mut server.threads,
            ) {
                Ok((status, data, wakeups)) => {
                    server.flush_wakeups(wakeups);
                    server.sync_server_fd_epoll();
                    // Wine C server/async.c:457-494: if the handler already completed the async
                    // synchronously (e.g. IOCTL_AFD_POLL with timeout=0 or signaled), return
                    // iosb->status and move iosb->out_data directly into the reply while keeping wait_h.
                    let (final_status, final_data) = if status == STATUS_PENDING {
                        let iosb_info = server
                            .async_io
                            .get(async_id)
                            .filter(|op| op.terminated)
                            .and_then(|op| {
                                let iosb = server.async_io.get_iosb(op.iosb_id)?;
                                if iosb.status != STATUS_PENDING {
                                    Some((op.iosb_id, iosb.status))
                                } else {
                                    None
                                }
                            });
                        if let Some((iosb_id, iosb_status)) = iosb_info {
                            let moved = server
                                .async_io
                                .get_iosb_mut(iosb_id)
                                .map(|i| core::mem::take(&mut i.out_data))
                                .unwrap_or_default();
                            (iosb_status, moved)
                        } else {
                            (status, data)
                        }
                    } else {
                        (status, data)
                    };
                    let wait = handoff_async_wait(
                        server,
                        pid,
                        wait_h,
                        async_id,
                        async_obj,
                        options,
                        final_status,
                        final_data.len() as u32,
                    );
                    write_u32_reply_with_data(
                        reply,
                        final_status,
                        &IoctlReply {
                            wait,
                            options,
                            ..Default::default()
                        },
                        final_data,
                    );
                }
                Err(err) => {
                    cleanup_request_async(server, pid, wait_h, async_obj);
                    write_err(reply, err);
                }
            }
        }
        ObjectKind::Console(_)
        | ObjectKind::ConsoleServer(_)
        | ObjectKind::ScreenBuffer(_)
        | ObjectKind::ConsoleInput(_)
        | ObjectKind::ConsoleOutput(_) => {
            let con_async = Some(ConsoleAsyncInfo {
                async_id,
                async_obj,
                in_size: req.data.len() as u32,
                out_size: req.reply_max_size(),
            });
            match server.consoles.handle_console_ioctl(
                obj,
                body.code,
                &req.data,
                out_size,
                con_async,
                &mut server.store,
                &server.fds,
                &mut server.sync,
                &mut server.select,
                &mut server.procs,
                &server.threads,
                tid,
            ) {
                Ok(ConsoleIoOutcome::Immediate {
                    status,
                    data,
                    wakeups,
                    ..
                }) => {
                    server.flush_wakeups(wakeups);
                    cleanup_request_async(server, pid, wait_h, async_obj);
                    write_u32_reply_with_data(
                        reply,
                        status,
                        &IoctlReply {
                            wait: 0,
                            options,
                            ..Default::default()
                        },
                        data,
                    );
                }
                Ok(ConsoleIoOutcome::Pending { wakeups }) => {
                    server.flush_wakeups(wakeups);
                    server.release_obj_ref_wave3b(async_obj);
                    encode_reply_into(
                        reply,
                        &IoctlReply {
                            wait: wait_h,
                            options,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_PENDING);
                }
                Err(err) => {
                    cleanup_request_async(server, pid, wait_h, async_obj);
                    write_err(reply, err);
                }
            }
        }
        ObjectKind::DeviceFile(_) => {
            let iosb_id = server.async_io.get(async_id).map(|a| a.iosb_id).unwrap_or(0);
            let irp_kind = DeviceIrpKind::Ioctl {
                code: body.code,
                out_size: req.reply_max_size(),
            };
            match server.devices.queue_device_irp(
                obj,
                irp_kind,
                async_id,
                async_obj,
                iosb_id,
                &mut server.store,
                &server.ns,
                &mut server.fds,
                &mut server.sync,
                &mut server.select,
                &mut server.async_io,
                &mut server.completions,
                tid,
            ) {
                Ok(wakeups) => {
                    server.flush_wakeups(wakeups);
                    server.release_obj_ref_wave3b(async_obj);
                    encode_reply_into(
                        reply,
                        &IoctlReply {
                            wait: wait_h,
                            options,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_PENDING);
                }
                Err(err) => {
                    cleanup_request_async(server, pid, wait_h, async_obj);
                    write_err(reply, err);
                }
            }
        }
        _ => {
            cleanup_request_async(server, pid, wait_h, async_obj);
            write_err(reply, STATUS_NOT_SUPPORTED);
        }
    }
}

/// Runs a `TokenStore` request handler whose target handle is at offset 12,
/// resolving Wine `v932` magic pseudo-handles (`0xfffffffa`/`0xfffffffb`/`0xfffffffc`,
/// etc.) directly to `(ObjectId, TOKEN_ALL_ACCESS | SYNCHRONIZE)` without mutating
/// `proc.handles` or cloning `req.data`.
fn dispatch_token_handle_req<F>(
    server: &mut StandaloneServer,
    tid: u32,
    req: &RawRequest,
    reply: &mut RawReply,
    f: F,
) where
    F: FnOnce(
        &mut crate::standalone::TokenStore,
        &mut crate::standalone::ObjectStore,
        &mut crate::standalone::handle::HandleTable,
        Option<(ObjectId, u32)>,
        &RawRequest,
    ) -> RawReply,
{
    let Some((pid, pctx)) = pseudo_ctx(&server.procs, &server.threads, tid) else {
        write_err(reply, STATUS_INVALID_HANDLE);
        return;
    };
    let handle = req.read_u32(12);
    let pseudo = if is_pseudo_handle(handle) {
        let Some(obj) = resolve_pseudo_handle(handle, &pctx) else {
            write_err(reply, STATUS_INVALID_HANDLE);
            return;
        };
        if !matches!(
            server.store.get(obj).map(|h| &h.kind),
            Some(ObjectKind::Token(_))
        ) {
            write_err(reply, STATUS_OBJECT_TYPE_MISMATCH);
            return;
        }
        Some((obj, crate::standalone::object::ObjectTypeId::Token.valid_access()))
    } else {
        None
    };
    let Some(proc) = server.procs.processes.get_mut(&pid) else {
        write_err(reply, STATUS_INVALID_HANDLE);
        return;
    };
    assign_reply(
        reply,
        f(
            &mut server.tokens,
            &mut server.store,
            &mut proc.handles,
            pseudo,
            req,
        ),
    );
}

/// Dispatches a single Wine `v932` request into the Wave 3A + 3B standalone subsystems.
/// All `195` Wave 3A+3B opcodes (`115` + `80`) record `stats.record_rust(code)`; the `117`
/// deferred/DEAD opcodes (`105` Wave 3C + `12` DEAD) return `STATUS_NOT_IMPLEMENTED`.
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
            if r.error() == STATUS_SUCCESS
                && let Ok(pid) = current_pid(server, tid)
            {
                let new_tid = r.read_u32(crate::protocol::NEW_THREAD_REPLY_TID_OFF);
                server.winstas.inherit_process_desktop_for_thread(
                    &server.procs,
                    &mut server.threads,
                    &server.store,
                    pid,
                    new_tid,
                );
            }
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
            let body: crate::protocol::TerminateThreadRequest = decode_req(req);
            let target_info = thread::get_thread_from_handle(
                &server.procs,
                &server.threads,
                &server.store,
                tid,
                body.handle,
                crate::protocol::THREAD_TERMINATE,
            )
            .ok()
            .and_then(|target_tid| {
                let t = server.threads.get(target_tid)?;
                (target_tid != tid
                    && t.state != crate::standalone::thread::ThreadState::Terminated)
                    .then_some((target_tid, t.pid))
            });
            if let Some((target_tid, target_pid)) = target_info {
                server.cleanup_thread_wave3b(target_tid);
                if server.procs.get(target_pid).is_some_and(|p| {
                    p.threads.contains(&target_tid)
                        && p.running_threads <= 1
                        && !p.is_terminating
                        && p.end_time == 0
                }) {
                    server.cleanup_process_wave3b(target_pid);
                }
            }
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
            server.sync_server_fd_epoll();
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
            let (r, wakeups) = thread::handle_suspend_thread_cooperative(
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
                let parent_pid = current_pid(server, tid).unwrap_or(0);
                let desktop_path = server.procs.startup_desktop_path(child_pid, &server.store);
                server.winstas.connect_process_winstation(
                    child_pid,
                    &desktop_path,
                    Some(tid),
                    parent_pid,
                    &mut server.procs,
                    &mut server.threads,
                    &mut server.store,
                    &server.ns,
                );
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
            let body: crate::protocol::TerminateProcessRequest = decode_req(req);
            if let Ok(target_pid) = get_process_from_handle(
                &server.procs,
                &server.threads,
                &server.store,
                tid,
                body.handle,
                crate::protocol::PROCESS_TERMINATE,
            ) && server.threads.get(tid).is_some_and(|t| t.pid != target_pid)
                && server
                    .procs
                    .get(target_pid)
                    .is_some_and(|p| !p.is_terminating && p.end_time == 0)
            {
                let target_tids: Vec<u32> = server
                    .procs
                    .get(target_pid)
                    .map(|p| p.threads.clone())
                    .unwrap_or_default();
                for t in target_tids {
                    server.cleanup_thread_wave3b(t);
                }
                server.cleanup_process_wave3b(target_pid);
            }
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
            server.sync_server_fd_epoll();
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
            let body: crate::protocol::TerminateJobRequest = decode_req(req);
            if let Ok((job_obj, access)) = resolve_handle(&server.procs, &server.threads, tid, body.handle)
                && (access & crate::standalone::process::JOB_OBJECT_TERMINATE) != 0
                && let Some(&ObjectKind::Job(job_idx)) = server.store.get(job_obj).map(|h| &h.kind)
            {
                let job_pids = collect_job_tree_pids(&server.procs, job_idx);
                for jpid in job_pids {
                    if server.threads.get(tid).is_some_and(|t| t.pid == jpid) {
                        continue;
                    }
                    let target_tids: Vec<u32> = server
                        .procs
                        .get(jpid)
                        .map(|p| p.threads.clone())
                        .unwrap_or_default();
                    for t in target_tids {
                        server.cleanup_thread_wave3b(t);
                    }
                    server.cleanup_process_wave3b(jpid);
                }
            }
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
            server.sync_server_fd_epoll();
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
            if !thread_has_privilege(server, tid, crate::standalone::token::SE_RESTORE_PRIVILEGE) {
                write_err(reply, crate::protocol::STATUS_PRIVILEGE_NOT_HELD);
                return;
            }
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
            dispatch_token_handle_req(server, tid, req, reply, |tokens, store, handles, pseudo, r| {
                tokens.handle_adjust_token_privileges_with_pseudo(store, handles, r, pseudo)
            });
        }
        RequestCode::GetTokenPrivileges => {
            server.stats.record_rust(code);
            dispatch_token_handle_req(server, tid, req, reply, |tokens, store, handles, pseudo, r| {
                tokens.handle_get_token_privileges_with_pseudo(store, handles, r, pseudo)
            });
        }
        RequestCode::CheckTokenPrivileges => {
            server.stats.record_rust(code);
            dispatch_token_handle_req(server, tid, req, reply, |tokens, store, handles, pseudo, r| {
                tokens.handle_check_token_privileges_with_pseudo(store, handles, r, pseudo)
            });
        }
        RequestCode::DuplicateToken => {
            server.stats.record_rust(code);
            dispatch_token_handle_req(server, tid, req, reply, |tokens, store, handles, pseudo, r| {
                tokens.handle_duplicate_token_with_pseudo(store, handles, r, pseudo)
            });
        }
        RequestCode::FilterToken => {
            server.stats.record_rust(code);
            dispatch_token_handle_req(server, tid, req, reply, |tokens, store, handles, pseudo, r| {
                tokens.handle_filter_token_with_pseudo(store, handles, r, pseudo)
            });
        }
        RequestCode::AccessCheck => {
            server.stats.record_rust(code);
            dispatch_token_handle_req(server, tid, req, reply, |tokens, store, handles, pseudo, r| {
                tokens.handle_access_check_with_pseudo(store, handles, r, pseudo)
            });
        }
        RequestCode::GetTokenSid => {
            server.stats.record_rust(code);
            dispatch_token_handle_req(server, tid, req, reply, |tokens, store, handles, pseudo, r| {
                tokens.handle_get_token_sid_with_pseudo(store, handles, r, pseudo)
            });
        }
        RequestCode::GetTokenGroups => {
            server.stats.record_rust(code);
            dispatch_token_handle_req(server, tid, req, reply, |tokens, store, handles, pseudo, r| {
                tokens.handle_get_token_groups_with_pseudo(store, handles, r, pseudo)
            });
        }
        RequestCode::GetTokenDefaultDacl => {
            server.stats.record_rust(code);
            dispatch_token_handle_req(server, tid, req, reply, |tokens, store, handles, pseudo, r| {
                tokens.handle_get_token_default_dacl_with_pseudo(store, handles, r, pseudo)
            });
        }
        RequestCode::SetTokenDefaultDacl => {
            server.stats.record_rust(code);
            dispatch_token_handle_req(server, tid, req, reply, |tokens, store, handles, pseudo, r| {
                tokens.handle_set_token_default_dacl_with_pseudo(store, handles, r, pseudo)
            });
        }
        RequestCode::AllocateLocallyUniqueId => {
            server.stats.record_rust(code);
            assign_reply(reply, server.tokens.handle_allocate_locally_unique_id(req));
        }
        RequestCode::GetTokenInfo => {
            server.stats.record_rust(code);
            dispatch_token_handle_req(server, tid, req, reply, |tokens, store, handles, pseudo, r| {
                tokens.handle_get_token_info_with_pseudo(store, handles, r, pseudo)
            });
        }
        RequestCode::CreateLinkedToken => {
            server.stats.record_rust(code);
            dispatch_token_handle_req(server, tid, req, reply, |tokens, store, handles, pseudo, r| {
                tokens.handle_create_linked_token_with_pseudo(store, handles, r, pseudo)
            });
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

        // --- Wave 3B: fd.c (16) ---
        RequestCode::OpenFileObject => {
            server.stats.record_rust(code);
            handle_open_file_object_dispatch(server, tid, req, reply);
        }
        RequestCode::GetHandleUnixName => {
            server.stats.record_rust(code);
            let body: GetHandleUnixNameRequest = decode_req(req);
            match server.fds.handle_get_handle_unix_name(
                tid,
                body.handle,
                req.reply_max_size() as usize,
                &server.store,
                &server.procs,
                &server.threads,
            ) {
                Ok((name_len, name_bytes)) => {
                    let status = if name_len as usize > req.reply_max_size() as usize {
                        STATUS_BUFFER_OVERFLOW
                    } else {
                        STATUS_SUCCESS
                    };
                    write_u32_reply_with_data(
                        reply,
                        status,
                        &GetHandleUnixNameReply {
                            name_len,
                            ..Default::default()
                        },
                        name_bytes,
                    );
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::GetHandleFd => {
            server.stats.record_rust(code);
            handle_get_handle_fd_dispatch(server, tid, req, reply);
        }
        RequestCode::Flush => {
            server.stats.record_rust(code);
            let body: FlushRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let (obj, fd_id, _) = match resolve_handle_fd_id(server, tid, body.r#async.handle, 0) {
                Ok(v) => v,
                Err(err) => {
                    write_err(reply, err);
                    return;
                }
            };
            let kind = server.store.get(obj).map(|h| h.kind.clone());
            match kind {
                Some(ObjectKind::PipeServer(_)) | Some(ObjectKind::PipeEnd(_)) => {
                    match server.pipes.handle_pipe_flush(
                        obj,
                        None,
                        &server.async_io,
                        &mut server.store,
                        &server.fds,
                    ) {
                        Ok((status, wakeups)) => {
                            server.flush_wakeups(wakeups);
                            encode_reply_into(reply, &FlushReply::default());
                            reply.set_error(status);
                        }
                        Err(err) => write_err(reply, err),
                    }
                }
                Some(ObjectKind::ConsoleInput(_))
                | Some(ObjectKind::ConsoleOutput(_))
                | Some(ObjectKind::ScreenBuffer(_)) => {
                    match server.consoles.handle_console_flush(
                        obj,
                        &mut server.store,
                        &mut server.sync,
                        &mut server.select,
                        &server.procs,
                        pid,
                    ) {
                        Ok(wakeups) => {
                            server.flush_wakeups(wakeups);
                            encode_reply_into(reply, &FlushReply::default());
                            reply.set_error(STATUS_SUCCESS);
                        }
                        Err(err) => write_err(reply, err),
                    }
                }
                _ => match server.fds.flush(fd_id) {
                    Ok(()) => {
                        encode_reply_into(reply, &FlushReply::default());
                        reply.set_error(STATUS_SUCCESS);
                    }
                    Err(err) => write_err(reply, err),
                },
            }
        }
        RequestCode::GetFileInfo => {
            server.stats.record_rust(code);
            let body: GetFileInfoRequest = decode_req(req);
            let (obj, fd_id, access) = match resolve_handle_fd_id(server, tid, body.handle, 0) {
                Ok(v) => v,
                Err(err) => {
                    write_err(reply, err);
                    return;
                }
            };
            let is_pipe = matches!(
                server.store.get(obj).map(|h| &h.kind),
                Some(ObjectKind::PipeServer(_) | ObjectKind::PipeEnd(_))
            );
            let res = if is_pipe {
                server.pipes.handle_pipe_get_file_info(
                    obj,
                    access,
                    body.info_class,
                    req.reply_max_size() as usize,
                    &server.store,
                    &server.fds,
                )
            } else {
                server.fds.get_file_info(
                    fd_id,
                    access,
                    body.info_class,
                    req.reply_max_size() as usize,
                )
            };
            match res {
                Ok((status, data)) => {
                    reply.fixed.fill(0);
                    reply.set_data(data);
                    reply.set_error(status);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::GetVolumeInfo => {
            server.stats.record_rust(code);
            let body: GetVolumeInfoRequest = decode_req(req);
            let (obj, fd_id, _) = match resolve_handle_fd_id(server, tid, body.handle, 0) {
                Ok(v) => v,
                Err(err) => {
                    write_err(reply, err);
                    return;
                }
            };
            let is_console = matches!(
                server.store.get(obj).map(|h| &h.kind),
                Some(
                    ObjectKind::Console(_)
                        | ObjectKind::ConsoleServer(_)
                        | ObjectKind::ScreenBuffer(_)
                        | ObjectKind::ConsoleInput(_)
                        | ObjectKind::ConsoleOutput(_)
                )
            );
            let res = if is_console {
                ConsoleEngine::get_volume_info(body.info_class, req.reply_max_size() as usize)
            } else {
                server
                    .fds
                    .get_volume_info(fd_id, body.info_class, req.reply_max_size() as usize)
            };
            match res {
                Ok(data) => {
                    write_u32_reply_with_data(reply, STATUS_SUCCESS, &GetVolumeInfoReply::default(), data);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::RegisterAsync => {
            server.stats.record_rust(code);
            let body: RegisterAsyncRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let (qtype, required) = match body.r#type {
                0 => (AsyncQueueType::Read, FILE_READ_DATA),
                1 => (AsyncQueueType::Write, FILE_WRITE_DATA),
                2 => (AsyncQueueType::Wait, 0),
                _ => {
                    write_err(reply, STATUS_INVALID_PARAMETER);
                    return;
                }
            };
            let (_obj, fd_id, _) = match resolve_handle_fd_id(server, tid, body.r#async.handle, required)
            {
                Ok(v) => v,
                Err(err) => {
                    write_err(reply, err);
                    return;
                }
            };
            match create_request_async(
                server,
                tid,
                pid,
                fd_id,
                qtype,
                body.r#async,
                Vec::new(),
                true,
                false,
            ) {
                Ok((_aid, aobj, _wh)) => {
                    server.release_obj_ref_wave3b(aobj);
                    reply.fixed.fill(0);
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::Read => {
            server.stats.record_rust(code);
            handle_read_dispatch(server, tid, req, reply);
        }
        RequestCode::Write => {
            server.stats.record_rust(code);
            handle_write_dispatch(server, tid, req, reply);
        }
        RequestCode::Ioctl => {
            server.stats.record_rust(code);
            handle_ioctl_dispatch(server, tid, req, reply);
        }
        RequestCode::SetCompletionInfo => {
            server.stats.record_rust(code);
            let body: SetCompletionInfoRequest = decode_req(req);
            let res = (|| {
                let (obj, _) = resolve_handle(&server.procs, &server.threads, tid, body.handle)?;
                let fd_id = resolve_obj_fd_id(server, obj).ok_or(STATUS_OBJECT_TYPE_MISMATCH)?;
                let (port_obj, port_access) =
                    resolve_handle(&server.procs, &server.threads, tid, body.chandle)?;
                let hdr = server.store.get(port_obj).ok_or(STATUS_INVALID_HANDLE)?;
                if hdr.type_id != ObjectTypeId::IoCompletion {
                    return Err(STATUS_OBJECT_TYPE_MISMATCH);
                }
                if (port_access & IO_COMPLETION_MODIFY_STATE) != IO_COMPLETION_MODIFY_STATE {
                    return Err(STATUS_ACCESS_DENIED);
                }
                server.fds.set_completion_info(
                    fd_id,
                    port_obj,
                    body.ckey,
                    &mut server.store,
                    &server.sync,
                )
            })();
            match res {
                Ok(()) => write_err(reply, STATUS_SUCCESS),
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::AddFdCompletion => {
            server.stats.record_rust(code);
            let body: AddFdCompletionRequest = decode_req(req);
            let res = (|| {
                let (obj, _) = resolve_handle(&server.procs, &server.threads, tid, body.handle)?;
                let fd_id = resolve_obj_fd_id(server, obj).ok_or(STATUS_OBJECT_TYPE_MISMATCH)?;
                server.fds.add_fd_completion(
                    fd_id,
                    body.cvalue,
                    body.status,
                    body.information,
                    body.r#async != 0,
                    &server.store,
                    &mut server.sync,
                    &mut server.select,
                    &mut server.completions,
                    &mut server.threads,
                )
            })();
            match res {
                Ok(wakeups) => {
                    server.flush_wakeups(wakeups);
                    write_err(reply, STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::SetFdCompletionMode => {
            server.stats.record_rust(code);
            let body: SetFdCompletionModeRequest = decode_req(req);
            let res = (|| {
                let (obj, _) = resolve_handle(&server.procs, &server.threads, tid, body.handle)?;
                let fd_id = resolve_obj_fd_id(server, obj).ok_or(STATUS_OBJECT_TYPE_MISMATCH)?;
                server
                    .fds
                    .set_fd_completion_mode(fd_id, body.flags, &server.sync)
            })();
            match res {
                Ok(()) => write_err(reply, STATUS_SUCCESS),
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::SetFdDispInfo => {
            server.stats.record_rust(code);
            let body: SetFdDispInfoRequest = decode_req(req);
            match server.fds.handle_set_fd_disp_info(
                tid,
                &body,
                &server.store,
                &server.procs,
                &server.threads,
            ) {
                Ok(()) => write_err(reply, STATUS_SUCCESS),
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::SetFdNameInfo => {
            server.stats.record_rust(code);
            let body: SetFdNameInfoRequest = decode_req(req);
            match server.fds.handle_set_fd_name_info(
                tid,
                &body,
                &req.data,
                &server.store,
                &server.procs,
                &server.threads,
            ) {
                Ok(()) => write_err(reply, STATUS_SUCCESS),
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::SetFdEofInfo => {
            server.stats.record_rust(code);
            let body: SetFdEofInfoRequest = decode_req(req);
            match server.fds.handle_set_fd_eof_info(
                tid,
                &body,
                &server.store,
                &server.procs,
                &server.threads,
            ) {
                Ok(()) => write_err(reply, STATUS_SUCCESS),
                Err(err) => write_err(reply, err),
            }
        }

        // --- Wave 3B: async.c (4) ---
        RequestCode::CancelSync => {
            server.stats.record_rust(code);
            let body: CancelSyncRequest = decode_req(req);
            let wakeups = server.async_io.cancel_sync_for_thread_iosb(
                tid,
                body.iosb,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.completions,
                &mut server.procs,
                &mut server.threads,
            );
            server.flush_wakeups(wakeups);
            server.sync_server_fd_epoll();
            write_err(reply, STATUS_SUCCESS);
        }
        RequestCode::CancelAsync => {
            server.stats.record_rust(code);
            let body: CancelAsyncRequest = decode_req(req);
            let (obj, fd_id, _) = match resolve_handle_fd_id(server, tid, body.handle, 0) {
                Ok(v) => v,
                Err(err) => {
                    write_err(reply, err);
                    return;
                }
            };
            let only_tid = (body.only_thread != 0).then_some(tid);
            let (canceled, wakeups) = server.async_io.cancel_async_for_fd(
                fd_id,
                only_tid,
                body.iosb,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.completions,
                &mut server.procs,
                &mut server.threads,
            );
            server.flush_wakeups(wakeups);
            if let Some(ObjectKind::Socket(sock_id)) = server.store.get(obj).map(|h| &h.kind) {
                server.socks.reselect(*sock_id, &mut server.fds, &server.async_io);
            }
            server.sync_server_fd_epoll();
            // Wine C server/async.c:954: if (!count && !thread) set_error(STATUS_NOT_FOUND).
            let status = if !canceled && only_tid.is_none() {
                crate::protocol::STATUS_NOT_FOUND
            } else {
                STATUS_SUCCESS
            };
            encode_reply_into(reply, &crate::protocol::CancelAsyncReply::default());
            reply.set_error(status);
        }
        RequestCode::GetAsyncResult => {
            server.stats.record_rust(code);
            let body: GetAsyncResultRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            match server.async_io.handle_get_async_result_in_proc_with_delivery(
                pid,
                tid,
                body.user_arg,
                req.reply_max_size() as usize,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.completions,
                &mut server.threads,
            ) {
                Ok((status, _result, out_data, wakeups)) => {
                    server.flush_wakeups(wakeups);
                    reply.fixed.fill(0);
                    if !out_data.is_empty() {
                        reply.set_data(out_data);
                    }
                    reply.set_error(status);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::SetAsyncDirectResult => {
            server.stats.record_rust(code);
            let body: SetAsyncDirectResultRequest = decode_req(req);
            match server.async_io.handle_set_async_direct_result_with_fd(
                tid,
                &body,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.completions,
                &mut server.procs,
                &mut server.threads,
            ) {
                Ok((handle, fd_opt, wakeups)) => {
                    if let Some(fd_id) = fd_opt {
                        server
                            .socks
                            .reselect_by_fd(fd_id, &mut server.fds, &server.async_io);
                    }
                    server.flush_wakeups(wakeups);
                    server.sync_server_fd_epoll();
                    encode_reply_into(
                        reply,
                        &SetAsyncDirectResultReply {
                            handle,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }

        // --- Wave 3B: completion.c (6) ---
        RequestCode::CreateCompletion => {
            server.stats.record_rust(code);
            let body: CreateCompletionRequest = decode_req(req);
            match server.completions.create_completion(
                &mut server.store,
                &server.ns,
                &mut server.procs,
                &server.threads,
                &mut server.sync,
                tid,
                body.access,
                body.concurrent,
                &req.data,
            ) {
                Ok((handle, status)) => {
                    encode_reply_into(
                        reply,
                        &CreateCompletionReply {
                            handle,
                            ..Default::default()
                        },
                    );
                    reply.set_error(status);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::OpenCompletion => {
            server.stats.record_rust(code);
            let body: OpenCompletionRequest = decode_req(req);
            match server.completions.open_completion_grab(
                &mut server.store,
                &server.ns,
                &mut server.procs,
                &server.threads,
                tid,
                body.access,
                body.attributes,
                body.rootdir,
                &req.data,
            ) {
                Ok(handle) => {
                    encode_reply_into(
                        reply,
                        &OpenCompletionReply {
                            handle,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::AddCompletion => {
            server.stats.record_rust(code);
            let body: AddCompletionRequest = decode_req(req);
            match server.completions.handle_add_completion(
                tid,
                &body,
                &server.store,
                &mut server.sync,
                &mut server.select,
                &server.procs,
                &mut server.threads,
            ) {
                Ok(wakeups) => {
                    server.flush_wakeups(wakeups);
                    write_err(reply, STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::RemoveCompletion => {
            server.stats.record_rust(code);
            let body: RemoveCompletionRequest = decode_req(req);
            match server.completions.handle_remove_completion(
                tid,
                &body,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.procs,
                &mut server.threads,
            ) {
                Ok(RemoveCompletionOutcome::Immediate(pkt)) => {
                    encode_reply_into(
                        reply,
                        &RemoveCompletionReply {
                            ckey: pkt.ckey,
                            cvalue: pkt.cvalue,
                            information: pkt.information,
                            status: pkt.status,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Ok(RemoveCompletionOutcome::Pending { wait_handle }) => {
                    encode_reply_into(
                        reply,
                        &RemoveCompletionReply {
                            wait_handle,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_PENDING);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::GetThreadCompletion => {
            server.stats.record_rust(code);
            match server.completions.handle_get_thread_completion(
                tid,
                &mut server.procs,
                &mut server.threads,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.tokens,
            ) {
                Ok(pkt) => {
                    encode_reply_into(
                        reply,
                        &GetThreadCompletionReply {
                            ckey: pkt.ckey,
                            cvalue: pkt.cvalue,
                            information: pkt.information,
                            status: pkt.status,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::QueryCompletion => {
            server.stats.record_rust(code);
            let body: QueryCompletionRequest = decode_req(req);
            match server.completions.handle_query_completion(
                tid,
                body.handle,
                &server.store,
                &server.procs,
                &server.threads,
            ) {
                Ok(depth) => {
                    encode_reply_into(
                        reply,
                        &QueryCompletionReply {
                            depth,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }

        // --- Wave 3B: file.c (4) ---
        RequestCode::CreateFile => {
            server.stats.record_rust(code);
            handle_create_file_dispatch(server, tid, req, reply);
        }
        RequestCode::AllocFileHandle => {
            server.stats.record_rust(code);
            let body: AllocFileHandleRequest = decode_req(req);
            match file::handle_alloc_file_handle(
                tid,
                &body,
                &mut server.fds,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.completions,
                &mut server.procs,
                &server.threads,
            ) {
                Ok(handle) => {
                    encode_reply_into(
                        reply,
                        &AllocFileHandleReply {
                            handle,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::LockFile => {
            server.stats.record_rust(code);
            let body: LockFileRequest = decode_req(req);
            match file::handle_lock_file(
                tid,
                &body,
                &mut server.fds,
                &mut server.store,
                &mut server.sync,
                &mut server.procs,
                &server.threads,
            ) {
                Ok((handle, overlapped, status)) => {
                    encode_reply_into(
                        reply,
                        &LockFileReply {
                            handle,
                            overlapped,
                            ..Default::default()
                        },
                    );
                    reply.set_error(status);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::UnlockFile => {
            server.stats.record_rust(code);
            let body: UnlockFileRequest = decode_req(req);
            match file::handle_unlock_file(
                tid,
                &body,
                &mut server.fds,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &server.procs,
                &server.threads,
            ) {
                Ok(wakeups) => {
                    server.flush_wakeups(wakeups);
                    write_err(reply, STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }

        // --- Wave 3B: registry.c file-backed load_registry (1) ---
        RequestCode::LoadRegistry => {
            server.stats.record_rust(code);
            let body: LoadRegistryRequest = decode_req(req);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let (attr, sd, name_bytes, _after_data) = match parse_object_attributes(&req.data) {
                Ok(parts) => parts,
                Err(status) => {
                    write_err(reply, status);
                    return;
                }
            };
            // Wine C server/registry.c:2479-2483: load_registry requires SeRestorePrivilege.
            if !thread_has_privilege(server, tid, crate::standalone::token::SE_RESTORE_PRIVILEGE) {
                write_err(reply, crate::protocol::STATUS_PRIVILEGE_NOT_HELD);
                return;
            }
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
            let (_obj, fd_id, _) = match resolve_handle_fd_id(server, tid, body.file, FILE_READ_DATA)
            {
                Ok(v) => v,
                Err(err) => {
                    write_err(reply, err);
                    return;
                }
            };
            let Some(raw_fd) = server.fds.get_unix_fd(fd_id) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let name = bytes_to_utf16(name_bytes);
            let wow64 = current_is_wow64(server, pid);
            match server.registry.create_key_core_with_notifies(
                parent_key,
                &name,
                &[],
                sd,
                0,
                0,
                attr.attributes,
                wow64,
            ) {
                Ok((kid, _status, notifies)) => {
                    match server.registry.load_registry_from_fd(kid, raw_fd) {
                        Ok(()) => {
                            server.fire_registry_notifies(notifies);
                            write_err(reply, STATUS_SUCCESS);
                        }
                        Err(err) => write_err(reply, err),
                    }
                }
                Err(err) => write_err(reply, err),
            }
        }

        // --- Wave 3B: mapping.c (13) ---
        RequestCode::CreateMapping => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.mappings.create_mapping(
                    &mut server.fds,
                    &mut server.store,
                    &server.ns,
                    &mut server.sync,
                    &mut server.procs,
                    &server.threads,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::OpenMapping => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.mappings.open_mapping(
                    &mut server.store,
                    &server.ns,
                    &mut server.procs,
                    &server.threads,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::GetMappingInfo => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.mappings.get_mapping_info(
                    &server.fds,
                    &mut server.store,
                    &mut server.procs,
                    &server.threads,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::GetImageMapAddress => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.mappings.get_image_map_address(
                    &server.fds,
                    &server.store,
                    &server.procs,
                    &server.threads,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::MapView => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.mappings.map_view(
                    &server.fds,
                    &server.store,
                    &mut server.procs,
                    &server.threads,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::MapImageView => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.mappings.map_image_view(
                    &server.fds,
                    &server.store,
                    &mut server.procs,
                    &mut server.threads,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::MapBuiltinView => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server
                    .mappings
                    .map_builtin_view(&mut server.procs, &mut server.threads, tid, req),
            );
        }
        RequestCode::GetImageViewInfo => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server
                    .mappings
                    .get_image_view_info(&server.store, &server.procs, &server.threads, tid, req),
            );
        }
        RequestCode::UnmapView => {
            server.stats.record_rust(code);
            let (r, wakeups) = server.mappings.unmap_view(
                &mut server.fds,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.completions,
                &mut server.procs,
                &server.threads,
                tid,
                req,
            );
            server.flush_wakeups(wakeups);
            assign_reply(reply, r);
        }
        RequestCode::GetMappingCommittedRange => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server
                    .mappings
                    .get_mapping_committed_range(&server.procs, &server.threads, tid, req),
            );
        }
        RequestCode::AddMappingCommittedRange => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.mappings.add_mapping_committed_range(
                    &server.procs,
                    &server.threads,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::IsSameMapping => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server
                    .mappings
                    .is_same_mapping(&server.fds, &server.procs, &server.threads, tid, req),
            );
        }
        RequestCode::GetMappingFilename => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.mappings.get_mapping_filename(
                    &server.fds,
                    &server.store,
                    &server.procs,
                    &server.threads,
                    tid,
                    req,
                ),
            );
        }

        // --- Wave 3B: named_pipe.c (3) ---
        RequestCode::CreateNamedPipe => {
            server.stats.record_rust(code);
            let body: CreateNamedPipeRequest = decode_req(req);
            match server.pipes.create_named_pipe(
                tid,
                body.access,
                body.options,
                body.sharing,
                body.disposition as i32,
                body.maxinstances,
                body.outsize,
                body.insize,
                body.timeout,
                body.flags,
                &req.data,
                &mut server.store,
                &server.ns,
                &mut server.fds,
                &mut server.async_io,
                &mut server.sync,
                &mut server.select,
                &mut server.completions,
                &mut server.procs,
                &mut server.threads,
            ) {
                Ok((handle, created, wakeups)) => {
                    server.flush_wakeups(wakeups);
                    server.sync_server_fd_epoll();
                    encode_reply_into(
                        reply,
                        &CreateNamedPipeReply {
                            handle,
                            created: i32::from(created),
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::SetNamedPipeInfo => {
            server.stats.record_rust(code);
            let body: SetNamedPipeInfoRequest = decode_req(req);
            match server.pipes.handle_set_named_pipe_info(
                tid,
                body.handle,
                body.flags,
                &server.store,
                &server.procs,
                &server.threads,
            ) {
                Ok(()) => write_err(reply, STATUS_SUCCESS),
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::QueryDirectoryFile => {
            server.stats.record_rust(code);
            let body: QueryDirectoryFileRequest = decode_req(req);
            match server.pipes.query_directory_file(
                tid,
                body.handle,
                body.restart_scan != 0,
                req.reply_max_size() as usize,
                &server.store,
                &server.procs,
                &server.threads,
            ) {
                Ok((total_len, data)) => {
                    write_u32_reply_with_data(
                        reply,
                        STATUS_SUCCESS,
                        &QueryDirectoryFileReply {
                            total_len,
                            ..Default::default()
                        },
                        data,
                    );
                }
                Err(err) => write_err(reply, err),
            }
        }

        // --- Wave 3B: sock.c (7) ---
        RequestCode::RecvSocket => {
            server.stats.record_rust(code);
            let body: RecvSocketRequest = decode_req(req);
            match server.socks.handle_recv_socket(
                tid,
                &body,
                &mut server.fds,
                &mut server.async_io,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.completions,
                &mut server.procs,
                &mut server.threads,
            ) {
                Ok((r, wakeups)) => {
                    server.flush_wakeups(wakeups);
                    server.sync_server_fd_epoll();
                    let status = r.__header.error;
                    encode_reply_into(reply, &r);
                    reply.set_error(status);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::SendSocket => {
            server.stats.record_rust(code);
            let body: SendSocketRequest = decode_req(req);
            match server.socks.handle_send_socket(
                tid,
                &body,
                &mut server.fds,
                &mut server.async_io,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.completions,
                &mut server.procs,
                &mut server.threads,
            ) {
                Ok((r, wakeups)) => {
                    server.flush_wakeups(wakeups);
                    server.sync_server_fd_epoll();
                    let status = r.__header.error;
                    encode_reply_into(reply, &r);
                    reply.set_error(status);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::SocketGetEvents => {
            server.stats.record_rust(code);
            let body: SocketGetEventsRequest = decode_req(req);
            match server.socks.handle_socket_get_events(
                tid,
                &body,
                req.reply_max_size() as usize,
                &mut server.fds,
                &server.async_io,
                &server.store,
                &mut server.sync,
                &server.procs,
                &server.threads,
            ) {
                Ok((r, data)) => {
                    server.sync_server_fd_epoll();
                    write_u32_reply_with_data(reply, STATUS_SUCCESS, &r, data);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::SocketSendIcmpId => {
            server.stats.record_rust(code);
            let body: SocketSendIcmpIdRequest = decode_req(req);
            match server.socks.handle_socket_send_icmp_id(
                tid,
                &body,
                &server.store,
                &server.procs,
                &server.threads,
            ) {
                Ok(()) => write_err(reply, STATUS_SUCCESS),
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::SocketGetIcmpId => {
            server.stats.record_rust(code);
            let body: SocketGetIcmpIdRequest = decode_req(req);
            match server.socks.handle_socket_get_icmp_id(
                tid,
                &body,
                &server.store,
                &server.procs,
                &server.threads,
            ) {
                Ok(r) => {
                    encode_reply_into(reply, &r);
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::GetTcpConnections => {
            server.stats.record_rust(code);
            let body: crate::protocol::GetTcpConnectionsRequest = decode_req(req);
            let (r, data) = server.socks.handle_get_tcp_connections(
                body.state_filter,
                req.reply_max_size() as usize,
                &server.fds,
                &server.store,
                &server.procs,
            );
            let status = r.__header.error;
            write_u32_reply_with_data(reply, status, &r, data);
        }
        RequestCode::GetUdpEndpoints => {
            server.stats.record_rust(code);
            let (r, data) = server.socks.handle_get_udp_endpoints(
                req.reply_max_size() as usize,
                &server.store,
                &server.procs,
            );
            let status = r.__header.error;
            write_u32_reply_with_data(reply, status, &r, data);
        }

        // --- Wave 3B: device.c (10) ---
        RequestCode::SetIrpResult => {
            server.stats.record_rust(code);
            let body: SetIrpResultRequest = decode_req(req);
            match server.devices.set_irp_result(
                &body,
                &req.data,
                &mut server.store,
                &server.ns,
                &mut server.fds,
                &mut server.sync,
                &mut server.select,
                &mut server.async_io,
                &mut server.completions,
                &mut server.procs,
                &mut server.threads,
                tid,
            ) {
                Ok(wakeups) => {
                    server.flush_wakeups(wakeups);
                    write_err(reply, STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::CreateDeviceManager => {
            server.stats.record_rust(code);
            let body: CreateDeviceManagerRequest = decode_req(req);
            match server.devices.create_device_manager(
                &body,
                &mut server.store,
                &mut server.procs,
                &server.threads,
                &mut server.sync,
                tid,
            ) {
                Ok(handle) => {
                    encode_reply_into(
                        reply,
                        &CreateDeviceManagerReply {
                            handle,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::CreateDevice => {
            server.stats.record_rust(code);
            let body: CreateDeviceRequest = decode_req(req);
            match server.devices.create_device(
                &body,
                &req.data,
                &mut server.store,
                &server.ns,
                &server.procs,
                &server.threads,
                tid,
            ) {
                Ok(_obj) => {
                    encode_reply_into(reply, &CreateDeviceReply::default());
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::DeleteDevice => {
            server.stats.record_rust(code);
            let body: DeleteDeviceRequest = decode_req(req);
            match server.devices.delete_device(
                &body,
                &mut server.store,
                &server.ns,
                &mut server.fds,
                &mut server.sync,
                &mut server.select,
                &mut server.async_io,
                &mut server.completions,
                &mut server.procs,
                &mut server.threads,
                tid,
            ) {
                Ok(wakeups) => {
                    server.flush_wakeups(wakeups);
                    write_err(reply, STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::GetNextDeviceRequest => {
            server.stats.record_rust(code);
            let body: GetNextDeviceRequestRequest = decode_req(req);
            match server.devices.get_next_device_request(
                &body,
                &req.data,
                req.reply_max_size() as usize,
                &mut server.store,
                &server.ns,
                &mut server.fds,
                &mut server.sync,
                &mut server.select,
                &mut server.async_io,
                &mut server.completions,
                &mut server.procs,
                &mut server.threads,
                tid,
            ) {
                Ok(next) => {
                    server.flush_wakeups(next.wakeups);
                    write_u32_reply_with_data(reply, STATUS_SUCCESS, &next.reply, next.payload);
                }
                Err(NextDeviceRequestError {
                    status,
                    in_size,
                    client_tid,
                    client_thread,
                    wakeups,
                }) => {
                    server.flush_wakeups(wakeups);
                    encode_reply_into(
                        reply,
                        &GetNextDeviceRequestReply {
                            client_tid,
                            client_thread,
                            in_size,
                            ..Default::default()
                        },
                    );
                    reply.set_error(status);
                }
            }
        }
        RequestCode::GetKernelObjectPtr => {
            server.stats.record_rust(code);
            let body: GetKernelObjectPtrRequest = decode_req(req);
            match server.devices.get_kernel_object_ptr(
                &body,
                &server.store,
                &server.procs,
                &server.threads,
                tid,
            ) {
                Ok(user_ptr) => {
                    encode_reply_into(
                        reply,
                        &GetKernelObjectPtrReply {
                            user_ptr,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::SetKernelObjectPtr => {
            server.stats.record_rust(code);
            let body: SetKernelObjectPtrRequest = decode_req(req);
            match server.devices.set_kernel_object_ptr(
                &body,
                &server.store,
                &server.procs,
                &server.threads,
                tid,
            ) {
                Ok(()) => write_err(reply, STATUS_SUCCESS),
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::GrabKernelObject => {
            server.stats.record_rust(code);
            let body: GrabKernelObjectRequest = decode_req(req);
            match server.devices.grab_kernel_object(
                &body,
                &mut server.store,
                &server.procs,
                &server.threads,
                tid,
            ) {
                Ok(()) => write_err(reply, STATUS_SUCCESS),
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::ReleaseKernelObject => {
            server.stats.record_rust(code);
            let body: ReleaseKernelObjectRequest = decode_req(req);
            match server.devices.release_kernel_object(
                &body,
                &mut server.store,
                &server.ns,
                &mut server.fds,
                &mut server.sync,
                &mut server.select,
                &mut server.async_io,
                &mut server.completions,
                &mut server.procs,
                &mut server.threads,
                tid,
            ) {
                Ok(wakeups) => {
                    server.flush_wakeups(wakeups);
                    write_err(reply, STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::GetKernelObjectHandle => {
            server.stats.record_rust(code);
            let body: GetKernelObjectHandleRequest = decode_req(req);
            match server.devices.get_kernel_object_handle(
                &body,
                &mut server.store,
                &mut server.procs,
                &server.threads,
                tid,
            ) {
                Ok(handle) => {
                    encode_reply_into(
                        reply,
                        &GetKernelObjectHandleReply {
                            handle,
                            ..Default::default()
                        },
                    );
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }

        // --- Wave 3B: console.c (1) ---
        RequestCode::GetNextConsoleRequest => {
            server.stats.record_rust(code);
            let body: GetNextConsoleRequestRequest = decode_req(req);
            match server.consoles.handle_get_next_console_request(
                &body,
                &req.data,
                req.reply_max_size() as usize,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.async_io,
                &mut server.completions,
                &mut server.procs,
                &mut server.threads,
                tid,
            ) {
                Ok(next) => {
                    server.flush_wakeups(next.wakeups);
                    write_u32_reply_with_data(reply, STATUS_SUCCESS, &next.reply, next.payload);
                }
                Err(NextConsoleRequestError {
                    status,
                    out_size,
                    wakeups,
                }) => {
                    server.flush_wakeups(wakeups);
                    encode_reply_into(
                        reply,
                        &GetNextConsoleRequestReply {
                            out_size,
                            ..Default::default()
                        },
                    );
                    reply.set_error(status);
                }
            }
        }

        // --- Wave 3B: d3dkmt.c (8) ---
        RequestCode::D3dkmtObjectCreate => {
            server.stats.record_rust(code);
            let body: D3dkmtObjectCreateRequest = decode_req(req);
            match server.d3dkmt.d3dkmt_object_create(
                &body,
                &req.data,
                tid,
                &mut server.procs,
                &server.threads,
                &mut server.store,
                &mut server.fds,
                &mut server.sync,
            ) {
                Ok(r) => {
                    encode_reply_into(reply, &r);
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::D3dkmtObjectUpdate => {
            server.stats.record_rust(code);
            let body: D3dkmtObjectUpdateRequest = decode_req(req);
            match server.d3dkmt.d3dkmt_object_update(&body, &req.data) {
                Ok(()) => write_err(reply, STATUS_SUCCESS),
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::D3dkmtObjectQuery => {
            server.stats.record_rust(code);
            let body: D3dkmtObjectQueryRequest = decode_req(req);
            match server.d3dkmt.d3dkmt_object_query(
                &body,
                tid,
                &server.procs,
                &server.threads,
                &server.store,
            ) {
                Ok(r) => {
                    encode_reply_into(reply, &r);
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::D3dkmtObjectOpen => {
            server.stats.record_rust(code);
            let body: D3dkmtObjectOpenRequest = decode_req(req);
            match server.d3dkmt.d3dkmt_object_open(
                &body,
                req.reply_max_size() as usize,
                tid,
                &mut server.procs,
                &server.threads,
                &mut server.store,
            ) {
                Ok((r, data)) => {
                    write_u32_reply_with_data(reply, STATUS_SUCCESS, &r, data);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::D3dkmtShareObjects => {
            server.stats.record_rust(code);
            let body: D3dkmtShareObjectsRequest = decode_req(req);
            match server.d3dkmt.d3dkmt_share_objects(
                &body,
                &req.data,
                tid,
                &mut server.procs,
                &server.threads,
                &mut server.store,
                &server.ns,
            ) {
                Ok((status, r)) => {
                    encode_reply_into(reply, &r);
                    reply.set_error(status);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::D3dkmtObjectOpenName => {
            server.stats.record_rust(code);
            let body: D3dkmtObjectOpenNameRequest = decode_req(req);
            match server.d3dkmt.d3dkmt_object_open_name(
                &body,
                &req.data,
                tid,
                &mut server.procs,
                &server.threads,
                &mut server.store,
                &server.ns,
            ) {
                Ok(r) => {
                    encode_reply_into(reply, &r);
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::D3dkmtMutexAcquire => {
            server.stats.record_rust(code);
            let body: D3dkmtMutexAcquireRequest = decode_req(req);
            let (status, r) = server.d3dkmt.d3dkmt_mutex_acquire(
                &body,
                tid,
                &mut server.procs,
                &server.threads,
                &mut server.store,
                &mut server.sync,
            );
            // Task 8 hint: ALWAYS serialize reply.wait_handle even on STATUS_PENDING!
            encode_reply_into(reply, &r);
            reply.set_error(status);
        }
        RequestCode::D3dkmtMutexRelease => {
            server.stats.record_rust(code);
            let body: D3dkmtMutexReleaseRequest = decode_req(req);
            match server.d3dkmt.d3dkmt_mutex_release(
                &body,
                tid,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
            ) {
                Ok(mut wakeups) => {
                    wakeups.extend(server.d3dkmt.close_orphaned_fds(
                        &mut server.store,
                        &mut server.fds,
                        &mut server.sync,
                        &mut server.select,
                        &mut server.completions,
                    ));
                    server.flush_wakeups(wakeups);
                    server.sync_server_fd_epoll();
                    write_err(reply, STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }

        // --- Wave 3B: change.c (3) ---
        RequestCode::GetDirectoryCacheEntry => {
            server.stats.record_rust(code);
            let body: GetDirectoryCacheEntryRequest = decode_req(req);
            let (status, r, data) = server.changes.handle_get_directory_cache_entry(
                &body,
                req.reply_max_size() as usize,
                tid,
                &server.procs,
                &server.threads,
                &server.store,
            );
            write_u32_reply_with_data(reply, status, &r, data);
        }
        RequestCode::ReadDirectoryChanges => {
            server.stats.record_rust(code);
            let body: ReadDirectoryChangesRequest = decode_req(req);
            match server.changes.handle_read_directory_changes(
                &body,
                tid,
                &mut server.procs,
                &mut server.threads,
                &mut server.store,
                &server.fds,
                &mut server.sync,
                &mut server.select,
                &mut server.completions,
                &mut server.async_io,
            ) {
                Ok((status, wakeups)) => {
                    server.flush_wakeups(wakeups);
                    server.sync_server_fd_epoll();
                    write_err(reply, status);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::ReadChange => {
            server.stats.record_rust(code);
            let body: ReadChangeRequest = decode_req(req);
            match server.changes.handle_read_change(
                &body,
                req.reply_max_size() as usize,
                tid,
                &server.procs,
                &server.threads,
                &server.store,
            ) {
                Ok(data) => {
                    reply.fixed.fill(0);
                    if !data.is_empty() {
                        reply.set_data(data);
                    }
                    reply.set_error(STATUS_SUCCESS);
                }
                Err(err) => write_err(reply, err),
            }
        }

        // --- Wave 3B: ptrace.rs (4) ---
        RequestCode::ReadProcessMemory => {
            server.stats.record_rust(code);
            let body: ReadProcessMemoryRequest = decode_req(req);
            match ptrace::handle_read_process_memory(
                &server.procs,
                &server.threads,
                tid,
                body.handle,
                body.addr,
                req.reply_max_size() as usize,
            ) {
                Ok((status, data)) => {
                    reply.fixed.fill(0);
                    if !data.is_empty() {
                        reply.set_data(data);
                    }
                    reply.set_error(status);
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::WriteProcessMemory => {
            server.stats.record_rust(code);
            let body: WriteProcessMemoryRequest = decode_req(req);
            // Task 9 hint: preserve `written` even on STATUS_PARTIAL_COPY.
            let (status, written) = ptrace::write_process_memory_raw(
                &server.procs,
                &server.threads,
                tid,
                body.handle,
                body.addr,
                &req.data,
            );
            encode_reply_into(
                reply,
                &WriteProcessMemoryReply {
                    written,
                    ..Default::default()
                },
            );
            reply.set_error(status);
        }
        RequestCode::GetThreadContext => {
            server.stats.record_rust(code);
            let body: crate::protocol::GetThreadContextRequest = decode_req(req);
            match thread::handle_get_thread_context_cooperative(
                &mut server.procs,
                &mut server.threads,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.tokens,
                &mut server.completions,
                tid,
                &body,
                req.reply_max_size() as usize,
            ) {
                Ok(out) => {
                    server.flush_wakeups(out.wakeups);
                    write_u32_reply_with_data(
                        reply,
                        out.status,
                        &crate::protocol::GetThreadContextReply {
                            self_: i32::from(out.is_self),
                            handle: out.handle,
                            ..Default::default()
                        },
                        out.data,
                    );
                }
                Err(err) => write_err(reply, err),
            }
        }
        RequestCode::SetThreadContext => {
            server.stats.record_rust(code);
            let body: crate::protocol::SetThreadContextRequest = decode_req(req);
            match thread::handle_set_thread_context_cooperative(
                &server.procs,
                &mut server.threads,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                tid,
                &body,
                &req.data,
            ) {
                Ok(out) => {
                    server.flush_wakeups(out.wakeups);
                    reply.fixed.fill(0);
                    reply.set_error(out.status);
                }
                Err(err) => write_err(reply, err),
            }
        }

        // --- Wave 3C: User Handles (2) ---
        RequestCode::AllocUserHandle => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let Some(ref sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                crate::standalone::user::handle_alloc_user_handle(
                    &mut server.user_handles,
                    sess,
                    tid,
                    pid,
                    req,
                ),
            );
        }
        RequestCode::FreeUserHandle => {
            server.stats.record_rust(code);
            let Some(ref sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                crate::standalone::user::handle_free_user_handle(
                    &mut server.user_handles,
                    sess,
                    req,
                ),
            );
        }

        // --- Wave 3C: Window Stations & Desktops (17) ---
        RequestCode::CreateWinstation => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.winstas.handle_create_winstation(
                    &mut server.procs,
                    &server.threads,
                    &mut server.store,
                    &server.ns,
                    &mut server.atoms,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::OpenWinstation => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.winstas.handle_open_winstation(
                    &mut server.procs,
                    &server.threads,
                    &mut server.store,
                    &server.ns,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::CloseWinstation => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.winstas.handle_close_winstation(
                    &mut server.procs,
                    &server.threads,
                    &mut server.store,
                    &server.ns,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::GetProcessWinstation => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.winstas.handle_get_process_winstation(
                    &server.procs,
                    &server.threads,
                    tid,
                ),
            );
        }
        RequestCode::SetProcessWinstation => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.winstas.handle_set_process_winstation(
                    &mut server.procs,
                    &server.threads,
                    &server.store,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::EnumWinstation => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.winstas.handle_enum_winstation(
                    &server.procs,
                    &server.threads,
                    &server.store,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::SetWinstationMonitors => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.winstas.handle_set_winstation_monitors(
                    &server.procs,
                    &server.threads,
                    &server.store,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::CreateDesktop => {
            server.stats.record_rust(code);
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server.winstas.handle_create_desktop(
                    &mut server.procs,
                    &server.threads,
                    &mut server.store,
                    sess,
                    &mut server.mappings,
                    &server.ns,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::OpenDesktop => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.winstas.handle_open_desktop(
                    &mut server.procs,
                    &server.threads,
                    &mut server.store,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::OpenInputDesktop => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.winstas.handle_open_input_desktop(
                    &mut server.procs,
                    &server.threads,
                    &mut server.store,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::SetInputDesktop => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.winstas.handle_set_input_desktop(
                    &server.procs,
                    &server.threads,
                    &server.store,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::CloseDesktop => {
            server.stats.record_rust(code);
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server.winstas.handle_close_desktop(
                    &mut server.procs,
                    &server.threads,
                    &mut server.store,
                    sess,
                    &server.ns,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::GetThreadDesktop => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.winstas.handle_get_thread_desktop(
                    &server.threads,
                    &server.store,
                    req,
                ),
            );
        }
        RequestCode::SetThreadDesktop => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.winstas.handle_set_thread_desktop(
                    &mut server.procs,
                    &mut server.threads,
                    &server.store,
                    tid,
                    req,
                ),
            );
        }
        RequestCode::GetThreadLayout => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.winstas.handle_get_thread_layout(&server.threads, req),
            );
        }
        RequestCode::SetThreadLayout => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.winstas.handle_set_thread_layout(&mut server.threads, req),
            );
        }
        RequestCode::SetUserObjectInfo => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.winstas.handle_set_user_object_info(
                    &server.procs,
                    &server.threads,
                    &server.store,
                    tid,
                    req,
                ),
            );
        }

        // --- Wave 3C: Window Classes (4) ---
        RequestCode::CreateClass => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server.classes.handle_create_class(
                    pid,
                    sess,
                    &mut server.mappings,
                    &mut server.atoms,
                    req,
                ),
            );
        }
        RequestCode::DestroyClass => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server
                    .classes
                    .handle_destroy_class(pid, sess, &mut server.atoms, req),
            );
        }
        RequestCode::SetClassInfo => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let body: crate::protocol::SetClassInfoRequest = decode_req(req);
            let target_class = server.windows.window_class(body.window).ok();
            assign_reply(
                reply,
                server.classes.handle_set_class_info(pid, target_class, req),
            );
        }
        RequestCode::GetClassInfo => {
            server.stats.record_rust(code);
            let body: crate::protocol::GetClassInfoRequest = decode_req(req);
            let target_class = server.windows.window_class(body.window).ok();
            assign_reply(reply, server.classes.handle_get_class_info(target_class, req));
        }

        // --- Wave 3C: Windows & Regions (31) ---
        RequestCode::CreateWindow => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            // Match Wine C `server/window.c:create_window` (line 724):
            // ensure calling thread has a message queue before creating a window
            // so paint-count deltas and messages are never dropped.
            let _ = server.queues.get_or_create_queue(
                tid,
                &mut server.threads,
                &server.winstas,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                sess,
                &mut server.mappings,
            );
            assign_reply(
                reply,
                server.windows.handle_create_window(
                    tid,
                    pid,
                    &mut server.winstas,
                    &mut server.classes,
                    &mut server.user_handles,
                    sess,
                    &mut server.mappings,
                    &mut server.threads,
                    &server.store,
                    &server.atoms,
                    req,
                ),
            );
        }
        RequestCode::DestroyWindow => {
            server.stats.record_rust(code);
            let (r, destroyed, deltas) = {
                let Some(ref mut sess) = server.session_shm else {
                    write_err(reply, STATUS_UNSUCCESSFUL);
                    return;
                };
                server.windows.handle_destroy_window(
                    tid,
                    &mut server.winstas,
                    &mut server.classes,
                    &mut server.user_handles,
                    sess,
                    &mut server.threads,
                    &mut server.atoms,
                    req,
                )
            };
            server.apply_destroyed_windows(&destroyed);
            server.apply_paint_deltas(&deltas);
            assign_reply(reply, r);
        }
        RequestCode::GetDesktopWindow => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server.windows.handle_get_desktop_window(
                    tid,
                    pid,
                    &mut server.winstas,
                    &mut server.classes,
                    &mut server.user_handles,
                    sess,
                    &mut server.mappings,
                    &mut server.threads,
                    &server.store,
                    &mut server.atoms,
                    req,
                ),
            );
        }
        RequestCode::SetDesktopShellWindows => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.windows.handle_set_desktop_shell_windows(
                    tid,
                    &mut server.winstas,
                    &server.threads,
                    &server.store,
                    req,
                ),
            );
        }
        RequestCode::SetParent => {
            server.stats.record_rust(code);
            assign_reply(reply, server.windows.handle_set_parent(req));
        }
        RequestCode::GetWindowParents => {
            server.stats.record_rust(code);
            assign_reply(reply, server.windows.handle_get_window_parents(req));
        }
        RequestCode::GetWindowList => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server.windows.handle_get_window_list(
                    tid,
                    pid,
                    &server.procs,
                    &server.winstas,
                    &server.threads,
                    &server.store,
                    req,
                ),
            );
        }
        RequestCode::GetClassWindows => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.windows.handle_get_class_windows(
                    tid,
                    &server.winstas,
                    &server.classes,
                    &server.threads,
                    &server.store,
                    &server.atoms,
                    req,
                ),
            );
        }
        RequestCode::GetWindowChildrenFromPoint => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.windows.handle_get_window_children_from_point(req),
            );
        }
        RequestCode::GetWindowTree => {
            server.stats.record_rust(code);
            assign_reply(reply, server.windows.handle_get_window_tree(req));
        }
        RequestCode::SetWindowPos => {
            server.stats.record_rust(code);
            let (r, deltas) = server.windows.handle_set_window_pos(req);
            server.apply_paint_deltas(&deltas);
            assign_reply(reply, r);
        }
        RequestCode::GetWindowRectangles => {
            server.stats.record_rust(code);
            assign_reply(reply, server.windows.handle_get_window_rectangles(req));
        }
        RequestCode::GetWindowInfo => {
            server.stats.record_rust(code);
            assign_reply(reply, server.windows.handle_get_window_info(req));
        }
        RequestCode::InitWindowInfo => {
            server.stats.record_rust(code);
            assign_reply(reply, server.windows.handle_init_window_info(req));
        }
        RequestCode::SetWindowInfo => {
            server.stats.record_rust(code);
            assign_reply(reply, server.windows.handle_set_window_info(tid, req));
        }
        RequestCode::SetWindowOwner => {
            server.stats.record_rust(code);
            assign_reply(reply, server.windows.handle_set_window_owner(req));
        }
        RequestCode::GetWindowText => {
            server.stats.record_rust(code);
            assign_reply(reply, server.windows.handle_get_window_text(req));
        }
        RequestCode::SetWindowText => {
            server.stats.record_rust(code);
            assign_reply(reply, server.windows.handle_set_window_text(req));
        }
        RequestCode::GetWindowsOffset => {
            server.stats.record_rust(code);
            assign_reply(reply, server.windows.handle_get_windows_offset(req));
        }
        RequestCode::GetVisibleRegion => {
            server.stats.record_rust(code);
            assign_reply(reply, server.windows.handle_get_visible_region(req));
        }
        RequestCode::GetWindowRegion => {
            server.stats.record_rust(code);
            assign_reply(reply, server.windows.handle_get_window_region(req));
        }
        RequestCode::SetWindowRegion => {
            server.stats.record_rust(code);
            let (r, deltas) = server.windows.handle_set_window_region(req);
            server.apply_paint_deltas(&deltas);
            assign_reply(reply, r);
        }
        RequestCode::GetUpdateRegion => {
            server.stats.record_rust(code);
            let (r, deltas) = server.windows.handle_get_update_region(req);
            server.apply_paint_deltas(&deltas);
            assign_reply(reply, r);
        }
        RequestCode::RedrawWindow => {
            server.stats.record_rust(code);
            let (r, deltas) = server.windows.handle_redraw_window(
                tid,
                &server.winstas,
                &server.threads,
                &server.store,
                req,
            );
            server.apply_paint_deltas(&deltas);
            assign_reply(reply, r);
        }
        RequestCode::SetWindowProperty => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server
                    .windows
                    .handle_set_window_property(&mut server.atoms, req),
            );
        }
        RequestCode::RemoveWindowProperty => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server
                    .windows
                    .handle_remove_window_property(&mut server.atoms, req),
            );
        }
        RequestCode::GetWindowProperty => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.windows.handle_get_window_property(&server.atoms, req),
            );
        }
        RequestCode::GetWindowProperties => {
            server.stats.record_rust(code);
            assign_reply(reply, server.windows.handle_get_window_properties(req));
        }
        RequestCode::SetWindowLayeredInfo => {
            server.stats.record_rust(code);
            let (r, deltas) = server.windows.handle_set_window_layered_info(req);
            server.apply_paint_deltas(&deltas);
            assign_reply(reply, r);
        }
        RequestCode::GetWindowLayeredInfo => {
            server.stats.record_rust(code);
            assign_reply(reply, server.windows.handle_get_window_layered_info(req));
        }
        RequestCode::UpdateWindowZorder => {
            server.stats.record_rust(code);
            assign_reply(reply, server.windows.handle_update_window_zorder(req));
        }

        // --- Wave 3C: Hooks (5) ---
        RequestCode::SetHook => {
            server.stats.record_rust(code);
            let (r, updates) = {
                let Some(ref sess) = server.session_shm else {
                    write_err(reply, STATUS_UNSUCCESSFUL);
                    return;
                };
                server.hooks.handle_set_hook(
                    tid,
                    &server.winstas,
                    &server.procs,
                    &mut server.threads,
                    &server.store,
                    &mut server.user_handles,
                    sess,
                    req,
                )
            };
            server.apply_hook_updates(&updates);
            assign_reply(reply, r);
        }
        RequestCode::RemoveHook => {
            server.stats.record_rust(code);
            let (r, updates) = {
                let Some(ref sess) = server.session_shm else {
                    write_err(reply, STATUS_UNSUCCESSFUL);
                    return;
                };
                server.hooks.handle_remove_hook(
                    tid,
                    &server.winstas,
                    &mut server.threads,
                    &mut server.user_handles,
                    sess,
                    req,
                )
            };
            server.apply_hook_updates(&updates);
            assign_reply(reply, r);
        }
        RequestCode::StartHookChain => {
            server.stats.record_rust(code);
            let (r, posts) = server.hooks.handle_start_hook_chain(
                tid,
                &server.winstas,
                &server.procs,
                &server.threads,
                &server.store,
                req,
            );
            server.apply_win_events(tid, &posts);
            assign_reply(reply, r);
        }
        RequestCode::FinishHookChain => {
            server.stats.record_rust(code);
            let Some(ref sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server.hooks.handle_finish_hook_chain(
                    tid,
                    &server.winstas,
                    &mut server.threads,
                    &server.store,
                    &mut server.user_handles,
                    sess,
                    req,
                ),
            );
        }
        RequestCode::GetHookInfo => {
            server.stats.record_rust(code);
            let (r, posts) = server.hooks.handle_get_hook_info(
                tid,
                &server.winstas,
                &server.procs,
                &server.threads,
                &server.store,
                &server.user_handles,
                req,
            );
            server.apply_win_events(tid, &posts);
            assign_reply(reply, r);
        }

        // --- Wave 3C: Clipboard (12) ---
        RequestCode::OpenClipboard => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server.clipboards.handle_open_clipboard(
                    tid,
                    pid,
                    &server.procs,
                    &server.store,
                    &server.user_handles,
                    req,
                ),
            );
        }
        RequestCode::CloseClipboard => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let (r, posts) = server.clipboards.handle_close_clipboard(
                tid,
                pid,
                &server.procs,
                &server.store,
                req,
            );
            server.apply_clipboard_posts(&posts);
            assign_reply(reply, r);
        }
        RequestCode::EmptyClipboard => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server.clipboards.handle_empty_clipboard(
                    tid,
                    pid,
                    &server.procs,
                    &server.store,
                    req,
                ),
            );
        }
        RequestCode::SetClipboardData => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server
                    .clipboards
                    .handle_set_clipboard_data(pid, &server.procs, &server.store, req),
            );
        }
        RequestCode::GetClipboardData => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server.clipboards.handle_get_clipboard_data(
                    tid,
                    pid,
                    &server.procs,
                    &server.store,
                    req,
                ),
            );
        }
        RequestCode::GetClipboardFormats => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server
                    .clipboards
                    .handle_get_clipboard_formats(pid, &server.procs, &server.store, req),
            );
        }
        RequestCode::EnumClipboardFormats => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server.clipboards.handle_enum_clipboard_formats(
                    tid,
                    pid,
                    &server.procs,
                    &server.store,
                    req,
                ),
            );
        }
        RequestCode::ReleaseClipboard => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            let (r, posts) = server.clipboards.handle_release_clipboard(
                pid,
                &server.procs,
                &server.store,
                &server.user_handles,
                req,
            );
            server.apply_clipboard_posts(&posts);
            assign_reply(reply, r);
        }
        RequestCode::GetClipboardInfo => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server
                    .clipboards
                    .handle_get_clipboard_info(pid, &server.procs, &server.store, req),
            );
        }
        RequestCode::SetClipboardViewer => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server.clipboards.handle_set_clipboard_viewer(
                    pid,
                    &server.procs,
                    &server.store,
                    &server.user_handles,
                    req,
                ),
            );
        }
        RequestCode::AddClipboardListener => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server.clipboards.handle_add_clipboard_listener(
                    pid,
                    &server.procs,
                    &server.store,
                    &server.user_handles,
                    req,
                ),
            );
        }
        RequestCode::RemoveClipboardListener => {
            server.stats.record_rust(code);
            let Ok(pid) = current_pid(server, tid) else {
                write_err(reply, STATUS_INVALID_HANDLE);
                return;
            };
            assign_reply(
                reply,
                server.clipboards.handle_remove_clipboard_listener(
                    pid,
                    &server.procs,
                    &server.store,
                    &server.user_handles,
                    req,
                ),
            );
        }

        // --- Wave 3C: Queues, Messages, Timers, Input & RawInput (34) ---
        RequestCode::GetMsgQueue => {
            server.stats.record_rust(code);
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server.queues.handle_get_msg_queue(
                    tid,
                    &mut server.threads,
                    &server.winstas,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    sess,
                    &mut server.mappings,
                ),
            );
        }
        RequestCode::GetMsgQueueHandle => {
            server.stats.record_rust(code);
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server.queues.handle_get_msg_queue_handle(
                    tid,
                    &mut server.procs,
                    &mut server.threads,
                    &server.winstas,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    sess,
                    &mut server.mappings,
                ),
            );
        }
        RequestCode::SetQueueFd => {
            server.stats.record_rust(code);
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server.queues.handle_set_queue_fd(
                    tid,
                    &server.procs,
                    &mut server.threads,
                    &server.winstas,
                    &mut server.store,
                    &server.fds,
                    &mut server.sync,
                    &mut server.select,
                    sess,
                    &mut server.mappings,
                    req,
                ),
            );
        }
        RequestCode::SetQueueMask => {
            server.stats.record_rust(code);
            let (r, wakeups) = {
                let Some(ref mut sess) = server.session_shm else {
                    write_err(reply, STATUS_UNSUCCESSFUL);
                    return;
                };
                server.queues.handle_set_queue_mask(
                    tid,
                    &mut server.threads,
                    &server.winstas,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    sess,
                    &mut server.mappings,
                    req,
                )
            };
            server.flush_wakeups(wakeups);
            assign_reply(reply, r);
        }
        RequestCode::GetQueueStatus => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.queues.handle_get_queue_status(
                    tid,
                    &server.store,
                    &mut server.sync,
                    &mut server.select,
                    req,
                ),
            );
        }
        RequestCode::SendMessage => {
            server.stats.record_rust(code);
            let (r, wakeups) = {
                let Some(ref mut sess) = server.session_shm else {
                    write_err(reply, STATUS_UNSUCCESSFUL);
                    return;
                };
                server.queues.handle_send_message(
                    tid,
                    &mut server.threads,
                    &server.winstas,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    sess,
                    &mut server.mappings,
                    req,
                )
            };
            server.flush_wakeups(wakeups);
            assign_reply(reply, r);
        }
        RequestCode::PostQuitMessage => {
            server.stats.record_rust(code);
            let (r, wakeups) = {
                let Some(ref mut sess) = server.session_shm else {
                    write_err(reply, STATUS_UNSUCCESSFUL);
                    return;
                };
                server.queues.handle_post_quit_message(
                    tid,
                    &mut server.threads,
                    &server.winstas,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    sess,
                    &mut server.mappings,
                    req,
                )
            };
            server.flush_wakeups(wakeups);
            assign_reply(reply, r);
        }
        RequestCode::SendHardwareMessage => {
            server.stats.record_rust(code);
            let (r, wakeups) = {
                let Some(ref mut sess) = server.session_shm else {
                    write_err(reply, STATUS_UNSUCCESSFUL);
                    return;
                };
                server.queues.handle_send_hardware_message(
                    tid,
                    &server.procs,
                    &mut server.threads,
                    &mut server.winstas,
                    &server.windows,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    sess,
                    &mut server.mappings,
                    req,
                )
            };
            server.flush_wakeups(wakeups);
            assign_reply(reply, r);
        }
        RequestCode::GetMessage => {
            server.stats.record_rust(code);
            let (r, wakeups) = {
                let Some(ref mut sess) = server.session_shm else {
                    write_err(reply, STATUS_UNSUCCESSFUL);
                    return;
                };
                server.queues.handle_get_message(
                    tid,
                    &server.procs,
                    &mut server.threads,
                    &server.winstas,
                    &mut server.windows,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    sess,
                    &mut server.mappings,
                    req,
                )
            };
            server.flush_wakeups(wakeups);
            assign_reply(reply, r);
        }
        RequestCode::ReplyMessage => {
            server.stats.record_rust(code);
            let (r, wakeups) = server.queues.handle_reply_message(
                tid,
                &server.store,
                &mut server.sync,
                &mut server.select,
                req,
            );
            server.flush_wakeups(wakeups);
            assign_reply(reply, r);
        }
        RequestCode::AcceptHardwareMessage => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.queues.handle_accept_hardware_message(
                    tid,
                    &server.store,
                    &mut server.sync,
                    &mut server.select,
                    req,
                ),
            );
        }
        RequestCode::GetMessageReply => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.queues.handle_get_message_reply(
                    tid,
                    &server.store,
                    &mut server.sync,
                    &mut server.select,
                    req,
                ),
            );
        }
        RequestCode::SetWinTimer => {
            server.stats.record_rust(code);
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server.queues.handle_set_win_timer(
                    tid,
                    &mut server.threads,
                    &server.winstas,
                    &server.windows,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    sess,
                    &mut server.mappings,
                    req,
                ),
            );
        }
        RequestCode::KillWinTimer => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server
                    .queues
                    .handle_kill_win_timer(tid, &server.threads, &server.windows, req),
            );
        }
        RequestCode::IsWindowHung => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.queues.handle_is_window_hung(&server.windows, req),
            );
        }
        RequestCode::GetThreadInput => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.queues.handle_get_thread_input(
                    tid,
                    &server.threads,
                    &server.winstas,
                    &server.store,
                    req,
                ),
            );
        }
        RequestCode::AttachThreadInput => {
            server.stats.record_rust(code);
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server.queues.handle_attach_thread_input(
                    tid,
                    &mut server.threads,
                    &mut server.winstas,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    sess,
                    &mut server.mappings,
                    req,
                ),
            );
        }
        RequestCode::SetFocusWindow => {
            server.stats.record_rust(code);
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server.queues.handle_set_focus_window(
                    tid,
                    &mut server.threads,
                    &server.winstas,
                    &server.windows,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    sess,
                    &mut server.mappings,
                    req,
                ),
            );
        }
        RequestCode::SetActiveWindow => {
            server.stats.record_rust(code);
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server.queues.handle_set_active_window(
                    tid,
                    &mut server.threads,
                    &server.winstas,
                    &mut server.windows,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    sess,
                    &mut server.mappings,
                    req,
                ),
            );
        }
        RequestCode::SetCaptureWindow => {
            server.stats.record_rust(code);
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server.queues.handle_set_capture_window(
                    tid,
                    &mut server.threads,
                    &server.winstas,
                    &server.windows,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    sess,
                    &mut server.mappings,
                    req,
                ),
            );
        }
        RequestCode::SetCaretWindow => {
            server.stats.record_rust(code);
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server.queues.handle_set_caret_window(
                    tid,
                    &mut server.threads,
                    &server.winstas,
                    &server.windows,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    sess,
                    &mut server.mappings,
                    req,
                ),
            );
        }
        RequestCode::SetCaretInfo => {
            server.stats.record_rust(code);
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server.queues.handle_set_caret_info(
                    tid,
                    &mut server.threads,
                    &server.winstas,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    sess,
                    &mut server.mappings,
                    req,
                ),
            );
        }
        RequestCode::SetCursor => {
            server.stats.record_rust(code);
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server.queues.handle_set_cursor(
                    tid,
                    &mut server.threads,
                    &server.winstas,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    sess,
                    &mut server.mappings,
                    req,
                ),
            );
        }
        RequestCode::GetCursorHistory => {
            server.stats.record_rust(code);
            assign_reply(reply, server.queues.handle_get_cursor_history(req));
        }
        RequestCode::SetForegroundWindow => {
            server.stats.record_rust(code);
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server.queues.handle_set_foreground_window(
                    tid,
                    &mut server.threads,
                    &mut server.winstas,
                    &mut server.windows,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    sess,
                    &mut server.mappings,
                    req,
                ),
            );
        }
        RequestCode::GetKeyState => {
            server.stats.record_rust(code);
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server.queues.handle_get_key_state(
                    tid,
                    &mut server.threads,
                    &server.winstas,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    sess,
                    &mut server.mappings,
                    req,
                ),
            );
        }
        RequestCode::SetKeyState => {
            server.stats.record_rust(code);
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server.queues.handle_set_key_state(
                    tid,
                    &mut server.threads,
                    &server.winstas,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    sess,
                    &mut server.mappings,
                    req,
                ),
            );
        }
        RequestCode::SetKeyboardRepeat => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.queues.handle_set_keyboard_repeat(
                    tid,
                    &server.threads,
                    &server.winstas,
                    &server.store,
                    req,
                ),
            );
        }
        RequestCode::RegisterHotkey => {
            server.stats.record_rust(code);
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server.queues.handle_register_hotkey(
                    tid,
                    &mut server.threads,
                    &server.winstas,
                    &server.windows,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    sess,
                    &mut server.mappings,
                    req,
                ),
            );
        }
        RequestCode::UnregisterHotkey => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.queues.handle_unregister_hotkey(
                    tid,
                    &server.threads,
                    &server.winstas,
                    &server.windows,
                    &server.store,
                    req,
                ),
            );
        }
        RequestCode::UpdateRawinputDevices => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.queues.handle_update_rawinput_devices(
                    tid,
                    &mut server.procs,
                    &server.threads,
                    req,
                ),
            );
        }
        RequestCode::GetRawinputBuffer => {
            server.stats.record_rust(code);
            assign_reply(
                reply,
                server.queues.handle_get_rawinput_buffer(
                    tid,
                    &server.procs,
                    &server.threads,
                    &server.store,
                    &mut server.sync,
                    &mut server.select,
                    req,
                ),
            );
        }
        RequestCode::SetUserInputTime => {
            server.stats.record_rust(code);
            assign_reply(reply, server.queues.handle_set_user_input_time(tid, req));
        }
        RequestCode::TrackMouseFromPointer => {
            server.stats.record_rust(code);
            let Some(ref mut sess) = server.session_shm else {
                write_err(reply, STATUS_UNSUCCESSFUL);
                return;
            };
            assign_reply(
                reply,
                server.queues.handle_track_mouse_from_pointer(
                    tid,
                    &mut server.threads,
                    &server.winstas,
                    &server.windows,
                    &mut server.store,
                    &mut server.sync,
                    &mut server.select,
                    sess,
                    &mut server.mappings,
                    req,
                ),
            );
        }

        // --- Exact 12 DEAD opcodes ---
        _ => {
            debug_assert!(is_dead_opcode(code));
            server.stats.record_proxied(code as i32);
            if server.config.debug_level > 0 {
                eprintln!(
                    "wineserver-rs: tid={tid:04x} dead opcode {} ({})",
                    code as i32,
                    code.name()
                );
            }
            write_err(reply, STATUS_NOT_IMPLEMENTED);
        }
    }
}

const STATUS_UNSUCCESSFUL: u32 = 0xC000_0001;

fn collect_job_tree_pids(procs: &process::ProcessTable, root_job: usize) -> Vec<u32> {
    let mut visited = std::collections::HashSet::new();
    let mut stack = vec![root_job];
    let mut pids = Vec::new();
    while let Some(job_idx) = stack.pop() {
        if !visited.insert(job_idx) {
            continue;
        }
        if let Some(job) = procs.get_job(job_idx) {
            pids.extend_from_slice(&job.process_list);
            stack.extend_from_slice(&job.child_job_list);
        }
    }
    pids
}

/// Exact 12 DEAD opcodes that intentionally return `STATUS_NOT_IMPLEMENTED`.
pub const fn is_dead_opcode(code: RequestCode) -> bool {
    matches!(
        code,
        RequestCode::AllocateReserveObject
            | RequestCode::ContinueDebugEvent
            | RequestCode::CreateDebugObj
            | RequestCode::CreateMailslot
            | RequestCode::DebugProcess
            | RequestCode::GetExceptionStatus
            | RequestCode::GetSerialInfo
            | RequestCode::QueueExceptionEvent
            | RequestCode::SetDebugObjInfo
            | RequestCode::SetMailslotInfo
            | RequestCode::SetSerialInfo
            | RequestCode::WaitDebugEvent
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{REQ_NB_REQUESTS, RawReply, RawRequest, RequestCode, STATUS_NOT_IMPLEMENTED};
    use crate::standalone::StandaloneServer;

    #[test]
    fn all_300_active_opcodes_wired_and_exact_12_dead() {
        let mut server = StandaloneServer::new_for_test();
        let tid = server.spawn_test_thread();
        let mut handled = 0usize;
        let mut dead = 0usize;
        let expected_dead = [
            RequestCode::AllocateReserveObject,
            RequestCode::ContinueDebugEvent,
            RequestCode::CreateDebugObj,
            RequestCode::CreateMailslot,
            RequestCode::DebugProcess,
            RequestCode::GetExceptionStatus,
            RequestCode::GetSerialInfo,
            RequestCode::QueueExceptionEvent,
            RequestCode::SetDebugObjInfo,
            RequestCode::SetMailslotInfo,
            RequestCode::SetSerialInfo,
            RequestCode::WaitDebugEvent,
        ];

        for raw_code in 0..REQ_NB_REQUESTS as i32 {
            let code = RequestCode::from_i32(raw_code).expect("valid opcode");
            let mut req = RawRequest::zeroed();
            req.write_i32(0, raw_code);
            let mut reply = RawReply::zeroed();
            let before_rust = server.stats.total_rust_handled();
            dispatch_request(&mut server, tid, &req, &mut reply);
            if expected_dead.contains(&code) {
                assert!(is_dead_opcode(code), "{} must be marked dead", code.name());
                assert_eq!(
                    server.stats.total_rust_handled(),
                    before_rust,
                    "dead opcode {} ({}) must not be recorded as handled",
                    raw_code,
                    code.name()
                );
                assert_eq!(
                    reply.error(),
                    STATUS_NOT_IMPLEMENTED,
                    "dead opcode {} ({}) must return STATUS_NOT_IMPLEMENTED",
                    raw_code,
                    code.name()
                );
                dead += 1;
            } else {
                assert!(!is_dead_opcode(code), "{} must not be marked dead", code.name());
                assert_eq!(
                    server.stats.total_rust_handled(),
                    before_rust + 1,
                    "active opcode {} ({}) hit unimplemented fallback arm",
                    raw_code,
                    code.name()
                );
                handled += 1;
            }
        }

        assert_eq!(handled, 300, "expected 300 active handled opcodes");
        assert_eq!(dead, 12, "expected exact 12 DEAD opcodes");
        assert_eq!(server.stats.total_rust_handled(), 300);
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

    #[test]
    fn special_device_open_has_exact_refcount_1_and_frees_on_close() {
        let mut server = StandaloneServer::new_for_test();
        let tid = server.spawn_test_thread();
        let pid = server.threads.get(tid).unwrap().pid;
        let mut reply = RawReply::zeroed();

        // Create a custom DeviceManager + Device for DeviceFile testing.
        let dm_req = make_req(
            RequestCode::CreateDeviceManager,
            &CreateDeviceManagerRequest::default(),
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &dm_req, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let dm_h = decode_req::<CreateDeviceManagerReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .handle;
        let cd_req = make_req(
            RequestCode::CreateDevice,
            &CreateDeviceRequest {
                manager: dm_h,
                rootdir: 0,
                user_ptr: 0x1234,
                ..Default::default()
            },
            utf16_to_bytes(&crate::registry::ascii_to_utf16(r"\Device\Task10TestDev")),
            0,
        );
        dispatch_request(&mut server, tid, &cd_req, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);

        for path in [
            r"\Device\Null",
            r"\Device\Afd",
            r"\Device\NamedPipe",
            r"\Device\Task10TestDev",
        ] {
            // Test CreateFile path.
            let cf = make_req(
                RequestCode::CreateFile,
                &CreateFileRequest {
                    access: FILE_READ_DATA | FILE_WRITE_DATA,
                    sharing: 7,
                    options: 0,
                    ..Default::default()
                },
                make_obj_attr(0, OBJ_CASE_INSENSITIVE, path),
                0,
            );
            dispatch_request(&mut server, tid, &cf, &mut reply);
            assert_eq!(reply.error(), STATUS_SUCCESS, "CreateFile {path}");
            let h = decode_req::<CreateFileReply>(&RawRequest {
                fixed: reply.fixed,
                data: Vec::new(),
            })
            .handle;
            let obj = server.procs.get(pid).unwrap().handles.get(h).unwrap().obj;
            let hdr = server.store.get(obj).unwrap();
            assert_eq!(hdr.handle_count, 1, "CreateFile {path} handle_count");
            if path == r"\Device\Task10TestDev" {
                // DeviceFile holds 1 handle ref + 1 queued IRP_MJ_CREATE ref (no creator leak -> not 3!).
                assert_eq!(hdr.ref_count, 2, "CreateFile {path} ref_count (handle + IRP_MJ_CREATE)");
            } else {
                assert_eq!(hdr.ref_count, 1, "CreateFile {path} ref_count (no creator leak)");
            }
            let ch = make_req(
                RequestCode::CloseHandle,
                &CloseHandleRequest { handle: h, ..Default::default() },
                Vec::new(),
                0,
            );
            dispatch_request(&mut server, tid, &ch, &mut reply);
            assert_eq!(reply.error(), STATUS_SUCCESS);
            if path != r"\Device\Task10TestDev" {
                assert!(server.store.get(obj).is_none(), "CreateFile {path} object must be freed on close");
            }

            // Test OpenFileObject path.
            let of = make_req(
                RequestCode::OpenFileObject,
                &OpenFileObjectRequest {
                    access: FILE_READ_DATA | FILE_WRITE_DATA,
                    attributes: OBJ_CASE_INSENSITIVE,
                    sharing: 7,
                    options: 0,
                    ..Default::default()
                },
                utf16_to_bytes(&crate::registry::ascii_to_utf16(path)),
                0,
            );
            dispatch_request(&mut server, tid, &of, &mut reply);
            assert_eq!(reply.error(), STATUS_SUCCESS, "OpenFileObject {path}");
            let h2 = decode_req::<OpenFileObjectReply>(&RawRequest {
                fixed: reply.fixed,
                data: Vec::new(),
            })
            .handle;
            let obj2 = server.procs.get(pid).unwrap().handles.get(h2).unwrap().obj;
            let hdr2 = server.store.get(obj2).unwrap();
            assert_eq!(hdr2.handle_count, 1, "OpenFileObject {path} handle_count");
            if path == r"\Device\Task10TestDev" {
                assert_eq!(hdr2.ref_count, 2, "OpenFileObject {path} ref_count (handle + IRP_MJ_CREATE)");
            } else {
                assert_eq!(hdr2.ref_count, 1, "OpenFileObject {path} ref_count (no creator leak)");
            }
            let ch2 = make_req(
                RequestCode::CloseHandle,
                &CloseHandleRequest { handle: h2, ..Default::default() },
                Vec::new(),
                0,
            );
            dispatch_request(&mut server, tid, &ch2, &mut reply);
            assert_eq!(reply.error(), STATUS_SUCCESS);
            if path != r"\Device\Task10TestDev" {
                assert!(server.store.get(obj2).is_none(), "OpenFileObject {path} object must be freed on close");
            }
        }

        let close_dm = make_req(
            RequestCode::CloseHandle,
            &CloseHandleRequest { handle: dm_h, ..Default::default() },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &close_dm, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
    }

    #[test]
    fn fix_round_1_wire_contracts_and_no_async_wait_handle_leaks() {
        let mut server = StandaloneServer::new_for_test();
        let tid = server.spawn_test_thread();
        let pid = server.threads.get(tid).unwrap().pid;
        let mut reply = RawReply::zeroed();

        // 1. Open \Device\Null (rw) and dup with restricted FILE_READ_DATA access.
        let cf = make_req(
            RequestCode::CreateFile,
            &CreateFileRequest {
                access: FILE_READ_DATA | FILE_WRITE_DATA,
                sharing: 7,
                options: 0,
                ..Default::default()
            },
            make_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\Device\Null"),
            0,
        );
        dispatch_request(&mut server, tid, &cf, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let null_rw = decode_req::<CreateFileReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .handle;

        let dup = make_req(
            RequestCode::DupHandle,
            &DupHandleRequest {
                src_process: crate::standalone::handle::PSEUDO_CURRENT_PROCESS,
                src_handle: null_rw,
                dst_process: crate::standalone::handle::PSEUDO_CURRENT_PROCESS,
                access: FILE_READ_DATA,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &dup, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let null_ro = decode_req::<DupHandleReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .handle;

        // GetHandleFd must report the duplicated handle's access (FILE_READ_DATA), not fd's rw access.
        let gfd = make_req(
            RequestCode::GetHandleFd,
            &GetHandleFdRequest { handle: null_ro, ..Default::default() },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &gfd, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let gfd_reply = decode_req::<GetHandleFdReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        });
        assert_eq!(gfd_reply.access, FILE_READ_DATA);

        // 2. GetHandleUnixName with tiny buffer returns STATUS_BUFFER_OVERFLOW and preserves name_len.
        let gun = make_req(
            RequestCode::GetHandleUnixName,
            &GetHandleUnixNameRequest { handle: null_rw, ..Default::default() },
            Vec::new(),
            1,
        );
        dispatch_request(&mut server, tid, &gun, &mut reply);
        assert_eq!(reply.error(), STATUS_BUFFER_OVERFLOW);
        let gun_reply = decode_req::<GetHandleUnixNameReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        });
        assert_eq!(gun_reply.name_len, b"/dev/null".len() as u32);

        // 3. RegisterAsync / Read / Write / Ioctl on unsupported UnixDevice (\Device\Null)
        // must not leak wait_h handles or hang returning STATUS_PENDING.
        let hc_before = server.procs.get(pid).unwrap().handle_count();
        let reg = make_req(
            RequestCode::RegisterAsync,
            &RegisterAsyncRequest {
                r#type: 0,
                r#async: AsyncData { handle: null_rw, ..Default::default() },
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &reg, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        assert_eq!(
            server.procs.get(pid).unwrap().handle_count(),
            hc_before,
            "RegisterAsync must not allocate/leak a wait handle"
        );

        let rd = make_req(
            RequestCode::Read,
            &ReadRequest {
                r#async: AsyncData { handle: null_rw, ..Default::default() },
                ..Default::default()
            },
            Vec::new(),
            16,
        );
        dispatch_request(&mut server, tid, &rd, &mut reply);
        assert_eq!(reply.error(), STATUS_NOT_SUPPORTED);
        assert_eq!(server.procs.get(pid).unwrap().handle_count(), hc_before);

        let wr = make_req(
            RequestCode::Write,
            &WriteRequest {
                r#async: AsyncData { handle: null_rw, ..Default::default() },
                ..Default::default()
            },
            b"abc".to_vec(),
            0,
        );
        dispatch_request(&mut server, tid, &wr, &mut reply);
        assert_eq!(reply.error(), STATUS_NOT_SUPPORTED);
        assert_eq!(server.procs.get(pid).unwrap().handle_count(), hc_before);

        let ioctl = make_req(
            RequestCode::Ioctl,
            &IoctlRequest {
                code: 0x0009_0000,
                r#async: AsyncData { handle: null_rw, ..Default::default() },
                ..Default::default()
            },
            Vec::new(),
            16,
        );
        dispatch_request(&mut server, tid, &ioctl, &mut reply);
        assert_eq!(reply.error(), STATUS_NOT_SUPPORTED);
        assert_eq!(server.procs.get(pid).unwrap().handle_count(), hc_before);

        // 4. CancelAsync nothing semantics + exact error propagation on non-FD (Event) handle.
        let ca_none = make_req(
            RequestCode::CancelAsync,
            &CancelAsyncRequest {
                handle: null_rw,
                only_thread: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &ca_none, &mut reply);
        assert_eq!(reply.error(), crate::protocol::STATUS_NOT_FOUND);

        let ca_thr = make_req(
            RequestCode::CancelAsync,
            &CancelAsyncRequest {
                handle: null_rw,
                only_thread: 1,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &ca_thr, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);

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
        let ev_h = decode_req::<CreateEventReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .handle;
        for req in [
            make_req(
                RequestCode::Flush,
                &FlushRequest {
                    r#async: AsyncData { handle: ev_h, ..Default::default() },
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
            make_req(
                RequestCode::GetFileInfo,
                &GetFileInfoRequest { handle: ev_h, info_class: 1, ..Default::default() },
                Vec::new(),
                64,
            ),
            make_req(
                RequestCode::GetVolumeInfo,
                &GetVolumeInfoRequest { handle: ev_h, info_class: 1, ..Default::default() },
                Vec::new(),
                64,
            ),
            make_req(
                RequestCode::CancelAsync,
                &CancelAsyncRequest { handle: ev_h, ..Default::default() },
                Vec::new(),
                0,
            ),
        ] {
            dispatch_request(&mut server, tid, &req, &mut reply);
            assert_eq!(
                reply.error(),
                STATUS_OBJECT_TYPE_MISMATCH,
                "expected exact STATUS_OBJECT_TYPE_MISMATCH for {:?}",
                req.req_code()
            );
        }

        // 5. FSCTL_PIPE_TRANSCEIVE trims trailing METHOD_NEITHER output-buffer padding.
        let np_srv_req = make_req(
            RequestCode::CreateNamedPipe,
            &CreateNamedPipeRequest {
                access: FILE_READ_DATA | FILE_WRITE_DATA,
                sharing: 3, // FILE_SHARE_READ | FILE_SHARE_WRITE
                disposition: crate::protocol::FILE_OPEN_IF as u32,
                maxinstances: 1,
                outsize: 64,
                insize: 64,
                flags: 0x3, // NAMED_PIPE_MESSAGE_STREAM_READ | NAMED_PIPE_MESSAGE_STREAM_WRITE
                ..Default::default()
            },
            make_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\Device\NamedPipe\TxTrimTest"),
            0,
        );
        dispatch_request(&mut server, tid, &np_srv_req, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let np_srv = decode_req::<CreateNamedPipeReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .handle;
        // Start async listen on server end.
        let listen_req = make_req(
            RequestCode::Ioctl,
            &IoctlRequest {
                code: crate::protocol::FSCTL_PIPE_LISTEN,
                r#async: AsyncData {
                    handle: np_srv,
                    user: 0x1111_0001,
                    ..Default::default()
                },
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &listen_req, &mut reply);
        assert_eq!(reply.error(), STATUS_PENDING);
        let listen_wait = decode_req::<IoctlReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .wait;

        let np_cli_req = make_req(
            RequestCode::CreateFile,
            &CreateFileRequest {
                access: FILE_READ_DATA | FILE_WRITE_DATA,
                sharing: 7,
                ..Default::default()
            },
            make_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\Device\NamedPipe\TxTrimTest"),
            0,
        );
        dispatch_request(&mut server, tid, &np_cli_req, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let np_cli = decode_req::<CreateFileReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .handle;
        let set_mode = make_req(
            RequestCode::SetNamedPipeInfo,
            &SetNamedPipeInfoRequest {
                handle: np_cli,
                flags: 0x2, // NAMED_PIPE_MESSAGE_STREAM_READ
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &set_mode, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);

        // Send FSCTL_PIPE_TRANSCEIVE with 4B payload + 8B output padding (reply_max = 8).
        let mut tx_data = b"PING".to_vec();
        tx_data.extend_from_slice(&[0xEEu8; 8]);
        let tx_req = make_req(
            RequestCode::Ioctl,
            &IoctlRequest {
                code: crate::protocol::FSCTL_PIPE_TRANSCEIVE,
                r#async: AsyncData {
                    handle: np_cli,
                    user: 0x1111_0002,
                    ..Default::default()
                },
                ..Default::default()
            },
            tx_data,
            8,
        );
        dispatch_request(&mut server, tid, &tx_req, &mut reply);
        assert_eq!(reply.error(), STATUS_PENDING);
        let tx_wait = decode_req::<IoctlReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .wait;

        // Server reads the queued message — must be exactly b"PING" (padding trimmed!).
        let srv_rd = make_req(
            RequestCode::Read,
            &ReadRequest {
                r#async: AsyncData { handle: np_srv, ..Default::default() },
                ..Default::default()
            },
            Vec::new(),
            32,
        );
        dispatch_request(&mut server, tid, &srv_rd, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        assert_eq!(reply.data, b"PING");

        // Verify zero leaked Async/Iosb objects for pending pipe listen + transceive.
        // Overlapped pipes follow Wine C `server/async.c:486-490`: `wait` is closed & returned as 0.
        assert_eq!(listen_wait, 0, "overlapped FSCTL_PIPE_LISTEN returns wait=0");
        assert_eq!(tx_wait, 0, "overlapped FSCTL_PIPE_TRANSCEIVE returns wait=0");
        // Capture both Async object IDs before draining so we can assert they are freed.
        let mut tracked_async_objs = Vec::new();
        for user_arg in [0x1111_0001u64, 0x1111_0002u64] {
            let found = server
                .async_io
                .find_by_user(user_arg);
            if let Some(obj) = found {
                tracked_async_objs.push(obj);
            }
        }
        // Reply to transceive so it completes cleanly via drain_read_queue.
        let srv_wr = make_req(
            RequestCode::Write,
            &WriteRequest {
                r#async: AsyncData { handle: np_srv, ..Default::default() },
                ..Default::default()
            },
            b"PONG".to_vec(),
            0,
        );
        dispatch_request(&mut server, tid, &srv_wr, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);

        // Consume GetAsyncResult for both -> both Async objects must be freed.
        for user_arg in [0x1111_0001u64, 0x1111_0002u64] {
            let gar = make_req(
                RequestCode::GetAsyncResult,
                &GetAsyncResultRequest { user_arg, ..Default::default() },
                Vec::new(),
                32,
            );
            dispatch_request(&mut server, tid, &gar, &mut reply);
            assert_eq!(reply.error(), STATUS_SUCCESS);
        }
        for obj in tracked_async_objs {
            assert!(
                server.store.get(obj).is_none(),
                "completed overlapped pipe Async must be freed after GetAsyncResult"
            );
        }

        // 6. Pending Socket IOCTL_AFD_POLL zero leaked Async object after close + completion.
        let afd_req = make_req(
            RequestCode::CreateFile,
            &CreateFileRequest {
                access: FILE_READ_DATA | FILE_WRITE_DATA,
                sharing: 7,
                ..Default::default()
            },
            make_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\Device\Afd"),
            0,
        );
        dispatch_request(&mut server, tid, &afd_req, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let sock_h = decode_req::<CreateFileReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .handle;
        // IOCTL_AFD_POLL payload: timeout=0 (i64), count=1 (u32), exclusive=0 (u32),
        // handle=sock_h (u64), events=AFD_POLL_READ (u32), status=0 (u32) -> 32 bytes.
        let mut poll_in = Vec::with_capacity(32);
        poll_in.extend_from_slice(&0i64.to_le_bytes()); // timeout = 0 (immediate)
        poll_in.extend_from_slice(&1u32.to_le_bytes()); // count = 1
        poll_in.extend_from_slice(&0u32.to_le_bytes()); // exclusive = 0
        poll_in.extend_from_slice(&(sock_h as u64).to_le_bytes());
        poll_in.extend_from_slice(&crate::protocol::AFD_POLL_READ.to_le_bytes());
        poll_in.extend_from_slice(&0u32.to_le_bytes());
        let poll_req = make_req(
            RequestCode::Ioctl,
            &IoctlRequest {
                code: crate::protocol::IOCTL_AFD_POLL,
                r#async: AsyncData {
                    handle: sock_h,
                    user: 0xABCD_1234,
                    ..Default::default()
                },
                ..Default::default()
            },
            poll_in,
            32,
        );
        dispatch_request(&mut server, tid, &poll_req, &mut reply);
        // Wine C server/async.c:457-494: immediate IOCTL_AFD_POLL (timeout=0) returns STATUS_SUCCESS with wait_h.
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let poll_wait = decode_req::<IoctlReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .wait;
        let poll_async_obj = server.procs.get(pid).unwrap().handles.get(poll_wait).unwrap().obj;
        // Consume GetAsyncResult and close wait handle -> Async must be freed completely.
        let gar = make_req(
            RequestCode::GetAsyncResult,
            &GetAsyncResultRequest { user_arg: 0xABCD_1234, ..Default::default() },
            Vec::new(),
            32,
        );
        dispatch_request(&mut server, tid, &gar, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let close_pw = make_req(
            RequestCode::CloseHandle,
            &CloseHandleRequest { handle: poll_wait, ..Default::default() },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &close_pw, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        assert!(
            server.store.get(poll_async_obj).is_none(),
            "completed IOCTL_AFD_POLL Async must be freed after GetAsyncResult + CloseHandle"
        );

        for h in [sock_h, np_cli, np_srv, ev_h, null_ro, null_rw] {
            let close = make_req(
                RequestCode::CloseHandle,
                &CloseHandleRequest { handle: h, ..Default::default() },
                Vec::new(),
                0,
            );
            dispatch_request(&mut server, tid, &close, &mut reply);
        }
    }

    #[test]
    fn real_ntdll_compat_select_zero_token_pseudo_and_file_object_name() {
        use crate::protocol::STATUS_TIMEOUT;
        use crate::protocol_gen::GetTokenSidRequest;
        use crate::standalone::handle::{
            PSEUDO_CURRENT_EFFECTIVE_TOKEN, PSEUDO_CURRENT_PROCESS_TOKEN,
            PSEUDO_CURRENT_THREAD_TOKEN,
        };
        let mut server = StandaloneServer::new_for_test();
        let tid = server.spawn_test_thread();
        let pid = server.threads.get(tid).unwrap().pid;
        let mut reply = RawReply::zeroed();

        // 1. Select with body.size == 0 (SELECT_NONE with trailing ApcResult only) must not
        // return STATUS_INVALID_PARAMETER (matches Wine C server/thread.c:2104).
        let sel_req = make_req(
            RequestCode::Select,
            &SelectRequest {
                flags: 0,
                cookie: 0x1234,
                timeout: 0,
                size: 0,
                prev_apc: 0,
                ..Default::default()
            },
            vec![0u8; core::mem::size_of::<ApcResult>()],
            0,
        );
        dispatch_request(&mut server, tid, &sel_req, &mut reply);
        assert_eq!(reply.error(), STATUS_TIMEOUT);

        // 2. GetTokenSid accepts Wine v932 magic pseudo-handles (0xfffffffc, 0xfffffffa)
        // and rejects 0xfffffffb when the thread has no impersonation token.
        let tok_idx = server.tokens.create_admin_token(true, 0, 1, 1);
        let tok_obj = server.store.insert(
            ObjectKind::Token(tok_idx),
            crate::standalone::object::ObjectTypeId::Token,
            false,
            Vec::new(),
        );
        server.procs.processes.get_mut(&pid).unwrap().token = Some(tok_obj);
        for pseudo_h in [PSEUDO_CURRENT_PROCESS_TOKEN, PSEUDO_CURRENT_EFFECTIVE_TOKEN] {
            let sid_req = make_req(
                RequestCode::GetTokenSid,
                &GetTokenSidRequest {
                    handle: pseudo_h,
                    which_sid: 1, // TokenUser
                    ..Default::default()
                },
                Vec::new(),
                128,
            );
            dispatch_request(&mut server, tid, &sid_req, &mut reply);
            assert_eq!(reply.error(), STATUS_SUCCESS, "GetTokenSid pseudo={pseudo_h:#x}");
            assert!(!reply.data.is_empty(), "GetTokenSid pseudo={pseudo_h:#x} returned empty SID");
        }
        let thr_tok_req = make_req(
            RequestCode::GetTokenSid,
            &GetTokenSidRequest {
                handle: PSEUDO_CURRENT_THREAD_TOKEN,
                which_sid: 1,
                ..Default::default()
            },
            Vec::new(),
            128,
        );
        dispatch_request(&mut server, tid, &thr_tok_req, &mut reply);
        assert_eq!(reply.error(), STATUS_INVALID_HANDLE);

        // 3. GetObjectName on an open File object returns its fd.nt_name (matches Wine C
        // server/fd.c:2245 default_fd_get_full_name).
        let nt_name = r"\??\Z:\tmp";
        let mut cf_data = make_obj_attr(0, OBJ_CASE_INSENSITIVE, nt_name);
        cf_data.extend_from_slice(b"/tmp");
        let cf_req = make_req(
            RequestCode::CreateFile,
            &CreateFileRequest {
                access: FILE_READ_DATA,
                sharing: 7,
                create: 1, // FILE_OPEN
                options: 0,
                ..Default::default()
            },
            cf_data,
            0,
        );
        dispatch_request(&mut server, tid, &cf_req, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let file_h = decode_req::<CreateFileReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .handle;
        let name_req = make_req(
            RequestCode::GetObjectName,
            &GetObjectNameRequest { handle: file_h, ..Default::default() },
            Vec::new(),
            512,
        );
        dispatch_request(&mut server, tid, &name_req, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let expected_bytes = utf16_to_bytes(&crate::standalone::ascii_to_utf16(nt_name));
        let gon_rep = decode_req::<GetObjectNameReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        });
        assert_eq!(gon_rep.total as usize, expected_bytes.len());
        assert_eq!(reply.data, expected_bytes);

        let close = make_req(
            RequestCode::CloseHandle,
            &CloseHandleRequest { handle: file_h, ..Default::default() },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &close, &mut reply);
    }

    #[test]
    fn reg_test_final_fix_wave_items_1_2_3_5() {
        use crate::protocol::{
            DuplicateTokenReply, DuplicateTokenRequest, FilterTokenReply, FilterTokenRequest,
            OpenFileObjectReply, OpenFileObjectRequest, STATUS_OBJECT_TYPE_MISMATCH,
            THREAD_TERMINATE,
        };
        use crate::protocol_gen::GetTokenSidRequest;
        use crate::standalone::handle::{
            PSEUDO_CURRENT_PROCESS, PSEUDO_CURRENT_PROCESS_TOKEN,
        };
        use crate::standalone::object::ObjectTypeId;
        use crate::standalone::thread::ThreadState;

        let mut server = StandaloneServer::new_for_test();
        let tid = server.spawn_test_thread();
        let pid = server.threads.get(tid).unwrap().pid;
        let mut reply = RawReply::zeroed();

        // --- Item #1: token pseudo-handle access cap & no handle-table mutation ---
        let tok_idx = server.tokens.create_admin_token(true, 0, 1, 1);
        let tok_obj = server.store.insert(
            ObjectKind::Token(tok_idx),
            ObjectTypeId::Token,
            false,
            Vec::new(),
        );
        server.procs.processes.get_mut(&pid).unwrap().token = Some(tok_obj);
        let valid_tok = ObjectTypeId::Token.valid_access();

        // Handle table must not be mutated by pseudo-handle query.
        let before_count = server
            .procs
            .get(pid)
            .unwrap()
            .handles
            .entries()
            .count();
        let sid_req = make_req(
            RequestCode::GetTokenSid,
            &GetTokenSidRequest {
                handle: PSEUDO_CURRENT_PROCESS_TOKEN,
                which_sid: 1,
                ..Default::default()
            },
            Vec::new(),
            128,
        );
        dispatch_request(&mut server, tid, &sid_req, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        assert_eq!(
            server.procs.get(pid).unwrap().handles.entries().count(),
            before_count
        );

        // Non-token pseudo-handle returns STATUS_OBJECT_TYPE_MISMATCH.
        let bad_pseudo = make_req(
            RequestCode::GetTokenSid,
            &GetTokenSidRequest {
                handle: PSEUDO_CURRENT_PROCESS,
                which_sid: 1,
                ..Default::default()
            },
            Vec::new(),
            128,
        );
        dispatch_request(&mut server, tid, &bad_pseudo, &mut reply);
        assert_eq!(reply.error(), STATUS_OBJECT_TYPE_MISMATCH);

        // DuplicateToken with access=0 and access=u32::MAX must never mint u32::MAX or reserved bits.
        for req_access in [0u32, u32::MAX] {
            let dup_req = make_req(
                RequestCode::DuplicateToken,
                &DuplicateTokenRequest {
                    handle: PSEUDO_CURRENT_PROCESS_TOKEN,
                    access: req_access,
                    primary: 1,
                    impersonation_level: 2,
                    ..Default::default()
                },
                make_obj_attr(0, 0, ""),
                0,
            );
            dispatch_request(&mut server, tid, &dup_req, &mut reply);
            assert_eq!(reply.error(), STATUS_SUCCESS);
            let dup_h = decode_req::<DuplicateTokenReply>(&RawRequest {
                fixed: reply.fixed,
                data: Vec::new(),
            })
            .new_handle;
            let granted = server
                .procs
                .get(pid)
                .unwrap()
                .handles
                .get(dup_h)
                .unwrap()
                .access;
            assert_eq!(granted & !valid_tok, 0, "req_access={req_access:#x} granted={granted:#x}");
            assert_ne!(granted, u32::MAX);
        }

        // FilterToken on pseudo-handle must never mint u32::MAX or reserved bits.
        let flt_req = make_req(
            RequestCode::FilterToken,
            &FilterTokenRequest {
                handle: PSEUDO_CURRENT_PROCESS_TOKEN,
                flags: 0,
                privileges_size: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &flt_req, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let flt_h = decode_req::<FilterTokenReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .new_handle;
        let flt_granted = server
            .procs
            .get(pid)
            .unwrap()
            .handles
            .get(flt_h)
            .unwrap()
            .access;
        assert_eq!(flt_granted & !valid_tok, 0, "flt_granted={flt_granted:#x}");
        assert_ne!(flt_granted, u32::MAX);

        // --- Item #2: handle_select rejects op_sz > size_of::<SelectOp>() ---
        let oversz = core::mem::size_of::<SelectOp>() + 4;
        let mut sel_data = vec![0u8; core::mem::size_of::<ApcResult>() + oversz];
        sel_data[0] = 0;
        let sel_req = make_req(
            RequestCode::Select,
            &SelectRequest {
                flags: 0,
                cookie: 0x5678,
                timeout: 0,
                size: oversz as u32,
                prev_apc: 0,
                ..Default::default()
            },
            sel_data,
            0,
        );
        dispatch_request(&mut server, tid, &sel_req, &mut reply);
        assert_eq!(reply.error(), STATUS_INVALID_PARAMETER);

        // --- Item #3: TerminateThread on already-terminated thread leaves live process intact ---
        let target_tid = server.spawn_test_thread();
        let target_pid = server.threads.get(target_tid).unwrap().pid;
        // Create a second thread in target_pid and mark it already terminated while target_tid stays live.
        let (dead_tid, dead_thr_obj) = server
            .threads
            .create_bootstrap_thread(
                &mut server.procs,
                &mut server.store,
                &mut server.sync,
                target_pid,
                None,
                false,
                false,
                false,
            )
            .unwrap();
        server.threads.get_mut(dead_tid).unwrap().state = ThreadState::Terminated;
        server.procs.get_mut(target_pid).unwrap().running_threads = 1;
        // Give target_pid a live file handle that would be drained by cleanup_process_wave3b.
        let mut cf_data = make_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\??\Z:\tmp");
        cf_data.extend_from_slice(b"/tmp");
        let cf_req = make_req(
            RequestCode::CreateFile,
            &CreateFileRequest {
                access: FILE_READ_DATA,
                sharing: 7,
                create: 1,
                options: 0,
                ..Default::default()
            },
            cf_data,
            0,
        );
        dispatch_request(&mut server, target_tid, &cf_req, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let target_file_h = decode_req::<CreateFileReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .handle;
        // Grant caller a THREAD_TERMINATE handle to dead_thr_obj.
        let dead_h = server
            .procs
            .get_mut(pid)
            .unwrap()
            .handles
            .alloc(dead_thr_obj, THREAD_TERMINATE, 0)
            .unwrap();
        server.store.grab_for_handle(dead_thr_obj);
        let term_req = make_req(
            RequestCode::TerminateThread,
            &crate::protocol::TerminateThreadRequest {
                handle: dead_h,
                exit_code: 42,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &term_req, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let tp = server.procs.get(target_pid).unwrap();
        assert_eq!(tp.end_time, 0);
        assert!(!tp.is_terminating);
        assert!(tp.handles.get(target_file_h).is_some());

        // --- Item #5: unknown ConDrv subpath returns STATUS_OBJECT_NAME_NOT_FOUND ---
        let _ = server.consoles.init_device(&mut server.store, &server.ns);

        let open_bad_abs = make_req(
            RequestCode::OpenFileObject,
            &OpenFileObjectRequest {
                access: FILE_READ_DATA,
                attributes: OBJ_CASE_INSENSITIVE,
                rootdir: 0,
                sharing: 7,
                options: 0,
                ..Default::default()
            },
            utf16_to_bytes(&crate::standalone::ascii_to_utf16(r"\Device\ConDrv\Bogus")),
            0,
        );
        dispatch_request(&mut server, tid, &open_bad_abs, &mut reply);
        assert_eq!(reply.error(), STATUS_OBJECT_NAME_NOT_FOUND);

        // Open \Device\ConDrv\Server then test rootdir-relative unknown subpath.
        let open_srv = make_req(
            RequestCode::OpenFileObject,
            &OpenFileObjectRequest {
                access: FILE_READ_DATA | FILE_WRITE_DATA,
                attributes: OBJ_CASE_INSENSITIVE,
                rootdir: 0,
                sharing: 7,
                options: 0,
                ..Default::default()
            },
            utf16_to_bytes(&crate::standalone::ascii_to_utf16(r"\Device\ConDrv\Server")),
            0,
        );
        dispatch_request(&mut server, tid, &open_srv, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let srv_h = decode_req::<OpenFileObjectReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .handle;
        let open_bad_rel = make_req(
            RequestCode::OpenFileObject,
            &OpenFileObjectRequest {
                access: FILE_READ_DATA,
                attributes: OBJ_CASE_INSENSITIVE,
                rootdir: srv_h,
                sharing: 7,
                options: 0,
                ..Default::default()
            },
            utf16_to_bytes(&crate::standalone::ascii_to_utf16(r"\Bogus")),
            0,
        );
        dispatch_request(&mut server, tid, &open_bad_rel, &mut reply);
        assert_eq!(reply.error(), STATUS_OBJECT_NAME_NOT_FOUND);
    }

    #[test]
    fn terminate_job_recursively_cleans_child_jobs() {
        let mut server = StandaloneServer::new_for_test();
        let caller_tid = server.spawn_test_thread();
        let caller_pid = server.threads.get(caller_tid).unwrap().pid;

        // Spawn a separate process + thread to place inside the child job.
        let child_tid = server.spawn_test_thread();
        let child_pid = server.threads.get(child_tid).unwrap().pid;

        // Give child_pid a live open file handle so we can verify cleanup_process_wave3b ran.
        let mut cf_data = make_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\??\Z:\tmp");
        cf_data.extend_from_slice(b"/tmp");
        let open_child = make_req(
            RequestCode::CreateFile,
            &CreateFileRequest {
                access: FILE_READ_DATA,
                sharing: 7,
                create: 1,
                options: 0,
                ..Default::default()
            },
            cf_data,
            0,
        );
        let mut reply = RawReply::zeroed();
        dispatch_request(&mut server, child_tid, &open_child, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let child_file_h = decode_req::<CreateFileReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .handle;
        assert!(child_file_h != 0);

        let job_access = crate::standalone::process::JOB_OBJECT_ASSIGN_PROCESS
            | crate::standalone::process::JOB_OBJECT_TERMINATE
            | crate::standalone::process::JOB_OBJECT_SET_ATTRIBUTES
            | crate::standalone::process::JOB_OBJECT_QUERY;
        // Create parent job.
        let create_parent = make_req(
            RequestCode::CreateJob,
            &crate::protocol::CreateJobRequest {
                access: job_access,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, caller_tid, &create_parent, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let parent_job_h = decode_req::<crate::protocol::CreateJobReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .handle;

        // Create child job.
        let create_child = make_req(
            RequestCode::CreateJob,
            &crate::protocol::CreateJobRequest {
                access: job_access,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, caller_tid, &create_child, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let child_job_h = decode_req::<crate::protocol::CreateJobReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .handle;

        // Nest child_job under parent_job by assigning a process to parent_job, then assigning child_job to the process.
        let child_proc_obj = server.procs.get(child_pid).unwrap().obj;
        server.store.grab_for_handle(child_proc_obj);
        let child_proc_h = server
            .procs
            .get_mut(caller_pid)
            .unwrap()
            .handles
            .alloc(child_proc_obj, crate::standalone::process::PROCESS_ALL_ACCESS, 0)
            .unwrap();

        let assign_parent = make_req(
            RequestCode::AssignJob,
            &crate::protocol::AssignJobRequest {
                job: parent_job_h,
                process: child_proc_h,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, caller_tid, &assign_parent, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);

        let assign_child = make_req(
            RequestCode::AssignJob,
            &crate::protocol::AssignJobRequest {
                job: child_job_h,
                process: child_proc_h,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, caller_tid, &assign_child, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);

        // Terminate parent job; must recursively clean child_pid in child_job.
        let term = make_req(
            RequestCode::TerminateJob,
            &crate::protocol::TerminateJobRequest {
                handle: parent_job_h,
                status: 42,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, caller_tid, &term, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);

        let cp = server.procs.get(child_pid).unwrap();
        assert_ne!(cp.end_time, 0, "child job process must be terminated");
        assert!(
            cp.handles.get(child_file_h).is_none(),
            "child job process file handle must be cleaned up by recursive pre-cleanup"
        );
    }

    #[test]
    fn sock_message_select_posts_message_on_poll_event() {
        let mut server = StandaloneServer::new_for_test();
        let tid = server.spawn_test_thread();
        let mut reply = RawReply::zeroed();

        // Create window station + desktop and attach to current process/thread.
        let ws_req = make_req(
            RequestCode::CreateWinstation,
            &crate::protocol::CreateWinstationRequest {
                access: 0x000F_037F,
                attributes: 0,
                flags: 0,
                ..Default::default()
            },
            utf16_to_bytes(&crate::standalone::ascii_to_utf16("WinSta0")),
            0,
        );
        dispatch_request(&mut server, tid, &ws_req, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let ws_h = decode_req::<crate::protocol::CreateWinstationReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .handle;

        let set_ws = make_req(
            RequestCode::SetProcessWinstation,
            &crate::protocol::SetProcessWinstationRequest {
                handle: ws_h,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &set_ws, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);

        let desk_req = make_req(
            RequestCode::CreateDesktop,
            &crate::protocol::CreateDesktopRequest {
                access: 0x000F_01FF,
                attributes: 0,
                flags: 0,
                ..Default::default()
            },
            utf16_to_bytes(&crate::standalone::ascii_to_utf16("Default")),
            0,
        );
        dispatch_request(&mut server, tid, &desk_req, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let desk_h = decode_req::<crate::protocol::CreateDesktopReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .handle;

        let set_desk = make_req(
            RequestCode::SetThreadDesktop,
            &crate::protocol::SetThreadDesktopRequest {
                handle: desk_h,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &set_desk, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);

        // Register desktop class (#32769 / 0x8001) so GetDesktopWindow(force=1) materializes top_window.
        let desk_cls = make_req(
            RequestCode::CreateClass,
            &crate::protocol::CreateClassRequest {
                local: 0,
                atom: 0x8001,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &desk_cls, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);

        // Materialize desktop window.
        let get_desk_win = make_req(
            RequestCode::GetDesktopWindow,
            &crate::protocol::GetDesktopWindowRequest {
                force: 1,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &get_desk_win, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let top_hwnd = decode_req::<crate::protocol::GetDesktopWindowReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .top_window;
        assert_ne!(top_hwnd, 0);

        // Register a window class and create a window.
        let cls_name = crate::standalone::ascii_to_utf16("SockMsgTest");
        let atom = server.atoms.user.add_atom(&cls_name).unwrap() as u32;
        let create_cls = make_req(
            RequestCode::CreateClass,
            &crate::protocol::CreateClassRequest {
                local: 1,
                atom,
                style: 0,
                instance: 0x1000,
                cls_extra: 0,
                win_extra: 0,
                client_ptr: 0x2000,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &create_cls, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);

        let create_win = make_req(
            RequestCode::CreateWindow,
            &crate::protocol::CreateWindowRequest {
                ex_style: 0,
                style: 0x1000_0000,
                parent: top_hwnd,
                owner: 0,
                atom,
                class_instance: 0x1000,
                instance: 0x1000,
                dpi_context: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &create_win, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let hwnd = decode_req::<crate::protocol::CreateWindowReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
        .handle;
        assert_ne!(hwnd, 0);

        // Ensure msg queue exists.
        let get_q = make_req(
            RequestCode::GetMsgQueue,
            &crate::protocol::GetMsgQueueRequest::default(),
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &get_q, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);

        // Create a connected AF_UNIX stream socketpair and register one end in SocketEngine.
        let mut sv = [0i32; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_NONBLOCK, 0, sv.as_mut_ptr()) },
            0
        );
        use std::os::fd::FromRawFd;
        let peer_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(sv[1]) };
        let (sock_h, sock_id, fd_id) = server.socks.create_connected_unix_for_test(
            sv[0],
            tid,
            &mut server.fds,
            &mut server.store,
            &mut server.sync,
            &mut server.procs,
            &server.threads,
        );

        // Arm IOCTL_AFD_WINE_MESSAGE_SELECT for hwnd, WM_USER + 7, AFD_POLL_READ (bit 0 = 1).
        const WM_USER_PLUS_7: u32 = 0x0400 + 7;
        const AFD_POLL_READ: u32 = 1 << 0;
        let mut params = Vec::with_capacity(16);
        params.extend_from_slice(&sock_h.to_ne_bytes());
        params.extend_from_slice(&hwnd.to_ne_bytes());
        params.extend_from_slice(&WM_USER_PLUS_7.to_ne_bytes());
        params.extend_from_slice(&AFD_POLL_READ.to_ne_bytes());

        let (st, _, _) = server
            .socks
            .handle_socket_ioctl(
                tid,
                sock_id,
                crate::protocol::IOCTL_AFD_WINE_MESSAGE_SELECT,
                &params,
                0,
                None,
                &mut server.fds,
                &mut server.async_io,
                &mut server.store,
                &mut server.sync,
                &mut server.select,
                &mut server.completions,
                &mut server.procs,
                &mut server.threads,
            )
            .unwrap();
        assert_eq!(st, STATUS_SUCCESS);

        // Write 1 byte from peer so sv[0] is genuinely readable for MSG_PEEK.
        let one = *b"x";
        assert_eq!(
            unsafe { libc::write(std::os::fd::AsRawFd::as_raw_fd(&peer_fd), one.as_ptr().cast(), 1) },
            1
        );

        // Trigger ServerFd epoll readability callback.
        server.handle_server_fd_event(fd_id as u32, libc::EPOLLIN as u32);

        // Fetch message from window's MsgQueue.
        let get_msg = make_req(
            RequestCode::GetMessage,
            &crate::protocol::GetMessageRequest {
                flags: 1, // PM_REMOVE
                get_win: 0,
                get_first: 0,
                get_last: u32::MAX,
                hw_id: 0,
                wake_mask: 0xFFFF,
                changed_mask: 0xFFFF,
                internal: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &get_msg, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let msg = decode_req::<crate::protocol::GetMessageReply>(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        });
        assert_eq!(msg.win, hwnd);
        assert_eq!(msg.msg, WM_USER_PLUS_7);
        assert_eq!(msg.wparam, sock_h as u64);
        assert_eq!(msg.lparam, 1); // FD_READ | (0 << 16)
    }

    #[test]
    fn dup_handle_denies_widening_access() {
        let mut server = StandaloneServer::new_for_test();
        let tid = server.spawn_test_thread();
        let mut reply = RawReply::zeroed();
        // Create a mapping with read/write access (SECTION_QUERY | SECTION_MAP_WRITE | SECTION_MAP_READ).
        let cm = make_req(
            RequestCode::CreateMapping,
            &crate::protocol::CreateMappingRequest {
                access: 0x000F_0007,
                flags: 0x0800_0000, // SEC_COMMIT
                file_access: 0x0000_0003,
                size: 0x1000,
                file_handle: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &cm, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let h_rw = reply.read_u32(8);

        // Downgrade duplicate to read-only (SECTION_QUERY | SECTION_MAP_READ = 0x5).
        let dup_ro = make_req(
            RequestCode::DupHandle,
            &DupHandleRequest {
                src_process: 0xFFFF_FFFF,
                src_handle: h_rw,
                dst_process: 0xFFFF_FFFF,
                access: 0x0000_0005,
                attributes: 0,
                options: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &dup_ro, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
        let h_ro = reply.read_u32(8);

        // Attempt to widen read-only handle to SECTION_MAP_WRITE (0x2) -> must return STATUS_ACCESS_DENIED.
        let dup_widen = make_req(
            RequestCode::DupHandle,
            &DupHandleRequest {
                src_process: 0xFFFF_FFFF,
                src_handle: h_ro,
                dst_process: 0xFFFF_FFFF,
                access: 0x0000_0002,
                attributes: 0,
                options: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &dup_widen, &mut reply);
        assert_eq!(reply.error(), STATUS_ACCESS_DENIED);

        // DUPLICATE_SAME_ACCESS and MAXIMUM_ALLOWED both succeed without widening.
        let dup_same = make_req(
            RequestCode::DupHandle,
            &DupHandleRequest {
                src_process: 0xFFFF_FFFF,
                src_handle: h_ro,
                dst_process: 0xFFFF_FFFF,
                access: 0,
                attributes: 0,
                options: DUPLICATE_SAME_ACCESS,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &dup_same, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);

        let dup_max = make_req(
            RequestCode::DupHandle,
            &DupHandleRequest {
                src_process: 0xFFFF_FFFF,
                src_handle: h_ro,
                dst_process: 0xFFFF_FFFF,
                access: crate::standalone::token::MAXIMUM_ALLOWED,
                attributes: 0,
                options: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        dispatch_request(&mut server, tid, &dup_max, &mut reply);
        assert_eq!(reply.error(), STATUS_SUCCESS);
    }

    #[test]
    fn queue_apc_translates_dup_handle_dst_process_and_map_view_handle() {
        use crate::protocol::{ApcCallDupHandle, ApcCallMapView, SELECT_INTERRUPTIBLE, TIMEOUT_INFINITE};
        use crate::standalone::select::STATUS_KERNEL_APC;

        let mut server = StandaloneServer::new_for_test();
        let broker_tid = server.spawn_test_thread();
        let child_tid = server.spawn_test_thread();
        let broker_pid = server.threads.get(broker_tid).unwrap().pid;
        let child_pid = server.threads.get(child_tid).unwrap().pid;

        let child_obj = server.procs.get(child_pid).unwrap().obj;
        let broker_obj = server.procs.get(broker_pid).unwrap().obj;
        let child_proc_h = server
            .procs
            .get_mut(broker_pid)
            .unwrap()
            .handles
            .alloc(child_obj, PROCESS_DUP_HANDLE | PROCESS_VM_OPERATION, 0)
            .unwrap();
        server.store.grab_for_handle(child_obj);

        let map_obj = server
            .store
            .insert(ObjectKind::Mapping(1), ObjectTypeId::Section, false, Vec::new());
        let map_h = server
            .procs
            .get_mut(broker_pid)
            .unwrap()
            .handles
            .alloc(map_obj, 0x0007, 0)
            .unwrap();
        server.store.grab_for_handle(map_obj);

        // 1. APC_DUP_HANDLE with dst_process = -1 (broker) must translate into a real handle
        //    pointing to broker_pid inside child_pid's handle table.
        let mut call_dup = ApcCall::default();
        call_dup.dup_handle = ApcCallDupHandle {
            r#type: ApcType::DupHandle as i32,
            src_handle: 0x02F0,
            dst_process: 0xFFFF_FFFF,
            access: 0x0007,
            attributes: 0,
            options: DUPLICATE_SAME_ACCESS,
        };
        let dup_bytes = unsafe {
            core::slice::from_raw_parts(
                (&call_dup as *const ApcCall).cast::<u8>(),
                core::mem::size_of::<ApcCall>(),
            )
            .to_vec()
        };
        let mut reply = RawReply::zeroed();
        dispatch_request(
            &mut server,
            broker_tid,
            &make_req(
                RequestCode::QueueApc,
                &QueueApcRequest {
                    handle: child_proc_h,
                    reserve_handle: 0,
                    ..Default::default()
                },
                dup_bytes,
                0,
            ),
            &mut reply,
        );
        assert_eq!(reply.error(), STATUS_SUCCESS);

        // Dequeue via child's interruptible select and confirm dst_process points to broker_pid.
        let mut sel_reply = RawReply::zeroed();
        dispatch_request(
            &mut server,
            child_tid,
            &make_req(
                RequestCode::Select,
                &SelectRequest {
                    flags: SELECT_INTERRUPTIBLE as i32,
                    cookie: 0x1111,
                    timeout: TIMEOUT_INFINITE,
                    size: 0,
                    prev_apc: 0,
                    ..Default::default()
                },
                vec![0u8; core::mem::size_of::<ApcResult>()],
                0,
            ),
            &mut sel_reply,
        );
        assert_eq!(sel_reply.error(), STATUS_KERNEL_APC);
        let apc_h1 = sel_reply.read_u32(8);
        assert!(sel_reply.data.len() >= core::mem::size_of::<ApcCall>());
        let mut got_dup = ApcCall::default();
        unsafe {
            core::ptr::copy_nonoverlapping(
                sel_reply.data.as_ptr(),
                (&mut got_dup as *mut ApcCall).cast::<u8>(),
                core::mem::size_of::<ApcCall>(),
            );
        }
        let got_dst_h = unsafe { got_dup.dup_handle.dst_process };
        assert_ne!(got_dst_h, 0xFFFF_FFFF);
        let dst_entry = server
            .procs
            .get(child_pid)
            .unwrap()
            .handles
            .get(got_dst_h)
            .unwrap();
        assert_eq!(dst_entry.obj, broker_obj);
        assert_ne!(dst_entry.access & PROCESS_DUP_HANDLE, 0);

        // 2. APC_MAP_VIEW must duplicate call.map_view.handle into child_pid's handle table.
        let mut call_map = ApcCall::default();
        call_map.map_view = ApcCallMapView {
            r#type: ApcType::MapView as i32,
            handle: map_h,
            ..Default::default()
        };
        let map_bytes = unsafe {
            core::slice::from_raw_parts(
                (&call_map as *const ApcCall).cast::<u8>(),
                core::mem::size_of::<ApcCall>(),
            )
            .to_vec()
        };
        dispatch_request(
            &mut server,
            broker_tid,
            &make_req(
                RequestCode::QueueApc,
                &QueueApcRequest {
                    handle: child_proc_h,
                    reserve_handle: 0,
                    ..Default::default()
                },
                map_bytes,
                0,
            ),
            &mut reply,
        );
        assert_eq!(reply.error(), STATUS_SUCCESS);

        dispatch_request(
            &mut server,
            child_tid,
            &make_req(
                RequestCode::Select,
                &SelectRequest {
                    flags: SELECT_INTERRUPTIBLE as i32,
                    cookie: 0x2222,
                    timeout: TIMEOUT_INFINITE,
                    size: 0,
                    prev_apc: apc_h1,
                    ..Default::default()
                },
                vec![0u8; core::mem::size_of::<ApcResult>()],
                0,
            ),
            &mut sel_reply,
        );
        assert_eq!(sel_reply.error(), STATUS_KERNEL_APC);
        assert!(sel_reply.data.len() >= core::mem::size_of::<ApcCall>());
        let mut got_map = ApcCall::default();
        unsafe {
            core::ptr::copy_nonoverlapping(
                sel_reply.data.as_ptr(),
                (&mut got_map as *mut ApcCall).cast::<u8>(),
                core::mem::size_of::<ApcCall>(),
            );
        }
        let got_map_h = unsafe { got_map.map_view.handle };
        assert_eq!(
            server
                .procs
                .get(child_pid)
                .unwrap()
                .handles
                .get(got_map_h)
                .unwrap()
                .obj,
            map_obj
        );
    }
}
