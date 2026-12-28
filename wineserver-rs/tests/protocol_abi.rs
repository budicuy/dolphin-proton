use std::mem::{offset_of, size_of};
use std::path::{Path, PathBuf};
use std::process::Command;

use wineserver_rs::protocol::{
    AccessCheckReply, AccessCheckRequest, ApcCall, ApcCallAsyncIo, ApcCallCreateThread,
    ApcCallDupHandle, ApcCallMapView, ApcCallMapViewEx, ApcCallUnmapView, ApcCallVirtualAlloc,
    ApcCallVirtualAllocEx, ApcCallVirtualFlush, ApcCallVirtualFree, ApcCallVirtualLock,
    ApcCallVirtualProtect, ApcCallVirtualQuery, ApcCallVirtualUnlock, ApcResult, ApcResultAsyncIo,
    ApcResultBreakProcess, ApcResultCreateThread, ApcResultDupHandle, ApcResultMapView,
    ApcResultMapViewEx, ApcResultUnmapView, ApcResultVirtualAlloc, ApcResultVirtualAllocEx,
    ApcResultVirtualFlush, ApcResultVirtualFree, ApcResultVirtualLock, ApcResultVirtualProtect,
    ApcResultVirtualQuery, ApcResultVirtualUnlock, ApcType, AsyncData, ContextData,
    CpuTopologyOverride, CreateCompletionRequest, CreateEventReply, CreateEventRequest,
    CreateFileReply, CreateFileRequest, CreateJobReply, CreateJobRequest, CreateMappingReply,
    CreateMappingRequest, CreateMutexReply, CreateMutexRequest, CreateNamedPipeRequest,
    CreateSemaphoreReply, CreateSemaphoreRequest, CreateTimerReply, CreateTimerRequest,
    D3dkmtMutexAcquireReply, D3dkmtMutexAcquireRequest, D3dkmtObjectCreateReply,
    D3dkmtObjectCreateRequest, D3dkmtShareObjectsRequest, DupHandleReply, DupHandleRequest,
    FSYNC_SHM_PAGE_SIZE, FSYNC_USED_BY_SERVER, FsyncFreeShmIdxReply, FsyncFreeShmIdxRequest,
    FsyncType, GenericMap, GetApcResultReply, GetApcResultRequest, GetInprocAlertFdReply,
    GetInprocAlertFdRequest, GetInprocSyncFdReply, GetInprocSyncFdRequest,
    GetNextConsoleRequestReply, GetNextConsoleRequestRequest, GetNextDeviceRequestReply,
    InitFirstThreadReply, InitFirstThreadRequest, InprocSyncType, IrpParams, IrpParamsCancel,
    IrpParamsClose, IrpParamsCreate, IrpParamsFlush, IrpParamsFree, IrpParamsIoctl, IrpParamsRead,
    IrpParamsVolume, IrpParamsWrite, IrpType, Luid, LuidAttr, MAX_REQUEST_SIZE,
    MapImageViewRequest, MapViewRequest, NewProcessReply, NewProcessRequest, NewThreadReply,
    NewThreadRequest, ObjLocator, ObjectAttributes, OpenTokenReply, OpenTokenRequest,
    QueueApcReply, QueueApcRequest, RawReply, RawRequest, ReadDirectoryChangesRequest, Rectangle,
    RecvSocketReply, RecvSocketRequest, RemoveCompletionReply, RemoveCompletionRequest,
    ReplyHeader, RequestHeader, SelectOp, SelectOpKeyedEvent, SelectOpSignalAndWait, SelectOpWait,
    SelectOpcode, SelectReply, SelectRequest, SendSocketReply, SendSocketRequest,
    SetJobCompletionPortReply, SetJobCompletionPortRequest, SetTimerReply, SetTimerRequest,
    StartupInfoData, TIMEOUT_INFINITE, TcpConnection, TcpConnectionCommon, TcpConnectionIpv4,
    TcpConnectionIpv6, UdpEndpoint, UdpEndpointCommon, UdpEndpointIpv4, UdpEndpointIpv6, UserApc,
    WakeUpReply, decode_req, encode_reply, encode_reply_into,
};
use wineserver_rs::standalone::process::PeImageInfo;

fn find_wine_dirs() -> Option<(PathBuf, PathBuf)> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let candidates = [
        (
            manifest.join("../build/src/wine-cachyos"),
            manifest.join("../build/obj-wine"),
        ),
        (
            manifest.join("../../../build/src/wine-cachyos"),
            manifest.join("../../../build/obj-wine"),
        ),
    ];
    for (src, obj) in candidates {
        if src.join("include/wine/server_protocol.h").is_file() {
            return Some((src, obj));
        }
    }
    None
}

#[derive(Debug)]
struct LayoutSpec {
    label: &'static str,
    c_type: &'static str,
    rust_size: usize,
    fields: Vec<(&'static str, &'static str, usize)>,
}

macro_rules! field {
    ($ty:ty, $name:ident) => {
        (stringify!($name), stringify!($name), offset_of!($ty, $name))
    };
    ($ty:ty, $rust:ident, $c:expr) => {
        (stringify!($rust), $c, offset_of!($ty, $rust))
    };
}

macro_rules! spec {
    ($c_type:expr, $ty:ty, [ $( $f:expr ),* $(,)? ]) => {
        LayoutSpec {
            label: stringify!($ty),
            c_type: $c_type,
            rust_size: size_of::<$ty>(),
            fields: vec![ $( $f ),* ],
        }
    };
}

#[test]
fn wave3a_struct_sizes_and_offsets_match_c_header() {
    let Some((wine_src, wine_obj)) = find_wine_dirs() else {
        eprintln!("skipping protocol_abi: server_protocol.h not found");
        return;
    };

    assert_eq!(FSYNC_SHM_PAGE_SIZE, 0x10000);
    assert_eq!(FSYNC_USED_BY_SERVER, 0x7eadfeef);
    assert_eq!(TIMEOUT_INFINITE, i64::MAX);
    assert_eq!(SelectOpcode::None as i32, 0);
    assert_eq!(SelectOpcode::Wait as i32, 1);
    assert_eq!(SelectOpcode::WaitAll as i32, 2);
    assert_eq!(SelectOpcode::SignalAndWait as i32, 3);
    assert_eq!(SelectOpcode::KeyedEventWait as i32, 4);
    assert_eq!(SelectOpcode::KeyedEventRelease as i32, 5);
    assert_eq!(InprocSyncType::Unknown as i32, 0);
    assert_eq!(InprocSyncType::Internal as i32, 1);
    assert_eq!(InprocSyncType::Event as i32, 2);
    assert_eq!(InprocSyncType::Mutex as i32, 3);
    assert_eq!(InprocSyncType::Semaphore as i32, 4);
    assert_eq!(ApcType::None as i32, 0);
    assert_eq!(ApcType::User as i32, 1);
    assert_eq!(ApcType::AsyncIo as i32, 2);
    assert_eq!(ApcType::VirtualAlloc as i32, 3);
    assert_eq!(ApcType::VirtualAllocEx as i32, 4);
    assert_eq!(ApcType::VirtualFree as i32, 5);
    assert_eq!(ApcType::VirtualQuery as i32, 6);
    assert_eq!(ApcType::VirtualProtect as i32, 7);
    assert_eq!(ApcType::VirtualFlush as i32, 8);
    assert_eq!(ApcType::VirtualLock as i32, 9);
    assert_eq!(ApcType::VirtualUnlock as i32, 10);
    assert_eq!(ApcType::MapView as i32, 11);
    assert_eq!(ApcType::MapViewEx as i32, 12);
    assert_eq!(ApcType::UnmapView as i32, 13);
    assert_eq!(ApcType::CreateThread as i32, 14);
    assert_eq!(ApcType::DupHandle as i32, 15);
    assert_eq!(FsyncType::Semaphore as i32, 1);
    assert_eq!(FsyncType::AutoEvent as i32, 2);
    assert_eq!(FsyncType::ManualEvent as i32, 3);
    assert_eq!(FsyncType::Mutex as i32, 4);
    assert_eq!(FsyncType::AutoServer as i32, 5);
    assert_eq!(FsyncType::ManualServer as i32, 6);
    assert_eq!(FsyncType::Queue as i32, 7);
    assert_eq!(IrpType::None as i32, 0);
    assert_eq!(IrpType::Create as i32, 1);
    assert_eq!(IrpType::Close as i32, 2);
    assert_eq!(IrpType::Read as i32, 3);
    assert_eq!(IrpType::Write as i32, 4);
    assert_eq!(IrpType::Flush as i32, 5);
    assert_eq!(IrpType::Ioctl as i32, 6);
    assert_eq!(IrpType::Volume as i32, 7);
    assert_eq!(IrpType::Free as i32, 8);
    assert_eq!(IrpType::Cancel as i32, 9);

    let specs = vec![
        spec!(
            "struct request_header",
            RequestHeader,
            [
                field!(RequestHeader, req),
                field!(RequestHeader, request_size),
                field!(RequestHeader, reply_size),
            ]
        ),
        spec!(
            "struct reply_header",
            ReplyHeader,
            [
                field!(ReplyHeader, error),
                field!(ReplyHeader, reply_size),
            ]
        ),
        spec!(
            "struct wake_up_reply",
            WakeUpReply,
            [
                field!(WakeUpReply, cookie),
                field!(WakeUpReply, signaled),
                field!(WakeUpReply, __pad),
            ]
        ),
        spec!(
            "struct object_attributes",
            ObjectAttributes,
            [
                field!(ObjectAttributes, rootdir),
                field!(ObjectAttributes, attributes),
                field!(ObjectAttributes, sd_len),
                field!(ObjectAttributes, name_len),
            ]
        ),
        spec!(
            "struct luid",
            Luid,
            [field!(Luid, low_part), field!(Luid, high_part)]
        ),
        spec!(
            "struct luid_attr",
            LuidAttr,
            [field!(LuidAttr, luid), field!(LuidAttr, attrs)]
        ),
        spec!(
            "struct async_data",
            AsyncData,
            [
                field!(AsyncData, handle),
                field!(AsyncData, event),
                field!(AsyncData, iosb),
                field!(AsyncData, user),
                field!(AsyncData, apc),
                field!(AsyncData, apc_context),
            ]
        ),
        spec!(
            "struct generic_map",
            GenericMap,
            [
                field!(GenericMap, read),
                field!(GenericMap, write),
                field!(GenericMap, exec),
                field!(GenericMap, all),
            ]
        ),
        spec!(
            "struct obj_locator",
            ObjLocator,
            [field!(ObjLocator, id), field!(ObjLocator, offset)]
        ),
        spec!(
            "struct rectangle",
            Rectangle,
            [
                field!(Rectangle, left),
                field!(Rectangle, top),
                field!(Rectangle, right),
                field!(Rectangle, bottom),
            ]
        ),
        spec!(
            "struct startup_info_data",
            StartupInfoData,
            [
                field!(StartupInfoData, debug_flags),
                field!(StartupInfoData, console_flags),
                field!(StartupInfoData, console),
                field!(StartupInfoData, hstdin),
                field!(StartupInfoData, hstdout),
                field!(StartupInfoData, hstderr),
                field!(StartupInfoData, x),
                field!(StartupInfoData, y),
                field!(StartupInfoData, xsize),
                field!(StartupInfoData, ysize),
                field!(StartupInfoData, xchars),
                field!(StartupInfoData, ychars),
                field!(StartupInfoData, attribute),
                field!(StartupInfoData, flags),
                field!(StartupInfoData, show),
                field!(StartupInfoData, process_group_id),
                field!(StartupInfoData, curdir_len),
                field!(StartupInfoData, dllpath_len),
                field!(StartupInfoData, imagepath_len),
                field!(StartupInfoData, cmdline_len),
                field!(StartupInfoData, title_len),
                field!(StartupInfoData, desktop_len),
                field!(StartupInfoData, shellinfo_len),
                field!(StartupInfoData, runtime_len),
            ]
        ),
        spec!(
            "struct cpu_topology_override",
            CpuTopologyOverride,
            [
                field!(CpuTopologyOverride, cpu_count),
                field!(CpuTopologyOverride, host_cpu_id),
            ]
        ),
        spec!(
            "union select_op",
            SelectOp,
            [
                field!(SelectOp, op),
                field!(SelectOp, wait),
                field!(SelectOp, signal_and_wait),
                field!(SelectOp, keyed_event),
            ]
        ),
        spec!(
            "__typeof__(((union select_op *)0)->wait)",
            SelectOpWait,
            [
                field!(SelectOpWait, op),
                field!(SelectOpWait, handles),
                field!(SelectOpWait, __pad),
            ]
        ),
        spec!(
            "__typeof__(((union select_op *)0)->signal_and_wait)",
            SelectOpSignalAndWait,
            [
                field!(SelectOpSignalAndWait, op),
                field!(SelectOpSignalAndWait, wait),
                field!(SelectOpSignalAndWait, signal),
            ]
        ),
        spec!(
            "__typeof__(((union select_op *)0)->keyed_event)",
            SelectOpKeyedEvent,
            [
                field!(SelectOpKeyedEvent, op),
                field!(SelectOpKeyedEvent, handle),
                field!(SelectOpKeyedEvent, key),
            ]
        ),
        spec!(
            "struct user_apc",
            UserApc,
            [
                field!(UserApc, r#type, "type"),
                field!(UserApc, flags),
                field!(UserApc, func),
                field!(UserApc, args),
            ]
        ),
        spec!(
            "union apc_call",
            ApcCall,
            [
                field!(ApcCall, r#type, "type"),
                field!(ApcCall, user),
                field!(ApcCall, async_io),
                field!(ApcCall, virtual_alloc),
                field!(ApcCall, virtual_alloc_ex),
                field!(ApcCall, virtual_free),
                field!(ApcCall, virtual_query),
                field!(ApcCall, virtual_protect),
                field!(ApcCall, virtual_flush),
                field!(ApcCall, virtual_lock),
                field!(ApcCall, virtual_unlock),
                field!(ApcCall, map_view),
                field!(ApcCall, map_view_ex),
                field!(ApcCall, unmap_view),
                field!(ApcCall, create_thread),
                field!(ApcCall, dup_handle),
            ]
        ),
        spec!(
            "__typeof__(((union apc_call *)0)->async_io)",
            ApcCallAsyncIo,
            [
                field!(ApcCallAsyncIo, r#type, "type"),
                field!(ApcCallAsyncIo, status),
                field!(ApcCallAsyncIo, user),
                field!(ApcCallAsyncIo, sb),
                field!(ApcCallAsyncIo, result),
            ]
        ),
        spec!(
            "__typeof__(((union apc_call *)0)->virtual_alloc)",
            ApcCallVirtualAlloc,
            [
                field!(ApcCallVirtualAlloc, r#type, "type"),
                field!(ApcCallVirtualAlloc, op_type),
                field!(ApcCallVirtualAlloc, addr),
                field!(ApcCallVirtualAlloc, size),
                field!(ApcCallVirtualAlloc, zero_bits),
                field!(ApcCallVirtualAlloc, prot),
            ]
        ),
        spec!(
            "__typeof__(((union apc_call *)0)->virtual_alloc_ex)",
            ApcCallVirtualAllocEx,
            [
                field!(ApcCallVirtualAllocEx, r#type, "type"),
                field!(ApcCallVirtualAllocEx, op_type),
                field!(ApcCallVirtualAllocEx, addr),
                field!(ApcCallVirtualAllocEx, size),
                field!(ApcCallVirtualAllocEx, limit_low),
                field!(ApcCallVirtualAllocEx, limit_high),
                field!(ApcCallVirtualAllocEx, align),
                field!(ApcCallVirtualAllocEx, prot),
                field!(ApcCallVirtualAllocEx, attributes),
            ]
        ),
        spec!(
            "__typeof__(((union apc_call *)0)->virtual_free)",
            ApcCallVirtualFree,
            [
                field!(ApcCallVirtualFree, r#type, "type"),
                field!(ApcCallVirtualFree, op_type),
                field!(ApcCallVirtualFree, addr),
                field!(ApcCallVirtualFree, size),
            ]
        ),
        spec!(
            "__typeof__(((union apc_call *)0)->virtual_query)",
            ApcCallVirtualQuery,
            [
                field!(ApcCallVirtualQuery, r#type, "type"),
                field!(ApcCallVirtualQuery, __pad),
                field!(ApcCallVirtualQuery, addr),
            ]
        ),
        spec!(
            "__typeof__(((union apc_call *)0)->virtual_protect)",
            ApcCallVirtualProtect,
            [
                field!(ApcCallVirtualProtect, r#type, "type"),
                field!(ApcCallVirtualProtect, prot),
                field!(ApcCallVirtualProtect, addr),
                field!(ApcCallVirtualProtect, size),
            ]
        ),
        spec!(
            "__typeof__(((union apc_call *)0)->virtual_flush)",
            ApcCallVirtualFlush,
            [
                field!(ApcCallVirtualFlush, r#type, "type"),
                field!(ApcCallVirtualFlush, __pad),
                field!(ApcCallVirtualFlush, addr),
                field!(ApcCallVirtualFlush, size),
            ]
        ),
        spec!(
            "__typeof__(((union apc_call *)0)->virtual_lock)",
            ApcCallVirtualLock,
            [
                field!(ApcCallVirtualLock, r#type, "type"),
                field!(ApcCallVirtualLock, __pad),
                field!(ApcCallVirtualLock, addr),
                field!(ApcCallVirtualLock, size),
            ]
        ),
        spec!(
            "__typeof__(((union apc_call *)0)->virtual_unlock)",
            ApcCallVirtualUnlock,
            [
                field!(ApcCallVirtualUnlock, r#type, "type"),
                field!(ApcCallVirtualUnlock, __pad),
                field!(ApcCallVirtualUnlock, addr),
                field!(ApcCallVirtualUnlock, size),
            ]
        ),
        spec!(
            "__typeof__(((union apc_call *)0)->map_view)",
            ApcCallMapView,
            [
                field!(ApcCallMapView, r#type, "type"),
                field!(ApcCallMapView, handle),
                field!(ApcCallMapView, addr),
                field!(ApcCallMapView, size),
                field!(ApcCallMapView, offset),
                field!(ApcCallMapView, zero_bits),
                field!(ApcCallMapView, alloc_type),
                field!(ApcCallMapView, prot),
            ]
        ),
        spec!(
            "__typeof__(((union apc_call *)0)->map_view_ex)",
            ApcCallMapViewEx,
            [
                field!(ApcCallMapViewEx, r#type, "type"),
                field!(ApcCallMapViewEx, handle),
                field!(ApcCallMapViewEx, addr),
                field!(ApcCallMapViewEx, size),
                field!(ApcCallMapViewEx, offset),
                field!(ApcCallMapViewEx, limit_low),
                field!(ApcCallMapViewEx, limit_high),
                field!(ApcCallMapViewEx, alloc_type),
                field!(ApcCallMapViewEx, prot),
                field!(ApcCallMapViewEx, machine),
                field!(ApcCallMapViewEx, __pad),
            ]
        ),
        spec!(
            "__typeof__(((union apc_call *)0)->unmap_view)",
            ApcCallUnmapView,
            [
                field!(ApcCallUnmapView, r#type, "type"),
                field!(ApcCallUnmapView, flags),
                field!(ApcCallUnmapView, addr),
            ]
        ),
        spec!(
            "__typeof__(((union apc_call *)0)->create_thread)",
            ApcCallCreateThread,
            [
                field!(ApcCallCreateThread, r#type, "type"),
                field!(ApcCallCreateThread, flags),
                field!(ApcCallCreateThread, func),
                field!(ApcCallCreateThread, arg),
                field!(ApcCallCreateThread, zero_bits),
                field!(ApcCallCreateThread, reserve),
                field!(ApcCallCreateThread, commit),
            ]
        ),
        spec!(
            "__typeof__(((union apc_call *)0)->dup_handle)",
            ApcCallDupHandle,
            [
                field!(ApcCallDupHandle, r#type, "type"),
                field!(ApcCallDupHandle, src_handle),
                field!(ApcCallDupHandle, dst_process),
                field!(ApcCallDupHandle, access),
                field!(ApcCallDupHandle, attributes),
                field!(ApcCallDupHandle, options),
            ]
        ),
        spec!(
            "union apc_result",
            ApcResult,
            [
                field!(ApcResult, r#type, "type"),
                field!(ApcResult, async_io),
                field!(ApcResult, virtual_alloc),
                field!(ApcResult, virtual_alloc_ex),
                field!(ApcResult, virtual_free),
                field!(ApcResult, virtual_query),
                field!(ApcResult, virtual_protect),
                field!(ApcResult, virtual_flush),
                field!(ApcResult, virtual_lock),
                field!(ApcResult, virtual_unlock),
                field!(ApcResult, map_view),
                field!(ApcResult, map_view_ex),
                field!(ApcResult, unmap_view),
                field!(ApcResult, create_thread),
                field!(ApcResult, dup_handle),
                field!(ApcResult, break_process),
            ]
        ),
        spec!(
            "__typeof__(((union apc_result *)0)->async_io)",
            ApcResultAsyncIo,
            [
                field!(ApcResultAsyncIo, r#type, "type"),
                field!(ApcResultAsyncIo, status),
                field!(ApcResultAsyncIo, total),
            ]
        ),
        spec!(
            "__typeof__(((union apc_result *)0)->virtual_alloc)",
            ApcResultVirtualAlloc,
            [
                field!(ApcResultVirtualAlloc, r#type, "type"),
                field!(ApcResultVirtualAlloc, status),
                field!(ApcResultVirtualAlloc, addr),
                field!(ApcResultVirtualAlloc, size),
            ]
        ),
        spec!(
            "__typeof__(((union apc_result *)0)->virtual_alloc_ex)",
            ApcResultVirtualAllocEx,
            [
                field!(ApcResultVirtualAllocEx, r#type, "type"),
                field!(ApcResultVirtualAllocEx, status),
                field!(ApcResultVirtualAllocEx, addr),
                field!(ApcResultVirtualAllocEx, size),
            ]
        ),
        spec!(
            "__typeof__(((union apc_result *)0)->virtual_free)",
            ApcResultVirtualFree,
            [
                field!(ApcResultVirtualFree, r#type, "type"),
                field!(ApcResultVirtualFree, status),
                field!(ApcResultVirtualFree, addr),
                field!(ApcResultVirtualFree, size),
            ]
        ),
        spec!(
            "__typeof__(((union apc_result *)0)->virtual_query)",
            ApcResultVirtualQuery,
            [
                field!(ApcResultVirtualQuery, r#type, "type"),
                field!(ApcResultVirtualQuery, status),
                field!(ApcResultVirtualQuery, base),
                field!(ApcResultVirtualQuery, alloc_base),
                field!(ApcResultVirtualQuery, size),
                field!(ApcResultVirtualQuery, state),
                field!(ApcResultVirtualQuery, prot),
                field!(ApcResultVirtualQuery, alloc_prot),
                field!(ApcResultVirtualQuery, alloc_type),
            ]
        ),
        spec!(
            "__typeof__(((union apc_result *)0)->virtual_protect)",
            ApcResultVirtualProtect,
            [
                field!(ApcResultVirtualProtect, r#type, "type"),
                field!(ApcResultVirtualProtect, status),
                field!(ApcResultVirtualProtect, addr),
                field!(ApcResultVirtualProtect, size),
                field!(ApcResultVirtualProtect, prot),
            ]
        ),
        spec!(
            "__typeof__(((union apc_result *)0)->virtual_flush)",
            ApcResultVirtualFlush,
            [
                field!(ApcResultVirtualFlush, r#type, "type"),
                field!(ApcResultVirtualFlush, status),
                field!(ApcResultVirtualFlush, addr),
                field!(ApcResultVirtualFlush, size),
            ]
        ),
        spec!(
            "__typeof__(((union apc_result *)0)->virtual_lock)",
            ApcResultVirtualLock,
            [
                field!(ApcResultVirtualLock, r#type, "type"),
                field!(ApcResultVirtualLock, status),
                field!(ApcResultVirtualLock, addr),
                field!(ApcResultVirtualLock, size),
            ]
        ),
        spec!(
            "__typeof__(((union apc_result *)0)->virtual_unlock)",
            ApcResultVirtualUnlock,
            [
                field!(ApcResultVirtualUnlock, r#type, "type"),
                field!(ApcResultVirtualUnlock, status),
                field!(ApcResultVirtualUnlock, addr),
                field!(ApcResultVirtualUnlock, size),
            ]
        ),
        spec!(
            "__typeof__(((union apc_result *)0)->map_view)",
            ApcResultMapView,
            [
                field!(ApcResultMapView, r#type, "type"),
                field!(ApcResultMapView, status),
                field!(ApcResultMapView, addr),
                field!(ApcResultMapView, size),
            ]
        ),
        spec!(
            "__typeof__(((union apc_result *)0)->map_view_ex)",
            ApcResultMapViewEx,
            [
                field!(ApcResultMapViewEx, r#type, "type"),
                field!(ApcResultMapViewEx, status),
                field!(ApcResultMapViewEx, addr),
                field!(ApcResultMapViewEx, size),
            ]
        ),
        spec!(
            "__typeof__(((union apc_result *)0)->unmap_view)",
            ApcResultUnmapView,
            [
                field!(ApcResultUnmapView, r#type, "type"),
                field!(ApcResultUnmapView, status),
            ]
        ),
        spec!(
            "__typeof__(((union apc_result *)0)->create_thread)",
            ApcResultCreateThread,
            [
                field!(ApcResultCreateThread, r#type, "type"),
                field!(ApcResultCreateThread, status),
                field!(ApcResultCreateThread, pid),
                field!(ApcResultCreateThread, tid),
                field!(ApcResultCreateThread, teb),
                field!(ApcResultCreateThread, handle),
            ]
        ),
        spec!(
            "__typeof__(((union apc_result *)0)->dup_handle)",
            ApcResultDupHandle,
            [
                field!(ApcResultDupHandle, r#type, "type"),
                field!(ApcResultDupHandle, status),
                field!(ApcResultDupHandle, handle),
            ]
        ),
        spec!(
            "__typeof__(((union apc_result *)0)->break_process)",
            ApcResultBreakProcess,
            [
                field!(ApcResultBreakProcess, r#type, "type"),
                field!(ApcResultBreakProcess, status),
            ]
        ),
        spec!(
            "struct init_first_thread_request",
            InitFirstThreadRequest,
            [
                field!(InitFirstThreadRequest, __header),
                field!(InitFirstThreadRequest, unix_pid),
                field!(InitFirstThreadRequest, unix_tid),
                field!(InitFirstThreadRequest, debug_level),
                field!(InitFirstThreadRequest, reply_fd),
                field!(InitFirstThreadRequest, wait_fd),
            ]
        ),
        spec!(
            "struct init_first_thread_reply",
            InitFirstThreadReply,
            [
                field!(InitFirstThreadReply, __header),
                field!(InitFirstThreadReply, pid),
                field!(InitFirstThreadReply, tid),
                field!(InitFirstThreadReply, server_start),
                field!(InitFirstThreadReply, session_id),
                field!(InitFirstThreadReply, inproc_device),
                field!(InitFirstThreadReply, info_size),
                field!(InitFirstThreadReply, __pad_36),
            ]
        ),
        spec!(
            "struct new_process_request",
            NewProcessRequest,
            [
                field!(NewProcessRequest, __header),
                field!(NewProcessRequest, token),
                field!(NewProcessRequest, debug),
                field!(NewProcessRequest, parent_process),
                field!(NewProcessRequest, flags),
                field!(NewProcessRequest, socket_fd),
                field!(NewProcessRequest, access),
                field!(NewProcessRequest, machine),
                field!(NewProcessRequest, __pad_38),
                field!(NewProcessRequest, info_size),
                field!(NewProcessRequest, handles_size),
                field!(NewProcessRequest, jobs_size),
                field!(NewProcessRequest, __pad_52),
            ]
        ),
        spec!(
            "struct new_process_reply",
            NewProcessReply,
            [
                field!(NewProcessReply, __header),
                field!(NewProcessReply, info),
                field!(NewProcessReply, pid),
                field!(NewProcessReply, handle),
                field!(NewProcessReply, __pad_20),
            ]
        ),
        spec!(
            "struct new_thread_request",
            NewThreadRequest,
            [
                field!(NewThreadRequest, __header),
                field!(NewThreadRequest, process),
                field!(NewThreadRequest, access),
                field!(NewThreadRequest, flags),
                field!(NewThreadRequest, request_fd),
                field!(NewThreadRequest, is_system),
            ]
        ),
        spec!(
            "struct new_thread_reply",
            NewThreadReply,
            [
                field!(NewThreadReply, __header),
                field!(NewThreadReply, tid),
                field!(NewThreadReply, handle),
            ]
        ),
        spec!(
            "struct select_request",
            SelectRequest,
            [
                field!(SelectRequest, __header),
                field!(SelectRequest, flags),
                field!(SelectRequest, cookie),
                field!(SelectRequest, timeout),
                field!(SelectRequest, size),
                field!(SelectRequest, prev_apc),
            ]
        ),
        spec!(
            "struct select_reply",
            SelectReply,
            [
                field!(SelectReply, __header),
                field!(SelectReply, apc_handle),
                field!(SelectReply, signaled),
            ]
        ),
        spec!(
            "struct create_event_request",
            CreateEventRequest,
            [
                field!(CreateEventRequest, __header),
                field!(CreateEventRequest, access),
                field!(CreateEventRequest, manual_reset),
                field!(CreateEventRequest, initial_state),
            ]
        ),
        spec!(
            "struct create_event_reply",
            CreateEventReply,
            [
                field!(CreateEventReply, __header),
                field!(CreateEventReply, handle),
                field!(CreateEventReply, __pad_12),
            ]
        ),
        spec!(
            "struct create_mutex_request",
            CreateMutexRequest,
            [
                field!(CreateMutexRequest, __header),
                field!(CreateMutexRequest, access),
                field!(CreateMutexRequest, owned),
                field!(CreateMutexRequest, __pad_20),
            ]
        ),
        spec!(
            "struct create_mutex_reply",
            CreateMutexReply,
            [
                field!(CreateMutexReply, __header),
                field!(CreateMutexReply, handle),
                field!(CreateMutexReply, __pad_12),
            ]
        ),
        spec!(
            "struct create_semaphore_request",
            CreateSemaphoreRequest,
            [
                field!(CreateSemaphoreRequest, __header),
                field!(CreateSemaphoreRequest, access),
                field!(CreateSemaphoreRequest, initial),
                field!(CreateSemaphoreRequest, max),
            ]
        ),
        spec!(
            "struct create_semaphore_reply",
            CreateSemaphoreReply,
            [
                field!(CreateSemaphoreReply, __header),
                field!(CreateSemaphoreReply, handle),
                field!(CreateSemaphoreReply, __pad_12),
            ]
        ),
        spec!(
            "struct create_timer_request",
            CreateTimerRequest,
            [
                field!(CreateTimerRequest, __header),
                field!(CreateTimerRequest, access),
                field!(CreateTimerRequest, manual),
                field!(CreateTimerRequest, __pad_20),
            ]
        ),
        spec!(
            "struct create_timer_reply",
            CreateTimerReply,
            [
                field!(CreateTimerReply, __header),
                field!(CreateTimerReply, handle),
                field!(CreateTimerReply, __pad_12),
            ]
        ),
        spec!(
            "struct set_timer_request",
            SetTimerRequest,
            [
                field!(SetTimerRequest, __header),
                field!(SetTimerRequest, handle),
                field!(SetTimerRequest, expire),
                field!(SetTimerRequest, callback),
                field!(SetTimerRequest, arg),
                field!(SetTimerRequest, period),
                field!(SetTimerRequest, __pad_44),
            ]
        ),
        spec!(
            "struct set_timer_reply",
            SetTimerReply,
            [
                field!(SetTimerReply, __header),
                field!(SetTimerReply, signaled),
                field!(SetTimerReply, __pad_12),
            ]
        ),
        spec!(
            "struct get_inproc_sync_fd_request",
            GetInprocSyncFdRequest,
            [
                field!(GetInprocSyncFdRequest, __header),
                field!(GetInprocSyncFdRequest, handle),
            ]
        ),
        spec!(
            "struct get_inproc_sync_fd_reply",
            GetInprocSyncFdReply,
            [
                field!(GetInprocSyncFdReply, __header),
                field!(GetInprocSyncFdReply, r#type, "type"),
                field!(GetInprocSyncFdReply, access),
                field!(GetInprocSyncFdReply, fsync_shm_idx),
                field!(GetInprocSyncFdReply, __pad_20),
            ]
        ),
        spec!(
            "struct get_inproc_alert_fd_request",
            GetInprocAlertFdRequest,
            [
                field!(GetInprocAlertFdRequest, __header),
                field!(GetInprocAlertFdRequest, __pad_12),
            ]
        ),
        spec!(
            "struct get_inproc_alert_fd_reply",
            GetInprocAlertFdReply,
            [
                field!(GetInprocAlertFdReply, __header),
                field!(GetInprocAlertFdReply, handle),
                field!(GetInprocAlertFdReply, fsync_shm_idx),
            ]
        ),
        spec!(
            "struct fsync_free_shm_idx_request",
            FsyncFreeShmIdxRequest,
            [
                field!(FsyncFreeShmIdxRequest, __header),
                field!(FsyncFreeShmIdxRequest, shm_idx),
            ]
        ),
        spec!(
            "struct fsync_free_shm_idx_reply",
            FsyncFreeShmIdxReply,
            [field!(FsyncFreeShmIdxReply, __header)]
        ),
        spec!(
            "struct queue_apc_request",
            QueueApcRequest,
            [
                field!(QueueApcRequest, __header),
                field!(QueueApcRequest, handle),
                field!(QueueApcRequest, reserve_handle),
                field!(QueueApcRequest, __pad_20),
            ]
        ),
        spec!(
            "struct queue_apc_reply",
            QueueApcReply,
            [
                field!(QueueApcReply, __header),
                field!(QueueApcReply, handle),
                field!(QueueApcReply, self_, "self"),
            ]
        ),
        spec!(
            "struct get_apc_result_request",
            GetApcResultRequest,
            [
                field!(GetApcResultRequest, __header),
                field!(GetApcResultRequest, handle),
            ]
        ),
        spec!(
            "struct get_apc_result_reply",
            GetApcResultReply,
            [
                field!(GetApcResultReply, __header),
                field!(GetApcResultReply, result),
            ]
        ),
        spec!(
            "struct dup_handle_request",
            DupHandleRequest,
            [
                field!(DupHandleRequest, __header),
                field!(DupHandleRequest, src_process),
                field!(DupHandleRequest, src_handle),
                field!(DupHandleRequest, dst_process),
                field!(DupHandleRequest, access),
                field!(DupHandleRequest, attributes),
                field!(DupHandleRequest, options),
                field!(DupHandleRequest, __pad_36),
            ]
        ),
        spec!(
            "struct dup_handle_reply",
            DupHandleReply,
            [
                field!(DupHandleReply, __header),
                field!(DupHandleReply, handle),
                field!(DupHandleReply, __pad_12),
            ]
        ),
        spec!(
            "struct open_token_request",
            OpenTokenRequest,
            [
                field!(OpenTokenRequest, __header),
                field!(OpenTokenRequest, handle),
                field!(OpenTokenRequest, access),
                field!(OpenTokenRequest, attributes),
                field!(OpenTokenRequest, flags),
                field!(OpenTokenRequest, __pad_28),
            ]
        ),
        spec!(
            "struct open_token_reply",
            OpenTokenReply,
            [
                field!(OpenTokenReply, __header),
                field!(OpenTokenReply, token),
                field!(OpenTokenReply, __pad_12),
            ]
        ),
        spec!(
            "struct access_check_request",
            AccessCheckRequest,
            [
                field!(AccessCheckRequest, __header),
                field!(AccessCheckRequest, handle),
                field!(AccessCheckRequest, desired_access),
                field!(AccessCheckRequest, mapping),
                field!(AccessCheckRequest, __pad_36),
            ]
        ),
        spec!(
            "struct access_check_reply",
            AccessCheckReply,
            [
                field!(AccessCheckReply, __header),
                field!(AccessCheckReply, access_granted),
                field!(AccessCheckReply, access_status),
                field!(AccessCheckReply, privileges_len),
                field!(AccessCheckReply, __pad_20),
            ]
        ),
        spec!(
            "struct create_job_request",
            CreateJobRequest,
            [
                field!(CreateJobRequest, __header),
                field!(CreateJobRequest, access),
            ]
        ),
        spec!(
            "struct create_job_reply",
            CreateJobReply,
            [
                field!(CreateJobReply, __header),
                field!(CreateJobReply, handle),
                field!(CreateJobReply, __pad_12),
            ]
        ),
        spec!(
            "struct set_job_completion_port_request",
            SetJobCompletionPortRequest,
            [
                field!(SetJobCompletionPortRequest, __header),
                field!(SetJobCompletionPortRequest, job),
                field!(SetJobCompletionPortRequest, port),
                field!(SetJobCompletionPortRequest, __pad_20),
                field!(SetJobCompletionPortRequest, key),
            ]
        ),
        spec!(
            "struct set_job_completion_port_reply",
            SetJobCompletionPortReply,
            [field!(SetJobCompletionPortReply, __header)]
        ),
    ];

    let mut c_src = String::from(
        "#include <stddef.h>\n\
         #include <stdio.h>\n\
         #include \"config.h\"\n\
         #include \"ntstatus.h\"\n\
         #define WIN32_NO_STATUS\n\
         #include \"windef.h\"\n\
         #include \"winbase.h\"\n\
         #include \"wine/server_protocol.h\"\n\
         int main(void) {\n",
    );
    for s in &specs {
        c_src.push_str(&format!(
            "    printf(\"SIZE %s %zu\\n\", \"{}\", sizeof({}));\n",
            s.label, s.c_type
        ));
        for (rust_f, c_f, _) in &s.fields {
            c_src.push_str(&format!(
                "    printf(\"OFF %s %s %zu\\n\", \"{}\", \"{}\", offsetof({}, {}));\n",
                s.label, rust_f, s.c_type, c_f
            ));
        }
    }
    c_src.push_str("    return 0;\n}\n");

    let tmp = tempfile::tempdir().expect("create tempdir for C ABI probe");
    let c_path = tmp.path().join("probe.c");
    let bin_path = tmp.path().join("probe");
    std::fs::write(&c_path, &c_src).expect("write probe.c");

    let status = Command::new("cc")
        .arg("-D__WINESRC__")
        .arg("-DWINE_UNIX_LIB")
        .arg(format!("-I{}", wine_obj.join("include").display()))
        .arg(format!("-I{}", wine_src.join("include").display()))
        .arg(format!("-I{}", wine_src.join("include/wine").display()))
        .arg(&c_path)
        .arg("-o")
        .arg(&bin_path)
        .status()
        .expect("run cc on protocol ABI probe");
    assert!(status.success(), "cc failed with status {status}");

    let out = Command::new(&bin_path)
        .output()
        .expect("execute protocol ABI probe");
    assert!(out.status.success(), "probe failed: {:?}", out.status);
    let stdout = String::from_utf8(out.stdout).expect("utf8 probe stdout");

    let mut checked_sizes = 0usize;
    let mut checked_fields = 0usize;
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts.as_slice() {
            ["SIZE", label, c_sz] => {
                let c_sz: usize = c_sz.parse().unwrap();
                let s = specs.iter().find(|s| s.label == *label).unwrap();
                assert_eq!(s.rust_size, c_sz, "size mismatch for {label}");
                checked_sizes += 1;
            }
            ["OFF", label, rust_f, c_off] => {
                let c_off: usize = c_off.parse().unwrap();
                let s = specs.iter().find(|s| s.label == *label).unwrap();
                let (_, _, r_off) = s.fields.iter().find(|(rf, _, _)| rf == rust_f).unwrap();
                assert_eq!(*r_off, c_off, "offset mismatch for {label}.{rust_f}");
                checked_fields += 1;
            }
            _ => panic!("unexpected probe line: {line}"),
        }
    }
    assert_eq!(checked_sizes, specs.len());
    assert!(checked_fields > 150);
}

#[test]
fn zero_copy_roundtrip_encode_decode() {
    let mut raw = RawRequest::zeroed();
    let req = SetTimerRequest {
        __header: RequestHeader {
            req: 0x11,
            request_size: 4,
            reply_size: 8,
        },
        handle: 0x0000_0024,
        expire: -10_000_000i64,
        callback: 0x0000_7fff_1234_5678,
        arg: 0xdead_beef_cafe_babe,
        period: 250,
        __pad_44: [0; 4],
    };
    let sz = size_of::<SetTimerRequest>();
    assert!(sz <= MAX_REQUEST_SIZE);
    unsafe {
        std::ptr::copy_nonoverlapping(
            (&req as *const SetTimerRequest).cast::<u8>(),
            raw.fixed.as_mut_ptr(),
            sz,
        );
    }
    let decoded: SetTimerRequest = decode_req(&raw);
    assert_eq!(decoded, req);

    let mut dst = RawReply::zeroed();
    dst.fixed.fill(0xAA);
    dst.data.reserve(128);
    dst.data.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    let initial_cap = dst.data.capacity();

    let rep = InitFirstThreadReply {
        __header: ReplyHeader {
            error: 0,
            reply_size: 4,
        },
        pid: 0x0020,
        tid: 0x0024,
        server_start: 133_000_000_000_000_000,
        session_id: 1,
        inproc_device: 0x7ead_feef,
        info_size: 16,
        __pad_36: [0; 4],
    };
    encode_reply_into(&mut dst, &rep);
    assert!(dst.data.is_empty(), "encode_reply_into must clear stale vararg data");
    assert_eq!(dst.data.capacity(), initial_cap);
    assert_eq!(dst.read_u32(8), 0x0020);
    assert_eq!(dst.read_u32(12), 0x0024);
    assert_eq!(dst.read_u32(24), 1);
    assert_eq!(dst.read_u32(28), 0x7ead_feef);
    assert_eq!(dst.read_u32(32), 16);
    assert!(
        dst.fixed[size_of::<InitFirstThreadReply>()..]
            .iter()
            .all(|&b| b == 0),
        "trailing bytes in dst.fixed must be zeroed"
    );

    let encoded = encode_reply(&rep, vec![0x4c, 0x01, 0x64, 0x86]);
    assert_eq!(encoded.error(), 0);
    assert_eq!(encoded.reply_size(), 4);
    assert_eq!(encoded.data, vec![0x4c, 0x01, 0x64, 0x86]);
    assert_eq!(encoded.read_u32(8), 0x0020);
}

#[test]
fn wave3b_struct_sizes_and_offsets_match_c_header() {
    let Some((wine_src, wine_obj)) = find_wine_dirs() else {
        eprintln!("skipping protocol_abi: server_protocol.h not found");
        return;
    };

    let specs = vec![
        spec!(
            "union irp_params",
            IrpParams,
            [
                field!(IrpParams, r#type, "type"),
                field!(IrpParams, create),
                field!(IrpParams, close),
                field!(IrpParams, read),
                field!(IrpParams, write),
                field!(IrpParams, flush),
                field!(IrpParams, ioctl),
                field!(IrpParams, volume),
                field!(IrpParams, free),
                field!(IrpParams, cancel),
            ]
        ),
        spec!(
            "__typeof__(((union irp_params *)0)->create)",
            IrpParamsCreate,
            [
                field!(IrpParamsCreate, r#type, "type"),
                field!(IrpParamsCreate, access),
                field!(IrpParamsCreate, sharing),
                field!(IrpParamsCreate, options),
                field!(IrpParamsCreate, device),
                field!(IrpParamsCreate, file),
            ]
        ),
        spec!(
            "__typeof__(((union irp_params *)0)->close)",
            IrpParamsClose,
            [
                field!(IrpParamsClose, r#type, "type"),
                field!(IrpParamsClose, __pad),
                field!(IrpParamsClose, file),
            ]
        ),
        spec!(
            "__typeof__(((union irp_params *)0)->read)",
            IrpParamsRead,
            [
                field!(IrpParamsRead, r#type, "type"),
                field!(IrpParamsRead, key),
                field!(IrpParamsRead, out_size),
                field!(IrpParamsRead, __pad),
                field!(IrpParamsRead, file),
                field!(IrpParamsRead, pos),
            ]
        ),
        spec!(
            "__typeof__(((union irp_params *)0)->write)",
            IrpParamsWrite,
            [
                field!(IrpParamsWrite, r#type, "type"),
                field!(IrpParamsWrite, key),
                field!(IrpParamsWrite, file),
                field!(IrpParamsWrite, pos),
            ]
        ),
        spec!(
            "__typeof__(((union irp_params *)0)->flush)",
            IrpParamsFlush,
            [
                field!(IrpParamsFlush, r#type, "type"),
                field!(IrpParamsFlush, __pad),
                field!(IrpParamsFlush, file),
            ]
        ),
        spec!(
            "__typeof__(((union irp_params *)0)->ioctl)",
            IrpParamsIoctl,
            [
                field!(IrpParamsIoctl, r#type, "type"),
                field!(IrpParamsIoctl, code),
                field!(IrpParamsIoctl, out_size),
                field!(IrpParamsIoctl, __pad),
                field!(IrpParamsIoctl, file),
            ]
        ),
        spec!(
            "__typeof__(((union irp_params *)0)->volume)",
            IrpParamsVolume,
            [
                field!(IrpParamsVolume, r#type, "type"),
                field!(IrpParamsVolume, info_class),
                field!(IrpParamsVolume, out_size),
                field!(IrpParamsVolume, __pad),
                field!(IrpParamsVolume, file),
            ]
        ),
        spec!(
            "__typeof__(((union irp_params *)0)->free)",
            IrpParamsFree,
            [
                field!(IrpParamsFree, r#type, "type"),
                field!(IrpParamsFree, __pad),
                field!(IrpParamsFree, obj),
            ]
        ),
        spec!(
            "__typeof__(((union irp_params *)0)->cancel)",
            IrpParamsCancel,
            [
                field!(IrpParamsCancel, r#type, "type"),
                field!(IrpParamsCancel, __pad),
                field!(IrpParamsCancel, irp),
            ]
        ),
        spec!(
            "struct pe_image_info",
            PeImageInfo,
            [
                field!(PeImageInfo, base),
                field!(PeImageInfo, map_addr),
                field!(PeImageInfo, stack_size),
                field!(PeImageInfo, stack_commit),
                field!(PeImageInfo, entry_point),
                field!(PeImageInfo, map_size),
                field!(PeImageInfo, alignment),
                field!(PeImageInfo, zerobits),
                field!(PeImageInfo, subsystem),
                field!(PeImageInfo, subsystem_minor),
                field!(PeImageInfo, subsystem_major),
                field!(PeImageInfo, osversion_major),
                field!(PeImageInfo, osversion_minor),
                field!(PeImageInfo, image_charact),
                field!(PeImageInfo, dll_charact),
                field!(PeImageInfo, machine),
                field!(PeImageInfo, image_flags),
                field!(PeImageInfo, loader_flags),
                field!(PeImageInfo, header_size),
                field!(PeImageInfo, header_map_size),
                field!(PeImageInfo, file_size),
                field!(PeImageInfo, checksum),
                field!(PeImageInfo, dbg_offset),
                field!(PeImageInfo, dbg_size),
            ]
        ),
        spec!(
            "struct async_data",
            AsyncData,
            [
                field!(AsyncData, handle),
                field!(AsyncData, event),
                field!(AsyncData, iosb),
                field!(AsyncData, user),
                field!(AsyncData, apc),
                field!(AsyncData, apc_context),
            ]
        ),
        spec!(
            "struct context_data",
            ContextData,
            [
                field!(ContextData, machine),
                field!(ContextData, flags),
                field!(ContextData, ctl),
                field!(ContextData, integer),
                field!(ContextData, seg),
                field!(ContextData, fp),
                field!(ContextData, debug),
                field!(ContextData, ext),
                field!(ContextData, exec_space),
                field!(ContextData, vector),
                field!(ContextData, tls),
            ]
        ),
        spec!(
            "struct create_file_request",
            CreateFileRequest,
            [
                field!(CreateFileRequest, __header),
                field!(CreateFileRequest, access),
                field!(CreateFileRequest, sharing),
                field!(CreateFileRequest, create),
                field!(CreateFileRequest, options),
                field!(CreateFileRequest, attrs),
            ]
        ),
        spec!(
            "struct create_file_reply",
            CreateFileReply,
            [
                field!(CreateFileReply, __header),
                field!(CreateFileReply, handle),
                field!(CreateFileReply, __pad_12),
            ]
        ),
        spec!(
            "struct create_mapping_request",
            CreateMappingRequest,
            [
                field!(CreateMappingRequest, __header),
                field!(CreateMappingRequest, access),
                field!(CreateMappingRequest, flags),
                field!(CreateMappingRequest, file_access),
                field!(CreateMappingRequest, size),
                field!(CreateMappingRequest, file_handle),
                field!(CreateMappingRequest, __pad_36),
            ]
        ),
        spec!(
            "struct create_mapping_reply",
            CreateMappingReply,
            [
                field!(CreateMappingReply, __header),
                field!(CreateMappingReply, handle),
                field!(CreateMappingReply, __pad_12),
            ]
        ),
        spec!(
            "struct map_view_request",
            MapViewRequest,
            [
                field!(MapViewRequest, __header),
                field!(MapViewRequest, mapping),
                field!(MapViewRequest, access),
                field!(MapViewRequest, __pad_20),
                field!(MapViewRequest, base),
                field!(MapViewRequest, size),
                field!(MapViewRequest, start),
            ]
        ),
        spec!(
            "struct map_image_view_request",
            MapImageViewRequest,
            [
                field!(MapImageViewRequest, __header),
                field!(MapImageViewRequest, mapping),
                field!(MapImageViewRequest, base),
                field!(MapImageViewRequest, size),
                field!(MapImageViewRequest, offset),
                field!(MapImageViewRequest, entry),
                field!(MapImageViewRequest, machine),
                field!(MapImageViewRequest, __pad_46),
            ]
        ),
        spec!(
            "struct create_named_pipe_request",
            CreateNamedPipeRequest,
            [
                field!(CreateNamedPipeRequest, __header),
                field!(CreateNamedPipeRequest, access),
                field!(CreateNamedPipeRequest, options),
                field!(CreateNamedPipeRequest, sharing),
                field!(CreateNamedPipeRequest, disposition),
                field!(CreateNamedPipeRequest, maxinstances),
                field!(CreateNamedPipeRequest, outsize),
                field!(CreateNamedPipeRequest, insize),
                field!(CreateNamedPipeRequest, timeout),
                field!(CreateNamedPipeRequest, flags),
                field!(CreateNamedPipeRequest, __pad_52),
            ]
        ),
        spec!(
            "struct recv_socket_request",
            RecvSocketRequest,
            [
                field!(RecvSocketRequest, __header),
                field!(RecvSocketRequest, oob),
                field!(RecvSocketRequest, r#async, "async"),
                field!(RecvSocketRequest, force_async),
                field!(RecvSocketRequest, __pad_60),
            ]
        ),
        spec!(
            "struct recv_socket_reply",
            RecvSocketReply,
            [
                field!(RecvSocketReply, __header),
                field!(RecvSocketReply, wait),
                field!(RecvSocketReply, options),
                field!(RecvSocketReply, nonblocking),
                field!(RecvSocketReply, ctrlrecv_options),
            ]
        ),
        spec!(
            "struct send_socket_request",
            SendSocketRequest,
            [
                field!(SendSocketRequest, __header),
                field!(SendSocketRequest, flags),
                field!(SendSocketRequest, r#async, "async"),
            ]
        ),
        spec!(
            "struct send_socket_reply",
            SendSocketReply,
            [
                field!(SendSocketReply, __header),
                field!(SendSocketReply, wait),
                field!(SendSocketReply, options),
                field!(SendSocketReply, nonblocking),
                field!(SendSocketReply, __pad_20),
            ]
        ),
        spec!(
            "struct create_completion_request",
            CreateCompletionRequest,
            [
                field!(CreateCompletionRequest, __header),
                field!(CreateCompletionRequest, access),
                field!(CreateCompletionRequest, concurrent),
                field!(CreateCompletionRequest, __pad_20),
            ]
        ),
        spec!(
            "struct remove_completion_request",
            RemoveCompletionRequest,
            [
                field!(RemoveCompletionRequest, __header),
                field!(RemoveCompletionRequest, handle),
                field!(RemoveCompletionRequest, alertable),
                field!(RemoveCompletionRequest, __pad_20),
            ]
        ),
        spec!(
            "struct remove_completion_reply",
            RemoveCompletionReply,
            [
                field!(RemoveCompletionReply, __header),
                field!(RemoveCompletionReply, ckey),
                field!(RemoveCompletionReply, cvalue),
                field!(RemoveCompletionReply, information),
                field!(RemoveCompletionReply, status),
                field!(RemoveCompletionReply, wait_handle),
            ]
        ),
        spec!(
            "struct get_next_device_request_reply",
            GetNextDeviceRequestReply,
            [
                field!(GetNextDeviceRequestReply, __header),
                field!(GetNextDeviceRequestReply, params),
                field!(GetNextDeviceRequestReply, next),
                field!(GetNextDeviceRequestReply, client_tid),
                field!(GetNextDeviceRequestReply, client_thread),
                field!(GetNextDeviceRequestReply, in_size),
                field!(GetNextDeviceRequestReply, __pad_60),
            ]
        ),
        spec!(
            "struct d3dkmt_object_create_request",
            D3dkmtObjectCreateRequest,
            [
                field!(D3dkmtObjectCreateRequest, __header),
                field!(D3dkmtObjectCreateRequest, r#type, "type"),
                field!(D3dkmtObjectCreateRequest, fd),
                field!(D3dkmtObjectCreateRequest, value),
            ]
        ),
        spec!(
            "struct d3dkmt_object_create_reply",
            D3dkmtObjectCreateReply,
            [
                field!(D3dkmtObjectCreateReply, __header),
                field!(D3dkmtObjectCreateReply, global),
                field!(D3dkmtObjectCreateReply, handle),
            ]
        ),
        spec!(
            "struct d3dkmt_share_objects_request",
            D3dkmtShareObjectsRequest,
            [
                field!(D3dkmtShareObjectsRequest, __header),
                field!(D3dkmtShareObjectsRequest, resource),
                field!(D3dkmtShareObjectsRequest, mutex),
                field!(D3dkmtShareObjectsRequest, sync),
                field!(D3dkmtShareObjectsRequest, access),
                field!(D3dkmtShareObjectsRequest, __pad_28),
            ]
        ),
        spec!(
            "struct d3dkmt_mutex_acquire_request",
            D3dkmtMutexAcquireRequest,
            [
                field!(D3dkmtMutexAcquireRequest, __header),
                field!(D3dkmtMutexAcquireRequest, mutex),
                field!(D3dkmtMutexAcquireRequest, key_value),
                field!(D3dkmtMutexAcquireRequest, wait_handle),
                field!(D3dkmtMutexAcquireRequest, wait_status),
                field!(D3dkmtMutexAcquireRequest, __pad_28),
            ]
        ),
        spec!(
            "struct d3dkmt_mutex_acquire_reply",
            D3dkmtMutexAcquireReply,
            [
                field!(D3dkmtMutexAcquireReply, __header),
                field!(D3dkmtMutexAcquireReply, fence_value),
                field!(D3dkmtMutexAcquireReply, runtime_size),
                field!(D3dkmtMutexAcquireReply, wait_handle),
            ]
        ),
        spec!(
            "struct read_directory_changes_request",
            ReadDirectoryChangesRequest,
            [
                field!(ReadDirectoryChangesRequest, __header),
                field!(ReadDirectoryChangesRequest, filter),
                field!(ReadDirectoryChangesRequest, subtree),
                field!(ReadDirectoryChangesRequest, want_data),
                field!(ReadDirectoryChangesRequest, r#async, "async"),
            ]
        ),
        spec!(
            "struct get_next_console_request_request",
            GetNextConsoleRequestRequest,
            [
                field!(GetNextConsoleRequestRequest, __header),
                field!(GetNextConsoleRequestRequest, handle),
                field!(GetNextConsoleRequestRequest, signal),
                field!(GetNextConsoleRequestRequest, read),
                field!(GetNextConsoleRequestRequest, status),
                field!(GetNextConsoleRequestRequest, __pad_28),
            ]
        ),
        spec!(
            "struct get_next_console_request_reply",
            GetNextConsoleRequestReply,
            [
                field!(GetNextConsoleRequestReply, __header),
                field!(GetNextConsoleRequestReply, code),
                field!(GetNextConsoleRequestReply, output),
                field!(GetNextConsoleRequestReply, out_size),
                field!(GetNextConsoleRequestReply, __pad_20),
            ]
        ),
        spec!(
            "union tcp_connection",
            TcpConnection,
            [
                field!(TcpConnection, common),
                field!(TcpConnection, ipv4),
                field!(TcpConnection, ipv6),
            ]
        ),
        spec!(
            "__typeof__(((union tcp_connection *)0)->common)",
            TcpConnectionCommon,
            [
                field!(TcpConnectionCommon, family),
                field!(TcpConnectionCommon, owner),
                field!(TcpConnectionCommon, state),
            ]
        ),
        spec!(
            "__typeof__(((union tcp_connection *)0)->ipv4)",
            TcpConnectionIpv4,
            [
                field!(TcpConnectionIpv4, family),
                field!(TcpConnectionIpv4, owner),
                field!(TcpConnectionIpv4, state),
                field!(TcpConnectionIpv4, local_addr),
                field!(TcpConnectionIpv4, local_port),
                field!(TcpConnectionIpv4, remote_addr),
                field!(TcpConnectionIpv4, remote_port),
            ]
        ),
        spec!(
            "__typeof__(((union tcp_connection *)0)->ipv6)",
            TcpConnectionIpv6,
            [
                field!(TcpConnectionIpv6, family),
                field!(TcpConnectionIpv6, owner),
                field!(TcpConnectionIpv6, state),
                field!(TcpConnectionIpv6, local_addr),
                field!(TcpConnectionIpv6, local_scope_id),
                field!(TcpConnectionIpv6, local_port),
                field!(TcpConnectionIpv6, remote_addr),
                field!(TcpConnectionIpv6, remote_scope_id),
                field!(TcpConnectionIpv6, remote_port),
            ]
        ),
        spec!(
            "union udp_endpoint",
            UdpEndpoint,
            [
                field!(UdpEndpoint, common),
                field!(UdpEndpoint, ipv4),
                field!(UdpEndpoint, ipv6),
            ]
        ),
        spec!(
            "__typeof__(((union udp_endpoint *)0)->common)",
            UdpEndpointCommon,
            [
                field!(UdpEndpointCommon, family),
                field!(UdpEndpointCommon, owner),
            ]
        ),
        spec!(
            "__typeof__(((union udp_endpoint *)0)->ipv4)",
            UdpEndpointIpv4,
            [
                field!(UdpEndpointIpv4, family),
                field!(UdpEndpointIpv4, owner),
                field!(UdpEndpointIpv4, addr),
                field!(UdpEndpointIpv4, port),
            ]
        ),
        spec!(
            "__typeof__(((union udp_endpoint *)0)->ipv6)",
            UdpEndpointIpv6,
            [
                field!(UdpEndpointIpv6, family),
                field!(UdpEndpointIpv6, owner),
                field!(UdpEndpointIpv6, addr),
                field!(UdpEndpointIpv6, scope_id),
                field!(UdpEndpointIpv6, port),
            ]
        ),
    ];

    let mut c_src = String::from(
        "#include <stddef.h>\n\
         #include <stdio.h>\n\
         #include <sys/user.h>\n\
         #include \"config.h\"\n\
         #include \"ntstatus.h\"\n\
         #define WIN32_NO_STATUS\n\
         #include \"windef.h\"\n\
         #include \"winbase.h\"\n\
         #include \"wine/server_protocol.h\"\n\
         int main(void) {\n",
    );
    for s in &specs {
        c_src.push_str(&format!(
            "    printf(\"SIZE %s %zu\\n\", \"{}\", sizeof({}));\n",
            s.label, s.c_type
        ));
        for (rust_f, c_f, _) in &s.fields {
            c_src.push_str(&format!(
                "    printf(\"OFF %s %s %zu\\n\", \"{}\", \"{}\", offsetof({}, {}));\n",
                s.label, rust_f, s.c_type, c_f
            ));
        }
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    c_src.push_str("    printf(\"UDEBUGREG %zu\\n\", offsetof(struct user, u_debugreg));\n");
    c_src.push_str("    return 0;\n}\n");

    let tmp = tempfile::tempdir().expect("create tempdir for Wave 3B C ABI probe");
    let c_path = tmp.path().join("probe3b.c");
    let bin_path = tmp.path().join("probe3b");
    std::fs::write(&c_path, &c_src).expect("write probe3b.c");

    let status = Command::new("cc")
        .arg("-D__WINESRC__")
        .arg("-DWINE_UNIX_LIB")
        .arg(format!("-I{}", wine_obj.join("include").display()))
        .arg(format!("-I{}", wine_src.join("include").display()))
        .arg(format!("-I{}", wine_src.join("include/wine").display()))
        .arg(&c_path)
        .arg("-o")
        .arg(&bin_path)
        .status()
        .expect("run cc on Wave 3B protocol ABI probe");
    assert!(status.success(), "cc failed with status {status}");

    let out = Command::new(&bin_path)
        .output()
        .expect("execute Wave 3B protocol ABI probe");
    assert!(out.status.success(), "probe3b failed: {:?}", out.status);
    let stdout = String::from_utf8(out.stdout).expect("utf8 probe3b stdout");

    let mut checked_sizes = 0usize;
    let mut checked_fields = 0usize;
    let mut checked_udebugreg = false;
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts.as_slice() {
            ["SIZE", label, c_sz] => {
                let c_sz: usize = c_sz.parse().unwrap();
                let s = specs.iter().find(|s| s.label == *label).unwrap();
                assert_eq!(s.rust_size, c_sz, "size mismatch for {label}");
                checked_sizes += 1;
            }
            ["OFF", label, rust_f, c_off] => {
                let c_off: usize = c_off.parse().unwrap();
                let s = specs.iter().find(|s| s.label == *label).unwrap();
                let (_, _, r_off) = s.fields.iter().find(|(rf, _, _)| rf == rust_f).unwrap();
                assert_eq!(*r_off, c_off, "offset mismatch for {label}.{rust_f}");
                checked_fields += 1;
            }
            ["UDEBUGREG", c_off] => {
                let c_off: usize = c_off.parse().unwrap();
                assert_eq!(c_off, 848, "unexpected Linux x86_64 u_debugreg offset");
                checked_udebugreg = true;
            }
            _ => panic!("unexpected probe3b line: {line}"),
        }
    }
    assert_eq!(checked_sizes, specs.len());
    assert!(checked_fields > 150);
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    assert!(checked_udebugreg, "u_debugreg offset was not checked");
}

#[test]
fn wave3c_shm_and_hid_struct_sizes_and_offsets_match_c_header() {
    use wineserver_rs::protocol::{
        CallbackMsgData, HardwareMsgData, HidInput, HwInput, HwInputHw, HwInputKbd, HwInputMouse,
        HwMsgSource, MonitorInfo, Rawinput, SendHardwareMessageRequest, WineventMsgData,
    };
    use wineserver_rs::standalone::shm::{
        ClassShm, DesktopShm, FIRST_USER_HANDLE, InputShm, MAX_ATOM_LEN, MAX_USER_HANDLES,
        NB_HOOKS, QueueShm, SharedCursor, SharedObjectHeader, USER_HOOK, USER_WINDOW, UserEntry,
        WindowShm,
    };

    let Some((wine_src, wine_obj)) = find_wine_dirs() else {
        eprintln!("skipping wave3c protocol_abi: server_protocol.h not found");
        return;
    };

    let specs = vec![
        spec!(
            "struct user_entry",
            UserEntry,
            [
                field!(UserEntry, offset),
                field!(UserEntry, tid),
                field!(UserEntry, pid),
                field!(UserEntry, id),
                field!(UserEntry, uniq),
            ]
        ),
        spec!(
            "struct shared_cursor",
            SharedCursor,
            [
                field!(SharedCursor, x),
                field!(SharedCursor, y),
                field!(SharedCursor, last_change),
                field!(SharedCursor, clip),
            ]
        ),
        spec!(
            "desktop_shm_t",
            DesktopShm,
            [
                field!(DesktopShm, flags),
                field!(DesktopShm, cursor),
                field!(DesktopShm, keystate),
                field!(DesktopShm, monitor_serial),
                field!(DesktopShm, keystate_serial),
            ]
        ),
        spec!(
            "queue_shm_t",
            QueueShm,
            [
                field!(QueueShm, access_time),
                field!(QueueShm, wake_mask),
                field!(QueueShm, wake_bits),
                field!(QueueShm, changed_mask),
                field!(QueueShm, changed_bits),
                field!(QueueShm, internal_bits),
                field!(QueueShm, hooks_count),
            ]
        ),
        spec!(
            "input_shm_t",
            InputShm,
            [
                field!(InputShm, foreground),
                field!(InputShm, active),
                field!(InputShm, focus),
                field!(InputShm, capture),
                field!(InputShm, menu_owner),
                field!(InputShm, move_size),
                field!(InputShm, caret),
                field!(InputShm, caret_rect),
                field!(InputShm, cursor),
                field!(InputShm, cursor_count),
                field!(InputShm, keystate),
                field!(InputShm, keystate_lock),
                field!(InputShm, keystate_serial),
            ]
        ),
        spec!(
            "class_shm_t",
            ClassShm,
            [
                field!(ClassShm, atom),
                field!(ClassShm, style),
                field!(ClassShm, cls_extra),
                field!(ClassShm, win_extra),
                field!(ClassShm, instance),
                field!(ClassShm, name_offset),
                field!(ClassShm, name_len),
                field!(ClassShm, name),
                field!(ClassShm, __pad),
            ]
        ),
        spec!(
            "window_shm_t",
            WindowShm,
            [field!(WindowShm, class), field!(WindowShm, dpi_context)]
        ),
        spec!(
            "struct hid_input",
            HidInput,
            [
                field!(HidInput, device),
                field!(HidInput, usage),
                field!(HidInput, count),
                field!(HidInput, length),
            ]
        ),
        spec!(
            "struct hw_msg_source",
            HwMsgSource,
            [field!(HwMsgSource, device), field!(HwMsgSource, origin)]
        ),
        spec!(
            "struct rawinput",
            Rawinput,
            [
                field!(Rawinput, r#type, "type"),
                field!(Rawinput, device),
                field!(Rawinput, wparam),
                field!(Rawinput, usage),
            ]
        ),
        spec!(
            "struct hardware_msg_data",
            HardwareMsgData,
            [
                field!(HardwareMsgData, info),
                field!(HardwareMsgData, size),
                field!(HardwareMsgData, __pad),
                field!(HardwareMsgData, hw_id),
                field!(HardwareMsgData, flags),
                field!(HardwareMsgData, source),
                field!(HardwareMsgData, rawinput),
            ]
        ),
        spec!(
            "struct callback_msg_data",
            CallbackMsgData,
            [
                field!(CallbackMsgData, callback),
                field!(CallbackMsgData, data),
                field!(CallbackMsgData, result),
            ]
        ),
        spec!(
            "struct winevent_msg_data",
            WineventMsgData,
            [
                field!(WineventMsgData, hook),
                field!(WineventMsgData, tid),
                field!(WineventMsgData, hook_proc),
            ]
        ),
        spec!(
            "struct monitor_info",
            MonitorInfo,
            [
                field!(MonitorInfo, raw),
                field!(MonitorInfo, virt),
                field!(MonitorInfo, flags),
                field!(MonitorInfo, dpi),
            ]
        ),
        spec!(
            "union hw_input",
            HwInput,
            [
                field!(HwInput, r#type, "type"),
                field!(HwInput, kbd),
                field!(HwInput, mouse),
                field!(HwInput, hw),
            ]
        ),
        spec!(
            "__typeof__(((union hw_input *)0)->kbd)",
            HwInputKbd,
            [
                field!(HwInputKbd, r#type, "type"),
                field!(HwInputKbd, vkey),
                field!(HwInputKbd, scan),
                field!(HwInputKbd, flags),
                field!(HwInputKbd, time),
                field!(HwInputKbd, info),
            ]
        ),
        spec!(
            "__typeof__(((union hw_input *)0)->mouse)",
            HwInputMouse,
            [
                field!(HwInputMouse, r#type, "type"),
                field!(HwInputMouse, x),
                field!(HwInputMouse, y),
                field!(HwInputMouse, data),
                field!(HwInputMouse, flags),
                field!(HwInputMouse, time),
                field!(HwInputMouse, info),
            ]
        ),
        spec!(
            "__typeof__(((union hw_input *)0)->hw)",
            HwInputHw,
            [
                field!(HwInputHw, r#type, "type"),
                field!(HwInputHw, msg),
                field!(HwInputHw, wparam),
                field!(HwInputHw, lparam),
                field!(HwInputHw, hid),
            ]
        ),
        spec!(
            "struct send_hardware_message_request",
            SendHardwareMessageRequest,
            [
                field!(SendHardwareMessageRequest, __header),
                field!(SendHardwareMessageRequest, win),
                field!(SendHardwareMessageRequest, input),
                field!(SendHardwareMessageRequest, flags),
                field!(SendHardwareMessageRequest, __pad_60),
            ]
        ),
    ];

    let mut c_src = String::from(
        "#include <stddef.h>\n\
         #include <stdio.h>\n\
         #include \"config.h\"\n\
         #include \"ntstatus.h\"\n\
         #define WIN32_NO_STATUS\n\
         #include \"windef.h\"\n\
         #include \"winbase.h\"\n\
         #include \"ntuser.h\"\n\
         #include \"wine/server_protocol.h\"\n\
         int main(void) {\n\
             printf(\"CONST FIRST_USER_HANDLE %u\\n\", (unsigned)FIRST_USER_HANDLE);\n\
             printf(\"CONST MAX_USER_HANDLES %u\\n\", (unsigned)MAX_USER_HANDLES);\n\
             printf(\"CONST NB_HOOKS %u\\n\", (unsigned)NB_HOOKS);\n\
             printf(\"CONST MAX_ATOM_LEN %u\\n\", (unsigned)MAX_ATOM_LEN);\n\
             printf(\"CONST NTUSER_OBJ_WINDOW %u\\n\", (unsigned)NTUSER_OBJ_WINDOW);\n\
             printf(\"CONST NTUSER_OBJ_HOOK %u\\n\", (unsigned)NTUSER_OBJ_HOOK);\n\
             printf(\"CONST SESSION_SHM_SIZE %zu\\n\", sizeof(session_shm_t));\n\
             printf(\"CONST SHARED_OBJ_SHM_OFF %zu\\n\", offsetof(shared_object_t, shm));\n\
             printf(\"CONST SHARED_OBJ_SEQ_OFF %zu\\n\", offsetof(shared_object_t, seq));\n\
             printf(\"CONST SHARED_OBJ_ID_OFF %zu\\n\", offsetof(shared_object_t, id));\n\
             printf(\"CONST CLASS_SHM_EXTRA_OFF %zu\\n\", offsetof(class_shm_t, extra));\n",
    );
    for s in &specs {
        c_src.push_str(&format!(
            "    printf(\"SIZE %s %zu\\n\", \"{}\", sizeof({}));\n",
            s.label, s.c_type
        ));
        for (rust_f, c_f, _) in &s.fields {
            c_src.push_str(&format!(
                "    printf(\"OFF %s %s %zu\\n\", \"{}\", \"{}\", offsetof({}, {}));\n",
                s.label, rust_f, s.c_type, c_f
            ));
        }
    }
    c_src.push_str("    return 0;\n}\n");

    let tmp = tempfile::tempdir().expect("create tempdir for Wave 3C C ABI probe");
    let c_path = tmp.path().join("probe3c.c");
    let bin_path = tmp.path().join("probe3c");
    std::fs::write(&c_path, &c_src).expect("write probe3c.c");

    let status = Command::new("cc")
        .arg("-D__WINESRC__")
        .arg("-DWINE_UNIX_LIB")
        .arg(format!("-I{}", wine_obj.join("include").display()))
        .arg(format!("-I{}", wine_src.join("include").display()))
        .arg(format!("-I{}", wine_src.join("include/wine").display()))
        .arg(&c_path)
        .arg("-o")
        .arg(&bin_path)
        .status()
        .expect("run cc on Wave 3C protocol ABI probe");
    assert!(status.success(), "cc failed with status {status}");

    let out = Command::new(&bin_path)
        .output()
        .expect("execute Wave 3C protocol ABI probe");
    assert!(out.status.success(), "probe3c failed: {:?}", out.status);
    let stdout = String::from_utf8(out.stdout).expect("utf8 probe3c stdout");

    let mut checked_sizes = 0usize;
    let mut checked_fields = 0usize;
    let mut checked_consts = 0usize;
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts.as_slice() {
            ["CONST", name, val] => {
                let val: usize = val.parse().unwrap();
                match *name {
                    "FIRST_USER_HANDLE" => assert_eq!(FIRST_USER_HANDLE as usize, val),
                    "MAX_USER_HANDLES" => assert_eq!(MAX_USER_HANDLES, val),
                    "NB_HOOKS" => assert_eq!(NB_HOOKS, val),
                    "MAX_ATOM_LEN" => assert_eq!(MAX_ATOM_LEN, val),
                    "NTUSER_OBJ_WINDOW" => assert_eq!(USER_WINDOW as usize, val),
                    "NTUSER_OBJ_HOOK" => assert_eq!(USER_HOOK as usize, val),
                    "SESSION_SHM_SIZE" => {
                        assert_eq!(val, MAX_USER_HANDLES * size_of::<UserEntry>());
                        assert_eq!(val, 0xFFD00);
                    }
                    "SHARED_OBJ_SHM_OFF" => assert_eq!(size_of::<SharedObjectHeader>(), val),
                    "SHARED_OBJ_SEQ_OFF" => assert_eq!(offset_of!(SharedObjectHeader, seq), val),
                    "SHARED_OBJ_ID_OFF" => assert_eq!(offset_of!(SharedObjectHeader, id), val),
                    "CLASS_SHM_EXTRA_OFF" => assert_eq!(size_of::<ClassShm>(), val),
                    other => panic!("unexpected const: {other}"),
                }
                checked_consts += 1;
            }
            ["SIZE", label, c_sz] => {
                let c_sz: usize = c_sz.parse().unwrap();
                let s = specs.iter().find(|s| s.label == *label).unwrap();
                assert_eq!(s.rust_size, c_sz, "size mismatch for {label}");
                checked_sizes += 1;
            }
            ["OFF", label, rust_f, c_off] => {
                let c_off: usize = c_off.parse().unwrap();
                let s = specs.iter().find(|s| s.label == *label).unwrap();
                let (_, _, r_off) = s.fields.iter().find(|(rf, _, _)| rf == rust_f).unwrap();
                assert_eq!(*r_off, c_off, "offset mismatch for {label}.{rust_f}");
                checked_fields += 1;
            }
            _ => panic!("unexpected probe3c line: {line}"),
        }
    }
    assert_eq!(checked_consts, 11);
    assert_eq!(checked_sizes, specs.len());
    assert!(checked_fields >= 70);
}
