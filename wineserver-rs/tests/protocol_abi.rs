use std::mem::{offset_of, size_of};
use std::path::{Path, PathBuf};
use std::process::Command;

use wineserver_rs::protocol::{
    AccessCheckReply, AccessCheckRequest, ApcCall, ApcResult, AsyncData, CpuTopologyOverride,
    CreateEventReply, CreateEventRequest, CreateJobReply, CreateJobRequest, CreateMutexReply,
    CreateMutexRequest, CreateSemaphoreReply, CreateSemaphoreRequest, CreateTimerReply,
    CreateTimerRequest, DupHandleReply, DupHandleRequest, FSYNC_SHM_PAGE_SIZE,
    FSYNC_USED_BY_SERVER, FsyncFreeShmIdxReply, FsyncFreeShmIdxRequest, GenericMap,
    GetApcResultReply, GetApcResultRequest, GetInprocAlertFdReply, GetInprocAlertFdRequest,
    GetInprocSyncFdReply, GetInprocSyncFdRequest, InitFirstThreadReply, InitFirstThreadRequest,
    InprocSyncType, Luid, LuidAttr, MAX_REQUEST_SIZE, NewProcessReply, NewProcessRequest,
    NewThreadReply, NewThreadRequest, ObjLocator, ObjectAttributes, OpenTokenReply,
    OpenTokenRequest, QueueApcReply, QueueApcRequest, RawReply, RawRequest, Rectangle,
    ReplyHeader, RequestHeader, SelectOp, SelectOpcode, SelectReply, SelectRequest,
    SetJobCompletionPortReply, SetJobCompletionPortRequest, SetTimerReply, SetTimerRequest,
    StartupInfoData, TIMEOUT_INFINITE, WakeUpReply, decode_req, encode_reply, encode_reply_into,
};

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
    assert_eq!(SelectOpcode::Wait as i32, 1);
    assert_eq!(InprocSyncType::Semaphore as i32, 4);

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
