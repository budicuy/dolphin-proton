//! ICMPv4 / ICMPv6 echo implementation over `\\.\Nsi` and `GetRTTAndHopCount`.

use core::ffi::c_void;
#[cfg(not(test))]
use core::mem::{offset_of, size_of};
#[cfg(not(test))]
use core::ptr;

#[cfg(not(test))]
use crate::{
    AF_INET, AF_INET6, BindIoCompletionCallback, CloseHandle, CreateEventW, CreateFileW,
    DUPLICATE_SAME_ACCESS, DuplicateHandle, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetCurrentProcess, GetCurrentThread, GetLastError, HEAP_ZERO_MEMORY,
    ICMP_ECHO_REPLY, ICMPV6_ECHO_REPLY, IN_ADDR, INADDR_ANY, INADDR_NONE, INFINITE,
    INVALID_HANDLE_VALUE, IO_STATUS_BLOCK, IOCTL_NSIPROXY_WINE_ICMP_ECHO, IP_NO_RESOURCES,
    IP_OPTION_INFORMATION, IP_REQ_TIMED_OUT, IP_SUCCESS, IP_TTL_EXPIRED_TRANSIT,
    NSI_DEVICE_PATH_W, NtDeviceIoControlFile, OPEN_EXISTING, QueueUserAPC,
    RtlNtStatusToDosError, SOCKADDR_IN6, SOCKADDR_INET, STATUS_INVALID_PARAMETER,
    STATUS_NO_MEMORY, STATUS_PENDING, STATUS_SUCCESS, SetEvent, SetLastError,
    WaitForSingleObject, heap_alloc, heap_free, nsiproxy_icmp_echo,
};
#[cfg(test)]
use crate::{INVALID_HANDLE_VALUE, IP_OPTION_INFORMATION, SOCKADDR_IN6};

#[cfg(not(test))]
#[repr(C)]
struct IcmpHandleData {
    nsi_device: *mut c_void,
}

#[cfg(not(test))]
#[repr(C)]
struct IcmpApcCtxt {
    event: *mut c_void,
    thread: *mut c_void,
    apc_ctxt: *mut c_void,
    apc_routine: Option<extern "system" fn(*mut c_void, *mut IO_STATUS_BLOCK, u32)>,
    iosb: IO_STATUS_BLOCK,
}

#[cfg(not(test))]
extern "system" fn icmp_apc_routine(context: usize) {
    let ctx = context as *mut IcmpApcCtxt;
    if ctx.is_null() {
        return;
    }
    unsafe {
        if let Some(routine) = (*ctx).apc_routine {
            routine((*ctx).apc_ctxt, &mut (*ctx).iosb, 0);
        }
        heap_free(ctx as *mut c_void);
    }
}

#[cfg(not(test))]
extern "system" fn icmp_iocp_callback(_error: u32, _count: u32, ovr: *mut c_void) {
    let ctx = ovr as *mut IcmpApcCtxt;
    if ctx.is_null() {
        return;
    }
    unsafe {
        if !(*ctx).event.is_null() {
            let _ = SetEvent((*ctx).event);
        } else if (*ctx).apc_routine.is_some() {
            let thread = (*ctx).thread;
            (*ctx).thread = ptr::null_mut();
            let ret = QueueUserAPC(icmp_apc_routine, thread, ctx as usize);
            let _ = CloseHandle(thread);
            if ret != 0 {
                return;
            }
        }
        heap_free(ctx as *mut c_void);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn IcmpCloseHandle(handle: *mut c_void) -> i32 {
    #[cfg(test)]
    {
        let _ = handle;
        return 0;
    }
    #[cfg(not(test))]
    {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE as *mut c_void {
            return 0;
        }
        let data = handle as *mut IcmpHandleData;
        unsafe {
            let _ = CloseHandle((*data).nsi_device);
            heap_free(data as *mut c_void);
        }
        1
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn IcmpCreateFile() -> *mut c_void {
    #[cfg(test)]
    {
        INVALID_HANDLE_VALUE as *mut c_void
    }
    #[cfg(not(test))]
    {
        let data = unsafe { heap_alloc(0, size_of::<IcmpHandleData>()) } as *mut IcmpHandleData;
        if data.is_null() {
            unsafe { SetLastError(IP_NO_RESOURCES) };
            return INVALID_HANDLE_VALUE as *mut c_void;
        }
        let dev = unsafe {
            CreateFileW(
                NSI_DEVICE_PATH_W.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                ptr::null_mut(),
            )
        };
        if dev == INVALID_HANDLE_VALUE as *mut c_void {
            unsafe { heap_free(data as *mut c_void) };
            return INVALID_HANDLE_VALUE as *mut c_void;
        }
        unsafe {
            (*data).nsi_device = dev;
            if BindIoCompletionCallback(dev, icmp_iocp_callback, 0) == 0 {
                let _ = CloseHandle(dev);
                heap_free(data as *mut c_void);
                return INVALID_HANDLE_VALUE as *mut c_void;
            }
        }
        data as *mut c_void
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Icmp6CreateFile() -> *mut c_void {
    IcmpCreateFile()
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn IcmpParseReplies(reply: *mut c_void, reply_size: u32) -> u32 {
    #[cfg(test)]
    {
        let _ = (reply, reply_size);
        return 0;
    }
    #[cfg(not(test))]
    {
        if reply.is_null() || (reply_size as usize) < size_of::<ICMP_ECHO_REPLY>() {
            return 0;
        }
        let icmp_reply = reply as *mut ICMP_ECHO_REPLY;
        let num_pkts = unsafe { (*icmp_reply).Reserved as u32 };
        unsafe {
            (*icmp_reply).Reserved = 0;
            if num_pkts == 0 {
                SetLastError((*icmp_reply).Status);
            }
        }
        num_pkts
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Icmp6ParseReplies(reply: *mut c_void, reply_size: u32) -> u32 {
    #[cfg(test)]
    {
        let _ = (reply, reply_size);
        return 0;
    }
    #[cfg(not(test))]
    {
        if reply.is_null() || (reply_size as usize) < size_of::<ICMPV6_ECHO_REPLY>() {
            return 0;
        }
        let icmp_reply = reply as *const ICMPV6_ECHO_REPLY;
        let status = unsafe { (*icmp_reply).Status };
        if status == 0 {
            1
        } else {
            unsafe { SetLastError(status) };
            0
        }
    }
}

#[cfg(not(test))]
unsafe fn icmp_send_echo_impl(
    handle: *mut c_void,
    event: *mut c_void,
    apc_routine: *mut c_void,
    apc_ctxt: *mut c_void,
    src_addr: &SOCKADDR_INET,
    dst_addr: &SOCKADDR_INET,
    request: *mut c_void,
    request_size: u16,
    opts: *mut IP_OPTION_INFORMATION,
    reply: *mut c_void,
    reply_size: u32,
    timeout: u32,
) -> i32 {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE as *mut c_void || reply.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let opt_raw = if !opts.is_null() {
        unsafe { (*opts).OptionsSize as usize }
    } else {
        0
    };
    let opt_size = (opt_raw + 3) & !3;
    let req_size = request_size as usize;
    let in_size = offset_of!(nsiproxy_icmp_echo, data)
        .saturating_add(opt_size)
        .saturating_add(req_size);
    let in_buf = unsafe { heap_alloc(HEAP_ZERO_MEMORY, in_size) };
    if in_buf.is_null() {
        return STATUS_NO_MEMORY;
    }
    let in_hdr = in_buf as *mut nsiproxy_icmp_echo;
    unsafe {
        (*in_hdr).user_reply_ptr = reply as u64;
        (*in_hdr).bits = (size_of::<usize>() * 8) as u8;
        (*in_hdr).src = *src_addr;
        (*in_hdr).dst = *dst_addr;
        let data_base = in_buf.add(offset_of!(nsiproxy_icmp_echo, data));
        if !opts.is_null() {
            (*in_hdr).ttl = (*opts).Ttl;
            (*in_hdr).hop_limit = (*opts).Ttl as i32;
            (*in_hdr).tos = (*opts).Tos;
            (*in_hdr).flags = (*opts).Flags;
            (*in_hdr).opt_size = opt_raw as u32;
            if opt_raw > 0 && !(*opts).OptionsData.is_null() {
                ptr::copy_nonoverlapping((*opts).OptionsData, data_base, opt_raw);
            }
        } else {
            (*in_hdr).hop_limit = -1;
        }
        (*in_hdr).req_size = request_size as u32;
        (*in_hdr).timeout = timeout;
        if req_size > 0 && !request.is_null() {
            ptr::copy_nonoverlapping(request as *const u8, data_base.add(opt_size), req_size);
        }
    }

    let mut ctxt: *mut IcmpApcCtxt = ptr::null_mut();
    let mut iosb_local = IO_STATUS_BLOCK {
        Status: 0,
        Information: 0,
    };
    let mut request_event: *mut c_void = ptr::null_mut();
    let iosb: *mut IO_STATUS_BLOCK;

    if !event.is_null() || !apc_routine.is_null() {
        ctxt = unsafe { heap_alloc(HEAP_ZERO_MEMORY, size_of::<IcmpApcCtxt>()) } as *mut IcmpApcCtxt;
        if ctxt.is_null() {
            unsafe { heap_free(in_buf as *mut c_void) };
            return STATUS_NO_MEMORY;
        }
        unsafe {
            (*ctxt).event = event;
            (*ctxt).apc_ctxt = apc_ctxt;
            if !apc_routine.is_null() {
                (*ctxt).apc_routine = Some(core::mem::transmute::<
                    *mut c_void,
                    extern "system" fn(*mut c_void, *mut IO_STATUS_BLOCK, u32),
                >(apc_routine));
            }
            if event.is_null() {
                let proc_h = GetCurrentProcess();
                if DuplicateHandle(
                    proc_h,
                    GetCurrentThread(),
                    proc_h,
                    &mut (*ctxt).thread,
                    0,
                    0,
                    DUPLICATE_SAME_ACCESS,
                ) == 0
                {
                    heap_free(ctxt as *mut c_void);
                    heap_free(in_buf as *mut c_void);
                    return STATUS_NO_MEMORY;
                }
            }
            iosb = &mut (*ctxt).iosb;
        }
    } else {
        iosb = &mut iosb_local;
        request_event = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
        if request_event.is_null() {
            unsafe { heap_free(in_buf as *mut c_void) };
            return STATUS_NO_MEMORY;
        }
    }

    let data = handle as *const IcmpHandleData;
    let mut status = unsafe {
        NtDeviceIoControlFile(
            (*data).nsi_device,
            request_event,
            ptr::null_mut(),
            ctxt as *mut c_void,
            iosb,
            IOCTL_NSIPROXY_WINE_ICMP_ECHO,
            in_buf as *const c_void,
            in_size as u32,
            reply,
            reply_size,
        )
    };
    if ctxt.is_null()
        && status == STATUS_PENDING
        && unsafe { WaitForSingleObject(request_event, INFINITE) } == 0
    {
        status = unsafe { (*iosb).Status as i32 };
    }
    if !request_event.is_null() {
        unsafe {
            let _ = CloseHandle(request_event);
        }
    }
    // Under BindIoCompletionCallback, any non-error NTSTATUS (>= 0) queues a completion
    // packet to the IOCP, so only free `ctxt` synchronously on NT error (< 0).
    if !ctxt.is_null() && status < 0 {
        unsafe {
            if !(*ctxt).thread.is_null() {
                let _ = CloseHandle((*ctxt).thread);
            }
            heap_free(ctxt as *mut c_void);
        }
    }
    unsafe { heap_free(in_buf as *mut c_void) };
    status
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn IcmpSendEcho2Ex(
    handle: *mut c_void,
    event: *mut c_void,
    apc_routine: *mut c_void,
    apc_ctxt: *mut c_void,
    src: u32,
    dst: u32,
    request: *mut c_void,
    request_size: u16,
    opts: *mut IP_OPTION_INFORMATION,
    reply: *mut c_void,
    reply_size: u32,
    timeout: u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (
            handle,
            event,
            apc_routine,
            apc_ctxt,
            src,
            dst,
            request,
            request_size,
            opts,
            reply,
            reply_size,
            timeout,
        );
        return 0;
    }
    #[cfg(not(test))]
    {
        let mut src_addr = SOCKADDR_INET::default();
        let mut dst_addr = SOCKADDR_INET::default();
        src_addr.Ipv4.sin_family = AF_INET;
        src_addr.Ipv4.sin_addr = IN_ADDR { s_addr: src };
        dst_addr.Ipv4.sin_family = AF_INET;
        dst_addr.Ipv4.sin_addr = IN_ADDR { s_addr: dst };
        let status = unsafe {
            icmp_send_echo_impl(
                handle,
                event,
                apc_routine,
                apc_ctxt,
                &src_addr,
                &dst_addr,
                request,
                request_size,
                opts,
                reply,
                reply_size,
                timeout,
            )
        };
        if status == STATUS_SUCCESS {
            unsafe { IcmpParseReplies(reply, reply_size) }
        } else {
            unsafe { SetLastError(RtlNtStatusToDosError(status)) };
            0
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn IcmpSendEcho2(
    handle: *mut c_void,
    event: *mut c_void,
    apc_routine: *mut c_void,
    apc_ctxt: *mut c_void,
    dst: u32,
    request: *mut c_void,
    request_size: u16,
    opts: *mut IP_OPTION_INFORMATION,
    reply: *mut c_void,
    reply_size: u32,
    timeout: u32,
) -> u32 {
    unsafe {
        IcmpSendEcho2Ex(
            handle,
            event,
            apc_routine,
            apc_ctxt,
            0,
            dst,
            request,
            request_size,
            opts,
            reply,
            reply_size,
            timeout,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn IcmpSendEcho(
    handle: *mut c_void,
    dst: u32,
    request: *mut c_void,
    request_size: u16,
    opts: *mut IP_OPTION_INFORMATION,
    reply: *mut c_void,
    reply_size: u32,
    timeout: u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (handle, dst, request, request_size, opts, reply, reply_size, timeout);
        return 0;
    }
    #[cfg(not(test))]
    unsafe {
        IcmpSendEcho2Ex(
            handle,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            INADDR_ANY,
            dst,
            request,
            request_size,
            opts,
            reply,
            reply_size,
            timeout,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Icmp6SendEcho2(
    handle: *mut c_void,
    event: *mut c_void,
    apc_routine: *mut c_void,
    apc_ctxt: *mut c_void,
    src: *mut SOCKADDR_IN6,
    dst: *mut SOCKADDR_IN6,
    request: *mut c_void,
    request_size: u16,
    opts: *mut IP_OPTION_INFORMATION,
    reply: *mut c_void,
    reply_size: u32,
    timeout: u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (
            handle,
            event,
            apc_routine,
            apc_ctxt,
            src,
            dst,
            request,
            request_size,
            opts,
            reply,
            reply_size,
            timeout,
        );
        return 0;
    }
    #[cfg(not(test))]
    {
        if src.is_null() || dst.is_null() {
            unsafe { SetLastError(crate::ERROR_INVALID_PARAMETER) };
            return 0;
        }
        let mut src_addr = SOCKADDR_INET::default();
        let mut dst_addr = SOCKADDR_INET::default();
        unsafe {
            src_addr.Ipv6 = *src;
            if src_addr.si_family == 0 {
                src_addr.si_family = AF_INET6;
            }
            dst_addr.Ipv6 = *dst;
            if dst_addr.si_family == 0 {
                dst_addr.si_family = AF_INET6;
            }
        }
        let status = unsafe {
            icmp_send_echo_impl(
                handle,
                event,
                apc_routine,
                apc_ctxt,
                &src_addr,
                &dst_addr,
                request,
                request_size,
                opts,
                reply,
                reply_size,
                timeout,
            )
        };
        if status == STATUS_SUCCESS {
            unsafe { Icmp6ParseReplies(reply, reply_size) }
        } else {
            unsafe { SetLastError(RtlNtStatusToDosError(status)) };
            0
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetRTTAndHopCount(
    dest_ip_address: u32,
    hop_count: *mut u32,
    max_hops: u32,
    rtt: *mut u32,
) -> i32 {
    #[cfg(test)]
    {
        let _ = (dest_ip_address, hop_count, max_hops, rtt);
        return 0;
    }
    #[cfg(not(test))]
    {
        if hop_count.is_null() || rtt.is_null() || dest_ip_address == INADDR_NONE {
            return 0;
        }
        let icmp_handle = IcmpCreateFile();
        if icmp_handle == INVALID_HANDLE_VALUE as *mut c_void {
            return 0;
        }
        let mut send_buf = [0u8; 0x20];
        send_buf[0] = 0xDE;
        send_buf[1] = 0xAD;
        send_buf[2] = 0xBE;
        send_buf[3] = 0xEF;
        #[repr(C, align(8))]
        struct AlignedIcmpReplyBuf([u8; size_of::<ICMP_ECHO_REPLY>() + 0x20]);
        let mut recv_buf = AlignedIcmpReplyBuf([0u8; size_of::<ICMP_ECHO_REPLY>() + 0x20]);
        let mut opts = IP_OPTION_INFORMATION::default();
        let mut ttl = 1u32;
        while ttl <= max_hops && ttl <= 255 {
            opts.Ttl = ttl as u8;
            let replies = unsafe {
                IcmpSendEcho(
                    icmp_handle,
                    dest_ip_address,
                    send_buf.as_mut_ptr() as *mut c_void,
                    send_buf.len() as u16,
                    &mut opts,
                    recv_buf.0.as_mut_ptr() as *mut c_void,
                    recv_buf.0.len() as u32,
                    5000,
                )
            };
            if replies == 0 {
                let err = unsafe { GetLastError() };
                if err == IP_TTL_EXPIRED_TRANSIT || err == IP_REQ_TIMED_OUT {
                    ttl += 1;
                    continue;
                }
                break;
            }
            let reply = recv_buf.0.as_ptr() as *const ICMP_ECHO_REPLY;
            if unsafe { (*reply).Status } == IP_SUCCESS {
                unsafe {
                    *hop_count = ttl;
                    *rtt = (*reply).RoundTripTime;
                }
                let _ = IcmpCloseHandle(icmp_handle);
                return 1;
            }
            ttl += 1;
        }
        let _ = IcmpCloseHandle(icmp_handle);
        0
    }
}
