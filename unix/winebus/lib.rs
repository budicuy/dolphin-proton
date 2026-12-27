//! `#![no_std]` Rust ELF replacement for Wine's `x86_64-unix/winebus.so`.
//!
//! Zero `libudev.so.1`, zero `SDL2`, zero `libm`, zero `libpthread`.
//! Scans `/sys/class/{hidraw,input}` + listens on `NETLINK_KOBJECT_UEVENT`.
//! Prefers `/dev/hidraw*` when allowed & openable; falls back seamlessly on
//! `EACCES`/`EPERM` (stock distros without `steam-devices`) to `/dev/input/event*`
//! with standard controller mappings and basic `FF_RUMBLE` ioctl.
//!
//! Exports exact 17-slot `__wine_unix_call_funcs` (no `__wine_unix_call_wow64_funcs`).

#![no_std]

#[path = "../common/runtime.rs"]
mod runtime;

mod abi;
mod evdev;
mod hidraw;
mod mappings;
mod uevent;

use core::ffi::{CStr, c_char, c_int, c_void};
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};

use abi::{
    BUS_EVENT_INPUT_REPORT_BUF_OFFSET, BUS_EVENT_MAX_REPORT_BYTES, BUS_EVENT_TYPE_DEVICE_CREATED,
    BUS_EVENT_TYPE_DEVICE_REMOVED, BUS_EVENT_TYPE_INPUT_REPORT, BUS_EVENT_TYPE_NONE, BusEvent,
    BusOptions, DeviceCreateParams, DeviceDesc, DeviceDescriptorParams, DeviceRemoveParams,
    DeviceReportParams, DeviceStartParams, EAGAIN, EINTR, ENOBUFS, IoStatusBlock, MAX_PATH,
    NtStatus, O_CLOEXEC, O_NONBLOCK, POLLERR, POLLHUP, POLLIN, POLLNVAL, PollFd, STATUS_PENDING,
    STATUS_UNSUCCESSFUL, calloc, close, free, getenv, last_errno, pipe2, poll, recv, write,
};
use evdev::EvdevState;
use mappings::{
    HidDescriptorBuilder, HidState, InputBackend, build_keyboard_descriptor,
    build_mouse_descriptor, is_hidraw_disabled, is_sdl_ignored_device, resolve_backend,
    should_suppress_evdev_for_hidraw,
};
use runtime::{
    SpinLock, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS,
    UnixlibEntry, c_strlen,
};
use uevent::{
    Subsystem, UeventAction, ascii_to_utf16, build_devnode, open_uevent_socket,
    parse_uevent_message, read_sysfs_device_info, scan_class_dir,
};

const MAX_DEVICES: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq)]
enum DeviceKind {
    Synthetic,
    Hidraw,
    Evdev,
}

struct UnixDevice {
    kind: DeviceKind,
    refcount: AtomicI32,
    fd: c_int,
    started: bool,
    vid: u16,
    pid: u16,
    input_index: i32,
    devnode: [u8; MAX_PATH],
    synthetic_desc: *mut HidDescriptorBuilder,
    evdev_state: *mut EvdevState,
    prev: *mut UnixDevice,
    next: *mut UnixDevice,
}

struct QueuedEvent {
    event_type: u32,
    device: *mut UnixDevice,
    desc: *mut DeviceDesc,
    report_len: u16,
    report: *mut u8,
    next: *mut QueuedEvent,
}

struct BusState {
    initialized: bool,
    disable_hidraw: bool,
    disable_input: bool,
    uevent_fd: c_int,
    ctrl_pipe: [c_int; 2],
    poll_fds: [PollFd; MAX_DEVICES],
    poll_devs: [*mut UnixDevice; MAX_DEVICES],
    poll_count: usize,
    close_fds: [c_int; MAX_DEVICES],
    close_count: usize,
    dev_head: *mut UnixDevice,
    dev_tail: *mut UnixDevice,
    ev_head: *mut QueuedEvent,
    ev_tail: *mut QueuedEvent,
}

impl BusState {
    const fn new() -> Self {
        Self {
            initialized: false,
            disable_hidraw: false,
            disable_input: false,
            uevent_fd: -1,
            ctrl_pipe: [-1, -1],
            poll_fds: [PollFd {
                fd: -1,
                events: 0,
                revents: 0,
            }; MAX_DEVICES],
            poll_devs: [ptr::null_mut(); MAX_DEVICES],
            poll_count: 0,
            close_fds: [-1; MAX_DEVICES],
            close_count: 0,
            dev_head: ptr::null_mut(),
            dev_tail: ptr::null_mut(),
            ev_head: ptr::null_mut(),
            ev_tail: ptr::null_mut(),
        }
    }
}

static BUS_LOCK: SpinLock = SpinLock::new();
static mut BUS: BusState = BusState::new();

#[inline]
unsafe fn read_env_bytes(name: &CStr) -> Option<&'static [u8]> {
    let p = unsafe { getenv(name.as_ptr()) };
    if p.is_null() {
        return None;
    }
    let len = unsafe { c_strlen(p as *const u8) };
    Some(unsafe { core::slice::from_raw_parts(p as *const u8, len) })
}

unsafe fn dev_incref(dev: *mut UnixDevice) -> i32 {
    if dev.is_null() {
        return 0;
    }
    unsafe { (*dev).refcount.fetch_add(1, Ordering::AcqRel) + 1 }
}

unsafe fn dev_decref(dev: *mut UnixDevice) {
    if dev.is_null() {
        return;
    }
    if unsafe { (*dev).refcount.fetch_sub(1, Ordering::AcqRel) } == 1 {
        unsafe {
            let fd = (*dev).fd;
            if fd >= 0 {
                close(fd);
            }
            if !(*dev).synthetic_desc.is_null() {
                free((*dev).synthetic_desc as *mut c_void);
            }
            if !(*dev).evdev_state.is_null() {
                free((*dev).evdev_state as *mut c_void);
            }
            free(dev as *mut c_void);
        }
    }
}

unsafe fn list_add_device(bus: &mut BusState, dev: *mut UnixDevice) {
    unsafe {
        (*dev).prev = bus.dev_tail;
        (*dev).next = ptr::null_mut();
        if !bus.dev_tail.is_null() {
            (*bus.dev_tail).next = dev;
        } else {
            bus.dev_head = dev;
        }
        bus.dev_tail = dev;
    }
}

unsafe fn list_remove_device(bus: &mut BusState, dev: *mut UnixDevice) {
    unsafe {
        let prev = (*dev).prev;
        let next = (*dev).next;
        if !prev.is_null() {
            (*prev).next = next;
        } else if bus.dev_head == dev {
            bus.dev_head = next;
        } else {
            return;
        }
        if !next.is_null() {
            (*next).prev = prev;
        } else if bus.dev_tail == dev {
            bus.dev_tail = prev;
        }
        (*dev).prev = ptr::null_mut();
        (*dev).next = ptr::null_mut();
    }
}

fn cstr_eq_bytes(a: &[u8; MAX_PATH], b: &[u8]) -> bool {
    let alen = a.iter().position(|&x| x == 0).unwrap_or(MAX_PATH);
    let blen = b.iter().position(|&x| x == 0).unwrap_or(b.len());
    &a[..alen] == &b[..blen]
}

unsafe fn find_device_by_devnode(bus: &BusState, devnode: &[u8]) -> *mut UnixDevice {
    let mut cur = bus.dev_head;
    while !cur.is_null() {
        if cstr_eq_bytes(unsafe { &(*cur).devnode }, devnode) {
            return cur;
        }
        cur = unsafe { (*cur).next };
    }
    ptr::null_mut()
}

unsafe fn has_active_hidraw(bus: &BusState, vid: u16, pid: u16, input_index: i32) -> bool {
    let mut cur = bus.dev_head;
    while !cur.is_null() {
        unsafe {
            if (*cur).kind == DeviceKind::Hidraw && (*cur).vid == vid && (*cur).pid == pid {
                if input_index < 0 || (*cur).input_index < 0 || (*cur).input_index == input_index {
                    return true;
                }
            }
            cur = (*cur).next;
        }
    }
    false
}

unsafe fn find_device_by_fd(bus: &BusState, fd: c_int) -> *mut UnixDevice {
    for i in 2..bus.poll_count {
        if bus.poll_fds[i].fd == fd {
            return bus.poll_devs[i];
        }
    }
    ptr::null_mut()
}

unsafe fn queue_push(bus: &mut BusState, node: *mut QueuedEvent) {
    unsafe {
        (*node).next = ptr::null_mut();
        if !bus.ev_tail.is_null() {
            (*bus.ev_tail).next = node;
        } else {
            bus.ev_head = node;
        }
        bus.ev_tail = node;
    }
}

unsafe fn queue_device_created(bus: &mut BusState, dev: *mut UnixDevice, desc: &DeviceDesc) {
    let node = unsafe { calloc(1, size_of::<QueuedEvent>()) as *mut QueuedEvent };
    let desc_copy = unsafe { calloc(1, size_of::<DeviceDesc>()) as *mut DeviceDesc };
    if node.is_null() || desc_copy.is_null() {
        unsafe {
            free(node as *mut c_void);
            free(desc_copy as *mut c_void);
        }
        return;
    }
    if unsafe { dev_incref(dev) } == 1 {
        unsafe {
            free(node as *mut c_void);
            free(desc_copy as *mut c_void);
        }
        return;
    }
    unsafe {
        *desc_copy = *desc;
        (*node).event_type = BUS_EVENT_TYPE_DEVICE_CREATED;
        (*node).device = dev;
        (*node).desc = desc_copy;
        queue_push(bus, node);
    }
}

unsafe fn queue_device_removed(bus: &mut BusState, dev: *mut UnixDevice) {
    let node = unsafe { calloc(1, size_of::<QueuedEvent>()) as *mut QueuedEvent };
    if node.is_null() {
        return;
    }
    if unsafe { dev_incref(dev) } == 1 {
        unsafe { free(node as *mut c_void) };
        return;
    }
    unsafe {
        (*node).event_type = BUS_EVENT_TYPE_DEVICE_REMOVED;
        (*node).device = dev;
        queue_push(bus, node);
    }
}

unsafe fn queue_input_report(bus: &mut BusState, dev: *mut UnixDevice, bytes: &[u8]) {
    if bytes.is_empty() || bytes.len() > BUS_EVENT_MAX_REPORT_BYTES {
        return;
    }
    let node = unsafe { calloc(1, size_of::<QueuedEvent>()) as *mut QueuedEvent };
    let buf = unsafe { calloc(1, bytes.len()) as *mut u8 };
    if node.is_null() || buf.is_null() {
        unsafe {
            free(node as *mut c_void);
            free(buf as *mut c_void);
        }
        return;
    }
    if unsafe { dev_incref(dev) } == 1 {
        unsafe {
            free(node as *mut c_void);
            free(buf as *mut c_void);
        }
        return;
    }
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len());
        (*node).event_type = BUS_EVENT_TYPE_INPUT_REPORT;
        (*node).device = dev;
        (*node).report_len = bytes.len() as u16;
        (*node).report = buf;
        queue_push(bus, node);
    }
}

unsafe fn queue_pop_into(bus: &mut BusState, result: *mut BusEvent) -> bool {
    let head = bus.ev_head;
    if head.is_null() {
        return false;
    }
    unsafe {
        bus.ev_head = (*head).next;
        if bus.ev_head.is_null() {
            bus.ev_tail = ptr::null_mut();
        }
        (*result).event_type = (*head).event_type;
        (*result).device = (*head).device as u64;
        match (*head).event_type {
            BUS_EVENT_TYPE_DEVICE_CREATED => {
                if !(*head).desc.is_null() {
                    ptr::copy_nonoverlapping(
                        (*head).desc,
                        (&raw mut (*result).u) as *mut DeviceDesc,
                        1,
                    );
                    free((*head).desc as *mut c_void);
                }
            }
            BUS_EVENT_TYPE_INPUT_REPORT => {
                let len = (*head).report_len as usize;
                let dst = (result as *mut u8).add(BUS_EVENT_INPUT_REPORT_BUF_OFFSET);
                ptr::write_unaligned((result as *mut u8).add(16) as *mut u16, (*head).report_len);
                if !(*head).report.is_null() && len > 0 {
                    ptr::copy_nonoverlapping((*head).report, dst, len);
                    free((*head).report as *mut c_void);
                }
            }
            _ => {}
        }
        free(head as *mut c_void);
    }
    true
}

unsafe fn queue_destroy(bus: &mut BusState) {
    let mut cur = bus.ev_head;
    bus.ev_head = ptr::null_mut();
    bus.ev_tail = ptr::null_mut();
    while !cur.is_null() {
        unsafe {
            let next = (*cur).next;
            if !(*cur).desc.is_null() {
                free((*cur).desc as *mut c_void);
            }
            if !(*cur).report.is_null() {
                free((*cur).report as *mut c_void);
            }
            dev_decref((*cur).device);
            free(cur as *mut c_void);
            cur = next;
        }
    }
}

unsafe fn cleanup_previous_event(result: *mut BusEvent) {
    unsafe {
        if (*result).event_type == BUS_EVENT_TYPE_NONE {
            return;
        }
        let dev = (*result).device as usize as *mut UnixDevice;
        (*result).event_type = BUS_EVENT_TYPE_NONE;
        (*result).device = 0;
        dev_decref(dev);
    }
}

unsafe fn stop_polling_device(bus: &mut BusState, dev: *mut UnixDevice) {
    unsafe {
        let fd = (*dev).fd;
        if fd < 0 || !(*dev).started {
            return;
        }
        (*dev).started = false;
        if let Some(idx) = (2..bus.poll_count).find(|&i| bus.poll_fds[i].fd == fd) {
            bus.poll_count -= 1;
            bus.poll_fds[idx] = bus.poll_fds[bus.poll_count];
            bus.poll_devs[idx] = bus.poll_devs[bus.poll_count];
            if bus.close_count < MAX_DEVICES {
                bus.close_fds[bus.close_count] = fd;
                bus.close_count += 1;
            } else {
                close(fd);
            }
            (*dev).fd = -1;
        }
    }
}

unsafe fn start_polling_device(bus: &mut BusState, dev: *mut UnixDevice) {
    unsafe {
        if (*dev).started || (*dev).fd < 0 || bus.poll_count >= MAX_DEVICES {
            return;
        }
        let idx = bus.poll_count;
        bus.poll_devs[idx] = dev;
        bus.poll_fds[idx] = PollFd {
            fd: (*dev).fd,
            events: POLLIN,
            revents: 0,
        };
        bus.poll_count += 1;
        (*dev).started = true;
        if bus.ctrl_pipe[1] >= 0 {
            let b: u8 = b'u';
            let _ = write(bus.ctrl_pipe[1], (&raw const b) as *const c_void, 1);
        }
    }
}

unsafe fn try_add_device(bus: &mut BusState, sub: Subsystem, base: &[u8]) {
    let mut devnode = [0u8; MAX_PATH];
    let Some(devnode_len) = build_devnode(sub, base, &mut devnode) else {
        return;
    };
    if unsafe { !find_device_by_devnode(bus, &devnode[..devnode_len]).is_null() } {
        return;
    }

    let info = read_sysfs_device_info(sub, base);
    let mut desc = DeviceDesc::default();
    info.apply_to_desc(&mut desc);
    let vid = desc.vid as u16;
    let pid = desc.pid as u16;

    let disable_env = unsafe { read_env_bytes(c"PROTON_DISABLE_HIDRAW") };
    let enable_env = unsafe { read_env_bytes(c"PROTON_ENABLE_HIDRAW") };
    let whitelist = unsafe { read_env_bytes(c"SDL_GAMECONTROLLER_IGNORE_DEVICES_EXCEPT") };
    let blacklist = unsafe { read_env_bytes(c"SDL_GAMECONTROLLER_IGNORE_DEVICES") };
    let no_steam = unsafe { read_env_bytes(c"PROTON_NO_STEAMINPUT") } == Some(b"1");

    match sub {
        Subsystem::Hidraw => {
            if is_hidraw_disabled(vid, pid, bus.disable_hidraw, disable_env) {
                return;
            }
            if is_sdl_ignored_device(vid, pid, whitelist, blacklist) {
                return;
            }
            let open_res = hidraw::open_hidraw(devnode.as_ptr() as *const c_char);
            let hidraw_errno = open_res.as_ref().err().copied();
            if resolve_backend(true, hidraw_errno, false, false) != InputBackend::Hidraw {
                return;
            }
            let Ok(fd) = open_res else {
                return;
            };
            hidraw::populate_hidraw_desc(fd, &mut desc);

            // Re-check with kernel HIDIOCGRAWINFO VID/PID if sysfs didn't provide them.
            let final_vid = desc.vid as u16;
            let final_pid = desc.pid as u16;
            if is_hidraw_disabled(final_vid, final_pid, bus.disable_hidraw, disable_env)
                || is_sdl_ignored_device(final_vid, final_pid, whitelist, blacklist)
            {
                unsafe { close(fd) };
                return;
            }

            let dev = unsafe { calloc(1, size_of::<UnixDevice>()) as *mut UnixDevice };
            if dev.is_null() {
                unsafe { close(fd) };
                return;
            }
            unsafe {
                (*dev).kind = DeviceKind::Hidraw;
                (*dev).refcount = AtomicI32::new(1);
                (*dev).fd = fd;
                (*dev).vid = final_vid;
                (*dev).pid = final_pid;
                (*dev).input_index = info.input_index;
                (*dev).devnode = devnode;
                list_add_device(bus, dev);
                queue_device_created(bus, dev, &desc);
            }
        }
        Subsystem::Input => {
            if bus.disable_input {
                return;
            }
            let is_steam_input = vid == 0x28DE && pid == 0x11FF;
            if is_steam_input {
                if no_steam {
                    return;
                }
            } else if is_sdl_ignored_device(vid, pid, whitelist, blacklist) {
                return;
            }
            if should_suppress_evdev_for_hidraw(vid, pid, bus.disable_hidraw, disable_env, enable_env)
                && unsafe { has_active_hidraw(bus, vid, pid, info.input_index) }
            {
                return;
            }
            let Some((fd, writable)) = evdev::open_evdev(devnode.as_ptr() as *const c_char) else {
                return;
            };
            let Some(state) = evdev::probe_evdev(fd, writable, &mut desc, is_steam_input) else {
                unsafe { close(fd) };
                return;
            };

            let final_vid = desc.vid as u16;
            let final_pid = desc.pid as u16;
            if !is_steam_input
                && (is_sdl_ignored_device(final_vid, final_pid, whitelist, blacklist)
                    || (should_suppress_evdev_for_hidraw(
                        final_vid,
                        final_pid,
                        bus.disable_hidraw,
                        disable_env,
                        enable_env,
                    ) && unsafe { has_active_hidraw(bus, final_vid, final_pid, info.input_index) }))
            {
                unsafe { close(fd) };
                return;
            }

            let state_ptr = unsafe { calloc(1, size_of::<EvdevState>()) as *mut EvdevState };
            let dev = unsafe { calloc(1, size_of::<UnixDevice>()) as *mut UnixDevice };
            if state_ptr.is_null() || dev.is_null() {
                unsafe {
                    free(state_ptr as *mut c_void);
                    free(dev as *mut c_void);
                    close(fd);
                }
                return;
            }
            unsafe {
                ptr::write(state_ptr, state);
                (*dev).kind = DeviceKind::Evdev;
                (*dev).refcount = AtomicI32::new(1);
                (*dev).fd = fd;
                (*dev).vid = final_vid;
                (*dev).pid = final_pid;
                (*dev).input_index = info.input_index;
                (*dev).devnode = devnode;
                (*dev).evdev_state = state_ptr;
                list_add_device(bus, dev);
                queue_device_created(bus, dev, &desc);
            }
        }
    }
}

unsafe fn disable_uevent_fd(bus: &mut BusState) {
    if bus.uevent_fd >= 0 {
        unsafe { close(bus.uevent_fd) };
        bus.uevent_fd = -1;
    }
    bus.poll_fds[0].fd = -1;
    bus.poll_fds[0].events = 0;
    bus.poll_fds[0].revents = 0;
}

/// Drain pending kernel uevent datagrams. Returns `false` if `uevent_fd`
/// hit an unrecoverable error (non-`ENOBUFS`/`EAGAIN`/`EINTR` or EOF) and
/// must be disabled to prevent `poll()` busy loops.
unsafe fn process_uevent_fd(bus: &mut BusState) -> bool {
    if bus.uevent_fd < 0 {
        return false;
    }
    let mut buf = [0u8; 8192];
    let mut enobufs_count = 0usize;
    loop {
        let n = unsafe { recv(bus.uevent_fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0) };
        if n < 0 {
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            if err == EAGAIN {
                return true;
            }
            if err == ENOBUFS {
                enobufs_count += 1;
                if enobufs_count < 8 {
                    continue;
                }
                return true;
            }
            return false;
        }
        if n == 0 {
            return false;
        }
        enobufs_count = 0;
        let Some(msg) = parse_uevent_message(&buf[..n as usize]) else {
            continue;
        };
        let base = &msg.base_name[..msg.base_len];
        let devnode = &msg.devnode[..msg.devnode_len];
        match msg.action {
            UeventAction::Add | UeventAction::Change => {
                let existing = unsafe { find_device_by_devnode(bus, devnode) };
                if existing.is_null() {
                    unsafe { try_add_device(bus, msg.subsystem, base) };
                }
            }
            UeventAction::Remove => {
                let existing = unsafe { find_device_by_devnode(bus, devnode) };
                if !existing.is_null() {
                    unsafe {
                        stop_polling_device(bus, existing);
                        list_remove_device(bus, existing);
                        queue_device_removed(bus, existing);
                    }
                }
            }
        }
    }
}

unsafe fn create_synthetic_device(
    args: *mut c_void,
    pid: u32,
    product: &[u8],
    build: fn(&mut HidState) -> Option<HidDescriptorBuilder>,
) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut state = HidState::new();
    let Some(desc_builder) = build(&mut state) else {
        return STATUS_NO_MEMORY;
    };
    let desc_ptr = unsafe { calloc(1, size_of::<HidDescriptorBuilder>()) as *mut HidDescriptorBuilder };
    let dev = unsafe { calloc(1, size_of::<UnixDevice>()) as *mut UnixDevice };
    if desc_ptr.is_null() || dev.is_null() {
        unsafe {
            free(desc_ptr as *mut c_void);
            free(dev as *mut c_void);
        }
        return STATUS_NO_MEMORY;
    }
    unsafe {
        ptr::write(desc_ptr, desc_builder);
        (*dev).kind = DeviceKind::Synthetic;
        (*dev).refcount = AtomicI32::new(1);
        (*dev).fd = -1;
        (*dev).synthetic_desc = desc_ptr;
    }
    let mut desc = DeviceDesc::default();
    desc.vid = 0x845E;
    desc.pid = pid;
    desc.input = u32::MAX;
    ascii_to_utf16(b"The Wine Project", &mut desc.manufacturer);
    ascii_to_utf16(product, &mut desc.product);
    ascii_to_utf16(b"0000", &mut desc.serialnumber);

    let params = unsafe { &mut *(args as *mut DeviceCreateParams) };
    params.desc = desc;
    params.device = dev as u64;
    STATUS_SUCCESS
}

unsafe extern "C" fn stub_not_implemented(_args: *mut c_void) -> NtStatus {
    STATUS_NOT_IMPLEMENTED
}

unsafe extern "C" fn udev_init(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let opts = unsafe { &*(args as *const BusOptions) };
    BUS_LOCK.lock();
    let bus = unsafe { &mut *(&raw mut BUS) };
    if bus.initialized {
        BUS_LOCK.unlock();
        return STATUS_SUCCESS;
    }

    let mut pipe = [-1 as c_int; 2];
    if unsafe { pipe2(pipe.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC) } != 0 {
        BUS_LOCK.unlock();
        return STATUS_UNSUCCESSFUL;
    }

    bus.initialized = true;
    bus.disable_hidraw = opts.disable_hidraw != 0;
    bus.disable_input = opts.disable_input != 0;
    bus.ctrl_pipe = pipe;
    bus.uevent_fd = open_uevent_socket();
    bus.poll_fds[0] = PollFd {
        fd: bus.uevent_fd,
        events: if bus.uevent_fd >= 0 { POLLIN } else { 0 },
        revents: 0,
    };
    bus.poll_fds[1] = PollFd {
        fd: bus.ctrl_pipe[0],
        events: POLLIN,
        revents: 0,
    };
    bus.poll_devs[0] = ptr::null_mut();
    bus.poll_devs[1] = ptr::null_mut();
    bus.poll_count = 2;
    bus.close_count = 0;

    if !bus.disable_hidraw {
        scan_class_dir(c"/sys/class/hidraw", b"hidraw", |name| {
            unsafe { try_add_device(bus, Subsystem::Hidraw, name) };
        });
    }
    if !bus.disable_input {
        scan_class_dir(c"/sys/class/input", b"event", |name| {
            unsafe { try_add_device(bus, Subsystem::Input, name) };
        });
    }

    BUS_LOCK.unlock();
    STATUS_SUCCESS
}

unsafe extern "C" fn udev_wait(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let result = args as *mut BusEvent;
    unsafe { cleanup_previous_event(result) };

    let mut quit = false;
    while !quit {
        BUS_LOCK.lock();
        let bus = unsafe { &mut *(&raw mut BUS) };
        if !bus.initialized {
            BUS_LOCK.unlock();
            return STATUS_SUCCESS;
        }
        if unsafe { queue_pop_into(bus, result) } {
            BUS_LOCK.unlock();
            return STATUS_PENDING;
        }

        while bus.close_count > 0 {
            bus.close_count -= 1;
            let fd = bus.close_fds[bus.close_count];
            if fd >= 0 {
                unsafe { close(fd) };
            }
        }
        let mut pfd = bus.poll_fds;
        let count = bus.poll_count;
        BUS_LOCK.unlock();

        let rc = unsafe { poll(pfd.as_mut_ptr(), count as core::ffi::c_ulong, -1) };
        if rc <= 0 {
            continue;
        }

        BUS_LOCK.lock();
        let bus = unsafe { &mut *(&raw mut BUS) };
        if !bus.initialized {
            BUS_LOCK.unlock();
            return STATUS_SUCCESS;
        }

        if pfd[0].fd >= 0 && bus.uevent_fd == pfd[0].fd {
            let rev = pfd[0].revents;
            if (rev & (POLLHUP | POLLNVAL)) != 0 {
                unsafe { disable_uevent_fd(bus) };
            } else if (rev & (POLLIN | POLLERR)) != 0 {
                let ok = unsafe { process_uevent_fd(bus) };
                if !ok {
                    unsafe { disable_uevent_fd(bus) };
                } else if (rev & POLLERR) != 0 {
                    let mut check = PollFd {
                        fd: bus.uevent_fd,
                        events: POLLIN,
                        revents: 0,
                    };
                    let rc = unsafe { poll(&raw mut check, 1, 0) };
                    if (rc < 0 && last_errno() != EINTR)
                        || (rc > 0 && (check.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0)
                    {
                        unsafe { disable_uevent_fd(bus) };
                    }
                }
            }
        }
        if (pfd[1].revents & POLLIN) != 0 {
            let mut ctrl = [0u8; 16];
            let n = unsafe {
                abi::read(
                    bus.ctrl_pipe[0],
                    ctrl.as_mut_ptr() as *mut c_void,
                    ctrl.len(),
                )
            };
            if n > 0 && ctrl[..n as usize].contains(&b'q') {
                quit = true;
            }
        }

        let mut filled = false;
        if !quit {
            for entry in &pfd[2..count] {
                if entry.revents == 0 || entry.fd < 0 {
                    continue;
                }
                let dev = unsafe { find_device_by_fd(bus, entry.fd) };
                if dev.is_null() {
                    continue;
                }
                if (entry.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 {
                    unsafe {
                        stop_polling_device(bus, dev);
                        list_remove_device(bus, dev);
                        queue_device_removed(bus, dev);
                    }
                    continue;
                }
                if (entry.revents & POLLIN) == 0 {
                    continue;
                }
                let fd = unsafe { (*dev).fd };
                if fd < 0 {
                    continue;
                }
                match unsafe { (*dev).kind } {
                    DeviceKind::Hidraw => {
                        if !filled && unsafe { dev_incref(dev) } > 1 {
                            // Zero-copy read directly into caller's BusEvent.input_report.buffer.
                            let dst = unsafe {
                                (result as *mut u8).add(BUS_EVENT_INPUT_REPORT_BUF_OFFSET)
                            };
                            let n = hidraw::read_report_into(fd, dst, BUS_EVENT_MAX_REPORT_BYTES);
                            if n > 0 {
                                unsafe {
                                    (*result).event_type = BUS_EVENT_TYPE_INPUT_REPORT;
                                    (*result).device = dev as u64;
                                    ptr::write_unaligned(
                                        (result as *mut u8).add(16) as *mut u16,
                                        n as u16,
                                    );
                                }
                                filled = true;
                            } else {
                                unsafe { dev_decref(dev) };
                            }
                        } else if filled {
                            let mut scratch = [0u8; BUS_EVENT_MAX_REPORT_BYTES];
                            let n = hidraw::read_report_into(
                                fd,
                                scratch.as_mut_ptr(),
                                scratch.len(),
                            );
                            if n > 0 {
                                unsafe { queue_input_report(bus, dev, &scratch[..n as usize]) };
                            }
                        }
                    }
                    DeviceKind::Evdev => {
                        let st_ptr = unsafe { (*dev).evdev_state };
                        if !st_ptr.is_null() {
                            let st = unsafe { &mut *st_ptr };
                            evdev::read_evdev_events(fd, st, |rep| {
                                if !filled
                                    && rep.len() <= BUS_EVENT_MAX_REPORT_BYTES
                                    && unsafe { dev_incref(dev) } > 1
                                {
                                    unsafe {
                                        (*result).event_type = BUS_EVENT_TYPE_INPUT_REPORT;
                                        (*result).device = dev as u64;
                                        ptr::write_unaligned(
                                            (result as *mut u8).add(16) as *mut u16,
                                            rep.len() as u16,
                                        );
                                        ptr::copy_nonoverlapping(
                                            rep.as_ptr(),
                                            (result as *mut u8)
                                                .add(BUS_EVENT_INPUT_REPORT_BUF_OFFSET),
                                            rep.len(),
                                        );
                                    }
                                    filled = true;
                                } else {
                                    unsafe { queue_input_report(bus, dev, rep) };
                                }
                            });
                        }
                    }
                    DeviceKind::Synthetic => {}
                }
            }
        }

        if filled {
            BUS_LOCK.unlock();
            return STATUS_PENDING;
        }
        if !quit && unsafe { queue_pop_into(bus, result) } {
            BUS_LOCK.unlock();
            return STATUS_PENDING;
        }
        BUS_LOCK.unlock();
    }

    // Shutdown cleanly: destroy remaining queued events, close netlink/pipe/device fds.
    BUS_LOCK.lock();
    let bus = unsafe { &mut *(&raw mut BUS) };
    unsafe { queue_destroy(bus) };
    while bus.close_count > 0 {
        bus.close_count -= 1;
        let fd = bus.close_fds[bus.close_count];
        if fd >= 0 {
            unsafe { close(fd) };
        }
    }
    let mut cur = bus.dev_head;
    bus.dev_head = ptr::null_mut();
    bus.dev_tail = ptr::null_mut();
    while !cur.is_null() {
        unsafe {
            let next = (*cur).next;
            if (*cur).fd >= 0 {
                close((*cur).fd);
                (*cur).fd = -1;
            }
            (*cur).started = false;
            (*cur).prev = ptr::null_mut();
            (*cur).next = ptr::null_mut();
            cur = next;
        }
    }
    unsafe { disable_uevent_fd(bus) };
    for fd in &mut bus.ctrl_pipe {
        if *fd >= 0 {
            unsafe { close(*fd) };
            *fd = -1;
        }
    }
    bus.poll_count = 0;
    bus.initialized = false;
    unsafe {
        (*result).event_type = BUS_EVENT_TYPE_NONE;
        (*result).device = 0;
    }
    BUS_LOCK.unlock();
    STATUS_SUCCESS
}

unsafe extern "C" fn udev_stop(_args: *mut c_void) -> NtStatus {
    BUS_LOCK.lock();
    let bus = unsafe { &*(&raw const BUS) };
    let write_fd = if bus.initialized { bus.ctrl_pipe[1] } else { -1 };
    BUS_LOCK.unlock();
    if write_fd >= 0 {
        let q: u8 = b'q';
        let _ = unsafe { write(write_fd, (&raw const q) as *const c_void, 1) };
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn mouse_create(args: *mut c_void) -> NtStatus {
    unsafe { create_synthetic_device(args, 0x0001, b"Wine HID mouse", build_mouse_descriptor) }
}

unsafe extern "C" fn keyboard_create(args: *mut c_void) -> NtStatus {
    unsafe {
        create_synthetic_device(
            args,
            0x0002,
            b"Wine HID keyboard",
            build_keyboard_descriptor,
        )
    }
}

unsafe extern "C" fn device_remove(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const DeviceRemoveParams) };
    let dev = params.device as usize as *mut UnixDevice;
    if dev.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    BUS_LOCK.lock();
    let bus = unsafe { &mut *(&raw mut BUS) };
    if unsafe { (*dev).kind } != DeviceKind::Synthetic {
        unsafe {
            stop_polling_device(bus, dev);
            list_remove_device(bus, dev);
        }
    }
    BUS_LOCK.unlock();
    unsafe { dev_decref(dev) };
    STATUS_SUCCESS
}

unsafe extern "C" fn device_start(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const DeviceStartParams) };
    let dev = params.device as usize as *mut UnixDevice;
    if dev.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if unsafe { (*dev).kind } != DeviceKind::Synthetic {
        BUS_LOCK.lock();
        let bus = unsafe { &mut *(&raw mut BUS) };
        if bus.initialized {
            unsafe { start_polling_device(bus, dev) };
        }
        BUS_LOCK.unlock();
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn device_get_report_descriptor(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const DeviceDescriptorParams) };
    let dev = params.device as usize as *mut UnixDevice;
    if dev.is_null() || params.out_length.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // Serialize with `udev_wait` (`&mut EvdevState`) and `stop_polling_device` (`(*dev).fd`).
    BUS_LOCK.lock();
    let status = unsafe {
        match (*dev).kind {
            DeviceKind::Hidraw => {
                let fd = (*dev).fd;
                if fd < 0 {
                    STATUS_UNSUCCESSFUL
                } else {
                    hidraw::get_report_descriptor(fd, params.buffer, params.length, params.out_length)
                }
            }
            DeviceKind::Evdev => {
                if (*dev).evdev_state.is_null() {
                    STATUS_INVALID_PARAMETER
                } else {
                    evdev::get_report_descriptor(
                        &(*(*dev).evdev_state).descriptor,
                        params.buffer,
                        params.length,
                        params.out_length,
                    )
                }
            }
            DeviceKind::Synthetic => {
                if (*dev).synthetic_desc.is_null() {
                    STATUS_INVALID_PARAMETER
                } else {
                    evdev::get_report_descriptor(
                        &*(*dev).synthetic_desc,
                        params.buffer,
                        params.length,
                        params.out_length,
                    )
                }
            }
        }
    };
    BUS_LOCK.unlock();
    status
}

unsafe fn with_report_params(
    args: *mut c_void,
    f: impl FnOnce(*mut UnixDevice, &abi::HidXferPacket, &mut IoStatusBlock),
) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const DeviceReportParams) };
    let dev = params.device as usize as *mut UnixDevice;
    if dev.is_null() || params.packet.is_null() || params.io.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let packet = unsafe { &*params.packet };
    let io = unsafe { &mut *params.io };
    // Serialize with `udev_wait` (`&mut EvdevState`, `close_fds`) and `stop_polling_device` (`(*dev).fd`).
    BUS_LOCK.lock();
    f(dev, packet, io);
    BUS_LOCK.unlock();
    STATUS_SUCCESS
}

unsafe extern "C" fn device_set_output_report(args: *mut c_void) -> NtStatus {
    unsafe {
        with_report_params(args, |dev, packet, io| match (*dev).kind {
            DeviceKind::Hidraw => {
                let fd = (*dev).fd;
                if fd < 0 {
                    io.information = 0;
                    io.status = STATUS_UNSUCCESSFUL as u64;
                } else {
                    hidraw::set_output_report(fd, packet, io);
                }
            }
            DeviceKind::Evdev => {
                let fd = (*dev).fd;
                if (*dev).evdev_state.is_null() {
                    io.information = 0;
                    io.status = STATUS_NOT_IMPLEMENTED as u64;
                } else if fd < 0 {
                    io.information = 0;
                    io.status = STATUS_UNSUCCESSFUL as u64;
                } else {
                    evdev::handle_set_output_report(fd, &mut *(*dev).evdev_state, packet, io);
                }
            }
            DeviceKind::Synthetic => {
                io.information = 0;
                io.status = STATUS_NOT_IMPLEMENTED as u64;
            }
        })
    }
}

unsafe extern "C" fn device_get_feature_report(args: *mut c_void) -> NtStatus {
    unsafe {
        with_report_params(args, |dev, packet, io| match (*dev).kind {
            DeviceKind::Hidraw => {
                let fd = (*dev).fd;
                if fd < 0 {
                    io.information = 0;
                    io.status = STATUS_UNSUCCESSFUL as u64;
                } else {
                    hidraw::get_feature_report(fd, packet, io);
                }
            }
            DeviceKind::Evdev => {
                if (*dev).evdev_state.is_null() {
                    io.information = 0;
                    io.status = STATUS_NOT_IMPLEMENTED as u64;
                } else {
                    evdev::handle_get_feature_report(&*(*dev).evdev_state, packet, io);
                }
            }
            DeviceKind::Synthetic => {
                io.information = 0;
                io.status = STATUS_NOT_IMPLEMENTED as u64;
            }
        })
    }
}

unsafe extern "C" fn device_set_feature_report(args: *mut c_void) -> NtStatus {
    unsafe {
        with_report_params(args, |dev, packet, io| match (*dev).kind {
            DeviceKind::Hidraw => {
                let fd = (*dev).fd;
                if fd < 0 {
                    io.information = 0;
                    io.status = STATUS_UNSUCCESSFUL as u64;
                } else {
                    hidraw::set_feature_report(fd, packet, io);
                }
            }
            DeviceKind::Evdev => {
                if (*dev).evdev_state.is_null() {
                    io.information = 0;
                    io.status = STATUS_NOT_IMPLEMENTED as u64;
                } else {
                    evdev::handle_set_feature_report(&mut *(*dev).evdev_state, packet, io);
                }
            }
            DeviceKind::Synthetic => {
                io.information = 0;
                io.status = STATUS_NOT_IMPLEMENTED as u64;
            }
        })
    }
}

// Exact 17-slot `__wine_unix_call_funcs` matching `enum unix_funcs` in `dlls/winebus.sys/unixlib.h`.
// Wine `winebus.sys` omits `__wine_unix_call_wow64_funcs` (`17/0`).
#[unsafe(no_mangle)]
pub static __wine_unix_call_funcs: [UnixlibEntry; 17] = [
    stub_not_implemented,        // 0: sdl_init
    stub_not_implemented,        // 1: sdl_wait
    stub_not_implemented,        // 2: sdl_stop
    udev_init,                   // 3: udev_init
    udev_wait,                   // 4: udev_wait
    udev_stop,                   // 5: udev_stop
    stub_not_implemented,        // 6: iohid_init
    stub_not_implemented,        // 7: iohid_wait
    stub_not_implemented,        // 8: iohid_stop
    mouse_create,                // 9: mouse_create
    keyboard_create,             // 10: keyboard_create
    device_remove,               // 11: device_remove
    device_start,                // 12: device_start
    device_get_report_descriptor,// 13: device_get_report_descriptor
    device_set_output_report,    // 14: device_set_output_report
    device_get_feature_report,   // 15: device_get_feature_report
    device_set_feature_report,   // 16: device_set_feature_report
];
