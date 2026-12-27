//! `#![no_std]` Rust ELF replacement for Wine's `x86_64-unix/wineusb.so`.
//!
//! Lazily `dlopen`s `libusb-1.0.so.0` only inside `usb_init` so `DT_NEEDED`
//! stays strictly `{"libc.so.6"}`. Matches the 6-entry `__wine_unix_call_funcs`
//! ABI of `dlls/wineusb.sys/unixlib.c` (no WoW64 table).

#![no_std]

#[path = "../common/dlopen.rs"]
mod dlopen;
#[path = "../common/runtime.rs"]
mod runtime;

use core::ffi::{CStr, c_int, c_void};
use core::mem::{offset_of, size_of};
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};
use dlopen::LibHandle;
use runtime::{
    NtStatus, SpinLock, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_NOT_IMPLEMENTED,
    STATUS_SUCCESS, UnixlibEntry,
};

const STATUS_PENDING: NtStatus = 0x0000_0103;
const STATUS_UNSUCCESSFUL: NtStatus = 0xC000_0001;

const USBD_STATUS_SUCCESS: u32 = 0x0000_0000;
const USBD_STATUS_ENDPOINT_HALTED: u32 = 0xC000_0030;
const USBD_STATUS_TIMEOUT: u32 = 0xC000_6000;
const USBD_STATUS_DEVICE_GONE: u32 = 0xC000_7000;
const USBD_STATUS_CANCELED: u32 = 0xC001_0000;
const USBD_STATUS_REQUEST_FAILED: u32 = 0x8000_0500;
const USBD_STATUS_INVALID_PIPE_HANDLE: u32 = 0x8000_0600;

const URB_FUNCTION_SELECT_CONFIGURATION: u16 = 0x0000;
const URB_FUNCTION_BULK_OR_INTERRUPT_TRANSFER: u16 = 0x0009;
const URB_FUNCTION_GET_DESCRIPTOR_FROM_DEVICE: u16 = 0x000B;
const URB_FUNCTION_VENDOR_DEVICE: u16 = 0x0017;
const URB_FUNCTION_VENDOR_INTERFACE: u16 = 0x0018;
const URB_FUNCTION_VENDOR_ENDPOINT: u16 = 0x0019;
const URB_FUNCTION_SYNC_RESET_PIPE_AND_CLEAR_STALL: u16 = 0x001E;

const USBD_TRANSFER_DIRECTION_IN: u32 = 1;
const USBD_PIPE_TYPE_BULK: i32 = 2;
const USBD_PIPE_TYPE_INTERRUPT: i32 = 3;

const LIBUSB_SONAME: &CStr = c"libusb-1.0.so.0";
const LIBUSB_HOTPLUG_EVENT_DEVICE_ARRIVED: c_int = 1;
const LIBUSB_HOTPLUG_EVENT_DEVICE_LEFT: c_int = 2;
const LIBUSB_HOTPLUG_ENUMERATE: c_int = 1;
const LIBUSB_HOTPLUG_MATCH_ANY: c_int = -1;

const LIBUSB_TRANSFER_FREE_BUFFER: u8 = 2;
const LIBUSB_TRANSFER_FREE_TRANSFER: u8 = 4;
const LIBUSB_TRANSFER_TYPE_CONTROL: u8 = 0;
const LIBUSB_TRANSFER_TYPE_BULK: u8 = 2;
const LIBUSB_TRANSFER_TYPE_INTERRUPT: u8 = 3;

const LIBUSB_TRANSFER_COMPLETED: c_int = 0;
const LIBUSB_TRANSFER_ERROR: c_int = 1;
const LIBUSB_TRANSFER_TIMED_OUT: c_int = 2;
const LIBUSB_TRANSFER_CANCELLED: c_int = 3;
const LIBUSB_TRANSFER_STALL: c_int = 4;
const LIBUSB_TRANSFER_NO_DEVICE: c_int = 5;

const LIBUSB_ENDPOINT_IN: u8 = 0x80;
const LIBUSB_REQUEST_TYPE_STANDARD: u8 = 0x00;
const LIBUSB_REQUEST_TYPE_VENDOR: u8 = 0x40;
const LIBUSB_RECIPIENT_DEVICE: u8 = 0x00;
const LIBUSB_RECIPIENT_INTERFACE: u8 = 0x01;
const LIBUSB_RECIPIENT_ENDPOINT: u8 = 0x02;
const LIBUSB_REQUEST_GET_DESCRIPTOR: u8 = 0x06;
const LIBUSB_CONTROL_SETUP_SIZE: usize = 8;

const USB_EVENT_ADD_DEVICE: u32 = 0;
const USB_EVENT_REMOVE_DEVICE: u32 = 1;
const USB_EVENT_TRANSFER_COMPLETE: u32 = 2;

// Verified against Wine include/ddk/wdm.h and include/ddk/usb.h via clang.
const IRP_OFF_DRIVER_CONTEXT0: usize = 120;
const IRP_OFF_CURRENT_STACK_LOCATION: usize = 184;
const IO_STACK_OFF_ARG1: usize = 8;

const URB_OFF_FUNCTION: usize = 2;
const URB_OFF_STATUS: usize = 4;
const URB_PIPE_REQ_OFF_PIPE_HANDLE: usize = 24;
const URB_SEL_CFG_OFF_NUM_PIPES: usize = 56;
const URB_SEL_CFG_OFF_PIPES: usize = 64;
const USBD_PIPE_INFO_SIZE: usize = 24;
const USBD_PIPE_INFO_OFF_EP_ADDR: usize = 2;
const USBD_PIPE_INFO_OFF_PIPE_TYPE: usize = 4;
const USBD_PIPE_INFO_OFF_PIPE_HANDLE: usize = 8;

const URB_BULK_OFF_PIPE_HANDLE: usize = 24;
const URB_BULK_OFF_LEN: usize = 36;

const URB_DESC_OFF_LEN: usize = 36;
const URB_DESC_OFF_INDEX: usize = 130;
const URB_DESC_OFF_TYPE: usize = 131;
const URB_DESC_OFF_LANG: usize = 132;

const URB_VEND_OFF_FLAGS: usize = 32;
const URB_VEND_OFF_LEN: usize = 36;
const URB_VEND_OFF_REQUEST: usize = 129;
const URB_VEND_OFF_VALUE: usize = 130;
const URB_VEND_OFF_INDEX: usize = 132;

unsafe extern "C" {
    fn calloc(nmemb: usize, size: usize) -> *mut c_void;
    fn malloc(size: usize) -> *mut c_void;
    fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
    fn free(ptr: *mut c_void);
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UsbAddDeviceEvent {
    device: *mut UnixDevice,
    vendor: u16,
    product: u16,
    revision: u16,
    usbver: u16,
    class: u8,
    subclass: u8,
    protocol: u8,
    busnum: u8,
    portnum: u8,
    interface: u8,
    interface_index: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
union UsbEventData {
    added_device: UsbAddDeviceEvent,
    removed_device: *mut UnixDevice,
    completed_irp: *mut u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UsbEvent {
    event_type: u32,
    u: UsbEventData,
}

#[repr(C)]
struct UsbMainLoopParams {
    event: *mut UsbEvent,
}

#[repr(C)]
struct UsbSubmitUrbParams {
    device: *mut UnixDevice,
    irp: *mut u8,
    transfer_buffer: *mut u8,
}

#[repr(C)]
struct UsbCancelTransferParams {
    transfer: *mut LibusbTransfer,
}

#[repr(C)]
struct UsbDestroyDeviceParams {
    device: *mut UnixDevice,
}

#[repr(C)]
struct UnixDevice {
    prev: *mut UnixDevice,
    next: *mut UnixDevice,
    handle: *mut c_void,
    parent: *mut UnixDevice,
    refcount: u32,
}

#[repr(C)]
struct LibusbDeviceDescriptor {
    b_length: u8,
    b_descriptor_type: u8,
    bcd_usb: u16,
    b_device_class: u8,
    b_device_sub_class: u8,
    b_device_protocol: u8,
    b_max_packet_size0: u8,
    id_vendor: u16,
    id_product: u16,
    bcd_device: u16,
    i_manufacturer: u8,
    i_product: u8,
    i_serial_number: u8,
    b_num_configurations: u8,
}

#[repr(C)]
struct LibusbInterfaceDescriptor {
    b_length: u8,
    b_descriptor_type: u8,
    b_interface_number: u8,
    b_alternate_setting: u8,
    b_num_endpoints: u8,
    b_interface_class: u8,
    b_interface_sub_class: u8,
    b_interface_protocol: u8,
    i_interface: u8,
    endpoint: *const c_void,
    extra: *const u8,
    extra_length: c_int,
}

#[repr(C)]
struct LibusbInterface {
    altsetting: *const LibusbInterfaceDescriptor,
    num_altsetting: c_int,
}

#[repr(C)]
struct LibusbConfigDescriptor {
    b_length: u8,
    b_descriptor_type: u8,
    w_total_length: u16,
    b_num_interfaces: u8,
    b_configuration_value: u8,
    i_configuration: u8,
    bm_attributes: u8,
    max_power: u8,
    interface: *const LibusbInterface,
    extra: *const u8,
    extra_length: c_int,
}

type LibusbTransferCb = unsafe extern "C" fn(*mut LibusbTransfer);
type LibusbHotplugCb = unsafe extern "C" fn(*mut c_void, *mut c_void, c_int, *mut c_void) -> c_int;

#[repr(C)]
struct LibusbTransfer {
    dev_handle: *mut c_void,
    flags: u8,
    endpoint: u8,
    transfer_type: u8,
    timeout: u32,
    status: c_int,
    length: c_int,
    actual_length: c_int,
    callback: Option<LibusbTransferCb>,
    user_data: *mut c_void,
    buffer: *mut u8,
    num_iso_packets: c_int,
    iso_packet_desc: [u8; 0],
}

#[repr(C)]
struct TransferCtx {
    irp: *mut u8,
    transfer_buffer: *mut u8,
}

const _: () = {
    assert!(size_of::<UsbEvent>() == 32);
    assert!(offset_of!(UsbEvent, u) == 8);
    assert!(offset_of!(UsbAddDeviceEvent, interface) == 21);
    assert!(offset_of!(UsbAddDeviceEvent, interface_index) == 22);
    assert!(size_of::<LibusbDeviceDescriptor>() == 18);
    assert!(size_of::<LibusbConfigDescriptor>() == 40);
    assert!(size_of::<LibusbInterface>() == 16);
    assert!(size_of::<LibusbInterfaceDescriptor>() == 40);
    assert!(size_of::<LibusbTransfer>() == 64);
    assert!(offset_of!(LibusbTransfer, buffer) == 48);
    assert!(offset_of!(LibusbTransfer, callback) == 32);
};

#[derive(Clone, Copy)]
struct LibusbFns {
    init: unsafe extern "C" fn(*mut *mut c_void) -> c_int,
    exit: unsafe extern "C" fn(*mut c_void),
    hotplug_register: unsafe extern "C" fn(
        *mut c_void,
        c_int,
        c_int,
        c_int,
        c_int,
        c_int,
        LibusbHotplugCb,
        *mut c_void,
        *mut c_int,
    ) -> c_int,
    hotplug_deregister: unsafe extern "C" fn(*mut c_void, c_int),
    handle_events: unsafe extern "C" fn(*mut c_void) -> c_int,
    interrupt_event_handler: unsafe extern "C" fn(*mut c_void),
    get_device_descriptor: unsafe extern "C" fn(*mut c_void, *mut LibusbDeviceDescriptor) -> c_int,
    get_active_config_descriptor:
        unsafe extern "C" fn(*mut c_void, *mut *mut LibusbConfigDescriptor) -> c_int,
    free_config_descriptor: unsafe extern "C" fn(*mut LibusbConfigDescriptor),
    open: unsafe extern "C" fn(*mut c_void, *mut *mut c_void) -> c_int,
    close: unsafe extern "C" fn(*mut c_void),
    get_device: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    get_bus_number: unsafe extern "C" fn(*mut c_void) -> u8,
    get_port_number: unsafe extern "C" fn(*mut c_void) -> u8,
    clear_halt: unsafe extern "C" fn(*mut c_void, u8) -> c_int,
    alloc_transfer: unsafe extern "C" fn(c_int) -> *mut LibusbTransfer,
    free_transfer: unsafe extern "C" fn(*mut LibusbTransfer),
    submit_transfer: unsafe extern "C" fn(*mut LibusbTransfer) -> c_int,
    cancel_transfer: unsafe extern "C" fn(*mut LibusbTransfer) -> c_int,
}

static EXIT_LOCK: SpinLock = SpinLock::new();
static API_LOCK: SpinLock = SpinLock::new();
static DEVICE_LOCK: SpinLock = SpinLock::new();
static EVENT_LOCK: SpinLock = SpinLock::new();
static THREAD_SHUTDOWN: AtomicBool = AtomicBool::new(false);

static mut LIBUSB_HANDLE: Option<LibHandle> = None;
static mut LIBUSB_FNS: Option<LibusbFns> = None;
static mut HOTPLUG_CB_HANDLE: c_int = 0;
static mut HOTPLUG_REGISTERED: bool = false;

static mut DEVICE_HEAD: *mut UnixDevice = ptr::null_mut();
static mut DEVICE_TAIL: *mut UnixDevice = ptr::null_mut();

static mut USB_EVENTS: *mut UsbEvent = ptr::null_mut();
static mut USB_EVENT_COUNT: usize = 0;
static mut USB_EVENTS_CAP: usize = 0;

#[inline]
unsafe fn get_fns() -> Option<LibusbFns> {
    API_LOCK.lock();
    let fns = unsafe { LIBUSB_FNS };
    API_LOCK.unlock();
    fns
}

unsafe fn load_libusb() -> Option<(LibHandle, LibusbFns)> {
    let lib = dlopen::load_local(LIBUSB_SONAME)?;
    let (
        Some(init),
        Some(exit),
        Some(hotplug_register),
        Some(hotplug_deregister),
        Some(handle_events),
        Some(interrupt_event_handler),
        Some(get_device_descriptor),
        Some(get_active_config_descriptor),
        Some(free_config_descriptor),
        Some(open),
        Some(close),
        Some(get_device),
        Some(get_bus_number),
        Some(get_port_number),
        Some(clear_halt),
        Some(alloc_transfer),
        Some(free_transfer),
        Some(submit_transfer),
        Some(cancel_transfer),
    ) = (
        dlopen::sym(lib, c"libusb_init"),
        dlopen::sym(lib, c"libusb_exit"),
        dlopen::sym(lib, c"libusb_hotplug_register_callback"),
        dlopen::sym(lib, c"libusb_hotplug_deregister_callback"),
        dlopen::sym(lib, c"libusb_handle_events"),
        dlopen::sym(lib, c"libusb_interrupt_event_handler"),
        dlopen::sym(lib, c"libusb_get_device_descriptor"),
        dlopen::sym(lib, c"libusb_get_active_config_descriptor"),
        dlopen::sym(lib, c"libusb_free_config_descriptor"),
        dlopen::sym(lib, c"libusb_open"),
        dlopen::sym(lib, c"libusb_close"),
        dlopen::sym(lib, c"libusb_get_device"),
        dlopen::sym(lib, c"libusb_get_bus_number"),
        dlopen::sym(lib, c"libusb_get_port_number"),
        dlopen::sym(lib, c"libusb_clear_halt"),
        dlopen::sym(lib, c"libusb_alloc_transfer"),
        dlopen::sym(lib, c"libusb_free_transfer"),
        dlopen::sym(lib, c"libusb_submit_transfer"),
        dlopen::sym(lib, c"libusb_cancel_transfer"),
    )
    else {
        dlopen::close(lib);
        return None;
    };

    Some((
        lib,
        LibusbFns {
            init,
            exit,
            hotplug_register,
            hotplug_deregister,
            handle_events,
            interrupt_event_handler,
            get_device_descriptor,
            get_active_config_descriptor,
            free_config_descriptor,
            open,
            close,
            get_device,
            get_bus_number,
            get_port_number,
            clear_halt,
            alloc_transfer,
            free_transfer,
            submit_transfer,
            cancel_transfer,
        },
    ))
}

unsafe fn queue_event(event: UsbEvent) {
    EVENT_LOCK.lock();
    let count = unsafe { USB_EVENT_COUNT };
    let cap = unsafe { USB_EVENTS_CAP };
    if count >= cap {
        let new_cap = if cap < 4 { 4 } else { cap.saturating_mul(2) };
        let Some(bytes) = new_cap.checked_mul(size_of::<UsbEvent>()) else {
            EVENT_LOCK.unlock();
            return;
        };
        let new_ptr = unsafe { realloc(USB_EVENTS as *mut c_void, bytes) as *mut UsbEvent };
        if new_ptr.is_null() {
            EVENT_LOCK.unlock();
            return;
        }
        unsafe {
            USB_EVENTS = new_ptr;
            USB_EVENTS_CAP = new_cap;
        }
    }
    unsafe {
        *USB_EVENTS.add(count) = event;
        USB_EVENT_COUNT = count + 1;
    }
    EVENT_LOCK.unlock();
}

unsafe fn pop_event(out: *mut UsbEvent) -> bool {
    EVENT_LOCK.lock();
    let count = unsafe { USB_EVENT_COUNT };
    if count == 0 {
        EVENT_LOCK.unlock();
        return false;
    }
    unsafe {
        *out = *USB_EVENTS;
        let rem = count - 1;
        if rem > 0 {
            ptr::copy(USB_EVENTS.add(1), USB_EVENTS, rem);
        }
        USB_EVENT_COUNT = rem;
    }
    EVENT_LOCK.unlock();
    true
}

unsafe fn list_push_tail(dev: *mut UnixDevice) {
    unsafe {
        (*dev).prev = DEVICE_TAIL;
        (*dev).next = ptr::null_mut();
        if !DEVICE_TAIL.is_null() {
            (*DEVICE_TAIL).next = dev;
        } else {
            DEVICE_HEAD = dev;
        }
        DEVICE_TAIL = dev;
    }
}

unsafe fn list_remove(dev: *mut UnixDevice) {
    unsafe {
        let prev = (*dev).prev;
        let next = (*dev).next;
        if !prev.is_null() {
            (*prev).next = next;
        } else {
            DEVICE_HEAD = next;
        }
        if !next.is_null() {
            (*next).prev = prev;
        } else {
            DEVICE_TAIL = prev;
        }
        (*dev).prev = ptr::null_mut();
        (*dev).next = ptr::null_mut();
    }
}

unsafe fn add_usb_device(fns: &LibusbFns, dev: *mut c_void) {
    let mut desc = unsafe { core::mem::zeroed::<LibusbDeviceDescriptor>() };
    if unsafe { (fns.get_device_descriptor)(dev, &raw mut desc) } != 0 {
        return;
    }

    let unix_dev = unsafe { calloc(1, size_of::<UnixDevice>()) as *mut UnixDevice };
    if unix_dev.is_null() {
        return;
    }
    if unsafe { (fns.open)(dev, &raw mut (*unix_dev).handle) } != 0 {
        unsafe { free(unix_dev as *mut c_void) };
        return;
    }
    unsafe { (*unix_dev).refcount = 1 };

    DEVICE_LOCK.lock();
    unsafe { list_push_tail(unix_dev) };
    DEVICE_LOCK.unlock();

    let mut add = UsbAddDeviceEvent {
        device: unix_dev,
        vendor: desc.id_vendor,
        product: desc.id_product,
        revision: desc.bcd_device,
        usbver: desc.bcd_usb,
        class: desc.b_device_class,
        subclass: desc.b_device_sub_class,
        protocol: desc.b_device_protocol,
        busnum: unsafe { (fns.get_bus_number)(dev) },
        portnum: unsafe { (fns.get_port_number)(dev) },
        interface: 0,
        interface_index: -1,
    };

    let mut cfg: *mut LibusbConfigDescriptor = ptr::null_mut();
    if unsafe { (fns.get_active_config_descriptor)(dev, &raw mut cfg) } == 0 && !cfg.is_null() {
        let cfg_ref = unsafe { &*cfg };
        if cfg_ref.b_num_interfaces == 1 && !cfg_ref.interface.is_null() {
            let iface = unsafe { &*cfg_ref.interface };
            if iface.num_altsetting > 0 && !iface.altsetting.is_null() {
                let idesc = unsafe { &*iface.altsetting };
                add.class = idesc.b_interface_class;
                add.subclass = idesc.b_interface_sub_class;
                add.protocol = idesc.b_interface_protocol;
                add.interface_index = idesc.b_interface_number as i16;
            }
        }
        unsafe {
            queue_event(UsbEvent {
                event_type: USB_EVENT_ADD_DEVICE,
                u: UsbEventData { added_device: add },
            });
        }
        if cfg_ref.b_num_interfaces > 1 && !cfg_ref.interface.is_null() {
            for i in 0..(cfg_ref.b_num_interfaces as usize) {
                let iface = unsafe { &*cfg_ref.interface.add(i) };
                if iface.num_altsetting <= 0 || iface.altsetting.is_null() {
                    continue;
                }
                let idesc = unsafe { &*iface.altsetting };
                let unix_iface = unsafe { calloc(1, size_of::<UnixDevice>()) as *mut UnixDevice };
                if unix_iface.is_null() {
                    break;
                }
                DEVICE_LOCK.lock();
                unsafe {
                    (*unix_dev).refcount += 1;
                    (*unix_iface).refcount = 1;
                    (*unix_iface).handle = (*unix_dev).handle;
                    (*unix_iface).parent = unix_dev;
                    list_push_tail(unix_iface);
                }
                DEVICE_LOCK.unlock();

                add.device = unix_iface;
                add.class = idesc.b_interface_class;
                add.subclass = idesc.b_interface_sub_class;
                add.protocol = idesc.b_interface_protocol;
                add.interface = 1;
                add.interface_index = idesc.b_interface_number as i16;
                unsafe {
                    queue_event(UsbEvent {
                        event_type: USB_EVENT_ADD_DEVICE,
                        u: UsbEventData { added_device: add },
                    });
                }
            }
        }
        unsafe { (fns.free_config_descriptor)(cfg) };
    } else {
        unsafe {
            queue_event(UsbEvent {
                event_type: USB_EVENT_ADD_DEVICE,
                u: UsbEventData { added_device: add },
            });
        }
    }
}

unsafe fn remove_usb_device(fns: &LibusbFns, dev: *mut c_void) {
    DEVICE_LOCK.lock();
    let mut cur = unsafe { DEVICE_HEAD };
    while !cur.is_null() {
        let handle = unsafe { (*cur).handle };
        let next = unsafe { (*cur).next };
        if unsafe { (fns.get_device)(handle) } == dev {
            unsafe {
                queue_event(UsbEvent {
                    event_type: USB_EVENT_REMOVE_DEVICE,
                    u: UsbEventData {
                        removed_device: cur,
                    },
                });
            }
        }
        cur = next;
    }
    DEVICE_LOCK.unlock();
}

unsafe extern "C" fn hotplug_cb(
    _ctx: *mut c_void,
    dev: *mut c_void,
    event: c_int,
    _user_data: *mut c_void,
) -> c_int {
    let Some(fns) = (unsafe { get_fns() }) else {
        return 0;
    };
    if event == LIBUSB_HOTPLUG_EVENT_DEVICE_ARRIVED {
        unsafe { add_usb_device(&fns, dev) };
    } else if event == LIBUSB_HOTPLUG_EVENT_DEVICE_LEFT {
        unsafe { remove_usb_device(&fns, dev) };
    }
    0
}

#[inline]
fn usbd_status_from_libusb(status: c_int) -> u32 {
    match status {
        LIBUSB_TRANSFER_CANCELLED => USBD_STATUS_CANCELED,
        LIBUSB_TRANSFER_COMPLETED => USBD_STATUS_SUCCESS,
        LIBUSB_TRANSFER_NO_DEVICE => USBD_STATUS_DEVICE_GONE,
        LIBUSB_TRANSFER_STALL => USBD_STATUS_ENDPOINT_HALTED,
        LIBUSB_TRANSFER_TIMED_OUT => USBD_STATUS_TIMEOUT,
        LIBUSB_TRANSFER_ERROR | _ => USBD_STATUS_REQUEST_FAILED,
    }
}

#[inline]
unsafe fn read_irp_urb(irp: *mut u8) -> *mut u8 {
    let stack = unsafe { ptr::read_unaligned(irp.add(IRP_OFF_CURRENT_STACK_LOCATION) as *const *mut u8) };
    unsafe { ptr::read_unaligned(stack.add(IO_STACK_OFF_ARG1) as *const *mut u8) }
}

unsafe extern "C" fn transfer_cb(transfer: *mut LibusbTransfer) {
    let ctx_ptr = unsafe { (*transfer).user_data as *mut TransferCtx };
    if ctx_ptr.is_null() {
        return;
    }
    let irp = unsafe { (*ctx_ptr).irp };
    let transfer_buf = unsafe { (*ctx_ptr).transfer_buffer };
    unsafe { free(ctx_ptr as *mut c_void) };

    let urb = unsafe { read_irp_urb(irp) };
    let status = unsafe { (*transfer).status };
    let actual_len = unsafe { (*transfer).actual_length };
    let func = unsafe { ptr::read_unaligned(urb.add(URB_OFF_FUNCTION) as *const u16) };
    unsafe {
        ptr::write_unaligned(
            urb.add(URB_OFF_STATUS) as *mut u32,
            usbd_status_from_libusb(status),
        );
    }

    if status == LIBUSB_TRANSFER_COMPLETED && actual_len >= 0 {
        let len_u32 = actual_len as u32;
        let len_usize = actual_len as usize;
        match func {
            URB_FUNCTION_BULK_OR_INTERRUPT_TRANSFER => unsafe {
                ptr::write_unaligned(urb.add(URB_BULK_OFF_LEN) as *mut u32, len_u32);
            },
            URB_FUNCTION_GET_DESCRIPTOR_FROM_DEVICE => unsafe {
                ptr::write_unaligned(urb.add(URB_DESC_OFF_LEN) as *mut u32, len_u32);
                if !transfer_buf.is_null() && !(*transfer).buffer.is_null() {
                    ptr::copy_nonoverlapping(
                        (*transfer).buffer.add(LIBUSB_CONTROL_SETUP_SIZE),
                        transfer_buf,
                        len_usize,
                    );
                }
            },
            URB_FUNCTION_VENDOR_DEVICE
            | URB_FUNCTION_VENDOR_INTERFACE
            | URB_FUNCTION_VENDOR_ENDPOINT => unsafe {
                let flags = ptr::read_unaligned(urb.add(URB_VEND_OFF_FLAGS) as *const u32);
                ptr::write_unaligned(urb.add(URB_VEND_OFF_LEN) as *mut u32, len_u32);
                if (flags & USBD_TRANSFER_DIRECTION_IN) != 0
                    && !transfer_buf.is_null()
                    && !(*transfer).buffer.is_null()
                {
                    ptr::copy_nonoverlapping(
                        (*transfer).buffer.add(LIBUSB_CONTROL_SETUP_SIZE),
                        transfer_buf,
                        len_usize,
                    );
                }
            },
            _ => {}
        }
    }

    unsafe {
        queue_event(UsbEvent {
            event_type: USB_EVENT_TRANSFER_COMPLETE,
            u: UsbEventData { completed_irp: irp },
        });
    }
}

#[inline]
fn fill_control_setup(buf: *mut u8, req_type: u8, req: u8, value: u16, index: u16, length: u16) {
    unsafe {
        *buf = req_type;
        *buf.add(1) = req;
        ptr::write_unaligned(buf.add(2) as *mut u16, value.to_le());
        ptr::write_unaligned(buf.add(4) as *mut u16, index.to_le());
        ptr::write_unaligned(buf.add(6) as *mut u16, length.to_le());
    }
}

#[inline]
fn make_pipe_handle(endpoint: u8, pipe_type: i32) -> usize {
    (endpoint as usize) | (((pipe_type as u8) as usize) << 8)
}

#[inline]
fn unpack_pipe_handle(handle: usize) -> (u8, i32) {
    ((handle & 0xFF) as u8, ((handle >> 8) & 0xFF) as i32)
}

unsafe fn close_all_root_handles(fns: &LibusbFns) {
    DEVICE_LOCK.lock();
    let mut cur = unsafe { DEVICE_HEAD };
    while !cur.is_null() {
        let next = unsafe { (*cur).next };
        let is_root = unsafe { (*cur).parent.is_null() };
        let handle = unsafe { ptr::replace(&raw mut (*cur).handle, ptr::null_mut()) };
        if is_root && !handle.is_null() {
            unsafe { (fns.close)(handle) };
        }
        cur = next;
    }
    DEVICE_LOCK.unlock();
}

unsafe extern "C" fn usb_main_loop(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const UsbMainLoopParams) };
    if params.event.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = (unsafe { get_fns() }) else {
        return STATUS_UNSUCCESSFUL;
    };

    while !THREAD_SHUTDOWN.load(Ordering::Acquire) {
        if unsafe { pop_event(params.event) } {
            return STATUS_PENDING;
        }
        let _ = unsafe { (fns.handle_events)(ptr::null_mut()) };
    }

    EXIT_LOCK.lock();
    // Close and null remaining root handles before libusb_exit while leaving the
    // UnixDevice structs alive so Wine's post-exit usb_destroy_device can unlink
    // and free them without double-closing or leaking.
    unsafe { close_all_root_handles(&fns) };
    unsafe { (fns.exit)(ptr::null_mut()) };

    EVENT_LOCK.lock();
    unsafe {
        if !USB_EVENTS.is_null() {
            free(USB_EVENTS as *mut c_void);
            USB_EVENTS = ptr::null_mut();
        }
        USB_EVENT_COUNT = 0;
        USB_EVENTS_CAP = 0;
    }
    EVENT_LOCK.unlock();

    API_LOCK.lock();
    let lib = unsafe { ptr::replace(&raw mut LIBUSB_HANDLE, None) };
    unsafe {
        LIBUSB_FNS = None;
        HOTPLUG_REGISTERED = false;
        THREAD_SHUTDOWN.store(false, Ordering::Release);
    }
    API_LOCK.unlock();
    if let Some(h) = lib {
        dlopen::close(h);
    }
    EXIT_LOCK.unlock();
    STATUS_SUCCESS
}

unsafe extern "C" fn usb_init(_args: *mut c_void) -> NtStatus {
    EXIT_LOCK.lock();
    API_LOCK.lock();
    if unsafe { ptr::read(&raw const LIBUSB_FNS).is_some() } {
        API_LOCK.unlock();
        EXIT_LOCK.unlock();
        return STATUS_SUCCESS;
    }
    let Some((lib, fns)) = (unsafe { load_libusb() }) else {
        API_LOCK.unlock();
        EXIT_LOCK.unlock();
        return STATUS_UNSUCCESSFUL;
    };
    if unsafe { (fns.init)(ptr::null_mut()) } != 0 {
        dlopen::close(lib);
        API_LOCK.unlock();
        EXIT_LOCK.unlock();
        return STATUS_UNSUCCESSFUL;
    }
    unsafe {
        LIBUSB_HANDLE = Some(lib);
        LIBUSB_FNS = Some(fns);
        THREAD_SHUTDOWN.store(false, Ordering::Release);
    }
    API_LOCK.unlock();

    let mut cb_handle: c_int = 0;
    let ret = unsafe {
        (fns.hotplug_register)(
            ptr::null_mut(),
            LIBUSB_HOTPLUG_EVENT_DEVICE_ARRIVED | LIBUSB_HOTPLUG_EVENT_DEVICE_LEFT,
            LIBUSB_HOTPLUG_ENUMERATE,
            LIBUSB_HOTPLUG_MATCH_ANY,
            LIBUSB_HOTPLUG_MATCH_ANY,
            LIBUSB_HOTPLUG_MATCH_ANY,
            hotplug_cb,
            ptr::null_mut(),
            &raw mut cb_handle,
        )
    };
    if ret != 0 {
        unsafe { close_all_root_handles(&fns) };
        unsafe { (fns.exit)(ptr::null_mut()) };
        API_LOCK.lock();
        unsafe {
            LIBUSB_FNS = None;
            LIBUSB_HANDLE = None;
            HOTPLUG_REGISTERED = false;
            THREAD_SHUTDOWN.store(false, Ordering::Release);
        }
        API_LOCK.unlock();
        dlopen::close(lib);
        EXIT_LOCK.unlock();
        return STATUS_UNSUCCESSFUL;
    }

    API_LOCK.lock();
    unsafe {
        HOTPLUG_CB_HANDLE = cb_handle;
        HOTPLUG_REGISTERED = true;
    }
    API_LOCK.unlock();
    EXIT_LOCK.unlock();
    STATUS_SUCCESS
}

unsafe extern "C" fn usb_exit(_args: *mut c_void) -> NtStatus {
    EXIT_LOCK.lock();
    API_LOCK.lock();
    let Some(fns) = (unsafe { LIBUSB_FNS }) else {
        API_LOCK.unlock();
        EXIT_LOCK.unlock();
        return STATUS_SUCCESS;
    };
    let registered = unsafe { HOTPLUG_REGISTERED };
    let cb_handle = unsafe { HOTPLUG_CB_HANDLE };
    unsafe { HOTPLUG_REGISTERED = false };
    API_LOCK.unlock();

    if registered {
        unsafe { (fns.hotplug_deregister)(ptr::null_mut(), cb_handle) };
    }
    API_LOCK.lock();
    THREAD_SHUTDOWN.store(true, Ordering::Release);
    API_LOCK.unlock();
    unsafe { (fns.interrupt_event_handler)(ptr::null_mut()) };
    EXIT_LOCK.unlock();
    STATUS_SUCCESS
}

unsafe extern "C" fn usb_submit_urb(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const UsbSubmitUrbParams) };
    if params.device.is_null() || params.irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = (unsafe { get_fns() }) else {
        return STATUS_UNSUCCESSFUL;
    };

    let irp = params.irp;
    let urb = unsafe { read_irp_urb(irp) };
    if urb.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let handle = unsafe { (*params.device).handle };
    let func = unsafe { ptr::read_unaligned(urb.add(URB_OFF_FUNCTION) as *const u16) };

    match func {
        URB_FUNCTION_SYNC_RESET_PIPE_AND_CLEAR_STALL => {
            let pipe_h = unsafe { ptr::read_unaligned(urb.add(URB_PIPE_REQ_OFF_PIPE_HANDLE) as *const usize) };
            let (ep, _) = unpack_pipe_handle(pipe_h);
            let _ = unsafe { (fns.clear_halt)(handle, ep) };
            STATUS_SUCCESS
        }
        URB_FUNCTION_BULK_OR_INTERRUPT_TRANSFER => {
            let pipe_h = unsafe { ptr::read_unaligned(urb.add(URB_BULK_OFF_PIPE_HANDLE) as *const usize) };
            let len = unsafe { ptr::read_unaligned(urb.add(URB_BULK_OFF_LEN) as *const u32) };
            let (ep, pipe_type) = unpack_pipe_handle(pipe_h);
            let xfer_type = match pipe_type {
                USBD_PIPE_TYPE_BULK => LIBUSB_TRANSFER_TYPE_BULK,
                USBD_PIPE_TYPE_INTERRUPT => LIBUSB_TRANSFER_TYPE_INTERRUPT,
                _ => return USBD_STATUS_INVALID_PIPE_HANDLE,
            };
            let ctx = unsafe { calloc(1, size_of::<TransferCtx>()) as *mut TransferCtx };
            if ctx.is_null() {
                return STATUS_NO_MEMORY;
            }
            let xfer = unsafe { (fns.alloc_transfer)(0) };
            if xfer.is_null() {
                unsafe { free(ctx as *mut c_void) };
                return STATUS_NO_MEMORY;
            }
            unsafe {
                (*ctx).irp = irp;
                (*ctx).transfer_buffer = params.transfer_buffer;
                ptr::write_unaligned(irp.add(IRP_OFF_DRIVER_CONTEXT0) as *mut *mut LibusbTransfer, xfer);
                (*xfer).dev_handle = handle;
                (*xfer).endpoint = ep;
                (*xfer).transfer_type = xfer_type;
                (*xfer).timeout = 0;
                (*xfer).buffer = params.transfer_buffer;
                (*xfer).length = len as c_int;
                (*xfer).user_data = ctx as *mut c_void;
                (*xfer).callback = Some(transfer_cb);
                (*xfer).flags = LIBUSB_TRANSFER_FREE_TRANSFER;
                let _ = (fns.submit_transfer)(xfer);
            }
            STATUS_PENDING
        }
        URB_FUNCTION_GET_DESCRIPTOR_FROM_DEVICE => {
            let len = unsafe { ptr::read_unaligned(urb.add(URB_DESC_OFF_LEN) as *const u32) };
            let index = unsafe { *urb.add(URB_DESC_OFF_INDEX) };
            let desc_type = unsafe { *urb.add(URB_DESC_OFF_TYPE) };
            let lang = unsafe { ptr::read_unaligned(urb.add(URB_DESC_OFF_LANG) as *const u16) };
            let ctx = unsafe { calloc(1, size_of::<TransferCtx>()) as *mut TransferCtx };
            if ctx.is_null() {
                return STATUS_NO_MEMORY;
            }
            let xfer = unsafe { (fns.alloc_transfer)(0) };
            if xfer.is_null() {
                unsafe { free(ctx as *mut c_void) };
                return STATUS_NO_MEMORY;
            }
            let total = LIBUSB_CONTROL_SETUP_SIZE + len as usize;
            let buf = unsafe { malloc(total) as *mut u8 };
            if buf.is_null() {
                unsafe {
                    free(ctx as *mut c_void);
                    (fns.free_transfer)(xfer);
                }
                return STATUS_NO_MEMORY;
            }
            fill_control_setup(
                buf,
                LIBUSB_ENDPOINT_IN | LIBUSB_REQUEST_TYPE_STANDARD | LIBUSB_RECIPIENT_DEVICE,
                LIBUSB_REQUEST_GET_DESCRIPTOR,
                ((desc_type as u16) << 8) | (index as u16),
                lang,
                len as u16,
            );
            unsafe {
                (*ctx).irp = irp;
                (*ctx).transfer_buffer = params.transfer_buffer;
                ptr::write_unaligned(irp.add(IRP_OFF_DRIVER_CONTEXT0) as *mut *mut LibusbTransfer, xfer);
                (*xfer).dev_handle = handle;
                (*xfer).endpoint = 0;
                (*xfer).transfer_type = LIBUSB_TRANSFER_TYPE_CONTROL;
                (*xfer).timeout = 0;
                (*xfer).buffer = buf;
                (*xfer).length = total as c_int;
                (*xfer).user_data = ctx as *mut c_void;
                (*xfer).callback = Some(transfer_cb);
                (*xfer).flags = LIBUSB_TRANSFER_FREE_BUFFER | LIBUSB_TRANSFER_FREE_TRANSFER;
                let _ = (fns.submit_transfer)(xfer);
            }
            STATUS_PENDING
        }
        URB_FUNCTION_SELECT_CONFIGURATION => {
            let num_pipes = unsafe { ptr::read_unaligned(urb.add(URB_SEL_CFG_OFF_NUM_PIPES) as *const u32) };
            let pipes_base = unsafe { urb.add(URB_SEL_CFG_OFF_PIPES) };
            for i in 0..(num_pipes as usize) {
                let p = unsafe { pipes_base.add(i * USBD_PIPE_INFO_SIZE) };
                let ep = unsafe { *p.add(USBD_PIPE_INFO_OFF_EP_ADDR) };
                let ptype = unsafe { ptr::read_unaligned(p.add(USBD_PIPE_INFO_OFF_PIPE_TYPE) as *const i32) };
                unsafe {
                    ptr::write_unaligned(
                        p.add(USBD_PIPE_INFO_OFF_PIPE_HANDLE) as *mut usize,
                        make_pipe_handle(ep, ptype),
                    );
                }
            }
            STATUS_SUCCESS
        }
        URB_FUNCTION_VENDOR_DEVICE
        | URB_FUNCTION_VENDOR_INTERFACE
        | URB_FUNCTION_VENDOR_ENDPOINT => {
            let flags = unsafe { ptr::read_unaligned(urb.add(URB_VEND_OFF_FLAGS) as *const u32) };
            let len = unsafe { ptr::read_unaligned(urb.add(URB_VEND_OFF_LEN) as *const u32) };
            let req = unsafe { *urb.add(URB_VEND_OFF_REQUEST) };
            let val = unsafe { ptr::read_unaligned(urb.add(URB_VEND_OFF_VALUE) as *const u16) };
            let idx = unsafe { ptr::read_unaligned(urb.add(URB_VEND_OFF_INDEX) as *const u16) };
            let mut req_type = LIBUSB_REQUEST_TYPE_VENDOR
                | match func {
                    URB_FUNCTION_VENDOR_DEVICE => LIBUSB_RECIPIENT_DEVICE,
                    URB_FUNCTION_VENDOR_INTERFACE => LIBUSB_RECIPIENT_INTERFACE,
                    _ => LIBUSB_RECIPIENT_ENDPOINT,
                };
            if (flags & USBD_TRANSFER_DIRECTION_IN) != 0 {
                req_type |= LIBUSB_ENDPOINT_IN;
            }
            let ctx = unsafe { calloc(1, size_of::<TransferCtx>()) as *mut TransferCtx };
            if ctx.is_null() {
                return STATUS_NO_MEMORY;
            }
            let xfer = unsafe { (fns.alloc_transfer)(0) };
            if xfer.is_null() {
                unsafe { free(ctx as *mut c_void) };
                return STATUS_NO_MEMORY;
            }
            let total = LIBUSB_CONTROL_SETUP_SIZE + len as usize;
            let buf = unsafe { malloc(total) as *mut u8 };
            if buf.is_null() {
                unsafe {
                    free(ctx as *mut c_void);
                    (fns.free_transfer)(xfer);
                }
                return STATUS_NO_MEMORY;
            }
            fill_control_setup(buf, req_type, req, val, idx, len as u16);
            if (flags & USBD_TRANSFER_DIRECTION_IN) == 0 && !params.transfer_buffer.is_null() {
                unsafe {
                    ptr::copy_nonoverlapping(
                        params.transfer_buffer,
                        buf.add(LIBUSB_CONTROL_SETUP_SIZE),
                        len as usize,
                    );
                }
            }
            unsafe {
                (*ctx).irp = irp;
                (*ctx).transfer_buffer = params.transfer_buffer;
                ptr::write_unaligned(irp.add(IRP_OFF_DRIVER_CONTEXT0) as *mut *mut LibusbTransfer, xfer);
                (*xfer).dev_handle = handle;
                (*xfer).endpoint = 0;
                (*xfer).transfer_type = LIBUSB_TRANSFER_TYPE_CONTROL;
                (*xfer).timeout = 0;
                (*xfer).buffer = buf;
                (*xfer).length = total as c_int;
                (*xfer).user_data = ctx as *mut c_void;
                (*xfer).callback = Some(transfer_cb);
                (*xfer).flags = LIBUSB_TRANSFER_FREE_BUFFER | LIBUSB_TRANSFER_FREE_TRANSFER;
                let _ = (fns.submit_transfer)(xfer);
            }
            STATUS_PENDING
        }
        _ => STATUS_NOT_IMPLEMENTED,
    }
}

unsafe extern "C" fn usb_cancel_transfer(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const UsbCancelTransferParams) };
    if params.transfer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = (unsafe { get_fns() }) else {
        return STATUS_UNSUCCESSFUL;
    };
    let _ = unsafe { (fns.cancel_transfer)(params.transfer) };
    STATUS_SUCCESS
}

unsafe fn decref_device(fns: Option<LibusbFns>, mut dev: *mut UnixDevice) {
    while !dev.is_null() {
        DEVICE_LOCK.lock();
        let refcount = unsafe {
            (*dev).refcount = (*dev).refcount.saturating_sub(1);
            (*dev).refcount
        };
        if refcount > 0 {
            DEVICE_LOCK.unlock();
            return;
        }
        let parent = unsafe { (*dev).parent };
        let handle = unsafe { ptr::replace(&raw mut (*dev).handle, ptr::null_mut()) };
        unsafe { list_remove(dev) };
        if parent.is_null() && !handle.is_null() {
            if let Some(f) = fns {
                unsafe { (f.close)(handle) };
            }
        }
        DEVICE_LOCK.unlock();

        unsafe { free(dev as *mut c_void) };
        if parent.is_null() {
            return;
        }
        dev = parent;
    }
}

unsafe extern "C" fn usb_destroy_device(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const UsbDestroyDeviceParams) };
    if params.device.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let fns = unsafe { get_fns() };
    unsafe { decref_device(fns, params.device) };
    STATUS_SUCCESS
}

#[unsafe(no_mangle)]
pub static __wine_unix_call_funcs: [UnixlibEntry; 6] = [
    usb_main_loop,
    usb_init,
    usb_exit,
    usb_submit_urb,
    usb_cancel_transfer,
    usb_destroy_device,
];
