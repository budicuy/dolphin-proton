//! Faithful `#![no_std]` port of Wine's `dlls/hid/hidd.c`.

use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;

const ERROR_IO_PENDING: u32 = 997;

const IOCTL_HID_GET_COLLECTION_DESCRIPTOR: u32 = 0x000B_0193;
const IOCTL_HID_FLUSH_QUEUE: u32 = 0x000B_0197;
const IOCTL_HID_GET_FEATURE: u32 = 0x000B_0192;
const IOCTL_HID_SET_FEATURE: u32 = 0x000B_0191;
const IOCTL_GET_PHYSICAL_DESCRIPTOR: u32 = 0x000B_019A;
const IOCTL_GET_NUM_DEVICE_INPUT_BUFFERS: u32 = 0x000B_01A0;
const IOCTL_HID_GET_INPUT_REPORT: u32 = 0x000B_01A2;
const IOCTL_SET_NUM_DEVICE_INPUT_BUFFERS: u32 = 0x000B_01A4;
const IOCTL_HID_SET_OUTPUT_REPORT: u32 = 0x000B_0195;
const IOCTL_HID_GET_COLLECTION_INFORMATION: u32 = 0x000B_01A8;
const IOCTL_HID_GET_MANUFACTURER_STRING: u32 = 0x000B_01BA;
const IOCTL_HID_GET_PRODUCT_STRING: u32 = 0x000B_01BE;
const IOCTL_HID_GET_SERIALNUMBER_STRING: u32 = 0x000B_01C2;
const IOCTL_HID_GET_INDEXED_STRING: u32 = 0x000B_01E2;

#[repr(C)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

const GUID_DEVINTERFACE_HID: Guid = Guid {
    data1: 0x4D1E_55B2,
    data2: 0xF16F,
    data3: 0x11CF,
    data4: [0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30],
};

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    h_event: *mut c_void,
}

#[repr(C)]
struct HidCollectionInformation {
    descriptor_size: u32,
    polled: u8,
    reserved1: [u8; 1],
    vendor_id: u16,
    product_id: u16,
    version_number: u16,
}

#[repr(C)]
pub struct HidDAttributes {
    pub size: u32,
    pub vendor_id: u16,
    pub product_id: u16,
    pub version_number: u16,
}

const _: () = {
    assert!(size_of::<HidCollectionInformation>() == 12);
    assert!(size_of::<HidDAttributes>() == 12);
};

unsafe extern "system" {
    fn CreateEventW(
        attr: *mut c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> *mut c_void;
    fn DeviceIoControl(
        device: *mut c_void,
        code: u32,
        in_buf: *mut c_void,
        in_len: u32,
        out_buf: *mut c_void,
        out_len: u32,
        bytes_ret: *mut u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn GetOverlappedResult(
        file: *mut c_void,
        overlapped: *mut Overlapped,
        bytes_xfer: *mut u32,
        wait: i32,
    ) -> i32;
    fn CloseHandle(h: *mut c_void) -> i32;
    fn GetLastError() -> u32;
    fn GetProcessHeap() -> *mut c_void;
    fn HeapAlloc(heap: *mut c_void, flags: u32, size: usize) -> *mut u8;
    fn HeapFree(heap: *mut c_void, flags: u32, mem: *mut c_void) -> i32;
}

unsafe fn sync_ioctl(
    file: *mut c_void,
    code: u32,
    in_buf: *mut c_void,
    in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
) -> u8 {
    let mut ovl = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        h_event: unsafe { CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) },
    };
    let mut ret_len: u32 = 0;
    let mut ret = unsafe {
        DeviceIoControl(file, code, in_buf, in_len, out_buf, out_len, &mut ret_len, &mut ovl)
    };
    if ret == 0 && unsafe { GetLastError() } == ERROR_IO_PENDING {
        ret = unsafe { GetOverlappedResult(file, &mut ovl, &mut ret_len, 1) };
    }
    unsafe {
        let _ = CloseHandle(ovl.h_event);
    }
    u8::from(ret != 0)
}

#[unsafe(no_mangle)]
pub extern "system" fn HidD_FreePreparsedData(preparsed_data: *mut c_void) -> u8 {
    if !preparsed_data.is_null() {
        unsafe {
            let _ = HeapFree(GetProcessHeap(), 0, preparsed_data);
        }
    }
    1
}

/// # Safety
/// `attributes` must be valid for writing `HidDAttributes`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidD_GetAttributes(
    file: *mut c_void,
    attributes: *mut HidDAttributes,
) -> u8 {
    let mut info = HidCollectionInformation {
        descriptor_size: 0,
        polled: 0,
        reserved1: [0],
        vendor_id: 0,
        product_id: 0,
        version_number: 0,
    };
    let ret = unsafe {
        sync_ioctl(
            file,
            IOCTL_HID_GET_COLLECTION_INFORMATION,
            ptr::null_mut(),
            0,
            (&mut info as *mut HidCollectionInformation) as *mut c_void,
            size_of::<HidCollectionInformation>() as u32,
        )
    };
    if ret != 0 && !attributes.is_null() {
        unsafe {
            (*attributes).size = size_of::<HidDAttributes>() as u32;
            (*attributes).vendor_id = info.vendor_id;
            (*attributes).product_id = info.product_id;
            (*attributes).version_number = info.version_number;
        }
    }
    ret
}

#[unsafe(no_mangle)]
pub extern "system" fn HidD_GetFeature(
    file: *mut c_void,
    report_buf: *mut c_void,
    report_len: u32,
) -> u8 {
    unsafe { sync_ioctl(file, IOCTL_HID_GET_FEATURE, ptr::null_mut(), 0, report_buf, report_len) }
}

/// # Safety
/// `guid` must be valid for writing a `Guid`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidD_GetHidGuid(guid: *mut Guid) {
    if !guid.is_null() {
        unsafe { *guid = GUID_DEVINTERFACE_HID };
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn HidD_GetInputReport(
    file: *mut c_void,
    report_buf: *mut c_void,
    report_len: u32,
) -> u8 {
    unsafe {
        sync_ioctl(file, IOCTL_HID_GET_INPUT_REPORT, ptr::null_mut(), 0, report_buf, report_len)
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn HidD_GetManufacturerString(
    file: *mut c_void,
    buffer: *mut c_void,
    buffer_len: u32,
) -> u8 {
    unsafe {
        sync_ioctl(file, IOCTL_HID_GET_MANUFACTURER_STRING, ptr::null_mut(), 0, buffer, buffer_len)
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn HidD_GetNumInputBuffers(file: *mut c_void, num_buffer: *mut u32) -> u8 {
    unsafe {
        sync_ioctl(
            file,
            IOCTL_GET_NUM_DEVICE_INPUT_BUFFERS,
            ptr::null_mut(),
            0,
            num_buffer as *mut c_void,
            4,
        )
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn HidD_SetFeature(
    file: *mut c_void,
    report_buf: *mut c_void,
    report_len: u32,
) -> u8 {
    unsafe { sync_ioctl(file, IOCTL_HID_SET_FEATURE, report_buf, report_len, ptr::null_mut(), 0) }
}

#[unsafe(no_mangle)]
pub extern "system" fn HidD_SetNumInputBuffers(file: *mut c_void, mut num_buffer: u32) -> u8 {
    unsafe {
        sync_ioctl(
            file,
            IOCTL_SET_NUM_DEVICE_INPUT_BUFFERS,
            (&mut num_buffer as *mut u32) as *mut c_void,
            4,
            ptr::null_mut(),
            0,
        )
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn HidD_GetPhysicalDescriptor(
    file: *mut c_void,
    buffer: *mut c_void,
    buffer_len: u32,
) -> u8 {
    unsafe { sync_ioctl(file, IOCTL_GET_PHYSICAL_DESCRIPTOR, ptr::null_mut(), 0, buffer, buffer_len) }
}

#[unsafe(no_mangle)]
pub extern "system" fn HidD_GetProductString(
    file: *mut c_void,
    buffer: *mut c_void,
    buffer_len: u32,
) -> u8 {
    unsafe {
        sync_ioctl(file, IOCTL_HID_GET_PRODUCT_STRING, ptr::null_mut(), 0, buffer, buffer_len)
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn HidD_GetSerialNumberString(
    file: *mut c_void,
    buffer: *mut c_void,
    buffer_len: u32,
) -> u8 {
    unsafe {
        sync_ioctl(file, IOCTL_HID_GET_SERIALNUMBER_STRING, ptr::null_mut(), 0, buffer, buffer_len)
    }
}

/// # Safety
/// `preparsed_data` must be valid for writing one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidD_GetPreparsedData(
    file: *mut c_void,
    preparsed_data: *mut *mut c_void,
) -> u8 {
    let mut info = HidCollectionInformation {
        descriptor_size: 0,
        polled: 0,
        reserved1: [0],
        vendor_id: 0,
        product_id: 0,
        version_number: 0,
    };
    if unsafe {
        sync_ioctl(
            file,
            IOCTL_HID_GET_COLLECTION_INFORMATION,
            ptr::null_mut(),
            0,
            (&mut info as *mut HidCollectionInformation) as *mut c_void,
            size_of::<HidCollectionInformation>() as u32,
        )
    } == 0
    {
        return 0;
    }
    let heap = unsafe { GetProcessHeap() };
    let data = unsafe { HeapAlloc(heap, 0, info.descriptor_size as usize) } as *mut c_void;
    if data.is_null() {
        return 0;
    }
    if unsafe {
        sync_ioctl(
            file,
            IOCTL_HID_GET_COLLECTION_DESCRIPTOR,
            ptr::null_mut(),
            0,
            data,
            info.descriptor_size,
        )
    } == 0
    {
        unsafe {
            let _ = HeapFree(heap, 0, data);
        }
        return 0;
    }
    unsafe { *preparsed_data = data };
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn HidD_SetOutputReport(
    file: *mut c_void,
    report_buf: *mut c_void,
    report_len: u32,
) -> u8 {
    unsafe {
        sync_ioctl(file, IOCTL_HID_SET_OUTPUT_REPORT, report_buf, report_len, ptr::null_mut(), 0)
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn HidD_GetIndexedString(
    file: *mut c_void,
    mut index: u32,
    buffer: *mut c_void,
    length: u32,
) -> u8 {
    unsafe {
        sync_ioctl(
            file,
            IOCTL_HID_GET_INDEXED_STRING,
            (&mut index as *mut u32) as *mut c_void,
            4,
            buffer,
            length,
        )
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn HidD_FlushQueue(file: *mut c_void) -> u8 {
    unsafe { sync_ioctl(file, IOCTL_HID_FLUSH_QUEUE, ptr::null_mut(), 0, ptr::null_mut(), 0) }
}
