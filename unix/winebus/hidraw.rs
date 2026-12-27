//! Direct `/dev/hidraw*` backend for low-latency controller I/O without `libudev`.

use core::ffi::{c_char, c_int, c_void};
use core::ptr;

use crate::abi::{
    BUS_BLUETOOTH_LINUX, BUS_TYPE_BLUETOOTH, BUS_TYPE_UNKNOWN, BUS_TYPE_USB, BUS_USB_LINUX,
    DeviceDesc, HIDIOCGRAWINFO, HIDIOCGRDESC, HIDIOCGRDESCSIZE, HidXferPacket, HidrawDevInfo,
    HidrawReportDescriptor, IoStatusBlock, MAX_PATH, NtStatus, O_CLOEXEC, O_NONBLOCK, O_RDWR,
    STATUS_BUFFER_TOO_SMALL, STATUS_UNSUCCESSFUL, hidiocgfeature, hidiocgrawname, hidiocsfeature,
    ioctl, last_errno, open, read, write,
};
use crate::runtime::STATUS_SUCCESS;
use crate::uevent::{ascii_to_utf16, utf8_to_utf16};

/// Try opening `/dev/hidrawN` with `O_RDWR | O_NONBLOCK | O_CLOEXEC`.
/// Returns `Err(errno)` on failure (e.g. `EACCES`/`EPERM` on stock distros
/// without `steam-devices` rules) so the caller falls back seamlessly to `evdev`.
pub fn open_hidraw(devnode_z: *const c_char) -> Result<c_int, c_int> {
    let fd = unsafe { open(devnode_z, O_RDWR | O_NONBLOCK | O_CLOEXEC) };
    if fd >= 0 {
        Ok(fd)
    } else {
        Err(last_errno())
    }
}

pub fn populate_hidraw_desc(fd: c_int, desc: &mut DeviceDesc) {
    desc.is_hidraw = 1;
    let mut info = HidrawDevInfo::default();
    if unsafe { ioctl(fd, HIDIOCGRAWINFO, &raw mut info) } >= 0 {
        if desc.vid == 0 {
            desc.vid = (info.vendor as u16) as u32;
        }
        if desc.pid == 0 {
            desc.pid = (info.product as u16) as u32;
        }
        if desc.bus_type == BUS_TYPE_UNKNOWN {
            desc.bus_type = if info.bustype == BUS_BLUETOOTH_LINUX {
                BUS_TYPE_BLUETOOTH
            } else if info.bustype == BUS_USB_LINUX {
                BUS_TYPE_USB
            } else {
                BUS_TYPE_UNKNOWN
            };
        }
    }

    if desc.product[0] == 0 {
        let mut name = [0u8; MAX_PATH];
        let rc = unsafe { ioctl(fd, hidiocgrawname(MAX_PATH - 1), name.as_mut_ptr()) };
        if rc > 0 {
            let len = name.iter().position(|&b| b == 0).unwrap_or(MAX_PATH - 1);
            utf8_to_utf16(&name[..len], &mut desc.product);
        }
    }
    if desc.manufacturer[0] == 0 {
        ascii_to_utf16(b"hidraw", &mut desc.manufacturer);
    }
    if desc.serialnumber[0] == 0 {
        ascii_to_utf16(b"0000", &mut desc.serialnumber);
    }
}

pub fn get_report_descriptor(
    fd: c_int,
    buffer: *mut u8,
    length: u32,
    out_length: *mut u32,
) -> NtStatus {
    if out_length.is_null() {
        return crate::runtime::STATUS_INVALID_PARAMETER;
    }
    let mut rdesc = HidrawReportDescriptor {
        size: 0,
        value: [0; crate::abi::HIDRAW_MAX_DESCRIPTOR_SIZE],
    };
    if unsafe { ioctl(fd, HIDIOCGRDESCSIZE, &raw mut rdesc.size) } < 0 {
        return STATUS_UNSUCCESSFUL;
    }
    unsafe { *out_length = rdesc.size };
    if length < rdesc.size {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if rdesc.size == 0 {
        return STATUS_SUCCESS;
    }
    if buffer.is_null() {
        return crate::runtime::STATUS_INVALID_PARAMETER;
    }
    if unsafe { ioctl(fd, HIDIOCGRDESC, &raw mut rdesc) } < 0 {
        return STATUS_UNSUCCESSFUL;
    }
    let copy_len = (rdesc.size as usize).min(crate::abi::HIDRAW_MAX_DESCRIPTOR_SIZE);
    unsafe {
        ptr::copy_nonoverlapping(rdesc.value.as_ptr(), buffer, copy_len);
    }
    STATUS_SUCCESS
}

/// Zero-copy read directly into `out_buf` (typically `BusEvent.input_report.buffer`).
#[inline]
pub fn read_report_into(fd: c_int, out_buf: *mut u8, max_len: usize) -> isize {
    unsafe { read(fd, out_buf as *mut c_void, max_len) }
}

pub fn set_output_report(fd: c_int, packet: &HidXferPacket, io: &mut IoStatusBlock) {
    let length = packet.report_buffer_len as usize;
    if packet.report_buffer.is_null() {
        io.information = 0;
        io.status = STATUS_UNSUCCESSFUL as u64;
        return;
    }
    let count = if packet.report_id != 0 {
        unsafe { write(fd, packet.report_buffer as *const c_void, length) }
    } else if length >= 8192 {
        -1
    } else {
        let mut buf = [0u8; 8192];
        buf[0] = 0;
        unsafe {
            ptr::copy_nonoverlapping(packet.report_buffer, buf.as_mut_ptr().add(1), length);
            write(fd, buf.as_ptr() as *const c_void, length + 1)
        }
    };
    if count > 0 {
        io.information = count as usize;
        io.status = STATUS_SUCCESS as u64;
    } else {
        io.information = 0;
        io.status = STATUS_UNSUCCESSFUL as u64;
    }
}

pub fn get_feature_report(fd: c_int, packet: &HidXferPacket, io: &mut IoStatusBlock) {
    let length = packet.report_buffer_len as usize;
    if packet.report_buffer.is_null() || length == 0 || length >= 8192 {
        io.information = 0;
        io.status = STATUS_UNSUCCESSFUL as u64;
        return;
    }
    let count = if packet.report_id != 0 {
        unsafe { ioctl(fd, hidiocgfeature(length), packet.report_buffer) }
    } else {
        let mut buf = [0u8; 8192];
        buf[0] = 0;
        let rc = unsafe { ioctl(fd, hidiocgfeature(length + 1), buf.as_mut_ptr()) };
        if rc > 0 {
            let copy_len = ((rc as usize).saturating_sub(1)).min(length);
            unsafe {
                ptr::copy_nonoverlapping(buf.as_ptr().add(1), packet.report_buffer, copy_len);
            }
        }
        rc
    };
    if count > 0 {
        io.information = count as usize;
        io.status = STATUS_SUCCESS as u64;
    } else {
        io.information = 0;
        io.status = STATUS_UNSUCCESSFUL as u64;
    }
}

pub fn set_feature_report(fd: c_int, packet: &HidXferPacket, io: &mut IoStatusBlock) {
    let length = packet.report_buffer_len as usize;
    if packet.report_buffer.is_null() || length == 0 || length >= 8192 {
        io.information = 0;
        io.status = STATUS_UNSUCCESSFUL as u64;
        return;
    }
    let count = if packet.report_id != 0 {
        unsafe { ioctl(fd, hidiocsfeature(length), packet.report_buffer) }
    } else {
        let mut buf = [0u8; 8192];
        buf[0] = 0;
        unsafe {
            ptr::copy_nonoverlapping(packet.report_buffer, buf.as_mut_ptr().add(1), length);
            ioctl(fd, hidiocsfeature(length + 1), buf.as_mut_ptr())
        }
    };
    if count > 0 {
        io.information = count as usize;
        io.status = STATUS_SUCCESS as u64;
    } else {
        io.information = 0;
        io.status = STATUS_UNSUCCESSFUL as u64;
    }
}
