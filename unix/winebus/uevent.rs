//! Zero-`libudev` sysfs scanner (`/sys/class/{hidraw,input}`) and non-blocking
//! `NETLINK_KOBJECT_UEVENT` hotplug listener for `winebus.so`.

use core::ffi::{CStr, c_char, c_int, c_void};
use core::mem::size_of;

use crate::abi::{
    AF_NETLINK, BUS_BLUETOOTH_LINUX, BUS_TYPE_BLUETOOTH, BUS_TYPE_UNKNOWN, BUS_TYPE_USB,
    BUS_USB_LINUX, DIRENT_D_NAME_OFFSET, DeviceDesc, MAX_PATH, NETLINK_KOBJECT_UEVENT, O_CLOEXEC,
    O_RDONLY, RTMGRP_NONE_KOBJ_UEVENT, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK, SockAddrNl,
    UDEV_MONITOR_NETLINK_UDEV, bind, close, closedir, opendir, open, read, readdir, realpath,
    socket,
};
use crate::mappings::{extract_uevent_payload, is_numbered_name, parse_devname_base};
use crate::runtime::c_strlen;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Subsystem {
    Hidraw,
    Input,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UeventAction {
    Add,
    Remove,
    Change,
}

pub struct UeventMsg {
    pub action: UeventAction,
    pub subsystem: Subsystem,
    pub base_name: [u8; 64],
    pub base_len: usize,
    pub devnode: [u8; MAX_PATH],
    pub devnode_len: usize,
}

pub struct SysfsDeviceInfo {
    pub bus: u32,
    pub vid: u16,
    pub pid: u16,
    pub version: u16,
    pub input_index: i32,
    pub manufacturer: [u8; MAX_PATH],
    pub manufacturer_len: usize,
    pub product: [u8; MAX_PATH],
    pub product_len: usize,
    pub serial: [u8; MAX_PATH],
    pub serial_len: usize,
}

impl SysfsDeviceInfo {
    pub const fn new() -> Self {
        Self {
            bus: 0,
            vid: 0,
            pid: 0,
            version: 0,
            input_index: -1,
            manufacturer: [0; MAX_PATH],
            manufacturer_len: 0,
            product: [0; MAX_PATH],
            product_len: 0,
            serial: [0; MAX_PATH],
            serial_len: 0,
        }
    }

    pub fn apply_to_desc(&self, desc: &mut DeviceDesc) {
        if desc.vid == 0 && self.vid != 0 {
            desc.vid = self.vid as u32;
        }
        if desc.pid == 0 && self.pid != 0 {
            desc.pid = self.pid as u32;
        }
        if desc.version == 0 && self.version != 0 {
            desc.version = self.version as u32;
        }
        if desc.input == u32::MAX && self.input_index >= 0 {
            desc.input = self.input_index as u32;
        }
        if desc.bus_type == BUS_TYPE_UNKNOWN {
            desc.bus_type = if self.bus == BUS_BLUETOOTH_LINUX {
                BUS_TYPE_BLUETOOTH
            } else if self.bus == BUS_USB_LINUX {
                BUS_TYPE_USB
            } else {
                BUS_TYPE_UNKNOWN
            };
        }
        if desc.manufacturer[0] == 0 && self.manufacturer_len > 0 {
            utf8_to_utf16(&self.manufacturer[..self.manufacturer_len], &mut desc.manufacturer);
        }
        if desc.product[0] == 0 && self.product_len > 0 {
            utf8_to_utf16(&self.product[..self.product_len], &mut desc.product);
        }
        if desc.serialnumber[0] == 0 && self.serial_len > 0 {
            utf8_to_utf16(&self.serial[..self.serial_len], &mut desc.serialnumber);
        }
    }
}

pub fn ascii_to_utf16(src: &[u8], dst: &mut [u16; MAX_PATH]) {
    let n = src.len().min(MAX_PATH - 1);
    for (i, &b) in src[..n].iter().enumerate() {
        dst[i] = b as u16;
    }
    dst[n] = 0;
}

pub fn utf8_to_utf16(src: &[u8], dst: &mut [u16; MAX_PATH]) {
    let mut i = 0usize;
    let mut out = 0usize;
    let limit = MAX_PATH - 1;
    while i < src.len() && out < limit {
        let b0 = src[i];
        if b0 == 0 {
            break;
        }
        if b0 < 0x80 {
            dst[out] = b0 as u16;
            out += 1;
            i += 1;
        } else if (b0 & 0xE0) == 0xC0 && i + 1 < src.len() && (src[i + 1] & 0xC0) == 0x80 {
            let cp = (((b0 & 0x1F) as u32) << 6) | ((src[i + 1] & 0x3F) as u32);
            dst[out] = cp as u16;
            out += 1;
            i += 2;
        } else if (b0 & 0xF0) == 0xE0
            && i + 2 < src.len()
            && (src[i + 1] & 0xC0) == 0x80
            && (src[i + 2] & 0xC0) == 0x80
        {
            let cp = (((b0 & 0x0F) as u32) << 12)
                | (((src[i + 1] & 0x3F) as u32) << 6)
                | ((src[i + 2] & 0x3F) as u32);
            dst[out] = cp as u16;
            out += 1;
            i += 3;
        } else if (b0 & 0xF8) == 0xF0
            && i + 3 < src.len()
            && (src[i + 1] & 0xC0) == 0x80
            && (src[i + 2] & 0xC0) == 0x80
            && (src[i + 3] & 0xC0) == 0x80
        {
            let cp = (((b0 & 0x07) as u32) << 18)
                | (((src[i + 1] & 0x3F) as u32) << 12)
                | (((src[i + 2] & 0x3F) as u32) << 6)
                | ((src[i + 3] & 0x3F) as u32);
            if cp >= 0x10000 && out + 1 < limit {
                let adj = cp - 0x10000;
                dst[out] = (0xD800 + (adj >> 10)) as u16;
                dst[out + 1] = (0xDC00 + (adj & 0x3FF)) as u16;
                out += 2;
            }
            i += 4;
        } else {
            dst[out] = b'?' as u16;
            out += 1;
            i += 1;
        }
    }
    dst[out] = 0;
}

fn copy_c_path(dst: &mut [u8], parts: &[&[u8]]) -> Option<usize> {
    let mut off = 0usize;
    for part in parts {
        if off + part.len() >= dst.len() {
            return None;
        }
        dst[off..off + part.len()].copy_from_slice(part);
        off += part.len();
    }
    dst[off] = 0;
    Some(off)
}

pub fn build_devnode(sub: Subsystem, base: &[u8], dst: &mut [u8; MAX_PATH]) -> Option<usize> {
    let dir = match sub {
        Subsystem::Hidraw => b"/dev/".as_slice(),
        Subsystem::Input => b"/dev/input/".as_slice(),
    };
    copy_c_path(dst, &[dir, base])
}

/// Open a non-blocking `NETLINK_KOBJECT_UEVENT` multicast socket subscribed to
/// both `KERNEL` (1) and `UDEV` (2) groups so hotplugged devices get picked up
/// after `systemd-udevd` applies `uaccess` ACLs; falls back to group `1` if `1|2`
/// is rejected. Returns `-1` gracefully if netlink is restricted.
pub fn open_uevent_socket() -> c_int {
    let fd = unsafe {
        socket(
            AF_NETLINK as c_int,
            SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
            NETLINK_KOBJECT_UEVENT,
        )
    };
    if fd < 0 {
        return -1;
    }
    let addr_both = SockAddrNl {
        nl_family: AF_NETLINK,
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: RTMGRP_NONE_KOBJ_UEVENT | UDEV_MONITOR_NETLINK_UDEV,
    };
    let rc = unsafe {
        bind(
            fd,
            (&raw const addr_both) as *const c_void,
            size_of::<SockAddrNl>() as u32,
        )
    };
    if rc < 0 {
        let addr_kernel = SockAddrNl {
            nl_family: AF_NETLINK,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: RTMGRP_NONE_KOBJ_UEVENT,
        };
        let rc2 = unsafe {
            bind(
                fd,
                (&raw const addr_kernel) as *const c_void,
                size_of::<SockAddrNl>() as u32,
            )
        };
        if rc2 < 0 {
            unsafe { close(fd) };
            return -1;
        }
    }
    fd
}

/// Parse a raw kernel kobject uevent or `libudev` monitor datagram.
pub fn parse_uevent_message(buf: &[u8]) -> Option<UeventMsg> {
    let payload = extract_uevent_payload(buf)?;
    let mut action: Option<UeventAction> = None;
    let mut subsystem: Option<Subsystem> = None;
    let mut devname: &[u8] = &[];

    for part in payload.split(|&b| b == 0) {
        if part.is_empty() {
            continue;
        }
        if let Some(v) = part.strip_prefix(b"ACTION=") {
            action = match v {
                b"add" => Some(UeventAction::Add),
                b"remove" => Some(UeventAction::Remove),
                b"change" => Some(UeventAction::Change),
                _ => None,
            };
        } else if let Some(v) = part.strip_prefix(b"SUBSYSTEM=") {
            subsystem = match v {
                b"hidraw" => Some(Subsystem::Hidraw),
                b"input" => Some(Subsystem::Input),
                _ => return None,
            };
        } else if let Some(v) = part.strip_prefix(b"DEVNAME=") {
            devname = v;
        } else if action.is_none() {
            if part.starts_with(b"add@") {
                action = Some(UeventAction::Add);
            } else if part.starts_with(b"remove@") {
                action = Some(UeventAction::Remove);
            } else if part.starts_with(b"change@") {
                action = Some(UeventAction::Change);
            }
        }
    }

    let action = action?;
    let subsystem = subsystem?;
    let base = parse_devname_base(devname, subsystem == Subsystem::Hidraw)?;
    if base.len() >= 64 {
        return None;
    }

    let mut base_name = [0u8; 64];
    base_name[..base.len()].copy_from_slice(base);
    let mut devnode = [0u8; MAX_PATH];
    let devnode_len = build_devnode(subsystem, base, &mut devnode)?;

    Some(UeventMsg {
        action,
        subsystem,
        base_name,
        base_len: base.len(),
        devnode,
        devnode_len,
    })
}

fn parse_hex_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u32;
    for &b in bytes {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u32,
            b'a'..=b'f' => (b - b'a' + 10) as u32,
            b'A'..=b'F' => (b - b'A' + 10) as u32,
            _ => return None,
        };
        val = val.checked_shl(4)?.checked_add(d)?;
    }
    Some(val)
}

fn parse_dec_i32(bytes: &[u8]) -> Option<i32> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0i32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            break;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as i32)?;
    }
    Some(val)
}

fn copy_trimmed(src: &[u8], dst: &mut [u8; MAX_PATH]) -> usize {
    let mut end = src.len();
    while end > 0 && matches!(src[end - 1], b'\n' | b'\r' | b' ' | b'\t') {
        end -= 1;
    }
    let mut start = 0;
    while start < end && matches!(src[start], b' ' | b'\t') {
        start += 1;
    }
    let n = (end - start).min(MAX_PATH - 1);
    dst[..n].copy_from_slice(&src[start..start + n]);
    dst[n] = 0;
    n
}

fn find_input_index(val: &[u8]) -> Option<i32> {
    let pat = b"/input";
    let mut i = 0;
    while i + pat.len() < val.len() {
        if &val[i..i + pat.len()] == pat {
            return parse_dec_i32(&val[i + pat.len()..]);
        }
        i += 1;
    }
    None
}

fn read_small_file(path_z: *const c_char, buf: &mut [u8]) -> usize {
    let fd = unsafe { open(path_z, O_RDONLY | O_CLOEXEC) };
    if fd < 0 {
        return 0;
    }
    let mut total = 0usize;
    while total < buf.len() {
        let n = unsafe { read(fd, buf.as_mut_ptr().add(total) as *mut c_void, buf.len() - total) };
        if n <= 0 {
            break;
        }
        total += n as usize;
    }
    unsafe { close(fd) };
    total
}

fn parse_uevent_text(data: &[u8], info: &mut SysfsDeviceInfo) -> bool {
    let mut is_usb_device = false;
    for line in data.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        if line == b"DEVTYPE=usb_device" {
            is_usb_device = true;
        } else if let Some(v) = line.strip_prefix(b"HID_ID=") {
            if info.vid == 0 && info.pid == 0 {
                let mut it = v.split(|&b| b == b':');
                if let (Some(b), Some(vid), Some(pid)) = (it.next(), it.next(), it.next())
                    && let (Some(bv), Some(vv), Some(pv)) =
                        (parse_hex_u32(b), parse_hex_u32(vid), parse_hex_u32(pid))
                {
                    if info.bus == 0 {
                        info.bus = bv;
                    }
                    info.vid = vv as u16;
                    info.pid = pv as u16;
                }
            }
        } else if let Some(v) = line.strip_prefix(b"HID_NAME=") {
            if info.product_len == 0 {
                info.product_len = copy_trimmed(v, &mut info.product);
            }
        } else if let Some(v) = line.strip_prefix(b"HID_UNIQ=") {
            if info.serial_len == 0 {
                info.serial_len = copy_trimmed(v, &mut info.serial);
            }
        } else if let Some(v) = line
            .strip_prefix(b"HID_PHYS=")
            .or_else(|| line.strip_prefix(b"PHYS=\""))
        {
            if info.input_index < 0
                && let Some(idx) = find_input_index(v)
            {
                info.input_index = idx;
            }
        } else if let Some(v) = line.strip_prefix(b"PRODUCT=") {
            let mut it = v.split(|&b| b == b'/');
            let p0 = it.next();
            let p1 = it.next();
            let p2 = it.next();
            let p3 = it.next();
            match (p0, p1, p2, p3) {
                (Some(bus), Some(vid), Some(pid), Some(ver)) => {
                    if let (Some(bv), Some(vv), Some(pv), Some(verv)) = (
                        parse_hex_u32(bus),
                        parse_hex_u32(vid),
                        parse_hex_u32(pid),
                        parse_hex_u32(ver),
                    ) {
                        if info.bus == 0 {
                            info.bus = bv;
                        }
                        if info.vid == 0 {
                            info.vid = vv as u16;
                        }
                        if info.pid == 0 {
                            info.pid = pv as u16;
                        }
                        if info.version == 0 {
                            info.version = verv as u16;
                        }
                    }
                }
                (Some(vid), Some(pid), Some(ver), None) => {
                    if let (Some(vv), Some(pv), Some(verv)) =
                        (parse_hex_u32(vid), parse_hex_u32(pid), parse_hex_u32(ver))
                    {
                        if info.bus == 0 {
                            info.bus = BUS_USB_LINUX;
                        }
                        if info.vid == 0 {
                            info.vid = vv as u16;
                        }
                        if info.pid == 0 {
                            info.pid = pv as u16;
                        }
                        if info.version == 0 {
                            info.version = verv as u16;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    is_usb_device
}

fn read_attr_into(dir: &[u8], attr: &[u8], dst: &mut [u8; MAX_PATH]) -> usize {
    let mut path = [0u8; 4200];
    if copy_c_path(&mut path, &[dir, b"/", attr]).is_none() {
        return 0;
    }
    let mut tmp = [0u8; MAX_PATH];
    let n = read_small_file(path.as_ptr() as *const c_char, &mut tmp);
    if n == 0 {
        return 0;
    }
    copy_trimmed(&tmp[..n], dst)
}

/// Resolve `/sys/class/{hidraw,input}/<base>/device` and walk parent directories
/// to extract VID/PID/bus/input index/strings without `libudev`.
pub fn read_sysfs_device_info(sub: Subsystem, base: &[u8]) -> SysfsDeviceInfo {
    let mut info = SysfsDeviceInfo::new();
    let class_dir = match sub {
        Subsystem::Hidraw => b"/sys/class/hidraw/".as_slice(),
        Subsystem::Input => b"/sys/class/input/".as_slice(),
    };

    let mut link = [0u8; 512];
    if copy_c_path(&mut link, &[class_dir, base, b"/device"]).is_none() {
        return info;
    }
    let mut resolved = [0u8; 4096];
    let rp = unsafe { realpath(link.as_ptr() as *const c_char, resolved.as_mut_ptr() as *mut c_char) };
    if rp.is_null() {
        return info;
    }
    let mut cur_len = unsafe { c_strlen(resolved.as_ptr()) };
    let mut file_buf = [0u8; 2048];
    let mut attr_path = [0u8; 4200];

    for _ in 0..6 {
        if cur_len < 12 || &resolved[..cur_len] == b"/sys/devices" {
            break;
        }
        if copy_c_path(&mut attr_path, &[&resolved[..cur_len], b"/uevent"]).is_some() {
            let n = read_small_file(attr_path.as_ptr() as *const c_char, &mut file_buf);
            if n > 0 {
                let is_usb_dev = parse_uevent_text(&file_buf[..n], &mut info);
                if is_usb_dev && info.bus != BUS_BLUETOOTH_LINUX {
                    let dir = &resolved[..cur_len];
                    if info.manufacturer_len == 0 {
                        info.manufacturer_len =
                            read_attr_into(dir, b"manufacturer", &mut info.manufacturer);
                    }
                    let mut usb_prod = [0u8; MAX_PATH];
                    let plen = read_attr_into(dir, b"product", &mut usb_prod);
                    if plen > 0 {
                        info.product = usb_prod;
                        info.product_len = plen;
                    }
                    if info.serial_len == 0 {
                        info.serial_len = read_attr_into(dir, b"serial", &mut info.serial);
                    }
                    // Stop at the device's own usb_device node so parent hubs/root hubs
                    // (e.g. "xHCI Host Controller") never overwrite controller strings.
                    break;
                }
            }
        }
        match resolved[..cur_len].iter().rposition(|&b| b == b'/') {
            Some(pos) => cur_len = pos,
            None => break,
        }
    }

    info
}

/// Enumerate numbered entries inside `/sys/class/hidraw` or `/sys/class/input`.
pub fn scan_class_dir(dir_path: &CStr, prefix: &[u8], mut on_entry: impl FnMut(&[u8])) {
    let dirp = unsafe { opendir(dir_path.as_ptr()) };
    if dirp.is_null() {
        return;
    }
    loop {
        let ent = unsafe { readdir(dirp) };
        if ent.is_null() {
            break;
        }
        let name_ptr = unsafe { (ent as *const u8).add(DIRENT_D_NAME_OFFSET) };
        let name_len = unsafe { c_strlen(name_ptr) };
        let name = unsafe { core::slice::from_raw_parts(name_ptr, name_len) };
        if is_numbered_name(name, prefix) {
            on_entry(name);
        }
    }
    unsafe { closedir(dirp) };
}
