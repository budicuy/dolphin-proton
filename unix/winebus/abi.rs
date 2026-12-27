//! C-ABI definitions for Wine `winebus.sys` (`dlls/winebus.sys/{unixlib.h,unix_private.h}`)
//! and Linux `hidraw`, `evdev`, `netlink` UAPI structs/ioctls.

#![allow(dead_code)]

use core::ffi::{c_char, c_int, c_long, c_uchar, c_ulong, c_void};
use core::mem::{offset_of, size_of};

pub type NtStatus = u32;

pub const MAX_PATH: usize = 260;

pub const STATUS_PENDING: NtStatus = 0x0000_0103;
pub const STATUS_UNSUCCESSFUL: NtStatus = 0xC000_0001;
pub const STATUS_BUFFER_TOO_SMALL: NtStatus = 0xC000_0023;
pub const STATUS_NOT_SUPPORTED: NtStatus = 0xC000_00BB;

pub const BUS_EVENT_TYPE_NONE: u32 = 0;
pub const BUS_EVENT_TYPE_DEVICE_REMOVED: u32 = 1;
pub const BUS_EVENT_TYPE_DEVICE_CREATED: u32 = 2;
pub const BUS_EVENT_TYPE_INPUT_REPORT: u32 = 3;

pub const BUS_TYPE_UNKNOWN: u32 = 0;
pub const BUS_TYPE_USB: u32 = 1;
pub const BUS_TYPE_BLUETOOTH: u32 = 2;

pub const BUS_USB_LINUX: u32 = 0x03;
pub const BUS_BLUETOOTH_LINUX: u32 = 0x05;

// Linux open / errno / poll / netlink constants (x86_64-linux-gnu)
pub const O_RDONLY: c_int = 0;
pub const O_RDWR: c_int = 2;
pub const O_NONBLOCK: c_int = 0x800;
pub const O_CLOEXEC: c_int = 0x80000;

pub const EPERM: c_int = 1;
pub const ENOENT: c_int = 2;
pub const EINTR: c_int = 4;
pub const EAGAIN: c_int = 11;
pub const EACCES: c_int = 13;
pub const ENODEV: c_int = 19;
pub const ENOBUFS: c_int = 105;

pub const POLLIN: i16 = 0x0001;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;
pub const POLLNVAL: i16 = 0x0020;

pub const AF_NETLINK: u16 = 16;
pub const SOCK_DGRAM: c_int = 2;
pub const SOCK_NONBLOCK: c_int = 0x800;
pub const SOCK_CLOEXEC: c_int = 0x80000;
pub const NETLINK_KOBJECT_UEVENT: c_int = 15;
pub const RTMGRP_NONE_KOBJ_UEVENT: u32 = 1;
pub const UDEV_MONITOR_NETLINK_UDEV: u32 = 2;

// Linux hidraw ioctls (verified via clang against linux/hidraw.h)
pub const HIDRAW_MAX_DESCRIPTOR_SIZE: usize = 4096;
pub const HIDIOCGRDESCSIZE: c_ulong = 0x8004_4801;
pub const HIDIOCGRDESC: c_ulong = 0x9004_4802;
pub const HIDIOCGRAWINFO: c_ulong = 0x8008_4803;

const IOC_NRBITS: c_ulong = 8;
const IOC_TYPEBITS: c_ulong = 8;
const IOC_SIZEBITS: c_ulong = 14;
const IOC_NRSHIFT: c_ulong = 0;
const IOC_TYPESHIFT: c_ulong = IOC_NRSHIFT + IOC_NRBITS;
const IOC_SIZESHIFT: c_ulong = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: c_ulong = IOC_SIZESHIFT + IOC_SIZEBITS;
const IOC_WRITE: c_ulong = 1;
const IOC_READ: c_ulong = 2;

#[inline]
pub const fn ioc(dir: c_ulong, ty: u8, nr: u8, size: usize) -> c_ulong {
    (dir << IOC_DIRSHIFT)
        | ((ty as c_ulong) << IOC_TYPESHIFT)
        | ((nr as c_ulong) << IOC_NRSHIFT)
        | ((size as c_ulong) << IOC_SIZESHIFT)
}

#[inline]
pub const fn hidiocgrawname(len: usize) -> c_ulong {
    ioc(IOC_READ, b'H', 0x04, len)
}

#[inline]
pub const fn hidiocgfeature(len: usize) -> c_ulong {
    ioc(IOC_READ | IOC_WRITE, b'H', 0x07, len)
}

#[inline]
pub const fn hidiocsfeature(len: usize) -> c_ulong {
    ioc(IOC_READ | IOC_WRITE, b'H', 0x06, len)
}

// Linux input/evdev constants & ioctls (verified via clang against linux/input.h)
pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;
pub const EV_FF: u16 = 0x15;

pub const SYN_REPORT: u16 = 0;
pub const SYN_DROPPED: u16 = 3;

pub const ABS_CNT: usize = 64;
pub const REL_CNT: usize = 16;
pub const KEY_CNT: usize = 768;
pub const FF_CNT: usize = 128;
pub const FF_RUMBLE: u16 = 0x50;

pub const EVIOCGID: c_ulong = 0x8008_4502;
pub const EVIOCSFF: c_ulong = 0x4030_4580;
pub const EVIOCRMFF: c_ulong = 0x4004_4581;

#[inline]
pub const fn eviocgname(len: usize) -> c_ulong {
    ioc(IOC_READ, b'E', 0x06, len)
}

#[inline]
pub const fn eviocguniq(len: usize) -> c_ulong {
    ioc(IOC_READ, b'E', 0x08, len)
}

#[inline]
pub const fn eviocgbit(ev: u16, len: usize) -> c_ulong {
    ioc(IOC_READ, b'E', 0x20 + (ev as u8), len)
}

#[inline]
pub const fn eviocgabs(abs: u16) -> c_ulong {
    ioc(IOC_READ, b'E', 0x40 + (abs as u8), size_of::<InputAbsInfo>())
}

#[inline]
pub const fn eviocgprop(len: usize) -> c_ulong {
    ioc(IOC_READ, b'E', 0x09, len)
}

pub const INPUT_PROP_POINTER: usize = 0x00;
pub const INPUT_PROP_BUTTONPAD: usize = 0x02;
pub const INPUT_PROP_SEMI_MT: usize = 0x03;
pub const INPUT_PROP_TOPBUTTONPAD: usize = 0x04;
pub const INPUT_PROP_POINTING_STICK: usize = 0x05;
pub const INPUT_PROP_ACCELEROMETER: usize = 0x06;

pub const BTN_MOUSE: usize = 0x110;
pub const BTN_JOYSTICK: usize = 0x120;
pub const BTN_GAMEPAD: usize = 0x130;
pub const BTN_DIGI: usize = 0x140;
pub const BTN_TOOL_PEN: usize = 0x140;
pub const BTN_TOUCH: usize = 0x14A;
pub const BTN_TOOL_FINGER: usize = 0x145;
pub const BTN_STYLUS: usize = 0x14B;
pub const BTN_GEAR_DOWN: usize = 0x150;
pub const BTN_GEAR_UP: usize = 0x151;
pub const BTN_DPAD_UP: usize = 0x220;
pub const BTN_DPAD_RIGHT: usize = 0x223;
pub const BTN_TRIGGER_HAPPY: usize = 0x2C0;
pub const BTN_TRIGGER_HAPPY40: usize = 0x2E7;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ListEntry {
    pub next: *mut ListEntry,
    pub prev: *mut ListEntry,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DeviceDesc {
    pub vid: u32,
    pub pid: u32,
    pub version: u32,
    pub input: u32,
    pub uid: u32,
    pub bus_type: u32,
    pub is_gamepad: i32,
    pub is_hidraw: i32,
    pub manufacturer: [u16; MAX_PATH],
    pub product: [u16; MAX_PATH],
    pub serialnumber: [u16; MAX_PATH],
    pub bus_container_id: Guid,
}

impl Default for DeviceDesc {
    fn default() -> Self {
        Self {
            vid: 0,
            pid: 0,
            version: 0,
            input: u32::MAX,
            uid: 0,
            bus_type: BUS_TYPE_UNKNOWN,
            is_gamepad: 0,
            is_hidraw: 0,
            manufacturer: [0; MAX_PATH],
            product: [0; MAX_PATH],
            serialnumber: [0; MAX_PATH],
            bus_container_id: Guid::default(),
        }
    }
}

#[repr(C)]
pub struct BusOptions {
    pub disable_sdl: i32,
    pub disable_hidraw: i32,
    pub disable_input: i32,
    pub disable_udevd: i32,
    pub split_controllers: i32,
    pub map_controllers: i32,
    pub mappings_count: u32,
    pub devices: ListEntry,
    pub mappings: *mut *mut c_char,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BusEventInputReport {
    pub length: u16,
    pub buffer: [u8; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union BusEventData {
    pub device_created: DeviceDesc,
    pub input_report: BusEventInputReport,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BusEvent {
    pub event_type: u32,
    pub _pad: u32,
    pub device: u64,
    pub u: BusEventData,
}

pub const BUS_EVENT_INPUT_REPORT_BUF_OFFSET: usize = 18;
pub const BUS_EVENT_MAX_REPORT_BYTES: usize = 1024;

#[repr(C)]
pub struct DeviceCreateParams {
    pub desc: DeviceDesc,
    pub device: u64,
}

#[repr(C)]
pub struct DeviceRemoveParams {
    pub device: u64,
}

#[repr(C)]
pub struct DeviceStartParams {
    pub device: u64,
}

#[repr(C)]
pub struct DeviceDescriptorParams {
    pub device: u64,
    pub buffer: *mut u8,
    pub length: u32,
    pub _pad: u32,
    pub out_length: *mut u32,
}

#[repr(C)]
pub struct DeviceReportParams {
    pub device: u64,
    pub packet: *mut HidXferPacket,
    pub io: *mut IoStatusBlock,
}

#[repr(C)]
pub struct HidXferPacket {
    pub report_buffer: *mut u8,
    pub report_buffer_len: u32,
    pub report_id: u8,
}

#[repr(C)]
pub struct IoStatusBlock {
    pub status: u64,
    pub information: usize,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct HidHapticsFeature {
    pub waveform: u16,
    pub duration: u16,
    pub cutoff_time_ms: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct HidHapticsFeatures {
    pub rumble: HidHapticsFeature,
    pub buzz: HidHapticsFeature,
    pub left: HidHapticsFeature,
    pub right: HidHapticsFeature,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct HidHapticsIntensity {
    pub rumble_intensity: u16,
    pub buzz_intensity: u16,
    pub left_intensity: u16,
    pub right_intensity: u16,
}

#[repr(C)]
pub struct HidrawReportDescriptor {
    pub size: u32,
    pub value: [u8; HIDRAW_MAX_DESCRIPTOR_SIZE],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct HidrawDevInfo {
    pub bustype: u32,
    pub vendor: i16,
    pub product: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct InputId {
    pub bustype: u16,
    pub vendor: u16,
    pub product: u16,
    pub version: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct InputAbsInfo {
    pub value: i32,
    pub minimum: i32,
    pub maximum: i32,
    pub fuzz: i32,
    pub flat: i32,
    pub resolution: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct InputEvent {
    pub tv_sec: i64,
    pub tv_usec: i64,
    pub ev_type: u16,
    pub code: u16,
    pub value: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FfReplay {
    pub length: u16,
    pub delay: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FfTrigger {
    pub button: u16,
    pub interval: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FfRumbleEffect {
    pub strong_magnitude: u16,
    pub weak_magnitude: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union FfEffectUnion {
    pub rumble: FfRumbleEffect,
    pub _pad: [u64; 4],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FfEffect {
    pub effect_type: u16,
    pub id: i16,
    pub direction: u16,
    pub trigger: FfTrigger,
    pub replay: FfReplay,
    pub _pad: u16,
    pub u: FfEffectUnion,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SockAddrNl {
    pub nl_family: u16,
    pub nl_pad: u16,
    pub nl_pid: u32,
    pub nl_groups: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PollFd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

// Compile-time ABI assertions verified against clang output on Wine & Linux headers.
const _: () = {
    assert!(size_of::<DeviceDesc>() == 1608);
    assert!(offset_of!(DeviceDesc, vid) == 0);
    assert!(offset_of!(DeviceDesc, pid) == 4);
    assert!(offset_of!(DeviceDesc, version) == 8);
    assert!(offset_of!(DeviceDesc, input) == 12);
    assert!(offset_of!(DeviceDesc, uid) == 16);
    assert!(offset_of!(DeviceDesc, bus_type) == 20);
    assert!(offset_of!(DeviceDesc, is_gamepad) == 24);
    assert!(offset_of!(DeviceDesc, is_hidraw) == 28);
    assert!(offset_of!(DeviceDesc, manufacturer) == 32);
    assert!(offset_of!(DeviceDesc, product) == 552);
    assert!(offset_of!(DeviceDesc, serialnumber) == 1072);
    assert!(offset_of!(DeviceDesc, bus_container_id) == 1592);

    assert!(size_of::<BusOptions>() == 56);
    assert!(offset_of!(BusOptions, disable_hidraw) == 4);
    assert!(offset_of!(BusOptions, disable_input) == 8);
    assert!(offset_of!(BusOptions, disable_udevd) == 12);
    assert!(offset_of!(BusOptions, mappings_count) == 24);
    assert!(offset_of!(BusOptions, devices) == 32);
    assert!(offset_of!(BusOptions, mappings) == 48);

    assert!(size_of::<BusEvent>() == 1624);
    assert!(offset_of!(BusEvent, device) == 8);
    assert!(offset_of!(BusEvent, u) == 16);
    assert!(offset_of!(BusEventInputReport, length) == 0);
    assert!(offset_of!(BusEventInputReport, buffer) == 2);

    assert!(size_of::<DeviceCreateParams>() == 1616);
    assert!(offset_of!(DeviceCreateParams, device) == 1608);
    assert!(size_of::<DeviceDescriptorParams>() == 32);
    assert!(offset_of!(DeviceDescriptorParams, buffer) == 8);
    assert!(offset_of!(DeviceDescriptorParams, length) == 16);
    assert!(offset_of!(DeviceDescriptorParams, out_length) == 24);
    assert!(size_of::<DeviceReportParams>() == 24);
    assert!(offset_of!(DeviceReportParams, packet) == 8);
    assert!(offset_of!(DeviceReportParams, io) == 16);
    assert!(size_of::<HidXferPacket>() == 16);
    assert!(offset_of!(HidXferPacket, report_buffer_len) == 8);
    assert!(offset_of!(HidXferPacket, report_id) == 12);
    assert!(size_of::<IoStatusBlock>() == 16);
    assert!(offset_of!(IoStatusBlock, information) == 8);

    assert!(size_of::<HidHapticsFeature>() == 8);
    assert!(size_of::<HidHapticsFeatures>() == 32);
    assert!(size_of::<HidHapticsIntensity>() == 8);

    assert!(size_of::<HidrawReportDescriptor>() == 4100);
    assert!(size_of::<HidrawDevInfo>() == 8);
    assert!(hidiocgrawname(259) == 0x8103_4804);
    assert!(hidiocgfeature(1) == 0xC001_4807);
    assert!(hidiocsfeature(1) == 0xC001_4806);

    assert!(size_of::<InputId>() == 8);
    assert!(size_of::<InputAbsInfo>() == 24);
    assert!(size_of::<InputEvent>() == 24);
    assert!(size_of::<FfEffect>() == 48);
    assert!(offset_of!(FfEffect, effect_type) == 0);
    assert!(offset_of!(FfEffect, id) == 2);
    assert!(offset_of!(FfEffect, direction) == 4);
    assert!(offset_of!(FfEffect, trigger) == 6);
    assert!(offset_of!(FfEffect, replay) == 10);
    assert!(offset_of!(FfEffect, u) == 16);
    assert!(eviocgname(259) == 0x8103_4506);
    assert!(eviocguniq(259) == 0x8103_4508);
    assert!(eviocgbit(EV_ABS, 8) == 0x8008_4523);
    assert!(eviocgbit(EV_REL, 2) == 0x8002_4522);
    assert!(eviocgbit(EV_KEY, 96) == 0x8060_4521);
    assert!(eviocgbit(EV_FF, 16) == 0x8010_4535);
    assert!(eviocgabs(0) == 0x8018_4540);
    assert!(size_of::<SockAddrNl>() == 12);
};

// Direct POSIX libc imports (all <= GLIBC 2.9, zero libudev/SDL2/libm/libpthread).
unsafe extern "C" {
    pub fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
    pub fn close(fd: c_int) -> c_int;
    pub fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    pub fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    pub fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    pub fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    pub fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
    pub fn socket(domain: c_int, sock_type: c_int, protocol: c_int) -> c_int;
    pub fn bind(fd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    pub fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    pub fn opendir(name: *const c_char) -> *mut c_void;
    pub fn readdir(dirp: *mut c_void) -> *mut c_void;
    pub fn closedir(dirp: *mut c_void) -> c_int;
    pub fn realpath(path: *const c_char, resolved_path: *mut c_char) -> *mut c_char;
    pub fn getenv(name: *const c_char) -> *const c_char;
    pub fn calloc(nmemb: usize, size: usize) -> *mut c_void;
    pub fn free(ptr: *mut c_void);
    pub fn __errno_location() -> *mut c_int;
}

#[inline]
pub fn last_errno() -> c_int {
    unsafe { *__errno_location() }
}

// On x86_64 Linux glibc, struct dirent has d_name at offset 19 (d_ino:8, d_off:8, d_reclen:2, d_type:1).
pub const DIRENT_D_NAME_OFFSET: usize = 19;

pub type DirEntPtr = *mut c_uchar;
pub type SizeT = usize;
pub type SSizeT = c_long;
