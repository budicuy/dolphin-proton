//! Linux `/dev/input/event*` (`evdev`) fallback backend with standard controller
//! mappings, Wine-compatible HID descriptor synthesis, and basic `FF_RUMBLE` ioctl.

use core::ffi::{c_char, c_int, c_void};
use core::mem::size_of;
use core::ptr;

use crate::abi::{
    ABS_CNT, BTN_DIGI, BTN_DPAD_RIGHT, BTN_DPAD_UP, BTN_GEAR_DOWN, BTN_GEAR_UP,
    BTN_JOYSTICK, BTN_MOUSE, BTN_STYLUS, BTN_TOOL_FINGER, BTN_TOOL_PEN, BTN_TOUCH,
    BTN_TRIGGER_HAPPY, BTN_TRIGGER_HAPPY40, DeviceDesc, EACCES, EPERM, EV_ABS, EV_FF, EV_KEY,
    EV_REL, EVIOCRMFF, EVIOCSFF, EVIOCGID, FF_CNT, FF_RUMBLE, FfEffect, FfEffectUnion, FfReplay,
    FfRumbleEffect, FfTrigger, HidHapticsFeature, HidHapticsFeatures, HidHapticsIntensity,
    HidXferPacket, INPUT_PROP_ACCELEROMETER, INPUT_PROP_BUTTONPAD, INPUT_PROP_POINTER,
    INPUT_PROP_POINTING_STICK, INPUT_PROP_SEMI_MT, INPUT_PROP_TOPBUTTONPAD, InputAbsInfo,
    InputEvent, InputId, IoStatusBlock, KEY_CNT, MAX_PATH, NtStatus, O_CLOEXEC, O_NONBLOCK,
    O_RDONLY, O_RDWR, REL_CNT, STATUS_BUFFER_TOO_SMALL, STATUS_NOT_SUPPORTED, STATUS_UNSUCCESSFUL,
    eviocgabs, eviocgbit, eviocgname, eviocgprop, eviocguniq, ioctl, last_errno, open, read, write,
};
use crate::mappings::{
    DeviceAxisButtonMap, HID_USAGE_GENERIC_GAMEPAD, HID_USAGE_HAPTICS_WAVEFORM_BUZZ,
    HID_USAGE_HAPTICS_WAVEFORM_RUMBLE, HID_USAGE_PAGE_GENERIC, HidDescriptorBuilder, HidState,
    build_evdev_descriptor, test_bit,
};
use crate::runtime::{STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS};
use crate::uevent::{ascii_to_utf16, utf8_to_utf16};

pub struct EvdevState {
    pub writable: bool,
    pub has_rumble: bool,
    pub rumble_id: i16,
    pub haptics_features_report: u8,
    pub haptics_intensity_report: u8,
    pub haptics_features: HidHapticsFeatures,
    pub map: DeviceAxisButtonMap,
    pub hid_state: HidState,
    pub descriptor: HidDescriptorBuilder,
}

impl EvdevState {
    pub fn default_haptics() -> HidHapticsFeatures {
        let make = |waveform| HidHapticsFeature {
            waveform,
            duration: 0,
            cutoff_time_ms: 1000,
        };
        HidHapticsFeatures {
            rumble: make(HID_USAGE_HAPTICS_WAVEFORM_RUMBLE),
            buzz: make(HID_USAGE_HAPTICS_WAVEFORM_BUZZ),
            left: make(HID_USAGE_HAPTICS_WAVEFORM_RUMBLE),
            right: make(HID_USAGE_HAPTICS_WAVEFORM_RUMBLE),
        }
    }

    pub fn haptics_start(
        &mut self,
        fd: c_int,
        duration_ms: u32,
        rumble_intensity: u16,
        buzz_intensity: u16,
    ) -> NtStatus {
        if !self.has_rumble || !self.writable || fd < 0 {
            return STATUS_NOT_SUPPORTED;
        }
        let mut effect = FfEffect {
            effect_type: FF_RUMBLE,
            id: self.rumble_id,
            direction: 0,
            trigger: FfTrigger::default(),
            replay: FfReplay {
                length: duration_ms.min(0xFFFF) as u16,
                delay: 0,
            },
            _pad: 0,
            u: FfEffectUnion {
                rumble: FfRumbleEffect {
                    strong_magnitude: rumble_intensity,
                    weak_magnitude: buzz_intensity,
                },
            },
        };
        if unsafe { ioctl(fd, EVIOCSFF, &raw mut effect) } < 0 {
            effect.id = -1;
            if unsafe { ioctl(fd, EVIOCSFF, &raw mut effect) } < 0 {
                return STATUS_UNSUCCESSFUL;
            }
        }
        self.rumble_id = effect.id;
        if effect.id >= 0 {
            let play = InputEvent {
                tv_sec: 0,
                tv_usec: 0,
                ev_type: EV_FF,
                code: effect.id as u16,
                value: 1,
            };
            let _ = unsafe { write(fd, (&raw const play) as *const c_void, size_of::<InputEvent>()) };
        }
        STATUS_SUCCESS
    }

    pub fn haptics_stop(&mut self, fd: c_int) -> NtStatus {
        if !self.has_rumble || !self.writable || fd < 0 {
            return STATUS_NOT_SUPPORTED;
        }
        if self.rumble_id >= 0 {
            let stop = InputEvent {
                tv_sec: 0,
                tv_usec: 0,
                ev_type: EV_FF,
                code: self.rumble_id as u16,
                value: 0,
            };
            let _ = unsafe { write(fd, (&raw const stop) as *const c_void, size_of::<InputEvent>()) };
            let _ = unsafe { ioctl(fd, EVIOCRMFF, self.rumble_id as c_int) };
            self.rumble_id = -1;
        }
        STATUS_SUCCESS
    }
}

/// Try opening `/dev/input/eventN` `O_RDWR`, falling back to `O_RDONLY` on `EACCES`/`EPERM`
/// so controllers remain usable for input even without write permissions for FF rumble.
pub fn open_evdev(devnode_z: *const c_char) -> Option<(c_int, bool)> {
    let fd = unsafe { open(devnode_z, O_RDWR | O_NONBLOCK | O_CLOEXEC) };
    if fd >= 0 {
        return Some((fd, true));
    }
    let err = last_errno();
    if err == EACCES || err == EPERM {
        let ro_fd = unsafe { open(devnode_z, O_RDONLY | O_NONBLOCK | O_CLOEXEC) };
        if ro_fd >= 0 {
            return Some((ro_fd, false));
        }
    }
    None
}

const JOYSTICK_ABS_MASK: u64 = (1u64 << 0)
    | (1u64 << 1)
    | (1u64 << 3)
    | (1u64 << 4)
    | (1u64 << 6)
    | (1u64 << 7)
    | (1u64 << 8)
    | (1u64 << 9)
    | (1u64 << 10)
    | (1u64 << 16)
    | (1u64 << 17)
    | (1u64 << 18)
    | (1u64 << 19)
    | (1u64 << 20)
    | (1u64 << 21)
    | (1u64 << 22)
    | (1u64 << 23);

/// Minimal evdev capability classifier matching `_srt_evdev_capabilities_guess_type`
/// in `dlls/winebus.sys/bus_udev.c`. Returns `true` only for joystick/gamepad devices.
fn looks_like_gamepad_or_joystick(
    ev_bits: &[u8; 4],
    key_bits: &[u8; KEY_CNT / 8],
    abs_bits: &[u8; ABS_CNT / 8],
    prop_bits: &[u8; 4],
) -> bool {
    if test_bit(prop_bits, INPUT_PROP_ACCELEROMETER)
        || test_bit(prop_bits, INPUT_PROP_POINTING_STICK)
        || test_bit(prop_bits, INPUT_PROP_BUTTONPAD)
        || test_bit(prop_bits, INPUT_PROP_TOPBUTTONPAD)
    {
        return false;
    }
    if test_bit(key_bits, BTN_STYLUS)
        || test_bit(key_bits, BTN_TOOL_PEN)
        || test_bit(key_bits, BTN_TOOL_FINGER)
        || test_bit(key_bits, BTN_TOUCH)
        || test_bit(prop_bits, INPUT_PROP_SEMI_MT)
        || test_bit(prop_bits, INPUT_PROP_POINTER)
    {
        return false;
    }
    for btn in BTN_MOUSE..BTN_JOYSTICK {
        if test_bit(key_bits, btn) {
            return false;
        }
    }
    // Full keyboard check (bits 1..=31)
    let first_keys = u32::from_le_bytes([key_bits[0], key_bits[1], key_bits[2], key_bits[3]]);
    if (first_keys & 0xFFFF_FFFE) == 0xFFFF_FFFE {
        return false;
    }
    // 3-axis accelerometer with no buttons
    if !test_bit(ev_bits, EV_KEY as usize)
        && ((test_bit(abs_bits, 0) && test_bit(abs_bits, 1) && test_bit(abs_bits, 2))
            || (test_bit(abs_bits, 3) && test_bit(abs_bits, 4) && test_bit(abs_bits, 5)))
    {
        return false;
    }
    let abs_u64 = u64::from_le_bytes(*abs_bits);
    let has_joy_axes = (abs_u64 & JOYSTICK_ABS_MASK) != 0;
    let mut has_joy_btns = false;
    if !test_bit(key_bits, BTN_JOYSTICK - 1) {
        for btn in (BTN_JOYSTICK..BTN_DIGI)
            .chain(BTN_GEAR_DOWN..=BTN_GEAR_UP)
            .chain(BTN_DPAD_UP..=BTN_DPAD_RIGHT)
            .chain(BTN_TRIGGER_HAPPY..=BTN_TRIGGER_HAPPY40)
        {
            if test_bit(key_bits, btn) {
                has_joy_btns = true;
                break;
            }
        }
    }
    has_joy_axes || has_joy_btns
}

/// Probe evdev capabilities, populate `desc`, and build descriptor + mapping state.
/// Returns `None` if the event node is not a joystick/gamepad (e.g. mouse, keyboard, power button).
pub fn probe_evdev(
    fd: c_int,
    writable: bool,
    desc: &mut DeviceDesc,
    force_steam_input: bool,
) -> Option<EvdevState> {
    let mut ev_bits = [0u8; 4];
    let mut abs_bits = [0u8; ABS_CNT / 8];
    let mut rel_bits = [0u8; REL_CNT / 8];
    let mut key_bits = [0u8; KEY_CNT / 8];
    let mut ff_bits = [0u8; FF_CNT / 8];
    let mut prop_bits = [0u8; 4];

    if unsafe { ioctl(fd, eviocgbit(0, ev_bits.len()), ev_bits.as_mut_ptr()) } < 0 {
        return None;
    }
    let _ = unsafe { ioctl(fd, eviocgbit(EV_ABS, abs_bits.len()), abs_bits.as_mut_ptr()) };
    let _ = unsafe { ioctl(fd, eviocgbit(EV_REL, rel_bits.len()), rel_bits.as_mut_ptr()) };
    let _ = unsafe { ioctl(fd, eviocgbit(EV_KEY, key_bits.len()), key_bits.as_mut_ptr()) };
    let _ = unsafe { ioctl(fd, eviocgbit(EV_FF, ff_bits.len()), ff_bits.as_mut_ptr()) };
    let _ = unsafe { ioctl(fd, eviocgprop(prop_bits.len()), prop_bits.as_mut_ptr()) };

    if !force_steam_input && !looks_like_gamepad_or_joystick(&ev_bits, &key_bits, &abs_bits, &prop_bits) {
        return None;
    }

    let mut id = InputId::default();
    let _ = unsafe { ioctl(fd, EVIOCGID, &raw mut id) };
    let mut name = [0u8; MAX_PATH];
    let name_ok = unsafe { ioctl(fd, eviocgname(MAX_PATH - 1), name.as_mut_ptr()) } > 0;
    let mut uniq = [0u8; MAX_PATH];
    let uniq_ok = unsafe { ioctl(fd, eviocguniq(MAX_PATH - 1), uniq.as_mut_ptr()) } > 0;

    desc.is_hidraw = 0;
    if desc.vid == 0 {
        desc.vid = id.vendor as u32;
    }
    if desc.pid == 0 {
        desc.pid = id.product as u32;
    }
    if desc.version == 0 {
        desc.version = id.version as u32;
    }
    if desc.manufacturer[0] == 0 {
        ascii_to_utf16(b"evdev", &mut desc.manufacturer);
    }
    if desc.product[0] == 0 && name_ok {
        let len = name.iter().position(|&b| b == 0).unwrap_or(MAX_PATH - 1);
        utf8_to_utf16(&name[..len], &mut desc.product);
    }
    if desc.serialnumber[0] == 0 && uniq_ok {
        let len = uniq.iter().position(|&b| b == 0).unwrap_or(MAX_PATH - 1);
        if len > 0 {
            utf8_to_utf16(&uniq[..len], &mut desc.serialnumber);
        }
    }
    if desc.serialnumber[0] == 0 {
        ascii_to_utf16(b"0000", &mut desc.serialnumber);
    }

    let mut abs_ranges = [(0i32, 0i32); ABS_CNT];
    let mut abs_vals = [0i32; ABS_CNT];
    for i in 0..ABS_CNT {
        if !test_bit(&abs_bits, i) {
            continue;
        }
        let mut info = InputAbsInfo::default();
        if unsafe { ioctl(fd, eviocgabs(i as u16), &raw mut info) } >= 0 {
            abs_ranges[i] = (info.minimum, info.maximum);
            abs_vals[i] = info.value;
        }
    }

    let map = DeviceAxisButtonMap::build_for_device(
        desc.vid as u16,
        desc.pid as u16,
        &abs_bits,
        &rel_bits,
        &key_bits,
        &abs_ranges,
        force_steam_input,
    );
    desc.is_gamepad = map.is_gamepad as i32;

    let has_rumble = test_bit(&ff_bits, FF_RUMBLE as usize);
    let mut hid_state = HidState::new();
    let (descriptor, haptics_ids) = build_evdev_descriptor(
        &map,
        (HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_GAMEPAD),
        has_rumble,
        &mut hid_state,
    )?;

    // Seed initial axis positions.
    for i in 0..ABS_CNT {
        if test_bit(&abs_bits, i) {
            hid_state.encode_evdev_event(&map, EV_ABS, i as u16, abs_vals[i]);
        }
    }
    hid_state.last_report_buf[..hid_state.report_len]
        .copy_from_slice(&hid_state.report_buf[..hid_state.report_len]);

    let (feat_id, int_id) = haptics_ids.unwrap_or((0, 0));
    Some(EvdevState {
        writable,
        has_rumble,
        rumble_id: -1,
        haptics_features_report: feat_id,
        haptics_intensity_report: int_id,
        haptics_features: EvdevState::default_haptics(),
        map,
        hid_state,
        descriptor,
    })
}

pub fn get_report_descriptor(
    desc: &HidDescriptorBuilder,
    buffer: *mut u8,
    length: u32,
    out_length: *mut u32,
) -> NtStatus {
    if out_length.is_null() {
        return crate::runtime::STATUS_INVALID_PARAMETER;
    }
    let slice = desc.as_slice();
    unsafe { *out_length = slice.len() as u32 };
    if (length as usize) < slice.len() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if buffer.is_null() {
        return crate::runtime::STATUS_INVALID_PARAMETER;
    }
    unsafe {
        ptr::copy_nonoverlapping(slice.as_ptr(), buffer, slice.len());
    }
    STATUS_SUCCESS
}

/// Read pending `struct input_event`s and invoke `on_report` for each `SYN_REPORT`.
/// Returns `false` if read returned `<= 0` (caller checks errno / POLLERR / POLLHUP).
pub fn read_evdev_events(
    fd: c_int,
    state: &mut EvdevState,
    mut on_report: impl FnMut(&[u8]),
) -> bool {
    let mut events = [InputEvent::default(); 16];
    let byte_len = unsafe {
        read(
            fd,
            events.as_mut_ptr() as *mut c_void,
            size_of::<InputEvent>() * events.len(),
        )
    };
    if byte_len <= 0 {
        return false;
    }
    let count = (byte_len as usize) / size_of::<InputEvent>();
    for ev in &events[..count] {
        if state
            .hid_state
            .encode_evdev_event(&state.map, ev.ev_type, ev.code, ev.value)
        {
            on_report(state.hid_state.report_slice());
        }
    }
    true
}

pub fn handle_set_output_report(
    fd: c_int,
    state: &mut EvdevState,
    packet: &HidXferPacket,
    io: &mut IoStatusBlock,
) {
    if state.haptics_intensity_report != 0 && packet.report_id == state.haptics_intensity_report {
        let needed = 1 + size_of::<HidHapticsIntensity>();
        io.information = needed;
        if packet.report_buffer.is_null() || (packet.report_buffer_len as usize) < needed {
            io.status = STATUS_BUFFER_TOO_SMALL as u64;
            return;
        }
        let intensity = unsafe {
            ptr::read_unaligned(packet.report_buffer.add(1) as *const HidHapticsIntensity)
        };
        if intensity.rumble_intensity == 0
            && intensity.buzz_intensity == 0
            && intensity.left_intensity == 0
            && intensity.right_intensity == 0
        {
            io.status = state.haptics_stop(fd) as u64;
        } else {
            let f = state.haptics_features;
            let dur = f
                .rumble
                .cutoff_time_ms
                .min(f.buzz.cutoff_time_ms)
                .min(f.left.cutoff_time_ms)
                .min(f.right.cutoff_time_ms);
            io.status =
                state.haptics_start(fd, dur, intensity.rumble_intensity, intensity.buzz_intensity)
                    as u64;
        }
    } else {
        io.information = 0;
        io.status = STATUS_NOT_IMPLEMENTED as u64;
    }
}

pub fn handle_get_feature_report(
    state: &EvdevState,
    packet: &HidXferPacket,
    io: &mut IoStatusBlock,
) {
    if state.haptics_features_report != 0 && packet.report_id == state.haptics_features_report {
        let needed = 1 + size_of::<HidHapticsFeatures>();
        io.information = needed;
        if packet.report_buffer.is_null() || (packet.report_buffer_len as usize) < needed {
            io.status = STATUS_BUFFER_TOO_SMALL as u64;
            return;
        }
        unsafe {
            ptr::write_unaligned(
                packet.report_buffer.add(1) as *mut HidHapticsFeatures,
                state.haptics_features,
            );
        }
        io.status = STATUS_SUCCESS as u64;
    } else {
        io.information = 0;
        io.status = STATUS_NOT_IMPLEMENTED as u64;
    }
}

pub fn handle_set_feature_report(
    state: &mut EvdevState,
    packet: &HidXferPacket,
    io: &mut IoStatusBlock,
) {
    if state.haptics_features_report != 0 && packet.report_id == state.haptics_features_report {
        let needed = 1 + size_of::<HidHapticsFeatures>();
        io.information = needed;
        if packet.report_buffer.is_null() || (packet.report_buffer_len as usize) < needed {
            io.status = STATUS_BUFFER_TOO_SMALL as u64;
            return;
        }
        let incoming = unsafe {
            ptr::read_unaligned(packet.report_buffer.add(1) as *const HidHapticsFeatures)
        };
        state.haptics_features.rumble.cutoff_time_ms = incoming.rumble.cutoff_time_ms;
        state.haptics_features.buzz.cutoff_time_ms = incoming.buzz.cutoff_time_ms;
        state.haptics_features.left.cutoff_time_ms = incoming.left.cutoff_time_ms;
        state.haptics_features.right.cutoff_time_ms = incoming.right.cutoff_time_ms;
        io.status = STATUS_SUCCESS as u64;
    } else {
        io.information = 0;
        io.status = STATUS_NOT_IMPLEMENTED as u64;
    }
}
