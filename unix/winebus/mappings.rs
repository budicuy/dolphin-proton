//! Pure `#![no_std]` controller mappings, HID report descriptor synthesis,
//! input report encoding, `PROTON_DISABLE_HIDRAW`/`PROTON_ENABLE_HIDRAW` policy,
//! and `hidraw` -> `evdev` fallback resolution for `winebus.so`.
//!
//! Intentionally self-contained (zero sibling imports) so it compiles both as
//! `mod mappings;` inside `winebus.so` and standalone under `rustc --test`.

#![allow(dead_code)]

// HID Usage Pages & Usages (matching Wine `include/hidusage.h`)
pub const HID_USAGE_PAGE_GENERIC: u16 = 0x01;
pub const HID_USAGE_PAGE_SIMULATION: u16 = 0x02;
pub const HID_USAGE_PAGE_KEYBOARD: u16 = 0x07;
pub const HID_USAGE_PAGE_BUTTON: u16 = 0x09;
pub const HID_USAGE_PAGE_ORDINAL: u16 = 0x0A;
pub const HID_USAGE_PAGE_CONSUMER: u16 = 0x0C;
pub const HID_USAGE_PAGE_DIGITIZER: u16 = 0x0D;
pub const HID_USAGE_PAGE_HAPTICS: u16 = 0x0E;
pub const HID_USAGE_PAGE_VENDOR_DEFINED_BEGIN: u16 = 0xFF00;

pub const HID_USAGE_GENERIC_MOUSE: u16 = 0x02;
pub const HID_USAGE_GENERIC_JOYSTICK: u16 = 0x04;
pub const HID_USAGE_GENERIC_GAMEPAD: u16 = 0x05;
pub const HID_USAGE_GENERIC_KEYBOARD: u16 = 0x06;
pub const HID_USAGE_GENERIC_X: u16 = 0x30;
pub const HID_USAGE_GENERIC_Y: u16 = 0x31;
pub const HID_USAGE_GENERIC_Z: u16 = 0x32;
pub const HID_USAGE_GENERIC_RX: u16 = 0x33;
pub const HID_USAGE_GENERIC_RY: u16 = 0x34;
pub const HID_USAGE_GENERIC_RZ: u16 = 0x35;
pub const HID_USAGE_GENERIC_SLIDER: u16 = 0x36;
pub const HID_USAGE_GENERIC_DIAL: u16 = 0x37;
pub const HID_USAGE_GENERIC_WHEEL: u16 = 0x38;
pub const HID_USAGE_GENERIC_HATSWITCH: u16 = 0x39;

pub const HID_USAGE_SIMULATION_RUDDER: u16 = 0xBA;
pub const HID_USAGE_SIMULATION_THROTTLE: u16 = 0xBB;
pub const HID_USAGE_SIMULATION_ACCELERATOR: u16 = 0xC4;
pub const HID_USAGE_SIMULATION_BRAKE: u16 = 0xC5;

pub const HID_USAGE_DIGITIZER_TIP_PRESSURE: u16 = 0x30;
pub const HID_USAGE_DIGITIZER_X_TILT: u16 = 0x3D;
pub const HID_USAGE_DIGITIZER_Y_TILT: u16 = 0x3E;
pub const HID_USAGE_CONSUMER_VOLUME: u16 = 0xE0;

pub const HID_USAGE_HAPTICS_SIMPLE_CONTROLLER: u8 = 0x01;
pub const HID_USAGE_HAPTICS_WAVEFORM_LIST: u8 = 0x10;
pub const HID_USAGE_HAPTICS_DURATION_LIST: u8 = 0x11;
pub const HID_USAGE_HAPTICS_INTENSITY: u8 = 0x23;
pub const HID_USAGE_HAPTICS_WAVEFORM_CUTOFF_TIME: u8 = 0x28;
pub const HID_USAGE_HAPTICS_WAVEFORM_BUZZ: u16 = 0x1004;
pub const HID_USAGE_HAPTICS_WAVEFORM_RUMBLE: u16 = 0x1005;

// Linux evdev constants needed for pure mapping logic
pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;
pub const SYN_REPORT: u16 = 0;
pub const SYN_DROPPED: u16 = 3;

pub const ABS_X: usize = 0;
pub const ABS_Y: usize = 1;
pub const ABS_Z: usize = 2;
pub const ABS_RX: usize = 3;
pub const ABS_RY: usize = 4;
pub const ABS_RZ: usize = 5;
pub const ABS_THROTTLE: usize = 6;
pub const ABS_RUDDER: usize = 7;
pub const ABS_WHEEL: usize = 8;
pub const ABS_GAS: usize = 9;
pub const ABS_BRAKE: usize = 10;
pub const ABS_HAT0X: usize = 16;
pub const ABS_HAT0Y: usize = 17;
pub const ABS_HAT3X: usize = 22;
pub const ABS_HAT3Y: usize = 23;
pub const ABS_CNT: usize = 64;
pub const REL_CNT: usize = 16;
pub const KEY_CNT: usize = 768;

pub const BTN_MISC: usize = 0x100;
pub const BTN_GAMEPAD: usize = 0x130;
pub const BTN_A: usize = 0x130; // BTN_SOUTH
pub const BTN_B: usize = 0x131; // BTN_EAST
pub const BTN_C: usize = 0x132;
pub const BTN_X: usize = 0x133; // BTN_NORTH
pub const BTN_Y: usize = 0x134; // BTN_WEST
pub const BTN_Z: usize = 0x135;
pub const BTN_TL: usize = 0x136;
pub const BTN_TR: usize = 0x137;
pub const BTN_TL2: usize = 0x138;
pub const BTN_TR2: usize = 0x139;
pub const BTN_SELECT: usize = 0x13A;
pub const BTN_START: usize = 0x13B;
pub const BTN_MODE: usize = 0x13C;
pub const BTN_THUMBL: usize = 0x13D;
pub const BTN_THUMBR: usize = 0x13E;
pub const BTN_DIGI: usize = 0x140;
pub const BTN_DPAD_UP: usize = 0x220;
pub const BTN_DPAD_DOWN: usize = 0x221;
pub const BTN_DPAD_LEFT: usize = 0x222;
pub const BTN_DPAD_RIGHT: usize = 0x223;

const ERRNO_EPERM: i32 = 1;
const ERRNO_ENOENT: i32 = 2;
const ERRNO_EACCES: i32 = 13;
const ERRNO_ENODEV: i32 = 19;

pub const MAX_HID_DESC_LEN: usize = 1024;
pub const MAX_REPORT_LEN: usize = 256;
pub const MAX_ABS_AXES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControllerKind {
    Xbox360,
    XboxOne,
    XboxSeries,
    DualShock4,
    DualSense,
    SwitchPro,
    Generic,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputBackend {
    Hidraw,
    Evdev,
    Skip,
}

#[inline]
pub fn is_xbox360_gamepad(vid: u16, pid: u16) -> bool {
    vid == 0x045E && matches!(pid, 0x0202 | 0x0285 | 0x0289 | 0x028E | 0x028F | 0x0719)
}

#[inline]
pub fn is_xbox_one_gamepad(vid: u16, pid: u16) -> bool {
    vid == 0x045E
        && matches!(
            pid,
            0x02D1 | 0x02DD | 0x02E0 | 0x02E3 | 0x02E6 | 0x02EA | 0x02FD | 0x0B00 | 0x0B05
        )
}

#[inline]
pub fn is_xbox_series_gamepad(vid: u16, pid: u16) -> bool {
    vid == 0x045E && matches!(pid, 0x0B12 | 0x0B13)
}

#[inline]
pub fn is_xbox_gamepad(vid: u16, pid: u16) -> bool {
    is_xbox360_gamepad(vid, pid) || is_xbox_one_gamepad(vid, pid) || is_xbox_series_gamepad(vid, pid)
}

#[inline]
pub fn is_dualshock4_gamepad(vid: u16, pid: u16) -> bool {
    vid == 0x054C && matches!(pid, 0x05C4 | 0x09CC | 0x0BA0)
}

#[inline]
pub fn is_dualsense_gamepad(vid: u16, pid: u16) -> bool {
    vid == 0x054C && matches!(pid, 0x0CE6 | 0x0DF2)
}

#[inline]
pub fn is_switch_pro_gamepad(vid: u16, pid: u16) -> bool {
    vid == 0x057E && matches!(pid, 0x2006 | 0x2007 | 0x2009 | 0x200E)
}

pub fn classify_controller(vid: u16, pid: u16) -> ControllerKind {
    if is_xbox360_gamepad(vid, pid) {
        ControllerKind::Xbox360
    } else if is_xbox_one_gamepad(vid, pid) {
        ControllerKind::XboxOne
    } else if is_xbox_series_gamepad(vid, pid) {
        ControllerKind::XboxSeries
    } else if is_dualshock4_gamepad(vid, pid) {
        ControllerKind::DualShock4
    } else if is_dualsense_gamepad(vid, pid) {
        ControllerKind::DualSense
    } else if is_switch_pro_gamepad(vid, pid) {
        ControllerKind::SwitchPro
    } else {
        ControllerKind::Generic
    }
}

/// Known VID/PIDs where Wine `main.c:is_hidraw_enabled` prefers `hidraw` by default.
pub fn is_default_preferred_hidraw(vid: u16, pid: u16) -> bool {
    if is_dualshock4_gamepad(vid, pid) || is_dualsense_gamepad(vid, pid) {
        return true;
    }
    match vid {
        0x044F => matches!(pid, 0xB679 | 0xB687 | 0xB10A), // ThrustMaster
        0x16D0 => matches!(pid, 0x0D61 | 0x0D60 | 0x0D5F | 0x0D5A), // Simucube
        0x0EB7 => matches!(
            pid,
            0x183B | 0x1839 | 0x0E03 | 0x0005 | 0x0020 | 0x0001 | 0x0004 | 0x0006 | 0x0007 | 0x0011 | 0xE0FE
        ), // Fanatec
        0x231D => matches!(pid, 0x0200 | 0x0201 | 0x0126 | 0x0127), // VKB
        0x3344 => true, // VIRPIL catch-all
        0x03EB => pid == 0x2055, // ATMEL/VIRPIL throttle
        _ => false,
    }
}

#[inline]
fn to_ascii_lower(b: u8) -> u8 {
    if b.is_ascii_uppercase() { b + 32 } else { b }
}

pub fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let mut i = 0;
    while i + needle.len() <= haystack.len() {
        let mut matched = true;
        let mut j = 0;
        while j < needle.len() {
            if to_ascii_lower(haystack[i + j]) != to_ascii_lower(needle[j]) {
                matched = false;
                break;
            }
            j += 1;
        }
        if matched {
            return true;
        }
        i += 1;
    }
    false
}

#[inline]
fn hex_lower(nibble: u8) -> u8 {
    match nibble & 0x0F {
        0..=9 => b'0' + (nibble & 0x0F),
        10..=15 => b'a' + (nibble & 0x0F) - 10,
        _ => b'0',
    }
}

pub fn format_vid_pid(vid: u16, pid: u16) -> [u8; 13] {
    [
        b'0',
        b'x',
        hex_lower((vid >> 12) as u8),
        hex_lower((vid >> 8) as u8),
        hex_lower((vid >> 4) as u8),
        hex_lower(vid as u8),
        b'/',
        b'0',
        b'x',
        hex_lower((pid >> 12) as u8),
        hex_lower((pid >> 8) as u8),
        hex_lower((pid >> 4) as u8),
        hex_lower(pid as u8),
    ]
}

#[inline]
pub fn env_matches_vid_pid(val: Option<&[u8]>, vid: u16, pid: u16) -> bool {
    let Some(bytes) = val else {
        return false;
    };
    if bytes == b"1" {
        return true;
    }
    let needle = format_vid_pid(vid, pid);
    contains_ascii_case_insensitive(bytes, &needle)
}

/// Exact precedence matching Wine-CachyOS/Proton `dlls/winebus.sys/main.c:is_hidraw_enabled`:
/// 1. Registry `DisableHidraw` disables hidraw.
/// 2. `PROTON_DISABLE_HIDRAW` (`"1"` or `0xVVVV/0xPPPP`) always overrides `PROTON_ENABLE_HIDRAW`.
/// 3. Digitizer (touchscreen) usage page disables hidraw.
/// 4. `PROTON_ENABLE_HIDRAW` (`"1"` or `0xVVVV/0xPPPP`) forces hidraw on.
/// 5. Non-generic usage pages default to enabled; generic mouse/keyboard default to disabled.
/// 6. Gamepad/joystick defaults to `disable_sdl_and_input || is_default_preferred_hidraw`.
pub fn should_enable_hidraw(
    vid: u16,
    pid: u16,
    option_disable_hidraw: bool,
    disable_env: Option<&[u8]>,
    enable_env: Option<&[u8]>,
    usage_page: u16,
    usage: u16,
    disable_sdl_and_input: bool,
) -> bool {
    if option_disable_hidraw {
        return false;
    }
    if env_matches_vid_pid(disable_env, vid, pid) {
        return false;
    }
    if usage_page == HID_USAGE_PAGE_DIGITIZER {
        return false;
    }
    if env_matches_vid_pid(enable_env, vid, pid) {
        return true;
    }
    if usage_page != HID_USAGE_PAGE_GENERIC {
        return true;
    }
    if usage == HID_USAGE_GENERIC_MOUSE || usage == HID_USAGE_GENERIC_KEYBOARD {
        return false;
    }
    if usage != HID_USAGE_GENERIC_GAMEPAD && usage != HID_USAGE_GENERIC_JOYSTICK {
        return true;
    }
    disable_sdl_and_input || is_default_preferred_hidraw(vid, pid)
}

/// Check whether `hidraw` is forbidden by registry option or `PROTON_DISABLE_HIDRAW`.
#[inline]
pub fn is_hidraw_disabled(
    vid: u16,
    pid: u16,
    option_disable_hidraw: bool,
    disable_env: Option<&[u8]>,
) -> bool {
    option_disable_hidraw || env_matches_vid_pid(disable_env, vid, pid)
}

/// Check whether `hidraw` should suppress `evdev` for a given VID/PID (only when
/// hidraw is NOT disabled AND is either forced by `PROTON_ENABLE_HIDRAW` or preferred
/// by default in Wine's PE-side `is_hidraw_enabled`, so we never drop a controller).
#[inline]
pub fn should_suppress_evdev_for_hidraw(
    vid: u16,
    pid: u16,
    option_disable_hidraw: bool,
    disable_env: Option<&[u8]>,
    enable_env: Option<&[u8]>,
) -> bool {
    if is_hidraw_disabled(vid, pid, option_disable_hidraw, disable_env) {
        return false;
    }
    env_matches_vid_pid(enable_env, vid, pid) || is_default_preferred_hidraw(vid, pid)
}

/// Resolve backend given hidraw policy and open result (`None` = open succeeded,
/// `Some(errno)` = open failed). Falls back seamlessly on `EACCES`/`EPERM`/`ENOENT`/`ENODEV`.
pub fn resolve_backend(
    hidraw_allowed: bool,
    hidraw_open_errno: Option<i32>,
    evdev_allowed: bool,
    evdev_open_ok: bool,
) -> InputBackend {
    if hidraw_allowed && hidraw_open_errno.is_none() {
        return InputBackend::Hidraw;
    }
    let fallback_ok = match hidraw_open_errno {
        Some(ERRNO_EACCES | ERRNO_EPERM | ERRNO_ENOENT | ERRNO_ENODEV) => true,
        None => !hidraw_allowed,
        Some(_) => false,
    };
    if fallback_ok && evdev_allowed && evdev_open_ok {
        InputBackend::Evdev
    } else {
        InputBackend::Skip
    }
}

/// SDL2-compatible ignore list matching `dlls/winebus.sys/bus_sdl.c`.
pub fn is_sdl_ignored_device(
    vid: u16,
    pid: u16,
    whitelist: Option<&[u8]>,
    blacklist: Option<&[u8]>,
) -> bool {
    if vid == 0x056A {
        return true; // Wacom devices
    }
    if vid == 0x28DE && pid == 0x11FF {
        return true; // Steam Input virtual controller (handled via evdev directly)
    }
    let needle = format_vid_pid(vid, pid);
    if let Some(wl) = whitelist {
        return !contains_ascii_case_insensitive(wl, &needle);
    }
    if let Some(bl) = blacklist {
        return contains_ascii_case_insensitive(bl, &needle);
    }
    false
}

#[inline]
pub fn test_bit(arr: &[u8], bit: usize) -> bool {
    let byte = bit >> 3;
    if byte >= arr.len() {
        return false;
    }
    (arr[byte] & (1u8 << (bit & 7))) != 0
}

pub fn absolute_usage(code: usize) -> Option<(u16, u16)> {
    match code {
        0 => Some((HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_X)),
        1 => Some((HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_Y)),
        2 => Some((HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_Z)),
        3 => Some((HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_RX)),
        4 => Some((HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_RY)),
        5 => Some((HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_RZ)),
        6 => Some((HID_USAGE_PAGE_SIMULATION, HID_USAGE_SIMULATION_THROTTLE)),
        7 => Some((HID_USAGE_PAGE_SIMULATION, HID_USAGE_SIMULATION_RUDDER)),
        8 => Some((HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_WHEEL)),
        9 => Some((HID_USAGE_PAGE_SIMULATION, HID_USAGE_SIMULATION_ACCELERATOR)),
        10 => Some((HID_USAGE_PAGE_SIMULATION, HID_USAGE_SIMULATION_BRAKE)),
        24 => Some((HID_USAGE_PAGE_DIGITIZER, HID_USAGE_DIGITIZER_TIP_PRESSURE)),
        26 => Some((HID_USAGE_PAGE_DIGITIZER, HID_USAGE_DIGITIZER_X_TILT)),
        27 => Some((HID_USAGE_PAGE_DIGITIZER, HID_USAGE_DIGITIZER_Y_TILT)),
        32 => Some((HID_USAGE_PAGE_CONSUMER, HID_USAGE_CONSUMER_VOLUME)),
        _ => None,
    }
}

pub fn relative_usage(code: usize) -> Option<(u16, u16)> {
    match code {
        0 => Some((HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_X)),
        1 => Some((HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_Y)),
        2 => Some((HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_Z)),
        3 => Some((HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_RX)),
        4 => Some((HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_RY)),
        5 => Some((HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_RZ)),
        6 => Some((HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_SLIDER)),
        7 => Some((HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_DIAL)),
        8 => Some((HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_WHEEL)),
        _ => None,
    }
}

/// Fixed-capacity `#![no_std]` HID report descriptor builder matching `dlls/winebus.sys/hid.c`.
pub struct HidDescriptorBuilder {
    pub data: [u8; MAX_HID_DESC_LEN],
    pub len: usize,
    pub next_report_id: [u8; 3], // 0=Input, 1=Output, 2=Feature
}

impl Default for HidDescriptorBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl HidDescriptorBuilder {
    pub const fn new() -> Self {
        Self {
            data: [0; MAX_HID_DESC_LEN],
            len: 0,
            next_report_id: [0; 3],
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data[..self.len]
    }

    #[inline]
    pub fn push_bytes(&mut self, bytes: &[u8]) -> bool {
        if self.len + bytes.len() > self.data.len() {
            return false;
        }
        self.data[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        true
    }

    #[inline]
    fn push_short2(&mut self, prefix: u8, val: u16) -> bool {
        self.push_bytes(&[prefix, (val & 0xFF) as u8, ((val >> 8) & 0xFF) as u8])
    }

    #[inline]
    fn push_short4(&mut self, prefix: u8, val: u32) -> bool {
        let b = val.to_le_bytes();
        self.push_bytes(&[prefix, b[0], b[1], b[2], b[3]])
    }

    pub fn begin_report_descriptor(&mut self, usage_page: u16, usage: u16) -> bool {
        self.len = 0;
        self.next_report_id = [0; 3];
        self.begin_collection(usage_page, usage, 0x01) // Application
    }

    pub fn end_report_descriptor(&mut self) -> bool {
        self.end_collection()
    }

    pub fn begin_collection(&mut self, usage_page: u16, usage: u16, col_type: u8) -> bool {
        // USAGE_PAGE(2), USAGE(2), COLLECTION(1)
        self.push_short2(0x06, usage_page)
            && self.push_short2(0x0A, usage)
            && self.push_bytes(&[0xA1, col_type])
    }

    pub fn end_collection(&mut self) -> bool {
        self.push_bytes(&[0xC0])
    }

    pub fn begin_input_report(&mut self, usage_page: u16, usage: u16, state: &mut HidState) -> bool {
        if state.report_len != 0 {
            return false;
        }
        self.next_report_id[0] = self.next_report_id[0].wrapping_add(1);
        let report_id = self.next_report_id[0];
        state.id = report_id;
        state.bit_size = 8;
        self.begin_collection(usage_page, usage, 0x00) // Physical
            && self.push_bytes(&[0x85, report_id]) // REPORT_ID(1)
    }

    pub fn end_input_report(&mut self, state: &mut HidState) -> bool {
        let report_len = (state.bit_size + 7) / 8;
        if report_len > MAX_REPORT_LEN {
            return false;
        }
        state.report_len = report_len;
        state.report_buf[..report_len].fill(0);
        state.last_report_buf[..report_len].fill(0);
        state.report_buf[0] = state.id;
        state.last_report_buf[0] = state.id;
        self.end_collection()
    }

    pub fn add_axes(
        &mut self,
        usage_page: u16,
        usages: &[u16],
        rel: bool,
        min: i32,
        max: i32,
        state: &mut HidState,
    ) -> bool {
        let count = usages.len();
        if count == 0 || count > 32 {
            return false;
        }
        if !rel && state.rel_axis_count != 0 {
            return false;
        }
        if state.button_count != 0 || state.hatswitch_count != 0 {
            return false;
        }
        if (state.bit_size % 8) != 0 {
            return false;
        }
        let offset = state.bit_size / 8;
        if rel {
            if state.rel_axis_count == 0 {
                state.rel_axis_start = offset;
            }
            state.rel_axis_count += count;
        } else {
            if state.abs_axis_count + count > MAX_ABS_AXES {
                return false;
            }
            if state.abs_axis_count == 0 {
                state.abs_axis_start = offset;
            }
            state.abs_axis_count += count;
        }
        state.bit_size += 32 * count;

        // USAGE_PAGE(1), COLLECTION(1, Physical), USAGE(2)*count, LOGICAL_MIN(4), LOGICAL_MAX(4),
        // REPORT_SIZE(1, 32), REPORT_COUNT(1, count), INPUT(1, Data|Var|(Rel|Abs)), END_COLLECTION
        if !self.push_bytes(&[0x05, (usage_page & 0xFF) as u8, 0xA1, 0x00]) {
            return false;
        }
        for &u in usages {
            if !self.push_short2(0x0A, u) {
                return false;
            }
        }
        let input_flags = if rel { 0x06 } else { 0x02 }; // Data|Var|(Rel|Abs)
        self.push_short4(0x17, min as u32)
            && self.push_short4(0x27, max as u32)
            && self.push_bytes(&[0x75, 32, 0x95, count as u8, 0x81, input_flags, 0xC0])
    }

    pub fn add_hatswitch(&mut self, count: usize, state: &mut HidState) -> bool {
        if count == 0 || state.button_count != 0 || (state.bit_size % 8) != 0 {
            return false;
        }
        if state.hatswitch_count == 0 {
            state.hatswitch_start = state.bit_size / 8;
        }
        state.hatswitch_count += count;
        state.bit_size += 4 * count;
        if (count % 2) != 0 {
            state.bit_size += 4;
        }
        let ok = self.push_bytes(&[
            0x05, 0x01, // USAGE_PAGE(1, Generic)
            0x09, 0x39, // USAGE(1, Hatswitch)
            0x15, 0x01, // LOGICAL_MIN(1, 1)
            0x25, 0x08, // LOGICAL_MAX(1, 8)
            0x75, 0x04, // REPORT_SIZE(1, 4)
        ]) && self.push_short4(0x97, count as u32) // REPORT_COUNT(4, count)
            && self.push_bytes(&[
                0x65, 0x00, // UNIT(1, None)
                0x81, 0x42, // INPUT(1, Data|Var|Abs|Null)
            ]);
        if !ok {
            return false;
        }
        if (count % 2) != 0 {
            self.push_bytes(&[
                0x95, 0x04, // REPORT_COUNT(1, 4)
                0x75, 0x01, // REPORT_SIZE(1, 1)
                0x81, 0x01, // INPUT(1, Cnst|Ary|Abs)
            ])
        } else {
            true
        }
    }

    pub fn add_buttons(
        &mut self,
        usage_page: u16,
        usage_min: u16,
        usage_max: u16,
        state: &mut HidState,
    ) -> bool {
        if usage_max < usage_min {
            return false;
        }
        let count = (usage_max - usage_min + 1) as usize;
        if (state.bit_size % 8) != 0 && state.button_count == 0 {
            return false;
        }
        if state.button_count == 0 {
            state.button_start = state.bit_size / 8;
        }
        state.button_count += count;
        state.bit_size += count;

        let ok = self.push_short2(0x06, usage_page)
            && self.push_short2(0x1A, usage_min)
            && self.push_short2(0x2A, usage_max)
            && self.push_bytes(&[0x15, 0x00, 0x25, 0x01])
            && self.push_short2(0x96, count as u16)
            && self.push_bytes(&[0x75, 0x01, 0x81, 0x02]); // REPORT_SIZE(1), INPUT(Data|Var|Abs)
        if !ok {
            return false;
        }
        let rem = count % 8;
        if rem != 0 {
            self.push_bytes(&[0x95, (8 - rem) as u8, 0x75, 0x01, 0x81, 0x03]) // Cnst|Var|Abs
        } else {
            true
        }
    }

    /// Add standard Wine XInput-compatible gamepad input report (exact layout of `hid_device_add_gamepad`).
    pub fn add_gamepad(&mut self, state: &mut HidState) -> bool {
        self.begin_input_report(HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_GAMEPAD, state)
            && self.add_axes(
                HID_USAGE_PAGE_GENERIC,
                &[HID_USAGE_GENERIC_X, HID_USAGE_GENERIC_Y],
                false,
                -32768,
                32767,
                state,
            )
            && self.add_axes(
                HID_USAGE_PAGE_GENERIC,
                &[HID_USAGE_GENERIC_RX, HID_USAGE_GENERIC_RY],
                false,
                -32768,
                32767,
                state,
            )
            && self.add_axes(
                HID_USAGE_PAGE_GENERIC,
                &[HID_USAGE_GENERIC_Z],
                false,
                0,
                32767,
                state,
            )
            && self.add_axes(
                HID_USAGE_PAGE_GENERIC,
                &[HID_USAGE_GENERIC_RZ],
                false,
                0,
                32767,
                state,
            )
            && self.add_hatswitch(1, state)
            && self.add_buttons(HID_USAGE_PAGE_BUTTON, 1, 14, state)
            && self.add_buttons(HID_USAGE_PAGE_VENDOR_DEFINED_BEGIN, 1, 8, state)
            && self.end_input_report(state)
    }

    fn append_haptics_template(&mut self, feat_id: u8, int_id: u8) -> bool {
        let ordinal3 = ((HID_USAGE_PAGE_ORDINAL as u32) << 16) | 3;
        self.push_short2(0x06, HID_USAGE_PAGE_HAPTICS)
            && self.push_bytes(&[
                0x09, HID_USAGE_HAPTICS_SIMPLE_CONTROLLER,
                0xA1, 0x02, // Logical
                0x85, feat_id,
                0x09, HID_USAGE_HAPTICS_WAVEFORM_LIST,
                0xA1, 0x04, // NamedArray
            ])
            && self.push_short4(0x0B, ordinal3)
            && self.push_bytes(&[
                0x75, 16, 0x95, 1, 0xB1, 0x42, // FEATURE Data|Var|Abs|Null
                0xC0,
                0x09, HID_USAGE_HAPTICS_DURATION_LIST,
                0xA1, 0x04,
            ])
            && self.push_short4(0x0B, ordinal3)
            && self.push_bytes(&[
                0x75, 16, 0x95, 1, 0xB1, 0x42,
                0xC0,
                0x09, HID_USAGE_HAPTICS_WAVEFORM_CUTOFF_TIME,
                0x66, 0x01, 0x10, // UNIT(2, 0x1001) seconds
                0x55, 0xFD,       // UNIT_EXPONENT(1, -3)
                0x17, 0x00, 0x00, 0x00, 0x00,
                0x27, 0xFF, 0xFF, 0xFF, 0x7F,
                0x75, 32, 0x95, 1, 0xB1, 0x02,
                0x65, 0x00, 0x55, 0x00,
                0x85, int_id,
                0x09, HID_USAGE_HAPTICS_INTENSITY,
                0x17, 0x00, 0x00, 0x00, 0x00,
                0x27, 0xFF, 0xFF, 0x00, 0x00,
                0x75, 16, 0x95, 1, 0x91, 0x02, // OUTPUT Data|Var|Abs
                0xC0,
            ])
    }

    /// Add standard Wine `hid_device_add_haptics` collections; returns `(features_report_id, intensity_report_id)`.
    pub fn add_haptics(&mut self) -> Option<(u8, u8)> {
        self.next_report_id[2] = self.next_report_id[2].wrapping_add(1);
        self.next_report_id[1] = self.next_report_id[1].wrapping_add(1);
        let feat_id = self.next_report_id[2];
        let int_id = self.next_report_id[1];
        let ok = self.append_haptics_template(feat_id, int_id)
            && self.append_haptics_template(feat_id, int_id)
            && self.push_bytes(&[0x05, 0x01])
            && self.push_short2(0x0A, HID_USAGE_GENERIC_Z)
            && self.push_bytes(&[0xA1, 0x00])
            && self.append_haptics_template(feat_id, int_id)
            && self.push_bytes(&[0xC0, 0x05, 0x01])
            && self.push_short2(0x0A, HID_USAGE_GENERIC_RZ)
            && self.push_bytes(&[0xA1, 0x00])
            && self.append_haptics_template(feat_id, int_id)
            && self.push_bytes(&[0xC0]);
        if ok { Some((feat_id, int_id)) } else { None }
    }
}

/// Build Wine's synthetic mouse report descriptor (`dlls/winebus.sys/unixlib.c`).
pub fn build_mouse_descriptor(state: &mut HidState) -> Option<HidDescriptorBuilder> {
    let mut b = HidDescriptorBuilder::new();
    if b.begin_report_descriptor(HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_MOUSE)
        && b.add_buttons(HID_USAGE_PAGE_BUTTON, 1, 3, state)
        && b.end_report_descriptor()
    {
        Some(b)
    } else {
        None
    }
}

/// Build Wine's synthetic keyboard report descriptor (`dlls/winebus.sys/unixlib.c`).
pub fn build_keyboard_descriptor(state: &mut HidState) -> Option<HidDescriptorBuilder> {
    let mut b = HidDescriptorBuilder::new();
    if b.begin_report_descriptor(HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_KEYBOARD)
        && b.add_buttons(HID_USAGE_PAGE_KEYBOARD, 0, 101, state)
        && b.end_report_descriptor()
    {
        Some(b)
    } else {
        None
    }
}

/// Per-device evdev -> HID axis/button mapping table.
#[derive(Clone)]
pub struct DeviceAxisButtonMap {
    pub kind: ControllerKind,
    pub is_gamepad: bool,
    pub abs_min: [i32; ABS_CNT],
    pub abs_max: [i32; ABS_CNT],
    pub abs_map: [u8; ABS_CNT], // 1-based HID axis index
    pub rel_map: [u8; REL_CNT], // 1-based HID rel axis index
    pub hat_map: [u8; 8],       // 1-based HID hat index for ABS_HAT0X..ABS_HAT3Y
    pub button_map: [u8; KEY_CNT], // 1-based HID button index
    pub hat_count: usize,
    pub button_count: usize,
    pub digital_triggers: bool, // Switch Pro ZL/ZR map BTN_TL2/BTN_TR2 -> Z/RZ axes
}

impl Default for DeviceAxisButtonMap {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceAxisButtonMap {
    pub const fn new() -> Self {
        Self {
            kind: ControllerKind::Generic,
            is_gamepad: false,
            abs_min: [0; ABS_CNT],
            abs_max: [0; ABS_CNT],
            abs_map: [0; ABS_CNT],
            rel_map: [0; REL_CNT],
            hat_map: [0; 8],
            button_map: [0; KEY_CNT],
            hat_count: 0,
            button_count: 0,
            digital_triggers: false,
        }
    }

    /// Build mapping profile for a controller given its VID/PID and Linux capability bitmasks.
    pub fn build_for_device(
        vid: u16,
        pid: u16,
        abs_bits: &[u8],
        rel_bits: &[u8],
        key_bits: &[u8],
        abs_ranges: &[(i32, i32); ABS_CNT],
        force_gamepad: bool,
    ) -> Self {
        let mut m = Self::new();
        let kind = classify_controller(vid, pid);
        m.kind = kind;

        let mut raw_axis_count = 0usize;
        for i in 0..ABS_CNT {
            if absolute_usage(i).is_none() || !test_bit(abs_bits, i) {
                continue;
            }
            raw_axis_count += 1;
            m.abs_map[i] = raw_axis_count as u8;
            m.abs_min[i] = abs_ranges[i].0;
            m.abs_max[i] = abs_ranges[i].1;
        }

        let mut rel_count = 0usize;
        for i in 0..REL_CNT {
            if relative_usage(i).is_none() || !test_bit(rel_bits, i) {
                continue;
            }
            rel_count += 1;
            m.rel_map[i] = rel_count as u8;
        }

        let mut i = ABS_HAT0X;
        while i <= ABS_HAT3X {
            if test_bit(abs_bits, i) {
                m.hat_count += 1;
                m.hat_map[i - ABS_HAT0X] = m.hat_count as u8;
                m.hat_map[i - ABS_HAT0X + 1] = m.hat_count as u8;
            }
            i += 2;
        }

        let mut raw_btn_count = 0usize;
        for code in BTN_MISC..KEY_CNT {
            if !test_bit(key_bits, code) {
                continue;
            }
            if raw_btn_count < 255 {
                raw_btn_count += 1;
                m.button_map[code] = raw_btn_count as u8;
            }
        }
        m.button_count = raw_btn_count;

        let is_known = kind != ControllerKind::Generic;
        let generic_gamepad =
            raw_axis_count == 6 && raw_btn_count >= if m.hat_count > 0 { 10 } else { 14 };
        m.is_gamepad = force_gamepad || is_known || generic_gamepad;

        if m.is_gamepad {
            m.abs_map = [0; ABS_CNT];
            m.button_map = [0; KEY_CNT];
            m.button_count = 0;

            match kind {
                ControllerKind::SwitchPro => {
                    // hid-nintendo reports sticks on ABS_X/ABS_Y/ABS_RX/ABS_RY and digital ZL/ZR.
                    if test_bit(abs_bits, ABS_X) { m.abs_map[ABS_X] = 1; }
                    if test_bit(abs_bits, ABS_Y) { m.abs_map[ABS_Y] = 2; }
                    if test_bit(abs_bits, ABS_RX) { m.abs_map[ABS_RX] = 3; }
                    if test_bit(abs_bits, ABS_RY) { m.abs_map[ABS_RY] = 4; }
                    m.digital_triggers =
                        !test_bit(abs_bits, ABS_Z) && !test_bit(abs_bits, ABS_RZ);
                    if test_bit(abs_bits, ABS_Z) { m.abs_map[ABS_Z] = 5; }
                    if test_bit(abs_bits, ABS_RZ) { m.abs_map[ABS_RZ] = 6; }
                }
                ControllerKind::Xbox360
                | ControllerKind::XboxOne
                | ControllerKind::XboxSeries
                | ControllerKind::DualShock4
                | ControllerKind::DualSense => {
                    // Standard Linux xpad/hid-sony/hid-playstation order:
                    // ABS_X=1, ABS_Y=2, ABS_Z=5(LT), ABS_RX=3, ABS_RY=4, ABS_RZ=6(RT)
                    if test_bit(abs_bits, ABS_X) { m.abs_map[ABS_X] = 1; }
                    if test_bit(abs_bits, ABS_Y) { m.abs_map[ABS_Y] = 2; }
                    if test_bit(abs_bits, ABS_RX) { m.abs_map[ABS_RX] = 3; }
                    if test_bit(abs_bits, ABS_RY) { m.abs_map[ABS_RY] = 4; }
                    if test_bit(abs_bits, ABS_Z) {
                        m.abs_map[ABS_Z] = 5;
                    } else if test_bit(abs_bits, ABS_BRAKE) {
                        m.abs_map[ABS_BRAKE] = 5;
                    }
                    if test_bit(abs_bits, ABS_RZ) {
                        m.abs_map[ABS_RZ] = 6;
                    } else if test_bit(abs_bits, ABS_GAS) {
                        m.abs_map[ABS_GAS] = 6;
                    }
                    if m.abs_map[ABS_Z] == 0 && m.abs_map[ABS_BRAKE] == 0 && test_bit(key_bits, BTN_TL2) {
                        m.digital_triggers = true;
                    }
                }
                ControllerKind::Generic => {
                    const GAMEPAD_AXES: [u8; 6] = [1, 2, 5, 3, 4, 6];
                    let mut idx = 0usize;
                    for a in 0..ABS_CNT {
                        if idx >= GAMEPAD_AXES.len() {
                            break;
                        }
                        if absolute_usage(a).is_none() || !test_bit(abs_bits, a) {
                            continue;
                        }
                        m.abs_map[a] = GAMEPAD_AXES[idx];
                        idx += 1;
                    }
                    if !test_bit(abs_bits, ABS_Z) && !test_bit(abs_bits, ABS_RZ) && test_bit(key_bits, BTN_TL2) {
                        m.digital_triggers = true;
                    }
                }
            }

            // Positional XInput button order matching dlls/winebus.sys/bus_udev.c.
            // Note Switch Pro physical labels are swapped relative to Xbox; Linux hid-nintendo
            // exposes BTN_SOUTH (0x130) at South position and BTN_EAST (0x131) at East position.
            const GAMEPAD_BUTTONS: [usize; 15] = [
                BTN_A,
                BTN_B,
                BTN_X,
                BTN_Y,
                BTN_TL,
                BTN_TR,
                BTN_SELECT,
                BTN_START,
                BTN_THUMBL,
                BTN_THUMBR,
                BTN_MODE,
                BTN_C,
                BTN_Z,
                BTN_TL2,
                BTN_TR2,
            ];
            let max_btns = if m.hat_count > 0 { 11 } else { 15 };
            for &btn in &GAMEPAD_BUTTONS {
                if !test_bit(key_bits, btn) {
                    continue;
                }
                if m.button_count >= max_btns {
                    break;
                }
                m.button_count += 1;
                m.button_map[btn] = if m.hat_count > 0 && m.button_count == 11 {
                    17 // vendor button 1 (Guide/Home) matching bus_udev.c
                } else {
                    m.button_count as u8
                };
            }

            for code in BTN_MISC..KEY_CNT {
                if (BTN_GAMEPAD..BTN_DIGI).contains(&code)
                    || (BTN_DPAD_UP..=BTN_DPAD_RIGHT).contains(&code)
                {
                    continue;
                }
                if m.button_count >= max_btns {
                    break;
                }
                if !test_bit(key_bits, code) || m.button_map[code] != 0 {
                    continue;
                }
                m.button_count += 1;
                m.button_map[code] = if m.hat_count > 0 && m.button_count == 11 {
                    17
                } else {
                    m.button_count as u8
                };
            }
        }

        m
    }
}

/// Pure `#![no_std]` HID input report state matching `struct hid_device_state` in `hid.c`.
#[derive(Clone)]
pub struct HidState {
    pub bit_size: usize,
    pub abs_axis_start: usize,
    pub abs_axis_count: usize,
    pub rel_axis_start: usize,
    pub rel_axis_count: usize,
    pub hatswitch_start: usize,
    pub hatswitch_count: usize,
    pub button_start: usize,
    pub button_count: usize,
    pub report_len: usize,
    pub report_buf: [u8; MAX_REPORT_LEN],
    pub last_report_buf: [u8; MAX_REPORT_LEN],
    pub dropped: bool,
    pub id: u8,
}

impl Default for HidState {
    fn default() -> Self {
        Self::new()
    }
}

impl HidState {
    pub const fn new() -> Self {
        Self {
            bit_size: 0,
            abs_axis_start: 0,
            abs_axis_count: 0,
            rel_axis_start: 0,
            rel_axis_count: 0,
            hatswitch_start: 0,
            hatswitch_count: 0,
            button_start: 0,
            button_count: 0,
            report_len: 0,
            report_buf: [0; MAX_REPORT_LEN],
            last_report_buf: [0; MAX_REPORT_LEN],
            dropped: false,
            id: 0,
        }
    }

    pub fn report_slice(&self) -> &[u8] {
        &self.report_buf[..self.report_len]
    }

    pub fn set_abs_axis(&mut self, index: usize, value: i32) -> bool {
        if index >= self.abs_axis_count {
            return false;
        }
        let off = self.abs_axis_start + index * 4;
        if off + 4 > self.report_buf.len() {
            return false;
        }
        self.report_buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
        true
    }

    pub fn set_rel_axis(&mut self, index: usize, value: i32) -> bool {
        if index >= self.rel_axis_count {
            return false;
        }
        let off = self.rel_axis_start + index * 4;
        if off + 4 > self.report_buf.len() {
            return false;
        }
        self.report_buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
        true
    }

    pub fn set_button(&mut self, index: usize, is_set: bool) -> bool {
        if index >= self.button_count {
            return false;
        }
        let off = self.button_start + (index / 8);
        if off >= self.report_buf.len() {
            return false;
        }
        let mask = 1u8 << (index % 8);
        if is_set {
            self.report_buf[off] |= mask;
        } else {
            self.report_buf[off] &= !mask;
        }
        true
    }

    fn hatswitch_decompose(raw: u8, index: usize) -> (i32, i32) {
        let v = if (index % 2) != 0 { raw >> 4 } else { raw & 0x0F };
        let x = match v {
            8 | 7 | 6 => -1,
            2 | 3 | 4 => 1,
            _ => 0,
        };
        let y = match v {
            8 | 1 | 2 => -1,
            6 | 5 | 4 => 1,
            _ => 0,
        };
        (x, y)
    }

    fn hatswitch_compose(x: i32, y: i32, raw: &mut u8, index: usize) {
        let v: u8 = match (x.signum(), y.signum()) {
            (0, -1) => 1,
            (1, -1) => 2,
            (1, 0) => 3,
            (1, 1) => 4,
            (0, 1) => 5,
            (-1, 1) => 6,
            (-1, 0) => 7,
            (-1, -1) => 8,
            _ => 0,
        };
        if (index % 2) != 0 {
            *raw = (*raw & 0x0F) | (v << 4);
        } else {
            *raw = (*raw & 0xF0) | v;
        }
    }

    pub fn set_hatswitch_x(&mut self, index: usize, new_x: i32) -> bool {
        if index >= self.hatswitch_count {
            return false;
        }
        let off = self.hatswitch_start + index / 2;
        if off >= self.report_buf.len() {
            return false;
        }
        let (_, y) = Self::hatswitch_decompose(self.report_buf[off], index);
        Self::hatswitch_compose(new_x, y, &mut self.report_buf[off], index);
        true
    }

    pub fn set_hatswitch_y(&mut self, index: usize, new_y: i32) -> bool {
        if index >= self.hatswitch_count {
            return false;
        }
        let off = self.hatswitch_start + index / 2;
        if off >= self.report_buf.len() {
            return false;
        }
        let (x, _) = Self::hatswitch_decompose(self.report_buf[off], index);
        Self::hatswitch_compose(x, new_y, &mut self.report_buf[off], index);
        true
    }

    pub fn sync_report(&mut self) -> bool {
        let dropped = self.dropped;
        if !dropped {
            self.last_report_buf[..self.report_len].copy_from_slice(&self.report_buf[..self.report_len]);
        } else {
            self.report_buf[..self.report_len].copy_from_slice(&self.last_report_buf[..self.report_len]);
        }
        self.dropped = false;
        !dropped
    }

    pub fn drop_report(&mut self) {
        self.dropped = true;
    }

    /// Scale a raw evdev axis value into Wine's gamepad range (`-32768..=32767`, triggers `0..=32767`).
    #[inline]
    pub fn scale_gamepad_axis(slot_1based: u8, value: i32, min: i32, max: i32) -> i32 {
        let range = (max as i64) - (min as i64);
        if range <= 0 {
            return 0;
        }
        let delta = (value.clamp(min, max) as i64) - (min as i64);
        if slot_1based == 5 || slot_1based == 6 {
            ((delta * 32767) / range) as i32
        } else {
            let scaled = ((delta * 65535) / range - 32768) as i32;
            if slot_1based == 2 || slot_1based == 4 {
                scaled.saturating_neg().saturating_sub(1).clamp(-32768, 32767)
            } else {
                scaled.clamp(-32768, 32767)
            }
        }
    }

    /// Translate a single Linux `input_event` into the current HID input report.
    /// Returns `true` on `EV_SYN/SYN_REPORT` when a report should be emitted.
    pub fn encode_evdev_event(
        &mut self,
        map: &DeviceAxisButtonMap,
        ev_type: u16,
        code: u16,
        value: i32,
    ) -> bool {
        let code_usize = code as usize;
        match ev_type {
            EV_SYN => match code {
                SYN_REPORT => self.sync_report(),
                SYN_DROPPED => {
                    self.drop_report();
                    false
                }
                _ => false,
            },
            EV_KEY => {
                if code_usize >= KEY_CNT {
                    return false;
                }
                if map.is_gamepad && map.digital_triggers {
                    if code_usize == BTN_TL2 {
                        self.set_abs_axis(4, if value != 0 { 32767 } else { 0 });
                    } else if code_usize == BTN_TR2 {
                        self.set_abs_axis(5, if value != 0 { 32767 } else { 0 });
                    }
                }
                if map.is_gamepad && map.hat_count == 0 {
                    match code_usize {
                        BTN_DPAD_UP => {
                            self.set_hatswitch_y(0, if value != 0 { -1 } else { 0 });
                            self.set_button(10, value != 0);
                            return false;
                        }
                        BTN_DPAD_RIGHT => {
                            self.set_hatswitch_x(0, if value != 0 { 1 } else { 0 });
                            self.set_button(11, value != 0);
                            return false;
                        }
                        BTN_DPAD_DOWN => {
                            self.set_hatswitch_y(0, if value != 0 { 1 } else { 0 });
                            self.set_button(12, value != 0);
                            return false;
                        }
                        BTN_DPAD_LEFT => {
                            self.set_hatswitch_x(0, if value != 0 { -1 } else { 0 });
                            self.set_button(13, value != 0);
                            return false;
                        }
                        _ => {}
                    }
                }
                let btn = map.button_map[code_usize];
                if btn == 0 {
                    return false;
                }
                let idx = (btn - 1) as usize;
                if map.is_gamepad && map.hat_count == 0 {
                    match btn {
                        11 => { self.set_hatswitch_y(0, if value != 0 { -1 } else { 0 }); }
                        12 => { self.set_hatswitch_x(0, if value != 0 { 1 } else { 0 }); }
                        13 => { self.set_hatswitch_y(0, if value != 0 { 1 } else { 0 }); }
                        14 => { self.set_hatswitch_x(0, if value != 0 { -1 } else { 0 }); }
                        _ => {}
                    }
                }
                self.set_button(idx, value != 0);
                false
            }
            EV_ABS => {
                if code_usize >= ABS_CNT {
                    return false;
                }
                if !(ABS_HAT0X..=ABS_HAT3Y).contains(&code_usize) {
                    let slot = map.abs_map[code_usize];
                    if slot == 0 {
                        return false;
                    }
                    let scaled = if map.is_gamepad {
                        Self::scale_gamepad_axis(
                            slot,
                            value,
                            map.abs_min[code_usize],
                            map.abs_max[code_usize],
                        )
                    } else {
                        value
                    };
                    self.set_abs_axis((slot - 1) as usize, scaled);
                } else {
                    let hat = map.hat_map[code_usize - ABS_HAT0X];
                    if hat == 0 {
                        return false;
                    }
                    let hat_idx = (hat - 1) as usize;
                    if ((code_usize - ABS_HAT0X) % 2) != 0 {
                        if map.is_gamepad {
                            self.set_button(10, value < 0);
                            self.set_button(12, value > 0);
                        }
                        self.set_hatswitch_y(hat_idx, value);
                    } else {
                        if map.is_gamepad {
                            self.set_button(13, value < 0);
                            self.set_button(11, value > 0);
                        }
                        self.set_hatswitch_x(hat_idx, value);
                    }
                }
                false
            }
            EV_REL => {
                if code_usize >= REL_CNT {
                    return false;
                }
                let slot = map.rel_map[code_usize];
                if slot == 0 {
                    return false;
                }
                self.set_rel_axis((slot - 1) as usize, value);
                false
            }
            _ => false,
        }
    }
}

/// Synthesize the complete HID descriptor for a mapped evdev device (gamepad or generic).
pub fn build_evdev_descriptor(
    map: &DeviceAxisButtonMap,
    device_usage: (u16, u16),
    has_rumble: bool,
    state: &mut HidState,
) -> Option<(HidDescriptorBuilder, Option<(u8, u8)>)> {
    let mut b = HidDescriptorBuilder::new();
    if !b.begin_report_descriptor(device_usage.0, device_usage.1) {
        return None;
    }
    if map.is_gamepad {
        if !b.add_gamepad(state) {
            return None;
        }
    } else {
        if !b.begin_input_report(device_usage.0, device_usage.1, state) {
            return None;
        }
        for i in 0..ABS_CNT {
            if map.abs_map[i] == 0 {
                continue;
            }
            let (page, usage) = absolute_usage(i)?;
            if !b.add_axes(page, &[usage], false, map.abs_min[i], map.abs_max[i], state) {
                return None;
            }
        }
        for i in 0..REL_CNT {
            if map.rel_map[i] == 0 {
                continue;
            }
            let (page, usage) = relative_usage(i)?;
            if !b.add_axes(page, &[usage], true, i32::MIN, i32::MAX, state) {
                return None;
            }
        }
        if map.hat_count > 0 && !b.add_hatswitch(map.hat_count, state) {
            return None;
        }
        if map.button_count > 0
            && !b.add_buttons(HID_USAGE_PAGE_BUTTON, 1, map.button_count as u16, state)
        {
            return None;
        }
        if !b.end_input_report(state) {
            return None;
        }
    }
    let haptics_ids = if has_rumble {
        Some(b.add_haptics()?)
    } else {
        None
    };
    if !b.end_report_descriptor() {
        return None;
    }
    Some((b, haptics_ids))
}

/// Extract NUL-separated `KEY=VAL` payload from either a raw kernel kobject uevent
/// (netlink group 1) or a `libudev` monitor packet (netlink group 2, 40-byte header
/// starting with `"libudev\0"` and big-endian magic `0xfeedcafe`).
pub fn extract_uevent_payload(buf: &[u8]) -> Option<&[u8]> {
    const LIBUDEV_PREFIX: &[u8] = b"libudev\0";
    const LIBUDEV_MAGIC_BE: [u8; 4] = [0xFE, 0xED, 0xCA, 0xFE];
    const LIBUDEV_HEADER_LEN: usize = 40;

    if buf.starts_with(LIBUDEV_PREFIX) {
        if buf.len() < LIBUDEV_HEADER_LEN || buf[8..12] != LIBUDEV_MAGIC_BE {
            return None;
        }
        let props_off = u32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]) as usize;
        let props_len = u32::from_ne_bytes([buf[20], buf[21], buf[22], buf[23]]) as usize;
        if props_off < LIBUDEV_HEADER_LEN || props_off > buf.len() {
            return None;
        }
        let end = props_off.saturating_add(props_len).min(buf.len());
        Some(&buf[props_off..end])
    } else {
        Some(buf)
    }
}

/// Match exact `<prefix><digits>` (e.g. `hidraw4`, `event12`).
pub fn is_numbered_name(name: &[u8], prefix: &[u8]) -> bool {
    if name.len() <= prefix.len() || &name[..prefix.len()] != prefix {
        return false;
    }
    name[prefix.len()..].iter().all(|b| b.is_ascii_digit())
}

/// Normalize `DEVNAME=` from either kernel uevent (`input/event7`, `hidraw4`) or
/// `systemd-udevd` monitor packet (`/dev/input/event7`, `/dev/hidraw4`).
pub fn parse_devname_base(devname: &[u8], is_hidraw: bool) -> Option<&[u8]> {
    let stripped = devname.strip_prefix(b"/dev/").unwrap_or(devname);
    if is_hidraw {
        is_numbered_name(stripped, b"hidraw").then_some(stripped)
    } else {
        let tail = stripped.strip_prefix(b"input/").unwrap_or(stripped);
        is_numbered_name(tail, b"event").then_some(tail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_bit(bits: &mut [u8], bit: usize) {
        bits[bit >> 3] |= 1 << (bit & 7);
    }

    fn standard_abs_ranges() -> [(i32, i32); ABS_CNT] {
        let mut r = [(0, 255); ABS_CNT];
        r[ABS_X] = (-32768, 32767);
        r[ABS_Y] = (-32768, 32767);
        r[ABS_RX] = (-32768, 32767);
        r[ABS_RY] = (-32768, 32767);
        r[ABS_Z] = (0, 255);
        r[ABS_RZ] = (0, 255);
        r
    }

    fn standard_gamepad_caps() -> ([u8; 8], [u8; 2], [u8; 96]) {
        let mut abs = [0u8; 8];
        for a in [ABS_X, ABS_Y, ABS_Z, ABS_RX, ABS_RY, ABS_RZ, ABS_HAT0X, ABS_HAT0Y] {
            set_bit(&mut abs, a);
        }
        let rel = [0u8; 2];
        let mut key = [0u8; 96];
        for b in [
            BTN_A, BTN_B, BTN_X, BTN_Y, BTN_TL, BTN_TR, BTN_SELECT, BTN_START, BTN_MODE,
            BTN_THUMBL, BTN_THUMBR,
        ] {
            set_bit(&mut key, b);
        }
        (abs, rel, key)
    }

    #[test]
    fn classifies_all_standard_controllers() {
        assert_eq!(classify_controller(0x045E, 0x028E), ControllerKind::Xbox360);
        assert_eq!(classify_controller(0x045E, 0x02EA), ControllerKind::XboxOne);
        assert_eq!(classify_controller(0x045E, 0x0B12), ControllerKind::XboxSeries);
        assert_eq!(classify_controller(0x054C, 0x09CC), ControllerKind::DualShock4);
        assert_eq!(classify_controller(0x054C, 0x0CE6), ControllerKind::DualSense);
        assert_eq!(classify_controller(0x057E, 0x2009), ControllerKind::SwitchPro);
        assert_eq!(classify_controller(0x2563, 0x0575), ControllerKind::Generic);
    }

    #[test]
    fn synthesizes_gamepad_descriptor_and_haptics() {
        let (abs, rel, key) = standard_gamepad_caps();
        let ranges = standard_abs_ranges();
        for (vid, pid) in [
            (0x045E, 0x028E),
            (0x045E, 0x02EA),
            (0x045E, 0x0B12),
            (0x054C, 0x09CC),
            (0x054C, 0x0CE6),
            (0x2563, 0x0575),
        ] {
            let map = DeviceAxisButtonMap::build_for_device(vid, pid, &abs, &rel, &key, &ranges, false);
            assert!(map.is_gamepad, "expected gamepad for {vid:04x}:{pid:04x}");
            let mut state = HidState::new();
            let (desc, haptics) =
                build_evdev_descriptor(&map, (HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_GAMEPAD), true, &mut state)
                    .expect("descriptor build failed");
            let bytes = desc.as_slice();
            assert_eq!(bytes[0], 0x06); // USAGE_PAGE(2)
            assert_eq!(*bytes.last().unwrap(), 0xC0); // END_COLLECTION
            assert!(bytes.len() > 500 && bytes.len() < MAX_HID_DESC_LEN);
            // Trigger haptic collections must select Generic Desktop page before Z/RZ usages.
            assert!(bytes.windows(7).any(|w| w == [0x05, 0x01, 0x0A, 0x32, 0x00, 0xA1, 0x00]));
            assert!(bytes.windows(7).any(|w| w == [0x05, 0x01, 0x0A, 0x35, 0x00, 0xA1, 0x00]));
            assert_eq!(haptics, Some((1, 1)));
            assert_eq!(state.report_len, 29);
            assert_eq!(state.report_buf[0], 1);
        }
    }

    #[test]
    fn encodes_axes_buttons_and_hat_for_xbox_ds4_dualsense() {
        let (abs, rel, key) = standard_gamepad_caps();
        let ranges = standard_abs_ranges();
        for (vid, pid) in [(0x045E, 0x028E), (0x045E, 0x0B12), (0x054C, 0x05C4), (0x054C, 0x0CE6)] {
            let map = DeviceAxisButtonMap::build_for_device(vid, pid, &abs, &rel, &key, &ranges, false);
            let mut state = HidState::new();
            assert!(build_evdev_descriptor(&map, (1, 5), false, &mut state).is_some());

            assert!(!state.encode_evdev_event(&map, EV_ABS, ABS_X as u16, 32767));
            assert!(!state.encode_evdev_event(&map, EV_ABS, ABS_Y as u16, -32768)); // inverted -> +32767
            assert!(!state.encode_evdev_event(&map, EV_ABS, ABS_Z as u16, 255)); // LT -> 32767
            assert!(!state.encode_evdev_event(&map, EV_ABS, ABS_RZ as u16, 128)); // RT ~ 16447
            assert!(!state.encode_evdev_event(&map, EV_ABS, ABS_HAT0X as u16, 1)); // E
            assert!(!state.encode_evdev_event(&map, EV_ABS, ABS_HAT0Y as u16, -1)); // N -> NE (2)
            assert!(!state.encode_evdev_event(&map, EV_KEY, BTN_A as u16, 1)); // bit 0 of byte 26
            assert!(!state.encode_evdev_event(&map, EV_KEY, BTN_MODE as u16, 1)); // vendor btn 17 -> byte 28 bit 0
            assert!(state.encode_evdev_event(&map, EV_SYN, SYN_REPORT, 0));

            let rep = state.report_slice();
            assert_eq!(rep.len(), 29);
            assert_eq!(i32::from_le_bytes(rep[1..5].try_into().unwrap()), 32767);
            assert_eq!(i32::from_le_bytes(rep[5..9].try_into().unwrap()), 32767);
            assert_eq!(i32::from_le_bytes(rep[17..21].try_into().unwrap()), 32767);
            let rt = i32::from_le_bytes(rep[21..25].try_into().unwrap());
            assert!((16000..=17000).contains(&rt), "unexpected RT={rt}");
            assert_eq!(rep[25] & 0x0F, 2); // NE
            assert_eq!(rep[26] & 0x01, 1); // BTN_A
            assert_eq!(rep[28] & 0x01, 1); // BTN_MODE mapped to vendor button 1
        }
    }

    #[test]
    fn encodes_switch_pro_digital_triggers_and_dpad_hat() {
        let mut abs = [0u8; 8];
        for a in [ABS_X, ABS_Y, ABS_RX, ABS_RY, ABS_HAT0X, ABS_HAT0Y] {
            set_bit(&mut abs, a);
        }
        let rel = [0u8; 2];
        let mut key = [0u8; 96];
        for b in [
            BTN_A, BTN_B, BTN_X, BTN_Y, BTN_TL, BTN_TR, BTN_TL2, BTN_TR2, BTN_SELECT, BTN_START,
            BTN_MODE, BTN_THUMBL, BTN_THUMBR,
        ] {
            set_bit(&mut key, b);
        }
        let ranges = standard_abs_ranges();
        let map = DeviceAxisButtonMap::build_for_device(0x057E, 0x2009, &abs, &rel, &key, &ranges, false);
        assert!(map.is_gamepad);
        assert!(map.digital_triggers);

        let mut state = HidState::new();
        assert!(build_evdev_descriptor(&map, (1, 5), true, &mut state).is_some());
        state.encode_evdev_event(&map, EV_KEY, BTN_TL2 as u16, 1);
        state.encode_evdev_event(&map, EV_KEY, BTN_TR2 as u16, 1);
        state.encode_evdev_event(&map, EV_ABS, ABS_HAT0X as u16, -1);
        state.encode_evdev_event(&map, EV_ABS, ABS_HAT0Y as u16, 1); // SW = 6
        assert!(state.encode_evdev_event(&map, EV_SYN, SYN_REPORT, 0));

        let rep = state.report_slice();
        assert_eq!(i32::from_le_bytes(rep[17..21].try_into().unwrap()), 32767);
        assert_eq!(i32::from_le_bytes(rep[21..25].try_into().unwrap()), 32767);
        assert_eq!(rep[25] & 0x0F, 6);

        // SYN_DROPPED rolls back unsynced report changes
        state.encode_evdev_event(&map, EV_KEY, BTN_A as u16, 1);
        assert!(!state.encode_evdev_event(&map, EV_SYN, SYN_DROPPED, 0));
        assert!(!state.encode_evdev_event(&map, EV_SYN, SYN_REPORT, 0));
        assert_eq!(state.report_slice()[26] & 0x01, 0);
    }

    #[test]
    fn encodes_generic_non_gamepad_joystick_descriptor() {
        let mut abs = [0u8; 8];
        set_bit(&mut abs, ABS_X);
        set_bit(&mut abs, ABS_Y);
        let rel = [0u8; 2];
        let mut key = [0u8; 96];
        set_bit(&mut key, BTN_MISC);
        set_bit(&mut key, BTN_MISC + 1);
        let mut ranges = [(0, 0); ABS_CNT];
        ranges[ABS_X] = (0, 1023);
        ranges[ABS_Y] = (0, 1023);

        let map = DeviceAxisButtonMap::build_for_device(0x1234, 0x5678, &abs, &rel, &key, &ranges, false);
        assert!(!map.is_gamepad);
        let mut state = HidState::new();
        assert!(build_evdev_descriptor(&map, (1, 4), false, &mut state).is_some());
        state.encode_evdev_event(&map, EV_ABS, ABS_X as u16, 777);
        state.encode_evdev_event(&map, EV_KEY, (BTN_MISC + 1) as u16, 1);
        assert!(state.encode_evdev_event(&map, EV_SYN, SYN_REPORT, 0));
        let rep = state.report_slice();
        assert_eq!(i32::from_le_bytes(rep[1..5].try_into().unwrap()), 777);
        assert_eq!(rep[9], 0x02);
    }

    #[test]
    fn hidraw_env_precedence_and_eacces_fallback() {
        // Default: DS4/DualSense prefer hidraw; Xbox/Generic prefer evdev
        assert!(should_enable_hidraw(0x054C, 0x09CC, false, None, None, 1, 5, false));
        assert!(should_enable_hidraw(0x054C, 0x0CE6, false, None, None, 1, 5, false));
        assert!(!should_enable_hidraw(0x045E, 0x028E, false, None, None, 1, 5, false));

        // PROTON_ENABLE_HIDRAW enables Xbox / specific VID:PID (case-insensitive)
        assert!(should_enable_hidraw(0x045E, 0x028E, false, None, Some(b"1"), 1, 5, false));
        assert!(should_enable_hidraw(
            0x045E, 0x028E, false, None, Some(b"0x045e/0x028E"), 1, 5, false
        ));
        assert!(!should_enable_hidraw(
            0x045E, 0x02EA, false, None, Some(b"0x045e/0x028E"), 1, 5, false
        ));

        // PROTON_DISABLE_HIDRAW overrides PROTON_ENABLE_HIDRAW
        assert!(!should_enable_hidraw(0x054C, 0x0CE6, false, Some(b"1"), Some(b"1"), 1, 5, false));
        assert!(!should_enable_hidraw(
            0x054C, 0x0CE6, false, Some(b"0X054C/0X0CE6"), Some(b"1"), 1, 5, false
        ));
        // Registry DisableHidraw overrides everything
        assert!(!should_enable_hidraw(0x054C, 0x0CE6, true, None, Some(b"1"), 1, 5, false));
        // Digitizer, mouse, keyboard always disabled even when PROTON_ENABLE_HIDRAW=1
        assert!(!should_enable_hidraw(0x054C, 0x0CE6, false, None, Some(b"1"), 0x0D, 0x04, false));
        assert!(!should_enable_hidraw(0x1234, 0x5678, false, None, None, 0x01, 0x02, false));
        assert!(!should_enable_hidraw(0x1234, 0x5678, false, None, None, 0x01, 0x06, false));

        // Backend selection: prefers hidraw when open succeeds, falls back on EACCES/EPERM
        assert_eq!(resolve_backend(true, None, true, true), InputBackend::Hidraw);
        assert_eq!(resolve_backend(true, Some(ERRNO_EACCES), true, true), InputBackend::Evdev);
        assert_eq!(resolve_backend(true, Some(ERRNO_EPERM), true, true), InputBackend::Evdev);
        assert_eq!(resolve_backend(true, Some(ERRNO_ENOENT), true, true), InputBackend::Evdev);
        assert_eq!(resolve_backend(false, None, true, true), InputBackend::Evdev);
        assert_eq!(resolve_backend(true, Some(ERRNO_EACCES), false, true), InputBackend::Skip);
        assert_eq!(resolve_backend(true, Some(ERRNO_EACCES), true, false), InputBackend::Skip);
        // Unknown error (e.g. EIO) does not silently fall back unless desired
        assert_eq!(resolve_backend(true, Some(5), true, true), InputBackend::Skip);

        // Evdev suppression only happens when hidraw is allowed and preferred
        assert!(should_suppress_evdev_for_hidraw(0x054C, 0x0CE6, false, None, None));
        assert!(!should_suppress_evdev_for_hidraw(0x054C, 0x0CE6, false, Some(b"1"), Some(b"1")));
        assert!(!should_suppress_evdev_for_hidraw(0x045E, 0x028E, false, None, None));
        assert!(should_suppress_evdev_for_hidraw(0x045E, 0x028E, false, None, Some(b"1")));
    }

    #[test]
    fn mouse_and_keyboard_descriptors_match_wine() {
        let mut ms = HidState::new();
        let md = build_mouse_descriptor(&mut ms).unwrap();
        assert_eq!(md.as_slice()[0], 0x06);
        assert_eq!(*md.as_slice().last().unwrap(), 0xC0);
        assert_eq!(ms.button_count, 3);

        let mut ks = HidState::new();
        let kd = build_keyboard_descriptor(&mut ks).unwrap();
        assert_eq!(kd.as_slice()[0], 0x06);
        assert_eq!(*kd.as_slice().last().unwrap(), 0xC0);
        assert_eq!(ks.button_count, 102);
    }

    #[test]
    fn uevent_payload_and_devname_parsing() {
        // Raw kernel kobject uevent
        let raw = b"add@/devices/foo\0ACTION=add\0SUBSYSTEM=input\0DEVNAME=input/event7\0";
        assert_eq!(extract_uevent_payload(raw), Some(&raw[..]));
        assert_eq!(parse_devname_base(b"input/event7", false), Some(&b"event7"[..]));
        assert_eq!(parse_devname_base(b"/dev/input/event7", false), Some(&b"event7"[..]));
        assert_eq!(parse_devname_base(b"event7", false), Some(&b"event7"[..]));
        assert_eq!(parse_devname_base(b"/dev/hidraw4", true), Some(&b"hidraw4"[..]));
        assert_eq!(parse_devname_base(b"hidraw4", true), Some(&b"hidraw4"[..]));
        assert_eq!(parse_devname_base(b"/dev/input/js0", false), None);
        assert_eq!(parse_devname_base(b"/dev/hidrawX", true), None);

        // Valid libudev monitor packet (group 2): 40-byte header + NUL-separated properties
        let props = b"ACTION=add\0SUBSYSTEM=input\0DEVNAME=/dev/input/event7\0";
        let mut pkt = [0u8; 40 + 53];
        pkt[..8].copy_from_slice(b"libudev\0");
        pkt[8..12].copy_from_slice(&[0xFE, 0xED, 0xCA, 0xFE]);
        pkt[12..16].copy_from_slice(&40u32.to_ne_bytes());
        pkt[16..20].copy_from_slice(&40u32.to_ne_bytes());
        pkt[20..24].copy_from_slice(&(props.len() as u32).to_ne_bytes());
        pkt[40..].copy_from_slice(props);
        assert_eq!(extract_uevent_payload(&pkt), Some(&props[..]));

        // Truncated header, bad magic, and out-of-bounds offset are rejected
        assert_eq!(extract_uevent_payload(b"libudev\0short"), None);
        let mut bad_magic = pkt;
        bad_magic[8] = 0x00;
        assert_eq!(extract_uevent_payload(&bad_magic), None);
        let mut bad_off = pkt;
        bad_off[16..20].copy_from_slice(&16u32.to_ne_bytes());
        assert_eq!(extract_uevent_payload(&bad_off), None);
        let mut oob_off = pkt;
        oob_off[16..20].copy_from_slice(&999u32.to_ne_bytes());
        assert_eq!(extract_uevent_payload(&oob_off), None);
    }
}
