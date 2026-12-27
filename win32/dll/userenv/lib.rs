//! `#![no_std]` Wine-builtin `userenv.dll` for Dolphin Proton.
//!
//! Faithful port of Wine's `dlls/userenv/userenv_main.c` with zero `ucrtbase`
//! dependency and exact Win64 exports (`@138..@160`, `@138` `NONAME`).

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr;

#[path = "../../common/runtime.rs"]
mod runtime;

const HKEY_CURRENT_USER: *mut c_void = 0x8000_0001usize as *mut c_void;
const HKEY_LOCAL_MACHINE: *mut c_void = 0x8000_0002usize as *mut c_void;
const HKEY_USERS: *mut c_void = 0x8000_0003usize as *mut c_void;

const KEY_READ: u32 = 0x0002_0019;
const KEY_WOW64_64KEY: u32 = 0x0100;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;

const ERROR_SUCCESS: u32 = 0;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_OUTOFMEMORY: u32 = 14;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const E_NOTIMPL: i32 = 0x8000_4001u32 as i32;

const TOKEN_USER_CLASS: u32 = 1;
const CP_ACP: u32 = 0;
const MAX_PATH: usize = 260;
const ENV_BUF_CHARS: usize = 4096;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct TokenUser {
    sid: *mut c_void,
    attributes: u32,
}

#[repr(C)]
pub struct ProfileInfo {
    pub dw_size: u32,
    pub dw_flags: u32,
    pub lp_user_name: *mut c_void,
    pub lp_profile_path: *mut c_void,
    pub lp_default_path: *mut c_void,
    pub lp_server_name: *mut c_void,
    pub lp_policy_path: *mut c_void,
    pub h_profile: *mut c_void,
}

unsafe extern "system" {
    fn RegOpenKeyExA(
        hkey: *mut c_void,
        subkey: *const u8,
        options: u32,
        sam: u32,
        result: *mut *mut c_void,
    ) -> i32;
    fn RegOpenKeyExW(
        hkey: *mut c_void,
        subkey: *const u16,
        options: u32,
        sam: u32,
        result: *mut *mut c_void,
    ) -> i32;
    fn RegQueryValueExA(
        hkey: *mut c_void,
        name: *const u8,
        reserved: *const u32,
        kind: *mut u32,
        data: *mut u8,
        cb_data: *mut u32,
    ) -> i32;
    fn RegQueryValueExW(
        hkey: *mut c_void,
        name: *const u16,
        reserved: *const u32,
        kind: *mut u32,
        data: *mut u8,
        cb_data: *mut u32,
    ) -> i32;
    fn RegEnumValueW(
        hkey: *mut c_void,
        index: u32,
        name: *mut u16,
        cch_name: *mut u32,
        reserved: *const u32,
        kind: *mut u32,
        data: *mut u8,
        cb_data: *mut u32,
    ) -> i32;
    fn RegCloseKey(hkey: *mut c_void) -> i32;
    fn GetTokenInformation(
        token: *mut c_void,
        class: u32,
        info: *mut c_void,
        info_len: u32,
        ret_len: *mut u32,
    ) -> i32;
    fn LookupAccountSidW(
        system: *const u16,
        sid: *mut c_void,
        name: *mut u16,
        cch_name: *mut u32,
        domain: *mut u16,
        cch_domain: *mut u32,
        sid_use: *mut u32,
    ) -> i32;
    fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;

    fn GetProcessHeap() -> *mut c_void;
    fn HeapAlloc(heap: *mut c_void, flags: u32, size: usize) -> *mut u8;
    fn HeapFree(heap: *mut c_void, flags: u32, mem: *mut c_void) -> i32;
    fn LocalFree(mem: *mut c_void) -> *mut c_void;
    fn GetLastError() -> u32;
    fn SetLastError(code: u32);
    fn GetEnvironmentVariableW(name: *const u16, buf: *mut u16, size: u32) -> u32;
    fn ExpandEnvironmentStringsA(src: *const u8, dst: *mut u8, size: u32) -> u32;
    fn ExpandEnvironmentStringsW(src: *const u16, dst: *mut u16, size: u32) -> u32;
    fn GetComputerNameW(buf: *mut u16, size: *mut u32) -> i32;
    fn GetCurrentProcess() -> *mut c_void;
    fn IsWow64Process(proc_handle: *mut c_void, wow64: *mut i32) -> i32;
    fn WideCharToMultiByte(
        codepage: u32,
        flags: u32,
        src: *const u16,
        cch_src: i32,
        dst: *mut u8,
        cb_dst: i32,
        default_char: *const u8,
        used_default: *mut i32,
    ) -> i32;

    fn RtlInitUnicodeString(dst: *mut UnicodeString, src: *const u16);
    fn RtlCreateEnvironment(inherit: u8, env: *mut *mut u16) -> i32;
    fn RtlDestroyEnvironment(env: *mut u16) -> i32;
    fn RtlSetEnvironmentVariable(
        env: *mut *mut u16,
        name: *const UnicodeString,
        value: *const UnicodeString,
    ) -> i32;
    fn RtlQueryEnvironmentVariable_U(
        env: *const u16,
        name: *const UnicodeString,
        value: *mut UnicodeString,
    ) -> i32;
    fn RtlExpandEnvironmentStrings_U(
        env: *const u16,
        src: *const UnicodeString,
        dst: *mut UnicodeString,
        ret_len: *mut u32,
    ) -> i32;
}

macro_rules! w {
    ($s:literal) => {{
        const BYTES: &[u8] = $s.as_bytes();
        const LEN: usize = BYTES.len() + 1;
        const ARR: [u16; LEN] = {
            let mut a = [0u16; LEN];
            let mut i = 0;
            while i < BYTES.len() {
                a[i] = BYTES[i] as u16;
                i += 1;
            }
            a
        };
        ARR.as_ptr()
    }};
}

#[inline]
unsafe fn heap_alloc(size: usize) -> *mut u8 {
    unsafe { HeapAlloc(GetProcessHeap(), 0, size) }
}

#[inline]
unsafe fn heap_free(mem: *mut c_void) {
    if !mem.is_null() {
        unsafe {
            let _ = HeapFree(GetProcessHeap(), 0, mem);
        }
    }
}

#[inline]
unsafe fn wcslen(s: *const u16) -> usize {
    let mut n = 0usize;
    unsafe {
        while ptr::read_volatile(s.add(n)) != 0 {
            n += 1;
        }
    }
    n
}

#[inline]
fn ascii_lower_u16(c: u16) -> u16 {
    if c >= b'A' as u16 && c <= b'Z' as u16 {
        c + 32
    } else {
        c
    }
}

unsafe fn wcsicmp_ascii(a: *const u16, b: *const u16) -> bool {
    let mut i = 0usize;
    loop {
        let ca = ascii_lower_u16(unsafe { *a.add(i) });
        let cb = ascii_lower_u16(unsafe { *b.add(i) });
        if ca != cb {
            return false;
        }
        if ca == 0 {
            return true;
        }
        i += 1;
    }
}

unsafe fn wcs_copy(dst: *mut u16, src: *const u16) {
    let mut i = 0usize;
    loop {
        let c = unsafe { *src.add(i) };
        unsafe { *dst.add(i) = c };
        if c == 0 {
            break;
        }
        i += 1;
    }
}

unsafe fn wcs_cat(dst: *mut u16, src: *const u16) {
    let len = unsafe { wcslen(dst) };
    unsafe { wcs_copy(dst.add(len), src) };
}

unsafe fn get_reg_value(
    env: *const u16,
    hkey: *mut c_void,
    name: *const u16,
    val: *mut u16,
    size_bytes: u32,
) -> bool {
    let mut kind: u32 = 0;
    let mut res_size: u32 = 0;
    if unsafe { RegQueryValueExW(hkey, name, ptr::null(), &mut kind, ptr::null_mut(), &mut res_size) }
        != ERROR_SUCCESS as i32
    {
        return false;
    }
    if kind == REG_SZ {
        if res_size > size_bytes {
            return false;
        }
        let mut cb = size_bytes;
        return unsafe {
            RegQueryValueExW(hkey, name, ptr::null(), ptr::null_mut(), val as *mut u8, &mut cb)
        } == ERROR_SUCCESS as i32;
    } else if kind == REG_EXPAND_SZ {
        let buf = unsafe { heap_alloc(res_size as usize) };
        if buf.is_null() {
            return false;
        }
        let ok = if unsafe {
            RegQueryValueExW(hkey, name, ptr::null(), ptr::null_mut(), buf, &mut res_size)
        } == ERROR_SUCCESS as i32
        {
            let mut us_buf = UnicodeString {
                length: 0,
                maximum_length: 0,
                buffer: ptr::null_mut(),
            };
            unsafe { RtlInitUnicodeString(&mut us_buf, buf as *const u16) };
            let mut us_exp = UnicodeString {
                length: 0,
                maximum_length: size_bytes.min(u16::MAX as u32) as u16,
                buffer: val,
            };
            let mut ret_len = size_bytes;
            unsafe { RtlExpandEnvironmentStrings_U(env, &us_buf, &mut us_exp, &mut ret_len) == 0 }
        } else {
            false
        };
        unsafe { heap_free(buf as *mut c_void) };
        return ok;
    }
    false
}

unsafe fn set_env_var(env: *mut *mut u16, name: *const u16, val: *const u16) {
    let mut n = UnicodeString {
        length: 0,
        maximum_length: 0,
        buffer: ptr::null_mut(),
    };
    let mut v = UnicodeString {
        length: 0,
        maximum_length: 0,
        buffer: ptr::null_mut(),
    };
    unsafe {
        RtlInitUnicodeString(&mut n, name);
        RtlInitUnicodeString(&mut v, val);
        let _ = RtlSetEnvironmentVariable(env, &n, &v);
    }
}

unsafe fn set_registry_variables(env: *mut *mut u16, hkey: *mut c_void, set_path: bool) {
    let scratch = unsafe { heap_alloc(1024 * 2 * 2) } as *mut u16;
    if scratch.is_null() {
        return;
    }
    let name = scratch;
    let value = unsafe { scratch.add(1024) };
    let mut index: u32 = 0;

    loop {
        let mut cch_name: u32 = 1024;
        let ret = unsafe {
            RegEnumValueW(
                hkey,
                index,
                name,
                &mut cch_name,
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        index += 1;
        if ret != ERROR_SUCCESS as i32 {
            break;
        }
        unsafe {
            if wcsicmp_ascii(name, w!("SystemRoot"))
                || wcsicmp_ascii(name, w!("SystemDrive"))
            {
                continue;
            }
        }
        let mut us_name = UnicodeString {
            length: 0,
            maximum_length: 0,
            buffer: ptr::null_mut(),
        };
        unsafe { RtlInitUnicodeString(&mut us_name, name) };
        let mut us_val = UnicodeString {
            length: 0,
            maximum_length: (1024 * 2) as u16,
            buffer: value,
        };
        let is_path = unsafe { wcsicmp_ascii(name, w!("PATH")) };
        if is_path && unsafe { RtlQueryEnvironmentVariable_U(*env, &us_name, &mut us_val) } == 0 {
            if !set_path {
                continue;
            }
            let len = unsafe { wcslen(value) };
            if len + 2 >= 1024 {
                continue;
            }
            let rem_bytes = ((1024 - len - 1) * 2) as u32;
            if unsafe {
                !get_reg_value(*env, hkey, name, value.add(len + 1), rem_bytes)
            } {
                continue;
            }
            unsafe {
                *value.add(len) = b';' as u16;
                set_env_var(env, name, value);
            }
            continue;
        }
        if unsafe { get_reg_value(*env, hkey, name, value, (1024 * 2) as u32) && *value != 0 } {
            unsafe { set_env_var(env, name, value) };
        }
    }
    unsafe { heap_free(scratch as *mut c_void) };
}

unsafe fn set_wow64_environment(env: *mut *mut u16) {
    let mut is_wow64: i32 = 0;
    unsafe {
        let _ = IsWow64Process(GetCurrentProcess(), &mut is_wow64);
    }
    let mut hkey: *mut c_void = ptr::null_mut();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            w!("Software\\Microsoft\\Windows\\CurrentVersion"),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hkey,
        )
    } != ERROR_SUCCESS as i32
    {
        return;
    }

    let mut buf = [0u16; 64];
    let buf_bytes = (buf.len() * 2) as u32;
    unsafe {
        if get_reg_value(*env, hkey, w!("ProgramFilesDir"), buf.as_mut_ptr(), buf_bytes) {
            set_env_var(env, w!("ProgramW6432"), buf.as_ptr());
            set_env_var(env, w!("ProgramFiles"), buf.as_ptr());
        }
        if get_reg_value(*env, hkey, w!("ProgramFilesDir (x86)"), buf.as_mut_ptr(), buf_bytes) {
            set_env_var(env, w!("ProgramFiles(x86)"), buf.as_ptr());
            if is_wow64 != 0 {
                set_env_var(env, w!("ProgramFiles"), buf.as_ptr());
            }
        }
        if get_reg_value(*env, hkey, w!("CommonFilesDir"), buf.as_mut_ptr(), buf_bytes) {
            set_env_var(env, w!("CommonProgramW6432"), buf.as_ptr());
            set_env_var(env, w!("CommonProgramFiles"), buf.as_ptr());
        }
        if get_reg_value(*env, hkey, w!("CommonFilesDir (x86)"), buf.as_mut_ptr(), buf_bytes) {
            set_env_var(env, w!("CommonProgramFiles(x86)"), buf.as_ptr());
            if is_wow64 != 0 {
                set_env_var(env, w!("CommonProgramFiles"), buf.as_ptr());
            }
        }
        let _ = RegCloseKey(hkey);
    }
}

unsafe fn load_user_env_subkeys(env: *mut *mut u16, root: *mut c_void, set_path: bool) {
    let mut hsub: *mut c_void = ptr::null_mut();
    unsafe {
        if RegOpenKeyExW(root, w!("Environment"), 0, KEY_READ, &mut hsub) == ERROR_SUCCESS as i32 {
            set_registry_variables(env, hsub, set_path);
            let _ = RegCloseKey(hsub);
        }
        hsub = ptr::null_mut();
        if RegOpenKeyExW(root, w!("Volatile Environment"), 0, KEY_READ, &mut hsub)
            == ERROR_SUCCESS as i32
        {
            set_registry_variables(env, hsub, set_path);
            let _ = RegCloseKey(hsub);
        }
    }
}

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    _hinst: *mut c_void,
    _reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    1
}

#[unsafe(no_mangle)]
extern "system" fn USERENV_138(
    _csidl: i32,
    _lnk_dir: *const u8,
    _lnk_filename: *const u8,
    _lnk_target: *const u8,
    _lnk_iconfile: *const u8,
    _lnk_iconid: u32,
    _work_dir: *const u8,
    _hotkey: u16,
    _win_state: u32,
    _comment: *const u8,
    _loc_resfile: *const u8,
    _loc_resid: u32,
) -> i32 {
    0
}

#[unsafe(no_mangle)]
extern "system" fn userenv_stub_false() -> i32 {
    0
}

#[unsafe(no_mangle)]
extern "system" fn userenv_stub_true() -> i32 {
    1
}

#[unsafe(no_mangle)]
extern "system" fn userenv_stub_enotimpl() -> i32 {
    E_NOTIMPL
}

#[unsafe(no_mangle)]
extern "system" fn userenv_stub_access_denied() -> u32 {
    ERROR_ACCESS_DENIED
}

/// # Safety
/// `lp_env` must be valid for writing one pointer when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn CreateEnvironmentBlock(
    lp_env: *mut *mut c_void,
    h_token: *mut c_void,
    b_inherit: i32,
) -> i32 {
    if lp_env.is_null() {
        return 0;
    }

    let mut hkey: *mut c_void = ptr::null_mut();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            w!("System\\CurrentControlSet\\Control\\Session Manager\\Environment"),
            0,
            KEY_READ,
            &mut hkey,
        )
    } != ERROR_SUCCESS as i32
    {
        return 0;
    }

    let mut env: *mut u16 = ptr::null_mut();
    if unsafe { RtlCreateEnvironment(u8::from(b_inherit != 0), &mut env) } != 0 {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        return 0;
    }

    let buf_ptr = unsafe { heap_alloc(ENV_BUF_CHARS * 2) } as *mut u16;
    if buf_ptr.is_null() {
        unsafe {
            let _ = RtlDestroyEnvironment(env);
            let _ = RegCloseKey(hkey);
        }
        return 0;
    }

    let mut profiles_dir = [0u16; MAX_PATH];
    let set_path = b_inherit == 0;

    unsafe {
        if GetEnvironmentVariableW(w!("SystemRoot"), buf_ptr, ENV_BUF_CHARS as u32) == 0
            && !get_reg_value(env, hkey, w!("SystemRoot"), buf_ptr, (ENV_BUF_CHARS * 2) as u32)
        {
            *buf_ptr = 0;
        }
        set_env_var(&mut env, w!("SystemRoot"), buf_ptr);

        if GetEnvironmentVariableW(w!("SystemDrive"), buf_ptr, ENV_BUF_CHARS as u32) == 0
            && !get_reg_value(env, hkey, w!("SystemDrive"), buf_ptr, (ENV_BUF_CHARS * 2) as u32)
        {
            *buf_ptr = 0;
        }
        set_env_var(&mut env, w!("SystemDrive"), buf_ptr);

        set_registry_variables(&mut env, hkey, set_path);
        load_user_env_subkeys(&mut env, hkey, set_path);
        let _ = RegCloseKey(hkey);

        hkey = ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            w!("Software\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList"),
            0,
            KEY_READ,
            &mut hkey,
        ) == ERROR_SUCCESS as i32
        {
            if get_reg_value(
                env,
                hkey,
                w!("ProfilesDirectory"),
                profiles_dir.as_mut_ptr(),
                ((MAX_PATH - 1) * 2) as u32,
            ) {
                let len = wcslen(profiles_dir.as_ptr());
                if len > 0 && len + 1 < MAX_PATH && *profiles_dir.as_ptr().add(len - 1) != b'\\' as u16 {
                    *profiles_dir.as_mut_ptr().add(len) = b'\\' as u16;
                    *profiles_dir.as_mut_ptr().add(len + 1) = 0;
                }
                if get_reg_value(env, hkey, w!("ProgramData"), buf_ptr, (ENV_BUF_CHARS * 2) as u32) {
                    set_env_var(&mut env, w!("ALLUSERSPROFILE"), buf_ptr);
                    set_env_var(&mut env, w!("ProgramData"), buf_ptr);
                }
            }
            let _ = RegCloseKey(hkey);
        }

        let mut comp_len = ENV_BUF_CHARS as u32;
        if GetComputerNameW(buf_ptr, &mut comp_len) != 0 {
            set_env_var(&mut env, w!("COMPUTERNAME"), buf_ptr);
        }

        set_wow64_environment(&mut env);

        if h_token.is_null() {
            if *profiles_dir.as_ptr() != 0 {
                let plen = wcslen(profiles_dir.as_ptr());
                if plen + 8 < ENV_BUF_CHARS {
                    wcs_copy(buf_ptr, profiles_dir.as_ptr());
                    wcs_cat(buf_ptr, w!("Default"));
                    set_env_var(&mut env, w!("USERPROFILE"), buf_ptr);
                }
            }
            wcs_copy(buf_ptr, w!(".Default"));
        } else {
            let mut len: u32 = 0;
            let _ = GetTokenInformation(h_token, TOKEN_USER_CLASS, ptr::null_mut(), 0, &mut len);
            let mut token_user: *mut u8 = ptr::null_mut();
            let mut sid_w: *mut u16 = ptr::null_mut();
            let ok = GetLastError() == ERROR_INSUFFICIENT_BUFFER
                && {
                    token_user = heap_alloc(len as usize);
                    !token_user.is_null()
                }
                && GetTokenInformation(h_token, TOKEN_USER_CLASS, token_user as *mut c_void, len, &mut len) != 0
                && ConvertSidToStringSidW((*(token_user as *const TokenUser)).sid, &mut sid_w) != 0;
            if !ok {
                heap_free(token_user as *mut c_void);
                heap_free(buf_ptr as *mut c_void);
                let _ = RtlDestroyEnvironment(env);
                return 0;
            }
            let plen = wcslen(profiles_dir.as_ptr());
            ptr::copy_nonoverlapping(profiles_dir.as_ptr(), buf_ptr, plen);
            let mut size = (ENV_BUF_CHARS - plen) as u32;
            let mut tmp: u32 = 0;
            let mut sid_use: u32 = 0;
            if LookupAccountSidW(
                ptr::null(),
                (*(token_user as *const TokenUser)).sid,
                buf_ptr.add(plen),
                &mut size,
                ptr::null_mut(),
                &mut tmp,
                &mut sid_use,
            ) != 0
            {
                set_env_var(&mut env, w!("USERNAME"), buf_ptr.add(plen));
                if plen != 0 {
                    set_env_var(&mut env, w!("USERPROFILE"), buf_ptr);
                }
            }
            heap_free(token_user as *mut c_void);
            wcs_copy(buf_ptr, sid_w);
            let _ = LocalFree(sid_w as *mut c_void);
        }

        hkey = ptr::null_mut();
        if RegOpenKeyExW(HKEY_USERS, buf_ptr, 0, KEY_READ, &mut hkey) == ERROR_SUCCESS as i32 {
            load_user_env_subkeys(&mut env, hkey, set_path);
            let _ = RegCloseKey(hkey);
        }

        heap_free(buf_ptr as *mut c_void);
        *lp_env = env as *mut c_void;
    }
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn DestroyEnvironmentBlock(lp_env: *mut c_void) -> i32 {
    i32::from(unsafe { RtlDestroyEnvironment(lp_env as *mut u16) } == 0)
}

#[unsafe(no_mangle)]
pub extern "system" fn ExpandEnvironmentStringsForUserA(
    _h_token: *mut c_void,
    lp_src: *const u8,
    lp_dest: *mut u8,
    dw_size: u32,
) -> i32 {
    unsafe { ExpandEnvironmentStringsA(lp_src, lp_dest, dw_size) as i32 }
}

#[unsafe(no_mangle)]
pub extern "system" fn ExpandEnvironmentStringsForUserW(
    _h_token: *mut c_void,
    lp_src: *const u16,
    lp_dest: *mut u16,
    dw_size: u32,
) -> i32 {
    unsafe { ExpandEnvironmentStringsW(lp_src, lp_dest, dw_size) as i32 }
}

/// # Safety
/// `flags`, if non-null, must be valid for writing one `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetProfileType(flags: *mut u32) -> i32 {
    if !flags.is_null() {
        unsafe { *flags = 0 };
    }
    1
}

/// # Safety
/// `info`, if non-null, must point to a valid `ProfileInfo`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn LoadUserProfileA(
    _h_token: *mut c_void,
    info: *mut ProfileInfo,
) -> i32 {
    if !info.is_null() {
        unsafe { (*info).h_profile = HKEY_CURRENT_USER };
    }
    1
}

/// # Safety
/// `info`, if non-null, must point to a valid `ProfileInfo`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn LoadUserProfileW(
    _h_token: *mut c_void,
    info: *mut ProfileInfo,
) -> i32 {
    if !info.is_null() {
        unsafe { (*info).h_profile = HKEY_CURRENT_USER };
    }
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn EnterCriticalPolicySection(_b_machine: i32) -> *mut c_void {
    unsafe { SetLastError(ERROR_ACCESS_DENIED) };
    ptr::null_mut()
}

/// # Safety
/// `lp_dir` and `cch_size` must be valid when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetProfilesDirectoryA(
    lp_dir: *mut u8,
    cch_size: *mut u32,
) -> i32 {
    if lp_dir.is_null() || cch_size.is_null() {
        unsafe { SetLastError(ERROR_INVALID_PARAMETER) };
        return 0;
    }
    let mut key: *mut c_void = ptr::null_mut();
    let l = unsafe {
        RegOpenKeyExA(
            HKEY_LOCAL_MACHINE,
            b"Software\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\0".as_ptr(),
            0,
            KEY_READ,
            &mut key,
        )
    };
    if l != 0 {
        unsafe { SetLastError(l as u32) };
        return 0;
    }
    let mut len: u32 = 0;
    let l = unsafe {
        RegQueryValueExA(
            key,
            b"ProfilesDirectory\0".as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut len,
        )
    };
    if l != 0 {
        unsafe {
            SetLastError(l as u32);
            let _ = RegCloseKey(key);
        }
        return 0;
    }
    let buf = unsafe { heap_alloc(len as usize) };
    if buf.is_null() {
        unsafe {
            SetLastError(ERROR_OUTOFMEMORY);
            let _ = RegCloseKey(key);
        }
        return 0;
    }
    let mut ret: i32 = 0;
    unsafe {
        let l2 = RegQueryValueExA(
            key,
            b"ProfilesDirectory\0".as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            buf,
            &mut len,
        );
        if l2 != 0 {
            SetLastError(l2 as u32);
        } else {
            let expanded_len = ExpandEnvironmentStringsA(buf, ptr::null_mut(), 0);
            if expanded_len == 0 || *cch_size < expanded_len - 1 {
                *cch_size = expanded_len.saturating_sub(1);
                SetLastError(ERROR_INSUFFICIENT_BUFFER);
            } else {
                *cch_size = expanded_len - 1;
                ret = ExpandEnvironmentStringsA(buf, lp_dir, expanded_len) as i32;
            }
        }
        heap_free(buf as *mut c_void);
        let _ = RegCloseKey(key);
    }
    ret
}

/// # Safety
/// `lp_dir` (optional) and `cch_size` must be valid when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetProfilesDirectoryW(
    lp_dir: *mut u16,
    cch_size: *mut u32,
) -> i32 {
    if cch_size.is_null() {
        unsafe { SetLastError(ERROR_INVALID_PARAMETER) };
        return 0;
    }
    let mut key: *mut c_void = ptr::null_mut();
    let l = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            w!("Software\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList"),
            0,
            KEY_READ,
            &mut key,
        )
    };
    if l != 0 {
        unsafe { SetLastError(l as u32) };
        return 0;
    }
    let mut len: u32 = 0;
    let l = unsafe {
        RegQueryValueExW(
            key,
            w!("ProfilesDirectory"),
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut len,
        )
    };
    if l != 0 {
        unsafe {
            SetLastError(l as u32);
            let _ = RegCloseKey(key);
        }
        return 0;
    }
    let buf = unsafe { heap_alloc(len as usize) };
    if buf.is_null() {
        unsafe {
            SetLastError(ERROR_OUTOFMEMORY);
            let _ = RegCloseKey(key);
        }
        return 0;
    }
    let mut ret: i32 = 0;
    unsafe {
        let l2 = RegQueryValueExW(
            key,
            w!("ProfilesDirectory"),
            ptr::null(),
            ptr::null_mut(),
            buf,
            &mut len,
        );
        if l2 != 0 {
            SetLastError(l2 as u32);
        } else {
            let expanded_len = ExpandEnvironmentStringsW(buf as *const u16, ptr::null_mut(), 0);
            if expanded_len == 0 || *cch_size < expanded_len - 1 || lp_dir.is_null() {
                *cch_size = expanded_len.saturating_sub(1);
                SetLastError(ERROR_INSUFFICIENT_BUFFER);
            } else {
                *cch_size = expanded_len - 1;
                ret = ExpandEnvironmentStringsW(buf as *const u16, lp_dir, expanded_len)
                    .saturating_sub(1) as i32;
            }
        }
        heap_free(buf as *mut c_void);
        let _ = RegCloseKey(key);
    }
    ret
}

/// # Safety
/// `lp_dir` (optional) and `cch_size` must be valid when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetUserProfileDirectoryW(
    h_token: *mut c_void,
    lp_dir: *mut u16,
    cch_size: *mut u32,
) -> i32 {
    if cch_size.is_null() {
        unsafe { SetLastError(ERROR_INVALID_PARAMETER) };
        return 0;
    }
    let mut ret: i32 = 0;
    let mut t: *mut u8 = ptr::null_mut();
    let mut user_w: *mut u16 = ptr::null_mut();
    let mut dir_w: *mut u16 = ptr::null_mut();

    unsafe {
        let mut len: u32 = 0;
        let _ = GetTokenInformation(h_token, TOKEN_USER_CLASS, ptr::null_mut(), 0, &mut len);
        if GetLastError() == ERROR_INSUFFICIENT_BUFFER {
            t = heap_alloc(len as usize);
            if !t.is_null()
                && GetTokenInformation(h_token, TOKEN_USER_CLASS, t as *mut c_void, len, &mut len) != 0
            {
                let mut ulen: u32 = 0;
                let mut dlen: u32 = 0;
                let mut sid_use: u32 = 0;
                let _ = LookupAccountSidW(
                    ptr::null(),
                    (*(t as *const TokenUser)).sid,
                    ptr::null_mut(),
                    &mut ulen,
                    ptr::null_mut(),
                    &mut dlen,
                    &mut sid_use,
                );
                if GetLastError() == ERROR_INSUFFICIENT_BUFFER {
                    user_w = heap_alloc((ulen as usize) * 2) as *mut u16;
                    if !user_w.is_null()
                        && LookupAccountSidW(
                            ptr::null(),
                            (*(t as *const TokenUser)).sid,
                            user_w,
                            &mut ulen,
                            ptr::null_mut(),
                            &mut dlen,
                            &mut sid_use,
                        ) != 0
                    {
                        let mut dir_len: u32 = 0;
                        let _ = GetProfilesDirectoryW(ptr::null_mut(), &mut dir_len);
                        if GetLastError() == ERROR_INSUFFICIENT_BUFFER {
                            dir_w = heap_alloc(((dir_len + 1) as usize) * 2) as *mut u16;
                            if !dir_w.is_null() && GetProfilesDirectoryW(dir_w, &mut dir_len) != 0 {
                                let total = ulen + dir_len + 2;
                                if *cch_size < total || lp_dir.is_null() {
                                    SetLastError(ERROR_INSUFFICIENT_BUFFER);
                                    *cch_size = total;
                                } else {
                                    wcs_copy(lp_dir, dir_w);
                                    wcs_cat(lp_dir, w!("\\"));
                                    wcs_cat(lp_dir, user_w);
                                    *cch_size = total;
                                    ret = 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        heap_free(t as *mut c_void);
        heap_free(user_w as *mut c_void);
        heap_free(dir_w as *mut c_void);
    }
    ret
}

/// # Safety
/// `lp_dir` and `cch_size` must be valid when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetUserProfileDirectoryA(
    h_token: *mut c_void,
    lp_dir: *mut u8,
    cch_size: *mut u32,
) -> i32 {
    if lp_dir.is_null() || cch_size.is_null() {
        unsafe { SetLastError(ERROR_INVALID_PARAMETER) };
        return 0;
    }
    let dir_w = unsafe { heap_alloc((*cch_size as usize) * 2) } as *mut u16;
    if dir_w.is_null() {
        return 0;
    }
    let ret = unsafe { GetUserProfileDirectoryW(h_token, dir_w, cch_size) };
    if ret != 0 {
        unsafe {
            let _ = WideCharToMultiByte(
                CP_ACP,
                0,
                dir_w,
                *cch_size as i32,
                lp_dir,
                *cch_size as i32,
                ptr::null(),
                ptr::null_mut(),
            );
        }
    }
    unsafe { heap_free(dir_w as *mut c_void) };
    ret
}
