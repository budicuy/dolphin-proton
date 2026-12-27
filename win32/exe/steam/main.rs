//! Minimal `#![no_std]` native Windows launcher shim (`steam.exe`) for Dolphin Proton.
//!
//! Some game anti-cheat modules (e.g. HoYoverse HoYoProtect / MHYPBase) check
//! that the game process was spawned by `steam.exe` on Linux/Proton. This tiny
//! standalone PE64 shim performs no Steam client IPC and simply spawns the target
//! executable with inherited handles/working directory, waits for exit, and
//! forwards its exit code.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::mem::{size_of, transmute};
use core::ptr::{addr_of_mut, null, null_mut};

#[path = "../../common/cmdline.rs"]
mod cmdline;
#[path = "../../common/runtime.rs"]
mod runtime;

use cmdline::{ERR_BAD_ARGS, WideBuf, Win32CmdParser};

type HANDLE = *mut c_void;
type HMODULE = *mut c_void;
type BOOL = i32;
type DWORD = u32;

const CP_UTF8: DWORD = 65001;
const INFINITE: DWORD = 0xFFFF_FFFF;

#[repr(C)]
struct STARTUPINFOW {
    cb: DWORD,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: DWORD,
    dw_y: DWORD,
    dw_x_size: DWORD,
    dw_y_size: DWORD,
    dw_x_count_chars: DWORD,
    dw_y_count_chars: DWORD,
    dw_fill_attribute: DWORD,
    dw_flags: DWORD,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: HANDLE,
    h_std_output: HANDLE,
    h_std_error: HANDLE,
}

#[repr(C)]
struct PROCESS_INFORMATION {
    h_process: HANDLE,
    h_thread: HANDLE,
    dw_process_id: DWORD,
    dw_thread_id: DWORD,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CloseHandle(h_object: HANDLE) -> BOOL;
    fn CreateProcessW(
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        lp_process_attributes: *mut c_void,
        lp_thread_attributes: *mut c_void,
        b_inherit_handles: BOOL,
        dw_creation_flags: DWORD,
        lp_environment: *mut c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *mut STARTUPINFOW,
        lp_process_information: *mut PROCESS_INFORMATION,
    ) -> BOOL;
    fn ExitProcess(u_exit_code: DWORD) -> !;
    fn GetCommandLineW() -> *const u16;
    fn GetExitCodeProcess(h_process: HANDLE, lp_exit_code: *mut DWORD) -> BOOL;
    fn GetLastError() -> DWORD;
    fn GetModuleHandleW(lp_module_name: *const u16) -> HMODULE;
    fn GetProcAddress(h_module: HMODULE, lp_proc_name: *const u8) -> *const c_void;
    fn GetProcessHeap() -> HANDLE;
    fn HeapFree(h_heap: HANDLE, dw_flags: DWORD, lp_mem: *mut c_void) -> BOOL;
    fn WaitForSingleObject(h_handle: HANDLE, dw_milliseconds: DWORD) -> DWORD;
    fn WideCharToMultiByte(
        code_page: DWORD,
        dw_flags: DWORD,
        lp_wide_char_str: *const u16,
        cch_wide_char: i32,
        lp_multi_byte_str: *mut u8,
        cb_multi_byte: i32,
        lp_default_char: *const u8,
        lp_used_default_char: *mut BOOL,
    ) -> i32;
}

// Keep large buffers in `.bss` to stay well below Windows' 4 KiB stack probe threshold (`__chkstk`).
static mut CMD_BUF: WideBuf<32768> = WideBuf::new();
static mut ARG_BUF: WideBuf<4096> = WideBuf::new();
static mut DOS_BUF: WideBuf<4096> = WideBuf::new();
static mut UTF8_BUF: [u8; 8192] = [0; 8192];

const KERNEL32_W: &[u16] = &[
    b'k' as u16,
    b'e' as u16,
    b'r' as u16,
    b'n' as u16,
    b'e' as u16,
    b'l' as u16,
    b'3' as u16,
    b'2' as u16,
    b'.' as u16,
    b'd' as u16,
    b'l' as u16,
    b'l' as u16,
    0,
];

const WINE_GET_DOS_FILE_NAME: &[u8] = b"wine_get_dos_file_name\0";

type WineGetDosFileNameFn = unsafe extern "C" fn(*const u8) -> *mut u16;

unsafe fn wide_len_bounded(ptr: *const u16, max_len: usize) -> usize {
    let mut len = 0;
    while len < max_len {
        if unsafe { *ptr.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    len
}

unsafe fn resolve_wine_dos_path(arg: &WideBuf<4096>, out: &mut WideBuf<4096>) -> bool {
    let k32 = unsafe { GetModuleHandleW(KERNEL32_W.as_ptr()) };
    if k32.is_null() {
        return false;
    }
    let proc_ptr = unsafe { GetProcAddress(k32, WINE_GET_DOS_FILE_NAME.as_ptr()) };
    if proc_ptr.is_null() {
        return false;
    }

    let utf8_ptr = addr_of_mut!(UTF8_BUF) as *mut u8;
    let utf8_cap = unsafe { (*addr_of_mut!(UTF8_BUF)).len() as i32 };
    let utf8_len = unsafe {
        WideCharToMultiByte(
            CP_UTF8,
            0,
            arg.as_ptr(),
            -1,
            utf8_ptr,
            utf8_cap,
            null(),
            null_mut(),
        )
    };
    if utf8_len <= 0 {
        return false;
    }

    let get_dos: WineGetDosFileNameFn = unsafe { transmute(proc_ptr) };
    let dos_ptr = unsafe { get_dos(utf8_ptr) };
    if dos_ptr.is_null() {
        return false;
    }

    out.clear();
    let dos_len = unsafe { wide_len_bounded(dos_ptr, 4095) };
    let ok = dos_len > 0
        && out
            .push_slice(unsafe { core::slice::from_raw_parts(dos_ptr, dos_len) })
            .is_ok();
    let heap = unsafe { GetProcessHeap() };
    if !heap.is_null() {
        unsafe {
            HeapFree(heap, 0, dos_ptr as *mut c_void);
        }
    }
    ok
}

unsafe fn convert_unix_path_if_needed(arg: &WideBuf<4096>, out: &mut WideBuf<4096>) -> bool {
    let slice = arg.as_slice();
    if slice.is_empty() || slice[0] != u16::from(b'/') {
        return false;
    }
    if unsafe { resolve_wine_dos_path(arg, out) } {
        return true;
    }

    out.clear();
    if out.push_ascii("Z:").is_err() {
        return false;
    }
    for &ch in slice {
        let mapped = if ch == u16::from(b'/') {
            u16::from(b'\\')
        } else {
            ch
        };
        if out.push(mapped).is_err() {
            return false;
        }
    }
    true
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn mainCRTStartup() -> ! {
    let cmd_ptr = unsafe { GetCommandLineW() };
    if cmd_ptr.is_null() {
        unsafe { ExitProcess(ERR_BAD_ARGS) };
    }

    let cmd_len = unsafe { wide_len_bounded(cmd_ptr, 32767) };
    let cmd_slice = unsafe { core::slice::from_raw_parts(cmd_ptr, cmd_len) };
    let mut parser = Win32CmdParser::new(cmd_slice);

    let cmd_buf = unsafe { &mut *addr_of_mut!(CMD_BUF) };
    let arg_buf = unsafe { &mut *addr_of_mut!(ARG_BUF) };
    let dos_buf = unsafe { &mut *addr_of_mut!(DOS_BUF) };
    cmd_buf.clear();

    // Skip argv[0] (steam.exe itself).
    match parser.next_arg(arg_buf) {
        Ok(true) => {}
        _ => unsafe { ExitProcess(ERR_BAD_ARGS) },
    }

    let mut arg_idx: usize = 0;
    loop {
        match parser.next_arg(arg_buf) {
            Ok(true) => {
                if arg_idx > 0 && cmd_buf.push(u16::from(b' ')).is_err() {
                    unsafe { ExitProcess(1) };
                }
                let ok = if arg_idx == 0 && unsafe { convert_unix_path_if_needed(arg_buf, dos_buf) }
                {
                    cmd_buf.push_quoted_arg(dos_buf.as_slice()).is_ok()
                } else {
                    cmd_buf.push_quoted_arg(arg_buf.as_slice()).is_ok()
                };
                if !ok {
                    unsafe { ExitProcess(1) };
                }
                arg_idx += 1;
            }
            Ok(false) => break,
            Err(_) => unsafe { ExitProcess(1) },
        }
    }

    if arg_idx == 0 {
        unsafe { ExitProcess(ERR_BAD_ARGS) };
    }

    let mut si = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as DWORD,
        lp_reserved: null_mut(),
        lp_desktop: null_mut(),
        lp_title: null_mut(),
        dw_x: 0,
        dw_y: 0,
        dw_x_size: 0,
        dw_y_size: 0,
        dw_x_count_chars: 0,
        dw_y_count_chars: 0,
        dw_fill_attribute: 0,
        dw_flags: 0,
        w_show_window: 0,
        cb_reserved2: 0,
        lp_reserved2: null_mut(),
        h_std_input: null_mut(),
        h_std_output: null_mut(),
        h_std_error: null_mut(),
    };
    let mut pi = PROCESS_INFORMATION {
        h_process: null_mut(),
        h_thread: null_mut(),
        dw_process_id: 0,
        dw_thread_id: 0,
    };

    let created = unsafe {
        CreateProcessW(
            null(),
            cmd_buf.as_mut_ptr(),
            null_mut(),
            null_mut(),
            1,
            0,
            null_mut(),
            null(),
            &mut si,
            &mut pi,
        )
    };
    if created == 0 {
        let err = unsafe { GetLastError() };
        unsafe { ExitProcess(if err != 0 { err } else { 1 }) };
    }

    unsafe { WaitForSingleObject(pi.h_process, INFINITE) };

    let mut exit_code: DWORD = 1;
    unsafe { GetExitCodeProcess(pi.h_process, &mut exit_code) };
    unsafe {
        CloseHandle(pi.h_thread);
        CloseHandle(pi.h_process);
        ExitProcess(exit_code);
    }
}
