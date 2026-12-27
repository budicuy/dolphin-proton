//! `#![no_std]` Wine-builtin `shlwapi.dll` for Dolphin Proton.
//!
//! Exports all 851 Win64 symbols matching baseline `shlwapi.dll` (incl. 488 active
//! `NONAME` ordinals and 449 zero-code PE forwarders: 217 existing + 213 `kernelbase.*`
//! + 19 `shcore.*`) with zero `ucrtbase` / `msvcrt` dependency.

#![no_std]
#![cfg_attr(not(test), no_main)]
#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]

#[cfg(all(target_os = "windows", not(test)))]
use core::ffi::c_void;
use core::ptr;

#[cfg(not(test))]
#[path = "../../common/runtime.rs"]
mod runtime;

pub mod assoc;
pub mod misc;
pub mod path;
pub mod shared;

#[cfg(not(test))]
pub use assoc::{
    AssocCreate, AssocGetPerceivedType, AssocIsDangerous, AssocQueryKeyA, AssocQueryKeyW,
    AssocQueryStringA, AssocQueryStringByKeyA, AssocQueryStringByKeyW, AssocQueryStringW,
};
#[cfg(not(test))]
pub use misc::{
    CLSIDFromStringWrap, ColorAdjustLuma, ColorHLSToRGB, ColorRGBToHLS, ConnectToConnectionPoint,
    DllGetVersion, GetMenuPosFromID, GetStringType3ExW, IUnknown_GetClassID, IUnknown_GetWindow,
    IUnknown_SetOwner, MLFreeLibrary, MLLoadLibraryA, MLLoadLibraryW, SHAutoComplete,
    SHCreateShellPalette, SHCreateStreamWrapper, SHDeleteOrphanKeyA, SHDeleteOrphanKeyW,
    SHFormatDateTimeA, SHFormatDateTimeW, SHGetInverseCMAP, SHGetViewStatePropertyBag,
    SHInterlockedCompareExchange, SHIsChildOrSelf, SHIsLowMemoryMachine, SHIsSameObject,
    SHLoadRegUIStringW, SHMenuIndexFromID, SHMessageBoxCheckA, SHMessageBoxCheckW,
    SHRegisterValidateTemplate, SHSendMessageBroadcastA, SHSendMessageBroadcastW, SHSetParentHwnd,
    SHSetWindowBits, SHSkipJunction, SHStripMneumonicA, SHStripMneumonicW, ShellMessageBoxA,
    ShellMessageBoxW, StrCatW, StrCpyW, StrFormatByteSize64A, StrFormatByteSizeA,
    StrFormatByteSizeEx, StrFormatByteSizeW, StrFormatKBSizeA, StrFormatKBSizeW,
    StrFromTimeIntervalA, StrFromTimeIntervalW, StrNCatA, StrNCatW, StrRetToBSTR, StrRetToBufA,
    StrRetToBufW, StrRetToStrA, StrRetToStrW, WhichPlatform, _SHGetInstanceExplorer, wnsprintfA,
    wnsprintfW, wvnsprintfA, wvnsprintfW,
};
#[cfg(not(test))]
pub use path::{
    FixSlashesAndColonW, PathBuildRootA, PathBuildRootW, PathCompactPathA, PathCompactPathExA,
    PathCompactPathExW, PathCompactPathW, PathFileExistsAndAttributesA,
    PathFileExistsAndAttributesW, PathFileExistsDefExtA, PathFileExistsDefExtW, PathFindOnPathA,
    PathFindOnPathExA, PathFindOnPathExW, PathFindOnPathW, PathFindSuffixArrayA,
    PathFindSuffixArrayW, PathIsContentTypeA, PathIsContentTypeW, PathIsDirectoryA,
    PathIsDirectoryEmptyA, PathIsDirectoryEmptyW, PathIsDirectoryW, PathIsNetworkPathA,
    PathIsNetworkPathW, PathIsSystemFolderA, PathIsSystemFolderW, PathMakePrettyA, PathMakePrettyW,
    PathMakeSystemFolderA, PathMakeSystemFolderW, PathRemoveArgsA, PathRemoveArgsW,
    PathSetDlgItemPathA, PathSetDlgItemPathW, PathSkipLeadingSlashesA, PathUndecorateA,
    PathUndecorateW, PathUnmakeSystemFolderA, PathUnmakeSystemFolderW,
};
#[cfg(not(test))]
pub use shared::{
    SHAllocShared, SHFreeShared, SHLockShared, SHMapHandle, SHStringFromGUIDA, SHStringFromGUIDW,
    SHUnlockShared,
};

// ---------------------------------------------------------------------------
// Shared Win32 / COM constants & types
// ---------------------------------------------------------------------------

pub const DLL_PROCESS_ATTACH: u32 = 1;
pub const MAX_PATH: usize = 260;
pub const CP_ACP: u32 = 0;

pub const S_OK: i32 = 0;
pub const S_FALSE: i32 = 1;
pub const E_FAIL: i32 = 0x8000_4005u32 as i32;
pub const E_INVALIDARG: i32 = 0x8007_0057u32 as i32;
pub const E_NOTIMPL: i32 = 0x8000_4001u32 as i32;
pub const E_OUTOFMEMORY: i32 = 0x8007_000Eu32 as i32;
pub const E_POINTER: i32 = 0x8000_4003u32 as i32;
pub const E_UNEXPECTED: i32 = 0x8000_FFFFu32 as i32;
pub const E_NOT_SUFFICIENT_BUFFER: i32 = 0x8007_007Au32 as i32;
pub const CLASS_E_CLASSNOTAVAILABLE: i32 = 0x8004_0111u32 as i32;
pub const ERROR_SUCCESS: u32 = 0;
pub const ERROR_FILE_NOT_FOUND: u32 = 2;
pub const ERROR_INVALID_FUNCTION: u32 = 1;
pub const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
pub const INVALID_HANDLE_VALUE: isize = -1;

pub const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
pub const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
pub const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;

pub const HKEY_CLASSES_ROOT: usize = 0x8000_0000;
pub const HKEY_LOCAL_MACHINE: usize = 0x8000_0002;
pub const KEY_READ: u32 = 0x0002_0019;
pub const KEY_ALL_ACCESS: u32 = 0x000F_003F;
pub const REG_NONE: u32 = 0;
pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_DWORD: u32 = 4;

pub const PAGE_READWRITE: u32 = 0x0004;
pub const FILE_MAP_ALL_ACCESS: u32 = 0x000F_001F;
pub const FILE_MAP_READ: u32 = 0x0004;
pub const FILE_MAP_WRITE: u32 = 0x0002;
pub const PROCESS_DUP_HANDLE: u32 = 0x0040;
pub const DUPLICATE_CLOSE_SOURCE: u32 = 0x0001;
pub const DUPLICATE_SAME_ACCESS: u32 = 0x0002;

pub const SEM_FAILCRITICALERRORS: u32 = 0x0001;
pub const HWND_BROADCAST: isize = 0xFFFF;
pub const SMTO_ABORTIFHUNG: u32 = 0x0002;
pub const GWL_STYLE: i32 = -16;
pub const WS_CHILD: u32 = 0x4000_0000;
pub const WS_POPUP: u32 = 0x8000_0000;
pub const WM_GETFONT: u32 = 0x0031;
pub const MIIM_ID: u32 = 0x0002;
pub const CT_CTYPE3: u32 = 0x0004;
pub const LOCALE_USER_DEFAULT: u32 = 0x0400;
pub const DATE_SHORTDATE: u32 = 0x0001;
pub const DATE_LONGDATE: u32 = 0x0002;
pub const TIME_NOSECONDS: u32 = 0x0002;
pub const FORMAT_MESSAGE_ALLOCATE_BUFFER: u32 = 0x0000_0100;
pub const FORMAT_MESSAGE_FROM_STRING: u32 = 0x0000_0400;
pub const DOCKINFO_UNDOCKED: u32 = 0x1;
pub const DOCKINFO_DOCKED: u32 = 0x2;

pub const PLATFORM_UNKNOWN: u32 = 0;
pub const PLATFORM_IE3: u32 = 1;
pub const PLATFORM_BROWSERONLY: u32 = 1;
pub const PLATFORM_INTEGRATED: u32 = 2;

pub const STRRET_WSTR: u32 = 0;
pub const STRRET_OFFSET: u32 = 1;
pub const STRRET_CSTR: u32 = 2;

pub const SFBS_FLAGS_ROUND_TO_NEAREST_DISPLAYED_DIGIT: u32 = 1;
pub const SFBS_FLAGS_TRUNCATE_UNDISPLAYED_DECIMAL_DIGITS: u32 = 2;

pub const FDTF_SHORTTIME: u32 = 0x0000_0001;
pub const FDTF_SHORTDATE: u32 = 0x0000_0002;
pub const FDTF_DEFAULT: u32 = FDTF_SHORTDATE | FDTF_SHORTTIME;
pub const FDTF_LONGDATE: u32 = 0x0000_0004;
pub const FDTF_LONGTIME: u32 = 0x0000_0008;

pub const ASSOCF_INIT_BYEXENAME: u32 = 0x0000_0002;
pub const ASSOCF_INIT_DEFAULTTOSTAR: u32 = 0x0000_0004;
pub const ASSOCF_INIT_DEFAULTTOFOLDER: u32 = 0x0000_0008;
pub const SHLWAPI_DEF_ASSOCF: u32 =
    ASSOCF_INIT_BYEXENAME | ASSOCF_INIT_DEFAULTTOSTAR | ASSOCF_INIT_DEFAULTTOFOLDER;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Guid {
    pub const fn new(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        Self {
            data1,
            data2,
            data3,
            data4,
        }
    }
}

pub const IID_IUnknown: Guid = Guid::new(
    0x0000_0000,
    0x0000,
    0x0000,
    [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
);
pub const IID_IPersist: Guid = Guid::new(
    0x0000_010C,
    0x0000,
    0x0000,
    [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
);
pub const IID_IOleWindow: Guid = Guid::new(
    0x0000_0114,
    0x0000,
    0x0000,
    [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
);
pub const IID_IShellView: Guid = Guid::new(
    0x0002_14E3,
    0x0000,
    0x0000,
    [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
);
pub const IID_IPersistFolder: Guid = Guid::new(
    0x0002_14EA,
    0x0000,
    0x0000,
    [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
);
pub const IID_IShellService: Guid = Guid::new(
    0x5836_FB00,
    0x8187,
    0x11CF,
    [0xA1, 0x2B, 0x00, 0xAA, 0x00, 0x4A, 0xE8, 0x37],
);
pub const IID_IInternetSecurityMgrSite: Guid = Guid::new(
    0x79EA_C9ED,
    0xBAF9,
    0x11CE,
    [0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B],
);
pub const IID_IConnectionPointContainer: Guid = Guid::new(
    0xB196_B284,
    0xBAB4,
    0x101A,
    [0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07],
);
pub const IID_IQueryAssociations: Guid = Guid::new(
    0xC46C_A590,
    0x3C3F,
    0x11D2,
    [0xBE, 0xE6, 0x00, 0x00, 0xF8, 0x05, 0xCA, 0x57],
);
pub const CLSID_QueryAssociations: Guid = Guid::new(
    0xA070_34FD,
    0x6CAA,
    0x4954,
    [0xAC, 0x3F, 0x97, 0xA2, 0x72, 0x16, 0xF9, 0x8A],
);

#[repr(C)]
pub struct FileTime {
    pub dwLowDateTime: u32,
    pub dwHighDateTime: u32,
}

#[repr(C)]
pub struct SystemTime {
    pub wYear: u16,
    pub wMonth: u16,
    pub wDayOfWeek: u16,
    pub wDay: u16,
    pub wHour: u16,
    pub wMinute: u16,
    pub wSecond: u16,
    pub wMilliseconds: u16,
}

#[repr(C)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
pub struct Size {
    pub cx: i32,
    pub cy: i32,
}

#[repr(C)]
pub struct Win32FindDataW {
    pub dwFileAttributes: u32,
    pub ftCreationTime: FileTime,
    pub ftLastAccessTime: FileTime,
    pub ftLastWriteTime: FileTime,
    pub nFileSizeHigh: u32,
    pub nFileSizeLow: u32,
    pub dwReserved0: u32,
    pub dwReserved1: u32,
    pub cFileName: [u16; MAX_PATH],
    pub cAlternateFileName: [u16; 14],
}

#[repr(C)]
pub struct MenuItemInfoW {
    pub cbSize: u32,
    pub fMask: u32,
    pub fType: u32,
    pub fState: u32,
    pub wID: u32,
    pub hSubMenu: isize,
    pub hbmpChecked: isize,
    pub hbmpUnchecked: isize,
    pub dwItemData: usize,
    pub dwTypeData: *mut u16,
    pub cch: u32,
    pub hbmpItem: isize,
}

#[repr(C)]
pub struct DllVersionInfo {
    pub cbSize: u32,
    pub dwMajorVersion: u32,
    pub dwMinorVersion: u32,
    pub dwBuildNumber: u32,
    pub dwPlatformID: u32,
}

#[repr(C)]
pub union StrRetData {
    pub pOleStr: *mut u16,
    pub uOffset: u32,
    pub cStr: [u8; MAX_PATH],
}

#[repr(C)]
pub struct StrRet {
    pub uType: u32,
    pub data: StrRetData,
}

// ---------------------------------------------------------------------------
// Volatile string helpers (avoid LLVM emitting libc strlen/wcslen calls)
// ---------------------------------------------------------------------------

pub(crate) unsafe fn c_strlen_bounded(p: *const u8, max_len: usize) -> usize {
    if p.is_null() {
        return 0;
    }
    let mut n = 0usize;
    while n < max_len {
        let ch = unsafe { ptr::read_volatile(p.add(n)) };
        if ch == 0 {
            break;
        }
        n += 1;
    }
    n
}

pub(crate) unsafe fn w_strlen_bounded(p: *const u16, max_len: usize) -> usize {
    if p.is_null() {
        return 0;
    }
    let mut n = 0usize;
    while n < max_len {
        let ch = unsafe { ptr::read_volatile(p.add(n)) };
        if ch == 0 {
            break;
        }
        n += 1;
    }
    n
}

pub(crate) fn is_int_resource_a(p: *const u8) -> bool {
    (p as usize) >> 16 == 0
}

pub(crate) fn is_int_resource_w(p: *const u16) -> bool {
    (p as usize) >> 16 == 0
}

pub(crate) unsafe fn copy_ascii_to_u8(dst: *mut u8, cap: usize, src: &[u8]) -> usize {
    if dst.is_null() || cap == 0 {
        return 0;
    }
    let n = if src.len() < cap { src.len() } else { cap - 1 };
    let mut i = 0;
    while i < n {
        unsafe { *dst.add(i) = src[i] };
        i += 1;
    }
    unsafe { *dst.add(n) = 0 };
    n
}

pub(crate) unsafe fn copy_ascii_to_u16(dst: *mut u16, cap: usize, src: &[u8]) -> usize {
    if dst.is_null() || cap == 0 {
        return 0;
    }
    let n = if src.len() < cap { src.len() } else { cap - 1 };
    let mut i = 0;
    while i < n {
        unsafe { *dst.add(i) = src[i] as u16 };
        i += 1;
    }
    unsafe { *dst.add(n) = 0 };
    n
}

pub(crate) unsafe fn copy_u16_bounded(dst: *mut u16, cap: usize, src: *const u16) -> usize {
    if dst.is_null() || cap == 0 {
        return 0;
    }
    if src.is_null() {
        unsafe { *dst = 0 };
        return 0;
    }
    let n = unsafe { w_strlen_bounded(src, cap - 1) };
    let mut i = 0;
    while i < n {
        unsafe { *dst.add(i) = *src.add(i) };
        i += 1;
    }
    unsafe { *dst.add(n) = 0 };
    n
}

pub(crate) unsafe fn copy_u8_bounded(dst: *mut u8, cap: usize, src: *const u8) -> usize {
    if dst.is_null() || cap == 0 {
        return 0;
    }
    if src.is_null() {
        unsafe { *dst = 0 };
        return 0;
    }
    let n = unsafe { c_strlen_bounded(src, cap - 1) };
    let mut i = 0;
    while i < n {
        unsafe { *dst.add(i) = *src.add(i) };
        i += 1;
    }
    unsafe { *dst.add(n) = 0 };
    n
}

// ---------------------------------------------------------------------------
// Module state & Win32 imports (Windows target only)
// ---------------------------------------------------------------------------

#[cfg(all(target_os = "windows", not(test)))]
pub(crate) static mut SHLWAPI_INSTANCE: isize = 0;
#[cfg(all(target_os = "windows", not(test)))]
pub(crate) static mut NTDLL_VSNPRINTF: Option<
    unsafe extern "C" fn(*mut u8, usize, *const u8, *const u8) -> i32,
> = None;
#[cfg(all(target_os = "windows", not(test)))]
pub(crate) static mut NTDLL_VSNWPRINTF: Option<
    unsafe extern "C" fn(*mut u16, usize, *const u16, *const u8) -> i32,
> = None;

#[cfg(all(target_os = "windows", not(test)))]
#[link(name = "kernel32")]
unsafe extern "system" {
    pub fn CloseHandle(h: isize) -> i32;
    pub fn CreateFileMappingA(
        hFile: isize,
        attrs: *const c_void,
        flProtect: u32,
        dwMaxHigh: u32,
        dwMaxLow: u32,
        lpName: *const u8,
    ) -> isize;
    pub fn DisableThreadLibraryCalls(hModule: isize) -> i32;
    pub fn DuplicateHandle(
        hSrcProc: isize,
        hSrc: isize,
        hDstProc: isize,
        lpDst: *mut isize,
        dwAccess: u32,
        bInherit: i32,
        dwOptions: u32,
    ) -> i32;
    pub fn FileTimeToSystemTime(ft: *const FileTime, st: *mut SystemTime) -> i32;
    pub fn FindClose(hFind: isize) -> i32;
    pub fn FindFirstFileW(lpFileName: *const u16, data: *mut Win32FindDataW) -> isize;
    pub fn FindNextFileW(hFind: isize, data: *mut Win32FindDataW) -> i32;
    pub fn FormatMessageA(
        dwFlags: u32,
        lpSource: *const c_void,
        dwMsgId: u32,
        dwLangId: u32,
        lpBuffer: *mut *mut u8,
        nSize: u32,
        args: *const c_void,
    ) -> u32;
    pub fn FormatMessageW(
        dwFlags: u32,
        lpSource: *const c_void,
        dwMsgId: u32,
        dwLangId: u32,
        lpBuffer: *mut *mut u16,
        nSize: u32,
        args: *const c_void,
    ) -> u32;
    pub fn FreeLibrary(hModule: isize) -> i32;
    pub fn GetCurrentProcess() -> isize;
    pub fn GetCurrentProcessId() -> u32;
    pub fn GetDateFormatW(
        locale: u32,
        dwFlags: u32,
        lpDate: *const SystemTime,
        lpFmt: *const u16,
        lpDateStr: *mut u16,
        cchDate: i32,
    ) -> i32;
    pub fn GetEnvironmentVariableW(lpName: *const u16, lpBuffer: *mut u16, nSize: u32) -> u32;
    pub fn GetFileAttributesA(lpFileName: *const u8) -> u32;
    pub fn GetFileAttributesW(lpFileName: *const u16) -> u32;
    pub fn GetModuleFileNameA(hModule: isize, lpFileName: *mut u8, nSize: u32) -> u32;
    pub fn GetModuleFileNameW(hModule: isize, lpFileName: *mut u16, nSize: u32) -> u32;
    pub fn GetModuleHandleW(lpModuleName: *const u16) -> isize;
    pub fn GetProcAddress(hModule: isize, lpProcName: *const u8) -> *mut c_void;
    pub fn GetProcessHeap() -> isize;
    pub fn GetStringTypeW(
        dwInfoType: u32,
        lpSrcStr: *const u16,
        cchSrc: i32,
        lpCharType: *mut u16,
    ) -> i32;
    pub fn GetSystemDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
    pub fn GetTimeFormatW(
        locale: u32,
        dwFlags: u32,
        lpTime: *const SystemTime,
        lpFmt: *const u16,
        lpTimeStr: *mut u16,
        cchTime: i32,
    ) -> i32;
    pub fn GetWindowsDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
    pub fn HeapAlloc(hHeap: isize, dwFlags: u32, dwBytes: usize) -> *mut c_void;
    pub fn HeapFree(hHeap: isize, dwFlags: u32, lpMem: *mut c_void) -> i32;
    pub fn LoadLibraryA(lpLibFileName: *const u8) -> isize;
    pub fn LoadLibraryW(lpLibFileName: *const u16) -> isize;
    pub fn LocalFree(hMem: *mut c_void) -> *mut c_void;
    pub fn MapViewOfFile(
        hMap: isize,
        dwDesiredAccess: u32,
        offHigh: u32,
        offLow: u32,
        bytes: usize,
    ) -> *mut c_void;
    pub fn MultiByteToWideChar(
        codePage: u32,
        dwFlags: u32,
        lpMultiByteStr: *const u8,
        cbMultiByte: i32,
        lpWideCharStr: *mut u16,
        cchWideChar: i32,
    ) -> i32;
    pub fn OpenProcess(dwDesiredAccess: u32, bInherit: i32, dwProcessId: u32) -> isize;
    pub fn SetErrorMode(uMode: u32) -> u32;
    pub fn SetFileAttributesA(lpFileName: *const u8, dwAttrs: u32) -> i32;
    pub fn SetFileAttributesW(lpFileName: *const u16, dwAttrs: u32) -> i32;
    pub fn SystemTimeToTzSpecificLocalTime(
        tz: *const c_void,
        utc: *const SystemTime,
        local: *mut SystemTime,
    ) -> i32;
    pub fn UnmapViewOfFile(lpBaseAddress: *const c_void) -> i32;
    pub fn WideCharToMultiByte(
        codePage: u32,
        dwFlags: u32,
        lpWideCharStr: *const u16,
        cchWideChar: i32,
        lpMultiByteStr: *mut u8,
        cbMultiByte: i32,
        lpDefaultChar: *const u8,
        lpUsedDefaultChar: *mut i32,
    ) -> i32;
    pub fn lstrcmpiA(lpString1: *const u8, lpString2: *const u8) -> i32;
    pub fn lstrcmpiW(lpString1: *const u16, lpString2: *const u16) -> i32;
}

#[cfg(all(target_os = "windows", not(test)))]
#[link(name = "kernelbase")]
unsafe extern "system" {
    pub fn PathAddBackslashW(pszPath: *mut u16) -> *mut u16;
    pub fn PathAppendW(pszPath: *mut u16, pszMore: *const u16) -> i32;
    pub fn PathCombineW(pszDest: *mut u16, pszDir: *const u16, pszFile: *const u16) -> *mut u16;
    pub fn PathFileExistsW(pszPath: *const u16) -> i32;
    pub fn PathFindExtensionA(pszPath: *const u8) -> *mut u8;
    pub fn PathFindExtensionW(pszPath: *const u16) -> *mut u16;
    pub fn PathFindFileNameW(pszPath: *const u16) -> *mut u16;
    pub fn PathGetArgsA(pszPath: *const u8) -> *mut u8;
    pub fn PathGetArgsW(pszPath: *const u16) -> *mut u16;
    pub fn PathGetDriveNumberA(pszPath: *const u8) -> i32;
    pub fn PathGetDriveNumberW(pszPath: *const u16) -> i32;
    pub fn PathIsFileSpecA(pszPath: *const u8) -> i32;
    pub fn PathIsFileSpecW(pszPath: *const u16) -> i32;
    pub fn PathIsUNCServerA(pszPath: *const u8) -> i32;
    pub fn PathIsUNCServerShareA(pszPath: *const u8) -> i32;
    pub fn PathIsUNCServerShareW(pszPath: *const u16) -> i32;
    pub fn PathIsUNCServerW(pszPath: *const u16) -> i32;
    pub fn SHLoadIndirectString(
        pszSource: *const u16,
        pszOutBuf: *mut u16,
        cchOutBuf: u32,
        ppvReserved: *mut *mut c_void,
    ) -> i32;
    pub fn SHRegGetBoolUSValueW(
        pszSubKey: *const u16,
        pszValue: *const u16,
        fIgnoreHKCU: i32,
        fDefault: i32,
    ) -> i32;
    pub fn StrChrA(lpStart: *const u8, wMatch: u16) -> *mut u8;
    pub fn StrChrW(lpStart: *const u16, wMatch: u16) -> *mut u16;
}

#[cfg(all(target_os = "windows", not(test)))]
#[link(name = "advapi32")]
unsafe extern "system" {
    pub fn GetCurrentHwProfileA(info: *mut u8) -> i32;
    pub fn RegCloseKey(hKey: usize) -> u32;
    pub fn RegDeleteKeyA(hKey: usize, lpSubKey: *const u8) -> u32;
    pub fn RegDeleteKeyW(hKey: usize, lpSubKey: *const u16) -> u32;
    pub fn RegDeleteValueA(hKey: usize, lpValueName: *const u8) -> u32;
    pub fn RegOpenKeyExA(
        hKey: usize,
        lpSubKey: *const u8,
        ulOptions: u32,
        samDesired: u32,
        phkResult: *mut usize,
    ) -> u32;
    pub fn RegOpenKeyExW(
        hKey: usize,
        lpSubKey: *const u16,
        ulOptions: u32,
        samDesired: u32,
        phkResult: *mut usize,
    ) -> u32;
    pub fn RegQueryInfoKeyA(
        hKey: usize,
        lpClass: *mut u8,
        lpcchClass: *mut u32,
        lpReserved: *mut u32,
        lpcSubKeys: *mut u32,
        lpcbMaxSubKeyLen: *mut u32,
        lpcbMaxClassLen: *mut u32,
        lpcValues: *mut u32,
        lpcbMaxValueNameLen: *mut u32,
        lpcbMaxValueLen: *mut u32,
        lpcbSecurityDescriptor: *mut u32,
        lpftLastWriteTime: *mut FileTime,
    ) -> u32;
    pub fn RegQueryInfoKeyW(
        hKey: usize,
        lpClass: *mut u16,
        lpcchClass: *mut u32,
        lpReserved: *mut u32,
        lpcSubKeys: *mut u32,
        lpcbMaxSubKeyLen: *mut u32,
        lpcbMaxClassLen: *mut u32,
        lpcValues: *mut u32,
        lpcbMaxValueNameLen: *mut u32,
        lpcbMaxValueLen: *mut u32,
        lpcbSecurityDescriptor: *mut u32,
        lpftLastWriteTime: *mut FileTime,
    ) -> u32;
    pub fn RegQueryValueExA(
        hKey: usize,
        lpValueName: *const u8,
        lpReserved: *mut u32,
        lpType: *mut u32,
        lpData: *mut u8,
        lpcbData: *mut u32,
    ) -> u32;
    pub fn RegQueryValueExW(
        hKey: usize,
        lpValueName: *const u16,
        lpReserved: *mut u32,
        lpType: *mut u32,
        lpData: *mut u8,
        lpcbData: *mut u32,
    ) -> u32;
    pub fn RegSetValueExA(
        hKey: usize,
        lpValueName: *const u8,
        reserved: u32,
        dwType: u32,
        lpData: *const u8,
        cbData: u32,
    ) -> u32;
}

#[cfg(all(target_os = "windows", not(test)))]
#[link(name = "user32")]
unsafe extern "system" {
    pub fn CharNextA(lpsz: *const u8) -> *mut u8;
    pub fn CharPrevA(lpszStart: *const u8, lpszCurrent: *const u8) -> *mut u8;
    pub fn GetClientRect(hWnd: isize, lpRect: *mut Rect) -> i32;
    pub fn GetDC(hWnd: isize) -> isize;
    pub fn GetDlgItem(hDlg: isize, nIDDlgItem: i32) -> isize;
    pub fn GetMenuItemCount(hMenu: isize) -> i32;
    pub fn GetMenuItemInfoW(hMenu: isize, item: u32, byPos: i32, lpmii: *mut MenuItemInfoW) -> i32;
    pub fn GetParent(hWnd: isize) -> isize;
    pub fn GetWindowLongW(hWnd: isize, nIndex: i32) -> i32;
    pub fn IsChild(hWndParent: isize, hWnd: isize) -> i32;
    pub fn LoadStringA(hInstance: isize, uID: u32, lpBuffer: *mut u8, cchBufferMax: i32) -> i32;
    pub fn LoadStringW(hInstance: isize, uID: u32, lpBuffer: *mut u16, cchBufferMax: i32) -> i32;
    pub fn MessageBoxA(hWnd: isize, lpText: *const u8, lpCaption: *const u8, uType: u32) -> i32;
    pub fn MessageBoxW(hWnd: isize, lpText: *const u16, lpCaption: *const u16, uType: u32) -> i32;
    pub fn ReleaseDC(hWnd: isize, hDC: isize) -> i32;
    pub fn SendMessageTimeoutA(
        hWnd: isize,
        msg: u32,
        wParam: usize,
        lParam: isize,
        fuFlags: u32,
        uTimeout: u32,
        lpdwResult: *mut usize,
    ) -> isize;
    pub fn SendMessageTimeoutW(
        hWnd: isize,
        msg: u32,
        wParam: usize,
        lParam: isize,
        fuFlags: u32,
        uTimeout: u32,
        lpdwResult: *mut usize,
    ) -> isize;
    pub fn SendMessageW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> isize;
    pub fn SetParent(hWndChild: isize, hWndNewParent: isize) -> isize;
    pub fn SetWindowLongW(hWnd: isize, nIndex: i32, dwNewLong: i32) -> i32;
    pub fn SetWindowTextW(hWnd: isize, lpString: *const u16) -> i32;
}

#[cfg(all(target_os = "windows", not(test)))]
#[link(name = "gdi32")]
unsafe extern "system" {
    pub fn CreateHalftonePalette(hdc: isize) -> isize;
    pub fn GetTextExtentPointW(hdc: isize, lpString: *const u16, c: i32, lpsz: *mut Size) -> i32;
    pub fn SelectObject(hdc: isize, h: isize) -> isize;
}

#[cfg(all(target_os = "windows", not(test)))]
#[link(name = "ole32")]
unsafe extern "system" {
    pub fn CLSIDFromString(lpsz: *const u16, pclsid: *mut Guid) -> i32;
    pub fn CoTaskMemAlloc(cb: usize) -> *mut c_void;
    pub fn CoTaskMemFree(pv: *mut c_void);
}

#[cfg(all(target_os = "windows", not(test)))]
#[link(name = "oleaut32")]
unsafe extern "system" {
    pub fn SysAllocString(psz: *const u16) -> *mut u16;
}

#[cfg(all(target_os = "windows", not(test)))]
#[link(name = "shcore")]
unsafe extern "system" {
    pub fn SHGetValueA(
        hkey: usize,
        pszSubKey: *const u8,
        pszValue: *const u8,
        pdwType: *mut u32,
        pvData: *mut c_void,
        pcbData: *mut u32,
    ) -> u32;
    pub fn SHGetValueW(
        hkey: usize,
        pszSubKey: *const u16,
        pszValue: *const u16,
        pdwType: *mut u32,
        pvData: *mut c_void,
        pcbData: *mut u32,
    ) -> u32;
    pub fn SHStrDupA(psz: *const u8, ppwsz: *mut *mut u16) -> i32;
    pub fn SHStrDupW(psz: *const u16, ppwsz: *mut *mut u16) -> i32;
}

#[cfg(all(target_os = "windows", not(test)))]
#[link(name = "shell32")]
unsafe extern "system" {
    pub fn SHCoCreateInstance(
        pszCLSID: *const u16,
        pclsid: *const Guid,
        pUnkOuter: *mut c_void,
        riid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> i32;
}

// ---------------------------------------------------------------------------
// Helpers for ANSI <-> UTF-16 conversion on stack/heap
// ---------------------------------------------------------------------------

#[cfg(all(target_os = "windows", not(test)))]
pub(crate) unsafe fn ansi_to_wide_buf(src: *const u8, dst: &mut [u16]) -> bool {
    if src.is_null() || dst.is_empty() {
        if !dst.is_empty() {
            dst[0] = 0;
        }
        return false;
    }
    let res = unsafe { MultiByteToWideChar(CP_ACP, 0, src, -1, dst.as_mut_ptr(), dst.len() as i32) };
    if res == 0 {
        dst[dst.len() - 1] = 0;
        return false;
    }
    true
}

#[cfg(all(target_os = "windows", not(test)))]
pub(crate) unsafe fn wide_to_ansi_buf(src: *const u16, dst: *mut u8, cap: usize) -> i32 {
    if dst.is_null() || cap == 0 {
        return 0;
    }
    if src.is_null() {
        unsafe { *dst = 0 };
        return 0;
    }
    let n = unsafe { WideCharToMultiByte(CP_ACP, 0, src, -1, dst, cap as i32, ptr::null(), ptr::null_mut()) };
    if n == 0 {
        unsafe { *dst.add(cap - 1) = 0 };
    }
    n
}

#[cfg(all(target_os = "windows", not(test)))]
pub(crate) unsafe fn heap_alloc_bytes(bytes: usize) -> *mut u8 {
    if bytes == 0 {
        return ptr::null_mut();
    }
    let heap = unsafe { GetProcessHeap() };
    if heap == 0 {
        return ptr::null_mut();
    }
    unsafe { HeapAlloc(heap, 0, bytes) as *mut u8 }
}

#[cfg(all(target_os = "windows", not(test)))]
pub(crate) unsafe fn heap_free(p: *mut c_void) {
    if p.is_null() {
        return;
    }
    let heap = unsafe { GetProcessHeap() };
    if heap != 0 {
        unsafe {
            HeapFree(heap, 0, p);
        }
    }
}

// ---------------------------------------------------------------------------
// Safe stubs for Wine stubs and unused legacy IE4 NONAME ordinals
// ---------------------------------------------------------------------------

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn shlwapi_stub_enotimpl() -> i32 {
    E_NOTIMPL
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn shlwapi_stub_zero() -> usize {
    0
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn shlwapi_stub_false() -> i32 {
    0
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn shlwapi_stub_neg1() -> i32 {
    -1
}

// ---------------------------------------------------------------------------
// DLL entry point
// ---------------------------------------------------------------------------

#[cfg(all(target_os = "windows", not(test)))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn _DllMainCRTStartup(
    hinst: isize,
    reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    if reason == DLL_PROCESS_ATTACH {
        unsafe {
            SHLWAPI_INSTANCE = hinst;
            let ntdll_name: [u16; 10] = [
                b'n' as u16, b't' as u16, b'd' as u16, b'l' as u16, b'l' as u16, b'.' as u16,
                b'd' as u16, b'l' as u16, b'l' as u16, 0,
            ];
            let hntdll = GetModuleHandleW(ntdll_name.as_ptr());
            if hntdll != 0 {
                let p_a = GetProcAddress(hntdll, b"_vsnprintf\0".as_ptr());
                let p_w = GetProcAddress(hntdll, b"_vsnwprintf\0".as_ptr());
                if !p_a.is_null() {
                    NTDLL_VSNPRINTF = Some(core::mem::transmute(p_a));
                }
                if !p_w.is_null() {
                    NTDLL_VSNWPRINTF = Some(core::mem::transmute(p_w));
                }
            }
            DisableThreadLibraryCalls(hinst);
        }
    }
    1
}

#[cfg(all(target_os = "windows", not(test)))]
mod imp_thunks;
