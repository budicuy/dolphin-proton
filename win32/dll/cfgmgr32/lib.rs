//! `#![no_std]` Wine-builtin `cfgmgr32.dll` for Dolphin Proton.
//!
//! Faithful port of Wine's `dlls/cfgmgr32/{cfgmgr32.c,notification.c,devobject.c}`
//! with zero `ucrtbase` dependency and exact Win64 exports (`@1..@276`).

#![no_std]
#![cfg_attr(not(test), no_main)]

use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(not(test))]
#[path = "../../common/runtime.rs"]
mod runtime;

pub mod devobject;
pub mod notification;
pub mod pnp;

pub use devobject::{
    DevCloseObjectQuery, DevCreateObjectQuery, DevCreateObjectQueryEx, DevFindProperty,
    DevFreeObjectProperties, DevFreeObjects, DevGetObjectProperties, DevGetObjectPropertiesEx,
    DevGetObjects, DevGetObjectsEx,
};
pub use notification::{CM_Register_Notification, CM_Unregister_Notification};
pub use pnp::{
    CM_Connect_MachineA, CM_Connect_MachineW, CM_Create_DevNodeA, CM_Create_DevNodeW,
    CM_Disconnect_Machine, CM_Enumerate_Classes, CM_Enumerate_Classes_Ex,
    CM_Enumerate_EnumeratorsA, CM_Enumerate_EnumeratorsW, CM_Enumerate_Enumerators_ExA,
    CM_Enumerate_Enumerators_ExW, CM_Get_Child, CM_Get_Child_Ex, CM_Get_Class_Key_NameA,
    CM_Get_Class_Key_NameW, CM_Get_Class_Key_Name_ExA, CM_Get_Class_Key_Name_ExW,
    CM_Get_Class_PropertyW, CM_Get_Class_Property_ExW, CM_Get_Class_Property_Keys,
    CM_Get_Class_Property_Keys_Ex, CM_Get_Class_Registry_PropertyA,
    CM_Get_Class_Registry_PropertyW, CM_Get_DevNode_PropertyW, CM_Get_DevNode_Property_ExW,
    CM_Get_DevNode_Property_Keys, CM_Get_DevNode_Property_Keys_Ex,
    CM_Get_DevNode_Registry_PropertyA, CM_Get_DevNode_Registry_PropertyW,
    CM_Get_DevNode_Registry_Property_ExA, CM_Get_DevNode_Registry_Property_ExW,
    CM_Get_DevNode_Status, CM_Get_DevNode_Status_Ex, CM_Get_Device_IDA, CM_Get_Device_IDW,
    CM_Get_Device_ID_ExA, CM_Get_Device_ID_ExW, CM_Get_Device_ID_ListA, CM_Get_Device_ID_ListW,
    CM_Get_Device_ID_List_ExA, CM_Get_Device_ID_List_ExW, CM_Get_Device_ID_List_SizeA,
    CM_Get_Device_ID_List_SizeW, CM_Get_Device_ID_List_Size_ExA, CM_Get_Device_ID_List_Size_ExW,
    CM_Get_Device_ID_Size, CM_Get_Device_ID_Size_Ex, CM_Get_Device_Interface_AliasA,
    CM_Get_Device_Interface_AliasW, CM_Get_Device_Interface_ListA, CM_Get_Device_Interface_ListW,
    CM_Get_Device_Interface_List_ExA, CM_Get_Device_Interface_List_ExW,
    CM_Get_Device_Interface_List_SizeA, CM_Get_Device_Interface_List_SizeW,
    CM_Get_Device_Interface_List_Size_ExA, CM_Get_Device_Interface_List_Size_ExW,
    CM_Get_Device_Interface_PropertyW, CM_Get_Device_Interface_Property_ExW,
    CM_Get_Device_Interface_Property_KeysW, CM_Get_Device_Interface_Property_Keys_ExW,
    CM_Get_Parent, CM_Get_Parent_Ex, CM_Get_Sibling, CM_Get_Sibling_Ex, CM_Get_Version,
    CM_Locate_DevNodeA, CM_Locate_DevNodeW, CM_Locate_DevNode_ExA, CM_Locate_DevNode_ExW,
    CM_MapCrToWin32Err, CM_Open_Class_KeyA, CM_Open_Class_KeyW, CM_Open_Class_Key_ExA,
    CM_Open_Class_Key_ExW, CM_Open_DevNode_Key, CM_Open_DevNode_Key_Ex,
    CM_Open_Device_Interface_KeyA, CM_Open_Device_Interface_KeyW, CM_Open_Device_Interface_Key_ExA,
    CM_Open_Device_Interface_Key_ExW, CM_Reenumerate_DevNode, CM_Reenumerate_DevNode_Ex,
    CM_Set_Class_Registry_PropertyA, CM_Set_Class_Registry_PropertyW,
    CMP_WaitNoPendingInstallEvents,
};

// --- Win32 / PnP constants ---

#[cfg(not(test))]
pub(crate) const DLL_PROCESS_ATTACH: u32 = 1;
pub(crate) const HEAP_ZERO_MEMORY: u32 = 0x0000_0008;
pub(crate) const CP_ACP: u32 = 0;
pub(crate) const WAIT_OBJECT_0: u32 = 0;
pub(crate) const INFINITE: u32 = 0xFFFF_FFFF;
pub(crate) const MAX_PATH: usize = 260;
pub(crate) const MAX_DEVICE_ID_LEN: usize = 200;
pub(crate) const INVALID_HANDLE_VALUE: *mut c_void = usize::MAX as *mut c_void;

pub(crate) const HKEY_CURRENT_USER: *mut c_void = 0x8000_0001usize as *mut c_void;
pub(crate) const HKEY_LOCAL_MACHINE: *mut c_void = 0x8000_0002usize as *mut c_void;
pub(crate) const HKEY_CURRENT_CONFIG: *mut c_void = 0x8000_0005usize as *mut c_void;

pub(crate) const KEY_QUERY_VALUE: u32 = 0x0001;
pub(crate) const KEY_CREATE_SUB_KEY: u32 = 0x0004;
pub(crate) const KEY_READ: u32 = 0x0002_0019;
pub(crate) const REG_OPTION_VOLATILE: u32 = 0x0001;
pub(crate) const RRF_RT_DWORD: u32 = 0x0000_0018;

pub(crate) const ERROR_SUCCESS: u32 = 0;
pub(crate) const ERROR_FILE_NOT_FOUND: u32 = 2;
pub(crate) const ERROR_ACCESS_DENIED: u32 = 5;
pub(crate) const ERROR_INVALID_HANDLE: u32 = 6;
pub(crate) const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
pub(crate) const ERROR_INVALID_DATA: u32 = 13;
pub(crate) const ERROR_OUTOFMEMORY: u32 = 14;
pub(crate) const ERROR_INVALID_PARAMETER: u32 = 87;
pub(crate) const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
pub(crate) const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
pub(crate) const ERROR_ALREADY_EXISTS: u32 = 183;
pub(crate) const ERROR_MORE_DATA: u32 = 234;
pub(crate) const ERROR_NO_MORE_ITEMS: u32 = 259;
pub(crate) const ERROR_INVALID_FLAGS: u32 = 1004;
pub(crate) const ERROR_REGISTRY_CORRUPT: u32 = 1015;
pub(crate) const ERROR_CHILD_MUST_BE_VOLATILE: u32 = 1021;
pub(crate) const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
pub(crate) const ERROR_NOT_FOUND: u32 = 1168;
pub(crate) const ERROR_NO_MATCH: u32 = 1169;
pub(crate) const ERROR_CANCELLED: u32 = 1223;
pub(crate) const ERROR_UNKNOWN_PROPERTY: u32 = 1608;
pub(crate) const ERROR_INVALID_USER_BUFFER: u32 = 1784;

pub(crate) const S_OK: i32 = 0;
pub(crate) const E_NOTIMPL: i32 = 0x8000_4001u32 as i32;
pub(crate) const E_OUTOFMEMORY: i32 = 0x8007_000Eu32 as i32;
pub(crate) const E_INVALIDARG: i32 = 0x8007_0057u32 as i32;

#[inline]
pub(crate) const fn hresult_from_win32(err: u32) -> i32 {
    if (err as i32) <= 0 {
        err as i32
    } else {
        ((err & 0x0000_FFFF) | 0x8007_0000) as i32
    }
}

pub(crate) const CR_SUCCESS: u32 = 0x00;
pub(crate) const CR_OUT_OF_MEMORY: u32 = 0x02;
pub(crate) const CR_INVALID_POINTER: u32 = 0x03;
pub(crate) const CR_INVALID_FLAG: u32 = 0x04;
pub(crate) const CR_INVALID_DEVNODE: u32 = 0x05;
pub(crate) const CR_NO_SUCH_DEVNODE: u32 = 0x0d;
pub(crate) const CR_ALREADY_SUCH_DEVNODE: u32 = 0x10;
pub(crate) const CR_FAILURE: u32 = 0x13;
pub(crate) const CR_BUFFER_SMALL: u32 = 0x1a;
pub(crate) const CR_NO_REGISTRY_HANDLE: u32 = 0x1c;
pub(crate) const CR_REGISTRY_ERROR: u32 = 0x1d;
pub(crate) const CR_INVALID_DEVICE_ID: u32 = 0x1e;
pub(crate) const CR_INVALID_DATA: u32 = 0x1f;
pub(crate) const CR_NO_SUCH_VALUE: u32 = 0x25;
pub(crate) const CR_NO_SUCH_REGISTRY_KEY: u32 = 0x2e;
pub(crate) const CR_INVALID_MACHINENAME: u32 = 0x2f;
pub(crate) const CR_REMOTE_COMM_FAILURE: u32 = 0x30;
pub(crate) const CR_MACHINE_UNAVAILABLE: u32 = 0x31;
pub(crate) const CR_NO_CM_SERVICES: u32 = 0x32;
pub(crate) const CR_ACCESS_DENIED: u32 = 0x33;
pub(crate) const CR_CALL_NOT_IMPLEMENTED: u32 = 0x34;
pub(crate) const CR_INVALID_PROPERTY: u32 = 0x35;
pub(crate) const CR_NO_SUCH_DEVICE_INTERFACE: u32 = 0x37;
pub(crate) const CR_INVALID_REFERENCE_STRING: u32 = 0x38;

pub(crate) const DEVPROP_TYPEMOD_ARRAY: u32 = 0x1000;
pub(crate) const DEVPROP_TYPEMOD_LIST: u32 = 0x2000;
pub(crate) const DEVPROP_TYPE_EMPTY: u32 = 0x00;
pub(crate) const DEVPROP_TYPE_NULL: u32 = 0x01;
pub(crate) const DEVPROP_TYPE_UINT32: u32 = 0x07;
pub(crate) const DEVPROP_TYPE_INT32: u32 = 0x06;
pub(crate) const DEVPROP_TYPE_UINT64: u32 = 0x09;
pub(crate) const DEVPROP_TYPE_GUID: u32 = 0x0d;
pub(crate) const DEVPROP_TYPE_FILETIME: u32 = 0x10;
pub(crate) const DEVPROP_TYPE_BOOLEAN: u32 = 0x11;
pub(crate) const DEVPROP_TYPE_STRING: u32 = 0x12;
pub(crate) const DEVPROP_TYPE_STRING_LIST: u32 = DEVPROP_TYPE_STRING | DEVPROP_TYPEMOD_LIST;
pub(crate) const DEVPROP_TYPE_SECURITY_DESCRIPTOR: u32 = 0x13;
pub(crate) const DEVPROP_TYPE_SECURITY_DESCRIPTOR_STRING: u32 = 0x14;
pub(crate) const DEVPROP_TYPE_BINARY: u32 = 0x03 | DEVPROP_TYPEMOD_ARRAY;
pub(crate) const DEVPROP_TYPE_NTSTATUS: u32 = 0x18;
pub(crate) const DEVPROP_TYPE_STRING_INDIRECT: u32 = 0x19;
pub(crate) const DEVPROP_MASK_TYPE: u32 = 0x0fff;
pub(crate) const DEVPROP_MASK_TYPEMOD: u32 = 0xf000;
pub(crate) const DEVPROP_TRUE: i8 = -1;
pub(crate) const DEVPROP_FALSE: i8 = 0;

// --- ABI structs ---

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Guid {
    pub const ZERO: Self = Self {
        data1: 0,
        data2: 0,
        data3: 0,
        data4: [0; 8],
    };
}

#[repr(C)]
pub(crate) struct UnicodeString {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer: *mut u16,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DevPropKey {
    pub fmtid: Guid,
    pub pid: u32,
}

pub(crate) const fn devpropkey(
    d1: u32,
    d2: u16,
    d3: u16,
    d4: [u8; 8],
    pid: u32,
) -> DevPropKey {
    DevPropKey {
        fmtid: Guid {
            data1: d1,
            data2: d2,
            data3: d3,
            data4: d4,
        },
        pid,
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DevPropCompKey {
    pub key: DevPropKey,
    pub store: u32,
    pub locale_name: *const u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DevProperty {
    pub comp_key: DevPropCompKey,
    pub prop_type: u32,
    pub buffer_size: u32,
    pub buffer: *mut c_void,
}

#[repr(C)]
pub struct DevPropFilterExpression {
    pub operator: u32,
    pub property: DevProperty,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DevObject {
    pub object_type: u32,
    pub psz_object_id: *const u16,
    pub c_property_count: u32,
    pub p_properties: *const DevProperty,
}

#[repr(C)]
pub union DevQueryResultData {
    pub state: u32,
    pub device_object: DevObject,
}

#[repr(C)]
pub struct DevQueryResultActionData {
    pub action: u32,
    pub data: DevQueryResultData,
}

#[repr(C)]
pub struct DevQueryParameter {
    pub key: DevPropKey,
    pub prop_type: u32,
    pub buffer_size: u32,
    pub buffer: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CmNotifyFilterDeviceInterface {
    pub class_guid: Guid,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CmNotifyFilterDeviceHandle {
    pub h_target: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CmNotifyFilterDeviceInstance {
    pub instance_id: [u16; MAX_DEVICE_ID_LEN],
}

#[repr(C)]
pub union CmNotifyFilterUnion {
    pub device_interface: CmNotifyFilterDeviceInterface,
    pub device_handle: CmNotifyFilterDeviceHandle,
    pub device_instance: CmNotifyFilterDeviceInstance,
}

#[repr(C)]
pub struct CmNotifyFilter {
    pub cb_size: u32,
    pub flags: u32,
    pub filter_type: u32,
    pub reserved: u32,
    pub u: CmNotifyFilterUnion,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CmNotifyEventDeviceInterface {
    pub class_guid: Guid,
    pub symbolic_link: [u16; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CmNotifyEventDeviceHandle {
    pub event_guid: Guid,
    pub name_offset: i32,
    pub data_size: u32,
    pub data: [u8; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CmNotifyEventDeviceInstance {
    pub instance_id: [u16; 1],
}

#[repr(C)]
pub union CmNotifyEventUnion {
    pub device_interface: CmNotifyEventDeviceInterface,
    pub device_handle: CmNotifyEventDeviceHandle,
    pub device_instance: CmNotifyEventDeviceInstance,
}

#[repr(C)]
pub struct CmNotifyEventData {
    pub filter_type: u32,
    pub reserved: u32,
    pub u: CmNotifyEventUnion,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DevBroadcastHdr {
    pub dbch_size: u32,
    pub dbch_devicetype: u32,
    pub dbch_reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DevBroadcastDeviceInterfaceW {
    pub dbcc_size: u32,
    pub dbcc_devicetype: u32,
    pub dbcc_reserved: u32,
    pub dbcc_classguid: Guid,
    pub dbcc_name: [u16; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DevBroadcastHandle {
    pub dbch_size: u32,
    pub dbch_devicetype: u32,
    pub dbch_reserved: u32,
    pub dbch_handle: *mut c_void,
    pub dbch_hdevnotify: *mut c_void,
    pub dbch_eventguid: Guid,
    pub dbch_nameoffset: i32,
    pub dbch_data: [u8; 1],
}

const _: () = {
    assert!(size_of::<Guid>() == 16);
    assert!(size_of::<DevPropKey>() == 20);
    assert!(size_of::<DevPropCompKey>() == 32);
    assert!(offset_of!(DevPropCompKey, locale_name) == 24);
    assert!(size_of::<DevProperty>() == 48);
    assert!(size_of::<DevPropFilterExpression>() == 56);
    assert!(size_of::<DevObject>() == 32);
    assert!(size_of::<DevQueryResultActionData>() == 40);
    assert!(size_of::<CmNotifyFilter>() == 416);
    assert!(offset_of!(CmNotifyEventData, u) == 8);
    assert!(offset_of!(CmNotifyEventDeviceInterface, symbolic_link) == 16);
    assert!(offset_of!(CmNotifyEventDeviceHandle, data) == 24);
    assert!(size_of::<DevBroadcastHdr>() == 12);
    assert!(offset_of!(DevBroadcastDeviceInterfaceW, dbcc_classguid) == 12);
    assert!(offset_of!(DevBroadcastDeviceInterfaceW, dbcc_name) == 28);
    assert!(offset_of!(DevBroadcastHandle, dbch_data) == 52);
};

// --- Win32 / Wine imports ---

unsafe extern "system" {
    pub(crate) fn RegCloseKey(hkey: *mut c_void) -> i32;
    pub(crate) fn RegCreateKeyExW(
        hkey: *mut c_void,
        subkey: *const u16,
        reserved: u32,
        class: *mut u16,
        options: u32,
        sam: u32,
        sec_attr: *const c_void,
        result: *mut *mut c_void,
        disposition: *mut u32,
    ) -> i32;
    pub(crate) fn RegEnumKeyExW(
        hkey: *mut c_void,
        index: u32,
        name: *mut u16,
        cch_name: *mut u32,
        reserved: *const u32,
        class: *mut u16,
        cch_class: *mut u32,
        last_write: *mut c_void,
    ) -> i32;
    pub(crate) fn RegEnumKeyW(
        hkey: *mut c_void,
        index: u32,
        name: *mut u16,
        cch_name: u32,
    ) -> i32;
    pub(crate) fn RegGetValueW(
        hkey: *mut c_void,
        subkey: *const u16,
        value: *const u16,
        flags: u32,
        kind: *mut u32,
        data: *mut c_void,
        cb_data: *mut u32,
    ) -> i32;
    pub(crate) fn RegOpenKeyExW(
        hkey: *mut c_void,
        subkey: *const u16,
        options: u32,
        sam: u32,
        result: *mut *mut c_void,
    ) -> i32;
    pub(crate) fn RegQueryValueExA(
        hkey: *mut c_void,
        name: *const u8,
        reserved: *const u32,
        kind: *mut u32,
        data: *mut u8,
        cb_data: *mut u32,
    ) -> i32;
    pub(crate) fn RegQueryValueExW(
        hkey: *mut c_void,
        name: *const u16,
        reserved: *const u32,
        kind: *mut u32,
        data: *mut u8,
        cb_data: *mut u32,
    ) -> i32;

    pub(crate) fn CloseHandle(handle: *mut c_void) -> i32;
    pub(crate) fn CreateEventW(
        attr: *mut c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> *mut c_void;
    #[cfg(not(test))]
    pub(crate) fn DisableThreadLibraryCalls(hinst: *mut c_void) -> i32;
    pub(crate) fn GetCurrentThreadId() -> u32;
    pub(crate) fn GetLastError() -> u32;
    pub(crate) fn GetProcessHeap() -> *mut c_void;
    pub(crate) fn HeapAlloc(heap: *mut c_void, flags: u32, size: usize) -> *mut u8;
    pub(crate) fn HeapFree(heap: *mut c_void, flags: u32, mem: *mut c_void) -> i32;
    pub(crate) fn HeapReAlloc(
        heap: *mut c_void,
        flags: u32,
        mem: *mut c_void,
        size: usize,
    ) -> *mut u8;
    pub(crate) fn IsBadReadPtr(ptr: *const c_void, cb: usize) -> i32;
    pub(crate) fn MultiByteToWideChar(
        codepage: u32,
        flags: u32,
        src: *const u8,
        cb_src: i32,
        dst: *mut u16,
        cch_dst: i32,
    ) -> i32;
    pub(crate) fn SetEvent(h: *mut c_void) -> i32;
    pub(crate) fn TrySubmitThreadpoolCallback(
        pfns: extern "system" fn(*mut c_void, *mut c_void),
        pv: *mut c_void,
        pcbe: *mut c_void,
    ) -> i32;
    pub(crate) fn WaitForSingleObject(h: *mut c_void, ms: u32) -> u32;
    pub(crate) fn WideCharToMultiByte(
        codepage: u32,
        flags: u32,
        src: *const u16,
        cch_src: i32,
        dst: *mut u8,
        cb_dst: i32,
        default_char: *const u8,
        used_default: *mut i32,
    ) -> i32;

    pub(crate) fn RtlGUIDFromString(str: *const UnicodeString, guid: *mut Guid) -> i32;
    pub(crate) fn RtlInitUnicodeString(dst: *mut UnicodeString, src: *const u16);

    pub(crate) fn I_ScRegisterDeviceNotification(
        handle: *mut c_void,
        filter: *const DevBroadcastHdr,
        callback: extern "system" fn(*mut c_void, u32, *const DevBroadcastHdr) -> u32,
    ) -> *mut c_void;
    pub(crate) fn I_ScUnregisterDeviceNotification(notify: *mut c_void);
}

// --- Shared helpers ---

#[macro_export]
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

pub(crate) struct SpinLock(AtomicBool);

impl SpinLock {
    pub(crate) const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    #[inline]
    pub(crate) fn lock(&self) -> SpinGuard<'_> {
        while self
            .0
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        SpinGuard(&self.0)
    }
}

pub(crate) struct SpinGuard<'a>(&'a AtomicBool);

impl Drop for SpinGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[inline]
pub(crate) unsafe fn heap_alloc_zero(size: usize) -> *mut u8 {
    unsafe { HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size) }
}

#[inline]
pub(crate) unsafe fn heap_realloc_zero(mem: *mut c_void, size: usize) -> *mut u8 {
    if mem.is_null() {
        unsafe { heap_alloc_zero(size) }
    } else {
        unsafe { HeapReAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, mem, size) }
    }
}

#[inline]
pub(crate) unsafe fn heap_free(mem: *mut c_void) {
    if !mem.is_null() {
        unsafe {
            let _ = HeapFree(GetProcessHeap(), 0, mem);
        }
    }
}

pub(crate) struct HeapBuf {
    ptr: *mut u8,
}

impl HeapBuf {
    #[inline]
    pub(crate) fn alloc_zero(size: usize) -> Option<Self> {
        if size == 0 {
            return None;
        }
        let ptr = unsafe { heap_alloc_zero(size) };
        if ptr.is_null() {
            None
        } else {
            Some(Self { ptr })
        }
    }

    #[inline]
    pub(crate) fn as_mut_ptr<T>(&self) -> *mut T {
        self.ptr as *mut T
    }
}

impl Drop for HeapBuf {
    #[inline]
    fn drop(&mut self) {
        unsafe { heap_free(self.ptr as *mut c_void) };
    }
}

#[inline]
pub(crate) unsafe fn wcslen(s: *const u16) -> usize {
    let mut n = 0usize;
    unsafe {
        while ptr::read_volatile(s.add(n)) != 0 {
            n += 1;
        }
    }
    n
}

#[inline]
pub(crate) fn ascii_lower_u16(c: u16) -> u16 {
    if c >= b'A' as u16 && c <= b'Z' as u16 {
        c + 32
    } else {
        c
    }
}

pub(crate) unsafe fn wcscmp(a: *const u16, b: *const u16) -> i32 {
    let mut i = 0usize;
    loop {
        let ca = unsafe { *a.add(i) };
        let cb = unsafe { *b.add(i) };
        if ca != cb {
            return (ca as i32) - (cb as i32);
        }
        if ca == 0 {
            return 0;
        }
        i += 1;
    }
}

pub(crate) unsafe fn wcsicmp_ascii(a: *const u16, b: *const u16) -> i32 {
    let mut i = 0usize;
    loop {
        let ca = ascii_lower_u16(unsafe { *a.add(i) });
        let cb = ascii_lower_u16(unsafe { *b.add(i) });
        if ca != cb {
            return (ca as i32) - (cb as i32);
        }
        if ca == 0 {
            return 0;
        }
        i += 1;
    }
}

pub(crate) unsafe fn wcsncmp(a: *const u16, b: *const u16, n: usize) -> i32 {
    let mut i = 0usize;
    while i < n {
        let ca = unsafe { *a.add(i) };
        let cb = unsafe { *b.add(i) };
        if ca != cb {
            return (ca as i32) - (cb as i32);
        }
        if ca == 0 {
            return 0;
        }
        i += 1;
    }
    0
}

pub(crate) unsafe fn wcsnicmp_ascii(a: *const u16, b: *const u16, n: usize) -> i32 {
    let mut i = 0usize;
    while i < n {
        let ca = ascii_lower_u16(unsafe { *a.add(i) });
        let cb = ascii_lower_u16(unsafe { *b.add(i) });
        if ca != cb {
            return (ca as i32) - (cb as i32);
        }
        if ca == 0 {
            return 0;
        }
        i += 1;
    }
    0
}

pub(crate) unsafe fn wcschr(s: *const u16, ch: u16) -> *const u16 {
    let mut p = s;
    loop {
        let c = unsafe { *p };
        if c == ch {
            return p;
        }
        if c == 0 {
            return ptr::null();
        }
        p = unsafe { p.add(1) };
    }
}

pub(crate) unsafe fn wcsrchr(s: *const u16, ch: u16) -> *const u16 {
    let mut last = ptr::null();
    let mut p = s;
    loop {
        let c = unsafe { *p };
        if c == ch {
            last = p;
        }
        if c == 0 {
            return last;
        }
        p = unsafe { p.add(1) };
    }
}

pub(crate) unsafe fn wcscpy_bounded(dst: *mut u16, cap: usize, src: *const u16) -> usize {
    if cap == 0 {
        return 0;
    }
    let mut i = 0usize;
    while i + 1 < cap {
        let c = unsafe { *src.add(i) };
        unsafe { *dst.add(i) = c };
        if c == 0 {
            return i;
        }
        i += 1;
    }
    unsafe { *dst.add(i) = 0 };
    i
}

pub(crate) unsafe fn wcs_append(dst: *mut u16, cap: usize, mut pos: usize, src: *const u16) -> usize {
    if cap == 0 {
        return 0;
    }
    let mut i = 0usize;
    while pos + 1 < cap {
        let c = unsafe { *src.add(i) };
        if c == 0 {
            break;
        }
        unsafe { *dst.add(pos) = c };
        pos += 1;
        i += 1;
    }
    if pos < cap {
        unsafe { *dst.add(pos) = 0 };
    } else {
        unsafe { *dst.add(cap - 1) = 0 };
    }
    pos
}

pub(crate) unsafe fn wcsdup(s: *const u16) -> *mut u16 {
    let len = unsafe { wcslen(s) };
    let Some(bytes) = len.checked_add(1).and_then(|v| v.checked_mul(2)) else {
        return ptr::null_mut();
    };
    let dst = unsafe { heap_alloc_zero(bytes) } as *mut u16;
    if !dst.is_null() {
        unsafe { ptr::copy_nonoverlapping(s, dst, len + 1) };
    }
    dst
}

pub(crate) unsafe fn mem_eq(a: *const u8, b: *const u8, n: usize) -> bool {
    let mut i = 0usize;
    while i < n {
        if unsafe { *a.add(i) != *b.add(i) } {
            return false;
        }
        i += 1;
    }
    true
}

pub(crate) unsafe fn mem_cmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    let mut i = 0usize;
    while i < n {
        let x = unsafe { *a.add(i) };
        let y = unsafe { *b.add(i) };
        if x != y {
            return (x as i32) - (y as i32);
        }
        i += 1;
    }
    0
}

// --- DLL entry & stub exports ---

#[cfg(not(test))]
#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    hinst: *mut c_void,
    reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    if reason == DLL_PROCESS_ATTACH {
        unsafe {
            let _ = DisableThreadLibraryCalls(hinst);
        }
    }
    1
}

#[unsafe(no_mangle)]
extern "system" fn cfgmgr32_stub_not_impl() -> u32 {
    CR_CALL_NOT_IMPLEMENTED
}

#[unsafe(no_mangle)]
extern "system" fn cfgmgr32_stub_hr_not_impl() -> i32 {
    E_NOTIMPL
}

#[unsafe(no_mangle)]
extern "system" fn cfgmgr32_stub_zero() -> u32 {
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devobject::{
        DEVPROP_OPERATOR_EQUALS, DEVPROP_OPERATOR_GREATER_THAN,
        DEVPROP_OPERATOR_GREATER_THAN_EQUALS, DEVPROP_OPERATOR_LESS_THAN,
        DEVPROP_OPERATOR_LESS_THAN_EQUALS, DEVPROP_OPERATOR_MODIFIER_IGNORE_CASE,
        DEVPROP_OPERATOR_MODIFIER_NOT, devprop_filter_eval_compare, devprop_type_validate,
    };
    use crate::notification::dev_broadcast_handle_data_size;
    use crate::pnp::{
        append_multi_sz_entry, fmt_guid, format_interface_symlink, map_cr_to_win32_err,
        map_cr_to_win32_err_or, parse_hex_ptr, relations_byte_size_to_wchars,
        relations_wchars_to_bytes,
    };

    #[test]
    fn test_map_cr_to_win32_err_core_mappings() {
        assert_eq!(map_cr_to_win32_err(CR_SUCCESS), ERROR_SUCCESS);
        // Wine cfgmgr32.c:999 and tests/cfgmgr32.c:109 map CR_NO_SUCH_DEVNODE -> ERROR_NOT_FOUND (1168).
        assert_eq!(map_cr_to_win32_err(CR_NO_SUCH_DEVNODE), ERROR_NOT_FOUND);
        assert_eq!(map_cr_to_win32_err(CR_NO_SUCH_VALUE), ERROR_NOT_FOUND);
        assert_eq!(map_cr_to_win32_err(CR_NO_SUCH_DEVICE_INTERFACE), ERROR_NOT_FOUND);
        assert_eq!(map_cr_to_win32_err(CR_BUFFER_SMALL), ERROR_INSUFFICIENT_BUFFER);
        assert_eq!(map_cr_to_win32_err(CR_OUT_OF_MEMORY), ERROR_NOT_ENOUGH_MEMORY);
        assert_eq!(map_cr_to_win32_err(CR_INVALID_POINTER), ERROR_INVALID_USER_BUFFER);
        assert_eq!(map_cr_to_win32_err(CR_INVALID_FLAG), ERROR_INVALID_FLAGS);
        assert_eq!(map_cr_to_win32_err(CR_INVALID_DEVNODE), ERROR_INVALID_DATA);
        assert_eq!(map_cr_to_win32_err(CR_ALREADY_SUCH_DEVNODE), ERROR_ALREADY_EXISTS);
        assert_eq!(map_cr_to_win32_err(CR_NO_REGISTRY_HANDLE), ERROR_INVALID_HANDLE);
        assert_eq!(map_cr_to_win32_err(CR_REGISTRY_ERROR), ERROR_REGISTRY_CORRUPT);
        assert_eq!(map_cr_to_win32_err(CR_NO_SUCH_REGISTRY_KEY), ERROR_FILE_NOT_FOUND);
        assert_eq!(map_cr_to_win32_err(CR_NO_CM_SERVICES), ERROR_SERVICE_NOT_ACTIVE);
        assert_eq!(map_cr_to_win32_err(CR_ACCESS_DENIED), ERROR_ACCESS_DENIED);
        assert_eq!(map_cr_to_win32_err(CR_CALL_NOT_IMPLEMENTED), ERROR_CALL_NOT_IMPLEMENTED);
        assert_eq!(map_cr_to_win32_err_or(CR_FAILURE, 0xDEAD_BEEF), 0xDEAD_BEEF);
    }

    #[test]
    fn test_append_multi_sz_entry_double_nul_termination() {
        let mut buf = [0x9999u16; 10];
        let mut used = 0usize;
        assert!(append_multi_sz_entry(&mut buf, &mut used, &[b'a' as u16, b'b' as u16]));
        assert_eq!(used, 3);
        assert_eq!(&buf[..4], &[b'a' as u16, b'b' as u16, 0, 0]);

        // Trailing NUL on input is stripped cleanly without producing an empty entry.
        assert!(append_multi_sz_entry(&mut buf, &mut used, &[b'c' as u16, 0]));
        assert_eq!(used, 5);
        assert_eq!(&buf[..6], &[b'a' as u16, b'b' as u16, 0, b'c' as u16, 0, 0]);

        // Finalizing with empty slice preserves double-NUL termination.
        assert!(append_multi_sz_entry(&mut buf, &mut used, &[0]));
        assert_eq!(used, 5);
        assert_eq!(&buf[..6], &[b'a' as u16, b'b' as u16, 0, b'c' as u16, 0, 0]);

        // Exact fit & overflow rejection without corrupting existing terminator.
        let mut tight = [0x9999u16; 4];
        let mut tused = 0usize;
        assert!(append_multi_sz_entry(&mut tight, &mut tused, &[b'x' as u16, b'y' as u16]));
        assert_eq!(tused, 3);
        assert_eq!(tight, [b'x' as u16, b'y' as u16, 0, 0]);
        assert!(!append_multi_sz_entry(&mut tight, &mut tused, &[b'z' as u16]));
        assert_eq!(tused, 3);
        assert_eq!(tight, [b'x' as u16, b'y' as u16, 0, 0]);

        // Empty list fits in 1 u16 as single NUL terminator.
        let mut empty = [0x9999u16; 1];
        let mut eused = 0usize;
        assert!(append_multi_sz_entry(&mut empty, &mut eused, &[0]));
        assert_eq!(empty, [0]);
        assert_eq!(eused, 0);
    }

    #[test]
    fn test_fmt_guid_and_parse_hex() {
        let g = Guid {
            data1: 0xa45c_254e,
            data2: 0xdf1c,
            data3: 0x4efd,
            data4: [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0],
        };
        let mut out = [0u16; 39];
        fmt_guid(&g, &mut out, false);
        let expected = "{a45c254e-df1c-4efd-8020-67d146a850e0}\0";
        for (i, b) in expected.bytes().enumerate() {
            assert_eq!(out[i], b as u16);
        }
        assert_eq!(
            unsafe { parse_hex_ptr([b'0' as u16, b'a' as u16, b'F' as u16, b'2' as u16, 0].as_ptr()) },
            Some(0x0af2)
        );
        assert_eq!(unsafe { parse_hex_ptr([0u16].as_ptr()) }, None);
    }

    #[test]
    fn test_devprop_type_validate() {
        assert!(devprop_type_validate(DEVPROP_TYPE_EMPTY, 0));
        assert!(!devprop_type_validate(DEVPROP_TYPE_EMPTY | DEVPROP_TYPEMOD_ARRAY, 0));
        assert!(devprop_type_validate(DEVPROP_TYPE_UINT32, 4));
        assert!(!devprop_type_validate(DEVPROP_TYPE_UINT32, 2));
        assert!(devprop_type_validate(DEVPROP_TYPE_STRING, 2));
        assert!(!devprop_type_validate(DEVPROP_TYPE_STRING, 0));
        assert!(devprop_type_validate(DEVPROP_TYPE_BINARY, 1));
        assert!(devprop_type_validate(DEVPROP_TYPE_GUID, 16));
    }

    fn make_prop(key: DevPropKey, prop_type: u32, buf: *mut c_void, size: u32) -> DevProperty {
        DevProperty {
            comp_key: DevPropCompKey {
                key,
                store: 0,
                locale_name: ptr::null(),
            },
            prop_type,
            buffer_size: size,
            buffer: buf,
        }
    }

    #[test]
    fn test_devprop_filter_eval_compare_numeric_string_and_guid() {
        let key = devpropkey(0x1111_2222, 0x3333, 0x4444, [1, 2, 3, 4, 5, 6, 7, 8], 2);

        // UINT32 little-endian ordering: 0x0000_0100 (256) > 0x0000_00FF (255).
        let mut lhs_u32 = 256u32.to_le_bytes();
        let mut rhs_u32 = 255u32.to_le_bytes();
        let props_u32 = [make_prop(key, DEVPROP_TYPE_UINT32, lhs_u32.as_mut_ptr() as *mut c_void, 4)];
        let mut eval_u32 = |op: u32| {
            let filter = DevPropFilterExpression {
                operator: op,
                property: make_prop(key, DEVPROP_TYPE_UINT32, rhs_u32.as_mut_ptr() as *mut c_void, 4),
            };
            unsafe { devprop_filter_eval_compare(props_u32.as_ptr(), props_u32.len(), &filter) }
        };
        assert!(!eval_u32(DEVPROP_OPERATOR_EQUALS));
        assert!(eval_u32(DEVPROP_OPERATOR_EQUALS | DEVPROP_OPERATOR_MODIFIER_NOT));
        assert!(eval_u32(DEVPROP_OPERATOR_GREATER_THAN));
        assert!(!eval_u32(DEVPROP_OPERATOR_LESS_THAN));
        assert!(eval_u32(DEVPROP_OPERATOR_GREATER_THAN_EQUALS));
        assert!(!eval_u32(DEVPROP_OPERATOR_LESS_THAN_EQUALS));

        // Equal UINT32 checks boundary for >= and <=.
        let mut eq_u32 = 256u32.to_le_bytes();
        let mut eval_u32_eq = |op: u32| {
            let filter = DevPropFilterExpression {
                operator: op,
                property: make_prop(key, DEVPROP_TYPE_UINT32, eq_u32.as_mut_ptr() as *mut c_void, 4),
            };
            unsafe { devprop_filter_eval_compare(props_u32.as_ptr(), props_u32.len(), &filter) }
        };
        assert!(eval_u32_eq(DEVPROP_OPERATOR_EQUALS));
        assert!(!eval_u32_eq(DEVPROP_OPERATOR_GREATER_THAN));
        assert!(!eval_u32_eq(DEVPROP_OPERATOR_LESS_THAN));
        assert!(eval_u32_eq(DEVPROP_OPERATOR_GREATER_THAN_EQUALS));
        assert!(eval_u32_eq(DEVPROP_OPERATOR_LESS_THAN_EQUALS));

        // Signed INT32: -5 < 3.
        let mut lhs_i32 = (-5i32).to_le_bytes();
        let mut rhs_i32 = 3i32.to_le_bytes();
        let props_i32 = [make_prop(key, DEVPROP_TYPE_INT32, lhs_i32.as_mut_ptr() as *mut c_void, 4)];
        let mut eval_i32 = |op: u32| {
            let filter = DevPropFilterExpression {
                operator: op,
                property: make_prop(key, DEVPROP_TYPE_INT32, rhs_i32.as_mut_ptr() as *mut c_void, 4),
            };
            unsafe { devprop_filter_eval_compare(props_i32.as_ptr(), props_i32.len(), &filter) }
        };
        assert!(eval_i32(DEVPROP_OPERATOR_LESS_THAN));
        assert!(eval_i32(DEVPROP_OPERATOR_LESS_THAN_EQUALS));
        assert!(!eval_i32(DEVPROP_OPERATOR_GREATER_THAN));
        assert!(!eval_i32(DEVPROP_OPERATOR_GREATER_THAN_EQUALS));

        // UINT64 / FILETIME ordering.
        let mut lhs_u64 = 0x0000_0001_0000_0000u64.to_le_bytes();
        let mut rhs_u64 = 0x0000_0000_FFFF_FFFFu64.to_le_bytes();
        let props_ft = [make_prop(key, DEVPROP_TYPE_FILETIME, lhs_u64.as_mut_ptr() as *mut c_void, 8)];
        let filter_ft = DevPropFilterExpression {
            operator: DEVPROP_OPERATOR_GREATER_THAN,
            property: make_prop(key, DEVPROP_TYPE_FILETIME, rhs_u64.as_mut_ptr() as *mut c_void, 8),
        };
        assert!(unsafe { devprop_filter_eval_compare(props_ft.as_ptr(), 1, &filter_ft) });

        // STRING with ignore-case modifier.
        let mut lhs_s: [u16; 4] = [b'A' as u16, b'b' as u16, b'C' as u16, 0];
        let mut rhs_s: [u16; 4] = [b'a' as u16, b'B' as u16, b'c' as u16, 0];
        let props_s = [make_prop(key, DEVPROP_TYPE_STRING, lhs_s.as_mut_ptr() as *mut c_void, 8)];
        let filter_cs = DevPropFilterExpression {
            operator: DEVPROP_OPERATOR_EQUALS,
            property: make_prop(key, DEVPROP_TYPE_STRING, rhs_s.as_mut_ptr() as *mut c_void, 8),
        };
        let filter_ci = DevPropFilterExpression {
            operator: DEVPROP_OPERATOR_EQUALS | DEVPROP_OPERATOR_MODIFIER_IGNORE_CASE,
            property: make_prop(key, DEVPROP_TYPE_STRING, rhs_s.as_mut_ptr() as *mut c_void, 8),
        };
        assert!(!unsafe { devprop_filter_eval_compare(props_s.as_ptr(), 1, &filter_cs) });
        assert!(unsafe { devprop_filter_eval_compare(props_s.as_ptr(), 1, &filter_ci) });

        // GUID supports equality only; >, <, >=, <= all return false.
        let mut g1 = Guid {
            data1: 0x0000_0001,
            data2: 0,
            data3: 0,
            data4: [0; 8],
        };
        let mut g2 = Guid {
            data1: 0x0000_0002,
            data2: 0,
            data3: 0,
            data4: [0; 8],
        };
        let props_g = [make_prop(key, DEVPROP_TYPE_GUID, &mut g1 as *mut Guid as *mut c_void, 16)];
        let eval_g = |op: u32, rhs: *mut Guid| {
            let filter = DevPropFilterExpression {
                operator: op,
                property: make_prop(key, DEVPROP_TYPE_GUID, rhs as *mut c_void, 16),
            };
            unsafe { devprop_filter_eval_compare(props_g.as_ptr(), 1, &filter) }
        };
        let mut g1_eq = g1;
        assert!(eval_g(DEVPROP_OPERATOR_EQUALS, &mut g1_eq));
        assert!(!eval_g(DEVPROP_OPERATOR_EQUALS, &mut g2));
        assert!(!eval_g(DEVPROP_OPERATOR_GREATER_THAN, &mut g2));
        assert!(!eval_g(DEVPROP_OPERATOR_LESS_THAN, &mut g2));
        assert!(!eval_g(DEVPROP_OPERATOR_GREATER_THAN_EQUALS, &mut g1_eq));
        assert!(!eval_g(DEVPROP_OPERATOR_LESS_THAN_EQUALS, &mut g1_eq));
    }

    #[test]
    fn test_format_interface_symlink_and_relations_helpers() {
        fn to_u16(s: &str) -> [u16; 64] {
            let mut a = [0u16; 64];
            for (i, b) in s.bytes().enumerate() {
                a[i] = b as u16;
            }
            a
        }
        fn eq_str(buf: &[u16], expected: &str) {
            for (i, b) in expected.bytes().enumerate() {
                assert_eq!(buf[i], b as u16, "mismatch at {i}");
            }
            assert_eq!(buf[expected.len()], 0);
        }

        let inst = to_u16("HID#VID_1234#5678");
        let cls = to_u16("{4d1e55b2-f16f-11cf-88cb-001111000030}");
        let empty_ref = to_u16("#");
        let named_ref = to_u16("#myref");
        let mut out = [0u16; 128];

        let len1 = format_interface_symlink(&inst, &cls, &empty_ref, &mut out);
        assert_eq!(len1, r"\\?\HID#VID_1234#5678#{4d1e55b2-f16f-11cf-88cb-001111000030}".len());
        eq_str(&out, r"\\?\HID#VID_1234#5678#{4d1e55b2-f16f-11cf-88cb-001111000030}");

        let len2 = format_interface_symlink(&inst, &cls, &named_ref, &mut out);
        assert_eq!(
            len2,
            r"\\?\HID#VID_1234#5678#{4d1e55b2-f16f-11cf-88cb-001111000030}\myref".len()
        );
        eq_str(&out, r"\\?\HID#VID_1234#5678#{4d1e55b2-f16f-11cf-88cb-001111000030}\myref");

        assert_eq!(relations_byte_size_to_wchars(0), 0);
        assert_eq!(relations_byte_size_to_wchars(12), 6);
        assert_eq!(relations_byte_size_to_wchars(13), 7);
        assert_eq!(relations_wchars_to_bytes(6), Some(12));
        assert_eq!(relations_wchars_to_bytes(u32::MAX), None);

        assert_eq!(offset_of!(DevBroadcastHandle, dbch_data), 52);
        assert_eq!(dev_broadcast_handle_data_size(40), 0);
        assert_eq!(dev_broadcast_handle_data_size(52), 0);
        assert_eq!(dev_broadcast_handle_data_size(60), 8);
    }
}
