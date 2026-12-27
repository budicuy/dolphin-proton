//! Device notification APIs ported from Wine's `dlls/cfgmgr32/notification.c`.

use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::{
    CR_CALL_NOT_IMPLEMENTED, CR_FAILURE, CR_INVALID_DATA, CR_OUT_OF_MEMORY, CR_SUCCESS,
    CmNotifyEventData, CmNotifyEventDeviceHandle, CmNotifyEventDeviceInterface, CmNotifyFilter,
    DevBroadcastDeviceInterfaceW, DevBroadcastHandle, DevBroadcastHdr, ERROR_INVALID_PARAMETER,
    ERROR_NOT_ENOUGH_MEMORY, GetLastError, Guid, I_ScRegisterDeviceNotification,
    I_ScUnregisterDeviceNotification, IsBadReadPtr, heap_alloc_zero, heap_free, wcslen,
};

const CM_NOTIFY_CONTEXT_MAGIC: u32 = 0xbeef_4dad;
const CM_NOTIFY_FILTER_FLAG_ALL_INTERFACE_CLASSES: u32 = 0x0001;

const CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE: u32 = 0;
const CM_NOTIFY_FILTER_TYPE_DEVICEHANDLE: u32 = 1;
const CM_NOTIFY_FILTER_TYPE_DEVICEINSTANCE: u32 = 2;

const CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL: u32 = 0;
const CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL: u32 = 1;
const CM_NOTIFY_ACTION_DEVICECUSTOMEVENT: u32 = 6;

const DBT_DEVICEARRIVAL: u32 = 0x8000;
const DBT_DEVICEREMOVECOMPLETE: u32 = 0x8004;
const DBT_CUSTOMEVENT: u32 = 0x8006;

const DBT_DEVTYP_DEVICEINTERFACE: u32 = 0x0000_0005;
const DBT_DEVTYP_HANDLE: u32 = 0x0000_0006;

pub type CmNotifyCallback =
    extern "system" fn(*mut c_void, *mut c_void, u32, *mut CmNotifyEventData, u32) -> u32;

#[repr(C)]
struct CmNotifyContext {
    magic: AtomicU32,
    notify: *mut c_void,
    user_data: *mut c_void,
    callback: CmNotifyCallback,
}

#[repr(C)]
union BroadcastFilter {
    header: DevBroadcastHdr,
    iface: DevBroadcastDeviceInterfaceW,
    handle: DevBroadcastHandle,
}

/// Computes `DEV_BROADCAST_HANDLE.dbch_data` payload byte length from `dbch_size`.
#[inline]
pub(crate) fn dev_broadcast_handle_data_size(dbch_size: u32) -> usize {
    (dbch_size as usize).saturating_sub(offset_of!(DevBroadcastHandle, dbch_data))
}

extern "system" fn devnotify_callback(
    handle: *mut c_void,
    flags: u32,
    header: *const DevBroadcastHdr,
) -> u32 {
    if handle.is_null() || header.is_null() {
        return 0;
    }
    let ctx = handle as *mut CmNotifyContext;
    let action = match flags {
        DBT_DEVICEARRIVAL => CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL,
        DBT_DEVICEREMOVECOMPLETE => CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL,
        DBT_CUSTOMEVENT => CM_NOTIFY_ACTION_DEVICECUSTOMEVENT,
        _ => return 0,
    };

    let devtype = unsafe { (*header).dbch_devicetype };
    let (event_data, size) = unsafe {
        match devtype {
            DBT_DEVTYP_DEVICEINTERFACE => {
                let iface = header as *const DevBroadcastDeviceInterfaceW;
                let data_cch = wcslen((*iface).dbcc_name.as_ptr()) + 1;
                let header_off = offset_of!(CmNotifyEventData, u)
                    + offset_of!(CmNotifyEventDeviceInterface, symbolic_link);
                let Some(byte_len) = data_cch
                    .checked_mul(2)
                    .and_then(|v| header_off.checked_add(v))
                else {
                    return 0;
                };
                let ed = heap_alloc_zero(byte_len) as *mut CmNotifyEventData;
                if ed.is_null() {
                    return 0;
                }
                (*ed).filter_type = CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE;
                (*ed).u.device_interface.class_guid = (*iface).dbcc_classguid;
                ptr::copy_nonoverlapping(
                    (*iface).dbcc_name.as_ptr(),
                    (*ed).u.device_interface.symbolic_link.as_mut_ptr(),
                    data_cch,
                );
                (ed, byte_len as u32)
            }
            DBT_DEVTYP_HANDLE => {
                let bhandle = header as *const DevBroadcastHandle;
                let data_size = dev_broadcast_handle_data_size((*bhandle).dbch_size);
                let header_off = offset_of!(CmNotifyEventData, u)
                    + offset_of!(CmNotifyEventDeviceHandle, data);
                let Some(byte_len) = header_off.checked_add(data_size) else {
                    return 0;
                };
                let ed = heap_alloc_zero(byte_len) as *mut CmNotifyEventData;
                if ed.is_null() {
                    return 0;
                }
                (*ed).filter_type = CM_NOTIFY_FILTER_TYPE_DEVICEHANDLE;
                (*ed).u.device_handle.event_guid = (*bhandle).dbch_eventguid;
                (*ed).u.device_handle.name_offset = (*bhandle).dbch_nameoffset;
                (*ed).u.device_handle.data_size = data_size as u32;
                if data_size > 0 {
                    ptr::copy_nonoverlapping(
                        (*bhandle).dbch_data.as_ptr(),
                        (*ed).u.device_handle.data.as_mut_ptr(),
                        data_size,
                    );
                }
                (ed, byte_len as u32)
            }
            _ => return 0,
        }
    };

    let ret = unsafe { ((*ctx).callback)(ctx as *mut c_void, (*ctx).user_data, action, event_data, size) };
    unsafe { heap_free(event_data as *mut c_void) };
    ret
}

unsafe fn create_notify_context(
    filter: *const CmNotifyFilter,
    notify_handle: *mut *mut c_void,
    callback: CmNotifyCallback,
    user_data: *mut c_void,
) -> u32 {
    let mut notify_filter: BroadcastFilter = unsafe { core::mem::zeroed() };
    unsafe {
        match (*filter).filter_type {
            CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE => {
                notify_filter.iface.dbcc_devicetype = DBT_DEVTYP_DEVICEINTERFACE;
                if ((*filter).flags & CM_NOTIFY_FILTER_FLAG_ALL_INTERFACE_CLASSES) != 0 {
                    if (*filter).u.device_interface.class_guid != Guid::ZERO {
                        return CR_INVALID_DATA;
                    }
                    notify_filter.iface.dbcc_size =
                        offset_of!(DevBroadcastDeviceInterfaceW, dbcc_classguid) as u32;
                } else {
                    notify_filter.iface.dbcc_size =
                        offset_of!(DevBroadcastDeviceInterfaceW, dbcc_name) as u32;
                    notify_filter.iface.dbcc_classguid = (*filter).u.device_interface.class_guid;
                }
            }
            CM_NOTIFY_FILTER_TYPE_DEVICEHANDLE => {
                notify_filter.handle.dbch_devicetype = DBT_DEVTYP_HANDLE;
                notify_filter.handle.dbch_size = size_of::<DevBroadcastHandle>() as u32;
                notify_filter.handle.dbch_handle = (*filter).u.device_handle.h_target;
            }
            CM_NOTIFY_FILTER_TYPE_DEVICEINSTANCE => return CR_CALL_NOT_IMPLEMENTED,
            _ => return CR_INVALID_DATA,
        }
    }

    let ctx = unsafe { heap_alloc_zero(size_of::<CmNotifyContext>()) } as *mut CmNotifyContext;
    if ctx.is_null() {
        return CR_OUT_OF_MEMORY;
    }

    unsafe {
        ptr::write(&mut (*ctx).magic, AtomicU32::new(CM_NOTIFY_CONTEXT_MAGIC));
        (*ctx).user_data = user_data;
        (*ctx).callback = callback;
        let notify =
            I_ScRegisterDeviceNotification(ctx as *mut c_void, &notify_filter.header, devnotify_callback);
        if notify.is_null() {
            heap_free(ctx as *mut c_void);
            return match GetLastError() {
                ERROR_NOT_ENOUGH_MEMORY => CR_OUT_OF_MEMORY,
                ERROR_INVALID_PARAMETER => CR_INVALID_DATA,
                _ => CR_FAILURE,
            };
        }
        (*ctx).notify = notify;
        *notify_handle = ctx as *mut c_void;
    }
    CR_SUCCESS
}

/// # Safety
/// Pointers must match the Windows `CM_Register_Notification` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Register_Notification(
    filter: *mut CmNotifyFilter,
    context: *mut c_void,
    callback: Option<CmNotifyCallback>,
    notify_context: *mut *mut c_void,
) -> u32 {
    if notify_context.is_null() {
        return CR_FAILURE;
    }
    let Some(cb) = callback else {
        return CR_INVALID_DATA;
    };
    if filter.is_null() || unsafe { (*filter).cb_size } != size_of::<CmNotifyFilter>() as u32 {
        return CR_INVALID_DATA;
    }
    unsafe { create_notify_context(filter, notify_context, cb, context) }
}

/// # Safety
/// `notify` must be null or a handle returned by `CM_Register_Notification`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Unregister_Notification(notify: *mut c_void) -> u32 {
    if notify.is_null() {
        return CR_INVALID_DATA;
    }
    if unsafe { IsBadReadPtr(notify, size_of::<CmNotifyContext>()) } != 0 {
        return CR_FAILURE;
    }
    let ctx = notify as *mut CmNotifyContext;
    unsafe {
        if (*ctx).magic.swap(0, Ordering::AcqRel) != CM_NOTIFY_CONTEXT_MAGIC {
            return CR_INVALID_DATA;
        }
        let h = (*ctx).notify;
        I_ScUnregisterDeviceNotification(h);
        heap_free(ctx as *mut c_void);
    }
    CR_SUCCESS
}
