//! Heap-backed COM `IPropertyStore` / `IPropertyStoreCache` implementation
//! ported from Wine's `dlls/propsys/propstore.c`.

use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};

use crate::{
    CLASS_E_NOAGGREGATION, CriticalSection, E_FAIL, E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL,
    E_OUTOFMEMORY, E_POINTER, FMTID_NAMED_PROPERTIES, Guid, IID_IPROPERTY_STORE,
    IID_IPROPERTY_STORE_CACHE, IID_IUNKNOWN, IUnknown, PSC_NORMAL, PropVariant, PropertyKey,
    S_OK, TYPE_E_ELEMENTNOTFOUND, failed, guid_eq, succeeded, sys,
};

#[repr(C)]
pub struct IPropertyStoreCacheVtbl {
    pub query_interface:
        unsafe extern "system" fn(*mut PropertyStore, *const Guid, *mut *mut c_void) -> i32,
    pub add_ref: unsafe extern "system" fn(*mut PropertyStore) -> u32,
    pub release: unsafe extern "system" fn(*mut PropertyStore) -> u32,
    pub get_count: unsafe extern "system" fn(*mut PropertyStore, *mut u32) -> i32,
    pub get_at: unsafe extern "system" fn(*mut PropertyStore, u32, *mut PropertyKey) -> i32,
    pub get_value:
        unsafe extern "system" fn(*mut PropertyStore, *const PropertyKey, *mut PropVariant) -> i32,
    pub set_value:
        unsafe extern "system" fn(*mut PropertyStore, *const PropertyKey, *const PropVariant) -> i32,
    pub commit: unsafe extern "system" fn(*mut PropertyStore) -> i32,
    pub get_state:
        unsafe extern "system" fn(*mut PropertyStore, *const PropertyKey, *mut u32) -> i32,
    pub get_value_and_state: unsafe extern "system" fn(
        *mut PropertyStore,
        *const PropertyKey,
        *mut PropVariant,
        *mut u32,
    ) -> i32,
    pub set_state: unsafe extern "system" fn(*mut PropertyStore, *const PropertyKey, u32) -> i32,
    pub set_value_and_state: unsafe extern "system" fn(
        *mut PropertyStore,
        *const PropertyKey,
        *const PropVariant,
        u32,
    ) -> i32,
}

#[repr(C)]
struct PropStoreValue {
    next: *mut PropStoreValue,
    pid: u32,
    state: u32,
    propvar: PropVariant,
}

#[repr(C)]
struct PropStoreFormat {
    next: *mut PropStoreFormat,
    fmtid: Guid,
    values_head: *mut PropStoreValue,
    values_tail: *mut PropStoreValue,
    count: u32,
}

#[repr(C)]
pub struct PropertyStore {
    pub vtbl: *const IPropertyStoreCacheVtbl,
    ref_count: AtomicI32,
    lock: CriticalSection,
    formats_head: *mut PropStoreFormat,
    formats_tail: *mut PropStoreFormat,
}

static PROPERTY_STORE_VTBL: IPropertyStoreCacheVtbl = IPropertyStoreCacheVtbl {
    query_interface: ps_query_interface,
    add_ref: ps_add_ref,
    release: ps_release,
    get_count: ps_get_count,
    get_at: ps_get_at,
    get_value: ps_get_value,
    set_value: ps_set_value,
    commit: ps_commit,
    get_state: ps_get_state,
    get_value_and_state: ps_get_value_and_state,
    set_state: ps_set_state,
    set_value_and_state: ps_set_value_and_state,
};

unsafe fn destroy_format(fmt: *mut PropStoreFormat) {
    let mut cur = unsafe { (*fmt).values_head };
    while !cur.is_null() {
        let next = unsafe { (*cur).next };
        unsafe {
            sys::propvar_clear(&mut (*cur).propvar);
            sys::heap_free(cur as *mut c_void);
        }
        cur = next;
    }
    unsafe { sys::heap_free(fmt as *mut c_void) };
}

unsafe fn lookup_value(
    this: *mut PropertyStore,
    key: *const PropertyKey,
    insert: bool,
    out: *mut *mut PropStoreValue,
) -> i32 {
    if key.is_null() || out.is_null() {
        return E_POINTER;
    }
    unsafe {
        if (*key).fmtid == FMTID_NAMED_PROPERTIES {
            return E_FAIL;
        }
        let mut fmt = (*this).formats_head;
        while !fmt.is_null() {
            if (*fmt).fmtid == (*key).fmtid {
                break;
            }
            fmt = (*fmt).next;
        }
        if fmt.is_null() {
            if !insert {
                return TYPE_E_ELEMENTNOTFOUND;
            }
            fmt = sys::heap_alloc_zeroed(size_of::<PropStoreFormat>()) as *mut PropStoreFormat;
            if fmt.is_null() {
                return E_OUTOFMEMORY;
            }
            (*fmt).fmtid = (*key).fmtid;
            if (*this).formats_tail.is_null() {
                (*this).formats_head = fmt;
            } else {
                (*(*this).formats_tail).next = fmt;
            }
            (*this).formats_tail = fmt;
        }

        let mut val = (*fmt).values_head;
        while !val.is_null() {
            if (*val).pid == (*key).pid {
                break;
            }
            val = (*val).next;
        }
        if val.is_null() {
            if !insert {
                return TYPE_E_ELEMENTNOTFOUND;
            }
            val = sys::heap_alloc_zeroed(size_of::<PropStoreValue>()) as *mut PropStoreValue;
            if val.is_null() {
                return E_OUTOFMEMORY;
            }
            (*val).pid = (*key).pid;
            (*val).propvar = PropVariant::empty();
            if (*fmt).values_tail.is_null() {
                (*fmt).values_head = val;
            } else {
                (*(*fmt).values_tail).next = val;
            }
            (*fmt).values_tail = val;
            (*fmt).count = (*fmt).count.wrapping_add(1);
        }

        *out = val;
    }
    S_OK
}

unsafe extern "system" fn ps_query_interface(
    iface: *mut PropertyStore,
    iid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() {
        return E_INVALIDARG;
    }
    if iid.is_null() {
        unsafe { *ppv = ptr::null_mut() };
        return E_INVALIDARG;
    }
    if unsafe {
        guid_eq(iid, &IID_IUNKNOWN)
            || guid_eq(iid, &IID_IPROPERTY_STORE)
            || guid_eq(iid, &IID_IPROPERTY_STORE_CACHE)
    } {
        unsafe {
            *ppv = iface as *mut c_void;
            let _ = ps_add_ref(iface);
        }
        S_OK
    } else {
        unsafe { *ppv = ptr::null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "system" fn ps_add_ref(iface: *mut PropertyStore) -> u32 {
    let prev = unsafe { (*iface).ref_count.fetch_add(1, Ordering::AcqRel) };
    prev.wrapping_add(1) as u32
}

unsafe extern "system" fn ps_release(iface: *mut PropertyStore) -> u32 {
    let prev = unsafe { (*iface).ref_count.fetch_sub(1, Ordering::AcqRel) };
    let next = prev.wrapping_sub(1);
    if next == 0 {
        unsafe {
            sys::cs_delete(&mut (*iface).lock);
            let mut fmt = (*iface).formats_head;
            while !fmt.is_null() {
                let n = (*fmt).next;
                destroy_format(fmt);
                fmt = n;
            }
            sys::heap_free(iface as *mut c_void);
        }
    }
    next as u32
}

unsafe extern "system" fn ps_get_count(iface: *mut PropertyStore, c_props: *mut u32) -> i32 {
    if c_props.is_null() {
        return E_POINTER;
    }
    unsafe {
        *c_props = 0;
        sys::cs_enter(&mut (*iface).lock);
        let mut fmt = (*iface).formats_head;
        while !fmt.is_null() {
            *c_props = (*c_props).wrapping_add((*fmt).count);
            fmt = (*fmt).next;
        }
        sys::cs_leave(&mut (*iface).lock);
    }
    S_OK
}

unsafe extern "system" fn ps_get_at(
    iface: *mut PropertyStore,
    mut i_prop: u32,
    pkey: *mut PropertyKey,
) -> i32 {
    if pkey.is_null() {
        return E_POINTER;
    }
    let mut hr = E_INVALIDARG;
    unsafe {
        sys::cs_enter(&mut (*iface).lock);
        let mut fmt = (*iface).formats_head;
        while !fmt.is_null() {
            if (*fmt).count > i_prop {
                (*pkey).fmtid = (*fmt).fmtid;
                let mut val = (*fmt).values_head;
                while !val.is_null() {
                    if i_prop == 0 {
                        (*pkey).pid = (*val).pid;
                        hr = S_OK;
                        break;
                    }
                    i_prop -= 1;
                    val = (*val).next;
                }
                break;
            }
            i_prop -= (*fmt).count;
            fmt = (*fmt).next;
        }
        sys::cs_leave(&mut (*iface).lock);
    }
    hr
}

unsafe extern "system" fn ps_get_value(
    iface: *mut PropertyStore,
    key: *const PropertyKey,
    pv: *mut PropVariant,
) -> i32 {
    if pv.is_null() {
        return E_POINTER;
    }
    let mut val: *mut PropStoreValue = ptr::null_mut();
    let mut hr;
    unsafe {
        sys::cs_enter(&mut (*iface).lock);
        hr = lookup_value(iface, key, false, &mut val);
        if succeeded(hr) {
            hr = sys::propvar_copy(pv, &(*val).propvar);
        } else if hr == TYPE_E_ELEMENTNOTFOUND {
            *pv = PropVariant::empty();
            hr = S_OK;
        }
        sys::cs_leave(&mut (*iface).lock);
    }
    hr
}

unsafe extern "system" fn ps_set_value(
    iface: *mut PropertyStore,
    key: *const PropertyKey,
    propvar: *const PropVariant,
) -> i32 {
    if key.is_null() || propvar.is_null() {
        return E_POINTER;
    }
    if unsafe { (*key).fmtid == FMTID_NAMED_PROPERTIES } {
        return E_FAIL;
    }
    let mut temp = PropVariant::empty();
    let copy_hr = unsafe { sys::propvar_copy(&mut temp, propvar) };
    if failed(copy_hr) {
        return copy_hr;
    }
    let mut val: *mut PropStoreValue = ptr::null_mut();
    let hr;
    unsafe {
        sys::cs_enter(&mut (*iface).lock);
        hr = lookup_value(iface, key, true, &mut val);
        if succeeded(hr) {
            sys::propvar_clear(&mut (*val).propvar);
            (*val).propvar = temp;
        } else {
            sys::propvar_clear(&mut temp);
        }
        sys::cs_leave(&mut (*iface).lock);
    }
    hr
}

unsafe extern "system" fn ps_commit(_iface: *mut PropertyStore) -> i32 {
    S_OK
}

unsafe extern "system" fn ps_get_state(
    iface: *mut PropertyStore,
    key: *const PropertyKey,
    pstate: *mut u32,
) -> i32 {
    if pstate.is_null() {
        return E_POINTER;
    }
    let mut val: *mut PropStoreValue = ptr::null_mut();
    let hr;
    unsafe {
        sys::cs_enter(&mut (*iface).lock);
        hr = lookup_value(iface, key, false, &mut val);
        if succeeded(hr) {
            *pstate = (*val).state;
        }
        sys::cs_leave(&mut (*iface).lock);
        if failed(hr) {
            *pstate = PSC_NORMAL;
        }
    }
    hr
}

unsafe extern "system" fn ps_get_value_and_state(
    iface: *mut PropertyStore,
    key: *const PropertyKey,
    ppropvar: *mut PropVariant,
    pstate: *mut u32,
) -> i32 {
    if ppropvar.is_null() || pstate.is_null() {
        return E_POINTER;
    }
    let mut val: *mut PropStoreValue = ptr::null_mut();
    let mut hr;
    unsafe {
        sys::cs_enter(&mut (*iface).lock);
        hr = lookup_value(iface, key, false, &mut val);
        if succeeded(hr) {
            hr = sys::propvar_copy(ppropvar, &(*val).propvar);
        }
        if succeeded(hr) {
            *pstate = (*val).state;
        }
        sys::cs_leave(&mut (*iface).lock);
        if failed(hr) {
            *ppropvar = PropVariant::empty();
            *pstate = PSC_NORMAL;
        }
    }
    hr
}

unsafe extern "system" fn ps_set_state(
    iface: *mut PropertyStore,
    key: *const PropertyKey,
    state: u32,
) -> i32 {
    let mut val: *mut PropStoreValue = ptr::null_mut();
    let hr;
    unsafe {
        sys::cs_enter(&mut (*iface).lock);
        hr = lookup_value(iface, key, false, &mut val);
        if succeeded(hr) {
            (*val).state = state;
        }
        sys::cs_leave(&mut (*iface).lock);
    }
    hr
}

unsafe extern "system" fn ps_set_value_and_state(
    iface: *mut PropertyStore,
    key: *const PropertyKey,
    ppropvar: *const PropVariant,
    state: u32,
) -> i32 {
    if key.is_null() || ppropvar.is_null() {
        return E_POINTER;
    }
    if unsafe { (*key).fmtid == FMTID_NAMED_PROPERTIES } {
        return E_FAIL;
    }
    let mut temp = PropVariant::empty();
    let copy_hr = unsafe { sys::propvar_copy(&mut temp, ppropvar) };
    if failed(copy_hr) {
        return copy_hr;
    }
    let mut val: *mut PropStoreValue = ptr::null_mut();
    let hr;
    unsafe {
        sys::cs_enter(&mut (*iface).lock);
        hr = lookup_value(iface, key, true, &mut val);
        if succeeded(hr) {
            sys::propvar_clear(&mut (*val).propvar);
            (*val).propvar = temp;
            (*val).state = state;
        } else {
            sys::propvar_clear(&mut temp);
        }
        sys::cs_leave(&mut (*iface).lock);
    }
    hr
}

pub(crate) unsafe fn property_store_create_instance(
    unk_outer: *mut IUnknown,
    iid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    unsafe { *ppv = ptr::null_mut() };
    if !unk_outer.is_null() {
        return CLASS_E_NOAGGREGATION;
    }
    let this = unsafe { sys::heap_alloc_zeroed(size_of::<PropertyStore>()) as *mut PropertyStore };
    if this.is_null() {
        return E_OUTOFMEMORY;
    }
    let ret;
    unsafe {
        (*this).vtbl = &PROPERTY_STORE_VTBL;
        (*this).ref_count = AtomicI32::new(1);
        (*this).lock = CriticalSection::zeroed();
        sys::cs_init(&mut (*this).lock);
        (*this).formats_head = ptr::null_mut();
        (*this).formats_tail = ptr::null_mut();
        ret = ps_query_interface(this, iid, ppv);
        let _ = ps_release(this);
    }
    ret
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PSCreateMemoryPropertyStore(
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    unsafe { property_store_create_instance(ptr::null_mut(), riid, ppv) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PSCreatePropertyStoreFromObject(
    obj: *mut IUnknown,
    _access: u32,
    riid: *const Guid,
    ret: *mut *mut c_void,
) -> i32 {
    if !ret.is_null() {
        unsafe { *ret = ptr::null_mut() };
    }
    if obj.is_null() || ret.is_null() {
        return E_POINTER;
    }
    if unsafe { guid_eq(riid, &IID_IPROPERTY_STORE) } {
        let vtbl = unsafe { (*obj).vtbl };
        if !vtbl.is_null() {
            let hr = unsafe { ((*vtbl).query_interface)(obj as *mut c_void, riid, ret) };
            if succeeded(hr) {
                return hr;
            }
            unsafe { *ret = ptr::null_mut() };
        }
    }
    E_NOTIMPL
}
