//! `PROPERTYKEY` parsing/formatting, `IPropertySystem`, `IPropertyDescription`,
//! and `DllGetClassObject` ported from Wine's `dlls/propsys/propsys_main.c`.

use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};

use crate::{
    CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, CLSID_IN_MEMORY_PROPERTY_STORE,
    CLSID_PROPERTY_SYSTEM, E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, E_NOT_SUFFICIENT_BUFFER,
    E_OUTOFMEMORY, E_POINTER, GUIDSTRING_MAX, Guid, IClassFactory, IClassFactoryVtbl,
    IID_ICLASS_FACTORY, IID_IPROPERTY_DESCRIPTION, IID_IPROPERTY_SYSTEM, IID_IUNKNOWN, IUnknown,
    PDTF_ISINNATE, PDTF_MULTIPLEVALUES, PropVariant, PropertyKey, S_OK, TYPE_E_ELEMENTNOTFOUND,
    VT_BOOL, VT_CLSID, VT_LPWSTR, VT_UI1, VT_UI2, VT_UI4, VT_VECTOR, failed, format_guid_w,
    format_u64_w, guid_eq, propstore::property_store_create_instance, sys,
};

// --- System property metadata table (from Wine propsys_main.c + propkey.h) ---

struct SysPropEntry {
    name: &'static [u8],
    key: PropertyKey,
    vt: u16,
}

const fn pkey(
    d1: u32,
    d2: u16,
    d3: u16,
    b0: u8,
    b1: u8,
    b2: u8,
    b3: u8,
    b4: u8,
    b5: u8,
    b6: u8,
    b7: u8,
    pid: u32,
) -> PropertyKey {
    PropertyKey {
        fmtid: Guid::new(d1, d2, d3, b0, b1, b2, b3, b4, b5, b6, b7),
        pid,
    }
}

static SYSTEM_PROPERTIES: &[SysPropEntry] = &[
    SysPropEntry {
        name: b"System.Devices.ContainerId",
        key: pkey(0x8C7E_D206, 0x3F8A, 0x4827, 0xB3, 0xAB, 0xAE, 0x9E, 0x1F, 0xAE, 0xFC, 0x6C, 2),
        vt: VT_CLSID,
    },
    SysPropEntry {
        name: b"System.Devices.InterfaceClassGuid",
        key: pkey(0x026E_516E, 0xB814, 0x414B, 0x83, 0xCD, 0x85, 0x6D, 0x6F, 0xEF, 0x48, 0x22, 4),
        vt: VT_CLSID,
    },
    SysPropEntry {
        name: b"System.Devices.DeviceInstanceId",
        key: pkey(0x78C3_4FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 256),
        vt: VT_LPWSTR,
    },
    SysPropEntry {
        name: b"System.Devices.InterfaceEnabled",
        key: pkey(0x026E_516E, 0xB814, 0x414B, 0x83, 0xCD, 0x85, 0x6D, 0x6F, 0xEF, 0x48, 0x22, 3),
        vt: VT_BOOL,
    },
    SysPropEntry {
        name: b"System.Devices.ClassGuid",
        key: pkey(0xA45C_254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 10),
        vt: VT_CLSID,
    },
    SysPropEntry {
        name: b"System.Devices.CompatibleIds",
        key: pkey(0xA45C_254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 4),
        vt: VT_VECTOR | VT_LPWSTR,
    },
    SysPropEntry {
        name: b"System.Devices.DeviceCapabilities",
        key: pkey(0xA45C_254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 17),
        vt: VT_UI2,
    },
    SysPropEntry {
        name: b"System.Devices.DeviceHasProblem",
        key: pkey(0x540B_947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 6),
        vt: VT_BOOL,
    },
    SysPropEntry {
        name: b"System.Devices.DeviceManufacturer",
        key: pkey(0xA45C_254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 13),
        vt: VT_LPWSTR,
    },
    SysPropEntry {
        name: b"System.Devices.HardwareIds",
        key: pkey(0xA45C_254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 3),
        vt: VT_VECTOR | VT_LPWSTR,
    },
    SysPropEntry {
        name: b"System.Devices.Parent",
        key: pkey(0x4340_A6C5, 0x93FA, 0x4706, 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7, 8),
        vt: VT_LPWSTR,
    },
    SysPropEntry {
        name: b"System.ItemNameDisplay",
        key: pkey(0xB725_F130, 0x47EF, 0x101A, 0xA5, 0xF1, 0x02, 0x60, 0x8C, 0x9E, 0xEB, 0xAC, 10),
        vt: VT_LPWSTR,
    },
    SysPropEntry {
        name: b"System.Devices.Category",
        key: pkey(0x78C3_4FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 91),
        vt: VT_VECTOR | VT_LPWSTR,
    },
    SysPropEntry {
        name: b"System.Devices.CategoryIds",
        key: pkey(0x78C3_4FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 90),
        vt: VT_VECTOR | VT_LPWSTR,
    },
    SysPropEntry {
        name: b"System.Devices.CategoryPlural",
        key: pkey(0x78C3_4FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 92),
        vt: VT_VECTOR | VT_LPWSTR,
    },
    SysPropEntry {
        name: b"System.Devices.Connected",
        key: pkey(0x78C3_4FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 55),
        vt: VT_BOOL,
    },
    SysPropEntry {
        name: b"System.Devices.GlyphIcon",
        key: pkey(0x5123_6583, 0x0C4A, 0x4FE8, 0xB8, 0x1F, 0x16, 0x6A, 0xEC, 0x13, 0xF5, 0x10, 123),
        vt: VT_LPWSTR,
    },
    SysPropEntry {
        name: b"System.Devices.DevObjectType",
        key: pkey(0x1367_3F42, 0xA3D6, 0x49F6, 0xB4, 0xDA, 0xAE, 0x46, 0xE0, 0xC5, 0x23, 0x7C, 2),
        vt: VT_UI4,
    },
    SysPropEntry {
        name: b"System.DeviceInterface.Bluetooth.DeviceAddress",
        key: pkey(0x2BD6_7D8B, 0x8BEB, 0x48D5, 0x87, 0xE0, 0x6C, 0xDA, 0x34, 0x28, 0x04, 0x0A, 1),
        vt: VT_LPWSTR,
    },
    SysPropEntry {
        name: b"System.Devices.Aep.AepId",
        key: pkey(0x3B2C_E006, 0x5E61, 0x4FDE, 0xBA, 0xB8, 0x9B, 0x8A, 0xAC, 0x9B, 0x26, 0xDF, 8),
        vt: VT_LPWSTR,
    },
    SysPropEntry {
        name: b"System.Devices.Aep.ProtocolId",
        key: pkey(0x3B2C_E006, 0x5E61, 0x4FDE, 0xBA, 0xB8, 0x9B, 0x8A, 0xAC, 0x9B, 0x26, 0xDF, 5),
        vt: VT_CLSID,
    },
    SysPropEntry {
        name: b"System.Devices.Aep.IsPaired",
        key: pkey(0xA359_96AB, 0x11CF, 0x4935, 0x8B, 0x61, 0xA6, 0x76, 0x10, 0x81, 0xEC, 0xDF, 16),
        vt: VT_BOOL,
    },
    SysPropEntry {
        name: b"System.Devices.Aep.IsConnected",
        key: pkey(0xA359_96AB, 0x11CF, 0x4935, 0x8B, 0x61, 0xA6, 0x76, 0x10, 0x81, 0xEC, 0xDF, 7),
        vt: VT_BOOL,
    },
    SysPropEntry {
        name: b"System.Devices.Aep.Bluetooth.Le.AddressType",
        key: pkey(0x995E_F0B0, 0x7EB3, 0x4A8B, 0xB9, 0xCE, 0x06, 0x8B, 0xB3, 0xF4, 0xAF, 0x69, 4),
        vt: VT_UI1,
    },
    SysPropEntry {
        name: b"System.Devices.Aep.DeviceAddress",
        key: pkey(0xA359_96AB, 0x11CF, 0x4935, 0x8B, 0x61, 0xA6, 0x76, 0x10, 0x81, 0xEC, 0xDF, 12),
        vt: VT_LPWSTR,
    },
    SysPropEntry {
        name: b"System.Devices.AepContainer.IsPaired",
        key: pkey(0x0BBA_1EDE, 0x7566, 0x4F47, 0x90, 0xEC, 0x25, 0xFC, 0x56, 0x7C, 0xED, 0x2A, 4),
        vt: VT_BOOL,
    },
    SysPropEntry {
        name: b"System.Devices.AepService.ProtocolId",
        key: pkey(0xC9C1_41A9, 0x1B4C, 0x4F17, 0xA9, 0xD1, 0xF2, 0x98, 0x53, 0x8C, 0xAD, 0xB8, 5),
        vt: VT_CLSID,
    },
    // Common audio & WIC keys.
    // Note: FMTID_AudioSummaryInformation is {64440490-4C8B-11D1-8B70-080036B11A03}
    // per Windows SDK propkey.h (Wine's include/propkey.h has a typo 0x8b,0x80 on
    // Format/SampleRate/SampleSize/ChannelCount while EncodingBitrate uses 0x8b,0x70).
    SysPropEntry {
        name: b"System.Audio.Format",
        key: pkey(0x6444_0490, 0x4C8B, 0x11D1, 0x8B, 0x70, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03, 2),
        vt: VT_LPWSTR,
    },
    SysPropEntry {
        name: b"System.Audio.EncodingBitrate",
        key: pkey(0x6444_0490, 0x4C8B, 0x11D1, 0x8B, 0x70, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03, 4),
        vt: VT_UI4,
    },
    SysPropEntry {
        name: b"System.Audio.SampleRate",
        key: pkey(0x6444_0490, 0x4C8B, 0x11D1, 0x8B, 0x70, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03, 5),
        vt: VT_UI4,
    },
    SysPropEntry {
        name: b"System.Audio.SampleSize",
        key: pkey(0x6444_0490, 0x4C8B, 0x11D1, 0x8B, 0x70, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03, 6),
        vt: VT_UI4,
    },
    SysPropEntry {
        name: b"System.Audio.ChannelCount",
        key: pkey(0x6444_0490, 0x4C8B, 0x11D1, 0x8B, 0x70, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03, 7),
        vt: VT_UI4,
    },
    SysPropEntry {
        name: b"System.Image.HorizontalSize",
        key: pkey(0x6444_048F, 0x4C8B, 0x11D1, 0x8B, 0x70, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03, 3),
        vt: VT_UI4,
    },
    SysPropEntry {
        name: b"System.Image.VerticalSize",
        key: pkey(0x6444_048F, 0x4C8B, 0x11D1, 0x8B, 0x70, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03, 4),
        vt: VT_UI4,
    },
    SysPropEntry {
        name: b"System.Image.BitDepth",
        key: pkey(0x6444_048F, 0x4C8B, 0x11D1, 0x8B, 0x70, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03, 7),
        vt: VT_UI4,
    },
];

// --- COM interfaces ---

#[repr(C)]
pub struct IPropertySystemVtbl {
    pub query_interface:
        unsafe extern "system" fn(*mut IPropertySystem, *const Guid, *mut *mut c_void) -> i32,
    pub add_ref: unsafe extern "system" fn(*mut IPropertySystem) -> u32,
    pub release: unsafe extern "system" fn(*mut IPropertySystem) -> u32,
    pub get_property_description: unsafe extern "system" fn(
        *mut IPropertySystem,
        *const PropertyKey,
        *const Guid,
        *mut *mut c_void,
    ) -> i32,
    pub get_property_description_by_name: unsafe extern "system" fn(
        *mut IPropertySystem,
        *const u16,
        *const Guid,
        *mut *mut c_void,
    ) -> i32,
    pub get_property_description_list_from_string: unsafe extern "system" fn(
        *mut IPropertySystem,
        *const u16,
        *const Guid,
        *mut *mut c_void,
    ) -> i32,
    pub enumerate_property_descriptions:
        unsafe extern "system" fn(*mut IPropertySystem, u32, *const Guid, *mut *mut c_void) -> i32,
    pub format_for_display: unsafe extern "system" fn(
        *mut IPropertySystem,
        *const PropertyKey,
        *const PropVariant,
        u32,
        *mut u16,
        u32,
    ) -> i32,
    pub format_for_display_alloc: unsafe extern "system" fn(
        *mut IPropertySystem,
        *const PropertyKey,
        *const PropVariant,
        u32,
        *mut *mut u16,
    ) -> i32,
    pub register_property_schema:
        unsafe extern "system" fn(*mut IPropertySystem, *const u16) -> i32,
    pub unregister_property_schema:
        unsafe extern "system" fn(*mut IPropertySystem, *const u16) -> i32,
    pub refresh_property_schema: unsafe extern "system" fn(*mut IPropertySystem) -> i32,
}

#[repr(C)]
pub struct IPropertySystem {
    pub vtbl: *const IPropertySystemVtbl,
}

// SAFETY: Static singleton holds only an immutable vtable pointer.
unsafe impl Sync for IPropertySystem {}

#[repr(C)]
pub struct IPropertyDescriptionVtbl {
    pub query_interface:
        unsafe extern "system" fn(*mut PropertyDescription, *const Guid, *mut *mut c_void) -> i32,
    pub add_ref: unsafe extern "system" fn(*mut PropertyDescription) -> u32,
    pub release: unsafe extern "system" fn(*mut PropertyDescription) -> u32,
    pub get_property_key:
        unsafe extern "system" fn(*mut PropertyDescription, *mut PropertyKey) -> i32,
    pub get_canonical_name:
        unsafe extern "system" fn(*mut PropertyDescription, *mut *mut u16) -> i32,
    pub get_property_type: unsafe extern "system" fn(*mut PropertyDescription, *mut u16) -> i32,
    pub get_display_name: unsafe extern "system" fn(*mut PropertyDescription, *mut *mut u16) -> i32,
    pub get_edit_invitation:
        unsafe extern "system" fn(*mut PropertyDescription, *mut *mut u16) -> i32,
    pub get_type_flags:
        unsafe extern "system" fn(*mut PropertyDescription, u32, *mut u32) -> i32,
    pub get_view_flags: unsafe extern "system" fn(*mut PropertyDescription, *mut u32) -> i32,
    pub get_default_column_width:
        unsafe extern "system" fn(*mut PropertyDescription, *mut u32) -> i32,
    pub get_display_type: unsafe extern "system" fn(*mut PropertyDescription, *mut u32) -> i32,
    pub get_column_state: unsafe extern "system" fn(*mut PropertyDescription, *mut u32) -> i32,
    pub get_grouping_range: unsafe extern "system" fn(*mut PropertyDescription, *mut u32) -> i32,
    pub get_relative_description_type:
        unsafe extern "system" fn(*mut PropertyDescription, *mut u32) -> i32,
    pub get_relative_description: unsafe extern "system" fn(
        *mut PropertyDescription,
        *const PropVariant,
        *const PropVariant,
        *mut *mut u16,
        *mut *mut u16,
    ) -> i32,
    pub get_sort_description: unsafe extern "system" fn(*mut PropertyDescription, *mut u32) -> i32,
    pub get_sort_description_label:
        unsafe extern "system" fn(*mut PropertyDescription, i32, *mut *mut u16) -> i32,
    pub get_aggregation_type: unsafe extern "system" fn(*mut PropertyDescription, *mut u32) -> i32,
    pub get_condition_type:
        unsafe extern "system" fn(*mut PropertyDescription, *mut u32, *mut u32) -> i32,
    pub get_enum_type_list:
        unsafe extern "system" fn(*mut PropertyDescription, *const Guid, *mut *mut c_void) -> i32,
    pub coerce_to_canonical_value:
        unsafe extern "system" fn(*mut PropertyDescription, *mut PropVariant) -> i32,
    pub format_for_display: unsafe extern "system" fn(
        *mut PropertyDescription,
        *const PropVariant,
        u32,
        *mut *mut u16,
    ) -> i32,
    pub is_value_canonical:
        unsafe extern "system" fn(*mut PropertyDescription, *const PropVariant) -> i32,
}

#[repr(C)]
pub struct PropertyDescription {
    pub vtbl: *const IPropertyDescriptionVtbl,
    ref_count: AtomicI32,
    entry_index: usize,
}

// --- Class factories ---

unsafe extern "system" fn cf_query_interface(
    iface: *mut IClassFactory,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    if unsafe { guid_eq(riid, &IID_IUNKNOWN) || guid_eq(riid, &IID_ICLASS_FACTORY) } {
        unsafe {
            *ppv = iface as *mut c_void;
        }
        S_OK
    } else {
        unsafe { *ppv = ptr::null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "system" fn cf_add_ref(_iface: *mut IClassFactory) -> u32 {
    2
}

unsafe extern "system" fn cf_release(_iface: *mut IClassFactory) -> u32 {
    1
}

unsafe extern "system" fn cf_lock_server(_iface: *mut IClassFactory, _flock: i32) -> i32 {
    S_OK
}

unsafe extern "system" fn mem_ps_cf_create_instance(
    _iface: *mut IClassFactory,
    outer: *mut IUnknown,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    unsafe { property_store_create_instance(outer, riid, ppv) }
}

unsafe extern "system" fn propsys_cf_create_instance(
    _iface: *mut IClassFactory,
    outer: *mut IUnknown,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    unsafe { *ppv = ptr::null_mut() };
    if !outer.is_null() {
        return CLASS_E_NOAGGREGATION;
    }
    unsafe { psys_query_interface(&PROPERTY_SYSTEM as *const IPropertySystem as *mut IPropertySystem, riid, ppv) }
}

static MEM_PS_FACTORY_VTBL: IClassFactoryVtbl = IClassFactoryVtbl {
    query_interface: cf_query_interface,
    add_ref: cf_add_ref,
    release: cf_release,
    create_instance: mem_ps_cf_create_instance,
    lock_server: cf_lock_server,
};

static PROPSYS_FACTORY_VTBL: IClassFactoryVtbl = IClassFactoryVtbl {
    query_interface: cf_query_interface,
    add_ref: cf_add_ref,
    release: cf_release,
    create_instance: propsys_cf_create_instance,
    lock_server: cf_lock_server,
};

static MEM_PS_FACTORY: IClassFactory = IClassFactory {
    vtbl: &MEM_PS_FACTORY_VTBL,
};

static PROPSYS_FACTORY: IClassFactory = IClassFactory {
    vtbl: &PROPSYS_FACTORY_VTBL,
};

#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllGetClassObject(
    rclsid: *const Guid,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    if unsafe { guid_eq(rclsid, &CLSID_IN_MEMORY_PROPERTY_STORE) } {
        return unsafe {
            cf_query_interface(&MEM_PS_FACTORY as *const IClassFactory as *mut IClassFactory, riid, ppv)
        };
    }
    if unsafe { guid_eq(rclsid, &CLSID_PROPERTY_SYSTEM) } {
        return unsafe {
            cf_query_interface(&PROPSYS_FACTORY as *const IClassFactory as *mut IClassFactory, riid, ppv)
        };
    }
    unsafe { *ppv = ptr::null_mut() };
    CLASS_E_CLASSNOTAVAILABLE
}

// --- IPropertyDescription implementation ---

unsafe extern "system" fn pd_query_interface(
    iface: *mut PropertyDescription,
    iid: *const Guid,
    out: *mut *mut c_void,
) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    if unsafe { guid_eq(iid, &IID_IUNKNOWN) || guid_eq(iid, &IID_IPROPERTY_DESCRIPTION) } {
        unsafe {
            *out = iface as *mut c_void;
            let _ = pd_add_ref(iface);
        }
        S_OK
    } else {
        unsafe { *out = ptr::null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "system" fn pd_add_ref(iface: *mut PropertyDescription) -> u32 {
    unsafe { (*iface).ref_count.fetch_add(1, Ordering::AcqRel).wrapping_add(1) as u32 }
}

unsafe extern "system" fn pd_release(iface: *mut PropertyDescription) -> u32 {
    let next = unsafe { (*iface).ref_count.fetch_sub(1, Ordering::AcqRel).wrapping_sub(1) };
    if next == 0 {
        unsafe { sys::heap_free(iface as *mut c_void) };
    }
    next as u32
}

unsafe extern "system" fn pd_get_property_key(
    iface: *mut PropertyDescription,
    pkey: *mut PropertyKey,
) -> i32 {
    if pkey.is_null() {
        return E_POINTER;
    }
    let idx = unsafe { (*iface).entry_index };
    if let Some(entry) = SYSTEM_PROPERTIES.get(idx) {
        unsafe { *pkey = entry.key };
        S_OK
    } else {
        TYPE_E_ELEMENTNOTFOUND
    }
}

unsafe extern "system" fn pd_get_canonical_name(
    iface: *mut PropertyDescription,
    name: *mut *mut u16,
) -> i32 {
    if name.is_null() {
        return E_POINTER;
    }
    let idx = unsafe { (*iface).entry_index };
    let Some(entry) = SYSTEM_PROPERTIES.get(idx) else {
        unsafe { *name = ptr::null_mut() };
        return TYPE_E_ELEMENTNOTFOUND;
    };
    let len = entry.name.len();
    let buf = unsafe { sys::co_alloc((len + 1) * 2) as *mut u16 };
    if buf.is_null() {
        unsafe { *name = ptr::null_mut() };
        return E_OUTOFMEMORY;
    }
    let mut i = 0usize;
    while i < len {
        if let Some(&b) = entry.name.get(i) {
            unsafe { *buf.add(i) = b as u16 };
        }
        i += 1;
    }
    unsafe {
        *buf.add(len) = 0;
        *name = buf;
    }
    S_OK
}

unsafe extern "system" fn pd_get_property_type(
    iface: *mut PropertyDescription,
    vt: *mut u16,
) -> i32 {
    if vt.is_null() {
        return E_POINTER;
    }
    let idx = unsafe { (*iface).entry_index };
    if let Some(entry) = SYSTEM_PROPERTIES.get(idx) {
        unsafe { *vt = entry.vt };
        S_OK
    } else {
        TYPE_E_ELEMENTNOTFOUND
    }
}

unsafe extern "system" fn pd_get_type_flags(
    iface: *mut PropertyDescription,
    mask: u32,
    flags: *mut u32,
) -> i32 {
    if flags.is_null() {
        return E_POINTER;
    }
    let idx = unsafe { (*iface).entry_index };
    let Some(entry) = SYSTEM_PROPERTIES.get(idx) else {
        return TYPE_E_ELEMENTNOTFOUND;
    };
    let mut tf = PDTF_ISINNATE;
    if (entry.vt & VT_VECTOR) != 0 {
        tf |= PDTF_MULTIPLEVALUES;
    }
    unsafe { *flags = mask & tf };
    S_OK
}

unsafe extern "system" fn pd_stub_out_ptr(
    _iface: *mut PropertyDescription,
    _out: *mut *mut u16,
) -> i32 {
    E_NOTIMPL
}
unsafe extern "system" fn pd_stub_out_u32(
    _iface: *mut PropertyDescription,
    _out: *mut u32,
) -> i32 {
    E_NOTIMPL
}
unsafe extern "system" fn pd_stub_rel_desc(
    _iface: *mut PropertyDescription,
    _v1: *const PropVariant,
    _v2: *const PropVariant,
    _d1: *mut *mut u16,
    _d2: *mut *mut u16,
) -> i32 {
    E_NOTIMPL
}
unsafe extern "system" fn pd_stub_sort_label(
    _iface: *mut PropertyDescription,
    _desc: i32,
    _out: *mut *mut u16,
) -> i32 {
    E_NOTIMPL
}
unsafe extern "system" fn pd_stub_cond_type(
    _iface: *mut PropertyDescription,
    _ct: *mut u32,
    _op: *mut u32,
) -> i32 {
    E_NOTIMPL
}
unsafe extern "system" fn pd_stub_enum_type_list(
    _iface: *mut PropertyDescription,
    _riid: *const Guid,
    out: *mut *mut c_void,
) -> i32 {
    if !out.is_null() {
        unsafe { *out = ptr::null_mut() };
    }
    E_NOTIMPL
}
unsafe extern "system" fn pd_stub_coerce(
    _iface: *mut PropertyDescription,
    _pv: *mut PropVariant,
) -> i32 {
    E_NOTIMPL
}
unsafe extern "system" fn pd_stub_format(
    _iface: *mut PropertyDescription,
    _pv: *const PropVariant,
    _flags: u32,
    _out: *mut *mut u16,
) -> i32 {
    E_NOTIMPL
}
unsafe extern "system" fn pd_stub_is_canonical(
    _iface: *mut PropertyDescription,
    _pv: *const PropVariant,
) -> i32 {
    E_NOTIMPL
}

static PROPERTY_DESC_VTBL: IPropertyDescriptionVtbl = IPropertyDescriptionVtbl {
    query_interface: pd_query_interface,
    add_ref: pd_add_ref,
    release: pd_release,
    get_property_key: pd_get_property_key,
    get_canonical_name: pd_get_canonical_name,
    get_property_type: pd_get_property_type,
    get_display_name: pd_get_canonical_name,
    get_edit_invitation: pd_stub_out_ptr,
    get_type_flags: pd_get_type_flags,
    get_view_flags: pd_stub_out_u32,
    get_default_column_width: pd_stub_out_u32,
    get_display_type: pd_stub_out_u32,
    get_column_state: pd_stub_out_u32,
    get_grouping_range: pd_stub_out_u32,
    get_relative_description_type: pd_stub_out_u32,
    get_relative_description: pd_stub_rel_desc,
    get_sort_description: pd_stub_out_u32,
    get_sort_description_label: pd_stub_sort_label,
    get_aggregation_type: pd_stub_out_u32,
    get_condition_type: pd_stub_cond_type,
    get_enum_type_list: pd_stub_enum_type_list,
    coerce_to_canonical_value: pd_stub_coerce,
    format_for_display: pd_stub_format,
    is_value_canonical: pd_stub_is_canonical,
};

unsafe fn create_propdesc(idx: usize) -> *mut PropertyDescription {
    let pd =
        unsafe { sys::heap_alloc_zeroed(size_of::<PropertyDescription>()) as *mut PropertyDescription };
    if pd.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        (*pd).vtbl = &PROPERTY_DESC_VTBL;
        (*pd).ref_count = AtomicI32::new(1);
        (*pd).entry_index = idx;
    }
    pd
}

fn find_prop_by_key(key: &PropertyKey) -> Option<usize> {
    let mut i = 0usize;
    while i < SYSTEM_PROPERTIES.len() {
        if let Some(entry) = SYSTEM_PROPERTIES.get(i) {
            if entry.key == *key {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

unsafe fn find_prop_by_name(name: *const u16) -> Option<usize> {
    if name.is_null() {
        return None;
    }
    let mut i = 0usize;
    while i < SYSTEM_PROPERTIES.len() {
        if let Some(entry) = SYSTEM_PROPERTIES.get(i) {
            let mut j = 0usize;
            let mut matched = true;
            while j < entry.name.len() {
                let ch = unsafe { ptr::read_volatile(name.add(j)) };
                if let Some(&b) = entry.name.get(j) {
                    if ch != b as u16 {
                        matched = false;
                        break;
                    }
                }
                j += 1;
            }
            if matched && unsafe { ptr::read_volatile(name.add(entry.name.len())) } == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

// --- IPropertySystem singleton ---

unsafe extern "system" fn psys_query_interface(
    iface: *mut IPropertySystem,
    riid: *const Guid,
    obj: *mut *mut c_void,
) -> i32 {
    if obj.is_null() {
        return E_POINTER;
    }
    if unsafe { guid_eq(riid, &IID_IPROPERTY_SYSTEM) || guid_eq(riid, &IID_IUNKNOWN) } {
        unsafe { *obj = iface as *mut c_void };
        S_OK
    } else {
        unsafe { *obj = ptr::null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "system" fn psys_add_ref(_iface: *mut IPropertySystem) -> u32 {
    2
}

unsafe extern "system" fn psys_release(_iface: *mut IPropertySystem) -> u32 {
    1
}

unsafe extern "system" fn psys_get_prop_desc(
    _iface: *mut IPropertySystem,
    propkey: *const PropertyKey,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() {
        return E_INVALIDARG;
    }
    unsafe { *ppv = ptr::null_mut() };
    if propkey.is_null() {
        return TYPE_E_ELEMENTNOTFOUND;
    }
    let Some(idx) = find_prop_by_key(unsafe { &*propkey }) else {
        return TYPE_E_ELEMENTNOTFOUND;
    };
    let pd = unsafe { create_propdesc(idx) };
    if pd.is_null() {
        return E_OUTOFMEMORY;
    }
    let hr = unsafe { pd_query_interface(pd, riid, ppv) };
    unsafe {
        let _ = pd_release(pd);
    }
    hr
}

unsafe extern "system" fn psys_get_prop_desc_by_name(
    _iface: *mut IPropertySystem,
    canonical_name: *const u16,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() {
        return E_INVALIDARG;
    }
    unsafe { *ppv = ptr::null_mut() };
    let Some(idx) = (unsafe { find_prop_by_name(canonical_name) }) else {
        return TYPE_E_ELEMENTNOTFOUND;
    };
    let pd = unsafe { create_propdesc(idx) };
    if pd.is_null() {
        return E_OUTOFMEMORY;
    }
    let hr = unsafe { pd_query_interface(pd, riid, ppv) };
    unsafe {
        let _ = pd_release(pd);
    }
    hr
}

unsafe extern "system" fn psys_get_prop_desc_list(
    _iface: *mut IPropertySystem,
    _proplist: *const u16,
    _riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if !ppv.is_null() {
        unsafe { *ppv = ptr::null_mut() };
    }
    E_NOTIMPL
}

unsafe extern "system" fn psys_enum_prop_descs(
    _iface: *mut IPropertySystem,
    _filter: u32,
    _riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if !ppv.is_null() {
        unsafe { *ppv = ptr::null_mut() };
    }
    E_NOTIMPL
}

unsafe extern "system" fn psys_format_for_display(
    _iface: *mut IPropertySystem,
    _key: *const PropertyKey,
    _pv: *const PropVariant,
    _flags: u32,
    _dest: *mut u16,
    _dest_len: u32,
) -> i32 {
    E_NOTIMPL
}

unsafe extern "system" fn psys_format_for_display_alloc(
    _iface: *mut IPropertySystem,
    _key: *const PropertyKey,
    _pv: *const PropVariant,
    _flags: u32,
    _text: *mut *mut u16,
) -> i32 {
    E_NOTIMPL
}

unsafe extern "system" fn psys_register_schema(
    _iface: *mut IPropertySystem,
    _path: *const u16,
) -> i32 {
    S_OK
}

unsafe extern "system" fn psys_unregister_schema(
    _iface: *mut IPropertySystem,
    _path: *const u16,
) -> i32 {
    E_NOTIMPL
}

unsafe extern "system" fn psys_refresh_schema(_iface: *mut IPropertySystem) -> i32 {
    S_OK
}

static PROPERTY_SYSTEM_VTBL: IPropertySystemVtbl = IPropertySystemVtbl {
    query_interface: psys_query_interface,
    add_ref: psys_add_ref,
    release: psys_release,
    get_property_description: psys_get_prop_desc,
    get_property_description_by_name: psys_get_prop_desc_by_name,
    get_property_description_list_from_string: psys_get_prop_desc_list,
    enumerate_property_descriptions: psys_enum_prop_descs,
    format_for_display: psys_format_for_display,
    format_for_display_alloc: psys_format_for_display_alloc,
    register_property_schema: psys_register_schema,
    unregister_property_schema: psys_unregister_schema,
    refresh_property_schema: psys_refresh_schema,
};

static PROPERTY_SYSTEM: IPropertySystem = IPropertySystem {
    vtbl: &PROPERTY_SYSTEM_VTBL,
};

// --- Exported functions ---

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PSGetPropertySystem(
    riid: *const Guid,
    obj: *mut *mut c_void,
) -> i32 {
    unsafe {
        psys_query_interface(&PROPERTY_SYSTEM as *const IPropertySystem as *mut IPropertySystem, riid, obj)
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn PSRegisterPropertySchema(_path: *const u16) -> i32 {
    S_OK
}

#[unsafe(no_mangle)]
pub extern "system" fn PSUnregisterPropertySchema(_path: *const u16) -> i32 {
    E_NOTIMPL
}

#[unsafe(no_mangle)]
pub extern "system" fn PSRefreshPropertySchema() -> i32 {
    S_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PSGetPropertyDescriptionListFromString(
    _proplist: *const u16,
    _riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if !ppv.is_null() {
        unsafe { *ppv = ptr::null_mut() };
    }
    E_NOTIMPL
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PSGetPropertyDescription(
    propkey: *const PropertyKey,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    unsafe {
        psys_get_prop_desc(
            &PROPERTY_SYSTEM as *const IPropertySystem as *mut IPropertySystem,
            propkey,
            riid,
            ppv,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PSGetNameFromPropertyKey(
    key: *const PropertyKey,
    name: *mut *mut u16,
) -> i32 {
    let mut desc: *mut PropertyDescription = ptr::null_mut();
    let hr = unsafe {
        psys_get_prop_desc(
            &PROPERTY_SYSTEM as *const IPropertySystem as *mut IPropertySystem,
            key,
            &IID_IPROPERTY_DESCRIPTION,
            &mut desc as *mut *mut PropertyDescription as *mut *mut c_void,
        )
    };
    if failed(hr) {
        return hr;
    }
    let out_hr = unsafe { pd_get_canonical_name(desc, name) };
    unsafe {
        let _ = pd_release(desc);
    }
    out_hr
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PSGetPropertyKeyFromName(
    name: *const u16,
    key: *mut PropertyKey,
) -> i32 {
    let mut desc: *mut PropertyDescription = ptr::null_mut();
    let hr = unsafe {
        psys_get_prop_desc_by_name(
            &PROPERTY_SYSTEM as *const IPropertySystem as *mut IPropertySystem,
            name,
            &IID_IPROPERTY_DESCRIPTION,
            &mut desc as *mut *mut PropertyDescription as *mut *mut c_void,
        )
    };
    if failed(hr) {
        return hr;
    }
    let out_hr = unsafe { pd_get_property_key(desc, key) };
    unsafe {
        let _ = pd_release(desc);
    }
    out_hr
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PSStringFromPropertyKey(
    pkey: *const PropertyKey,
    psz: *mut u16,
    mut cch: u32,
) -> i32 {
    if psz.is_null() {
        return E_POINTER;
    }
    if (cch as usize) <= GUIDSTRING_MAX + 1 {
        return E_NOT_SUFFICIENT_BUFFER;
    }
    if pkey.is_null() {
        unsafe { *psz = 0 };
        return E_NOT_SUFFICIENT_BUFFER;
    }

    let key = unsafe { &*pkey };
    unsafe {
        format_guid_w(&key.fmtid, psz);
        let p = psz.add(GUIDSTRING_MAX - 1);
        *p = b' ' as u16;
        let out_pid = p.add(1);
        cch -= (GUIDSTRING_MAX as u32) - 1 + 1;

        let mut pid_buf = [0u16; 24];
        let len = format_u64_w(key.pid as u64, &mut pid_buf);
        if (cch as usize) >= len + 1 {
            let mut i = 0usize;
            while i <= len {
                if let Some(&ch) = pid_buf.get(i) {
                    *out_pid.add(i) = ch;
                }
                i += 1;
            }
            S_OK
        } else {
            // Replicate native/Wine reverse truncation quirk when pid does not fit.
            *psz = 0;
            *out_pid = 0;
            if cch > 1 && len >= 2 {
                let mut rem = (cch - 1) as usize;
                let mut src_idx = len - 2;
                let mut dst = out_pid.add(1);
                while rem > 0 {
                    let ch = pid_buf.get(src_idx).copied().unwrap_or(0);
                    *dst = ch;
                    dst = dst.add(1);
                    rem -= 1;
                    if src_idx == 0 {
                        break;
                    }
                    src_idx -= 1;
                }
            }
            E_NOT_SUFFICIENT_BUFFER
        }
    }
}

#[inline]
fn hex_nibble(ch: u16) -> Option<u8> {
    if ch >= b'0' as u16 && ch <= b'9' as u16 {
        Some((ch - b'0' as u16) as u8)
    } else if ch >= b'A' as u16 && ch <= b'F' as u16 {
        Some((ch - b'A' as u16 + 10) as u8)
    } else if ch >= b'a' as u16 && ch <= b'f' as u16 {
        Some((ch - b'a' as u16 + 10) as u8)
    } else {
        None
    }
}

unsafe fn parse_guid_braced_w(s: *const u16, id: *mut Guid) -> bool {
    // Expect `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` (38 code units).
    let mut i = 0usize;
    while i < 38 {
        let ch = unsafe { ptr::read_volatile(s.add(i)) };
        if ch == 0 {
            return false;
        }
        let ok = match i {
            0 => ch == b'{' as u16,
            9 | 14 | 19 | 24 => ch == b'-' as u16,
            37 => ch == b'}' as u16,
            _ => hex_nibble(ch).is_some(),
        };
        if !ok {
            return false;
        }
        i += 1;
    }

    let nib = |idx: usize| -> u8 {
        let ch = unsafe { ptr::read_volatile(s.add(idx)) };
        hex_nibble(ch).unwrap_or(0)
    };
    let byte = |idx: usize| -> u8 { (nib(idx) << 4) | nib(idx + 1) };

    unsafe {
        (*id).data1 = u32::from_be_bytes([byte(1), byte(3), byte(5), byte(7)]);
        (*id).data2 = u16::from_be_bytes([byte(10), byte(12)]);
        (*id).data3 = u16::from_be_bytes([byte(15), byte(17)]);
        (*id).data4 = [
            byte(20),
            byte(22),
            byte(25),
            byte(27),
            byte(29),
            byte(31),
            byte(33),
            byte(35),
        ];
    }
    true
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PSPropertyKeyFromString(
    psz_string: *const u16,
    pkey: *mut PropertyKey,
) -> i32 {
    if psz_string.is_null() || pkey.is_null() {
        return E_POINTER;
    }
    unsafe {
        *pkey = PropertyKey::ZERO;
        if !parse_guid_braced_w(psz_string, &mut (*pkey).fmtid) {
            return E_INVALIDARG;
        }

        let mut p = psz_string.add(GUIDSTRING_MAX - 1);
        if ptr::read_volatile(p) == 0 {
            return E_INVALIDARG;
        }

        let mut has_comma = false;
        loop {
            let ch = ptr::read_volatile(p);
            if ch == b' ' as u16 {
                p = p.add(1);
            } else if ch == b',' as u16 {
                if has_comma {
                    return S_OK;
                }
                has_comma = true;
                p = p.add(1);
            } else {
                break;
            }
        }

        if ptr::read_volatile(p) == 0 {
            return E_INVALIDARG;
        }

        let mut has_minus = false;
        if has_comma {
            if ptr::read_volatile(p) == b'-' as u16 {
                has_minus = true;
                p = p.add(1);
            }
        } else {
            if ptr::read_volatile(p) == b'-' as u16 {
                p = p.add(1);
            }
            while ptr::read_volatile(p) == b' ' as u16 {
                p = p.add(1);
            }
            if ptr::read_volatile(p) == b'-' as u16 {
                has_minus = true;
                p = p.add(1);
            }
            while ptr::read_volatile(p) == b' ' as u16 {
                p = p.add(1);
            }
        }

        let mut pid = 0u32;
        loop {
            let ch = ptr::read_volatile(p);
            if ch >= b'0' as u16 && ch <= b'9' as u16 {
                pid = pid.wrapping_mul(10).wrapping_add((ch - b'0' as u16) as u32);
                p = p.add(1);
            } else {
                break;
            }
        }
        if has_minus {
            pid = pid.wrapping_neg();
        }
        (*pkey).pid = pid;
    }
    S_OK
}
