//! PnP registry tree APIs ported from Wine's `dlls/cfgmgr32/cfgmgr32.c`.

#![allow(non_upper_case_globals)]

use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::{
    CP_ACP, CR_ACCESS_DENIED, CR_ALREADY_SUCH_DEVNODE, CR_BUFFER_SMALL, CR_CALL_NOT_IMPLEMENTED,
    CR_FAILURE, CR_INVALID_DATA, CR_INVALID_DEVICE_ID, CR_INVALID_DEVNODE, CR_INVALID_FLAG,
    CR_INVALID_MACHINENAME, CR_INVALID_POINTER, CR_INVALID_PROPERTY, CR_INVALID_REFERENCE_STRING,
    CR_MACHINE_UNAVAILABLE, CR_NO_CM_SERVICES, CR_NO_REGISTRY_HANDLE, CR_NO_SUCH_DEVICE_INTERFACE,
    CR_NO_SUCH_DEVNODE, CR_NO_SUCH_REGISTRY_KEY, CR_NO_SUCH_VALUE, CR_OUT_OF_MEMORY,
    CR_REGISTRY_ERROR, CR_REMOTE_COMM_FAILURE, CR_SUCCESS, DEVPROP_FALSE, DEVPROP_TRUE,
    DEVPROP_TYPE_BINARY, DEVPROP_TYPE_BOOLEAN, DEVPROP_TYPE_EMPTY, DEVPROP_TYPE_FILETIME,
    DEVPROP_TYPE_GUID, DEVPROP_TYPE_INT32, DEVPROP_TYPE_NTSTATUS,
    DEVPROP_TYPE_SECURITY_DESCRIPTOR, DEVPROP_TYPE_SECURITY_DESCRIPTOR_STRING, DEVPROP_TYPE_STRING,
    DEVPROP_TYPE_STRING_LIST, DEVPROP_TYPE_UINT32, DEVPROP_TYPE_UINT64, DevPropKey,
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_CALL_NOT_IMPLEMENTED,
    ERROR_CHILD_MUST_BE_VOLATILE, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
    ERROR_INVALID_DATA, ERROR_INVALID_FLAGS, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER,
    ERROR_INVALID_USER_BUFFER, ERROR_MORE_DATA, ERROR_NOT_ENOUGH_MEMORY, ERROR_NOT_FOUND,
    ERROR_NO_MATCH, ERROR_NO_MORE_ITEMS, ERROR_OUTOFMEMORY, ERROR_REGISTRY_CORRUPT,
    ERROR_SERVICE_NOT_ACTIVE, ERROR_SUCCESS, ERROR_UNKNOWN_PROPERTY, GetLastError, Guid,
    HKEY_CURRENT_CONFIG, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HeapBuf, KEY_CREATE_SUB_KEY,
    KEY_QUERY_VALUE, KEY_READ, MAX_DEVICE_ID_LEN, MAX_PATH, MultiByteToWideChar,
    REG_OPTION_VOLATILE, RRF_RT_DWORD, RegCloseKey, RegCreateKeyExW, RegEnumKeyExW, RegEnumKeyW,
    RegGetValueW, RegOpenKeyExW, RegQueryValueExA, RegQueryValueExW,
    RtlGUIDFromString, RtlInitUnicodeString, SpinLock, UnicodeString, WAIT_OBJECT_0,
    WideCharToMultiByte, devpropkey, heap_realloc_zero, mem_eq, w, wcs_append, wcschr,
    wcscpy_bounded, wcsicmp_ascii, wcslen, wcsncmp, wcsnicmp_ascii, wcsrchr,
};

// --- Constants ---

const CM_ENUMERATE_CLASSES_INSTALLER: u32 = 0x0000_0000;
const CM_ENUMERATE_CLASSES_BITS: u32 = 0x0000_0001;
const CM_OPEN_CLASS_KEY_INSTALLER: u32 = 0x0000_0000;
const CM_OPEN_CLASS_KEY_BITS: u32 = 0x0000_0001;
const CM_GET_DEVICE_INTERFACE_LIST_ALL_DEVICES: u32 = 0x0000_0001;
const CM_GET_DEVICE_INTERFACE_LIST_BITS: u32 = 0x0000_0001;

const CM_GETIDLIST_FILTER_ENUMERATOR: u32 = 0x0000_0001;
const CM_GETIDLIST_FILTER_SERVICE: u32 = 0x0000_0002;
const CM_GETIDLIST_FILTER_EJECTRELATIONS: u32 = 0x0000_0004;
const CM_GETIDLIST_FILTER_REMOVALRELATIONS: u32 = 0x0000_0008;
const CM_GETIDLIST_FILTER_POWERRELATIONS: u32 = 0x0000_0010;
const CM_GETIDLIST_FILTER_BUSRELATIONS: u32 = 0x0000_0020;
const CM_GETIDLIST_DONOTGENERATE: u32 = 0x1000_0040;
const CM_GETIDLIST_FILTER_TRANSPORTRELATIONS: u32 = 0x0000_0080;
const CM_GETIDLIST_FILTER_PRESENT: u32 = 0x0000_0100;
const CM_GETIDLIST_FILTER_CLASS: u32 = 0x0000_0200;
const CM_GETIDLIST_FILTER_BITS: u32 = 0x1000_03FF;

const CM_REGISTRY_SOFTWARE: u32 = 0x0001;
const CM_REGISTRY_USER: u32 = 0x0100;
const CM_REGISTRY_CONFIG: u32 = 0x0200;
const REG_DISPOSITION_OPEN_EXISTING: u32 = 0x01;

const PROP_FLAG_ANSI: u32 = 1;
const PROP_FLAG_BINARY: u32 = 2;
const INVALID_HKEY: *mut c_void = usize::MAX as *mut c_void;

// DEVPKEY definitions extracted verbatim from Wine include/devpkey.h.
const DEVPKEY_NAME: DevPropKey = devpropkey(0xb725f130, 0x47ef, 0x101a, [0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac], 10);
const DEVPKEY_Device_DeviceDesc: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 2);
const DEVPKEY_Device_HardwareIds: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 3);
const DEVPKEY_Device_CompatibleIds: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 4);
const DEVPKEY_Device_Service: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 6);
const DEVPKEY_Device_Class: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 9);
const DEVPKEY_Device_ClassGuid: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 10);
const DEVPKEY_Device_Driver: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 11);
const DEVPKEY_Device_ConfigFlags: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 12);
const DEVPKEY_Device_Manufacturer: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 13);
const DEVPKEY_Device_FriendlyName: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 14);
const DEVPKEY_Device_LocationInfo: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 15);
const DEVPKEY_Device_PDOName: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 16);
const DEVPKEY_Device_Capabilities: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 17);
const DEVPKEY_Device_UINumber: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 18);
const DEVPKEY_Device_UpperFilters: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 19);
const DEVPKEY_Device_LowerFilters: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 20);
const DEVPKEY_Device_BusTypeGuid: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 21);
const DEVPKEY_Device_LegacyBusType: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 22);
const DEVPKEY_Device_BusNumber: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 23);
const DEVPKEY_Device_EnumeratorName: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 24);
const DEVPKEY_Device_Security: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 25);
const DEVPKEY_Device_SecuritySDS: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 26);
const DEVPKEY_Device_DevType: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 27);
const DEVPKEY_Device_Exclusive: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 28);
const DEVPKEY_Device_Characteristics: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 29);
const DEVPKEY_Device_Address: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 30);
const DEVPKEY_Device_UINumberDescFormat: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 31);
const DEVPKEY_Device_PowerData: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 32);
const DEVPKEY_Device_RemovalPolicy: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 33);
const DEVPKEY_Device_RemovalPolicyDefault: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 34);
const DEVPKEY_Device_RemovalPolicyOverride: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 35);
const DEVPKEY_Device_InstallState: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 36);
const DEVPKEY_Device_LocationPaths: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 37);
const DEVPKEY_Device_BaseContainerId: DevPropKey = devpropkey(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0], 38);
const DEVPKEY_Device_InstanceId: DevPropKey = devpropkey(0x78c34fc8, 0x104a, 0x4aca, [0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57], 256);
const DEVPKEY_Device_DevNodeStatus: DevPropKey = devpropkey(0x4340a6c5, 0x93fa, 0x4706, [0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7], 2);
const DEVPKEY_Device_ProblemCode: DevPropKey = devpropkey(0x4340a6c5, 0x93fa, 0x4706, [0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7], 3);
const DEVPKEY_Device_EjectionRelations: DevPropKey = devpropkey(0x4340a6c5, 0x93fa, 0x4706, [0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7], 4);
const DEVPKEY_Device_RemovalRelations: DevPropKey = devpropkey(0x4340a6c5, 0x93fa, 0x4706, [0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7], 5);
const DEVPKEY_Device_PowerRelations: DevPropKey = devpropkey(0x4340a6c5, 0x93fa, 0x4706, [0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7], 6);
const DEVPKEY_Device_BusRelations: DevPropKey = devpropkey(0x4340a6c5, 0x93fa, 0x4706, [0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7], 7);
const DEVPKEY_Device_Parent: DevPropKey = devpropkey(0x4340a6c5, 0x93fa, 0x4706, [0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7], 8);
const DEVPKEY_Device_Children: DevPropKey = devpropkey(0x4340a6c5, 0x93fa, 0x4706, [0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7], 9);
const DEVPKEY_Device_Siblings: DevPropKey = devpropkey(0x4340a6c5, 0x93fa, 0x4706, [0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7], 10);
const DEVPKEY_Device_TransportRelations: DevPropKey = devpropkey(0x4340a6c5, 0x93fa, 0x4706, [0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7], 11);
const DEVPKEY_Device_ProblemStatus: DevPropKey = devpropkey(0x4340a6c5, 0x93fa, 0x4706, [0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7], 12);
const DEVPKEY_Device_Reported: DevPropKey = devpropkey(0x80497100, 0x8c73, 0x48b9, [0xaa, 0xd9, 0xce, 0x38, 0x7e, 0x19, 0xc5, 0x6e], 2);
const DEVPKEY_Device_Legacy: DevPropKey = devpropkey(0x80497100, 0x8c73, 0x48b9, [0xaa, 0xd9, 0xce, 0x38, 0x7e, 0x19, 0xc5, 0x6e], 3);
const DEVPKEY_Device_ContainerId: DevPropKey = devpropkey(0x8c7ed206, 0x3f8a, 0x4827, [0xb3, 0xab, 0xae, 0x9e, 0x1f, 0xae, 0xfc, 0x6c], 2);
const DEVPKEY_Device_InLocalMachineContainer: DevPropKey = devpropkey(0x8c7ed206, 0x3f8a, 0x4827, [0xb3, 0xab, 0xae, 0x9e, 0x1f, 0xae, 0xfc, 0x6c], 4);
const DEVPKEY_Device_Model: DevPropKey = devpropkey(0x78c34fc8, 0x104a, 0x4aca, [0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57], 39);
const DEVPKEY_Device_ModelId: DevPropKey = devpropkey(0x80d81ea6, 0x7473, 0x4b0c, [0x82, 0x16, 0xef, 0xc1, 0x1a, 0x2c, 0x4c, 0x8b], 2);
const DEVPKEY_Device_FriendlyNameAttributes: DevPropKey = devpropkey(0x80d81ea6, 0x7473, 0x4b0c, [0x82, 0x16, 0xef, 0xc1, 0x1a, 0x2c, 0x4c, 0x8b], 3);
const DEVPKEY_Device_ManufacturerAttributes: DevPropKey = devpropkey(0x80d81ea6, 0x7473, 0x4b0c, [0x82, 0x16, 0xef, 0xc1, 0x1a, 0x2c, 0x4c, 0x8b], 4);
const DEVPKEY_Device_PresenceNotForDevice: DevPropKey = devpropkey(0x80d81ea6, 0x7473, 0x4b0c, [0x82, 0x16, 0xef, 0xc1, 0x1a, 0x2c, 0x4c, 0x8b], 5);
const DEVPKEY_Device_SignalStrength: DevPropKey = devpropkey(0x80d81ea6, 0x7473, 0x4b0c, [0x82, 0x16, 0xef, 0xc1, 0x1a, 0x2c, 0x4c, 0x8b], 6);
const DEVPKEY_Device_IsAssociateableByUserAction: DevPropKey = devpropkey(0x80d81ea6, 0x7473, 0x4b0c, [0x82, 0x16, 0xef, 0xc1, 0x1a, 0x2c, 0x4c, 0x8b], 7);
const DEVPKEY_Device_ShowInUninstallUI: DevPropKey = devpropkey(0x80d81ea6, 0x7473, 0x4b0c, [0x82, 0x16, 0xef, 0xc1, 0x1a, 0x2c, 0x4c, 0x8b], 8);
const DEVPKEY_Device_Numa_Proximity_Domain: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 1);
const DEVPKEY_Device_DHP_Rebalance_Policy: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 2);
const DEVPKEY_Device_Numa_Node: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 3);
const DEVPKEY_Device_BusReportedDeviceDesc: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 4);
const DEVPKEY_Device_IsPresent: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 5);
const DEVPKEY_Device_HasProblem: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 6);
const DEVPKEY_Device_ConfigurationId: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 7);
const DEVPKEY_Device_ReportedDeviceIdsHash: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 8);
const DEVPKEY_Device_PhysicalDeviceLocation: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 9);
const DEVPKEY_Device_BiosDeviceName: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 10);
const DEVPKEY_Device_DriverProblemDesc: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 11);
const DEVPKEY_Device_DebuggerSafe: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 12);
const DEVPKEY_Device_PostInstallInProgress: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 13);
const DEVPKEY_Device_Stack: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 14);
const DEVPKEY_Device_ExtendedConfigurationIds: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 15);
const DEVPKEY_Device_IsRebootRequired: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 16);
const DEVPKEY_Device_FirmwareDate: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 17);
const DEVPKEY_Device_FirmwareVersion: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 18);
const DEVPKEY_Device_FirmwareRevision: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 19);
const DEVPKEY_Device_DependencyProviders: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 20);
const DEVPKEY_Device_DependencyDependents: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 21);
const DEVPKEY_Device_SoftRestartSupported: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 22);
const DEVPKEY_Device_ExtendedAddress: DevPropKey = devpropkey(0x540b947e, 0x8b40, 0x45bc, [0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2], 23);
const DEVPKEY_Device_SessionId: DevPropKey = devpropkey(0x83da6326, 0x97a6, 0x4088, [0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29], 6);
const DEVPKEY_Device_InstallDate: DevPropKey = devpropkey(0x83da6326, 0x97a6, 0x4088, [0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29], 100);
const DEVPKEY_Device_FirstInstallDate: DevPropKey = devpropkey(0x83da6326, 0x97a6, 0x4088, [0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29], 101);
const DEVPKEY_Device_LastArrivalDate: DevPropKey = devpropkey(0x83da6326, 0x97a6, 0x4088, [0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29], 102);
const DEVPKEY_Device_LastRemovalDate: DevPropKey = devpropkey(0x83da6326, 0x97a6, 0x4088, [0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29], 103);
const DEVPKEY_Device_DriverDate: DevPropKey = devpropkey(0xa8b865dd, 0x2e3d, 0x4094, [0xad, 0x97, 0xe5, 0x93, 0xa7, 0xc, 0x75, 0xd6], 2);
const DEVPKEY_Device_DriverVersion: DevPropKey = devpropkey(0xa8b865dd, 0x2e3d, 0x4094, [0xad, 0x97, 0xe5, 0x93, 0xa7, 0xc, 0x75, 0xd6], 3);
const DEVPKEY_Device_DriverDesc: DevPropKey = devpropkey(0xa8b865dd, 0x2e3d, 0x4094, [0xad, 0x97, 0xe5, 0x93, 0xa7, 0xc, 0x75, 0xd6], 4);
const DEVPKEY_Device_DriverInfPath: DevPropKey = devpropkey(0xa8b865dd, 0x2e3d, 0x4094, [0xad, 0x97, 0xe5, 0x93, 0xa7, 0xc, 0x75, 0xd6], 5);
const DEVPKEY_Device_DriverInfSection: DevPropKey = devpropkey(0xa8b865dd, 0x2e3d, 0x4094, [0xad, 0x97, 0xe5, 0x93, 0xa7, 0xc, 0x75, 0xd6], 6);
const DEVPKEY_Device_DriverInfSectionExt: DevPropKey = devpropkey(0xa8b865dd, 0x2e3d, 0x4094, [0xad, 0x97, 0xe5, 0x93, 0xa7, 0xc, 0x75, 0xd6], 7);
const DEVPKEY_Device_MatchingDeviceId: DevPropKey = devpropkey(0xa8b865dd, 0x2e3d, 0x4094, [0xad, 0x97, 0xe5, 0x93, 0xa7, 0xc, 0x75, 0xd6], 8);
const DEVPKEY_Device_DriverProvider: DevPropKey = devpropkey(0xa8b865dd, 0x2e3d, 0x4094, [0xad, 0x97, 0xe5, 0x93, 0xa7, 0xc, 0x75, 0xd6], 9);
const DEVPKEY_Device_DriverPropPageProvider: DevPropKey = devpropkey(0xa8b865dd, 0x2e3d, 0x4094, [0xad, 0x97, 0xe5, 0x93, 0xa7, 0xc, 0x75, 0xd6], 10);
const DEVPKEY_Device_DriverCoInstallers: DevPropKey = devpropkey(0xa8b865dd, 0x2e3d, 0x4094, [0xad, 0x97, 0xe5, 0x93, 0xa7, 0xc, 0x75, 0xd6], 11);
const DEVPKEY_Device_ResourcePickerTags: DevPropKey = devpropkey(0xa8b865dd, 0x2e3d, 0x4094, [0xad, 0x97, 0xe5, 0x93, 0xa7, 0xc, 0x75, 0xd6], 12);
const DEVPKEY_Device_ResourcePickerExceptions: DevPropKey = devpropkey(0xa8b865dd, 0x2e3d, 0x4094, [0xad, 0x97, 0xe5, 0x93, 0xa7, 0xc, 0x75, 0xd6], 13);
const DEVPKEY_Device_DriverRank: DevPropKey = devpropkey(0xa8b865dd, 0x2e3d, 0x4094, [0xad, 0x97, 0xe5, 0x93, 0xa7, 0xc, 0x75, 0xd6], 14);
const DEVPKEY_Device_DriverLogoLevel: DevPropKey = devpropkey(0xa8b865dd, 0x2e3d, 0x4094, [0xad, 0x97, 0xe5, 0x93, 0xa7, 0xc, 0x75, 0xd6], 15);
const DEVPKEY_Device_NoConnectSound: DevPropKey = devpropkey(0xa8b865dd, 0x2e3d, 0x4094, [0xad, 0x97, 0xe5, 0x93, 0xa7, 0xc, 0x75, 0xd6], 17);
const DEVPKEY_Device_GenericDriverInstalled: DevPropKey = devpropkey(0xa8b865dd, 0x2e3d, 0x4094, [0xad, 0x97, 0xe5, 0x93, 0xa7, 0xc, 0x75, 0xd6], 18);
const DEVPKEY_Device_AdditionalSoftwareRequested: DevPropKey = devpropkey(0xa8b865dd, 0x2e3d, 0x4094, [0xad, 0x97, 0xe5, 0x93, 0xa7, 0xc, 0x75, 0xd6], 19);
const DEVPKEY_Device_SafeRemovalRequired: DevPropKey = devpropkey(0xafd97640, 0x86a3, 0x4210, [0xb6, 0x7c, 0x28, 0x9c, 0x41, 0xaa, 0xbe, 0x55], 2);
const DEVPKEY_Device_SafeRemovalRequiredOverride: DevPropKey = devpropkey(0xafd97640, 0x86a3, 0x4210, [0xb6, 0x7c, 0x28, 0x9c, 0x41, 0xaa, 0xbe, 0x55], 3);
const DEVPKEY_DeviceClass_UpperFilters: DevPropKey = devpropkey(0x4321918b, 0xf69e, 0x470d, [0xa5, 0xde, 0x4d, 0x88, 0xc7, 0x5a, 0xd2, 0x4b], 19);
const DEVPKEY_DeviceClass_LowerFilters: DevPropKey = devpropkey(0x4321918b, 0xf69e, 0x470d, [0xa5, 0xde, 0x4d, 0x88, 0xc7, 0x5a, 0xd2, 0x4b], 20);
const DEVPKEY_DeviceClass_Security: DevPropKey = devpropkey(0x4321918b, 0xf69e, 0x470d, [0xa5, 0xde, 0x4d, 0x88, 0xc7, 0x5a, 0xd2, 0x4b], 25);
const DEVPKEY_DeviceClass_SecuritySDS: DevPropKey = devpropkey(0x4321918b, 0xf69e, 0x470d, [0xa5, 0xde, 0x4d, 0x88, 0xc7, 0x5a, 0xd2, 0x4b], 26);
const DEVPKEY_DeviceClass_DevType: DevPropKey = devpropkey(0x4321918b, 0xf69e, 0x470d, [0xa5, 0xde, 0x4d, 0x88, 0xc7, 0x5a, 0xd2, 0x4b], 27);
const DEVPKEY_DeviceClass_Exclusive: DevPropKey = devpropkey(0x4321918b, 0xf69e, 0x470d, [0xa5, 0xde, 0x4d, 0x88, 0xc7, 0x5a, 0xd2, 0x4b], 28);
const DEVPKEY_DeviceClass_Characteristics: DevPropKey = devpropkey(0x4321918b, 0xf69e, 0x470d, [0xa5, 0xde, 0x4d, 0x88, 0xc7, 0x5a, 0xd2, 0x4b], 29);
const DEVPKEY_DeviceClass_Name: DevPropKey = devpropkey(0x259abffc, 0x50a7, 0x47ce, [0xaf, 0x8, 0x68, 0xc9, 0xa7, 0xd7, 0x33, 0x66], 2);
const DEVPKEY_DeviceClass_ClassName: DevPropKey = devpropkey(0x259abffc, 0x50a7, 0x47ce, [0xaf, 0x8, 0x68, 0xc9, 0xa7, 0xd7, 0x33, 0x66], 3);
const DEVPKEY_DeviceClass_Icon: DevPropKey = devpropkey(0x259abffc, 0x50a7, 0x47ce, [0xaf, 0x8, 0x68, 0xc9, 0xa7, 0xd7, 0x33, 0x66], 4);
const DEVPKEY_DeviceClass_ClassInstaller: DevPropKey = devpropkey(0x259abffc, 0x50a7, 0x47ce, [0xaf, 0x8, 0x68, 0xc9, 0xa7, 0xd7, 0x33, 0x66], 5);
const DEVPKEY_DeviceClass_PropPageProvider: DevPropKey = devpropkey(0x259abffc, 0x50a7, 0x47ce, [0xaf, 0x8, 0x68, 0xc9, 0xa7, 0xd7, 0x33, 0x66], 6);
const DEVPKEY_DeviceClass_NoInstallClass: DevPropKey = devpropkey(0x259abffc, 0x50a7, 0x47ce, [0xaf, 0x8, 0x68, 0xc9, 0xa7, 0xd7, 0x33, 0x66], 7);
const DEVPKEY_DeviceClass_NoDisplayClass: DevPropKey = devpropkey(0x259abffc, 0x50a7, 0x47ce, [0xaf, 0x8, 0x68, 0xc9, 0xa7, 0xd7, 0x33, 0x66], 8);
const DEVPKEY_DeviceClass_SilentInstall: DevPropKey = devpropkey(0x259abffc, 0x50a7, 0x47ce, [0xaf, 0x8, 0x68, 0xc9, 0xa7, 0xd7, 0x33, 0x66], 9);
const DEVPKEY_DeviceClass_NoUseClass: DevPropKey = devpropkey(0x259abffc, 0x50a7, 0x47ce, [0xaf, 0x8, 0x68, 0xc9, 0xa7, 0xd7, 0x33, 0x66], 10);
const DEVPKEY_DeviceClass_DefaultService: DevPropKey = devpropkey(0x259abffc, 0x50a7, 0x47ce, [0xaf, 0x8, 0x68, 0xc9, 0xa7, 0xd7, 0x33, 0x66], 11);
const DEVPKEY_DeviceClass_IconPath: DevPropKey = devpropkey(0x259abffc, 0x50a7, 0x47ce, [0xaf, 0x8, 0x68, 0xc9, 0xa7, 0xd7, 0x33, 0x66], 12);
const DEVPKEY_DeviceClass_DHPRebalanceOptOut: DevPropKey = devpropkey(0xd14d3ef3, 0x66cf, 0x4ba2, [0x9d, 0x38, 0x0d, 0xdb, 0x37, 0xab, 0x47, 0x01], 2);
const DEVPKEY_DeviceClass_ClassCoInstallers: DevPropKey = devpropkey(0x713d1703, 0xa2e2, 0x49f5, [0x92, 0x14, 0x56, 0x47, 0x2e, 0xf3, 0xda, 0x5c], 2);
const DEVPKEY_DeviceInterface_FriendlyName: DevPropKey = devpropkey(0x026e516e, 0xb814, 0x414b, [0x83, 0xcd, 0x85, 0x6d, 0x6f, 0xef, 0x48, 0x22], 2);
pub(crate) const DEVPKEY_DeviceInterface_Enabled: DevPropKey = devpropkey(0x026e516e, 0xb814, 0x414b, [0x83, 0xcd, 0x85, 0x6d, 0x6f, 0xef, 0x48, 0x22], 3);
const DEVPKEY_DeviceInterface_ClassGuid: DevPropKey = devpropkey(0x026e516e, 0xb814, 0x414b, [0x83, 0xcd, 0x85, 0x6d, 0x6f, 0xef, 0x48, 0x22], 4);

// --- Pure helpers (unit-tested on host) ---

/// Maps a `CONFIGRET` code to its Win32 error code using Wine's `CM_MapCrToWin32Err` table
/// (see Wine `dlls/cfgmgr32/cfgmgr32.c:984` and `tests/cfgmgr32.c:91`), returning
/// `default_error` for unmapped codes.
pub fn map_cr_to_win32_err_or(cr: u32, default_error: u32) -> u32 {
    match cr {
        CR_SUCCESS => ERROR_SUCCESS,
        CR_OUT_OF_MEMORY => ERROR_NOT_ENOUGH_MEMORY,
        CR_INVALID_POINTER => ERROR_INVALID_USER_BUFFER,
        CR_INVALID_FLAG => ERROR_INVALID_FLAGS,
        CR_INVALID_DEVNODE
        | CR_INVALID_DEVICE_ID
        | CR_INVALID_MACHINENAME
        | CR_INVALID_PROPERTY
        | CR_INVALID_REFERENCE_STRING => ERROR_INVALID_DATA,
        CR_NO_SUCH_DEVNODE | CR_NO_SUCH_VALUE | CR_NO_SUCH_DEVICE_INTERFACE => ERROR_NOT_FOUND,
        CR_ALREADY_SUCH_DEVNODE => ERROR_ALREADY_EXISTS,
        CR_BUFFER_SMALL => ERROR_INSUFFICIENT_BUFFER,
        CR_NO_REGISTRY_HANDLE => ERROR_INVALID_HANDLE,
        CR_REGISTRY_ERROR => ERROR_REGISTRY_CORRUPT,
        CR_NO_SUCH_REGISTRY_KEY => ERROR_FILE_NOT_FOUND,
        CR_REMOTE_COMM_FAILURE | CR_MACHINE_UNAVAILABLE | CR_NO_CM_SERVICES => {
            ERROR_SERVICE_NOT_ACTIVE
        }
        CR_ACCESS_DENIED => ERROR_ACCESS_DENIED,
        CR_CALL_NOT_IMPLEMENTED => ERROR_CALL_NOT_IMPLEMENTED,
        _ => default_error,
    }
}

/// Maps a `CONFIGRET` code to a Win32 error code (defaulting unmapped codes to `ERROR_GEN_FAILURE` = 31).
pub fn map_cr_to_win32_err(cr: u32) -> u32 {
    map_cr_to_win32_err_or(cr, 31)
}

/// Appends a UTF-16 entry (with or without a trailing NUL) into a double-NUL-terminated
/// `REG_MULTI_SZ` buffer. Returns `false` if `buf` lacks space while leaving existing data intact.
pub fn append_multi_sz_entry(buf: &mut [u16], used: &mut usize, entry: &[u16]) -> bool {
    let mut len = entry.len();
    let eptr = entry.as_ptr();
    while len > 0 && unsafe { *eptr.add(len - 1) } == 0 {
        len -= 1;
    }
    let pos = *used;
    let bptr = buf.as_mut_ptr();
    if len == 0 {
        if pos == 0 {
            if buf.len() >= 2 {
                unsafe {
                    *bptr = 0;
                    *bptr.add(1) = 0;
                }
                return true;
            }
            if buf.len() == 1 {
                unsafe { *bptr = 0 };
                return true;
            }
            return false;
        }
        if pos < buf.len() {
            unsafe { *bptr.add(pos) = 0 };
            return true;
        }
        return false;
    }

    let Some(needed) = pos.checked_add(len).and_then(|v| v.checked_add(2)) else {
        return false;
    };
    if needed > buf.len() {
        return false;
    }
    unsafe {
        ptr::copy_nonoverlapping(eptr, bptr.add(pos), len);
        *bptr.add(pos + len) = 0;
        *bptr.add(pos + len + 1) = 0;
    }
    *used = pos + len + 1;
    true
}

#[inline]
fn hex_digit(nibble: u8, upper: bool) -> u16 {
    let v = nibble & 0x0f;
    if v < 10 {
        b'0' as u16 + v as u16
    } else if upper {
        b'A' as u16 + (v - 10) as u16
    } else {
        b'a' as u16 + (v - 10) as u16
    }
}

unsafe fn write_hex_be(dst: *mut u16, pos: &mut usize, val: u32, digits: usize, upper: bool) {
    let mut i = digits;
    while i > 0 {
        i -= 1;
        let shift = i * 4;
        unsafe { *dst.add(*pos) = hex_digit((val >> shift) as u8, upper) };
        *pos += 1;
    }
}

pub(crate) fn fmt_guid(guid: &Guid, out: &mut [u16; 39], upper: bool) {
    let dst = out.as_mut_ptr();
    let mut p = 0usize;
    unsafe {
        *dst.add(p) = b'{' as u16;
        p += 1;
        write_hex_be(dst, &mut p, guid.data1, 8, upper);
        *dst.add(p) = b'-' as u16;
        p += 1;
        write_hex_be(dst, &mut p, guid.data2 as u32, 4, upper);
        *dst.add(p) = b'-' as u16;
        p += 1;
        write_hex_be(dst, &mut p, guid.data3 as u32, 4, upper);
        *dst.add(p) = b'-' as u16;
        p += 1;
        for i in 0..2 {
            write_hex_be(dst, &mut p, guid.data4[i] as u32, 2, upper);
        }
        *dst.add(p) = b'-' as u16;
        p += 1;
        for i in 2..8 {
            write_hex_be(dst, &mut p, guid.data4[i] as u32, 2, upper);
        }
        *dst.add(p) = b'}' as u16;
        p += 1;
        *dst.add(p) = 0;
    }
}

pub(crate) unsafe fn parse_hex_ptr(p: *const u16) -> Option<u32> {
    let mut val = 0u32;
    let mut any = false;
    let mut i = 0usize;
    while i < 8 {
        let c = unsafe { *p.add(i) };
        if c == 0 {
            break;
        }
        let d = if c >= b'0' as u16 && c <= b'9' as u16 {
            (c - b'0' as u16) as u32
        } else if c >= b'a' as u16 && c <= b'f' as u16 {
            (c - b'a' as u16 + 10) as u32
        } else if c >= b'A' as u16 && c <= b'F' as u16 {
            (c - b'A' as u16 + 10) as u32
        } else {
            break;
        };
        val = val.wrapping_shl(4) | d;
        any = true;
        i += 1;
    }
    if any { Some(val) } else { None }
}

unsafe fn guid_from_string(s: *const u16, guid: *mut Guid) -> u32 {
    if s.is_null() || guid.is_null() {
        return ERROR_INVALID_DATA;
    }
    let mut us = UnicodeString {
        length: 0,
        maximum_length: 0,
        buffer: ptr::null_mut(),
    };
    unsafe {
        RtlInitUnicodeString(&mut us, s);
        if RtlGUIDFromString(&us, guid) != 0 {
            ERROR_INVALID_DATA
        } else {
            ERROR_SUCCESS
        }
    }
}

unsafe fn propkey_string(key: &DevPropKey, prefix: *const u16, out: *mut u16, cap: usize) -> *const u16 {
    let mut guid_buf = [0u16; 39];
    fmt_guid(&key.fmtid, &mut guid_buf, true);
    let mut pos = unsafe { wcscpy_bounded(out, cap, prefix) };
    pos = unsafe { wcs_append(out, cap, pos, guid_buf.as_ptr()) };
    if pos + 1 < cap {
        unsafe { *out.add(pos) = b'\\' as u16 };
        pos += 1;
    }
    if pos + 4 < cap {
        unsafe { write_hex_be(out, &mut pos, key.pid, 4, true) };
    }
    if pos < cap {
        unsafe { *out.add(pos) = 0 };
    } else if cap > 0 {
        unsafe { *out.add(cap - 1) = 0 };
    }
    out
}

// --- Registry root key cache ---

const CONTROL_CLASS_PREFIX_LEN: usize = 39; // "System\\CurrentControlSet\\Control\\Class\\"
const DEVICE_CLASSES_PREFIX_LEN: usize = 47; // "System\\CurrentControlSet\\Control\\DeviceClasses\\"
const ENUM_ROOT_PREFIX_LEN: usize = 30; // "System\\CurrentControlSet\\Enum\\"

static CACHE_CONTROL_CLASS: AtomicPtr<c_void> = AtomicPtr::new(INVALID_HKEY);
static CACHE_DEVICE_CLASSES: AtomicPtr<c_void> = AtomicPtr::new(INVALID_HKEY);
static CACHE_ENUM_ROOT: AtomicPtr<c_void> = AtomicPtr::new(INVALID_HKEY);

unsafe fn cache_root_key(
    root: *mut c_void,
    key: *const u16,
    out_path: *mut *const u16,
) -> *mut c_void {
    if root == HKEY_LOCAL_MACHINE {
        let checks: [(*const u16, usize, &AtomicPtr<c_void>); 3] = [
            (
                w!("System\\CurrentControlSet\\Control\\Class\\"),
                CONTROL_CLASS_PREFIX_LEN,
                &CACHE_CONTROL_CLASS,
            ),
            (
                w!("System\\CurrentControlSet\\Control\\DeviceClasses\\"),
                DEVICE_CLASSES_PREFIX_LEN,
                &CACHE_DEVICE_CLASSES,
            ),
            (
                w!("System\\CurrentControlSet\\Enum\\"),
                ENUM_ROOT_PREFIX_LEN,
                &CACHE_ENUM_ROOT,
            ),
        ];
        for (prefix, plen, slot) in checks {
            if unsafe { wcsnicmp_ascii(key, prefix, plen) } == 0 {
                if !out_path.is_null() {
                    unsafe { *out_path = key.add(plen) };
                }
                let cached = slot.load(Ordering::Acquire);
                if cached != INVALID_HKEY {
                    return cached;
                }
                let mut hkey: *mut c_void = ptr::null_mut();
                if unsafe { RegOpenKeyExW(root, prefix, 0, KEY_READ, &mut hkey) } != 0 {
                    return INVALID_HKEY;
                }
                return match slot.compare_exchange(
                    INVALID_HKEY,
                    hkey,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => hkey,
                    Err(existing) => {
                        unsafe {
                            let _ = RegCloseKey(hkey);
                        }
                        existing
                    }
                };
            }
        }
    }
    if !out_path.is_null() {
        unsafe { *out_path = key };
    }
    root
}

unsafe fn open_key(
    root: *mut c_void,
    key: *const u16,
    access: u32,
    open: bool,
    out_hkey: *mut *mut c_void,
) -> u32 {
    let mut sub = key;
    let r = unsafe { cache_root_key(root, key, &mut sub) };
    if r == INVALID_HKEY {
        return ERROR_FILE_NOT_FOUND;
    }
    if open {
        return unsafe { RegOpenKeyExW(r, sub, 0, access, out_hkey) as u32 };
    }
    let mut err = unsafe {
        RegCreateKeyExW(r, sub, 0, ptr::null_mut(), 0, access, ptr::null(), out_hkey, ptr::null_mut())
            as u32
    };
    if err == ERROR_CHILD_MUST_BE_VOLATILE {
        err = unsafe {
            RegCreateKeyExW(
                r,
                sub,
                0,
                ptr::null_mut(),
                REG_OPTION_VOLATILE,
                access,
                ptr::null(),
                out_hkey,
                ptr::null_mut(),
            ) as u32
        };
    }
    err
}

unsafe fn open_prefixed_key(
    root: *mut c_void,
    prefix: *const u16,
    key: *const u16,
    access: u32,
    open: bool,
    out_hkey: *mut *mut c_void,
) -> u32 {
    let Some(buf) = HeapBuf::alloc_zero(MAX_PATH * 2) else {
        return ERROR_OUTOFMEMORY;
    };
    let path = buf.as_mut_ptr::<u16>();
    let pos = unsafe { wcscpy_bounded(path, MAX_PATH, prefix) };
    unsafe {
        let _ = wcs_append(path, MAX_PATH, pos, key);
        open_key(root, path, access, open, out_hkey)
    }
}

#[inline]
unsafe fn open_enum_key(
    root: *mut c_void,
    key: *const u16,
    access: u32,
    open: bool,
    out_hkey: *mut *mut c_void,
) -> u32 {
    unsafe { open_prefixed_key(root, w!("System\\CurrentControlSet\\Enum\\"), key, access, open, out_hkey) }
}

#[inline]
unsafe fn open_class_key(
    root: *mut c_void,
    key: *const u16,
    access: u32,
    open: bool,
    out_hkey: *mut *mut c_void,
) -> u32 {
    unsafe {
        open_prefixed_key(
            root,
            w!("System\\CurrentControlSet\\Control\\Class\\"),
            key,
            access,
            open,
            out_hkey,
        )
    }
}

#[inline]
unsafe fn open_device_classes_key(
    root: *mut c_void,
    key: *const u16,
    access: u32,
    open: bool,
    out_hkey: *mut *mut c_void,
) -> u32 {
    unsafe {
        open_prefixed_key(
            root,
            w!("System\\CurrentControlSet\\Control\\DeviceClasses\\"),
            key,
            access,
            open,
            out_hkey,
        )
    }
}

// --- Properties ---

pub(crate) struct Property {
    pub flags: u32,
    pub key: DevPropKey,
    pub prop_type: *mut u32,
    pub reg_type: *mut u32,
    pub buffer: *mut c_void,
    pub size: *mut u32,
}

impl Property {
    pub(crate) const fn zero() -> Self {
        Self {
            flags: 0,
            key: DevPropKey {
                fmtid: Guid::ZERO,
                pid: 0,
            },
            prop_type: ptr::null_mut(),
            reg_type: ptr::null_mut(),
            buffer: ptr::null_mut(),
            size: ptr::null_mut(),
        }
    }
}

pub(crate) unsafe fn init_property(
    prop: &mut Property,
    key: *const DevPropKey,
    prop_type: *mut u32,
    buffer: *mut c_void,
    size: *mut u32,
    binary: bool,
) -> u32 {
    if key.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    if prop_type.is_null() || size.is_null() {
        return ERROR_INVALID_USER_BUFFER;
    }
    if buffer.is_null() && unsafe { *size } != 0 {
        return ERROR_INVALID_USER_BUFFER;
    }
    prop.prop_type = prop_type;
    prop.size = size;
    prop.buffer = buffer;
    prop.flags = if binary { PROP_FLAG_BINARY } else { 0 };
    prop.key = unsafe { *key };
    prop.reg_type = ptr::null_mut();
    ERROR_SUCCESS
}

unsafe fn init_registry_property(
    prop: &mut Property,
    base: &DevPropKey,
    property: u32,
    reg_type: *mut u32,
    buffer: *mut c_void,
    size: *mut u32,
    ansi: bool,
) -> u32 {
    if size.is_null() {
        return ERROR_INVALID_USER_BUFFER;
    }
    if buffer.is_null() && unsafe { *size } != 0 {
        return ERROR_INVALID_USER_BUFFER;
    }
    prop.size = size;
    prop.buffer = buffer;
    prop.prop_type = ptr::null_mut();
    prop.flags = if ansi { PROP_FLAG_ANSI } else { 0 };
    prop.key = *base;
    prop.key.pid = property.wrapping_add(1);
    prop.reg_type = reg_type;
    ERROR_SUCCESS
}

unsafe fn query_property(
    root: *mut c_void,
    prefix: *const u16,
    mut prop_type: u32,
    prop: &mut Property,
) -> u32 {
    let Some(buf) = HeapBuf::alloc_zero(MAX_PATH * 2) else {
        return ERROR_OUTOFMEMORY;
    };
    let path = buf.as_mut_ptr::<u16>();
    unsafe {
        let _ = propkey_string(&prop.key, prefix, path, MAX_PATH);
    }
    let mut reg_type = 0u32;
    let mut hkey: *mut c_void = ptr::null_mut();
    let mut err = unsafe { open_key(root, path, KEY_QUERY_VALUE, true, &mut hkey) };
    if err == ERROR_SUCCESS {
        err = unsafe {
            RegQueryValueExW(
                hkey,
                ptr::null(),
                ptr::null(),
                &mut reg_type,
                prop.buffer as *mut u8,
                prop.size,
            ) as u32
        };
        if prop_type == DEVPROP_TYPE_EMPTY {
            prop_type = reg_type & 0xffff;
        }
        unsafe {
            let _ = RegCloseKey(hkey);
        }
    }
    if err == ERROR_SUCCESS && prop.buffer.is_null() {
        err = ERROR_MORE_DATA;
    }
    if (err == ERROR_SUCCESS || err == ERROR_MORE_DATA) && !prop.prop_type.is_null() {
        unsafe { *prop.prop_type = prop_type };
    }
    if err == ERROR_FILE_NOT_FOUND {
        ERROR_NOT_FOUND
    } else {
        err
    }
}

unsafe fn query_named_property(
    hkey: *mut c_void,
    name_w: *const u16,
    prop_type: u32,
    prop: &mut Property,
) -> u32 {
    let mut err;
    if (prop.flags & PROP_FLAG_ANSI) != 0 {
        let mut name_a = [0u8; MAX_PATH];
        if !name_w.is_null() {
            unsafe {
                let _ = WideCharToMultiByte(
                    CP_ACP,
                    0,
                    name_w,
                    -1,
                    name_a.as_mut_ptr(),
                    MAX_PATH as i32,
                    ptr::null(),
                    ptr::null_mut(),
                );
            }
        }
        let nptr = if name_w.is_null() {
            ptr::null()
        } else {
            name_a.as_ptr()
        };
        err = unsafe {
            RegQueryValueExA(
                hkey,
                nptr,
                ptr::null(),
                prop.reg_type,
                prop.buffer as *mut u8,
                prop.size,
            ) as u32
        };
    } else if prop_type == DEVPROP_TYPE_GUID && (prop.flags & PROP_FLAG_BINARY) != 0 {
        let mut buf = [0u16; 39];
        let mut len = if unsafe { *prop.size } >= size_of::<Guid>() as u32 {
            ((buf.len() - 1) * 2) as u32
        } else {
            0
        };
        err = unsafe {
            RegQueryValueExW(
                hkey,
                name_w,
                ptr::null(),
                prop.reg_type,
                buf.as_mut_ptr() as *mut u8,
                &mut len,
            ) as u32
        };
        buf[38] = 0;
        if err == ERROR_SUCCESS {
            err = unsafe { guid_from_string(buf.as_ptr(), prop.buffer as *mut Guid) };
        }
        unsafe { *prop.size = size_of::<Guid>() as u32 };
    } else {
        err = unsafe {
            RegQueryValueExW(
                hkey,
                name_w,
                ptr::null(),
                prop.reg_type,
                prop.buffer as *mut u8,
                prop.size,
            ) as u32
        };
    }

    if err == ERROR_SUCCESS && prop.buffer.is_null() {
        err = ERROR_MORE_DATA;
    }
    if (err == ERROR_SUCCESS || err == ERROR_MORE_DATA) && !prop.prop_type.is_null() {
        unsafe { *prop.prop_type = prop_type };
    }
    if err == ERROR_FILE_NOT_FOUND {
        ERROR_NOT_FOUND
    } else {
        err
    }
}

unsafe fn return_property(
    prop: &mut Property,
    prop_type: u32,
    buffer: *const u8,
    size: u32,
) -> u32 {
    let err = if unsafe { *prop.size } >= size {
        ERROR_SUCCESS
    } else {
        ERROR_MORE_DATA
    };
    if err == ERROR_SUCCESS && !prop.buffer.is_null() {
        unsafe { ptr::copy_nonoverlapping(buffer, prop.buffer as *mut u8, size as usize) };
    }
    unsafe {
        *prop.size = size;
        *prop.prop_type = prop_type;
    }
    err
}

unsafe fn return_property_bool(prop: &mut Property, value: i8) -> u32 {
    unsafe { return_property(prop, DEVPROP_TYPE_BOOLEAN, &value as *const i8 as *const u8, 1) }
}

unsafe fn return_property_string(prop: &mut Property, value: *const u16) -> u32 {
    let bytes = (unsafe { wcslen(value) } + 1) * 2;
    unsafe { return_property(prop, DEVPROP_TYPE_STRING, value as *const u8, bytes as u32) }
}

// --- Property descriptor tables ---

#[derive(Clone, Copy)]
struct PropertyDesc {
    key: DevPropKey,
    prop_type: u32,
    name: Option<&'static [u16]>,
}

const fn pdesc_named(key: DevPropKey, prop_type: u32, name: &'static [u16]) -> PropertyDesc {
    PropertyDesc {
        key,
        prop_type,
        name: Some(name),
    }
}

const fn pdesc_unnamed(key: DevPropKey, prop_type: u32) -> PropertyDesc {
    PropertyDesc {
        key,
        prop_type,
        name: None,
    }
}

macro_rules! ws {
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
        ARR.as_slice()
    }};
}

unsafe fn get_class_properties() -> &'static [PropertyDesc] {
    static TABLE: [PropertyDesc; 21] = [
        pdesc_named(DEVPKEY_DeviceClass_ClassName, DEVPROP_TYPE_STRING, ws!("Class")),
        pdesc_named(DEVPKEY_DeviceClass_Name, DEVPROP_TYPE_STRING, ws!("")),
        pdesc_named(DEVPKEY_NAME, DEVPROP_TYPE_STRING, ws!("")),
        pdesc_named(DEVPKEY_DeviceClass_UpperFilters, DEVPROP_TYPE_STRING_LIST, ws!("UpperFilters")),
        pdesc_named(DEVPKEY_DeviceClass_LowerFilters, DEVPROP_TYPE_STRING_LIST, ws!("LowerFilters")),
        pdesc_named(DEVPKEY_DeviceClass_Security, DEVPROP_TYPE_SECURITY_DESCRIPTOR, ws!("Security")),
        pdesc_named(
            DEVPKEY_DeviceClass_SecuritySDS,
            DEVPROP_TYPE_SECURITY_DESCRIPTOR_STRING,
            ws!("SecuritySDS"),
        ),
        pdesc_named(DEVPKEY_DeviceClass_DevType, DEVPROP_TYPE_UINT32, ws!("DevType")),
        pdesc_named(DEVPKEY_DeviceClass_Exclusive, DEVPROP_TYPE_BOOLEAN, ws!("Exclusive")),
        pdesc_named(DEVPKEY_DeviceClass_Characteristics, DEVPROP_TYPE_UINT32, ws!("Characteristics")),
        pdesc_unnamed(DEVPKEY_DeviceClass_Icon, DEVPROP_TYPE_STRING),
        pdesc_named(DEVPKEY_DeviceClass_ClassInstaller, DEVPROP_TYPE_STRING, ws!("Installer32")),
        pdesc_named(DEVPKEY_DeviceClass_DefaultService, DEVPROP_TYPE_STRING, ws!("Default Service")),
        pdesc_named(DEVPKEY_DeviceClass_IconPath, DEVPROP_TYPE_STRING_LIST, ws!("IconPath")),
        pdesc_named(DEVPKEY_DeviceClass_NoDisplayClass, DEVPROP_TYPE_BOOLEAN, ws!("NoDisplayClass")),
        pdesc_named(DEVPKEY_DeviceClass_NoInstallClass, DEVPROP_TYPE_BOOLEAN, ws!("NoInstallClass")),
        pdesc_named(DEVPKEY_DeviceClass_NoUseClass, DEVPROP_TYPE_BOOLEAN, ws!("NoUseClass")),
        pdesc_named(DEVPKEY_DeviceClass_PropPageProvider, DEVPROP_TYPE_STRING, ws!("EnumPropPages32")),
        pdesc_named(DEVPKEY_DeviceClass_SilentInstall, DEVPROP_TYPE_BOOLEAN, ws!("SilentInstall")),
        pdesc_unnamed(DEVPKEY_DeviceClass_DHPRebalanceOptOut, DEVPROP_TYPE_BOOLEAN),
        pdesc_unnamed(DEVPKEY_DeviceClass_ClassCoInstallers, DEVPROP_TYPE_STRING_LIST),
    ];
    &TABLE
}

unsafe fn get_device_interface_properties() -> &'static [PropertyDesc] {
    static TABLE: [PropertyDesc; 2] = [
        pdesc_unnamed(DEVPKEY_Device_ContainerId, DEVPROP_TYPE_GUID),
        pdesc_named(DEVPKEY_DeviceInterface_FriendlyName, DEVPROP_TYPE_STRING, ws!("FriendlyName")),
    ];
    &TABLE
}

unsafe fn get_device_properties() -> &'static [PropertyDesc] {
    static TABLE: [PropertyDesc; 105] = [
        pdesc_named(DEVPKEY_Device_DeviceDesc, DEVPROP_TYPE_STRING, ws!("DeviceDesc")),
        pdesc_named(DEVPKEY_Device_HardwareIds, DEVPROP_TYPE_STRING_LIST, ws!("HardwareId")),
        pdesc_named(DEVPKEY_Device_CompatibleIds, DEVPROP_TYPE_STRING_LIST, ws!("CompatibleIDs")),
        pdesc_named(DEVPKEY_Device_Service, DEVPROP_TYPE_STRING, ws!("Service")),
        pdesc_named(DEVPKEY_Device_Class, DEVPROP_TYPE_STRING, ws!("Class")),
        pdesc_named(DEVPKEY_Device_ClassGuid, DEVPROP_TYPE_GUID, ws!("ClassGuid")),
        pdesc_named(DEVPKEY_Device_Driver, DEVPROP_TYPE_STRING, ws!("Driver")),
        pdesc_named(DEVPKEY_Device_ConfigFlags, DEVPROP_TYPE_UINT32, ws!("ConfigFlags")),
        pdesc_named(DEVPKEY_Device_Manufacturer, DEVPROP_TYPE_STRING, ws!("Mfg")),
        pdesc_named(DEVPKEY_Device_FriendlyName, DEVPROP_TYPE_STRING, ws!("FriendlyName")),
        pdesc_named(DEVPKEY_Device_LocationInfo, DEVPROP_TYPE_STRING, ws!("LocationInformation")),
        pdesc_named(DEVPKEY_Device_PDOName, DEVPROP_TYPE_STRING, ws!("PDOName")),
        pdesc_named(DEVPKEY_Device_Capabilities, DEVPROP_TYPE_UINT32, ws!("Capabilities")),
        pdesc_named(DEVPKEY_Device_UINumber, DEVPROP_TYPE_UINT32, ws!("UINumber")),
        pdesc_named(DEVPKEY_Device_UpperFilters, DEVPROP_TYPE_STRING_LIST, ws!("UpperFilters")),
        pdesc_named(DEVPKEY_Device_LowerFilters, DEVPROP_TYPE_STRING_LIST, ws!("LowerFilters")),
        pdesc_named(DEVPKEY_Device_BusTypeGuid, DEVPROP_TYPE_GUID, ws!("BusTypeGuid")),
        pdesc_named(DEVPKEY_Device_LegacyBusType, DEVPROP_TYPE_UINT32, ws!("LegacyBusType")),
        pdesc_named(DEVPKEY_Device_BusNumber, DEVPROP_TYPE_UINT32, ws!("BusNumber")),
        pdesc_named(DEVPKEY_Device_EnumeratorName, DEVPROP_TYPE_STRING, ws!("EnumeratorName")),
        pdesc_named(DEVPKEY_Device_Security, DEVPROP_TYPE_SECURITY_DESCRIPTOR, ws!("Security")),
        pdesc_named(
            DEVPKEY_Device_SecuritySDS,
            DEVPROP_TYPE_SECURITY_DESCRIPTOR_STRING,
            ws!("SecuritySDS"),
        ),
        pdesc_named(DEVPKEY_Device_DevType, DEVPROP_TYPE_UINT32, ws!("DevType")),
        pdesc_named(DEVPKEY_Device_Exclusive, DEVPROP_TYPE_BOOLEAN, ws!("Exclusive")),
        pdesc_named(DEVPKEY_Device_Characteristics, DEVPROP_TYPE_UINT32, ws!("Characteristics")),
        pdesc_named(DEVPKEY_Device_Address, DEVPROP_TYPE_UINT32, ws!("Address")),
        pdesc_named(DEVPKEY_Device_UINumberDescFormat, DEVPROP_TYPE_STRING, ws!("UINumberDescFormat")),
        pdesc_named(DEVPKEY_Device_PowerData, DEVPROP_TYPE_BINARY, ws!("PowerData")),
        pdesc_named(DEVPKEY_Device_RemovalPolicy, DEVPROP_TYPE_UINT32, ws!("RemovalPolicy")),
        pdesc_named(
            DEVPKEY_Device_RemovalPolicyDefault,
            DEVPROP_TYPE_UINT32,
            ws!("RemovalPolicyDefault"),
        ),
        pdesc_named(
            DEVPKEY_Device_RemovalPolicyOverride,
            DEVPROP_TYPE_UINT32,
            ws!("RemovalPolicyOverride"),
        ),
        pdesc_named(DEVPKEY_Device_InstallState, DEVPROP_TYPE_UINT32, ws!("InstallState")),
        pdesc_named(DEVPKEY_Device_LocationPaths, DEVPROP_TYPE_STRING_LIST, ws!("LocationPaths")),
        pdesc_named(DEVPKEY_Device_BaseContainerId, DEVPROP_TYPE_GUID, ws!("BaseContainerId")),
        pdesc_unnamed(DEVPKEY_Device_InstanceId, DEVPROP_TYPE_STRING),
        pdesc_unnamed(DEVPKEY_Device_DevNodeStatus, DEVPROP_TYPE_UINT32),
        pdesc_unnamed(DEVPKEY_Device_ProblemCode, DEVPROP_TYPE_UINT32),
        pdesc_unnamed(DEVPKEY_Device_EjectionRelations, DEVPROP_TYPE_STRING_LIST),
        pdesc_unnamed(DEVPKEY_Device_RemovalRelations, DEVPROP_TYPE_STRING_LIST),
        pdesc_unnamed(DEVPKEY_Device_PowerRelations, DEVPROP_TYPE_STRING_LIST),
        pdesc_unnamed(DEVPKEY_Device_BusRelations, DEVPROP_TYPE_STRING_LIST),
        pdesc_unnamed(DEVPKEY_Device_Parent, DEVPROP_TYPE_STRING),
        pdesc_unnamed(DEVPKEY_Device_Children, DEVPROP_TYPE_STRING_LIST),
        pdesc_unnamed(DEVPKEY_Device_Siblings, DEVPROP_TYPE_STRING_LIST),
        pdesc_unnamed(DEVPKEY_Device_TransportRelations, DEVPROP_TYPE_STRING_LIST),
        pdesc_unnamed(DEVPKEY_Device_ProblemStatus, DEVPROP_TYPE_NTSTATUS),
        pdesc_unnamed(DEVPKEY_Device_Reported, DEVPROP_TYPE_BOOLEAN),
        pdesc_unnamed(DEVPKEY_Device_Legacy, DEVPROP_TYPE_BOOLEAN),
        pdesc_named(DEVPKEY_Device_ContainerId, DEVPROP_TYPE_GUID, ws!("ContainerId")),
        pdesc_unnamed(DEVPKEY_Device_InLocalMachineContainer, DEVPROP_TYPE_BOOLEAN),
        pdesc_unnamed(DEVPKEY_Device_Model, DEVPROP_TYPE_STRING),
        pdesc_unnamed(DEVPKEY_Device_ModelId, DEVPROP_TYPE_GUID),
        pdesc_unnamed(DEVPKEY_Device_FriendlyNameAttributes, DEVPROP_TYPE_UINT32),
        pdesc_unnamed(DEVPKEY_Device_ManufacturerAttributes, DEVPROP_TYPE_UINT32),
        pdesc_unnamed(DEVPKEY_Device_PresenceNotForDevice, DEVPROP_TYPE_BOOLEAN),
        pdesc_unnamed(DEVPKEY_Device_SignalStrength, DEVPROP_TYPE_INT32),
        pdesc_unnamed(DEVPKEY_Device_IsAssociateableByUserAction, DEVPROP_TYPE_BOOLEAN),
        pdesc_unnamed(DEVPKEY_Device_ShowInUninstallUI, DEVPROP_TYPE_BOOLEAN),
        pdesc_unnamed(DEVPKEY_Device_Numa_Proximity_Domain, DEVPROP_TYPE_UINT32),
        pdesc_unnamed(DEVPKEY_Device_DHP_Rebalance_Policy, DEVPROP_TYPE_UINT32),
        pdesc_unnamed(DEVPKEY_Device_Numa_Node, DEVPROP_TYPE_UINT32),
        pdesc_unnamed(DEVPKEY_Device_BusReportedDeviceDesc, DEVPROP_TYPE_STRING),
        pdesc_unnamed(DEVPKEY_Device_IsPresent, DEVPROP_TYPE_BOOLEAN),
        pdesc_unnamed(DEVPKEY_Device_HasProblem, DEVPROP_TYPE_BOOLEAN),
        pdesc_unnamed(DEVPKEY_Device_ConfigurationId, DEVPROP_TYPE_STRING),
        pdesc_unnamed(DEVPKEY_Device_ReportedDeviceIdsHash, DEVPROP_TYPE_UINT32),
        pdesc_unnamed(DEVPKEY_Device_PhysicalDeviceLocation, DEVPROP_TYPE_BINARY),
        pdesc_unnamed(DEVPKEY_Device_BiosDeviceName, DEVPROP_TYPE_STRING),
        pdesc_unnamed(DEVPKEY_Device_DriverProblemDesc, DEVPROP_TYPE_STRING),
        pdesc_unnamed(DEVPKEY_Device_DebuggerSafe, DEVPROP_TYPE_UINT32),
        pdesc_unnamed(DEVPKEY_Device_PostInstallInProgress, DEVPROP_TYPE_BOOLEAN),
        pdesc_unnamed(DEVPKEY_Device_Stack, DEVPROP_TYPE_STRING_LIST),
        pdesc_unnamed(DEVPKEY_Device_ExtendedConfigurationIds, DEVPROP_TYPE_STRING_LIST),
        pdesc_unnamed(DEVPKEY_Device_IsRebootRequired, DEVPROP_TYPE_BOOLEAN),
        pdesc_unnamed(DEVPKEY_Device_FirmwareDate, DEVPROP_TYPE_FILETIME),
        pdesc_unnamed(DEVPKEY_Device_FirmwareVersion, DEVPROP_TYPE_STRING),
        pdesc_unnamed(DEVPKEY_Device_FirmwareRevision, DEVPROP_TYPE_STRING),
        pdesc_unnamed(DEVPKEY_Device_DependencyProviders, DEVPROP_TYPE_STRING_LIST),
        pdesc_unnamed(DEVPKEY_Device_DependencyDependents, DEVPROP_TYPE_STRING_LIST),
        pdesc_unnamed(DEVPKEY_Device_SoftRestartSupported, DEVPROP_TYPE_BOOLEAN),
        pdesc_unnamed(DEVPKEY_Device_ExtendedAddress, DEVPROP_TYPE_UINT64),
        pdesc_unnamed(DEVPKEY_Device_SessionId, DEVPROP_TYPE_UINT32),
        pdesc_unnamed(DEVPKEY_Device_InstallDate, DEVPROP_TYPE_FILETIME),
        pdesc_unnamed(DEVPKEY_Device_FirstInstallDate, DEVPROP_TYPE_FILETIME),
        pdesc_unnamed(DEVPKEY_Device_LastArrivalDate, DEVPROP_TYPE_FILETIME),
        pdesc_unnamed(DEVPKEY_Device_LastRemovalDate, DEVPROP_TYPE_FILETIME),
        pdesc_named(DEVPKEY_Device_DriverDate, DEVPROP_TYPE_FILETIME, ws!("DriverDateData")),
        pdesc_named(DEVPKEY_Device_DriverVersion, DEVPROP_TYPE_STRING, ws!("DriverVersion")),
        pdesc_named(DEVPKEY_Device_DriverDesc, DEVPROP_TYPE_STRING, ws!("DriverDesc")),
        pdesc_named(DEVPKEY_Device_DriverInfPath, DEVPROP_TYPE_STRING, ws!("InfPath")),
        pdesc_named(DEVPKEY_Device_DriverInfSection, DEVPROP_TYPE_STRING, ws!("InfSection")),
        pdesc_named(DEVPKEY_Device_DriverInfSectionExt, DEVPROP_TYPE_STRING, ws!("InfSectionExt")),
        pdesc_named(
            DEVPKEY_Device_MatchingDeviceId,
            DEVPROP_TYPE_STRING,
            ws!("MatchingDeviceId"),
        ),
        pdesc_named(DEVPKEY_Device_DriverProvider, DEVPROP_TYPE_STRING, ws!("ProviderName")),
        pdesc_named(
            DEVPKEY_Device_DriverPropPageProvider,
            DEVPROP_TYPE_STRING,
            ws!("EnumPropPages32"),
        ),
        pdesc_named(
            DEVPKEY_Device_DriverCoInstallers,
            DEVPROP_TYPE_STRING_LIST,
            ws!("CoInstallers32"),
        ),
        pdesc_named(
            DEVPKEY_Device_ResourcePickerTags,
            DEVPROP_TYPE_STRING,
            ws!("ResourcePickerTags"),
        ),
        pdesc_named(
            DEVPKEY_Device_ResourcePickerExceptions,
            DEVPROP_TYPE_STRING,
            ws!("ResourcePickerExceptions"),
        ),
        pdesc_unnamed(DEVPKEY_Device_DriverRank, DEVPROP_TYPE_UINT32),
        pdesc_unnamed(DEVPKEY_Device_DriverLogoLevel, DEVPROP_TYPE_UINT32),
        pdesc_unnamed(DEVPKEY_Device_NoConnectSound, DEVPROP_TYPE_BOOLEAN),
        pdesc_unnamed(DEVPKEY_Device_GenericDriverInstalled, DEVPROP_TYPE_BOOLEAN),
        pdesc_unnamed(DEVPKEY_Device_AdditionalSoftwareRequested, DEVPROP_TYPE_BOOLEAN),
        pdesc_unnamed(DEVPKEY_Device_SafeRemovalRequired, DEVPROP_TYPE_BOOLEAN),
        pdesc_unnamed(DEVPKEY_Device_SafeRemovalRequiredOverride, DEVPROP_TYPE_BOOLEAN),
    ];
    &TABLE
}

#[inline]
unsafe fn key_eq(a: &DevPropKey, b: &DevPropKey) -> bool {
    unsafe { mem_eq(a as *const DevPropKey as *const u8, b as *const DevPropKey as *const u8, size_of::<DevPropKey>()) }
}

#[inline]
unsafe fn fmtid_eq(a: &Guid, b: &Guid) -> bool {
    unsafe { mem_eq(a as *const Guid as *const u8, b as *const Guid as *const u8, size_of::<Guid>()) }
}

unsafe fn enum_props_subkey(
    hkey: *mut c_void,
    subkey_path: *const u16,
    buffer: *mut DevPropKey,
    capacity: u32,
    count: &mut u32,
    err: &mut u32,
) {
    let mut props_key: *mut c_void = ptr::null_mut();
    if unsafe { open_key(hkey, subkey_path, KEY_READ, true, &mut props_key) } != ERROR_SUCCESS {
        return;
    }
    let mut guid_name = [0u16; 39];
    let mut pid_name = [0u16; 16];
    let mut gi = 0u32;
    loop {
        guid_name[0] = 0;
        if unsafe { RegEnumKeyW(props_key, gi, guid_name.as_mut_ptr(), 39) } != 0 {
            break;
        }
        guid_name[38] = 0;
        let mut fmtid = Guid::ZERO;
        if unsafe { guid_from_string(guid_name.as_ptr(), &mut fmtid) } != ERROR_SUCCESS {
            gi += 1;
            continue;
        }
        let mut guid_key: *mut c_void = ptr::null_mut();
        if unsafe { open_key(props_key, guid_name.as_ptr(), KEY_READ, true, &mut guid_key) }
            != ERROR_SUCCESS
        {
            gi += 1;
            continue;
        }
        let mut pi = 0u32;
        loop {
            pid_name[0] = 0;
            if unsafe { RegEnumKeyW(guid_key, pi, pid_name.as_mut_ptr(), 16) } != 0 {
                break;
            }
            pid_name[15] = 0;
            let Some(pid_val) = (unsafe { parse_hex_ptr(pid_name.as_ptr()) }) else {
                pi += 1;
                continue;
            };
            *count += 1;
            if capacity < *count || buffer.is_null() {
                *err = ERROR_MORE_DATA;
            } else {
                unsafe {
                    *buffer.add((*count - 1) as usize) = DevPropKey {
                        fmtid,
                        pid: pid_val,
                    };
                }
            }
            pi += 1;
        }
        unsafe {
            let _ = RegCloseKey(guid_key);
        }
        gi += 1;
    }
    unsafe {
        let _ = RegCloseKey(props_key);
    }
}

unsafe fn enum_table_present_keys(
    hkey: *mut c_void,
    table: &[PropertyDesc],
    buffer: *mut DevPropKey,
    capacity: u32,
    count: &mut u32,
    err: &mut u32,
) {
    let mut i = 0usize;
    while i < table.len() {
        let desc = unsafe { &*table.as_ptr().add(i) };
        if let Some(name) = desc.name {
            if unsafe {
                RegQueryValueExW(
                    hkey,
                    name.as_ptr(),
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            } == 0
            {
                *count += 1;
                if capacity < *count || buffer.is_null() {
                    *err = ERROR_MORE_DATA;
                } else {
                    unsafe { *buffer.add((*count - 1) as usize) = desc.key };
                }
            }
        }
        i += 1;
    }
}

unsafe fn query_class_property(hkey: *mut c_void, prop: &mut Property) -> u32 {
    let table = unsafe { get_class_properties() };
    let mut i = 0usize;
    while i < table.len() {
        let desc = unsafe { &*table.as_ptr().add(i) };
        if unsafe { key_eq(&desc.key, &prop.key) } {
            return match desc.name {
                None => unsafe { query_property(hkey, w!("Properties\\"), desc.prop_type, prop) },
                Some(n) => unsafe { query_named_property(hkey, n.as_ptr(), desc.prop_type, prop) },
            };
        }
        i += 1;
    }
    if unsafe { fmtid_eq(&DEVPKEY_DeviceClass_UpperFilters.fmtid, &prop.key.fmtid) } {
        return ERROR_UNKNOWN_PROPERTY;
    }
    unsafe { query_property(hkey, w!("Properties\\"), DEVPROP_TYPE_EMPTY, prop) }
}

unsafe fn get_class_property(class: &Guid, prop: &mut Property) -> u32 {
    let mut path = [0u16; 39];
    fmt_guid(class, &mut path, false);
    let mut hkey: *mut c_void = ptr::null_mut();
    let mut err = unsafe { open_class_key(HKEY_LOCAL_MACHINE, path.as_ptr(), KEY_QUERY_VALUE, true, &mut hkey) };
    if err == ERROR_SUCCESS {
        err = unsafe { query_class_property(hkey, prop) };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
    }
    if err != ERROR_SUCCESS && err != ERROR_MORE_DATA {
        unsafe { *prop.size = 0 };
    }
    err
}

unsafe fn get_class_property_keys(class: &Guid, buffer: *mut DevPropKey, size: *mut u32) -> u32 {
    let mut path = [0u16; 39];
    fmt_guid(class, &mut path, false);
    let mut hkey: *mut c_void = ptr::null_mut();
    let err = unsafe { open_class_key(HKEY_LOCAL_MACHINE, path.as_ptr(), KEY_READ, true, &mut hkey) };
    if err != ERROR_SUCCESS {
        return err;
    }
    let capacity = unsafe { *size };
    let mut count = 0u32;
    let mut out_err = ERROR_SUCCESS;
    unsafe {
        enum_table_present_keys(hkey, get_class_properties(), buffer, capacity, &mut count, &mut out_err);
        enum_props_subkey(hkey, w!("Properties"), buffer, capacity, &mut count, &mut out_err);
        *size = count;
        let _ = RegCloseKey(hkey);
    }
    out_err
}

// --- Device interface & object enumeration ---

#[repr(C)]
pub(crate) struct DeviceInterface {
    pub class_guid: Guid,
    pub class: [u16; 39],
    pub name: [u16; MAX_PATH],
    pub refstr: [u16; MAX_PATH],
}

pub(crate) type EnumObjectsCb =
    unsafe fn(*mut c_void, *const c_void, *const u16, u32, *mut c_void) -> u32;

/// Formats a device interface symbolic link as `\\?\<instance>#<class>[\<ref>]`,
/// matching `init_device_interface` parsing and Wine's `cfgmgr32` tests.
pub(crate) fn format_interface_symlink(
    instance: &[u16],
    class: &[u16],
    refstr: &[u16],
    out: &mut [u16],
) -> usize {
    fn trimmed_len(s: &[u16]) -> usize {
        let mut n = 0usize;
        let p = s.as_ptr();
        while n < s.len() && unsafe { *p.add(n) } != 0 {
            n += 1;
        }
        n
    }
    if out.is_empty() {
        return 0;
    }
    let dst = out.as_mut_ptr();
    let cap = out.len();
    let mut pos = 0usize;
    let push_slice = |dst: *mut u16, pos: &mut usize, s: *const u16, n: usize| {
        let mut i = 0usize;
        while i < n && *pos + 1 < cap {
            unsafe { *dst.add(*pos) = *s.add(i) };
            *pos += 1;
            i += 1;
        }
    };
    let push_ch = |dst: *mut u16, pos: &mut usize, ch: u16| {
        if *pos + 1 < cap {
            unsafe { *dst.add(*pos) = ch };
            *pos += 1;
        }
    };

    let prefix = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
    push_slice(dst, &mut pos, prefix.as_ptr(), prefix.len());
    let inst_n = trimmed_len(instance);
    push_slice(dst, &mut pos, instance.as_ptr(), inst_n);
    push_ch(dst, &mut pos, b'#' as u16);
    let cls_n = trimmed_len(class);
    push_slice(dst, &mut pos, class.as_ptr(), cls_n);
    let mut ref_ptr = refstr.as_ptr();
    let mut ref_n = trimmed_len(refstr);
    if ref_n > 0 && unsafe { *ref_ptr } == b'#' as u16 {
        ref_ptr = unsafe { ref_ptr.add(1) };
        ref_n -= 1;
    }
    if ref_n > 0 {
        push_ch(dst, &mut pos, b'\\' as u16);
        push_slice(dst, &mut pos, ref_ptr, ref_n);
    }
    unsafe { *dst.add(pos) = 0 };
    pos
}

unsafe fn enum_objects_size_w(
    _hkey: *mut c_void,
    _obj: *const c_void,
    _path: *const u16,
    path_len: u32,
    context: *mut c_void,
) -> u32 {
    let total = context as *mut u32;
    unsafe { *total = (*total).wrapping_add(path_len) };
    ERROR_SUCCESS
}

unsafe fn enum_objects_size(
    _hkey: *mut c_void,
    _obj: *const c_void,
    path: *const u16,
    path_len: u32,
    context: *mut c_void,
) -> u32 {
    let total = context as *mut u32;
    let added = unsafe {
        WideCharToMultiByte(
            CP_ACP,
            0,
            path,
            path_len as i32,
            ptr::null_mut(),
            0,
            ptr::null(),
            ptr::null_mut(),
        )
    };
    if added > 0 {
        unsafe { *total = (*total).wrapping_add(added as u32) };
    }
    ERROR_SUCCESS
}

struct EnumObjectsAppendParams {
    buffer: *mut u16,
    len: usize,
    used: usize,
}

unsafe fn enum_objects_append(
    _hkey: *mut c_void,
    _obj: *const c_void,
    path: *const u16,
    path_len: u32,
    context: *mut c_void,
) -> u32 {
    let params = unsafe { &mut *(context as *mut EnumObjectsAppendParams) };
    let buf_slice = unsafe { core::slice::from_raw_parts_mut(params.buffer, params.len) };
    let entry_slice = unsafe { core::slice::from_raw_parts(path, path_len as usize) };
    if append_multi_sz_entry(buf_slice, &mut params.used, entry_slice) {
        ERROR_SUCCESS
    } else {
        ERROR_MORE_DATA
    }
}

pub(crate) unsafe fn init_device_interface(iface: *mut DeviceInterface, name: *const u16) -> u32 {
    if unsafe { wcsncmp(name, w!("\\\\?\\"), 4) } != 0 {
        return ERROR_FILE_NOT_FOUND;
    }
    let name_ptr = unsafe { (*iface).name.as_mut_ptr() };
    let mut pos = unsafe { wcscpy_bounded(name_ptr, MAX_PATH, w!("##?#")) };
    pos = unsafe { wcs_append(name_ptr, MAX_PATH, pos, name.add(4)) };

    let slash = unsafe { wcschr(name_ptr, b'\\' as u16) } as *mut u16;
    let tail = if !slash.is_null() {
        unsafe {
            *slash = 0;
            slash.add(1)
        }
    } else {
        unsafe { name_ptr.add(pos) }
    };

    let ref_ptr = unsafe { (*iface).refstr.as_mut_ptr() };
    let rpos = unsafe { wcscpy_bounded(ref_ptr, MAX_PATH, w!("#")) };
    unsafe {
        let _ = wcs_append(ref_ptr, MAX_PATH, rpos, tail);
    }

    let hash = unsafe { wcsrchr(name_ptr, b'#' as u16) };
    if hash.is_null() {
        return ERROR_FILE_NOT_FOUND;
    }
    let class_ptr = unsafe { (*iface).class.as_mut_ptr() };
    unsafe {
        let _ = wcscpy_bounded(class_ptr, 39, hash.add(1));
        guid_from_string(class_ptr, &mut (*iface).class_guid)
    }
}

pub(crate) unsafe fn open_device_interface_key(
    iface: *const DeviceInterface,
    access: u32,
    open: bool,
    out_hkey: *mut *mut c_void,
) -> u32 {
    let Some(buf) = HeapBuf::alloc_zero(MAX_PATH * 2) else {
        return ERROR_OUTOFMEMORY;
    };
    let path = buf.as_mut_ptr::<u16>();
    let mut pos = unsafe { wcscpy_bounded(path, MAX_PATH, (*iface).class.as_ptr()) };
    pos = unsafe { wcs_append(path, MAX_PATH, pos, w!("\\")) };
    unsafe {
        let _ = wcs_append(path, MAX_PATH, pos, (*iface).name.as_ptr());
        open_device_classes_key(HKEY_LOCAL_MACHINE, path, access, open, out_hkey)
    }
}

unsafe fn device_interface_enabled(hkey: *mut c_void, iface: *const DeviceInterface) -> i8 {
    let Some(buf) = HeapBuf::alloc_zero(MAX_PATH * 2) else {
        return DEVPROP_FALSE;
    };
    let control = buf.as_mut_ptr::<u16>();
    let pos = unsafe { wcscpy_bounded(control, MAX_PATH, (*iface).refstr.as_ptr()) };
    unsafe {
        let _ = wcs_append(control, MAX_PATH, pos, w!("\\Control"));
    }
    let mut linked = 0u32;
    let mut linked_size = size_of::<u32>() as u32;
    if unsafe {
        RegGetValueW(
            hkey,
            control,
            w!("Linked"),
            RRF_RT_DWORD,
            ptr::null_mut(),
            &mut linked as *mut u32 as *mut c_void,
            &mut linked_size,
        )
    } != 0
    {
        return DEVPROP_FALSE;
    }
    if linked != 0 { DEVPROP_TRUE } else { DEVPROP_FALSE }
}

unsafe fn enum_class_device_interfaces(
    root: *mut c_void,
    iface: *mut DeviceInterface,
    instance_id: *const u16,
    all: bool,
    callback: EnumObjectsCb,
    context: *mut c_void,
) -> u32 {
    let Some(scratch) = HeapBuf::alloc_zero(MAX_PATH * 2 * 2) else {
        return ERROR_OUTOFMEMORY;
    };
    let instance = scratch.as_mut_ptr::<u16>();
    let path = unsafe { instance.add(MAX_PATH) };
    let mut i = 0u32;

    loop {
        let enum_err =
            unsafe { RegEnumKeyW(root, i, (*iface).name.as_mut_ptr(), MAX_PATH as u32) as u32 };
        if enum_err == ERROR_NO_MORE_ITEMS {
            return ERROR_SUCCESS;
        }
        if enum_err != ERROR_SUCCESS {
            return enum_err;
        }
        let mut iface_key: *mut c_void = ptr::null_mut();
        let open_err = unsafe { open_key(root, (*iface).name.as_ptr(), KEY_READ, true, &mut iface_key) };
        if open_err != ERROR_SUCCESS {
            i += 1;
            continue;
        }
        unsafe { ptr::write_bytes(instance, 0, MAX_PATH) };
        let mut val_len = ((MAX_PATH - 1) * 2) as u32;
        let qerr = unsafe {
            RegQueryValueExW(
                iface_key,
                w!("DeviceInstance"),
                ptr::null(),
                ptr::null_mut(),
                instance as *mut u8,
                &mut val_len,
            ) as u32
        };
        if qerr == ERROR_SUCCESS
            && (instance_id.is_null() || unsafe { wcsicmp_ascii(instance_id, instance) } == 0)
        {
            unsafe { *instance.add(MAX_PATH - 1) = 0 };
            let mut tmp = unsafe { wcschr(instance, b'\\' as u16) } as *mut u16;
            while !tmp.is_null() {
                unsafe {
                    *tmp = b'#' as u16;
                    tmp = wcschr(tmp, b'\\' as u16) as *mut u16;
                }
            }
            let mut j = 0u32;
            loop {
                let ref_err = unsafe {
                    RegEnumKeyW(iface_key, j, (*iface).refstr.as_mut_ptr(), MAX_PATH as u32) as u32
                };
                if ref_err == ERROR_NO_MORE_ITEMS {
                    break;
                }
                if ref_err != ERROR_SUCCESS {
                    j += 1;
                    continue;
                }
                let inst_slice = unsafe { core::slice::from_raw_parts(instance, MAX_PATH) };
                let cls_slice = unsafe { core::slice::from_raw_parts((*iface).class.as_ptr(), 39) };
                let ref_slice =
                    unsafe { core::slice::from_raw_parts((*iface).refstr.as_ptr(), MAX_PATH) };
                let path_slice = unsafe { core::slice::from_raw_parts_mut(path, MAX_PATH) };
                let pos = format_interface_symlink(inst_slice, cls_slice, ref_slice, path_slice);
                if all || unsafe { device_interface_enabled(iface_key, iface) } != DEVPROP_FALSE {
                    let cb_err = unsafe {
                        callback(
                            iface_key,
                            iface as *const c_void,
                            path,
                            (pos + 1) as u32,
                            context,
                        )
                    };
                    if cb_err != ERROR_SUCCESS {
                        unsafe {
                            let _ = RegCloseKey(iface_key);
                        }
                        return cb_err;
                    }
                }
                j += 1;
            }
        }
        unsafe {
            let _ = RegCloseKey(iface_key);
        }
        i += 1;
    }
}

pub(crate) unsafe fn enum_device_interfaces(
    all: bool,
    callback: EnumObjectsCb,
    context: *mut c_void,
) -> u32 {
    let root = unsafe {
        cache_root_key(
            HKEY_LOCAL_MACHINE,
            w!("System\\CurrentControlSet\\Control\\DeviceClasses\\"),
            ptr::null_mut(),
        )
    };
    if root == INVALID_HKEY {
        return ERROR_FILE_NOT_FOUND;
    }
    let Some(iface_buf) = HeapBuf::alloc_zero(size_of::<DeviceInterface>()) else {
        return ERROR_OUTOFMEMORY;
    };
    let iface = iface_buf.as_mut_ptr::<DeviceInterface>();
    let mut i = 0u32;
    loop {
        let enum_err = unsafe { RegEnumKeyW(root, i, (*iface).class.as_mut_ptr(), 39) as u32 };
        if enum_err == ERROR_NO_MORE_ITEMS {
            return ERROR_SUCCESS;
        }
        if enum_err != ERROR_SUCCESS {
            return enum_err;
        }
        if unsafe { guid_from_string((*iface).class.as_ptr(), &mut (*iface).class_guid) }
            != ERROR_SUCCESS
        {
            i += 1;
            continue;
        }
        let mut class_key: *mut c_void = ptr::null_mut();
        if unsafe { open_key(root, (*iface).class.as_ptr(), KEY_READ, true, &mut class_key) }
            != ERROR_SUCCESS
        {
            i += 1;
            continue;
        }
        let err = unsafe {
            enum_class_device_interfaces(class_key, iface, ptr::null(), all, callback, context)
        };
        unsafe {
            let _ = RegCloseKey(class_key);
        }
        if err != ERROR_SUCCESS {
            return err;
        }
        i += 1;
    }
}

unsafe fn enum_device_interface_list(
    class: &Guid,
    mut instance_id: *const u16,
    all: bool,
    callback: EnumObjectsCb,
    context: *mut c_void,
) -> u32 {
    if !instance_id.is_null() && unsafe { *instance_id } == 0 {
        instance_id = ptr::null();
    }
    let Some(iface_buf) = HeapBuf::alloc_zero(size_of::<DeviceInterface>()) else {
        return ERROR_OUTOFMEMORY;
    };
    let iface = iface_buf.as_mut_ptr::<DeviceInterface>();
    unsafe { fmt_guid(class, &mut (*iface).class, false) };
    let mut class_key: *mut c_void = ptr::null_mut();
    let err = unsafe { open_device_classes_key(HKEY_LOCAL_MACHINE, (*iface).class.as_ptr(), KEY_READ, true, &mut class_key) };
    if err != ERROR_SUCCESS {
        return err;
    }
    let err = unsafe { enum_class_device_interfaces(class_key, iface, instance_id, all, callback, context) };
    unsafe {
        let _ = RegCloseKey(class_key);
    }
    if err == ERROR_SUCCESS {
        let _ = unsafe { callback(ptr::null_mut(), ptr::null(), w!(""), 1, context) };
    }
    err
}

pub(crate) unsafe fn query_device_interface_property(
    hkey: *mut c_void,
    iface: *const DeviceInterface,
    prop: &mut Property,
) -> u32 {
    unsafe {
        if key_eq(&DEVPKEY_DeviceInterface_Enabled, &prop.key) {
            return return_property_bool(prop, device_interface_enabled(hkey, iface));
        }
        if key_eq(&DEVPKEY_Device_InstanceId, &prop.key) {
            return query_named_property(hkey, w!("DeviceInstance"), DEVPROP_TYPE_STRING, prop);
        }
        if key_eq(&DEVPKEY_DeviceInterface_ClassGuid, &prop.key) {
            return return_property(
                prop,
                DEVPROP_TYPE_GUID,
                &(*iface).class_guid as *const Guid as *const u8,
                size_of::<Guid>() as u32,
            );
        }
    }
    let Some(buf) = HeapBuf::alloc_zero(MAX_PATH * 2) else {
        return ERROR_OUTOFMEMORY;
    };
    let prefix = buf.as_mut_ptr::<u16>();
    let pos = unsafe { wcscpy_bounded(prefix, MAX_PATH, (*iface).refstr.as_ptr()) };
    unsafe {
        let _ = wcs_append(prefix, MAX_PATH, pos, w!("\\Properties\\"));
    }
    let table = unsafe { get_device_interface_properties() };
    let mut i = 0usize;
    while i < table.len() {
        let desc = unsafe { &*table.as_ptr().add(i) };
        if unsafe { key_eq(&desc.key, &prop.key) } {
            return match desc.name {
                None => unsafe { query_property(hkey, prefix, desc.prop_type, prop) },
                Some(n) => unsafe { query_named_property(hkey, n.as_ptr(), desc.prop_type, prop) },
            };
        }
        i += 1;
    }
    unsafe { query_property(hkey, prefix, DEVPROP_TYPE_EMPTY, prop) }
}

unsafe fn get_device_interface_property(iface: *const DeviceInterface, prop: &mut Property) -> u32 {
    let mut hkey: *mut c_void = ptr::null_mut();
    let mut err = unsafe { open_device_interface_key(iface, KEY_QUERY_VALUE, true, &mut hkey) };
    if err == ERROR_SUCCESS {
        err = unsafe { query_device_interface_property(hkey, iface, prop) };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
    }
    if err != ERROR_SUCCESS && err != ERROR_MORE_DATA {
        unsafe { *prop.size = 0 };
    }
    err
}

pub(crate) unsafe fn copy_device_interface_property_keys_raw(
    hkey: *mut c_void,
    iface: *const DeviceInterface,
    buffer: *mut DevPropKey,
    size: *mut u32,
) -> u32 {
    let capacity = unsafe { *size };
    let mut count = 0u32;
    let mut err = ERROR_SUCCESS;

    let builtins = [
        DEVPKEY_DeviceInterface_Enabled,
        DEVPKEY_Device_InstanceId,
        DEVPKEY_DeviceInterface_ClassGuid,
    ];
    let mut b = 0usize;
    while b < builtins.len() {
        count += 1;
        if capacity < count || buffer.is_null() {
            err = ERROR_MORE_DATA;
        } else {
            unsafe { *buffer.add((count - 1) as usize) = *builtins.as_ptr().add(b) };
        }
        b += 1;
    }

    unsafe {
        enum_table_present_keys(
            hkey,
            get_device_interface_properties(),
            buffer,
            capacity,
            &mut count,
            &mut err,
        );
    }

    if let Some(buf) = HeapBuf::alloc_zero(MAX_PATH * 2) {
        let path = buf.as_mut_ptr::<u16>();
        let pos = unsafe { wcscpy_bounded(path, MAX_PATH, (*iface).refstr.as_ptr()) };
        unsafe {
            let _ = wcs_append(path, MAX_PATH, pos, w!("\\Properties"));
            enum_props_subkey(hkey, path, buffer, capacity, &mut count, &mut err);
        }
    }
    unsafe { *size = count };
    err
}

unsafe fn get_device_interface_property_keys(
    iface: *const DeviceInterface,
    buffer: *mut DevPropKey,
    size: *mut u32,
) -> u32 {
    let mut hkey: *mut c_void = ptr::null_mut();
    let err = unsafe { open_device_interface_key(iface, KEY_READ, true, &mut hkey) };
    if err != ERROR_SUCCESS {
        return err;
    }
    let out = unsafe { copy_device_interface_property_keys_raw(hkey, iface, buffer, size) };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    out
}

// --- Device tree & devnode table ---

#[repr(C)]
#[derive(Clone, Copy)]
struct Device {
    enumerator: [u16; MAX_PATH],
    device: [u16; MAX_PATH],
    instance: [u16; MAX_PATH],
}

unsafe fn init_device(dev: *mut Device, name: *const u16) -> u32 {
    unsafe {
        (*dev).enumerator[0] = 0;
        (*dev).device[0] = 0;
        (*dev).instance[0] = 0;
        let _ = wcscpy_bounded((*dev).enumerator.as_mut_ptr(), MAX_PATH, name);
        let sep1 = wcschr((*dev).enumerator.as_ptr(), b'\\' as u16) as *mut u16;
        if sep1.is_null() {
            return ERROR_INVALID_DATA;
        }
        *sep1 = 0;
        let _ = wcscpy_bounded((*dev).device.as_mut_ptr(), MAX_PATH, sep1.add(1));
        let sep2 = wcschr((*dev).device.as_ptr(), b'\\' as u16) as *mut u16;
        if !sep2.is_null() {
            *sep2 = 0;
            let _ = wcscpy_bounded((*dev).instance.as_mut_ptr(), MAX_PATH, sep2.add(1));
        }
    }
    ERROR_SUCCESS
}

unsafe fn format_device_path(dev: *const Device, out: *mut u16, cap: usize) -> usize {
    let mut pos = unsafe { wcscpy_bounded(out, cap, (*dev).enumerator.as_ptr()) };
    if unsafe { (*dev).device[0] } != 0 {
        pos = unsafe { wcs_append(out, cap, pos, w!("\\")) };
        pos = unsafe { wcs_append(out, cap, pos, (*dev).device.as_ptr()) };
    }
    if unsafe { (*dev).instance[0] } != 0 {
        pos = unsafe { wcs_append(out, cap, pos, w!("\\")) };
        pos = unsafe { wcs_append(out, cap, pos, (*dev).instance.as_ptr()) };
    }
    pos
}

unsafe fn open_device_key(
    root: *mut c_void,
    dev: *const Device,
    access: u32,
    open: bool,
    out_hkey: *mut *mut c_void,
) -> u32 {
    let Some(buf) = HeapBuf::alloc_zero(MAX_PATH * 2) else {
        return ERROR_OUTOFMEMORY;
    };
    let path = buf.as_mut_ptr::<u16>();
    unsafe {
        let _ = format_device_path(dev, path, MAX_PATH);
        open_enum_key(root, path, access, open, out_hkey)
    }
}

unsafe fn query_device_property(hkey: *mut c_void, dev: *const Device, prop: &mut Property) -> u32 {
    if unsafe { key_eq(&DEVPKEY_Device_InstanceId, &prop.key) } {
        let Some(path_buf) = HeapBuf::alloc_zero(MAX_PATH * 2) else {
            return ERROR_OUTOFMEMORY;
        };
        let path = path_buf.as_mut_ptr::<u16>();
        let _ = unsafe { format_device_path(dev, path, MAX_PATH) };
        return unsafe { return_property_string(prop, path) };
    }
    let table = unsafe { get_device_properties() };
    let mut i = 0usize;
    while i < table.len() {
        let desc = unsafe { &*table.as_ptr().add(i) };
        if unsafe { key_eq(&desc.key, &prop.key) } {
            return match desc.name {
                None => unsafe { query_property(hkey, w!("Properties\\"), desc.prop_type, prop) },
                Some(n) => unsafe { query_named_property(hkey, n.as_ptr(), desc.prop_type, prop) },
            };
        }
        i += 1;
    }
    if unsafe { fmtid_eq(&DEVPKEY_Device_DeviceDesc.fmtid, &prop.key.fmtid) } {
        return ERROR_UNKNOWN_PROPERTY;
    }
    unsafe { query_property(hkey, w!("Properties\\"), DEVPROP_TYPE_EMPTY, prop) }
}

unsafe fn get_device_property(root: *mut c_void, dev: *const Device, prop: &mut Property) -> u32 {
    let mut hkey: *mut c_void = ptr::null_mut();
    let mut err = unsafe { open_device_key(root, dev, KEY_QUERY_VALUE, true, &mut hkey) };
    if err == ERROR_SUCCESS {
        err = unsafe { query_device_property(hkey, dev, prop) };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
    }
    if err != ERROR_SUCCESS && err != ERROR_MORE_DATA {
        unsafe { *prop.size = 0 };
    }
    err
}

unsafe fn get_device_property_keys(
    root: *mut c_void,
    dev: *const Device,
    buffer: *mut DevPropKey,
    size: *mut u32,
) -> u32 {
    let mut hkey: *mut c_void = ptr::null_mut();
    let err = unsafe { open_device_key(root, dev, KEY_QUERY_VALUE, true, &mut hkey) };
    if err != ERROR_SUCCESS {
        return err;
    }
    let capacity = unsafe { *size };
    let mut count = 1u32;
    let mut out_err = ERROR_SUCCESS;
    if capacity < count || buffer.is_null() {
        out_err = ERROR_MORE_DATA;
    } else {
        unsafe { *buffer = DEVPKEY_Device_InstanceId };
    }
    unsafe {
        enum_table_present_keys(hkey, get_device_properties(), buffer, capacity, &mut count, &mut out_err);
        enum_props_subkey(hkey, w!("Properties"), buffer, capacity, &mut count, &mut out_err);
        *size = count;
        let _ = RegCloseKey(hkey);
    }
    out_err
}

unsafe fn get_device_strings(
    instance_id: *const u16,
    key: &DevPropKey,
    size: *mut u32,
    buffer: *mut u16,
) -> u32 {
    let instance = if !instance_id.is_null() && unsafe { *instance_id } != 0 {
        instance_id
    } else {
        w!("HTREE\\ROOT\\0")
    };
    let Some(dev_buf) = HeapBuf::alloc_zero(size_of::<Device>()) else {
        return ERROR_OUTOFMEMORY;
    };
    let dev = dev_buf.as_mut_ptr::<Device>();
    let err = unsafe { init_device(dev, instance) };
    if err != ERROR_SUCCESS {
        return err;
    }
    let mut prop_type = 0u32;
    let mut prop = Property::zero();
    let err = unsafe { init_property(&mut prop, key, &mut prop_type, buffer as *mut c_void, size, true) };
    if err != ERROR_SUCCESS {
        return err;
    }
    unsafe { get_device_property(HKEY_LOCAL_MACHINE, dev, &mut prop) }
}

unsafe fn matches_device_property(
    hkey: *mut c_void,
    dev: *const Device,
    key: *const DevPropKey,
    value: *const u16,
) -> u32 {
    if key.is_null() {
        return ERROR_SUCCESS;
    }
    let Some(buf) = HeapBuf::alloc_zero(MAX_PATH * 2) else {
        return ERROR_OUTOFMEMORY;
    };
    let mut size = (MAX_PATH * 2) as u32;
    let mut prop_type = 0u32;
    let mut prop = Property::zero();
    let err = unsafe {
        init_property(&mut prop, key, &mut prop_type, buf.as_mut_ptr::<c_void>(), &mut size, false)
    };
    if err != ERROR_SUCCESS {
        return err;
    }
    let err = unsafe { query_device_property(hkey, dev, &mut prop) };
    if err != ERROR_SUCCESS {
        return if err == ERROR_FILE_NOT_FOUND || err == ERROR_NOT_FOUND {
            ERROR_NO_MATCH
        } else {
            err
        };
    }
    if unsafe { wcsicmp_ascii(buf.as_mut_ptr::<u16>(), value) } != 0 {
        ERROR_NO_MATCH
    } else {
        ERROR_SUCCESS
    }
}

unsafe fn enum_device_instances(
    root: *mut c_void,
    dev: *mut Device,
    key: *const DevPropKey,
    value: *const u16,
    callback: EnumObjectsCb,
    context: *mut c_void,
) -> u32 {
    let Some(path_buf) = HeapBuf::alloc_zero(MAX_PATH * 2) else {
        return ERROR_OUTOFMEMORY;
    };
    let path = path_buf.as_mut_ptr::<u16>();
    let mut err = ERROR_SUCCESS;
    let mut i = 0u32;
    while err == ERROR_SUCCESS {
        err = unsafe { RegEnumKeyW(root, i, (*dev).instance.as_mut_ptr(), MAX_PATH as u32) as u32 };
        if err != ERROR_SUCCESS {
            break;
        }
        let mut hkey: *mut c_void = ptr::null_mut();
        err = unsafe { open_key(root, (*dev).instance.as_ptr(), KEY_READ, true, &mut hkey) };
        if err != ERROR_SUCCESS {
            break;
        }
        err = unsafe { matches_device_property(hkey, dev, key, value) };
        if err == ERROR_NO_MATCH {
            err = ERROR_SUCCESS;
        } else if err == ERROR_SUCCESS {
            let len = unsafe { format_device_path(dev, path, MAX_PATH) };
            err = unsafe { callback(hkey, dev as *const c_void, path, (len + 1) as u32, context) };
        }
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        i += 1;
    }
    if err == ERROR_NO_MORE_ITEMS {
        ERROR_SUCCESS
    } else {
        err
    }
}

unsafe fn enum_enumerator_devices(
    root: *mut c_void,
    dev: *mut Device,
    device_filter: *const u16,
    key: *const DevPropKey,
    value: *const u16,
    callback: EnumObjectsCb,
    context: *mut c_void,
) -> u32 {
    let mut err = ERROR_SUCCESS;
    let mut i = 0u32;
    while err == ERROR_SUCCESS {
        err = unsafe { RegEnumKeyW(root, i, (*dev).device.as_mut_ptr(), MAX_PATH as u32) as u32 };
        if err != ERROR_SUCCESS {
            break;
        }
        if !device_filter.is_null() && unsafe { wcsicmp_ascii((*dev).device.as_ptr(), device_filter) } != 0 {
            i += 1;
            continue;
        }
        let mut hkey: *mut c_void = ptr::null_mut();
        err = unsafe { open_key(root, (*dev).device.as_ptr(), KEY_READ, true, &mut hkey) };
        if err != ERROR_SUCCESS {
            break;
        }
        err = unsafe { enum_device_instances(hkey, dev, key, value, callback, context) };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        i += 1;
    }
    if err == ERROR_NO_MORE_ITEMS {
        ERROR_SUCCESS
    } else {
        err
    }
}

unsafe fn enum_devices(
    filter: *const u16,
    key: *const DevPropKey,
    value: *const u16,
    callback: EnumObjectsCb,
    context: *mut c_void,
) -> u32 {
    if !key.is_null() && value.is_null() {
        return ERROR_INVALID_USER_BUFFER;
    }
    let Some(scratch) = HeapBuf::alloc_zero(MAX_PATH * 2 + size_of::<Device>()) else {
        return ERROR_OUTOFMEMORY;
    };
    let enumerator = scratch.as_mut_ptr::<u16>();
    let dev = unsafe { enumerator.add(MAX_PATH) as *mut Device };
    let mut device_filter: *const u16 = ptr::null();
    if !filter.is_null() {
        if unsafe { *filter } == 0 {
            return ERROR_NO_MORE_ITEMS;
        }
        unsafe {
            let _ = wcscpy_bounded(enumerator, MAX_PATH, filter);
            let sep = wcschr(enumerator, b'\\' as u16) as *mut u16;
            if !sep.is_null() {
                *sep = 0;
                device_filter = sep.add(1);
                if !wcschr(device_filter, b'\\' as u16).is_null() {
                    return ERROR_NO_MORE_ITEMS;
                }
            }
        }
    }

    let root = unsafe { cache_root_key(HKEY_LOCAL_MACHINE, w!("System\\CurrentControlSet\\Enum\\"), ptr::null_mut()) };
    if root == INVALID_HKEY {
        return ERROR_FILE_NOT_FOUND;
    }

    let mut err = ERROR_SUCCESS;
    let mut i = 0u32;
    while err == ERROR_SUCCESS {
        err = unsafe { RegEnumKeyW(root, i, (*dev).enumerator.as_mut_ptr(), MAX_PATH as u32) as u32 };
        if err != ERROR_SUCCESS {
            break;
        }
        if !filter.is_null() && unsafe { wcsicmp_ascii((*dev).enumerator.as_ptr(), enumerator) } != 0 {
            i += 1;
            continue;
        }
        let mut hkey: *mut c_void = ptr::null_mut();
        err = unsafe { open_key(root, (*dev).enumerator.as_ptr(), KEY_READ, true, &mut hkey) };
        if err != ERROR_SUCCESS {
            break;
        }
        err = unsafe { enum_enumerator_devices(hkey, dev, device_filter, key, value, callback, context) };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        i += 1;
    }
    if err == ERROR_NO_MORE_ITEMS {
        err = ERROR_SUCCESS;
    }
    if err == ERROR_SUCCESS {
        let _ = unsafe { callback(ptr::null_mut(), ptr::null(), w!(""), 1, context) };
    }
    err
}

struct DevNodeTable {
    ptr: *mut Device,
    count: u32,
    capacity: u32,
}

static DEVNODE_LOCK: SpinLock = SpinLock::new();
static mut DEVNODES: DevNodeTable = DevNodeTable {
    ptr: ptr::null_mut(),
    count: 0,
    capacity: 0,
};

unsafe fn devnodes_lookup(table: &DevNodeTable, dev: *const Device) -> u32 {
    let mut i = 0u32;
    while i < table.count {
        let cur = unsafe { table.ptr.add(i as usize) };
        if unsafe {
            wcsicmp_ascii((*cur).enumerator.as_ptr(), (*dev).enumerator.as_ptr()) == 0
                && wcsicmp_ascii((*cur).device.as_ptr(), (*dev).device.as_ptr()) == 0
                && wcsicmp_ascii((*cur).instance.as_ptr(), (*dev).instance.as_ptr()) == 0
        } {
            return i + 1;
        }
        i += 1;
    }
    0
}

unsafe fn devnodes_append(table: &mut DevNodeTable, dev: *const Device, node: *mut u32) -> u32 {
    if table.count == table.capacity {
        let grown = table.capacity.saturating_mul(3) / 2;
        let new_cap = if grown < 256 { 256 } else { grown };
        if new_cap <= table.capacity {
            return ERROR_OUTOFMEMORY;
        }
        let Some(bytes) = (new_cap as usize).checked_mul(size_of::<Device>()) else {
            return ERROR_OUTOFMEMORY;
        };
        let tmp = unsafe { heap_realloc_zero(table.ptr as *mut c_void, bytes) } as *mut Device;
        if tmp.is_null() {
            return ERROR_OUTOFMEMORY;
        }
        table.ptr = tmp;
        table.capacity = new_cap;
    }
    unsafe {
        ptr::copy_nonoverlapping(dev, table.ptr.add(table.count as usize), 1);
        table.count += 1;
        *node = table.count;
    }
    ERROR_SUCCESS
}

unsafe fn devnode_get_device(node: u32, out_dev: *mut Device) -> u32 {
    let _g = DEVNODE_LOCK.lock();
    let table = unsafe { &*ptr::addr_of!(DEVNODES) };
    if node == 0 || node > table.count {
        return ERROR_INVALID_DATA;
    }
    unsafe { ptr::copy_nonoverlapping(table.ptr.add((node - 1) as usize), out_dev, 1) };
    ERROR_SUCCESS
}

fn map_error(err: u32) -> u32 {
    match err {
        ERROR_INVALID_PARAMETER => CR_FAILURE,
        ERROR_INVALID_USER_BUFFER => CR_INVALID_POINTER,
        ERROR_FILE_NOT_FOUND => CR_NO_SUCH_REGISTRY_KEY,
        ERROR_MORE_DATA => CR_BUFFER_SMALL,
        ERROR_NO_MORE_ITEMS | ERROR_NOT_FOUND => CR_NO_SUCH_VALUE,
        ERROR_SUCCESS => CR_SUCCESS,
        ERROR_UNKNOWN_PROPERTY => CR_INVALID_PROPERTY,
        _ => CR_FAILURE,
    }
}

fn map_error_node(err: u32) -> u32 {
    match err {
        ERROR_INVALID_DATA => CR_INVALID_DEVNODE,
        ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => CR_NO_SUCH_DEVNODE,
        _ => map_error(err),
    }
}

unsafe fn ansi_to_wide_buf(src: *const u8, dst: *mut u16, cap: usize) {
    if !src.is_null() && cap > 0 {
        unsafe {
            let _ = MultiByteToWideChar(CP_ACP, 0, src, -1, dst, cap as i32);
        }
    }
}

// --- Exported functions ---

#[unsafe(no_mangle)]
pub extern "system" fn CM_MapCrToWin32Err(code: u32, default_error: u32) -> u32 {
    map_cr_to_win32_err_or(code, default_error)
}

#[unsafe(no_mangle)]
pub extern "system" fn CM_Connect_MachineW(_name: *const u16, _machine: *mut *mut c_void) -> u32 {
    CR_ACCESS_DENIED
}

#[unsafe(no_mangle)]
pub extern "system" fn CM_Connect_MachineA(_name: *const u8, _machine: *mut *mut c_void) -> u32 {
    CR_ACCESS_DENIED
}

#[unsafe(no_mangle)]
pub extern "system" fn CM_Disconnect_Machine(_machine: *mut c_void) -> u32 {
    CR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Enumerate_Classes_Ex(
    index: u32,
    class: *mut Guid,
    flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if class.is_null() {
        return CR_INVALID_POINTER;
    }
    if (flags & !CM_ENUMERATE_CLASSES_BITS) != 0 {
        return CR_INVALID_FLAG;
    }
    let prefix = if flags == CM_ENUMERATE_CLASSES_INSTALLER {
        w!("System\\CurrentControlSet\\Control\\Class\\")
    } else {
        w!("System\\CurrentControlSet\\Control\\DeviceClasses\\")
    };
    let root = unsafe { cache_root_key(HKEY_LOCAL_MACHINE, prefix, ptr::null_mut()) };
    if root == INVALID_HKEY {
        return CR_NO_SUCH_REGISTRY_KEY;
    }
    let mut buf = [0u16; 39];
    let err = unsafe { RegEnumKeyW(root, index, buf.as_mut_ptr(), 39) as u32 };
    if err != ERROR_SUCCESS {
        return map_error(err);
    }
    map_error(unsafe { guid_from_string(buf.as_ptr(), class) })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Enumerate_Classes(
    index: u32,
    class: *mut Guid,
    flags: u32,
) -> u32 {
    unsafe { CM_Enumerate_Classes_Ex(index, class, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Enumerate_Enumerators_ExW(
    index: u32,
    buffer: *mut u16,
    len: *mut u32,
    flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if buffer.is_null() || len.is_null() {
        return CR_INVALID_POINTER;
    }
    if unsafe { *len } == 0 {
        return CR_INVALID_DATA;
    }
    if flags != 0 {
        return CR_INVALID_FLAG;
    }
    let root = unsafe { cache_root_key(HKEY_LOCAL_MACHINE, w!("System\\CurrentControlSet\\Enum\\"), ptr::null_mut()) };
    if root == INVALID_HKEY {
        return CR_NO_SUCH_REGISTRY_KEY;
    }
    let err = unsafe {
        RegEnumKeyExW(
            root,
            index,
            buffer,
            len,
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        ) as u32
    };
    if err == ERROR_SUCCESS {
        unsafe { *len = (*len).wrapping_add(1) };
    }
    map_error(err)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Enumerate_Enumerators_ExA(
    index: u32,
    buffer_a: *mut u8,
    len_a: *mut u32,
    flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if buffer_a.is_null() || len_a.is_null() {
        return CR_INVALID_POINTER;
    }
    let max_a = unsafe { *len_a };
    if max_a == 0 {
        return CR_INVALID_DATA;
    }
    let Some(buf_w) = HeapBuf::alloc_zero(MAX_PATH * 2) else {
        return CR_OUT_OF_MEMORY;
    };
    let bw = buf_w.as_mut_ptr::<u16>();
    let mut len_w = MAX_PATH as u32;
    let ret = unsafe { CM_Enumerate_Enumerators_ExW(index, bw, &mut len_w, flags, ptr::null_mut()) };
    if ret != CR_SUCCESS {
        return ret;
    }
    let needed = unsafe {
        WideCharToMultiByte(CP_ACP, 0, bw, len_w as i32, ptr::null_mut(), 0, ptr::null(), ptr::null_mut())
    } as u32;
    unsafe { *len_a = needed };
    if needed > max_a {
        return CR_BUFFER_SMALL;
    }
    unsafe {
        let _ = WideCharToMultiByte(
            CP_ACP,
            0,
            bw,
            len_w as i32,
            buffer_a,
            max_a as i32,
            ptr::null(),
            ptr::null_mut(),
        );
    }
    CR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Enumerate_EnumeratorsW(
    index: u32,
    buffer: *mut u16,
    len: *mut u32,
    flags: u32,
) -> u32 {
    unsafe { CM_Enumerate_Enumerators_ExW(index, buffer, len, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Enumerate_EnumeratorsA(
    index: u32,
    buffer: *mut u8,
    len: *mut u32,
    flags: u32,
) -> u32 {
    unsafe { CM_Enumerate_Enumerators_ExA(index, buffer, len, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Class_Key_Name_ExW(
    guid: *mut Guid,
    name: *mut u16,
    len: *mut u32,
    _flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if guid.is_null() || len.is_null() {
        return CR_INVALID_POINTER;
    }
    let cap = unsafe { *len };
    if cap != 0 && name.is_null() {
        return CR_INVALID_POINTER;
    }
    unsafe { *len = 39 };
    if cap < 39 {
        return CR_BUFFER_SMALL;
    }
    let mut tmp = [0u16; 39];
    unsafe {
        fmt_guid(&*guid, &mut tmp, false);
        ptr::copy_nonoverlapping(tmp.as_ptr(), name, 39);
    }
    CR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Class_Key_Name_ExA(
    class: *mut Guid,
    name_a: *mut u8,
    len: *mut u32,
    flags: u32,
    machine: *mut c_void,
) -> u32 {
    let mut name_w = [0u16; 39];
    let dst_w = if name_a.is_null() {
        ptr::null_mut()
    } else {
        name_w.as_mut_ptr()
    };
    let ret = unsafe { CM_Get_Class_Key_Name_ExW(class, dst_w, len, flags, machine) };
    if ret != CR_SUCCESS {
        return ret;
    }
    if !name_a.is_null() {
        unsafe {
            let _ = WideCharToMultiByte(
                CP_ACP,
                0,
                name_w.as_ptr(),
                39,
                name_a,
                39,
                ptr::null(),
                ptr::null_mut(),
            );
        }
    }
    CR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Class_Key_NameW(
    class: *mut Guid,
    name: *mut u16,
    len: *mut u32,
    flags: u32,
) -> u32 {
    unsafe { CM_Get_Class_Key_Name_ExW(class, name, len, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Class_Key_NameA(
    class: *mut Guid,
    name: *mut u8,
    len: *mut u32,
    flags: u32,
) -> u32 {
    unsafe { CM_Get_Class_Key_Name_ExA(class, name, len, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Open_Class_Key_ExW(
    class: *mut Guid,
    name: *const u16,
    access: u32,
    disposition: u32,
    hkey: *mut *mut c_void,
    flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if !name.is_null() {
        return CR_INVALID_DATA;
    }
    if hkey.is_null() {
        return CR_INVALID_POINTER;
    }
    if (flags & !CM_OPEN_CLASS_KEY_BITS) != 0 {
        return CR_INVALID_FLAG;
    }
    let open = disposition == REG_DISPOSITION_OPEN_EXISTING;
    let mut buffer = [0u16; 39];
    if !class.is_null() {
        unsafe { fmt_guid(&*class, &mut buffer, false) };
    }
    let err = if flags == CM_OPEN_CLASS_KEY_INSTALLER {
        unsafe { open_class_key(HKEY_LOCAL_MACHINE, buffer.as_ptr(), access, open, hkey) }
    } else {
        unsafe { open_device_classes_key(HKEY_LOCAL_MACHINE, buffer.as_ptr(), access, open, hkey) }
    };
    map_error(err)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Open_Class_Key_ExA(
    class: *mut Guid,
    name_a: *const u8,
    access: u32,
    disposition: u32,
    hkey: *mut *mut c_void,
    flags: u32,
    machine: *mut c_void,
) -> u32 {
    let name_ptr = if name_a.is_null() {
        ptr::null()
    } else {
        // Wine rejects any non-null class name with CR_INVALID_DATA.
        return CR_INVALID_DATA;
    };
    unsafe { CM_Open_Class_Key_ExW(class, name_ptr, access, disposition, hkey, flags, machine) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Open_Class_KeyW(
    class: *mut Guid,
    name: *const u16,
    access: u32,
    disposition: u32,
    hkey: *mut *mut c_void,
    flags: u32,
) -> u32 {
    unsafe { CM_Open_Class_Key_ExW(class, name, access, disposition, hkey, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Open_Class_KeyA(
    class: *mut Guid,
    name: *const u8,
    access: u32,
    disposition: u32,
    hkey: *mut *mut c_void,
    flags: u32,
) -> u32 {
    unsafe { CM_Open_Class_Key_ExA(class, name, access, disposition, hkey, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Class_Registry_PropertyW(
    class: *mut Guid,
    property: u32,
    reg_type: *mut u32,
    buffer: *mut c_void,
    len: *mut u32,
    _flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if class.is_null() {
        return CR_INVALID_POINTER;
    }
    let mut prop = Property::zero();
    let err = unsafe {
        init_registry_property(
            &mut prop,
            &DEVPKEY_DeviceClass_UpperFilters,
            property,
            reg_type,
            buffer,
            len,
            false,
        )
    };
    if err != ERROR_SUCCESS {
        return map_error(err);
    }
    map_error(unsafe { get_class_property(&*class, &mut prop) })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Class_Registry_PropertyA(
    class: *mut Guid,
    property: u32,
    reg_type: *mut u32,
    buffer: *mut c_void,
    len: *mut u32,
    _flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if class.is_null() {
        return CR_INVALID_POINTER;
    }
    let mut prop = Property::zero();
    let err = unsafe {
        init_registry_property(
            &mut prop,
            &DEVPKEY_DeviceClass_UpperFilters,
            property,
            reg_type,
            buffer,
            len,
            true,
        )
    };
    if err != ERROR_SUCCESS {
        return map_error(err);
    }
    map_error(unsafe { get_class_property(&*class, &mut prop) })
}

#[unsafe(no_mangle)]
pub extern "system" fn CM_Set_Class_Registry_PropertyW(
    _class: *mut Guid,
    _property: u32,
    _buffer: *const c_void,
    _len: u32,
    _flags: u32,
    _machine: *mut c_void,
) -> u32 {
    CR_FAILURE
}

#[unsafe(no_mangle)]
pub extern "system" fn CM_Set_Class_Registry_PropertyA(
    _class: *mut Guid,
    _property: u32,
    _buffer: *const c_void,
    _len: u32,
    _flags: u32,
    _machine: *mut c_void,
) -> u32 {
    CR_FAILURE
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Class_Property_ExW(
    class: *const Guid,
    key: *const DevPropKey,
    prop_type: *mut u32,
    buffer: *mut u8,
    size: *mut u32,
    _flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if class.is_null() {
        return CR_INVALID_POINTER;
    }
    let mut prop = Property::zero();
    let err = unsafe { init_property(&mut prop, key, prop_type, buffer as *mut c_void, size, true) };
    if err != ERROR_SUCCESS {
        return map_error(err);
    }
    map_error(unsafe { get_class_property(&*class, &mut prop) })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Class_PropertyW(
    class: *const Guid,
    key: *const DevPropKey,
    prop_type: *mut u32,
    buffer: *mut u8,
    size: *mut u32,
    flags: u32,
) -> u32 {
    unsafe { CM_Get_Class_Property_ExW(class, key, prop_type, buffer, size, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Class_Property_Keys_Ex(
    class: *const Guid,
    keys: *mut DevPropKey,
    count: *mut u32,
    _flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if class.is_null() || count.is_null() || (unsafe { *count } != 0 && keys.is_null()) {
        return CR_INVALID_POINTER;
    }
    let err = unsafe { get_class_property_keys(&*class, keys, count) };
    if err != ERROR_SUCCESS && err != ERROR_MORE_DATA {
        unsafe { *count = 0 };
    }
    map_error(err)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Class_Property_Keys(
    class: *const Guid,
    keys: *mut DevPropKey,
    count: *mut u32,
    flags: u32,
) -> u32 {
    unsafe { CM_Get_Class_Property_Keys_Ex(class, keys, count, flags, ptr::null_mut()) }
}

/// Converts a `REG_MULTI_SZ` byte size into UTF-16 code unit count.
#[inline]
pub(crate) fn relations_byte_size_to_wchars(size_bytes: u32) -> u32 {
    size_bytes.div_ceil(2)
}

/// Converts a UTF-16 code unit buffer capacity into `cbData` bytes.
#[inline]
pub(crate) fn relations_wchars_to_bytes(len: u32) -> Option<u32> {
    len.checked_mul(2)
}

unsafe fn get_device_interface_list_size_common(
    len: *mut u32,
    class: *mut Guid,
    instance_id: *const u16,
    flags: u32,
    ansi: bool,
) -> u32 {
    if class.is_null() {
        return CR_FAILURE;
    }
    if len.is_null() {
        return CR_INVALID_POINTER;
    }
    if (flags & !CM_GET_DEVICE_INTERFACE_LIST_BITS) != 0 {
        return CR_INVALID_FLAG;
    }
    unsafe { *len = 0 };
    let all = flags == CM_GET_DEVICE_INTERFACE_LIST_ALL_DEVICES;
    let cb: EnumObjectsCb = if ansi { enum_objects_size } else { enum_objects_size_w };
    map_error(unsafe { enum_device_interface_list(&*class, instance_id, all, cb, len as *mut c_void) })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_Interface_List_Size_ExW(
    len: *mut u32,
    class: *mut Guid,
    instance_id: *const u16,
    flags: u32,
    _machine: *mut c_void,
) -> u32 {
    unsafe { get_device_interface_list_size_common(len, class, instance_id, flags, false) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_Interface_List_Size_ExA(
    len: *mut u32,
    class: *mut Guid,
    instance_id_a: *const u8,
    flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if instance_id_a.is_null() {
        return unsafe {
            get_device_interface_list_size_common(len, class, ptr::null(), flags, true)
        };
    }
    let Some(buf) = HeapBuf::alloc_zero(MAX_PATH * 2) else {
        return CR_OUT_OF_MEMORY;
    };
    let bw = buf.as_mut_ptr::<u16>();
    unsafe {
        ansi_to_wide_buf(instance_id_a, bw, MAX_PATH);
        get_device_interface_list_size_common(len, class, bw, flags, true)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_Interface_List_SizeW(
    len: *mut u32,
    class: *mut Guid,
    instance_id: *const u16,
    flags: u32,
) -> u32 {
    unsafe { CM_Get_Device_Interface_List_Size_ExW(len, class, instance_id, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_Interface_List_SizeA(
    len: *mut u32,
    class: *mut Guid,
    instance_id: *const u8,
    flags: u32,
) -> u32 {
    unsafe { CM_Get_Device_Interface_List_Size_ExA(len, class, instance_id, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_Interface_List_ExW(
    class: *mut Guid,
    instance_id: *const u16,
    buffer: *mut u16,
    len: u32,
    flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if class.is_null() {
        return CR_FAILURE;
    }
    if buffer.is_null() {
        return CR_INVALID_POINTER;
    }
    if len == 0 {
        return CR_BUFFER_SMALL;
    }
    if (flags & !CM_GET_DEVICE_INTERFACE_LIST_BITS) != 0 {
        return CR_INVALID_FLAG;
    }
    unsafe { ptr::write_bytes(buffer, 0, len as usize) };
    let mut params = EnumObjectsAppendParams {
        buffer,
        len: len as usize,
        used: 0,
    };
    let all = flags == CM_GET_DEVICE_INTERFACE_LIST_ALL_DEVICES;
    map_error(unsafe {
        enum_device_interface_list(
            &*class,
            instance_id,
            all,
            enum_objects_append,
            &mut params as *mut EnumObjectsAppendParams as *mut c_void,
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_Interface_List_ExA(
    class: *mut Guid,
    instance_id_a: *const u8,
    buffer_a: *mut u8,
    len: u32,
    flags: u32,
    machine: *mut c_void,
) -> u32 {
    let Some(bytes_w) = (len as usize).checked_mul(2) else {
        return CR_OUT_OF_MEMORY;
    };
    let buf_w = if !buffer_a.is_null() && bytes_w != 0 {
        HeapBuf::alloc_zero(bytes_w)
    } else {
        None
    };
    let bw = match &buf_w {
        Some(b) => b.as_mut_ptr::<u16>(),
        None => ptr::null_mut(),
    };
    let inst_buf = if !instance_id_a.is_null() {
        HeapBuf::alloc_zero(MAX_PATH * 2)
    } else {
        None
    };
    let inst_w = match &inst_buf {
        Some(b) => {
            let p = b.as_mut_ptr::<u16>();
            unsafe { ansi_to_wide_buf(instance_id_a, p, MAX_PATH) };
            p as *const u16
        }
        None => ptr::null(),
    };
    let mut ret = unsafe { CM_Get_Device_Interface_List_ExW(class, inst_w, bw, len, flags, machine) };
    if ret == CR_SUCCESS
        && !buffer_a.is_null()
        && !bw.is_null()
        && unsafe {
            WideCharToMultiByte(
                CP_ACP,
                0,
                bw,
                len as i32,
                buffer_a,
                len as i32,
                ptr::null(),
                ptr::null_mut(),
            )
        } == 0
    {
        ret = if unsafe { GetLastError() } == ERROR_INSUFFICIENT_BUFFER {
            CR_BUFFER_SMALL
        } else {
            CR_FAILURE
        };
    }
    ret
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_Interface_ListW(
    class: *mut Guid,
    instance_id: *const u16,
    buffer: *mut u16,
    len: u32,
    flags: u32,
) -> u32 {
    unsafe { CM_Get_Device_Interface_List_ExW(class, instance_id, buffer, len, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_Interface_ListA(
    class: *mut Guid,
    instance_id: *const u8,
    buffer: *mut u8,
    len: u32,
    flags: u32,
) -> u32 {
    unsafe { CM_Get_Device_Interface_List_ExA(class, instance_id, buffer, len, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Open_Device_Interface_Key_ExW(
    name: *const u16,
    access: u32,
    disposition: u32,
    hkey: *mut *mut c_void,
    flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if name.is_null() {
        return CR_INVALID_POINTER;
    }
    let Some(iface_buf) = HeapBuf::alloc_zero(size_of::<DeviceInterface>()) else {
        return CR_OUT_OF_MEMORY;
    };
    let iface = iface_buf.as_mut_ptr::<DeviceInterface>();
    if unsafe { init_device_interface(iface, name) } != ERROR_SUCCESS {
        return CR_INVALID_DATA;
    }
    if hkey.is_null() {
        return CR_INVALID_POINTER;
    }
    if flags != 0 {
        return CR_INVALID_FLAG;
    }
    let open = disposition == REG_DISPOSITION_OPEN_EXISTING;
    let parent_access = if open {
        KEY_READ
    } else {
        KEY_READ | KEY_CREATE_SUB_KEY
    };
    let mut iface_key: *mut c_void = ptr::null_mut();
    if unsafe { open_device_interface_key(iface, parent_access, true, &mut iface_key) }
        != ERROR_SUCCESS
    {
        return CR_NO_SUCH_DEVICE_INTERFACE;
    }
    let Some(path_buf) = HeapBuf::alloc_zero(MAX_PATH * 2) else {
        unsafe {
            let _ = RegCloseKey(iface_key);
        }
        return CR_OUT_OF_MEMORY;
    };
    let path = path_buf.as_mut_ptr::<u16>();
    let pos = unsafe { wcscpy_bounded(path, MAX_PATH, (*iface).refstr.as_ptr()) };
    unsafe {
        let _ = wcs_append(path, MAX_PATH, pos, w!("\\Device Parameters"));
    }
    let err = unsafe { open_key(iface_key, path, access, open, hkey) };
    unsafe {
        let _ = RegCloseKey(iface_key);
    }
    map_error(err)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Open_Device_Interface_Key_ExA(
    iface_a: *const u8,
    access: u32,
    disposition: u32,
    hkey: *mut *mut c_void,
    flags: u32,
    machine: *mut c_void,
) -> u32 {
    if iface_a.is_null() {
        return unsafe {
            CM_Open_Device_Interface_Key_ExW(ptr::null(), access, disposition, hkey, flags, machine)
        };
    }
    let Some(buf) = HeapBuf::alloc_zero(MAX_PATH * 2) else {
        return CR_OUT_OF_MEMORY;
    };
    let iw = buf.as_mut_ptr::<u16>();
    unsafe {
        ansi_to_wide_buf(iface_a, iw, MAX_PATH);
        CM_Open_Device_Interface_Key_ExW(iw, access, disposition, hkey, flags, machine)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Open_Device_Interface_KeyW(
    iface: *const u16,
    access: u32,
    disposition: u32,
    hkey: *mut *mut c_void,
    flags: u32,
) -> u32 {
    unsafe { CM_Open_Device_Interface_Key_ExW(iface, access, disposition, hkey, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Open_Device_Interface_KeyA(
    iface: *const u8,
    access: u32,
    disposition: u32,
    hkey: *mut *mut c_void,
    flags: u32,
) -> u32 {
    unsafe { CM_Open_Device_Interface_Key_ExA(iface, access, disposition, hkey, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_Interface_Property_ExW(
    name: *const u16,
    key: *const DevPropKey,
    prop_type: *mut u32,
    buffer: *mut u8,
    size: *mut u32,
    flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if name.is_null() {
        return CR_INVALID_POINTER;
    }
    let Some(iface_buf) = HeapBuf::alloc_zero(size_of::<DeviceInterface>()) else {
        return CR_OUT_OF_MEMORY;
    };
    let iface = iface_buf.as_mut_ptr::<DeviceInterface>();
    if unsafe { init_device_interface(iface, name) } != ERROR_SUCCESS {
        return CR_NO_SUCH_DEVICE_INTERFACE;
    }
    let mut prop = Property::zero();
    let err = unsafe { init_property(&mut prop, key, prop_type, buffer as *mut c_void, size, true) };
    if err != ERROR_SUCCESS {
        return map_error(err);
    }
    if flags != 0 {
        return CR_INVALID_FLAG;
    }
    map_error(unsafe { get_device_interface_property(iface, &mut prop) })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_Interface_PropertyW(
    iface: *const u16,
    key: *const DevPropKey,
    prop_type: *mut u32,
    buffer: *mut u8,
    size: *mut u32,
    flags: u32,
) -> u32 {
    unsafe {
        CM_Get_Device_Interface_Property_ExW(iface, key, prop_type, buffer, size, flags, ptr::null_mut())
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_Interface_Property_Keys_ExW(
    name: *const u16,
    buffer: *mut DevPropKey,
    size: *mut u32,
    _flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if name.is_null() || size.is_null() || (unsafe { *size } != 0 && buffer.is_null()) {
        return CR_INVALID_POINTER;
    }
    let Some(iface_buf) = HeapBuf::alloc_zero(size_of::<DeviceInterface>()) else {
        return CR_OUT_OF_MEMORY;
    };
    let iface = iface_buf.as_mut_ptr::<DeviceInterface>();
    if unsafe { init_device_interface(iface, name) } != ERROR_SUCCESS {
        unsafe { *size = 0 };
        return CR_INVALID_DATA;
    }
    let err = unsafe { get_device_interface_property_keys(iface, buffer, size) };
    if err != ERROR_SUCCESS && err != ERROR_MORE_DATA {
        unsafe { *size = 0 };
    }
    if err == ERROR_FILE_NOT_FOUND {
        return CR_NO_SUCH_DEVICE_INTERFACE;
    }
    map_error(err)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_Interface_Property_KeysW(
    iface: *const u16,
    keys: *mut DevPropKey,
    count: *mut u32,
    flags: u32,
) -> u32 {
    unsafe { CM_Get_Device_Interface_Property_Keys_ExW(iface, keys, count, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub extern "system" fn CM_Get_Device_Interface_AliasW(
    _iface: *const u16,
    _class: *mut Guid,
    _name: *mut u16,
    _len: *mut u32,
    _flags: u32,
) -> u32 {
    CR_FAILURE
}

#[unsafe(no_mangle)]
pub extern "system" fn CM_Get_Device_Interface_AliasA(
    _iface: *const u8,
    _class: *mut Guid,
    _name: *mut u8,
    _len: *mut u32,
    _flags: u32,
) -> u32 {
    CR_FAILURE
}

unsafe fn get_device_id_list_size_common(
    len: *mut u32,
    mut filter: *const u16,
    mut flags: u32,
    ansi: bool,
) -> u32 {
    if len.is_null() {
        return CR_INVALID_POINTER;
    }
    if (flags & !CM_GETIDLIST_FILTER_BITS) != 0 {
        return CR_INVALID_FLAG;
    }
    unsafe { *len = 0 };
    if (flags & CM_GETIDLIST_FILTER_CLASS) != 0 && !filter.is_null() {
        let mut guid = Guid::ZERO;
        if unsafe { guid_from_string(filter, &mut guid) } != ERROR_SUCCESS {
            return CR_INVALID_DATA;
        }
    }
    if (flags & CM_GETIDLIST_FILTER_ENUMERATOR) != 0 && filter.is_null() {
        return CR_INVALID_POINTER;
    }
    flags &= !(CM_GETIDLIST_DONOTGENERATE | CM_GETIDLIST_FILTER_PRESENT);
    if flags == 0 {
        filter = ptr::null();
    }
    let size_cb: EnumObjectsCb = if ansi { enum_objects_size } else { enum_objects_size_w };
    let mut is_relations = false;
    let mut size_bytes = 0u32;
    let mut err = match flags {
        0 | CM_GETIDLIST_FILTER_ENUMERATOR => unsafe {
            enum_devices(filter, ptr::null(), ptr::null(), size_cb, len as *mut c_void)
        },
        CM_GETIDLIST_FILTER_CLASS => unsafe {
            enum_devices(ptr::null(), &DEVPKEY_Device_ClassGuid, filter, size_cb, len as *mut c_void)
        },
        CM_GETIDLIST_FILTER_SERVICE => unsafe {
            enum_devices(ptr::null(), &DEVPKEY_Device_Service, filter, size_cb, len as *mut c_void)
        },
        CM_GETIDLIST_FILTER_BUSRELATIONS => {
            is_relations = true;
            unsafe { get_device_strings(filter, &DEVPKEY_Device_BusRelations, &mut size_bytes, ptr::null_mut()) }
        }
        CM_GETIDLIST_FILTER_TRANSPORTRELATIONS => {
            is_relations = true;
            unsafe { get_device_strings(filter, &DEVPKEY_Device_TransportRelations, &mut size_bytes, ptr::null_mut()) }
        }
        CM_GETIDLIST_FILTER_EJECTRELATIONS => {
            is_relations = true;
            unsafe { get_device_strings(filter, &DEVPKEY_Device_EjectionRelations, &mut size_bytes, ptr::null_mut()) }
        }
        CM_GETIDLIST_FILTER_POWERRELATIONS => {
            is_relations = true;
            unsafe { get_device_strings(filter, &DEVPKEY_Device_PowerRelations, &mut size_bytes, ptr::null_mut()) }
        }
        CM_GETIDLIST_FILTER_REMOVALRELATIONS => {
            is_relations = true;
            unsafe { get_device_strings(filter, &DEVPKEY_Device_RemovalRelations, &mut size_bytes, ptr::null_mut()) }
        }
        _ => return CR_INVALID_FLAG,
    };
    if is_relations {
        if err == ERROR_MORE_DATA {
            err = ERROR_SUCCESS;
        }
        if err == ERROR_SUCCESS {
            unsafe { *len = relations_byte_size_to_wchars(size_bytes) };
        }
    }
    map_error(err)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_ID_List_Size_ExW(
    len: *mut u32,
    filter: *const u16,
    flags: u32,
    _machine: *mut c_void,
) -> u32 {
    unsafe { get_device_id_list_size_common(len, filter, flags, false) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_ID_List_Size_ExA(
    len: *mut u32,
    filter_a: *const u8,
    flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if filter_a.is_null() {
        return unsafe { get_device_id_list_size_common(len, ptr::null(), flags, true) };
    }
    let Some(buf) = HeapBuf::alloc_zero(MAX_PATH * 2) else {
        return CR_OUT_OF_MEMORY;
    };
    let fw = buf.as_mut_ptr::<u16>();
    unsafe {
        ansi_to_wide_buf(filter_a, fw, MAX_PATH);
        get_device_id_list_size_common(len, fw, flags, true)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_ID_List_SizeW(
    len: *mut u32,
    filter: *const u16,
    flags: u32,
) -> u32 {
    unsafe { CM_Get_Device_ID_List_Size_ExW(len, filter, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_ID_List_SizeA(
    len: *mut u32,
    filter: *const u8,
    flags: u32,
) -> u32 {
    unsafe { CM_Get_Device_ID_List_Size_ExA(len, filter, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_ID_List_ExW(
    mut filter: *const u16,
    buffer: *mut u16,
    len: u32,
    mut flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if buffer.is_null() || len == 0 {
        return CR_INVALID_POINTER;
    }
    if (flags & !CM_GETIDLIST_FILTER_BITS) != 0 {
        return CR_INVALID_FLAG;
    }
    unsafe { *buffer = 0 };
    if (flags & CM_GETIDLIST_FILTER_CLASS) != 0 && !filter.is_null() {
        let mut guid = Guid::ZERO;
        if unsafe { guid_from_string(filter, &mut guid) } != ERROR_SUCCESS {
            return CR_INVALID_DATA;
        }
    }
    if (flags & CM_GETIDLIST_FILTER_ENUMERATOR) != 0 && filter.is_null() {
        return CR_INVALID_POINTER;
    }
    flags &= !(CM_GETIDLIST_DONOTGENERATE | CM_GETIDLIST_FILTER_PRESENT);
    if flags == 0 {
        filter = ptr::null();
    }
    let mut params = EnumObjectsAppendParams {
        buffer,
        len: len as usize,
        used: 0,
    };
    let ctx = &mut params as *mut EnumObjectsAppendParams as *mut c_void;
    let rel_key = match flags {
        CM_GETIDLIST_FILTER_BUSRELATIONS => Some(&DEVPKEY_Device_BusRelations),
        CM_GETIDLIST_FILTER_TRANSPORTRELATIONS => Some(&DEVPKEY_Device_TransportRelations),
        CM_GETIDLIST_FILTER_EJECTRELATIONS => Some(&DEVPKEY_Device_EjectionRelations),
        CM_GETIDLIST_FILTER_POWERRELATIONS => Some(&DEVPKEY_Device_PowerRelations),
        CM_GETIDLIST_FILTER_REMOVALRELATIONS => Some(&DEVPKEY_Device_RemovalRelations),
        _ => None,
    };
    let err = if let Some(key) = rel_key {
        let Some(mut size_bytes) = relations_wchars_to_bytes(len) else {
            return CR_OUT_OF_MEMORY;
        };
        unsafe { get_device_strings(filter, key, &mut size_bytes, buffer) }
    } else {
        match flags {
            0 | CM_GETIDLIST_FILTER_ENUMERATOR => unsafe {
                enum_devices(filter, ptr::null(), ptr::null(), enum_objects_append, ctx)
            },
            CM_GETIDLIST_FILTER_CLASS => unsafe {
                enum_devices(ptr::null(), &DEVPKEY_Device_ClassGuid, filter, enum_objects_append, ctx)
            },
            CM_GETIDLIST_FILTER_SERVICE => unsafe {
                enum_devices(ptr::null(), &DEVPKEY_Device_Service, filter, enum_objects_append, ctx)
            },
            _ => return CR_INVALID_FLAG,
        }
    };
    map_error(err)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_ID_List_ExA(
    filter_a: *const u8,
    buffer_a: *mut u8,
    len: u32,
    flags: u32,
    machine: *mut c_void,
) -> u32 {
    let Some(bytes_w) = (len as usize).checked_mul(2) else {
        return CR_OUT_OF_MEMORY;
    };
    let buf_w = if !buffer_a.is_null() && bytes_w != 0 {
        HeapBuf::alloc_zero(bytes_w)
    } else {
        None
    };
    let bw = match &buf_w {
        Some(b) => b.as_mut_ptr::<u16>(),
        None => ptr::null_mut(),
    };
    let f_buf = if !filter_a.is_null() {
        HeapBuf::alloc_zero(MAX_PATH * 2)
    } else {
        None
    };
    let fw = match &f_buf {
        Some(b) => {
            let p = b.as_mut_ptr::<u16>();
            unsafe { ansi_to_wide_buf(filter_a, p, MAX_PATH) };
            p as *const u16
        }
        None => ptr::null(),
    };
    let mut ret = unsafe { CM_Get_Device_ID_List_ExW(fw, bw, len, flags, machine) };
    if ret == CR_SUCCESS
        && !buffer_a.is_null()
        && !bw.is_null()
        && len != 0
        && unsafe {
            WideCharToMultiByte(
                CP_ACP,
                0,
                bw,
                len as i32,
                buffer_a,
                len as i32,
                ptr::null(),
                ptr::null_mut(),
            )
        } == 0
    {
        ret = if unsafe { GetLastError() } == ERROR_INSUFFICIENT_BUFFER {
            CR_BUFFER_SMALL
        } else {
            CR_FAILURE
        };
    }
    ret
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_ID_ListW(
    filter: *const u16,
    buffer: *mut u16,
    len: u32,
    flags: u32,
) -> u32 {
    unsafe { CM_Get_Device_ID_List_ExW(filter, buffer, len, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_ID_ListA(
    filter: *const u8,
    buffer: *mut u8,
    len: u32,
    flags: u32,
) -> u32 {
    unsafe { CM_Get_Device_ID_List_ExA(filter, buffer, len, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Locate_DevNode_ExW(
    node: *mut u32,
    instance_id: *const u16,
    _flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if node.is_null() {
        return CR_INVALID_POINTER;
    }
    unsafe { *node = 0 };
    let instance = if !instance_id.is_null() && unsafe { *instance_id } != 0 {
        instance_id
    } else {
        w!("HTREE\\ROOT\\0")
    };
    let Some(dev_buf) = HeapBuf::alloc_zero(size_of::<Device>()) else {
        return CR_OUT_OF_MEMORY;
    };
    let dev = dev_buf.as_mut_ptr::<Device>();
    if unsafe { init_device(dev, instance) } != ERROR_SUCCESS {
        return CR_INVALID_DEVICE_ID;
    }

    let _g = DEVNODE_LOCK.lock();
    let table = unsafe { &mut *ptr::addr_of_mut!(DEVNODES) };
    let found = unsafe { devnodes_lookup(table, dev) };
    if found != 0 {
        unsafe { *node = found };
        return CR_SUCCESS;
    }
    let mut hkey: *mut c_void = ptr::null_mut();
    let err = unsafe { open_device_key(HKEY_LOCAL_MACHINE, dev, KEY_READ, true, &mut hkey) };
    if err != ERROR_SUCCESS {
        return map_error_node(err);
    }
    let append_err = unsafe { devnodes_append(table, dev, node) };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    map_error_node(append_err)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Locate_DevNode_ExA(
    node: *mut u32,
    instance_id_a: *const u8,
    flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if instance_id_a.is_null() {
        return unsafe { CM_Locate_DevNode_ExW(node, ptr::null(), flags, ptr::null_mut()) };
    }
    let Some(buf) = HeapBuf::alloc_zero(MAX_PATH * 2) else {
        return CR_OUT_OF_MEMORY;
    };
    let iw = buf.as_mut_ptr::<u16>();
    unsafe {
        ansi_to_wide_buf(instance_id_a, iw, MAX_PATH);
        CM_Locate_DevNode_ExW(node, iw, flags, ptr::null_mut())
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Locate_DevNodeW(
    node: *mut u32,
    instance_id: *const u16,
    flags: u32,
) -> u32 {
    unsafe { CM_Locate_DevNode_ExW(node, instance_id, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Locate_DevNodeA(
    node: *mut u32,
    instance_id: *const u8,
    flags: u32,
) -> u32 {
    unsafe { CM_Locate_DevNode_ExA(node, instance_id, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Parent_Ex(
    parent: *mut u32,
    node: u32,
    _flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if parent.is_null() {
        return CR_INVALID_POINTER;
    }
    unsafe { *parent = 0 };
    let Some(scratch) = HeapBuf::alloc_zero(size_of::<Device>() + MAX_DEVICE_ID_LEN * 2) else {
        return CR_OUT_OF_MEMORY;
    };
    let dev = scratch.as_mut_ptr::<Device>();
    let parent_id = unsafe { scratch.as_mut_ptr::<u8>().add(size_of::<Device>()) as *mut u16 };
    if unsafe { devnode_get_device(node, dev) } != ERROR_SUCCESS {
        return CR_INVALID_DEVNODE;
    }
    let mut prop_type = 0u32;
    let mut size = ((MAX_DEVICE_ID_LEN - 1) * 2) as u32;
    let mut prop = Property::zero();
    unsafe {
        let _ = init_property(
            &mut prop,
            &DEVPKEY_Device_Parent,
            &mut prop_type,
            parent_id as *mut c_void,
            &mut size,
            true,
        );
    }
    if unsafe { get_device_property(HKEY_LOCAL_MACHINE, dev, &mut prop) } != ERROR_SUCCESS {
        return CR_NO_SUCH_DEVNODE;
    }
    unsafe { *parent_id.add(MAX_DEVICE_ID_LEN - 1) = 0 };
    unsafe { CM_Locate_DevNodeW(parent, parent_id, 0) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Parent(parent: *mut u32, node: u32, flags: u32) -> u32 {
    unsafe { CM_Get_Parent_Ex(parent, node, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_ID_Size_Ex(
    len: *mut u32,
    node: u32,
    _flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if len.is_null() {
        return CR_INVALID_POINTER;
    }
    let Some(dev_buf) = HeapBuf::alloc_zero(size_of::<Device>()) else {
        return CR_OUT_OF_MEMORY;
    };
    let dev = dev_buf.as_mut_ptr::<Device>();
    if unsafe { devnode_get_device(node, dev) } != ERROR_SUCCESS {
        return CR_INVALID_DEVNODE;
    }
    unsafe {
        let mut total = wcslen((*dev).enumerator.as_ptr());
        if (*dev).device[0] != 0 {
            total += 1 + wcslen((*dev).device.as_ptr());
        }
        if (*dev).instance[0] != 0 {
            total += 1 + wcslen((*dev).instance.as_ptr());
        }
        *len = total as u32;
    }
    CR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_ID_Size(len: *mut u32, node: u32, flags: u32) -> u32 {
    unsafe { CM_Get_Device_ID_Size_Ex(len, node, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_ID_ExW(
    node: u32,
    buffer: *mut u16,
    len: u32,
    _flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if buffer.is_null() {
        return CR_INVALID_POINTER;
    }
    let Some(scratch) = HeapBuf::alloc_zero(size_of::<Device>() + MAX_PATH * 2) else {
        return CR_OUT_OF_MEMORY;
    };
    let dev = scratch.as_mut_ptr::<Device>();
    let path = unsafe { scratch.as_mut_ptr::<u8>().add(size_of::<Device>()) as *mut u16 };
    if unsafe { devnode_get_device(node, dev) } != ERROR_SUCCESS {
        return CR_INVALID_DEVNODE;
    }
    let path_len = unsafe { format_device_path(dev, path, MAX_PATH) };
    if len == 0 || path_len >= len as usize {
        return CR_BUFFER_SMALL;
    }
    unsafe {
        ptr::copy_nonoverlapping(path, buffer, path_len);
        *buffer.add(path_len) = 0;
    }
    CR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_ID_ExA(
    node: u32,
    buffer_a: *mut u8,
    len: u32,
    flags: u32,
    machine: *mut c_void,
) -> u32 {
    let Some(cch_w) = len.checked_add(1) else {
        return CR_OUT_OF_MEMORY;
    };
    let Some(bytes_w) = (cch_w as usize).checked_mul(2) else {
        return CR_OUT_OF_MEMORY;
    };
    let buf_w = if !buffer_a.is_null() {
        HeapBuf::alloc_zero(bytes_w)
    } else {
        None
    };
    let bw = match &buf_w {
        Some(b) => b.as_mut_ptr::<u16>(),
        None => ptr::null_mut(),
    };
    let mut ret = unsafe { CM_Get_Device_ID_ExW(node, bw, cch_w, flags, machine) };
    if ret == CR_SUCCESS
        && !buffer_a.is_null()
        && !bw.is_null()
        && len != 0
        && unsafe {
            WideCharToMultiByte(
                CP_ACP,
                0,
                bw,
                -1,
                buffer_a,
                len as i32,
                ptr::null(),
                ptr::null_mut(),
            )
        } == 0
    {
        ret = if unsafe { GetLastError() } == ERROR_INSUFFICIENT_BUFFER {
            CR_BUFFER_SMALL
        } else {
            CR_FAILURE
        };
    }
    ret
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_IDW(
    node: u32,
    buffer: *mut u16,
    len: u32,
    flags: u32,
) -> u32 {
    unsafe { CM_Get_Device_ID_ExW(node, buffer, len, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_Device_IDA(
    node: u32,
    buffer: *mut u8,
    len: u32,
    flags: u32,
) -> u32 {
    unsafe { CM_Get_Device_ID_ExA(node, buffer, len, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Open_DevNode_Key_Ex(
    node: u32,
    access: u32,
    _profile: u32,
    disposition: u32,
    hkey: *mut *mut c_void,
    flags: u32,
    _machine: *mut c_void,
) -> u32 {
    let Some(dev_buf) = HeapBuf::alloc_zero(size_of::<Device>()) else {
        return CR_OUT_OF_MEMORY;
    };
    let dev = dev_buf.as_mut_ptr::<Device>();
    if unsafe { devnode_get_device(node, dev) } != ERROR_SUCCESS {
        return CR_NO_SUCH_DEVNODE;
    }
    if (flags & (CM_REGISTRY_USER | CM_REGISTRY_CONFIG)) == (CM_REGISTRY_USER | CM_REGISTRY_CONFIG) {
        return CR_INVALID_FLAG;
    }
    let root = if (flags & CM_REGISTRY_CONFIG) != 0 {
        HKEY_CURRENT_CONFIG
    } else if (flags & CM_REGISTRY_USER) != 0 {
        HKEY_CURRENT_USER
    } else {
        HKEY_LOCAL_MACHINE
    };
    let open = disposition == REG_DISPOSITION_OPEN_EXISTING;

    if (flags & CM_REGISTRY_SOFTWARE) != 0 {
        let Some(drv_buf) = HeapBuf::alloc_zero(MAX_PATH * 2) else {
            return CR_OUT_OF_MEMORY;
        };
        let driver = drv_buf.as_mut_ptr::<u16>();
        let mut dev_key: *mut c_void = ptr::null_mut();
        let mut err = unsafe { open_device_key(HKEY_LOCAL_MACHINE, dev, KEY_READ, true, &mut dev_key) };
        if err != ERROR_SUCCESS {
            return map_error(err);
        }
        let mut len = ((MAX_PATH - 1) * 2) as u32;
        if unsafe {
            RegQueryValueExW(
                dev_key,
                w!("Driver"),
                ptr::null(),
                ptr::null_mut(),
                driver as *mut u8,
                &mut len,
            )
        } != 0
        {
            err = ERROR_NOT_FOUND;
        } else {
            unsafe { *driver.add(MAX_PATH - 1) = 0 };
        }
        unsafe {
            let _ = RegCloseKey(dev_key);
        }
        if err == ERROR_SUCCESS {
            err = unsafe { open_class_key(root, driver, access, open, hkey) };
        }
        return map_error(err);
    }

    if root != HKEY_LOCAL_MACHINE {
        return map_error(unsafe { open_device_key(root, dev, access, open, hkey) });
    }
    let parent_access = if open {
        KEY_READ
    } else {
        KEY_READ | KEY_CREATE_SUB_KEY
    };
    let mut dev_key: *mut c_void = ptr::null_mut();
    let err = unsafe { open_device_key(root, dev, parent_access, true, &mut dev_key) };
    if err != ERROR_SUCCESS {
        return map_error(err);
    }
    let out = unsafe { open_key(dev_key, w!("Device Parameters"), access, open, hkey) };
    unsafe {
        let _ = RegCloseKey(dev_key);
    }
    map_error(out)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Open_DevNode_Key(
    node: u32,
    access: u32,
    profile: u32,
    disposition: u32,
    hkey: *mut *mut c_void,
    flags: u32,
) -> u32 {
    unsafe { CM_Open_DevNode_Key_Ex(node, access, profile, disposition, hkey, flags, ptr::null_mut()) }
}

unsafe fn get_devnode_reg_prop_common(
    node: u32,
    property: u32,
    reg_type: *mut u32,
    buffer: *mut c_void,
    len: *mut u32,
    ansi: bool,
) -> u32 {
    let Some(dev_buf) = HeapBuf::alloc_zero(size_of::<Device>()) else {
        return CR_OUT_OF_MEMORY;
    };
    let dev = dev_buf.as_mut_ptr::<Device>();
    if unsafe { devnode_get_device(node, dev) } != ERROR_SUCCESS {
        return CR_INVALID_DEVNODE;
    }
    let mut prop = Property::zero();
    let err = unsafe {
        init_registry_property(
            &mut prop,
            &DEVPKEY_Device_DeviceDesc,
            property,
            reg_type,
            buffer,
            len,
            ansi,
        )
    };
    if err != ERROR_SUCCESS {
        return map_error(err);
    }
    map_error(unsafe { get_device_property(HKEY_LOCAL_MACHINE, dev, &mut prop) })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_DevNode_Registry_Property_ExW(
    node: u32,
    property: u32,
    reg_type: *mut u32,
    buffer: *mut c_void,
    len: *mut u32,
    _flags: u32,
    _machine: *mut c_void,
) -> u32 {
    unsafe { get_devnode_reg_prop_common(node, property, reg_type, buffer, len, false) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_DevNode_Registry_Property_ExA(
    node: u32,
    property: u32,
    reg_type: *mut u32,
    buffer: *mut c_void,
    len: *mut u32,
    _flags: u32,
    _machine: *mut c_void,
) -> u32 {
    unsafe { get_devnode_reg_prop_common(node, property, reg_type, buffer, len, true) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_DevNode_Registry_PropertyW(
    node: u32,
    property: u32,
    reg_type: *mut u32,
    buffer: *mut c_void,
    len: *mut u32,
    flags: u32,
) -> u32 {
    unsafe {
        CM_Get_DevNode_Registry_Property_ExW(node, property, reg_type, buffer, len, flags, ptr::null_mut())
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_DevNode_Registry_PropertyA(
    node: u32,
    property: u32,
    reg_type: *mut u32,
    buffer: *mut c_void,
    len: *mut u32,
    flags: u32,
) -> u32 {
    unsafe {
        CM_Get_DevNode_Registry_Property_ExA(node, property, reg_type, buffer, len, flags, ptr::null_mut())
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_DevNode_Property_ExW(
    node: u32,
    key: *const DevPropKey,
    prop_type: *mut u32,
    buffer: *mut u8,
    size: *mut u32,
    _flags: u32,
    _machine: *mut c_void,
) -> u32 {
    let Some(dev_buf) = HeapBuf::alloc_zero(size_of::<Device>()) else {
        return CR_OUT_OF_MEMORY;
    };
    let dev = dev_buf.as_mut_ptr::<Device>();
    if unsafe { devnode_get_device(node, dev) } != ERROR_SUCCESS {
        return CR_INVALID_DEVNODE;
    }
    let mut prop = Property::zero();
    let err = unsafe { init_property(&mut prop, key, prop_type, buffer as *mut c_void, size, true) };
    if err != ERROR_SUCCESS {
        return map_error(err);
    }
    map_error(unsafe { get_device_property(HKEY_LOCAL_MACHINE, dev, &mut prop) })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_DevNode_PropertyW(
    node: u32,
    key: *const DevPropKey,
    prop_type: *mut u32,
    buffer: *mut u8,
    size: *mut u32,
    flags: u32,
) -> u32 {
    unsafe { CM_Get_DevNode_Property_ExW(node, key, prop_type, buffer, size, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_DevNode_Property_Keys_Ex(
    node: u32,
    keys: *mut DevPropKey,
    count: *mut u32,
    _flags: u32,
    _machine: *mut c_void,
) -> u32 {
    if count.is_null() || (unsafe { *count } != 0 && keys.is_null()) {
        return CR_INVALID_POINTER;
    }
    let Some(dev_buf) = HeapBuf::alloc_zero(size_of::<Device>()) else {
        return CR_OUT_OF_MEMORY;
    };
    let dev = dev_buf.as_mut_ptr::<Device>();
    if unsafe { devnode_get_device(node, dev) } != ERROR_SUCCESS {
        return CR_INVALID_DEVNODE;
    }
    let err = unsafe { get_device_property_keys(HKEY_LOCAL_MACHINE, dev, keys, count) };
    if err != ERROR_SUCCESS && err != ERROR_MORE_DATA {
        unsafe { *count = 0 };
    }
    if err == ERROR_FILE_NOT_FOUND {
        return CR_NO_SUCH_DEVNODE;
    }
    map_error(err)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CM_Get_DevNode_Property_Keys(
    node: u32,
    keys: *mut DevPropKey,
    count: *mut u32,
    flags: u32,
) -> u32 {
    unsafe { CM_Get_DevNode_Property_Keys_Ex(node, keys, count, flags, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub extern "system" fn CM_Get_Child_Ex(
    _child: *mut u32,
    _node: u32,
    _flags: u32,
    _machine: *mut c_void,
) -> u32 {
    CR_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn CM_Get_Child(_child: *mut u32, _node: u32, _flags: u32) -> u32 {
    CR_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn CM_Create_DevNodeW(
    _node: *mut u32,
    _instance_id: *const u16,
    _parent: u32,
    _flags: u32,
) -> u32 {
    CR_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn CM_Create_DevNodeA(
    _node: *mut u32,
    _instance_id: *const u8,
    _parent: u32,
    _flags: u32,
) -> u32 {
    CR_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn CM_Get_DevNode_Status_Ex(
    _status: *mut u32,
    _problem: *mut u32,
    _node: u32,
    _flags: u32,
    _machine: *mut c_void,
) -> u32 {
    CR_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn CM_Get_DevNode_Status(
    _status: *mut u32,
    _problem: *mut u32,
    _node: u32,
    _flags: u32,
) -> u32 {
    CR_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn CM_Get_Sibling_Ex(
    _sibling: *mut u32,
    _node: u32,
    _flags: u32,
    _machine: *mut c_void,
) -> u32 {
    CR_FAILURE
}

#[unsafe(no_mangle)]
pub extern "system" fn CM_Get_Sibling(_sibling: *mut u32, _node: u32, _flags: u32) -> u32 {
    CR_FAILURE
}

#[unsafe(no_mangle)]
pub extern "system" fn CM_Reenumerate_DevNode_Ex(
    _node: u32,
    _flags: u32,
    _machine: *mut c_void,
) -> u32 {
    CR_FAILURE
}

#[unsafe(no_mangle)]
pub extern "system" fn CM_Reenumerate_DevNode(_node: u32, _flags: u32) -> u32 {
    CR_FAILURE
}

#[unsafe(no_mangle)]
pub extern "system" fn CMP_WaitNoPendingInstallEvents(_timeout: u32) -> u32 {
    WAIT_OBJECT_0
}

#[unsafe(no_mangle)]
pub extern "system" fn CM_Get_Version() -> u16 {
    0x0400
}
