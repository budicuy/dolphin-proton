//! `#![no_std]` Wine-builtin `atlthunk.dll` (x86-64) for Dolphin Proton.
//!
//! Faithful port of Wine's `dlls/atlthunk/atlthunk.c`: allocates 4096-byte RX
//! pages containing 315 x86-64 RIP-relative thunks (`mov rcx, [rip+disp];
//! jmp [rip+disp]`) with an atomic spinlock and zero `ucrtbase` dependency.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, Ordering};

#[path = "../../common/runtime.rs"]
mod runtime;

const DLL_PROCESS_ATTACH: u32 = 1;
const DLL_PROCESS_DETACH: u32 = 0;
const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_EXECUTE_READ: u32 = 0x20;

const THUNK_CODE_SIZE: usize = 13;
const THUNK_POOL_SIZE: usize = 4096 / THUNK_CODE_SIZE; // 315
const THUNK_PAD_SIZE: usize = 4096 - THUNK_POOL_SIZE * THUNK_CODE_SIZE; // 1

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct ThunkCode {
    mov_rip_rcx: [u8; 3],
    mov_offset: u32,
    jmp_rip: u16,
    jmp_offset: u32,
}

#[repr(C)]
struct AtlThunkData {
    pool: *mut ThunkPool,
    proc_ptr: *mut c_void,
    arg: usize,
}

#[repr(C)]
struct ThunkPool {
    thunks: [ThunkCode; THUNK_POOL_SIZE],
    _pad: [u8; THUNK_PAD_SIZE],
    first_free: i32,
    free_count: AtomicI32,
    data: [AtlThunkData; THUNK_POOL_SIZE],
}

const _: () = {
    assert!(size_of::<ThunkCode>() == THUNK_CODE_SIZE);
    assert!(core::mem::offset_of!(ThunkPool, first_free) == 4096);
};

static LOCK: AtomicBool = AtomicBool::new(false);
static CURRENT_POOL: AtomicPtr<ThunkPool> = AtomicPtr::new(ptr::null_mut());

unsafe extern "system" {
    fn DisableThreadLibraryCalls(hinst: *mut c_void) -> i32;
    fn VirtualAlloc(addr: *mut c_void, size: usize, alloc_type: u32, protect: u32) -> *mut c_void;
    fn VirtualProtect(addr: *mut c_void, size: usize, new_protect: u32, old_protect: *mut u32) -> i32;
    fn VirtualFree(addr: *mut c_void, size: usize, free_type: u32) -> i32;
}

#[inline]
fn lock_acquire() {
    while LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

#[inline]
fn lock_release() {
    LOCK.store(false, Ordering::Release);
}

unsafe fn alloc_thunk_pool() -> *mut ThunkPool {
    let raw = unsafe {
        VirtualAlloc(
            ptr::null_mut(),
            size_of::<ThunkPool>(),
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    if raw.is_null() {
        return ptr::null_mut();
    }
    let pool = raw as *mut ThunkPool;
    unsafe {
        for i in 0..THUNK_POOL_SIZE {
            let thunk = ptr::addr_of_mut!((*pool).thunks[i]);
            let mov_off_ptr = ptr::addr_of!((*thunk).mov_offset) as *const u8;
            let jmp_off_ptr = ptr::addr_of!((*thunk).jmp_offset) as *const u8;
            let arg_ptr = ptr::addr_of!((*pool).data[i].arg) as *const u8;
            let proc_ptr = ptr::addr_of!((*pool).data[i].proc_ptr) as *const u8;

            let mov_disp = arg_ptr.offset_from(mov_off_ptr.add(4)) as i32 as u32;
            let jmp_disp = proc_ptr.offset_from(jmp_off_ptr.add(4)) as i32 as u32;

            ptr::write_unaligned(
                thunk,
                ThunkCode {
                    mov_rip_rcx: [0x48, 0x8B, 0x0D],
                    mov_offset: mov_disp,
                    jmp_rip: 0x25FF,
                    jmp_offset: jmp_disp,
                },
            );
        }
        let mut old_protect: u32 = 0;
        let _ = VirtualProtect(raw, 4096, PAGE_EXECUTE_READ, &mut old_protect);
        (*pool).first_free = 0;
        (*pool).free_count = AtomicI32::new(0);
    }
    pool
}

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    hinst: *mut c_void,
    reason: u32,
    reserved: *mut c_void,
) -> i32 {
    match reason {
        DLL_PROCESS_ATTACH => unsafe {
            let _ = DisableThreadLibraryCalls(hinst);
        },
        DLL_PROCESS_DETACH if reserved.is_null() => {
            lock_acquire();
            let pool = CURRENT_POOL.swap(ptr::null_mut(), Ordering::AcqRel);
            lock_release();
            if !pool.is_null() {
                unsafe {
                    if (*pool).free_count.load(Ordering::Acquire) == (*pool).first_free {
                        let _ = VirtualFree(pool as *mut c_void, 0, MEM_RELEASE);
                    }
                }
            }
        }
        _ => {}
    }
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn AtlThunk_AllocateData() -> *mut c_void {
    lock_acquire();
    let mut pool = CURRENT_POOL.load(Ordering::Acquire);
    if pool.is_null() {
        pool = unsafe { alloc_thunk_pool() };
        CURRENT_POOL.store(pool, Ordering::Release);
    }
    let result = if !pool.is_null() {
        unsafe {
            let idx = (*pool).first_free as usize;
            if idx >= THUNK_POOL_SIZE {
                ptr::null_mut()
            } else {
                let slot = (ptr::addr_of_mut!((*pool).data) as *mut AtlThunkData).add(idx);
                (*slot).pool = pool;
                (*slot).proc_ptr = ptr::null_mut();
                (*slot).arg = 0;
                (*pool).first_free += 1;
                if (*pool).first_free as usize == THUNK_POOL_SIZE {
                    CURRENT_POOL.store(ptr::null_mut(), Ordering::Release);
                }
                slot as *mut c_void
            }
        }
    } else {
        ptr::null_mut()
    };
    lock_release();
    result
}

/// # Safety
/// `thunk` must be a valid pointer returned by `AtlThunk_AllocateData`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn AtlThunk_DataToCode(thunk: *mut c_void) -> *mut c_void {
    if thunk.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        let td = thunk as *const AtlThunkData;
        let pool = (*td).pool;
        if pool.is_null() {
            return ptr::null_mut();
        }
        let base = ptr::addr_of!((*pool).data) as *const AtlThunkData;
        let diff = td.offset_from(base);
        if !(0..THUNK_POOL_SIZE as isize).contains(&diff) {
            return ptr::null_mut();
        }
        let thunks_base = ptr::addr_of!((*pool).thunks) as *const ThunkCode;
        thunks_base.add(diff as usize) as *mut c_void
    }
}

/// # Safety
/// `thunk` must be a valid pointer returned by `AtlThunk_AllocateData`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn AtlThunk_FreeData(thunk: *mut c_void) {
    if thunk.is_null() {
        return;
    }
    unsafe {
        let td = thunk as *const AtlThunkData;
        let pool = (*td).pool;
        if !pool.is_null()
            && (*pool).free_count.fetch_add(1, Ordering::AcqRel) + 1 == THUNK_POOL_SIZE as i32
        {
            let _ = VirtualFree(pool as *mut c_void, 0, MEM_RELEASE);
        }
    }
}

/// # Safety
/// `thunk` must be a valid pointer returned by `AtlThunk_AllocateData`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn AtlThunk_InitData(
    thunk: *mut c_void,
    proc_ptr: *mut c_void,
    arg: usize,
) {
    if thunk.is_null() {
        return;
    }
    unsafe {
        let td = thunk as *mut AtlThunkData;
        (*td).proc_ptr = proc_ptr;
        (*td).arg = arg;
    }
}
