//! Win32 and NT helpers shared by the implementation.

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BUFFER_OVERFLOW, ERROR_INVALID_PARAMETER, ERROR_TIMEOUT, FreeLibrary,
    HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Foundation::{GetLastError, SetLastError};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW};
use windows_sys::Win32::System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject};
use windows_sys::core::{GUID, PCWSTR};

pub const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

/// Encode a Rust string as a NUL-terminated UTF-16 buffer.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Copy through the first NUL, reading at most `N` code units. The caller
/// guarantees readable memory through that NUL or the specified bound.
pub unsafe fn copy_wide<const N: usize>(ptr: *const u16) -> Result<[u16; N], u32> {
    if ptr.is_null() {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let mut units = [0; N];
    for (i, unit) in units.iter_mut().enumerate() {
        *unit = unsafe { ptr.add(i).read_unaligned() };
        if *unit == 0 {
            return if i == 0 {
                Err(ERROR_INVALID_PARAMETER)
            } else {
                Ok(units)
            };
        }
    }
    Err(ERROR_BUFFER_OVERFLOW)
}

pub fn last_error() -> u32 {
    unsafe { GetLastError() }
}

pub fn set_last_error(code: u32) {
    unsafe { SetLastError(code) };
}

/// Case-insensitive comparison matching `_wcsicmp` for adapter names.
pub fn eq_ignore_case(a: &[u16], b: &[u16]) -> bool {
    // CompareStringOrdinal with bIgnoreCase=TRUE; names are short.
    let a = trim_nul(a);
    let b = trim_nul(b);
    let ord = unsafe {
        windows_sys::Win32::Globalization::CompareStringOrdinal(
            a.as_ptr(),
            a.len() as i32,
            b.as_ptr(),
            b.len() as i32,
            1,
        )
    };
    ord == 2 // CSTR_EQUAL
}

pub fn trim_nul(s: &[u16]) -> &[u16] {
    match s.iter().position(|&c| c == 0) {
        Some(i) => &s[..i],
        None => s,
    }
}

/// Serialize operations across services and interactive logons.
pub struct NamedMutex {
    handle: HANDLE,
}

impl NamedMutex {
    pub fn acquire(name: &str) -> Result<Self, u32> {
        let name_w = wide(name);
        let handle = unsafe { CreateMutexW(core::ptr::null(), 0, name_w.as_ptr()) };
        if handle.is_null() {
            return Err(last_error());
        }
        let wait = unsafe { WaitForSingleObject(handle, 60_000) };
        if wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED {
            Ok(Self { handle })
        } else {
            let err = if wait == WAIT_TIMEOUT {
                ERROR_TIMEOUT
            } else {
                last_error()
            };
            unsafe { CloseHandle(handle) };
            Err(if err != 0 { err } else { 31 })
        }
    }
}

impl Drop for NamedMutex {
    fn drop(&mut self) {
        let saved = last_error();
        unsafe {
            ReleaseMutex(self.handle);
            CloseHandle(self.handle);
        }
        set_last_error(saved);
    }
}

type NciSetConnectionNameFn = unsafe extern "system" fn(*const GUID, PCWSTR) -> u32;

/// Only needed during creation. Balance the load even when the export is missing.
pub fn nci_set_connection_name(guid: &GUID, name: &[u16]) -> u32 {
    let module = unsafe {
        LoadLibraryExW(
            windows_sys::w!("nci.dll"),
            core::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        return last_error();
    }
    let result = match unsafe { GetProcAddress(module, c"NciSetConnectionName".as_ptr().cast()) } {
        Some(proc) => {
            let func: NciSetConnectionNameFn = unsafe { core::mem::transmute(proc) };
            unsafe { func(guid, name.as_ptr()) }
        }
        None => last_error(),
    };
    unsafe { FreeLibrary(module) };
    result
}

// ---- ntdll -----------------------------------------------------------------

#[cfg(test)]
pub(super) mod diagnostics {
    use core::ffi::c_void;
    pub const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
    pub const SYSTEM_MODULE_INFORMATION: u32 = 11;

    #[repr(C)]
    pub struct RtlProcessModuleInformation {
        pub section: *mut c_void,
        pub mapped_base: *mut c_void,
        pub image_base: *mut c_void,
        pub image_size: u32,
        pub flags: u32,
        pub load_order_index: u16,
        pub init_order_index: u16,
        pub load_count: u16,
        pub offset_to_file_name: u16,
        pub full_path_name: [u8; 256],
    }

    #[repr(C)]
    pub struct RtlProcessModules {
        pub number_of_modules: u32,
        pub modules: [RtlProcessModuleInformation; 1],
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        pub fn NtQuerySystemInformation(
            class: u32,
            info: *mut c_void,
            len: u32,
            ret_len: *mut u32,
        ) -> i32;
        pub fn RtlNtStatusToDosError(status: i32) -> u32;
    }
}
