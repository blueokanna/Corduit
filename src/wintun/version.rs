//! `WintunGetRunningDriverVersion` and driver-module inspection.

use core::ffi::c_void;

use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};

use super::logger;
use super::sys;
use super::sys::diagnostics::{
    RtlProcessModuleInformation, RtlProcessModules, STATUS_INFO_LENGTH_MISMATCH,
    SYSTEM_MODULE_INFORMATION,
};

const ERROR_VERSION_PARSE_ERROR: u32 = 0x0000_0589;
const ERROR_INVALID_DATA: u32 = 13;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const MAX_VERSION_INFO_BYTES: u32 = 16 * 1024 * 1024;
const MAX_MODULE_BUFFER_BYTES: u32 = 64 * 1024 * 1024;

/// Extracts `VS_FIXEDFILEINFO.dwFileVersionMS` from a PE file on disk.
fn version_of_file(path: &[u16]) -> u32 {
    let mut zero = 0u32;
    let len = unsafe { GetFileVersionInfoSizeW(path.as_ptr(), &mut zero) };
    if len == 0 {
        let code = sys::last_error();
        logger::error_code(
            code,
            format!(
                "Failed to query {} version info size",
                String::from_utf16_lossy(&path[..path.len().saturating_sub(1)])
            ),
        );
        sys::set_last_error(code);
        return 0;
    }
    if len > MAX_VERSION_INFO_BYTES {
        sys::set_last_error(ERROR_INVALID_DATA);
        return 0;
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    let ok = unsafe { GetFileVersionInfoW(path.as_ptr(), 0, len, buf.as_mut_ptr() as *mut c_void) };
    if ok == 0 {
        logger::last_error("Failed to get driver version info");
        return 0;
    }
    let root = sys::wide("\\");
    let mut fixed_ptr: *mut c_void = core::ptr::null_mut();
    let mut fixed_len = 0u32;
    let ok = unsafe {
        VerQueryValueW(
            buf.as_ptr() as *const c_void,
            root.as_ptr(),
            &mut fixed_ptr,
            &mut fixed_len,
        )
    };
    let info = unsafe { core::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), len as usize) };
    let Some(version) = (ok != 0)
        .then(|| parse_version(info, fixed_ptr, fixed_len))
        .flatten()
    else {
        logger::error_code(ERROR_INVALID_DATA, "Invalid driver version information");
        sys::set_last_error(ERROR_INVALID_DATA);
        return 0;
    };
    if version == 0 {
        tracing::warn!("Determined driver version, but was v0.0, so returning failure");
        sys::set_last_error(ERROR_VERSION_PARSE_ERROR);
    }
    version
}

fn parse_version(info: &[u8], fixed: *const c_void, length: u32) -> Option<u32> {
    let start = (fixed as usize).checked_sub(info.as_ptr() as usize)?;
    let end = start.checked_add(length as usize)?;
    let fixed = info.get(start..end)?;
    // VS_FIXEDFILEINFO begins with dwSignature, dwStrucVersion and dwFileVersionMS.
    if fixed.len() < 52 || fixed[..4] != 0xfeef04bdu32.to_le_bytes() {
        return None;
    }
    Some(u32::from_le_bytes(fixed[8..12].try_into().ok()?))
}

pub fn get_running_driver_version() -> u32 {
    let mut buf_size: u32 = 128 * 1024;
    let mut modules: Vec<u64>;
    let available_bytes = loop {
        let words = (buf_size as usize).div_ceil(8);
        modules = vec![0u64; words];
        let mut needed: u32 = 0;
        let status = unsafe {
            sys::diagnostics::NtQuerySystemInformation(
                SYSTEM_MODULE_INFORMATION,
                modules.as_mut_ptr() as *mut c_void,
                buf_size,
                &mut needed,
            )
        };
        if status >= 0 {
            if needed < 4 || needed > buf_size {
                sys::set_last_error(ERROR_INVALID_DATA);
                return 0;
            }
            break needed as usize;
        }
        if status == STATUS_INFO_LENGTH_MISMATCH {
            // Grow to the returned requirement (with headroom for racing loads).
            let next = needed
                .max(buf_size.saturating_mul(2))
                .max(buf_size.saturating_add(0x10000));
            if next > MAX_MODULE_BUFFER_BYTES {
                tracing::error!(
                    "{}",
                    "Kernel module list exceeds the safe 64 MiB buffer limit"
                );
                sys::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return 0;
            }
            buf_size = next;
            continue;
        }
        tracing::error!(
            "{}",
            &format!(
                "Failed to enumerate drivers (status: 0x{:x})",
                status as u32
            )
        );
        let dos = unsafe { sys::diagnostics::RtlNtStatusToDosError(status) };
        sys::set_last_error(dos);
        return 0;
    };

    let base = modules.as_ptr() as *const u8;
    let count = unsafe { *(base as *const u32) } as usize;
    let module_offset = core::mem::offset_of!(RtlProcessModules, modules);
    let module_stride = core::mem::size_of::<RtlProcessModuleInformation>();
    let required_bytes = count
        .checked_mul(module_stride)
        .and_then(|v| v.checked_add(module_offset));
    if required_bytes.is_none_or(|size| size > available_bytes) {
        // The kernel reply is internally inconsistent; never index out of bounds.
        sys::set_last_error(ERROR_INVALID_DATA);
        return 0;
    }
    for i in (0..count).rev() {
        let ptr = unsafe { base.add(module_offset + i * module_stride) }
            as *const RtlProcessModuleInformation;
        let m = unsafe { &*ptr };
        let path_bytes = &m.full_path_name;
        let off = m.offset_to_file_name as usize;
        if off == 0 || off >= path_bytes.len() || path_bytes[off - 1] != b'\\' {
            continue;
        }
        let name = &path_bytes[off..];
        let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        if !name[..end].eq_ignore_ascii_case(b"wintun.sys") {
            continue;
        }
        let full_end = path_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(path_bytes.len());
        if full_end == path_bytes.len() || off >= full_end || path_bytes[0] != b'\\' {
            sys::set_last_error(ERROR_INVALID_DATA);
            return 0;
        }
        let mut file_path: Vec<u16> = "\\\\?\\GLOBALROOT".encode_utf16().collect();
        file_path.extend(path_bytes[..full_end].iter().map(|&b| b as u16));
        file_path.push(0);
        let version = version_of_file(&file_path);
        if version == 0 {
            let err = sys::last_error();
            sys::set_last_error(if err != 0 { err } else { ERROR_FILE_NOT_FOUND });
        } else {
            sys::set_last_error(0);
        }
        return version;
    }
    sys::set_last_error(ERROR_FILE_NOT_FOUND);
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_value_is_bounded_and_has_the_fixed_file_signature() {
        let mut buffer = [0u8; 53];
        buffer[1..5].copy_from_slice(&0xfeef04bdu32.to_le_bytes());
        buffer[9..13].copy_from_slice(&14u32.to_le_bytes());
        let start = buffer.as_ptr().wrapping_add(1).cast();
        assert_eq!(parse_version(&buffer, start, 52), Some(14));
        assert_eq!(parse_version(&buffer, start, 51), None);
        assert_eq!(parse_version(&buffer, start, 53), None);
        assert_eq!(parse_version(&buffer, core::ptr::null(), 52), None);
        buffer[1] = 0;
        assert_eq!(parse_version(&buffer, start, 52), None);
    }
}
