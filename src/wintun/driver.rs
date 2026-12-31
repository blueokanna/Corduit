//! Driver store operations. Stage a compatible package without interrupting
//! active network adapters or force-deleting existing packages.

use core::mem::{offset_of, size_of, zeroed};
use core::ptr;

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    DICD_GENERATE_ID, GUID_DEVCLASS_NET, SP_DRVINFO_DATA_V2_W, SP_DRVINFO_DETAIL_DATA_W,
    SPDIT_COMPATDRIVER, SPDRP_HARDWAREID, SPOST_NONE, SetupCopyOEMInfW, SetupDiBuildDriverInfoList,
    SetupDiCreateDeviceInfoList, SetupDiCreateDeviceInfoW, SetupDiEnumDriverInfoW,
    SetupDiGetDriverInfoDetailW, SetupDiSetDeviceRegistryPropertyW,
};
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_DATA, ERROR_NO_MORE_ITEMS, ERROR_NOT_SUPPORTED,
    ERROR_WRITE_FAULT, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
use windows_sys::Win32::System::Com::{CoCreateGuid, StringFromGUID2};
use windows_sys::Win32::System::SystemInformation::{
    GetNativeSystemInfo, GetSystemWindowsDirectoryW, PROCESSOR_ARCHITECTURE_AMD64,
    PROCESSOR_ARCHITECTURE_ARM64, SYSTEM_INFO,
};

use super::device::{DevInfoSet, device_data};
use super::{creation, embedded_resources as resources, logger, sys};

const HWID: &str = "Wintun";
// DriverVer in both embedded INFs is 0.14.0.0. This is independent of the
// version of the userspace API. Windows does its own package ranking by date.
const DRIVER_VERSION: u64 = 14 << 32;

fn has_compatible_driver() -> Result<bool, u32> {
    let set = DevInfoSet::new(unsafe {
        SetupDiCreateDeviceInfoList(&GUID_DEVCLASS_NET, ptr::null_mut())
    })?;
    let mut data = device_data();
    let hardware_id = sys::wide(HWID);
    let mut ids = hardware_id.clone();
    if unsafe {
        SetupDiCreateDeviceInfoW(
            set.0,
            ids.as_ptr(),
            &GUID_DEVCLASS_NET,
            ptr::null(),
            ptr::null_mut(),
            DICD_GENERATE_ID,
            &mut data,
        )
    } == 0
    {
        return Err(logger::last_error("Failed to create driver search element"));
    }
    ids.push(0);
    if unsafe {
        SetupDiSetDeviceRegistryPropertyW(
            set.0,
            &mut data,
            SPDRP_HARDWAREID,
            ids.as_ptr().cast(),
            (ids.len() * 2) as u32,
        )
    } == 0
    {
        return Err(logger::last_error("Failed to set hardware ID"));
    }
    if unsafe { SetupDiBuildDriverInfoList(set.0, &mut data, SPDIT_COMPATDRIVER) } == 0 {
        return Err(logger::last_error("Failed to enumerate driver packages"));
    }

    let provider = sys::wide("WireGuard LLC");
    for index in 0..u32::MAX {
        let mut driver: SP_DRVINFO_DATA_V2_W = unsafe { zeroed() };
        driver.cbSize = size_of::<SP_DRVINFO_DATA_V2_W>() as u32;
        if unsafe { SetupDiEnumDriverInfoW(set.0, &data, SPDIT_COMPATDRIVER, index, &mut driver) }
            == 0
        {
            let code = sys::last_error();
            if code == ERROR_NO_MORE_ITEMS {
                break;
            }
            return Err(code);
        }
        // Only a matching hardware ID from this provider can satisfy the ABI.
        if driver.DriverVersion < DRIVER_VERSION
            || !sys::eq_ignore_case(&driver.ProviderName, &provider)
        {
            continue;
        }
        let mut required = 0;
        unsafe {
            SetupDiGetDriverInfoDetailW(set.0, &data, &driver, ptr::null_mut(), 0, &mut required)
        };
        if sys::last_error() != ERROR_INSUFFICIENT_BUFFER {
            return Err(sys::last_error());
        }
        if !(size_of::<SP_DRVINFO_DETAIL_DATA_W>()..=1024 * 1024).contains(&(required as usize)) {
            return Err(ERROR_INVALID_DATA);
        }
        let mut storage = vec![0u64; (required as usize).div_ceil(8)];
        let detail = storage.as_mut_ptr().cast::<SP_DRVINFO_DETAIL_DATA_W>();
        unsafe { (*detail).cbSize = size_of::<SP_DRVINFO_DETAIL_DATA_W>() as u32 };
        if unsafe {
            SetupDiGetDriverInfoDetailW(set.0, &data, &driver, detail, required, ptr::null_mut())
        } == 0
        {
            return Err(sys::last_error());
        }
        let start = offset_of!(SP_DRVINFO_DETAIL_DATA_W, HardwareID);
        let ids = unsafe {
            core::slice::from_raw_parts(
                storage.as_ptr().cast::<u8>().add(start).cast::<u16>(),
                (required as usize - start) / 2,
            )
        };
        if ids.contains(&0) && sys::eq_ignore_case(ids, &hardware_id) {
            return Ok(true);
        }
    }
    // Destroying the device information set releases its driver lists.
    Ok(false)
}

/// SetupAPI on an emulated architecture cannot install a native network
/// device using this path. Reject it before changing the driver store.
pub(super) fn check_native_architecture() -> Result<(), u32> {
    let mut info: SYSTEM_INFO = unsafe { zeroed() };
    unsafe { GetNativeSystemInfo(&mut info) };
    let native = unsafe { info.Anonymous.Anonymous.wProcessorArchitecture };
    if (cfg!(target_arch = "x86_64") && native == PROCESSOR_ARCHITECTURE_AMD64)
        || (cfg!(target_arch = "aarch64") && native == PROCESSOR_ARCHITECTURE_ARM64)
    {
        Ok(())
    } else {
        Err(ERROR_NOT_SUPPORTED)
    }
}

pub fn install() -> Result<(), u32> {
    check_native_architecture()?;
    if has_compatible_driver().map_err(|code| logger::error_code(code, "Wintun driver lookup"))? {
        return Ok(());
    }
    // Stage into the driver store before asking PnP for a new adapter. There
    // is no forced package removal or global adapter disable/enable cycle.
    tracing::info!("Staging Wintun driver 0.14");
    let dir = StagingDirectory::create()?;
    #[cfg(target_arch = "aarch64")]
    let data = [
        resources::WINTUN_ARM64_CAT,
        resources::WINTUN_ARM64_SYS,
        resources::WINTUN_ARM64_INF,
    ];
    #[cfg(not(target_arch = "aarch64"))]
    let data = [
        resources::WINTUN_CAT,
        resources::WINTUN_SYS,
        resources::WINTUN_INF,
    ];
    for (path, bytes) in dir.paths.iter().zip(data) {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|err| io_error(&err))?;
        std::io::Write::write_all(&mut file, bytes).map_err(|err| io_error(&err))?;
    }
    use std::os::windows::ffi::OsStrExt;
    let inf: Vec<_> = dir.paths[2].as_os_str().encode_wide().chain([0]).collect();
    if unsafe {
        SetupCopyOEMInfW(
            inf.as_ptr(),
            ptr::null(),
            SPOST_NONE,
            0,
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(logger::last_error("Could not stage driver in driver store"));
    }
    Ok(())
}

fn io_error(error: &std::io::Error) -> u32 {
    error
        .raw_os_error()
        .map_or(ERROR_WRITE_FAULT, |code| code as u32)
}

struct StagingDirectory {
    dir: std::path::PathBuf,
    paths: [std::path::PathBuf; 3],
}

impl StagingDirectory {
    fn create() -> Result<Self, u32> {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        let mut windows = [0u16; 260];
        let len = unsafe { GetSystemWindowsDirectoryW(windows.as_mut_ptr(), windows.len() as u32) }
            as usize;
        if len == 0 {
            return Err(sys::last_error());
        }
        if len >= windows.len() {
            return Err(ERROR_INSUFFICIENT_BUFFER);
        }
        let mut guid = windows_sys::core::GUID::from_u128(0);
        creation::check_hr(unsafe { CoCreateGuid(&mut guid) })?;
        let mut leaf = [0u16; 39];
        if unsafe { StringFromGUID2(&guid, leaf.as_mut_ptr(), leaf.len() as i32) } != 39 {
            return Err(ERROR_INVALID_DATA);
        }
        let dir = std::path::PathBuf::from(std::ffi::OsString::from_wide(&windows[..len]))
            .join("Temp")
            .join(std::ffi::OsString::from_wide(&leaf[..38]));
        let path: Vec<_> = dir.as_os_str().encode_wide().chain([0]).collect();
        let mut descriptor = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                windows_sys::w!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(sys::last_error());
        }
        let attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let created = unsafe { CreateDirectoryW(path.as_ptr(), &attrs) };
        let error = sys::last_error();
        unsafe { LocalFree(descriptor) };
        if created == 0 {
            return Err(logger::error_code(
                error,
                "CreateDirectoryW for Wintun staging",
            ));
        }
        let paths = ["wintun.cat", "wintun.sys", "wintun.inf"].map(|name| dir.join(name));
        Ok(Self { dir, paths })
    }
}

impl Drop for StagingDirectory {
    fn drop(&mut self) {
        for path in &self.paths {
            if let Err(err) = std::fs::remove_file(path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!("Failed to clean up {} ({err})", path.display());
            }
        }
        if let Err(err) = std::fs::remove_dir(&self.dir) {
            tracing::warn!("Failed to remove driver staging directory ({err})");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_driver_packages_match_their_declared_architecture_and_version() {
        for (inf, sys, cat, machine, platform) in [
            (
                resources::WINTUN_INF,
                resources::WINTUN_SYS,
                resources::WINTUN_CAT,
                0x8664,
                "NTamd64",
            ),
            (
                resources::WINTUN_ARM64_INF,
                resources::WINTUN_ARM64_SYS,
                resources::WINTUN_ARM64_CAT,
                0xaa64,
                "NTarm64",
            ),
        ] {
            let text = String::from_utf8_lossy(inf).to_ascii_lowercase();
            assert!(text.contains(&platform.to_ascii_lowercase()));
            assert!(
                text.lines()
                    .any(|line| line.to_ascii_lowercase().starts_with("driverver")
                        && line.trim().ends_with(",0.14.0.0"))
            );
            assert_eq!(&sys[..2], b"MZ");
            let pe = u32::from_le_bytes(sys[60..64].try_into().unwrap()) as usize;
            assert_eq!(&sys[pe..pe + 4], b"PE\0\0");
            assert_eq!(
                u16::from_le_bytes(sys[pe + 4..pe + 6].try_into().unwrap()),
                machine
            );
            assert!(cat.starts_with(&[0x30, 0x82]));
        }
    }
}
