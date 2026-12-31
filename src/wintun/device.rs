//! Adapter ownership, SetupAPI enumeration and network interface discovery.

use core::mem::{size_of, size_of_val, zeroed};
use core::ptr;
use std::time::{Duration, Instant};

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::*;
use windows_sys::Win32::Devices::Properties::DEVPROP_TYPE_STRING;
use windows_sys::Win32::Foundation::DEVPROPKEY;
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_DEVICE_NOT_AVAILABLE, ERROR_DEVICE_NOT_CONNECTED,
    ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_DATA, ERROR_INVALID_PARAMETER,
    ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_NO_SUCH_DEVICE, ERROR_NO_SUCH_DEVINST,
    ERROR_NOT_FOUND, ERROR_PATH_NOT_FOUND, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Com::{CLSIDFromString, CoCreateGuid, StringFromGUID2};
use windows_sys::Win32::System::Registry::{
    HKEY, KEY_QUERY_VALUE, REG_DWORD, REG_SZ, RegCloseKey, RegQueryValueExW,
};
use windows_sys::core::GUID;

use super::{creation, driver, logger, sys};

const MAX_ADAPTER_NAME: usize = 128;
const MAX_DEVICE_ID: usize = MAX_DEVICE_ID_LEN as usize;
const DEVICE_MUTEX: &str = "Global\\Wintun-Rs-Device-Installation-Mutex";
const DEVICE_NAME: DEVPROPKEY = DEVPROPKEY {
    fmtid: GUID::from_u128(0x3361c968_2f2e_4660_b47e_699cdc4c32b9),
    pid: 3,
};
use windows_sys::Win32::NetworkManagement::Ndis::GUID_DEVINTERFACE_NET;

/// An opened adapter only holds a snapshot. Only a creator owns a software
/// device. Failing a registry lookup while opening can never remove the device.
pub(crate) struct WintunAdapter {
    pub(crate) interface_filename: Vec<u16>,
    luid: u64,
    _owner: Option<CreatedAdapter>,
}

/// Only the device set and instance returned by our own successful creation
/// are eligible for explicit removal. OpenAdapter never constructs this type.
struct CreatedAdapter {
    software: Option<creation::SoftwareDevice>,
    set: DevInfoSet,
    data: SP_DEVINFO_DATA,
}

impl Drop for CreatedAdapter {
    fn drop(&mut self) {
        let saved = sys::last_error();
        drop(self.software.take());
        // Close the software device first, then clean up its phantom devnode.
        // PnP may have already removed it as part of closing the handle.
        let mut node = 0;
        let mut id = [0u16; MAX_DEVICE_ID];
        let got_id = unsafe {
            SetupDiGetDeviceInstanceIdW(
                self.set.0,
                &self.data,
                id.as_mut_ptr(),
                id.len() as u32,
                ptr::null_mut(),
            )
        };
        if got_id != 0
            && unsafe { CM_Locate_DevNodeW(&mut node, id.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) }
                == CR_NO_SUCH_DEVNODE
        {
            unsafe { SetupDiRemoveDevice(self.set.0, &mut self.data) };
        }
        sys::set_last_error(saved);
    }
}

pub(crate) struct DevInfoSet(pub HDEVINFO);

impl DevInfoSet {
    pub fn new(handle: HDEVINFO) -> Result<Self, u32> {
        if handle == -1 || handle == 0 {
            Err(sys::last_error())
        } else {
            Ok(Self(handle))
        }
    }

    fn present() -> Result<Self, u32> {
        let enumerator = sys::wide("SWD\\Wintun");
        Self::new(unsafe {
            SetupDiGetClassDevsW(
                &GUID_DEVCLASS_NET,
                enumerator.as_ptr(),
                ptr::null_mut(),
                DIGCF_PRESENT,
            )
        })
    }

    fn at(&self, index: u32) -> Result<Option<SP_DEVINFO_DATA>, u32> {
        let mut data = device_data();
        if unsafe { SetupDiEnumDeviceInfo(self.0, index, &mut data) } != 0 {
            return Ok(Some(data));
        }
        match sys::last_error() {
            ERROR_NO_MORE_ITEMS => Ok(None),
            code => Err(code),
        }
    }

    fn find(&self, name: &[u16]) -> Result<Option<SP_DEVINFO_DATA>, u32> {
        let mut index = 0;
        while let Some(data) = self.at(index)? {
            let mut kind = 0;
            let mut bytes = 0;
            let mut value = [0u16; MAX_ADAPTER_NAME];
            let ok = unsafe {
                SetupDiGetDevicePropertyW(
                    self.0,
                    &data,
                    &DEVICE_NAME,
                    &mut kind,
                    value.as_mut_ptr().cast(),
                    size_of_val(&value) as u32,
                    &mut bytes,
                    0,
                )
            };
            if ok == 0 {
                let code = sys::last_error();
                // A temporary class-only device has no alias. A name longer
                // than the maximum accepted input cannot match this request.
                if !matches!(code, ERROR_NOT_FOUND | ERROR_INSUFFICIENT_BUFFER) {
                    return Err(code);
                }
            } else {
                let units = bytes as usize / size_of::<u16>();
                if kind != DEVPROP_TYPE_STRING
                    || !bytes.is_multiple_of(2)
                    || units == 0
                    || units > value.len()
                    || value[units - 1] != 0
                {
                    return Err(ERROR_INVALID_DATA);
                }
                if sys::eq_ignore_case(name, &value[..units]) {
                    return Ok(Some(data));
                }
            }
            index += 1;
        }
        Ok(None)
    }
}

impl Drop for DevInfoSet {
    fn drop(&mut self) {
        unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

pub(crate) fn device_data() -> SP_DEVINFO_DATA {
    let mut data: SP_DEVINFO_DATA = unsafe { zeroed() };
    data.cbSize = size_of::<SP_DEVINFO_DATA>() as u32;
    data
}

struct RegistryKey(HKEY);

impl Drop for RegistryKey {
    fn drop(&mut self) {
        unsafe { RegCloseKey(self.0) };
    }
}

impl RegistryKey {
    fn read(&self, name: &[u16], expected_type: u32, bytes: &mut [u8]) -> Result<usize, u32> {
        let mut kind = 0;
        let mut len = bytes.len() as u32;
        let err = unsafe {
            RegQueryValueExW(
                self.0,
                name.as_ptr(),
                ptr::null(),
                &mut kind,
                bytes.as_mut_ptr(),
                &mut len,
            )
        };
        if err != 0 {
            return Err(err);
        }
        if kind != expected_type || len as usize > bytes.len() {
            return Err(ERROR_INVALID_DATA);
        }
        Ok(len as usize)
    }

    fn dword(&self, name: &[u16]) -> Result<u32, u32> {
        let mut bytes = [0u8; 4];
        if self.read(name, REG_DWORD, &mut bytes)? != bytes.len() {
            return Err(ERROR_INVALID_DATA);
        }
        Ok(u32::from_le_bytes(bytes))
    }

    fn guid(&self) -> Result<GUID, u32> {
        let mut bytes = [0u8; 78];
        let len = self.read(&sys::wide("NetCfgInstanceId"), REG_SZ, &mut bytes)?;
        if len != 76 && len != 78 {
            return Err(ERROR_INVALID_DATA);
        }
        let units: [u16; 39] =
            core::array::from_fn(|i| u16::from_le_bytes([bytes[2 * i], bytes[2 * i + 1]]));
        if units[0] != b'{' as u16 || units[37] != b'}' as u16 || units[38] != 0 {
            return Err(ERROR_INVALID_DATA);
        }
        let mut guid = GUID::from_u128(0);
        if unsafe { CLSIDFromString(units.as_ptr(), &mut guid) } < 0 {
            return Err(ERROR_INVALID_DATA);
        }
        Ok(guid)
    }
}

fn interface_path(id: &[u16]) -> Result<Vec<u16>, u32> {
    let mut len = 0;
    let flags = CM_GET_DEVICE_INTERFACE_LIST_PRESENT;
    let cr = unsafe {
        CM_Get_Device_Interface_List_SizeW(&mut len, &GUID_DEVINTERFACE_NET, id.as_ptr(), flags)
    };
    creation::check_cr(cr)?;
    if len <= 1 || len > 32768 {
        return Err(ERROR_DEVICE_NOT_AVAILABLE);
    }
    let mut path = vec![0; len as usize];
    let cr = unsafe {
        CM_Get_Device_Interface_ListW(
            &GUID_DEVINTERFACE_NET,
            id.as_ptr(),
            path.as_mut_ptr(),
            len,
            flags,
        )
    };
    creation::check_cr(cr)?;
    let end = path
        .iter()
        .position(|&unit| unit == 0)
        .ok_or(ERROR_INVALID_DATA)?;
    if end == 0 {
        return Err(ERROR_DEVICE_NOT_AVAILABLE);
    }
    path.truncate(end + 1);
    Ok(path)
}

fn pack_luid(index: u32, if_type: u32) -> Result<u64, u32> {
    if index > 0xffffff || if_type > 0xffff {
        return Err(ERROR_INVALID_DATA);
    }
    Ok((u64::from(index) << 24) | (u64::from(if_type) << 48))
}

fn adapter_data(
    set: &DevInfoSet,
    data: &SP_DEVINFO_DATA,
    id: &[u16],
) -> Result<(Vec<u16>, u64, GUID), u32> {
    let path = interface_path(id)?;
    let key = unsafe {
        SetupDiOpenDevRegKey(set.0, data, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_QUERY_VALUE)
    };
    if key == INVALID_HANDLE_VALUE || key.is_null() {
        return Err(sys::last_error());
    }
    let key = RegistryKey(key);
    let index = key.dword(&sys::wide("NetLuidIndex"))?;
    let if_type = key.dword(&sys::wide("*IfType"))?;
    Ok((path, pack_luid(index, if_type)?, key.guid()?))
}

fn ready_adapter(
    set: &DevInfoSet,
    data: &SP_DEVINFO_DATA,
    id: &[u16],
) -> Result<(WintunAdapter, GUID), u32> {
    // PnP publishes the interface and the network class registry values in
    // separate steps. Wait for both under one deadline.
    let deadline = Instant::now() + Duration::from_secs(15);
    let (interface_filename, luid, guid) = loop {
        match adapter_data(set, data, id) {
            Ok(info) => break info,
            Err(code)
                if matches!(
                    code,
                    ERROR_FILE_NOT_FOUND
                        | ERROR_PATH_NOT_FOUND
                        | ERROR_DEVICE_NOT_CONNECTED
                        | ERROR_NOT_FOUND
                        | ERROR_DEVICE_NOT_AVAILABLE
                        | ERROR_NO_SUCH_DEVINST
                        | ERROR_NO_SUCH_DEVICE
                        | ERROR_MORE_DATA
                        | ERROR_INSUFFICIENT_BUFFER
                ) && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(code) => return Err(logger::error_code(code, "Adapter interface is unavailable")),
        }
    };
    Ok((
        WintunAdapter {
            interface_filename,
            luid,
            _owner: None,
        },
        guid,
    ))
}

fn open(name: &[u16]) -> Result<WintunAdapter, u32> {
    let set = DevInfoSet::present()?;
    let data = set.find(name)?.ok_or(ERROR_NOT_FOUND)?;
    let mut id = [0u16; MAX_DEVICE_ID];
    let ok = unsafe {
        SetupDiGetDeviceInstanceIdW(
            set.0,
            &data,
            id.as_mut_ptr(),
            id.len() as u32,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(sys::last_error());
    }
    ready_adapter(&set, &data, &id).map(|(adapter, _)| adapter)
}

fn create(name: &[u16], tunnel: &[u16]) -> Result<WintunAdapter, u32> {
    let _guard = sys::NamedMutex::acquire(DEVICE_MUTEX)
        .map_err(|code| logger::error_code(code, "Acquire Wintun device mutex"))?;
    if DevInfoSet::present()?.find(name)?.is_some() {
        return Err(ERROR_ALREADY_EXISTS);
    }
    let mut guid = GUID::from_u128(0);
    creation::check_hr(unsafe { CoCreateGuid(&mut guid) })?;
    let mut instance = [0u16; 39];
    if unsafe { StringFromGUID2(&guid, instance.as_mut_ptr(), instance.len() as i32) } != 39 {
        return Err(ERROR_INVALID_DATA);
    }
    driver::install()?;
    let mut description = sys::trim_nul(tunnel).to_vec();
    description.extend(" Tunnel\0".encode_utf16());
    let (owner, id) = creation::create(name, &description, &guid, &instance, DEVICE_NAME)
        .map_err(|code| logger::error_code(code, "Create Wintun software device"))?;
    let set = DevInfoSet::new(unsafe {
        SetupDiCreateDeviceInfoList(&GUID_DEVCLASS_NET, ptr::null_mut())
    })?;
    let mut data = device_data();
    if unsafe { SetupDiOpenDeviceInfoW(set.0, id.as_ptr(), ptr::null_mut(), 0, &mut data) } == 0 {
        return Err(sys::last_error());
    }
    let owner = CreatedAdapter {
        software: Some(owner),
        set,
        data,
    };
    let (mut adapter, connection_id) = ready_adapter(&owner.set, &owner.data, &id)?;
    // A failed creation must never change an unrelated adapter's alias.
    let error = sys::nci_set_connection_name(&connection_id, name);
    if error != 0 {
        return Err(logger::error_code(error, "Failed to set adapter name"));
    }
    adapter._owner = Some(owner);
    Ok(adapter)
}

// SAFETY: The software device and SetupAPI handles are exclusively owned.
// They are only used again by Drop, after the last session reference is gone.
unsafe impl Send for CreatedAdapter {}
unsafe impl Sync for CreatedAdapter {}

fn adapter_name(value: &str) -> std::io::Result<Vec<u16>> {
    if value.trim().is_empty() || value.contains('\0') {
        return Err(super::os_error(ERROR_INVALID_PARAMETER));
    }
    if value.encode_utf16().take(MAX_ADAPTER_NAME).count() == MAX_ADAPTER_NAME {
        return Err(super::os_error(
            windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW,
        ));
    }
    Ok(sys::wide(value))
}

impl WintunAdapter {
    pub(crate) fn open_or_create(name: &str) -> std::io::Result<Self> {
        super::check_platform()?;
        let name = adapter_name(name)?;
        match open(&name) {
            Ok(adapter) => Ok(adapter),
            Err(ERROR_NOT_FOUND) => match create(&name, &sys::wide("Corduit")) {
                Err(ERROR_ALREADY_EXISTS) => open(&name),
                result => result,
            },
            Err(error) => Err(error),
        }
        .map_err(super::os_error)
    }

    #[cfg(test)]
    pub(crate) fn create(name: &str) -> std::io::Result<Self> {
        create(&adapter_name(name)?, &sys::wide("Corduit")).map_err(super::os_error)
    }

    pub(crate) fn luid(&self) -> u64 {
        self.luid
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;

    #[test]
    fn luid_fields_have_the_windows_bit_offsets() {
        let adapter = WintunAdapter {
            interface_filename: Vec::new(),
            luid: pack_luid(0x123456, 0x16).unwrap(),
            _owner: None,
        };
        let luid = adapter.luid();
        assert_eq!(luid, 0x0016_1234_5600_0000);
        assert_eq!(pack_luid(0x1000000, 1), Err(ERROR_INVALID_DATA));
        assert_eq!(pack_luid(1, 0x10000), Err(ERROR_INVALID_DATA));
    }

    #[test]
    fn lookup_does_not_create_a_missing_adapter() {
        let name = adapter_name(&format!("Missing-Corduit-{}", std::process::id())).unwrap();
        assert!(matches!(open(&name), Err(ERROR_NOT_FOUND)));
    }

    #[test]
    fn utf16_names_stop_at_the_documented_limit() {
        for invalid in ["", " ", "my\0adapter"] {
            assert_eq!(
                adapter_name(invalid).unwrap_err().raw_os_error(),
                Some(ERROR_INVALID_PARAMETER as i32)
            );
        }
        let limit = "\u{540d}".repeat(MAX_ADAPTER_NAME - 1);
        assert_eq!(adapter_name(&limit).unwrap().len(), MAX_ADAPTER_NAME);
        assert_eq!(
            adapter_name(&(limit + "x")).unwrap_err().raw_os_error(),
            Some(ERROR_BUFFER_OVERFLOW as i32)
        );
    }
}
