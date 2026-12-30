//! Software device creation and ownership. Each SwDeviceCreate call has a
//! distinct token. A delayed callback can neither use a dead caller's stack
//! nor complete the next request.

use core::ffi::c_void;
use core::mem::{size_of, size_of_val};
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::time::Duration;

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_Device_IDW, CM_LOCATE_DEVNODE_NORMAL, CM_LOCATE_DEVNODE_PHANTOM, CM_Locate_DevNodeW,
    CM_MapCrToWin32Err, CM_Open_DevNode_Key, CM_REGISTRY_SOFTWARE, CR_SUCCESS, GUID_DEVCLASS_NET,
    MAX_DEVICE_ID_LEN, RegDisposition_OpenAlways,
};
use windows_sys::Win32::Devices::Enumeration::Pnp::{
    HSWDEVICE, SW_DEVICE_CREATE_INFO, SWDeviceCapabilitiesDriverRequired,
    SWDeviceCapabilitiesSilentInstall, SwDeviceClose, SwDeviceCreate,
};
use windows_sys::Win32::Devices::Properties::{
    DEVPKEY_Device_ClassGuid, DEVPKEY_Device_FriendlyName, DEVPROP_STORE_SYSTEM, DEVPROP_TYPE_GUID,
    DEVPROP_TYPE_STRING, DEVPROPCOMPKEY, DEVPROPERTY,
};
use windows_sys::Win32::Foundation::DEVPROPKEY;
use windows_sys::Win32::Foundation::{ERROR_GEN_FAILURE, ERROR_INVALID_DATA, ERROR_TIMEOUT};
use windows_sys::Win32::System::Registry::{
    KEY_SET_VALUE, REG_BINARY, RegCloseKey, RegSetValueExW,
};
use windows_sys::core::{GUID, HRESULT};

use super::{logger, sys};

type InstanceId = [u16; MAX_DEVICE_ID_LEN as usize];
type Completion = Result<InstanceId, u32>;
static PENDING: Mutex<BTreeMap<usize, SyncSender<Completion>>> = Mutex::new(BTreeMap::new());
static NEXT_TOKEN: AtomicUsize = AtomicUsize::new(1);

pub(crate) fn check_cr(cr: u32) -> Result<(), u32> {
    if cr == CR_SUCCESS {
        Ok(())
    } else {
        Err(unsafe { CM_MapCrToWin32Err(cr, ERROR_GEN_FAILURE) })
    }
}

pub(crate) fn check_hr(hr: HRESULT) -> Result<(), u32> {
    if hr >= 0 {
        Ok(())
    } else if hr as u32 & 0xffff0000 == 0x80070000 {
        Err(hr as u32 & 0xffff)
    } else {
        Err(hr as u32)
    }
}

struct PendingCreate {
    token: usize,
    receiver: Receiver<Completion>,
}

impl PendingCreate {
    fn new() -> Self {
        let (sender, receiver) = sync_channel(1);
        let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
        PENDING
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(token, sender);
        Self { token, receiver }
    }

    fn wait(&self, timeout: Duration) -> Completion {
        self.receiver
            .recv_timeout(timeout)
            .unwrap_or_else(|err| match err {
                RecvTimeoutError::Timeout => Err(ERROR_TIMEOUT),
                RecvTimeoutError::Disconnected => Err(ERROR_GEN_FAILURE),
            })
    }
}

impl Drop for PendingCreate {
    fn drop(&mut self) {
        PENDING
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.token);
    }
}

unsafe extern "system" fn on_create(
    _device: HSWDEVICE,
    result: HRESULT,
    context: *const c_void,
    id: *const u16,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let sender = PENDING
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&(context as usize));
        if let Some(sender) = sender {
            let outcome = check_hr(result)
                .and_then(|_| unsafe { sys::copy_wide::<{ MAX_DEVICE_ID_LEN as usize }>(id) });
            let _ = sender.try_send(outcome);
        }
    }));
}

pub struct SoftwareDevice(HSWDEVICE);

impl Drop for SoftwareDevice {
    fn drop(&mut self) {
        // The default software-device lifetime is tied to its handle.
        unsafe { SwDeviceClose(self.0) };
    }
}

fn property(key: DEVPROPKEY, kind: u32, size: usize, value: *const c_void) -> DEVPROPERTY {
    DEVPROPERTY {
        CompKey: DEVPROPCOMPKEY {
            Key: key,
            Store: DEVPROP_STORE_SYSTEM,
            LocaleName: ptr::null(),
        },
        Type: kind,
        BufferSize: size as u32,
        Buffer: value.cast_mut(),
    }
}

fn start(
    root: &[u16],
    instance: &[u16],
    description: &[u16],
    ids: &[u16],
    properties: &[DEVPROPERTY],
) -> Result<(SoftwareDevice, InstanceId), u32> {
    let info = SW_DEVICE_CREATE_INFO {
        cbSize: size_of::<SW_DEVICE_CREATE_INFO>() as u32,
        pszInstanceId: instance.as_ptr(),
        pszzHardwareIds: ids.as_ptr(),
        pszzCompatibleIds: ptr::null(),
        pContainerId: ptr::null(),
        CapabilityFlags: (SWDeviceCapabilitiesSilentInstall | SWDeviceCapabilitiesDriverRequired)
            as u32,
        pszDeviceDescription: description.as_ptr(),
        pszDeviceLocation: ptr::null(),
        pSecurityDescriptor: ptr::null(),
    };
    let pending = PendingCreate::new();
    let mut raw = ptr::null_mut();
    let hr = unsafe {
        SwDeviceCreate(
            windows_sys::w!("Wintun"),
            root.as_ptr(),
            &info,
            properties.len() as u32,
            properties.as_ptr(),
            Some(on_create),
            ptr::without_provenance(pending.token),
            &mut raw,
        )
    };
    check_hr(hr)?;
    if raw.is_null() {
        return Err(ERROR_INVALID_DATA);
    }
    let device = SoftwareDevice(raw);
    let result = pending.wait(Duration::from_secs(30));
    drop(pending);
    Ok((device, result?))
}

fn suggest_instance_id(id: &InstanceId, guid: &GUID) -> Result<(), u32> {
    let mut node = 0;
    check_cr(unsafe { CM_Locate_DevNodeW(&mut node, id.as_ptr(), CM_LOCATE_DEVNODE_PHANTOM) })?;
    let mut key = ptr::null_mut();
    check_cr(unsafe {
        CM_Open_DevNode_Key(
            node,
            KEY_SET_VALUE,
            0,
            RegDisposition_OpenAlways,
            &mut key,
            CM_REGISTRY_SOFTWARE,
        )
    })?;
    let error = unsafe {
        RegSetValueExW(
            key,
            windows_sys::w!("SuggestedInstanceId"),
            0,
            REG_BINARY,
            ptr::from_ref(guid).cast(),
            size_of::<GUID>() as u32,
        )
    };
    unsafe { RegCloseKey(key) };
    if error == 0 { Ok(()) } else { Err(error) }
}

pub fn create(
    name: &[u16],
    description: &[u16],
    guid: &GUID,
    instance: &[u16],
    name_key: DEVPROPKEY,
) -> Result<(SoftwareDevice, InstanceId), u32> {
    let mut root = 0;
    check_cr(unsafe { CM_Locate_DevNodeW(&mut root, ptr::null(), CM_LOCATE_DEVNODE_NORMAL) })?;
    let mut parent = [0; MAX_DEVICE_ID_LEN as usize];
    check_cr(unsafe { CM_Get_Device_IDW(root, parent.as_mut_ptr(), parent.len() as u32, 0) })?;

    // Windows 10 uses the software key of the temporary class-only device to
    // select the network instance GUID when the real device is installed.
    let class = GUID_DEVCLASS_NET;
    let class_property = property(
        DEVPKEY_Device_ClassGuid,
        DEVPROP_TYPE_GUID,
        size_of::<GUID>(),
        ptr::from_ref(&class).cast(),
    );
    let (stub, id) = start(&parent, instance, description, &[0, 0], &[class_property])
        .map_err(|e| logger::error_code(e, "Failed to create software device stub"))?;
    suggest_instance_id(&id, guid)?;
    drop(stub);

    let mut ids = sys::wide("Wintun");
    ids.push(0); // REG_MULTI_SZ
    let properties = [
        property(
            name_key,
            DEVPROP_TYPE_STRING,
            size_of_val(name),
            name.as_ptr().cast(),
        ),
        property(
            DEVPKEY_Device_FriendlyName,
            DEVPROP_TYPE_STRING,
            size_of_val(description),
            description.as_ptr().cast(),
        ),
    ];
    start(&parent, instance, description, &ids, &properties)
        .map_err(|e| logger::error_code(e, "Failed to create software device"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_callback_after_timeout_cannot_complete_next_request() {
        let expired = PendingCreate::new();
        let token = expired.token;
        assert_eq!(expired.wait(Duration::ZERO), Err(ERROR_TIMEOUT));
        drop(expired);
        let current = PendingCreate::new();
        let id = sys::wide("SWD\\Wintun\\test");
        unsafe {
            on_create(
                ptr::null_mut(),
                0,
                ptr::without_provenance(token),
                id.as_ptr(),
            )
        };
        assert_eq!(current.wait(Duration::ZERO), Err(ERROR_TIMEOUT));
        unsafe {
            on_create(
                ptr::null_mut(),
                0,
                ptr::without_provenance(current.token),
                id.as_ptr(),
            )
        };
        assert_eq!(&current.wait(Duration::ZERO).unwrap()[..id.len()], id);
    }

    #[test]
    fn callback_errors_and_absent_instance_ids_fail_closed() {
        for (hr, expected) in [(0x80070005u32 as i32, 5), (0, 87)] {
            let pending = PendingCreate::new();
            unsafe {
                on_create(
                    ptr::null_mut(),
                    hr,
                    ptr::without_provenance(pending.token),
                    ptr::null(),
                )
            };
            assert_eq!(pending.wait(Duration::ZERO), Err(expected));
        }
    }
}
