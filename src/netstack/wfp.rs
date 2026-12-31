//! Opt-in Windows Filtering Platform policy for Wintun and local TCP redirection.
//! [`super::WindowsRouteManager::guard_applications`] installs paired IPv4 and
//! IPv6 ALE connect filters. WFP blocks off-interface connections from the selected
//! executables. The host remains responsible for routes, DNS and TUN forwarding.
//! Loopback stays available for local proxies. The optional PID policy adds a
//! kernel check on the owning process. Separate services have their own PID.

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::{GUID, PCWSTR, PWSTR};

const LAYERS: [GUID; 2] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
];

// These are registered by platform/windows/wfp/corduit_pid.c, in layer order.
const PROCESS_CALLOUTS: [GUID; 2] = [
    GUID::from_u128(0x10709ea8_044d_4163_a38a_247d91482204),
    GUID::from_u128(0x10709ea8_044d_4163_a38a_247d91482206),
];
const REDIRECT_CALLOUTS: [GUID; 2] = [
    GUID::from_u128(0x10709ea8_044d_4163_a38a_247d91482304),
    GUID::from_u128(0x10709ea8_044d_4163_a38a_247d91482306),
];

fn status(operation: &str, code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        let error = io::Error::from_raw_os_error(code as i32);
        tracing::error!(%error, operation, "Windows Filtering Platform operation failed");
        #[cfg(test)]
        eprintln!("{operation}: {error}");
        Err(error)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

struct AppId(*mut FWP_BYTE_BLOB);

struct FilterTarget {
    app: AppId,
    pid: Option<u32>,
}

impl AppId {
    fn resolve(path: &Path) -> io::Result<Self> {
        let disk = |p: &Path| {
            p.is_absolute()
                && matches!(p.components().next(), Some(Component::Prefix(prefix))
                if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
        };
        if !disk(path) {
            return Err(invalid("WFP requires an absolute drive path"));
        }
        let path = path.canonicalize()?;
        if !disk(&path) || !path.is_file() {
            return Err(invalid("Expected an executable file on a drive"));
        }
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let name = wide.strip_prefix(&[92, 92, 63, 92]).unwrap_or(&wide);
        let mut blob = ptr::null_mut();
        status("FwpmGetAppIdFromFileName0", unsafe {
            FwpmGetAppIdFromFileName0(PCWSTR(name.as_ptr()), &mut blob)
        })?;
        if blob.is_null() {
            return Err(io::Error::other("WFP returned no application ID"));
        }
        let id = Self(blob);
        let data = unsafe { &*id.0 };
        if data.size == 0 || data.data.is_null() || data.size > 131072 {
            return Err(io::Error::other("Invalid WFP application ID"));
        }
        Ok(id)
    }

    fn bytes(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts((*self.0).data, (*self.0).size as usize) }
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        unsafe { FwpmFreeMemory0(&mut self.0.cast()) };
    }
}

fn applications(paths: &[PathBuf]) -> io::Result<Vec<AppId>> {
    if !(1..=256).contains(&paths.len()) {
        return Err(invalid("Expected 1 to 256 executable paths"));
    }
    let owner = AppId::resolve(&std::env::current_exe()?)?;
    let mut ids = paths
        .iter()
        .map(|p| AppId::resolve(p))
        .collect::<io::Result<Vec<_>>>()?;
    if ids.iter().any(|id| id.bytes() == owner.bytes()) {
        return Err(invalid(
            "The engine executable must keep its physical egress",
        ));
    }
    ids.sort_unstable_by(|a, b| a.bytes().cmp(b.bytes()));
    ids.dedup_by(|a, b| a.bytes() == b.bytes());
    Ok(ids)
}

/// A dynamic local BFE session. Dropping it removes only its own filters.
/// A BFE restart or process exit also ends protection. The host must reinstall
/// after a service restart or when a replacement adapter gets a new LUID.
#[must_use = "dropping the WFP session removes its filters"]
#[derive(Debug)]
pub struct AppRouteGuard {
    engine: HANDLE,
    filters: Vec<u64>,
    processes: Vec<OwnedHandle>,
}

// SAFETY: The BFE handle is not thread-affine. Only the constructor mutates
// its transaction. Shared references expose immutable IDs, never the handle.
unsafe impl Send for AppRouteGuard {}
unsafe impl Sync for AppRouteGuard {}

impl AppRouteGuard {
    fn open() -> io::Result<Self> {
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: 5000,
            ..Default::default()
        };
        let mut engine = HANDLE::default();
        status("FwpmEngineOpen0", unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                Some(&session),
                &mut engine,
            )
        })?;
        Ok(Self {
            engine,
            filters: Vec::new(),
            processes: Vec::new(),
        })
    }

    pub(super) fn attach(luid: u64, paths: &[PathBuf]) -> io::Result<Self> {
        if luid == 0 {
            return Err(invalid("Missing TUN interface LUID"));
        }
        let ids = applications(paths)?
            .into_iter()
            .map(|app| FilterTarget { app, pid: None })
            .collect::<Vec<_>>();
        Self::open()?.install(luid, &ids)
    }

    pub(super) fn attach_processes(luid: u64, pids: &[u32]) -> io::Result<Self> {
        if luid == 0 {
            return Err(invalid("Missing TUN interface LUID"));
        }
        let (session, ids) = Self::processes(pids)?;
        for (layer, key) in LAYERS.into_iter().zip(PROCESS_CALLOUTS) {
            session.require_callout(layer, key, 0)?;
        }
        session.install(luid, &ids)
    }

    fn processes(pids: &[u32]) -> io::Result<(Self, Vec<FilterTarget>)> {
        if !(1..=256).contains(&pids.len()) {
            return Err(invalid("Expected 1..=256 process IDs"));
        }
        let mut pids = pids.to_vec();
        pids.sort_unstable();
        pids.dedup();
        if pids.contains(&0) || pids.contains(&std::process::id()) {
            return Err(invalid("Cannot filter PID zero or the current engine"));
        }
        let mut session = Self::open()?;
        let mut ids = Vec::with_capacity(pids.len());
        let mut path = vec![0u16; 32768];
        for pid in pids {
            // SAFETY: A successful open transfers one process handle to the
            // session. It stays live until the BFE engine has closed.
            let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }?;
            let process = unsafe { OwnedHandle::from_raw_handle(raw.0) };
            let mut size = path.len() as u32;
            // SAFETY: size counts writable UTF-16 units in the borrowed buffer.
            unsafe {
                QueryFullProcessImageNameW(
                    HANDLE(process.as_raw_handle()),
                    PROCESS_NAME_WIN32,
                    PWSTR(path.as_mut_ptr()),
                    &mut size,
                )?;
            }
            let name = String::from_utf16(&path[..size as usize])
                .map_err(|_| invalid("Invalid process path"))?;
            ids.push(FilterTarget {
                app: AppId::resolve(Path::new(&name))?,
                pid: Some(pid),
            });
            session.processes.push(process);
        }
        Ok((session, ids))
    }

    fn require_callout(&self, layer: GUID, key: GUID, flags: u32) -> io::Result<()> {
        let mut name: Vec<u16> = "Corduit process egress\0".encode_utf16().collect();
        let callout = FWPM_CALLOUT0 {
            calloutKey: key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                ..Default::default()
            },
            applicableLayer: layer,
            flags,
            ..Default::default()
        };
        status("FwpmCalloutAdd0", unsafe {
            FwpmCalloutAdd0(self.engine, &callout, None, None)
        })?;
        let mut found: *mut FWPM_CALLOUT0 = ptr::null_mut();
        status("FwpmCalloutGetByKey0", unsafe {
            FwpmCalloutGetByKey0(self.engine, &key, &mut found)
        })?;
        if found.is_null() {
            return Err(io::Error::other("WFP returned no callout"));
        }
        // SAFETY: Read the result of a successful lookup and release it once.
        let registered = unsafe {
            let flags = (*found).flags;
            FwpmFreeMemory0(&mut found.cast());
            flags & FWPM_CALLOUT_FLAG_REGISTERED != 0
        };
        if !registered {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Corduit PID callout driver is not registered. Verify the Microsoft-signed package and start CorduitPid before enabling the policy",
            ));
        }
        Ok(())
    }

    fn transaction(mut self, apply: impl FnOnce(&mut Self) -> io::Result<()>) -> io::Result<Self> {
        status("FwpmTransactionBegin0", unsafe {
            FwpmTransactionBegin0(self.engine, 0)
        })?;
        let result = apply(&mut self).and_then(|()| {
            status("FwpmTransactionCommit0", unsafe {
                FwpmTransactionCommit0(self.engine)
            })
        });
        if let Err(error) = result {
            unsafe { FwpmTransactionAbort0(self.engine) };
            return Err(error);
        }
        Ok(self)
    }

    fn install(self, luid: u64, ids: &[FilterTarget]) -> io::Result<Self> {
        self.transaction(|session| {
            session.filters.reserve_exact(ids.len() * LAYERS.len());
            for FilterTarget { app, pid } in ids {
                for (index, layer) in LAYERS.into_iter().enumerate() {
                    session.add(
                        app,
                        luid,
                        layer,
                        pid.map(|pid| (pid, PROCESS_CALLOUTS[index])),
                    )?;
                }
            }
            Ok(())
        })
    }

    /// Activate the kernel redirect only after both local listeners are ready.
    pub(crate) fn redirect_tcp(pids: &[u32], ports: [u16; 2]) -> io::Result<Self> {
        if ports.contains(&0) {
            return Err(invalid("Expected two local TCP listeners"));
        }
        let (session, ids) = Self::processes(pids)?;
        let layers = [
            FWPM_LAYER_ALE_CONNECT_REDIRECT_V4,
            FWPM_LAYER_ALE_CONNECT_REDIRECT_V6,
        ];
        for (layer, key) in layers.into_iter().zip(REDIRECT_CALLOUTS) {
            session.require_callout(layer, key, FWPM_CALLOUT_FLAG_USES_PROVIDER_CONTEXT)?;
        }
        session.transaction(|session| {
            session.filters.reserve_exact(ids.len() * layers.len());
            for FilterTarget { app, pid } in ids {
                let pid = pid.ok_or_else(|| invalid("A TCP redirect requires an explicit PID"))?;
                let context = session.redirect_context(pid, ports)?;
                for (layer, key) in layers.into_iter().zip(REDIRECT_CALLOUTS) {
                    session.add_redirect(&app, layer, key, context)?;
                }
            }
            Ok(())
        })
    }

    fn redirect_context(&self, pid: u32, ports: [u16; 2]) -> io::Result<GUID> {
        let key = GUID::new()?;
        let mut name: Vec<u16> = "Corduit TCP endpoint\0".encode_utf16().collect();
        // Version, client PID, listener PID and host-order v4/v6 ports. The
        // kernel checks this private ABI before accepting a new filter.
        let mut fields = [
            1u32,
            pid,
            std::process::id(),
            u32::from(ports[0]),
            u32::from(ports[1]),
        ];
        let mut data = FWP_BYTE_BLOB {
            size: size_of_val(&fields) as u32,
            data: fields.as_mut_ptr().cast(),
        };
        let context = FWPM_PROVIDER_CONTEXT0 {
            providerContextKey: key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                ..Default::default()
            },
            r#type: FWPM_GENERAL_CONTEXT,
            Anonymous: FWPM_PROVIDER_CONTEXT0_0 {
                dataBuffer: &mut data,
            },
            ..Default::default()
        };
        // SAFETY: BFE copies the entire borrowed context during this call.
        status("FwpmProviderContextAdd0", unsafe {
            FwpmProviderContextAdd0(self.engine, &context, None, None)
        })?;
        Ok(key)
    }

    fn add_redirect(
        &mut self,
        id: &AppId,
        layer: GUID,
        callout: GUID,
        context: GUID,
    ) -> io::Result<()> {
        let mut conditions = [
            application_condition(id),
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: 6 },
                },
            },
            non_loopback(),
        ];
        let mut name: Vec<u16> = "Corduit process TCP redirect\0".encode_utf16().collect();
        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                ..Default::default()
            },
            flags: FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT
                | FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED,
            layerKey: layer,
            subLayerKey: FWPM_SUBLAYER_UNIVERSAL,
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_CALLOUT_UNKNOWN,
                Anonymous: FWPM_ACTION0_0 {
                    calloutKey: callout,
                },
            },
            Anonymous: FWPM_FILTER0_0 {
                providerContextKey: context,
            },
            ..Default::default()
        };
        self.insert(&filter)
    }

    fn add(
        &mut self,
        id: &AppId,
        mut luid: u64,
        layer: GUID,
        process: Option<(u32, GUID)>,
    ) -> io::Result<()> {
        let mut conditions = [
            application_condition(id),
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
                matchType: FWP_MATCH_NOT_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT64,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint64: &mut luid },
                },
            },
            non_loopback(),
        ];
        let mut name: Vec<u16> = "Corduit application egress\0".encode_utf16().collect();
        let mut filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                ..Default::default()
            },
            layerKey: layer,
            subLayerKey: FWPM_SUBLAYER_UNIVERSAL,
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                ..Default::default()
            },
            ..Default::default()
        };
        if let Some((pid, key)) = process {
            filter.flags = FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED;
            filter.action = FWPM_ACTION0 {
                r#type: FWP_ACTION_CALLOUT_UNKNOWN,
                Anonymous: FWPM_ACTION0_0 { calloutKey: key },
            };
            filter.Anonymous = FWPM_FILTER0_0 {
                rawContext: u64::from(pid),
            };
        }
        self.insert(&filter)
    }

    fn insert(&mut self, filter: &FWPM_FILTER0) -> io::Result<()> {
        let mut filter_id = 0;
        status("FwpmFilterAdd0", unsafe {
            FwpmFilterAdd0(self.engine, filter, None, Some(&mut filter_id))
        })?;
        self.filters.push(filter_id);
        Ok(())
    }

    /// BFE filter IDs in IPv4/IPv6 pairs, for host-side diagnostics.
    pub fn filter_ids(&self) -> &[u64] {
        &self.filters
    }
}

fn application_condition(id: &AppId) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ALE_APP_ID,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_BYTE_BLOB_TYPE,
            Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: id.0 },
        },
    }
}

fn non_loopback() -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_FLAGS,
        matchType: FWP_MATCH_FLAGS_NONE_SET,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
            },
        },
    }
}

impl Drop for AppRouteGuard {
    fn drop(&mut self) {
        let _ = status("FwpmEngineClose0", unsafe { FwpmEngineClose0(self.engine) });
    }
}

#[cfg(test)]
mod tests;
