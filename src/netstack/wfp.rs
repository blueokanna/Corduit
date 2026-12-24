//! Opt-in Windows Filtering Platform policy for a routed Wintun adapter.
//! [`super::WindowsRouteManager::guard_applications`] installs paired IPv4 and
//! IPv6 ALE connect filters. WFP blocks off-interface connections from the selected
//! executables. The host remains responsible for routes, DNS and TUN forwarding.
//! Loopback stays available for local proxies. Filters are path-based and do not
//! cover connections made on an application's behalf by a separate service.

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::core::{GUID, PCWSTR, PWSTR};

const LAYERS: [GUID; 2] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
];

fn status(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

struct AppId(*mut FWP_BYTE_BLOB);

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
        // Rust canonicalizes to a verbatim drive path. Supply a DOS drive
        // name to WFP so it can derive its own normalized NT application ID.
        let name = wide.strip_prefix(&[92, 92, 63, 92]).unwrap_or(&wide);
        let mut blob = ptr::null_mut();
        // SAFETY: name is NUL terminated. WFP owns the returned allocation
        // until the sole AppId guard releases it with FwpmFreeMemory0.
        status(unsafe { FwpmGetAppIdFromFileName0(PCWSTR(name.as_ptr()), &mut blob) })?;
        if blob.is_null() {
            return Err(io::Error::other("WFP returned no application ID"));
        }
        let id = Self(blob);
        // SAFETY: WFP returned a valid FWP_BYTE_BLOB on success.
        let data = unsafe { &*id.0 };
        if data.size == 0 || data.data.is_null() || data.size > 131072 {
            return Err(io::Error::other("Invalid WFP application ID"));
        }
        Ok(id)
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: resolve validated the nonempty blob, whose allocation
        // remains live for this borrow. The API exposes its size in bytes.
        unsafe { std::slice::from_raw_parts((*self.0).data, (*self.0).size as usize) }
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        // SAFETY: This is the single release of the blob allocated by WFP.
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
}

impl AppRouteGuard {
    fn open() -> io::Result<Self> {
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: 5000,
            ..Default::default()
        };
        let mut engine = HANDLE::default();
        // SAFETY: The session and output handle live for the call. A null
        // server selects local BFE with the caller's security context.
        status(unsafe {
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
        })
    }

    pub(super) fn attach(luid: u64, paths: &[PathBuf]) -> io::Result<Self> {
        if luid == 0 {
            return Err(invalid("Missing TUN interface LUID"));
        }
        // Resolve all file IDs before taking the BFE transaction lock.
        let ids = applications(paths)?;
        let mut session = Self::open()?;
        session.filters.reserve_exact(ids.len() * LAYERS.len());
        // SAFETY: This private session has one writer and no active transaction.
        status(unsafe { FwpmTransactionBegin0(session.engine, 0) })?;
        let result = (|| {
            for id in &ids {
                for layer in LAYERS {
                    session.add(id, luid, layer)?;
                }
            }
            // SAFETY: Both families for every ID were staged successfully.
            status(unsafe { FwpmTransactionCommit0(session.engine) })
        })();
        if let Err(error) = result {
            // SAFETY: An uncommitted transaction belongs to this handle only.
            // Closing the dynamic session is a second cleanup path on error.
            unsafe { FwpmTransactionAbort0(session.engine) };
            return Err(error);
        }
        Ok(session)
    }

    fn add(&mut self, id: &AppId, mut luid: u64, layer: GUID) -> io::Result<()> {
        let mut conditions = [
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: id.0 },
                },
            },
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
                matchType: FWP_MATCH_NOT_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT64,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint64: &mut luid },
                },
            },
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_FLAGS,
                matchType: FWP_MATCH_FLAGS_NONE_SET,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                    },
                },
            },
        ];
        let mut name: Vec<u16> = "Corduit application egress\0".encode_utf16().collect();
        let filter = FWPM_FILTER0 {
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
        let mut filter_id = 0;
        // SAFETY: BFE copies the filter synchronously. The conditions, name,
        // LUID, application ID and output storage stay live throughout the call.
        status(unsafe { FwpmFilterAdd0(self.engine, &filter, None, Some(&mut filter_id)) })?;
        self.filters.push(filter_id);
        Ok(())
    }

    /// BFE filter IDs in IPv4/IPv6 pairs, for host-side diagnostics.
    pub fn filter_ids(&self) -> &[u64] {
        &self.filters
    }
}

impl Drop for AppRouteGuard {
    fn drop(&mut self) {
        // SAFETY: The session has a single owner and is closed exactly once.
        if let Err(error) = status(unsafe { FwpmEngineClose0(self.engine) }) {
            tracing::warn!(%error, "Cannot close dynamic WFP session");
        }
    }
}

#[cfg(test)]
mod tests;
