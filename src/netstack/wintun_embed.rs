#[cfg(windows)]
use crate::netstack::error::{NetStackError, Result};

#[cfg(windows)]
use std::path::PathBuf;

#[cfg(windows)]
use tracing::{debug, info, warn};

#[cfg(windows)]
use std::sync::OnceLock;

#[cfg(windows)]
static WINTUN_INSTANCE: OnceLock<wintun_bindings::Wintun> = OnceLock::new();

#[cfg(windows)]
const WINTUN_DLL_BYTES: Option<&[u8]> = None;

/// Wintun download URL
#[cfg(windows)]
const WINTUN_DOWNLOAD_URL: &str = "https://www.wintun.net/builds/wintun-0.14.1.zip";

/// SHA-256 published at https://www.wintun.net/ for the archive above.
#[cfg(windows)]
const WINTUN_ARCHIVE_SHA256: &str =
    "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51";

/// Every place a wintun.dll is looked for, most specific first.
///
/// Only directories the *installer* controls are considered. The working
/// directory and `%LOCALAPPDATA%` used to be on this list; both are writable
/// by the same unelevated user, and the TUN path runs elevated, so a planted
/// DLL there would be loaded with the administrator token — a local
/// privilege-escalation vector. A copy must ship beside the executable (or
/// in `wintun/` under it) to be loadable at all.
#[cfg(windows)]
fn wintun_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(exe_path) = std::env::current_exe()
        && let Some(exe_dir) = exe_path.parent()
    {
        candidates.push(exe_dir.join("wintun.dll"));
        candidates.push(exe_dir.join("wintun").join("wintun.dll"));
    }
    candidates
}

/// Get the path where wintun.dll should be located.
///
/// Returns the first candidate that exists, so a bundled copy beside the
/// executable or a manually unpacked one in `wintun/` is found without the
/// caller knowing which is present. When none exists, the primary location
/// (beside the executable) is returned as the place a download should land.
#[cfg(windows)]
pub fn get_wintun_dll_path() -> Result<PathBuf> {
    let candidates = wintun_candidates();
    if let Some(found) = candidates.iter().find(|path| path.exists()) {
        return Ok(found.clone());
    }
    candidates.into_iter().next().ok_or_else(|| {
        NetStackError::TunError(
            "cannot locate the directory of the running executable, so there is no \
             trusted place to look for wintun.dll"
                .to_string(),
        )
    })
}

/// Check if wintun.dll exists at any known location
#[cfg(windows)]
pub fn is_wintun_available() -> bool {
    wintun_candidates().iter().any(|path| path.exists())
}

/// Extract embedded wintun.dll to the executable directory
#[cfg(windows)]
pub fn extract_wintun_dll() -> Result<PathBuf> {
    let dll_path = get_wintun_dll_path()?;

    if dll_path.exists() {
        debug!("wintun.dll already exists at {:?}", dll_path);
        return Ok(dll_path);
    }

    match WINTUN_DLL_BYTES {
        Some(bytes) => {
            info!("Extracting embedded wintun.dll to {:?}", dll_path);
            std::fs::write(&dll_path, bytes).map_err(|e| {
                NetStackError::TunError(format!("Failed to write wintun.dll: {}", e))
            })?;
            info!("wintun.dll extracted successfully ({} bytes)", bytes.len());
            Ok(dll_path)
        }
        None => {
            warn!("No embedded wintun.dll available");
            warn!("Please download from https://www.wintun.net/ or use download_wintun_dll()");
            Err(NetStackError::TunNotAvailable)
        }
    }
}

/// Ensure wintun.dll is available
#[cfg(windows)]
pub fn ensure_wintun_available() -> Result<PathBuf> {
    if is_wintun_available() {
        get_wintun_dll_path()
    } else {
        extract_wintun_dll()
    }
}

/// Download wintun.dll from the official source.
///
/// The verified driver lands beside the executable, the only directory this module
/// will later load from; an install directory that cannot be written is an
/// error the user has to resolve (install Wintun system-wide, or run from a
/// writable directory), not a reason to fall back to a user-writable one.
#[cfg(windows)]
pub fn download_wintun_dll() -> Result<PathBuf> {
    let dll_path = get_wintun_dll_path()?;

    if dll_path.exists() {
        return Ok(dll_path);
    }

    info!("Downloading wintun.dll from {}...", WINTUN_DOWNLOAD_URL);

    let response = crate::common::HttpClient::download(
        WINTUN_DOWNLOAD_URL,
        MAX_ARCHIVE_BYTES,
        std::time::Duration::from_secs(60),
        &crate::common::socket::DialContext::current(),
    )
    .map_err(|e| NetStackError::TunError(format!("Failed to download wintun: {e}")))?;

    if !response.is_success() {
        return Err(NetStackError::TunError(format!(
            "Failed to download wintun: HTTP {}",
            response.status()
        )));
    }

    let dll_bytes = extract_driver(response.bytes(), std::env::consts::ARCH)?;
    publish_dll(&dll_path, &dll_bytes)?;

    info!(
        "wintun.dll extracted to {:?} ({} bytes)",
        dll_path,
        dll_bytes.len()
    );
    Ok(dll_path)
}

#[cfg(windows)]
const MAX_ARCHIVE_BYTES: usize = 8 * 1024 * 1024;

// Wintun 0.14.1 is content-addressed. The raw DEFLATE spans below belong only
// to this exact archive. No filename, link, size or offset comes from the network.
#[cfg(windows)]
fn extract_driver(bytes: &[u8], arch: &str) -> Result<Vec<u8>> {
    use crate::crypto::{codec::hex_encode, hash::Sha256};
    if bytes.len() > MAX_ARCHIVE_BYTES
        || hex_encode(&Sha256::digest(bytes)) != WINTUN_ARCHIVE_SHA256
    {
        return Err(NetStackError::TunError(
            "Wintun archive SHA-256 mismatch".into(),
        ));
    }
    let (span, size, digest) = match arch {
        "x86_64" => (
            6839..203651,
            427552,
            "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
        ),
        "aarch64" => (
            380740..481880,
            222488,
            "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
        ),
        "x86" => (
            481935..747134,
            550928,
            "d694fa46ab4cfebcb2632d094c7aa97278eef2f8052438621766d863ae98a931",
        ),
        "arm" => (
            203706..380683,
            364552,
            "daad267411ecdc70a0535e274d2c3e9da3d0084bdac7662cb8424dd4a031b4d9",
        ),
        _ => {
            return Err(NetStackError::TunError(
                "Unsupported Wintun architecture".into(),
            ));
        }
    };
    let compressed = bytes
        .get(span)
        .ok_or_else(|| NetStackError::TunError("Missing Wintun DLL".into()))?;
    let dll = courierust::courierust_deflate::inflate(compressed, size)
        .map_err(|_| NetStackError::TunError("Wintun decompression failed".into()))?;
    if dll.len() != size || hex_encode(&Sha256::digest(&dll)) != digest {
        return Err(NetStackError::TunError(
            "Wintun DLL integrity check failed".into(),
        ));
    }
    Ok(dll)
}

/// Publish only a fully written file. Never truncate an existing installation.
#[cfg(windows)]
fn publish_dll(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let parent = path
        .parent()
        .ok_or_else(|| NetStackError::TunError("DLL path has no parent".into()))?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| NetStackError::TunError(format!("Cannot stage Wintun DLL: {e}")))?;
    temporary
        .write_all(bytes)
        .and_then(|()| temporary.as_file().sync_all())
        .map_err(|e| NetStackError::TunError(format!("Cannot write Wintun DLL: {e}")))?;
    temporary
        .persist_noclobber(path)
        .map_err(|e| NetStackError::TunError(format!("Cannot publish Wintun DLL: {}", e.error)))?;
    Ok(())
}

/// Load the wintun library, downloading if necessary
#[cfg(windows)]
pub fn load_wintun() -> Result<&'static wintun_bindings::Wintun> {
    if let Some(wintun) = WINTUN_INSTANCE.get() {
        return Ok(wintun);
    }

    let dll_path = match ensure_wintun_available() {
        Ok(path) => path,
        Err(_) => download_wintun_dll()?,
    };

    info!("Loading wintun.dll from {:?}", dll_path);

    let wintun = unsafe {
        wintun_bindings::load_from_path(&dll_path)
            .map_err(|e| NetStackError::TunError(format!("Failed to load wintun.dll: {}", e)))?
    };

    info!("Wintun library loaded successfully");

    let _ = WINTUN_INSTANCE.set(wintun);
    Ok(WINTUN_INSTANCE.get().unwrap())
}

/// Load wintun synchronously
#[cfg(windows)]
pub fn load_wintun_sync() -> Result<&'static wintun_bindings::Wintun> {
    if let Some(wintun) = WINTUN_INSTANCE.get() {
        return Ok(wintun);
    }

    let dll_path = ensure_wintun_available()?;
    info!("Loading wintun.dll from {:?}", dll_path);

    let wintun = unsafe {
        wintun_bindings::load_from_path(&dll_path)
            .map_err(|e| NetStackError::TunError(format!("Failed to load wintun.dll: {}", e)))?
    };

    info!("Wintun library loaded successfully");

    let _ = WINTUN_INSTANCE.set(wintun);
    Ok(WINTUN_INSTANCE.get().unwrap())
}

/// Get the loaded wintun instance
#[cfg(windows)]
pub fn get_wintun() -> Option<&'static wintun_bindings::Wintun> {
    WINTUN_INSTANCE.get()
}

// Non-Windows stubs
#[cfg(not(windows))]
pub fn is_wintun_available() -> bool {
    true
}

#[cfg(not(windows))]
pub fn ensure_wintun_available() -> Result<std::path::PathBuf> {
    Ok(std::path::PathBuf::new())
}

#[cfg(not(windows))]
use crate::netstack::error::Result;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(windows)]
    fn test_get_wintun_path() {
        let path = get_wintun_dll_path();
        assert!(path.is_ok());
        assert!(path.unwrap().ends_with("wintun.dll"));
    }
    #[test]
    #[cfg(windows)]
    fn unpinned_wintun_archive_is_rejected() {
        for bytes in [
            &b"PK\x03\x04wintun/bin/amd64/wintun.dll"[..],
            &[],
            &[0; 1024],
        ] {
            let error = extract_driver(bytes, "x86_64").unwrap_err();
            assert!(error.to_string().contains("SHA-256"));
        }
    }

    #[test]
    #[cfg(windows)]
    #[ignore = "requires the official Wintun 0.14.1 ZIP in CORDUIT_WINTUN_ARCHIVE"]
    fn verified_wintun_members_match_every_architecture() {
        let mut archive =
            std::fs::read(std::env::var_os("CORDUIT_WINTUN_ARCHIVE").unwrap()).unwrap();
        for arch in ["x86_64", "aarch64", "x86", "arm"] {
            assert!(extract_driver(&archive, arch).unwrap().starts_with(b"MZ"));
        }
        assert!(extract_driver(&archive, "unknown").is_err());
        archive[6839] ^= 1;
        assert!(extract_driver(&archive, "x86_64").is_err());
    }

    #[test]
    #[cfg(windows)]
    fn dll_publication_preserves_existing_files_and_cleans_staging_files() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("wintun.dll");
        publish_dll(&target, b"first").unwrap();
        assert!(publish_dll(&target, b"replacement").is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"first");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }
}
