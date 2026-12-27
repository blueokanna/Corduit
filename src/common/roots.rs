//! System root-certificate loading for courierust's TLS stack.
//!
//! courierust deliberately ships no bundled roots and cannot reach into the
//! OS trust store itself, so Corduit loads them per platform:
//!
//! * **Windows** — enumerate the `ROOT` system store (via the `windows`
//!   crate) and take each certificate's DER encoding.
//! * **Linux** — read the distribution CA bundle
//!   (`/etc/ssl/certs/ca-certificates.crt` on Debian/Ubuntu,
//!   `/etc/pki/tls/certs/ca-bundle.crt` on RHEL/Fedora) and parse the PEM
//!   blocks.
//! * **Android** — read `/system/etc/security/cacerts/` (a directory of
//!   PEM files with hashed names).
//!
//! Everything is cached in a process-wide [`OnceLock`] — the store is small
//! (tens of KB) and loading it once per process is the right trade-off. A
//! host with no readable store falls back to an empty store, which makes
//! certificate validation fail closed (never silently accept).

use courierust::courierust_tls::RootStore;
use std::sync::OnceLock;

/// Courierust 1.1.3 fixes certificate and ticket validation time at construction.
/// Reuse a snapshot only within that clock second, including after clock rollback.
pub(crate) struct TlsCache<T>(parking_lot::Mutex<Option<(i64, T)>>);

impl<T: Clone> TlsCache<T> {
    pub(crate) const fn new() -> Self {
        Self(parking_lot::Mutex::new(None))
    }

    pub(crate) fn current(&self, build: impl FnOnce(i64) -> T) -> T {
        self.at(
            || {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |elapsed| elapsed.as_secs() as i64)
            },
            build,
        )
    }

    fn at(&self, clock: impl FnOnce() -> i64, build: impl FnOnce(i64) -> T) -> T {
        let mut cached = self.0.lock();
        let now = clock();
        if let Some((created, value)) = cached.as_ref()
            && *created == now
        {
            return value.clone();
        }
        let value = build(now);
        let old = cached.replace((now, value.clone()));
        drop(cached);
        drop(old);
        value
    }
}

/// Load (once per process) and return the system root store.
pub fn system_root_store() -> &'static RootStore {
    static STORE: OnceLock<RootStore> = OnceLock::new();
    STORE.get_or_init(load)
}

fn load() -> RootStore {
    let mut store = RootStore::new();
    for der in collect_root_der() {
        store.add_der(der);
    }
    store
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn collect_root_der() -> Vec<Vec<u8>> {
    use windows::Win32::Security::Cryptography::{
        CERT_CONTEXT, CertCloseStore, CertEnumCertificatesInStore, CertFreeCertificateContext,
        CertOpenSystemStoreW, HCERTSTORE,
    };
    use windows::core::PCWSTR;

    struct Enumeration {
        store: HCERTSTORE,
        current: *const CERT_CONTEXT,
    }
    impl Drop for Enumeration {
        fn drop(&mut self) {
            // SAFETY: The enumeration holds exactly one reference to the current
            // context and an owned store handle. Release the context first.
            unsafe {
                if !self.current.is_null() {
                    let _ = CertFreeCertificateContext(Some(self.current));
                }
                let _ = CertCloseStore(Some(self.store), 0);
            }
        }
    }

    // SAFETY: w! provides a static, terminated UTF-16 name.
    let store = unsafe { CertOpenSystemStoreW(None, PCWSTR(windows::core::w!("ROOT").as_ptr())) };
    let Ok(store) = store else {
        return Vec::new();
    };
    let mut enumeration = Enumeration {
        store,
        current: std::ptr::null(),
    };
    let mut certs = Vec::new();
    loop {
        let previous = std::mem::replace(&mut enumeration.current, std::ptr::null());
        // SAFETY: CertEnumCertificatesInStore consumes the previous reference
        // even when it returns null. The guard owns the returned reference.
        enumeration.current = unsafe {
            CertEnumCertificatesInStore(store, (!previous.is_null()).then_some(previous))
        };
        let Some(ctx) = (unsafe { enumeration.current.as_ref() }) else {
            break;
        };
        let len = ctx.cbCertEncoded as usize;
        if ctx.pbCertEncoded.is_null() || len == 0 || len > isize::MAX as usize {
            continue;
        }
        // SAFETY: The context keeps its encoded bytes alive until the next call.
        let der = unsafe { std::slice::from_raw_parts(ctx.pbCertEncoded, len) };
        certs.push(der.to_vec());
    }
    certs
}

#[cfg(not(windows))]
fn collect_root_der() -> Vec<Vec<u8>> {
    let mut out = Vec::new();

    // Linux / generic UNIX: a PEM bundle or a directory of PEM files.
    for path in [
        "/etc/ssl/certs/ca-certificates.crt", // Debian / Ubuntu / Android host
        "/etc/pki/tls/certs/ca-bundle.crt",   // RHEL / Fedora
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    ] {
        if let Ok(pem) = std::fs::read_to_string(path)
            && let Ok(der) = parse_pem_bundle(&pem)
        {
            out.extend(der);
            if !out.is_empty() {
                return out;
            }
        }
    }

    // Android 14+ updates its system roots through Conscrypt APEX.
    // Prefer that complete store over the legacy system partition; merging
    // them could reintroduce a root removed by a security update.
    for directory in [
        "/apex/com.android.conscrypt/cacerts",
        "/system/etc/security/cacerts",
    ] {
        let Ok(entries) = std::fs::read_dir(directory) else {
            continue;
        };
        let mut files: Vec<_> = entries.filter_map(Result::ok).collect();
        files.sort_by_key(|e| e.file_name());
        for entry in files {
            let Ok(path) = entry.path().into_os_string().into_string() else {
                continue;
            };
            if let Ok(pem) = std::fs::read_to_string(&path)
                && let Ok(der) = parse_pem_bundle(&pem)
            {
                out.extend(der);
            }
        }
        if !out.is_empty() {
            return out;
        }
    }

    out
}

/// Extract every `-----BEGIN CERTIFICATE-----` DER block from a PEM bundle.
#[cfg(not(windows))]
pub(crate) fn parse_pem_bundle(pem: &str) -> std::io::Result<Vec<Vec<u8>>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let Some(end) = after.find(END) else {
            break;
        };
        let b64 = &after[..end];
        let der = base64_decode(b64)?;
        out.push(der);
        rest = &after[end + END.len()..];
    }
    Ok(out)
}

/// Decode standard base64 without pulling in a dependency (roots.rs stays
/// self-contained; the base64 alphabet is fixed and length-bounded by the
/// PEM input).
#[cfg(not(windows))]
pub(crate) fn base64_decode(input: &str) -> std::io::Result<Vec<u8>> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for ch in input.bytes() {
        if ch == b'\r' || ch == b'\n' || ch == b' ' {
            continue;
        }
        let val = if ch == b'=' {
            break;
        } else {
            TABLE.iter().position(|&c| c == ch).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid base64 byte 0x{ch:02x}"),
                )
            })? as u32
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[cfg(not(windows))]
    use super::*;

    #[test]
    fn tls_snapshots_follow_verification_time_in_both_directions() {
        let cache = super::TlsCache::new();
        for timestamp in [1_800_000_000, 1_800_000_001, 1_700_000_000] {
            let connector = cache.at(
                || timestamp,
                |now| {
                    std::sync::Arc::new(courierust::courierust_tls::TlsConnector::new(
                        courierust::courierust_tls::ClientConfig {
                            now,
                            ..Default::default()
                        },
                    ))
                },
            );
            assert_eq!(connector.config().now, timestamp);
            assert!(std::sync::Arc::ptr_eq(
                &connector,
                &cache.at(|| timestamp, |_| unreachable!())
            ));
        }
    }

    #[test]
    #[cfg(not(windows))]
    fn parses_pem_bundle() {
        // A real (public) root: the ISRG Root X1 certificate, base64 body
        // truncated to the header + a couple of lines to keep the test
        // self-contained; parse must at least not panic and produce zero
        // or one certificate without error.
        let pem = "\
-----BEGIN CERTIFICATE-----
MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAwDQYJKoZIhvcNAQELBQAw
TzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh
-----END CERTIFICATE-----
";
        let der = parse_pem_bundle(pem).unwrap();
        assert_eq!(der.len(), 1);
        assert!(der[0].len() > 50);
    }

    #[test]
    #[cfg(not(windows))]
    fn rejects_garbage_base64() {
        assert!(base64_decode("!!!not-base64!!!").is_err());
    }

    #[test]
    #[cfg(not(windows))]
    fn decodes_empty_and_padding() {
        assert_eq!(base64_decode("").unwrap(), Vec::<u8>::new());
        // "aGVsbG8=" == b"hello"
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
    }
}
