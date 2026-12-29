//! System root-certificate loading for courierust's TLS stack.
//!
//! Corduit builds one trust store for its TLS clients and selects the system
//! certificate sources per platform:
//!
//! * **Windows** — enumerate the `ROOT` system store (via the `windows`
//!   crate) and take each certificate's DER encoding.
//! * **Linux** — read the distribution CA bundle
//!   (`/etc/ssl/certs/ca-certificates.crt` on Debian/Ubuntu,
//!   `/etc/pki/tls/certs/ca-bundle.crt` on RHEL/Fedora) and parse the PEM
//!   blocks.
//! * **Android** — use Conscrypt's APEX store or the legacy system directory.
//! * **HarmonyOS** — read the OpenHarmony netstack system CA directory.
//!
//! The process-wide [`OnceLock`] caches the selected store. Certificate
//! verification fails closed when no system roots are readable.

use courierust::courierust_tls::RootStore;
use std::sync::OnceLock;

/// Courierust reads certificate validation time from `ClientConfig::now`.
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

#[cfg(windows)]
#[allow(unsafe_code)]
fn load() -> RootStore {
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
        return RootStore::new();
    };
    let mut enumeration = Enumeration {
        store,
        current: std::ptr::null(),
    };
    let mut certs = RootStore::new();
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
        certs.add_der(der.to_vec());
    }
    certs
}

#[cfg(not(any(windows, target_os = "android", target_env = "ohos")))]
fn load() -> RootStore {
    let mut store = RootStore::new();
    for path in [
        "/etc/ssl/certs/ca-certificates.crt", // Debian / Ubuntu
        "/etc/pki/tls/certs/ca-bundle.crt",   // RHEL / Fedora
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ] {
        if store.add_pem_file(path).is_ok() && !store.is_empty() {
            break;
        }
    }
    store
}

#[cfg(target_env = "ohos")]
fn load() -> RootStore {
    // OpenHarmony communication_netstack, tls_utils.h, SYSTEM_REPLACE_CA_PATH.
    // User-installed CAs require a separate platform trust policy.
    mobile_roots(&["/etc/security/certificates"])
}

#[cfg(target_os = "android")]
fn load() -> RootStore {
    mobile_roots(&[
        "/apex/com.android.conscrypt/cacerts",
        "/system/etc/security/cacerts",
    ])
}

#[cfg(any(target_env = "ohos", target_os = "android", test))]
fn mobile_roots(directories: &[impl AsRef<std::path::Path>]) -> RootStore {
    // Select one store. Combining the APEX and legacy directories could
    // restore a CA removed by an Android security update.
    let mut store = RootStore::new();
    for directory in directories {
        let entries = match std::fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => break,
        };
        let mut paths: Vec<_> = entries.flatten().map(|entry| entry.path()).collect();
        paths.sort_unstable();
        for path in paths {
            // System CA files often use a hash and numeric suffix. A bad
            // PEM file must not discard valid anchors from other files.
            if path.is_file() {
                let _ = store.add_pem_file(path);
            }
        }
        break;
    }
    store
}

#[cfg(test)]
mod tests {
    use super::mobile_roots;

    #[cfg(any(target_os = "android", target_env = "ohos"))]
    #[test]
    #[ignore = "requires a device with a populated system trust store"]
    fn installed_mobile_root_store_has_parsed_anchors() {
        let store = super::system_root_store();
        assert!(!store.is_empty(), "no system trust anchors were loaded");
        assert!(store.roots().iter().all(|root| !root.der.is_empty()));
        assert!(std::ptr::eq(store, super::system_root_store()));
    }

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
    fn mobile_roots_load_hashed_pem_files_without_merging_stores() {
        use courierust::courierust_tls::x509::validate_chain;
        use std::fs;
        // Only test trust-chain construction here. The fixture is a client certificate.
        let chain = [include_bytes!("../protocol/tls13/testdata/client_auth_cert.der").to_vec()];
        let now = 1_893_456_000; // 2030-01-01 UTC, within the fixture's validity period.
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join("certificates");
        let legacy = dir.path().join("cacerts");
        let stores = [&current, &legacy];
        assert!(validate_chain(&mobile_roots(&stores), &chain, now).is_err());
        let cert = include_bytes!("../protocol/tls13/testdata/client_auth_ca.der");
        let pem = crate::protocol::cert::pem_encode("CERTIFICATE", cert);
        fs::create_dir(&legacy).unwrap();
        fs::write(legacy.join("3c9a4d3b.0"), &pem).unwrap();
        assert_eq!(mobile_roots(&stores).roots()[0].der, cert);
        fs::create_dir(&current).unwrap();
        fs::write(
            current.join("bad.0"),
            format!("{pem}\n-----BEGIN CERTIFICATE-----\n"),
        )
        .unwrap();
        fs::write(
            current.join("bad.1"),
            "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(mobile_roots(&stores).is_empty());
        fs::write(current.join("3c9a4d3b.1"), &pem).unwrap();
        let roots = mobile_roots(&stores);
        assert_eq!(roots.len(), 1);
        assert_eq!(roots.roots()[0].der, cert);
        validate_chain(&roots, &chain, now).unwrap();
    }
}
