//! The Geo databases: `geosite.dat`, `geoip.dat` and `Country.mmdb`.
//!
//! Three files, two formats, one question each: "does this hostname belong to
//! that category" and "does this address belong to that country". A profile may
//! ship either the community `.dat` pair or a MaxMind
//! `Country.mmdb` (what sing-box and the v2fly tools use), and an engine that
//! supports only one of them silently drops half its users' rules. So both are
//! read here:
//!
//! * [`geosite`] — `geosite.dat`, decoded lazily per category;
//! * [`geoip`] — `geoip.dat`, decoded lazily per country;
//! * [`crate::geodata::mmdb`] — `Country.mmdb`, which the engine's `GEOIP` path
//!   consults first when it is present.
//!
//! Everything in this module is content-sniffed, never name-sniffed: a file
//! called `geosite.dat` that actually holds a MaxMind database loads as one, and
//! a file with no name at all still loads correctly.

pub(super) mod file;
pub mod geoip;
pub mod geosite;
pub mod ipset;
pub mod proto;

pub use geoip::{CompiledGeoIp, GeoIpIndex};
pub use geosite::{CompiledGeoSite, GeoSiteIndex};

use crate::common::error::Result;
use parking_lot::{Mutex, RwLock};
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

/// Largest Geo database this engine will hold, in bytes.
///
/// The community `geosite.dat` is about 4 MiB and the largest `geoip.dat` under
/// 20 MiB, so the limit only catches a wrong file — a video, an ISO, a truncated
/// download — before it is parsed.
pub const MAX_DATABASE_BYTES: u64 = 512 * 1024 * 1024;

/// Bound the memory used to suppress duplicate diagnostics for absent labels.
#[derive(Default)]
struct MissingLabels(Mutex<HashSet<Box<str>>>);

impl MissingLabels {
    fn record(&self, label: &str) -> bool {
        const MAX_LABELS: usize = 128;
        const MAX_LABEL_BYTES: usize = 128;
        if label.len() > MAX_LABEL_BYTES {
            return false;
        }
        let mut labels = self.0.lock();
        labels.len() < MAX_LABELS && !labels.contains(label) && labels.insert(label.into())
    }
}

/// Which database a payload holds, decided by content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatabaseKind {
    /// A `GeoSiteList` protobuf (`geosite.dat`).
    GeoSite,
    /// A `GeoIPList` protobuf (`geoip.dat`).
    GeoIp,
    /// A MaxMind DB (`Country.mmdb`).
    Mmdb,
    /// Nothing this module reads.
    Unknown,
}

impl DatabaseKind {
    /// Short name for logs and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GeoSite => "geosite",
            Self::GeoIp => "geoip",
            Self::Mmdb => "mmdb",
            Self::Unknown => "unknown",
        }
    }
}

/// Trailer that introduces the metadata map at the end of a MaxMind database.
const MMDB_TRAILER: &[u8] = b"\xab\xcd\xefMaxMind.com";

/// Whether `bytes` carries the MaxMind trailer where a database puts it.
///
/// The trailer opens the metadata map rather than ending the file: a real
/// database ends with that map's own keys, `node_count`, `record_size` and
/// friends. So the test is "the marker appears in the last 128 KiB", the window
/// the specification reserves for the metadata section and the window
/// [`crate::geodata::mmdb::MmdbReader::open`] searches.
///
/// The two have to agree. When this asked for the marker at end-of-file instead,
/// it accepted only files the reader refuses for having no metadata, and
/// refused every real database — which silently disabled every `GEOIP` rule.
fn has_mmdb_trailer(bytes: &[u8]) -> bool {
    let start = bytes
        .len()
        .saturating_sub(crate::geodata::mmdb::METADATA_SEARCH_WINDOW);
    bytes[start..]
        .windows(MMDB_TRAILER.len())
        .any(|window| window == MMDB_TRAILER)
}

/// Identify a payload by its bytes.
pub fn identify(bytes: &[u8]) -> DatabaseKind {
    if has_mmdb_trailer(bytes) {
        return DatabaseKind::Mmdb;
    }
    if GeoSiteIndex::probe(bytes) {
        return DatabaseKind::GeoSite;
    }
    if GeoIpIndex::probe(bytes) {
        return DatabaseKind::GeoIp;
    }
    DatabaseKind::Unknown
}

/// Whether `bytes` looks like either of the protobuf Geo databases.
pub fn looks_like_geodatabase(bytes: &[u8]) -> bool {
    GeoSiteIndex::probe(bytes) || GeoIpIndex::probe(bytes)
}

/// The Geo databases a router answers from.
///
/// Each half is swappable on its own: reloading `geoip.dat` must not disturb a
/// `geosite` category a connection is in the middle of matching, which is why the
/// two live in separate locks and are replaced wholesale under a write lock.
#[derive(Debug, Default)]
pub struct GeoDatabases {
    site: RwLock<Option<Arc<GeoSiteIndex>>>,
    ip: RwLock<Option<Arc<GeoIpIndex>>>,
}

impl GeoDatabases {
    /// No databases loaded: every Geo rule misses.
    pub fn new() -> Self {
        Self::default()
    }

    /// Read and install a database file, deciding its kind from its content.
    ///
    /// A MaxMind DB is *reported* rather than installed: it belongs to the
    /// country matcher that owns `MmdbReader`, and installing it here would split
    /// one file across two owners.
    pub fn load_file(&self, path: &Path) -> Result<DatabaseKind> {
        self.install(file::read(path)?)
    }

    /// Install a database from memory, deciding its kind from its content.
    pub fn load_bytes(&self, data: Vec<u8>) -> Result<DatabaseKind> {
        self.install(Arc::new(data))
    }

    pub(super) fn install(&self, data: file::Bytes) -> Result<DatabaseKind> {
        match identify(&data) {
            DatabaseKind::GeoSite => {
                let index = GeoSiteIndex::from_shared(data)?;
                tracing::info!("geosite database loaded with {} categories", index.len());
                *self.site.write() = Some(Arc::new(index));
                Ok(DatabaseKind::GeoSite)
            }
            DatabaseKind::GeoIp => {
                let index = GeoIpIndex::from_shared(data)?;
                tracing::info!("geoip database loaded with {} countries", index.len());
                *self.ip.write() = Some(Arc::new(index));
                Ok(DatabaseKind::GeoIp)
            }
            other => Ok(other),
        }
    }

    /// Install a `geosite.dat` regardless of what it is called.
    pub fn load_geosite_file(&self, path: &Path) -> Result<()> {
        let index = GeoSiteIndex::from_shared(file::read(path)?)?;
        tracing::info!(
            "geosite database '{}' loaded with {} categories",
            path.display(),
            index.len()
        );
        *self.site.write() = Some(Arc::new(index));
        Ok(())
    }

    /// Install a `geoip.dat` regardless of what it is called.
    pub fn load_geoip_file(&self, path: &Path) -> Result<()> {
        let index = GeoIpIndex::from_shared(file::read(path)?)?;
        tracing::info!(
            "geoip database '{}' loaded with {} countries",
            path.display(),
            index.len()
        );
        *self.ip.write() = Some(Arc::new(index));
        Ok(())
    }

    /// The geosite database, when one is loaded.
    pub fn site(&self) -> Option<Arc<GeoSiteIndex>> {
        self.site.read().clone()
    }

    /// The geoip database, when one is loaded.
    pub fn ip(&self) -> Option<Arc<GeoIpIndex>> {
        self.ip.read().clone()
    }

    /// Whether any Geo database is loaded.
    pub fn is_empty(&self) -> bool {
        self.site.read().is_none() && self.ip.read().is_none()
    }

    /// Whether `domain` belongs to the geosite category `tag`.
    ///
    /// The first lookup of an unknown category logs once — a typo in a profile
    /// must be visible — and the answer is a miss, never a panic and never a
    /// silent match.
    pub fn matches_geosite(&self, tag: &str, domain: &str) -> bool {
        let Some(index) = self.site() else {
            return false;
        };
        index.matches(tag, domain)
    }

    /// Whether `address` belongs to the geoip country `code`.
    pub fn matches_geoip(&self, code: &str, address: IpAddr) -> bool {
        let Some(index) = self.ip() else {
            return false;
        };
        index.matches(code, address)
    }

    /// One line describing what is loaded, for the startup log.
    pub fn describe(&self) -> String {
        let site = self
            .site()
            .map(|index| format!("geosite {} categories", index.len()))
            .unwrap_or_else(|| "no geosite".to_string());
        let ip = self
            .ip()
            .map(|index| format!("geoip {} countries", index.len()))
            .unwrap_or_else(|| "no geoip".to_string());
        format!("{site}, {ip}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(out: &mut Vec<u8>, mut value: u64) {
        loop {
            let mut byte = (value & 0x7F) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                return;
            }
        }
    }

    fn field_varint(out: &mut Vec<u8>, number: u8, value: u64) {
        varint(out, u64::from(number) << 3);
        varint(out, value);
    }

    fn field_bytes(out: &mut Vec<u8>, number: u8, payload: &[u8]) {
        varint(out, (u64::from(number) << 3) | 2);
        varint(out, payload.len() as u64);
        out.extend_from_slice(payload);
    }

    fn geosite() -> Vec<u8> {
        let mut domain = Vec::new();
        field_varint(&mut domain, 1, 0);
        field_bytes(&mut domain, 2, b"ads.example.com");

        let mut category = Vec::new();
        field_bytes(&mut category, 1, b"ads");
        field_bytes(&mut category, 2, &domain);

        let mut out = Vec::new();
        field_bytes(&mut out, 1, &category);
        out
    }

    fn geoip() -> Vec<u8> {
        let mut cidr = Vec::new();
        field_bytes(&mut cidr, 1, &[10, 0, 0, 0]);
        field_varint(&mut cidr, 2, 8);

        let mut country = Vec::new();
        field_bytes(&mut country, 1, b"LAN");
        field_bytes(&mut country, 2, &cidr);

        let mut out = Vec::new();
        field_bytes(&mut out, 1, &country);
        out
    }

    #[test]
    fn identification_is_by_content() {
        assert_eq!(identify(&geosite()), DatabaseKind::GeoSite);
        assert_eq!(identify(&geoip()), DatabaseKind::GeoIp);
        assert_eq!(identify(b"DOMAIN,example.com"), DatabaseKind::Unknown);

        let mut mmdb = vec![0u8; 16];
        mmdb.extend_from_slice(MMDB_TRAILER);
        assert_eq!(identify(&mmdb), DatabaseKind::Mmdb);
    }

    #[test]
    fn missing_label_diagnostics_have_size_and_count_limits() {
        let labels = MissingLabels::default();
        assert!(!labels.record(&"x".repeat(129)));
        for label in 0..128 {
            assert!(labels.record(&label.to_string()));
        }
        assert!(!labels.record("0"));
        assert!(!labels.record("new"));
        assert_eq!(labels.0.lock().len(), 128);
    }

    /// A real database ends with its metadata map, not with the trailer, so the
    /// trailer has bytes after it.
    #[test]
    fn a_maxmind_database_is_identified_by_its_metadata_window() {
        let mut real_layout = vec![0u8; 64];
        real_layout.extend_from_slice(MMDB_TRAILER);
        real_layout.extend_from_slice(&[0xE1, 0x01, 0x96, 0xC3, 0x14, 0x01]);
        assert_eq!(identify(&real_layout), DatabaseKind::Mmdb);
    }

    /// The same bytes outside the window the specification reserves for the
    /// metadata section are database content, not a trailer. Searching the whole
    /// file would misclassify a payload that happens to contain them.
    #[test]
    fn a_marker_outside_the_metadata_window_is_not_a_trailer() {
        let mut buried = vec![0u8; crate::geodata::mmdb::METADATA_SEARCH_WINDOW + 64];
        buried[..MMDB_TRAILER.len()].copy_from_slice(MMDB_TRAILER);
        assert_eq!(identify(&buried), DatabaseKind::Unknown);
    }

    #[test]
    fn loading_a_geosite_database_answers_category_queries() {
        let databases = GeoDatabases::new();
        assert!(databases.is_empty());
        assert_eq!(
            databases.load_bytes(geosite()).expect("load"),
            DatabaseKind::GeoSite
        );
        assert!(!databases.is_empty());
        assert!(databases.matches_geosite("ads", "tracker.ads.example.com"));
        assert!(!databases.matches_geosite("ads", "example.com"));
        // No geoip half was installed.
        assert!(!databases.matches_geoip("LAN", "10.1.2.3".parse().expect("ip")));
        assert!(databases.describe().contains("geosite"));
    }

    #[test]
    fn loading_a_geoip_database_answers_country_queries() {
        let databases = GeoDatabases::new();
        assert_eq!(
            databases.load_bytes(geoip()).expect("load"),
            DatabaseKind::GeoIp
        );
        assert!(databases.matches_geoip("lan", "10.9.9.9".parse().expect("ip")));
        assert!(!databases.matches_geoip("LAN", "11.9.9.9".parse().expect("ip")));
        // No geosite half was installed.
        assert!(!databases.matches_geosite("ads", "ads.example.com"));
    }

    #[test]
    fn the_two_halves_are_independent() {
        let databases = GeoDatabases::new();
        databases.load_bytes(geoip()).expect("geoip");
        databases.load_bytes(geosite()).expect("geosite");
        assert!(databases.matches_geoip("LAN", "10.1.2.3".parse().expect("ip")));
        assert!(databases.matches_geosite("ads", "ads.example.com"));
        assert!(
            databases.describe().contains("geosite 1 categories"),
            "{}",
            databases.describe()
        );
    }

    #[test]
    fn unroutable_files_are_reported_not_installed() {
        let databases = GeoDatabases::new();
        let mut mmdb = vec![0u8; 16];
        mmdb.extend_from_slice(MMDB_TRAILER);
        assert_eq!(
            databases.load_bytes(mmdb).expect("identified"),
            DatabaseKind::Mmdb
        );
        assert!(databases.is_empty());
        assert_eq!(
            databases.load_bytes(b"DOMAIN,x".to_vec()).expect("unknown"),
            DatabaseKind::Unknown
        );
    }
}
