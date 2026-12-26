//! RecurseX owns snapshot encoding, TTL restoration and atomic replacement.
//! A cache key in RecurseX has no forwarding policy or resolver role in it.
use super::engine_resolver::EngineDnsSettings;
use crate::common::lru::LruCache;
use crate::crypto::{codec::hex_encode, digest::Digest, hash::Sha256};
use courierust::courierust_net::outbound::generation;
use nextjson::{NsonDeserialize, NsonSerialize};
use parking_lot::Mutex;
use recurse_x::cache::persist::PersistConfig;
use std::collections::HashSet;
use std::io;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Weak};

fn default_interval() -> u64 {
    60_000
}

fn default_limit() -> u64 {
    32 * 1024 * 1024
}

/// Snapshot directory and the limits applied to each resolver role.
#[derive(Debug, Clone, PartialEq, Eq, NsonSerialize, NsonDeserialize)]
#[njson(rename_all = "kebab-case", deny_unknown_fields)]
pub struct DnsPersistence {
    pub path: String,
    #[njson(default = "default_interval", alias = "save_interval_ms")]
    pub save_interval_ms: u64,
    #[njson(default = "default_limit", alias = "frame_limit")]
    pub frame_limit: u64,
}

impl DnsPersistence {
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if self.path.trim().is_empty() || self.path.chars().any(char::is_control) {
            return Err("dns.persist.path requires a cache directory");
        }
        if self.save_interval_ms != 0 && !(1_000..=86_400_000).contains(&self.save_interval_ms) {
            return Err("dns.persist.save-interval-ms must be 0 or 1000..86400000");
        }
        if !(1024..=128 * 1024 * 1024).contains(&self.frame_limit) {
            return Err("dns.persist.frame-limit must be 1024..134217728 bytes");
        }
        Ok(())
    }

    pub(crate) fn prepare(&self) -> io::Result<()> {
        self.check_directory()?;
        let id = getrandom::u64()
            .map_err(|_| io::Error::other("cannot generate snapshot probe name"))?;
        let probe = Path::new(&self.path).join(format!(".corduit-write-{id:016x}"));
        let file = std::fs::File::create_new(&probe)?;
        drop(file);
        std::fs::remove_file(probe)
    }

    fn check_directory(&self) -> io::Result<()> {
        self.validate().map_err(io::Error::other)?;
        let path = Path::new(&self.path);
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(path)?;
        let metadata = path.symlink_metadata()?;
        if !metadata.is_dir() {
            return Err(io::Error::other("expected a DNS cache directory"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.mode() & 0o022 != 0 || metadata.uid() != unsafe { libc::geteuid() } {
                return Err(io::Error::other(
                    "DNS cache directory must be owned by this account and protected from other writers",
                ));
            }
        }
        Ok(())
    }
}

pub(super) struct SnapshotStore {
    settings: DnsPersistence,
    namespace: String,
}

// A role can be idle for an entire network generation. In particular, a
// profile reload after handover creates a new plan with no old Live to drop.
// After the first handover, only restore files finalized on this network.
// Evicting a record costs one cold lookup. Active writers are never evicted.
struct Writers {
    first_network: u64,
    active: HashSet<PathBuf>,
    saved: LruCache<PathBuf, u64>,
    standalone: Vec<(Weak<recurse_x::SharedState>, SnapshotWriter)>,
}

static WRITERS: LazyLock<Mutex<Writers>> = LazyLock::new(|| {
    Mutex::new(Writers {
        first_network: super::transport::NETWORK_CHANGES.initial_generation(),
        active: HashSet::new(),
        saved: LruCache::new(NonZeroUsize::new(256).unwrap()),
        standalone: Vec::new(),
    })
});

/// Held until the maintenance thread has finished its final atomic save.
pub(super) struct SnapshotWriter {
    path: PathBuf,
    network: u64,
}

impl SnapshotWriter {
    /// An exported Resolver can be cloned independently of its outer Arc.
    /// Its shared cache stays alive through every clone and the final save.
    pub(super) fn follow(self, resolver: &recurse_x::Resolver) {
        WRITERS
            .lock()
            .standalone
            .push((Arc::downgrade(&resolver.shared()), self));
    }

    pub(super) fn claim(config: &mut Option<PersistConfig>, network: u64) -> Option<Self> {
        let snapshot = config.as_mut()?;
        // Dropping a writer takes WRITERS and can remove a retired file.
        // Release the registry lock first, and never wait on a live listener.
        let expired: Vec<_> = WRITERS
            .lock()
            .standalone
            .extract_if(.., |(owner, _)| owner.strong_count() == 0)
            .collect();
        drop(expired);
        let result = Self::open(&snapshot.path, network);
        match result {
            Ok(writer) => {
                snapshot.path.clone_from(&writer.path);
                Some(writer)
            }
            Err(error) => {
                tracing::warn!(kind = ?error.kind(), "DNS snapshot unavailable, using memory only");
                *config = None;
                None
            }
        }
    }

    fn open(path: &Path, network: u64) -> io::Result<Self> {
        let path = path
            .parent()
            .unwrap()
            .canonicalize()?
            .join(path.file_name().unwrap());
        let restore = {
            let mut writers = WRITERS.lock();
            if generation() != network || !writers.active.insert(path.clone()) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            network == writers.first_network || writers.saved.peek(&path) == Some(&network)
        };
        if !restore && let Err(error) = remove_snapshot(&path) {
            WRITERS.lock().active.remove(&path);
            return Err(error);
        }
        Ok(Self { path, network })
    }
}

fn remove_snapshot(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

impl Drop for SnapshotWriter {
    fn drop(&mut self) {
        let mut writers = WRITERS.lock();
        if self.network == generation() {
            writers.saved.put(self.path.clone(), self.network);
        } else {
            // Reserve the path during removal, without blocking other roles.
            drop(writers);
            if let Err(error) = remove_snapshot(&self.path) {
                tracing::warn!(kind = ?error.kind(), "Failed to remove retired DNS snapshot");
            }
            writers = WRITERS.lock();
        }
        writers.active.remove(&self.path);
    }
}

// Run in a fresh process to exercise a handover before the writer registry exists.
#[test]
#[ignore = "changes the process network generation, run alone"]
fn network_change_before_first_persistent_profile_retires_unknown_files() {
    super::transport::network_changed();
    super::transport::install();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("engine.rxc");
    std::fs::write(&path, b"prior process").unwrap();
    let writer = SnapshotWriter::open(&path, generation()).unwrap();
    assert!(!path.exists());
    std::fs::write(&path, b"current route").unwrap();
    drop(writer);
    let writer = SnapshotWriter::open(&path, generation()).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"current route");
    super::transport::network_changed();
    assert!(SnapshotWriter::open(&path, generation()).is_err());
    // A late maintenance save cannot become the next generation's cache.
    std::fs::write(&path, b"late save").unwrap();
    drop(writer);
    assert!(!path.exists());
    let _current = SnapshotWriter::open(&path, generation()).unwrap();
}

impl SnapshotStore {
    pub(super) fn for_profile(settings: &EngineDnsSettings) -> Option<Self> {
        let options = settings.persist.as_ref()?;
        LazyLock::force(&WRITERS);
        let mut hash = Sha256::new();
        let mut field = |bytes: &[u8]| {
            hash.update(&(bytes.len() as u64).to_be_bytes());
            hash.update(bytes);
        };
        field(b"corduit-dns-1/recurse-x-0.2.7");
        if settings.follow_outbound {
            field(b"follow-outbound");
        }
        if settings.concurrent_encrypted_dns {
            field(b"concurrent-encrypted-dns");
        }
        if !settings.ipv6 {
            field(b"a-only");
        }
        field(&[settings.dnssec as u8, settings.geoip as u8]);
        field(&settings.max_ttl_cap.to_be_bytes());
        field(&settings.negative_ttl_cap.to_be_bytes());
        field(&settings.stale_window_secs.to_be_bytes());
        field(settings.geoip_code.as_bytes());
        for group in [
            &settings.nameservers,
            &settings.fallback,
            &settings.default_nameserver,
            &settings.fallback_ipcidr,
            &settings.fallback_domain,
        ] {
            field(&(group.len() as u64).to_be_bytes());
            for item in group {
                field(item.as_bytes());
            }
        }
        let mut policies: Vec<_> = settings.policy.iter().collect();
        policies.sort_unstable_by_key(|(pattern, _)| *pattern);
        field(&(policies.len() as u64).to_be_bytes());
        for (pattern, servers) in policies {
            field(pattern.as_bytes());
            field(&(servers.len() as u64).to_be_bytes());
            for server in servers {
                field(server.as_bytes());
            }
        }
        let mut hosts: Vec<_> = settings.hosts.iter().collect();
        hosts.sort_unstable();
        field(&(hosts.len() as u64).to_be_bytes());
        for (name, address) in hosts {
            field(name.as_bytes());
            field(address.to_string().as_bytes());
        }
        if !settings.host_lists.is_empty() {
            let mut lists: Vec<_> = settings.host_lists.iter().collect();
            lists.sort_unstable_by_key(|(name, _)| *name);
            field(b"multi-address-hosts");
            field(&(lists.len() as u64).to_be_bytes());
            for (name, addresses) in lists {
                field(name.as_bytes());
                field(&(addresses.len() as u64).to_be_bytes());
                for address in addresses {
                    field(address.to_string().as_bytes());
                }
            }
        }
        if !settings.aliases.is_empty() {
            let mut aliases: Vec<_> = settings.aliases.iter().collect();
            aliases.sort_unstable();
            field(b"dns-aliases");
            field(&(aliases.len() as u64).to_be_bytes());
            for (name, target) in aliases {
                field(name.as_bytes());
                field(target.as_bytes());
            }
        }
        for anchor in settings.dnssec_trust_anchors.iter().flatten() {
            field(anchor.name.as_bytes());
            field(&anchor.key_tag.to_be_bytes());
            field(&[anchor.algorithm, anchor.digest_type]);
            field(anchor.digest.as_bytes());
        }
        Some(Self {
            settings: options.clone(),
            namespace: hex_encode(&hash.finalize()),
        })
    }

    pub(super) fn config(&self, role: &str) -> io::Result<PersistConfig> {
        self.settings.check_directory()?;
        let path =
            PathBuf::from(&self.settings.path).join(format!("{}-{role}.rxc", self.namespace));
        match path.symlink_metadata() {
            Ok(info) if !info.is_file() => {
                return Err(io::Error::other("invalid DNS cache snapshot type"));
            }
            #[cfg(unix)]
            Ok(info) => {
                use std::os::unix::fs::MetadataExt;
                if info.nlink() != 1
                    || info.uid() != unsafe { libc::geteuid() }
                    || info.mode() & 0o077 != 0
                {
                    return Err(io::Error::other(
                        "DNS snapshot must be private and owned by this account",
                    ));
                }
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        Ok(PersistConfig {
            path,
            save_interval_ms: self.settings.save_interval_ms,
            frame_limit: self.settings.frame_limit,
        })
    }
}
