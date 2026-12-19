//! RecurseX owns snapshot encoding, TTL restoration and atomic replacement.
//! A cache key in RecurseX has no forwarding policy or resolver role in it.
use super::engine_resolver::EngineDnsSettings;
use crate::crypto::{codec::hex_encode, digest::Digest, hash::Sha256};
use nextjson::{NsonDeserialize, NsonSerialize};
use recurse_x::cache::persist::PersistConfig;
use std::io;
use std::path::{Path, PathBuf};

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

impl SnapshotStore {
    pub(super) fn for_profile(settings: &EngineDnsSettings) -> Option<Self> {
        let options = settings.persist.as_ref()?;
        let mut hash = Sha256::new();
        let mut field = |bytes: &[u8]| {
            hash.update(&(bytes.len() as u64).to_be_bytes());
            hash.update(bytes);
        };
        field(b"corduit-dns-1/recurse-x-0.2.7");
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
