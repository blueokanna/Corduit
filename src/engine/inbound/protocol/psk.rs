//! Instance-local replay state for listeners authenticated by a shared secret.
use crate::engine::config::{InboundConfig, InboundType};
use crate::protocol::salts::SaltHistory;
use crate::protocol::shadowsocks::sip022::{Sessions, TcpSalts};
use nextjson::Value;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::{Arc, Weak};

#[derive(Hash, PartialEq, Eq)]
struct Key {
    protocol: &'static str,
    digest: [u8; 32],
}

#[derive(Default)]
pub(super) struct Modern {
    pub(super) tcp: TcpSalts,
    pub(super) udp: Sessions,
}

pub(super) enum Replay {
    Legacy(Arc<SaltHistory>),
    Sip022(Arc<Modern>),
}

#[derive(Default)]
pub(in crate::engine::inbound) struct SaltHistories {
    legacy: Mutex<HashMap<Key, Weak<SaltHistory>>>,
    modern: Mutex<HashMap<Key, Weak<Modern>>>,
}

impl SaltHistories {
    pub(super) fn for_listener(&self, config: &InboundConfig) -> Option<Replay> {
        let field = match config.inbound_type {
            InboundType::Shadowsocks => "password",
            InboundType::Snell => "psk",
            _ => return None,
        };
        let secret = config
            .options
            .get(field)
            .and_then(Value::as_str)
            .unwrap_or_default();
        if config.inbound_type == InboundType::Shadowsocks
            && let Some(cipher) = config
                .options
                .get("cipher")
                .and_then(Value::as_str)
                .filter(|v| v.starts_with("2022-"))
        {
            // Padded and unpadded representations of a key share one history.
            let canonical = format!(
                "{}:{}",
                cipher.to_ascii_lowercase(),
                secret.trim_end_matches('=')
            );
            let key = Key {
                protocol: "sip022",
                digest: crate::crypto::hash::Sha256::digest(canonical.as_bytes()),
            };
            return Some(Replay::Sip022(Self::shared(&self.modern, key)));
        }
        let key = Key {
            protocol: config.inbound_type.as_str(),
            digest: crate::crypto::hash::Sha256::digest(secret.as_bytes()),
        };
        Some(Replay::Legacy(Self::shared(&self.legacy, key)))
    }

    fn shared<T: Default>(pool: &Mutex<HashMap<Key, Weak<T>>>, key: Key) -> Arc<T> {
        let mut windows = pool.lock();
        if let Some(window) = windows.get(&key).and_then(Weak::upgrade) {
            return window;
        }
        // Old and candidate listeners overlap during publication and rollback.
        windows.retain(|_, window| window.strong_count() != 0);
        let window = Arc::new(T::default());
        windows.insert(key, Arc::downgrade(&window));
        window
    }
}
