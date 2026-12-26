//! One socket path for recursive DNS, encrypted DNS and HTTP providers.
pub(crate) use crate::signal::NETWORK_CHANGES;
#[cfg(test)]
pub(crate) use crate::signal::NetworkChanges;
pub use crate::signal::network_changed;
use std::sync::Once;
use std::time::Duration;

/// Installing the process socket factory advances the network generation.
/// Complete that one-time transition before any reusable transport snapshots
/// its route, even if the first resolver is created concurrently.
pub(crate) fn begin_dial() -> u64 {
    install();
    courierust::courierust_net::outbound::generation()
}

pub fn install() {
    static INSTALL: Once = Once::new();
    let mut existing = false;
    INSTALL.call_once(|| {
        let factory = courierust::courierust_net::outbound::SocketFactory {
            tcp: |address, timeout| {
                crate::common::socket::connect(address, timeout.unwrap_or(Duration::from_secs(10)))
            },
            udp: |bind, destination| {
                crate::common::socket::udp_bind_for(
                    bind,
                    Duration::from_secs(5),
                    Some(destination.ip()),
                )
            },
        };
        existing = courierust::courierust_net::outbound::install(factory).is_err();
    });
    // A host logging callback may itself open a connection.
    if existing {
        tracing::warn!("An outbound socket factory was installed before Corduit");
    }
}
