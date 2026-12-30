//! # Corduit
//!
//! A synchronous, no_std-ready unified network proxy engine written in Rust.
//!
//! This crate is a single package that internally groups its code into
//! cohesive modules (each with its own `mod.rs`):
//!
//! * [`common`]   — shared minimal utilities (sync scheduler, sockets,
//!   relay, timers, URL parsing, HTTP client).
//! * `engine`   — the proxy engine: config, routing, inbounds/outbounds,
//!   proxy groups, health checks, providers and traffic accounting.
//! * [`crypto`]   — cryptographic primitives (digests, AEAD, KDF, X25519…).
//! * `dns`      — DNS resolver, cache, fake-IP and DoH/DoT servers.
//! * `netstack` — userspace TCP/IP stack for TUN-based transparent proxy.
//! * [`protocol`] — wire protocols & transports (TLS, QUIC, WireGuard…).
//!
//! ## The synchronous model
//!
//! Corduit has **no async runtime**. Concurrency comes from courierust's
//! work-stealing thread pool (short tasks: accept dispatch, handshakes,
//! control plane) layered with dedicated threads for long-lived relays and
//! per-listener accept loops. There is no tokio anywhere in the dependency
//! tree — `cargo tree` shows zero `tokio` packages.
//!
//! ## `no_std`
//!
//! With `default-features = false`, the [`crypto`] primitives, [`common::url`],
//! [`protocol::address`], [`nat::stun`], [`nat::ice`] and [`nat::turn`] compile
//! on `no_std + alloc` targets. The `-core` features below add portable protocol
//! code. The `std` feature enables the threaded networking layer.
//!
//! ## Cargo features
//!
//! | Feature | Default | Adds |
//! |---|---|---|
//! | `std` | yes | the threaded engine layer (implies `tls`) |
//! | `solidtcp-core` | no | checked SolidTCP wire codecs and portable TCP buffering |
//! | `ikev2-core` | no | no_std IKEv2/ESP codecs and cryptographic helpers |
//! | `sstp-core` | no | no_std SSTP framing, control messages and PPP codecs |
//! | `mieru-core` | no | no_std Mieru v3 TCP key derivation and low-entropy framing |
//! | `naive-core` | no | no_std NaiveProxy padding negotiation and incremental framing |
//! | `sudoku-core` | no | no_std Sudoku puzzle tables, fixed-buffer classic and packed codecs |
//! | `wireguard-core` | no | no_std WireGuard Noise handshake and authenticated transport |
//! | `tailscale-core` | no | no_std Tailscale keys, Disco, network maps, ts2021 Noise and private Mesh signalling |
//! | `easytier-core` | no | no_std EasyTier framing, protobuf messages and packet crypto |
//! | `tls` | yes | `protocol::tls` client/server layers |
//! | `wireguard` | yes | desktop `protocol::wireguard` session layer and WireGuard outbound |
//! | `tailscale` | yes | managed Tailscale and Headscale clients, private Mesh, DERP and UDP path selection |
//! | `relay-diagnostics` | no | Windows TCP relay counters and timing |
//! | `quic` | no | `protocol::quic`, the in-repo QUIC v1 client transport |
//! | `tuic` | no | TUIC v4 and v5 TCP and UDP (implies `quic`) |
//! | `hysteria` | no | Hysteria v1 TCP and UDP (implies `quic`) |
//! | `hysteria2` | no | Hysteria2 TCP and negotiated UDP associations (implies `quic`) |
//! | `tls13` | yes | TLS 1.3 client with profile-shaped `ClientHello` fingerprints, enabled by `reality` |
//! | `reality` | yes | REALITY client authentication on top of `tls13` |
//!
//! With `std`, Shadowsocks 2017 AEAD clients and listeners support TCP,
//! native UDP and UDP-over-TCP v1/v2. Trojan, VLESS and GOST Relay listeners
//! require TLS and protocol credentials. Each VLESS connection accepts at
//! most one XUDP session. Vision is available on the outbound path.
//!
//! TUIC and both Hysteria versions select the shared QUIC implementation.
//! ShadowQUIC requires `quic` directly. A build that lacks the required
//! feature rejects the outbound during configuration validation.
//!
//! ## Examples
//!
//! Runnable, offline-friendly examples live in [`examples/`](https://github.com/blueokanna/Corduit/tree/main/examples)
//! (listed in the docs sidebar on docs.rs):
//!
//! * `minimal` — smallest real proxy: one mixed inbound + DIRECT outbound.
//! * `typed_config` — full `engine::Config` built in Rust, with proxy groups, rules
//!   and hot reload via `engine::Corduit::reload`.
//! * `json_api` — the JSON-string facade (`api::start_proxy_from_yaml` and
//!   friends) with runtime status queries.
//! * `providers` — end-to-end `rule_providers` + `proxy_providers` using
//!   local files, a selector group with `use:`, and `rule-set` rules.
//! * `routing_modes` — direct / rule / global mode decisions through
//!   `engine::routing::Router`, without binding any sockets.
//! * `rpc_server` — the loopback JSON-RPC server: `GET /health`,
//!   `POST /rpc` over raw TCP, and the shared `rpc::dispatch` table.
//!
//! Run any of them with `cargo run --example <name>`. Each one binds only to
//! `127.0.0.1` on a high port (override via `CORDUIT_PORT` /
//! `CORDUIT_RPC_PORT`) and makes no outbound network calls by default.

// The protocol core is `no_std + alloc`; make the allocator crate available
// crate-wide (also supplies `format!`, `vec!` etc. in no_std builds).
#![cfg_attr(not(feature = "std"), no_std)]
#[macro_use]
extern crate alloc;

#[cfg(feature = "std")]
mod logging;

// --- no_std protocol core ---------------------------------------------------
pub mod common;
pub mod crypto;
pub mod nat;
pub mod protocol;

// --- threaded networking layer (std) ----------------------------------------
#[cfg(feature = "std")]
pub mod api;
#[cfg(feature = "std")]
mod error;
#[cfg(feature = "std")]
pub mod ffi;
#[cfg(feature = "std")]
pub mod rpc;
#[cfg(feature = "std")]
mod runtime;
#[cfg(feature = "std")]
mod types;

#[cfg(feature = "std")]
pub mod dns;
#[cfg(feature = "std")]
pub mod engine;
#[cfg(feature = "std")]
mod flow;
#[cfg(feature = "std")]
mod geodata;
#[cfg(any(feature = "std", feature = "solidtcp-core"))]
pub mod netstack;
#[cfg(feature = "std")]
mod platform;
#[cfg(feature = "std")]
mod rule_index;
#[cfg(feature = "std")]
mod signal;
#[cfg(feature = "std")]
mod tun_config;
#[cfg(all(feature = "std", windows))]
mod wintun;

#[cfg(all(feature = "std", target_os = "android"))]
pub mod android_jni;

#[cfg(feature = "std")]
pub use api::*;
#[cfg(feature = "std")]
pub use error::*;
#[cfg(feature = "std")]
pub use types::*;

/// Re-export the engine entry point at the crate root for convenience.
#[cfg(feature = "std")]
pub use engine::Corduit;

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::types::*;
    use proptest::prelude::*;

    // Generators for DTO types
    fn arb_traffic_stats_dto() -> impl Strategy<Value = TrafficStatsDto> {
        (
            any::<u64>(),
            any::<u64>(),
            any::<u64>(),
            any::<u64>(),
            any::<u32>(),
            any::<u64>(),
        )
            .prop_map(
                |(
                    upload,
                    download,
                    total_upload,
                    total_download,
                    connection_count,
                    uptime_secs,
                )| {
                    TrafficStatsDto {
                        upload,
                        download,
                        total_upload,
                        total_download,
                        connection_count,
                        uptime_secs,
                    }
                },
            )
    }

    fn arb_connection_dto() -> impl Strategy<Value = ConnectionDto> {
        (
            "[a-z0-9]{8}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{12}",
            "[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}:[0-9]{1,5}",
            "[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}",
            proptest::option::of("[a-z]{3,10}\\.[a-z]{2,3}"),
            prop_oneof!["TCP", "UDP", "HTTP", "SOCKS5"],
            "[a-z]{3,10}",
            any::<u64>(),
            any::<u64>(),
            any::<i64>(),
            proptest::option::of("[A-Z]{3,10}"),
        )
            .prop_map(
                |(
                    id,
                    src_addr,
                    dst_addr,
                    dst_domain,
                    protocol,
                    outbound,
                    upload,
                    download,
                    start_time,
                    rule,
                )| {
                    ConnectionDto {
                        id,
                        src_addr,
                        dst_addr,
                        dst_domain,
                        protocol,
                        outbound,
                        upload,
                        download,
                        start_time,
                        rule,
                    }
                },
            )
    }

    fn arb_proxy_info_dto() -> impl Strategy<Value = ProxyInfoDto> {
        (
            "[a-z]{3,10}",
            prop_oneof![
                "direct",
                "reject",
                "shadowsocks",
                "vmess",
                "trojan",
                "wireguard"
            ],
            proptest::option::of("[a-z]{3,10}\\.[a-z]{2,3}"),
            proptest::option::of(1u16..65535u16),
            proptest::option::of(1u64..10000u64),
            any::<bool>(),
        )
            .prop_map(|(tag, protocol_type, server, port, latency_ms, alive)| {
                ProxyInfoDto {
                    tag,
                    icon: Some("material:dns".into()),
                    protocol_type,
                    server,
                    port,
                    latency_ms,
                    alive,
                }
            })
    }

    fn arb_proxy_group_dto() -> impl Strategy<Value = ProxyGroupDto> {
        (
            "[a-z]{3,10}",
            prop_oneof!["selector", "url-test", "fallback", "load-balance"],
            proptest::collection::vec("[a-z]{3,10}", 1..5),
            "[a-z]{3,10}",
        )
            .prop_map(|(tag, group_type, proxies, selected)| ProxyGroupDto {
                tag,
                icon: Some("material:public".into()),
                group_type,
                proxies,
                selected,
            })
    }

    fn arb_rule_dto() -> impl Strategy<Value = RuleDto> {
        (
            prop_oneof![
                "domain",
                "domain-suffix",
                "domain-keyword",
                "ip-cidr",
                "geoip",
                "match"
            ],
            "[a-z]{3,20}",
            "[a-z]{3,10}",
            any::<u64>(),
        )
            .prop_map(|(rule_type, payload, outbound, matched_count)| RuleDto {
                rule_type,
                payload,
                outbound,
                matched_count,
            })
    }

    fn arb_dns_config_dto() -> impl Strategy<Value = DnsConfigDto> {
        (
            any::<bool>(),
            "[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}:[0-9]{1,5}",
            prop_oneof!["normal", "fake-ip"],
            proptest::collection::vec("[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}", 1..3),
            proptest::collection::vec("[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}", 0..2),
        )
            .prop_map(|(enable, listen, enhanced_mode, nameservers, fallback)| {
                DnsConfigDto {
                    enable,
                    listen,
                    enhanced_mode,
                    nameservers,
                    fallback,
                    nameserver_policy: std::collections::HashMap::new(),
                    ..DnsConfigDto::default()
                }
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]

        /// For any TrafficStatsDto, serializing to JSON and deserializing
        /// back produces an equivalent value.
        #[test]
        fn test_traffic_stats_dto_roundtrip(dto in arb_traffic_stats_dto()) {
            let json = nextjson::to_string(&dto).expect("Failed to serialize");
            let deserialized: TrafficStatsDto = nextjson::from_str(&json).expect("Failed to deserialize");

            prop_assert_eq!(dto.upload, deserialized.upload);
            prop_assert_eq!(dto.download, deserialized.download);
            prop_assert_eq!(dto.total_upload, deserialized.total_upload);
            prop_assert_eq!(dto.total_download, deserialized.total_download);
            prop_assert_eq!(dto.connection_count, deserialized.connection_count);
            prop_assert_eq!(dto.uptime_secs, deserialized.uptime_secs);
        }

        /// For any ConnectionDto, serializing to JSON and deserializing back
        /// produces an equivalent value.
        #[test]
        fn test_connection_dto_roundtrip(dto in arb_connection_dto()) {
            let json = nextjson::to_string(&dto).expect("Failed to serialize");
            let deserialized: ConnectionDto = nextjson::from_str(&json).expect("Failed to deserialize");

            prop_assert_eq!(dto.id, deserialized.id);
            prop_assert_eq!(dto.src_addr, deserialized.src_addr);
            prop_assert_eq!(dto.dst_addr, deserialized.dst_addr);
            prop_assert_eq!(dto.dst_domain, deserialized.dst_domain);
            prop_assert_eq!(dto.protocol, deserialized.protocol);
            prop_assert_eq!(dto.outbound, deserialized.outbound);
            prop_assert_eq!(dto.upload, deserialized.upload);
            prop_assert_eq!(dto.download, deserialized.download);
            prop_assert_eq!(dto.start_time, deserialized.start_time);
            prop_assert_eq!(dto.rule, deserialized.rule);
        }

        /// For any ProxyInfoDto, serializing to JSON and deserializing back
        /// produces an equivalent value.
        #[test]
        fn test_proxy_info_dto_roundtrip(dto in arb_proxy_info_dto()) {
            let json = nextjson::to_string(&dto).expect("Failed to serialize");
            let deserialized: ProxyInfoDto = nextjson::from_str(&json).expect("Failed to deserialize");

            prop_assert_eq!(dto.tag, deserialized.tag);
            prop_assert_eq!(dto.protocol_type, deserialized.protocol_type);
            prop_assert_eq!(dto.server, deserialized.server);
            prop_assert_eq!(dto.port, deserialized.port);
            prop_assert_eq!(dto.latency_ms, deserialized.latency_ms);
            prop_assert_eq!(dto.alive, deserialized.alive);
        }

        /// For any ProxyGroupDto, serializing to JSON and deserializing back
        /// produces an equivalent value.
        #[test]
        fn test_proxy_group_dto_roundtrip(dto in arb_proxy_group_dto()) {
            let json = nextjson::to_string(&dto).expect("Failed to serialize");
            let deserialized: ProxyGroupDto = nextjson::from_str(&json).expect("Failed to deserialize");

            prop_assert_eq!(dto.tag, deserialized.tag);
            prop_assert_eq!(dto.group_type, deserialized.group_type);
            prop_assert_eq!(dto.proxies, deserialized.proxies);
            prop_assert_eq!(dto.selected, deserialized.selected);
        }

        /// For any RuleDto, serializing to JSON and deserializing back
        /// produces an equivalent value.
        #[test]
        fn test_rule_dto_roundtrip(dto in arb_rule_dto()) {
            let json = nextjson::to_string(&dto).expect("Failed to serialize");
            let deserialized: RuleDto = nextjson::from_str(&json).expect("Failed to deserialize");

            prop_assert_eq!(dto.rule_type, deserialized.rule_type);
            prop_assert_eq!(dto.payload, deserialized.payload);
            prop_assert_eq!(dto.outbound, deserialized.outbound);
            prop_assert_eq!(dto.matched_count, deserialized.matched_count);
        }

        /// For any DnsConfigDto, serializing to JSON and deserializing back
        /// produces an equivalent value.
        #[test]
        fn test_dns_config_dto_roundtrip(dto in arb_dns_config_dto()) {
            let json = nextjson::to_string(&dto).expect("Failed to serialize");
            let deserialized: DnsConfigDto = nextjson::from_str(&json).expect("Failed to deserialize");

            prop_assert_eq!(dto.enable, deserialized.enable);
            prop_assert_eq!(dto.listen, deserialized.listen);
            prop_assert_eq!(dto.enhanced_mode, deserialized.enhanced_mode);
            prop_assert_eq!(dto.nameservers, deserialized.nameservers);
            prop_assert_eq!(dto.fallback, deserialized.fallback);
            prop_assert_eq!(dto.nameserver_policy, deserialized.nameserver_policy);
        }
    }
}
