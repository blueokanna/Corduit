//! SIP003 plugins: the transport a Shadowsocks node's `plugin` names.
//!
//! `plugin` + `plugin-opts` is how the community subscriptions spell
//! "shadowsocks behind something else". Every plugin here shapes the **TCP**
//! stream the SS records travel inside; once the socket is wrapped the node is
//! an ordinary Shadowsocks outbound, which is why the wiring lives in one place:
//!
//! ```text
//! client target ──► SS AEAD frames ──► [plugin shaping] ──► server:port
//! ```
//!
//! * **`obfs`** (`simple-obfs`): `mode: http` writes the fabricated `curl`
//!   request and then raw SS bytes; `mode: tls` writes a fabricated
//!   `ClientHello` whose session ticket carries the first record, then wraps
//!   every write in `17 03 03` application-data records. Both shapes come from
//!   [`crate::protocol::obfs`], which Snell's obfs uses too — same wire,
//!   different fabricated request.
//! * **`v2ray-plugin`** in `websocket` mode is a WebSocket (optionally over
//!   TLS) whose binary messages carry the SS records, with the `Host` header
//!   from `plugin-opts.host`. The messages are mux session frames (the
//!   `v2ray_mux` module): the reference server routes every WebSocket stream
//!   into v2ray's mux handler by default, so a client writing raw bytes there
//!   connects and then fails every request. `mux: false` in `plugin-opts`
//!   turns the framing off for servers explicitly built without it.
//! * **`shadow-tls`** runs the ShadowTLS v3 handshake — the same client as
//!   [`crate::engine::outbound::shadowtls`], which serves the standalone
//!   `shadowtls` outbound — and then carries SS records inside its frames.
//!
//! Native datagrams cannot cross these stream plugins. UoT v1 and v2 can use
//! the wrapped stream when the server supports the configured version.

use crate::common::stream::BoxStream;
use crate::engine::config::shadowsocks_options::Plugin;
use crate::engine::error::{Error, Result};
use crate::protocol::obfs::{HttpObfsStream, TlsObfsStream};
use std::time::{Duration, Instant};
use tracing::debug;

impl Plugin {
    /// Dial `server:port` and apply the plugin's shaping.
    ///
    /// The dial happens here rather than in the caller because ShadowTLS has to
    /// own the socket from its first byte — its handshake *is* the first bytes
    /// — and a plugin interface that sometimes takes a connected socket and
    /// sometimes opens its own would be two interfaces.
    pub(crate) fn wrap(&self, server: &str, port: u16, timeout: Duration) -> Result<BoxStream> {
        match self {
            Plugin::None => Ok(Box::new(dial(server, port, timeout)?)),
            Plugin::ObfsHttp { host, uri, method } => Ok(Box::new(
                HttpObfsStream::simple_obfs(
                    Box::new(dial(server, port, timeout)?),
                    host.clone(),
                    uri.clone(),
                    port,
                    method.clone(),
                )
                .map_err(|e| Error::config(format!("simple-obfs: {e}")))?,
            )),
            Plugin::ObfsTls { host } => Ok(Box::new(
                TlsObfsStream::new(Box::new(dial(server, port, timeout)?), host.clone())
                    .map_err(|e| Error::config(format!("simple-obfs: {e}")))?,
            )),
            Plugin::V2rayWs {
                tls,
                host,
                path,
                sni,
                mux,
                skip_cert_verify,
                headers,
            } => {
                let end = Instant::now() + timeout;
                let tcp = std::sync::Arc::new(dial(server, port, timeout)?);
                let clock = crate::common::stream::handshake::socket_deadline(&tcp, end)?;
                let stream: BoxStream = if *tls {
                    let connector =
                        crate::engine::tls::TlsConnector::new(crate::engine::tls::ClientConfig {
                            server_name: Some(sni.clone()),
                            alpn: vec!["http/1.1".to_string()],
                            skip_cert_verify: *skip_cert_verify,
                            enable_sni: true,
                        })
                        .map_err(|e| Error::Tls {
                            message: format!("v2ray-plugin TLS: {e}"),
                            source: None,
                        })?;
                    connector
                        .connect_shared(tcp.clone(), sni, &[])
                        .map(|(stream, _)| stream)
                        .map_err(crate::engine::tls::handshake_error)?
                } else {
                    Box::new(crate::common::shared_socket::SharedTcpStream::from_arc(
                        tcp.clone(),
                    ))
                };
                let handshake =
                    crate::protocol::ws::WebSocket::connect(stream, host, path, headers);
                drop(clock);
                crate::common::stream::handshake::left(end)?;
                let ws = handshake.map_err(|e| {
                    Error::network(format!("v2ray-plugin WebSocket handshake failed: {e}"))
                })?;
                debug!("v2ray-plugin: websocket transport up (tls={tls}, mux={mux})");
                if *mux {
                    Ok(Box::new(super::v2ray_mux::MuxStream::new(ws)))
                } else {
                    Ok(Box::new(ws))
                }
            }
            #[cfg(feature = "shadowtls")]
            Plugin::ShadowTls {
                host,
                password,
                version,
            } => super::shadowtls::open_client_stream(
                server, port, password, host, timeout, *version,
            ),
        }
    }
}

/// A connected, timeout-armed socket for the non-ShadowTLS paths.
fn dial(server: &str, port: u16, timeout: Duration) -> Result<std::net::TcpStream> {
    let tcp = crate::common::socket::connect_host(server, port, timeout).map_err(|e| {
        Error::network_io(
            "Failed to connect to the Shadowsocks server for its plugin",
            e,
        )
    })?;
    tcp.set_read_timeout(Some(timeout))
        .map_err(|e| Error::network(format!("set read timeout: {e}")))?;
    tcp.set_write_timeout(Some(timeout))
        .map_err(|e| Error::network(format!("set write timeout: {e}")))?;
    Ok(tcp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::config::shadowsocks_options::{
        DEFAULT_SIMPLE_OBFS_HTTP_HOST, DEFAULT_SIMPLE_OBFS_TLS_HOST,
    };
    use nextjson::Value;
    use std::collections::HashMap;

    fn options(pairs: &[(&str, Value)]) -> HashMap<String, Value> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_string(), value.clone()))
            .collect()
    }

    fn string(value: &str) -> Value {
        Value::String(value.to_string())
    }

    fn object(pairs: &[(&str, Value)]) -> Value {
        Value::Object(options(pairs).into_iter().collect())
    }

    #[test]
    fn a_node_without_a_plugin_is_plain_shadowsocks() {
        assert_eq!(
            Plugin::parse(&HashMap::new(), "example.com").unwrap(),
            Plugin::None
        );
        // Options without a plugin are ignored rather than half-applied.
        let opts = options(&[("plugin-opts", object(&[("mode", string("tls"))]))]);
        assert_eq!(Plugin::parse(&opts, "example.com").unwrap(), Plugin::None);
        assert!(Plugin::None.carries_udp());
    }

    #[test]
    fn simple_obfs_modes_resolve_with_their_defaults() {
        let plain = options(&[("plugin", string("obfs"))]);
        assert_eq!(
            Plugin::parse(&plain, "example.com").unwrap(),
            Plugin::ObfsHttp {
                host: DEFAULT_SIMPLE_OBFS_HTTP_HOST.to_string(),
                uri: "/".to_string(),
                method: "GET".to_string(),
            }
        );

        let tls = options(&[
            ("plugin", string("simple-obfs")),
            ("plugin-opts", object(&[("mode", string("tls"))])),
        ]);
        assert_eq!(
            Plugin::parse(&tls, "example.com").unwrap(),
            Plugin::ObfsTls {
                host: DEFAULT_SIMPLE_OBFS_TLS_HOST.to_string(),
            }
        );

        let detailed = options(&[
            ("plugin", string("obfs-local")),
            (
                "plugin-opts",
                object(&[
                    ("mode", string("HTTP")),
                    ("host", string("cdn.example")),
                    ("uri", string("/ws")),
                    ("method", string("POST")),
                ]),
            ),
        ]);
        assert_eq!(
            Plugin::parse(&detailed, "example.com").unwrap(),
            Plugin::ObfsHttp {
                host: "cdn.example".to_string(),
                uri: "/ws".to_string(),
                method: "POST".to_string(),
            }
        );

        let bad = options(&[
            ("plugin", string("obfs")),
            ("plugin-opts", object(&[("mode", string("quic"))])),
        ]);
        let err = Plugin::parse(&bad, "example.com").unwrap_err().to_string();
        assert!(err.contains("simple-obfs mode"), "{err}");
    }

    /// A relative URI, a method or host holding CR/LF, and an over-long host
    /// are refused by name at build time: the fabricated head is assembled by
    /// text substitution, and a silent fallback would hide a profile that
    /// cannot work (or, worse, write the injected headers).
    #[test]
    fn plugin_values_that_cannot_sit_in_the_head_are_refused() {
        let cases: &[(&str, Value)] = &[
            ("uri", string("ws")),
            ("uri", string("/a\r\nHost: evil")),
            ("method", string("GET\r\nHost: evil")),
            ("host", string("a b")),
            ("host", string("a\x00b")),
        ];
        for (key, value) in cases {
            let opts = options(&[
                ("plugin", string("obfs")),
                ("plugin-opts", object(&[(key, value.clone())])),
            ]);
            let err = Plugin::parse(&opts, "example.com").unwrap_err().to_string();
            assert!(err.contains("simple-obfs"), "{key}: {err}");
        }

        let too_long = options(&[
            ("plugin", string("obfs")),
            (
                "plugin-opts",
                object(&[("mode", string("tls")), ("host", string(&"a".repeat(300)))]),
            ),
        ]);
        assert!(Plugin::parse(&too_long, "example.com").is_err());
    }

    #[test]
    fn v2ray_plugin_defaults_to_the_node_and_wants_websocket() {
        let plain = options(&[("plugin", string("v2ray-plugin"))]);
        assert_eq!(
            Plugin::parse(&plain, "node.example").unwrap(),
            Plugin::V2rayWs {
                tls: false,
                host: "node.example".to_string(),
                path: "/".to_string(),
                sni: "node.example".to_string(),
                // mux is on by default, like every reference implementation.
                mux: true,
                skip_cert_verify: false,
                headers: HashMap::new(),
            }
        );

        let detailed = options(&[
            ("plugin", string("v2ray-plugin")),
            (
                "plugin-opts",
                object(&[
                    ("mode", string("websocket")),
                    ("tls", Value::Bool(true)),
                    ("host", string("front.example:443")),
                    ("path", string("/ray")),
                ]),
            ),
        ]);
        assert_eq!(
            Plugin::parse(&detailed, "node.example").unwrap(),
            Plugin::V2rayWs {
                tls: true,
                host: "front.example".to_string(),
                path: "/ray".to_string(),
                sni: "front.example".to_string(),
                mux: true,
                skip_cert_verify: false,
                headers: HashMap::new(),
            }
        );

        let bad = options(&[
            ("plugin", string("v2ray-plugin")),
            ("plugin-opts", object(&[("mode", string("quic"))])),
        ]);
        let err = Plugin::parse(&bad, "node.example").unwrap_err().to_string();
        assert!(err.contains("v2ray-plugin mode"), "{err}");

        let relative = options(&[
            ("plugin", string("v2ray-plugin")),
            ("plugin-opts", object(&[("path", string("ray"))])),
        ]);
        let err = Plugin::parse(&relative, "node.example")
            .unwrap_err()
            .to_string();
        assert!(err.contains("path must start"), "{err}");

        let injected = options(&[
            ("plugin", string("v2ray-plugin")),
            (
                "plugin-opts",
                object(&[("path", string("/ray\r\nX-Injected: 1"))]),
            ),
        ]);
        assert!(Plugin::parse(&injected, "node.example").is_err());
    }

    /// The full option set: `mux` off is what a server built with `mux: 0`
    /// needs, `skip-cert-verify` reaches the TLS layer, and `headers` entries
    /// ride the handshake — with mihomo's rule that a `Host` entry names the
    /// TLS server.
    #[test]
    fn v2ray_plugin_reads_its_full_option_set() {
        let opts = options(&[
            ("plugin", string("v2ray-plugin")),
            (
                "plugin-opts",
                object(&[
                    ("tls", Value::Bool(true)),
                    ("host", string("front.example")),
                    ("skip-cert-verify", string("true")),
                    ("mux", string("false")),
                    (
                        "headers",
                        object(&[("Host", string("edge.example")), ("X-Extra", string("1"))]),
                    ),
                ]),
            ),
        ]);
        match Plugin::parse(&opts, "node.example").unwrap() {
            Plugin::V2rayWs {
                tls,
                host,
                mux,
                skip_cert_verify,
                sni,
                headers,
                ..
            } => {
                assert!(tls);
                assert_eq!(host, "front.example");
                assert!(!mux, "`mux: false` must turn the framing off");
                assert!(skip_cert_verify);
                assert_eq!(sni, "edge.example", "a Host header names the TLS server");
                assert_eq!(headers.get("X-Extra").map(String::as_str), Some("1"));
            }
            other => panic!("expected a v2ray-plugin outbound, got {other:?}"),
        }

        // Numeric and SCREAMING spellings are the same flag.
        let off = options(&[
            ("plugin", string("v2ray-plugin")),
            ("plugin-opts", object(&[("mux", string("0"))])),
        ]);
        assert!(matches!(
            Plugin::parse(&off, "node.example").unwrap(),
            Plugin::V2rayWs { mux: false, .. }
        ));
        let on = options(&[
            ("plugin", string("v2ray-plugin")),
            (
                "plugin-opts",
                object(&[("tls", string("TRUE")), ("mux", string("1"))]),
            ),
        ]);
        assert!(matches!(
            Plugin::parse(&on, "node.example").unwrap(),
            Plugin::V2rayWs {
                mux: true,
                tls: true,
                ..
            }
        ));
    }

    /// `v2ray-http-upgrade` is a different wire end to end; a node asking for
    /// it is refused by name instead of being dialled as a WebSocket.
    #[test]
    fn v2ray_plugin_refuses_the_http_upgrade_flavour() {
        let opts = options(&[
            ("plugin", string("v2ray-plugin")),
            (
                "plugin-opts",
                object(&[("v2ray-http-upgrade", Value::Bool(true))]),
            ),
        ]);
        let err = Plugin::parse(&opts, "node.example")
            .unwrap_err()
            .to_string();
        assert!(err.contains("v2ray-http-upgrade"), "{err}");
    }

    #[cfg(feature = "shadowtls")]
    #[test]
    fn shadow_tls_checks_its_host_password_and_version() {
        use super::super::shadowtls::ShadowTlsVersion;
        let ok = options(&[
            ("plugin", string("shadow-tls")),
            (
                "plugin-opts",
                object(&[
                    ("host", string("www.bing.com")),
                    ("password", string("s3cret")),
                    ("version", string("3")),
                ]),
            ),
        ]);
        assert_eq!(
            Plugin::parse(&ok, "node.example").unwrap(),
            Plugin::ShadowTls {
                host: "www.bing.com".to_string(),
                password: "s3cret".to_string(),
                version: ShadowTlsVersion::V3,
            }
        );

        let missing = options(&[("plugin", string("shadow-tls"))]);
        assert!(Plugin::parse(&missing, "node.example").is_err());

        let v2 = options(&[
            ("plugin", string("shadow-tls")),
            (
                "plugin-opts",
                object(&[
                    ("host", string("a.example")),
                    ("password", string("x")),
                    ("version", string("2")),
                ]),
            ),
        ]);
        assert!(matches!(
            Plugin::parse(&v2, "node.example"),
            Ok(Plugin::ShadowTls {
                version: ShadowTlsVersion::V2,
                ..
            })
        ));
    }

    #[test]
    fn an_unknown_plugin_is_refused_by_name() {
        let unknown = options(&[("plugin", string("kcptun"))]);
        let err = Plugin::parse(&unknown, "example.com")
            .unwrap_err()
            .to_string();
        assert!(err.contains("kcptun"), "{err}");
        assert!(err.contains("not implemented"), "{err}");
    }
}
