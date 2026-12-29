mod udp;
use super::udp_sessions::{ServerPreference, UdpSessions};
use crate::common::stream::BoxStream;
use crate::common::stream::handshake::{Handshake, left};
use crate::engine::config::OutboundConfig;
use crate::engine::config::shadowsocks_options::{Credentials, Plugin, ShadowsocksOptions};
use crate::engine::error::{Error, Result};
use crate::engine::outbound::{OutboundProxy, TargetAddr, UdpReplySink};
use crate::protocol::salts::SaltHistory;
use crate::protocol::shadowsocks::{
    AeadCipher, CipherSpec, ShadowsocksStream, append_chunk, derive_subkey_for_cipher, sip022,
};
#[cfg(test)]
use crate::protocol::shadowsocks::{
    CipherType, decrypt_udp_payload, encrypt_udp_payload, evp_bytes_to_key,
};
#[cfg(test)]
use std::collections::HashMap;
use std::io::Write;
#[cfg(test)]
use std::io::{ErrorKind, Read};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone)]
pub(super) struct Legacy {
    password: Arc<str>,
    cipher: CipherSpec,
    salts: Arc<SaltHistory>,
}

pub(super) enum Method {
    Aead2017(Legacy),
    Aead2022(Arc<sip022::Keys>),
}

/// Shadowsocks outbound proxy
pub struct ShadowsocksOutbound {
    tag: String,
    relay_compatible: bool,
    server: String,
    port: u16,
    method: Method,
    udp_enabled: bool,
    uot: Option<super::uot::Client>,
    /// The SIP003 plugin shaping this node's stream, if the profile names one.
    plugin: Plugin,
    udp_sessions: UdpSessions<udp::Session>,
    udp_server: ServerPreference,
}

impl OutboundProxy for ShadowsocksOutbound {
    fn tcp_hop(&self) -> Option<super::TcpHop<'_>> {
        self.relay_compatible
            .then_some(super::TcpHop::Shadowsocks(self))
    }

    fn connect(&self) -> Result<()> {
        let _stream =
            crate::common::socket::connect_host(&self.server, self.port, Duration::from_secs(30))
                .map_err(|e| Error::network_io("Failed to connect to Shadowsocks server", e))?;
        tracing::info!(
            "Shadowsocks outbound '{}' connected to {}:{}",
            self.tag,
            self.server,
            self.port
        );
        Ok(())
    }

    fn disconnect(&self) -> Result<()> {
        self.udp_server.clear();
        self.udp_sessions.disconnect();
        if let Some(client) = &self.uot {
            client.disconnect();
        }
        Ok(())
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn server_addr(&self) -> Option<(String, u16)> {
        Some((self.server.clone(), self.port))
    }

    fn accepts_udp_domain(&self, _: bool) -> bool {
        self.supports_udp()
    }

    fn supports_udp(&self) -> bool {
        self.udp_enabled
    }

    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        self.relay_udp(target, data)
    }

    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        if let Some(client) = &self.uot {
            return client.submit(target, data, sink, |magic, end| self.open_uot(magic, end));
        }
        if !self.udp_enabled {
            return Err(Error::config(
                "UDP relay is not enabled for this Shadowsocks proxy",
            ));
        }
        self.submit_native(target, data, sink)
    }

    fn test_http_latency(
        &self,
        test_url: &str,
        timeout: std::time::Duration,
    ) -> Result<std::time::Duration> {
        let probe = crate::common::http_probe::HttpProbe::new(test_url, timeout)?;
        let target = TargetAddr::from(&probe);
        let transport = self.connect_transport(probe.remaining()?)?;
        let stream = self
            .method
            .handshake_stream(probe.bound_stream(transport), &target, None)?;
        probe.finish_stream(Box::new(stream))
    }

    fn tcp_dialer(&self) -> Option<&dyn super::TcpDialer> {
        Some(self)
    }
}

impl super::TcpDialer for ShadowsocksOutbound {
    fn dial_tcp(
        &self,
        cancel: &crate::common::CancellationToken,
        target: &TargetAddr,
    ) -> Result<BoxStream> {
        super::tcp::check_cancelled(cancel)?;
        let end = Instant::now() + Duration::from_secs(30);
        let transport = self.connect_transport(left(end)?)?;
        super::tcp::check_cancelled(cancel)?;
        self.method.open_over(transport, target, end)
    }
}

impl super::StreamHandshake for ShadowsocksOutbound {
    fn accepts_target(&self, _: &TargetAddr) -> bool {
        self.relay_compatible
    }

    fn tunnel_over(
        &self,
        transport: BoxStream,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        if !self.relay_compatible {
            return Err(Error::config(
                "Shadowsocks stream cannot bypass a transport plugin",
            ));
        }
        Ok(Box::new(self.method.handshake_stream(
            transport,
            target,
            Some(end),
        )?))
    }
}

impl ShadowsocksOutbound {
    pub(super) fn uot_version(&self) -> Option<crate::engine::config::proxy_options::UotVersion> {
        self.uot.as_ref()?.version()
    }

    fn connect_transport(&self, timeout: Duration) -> Result<BoxStream> {
        let network = crate::common::socket::transport::begin_dial();
        let transport = self.plugin.wrap(&self.server, self.port, timeout)?;
        // A plain dial already armed both timeouts. A plugin can install its
        // own transport while negotiating, so apply them to the final wrapper.
        if !matches!(self.plugin, Plugin::None) {
            transport.set_read_timeout(Some(timeout))?;
            transport.set_write_timeout(Some(timeout))?;
        } else if self.udp_enabled
            && self.uot.is_none()
            && self.server.parse::<std::net::IpAddr>().is_err()
            && let Some(address) = transport.peer_addr()
        {
            self.udp_server.connected(address, network);
        }
        Ok(transport)
    }

    fn open_uot(&self, magic: &TargetAddr, end: Instant) -> Result<BoxStream> {
        let transport = self.connect_transport(left(end)?)?;
        self.method.open_over(transport, magic, end)
    }
}

impl From<Credentials<'_>> for Method {
    fn from(credentials: Credentials<'_>) -> Self {
        match credentials {
            Credentials::Aead2017(cipher, password) => Self::Aead2017(Legacy {
                cipher,
                password: password.into(),
                salts: Arc::default(),
            }),
            Credentials::Aead2022(keys) => Self::Aead2022(keys),
        }
    }
}

impl Method {
    /// Run just the address and stream handshake on the supplied transport.
    pub(super) fn open_over(
        &self,
        transport: BoxStream,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        let stream = self.handshake_stream(transport, target, Some(end))?;
        stream.handshake_end.set(None);
        Ok(Box::new(stream))
    }

    fn handshake_stream(
        &self,
        mut transport: BoxStream,
        target: &TargetAddr,
        deadline: Option<Instant>,
    ) -> Result<ShadowsocksStream> {
        let address = build_ss_address_header(target)?;
        let legacy = match self {
            Method::Aead2022(keys) => return keys.connect(transport, &address, deadline),
            Method::Aead2017(legacy) => legacy,
        };
        let spec = legacy.cipher;
        let mut salt = vec![0; spec.salt_len];
        getrandom::fill(&mut salt)
            .map_err(|e| Error::network(format!("Failed to generate SS salt: {e}")))?;
        legacy.salts.remember(&salt)?;
        let key = derive_subkey_for_cipher(&legacy.password, &salt, &spec)?;
        let mut enc = AeadCipher::new(spec, key);
        let mut hello = salt;
        append_chunk(&mut hello, &mut enc, &address)?;
        if let Some(end) = deadline {
            let mut io = Handshake {
                io: &mut *transport,
                end,
            };
            io.write_all(&hello)?;
            io.flush()?;
        } else {
            crate::common::stream::write_all_checked(&mut *transport, &hello)?;
            transport.flush()?;
        }
        let mut stream = ShadowsocksStream::new(transport, enc, spec, legacy.password.clone());
        stream.verify_peer_salt(legacy.salts.clone());
        stream.handshake_end.set(deadline);
        Ok(stream)
    }
}

impl ShadowsocksOutbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        let opts = ShadowsocksOptions::parse(&config)?;
        if !opts.udp && !config.options.contains_key("udp") {
            tracing::warn!(
                "Shadowsocks outbound '{}': native UDP disabled by stream plugin",
                config.tag
            );
        }
        Ok(Self {
            relay_compatible: ShadowsocksOptions::allows_relay_options(&config),
            server: opts.server.to_owned(),
            port: opts.port,
            method: opts.credentials.into(),
            udp_enabled: opts.udp,
            uot: opts.uot.map(super::uot::Client::new),
            plugin: opts.plugin,
            udp_sessions: UdpSessions::new(),
            udp_server: ServerPreference::default(),
            tag: config.tag,
        })
    }

    /// Build SOCKS5-style address header for Shadowsocks
    #[cfg(test)]
    fn build_address_header(&self, target: &TargetAddr) -> Result<Vec<u8>> {
        build_ss_address_header(target)
    }

    /// Check if UDP relay is enabled
    pub fn is_udp_enabled(&self) -> bool {
        self.udp_enabled
    }

    /// A one-shot exchange over the selected stream or a fresh native socket.
    pub fn relay_udp(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        if let Some(client) = &self.uot {
            return client.exchange(target, data, |magic, end| self.open_uot(magic, end));
        }
        if !self.udp_enabled {
            return Err(Error::config(
                "UDP relay is not enabled for this Shadowsocks proxy",
            ));
        }

        self.exchange_native(target, data)
    }
}

fn build_ss_address_header(target: &TargetAddr) -> Result<Vec<u8>> {
    let mut header = Vec::new();
    crate::protocol::Address::from(target)
        .write_to_vec(&mut header)
        .map_err(|error| Error::protocol(error.to_string()))?;
    Ok(header)
}

#[cfg(test)]
fn parse_address_header(data: &[u8]) -> Result<(TargetAddr, usize)> {
    let (address, size) = crate::protocol::Address::read_from(data)
        .map_err(|error| Error::protocol(error.to_string()))?;
    Ok((address.into(), size))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_transport_keeps_the_dialer_options_before_the_handshake() {
        let (outbound, _listener) = loopback_outbound("aes-128-gcm");
        let timeout = Duration::from_secs(5);
        let stream = outbound.connect_transport(timeout).unwrap();
        let socket = stream.relay_socket().unwrap();
        assert!(socket.nodelay().unwrap());
        assert!(socket2::SockRef::from(socket).keepalive().unwrap());
        assert_eq!(socket.read_timeout().unwrap(), Some(timeout));
        assert_eq!(socket.write_timeout().unwrap(), Some(timeout));
    }

    pub(super) fn loopback_outbound(cipher: &str) -> (ShadowsocksOutbound, std::net::TcpListener) {
        let (config, listener) = loopback_config(cipher);
        (ShadowsocksOutbound::new(config).unwrap(), listener)
    }

    fn loopback_config(cipher: &str) -> (OutboundConfig, std::net::TcpListener) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let config = OutboundConfig {
            tag: "loopback-ss".into(),
            outbound_type: crate::engine::config::OutboundType::Shadowsocks,
            server: Some("127.0.0.1".into()),
            port: Some(listener.local_addr().unwrap().port()),
            options: HashMap::from([
                ("password".into(), "test".into()),
                ("cipher".into(), cipher.into()),
            ]),
        };
        (config, listener)
    }

    fn accept_peer(listener: std::net::TcpListener, cipher: &str) -> ShadowsocksStream {
        accept_target(listener, cipher).0
    }

    fn accept_target(
        listener: std::net::TcpListener,
        cipher: &str,
    ) -> (ShadowsocksStream, TargetAddr) {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let spec = CipherSpec::new(cipher).unwrap();
        let salt = vec![9; spec.salt_len];
        let key = derive_subkey_for_cipher("test", &salt, &spec).unwrap();
        socket.write_all(&salt).unwrap();
        let mut peer = ShadowsocksStream::new(
            Box::new(socket),
            AeadCipher::new(spec, key),
            spec,
            "test".into(),
        );
        let mut address = [0; 259];
        let size = peer.read(&mut address).unwrap();
        let (target, consumed) = parse_address_header(&address[..size]).unwrap();
        assert_eq!(consumed, size);
        (peer, target)
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn shared_shadowsocks_relay_delivers_both_halves_and_tracks_plaintext() {
        use crate::common::listener::Accepted;
        use crate::common::stream::SyncStream;
        use crate::engine::connection_tracker::{ConnectionTracker, TrackedConnection};
        use std::net::{Shutdown, TcpListener, TcpStream};

        let (outbound, upstream) = loopback_outbound("aes-128-gcm");
        let peer = std::thread::spawn(move || {
            let (mut stream, target) = accept_target(upstream, "aes-128-gcm");
            assert_eq!(target, TargetAddr::Domain("stream.test".into(), 443));
            let mut request = Vec::new();
            stream.read_to_end(&mut request).unwrap();
            assert_eq!(request, b"request");
            stream.write_all(b"response").unwrap();
            stream.finish_write().unwrap();
        });

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let accepted = Accepted::for_test(listener.accept().unwrap().0);
        let tracker = Arc::new(ConnectionTracker::new());
        let tracked = tracker.track(TrackedConnection::new(
            "test".into(),
            "loopback-ss".into(),
            "stream.test".into(),
            443,
            "test".into(),
            "tcp".into(),
            String::new(),
            String::new(),
        ));
        super::super::relay_inbound(
            &outbound,
            accepted,
            &TargetAddr::Domain("stream.test".into(), 443),
            tracker.clone(),
            tracked.clone(),
            None,
        )
        .unwrap();
        client.write_all(b"request").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        assert_eq!(response, b"response");
        peer.join().unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while tracker.get(&tracked.id).is_some() {
            assert!(Instant::now() < deadline, "relay did not release tracking");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!((tracked.get_upload(), tracked.get_download()), (7, 8));
    }

    #[test]
    fn uot_reuses_the_ss_stream_and_preserves_remote_dns() {
        for version in [1u64, 2] {
            let (mut config, listener) = loopback_config("aes-128-gcm");
            let native = ShadowsocksOutbound::new(config.clone()).unwrap();
            assert!(native.supports_udp() && native.uot.is_none());
            config.options.insert("udp-over-tcp".into(), true.into());
            if version == 1 {
                config
                    .options
                    .insert("udp-over-tcp-version".into(), version.into());
            }
            let proxy = ShadowsocksOutbound::new(config).unwrap();
            let peer = std::thread::spawn(move || {
                let (mut stream, magic) = accept_target(listener, "aes-128-gcm");
                let host = if version == 1 {
                    "sp.udp-over-tcp.arpa"
                } else {
                    "sp.v2.udp-over-tcp.arpa"
                };
                assert_eq!(magic, TargetAddr::Domain(host.into(), 0));
                let expected: &[u8] = if version == 1 {
                    b"\x02\x0dnever.invalid\x01\xbb\0\x01a\x02\x0dnever.invalid\x01\xbb\0\x01b"
                } else {
                    b"\x01\x03\x0dnever.invalid\x01\xbb\0\x01a\0\x01b"
                };
                let mut request = vec![0; expected.len()];
                stream.read_exact(&mut request).unwrap();
                assert_eq!(request, expected);
                let reply: &[u8] = if version == 1 {
                    b"\0\xc0\0\x02\x05\x01\xbb\0\x01x\0\xc0\0\x02\x05\x01\xbb\0\x01y"
                } else {
                    b"\0\x01x\0\x01y"
                };
                stream.write_all(&reply[..1]).unwrap();
                stream.write_all(&reply[1..]).unwrap();
                stream.flush().unwrap();
            });
            let target = TargetAddr::Domain("never.invalid".into(), 443);
            let (tx, rx) = std::sync::mpsc::channel();
            let sink = UdpReplySink::new(move |target, data| {
                tx.send((target.clone(), data.to_vec())).unwrap()
            });
            proxy.udp_submit(&target, b"a", &sink).unwrap();
            proxy.udp_submit(&target, b"b", &sink).unwrap();
            for byte in b"xy" {
                assert_eq!(
                    rx.recv_timeout(Duration::from_secs(4)).unwrap(),
                    (target.clone(), vec![*byte])
                );
            }
            peer.join().unwrap();
        }
    }

    #[test]
    fn uot_is_explicit_and_requires_a_valid_udp_configuration() {
        let (mut cfg, _listener) = loopback_config("aes-256-gcm");
        cfg.options.insert("plugin".into(), "obfs".into());
        assert!(
            !ShadowsocksOutbound::new(cfg.clone())
                .unwrap()
                .supports_udp()
        );
        cfg.options.insert("udp".into(), true.into());
        assert!(ShadowsocksOutbound::new(cfg.clone()).is_err());
        cfg.options.remove("udp");
        cfg.options
            .insert("udp-over-tcp-version".into(), 1u64.into());
        assert!(ShadowsocksOutbound::new(cfg.clone()).is_err());
        cfg.options.insert("udp".into(), true.into());
        cfg.options.insert("udp-over-tcp".into(), true.into());
        assert!(
            ShadowsocksOutbound::new(cfg.clone())
                .unwrap()
                .supports_udp()
        );
        for invalid in [
            0u64.into(),
            3u64.into(),
            257u64.into(),
            "1".into(),
            true.into(),
        ] {
            cfg.options.insert("udp-over-tcp-version".into(), invalid);
            assert!(ShadowsocksOutbound::new(cfg.clone()).is_err());
        }
        cfg.options.remove("udp-over-tcp-version");
        cfg.options.insert("udp".into(), false.into());
        assert!(ShadowsocksOutbound::new(cfg.clone()).is_err());
        cfg.options.insert("udp-over-tcp".into(), "false".into());
        assert!(ShadowsocksOutbound::new(cfg).is_err());
    }

    #[test]
    fn shadowsocks_entry_carries_connect_and_preserves_the_exit_greeting() {
        use crate::engine::outbound::{HttpOutbound, ProxyRegistry, chain};
        let (entry, listener) = loopback_outbound("aes-256-gcm");
        let exit = HttpOutbound::new(OutboundConfig {
            tag: "exit".into(),
            outbound_type: crate::engine::config::OutboundType::Http,
            server: Some("remote.invalid".into()),
            port: Some(8080),
            options: Default::default(),
        })
        .unwrap();
        let registry = ProxyRegistry::default();
        registry.write().insert("entry".into(), Arc::new(entry));
        registry.write().insert("exit".into(), Arc::new(exit));
        let peer = std::thread::spawn(move || {
            let (mut channel, addr) = accept_target(listener, "aes-256-gcm");
            assert_eq!(addr, TargetAddr::Domain("remote.invalid".into(), 8080));
            let mut buf = [0; 512];
            let n = channel.read(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\nProxy-Connection: keep-alive\r\n\r\n");
            channel
                .write_all(b"HTTP/1.1 200 OK\r\n\r\ngreeting")
                .unwrap();
            channel.read_exact(&mut buf[..4]).unwrap();
            assert_eq!(&buf[..4], b"ping");
            assert_eq!(channel.read(&mut buf).unwrap(), 0);
            channel.write_all(b"pong").unwrap();
        });
        let mut stream = chain::open(
            &registry,
            &["entry".into(), "exit".into()],
            &TargetAddr::Ip("[2001:db8::1]:443".parse().unwrap()),
            Duration::from_secs(3),
        )
        .unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut buf = [0; 8];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"greeting");
        stream.write_all(b"ping").unwrap();
        stream.finish_write().unwrap();
        stream.read_exact(&mut buf[..4]).unwrap();
        assert_eq!(&buf[..4], b"pong");
        peer.join().unwrap();
    }

    #[test]
    fn socks5_over_shadowsocks_stops_at_denial_cancellation_or_deadline() {
        use crate::common::CancellationToken;
        use crate::engine::outbound::{ProxyRegistry, Socks5Outbound, chain};
        #[derive(Clone, Copy, Debug)]
        enum Outcome {
            Denied,
            Cancelled,
            Stalled,
        }
        for outcome in [Outcome::Denied, Outcome::Cancelled, Outcome::Stalled] {
            let (entry, listener) = loopback_outbound("aes-128-gcm");
            let exit = Socks5Outbound::new(OutboundConfig {
                tag: "exit".into(),
                outbound_type: crate::engine::config::OutboundType::Socks5,
                server: Some("remote.invalid".into()),
                port: Some(1080),
                options: HashMap::from([
                    ("username".into(), "user".into()),
                    ("password".into(), "invalid".into()),
                ]),
            })
            .unwrap();
            let registry = ProxyRegistry::default();
            registry.write().insert("entry".into(), Arc::new(entry));
            registry.write().insert("exit".into(), Arc::new(exit));
            let token = CancellationToken::new();
            let cancel = token.clone();
            let peer = std::thread::spawn(move || {
                let (mut channel, addr) = accept_target(listener, "aes-128-gcm");
                assert_eq!(addr, TargetAddr::Domain("remote.invalid".into(), 1080));
                let mut hello = [0; 3];
                channel.read_exact(&mut hello).unwrap();
                assert_eq!(hello, [5, 1, 2]);
                channel.write_all(&[5, 2]).unwrap();
                let mut auth = [0; 14];
                channel.read_exact(&mut auth).unwrap();
                assert_eq!(&auth, b"\x01\x04user\x07invalid");
                let mut response = Vec::new();
                append_chunk(&mut response, &mut channel.enc, &[1, 1]).unwrap();
                // Leave the last byte of the payload tag outstanding.
                let last = response.pop().unwrap();
                channel.inner.write_all(&response).unwrap();
                match outcome {
                    Outcome::Denied => channel.inner.write_all(&[last]).unwrap(),
                    Outcome::Cancelled => cancel.cancel(),
                    Outcome::Stalled => (),
                }
                match channel.read(&mut [0]) {
                    Ok(0) => (),
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
                        ) => {}
                    result => {
                        panic!("{outcome:?}: expected closure without a CONNECT, got {result:?}")
                    }
                }
            });
            let timeout = if matches!(outcome, Outcome::Stalled) {
                Duration::from_millis(650)
            } else {
                Duration::from_secs(8)
            };
            let start = Instant::now();
            let error = chain::open_cancellable(
                &registry,
                &["entry".into(), "exit".into()],
                &TargetAddr::Domain("never.invalid".into(), 443),
                timeout,
                Some(token),
            )
            .err()
            .expect("handshake must fail");
            let elapsed = start.elapsed();
            peer.join().unwrap();
            assert!(elapsed < Duration::from_secs(3), "{outcome:?} {elapsed:?}");
            match outcome {
                Outcome::Denied => {
                    assert!(error.to_string().contains("SOCKS5 authentication failed"))
                }
                Outcome::Stalled => assert!(elapsed >= Duration::from_millis(550)),
                Outcome::Cancelled => (),
            }
        }
    }

    #[test]
    fn expired_chain_deadline_is_disarmed_before_application_data() {
        use crate::common::stream::SyncStream;
        let (mut stream, _) = framed_reader("aes-128-gcm", None, false);
        stream.handshake_end.set(Some(Instant::now()));
        let mut buf = [0; 5];
        assert_eq!(
            stream.read(&mut buf).unwrap_err().kind(),
            ErrorKind::TimedOut
        );
        stream.set_read_timeout(None).unwrap();
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"first");
    }

    #[test]
    fn public_latency_probe_uses_the_selected_cipher_and_checks_http_status() {
        let cipher = "chacha20-ietf-poly1305";
        for status in [204, 503] {
            let (_, listener) = loopback_outbound(cipher);
            let port = listener.local_addr().unwrap().port();
            let worker = std::thread::spawn(move || {
                let (mut peer, target) = accept_target(listener, cipher);
                assert_eq!(target, TargetAddr::Domain("www.gstatic.com".into(), 80));
                let mut request = [0; 2048];
                let len = peer.read(&mut request).unwrap();
                assert!(request[..len].starts_with(b"GET /generate_204 HTTP/1.1\r\n"));
                peer.write_all(b"HTTP/1.").unwrap();
                write!(peer, "1 {status} Test\r\n\r\n").unwrap();
            });
            let result = crate::api::test_shadowsocks_latency(
                "127.0.0.1".into(),
                port,
                "test".into(),
                cipher.into(),
                3000,
            )
            .unwrap();
            worker.join().unwrap();
            assert_eq!(result.success, status == 204);
            assert_eq!(result.latency_ms.is_some(), status == 204);
            if status == 503 {
                assert!(result.error.unwrap().contains("503"));
            }
        }
    }

    #[test]
    fn http_probe_preserves_query_and_reads_status_across_ss_records() {
        for cipher in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
            let (outbound, listener) = loopback_outbound(cipher);
            let worker = std::thread::spawn(move || {
                let mut peer = accept_peer(listener, cipher);
                let mut request = Vec::new();
                let mut byte = [0];
                while !request.ends_with(b"\r\n\r\n") {
                    peer.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                    assert!(request.len() < 4096);
                }
                assert!(request.starts_with(b"GET /probe?x=1 HTTP/1.1\r\n"));
                assert!(String::from_utf8_lossy(&request).contains("Host: example.com:8080\r\n"));
                peer.write_all(b"HT").unwrap();
                peer.write_all(b"TP/1.1 204 No Content\r\n\r\n").unwrap();
            });
            assert!(
                outbound
                    .test_http_latency("http://example.com:8080/probe?x=1", Duration::from_secs(3))
                    .is_ok()
            );
            worker.join().unwrap();
        }
    }

    #[test]
    fn https_probe_sends_tls_inside_shadowsocks_and_rejects_plaintext_peer() {
        let (outbound, listener) = loopback_outbound("aes-128-gcm");
        let worker = std::thread::spawn(move || {
            let mut peer = accept_peer(listener, "aes-128-gcm");
            let mut prefix = [0; 3];
            peer.read_exact(&mut prefix).unwrap();
            assert_eq!(prefix[..2], [0x16, 0x03], "expected TLS ClientHello");
            peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        });
        assert!(
            outbound
                .test_http_latency("https://example.com/probe", Duration::from_secs(3))
                .is_err()
        );
        worker.join().unwrap();
    }

    #[test]
    fn http_probe_rejects_failed_status_and_unsafe_url() {
        let (outbound, listener) = loopback_outbound("aes-128-gcm");
        let worker = std::thread::spawn(move || {
            let mut peer = accept_peer(listener, "aes-128-gcm");
            let mut request = [0; 2048];
            assert!(peer.read(&mut request).unwrap() > 0);
            peer.write_all(b"HTTP/1.1 503 Unavailable\r\n\r\n").unwrap();
        });
        let error = outbound
            .test_http_latency("http://example.com/", Duration::from_secs(3))
            .unwrap_err();
        assert!(error.to_string().contains("503"), "{error}");
        worker.join().unwrap();
        assert!(
            outbound
                .test_http_latency("http://example.com/\r\nInjected:x", Duration::from_secs(3))
                .is_err()
        );
    }

    #[test]
    fn eof_diagnostics_distinguish_missing_response_from_partial_records() {
        for cipher in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
            let spec = CipherSpec::new(cipher).unwrap();
            for (cut, expected) in [
                (0, "no salt received"),
                (1, "salt, received 1"),
                (spec.salt_len + 1, "encrypted length, received 1"),
                (
                    spec.salt_len + 2 + spec.tag_len + 1,
                    "encrypted payload, received 1",
                ),
            ] {
                let (mut reader, _) = framed_reader(cipher, Some(cut), false);
                let error = reader.read(&mut [0; 32]).unwrap_err();
                assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
                assert!(error.to_string().contains(expected), "{cipher}: {error}");
                assert!(reader.read(&mut [0; 32]).is_err());
            }
        }
    }

    #[test]
    fn empty_record_authenticates_payload_and_advances_both_nonces() {
        for cipher in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
            let spec = CipherSpec::new(cipher).unwrap();
            let key = vec![7; spec.key_len];
            let mut enc = AeadCipher::new(spec, key.clone());
            let mut dec = AeadCipher::new(spec, key);
            let mut wire = Vec::new();
            append_chunk(&mut wire, &mut enc, b"").unwrap();
            assert_eq!(wire.len(), 2 + 2 * spec.tag_len, "{cipher}");
            assert_eq!(dec.decrypt(&wire[..2 + spec.tag_len]).unwrap(), [0, 0]);
            assert!(dec.decrypt(&wire[2 + spec.tag_len..]).unwrap().is_empty());
            let next = enc.encrypt(b"next").unwrap();
            assert_eq!(dec.decrypt(&next).unwrap(), b"next");
        }
    }

    struct Fragmented {
        bytes: std::io::Cursor<Vec<u8>>,
        pause: bool,
        fragmented: bool,
    }

    impl Read for Fragmented {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.fragmented {
                self.pause = !self.pause;
                if self.pause {
                    return Err(ErrorKind::TimedOut.into());
                }
                let n = buf.len().min(1);
                self.bytes.read(&mut buf[..n])
            } else {
                self.bytes.read(buf)
            }
        }
    }
    impl Write for Fragmented {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl crate::common::stream::SyncStream for Fragmented {
        fn shutdown(&self, _: std::net::Shutdown) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn framed_reader(
        cipher: &str,
        truncate: Option<usize>,
        fragmented: bool,
    ) -> (ShadowsocksStream, usize) {
        let spec = CipherSpec::new(cipher).unwrap();
        let salt = vec![7; spec.salt_len];
        let key = derive_subkey_for_cipher("test", &salt, &spec).unwrap();
        let mut enc = AeadCipher::new(spec, key.clone());
        let mut wire = salt;
        append_chunk(&mut wire, &mut enc, b"first").unwrap();
        let boundary = wire.len();
        append_chunk(&mut wire, &mut enc, b"second").unwrap();
        if let Some(size) = truncate {
            wire.truncate(size);
        }
        let inner = Fragmented {
            bytes: std::io::Cursor::new(wire),
            pause: false,
            fragmented,
        };
        (
            ShadowsocksStream::new(
                Box::new(inner),
                AeadCipher::new(spec, key),
                spec,
                "test".into(),
            ),
            boundary,
        )
    }

    #[test]
    fn only_authenticated_first_payloads_consume_peer_salts() {
        let history = Arc::new(SaltHistory::default());
        let read = |truncate| {
            let (mut stream, _) = framed_reader("aes-128-gcm", truncate, false);
            stream.verify_peer_salt(history.clone());
            let mut bytes = [0; 5];
            stream.read_exact(&mut bytes).map(|_| bytes)
        };
        assert_eq!(
            read(Some(16 + 18 + 5)).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
        assert_eq!(read(None).unwrap(), *b"first");
        assert_eq!(read(None).unwrap_err().kind(), ErrorKind::InvalidData);
        assert!(history.remember(&[7; 16]).is_err());
    }

    #[test]
    fn nested_writes_emit_complete_records_and_stop_after_a_partial_failure() {
        use crate::common::stream::SyncStream;
        use std::sync::Mutex;
        struct Sink(Arc<Mutex<Vec<usize>>>, Option<usize>);
        impl Read for Sink {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Ok(0)
            }
        }
        impl Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().push(bytes.len());
                if let Some(left) = &mut self.1 {
                    if *left == 0 {
                        return Err(ErrorKind::TimedOut.into());
                    }
                    let n = bytes.len().min(*left);
                    *left -= n;
                    return Ok(n);
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl SyncStream for Sink {
            fn shutdown(&self, _: std::net::Shutdown) -> std::io::Result<()> {
                Ok(())
            }
        }
        for stop in [None, Some(9)] {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let mut io: BoxStream = Box::new(Sink(calls.clone(), stop));
            for layer in 1..=8 {
                let spec = CipherSpec::new("aes-128-gcm").unwrap();
                io = Box::new(ShadowsocksStream::new(
                    io,
                    AeadCipher::new(spec, vec![layer; 16]),
                    spec,
                    "test".into(),
                ));
            }
            let payload = [0x5a; 100];
            if stop.is_some() {
                assert_eq!(io.write(&payload).unwrap_err().kind(), ErrorKind::TimedOut);
                assert_eq!(
                    io.write(&payload).unwrap_err().kind(),
                    ErrorKind::BrokenPipe
                );
                assert_eq!(*calls.lock().unwrap(), [372, 363]);
            } else {
                io.write_all(&payload).unwrap();
                assert_eq!(*calls.lock().unwrap(), [372]);
                calls.lock().unwrap().clear();
                io.write_all(&[0; 0x4000]).unwrap();
                assert_eq!(calls.lock().unwrap().len(), 9);
            }
        }
    }

    #[test]
    fn invalid_record_authentication_never_exposes_data_or_advances_to_another_record() {
        for cipher in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
            for wrong_password in [false, true] {
                let (mut stream, _) = framed_reader(cipher, None, false);
                if wrong_password {
                    stream.change_test_password("wrong");
                } else {
                    let spec = stream.cipher_spec;
                    let mut wire = vec![7; spec.salt_len];
                    let mut enc = AeadCipher::new(
                        spec,
                        derive_subkey_for_cipher("test", &wire, &spec).unwrap(),
                    );
                    append_chunk(&mut wire, &mut enc, b"private").unwrap();
                    *wire.last_mut().unwrap() ^= 1;
                    append_chunk(&mut wire, &mut enc, b"next").unwrap();
                    stream.inner = Box::new(Fragmented {
                        bytes: std::io::Cursor::new(wire),
                        pause: false,
                        fragmented: false,
                    });
                }
                let mut output = [0xaa; 32];
                for _ in 0..2 {
                    assert_eq!(
                        stream.read(&mut output).unwrap_err().kind(),
                        ErrorKind::InvalidData
                    );
                    assert_eq!(output, [0xaa; 32]);
                }
            }
        }
    }

    #[test]
    fn every_framing_byte_survives_read_timeouts() {
        for cipher in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
            let (mut reader, _) = framed_reader(cipher, None, true);
            assert_eq!(reader.read(&mut []).unwrap(), 0);
            let mut received = Vec::new();
            let mut buf = [0; 3];
            for _ in 0..512 {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => received.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == ErrorKind::TimedOut => continue,
                    Err(e) => panic!("{cipher}: {e}"),
                }
            }
            assert_eq!(received, b"firstsecond", "{cipher}");
            assert!(reader.at_eof());
        }
    }

    #[test]
    fn partial_records_are_errors_but_record_boundary_eof_is_clean() {
        let (_, boundary) = framed_reader("aes-128-gcm", None, false);
        for size in 0..boundary {
            if size == 16 {
                continue;
            }
            let (mut reader, _) = framed_reader("aes-128-gcm", Some(size), false);
            assert_eq!(
                reader.read(&mut [0; 32]).unwrap_err().kind(),
                ErrorKind::UnexpectedEof,
                "cut at {size}"
            );
            assert!(reader.read(&mut [0; 32]).is_err());
        }
        let (mut reader, _) = framed_reader("aes-128-gcm", Some(boundary), false);
        let mut data = Vec::new();
        reader.read_to_end(&mut data).unwrap();
        assert_eq!(data, b"first");
    }

    #[test]
    fn test_cipher_spec_aes_256_gcm() {
        let spec = CipherSpec::new("aes-256-gcm").unwrap();
        assert_eq!(spec.key_len, 32);
        assert_eq!(spec.salt_len, 32);
        assert_eq!(spec.tag_len, 16);
        assert_eq!(spec.cipher_type, CipherType::Aes256Gcm);
    }

    #[test]
    fn test_cipher_spec_aes_128_gcm() {
        let spec = CipherSpec::new("aes-128-gcm").unwrap();
        assert_eq!(spec.key_len, 16);
        assert_eq!(spec.salt_len, 16);
        assert_eq!(spec.tag_len, 16);
        assert_eq!(spec.cipher_type, CipherType::Aes128Gcm);
    }

    #[test]
    fn test_cipher_spec_chacha20() {
        let spec = CipherSpec::new("chacha20-ietf-poly1305").unwrap();
        assert_eq!(spec.key_len, 32);
        assert_eq!(spec.salt_len, 32);
        assert_eq!(spec.tag_len, 16);
        assert_eq!(spec.cipher_type, CipherType::Chacha20Poly1305);
    }

    #[test]
    fn legacy_framing_never_accepts_sip022_methods() {
        for name in [
            "2022-blake3-aes-256-gcm",
            "2022-blake3-aes-128-gcm",
            "2022-blake3-chacha20-poly1305",
            "2022-blake3-chacha8-poly1305",
        ] {
            assert!(
                CipherSpec::new(name)
                    .unwrap_err()
                    .to_string()
                    .contains("SIP022")
            );
            let (cfg, _listener) = loopback_config(name);
            assert!(ShadowsocksOutbound::new(cfg).is_err());
        }
    }

    #[test]
    fn test_aead_cipher_encrypt_decrypt_roundtrip() {
        let spec = CipherSpec::new("aes-256-gcm").unwrap();
        let key = vec![0u8; 32];
        let mut enc = AeadCipher::new(spec, key.clone());
        let mut dec = AeadCipher::new(spec, key);

        let plaintext = b"Hello, Shadowsocks!";
        let ciphertext = enc.encrypt(plaintext).unwrap();
        let decrypted = dec.decrypt(&ciphertext).unwrap();

        assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn test_aead_cipher_chacha20_roundtrip() {
        let spec = CipherSpec::new("chacha20-ietf-poly1305").unwrap();
        let key = vec![0u8; 32];
        let mut enc = AeadCipher::new(spec, key.clone());
        let mut dec = AeadCipher::new(spec, key);

        let plaintext = b"Hello, ChaCha20!";
        let ciphertext = enc.encrypt(plaintext).unwrap();
        let decrypted = dec.decrypt(&ciphertext).unwrap();

        assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn test_address_header_ipv4() {
        let config = OutboundConfig {
            tag: "test".to_string(),
            outbound_type: crate::engine::config::OutboundType::Shadowsocks,
            server: Some("127.0.0.1".to_string()),
            port: Some(8388),
            options: {
                let mut opts = std::collections::HashMap::new();
                opts.insert(
                    "password".to_string(),
                    nextjson::Value::String("test".to_string()),
                );
                opts.insert(
                    "cipher".to_string(),
                    nextjson::Value::String("aes-256-gcm".to_string()),
                );
                opts
            },
        };
        let outbound = ShadowsocksOutbound::new(config).unwrap();

        let target = TargetAddr::Ip(std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::new(192, 168, 1, 1),
            443,
        )));
        let header = outbound.build_address_header(&target).unwrap();

        assert_eq!(header[0], 0x01); // IPv4 type
        assert_eq!(&header[1..5], &[192, 168, 1, 1]); // IP address
        assert_eq!(&header[5..7], &[0x01, 0xBB]); // Port 443 in big-endian
    }

    #[test]
    fn test_address_header_domain() {
        let config = OutboundConfig {
            tag: "test".to_string(),
            outbound_type: crate::engine::config::OutboundType::Shadowsocks,
            server: Some("127.0.0.1".to_string()),
            port: Some(8388),
            options: {
                let mut opts = std::collections::HashMap::new();
                opts.insert(
                    "password".to_string(),
                    nextjson::Value::String("test".to_string()),
                );
                opts.insert(
                    "cipher".to_string(),
                    nextjson::Value::String("aes-256-gcm".to_string()),
                );
                opts
            },
        };
        let outbound = ShadowsocksOutbound::new(config).unwrap();

        let target = TargetAddr::Domain("example.com".to_string(), 80);
        let header = outbound.build_address_header(&target).unwrap();

        assert_eq!(header[0], 0x03); // Domain type
        assert_eq!(header[1], 11); // Domain length
        assert_eq!(&header[2..13], b"example.com");
        assert_eq!(&header[13..15], &[0x00, 0x50]); // Port 80 in big-endian
    }

    #[test]
    fn test_parse_address_header_ipv4() {
        let data = [0x01, 192, 168, 1, 1, 0x01, 0xBB]; // IPv4 192.168.1.1:443
        let (target, len) = parse_address_header(&data).unwrap();

        assert_eq!(len, 7);
        match target {
            TargetAddr::Ip(addr) => {
                assert_eq!(addr.ip().to_string(), "192.168.1.1");
                assert_eq!(addr.port(), 443);
            }
            _ => panic!("Expected IP address"),
        }
    }

    #[test]
    fn test_parse_address_header_domain() {
        let mut data = vec![0x03, 11]; // Domain type, length 11
        data.extend_from_slice(b"example.com");
        data.extend_from_slice(&[0x00, 0x50]); // Port 80

        let (target, len) = parse_address_header(&data).unwrap();

        assert_eq!(len, 15);
        match target {
            TargetAddr::Domain(domain, port) => {
                assert_eq!(domain, "example.com");
                assert_eq!(port, 80);
            }
            _ => panic!("Expected domain address"),
        }
    }
}

#[cfg(test)]
mod property_tests {
    use super::*;
    use proptest::prelude::*;

    fn arb_cipher_type() -> impl Strategy<Value = &'static str> {
        prop_oneof![
            Just("aes-256-gcm"),
            Just("aes-128-gcm"),
            Just("chacha20-ietf-poly1305"),
        ]
    }

    fn arb_plaintext() -> impl Strategy<Value = Vec<u8>> {
        prop::collection::vec(any::<u8>(), 1..1024)
    }

    fn arb_key_for_cipher(cipher: &str) -> Vec<u8> {
        let spec = CipherSpec::new(cipher).unwrap();
        vec![0x42u8; spec.key_len]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]

        /// **Feature: rust-codebase-optimization, Property: 加密解密往返**
        /// **Validates: Requirements 5.1**
        /// *For any* plaintext and supported cipher, encrypting then decrypting
        /// should produce the original plaintext.
        #[test]
        fn prop_aead_encrypt_decrypt_roundtrip(
            plaintext in arb_plaintext(),
            cipher in arb_cipher_type(),
        ) {
            let spec = CipherSpec::new(cipher).unwrap();
            let key = arb_key_for_cipher(cipher);

            let mut enc = AeadCipher::new(spec, key.clone());
            let mut dec = AeadCipher::new(spec, key);

            let ciphertext = enc.encrypt(&plaintext).unwrap();
            let decrypted = dec.decrypt(&ciphertext).unwrap();

            prop_assert_eq!(plaintext, decrypted);
        }

        /// **Feature: rust-codebase-optimization, Property: 加密解密往返**
        /// **Validates: Requirements 5.1**
        /// *For any* plaintext, the ciphertext should be longer than plaintext
        /// by exactly the tag length.
        #[test]
        fn prop_ciphertext_length(
            plaintext in arb_plaintext(),
            cipher in arb_cipher_type(),
        ) {
            let spec = CipherSpec::new(cipher).unwrap();
            let key = arb_key_for_cipher(cipher);

            let mut enc = AeadCipher::new(spec, key);
            let ciphertext = enc.encrypt(&plaintext).unwrap();

            prop_assert_eq!(ciphertext.len(), plaintext.len() + spec.tag_len);
        }

        /// **Feature: rust-codebase-optimization, Property: 加密解密往返**
        /// **Validates: Requirements 5.1**
        /// *For any* two different plaintexts with the same key, the ciphertexts
        /// should be different (due to incrementing nonce).
        #[test]
        fn prop_different_plaintexts_different_ciphertexts(
            plaintext1 in arb_plaintext(),
            plaintext2 in arb_plaintext(),
            cipher in arb_cipher_type(),
        ) {
            prop_assume!(plaintext1 != plaintext2);

            let spec = CipherSpec::new(cipher).unwrap();
            let key = arb_key_for_cipher(cipher);

            let mut enc = AeadCipher::new(spec, key);
            let ciphertext1 = enc.encrypt(&plaintext1).unwrap();
            let ciphertext2 = enc.encrypt(&plaintext2).unwrap();

            prop_assert_ne!(ciphertext1, ciphertext2);
        }

        /// **Feature: rust-codebase-optimization, Property: 加密解密往返**
        /// **Validates: Requirements 5.1**
        /// *For any* plaintext encrypted twice with the same key, the ciphertexts
        /// should be different (due to incrementing nonce).
        #[test]
        fn prop_same_plaintext_different_ciphertexts(
            plaintext in arb_plaintext(),
            cipher in arb_cipher_type(),
        ) {
            let spec = CipherSpec::new(cipher).unwrap();
            let key = arb_key_for_cipher(cipher);

            let mut enc = AeadCipher::new(spec, key);
            let ciphertext1 = enc.encrypt(&plaintext).unwrap();
            let ciphertext2 = enc.encrypt(&plaintext).unwrap();

            // Same plaintext encrypted twice should produce different ciphertexts
            // because the nonce increments
            prop_assert_ne!(ciphertext1, ciphertext2);
        }

        /// **Feature: rust-codebase-optimization, Property: UDP加密解密往返**
        /// **Validates: Requirements 5.1, 5.10**
        /// *For any* plaintext and supported cipher, UDP encrypt then decrypt
        /// should produce the original plaintext.
        #[test]
        fn prop_udp_encrypt_decrypt_roundtrip(
            plaintext in arb_plaintext(),
            cipher in arb_cipher_type(),
        ) {
            let spec = CipherSpec::new(cipher).unwrap();
            let key = arb_key_for_cipher(cipher);

            let encrypted = encrypt_udp_payload(&key, &plaintext, &spec).unwrap();
            let decrypted = decrypt_udp_payload(&key, &encrypted, &spec).unwrap();

            prop_assert_eq!(plaintext, decrypted);
        }
    }
}

#[cfg(test)]
mod openssl_interop_vectors {
    use super::*;
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
    // Generated independently with Node/OpenSSL createHash, hkdfSync and
    // createCipheriv, not Corduit crypto. Fixed salts are TEST DATA ONLY.
    #[test]
    fn aead_wire_matches_openssl_for_all_supported_ciphers() {
        let vectors = [
            (
                "aes-128-gcm",
                "5a528d3bcd81e0ad2e21bd9097ee9980",
                "25ba62fd9354f731a8f8a8f15f859491",
                "e4a57f045f2451484ab83272f7d1901c41ea4f6297a67935dcd4347c87c42fb8ead4ee3c6c1a3c1a4aa2e95233199ba89858d25c635c79c4f546520e28108684ba2ceec0467a21d75702f9da8be4acc6e035ed0d0cff43",
            ),
            (
                "aes-256-gcm",
                "5a528d3bcd81e0ad2e21bd9097ee9980363b23a367ca7a38f9d15ba88254c5b5",
                "c12861428702fd4b8ebca894a3f2869573697d48ba14046a10666f341388793f",
                "0bb0a2515a9949182c3161012be5027ea9e4a3ae490e6044204694d1ecc30653b0fbadc8400cdc44ed743c1be9510bdee26a7154ac3af426c3e8060ba92563b5ddac874573cd15fc44514cf671c9f7c080eeb476047d22",
            ),
            (
                "chacha20-ietf-poly1305",
                "5a528d3bcd81e0ad2e21bd9097ee9980363b23a367ca7a38f9d15ba88254c5b5",
                "c12861428702fd4b8ebca894a3f2869573697d48ba14046a10666f341388793f",
                "9cd6448d816ce283af9bebfa1341c7e704b7c10848605643c8bd520c4de45027d2acda110889a8886f9614536fec6aaf2afba0c457f9c803895b0df18ea9802890799d6624ed2c2b7646134e0ab8af59923478bbff8845",
            ),
        ];
        for (method, master, key, wire) in vectors {
            let spec = CipherSpec::new(method).unwrap();
            let salt: Vec<u8> = (0..spec.salt_len as u8).collect();
            assert_eq!(
                hex(&evp_bytes_to_key("interop-password", spec.key_len)),
                master,
                "{method} master key"
            );
            let subkey = derive_subkey_for_cipher("interop-password", &salt, &spec).unwrap();
            assert_eq!(hex(&subkey), key, "{method} subkey");
            let mut cipher = AeadCipher::new(spec, subkey);
            let mut output = Vec::new();
            append_chunk(&mut output, &mut cipher, b"\x03\x0bexample.com\x01\xbb").unwrap();
            append_chunk(&mut output, &mut cipher, b"test").unwrap();
            assert_eq!(
                hex(&output),
                wire,
                "{method} framing and authentication tags"
            );
        }
    }
}
