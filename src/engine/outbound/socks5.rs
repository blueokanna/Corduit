use super::{UdpReplySink, stream_udp, udp_sessions::UdpSessions, uot};
use crate::common::stream::BoxStream;
use crate::common::stream::handshake::{Handshake, cancel_handshake};
use crate::engine::config::OutboundConfig;
use crate::engine::error::{Error, Result};
use crate::engine::outbound::{OutboundProxy, TargetAddr};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

mod udp;

/// Preserve a peer's RFC 1928 status across the shared TCP relay. Unknown
/// status values are reported as general failure to downstream clients.
#[derive(Debug, thiserror::Error)]
#[error("SOCKS5 request failed: {message}")]
pub struct Socks5Failure {
    status: u8,
    message: &'static str,
}

impl Socks5Failure {
    /// RFC 1928 REP, with unassigned values mapped to general failure.
    pub fn status(&self) -> u8 {
        self.status
    }

    /// Extract a peer's refusal without relying on error text or OS mappings.
    pub fn from_error(error: &Error) -> Option<&Self> {
        error.io_cause()?.get_ref()?.downcast_ref()
    }
}

/// SOCKS5 outbound proxy
pub struct Socks5Outbound {
    config: OutboundConfig,
    server: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    datagrams: Option<Datagrams>,
}

enum Datagrams {
    Native(UdpSessions<udp::Session>),
    Stream(Box<uot::Client>),
}

impl super::StreamHandshake for Socks5Outbound {
    fn tunnel_over(
        &self,
        mut stream: BoxStream,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        self.connect_over(
            &mut Handshake {
                io: &mut *stream,
                end,
            },
            target,
        )?;
        Ok(stream)
    }
}

impl OutboundProxy for Socks5Outbound {
    fn accepts_udp_domain(&self, _: bool) -> bool {
        self.supports_udp()
    }

    fn supports_udp(&self) -> bool {
        self.datagrams.is_some()
    }

    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        match &self.datagrams {
            Some(Datagrams::Native(_)) => self.exchange_udp(target, data),
            Some(Datagrams::Stream(client)) => {
                client.exchange(target, data, |wire, end| self.connect_uot(wire, end))
            }
            None => Err(Error::config("SOCKS5 UDP disabled")),
        }
    }

    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        match &self.datagrams {
            Some(Datagrams::Native(sessions)) => self.submit_udp(sessions, target, data, sink),
            Some(Datagrams::Stream(client)) => {
                client.submit(target, data, sink, |wire, end| self.connect_uot(wire, end))
            }
            None => Err(Error::config("SOCKS5 UDP disabled")),
        }
    }

    fn tcp_hop(&self) -> Option<super::TcpHop<'_>> {
        Some(super::TcpHop::Socks5(self))
    }

    fn connect(&self) -> Result<()> {
        self.connect_proxy().map(drop)
    }

    fn disconnect(&self) -> Result<()> {
        match &self.datagrams {
            Some(Datagrams::Native(sessions)) => sessions.disconnect(),
            Some(Datagrams::Stream(client)) => client.disconnect(),
            None => (),
        }
        Ok(())
    }

    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn server_addr(&self) -> Option<(String, u16)> {
        Some((self.server.clone(), self.port))
    }

    fn test_http_latency(&self, test_url: &str, timeout: Duration) -> Result<Duration> {
        let probe = crate::common::http_probe::HttpProbe::new(test_url, timeout)?;
        let tcp = crate::common::socket::connect_host(&self.server, self.port, probe.remaining()?)?;
        let mut transport = probe.transport(&tcp);
        self.connect_over(
            &mut transport,
            &TargetAddr::Domain(probe.url.host.clone(), probe.url.port),
        )?;
        probe.finish(&tcp)
    }

    fn tcp_dialer(&self) -> Option<&dyn super::TcpDialer> {
        Some(self)
    }
}

impl super::TcpDialer for Socks5Outbound {
    fn dial_tcp(
        &self,
        cancel: &crate::common::CancellationToken,
        target: &TargetAddr,
    ) -> Result<BoxStream> {
        super::tcp::check_cancelled(cancel)?;
        let mut outbound = self.connect_proxy()?;
        let _guard = cancel_handshake(&outbound, cancel)?;
        super::tcp::check_cancelled(cancel)?;
        let mut handshake = Handshake {
            io: &mut outbound,
            end: Instant::now() + Duration::from_secs(60),
        };
        self.connect_over(&mut handshake, target)?;
        outbound.set_read_timeout(None)?;
        outbound.set_write_timeout(None)?;
        tracing::debug!("SOCKS5: tunnel established to {}", target);
        Ok(Box::new(outbound))
    }
}

impl Socks5Outbound {
    pub(super) fn uot_version(&self) -> Option<crate::engine::config::proxy_options::UotVersion> {
        match self.datagrams.as_ref()? {
            Datagrams::Stream(client) => client.version(),
            Datagrams::Native(_) => None,
        }
    }

    fn connect_proxy(&self) -> Result<std::net::TcpStream> {
        crate::common::socket::connect_host(&self.server, self.port, Duration::from_secs(30))
            .map_err(Error::from)
    }

    fn connect_uot(&self, target: &TargetAddr, end: Instant) -> Result<BoxStream> {
        let mut stream = crate::common::socket::connect_host(
            &self.server,
            self.port,
            stream_udp::remaining(end)?,
        )?;
        self.connect_over(
            &mut Handshake {
                io: &mut stream,
                end,
            },
            target,
        )?;
        Ok(Box::new(stream))
    }

    pub(super) fn connect_over<S: Read + Write>(
        &self,
        stream: &mut S,
        target: &TargetAddr,
    ) -> Result<()> {
        self.perform_handshake(stream)?;
        self.send_connect_request_target(stream, target)?;
        self.read_connect_response(stream).map(|_| ())
    }

    pub fn new(config: OutboundConfig) -> Result<Self> {
        use crate::engine::config::proxy_options::Socks5Options;
        let Socks5Options {
            server,
            port,
            username,
            password,
            udp,
            uot,
        } = Socks5Options::parse(&config)?;
        let datagrams = udp.then(|| match uot {
            Some(version) => Datagrams::Stream(Box::new(uot::Client::new(version))),
            None => Datagrams::Native(UdpSessions::new()),
        });
        Ok(Self {
            datagrams,
            config,
            server,
            port,
            username,
            password,
        })
    }

    fn perform_handshake<S: Read + Write>(&self, stream: &mut S) -> Result<()> {
        // Explicit credentials must not silently downgrade to no authentication.
        let method = if self.username.is_some() { 2 } else { 0 };
        stream.write_all(&[5, 1, method])?;

        // Read response
        let mut response = [0u8; 2];
        stream.read_exact(&mut response)?;

        if response[0] != 0x05 {
            return Err(Error::protocol("Invalid SOCKS5 version in response"));
        }

        if response[1] != method {
            return Err(Error::auth(
                "SOCKS5 server did not accept the offered authentication method",
            ));
        }
        match (&self.username, &self.password) {
            (Some(user), Some(pass)) => self.perform_auth(stream, user, pass),
            (None, None) => Ok(()),
            _ => Err(Error::config("Incomplete SOCKS5 credentials")),
        }
    }

    fn perform_auth<S: Read + Write>(
        &self,
        stream: &mut S,
        username: &str,
        password: &str,
    ) -> Result<()> {
        if !(1..=255).contains(&username.len()) || !(1..=255).contains(&password.len()) {
            return Err(Error::config(
                "SOCKS5 username/password must be 1..=255 bytes (RFC 1929)",
            ));
        }

        let mut auth = Vec::with_capacity(3 + username.len() + password.len());
        auth.push(0x01);
        auth.push(username.len() as u8);
        auth.extend_from_slice(username.as_bytes());
        auth.push(password.len() as u8);
        auth.extend_from_slice(password.as_bytes());

        let sent = stream.write_all(&auth);
        auth.fill(0);
        sent?;

        let mut response = [0u8; 2];
        stream.read_exact(&mut response)?;

        if response[0] != 0x01 || response[1] != 0x00 {
            return Err(Error::auth("SOCKS5 authentication failed"));
        }

        Ok(())
    }

    fn send_connect_request_target<S: Read + Write>(
        &self,
        stream: &mut S,
        target: &TargetAddr,
    ) -> Result<()> {
        if let TargetAddr::Domain(domain, _) = target
            && (domain.is_empty()
                || domain.len() > u8::MAX as usize
                || domain.bytes().any(|b| b <= b' ' || b == 0x7f))
        {
            return Err(Error::config("Invalid SOCKS5 target domain"));
        }
        let address = crate::protocol::address::AddressRef::from(target);
        let mut request = Vec::with_capacity(3 + address.serialized_len());
        request.extend_from_slice(&[5, 1, 0]);
        address
            .write_to_vec(&mut request)
            .map_err(|_| Error::config("Invalid SOCKS5 target address"))?;
        stream.write_all(&request)?;
        Ok(())
    }

    fn read_connect_response<S: Read>(&self, stream: &mut S) -> Result<TargetAddr> {
        let mut header = [0u8; 4];
        stream.read_exact(&mut header)?;

        if header[0] != 0x05 {
            return Err(Error::protocol("Invalid SOCKS5 version in response"));
        }

        if header[2] != 0 {
            return Err(Error::protocol("Invalid SOCKS5 reserved byte"));
        }
        let status = header[1];
        if status != 0x00 {
            let error_msg = match status {
                0x01 => "General SOCKS server failure",
                0x02 => "Connection not allowed by ruleset",
                0x03 => "Network unreachable",
                0x04 => "Host unreachable",
                0x05 => "Connection refused",
                0x06 => "TTL expired",
                0x07 => "Command not supported",
                0x08 => "Address type not supported",
                _ => "Unknown error",
            };
            use std::io::ErrorKind;
            let kind = match status {
                2 => ErrorKind::PermissionDenied,
                3 => ErrorKind::NetworkUnreachable,
                4 => ErrorKind::HostUnreachable,
                5 => ErrorKind::ConnectionRefused,
                6 => ErrorKind::TimedOut,
                _ => ErrorKind::Other,
            };
            let failure = Socks5Failure {
                status: if status <= 8 { status } else { 1 },
                message: error_msg,
            };
            return Err(std::io::Error::new(kind, failure).into());
        }

        Self::read_address(header[3], stream)
    }

    fn read_address(kind: u8, stream: &mut impl Read) -> Result<TargetAddr> {
        fn read<const N: usize>(stream: &mut impl Read) -> Result<[u8; N]> {
            let mut bytes = [0; N];
            stream.read_exact(&mut bytes)?;
            Ok(bytes)
        }
        let ip = match kind {
            1 => IpAddr::from(read::<4>(stream)?),
            4 => IpAddr::from(read::<16>(stream)?),
            3 => {
                let [len] = read(stream)?;
                let mut name = vec![0; len as usize];
                stream.read_exact(&mut name)?;
                if name.is_empty() || name.iter().any(|&b| b <= b' ' || b == 127) {
                    return Err(Error::protocol("Invalid SOCKS5 address"));
                }
                let name = String::from_utf8(name)
                    .map_err(|_| Error::protocol("Invalid SOCKS5 domain"))?;
                return Ok(TargetAddr::Domain(name, u16::from_be_bytes(read(stream)?)));
            }
            _ => return Err(Error::protocol("Unsupported SOCKS5 address type")),
        };
        Ok(TargetAddr::Ip(
            (ip, u16::from_be_bytes(read(stream)?)).into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn config() -> OutboundConfig {
        OutboundConfig {
            tag: "socks-test".into(),
            outbound_type: crate::engine::config::OutboundType::Socks5,
            server: Some("127.0.0.1".into()),
            port: Some(1080),
            options: Default::default(),
        }
    }
    #[test]
    fn structured_refusals_survive_an_outer_network_context() {
        let outbound = Socks5Outbound::new(config()).unwrap();
        for status in [1, 2, 3, 4, 5, 6, 7, 8, 99] {
            let mut peer = Cursor::new([5, status, 0, 1, 0, 0, 0, 0, 0, 0]);
            let refusal = outbound.read_connect_response(&mut peer).unwrap_err();
            let wrapped = Error::network_with_source("upstream proxy", refusal);
            let details = Socks5Failure::from_error(&wrapped).unwrap();
            assert_eq!(details.status(), if status <= 8 { status } else { 1 });
        }
        assert!(Socks5Failure::from_error(&std::io::Error::other("failed").into()).is_none());
    }

    struct Wire {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl Wire {
        fn new(input: &[u8]) -> Self {
            Self {
                input: Cursor::new(input.to_vec()),
                output: Vec::new(),
            }
        }
    }
    impl Read for Wire {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(b)
        }
    }
    impl Write for Wire {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.output.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn refuses_authentication_downgrade_and_wrong_auth_version() {
        let mut cfg = config();
        cfg.options
            .insert("username".into(), nextjson::Value::String("u".into()));
        cfg.options
            .insert("password".into(), nextjson::Value::String("p".into()));
        let proxy = Socks5Outbound::new(cfg).unwrap();
        let mut downgrade = Wire::new(&[5, 0]);
        assert!(matches!(
            proxy.perform_handshake(&mut downgrade),
            Err(Error::Auth { .. })
        ));
        assert_eq!(downgrade.output, [5, 1, 2]);
        let mut wrong_version = Wire::new(&[5, 2, 5, 0]);
        assert!(matches!(
            proxy.perform_handshake(&mut wrong_version),
            Err(Error::Auth { .. })
        ));
        for reply in [&[5, 0xff][..], &[5, 2, 1, 1]] {
            assert!(matches!(
                proxy.perform_handshake(&mut Wire::new(reply)),
                Err(Error::Auth { username: None, .. })
            ));
        }
        let mut valid = Wire::new(&[5, 2, 1, 0]);
        assert!(proxy.perform_handshake(&mut valid).is_ok());
    }

    #[test]
    fn rejects_incomplete_and_oversized_credentials_before_connect() {
        for (user, pass) in [
            (Some("u".to_string()), None),
            (None, Some("p".to_string())),
            (Some("".to_string()), Some("p".to_string())),
            (Some("u".repeat(256)), Some("p".to_string())),
        ] {
            let mut cfg = config();
            if let Some(user) = user {
                cfg.options
                    .insert("username".into(), nextjson::Value::String(user));
            }
            if let Some(pass) = pass {
                cfg.options
                    .insert("password".into(), nextjson::Value::String(pass));
            }
            assert!(Socks5Outbound::new(cfg).is_err());
        }
    }

    #[test]
    fn rejects_invalid_target_without_writing_a_truncated_length() {
        let proxy = Socks5Outbound::new(config()).unwrap();
        for domain in ["".to_string(), "a".repeat(256), "bad\nhost".to_string()] {
            let mut wire = Wire::new(&[]);
            assert!(
                proxy
                    .send_connect_request_target(&mut wire, &TargetAddr::Domain(domain, 443))
                    .is_err()
            );
            assert!(wire.output.is_empty());
        }
        let mut wire = Wire::new(&[]);
        assert!(
            proxy
                .send_connect_request_target(&mut wire, &TargetAddr::Domain("a".repeat(255), 443))
                .is_ok()
        );
        assert_eq!(wire.output[4], 255);
        assert_eq!(wire.output.len(), 262);
    }

    #[test]
    fn rejects_reserved_byte_and_empty_bound_domain() {
        let proxy = Socks5Outbound::new(config()).unwrap();
        for response in [&[5, 0, 1, 1][..], &[5, 0, 0, 3, 0][..], &[4, 0, 0, 1][..]] {
            assert!(
                proxy
                    .read_connect_response(&mut Cursor::new(response))
                    .is_err()
            );
        }
        assert!(
            proxy
                .read_connect_response(&mut Cursor::new([5, 0, 0, 1, 127, 0, 0, 1, 0, 80]))
                .is_ok()
        );
    }
}
