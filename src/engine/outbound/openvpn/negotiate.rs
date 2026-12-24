//! TLS application messages for key method 2, NCP and TUN address assignment.

use super::config::{MAX_MTU, MIN_MTU, Options, Proto};
use super::control::Channel;
use super::data::{Cipher, DataChannel};
use super::transport::Transport;
use super::{Setup, valid_ip};
use crate::crypto::util::zeroize;
use crate::engine::config::chain_options::connect_ip_unicast;
use crate::engine::error::{Error, Result};
use courierust::courierust_tls::{TlsError, TlsStream};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

type Tls = TlsStream<Channel, Channel>;
const METHOD: &[u8; 5] = &[0, 0, 0, 0, 2];
const MAX_MESSAGE: usize = 16384;
const MAX_PUSH: usize = 65536;

fn field(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&((value.len() + 1) as u16).to_be_bytes());
    out.extend_from_slice(value);
    out.push(0);
}

fn client_key(options: &Options, endpoint: SocketAddr, random: &[u8; 112]) -> Vec<u8> {
    let family = if endpoint.is_ipv4() { "v4" } else { "v6" };
    let (proto, overhead) = match options.proto {
        Proto::Tcp => (format!("TCP{family}_CLIENT"), 51),
        Proto::Udp => (format!("UDP{family}"), 49),
    };
    let occ = format!(
        "V4,dev-type tun,link-mtu {},tun-mtu {},proto {proto},key-method 2,tls-client",
        options.mtu + overhead,
        options.mtu
    );
    let mut message = Vec::with_capacity(1024);
    message.extend_from_slice(METHOD);
    message.extend_from_slice(random);
    field(&mut message, occ.as_bytes());
    if let Some((user, pass)) = &options.credentials {
        field(&mut message, user.as_bytes());
        field(&mut message, pass);
    } else {
        message.extend_from_slice(&[0; 4]);
    }
    field(
        &mut message,
        concat!(
            "IV_VER=Corduit-",
            env!("CARGO_PKG_VERSION"),
            "\nIV_PROTO=2\nIV_NCP=2\nIV_CIPHERS=AES-256-GCM:AES-128-GCM\n"
        )
        .as_bytes(),
    );
    message
}

fn tls_error(err: TlsError) -> Error {
    let message = format!("OpenVPN TLS: {err}");
    match err {
        TlsError::Certificate(_) | TlsError::Alert { .. } => Error::Tls {
            message,
            source: None,
        },
        _ => Error::network(message),
    }
}

fn read_key(tls: &mut Tls, messages: &mut Messages) -> Result<[u8; 64]> {
    let mut buf = Vec::new();
    loop {
        let record = tls.read_record().map_err(tls_error)?;
        if record.is_empty() || buf.len() + record.len() > MAX_MESSAGE {
            return Err(Error::protocol("Invalid OpenVPN server key message"));
        }
        buf.extend_from_slice(&record);
        if buf.starts_with(b"AUTH_FAILED") {
            return Err(Error::auth("OpenVPN authentication failed"));
        }
        if buf.len() < 71 {
            continue;
        }
        if !buf.starts_with(METHOD) {
            return Err(Error::protocol("Expected OpenVPN key method 2"));
        }
        let len = u16::from_be_bytes([buf[69], buf[70]]) as usize;
        if !(2..=512).contains(&len) {
            return Err(Error::protocol("Invalid OpenVPN server options length"));
        }
        if buf.len() < 71 + len {
            continue;
        }
        let options = buf[71..71 + len]
            .strip_suffix(&[0])
            .and_then(|s| std::str::from_utf8(s).ok())
            .ok_or_else(|| Error::protocol("Malformed OpenVPN server options"))?;
        if options.contains('\0')
            || !options.split(',').any(|v| v == "dev-type tun")
            || !options.split(',').any(|v| v == "tls-server")
        {
            return Err(Error::protocol("OpenVPN requires a TLS server in TUN mode"));
        }
        messages.key_fields = 3;
        messages.partial.extend_from_slice(&buf[71 + len..]);
        return Ok(buf[5..69].try_into().unwrap());
    }
}

#[derive(Default)]
struct Messages {
    partial: Vec<u8>,
    key_fields: usize,
}

impl Messages {
    fn skip_key_fields(&mut self) -> Result<bool> {
        while self.key_fields > 0 {
            if self.partial.first().is_some_and(u8::is_ascii_uppercase) {
                self.key_fields = 0;
                break;
            }
            let Some(size) = self.partial.first_chunk::<2>() else {
                return Ok(false);
            };
            let size = usize::from(u16::from_be_bytes(*size));
            if size > MAX_MESSAGE {
                return Err(Error::protocol("OpenVPN key field too large"));
            }
            if self.partial.len() < 2 + size {
                return Ok(false);
            }
            if size != 0 && self.partial[1 + size] != 0 {
                return Err(Error::protocol("Malformed OpenVPN key field"));
            }
            self.partial.drain(..2 + size);
            self.key_fields -= 1;
        }
        Ok(true)
    }

    fn next(&mut self, tls: &mut Tls) -> Result<Option<String>> {
        loop {
            if self.skip_key_fields()?
                && let Some(end) = self.partial.iter().position(|&v| v == 0)
            {
                if end > MAX_MESSAGE {
                    return Err(Error::protocol("OpenVPN control message too long"));
                }
                let mut bytes: Vec<_> = self.partial.drain(..=end).collect();
                bytes.pop();
                if bytes.is_empty() {
                    continue;
                }
                let text = String::from_utf8(bytes)
                    .map_err(|_| Error::protocol("Malformed OpenVPN control message"))?;
                match text.split(',').next() {
                    Some("AUTH_FAILED") => {
                        return Err(Error::auth("OpenVPN authentication failed"));
                    }
                    Some("RESTART" | "HALT" | "EXIT") => {
                        return Err(Error::network("OpenVPN server ended session"));
                    }
                    _ => return Ok(Some(text)),
                }
            }
            if self.partial.len() > MAX_MESSAGE {
                return Err(Error::protocol("OpenVPN unterminated control message"));
            }
            match tls.read_record() {
                Ok(bytes) if bytes.is_empty() => return Err(Error::network("OpenVPN TLS closed")),
                Ok(bytes) => self.partial.extend_from_slice(&bytes),
                Err(TlsError::WouldBlock | TlsError::Timeout) => return Ok(None),
                Err(e) => return Err(tls_error(e)),
            }
        }
    }
}

struct Push {
    local: Ipv4Addr,
    ipv6: Option<Ipv6Addr>,
    cipher: Cipher,
    peer_id: u32,
    mtu: usize,
    ping: Duration,
    restart: Option<Duration>,
}

fn number(value: Option<&str>, max: u32) -> Result<u32> {
    value
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&v| v <= max)
        .ok_or_else(|| Error::protocol("Invalid OpenVPN numeric option"))
}

fn parse_push(text: &str, mut mtu: usize) -> Result<Push> {
    let mut local = None;
    let mut ipv6 = None;
    let mut cipher = None;
    let mut peer_id = None;
    let mut ping = Duration::from_secs(10);
    let mut restart = None;
    let malformed = || Error::protocol("Malformed or conflicting OpenVPN push options");
    for item in text.split(',') {
        let mut args = item.split_ascii_whitespace();
        let Some(name) = args.next() else { continue };
        match name {
            "ifconfig" if local.is_none() => {
                local = args
                    .next()
                    .and_then(|v| v.parse::<Ipv4Addr>().ok())
                    .filter(|&ip| valid_ip(ip));
                if local.is_none()
                    || args
                        .next()
                        .and_then(|v| v.parse::<Ipv4Addr>().ok())
                        .is_none()
                {
                    return Err(malformed());
                }
            }
            "cipher" if cipher.is_none() => {
                cipher = Some(match args.next() {
                    Some("AES-128-GCM") => Cipher::Aes128,
                    Some("AES-256-GCM") => Cipher::Aes256,
                    _ => return Err(Error::protocol("Unsupported OpenVPN data cipher")),
                });
            }
            "peer-id" if peer_id.is_none() => peer_id = Some(number(args.next(), 0xff_ff_fe)?),
            "ifconfig-ipv6" if ipv6.is_none() => {
                let (address, prefix) = args
                    .next()
                    .and_then(|value| value.split_once('/'))
                    .ok_or_else(malformed)?;
                let address: Ipv6Addr = address.parse().map_err(|_| malformed())?;
                let peer: Ipv6Addr = args
                    .next()
                    .and_then(|value| value.parse().ok())
                    .ok_or_else(malformed)?;
                if !connect_ip_unicast(address.into())
                    || peer == address
                    || peer.is_unspecified()
                    || peer.is_multicast()
                    || peer.is_loopback()
                    || peer.to_ipv4_mapped().is_some()
                    || number(Some(prefix), 128)? == 0
                {
                    return Err(malformed());
                }
                ipv6 = Some(address);
            }
            "cipher" | "peer-id" | "ifconfig" | "ifconfig-ipv6" => return Err(malformed()),
            "tun-mtu" => {
                let pushed = number(args.next(), 65535)? as usize;
                if pushed < MIN_MTU {
                    return Err(malformed());
                }
                mtu = mtu.min(pushed).min(MAX_MTU);
            }
            "ping" | "ping-restart" | "ping-exit" => {
                let seconds = number(args.next(), 86400)?;
                if seconds == 0 {
                    return Err(malformed());
                }
                let interval = Duration::from_secs(seconds.into());
                if name == "ping" {
                    ping = interval;
                } else {
                    restart = Some(interval);
                }
            }
            "tun-ipv6" => (),
            "compress" | "comp-lzo" | "fragment" | "key-derivation" | "protocol-flags"
            | "data-ciphers" | "secret" => {
                return Err(Error::protocol("Unsupported OpenVPN data channel option"));
            }
            _ => continue,
        }
        if args.next().is_some() {
            return Err(malformed());
        }
    }
    if ipv6.is_some() && mtu < 1280 {
        return Err(Error::protocol(
            "OpenVPN IPv6 requires an inner MTU of at least 1280",
        ));
    }
    Ok(Push {
        local: local.ok_or_else(|| Error::protocol("OpenVPN did not assign an IPv4 address"))?,
        ipv6,
        cipher: cipher.ok_or_else(|| Error::protocol("OpenVPN did not select a cipher"))?,
        peer_id: peer_id.ok_or_else(|| Error::protocol("OpenVPN requires P_DATA_V2 peer-id"))?,
        mtu,
        ping,
        restart,
    })
}

fn pull(tls: &mut Tls, messages: &mut Messages, mtu: usize) -> Result<Push> {
    tls.write_all(b"PUSH_REQUEST\0").map_err(tls_error)?;
    let mut options = String::new();
    for _ in 0..64 {
        let message = messages
            .next(tls)?
            .ok_or_else(|| Error::network("OpenVPN push interrupted"))?;
        let Some(part) = message.strip_prefix("PUSH_REPLY,") else {
            if message.starts_with("INFO,") || message.starts_with("AUTH_PENDING") {
                continue;
            }
            return Err(Error::protocol("Expected OpenVPN PUSH_REPLY"));
        };
        if options.len() + part.len() > MAX_PUSH {
            return Err(Error::protocol("OpenVPN push too large"));
        }
        if let Some(part) = part.strip_suffix(",push-continuation 2") {
            options.push_str(part);
            options.push(',');
            continue;
        }
        options.push_str(part.strip_suffix(",push-continuation 1").unwrap_or(part));
        return parse_push(&options, mtu);
    }
    Err(Error::protocol("Too many OpenVPN push messages"))
}

pub(super) struct Session {
    pub channel: Channel,
    pub data: DataChannel,
    pub local: Ipv4Addr,
    pub ipv6: Option<Ipv6Addr>,
    pub mtu: usize,
    pub ping: Duration,
    pub restart: Option<Duration>,
    tls: Tls,
    messages: Messages,
}

impl Session {
    pub(super) fn connect(options: &Options, endpoint: SocketAddr, setup: Setup) -> Result<Self> {
        let socket = Transport::connect(options.proto, endpoint, setup.deadline)?;
        let channel = Channel::start(socket, setup, options.protection.clone())?;
        let mut tls = super::config::connector(options)?
            .connect(&options.sni, channel.clone(), channel.clone())
            .map_err(tls_error)?;
        if tls.peer_certificate().is_none() {
            return Err(Error::protocol("Missing OpenVPN server certificate"));
        }
        let mut client = [0; 112];
        getrandom::fill(&mut client)
            .map_err(|_| Error::network("OpenVPN key entropy unavailable"))?;
        let mut message = client_key(options, endpoint, &client);
        let sent = tls.write_all(&message);
        zeroize(&mut message);
        let mut messages = Messages::default();
        let result = (|| {
            sent.map_err(tls_error)?;
            let server = read_key(&mut tls, &mut messages)?;
            let push = pull(&mut tls, &mut messages, options.mtu)?;
            let sessions = channel.activate()?;
            let data = DataChannel::new(&client, &server, &sessions, push.cipher, push.peer_id);
            Ok(Self {
                channel,
                data,
                local: push.local,
                ipv6: push.ipv6,
                mtu: push.mtu,
                ping: push.ping,
                restart: push.restart,
                tls,
                messages,
            })
        })();
        zeroize(&mut client);
        result
    }

    pub(super) fn accepts_packet(&self, packet: &[u8]) -> bool {
        if packet.len() > self.mtu {
            return false;
        }
        match packet.first().map(|byte| byte >> 4) {
            Some(4) if packet.len() >= 20 => {
                packet[16..20] == self.local.octets()
                    && usize::from(u16::from_be_bytes([packet[2], packet[3]])) == packet.len()
            }
            Some(6) if packet.len() >= 40 => {
                self.ipv6.is_some_and(|ip| packet[24..40] == ip.octets())
                    && 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]])) == packet.len()
            }
            _ => false,
        }
    }

    pub(super) fn control_messages(&mut self) -> Result<bool> {
        let mut received = false;
        while let Some(text) = self.messages.next(&mut self.tls)? {
            if text.starts_with("PUSH_REPLY,") || text.starts_with("PUSH_UPDATE,") {
                return Err(Error::protocol("OpenVPN session parameters changed"));
            }
            received = true;
        }
        Ok(received)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_requires_a_unique_usable_address_cipher_and_peer() {
        let base = "ifconfig 10.0.0.8 10.0.0.7,peer-id 0,cipher AES-128-GCM";
        let push = parse_push(&format!("{base},redirect-gateway def1,dhcp-option DNS 1.1.1.1,tun-mtu 1300,ping 5,ping-restart 60"), 1400).unwrap();
        assert_eq!(push.local, Ipv4Addr::new(10, 0, 0, 8));
        assert_eq!(push.mtu, 1300);
        assert_eq!(push.ping, Duration::from_secs(5));
        assert_eq!(push.restart, Some(Duration::from_secs(60)));
        for invalid in [
            "ifconfig 10.0.0.9 10.0.0.7",
            "peer-id 42",
            "cipher AES-256-GCM",
            "compress stub-v2",
            "key-derivation tls-ekm",
            "fragment 1000",
            "ping 0",
            "tun-mtu 1",
        ] {
            assert!(
                parse_push(&format!("{base},{invalid}"), 1400).is_err(),
                "{invalid}"
            );
        }
        for (before, after) in [
            ("10.0.0.8", "127.0.0.1"),
            ("peer-id 0", "peer-id 16777216"),
            ("AES-128-GCM", "AES-128-CBC"),
            ("peer-id 0", ""),
            ("cipher AES-128-GCM", ""),
        ] {
            assert!(parse_push(&base.replace(before, after), 1400).is_err());
        }
    }

    #[test]
    fn push_validates_the_ipv6_assignment_and_mtu() {
        let base = "ifconfig 10.81.0.2 255.255.255.0,peer-id 0,cipher AES-128-GCM";
        let ip = "ifconfig-ipv6 fd81:ab::2/64 fd81:ab::1";
        let dual = format!("{base},{ip},tun-ipv6");
        assert_eq!(
            parse_push(&dual, 1280).unwrap().ipv6,
            Some("fd81:ab::2".parse().unwrap())
        );
        assert!(parse_push(&dual, 1279).is_err());
        assert!(parse_push(&format!("{dual},{ip}"), 1400).is_err());
        for invalid in [
            "::/64 fd81:ab::1",
            "fe80::2/64 fd81:ab::1",
            "fd81:ab::2/129 fd81:ab::1",
            "fd81:ab::2/64 fd81:ab::2",
            "fd81:ab::2/64 ::ffff:192.0.2.1",
            "fd81:ab::2/64",
        ] {
            assert!(
                parse_push(&format!("{base},ifconfig-ipv6 {invalid}"), 1400).is_err(),
                "{invalid}"
            );
        }
    }
}
