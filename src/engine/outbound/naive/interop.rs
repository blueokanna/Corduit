//! Optional end-to-end check of all three stream UDP carriers on loopback.

use super::{NaiveOutbound, OutboundConfig, OutboundProxy};
use crate::engine::config::OutboundType;
use crate::engine::outbound::uot::interop::check_associations;
use crate::engine::outbound::{ShadowsocksOutbound, TrojanOutbound, test_peer, test_tls};
use courierust::courierust_crypto::base64;
use std::net::{TcpListener, UdpSocket};

fn launch(ports: [TcpListener; 3]) -> ((test_peer::Peer, tempfile::TempDir), [u16; 3]) {
    let [ss, naive, trojan] = ports.each_ref().map(|l| l.local_addr().unwrap().port());
    let cert = base64::encode(test_tls::CERT);
    let key = base64::encode(include_bytes!(
        "../../../protocol/tls13/testdata/ec_key.der"
    ));
    let tls = format!(
        r#"{{"enabled":true,
        "certificate":["-----BEGIN CERTIFICATE-----\n{cert}\n-----END CERTIFICATE-----\n"],
        "key":["-----BEGIN PRIVATE KEY-----\n{key}\n-----END PRIVATE KEY-----\n"]}}"#
    );
    // Legacy UoT starts with an unspecified destination. An override would
    // rewrite the reply address and would defeat the source-address check.
    let config = format!(
        r#"{{
        "log":{{"level":"info","output":"peer.log"}},
        "inbounds":[
          {{"type":"shadowsocks","listen":"127.0.0.1","listen_port":{ss},"network":"tcp",
            "method":"aes-128-gcm","password":"test"}},
          {{"type":"naive","listen":"127.0.0.1","listen_port":{naive},"network":"tcp",
            "users":[{{"username":"u","password":"test"}}],"tls":{tls}}},
          {{"type":"trojan","listen":"127.0.0.1","listen_port":{trojan},
            "users":[{{"password":"test"}}],"tls":{tls}}}],
        "outbounds":[{{"type":"direct","tag":"echo"}}],
        "route":{{"rules":[{{"network":"udp","ip_cidr":["127.0.0.1/32","::1/128","0.0.0.0/32","::/128"],
          "action":"route","outbound":"echo"}},{{"action":"reject"}}]}}
    }}"#
    );
    drop(ports);
    (test_peer::temporary(config), [ss, naive, trojan])
}

#[test]
#[ignore = "set CORDUIT_SING_BOX to a verified local sing-box with Naive, Shadowsocks and Trojan"]
fn reference_server_stream_udp() {
    let (_peer, [ss, naive, trojan]) = launch(std::array::from_fn(|_| {
        TcpListener::bind("127.0.0.1:0").unwrap()
    }));
    for (kind, port, version) in [
        (OutboundType::Shadowsocks, ss, 1u64),
        (OutboundType::Shadowsocks, ss, 2),
        (OutboundType::Naive, naive, 1),
        (OutboundType::Naive, naive, 2),
        (OutboundType::Trojan, trojan, 0),
    ] {
        let mut cfg = OutboundConfig {
            tag: "loopback".into(),
            outbound_type: kind,
            server: Some("127.0.0.1".into()),
            port: Some(port),
            options: [("password".into(), "test".into())].into(),
        };
        if version != 0 {
            cfg.options.insert("udp-over-tcp".into(), true.into());
            cfg.options
                .insert("udp-over-tcp-version".into(), version.into());
        }
        let proxy: Box<dyn OutboundProxy> = match cfg.outbound_type {
            OutboundType::Shadowsocks => {
                cfg.options.insert("cipher".into(), "aes-128-gcm".into());
                Box::new(ShadowsocksOutbound::new(cfg).unwrap())
            }
            OutboundType::Naive => {
                cfg.options.insert("username".into(), "u".into());
                cfg.options.insert("sni".into(), "localhost".into());
                let mut proxy = NaiveOutbound::new(cfg).unwrap();
                proxy.tls.trust_fixture(test_tls::CERT);
                Box::new(proxy)
            }
            OutboundType::Trojan => {
                cfg.options.insert("sni".into(), "localhost".into());
                cfg.options.insert("skip-cert-verify".into(), true.into());
                Box::new(TrojanOutbound::new(cfg).unwrap())
            }
            _ => unreachable!(),
        };
        for address in ["127.0.0.1:0", "[::1]:0"] {
            check_associations(proxy.as_ref(), &UdpSocket::bind(address).unwrap());
        }
        proxy.disconnect().unwrap();
    }
}
