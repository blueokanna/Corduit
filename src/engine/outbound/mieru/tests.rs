use super::*;
use crate::engine::config::OutboundType;
use nextjson::Value;

fn config() -> OutboundConfig {
    OutboundConfig {
        outbound_type: OutboundType::Mieru,
        tag: "test".into(),
        server: Some("127.0.0.1".into()),
        port: Some(9999),
        options: [
            ("username".to_owned(), Value::String("wire".into())),
            ("password".to_owned(), Value::String("test-only".into())),
        ]
        .into(),
    }
}

#[test]
fn rejects_invalid_options_and_disabled_udp_before_dial() {
    for (name, value) in [
        ("username", Value::String(String::new())),
        ("password", Value::String("a\0b".into())),
        ("protocol", Value::String("udp".into())),
        ("udp", Value::String("yes".into())),
        ("multiplexing", Value::Bool(true)),
    ] {
        let mut cfg = config();
        cfg.options.insert(name.into(), value);
        assert!(MieruOutbound::new(cfg).is_err(), "{name}");
    }
    let mut cfg = config();
    cfg.options.insert("udp".into(), Value::Bool(false));
    let outbound = MieruOutbound::new(cfg).unwrap();
    assert!(!outbound.supports_udp());
    assert!(matches!(
        outbound.relay_udp_packet(&TargetAddr::Domain("host".into(), 53), b""),
        Err(Error::Config { .. })
    ));
}

#[test]
fn socks_reply_consumes_only_the_bound_address() {
    let mut bytes = &b"\x05\0\0\x03\x03dns\0\x35first"[..];
    read_reply(&mut bytes).unwrap();
    assert_eq!(bytes, b"first");
    for mut invalid in [
        &b"\x05\x05\x00"[..],
        &[5, 0, 1],
        &[5, 0, 0, 1, 0],
        &[5, 0, 0, 3, 0, 0, 0],
    ] {
        assert!(read_reply(&mut invalid).is_err());
    }
}
