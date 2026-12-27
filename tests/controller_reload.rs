#![cfg(feature = "std")]

use corduit::api;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

fn profile(controller: SocketAddr, secret: &str, inbound: SocketAddr) -> String {
    format!(
        r#"{{
        "general":{{"external_controller":"{controller}","secret":"{secret}"}},
        "dns":{{"enable":false}},
        "inbounds":[{{"type":"socks5","tag":"local","listen":"127.0.0.1","port":{}}}],
        "outbounds":[{{"type":"direct","tag":"DIRECT"}}],
        "rules":[{{"type":"match","outbound":"DIRECT"}}]
    }}"#,
        inbound.port()
    )
}

fn connection(address: SocketAddr) -> BufReader<TcpStream> {
    let socket = TcpStream::connect_timeout(&address, Duration::from_secs(2)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    BufReader::new(socket)
}

fn request(
    stream: &mut BufReader<TcpStream>,
    method: &str,
    path: &str,
    secret: &str,
    body: &str,
) -> u16 {
    let mut socket = stream.get_ref();
    write!(
        socket,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nOrigin: https://dashboard.test\r\n"
    )
    .unwrap();
    if !secret.is_empty() {
        write!(socket, "Authorization: Bearer {secret}\r\n").unwrap();
    }
    write!(
        socket,
        "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut line = String::new();
    assert_ne!(stream.read_line(&mut line).unwrap(), 0);
    let status = line.split_whitespace().nth(1).unwrap().parse().unwrap();
    let mut length = 0;
    loop {
        line.clear();
        assert_ne!(stream.read_line(&mut line).unwrap(), 0);
        if line == "\r\n" {
            break;
        }
        let (header, value) = line.split_once(':').unwrap();
        if header.eq_ignore_ascii_case("content-length") {
            length = value.trim().parse().unwrap();
        }
    }
    stream.read_exact(&mut vec![0; length]).unwrap();
    status
}

#[test]
fn rotates_and_rebinds_a_live_controller_and_releases_failed_candidate() {
    struct Stop;
    impl Drop for Stop {
        fn drop(&mut self) {
            let _ = api::stop_proxy();
        }
    }
    let _stop = Stop;
    let dynamic = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let reservation = TcpListener::bind(dynamic).unwrap();
    let inbound = reservation.local_addr().unwrap();
    drop(reservation);
    api::start_proxy_from_yaml(profile(dynamic, "old-key", inbound)).unwrap();
    let old = api::get_external_controller_status()
        .unwrap()
        .addr
        .unwrap()
        .parse()
        .unwrap();
    let mut live = connection(old);
    assert_eq!(request(&mut live, "GET", "/version", "old-key", ""), 200);
    let mode = api::get_proxy_mode().unwrap();
    assert_eq!(
        request(&mut live, "PATCH", "/configs", "", r#"{"mode":"global"}"#),
        401
    );
    assert_eq!(api::get_proxy_mode().unwrap(), mode);

    api::reload_config_from_yaml(profile(dynamic, "rotated-key", inbound)).unwrap();
    assert_eq!(request(&mut live, "GET", "/version", "old-key", ""), 401);
    assert_eq!(
        request(&mut live, "GET", "/version", "rotated-key", ""),
        200
    );

    let busy = TcpListener::bind(dynamic).unwrap();
    assert!(
        api::reload_config_from_yaml(profile(busy.local_addr().unwrap(), "next-key", inbound))
            .is_err()
    );
    assert_eq!(
        request(&mut live, "GET", "/version", "rotated-key", ""),
        200
    );

    let reservation = TcpListener::bind(dynamic).unwrap();
    let new = reservation.local_addr().unwrap();
    drop(reservation);
    assert!(
        api::reload_config_from_yaml(profile(new, "next-key", busy.local_addr().unwrap())).is_err()
    );
    assert!(TcpStream::connect_timeout(&new, Duration::from_millis(250)).is_err());
    assert_eq!(
        request(&mut live, "GET", "/version", "rotated-key", ""),
        200
    );

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("profile.json");
    std::fs::write(&file, profile(new, "next-key", inbound)).unwrap();
    let body = format!(
        r#"{{"path":{}}}"#,
        nextjson::to_string(file.to_str().unwrap()).unwrap()
    );
    assert_eq!(
        request(&mut live, "PUT", "/configs", "rotated-key", &body),
        204
    );
    assert!(TcpStream::connect_timeout(&old, Duration::from_millis(250)).is_err());
    let mut live = connection(new);
    assert_eq!(
        request(&mut live, "GET", "/version", "rotated-key", ""),
        401
    );
    assert_eq!(request(&mut live, "GET", "/version", "next-key", ""), 200);

    api::stop_proxy().unwrap();
    assert!(matches!(live.read(&mut [0]), Ok(0)));
}
