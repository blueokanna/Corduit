use super::*;
use crate::common::listener::ConnectionListener;
use crate::engine::{
    config::{AuthenticationConfig, Config as Profile},
    inbound::{
        auth::InboundAuth,
        http::{HttpProxyHandler, proxy_server_config, serve_proxy_connection},
    },
    outbound::OutboundManager,
    routing::{Router, proxy_mode, tests::ModeGuard},
};
use courierust::courierust_hpack::HeaderField;
use parking_lot::RwLock;
use std::net::{Shutdown, TcpListener};

pub(super) fn fields(method: &str, host: &str) -> HeaderList {
    [
        (":method", method),
        (":scheme", "http"),
        (":authority", host),
        (":path", "/ad"),
        ("proxy-authorization", "Basic dTpw"),
    ]
    .into_iter()
    .map(|(key, value)| {
        HeaderField::new(
            HeaderName::from_lowercase(key),
            HeaderValue::from_bytes(value.as_bytes()).unwrap(),
        )
    })
    .collect()
}

const UPGRADE: &[u8] = b"GET /ad HTTP/1.1\r\nHost: silent.example\r\nProxy-Authorization: Basic dTpw\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";

struct Fixture {
    server: ConnectionListener,
    client: TcpStream,
    router: Arc<Router>,
    closed: std::sync::mpsc::Receiver<std::result::Result<(), String>>,
}

fn fixture() -> Fixture {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let yaml = "rules: ['DOMAIN,silent.example,REJECT-DROP', 'DOMAIN,reply.example,REJECT-NO-DROP', 'MATCH,DIRECT']";
    let config = Arc::new(RwLock::new(Profile::import_yaml(yaml).unwrap().config));
    let router = Arc::new(Router::new_with_providers(config.clone(), vec![]).unwrap());
    let outbounds = Arc::new(OutboundManager::new_with_providers(config, vec![]).unwrap());
    let handler = Arc::new(HttpProxyHandler::new(
        "http".into(),
        router.clone(),
        outbounds,
        Arc::new(crate::engine::inbound::ProxyAccess {
            auth: InboundAuth::new(Some(&[AuthenticationConfig {
                username: "u".into(),
                password: "p".into(),
            }])),
            #[cfg(feature = "tls-mitm")]
            cleartext: None,
            #[cfg(feature = "tls-mitm")]
            tun_inspection: None,
        }),
        addr.port(),
    ));
    let mut server = ConnectionListener::new(listener, addr, 2);
    let (done, closed) = std::sync::mpsc::channel();
    server
        .start_owned("test-h2c", move |accepted| {
            let result = serve_proxy_connection(accepted, &handler, &proxy_server_config());
            let _ = done.send(result);
        })
        .unwrap();
    let client = TcpStream::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    Fixture {
        server,
        client,
        router,
        closed,
    }
}

fn read_switch(client: &mut TcpStream) {
    let mut reply = vec![];
    while !reply.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        std::io::Read::read_exact(client, &mut byte).unwrap();
        reply.push(byte[0]);
        assert!(reply.len() < 1024);
    }
    assert!(reply.starts_with(b"HTTP/1.1 101"));
}

#[test]
fn upgrade_preserves_coalesced_preface_settings_and_ping() {
    let _mode = ModeGuard::pin(proxy_mode::RULE);
    let Fixture {
        mut server,
        mut client,
        router,
        closed,
    } = fixture();
    let mut frames = BytesMut::new();
    Frame::Settings {
        ack: false,
        entries: vec![],
    }
    .encode(&mut frames);
    Frame::Ping {
        ack: false,
        data: *b"coalesce",
    }
    .encode(&mut frames);
    std::io::Write::write_all(
        &mut client,
        &[UPGRADE, CLIENT_PREFACE, &frames[..]].concat(),
    )
    .unwrap();
    read_switch(&mut client);
    let mut settings = false;
    let mut ack = false;
    let mut pong = false;
    for _ in 0..6 {
        let mut header = [0; 9];
        std::io::Read::read_exact(&mut client, &mut header).unwrap();
        let head = frame::decode_header(&header);
        assert!(head.len <= 16_384);
        let mut payload = vec![0; head.len as usize];
        std::io::Read::read_exact(&mut client, &mut payload).unwrap();
        match Frame::parse(head, &payload, 16_384).unwrap() {
            Frame::Settings { ack: false, .. } => settings = true,
            Frame::Settings { ack: true, .. } => {
                assert!(!ack && settings);
                ack = true;
            }
            Frame::Ping { ack: true, data } => {
                assert_eq!(data, *b"coalesce");
                pong = true;
            }
            Frame::WindowUpdate { .. } => (),
            other => panic!("unexpected frame {other:?}"),
        }
        if ack && pong {
            break;
        }
    }
    assert!(settings && ack && pong);
    assert_eq!(router.rule_hits(), [1, 0, 0]);
    server.stop();
    let _ = closed.recv_timeout(Duration::from_secs(2)).unwrap();
}

fn round_trip(upgrade: bool) {
    let _mode = ModeGuard::pin(proxy_mode::RULE);
    let Fixture {
        mut server,
        mut client,
        router,
        closed,
    } = fixture();
    if upgrade {
        std::io::Write::write_all(&mut client, UPGRADE).unwrap();
        read_switch(&mut client);
        // The server must send SETTINGS even when the client waits for it.
        assert_eq!(client.peek(&mut [0]).unwrap(), 1);
    }
    let mut conn = Connection::new(&client, &client, Config::default());
    // The client's first wire frame must be SETTINGS. The codec appends
    // its initial SETTINGS on the first flush, after any prequeued frames.
    conn.flush().unwrap();
    if upgrade {
        conn.register_upgrade_stream().unwrap();
    } else {
        let silent = conn.open_request(Default::default()).unwrap();
        assert_eq!(silent, 1);
        conn.send_headers(silent, &fields("GET", "silent.example"), true)
            .unwrap();
    }
    // Authentication of the 101 or of a sibling stream never transfers.
    for (method, authorized) in [("HEAD", false), ("POST", true), ("HEAD", true)] {
        let id = conn.open_request(Default::default()).unwrap();
        let head = method == "HEAD";
        let mut headers = fields(method, "reply.example");
        if !authorized {
            headers.pop();
        }
        conn.send_headers(id, &headers, head).unwrap();
        if !head {
            conn.send_data(id, Bytes::from_static(b"data"), true)
                .unwrap();
        }
        let end = Instant::now() + Duration::from_secs(3);
        let mut result = vec![];
        let mut status = false;
        let mut done = false;
        while !done {
            assert!(Instant::now() < end, "unrelated stream blocked");
            conn.poll().unwrap();
            while let Some(event) = conn.next_event() {
                match event {
                    Event::Headers {
                        stream_id,
                        headers,
                        end_stream,
                        ..
                    } => {
                        assert_eq!(stream_id, id);
                        assert!(headers.iter().any(|h| h.name.as_str() == ":status"
                            && h.value.as_bytes() == if authorized { b"502" } else { b"407" }));
                        if !authorized {
                            assert!(
                                headers
                                    .iter()
                                    .any(|h| h.name.as_str() == "proxy-authenticate")
                            );
                        }
                        status = true;
                        done = end_stream;
                    }
                    Event::Data {
                        stream_id,
                        data,
                        end_stream,
                    } => {
                        assert_eq!(stream_id, id);
                        result.extend_from_slice(&data);
                        done = end_stream;
                    }
                    Event::StreamClosed { stream_id } => assert_eq!(stream_id, id),
                    Event::Rst { .. } | Event::StreamError { .. } | Event::GoAway { .. } => {
                        panic!("{event:?}")
                    }
                    _ => (),
                }
            }
        }
        assert!(status);
        assert_eq!(
            result,
            if head {
                b"".as_slice()
            } else {
                b"Rejected by policy"
            }
        );
        if !head {
            assert_eq!(conn.open_stream_count(), 1);
            conn.send_rst(1, ErrorCode::Cancel);
        }
    }
    assert_eq!(router.rule_hits(), [1, 2, 0]);

    // A second denied stream remains open while an ordinary response spans
    // several flow-control windows. Then stop with the client still open.
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let authority = origin.local_addr().unwrap().to_string();
    let expected = vec![b'x'; 180_000];
    let worker = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut io, _) = origin.accept().unwrap();
        io.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut request = Vec::new();
        io.read_to_end(&mut request).unwrap();
        assert!(request.starts_with(b"GET /ad HTTP/1.1\r\n"));
        assert!(
            !String::from_utf8_lossy(&request)
                .to_ascii_lowercase()
                .contains("proxy-authorization")
        );
        io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 180000\r\n\r\n")
            .unwrap();
        io.write_all(&expected).unwrap();
        expected
    });
    let mut overflow = 0;
    for _ in 0..=MAX_SILENT {
        overflow = conn.open_request(Default::default()).unwrap();
        conn.send_headers(overflow, &fields("GET", "silent.example"), true)
            .unwrap();
    }
    let mut reset = false;
    let direct = conn.open_request(Default::default()).unwrap();
    conn.send_headers(direct, &fields("GET", &authority), true)
        .unwrap();
    let end = Instant::now() + Duration::from_secs(5);
    let mut result = Vec::new();
    'receive: loop {
        assert!(Instant::now() < end, "direct response blocked");
        conn.poll().unwrap();
        while let Some(event) = conn.next_event() {
            match event {
                Event::Headers { stream_id, .. } => assert_eq!(stream_id, direct),
                Event::Rst {
                    stream_id,
                    error_code: ErrorCode::Cancel,
                } if stream_id == overflow => {
                    assert!(!reset);
                    reset = true;
                }
                Event::Data {
                    stream_id,
                    data,
                    end_stream,
                } => {
                    assert_eq!(stream_id, direct);
                    result.extend_from_slice(&data);
                    if end_stream {
                        break 'receive;
                    }
                }
                Event::Rst { .. } | Event::GoAway { .. } | Event::StreamError { .. } => {
                    panic!("{event:?}")
                }
                _ => (),
            }
        }
    }
    assert_eq!(result, worker.join().unwrap());
    assert!(reset);
    assert_eq!(router.rule_hits(), [MAX_SILENT as u64 + 2, 2, 1]);
    assert_eq!(conn.open_stream_count(), MAX_SILENT);
    server.stop();
    let _ = closed
        .recv_timeout(Duration::from_secs(2))
        .expect("h2 reader still blocked after listener stop");
    let _ = client.shutdown(Shutdown::Both);
    assert_eq!(server.active(), 0);
}

#[test]
fn h2c_silent_rejection_keeps_sibling_streams_live() {
    round_trip(false);
}

#[test]
fn upgraded_stream_one_can_be_silent_and_cancelled() {
    round_trip(true);
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
#[test]
fn proxy_owner_h2_rechecks_rules_between_authenticated_streams() {
    let _mode = ModeGuard::pin(proxy_mode::RULE);
    let exe = std::env::current_exe().unwrap();
    let app = exe.file_name().unwrap().to_str().unwrap();
    for upgraded in [false, true] {
        let Fixture {
            mut server,
            mut client,
            router,
            closed,
        } = fixture();
        if upgraded {
            std::io::Write::write_all(&mut client, b"HEAD /ad HTTP/1.1\r\nHost: reply.example\r\nProxy-Authorization: Basic dTpw\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n").unwrap();
            read_switch(&mut client);
        }
        let mut conn = Connection::new(&client, &client, Config::default());
        conn.flush().unwrap();
        let mut check_head =
            |upgrade| {
                let id = if upgrade {
                    conn.register_upgrade_stream().unwrap();
                    1
                } else {
                    let id = conn.open_request(Default::default()).unwrap();
                    conn.send_headers(id, &fields("HEAD", "reply.example"), true)
                        .unwrap();
                    id
                };
                let end = Instant::now() + Duration::from_secs(3);
                loop {
                    assert!(Instant::now() < end, "no response to HEAD on stream {id}");
                    conn.poll().unwrap();
                    while let Some(event) = conn.next_event() {
                        match event {
                            Event::Headers {
                                stream_id,
                                headers,
                                end_stream,
                                ..
                            } => {
                                assert_eq!(stream_id, id);
                                assert!(end_stream);
                                assert!(headers.iter().any(|h| h.name.as_str() == ":status"
                                    && h.value.as_bytes() == b"502"));
                                return;
                            }
                            Event::Rst { .. }
                            | Event::GoAway { .. }
                            | Event::StreamError { .. }
                            | Event::Data { .. } => panic!("{event:?}"),
                            _ => (),
                        }
                    }
                }
            };
        if upgraded {
            // The 101 only switches protocols. Stream 1 is routed after the
            // client's SETTINGS, so finish it before replacing the rules.
            check_head(true);
            assert_eq!(router.rule_hits(), [0, 1, 0]);
        }
        for predicate in [
            "DOMAIN,other.example".to_owned(),
            format!("PROCESS-NAME,{app}"),
            "DOMAIN,other.example".to_owned(),
        ] {
            let profile = Profile::import_yaml(&format!(
                "rules: ['{predicate},REJECT-NO-DROP', 'MATCH,REJECT-NO-DROP']"
            ))
            .unwrap();
            router.install_rules(router.prepare_reload(&profile.config, vec![]).unwrap());
            for n in 1..=2 {
                check_head(false);
                assert_eq!(
                    router.rule_hits(),
                    if predicate.starts_with("PROCESS") {
                        [n, 0]
                    } else {
                        [0, n]
                    }
                );
            }
        }
        server.stop();
        let _ = closed.recv_timeout(Duration::from_secs(2)).unwrap();
    }
}

#[test]
fn buffered_preface_keeps_the_next_frame_across_every_split() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (socket, _) = listener.accept().unwrap();
    let mut frames = BytesMut::new();
    Frame::Settings {
        ack: false,
        entries: vec![Setting { id: 4, value: 4096 }],
    }
    .encode(&mut frames);
    let settings_end = CLIENT_PREFACE.len() + frames.len();
    Frame::Ping {
        ack: false,
        data: *b"preserve",
    }
    .encode(&mut frames);
    let wire = [CLIENT_PREFACE, &frames[..]].concat();
    let received = Cell::new(Instant::now());
    for split in 0..=wire.len() {
        let deadline = Cell::new(Instant::now() + Duration::from_secs(1));
        let mut input = Input {
            secure: None,
            handshake: Some((None, Vec::new())),
            prefix: std::io::Cursor::new(wire[..split].to_vec()),
            socket: &socket,
            deadline: &deadline,
            received: &received,
            timeout_ms: 0,
        };
        std::io::Write::write_all(&mut peer, &wire[split..]).unwrap();
        let mut result = vec![0; frames.len()];
        fill(&mut input, &mut result).unwrap();
        assert_eq!(result, &frames[..], "split {split}");
        // Once any part of the preface or initial SETTINGS has been
        // consumed, a timeout cannot restart decoding at the next byte.
        if split < settings_end {
            input.handshake = Some((None, Vec::new()));
            input.prefix = std::io::Cursor::new(wire[..split].to_vec());
            deadline.set(Instant::now());
            assert_eq!(
                input.read(&mut result).unwrap_err().kind,
                ErrorKind::Protocol,
                "split {split}"
            );
        }
    }
}

#[test]
fn first_frame_must_be_valid_settings_and_overrides_the_upgrade() {
    use courierust::courierust_io::SliceReader;
    let parse = |frame: Frame| {
        let mut wire = BytesMut::new();
        frame.encode(&mut wire);
        initial_settings(
            &mut SliceReader::new(&wire),
            vec![Setting { id: 4, value: 12 }, Setting { id: 3, value: 9 }],
        )
    };
    assert!(
        parse(Frame::Settings {
            ack: true,
            entries: vec![]
        })
        .is_err()
    );
    assert!(
        parse(Frame::Settings {
            ack: false,
            entries: vec![Setting { id: 2, value: 2 }, Setting { id: 2, value: 1 }]
        })
        .is_err()
    );
    let seed = parse(Frame::Settings {
        ack: false,
        entries: vec![Setting { id: 4, value: 17 }, Setting { id: 4, value: 23 }],
    })
    .unwrap();
    let header = frame::decode_header(seed[..9].try_into().unwrap());
    let Frame::Settings {
        ack: false,
        entries,
    } = Frame::parse(header, &seed[9..], 16384).unwrap()
    else {
        panic!()
    };
    let mut settings = Settings::default();
    settings.apply(&entries).unwrap();
    assert_eq!(settings.initial_window_size, 23);
    assert_eq!(settings.max_concurrent_streams, 9);
}

#[test]
fn secure_scheme_and_conflicting_host_never_reach_the_plaintext_relay() {
    let mut headers = fields("GET", "ok.test");
    headers[1].value = HeaderValue::from_static("https");
    assert!(request(headers, Body::Empty, false).is_err());
    let mut headers = fields("GET", "ok.test");
    headers.push(HeaderField::new(
        HeaderName::from_static("host"),
        HeaderValue::from_static("other.test"),
    ));
    assert!(request(headers, Body::Empty, false).is_err());
}

#[test]
fn inspected_stream_requires_https_one_authority_and_unambiguous_headers() {
    let mut fields = fields("GET", "ok.test");
    assert!(request(fields.clone(), Body::Empty, true).is_err());
    fields[1].value = HeaderValue::from_static("https");
    assert!(request(fields.clone(), Body::Empty, true).is_ok());
    let mut missing = fields.clone();
    missing.remove(2);
    assert!(request(missing, Body::Empty, true).is_err());
    for name in [":protocol", "host"] {
        let mut other = fields.clone();
        other.push(HeaderField::new(
            HeaderName::from_lowercase(name),
            HeaderValue::from_static("elsewhere.test"),
        ));
        assert!(request(other, Body::Empty, true).is_err());
    }
    for _ in 0..2 {
        fields.push(HeaderField::new(
            HeaderName::from_static("host"),
            HeaderValue::from_static("ok.test"),
        ));
    }
    assert!(request(fields, Body::Empty, true).is_err());
}

#[test]
fn request_lengths_describe_the_upload_even_on_head() {
    for secure in [false, true] {
        let build = |method, values: &[&str], data: &'static [u8]| {
            let mut headers = fields(method, "ok.test");
            if secure {
                headers[1].value = HeaderValue::from_static("https");
            }
            for value in values {
                headers.push(HeaderField::new(
                    HeaderName::from_static("content-length"),
                    HeaderValue::from_bytes(value.as_bytes()).unwrap(),
                ));
            }
            request(headers, Body::from(data), secure)
        };
        assert!(build("HEAD", &["0"], b"").is_ok());
        assert!(build("HEAD", &["1"], b"").is_err());
        assert!(build("HEAD", &[], b"a").is_err());
        assert!(build("POST", &[], b"abc").is_ok());
        let req = build("POST", &["003", "3"], b"abc").unwrap();
        let mut values = req.headers.get_all("content-length");
        assert_eq!(values.next().unwrap().as_bytes(), b"3");
        assert!(values.next().is_none());
        for bad in ["", "+3", "-3", "4", "2", "3,3", "18446744073709551616"] {
            assert!(build("POST", &[bad], b"abc").is_err(), "{bad:?}");
            assert!(build("POST", &["3", bad], b"abc").is_err(), "{bad:?}");
        }
    }
}

#[test]
fn inspected_trailers_cannot_override_headers_or_introduce_credentials() {
    let mut fields = fields("POST", "ok.test");
    fields[1].value = HeaderValue::from_static("https");
    let trailer = |name, value: &[u8]| {
        HeaderField::new(
            HeaderName::from_lowercase(name),
            HeaderValue::from_bytes(value).unwrap(),
        )
    };
    let digest = || trailer("content-digest", b"sha-256=:AA==:");
    let incoming =
        |fields, trailers| Incoming::new(request(fields, Body::Empty, true).unwrap(), trailers);
    let checked = incoming(fields.clone(), vec![digest()]).unwrap();
    assert!(!checked.request.headers.contains_key("content-digest"));
    assert_eq!(
        checked.content_digest.unwrap().as_bytes(),
        digest().value.as_bytes()
    );
    for name in [
        "host",
        ":authority",
        "content-length",
        "transfer-encoding",
        "cookie",
        "proxy-authorization",
        "authorization",
        "user-agent",
        "x-late",
    ] {
        assert!(incoming(fields.clone(), vec![trailer(name, b"late")]).is_none());
        assert!(incoming(fields.clone(), vec![trailer(name, b"late"), digest()]).is_none());
    }
    assert!(incoming(fields.clone(), vec![digest(), digest()]).is_none());
    assert!(
        incoming(
            fields.clone(),
            vec![trailer("content-digest", &[b'a'; 257])]
        )
        .is_none()
    );
    fields.push(digest());
    assert!(incoming(fields, vec![digest()]).is_none());
}

#[test]
fn listener_stop_releases_an_idle_h2_connection_without_silent_streams() {
    let Fixture {
        mut server,
        client,
        closed,
        ..
    } = fixture();
    let mut conn = Connection::new(&client, &client, Config::default());
    conn.flush().unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while conn.settings_ack_pending() || !conn.has_events() {
        assert!(Instant::now() < deadline, "no SETTINGS from proxy");
        conn.poll().unwrap();
    }
    assert_eq!(conn.open_stream_count(), 0);
    assert_eq!(server.active(), 1);
    server.stop();
    let _ = closed.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(server.active(), 0);
}

#[test]
fn stopping_a_listener_interrupts_a_blocked_h2_writer() {
    use std::sync::mpsc::{RecvTimeoutError, channel};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut server = ConnectionListener::new(listener, addr, 1);
    let (done, closed) = channel();
    server
        .start_owned("h2-blocked-send", move |accepted| {
            let socket = Arc::new(accepted.stream);
            socket2::SockRef::from(socket.as_ref())
                .set_send_buffer_size(4096)
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let _watch = accepted.slot.watch_socket(&socket).unwrap();
            let wrote = Cell::new(false);
            let mut output = Output {
                secure: None,
                socket: &socket,
                wrote: &wrote,
            };
            let frame = vec![0; 16_384];
            let result = (0..1024).try_for_each(|_| output.write_all(&frame));
            drop(accepted.slot);
            let _ = done.send(result.is_err());
        })
        .unwrap();
    let client = TcpStream::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    // Observe the first send without draining the receive window. Keep the
    // peer open until the registered send is released by listener shutdown.
    assert_eq!(client.peek(&mut [0]).unwrap(), 1);
    assert_eq!(
        closed.recv_timeout(Duration::from_millis(100)),
        Err(RecvTimeoutError::Timeout)
    );
    server.stop();
    assert!(closed.recv_timeout(Duration::from_secs(2)).unwrap());
    assert_eq!(server.active(), 0);
}

#[test]
fn simultaneous_origin_reads_share_one_budget_until_the_last_owner_drops() {
    let mut uploads = Budget::default();
    assert!(uploads.resize(10));
    let mut first = uploads.take(4);
    let mut second = uploads.take(4);
    let gate = std::sync::Barrier::new(2);
    let reserve = |b: &mut Budget| {
        gate.wait();
        b.resize(PROXY_MAX_BODY - 6)
    };
    let (a, b) = std::thread::scope(|scope| {
        let one = scope.spawn(|| reserve(&mut first));
        let two = scope.spawn(|| reserve(&mut second));
        (one.join().unwrap(), two.join().unwrap())
    });
    assert_ne!(a, b);
    assert_eq!(uploads.used.load(Ordering::Relaxed), PROXY_MAX_BODY);
    assert!(!uploads.resize(3));
    let (winner, mut other) = if a { (first, second) } else { (second, first) };
    assert_eq!(other.held, 4);
    drop(winner);
    assert!(other.resize(PROXY_MAX_BODY - 2));
    assert!(!other.resize(usize::MAX));
    drop(other);
    assert_eq!(uploads.used.load(Ordering::Relaxed), 2);
}

#[test]
fn metadata_replies_need_no_data_budget_when_siblings_hold_it_all() {
    let mut sibling = Budget::default();
    assert!(sibling.resize(PROXY_MAX_BODY));
    for (head, status) in [(true, 200), (false, 204), (false, 205), (false, 304)] {
        let mut response = Response::with_status(StatusCode::from_u16(status));
        response.body = Body::from(&b"local"[..]);
        if head {
            response.headers.insert(
                HeaderName::from_static("content-length"),
                HeaderValue::from_static("5"),
            );
        }
        response.trailers = Some(Default::default());
        let reply = Reply::new(1, head, Some(response), sibling.take(0));
        assert_eq!(reply.budget.held, 0);
        let response = reply.response.unwrap().unwrap();
        assert!(matches!(response.body, Body::Empty));
        assert!(response.trailers.is_none());
        if head {
            assert_eq!(
                response.headers.get("content-length").unwrap().as_bytes(),
                b"5"
            );
        }
    }
    let mut response = Response::with_status(StatusCode::OK);
    response.body = Body::from(&b"x"[..]);
    assert!(
        Reply::new(3, false, Some(response), sibling.take(0))
            .response
            .is_err()
    );
    assert_eq!(sibling.used.load(Ordering::Relaxed), PROXY_MAX_BODY);
}

#[test]
fn origin_http1_framing_cannot_bypass_shared_response_budget() {
    for wire in [
        "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nabcdef",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\n\r\nabcdef",
    ] {
        let mut sibling = Budget::default();
        let mut response = sibling.take(0);
        let read = |credit: &mut Budget| {
            forward::read_buffered_response(
                &mut wire.as_bytes(),
                false,
                |_| 6,
                |n| credit.resize(n),
                true,
            )
        };
        assert!(sibling.resize(PROXY_MAX_BODY - 5));
        assert!(read(&mut response).is_err());
        assert!(response.resize(0));
        assert!(sibling.resize(PROXY_MAX_BODY - 6));
        let reply = read(&mut response).unwrap();
        assert_eq!(reply.body.as_bytes().unwrap(), b"abcdef");
        assert_eq!(response.held, 6);
        assert_eq!(sibling.used.load(Ordering::Relaxed), PROXY_MAX_BODY);
    }
}

#[test]
fn single_data_frame_keeps_its_storage_through_empty_data_and_trailers() {
    let mut state = Streams::default();
    for (id, trailers) in [(1, false), (3, true)] {
        state
            .uploads
            .insert(id, (fields("POST", "a.test"), Payload::Empty));
        let data = Bytes::from(vec![17; 16384]);
        let original = data.as_ptr();
        for data in [Bytes::new(), data, Bytes::new()] {
            assert!(
                state
                    .inbound(Event::Data {
                        stream_id: id,
                        data,
                        end_stream: false
                    })
                    .unwrap()
                    .is_none()
            );
        }
        let terminal = if trailers {
            Event::Trailers {
                stream_id: id,
                headers: vec![],
            }
        } else {
            Event::Data {
                stream_id: id,
                data: Bytes::new(),
                end_stream: true,
            }
        };
        let (_, _, body) = state.inbound(terminal).unwrap().unwrap();
        let bytes = body.as_bytes().unwrap();
        assert_eq!(bytes.as_ptr(), original);
        assert_eq!(bytes, [17; 16384]);
        assert_eq!(state.buffered.held, bytes.len());
        drop(state.buffered.take(bytes.len()));
        assert_eq!(state.buffered.used.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn additional_data_frames_append_only_the_visible_bytes() {
    let first = Bytes::from(vec![0, 1, 2, 3]);
    let mut body = Payload::default();
    body.append(first.slice(1..3));
    body.append(Bytes::from_static(&[4]));
    body.append(Bytes::new());
    body.append(Bytes::from_static(&[5, 6]));
    assert_eq!(body.len(), 5);
    assert_eq!(body.into_body().as_bytes().unwrap(), &[1, 2, 4, 5, 6]);
    assert_eq!(&*first, &[0, 1, 2, 3]);
}

#[test]
fn terminal_events_release_only_their_stream_and_keep_the_upgrade_reservation() {
    let mut state = Streams::default();
    assert!(state.buffered.resize(10 + 3 + 7));
    state.uploads.insert(
        3,
        (fields("POST", "a.test"), Payload::Multiple(vec![1, 2, 3])),
    );
    state.responses.insert(5, state.buffered.take(7));
    state.silent.insert(7, Instant::now());
    for (event, expected) in [
        (
            Event::Rst {
                stream_id: 3,
                error_code: ErrorCode::Cancel,
            },
            17,
        ),
        (Event::StreamClosed { stream_id: 3 }, 17),
        (Event::StreamClosed { stream_id: 7 }, 17),
        (Event::StreamClosed { stream_id: 5 }, 10),
    ] {
        assert!(state.inbound(event).unwrap().is_none());
        assert_eq!(state.buffered.used.load(Ordering::Relaxed), expected);
    }
    assert!(state.silent.is_empty() && state.uploads.is_empty() && state.responses.is_empty());
}

#[test]
fn failed_upload_releases_only_its_own_buffer() {
    let mut state = Streams::default();
    assert!(state.buffered.resize(PROXY_MAX_BODY - 1));
    state.uploads.insert(
        3,
        (
            fields("POST", "a.test"),
            Payload::Single(Bytes::from_static(&[1, 2])),
        ),
    );
    state
        .responses
        .insert(1, state.buffered.take(PROXY_MAX_BODY - 3));
    let data = Event::Data {
        stream_id: 3,
        data: Bytes::from_static(b"ab"),
        end_stream: true,
    };
    assert!(matches!(state.inbound(data), Err(3)));
    state.release(3);
    assert_eq!(
        state.buffered.used.load(Ordering::Relaxed),
        PROXY_MAX_BODY - 3
    );
    state.release(1);
    assert_eq!(state.buffered.used.load(Ordering::Relaxed), 0);
}
