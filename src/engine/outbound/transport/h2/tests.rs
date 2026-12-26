use super::*;
use std::net::{TcpListener, TcpStream};

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut bytes = (payload.len() as u32).to_be_bytes()[1..].to_vec();
    bytes.extend_from_slice(&[kind, flags]);
    bytes.extend_from_slice(&stream.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

fn grpc_stream(frames: &[Vec<u8>]) -> H2Stream {
    let grpc = Grpc::parse(&nextjson::Map::new(), "localhost", false).unwrap();
    response_stream(H2Config::Grpc(grpc), frames)
}

#[test]
fn missing_alpn_requires_authenticated_reality_and_a_valid_preface() {
    struct Peer(Option<&'static [u8]>, io::Cursor<Vec<u8>>);
    impl Read for Peer {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            self.1.read(out)
        }
    }
    impl Write for Peer {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            assert!(self.0.is_none(), "wrote HTTP/2 after an ALPN mismatch");
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl SyncStream for Peer {
        fn negotiated_protocol(&self) -> Option<Vec<u8>> {
            self.0.map(<[u8]>::to_vec)
        }
        fn shutdown(&self, _: Shutdown) -> io::Result<()> {
            Ok(())
        }
    }
    let grpc = Grpc::parse(&nextjson::Map::new(), "localhost", false).unwrap();
    let transport = super::super::Transport::Http2(Arc::new(H2Config::Grpc(grpc)));
    let open = |alpn, reality, bytes| {
        transport.open(
            Box::new(Peer(alpn, io::Cursor::new(bytes))),
            Duration::from_secs(1),
            reality,
        )
    };
    for (protocol, reality) in [
        (None, false),
        (Some(&b"http/1.1"[..]), false),
        (Some(&b"http/1.1"[..]), true),
    ] {
        let error = open(protocol, reality, frame(4, 0, 0, &[])).err().unwrap();
        assert!(error.to_string().contains("did not negotiate h2"));
    }
    assert!(open(None, true, frame(4, 0, 0, &[])).is_ok());
    for bytes in [
        vec![],
        frame(4, 1, 0, &[]),
        frame(4, 0, 1, &[]),
        frame(4, 0, 0, &[0]),
    ] {
        assert!(open(None, true, bytes).is_err());
    }
}

fn response_stream(config: H2Config, frames: &[Vec<u8>]) -> H2Stream {
    struct Peer(VecDeque<u8>);
    impl Read for Peer {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }
    impl Write for Peer {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl SyncStream for Peer {
        fn shutdown(&self, _: Shutdown) -> io::Result<()> {
            Ok(())
        }
    }

    let mut input = VecDeque::from(frame(4, 0, 0, &[]));
    input.extend(frames.iter().flatten());
    H2Stream::open(
        Box::new(Peer(input)),
        Arc::new(config),
        Duration::from_secs(2),
        false,
    )
    .unwrap()
}

#[test]
fn http_tunnel_preserves_request_fields_and_unframed_response_bytes() {
    let options = || HttpTunnel {
        method: "POST".into(),
        hosts: vec!["api.test:8443".into()],
        path: "/stream?a=1%20b".into(),
        headers: [("x-tag".into(), "value".into())].into(),
    };
    let fields = options().headers().unwrap();
    let actual: Vec<_> = fields
        .iter()
        .map(|h| (h.name.as_str(), h.value.to_str().unwrap()))
        .collect();
    assert_eq!(
        actual,
        [
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "api.test:8443"),
            (":path", "/stream?a=1%20b"),
            ("x-tag", "value")
        ]
    );
    let mut stream = response_stream(
        H2Config::Http(options()),
        &[
            headers(false, &[(":status", "200")]),
            frame(0, 0, 1, b"\0\xff"),
            frame(0, 1, 1, b"tail"),
        ],
    );
    let mut output = Vec::new();
    stream.read_to_end(&mut output).unwrap();
    assert_eq!(output, b"\0\xfftail");
    for response in [
        headers(true, &[(":status", "403")]),
        headers(false, &[(":status", "200"), ("content-encoding", "gzip")]),
        frame(0, 1, 1, b"before status"),
    ] {
        let mut stream = response_stream(H2Config::Http(options()), &[response]);
        assert!(stream.read(&mut [0; 8]).is_err());
        assert_eq!(
            stream.write(b"retry").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }
}

fn headers(end: bool, fields: &[(&'static str, &'static str)]) -> Vec<u8> {
    let fields: HeaderList = fields
        .iter()
        .map(|&(name, value)| {
            HeaderField::new(
                HeaderName::from_lowercase(name),
                HeaderValue::from_static(value),
            )
        })
        .collect();
    let mut block = courierust::courierust_bytes::BytesMut::new();
    courierust::courierust_hpack::Encoder::new().encode(&fields, &mut block);
    frame(1, 4 | u8::from(end), 1, &block)
}

#[test]
fn grpc_accepts_trailers_only_and_fragmented_data_with_final_status() {
    let http = (":status", "200");
    let content = ("content-type", "application/grpc+proto");
    let ok = ("grpc-status", "0");
    let mut empty = grpc_stream(&[headers(true, &[http, content, ok])]);
    assert_eq!(empty.read(&mut [0]).unwrap(), 0);

    let message = courierust::courierust_grpc::frame_message(b"\x0a\x02ok", false);
    let mut stream = grpc_stream(&[
        headers(false, &[http, content, ("grpc-encoding", "identity")]),
        frame(0, 0, 1, &message[..2]),
        frame(0, 0, 1, &message[2..]),
        headers(true, &[ok]),
    ]);
    let mut output = Vec::new();
    stream.read_to_end(&mut output).unwrap();
    assert_eq!(output, b"ok");
}

#[test]
fn grpc_no_error_reset_only_ends_the_upload_after_valid_trailers() {
    let head = || {
        headers(
            false,
            &[(":status", "200"), ("content-type", "application/grpc")],
        )
    };
    let end = || headers(true, &[("grpc-status", "0")]);
    let reset = |code: u32| frame(3, 0, 1, &code.to_be_bytes());
    let message = courierust::courierust_grpc::frame_message(b"\x0a\x02ok", false);
    let mut stream = grpc_stream(&[head(), frame(0, 0, 1, &message), end(), reset(0)]);
    let mut out = [0; 2];
    stream.read_exact(&mut out[..1]).unwrap();
    assert_eq!(
        stream.write(b"late").unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    stream.read_exact(&mut out[1..]).unwrap();
    assert_eq!(&out, b"ok");
    assert_eq!(stream.read(&mut out).unwrap(), 0);
    stream.shutdown(Shutdown::Write).unwrap();
    for frames in [vec![head(), reset(0)], vec![head(), end(), reset(8)]] {
        assert_eq!(
            grpc_stream(&frames).read(&mut out).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[test]
fn grpc_preserves_the_peer_status_code_on_failure() {
    let mut stream = grpc_stream(&[
        headers(
            false,
            &[(":status", "200"), ("content-type", "application/grpc")],
        ),
        headers(true, &[("grpc-status", "14")]),
    ]);
    let err = stream.read(&mut [0]).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    let status = err
        .get_ref()
        .unwrap()
        .downcast_ref::<courierust::Error>()
        .unwrap();
    assert_eq!(
        status.grpc_code(),
        Some(courierust::courierust_grpc::status::UNAVAILABLE)
    );
    assert_eq!(
        stream.read(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[test]
fn grpc_rejects_ambiguous_metadata_and_missing_or_invalid_status_permanently() {
    let http = (":status", "200");
    let content = ("content-type", "application/grpc");
    let ok = ("grpc-status", "0");
    let identity = ("grpc-encoding", "identity");
    let head = || headers(false, &[http, content]);
    for frames in [
        vec![headers(true, &[http, ok])],
        vec![headers(true, &[http, content])],
        vec![headers(
            true,
            &[http, content, ("grpc-encoding", "gzip"), ok],
        )],
        vec![headers(
            true,
            &[http, ("content-type", "application/grpc-web"), ok],
        )],
        vec![headers(true, &[http, content, content, ok])],
        vec![headers(true, &[http, content, identity, identity, ok])],
        vec![headers(
            true,
            &[http, content, ("content-encoding", "gzip"), ok],
        )],
        vec![headers(false, &[http, content, ok]), headers(true, &[ok])],
        vec![head(), frame(0, 1, 1, &[])],
        vec![head(), headers(true, &[content, ok])],
        vec![head(), headers(true, &[identity, ok])],
        vec![head(), headers(true, &[ok, ok])],
        vec![head(), headers(true, &[("grpc-status", "+0")])],
        vec![head(), headers(true, &[("grpc-status", "00")])],
        vec![head(), headers(true, &[("grpc-status", "4294967296")])],
        vec![head(), headers(true, &[])],
        vec![head(), headers(true, &[ok]), headers(true, &[ok])],
    ] {
        let mut stream = grpc_stream(&frames);
        assert_eq!(
            stream.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::InvalidData,
            "{frames:?}"
        );
        assert_eq!(
            stream.write(b"retry").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }
}

fn pair(mode: Mode, settings: &[u8]) -> (H2Stream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    server.set_nodelay(true).unwrap();
    server.write_all(&frame(4, 0, 0, settings)).unwrap();
    let config = Xhttp {
        http: HttpOptions {
            host: "localhost".into(),
            path: "/".into(),
            headers: Default::default(),
        },
        mode,
        no_grpc: false,
        padding: 128,
        max_post: 1024,
        interval: Duration::from_millis(30),
    };
    let stream = H2Stream::open(
        Box::new(client),
        Arc::new(H2Config::Xhttp(config)),
        Duration::from_secs(2),
        false,
    )
    .unwrap();
    (stream, server)
}

#[test]
fn rejects_refusal_reset_goaway_and_premature_split_response() {
    for (mode, response) in [
        (Mode::One, frame(1, 5, 1, &[0x8d])), // HPACK static index 13, HTTP 404
        (Mode::One, frame(3, 0, 1, &8u32.to_be_bytes())),
        (Mode::One, frame(7, 0, 0, &[0; 8])),
        (Mode::Split, frame(1, 5, 3, &[0x88])),
    ] {
        let (mut stream, mut peer) = pair(mode, &[]);
        peer.write_all(&response).unwrap();
        let err = stream.read(&mut [0]).unwrap_err();
        assert!(!matches!(
            err.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ));
        for error in [
            stream.read(&mut [0]).unwrap_err(),
            stream.write(b"retry").unwrap_err(),
            stream.flush().unwrap_err(),
            stream.shutdown(Shutdown::Write).unwrap_err(),
        ] {
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        }
    }
}

#[test]
fn split_local_half_close_cannot_substitute_for_a_complete_post_response() {
    let (mut stream, mut peer) = pair(Mode::Split, &[]);
    stream.shutdown(Shutdown::Write).unwrap();
    peer.write_all(
        &[
            frame(1, 4, 1, &[0x88]),
            frame(1, 4, 3, &[0x88]),
            frame(3, 0, 3, &[0; 4]),
            frame(0, 1, 1, b"tail"),
        ]
        .concat(),
    )
    .unwrap();
    assert_eq!(
        stream.read(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn split_post_can_finish_before_the_last_download_data() {
    let (mut stream, mut peer) = pair(Mode::Split, &[]);
    let batch = [
        frame(1, 4, 1, &[0x88]),
        frame(1, 5, 3, &[0x88]),
        frame(3, 0, 3, &[0; 4]),
        frame(0, 1, 1, b"tail"),
    ]
    .concat();
    peer.write_all(&batch).unwrap();
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"tail");
    assert_eq!(
        stream.write(b"late").unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[test]
fn partial_frame_and_burst_survive_poll_timeout_and_eof() {
    let (mut stream, mut peer) = pair(Mode::One, &[]);
    let body = frame(0, 0, 1, b"abc");
    peer.write_all(&frame(1, 4, 1, &[0x88])).unwrap();
    peer.write_all(&body[..10]).unwrap();
    assert_eq!(
        stream.read(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    peer.write_all(&[&body[10..], &frame(0, 1, 1, b"def")].concat())
        .unwrap();
    let mut bytes = [0; 6];
    stream.read_exact(&mut bytes[..1]).unwrap();
    stream.read_exact(&mut bytes[1..]).unwrap();
    assert_eq!(&bytes, b"abcdef");
    assert_eq!(stream.read(&mut bytes).unwrap(), 0);
}

#[test]
fn flush_cannot_report_success_while_a_zero_window_blocks_data() {
    let (mut stream, _peer) = pair(Mode::One, &[0, 4, 0, 0, 0, 0]);
    assert_eq!(
        stream.read(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    stream
        .set_write_timeout(Some(Duration::from_millis(60)))
        .unwrap();
    stream.write_all(b"pending").unwrap();
    assert_eq!(stream.flush().unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(
        stream.write(b"again").unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[test]
fn packet_post_failure_never_advances_or_replays_the_sequence() {
    let (mut stream, mut peer) = pair(Mode::Packet, &[]);
    peer.write_all(&frame(1, 5, 3, &[0x8d])).unwrap();
    assert!(stream.write_all(b"payload").is_err());
    assert_eq!(stream.state.get_mut().sequence, 0);
    assert_eq!(
        stream.write(b"retry").unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}
