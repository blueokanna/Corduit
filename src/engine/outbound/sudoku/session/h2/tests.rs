use super::*;
use std::net::{TcpListener, TcpStream};

fn frame(kind: u8, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let mut bytes = (payload.len() as u32).to_be_bytes()[1..].to_vec();
    bytes.extend([kind, flags]);
    bytes.extend(id.to_be_bytes());
    bytes.extend(payload);
    bytes
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(3)
}

fn pair(poll: bool, streams: u32) -> (io::Result<Channel>, TcpStream, Client) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let tcp = SharedTcpStream::new(TcpStream::connect(address).unwrap());
    let (mut peer, _) = listener.accept().unwrap();
    peer.set_nodelay(true).unwrap();
    peer.set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut settings = vec![0, 3];
    settings.extend(streams.to_be_bytes());
    peer.write_all(&frame(4, 0, 0, &settings)).unwrap();
    let channel = Channel::new(tcp.clone(), Box::new(tcp), poll, deadline());
    (channel, peer, Client::fixture(address, poll))
}

fn pull(poll: bool) -> (Channel, TcpStream, Client) {
    let (channel, mut peer, client) = pair(poll, 2);
    let mut channel = channel.unwrap();
    peer.write_all(&frame(1, 4, 1, &[0x88])).unwrap();
    channel
        .start(&client, &CancellationToken::new(), deadline())
        .unwrap();
    (channel, peer, client)
}

#[test]
fn requires_two_streams_and_rejects_malformed_or_aborted_downloads() {
    assert!(pair(false, 1).0.is_err());
    let eof = HeaderField::new(
        HeaderName::from_static("x-sudoku-stream-eof"),
        HeaderValue::from_static("1"),
    );
    assert!(!pull_eof(&vec![]).unwrap());
    assert!(pull_eof(&vec![eof.clone()]).unwrap());
    assert!(pull_eof(&vec![eof.clone(), eof]).is_err());
    for bytes in [
        frame(3, 0, 1, &8u32.to_be_bytes()),
        frame(7, 0, 0, &[0; 8]),
        frame(0, 1, 1, b"YQ=="),
    ] {
        let (mut channel, mut peer, client) = pull(true);
        peer.write_all(&bytes).unwrap();
        let err = channel
            .read(
                &client,
                &mut [0],
                Some(deadline()),
                &CancellationToken::new(),
            )
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}

#[test]
fn network_change_stops_buffered_data_and_new_requests_on_an_active_pull() {
    for poll in [false, true] {
        let (mut channel, mut peer, mut client) = pull(poll);
        let cancel = CancellationToken::new();
        let payload = if poll { b"YWI=\n".as_slice() } else { b"ab" };
        peer.write_all(&frame(0, 0, 1, payload)).unwrap();
        let mut dst = [0];
        assert_eq!(
            channel
                .read(&client, &mut dst, Some(deadline()), &cancel)
                .unwrap(),
            1
        );
        assert_eq!(dst, [b'a']);
        client.expire_for_test();
        assert_eq!(
            channel
                .read(&client, &mut dst, Some(deadline()), &cancel)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(dst, [b'a']);
        assert_eq!(
            channel.open_pull(&client).unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        for action in [Post::Data(1), Post::Fin, Post::Close] {
            let err = client
                .post(action, &[], &cancel, deadline(), Some(&mut channel))
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::NotConnected);
        }
        assert_eq!(cancel.pending_hooks(), 0);
    }
}

#[test]
fn cancellation_interrupts_an_active_http2_read_and_removes_its_hook() {
    let (mut channel, _peer, client) = pull(false);
    let cancel = CancellationToken::new();
    let worker_token = cancel.clone();
    let end = deadline();
    let task =
        std::thread::spawn(move || channel.read(&client, &mut [0], Some(end), &worker_token));
    while cancel.pending_hooks() == 0 {
        assert!(Instant::now() < end && !task.is_finished());
        std::thread::yield_now();
    }
    cancel.cancel();
    let error = task.join().unwrap().unwrap_err();
    assert_ne!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(cancel.pending_hooks(), 0);
}

#[test]
fn only_completed_command_errors_allow_same_connection_retries() {
    let (mut channel, mut peer, client) = pull(false);
    let cancel = CancellationToken::new();
    for (seq, bytes, retryable) in [
        (1, frame(3, 0, 3, &8u32.to_be_bytes()), true),
        (1, frame(1, 5, 5, &[0x8d]), false),
        (
            2,
            [
                frame(1, 4, 7, &[0x88]),
                frame(0, 1, 7, &vec![1; http::MAX_REPLY + 1]),
            ]
            .concat(),
            false,
        ),
    ] {
        peer.write_all(&bytes).unwrap();
        let path = format!("/api/v1/upload?seq={seq}&token=abc");
        let result = channel.post(
            &client,
            &path,
            "application/octet-stream",
            b"same",
            &cancel,
            deadline(),
        );
        assert!(result.is_err());
        assert_eq!(channel.retryable(), retryable);
    }
    assert_eq!(cancel.pending_hooks(), 0);
}

#[test]
fn partial_data_survives_deadline_and_backpressure_keeps_the_ack_readable() {
    let (mut channel, mut peer, client) = pull(false);
    let cancel = CancellationToken::new();
    let bytes = frame(0, 0, 1, b"xy");
    peer.write_all(&bytes[..8]).unwrap();
    let mut dst = [0; 2];
    let end = Instant::now() + Duration::from_millis(5);
    assert_eq!(
        channel
            .read(&client, &mut dst, Some(end), &cancel)
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    peer.write_all(&bytes[8..]).unwrap();
    assert_eq!(
        channel
            .read(&client, &mut dst, Some(deadline()), &cancel)
            .unwrap(),
        2
    );
    assert_eq!(&dst, b"xy");
    channel.bytes.resize(pull::MAX_BUFFERED - PULL_WINDOW, 9);
    for n in [PULL_WINDOW / 2, PULL_WINDOW / 2 - 2] {
        peer.write_all(&frame(0, 0, 1, &vec![4; n])).unwrap();
    }
    peer.write_all(&frame(1, 4, 3, &[0x88])).unwrap();
    peer.write_all(&frame(0, 1, 3, &vec![0; http::MAX_REPLY]))
        .unwrap();
    channel
        .post(
            &client,
            "/upload",
            "text/plain",
            b"batch",
            &cancel,
            deadline(),
        )
        .unwrap();
    assert_eq!(channel.bytes.len(), pull::MAX_BUFFERED - 2);
    assert_eq!(channel.credit, PULL_WINDOW - 2);
    let mut dst = vec![0; PULL_WINDOW];
    assert_eq!(
        channel
            .read(&client, &mut dst, Some(deadline()), &cancel)
            .unwrap(),
        PULL_WINDOW
    );
    assert_eq!(channel.credit, 0);
    cancel.cancel();
    assert_eq!(
        channel
            .read(&client, &mut dst, None, &cancel)
            .unwrap_err()
            .kind(),
        io::ErrorKind::ConnectionAborted
    );
}
