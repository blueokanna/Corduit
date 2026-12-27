//! Exercise the mixed listener under simultaneous traffic and backpressure.
use super::socks5_connect;
use corduit::api::{close_active_connection, get_active_connections};
use socket2::SockRef;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(10);

fn connect(port: u16, origin: &TcpListener, lane: u8) -> [TcpStream; 2] {
    let mut client = socks5_connect(port, origin.local_addr().unwrap());
    client.write_all(&[lane]).unwrap();
    let deadline = Instant::now() + TIMEOUT;
    let mut server = loop {
        match origin.accept() {
            Ok((server, _)) => break server,
            Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("accept tunnel {lane}: {e}"),
        }
    };
    server.set_nonblocking(false).unwrap();
    server.set_read_timeout(Some(TIMEOUT)).unwrap();
    server.set_write_timeout(Some(TIMEOUT)).unwrap();
    let mut marker = [0];
    server.read_exact(&mut marker).unwrap();
    assert_eq!(marker, [lane]);
    [client, server]
}

// The origin stops reading. Wait for sustained backpressure on the sender,
// then check the opposite direction before canceling the connection by ID.
fn block_upload([client, server]: &mut [TcpStream; 2]) {
    SockRef::from(&*server).set_recv_buffer_size(8192).unwrap();
    SockRef::from(&*client).set_send_buffer_size(32768).unwrap();
    client.set_nonblocking(true).unwrap();
    let block = vec![0x75; 64 * 1024];
    let mut sent = 0;
    let mut progress = Instant::now();
    let deadline = progress + TIMEOUT;
    loop {
        assert!(Instant::now() < deadline && sent < 32 * 1024 * 1024);
        match client.write(&block) {
            Ok(0) => panic!("unexpected EOF after {sent} bytes"),
            Ok(n) => {
                sent += n;
                progress = Instant::now();
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if sent > 0 && progress.elapsed() >= Duration::from_millis(50) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("upload after {sent} bytes: {e}"),
        }
    }
    client.set_nonblocking(false).unwrap();
    server.write_all(b"reply").unwrap();
    let mut reply = [0; 5];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"reply");
}

// Exercise more active directions than the Windows receive queue budget.
// Each stream crosses the retry threshold and ends on a partial buffer.
fn transfer(tunnels: &[[TcpStream; 2]]) {
    const CHUNK: usize = 64 * 1024 + 7;
    const BLOCKS: u8 = 37;
    std::thread::scope(|scope| {
        for from in 0..2 {
            for sending in [true, false] {
                scope.spawn(move || {
                    let mut block = vec![0; CHUNK];
                    let mut received = vec![0; CHUNK];
                    for sequence in 0..BLOCKS {
                        for (lane, sockets) in tunnels.iter().enumerate() {
                            block.fill(2 * lane as u8 + from as u8);
                            block[..3].copy_from_slice(&[from as u8, lane as u8, sequence]);
                            block[CHUNK - 1] = !sequence;
                            if sending {
                                (&sockets[from]).write_all(&block).unwrap();
                            } else {
                                (&sockets[1 - from]).read_exact(&mut received).unwrap();
                                assert!(
                                    received == block,
                                    "lane {lane}, side {from}, block {sequence}"
                                );
                            }
                        }
                    }
                });
            }
        }
    });
}

pub(super) fn verify_duplex_tunnels(port: u16) {
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    origin.set_nonblocking(true).unwrap();
    let destination = origin.local_addr().unwrap().port();
    let mut stalled = connect(port, &origin, 255);
    let active = || {
        get_active_connections()
            .unwrap()
            .into_iter()
            .filter(move |c| c.destination_port == destination)
    };
    let id = active().next().expect("tracked stalled tunnel").id;
    block_upload(&mut stalled);
    let tunnels: Vec<_> = (0..10).map(|lane| connect(port, &origin, lane)).collect();
    transfer(&tunnels);
    assert_eq!(active().count(), tunnels.len() + 1);
    assert!(close_active_connection(id.clone()).unwrap());
    assert!(!close_active_connection(id).unwrap());
    let closed = stalled[0].read(&mut [0]).map_err(|e| e.kind());
    assert!(
        matches!(
            closed,
            Ok(0) | Err(ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted)
        ),
        "stalled upload still open after cancellation: {closed:?}"
    );
    assert_eq!(active().count(), tunnels.len());

    // Leave time for the 32 ms idle reclaim, then reuse each connection.
    std::thread::sleep(Duration::from_millis(50));
    for (lane, [mut client, mut server]) in tunnels.into_iter().enumerate() {
        client.shutdown(Shutdown::Write).unwrap();
        assert_eq!(server.read(&mut [0]).unwrap(), 0);
        server.write_all(&[lane as u8]).unwrap();
        server.shutdown(Shutdown::Write).unwrap();
        let mut reply = [0];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [lane as u8]);
        assert_eq!(client.read(&mut reply).unwrap(), 0);
    }
}
