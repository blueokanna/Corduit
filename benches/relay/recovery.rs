use super::super::{CHUNK, start_proxy, transfer, tunnel};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener};
use std::time::{Duration, Instant};

pub(crate) fn backpressure() {
    let (proxy, _, _handle) = start_proxy();
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    target.set_nonblocking(true).unwrap();
    let (mut client, mut server) = tunnel(proxy, &target);
    socket2::SockRef::from(&client)
        .set_recv_buffer_size(8192)
        .unwrap();
    let mut write = server.try_clone().unwrap();
    let (started, begin) = std::sync::mpsc::sync_channel(0);
    const BLOCKS: usize = 64;
    std::thread::scope(|scope| {
        let writer = scope.spawn(move || {
            started.send(()).unwrap();
            for _ in 0..BLOCKS {
                write.write_all(&[0xcd; CHUNK]).unwrap();
            }
            write.shutdown(Shutdown::Write).unwrap();
        });
        begin.recv().unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let start = Instant::now();
        client.write_all(b"upstream").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut probe = [0; 8];
        server.read_exact(&mut probe).unwrap();
        assert_eq!(&probe, b"upstream");
        assert_eq!(server.read(&mut probe).unwrap(), 0);
        let reverse = start.elapsed();
        let mut block = [0; CHUNK];
        for _ in 0..BLOCKS {
            client.read_exact(&mut block).unwrap();
            assert!(block.iter().all(|&byte| byte == 0xcd));
        }
        assert_eq!(client.read(&mut probe).unwrap(), 0);
        writer.join().unwrap();
        println!(
            "backpressured_bytes={} reverse_half_close_us={}",
            BLOCKS * CHUNK,
            reverse.as_micros()
        );
    });
}

pub(crate) fn run() {
    const RESETS: usize = 32;
    const HALF_CLOSES: usize = 8;
    const REPLY_CHUNKS: usize = 32;

    let (proxy, _, _handle) = start_proxy();
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    target.set_nonblocking(true).unwrap();
    let mut reset_times = [0; RESETS];
    let mut reconnect_times = [0; RESETS];
    for (reset, reconnect) in reset_times.iter_mut().zip(&mut reconnect_times) {
        let (mut client, server) = tunnel(proxy, &target);
        socket2::SockRef::from(&server)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        let start = Instant::now();
        drop(server);
        match client.read(&mut [0]) {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                ) => {}
            result => panic!("client did not observe the upstream reset: {result:?}"),
        }
        *reset = start.elapsed().as_nanos();
        let start = Instant::now();
        let recovered = tunnel(proxy, &target);
        *reconnect = start.elapsed().as_nanos();
        drop(recovered);
    }

    for reply_marker in 0..HALF_CLOSES as u8 {
        let (mut client, mut server) = tunnel(proxy, &target);
        client.write_all(&[reply_marker]).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut request = [0];
        server.read_exact(&mut request).unwrap();
        assert_eq!(request, [reply_marker]);
        assert_eq!(server.read(&mut request).unwrap(), 0);
        transfer(&server, &client, reply_marker, REPLY_CHUNKS);
        server.shutdown(Shutdown::Write).unwrap();
        assert_eq!(client.read(&mut request).unwrap(), 0);
    }

    reset_times.sort_unstable();
    reconnect_times.sort_unstable();
    println!(
        "resets={RESETS} recovered={RESETS} half_closes={HALF_CLOSES} reply_bytes={} reset_median_ns={} reset_max_ns={} reconnect_median_ns={} reconnect_max_ns={}",
        HALF_CLOSES * REPLY_CHUNKS * CHUNK,
        (reset_times[RESETS / 2 - 1] + reset_times[RESETS / 2]) / 2,
        reset_times[RESETS - 1],
        (reconnect_times[RESETS / 2 - 1] + reconnect_times[RESETS / 2]) / 2,
        reconnect_times[RESETS - 1],
    );
}
