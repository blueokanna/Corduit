use super::super::*;
use smoltcp::wire::{IpEndpoint, TcpPacket, TcpSeqNumber};

// Both endpoints have delivered several segments when the link disappears
// before either can acknowledge them. Keep the same two sockets and lose the
// entire next flight, including the cumulative acknowledgements.
fn crossed_loss(addresses: [IpAddr; 2]) {
    let mut stacks = addresses.map(|addr| Stack::new(addr, 1280));
    let handles = stacks.each_mut().map(|stack| {
        let buffer = || tcp::SocketBuffer::new(vec![0; TCP_BUFFER]);
        let mut socket = tcp::Socket::new(buffer(), buffer());
        socket.set_congestion_control(tcp::CongestionControl::Reno);
        stack.sockets.add(socket)
    });
    let [client, server] = &mut stacks;
    let destination = SocketAddr::new(server.local, 8443);
    server
        .sockets
        .get_mut::<tcp::Socket>(handles[1])
        .listen(destination)
        .unwrap();
    client
        .sockets
        .get_mut::<tcp::Socket>(handles[0])
        .connect(client.interface.context(), destination, 41000)
        .unwrap();
    let mut input = [Vec::new(), Vec::new()];
    let mut received = [Vec::new(), Vec::new()];
    let data = [17, 98].map(|seed| {
        (0..TCP_BUFFER)
            .map(|n| ((n + seed) % 251) as u8)
            .collect::<Vec<_>>()
    });
    let ip_len = if addresses[0].is_ipv4() { 20 } else { 40 };
    let mut cut = false;
    for turn in 0..130 {
        let stamp = Duration::from_millis(if turn < 12 {
            turn * 10
        } else {
            120 + (turn - 12) * 200
        });
        let mut output = [Vec::new(), Vec::new()];
        for i in 0..2 {
            let stack = &mut stacks[i];
            stack.started = Instant::now() - stamp;
            let socket = stack.sockets.get_mut::<tcp::Socket>(handles[i]);
            if turn == 4 {
                stack.sequences.register(
                    handles[i],
                    socket.local_endpoint().unwrap(),
                    socket.remote_endpoint().unwrap(),
                );
                assert_eq!(socket.send_slice(&data[i]).unwrap(), TCP_BUFFER);
            }
            output[i] = stack.poll(std::mem::take(&mut input[i])).0;
            let socket = stack.sockets.get_mut::<tcp::Socket>(handles[i]);
            while socket.can_recv() {
                socket
                    .recv(|part| {
                        received[i].extend_from_slice(part);
                        (part.len(), ())
                    })
                    .unwrap();
            }
            for packet in &output[i] {
                let tcp = TcpPacket::new_checked(&packet[ip_len..]).unwrap();
                assert!(tcp.verify_checksum(&addresses[i].into(), &addresses[1 - i].into()));
            }
        }
        if !cut && received.iter().all(|bytes| bytes.len() >= 4096) {
            assert!(output.iter().all(|packets| !packets.is_empty()));
            cut = true;
            continue;
        }
        if received.iter().all(|bytes| bytes.len() == TCP_BUFFER) {
            break;
        }
        output.swap(0, 1);
        input = output;
    }
    assert!(cut);
    for i in 0..2 {
        assert_eq!(received[i].len(), data[1 - i].len());
        assert_eq!(received[i], data[1 - i]);
    }
}

#[test]
fn mesh_tcp_ipv4_recovers_when_both_acknowledgements_are_lost() {
    crossed_loss([IpAddr::from([100, 64, 7, 1]), IpAddr::from([100, 64, 7, 2])]);
}

#[test]
fn mesh_tcp_ipv6_recovers_when_both_acknowledgements_are_lost() {
    crossed_loss(["fd01:7::1".parse().unwrap(), "fd01:7::2".parse().unwrap()]);
}

#[test]
fn mesh_tcp_ack_wrap_and_tuple_reuse_do_not_change_data_or_other_connections() {
    let mut stack = Stack::new([100, 64, 7, 1].into(), 1280);
    let local = IpEndpoint::new(stack.local.into(), 8443);
    let remote = IpEndpoint::new(IpAddr::from([100, 64, 7, 2]).into(), 41000);
    let handles = [0, 1].map(|_| {
        let buffer = || tcp::SocketBuffer::new(vec![0; 64]);
        stack.sockets.add(tcp::Socket::new(buffer(), buffer()))
    });
    let send = |state: &mut SendSequences, seq, len: usize, flags, destination| {
        let mut bytes = vec![0; 20 + len];
        bytes[13] = flags;
        let mut segment = TcpPacket::new_unchecked(&mut bytes);
        segment.set_header_len(20);
        segment.set_seq_number(TcpSeqNumber(seq));
        segment.set_ack_number(TcpSeqNumber(12345));
        segment.set_src_port(local.port);
        segment.set_dst_port(remote.port);
        segment.fill_checksum(&local.addr, &destination);
        let original = bytes.clone();
        state.segment(local.addr, destination, &mut bytes);
        let segment = TcpPacket::new_checked(&bytes).unwrap();
        assert!(segment.verify_checksum(&local.addr, &destination));
        assert_eq!(segment.ack_number(), TcpSeqNumber(12345));
        if len != 0 || flags != 0x10 {
            assert_eq!(original, bytes);
        }
        segment.seq_number().0
    };
    let state = &mut stack.sequences;
    let old = state.register(handles[0], local, remote);
    send(state, -16, 32, 0x10, remote.addr);
    send(state, -16, 8, 0x10, remote.addr);
    assert_eq!(send(state, -8, 0, 0x10, remote.addr), 16);
    let other = IpAddr::from([100, 64, 7, 3]).into();
    assert_eq!(send(state, -8, 0, 0x10, other), -8);
    for flags in [0x14, 0x12, 0x11] {
        send(state, -8, 0, flags, remote.addr);
    }
    let new = state.register(handles[1], local, remote);
    state.remove(old);
    assert_eq!(send(state, -8, 0, 0x10, remote.addr), -8);
    send(state, 7, 1, 0x10, remote.addr);
    assert_eq!(send(state, 7, 0, 0x10, remote.addr), 7);
    assert_eq!(state.0.len(), 1);
    state.remove(new);
    assert!(state.0.is_empty());
}

#[test]
fn mesh_tcp_sender_lives_until_detached_socket_is_released() {
    for stop_first in [false, true] {
        let link = Arc::new(IpLink::new([100, 64, 7, 1].into(), 1280, generation()));
        let mut stack = link.stack.lock();
        let port = stack.reserve().unwrap();
        let local = IpEndpoint::new(stack.local.into(), port);
        let remote = IpEndpoint::new(IpAddr::from([100, 64, 7, 2]).into(), 8443);
        let buffer = || tcp::SocketBuffer::new(vec![0; 64]);
        let handle = stack.sockets.add(tcp::Socket::new(buffer(), buffer()));
        let flow = Flow {
            link: link.clone(),
            tcp: stack.sequences.register(handle, local, remote),
            io_deadline: None,
            reading: AtomicBool::new(true),
        };
        drop(stack);
        if stop_first {
            link.stop();
            drop(flow);
        } else {
            drop(flow);
            assert_eq!(link.stack.lock().sequences.0.len(), 1);
            link.stop();
        }
        let stack = link.stack.lock();
        assert!(stack.sequences.0.is_empty());
        assert!(stack.closing.is_empty());
        assert!(stack.ports.is_empty());
        assert_eq!(stack.sockets.iter().count(), 0);
    }
}
