#![no_main]

//! Offline invariants for address codecs, QUIC ACKs and reassembly, SIP022,
//! STUN, SSTP and SolidTCP. Generated packets also exercise checksums.
use corduit::engine::outbound::TargetAddr;
use corduit::nat::stun::Message;
use corduit::netstack::solidtcp::packet::{
    TcpFlags, TransportInfo, build_tcp, build_udp, parse_packet,
};
use corduit::protocol;
use corduit::protocol::address::{Address, AddressRef};
use corduit::protocol::sstp::{self, ControlMessage, SstpStream, ppp::PppFrame};
use corduit::protocol::uot;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[path = "../../src/protocol/quic/transport/ack.rs"]
mod ack;
#[path = "../../src/engine/outbound/quic_relay/fragments.rs"]
mod fragments;
#[path = "../../src/protocol/quic/transport/receive.rs"]
mod receive;
mod solidtcp_sender;

// Exercise the private parser *after* authentication. Random ciphertext
// alone would almost always stop at the AEAD tag check.
#[path = "../../src/protocol/replay.rs"]
mod replay;
#[path = "../../src/protocol/shadowsocks/sip022/header.rs"]
mod sip022;

fn session_headers(data: &[u8]) {
    use std::io::Read;
    let mut stream = data;
    let reference = Address::read_from_reader(&mut stream)
        .ok()
        .and_then(|addr| {
            let mut count = [0; 2];
            stream.read_exact(&mut count).ok()?;
            if stream.is_empty() {
                return None;
            }
            Some((addr, stream.get(usize::from(u16::from_be_bytes(count))..)?))
        });
    assert_eq!(
        sip022::variable(data).map(|(a, p)| (a.to_owned(), p)),
        reference
    );

    for client in [None, Some([7; 8])] {
        let reference = (|| {
            let (&kind, rest) = data.split_first()?;
            let (timestamp, mut body) = rest.split_first_chunk::<8>()?;
            if kind != u8::from(client.is_some())
                || !(70..=130).contains(&u64::from_be_bytes(*timestamp))
            {
                return None;
            }
            if let Some(id) = client {
                if body.get(..8)? != id {
                    return None;
                }
                body = &body[8..];
            }
            let padding = usize::from(*body.first()?) * 256 + usize::from(*body.get(1)?);
            let mut packet = body.get(2 + padding..)?;
            let addr = Address::read_from_reader(&mut packet).ok()?;
            Some((addr, packet))
        })();
        assert_eq!(
            sip022::datagram(data, client, 100).map(|(a, p)| (a.to_owned(), p)),
            reference
        );
    }
}

fn packet_numbers(data: &[u8]) {
    let mut filter = replay::Window::<129, { u64::MAX }>::new();
    let mut seen = [0; 64];
    let mut high = 0u64;
    for (i, bytes) in data.chunks_exact(2).take(seen.len()).enumerate() {
        let value = u16::from_be_bytes([bytes[0], bytes[1]]);
        let number = match value >> 14 {
            0 => u64::from(value),
            1 => high.saturating_sub(u64::from(value & 16383)),
            2 => high.saturating_add(u64::from(value & 16383)),
            _ => u64::MAX - u64::from(value & 16383),
        };
        let fresh = high.saturating_sub(number) < 8192 && !seen[..i].contains(&number);
        assert_eq!(filter.check_and_record(number), fresh);
        high = high.max(number);
        seen[i] = number;
    }
}

fn quic_acks(data: &[u8]) {
    // Interpret a receive bitmap independently of the production range codec.
    let mut bytes = [0; 16];
    let len = data.len().min(bytes.len());
    bytes[..len].copy_from_slice(&data[..len]);
    let mut bits = u128::from_le_bytes(bytes);
    let received = (0..128).filter(|&n| bits & (1u128 << n) != 0).collect();
    let ranges = ack::encode(&received);
    if let Some(&largest) = received.last() {
        let intervals = ack::intervals(largest, ranges).unwrap();
        assert!(intervals.len() <= 4);
        for &(lo, hi) in &intervals {
            assert_eq!(hi, u64::from(127 - bits.leading_zeros()));
            let run = (bits << bits.leading_zeros()).leading_ones();
            assert_eq!(hi - lo + 1, u64::from(run));
            bits &= (1u128 << lo) - 1;
        }
        assert!(bits == 0 || intervals.len() == 4);
    } else {
        assert!(ranges.is_empty());
    }

    // Arbitrary gap/length pairs can underflow even when the first run fits.
    // Use wider signed arithmetic as an independent validity check.
    if let [high, len, rest @ ..] = data {
        let mut low = i128::from(*high) - i128::from(*len);
        let mut ranges = vec![(0, u64::from(*len))];
        for pair in rest.chunks_exact(2).take(255) {
            low -= 2 + i128::from(pair[0]) + i128::from(pair[1]);
            ranges.push((u64::from(pair[0]), u64::from(pair[1])));
        }
        let decoded = ack::intervals(u64::from(*high), ranges);
        assert_eq!(decoded.is_some(), low >= 0);
        if let Some(decoded) = decoded {
            assert_eq!(i128::from(decoded.last().unwrap().0), low);
        }
    }
}

fn udp_fragments(data: &[u8]) {
    // Two associations with two packet IDs each. Model the accepted slices
    // by index independently of the relay's ordered map and completion path.
    #[derive(Default)]
    struct Message<'a> {
        count: usize,
        source: Option<TargetAddr>,
        parts: [Option<&'a [u8]>; 8],
    }
    let mut slots: [Message; 4] = Default::default();
    let mut relay = fragments::Fragments::default();
    for op in data.chunks_exact(4).take(64) {
        let id = op[0] & 1;
        let packet = (op[0] >> 1) & 1;
        if op[0] & 128 != 0 {
            relay.discard(u32::from(id));
            slots[usize::from(id)] = Message::default();
            slots[usize::from(id) + 2] = Message::default();
            continue;
        }
        let i = usize::from(op[1] & 7);
        let n = usize::from(op[2] & 7);
        let payload = &op[..usize::from(op[3] % 5)];
        let port = 53 + u16::from(op[0] & 8);
        let source = ((i == 0) ^ (op[0] & 4 != 0))
            .then(|| TargetAddr::Ip(SocketAddr::from(([127, 0, 0, 1], port))));
        let actual = relay.add(
            (u32::from(id), u16::from(packet)),
            i as u8,
            n as u8,
            source.clone(),
            payload,
        );
        let slot = &mut slots[usize::from(op[0] & 3)];
        if i < n
            && (i != 0 || source.is_some())
            && (slot.count == 0 || slot.count == n)
            && slot.parts[i].is_none()
            && (source.is_none() || slot.source.is_none() || source == slot.source)
        {
            slot.count = n;
            slot.parts[i] = Some(payload);
            if source.is_some() {
                slot.source = source;
            }
        }
        let parts = &slot.parts[..slot.count];
        if !parts.is_empty() && parts.iter().all(Option::is_some) {
            let (addr, bytes) = actual.unwrap();
            assert_eq!(Some(addr), slot.source);
            assert!(bytes.iter().eq(parts.iter().flat_map(|p| p.unwrap())));
            *slot = Message::default();
        } else {
            assert!(actual.is_none());
        }
    }
}

fn quic_reassembly(data: &[u8]) {
    // A byte bitmap models the readable prefix independently of gap merging.
    // Keep old offsets in play after each partial read and near the QUIC limit.
    const N: usize = 512;
    let base = if data[0] & 1 == 0 {
        0
    } else {
        (1u64 << 62) - N as u64 - 1
    };
    let bytes = std::array::from_fn::<_, N, _>(|n| (n % 251) as u8);
    let mut present = [false; N];
    let mut queue = receive::ReceiveQueue::default();
    let mut read = 0;
    let mut dst = [0; N];
    for op in data.chunks_exact(3).take(64) {
        let start = usize::from(op[0]);
        let end = start + usize::from(op[1]);
        assert!(queue.insert(
            base + read as u64,
            base + start as u64,
            bytes[start..end].to_vec(),
        ));
        present[start..end].fill(true);
        assert_eq!(queue.is_empty(), !present[read]);
        let limit = usize::from(op[2]);
        let want = present[read..]
            .iter()
            .take(limit)
            .take_while(|&&seen| seen)
            .count();
        assert_eq!(queue.read(&mut dst[..], limit), want);
        assert_eq!(&dst[..want], &bytes[read..read + want]);
        read += want;
    }
    assert!(queue.insert(base + read as u64, base, bytes.to_vec()));
    assert_eq!(queue.read(&mut dst[..], usize::MAX), N - read);
    assert_eq!(&dst[..N - read], &bytes[read..]);
    assert!(queue.is_empty());
}

fn address(data: &[u8]) {
    let mut stream = data;
    let from_stream = Address::read_from_reader(&mut stream);
    let Ok((view, n)) = AddressRef::parse(data) else {
        assert!(from_stream.is_err());
        return;
    };
    assert_eq!(view.serialized_len(), n);
    assert_eq!(stream, &data[n..]);
    let owned = from_stream.unwrap();
    assert_eq!(owned, view.to_owned());
    assert_eq!(&owned.to_bytes().unwrap()[..], &data[..n]);
    assert!(AddressRef::parse(&data[..n - 1]).is_err());
}

fn uot_address(data: &[u8]) {
    use std::io::Read;
    let mut stream = data;
    let streamed = uot::read_address(&mut stream);
    let Some((&tag, rest)) = data.split_first() else {
        assert!(streamed.is_err());
        return;
    };
    let socks_tag = match tag {
        0 => 1,
        1 => 4,
        2 => 3,
        _ => {
            assert!(streamed.is_err());
            assert!(uot::parse_address(data).is_err());
            return;
        }
    };
    let tag = [socks_tag];
    let mut reference = tag.as_slice().chain(rest);
    let expected = Address::read_from_reader(&mut reference).ok();
    let parsed = uot::parse_address(data).ok();
    assert_eq!(parsed.map(|(addr, _)| addr.to_owned()), expected);
    assert_eq!(streamed.ok(), expected);
    if let Some((addr, consumed)) = parsed {
        assert_eq!(stream, reference.into_inner().1);
        assert_eq!(stream, &data[consumed..]);
        assert!(uot::parse_address(&data[..consumed - 1]).is_err());
        let mut encoded = vec![0xff];
        uot::write_address(addr, &mut encoded).unwrap();
        assert_eq!(encoded[0], 0xff);
        assert_eq!(&encoded[1..], &data[..consumed]);
    }
}

fn stun(data: &[u8]) {
    if let Ok(message) = Message::decode(data) {
        // Encoding recomputes FINGERPRINT and drops unverified integrity tags.
        let canonical = message.encode(None);
        let decoded = Message::decode(&canonical).unwrap();
        assert_eq!(decoded.transaction_id, message.transaction_id);
        assert_eq!(decoded.class, message.class);
        assert_eq!(decoded.method, message.method);
        assert_eq!(decoded.mapped_address(), message.mapped_address());
        assert_eq!(decoded.encode(None), canonical);
    }
}

fn sstp_frames(data: &[u8]) {
    // Compare the streaming decoder with the exact-length decoder. Never
    // allow a truncated frame to consume a byte from a later test input.
    let mut reader = SstpStream::new(data);
    let mut rest = data;
    loop {
        let expected = rest.get(2..4).and_then(|length| {
            let n = usize::from(u16::from_be_bytes([length[0], length[1]]));
            let bytes = rest.get(..n)?;
            Some((bytes, sstp::decode_frame(bytes).ok()?))
        });
        let Some((bytes, frame)) = expected else {
            assert!(reader.read_frame().is_err());
            break;
        };
        assert_eq!(reader.read_frame().unwrap(), frame);
        assert_eq!(sstp::encode_frame(&frame).unwrap(), bytes);
        if frame.control {
            if let Ok(msg) = ControlMessage::decode(&frame) {
                assert_eq!(msg.encode().unwrap(), bytes);
                let _ = sstp::parse_connect_ack(&frame);
            }
        } else if let Ok(ppp) = PppFrame::decode(&frame.payload) {
            assert_eq!(PppFrame::decode_owned(frame.payload).unwrap(), ppp);
            assert_eq!(PppFrame::decode(&ppp.encode()).unwrap(), ppp);
        }
        rest = &rest[bytes.len()..];
    }
}

fn raw_packet(data: &[u8]) {
    let Ok(ip) = parse_packet(data) else { return };
    let body = &data[ip.payload_offset..ip.payload_offset + ip.payload_len];
    assert!(ip.dscp < 64);
    match ip.transport {
        TransportInfo::Tcp(tcp) => {
            let header = usize::from(body[12] >> 4) * 4;
            assert!((20..=60).contains(&header));
            assert_eq!(body[header..].len(), tcp.payload_len);
        }
        TransportInfo::Udp(udp) => {
            let len = usize::from(u16::from_be_bytes([body[4], body[5]]));
            assert_eq!(body[8..len].len(), udp.payload_len);
            if ip.src_addr.is_ipv6() {
                assert_ne!(&body[6..8], &[0, 0]);
            }
            stun(&body[8..len]);
        }
        _ => {}
    }
}

fn generated(data: &[u8]) {
    let [flags, a, b, c, d, payload @ ..] = data else {
        return;
    };
    let (src, dst): (IpAddr, IpAddr) = if flags & 1 == 0 {
        (
            Ipv4Addr::new(192, 0, 2, *a).into(),
            Ipv4Addr::new(198, 51, 100, *b).into(),
        )
    } else {
        (
            Ipv6Addr::LOCALHOST.into(),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, (*b).into()).into(),
        )
    };
    let sp = u16::from_be_bytes([*a, *b]);
    let dp = u16::from_be_bytes([*c, *d]);
    let tcp = flags & 2 != 0;
    let mut packet = if tcp {
        let syn = flags & 4 != 0;
        let flags = TcpFlags {
            syn,
            ack: flags & 8 != 0,
            ..Default::default()
        };
        build_tcp(
            src,
            dst,
            sp,
            dp,
            sp.into(),
            dp.into(),
            flags,
            8192,
            payload,
            syn.then_some(dp),
        )
    } else {
        build_udp(src, dst, sp, dp, payload)
    }
    .unwrap();
    if src.is_ipv6() && flags & 16 != 0 {
        // An atomic fragment leaves the transport pseudo-header unchanged.
        let proto = packet[6];
        packet[6] = 44;
        packet.splice(40..40, [proto, 0, 0, 0, *a, *b, *c, *d]);
        let len = (packet.len() - 40) as u16;
        packet[4..6].copy_from_slice(&len.to_be_bytes());
    }
    let ip = parse_packet(&packet).unwrap();
    assert_eq!(ip.src_socket(), Some(SocketAddr::new(src, sp)));
    assert_eq!(ip.dst_socket(), Some(SocketAddr::new(dst, dp)));
    let n = match ip.transport {
        TransportInfo::Tcp(t) if tcp => t.payload_len,
        TransportInfo::Udp(u) if !tcp => u.payload_len,
        _ => panic!("wrong transport"),
    };
    assert_eq!(&packet[packet.len() - n..], payload);
    assert!(parse_packet(&packet[..packet.len() - 1]).is_err());
    // A changed payload byte must invalidate the transport checksum.
    if n != 0 {
        *packet.last_mut().unwrap() ^= 1;
        assert!(parse_packet(&packet).is_err());
    }
}

/// # Safety
/// libFuzzer keeps the input buffer readable until the callback returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn LLVMFuzzerTestOneInput(data: *const u8, size: usize) -> i32 {
    if (1..=4096).contains(&size) {
        // SAFETY: The nonempty buffer is borrowed only within this invocation.
        let data = unsafe { std::slice::from_raw_parts(data, size) };
        address(data);
        uot_address(data);
        session_headers(data);
        packet_numbers(data);
        quic_acks(data);
        udp_fragments(data);
        quic_reassembly(data);
        solidtcp_sender::exercise(data);
        stun(data);
        sstp_frames(data);
        raw_packet(data);
        generated(data);
    }
    0
}
