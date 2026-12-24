use super::*;
use std::net::Ipv6Addr;

const ADDRESS: AddressRef<'static> = AddressRef::Ipv6(Ipv6Addr::LOCALHOST, 443);

fn methods() -> impl Iterator<Item = Arc<Keys>> {
    [
        ("aes-128-gcm", 16),
        ("aes-256-gcm", 32),
        ("chacha20-poly1305", 32),
    ]
    .into_iter()
    .map(|(method, len)| {
        let key = courierust::courierust_crypto::base64::encode(&[27; 32][..len]);
        Keys::parse(&format!("2022-blake3-{method}"), &key).unwrap()
    })
}

#[test]
fn only_valid_addresses_and_authenticated_payloads_advance_either_window() {
    let peer = "127.0.0.1:8000".parse().unwrap();
    let other = "127.0.0.1:8001".parse().unwrap();
    for keys in methods() {
        let a = Association::new(keys.clone()).unwrap();
        let b = Association::new(keys.clone()).unwrap();
        let sessions = Sessions::default();
        let request = a.packet(ADDRESS, b"").unwrap();
        let validate = |addr: Address| {
            if addr == ADDRESS.to_owned() {
                Ok(())
            } else {
                Err(bad())
            }
        };
        let valid_reply = |addr, n| if n == 0 { validate(addr) } else { Err(bad()) };
        for n in 0..request.len() {
            assert!(
                sessions
                    .receive(&keys, other, &mut request[..n].to_vec(), validate)
                    .is_err()
            );
        }
        assert!(
            sessions
                .receive(&keys, other, &mut request.clone(), |_| Err::<(), _>(bad()))
                .is_err()
        );
        assert!(sessions.0.lock().clients.is_empty());
        let mut wire = request.clone();
        let (token, (), data) = sessions.receive(&keys, peer, &mut wire, validate).unwrap();
        assert!(data.is_empty());
        assert!(
            sessions
                .receive(&keys, other, &mut request.clone(), validate)
                .is_err()
        );
        assert!(a.reply(&mut request.clone(), valid_reply).is_err());
        let (recipient, reply) = sessions.respond(&keys, token, ADDRESS, b"").unwrap();
        assert_eq!(recipient, peer);
        for n in 0..reply.len() {
            assert!(a.reply(&mut reply[..n].to_vec(), valid_reply).is_err());
        }
        for n in [0, 12, 26, reply.len() - 1] {
            let mut broken = reply.clone();
            broken[n] ^= 1;
            assert!(a.reply(&mut broken, valid_reply).is_err());
        }
        assert!(b.reply(&mut reply.clone(), valid_reply).is_err());
        assert!(
            sessions
                .receive(&keys, other, &mut reply.clone(), validate)
                .is_err()
        );
        assert!(
            a.reply(&mut reply.clone(), |_, _| Err::<(), _>(bad()))
                .is_err()
        );
        assert!(a.replies.lock().current.is_none());
        assert!(
            a.reply(&mut reply.clone(), valid_reply)
                .unwrap()
                .1
                .is_empty()
        );
        assert!(a.reply(&mut reply.clone(), valid_reply).is_err());
        let mut stale = token;
        stale[15] ^= 1;
        assert!(sessions.respond(&keys, stale, ADDRESS, b"late").is_err());
    }
}

#[test]
fn server_rotation_retains_out_of_order_and_duplicate_state() {
    let mut replies = Replies::default();
    let now = Instant::now();
    let mut accept = |id, n, t| {
        replies
            .accept([id; 8], n, None, now + Duration::from_secs(t))
            .is_ok()
    };
    assert!(accept(1, 0, 0));
    assert!(accept(1, 8193, 1));
    assert!(accept(1, 2, 1));
    assert!(!accept(1, 1, 1));
    assert!(accept(2, 0, 2));
    assert!(!accept(1, 2, 3));
    assert!(accept(1, 3, 4));
    assert!(!accept(3, 0, 63));
    assert!(!accept(1, 3, 64));
    assert!(accept(3, 0, 65));
    assert!(!accept(2, 0, 65));
    assert!(accept(2, u64::MAX, 66));
    assert!(!accept(2, u64::MAX, 66));
    assert!(!accept(2, 1, 66));
}

#[test]
fn size_and_counter_limits_precede_encryption() {
    for keys in methods() {
        let sender = Sender::new(&keys).unwrap();
        for client in [None, Some([3; 8])] {
            let extra = keys.packet_size(ADDRESS, 0, client.is_some()).unwrap();
            let max = crate::common::datagram::MAX_PAYLOAD;
            let data = vec![0; max - extra + 1];
            assert!(sender.packet(&keys, client, ADDRESS, &data).is_err());
            assert_eq!(
                sender
                    .packet(&keys, client, ADDRESS, &data[1..])
                    .unwrap()
                    .len(),
                max
            );
        }
        assert_eq!(sender.next.load(Ordering::Relaxed), 2);
        sender.next.store(u64::MAX - 1, Ordering::Relaxed);
        sender.packet(&keys, None, ADDRESS, b"last").unwrap();
        assert!(sender.packet(&keys, None, ADDRESS, b"again").is_err());
        assert_eq!(sender.next.load(Ordering::Relaxed), u64::MAX);
    }
}
