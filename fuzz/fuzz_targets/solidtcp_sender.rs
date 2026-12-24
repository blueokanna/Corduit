//! Compare a bounded TCP send ring against absolute offsets in the input.
use corduit::netstack::solidtcp::send::SendQueue;
use std::time::{Duration, Instant};

pub(super) fn exercise(data: &[u8]) {
    let [size, initial, actions @ ..] = data else {
        return;
    };
    let capacity = usize::from(*size) + 1;
    let origin = u32::MAX - u32::from(*initial);
    let sequence = |offset: usize| origin.wrapping_add(offset as u32);
    let mut queue = SendQueue::new(origin, capacity);
    let mut now = Instant::now();
    let (mut acked, mut sent, mut accepted) = (0usize, 0usize, 0usize);
    let mut eof = false;
    let mut window = *size;
    queue.on_ack(0, origin, window.into(), true, now);
    for action in actions.chunks_exact(2).take(64) {
        let [op, arg] = [action[0] & 7, action[1]];
        match op {
            0 | 1 => {
                let end = data.len().min(accepted + usize::from(arg) + 1);
                let fits = !eof && end - acked <= capacity;
                assert_eq!(queue.enqueue(&data[accepted..end]), fits);
                if fits {
                    accepted = end;
                }
            }
            2 | 3 => {
                if op == 3 {
                    now += Duration::from_secs(9);
                }
                let mss = usize::from(arg) + 1;
                if let Some(segment) = queue.next_segment(now, mss) {
                    if segment.fin {
                        assert!(eof && acked == accepted);
                        assert_eq!((segment.seq, segment.len), (sequence(accepted), 0));
                        sent = accepted + 1;
                    } else if segment.len == 0 {
                        // Empty zero-window probe while waiting to send FIN.
                        assert!(eof && acked == accepted && window == 0);
                        assert_eq!(segment.seq, sequence(sent).wrapping_sub(1));
                    } else {
                        let start = segment.seq.wrapping_sub(origin) as usize;
                        let end = start + segment.len;
                        assert!(start == sent || (start == acked && end <= sent));
                        assert!(end <= accepted && segment.len <= mss);
                        assert!(segment.len <= usize::from(window.max(1)));
                        let [first, second] = queue.payload(&segment);
                        assert_eq!(first.len() + second.len(), segment.len);
                        assert_eq!(first, &data[start..start + first.len()]);
                        assert_eq!(second, &data[start + first.len()..end]);
                        sent = sent.max(end);
                    }
                }
            }
            4 | 5 => {
                if op == 4 {
                    acked = sent.min(acked + usize::from(arg));
                } else {
                    window = arg;
                }
                queue.on_ack(0, sequence(acked), window.into(), true, now);
            }
            6 => {
                let invalid = if arg & 1 == 0 {
                    sequence(acked).wrapping_sub(1)
                } else {
                    sequence(sent + 1)
                };
                assert!(!queue.on_ack(0, invalid, arg.into(), true, now));
            }
            _ => {
                eof = true;
                queue.finish();
            }
        }
        assert_eq!(queue.next_sequence(), sequence(sent));
        assert_eq!(queue.outstanding(), sent != acked);
        assert_eq!(queue.remaining(), capacity - accepted.saturating_sub(acked));
        assert_eq!(queue.fin_sent(), sent > accepted);
    }
}
