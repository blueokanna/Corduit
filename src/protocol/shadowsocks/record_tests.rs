use super::*;
use crate::common::stream::SyncStream;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Input {
    data: io::Cursor<Vec<u8>>,
    reads: Arc<AtomicUsize>,
    pause_at: Option<usize>,
    bytewise: bool,
}

impl Read for Input {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        assert!(buf.iter().all(|byte| *byte == 0), "stale plaintext exposed");
        let mut limit = buf.len();
        if let Some(end) = self.pause_at {
            let remaining = end - self.data.position() as usize;
            if remaining == 0 {
                self.pause_at = self.bytewise.then_some(end + 1);
                return Err(ErrorKind::WouldBlock.into());
            }
            limit = limit.min(remaining);
        }
        self.data.read(&mut buf[..limit])
    }
}

impl Write for Input {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SyncStream for Input {
    fn shutdown(&self, _: Shutdown) -> io::Result<()> {
        Ok(())
    }
}

fn records(chunks: &[&[u8]]) -> Vec<u8> {
    let spec = CipherSpec::new("aes-128-gcm").unwrap();
    let mut wire = vec![7; spec.salt_len];
    let key = derive_subkey_for_cipher("test", &wire, &spec).unwrap();
    let mut cipher = AeadCipher::new(spec, key);
    for chunk in chunks {
        append_chunk(&mut wire, &mut cipher, chunk).unwrap();
    }
    wire
}

fn reader(wire: Vec<u8>, pause_at: Option<usize>) -> (ShadowsocksStream, Arc<AtomicUsize>) {
    let spec = CipherSpec::new("aes-128-gcm").unwrap();
    let reads = Arc::<AtomicUsize>::default();
    let inner = Input {
        data: io::Cursor::new(wire),
        reads: reads.clone(),
        pause_at,
        bytewise: false,
    };
    let mut stream = ShadowsocksStream::new(
        Box::new(inner),
        AeadCipher::new(spec, vec![3; spec.key_len]),
        spec,
        "test".into(),
    );
    stream.prepare_socket_relay();
    (stream, reads)
}

#[test]
fn one_receive_after_the_salt_can_supply_multiple_authenticated_replies() {
    let wire = records(&[b"abc", b"", b"def"]);
    let (mut stream, reads) = reader(wire.clone(), None);
    let mut bytes = [0; 6];
    stream.read_exact(&mut bytes[..1]).unwrap();
    assert!(stream.relay_buffered_read());
    stream.read_exact(&mut bytes[1..3]).unwrap();
    assert!(stream.relay_buffered_read());
    stream.read_exact(&mut bytes[3..]).unwrap();
    assert_eq!(&bytes, b"abcdef");
    assert_eq!(reads.load(Ordering::Relaxed), 2);
    assert!(!stream.relay_buffered_read());
    assert_eq!(stream.read(&mut bytes).unwrap(), 0);

    let (mut stream, reads) = reader(wire, None);
    stream.socket_relay = false;
    stream.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"abcdef");
    assert_eq!(reads.load(Ordering::Relaxed), 7);
}

#[test]
#[cfg(any(unix, windows))]
fn nested_relay_drains_cached_records_without_another_socket_event() {
    use crate::common::CancellationToken;
    use crate::common::stream::{PrefixedStream, relay_with_idle_timeout};
    use std::net::{Ipv4Addr, TcpListener, TcpStream};

    let timeout = Duration::from_secs(5);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let pair = || {
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        peer.set_read_timeout(Some(timeout)).unwrap();
        (listener.accept().unwrap().0, peer)
    };
    let (source, sender) = pair();
    let (sink, mut receiver) = pair();

    // Leave a partial length in the outer decoder. The remaining input is
    // buffered one layer below it. Empty records force several fairness yields.
    let mut chunks = vec![b"one".as_slice()];
    chunks.extend([b"".as_slice(); 24]);
    chunks.extend([b"two".as_slice(), b"three"]);
    let wire = records(&chunks);
    let split = records(&chunks[..1]).len() + 1;
    let prefix = records(&[&wire[..split], &wire[split..]]);
    let (mut inner, _) = reader(Vec::new(), None);
    inner.inner = Box::new(PrefixedStream::new(prefix, Box::new(source)));
    let (mut outer, _) = reader(Vec::new(), None);
    outer.inner = Box::new(inner);
    let relay = std::thread::spawn(move || {
        relay_with_idle_timeout(
            Box::new(outer),
            Box::new(sink),
            CancellationToken::new(),
            Default::default(),
            timeout,
            Default::default(),
        )
    });
    // Keep both peers open and silent until all three messages arrive.
    let mut data = [0; 11];
    receiver.read_exact(&mut data).unwrap();
    assert_eq!(&data, b"onetwothree");
    sender.shutdown(Shutdown::Write).unwrap();
    assert_eq!(receiver.read(&mut data).unwrap(), 0);
    receiver.shutdown(Shutdown::Write).unwrap();
    let stats = relay.join().unwrap().unwrap();
    assert_eq!((stats.up, stats.down), (11, 0));
}

#[test]
fn bulk_records_read_into_place_then_resume_short_reads_after_a_partial_length() {
    let large = vec![0x74; 0x3fff];
    let first_two = records(&[&large, &large]);
    let wire = records(&[&large, &large, b"after"]);
    let split = first_two.len() + 1;
    let (mut stream, reads) = reader(wire, Some(split));
    let mut data = vec![0; large.len()];
    for _ in 0..2 {
        stream.read_exact(&mut data).unwrap();
        assert_eq!(data, large);
        assert!(stream.wire.capacity() >= large.len());
    }
    assert_eq!(reads.load(Ordering::Relaxed), 5);
    assert_eq!(
        stream.read(&mut data).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert!(stream.wire.capacity() <= IDLE_WIRE_CAPACITY);
    assert_eq!(stream.filled, 1);
    assert!(!stream.relay_buffered_read());
    let before = reads.load(Ordering::Relaxed);
    assert_eq!(stream.read(&mut data).unwrap(), 5);
    assert_eq!(&data[..5], b"after");
    assert_eq!(reads.load(Ordering::Relaxed), before + 1);
    assert_eq!(stream.read(&mut data).unwrap(), 0);
}

#[test]
fn partial_reads_resume_at_every_boundary_without_fabricating_readiness() {
    let payload = [0x7b; SHORT_RECORD_READ + 1];
    let chunks = [b"a".as_slice(), &payload, b"xyz"];
    let wire = records(&chunks);
    let expected = chunks.concat();
    for split in 0..wire.len() {
        let (mut stream, _) = reader(wire.clone(), Some(split));
        let mut output = Vec::new();
        let error = stream.read_to_end(&mut output).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::WouldBlock, "split {split}");
        assert!(!stream.relay_buffered_read(), "split {split}");
        stream.read_to_end(&mut output).unwrap();
        assert_eq!(output, expected, "split {split}");
    }

    let (mut stream, reads) = reader(Vec::new(), None);
    let size = wire.len();
    stream.inner = Box::new(Input {
        data: io::Cursor::new(wire),
        reads: reads.clone(),
        pause_at: Some(1),
        bytewise: true,
    });
    let mut output = Vec::new();
    for _ in 0..size {
        let error = stream.read_to_end(&mut output).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::WouldBlock);
        assert!(!stream.relay_buffered_read());
    }
    assert_eq!(output, expected);
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    assert_eq!(reads.load(Ordering::Relaxed), 2 * size + 1);
}

#[test]
fn prefetched_ciphertext_is_authenticated_before_delivery_and_truncation_is_fatal() {
    let prefix = records(&[b"first"]).len();
    let wire = records(&[b"first", b"second", b"third"]);
    for end in prefix + 1..prefix + 40 {
        let (mut stream, _) = reader(wire[..end].to_vec(), None);
        let mut data = Vec::new();
        let error = stream.read_to_end(&mut data).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
        assert_eq!(data, b"first");
        assert!(!stream.relay_buffered_read());
    }
    for index in [prefix, prefix + 18, prefix + 39] {
        let mut damaged = wire.clone();
        damaged[index] ^= 1;
        let (mut stream, reads) = reader(damaged, None);
        let mut data = Vec::new();
        let error = stream.read_to_end(&mut data).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert_eq!(data, b"first");
        assert_eq!(
            stream.read(&mut [0]).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(reads.load(Ordering::Relaxed), 2);
    }
}

#[test]
fn empty_record_budget_yields_without_losing_prefetched_input() {
    let mut chunks = vec![b"!".as_slice()];
    chunks.extend([b"".as_slice(); 8]);
    chunks.push(b"next");
    let (mut stream, _) = reader(records(&chunks), None);
    let mut first = [0];
    stream.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"!");
    let mut reply = [0; 4];
    assert_eq!(
        stream.read(&mut reply).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert!(stream.relay_buffered_read());
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"next");
}

#[test]
fn interrupted_and_bytewise_io_yield_without_repeating_any_ciphertext() {
    use std::sync::Mutex;

    struct Slow {
        input: io::Cursor<Vec<u8>>,
        output: Arc<Mutex<Vec<u8>>>,
        reads: Arc<AtomicUsize>,
        writes: Arc<AtomicUsize>,
    }

    impl Read for Slow {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.reads.fetch_add(1, Ordering::Relaxed) < MAX_IO_CALLS {
                return Err(ErrorKind::Interrupted.into());
            }
            self.input.read(&mut buf[..1])
        }
    }

    impl Write for Slow {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.writes.fetch_add(1, Ordering::Relaxed) < MAX_IO_CALLS {
                return Err(ErrorKind::Interrupted.into());
            }
            self.output.lock().unwrap().push(buf[0]);
            Ok(1)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl SyncStream for Slow {
        fn shutdown(&self, _: Shutdown) -> io::Result<()> {
            Ok(())
        }
    }

    let (mut stream, reads) = reader(Vec::new(), None);
    let writes = Arc::<AtomicUsize>::default();
    let output = Arc::<Mutex<Vec<u8>>>::default();
    let input = records(&[b"source"]);
    let input_len = input.len();
    stream.inner = Box::new(Slow {
        input: io::Cursor::new(input),
        output: output.clone(),
        reads: reads.clone(),
        writes: writes.clone(),
    });
    let spec = stream.cipher_spec;
    let mut expected = Vec::new();
    let mut cipher = AeadCipher::new(spec, vec![3; spec.key_len]);
    append_chunk(&mut expected, &mut cipher, b"target").unwrap();

    let mut data = [0; 6];
    for count in (0..input_len).step_by(MAX_IO_CALLS) {
        assert_eq!(
            stream.read(&mut data).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        assert_eq!(reads.load(Ordering::Relaxed), count + MAX_IO_CALLS);
        assert_eq!(data, [0; 6]);
        assert!(!stream.relay_buffered_read());
    }
    assert_eq!(stream.read(&mut data).unwrap(), 6);
    assert_eq!(&data, b"source");
    assert_eq!(reads.load(Ordering::Relaxed), input_len + MAX_IO_CALLS);
    for count in (0..expected.len()).step_by(MAX_IO_CALLS) {
        assert_eq!(
            stream.write(b"target").unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        assert_eq!(writes.load(Ordering::Relaxed), count + MAX_IO_CALLS);
        assert_eq!(*output.lock().unwrap(), expected[..count]);
    }
    assert_eq!(stream.write(b"target").unwrap(), 6);
    assert_eq!(*output.lock().unwrap(), expected);
    assert_eq!(
        writes.load(Ordering::Relaxed),
        expected.len() + MAX_IO_CALLS
    );
}

struct Overreport;

impl Read for Overreport {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Ok(usize::MAX)
    }
}

impl Write for Overreport {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Ok(usize::MAX)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SyncStream for Overreport {
    fn shutdown(&self, _: Shutdown) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn invalid_inner_counts_cannot_complete_a_handshake_or_advance_a_record() {
    use crate::common::stream::handshake::{BoundedStream, Handshake};

    let end = Instant::now() + Duration::from_secs(10);
    let mut bounded = BoundedStream::new(Overreport, end);
    let mut handshake = Handshake {
        io: &mut Overreport,
        end,
    };
    let (mut stream, _) = reader(Vec::new(), None);
    stream.inner = Box::new(Overreport);
    for result in [
        handshake.read(&mut [0]),
        handshake.write(b"x"),
        bounded.read(&mut [0]),
        bounded.write(b"x"),
        stream.read(&mut [0]),
        stream.write(b"x"),
    ] {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
    }
    assert_eq!(stream.filled, 0);
    assert_eq!(stream.pending_write.written, 0);
    let (mut blocking, _) = reader(Vec::new(), None);
    blocking.socket_relay = false;
    blocking.inner = Box::new(Overreport);
    assert_eq!(
        blocking.write(b"x").unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    assert_eq!(
        blocking.write(b"x").unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
    assert_eq!(
        stream.write(b"x").unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
}
