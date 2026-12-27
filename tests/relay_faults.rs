//! Exercise failures from public transports without depending on an OS timeout.
#![cfg(feature = "std")]

use corduit::common::{BoxStream, CancellationToken, SyncStream, relay};
use corduit::engine::{
    connection_tracker::ConnectionTracker, outbound::relay_bidirectional_with_connection,
};
use std::fmt;
use std::io::{self, ErrorKind, Read, Write};
use std::net::Shutdown;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Fault {
    None,
    ReadTimeout,
    WriteTimeout,
    RejectTimeout,
    #[cfg(any(windows, unix))]
    Poll,
    Ready,
    Shutdown,
    ShutdownError,
    Read,
}

struct Probe(Fault, Arc<AtomicUsize>);

fn probe(fault: Fault) -> (BoxStream, Arc<AtomicUsize>) {
    let closed = Arc::new(AtomicUsize::new(0));
    (Box::new(Probe(fault, closed.clone())), closed)
}

// A caught panic payload is caller-controlled too. Dropping this one outside
// the panic boundary would unwind through the caller a second time.
#[derive(Debug)]
struct Payload;

impl fmt::Display for Payload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("test transport fault")
    }
}

impl std::error::Error for Payload {}

impl Drop for Payload {
    fn drop(&mut self) {
        panic!("payload drop");
    }
}

impl Read for Probe {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        if self.0 == Fault::Read {
            std::panic::panic_any(Payload);
        }
        Ok(0)
    }
}

impl Write for Probe {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SyncStream for Probe {
    fn on_relay_ready(&mut self) -> io::Result<()> {
        assert_ne!(self.0, Fault::Ready);
        Ok(())
    }

    fn set_read_timeout(&self, _: Option<Duration>) -> io::Result<()> {
        assert_ne!(self.0, Fault::ReadTimeout);
        if self.0 == Fault::RejectTimeout {
            return Err(ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    fn set_write_timeout(&self, _: Option<Duration>) -> io::Result<()> {
        assert_ne!(self.0, Fault::WriteTimeout);
        Ok(())
    }

    #[cfg(any(windows, unix))]
    fn poll_source(&self) -> Option<corduit::common::stream::PollSource> {
        assert_ne!(self.0, Fault::Poll);
        None
    }

    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        if how == Shutdown::Both {
            self.1.fetch_add(1, Ordering::SeqCst);
            assert_ne!(self.0, Fault::Shutdown);
            if self.0 == Fault::ShutdownError {
                return Err(io::Error::other(Payload));
            }
        }
        Ok(())
    }
}

#[test]
fn blocking_setup_panics_are_relay_errors() {
    for fault in [
        Fault::ReadTimeout,
        Fault::WriteTimeout,
        #[cfg(any(windows, unix))]
        Fault::Poll,
    ] {
        for faults in [[fault, Fault::None], [Fault::None, fault]] {
            let [a, b] = faults.map(|f| probe(f).0);
            let error = relay(a, b, CancellationToken::new()).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Other, "{faults:?}");
        }
    }
}

#[test]
fn refusing_a_timeout_prevents_unbounded_blocking_io() {
    let error = relay(
        probe(Fault::None).0,
        probe(Fault::RejectTimeout).0,
        CancellationToken::new(),
    )
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied);
}

#[test]
fn one_failed_shutdown_does_not_skip_the_other_endpoint() {
    for fault in [Fault::Shutdown, Fault::ShutdownError] {
        let (a, first) = probe(fault);
        let (b, second) = probe(Fault::None);
        let token = CancellationToken::new();
        token.cancel();
        let error = relay(a, b, token).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Interrupted);
        assert_eq!(first.load(Ordering::SeqCst), 1);
        assert_eq!(second.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn a_failing_read_payload_cannot_unwind_through_the_caller() {
    let error = relay(
        probe(Fault::None).0,
        probe(Fault::Read).0,
        CancellationToken::new(),
    )
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Other);
}

#[test]
fn cancellation_keeps_running_hooks_after_a_panic() {
    let token = CancellationToken::new();
    let calls = Arc::new(AtomicUsize::new(0));
    token.on_cancel(|| panic!("first hook"));
    let count = calls.clone();
    token.on_cancel(move || {
        count.fetch_add(1, Ordering::SeqCst);
    });
    token.cancel();
    token.cancel();
    token.on_cancel(|| std::panic::panic_any(Payload));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn the_engine_contains_a_deferred_handshake_panic() {
    let error = relay_bidirectional_with_connection(
        probe(Fault::Ready).0,
        probe(Fault::None).0,
        Arc::new(ConnectionTracker::new()),
        None,
        CancellationToken::new(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("TCP relay panicked"));
}
