//! A single owner polls the IP stack in batches, handles liveness messages and
//! sleeps on the TLS socket or the IP stack's producer signal between bursts.
use super::{Arc, Assignment, BoxStream, Duration, Error, Instant, IpAddr, Result, Session};
use crate::common::driver_wake::transient;
use crate::engine::outbound::ip_stack::{MAX_BURST, receive_batch};
use crate::protocol::cstp::{self, Kind};
use crate::protocol::gpst;
use bytes::{Buf, BytesMut};
use std::io::{Read, Write};
use std::sync::atomic::Ordering;

const SLICE: Duration = Duration::from_millis(20);
const RECORD: usize = 16_384;

struct Activity {
    start: Instant,
    read: Instant,
    write: Instant,
    probe: Option<Instant>,
}

impl Activity {
    fn tick(&mut self, settings: &Assignment, now: Instant) -> Result<Option<Kind>> {
        if settings
            .lifetime
            .is_some_and(|limit| now.duration_since(self.start) >= limit)
        {
            return Err(Error::network("SSL VPN session expired"));
        }
        if let Some(interval) = settings.dpd {
            if let Some(probe) = self.probe {
                if now.duration_since(probe) >= interval {
                    return Err(Error::network("SSL VPN gateway unresponsive"));
                }
            } else if now.duration_since(self.read) >= interval {
                self.probe = Some(now);
                return Ok(Some(Kind::Probe));
            }
        }
        Ok(settings
            .keepalive
            .filter(|interval| now.duration_since(self.write) >= *interval)
            .map(|_| Kind::KeepAlive))
    }

    fn delay(&self, settings: &Assignment, now: Instant, max: Duration) -> Duration {
        let timers = [
            (self.start, settings.lifetime),
            (self.probe.unwrap_or(self.read), settings.dpd),
            (self.write, settings.keepalive),
        ];
        timers.into_iter().fold(max, |delay, (since, timer)| {
            timer.map_or(delay, |interval| {
                delay.min(interval.saturating_sub(now.duration_since(since)))
            })
        })
    }
}

pub(super) fn run(session: Arc<Session>, stream: BoxStream, prefix: Vec<u8>) {
    struct Guard(Arc<Session>);
    impl Drop for Guard {
        fn drop(&mut self) {
            self.0.stop();
        }
    }
    let guard = Guard(session);
    if let Err(error) = drive(&guard.0, stream, prefix)
        && guard.0.link.active()
    {
        tracing::debug!(%error, "SSL VPN link closed");
    }
}

fn drive(session: &Session, mut stream: BoxStream, prefix: Vec<u8>) -> Result<()> {
    let link = &session.link;
    let settings = &session.settings;
    let mtu = settings.mtu;
    let batch = receive_batch(mtu);
    let globalprotect = matches!(settings.framing, super::Framing::Gpst);
    let header = if globalprotect {
        gpst::HEADER
    } else {
        cstp::HEADER
    };
    let mut input = BytesMut::with_capacity(RECORD + mtu.max(4096) + header);
    input.extend_from_slice(&prefix);
    let mut scratch = [0u8; RECORD];
    let mut output = Vec::with_capacity(mtu + header);
    let mut incoming = Vec::with_capacity(batch);
    let now = Instant::now();
    let mut activity = Activity {
        start: now,
        read: now,
        write: now,
        probe: None,
    };
    let invalid = |_| Error::protocol("Invalid CSTP record");
    #[cfg(any(unix, windows))]
    let source = stream.poll_source();
    stream.set_read_timeout(Some(SLICE))?;
    let mut drain = true;
    while link.active() {
        let mut buffered = false;
        let mut responses = 0;
        for i in 0..MAX_BURST {
            let (kind, payload) = if globalprotect {
                match gpst::decode(&input, mtu)
                    .map_err(|_| Error::protocol("Invalid GPST record"))?
                {
                    Some(gpst::Record::Data(packet)) => (Kind::Data, packet),
                    Some(gpst::Record::Keepalive) => (Kind::Response, &[][..]),
                    None => break,
                }
            } else {
                let Some(record) = cstp::decode(&input, mtu).map_err(invalid)? else {
                    break;
                };
                (record.kind, record.payload)
            };
            activity.read = Instant::now();
            activity.probe = None;
            match kind {
                Kind::Data => {
                    let destination = cstp::destination(payload)
                        .map_err(|_| Error::protocol("Invalid SSL VPN IP packet"))?;
                    if match destination {
                        IpAddr::V4(ip) => settings.ipv4 == Some(ip),
                        IpAddr::V6(ip) => settings.ipv6 == Some(ip),
                    } {
                        incoming.push(payload.to_vec());
                    }
                }
                Kind::Probe => responses += 1,
                Kind::Response | Kind::KeepAlive => (),
                Kind::Disconnect | Kind::Terminate => return Ok(()),
            }
            let size = header + payload.len();
            input.advance(size);
            if incoming.len() == batch || i + 1 == MAX_BURST {
                buffered = true;
                break;
            }
        }
        let (packets, replies, delay) = {
            let mut stack = link.stack.lock();
            if !link.active() {
                break;
            }
            let (packets, replies, changed) = stack.poll(incoming.drain(..));
            if changed {
                link.changed.notify_all();
            }
            buffered |= packets.len() >= MAX_BURST;
            let delay = if buffered || drain {
                Duration::ZERO
            } else {
                link.wake.arm(stack.next_poll(), SLICE)
            };
            (packets, replies, delay)
        };
        let timer = activity
            .tick(settings, Instant::now())?
            .filter(|kind| *kind == Kind::Probe || (responses == 0 && packets.is_empty()));
        // Gateways can require one complete tunnel frame per TLS
        // record. Courierust emits one record per write up to RECORD bytes.
        let sent = responses != 0 || timer.is_some() || !packets.is_empty();
        for kind in std::iter::repeat_n(Kind::Response, responses).chain(timer) {
            if !link.active() {
                return Ok(());
            }
            if globalprotect {
                stream.write_all(&gpst::KEEPALIVE)?;
            } else {
                stream.write_all(&kind.header(0, mtu).map_err(invalid)?)?;
            }
        }
        for packet in packets {
            if !link.active() {
                return Ok(());
            }
            output.clear();
            if globalprotect {
                output.extend_from_slice(
                    &gpst::data_header(&packet, mtu)
                        .map_err(|_| Error::protocol("Invalid GPST packet"))?,
                );
            } else {
                output.extend_from_slice(&Kind::Data.header(packet.len(), mtu).map_err(invalid)?);
            }
            output.extend_from_slice(&packet);
            stream.write_all(&output)?;
        }
        if sent && link.active() {
            stream.flush()?;
            activity.write = Instant::now();
        }
        for reply in replies {
            if !link.active() {
                return Ok(());
            }
            reply.deliver();
        }
        if buffered || !link.active() {
            continue;
        }
        // A socket read is only allowed once TLS has no buffered data.
        let delay = activity.delay(settings, Instant::now(), delay);
        #[cfg(any(unix, windows))]
        if !drain
            && let Some(source) = &source
            && !link.wake.stream_readable(source, delay)?
        {
            continue;
        }
        #[cfg(not(any(unix, windows)))]
        let _ = delay;
        session.drain_only.store(drain, Ordering::Relaxed);
        match stream.read(&mut scratch) {
            Ok(0) => return Err(Error::network("SSL VPN gateway closed the stream")),
            Ok(n) => {
                input.extend_from_slice(&scratch[..n]);
                drain = true;
            }
            Err(e) if transient(&e) => drain = false,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keepalive_never_masks_a_missing_probe_reply() {
        let now = Instant::now();
        let mut state = Activity {
            start: now,
            read: now,
            write: now,
            probe: None,
        };
        let config = Assignment {
            dpd: Some(Duration::from_secs(10)),
            keepalive: Some(Duration::from_secs(4)),
            ..Default::default()
        };
        let at = |n| now + Duration::from_secs(n);
        assert_eq!(state.tick(&config, at(4)).unwrap(), Some(Kind::KeepAlive));
        assert_eq!(state.tick(&config, at(10)).unwrap(), Some(Kind::Probe));
        state.write = at(19);
        assert!(state.tick(&config, at(20)).is_err());
    }
}
