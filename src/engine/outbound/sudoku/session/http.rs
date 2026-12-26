//! Per-node HTTP/1.1 connections. A session is pinned to the IP that issued
//! its token, including subsequent requests made by the UDP receive worker.
use super::*;
use crate::common::stream::handshake::{Handshake, SocketGuard, interrupt_shared};
use parking_lot::Mutex;
use std::io::BufReader;
use zeroize::Zeroizing;

pub(super) const MAX_REPLY: usize = 4096;
const MAX_IDLE: usize = 8;
const IDLE: Duration = Duration::from_secs(30);

struct Connection {
    socket: SharedTcpStream,
    io: BoxStream,
}

#[derive(Default)]
struct Idle {
    generation: u64,
    sockets: Vec<(SocketAddr, u64, Instant, Connection)>,
}

#[derive(Clone, Default)]
pub(in super::super) struct Pool(Arc<Mutex<Idle>>);

impl Pool {
    pub(in super::super) fn clear(&self) {
        let mut idle = self.0.lock();
        idle.generation = idle.generation.wrapping_add(1);
        idle.sockets.clear();
    }
}

pub(super) struct Client {
    pub peer: SocketAddr,
    pub poll: bool,
    network: u64,
    tls: Option<TlsConnector>,
    pub(super) authority: String,
    headers: String,
    pub(super) prefix: String,
    token: Zeroizing<String>,
    pool: Option<(Pool, u64)>,
}

fn parse_token(body: &[u8]) -> io::Result<Zeroizing<String>> {
    let mut token = None;
    let mut sequenced = false;
    for line in std::str::from_utf8(body).map_err(|_| invalid())?.lines() {
        match line.split_once('=') {
            Some(("token", s))
                if token.is_none()
                    && (1..=256).contains(&s.len())
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
            {
                token = Some(s)
            }
            Some(("cap", "upload-seq")) if !sequenced => sequenced = true,
            _ => return Err(invalid()),
        }
    }
    if !sequenced {
        return Err(invalid());
    }
    Ok(Zeroizing::new(token.ok_or_else(invalid)?.to_owned()))
}

pub(super) fn cancelled(cancel: &CancellationToken) -> io::Result<()> {
    if cancel.is_cancelled() {
        return Err(io::ErrorKind::ConnectionAborted.into());
    }
    Ok(())
}

pub(super) fn check_status(code: u16) -> io::Result<()> {
    match code {
        200 => Ok(()),
        n if retryable_status(n) => Err(io::ErrorKind::WouldBlock.into()),
        _ => Err(invalid()),
    }
}

pub(super) fn retryable_status(code: u16) -> bool {
    matches!(code, 408 | 429 | 500 | 502 | 503 | 504)
}

fn transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::TimedOut
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::ConnectionRefused
    )
}

pub(super) fn transport_error(error: Error) -> io::Error {
    match error {
        Error::Io(e) => e,
        other => io::Error::other(other),
    }
}

impl Client {
    #[cfg(test)]
    pub(super) fn fixture(peer: SocketAddr, poll: bool) -> Self {
        Self {
            peer,
            poll,
            network: socket::transport::begin_dial(),
            tls: None,
            authority: peer.to_string(),
            headers: format!("Host: {peer}\r\n"),
            prefix: String::new(),
            token: Zeroizing::new("abc".into()),
            pool: None,
        }
    }

    pub(super) fn check_network(&self) -> io::Result<()> {
        if self.network != courierust::courierust_net::outbound::generation() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn expire_for_test(&mut self) {
        self.network = self.network.wrapping_sub(1);
    }

    pub(super) fn authorize(
        proxy: &SudokuOutbound,
        settings: &SessionOptions,
        poll: bool,
        cancel: &CancellationToken,
        end: Instant,
    ) -> Result<(Self, Channel)> {
        tcp::check_cancelled(cancel)?;
        let network = socket::transport::begin_dial();
        let pool = settings
            .reuse
            .then(|| (proxy.idle.clone(), proxy.idle.0.lock().generation));
        let sock = socket::connect_host(&proxy.options.host, proxy.options.port, left(end)?)?;
        let peer = sock.peer_addr()?;
        let guard = interrupt_owned(sock, end, cancel)?;
        tcp::check_cancelled(cancel)?;
        let socket = guard.socket.as_ref().clone();
        let io = SudokuOutbound::transport(
            proxy.tls.as_ref(),
            &proxy.options.host,
            socket.clone(),
            end,
            true,
        )?;
        let mode = if poll { "poll" } else { "stream" };
        let headers = format!(
            "Host: {}\r\nX-Sudoku-Tunnel: {mode}\r\nAccept-Encoding: identity\r\nCache-Control: no-store\r\n",
            settings.authority
        );
        let mut client = Self {
            peer,
            poll,
            network,
            tls: proxy.tls.clone(),
            authority: settings.authority.clone(),
            headers,
            prefix: settings.prefix.clone(),
            token: Zeroizing::default(),
            pool,
        };
        client.check_network()?;
        if io.negotiated_protocol().as_deref() == Some(b"h2") {
            let mut conn = Box::new(h2::Channel::new(socket, io, poll, end)?);
            client.token = parse_token(&conn.authorize(&client, end)?)?;
            client.check_network()?;
            return Ok((client, Channel::Http2(conn)));
        }
        let head = format!(
            "GET {}/session HTTP/1.1\r\n{}\r\n",
            client.prefix, client.headers
        );
        let reply = client.exchange(Connection { socket, io }, guard, &head, &[], end)?;
        client.token = parse_token(&reply)?;
        Ok((client, Channel::Http1(Arc::default())))
    }

    fn dial(
        &self,
        cancel: &CancellationToken,
        end: Instant,
        reuse: bool,
    ) -> Result<(Connection, SocketGuard<SharedTcpStream>)> {
        cancelled(cancel)?;
        self.check_network()?;
        if reuse && let Some((pool, generation)) = &self.pool {
            let mut idle = pool.0.lock();
            idle.sockets
                .retain(|(_, network, at, _)| *network == self.network && at.elapsed() < IDLE);
            if idle.generation == *generation
                && let Some(index) = idle
                    .sockets
                    .iter()
                    .rposition(|(addr, ..)| *addr == self.peer)
            {
                let (_, _, _, conn) = idle.sockets.swap_remove(index);
                drop(idle);
                let guard = interrupt_shared(conn.socket.clone(), end, cancel)?;
                return Ok((conn, guard));
            }
        }
        let guard = interrupt_owned(socket::connect(&self.peer, left(end)?)?, end, cancel)?;
        cancelled(cancel)?;
        let socket = guard.socket.as_ref().clone();
        // The connector holds the validated original SNI override.
        let io = SudokuOutbound::transport(
            self.tls.as_ref(),
            &self.peer.ip().to_string(),
            socket.clone(),
            end,
            true,
        )?;
        self.check_network()?;
        Ok((Connection { socket, io }, guard))
    }

    fn exchange(
        &self,
        mut conn: Connection,
        guard: SocketGuard<SharedTcpStream>,
        head: &str,
        body: &[u8],
        end: Instant,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        let mut wire = Handshake {
            io: &mut *conn.io,
            end,
        };
        wire.write_all(head.as_bytes())?;
        wire.write_all(body)?;
        wire.flush()?;
        let mut reader = BufReader::new(conn.io);
        let response = stream::read_head(&mut reader, end)?;
        check_status(response.status.as_u16())?;
        let mut reply = Zeroizing::new(Vec::new());
        reader = response.read_reply(reader, &mut reply, MAX_REPLY)?;
        if !reader.buffer().is_empty() {
            return Err(invalid());
        }
        left(end)?;
        self.check_network()?;
        drop(guard);
        if !response.close
            && let Some((pool, generation)) = &self.pool
        {
            conn.io = reader.into_inner();
            let mut idle = pool.0.lock();
            if *generation == idle.generation && idle.sockets.len() < MAX_IDLE {
                idle.sockets
                    .push((self.peer, self.network, Instant::now(), conn));
            }
        }
        Ok(reply)
    }

    pub(super) fn pull_path(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{}/stream?token={}",
            self.prefix,
            self.token.as_str()
        ))
    }

    pub(super) fn pull(&self, cancel: &CancellationToken, end: Instant) -> Result<Pull> {
        let head = Zeroizing::new(format!(
            "GET {} HTTP/1.1\r\n{}\r\n",
            self.pull_path().as_str(),
            self.headers
        ));
        let (mut conn, guard) = self.dial(cancel, end, false)?;
        if conn.io.negotiated_protocol().as_deref() == Some(b"h2") {
            return Err(Error::protocol("Sudoku download changed HTTP version"));
        }
        let mut wire = Handshake {
            io: &mut *conn.io,
            end,
        };
        wire.write_all(head.as_bytes())?;
        wire.flush()?;
        let body = stream::HttpStream::response(conn.io, end, true)?;
        left(end)?;
        self.check_network()?;
        drop(guard);
        let registration = cancel.on_cancel_scoped(move || conn.socket.interrupt());
        cancelled(cancel)?;
        Ok(Pull::new(body, self.poll, registration))
    }

    pub(super) fn post(
        &self,
        request: Post,
        bytes: &[u8],
        cancel: &CancellationToken,
        end: Instant,
        mut h2: Option<&mut h2::Channel>,
    ) -> io::Result<()> {
        let token = self.token.as_str();
        let query = Zeroizing::new(match request {
            Post::Data(seq) => format!("seq={seq}&token={token}"),
            Post::Fin => format!("token={token}&fin=1"),
            Post::Close => format!("token={token}&close=1"),
        });
        let mime = if self.poll {
            "text/plain"
        } else {
            "application/octet-stream"
        };
        let path = Zeroizing::new(format!("{}/api/v1/upload?{}", self.prefix, query.as_str()));
        // Each attempt has the same sequence and body, even after a lost ACK.
        for attempt in 0..3 {
            cancelled(cancel)?;
            self.check_network()?;
            let reply = if let Some(conn) = h2.as_deref_mut() {
                conn.post(self, &path, mime, bytes, cancel, end)
            } else {
                self.dial(cancel, end, attempt == 0).map_err(transport_error).and_then(|(conn, guard)| {
                    if conn.io.negotiated_protocol().as_deref() == Some(b"h2") {
                        let mut channel = h2::Channel::new(conn.socket, conn.io, self.poll, end)?;
                        return channel.post(self, &path, mime, bytes, cancel, end);
                    }
                    let head = Zeroizing::new(format!(
                        "POST {} HTTP/1.1\r\n{}Content-Type: {mime}\r\nContent-Length: {}\r\n\r\n",
                        path.as_str(), self.headers, bytes.len()
                    ));
                    self.exchange(conn, guard, &head, bytes, end).map(drop)
                })
            };
            match reply {
                Ok(_) => return self.check_network(),
                Err(e)
                    if attempt == 2
                        || !transient(&e)
                        || h2.as_ref().is_some_and(|conn| !conn.retryable()) =>
                {
                    return Err(e);
                }
                Err(_) => {
                    let backoff = Duration::from_millis(10 << attempt);
                    cancel.wait(backoff.min(left(end)?));
                }
            }
        }
        unreachable!()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;

    #[test]
    fn uploads_reuse_only_live_connections_of_the_same_generation() {
        use crate::engine::outbound::test_peer::accept;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            for requests in [&[1, 2][..], &[3], &[4], &[5]] {
                let socket = accept(&listener, Duration::from_secs(5));
                socket
                    .set_read_timeout(Some(Duration::from_secs(4)))
                    .unwrap();
                let mut wire = BufReader::new(socket);
                for &seq in requests {
                    let mut line = String::new();
                    wire.read_line(&mut line).unwrap();
                    assert_eq!(
                        line,
                        format!("POST /api/v1/upload?seq={seq}&token=abc HTTP/1.1\r\n")
                    );
                    loop {
                        line.clear();
                        assert_ne!(wire.read_line(&mut line).unwrap(), 0);
                        if line == "\r\n" {
                            break;
                        }
                    }
                    let mut body = [0];
                    wire.read_exact(&mut body).unwrap();
                    assert_eq!(body, [seq]);
                    if seq == 1 {
                        wire.get_mut().write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nO\r\n1\r\nK\r\n0\r\n\r\n").unwrap();
                        continue;
                    }
                    let status = if seq == 5 { "409 Conflict" } else { "200 OK" };
                    write!(
                        wire.get_mut(),
                        "HTTP/1.1 {status}\r\nContent-Length: 2\r\n\r\nOK"
                    )
                    .unwrap();
                }
                assert_eq!(wire.read(&mut [0]).unwrap(), 0);
            }
        });
        let pool = Pool::default();
        let client = Client {
            pool: Some((pool.clone(), 0)),
            ..Client::fixture(peer, false)
        };
        let cancel = CancellationToken::new();
        let send = |seq| {
            client.post(
                Post::Data(seq),
                &[seq as u8],
                &cancel,
                Instant::now() + Duration::from_secs(3),
                None,
            )
        };
        send(1).unwrap();
        send(2).unwrap();
        assert_eq!(pool.0.lock().sockets.len(), 1);
        pool.clear();
        send(3).unwrap();
        send(4).unwrap();
        assert!(pool.0.lock().sockets.is_empty());
        assert_eq!(send(5).unwrap_err().kind(), io::ErrorKind::InvalidData);
        worker.join().unwrap();
        let mut stale = client;
        stale.expire_for_test();
        assert_eq!(
            stale
                .post(Post::Close, &[], &cancel, Instant::now() + TIMEOUT, None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
    }

    #[test]
    fn authorize_requires_a_unique_url_safe_token_and_upload_sequences() {
        assert_eq!(
            parse_token(b"token=aZ0_-\ncap=upload-seq")
                .unwrap()
                .as_str(),
            "aZ0_-"
        );
        for body in [
            "token=t",
            "token=\ncap=upload-seq",
            "token=x&fin=1\ncap=upload-seq",
            "token=x\ncap=upload-seq\ntoken=y",
            "token=x\ncap=upload-seq\ncap=bad",
            "token=t\r\nx: 1\ncap=upload-seq",
        ] {
            assert!(parse_token(body.as_bytes()).is_err());
        }
    }
}
