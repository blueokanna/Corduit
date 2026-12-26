//! One authenticated DNS exchange per selected UDP association.
use crate::common::stream::handshake::left;
use crate::dns::engine_resolver::proxied::{QuicQuery, QuicReply};
use crate::protocol::quic::{ClientConfig, ClientConnection, QuicClient, QuicRecvStream, Tunnel};
use std::io;
use std::net::SocketAddr;
use std::time::Instant;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid DNS over QUIC frame")
}

pub(super) fn exchange(
    address: SocketAddr,
    tunnel: Tunnel,
    request: QuicQuery<'_>,
) -> io::Result<QuicReply> {
    let QuicQuery {
        identity,
        post,
        wire: query,
        end,
        cancel,
        roots,
    } = request;
    let h3 = post.is_some();
    let size = u16::try_from(query.len()).map_err(|_| invalid())?;
    let mut config = ClientConfig::new(address, identity.to_owned());
    if !h3 {
        config.alpn[0] = "doq".to_owned();
    }
    config.handshake_timeout = left(end)?;
    config.idle_timeout = config.handshake_timeout;
    config.max_concurrent_bidi_streams = 0;
    config.max_concurrent_uni_streams = if h3 { 8 } else { 0 };
    config.initial_max_data = 256 * 1024;
    config.initial_max_stream_data = 128 * 1024;
    let connection = QuicClient::connect_tunnel(config, tunnel, roots.clone(), cancel, end)
        .map_err(io::Error::other)?;
    if let Some((authority, path)) = post {
        let (headers, body) =
            crate::engine::outbound::dns_post(connection, authority, path, query, end)
                .map_err(io::Error::other)?;
        return Ok(QuicReply::Http(headers, body));
    }
    let result = doq(&connection, query, size, end);
    connection.close();
    result
}

fn read_exact(stream: &mut QuicRecvStream, mut dst: &mut [u8], end: Instant) -> io::Result<()> {
    while !dst.is_empty() {
        let n = stream.read_with_deadline(dst, end)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        dst = &mut dst[n..];
    }
    Ok(())
}

fn doq(
    connection: &ClientConnection,
    query: &[u8],
    size: u16,
    end: Instant,
) -> io::Result<QuicReply> {
    let (mut tx, mut rx) = connection
        .open_bi_until(Some(end))
        .map_err(io::Error::other)?;
    let mut frame = Vec::with_capacity(query.len() + 2);
    frame.extend_from_slice(&size.to_be_bytes());
    frame.extend_from_slice(query);
    tx.queue_control(&frame, end)?;
    tx.finish()?;
    let mut length = [0; 2];
    read_exact(&mut rx, &mut length, end)?;
    let size = u16::from_be_bytes(length);
    if size < 12 {
        return Err(invalid());
    }
    let mut message = vec![0; usize::from(size)];
    read_exact(&mut rx, &mut message, end)?;
    // RFC 9250 only permits multiple responses for zone transfers, which
    // the single-answer resolver cannot represent. Require FIN here.
    if rx.read_with_deadline(&mut [0], end)? != 0 {
        return Err(invalid());
    }
    Ok(QuicReply::Doq(message))
}
