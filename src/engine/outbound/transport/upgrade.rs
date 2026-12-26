//! HTTPUpgrade negotiates a raw stream. Only its HTTP header tokens resemble WebSocket.
use crate::common::stream::{BoxStream, PrefixedStream, handshake::Handshake};
use crate::engine::config::transport::HttpOptions;
use crate::engine::error::{Error, Result};
use std::io::Write;
use std::time::{Duration, Instant};

pub(super) fn open(
    mut stream: BoxStream,
    http: &HttpOptions,
    budget: Duration,
) -> Result<BoxStream> {
    if stream
        .negotiated_protocol()
        .is_some_and(|p| p != b"http/1.1")
    {
        return Err(Error::protocol("HTTPUpgrade requires HTTP/1.1"));
    }
    let end = Instant::now() + budget;
    let mut request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n",
        http.path, http.host
    );
    // Transport::parse validates the request target, authority and all custom fields.
    for (name, value) in &http.headers {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    let mut io = Handshake {
        io: &mut *stream,
        end,
    };
    io.write_all(request.as_bytes())?;
    io.flush()?;
    let prefix = super::super::http::read_head(&mut io, end, validate)?;
    if prefix.is_empty() {
        Ok(stream)
    } else {
        Ok(Box::new(PrefixedStream::new(prefix, stream)))
    }
}

fn validate(status: u16, head: &str) -> Result<()> {
    (status == 101 && crate::protocol::ws::valid_upgrade(head, None, None))
        .then_some(())
        .ok_or_else(|| Error::protocol("Invalid HTTPUpgrade response"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserves_early_data_and_requires_a_raw_upgrade() {
        let good = "HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive, UpGrade\r\nUpgrade: WebSocket\r\n";
        let data = format!("HTTP/1.1 103 Early Hints\r\n\r\n{good}\r\n\0payload");
        let prefix = super::super::super::http::read_head(
            &mut data.as_bytes(),
            Instant::now() + Duration::from_secs(1),
            validate,
        )
        .unwrap();
        assert_eq!(prefix, b"\0payload");
        for bad in [
            "Connection: close",
            "Content-Length: 1",
            "Upgrade: h2c",
            "Sec-WebSocket-Accept: xyz",
            " x: folded",
        ] {
            assert!(validate(101, &format!("{good}{bad}\r\n\r\n")).is_err());
        }
        assert!(validate(101, &good.replace("UpGrade", "upgraded")).is_err());
        assert!(validate(200, good).is_err());
    }
}
