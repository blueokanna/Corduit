//! A single authenticated HTTP/1.1 session pins the path, remote address and
//! measurement origin across metadata, download and upload. No redirects.
use super::{Corduit, outbound::OutboundProxy, target::TargetAddr};
use crate::common::{
    cancel::CancellationToken,
    http_probe::{HttpProbe, ProbeStream},
    socket::{DialContext, DnsRole},
    stream::BoxStream,
};
use courierust::{
    courierust_h1 as h1,
    courierust_io::{BufReader, Read, Write},
};
use nextjson::{NsonSerialize, Value};
use std::{
    cell::RefCell,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const HOST: &str = "speed.cloudflare.com";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TIMEOUT: Duration = Duration::from_secs(45);
const DOWN: usize = 8 * 1024 * 1024;
const UP: usize = 2 * 1024 * 1024;
const BLOCK: usize = 16 * 1024;
static ACTIVE: AtomicBool = AtomicBool::new(false);
struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {
        ACTIVE.store(false, Ordering::Release);
    }
}

#[derive(Debug, NsonSerialize)]
pub struct Measurement {
    pub path: String,
    pub tag: Option<String>,
    pub ip: String,
    pub isp: Option<String>,
    pub city: Option<String>,
    pub server_operator: String,
    pub server_city: Option<String>,
    pub colo: Option<String>,
    pub latency_ms: f64,
    pub download_mbps: f64,
    pub upload_mbps: f64,
    pub download_bytes: u64,
    pub upload_bytes: u64,
}

pub struct Path(Transport);
enum Transport {
    Direct(DialContext),
    Proxy {
        outbound: Arc<dyn OutboundProxy>,
        dns: Option<DialContext>,
    },
}
impl Path {
    pub fn system() -> Self {
        Self(Transport::Direct(
            DialContext::current().for_role(DnsRole::Direct),
        ))
    }
    pub fn direct(engine: &Corduit) -> Self {
        Self(Transport::Direct(
            engine.dial_context().for_role(DnsRole::Direct),
        ))
    }
    pub fn proxy(engine: &Corduit, tag: &str) -> Result<Self, String> {
        let proxy = engine
            .proxy_manager()
            .outbound_manager()
            .get_proxy(tag)
            .ok_or("unknown speed test proxy")?;
        if proxy.as_direct().is_some() || proxy.is_reject() {
            return Err("speed test requires a proxy outbound".into());
        }
        let dns = if engine.config().dns.concurrent_encrypted_dns {
            let resolver = engine
                .dns_resolver()
                .ok_or("speed test DNS is unavailable")?;
            Some(DialContext::new(Some(resolver), false))
        } else {
            None
        };
        Ok(Self(Transport::Proxy {
            outbound: proxy,
            dns,
        }))
    }

    fn open(&self, cancel: &CancellationToken) -> Result<BoxStream, String> {
        match &self.0 {
            Transport::Direct(dial) => dial
                .connect_host_with_cancel(HOST, 443, CONNECT_TIMEOUT, Some(cancel))
                .map(|dial| Box::new(dial.stream) as BoxStream)
                .map_err(|e| format!("direct connect: {e}")),
            Transport::Proxy { outbound, dns } => {
                let dial = |target: &TargetAddr| {
                    crate::common::socket::with_dial_cancel(cancel, || {
                        if let Some(group) = outbound.as_group() {
                            group.dial_selected_tcp(cancel, target, true)
                        } else {
                            outbound
                                .tcp_dialer()
                                .ok_or_else(|| {
                                    super::error::Error::config("proxy requires a TCP tunnel")
                                })?
                                .dial_tcp(cancel, target)
                        }
                    })
                };
                let Some(dns) = dns else {
                    return dial(&TargetAddr::Domain(HOST.to_owned(), 443))
                        .map_err(|e| format!("speed test tunnel: {e}"));
                };
                let addresses = dns
                    .resolve_host_with_cancel(HOST, 443, CONNECT_TIMEOUT, Some(cancel))
                    .map_err(|e| format!("speed test DNS: {e}"))?;
                let mut failure = "speed test DNS returned no addresses".to_owned();
                for address in addresses.into_iter().take(8) {
                    if cancel.is_cancelled() {
                        return Err("speed test cancelled".into());
                    }
                    match dial(&TargetAddr::Ip(address)) {
                        Ok(stream) => return Ok(stream),
                        Err(error) if error.retryable_dial() => {
                            failure = format!("speed test tunnel: {error}");
                        }
                        Err(error) => return Err(format!("speed test tunnel: {error}")),
                    }
                }
                Err(failure)
            }
        }
    }

    /// Blocks the caller. Only one test may consume the link at a time.
    pub fn measure(&self) -> Result<Measurement, String> {
        self.measure_cancellable(&CancellationToken::new())
    }

    pub fn measure_cancellable(&self, cancel: &CancellationToken) -> Result<Measurement, String> {
        if cancel.is_cancelled() {
            return Err("speed test cancelled".into());
        }
        if ACTIVE.swap(true, Ordering::AcqRel) {
            return Err("another speed test is active".into());
        }
        let _guard = Guard;
        self.measure_with(&crate::common::http::shared_tls_connector(), cancel)
    }

    pub(super) fn measure_with(
        &self,
        connector: &courierust::courierust_tls::TlsConnector,
        caller: &CancellationToken,
    ) -> Result<Measurement, String> {
        let cancel = CancellationToken::new();
        let signal = cancel.clone();
        let _caller = caller.on_cancel_scoped(move || signal.cancel());
        let stop = cancel.clone();
        let _timeout = crate::common::timer::after(TIMEOUT, move || stop.cancel());
        let probe = HttpProbe::new("https://speed.cloudflare.com/meta", TIMEOUT)
            .map_err(|e| e.to_string())?;
        let stream = self.open(&cancel)?;
        let _interrupt = stream.shared_handle().map(|handle| {
            cancel.on_cancel_scoped(move || {
                let _ = handle.shutdown(std::net::Shutdown::Both);
            })
        });
        let socket = RefCell::new(probe.cancellable_stream(stream, cancel.clone()));
        let io = ProbeStream(&socket);
        let mut tls = connector
            .connect(HOST, io, io)
            .map_err(|e| format!("speed test TLS: {e}"))?;
        let tag = match &self.0 {
            Transport::Direct(_) => None,
            Transport::Proxy { outbound, .. } => Some(outbound.tag().to_owned()),
        };
        let result = measure(&mut tls, tag)?;
        if cancel.is_cancelled() {
            return Err("speed test cancelled or timed out".into());
        }
        probe.remaining().map_err(|e| e.to_string())?;
        Ok(result)
    }
}

fn field(v: &Value, name: &str) -> Option<String> {
    v.get(name)?
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 160 && !s.contains(char::is_control))
        .map(str::to_owned)
}

fn measure<S: Read + Write>(stream: &mut S, tag: Option<String>) -> Result<Measurement, String> {
    let mut buf = vec![0; BLOCK];
    let start = Instant::now();
    let meta = exchange(stream, "/meta", 0, None, &mut buf)?;
    let latency_ms = start.elapsed().as_secs_f64() * 1000.;
    let crate::common::json_map::CheckedValue(meta) =
        nextjson::from_slice(&meta).map_err(|_| "invalid speed test metadata")?;
    let ip = field(&meta, "clientIp")
        .and_then(|ip| ip.parse::<IpAddr>().ok())
        .ok_or("speed test endpoint did not report an IP")?;
    let mut server_city = meta
        .get("colo")
        .and_then(|v| field(v, "city"))
        .or_else(|| field(&meta, "coloCity"));
    let colo = meta
        .get("colo")
        .and_then(|v| field(v, "iata"))
        .or_else(|| field(&meta, "colo"));
    let down = Instant::now();
    exchange(
        stream,
        &format!("/__down?bytes={DOWN}"),
        0,
        Some(DOWN),
        &mut buf,
    )?;
    let download_mbps = rate(DOWN, down.elapsed())?;
    getrandom::fill(&mut buf).map_err(|_| "upload buffer initialization failed")?;
    let up = Instant::now();
    exchange(stream, "/__up", UP, None, &mut buf)?;
    let upload_mbps = rate(UP, up.elapsed())?;
    if server_city.is_none()
        && let Some(code) = &colo
        && let Ok(locations) = exchange(stream, "/locations", 0, None, &mut buf)
        && let Ok(crate::common::json_map::CheckedValue(Value::Array(rows))) =
            nextjson::from_slice(&locations)
    {
        server_city = rows
            .iter()
            .find(|v| v.get("iata").and_then(Value::as_str) == Some(code.as_str()))
            .and_then(|v| field(v, "city"));
    }
    Ok(Measurement {
        path: if tag.is_some() { "proxy" } else { "direct" }.to_owned(),
        tag,
        ip: ip.to_string(),
        isp: field(&meta, "asOrganization"),
        city: field(&meta, "city"),
        server_operator: "Cloudflare".into(),
        server_city,
        colo,
        latency_ms,
        download_mbps,
        upload_mbps,
        download_bytes: DOWN as u64,
        upload_bytes: UP as u64,
    })
}

fn rate(bytes: usize, time: Duration) -> Result<f64, String> {
    if time.is_zero() {
        return Err("insufficient clock resolution".into());
    }
    Ok(bytes as f64 * 8. / time.as_secs_f64() / 1_000_000.)
}

fn exchange<S: Read + Write>(
    stream: &mut S,
    path: &str,
    upload: usize,
    expected: Option<usize>,
    buf: &mut [u8],
) -> Result<Vec<u8>, String> {
    let method = if upload == 0 { "GET" } else { "POST" };
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: Corduit/{}\r\nReferer: https://{HOST}/\r\nAccept-Encoding: identity\r\nCache-Control: no-store\r\nContent-Length: {upload}\r\nConnection: keep-alive\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    let io = |e: courierust::courierust_error::Error| format!("speed test {path}: {e}");
    stream.write_all(head.as_bytes()).map_err(io)?;
    let mut left = upload;
    while left > 0 {
        let n = left.min(buf.len());
        stream.write_all(&buf[..n]).map_err(io)?;
        left -= n;
    }
    stream.flush().map_err(io)?;
    let mut input = BufReader::new(stream, BLOCK);
    let line = input.read_until(b'\n', 4096).map_err(io)?;
    let (status, _) =
        h1::parse_status_line(line.strip_suffix(b"\r\n").ok_or("invalid status line")?)
            .map_err(io)?;
    let headers = h1::read_headers(&mut input).map_err(io)?;
    if status.as_u16() != 200 && !(upload > 0 && status.as_u16() == 204) {
        return Err(format!("speed test {path} HTTP {}", status.as_u16()));
    }
    if headers
        .get("content-encoding")
        .is_some_and(|v| v.to_str().ok() != Some("identity"))
    {
        return Err("unexpected content encoding".into());
    }
    let mut bytes = Vec::new();
    let mut total = 0;
    let mut consume = |input: &mut BufReader<&mut S>, mut n: usize| -> Result<(), String> {
        let max = expected.unwrap_or(if path == "/locations" {
            256 * 1024
        } else {
            16 * 1024
        });
        if n > max - total {
            return Err("oversized speed test response".into());
        }
        total += n;
        while n > 0 {
            let len = n.min(buf.len());
            input.read_exact_into(&mut buf[..len]).map_err(io)?;
            if expected.is_none() {
                bytes.extend_from_slice(&buf[..len]);
            }
            n -= len;
        }
        Ok(())
    };
    match h1::body_length(&headers, None, Some(status)).map_err(io)? {
        h1::BodyLen::None if status.as_u16() == 204 => (),
        h1::BodyLen::None => return Err("unframed response on persistent connection".into()),
        h1::BodyLen::Length(n) => consume(&mut input, n)?,
        h1::BodyLen::Chunked => {
            let mut chunks = 0;
            loop {
                let line = input.read_until(b'\n', 256).map_err(io)?;
                let size =
                    std::str::from_utf8(line.strip_suffix(b"\r\n").ok_or("invalid chunk header")?)
                        .map_err(|_| "invalid chunk")?
                        .split(';')
                        .next()
                        .unwrap();
                if !size.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("invalid chunk size".into());
                }
                let size = usize::from_str_radix(size, 16).map_err(|_| "invalid chunk size")?;
                if size == 0 {
                    h1::read_headers(&mut input).map_err(io)?;
                    break;
                }
                chunks += 1;
                if chunks > 65536 {
                    return Err("too many chunks".into());
                }
                consume(&mut input, size)?;
                if input.read_u16().map_err(io)? != 0x0d0a {
                    return Err("invalid chunk delimiter".into());
                }
            }
        }
    }
    if expected.is_some_and(|n| n != total) {
        return Err("incomplete speed test response".into());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::config::Config;
    use courierust::courierust_error::Error;
    use courierust::courierust_io::SliceReader;

    struct Response<'a>(SliceReader<'a>);
    impl Read for Response<'_> {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
            self.0.read(buf)
        }
    }
    impl Write for Response<'_> {
        fn write(&mut self, buf: &[u8]) -> Result<usize, Error> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> Result<(), Error> {
            Ok(())
        }
    }

    #[test]
    fn speed_path_rejects_redirects_short_bodies_and_ambiguous_framing() {
        for response in [
            "302 Found\r\nLocation: https://other.test/\r\nContent-Length: 4\r\n\r\ndata",
            "200 OK\r\nContent-Length: 4\r\n\r\nabc",
            "200 OK\r\nContent-Length: 5\r\n\r\nextra",
            "200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n4\r\ndata\r\n0\r\n\r\n",
            "200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndata\r\n0\r\n",
            "200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        ] {
            let wire = format!("HTTP/1.1 {response}");
            let mut input = Response(SliceReader::new(wire.as_bytes()));
            assert!(
                exchange(&mut input, "/", 0, Some(4), &mut [0; 16]).is_err(),
                "{response}"
            );
        }
    }

    #[test]
    fn cancelled_speed_test_never_opens_a_connection() {
        let token = CancellationToken::new();
        token.cancel();
        assert_eq!(
            Path::system().measure_cancellable(&token).unwrap_err(),
            "speed test cancelled"
        );
    }

    #[test]
    fn speed_path_cancellation_during_direct_dns_discards_the_late_answer() {
        crate::common::socket::assert_lookup_cancelled(DnsRole::Direct, HOST, |_, token| {
            let result = Path::system().open(token);
            assert!(result.is_err() && token.is_cancelled());
        });
    }

    #[test]
    fn speed_path_cancellation_follows_the_proxy_dial_but_not_the_next_request() {
        use crate::engine::outbound::HttpOutbound;
        crate::common::socket::assert_lookup_cancelled(
            DnsRole::ProxyServer,
            "entry.test",
            |port, token| {
                let config = Config::import_yaml(&format!(
                "proxies:\n  - {{name: tunnel, type: http, server: entry.test, port: {port}}}\nrules: ['MATCH,tunnel']"
            )).unwrap().config;
                let entry = config
                    .outbounds
                    .into_iter()
                    .find(|x| x.tag == "tunnel")
                    .unwrap();
                let proxy = Path(Transport::Proxy {
                    outbound: Arc::new(HttpOutbound::new(entry).unwrap()),
                    dns: None,
                });
                let dial = DialContext::current().for_role(DnsRole::ProxyServer);
                let result = dial.scope(|| proxy.open(token));
                assert!(result.is_err() && token.is_cancelled());
                assert_eq!(
                    dial.resolve_host("[::1]", port, TIMEOUT).unwrap()[0].port(),
                    port
                );
            },
        );
    }

    #[test]
    fn speed_path_never_uses_a_nested_direct_selection() {
        let profile=Config::import_yaml("proxy-groups:\n  - { name: choice, type: select, proxies: [DIRECT] }\n  - { name: outer, type: select, proxies: [choice] }\nrules: ['MATCH,outer']").unwrap();
        let engine = Corduit::new(profile.config).unwrap();
        assert!(Path::proxy(&engine, "DIRECT").is_err());
        assert!(Path::proxy(&engine, "REJECT").is_err());
        assert!(Path::proxy(&engine, "missing").is_err());
        let error = Path::proxy(&engine, "outer")
            .unwrap()
            .open(&CancellationToken::new())
            .err()
            .unwrap();
        assert!(error.contains("DIRECT"), "{error}");
    }

    #[test]
    #[ignore = "live Cloudflare endpoint, transmits an 8 MiB download and a 2 MiB upload"]
    fn speed_path_public_direct() {
        let result = Path::system().measure().unwrap();
        assert!(result.download_mbps > 0. && result.upload_mbps > 0.);
        assert!(result.ip.parse::<IpAddr>().is_ok());
        assert!(result.server_city.is_some());
    }
}
