//! Explicit host operations. No module declaration or WASM output can request a probe.
use super::{Error, Instant, Result, TaskRegistry, Value};
use crate::common::{http, socket::DialContext};
use crate::dns::engine_resolver::EngineResolver;
use crate::engine::{config::inspection::canonical_host, resources::https};
use courierust::courierust_http::{HeaderMap, HeaderName, HeaderValue, Method, Request, uri::Url};
use courierust::courierust_tls::TlsConnector;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub enum Measurement<'a> {
    Warp { proxy: SocketAddr },
    Dns { host: &'a str, flush: bool },
    Subscription { url: &'a str, offset_minutes: i16 },
    Speed { mib: u32, offset_minutes: i16 },
    Connectivity,
}

fn failed() -> Error {
    Error::network("Panel measurement failed")
}

fn trace(text: &str, v6: bool) -> Result<Value> {
    let mut fields = nextjson::Map::new();
    for line in text.lines() {
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let valid = match name {
            "ip" => value.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6() == v6),
            "loc" | "colo" => {
                value.len() == if name == "loc" { 2 } else { 3 }
                    && value.bytes().all(|b| b.is_ascii_uppercase())
            }
            "warp" => matches!(value, "off" | "on" | "plus"),
            _ => continue,
        };
        if !valid
            || fields
                .insert(name.into(), Value::String(value.into()))
                .is_some()
        {
            return Err(failed());
        }
    }
    if fields.len() != 4 {
        return Err(failed());
    }
    Ok(Value::Object(fields))
}

// Select the path explicitly. A direct request here could disclose an address
// outside the selected tunnel and report a misleading WARP status.
fn warp(proxy: SocketAddr, end: Instant, tls: &TlsConnector) -> Result<Value> {
    if !proxy.ip().is_loopback() || proxy.port() == 0 {
        return Err(Error::config("Expected a loopback HTTP proxy"));
    }
    let fetch = |v6| -> Result<Value> {
        let url = https(if v6 {
            "https://[2606:4700:4700::1111]/cdn-cgi/trace"
        } else {
            "https://162.159.36.1/cdn-cgi/trace"
        })
        .map_err(|_| failed())?;
        let budget = end
            .checked_duration_since(Instant::now())
            .ok_or_else(failed)?;
        let mut tcp = TcpStream::connect_timeout(&proxy, budget).map_err(|_| failed())?;
        http::establish_connect_tunnel(&mut tcp, &url.host, url.port, end).map_err(|_| failed())?;
        let req = Request::new(Method::GET, url.path_and_query.clone());
        let response =
            http::send_connected(&url, tcp, end, 8192, &req, Some(tls)).map_err(|_| failed())?;
        if response.status() != 200 {
            return Err(failed());
        }
        trace(
            std::str::from_utf8(response.bytes()).map_err(|_| failed())?,
            v6,
        )
    };
    std::thread::scope(|scope| {
        let v6 = std::thread::Builder::new()
            .name("panel-trace6".into())
            .spawn_scoped(scope, || fetch(true))
            .map_err(|_| failed())?;
        let ipv4 = fetch(false).ok();
        let ipv6 = v6.join().map_err(|_| failed())?.ok();
        if ipv4.is_none() && ipv6.is_none() {
            return Err(failed());
        }
        Ok(nextjson::json!({"ipv4":ipv4,"ipv6":ipv6}))
    })
}

fn request(
    dial: &DialContext,
    tls: &TlsConnector,
    url: &Url,
    method: Method,
    limit: usize,
    end: Instant,
) -> Result<http::HttpResponse> {
    let mut req = Request::new(method, url.path_and_query.clone());
    req.headers.insert(
        HeaderName::from_static("accept-encoding"),
        HeaderValue::from_static("identity"),
    );
    req.headers.insert(
        HeaderName::from_static("user-agent"),
        HeaderValue::from_static(concat!("Corduit/", env!("CARGO_PKG_VERSION"))),
    );
    let budget = end
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(failed)?;
    let socket = dial
        .connect_host(&url.host, url.port, budget)
        .map_err(|_| failed())?;
    http::send_connected(url, socket, end, limit, &req, Some(tls)).map_err(|_| failed())
}

fn timestamp() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| failed())
}

fn userinfo(status: u16, headers: &HeaderMap) -> Result<&str> {
    let mut values = headers.get_all("subscription-userinfo");
    let header = values
        .next()
        .and_then(|v| v.to_str().ok())
        .ok_or_else(failed)?;
    if status != 200
        || values.next().is_some()
        || header.is_empty()
        || header.len() > 4096
        || header.contains(char::is_control)
    {
        return Err(failed());
    }
    Ok(header)
}

fn connectivity(dial: &DialContext, end: Instant, tls: &TlsConnector) -> Result<Value> {
    const SITES: [(&str, &str); 5] = [
        ("Baidu", "https://www.baidu.com/"),
        ("Bilibili", "https://www.bilibili.com/"),
        ("Github", "https://www.github.com/"),
        ("Google", "https://www.google.com/generate_204"),
        ("Youtube", "https://www.youtube.com/"),
    ];
    std::thread::scope(|scope| {
        let mut workers = Vec::with_capacity(SITES.len());
        for (name, url) in SITES {
            let url = https(url).map_err(|_| failed())?;
            let worker = std::thread::Builder::new()
                .name("panel-probe".into())
                .spawn_scoped(scope, move || {
                    let start = Instant::now();
                    // A final HTTP error still demonstrates connectivity. Do not follow redirects.
                    request(dial, tls, &url, Method::POST, 1 << 20, end)?;
                    Ok::<_, Error>(start.elapsed().as_millis() as u64)
                })
                .map_err(|_| failed())?;
            workers.push((name, worker));
        }
        let mut timings = nextjson::Map::new();
        for (name, worker) in workers {
            let elapsed = worker.join().map_err(|_| failed())??;
            timings.insert(name.into(), Value::from(elapsed));
        }
        let mut result = nextjson::Map::new();
        result.insert("latency_ms".into(), Value::Object(timings));
        Ok(Value::Object(result))
    })
}

impl TaskRegistry {
    /// Produce a panel context after explicit host selection. HTTPS uses an
    /// independent connection per request and a shared deadline for each batch.
    pub fn measure(
        &self,
        measurement: Measurement<'_>,
        dial: &DialContext,
        resolver: Option<Arc<EngineResolver>>,
        timeout: Duration,
    ) -> Result<Value> {
        self.measure_with(
            measurement,
            dial,
            resolver,
            timeout,
            http::shared_tls_connector,
        )
    }

    fn measure_with(
        &self,
        measurement: Measurement<'_>,
        dial: &DialContext,
        resolver: Option<Arc<EngineResolver>>,
        timeout: Duration,
        connector: impl Fn() -> Arc<TlsConnector>,
    ) -> Result<Value> {
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err(Error::config(
                "Expected a measurement timeout of at most 30 seconds",
            ));
        }
        let permit = self
            .measuring
            .try_lock()
            .ok_or_else(|| Error::config("Panel measurement busy"))?;
        if Arc::strong_count(&permit) != 1 {
            return Err(Error::config("Panel measurement busy"));
        }
        let end = Instant::now() + timeout;
        let guarded = |dial: &DialContext| {
            dial.with_lookup_guard(Arc::clone(&permit))
                .map_err(|_| failed())
        };
        match measurement {
            Measurement::Warp { proxy } => warp(proxy, end, &connector()),
            Measurement::Dns { host, flush } => {
                let host = canonical_host(host)
                    .filter(|s| s.parse::<std::net::IpAddr>().is_err())
                    .ok_or_else(|| Error::config("Expected a DNS name"))?;
                let resolver =
                    resolver.ok_or_else(|| Error::config("Missing engine DNS resolver"))?;
                if flush {
                    resolver
                        .clear_memory_cache()
                        .map_err(|_| Error::config("Expected a volatile engine DNS cache"))?;
                }
                let start = Instant::now();
                let budget = end
                    .checked_duration_since(start)
                    .filter(|d| !d.is_zero())
                    .ok_or_else(failed)?;
                guarded(&DialContext::new(Some(resolver), false))?
                    .resolve_host(&host, 0, budget)
                    .map_err(|_| failed())?;
                if Instant::now() >= end {
                    return Err(failed());
                }
                Ok(
                    nextjson::json!({"latency_ms":start.elapsed().as_millis() as u64, "flushed":flush}),
                )
            }
            Measurement::Subscription {
                url,
                offset_minutes,
            } => {
                super::check_clock(0, offset_minutes)?;
                let url = https(url)
                    .map_err(|_| Error::config("Expected a single HTTPS subscription URL"))?;
                let response = request(&guarded(dial)?, &connector(), &url, Method::HEAD, 0, end)?;
                let header = userinfo(response.status(), response.headers())?;
                Ok(
                    nextjson::json!({"subscription_userinfo":header,"unix_seconds":timestamp()?,"offset_minutes":offset_minutes}),
                )
            }
            Measurement::Speed {
                mib,
                offset_minutes,
            } => {
                super::check_clock(0, offset_minutes)?;
                if !(1..=4).contains(&mib) {
                    return Err(Error::config("Expected a test size of 1..=4 MiB"));
                }
                let bytes = (mib as usize) << 20;
                let dial = guarded(dial)?;
                let url = https(&format!(
                    "https://speed.cloudflare.com/__down?bytes={bytes}"
                ))
                .map_err(|_| failed())?;
                let start = Instant::now();
                let response = request(&dial, &connector(), &url, Method::GET, bytes, end)?;
                let elapsed = start.elapsed().as_millis() as u64;
                if response.status() != 200
                    || response.bytes().len() != bytes
                    || elapsed == 0
                    || response.headers().contains_key("content-range")
                    || response
                        .headers()
                        .get_all("content-encoding")
                        .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
                {
                    return Err(failed());
                }
                drop(response);
                let ping = https("https://cp.cloudflare.com/generate_204").map_err(|_| failed())?;
                let start = Instant::now();
                if request(&dial, &connector(), &ping, Method::GET, 0, end)?.status() != 204 {
                    return Err(failed());
                }
                Ok(
                    nextjson::json!({"bytes":bytes,"elapsed_ms":elapsed,"latency_ms":start.elapsed().as_millis() as u64,"unix_seconds":timestamp()?,"offset_minutes":offset_minutes}),
                )
            }
            Measurement::Connectivity => connectivity(&guarded(dial)?, end, &connector()),
        }
    }
}

#[cfg(all(test, feature = "tls"))]
mod peer;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::engine_resolver::{EngineDnsSettings, testing::spawn_udp_server};
    use std::sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    };

    #[test]
    fn trace_uses_only_the_requested_proxy_and_releases_no_extra_fields() {
        use std::io::{BufRead, BufReader, Write};
        let data = "ip=192.0.2.1\r\ncolo=HKG\r\nloc=HK\r\nwarp=plus\r\nextra=ignored\r\n";
        assert!(trace(data, true).is_err());
        assert!(trace(&format!("{data}warp=off\n"), false).is_err());
        let sample = trace(data, false).unwrap();
        assert_eq!(sample["warp"].as_str(), Some("plus"));
        assert!(sample.get("extra").is_none());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        let tls = http::shared_tls_connector();
        assert!(warp("192.0.2.1:80".parse().unwrap(), end, &tls).is_err());
        listener.set_nonblocking(true).unwrap();
        let worker = std::thread::spawn(move || {
            let mut heads = Vec::new();
            while heads.len() < 2 && Instant::now() < end {
                let (mut socket, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(e) => panic!("{e}"),
                };
                socket.set_nonblocking(false).unwrap();
                let timeout = Some(Duration::from_secs(2));
                socket.set_read_timeout(timeout).unwrap();
                socket.set_write_timeout(timeout).unwrap();
                let mut reader = BufReader::new(&socket);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                heads.push(line);
                for line in reader.lines() {
                    if line.unwrap().is_empty() {
                        break;
                    }
                }
                socket
                    .write_all(
                        b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
                    )
                    .unwrap();
            }
            heads.sort();
            heads
        });
        assert!(warp(addr, end, &tls).is_err());
        assert_eq!(
            worker.join().unwrap(),
            [
                "CONNECT 162.159.36.1:443 HTTP/1.1\r\n",
                "CONNECT [2606:4700:4700::1111]:443 HTTP/1.1\r\n"
            ]
        );
    }

    #[test]
    fn dns_probe_flushes_only_the_selected_engine_and_checks_before_reset() {
        let calls = Arc::new(AtomicU8::new(0));
        let count = calls.clone();
        let (port, _worker) = spawn_udp_server(move |_| {
            let last = count.fetch_add(1, Ordering::Relaxed) + 1;
            Some(std::net::Ipv4Addr::new(192, 0, 2, last))
        });
        let build = || {
            EngineResolver::from_settings(EngineDnsSettings {
                nameservers: vec![format!("udp://127.0.0.1:{port}")],
                ..Default::default()
            })
            .unwrap()
        };
        let (resolver, other) = (Arc::new(build()), build());
        let registry = TaskRegistry::default();
        let run = |host: &str, flush| {
            registry.measure(
                Measurement::Dns { host, flush },
                &DialContext::current(),
                Some(resolver.clone()),
                Duration::from_secs(3),
            )
        };
        let name = "sample.test";
        let original = other.resolve_ips(name, false).unwrap();
        assert_eq!(run(name, false).unwrap()["flushed"].as_bool(), Some(false));
        assert!(run("127.0.0.1", true).is_err());
        run(name, false).unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        assert_eq!(run(name, true).unwrap()["flushed"].as_bool(), Some(true));
        assert_eq!(other.resolve_ips(name, false).unwrap(), original);
        assert_eq!(calls.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn timed_out_dns_keeps_the_measurement_slot_until_the_worker_finishes() {
        use std::sync::mpsc;
        let (entered, seen) = mpsc::channel();
        let (resume, hold) = mpsc::channel();
        let (port, _worker) = spawn_udp_server(move |_| {
            entered.send(()).unwrap();
            hold.recv_timeout(Duration::from_secs(4)).unwrap();
            Some(std::net::Ipv4Addr::new(192, 0, 2, 1))
        });
        let resolver = Arc::new(
            EngineResolver::from_settings(EngineDnsSettings {
                nameservers: vec![format!("127.0.0.1:{port}")],
                query_budget_ms: 4000,
                ..Default::default()
            })
            .unwrap(),
        );
        let registry = TaskRegistry::default();
        let run = |host, timeout| {
            registry.measure(
                Measurement::Dns { host, flush: false },
                &DialContext::current(),
                Some(resolver.clone()),
                timeout,
            )
        };
        let start = Instant::now();
        assert!(run("slow.test", Duration::from_millis(150)).is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
        seen.recv_timeout(Duration::from_secs(2)).unwrap();
        for _ in 0..10 {
            assert!(
                run("localhost", Duration::from_secs(1))
                    .unwrap_err()
                    .to_string()
                    .contains("busy")
            );
        }
        resume.send(()).unwrap();
        let end = Instant::now() + Duration::from_secs(3);
        while Arc::strong_count(&registry.measuring.lock()) != 1 {
            assert!(Instant::now() < end);
            std::thread::yield_now();
        }
        assert!(run("localhost", Duration::from_secs(1)).is_ok());
    }

    #[test]
    fn subscription_headers_require_one_success_and_no_redirect() {
        let mut fields = HeaderMap::new();
        assert!(userinfo(200, &fields).is_err());
        let key = HeaderName::from_static("subscription-userinfo");
        fields.insert(
            key.clone(),
            HeaderValue::from_static("upload=1; download=2; total=3"),
        );
        assert!(userinfo(302, &fields).is_err());
        assert_eq!(
            userinfo(200, &fields).unwrap(),
            "upload=1; download=2; total=3"
        );
        fields.append(key, HeaderValue::from_static("upload=4"));
        assert!(userinfo(200, &fields).is_err());
    }
}
