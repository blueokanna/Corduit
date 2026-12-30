//! Loopback SOCKS5 benchmark. Only the proxy process is sampled for memory.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const CONNECTIONS: usize = 128;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const CHUNK: usize = 64 * 1024;
const CHUNKS: usize = 4096;
const PARALLEL: usize = 8;
const CHUNKS_PER_STREAM: usize = CHUNKS / PARALLEL;
const PARALLEL_BYTES: usize = CHUNK * CHUNKS_PER_STREAM * PARALLEL;
const _: () = assert!(CHUNKS.is_multiple_of(PARALLEL));

fn serve(port: u16, policy: Option<&str>) {
    let profile = format!(
        r#"{{
            "general": {{"mode":"direct", "log_level":"warn"}},
            "inbounds": [{{"type":"socks5", "tag":"bench", "listen":"127.0.0.1", "port":{port}}}],
            "outbounds": [{{"type":"direct", "tag":"DIRECT"}}],
            "rules": [{{"type":"match", "outbound":"DIRECT"}}]
        }}"#
    );
    let config = match policy {
        Some(policy) => relay::rules::config(port, policy),
        None => nextjson::from_str(&profile).unwrap(),
    };
    serve_engine(corduit::Corduit::new(config).unwrap());
}

fn serve_engine(engine: corduit::Corduit) {
    engine.start().unwrap();
    let _ = io::stdin().read(&mut [0]);
    engine.stop().unwrap();
    #[cfg(all(windows, feature = "relay-diagnostics"))]
    if let Some(stats) = corduit::common::stream::windows_relay_io_stats() {
        eprintln!("relay_io={}", nextjson::to_string(&stats).unwrap());
    }
}

struct Proxy(Child);

impl Drop for Proxy {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let start = Instant::now();
        while let Ok(None) = self.0.try_wait() {
            if start.elapsed() > IO_TIMEOUT {
                let _ = self.0.kill();
                let _ = self.0.wait();
                eprintln!("proxy shutdown timed out");
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn start_proxy() -> (SocketAddr, u32, Option<Proxy>) {
    start_proxy_with_policy(None)
}

fn start_proxy_with_policy(policy: Option<&str>) -> (SocketAddr, u32, Option<Proxy>) {
    if let Ok(addr) = std::env::var("CORDUIT_BENCH_PROXY") {
        let addr: SocketAddr = addr.parse().expect("SOCKS5 socket address");
        assert!(
            addr.ip().is_loopback(),
            "only loopback proxies are supported"
        );
        let pid = std::env::var("CORDUIT_BENCH_PID").expect("proxy process ID");
        return (addr, pid.parse().unwrap(), None);
    }
    let addr = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap();
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .arg("--serve")
        .arg(addr.port().to_string())
        .stdin(Stdio::piped());
    if let Some(policy) = policy {
        command.arg(policy);
    }
    let mut proxy = Proxy(command.spawn().unwrap());
    let start = Instant::now();
    loop {
        assert!(proxy.0.try_wait().unwrap().is_none(), "proxy exited early");
        if TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_ok() {
            return (addr, proxy.0.id(), Some(proxy));
        }
        assert!(start.elapsed() < IO_TIMEOUT, "proxy startup timed out");
        std::thread::sleep(Duration::from_millis(20));
    }
}

struct Sample {
    rss: u64,
    cpu_ms: u64,
    #[cfg(windows)]
    private: u64,
}

#[cfg(not(target_os = "ios"))]
fn sample(pid: u32) -> Sample {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
    let pid = Pid::from_u32(pid);
    let mut sys = System::new().unwrap();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing()
            .with_memory()
            .with_cpu()
            .without_tasks(),
    );
    let process = sys.process(pid).expect("proxy process");
    let rss = process.memory();
    assert_ne!(rss, 0, "proxy memory is unavailable");
    Sample {
        rss,
        cpu_ms: process.accumulated_cpu_time(),
        // sysinfo's Windows implementation reports PrivateUsage here.
        #[cfg(windows)]
        private: process.virtual_memory(),
    }
}

#[cfg(target_os = "ios")]
fn sample(_: u32) -> Sample {
    panic!("this benchmark requires a desktop host")
}

fn connect(proxy: SocketAddr, ip: Ipv4Addr, port: u16) -> Option<TcpStream> {
    connect_observed(proxy, ip, port, || {})
}

fn connect_observed(
    proxy: SocketAddr,
    ip: Ipv4Addr,
    port: u16,
    mark: impl FnMut(),
) -> Option<TcpStream> {
    assert!(ip.is_loopback());
    let [a, b, c, d] = ip.octets();
    connect_request(proxy, &[1, a, b, c, d], port, mark)
}

fn connect_request(
    proxy: SocketAddr,
    address: &[u8],
    port: u16,
    mut mark: impl FnMut(),
) -> Option<TcpStream> {
    let mut client = TcpStream::connect_timeout(&proxy, IO_TIMEOUT).unwrap();
    client.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    client.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
    mark();
    client.write_all(&[5, 1, 0]).unwrap();
    let mut hello = [0; 2];
    client.read_exact(&mut hello).unwrap();
    assert_eq!(hello, [5, 0]);
    mark();
    let mut request = [0; 3 + 1 + 1 + 255 + 2];
    let size = 3 + address.len();
    request[..3].copy_from_slice(&[5, 1, 0]);
    request[3..size].copy_from_slice(address);
    request[size..size + 2].copy_from_slice(&port.to_be_bytes());
    client.write_all(&request[..size + 2]).unwrap();
    let mut reply = [0; 4];
    client.read_exact(&mut reply).unwrap();
    assert_eq!([reply[0], reply[2]], [5, 0]);
    let count = match reply[3] {
        1 => 6,
        4 => 18,
        3 => {
            let mut len = [0];
            client.read_exact(&mut len).unwrap();
            usize::from(len[0]) + 2
        }
        _ => panic!("invalid SOCKS5 address type"),
    };
    client.read_exact(&mut [0; 257][..count]).unwrap();
    (reply[1] == 0).then_some(client)
}

fn tunnel(proxy: SocketAddr, target: &TcpListener) -> (TcpStream, TcpStream) {
    let client = connect(
        proxy,
        Ipv4Addr::LOCALHOST,
        target.local_addr().unwrap().port(),
    )
    .unwrap();
    verify_tunnel(client, target)
}

fn verify_tunnel(mut client: TcpStream, target: &TcpListener) -> (TcpStream, TcpStream) {
    client.write_all(&[0xa5]).unwrap();
    let start = Instant::now();
    let mut server = loop {
        match target.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && start.elapsed() < IO_TIMEOUT => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("failed to accept proxy connection: {e}"),
        }
    };
    server.set_nonblocking(false).unwrap();
    server.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    server.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
    let mut byte = [0];
    server.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [0xa5]);
    server.write_all(&[0x5a]).unwrap();
    client.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [0x5a]);
    (client, server)
}

fn round_trip_us(mut client: &TcpStream, mut server: &TcpStream) -> [f64; 3] {
    client.set_nodelay(true).unwrap();
    server.set_nodelay(true).unwrap();
    let mut times = [Duration::ZERO; 512];
    for i in 0..(32 + times.len()) {
        let mut byte = [0];
        let expected = [i as u8];
        let start = Instant::now();
        client.write_all(&expected).unwrap();
        server.read_exact(&mut byte).unwrap();
        assert_eq!(byte, expected);
        server.write_all(&byte).unwrap();
        client.read_exact(&mut byte).unwrap();
        let elapsed = start.elapsed();
        assert_eq!(byte, expected);
        if i >= 32 {
            times[i - 32] = elapsed;
        }
    }
    times.sort_unstable();
    [50, 95, 99].map(|p| times[(times.len() * p).div_ceil(100) - 1].as_secs_f64() * 1e6)
}

fn transfer(from: &TcpStream, to: &TcpStream, marker: u8, chunks: usize) -> Duration {
    transfer_observed(from, to, marker, chunks, None)
}

fn transfer_observed(
    from: &TcpStream,
    to: &TcpStream,
    marker: u8,
    chunks: usize,
    trace: Option<&mut Download>,
) -> Duration {
    let (mut send, mut receive) = trace.map(|d| (&mut d.send, &mut d.receive)).unzip();
    let started = Instant::now();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let mut data = vec![0; CHUNK];
            if let Some(timing) = &mut send {
                timing.start = started.elapsed();
            }
            send_chunks(from, &mut data, marker, chunks, send.as_deref_mut());
            if let Some(timing) = send {
                timing.done = started.elapsed();
            }
        });
        let mut data = vec![0; CHUNK];
        let mut expected = vec![0; CHUNK];
        if let Some(timing) = &mut receive {
            timing.start = started.elapsed();
        }
        check_chunks(
            to,
            &mut data,
            &mut expected,
            marker,
            chunks,
            receive.as_deref_mut(),
        );
        if let Some(timing) = receive {
            timing.done = started.elapsed();
        }
    });
    started.elapsed()
}

#[derive(Default)]
struct IoTiming {
    start: Duration,
    done: Duration,
    longest: Duration,
    chunk: usize,
}

impl IoTiming {
    fn record(&mut self, chunk: usize, elapsed: Duration) {
        if elapsed > self.longest {
            self.longest = elapsed;
            self.chunk = chunk;
        }
    }
}

#[derive(Default)]
struct Download {
    send: IoTiming,
    receive: IoTiming,
}

fn fill_chunk(data: &mut [u8], marker: u8, index: usize) {
    data.fill(index as u8 ^ marker);
    // Preserve stream identity and distinguish chunks 256 positions apart.
    data[0] = marker;
    data[1..5].copy_from_slice(&(index as u32).to_le_bytes());
}

fn send_chunks(
    mut to: &TcpStream,
    data: &mut [u8],
    marker: u8,
    chunks: usize,
    mut timing: Option<&mut IoTiming>,
) {
    for index in 0..chunks {
        fill_chunk(data, marker, index);
        let start = timing.as_ref().map(|_| Instant::now());
        to.write_all(data).unwrap();
        if let (Some(timing), Some(start)) = (timing.as_deref_mut(), start) {
            timing.record(index, start.elapsed());
        }
    }
}

fn check_chunks(
    mut from: &TcpStream,
    data: &mut [u8],
    expected: &mut [u8],
    marker: u8,
    chunks: usize,
    mut timing: Option<&mut IoTiming>,
) {
    for index in 0..chunks {
        let start = timing.as_ref().map(|_| Instant::now());
        from.read_exact(data).unwrap();
        if let (Some(timing), Some(start)) = (timing.as_deref_mut(), start) {
            timing.record(index, start.elapsed());
        }
        fill_chunk(expected, marker, index);
        assert!(data == expected, "corrupt payload in chunk {index}");
    }
}

fn parallel_download(
    connections: &[(TcpStream, TcpStream); PARALLEL],
    trace: bool,
) -> [Download; PARALLEL] {
    use std::sync::{OnceLock, mpsc};

    // Publishing None on unwind releases already spawned threads if setup fails.
    struct StartGuard<'a>(&'a OnceLock<Option<Instant>>);
    impl Drop for StartGuard<'_> {
        fn drop(&mut self) {
            let _ = self.0.set(None);
        }
    }

    let start = OnceLock::new();
    let (ready, setup) = mpsc::channel();
    let mut finished: [Download; PARALLEL] = Default::default();
    std::thread::scope(|scope| {
        let _guard = StartGuard(&start);
        for (i, ((client, server), Download { send, receive })) in
            connections.iter().zip(&mut finished).enumerate()
        {
            let marker = i as u8;
            let mut outgoing = vec![0; CHUNK];
            let mut incoming = vec![0; CHUNK];
            let mut expected = vec![0; CHUNK];
            let start = &start;
            let send_ready = ready.clone();
            scope.spawn(move || {
                send_ready.send(()).unwrap();
                if let Some(started) = start.wait() {
                    if trace {
                        send.start = started.elapsed();
                    }
                    send_chunks(
                        server,
                        &mut outgoing,
                        marker,
                        CHUNKS_PER_STREAM,
                        trace.then_some(&mut *send),
                    );
                    if trace {
                        send.done = started.elapsed();
                    }
                }
            });
            let receive_ready = ready.clone();
            scope.spawn(move || {
                receive_ready.send(()).unwrap();
                if let Some(started) = start.wait() {
                    if trace {
                        receive.start = started.elapsed();
                    }
                    check_chunks(
                        client,
                        &mut incoming,
                        &mut expected,
                        marker,
                        CHUNKS_PER_STREAM,
                        trace.then_some(&mut *receive),
                    );
                    receive.done = started.elapsed();
                }
            });
        }
        drop(ready);
        for _ in 0..2 * PARALLEL {
            setup
                .recv_timeout(IO_TIMEOUT)
                .expect("download worker startup");
        }
        start.set(Some(Instant::now())).unwrap();
    });
    finished
}

#[path = "relay/Code"]
mod relay {
    pub(super) mod dns;
    pub(super) mod mixed;
    pub(super) mod recovery;
    pub(super) mod rules;
    pub(super) mod shadowsocks_idle;
    pub(super) mod solidtcp;
    pub(super) mod udp;
}

fn checkpoint(stream: &mut TcpStream, id: u8) {
    stream.write_all(&[id]).unwrap();
    let mut response = [0];
    stream.read_exact(&mut response).unwrap();
    assert_eq!(response, [id]);
}

fn configure(stream: &TcpStream) {
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
    stream.set_nodelay(true).unwrap();
}

fn accept(listener: &TcpListener) -> TcpStream {
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                configure(&stream);
                return stream;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && start.elapsed() < IO_TIMEOUT => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("loopback accept failed: {e}"),
        }
    }
}

fn start_child(mode: &str) -> (Proxy, TcpListener, TcpStream) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let child = Proxy(
        Command::new(std::env::current_exe().unwrap())
            .arg(mode)
            .arg(listener.local_addr().unwrap().to_string())
            .stdin(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let control = accept(&listener);
    (child, listener, control)
}

fn main() {
    let trace = std::env::args().any(|arg| arg == "--trace-stages");
    match std::env::args().nth(1).as_deref() {
        Some("--serve") => {
            return serve(
                std::env::args().nth(2).unwrap().parse().unwrap(),
                std::env::args().nth(3).as_deref(),
            );
        }
        Some("--serve-profile") => {
            let path = std::env::args().nth(2).expect("profile path");
            let profile =
                corduit::engine::Config::import_file(&path).expect("import benchmark profile");
            return serve_engine(corduit::Corduit::from_profile(profile).expect("prepare proxy"));
        }
        Some("--shadowsocks-idle") => return relay::shadowsocks_idle::run(),
        Some("--tcp-recovery") => return relay::recovery::run(),
        Some("--tcp-backpressure") => return relay::recovery::backpressure(),
        Some("--route-rules") => return relay::rules::run(trace),
        Some(mode @ ("--solidtcp-child" | "--solidtcp-loss-child")) => {
            return relay::solidtcp::child(
                std::env::args().nth(2).unwrap().parse().unwrap(),
                mode == "--solidtcp-loss-child",
            );
        }
        Some("--solidtcp") => return relay::solidtcp::run(false),
        Some("--solidtcp-loss") => return relay::solidtcp::run(true),
        Some("--tun-dns-child") => {
            return relay::dns::child(std::env::args().nth(2).unwrap().parse().unwrap());
        }
        Some("--tun-dns") => return relay::dns::run(),
        Some("--socks5-udp") => return relay::udp::run(),
        Some("--udp-rule-churn") => return relay::udp::run_churn(),
        Some("--mixed-direct") => return relay::mixed::run(),
        Some("--mixed-tun-child") => {
            return relay::mixed::child(std::env::args().nth(2).unwrap().parse().unwrap());
        }
        _ => (),
    }
    // Tunnel zero carries 1 GiB before the parallel phase. Reuse it only for historical comparisons.
    let first = usize::from(!std::env::args().any(|arg| arg == "--reuse-first-tunnel"));
    let fresh = std::env::args().any(|arg| arg == "--fresh-transfers");
    let (addr, pid, _proxy) = start_proxy();
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    target.set_nonblocking(true).unwrap();
    let mut connections = vec![tunnel(addr, &target)];
    std::thread::sleep(Duration::from_secs(1));
    let warm = sample(pid);
    connections.extend((1..CONNECTIONS).map(|_| tunnel(addr, &target)));
    std::thread::sleep(Duration::from_secs(1));
    let idle = sample(pid);
    let (client, server) = &connections[0];
    let separate = || fresh.then(|| tunnel(addr, &target));
    let mut single = [Download::default(), Download::default()];
    let upload = {
        let flow = separate();
        let (client, server) = flow
            .as_ref()
            .map(|(c, s)| (c, s))
            .unwrap_or((client, server));
        transfer_observed(client, server, 0, CHUNKS, trace.then_some(&mut single[0]))
    };
    let download = {
        let flow = separate();
        let (client, server) = flow
            .as_ref()
            .map(|(c, s)| (c, s))
            .unwrap_or((client, server));
        transfer_observed(server, client, 255, CHUNKS, trace.then_some(&mut single[1]))
    };
    let bidirectional = {
        let flow = separate();
        let (client, server) = flow
            .as_ref()
            .map(|(c, s)| (c, s))
            .unwrap_or((client, server));
        let start = Instant::now();
        std::thread::scope(|scope| {
            scope.spawn(|| transfer(client, server, 0, CHUNKS));
            transfer(server, client, 255, CHUNKS);
        });
        start.elapsed()
    };
    let finished = parallel_download(connections[first..].first_chunk().unwrap(), trace);
    let elapsed = finished.iter().map(|lane| lane.receive.done).max().unwrap();
    let loaded = sample(pid);
    let cpu_ms = loaded
        .cpu_ms
        .checked_sub(idle.cpu_ms)
        .expect("proxy CPU clock regressed");
    let gib = (CHUNK * CHUNKS * 4 + PARALLEL_BYTES) as f64 / 1_073_741_824.0;
    // Keep latency probes outside the CPU interval, on a tunnel unused by bulk transfers.
    let (client, server) = &connections[first + PARALLEL];
    let [p50, p95, p99] = round_trip_us(client, server);
    drop(connections);
    std::thread::sleep(Duration::from_secs(4));
    let closed = sample(pid);
    let rate = |bytes: usize, time: Duration| bytes as f64 / 1_048_576.0 / time.as_secs_f64();
    let up = rate(CHUNK * CHUNKS, upload);
    let down = rate(CHUNK * CHUNKS, download);
    let duplex = rate(2 * CHUNK * CHUNKS, bidirectional);
    let parallel = rate(PARALLEL_BYTES, elapsed);
    if trace {
        for (phase, d) in ["upload", "download"].into_iter().zip(single) {
            for (op, timing) in [("read", d.receive), ("write", d.send)] {
                print!(
                    "{phase}_{op}_start_ns={} {phase}_{op}_done_ns={} {phase}_{op}_max_ns={} {phase}_{op}_max_chunk={} ",
                    timing.start.as_nanos(),
                    timing.done.as_nanos(),
                    timing.longest.as_nanos(),
                    timing.chunk
                );
            }
        }
        for (i, Download { send, receive }) in finished.iter().enumerate() {
            print!(
                "stream_{i}_ns={} stream_{i}_write_ns={} ",
                receive.done.as_nanos(),
                send.done.as_nanos()
            );
            for (op, timing) in [("read", receive), ("write", send)] {
                print!(
                    "stream_{i}_{op}_start_ns={} stream_{i}_{op}_max_ns={} stream_{i}_{op}_max_chunk={} ",
                    timing.start.as_nanos(),
                    timing.longest.as_nanos(),
                    timing.chunk
                );
            }
        }
    }
    #[cfg(windows)]
    print!(
        "warm_private={} idle_private={} delta_private={} loaded_private={} closed_private={} ",
        warm.private,
        idle.private,
        i128::from(idle.private) - i128::from(warm.private),
        loaded.private,
        closed.private
    );
    print!(
        "rtt_p50_us={p50:.1} rtt_p95_us={p95:.1} rtt_p99_us={p99:.1} loaded_rss={} cpu_ms={cpu_ms} cpu_ms_per_GiB={:.1} ",
        loaded.rss,
        cpu_ms as f64 / gib
    );
    print!(
        "upload_ns={} download_ns={} duplex_ns={} ",
        upload.as_nanos(),
        download.as_nanos(),
        bidirectional.as_nanos()
    );
    println!(
        "connections={CONNECTIONS} warm_rss={} idle_rss={} delta_bytes={} closed_rss={} upload_MiB_s={up:.1} download_MiB_s={down:.1} duplex_MiB_s={duplex:.1} parallel_downloads={PARALLEL} parallel_first={first} parallel_bytes={PARALLEL_BYTES} parallel_ns={} parallel_MiB_s={parallel:.1}",
        warm.rss,
        idle.rss,
        i128::from(idle.rss) - i128::from(warm.rss),
        closed.rss,
        elapsed.as_nanos()
    );
}
