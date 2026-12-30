//! Cost of opening a new tunnel and completing one echo under a routing rule.
use super::super::{checkpoint, configure, connect, connect_observed, sample, start_proxy};
use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::time::{Duration, Instant};

const WARMUP: usize = 32;
const SAMPLES: usize = 256;

struct RequestTrace {
    index: usize,
    total: Duration,
    phases: [Duration; 5],
    echo_start: Instant,
    echo_end: Instant,
}

struct TargetTrace {
    ready: Instant,
    received: Instant,
    sending: Instant,
}

pub(crate) fn config(port: u16, policy: &str) -> corduit::engine::Config {
    // matches = (dst_family == 4) & (dst_addr[0] == 0x7f000001).
    const MODULE: &str = concat!(
        "0061736d01000000011301600e7f7f7f7f7f7f7f7f7f7f7f7f7f7f017f03020100",
        "070b01076d61746368657300000a130111002004410446200641818080f80746710b"
    );
    let rule = match policy {
        "native" => "IP-CIDR,127.0.0.1/32,DIRECT,no-resolve",
        "script" => "SCRIPT,select,DIRECT",
        _ => panic!("unknown benchmark policy"),
    };
    corduit::engine::Config::import_yaml(&format!(
        "socks-port: {port}\nmode: rule\nlog-level: warning\nwasm-scripts: {{select: '{MODULE}'}}\nrules: ['{rule}', 'MATCH,REJECT']"
    )).unwrap().config
}

fn check_rejection(proxy: SocketAddr) {
    let denied = Ipv4Addr::new(127, 0, 0, 2);
    let trap = TcpListener::bind((denied, 0)).unwrap();
    trap.set_nonblocking(true).unwrap();
    if let Some(mut stream) = connect(proxy, denied, trap.local_addr().unwrap().port()) {
        // Some servers acknowledge CONNECT before dispatching the request.
        match stream.read(&mut [0]) {
            Ok(0) => (),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                ) => {}
            other => panic!("expected rejection, got {other:?}"),
        }
    }
    assert_eq!(trap.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
}

// Keep the phases of a single request together. Independently sorted stage
// percentiles would describe different connections and could hide a stall.
fn trace_request(proxy: SocketAddr, port: u16, index: usize) -> RequestTrace {
    let start = Instant::now();
    let mut marks = [start; 3];
    let mut slots = marks.iter_mut();
    let mut mark = || *slots.next().unwrap() = Instant::now();
    let mut stream = connect_observed(proxy, Ipv4Addr::LOCALHOST, port, &mut mark)
        .expect("allowed address rejected");
    mark();
    let [tcp, greeting, echo_start] = marks;
    checkpoint(&mut stream, index as u8);
    let echo_end = Instant::now();
    drop(stream);
    let closed = Instant::now();
    RequestTrace {
        index,
        total: closed - start,
        phases: [
            tcp - start,
            greeting - tcp,
            echo_start - greeting,
            echo_end - echo_start,
            closed - echo_end,
        ],
        echo_start,
        echo_end,
    }
}

pub(crate) fn run(trace: bool) {
    assert!(
        std::env::var_os("CORDUIT_BENCH_PROXY").is_some(),
        "use compare-relay.ps1 -RouteRules"
    );
    let (proxy, pid, _guard) = start_proxy();
    check_rejection(proxy);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let echo = std::thread::spawn(move || {
        use std::io::Write;
        let mut traces = Vec::with_capacity(if trace { SAMPLES } else { 0 });
        for i in 0..WARMUP + SAMPLES {
            let (mut stream, _) = listener.accept().unwrap();
            configure(&stream);
            let mut byte = [0];
            if trace && i >= WARMUP {
                let ready = Instant::now();
                stream.read_exact(&mut byte).unwrap();
                let received = Instant::now();
                assert_eq!(byte, [i as u8]);
                let sending = Instant::now();
                traces.push(TargetTrace {
                    ready,
                    received,
                    sending,
                });
            } else {
                stream.read_exact(&mut byte).unwrap();
                assert_eq!(byte, [i as u8]);
            }
            stream.write_all(&byte).unwrap();
        }
        traces
    });
    let request = |i: usize| {
        let mut stream =
            connect(proxy, Ipv4Addr::LOCALHOST, port).expect("allowed address rejected");
        checkpoint(&mut stream, i as u8);
    };
    for i in 0..WARMUP {
        request(i);
    }
    let mut times = [Duration::ZERO; SAMPLES];
    let mut traces = Vec::with_capacity(if trace { SAMPLES } else { 0 });
    let before = sample(pid);
    if trace {
        for i in WARMUP..WARMUP + SAMPLES {
            traces.push(trace_request(proxy, port, i));
        }
    } else {
        for (i, time) in times.iter_mut().enumerate() {
            let start = Instant::now();
            request(i + WARMUP);
            *time = start.elapsed();
        }
    }
    let after = sample(pid);
    let target_traces = echo.join().unwrap();
    let rank = |p: usize| (SAMPLES * p).div_ceil(100) - 1;
    if trace {
        traces.sort_by_key(|row| row.total);
        for (time, row) in times.iter_mut().zip(&traces) {
            assert_eq!(row.total, row.phases.iter().sum::<Duration>());
            *time = row.total;
        }
    } else {
        times.sort_unstable();
    }
    let [p50, p95, p99] = [50, 95, 99].map(|p| times[rank(p)].as_secs_f64() * 1e6);
    print!(
        "warmup={WARMUP} echoes={SAMPLES} rejected=1 connect_p50_us={p50:.1} connect_p95_us={p95:.1} connect_p99_us={p99:.1} cpu_ms={} loaded_rss={}",
        after.cpu_ms.checked_sub(before.cpu_ms).unwrap(),
        after.rss
    );
    if trace {
        for (label, index) in [("p99", rank(99)), ("max", SAMPLES - 1)] {
            let row = &traces[index];
            print!(" {label}_total_ns={}", row.total.as_nanos());
            for (phase, time) in ["tcp", "greeting", "connect", "echo", "close"]
                .iter()
                .zip(row.phases)
            {
                print!(" {label}_{phase}_ns={}", time.as_nanos());
            }
            let target = &target_traces[row.index - WARMUP];
            let ready = target.ready.clamp(row.echo_start, row.echo_end);
            let received = target.received.clamp(ready, row.echo_end);
            let sending = target.sending.clamp(received, row.echo_end);
            for (phase, time) in [
                ("target_ready", ready - row.echo_start),
                ("to_target", received - ready),
                ("target_service", sending - received),
                ("from_target", row.echo_end - sending),
            ] {
                print!(" {label}_echo_{phase}_ns={}", time.as_nanos());
            }
        }
    }
    println!();
}
