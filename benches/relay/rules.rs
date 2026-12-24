//! Cost of opening a new tunnel and completing one echo under a routing rule.
use super::super::{checkpoint, configure, connect, connect_observed, sample, start_proxy};
use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::time::{Duration, Instant};

const WARMUP: usize = 32;
const SAMPLES: usize = 256;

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
fn trace_request(proxy: SocketAddr, port: u16, id: u8) -> (Duration, [Duration; 5]) {
    let start = Instant::now();
    let mut last = start;
    let mut phases = [Duration::ZERO; 5];
    let mut slots = phases.iter_mut();
    let mut mark = || {
        let now = Instant::now();
        *slots.next().unwrap() = now - last;
        last = now;
    };
    let mut stream = connect_observed(proxy, Ipv4Addr::LOCALHOST, port, &mut mark)
        .expect("allowed address rejected");
    mark();
    checkpoint(&mut stream, id);
    mark();
    drop(stream);
    mark();
    (last - start, phases)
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
        for i in 0..WARMUP + SAMPLES {
            let (mut stream, _) = listener.accept().unwrap();
            configure(&stream);
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            assert_eq!(byte, [i as u8]);
            stream.write_all(&byte).unwrap();
        }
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
            traces.push(trace_request(proxy, port, i as u8));
        }
    } else {
        for (i, time) in times.iter_mut().enumerate() {
            let start = Instant::now();
            request(i + WARMUP);
            *time = start.elapsed();
        }
    }
    let after = sample(pid);
    echo.join().unwrap();
    let rank = |p: usize| (SAMPLES * p).div_ceil(100) - 1;
    if trace {
        traces.sort_by_key(|row| row.0);
        for (time, (total, phases)) in times.iter_mut().zip(&traces) {
            assert_eq!(*total, phases.iter().sum::<Duration>());
            *time = *total;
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
            let (total, phases) = traces[index];
            print!(" {label}_total_ns={}", total.as_nanos());
            for (phase, time) in ["tcp", "greeting", "connect", "echo", "close"]
                .iter()
                .zip(phases)
            {
                print!(" {label}_{phase}_ns={}", time.as_nanos());
            }
        }
    }
    println!();
}
