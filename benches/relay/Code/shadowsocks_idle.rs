use super::super::{connect_request, round_trip_us, sample, start_proxy, verify_tunnel};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::time::{Duration, Instant};

const CONNECTIONS: usize = 400;
const QUIET: Duration = Duration::from_secs(8);
const SETTLE: Duration = Duration::from_secs(4);
// Only the independent Shadowsocks server maps this destination to the echo listener.
const TARGET: &[u8] = b"corduit-relay-bench.invalid";

pub(crate) fn run() {
    assert!(
        std::env::var_os("CORDUIT_BENCH_PROXY").is_some(),
        "use an external Shadowsocks client"
    );
    let (proxy, pid, _handle) = start_proxy();
    let endpoint = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    endpoint.set_nonblocking(true).unwrap();
    let port = endpoint.local_addr().unwrap().port();
    let address = [&[3, TARGET.len() as u8][..], TARGET].concat();
    let tunnel = || {
        verify_tunnel(
            connect_request(proxy, &address, port, || {}).unwrap(),
            &endpoint,
        )
    };
    let first = tunnel();
    let warm = sample(pid);
    let mut sockets = vec![first];
    sockets.extend((1..CONNECTIONS).map(|_| tunnel()));
    std::thread::sleep(SETTLE);

    let before_threads = counters(pid);
    let before = sample(pid);
    let started = Instant::now();
    std::thread::sleep(QUIET);
    let after = sample(pid);
    let elapsed = started.elapsed();
    let after_threads = counters(pid);
    let cpu_ms = after
        .cpu_ms
        .checked_sub(before.cpu_ms)
        .expect("process CPU time regressed");

    for (client, server) in &mut sockets {
        client.write_all(b"u").unwrap();
        let mut received = [0];
        server.read_exact(&mut received).unwrap();
        assert_eq!(&received, b"u");
        server.write_all(b"d").unwrap();
        client.read_exact(&mut received).unwrap();
        assert_eq!(&received, b"d");
    }
    let [p50, p95, p99] = round_trip_us(&sockets[0].0, &sockets[0].1);
    drop(sockets);
    std::thread::sleep(SETTLE);
    let closed = sample(pid);
    let closed_threads = counters(pid);
    print!(
        "verified_connections={CONNECTIONS} destination=corduit-relay-bench.invalid idle_seconds={:.3} threads={} idle_threads_start={} closed_threads={} cpu_ms={cpu_ms} cpu_core_pct={:.2} warm_rss={} idle_rss={} closed_rss={} rtt_p50_us={p50:.1} rtt_p95_us={p95:.1} rtt_p99_us={p99:.1}",
        elapsed.as_secs_f64(),
        after_threads.len(),
        before_threads.len(),
        closed_threads.len(),
        cpu_ms as f64 / elapsed.as_secs_f64() / 10.0,
        warm.rss,
        after.rss,
        closed.rss,
    );
    #[cfg(windows)]
    print!(
        " warm_private={} idle_private={} closed_private={}",
        warm.private, after.private, closed.private
    );
    #[cfg(target_os = "linux")]
    if before_threads.keys().eq(after_threads.keys()) {
        let interval = after_threads.values().zip(before_threads.values());
        let switches = interval
            .clone()
            .map(|(after, before)| after.switches.saturating_sub(before.switches))
            .sum::<u64>();
        print!(
            " context_switches={switches} context_switches_s={:.1}",
            switches as f64 / elapsed.as_secs_f64()
        );
        let wakeups = interval
            .map(|(after, before)| after.wakeups?.checked_sub(before.wakeups?))
            .sum::<Option<u64>>();
        if let Some(wakeups) = wakeups {
            print!(
                " scheduler_wakeups={wakeups} scheduler_wakeups_s={:.1}",
                wakeups as f64 / elapsed.as_secs_f64()
            );
        }
    }
    println!();
}

#[cfg(windows)]
fn counters(pid: u32) -> Vec<u32> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    let mut thread = THREADENTRY32 {
        dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    let mut ids = Vec::new();
    // SAFETY: the snapshot and entry are owned until enumeration completes.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0).expect("thread snapshot");
        let mut result = Thread32First(snapshot, &mut thread);
        while result.is_ok() {
            if thread.th32OwnerProcessID == pid {
                ids.push(thread.th32ThreadID);
            }
            result = Thread32Next(snapshot, &mut thread);
        }
        CloseHandle(snapshot).expect("close thread snapshot");
    }
    assert!(!ids.is_empty(), "proxy thread count unavailable");
    ids
}

#[cfg(target_os = "linux")]
struct ThreadCounters {
    switches: u64,
    wakeups: Option<u64>,
}

#[cfg(target_os = "linux")]
fn counters(pid: u32) -> std::collections::BTreeMap<u32, ThreadCounters> {
    let threads: std::collections::BTreeMap<_, _> = std::fs::read_dir(format!("/proc/{pid}/task"))
        .expect("read proxy tasks")
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let tid = entry.file_name().to_str()?.parse().ok()?;
            let path = entry.path();
            let status = std::fs::read_to_string(path.join("status")).ok()?;
            let switches = status
                .lines()
                .filter_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    matches!(
                        key,
                        "voluntary_ctxt_switches" | "nonvoluntary_ctxt_switches"
                    )
                    .then(|| value.trim().parse::<u64>().expect("context switch count"))
                })
                .sum();
            let wakeups = std::fs::read_to_string(path.join("sched"))
                .ok()
                .and_then(|stats| {
                    let (_, value) = stats
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .find(|(key, _)| key.trim().rsplit('.').next() == Some("nr_wakeups"))?;
                    value.trim().parse().ok()
                });
            Some((tid, ThreadCounters { switches, wakeups }))
        })
        .collect();
    assert!(!threads.is_empty(), "proxy thread count unavailable");
    threads
}

#[cfg(not(any(windows, target_os = "linux")))]
fn counters(_: u32) -> Vec<()> {
    panic!("per-process thread counts are available on Windows and Linux")
}
