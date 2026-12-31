use super::*;
use windows::Win32::Foundation::FWP_E_FILTER_NOT_FOUND;

fn fixture() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Corduit 测试.exe");
    std::fs::copy(std::env::current_exe().unwrap(), &path).unwrap();
    (dir, path)
}

#[test]
fn resolves_and_deduplicates_app_ids_before_opening_bfe() {
    let (_dir, path) = fixture();
    let ids = applications(&[path.clone(), path.clone()]).unwrap();
    assert_eq!(ids.len(), 1);
    assert!(!ids[0].bytes().is_empty());
    for input in [
        vec![],
        vec![path.clone(); 257],
        vec![path, std::env::current_exe().unwrap()],
        vec![PathBuf::from("relative.exe")],
        vec![PathBuf::from(r"\\host\share\app.exe")],
    ] {
        assert_eq!(
            applications(&input).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

#[test]
fn invalid_pid_policies_fail_before_opening_bfe() {
    for pids in [vec![], vec![0], vec![std::process::id()], vec![1; 257]] {
        let result = AppRouteGuard::attach_processes(1, &pids);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        let redirect = AppRouteGuard::redirect_tcp(&pids, [3128, 3129]);
        assert_eq!(redirect.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
    assert_ne!(PROCESS_CALLOUTS[0], PROCESS_CALLOUTS[1]);
}

#[test]
fn pid_driver_keys_and_socket_context_match_the_kernel_abi() {
    let driver = include_str!("../../../platform/windows/wfp/corduit_pid.c");
    let keys = driver
        .lines()
        .filter(|line| line.trim_start().starts_with("{0x"));
    let actual: Vec<String> = keys
        .map(|line| {
            line.split("0x")
                .skip(1)
                .map(|part| part.trim_end_matches(|ch: char| !ch.is_ascii_hexdigit()))
                .collect()
        })
        .collect();
    let expected = PROCESS_CALLOUTS
        .into_iter()
        .chain(REDIRECT_CALLOUTS)
        .map(|key| format!("{:032x}", key.to_u128()))
        .collect::<Vec<_>>();
    assert_eq!(actual, expected);
    assert!(driver.contains("C_ASSERT(sizeof(POLICY) == 20)"));
    assert!(driver.contains("C_ASSERT(sizeof(ORIGINAL) == 28)"));
}

#[test]
#[ignore = "requires elevation, BFE and the signed Corduit PID callouts on a disposable Windows host"]
fn pid_redirect_recovers_the_original_dual_stack_destination() {
    use crate::common::socket::redirect;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const CHILD: &str = "CORDUIT_ALE_DIAL_TEST";
    const CASE: &str =
        "netstack::wfp::tests::pid_redirect_recovers_the_original_dual_stack_destination";
    let targets = ["192.0.2.117:4443", "[2001:db8::117]:4443"].map(|s| s.parse().unwrap());
    let timeout = Duration::from_secs(5);
    if std::env::var_os(CHILD).is_some() {
        let mut go = [0; 1];
        std::io::stdin().read_exact(&mut go).unwrap();
        for target in targets {
            let mut stream = TcpStream::connect_timeout(&target, timeout).unwrap();
            stream.set_read_timeout(Some(timeout)).unwrap();
            let mut reply = [0; 2];
            stream.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"ok");
        }
        return;
    }
    let listeners = ["127.0.0.1:0", "[::1]:0"].map(|addr| TcpListener::bind(addr).unwrap());
    let ports = listeners.each_ref().map(|l| l.local_addr().unwrap().port());
    let mut child = Command::new(std::env::current_exe().unwrap())
        .env(CHILD, "1")
        .stdin(Stdio::piped())
        .args(["--ignored", "--exact", CASE, "--color=never"])
        .spawn()
        .unwrap();
    let pid = child.id();
    let outcome = (|| -> io::Result<()> {
        let session = AppRouteGuard::redirect_tcp(&[pid], ports)?;
        assert_eq!(session.filter_ids().len(), 2);
        child.stdin.take().unwrap().write_all(b"1")?;
        for (listener, target) in listeners.iter().zip(targets) {
            listener.set_nonblocking(true)?;
            let end = Instant::now() + timeout;
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < end => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => return Err(e),
                }
            };
            let record = redirect::query(&stream, &[pid])?;
            assert_eq!(record.target, target);
            assert_eq!(record.pid, pid);
            stream.write_all(b"ok")?;
        }
        Ok(())
    })();
    if outcome.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().unwrap();
    outcome.unwrap();
    assert!(status.success());
}

#[test]
#[ignore = "requires local BFE permissions on Windows"]
fn dynamic_session_installs_and_removes_only_its_own_filters() {
    let (_dir, path) = fixture();
    // Use only the disposable copy above. Never run that file or change any routes.
    let mut luid = windows::Win32::NetworkManagement::Ndis::NET_LUID_LH::default();
    // SAFETY: Windows initializes the entire union on success. Index 1 is loopback.
    let luid = unsafe {
        windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceIndexToLuid(1, &mut luid)
            .ok()
            .unwrap();
        luid.Value
    };
    let observer = AppRouteGuard::open().unwrap();
    let first = AppRouteGuard::attach(luid, std::slice::from_ref(&path)).unwrap();
    let second = AppRouteGuard::attach(luid, &[path]).unwrap();
    let ids = first.filter_ids().to_vec();
    assert_eq!(ids.len(), 2);
    let query = |id, layer| {
        let mut found = ptr::null_mut();
        // SAFETY: observer owns a live BFE handle. Free the allocation on success.
        unsafe {
            let result = FwpmFilterGetById0(observer.engine, id, &mut found);
            if result == 0 {
                let filter = *found;
                FwpmFreeMemory0(&mut found.cast());
                assert_eq!(filter.layerKey, layer);
                assert_eq!(filter.numFilterConditions, 3);
                assert_eq!(filter.action.r#type, FWP_ACTION_BLOCK);
            }
            result
        }
    };
    for (&id, layer) in ids.iter().zip(LAYERS) {
        assert_eq!(query(id, layer), 0);
    }
    drop(first);
    for ((id, &other), layer) in ids.into_iter().zip(second.filter_ids()).zip(LAYERS) {
        assert_eq!(query(id, layer), FWP_E_FILTER_NOT_FOUND.0 as u32);
        assert_eq!(query(other, layer), 0);
    }
}
