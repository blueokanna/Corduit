//! Resolve a local flow through IP Helper. The TCP table includes the remote
//! endpoint. UDP only exposes a binding, so shared ports must agree on the PID.
use super::Identity;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, HANDLE};
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::PWSTR;

fn image(pid: u32) -> Option<String> {
    let mut path = vec![0u16; 512];
    // SAFETY: OpenProcess returns a handle that the caller must close.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let process = unsafe { OwnedHandle::from_raw_handle(handle.0) };
    loop {
        let mut len = path.len() as u32;
        // SAFETY: The live handle and buffer are borrowed for the call. The
        // capacity is in wide characters and includes room for the terminator.
        let status = unsafe {
            QueryFullProcessImageNameW(
                HANDLE(process.as_raw_handle()),
                PROCESS_NAME_WIN32,
                PWSTR(path.as_mut_ptr()),
                &mut len,
            )
        };
        match status {
            Ok(()) => {
                break path
                    .get(..len as usize)
                    .and_then(|s| String::from_utf16(s).ok());
            }
            Err(e) if e.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() && path.len() < 32768 => {
                path.resize(path.len() * 2, 0)
            }
            Err(_) => break None,
        }
    }
}

fn table(udp: bool, ipv6: bool) -> Option<Vec<u32>> {
    let family = if ipv6 { AF_INET6 } else { AF_INET };
    let mut words = Vec::<u32>::new();
    // Retries cover socket churn between size and data calls. Keep the
    // allocation bounded independently of the system-wide connection count.
    for _ in 0..4 {
        let mut size = (words.len() * 4) as u32;
        let buffer = (!words.is_empty()).then_some(words.as_mut_ptr().cast());
        // SAFETY: The DWORD-aligned buffer is initialized, size is its byte
        // length, and IP Helper only writes through it during this call.
        let status = unsafe {
            if udp {
                GetExtendedUdpTable(
                    buffer,
                    &mut size,
                    false,
                    family.0.into(),
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            } else {
                GetExtendedTcpTable(
                    buffer,
                    &mut size,
                    false,
                    family.0.into(),
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                )
            }
        };
        if status == 0 {
            if size as usize > size_of_val(words.as_slice()) {
                return None;
            }
            words.truncate(size as usize / size_of::<u32>());
            return Some(words);
        }
        if status != ERROR_INSUFFICIENT_BUFFER.0 || size > (16 << 20) {
            return None;
        }
        words.resize((size as usize).div_ceil(4), 0);
    }
    None
}

fn v4(addr: u32, port: u32) -> SocketAddr {
    (
        Ipv4Addr::from(addr.to_ne_bytes()),
        u16::from_be(port as u16),
    )
        .into()
}

fn v6(addr: [u8; 16], port: u32, scope: u32) -> SocketAddr {
    SocketAddrV6::new(Ipv6Addr::from(addr), u16::from_be(port as u16), 0, scope).into()
}

fn pid(source: SocketAddr, peer: Option<SocketAddr>, udp: bool) -> Option<u32> {
    let words = table(udp, source.is_ipv6())?;
    let (&count, data) = words.split_first()?;
    let mut owner = None;
    let mut consider = |local, remote, pid| {
        // The UDP table contains no destination. Require the exact local
        // binding and a single owner across all matching rows instead.
        if local == source
            && (udp || peer.is_none_or(|addr| remote == Some(addr)))
            && (pid == 0 || owner.replace(pid).is_some_and(|previous| previous != pid))
        {
            return None;
        }
        Some(())
    };
    // All four SDK row types are repr(C) and consist exclusively of DWORDs
    // and address bytes. Skip the DWORD count and check the array size first.
    macro_rules! rows {
        ($row:ty) => {{
            const {
                assert!(std::mem::align_of::<$row>() <= std::mem::align_of::<u32>());
            }
            let len = count as usize;
            if len > std::mem::size_of_val(data) / size_of::<$row>() {
                return None;
            }
            // SAFETY: Layout, alignment, initialization and count checked above.
            unsafe { std::slice::from_raw_parts(data.as_ptr().cast::<$row>(), len) }
        }};
    }
    match (udp, source.is_ipv6()) {
        (false, false) => {
            for r in rows!(MIB_TCPROW_OWNER_PID) {
                consider(
                    v4(r.dwLocalAddr, r.dwLocalPort),
                    Some(v4(r.dwRemoteAddr, r.dwRemotePort)),
                    r.dwOwningPid,
                )?;
            }
        }
        (false, true) => {
            for r in rows!(MIB_TCP6ROW_OWNER_PID) {
                consider(
                    v6(r.ucLocalAddr, r.dwLocalPort, r.dwLocalScopeId),
                    Some(v6(r.ucRemoteAddr, r.dwRemotePort, r.dwRemoteScopeId)),
                    r.dwOwningPid,
                )?;
            }
        }
        (true, false) => {
            for r in rows!(MIB_UDPROW_OWNER_PID) {
                consider(v4(r.dwLocalAddr, r.dwLocalPort), None, r.dwOwningPid)?;
            }
        }
        (true, true) => {
            for r in rows!(MIB_UDP6ROW_OWNER_PID) {
                consider(
                    v6(r.ucLocalAddr, r.dwLocalPort, r.dwLocalScopeId),
                    None,
                    r.dwOwningPid,
                )?;
            }
        }
    }
    owner
}

pub(in crate::engine) fn lookup(
    source: SocketAddr,
    peer: Option<SocketAddr>,
    udp: bool,
    process: bool,
) -> Identity {
    if !process {
        return Identity::default();
    }
    let path = pid(source, peer, udp).and_then(image);
    let name = path
        .as_deref()
        .and_then(|p| p.rsplit('\\').next())
        .map(Into::into);
    Identity {
        uid: None,
        path,
        name,
    }
}

pub fn get_process_name_by_pid(pid: u32) -> Option<String> {
    image(pid)?.rsplit('\\').next().map(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    #[test]
    fn local_tcp_and_udp_owners_use_network_byte_order() {
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let listener = TcpListener::bind(addr).unwrap();
            let peer = listener.local_addr().unwrap();
            let client = TcpStream::connect(peer).unwrap();
            let (_remote, source) = listener.accept().unwrap();
            assert_eq!(client.local_addr().unwrap(), source);
            assert_eq!(pid(source, Some(peer), false), Some(std::process::id()));
            assert_eq!(pid(source, Some(source), false), None);
            let udp = UdpSocket::bind(addr).unwrap();
            let owner = lookup(udp.local_addr().unwrap(), Some(peer), true, true);
            let exe = std::env::current_exe().unwrap();
            assert_eq!(owner.name.as_deref(), exe.file_name().unwrap().to_str());
            assert_eq!(owner.path.as_deref(), exe.to_str());
            assert_eq!(owner.uid, None);
        }
    }
}
