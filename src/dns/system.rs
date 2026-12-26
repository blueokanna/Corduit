//! A family-constrained lookup for profiles that have no configured forwarder.
//! `ToSocketAddrs` requests both families before the caller can filter the list.
use std::io;
use std::net::{IpAddr, Ipv4Addr};

pub(crate) fn ipv4(host: &str) -> io::Result<Vec<IpAddr>> {
    if host.is_empty() || host.contains('\0') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if let Some(local) = crate::common::domain::localhost_addresses(host) {
        return Ok(local.into_iter().filter(IpAddr::is_ipv4).collect());
    }
    if super::trusted::is_active() {
        // Never enter the platform resolver while TUN captures its queries.
        return super::trusted::resolve(host, false);
    }
    platform_ipv4(host).map(|ips| crate::common::socket::unique_addresses(ips.into_iter()))
}

#[cfg(unix)]
fn platform_ipv4(host: &str) -> io::Result<Vec<IpAddr>> {
    struct List(*mut libc::addrinfo);
    impl Drop for List {
        fn drop(&mut self) {
            // SAFETY: this guard owns the successful getaddrinfo result.
            unsafe { libc::freeaddrinfo(self.0) };
        }
    }
    let name = std::ffi::CString::new(host)?;
    // SAFETY: addrinfo hints accept zero for all unspecified fields.
    let mut hints = unsafe { std::mem::zeroed::<libc::addrinfo>() };
    hints.ai_family = libc::AF_INET;
    hints.ai_socktype = libc::SOCK_STREAM;
    let mut first = std::ptr::null_mut();
    // SAFETY: the name, hints and output slot live through the synchronous call.
    let status = unsafe { libc::getaddrinfo(name.as_ptr(), std::ptr::null(), &hints, &mut first) };
    if status != 0 {
        return Err(if status == libc::EAI_SYSTEM {
            io::Error::last_os_error()
        } else {
            io::Error::new(
                if status == libc::EAI_AGAIN {
                    io::ErrorKind::WouldBlock
                } else {
                    io::ErrorKind::NotFound
                },
                format!("IPv4 lookup failed ({status})"),
            )
        });
    }
    if first.is_null() {
        return Ok(Vec::new());
    }
    let list = List(first);
    let mut next = list.0;
    let mut ips = Vec::new();
    // SAFETY: nodes and sockaddr storage remain owned by list until the walk ends.
    while let Some(item) = unsafe { next.as_ref() } {
        if item.ai_family == libc::AF_INET
            && !item.ai_addr.is_null()
            && item.ai_addrlen as usize >= size_of::<libc::sockaddr_in>()
        {
            // SAFETY: the family and size above identify a complete IPv4 address.
            let addr = unsafe { &*item.ai_addr.cast::<libc::sockaddr_in>() };
            ips.push(IpAddr::V4(Ipv4Addr::from(
                addr.sin_addr.s_addr.to_ne_bytes(),
            )));
        }
        next = item.ai_next;
    }
    Ok(ips)
}

#[cfg(windows)]
fn platform_ipv4(host: &str) -> io::Result<Vec<IpAddr>> {
    use windows::Win32::Networking::WinSock::*;
    use windows::core::PCWSTR;
    struct Session(*mut ADDRINFOW);
    impl Drop for Session {
        fn drop(&mut self) {
            // SAFETY: balance one WSAStartup and release only a successful result.
            unsafe {
                if !self.0.is_null() {
                    FreeAddrInfoW(Some(self.0));
                }
                WSACleanup();
            }
        }
    }
    let name: Vec<_> = host.encode_utf16().chain([0]).collect();
    let hints = ADDRINFOW {
        ai_family: i32::from(AF_INET.0),
        ai_socktype: SOCK_STREAM.0,
        ..Default::default()
    };
    // SAFETY: WinSock receives an initialized, writable WSADATA.
    let status = unsafe { WSAStartup(0x0202, &mut WSADATA::default()) };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    let mut session = Session(std::ptr::null_mut());
    let mut first = std::ptr::null_mut();
    // SAFETY: name is NUL-terminated, and all input and output storage is live.
    let status = unsafe {
        GetAddrInfoW(
            PCWSTR(name.as_ptr()),
            PCWSTR::null(),
            Some(&hints),
            &mut first,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    session.0 = first;
    let mut next = first;
    let mut ips = Vec::new();
    // SAFETY: session owns the list and all addresses until the walk finishes.
    while let Some(item) = unsafe { next.as_ref() } {
        if item.ai_family == hints.ai_family
            && !item.ai_addr.is_null()
            && item.ai_addrlen >= size_of::<SOCKADDR_IN>()
        {
            // SAFETY: the family and length identify a complete SOCKADDR_IN.
            let ip = unsafe { (*item.ai_addr.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr };
            ips.push(IpAddr::V4(Ipv4Addr::from(ip.to_ne_bytes())));
        }
        next = item.ai_next;
    }
    Ok(ips)
}

#[cfg(not(any(unix, windows)))]
fn platform_ipv4(_: &str) -> io::Result<Vec<IpAddr>> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(all(test, any(unix, windows)))]
#[test]
fn no_ipv6_platform_lookup_constrains_the_address_family() {
    assert_eq!(
        platform_ipv4("127.0.2.17").unwrap(),
        [IpAddr::from([127, 0, 2, 17])]
    );
    assert!(platform_ipv4("::1").is_err());
    assert_eq!(
        ipv4("localhost").unwrap(),
        [IpAddr::V4(Ipv4Addr::LOCALHOST)]
    );
    assert!(ipv4("wrong\0name").is_err());
}
