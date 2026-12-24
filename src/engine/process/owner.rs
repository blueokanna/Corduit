//! Linux socket ownership. Only a unique live socket with the original
//! endpoints can supply an owner. An ambiguous UDP binding has no owner here.
use std::io::BufRead;
use std::net::{IpAddr, SocketAddr};

fn endpoint(field: &str) -> Option<SocketAddr> {
    let (host, port) = field.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    // /proc/net prints each 32-bit address word in native order.
    let mut bytes = [0u8; 16];
    if !matches!(host.len(), 8 | 32) || !host.is_ascii() {
        return None;
    }
    for (i, part) in host.as_bytes().as_chunks::<8>().0.iter().enumerate() {
        let word = u32::from_str_radix(std::str::from_utf8(part).ok()?, 16).ok()?;
        bytes[4 * i..4 * i + 4].copy_from_slice(&word.to_ne_bytes());
    }
    let ip = if host.len() == 8 {
        IpAddr::from(<[u8; 4]>::try_from(&bytes[..4]).ok()?)
    } else {
        IpAddr::from(bytes).to_canonical()
    };
    Some(SocketAddr::new(ip, port))
}

#[derive(Default)]
struct Owner {
    uid: Option<u32>,
    inode: Option<u64>,
    connected: bool,
    ambiguous: bool,
}

impl Owner {
    fn scan(
        &mut self,
        mut input: impl BufRead,
        source: SocketAddr,
        peer: Option<SocketAddr>,
        udp: bool,
    ) -> Option<()> {
        let mut line = String::new();
        loop {
            line.clear();
            if input.read_line(&mut line).ok()? == 0 {
                return Some(());
            }
            let mut cols = line.split_ascii_whitespace().skip(1);
            if cols.next().and_then(endpoint) != Some(source) {
                continue;
            }
            let remote = endpoint(cols.next()?)?;
            let connected = peer.is_none_or(|peer| remote == peer);
            if !connected
                && (self.connected || !udp || !remote.ip().is_unspecified() || remote.port() != 0)
            {
                continue;
            }
            let uid = cols.nth(4)?.parse::<u32>().ok()?;
            let inode = cols.nth(1)?.parse::<u64>().ok()?;
            if inode == 0 {
                continue;
            }
            if connected && !self.connected {
                *self = Self {
                    connected: true,
                    ..Self::default()
                };
            }
            if self.inode.replace(inode).is_some_and(|prev| prev != inode)
                || self.uid.replace(uid).is_some_and(|prev| prev != uid)
            {
                self.ambiguous = true;
            }
        }
    }

    fn value(&self) -> Option<u32> {
        if self.ambiguous { None } else { self.uid }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn socket(source: SocketAddr, peer: Option<SocketAddr>, udp: bool) -> Option<Owner> {
    use std::fs::File;
    use std::io::{BufReader, ErrorKind};
    let paths = if udp {
        ["/proc/net/udp", "/proc/net/udp6"]
    } else {
        ["/proc/net/tcp", "/proc/net/tcp6"]
    };
    let mut owner = Owner::default();
    for path in &paths[usize::from(source.is_ipv6())..] {
        match File::open(path) {
            Ok(file) => owner.scan(BufReader::new(file), source, peer, udp)?,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(_) => return None,
        }
    }
    owner.value()?;
    Some(owner)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn process_for_inode(inode: u64) -> Option<u32> {
    use std::{fs, path::PathBuf};
    let socket = PathBuf::from(format!("socket:[{inode}]"));
    let mut pid = None;
    for task in fs::read_dir("/proc").ok()?.flatten() {
        let Ok(candidate) = task.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(entries) = fs::read_dir(task.path().join("fd")) else {
            continue;
        };
        if entries
            .flatten()
            .any(|e| fs::read_link(e.path()).is_ok_and(|p| p == socket))
            && pid.replace(candidate).is_some()
        {
            // An inherited descriptor can be held by more than one process.
            return None;
        }
    }
    pid
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn path(pid: u32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()?
        .into_os_string()
        .into_string()
        .ok()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn name(pid: u32, path: Option<&str>) -> Option<String> {
    #[cfg(target_os = "android")]
    {
        use std::io::{BufRead, BufReader, Read};
        if let Ok(file) = std::fs::File::open(format!("/proc/{pid}/cmdline")) {
            let mut arg = Vec::new();
            if BufReader::new(file.take(4096))
                .read_until(0, &mut arg)
                .is_ok()
                && arg.pop() == Some(0)
                && let Ok(cmd) = std::str::from_utf8(&arg)
                && let Some(app) = cmd.rsplit('/').next().filter(|s| !s.is_empty())
            {
                return Some(app.to_owned());
            }
        }
    }
    if let Some(exe) = path {
        return exe.rsplit('/').next().map(str::to_owned);
    }
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    let comm = comm.trim_end();
    (!comm.is_empty()).then(|| comm.to_owned())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn get_process_name_by_pid(pid: u32) -> Option<String> {
    name(pid, path(pid).as_deref())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(in crate::engine) fn lookup(
    source: SocketAddr,
    peer: Option<SocketAddr>,
    udp: bool,
    process: bool,
) -> super::Identity {
    let Some(owner) = socket(source, peer, udp) else {
        return super::Identity::default();
    };
    let mut result = super::Identity {
        uid: owner.uid,
        ..Default::default()
    };
    if process && let Some(pid) = owner.inode.and_then(process_for_inode) {
        result.path = path(pid);
        result.name = name(pid, result.path.as_deref());
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_endian = "little")]
    fn matches_full_tuple_and_ignores_dead_or_ambiguous_bindings() {
        let scan = |data: &str, udp| {
            let mut owner = Owner::default();
            owner
                .scan(
                    data.as_bytes(),
                    "10.0.0.2:1234".parse().unwrap(),
                    Some("192.0.2.1:443".parse().unwrap()),
                    udp,
                )
                .unwrap();
            owner.value()
        };
        let input = "0: 0300000A:04D2 010200C0:01BB 01 0 0 0 999 0 9\n1: 0200000A:04D2 020200C0:01BB 01 0 0 0 998 0 8\n2: 0200000A:04D2 010200C0:01BB 06 0 0 0 0 0 0\n3: 0200000A:04D2 00000000:0000 07 0 0 0 42 0 100\n";
        assert_eq!(scan(input, false), None);
        assert_eq!(scan(input, true), Some(42));
        let ambiguous = format!("{input}4: 0200000A:04D2 00000000:0000 07 0 0 0 43 0 102\n");
        assert_eq!(scan(&ambiguous, true), None);
        assert_eq!(scan(&ambiguous.replace("43 0 102", "42 0 102"), true), None);
        let exact = format!("{ambiguous}5: 0200000A:04D2 010200C0:01BB 01 0 0 0 0 0 105\n");
        assert_eq!(scan(&exact, true), Some(0));
        assert_eq!(scan(&exact, false), Some(0));
        assert_eq!(
            endpoint("B80D0120000000000000000001000000:0035"),
            Some("[2001:db8::1]:53".parse().unwrap())
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn live_local_endpoints_identify_the_owner() {
        use std::net::{TcpListener, TcpStream, UdpSocket};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let client = TcpStream::connect(peer).unwrap();
        let (_server, src) = listener.accept().unwrap();
        assert_eq!(client.local_addr().unwrap(), src);
        assert_eq!(lookup(src, Some(src), false, true).uid, None);
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        for (src, datagram) in [(src, false), (udp.local_addr().unwrap(), true)] {
            let owner = lookup(src, Some(peer), datagram, true);
            assert!(owner.uid.is_some());
            assert_eq!(
                owner.path.as_deref(),
                std::env::current_exe().unwrap().to_str()
            );
        }
    }
}
