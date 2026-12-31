//! Best-effort socket ownership. A missing value never implies a privileged UID.
use std::net::SocketAddr;
use std::sync::OnceLock;

#[cfg(any(target_os = "linux", target_os = "android", test))]
mod owner;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use owner::get_process_name_by_pid;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) use owner::lookup;
#[cfg(target_os = "windows")]
pub use windows::get_process_name_by_pid;
#[cfg(windows)]
pub(crate) use windows::image;
#[cfg(target_os = "windows")]
pub(super) use windows::lookup;
#[cfg(all(windows, test))]
pub(crate) use windows::pid as socket_pid;

#[derive(Clone, Default)]
pub(super) struct Identity {
    pub uid: Option<u32>,
    pub pid: Option<u32>,
    pub name: Option<String>,
    pub path: Option<String>,
}

#[derive(Clone, Copy)]
pub(super) enum Requirement {
    Numeric,
    Process,
}

impl Requirement {
    pub(super) fn resolve(
        self,
        flow: Option<crate::flow::tun_bridge::Flow>,
        client: SocketAddr,
        listener: impl FnOnce() -> Option<SocketAddr>,
        udp: bool,
    ) -> Identity {
        let process = matches!(self, Self::Process);
        if let Some(flow) = flow {
            return lookup(flow.src, Some(flow.dst), udp, process);
        }
        let canonical = |a: SocketAddr| SocketAddr::new(a.ip().to_canonical(), a.port());
        let Some(listener) = listener().map(canonical) else {
            return Identity::default();
        };
        let client = canonical(client);
        if !client.ip().is_loopback()
            || !listener.ip().is_loopback()
            || client.is_ipv4() != listener.is_ipv4()
        {
            return Identity::default();
        }
        lookup(client, Some(listener), udp, process)
    }
}

/// Cache only for one accepted TCP socket or pinned UDP sender. Numeric owner
/// rules must not expose an image path cached before a profile refresh.
/// Most profiles need neither, so keep the empty slots small.
#[derive(Clone, Default)]
pub(super) struct ConnectionOwner {
    numeric: OnceLock<Box<Identity>>,
    process: OnceLock<Box<Identity>>,
}

impl ConnectionOwner {
    pub(super) fn get(&self, need: Requirement, lookup: impl FnOnce() -> Identity) -> &Identity {
        match need {
            Requirement::Numeric => &self.numeric,
            Requirement::Process => &self.process,
        }
        .get_or_init(|| Box::new(lookup()))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "windows")))]
pub(super) fn lookup(_: SocketAddr, _: Option<SocketAddr>, _: bool, _: bool) -> Identity {
    Identity::default()
}

#[cfg(target_os = "macos")]
pub fn get_process_name_by_pid(pid: u32) -> Option<String> {
    let mut buffer = [0u8; 4096];
    // SAFETY: proc_pidpath writes at most the supplied capacity. Depending on
    // the SDK, its return value may exclude the terminating NUL.
    let len = unsafe {
        libc::proc_pidpath(
            i32::try_from(pid).ok()?,
            buffer.as_mut_ptr().cast(),
            buffer.len() as u32,
        )
    };
    let len = usize::try_from(len).ok()?;
    if len == 0 || len >= buffer.len() {
        return None;
    }
    let path = std::ffi::CStr::from_bytes_until_nul(&buffer[..=len])
        .ok()?
        .to_str()
        .ok()?;
    path.rsplit('/').next().map(str::to_string)
}

#[cfg(not(any(
    target_os = "windows",
    target_os = "linux",
    target_os = "macos",
    target_os = "android"
)))]
pub fn get_process_name_by_pid(_: u32) -> Option<String> {
    None
}

/// For legacy callers that only know a TCP socket's local endpoint. Ambiguous
/// sockets are skipped. TUN routing provides both endpoints to `lookup`.
pub fn get_process_name_by_socket(local_addr: SocketAddr) -> Option<String> {
    lookup(local_addr, None, false, true).name
}

pub fn get_process_name(local_addr: Option<SocketAddr>, pid: Option<u32>) -> Option<String> {
    pid.and_then(get_process_name_by_pid)
        .or_else(|| local_addr.and_then(get_process_name_by_socket))
}

pub fn matches_process_name(pattern: &str, process_name: &str) -> bool {
    let pattern = pattern.to_lowercase();
    let process = process_name.to_lowercase();
    let basename = process.rsplit(['/', '\\']).next().unwrap_or(&process);
    pattern == process
        || pattern.strip_suffix(".exe").unwrap_or(&pattern)
            == basename.strip_suffix(".exe").unwrap_or(basename)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_matches_process_name_exact() {
        assert!(matches_process_name("chrome", "chrome"));
        assert!(matches_process_name("Chrome", "chrome"));
        assert!(matches_process_name("chrome", "Chrome"));
    }

    #[test]
    fn test_matches_process_name_with_path() {
        assert!(matches_process_name("chrome", "/usr/bin/chrome"));
        assert!(matches_process_name(
            "chrome",
            r"C:\Program Files\Google\Chrome\chrome"
        ));
        assert!(matches_process_name(
            "chrome",
            r"C:\Program Files\Google\Chrome\CHROME.EXE"
        ));
    }

    #[test]
    fn test_matches_process_name_with_exe() {
        assert!(matches_process_name("chrome.exe", "chrome"));
        assert!(matches_process_name("chrome", "chrome.exe"));
        assert!(matches_process_name("chrome.exe", "chrome.exe"));
    }

    #[test]
    fn test_matches_process_name_no_match() {
        assert!(!matches_process_name("chrome", "firefox"));
        assert!(!matches_process_name("chrome", "chromium"));
    }
}
