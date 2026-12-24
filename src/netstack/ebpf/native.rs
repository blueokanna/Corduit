use super::{Insn, UidSelection, program};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const BPF_PROG_LOAD: u32 = 5;
const BPF_LINK_CREATE: u32 = 28;
const BPF_PROG_TYPE_CGROUP_SOCK: u32 = 9;
const BPF_CGROUP_INET_SOCK_CREATE: u32 = 2;

/// One unpinned kernel BPF link. Dropping the handle or exiting closes the
/// descriptor. No global detach, bpffs mount or persistent program is used.
#[must_use = "dropping the link stops marking new sockets"]
#[derive(Debug)]
pub struct SocketMarkLink {
    _link: OwnedFd,
}

impl SocketMarkLink {
    /// Attach to an open cgroup v2 directory in the host UID namespace.
    /// Requires a kernel supporting cgroup BPF links and sufficient privileges.
    /// Set up the host's masked `fwmark` routing rules before attaching.
    /// `bit` must have exactly one bit set. Up to 256 UID entries are accepted.
    /// The engine must keep its real UID for the lifetime of this link.
    pub fn attach(cgroup: &File, bit: u32, users: UidSelection<'_>) -> io::Result<Self> {
        if !cgroup.metadata()?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a cgroup v2 directory",
            ));
        }
        // SAFETY: getuid takes no arguments and cannot fail.
        let code = program(bit, users, unsafe { libc::getuid() })?;
        let prog = load(&code)?;
        let attrs = [
            prog.as_raw_fd() as u32,
            cgroup.as_raw_fd() as u32,
            BPF_CGROUP_INET_SOCK_CREATE,
            0,
        ];
        // SAFETY: The four words are the full fixed prefix of link_create.
        // Both referenced descriptors stay open throughout this syscall.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_LINK_CREATE,
                attrs.as_ptr(),
                size_of_val(&attrs),
            )
        };
        Ok(Self { _link: owned(fd)? })
    }
}

fn owned(fd: libc::c_long) -> io::Result<OwnedFd> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Successful PROG_LOAD and LINK_CREATE both return a new descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
}

fn load(code: &[Insn]) -> io::Result<OwnedFd> {
    // bpf_attr.prog_load through expected_attach_type. Aligned u64 pointers
    // occupy eight bytes on 32-bit Android as well. Zero every unused field.
    let mut attr = [0u8; 72];
    attr[0..4].copy_from_slice(&BPF_PROG_TYPE_CGROUP_SOCK.to_ne_bytes());
    attr[4..8].copy_from_slice(&(code.len() as u32).to_ne_bytes());
    attr[8..16].copy_from_slice(&(code.as_ptr() as u64).to_ne_bytes());
    attr[16..24].copy_from_slice(&(c"PolyForm-Strict-1.0.0".as_ptr() as u64).to_ne_bytes());
    attr[68..72].copy_from_slice(&BPF_CGROUP_INET_SOCK_CREATE.to_ne_bytes());
    // SAFETY: All bytes are initialized, both pointers are live for the call,
    // and the instruction count corresponds to the borrowed slice.
    let fd = unsafe { libc::syscall(libc::SYS_bpf, BPF_PROG_LOAD, attr.as_ptr(), attr.len()) };
    owned(fd)
}
