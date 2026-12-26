use super::{Counters, Result, add, invalid};

// Darwin's getifaddrs exposes 32-bit counters. NET_RT_IFLIST2 returns if_data64.
pub(super) fn system() -> Result<Counters> {
    let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, libc::NET_RT_IFLIST2, 0];
    let mut len = 0usize;
    let mut query = |buffer: *mut libc::c_void, len: &mut usize| {
        // SAFETY: mib and len are valid for the call. The output is either null
        // for the size query or a writable allocation of the advertised length.
        unsafe { libc::sysctl(mib.as_mut_ptr(), 6, buffer, len, std::ptr::null_mut(), 0) }
    };
    if query(std::ptr::null_mut(), &mut len) != 0 || !(1..=1 << 20).contains(&len) {
        return Err(invalid());
    }
    let mut buf = vec![0u8; len];
    if query(buf.as_mut_ptr().cast(), &mut len) != 0 {
        return Err(invalid());
    }
    let mut data = buf.get(..len).ok_or_else(invalid)?;
    let mut rows = Counters::new();
    while !data.is_empty() {
        let head = data.get(..4).ok_or_else(invalid)?;
        let size = u16::from_ne_bytes([head[0], head[1]]) as usize;
        if !(4..=data.len()).contains(&size) {
            return Err(invalid());
        }
        // RTM_VERSION and RTM_IFINFO2 are only exported by libc on macOS.
        if head[2] == 5 && head[3] == 0x12 {
            if size < size_of::<libc::if_msghdr2>() {
                return Err(invalid());
            }
            // SAFETY: the complete Darwin header is present. Its fields are
            // integers and the kernel does not promise alignment in this buffer.
            let msg = unsafe { data.as_ptr().cast::<libc::if_msghdr2>().read_unaligned() };
            if msg.ifm_flags & (libc::IFF_UP | libc::IFF_LOOPBACK) == libc::IFF_UP {
                let mut name = [0; libc::IF_NAMESIZE];
                // SAFETY: if_indextoname writes at most IF_NAMESIZE bytes, including NUL.
                if unsafe { libc::if_indextoname(msg.ifm_index.into(), name.as_mut_ptr()) }
                    .is_null()
                {
                    return Err(invalid());
                }
                // SAFETY: a successful query left a terminated name in the buffer.
                let name = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
                    .to_str()
                    .map_err(|_| invalid())?;
                add(
                    &mut rows,
                    name,
                    msg.ifm_data.ifi_ibytes,
                    msg.ifm_data.ifi_obytes,
                )?;
            }
        }
        data = &data[size..];
    }
    Ok(rows)
}
