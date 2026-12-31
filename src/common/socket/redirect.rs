//! WFP local-proxy metadata. Only Winsock supplies the original target. Opaque
//! redirect records travel with the outbound dial, never in the user payload.
use std::cell::Cell;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::windows::io::AsRawSocket;
use windows::Win32::Networking::WinSock::{
    SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT, SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS,
    SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS, SOCKET, WSAGetLastError, WSAIoctl,
};

thread_local! {
    static RECORDS: Cell<Option<Box<[u8]>>> = const { Cell::new(None) };
}

#[allow(unsafe_code)]
fn control(
    socket: &impl AsRawSocket,
    code: u32,
    input: &[u8],
    out: &mut [u8],
) -> io::Result<usize> {
    let mut count = 0;
    let status = unsafe {
        WSAIoctl(
            SOCKET(socket.as_raw_socket() as usize),
            code,
            (!input.is_empty()).then_some(input.as_ptr().cast()),
            input.len() as u32,
            (!out.is_empty()).then_some(out.as_mut_ptr().cast()),
            out.len() as u32,
            &mut count,
            None,
            None,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }.0));
    }
    Ok(count as usize)
}

/// Keep the original socket identity across a synchronous proxied TCP dial.
pub(crate) fn apply(socket: &socket2::Socket) -> io::Result<()> {
    RECORDS.with(|slot| {
        let Some(records) = slot.take() else {
            return Ok(());
        };
        let result = control(
            socket,
            SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS,
            &records,
            &mut [],
        );
        slot.set(Some(records));
        result.map(|_| ())
    })
}

fn decode(data: &[u8], pids: &[u32]) -> io::Result<(u32, SocketAddr)> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "Invalid ALE redirect context");
    let record: &[u8; 28] = data.try_into().map_err(|_| invalid())?;
    let pid = u32::from_le_bytes(record[4..8].try_into().unwrap());
    let port = u16::from_be_bytes([record[8], record[9]]);
    if &record[..4] != b"CDR1"
        || pid == 0
        || pids.binary_search(&pid).is_err()
        || port == 0
        || record[11] != 0
        || (record[10] == 4 && record[16..].iter().any(|&b| b != 0))
    {
        return Err(invalid());
    }
    let ip = match record[10] {
        4 => IpAddr::V4(Ipv4Addr::new(
            record[12], record[13], record[14], record[15],
        )),
        6 => IpAddr::V6(Ipv6Addr::from(*record[12..].first_chunk::<16>().unwrap())),
        _ => return Err(invalid()),
    }
    .to_canonical();
    if ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() {
        return Err(invalid());
    }
    Ok((pid, SocketAddr::new(ip, port)))
}

pub(crate) struct Original {
    pub(crate) pid: u32,
    pub(crate) target: SocketAddr,
    records: Box<[u8]>,
}

pub(crate) fn query(stream: &TcpStream, pids: &[u32]) -> io::Result<Original> {
    let mut context = [0u8; 28];
    let n = control(
        stream,
        SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT,
        &[],
        &mut context,
    )?;
    let (pid, target) = decode(context.get(..n).unwrap_or_default(), pids)?;
    let mut inline = [0u8; 512];
    let mut large;
    let query =
        |out: &mut [u8]| control(stream, SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS, &[], out);
    let (records, n) = match query(&mut inline) {
        Ok(n) => (&inline[..], n),
        Err(e) if matches!(e.raw_os_error(), Some(10014 | 10040 | 10055 | 122)) => {
            large = vec![0; 16 * 1024];
            let n = query(&mut large)?;
            (&large[..], n)
        }
        Err(error) => return Err(error),
    };
    if n == 0 || n > records.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid ALE redirect records",
        ));
    }
    Ok(Original {
        pid,
        target,
        records: records[..n].into(),
    })
}

impl Original {
    pub(crate) fn relay<T>(self, work: impl FnOnce() -> T) -> T {
        struct Restore(Option<Box<[u8]>>);
        impl Drop for Restore {
            fn drop(&mut self) {
                RECORDS.set(self.0.take());
            }
        }
        let _restore = Restore(RECORDS.replace(Some(self.records)));
        work()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_selected_nonlocal_kernel_destinations() {
        let mut record = [0; 28];
        record[..4].copy_from_slice(b"CDR1");
        record[4..8].copy_from_slice(&1234u32.to_le_bytes());
        record[8..10].copy_from_slice(&443u16.to_be_bytes());
        record[10] = 4;
        record[12..16].copy_from_slice(&[192, 0, 2, 1]);
        assert_eq!(
            decode(&record, &[1234]).unwrap(),
            (1234, "192.0.2.1:443".parse().unwrap())
        );
        assert!(decode(&record, &[1235]).is_err());
        assert_eq!(decode(&record, &[4, 1234, 5678]).unwrap().0, 1234);
        record[11] = 1;
        assert!(decode(&record, &[1234]).is_err());
        record[11] = 0;
        record[27] = 1;
        assert!(decode(&record, &[1234]).is_err());
        record[27] = 0;
        assert!(decode(&record[..27], &[1234]).is_err());
        record[10] = 6;
        record[12..].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        assert!(decode(&record, &[1234]).is_err());
        record[12..].copy_from_slice(&"2001:db8::7".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(
            decode(&record, &[1234]).unwrap(),
            (1234, "[2001:db8::7]:443".parse().unwrap())
        );
        record[8..10].fill(0);
        assert!(decode(&record, &[1234]).is_err());
    }
}
