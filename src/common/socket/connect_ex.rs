//! A writable Winsock socket can still be completing a nonblocking connect.
//! Handing it to a relay at that point can lose a half-close on a duplicate.
//! ConnectEx supplies an explicit completion and a synchronous context update.
use super::{CancellationToken, ConnectedTcp, finish_tcp};
use socket2::{SockAddr, Socket};
use std::io;
use std::net::SocketAddr;
use std::os::windows::io::{AsRawSocket, FromRawHandle, OwnedHandle};
use std::ptr;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Networking::WinSock::{
    LPFN_CONNECTEX, SIO_GET_EXTENSION_FUNCTION_POINTER, SO_UPDATE_CONNECT_CONTEXT, SOCKET,
    SOL_SOCKET, WSA_IO_PENDING, WSAGetLastError, WSAGetOverlappedResult, WSAID_CONNECTEX, WSAIoctl,
    setsockopt,
};
use windows_sys::Win32::System::IO::{CancelIoEx, OVERLAPPED};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

fn socket_error() -> io::Error {
    // SAFETY: WSAGetLastError reads the calling thread's Winsock error.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

fn extension(fd: SOCKET) -> LPFN_CONNECTEX {
    let mut function: LPFN_CONNECTEX = None;
    let mut size = 0;
    // SAFETY: the provider writes a function pointer for this socket's catalog
    // entry synchronously. IPv4 and IPv6 providers can supply different pointers.
    let status = unsafe {
        WSAIoctl(
            fd,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            ptr::from_ref(&WSAID_CONNECTEX).cast(),
            size_of_val(&WSAID_CONNECTEX) as u32,
            (&raw mut function).cast(),
            size_of::<LPFN_CONNECTEX>() as u32,
            &mut size,
            ptr::null_mut(),
            None,
        )
    };
    if status == 0 && size as usize == size_of::<LPFN_CONNECTEX>() {
        function
    } else {
        None
    }
}

fn wait(
    event: HANDLE,
    started: Instant,
    timeout: Duration,
    cancel: Option<&CancellationToken>,
) -> io::Result<()> {
    loop {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let left = timeout.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let delay = if cancel.is_some() {
            left.min(Duration::from_millis(100))
        } else {
            left
        };
        // Round up to the next millisecond and reserve INFINITE for Winsock.
        let millis = delay
            .as_nanos()
            .div_ceil(1_000_000)
            .min(u128::from(u32::MAX - 1));
        // SAFETY: this event belongs to the caller's pending operation.
        match unsafe { WaitForSingleObject(event, millis as u32) } {
            WAIT_OBJECT_0 => return Ok(()),
            WAIT_TIMEOUT => continue,
            WAIT_FAILED => return Err(io::Error::last_os_error()),
            _ => return Err(io::Error::other("Unexpected Winsock wait result")),
        }
    }
}

pub(super) fn connect(
    socket: Socket,
    target: SocketAddr,
    timeout: Duration,
    cancel: Option<&CancellationToken>,
) -> io::Result<ConnectedTcp> {
    if timeout.is_zero() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let started = Instant::now();
    let fd = socket.as_raw_socket() as SOCKET;
    let Some(dial) = extension(fd) else {
        // A third-party Winsock provider may expose only ordinary connect.
        if cancel.is_some() {
            return super::race::connect(std::slice::from_ref(&target), timeout, cancel);
        }
        socket.connect_timeout(&target.into(), timeout)?;
        socket.peer_addr()?;
        return finish_tcp(socket, target);
    };
    let destination = SockAddr::from(target);
    let local: SocketAddr = if target.is_ipv4() {
        ([0; 4], 0).into()
    } else {
        ([0; 8], 0).into()
    };
    socket.bind(&local.into())?;
    // SAFETY: unnamed manual-reset event, exclusively owned until completion.
    let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if event.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateEventW transferred one valid kernel handle.
    let _event = unsafe { OwnedHandle::from_raw_handle(event) };
    let mut operation = OVERLAPPED {
        hEvent: event,
        ..Default::default()
    };
    let op = &raw mut operation;
    // SAFETY: the socket is bound. The destination, event and OVERLAPPED stay
    // in this scope until synchronous completion or the final blocking drain.
    let done = unsafe {
        dial(
            fd,
            destination.as_ptr().cast(),
            destination.len(),
            ptr::null(),
            0,
            ptr::null_mut(),
            op,
        )
    };
    if done == 0 {
        let error = socket_error();
        if error.raw_os_error() != Some(WSA_IO_PENDING) {
            return Err(error);
        }
        let waited = wait(event, started, timeout, cancel);
        // SAFETY: cancellation can race completion. Drain in both cases, so
        // the provider relinquishes its pointer before the stack frame exits.
        let success = unsafe {
            if waited.is_err() {
                CancelIoEx(fd as _, op);
            }
            WSAGetOverlappedResult(fd, op, &mut 0, 1, &mut 0)
        };
        waited?;
        if success == 0 {
            return Err(socket_error());
        }
    }
    if cancel.is_some_and(CancellationToken::is_cancelled) {
        return Err(io::ErrorKind::ConnectionAborted.into());
    }
    // SAFETY: ConnectEx completed successfully. The context update takes no data.
    if unsafe { setsockopt(fd, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, ptr::null(), 0) } != 0 {
        return Err(socket_error());
    }
    finish_tcp(socket, target)
}
