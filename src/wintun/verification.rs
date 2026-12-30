//! Native adapter tests. Only the explicit, elevated test touches the network.
use super::{Adapter, sys};
use core::ffi::c_void;
use core::mem::{size_of_val, zeroed};
use core::ptr;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToIndex, CreateUnicastIpAddressEntry, DeleteUnicastIpAddressEntry,
    GetBestInterfaceEx, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2Ex,
    InitializeUnicastIpAddressEntry, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, IpDadStatePreferred, IpPrefixOriginManual, IpSuffixOriginManual, SOCKADDR_IN,
};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

const LOCAL: [u8; 4] = [192, 0, 2, 1];
const PEER: [u8; 4] = [192, 0, 2, 2];
const PAYLOAD: &[u8] = b"wintun-rs local test";

fn ipv4(ip: [u8; 4]) -> SOCKADDR_IN {
    let mut addr: SOCKADDR_IN = unsafe { zeroed() };
    addr.sin_family = AF_INET;
    addr.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip);
    addr
}

struct TestAddress(MIB_UNICASTIPADDRESS_ROW);

impl Drop for TestAddress {
    fn drop(&mut self) {
        unsafe { DeleteUnicastIpAddressEntry(&self.0) };
    }
}

fn configure_test_address(luid: u64) -> TestAddress {
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { zeroed() };
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid.Value = luid;
    row.Address.Ipv4 = ipv4(LOCAL);
    row.PrefixOrigin = IpPrefixOriginManual;
    row.SuffixOrigin = IpSuffixOriginManual;
    row.OnLinkPrefixLength = 30;
    row.DadState = IpDadStatePreferred;
    assert_eq!(unsafe { CreateUnicastIpAddressEntry(&row) }, 0);
    let guard = TestAddress(row);
    let mut index = 0;
    assert_eq!(
        unsafe { ConvertInterfaceLuidToIndex(&guard.0.InterfaceLuid, &mut index) },
        0
    );
    let dest = ipv4(PEER);
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let mut best = 0;
        let result = unsafe { GetBestInterfaceEx(ptr::from_ref(&dest).cast(), &mut best) };
        if result == 0 && best == index {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "The test adapter did not acquire the test route"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    guard
}

fn ping() -> Result<(), u32> {
    let icmp = unsafe { IcmpCreateFile() };
    if icmp == INVALID_HANDLE_VALUE {
        return Err(sys::last_error());
    }
    let mut buffer = [0u64; 128];
    let count = unsafe {
        IcmpSendEcho2Ex(
            icmp,
            ptr::null_mut(),
            None,
            ptr::null(),
            u32::from_ne_bytes(LOCAL),
            u32::from_ne_bytes(PEER),
            PAYLOAD.as_ptr().cast::<c_void>(),
            PAYLOAD.len() as u16,
            ptr::null(),
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            4000,
        )
    };
    let error = sys::last_error();
    unsafe { IcmpCloseHandle(icmp) };
    if count == 0 {
        return Err(error);
    }
    let status = (buffer[0] >> 32) as u32;
    if status == 0 { Ok(()) } else { Err(status) }
}

fn checksum(data: &[u8]) -> [u8; 2] {
    let mut sum: u32 = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u32::from(u16::from_be_bytes([p[0], p[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (!(sum as u16)).to_be_bytes()
}

fn echo_reply(request: &[u8]) -> Option<Vec<u8>> {
    if request.len() != 28 + PAYLOAD.len()
        || request[0] != 0x45
        || request[9] != 1
        || request[12..16] != LOCAL
        || request[16..20] != PEER
        || request[20] != 8
        || &request[28..] != PAYLOAD
    {
        return None;
    }
    let mut packet = request.to_vec();
    packet[12..16].copy_from_slice(&PEER);
    packet[16..20].copy_from_slice(&LOCAL);
    packet[10..12].fill(0);
    packet[20] = 0;
    packet[22..24].fill(0);
    let ip = checksum(&packet[..20]);
    let icmp = checksum(&packet[20..]);
    packet[10..12].copy_from_slice(&ip);
    packet[22..24].copy_from_slice(&icmp);
    Some(packet)
}

#[test]
fn echo_test_is_scoped_to_its_own_packets() {
    let mut request = vec![0u8; 28];
    request[0] = 0x45;
    request[9] = 1;
    request[12..16].copy_from_slice(&LOCAL);
    request[16..20].copy_from_slice(&PEER);
    request[20] = 8;
    request.extend(PAYLOAD);
    let reply = echo_reply(&request).unwrap();
    assert_eq!(checksum(&reply[..20]), [0; 2]);
    assert_eq!(checksum(&reply[20..]), [0; 2]);
    assert!(echo_reply(&reply).is_none());
    assert!(echo_reply(&request[..27]).is_none());
    request[28] ^= 1;
    assert!(echo_reply(&request).is_none());
}

#[test]
#[ignore = "requires a dedicated elevated Windows test environment"]
fn live_adapter_round_trip() {
    let name = format!("CorduitTest-{}", std::process::id());
    let adapter = Adapter::create(&name).unwrap();
    let luid = adapter.luid();
    assert_ne!(luid, 0);
    let second = Adapter::open_or_create(&name).unwrap();
    assert_eq!(second.luid(), luid);
    drop(second);
    let session = adapter
        .start_session(super::session::WINTUN_MIN_RING_CAPACITY)
        .unwrap();
    // Some Windows policies restrict kernel module enumeration even when
    // the process can open the device. Packet I/O is the acceptance criterion.
    let version = super::version::get_running_driver_version();
    if version != 0 {
        println!("Wintun driver {}.{}", version >> 16, version & 0xffff);
    }
    let _address = configure_test_address(luid);
    let echo = std::thread::spawn(ping);
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut replied = false;
    while Instant::now() < deadline && !echo.is_finished() {
        let Some(packet) = session.try_receive().unwrap() else {
            let status = unsafe { WaitForSingleObject(session.read_event(), 100) };
            assert!(matches!(
                status,
                WAIT_OBJECT_0 | windows_sys::Win32::Foundation::WAIT_TIMEOUT
            ));
            continue;
        };
        if let Some(reply) = echo_reply(packet.bytes()) {
            session.send_packet(&reply).unwrap();
            replied = true;
            break;
        }
    }
    let result = echo.join().unwrap();
    assert!(
        replied,
        "Windows did not deliver the echo request to the test adapter ({result:?})"
    );
    assert_eq!(result, Ok(()));
}
