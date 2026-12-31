//! Wintun 0.14.1 shared rings. Descriptor names are from the driver's
//! perspective. Users read `send` and write `receive`.

use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicU32, Ordering, fence};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_HANDLE_EOF, ERROR_INVALID_DATA, ERROR_INVALID_PARAMETER,
    ERROR_NO_MORE_ITEMS, ERROR_NOT_ENOUGH_MEMORY, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent};

use super::{device::WintunAdapter, logger, sys};
use std::io;
use windows_sys::Win32::Foundation::{ERROR_OPERATION_ABORTED, WAIT_FAILED, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{INFINITE, WaitForMultipleObjects};

pub const WINTUN_MIN_RING_CAPACITY: u32 = 0x20000;
pub const WINTUN_MAX_RING_CAPACITY: u32 = 0x4000000;
pub const WINTUN_MAX_IP_PACKET_SIZE: u32 = 0xffff;
const ALIGNMENT: u32 = 4;
const HEADER: u32 = size_of::<u32>() as u32;
const TUN_IOCTL_REGISTER_RINGS: u32 = (51820 << 16) | (3 << 14) | (0x970 << 2);

#[repr(C)]
struct TunRing {
    head: AtomicU32,
    tail: AtomicU32,
    alertable: AtomicU32,
}

#[repr(C)]
struct RingDescriptor {
    ring_size: u32,
    ring: *mut TunRing,
    tail_moved: HANDLE,
}

#[repr(C)]
struct TunRegisterRings {
    send: RingDescriptor,
    receive: RingDescriptor,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(TUN_IOCTL_REGISTER_RINGS == 0xCA6C_E5C0);
    assert!(size_of::<TunRing>() == 12);
    assert!(offset_of!(RingDescriptor, ring) == 8);
    assert!(offset_of!(RingDescriptor, tail_moved) == 16);
    assert!(size_of::<RingDescriptor>() == 24);
    assert!(size_of::<TunRegisterRings>() == 48);
};

fn record_size(size: u32) -> u32 {
    (HEADER + size + ALIGNMENT - 1) & !(ALIGNMENT - 1)
}

/// Size a burst in ABI records, including the empty slot that distinguishes
/// a full ring from an empty one. The driver requires a power of two.
pub(crate) fn ring_capacity(mtu: u16, packets: u16) -> u32 {
    let bytes = record_size(u32::from(mtu))
        .saturating_mul(u32::from(packets))
        .saturating_add(ALIGNMENT);
    bytes
        .clamp(WINTUN_MIN_RING_CAPACITY, WINTUN_MAX_RING_CAPACITY)
        .next_power_of_two()
}

fn ring_size(capacity: u32) -> u32 {
    // A maximum-size record can begin at capacity - 4 and extend into slack.
    size_of::<TunRing>() as u32 + capacity + record_size(WINTUN_MAX_IP_PACKET_SIZE) - ALIGNMENT
}

struct Region(NonNull<u8>);

// SAFETY: VirtualAlloc memory is process-wide and never moves. Only Ring
// accesses it while live. The final owner frees it after the driver closes.
unsafe impl Send for Region {}
unsafe impl Sync for Region {}

impl Drop for Region {
    fn drop(&mut self) {
        unsafe { VirtualFree(self.0.as_ptr().cast(), 0, MEM_RELEASE) };
    }
}

/// One outstanding record is implicit. For a small overlap, track only the
/// offsets still owned by callers, even when the oldest reservation stalls.
#[derive(Default)]
struct Cursor {
    next: u32,
    published: u32,
    offsets: [u32; 8],
    count: usize,
    pending: Vec<u64>,
}

impl Cursor {
    fn bit(offset: u32) -> (usize, u64) {
        let slot = offset / ALIGNMENT;
        ((slot / u64::BITS) as usize, 1u64 << (slot % u64::BITS))
    }

    fn reserve(&mut self, stride: u32, capacity: u32) -> Result<(), u32> {
        let end = (self.next + stride) & (capacity - 1);
        if self.next == self.published {
            self.next = end;
            return Ok(());
        }
        if self.count == self.offsets.len() {
            let words = (capacity / ALIGNMENT / u64::BITS) as usize;
            self.pending
                .try_reserve_exact(words)
                .map_err(|_| ERROR_NOT_ENOUGH_MEMORY)?;
            self.pending.resize(words, 0);
            for &offset in &self.offsets {
                let (word, bit) = Self::bit(offset);
                self.pending[word] |= bit;
            }
            self.count = 0;
        }
        if self.pending.is_empty() {
            if self.count == 0 {
                self.offsets[0] = self.published;
                self.count = 1;
            }
            self.offsets[self.count] = self.next;
            self.count += 1;
        } else {
            let (word, bit) = Self::bit(self.next);
            self.pending[word] |= bit;
        }
        self.next = end;
        Ok(())
    }

    fn finish(&mut self, ring: &Ring, packet: *const u8) -> Result<bool, u32> {
        let Some(offset) = (packet as usize).checked_sub(ring.payload(0) as usize) else {
            return Err(ERROR_INVALID_PARAMETER);
        };
        if offset >= ring.capacity as usize || offset % ALIGNMENT as usize != 0 {
            return Err(ERROR_INVALID_PARAMETER);
        }
        if self.pending.is_empty() && self.count == 0 {
            if self.published == self.next || offset as u32 != self.published {
                return Err(ERROR_INVALID_PARAMETER);
            }
            let size = ring.header(self.published).load(Ordering::Relaxed);
            if size > WINTUN_MAX_IP_PACKET_SIZE
                || record_size(size) != ring.distance(self.published, self.next)
            {
                return Err(ERROR_INVALID_DATA);
            }
            self.published = self.next;
            return Ok(true);
        }
        let offset = offset as u32;
        let slot = self.locate(offset).ok_or(ERROR_INVALID_PARAMETER)?;
        if offset != self.published {
            // Only completion of the record at the publication cursor can
            // advance the driver-visible index.
            self.remove(slot);
            return Ok(false);
        }
        // Validate the entire contiguous prefix before changing either the
        // publication cursor or the completion state. A failed finish can retry.
        let mut end = offset;
        loop {
            let size = ring.header(end).load(Ordering::Relaxed);
            let remaining = ring.distance(end, self.next);
            if size > WINTUN_MAX_IP_PACKET_SIZE || record_size(size) > remaining {
                return Err(ERROR_INVALID_DATA);
            }
            end = (end + record_size(size)) & (ring.capacity - 1);
            if end == self.next || self.locate(end).is_some() {
                break;
            }
        }
        self.remove(slot);
        self.published = end;
        if end == self.next && !self.pending.is_empty() {
            self.pending = Vec::new();
        }
        Ok(true)
    }

    fn locate(&self, offset: u32) -> Option<usize> {
        if self.pending.is_empty() {
            return self.offsets[..self.count].iter().position(|&v| v == offset);
        }
        let (word, bit) = Self::bit(offset);
        (self.pending[word] & bit != 0).then_some(offset as usize)
    }

    fn remove(&mut self, slot: usize) {
        if self.pending.is_empty() {
            self.count -= 1;
            self.offsets[slot] = self.offsets[self.count];
        } else {
            let (word, bit) = Self::bit(slot as u32);
            self.pending[word] &= !bit;
        }
    }
}

struct Ring {
    capacity: u32,
    base: NonNull<TunRing>,
    event: OwnedHandle,
    cursor: Mutex<Cursor>,
}

// SAFETY: the session owns the mapping until after device close. Shared indices
// are atomic. Each ring's mutex serializes reservation and ordered publication.
// Payloads are exclusively owned by the caller between reservation and finish.
unsafe impl Send for Ring {}
unsafe impl Sync for Ring {}

impl Ring {
    /// `base` points into the session's zero-filled region of `ring_size` bytes.
    unsafe fn new(capacity: u32, base: NonNull<TunRing>) -> Result<Self, u32> {
        let event = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
        if event.is_null() {
            return Err(sys::last_error());
        }
        Ok(Self {
            capacity,
            base,
            event: unsafe { OwnedHandle::from_raw_handle(event) },
            cursor: Mutex::new(Cursor::default()),
        })
    }

    fn descriptor(&self) -> RingDescriptor {
        RingDescriptor {
            ring_size: ring_size(self.capacity),
            ring: self.base.as_ptr(),
            tail_moved: self.event.as_raw_handle(),
        }
    }

    fn shared(&self) -> &TunRing {
        unsafe { self.base.as_ref() }
    }

    fn header(&self, offset: u32) -> &AtomicU32 {
        debug_assert!(offset < self.capacity && offset.is_multiple_of(ALIGNMENT));
        unsafe {
            AtomicU32::from_ptr(
                self.base
                    .as_ptr()
                    .add(1)
                    .cast::<u8>()
                    .add(offset as usize)
                    .cast(),
            )
        }
    }

    fn payload(&self, offset: u32) -> *mut u8 {
        unsafe {
            self.base
                .as_ptr()
                .add(1)
                .cast::<u8>()
                .add((offset + HEADER) as usize)
        }
    }

    fn distance(&self, start: u32, end: u32) -> u32 {
        end.wrapping_sub(start) & (self.capacity - 1)
    }

    fn driver_index(&self, index: &AtomicU32) -> Result<u32, u32> {
        let value = index.load(Ordering::Acquire);
        // Unregistration writes ULONG_MAX. Check EOF before alignment.
        if value >= self.capacity {
            return Err(ERROR_HANDLE_EOF);
        }
        if !value.is_multiple_of(ALIGNMENT) {
            return Err(ERROR_INVALID_DATA);
        }
        Ok(value)
    }

    fn receive(&self) -> Result<(*mut u8, u32), u32> {
        let mut cursor = self.cursor.lock().map_err(|_| ERROR_INVALID_DATA)?;
        let tail = self.driver_index(&self.shared().tail)?;
        let available = self.distance(cursor.next, tail);
        if available == 0 {
            return Err(ERROR_NO_MORE_ITEMS);
        }
        if available + self.distance(cursor.published, cursor.next) >= self.capacity {
            return Err(ERROR_INVALID_DATA);
        }
        let size = self.header(cursor.next).load(Ordering::Relaxed);
        if size > WINTUN_MAX_IP_PACKET_SIZE || record_size(size) > available {
            return Err(ERROR_INVALID_DATA);
        }
        let packet = self.payload(cursor.next);
        cursor.reserve(record_size(size), self.capacity)?;
        Ok((packet, size))
    }

    fn allocate(&self, size: u32) -> Result<*mut u8, u32> {
        if size > WINTUN_MAX_IP_PACKET_SIZE {
            return Err(ERROR_INVALID_PARAMETER);
        }
        let mut cursor = self.cursor.lock().map_err(|_| ERROR_INVALID_DATA)?;
        let head = self.driver_index(&self.shared().head)?;
        let used =
            self.distance(head, cursor.published) + self.distance(cursor.published, cursor.next);
        if used >= self.capacity {
            return Err(ERROR_INVALID_DATA);
        }
        let stride = record_size(size);
        if stride > self.capacity - used - ALIGNMENT {
            return Err(ERROR_BUFFER_OVERFLOW);
        }
        let offset = cursor.next;
        cursor.reserve(stride, self.capacity)?;
        self.header(offset).store(size, Ordering::Relaxed);
        Ok(self.payload(offset))
    }

    fn finish(&self, packet: *const u8, sending: bool) -> Result<(), u32> {
        let mut cursor = self.cursor.lock().map_err(|_| ERROR_INVALID_DATA)?;
        if !cursor.finish(self, packet)? {
            return Ok(());
        }
        let ring = self.shared();
        if !sending {
            ring.head.store(cursor.published, Ordering::Release);
            return Ok(());
        }
        ring.tail.store(cursor.published, Ordering::Release);
        fence(Ordering::SeqCst);
        if ring.alertable.load(Ordering::Acquire) != 0
            && unsafe { SetEvent(self.event.as_raw_handle()) } == 0
        {
            return Err(sys::last_error());
        }
        Ok(())
    }
}

/// Only the registration descriptor crosses the driver ABI. Rust drops fields
/// in declaration order: unregister first, then close events and free memory.
pub(crate) struct WintunSession {
    device: Option<OwnedHandle>,
    incoming: Ring,
    outgoing: Ring,
    _region: Region,
    stop: OwnedHandle,
    _adapter: Option<WintunAdapter>,
}

impl WintunSession {
    fn new(capacity: u32) -> Result<Self, u32> {
        if !capacity.is_power_of_two()
            || !(WINTUN_MIN_RING_CAPACITY..=WINTUN_MAX_RING_CAPACITY).contains(&capacity)
        {
            return Err(ERROR_INVALID_PARAMETER);
        }
        // Manual reset makes shutdown sticky even if it precedes the first wait.
        let stop = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if stop.is_null() {
            return Err(sys::last_error());
        }
        let stop = unsafe { OwnedHandle::from_raw_handle(stop) };
        let bytes = ring_size(capacity) as usize;
        let memory = unsafe {
            VirtualAlloc(
                ptr::null(),
                2 * bytes,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        let region = Region(NonNull::new(memory.cast::<u8>()).ok_or_else(sys::last_error)?);
        let incoming = unsafe { Ring::new(capacity, region.0.cast())? };
        let outgoing = unsafe { Ring::new(capacity, region.0.add(bytes).cast())? };
        Ok(Self {
            device: None,
            incoming,
            outgoing,
            _region: region,
            stop,
            _adapter: None,
        })
    }

    fn register(&mut self, adapter: &WintunAdapter) -> Result<(), u32> {
        let handle = unsafe {
            CreateFileW(
                adapter.interface_filename.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(logger::last_error("Failed to open adapter device object"));
        }
        self.device = Some(unsafe { OwnedHandle::from_raw_handle(handle) });
        let descriptor = TunRegisterRings {
            send: self.incoming.descriptor(),
            receive: self.outgoing.descriptor(),
        };
        let mut returned = 0;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                TUN_IOCTL_REGISTER_RINGS,
                ptr::from_ref(&descriptor).cast::<c_void>(),
                size_of::<TunRegisterRings>() as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(logger::last_error("Failed to register rings"));
        }
        Ok(())
    }
}

impl WintunAdapter {
    pub(crate) fn start_session(self, capacity: u32) -> io::Result<WintunSession> {
        let mut session = WintunSession::new(capacity).map_err(super::os_error)?;
        session.register(&self).map_err(super::os_error)?;
        session._adapter = Some(self);
        Ok(session)
    }
}

impl WintunSession {
    #[cfg(test)]
    pub(crate) fn unregistered() -> Self {
        Self::new(WINTUN_MIN_RING_CAPACITY).unwrap()
    }

    #[cfg(test)]
    pub(crate) fn shutdown_signalled(&self) -> bool {
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        unsafe { WaitForSingleObject(self.stop.as_raw_handle(), 0) == WAIT_OBJECT_0 }
    }

    /// A receive reservation pins its ring storage until the packet is dropped.
    pub(crate) fn try_receive(&self) -> io::Result<Option<Packet<'_>>> {
        match self.incoming.receive() {
            Ok((data, len)) => Ok(Some(Packet {
                session: self,
                data,
                len,
            })),
            Err(ERROR_NO_MORE_ITEMS) => Ok(None),
            Err(code) => Err(super::os_error(code)),
        }
    }

    pub(crate) fn send_packet(&self, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() {
            return Err(super::os_error(ERROR_INVALID_PARAMETER));
        }
        let len =
            u16::try_from(bytes.len()).map_err(|_| super::os_error(ERROR_INVALID_PARAMETER))?;
        let data = self
            .outgoing
            .allocate(u32::from(len))
            .map_err(super::os_error)?;
        // SAFETY: allocate reserved this entire record and the outgoing ring
        // cannot overlap a borrowed incoming packet. Publish only after copying.
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), data, bytes.len()) };
        self.outgoing.finish(data, true).map_err(super::os_error)
    }

    #[cfg(test)]
    pub(super) fn read_event(&self) -> HANDLE {
        self.incoming.event.as_raw_handle()
    }

    pub(crate) fn wait_read(&self) -> io::Result<()> {
        let events = [
            self.stop.as_raw_handle(),
            self.incoming.event.as_raw_handle(),
        ];
        // Both handles are borrowed from the session for the entire wait.
        match unsafe { WaitForMultipleObjects(2, events.as_ptr(), 0, INFINITE) } {
            WAIT_OBJECT_0 => Err(super::os_error(ERROR_OPERATION_ABORTED)),
            code if code == WAIT_OBJECT_0 + 1 => Ok(()),
            WAIT_FAILED => Err(io::Error::last_os_error()),
            _ => Err(super::os_error(ERROR_INVALID_DATA)),
        }
    }

    pub(crate) fn shutdown(&self) -> io::Result<()> {
        if unsafe { SetEvent(self.stop.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

pub(crate) struct Packet<'a> {
    session: &'a WintunSession,
    data: *mut u8,
    len: u32,
}

impl Packet<'_> {
    pub(crate) fn bytes(&self) -> &[u8] {
        // SAFETY: receive checked the record boundary. The driver cannot
        // reclaim these bytes until Drop publishes our completion.
        unsafe { core::slice::from_raw_parts(self.data, self.len as usize) }
    }
}

impl Drop for Packet<'_> {
    fn drop(&mut self) {
        if let Err(code) = self.session.incoming.finish(self.data, false) {
            logger::error_code(code, "Failed to release receive packet");
            let _ = self.session.shutdown();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::WAIT_TIMEOUT;
    use windows_sys::Win32::System::Threading::WaitForSingleObject;

    const CAP: u32 = WINTUN_MIN_RING_CAPACITY;

    fn push(ring: &Ring, data: &[u8]) {
        let tail = ring.shared().tail.load(Ordering::Relaxed);
        ring.header(tail)
            .store(data.len() as u32, Ordering::Relaxed);
        unsafe { ptr::copy_nonoverlapping(data.as_ptr(), ring.payload(tail), data.len()) };
        ring.shared().tail.store(
            (tail + record_size(data.len() as u32)) & (CAP - 1),
            Ordering::Release,
        );
    }

    #[test]
    fn driver_layout_and_ioctl() {
        let session = WintunSession::new(CAP).unwrap();
        let send = session.incoming.descriptor();
        let receive = session.outgoing.descriptor();
        assert_eq!(send.ring_size, CAP + 0x1000c);
        assert_eq!(
            receive.ring as usize - send.ring as usize,
            send.ring_size as usize
        );
        assert_ne!(send.tail_moved, receive.tail_moved);
        assert_eq!(record_size(65535), 0x10004);
        // ARM64 synthesizes constants in multiple instructions.
        #[cfg(target_arch = "x86_64")]
        assert!(
            super::super::embedded_resources::WINTUN_SYS
                .windows(4)
                .any(|v| v == TUN_IOCTL_REGISTER_RINGS.to_le_bytes())
        );
    }

    #[test]
    fn default_burst_reduces_committed_ring_storage_by_six_mib() {
        use windows_sys::Win32::System::Memory::{MEMORY_BASIC_INFORMATION, VirtualQuery};

        fn committed_bytes(capacity: u32) -> usize {
            let session = WintunSession::new(capacity).unwrap();
            let mut info = MEMORY_BASIC_INFORMATION::default();
            let size = size_of::<MEMORY_BASIC_INFORMATION>();
            let written =
                unsafe { VirtualQuery(session._region.0.as_ptr().cast(), &mut info, size) };
            assert_eq!(written, size);
            assert_eq!(info.State, MEM_COMMIT);
            assert!(info.RegionSize >= 2 * ring_size(capacity) as usize);
            info.RegionSize
        }

        let baseline = committed_bytes(4 * 1024 * 1024);
        let current = committed_bytes(ring_capacity(1400, 512));
        println!("Wintun ring commit: {baseline} -> {current} bytes per session");
        assert_eq!(baseline - current, 6 * 1024 * 1024);
    }

    #[test]
    fn single_reservation_rejects_a_changed_header_without_losing_the_record() {
        let session = WintunSession::new(CAP).unwrap();
        let ring = &session.outgoing;
        let packet = ring.allocate(16).unwrap();
        ring.header(0).store(64, Ordering::Relaxed);
        assert_eq!(ring.finish(packet, true), Err(ERROR_INVALID_DATA));
        assert_eq!(ring.shared().tail.load(Ordering::Acquire), 0);
        ring.header(0).store(16, Ordering::Relaxed);
        ring.finish(packet, true).unwrap();
        assert_eq!(ring.shared().tail.load(Ordering::Acquire), 20);
    }

    #[test]
    fn single_reader_and_writer_wrap_without_allocating_completion_maps() {
        let session = WintunSession::new(CAP).unwrap();
        let payload = [0x45; 1400];
        for _ in 0..512 {
            push(&session.incoming, &payload);
            let packet = session.try_receive().unwrap().unwrap();
            assert_eq!(packet.bytes(), payload);
            session.send_packet(packet.bytes()).unwrap();
            drop(packet);
            let tx = session.outgoing.shared();
            tx.head
                .store(tx.tail.load(Ordering::Acquire), Ordering::Release);
        }
        for ring in [&session.incoming, &session.outgoing] {
            let cursor = ring.cursor.lock().unwrap();
            assert_eq!(cursor.next, cursor.published);
            assert_eq!(cursor.pending.capacity(), 0);
        }
    }

    #[test]
    fn overlapping_reservations_preserve_the_first_record_across_wrap() {
        let session = WintunSession::new(CAP).unwrap();
        let ring = &session.outgoing;
        let start = CAP - ALIGNMENT;
        {
            let mut cursor = ring.cursor.lock().unwrap();
            cursor.next = start;
            cursor.published = start;
        }
        ring.shared().head.store(start, Ordering::Release);
        ring.shared().tail.store(start, Ordering::Release);
        let first = ring.allocate(7).unwrap();
        assert_eq!(ring.cursor.lock().unwrap().pending.capacity(), 0);
        let second = ring.allocate(8).unwrap();
        let third = ring.allocate(9).unwrap();
        ring.finish(second, true).unwrap();
        assert_eq!(ring.finish(second, true), Err(ERROR_INVALID_PARAMETER));
        assert_eq!(ring.shared().tail.load(Ordering::Acquire), start);
        ring.finish(first, true).unwrap();
        assert_eq!(ring.shared().tail.load(Ordering::Acquire), 20);
        ring.finish(third, true).unwrap();
        assert_eq!(ring.shared().tail.load(Ordering::Acquire), 36);
        assert_eq!(ring.finish(first, true), Err(ERROR_INVALID_PARAMETER));
        assert_eq!(ring.cursor.lock().unwrap().pending.capacity(), 0);
    }

    #[test]
    fn completion_map_is_temporary_and_only_needed_above_eight_owners() {
        let session = WintunSession::new(1024 * 1024).unwrap();
        let ring = &session.outgoing;
        let first = ring.allocate(12).unwrap();
        // The first owner can hold back a long sequence of finished records.
        for _ in 0..512 {
            let packet = ring.allocate(1400).unwrap();
            ring.finish(packet, true).unwrap();
        }
        let mut rest = Vec::new();
        for _ in 0..7 {
            rest.push(ring.allocate(12).unwrap());
        }
        assert_eq!(ring.cursor.lock().unwrap().pending.capacity(), 0);
        let last = ring.allocate(12).unwrap();
        assert_eq!(ring.cursor.lock().unwrap().pending.len() * 8, 32 * 1024);
        ring.finish(last, true).unwrap();
        assert_eq!(ring.finish(last, true), Err(ERROR_INVALID_PARAMETER));
        for packet in rest.into_iter().rev() {
            ring.finish(packet, true).unwrap();
        }
        assert_eq!(ring.shared().tail.load(Ordering::Acquire), 0);
        ring.finish(first, true).unwrap();
        assert_eq!(
            ring.shared().tail.load(Ordering::Acquire),
            9 * 16 + 512 * 1404
        );
        assert_eq!(ring.cursor.lock().unwrap().pending.capacity(), 0);
    }

    #[test]
    fn malformed_completed_suffix_can_be_retried_without_losing_the_head() {
        let session = WintunSession::new(CAP).unwrap();
        let ring = &session.outgoing;
        let head = ring.allocate(8).unwrap();
        let tail = ring.allocate(8).unwrap();
        ring.finish(tail, true).unwrap();
        ring.header(12).store(16, Ordering::Relaxed);
        assert_eq!(ring.finish(head, true), Err(ERROR_INVALID_DATA));
        assert_eq!(ring.shared().tail.load(Ordering::Acquire), 0);
        ring.header(12).store(8, Ordering::Relaxed);
        ring.finish(head, true).unwrap();
        assert_eq!(ring.shared().tail.load(Ordering::Acquire), 24);
    }

    #[test]
    fn capacity_includes_alignment_header_and_guard_space() {
        assert_eq!(ring_capacity(0, 0), WINTUN_MIN_RING_CAPACITY);
        assert_eq!(ring_capacity(2040, 512), 1024 * 1024);
        assert_eq!(ring_capacity(2041, 512), 2 * 1024 * 1024);
        assert_eq!(ring_capacity(u16::MAX, u16::MAX), WINTUN_MAX_RING_CAPACITY);
    }

    #[test]
    fn receive_and_release_in_order() {
        let session = WintunSession::new(CAP).unwrap();
        push(&session.incoming, &[0x45; 21]);
        push(&session.incoming, &[0x60; 40]);
        let a = session.try_receive().unwrap().unwrap();
        let b = session.try_receive().unwrap().unwrap();
        assert_eq!(a.bytes(), &[0x45; 21]);
        assert_eq!(b.bytes(), &[0x60; 40]);
        assert!(session.try_receive().unwrap().is_none());
        drop(b);
        assert_eq!(session.incoming.shared().head.load(Ordering::Acquire), 0);
        drop(a);
        assert_eq!(session.incoming.shared().head.load(Ordering::Acquire), 72);
    }

    #[test]
    fn corrupt_or_incomplete_records_cannot_advance_the_ring() {
        let session = WintunSession::new(CAP).unwrap();
        let ring = &session.incoming;
        for (tail, size) in [(2, 0), (4, 1), (12, 9), (CAP - 4, 65536)] {
            ring.header(0).store(size, Ordering::Relaxed);
            ring.shared().tail.store(tail, Ordering::Release);
            assert_eq!(ring.receive(), Err(ERROR_INVALID_DATA));
        }
        assert_eq!(ring.shared().head.load(Ordering::Acquire), 0);
        session.outgoing.shared().head.store(1, Ordering::Release);
        assert_eq!(session.outgoing.allocate(16), Err(ERROR_INVALID_DATA));
    }

    #[test]
    fn closed_driver_uses_eof_even_for_unaligned_sentinel() {
        let session = WintunSession::new(CAP).unwrap();
        for index in [CAP, u32::MAX] {
            session
                .incoming
                .shared()
                .tail
                .store(index, Ordering::Release);
            session
                .outgoing
                .shared()
                .head
                .store(index, Ordering::Release);
            assert_eq!(session.incoming.receive(), Err(ERROR_HANDLE_EOF));
            assert_eq!(session.outgoing.allocate(1), Err(ERROR_HANDLE_EOF));
        }
    }

    #[test]
    fn maximum_record_wraps_from_last_header_in_both_directions() {
        let session = WintunSession::new(CAP).unwrap();
        for ring in [&session.outgoing, &session.incoming] {
            let start = CAP - 4;
            let mut cursor = ring.cursor.lock().unwrap();
            cursor.published = start;
            cursor.next = start;
            drop(cursor);
            ring.shared().head.store(start, Ordering::Release);
            ring.shared().tail.store(start, Ordering::Release);
        }
        let data = vec![0x60; 65535];
        push(&session.incoming, &data);
        let (packet, size) = session.incoming.receive().unwrap();
        assert_eq!(size, 65535);
        assert_eq!(
            unsafe { core::slice::from_raw_parts(packet, size as usize) },
            &data
        );
        session.incoming.finish(packet, false).unwrap();
        assert_eq!(
            session.incoming.shared().head.load(Ordering::Acquire),
            65536
        );
        let packet = session.outgoing.allocate(size).unwrap();
        unsafe { ptr::write_bytes(packet, 0x45, size as usize) };
        session.outgoing.finish(packet, true).unwrap();
        assert_eq!(
            session.outgoing.shared().tail.load(Ordering::Acquire),
            65536
        );
    }

    #[test]
    fn notification_follows_contiguous_publication() {
        let session = WintunSession::new(CAP).unwrap();
        let read_event = session.incoming.event.as_raw_handle();
        let ring = &session.outgoing;
        let event = ring.event.as_raw_handle();
        ring.shared().alertable.store(1, Ordering::SeqCst);
        let first = ring.allocate(11).unwrap();
        let second = ring.allocate(20).unwrap();
        ring.finish(second, true).unwrap();
        assert_eq!(unsafe { WaitForSingleObject(event, 0) }, WAIT_TIMEOUT);
        ring.finish(first, true).unwrap();
        assert_eq!(unsafe { WaitForSingleObject(event, 0) }, WAIT_OBJECT_0);
        assert_eq!(ring.shared().tail.load(Ordering::Acquire), 40);
        assert_eq!(unsafe { WaitForSingleObject(event, 0) }, WAIT_TIMEOUT);
        assert_eq!(unsafe { WaitForSingleObject(read_event, 0) }, WAIT_TIMEOUT);
    }

    #[test]
    fn only_outstanding_payload_addresses_are_accepted() {
        let session = WintunSession::new(CAP).unwrap();
        let tx = &session.outgoing;
        let rx = &session.incoming;
        let packet = tx.allocate(32).unwrap();
        unsafe { ptr::write_bytes(packet, 0xff, 32) };
        push(rx, &[0; 32]);
        let (incoming, _) = rx.receive().unwrap();
        for bad in [
            ptr::null(),
            incoming,
            packet.wrapping_add(1),
            packet.wrapping_add(4),
            packet.wrapping_add(36),
        ] {
            assert_eq!(tx.finish(bad, true), Err(ERROR_INVALID_PARAMETER));
        }
        assert_eq!(
            rx.finish(incoming.wrapping_add(4), false),
            Err(ERROR_INVALID_PARAMETER)
        );
        assert_eq!(unsafe { packet.cast::<u32>().read() }, u32::MAX);
        assert_eq!(unsafe { incoming.cast::<u32>().read() }, 0);
        tx.finish(packet, true).unwrap();
        rx.finish(incoming, false).unwrap();
        assert_eq!(tx.finish(packet, true), Err(ERROR_INVALID_PARAMETER));
        assert_eq!(rx.finish(incoming, false), Err(ERROR_INVALID_PARAMETER));
    }

    #[test]
    fn send_full_then_reuse_space() {
        let session = WintunSession::new(CAP).unwrap();
        assert_eq!(
            session.send_packet(&[]).unwrap_err().raw_os_error(),
            Some(ERROR_INVALID_PARAMETER as i32)
        );
        let data = vec![0x45; 65535];
        session.send_packet(&data).unwrap();
        assert_eq!(
            session.send_packet(&data).unwrap_err().raw_os_error(),
            Some(ERROR_BUFFER_OVERFLOW as i32)
        );
        session
            .outgoing
            .shared()
            .head
            .store(0x10004, Ordering::Release);
        session.send_packet(&data).unwrap();
        assert_eq!(
            session.send_packet(&[0; 65536]).unwrap_err().raw_os_error(),
            Some(ERROR_INVALID_PARAMETER as i32)
        );
    }

    #[test]
    fn concurrent_senders_publish_in_reservation_order() {
        let session = WintunSession::new(CAP).unwrap();
        let ring = &session.outgoing;
        let first = ring.allocate(4).unwrap();
        std::thread::scope(|scope| {
            for thread in 0..8 {
                scope.spawn(move || {
                    for i in 0..256 {
                        let packet = ring.allocate(4).unwrap();
                        unsafe { packet.cast::<u32>().write(thread * 256 + i) };
                        ring.finish(packet, true).unwrap();
                    }
                });
            }
        });
        assert_eq!(ring.shared().tail.load(Ordering::Acquire), 0);
        ring.finish(first, true).unwrap();
        assert_eq!(ring.shared().tail.load(Ordering::Acquire), 2049 * 8);
        let mut values: Vec<_> = (1..=2048)
            .map(|i| unsafe { ring.payload(8 * i).cast::<u32>().read() })
            .collect();
        values.sort_unstable();
        assert!(values.into_iter().eq(0..2048));
    }

    #[test]
    fn repeated_wrap_and_reversed_completion_reuse_only_freed_ranges() {
        let session = WintunSession::new(CAP).unwrap();
        let tx = &session.outgoing;
        let rx = &session.incoming;
        let mut position = 0;
        let mut transferred = 0u64;
        for round in 1..=256u32 {
            let mut packets = Vec::new();
            let mut sizes = Vec::new();
            let mut total = 0;
            for i in 0..32 {
                let size = (round * 97 + i * 719) % 2048 + 1;
                let ptr = tx.allocate(size).unwrap();
                unsafe { ptr::write_bytes(ptr, i as u8, size as usize) };
                packets.push(ptr);
                sizes.push(size);
                total += record_size(size);
            }
            for packet in packets.into_iter().rev() {
                tx.finish(packet, true).unwrap();
            }
            let end = (position + total) & (CAP - 1);
            assert_eq!(tx.shared().tail.load(Ordering::Acquire), end);
            let mut reads = Vec::new();
            for (i, size) in sizes.into_iter().enumerate() {
                let bytes =
                    unsafe { core::slice::from_raw_parts(tx.payload(position), size as usize) };
                assert!(bytes.iter().all(|&x| x == i as u8));
                push(rx, bytes);
                let (packet, len) = rx.receive().unwrap();
                assert_eq!(len, size);
                assert_eq!(
                    unsafe { core::slice::from_raw_parts(packet, len as usize) },
                    bytes
                );
                reads.push(packet);
                position = (position + record_size(size)) & (CAP - 1);
            }
            tx.shared().head.store(end, Ordering::Release);
            for packet in reads.into_iter().rev() {
                rx.finish(packet, false).unwrap();
            }
            assert_eq!(rx.shared().head.load(Ordering::Acquire), end);
            transferred += u64::from(total);
        }
        assert!(transferred > u64::from(CAP) * 50);
    }

    #[test]
    fn invalid_arguments_are_rejected_before_opening_a_device() {
        for capacity in [0, 0x10000, CAP + 1, 0x30000, 0x8000000] {
            assert!(matches!(
                WintunSession::new(capacity),
                Err(ERROR_INVALID_PARAMETER)
            ));
        }
    }

    #[test]
    fn shutdown_wakes_readers_and_is_sticky() {
        let session = WintunSession::new(CAP).unwrap();
        std::thread::scope(|scope| {
            let reader = scope.spawn(|| session.wait_read());
            session.shutdown().unwrap();
            assert_eq!(
                reader.join().unwrap().unwrap_err().raw_os_error(),
                Some(ERROR_OPERATION_ABORTED as i32)
            );
        });
        session.shutdown().unwrap();
        assert_eq!(
            session.wait_read().unwrap_err().raw_os_error(),
            Some(ERROR_OPERATION_ABORTED as i32)
        );
    }
}
