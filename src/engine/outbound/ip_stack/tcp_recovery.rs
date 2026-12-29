//! Keep ACK-only segments in sequence during simultaneous retransmission.
//!
//! smoltcp 0.14 rewinds its send cursor on RTO. If both peers have already
//! received more than one segment but both ACKs were lost, each retransmits
//! one MSS and then answers the duplicate using that rewound cursor. Neither
//! ACK is in the opposite receive window. RFC 9293 §3.10.7.4 calls for
//! SEQ=SND.NXT here. Keep the send frontier independently of the retry cursor.

use super::{HashMap, SocketHandle};
use smoltcp::wire::{
    IpAddress, IpEndpoint, IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket, TcpSeqNumber,
};

#[cfg(test)]
mod tests;

#[derive(Clone, Copy)]
pub(super) struct TcpFlow {
    pub(super) handle: SocketHandle,
    pub(super) local: IpEndpoint,
    remote: IpEndpoint,
}

struct Sender {
    owner: SocketHandle,
    next: Option<TcpSeqNumber>,
    rewound: bool,
}

// Only local socket creation can allocate an entry. Its lifetime includes
// the closing queue, so a delayed FIN or a reused port cannot share state.
#[derive(Default)]
pub(super) struct SendSequences(HashMap<(IpEndpoint, IpEndpoint), Sender>);

impl SendSequences {
    pub(super) fn register(
        &mut self,
        handle: SocketHandle,
        local: IpEndpoint,
        remote: IpEndpoint,
    ) -> TcpFlow {
        self.0.insert(
            (local, remote),
            Sender {
                owner: handle,
                next: None,
                rewound: false,
            },
        );
        TcpFlow {
            handle,
            local,
            remote,
        }
    }

    pub(super) fn remove(&mut self, flow: TcpFlow) {
        if let std::collections::hash_map::Entry::Occupied(entry) =
            self.0.entry((flow.local, flow.remote))
            && entry.get().owner == flow.handle
        {
            entry.remove();
        }
    }

    pub(super) fn update(&mut self, packets: &mut [Vec<u8>]) {
        if self.0.is_empty() {
            return;
        }
        for bytes in packets {
            match bytes.first().map(|v| v >> 4) {
                Some(4) => {
                    let Ok(mut ip) = Ipv4Packet::new_checked(bytes) else {
                        continue;
                    };
                    if ip.next_header() != IpProtocol::Tcp
                        || ip.more_frags()
                        || ip.frag_offset() != 0
                    {
                        continue;
                    }
                    self.segment(ip.src_addr().into(), ip.dst_addr().into(), ip.payload_mut());
                }
                Some(6) => {
                    let Ok(mut ip) = Ipv6Packet::new_checked(bytes) else {
                        continue;
                    };
                    if ip.next_header() != IpProtocol::Tcp {
                        continue;
                    }
                    self.segment(ip.src_addr().into(), ip.dst_addr().into(), ip.payload_mut());
                }
                _ => {}
            }
        }
    }

    fn segment(&mut self, src: IpAddress, dst: IpAddress, bytes: &mut [u8]) {
        let Ok(mut tcp) = TcpPacket::new_checked(bytes) else {
            return;
        };
        if !tcp.ack() || tcp.syn() || tcp.rst() {
            return;
        }
        let key = (
            IpEndpoint::new(src, tcp.src_port()),
            IpEndpoint::new(dst, tcp.dst_port()),
        );
        let Some(sender) = self.0.get_mut(&key) else {
            return;
        };
        let seq = tcp.seq_number();
        let len = tcp.segment_len();
        if len != 0 {
            // A single zero-window probe beyond the cursor does not by
            // itself signal a rewind. Never alter data, FIN or probe bytes.
            let end = seq + len;
            sender.rewound = sender.next.is_some_and(|next| end < next);
            if !sender.rewound {
                sender.next = Some(end);
            }
        } else if sender.rewound
            && let Some(next) = sender.next
            && seq < next
        {
            tcp.set_seq_number(next);
            tcp.fill_checksum(&src, &dst);
        }
    }
}
