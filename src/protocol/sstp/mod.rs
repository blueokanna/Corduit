//! SSTP (MS-SSTP) v1 framing, control messages, crypto binding and the
//! PPP-over-SSTP client state machine.

use alloc::vec;
use alloc::vec::Vec;

use crate::crypto::hash::{Sha1, Sha256};
use crate::crypto::mac::Hmac;
use crate::crypto::util::ct_eq;
use crate::protocol::error::{ProtocolError, Result};

pub mod ppp;

/// SSTP major/minor version byte (1.0).
pub const VERSION_1_0: u8 = 0x10;
/// Maximum SSTP packet length representable by the 12-bit length field.
pub const MAX_PACKET_LEN: usize = 0x0fff;

/// Control message types.
pub mod message_type {
    pub const CALL_CONNECT_REQUEST: u16 = 0x0001;
    pub const CALL_CONNECT_ACK: u16 = 0x0002;
    pub const CALL_CONNECT_NAK: u16 = 0x0003;
    pub const CALL_CONNECTED: u16 = 0x0004;
    pub const CALL_ABORT: u16 = 0x0005;
    pub const CALL_DISCONNECT: u16 = 0x0006;
    pub const CALL_DISCONNECT_ACK: u16 = 0x0007;
    pub const ECHO_REQUEST: u16 = 0x0008;
    pub const ECHO_RESPONSE: u16 = 0x0009;
}

/// Attribute identifiers.
pub mod attribute_id {
    pub const ENCAPSULATED_PROTOCOL_ID: u8 = 0x01;
    pub const STATUS_INFO: u8 = 0x02;
    pub const CRYPTO_BINDING: u8 = 0x03;
    pub const CRYPTO_BINDING_REQ: u8 = 0x04;
}

/// Encapsulated protocol PPP.
pub const ENCAPSULATED_PPP: u16 = 0x0001;
/// Hash protocol values used by crypto binding.
pub const HASH_PROTOCOL_SHA1: u8 = 0x01;
pub const HASH_PROTOCOL_SHA256: u8 = 0x02;
/// Compound MAC key seed (29 bytes).
pub const CMK_SEED: &[u8] = b"SSTP inner method derived CMK";

/// One SSTP frame (after the 4-byte SSTP header).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub control: bool,
    pub payload: Vec<u8>,
}

/// Encode one SSTP frame including its 4-byte header.
pub fn encode_frame(frame: &Frame) -> Result<Vec<u8>> {
    let total = frame.payload.len() + 4;
    if total > MAX_PACKET_LEN {
        return Err(ProtocolError::Protocol(
            "SSTP frame exceeds 4095 bytes".into(),
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.push(VERSION_1_0);
    out.push(u8::from(frame.control));
    out.extend_from_slice(&(total as u16).to_be_bytes());
    out.extend_from_slice(&frame.payload);
    Ok(out)
}

/// Decode one SSTP frame from a complete buffer.
pub fn decode_frame(input: &[u8]) -> Result<Frame> {
    if input.len() < 4 {
        return Err(ProtocolError::Protocol("truncated SSTP header".into()));
    }
    if input[0] != VERSION_1_0 {
        return Err(ProtocolError::Protocol(format!(
            "unsupported SSTP version 0x{:02x}",
            input[0]
        )));
    }
    if input[1] & 0xfe != 0 {
        return Err(ProtocolError::Protocol(
            "SSTP reserved header bits are set".into(),
        ));
    }
    let total = u16::from_be_bytes([input[2], input[3]]);
    if total & 0xf000 != 0 {
        return Err(ProtocolError::Protocol(
            "SSTP reserved length bits are set".into(),
        ));
    }
    let total = usize::from(total & 0x0fff);
    if total < 4 || total != input.len() {
        return Err(ProtocolError::Protocol("invalid SSTP frame length".into()));
    }
    Ok(Frame {
        control: input[1] & 1 != 0,
        payload: input[4..].to_vec(),
    })
}

/// One SSTP control-packet attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    pub id: u8,
    pub value: Vec<u8>,
}

/// One SSTP control message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlMessage {
    pub msg_type: u16,
    pub attributes: Vec<Attribute>,
}

impl ControlMessage {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let body_len: usize = self.attributes.iter().map(|a| 4 + a.value.len()).sum();
        let payload_len = 4 + body_len;
        if payload_len > MAX_PACKET_LEN - 4 {
            return Err(ProtocolError::Protocol(
                "SSTP control message is too large".into(),
            ));
        }
        let mut payload = Vec::with_capacity(payload_len);
        payload.extend_from_slice(&self.msg_type.to_be_bytes());
        payload.extend_from_slice(&(self.attributes.len() as u16).to_be_bytes());
        for attr in &self.attributes {
            let len = 4 + attr.value.len();
            if len > 0x0fff {
                return Err(ProtocolError::Protocol(
                    "SSTP attribute is too large".into(),
                ));
            }
            payload.push(0);
            payload.push(attr.id);
            payload.extend_from_slice(&(len as u16).to_be_bytes());
            payload.extend_from_slice(&attr.value);
        }
        encode_frame(&Frame {
            control: true,
            payload,
        })
    }

    pub fn decode(frame: &Frame) -> Result<Self> {
        if !frame.control {
            return Err(ProtocolError::Protocol("not an SSTP control packet".into()));
        }
        if !(4..=MAX_PACKET_LEN - 4).contains(&frame.payload.len()) {
            return Err(ProtocolError::Protocol(
                "invalid SSTP control message size".into(),
            ));
        }
        let msg_type = u16::from_be_bytes([frame.payload[0], frame.payload[1]]);
        let count = u16::from_be_bytes([frame.payload[2], frame.payload[3]]) as usize;
        if count > (frame.payload.len() - 4) / 4 {
            return Err(ProtocolError::Protocol(
                "invalid SSTP attribute count".into(),
            ));
        }
        let mut attributes = Vec::with_capacity(count);
        let mut offset = 4;
        for _ in 0..count {
            if offset + 4 > frame.payload.len() {
                return Err(ProtocolError::Protocol(
                    "truncated SSTP control attribute".into(),
                ));
            }
            if frame.payload[offset] != 0 {
                return Err(ProtocolError::Protocol(
                    "reserved SSTP attribute bits set".into(),
                ));
            }
            let id = frame.payload[offset + 1];
            let raw_len =
                u16::from_be_bytes([frame.payload[offset + 2], frame.payload[offset + 3]]);
            let len = usize::from(raw_len & 0x0fff);
            if raw_len & 0xf000 != 0 || len < 4 || offset + len > frame.payload.len() {
                return Err(ProtocolError::Protocol(
                    "invalid SSTP control attribute length".into(),
                ));
            }
            attributes.push(Attribute {
                id,
                value: frame.payload[offset + 4..offset + len].to_vec(),
            });
            offset += len;
        }
        if offset != frame.payload.len() {
            return Err(ProtocolError::Protocol(
                "trailing bytes in SSTP control message".into(),
            ));
        }
        Ok(Self {
            msg_type,
            attributes,
        })
    }
}

/// The exact 14-byte SSTP_MSG_CALL_CONNECT_REQUEST for PPP.
pub fn call_connect_request() -> Vec<u8> {
    vec![
        0x10, 0x01, 0x00, 0x0e, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x06, 0x00, 0x01,
    ]
}

/// Build a minimal control message with no attributes.
pub fn simple_control(msg_type: u16) -> Result<Vec<u8>> {
    ControlMessage {
        msg_type,
        attributes: Vec::new(),
    }
    .encode()
}

/// A decoded Call Connect ACK crypto-binding request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectAck {
    pub hash_mask: u8,
    pub nonce: [u8; 32],
}

/// Parse a Call Connect ACK control frame.
pub fn parse_connect_ack(frame: &Frame) -> Result<ConnectAck> {
    let msg = ControlMessage::decode(frame)?;
    if msg.msg_type != message_type::CALL_CONNECT_ACK {
        return Err(ProtocolError::Protocol(
            "expected SSTP CALL_CONNECT_ACK".into(),
        ));
    }
    let attr = msg
        .attributes
        .iter()
        .find(|a| a.id == attribute_id::CRYPTO_BINDING_REQ)
        .ok_or_else(|| ProtocolError::Protocol("SSTP ACK lacks crypto binding request".into()))?;
    if attr.value.len() != 36 {
        return Err(ProtocolError::Protocol(
            "invalid SSTP crypto binding request length".into(),
        ));
    }
    let hash_mask = attr.value[3];
    if hash_mask & (HASH_PROTOCOL_SHA1 | HASH_PROTOCOL_SHA256) == 0 {
        return Err(ProtocolError::Protocol(
            "SSTP server offered no supported hash protocol".into(),
        ));
    }
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&attr.value[4..]);
    Ok(ConnectAck { hash_mask, nonce })
}

/// SSTP PRF+ over HMAC-SHA1 or HMAC-SHA256 with the 16-bit little-endian
/// length included in the seed input (MS-SSTP §3.2.5.2.3/4). Returns 20
/// bytes for SHA1 and 32 bytes for SHA256.
fn cmk_derive(hlak: &[u8; 32], hash_protocol: u8) -> Result<Vec<u8>> {
    let (length, sha1) = match hash_protocol {
        HASH_PROTOCOL_SHA1 => (20u16, true),
        HASH_PROTOCOL_SHA256 => (32u16, false),
        _ => {
            return Err(ProtocolError::Protocol(
                "unsupported SSTP crypto binding hash protocol".into(),
            ));
        }
    };
    let mut seed = Vec::with_capacity(CMK_SEED.len() + 2);
    seed.extend_from_slice(CMK_SEED);
    seed.extend_from_slice(&length.to_le_bytes());
    let mut input = Vec::with_capacity(seed.len() + 1);
    input.extend_from_slice(&seed);
    input.push(1);
    if sha1 {
        let mut out = [0u8; 20];
        Hmac::<Sha1>::mac_into(hlak, &input, &mut out);
        Ok(out.to_vec())
    } else {
        let mut out = [0u8; 32];
        Hmac::<Sha256>::mac_into(hlak, &input, &mut out);
        Ok(out.to_vec())
    }
}

/// Build SSTP_MSG_CALL_CONNECTED crypto binding using a precomputed
/// certificate hash (20 bytes for SHA1, 32 bytes for SHA256).
pub fn call_connected(
    nonce: &[u8; 32],
    hash_protocol: u8,
    cert_hash: &[u8],
    hlak: &[u8; 32],
) -> Result<Vec<u8>> {
    let digest_len = match hash_protocol {
        HASH_PROTOCOL_SHA1 => 20,
        HASH_PROTOCOL_SHA256 => 32,
        _ => {
            return Err(ProtocolError::Protocol(
                "unsupported SSTP crypto binding hash protocol".into(),
            ));
        }
    };
    if cert_hash.len() != digest_len {
        return Err(ProtocolError::Protocol(
            "certificate hash length does not match hash protocol".into(),
        ));
    }
    // Total 112 bytes: 4-byte SSTP header + 4-byte message header + 104-byte
    // attribute (4-byte attribute header + 4 reserved/hash + 32 nonce +
    // 32 certificate hash/padding + 32 compound MAC/padding).
    let mut packet = vec![0u8; 112];
    packet[0] = VERSION_1_0;
    packet[1] = 0x01;
    packet[2] = 0x00;
    packet[3] = 0x70;
    packet[4..6].copy_from_slice(&message_type::CALL_CONNECTED.to_be_bytes());
    packet[6..8].copy_from_slice(&1u16.to_be_bytes());
    packet[8] = 0;
    packet[9] = attribute_id::CRYPTO_BINDING;
    packet[10..12].copy_from_slice(&0x0068u16.to_be_bytes());
    packet[15] = hash_protocol;
    packet[16..48].copy_from_slice(nonce);
    packet[48..48 + digest_len].copy_from_slice(cert_hash);
    // MAC field at 80..112 is zeroed while computing the HMAC.
    let cmk = cmk_derive(hlak, hash_protocol)?;
    let mut mac = if hash_protocol == HASH_PROTOCOL_SHA1 {
        let mut out = [0u8; 20];
        Hmac::<Sha1>::mac_into(&cmk, &packet, &mut out);
        out.to_vec()
    } else {
        let mut out = [0u8; 32];
        Hmac::<Sha256>::mac_into(&cmk, &packet, &mut out);
        out.to_vec()
    };
    mac.resize(32, 0);
    packet[80..112].copy_from_slice(&mac);
    Ok(packet)
}

/// Compute the server certificate hash for the chosen hash protocol.
pub fn certificate_hash(cert_der: &[u8], hash_protocol: u8) -> Result<Vec<u8>> {
    match hash_protocol {
        HASH_PROTOCOL_SHA1 => Ok(Sha1::digest(cert_der).to_vec()),
        HASH_PROTOCOL_SHA256 => Ok(Sha256::digest(cert_der).to_vec()),
        _ => Err(ProtocolError::Protocol(
            "unsupported SSTP certificate hash protocol".into(),
        )),
    }
}

/// Choose the strongest hash protocol offered by the server.
pub fn select_hash_protocol(hash_mask: u8) -> Result<u8> {
    if hash_mask & HASH_PROTOCOL_SHA256 != 0 {
        Ok(HASH_PROTOCOL_SHA256)
    } else if hash_mask & HASH_PROTOCOL_SHA1 != 0 {
        Ok(HASH_PROTOCOL_SHA1)
    } else {
        Err(ProtocolError::Protocol(
            "SSTP server offered no supported hash protocol".into(),
        ))
    }
}

/// Constant-time verification of a server-generated crypto binding.
pub fn verify_call_connected(
    packet: &[u8],
    nonce: &[u8; 32],
    cert_hash: &[u8],
    hlak: &[u8; 32],
) -> bool {
    if packet.len() != 112 {
        return false;
    }
    let hash_protocol = packet[15];
    if packet[16..48] != nonce[..] {
        return false;
    }
    let digest_len = match hash_protocol {
        HASH_PROTOCOL_SHA1 => 20,
        HASH_PROTOCOL_SHA256 => 32,
        _ => return false,
    };
    if cert_hash.len() != digest_len || packet[48..48 + digest_len] != cert_hash[..] {
        return false;
    }
    let mut zeroed = packet.to_vec();
    zeroed[80..112].fill(0);
    let Ok(cmk) = cmk_derive(hlak, hash_protocol) else {
        return false;
    };
    let expected = if hash_protocol == HASH_PROTOCOL_SHA1 {
        let mut out = [0u8; 20];
        Hmac::<Sha1>::mac_into(&cmk, &zeroed, &mut out);
        out.to_vec()
    } else {
        let mut out = [0u8; 32];
        Hmac::<Sha256>::mac_into(&cmk, &zeroed, &mut out);
        out.to_vec()
    };
    ct_eq(&expected, &packet[80..80 + digest_len])
}

/// A streaming SSTP frame reader/writer over any `Read + Write` transport.
/// Partial reads (including timeout-interrupted TLS records) are retained in
/// an internal buffer so a blocked driver loop can resume without losing
/// frame alignment.
#[cfg(feature = "std")]
pub struct SstpStream<S> {
    inner: S,
    pending: Vec<u8>,
    consumed: usize,
}

#[cfg(feature = "std")]
impl<S> SstpStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            pending: Vec::new(),
            consumed: 0,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

#[cfg(feature = "std")]
fn parse_buffered_frame(buffer: &[u8]) -> std::io::Result<Option<(Frame, usize)>> {
    if buffer.len() < 4 {
        return Ok(None);
    }
    if buffer[0] != VERSION_1_0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unsupported SSTP version",
        ));
    }
    if buffer[1] & 0xfe != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "SSTP reserved bits set",
        ));
    }
    let raw = u16::from_be_bytes([buffer[2], buffer[3]]);
    if raw & 0xf000 != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "SSTP reserved length bits set",
        ));
    }
    let total = usize::from(raw & 0x0fff);
    if !(4..=MAX_PACKET_LEN).contains(&total) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid SSTP frame length",
        ));
    }
    if buffer.len() < total {
        return Ok(None);
    }
    Ok(Some((
        Frame {
            control: buffer[1] & 1 != 0,
            payload: buffer[4..total].to_vec(),
        },
        total,
    )))
}

#[cfg(feature = "std")]
impl<S: std::io::Read> SstpStream<S> {
    pub fn read_frame(&mut self) -> std::io::Result<Frame> {
        loop {
            if let Some((frame, used)) = parse_buffered_frame(&self.pending[self.consumed..])? {
                self.consumed += used;
                return Ok(frame);
            }
            // Compact at most once per socket read, even for a record that
            // carries hundreds of small PPP frames.
            if self.consumed != 0 {
                self.pending.drain(..self.consumed);
                self.consumed = 0;
            }
            let mut chunk = [0u8; 4096];
            match self.inner.read(&mut chunk) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "SSTP stream closed",
                    ));
                }
                Ok(n) => self.pending.extend_from_slice(&chunk[..n]),
                Err(err) => return Err(err),
            }
        }
    }
}

#[cfg(feature = "std")]
impl<S: std::io::Write> SstpStream<S> {
    /// Reuse the IP stack's transmit buffer and submit a single TLS write.
    #[cfg(feature = "sstp")]
    pub(crate) fn write_ip(&mut self, packet: &mut Vec<u8>) -> std::io::Result<()> {
        let protocol = match packet.first().map(|byte| byte >> 4) {
            Some(4) => ppp::protocol::IPV4,
            Some(6) => ppp::protocol::IPV6,
            _ => return Err(std::io::ErrorKind::InvalidInput.into()),
        };
        if packet.len() > MAX_PACKET_LEN - 8 {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        let n = packet.len();
        let total = n + 8;
        packet.resize(total, 0);
        packet.copy_within(..n, 8);
        let [hi, lo] = (total as u16).to_be_bytes();
        let [proto_hi, proto_lo] = protocol.to_be_bytes();
        packet[..8].copy_from_slice(&[VERSION_1_0, 0, hi, lo, 0xff, 3, proto_hi, proto_lo]);
        self.inner.write_all(packet)?;
        self.inner.flush()
    }

    pub fn write_frame(&mut self, frame: &Frame) -> std::io::Result<()> {
        let bytes = encode_frame(frame)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        self.inner.write_all(&bytes)?;
        self.inner.flush()
    }

    pub fn write_control(&mut self, msg: &ControlMessage) -> std::io::Result<()> {
        // Ignore any buffered input; write side is independent.
        let bytes = msg
            .encode()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        self.inner.write_all(&bytes)?;
        self.inner.flush()
    }

    pub fn write_data(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.write_frame(&Frame {
            control: false,
            payload: data.to_vec(),
        })
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::crypto::codec::hex_decode;

    fn hex(s: &str) -> Vec<u8> {
        hex_decode(s.as_bytes()).unwrap()
    }

    #[test]
    fn call_connect_request_byte_exact() {
        let req = call_connect_request();
        assert_eq!(req, hex("1001000E00010001000100060001"));
        let frame = decode_frame(&req).unwrap();
        assert!(frame.control);
        let msg = ControlMessage::decode(&frame).unwrap();
        assert_eq!(msg.msg_type, message_type::CALL_CONNECT_REQUEST);
        assert_eq!(msg.attributes.len(), 1);
        assert_eq!(msg.attributes[0].id, attribute_id::ENCAPSULATED_PROTOCOL_ID);
        assert_eq!(msg.attributes[0].value, [0, 1]);
    }

    #[test]
    fn control_attribute_limits_are_enforced_before_allocation() {
        let mut frame = decode_frame(&call_connect_request()).unwrap();
        frame.payload[4] = 1;
        assert!(ControlMessage::decode(&frame).is_err());
        frame.payload[4] = 0;
        frame.payload[2..4].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(ControlMessage::decode(&frame).is_err());
        frame.payload.resize(MAX_PACKET_LEN - 3, 0);
        assert!(ControlMessage::decode(&frame).is_err());
    }

    #[test]
    fn connect_ack_round_trip() {
        let nonce = [7u8; 32];
        let mut value = vec![0, 0, 0, HASH_PROTOCOL_SHA256];
        value.extend_from_slice(&nonce);
        let ack = ControlMessage {
            msg_type: message_type::CALL_CONNECT_ACK,
            attributes: vec![Attribute {
                id: attribute_id::CRYPTO_BINDING_REQ,
                value,
            }],
        };
        let bytes = ack.encode().unwrap();
        assert_eq!(bytes.len(), 0x30);
        let frame = decode_frame(&bytes).unwrap();
        let parsed = parse_connect_ack(&frame).unwrap();
        assert_eq!(parsed.hash_mask, HASH_PROTOCOL_SHA256);
        assert_eq!(parsed.nonce, nonce);
    }

    #[test]
    fn call_connected_matches_ms_sstp_samples() {
        // MS-SSTP Crypto Binding sample (SHA256).
        let hlak256: [u8; 32] =
            hex("2A1BB40D55AB0F5EF32F06F2B3CC73C48FD3FAC41D7A1315A19228D9024CA164")
                .try_into()
                .unwrap();
        let nonce256: [u8; 32] =
            hex("412B489AEBD7ECC7D08966F26BE7CD72B231A0E9210D7C91B308862B0344C435")
                .try_into()
                .unwrap();
        let cert256 = hex("7993EF314C493DACE9F02D60E7E61C84B6690AAFE9D7AEEA92CBBE8AD599422D");
        let packet = call_connected(&nonce256, HASH_PROTOCOL_SHA256, &cert256, &hlak256).unwrap();
        assert_eq!(packet.len(), 112);
        assert_eq!(
            &packet[80..112],
            hex("52A68EFD8CFFBF52770B8F0FE8EC73716583AF6D611EB6D179B3B20840985449").as_slice()
        );
        assert!(verify_call_connected(
            &packet, &nonce256, &cert256, &hlak256
        ));
        assert!(!verify_call_connected(
            &packet, &[0u8; 32], &cert256, &hlak256
        ));

        // MS-SSTP Crypto Binding sample (SHA1).
        let hlak1: [u8; 32] =
            hex("4B3128F43925D9006EEFB1C4E86515A1D88E56BAB3CA2BDF0373B7F5A8A13B19")
                .try_into()
                .unwrap();
        let nonce1: [u8; 32] =
            hex("0F1A2D58D4A3E3000FAD3CE4906E07B707AA9E441CCEAC5CBD7B2CC1C9D86CDF")
                .try_into()
                .unwrap();
        let cert1 = hex("5826B629BDA59B8E6FD8DCD2622FD34C534805A5");
        let packet = call_connected(&nonce1, HASH_PROTOCOL_SHA1, &cert1, &hlak1).unwrap();
        assert_eq!(
            &packet[80..100],
            hex("69915DD583D8062FEF16F61DB2F03290EC27CB6C").as_slice()
        );
        assert_eq!(&packet[100..112], &[0u8; 12]);
        assert!(verify_call_connected(&packet, &nonce1, &cert1, &hlak1));
    }

    #[test]
    fn streaming_round_trip_and_limits() {
        let mut bytes = Vec::new();
        {
            let mut stream = SstpStream::new(&mut bytes);
            stream
                .write_control(&ControlMessage {
                    msg_type: message_type::ECHO_REQUEST,
                    attributes: Vec::new(),
                })
                .unwrap();
            stream
                .write_data(&[0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 4])
                .unwrap();
        }
        let mut reader = SstpStream::new(bytes.as_slice());
        let first = reader.read_frame().unwrap();
        assert!(first.control);
        let second = reader.read_frame().unwrap();
        assert!(!second.control);
        assert_eq!(second.payload, [0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 4]);
        let oversized = Frame {
            control: false,
            payload: vec![0; MAX_PACKET_LEN],
        };
        assert!(encode_frame(&oversized).is_err());
        assert!(decode_frame(&[0x10, 0, 0, 4]).is_ok());
        assert!(decode_frame(&[0x10, 0, 0, 5, 1]).is_ok());
        assert!(decode_frame(&[0x10, 0, 0, 6, 1]).is_err());
        assert!(decode_frame(&[0x20, 0, 0, 4]).is_err());
    }
}
