//! MS-CHAPv2 (RFC 2759) and EAP-MSCHAPv2 helpers shared by the native
//! IKEv2 EAP and SSTP PPP implementations.
//!
//! The legacy cryptography (MD4, single DES) is used strictly because the
//! protocol specifies it; it provides no modern security margin on its own
//! and is only safe inside a protected tunnel such as TLS or IKEv2.

use alloc::string::String;
use alloc::vec::Vec;

use crate::crypto::des;
use crate::crypto::digest::Digest;
use crate::crypto::hash::{Md4, Sha1};
use crate::crypto::util::ct_eq;
use crate::protocol::error::{ProtocolError, Result};

/// EAP method type for MS-CHAPv2 (RFC 3748 / IANA).
pub const EAP_TYPE_MSCHAPV2: u8 = 26;

/// EAP codes.
pub const EAP_REQUEST: u8 = 1;
pub const EAP_RESPONSE: u8 = 2;
pub const EAP_SUCCESS: u8 = 3;
pub const EAP_FAILURE: u8 = 4;

/// MS-CHAPv2 opcodes.
pub const OP_CHALLENGE: u8 = 1;
pub const OP_RESPONSE: u8 = 2;
pub const OP_SUCCESS: u8 = 3;
pub const OP_FAILURE: u8 = 4;

const MAGIC1: &[u8] = b"Magic server to client signing constant";
const MAGIC2: &[u8] = b"Pad to make it do more than one iteration";
const MAGIC1_MPPE: &[u8] = b"This is the MPPE Master Key";

/// NT password hash: MD4 of the UTF-16LE password.
pub fn nt_password_hash(password: &str) -> [u8; 16] {
    let units: Vec<u8> = password
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    Md4::digest(&units)
}

/// MD4 of the 16-byte NT password hash.
pub fn hash_nt_password_hash(hash: &[u8; 16]) -> [u8; 16] {
    Md4::digest(hash)
}

/// Strip an optional `DOMAIN\` prefix; only the account name is hashed.
pub fn account_name(username: &str) -> &str {
    username
        .rsplit_once('\\')
        .map_or(username, |(_, name)| name)
}

/// RFC 2759 §8.2 challenge hash: first 8 bytes of SHA1(peer || auth || user).
pub fn challenge_hash(
    peer_challenge: &[u8; 16],
    auth_challenge: &[u8; 16],
    username: &str,
) -> [u8; 8] {
    let mut sha = Sha1::new();
    sha.update(peer_challenge);
    sha.update(auth_challenge);
    sha.update(account_name(username).as_bytes());
    let digest = sha.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

fn des_key_from_7(bytes: &[u8]) -> [u8; 8] {
    let mut key = [0u8; 8];
    key[0] = bytes[0] & 0xfe;
    key[1] = ((bytes[0] << 7) | (bytes[1] >> 1)) & 0xfe;
    key[2] = ((bytes[1] << 6) | (bytes[2] >> 2)) & 0xfe;
    key[3] = ((bytes[2] << 5) | (bytes[3] >> 3)) & 0xfe;
    key[4] = ((bytes[3] << 4) | (bytes[4] >> 4)) & 0xfe;
    key[5] = ((bytes[4] << 3) | (bytes[5] >> 5)) & 0xfe;
    key[6] = ((bytes[5] << 2) | (bytes[6] >> 6)) & 0xfe;
    key[7] = (bytes[6] << 1) & 0xfe;
    // Set odd parity in every byte (RFC 2759 §8.6).
    for byte in &mut key {
        if byte.count_ones() % 2 == 0 {
            *byte |= 1;
        }
    }
    key
}

/// RFC 2759 §8.5 ChallengeResponse: DES-encrypt the 8-byte challenge with
/// three 7-byte slices of the zero-padded 21-byte password hash.
pub fn challenge_response(challenge: &[u8; 8], password_hash: &[u8; 16]) -> [u8; 24] {
    let mut padded = [0u8; 21];
    padded[..16].copy_from_slice(password_hash);
    let mut response = [0u8; 24];
    for i in 0..3 {
        let key = des_key_from_7(&padded[i * 7..i * 7 + 7]);
        let block = des::encrypt_block(&key, challenge);
        response[i * 8..i * 8 + 8].copy_from_slice(&block);
    }
    response
}

/// RFC 2759 §8.1 GenerateNTResponse.
pub fn generate_nt_response(
    auth_challenge: &[u8; 16],
    peer_challenge: &[u8; 16],
    username: &str,
    password: &str,
) -> [u8; 24] {
    let challenge = challenge_hash(peer_challenge, auth_challenge, username);
    let hash = nt_password_hash(password);
    challenge_response(&challenge, &hash)
}

/// RFC 2759 §8.7 GenerateAuthenticatorResponse (20-byte digest).
pub fn generate_authenticator_response_digest(
    password: &str,
    nt_response: &[u8; 24],
    peer_challenge: &[u8; 16],
    auth_challenge: &[u8; 16],
    username: &str,
) -> [u8; 20] {
    let password_hash = nt_password_hash(password);
    let password_hash_hash = hash_nt_password_hash(&password_hash);
    let mut sha = Sha1::new();
    sha.update(&password_hash_hash);
    sha.update(nt_response);
    sha.update(MAGIC1);
    let first = sha.finalize();
    let challenge = challenge_hash(peer_challenge, auth_challenge, username);
    let mut sha = Sha1::new();
    sha.update(&first);
    sha.update(&challenge);
    sha.update(MAGIC2);
    sha.finalize()
}

/// Uppercase `S=<40 hex digits>` authenticator response string.
pub fn authenticator_response_string(digest: &[u8; 20]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(42);
    out.push_str("S=");
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// RFC 2759 §8.7 formatted authenticator response.
pub fn generate_authenticator_response(
    password: &str,
    nt_response: &[u8; 24],
    peer_challenge: &[u8; 16],
    auth_challenge: &[u8; 16],
    username: &str,
) -> String {
    authenticator_response_string(&generate_authenticator_response_digest(
        password,
        nt_response,
        peer_challenge,
        auth_challenge,
        username,
    ))
}

/// RFC 2759 §8.8 constant-time verification of a Success message's
/// `S=<hex>` value against the expected password and challenges.
pub fn verify_authenticator_response(
    password: &str,
    nt_response: &[u8; 24],
    peer_challenge: &[u8; 16],
    auth_challenge: &[u8; 16],
    username: &str,
    message: &str,
) -> bool {
    let Some(rest) = message.strip_prefix("S=") else {
        return false;
    };
    let hex = &rest.as_bytes()[..rest.len().min(40)];
    if hex.len() != 40 {
        return false;
    }
    let expected = generate_authenticator_response_digest(
        password,
        nt_response,
        peer_challenge,
        auth_challenge,
        username,
    );
    let expected = authenticator_response_string(&expected);
    ct_eq(&expected.as_bytes()[2..], hex)
}

/// RFC 3079 §2.4 GetMasterKey: first 16 bytes of
/// `SHA1(NtPasswordHashHash || NTResponse || "This is the MPPE Master Key")`.
pub fn master_key(password_hash_hash: &[u8; 16], nt_response: &[u8; 24]) -> [u8; 16] {
    let mut sha = Sha1::new();
    sha.update(password_hash_hash);
    sha.update(nt_response);
    sha.update(MAGIC1_MPPE);
    let digest = sha.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

const MPPE_MAGIC2: &[u8] =
    b"On the client side, this is the send key; on the server side, it is the receive key.";
const MPPE_MAGIC3: &[u8] =
    b"On the client side, this is the receive key; on the server side, it is the send key.";

/// 64-byte EAP-MSCHAPv2 Master Session Key (RFC 3079 / RFC 5216):
/// `MasterReceiveKey || MasterSendKey || 32 zero octets`.
pub fn msk_key(password_hash_hash: &[u8; 16], nt_response: &[u8; 24]) -> [u8; 64] {
    let master = master_key(password_hash_hash, nt_response);
    let derive = |magic: &[u8]| -> [u8; 16] {
        let mut sha = Sha1::new();
        sha.update(&master);
        sha.update(&[0u8; 40]);
        sha.update(magic);
        sha.update(&[0xf2u8; 40]);
        let digest = sha.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        out
    };
    let mut out = [0u8; 64];
    out[0..16].copy_from_slice(&derive(MPPE_MAGIC2));
    out[16..32].copy_from_slice(&derive(MPPE_MAGIC3));
    out
}

/// RFC 3079 §2.4 GetAsymmetricStartKey (also used for SSTP HLAK halves).
pub fn asymmetric_start_key(
    master_key: &[u8; 16],
    length: usize,
    is_send: bool,
    is_server: bool,
) -> Vec<u8> {
    // RFC 3079 GetAsymmetricStartKey: server send and client receive use
    // Magic3; client send and server receive use Magic2.
    let magic = if is_send == is_server {
        MPPE_MAGIC3
    } else {
        MPPE_MAGIC2
    };
    let mut sha = Sha1::new();
    sha.update(master_key);
    sha.update(&[0u8; 40]);
    sha.update(magic);
    sha.update(&[0xf2u8; 40]);
    let digest = sha.finalize();
    digest[..length.min(digest.len())].to_vec()
}

/// SSTP client HLAK for MS-CHAPv2 (RFC 3079 / MS-SSTP §3.2.5.2.2):
/// `MasterSendKey || MasterReceiveKey` (16 + 16 bytes).
pub fn sstp_client_hlak(password: &str, nt_response: &[u8; 24]) -> [u8; 32] {
    let hash = nt_password_hash(password);
    let hash_hash = hash_nt_password_hash(&hash);
    let master = master_key(&hash_hash, nt_response);
    let send = asymmetric_start_key(&master, 16, true, false);
    let recv = asymmetric_start_key(&master, 16, false, false);
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&send);
    out[16..].copy_from_slice(&recv);
    out
}

/// Decode the MS-CHAPv2 Value field of a Challenge packet (PPP CHAP or
/// EAP-MSCHAPv2): Value-Size=16, 16-byte challenge, optional name.
pub fn decode_challenge_value(value: &[u8]) -> Result<([u8; 16], String)> {
    if value.len() < 17 || value[0] != 16 {
        return Err(ProtocolError::Protocol(
            "invalid MS-CHAPv2 challenge value".into(),
        ));
    }
    let mut challenge = [0u8; 16];
    challenge.copy_from_slice(&value[1..17]);
    let name = String::from_utf8_lossy(&value[17..]).into_owned();
    Ok((challenge, name))
}

/// Encode the MS-CHAPv2 Value field of a Response packet: Value-Size=49,
/// Peer-Challenge, 8 zero bytes, NT-Response, Flags=0, name.
pub fn encode_response_value(
    peer_challenge: &[u8; 16],
    nt_response: &[u8; 24],
    name: &str,
) -> Vec<u8> {
    let mut value = Vec::with_capacity(1 + 49 + name.len());
    value.push(49);
    value.extend_from_slice(peer_challenge);
    value.extend_from_slice(&[0u8; 8]);
    value.extend_from_slice(nt_response);
    value.push(0);
    value.extend_from_slice(name.as_bytes());
    value
}

/// Decode the MS-CHAPv2 Value field of a Response packet.
pub fn decode_response_value(value: &[u8]) -> Result<PeerResponse> {
    if value.len() < 50 || value[0] != 49 {
        return Err(ProtocolError::Protocol(
            "invalid MS-CHAPv2 response value".into(),
        ));
    }
    let body = &value[1..];
    let mut peer_challenge = [0u8; 16];
    peer_challenge.copy_from_slice(&body[..16]);
    if body[16..24] != [0u8; 8] {
        return Err(ProtocolError::Protocol(
            "MS-CHAPv2 reserved bytes are not zero".into(),
        ));
    }
    let mut nt_response = [0u8; 24];
    nt_response.copy_from_slice(&body[24..48]);
    if body[48] != 0 {
        return Err(ProtocolError::Protocol(
            "MS-CHAPv2 response flags must be zero".into(),
        ));
    }
    let name = String::from_utf8_lossy(&body[49..]).into_owned();
    Ok(PeerResponse {
        peer_challenge,
        nt_response,
        name,
    })
}

/// A decoded MS-CHAPv2 packet (opcode/id/length followed by its Value field).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsChapV2Packet {
    pub opcode: u8,
    pub id: u8,
    pub value: Vec<u8>,
}

impl MsChapV2Packet {
    pub fn decode(input: &[u8]) -> Result<Self> {
        if input.len() < 4 {
            return Err(ProtocolError::Protocol("truncated MS-CHAPv2 packet".into()));
        }
        let length = u16::from_be_bytes([input[2], input[3]]) as usize;
        if length < 4 || length > input.len() {
            return Err(ProtocolError::Protocol(
                "invalid MS-CHAPv2 packet length".into(),
            ));
        }
        Ok(Self {
            opcode: input[0],
            id: input[1],
            value: input[4..length].to_vec(),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let length = self.value.len() + 4;
        let mut out = Vec::with_capacity(length);
        out.push(self.opcode);
        out.push(self.id);
        out.extend_from_slice(&(length as u16).to_be_bytes());
        out.extend_from_slice(&self.value);
        out
    }

    /// Success message from an opcode-3 packet.
    pub fn success_message(&self) -> Result<&str> {
        if self.opcode != OP_SUCCESS {
            return Err(ProtocolError::Protocol(
                "not an MS-CHAPv2 success packet".into(),
            ));
        }
        core::str::from_utf8(&self.value)
            .map_err(|_| ProtocolError::Protocol("non-UTF-8 MS-CHAPv2 success message".into()))
    }

    /// Challenge data and optional name from an EAP-MSCHAPv2 opcode-1
    /// packet, whose value begins with the Value-Size octet (16).
    pub fn eap_challenge(&self) -> Result<([u8; 16], String)> {
        if self.opcode != OP_CHALLENGE {
            return Err(ProtocolError::Protocol(
                "invalid EAP-MSCHAPv2 challenge".into(),
            ));
        }
        decode_challenge_value(&self.value)
    }

    /// Build an EAP-MSCHAPv2 Response value (Value-Size=49 followed by the
    /// response octets and name).
    pub fn eap_response_value(
        peer_challenge: &[u8; 16],
        nt_response: &[u8; 24],
        name: &str,
    ) -> Vec<u8> {
        encode_response_value(peer_challenge, nt_response, name)
    }

    /// Decode an EAP-MSCHAPv2 Response packet (Value-Size=49 prefix).
    pub fn eap_peer_response(&self) -> Result<PeerResponse> {
        if self.opcode != OP_RESPONSE {
            return Err(ProtocolError::Protocol(
                "invalid EAP-MSCHAPv2 response".into(),
            ));
        }
        decode_response_value(&self.value)
    }
}

/// Peer response fields decoded from an MS-CHAPv2 Response packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerResponse {
    pub peer_challenge: [u8; 16],
    pub nt_response: [u8; 24],
    pub name: String,
}

/// Decode an EAP packet and return `(code, identifier, method type, method data)`.
/// A Success/Failure packet has no type field, returned as `None`.
pub fn decode_eap(input: &[u8]) -> Result<(u8, u8, Option<u8>, &[u8])> {
    if input.len() < 4 {
        return Err(ProtocolError::Protocol("truncated EAP packet".into()));
    }
    let length = u16::from_be_bytes([input[2], input[3]]) as usize;
    if length < 4 || length > input.len() {
        return Err(ProtocolError::Protocol("invalid EAP packet length".into()));
    }
    let code = input[0];
    let id = input[1];
    match code {
        EAP_SUCCESS | EAP_FAILURE => {
            if length != 4 {
                return Err(ProtocolError::Protocol(
                    "EAP Success/Failure must be four bytes".into(),
                ));
            }
            Ok((code, id, None, &[]))
        }
        EAP_REQUEST | EAP_RESPONSE => {
            if length < 5 {
                return Err(ProtocolError::Protocol("truncated EAP method".into()));
            }
            Ok((code, id, Some(input[4]), &input[5..length]))
        }
        _ => Err(ProtocolError::Protocol("unknown EAP code".into())),
    }
}

/// Encode an EAP request or response with a method type.
pub fn encode_eap(code: u8, id: u8, method: Option<u8>, data: &[u8]) -> Vec<u8> {
    let length = 4 + usize::from(method.is_some()) + data.len();
    let mut out = Vec::with_capacity(length);
    out.push(code);
    out.push(id);
    out.extend_from_slice(&(length as u16).to_be_bytes());
    if let Some(method) = method {
        out.push(method);
    }
    out.extend_from_slice(data);
    out
}

/// Convenience: a `Success` message for EAP-MSCHAPv2 with the computed
/// authenticator response and printable suffix.
pub fn eap_mschapv2_success_packet(
    id: u8,
    password: &str,
    nt_response: &[u8; 24],
    peer_challenge: &[u8; 16],
    auth_challenge: &[u8; 16],
    username: &str,
) -> Vec<u8> {
    let mut value = generate_authenticator_response(
        password,
        nt_response,
        peer_challenge,
        auth_challenge,
        username,
    );
    value.push_str(" M=Welcome");
    let packet = MsChapV2Packet {
        opcode: OP_SUCCESS,
        id,
        value: value.into_bytes(),
    };
    encode_eap(EAP_REQUEST, id, Some(EAP_TYPE_MSCHAPV2), &packet.encode())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(s: &str) -> Vec<u8> {
        crate::crypto::codec::hex_decode(s.as_bytes()).unwrap()
    }

    #[test]
    fn rfc2759_section_9_2_vectors() {
        let auth: [u8; 16] = decode_hex("5B5D7C7D7B3F2F3E3C2C602132262628")
            .try_into()
            .unwrap();
        let peer: [u8; 16] = decode_hex("21402324255E262A28295F2B3A337C7E")
            .try_into()
            .unwrap();
        assert_eq!(
            challenge_hash(&peer, &auth, "User"),
            decode_hex("D02E4386BCE91226").as_slice()
        );
        assert_eq!(
            nt_password_hash("clientPass"),
            decode_hex("44EBBA8D5312B8D611474411F56989AE").as_slice()
        );
        let response = generate_nt_response(&auth, &peer, "User", "clientPass");
        assert_eq!(
            response.as_slice(),
            decode_hex("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF").as_slice()
        );
        assert_eq!(
            generate_authenticator_response("clientPass", &response, &peer, &auth, "User"),
            "S=407A5589115FD0D6209F510FE9C04566932CDA56"
        );
        assert!(verify_authenticator_response(
            "clientPass",
            &response,
            &peer,
            &auth,
            "User",
            "S=407A5589115FD0D6209F510FE9C04566932CDA56 M=ok"
        ));
        assert!(!verify_authenticator_response(
            "wrong",
            &response,
            &peer,
            &auth,
            "User",
            "S=407A5589115FD0D6209F510FE9C04566932CDA56"
        ));
    }

    #[test]
    fn domain_prefix_is_ignored_for_hash_input() {
        let auth = [1u8; 16];
        let peer = [2u8; 16];
        let a = generate_nt_response(&auth, &peer, "DOMAIN\\User", "pw");
        let b = generate_nt_response(&auth, &peer, "User", "pw");
        assert_eq!(a, b);
    }

    #[test]
    fn rfc3079_master_key_vector() {
        let auth_hash: [u8; 16] = decode_hex("41C00C584BD2D91C4017A2A12FA59F3F")
            .try_into()
            .unwrap();
        let nt_response: [u8; 24] = decode_hex("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF")
            .try_into()
            .unwrap();
        let master = master_key(&auth_hash, &nt_response);
        assert_eq!(
            master.as_slice(),
            decode_hex("FDECE3717A8C838CB388E527AE3CDD31").as_slice()
        );
        // RFC 3079 §3.5.1 sample is the server send start key.
        assert_eq!(
            asymmetric_start_key(&master, 8, true, true).as_slice(),
            decode_hex("8B7CDC149B993A1B").as_slice()
        );
        // The client send key uses the complementary Magic2 literal.
        assert_eq!(
            asymmetric_start_key(&master, 8, true, false).as_slice(),
            decode_hex("D5F0E9521E3EA958").as_slice()
        );
    }

    #[test]
    fn packet_round_trip_and_validation() {
        let peer = [3u8; 16];
        let nt = [4u8; 24];
        let value = encode_response_value(&peer, &nt, "User");
        let p = MsChapV2Packet {
            opcode: OP_RESPONSE,
            id: 7,
            value,
        };
        let decoded = MsChapV2Packet::decode(&p.encode()).unwrap();
        let parsed = decoded.eap_peer_response().unwrap();
        assert_eq!(parsed.peer_challenge, peer);
        assert_eq!(parsed.nt_response, nt);
        assert_eq!(parsed.name, "User");

        let mut bad = p.encode();
        bad[23] = 1;
        assert!(
            MsChapV2Packet::decode(&bad)
                .unwrap()
                .eap_peer_response()
                .is_err()
        );

        let eap = encode_eap(EAP_REQUEST, 7, Some(EAP_TYPE_MSCHAPV2), &p.encode());
        let (code, id, method, data) = decode_eap(&eap).unwrap();
        assert_eq!(
            (code, id, method),
            (EAP_REQUEST, 7, Some(EAP_TYPE_MSCHAPV2))
        );
        assert_eq!(data, p.encode().as_slice());
    }
}
