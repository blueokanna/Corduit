//! SSH-2 transport negotiation (RFCs 4253, 5656, 8731 and 8709).
use super::auth::{self, Credential, ED25519};
use super::packet::{Cipher, Fields, Receiver, Sender, invalid, random, string, uint};
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::digest::{Context, SHA256, digest};
use ring::{rand, signature};
use std::io::{self, Read, Write};
use std::time::Instant;

const CLIENT: &[u8] = b"SSH-2.0-Corduit";
const CURVE: &[u8] = b"curve25519-sha256";
const CIPHER: &[u8] = b"aes128-gcm@openssh.com";
const KEX: &[u8] = b"curve25519-sha256,kex-strict-c-v00@openssh.com";
const MAC: &[u8] = b"hmac-sha2-256";
const SERVICE: &[u8] = b"ssh-userauth";

pub(super) struct Transport {
    pub tx: Sender,
    pub rx: Receiver,
    version: Vec<u8>,
    pin: [u8; 32],
    session_id: Option<[u8; 32]>,
    pub renewed: Instant,
}

fn identify(io: &mut (impl Read + Write)) -> io::Result<Vec<u8>> {
    io.write_all(CLIENT)?;
    io.write_all(b"\r\n")?;
    for _ in 0..32 {
        let mut line = Vec::new();
        loop {
            let mut byte = [0];
            io.read_exact(&mut byte)?;
            if byte[0] == b'\n' {
                break;
            }
            if byte[0] == 0 || line.len() >= 254 {
                return Err(invalid("Invalid SSH identification line"));
            }
            line.push(byte[0]);
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.starts_with(b"SSH-") {
            let version = line
                .strip_prefix(b"SSH-2.0-")
                .or_else(|| line.strip_prefix(b"SSH-1.99-"));
            if !version.is_some_and(|v| v.first().is_some_and(u8::is_ascii_graphic))
                || line.contains(&b'\r')
            {
                return Err(invalid("Expected SSH-2.0 identification"));
            }
            return Ok(line);
        }
    }
    Err(invalid("Too many SSH preamble lines"))
}

fn proposal(initial: bool) -> io::Result<Vec<u8>> {
    let mut packet = vec![20];
    packet.resize(17, 0);
    random(&mut packet[1..])?;
    for list in [
        if initial { KEX } else { CURVE },
        ED25519,
        CIPHER,
        CIPHER,
        MAC,
        MAC,
        b"none",
        b"none",
        b"",
        b"",
    ] {
        string(&mut packet, list);
    }
    packet.extend_from_slice(&[0; 5]);
    Ok(packet)
}

fn negotiate(packet: &[u8]) -> io::Result<bool> {
    let mut f = Fields(packet);
    if f.byte()? != 20 {
        return Err(invalid("Expected SSH KEXINIT"));
    }
    f.take(16)?;
    let mut guessed = true;
    for (i, required) in [CURVE, ED25519, CIPHER, CIPHER, MAC, MAC, b"none", b"none"]
        .into_iter()
        .enumerate()
    {
        let list = f.string()?;
        let mut names = list.split(|&c| c == b',');
        // OpenSSH GCM selects its own authenticator and ignores the MAC lists.
        if !matches!(i, 4 | 5) && !names.clone().any(|name| name == required) {
            return Err(invalid(
                "No matching SSH key exchange, host key, cipher or compression",
            ));
        }
        if i < 2 && names.next() != Some(required) {
            guessed = false;
        }
    }
    f.string()?;
    f.string()?;
    let follows = f.byte()? != 0;
    f.uint()?;
    f.end()?;
    Ok(follows && !guessed)
}

// RFC 8731 §3.1 treats the X25519 output octets as network order for this mpint.
fn mpint(shared: &[u8]) -> Vec<u8> {
    let skip = shared.iter().take_while(|&&x| x == 0).count();
    let value = &shared[skip..];
    let pad = value.first().is_some_and(|v| v & 128 != 0);
    let mut k = Vec::with_capacity(37);
    uint(&mut k, value.len() as u32 + u32::from(pad));
    if pad {
        k.push(0);
    }
    k.extend_from_slice(value);
    k
}

fn verify_reply(
    pin: &[u8; 32],
    secret: EphemeralPrivateKey,
    mut transcript: Vec<u8>,
    client_key: &[u8],
    reply: &[u8],
) -> io::Result<(Vec<u8>, [u8; 32])> {
    let mut fields = Fields(reply);
    if fields.byte()? != 31 {
        return Err(invalid("Expected SSH ECDH reply"));
    }
    let host = fields.string()?;
    let server_key = fields.string()?;
    let mut signed = Fields(fields.string()?);
    fields.end()?;
    if digest(&SHA256, host).as_ref() != pin {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SSH host-key pin mismatch",
        ));
    }
    let public = auth::public_key(host)?;
    if server_key.len() != 32 || signed.string()? != ED25519 {
        return Err(invalid("Invalid SSH key exchange reply"));
    }
    let signature = signed.string()?;
    signed.end()?;
    let peer = UnparsedPublicKey::new(&X25519, server_key);
    let k = agreement::agree_ephemeral(secret, &peer, mpint)
        .map_err(|_| invalid("SSH X25519 agreement failed"))?;
    for s in [host, client_key, server_key] {
        string(&mut transcript, s);
    }
    let mut hash = Context::new(&SHA256);
    hash.update(&transcript);
    hash.update(&k);
    let h = hash.finish();
    signature::UnparsedPublicKey::new(&signature::ED25519, public)
        .verify(h.as_ref(), signature)
        .map_err(|_| invalid("SSH host signature verification failed"))?;
    Ok((k, h.as_ref().try_into().unwrap()))
}

impl Transport {
    pub fn start(io: &mut (impl Read + Write), pin: [u8; 32]) -> io::Result<Self> {
        let version = identify(io)?;
        let mut t = Self {
            tx: Sender::default(),
            rx: Receiver::default(),
            version,
            pin,
            session_id: None,
            renewed: Instant::now(),
        };
        let init = proposal(true)?;
        t.tx.send(io, &init)?;
        let peer = t.rx.receive(io)?;
        t.exchange(io, &init, &peer)?;
        Ok(t)
    }

    pub fn rekey(&mut self, io: &mut (impl Read + Write), peer: &[u8]) -> io::Result<()> {
        let init = proposal(false)?;
        self.tx.send(io, &init)?;
        self.exchange(io, &init, peer)
    }

    fn exchange(
        &mut self,
        io: &mut (impl Read + Write),
        init: &[u8],
        peer: &[u8],
    ) -> io::Result<()> {
        if negotiate(peer)? {
            let _wrong_guess = self.rx.receive(io)?;
        }
        let secret = EphemeralPrivateKey::generate(&X25519, &rand::SystemRandom::new())
            .map_err(|_| io::Error::other("SSH key generation failed"))?;
        let client_key = secret
            .compute_public_key()
            .map_err(|_| io::Error::other("SSH public key unavailable"))?;
        let mut request = vec![30];
        string(&mut request, client_key.as_ref());
        self.tx.send(io, &request)?;
        let mut transcript = Vec::new();
        for s in [CLIENT, &self.version, init, peer] {
            string(&mut transcript, s);
        }
        let reply = self.rx.receive(io)?;
        let (k, h) = verify_reply(&self.pin, secret, transcript, client_key.as_ref(), &reply)?;
        let session = self.session_id.get_or_insert(h);
        let derive = |letter| {
            let mut hash = Context::new(&SHA256);
            hash.update(&k);
            hash.update(&h);
            hash.update(&[letter]);
            hash.update(session);
            hash.finish()
        };
        let outgoing = Cipher::new(derive(b'C').as_ref(), derive(b'A').as_ref())?;
        let incoming = Cipher::new(derive(b'D').as_ref(), derive(b'B').as_ref())?;
        self.tx.send(io, &[21])?;
        self.tx.0 = Some(outgoing);
        if self.rx.receive(io)? != [21] {
            return Err(invalid("Expected SSH NEWKEYS"));
        }
        self.rx.cipher = Some(incoming);
        self.renewed = Instant::now();
        Ok(())
    }

    pub fn next(&mut self, io: &mut (impl Read + Write)) -> io::Result<Vec<u8>> {
        for _ in 0..64 {
            let packet = self.rx.receive(io)?;
            match packet[0] {
                1 => return Err(invalid("SSH server disconnected")),
                2 | 4 => (),
                20 => self.rekey(io, &packet)?,
                _ => return Ok(packet),
            }
        }
        Err(invalid("Excessive SSH transport messages"))
    }

    pub fn authenticate(
        &mut self,
        io: &mut (impl Read + Write),
        username: &str,
        credential: &Credential,
    ) -> io::Result<()> {
        let mut request = vec![5];
        string(&mut request, SERVICE);
        self.tx.send(io, &request)?;
        request[0] = 6;
        if self.next(io)? != request {
            return Err(invalid("SSH userauth service refused"));
        }
        let mut request = credential.request(username, self.session_id.as_ref().unwrap());
        let sent = self.tx.send(io, &request);
        crate::crypto::util::zeroize(&mut request);
        sent?;
        for _ in 0..16 {
            match self.next(io)?.as_slice() {
                [52] => return Ok(()),
                [53, ..] => continue,
                [51 | 60, ..] => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "SSH authentication failed",
                    ));
                }
                _ => return Err(invalid("Unexpected SSH userauth message")),
            }
        }
        Err(invalid("Too many SSH authentication banners"))
    }
}
