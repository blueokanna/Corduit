//! Observe the inner TLS handshake at record boundaries, independently of
//! how TCP, the caller and Vision split it. Opaque traffic stays encrypted.
pub(super) type ClientRecords = Records<1>;
pub(super) type ServerHello = Records<2>;

#[derive(Default)]
pub(super) struct Records<const HELLO: u8> {
    header: [u8; 5],
    filled: usize,
    left: usize,
    handshake: Vec<u8>,
    decision: Option<bool>,
}

impl<const HELLO: u8> Records<HELLO> {
    pub fn eligible(&self) -> bool {
        self.decision == Some(true)
    }

    pub fn rejected(&self) -> bool {
        self.decision == Some(false)
    }

    // Only switch the writer after a complete application record.
    pub fn observe(&mut self, mut data: &[u8]) -> bool {
        let mut application = false;
        while !data.is_empty() && !self.rejected() {
            if self.left == 0 {
                let n = data.len().min(5 - self.filled);
                self.header[self.filled..self.filled + n].copy_from_slice(&data[..n]);
                self.filled += n;
                data = &data[n..];
                if self.filled < 5 {
                    break;
                }
                let [kind, major, minor, hi, lo] = self.header;
                self.left = u16::from_be_bytes([hi, lo]) as usize;
                self.filled = 0;
                let valid = match (kind, major, minor) {
                    // Some TLS stacks use the legacy 0x0301 record version on
                    // both hellos. The supported_versions extension decides.
                    (22, 3, 1 | 3) => (1..=16_384).contains(&self.left),
                    (20, 3, 3) if self.eligible() => self.left == 1,
                    (23, 3, 3) if self.eligible() => (17..=16_640).contains(&self.left),
                    _ => false,
                };
                if !valid {
                    self.decision = Some(false);
                    break;
                }
            }
            let n = self.left.min(data.len());
            if self.decision.is_none() {
                self.handshake.extend_from_slice(&data[..n]);
                if let [ty, high, mid, low, body @ ..] = self.handshake.as_slice() {
                    let size = u16::from_be_bytes([*mid, *low]) as usize;
                    if *ty != HELLO || *high != 0 || size > 16_384 {
                        self.decision = Some(false);
                    } else if body.len() >= size {
                        self.decision = Some(eligible(&body[..size], HELLO == 1).unwrap_or(false));
                    }
                }
            }
            self.left -= n;
            data = &data[n..];
            application |= self.left == 0 && self.header[0] == 23;
        }
        if self.decision.is_some() && !self.handshake.is_empty() {
            self.handshake = Vec::new();
        }
        application && self.left == 0 && self.filled == 0 && self.eligible()
    }
}

fn eligible(body: &[u8], client: bool) -> Option<bool> {
    let session = *body.get(34)? as usize;
    if body[..2] != [3, 3] || session > 32 {
        return None;
    }
    let tail = body.get(35 + session..)?;
    let tail = if client {
        let [hi, lo, rest @ ..] = tail else {
            return None;
        };
        let (suites, rest) = rest.split_at_checked(u16::from_be_bytes([*hi, *lo]) as usize)?;
        let (suites, tail) = suites.as_chunks::<2>();
        if !tail.is_empty() || !suites.iter().any(|s| matches!(s, [0x13, 1..=4])) {
            return None;
        }
        let [1, 0, rest @ ..] = rest else {
            return None;
        };
        rest
    } else {
        let [0x13, 1..=4, 0, rest @ ..] = tail else {
            return None;
        };
        rest
    };
    let [hi, lo, extensions @ ..] = tail else {
        return None;
    };
    let mut extensions = extensions;
    if extensions.len() != u16::from_be_bytes([*hi, *lo]) as usize {
        return None;
    }
    let mut tls13 = false;
    while !extensions.is_empty() {
        let [ty_hi, ty_lo, hi, lo, rest @ ..] = extensions else {
            return None;
        };
        let (value, tail) = rest.split_at_checked(u16::from_be_bytes([*hi, *lo]) as usize)?;
        if [*ty_hi, *ty_lo] == [0, 43] {
            if tls13 {
                return None;
            }
            if client {
                let (&len, versions) = value.split_first()?;
                let (pairs, odd) = versions.as_chunks::<2>();
                if versions.len() != len as usize || !odd.is_empty() || !pairs.contains(&[3, 4]) {
                    return None;
                }
            } else if value != [3, 4] {
                return None;
            }
            tls13 = true;
        }
        extensions = tail;
    }
    Some(tls13)
}
