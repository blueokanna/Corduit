//! The ML-KEM-768 flight over Tsubasa's authenticated initial key phase.
use super::{Error, Result, Session, UdpSocket, check, remaining, transient};
use crate::common::cancel::CancellationToken;
use crate::protocol::tsubasa::{KEM, Key, OVERHEAD};
use ml_kem::{
    Decapsulate, KeyExport, Seed,
    ml_kem_768::{Ciphertext, DecapsulationKey},
};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const PIECE: usize = 89;
const SYMBOL: usize = PIECE + 2;
const KEY_SIZE: usize = 1184;
const CIPHERTEXT_SIZE: usize = 1088;
const KEY_COUNT: usize = KEY_SIZE.div_ceil(PIECE);
const CIPHERTEXT_COUNT: usize = CIPHERTEXT_SIZE.div_ceil(PIECE);
const HEADER: usize = 9;
const MIN_DATAGRAM: usize = 128;
const MAX_DATAGRAM: usize = 280;
const KEY_SOURCE: u8 = 1;
const KEY_REPAIR: u8 = 2;
const CIPHERTEXT_SOURCE: u8 = 3;
const CIPHERTEXT_REPAIR: u8 = 4;
const HAVE: u8 = 5;

type Symbol = [u8; SYMBOL];

// Tsubasa §5.5 specifies GF(256) with polynomial 0x11d. All input to
// these tables is public key or ciphertext material from authenticated frames.
const fn tables() -> ([usize; 256], [u8; 510]) {
    let mut log = [0; 256];
    let mut exp = [0; 510];
    let mut x = 1u16;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i;
        x <<= 1;
        if x > 255 {
            x ^= 0x11d;
        }
        i += 1;
    }
    (log, exp)
}

static GF: ([usize; 256], [u8; 510]) = tables();

fn multiply(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF.1[GF.0[usize::from(a)] + GF.0[usize::from(b)]]
    }
}

fn add_scaled(out: &mut [u8], input: &[u8], scale: u8) {
    for (out, &input) in out.iter_mut().zip(input) {
        *out ^= multiply(input, scale);
    }
}

fn coefficients<const N: usize>(seed: u32) -> [u8; N] {
    let mut state = (u64::from(seed) << 1) | 1;
    std::array::from_fn(|_| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state as u8).max(1)
    })
}

struct Row {
    coefficients: [u8; CIPHERTEXT_COUNT],
    symbol: Symbol,
}

#[derive(Default)]
struct CiphertextFlight {
    rows: [Option<Row>; CIPHERTEXT_COUNT],
    rank: u8,
}

impl CiphertextFlight {
    fn insert(&mut self, frame: &[u8]) {
        let Some((header, rest)) = frame.split_first_chunk::<HEADER>() else {
            return;
        };
        if usize::from(header[2]) != CIPHERTEXT_COUNT {
            return;
        }
        let Some(payload) = rest.get(..usize::from(header[8])) else {
            return;
        };
        let mut row = match (header[1], payload.len()) {
            (CIPHERTEXT_SOURCE, PIECE) => {
                let mut coefficients = [0; CIPHERTEXT_COUNT];
                let Some(coefficient) = coefficients.get_mut(usize::from(header[3])) else {
                    return;
                };
                *coefficient = 1;
                Row {
                    coefficients,
                    symbol: source(payload),
                }
            }
            (CIPHERTEXT_REPAIR, SYMBOL) => Row {
                coefficients: coefficients(u32::from_be_bytes(header[4..8].try_into().unwrap())),
                symbol: payload.try_into().unwrap(),
            },
            _ => return,
        };
        for (i, slot) in self.rows.iter_mut().enumerate() {
            let scale = row.coefficients[i];
            if scale == 0 {
                continue;
            }
            if let Some(old) = slot {
                add_scaled(&mut row.coefficients[i..], &old.coefficients[i..], scale);
                add_scaled(&mut row.symbol, &old.symbol, scale);
                continue;
            }
            let inverse = GF.1[255 - GF.0[usize::from(scale)]];
            for value in row.coefficients[i..].iter_mut().chain(&mut row.symbol) {
                *value = multiply(*value, inverse);
            }
            *slot = Some(row);
            self.rank += 1;
            return;
        }
    }

    fn finish(&self) -> Option<Ciphertext> {
        if usize::from(self.rank) != CIPHERTEXT_COUNT {
            return None;
        }
        let mut sources = [[0; SYMBOL]; CIPHERTEXT_COUNT];
        for (i, row) in self.rows.iter().enumerate().rev() {
            let row = row.as_ref()?;
            let mut decoded = row.symbol;
            for (&scale, source) in row.coefficients[i + 1..].iter().zip(&sources[i + 1..]) {
                add_scaled(&mut decoded, source, scale);
            }
            if u16::from_be_bytes([decoded[0], decoded[1]]) != PIECE as u16 {
                return None;
            }
            sources[i] = decoded;
        }
        let mut ciphertext = Ciphertext::default();
        for (part, symbol) in ciphertext.chunks_mut(PIECE).zip(sources) {
            part.copy_from_slice(&symbol[2..2 + part.len()]);
        }
        Some(ciphertext)
    }
}

fn source(data: &[u8]) -> Symbol {
    let mut symbol = [0; SYMBOL];
    symbol[..2].copy_from_slice(&(PIECE as u16).to_be_bytes());
    symbol[2..2 + data.len()].copy_from_slice(data);
    symbol
}

struct Exchange<'a> {
    socket: &'a UdpSocket,
    session: &'a mut Session,
    end: Instant,
    cancel: &'a CancellationToken,
    network: u64,
    packet: Vec<u8>,
    padding: [u8; 64],
    next_padding: usize,
}

impl Exchange<'_> {
    fn send(&mut self, kind: u8, count: u8, index: u8, seed: u32, data: &[u8]) -> Result<()> {
        check(self.cancel, self.network)?;
        self.socket
            .set_write_timeout(Some(remaining(self.end)?.min(super::SLICE)))?;
        if self.next_padding == self.padding.len() {
            getrandom::fill(&mut self.padding)
                .map_err(|_| Error::protocol("Tsubasa entropy unavailable"))?;
            self.next_padding = 0;
        }
        let wire = MIN_DATAGRAM
            + usize::from(self.padding[self.next_padding]) % (MAX_DATAGRAM - MIN_DATAGRAM + 1);
        self.next_padding += 1;
        let bytes = self
            .session
            .seal(
                0,
                &mut self.packet,
                &[
                    &[KEM, kind, count, index],
                    &seed.to_be_bytes(),
                    &[data.len() as u8],
                    data,
                ],
                wire - OVERHEAD - HEADER - data.len(),
                &[],
            )
            .ok_or_else(|| Error::protocol("Tsubasa key exchange state invalid"))?;
        self.socket.send(bytes)?;
        Ok(())
    }

    fn send_sources(&mut self, sources: &[Symbol; KEY_COUNT]) -> Result<()> {
        for (i, symbol) in sources.iter().enumerate() {
            self.send(KEY_SOURCE, KEY_COUNT as u8, i as u8, 0, &symbol[2..])?;
        }
        Ok(())
    }

    fn send_repairs(
        &mut self,
        sources: &[Symbol; KEY_COUNT],
        seeds: std::ops::Range<u32>,
    ) -> Result<()> {
        for seed in seeds {
            let mut coded = [0; SYMBOL];
            for (symbol, scale) in sources.iter().zip(coefficients::<KEY_COUNT>(seed)) {
                add_scaled(&mut coded, symbol, scale);
            }
            self.send(KEY_REPAIR, KEY_COUNT as u8, 0, seed, &coded)?;
        }
        Ok(())
    }
}

pub(super) fn upgrade(
    socket: &UdpSocket,
    session: &mut Session,
    chain: &Key,
    buffer: &mut [u8],
    end: Instant,
    cancel: &CancellationToken,
    network: u64,
) -> Result<()> {
    check(cancel, network)?;
    let mut seed = Zeroizing::new(Seed::default());
    getrandom::fill(seed.as_mut_slice())
        .map_err(|_| Error::protocol("Tsubasa entropy unavailable"))?;
    let private = DecapsulationKey::from_seed(*seed);
    drop(seed);
    let public = private.encapsulation_key().to_bytes();
    let sources: [Symbol; KEY_COUNT] = std::array::from_fn(|i| {
        let start = i * PIECE;
        source(&public[start..(start + PIECE).min(KEY_SIZE)])
    });
    let mut exchange = Exchange {
        socket,
        session,
        end,
        cancel,
        network,
        packet: Vec::with_capacity(MAX_DATAGRAM),
        padding: [0; 64],
        next_padding: 64,
    };
    let mut flight = CiphertextFlight::default();
    exchange.send_sources(&sources)?;
    exchange.send_repairs(&sources, 1..KEY_COUNT as u32 + 1)?;
    let mut retry = Duration::from_millis(250);
    for attempt in 0..=u8::MAX {
        let until = Instant::now() + retry.min(remaining(end)?);
        while Instant::now() < until {
            check(cancel, network)?;
            socket.set_read_timeout(Some(remaining(until)?.min(super::SLICE)))?;
            match socket.recv(buffer) {
                Ok(n) if n <= MAX_DATAGRAM => {
                    let Some(frame) = exchange.session.open(0, &mut buffer[..n]) else {
                        continue;
                    };
                    flight.insert(frame.body);
                    if usize::from(flight.rank) == CIPHERTEXT_COUNT {
                        let ciphertext = flight
                            .finish()
                            .ok_or_else(|| Error::protocol("Invalid Tsubasa KEM symbols"))?;
                        let secret = Zeroizing::new(private.decapsulate(&ciphertext));
                        exchange
                            .session
                            .upgrade(chain, &secret[..], &public, &ciphertext)
                            .ok_or_else(|| Error::protocol("Tsubasa key upgrade failed"))?;
                        let confirm = exchange
                            .session
                            .seal(0, &mut exchange.packet, &[&[0]], 0, &[])
                            .ok_or_else(|| Error::protocol("Tsubasa key confirmation failed"))?;
                        socket.send(confirm)?;
                        return Ok(());
                    }
                }
                Ok(_) => (),
                Err(e) if transient(&e) => (),
                Err(e) => return Err(e.into()),
            }
        }
        if flight.rank == 0 {
            exchange.send_sources(&sources)?;
            let start = (u32::from(attempt) + 1) * KEY_COUNT as u32 + 1;
            exchange.send_repairs(&sources, start..start + KEY_COUNT as u32)?;
        }
        exchange.send(HAVE, flight.rank, attempt, 0, &[])?;
        retry = (retry * 2).min(Duration::from_secs(1));
    }
    Err(Error::network("Tsubasa key exchange expired"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tsubasa_kem_repairs_recover_missing_pieces_with_duplicate_and_out_of_order_input() {
        let mut expected = Ciphertext::default();
        for (i, byte) in expected.iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        let mut flight = CiphertextFlight::default();
        let sources: [Symbol; CIPHERTEXT_COUNT] = std::array::from_fn(|i| {
            let at = i * PIECE;
            source(&expected[at..(at + PIECE).min(CIPHERTEXT_SIZE)])
        });
        for (i, symbol) in sources.iter().enumerate().rev().filter(|(i, _)| i % 3 != 0) {
            let mut frame = vec![
                KEM,
                CIPHERTEXT_SOURCE,
                CIPHERTEXT_COUNT as u8,
                i as u8,
                0,
                0,
                0,
                0,
                PIECE as u8,
            ];
            frame.extend_from_slice(&symbol[2..]);
            flight.insert(&frame);
            flight.insert(&frame);
        }
        assert_eq!(flight.rank, 8);
        assert!(flight.finish().is_none());
        for seed in 0u32..32 {
            let mut coded = [0; SYMBOL];
            for (symbol, scale) in sources.iter().zip(coefficients::<CIPHERTEXT_COUNT>(seed)) {
                add_scaled(&mut coded, symbol, scale);
            }
            let mut frame = vec![KEM, CIPHERTEXT_REPAIR, CIPHERTEXT_COUNT as u8, 0];
            frame.extend_from_slice(&seed.to_be_bytes());
            frame.push(SYMBOL as u8);
            flight.insert(&frame);
            frame.extend_from_slice(&coded);
            flight.insert(&frame);
        }
        assert_eq!(flight.finish().unwrap(), expected);
    }
}
