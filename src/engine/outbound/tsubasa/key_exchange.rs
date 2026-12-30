//! The ML-KEM-768 flight over Tsubasa's authenticated initial key phase.
use super::symbols::{Row, add_scaled, coefficients};
use super::wire::Wire;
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

#[derive(Default)]
struct CiphertextFlight {
    rows: [Option<Row<CIPHERTEXT_COUNT, Symbol>>; CIPHERTEXT_COUNT],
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
        let row = match (header[1], payload.len()) {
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
        if row.insert(&mut self.rows) {
            self.rank += 1;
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

pub(super) struct Exchange<'a> {
    socket: &'a UdpSocket,
    wire: &'a mut Wire,
    session: &'a mut Session,
    end: Instant,
    cancel: &'a CancellationToken,
    network: u64,
    packet: Vec<u8>,
    padding: [u8; 64],
    next_padding: usize,
}

impl<'a> Exchange<'a> {
    pub(super) fn new(
        socket: &'a UdpSocket,
        wire: &'a mut Wire,
        session: &'a mut Session,
        end: Instant,
        cancel: &'a CancellationToken,
        network: u64,
    ) -> Self {
        Self {
            socket,
            wire,
            session,
            end,
            cancel,
            network,
            packet: Vec::with_capacity(MAX_DATAGRAM),
            padding: [0; 64],
            next_padding: 64,
        }
    }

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
        self.wire.send(self.socket, bytes)?;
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
    pub(super) fn upgrade(mut self, chain: &Key, buffer: &mut [u8]) -> Result<()> {
        check(self.cancel, self.network)?;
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
        let mut flight = CiphertextFlight::default();
        self.send_sources(&sources)?;
        self.send_repairs(&sources, 1..KEY_COUNT as u32 + 1)?;
        let mut retry = Duration::from_millis(250);
        for attempt in 0..=u8::MAX {
            let until = Instant::now() + retry.min(remaining(self.end)?);
            while Instant::now() < until {
                check(self.cancel, self.network)?;
                let wait = until
                    .saturating_duration_since(Instant::now())
                    .min(super::SLICE)
                    .max(Duration::from_micros(1));
                self.socket.set_read_timeout(Some(wait))?;
                match self.socket.recv(buffer) {
                    Ok(n) if n <= MAX_DATAGRAM + self.wire.overhead() => {
                        let Some(frame) = self
                            .wire
                            .decode(&mut buffer[..n])
                            .and_then(|packet| self.session.open(0, packet))
                        else {
                            continue;
                        };
                        flight.insert(frame.body);
                        if usize::from(flight.rank) == CIPHERTEXT_COUNT {
                            let ciphertext = flight
                                .finish()
                                .ok_or_else(|| Error::protocol("Invalid Tsubasa KEM symbols"))?;
                            let secret = Zeroizing::new(private.decapsulate(&ciphertext));
                            self.session
                                .upgrade(chain, &secret[..], &public, &ciphertext)
                                .ok_or_else(|| Error::protocol("Tsubasa key upgrade failed"))?;
                            let confirm = self
                                .session
                                .seal(0, &mut self.packet, &[&[0]], 0, &[])
                                .ok_or_else(|| {
                                Error::protocol("Tsubasa key confirmation failed")
                            })?;
                            self.wire.send(self.socket, confirm)?;
                            return Ok(());
                        }
                    }
                    Ok(_) => (),
                    Err(e) if transient(&e) => (),
                    Err(e) => return Err(e.into()),
                }
            }
            if flight.rank == 0 {
                self.send_sources(&sources)?;
                let start = (u32::from(attempt) + 1) * KEY_COUNT as u32 + 1;
                self.send_repairs(&sources, start..start + KEY_COUNT as u32)?;
            }
            self.send(HAVE, flight.rank, attempt, 0, &[])?;
            retry = (retry * 2).min(Duration::from_secs(1));
        }
        Err(Error::network("Tsubasa key exchange expired"))
    }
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
