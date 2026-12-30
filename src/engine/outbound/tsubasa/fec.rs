//! Bounded forward error correction for full-header Tsubasa IP frames (§5.5).
use super::symbols::{Row, add_scaled, coefficients};
use std::time::{Duration, Instant};

pub(super) const SOURCE: u8 = 7;
pub(super) const SOURCE_HEADER: usize = 7;
const REPAIR: u8 = 8;
const REPAIR_HEADER: usize = 13;
const LENGTH: usize = 2;
pub(super) const REPAIR_OVERHEAD: usize = REPAIR_HEADER + LENGTH;
const SEND_SOURCES: usize = 8;
const FLUSH: Duration = Duration::from_millis(25);
const RECV_SOURCES: usize = 128;
const RECV_REPAIRS: usize = 8;
const GENERATIONS: usize = 4;
const RETENTION: Duration = Duration::from_secs(1);
const MAX_SYMBOL: usize = 2048;

#[derive(Default)]
pub(super) struct Fec {
    pub encoder: Encoder,
    pub decoder: Decoder,
}

#[derive(Default)]
pub(super) struct Encoder {
    id: u32,
    symbols: [Vec<u8>; SEND_SOURCES],
    count: usize,
    deadline: Option<Instant>,
}

impl Encoder {
    pub(super) fn source(&mut self, frame: &[&[u8]], now: Instant) -> [u8; SOURCE_HEADER] {
        self.deadline.get_or_insert(now + FLUSH);
        let mut header = [SOURCE, 0, 0, 0, 0, 0, 0];
        header[1..5].copy_from_slice(&self.id.to_be_bytes());
        header[5..7].copy_from_slice(&(self.count as u16).to_be_bytes());
        let symbol = &mut self.symbols[self.count];
        symbol.clear();
        let len = frame.iter().map(|part| part.len()).sum::<usize>();
        symbol.extend_from_slice(&(len as u16).to_be_bytes());
        for part in frame {
            symbol.extend_from_slice(part);
        }
        self.count += 1;
        if self.count == SEND_SOURCES {
            self.deadline = Some(now);
        }
        header
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    pub(super) fn repair(&mut self, now: Instant) -> Option<([u8; REPAIR_HEADER], Vec<u8>)> {
        if self.deadline? > now {
            return None;
        }
        let sources = &self.symbols[..self.count];
        let len = sources.iter().map(Vec::len).max()?;
        let seed = self.id.wrapping_add(1);
        let mut coded = vec![0; len];
        for (source, coefficient) in sources.iter().zip(coefficients::<SEND_SOURCES>(seed)) {
            add_scaled(&mut coded, source, coefficient);
        }
        let mut header = [0; REPAIR_HEADER];
        header[0] = REPAIR;
        header[1..5].copy_from_slice(&self.id.to_be_bytes());
        header[5..7].copy_from_slice(&(self.count as u16).to_be_bytes());
        header[7..9].copy_from_slice(&(len as u16).to_be_bytes());
        header[9..13].copy_from_slice(&seed.to_be_bytes());
        self.id = seed;
        self.count = 0;
        self.deadline = None;
        Some((header, coded))
    }
}

#[derive(Default)]
pub(super) struct Decoder {
    latest: Option<u32>,
    generations: [Option<Generation>; GENERATIONS],
}

struct Generation {
    id: u32,
    received_at: Instant,
    sources: Vec<Option<Vec<u8>>>,
    dimensions: Option<(usize, usize)>,
    repairs: Vec<(u32, Vec<u8>)>,
    complete: bool,
}

impl Decoder {
    pub(super) fn expire(&mut self, now: Instant) {
        for slot in &mut self.generations {
            if let Some(old) = slot.as_mut()
                && now.duration_since(old.received_at) >= RETENTION
            {
                old.release();
            }
        }
    }

    fn generation(&mut self, id: u32, now: Instant) -> Option<&mut Generation> {
        let latest = self.latest.get_or_insert(id);
        if id.wrapping_sub(*latest) as i32 > 0 {
            *latest = id;
        } else if latest.wrapping_sub(id) >= GENERATIONS as u32 {
            return None;
        }
        let slot = &mut self.generations[id as usize % GENERATIONS];
        if slot.as_ref().is_none_or(|old| old.id != id) {
            *slot = Some(Generation {
                id,
                received_at: now,
                sources: Vec::new(),
                dimensions: None,
                repairs: Vec::new(),
                complete: false,
            });
        }
        slot.as_mut()
    }

    pub(super) fn receive(&mut self, body: &[u8], now: Instant, mut deliver: impl FnMut(&[u8])) {
        match body[0] & 0x3f {
            SOURCE => {
                let Some((header, frame)) = body.split_first_chunk::<SOURCE_HEADER>() else {
                    return;
                };
                let id = u32::from_be_bytes(header[1..5].try_into().unwrap());
                let index = number(&header[5..]);
                if index >= RECV_SOURCES || frame.len() + LENGTH > MAX_SYMBOL {
                    deliver(frame);
                    return;
                }
                match self.generation(id, now) {
                    Some(generation) if !generation.complete => {
                        generation.source(index, frame, &mut deliver)
                    }
                    Some(_) => (),
                    None => deliver(frame),
                }
            }
            REPAIR => {
                let Some((header, body)) = body.split_first_chunk::<REPAIR_HEADER>() else {
                    return;
                };
                let id = u32::from_be_bytes(header[1..5].try_into().unwrap());
                let count = number(&header[5..]);
                let len = number(&header[7..]);
                if !(1..=RECV_SOURCES).contains(&count) || !(LENGTH + 1..=MAX_SYMBOL).contains(&len)
                {
                    return;
                }
                let Some(coded) = body.get(..len) else { return };
                let seed = u32::from_be_bytes(header[9..].try_into().unwrap());
                if let Some(generation) = self.generation(id, now).filter(|g| !g.complete) {
                    generation.repair(count, seed, coded, &mut deliver);
                }
            }
            _ => deliver(body),
        }
    }
}

impl Generation {
    fn release(&mut self) {
        self.sources = Vec::new();
        self.repairs = Vec::new();
        self.complete = true;
    }

    fn source(&mut self, index: usize, frame: &[u8], deliver: &mut impl FnMut(&[u8])) {
        if self
            .dimensions
            .is_some_and(|(count, len)| index >= count || frame.len() + LENGTH > len)
        {
            return;
        }
        if index >= self.sources.len() {
            self.sources.resize_with(index + 1, || None);
        }
        let slot = &mut self.sources[index];
        if slot.is_none() {
            let mut symbol = Vec::with_capacity(frame.len() + LENGTH);
            symbol.extend_from_slice(&(frame.len() as u16).to_be_bytes());
            symbol.extend_from_slice(frame);
            *slot = Some(symbol);
            deliver(frame);
            self.recover(deliver);
        }
    }

    fn repair(&mut self, count: usize, seed: u32, coded: &[u8], deliver: &mut impl FnMut(&[u8])) {
        let len = coded.len();
        if self.repairs.len() == RECV_REPAIRS
            || self.repairs.iter().any(|(old, _)| *old == seed)
            || self.dimensions.is_some_and(|old| old != (count, len))
        {
            return;
        }
        if self.dimensions.is_none() {
            if self.sources.len() > count || self.sources.iter().flatten().any(|s| s.len() > len) {
                return;
            }
            self.dimensions = Some((count, len));
            self.sources.resize_with(count, || None);
        }
        self.repairs.push((seed, coded.to_vec()));
        self.recover(deliver);
    }

    fn recover(&mut self, deliver: &mut impl FnMut(&[u8])) {
        if self.repairs.is_empty() {
            return;
        }
        let mut missing = [0; RECV_REPAIRS];
        let mut count = 0;
        for (index, source) in self.sources.iter().enumerate() {
            if source.is_none() {
                if count == self.repairs.len() {
                    return;
                }
                missing[count] = index;
                count += 1;
            }
        }
        if count == 0 {
            self.release();
            return;
        }
        // Subtract received source frames first, so the solve is bounded by the
        // number of missing frames even for a full-sized peer generation.
        let mut rows = std::array::from_fn::<_, RECV_REPAIRS, _>(|_| None);
        let mut rank = 0;
        for (seed, coded) in &self.repairs {
            let coefficients = coefficients::<RECV_SOURCES>(*seed);
            let mut symbol = coded.clone();
            for (source, scale) in self.sources.iter().zip(coefficients) {
                if let Some(source) = source {
                    add_scaled(&mut symbol, source, scale);
                }
            }
            let row = Row {
                coefficients: missing.map(|index| coefficients[index]),
                symbol,
            };
            rank += usize::from(row.insert(&mut rows[..count]));
            if rank == count {
                break;
            }
        }
        if rank != count {
            return;
        }
        let mut restored: [Vec<u8>; RECV_REPAIRS] = Default::default();
        for i in (0..count).rev() {
            let mut row = rows[i].take().unwrap();
            for (source, &scale) in restored[i + 1..count]
                .iter()
                .zip(&row.coefficients[i + 1..])
            {
                add_scaled(&mut row.symbol, source, scale);
            }
            restored[i] = row.symbol;
        }
        for symbol in &restored[..count] {
            if let Some(frame) = symbol.get(LENGTH..LENGTH + number(symbol)) {
                deliver(frame);
            }
        }
        self.release();
    }
}

fn number(bytes: &[u8]) -> usize {
    usize::from(u16::from_be_bytes([bytes[0], bytes[1]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tsubasa_fec_reconstructs_a_lost_source_when_the_repair_arrives_first() {
        let now = Instant::now();
        let mut tx = Encoder::default();
        let data = [&b"first"[..], &b"second, longer"[..], &b"last"[..]];
        let sources = data.map(|frame| [tx.source(&[frame], now).as_slice(), frame].concat());
        assert!(tx.repair(now).is_none());
        let (header, coded) = tx.repair(now + FLUSH).unwrap();
        assert_eq!(header, [8, 0, 0, 0, 0, 0, 3, 0, 16, 0, 0, 0, 1]);
        let repair = [header.as_slice(), &coded].concat();
        let mut rx = Decoder::default();
        let mut received = Vec::new();
        for frame in [
            &repair,
            &sources[2],
            &sources[2],
            &sources[0],
            &sources[1],
            &repair,
        ] {
            rx.receive(frame, now, |data| received.push(data.to_vec()));
        }
        assert_eq!(received, [data[2], data[0], data[1]]);
    }
}
