use crate::crypto::{codec::hex_encode, hash::Md5};
use std::collections::BTreeMap;
use std::io;

use super::session::{HEADER, WASTE, header};

// Exact wire representation, including the absence of a trailing LF, for padding-md5.
const DEFAULT: &[u8] = b"stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";
const RECORD: usize = 16 * 1024;

#[derive(Clone, Copy)]
enum Step {
    Check,
    Size(usize, usize),
}

impl Step {
    fn size(self) -> io::Result<usize> {
        let Self::Size(lo, hi) = self else {
            return Ok(0);
        };
        if hi == lo {
            return Ok(lo);
        }
        Ok(lo + getrandom::u32().map_err(io::Error::other)? as usize % (hi - lo + 1))
    }
}

pub(super) struct Scheme {
    rules: BTreeMap<u16, Vec<Step>>,
    pub(super) md5: String,
}

impl Default for Scheme {
    fn default() -> Self {
        Self::parse(DEFAULT).expect("valid AnyTLS default padding")
    }
}

impl Scheme {
    pub(super) fn parse(raw: &[u8]) -> io::Result<Self> {
        let invalid =
            || io::Error::new(io::ErrorKind::InvalidData, "Invalid AnyTLS padding scheme");
        if raw.len() > 8192 {
            return Err(invalid());
        }
        let text = std::str::from_utf8(raw).map_err(|_| invalid())?;
        let mut stop = None;
        let mut rules = BTreeMap::new();
        for line in text.lines() {
            let (key, value) = line.split_once('=').ok_or_else(invalid)?;
            if key == "stop" {
                let n = value.parse::<u16>().map_err(|_| invalid())?;
                if n > 256 || stop.replace(n).is_some() {
                    return Err(invalid());
                }
                continue;
            }
            let index = key.parse::<u16>().map_err(|_| invalid())?;
            let mut steps = Vec::new();
            let mut total = 0;
            for token in value.split(',') {
                if steps.len() >= 32 || (index == 0 && !steps.is_empty()) {
                    return Err(invalid());
                }
                if token == "c" && index != 0 {
                    steps.push(Step::Check);
                    continue;
                }
                let (lo, hi) = token.split_once('-').ok_or_else(invalid)?;
                let lo = lo.parse::<usize>().map_err(|_| invalid())?;
                let hi = hi.parse::<usize>().map_err(|_| invalid())?;
                let limit = if index == 0 { RECORD - 34 } else { RECORD };
                if lo > hi || hi > limit || (lo == 0 && index != 0) {
                    return Err(invalid());
                }
                total += hi;
                if total > 4 * RECORD {
                    return Err(invalid());
                }
                steps.push(Step::Size(lo, hi));
            }
            if rules.insert(index, steps).is_some() {
                return Err(invalid());
            }
        }
        let stop = stop.ok_or_else(invalid)?;
        rules.retain(|index, _| *index < stop);
        Ok(Self {
            rules,
            md5: hex_encode(&Md5::digest(raw)),
        })
    }

    pub(super) fn auth(&self, password: &[u8; 32]) -> io::Result<Vec<u8>> {
        let pad = self.rules.get(&0).map_or(Ok(0), |r| r[0].size())?;
        let mut out = Vec::with_capacity(34 + pad);
        out.extend_from_slice(password);
        out.extend_from_slice(&(pad as u16).to_be_bytes());
        out.resize(34 + pad, 0);
        Ok(out)
    }

    pub(super) fn write(
        &self,
        packet: u16,
        mut data: &[u8],
        mut emit: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        if let Some(steps) = self.rules.get(&packet) {
            for &step in steps {
                if matches!(step, Step::Check) {
                    if data.is_empty() {
                        break;
                    }
                    continue;
                }
                let size = step.size()?;
                let (part, rest) = data.split_at(size.min(data.len()));
                data = rest;
                let spare = size - part.len();
                if spare >= HEADER {
                    let mut chunk = Vec::with_capacity(size);
                    chunk.extend_from_slice(part);
                    header(&mut chunk, WASTE, 0, spare - HEADER)?;
                    chunk.resize(size, 0);
                    emit(&chunk)?;
                } else if !part.is_empty() {
                    // A smaller gap can't hold even a zero-length waste frame.
                    emit(part)?;
                }
            }
        }
        if !data.is_empty() {
            emit(data)?;
        }
        Ok(())
    }
}
