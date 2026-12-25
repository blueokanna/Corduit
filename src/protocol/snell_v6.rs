//! Snell v6 record shaping. A profile is shared by both directions of each
//! connection. The sequence number and chunk progress belong to each writer.

use crate::crypto::digest::Digest;
use crate::crypto::hash::Blake2b;
use crate::crypto::util::zeroize;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Default,
    Unshaped,
    UnsafeRaw,
}

impl Mode {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "" | "default" => Some(Self::Default),
            "unshaped" => Some(Self::Unshaped),
            "unsafe-raw" => Some(Self::UnsafeRaw),
            _ => None,
        }
    }
}

pub const MAX_PAYLOAD: usize = u16::MAX as usize;
const EXTRA_PADDING: usize = 730;
const MAX_PREFIX: usize = 128;
const GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;
const DOMAIN: u64 = 0xd6e8_feb8_6659_fd93;
const A: u64 = 0xe703_7ed1_a0b4_28db;
const A_OFFSET: u64 = 0x8f39_07f7_b2b8_0c35;
const B: u64 = 0x5899_65cc_7537_4cc3;
const B_OFFSET: u64 = 0x33a2_13ec_50ff_e2e9;
const HANDSHAKE: u32 = 0x7053;
const SALT_SHUFFLE: u32 = 0x51a7;

fn mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn fold(x: u64) -> u32 {
    (x ^ (x >> 32)) as u32
}

fn sample(namespace: u64, label: u64, a: u32, b: u32) -> u32 {
    fold(mix(namespace
        ^ label.wrapping_mul(GAMMA)
        ^ u64::from(a).wrapping_mul(A).wrapping_add(A_OFFSET)
        ^ u64::from(b).wrapping_mul(B).wrapping_add(B_OFFSET)))
}

fn choose(value: u32, lo: usize, hi: usize) -> usize {
    lo + value as usize % (hi - lo + 1)
}

#[derive(Clone, Copy)]
struct Namespaces {
    profile: u64,
    prefix: u64,
    motif: u64,
    salt: u64,
    mix: u64,
    chunk: u64,
    write: u64,
}

impl Namespaces {
    fn new(psk: &[u8]) -> Self {
        let mut hash = Blake2b::with_params(32, &[]).expect("BLAKE2b-256 digest length");
        hash.update(&[
            0x8d, 0x41, 0xa7, 0x13, 0x5c, 0xe2, 0x09, 0xbb, 0x70, 0x2f, 0xd6, 0x94, 0x33, 0x18,
            0xc0, 0x6e, 0x4a, 0x91, 0x25, 0xfd, 0xb8, 0x03, 0x77, 0xac,
        ]);
        hash.update(psk);
        let mut digest = hash.finalize();
        let mut words: [u64; 4] = core::array::from_fn(|i| {
            u64::from_le_bytes(digest[i * 8..][..8].try_into().expect("digest word"))
        });
        zeroize(&mut digest);
        let derive = |label: u64, seed: u64| {
            mix(label.wrapping_mul(DOMAIN)
                ^ seed.wrapping_add(0xa076_1d64_78bd_642f)
                ^ words[0]
                ^ words[1].wrapping_add(GAMMA)
                ^ words[2].rotate_left(17)
                ^ words[3].rotate_right(11))
        };
        let ns = Self {
            profile: derive(5, 0xb46c_2e7d_9a15_38f1),
            prefix: derive(0, 0x5d92_17c0_83e6_4ab9),
            motif: derive(2, 0xa71f_0c54_d839_6e2b),
            salt: derive(3, 0x3e8a_91b5_2740_f6cd),
            mix: derive(16, 0xc9f4_260b_7d1e_835a),
            chunk: derive(21, 0x62d0_b5e1_9c4a_783f),
            write: derive(28, 0x917b_3c48_e6a2_05d4),
        };
        words.fill(0);
        ns
    }

    fn namespace(self, label: u64) -> u64 {
        match label {
            0 | 1 | 14 | 15 | 33 | 34 => self.prefix,
            2 => self.motif,
            3 | 16..=20 => self.mix,
            21..=26 | 38 | 39 => self.chunk,
            28..=32 | 35..=37 => self.write,
            _ => self.profile,
        }
    }

    fn sample(self, label: u64, a: u32, b: u32) -> u32 {
        sample(self.namespace(label), label, a, b)
    }

    fn bytes(self, label: u64, seq: u32, dst: &mut [u8]) {
        let mut state = self.namespace(label)
            ^ u64::from(seq)
                .wrapping_mul(DOMAIN)
                .wrapping_add(0xb57d_e1f3_f82c_b33f)
            ^ label.wrapping_mul(0xa24b_aed4_963e_e407)
            ^ (dst.len() as u64)
                .wrapping_mul(0x1656_67b1_9e37_79f9)
                .wrapping_add(0x0d4c_d3e7_b14a_36d7);
        for chunk in dst.chunks_mut(8) {
            state = state.wrapping_add(GAMMA);
            chunk.copy_from_slice(&mix(state).to_le_bytes()[..chunk.len()]);
        }
    }
}

pub struct Profile {
    ns: Namespaces,
    salt_positions: [u8; 16],
    salt_mask: [u8; 16],
    salt_size: usize,
    prefix: (usize, usize),
    padding: (usize, usize),
    padded_first: u32,
    pad_every: u32,
    small_payload: usize,
    generator: usize,
    generator_param: [usize; 6],
    bit_percent: (usize, usize),
    mix_mode: u32,
    mix_rounds: u32,
    mix_stride: usize,
    mix_offset: usize,
    mix_block: usize,
    write_policy: u32,
    write_first: u32,
    write_jitter: usize,
    write_jitter_pct: usize,
    write_sizes: [usize; 8],
    first_write_sizes: [usize; 8],
    chunk_policy: u32,
    chunk_initial: usize,
    initial_limit: usize,
    chunk_max: usize,
    chunk_step: usize,
    chunk_jitter: usize,
    chunk_sizes: [usize; 8],
    idle_reset: u64,
}

impl Profile {
    pub fn new(psk: &[u8]) -> Self {
        let ns = Namespaces::new(psk);
        let pick = |label, domain, lo, hi| choose(ns.sample(label, 0, domain), lo, hi);
        let pad_min = pick(7, 0, 24, 160);
        let pad_max = (pad_min + pick(8, 0, 160, 960)).min(EXTRA_PADDING);
        let prefix_range = |domain, lo, hi| {
            let min = pick(14, domain, lo, hi);
            let max = (min + pick(15, domain, 16, 160)).min(MAX_PREFIX);
            (min, max)
        };
        let (min, max) = prefix_range(HANDSHAKE, 16, 96);
        let salt_size = 16 + pick(33, HANDSHAKE, min, max);
        let mut permutation: [u8; MAX_PREFIX + 16] = core::array::from_fn(|i| i as u8);
        let rounds = pick(17, SALT_SHUFFLE, 1, 4);
        for round in 0..rounds {
            let domain = u64::from(SALT_SHUFFLE) + round as u64;
            for i in 0..salt_size {
                let raw = fold(mix(ns.salt
                    ^ 0xdaa6_6d2c_7ddf_743f
                    ^ (i as u64).wrapping_mul(B).wrapping_add(B_OFFSET)
                    ^ domain.wrapping_mul(A).wrapping_add(A_OFFSET)));
                permutation.swap(i, choose(raw, i, salt_size - 1));
            }
        }
        let salt_stride = pick(18, SALT_SHUFFLE, 17, 251) as u8;
        let chunk_initial = pick(22, 0, 512, 1460);
        let chunk_max = pick(23, 0, 8192, 16383);
        Self {
            ns,
            salt_size,
            salt_positions: permutation[..16].try_into().expect("salt positions"),
            salt_mask: core::array::from_fn(|i| {
                (i as u8).wrapping_mul(salt_stride)
                    ^ sample(ns.salt, 2, SALT_SHUFFLE, i as u32) as u8
            }),
            prefix: prefix_range(0, 8, 80),
            padding: (pad_min, pad_max),
            padded_first: pick(9, 0, 2, 8) as u32,
            pad_every: pick(10, 0, 2, 11) as u32,
            small_payload: pick(11, 0, 96, 768),
            generator: pick(6, 0, 0, 3),
            generator_param: {
                let ranges = [(24, 128), (16, 96), (16, 96), (0, 9), (1, 8), (7, 23)];
                core::array::from_fn(|i| pick(6, i as u32 + 1, ranges[i].0, ranges[i].1))
            },
            bit_percent: (pick(12, 0, 24, 41), pick(13, 0, 58, 76)),
            mix_mode: ns.sample(16, 0, 0) % 3,
            mix_rounds: pick(17, 0, 1, 3) as u32,
            mix_stride: pick(18, 0, 2, 13),
            mix_offset: pick(19, 0, 0, 15),
            mix_block: pick(20, 0, 8, 64),
            write_policy: ns.sample(28, 0, 0) % 3,
            write_first: pick(29, 0, 4, 8) as u32,
            write_jitter: pick(32, 0, 8, 96),
            write_jitter_pct: pick(28, 0x504c, 8, 48),
            write_sizes: core::array::from_fn(|i| pick(30, i as u32, 320, 1460)),
            first_write_sizes: core::array::from_fn(|i| pick(31, i as u32, 360, 1460)),
            chunk_policy: ns.sample(21, 0, 0) % 3,
            chunk_initial,
            initial_limit: pick(22, 0xf17c, 256, 768).min(chunk_initial),
            chunk_max,
            chunk_step: pick(24, 0, 1024, 4096).min(2920),
            chunk_jitter: pick(25, 0, 16, 192).min(182),
            chunk_sizes: core::array::from_fn(|i| pick(26, i as u32, 4096, chunk_max)),
            idle_reset: pick(27, 0, 12, 90) as u64,
        }
    }

    pub fn salt_size(&self) -> usize {
        self.salt_size
    }

    pub fn extract_salt(&self, block: &[u8]) -> Option<[u8; 16]> {
        (block.len() == self.salt_size).then(|| {
            core::array::from_fn(|i| block[self.salt_positions[i] as usize] ^ self.salt_mask[i])
        })
    }

    pub fn write_salt(&self, salt: &[u8; 16], block: &mut [u8]) -> bool {
        if block.len() != self.salt_size {
            return false;
        }
        self.fill_padding(u32::MAX, block);
        for (i, &pos) in self.salt_positions.iter().enumerate() {
            block[pos as usize] = salt[i] ^ self.salt_mask[i];
        }
        true
    }

    pub fn prefix_len(&self, seq: u32) -> usize {
        choose(self.ns.sample(33, seq, 0), self.prefix.0, self.prefix.1)
    }

    pub fn padding_len(&self, seq: u32, payload: u16, first: bool) -> usize {
        let payload = usize::from(payload);
        let prefix = self.prefix_len(seq);
        let salt_block = if first { self.salt_size } else { 0 };
        let (min, max) = self.padding;
        let mut padding = 0;
        if seq < self.padded_first
            || (1..=self.small_payload).contains(&payload)
            || seq.is_multiple_of(self.pad_every)
        {
            padding = choose(self.ns.sample(34, seq, payload as u32), min, max);
        }
        let overhead = salt_block + prefix + 23 + padding + payload + 16 * usize::from(payload > 0);
        if overhead < 1460 {
            padding += self
                .write_target(seq, overhead)
                .saturating_sub(overhead)
                .min(EXTRA_PADDING);
        }
        if first {
            let threshold = ((payload + if payload == 0 { 39 } else { 55 }) * 25).div_ceil(75);
            padding = padding.max(
                threshold
                    .max(192)
                    .saturating_sub(salt_block - 16 + prefix)
                    .min(max + EXTRA_PADDING),
            );
        }
        padding
    }

    fn write_target(&self, seq: u32, size: usize) -> usize {
        let draw = |label, value| self.ns.sample(label, seq, value as u32);
        let mut target = if seq < self.write_first {
            self.first_write_sizes[seq as usize]
        } else {
            self.write_sizes[draw(35, size) as usize % 8]
        };
        if self.write_policy == 2 {
            target = (target + draw(36, 0) as usize % (2 * self.write_jitter + 1))
                .saturating_sub(self.write_jitter)
                .max(1);
        }
        let spread = (size * self.write_jitter_pct / 100).min(EXTRA_PADDING);
        if draw(35, spread) & 1 == 0 {
            target += spread;
        } else if target > spread / 2 {
            target -= spread / 2;
        }
        while target < size {
            let next = self.write_sizes[draw(37, target) as usize % 8];
            target = if next > target {
                next
            } else {
                target + self.padding.1
            };
        }
        target
    }

    pub fn fill_padding(&self, seq: u32, dst: &mut [u8]) {
        const MASKS: [[u8; 16]; 7] = [
            [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128],
            [3, 5, 9, 17, 33, 65, 129, 6, 10, 18, 34, 66, 130, 12, 20, 36],
            [
                7, 11, 19, 35, 67, 131, 13, 21, 37, 69, 133, 25, 41, 73, 137, 49,
            ],
            [
                15, 23, 39, 71, 135, 27, 51, 99, 195, 29, 57, 113, 225, 60, 120, 240,
            ],
            [
                248, 244, 236, 220, 188, 124, 242, 230, 206, 158, 62, 241, 227, 199, 143, 31,
            ],
            [
                252, 250, 246, 238, 222, 190, 126, 249, 245, 237, 221, 189, 125, 243, 235, 219,
            ],
            [
                254, 253, 251, 247, 239, 223, 191, 127, 254, 253, 251, 247, 239, 223, 191, 127,
            ],
        ];
        self.ns.bytes(0, seq, dst);
        let [g1, g2, g3, g4, g5, g6] = self.generator_param;
        match self.generator {
            0 => {
                let bits = choose(
                    self.ns.sample(1, seq, 0),
                    self.bit_percent.0,
                    self.bit_percent.1,
                );
                let row = ((bits * 8 + 50) / 100).clamp(1, 7) - 1;
                for (i, byte) in dst.iter_mut().enumerate() {
                    let mixed = byte.wrapping_add(i as u8);
                    let mask = MASKS[row][usize::from((mixed ^ *byte) & 15)];
                    *byte = mask.rotate_left(u32::from((mixed ^ (*byte >> 4)) & 7));
                }
            }
            1 => {
                for (i, byte) in dst.iter_mut().enumerate() {
                    let bucket = usize::from(*byte) % (g1 + g2 + g3);
                    *byte = if bucket < g1 {
                        32 + byte.wrapping_add(i as u8) % 95
                    } else if bucket < g1 + g2 {
                        128 + (*byte ^ i as u8) % 64
                    } else {
                        192 + byte.wrapping_add((i * 7) as u8) % 64
                    };
                }
            }
            2 => {
                for (i, byte) in dst.iter_mut().enumerate() {
                    let high = (usize::from(*byte) + ((i & 3) << 4) + 48) & 240;
                    let low = (usize::from(*byte & 15) + g4 + (i & 1)) % 10;
                    *byte = (high | low) as u8;
                }
            }
            _ => {
                let mut motif = [0; 32];
                self.ns.bytes(2, seq, &mut motif);
                for (i, byte) in dst.iter_mut().enumerate() {
                    let offset = i % g6;
                    if offset < g6 - 3 {
                        *byte = ((g5 + 3) * i) as u8 ^ motif[i % (g5 * 4)];
                    } else if offset < g6 - 1 {
                        *byte = 0x30 | (*byte % 10);
                    }
                }
            }
        }
    }

    pub fn mix_payload(&self, seq: u32, pad: &mut [u8], payload: &mut [u8]) {
        let len = pad.len().min(payload.len());
        for round in 0..self.mix_rounds {
            if self.mix_mode == 1 {
                let block = self.mix_block;
                let offset = (round as usize % 2) * block;
                if offset < len {
                    for (index, (pad, payload)) in pad[offset..len]
                        .chunks_exact_mut(block)
                        .zip(payload[offset..len].chunks_exact_mut(block))
                        .enumerate()
                    {
                        if index % 2 == 0 {
                            pad.swap_with_slice(payload);
                        }
                    }
                }
            } else {
                let stride = self.mix_stride + (round % 3) as usize;
                let offset = if self.mix_mode == 0 {
                    self.mix_offset % stride
                } else {
                    ((u64::from(self.ns.sample(3, seq, round)) + self.mix_offset as u64)
                        % stride as u64) as usize
                };
                for i in (offset..len).step_by(stride) {
                    core::mem::swap(&mut pad[i], &mut payload[i]);
                }
            }
        }
    }
}

#[derive(Default)]
pub struct Chunks {
    next: usize,
    last_write: u64,
}

impl Chunks {
    pub fn payload_limit(&mut self, profile: &Profile, seq: u32, now: u64) -> usize {
        if self.next == 0 || now.saturating_sub(self.last_write) > profile.idle_reset {
            self.next = profile.chunk_initial;
        }
        let limit = match profile.chunk_policy {
            1 => profile.chunk_sizes[profile.ns.sample(38, seq, self.next as u32) as usize % 8],
            2 => {
                let jitter = profile.chunk_jitter;
                self.next
                    + (profile.ns.sample(39, seq, self.next as u32) as usize % (2 * jitter + 1))
                    - jitter
            }
            _ => self.next,
        }
        .clamp(64, profile.chunk_max);
        self.next = (self.next + profile.chunk_step).min(profile.chunk_max);
        self.last_write = now;
        if seq == 0 {
            limit.min(profile.initial_limit)
        } else {
            limit
        }
    }
}
