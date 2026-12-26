//! FIPS 203 Algorithms 7–9, 11, 12 and 13. Only the encapsulation key
//! is needed for an age recipient. The identity retains the original seed.
use crate::crypto::{
    hash::{Sha3, Sha3_512},
    util::zeroize,
};

const Q: u32 = 3329;
type Poly = [u32; 256];

const fn roots() -> [u32; 128] {
    let mut table = [0; 128];
    let mut power = 1;
    let mut i = 0u8;
    while i < 128 {
        table[(i.reverse_bits() >> 1) as usize] = power;
        power = power * 17 % Q;
        i += 1;
    }
    table
}
const ROOTS: [u32; 128] = roots();

// SampleNTT consumes a continuous SHAKE128 stream. Only public matrix
// coefficients participate in rejection sampling.
fn matrix(rho: &[u8], row: u8, col: u8, out: &mut Poly) {
    let mut seed = [0; 34];
    seed[..32].copy_from_slice(rho);
    seed[32..].copy_from_slice(&[col, row]);
    let mut xof = Sha3::shake128(&seed);
    let mut block = [0; 168];
    let mut index = 0;
    loop {
        xof.squeeze128(&mut block);
        for &[a, b, c] in block.as_chunks::<3>().0 {
            let bits = u32::from_le_bytes([a, b, c, 0]);
            for v in [bits & 4095, bits >> 12] {
                if v < Q {
                    out[index] = v;
                    index += 1;
                    if index == 256 {
                        return;
                    }
                }
            }
        }
    }
}

fn noise(sigma: &[u8], number: u8, p: &mut Poly) {
    let mut input = [0; 33];
    input[..32].copy_from_slice(sigma);
    input[32] = number;
    let mut stream = [0; 128];
    Sha3::shake256(&input, &mut stream);
    zeroize(&mut input);
    for (i, v) in p.iter_mut().enumerate() {
        let bits = u32::from(stream[i / 2] >> (4 * (i % 2)));
        *v = (Q + (bits & 1) + ((bits >> 1) & 1) - ((bits >> 2) & 1) - ((bits >> 3) & 1)) % Q;
    }
    zeroize(&mut stream);
    let mut root = 1;
    for len in [128, 64, 32, 16, 8, 4, 2] {
        for chunk in p.chunks_exact_mut(2 * len) {
            let z = ROOTS[root];
            root += 1;
            for i in 0..len {
                let t = chunk[i + len] * z % Q;
                chunk[i + len] = (chunk[i] + Q - t) % Q;
                chunk[i] = (chunk[i] + t) % Q;
            }
        }
    }
}

pub(super) fn public(d: &[u8], out: &mut [u8]) {
    let mut input = [0; 33];
    input[..32].copy_from_slice(d);
    input[32] = 3;
    let mut expanded = Sha3_512::digest(&input);
    zeroize(&mut input);
    let (rho, sigma) = expanded.split_at(32);
    let mut secret = [[0; 256]; 3];
    for (i, s) in secret.iter_mut().enumerate() {
        noise(sigma, i as u8, s);
    }
    let mut a = [0; 256];
    let mut t = [0; 256];
    for row in 0..3 {
        noise(sigma, 3 + row as u8, &mut t);
        for (col, s) in secret.iter().enumerate() {
            matrix(rho, row as u8, col as u8, &mut a);
            for i in (0..256).step_by(2) {
                let root = ROOTS[64 + i / 4];
                let gamma = if i & 2 == 0 { root } else { Q - root };
                t[i] = (t[i] + a[i] * s[i] + (a[i + 1] * s[i + 1] % Q) * gamma) % Q;
                t[i + 1] = (t[i + 1] + a[i] * s[i + 1] + a[i + 1] * s[i]) % Q;
            }
        }
        let encoded = &mut out[row * 384..(row + 1) * 384];
        for (pair, bytes) in t
            .as_chunks::<2>()
            .0
            .iter()
            .zip(encoded.as_chunks_mut::<3>().0)
        {
            bytes.copy_from_slice(&(pair[0] | (pair[1] << 12)).to_le_bytes()[..3]);
        }
    }
    out[1152..].copy_from_slice(rho);
    secret.as_flattened_mut().fill(0);
    core::hint::black_box(&secret);
    zeroize(&mut expanded);
}
