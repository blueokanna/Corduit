//! Tsubasa §5.5 repair symbols over GF(256).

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

pub(super) fn add_scaled(out: &mut [u8], input: &[u8], scale: u8) {
    if scale != 0 {
        for (out, &input) in out.iter_mut().zip(input) {
            *out ^= multiply(input, scale);
        }
    }
}

pub(super) fn coefficients<const N: usize>(seed: u32) -> [u8; N] {
    let mut state = (u64::from(seed) << 1) | 1;
    std::array::from_fn(|_| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state as u8).max(1)
    })
}

pub(super) struct Row<const N: usize, S> {
    pub coefficients: [u8; N],
    pub symbol: S,
}

impl<const N: usize, S: AsRef<[u8]> + AsMut<[u8]>> Row<N, S> {
    pub(super) fn insert(mut self, rows: &mut [Option<Self>]) -> bool {
        for (i, slot) in rows.iter_mut().enumerate() {
            let scale = self.coefficients[i];
            if scale == 0 {
                continue;
            }
            if let Some(old) = slot {
                add_scaled(&mut self.coefficients[i..], &old.coefficients[i..], scale);
                add_scaled(self.symbol.as_mut(), old.symbol.as_ref(), scale);
                continue;
            }
            let inverse = GF.1[255 - GF.0[usize::from(scale)]];
            for value in self.coefficients[i..]
                .iter_mut()
                .chain(self.symbol.as_mut())
            {
                *value = multiply(*value, inverse);
            }
            *slot = Some(self);
            return true;
        }
        false
    }
}
