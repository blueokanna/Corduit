//! Scalar WebAssembly arithmetic. The low 32 bits hold i32 and f32 values.
use super::{F32, F64, I32, I64};

pub(super) fn signature(op: u16) -> Option<(u8, u8, bool)> {
    Some(match op {
        0x45..=0x4f => (I32, I32, op != 0x45),
        0x50..=0x5a => (I64, I32, op != 0x50),
        0x5b..=0x60 => (F32, I32, true),
        0x61..=0x66 => (F64, I32, true),
        0x67..=0x78 => (I32, I32, op >= 0x6a),
        0x79..=0x8a => (I64, I64, op >= 0x7c),
        0x8b..=0x98 => (F32, F32, op >= 0x92),
        0x99..=0xa6 => (F64, F64, op >= 0xa0),
        0xa7 => (I64, I32, false),
        0xa8 | 0xa9 | 0xbc | 256 | 257 => (F32, I32, false),
        0xaa | 0xab | 258 | 259 => (F64, I32, false),
        0xac | 0xad => (I32, I64, false),
        0xae | 0xaf | 260 | 261 => (F32, I64, false),
        0xb0 | 0xb1 | 0xbd | 262 | 263 => (F64, I64, false),
        0xb2 | 0xb3 | 0xbe => (I32, F32, false),
        0xb4 | 0xb5 => (I64, F32, false),
        0xb6 => (F64, F32, false),
        0xb7 | 0xb8 => (I32, F64, false),
        0xb9 | 0xba | 0xbf => (I64, F64, false),
        0xbb => (F32, F64, false),
        0xc0 | 0xc1 => (I32, I32, false),
        0xc2..=0xc4 => (I64, I64, false),
        _ => return None,
    })
}

macro_rules! integer {
    ($op:expr, $a:expr, $b:expr, $u:ty, $s:ty) => {{
        let (a, b) = ($a as $u, $b as $u);
        let (x, y) = (a as $s, b as $s);
        match $op {
            0 => a.leading_zeros() as u64,
            1 => a.trailing_zeros() as u64,
            2 => a.count_ones() as u64,
            3 => a.wrapping_add(b) as u64,
            4 => a.wrapping_sub(b) as u64,
            5 => a.wrapping_mul(b) as u64,
            6 => x.checked_div(y)? as $u as u64,
            7 => a.checked_div(b)? as u64,
            8 if y != 0 => x.wrapping_rem(y) as $u as u64,
            9 => a.checked_rem(b)? as u64,
            10 => (a & b) as u64,
            11 => (a | b) as u64,
            12 => (a ^ b) as u64,
            13 => a.wrapping_shl(b as u32) as u64,
            14 => x.wrapping_shr(b as u32) as $u as u64,
            15 => a.wrapping_shr(b as u32) as u64,
            16 => a.rotate_left(b as u32) as u64,
            17 => a.rotate_right(b as u32) as u64,
            _ => return None,
        }
    }};
}

macro_rules! float {
    ($op:expr, $a:expr, $b:expr, $f:ty) => {{
        let a = <$f>::from_bits($a as _);
        let b = <$f>::from_bits($b as _);
        let value = match $op {
            0 => a.abs(),
            1 => -a,
            2 => a.ceil(),
            3 => a.floor(),
            4 => a.trunc(),
            5 => a.round_ties_even(),
            6 => a.sqrt(),
            7 => a + b,
            8 => a - b,
            9 => a * b,
            10 => a / b,
            11 | 12 if a.is_nan() || b.is_nan() => <$f>::NAN,
            11 if a == b => <$f>::from_bits(a.to_bits() | b.to_bits()),
            12 if a == b => <$f>::from_bits(a.to_bits() & b.to_bits()),
            11 => a.min(b),
            12 => a.max(b),
            13 => a.copysign(b),
            _ => return None,
        };
        value.to_bits() as u64
    }};
}

fn truncate(op: u16, raw: u64) -> Option<u64> {
    let mode = match op {
        0xa8..=0xab => op - 0xa8,
        0xae..=0xb1 => op - 0xae + 4,
        _ => op - 256,
    };
    let x = if mode & 2 == 0 {
        f32::from_bits(raw as u32) as f64
    } else {
        f64::from_bits(raw)
    }
    .trunc();
    let signed = mode & 1 == 0;
    let wide = mode & 4 != 0;
    if op < 256 {
        let bound = if wide {
            18446744073709551616.0
        } else {
            4294967296.0
        };
        let range = if signed {
            -bound / 2.0..bound / 2.0
        } else {
            0.0..bound
        };
        if !range.contains(&x) {
            return None;
        }
    }
    Some(match (wide, signed) {
        (false, true) => x as i32 as u32 as u64,
        (false, false) => x as u32 as u64,
        (true, true) => x as i64 as u64,
        (true, false) => x as u64,
    })
}

pub(super) fn apply(op: u16, a: u64, b: u64) -> Option<u64> {
    Some(match op {
        0x45..=0x5a => {
            let (base, x, y) = if op < 0x50 {
                (0x45, a as i32 as i64, b as i32 as i64)
            } else {
                (0x50, a as i64, b as i64)
            };
            u64::from(match op - base {
                0 => a == 0,
                1 => a == b,
                2 => a != b,
                3 => x < y,
                4 => a < b,
                5 => x > y,
                6 => a > b,
                7 => x <= y,
                8 => a <= b,
                9 => x >= y,
                _ => a >= b,
            })
        }
        0x5b..=0x66 => {
            let convert = |x| {
                if op < 0x61 {
                    f32::from_bits(x as u32) as f64
                } else {
                    f64::from_bits(x)
                }
            };
            let (x, y) = (convert(a), convert(b));
            u64::from(match (op - 0x5b) % 6 {
                0 => x == y,
                1 => x != y,
                2 => x < y,
                3 => x > y,
                4 => x <= y,
                _ => x >= y,
            })
        }
        0x67..=0x78 => integer!(op - 0x67, a, b, u32, i32),
        0x79..=0x8a => integer!(op - 0x79, a, b, u64, i64),
        0x8b..=0x98 => float!(op - 0x8b, a, b, f32),
        0x99..=0xa6 => float!(op - 0x99, a, b, f64),
        0xa7 => a as u32 as u64,
        0xa8..=0xab | 0xae..=0xb1 | 256..=263 => truncate(op, a)?,
        0xac => a as i32 as u64,
        0xad | 0xbc..=0xbf => a,
        0xb2 => (a as i32 as f32).to_bits() as u64,
        0xb3 => (a as u32 as f32).to_bits() as u64,
        0xb4 => (a as i64 as f32).to_bits() as u64,
        0xb5 => (a as f32).to_bits() as u64,
        0xb6 => (f64::from_bits(a) as f32).to_bits() as u64,
        0xb7 => (a as i32 as f64).to_bits(),
        0xb8 => (a as u32 as f64).to_bits(),
        0xb9 => (a as i64 as f64).to_bits(),
        0xba => (a as f64).to_bits(),
        0xbb => (f32::from_bits(a as u32) as f64).to_bits(),
        0xc0 => a as i8 as u32 as u64,
        0xc1 => a as i16 as u32 as u64,
        0xc2 => a as i8 as u64,
        0xc3 => a as i16 as u64,
        0xc4 => a as i32 as u64,
        _ => return None,
    })
}
