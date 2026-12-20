//! In-process WebAssembly v1 predicates. Only non-trapping i32 instructions
//! and forward branches are admitted. All control-flow paths are checked at
//! load time, including branches that a constant condition would skip.

use super::{Error, MatchContext, Network, Result};
use std::net::IpAddr;

const PARAMS: usize = 14;
const LOCALS: usize = PARAMS + 32;
const STACK: usize = 64;
const MAX_DEPTH: usize = 16;
const MAX_INSTRUCTIONS: usize = 1024;
const MAX_MODULE_BYTES: usize = 4096;
const I32: u8 = 0x7f;

/// Bounds the worst-case cost even for nested, repeated predicates.
pub(super) struct Budget {
    instructions: usize,
    modules: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            instructions: 16384,
            modules: 64,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Op {
    Push(u32),
    Get(u8),
    Set(u8),
    Tee(u8),
    Drop,
    Select,
    Unary(u8),
    Binary(u8),
    IfFalse(u16),
    // Indexed exits follow this opcode, with the default exit last.
    BrTable(u16),
    Branch {
        end: u16,
        base: u8,
        value: bool,
        conditional: bool,
    },
}

// Offsets are into the compiled instruction array. Each branch table entry
// consumes an additional instruction slot, including its default target.
const _: () = assert!(MAX_INSTRUCTIONS < u16::MAX as usize && STACK <= u8::MAX as usize);
const _: () = assert!(size_of::<Op>() <= 8);

struct Frame {
    base: usize,
    value: bool,
    if_false: Option<usize>,
    exits: Vec<usize>,
    unreachable: bool,
}

impl Frame {
    fn new(base: usize, value: bool, if_false: Option<usize>) -> Self {
        Self {
            base,
            value,
            if_false,
            exits: Vec::new(),
            unreachable: false,
        }
    }

    fn pop(&self, depth: usize, count: usize) -> Result<usize> {
        // WebAssembly's polymorphic stack applies only to this frame after
        // an unconditional exit. Concrete values still count at its end.
        if depth < self.base + count {
            if !self.unreachable {
                return Err(invalid("operand stack underflow"));
            }
            return Ok(self.base);
        }
        Ok(depth - count)
    }

    fn branch(&mut self, ops: &mut Vec<Op>, conditional: bool) {
        self.exits.push(ops.len());
        ops.push(Op::Branch {
            end: 0,
            base: self.base as u8,
            value: self.value,
            conditional,
        });
    }

    fn finish(self, ops: &mut [Op]) -> Result<usize> {
        let target = ops.len() as u16;
        if let Some(branch) = self.if_false {
            if self.value {
                return Err(invalid("result-producing if requires else"));
            }
            ops[branch] = Op::IfFalse(target);
        }
        for index in self.exits {
            let Op::Branch { end, .. } = &mut ops[index] else {
                unreachable!("branch recorded by the compiler")
            };
            *end = target;
        }
        Ok(self.base + usize::from(self.value))
    }
}

#[derive(Debug)]
pub(super) struct Program(Box<[Op]>);

fn invalid(message: &str) -> Error {
    Error::config(format!("Invalid WASM route predicate: {message}"))
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let (bytes, rest) = self
            .0
            .split_at_checked(count)
            .ok_or_else(|| invalid("truncated module"))?;
        self.0 = rest;
        Ok(bytes)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    // WebAssembly permits padded LEB128. The unused bits of the final
    // byte must still be a valid zero or sign extension of the low 32 bits.
    fn integer(&mut self, signed: bool) -> Result<u32> {
        let mut value = 0u32;
        for shift in [0, 7, 14, 21, 28] {
            let byte = self.byte()?;
            if shift == 28
                && (if signed {
                    !matches!(byte, 0..=7 | 0x78..=0x7f)
                } else {
                    byte > 15
                })
            {
                return Err(invalid("LEB128 integer overflow"));
            }
            value |= u32::from(byte & 0x7f) << shift;
            if byte < 128 {
                if signed && shift < 28 && byte & 0x40 != 0 {
                    value |= u32::MAX << (shift + 7);
                }
                return Ok(value);
            }
        }
        Err(invalid("unterminated integer"))
    }

    fn index(&mut self) -> Result<usize> {
        Ok(self.integer(false)? as usize)
    }

    fn sized(&mut self) -> Result<Reader<'a>> {
        let size = self.index()?;
        Ok(Reader(self.take(size)?))
    }

    fn end(&self) -> Result<()> {
        if !self.0.is_empty() {
            return Err(invalid("unexpected trailing bytes"));
        }
        Ok(())
    }
}

impl Program {
    pub(super) fn compile(hex: &str, budget: &mut Budget) -> Result<Self> {
        if hex.len() > MAX_MODULE_BYTES * 2 || budget.modules == 0 {
            return Err(invalid("module size or count exceeded"));
        }
        let bytes = crate::crypto::codec::hex_decode(hex.as_bytes())
            .map_err(|_| invalid("expected hexadecimal module"))?;
        let mut input = Reader(&bytes);
        if input.take(8)? != b"\0asm\x01\0\0\0" {
            return Err(invalid("expected WebAssembly v1"));
        }
        let mut required = [1, 3, 7, 10].into_iter();
        let mut program = None;
        while !input.0.is_empty() {
            let id = input.byte()?;
            let mut section = input.sized()?;
            if id == 0 {
                std::str::from_utf8(section.sized()?.0)
                    .map_err(|_| invalid("custom section name"))?;
                continue;
            }
            if required.next() != Some(id) || section.index()? != 1 {
                return Err(invalid(
                    "expected one type, function, export and body in order",
                ));
            }
            match id {
                1 if section.byte()? == 0x60
                    && section.index()? == PARAMS
                    && section.take(PARAMS)? == [I32; PARAMS]
                    && section.index()? == 1
                    && section.byte()? == I32 => {}
                3 if section.index()? == 0 => {}
                7 if section.sized()?.0 == b"matches"
                    && section.byte()? == 0
                    && section.index()? == 0 => {}
                10 => program = Some(Self::body(section.sized()?, budget)?),
                _ => return Err(invalid("expected exported matches(i32 × 14) -> i32")),
            }
            section.end()?;
        }
        program.ok_or_else(|| invalid("missing function body"))
    }

    fn body(mut body: Reader<'_>, budget: &mut Budget) -> Result<Self> {
        let mut locals = PARAMS;
        for _ in 0..body.index()? {
            let count = body.index()?;
            if count > LOCALS - locals || body.byte()? != I32 {
                return Err(invalid("invalid locals"));
            }
            locals += count;
        }
        let mut ops = Vec::new();
        let mut remaining = budget.instructions.min(MAX_INSTRUCTIONS);
        let initial = remaining;
        let mut depth = 0usize;
        // Label zero is the innermost frame. The implicit function label
        // accepts one result and is also the target of every return.
        let mut blocks = vec![Frame::new(0, true, None)];
        loop {
            remaining = remaining
                .checked_sub(1)
                .ok_or_else(|| invalid("instruction budget exceeded"))?;
            let code = body.byte()?;
            let (consumed, produced) = match code {
                0x01 => continue,
                0x02 => (0, 0),
                0x04 | 0x1a | 0x21 => (1, 0),
                0x05 | 0x0b => {
                    let mut frame = blocks.pop().expect("open function");
                    if frame.pop(depth, usize::from(frame.value))? != frame.base {
                        return Err(invalid("invalid branch stack"));
                    }
                    if code == 0x05 {
                        let branch = frame
                            .if_false
                            .take()
                            .ok_or_else(|| invalid("unexpected else"))?;
                        frame.branch(&mut ops, false);
                        ops[branch] = Op::IfFalse(ops.len() as u16);
                        depth = frame.base;
                        frame.unreachable = false;
                        blocks.push(frame);
                    } else {
                        depth = frame.finish(&mut ops)?;
                        if blocks.is_empty() {
                            break;
                        }
                        if depth > STACK {
                            return Err(invalid("operand stack overflow"));
                        }
                    }
                    continue;
                }
                0x0e => {
                    let count = body.index()?;
                    // Test before adding one so u32::MAX also fails on 32-bit targets.
                    if count >= remaining {
                        return Err(invalid("branch table exceeds instruction budget"));
                    }
                    remaining -= count + 1;
                    let current = blocks.len() - 1;
                    let mut result = None;
                    ops.push(Op::BrTable(count as u16));
                    for _ in 0..=count {
                        let target = current
                            .checked_sub(body.index()?)
                            .ok_or_else(|| invalid("unknown label"))?;
                        let value = blocks[target].value;
                        if result.replace(value).is_some_and(|prev| prev != value) {
                            return Err(invalid("inconsistent branch table result types"));
                        }
                        blocks[target].branch(&mut ops, false);
                    }
                    let frame = &mut blocks[current];
                    frame.pop(depth, 1 + usize::from(result.expect("default exit")))?;
                    depth = frame.base;
                    frame.unreachable = true;
                    continue;
                }
                0x0c | 0x0d | 0x0f => {
                    let current = blocks.len() - 1;
                    let target = if code == 0x0f {
                        0
                    } else {
                        current
                            .checked_sub(body.index()?)
                            .ok_or_else(|| invalid("unknown label"))?
                    };
                    let conditional = code == 0x0d;
                    let results = usize::from(blocks[target].value);
                    let base = blocks[current].pop(depth, results + usize::from(conditional))?;
                    blocks[target].branch(&mut ops, conditional);
                    if conditional {
                        depth = base + results;
                        if depth > STACK {
                            return Err(invalid("operand stack overflow"));
                        }
                    } else {
                        depth = blocks[current].base;
                        blocks[current].unreachable = true;
                    }
                    continue;
                }
                0x1b => (3, 1),
                0x20 | 0x41 => (0, 1),
                0x22 | 0x45 | 0x67..=0x69 | 0xc0 | 0xc1 => (1, 1),
                0x46..=0x4f | 0x6a..=0x6c | 0x71..=0x78 => (2, 1),
                _ => return Err(invalid(&format!("unsupported opcode 0x{code:02x}"))),
            };
            depth = blocks.last().expect("open function").pop(depth, consumed)? + produced;
            if depth > STACK {
                return Err(invalid("operand stack overflow"));
            }
            let op = match code {
                0x02 | 0x04 => {
                    let value = match body.byte()? {
                        I32 => true,
                        0x40 => false,
                        _ => return Err(invalid("expected i32 or empty block type")),
                    };
                    if blocks.len() > MAX_DEPTH {
                        return Err(invalid("block nesting exceeded"));
                    }
                    blocks.push(Frame::new(
                        depth,
                        value,
                        (code == 0x04).then_some(ops.len()),
                    ));
                    if code == 0x02 {
                        continue;
                    }
                    Op::IfFalse(0)
                }
                0x1a => Op::Drop,
                0x1b => Op::Select,
                0x20..=0x22 => {
                    let i = body.index()?;
                    if i >= locals {
                        return Err(invalid("unknown local"));
                    }
                    match code {
                        0x20 => Op::Get(i as u8),
                        0x21 => Op::Set(i as u8),
                        _ => Op::Tee(i as u8),
                    }
                }
                0x41 => Op::Push(body.integer(true)?),
                _ if consumed == 1 => Op::Unary(code),
                _ => Op::Binary(code),
            };
            ops.push(op);
        }
        body.end()?;
        budget.modules -= 1;
        budget.instructions -= initial - remaining;
        Ok(Self(ops.into_boxed_slice()))
    }

    pub(super) fn matches(&self, context: &MatchContext<'_>) -> bool {
        let mut locals = [0; LOCALS];
        locals[0] = match context.network {
            Network::Tcp => 6,
            Network::Udp => 17,
        };
        locals[1] = context.dst_port.unwrap_or_default().into();
        locals[2] = context.src_port.unwrap_or_default().into();
        locals[3] = context.inbound.port.unwrap_or_default().into();
        for (i, addr) in [context.dst_ip, context.src_ip].into_iter().enumerate() {
            let base = 6 + 4 * i;
            match addr {
                None => (),
                Some(IpAddr::V4(ip)) => {
                    locals[4 + i] = 4;
                    locals[base] = u32::from(ip);
                }
                Some(IpAddr::V6(ip)) => {
                    locals[4 + i] = 6;
                    for (j, word) in ip.octets().as_chunks::<4>().0.iter().enumerate() {
                        locals[base + j] = u32::from_be_bytes(*word);
                    }
                }
            }
        }
        self.run(locals) != 0
    }

    fn run(&self, mut locals: [u32; LOCALS]) -> u32 {
        let mut stack = [0u32; STACK];
        let (mut sp, mut pc) = (0usize, 0usize);
        while let Some(&op) = self.0.get(pc) {
            pc += 1;
            match op {
                Op::Push(value) => {
                    stack[sp] = value;
                    sp += 1;
                }
                Op::Get(i) => {
                    stack[sp] = locals[i as usize];
                    sp += 1;
                }
                Op::Set(i) => {
                    sp -= 1;
                    locals[i as usize] = stack[sp];
                }
                Op::Tee(i) => locals[i as usize] = stack[sp - 1],
                Op::Drop => sp -= 1,
                Op::Select => {
                    sp -= 2;
                    if stack[sp + 1] == 0 {
                        stack[sp - 1] = stack[sp];
                    }
                }
                Op::IfFalse(end) => {
                    sp -= 1;
                    if stack[sp] == 0 {
                        pc = end as usize;
                    }
                }
                Op::BrTable(count) => {
                    sp -= 1;
                    pc += stack[sp].min(u32::from(count)) as usize;
                }
                Op::Branch {
                    end,
                    base,
                    value,
                    conditional,
                } => {
                    if conditional {
                        sp -= 1;
                        if stack[sp] == 0 {
                            continue;
                        }
                    }
                    if value {
                        stack[base as usize] = stack[sp - 1];
                    }
                    sp = base as usize + usize::from(value);
                    pc = end as usize;
                }
                Op::Unary(code) => {
                    let a = stack[sp - 1];
                    stack[sp - 1] = match code {
                        0x45 => (a == 0) as u32,
                        0x67 => a.leading_zeros(),
                        0x68 => a.trailing_zeros(),
                        0x69 => a.count_ones(),
                        0xc0 => a as i8 as u32,
                        0xc1 => a as i16 as u32,
                        _ => unreachable!("validated unary operation"),
                    };
                }
                Op::Binary(code) => {
                    sp -= 1;
                    let (a, b) = (stack[sp - 1], stack[sp]);
                    stack[sp - 1] = match code {
                        0x46 => (a == b) as u32,
                        0x47 => (a != b) as u32,
                        0x48 => ((a as i32) < b as i32) as u32,
                        0x49 => (a < b) as u32,
                        0x4a => (a as i32 > b as i32) as u32,
                        0x4b => (a > b) as u32,
                        0x4c => (a as i32 <= b as i32) as u32,
                        0x4d => (a <= b) as u32,
                        0x4e => (a as i32 >= b as i32) as u32,
                        0x4f => (a >= b) as u32,
                        0x6a => a.wrapping_add(b),
                        0x6b => a.wrapping_sub(b),
                        0x6c => a.wrapping_mul(b),
                        0x71 => a & b,
                        0x72 => a | b,
                        0x73 => a ^ b,
                        0x74 => a.wrapping_shl(b),
                        0x75 => (a as i32).wrapping_shr(b) as u32,
                        0x76 => a.wrapping_shr(b),
                        0x77 => a.rotate_left(b),
                        0x78 => a.rotate_right(b),
                        _ => unreachable!("validated binary operation"),
                    };
                }
            }
        }
        stack[0]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(code: &[u8]) -> Result<Program> {
        Program::body(Reader(code), &mut Budget::default())
    }

    #[test]
    fn signed_leb_and_i32_wrap_with_wasm_semantics() {
        for (hex, result) in [
            ("417f41016a", 0),
            ("418080808078417f75", u32::MAX),
            ("41ffffffff0741016a", 1 << 31),
            ("417f412176", i32::MAX as u32),
            ("417f410048", 1),
            ("417f410049", 0),
            ("417f69", 32),
            ("4103410541001b", 5),
            ("41034105417f1b", 3),
        ] {
            let code = crate::crypto::codec::hex_decode(format!("00{hex}0b").as_bytes()).unwrap();
            assert_eq!(body(&code).unwrap().run([0; LOCALS]), result, "{hex}");
        }
    }

    #[test]
    fn both_paths_are_validated_and_locals_do_not_persist() {
        let code = crate::crypto::codec::hex_decode(b"01017f2000047f4109220e05200e0b0b").unwrap();
        let program = body(&code).unwrap();
        let mut locals = [0; LOCALS];
        locals[0] = 1;
        assert_eq!(program.run(locals), 9);
        assert_eq!(program.run([0; LOCALS]), 0);
        for hex in [
            "004101047f4105051a0b0b",
            "004101047f41050b0b",
            "004101044005050b41000b",
            "004101410104401a0b0b",
            "00200e0b",
            "002080808080100b",
            "0041ffffffff0f0b",
            "00418080808080000b",
            "00410041010b",
            "0041010b00",
            "0003400b0b",
            "0010000b",
            "0041002802000b",
            "00410041006e0b",
            "000b",
            "01017e41000b",
            "01217f41000b",
        ] {
            assert!(
                body(&crate::crypto::codec::hex_decode(hex.as_bytes()).unwrap()).is_err(),
                "{hex}"
            );
        }
    }

    #[test]
    fn forward_exits_restore_the_label_height_and_keep_only_its_result() {
        // Values for parameter 0 = 0, 1, 2. The conditional branch keeps its
        // result operand on fallthrough and discards unrelated temporaries on exit.
        for (hex, outputs) in [
            ("00412a0f0b", [42, 42, 42]),
            ("00410b410c0c000b", [12, 12, 12]),
            ("00410720000d0041036a0b", [10, 7, 7]),
            ("004102027f4110410320000d001a0b6a0b", [18, 5, 5]),
            ("00027f0240410920000d011a0b41070b0b", [7, 9, 9]),
            ("00024020000d0041090f0b410b0b", [9, 11, 11]),
            ("002000047f41010f0541020b0b", [2, 1, 1]),
            ("00027f410820000d001a41090c001a0b0b", [9, 8, 8]),
            ("002000047f410520004101460d001a41060541070b0b", [7, 5, 6]),
        ] {
            let program = body(&crate::crypto::codec::hex_decode(hex.as_bytes()).unwrap()).unwrap();
            for (input, result) in outputs.into_iter().enumerate() {
                let mut locals = [0; LOCALS];
                locals[0] = input as u32;
                assert_eq!(program.run(locals), result, "{hex} {input}");
            }
        }
    }

    #[test]
    fn tables_select_an_exit_including_the_default_and_restore_its_stack() {
        for (hex, outputs) in [
            // A value carried to a nested block, its parent or the function.
            (
                "00027f027f410720000e020001020b41016a0b41026a0b",
                [10, 9, 7, 7],
            ),
            // The first two labels may coincide. The default exits both blocks.
            ("000240024020000e020000010b41050f0b41060b", [5, 5, 6, 6]),
            // Only the default, discarding an extra operand below the result.
            ("00410b410c20000e00000b", [12; 4]),
            // Preserve an operand below the block's base on an inner exit.
            ("004103027f4104410520000e0100010b6a0b", [8, 5, 5, 5]),
        ] {
            let program = body(&crate::crypto::codec::hex_decode(hex.as_bytes()).unwrap()).unwrap();
            for (input, expected) in [0, 1, 2, u32::MAX].into_iter().zip(outputs) {
                let mut locals = [0; LOCALS];
                locals[0] = input;
                assert_eq!(program.run(locals), expected, "{hex} {input}");
            }
        }
    }

    #[test]
    fn tables_validate_all_labels_and_charge_each_target_before_allocating() {
        for hex in [
            "0041010e00000b",                 // missing result
            "0002400e00000b41010b",           // missing selector
            "00410141000e020001000b",         // invalid non-default label
            "00410141000e0100010b",           // invalid default
            "000240410141000e0100010b41010b", // incompatible labels
            "0041010f0e0101000b",             // invalid label after return
            "00410141000effffffff0f000b",     // maximum vector length
            "00410141000e0100",               // truncated default
        ] {
            assert!(
                body(&crate::crypto::codec::hex_decode(hex.as_bytes()).unwrap()).is_err(),
                "{hex}"
            );
        }
        let code = [0, 0x41, 1, 0x41, 0, 0x0e, 2, 0, 0, 0, 0x0b];
        let mut budget = Budget {
            instructions: 6,
            modules: 2,
        };
        assert!(Program::body(Reader(&code), &mut budget).is_err());
        assert_eq!((budget.instructions, budget.modules), (6, 2));
        budget.instructions = 7;
        Program::body(Reader(&code), &mut budget).unwrap();
        assert_eq!((budget.instructions, budget.modules), (0, 1));
    }

    #[test]
    fn invalid_forward_exits_and_forbidden_dead_code_are_rejected() {
        for hex in [
            "000f0b",                 // missing function result
            "0041010c010b",           // invalid relative label
            "0041010d000b",           // missing conditional result
            "00410102400f0b0b",       // crosses the frame's stack floor
            "00027f0c000b0b",         // no block result
            "000240050b41010b",       // else without if
            "0041010f410241030b",     // extra concrete operands after return
            "0041010f10000b",         // unreachable call
            "0041010f03400b0b",       // unreachable loop
            "0041010f0cffffffff0f0b", // even dead labels must be valid
            "0041010f02401a0b0b",     // nested frame starts with a fresh stack
        ] {
            assert!(
                body(&crate::crypto::codec::hex_decode(hex.as_bytes()).unwrap()).is_err(),
                "{hex}"
            );
        }
        let mut code = vec![0];
        code.extend([0x02, 0x40].repeat(MAX_DEPTH + 1));
        code.extend([0x0b; MAX_DEPTH + 1]);
        code.extend([0x41, 1, 0x0b]);
        assert!(body(&code).is_err());
    }

    #[test]
    fn module_and_execution_bounds_cover_every_branch() {
        let mut code = vec![0];
        code.extend([0x41, 0].repeat(STACK + 1));
        code.extend([0x1a; STACK]);
        code.push(0x0b);
        assert!(body(&code).is_err());
        let mut nested = vec![0];
        nested.extend([0x41, 1, 4, 0x40].repeat(MAX_DEPTH + 1));
        nested.extend([0x0b; MAX_DEPTH + 1]);
        nested.extend([0x41, 1, 0x0b]);
        assert!(body(&nested).is_err());
        let mut budget = Budget::default();
        let mut full = vec![0];
        full.extend([1; MAX_INSTRUCTIONS - 2]);
        full.extend([0x41, 1, 0x0b]);
        for _ in 0..16 {
            Program::body(Reader(&full), &mut budget).unwrap();
        }
        assert!(Program::body(Reader(&[0, 0x41, 1, 0x0b]), &mut budget).is_err());
        full.insert(1, 1);
        assert!(body(&full).is_err());
    }

    #[test]
    fn ipv4_ipv6_and_absent_metadata_have_distinct_inputs() {
        use crate::engine::config::Mode;
        let ctx = MatchContext {
            mode: Mode::Rule,
            domain: None,
            dst_ip: Some("2001:db8::1".parse().unwrap()),
            resolved: &[],
            dst_port: Some(53),
            src_port: Some(50984),
            src_ip: Some("192.0.2.1".parse().unwrap()),
            network: Network::Udp,
            process_name: None,
            process_path: None,
            inbound: Default::default(),
        };
        for (i, expected) in [
            17, 53, 50984, 0, 6, 4, 0x20010db8, 0, 0, 1, 0xc0000201, 0, 0, 0,
        ]
        .into_iter()
        .enumerate()
        {
            let p = Program(
                vec![Op::Get(i as u8), Op::Push(expected), Op::Binary(0x46)].into_boxed_slice(),
            );
            assert!(p.matches(&ctx), "{i}");
        }
    }
}
