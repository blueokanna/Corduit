//! Type validation and branch resolution. No block nesting or guest function
//! causes recursion in the decoder. Label signatures borrow the type section.
use super::{decode::Reader, *};

struct Block<'a> {
    kind: u8,
    height: usize,
    input: &'a [u8],
    output: &'a [u8],
    start: usize,
    exits: Vec<usize>,
    dead: bool,
}

impl Block<'_> {
    fn label(&self) -> &[u8] {
        if self.kind == 3 {
            self.input
        } else {
            self.output
        }
    }
}

struct Types<'a> {
    blocks: Vec<Block<'a>>,
    stack: Vec<u8>,
    branches: Vec<Branch>,
}

impl Types<'_> {
    fn pop(&mut self, expected: u8) -> Option<u8> {
        let block = self.blocks.last()?;
        if self.stack.len() == block.height {
            return block.dead.then_some(expected);
        }
        let ty = self.stack.pop()?;
        (ty == expected || expected == 0 || ty == 0).then_some(ty)
    }

    fn consume(&mut self, values: &[u8]) -> Option<()> {
        for &ty in values.iter().rev() {
            self.pop(ty)?;
        }
        Some(())
    }

    fn unreachable(&mut self) -> Option<()> {
        let block = self.blocks.last_mut()?;
        self.stack.truncate(block.height);
        block.dead = true;
        Some(())
    }

    fn branch(&mut self, depth: usize, check: Option<usize>, work: &mut usize) -> Option<usize> {
        let index = self.blocks.len().checked_sub(depth.checked_add(1)?)?;
        let target = self.blocks.get(index)?;
        let keep = target.label().len();
        *work = work.checked_sub(keep)?;
        if let Some(other) = check
            && target.label() != self.blocks.get(other)?.label()
        {
            return None;
        }
        let current = self.blocks.last()?;
        let available = &self.stack[current.height..];
        if !current.dead && available.len() < keep {
            return None;
        }
        if available
            .iter()
            .rev()
            .zip(target.label().iter().rev())
            .any(|(&v, &ty)| v != 0 && v != ty)
        {
            return None;
        }
        let target = &mut self.blocks[index];
        if target.kind != 3 {
            target.exits.push(self.branches.len());
        }
        self.branches.push(Branch {
            target: u32::try_from(target.start).ok()?,
            height: u32::try_from(target.height).ok()?,
            keep: u32::try_from(keep).ok()?,
        });
        Some(index)
    }
}

fn block_type<'a>(r: &mut Reader<'_>, types: &'a [Signature]) -> Option<(&'a [u8], &'a [u8])> {
    match *r.0.first()? {
        0x40 => {
            r.byte()?;
            Some((&[], &[]))
        }
        F64..=I32 | FUNCREF => {
            let result = match r.byte()? {
                I32 => &[I32],
                I64 => &[I64],
                F32 => &[F32],
                FUNCREF => &[FUNCREF],
                _ => &[F64],
            };
            Some((&[], result))
        }
        _ => {
            let ty = types.get(usize::try_from(r.leb(33, true)?).ok()?)?;
            Some((&ty.params, &ty.results))
        }
    }
}

/// Value type and log2 of the maximum alignment, indexed from i32.load.
pub(super) const MEMORY: [(u8, u8); 23] = [
    (I32, 2),
    (I64, 3),
    (F32, 2),
    (F64, 3),
    (I32, 0),
    (I32, 0),
    (I32, 1),
    (I32, 1),
    (I64, 0),
    (I64, 0),
    (I64, 1),
    (I64, 1),
    (I64, 2),
    (I64, 2),
    (I32, 2),
    (I64, 3),
    (F32, 2),
    (F64, 3),
    (I32, 0),
    (I32, 1),
    (I64, 0),
    (I64, 1),
    (I64, 2),
];

pub(super) fn function(
    module: &mut Module,
    mut r: Reader<'_>,
    work: &mut usize,
) -> Option<Function> {
    let function = module
        .functions
        .get(module.code.len() + module.imports.len())?;
    let sig = module.types.get(function.signature as usize)?;
    *work = work.checked_sub(sig.params.len() + sig.results.len())?;
    let mut locals = sig.params.to_vec();
    for _ in 0..r.index()? {
        let count = r.index()?;
        let ty = r.kind()?;
        let len = locals.len().checked_add(count)?;
        if len > MAX_ITEMS {
            return None;
        }
        *work = work.checked_sub(count)?;
        locals.resize(len, ty);
    }
    let mut types = Types {
        stack: Vec::new(),
        branches: Vec::new(),
        blocks: vec![Block {
            kind: 0,
            height: 0,
            input: &[],
            output: &sig.results,
            start: 0,
            exits: Vec::new(),
            dead: false,
        }],
    };
    let mut body: Vec<Instruction> = Vec::new();
    while !types.blocks.is_empty() {
        // Block boundaries may contribute a full result tuple without
        // emitting a runtime instruction.
        if types.stack.len() > MAX_VALUES {
            return None;
        }
        let mut op = u16::from(r.byte()?);
        if op == 0xfc {
            op = 256 + u16::try_from(r.index()?).ok()?.min(255);
        }
        let mut arg = 0usize;
        let mut extra = 0;
        match op {
            0 => types.unreachable()?,
            1 => continue,
            2..=4 => {
                if types.blocks.len() >= MAX_NESTING {
                    return None;
                }
                let (input, output) = block_type(&mut r, &module.types)?;
                *work = work.checked_sub(input.len() + output.len())?;
                if op == 4 {
                    types.pop(I32)?;
                }
                types.consume(input)?;
                types.blocks.push(Block {
                    kind: op as u8,
                    height: types.stack.len(),
                    input,
                    output,
                    start: body.len(),
                    exits: Vec::new(),
                    dead: false,
                });
                types.stack.extend_from_slice(input);
                if op != 4 {
                    continue;
                }
            }
            5 | 11 => {
                let output = types.blocks.last()?.output;
                types.consume(output)?;
                let mut block = types.blocks.pop()?;
                if types.stack.len() != block.height {
                    return None;
                }
                if op == 5 {
                    if block.kind != 4 {
                        return None;
                    }
                    body[block.start].arg = u32::try_from(body.len() + 1).ok()?;
                    block.kind = 5;
                    block.dead = false;
                    block.start = body.len();
                    types.stack.extend_from_slice(block.input);
                    types.blocks.push(block);
                } else {
                    if block.kind == 4 && block.input != block.output {
                        return None;
                    }
                    if matches!(block.kind, 4 | 5) {
                        body[block.start].arg = u32::try_from(body.len()).ok()?;
                    }
                    for i in block.exits {
                        types.branches[i].target = u32::try_from(body.len()).ok()?;
                    }
                    types.stack.extend_from_slice(output);
                    continue;
                }
            }
            12..=15 => {
                if matches!(op, 13 | 14) {
                    types.pop(I32)?;
                }
                arg = types.branches.len();
                if op == 14 {
                    extra = u16::try_from(r.index()?).ok()?;
                }
                let mut first = None;
                for _ in 0..=extra {
                    let depth = if op == 15 {
                        types.blocks.len() - 1
                    } else {
                        r.index()?
                    };
                    first = Some(types.branch(depth, first, work)?);
                }
                if op == 13 {
                    // Even in unreachable code the fall-through path gets
                    // the label's concrete types, not polymorphic operands.
                    let label = types.blocks.get(first?)?.label();
                    let floor = types.blocks.last()?.height;
                    types
                        .stack
                        .truncate(floor.max(types.stack.len().saturating_sub(label.len())));
                    types.stack.extend_from_slice(label);
                } else {
                    types.unreachable()?;
                }
            }
            16 | 17 => {
                arg = r.index()?;
                let callee = if op == 17 {
                    if r.index()? != 0 || module.table.is_none() {
                        return None;
                    }
                    types.pop(I32)?;
                    module.types.get(arg)?
                } else {
                    module
                        .types
                        .get(module.functions.get(arg)?.signature as usize)?
                };
                *work = work.checked_sub(callee.params.len() + callee.results.len())?;
                types.consume(&callee.params)?;
                types.stack.extend_from_slice(&callee.results);
            }
            0x1a => {
                types.pop(0)?;
            }
            0x1b => {
                types.pop(I32)?;
                let right = types.pop(0)?;
                let left = types.pop(right)?;
                let ty = left.max(right);
                if ty == FUNCREF {
                    return None;
                }
                types.stack.push(ty);
            }
            0x1c => {
                if r.index()? != 1 {
                    return None;
                }
                let ty = r.kind()?;
                types.pop(I32)?;
                types.consume(&[ty, ty])?;
                types.stack.push(ty);
            }
            0x20..=0x24 => {
                arg = r.index()?;
                let kind = if op < 0x23 {
                    *locals.get(arg)?
                } else {
                    let global = module.globals.get(arg)?;
                    if op == 0x24 && !global.mutable {
                        return None;
                    }
                    global.kind
                };
                if matches!(op, 0x21 | 0x22 | 0x24) {
                    types.pop(kind)?;
                }
                if matches!(op, 0x20 | 0x22 | 0x23) {
                    types.stack.push(kind);
                }
            }
            0x25 | 0x26 => {
                module.table?;
                if r.index()? != 0 {
                    return None;
                }
                if op == 0x25 {
                    types.pop(I32)?;
                    types.stack.push(FUNCREF);
                } else {
                    types.consume(&[I32, FUNCREF])?;
                }
            }
            0x28..=0x3e => {
                module.memory?;
                let (kind, align) = MEMORY[(op - 0x28) as usize];
                if r.index()? > align as usize {
                    return None;
                }
                arg = r.index()?;
                if op >= 0x36 {
                    types.pop(kind)?;
                }
                types.pop(I32)?;
                if op < 0x36 {
                    types.stack.push(kind);
                }
            }
            0x3f | 0x40 => {
                module.memory?;
                if r.byte()? != 0 {
                    return None;
                }
                if op == 0x40 {
                    types.pop(I32)?;
                }
                types.stack.push(I32);
            }
            0x41..=0x44 => {
                let kind = I32 - (op as u8 - 0x41);
                let bits = r.constant(kind)?;
                if kind == I32 || kind == F32 {
                    arg = bits as usize;
                } else {
                    arg = module.constants.len();
                    module.constants.push(bits);
                }
                types.stack.push(kind);
            }
            0xd0 => {
                if r.byte()? != FUNCREF {
                    return None;
                }
                types.stack.push(FUNCREF);
            }
            0xd1 => {
                types.pop(FUNCREF)?;
                types.stack.push(I32);
            }
            0xd2 => {
                let index = r.index()?;
                if !module.functions.get(index)?.declared {
                    return None;
                }
                arg = index + 1;
                types.stack.push(FUNCREF);
            }
            264..=267 => {
                if op <= 265 {
                    arg = r.index()?;
                    if arg >= module.data_count? {
                        return None;
                    }
                }
                if op != 265 {
                    module.memory?;
                    if r.byte()? != 0 || (op == 266 && r.byte()? != 0) {
                        return None;
                    }
                    types.consume(&[I32; 3])?;
                }
            }
            268..=273 => {
                if op == 268 || op == 269 {
                    arg = r.index()?;
                    module.elements.get(arg)?;
                }
                if op != 269 {
                    module.table?;
                    if r.index()? != 0 || (op == 270 && r.index()? != 0) {
                        return None;
                    }
                }
                match op {
                    268 | 270 => types.consume(&[I32; 3])?,
                    271 => {
                        types.consume(&[FUNCREF, I32])?;
                        types.stack.push(I32);
                    }
                    272 => types.stack.push(I32),
                    273 => types.consume(&[I32, FUNCREF, I32])?,
                    _ => (), // elem.drop
                }
            }
            _ => {
                let (input, result, binary) = numeric::signature(op)?;
                types.pop(input)?;
                if binary {
                    types.pop(input)?;
                }
                types.stack.push(result);
            }
        }
        if body.len() >= 2_097_152 {
            return None;
        }
        body.push(Instruction {
            op,
            extra,
            arg: u32::try_from(arg).ok()?,
        });
    }
    if !r.0.is_empty() {
        return None;
    }
    Some(Function {
        locals: locals.len(),
        body: body.into_boxed_slice(),
        branches: types.branches.into_boxed_slice(),
    })
}
