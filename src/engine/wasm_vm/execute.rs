use super::*;
use std::ops::Range;

fn range(start: usize, size: usize, limit: usize) -> Option<Range<usize>> {
    let end = start.checked_add(size)?;
    (end <= limit).then_some(start..end)
}

fn reserve<T: Copy>(len: usize, initial: T) -> Option<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).ok()?;
    v.resize(len, initial);
    Some(v)
}

fn reserve_growth<T>(buffer: &mut Vec<T>, new: usize, limit: usize) -> bool {
    if new <= buffer.capacity() {
        return true;
    }
    let old = buffer.len();
    // Avoid copying the entire allocation on every small grow. If spare
    // capacity is unavailable, try allocating just what the guest requested.
    let capacity = old.saturating_mul(2).min(limit).max(new);
    buffer.try_reserve_exact(capacity - old).is_ok()
        || (capacity > new && buffer.try_reserve_exact(new - old).is_ok())
}

// Active segments are copied and immediately dropped. Passive segments borrow
// immutable module storage until this particular instance drops them.
fn initialize<'a, T: Copy>(
    segments: &'a [Segment<T>],
    destination: &mut [T],
    fuel: &mut u64,
    units: u64,
) -> Option<Vec<&'a [T]>> {
    let mut remaining = Vec::with_capacity(segments.len());
    for segment in segments {
        let mut values = segment.values.as_ref();
        if let Some(offset) = segment.offset {
            *fuel = fuel.checked_sub(values.len() as u64 / units)?;
            let dst = range(offset as usize, values.len(), destination.len())?;
            destination[dst].copy_from_slice(values);
            values = &[];
        }
        remaining.push(values);
    }
    Some(remaining)
}

struct Frame<'a> {
    function: &'a Function,
    base: usize,
    pc: usize,
    results: usize,
}

pub(crate) struct Instance<'a, H> {
    module: &'a Module,
    store: Store<H>,
    imports: Vec<&'a Import<H>>,
    pub(crate) memory: Vec<u8>,
    globals: Vec<u64>,
    table: Vec<u32>,
    elements: Vec<&'a [u32]>,
    segments: Vec<&'a [u8]>,
    stack: Vec<u64>,
    frame: Option<Frame<'a>>,
    callers: Vec<Frame<'a>>,
}

impl<'a, H> Instance<'a, H> {
    pub(crate) fn new(
        module: &'a Module,
        linker: &'a Linker<H>,
        mut store: Store<H>,
    ) -> Option<Self> {
        let mut imports = Vec::new();
        for (i, key) in module.imports.iter().enumerate() {
            let import = linker.0.get(key)?;
            let sig = module.signature(i)?;
            if import.params != *sig.params || import.results != *sig.results {
                return None;
            }
            imports.push(import);
        }
        let bytes = (module.memory.map_or(0, |l| l.min) as usize).checked_mul(PAGE)?;
        let elements = module.table.map_or(0, |l| l.min) as usize;
        if bytes > store.bytes || elements > store.elements {
            return None;
        }
        // Charge initialization before allocating. Otherwise repeated predicates
        // could allocate and zero entire memories for the price of a constant.
        let setup = bytes as u64 / 64
            + elements as u64 / 8
            + module.globals.len() as u64
            + module.data.len() as u64
            + module.elements.len() as u64;
        store.fuel = store.fuel.checked_sub(setup)?;
        let mut memory = reserve(bytes, 0u8)?;
        let mut table = reserve(elements, 0)?;
        let segments = initialize(&module.data, &mut memory, &mut store.fuel, 64)?;
        let elements = initialize(&module.elements, &mut table, &mut store.fuel, 8)?;
        let mut vm = Self {
            module,
            store,
            imports,
            memory,
            globals: module.globals.iter().map(|g| g.value).collect(),
            table,
            elements,
            segments,
            stack: Vec::new(),
            frame: None,
            callers: Vec::new(),
        };
        if let Some(start) = module.start {
            vm.run(start)?;
        }
        Some(vm)
    }

    pub(crate) fn fuel(&self) -> u64 {
        self.store.fuel
    }

    pub(crate) fn call(&mut self, name: &str, values: &[u64]) -> Option<u64> {
        let &(0, index) = self.module.exports.get(name)? else {
            return None;
        };
        let sig = self.module.signature(index)?;
        if self.frame.is_some()
            || sig.params.len() != values.len()
            || sig.results.len() != 1
            || values.len() > self.store.stack
        {
            return None;
        }
        self.stack.clear();
        self.stack.extend_from_slice(values);
        self.run(index)?;
        self.stack.pop()
    }

    fn enter(&mut self, index: usize) -> Option<()> {
        let sig = self.module.signature(index)?;
        let base = self.stack.len().checked_sub(sig.params.len())?;
        if let Some(import) = self.imports.get(index) {
            if base.checked_add(sig.results.len())? > self.store.stack {
                return None;
            }
            self.store.fuel = self
                .store
                .fuel
                .checked_sub(1 + sig.results.len() as u64 / 8)?;
            let mut inline = [0u64; 8];
            let mut allocated;
            let output = if let Some(slice) = inline.get_mut(..sig.results.len()) {
                slice
            } else {
                allocated = reserve(sig.results.len(), 0u64)?;
                &mut allocated
            };
            if !(import.call)(
                &mut self.store.state,
                &mut self.memory,
                &self.stack[base..],
                output,
            ) {
                return None;
            }
            self.stack.truncate(base);
            for (&v, &ty) in output.iter().zip(&sig.results) {
                self.stack.push(if matches!(ty, I32 | F32) {
                    v as u32 as u64
                } else {
                    v
                });
            }
            return Some(());
        }
        let function = self.module.code.get(index - self.imports.len())?;
        let end = base.checked_add(function.locals)?;
        let depth = self.callers.len() + usize::from(self.frame.is_some());
        if end > self.store.stack || depth >= self.store.frames {
            return None;
        }
        self.store.fuel = self
            .store
            .fuel
            .checked_sub(function.locals as u64 / 8 + 1)?;
        self.stack.resize(end, 0);
        if self.frame.is_some() {
            self.callers.try_reserve(1).ok()?;
        }
        let next = Frame {
            function,
            base,
            pc: 0,
            results: sig.results.len(),
        };
        if let Some(caller) = self.frame.replace(next) {
            self.callers.push(caller);
        }
        Some(())
    }

    fn grow(&mut self, pages: usize) -> Option<u64> {
        let old = self.memory.len() / PAGE;
        let max = self.module.memory?.max as usize;
        if pages > max - old {
            return Some(u32::MAX as u64);
        }
        let Some(new) = (old + pages).checked_mul(PAGE) else {
            return Some(u32::MAX as u64);
        };
        let fuel = self
            .store
            .fuel
            .checked_sub((new - self.memory.len()) as u64 / 64)?;
        let limit = max.saturating_mul(PAGE).min(self.store.bytes);
        if new > limit || !reserve_growth(&mut self.memory, new, limit) {
            return (!self.store.bounded).then_some(u32::MAX as u64);
        }
        self.store.fuel = fuel;
        self.memory.resize(new, 0);
        Some(old as u64)
    }

    fn grow_table(&mut self, count: usize, value: u32) -> Option<u64> {
        let old = self.table.len();
        let max = self.module.table?.max as usize;
        if count > max - old {
            return Some(u32::MAX.into());
        }
        let new = old + count;
        let fuel = self.store.fuel.checked_sub(count as u64 / 8)?;
        if new > self.store.elements {
            return None;
        }
        if !reserve_growth(&mut self.table, new, max.min(self.store.elements)) {
            return (!self.store.bounded).then_some(u32::MAX.into());
        }
        self.store.fuel = fuel;
        self.table.resize(new, value);
        Some(old as u64)
    }

    fn run(&mut self, index: usize) -> Option<()> {
        self.enter(index)?;
        while let Some(frame) = &mut self.frame {
            let function = frame.function;
            if self.stack.len() > self.store.stack {
                return None;
            }
            if frame.pc == function.body.len() {
                let from = frame.base + function.locals;
                let end = from.checked_add(frame.results)?;
                if end != self.stack.len() {
                    return None;
                }
                if from != frame.base {
                    self.store.fuel = self.store.fuel.checked_sub(frame.results as u64 / 8)?;
                    self.stack.copy_within(from..end, frame.base);
                }
                self.stack.truncate(frame.base + frame.results);
                self.frame = self.callers.pop();
                continue;
            }
            self.store.fuel = self.store.fuel.checked_sub(1)?;
            let Instruction { op, arg, extra } = *function.body.get(frame.pc)?;
            let arg = arg as usize;
            frame.pc += 1;
            let stack = &mut self.stack;
            match op {
                0 => return None,
                4 => {
                    if stack.pop()? == 0 {
                        frame.pc = arg;
                    }
                }
                5 => frame.pc = arg,
                12..=15 => {
                    if op == 13 && stack.pop()? == 0 {
                        continue;
                    }
                    let entry = if op == 14 {
                        (stack.pop()? as usize).min(extra as usize)
                    } else {
                        0
                    };
                    let branch = function.branches.get(arg + entry)?;
                    let height = frame.base + function.locals + branch.height as usize;
                    let from = stack.len().checked_sub(branch.keep as usize)?;
                    if from < height {
                        return None;
                    }
                    if from != height {
                        self.store.fuel = self.store.fuel.checked_sub(branch.keep as u64 / 8)?;
                        stack.copy_within(from.., height);
                        stack.truncate(height + branch.keep as usize);
                    }
                    frame.pc = branch.target as usize;
                }
                16 => self.enter(arg)?,
                17 => {
                    let entry = *self.table.get(stack.pop()? as usize)?;
                    let function = entry.checked_sub(1)? as usize;
                    let actual = self.module.functions.get(function)?.signature as usize;
                    if actual != arg {
                        let expected = self.module.types.get(arg)?;
                        self.store.fuel = self.store.fuel.checked_sub(
                            (expected.params.len() + expected.results.len()) as u64 / 8,
                        )?;
                        if self.module.types.get(actual)? != expected {
                            return None;
                        }
                    }
                    self.enter(function)?;
                }
                0x1a => {
                    stack.pop()?;
                }
                0x1b | 0x1c => {
                    let cond = stack.pop()?;
                    let b = stack.pop()?;
                    if cond == 0 {
                        *stack.last_mut()? = b;
                    }
                }
                0x20 => stack.push(*stack.get(frame.base + arg)?),
                0x21 => {
                    let value = stack.pop()?;
                    *stack.get_mut(frame.base + arg)? = value;
                }
                0x22 => {
                    let value = *stack.last()?;
                    *stack.get_mut(frame.base + arg)? = value;
                }
                0x23 => stack.push(*self.globals.get(arg)?),
                0x24 => *self.globals.get_mut(arg)? = stack.pop()?,
                0x25 => {
                    let slot = stack.last_mut()?;
                    *slot = u64::from(*self.table.get(*slot as usize)?);
                }
                0x26 => {
                    let value = stack.pop()? as u32;
                    *self.table.get_mut(stack.pop()? as usize)? = value;
                }
                0x28..=0x3e => {
                    let bytes = 1usize << validate::MEMORY[(op - 0x28) as usize].1;
                    let value = if op >= 0x36 { stack.pop()? } else { 0 };
                    let addr = (stack.pop()? as usize).checked_add(arg)?;
                    let mem = self.memory.get_mut(addr..)?.get_mut(..bytes)?;
                    if op >= 0x36 {
                        mem.copy_from_slice(&value.to_le_bytes()[..bytes]);
                    } else {
                        let mut raw = [0; 8];
                        raw[..bytes].copy_from_slice(mem);
                        let bits = u64::from_le_bytes(raw);
                        stack.push(match op {
                            0x2c => bits as i8 as u32 as u64,
                            0x2e => bits as i16 as u32 as u64,
                            0x30 => bits as i8 as u64,
                            0x32 => bits as i16 as u64,
                            0x34 => bits as i32 as u64,
                            _ => bits,
                        });
                    }
                }
                0x3f => stack.push((self.memory.len() / PAGE) as u64),
                0x40 => {
                    let pages = stack.pop()?;
                    let old = self.grow(pages as usize)?;
                    self.stack.push(old);
                }
                0x41 | 0x43 | 0xd0 | 0xd2 => stack.push(arg as u64),
                0x42 | 0x44 => stack.push(*self.module.constants.get(arg)?),
                0xd1 => {
                    let value = stack.last_mut()?;
                    *value = u64::from(*value == 0);
                }
                265 => *self.segments.get_mut(arg)? = &[],
                264 | 266 | 267 => {
                    let len = stack.pop()? as usize;
                    let src = stack.pop()? as usize;
                    let dst = range(stack.pop()? as usize, len, self.memory.len())?;
                    self.store.fuel = self.store.fuel.checked_sub(len as u64 / 64)?;
                    match op {
                        264 => {
                            let data = self.segments.get(arg)?;
                            self.memory[dst].copy_from_slice(&data[range(src, len, data.len())?]);
                        }
                        266 => {
                            let source = range(src, len, self.memory.len())?;
                            self.memory.copy_within(source, dst.start);
                        }
                        _ => self.memory[dst].fill(src as u8),
                    }
                }
                269 => *self.elements.get_mut(arg)? = &[],
                271 => {
                    let count = stack.pop()? as usize;
                    let value = stack.pop()? as u32;
                    let old = self.grow_table(count, value)?;
                    self.stack.push(old);
                }
                272 => stack.push(self.table.len() as u64),
                268 | 270 | 273 => {
                    let len = stack.pop()? as usize;
                    let src = stack.pop()? as usize;
                    let dst = range(stack.pop()? as usize, len, self.table.len())?;
                    self.store.fuel = self.store.fuel.checked_sub(len as u64 / 8)?;
                    match op {
                        268 => {
                            let data = self.elements.get(arg)?;
                            self.table[dst].copy_from_slice(&data[range(src, len, data.len())?]);
                        }
                        270 => {
                            let source = range(src, len, self.table.len())?;
                            self.table.copy_within(source, dst.start);
                        }
                        _ => self.table[dst].fill(src as u32),
                    }
                }
                _ => {
                    let b = if numeric::signature(op)?.2 {
                        stack.pop()?
                    } else {
                        0
                    };
                    let a = stack.last_mut()?;
                    *a = numeric::apply(op, *a, b)?;
                }
            }
        }
        Some(())
    }
}
