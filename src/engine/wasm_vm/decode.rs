//! Bounds-checked WebAssembly binary reader. Counts never reserve storage until
//! the corresponding bytes have been consumed and checked.
use super::*;

pub(super) struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (bytes, tail) = self.0.split_at_checked(count)?;
        self.0 = tail;
        Some(bytes)
    }

    pub fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    pub fn leb(&mut self, bits: u32, signed: bool) -> Option<u64> {
        let mut result = 0u64;
        for shift in (0..bits).step_by(7) {
            let byte = self.byte()?;
            let part = byte & 127;
            let remaining = bits - shift;
            if remaining < 7 {
                let high = part >> (remaining - u32::from(signed));
                if high != 0 && (!signed || high != 127 >> (remaining - 1)) {
                    return None;
                }
            }
            result |= u64::from(part) << shift;
            if byte < 128 {
                if signed && part & 64 != 0 && shift + 7 < 64 {
                    result |= u64::MAX << (shift + 7);
                }
                return Some(result);
            }
        }
        None
    }

    pub fn index(&mut self) -> Option<usize> {
        Some(self.leb(32, false)? as usize)
    }

    pub fn sized(&mut self) -> Option<Reader<'a>> {
        let size = self.index()?;
        Some(Reader(self.take(size)?))
    }

    fn name(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.sized()?.0).ok()
    }

    pub fn kind(&mut self) -> Option<u8> {
        let ty = self.byte()?;
        matches!(ty, F64..=I32 | FUNCREF).then_some(ty)
    }

    fn types(&mut self) -> Option<Box<[u8]>> {
        let bytes = self.sized()?.0;
        if bytes.len() > MAX_ITEMS || !bytes.iter().all(|&ty| matches!(ty, F64..=I32 | FUNCREF)) {
            return None;
        }
        Some(bytes.into())
    }

    fn limits(&mut self, bound: u32) -> Option<Limits> {
        let flags = self.byte()?;
        let min = self.index()? as u32;
        let max = match flags {
            0 => bound,
            1 => self.index()? as u32,
            _ => return None,
        };
        (min <= max && max <= bound).then_some(Limits { min, max })
    }

    pub fn constant(&mut self, kind: u8) -> Option<u64> {
        match kind {
            I32 => Some(self.leb(32, true)? as u32 as u64),
            I64 => self.leb(64, true),
            F32 => Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?) as u64),
            F64 => Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?)),
            _ => None,
        }
    }

    fn init(&mut self, kind: u8) -> Option<u64> {
        if self.byte()? != 0x41 + (I32 - kind) {
            return None;
        }
        let value = self.constant(kind)?;
        (self.byte()? == 11).then_some(value)
    }
}

impl Module {
    fn declare(&mut self, index: usize) -> Option<u32> {
        self.functions.get_mut(index)?.declared = true;
        Some(index as u32 + 1)
    }

    fn reference(&mut self, r: &mut Reader<'_>) -> Option<u32> {
        let value = match r.byte()? {
            0xd0 if r.byte()? == FUNCREF => 0,
            0xd2 => self.declare(r.index()?)?,
            _ => return None,
        };
        (r.byte()? == 11).then_some(value)
    }

    fn element(&mut self, r: &mut Reader<'_>) -> Option<()> {
        // Flags 0..3 encode function indices and 4..7 encode constant
        // expressions. Only active segments require a table at instantiation.
        let flags = r.index()?;
        if flags > 7 {
            return None;
        }
        let mode = flags & 3;
        let offset = if mode == 0 || mode == 2 {
            self.table?;
            if mode == 2 && r.index()? != 0 {
                return None;
            }
            Some(r.init(I32)? as u32)
        } else {
            None
        };
        let expressions = flags >= 4;
        if mode != 0 && r.byte()? != if expressions { FUNCREF } else { 0 } {
            return None;
        }
        let mut values = Vec::new();
        for _ in 0..r.index()? {
            let value = if expressions {
                self.reference(r)?
            } else {
                self.declare(r.index()?)?
            };
            // Declarative segments only make functions available to ref.func.
            if mode != 3 {
                values.push(value);
            }
        }
        self.elements.push(Segment {
            offset,
            values: values.into_boxed_slice(),
        });
        Some(())
    }

    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let mut input = Reader(bytes);
        if input.take(8)? != b"\0asm\x01\0\0\0" {
            return None;
        }
        let mut module = Self::default();
        let mut previous = 0;
        let mut work = bytes.len().saturating_mul(64).clamp(MAX_ITEMS, 64 << 20);
        while !input.0.is_empty() {
            let id = input.byte()?;
            let mut section = input.sized()?;
            let order = match id {
                0 => {
                    section.name()?;
                    continue;
                }
                1..=9 => id,
                12 => 10,
                10 | 11 => id + 1,
                _ => return None,
            };
            if order <= previous {
                return None;
            }
            previous = order;
            let n = section.index()?;
            match id {
                8 => {
                    let sig = module.signature(n)?;
                    if !sig.params.is_empty() || !sig.results.is_empty() {
                        return None;
                    }
                    module.start = Some(n);
                }
                _ if n > MAX_ITEMS => return None,
                12 => module.data_count = Some(n),
                _ => {
                    for _ in 0..n {
                        module.item(id, &mut section, &mut work)?;
                    }
                }
            }
            if !section.0.is_empty() {
                return None;
            }
        }
        if module.code.len() + module.imports.len() != module.functions.len()
            || module.data_count.is_some_and(|n| n != module.data.len())
        {
            return None;
        }
        Some(module)
    }

    fn item(&mut self, id: u8, r: &mut Reader<'_>, work: &mut usize) -> Option<()> {
        match id {
            1 => {
                if r.byte()? != 0x60 {
                    return None;
                }
                self.types.push(Signature {
                    params: r.types()?,
                    results: r.types()?,
                });
            }
            2 | 3 => {
                if self.functions.len() >= MAX_ITEMS {
                    return None;
                }
                if id == 2 {
                    self.imports.push((r.name()?.into(), r.name()?.into()));
                    if r.byte()? != 0 {
                        return None;
                    }
                }
                let ty = r.index()?;
                self.types.get(ty)?;
                self.functions.push(FunctionType {
                    signature: u16::try_from(ty).ok()?,
                    declared: false,
                });
            }
            4 if self.table.is_none() && r.byte()? == FUNCREF => {
                self.table = Some(r.limits(u32::MAX)?)
            }
            5 if self.memory.is_none() => self.memory = Some(r.limits(65536)?),
            6 => {
                let kind = r.kind()?;
                let mutable = match r.byte()? {
                    0 => false,
                    1 => true,
                    _ => return None,
                };
                let value = if kind == FUNCREF {
                    u64::from(self.reference(r)?)
                } else {
                    r.init(kind)?
                };
                self.globals.push(Global {
                    kind,
                    mutable,
                    value,
                });
            }
            7 => {
                let name = r.name()?;
                let kind = r.byte()?;
                let index = r.index()?;
                let count = match kind {
                    0 => {
                        self.declare(index)?;
                        self.functions.len()
                    }
                    1 => usize::from(self.table.is_some()),
                    2 => usize::from(self.memory.is_some()),
                    3 => self.globals.len(),
                    _ => return None,
                };
                if index >= count
                    || self
                        .exports
                        .insert(name.to_owned(), (kind, index))
                        .is_some()
                {
                    return None;
                }
            }
            9 => self.element(r)?,
            10 => {
                let body = validate::function(self, r.sized()?, work)?;
                self.code.push(body);
            }
            11 => {
                let offset = match r.index()? {
                    0 if self.memory.is_some() => Some(r.init(I32)? as u32),
                    1 => None,
                    2 if self.memory.is_some() && r.index()? == 0 => Some(r.init(I32)? as u32),
                    _ => return None,
                };
                self.data.push(Segment {
                    offset,
                    values: r.sized()?.0.into(),
                });
            }
            _ => return None,
        }
        Some(())
    }
}
