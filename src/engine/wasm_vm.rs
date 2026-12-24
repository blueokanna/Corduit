//! Portable wasm32 execution. Decode and type-check once. Calls use an explicit
//! frame stack, so guest recursion never consumes the native thread stack.
mod decode;
mod execute;
mod numeric;
#[cfg(test)]
mod tests;
mod validate;

pub(crate) use execute::Instance;
use std::collections::HashMap;

pub(crate) const I32: u8 = 0x7f;
pub(crate) const I64: u8 = 0x7e;
const F32: u8 = 0x7d;
const F64: u8 = 0x7c;
const FUNCREF: u8 = 0x70;
const PAGE: usize = 65536;
pub(super) const MAX_MODULE: usize = 4 * 1024 * 1024;
// Bound decoder metadata independently of linear memory. A tiny empty
// function, type, import or segment can expand into several heap objects.
const MAX_ITEMS: usize = 65_536;
const MAX_NESTING: usize = 4096;
const MAX_VALUES: usize = 131_072;

#[derive(Debug, PartialEq, Eq)]
struct Signature {
    params: Box<[u8]>,
    results: Box<[u8]>,
}

#[derive(Debug, Clone, Copy)]
struct Limits {
    min: u32,
    max: u32,
}

#[derive(Debug)]
struct Global {
    kind: u8,
    mutable: bool,
    value: u64,
}

#[derive(Debug)]
struct Segment<T> {
    offset: Option<u32>,
    values: Box<[T]>,
}

// A table entry is zero for null or the function index plus one. This also
// makes zero-initialized locals valid null references on every target.
#[derive(Debug)]
struct FunctionType {
    signature: u16,
    declared: bool,
}

#[derive(Debug)]
struct Function {
    locals: usize,
    body: Box<[Instruction]>,
    branches: Box<[Branch]>,
}

#[derive(Debug, Clone, Copy)]
struct Instruction {
    op: u16,
    extra: u16,
    arg: u32,
}

#[derive(Debug, Clone, Copy)]
struct Branch {
    target: u32,
    height: u32,
    keep: u32,
}

#[derive(Debug, Default)]
pub(crate) struct Module {
    types: Vec<Signature>,
    imports: Vec<(String, String)>,
    functions: Vec<FunctionType>,
    code: Vec<Function>,
    globals: Vec<Global>,
    memory: Option<Limits>,
    table: Option<Limits>,
    elements: Vec<Segment<u32>>,
    data: Vec<Segment<u8>>,
    data_count: Option<usize>,
    exports: HashMap<String, (u8, usize)>,
    start: Option<usize>,
    constants: Vec<u64>,
}

impl Module {
    fn signature(&self, i: usize) -> Option<&Signature> {
        self.types.get(self.functions.get(i)?.signature as usize)
    }

    pub(crate) fn self_contained(&self) -> bool {
        self.imports.is_empty()
    }

    pub(crate) fn exports_memory(&self) -> bool {
        self.exports.get("memory") == Some(&(2, 0))
    }

    pub(crate) fn exports_func(&self, name: &str, params: &[u8], result: u8) -> bool {
        matches!(self.exports.get(name), Some(&(0, i)) if self.signature(i).is_some_and(|sig| &*sig.params == params && *sig.results == [result]))
    }
}

/// An explicitly configured trusted import. Numeric arguments and results are
/// WebAssembly bit patterns. The memory borrow lasts for this call only.
type Callback<H> = dyn Fn(&mut H, &mut [u8], &[u64], &mut [u64]) -> bool;

struct Import<H> {
    params: Vec<u8>,
    results: Vec<u8>,
    call: Box<Callback<H>>,
}

/// Scalar values accepted by a trusted host function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ValueType {
    I32 = I32,
    I64 = I64,
    F32 = F32,
    F64 = F64,
}

/// The import namespace is private to one invocation of `apply_trusted`.
pub struct Linker<H>(HashMap<(String, String), Import<H>>);

impl<H> Linker<H> {
    pub(crate) fn new() -> Self {
        Self(HashMap::new())
    }

    pub(super) fn insert(
        &mut self,
        namespace: &str,
        name: &str,
        params: &[ValueType],
        results: &[ValueType],
        call: impl Fn(&mut H, &mut [u8], &[u64], &mut [u64]) -> bool + 'static,
    ) -> bool {
        let std::collections::hash_map::Entry::Vacant(slot) =
            self.0.entry((namespace.to_owned(), name.to_owned()))
        else {
            return false;
        };
        slot.insert(Import {
            params: params.iter().map(|t| *t as u8).collect(),
            results: results.iter().map(|t| *t as u8).collect(),
            call: Box::new(call),
        });
        true
    }
}

/// Execution state belongs to one invocation, even for a shared module.
pub struct Store<H> {
    state: H,
    pub(super) fuel: u64,
    bytes: usize,
    elements: usize,
    stack: usize,
    frames: usize,
    bounded: bool,
}

impl<H> Store<H> {
    pub(crate) fn new(state: H) -> Self {
        Self {
            state,
            fuel: u64::MAX,
            bytes: usize::MAX,
            elements: usize::MAX,
            stack: usize::MAX,
            frames: usize::MAX,
            bounded: false,
        }
    }
    pub fn data(&self) -> &H {
        &self.state
    }
    pub fn data_mut(&mut self) -> &mut H {
        &mut self.state
    }
    pub fn set_limits(&mut self, bytes: usize, elements: usize, fuel: u64) {
        self.bytes = bytes;
        self.elements = elements;
        self.fuel = fuel;
        self.stack = MAX_VALUES;
        self.frames = 4096;
        self.bounded = true;
    }
}
