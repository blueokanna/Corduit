//! WebAssembly routing predicates. There is no ambient I/O or cross-flow state.
mod inline;

use super::error::{Error, Result};
use super::wasm_vm::{I32, Instance, Linker, MAX_MODULE, Module, Store};

pub(super) const ROUTE_FUEL: u64 = 250_000;

pub(super) struct Budget {
    bytes: usize,
    modules: usize,
    inline: inline::Budget,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            bytes: MAX_MODULE,
            modules: 64,
            inline: inline::Budget::default(),
        }
    }
}

#[derive(Debug)]
pub(super) enum Program {
    Inline(inline::Program),
    Guest(Box<Module>),
}

impl Program {
    pub(super) fn compile(hex: &str, budget: &mut Budget) -> Result<Self> {
        if hex.len() > budget.bytes * 2 || budget.modules == 0 {
            return Err(Error::config("WASM routing module size or count exceeded"));
        }
        let program = if let Ok(program) = inline::Program::compile(hex, &mut budget.inline) {
            Self::Inline(program)
        } else {
            let bytes = crate::crypto::codec::hex_decode(hex.as_bytes())
                .map_err(|_| Error::config("Expected a hexadecimal WASM module"))?;
            let module = Module::decode(&bytes)
                .filter(Module::self_contained)
                .ok_or_else(|| Error::config("Invalid or non-self-contained WASM predicate"))?;
            if !module.exports_func("matches", &[I32; 14], I32) {
                return Err(Error::config("Expected WASM matches(i32 × 14) -> i32"));
            }
            Self::Guest(Box::new(module))
        };
        budget.modules -= 1;
        budget.bytes -= hex.len() / 2;
        Ok(program)
    }

    /// None propagates through AND, OR and NOT to a hard rejection.
    pub(super) fn matches(&self, args: [u32; 14], fuel: &mut u64) -> Option<bool> {
        let module = match self {
            Self::Inline(program) => return program.matches(args, fuel),
            Self::Guest(module) => module,
        };
        let mut store = Store::new(());
        store.set_limits(4 << 20, 4096, *fuel);
        let linker = Linker::new();
        let mut instance = Instance::new(module, &linker, store)?;
        let result = instance.call("matches", &args.map(u64::from))?;
        *fuel = instance.fuel();
        Some(result != 0)
    }
}
