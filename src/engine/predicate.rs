//! WebAssembly routing predicates. There is no ambient I/O or cross-flow state.
mod inline;

use super::error::{Error, Result};
use super::wasm_vm::{I32, Instance, Linker, MAX_MODULE, Module, Store};
use std::collections::HashMap;
use std::sync::Arc;

pub(super) const ROUTE_FUEL: u64 = 250_000;

pub(super) struct Budget {
    bytes: usize,
    modules: usize,
    inline: inline::Budget,
    scripts: HashMap<String, Arc<Program>>,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            bytes: MAX_MODULE,
            modules: 64,
            inline: inline::Budget::default(),
            scripts: HashMap::new(),
        }
    }
}

impl Budget {
    pub(super) fn with_scripts(definitions: &HashMap<String, String>) -> Result<Self> {
        let mut budget = Self::default();
        for (name, hex) in definitions {
            if name.is_empty()
                || name.len() > 255
                || name.contains([',', '(', ')'])
                || name.contains(char::is_whitespace)
                || name.contains(char::is_control)
            {
                return Err(Error::config("Invalid WASM script name"));
            }
            let program = Arc::new(Program::compile(hex, &mut budget)?);
            budget.scripts.insert(name.clone(), program);
        }
        Ok(budget)
    }

    pub(super) fn script(&self, name: &str) -> Result<Arc<Program>> {
        self.scripts
            .get(name)
            .cloned()
            .ok_or_else(|| Error::config("Unknown WASM script"))
    }
}

#[derive(Debug)]
pub(super) enum Program {
    Inline(inline::Program),
    Guest(Box<Module>),
    Json(Box<Module>),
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
            if module.exports_func("matches", &[I32; 14], I32) {
                Self::Guest(Box::new(module))
            } else if module.exports_memory()
                && module.exports_func("alloc", &[I32], I32)
                && module.exports_func("matches_json", &[I32; 2], I32)
            {
                Self::Json(Box::new(module))
            } else {
                return Err(Error::config(
                    "Expected WASM matches or memory, alloc and matches_json",
                ));
            }
        };
        budget.modules -= 1;
        budget.bytes -= hex.len() / 2;
        Ok(program)
    }

    /// None propagates through AND, OR and NOT to a hard rejection.
    pub(super) fn matches(
        &self,
        args: [u32; 14],
        json: impl FnOnce() -> Option<String>,
        fuel: &mut u64,
    ) -> Option<bool> {
        let module = match self {
            Self::Inline(program) => return program.matches(args, fuel),
            Self::Guest(module) | Self::Json(module) => module,
        };
        let input = if matches!(self, Self::Json(_)) {
            let input = json()?;
            *fuel = fuel.checked_sub(input.len() as u64)?;
            Some(input)
        } else {
            None
        };
        let mut store = Store::new(());
        store.set_limits(4 << 20, 4096, *fuel);
        let linker = Linker::new();
        let mut instance = Instance::new(module, &linker, store)?;
        let result = if let Some(input) = input {
            let len = input.len() as u64;
            let ptr = instance.call("alloc", &[len])? as u32 as usize;
            instance
                .memory
                .get_mut(ptr..ptr.checked_add(input.len())?)?
                .copy_from_slice(input.as_bytes());
            instance.call("matches_json", &[ptr as u64, len])?
        } else {
            instance.call("matches", &args.map(u64::from))?
        };
        *fuel = instance.fuel();
        Some(result != 0)
    }
}
