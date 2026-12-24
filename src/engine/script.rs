//! WebAssembly profile transforms. A compiled module may be shared, a store may not.
//! Host applications supply the module separately from untrusted subscriptions.

use super::config::{Config, ImportedConfig, codec};
use super::wasm_vm::{I32, I64, Instance, MAX_MODULE, Module};
pub use super::wasm_vm::{Linker, Store, ValueType};

const MAX_MEMORY: usize = 64 * 1024 * 1024;
// JSON parsing and rewriting groups scale with the input. Limit the cost even
// when a module is explicitly run on a padded or unusually large document.
fn transform_fuel(input_bytes: usize) -> u64 {
    const BASE: u64 = 100_000_000;
    const MAX: u64 = 600_000_000;
    BASE + (input_bytes as u64).saturating_mul(4096).min(MAX - BASE)
}

/// Safe to display. Neither parser input nor guest-provided text enters the error.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ScriptError {
    #[error("invalid or oversized WebAssembly module")]
    Module,
    #[error("expected a self-contained module exporting memory, alloc and transform")]
    Interface,
    #[error("invalid subscription document")]
    Input,
    #[error("WebAssembly execution failed or exhausted its resource budget")]
    Execution,
    #[error("invalid WebAssembly memory range")]
    Memory,
    #[error("transformed document failed profile validation")]
    Output,
}

impl<H> Linker<H> {
    /// Register a host callback. Returning false traps the guest. Duplicate
    /// definitions fail without changing the existing callback.
    pub fn define(
        &mut self,
        namespace: &str,
        name: &str,
        params: &[ValueType],
        results: &[ValueType],
        call: impl Fn(&mut H, &mut [u8], &[u64], &mut [u64]) -> bool + 'static,
    ) -> Result<(), ScriptError> {
        self.insert(namespace, name, params, results, call)
            .then_some(())
            .ok_or(ScriptError::Interface)
    }

    /// Convenience adapter for a scalar `i32 -> i32` import.
    pub fn func_wrap(
        &mut self,
        namespace: &str,
        name: &str,
        f: impl Fn(i32) -> i32 + 'static,
    ) -> Result<(), ScriptError> {
        self.define(
            namespace,
            name,
            &[ValueType::I32],
            &[ValueType::I32],
            move |_, _, input, output| {
                output[0] = f(input[0] as i32) as u32 as u64;
                true
            },
        )
    }
}

/// A wasm32 filter implementing `alloc(len: i32) -> i32` and
/// `transform(ptr: i32, len: i32) -> i64` (high 32 bits = pointer, low 32 = size).
/// Both documents are UTF-8 JSON. Output may alias the input.
pub struct ProfileScript {
    transform: JsonTransform,
}

/// A reusable, operator-reviewed profile transform with explicit host imports.
/// Only decoded code is shared. Each invocation gets a fresh linker and store.
/// There are no default execution limits. Use [`ProfileScript`] for untrusted code.
pub struct TrustedProfileScript {
    module: Module,
}

/// Per-invocation guest resource use. Excludes host callbacks, decoding the
/// module, profile validation and allocations outside guest linear memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptUsage {
    /// Includes instantiation, start, allocation and transformation.
    pub fuel: u64,
    /// WebAssembly memory can only grow, so the final length is the peak.
    pub linear_memory_bytes: usize,
    /// Length of the normalized UTF-8 JSON sent to the guest.
    pub input_bytes: usize,
    /// Length of the UTF-8 JSON returned by the guest.
    pub output_bytes: usize,
}

/// Shared memory ABI. Callers validate their own document schema before returning.
pub(super) struct JsonTransform {
    module: Module,
}

fn compile_module(bytes: &[u8]) -> Result<Module, ScriptError> {
    if bytes.len() > MAX_MODULE {
        return Err(ScriptError::Module);
    }
    let module = Module::decode(bytes).ok_or(ScriptError::Module)?;
    if !module.self_contained() {
        return Err(ScriptError::Interface);
    }
    Ok(module)
}

impl JsonTransform {
    pub(super) fn compile(bytes: &[u8]) -> Result<Self, ScriptError> {
        let module = compile_module(bytes)?;
        Self::check_interface(&module)?;
        Ok(Self { module })
    }

    fn check_interface(module: &Module) -> Result<(), ScriptError> {
        if !module.exports_memory()
            || !module.exports_func("alloc", &[I32], I32)
            || !module.exports_func("transform", &[I32; 2], I64)
        {
            return Err(ScriptError::Interface);
        }
        Ok(())
    }
}

impl ProfileScript {
    pub fn compile(bytes: &[u8]) -> Result<Self, ScriptError> {
        Ok(Self {
            transform: JsonTransform::compile(bytes)?,
        })
    }

    /// Parse JSON or YAML before invoking the guest. Validate its result through
    /// the same offline importer as a hand-authored configuration. No activation.
    pub fn apply(&self, source: &str) -> Result<ImportedConfig, ScriptError> {
        self.apply_with_limits(source, MAX_MEMORY, u64::MAX)
    }

    /// Apply the default limits and return measurements for this call only.
    pub fn apply_metered(
        &self,
        source: &str,
    ) -> Result<(ImportedConfig, ScriptUsage), ScriptError> {
        self.run(source, MAX_MEMORY, u64::MAX, |_, profile, usage| {
            (profile, usage)
        })
    }

    /// Lower the linear-memory and fuel limits for this invocation. Neither
    /// argument can raise the default ceiling or grant access to host imports.
    pub fn apply_with_limits(
        &self,
        source: &str,
        memory_bytes: usize,
        fuel: u64,
    ) -> Result<ImportedConfig, ScriptError> {
        self.run(source, memory_bytes, fuel, |_, profile, _| profile)
    }

    /// Preserve the verified document's dialect for hosts that store and edit
    /// Clash profiles. The returned JSON has passed the same checks as `apply`.
    pub fn apply_json(&self, source: &str) -> Result<String, ScriptError> {
        self.run(source, MAX_MEMORY, u64::MAX, |text, _, _| text.to_owned())
    }

    fn input(source: &str) -> Result<String, ScriptError> {
        let doc = codec::profile_text(source).map_err(|_| ScriptError::Input)?;
        if !doc.is_object() {
            return Err(ScriptError::Input);
        }
        let input = nextjson::to_string(&doc).map_err(|_| ScriptError::Input)?;
        drop(doc);
        if input.len() > Config::MAX_PROFILE_BYTES {
            return Err(ScriptError::Input);
        }
        Ok(input)
    }

    fn run<T>(
        &self,
        source: &str,
        memory_bytes: usize,
        fuel: u64,
        finish: impl FnOnce(&str, ImportedConfig, ScriptUsage) -> T,
    ) -> Result<T, ScriptError> {
        let input = Self::input(source)?;
        let fuel = fuel.min(transform_fuel(input.len()));
        self.transform.run(
            input,
            memory_bytes.min(MAX_MEMORY),
            fuel,
            Config::MAX_PROFILE_BYTES,
            |text, usage| {
                let profile = codec::json(text)
                    .and_then(Config::import_portable)
                    .map_err(|_| ScriptError::Output)?;
                Ok(finish(text, profile, usage))
            },
        )
    }

    /// Execute operator-controlled code with an explicit host environment.
    /// There is no Corduit fuel, module size or memory ceiling here. `configure`
    /// may add host imports or its own limits. The caller owns isolation and
    /// termination. Never use this path for downloaded or unreviewed code.
    /// The input and output still obey the profile ABI and validation rules.
    pub fn apply_trusted<H: 'static>(
        bytes: &[u8],
        source: &str,
        state: H,
        configure: impl FnOnce(&mut Linker<H>, &mut Store<H>) -> Result<(), ScriptError>,
    ) -> Result<ImportedConfig, ScriptError> {
        Self::apply_trusted_metered(bytes, source, state, configure).map(|(profile, _)| profile)
    }

    /// Measure a trusted invocation. The same privileges and absence of default
    /// resource limits as [`Self::apply_trusted`] apply here.
    pub fn apply_trusted_metered<H: 'static>(
        bytes: &[u8],
        source: &str,
        state: H,
        configure: impl FnOnce(&mut Linker<H>, &mut Store<H>) -> Result<(), ScriptError>,
    ) -> Result<(ImportedConfig, ScriptUsage), ScriptError> {
        let input = Self::input(source)?;
        TrustedProfileScript::compile(bytes)?.run(input, state, configure)
    }
}

impl TrustedProfileScript {
    /// Decode once without the sandbox's byte ceiling. Imports are resolved at
    /// invocation time so an import granted to one call cannot persist.
    pub fn compile(bytes: &[u8]) -> Result<Self, ScriptError> {
        let module = Module::decode(bytes).ok_or(ScriptError::Module)?;
        JsonTransform::check_interface(&module)?;
        Ok(Self { module })
    }

    /// Execute with the privileges and isolation requirements of
    /// [`ProfileScript::apply_trusted`]. Use [`Store::set_limits`] in `configure`
    /// when a call requires explicit resource limits.
    pub fn apply<H: 'static>(
        &self,
        source: &str,
        state: H,
        configure: impl FnOnce(&mut Linker<H>, &mut Store<H>) -> Result<(), ScriptError>,
    ) -> Result<ImportedConfig, ScriptError> {
        self.apply_metered(source, state, configure)
            .map(|(profile, _)| profile)
    }

    /// Like [`Self::apply`], returning the usage of just this invocation.
    pub fn apply_metered<H: 'static>(
        &self,
        source: &str,
        state: H,
        configure: impl FnOnce(&mut Linker<H>, &mut Store<H>) -> Result<(), ScriptError>,
    ) -> Result<(ImportedConfig, ScriptUsage), ScriptError> {
        self.run(ProfileScript::input(source)?, state, configure)
    }

    fn run<H: 'static>(
        &self,
        input: String,
        state: H,
        configure: impl FnOnce(&mut Linker<H>, &mut Store<H>) -> Result<(), ScriptError>,
    ) -> Result<(ImportedConfig, ScriptUsage), ScriptError> {
        let mut linker = Linker::new();
        let mut store = Store::new(state);
        configure(&mut linker, &mut store)?;
        JsonTransform::invoke(
            &self.module,
            linker,
            store,
            input,
            Config::MAX_PROFILE_BYTES,
            |text, usage| {
                Config::import_json(text)
                    .map(|profile| (profile, usage))
                    .map_err(|_| ScriptError::Output)
            },
        )
    }
}

impl JsonTransform {
    pub(super) fn run<T>(
        &self,
        input: String,
        memory_limit: usize,
        fuel: u64,
        output_limit: usize,
        finish: impl FnOnce(&str, ScriptUsage) -> Result<T, ScriptError>,
    ) -> Result<T, ScriptError> {
        let mut store = Store::new(());
        store.set_limits(memory_limit, 65536, fuel);
        Self::invoke(
            &self.module,
            Linker::new(),
            store,
            input,
            output_limit,
            finish,
        )
    }

    fn invoke<H: 'static, T>(
        module: &Module,
        linker: Linker<H>,
        store: Store<H>,
        input: String,
        output_limit: usize,
        finish: impl FnOnce(&str, ScriptUsage) -> Result<T, ScriptError>,
    ) -> Result<T, ScriptError> {
        let initial_fuel = store.fuel;
        let input_bytes = input.len();
        let mut instance = Instance::new(module, &linker, store).ok_or(ScriptError::Execution)?;
        let len = u32::try_from(input.len()).map_err(|_| ScriptError::Input)? as u64;
        let ptr = instance
            .call("alloc", &[len])
            .ok_or(ScriptError::Execution)?;
        instance
            .memory
            .get_mut(ptr as usize..)
            .and_then(|s| s.get_mut(..input.len()))
            .ok_or(ScriptError::Memory)?
            .copy_from_slice(input.as_bytes());
        drop(input);
        let result = instance
            .call("transform", &[ptr, len])
            .ok_or(ScriptError::Execution)?;
        let start = (result >> 32) as usize;
        let len = result as u32 as usize;
        if len == 0 || len > output_limit {
            return Err(ScriptError::Output);
        }
        let end = start.checked_add(len).ok_or(ScriptError::Memory)?;
        let output = instance.memory.get(start..end).ok_or(ScriptError::Memory)?;
        let text = std::str::from_utf8(output).map_err(|_| ScriptError::Output)?;
        finish(
            text,
            ScriptUsage {
                fuel: initial_fuel - instance.fuel(),
                linear_memory_bytes: instance.memory.len(),
                input_bytes,
                output_bytes: len,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A two-function wasm32 module with a single page of exported memory.
    fn module(body: &[u8]) -> ProfileScript {
        let mut bytes = b"\0asm\x01\0\0\0\x01\x0c\x02\x60\x01\x7f\x01\x7f\x60\x02\x7f\x7f\x01\x7e\x03\x03\x02\0\x01\x05\x03\x01\0\x01\x07\x1e\x03\x06memory\x02\0\x05alloc\0\0\x09transform\0\x01".to_vec();
        let n = body.len() as u8;
        bytes.extend([10, n + 9, 2, 4, 0, 65, 0, 11, n + 2, 0]);
        bytes.extend_from_slice(body);
        bytes.push(11);
        ProfileScript::compile(&bytes).unwrap()
    }

    // The guest uses host.alloc and returns the input length at offset 0.
    const IMPORTED_ALLOC: &[u8] = b"\0asm\x01\0\0\0\x01\x0c\x02\x60\x01\x7f\x01\x7f\x60\x02\x7f\x7f\x01\x7e\x02\x0e\x01\x04host\x05alloc\0\0\x03\x02\x01\x01\x05\x03\x01\0\x01\x07\x1e\x03\x06memory\x02\0\x05alloc\0\0\x09transform\0\x01\x0a\x07\x01\x05\0\x20\x01\xad\x0b";

    #[test]
    fn only_trusted_calls_can_import_an_explicit_host_function() {
        let bytes = IMPORTED_ALLOC;
        assert!(matches!(
            ProfileScript::compile(bytes),
            Err(ScriptError::Interface)
        ));
        let profile = ProfileScript::apply_trusted(
            bytes,
            "mixed-port: 8123\nrules: ['MATCH,DIRECT']",
            (),
            |linker, _| {
                linker
                    .func_wrap("host", "alloc", |_: i32| 0i32)
                    .map_err(|_| ScriptError::Interface)?;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(profile.config.inbounds[0].port, 8123);
    }

    #[test]
    fn shared_trusted_code_keeps_memory_imports_and_limits_per_call() {
        let script = TrustedProfileScript::compile(IMPORTED_ALLOC).unwrap();
        let run = |port: u16, fuel| {
            let source = format!("mixed-port: {port}\nrules: ['MATCH,DIRECT']");
            script.apply_metered(&source, port, |linker, store| {
                store.set_limits(65536, 0, fuel);
                linker.define(
                    "host",
                    "alloc",
                    &[ValueType::I32],
                    &[ValueType::I32],
                    move |state, memory, _, output| {
                        assert_eq!(*state, port);
                        assert_eq!(memory[65535], 0);
                        memory[65535] = 1;
                        output[0] = 0;
                        true
                    },
                )
            })
        };
        let usage = run(8100, u64::MAX).unwrap().1;
        assert_eq!(
            run(8100, usage.fuel - 1).unwrap_err(),
            ScriptError::Execution
        );
        std::thread::scope(|scope| {
            for port in 8101..8105 {
                let run = &run;
                scope.spawn(move || {
                    let (profile, measured) = run(port, usage.fuel).unwrap();
                    assert_eq!(profile.config.inbounds[0].port, port);
                    assert_eq!(measured, usage);
                });
            }
        });
        assert_eq!(
            script
                .apply("rules: ['MATCH,DIRECT']", (), |_, _| Ok(()))
                .unwrap_err(),
            ScriptError::Execution
        );
    }

    #[test]
    fn validates_guest_result_and_rejects_bad_memory() {
        let echo = module(&[0x20, 1, 0xad]);
        let profile = echo
            .apply("mixed-port: 1234\nrules: ['MATCH,DIRECT']")
            .unwrap();
        assert_eq!(profile.config.inbounds[0].port, 1234);
        let text = echo
            .apply_json("mixed-port: 1234\nrules: ['MATCH,DIRECT']")
            .unwrap();
        assert!(text.contains("\"mixed-port\":1234"));
        assert_eq!(
            echo.apply_json("rules: ['MATCH,absent']"),
            Err(ScriptError::Output)
        );
        assert_eq!(
            echo.apply("rules: ['MATCH,absent']").unwrap_err(),
            ScriptError::Output
        );
        assert_eq!(
            echo.apply(r#"{"a":1,"a":2}"#).unwrap_err(),
            ScriptError::Input
        );
        let bad = module(&[0x42, 0x80, 0x80, 0x04]);
        assert_eq!(bad.apply("{}").unwrap_err(), ScriptError::Output);
        let outside = module(&[0x42, 0x81, 0x80, 0x04]);
        assert_eq!(outside.apply("{}").unwrap_err(), ScriptError::Memory);
    }

    #[test]
    fn sandboxed_transform_cannot_load_local_credentials_through_its_output() {
        let echo = module(&[0x20, 1, 0xad]);
        let source = "proxies: [{type: tailscale, name: node, auth-key: secret, state-file: identity.json}]\nrules: ['MATCH,node']";
        assert_eq!(echo.apply(source).unwrap_err(), ScriptError::Output);
        assert_eq!(echo.apply_json(source).unwrap_err(), ScriptError::Output);
    }

    #[test]
    fn transform_budget_has_a_ceiling_independent_of_guest_output() {
        assert_eq!(transform_fuel(0), 100_000_000);
        assert_eq!(transform_fuel(1), 100_004_096);
        assert_eq!(transform_fuel(Config::MAX_PROFILE_BYTES), 600_000_000);
        let echo = module(&[0x20, 1, 0xad]);
        let profile = "rules: ['MATCH,DIRECT']";
        let (_, usage) = echo.apply_metered(profile).unwrap();
        assert_eq!(usage.input_bytes, usage.output_bytes);
        assert_eq!(usage.linear_memory_bytes, 65536);
        assert!(usage.fuel > 1024);
        echo.apply_with_limits(profile, usage.linear_memory_bytes, usage.fuel)
            .unwrap();
        assert_eq!(
            echo.apply_with_limits(profile, usage.linear_memory_bytes, usage.fuel - 1)
                .unwrap_err(),
            ScriptError::Execution
        );
        assert_eq!(echo.apply_metered(profile).unwrap().1, usage);
        for (memory, fuel) in [(65535, u64::MAX), (usize::MAX, 1024)] {
            assert_eq!(
                echo.apply_with_limits(profile, memory, fuel).unwrap_err(),
                ScriptError::Execution
            );
        }
        echo.apply_with_limits(profile, 65536, 2048).unwrap();
    }

    #[test]
    fn traps_and_unbounded_loops_do_not_escape_the_store() {
        for code in [&[0x00][..], &[0x03, 0x40, 0x0c, 0, 0x0b, 0x42, 0]] {
            assert_eq!(
                module(code)
                    .apply_with_limits("{}", 65536, 4096)
                    .unwrap_err(),
                ScriptError::Execution
            );
        }
    }
}
