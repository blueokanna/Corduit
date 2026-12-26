//! WebAssembly profile transforms. A compiled module may be shared, a store may not.
//! Host applications supply the module separately from untrusted subscriptions.

use super::config::{Config, ImportedConfig, codec};
use super::wasm_vm::{I32, I64, Instance, MAX_MODULE, Module};
pub use super::wasm_vm::{Linker, Store, ValueType};
use std::{collections::BTreeMap, sync::Arc};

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, nextjson::NsonSerialize)]
pub struct ScriptUsage {
    /// Includes instantiation, start, allocation and transformation.
    pub fuel: u64,
    /// WebAssembly memory can only grow, so the final length is the peak.
    pub linear_memory_bytes: usize,
    /// Length of the input, including any separate HTTP text body.
    pub input_bytes: usize,
    /// Length of the output, including any separate HTTP text body.
    pub output_bytes: usize,
}

/// Shared memory ABI. Callers validate their own document schema before returning.
pub(super) struct JsonTransform {
    module: Module,
}

/// A single installation can map multiple identifiers to identical code.
/// Borrow the bytes only during binding. Every call still creates a fresh
/// instance and store, and the caller accounts for every declared path.
#[derive(Default)]
pub(super) struct TransformCache<'a>(BTreeMap<&'a [u8], Arc<JsonTransform>>);

impl<'a> TransformCache<'a> {
    pub(super) fn compile(&mut self, bytes: &'a [u8]) -> Result<Arc<JsonTransform>, ScriptError> {
        use std::collections::btree_map::Entry;
        match self.0.entry(bytes) {
            Entry::Occupied(entry) => Ok(entry.get().clone()),
            Entry::Vacant(entry) => Ok(entry
                .insert(Arc::new(JsonTransform::compile(bytes)?))
                .clone()),
        }
    }
}

/// Only an explicitly selected HTTP transform receives a second slice.
/// The normal profile, task and HTTP JSON interfaces always call `transform`.
pub(super) struct TransformInput<'a> {
    json: String,
    payload: Option<(&'static str, &'a [u8])>,
}

impl From<String> for TransformInput<'_> {
    fn from(json: String) -> Self {
        Self {
            json,
            payload: None,
        }
    }
}

#[cfg(feature = "tls-mitm")]
const HTTP_TEXT: &str = "transform_http_text_v1";
#[cfg(feature = "tls-mitm")]
const HTTP_BINARY: &str = "transform_http_binary_v1";

#[cfg(feature = "tls-mitm")]
impl<'a> TransformInput<'a> {
    pub(super) fn http_text(json: String, body: &'a str) -> Self {
        Self {
            json,
            payload: Some((HTTP_TEXT, body.as_bytes())),
        }
    }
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

    /// Return the guest's original JSON after portable endpoint and profile
    /// validation. This preserves Clash keys for an editor. The same caller
    /// isolation requirements as [`Self::apply`] apply, even without imports.
    pub fn apply_json<H: 'static>(
        &self,
        source: &str,
        state: H,
        configure: impl FnOnce(&mut Linker<H>, &mut Store<H>) -> Result<(), ScriptError>,
    ) -> Result<String, ScriptError> {
        self.invoke(
            ProfileScript::input(source)?,
            state,
            configure,
            |text, _| {
                codec::json(text)
                    .and_then(Config::import_portable)
                    .map_err(|_| ScriptError::Output)?;
                Ok(text.to_owned())
            },
        )
    }

    fn run<H: 'static>(
        &self,
        input: String,
        state: H,
        configure: impl FnOnce(&mut Linker<H>, &mut Store<H>) -> Result<(), ScriptError>,
    ) -> Result<(ImportedConfig, ScriptUsage), ScriptError> {
        self.invoke(input, state, configure, |text, usage| {
            Config::import_json(text)
                .map(|profile| (profile, usage))
                .map_err(|_| ScriptError::Output)
        })
    }

    fn invoke<H: 'static, T>(
        &self,
        input: String,
        state: H,
        configure: impl FnOnce(&mut Linker<H>, &mut Store<H>) -> Result<(), ScriptError>,
        finish: impl FnOnce(&str, ScriptUsage) -> Result<T, ScriptError>,
    ) -> Result<T, ScriptError> {
        let mut linker = Linker::new();
        let mut store = Store::new(state);
        configure(&mut linker, &mut store)?;
        JsonTransform::invoke(
            &self.module,
            linker,
            store,
            input.into(),
            Config::MAX_PROFILE_BYTES,
            |bytes, usage| {
                let text = std::str::from_utf8(bytes).map_err(|_| ScriptError::Output)?;
                finish(text, usage)
            },
        )
    }
}

impl JsonTransform {
    #[cfg(feature = "tls-mitm")]
    pub(super) fn supports_http_text(&self) -> bool {
        self.module.exports_func(HTTP_TEXT, &[I32; 3], I64)
    }

    #[cfg(feature = "tls-mitm")]
    pub(super) fn supports_http_binary(&self) -> bool {
        self.module.exports_func(HTTP_BINARY, &[I32; 3], I64)
    }

    /// A binary response can only be kept or replaced. The first byte is
    /// the operation, leaving the remaining bytes independent of UTF-8.
    #[cfg(feature = "tls-mitm")]
    pub(super) fn run_http_binary(
        &self,
        json: String,
        body: &[u8],
        limit: usize,
    ) -> Result<(Option<Vec<u8>>, ScriptUsage), ScriptError> {
        if body.len() > limit {
            return Err(ScriptError::Input);
        }
        let mut store = Store::new(());
        store.set_limits(16 << 20, 65536, 10_000_000);
        Self::invoke(
            &self.module,
            Linker::new(),
            store,
            TransformInput {
                json,
                payload: Some((HTTP_BINARY, body)),
            },
            limit.checked_add(1).ok_or(ScriptError::Output)?,
            |bytes, usage| match bytes {
                [0] => Ok((None, usage)),
                [1, replacement @ ..] => Ok((Some(replacement.to_vec()), usage)),
                _ => Err(ScriptError::Output),
            },
        )
    }

    pub(super) fn run<'a, T>(
        &self,
        input: impl Into<TransformInput<'a>>,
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
            input.into(),
            output_limit,
            |bytes, usage| {
                finish(
                    std::str::from_utf8(bytes).map_err(|_| ScriptError::Output)?,
                    usage,
                )
            },
        )
    }

    fn invoke<H: 'static, T>(
        module: &Module,
        linker: Linker<H>,
        store: Store<H>,
        input: TransformInput<'_>,
        output_limit: usize,
        finish: impl FnOnce(&[u8], ScriptUsage) -> Result<T, ScriptError>,
    ) -> Result<T, ScriptError> {
        let initial_fuel = store.fuel;
        let json_bytes = input.json.len();
        let input_bytes = json_bytes
            .checked_add(input.payload.map_or(0, |(_, body)| body.len()))
            .ok_or(ScriptError::Input)?;
        let mut instance = Instance::new(module, &linker, store).ok_or(ScriptError::Execution)?;
        let len = u32::try_from(input_bytes).map_err(|_| ScriptError::Input)? as u64;
        let ptr = instance
            .call("alloc", &[len])
            .ok_or(ScriptError::Execution)?;
        let dest = instance
            .memory
            .get_mut(ptr as usize..)
            .and_then(|s| s.get_mut(..input_bytes))
            .ok_or(ScriptError::Memory)?;
        dest[..json_bytes].copy_from_slice(input.json.as_bytes());
        drop(input.json);
        let result = if let Some((export, body)) = input.payload {
            dest[json_bytes..].copy_from_slice(body);
            instance.call(export, &[ptr, json_bytes as u64, body.len() as u64])
        } else {
            instance.call("transform", &[ptr, len])
        }
        .ok_or(ScriptError::Execution)?;
        let start = (result >> 32) as usize;
        let len = result as u32 as usize;
        if len == 0 || len > output_limit {
            return Err(ScriptError::Output);
        }
        let end = start.checked_add(len).ok_or(ScriptError::Memory)?;
        let output = instance.memory.get(start..end).ok_or(ScriptError::Memory)?;
        finish(
            output,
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

    #[cfg(feature = "tls-mitm")]
    #[test]
    fn binary_response_abi_requires_a_single_operation_and_enforces_the_declared_limit() {
        // The third export returns everything written by the host, including
        // the metadata. This lets us control invalid output independently of
        // the real response filter and exercise the host's length checks.
        let mut wasm = b"\0asm\x01\0\0\0\x01\x13\x03\x60\x01\x7f\x01\x7f\x60\x02\x7f\x7f\x01\x7e\x60\x03\x7f\x7f\x7f\x01\x7e\x03\x04\x03\0\x01\x02\x05\x03\x01\0\x01".to_vec();
        wasm.extend([7, 33 + HTTP_BINARY.len() as u8, 4]);
        wasm.extend(b"\x06memory\x02\0\x05alloc\0\0\x09transform\0\x01");
        wasm.push(HTTP_BINARY.len() as u8);
        wasm.extend(HTTP_BINARY.bytes());
        wasm.extend([
            0, 2, 10, 20, 3, 4, 0, 65, 0, 11, 4, 0, 66, 0, 11, 8, 0, 32, 1, 32, 2, 106, 173, 11,
        ]);
        let binary = JsonTransform::compile(&wasm).unwrap();
        assert!(binary.supports_http_binary());
        assert!(!binary.supports_http_text());
        let run = |prefix: &str, bytes: &[u8], limit| {
            binary
                .run_http_binary(prefix.into(), bytes, limit)
                .map(|r| r.0)
        };
        assert_eq!(run("\0", &[], 0), Ok(None));
        assert_eq!(run("\x01", &[], 0), Ok(Some(vec![])));
        assert_eq!(run("\x01", &[0, 255], 2), Ok(Some(vec![0, 255])));
        assert_eq!(run("\x01", &[0, 255], 1), Err(ScriptError::Input));
        for (prefix, bytes) in [
            ("", &[][..]),
            ("\0", &[1]),
            ("\x02", &[]),
            ("\x01x", &[255]),
        ] {
            assert_eq!(run(prefix, bytes, 1), Err(ScriptError::Output));
        }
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
    fn trusted_json_preserves_clash_keys_and_rejects_invalid_output() {
        let script = TrustedProfileScript::compile(IMPORTED_ALLOC).unwrap();
        let echo = |source: &str| {
            script.apply_json(source, (), |linker, _| {
                linker.func_wrap("host", "alloc", |_| 0)
            })
        };
        let output = echo("mixed-port: 8123\nrules: ['MATCH,DIRECT']").unwrap();
        assert!(output.contains(r#""mixed-port":8123"#));
        assert!(output.contains(r#""MATCH,DIRECT""#));
        assert_eq!(echo("rules: ['MATCH,absent']"), Err(ScriptError::Output));
        assert_eq!(echo("[]"), Err(ScriptError::Input));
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
