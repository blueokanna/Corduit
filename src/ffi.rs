//! Hand-written, dependency-free C ABI for the Corduit engine.
//!
//! This optional C ABI shares the engine dispatcher with the RPC layer.
//! ArcadiaPlus also exposes its application API through flutter_rust_bridge;
//! these entry points do not replace that generated bridge.
//!
//! Both wire formats use the same in-process dispatcher, including native VPN methods.
//!
//! * [`corduit_call`] — `nextjson` (human-readable JSON) payloads;
//! * [`corduit_call_binary`] — `rustbinary` (compact, bounded, type-tagged)
//!   payloads.
//!
//! Callers must free returned buffers with [`corduit_string_free`] /
//! [`corduit_binary_free`]. Thread-safe: every exported function runs the
//! engine synchronously on the calling thread, and no panic ever unwinds
//! across the `extern "C"` boundary.

#[cfg(target_os = "android")]
mod android;
#[cfg(any(target_os = "ios", target_os = "macos", target_env = "ohos"))]
pub mod vpn;

use std::ffi::{CString, c_char};
use std::ptr;
use zeroize::Zeroize;

use crate::api;
use crate::common::json_map::CheckedValue;
use crate::rpc::{CORDUIT_API_VERSION, CORDUIT_METHODS, dispatch_trusted};

// ---------------------------------------------------------------------------
// C-compatible response types
// ---------------------------------------------------------------------------

/// Result of a [`corduit_call`] invocation.
#[repr(C)]
pub struct FfiResponse {
    /// `0` on success, non-zero on error.
    pub code: i32,
    /// UTF-8 JSON on success, or error text with NUL escaped as `\u0000`.
    /// Free with [`corduit_string_free`].
    pub data: *mut c_char,
}

/// Result of a [`corduit_call_binary`] invocation.
#[repr(C)]
pub struct FfiBinaryResponse {
    /// `0` on success, non-zero on error.
    pub code: i32,
    /// RustBinary on success; UTF-8 error text otherwise.
    /// Free with [`corduit_binary_free`].
    pub data: *mut u8,
    /// Number of valid bytes in `data`.
    pub len: usize,
}

impl FfiResponse {
    fn ok(s: String) -> Self {
        Self {
            code: 0,
            data: into_cstring(s),
        }
    }

    fn err(s: String) -> Self {
        // JSON escapes can introduce NUL into the plain-text error returned to C.
        Self {
            code: 1,
            data: into_cstring(s.replace('\0', r"\u0000")),
        }
    }
}

impl FfiBinaryResponse {
    fn from_bytes(bytes: Vec<u8>, code: i32) -> Self {
        let boxed = bytes.into_boxed_slice();
        let len = boxed.len();
        if boxed.is_empty() {
            return Self {
                code,
                data: ptr::null_mut(),
                len: 0,
            };
        }
        // `into_boxed_slice` reallocates to exactly `len` bytes, so the
        // caller can rebuild a `Box<[u8]>` from `(data, len)` alone.
        let data = Box::into_raw(boxed) as *mut u8;
        Self { code, data, len }
    }

    fn ok(bytes: Vec<u8>) -> Self {
        Self::from_bytes(bytes, 0)
    }

    fn err(s: String) -> Self {
        Self::from_bytes(s.into_bytes(), 1)
    }
}

fn into_cstring(s: String) -> *mut c_char {
    match CString::new(s) {
        Ok(c) => c.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

// Match the bounded RustBinary profile for both transports. Check the binary
// length before forming a Rust slice; catch_unwind cannot recover from UB.
const MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;
const MAX_METHOD_BYTES: usize = 128;

fn check_request_size(len: usize) -> Result<(), String> {
    if len > MAX_REQUEST_BYTES {
        return Err("request exceeds the 64 MiB input limit".into());
    }
    Ok(())
}

/// SAFETY: `ptr` must be null or point to a readable NUL-terminated C string
/// for the lifetime of the returned borrow.
unsafe fn read_cstr<'a>(ptr: *const c_char, limit: usize) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Ok("");
    }
    // Read at most one byte beyond the limit to accept a terminator at the boundary.
    #[cfg(any(unix, windows))]
    let len = unsafe { libc::strnlen(ptr.cast(), limit + 1) };
    #[cfg(not(any(unix, windows)))]
    let len = (0..=limit)
        .find(|&offset| unsafe { ptr.add(offset).read() == 0 })
        .unwrap_or(limit + 1);
    if len > limit {
        return Err("C string exceeds the input limit".into());
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) };
    std::str::from_utf8(bytes).map_err(|_| "C string is not valid UTF-8".into())
}

/// Free a string returned by [`corduit_call`].
///
/// # Safety
/// `ptr` must be an unfreed and unchanged string returned by this module (or be
/// null). No other code may access the string during or after this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn corduit_string_free(ptr: *mut c_char) {
    unsafe {
        if !ptr.is_null() {
            CString::from_raw(ptr).into_bytes_with_nul().zeroize();
        }
    }
}

/// Free a binary buffer returned by [`corduit_call_binary`].
///
/// # Safety
/// `resp` must retain its original pointer and length from an unfreed
/// [`corduit_call_binary`] response. No other code may access the buffer during
/// or after this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn corduit_binary_free(resp: FfiBinaryResponse) {
    unsafe {
        if !resp.data.is_null() && resp.len > 0 {
            let mut bytes = Box::from_raw(ptr::slice_from_raw_parts_mut(resp.data, resp.len));
            bytes.zeroize();
        }
    }
}

/// Clear temporary private identities on both sides of the FFI call, including
/// errors and unwinds. The caller owns the input and encoded response.
struct FfiValue(nextjson::Value);

impl Drop for FfiValue {
    fn drop(&mut self) {
        if let Some(nextjson::Value::String(identity)) = self.0.get_mut("identity") {
            identity.zeroize();
        }
    }
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

/// Initialize the bridge (logging, tracing, platform hooks).
#[unsafe(no_mangle)]
pub extern "C" fn corduit_init() {
    let _ = catch_ffi_unwind(api::init_app);
}

fn catch_ffi_unwind<T>(work: impl FnOnce() -> T + std::panic::UnwindSafe) -> Option<T> {
    match std::panic::catch_unwind(work) {
        Ok(value) => Some(value),
        Err(payload) => {
            crate::common::drop_panic_payload(payload);
            None
        }
    }
}

/// Return the bridge ABI version as a C string (caller frees with
/// [`corduit_string_free`]).
#[unsafe(no_mangle)]
pub extern "C" fn corduit_api_version() -> *mut c_char {
    into_cstring(CORDUIT_API_VERSION.to_string())
}

/// Return the list of supported `corduit_call` methods as a JSON array string
/// (caller frees with [`corduit_string_free`]).
#[unsafe(no_mangle)]
pub extern "C" fn corduit_methods() -> *mut c_char {
    let json = nextjson::to_string(&nextjson::Value::Array(
        CORDUIT_METHODS
            .iter()
            .map(|m| nextjson::Value::String((*m).to_string()))
            .collect(),
    ))
    .unwrap_or_else(|_| "[]".to_string());
    into_cstring(json)
}

/// Invoke a named API with a nextjson (JSON) payload.
///
/// * `method` — NUL-terminated method name (see [`CORDUIT_METHODS`]).
/// * `args_json` — NUL-terminated JSON object, or null for no arguments.
///
/// Returns an [`FfiResponse`] whose `data` must be released with
/// [`corduit_string_free`].
///
/// # Safety
///
/// Both pointers must be valid NUL-terminated C strings (or null) and stay
/// valid for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn corduit_call(
    method: *const c_char,
    args_json: *const c_char,
) -> FfiResponse {
    let result = catch_ffi_unwind(|| {
        let method = unsafe { read_cstr(method, MAX_METHOD_BYTES) }?;
        let raw = unsafe { read_cstr(args_json, MAX_REQUEST_BYTES) }?;
        let value: nextjson::Value = if raw.is_empty() {
            nextjson::Value::Null
        } else {
            nextjson::from_str::<CheckedValue>(raw)
                .map_err(|e| format!("invalid JSON request: {e}"))?
                .0
        };

        let request = FfiValue(value);
        let response = FfiValue(dispatch_trusted(method, &request.0)?);
        nextjson::to_string(&response.0).map_err(|e| format!("response encode failed: {e}"))
    });

    match result {
        Some(Ok(s)) => FfiResponse::ok(s),
        Some(Err(e)) => FfiResponse::err(e),
        None => FfiResponse::err(
            "internal error: request handler panicked (no unwind across the FFI boundary)".into(),
        ),
    }
}

/// Invoke a named API with a rustbinary (binary) payload.
///
/// * `method` — NUL-terminated method name.
/// * `payload`/`len` — rustbinary-encoded argument object, or null/0.
///
/// Returns an [`FfiBinaryResponse`] whose buffer must be released with
/// [`corduit_binary_free`]. Deserialization is bounded by rustbinary's strict
/// profile (64 MiB input cap, collection limit, trailing bytes rejected).
///
/// # Safety
///
/// `method` must be a valid NUL-terminated C string (or null). A non-null
/// `payload` must point to `len` readable bytes and stay valid for the call.
/// Null payloads with a nonzero length are rejected without dereferencing.
/// Invalid non-null pointers cannot be checked by this ABI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn corduit_call_binary(
    method: *const c_char,
    payload: *const u8,
    len: usize,
) -> FfiBinaryResponse {
    let result = catch_ffi_unwind(|| {
        let method = unsafe { read_cstr(method, MAX_METHOD_BYTES) }?;
        check_request_size(len)?;
        let value: nextjson::Value = if len == 0 {
            nextjson::Value::Null
        } else {
            if payload.is_null() {
                return Err("non-empty request has a null payload".into());
            }
            let bytes = unsafe { std::slice::from_raw_parts(payload, len) };
            rustbinary::options()
                .deserialize::<CheckedValue>(bytes)
                .map_err(|e| format!("invalid binary request: {e}"))?
                .0
        };

        let request = FfiValue(value);
        let response = FfiValue(dispatch_trusted(method, &request.0)?);
        rustbinary::serialize(&response.0).map_err(|e| format!("response encode failed: {e}"))
    });

    match result {
        Some(Ok(bytes)) => FfiBinaryResponse::ok(bytes),
        Some(Err(e)) => FfiBinaryResponse::err(e),
        None => FfiBinaryResponse::err(
            "internal error: request handler panicked (no unwind across the FFI boundary)".into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn panic_payload_destructor_stays_inside_the_ffi_boundary() {
        struct Payload;
        impl Drop for Payload {
            fn drop(&mut self) {
                panic!("panic while releasing payload");
            }
        }
        assert!(catch_ffi_unwind(|| std::panic::panic_any(Payload)).is_none());
        assert_eq!(catch_ffi_unwind(|| 42), Some(42));
    }

    fn local_call(method: &CStr, args: &nextjson::Value, binary: bool) -> FfiValue {
        use zeroize::Zeroizing;
        let value = unsafe {
            if binary {
                let bytes = Zeroizing::new(rustbinary::serialize(args).unwrap());
                let response = corduit_call_binary(method.as_ptr(), bytes.as_ptr(), bytes.len());
                assert_eq!(response.code, 0);
                let result = rustbinary::deserialize(std::slice::from_raw_parts(
                    response.data,
                    response.len,
                ));
                corduit_binary_free(response);
                result.unwrap()
            } else {
                let mut input = Zeroizing::new(nextjson::to_string(args).unwrap());
                input.push('\0');
                let response = corduit_call(method.as_ptr(), input.as_ptr().cast());
                assert_eq!(response.code, 0);
                let result = nextjson::from_str(CStr::from_ptr(response.data).to_str().unwrap());
                corduit_string_free(response.data);
                result.unwrap()
            }
        };
        FfiValue(value)
    }

    #[test]
    fn age_key_generation_is_local_and_checked_on_both_transports() {
        let method = c"generate_age_key";
        for (input, expected) in [
            ("x25519", "X25519"),
            ("MLKEM768-X25519", "MLKEM768-X25519"),
            ("MLKEY768-X25519", "MLKEM768-X25519"),
            ("ED25519", "ED25519"),
        ] {
            let args = nextjson::json!({"algorithm":input});
            assert!(crate::rpc::dispatch("generate_age_key", &args).is_err());
            let mut recipients = Vec::new();
            for binary in [false, true] {
                let response = local_call(method, &args, binary);
                let value = &response.0;
                assert_eq!(value.get("algorithm").unwrap().as_str(), Some(expected));
                let recipient = value.get("recipient").unwrap().as_str().unwrap();
                let identity = value.get("identity").unwrap().as_str().unwrap();
                let input = FfiValue(nextjson::json!({"identity":identity}));
                assert!(crate::rpc::dispatch("age_recipient", &input.0).is_err());
                let recovered = local_call(c"age_recipient", &input.0, binary);
                assert_eq!(recovered.0.as_str(), Some(recipient));
                recipients.push(recipient.to_owned());
            }
            assert_ne!(recipients[0], recipients[1]);
        }
        for text in [
            "null",
            "{}",
            r#"{"algorithm":1}"#,
            r#"{"algorithm":"unknown"}"#,
            r#"{"algorithm":"X25519","seed":"bad"}"#,
        ] {
            let value: nextjson::Value = nextjson::from_str(text).unwrap();
            assert!(dispatch_trusted("generate_age_key", &value).is_err());
        }
        let invalid = nextjson::json!({"identity":"not-a-valid-secret"});
        let error = dispatch_trusted("age_recipient", &invalid).unwrap_err();
        assert!(!error.contains("not-a-valid-secret"));
    }

    #[test]
    fn native_transports_can_query_the_host_descriptor() {
        let method = c"get_ios_vpn_fd";
        let json = unsafe { corduit_call(method.as_ptr(), ptr::null()) };
        let binary = unsafe { corduit_call_binary(method.as_ptr(), ptr::null(), 0) };
        let codes = (json.code, binary.code);
        unsafe {
            corduit_string_free(json.data);
            corduit_binary_free(binary);
        }
        assert_eq!(codes, (0, 0));
    }

    #[test]
    fn methods_discovery_returns_valid_json_array() {
        let ptr = corduit_methods();
        assert!(!ptr.is_null());
        let json = unsafe {
            let s = CStr::from_ptr(ptr).to_str().unwrap().to_string();
            drop(CString::from_raw(ptr));
            s
        };
        let parsed: nextjson::Value = nextjson::from_str(&json).expect("valid JSON");
        let methods = parsed.as_array().expect("array of method names");
        assert_eq!(methods.len(), CORDUIT_METHODS.len());
        assert!(methods.iter().all(|m| m.as_str().is_some()));
    }

    #[test]
    fn api_version_is_semver_like() {
        assert!(
            CORDUIT_API_VERSION.split('.').count() >= 2,
            "expected semver-ish string"
        );
    }

    #[test]
    fn json_call_roundtrip() {
        // A null argument set must never panic and must not crash the ABI.
        let resp = unsafe {
            let method = CString::new("get_version").unwrap();
            corduit_call(method.as_ptr(), ptr::null())
        };
        assert_eq!(resp.code, 0);
        unsafe {
            let s = CStr::from_ptr(resp.data).to_str().unwrap().to_string();
            drop(CString::from_raw(resp.data));
            assert!(
                s.contains("Corduit") || s.contains("v0.2"),
                "unexpected: {s}"
            );
        }
    }

    fn binary_request(bytes: &[u8]) -> (i32, Vec<u8>) {
        let method = CString::new("get_version").unwrap();
        let response = unsafe { corduit_call_binary(method.as_ptr(), bytes.as_ptr(), bytes.len()) };
        let code = response.code;
        let body = if response.len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(response.data, response.len).to_vec() }
        };
        unsafe { corduit_binary_free(response) };
        (code, body)
    }

    #[test]
    fn binary_call_roundtrip() {
        let params: nextjson::Value = nextjson::from_str("{}").unwrap();
        let encoded = rustbinary::serialize(&params).unwrap();
        for input in [&encoded[..], &[]] {
            let (code, body) = binary_request(input);
            assert_eq!(code, 0, "{}", String::from_utf8_lossy(&body));
            let value: nextjson::Value = rustbinary::deserialize(&body).unwrap();
            assert_eq!(value.as_str(), Some(api::get_version().as_str()));
        }
        let unknown = rustbinary::serialize(&nextjson::json!({"mode": 1})).unwrap();
        let (code, body) = binary_request(&unknown);
        assert_eq!(code, 1);
        assert!(String::from_utf8_lossy(&body).contains("unknown argument"));
    }

    #[test]
    fn malformed_json_cannot_reach_even_a_parameterless_handler() {
        let method = CString::new("get_version").unwrap();
        for input in [
            &b"{"[..],
            b"null true",
            &[0xff],
            b"[]",
            br#"{"a":1,"\u0061":2}"#,
        ] {
            let args = CString::new(input).unwrap();
            let response = unsafe { corduit_call(method.as_ptr(), args.as_ptr()) };
            let code = response.code;
            unsafe { corduit_string_free(response.data) };
            assert_ne!(code, 0, "accepted malformed input: {input:?}");
        }
    }

    #[test]
    fn json_errors_with_escaped_nul_return_a_readable_c_string() {
        let args = CString::new(r#"{"level":"bad\u0000level"}"#).unwrap();
        let response = unsafe { corduit_call(c"set_log_level".as_ptr(), args.as_ptr()) };
        assert_ne!(response.code, 0);
        assert!(!response.data.is_null());
        let error = unsafe { CString::from_raw(response.data) };
        assert!(error.to_str().unwrap().contains(r"bad\u0000level"));
    }

    #[test]
    fn c_string_scan_accepts_the_boundary_and_rejects_overlong_input() {
        let input = c"get_version";
        let limit = input.to_bytes().len();
        assert_eq!(
            unsafe { read_cstr(input.as_ptr(), limit) }.unwrap(),
            "get_version"
        );
        assert!(unsafe { read_cstr(input.as_ptr(), limit - 1) }.is_err());
    }

    #[test]
    fn binary_arguments_reject_duplicate_keys_and_non_objects() {
        let object = rustbinary::serialize(&nextjson::json!({"mode": 1})).unwrap();
        let mut repeated = object.clone();
        repeated.splice(1..1, object[1..object.len() - 1].iter().copied());
        assert!(rustbinary::deserialize::<nextjson::Value>(&repeated).is_ok());
        let array = rustbinary::serialize(&nextjson::Value::Array(Vec::new())).unwrap();
        let (code, body) = binary_request(&repeated);
        assert_ne!(code, 0);
        assert!(String::from_utf8_lossy(&body).contains("duplicate"));
        assert_ne!(binary_request(&array).0, 0);
    }

    #[test]
    fn malformed_binary_cannot_reach_even_a_parameterless_handler() {
        let mut trailing = rustbinary::serialize(&nextjson::Value::Null).unwrap();
        trailing.push(0);
        let mut truncated = rustbinary::serialize(&"payload").unwrap();
        truncated.pop();
        // A depth beyond the profile ceiling must fail without recursive
        // allocation or dispatch. Build bytes rather than a deep Rust value.
        let array = rustbinary::serialize(&vec![nextjson::Value::Null]).unwrap();
        let mut deep = vec![array[0]; 129];
        deep.extend(rustbinary::serialize(&nextjson::Value::Null).unwrap());
        deep.extend(std::iter::repeat_n(*array.last().unwrap(), 129));
        for bytes in [vec![0xfe], trailing, truncated, deep] {
            let (code, error) = binary_request(&bytes);
            assert_ne!(code, 0, "accepted malformed binary input");
            assert!(
                String::from_utf8(error)
                    .unwrap()
                    .starts_with("invalid binary request:")
            );
        }
    }

    #[test]
    fn ffi_rejects_invalid_methods_null_payload_and_oversized_lengths() {
        let method = CString::new(vec![0xff]).unwrap();
        let json = unsafe { corduit_call(method.as_ptr(), ptr::null()) };
        let code = json.code;
        unsafe { corduit_string_free(json.data) };
        assert_ne!(code, 0);
        let binary = unsafe { corduit_call_binary(method.as_ptr(), ptr::null(), 0) };
        let code = binary.code;
        unsafe { corduit_binary_free(binary) };
        assert_ne!(code, 0);

        let method = CString::new("get_version").unwrap();
        let response = unsafe { corduit_call_binary(method.as_ptr(), ptr::null(), 1) };
        let code = response.code;
        unsafe { corduit_binary_free(response) };
        assert_ne!(code, 0);
        assert!(check_request_size(MAX_REQUEST_BYTES).is_ok());
        assert!(check_request_size(MAX_REQUEST_BYTES + 1).is_err());
        assert!(check_request_size(usize::MAX).is_err());
    }

    /// The binary channel must transfer an allocation whose size is exactly
    /// `len` (so the caller can rebuild it from `(data, len)` alone), and
    /// failures must be distinguishable from successes by `code`.
    #[test]
    fn binary_response_owns_exact_allocation_and_errors_carry_code() {
        let mut padded = Vec::with_capacity(4096);
        padded.extend_from_slice(b"corduit");
        let resp = FfiBinaryResponse::ok(padded);
        assert_eq!(resp.code, 0);
        assert_eq!(resp.len, 7);
        assert!(!resp.data.is_null());
        let seen = unsafe { std::slice::from_raw_parts(resp.data, resp.len) };
        assert_eq!(seen, b"corduit");
        unsafe { corduit_binary_free(resp) };

        let err = FfiBinaryResponse::err("boom".to_string());
        assert_ne!(
            err.code, 0,
            "error responses must not carry the success code"
        );
        assert_eq!(err.len, 4);
        unsafe { corduit_binary_free(err) };

        let empty = FfiBinaryResponse::ok(Vec::new());
        assert_eq!(empty.len, 0);
        assert!(empty.data.is_null());
        unsafe { corduit_binary_free(empty) };
    }
}
