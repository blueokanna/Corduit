//! Host-installed HTTP policies. The listener retains control of authority,
//! authentication, message framing and both TLS connections.
use super::{MAX_HEAD, MitmContext, canonical_host, simple_headers};
use crate::engine::config::codec;
use crate::engine::error::{Error, Result};
use crate::engine::script::{JsonTransform, ScriptError};
use courierust::courierust_h1 as h1;
use courierust::courierust_http::{
    HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Version,
};
use nextjson::Value;
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::io::Write;
use std::sync::Arc;

#[derive(Eq, Hash, PartialEq)]
struct Scope(String, String, u16);

/// Per-engine bindings for authorized HTTP/1.1 inspection. Only the embedding
/// application supplies code. No script names or paths are read from profiles.
#[derive(Default)]
pub struct MitmScripts {
    programs: RwLock<HashMap<Scope, Arc<JsonTransform>>>,
    // Bound aggregate guest memory even when many CONNECT tunnels are active.
    slots: [Mutex<()>; 4],
}

impl MitmScripts {
    /// Compile before replacing a binding. A failed install retains its predecessor.
    /// `host` is an exact DNS name or an unbracketed IP. `port` is the origin port.
    /// One request and its final response always use the same module revision.
    pub fn install(&self, tag: &str, host: &str, port: u16, wasm: &[u8]) -> Result<()> {
        let host = canonical_host(host).ok_or_else(|| Error::config("Invalid MITM policy host"))?;
        if tag.trim().is_empty() || port == 0 {
            return Err(Error::config("Invalid MITM policy scope"));
        }
        let key = Scope(tag.into(), host, port);
        let program = JsonTransform::compile(wasm)
            .map_err(|_| Error::config("Invalid MITM WASM module or ABI"))?;
        self.programs.write().insert(key, Arc::new(program));
        Ok(())
    }

    /// Remove a binding for subsequent requests, including on keep-alive connections.
    pub fn remove(&self, tag: &str, host: &str, port: u16) -> bool {
        canonical_host(host).is_some_and(|host| {
            self.programs
                .write()
                .remove(&Scope(tag.into(), host, port))
                .is_some()
        })
    }

    fn snapshot(&self, tag: &str, host: &str, port: u16) -> Option<Arc<JsonTransform>> {
        let programs = self.programs.read();
        if programs.is_empty() {
            return None;
        }
        programs.get(&Scope(tag.into(), host.into(), port)).cloned()
    }
}

pub(super) struct Exchange<'a> {
    scripts: &'a MitmScripts,
    program: Option<Arc<JsonTransform>>,
    host: &'a str,
    port: u16,
    method: &'a Method,
    pub path: String,
}

impl<'a> Exchange<'a> {
    pub fn new(ctx: &'a MitmContext<'_>, method: &'a Method, path: String) -> Self {
        let scripts = &ctx.core.scripts;
        Self {
            scripts,
            program: scripts.snapshot(&ctx.core.tag, &ctx.host, ctx.port),
            host: &ctx.host,
            port: ctx.port,
            method,
            path,
        }
    }

    pub fn active(&self) -> bool {
        self.program.is_some()
    }

    fn evaluate(
        &self,
        program: &JsonTransform,
        headers: &HeaderMap,
        status: Option<StatusCode>,
    ) -> std::result::Result<Decision, ScriptError> {
        let _slot = self
            .scripts
            .slots
            .iter()
            .find_map(Mutex::try_lock)
            .ok_or(ScriptError::Execution)?;
        let field = |name| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
        };
        let path = self
            .path
            .split_once('?')
            .map_or(self.path.as_str(), |(path, _)| path);
        let input = nextjson::json!({
            "phase": if status.is_some() { "response" } else { "request" },
            "method": self.method.as_str(),
            "host": self.host,
            "port": self.port,
            "path": path,
            "user_agent": if status.is_none() { field("user-agent") } else { "" },
            "content_type": field("content-type"),
            "status": status.map_or(0, |s| s.as_u16()),
        });
        let input = nextjson::to_string(&input).map_err(|_| ScriptError::Input)?;
        program.run(input, 16 << 20, 10_000_000, MAX_HEAD, |text, _| {
            decision(text, status.is_some()).ok_or(ScriptError::Output)
        })
    }

    /// True means a complete local response has been sent. Close the client
    /// connection in this case, since either peer can have unread body bytes.
    pub fn handled(
        &mut self,
        client: &mut impl Write,
        headers: &mut HeaderMap,
        status: Option<StatusCode>,
    ) -> Result<bool> {
        let Some(program) = &self.program else {
            return Ok(false);
        };
        let result = self.evaluate(program, headers, status);
        let (code, body) = match result {
            Ok(Decision::Forward { path, changes }) => {
                if let Some(mut path) = path {
                    if let Some(offset) = self.path.find('?') {
                        path.push_str(&self.path[offset..]);
                    }
                    self.path = path;
                }
                for (name, value) in changes {
                    if let Some(value) = value {
                        headers.insert(name, value);
                    } else {
                        headers.remove(name.as_str());
                    }
                }
                return Ok(false);
            }
            Ok(Decision::Respond(code, body)) => (code, body),
            Err(_) => (StatusCode::BAD_GATEWAY, "HTTP policy failed".to_owned()),
        };
        let mut fields = simple_headers(body.len(), false)?;
        fields.insert(
            HeaderName::from_static("cache-control"),
            HeaderValue::from_static("no-store"),
        );
        fields.insert(
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        );
        let mut head = Vec::new();
        h1::write_response_head(&mut head, code, Version::HTTP_11, &fields)
            .map_err(|_| Error::protocol("Cannot encode local HTTP response"))?;
        client.write_all(&head)?;
        if *self.method != Method::HEAD {
            client.write_all(body.as_bytes())?;
        }
        client.flush()?;
        Ok(true)
    }
}

enum Decision {
    Forward {
        path: Option<String>,
        changes: Vec<(HeaderName, Option<HeaderValue>)>,
    },
    Respond(StatusCode, String),
}

fn decision(text: &str, response: bool) -> Option<Decision> {
    let doc = codec::json(text).ok()?;
    let fields = doc.as_object()?;
    match fields.get("action")?.as_str()? {
        "respond" if fields.len() == 3 => {
            let status = u16::try_from(fields.get("status")?.as_u64()?).ok()?;
            if !matches!(
                status,
                200 | 400 | 403 | 404 | 410 | 429 | 451 | 500 | 502 | 503
            ) {
                return None;
            }
            Some(Decision::Respond(
                StatusCode::from_u16(status),
                fields.get("body")?.as_str()?.to_owned(),
            ))
        }
        "forward" => {
            if fields
                .keys()
                .any(|key| !matches!(key, "action" | "path" | "headers"))
            {
                return None;
            }
            let path = if let Some(value) = fields.get("path") {
                let path = value.as_str()?;
                if response
                    || !path.starts_with('/')
                    || path.starts_with("//")
                    || path.contains(['?', '#', '\\'])
                    || !path.bytes().all(|b| b.is_ascii_graphic())
                {
                    return None;
                }
                Some(path.to_owned())
            } else {
                None
            };
            let mut changes = Vec::new();
            if let Some(map) = fields.get("headers") {
                for (name, value) in map.as_object()?.iter() {
                    let allowed = if response {
                        matches!(
                            name,
                            "cache-control" | "referrer-policy" | "x-robots-tag" | "server"
                        )
                    } else {
                        matches!(
                            name,
                            "user-agent" | "accept" | "accept-language" | "dnt" | "sec-gpc"
                        )
                    };
                    if !allowed {
                        return None;
                    }
                    let value = if value == &Value::Null {
                        None
                    } else {
                        let bytes = value.as_str()?.as_bytes();
                        if bytes.len() > 4096 || !bytes.iter().all(|b| matches!(b, 0x20..=0x7e)) {
                            return None;
                        }
                        Some(HeaderValue::from_bytes(bytes).ok()?)
                    };
                    changes.push((HeaderName::from_bytes(name.as_bytes()).ok()?, value));
                }
            }
            Some(Decision::Forward { path, changes })
        }
        _ => None,
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    // A real module with two data records and a transform that scans the test
    // input for the four bytes "resp". No assumptions about JSON key order.
    pub fn fixture(request: &str, response: &str) -> Vec<u8> {
        fn leb(mut n: u64) -> Vec<u8> {
            let mut out = Vec::new();
            while n >= 64 {
                out.push(n as u8 | 128);
                n >>= 7;
            }
            out.push(n as u8);
            out
        }
        let mut wasm = b"\0asm\x01\0\0\0\x01\x0c\x02\x60\x01\x7f\x01\x7f\x60\x02\x7f\x7f\x01\x7e\x03\x03\x02\0\x01\x05\x03\x01\0\x02\x07\x1e\x03\x06memory\x02\0\x05alloc\0\0\x09transform\0\x01".to_vec();
        let mut body = vec![0, 0x03, 0x40, 0x20, 1, 0x41, 4, 0x49, 0x04, 0x40, 0x42];
        body.extend(leb(request.len() as u64));
        body.extend([0x0f, 0x0b, 0x20, 0, 0x28, 0, 0, 0x41]);
        body.extend(leb(u32::from_le_bytes(*b"resp") as u64));
        body.extend([0x46, 0x04, 0x40, 0x42]);
        body.extend(leb(((request.len() as u64) << 32) | response.len() as u64));
        body.extend([
            0x0f, 0x0b, 0x20, 0, 0x41, 1, 0x6a, 0x21, 0, 0x20, 1, 0x41, 1, 0x6b, 0x21, 1, 0x0c, 0,
            0x0b, 0, 0x0b,
        ]);
        let mut code = vec![2, 5, 0, 0x41, 0x80, 0x20, 0x0b]; // alloc returns 4096
        code.extend(leb(body.len() as u64));
        code.extend(body);
        wasm.push(10);
        wasm.extend(leb(code.len() as u64));
        wasm.extend(code);
        let mut data = vec![1, 0, 0x41, 0, 0x0b];
        data.extend(leb((request.len() + response.len()) as u64));
        data.extend(request.bytes().chain(response.bytes()));
        wasm.push(11);
        wasm.extend(leb(data.len() as u64));
        wasm.extend(data);
        wasm
    }

    #[test]
    fn validates_entire_decision_before_changing_the_message() {
        for bad in [
            r#"{"action":"forward","path":"//other.test/"}"#,
            r#"{"action":"forward","path":"/a\r\nb"}"#,
            r#"{"action":"forward","path":"/a?q=1"}"#,
            r#"{"action":"forward","path":"/a","host":"other.test"}"#,
            r#"{"action":"forward","headers":{"host":"other.test"}}"#,
            r#"{"action":"forward","headers":{"user-agent":"a\r\nb"}}"#,
            r#"{"action":"forward","headers":{"content-length":"0"}}"#,
            r#"{"action":"forward","headers":{"authorization":null}}"#,
            r#"{"action":"forward","action":"forward"}"#,
            r#"{"action":"respond","status":101,"body":""}"#,
        ] {
            assert!(decision(bad, false).is_none(), "{bad}");
            assert!(decision(bad, true).is_none(), "{bad}");
        }
        assert!(decision(r#"{"action":"forward","path":"/a"}"#, true).is_none());
    }

    #[test]
    fn bindings_are_scoped_atomic_and_fail_closed() {
        let scripts = MitmScripts::default();
        let wasm = fixture(
            r#"{"action":"respond","status":403,"body":"denied"}"#,
            "invalid",
        );
        scripts.install("one", "TEST.example.", 443, &wasm).unwrap();
        assert!(scripts.install("one", "test.example", 443, b"bad").is_err());
        assert!(scripts.snapshot("two", "test.example", 443).is_none());
        assert!(scripts.snapshot("one", "other.example", 443).is_none());
        assert!(scripts.snapshot("one", "test.example", 8443).is_none());
        assert!(
            MitmScripts::default()
                .snapshot("one", "test.example", 443)
                .is_none()
        );
        let mut exchange = Exchange {
            scripts: &scripts,
            program: scripts.snapshot("one", "test.example", 443),
            host: "test.example",
            port: 443,
            method: &Method::HEAD,
            path: "/a?q=resp".into(),
        };
        assert!(scripts.remove("one", "TEST.example", 443));
        assert!(scripts.snapshot("one", "test.example", 443).is_none());
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_static("resp"),
        );
        headers.insert(
            HeaderName::from_static("cookie"),
            HeaderValue::from_static("resp"),
        );
        let mut out = Vec::new();
        assert!(exchange.handled(&mut out, &mut headers, None).unwrap());
        assert!(out.starts_with(b"HTTP/1.1 403"));
        assert!(out.ends_with(b"\r\n\r\n"));
        out.clear();
        assert!(
            exchange
                .handled(&mut out, &mut headers, Some(StatusCode::OK))
                .unwrap()
        );
        assert!(out.starts_with(b"HTTP/1.1 502"));
        let _busy = scripts.slots.each_ref().map(Mutex::lock);
        out.clear();
        assert!(exchange.handled(&mut out, &mut headers, None).unwrap());
        assert!(out.starts_with(b"HTTP/1.1 502"));
    }
}
