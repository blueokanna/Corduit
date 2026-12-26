//! Host-installed HTTP policies. The listener retains control of authority,
//! authentication, message framing and both TLS connections.
use super::{MAX_HEAD, MitmContext, canonical_host, simple_headers, tls_host};
use crate::engine::config::codec;
use crate::engine::error::{Error, Result};
use crate::engine::http_module::{
    self, Action, BODY_LIMIT, HeaderEdit, HttpModule, Local, RpcCondition, ScriptBody, ScriptKind,
};
use crate::engine::script::{JsonTransform, ScriptError, TransformCache, TransformInput};
use courierust::courierust_h1 as h1;
use courierust::courierust_http::{
    HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Version,
};
use nextjson::Value;
use parking_lot::{Mutex, RwLock};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::sync::Arc;
mod state;
pub(super) use state::ResponseSession;

#[derive(Eq, Hash, PartialEq)]
struct Scope {
    tag: String,
    host: String,
    port: u16,
    tls: bool,
}

struct Origins<'a> {
    tag: &'a str,
    hosts: &'a [String],
    port: u16,
    tls: bool,
}

impl Origins<'_> {
    fn scopes(&self, permits: impl Fn(&str, u16) -> bool) -> Result<HashSet<Scope>> {
        if self.tag.trim().is_empty()
            || self.tag.len() > 255
            || self.port == 0
            || !(1..=1024).contains(&self.hosts.len())
        {
            return Err(Error::config("Invalid HTTP module scope"));
        }
        let mut keys = HashSet::with_capacity(self.hosts.len());
        for host in self.hosts {
            let host = if self.tls {
                tls_host(host)
            } else {
                canonical_host(host)
            }
            .filter(|h| permits(h, self.port))
            .ok_or_else(|| Error::config("Host outside HTTP module scope"))?;
            if !keys.insert(Scope {
                tag: self.tag.into(),
                host,
                port: self.port,
                tls: self.tls,
            }) {
                return Err(Error::config("Duplicate HTTP module host"));
            }
        }
        Ok(keys)
    }
}

enum Binding {
    Tunnel,
    Wasm(Box<JsonTransform>),
    Module(Box<HttpModule>, Vec<Arc<JsonTransform>>),
}

impl Binding {
    fn permits_tcp(&self) -> bool {
        matches!(self, Self::Module(plan, _) if plan.manifest().tcp_connection)
    }
}

#[derive(Default)]
struct HostBindings {
    entries: HashMap<String, Arc<Binding>>,
    // An ordinary CONNECT authorization must not start probing unrelated TUN flows.
    tcp_hosts: usize,
}

/// A port lookup lets the bridge skip sniffing unrelated flows without
/// scanning the host list or allocating a key for every new socket.
#[derive(Default)]
struct Bindings(HashMap<String, HashMap<(u16, bool), HostBindings>>);

impl Bindings {
    fn insert(&mut self, key: Scope, binding: Arc<Binding>) {
        let hosts = self
            .0
            .entry(key.tag)
            .or_default()
            .entry((key.port, key.tls))
            .or_default();
        hosts.tcp_hosts += usize::from(key.tls && binding.permits_tcp());
        if let Some(old) = hosts.entries.insert(key.host, binding) {
            hosts.tcp_hosts -= usize::from(key.tls && old.permits_tcp());
        }
    }

    fn hosts(&self, tag: &str, port: u16, tls: bool) -> Option<&HostBindings> {
        self.0.get(tag)?.get(&(port, tls))
    }

    fn remove(&mut self, tag: &str, host: &str, port: u16, tls: bool) -> Option<Arc<Binding>> {
        let ports = self.0.get_mut(tag)?;
        let hosts = ports.get_mut(&(port, tls))?;
        let old = hosts.entries.remove(host)?;
        hosts.tcp_hosts -= usize::from(tls && old.permits_tcp());
        if hosts.entries.is_empty() {
            ports.remove(&(port, tls));
        }
        if ports.is_empty() {
            self.0.remove(tag);
        }
        Some(old)
    }
}

/// Per-engine bindings for authorized HTTP inspection. Only the embedding
/// application supplies code. No script names or paths are read from profiles.
#[derive(Default)]
pub struct MitmScripts {
    programs: RwLock<Bindings>,
    state_bytes: Arc<std::sync::atomic::AtomicUsize>,
    // Bound aggregate guest memory even when many CONNECT tunnels are active.
    slots: [Mutex<()>; 4],
    buffers: [Mutex<()>; 4],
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
        let key = Scope {
            tag: tag.into(),
            host,
            port,
            tls: true,
        };
        let program = JsonTransform::compile(wasm)
            .map_err(|_| Error::config("Invalid MITM WASM module or ABI"))?;
        self.programs
            .write()
            .insert(key, Arc::new(Binding::Wasm(Box::new(program))));
        Ok(())
    }

    /// Replace the policy only for the exact origin approved during compilation.
    pub fn install_http(&self, tag: &str, module: super::HttpModule) -> Result<()> {
        self.install_module(
            tag,
            &[module.host],
            module.port,
            module.plan,
            &HashMap::new(),
            false,
        )
    }

    /// Bind the whole module atomically to the approved origins. Script identifiers
    /// must match exactly. No code or files are fetched from the module itself.
    pub fn install_module(
        &self,
        tag: &str,
        hosts: &[String],
        port: u16,
        module: HttpModule,
        wasm: &HashMap<String, Vec<u8>>,
        allow_body: bool,
    ) -> Result<()> {
        self.bind(
            Origins {
                tag,
                hosts,
                port,
                tls: true,
            },
            module,
            wasm,
            allow_body,
        )
    }

    /// Enable plaintext HTTP only for the approved origins.
    pub fn install_cleartext_module(
        &self,
        tag: &str,
        hosts: &[String],
        port: u16,
        module: HttpModule,
        wasm: &HashMap<String, Vec<u8>>,
        allow_body: bool,
    ) -> Result<()> {
        self.bind(
            Origins {
                tag,
                hosts,
                port,
                tls: false,
            },
            module,
            wasm,
            allow_body,
        )
    }

    /// Authorize opaque CONNECT for reviewed origins covered by a prepended
    /// exclusion list. The client still has to pass the listener's access checks.
    pub fn install_tunnel(
        &self,
        tag: &str,
        hosts: &[String],
        port: u16,
        module: &HttpModule,
    ) -> Result<()> {
        let origins = Origins {
            tag,
            hosts,
            port,
            tls: true,
        };
        let keys = origins.scopes(|host, port| module.permits_tunnel(host, port))?;
        self.replace(keys, Binding::Tunnel);
        Ok(())
    }

    pub(super) fn tunnel_only(&self, tag: &str, host: &str, port: u16) -> bool {
        matches!(
            self.lookup(tag, host, port, true).as_deref(),
            Some(Binding::Tunnel)
        )
    }

    pub(super) fn offers_h2(&self, tag: &str, host: &str, port: u16) -> bool {
        matches!(self.lookup(tag, host, port, true).as_deref(), Some(Binding::Module(plan, _)) if plan.inspect_h2)
    }

    pub(super) fn bound_https(&self, tag: &str, host: &str, port: u16) -> bool {
        matches!(
            self.lookup(tag, host, port, true).as_deref(),
            Some(Binding::Module(..))
        )
    }

    pub(super) fn tcp_port(&self, tag: &str, port: u16) -> bool {
        self.programs
            .read()
            .hosts(tag, port, true)
            .is_some_and(|hosts| hosts.tcp_hosts != 0)
    }

    pub(super) fn tcp_protocols(&self, tag: &str, host: &str, port: u16) -> Option<bool> {
        let binding = self.lookup(tag, host, port, true)?;
        match binding.as_ref() {
            Binding::Module(plan, _) if plan.manifest().tcp_connection => Some(plan.inspect_h2),
            _ => None,
        }
    }

    fn bind(
        &self,
        origins: Origins<'_>,
        module: HttpModule,
        wasm: &HashMap<String, Vec<u8>>,
        allow_body: bool,
    ) -> Result<()> {
        let keys = origins.scopes(|host, port| {
            if origins.tls {
                module.permits(host, port)
            } else {
                module.permits_cleartext(host, port)
            }
        })?;
        let manifest = module.manifest();
        if module.inspect_h2 && (!origins.tls || module.response_state) {
            return Err(Error::config(
                "HTTP/2 requires HTTPS without response state",
            ));
        }
        if module.has_app_searches() && !origins.tls {
            return Err(Error::config("Application search redirects require HTTPS"));
        }
        if module
            .rules
            .iter()
            .any(|rule| matches!(rule.action, Action::File(..)))
        {
            return Err(Error::config("Missing Map Local file data"));
        }
        if manifest.script_body && !allow_body {
            return Err(Error::config("HTTP script requires explicit body access"));
        }
        if module.has_query_conditions() && (!origins.tls || !allow_body) {
            return Err(Error::config(
                "Query conditions require HTTPS response body access",
            ));
        }
        if (module.response_state
            || module.rpc_method
            || module.has_apollo_ads()
            || module.response_redirect_script().is_some())
            && (!origins.tls
                || !allow_body
                || !module.rules.iter().any(|r| {
                    r.response
                        && matches!(
                            r.action,
                            Action::Script {
                                body: Some(ScriptBody { binary: false, .. }),
                                ..
                            }
                        )
                }))
        {
            return Err(Error::config(
                "Response state and request metadata require an authorized HTTPS text response script",
            ));
        }
        if wasm.len() + module.wasm_aliases().len() != manifest.scripts.len()
            || wasm.values().map(Vec::len).sum::<usize>() > 8 << 20
        {
            return Err(Error::config(
                "Expected an exact set of WASM replacements up to 8 MiB",
            ));
        }
        let mut programs = vec![None; manifest.scripts.len()];
        let mut cache = TransformCache::default();
        for (index, key) in module.wasm_inputs() {
            let bytes = wasm
                .get(key)
                .ok_or_else(|| Error::config("Missing HTTP script replacement"))?;
            let program = cache
                .compile(bytes)
                .map_err(|_| Error::config("Invalid HTTP WASM replacement"))?;
            programs[index] = Some(program);
        }
        for &(alias, source) in module.wasm_aliases() {
            programs[alias] = programs[source].clone();
        }
        let programs = programs
            .into_iter()
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| Error::config("Missing WASM alias source"))?;
        for rule in &module.rules {
            if let Action::Script {
                index,
                kind: ScriptKind::Qx,
                body: Some(ScriptBody { binary: true, .. }),
                ..
            } = rule.action
                && (!programs[index].supports_http_binary()
                    || origins.tls == module.is_qx_http_response())
            {
                return Err(Error::config(
                    "QX binary response requires a matching origin and binary WASM export",
                ));
            }
        }
        self.replace(keys, Binding::Module(Box::new(module), programs));
        Ok(())
    }

    fn replace(&self, keys: HashSet<Scope>, binding: Binding) {
        let binding = Arc::new(binding);
        let mut bindings = self.programs.write();
        for key in keys {
            bindings.insert(key, Arc::clone(&binding));
        }
    }

    /// Remove a binding for subsequent requests, including on keep-alive connections.
    pub fn remove(&self, tag: &str, host: &str, port: u16) -> bool {
        self.remove_origin(tag, host, port, true)
    }

    pub fn remove_cleartext(&self, tag: &str, host: &str, port: u16) -> bool {
        self.remove_origin(tag, host, port, false)
    }

    fn remove_origin(&self, tag: &str, host: &str, port: u16, tls: bool) -> bool {
        let host = if tls {
            tls_host(host)
        } else {
            canonical_host(host)
        };
        host.is_some_and(|host| {
            self.programs
                .write()
                .remove(tag, &host, port, tls)
                .is_some()
        })
    }

    #[cfg(test)]
    fn snapshot(&self, tag: &str, host: &str, port: u16) -> Option<Arc<Binding>> {
        self.lookup(tag, host, port, true)
    }

    fn lookup(&self, tag: &str, host: &str, port: u16, tls: bool) -> Option<Arc<Binding>> {
        self.programs
            .read()
            .hosts(tag, port, tls)?
            .entries
            .get(host)
            .cloned()
    }

    pub(super) fn has_cleartext(&self, tag: &str, host: Option<&str>, port: u16) -> bool {
        self.programs
            .read()
            .hosts(tag, port, false)
            .is_some_and(|hosts| host.is_none_or(|host| hosts.entries.contains_key(host)))
    }
}

pub(super) struct Exchange<'a> {
    scripts: &'a MitmScripts,
    session: Option<&'a mut ResponseSession>,
    rpc_method: Option<RpcMetadata>,
    apollo_ads: Option<usize>,
    redirect_ready: bool,
    query_rewritten: bool,
    tls: bool,
    program: Option<Arc<Binding>>,
    matched: Vec<usize>,
    host: &'a str,
    port: u16,
    method: &'a Method,
    pub path: String,
}

impl<'a> Exchange<'a> {
    pub(super) fn cleartext(
        scripts: &'a MitmScripts,
        tag: &str,
        host: &'a str,
        port: u16,
        method: &'a Method,
        path: &str,
        headers: &HeaderMap,
    ) -> Option<Self> {
        let program = scripts.lookup(tag, host, port, false)?;
        let mut exchange = Self {
            scripts,
            session: None,
            rpc_method: None,
            apollo_ads: None,
            redirect_ready: false,
            query_rewritten: false,
            tls: false,
            program: Some(program),
            matched: Vec::new(),
            host,
            port,
            method,
            path: path.into(),
        };
        exchange.select_request(headers);
        Some(exchange)
    }

    pub fn new(
        ctx: &'a MitmContext<'_>,
        method: &'a Method,
        path: String,
        headers: &HeaderMap,
    ) -> Self {
        let scripts = ctx.scripts;
        let mut exchange = Self {
            scripts,
            session: None,
            rpc_method: None,
            apollo_ads: None,
            redirect_ready: false,
            query_rewritten: false,
            tls: ctx.tls(),
            program: scripts
                .lookup(ctx.tag, &ctx.host, ctx.port, ctx.tls())
                .filter(|binding| !ctx.tun_tls() || binding.permits_tcp()),
            matched: Vec::new(),
            host: &ctx.host,
            port: ctx.port,
            method,
            path,
        };
        exchange.select_request(headers);
        exchange
    }

    fn url(&self) -> Option<String> {
        super::forward::routing_url(self.tls, self.host, self.port, &self.path)
    }

    fn rewrite_url(&mut self, path: &str) {
        // A module must not be able to manufacture a host-approved match.
        self.query_rewritten |=
            self.path.split_once('?').map(|(_, q)| q) != path.split_once('?').map(|(_, q)| q);
        self.path.clear();
        self.path.push_str(path);
    }

    pub(super) fn attach_session(&mut self, session: &'a mut ResponseSession, headers: &HeaderMap) {
        self.session = session.prepare(self.program.as_ref(), headers);
    }

    #[cfg(test)]
    fn select(&mut self) {
        self.select_request(&HeaderMap::new());
    }

    fn select_request(&mut self, headers: &HeaderMap) {
        if let Some(Binding::Module(plan, _)) = self.program.as_deref()
            && let Some(url) = self.url()
        {
            self.matched = plan.matching(&url, &self.path, self.method.as_str(), headers);
            // A local reply ends processing. A later body rule must never
            // make a header-only reply wait for an upload.
            let mut rewritten = false;
            if let Some(i) = self.matched.iter().position(|&i| {
                let rule = &plan.rules[i];
                if rule.response {
                    return false;
                }
                match &rule.action {
                    Action::Local(_)
                    | Action::Script {
                        kind: ScriptKind::Echo,
                        ..
                    } => true,
                    Action::Rewrite(_, redirect) if !rewritten => {
                        rewritten = true;
                        redirect.is_some()
                    }
                    Action::AppSearch(..) => !rewritten,
                    _ => false,
                }
            }) {
                self.matched.truncate(i + 1);
            }
        }
    }

    pub fn needs_body(&self, response: bool) -> bool {
        self.accepts_body(response, None)
    }

    /// A projected QX response has no other actions. Drop the selection
    /// before decoding to preserve error and range representations in full.
    pub(super) fn select_response(&mut self, status: StatusCode, headers: &HeaderMap) {
        // Capture the original range before hop-by-hop filtering or a response
        // header rule can remove it. The script also checks the final headers.
        if self.redirect_ready
            && (status != StatusCode::OK || headers.contains_key("content-range"))
        {
            self.redirect_ready = false;
        }
        if !self.tls
            && !self.matched.is_empty()
            && matches!(self.program.as_deref(), Some(Binding::Module(plan, _)) if plan.is_qx_http_response())
            && (!status.is_success()
                || status.as_u16() == 206
                || headers.contains_key("content-range"))
        {
            self.matched.clear();
        }
    }

    /// A response can switch back to streaming only if no other transform
    /// needs the body. Header edits still run when the script is skipped.
    pub(super) fn response_script_limit(&self) -> Option<usize> {
        let Binding::Module(plan, _) = self.program.as_deref()? else {
            return None;
        };
        let mut limit = None;
        for &index in &self.matched {
            let rule = &plan.rules[index];
            if rule.response && rule.action.needs_body() {
                let Action::Script {
                    kind,
                    body: Some(spec),
                    ..
                } = rule.action
                else {
                    return None;
                };
                if kind != ScriptKind::Surge && !plan.is_qx_http_response() {
                    return None;
                }
                limit = Some(spec.max_bytes);
            }
        }
        limit
    }

    /// Surge skips oversized responses but must never pass an oversized
    /// request to the origin without running its selected request script.
    pub(super) fn upload_limit(&self) -> usize {
        let Some(Binding::Module(plan, _)) = self.program.as_deref() else {
            return BODY_LIMIT;
        };
        self.matched
            .iter()
            .find_map(|&i| {
                let rule = &plan.rules[i];
                if !rule.response
                    && let Action::Script {
                        kind: ScriptKind::Surge,
                        body: Some(spec),
                        ..
                    } = rule.action
                {
                    return Some(spec.max_bytes);
                }
                None
            })
            .unwrap_or(BODY_LIMIT)
    }

    pub(super) fn upload_exceeds_limit(&self, length: u64) -> bool {
        self.needs_body(false) && length > self.upload_limit() as u64
    }

    /// A known identity length can rule out every body script before any
    /// buffering. Compressed and chunked bodies are checked after decoding.
    pub fn accepts_body(&self, response: bool, length: Option<u64>) -> bool {
        let Some(Binding::Module(plan, _)) = self.program.as_deref() else {
            return false;
        };
        self.matched.iter().any(|&i| {
            let rule = &plan.rules[i];
            rule.response == response
                && match &rule.action {
                    Action::Script {
                        body: Some(spec),
                        kind,
                        ..
                    } => {
                        *kind == ScriptKind::Echo
                            || length.is_none_or(|n| n <= spec.max_bytes as u64)
                    }
                    action => action.needs_body(),
                }
        })
    }

    /// The guard spans the socket read, any decompression, the transform and the write.
    pub fn body_slot(&self) -> Option<parking_lot::MutexGuard<'a, ()>> {
        self.scripts.buffers.iter().find_map(Mutex::try_lock)
    }

    pub fn active(&self) -> bool {
        self.program.is_some()
    }

    pub(super) fn accepts_h2(&self) -> bool {
        self.tls
            && matches!(self.program.as_deref(), Some(Binding::Module(plan, _)) if plan.inspect_h2)
    }

    pub(super) fn stateful(&self) -> bool {
        self.session.is_some()
    }

    pub(super) fn response_sent(&mut self) {
        if let Some(session) = &mut self.session {
            session.commit(&self.scripts.state_bytes);
        }
    }

    fn evaluate(
        &self,
        program: &JsonTransform,
        headers: &HeaderMap,
        status: Option<StatusCode>,
        body: Option<(&[u8], ScriptBody)>,
        script: Option<ScriptInput<'_>>,
    ) -> std::result::Result<(Decision, Option<String>), ScriptError> {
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
        let mut input = nextjson::json!({
            "phase": if status.is_some() { "response" } else { "request" },
            "method": self.method.as_str(),
            "host": self.host,
            "port": self.port,
            "path": path,
            "user_agent": if status.is_none() { field("user-agent") } else { "" },
            "content_type": field("content-type"),
            "status": status.map_or(0, |s| s.as_u16()),
        });
        let mut separate_text = None;
        let mut separate_binary = None;
        if let Value::Object(fields) = &mut input {
            if let Some((bytes, spec)) = body {
                if spec.binary
                    && status.is_some()
                    && script.is_some()
                    && program.supports_http_binary()
                {
                    separate_binary = Some((bytes, spec.max_bytes));
                } else if spec.binary {
                    fields.insert(
                        "body_base64".into(),
                        Value::String(courierust::courierust_crypto::base64::encode(bytes)),
                    );
                } else {
                    let text = std::str::from_utf8(bytes).map_err(|_| ScriptError::Input)?;
                    if status.is_some() && program.supports_http_text() {
                        separate_text = Some(text);
                    } else {
                        fields.insert("body".into(), Value::String(text.to_owned()));
                    }
                }
            }
            if let Some(script) = &script {
                fields.insert(
                    "has_query".into(),
                    Value::Bool(path.len() != self.path.len()),
                );
                fields.insert("script_path".into(), Value::String(script.path.into()));
                if !self.tls
                    && separate_binary.is_some()
                    && status.is_some_and(|s| s.is_success())
                    && let Some(Binding::Module(plan, _)) = self.program.as_deref()
                    && plan.is_qx_http_response()
                {
                    fields.insert("qx_user_agent_match".into(), true.into());
                }
                if self.tls
                    && !self.query_rewritten
                    && body.is_some()
                    && status.is_some_and(|s| s.is_success())
                    && let Some(Binding::Module(plan, _)) = self.program.as_deref()
                    && let Some((key, value)) = plan.query_match(script.index, &self.path)
                {
                    fields.insert("query_key".into(), key.into());
                    if let Some(value) = value {
                        fields.insert("query_value".into(), value.into());
                    }
                }
                let text_response = status.is_some_and(|s| s.is_success())
                    && body.is_some_and(|(_, spec)| !spec.binary);
                // One coarse timestamp for the entire invocation. Guests do
                // not need a clock import or access to the response headers.
                if text_response
                    && let Ok(now) =
                        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                {
                    fields.insert("unix_seconds".into(), now.as_secs().into());
                }
                if text_response && self.apollo_ads == Some(script.index) {
                    fields.insert("apollo_ad_operation".into(), true.into());
                }
                if script.redirect {
                    fields.insert("response_redirect".into(), true.into());
                }
                if text_response && let Some(method) = &self.rpc_method {
                    fields.insert("rpc_method".into(), Value::String(method.name.to_string()));
                    if let Some((index, condition)) = &method.matched
                        && *index == script.index
                    {
                        match condition {
                            RpcCondition::UserAgentPrefix(prefix) => {
                                // The host's configured constant, never the wire value.
                                fields.insert(
                                    "rpc_user_agent_prefix".into(),
                                    Value::String(prefix.to_string()),
                                );
                            }
                            RpcCondition::EmptyEnv => {
                                fields.insert("rpc_env_empty".into(), Value::Bool(true));
                            }
                        }
                    }
                }
                if let Some(arg) = script.argument {
                    fields.insert("argument".into(), Value::String(arg.into()));
                }
                if let Some((session, index)) = script.state {
                    fields.insert("state".into(), session.input(index));
                }
            }
        }
        let json = nextjson::to_string(&input).map_err(|_| ScriptError::Input)?;
        drop(input);
        if let Some((bytes, limit)) = separate_binary {
            let (body, _) = program.run_http_binary(json, bytes, limit)?;
            return Ok((
                Decision::Forward {
                    body,
                    path: None,
                    changes: Vec::new(),
                },
                None,
            ));
        }
        let input = match separate_text {
            Some(text) => TransformInput::http_text(json, text),
            None => json.into(),
        };
        let spec = body.map(|(_, spec)| spec);
        let limit = MAX_HEAD
            + spec.map_or(0, |s| {
                if s.binary {
                    s.max_bytes.div_ceil(3) * 4
                } else {
                    s.max_bytes
                }
            });
        let stateful = script.is_some_and(|script| script.state.is_some());
        let limit = limit + if stateful { state::MAX_STATE * 6 } else { 0 };
        program.run(input, 16 << 20, 10_000_000, limit, |text, _| {
            script_output(
                text,
                status.is_some(),
                spec,
                stateful,
                separate_text.is_some(),
            )
        })
    }

    /// True means a complete local response has been sent. Close the client
    /// connection in this case, since either peer can have unread body bytes.
    pub fn handled(
        &mut self,
        client: &mut impl Write,
        headers: &mut HeaderMap,
        status: Option<StatusCode>,
        body: Option<&mut Vec<u8>>,
    ) -> Result<bool> {
        let Some(reply) = self.process(headers, status, body) else {
            return Ok(false);
        };
        self.respond(client, &reply)
    }

    pub(super) fn process(
        &mut self,
        headers: &mut HeaderMap,
        status: Option<StatusCode>,
        body: Option<&mut Vec<u8>>,
    ) -> Option<Local> {
        self.process_message(headers, status, body, false)
    }

    // The HTTP/2 buffer may have DATA without a Content-Length. Decoding or
    // rewriting input can also remove evidence of a nonempty wire body.
    pub(super) fn process_message(
        &mut self,
        headers: &mut HeaderMap,
        status: Option<StatusCode>,
        body: Option<&mut Vec<u8>>,
        upload: bool,
    ) -> Option<Local> {
        let program = self.program.clone()?;
        if status.is_none()
            && body
                .as_ref()
                .is_some_and(|data| self.upload_exceeds_limit(data.len() as u64))
        {
            return Some(Local {
                code: StatusCode::PAYLOAD_TOO_LARGE,
                body: Arc::from(&b"HTTP policy body exceeds limit"[..]),
                fields: vec![],
            });
        }
        let result = match &*program {
            // A newly excluded origin needs a fresh CONNECT. Never forward a
            // decrypted keep-alive request under an opaque tunnel binding.
            Binding::Tunnel => None,
            Binding::Wasm(wasm) => self
                .evaluate(wasm, headers, status, None, None)
                .ok()
                .and_then(|(d, _)| self.apply(d, headers, None)),
            Binding::Module(plan, wasm) => self.run(plan, wasm, headers, status, body, upload),
        };
        result.unwrap_or_else(|| {
            Some(Local {
                code: StatusCode::BAD_GATEWAY,
                body: Arc::from(&b"HTTP policy failed"[..]),
                fields: vec![],
            })
        })
    }

    fn apply(
        &mut self,
        decision: Decision,
        headers: &mut HeaderMap,
        buffer: Option<&mut Vec<u8>>,
    ) -> Option<Option<Local>> {
        match decision {
            // Only run() has the reviewed module, script and request scope.
            Decision::Redirect(_) => None,
            Decision::Forward {
                path,
                changes,
                body,
            } => {
                if let Some(value) = body {
                    *buffer? = value;
                }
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
                Some(None)
            }
            Decision::Respond(code, body, json) => Some(Some(Local {
                code,
                body: body.into_bytes().into(),
                fields: if json {
                    vec![(
                        HeaderName::from_static("content-type"),
                        HeaderValue::from_static("application/json"),
                    )]
                } else {
                    vec![]
                },
            })),
        }
    }

    fn run(
        &mut self,
        plan: &HttpModule,
        programs: &[Arc<JsonTransform>],
        headers: &mut HeaderMap,
        status: Option<StatusCode>,
        mut body: Option<&mut Vec<u8>>,
        upload: bool,
    ) -> Option<Option<Local>> {
        let mut rewritten = false;
        let mut path_changed = false;
        let mut requested_encoding = None;
        let mut calls = 0;
        let mut json_calls = 0;
        let mut updates = Vec::new();
        if status.is_none() {
            self.redirect_ready = self.tls
                && *self.method == Method::GET
                && plan.response_redirect_script().is_some()
                && empty_upload(headers, upload, body.as_deref())
                && !headers.contains_key("range");
        }
        let apollo = if status.is_none() && self.tls {
            self.apollo_ads = None;
            plan.apollo_match(headers)
        } else {
            None
        };
        let original = if status.is_none() && self.tls && !plan.rpc_conditions.is_empty() {
            rpc_method(headers)
                .and_then(|name| plan.rpc_conditions.get_key_value(name))
                .filter(|(_, (_, test))| rpc_condition_matches(test, headers))
        } else {
            None
        };
        for n in 0..self.matched.len() {
            let rule = &plan.rules[self.matched[n]];
            if rule.response != status.is_some() {
                continue;
            }
            match &rule.action {
                Action::Local(reply) => return Some(Some(reply.clone())),
                Action::File(..) => return None,
                Action::AppSearch(sub, app) if !rewritten => {
                    if !self.tls || *self.method != Method::GET || !plan.permits_app_search(*app) {
                        return None;
                    }
                    let location = app.location(sub, &self.url()?)?;
                    return Some(Some(external_redirect(
                        StatusCode::FOUND,
                        &location,
                        headers,
                        upload,
                        body.as_deref(),
                    )?));
                }
                Action::Rewrite(sub, redirect) if !rewritten => {
                    let url = self.url()?;
                    let new = sub.apply(&url, 8192, true)?;
                    if !new.bytes().all(|c| c.is_ascii_graphic())
                        || new.contains('\\')
                        || new.starts_with("//")
                    {
                        return None;
                    }
                    if let Some(code) = redirect
                        && plan.permits_redirect(&new)
                    {
                        if !matches!(self.method.as_str(), "GET" | "HEAD") {
                            return None;
                        }
                        return Some(Some(external_redirect(
                            *code,
                            &new,
                            headers,
                            upload,
                            body.as_deref(),
                        )?));
                    }
                    if new.contains('#') {
                        return None;
                    }
                    let path = if new.starts_with('/') {
                        new.as_str()
                    } else {
                        let parsed = crate::common::http::parse_url(&new).ok()?;
                        if parsed.scheme != if self.tls { "https" } else { "http" } {
                            return None;
                        }
                        if parsed.port != self.port
                            || tls_host(&parsed.host).as_deref() != Some(self.host)
                        {
                            return None;
                        }
                        if let Some(code) = redirect {
                            return Some(Some(redirect_reply(*code, &new)?));
                        }
                        self.rewrite_url(parsed.path_and_query.as_str());
                        if !self.path.starts_with('/') || self.path.starts_with("//") {
                            return None;
                        }
                        rewritten = true;
                        continue;
                    };
                    if let Some(code) = redirect {
                        return Some(Some(redirect_reply(*code, path)?));
                    }
                    self.rewrite_url(path);
                    rewritten = true;
                }
                Action::Rewrite(..) | Action::AppSearch(..) => (),
                Action::Header(name, HeaderEdit::Replace(value))
                    if name.as_str() == "accept-encoding" =>
                {
                    if headers.contains_key("accept-encoding") {
                        requested_encoding = Some(value);
                    }
                }
                Action::Header(name, edit) => edit_header(headers, name, edit)?,
                Action::Body(pairs) => {
                    let Some(text) = body.as_deref_mut() else {
                        continue;
                    };
                    for pair in pairs {
                        *text = pair
                            .apply(std::str::from_utf8(text).ok()?, BODY_LIMIT, false)?
                            .into_bytes();
                    }
                }
                Action::Json(filter) => {
                    let Some(bytes) = body.as_deref_mut() else {
                        continue;
                    };
                    json_calls += 1;
                    if json_calls > 4 {
                        return None;
                    }
                    *bytes = filter.apply(bytes)?;
                }
                Action::Script {
                    index,
                    body: needs,
                    argument,
                    kind,
                } => {
                    let input = match (needs, body.as_deref()) {
                        (Some(spec), bytes)
                            if (*kind == ScriptKind::Echo
                                || (*kind == ScriptKind::Surge && status.is_none()))
                                && bytes.is_none_or(|b| b.len() > spec.max_bytes) =>
                        {
                            return None;
                        }
                        (Some(_), None) => continue,
                        (Some(spec), Some(bytes)) if bytes.len() > spec.max_bytes => continue,
                        (Some(spec), Some(bytes)) => Some((bytes.as_slice(), *spec)),
                        _ => None,
                    };
                    calls += 1;
                    if calls > 4 {
                        return None;
                    }
                    let state = self.session.as_deref().filter(|_| {
                        status.is_some_and(|code| code.is_success())
                            && input.is_some_and(|(_, spec)| !spec.binary)
                    });
                    let redirect = self.redirect_ready
                        && status == Some(StatusCode::OK)
                        && plan.response_redirect_script() == Some(*index)
                        && input.is_some_and(|(_, spec)| !spec.binary)
                        && !headers.contains_key("content-range");
                    let (d, update) = self
                        .evaluate(
                            &programs[*index],
                            headers,
                            status,
                            input,
                            Some(ScriptInput {
                                index: *index,
                                path: &plan.manifest.scripts[*index],
                                argument: argument.as_deref(),
                                redirect,
                                state: state.map(|session| (session, *index)),
                            }),
                        )
                        .ok()?;
                    if *kind == ScriptKind::Echo && !matches!(d, Decision::Respond(..)) {
                        return None;
                    }
                    if let Decision::Redirect(location) = d {
                        if !redirect || update.is_some() {
                            return None;
                        }
                        // The guest never receives the list of trusted destinations.
                        // A link outside it must leave the origin page available.
                        if !plan.permits_response_redirect(*index, &location) {
                            continue;
                        }
                        let reply = private_redirect(StatusCode::FOUND, &location)?;
                        #[cfg(test)]
                        if std::env::var_os("CORDUIT_REPORT_HTTP_SCRIPTS").is_some() {
                            eprintln!(
                                "Redirected HTTP response: {}",
                                plan.manifest.scripts[*index]
                            );
                        }
                        return Some(Some(reply));
                    }
                    #[cfg(test)]
                    if status.is_some()
                        && let Some((original, _)) = input
                        && let Decision::Forward {
                            body: Some(out), ..
                        } = &d
                        && out.as_slice() != original
                        && std::env::var_os("CORDUIT_REPORT_HTTP_SCRIPTS").is_some()
                    {
                        eprintln!("Changed HTTP response: {}", plan.manifest.scripts[*index]);
                    }
                    path_changed |= matches!(&d, Decision::Forward { path: Some(_), .. });
                    if let Some(reply) = self.apply(d, headers, body.as_deref_mut())? {
                        return Some(Some(reply));
                    }
                    if let Some(value) = update {
                        updates.push((*index, value));
                    }
                }
            }
        }
        if rewritten || path_changed {
            self.select_request(headers);
        }
        // Decide after any URL rewrite. Only advertise extra encodings when
        // the final response is decoded or rejected before reaching the client.
        if status.is_none() {
            self.redirect_ready &= !rewritten
                && !path_changed
                && empty_upload(headers, upload, body.as_deref())
                && !headers.contains_key("range");
            let inspect = self.needs_body(true);
            let encoding = requested_encoding.filter(|value| {
                value.as_bytes() == b"identity"
                    || inspect
                        && self.response_script_limit().is_none()
                        && *self.method != Method::HEAD
                        && !headers.contains_key("range")
            });
            if inspect || encoding.is_some() {
                headers.insert(
                    HeaderName::from_static("accept-encoding"),
                    encoding
                        .cloned()
                        .unwrap_or_else(|| HeaderValue::from_static("identity")),
                );
            }
        }
        if let Some(pair) = apollo
            && plan.apollo_match(headers) == Some(pair)
        {
            self.apollo_ads = Some(pair.0);
        }
        if status.is_none() && plan.rpc_method && self.tls {
            // Request rewrites cannot manufacture a successful test. The
            // condition must match both the incoming and forwarded headers.
            self.rpc_method = rpc_method(headers).map(|name| RpcMetadata {
                name: name.into(),
                matched: original
                    .filter(|(initial, (_, test))| {
                        initial.as_ref() == name && rpc_condition_matches(test, headers)
                    })
                    .map(|(_, approved)| approved.clone()),
            });
        }
        if let Some(session) = &mut self.session
            && status.is_some()
        {
            session.stage(updates);
        }
        Some(None)
    }

    pub(super) fn local_headers(reply: &Local) -> Result<HeaderMap> {
        let Local {
            code,
            body,
            fields: extra,
        } = reply;
        let mut fields = simple_headers(body.len(), false)?;
        if matches!(code.as_u16(), 204 | 304) {
            fields.remove("content-length");
        }
        fields.insert(
            HeaderName::from_static("cache-control"),
            HeaderValue::from_static("no-store"),
        );
        fields.insert(
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        );
        for (name, value) in extra {
            fields.insert(name.clone(), value.clone());
        }
        Ok(fields)
    }

    pub(super) fn respond(&self, client: &mut impl Write, reply: &Local) -> Result<bool> {
        let fields = Self::local_headers(reply)?;
        let mut head = Vec::new();
        h1::write_response_head(&mut head, reply.code, Version::HTTP_11, &fields)
            .map_err(|_| Error::protocol("Cannot encode local HTTP response"))?;
        client.write_all(&head)?;
        if *self.method != Method::HEAD {
            client.write_all(&reply.body)?;
        }
        client.flush()?;
        Ok(true)
    }
}

fn rpc_method(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all("methodname");
    let value = values.next()?.to_str().ok()?;
    (values.next().is_none() && http_module::valid_rpc_method(value)).then_some(value)
}

struct RpcMetadata {
    name: Box<str>,
    matched: Option<(usize, RpcCondition)>,
}

fn rpc_condition_matches(test: &RpcCondition, headers: &HeaderMap) -> bool {
    match test {
        RpcCondition::UserAgentPrefix(prefix) => {
            let mut values = headers.get_all("user-agent");
            values.next().is_some_and(|v| {
                v.as_bytes()
                    .get(..prefix.len())
                    .is_some_and(|s| s.eq_ignore_ascii_case(prefix.as_bytes()))
            }) && values.next().is_none()
        }
        RpcCondition::EmptyEnv => {
            let mut values = headers.get_all("env");
            values.next().is_none_or(|v| v.as_bytes().is_empty()) && values.next().is_none()
        }
    }
}

fn redirect_reply(code: StatusCode, url: &str) -> Option<Local> {
    Some(Local {
        code,
        body: Arc::from([]),
        fields: vec![(
            HeaderName::from_static("location"),
            HeaderValue::from_bytes(url.as_bytes()).ok()?,
        )],
    })
}

// Only return a Location. Never replay an upload or use this permission to
// change the dial destination. Check original framing and transformed bytes.
fn external_redirect(
    code: StatusCode,
    location: &str,
    headers: &HeaderMap,
    upload: bool,
    body: Option<&Vec<u8>>,
) -> Option<Local> {
    if !empty_upload(headers, upload, body) {
        return None;
    }
    private_redirect(code, location)
}

fn empty_upload(headers: &HeaderMap, upload: bool, body: Option<&Vec<u8>>) -> bool {
    !upload
        && !headers.contains_key("transfer-encoding")
        && headers
            .get_all("content-length")
            .all(|v| v.as_bytes() == b"0")
        && body.is_none_or(Vec::is_empty)
}

fn private_redirect(code: StatusCode, location: &str) -> Option<Local> {
    let mut reply = redirect_reply(code, location)?;
    reply.fields.push((
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    ));
    Some(reply)
}

fn edit_header(headers: &mut HeaderMap, name: &HeaderName, edit: &HeaderEdit) -> Option<()> {
    let key = name.as_str();
    match edit {
        HeaderEdit::Delete => {
            headers.remove(key);
        }
        HeaderEdit::Add(value) => {
            if key == "user-agent" && headers.contains_key(key) {
                return None;
            }
            headers.append(name.clone(), value.clone());
        }
        HeaderEdit::Replace(value) => {
            if headers.contains_key(key) {
                headers.insert(name.clone(), value.clone());
            }
        }
        HeaderEdit::Substitute(sub) => {
            let values = headers
                .get_all(key)
                .map(|value| {
                    let text = sub.apply(value.to_str().ok()?, 4096, false)?;
                    HeaderValue::from_bytes(text.as_bytes()).ok()
                })
                .collect::<Option<Vec<_>>>()?;
            headers.remove(key);
            for value in values {
                headers.append(name.clone(), value);
            }
        }
    }
    Some(())
}

struct ScriptInput<'a> {
    index: usize,
    path: &'a str,
    argument: Option<&'a str>,
    redirect: bool,
    state: Option<(&'a ResponseSession, usize)>,
}

enum Decision {
    Redirect(String),
    Forward {
        path: Option<String>,
        body: Option<Vec<u8>>,
        changes: Vec<(HeaderName, Option<HeaderValue>)>,
    },
    Respond(StatusCode, String, bool),
}

#[cfg(test)]
fn decision(text: &str, response: bool, spec: Option<ScriptBody>) -> Option<Decision> {
    parse_decision(&codec::json(text).ok()?, response, spec)
}

// A NUL cannot occur literally in JSON. A missing separator means preserve
// the original body, while a final separator replaces it with zero bytes.
fn script_output(
    text: &str,
    response: bool,
    spec: Option<ScriptBody>,
    stateful: bool,
    separate_text: bool,
) -> std::result::Result<(Decision, Option<String>), ScriptError> {
    let (json, replacement) = match text.split_once('\0') {
        Some((json, body)) if separate_text => (json, Some(body)),
        Some(_) => return Err(ScriptError::Output),
        None => (text, None),
    };
    let mut doc = codec::json(json).map_err(|_| ScriptError::Output)?;
    let update = if stateful {
        state::take_update(&mut doc)?
    } else {
        None
    };
    let mut action = parse_decision(&doc, response, spec).ok_or(ScriptError::Output)?;
    if let Some(text) = replacement {
        let Decision::Forward { body, .. } = &mut action else {
            return Err(ScriptError::Output);
        };
        if !response
            || body.is_some()
            || !spec.is_some_and(|s| !s.binary && text.len() <= s.max_bytes)
        {
            return Err(ScriptError::Output);
        }
        *body = Some(text.as_bytes().to_vec());
    }
    Ok((action, update))
}

fn parse_decision(doc: &Value, response: bool, spec: Option<ScriptBody>) -> Option<Decision> {
    let fields = doc.as_object()?;
    match fields.get("action")?.as_str()? {
        "redirect" if response && fields.len() == 2 && spec.is_some_and(|s| !s.binary) => {
            let location = fields.get("location")?.as_str()?;
            if location.len() > 8192
                || !location.starts_with("https://")
                || !location.bytes().all(|b| b.is_ascii_graphic() && b != b'\\')
            {
                return None;
            }
            Some(Decision::Redirect(location.into()))
        }
        "respond" if fields.len() == 3 || fields.len() == 4 => {
            let status =
                u16::try_from(crate::common::json_map::exact_u64(fields.get("status")?)?).ok()?;
            if !matches!(
                status,
                200 | 400 | 403 | 404 | 410 | 429 | 451 | 500 | 502 | 503
            ) {
                return None;
            }
            let body = fields
                .get("body")?
                .as_str()
                .filter(|s| s.len() <= BODY_LIMIT)?;
            let json = fields.len() == 4;
            if json
                && (fields.get("content_type")?.as_str()? != "application/json"
                    || codec::json(body).is_err())
            {
                return None;
            }
            Some(Decision::Respond(
                StatusCode::from_u16(status),
                body.to_owned(),
                json,
            ))
        }
        "forward" => {
            if fields
                .keys()
                .any(|key| !matches!(key, "action" | "path" | "headers" | "body" | "body_base64"))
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
                    if !http_module::header_allowed(name, response) {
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
            let body = match (fields.get("body"), fields.get("body_base64"), spec) {
                (None, None, _) => None,
                (Some(v), None, Some(s)) if !s.binary => Some(
                    v.as_str()
                        .filter(|text| text.len() <= s.max_bytes)?
                        .as_bytes()
                        .to_vec(),
                ),
                (None, Some(v), Some(s)) if s.binary => {
                    let encoded = v
                        .as_str()
                        .filter(|v| v.len() <= s.max_bytes.div_ceil(3) * 4)?;
                    Some(
                        crate::crypto::codec::base64_decode(encoded)
                            .filter(|v| v.len() <= s.max_bytes)?,
                    )
                }
                _ => return None,
            };
            Some(Decision::Forward {
                path,
                changes,
                body,
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod response_tests;

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    // A real module with two data records and a transform that scans the test
    // input for the four bytes "resp". No assumptions about JSON key order.
    pub fn fixture(request: &str, response: &str) -> Vec<u8> {
        fixture_on(*b"resp", request, response)
    }

    pub fn fixture_on(marker: [u8; 4], request: &str, response: &str) -> Vec<u8> {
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
        body.extend(leb(u32::from_le_bytes(marker) as u64));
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
            r#"{"action":"respond","status":200.5,"body":""}"#,
            r#"{"action":"respond","status":200,"body":"{}","content_type":"text/html"}"#,
            r#"{"action":"respond","status":200,"body":"{","content_type":"application/json"}"#,
            r#"{"action":"respond","status":200,"body":"{}","other":"application/json"}"#,
        ] {
            assert!(decision(bad, false, None).is_none(), "{bad}");
            assert!(decision(bad, true, None).is_none(), "{bad}");
        }
        assert!(decision(r#"{"action":"forward","path":"/a"}"#, true, None).is_none());
    }

    #[test]
    fn module_binding_is_atomic_scoped_and_retains_the_snapshot() {
        let scripts = MitmScripts::default();
        let plan = || {
            HttpModule::parse(
                r#"[Rewrite]
^https://a\.test/ad - reject-dict
[Map Local]
^https://a\.test/asset data-type=base64 data=AP8= status-code=200
[URL Rewrite]
^https://a\.test/v1/(.*) /v2/$1 307
^https://a\.test/bad https://other.test/bad header
[MITM]
hostname = %APPEND% a.test, -skip.a.test, *.a.test"#,
            )
            .unwrap()
        };
        let hosts = ["a.test".into(), "b.a.test".into()];
        scripts
            .install_module("app", &hosts, 443, plan(), &HashMap::new(), false)
            .unwrap();
        let original = scripts.snapshot("app", "a.test", 443).unwrap();
        assert!(Arc::ptr_eq(
            &original,
            &scripts.snapshot("app", "b.a.test", 443).unwrap()
        ));
        for rejected in ["a.test.", "other.test", "skip.a.test", "*.a.test"] {
            assert!(
                scripts
                    .install_module(
                        "app",
                        &["a.test".into(), rejected.into()],
                        443,
                        plan(),
                        &HashMap::new(),
                        false
                    )
                    .is_err()
            );
            assert!(Arc::ptr_eq(
                &original,
                &scripts.snapshot("app", "a.test", 443).unwrap()
            ));
        }
        assert!(scripts.remove("app", "a.test", 443));
        let request = |path: &str, method: &Method| {
            let mut exchange = Exchange {
                tls: true,
                scripts: &scripts,
                program: Some(original.clone()),
                session: None,
                rpc_method: None,
                apollo_ads: None,
                redirect_ready: false,
                query_rewritten: false,
                matched: vec![],
                host: "a.test",
                port: 443,
                method,
                path: path.into(),
            };
            exchange.select();
            let mut out = vec![];
            let handled = exchange
                .handled(&mut out, &mut HeaderMap::new(), None, None)
                .unwrap();
            assert_eq!(handled, !out.is_empty());
            out
        };
        assert!(request("/ad", &Method::GET).ends_with(b"\r\n\r\n{}"));
        assert!(request("/asset", &Method::GET).ends_with(b"\r\n\r\n\x00\xff"));
        assert!(request("/asset", &Method::HEAD).ends_with(b"\r\n\r\n"));
        let redirect = String::from_utf8(request("/v1/users?id=2", &Method::GET))
            .unwrap()
            .to_ascii_lowercase();
        assert!(
            redirect.starts_with("http/1.1 307")
                && redirect.contains("location: /v2/users?id=2\r\n")
        );
        assert!(request("/bad", &Method::GET).starts_with(b"HTTP/1.1 502"));
        assert!(request("/safe", &Method::GET).is_empty());
    }

    #[test]
    fn map_local_caps_distinct_urls_and_total_snapshot_bytes() {
        use crate::engine::http_module::FILE_BUDGET;
        let url = |i| format!("https://assets.test/{i}.bin");
        let plan = |n| {
            let mut text = String::from("[Map Local]\n");
            for i in 0..n {
                text.push_str(&format!("^https://a[.]test/{i}$ data={}\n", url(i)));
            }
            HttpModule::parse(&text)
        };
        assert_eq!(plan(64).unwrap().manifest().files.len(), 64);
        assert!(plan(65).is_err());
        let count = FILE_BUDGET / BODY_LIMIT;
        for extra in [0, 1] {
            let mut files: HashMap<_, _> =
                (0..count).map(|i| (url(i), vec![0; BODY_LIMIT])).collect();
            files.insert(url(count), vec![0; extra]);
            assert_eq!(
                plan(count + 1).unwrap().with_files(files).is_ok(),
                extra == 0
            );
        }
    }

    #[test]
    fn remote_map_local_requires_a_complete_snapshot_and_reuses_the_bytes() {
        let scripts = MitmScripts::default();
        let url = "https://assets.test/mock.png?rev=4";
        let text = format!(
            r#"[Map Local]
^https://a[.]test/one data="{url}" update-interval=-1
^https://a[.]test/two data-type=file data={url} update-interval=42 header="Content-Type: image/webp"
[MITM]
hostname = a.test"#
        );
        let plan = || HttpModule::parse(&text).unwrap();
        let files = |data| HashMap::from([(url.to_owned(), data)]);
        let install = |module| {
            scripts.install_module(
                "app",
                &["a.test".to_owned()],
                443,
                module,
                &HashMap::new(),
                false,
            )
        };
        let reviewed = plan();
        assert_eq!(reviewed.manifest().files.len(), 1);
        assert_eq!(reviewed.manifest().files[0].update_interval, -1);
        assert!(plan().with_files(HashMap::new()).is_err());
        assert!(plan().with_files(files(vec![0; BODY_LIMIT + 1])).is_err());
        assert!(
            plan()
                .with_files(HashMap::from([("https://other.test/".into(), vec![])]))
                .is_err()
        );
        let invalid = text.replace("update-interval=-1", "status-code=204");
        assert!(
            HttpModule::parse(&invalid)
                .unwrap()
                .with_files(files(vec![1]))
                .is_err()
        );
        let module = reviewed.with_files(files(vec![0, 0xff])).unwrap();
        let (Action::Local(one), Action::Local(two)) =
            (&module.rules[0].action, &module.rules[1].action)
        else {
            panic!("unresolved Map Local file");
        };
        assert!(Arc::ptr_eq(&one.body, &two.body));
        install(module).unwrap();
        let snapshot = scripts.snapshot("app", "a.test", 443).unwrap();
        assert!(install(plan()).is_err());
        assert!(Arc::ptr_eq(
            &snapshot,
            &scripts.snapshot("app", "a.test", 443).unwrap()
        ));
        // Refresh the binding while an earlier exchange still holds its own snapshot.
        install(plan().with_files(files(vec![1, 2, 3])).unwrap()).unwrap();
        let current = scripts.snapshot("app", "a.test", 443).unwrap();
        assert!(!Arc::ptr_eq(&current, &snapshot));
        let Binding::Module(updated, _) = &*current else {
            panic!("missing updated module")
        };
        for rule in &updated.rules {
            let Action::Local(reply) = &rule.action else {
                panic!("unresolved updated rule")
            };
            assert_eq!(&*reply.body, &[1, 2, 3]);
        }
        for (path, mime) in [("/one", "image/png"), ("/two", "image/webp")] {
            let mut exchange = Exchange {
                tls: true,
                scripts: &scripts,
                program: Some(snapshot.clone()),
                session: None,
                rpc_method: None,
                apollo_ads: None,
                redirect_ready: false,
                query_rewritten: false,
                matched: vec![],
                host: "a.test",
                port: 443,
                method: &Method::GET,
                path: path.into(),
            };
            exchange.select();
            let mut out = vec![];
            assert!(
                exchange
                    .handled(&mut out, &mut HeaderMap::new(), None, None)
                    .unwrap()
            );
            assert!(out.ends_with(b"\r\n\r\n\0\xff"));
            let headers = std::str::from_utf8(&out[..out.len() - 2])
                .unwrap()
                .to_ascii_lowercase();
            assert!(headers.contains(&format!("content-type: {mime}\r\n")));
            assert!(headers.contains("content-length: 2\r\n"));
        }
    }

    #[test]
    fn path_exclusions_control_redirects_and_header_changes() {
        let text = r"hostname = *.test, -private.test
(^https?:\/\/[\w-]+\.test\/(?!skip).+?)&remove=1(&.+?),drop,(.+) url 302 $1$2$3
^https?:\/\/[\w-]+\.test\/(?!(skip|watch\?)).+&ad url reject-200
^https://a\.test/ url request-header (\r\n)User-Agent:.+(\r\n) request-header $1User-Agent: Mobile Browser$2";
        let scripts = MitmScripts::default();
        scripts
            .install_module(
                "test",
                &["a.test".to_owned()],
                443,
                HttpModule::parse(text).unwrap(),
                &HashMap::new(),
                false,
            )
            .unwrap();
        for (path, status) in [
            ("/watch?q=1&remove=1&x=y,drop,z", 302),
            ("/play?q=x&ad", 200),
            ("/watch?q=x&ad", 0),
            ("/skip?q=1&remove=1&x=y,drop,z&ad", 0),
        ] {
            let mut exchange = Exchange {
                tls: true,
                scripts: &scripts,
                program: scripts.snapshot("test", "a.test", 443),
                session: None,
                rpc_method: None,
                apollo_ads: None,
                redirect_ready: false,
                query_rewritten: false,
                matched: vec![],
                host: "a.test",
                port: 443,
                method: &Method::GET,
                path: path.into(),
            };
            let mut headers = HeaderMap::new();
            headers.insert(
                HeaderName::from_static("user-agent"),
                HeaderValue::from_static("Old"),
            );
            exchange.select();
            let mut out = Vec::new();
            assert_eq!(
                exchange
                    .handled(&mut out, &mut headers, None, None)
                    .unwrap(),
                status != 0,
                "{path}"
            );
            if status == 0 {
                assert_eq!(
                    headers.get("user-agent").unwrap().as_bytes(),
                    b"Mobile Browser"
                );
            } else {
                let response = String::from_utf8(out).unwrap().to_ascii_lowercase();
                assert!(response.starts_with(&format!("http/1.1 {status}")));
                if status == 302 {
                    assert!(
                        response.contains("location: https://a.test/watch?q=1&x=yz\r\n"),
                        "{response}"
                    );
                }
            }
        }
    }

    #[test]
    fn scoped_map_local_and_rewrites_use_the_http_exchange() {
        use super::super::HttpModule as Static;
        let scripts = MitmScripts::default();
        let text = r#"[URL Rewrite]
^https://img\.test/media/([^?]+)\?(.*)name=(small|large)(.*)$ https://img.test/media/$1?$2name=orig$4 header
[Header Rewrite]
^https://img\.test/ header-add Accept image/png
^https://img\.test/ header-add Accept image/webp
^https://img\.test/ header-replace DNT 1
http-response name=orig header-del Server
[Map Local]
^https://img\.test/static data-type=tiny-gif
[MITM]
hostname = %APPEND% -private.test, *.test"#;
        let plan = Static::compile(text, "IMG.test.", 443, false).unwrap();
        assert_eq!(plan.report().accepted, [2, 4, 5, 6, 7, 9]);
        assert!(Static::compile(text, "private.test", 443, true).is_err());
        scripts.install_http("app", plan).unwrap();
        let mut exchange = Exchange {
            tls: true,
            scripts: &scripts,
            program: scripts.snapshot("app", "img.test", 443),
            session: None,
            rpc_method: None,
            apollo_ads: None,
            redirect_ready: false,
            query_rewritten: false,
            matched: Vec::new(),
            host: "img.test",
            port: 443,
            method: &Method::GET,
            path: "/media/id?format=jpg&name=small&x=1".into(),
        };
        exchange.select();
        let mut headers = HeaderMap::new();
        assert!(
            !exchange
                .handled(&mut Vec::new(), &mut headers, None, None)
                .unwrap()
        );
        assert_eq!(exchange.path, "/media/id?format=jpg&name=orig&x=1");
        assert_eq!(headers.get_all("accept").count(), 2);
        assert!(!headers.contains_key("dnt"));
        headers.insert(
            HeaderName::from_static("server"),
            HeaderValue::from_static("origin"),
        );
        assert!(
            !exchange
                .handled(&mut Vec::new(), &mut headers, Some(StatusCode::OK), None)
                .unwrap()
        );
        assert!(!headers.contains_key("server"));
        for bad in ["https://img.test.evil/", "//evil/", "/x#fragment", "/$5"] {
            assert!(
                Static::compile(
                    &format!("[URL Rewrite]\n^https://img.test/ {bad} header"),
                    "img.test",
                    443,
                    false
                )
                .is_err()
            );
        }
        let excessive = format!(
            "[Header Rewrite]\n{}",
            format!("^https header-add Accept {}\n", "a".repeat(4096)).repeat(4)
        );
        assert!(Static::compile(&excessive, "img.test", 443, false).is_err());
    }

    #[test]
    #[ignore = "set CORDUIT_CLASH_SAMPLES to the directory containing the ClashModule documents"]
    fn host_supplied_clash_exchanges() {
        let dir = std::path::PathBuf::from(std::env::var_os("CORDUIT_CLASH_SAMPLES").unwrap());
        let scripts = MitmScripts::default();
        // The UC snapshot's URL expressions and declared MITM hosts disagree.
        // Matching a URL must never implicitly authorize its origin.
        let mismatched = std::fs::read_to_string(dir.join("clash-source-sg-179.txt")).unwrap();
        let (_, plan) =
            crate::engine::ProfileEdits::parse_module(&mismatched, &Default::default()).unwrap();
        assert!(
            scripts
                .install_module(
                    "test",
                    &["open-cms-api.uc.cn".into()],
                    443,
                    plan.unwrap(),
                    &HashMap::new(),
                    false
                )
                .is_err()
        );
        assert!(
            scripts
                .snapshot("test", "open-cms-api.uc.cn", 443)
                .is_none()
        );
        let source = std::fs::read_to_string(dir.join("clash-source-qx-311.txt")).unwrap();
        let (_, plan) =
            crate::engine::ProfileEdits::parse_module(&source, &Default::default()).unwrap();
        let plan = plan.unwrap();
        let wasm = HashMap::from([(
            plan.manifest().scripts[0].clone(),
            fixture("invalid", r#"{"action":"forward","body":"changed"}"#),
        )]);
        scripts
            .install_module(
                "test",
                &[
                    "www.bing.com".into(),
                    "cn.bing.com".into(),
                    "www.google.com".into(),
                    "zoom.earth".into(),
                ],
                443,
                plan,
                &wasm,
                true,
            )
            .unwrap();
        // The first source expression consumes the query with `.*` before
        // checking the tail. The other alternatives leave it unconsumed.
        for (host, path, matched) in [
            ("www.bing.com", "/search?apps=x", true),
            ("cn.bing.com", "/?sa=apps=3", false),
            ("cn.bing.com", "/?sa=x", true),
            ("www.google.com", "/search?apps=2", false),
            ("www.google.com", "/search?q=1", true),
            ("zoom.earth", "/page?auth=yes", false),
            ("zoom.earth", "/a.png?arg=1", false),
            ("zoom.earth", "/a", true),
        ] {
            let mut exchange = Exchange {
                tls: true,
                scripts: &scripts,
                program: scripts.snapshot("test", host, 443),
                session: None,
                rpc_method: None,
                apollo_ads: None,
                redirect_ready: false,
                query_rewritten: false,
                matched: Vec::new(),
                host,
                port: 443,
                method: &Method::GET,
                path: path.into(),
            };
            exchange.select();
            assert_eq!(exchange.needs_body(true), matched, "{host}{path}");
            let mut body = b"original".to_vec();
            assert!(
                !exchange
                    .handled(
                        &mut Vec::new(),
                        &mut HeaderMap::new(),
                        Some(StatusCode::OK),
                        Some(&mut body)
                    )
                    .unwrap()
            );
            assert_eq!(
                body,
                if matched { "changed" } else { "original" }.as_bytes(),
                "{host}{path}"
            );
        }
        for (name, host, path, input, expected) in [
            (
                "qx-0",
                "tft-app.cdtft.cn",
                "/gateway-customer/tftapp/tft-ams/api/appAd",
                r#"{"officialAdvertResultVo":1}"#,
                r#"{"ddgksf2013":1}"#,
            ),
            (
                "sg-57",
                "gql.reddit.com",
                "/graphql",
                r#"{"commentsPageAds":[1,2],"data":[{"node":{"cells":[{"isAdPost":true}]}},{"keep":1}]}"#,
                r#"{"commentsPageAds":[],"data":[{"keep":1}]}"#,
            ),
            (
                "sg-138",
                "app-api.smzdm.com",
                "/util/update",
                r#"{"data":{"widget":1,"operation_float":[[{}]]}}"#,
                "error:502",
            ),
            (
                "sg-137",
                "homepage-api.smzdm.com",
                "/v3/home?page=1",
                r#"{"data":{"theme":true,"component":[{"zz_type":"list","zz_content":[{},3,null,{"tag":"xxx"},{"model_type":"ads"},{"article_channel_type":"questionnaire"}]},{"zz_type":"filter","zz_content":{"circular_banner_option":"xx"}},{"zz_type":"other"}]}}"#,
                r#"{"data":{"component":[{"zz_type":"list","zz_content":[{},3,null,{"model_type":"ads"}]},{"zz_type":"filter","zz_content":{}}]}}"#,
            ),
            (
                "sg-166",
                "mobile.ximalaya.com",
                "/discovery-feed/v1/mix/",
                r#"{"heData":[{"item":{"list":[{},null,{"bizType":"SceneListenCard"}]},"x":1},{"item":{"list":[]}}]}"#,
                r#"{"heData":[{"item":{"list":[{},null,{"bizType":"SceneListenCard"}]},"x":1},{"item":{"list":[{},null,{"bizType":"SceneListenCard"}]},"x":1}]}"#,
            ),
            (
                "sg-309",
                "acs.m.taobao.com",
                "/gw/mtop.film.life.aristotle.get/1.0/",
                r#"{"data":{"nodes":[{"data":{"componentId":"tpp_banner1"}},{"data":{"componentId":"live"},"nodes":[{"data":{"componentId":"tpp_guess_like"}},{"sku":1}]},{"nodes":false},null]}}"#,
                r#"{"data":{"nodes":[{"data":{"componentId":"live"},"nodes":[{"sku":1,"nodes":null}]},{"nodes":false},{"nodes":null}]}}"#,
            ),
            (
                "sg-143",
                "cmds.omesoft.com",
                "/HypnotistWS.asmx",
                "<GetADResult>old</GetADResult>",
                r#"<GetADResult>{"ret":0,"msg":"正常","err_code":0,"data":{"ad":[]}}</GetADResult>"#,
            ),
            (
                "sg-195",
                "info.mina.xiaoaisound.com",
                "/advertise/list",
                "",
                r#"{"code":0,"message":"Success","data":[]}"#,
            ),
            (
                "sg-367",
                "api.fenxianglife.com",
                "/njia/index/popup/v2",
                r#"{"data":{"list":[1],"other":true}}"#,
                r#"{"data":{"list":[],"other":true}}"#,
            ),
            (
                "sg-7",
                "jia.360.cn",
                "/conf/v1.json",
                r#"{"tab_conf":1,"ad_conf":[],"activity":{},"keep":true}"#,
                r#"{"keep":true}"#,
            ),
            (
                "sg-11",
                "app-v1.ecoliving168.com",
                "/api/v1/movie/index_recommend?x=1",
                r#"{"data":[{"list":[{"type":3},{"type":1}]},{"layout":"advert_self","list":[]}]}"#,
                r#"{"data":[{"list":[{"type":1}]}]}"#,
            ),
            (
                "sg-16",
                "api.cc.163.com",
                "/v1/mgamenavigation/navigation_list?x=1",
                r#"{"data":{"info_list":[{"name":"视频"},{"name":"其他"},{"name":"关注"}]}}"#,
                r#"{"data":{"info_list":[{"name":"视频"},{"name":"关注"}]}}"#,
            ),
            (
                "sg-46",
                "www.kookapp.cn",
                "/api/v3/user/settings",
                r#"{"ad_banner":{},"advertise_on_off":1,"ios_mall_switch":true}"#,
                r#"{"ios_mall_switch":false}"#,
            ),
            (
                "sg-49",
                "api.gotokeep.com",
                "/pencil-webapp/play/v1/games?x=1",
                r#"{"data":{"games":[{"microGames":[{"leftIcon":{"type":"aiMode"},"id":1},{"leftIcon":{"type":"news"}}]}]}}"#,
                r#"{"data":{"games":[{"microGames":[{"id":1},{"leftIcon":{"type":"news"}}]}]}}"#,
            ),
            (
                "sg-58",
                "gql.reddit.com",
                "/graphql",
                r#"{"rows":[{"node":{"cells":[null,{"isAdPost":true}]}},{"node":{"adPayload":{}}},{"__typename":"AdPost"},{"commentsPageAds":[1],"node":{"cells":[{"id":3}]}}]}"#,
                r#"{"rows":[{"commentsPageAds":[],"node":{"cells":[{"id":3}]}}]}"#,
            ),
            (
                "sg-89",
                "personal-center.yy.com",
                "/personalCenter/list?x=1",
                r#"{"data":{"modules":[{"moduleName":"Banner轮播"},{"entrances":[{"bizCode":"chongzhi"},{"bizCode":"chat"}]},{}]}}"#,
                r#"{"data":{"modules":[{"entrances":[{"bizCode":"chat"}]},{}]}}"#,
            ),
            (
                "sg-100",
                "api.bilibili.com",
                "/pgc/page/bangumi?x=1",
                r#"{"result":{"modules":[{"style":"tipA"},{"style":"x","module_id":241},{"style":"bannerX","items":[{"link":"a"},{"link":"play"}]},{"style":"function"},{"style":"unknown"}]}}"#,
                r#"{"result":{"modules":[{"style":"tipA","items":[]},{"style":"x","module_id":241,"items":[]},{"style":"bannerX","items":[{"link":"play"}]},{"style":"function","items":[]},{"style":"unknown"}]}}"#,
            ),
            (
                "sg-100",
                "api.live.bilibili.com",
                "/xlive/app-interface/v2/index/feed?x=1",
                r#"{"data":{"activity_banner_info":[],"function_card":[3,4],"card_list":[{"card_type":"banner_v2"},{}],"reserve_info":{"show_reserve_status":true},"shopping_info":{"is_show":true}}}"#,
                r#"{"data":{"function_card":[null,null],"card_list":[{}],"reserve_info":{"show_reserve_status":false},"shopping_info":{"is_show":0}}}"#,
            ),
            (
                "sg-159",
                "app.bilibili.com",
                "/x/resource/show/tab/v2?x=1",
                r#"{"data":{}}"#,
                "sha256:740d3e2a9132e43bb65a090cf2ac6e24cd988022b7c77694605feb4f6987bdf2",
            ),
            (
                "sg-159",
                "app.bilibili.com",
                "/x/v2/account/mine/ipad?x=1",
                r#"{"data":{"sections_v2":[],"vip":{"status":1},"answer":true,"keep":3}}"#,
                "sha256:73b4b58653a8651a977c3e164d24a6c3b0a45f121ae32d3d4d0ba93e2532ee90",
            ),
            (
                "sg-159",
                "app.bilibili.com",
                "/x/v2/feed/index/story?x=1",
                r#"{"data":{"items":[{"ad_info":{}},{"card_goto":"ad1"},{"card_goto":"av","story_cart_icon":1}]}}"#,
                r#"{"data":{"items":[{"card_goto":"av"}]}}"#,
            ),
            (
                "sg-110",
                "api.xiachufang.com",
                "/v2/homepage/paged_waterfall_recommendations.json",
                r#"{"multiplex_cells":[{"id":1},{"recommendation_cell":{"impression_sensor_events":[{}, {"properties":{"target_type":"ad"}}]}},{"id":2}]}"#,
                r#"{"multiplex_cells":[{"id":1},{"id":2}]}"#,
            ),
            (
                "sg-112",
                "v0-client-lz.rili.cn",
                "/lizhi/api/zhwnl/cal_module/config?x=1",
                r#"{"data":[{"module_name":"实用工具"},{"module_name":"其他"},{}]}"#,
                r#"{"data":[{"module_name":"实用工具"}]}"#,
            ),
            (
                "sg-141",
                "soapi.91160.com",
                "/homepage-recommendation/homepage/flow?x=1",
                r#"{"data":{"rows":[{"type":"ARTICLE"},{"type":"GOOD"},{"type":"INFO"},{}]}}"#,
                r#"{"data":{"rows":[{"type":"INFO"},{}]}}"#,
            ),
            (
                "sg-133",
                "api.m.jd.com",
                "/client.action",
                r#"{"data":{"tabList":[{"code":"recommendation","dpHomeFeedTabResultDTOList":[1,2,3]},{"code":"find_food"},{"code":"other"}]}}"#,
                r#"{"data":{"tabList":[{"code":"recommendation","dpHomeFeedTabResultDTOList":[1,2],"dpHomeBannerResultDTOList":[]},{"code":"find_food","dpHomeBannerResultDTOList":[]}]}}"#,
            ),
            (
                "sg-153",
                "maicai.api.ddxq.mobi",
                "/homeApi/bottomNavi",
                r#"{"data":{"adId":1,"bottom_list":[{"type":"eatwhat"},{"type":"shop"}]}}"#,
                r#"{"data":{"bottom_list":[{"type":"shop"}]}}"#,
            ),
            (
                "sg-153",
                "maicai.api.ddxq.mobi",
                "/homeApi/homeFlowDetail",
                r#"{"rows":[{"list":[2,{"multi_advertise_data_list":[1],"keep":true}]}]}"#,
                r#"{"rows":[{"list":[2,{"keep":true}]}]}"#,
            ),
            (
                "sg-172",
                "mme.api.moji.com",
                "/json/entrance/list",
                r#"{"entrance_region_res_list":[{"region_name":"banner区"},{"entrance_res_list":[{"entrance_name":"墨圈"},{"keep":true}]}]}"#,
                r#"{"entrance_region_res_list":[{"entrance_res_list":[{"keep":true}]}]}"#,
            ),
            (
                "sg-177",
                "open-cms-api.quark.cn",
                "/open-cms?x=1",
                r#"{"result":{"cms_homepage_push_banner_config":1,"keep":2,"qks_ab_paisou_sc_entry":3}}"#,
                r#"{"result":{"keep":2}}"#,
            ),
            (
                "sg-205",
                "api.xiaoheihe.cn",
                "/bbs/app/feeds/news",
                r#"{"result":{"links":[{"title":"ad","content_type":27,"id":1},{"title":"news"}]}}"#,
                r#"{"result":{"links":[{"id":1},{"title":"news"}]}}"#,
            ),
            (
                "sg-233",
                "api.weibo.cn",
                "/2/statuses/unread_hot_timeline",
                r#"{"ad":1,"statuses":[{"promotion":{"type":"ad"}},{"mblogtypename":"熱推"},{"id":1}]}"#,
                r#"{"statuses":[{"id":1}]}"#,
            ),
            (
                "sg-233",
                "weibointl.api.weibo.cn",
                "/portal.php?a=user_center&x=1",
                r#"{"data":{"cards":[{"items":[{"type":"personal_vip"}]},{"items":[{"id":1},{"type":"personal_vip"}]}]}}"#,
                r#"{"data":{"cards":[{"items":[{"id":1}]}]}}"#,
            ),
            (
                "sg-233",
                "weibointl.api.weibo.cn",
                "/portal.php?ct=feed&a=search_topic&x=1",
                "",
                r#"{"retcode":0,"info":"","data":[],"ext":{}}"#,
            ),
            (
                "sg-235",
                "api.weibo.cn",
                "/2/cardlist?aid=1",
                r#"{"cards":[{"mblog":{"ad_marked":true}},{"card_group":[{}, {"mblog":{"ad_marked":true}}]},{"mblog":{"ad_marked":"true"}},{"card_group":[{"mblog":{"ad_marked":false}}]},{}]}"#,
                r#"{"cards":[{"mblog":{"ad_marked":"true"}},{"card_group":[{"mblog":{"ad_marked":false}}]},{}]}"#,
            ),
            (
                "sg-312",
                "common.diditaxi.com.cn",
                "/common/v5/usercenter/layout",
                r#"{"data":{"instances":{"other":1,"center_base_info_card":{},"center_wallet_finance_card":{"data":{"view_info":[{"title":"推广"},{"title":"余额"}]}}}}}"#,
                r#"{"data":{"instances":{"center_base_info_card":{},"center_wallet_finance_card":{"data":{"view_info":[{"title":"余额"}]}}}}}"#,
            ),
            (
                "sg-312",
                "api.udache.com",
                "/gulfstream/porsche/v1/dache_homepage_layout?x=1",
                r#"{"data":{"instances":{"ad":{},"order_container_main":{},"dache_main_card_1":[]}}}"#,
                r#"{"data":{"instances":{"order_container_main":{},"dache_main_card_1":[]}}}"#,
            ),
            (
                "sg-312",
                "as.xiaojukeji.com",
                "/ep/as/toggles?x=1",
                r#"{"data":[{"name":"daijia_tcp_init","allow":true},{"name":"other","allow":true}]}"#,
                r#"{"data":[{"name":"daijia_tcp_init","allow":false},{"name":"other","allow":true}]}"#,
            ),
            (
                "sg-241",
                "api.kmovie.gifshow.com",
                "/rest/n/kmovie/app/banner/common/getAllBannerPage?x=1",
                r#"{"data":[{"bannerChannelName":"活动"},{"keep":1}]}"#,
                r#"{"data":[{"keep":1}]}"#,
            ),
            (
                "sg-219",
                "app.dewu.com",
                "/api/v1/app/account/wallet/page/entrance?x=1",
                r#"{"data":{"groupInfoDTOS":[{"moduleInfoDTO":{"assetModule":{"num":1},"other":2},"keep":3}],"moduleNames":["ad","assetModule"],"groupNames":["MAIN","OTHER","ASYNC_COMMON"]}}"#,
                r#"{"data":{"groupInfoDTOS":[{"moduleInfoDTO":{"assetModule":{"num":1}},"keep":3}],"moduleNames":["assetModule"],"groupNames":["MAIN","ASYNC_COMMON"]}}"#,
            ),
            (
                "sg-243",
                "apissl.gifshow.com",
                "/rest/n/feed/selection?x=1",
                r#"{"feeds":[{"ad":true},{"ad":false},{}]}"#,
                r#"{"feeds":[{"ad":false},{}]}"#,
            ),
            (
                "sg-258",
                "api.pinduoduo.com",
                "/api/alexa/homepage/hub?x=1",
                r#"{"result":{"bottom_tabs":[{"link":"index.html"},{"link":"other"}],"buffer_bottom_tabs":[],"all_top_opts":[{"selected_image":"x","width":10,"id":5}]}}"#,
                r#"{"result":{"bottom_tabs":[{"link":"index.html"}],"buffer_bottom_tabs":[],"all_top_opts":[{"id":5}]}}"#,
            ),
            (
                "sg-275",
                "api-changzheng.chinaath.com",
                "/changzheng-race-proxy-api/api/home/page/get",
                r#"{"data":{"recommendList":[{"raceAdList":[]},{"raceAdList":[{}]},{}]}}"#,
                r#"{"data":{"recommendList":[{"raceAdList":[]},{}]}}"#,
            ),
            (
                "sg-280",
                "api-release.wuta-cam.com",
                "/ad_tree",
                r#"{"regular":{"homepage_25_bottom_nav_bar":[{"button_list":[{"name":"home"},{"name":"shop"}]}]}}"#,
                r#"{"regular":{"homepage_25_bottom_nav_bar":[{"button_list":[{"name":"home"}]}]}}"#,
            ),
            (
                "sg-303",
                "bd-api.kuwo.cn",
                "/api/service/home/index?x=1",
                r#"{"data":{"moduleList":[{"type":8},{"type":"1"},{"type":2}]}}"#,
                r#"{"data":{"moduleList":[{"type":2}]}}"#,
            ),
            (
                "sg-325",
                "app.missevan.com",
                "/site/config",
                r#"{"info":{"httpdns":true,"cronet":"{\"quic\":true,\"other\":1}"}}"#,
                r#"{"info":{"cronet":"{\"quic\":false,\"other\":1}"}}"#,
            ),
            (
                "sg-349",
                "api.pipix.com",
                "/bds/feed/stream/v2/",
                r#"{"data":{"data":[{"ad_info":null},{"keep":1}]}}"#,
                r#"{"data":{"data":[{"keep":1}]}}"#,
            ),
            (
                "sg-353",
                "api.17gwx.com",
                "/operate/elements?x=1",
                r#"{"data":{"home_mid_many":1,"keep":2,"old_home_mid_banner_multi":3}}"#,
                r#"{"data":{"keep":2}}"#,
            ),
            (
                "sg-355",
                "api.zhihu.com",
                "/questions/321/answers?limit=5",
                r#"{"ad_info":1,"data":[{"target":{"answer_type":"paid_content"}},{"target":{"answer_type":"free"}},{"target":false},{"id":7}],"query_info":2}"#,
                r#"{"data":[{"target":{"answer_type":"free"}},{"target":false},{"id":7}]}"#,
            ),
            (
                "sg-361",
                "www.gaoding.com",
                "/api/v2/oc/exhibitions/templates/resources",
                r#"{"a":[{"badge_img_url":"abc"},{"badge_img_url":false},{}]}"#,
                r#"{"a":[{"badge_img_url":""},{"badge_img_url":false},{}]}"#,
            ),
            (
                "sg-383",
                "api.bevol.com",
                "/appmain/app/home/feed",
                r#"{"result":{"returnList":[{"tname":"userPart","adId":null},{"tname":"userPart"},{}]}}"#,
                r#"{"result":{"returnList":[{"tname":"userPart"}]}}"#,
            ),
            (
                "sg-391",
                "newapi.meishi.cc",
                "/indexnew/home_feeds",
                r#"{"data":{"items":[{"type":"101"},{"type":"12"},{"type":12}]}}"#,
                r#"{"data":{"items":[{"type":12}]}}"#,
            ),
            (
                "sg-411",
                "netflow-mtop.cainiao.com",
                "/gw/mtop.cainiao.guoguo.nbnetflow.ads",
                r#"{"data":{"result":[{"materialId":"123"}]},"status":"ok"}"#,
                r#"{"data":{},"status":"ok"}"#,
            ),
            (
                "sg-425",
                "app.huashi6.com",
                "/app/common/layouts",
                r#"{"data":{"CZ_MINE_MENUS":[1],"other":2}}"#,
                r#"{"data":{"CZ_MINE_MENUS":[1]}}"#,
            ),
            (
                "sg-409",
                "me.bz.mgtv.com",
                "/v4/module/list?client=ios",
                r#"{"data":{"list":[{"id":3},{"id":5,"data":[{"id":9,"list":[{"id":1},{"id":20}]},{"id":14},{"id":13}]},{"id":6,"data":[{"id":15},{"id":16}]}]}}"#,
                r#"{"data":{"list":[{"id":5,"data":[{"id":9,"list":[{"id":20}]},{"id":13}]},{"id":6,"data":[{"id":15}]}]}}"#,
            ),
            (
                "sg-441",
                "app.zhuanzhuan.com",
                "/zz/transfer/getmyprofilev3",
                r#"{"respData":{"itemGroupList":[{"itemList":[{"name":"借钱"},{"name":"keep"}]},{"groupType":15,"itemList":[]}]}}"#,
                r#"{"respData":{"itemGroupList":[{"itemList":[{"name":"keep"}]}]}}"#,
            ),
            (
                "sg-443",
                "api-shoulei-ssl.xunlei.com",
                "/flowhub/v1/slots:batchGet",
                r#"{"slots":[{"id":"xl_ios_mytab_vipicon"},{"native":{"assets":{"title":{"text":{"value":"远程设备"}}}}},{"id":"other"}]}"#,
                r#"{"slots":[{"id":"xl_ios_mytab_vipicon"},{"native":{"assets":{"title":{"text":{"value":"远程设备"}}}}}]}"#,
            ),
            (
                "sg-447",
                "api.coolapk.com",
                "/v6/feed/detail?id=1",
                r#"{"data":{"hotReplyRows":[{},2,{"id":0}],"topReplyRows":false,"include_goods":42}}"#,
                r#"{"data":{"hotReplyRows":[{"id":0}],"topReplyRows":false,"include_goods":[],"detailSponsorCard":[],"include_goods_ids":[]}}"#,
            ),
            (
                "sg-448",
                "api.coolapk.com",
                "/v6/feed/replyList",
                r#"{"data":[{},{"id":0},1,{"id":false},{"id":2}]}"#,
                r#"{"data":[{"id":0},{"id":2}]}"#,
            ),
            (
                "sg-447",
                "api.coolapk.com",
                "/v6/feed/replyList",
                r#"{"data":{"id":1}}"#,
                r#"{"data":{"id":1}}"#,
            ),
            (
                "sg-447",
                "api.coolapk.com",
                "/v6/main/dataList",
                r#"{"data":[{"entityTemplate":"sponsorCard"},{"title":"精选配件"},{"title":"keep"},{}]}"#,
                r#"{"data":[{"title":"keep"},{}]}"#,
            ),
            (
                "sg-448",
                "api.coolapk.com",
                "/v6/page/dataList",
                r#"{"data":{"b":{"title":"酷安热搜"},"a":{"entityTemplate":"imageScaleCard"},"z":{"keep":3},"c":{"entityTemplate":"sponsorCard"},"x":{"keep":1}}}"#,
                r#"{"data":[{"keep":3},{"keep":1}]}"#,
            ),
            (
                "sg-447",
                "api.coolapk.com",
                "/v6/search?type=hotSearch",
                "",
                "{}",
            ),
            (
                "sg-448",
                "api.coolapk.com",
                "/v6/main/init",
                r#"{"data":[{"entityId":20131,"entities":[{"title":"keep"}]},{"entityId":944}]}"#,
                r#"{"data":[]}"#,
            ),
            (
                "sg-447",
                "api.coolapk.com",
                "/v6/main/indexV8",
                r#"{"data":[{"entityTemplate":"sponsorCard"}]}"#,
                r#"{"data":[]}"#,
            ),
            (
                "sg-448",
                "api.coolapk.com",
                "/v6/main/indexV8",
                r#"{"data":[{"entityId":123}]}"#,
                "error:502",
            ),
            (
                "sg-459",
                "acs.m.goofish.com",
                "/gw/mtop.taobao.idlehome.home.nextfresh/1.0/",
                r#"{"data":{"homeTopList":[{"sectionType":"ad"}],"sections":[{"template":{"name":123}},{"template":{"name":"x_fish_home_tags_item_card_1"}},{"template":{"name":"other"}}]}}"#,
                r#"{"data":{"homeTopList":[],"sections":[{"template":{"name":"x_fish_home_tags_item_card_1"}}]}}"#,
            ),
            (
                "sg-459",
                "acs.m.goofish.com",
                "/gw/mtop.taobao.idlehome.home.circle.list/1.0/",
                r#"{"data":{"circleList":[{"showInfo":{"titleImage":{"url":"old","width":20,"height":10,"lightUrl":"day"}}}]}}"#,
                r#"{"data":{"circleList":[{"showInfo":{"titleImage":{"url":"","lightUrl":""}}}]}}"#,
            ),
            (
                "sg-482",
                "mapi.mafengwo.cn",
                "/sales/home/get_header/v3?x=1",
                r#"{"data":{"list":[{"data":{"banners":[],"id":2}}]}}"#,
                r#"{"data":{"list":[{"data":{"id":2}}]}}"#,
            ),
            (
                "qx-279",
                "mail.163.com",
                "/fgw/mailsrv-webrobot/v2/user/info",
                r#"{"result":{"assistantInfo":{},"keep":1,"quotaData":[]}}"#,
                r#"{"result":{"keep":1}}"#,
            ),
            (
                "qx-268",
                "manga.bilibili.com",
                "/twirp/comic.v1.Home/HomeFeed",
                r#"{"data":{"feeds":[{"type":42},{"type":7}]}}"#,
                r#"{"data":{"feeds":[{"type":7}],"banner":{"image":"","jump_url":"","text":"","remain_sign_days":0}}}"#,
            ),
            (
                "qx-268",
                "manga.bilibili.com",
                "/twirp/user.v2.User/UCenterConf",
                r#"{"data":{"confs":[{"title":"推广"},{"title":"我的已购"}]}}"#,
                r#"{"data":{"confs":[{"title":"我的已购"}],"show_welfare":false,"show_all_welfare":false}}"#,
            ),
            (
                "qx-273",
                "m.client.10010.com",
                "/clientIndex/homefusion/fuInter",
                r#"{"HomeFusion.backGroundQuery":true,"HomeFusion.bottomLabel":{"bottomMallKey":1,"keep":2}}"#,
                r#"{"HomeFusion.bottomLabel":{"keep":2}}"#,
            ),
            (
                "qx-273",
                "m.client.10010.com",
                "/search_service/search/searchScrollWord",
                r#"{"113000004":[1]}"#,
                r#"{"113000004":[]}"#,
            ),
            ("sg-5", "www.123pan.com", "/api/config/get", "", "{}"),
            (
                "sg-9",
                "app.home.360.cn",
                "/v1/config/custom_config",
                "",
                "{}",
            ),
        ] {
            let text =
                std::fs::read_to_string(dir.join(format!("clash-source-{name}.txt"))).unwrap();
            let (_, plan) = crate::engine::ProfileEdits::parse_module(&text, &Default::default())
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            let plan = plan.unwrap();
            // The JSON paths under test must never enter the other script
            // rules. Any invocation of these guests fails the exchange.
            let mut wasm = HashMap::new();
            if matches!(name, "sg-100" | "sg-159" | "sg-355" | "qx-0") {
                for id in &plan.manifest().scripts {
                    wasm.insert(id.clone(), fixture("invalid", "invalid"));
                }
            }
            let tls = !matches!(name, "sg-143" | "sg-195" | "sg-367");
            let port = if tls { 443 } else { 80 };
            if tls {
                scripts
                    .install_module("test", &[host.into()], port, plan, &wasm, !wasm.is_empty())
                    .unwrap();
            } else {
                scripts
                    .install_cleartext_module("test", &[host.into()], port, plan, &wasm, false)
                    .unwrap();
            }
            let mut exchange = Exchange {
                tls,
                scripts: &scripts,
                program: scripts.lookup("test", host, port, tls),
                session: None,
                rpc_method: None,
                apollo_ads: None,
                redirect_ready: false,
                query_rewritten: false,
                matched: Vec::new(),
                host,
                port,
                method: &Method::GET,
                path: path.into(),
            };
            exchange.select();
            let mut headers = HeaderMap::new();
            let mut reply = Vec::new();
            if name == "sg-57" {
                let key = "x-reddit-translations";
                for old in ["old", "stale"] {
                    headers.append(HeaderName::from_static(key), HeaderValue::from_static(old));
                }
                assert!(
                    !exchange
                        .handled(&mut reply, &mut headers, None, None)
                        .unwrap()
                );
                assert_eq!(headers.get_all(key).count(), 1);
                assert_eq!(
                    headers.get(key).unwrap().as_bytes(),
                    b"enabled, seo, zh-hans"
                );
                headers = HeaderMap::new();
            }
            if input.is_empty() {
                assert!(
                    exchange
                        .handled(&mut reply, &mut headers, None, None)
                        .unwrap()
                );
                assert!(reply.starts_with(b"HTTP/1.1 200") && reply.ends_with(expected.as_bytes()));
                if name == "sg-233" {
                    let head = std::str::from_utf8(&reply).unwrap().to_ascii_lowercase();
                    assert!(head.contains("content-type: text/html\r\n"));
                    assert!(
                        head.contains("content-security-policy: default-src 'none'; sandbox\r\n")
                    );
                }
            } else {
                assert!(exchange.needs_body(true) && !exchange.needs_body(false));
                let mut body = input.as_bytes().to_vec();
                let handled = exchange
                    .handled(
                        &mut reply,
                        &mut headers,
                        Some(StatusCode::OK),
                        Some(&mut body),
                    )
                    .unwrap();
                if expected == "error:502" {
                    // These source programs fail in jq too. Do not forward
                    // partially edited bodies or bypass the failed operation.
                    assert!(
                        handled && reply.starts_with(b"HTTP/1.1 502"),
                        "{name} {path}"
                    );
                    assert!(reply.ends_with(b"HTTP policy failed"));
                    continue;
                }
                assert!(!handled, "{name} {path}");
                if let Some(digest) = expected.strip_prefix("sha256:") {
                    // Compact UTF-8 outputs from independent jq evaluations of
                    // the long object constants on lines 24 and 31 of sg-159.
                    use crate::crypto::{codec::hex_encode, hash::Sha256};
                    assert_eq!(hex_encode(&Sha256::digest(&body)), digest, "{name} {path}");
                } else {
                    assert_eq!(body, expected.as_bytes(), "{name} {path}");
                }
            }
        }
    }

    #[test]
    #[ignore = "set CORDUIT_SURGE_SNAPSHOT to host-supplied module response triples"]
    fn host_supplied_surge_exchanges() {
        use super::super::HttpModule as Static;
        let file = std::env::var_os("CORDUIT_SURGE_SNAPSHOT").unwrap();
        let docs: Vec<(String, u16, String)> =
            nextjson::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
        let scripts = MitmScripts::default();
        for (slug, host, path, expected) in [
            (
                "xiaocanpure",
                "web.xinyifm.cn",
                "/oss/xc-app-assets/xc_pure_head.gif",
                "GIF",
            ),
            ("xiaocanpure", "tm.sigmob.cn", "/ads/", "no ad"),
            ("xiaocanpure", "tm.sigmob.cn", "/strategy/one", ""),
            (
                "amappure",
                "m5.amap.com",
                "/ws/valueadded/alimama/splash_screen",
                "Not found.",
            ),
            (
                "xianyupure",
                "acs.m.goofish.com",
                "/gw/mtop.idle.idleadv.scene.restore/1.0/",
                "SUCCESS",
            ),
            (
                "xiaohongshu-adblock",
                "edith.xiaohongshu.com",
                "/api/sns/v1/surprisebox/open",
                "{}",
            ),
            (
                "twitter-3",
                "pbs.twimg.com",
                "/media/abc?format=jpg&name=small&k=1",
                "",
            ),
            (
                "youtube-adblock",
                "r1.googlevideo.com",
                "/videoplayback",
                "",
            ),
        ] {
            let key = format!("/m/{slug}.sgmodule");
            let (_, _, text) = docs
                .iter()
                .find(|(p, status, _)| p == &key && *status == 200)
                .unwrap();
            let plan =
                Static::compile(text, host, 443, true).unwrap_or_else(|e| panic!("{slug}: {e}"));
            scripts.install_http("test", plan).unwrap();
            let mut exchange = Exchange {
                tls: true,
                scripts: &scripts,
                program: scripts.snapshot("test", host, 443),
                session: None,
                rpc_method: None,
                apollo_ads: None,
                redirect_ready: false,
                query_rewritten: false,
                matched: Vec::new(),
                host,
                port: 443,
                method: &Method::GET,
                path: path.into(),
            };
            exchange.select();
            let mut headers = HeaderMap::new();
            headers.insert(
                HeaderName::from_static("alt-svc"),
                HeaderValue::from_static("h3=\":443\""),
            );
            let mut reply = Vec::new();
            assert_eq!(
                exchange
                    .handled(&mut reply, &mut headers, None, None)
                    .unwrap(),
                !expected.is_empty(),
                "{slug} {path}"
            );
            if !expected.is_empty() {
                assert!(reply.starts_with(b"HTTP/1.1 200"));
                assert!(
                    String::from_utf8_lossy(&reply).contains(expected),
                    "{slug} {path}"
                );
            }
            if slug == "twitter-3" {
                assert_eq!(exchange.path, "/media/abc?format=jpg&name=orig&k=1");
            }
            if slug == "youtube-adblock" {
                assert_eq!(headers.get("alt-svc").unwrap().as_bytes(), b"clear");
            }
        }
    }

    #[test]
    fn binary_wasm_body_is_scoped_and_honors_the_declared_limit() {
        let text = r#"[Script]
binary = type=http-request,pattern=^https://a.test/,requires-body=1,binary-body-mode=1,max-size=3,timeout=5,engine=jsc,script-update-interval=86400,argument="a=1,b=2",script-path=https://local.test/bin.js"#;
        let plan = HttpModule::parse(text).unwrap();
        assert!(plan.manifest().binary_body && plan.manifest().script_body);
        let scripts = MitmScripts::default();
        // The fixture checks for 'resp' in the guest input. These three bytes
        // encode as 'resp', so a raw or missing payload cannot pass the test.
        let output = r#"{"action":"forward","body_base64":"AP8="}"#;
        let wasm = fixture("invalid", output);
        let id = "https://local.test/bin.js".to_owned();
        scripts
            .install_module(
                "app",
                &["a.test".into()],
                443,
                plan,
                &HashMap::from([(id, wasm)]),
                true,
            )
            .unwrap();
        let mut exchange = Exchange {
            tls: true,
            scripts: &scripts,
            program: scripts.snapshot("app", "a.test", 443),
            session: None,
            rpc_method: None,
            apollo_ads: None,
            redirect_ready: false,
            query_rewritten: false,
            matched: vec![],
            host: "a.test",
            port: 443,
            method: &Method::POST,
            path: "/x".into(),
        };
        exchange.select();
        assert!(exchange.accepts_body(false, Some(3)));
        assert!(!exchange.accepts_body(false, Some(4)));
        let mut bytes = vec![0xad, 0xeb, 0x29];
        assert!(
            !exchange
                .handled(&mut vec![], &mut HeaderMap::new(), None, Some(&mut bytes))
                .unwrap()
        );
        assert_eq!(bytes, [0, 255]);
        let mut too_long = vec![255; 4];
        assert!(!exchange.upload_exceeds_limit(3));
        assert!(exchange.upload_exceeds_limit(4));
        let reply = exchange
            .process(&mut HeaderMap::new(), None, Some(&mut too_long))
            .unwrap();
        assert_eq!(reply.code, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(too_long, [255; 4]);
        assert!(decision(output, false, None).is_none());
        assert!(
            decision(
                output,
                false,
                Some(ScriptBody {
                    binary: false,
                    max_bytes: 3
                })
            )
            .is_none()
        );
        let binary = Some(ScriptBody {
            binary: true,
            max_bytes: 3,
        });
        for invalid in [
            r#"{"action":"forward","body_base64":"a"}"#,
            r#"{"action":"forward","body_base64":"AAAAAA=="}"#,
            r#"{"action":"forward","body_base64":"","body":"text"}"#,
        ] {
            assert!(decision(invalid, false, binary).is_none());
        }
        for bad in [
            "requires-body=0",
            "requires-body=maybe",
            "binary-body-mode=2",
            "max-size=-2",
            "timeout=0",
        ] {
            let key = bad.split_once('=').unwrap().0;
            let original = text.split(',').find(|p| p.starts_with(key)).unwrap();
            assert!(
                HttpModule::parse(&text.replace(original, bad)).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn script_body_is_available_only_to_an_approved_replacement() {
        let scripts = MitmScripts::default();
        let hosts = ["a.test".into()];
        let module = || {
            HttpModule::parse("[Script]\nhttp-request ^https://a.test/ script-path=https://local.test/one.js, requires-body=true, tag=filter").unwrap()
        };
        let wasm = fixture(
            r#"{"action":"forward","body":"absent"}"#,
            r#"{"action":"forward","body":"present"}"#,
        );
        let map = HashMap::from([("https://local.test/one.js".to_owned(), wasm)]);
        assert!(
            scripts
                .install_module("app", &hosts, 443, module(), &map, false)
                .is_err()
        );
        assert!(
            scripts
                .install_module("app", &hosts, 443, module(), &HashMap::new(), true)
                .is_err()
        );
        scripts
            .install_module("app", &hosts, 443, module(), &map, true)
            .unwrap();
        let mut exchange = Exchange {
            tls: true,
            scripts: &scripts,
            program: scripts.snapshot("app", "a.test", 443),
            session: None,
            rpc_method: None,
            apollo_ads: None,
            redirect_ready: false,
            query_rewritten: false,
            matched: vec![],
            host: "a.test",
            port: 443,
            method: &Method::POST,
            path: "/x".into(),
        };
        exchange.select();
        assert!(exchange.needs_body(false) && !exchange.needs_body(true));
        let mut text = b"resp".to_vec();
        assert!(
            !exchange
                .handled(&mut vec![], &mut HeaderMap::new(), None, Some(&mut text))
                .unwrap()
        );
        assert_eq!(text, b"present");
        let _guards = scripts.buffers.each_ref().map(Mutex::lock);
        assert!(exchange.body_slot().is_none());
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
            tls: true,
            scripts: &scripts,
            matched: Vec::new(),
            program: scripts.snapshot("one", "test.example", 443),
            session: None,
            rpc_method: None,
            apollo_ads: None,
            redirect_ready: false,
            query_rewritten: false,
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
        assert!(
            exchange
                .handled(&mut out, &mut headers, None, None)
                .unwrap()
        );
        assert!(out.starts_with(b"HTTP/1.1 403"));
        assert!(out.ends_with(b"\r\n\r\n"));
        out.clear();
        assert!(
            exchange
                .handled(&mut out, &mut headers, Some(StatusCode::OK), None)
                .unwrap()
        );
        assert!(out.starts_with(b"HTTP/1.1 502"));
        let _busy = scripts.slots.each_ref().map(Mutex::lock);
        out.clear();
        assert!(
            exchange
                .handled(&mut out, &mut headers, None, None)
                .unwrap()
        );
        assert!(out.starts_with(b"HTTP/1.1 502"));
    }
}
