//! Optional response state lives only as long as the client TLS connection.
//! Each connection already pins one origin and one authenticated proxy user.
use super::{Arc, Binding, HashMap, HeaderMap, ScriptError, Value};
use crate::crypto::{Digest, hash::Sha256};
use std::sync::{
    Weak,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};

pub(super) const MAX_STATE: usize = 128 << 10;
const MAX_TOTAL: usize = 8 << 20;
const LIFETIME: Duration = Duration::from_secs(12 * 3600);

struct Entry {
    data: Box<str>,
    saved: Instant,
    total: Arc<AtomicUsize>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.total.fetch_sub(self.data.len(), Ordering::Relaxed);
    }
}

#[derive(Default)]
pub(in crate::engine::inbound::mitm) struct ResponseSession {
    revision: Weak<Binding>,
    credentials: [u8; 32],
    scripts: HashMap<usize, Entry>,
    pending: Vec<(usize, String)>,
}

impl ResponseSession {
    pub(super) fn prepare(
        &mut self,
        program: Option<&Arc<Binding>>,
        headers: &HeaderMap,
    ) -> Option<&mut Self> {
        self.prepare_at(program, headers, Instant::now())
    }

    fn prepare_at(
        &mut self,
        program: Option<&Arc<Binding>>,
        headers: &HeaderMap,
        now: Instant,
    ) -> Option<&mut Self> {
        self.pending.clear();
        let Some(binding) = program
            .filter(|b| matches!(b.as_ref(), Binding::Module(plan, _) if plan.response_state))
        else {
            if !self.scripts.is_empty() {
                *self = Self::default();
            }
            return None;
        };
        // Account switches can reuse a TLS connection. Never expose these
        // headers or their digest to the guest, even when state is authorized.
        let mut digest = Sha256::new();
        for (kind, name) in [(0, "authorization"), (1, "cookie")] {
            for value in headers.get_all(name) {
                let bytes = value.as_bytes();
                digest.update(&[kind]);
                digest.update(&bytes.len().to_be_bytes());
                digest.update(bytes);
            }
        }
        let credentials = digest.finalize();
        if self.revision.as_ptr() != Arc::as_ptr(binding) || self.credentials != credentials {
            self.scripts.clear();
            self.credentials = credentials;
            self.revision = Arc::downgrade(binding);
        } else {
            self.scripts
                .retain(|_, v| now.duration_since(v.saved) < LIFETIME);
        }
        Some(self)
    }

    pub(super) fn input(&self, index: usize) -> Value {
        self.scripts
            .get(&index)
            .map_or(Value::Null, |entry| Value::String(entry.data.to_string()))
    }

    // Each pending value is already bounded by take_update. The response
    // holds one of the engine's body slots until the client write completes.
    pub(super) fn stage(&mut self, updates: Vec<(usize, String)>) {
        self.pending = updates;
    }

    pub(super) fn commit(&mut self, total: &Arc<AtomicUsize>) {
        for (index, value) in std::mem::take(&mut self.pending) {
            self.store(index, value, total);
        }
    }

    fn store(&mut self, index: usize, value: String, total: &Arc<AtomicUsize>) {
        // An empty update explicitly clears the slot. Under memory pressure
        // prefer a cache miss to replaying a superseded response.
        self.scripts.remove(&index);
        if value.is_empty()
            || value.len() > MAX_STATE
            || total
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                    used.checked_add(value.len()).filter(|&n| n <= MAX_TOTAL)
                })
                .is_err()
        {
            return;
        }
        self.scripts.insert(
            index,
            Entry {
                data: value.into_boxed_str(),
                saved: Instant::now(),
                total: Arc::clone(total),
            },
        );
    }
}

pub(super) fn take_update(doc: &mut Value) -> Result<Option<String>, ScriptError> {
    let fields = doc.as_object_mut().ok_or(ScriptError::Output)?;
    match fields.remove("state") {
        None => Ok(None),
        Some(Value::String(value))
            if value.len() <= MAX_STATE
                && fields.get("action").and_then(Value::as_str) == Some("forward") =>
        {
            Ok(Some(value))
        }
        _ => Err(ScriptError::Output),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{HttpModule, MitmScripts, tests::fixture};
    use super::*;
    use courierust::courierust_http::{HeaderName, HeaderValue};

    #[test]
    fn connection_state_is_bounded_and_invalidated_on_credentials_and_revision_changes() {
        let scripts = MitmScripts::default();
        let source = "[Script]\nt = type=http-response,pattern=^https://a.test/,requires-body=1,script-path=https://a.test/t.js";
        let install = || {
            let plan = HttpModule::parse(source).unwrap().with_response_state();
            let wasm = HashMap::from([("https://a.test/t.js".into(), fixture("", ""))]);
            scripts
                .install_module("s", &["a.test".into()], 443, plan, &wasm, true)
                .unwrap();
            scripts.snapshot("s", "a.test", 443).unwrap()
        };
        let old = install();
        let mut headers = HeaderMap::new();
        let total = &scripts.state_bytes;
        let mut session = ResponseSession::default();
        session.prepare(Some(&old), &headers).unwrap();
        session.store(0, "first".into(), total);
        assert_eq!(
            session
                .prepare(Some(&old), &headers)
                .unwrap()
                .input(0)
                .as_str(),
            Some("first")
        );
        assert!(session.input(1).is_null());
        assert!(
            ResponseSession::default()
                .prepare(Some(&old), &headers)
                .unwrap()
                .input(0)
                .is_null()
        );
        for name in ["cookie", "authorization"] {
            headers.insert(
                HeaderName::from_static(name),
                HeaderValue::from_static("changed"),
            );
            assert!(
                session
                    .prepare(Some(&old), &headers)
                    .unwrap()
                    .input(0)
                    .is_null()
            );
            assert_eq!(total.load(Ordering::Relaxed), 0);
            session.store(0, "next".into(), total);
        }
        let current = install();
        assert!(
            session
                .prepare(Some(&current), &headers)
                .unwrap()
                .input(0)
                .is_null()
        );
        session.store(0, "x".repeat(MAX_STATE), total);
        let expires = session.scripts[&0].saved + LIFETIME;
        session
            .prepare_at(Some(&current), &headers, expires - Duration::from_secs(1))
            .unwrap();
        assert_eq!(total.load(Ordering::Relaxed), MAX_STATE);
        assert!(
            session
                .prepare_at(Some(&current), &headers, expires)
                .unwrap()
                .input(0)
                .is_null()
        );
        assert_eq!(total.load(Ordering::Relaxed), 0);
        let full = Arc::new(AtomicUsize::new(MAX_TOTAL));
        session.store(1, "x".into(), &full);
        assert!(session.input(1).is_null());
        session.store(0, "last".into(), total);
        drop(session);
        assert_eq!(total.load(Ordering::Relaxed), 0);
    }
}
