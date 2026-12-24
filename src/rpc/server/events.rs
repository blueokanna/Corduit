//! Each authenticated connection owns a single subscription. The socket's
//! write deadline supplies backpressure. No channels, workers or retained lines.
use super::{Payload, http1, process_request};
use crate::engine::logging;
use nextjson::{Map, Value};
use parking_lot::Mutex;
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct RpcWsService(Mutex<Option<Subscription>>);

struct Subscription {
    traffic: bool,
    logs: Option<u64>,
    next: Instant,
}

impl RpcWsService {
    fn dispatch(&self, method: &str, params: &Value) -> Result<Value, String> {
        match method {
            "subscribe" => {
                let topics = params
                    .as_object()
                    .filter(|m| m.len() == 1)
                    .and_then(|m| m.get("topics"))
                    .and_then(Value::as_array)
                    .filter(|a| (1..=2).contains(&a.len()))
                    .ok_or("Expected topics array with traffic or logs")?;
                let mut sub = Subscription {
                    traffic: false,
                    logs: None,
                    next: Instant::now() + Duration::from_secs(1),
                };
                for topic in topics {
                    match topic.as_str() {
                        Some("traffic") if !sub.traffic => sub.traffic = true,
                        Some("logs") if sub.logs.is_none() => {
                            sub.logs = Some(logging::log_cursor())
                        }
                        _ => return Err("Unsupported or duplicate event topic".into()),
                    }
                }
                *self.0.lock() = Some(sub);
                Ok(Value::from(true))
            }
            "unsubscribe" => {
                if !params.is_null() && !params.as_object().is_some_and(|p| p.is_empty()) {
                    return Err("unsubscribe takes no parameters".into());
                }
                Ok(Value::from(self.0.lock().take().is_some()))
            }
            _ => crate::rpc::dispatch(method, params),
        }
    }
}

impl http1::Endpoint for RpcWsService {
    fn on_message(&self, message: Payload) -> Option<Payload> {
        let bytes = match message {
            Payload::Text(text) => text.into_bytes(),
            Payload::Binary(data) => data,
        };
        Some(Payload::Text(process_request(&bytes, |m, p| {
            self.dispatch(m, p)
        })))
    }

    fn on_tick(&self, now: Instant) -> Option<Payload> {
        let mut state = self.0.lock();
        let sub = state.as_mut()?;
        if now < sub.next {
            return None;
        }
        sub.next = now + Duration::from_secs(1);
        let mut event = Map::new();
        event.insert("event".into(), "telemetry".into());
        event.insert("version".into(), 1.into());
        if let Some(cursor) = &mut sub.logs {
            let (skipped, lines) = logging::read_since(cursor, 64);
            event.insert("dropped".into(), skipped.into());
            event.insert(
                "logs".into(),
                Value::Array(lines.into_iter().map(Value::String).collect()),
            );
        }
        if sub.traffic {
            let sample = crate::runtime::traffic_snapshot()
                .ok()
                .and_then(|v| nextjson::to_value(&v).ok());
            event.insert("traffic".into(), sample.unwrap_or(Value::Null));
        }
        nextjson::to_string(&Value::Object(event))
            .ok()
            .map(Payload::Text)
    }
}
