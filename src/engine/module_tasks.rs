//! Host-triggered module scripts. Profiles describe tasks, never executable code.
mod cron;
mod interfaces;
mod manifest;
mod measure;
mod parameters;
pub use measure::Measurement;
pub(super) use parameters::{expand_task_arguments, task_arguments};
#[cfg(test)]
mod tests;
use super::{
    error::{Error, Result},
    script::{JsonTransform, ScriptError, ScriptUsage, TransformCache},
};
use crate::common::json_map::CheckedValue;
use cron::Cron;
pub use manifest::{Job, Panel, TaskManifest};
use nextjson::{DecodeConfig, Decoder, NsonDeserialize, NsonSerialize, Value};
use parking_lot::{Mutex, RwLock};
use std::{collections::HashMap, sync::Arc, time::Instant};

const MAX_CODE: usize = 8 << 20;
const MAX_JSON: usize = 64 << 10;
const MAX_DEPTH: u32 = 32;

#[derive(NsonSerialize)]
struct TaskInput<'a> {
    version: u8,
    name: &'a str,
    script_path: &'a str,
    #[njson(rename = "type")]
    kind: &'a str,
    trigger: &'a str,
    argument: Option<&'a str>,
    cronexp: Option<&'a str>,
    event: Option<&'a str>,
    input: Option<PanelInput<'a>>,
    context: &'a Value,
    state: Option<&'a str>,
    unix_seconds: Option<u64>,
    offset_minutes: Option<i16>,
}

#[derive(NsonSerialize)]
struct PanelInput<'a> {
    purpose: &'a str,
    position: &'a str,
    #[njson(rename = "panelName")]
    panel_name: &'a str,
    initial: &'a Value,
}

// The native API can supply an arbitrarily deep Value. Bound recursion before
// encoding, and enforce the byte cap on escaped bytes as they are written.
fn bounded(value: &Value, depth: u32, remaining: &mut usize) -> bool {
    let debit = |bytes: usize, remaining: &mut usize| {
        if let Some(left) = remaining.checked_sub(bytes) {
            *remaining = left;
            true
        } else {
            false
        }
    };
    if !debit(1, remaining) {
        return false;
    }
    match value {
        Value::Object(map) => {
            depth > 0
                && map
                    .iter()
                    .all(|(k, v)| debit(k.len(), remaining) && bounded(v, depth - 1, remaining))
        }
        Value::Array(list) => depth > 0 && list.iter().all(|v| bounded(v, depth - 1, remaining)),
        Value::String(s) => debit(s.len(), remaining),
        _ => true,
    }
}

struct InputBuffer(Vec<u8>);

impl nextjson::Write for InputBuffer {
    fn write_all(&mut self, bytes: &[u8]) -> nextjson::Result<()> {
        if bytes.len() > MAX_JSON - self.0.len() {
            return Err(nextjson::Error::custom("Oversized module task input"));
        }
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

fn encode(input: TaskInput<'_>) -> Result<String> {
    let invalid = || Error::config("Invalid or oversized module task input");
    let mut remaining = MAX_JSON;
    if !bounded(input.context, MAX_DEPTH - 1, &mut remaining) {
        return Err(invalid());
    }
    let mut buf = InputBuffer(Vec::with_capacity(512));
    nextjson::to_writer(&mut buf, &input).map_err(|_| invalid())?;
    String::from_utf8(buf.0).map_err(|_| invalid())
}

fn decode(text: &str) -> std::result::Result<Value, ScriptError> {
    let mut decoder =
        Decoder::with_config(text.as_bytes(), DecodeConfig::new().max_depth(MAX_DEPTH));
    let value = CheckedValue::nextdecode(&mut decoder).map_err(|_| ScriptError::Output)?;
    decoder.end().map_err(|_| ScriptError::Output)?;
    Ok(value.0)
}

/// Each tag owns an immutable program snapshot and its own panel cache.
#[derive(Default)]
pub struct TaskRegistry {
    bindings: RwLock<HashMap<String, Arc<Binding>>>,
    slots: [Mutex<()>; 4],
    interfaces: Mutex<interfaces::Sampler>,
    measuring: Mutex<Arc<()>>,
}

struct Binding {
    manifest: TaskManifest,
    programs: HashMap<String, Arc<JsonTransform>>,
    schedules: HashMap<String, (Cron, Mutex<Option<u64>>)>,
    panels: HashMap<String, Mutex<Option<PanelCache>>>,
    code_bytes: usize,
}

struct PanelCache {
    updated: Instant,
    output: Value,
    state: Option<String>,
}

#[derive(NsonSerialize)]
pub struct TaskResult {
    pub output: Value,
    pub usage: Option<ScriptUsage>,
}

/// `Cron` takes the current Unix time and the host's signed local UTC offset
/// in minutes. The caller re-arms alarms after timezone and DST changes.
#[derive(Clone, Copy)]
pub enum Trigger<'a> {
    Manual,
    Event(&'a str),
    Cron {
        unix_seconds: u64,
        offset_minutes: i16,
    },
    Panel,
    Refresh,
    Cached,
}

fn check_clock(at: u64, offset: i16) -> Result<()> {
    if at > 253_402_300_799 || !(-840..=840).contains(&offset) {
        return Err(Error::config("Invalid module clock"));
    }
    Ok(())
}

impl TaskRegistry {
    fn permit(&self) -> Result<parking_lot::MutexGuard<'_, ()>> {
        self.slots
            .iter()
            .find_map(Mutex::try_lock)
            .ok_or_else(|| Error::config("Module task slots busy"))
    }

    pub fn bind(
        &self,
        tag: &str,
        manifest: TaskManifest,
        wasm: &HashMap<String, Vec<u8>>,
    ) -> Result<()> {
        if !manifest::valid_name(tag) || manifest.text().is_empty() {
            return Err(Error::config("Invalid module task binding"));
        }
        let _slot = self.permit()?;
        let mut programs = HashMap::new();
        let mut cache = TransformCache::default();
        let mut schedules = HashMap::new();
        let mut code_bytes = 0;
        for job in &manifest.scripts {
            if !programs.contains_key(&job.path) {
                let bytes = wasm
                    .get(&job.path)
                    .ok_or_else(|| Error::config("Missing module task WASM"))?;
                if bytes.len() > MAX_CODE - code_bytes {
                    return Err(Error::config("Module task code limit exceeded"));
                }
                code_bytes += bytes.len();
                programs.insert(
                    job.path.clone(),
                    cache
                        .compile(bytes)
                        .map_err(|e| Error::config(e.to_string()))?,
                );
            }
            if let Some(expr) = &job.cronexp {
                let schedule =
                    Cron::parse(expr).ok_or_else(|| Error::config("Invalid cron schedule"))?;
                schedules.insert(job.name.clone(), (schedule, Mutex::new(None)));
            }
        }
        if programs.len() != wasm.len() {
            return Err(Error::config("Unexpected module task WASM"));
        }
        let panels = manifest
            .panels
            .iter()
            .map(|p| (p.name.clone(), Mutex::new(None)))
            .collect();
        let binding = Arc::new(Binding {
            manifest,
            programs,
            schedules,
            panels,
            code_bytes,
        });
        let mut bindings = self.bindings.write();
        let used: usize = bindings
            .iter()
            .filter(|(k, _)| *k != tag)
            .map(|(_, b)| b.code_bytes)
            .sum();
        if used + code_bytes > MAX_CODE || (bindings.len() >= 32 && !bindings.contains_key(tag)) {
            return Err(Error::config("Module task registry full"));
        }
        let old = bindings.insert(tag.into(), binding);
        drop(bindings);
        drop(old);
        Ok(())
    }

    pub fn remove(&self, tag: &str) -> bool {
        self.bindings.write().remove(tag).is_some()
    }

    fn binding(&self, tag: &str) -> Result<Arc<Binding>> {
        self.bindings
            .read()
            .get(tag)
            .cloned()
            .ok_or_else(|| Error::config("Unknown task binding"))
    }

    pub fn next(
        &self,
        tag: &str,
        name: &str,
        unix_seconds: u64,
        offset_minutes: i16,
    ) -> Result<Option<u64>> {
        check_clock(unix_seconds, offset_minutes)?;
        let binding = self.binding(tag)?;
        let (schedule, last) = binding
            .schedules
            .get(name)
            .ok_or_else(|| Error::config("Unknown cron job"))?;
        let fired = *last
            .try_lock()
            .ok_or_else(|| Error::config("Module task already running"))?;
        Ok(schedule
            .next_after(unix_seconds, offset_minutes, fired)
            .filter(|t| *t <= 253_402_300_799))
    }

    /// A skipped or duplicate clock tick returns `None`. A failed invocation
    /// cannot consume a tick or replace a successful panel response.
    pub fn run(
        &self,
        tag: &str,
        name: &str,
        trigger: Trigger<'_>,
        context: &Value,
    ) -> Result<Option<TaskResult>> {
        let _slot = self.permit()?;
        let binding = self.binding(tag)?;
        let invalid = || Error::config("Invalid module task or trigger");
        if !context.is_null() && !context.is_object() {
            return Err(invalid());
        }
        let busy = || Error::config("Module task already running");
        let mut panel_cache = None;
        let mut fired = None;
        let mut panel = None;
        let (job_name, source) = match trigger {
            Trigger::Panel | Trigger::Refresh | Trigger::Cached => {
                let p = binding
                    .manifest
                    .panels
                    .iter()
                    .find(|p| p.name == name)
                    .ok_or_else(invalid)?;
                let cache = binding.panels[&p.name].try_lock().ok_or_else(busy)?;
                if p.script_name.is_none()
                    || matches!(trigger, Trigger::Cached)
                    || (matches!(trigger, Trigger::Panel)
                        && (p.update_interval <= 0
                            || cache.as_ref().is_some_and(|entry| {
                                entry.updated.elapsed().as_secs() < p.update_interval as u64
                            })))
                {
                    return Ok(Some(TaskResult {
                        output: cache
                            .as_ref()
                            .map_or_else(|| p.initial.clone(), |entry| entry.output.clone()),
                        usage: None,
                    }));
                }
                panel_cache = Some(cache);
                panel = Some(PanelInput {
                    purpose: "panel",
                    position: "policy-selection",
                    panel_name: name,
                    initial: &p.initial,
                });
                (
                    p.script_name.as_deref().ok_or_else(invalid)?,
                    if matches!(trigger, Trigger::Refresh) {
                        "button"
                    } else {
                        "auto-interval"
                    },
                )
            }
            Trigger::Cron {
                unix_seconds,
                offset_minutes,
            } => {
                check_clock(unix_seconds, offset_minutes)?;
                let (schedule, last) = binding.schedules.get(name).ok_or_else(invalid)?;
                let Some(slot) = schedule.slot(unix_seconds, offset_minutes) else {
                    return Ok(None);
                };
                let guard = last.try_lock().ok_or_else(busy)?;
                if guard.is_some_and(|previous| previous >= slot) {
                    return Ok(None);
                }
                fired = Some((guard, slot));
                (name, "cron")
            }
            Trigger::Event(_) => (name, "event"),
            Trigger::Manual => (name, "manual"),
        };
        let job = binding
            .manifest
            .scripts
            .iter()
            .find(|s| s.name == job_name)
            .ok_or_else(invalid)?;
        let event = match trigger {
            Trigger::Event(event) if job.event_name.as_deref() == Some(event) => Some(event),
            Trigger::Event(_) => return Err(invalid()),
            Trigger::Manual if job.event_name.is_some() => Some("manually"),
            _ => None,
        };
        let (unix_seconds, offset_minutes) = match trigger {
            Trigger::Cron {
                unix_seconds,
                offset_minutes,
            } => (Some(unix_seconds), Some(offset_minutes)),
            _ => (None, None),
        };
        let state = panel_cache
            .as_ref()
            .and_then(|cache| cache.as_ref())
            .and_then(|v| v.state.as_deref());
        let input = encode(TaskInput {
            version: 1,
            name: job_name,
            script_path: &job.path,
            kind: &job.kind,
            trigger: source,
            argument: job.argument.as_deref(),
            cronexp: job.cronexp.as_deref(),
            event,
            input: panel,
            context,
            state,
            unix_seconds,
            offset_minutes,
        })?;
        let (result, state) = binding.programs[&job.path]
            .run(input, 16 << 20, 10_000_000, MAX_JSON, |text, usage| {
                let mut output = decode(text)?;
                let fields = output.as_object_mut().ok_or(ScriptError::Output)?;
                let mut state = None;
                if panel_cache.is_some() {
                    if let Some(value) = fields.remove("state") {
                        match value {
                            Value::String(s) if s.len() <= 1024 => state = Some(s),
                            _ => return Err(ScriptError::Output),
                        }
                    }
                    if !manifest::valid_panel(&output, true) {
                        return Err(ScriptError::Output);
                    }
                }
                Ok((
                    TaskResult {
                        output,
                        usage: Some(usage),
                    },
                    state,
                ))
            })
            .map_err(|_| Error::config("Module task execution or output validation failed"))?;
        if let Some(mut cache) = panel_cache {
            *cache = Some(PanelCache {
                updated: Instant::now(),
                output: result.output.clone(),
                state,
            });
        }
        if let Some((mut last, slot)) = fired {
            *last = Some(slot);
        }
        Ok(Some(result))
    }
}
