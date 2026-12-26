use super::{Cron, Error, NsonSerialize, Result, Value};
use crate::engine::{
    http_module::{flag, module_fields, panel_fields, payload, token},
    resources::resource_url,
};

const MAX_SOURCE: usize = 256 << 10;

/// Only the reviewed task declarations are replayed when binding. They may
/// contain private arguments, so Debug deliberately omits the source.
#[derive(Default, NsonSerialize)]
pub struct TaskManifest {
    text: String,
    pub(super) scripts: Vec<Job>,
    pub(super) panels: Vec<Panel>,
}

impl std::fmt::Debug for TaskManifest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskManifest")
            .field("scripts", &self.scripts.len())
            .field("panels", &self.panels.len())
            .finish()
    }
}

#[derive(NsonSerialize)]
pub struct Job {
    pub name: String,
    #[njson(rename = "type")]
    pub kind: String,
    pub path: String,
    pub argument: Option<String>,
    pub cronexp: Option<String>,
    pub event_name: Option<String>,
    pub wake_system: bool,
    pub timeout: u32,
    pub script_update_interval: Option<i32>,
    pub profile_version_required: Option<u32>,
}

#[derive(NsonSerialize)]
pub struct Panel {
    pub name: String,
    pub script_name: Option<String>,
    pub update_interval: i32,
    pub initial: Value,
}

pub(super) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name == name.trim()
        && !name.contains(char::is_control)
        && !name.starts_with(['#', ';'])
        && !name.contains('=')
}

pub(super) fn valid_panel(value: &Value, title_required: bool) -> bool {
    let Some(fields) = value.as_object() else {
        return false;
    };
    if title_required && !fields.contains_key("title") {
        return false;
    }
    fields.iter().all(|(key, v)| {
        let Some(s) = v.as_str() else { return false };
        match key {
            "title" => !s.trim().is_empty() && s.len() <= 512 && !s.contains(char::is_control),
            "content" => {
                s.len() <= 8192
                    && !s.contains(|c: char| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
            }
            "style" => matches!(s, "good" | "info" | "alert" | "error"),
            "icon" => {
                !s.is_empty()
                    && s.len() <= 128
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            }
            "icon-color" => s.strip_prefix('#').is_some_and(|c| {
                matches!(c.len(), 6 | 8) && c.bytes().all(|b| b.is_ascii_hexdigit())
            }),
            _ => false,
        }
    })
}

fn panel(line: &str) -> Option<Panel> {
    let (name, rest) = line.split_once('=')?;
    let name = name.trim();
    if !valid_name(name) {
        return None;
    }
    let mut fields = panel_fields(rest.trim())?;
    let script_name = fields.remove("script-name");
    if script_name.is_some_and(|n| !valid_name(n))
        || script_name.is_none() && fields.contains_key("update-interval")
    {
        return None;
    }
    let update_interval = fields
        .remove("update-interval")
        .unwrap_or("-1")
        .parse()
        .ok()?;
    if update_interval < -1 {
        return None;
    }
    let mut initial = nextjson::Map::new();
    // nextjson preserves insertion order, including for equality and the
    // guest input. Replaying a manifest must reproduce the exact same object.
    for key in ["title", "content", "style", "icon", "icon-color"] {
        let Some(value) = fields.remove(key) else {
            continue;
        };
        let mut text = payload(value);
        if key == "content" {
            text = text.replace("\\n", "\n");
        }
        initial.insert(key.into(), Value::String(text));
    }
    if !fields.is_empty() {
        return None;
    }
    let initial = Value::Object(initial);
    valid_panel(&initial, script_name.is_none()).then(|| Panel {
        name: name.into(),
        script_name: script_name.map(str::to_owned),
        update_interval,
        initial,
    })
}

fn script(line: &str) -> Option<Option<Job>> {
    // Legacy modules guard their optional generic panel script with a minimum
    // profile format. Preserve the directive when the host replays this manifest.
    let (line, profile_version_required) =
        if let Some(rest) = line.strip_prefix("#!PROFILE-VERSION-REQUIRED") {
            let (version, entry) = rest
                .strip_prefix(char::is_whitespace)?
                .trim_start()
                .split_once(char::is_whitespace)?;
            if !version.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let version = version.parse().ok()?;
            if !(1..=10).contains(&version) {
                return None;
            }
            (entry.trim_start(), Some(version))
        } else {
            (line, None)
        };
    let (first, tail) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
    if matches!(first, "http-request" | "http-response") && !tail.trim_start().starts_with('=') {
        return profile_version_required.is_none().then_some(None);
    }
    let (name, kind, mut fields) =
        if matches!(first, "generic" | "cron") && !tail.trim_start().starts_with('=') {
            let tail = tail.trim_start();
            let (expr, rest) = if first == "cron" {
                let (expr, rest) = token(tail, false)?;
                (Some(expr), rest.trim_start())
            } else {
                (None, tail)
            };
            let mut opts = module_fields(rest, true)?;
            if let Some(expr) = expr
                && opts.insert("cronexp", expr).is_some()
            {
                return None;
            }
            (opts.remove("tag")?, first, opts)
        } else {
            let (name, rest) = line.split_once('=')?;
            let mut opts = module_fields(rest.trim(), true)?;
            let kind = opts.remove("type").unwrap_or("generic");
            if matches!(kind, "http-request" | "http-response") {
                return profile_version_required.is_none().then_some(None);
            }
            (name.trim(), kind, opts)
        };
    if !valid_name(name) || (profile_version_required.is_some() && kind != "generic") {
        return None;
    }
    let path = fields.remove("script-path")?;
    if !path.starts_with("https://") {
        return None;
    }
    let path = resource_url(path).ok()?;
    let argument = fields.remove("argument").map(payload);
    if argument.as_ref().is_some_and(|s| s.len() > 4096) {
        return None;
    }
    let timeout = fields
        .remove("timeout")
        .unwrap_or("5")
        .parse::<u32>()
        .ok()?;
    if timeout == 0
        || !matches!(
            fields.remove("engine"),
            None | Some("auto" | "jsc" | "webview")
        )
    {
        return None;
    }
    let script_update_interval = fields
        .remove("script-update-interval")
        .map(str::parse)
        .transpose()
        .ok()?;
    let mut job = Job {
        name: name.into(),
        kind: kind.into(),
        path,
        argument,
        cronexp: None,
        event_name: None,
        wake_system: false,
        timeout,
        script_update_interval,
        profile_version_required,
    };
    match kind {
        "generic" => (),
        "cron" => {
            let expr = fields.remove("cronexp")?;
            Cron::parse(expr)?;
            job.cronexp = Some(expr.into());
            job.wake_system = flag(fields.remove("wake-system").unwrap_or("false"))?;
        }
        "event" => {
            let event = fields.remove("event-name")?;
            if !matches!(
                event,
                "network-changed" | "notification" | "engine-started" | "profile-reloaded"
            ) {
                return None;
            }
            job.event_name = Some(event.into());
        }
        _ => return None,
    }
    fields.is_empty().then_some(Some(job))
}

impl TaskManifest {
    pub fn text(&self) -> &str {
        &self.text
    }
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.scripts.iter().map(|job| job.path.as_str())
    }
    pub fn scripts(&self) -> &[Job] {
        &self.scripts
    }
    pub fn panels(&self) -> &[Panel] {
        &self.panels
    }
    pub fn panel_count(&self) -> usize {
        self.panels.len()
    }

    /// Parse a reviewed task-only manifest. HTTP entries, arguments requiring
    /// expansion and unrelated settings cannot become part of a binding.
    pub fn parse(text: &str) -> Result<Self> {
        let invalid = || Error::config("Expected reviewed module task declarations");
        if text.len() > MAX_SOURCE {
            return Err(invalid());
        }
        let mut tasks = Self::default();
        let mut section = None;
        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if line.eq_ignore_ascii_case("[Panel]") {
                section = Some(true);
            } else if line.eq_ignore_ascii_case("[Script]") {
                section = Some(false);
            } else if !tasks.push(section.ok_or_else(invalid)?, line, index + 1)? {
                return Err(invalid());
            }
        }
        tasks.finish()?.ok_or_else(invalid)
    }

    pub(in crate::engine) fn push(
        &mut self,
        is_panel: bool,
        line: &str,
        number: usize,
    ) -> Result<bool> {
        let bad = || Error::config(format!("Invalid module task at line {number}"));
        if line.len() > 65536 || line.contains(['\0', '\r', '\n']) || line.contains("{{{") {
            return Err(bad());
        }
        let header = if is_panel {
            let item = panel(line).ok_or_else(bad)?;
            if self.panels.len() >= 32 || self.panels.iter().any(|p| p.name == item.name) {
                return Err(bad());
            }
            self.panels.push(item);
            "[Panel]\n"
        } else {
            let Some(job) = script(line).ok_or_else(bad)? else {
                return Ok(false);
            };
            if self.scripts.len() >= 32 || self.scripts.iter().any(|j| j.name == job.name) {
                return Err(bad());
            }
            self.scripts.push(job);
            "[Script]\n"
        };
        if self.text.len() + header.len() + line.len() + 1 > MAX_SOURCE {
            return Err(bad());
        }
        self.text.push_str(header);
        self.text.push_str(line);
        self.text.push('\n');
        Ok(true)
    }

    pub(in crate::engine) fn finish(self) -> Result<Option<Self>> {
        for panel in &self.panels {
            if let Some(name) = &panel.script_name
                && !self
                    .scripts
                    .iter()
                    .any(|s| &s.name == name && s.kind == "generic")
            {
                return Err(Error::config(
                    "Panel must reference a declared generic script",
                ));
            }
        }
        Ok((!self.text.is_empty()).then_some(self))
    }
}
