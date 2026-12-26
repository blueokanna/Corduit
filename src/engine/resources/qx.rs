//! Offline Quantumult X resource lists. The same row grammar applies to
//! install links, decoded JSON and stand-alone remote resource sections.
use super::{CatalogEntry, Config, ResourceError, Value, codec, https, unescape};
use ResourceError::{Catalog, Url};
use nextjson::{NsonDeserialize, NsonSerialize};
use std::collections::HashMap;

const MAX_ROWS: usize = 1024;
const RULES: &str = "filter_remote";
const REWRITES: &str = "rewrite_remote";

pub(crate) fn install_link(input: &str) -> bool {
    input.trim().split_once('?').is_some_and(|(prefix, _)| {
        prefix.eq_ignore_ascii_case("quantumult-x:///add-resource")
            || prefix.eq_ignore_ascii_case("quantumult-x://add-resource")
    })
}

fn decode(query: &str) -> Result<Value, ResourceError> {
    let payload = query
        .strip_prefix("remote-resource=")
        .filter(|p| !p.contains(['&', '#']))
        .ok_or(Url)?;
    codec::json(&unescape(payload)?).map_err(|_| Url)
}

/// Reviewable metadata for one remote QX resource. Refresh is scheduled by
/// the host. Both the device check and policy override precede installation.
#[derive(NsonSerialize, NsonDeserialize, PartialEq, Eq)]
pub struct QxResource {
    pub name: String,
    pub kind: String,
    pub url: String,
    pub enabled: bool,
    pub update_interval: i32,
    pub force_policy: Option<String>,
    pub require_devices: Vec<String>,
}

impl QxResource {
    fn validate_options(&self) -> Result<(), ResourceError> {
        if !matches!(self.kind.as_str(), "rule" | "rewrite")
            || self.url.contains(',')
            || self.name.is_empty()
            || self.name.len() > 1024
            || self.name.contains(char::is_control)
            || self.force_policy.as_deref().is_some_and(|p| {
                self.kind != "rule"
                    || p.is_empty()
                    || p.len() > 255
                    || p.trim() != p
                    || p.contains([',', '(', ')'])
                    || p.contains(char::is_control)
            })
            || self.require_devices.len() > 64
            || self.require_devices.iter().enumerate().any(|(i, device)| {
                !(1..=128).contains(&device.len())
                    || self.require_devices[..i].contains(device)
                    || !device
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            })
        {
            return Err(Catalog);
        }
        Ok(())
    }

    /// Validate a host-selected row again, including when the host fetched
    /// the content itself. Never send the local device ID to the origin.
    pub fn permits(&self, device: Option<&str>) -> bool {
        self.enabled
            && https(&self.url).is_ok()
            && self.validate_options().is_ok()
            && (self.require_devices.is_empty()
                || device.is_some_and(|id| self.require_devices.iter().any(|d| d == id)))
    }

    fn plain(&self) -> bool {
        self.enabled
            && self.update_interval == 86400
            && self.force_policy.is_none()
            && self.require_devices.is_empty()
    }
}

fn row(input: &str, kind: &str) -> Result<QxResource, ResourceError> {
    if input.len() > 20 << 10 || input.contains(char::is_control) {
        return Err(Url);
    }
    let mut parts = input.split(',');
    let url = parts.next().ok_or(Url)?;
    let parsed = https(url)?;
    let mut tag = None;
    let mut enabled = None;
    let mut parser = false;
    let mut interval = None;
    let mut policy = None;
    let mut devices = Vec::new();
    let mut in_devices = false;
    for field in parts {
        if in_devices && !field.contains('=') {
            if devices.len() >= 64 {
                return Err(Url);
            }
            devices.push(field.trim().to_owned());
            continue;
        }
        in_devices = false;
        let (key, value) = field.trim().split_once('=').ok_or(Url)?;
        let value = value.trim();
        match key.trim_end() {
            "tag" if tag.is_none() && value.len() <= 1024 => tag = Some(value),
            "enabled" if enabled.is_none() => {
                enabled = Some(value.parse::<bool>().map_err(|_| Url)?)
            }
            "opt-parser" if !parser && value == "false" => parser = true,
            "update-interval" if interval.is_none() => {
                interval = Some(value.parse::<i32>().map_err(|_| Url)?)
            }
            "force-policy" if policy.is_none() => policy = Some(value.to_owned()),
            "require-devices" if devices.is_empty() => {
                devices.push(value.to_owned());
                in_devices = true;
            }
            _ => return Err(Url),
        }
    }
    let entry = QxResource {
        name: match tag.filter(|t| !t.is_empty()) {
            Some(tag) => tag.to_owned(),
            None => parsed.host,
        },
        kind: kind.into(),
        url: url.into(),
        enabled: enabled.unwrap_or(true),
        update_interval: interval.unwrap_or(86400),
        force_policy: policy,
        require_devices: devices,
    };
    entry.validate_options().map_err(|_| Url)?;
    Ok(entry)
}

pub(super) fn single(query: &str) -> Result<String, ResourceError> {
    let doc = decode(query)?;
    let fields = doc.as_object().filter(|m| m.len() == 1).ok_or(Url)?;
    let [entry] = fields
        .get(RULES)
        .or_else(|| fields.get(REWRITES))
        .and_then(Value::as_array)
        .ok_or(Url)?
        .as_slice()
    else {
        return Err(Url);
    };
    let kind = if fields.contains_key(RULES) {
        "rule"
    } else {
        "rewrite"
    };
    let entry = row(entry.as_str().ok_or(Url)?, kind)?;
    entry.plain().then_some(entry.url).ok_or(Url)
}

#[derive(Default)]
struct Entries {
    rows: usize,
    seen: HashMap<String, (&'static str, usize)>,
    rules: Vec<QxResource>,
    rewrites: Vec<QxResource>,
}

impl Entries {
    fn add(&mut self, section: &str, input: &str) -> Result<(), ResourceError> {
        self.rows += 1;
        if self.rows > MAX_ROWS {
            return Err(Catalog);
        }
        let (kind, entries) = match section {
            RULES => ("rule", &mut self.rules),
            REWRITES => ("rewrite", &mut self.rewrites),
            _ => return Err(Catalog),
        };
        let entry = row(input, kind).map_err(|_| Catalog)?;
        if let Some(&(previous, index)) = self.seen.get(&entry.url) {
            return if previous == kind && entries[index] == entry {
                Ok(())
            } else {
                Err(Catalog)
            };
        }
        self.seen.insert(entry.url.clone(), (kind, entries.len()));
        entries.push(entry);
        Ok(())
    }

    fn finish(mut self) -> Result<Vec<QxResource>, ResourceError> {
        if self.rows == 0 {
            return Err(Catalog);
        }
        self.rules.append(&mut self.rewrites);
        Ok(self.rules)
    }
}

pub(super) fn catalog(doc: &Value) -> Result<Vec<QxResource>, ResourceError> {
    let mut entries = Entries::default();
    for (key, list) in doc.as_object().ok_or(Catalog)?.iter() {
        if key != RULES && key != REWRITES {
            return Err(Catalog);
        }
        for item in list.as_array().ok_or(Catalog)? {
            entries.add(key, item.as_str().ok_or(Catalog)?)?;
        }
    }
    entries.finish()
}

fn lines(input: &str) -> impl Iterator<Item = &str> {
    input
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with(['#', ';']) && !s.starts_with("//"))
}

pub(super) fn has_sections(input: &str) -> bool {
    lines(input).next().is_some_and(|s| {
        s.eq_ignore_ascii_case("[filter_remote]") || s.eq_ignore_ascii_case("[rewrite_remote]")
    })
}

fn sections(input: &str) -> Result<Vec<QxResource>, ResourceError> {
    let mut entries = Entries::default();
    let mut section = "";
    for line in lines(input) {
        if line.eq_ignore_ascii_case("[filter_remote]") {
            section = RULES;
        } else if line.eq_ignore_ascii_case("[rewrite_remote]") {
            section = REWRITES;
        } else {
            entries.add(section, line)?;
        }
    }
    entries.finish()
}

/// Read a bundle locally, retaining options which a plain catalog cannot express.
pub fn parse_qx_catalog(input: &str) -> Result<Vec<QxResource>, ResourceError> {
    if input.len() > Config::MAX_PROFILE_BYTES {
        return Err(ResourceError::Document);
    }
    let input = input.trim_start_matches('\u{feff}').trim();
    if install_link(input) {
        let (_, query) = input.split_once('?').ok_or(Catalog)?;
        catalog(&decode(query).map_err(|_| Catalog)?)
    } else if has_sections(input) {
        sections(input)
    } else {
        catalog(&codec::json(input).map_err(|_| Catalog)?)
    }
}

// Existing clients consume a URL directly. Refuse to erase policy, device
// restrictions or a requested refresh interval when returning that shape.
pub(super) fn simple(rows: Vec<QxResource>) -> Result<Vec<CatalogEntry>, ResourceError> {
    rows.into_iter()
        .map(|entry| {
            if !entry.plain() {
                return Err(Catalog);
            }
            Ok(CatalogEntry {
                name: entry.name,
                kind: entry.kind,
                url: entry.url,
                description: String::new(),
                tags: Vec::new(),
            })
        })
        .collect()
}
