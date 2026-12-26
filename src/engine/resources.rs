//! User-selected rule and module resources. Listing a catalog never fetches its entries.
use super::config::{Config, codec};
use crate::common::{http, socket::DialContext};
use courierust::courierust_http::{HeaderName, HeaderValue, Method, Request, uri::Url};
use nextjson::{NsonSerialize, Value};
use std::collections::HashSet;
use std::time::{Duration, Instant};

mod qx;
pub(crate) use qx::install_link as qx_install_link;
pub use qx::{QxResource, parse_qx_catalog};

pub const SURGE_MODULES: &str = "https://son.zhiaon.top/";
pub const CLASH_MODULE: &str = "https://0x0021.github.io/ClashModule/";
pub const SURGE_RULES: &str = "https://son.zhiaon.top/rules";
const SURGE_INDEX: &str = "https://son.zhiaon.top/data/modules.json";
const RULE_INDEX: &str = "https://son.zhiaon.top/data/rulesets.json";
const CLASH_INDEX: &str = "https://0x0021.github.io/ClashModule/qingr.json";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ResourceError {
    #[error("expected a single HTTPS resource or supported install link")]
    Url,
    #[error("resource request failed")]
    Transport,
    #[error("resource returned HTTP {0}")]
    Status(u16),
    #[error("expected a UTF-8 document up to 16 MiB")]
    Document,
    #[error("Map Local file exceeds 1 MiB")]
    MapFileTooLarge,
    #[error("unrecognized or empty module catalog")]
    Catalog,
}

/// A catalog entry is a choice for the user. Its URL is never opened implicitly.
#[derive(NsonSerialize)]
pub struct CatalogEntry {
    pub name: String,
    pub description: String,
    /// `module`, `rewrite` or `rule`. A catalog is not an execution manifest.
    pub kind: String,
    pub url: String,
    pub tags: Vec<String>,
}

pub(super) fn https(text: &str) -> Result<Url, ResourceError> {
    if text.len() > 8192 || text.contains('#') {
        return Err(ResourceError::Url);
    }
    let url = http::parse_url(text).map_err(|_| ResourceError::Url)?;
    if url.scheme != "https" {
        return Err(ResourceError::Url);
    }
    Ok(url)
}

pub(super) fn unescape(input: &str) -> Result<String, ResourceError> {
    let mut out = Vec::with_capacity(input.len());
    let mut bytes = input.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let mut digit = || {
                bytes
                    .next()
                    .and_then(|b| (b as char).to_digit(16))
                    .ok_or(ResourceError::Url)
            };
            out.push((digit()? * 16 + digit()?) as u8);
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).map_err(|_| ResourceError::Url)
}

/// Resolve exactly one wrapper. Preserve literal '+' and the inner URL's escaping.
pub fn resource_url(input: &str) -> Result<String, ResourceError> {
    let input = input.trim();
    if input.len() > 24576 || input.contains('#') {
        return Err(ResourceError::Url);
    }
    let value = match input.split_once('?') {
        Some((prefix, query)) if !prefix.starts_with("https://") => {
            if query.contains('&') {
                return Err(ResourceError::Url);
            }
            let key = match prefix.to_ascii_lowercase().as_str() {
                "surge:///install-module" | "surge://install-module" | "hako://install-module" => {
                    "url="
                }
                "loon://import" | "loon:///import" => "plugin=",
                _ if qx_install_link(input) => return qx::single(query),
                _ => return Err(ResourceError::Url),
            };
            let link = query.strip_prefix(key).ok_or(ResourceError::Url)?;
            if link.starts_with("https://") {
                link.to_owned()
            } else {
                unescape(link)?
            }
        }
        _ => input.to_owned(),
    };
    https(&value)?;
    Ok(value)
}

/// Fetch a resource selected by the local host. No cookies, redirects or transport downgrade.
pub fn download(input: &str, dial: &DialContext) -> Result<String, ResourceError> {
    fetch(
        https(&resource_url(input)?)?,
        dial,
        Config::MAX_PROFILE_BYTES,
    )?
    .text()
    .map_err(|_| ResourceError::Document)
}

/// Explicit, single-resource download for a host reviewing a Map Local dependency.
pub fn download_map_file(input: &str, dial: &DialContext) -> Result<Vec<u8>, ResourceError> {
    let response =
        fetch(https(input)?, dial, super::http_module::BODY_LIMIT).map_err(
            |error| match error {
                ResourceError::Document => ResourceError::MapFileTooLarge,
                other => other,
            },
        )?;
    Ok(response.into_bytes())
}

fn fetch(url: Url, dial: &DialContext, limit: usize) -> Result<http::HttpResponse, ResourceError> {
    let mut request = Request::new(Method::GET, url.path_and_query.clone());
    request.headers.insert(
        HeaderName::from_lowercase("accept-encoding"),
        HeaderValue::from_static("identity"),
    );
    request.headers.insert(
        HeaderName::from_lowercase("user-agent"),
        HeaderValue::from_static(concat!("Corduit/", env!("CARGO_PKG_VERSION"))),
    );
    let timeout = Duration::from_secs(30);
    let end = Instant::now() + timeout;
    let socket = dial
        .connect_host(&url.host, url.port, timeout)
        .map_err(|_| ResourceError::Transport)?;
    let response =
        http::send_once(&url, socket, end, limit, &request).map_err(|err| match err {
            http::HttpError::BodyTooLarge => ResourceError::Document,
            _ => ResourceError::Transport,
        })?;
    if response.status() != 200 {
        return Err(ResourceError::Status(response.status()));
    }
    Ok(response)
}

/// ClashModule publishes its complete snapshot in the page and the rolling
/// Surge-only list in qingr.json. Both are addressable independently.
pub fn catalog_url(input: &str) -> Result<&'static str, ResourceError> {
    match input.trim().trim_end_matches('/') {
        "https://son.zhiaon.top" | SURGE_INDEX => Ok(SURGE_INDEX),
        SURGE_RULES | RULE_INDEX => Ok(RULE_INDEX),
        "https://0x0021.github.io/ClashModule" => Ok(CLASH_MODULE),
        CLASH_INDEX => Ok(CLASH_INDEX),
        _ => Err(ResourceError::Catalog),
    }
}

/// Also accepts the response body obtained by the platform's own HTTPS stack.
pub fn parse_catalog(input: &str) -> Result<Vec<CatalogEntry>, ResourceError> {
    if input.len() > Config::MAX_PROFILE_BYTES {
        return Err(ResourceError::Document);
    }
    let input = input.trim_start_matches('\u{feff}').trim_start();
    if qx_install_link(input) || qx::has_sections(input) {
        return qx::simple(qx::parse_qx_catalog(input)?);
    }
    let page = input.starts_with('<');
    let snapshot = if page {
        input
            .lines()
            .find_map(|line| {
                line.trim()
                    .strip_prefix("const SNAPSHOT = ")?
                    .strip_suffix(';')
            })
            .ok_or(ResourceError::Catalog)?
    } else {
        input
    };
    let doc = codec::json(snapshot).map_err(|_| ResourceError::Catalog)?;
    if !page && (doc.get("filter_remote").is_some() || doc.get("rewrite_remote").is_some()) {
        return qx::simple(qx::catalog(&doc)?);
    }
    let entries = match &doc {
        Value::Array(rows) => rows.as_slice(),
        _ if doc.get("rawUrl").is_some() => std::slice::from_ref(&doc),
        _ => doc
            .get("lists")
            .or_else(|| doc.get("items"))
            .and_then(Value::as_array)
            .ok_or(ResourceError::Catalog)?
            .as_slice(),
    };
    let mut seen = HashSet::new();
    let mut result = Vec::new();
    let additional = doc
        .get("qx")
        .and_then(|qx| qx.get("modules"))
        .and_then(Value::as_array);
    let default_kind = if doc.get("items").is_some() {
        "rule"
    } else {
        "module"
    };
    for (row, fallback) in entries
        .iter()
        .map(|r| (r, default_kind))
        .chain(additional.into_iter().flatten().map(|r| (r, "rewrite")))
    {
        let field = |key: &str| row.get(key).and_then(Value::as_str).map(str::trim);
        let Some(name) = field("name").filter(|s| !s.is_empty()) else {
            continue;
        };
        let url = if let Some(link) = field("rawUrl").or_else(|| field("url")) {
            if let Some(slug) = link
                .strip_prefix("/m/")
                .and_then(|s| s.strip_suffix(".sgmodule"))
                .filter(|s| valid_slug(s))
            {
                format!("{SURGE_MODULES}m/{slug}.sgmodule")
            } else if let Ok(url) = resource_url(link) {
                url
            } else {
                continue;
            }
        } else if let Some(slug) = field("slug").filter(|s| valid_slug(s)) {
            format!("{SURGE_MODULES}m/{slug}.sgmodule")
        } else {
            continue;
        };
        if seen.insert(url.clone()) {
            let kind = match field("kind") {
                Some(k @ ("rule" | "rewrite" | "module")) => k,
                _ if url.split('?').next().is_some_and(|s| s.ends_with(".list")) => "rule",
                _ => fallback,
            };
            let tags = row
                .get("tags")
                .or_else(|| row.get("tag"))
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            result.push(CatalogEntry {
                kind: kind.into(),
                name: name.to_owned(),
                description: field("description")
                    .or_else(|| field("desc"))
                    .unwrap_or_default()
                    .to_owned(),
                url,
                tags,
            });
        }
    }
    if page {
        append_extras(input, &mut seen, &mut result);
    }
    if result.is_empty() {
        return Err(ResourceError::Catalog);
    }
    Ok(result)
}

// Only recognize literal metadata and the site's BASE + '/path' form. Never
// evaluate JavaScript, resolve arbitrary expressions or follow page links.
fn append_extras(page: &str, seen: &mut HashSet<String>, out: &mut Vec<CatalogEntry>) {
    let Some((prefix, body)) = page.split_once("const EXTRA_MODS=[") else {
        return;
    };
    let Some((body, _)) = body.split_once("].map(") else {
        return;
    };
    let mut bases = std::collections::HashMap::new();
    for line in prefix
        .lines()
        .filter_map(|s| s.trim().strip_prefix("const "))
    {
        if let Some((name, value)) = line.split_once("='")
            && name.ends_with("_BASE")
            && let Some(url) = value.strip_suffix("';")
            && https(url).is_ok()
            && url.len() <= 1024
        {
            bases.insert(name, url);
        }
    }
    for row in body.split("{name:'").skip(1).take(4096) {
        let Some((name, rest)) = row.split_once('\'') else {
            continue;
        };
        let Some((metadata, url)) = rest.split_once("url:") else {
            continue;
        };
        let Some((base, path)) = url.split_once("+'/") else {
            continue;
        };
        let Some(base) = bases.get(base.trim()) else {
            continue;
        };
        let Some((path, end)) = path.split_once('\'') else {
            continue;
        };
        if !end.trim_start().starts_with('}')
            || path.contains(['\\', '\r', '\n'])
            || name.trim().is_empty()
        {
            continue;
        }
        let Ok(url) = resource_url(&format!("{base}/{path}")) else {
            continue;
        };
        if seen.insert(url.clone()) {
            let literal = |key: &str| {
                metadata
                    .split_once(key)?
                    .1
                    .split_once('\'')
                    .map(|v| v.0.to_owned())
            };
            out.push(CatalogEntry {
                kind: "module".into(),
                name: name.to_owned(),
                description: literal("desc:'").unwrap_or_default(),
                url,
                tags: literal("repo:'").into_iter().collect(),
            });
        }
    }
}

fn valid_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
