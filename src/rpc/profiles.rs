//! Local host tools. File and network inputs must be selected outside the imported document.
use super::{Args, HandlerResult, value};
use crate::common::socket::DialContext;
use crate::engine::{Config, ProfileEdits, presets, resources, script::ProfileScript};
use nextjson::{Map, Value};

pub(super) fn is_local(method: &str) -> bool {
    matches!(
        method,
        "profile_catalog"
            | "generate_age_key"
            | "age_recipient"
            | "profile_module_arguments"
            | "profile_copy"
            | "profile_system_proxy"
            | "profile_presets"
            | "profile_http_module"
            | "profile_tasks"
    )
}

pub(super) fn generate_age_key(args: Args<'_>) -> HandlerResult {
    use crate::crypto::age::{Algorithm, KeyPair};
    fields(&args, &["algorithm"])?;
    let kind = Algorithm::parse(optional(&args, "algorithm")?.ok_or("missing algorithm")?)
        .ok_or("unsupported age algorithm")?;
    let pair = KeyPair::generate_with(kind, |seed| getrandom::fill(seed))
        .map_err(|_| "system entropy unavailable")?;
    let mut response = Map::new();
    response.insert("algorithm".into(), Value::String(kind.as_str().into()));
    response.insert("recipient".into(), Value::String(pair.recipient().into()));
    response.insert(
        "identity".into(),
        Value::String(pair.expose_identity().into()),
    );
    Ok(Value::Object(response))
}

pub(super) fn age_recipient(args: Args<'_>) -> HandlerResult {
    fields(&args, &["identity"])?;
    let identity = optional(&args, "identity")?.ok_or("missing identity")?;
    let pair = crate::crypto::age::KeyPair::parse_identity(identity)
        .ok_or("invalid or unsupported age identity")?;
    Ok(Value::String(pair.recipient().into()))
}

pub(super) fn presets() -> HandlerResult {
    let mut map = Map::new();
    map.insert("dns".into(), value(&presets::DNS)?);
    map.insert("rules".into(), value(&presets::RULES)?);
    map.insert("applications".into(), value(&presets::APPLICATIONS)?);
    map.insert(
        "catalogs".into(),
        value(&[
            resources::SURGE_MODULES,
            resources::CLASH_MODULE,
            resources::SURGE_RULES,
        ])?,
    );
    Ok(Value::Object(map))
}

fn optional<'a>(args: &Args<'a>, name: &str) -> Result<Option<&'a str>, String> {
    args.0
        .get(name)
        .filter(|v| !v.is_null())
        .map(|v| {
            v.as_str()
                .ok_or_else(|| format!("expected string for {name}"))
        })
        .transpose()
}

fn fields(args: &Args<'_>, allowed: &[&str]) -> Result<(), String> {
    let map = args.0.as_object().ok_or("expected named arguments")?;
    if map.keys().any(|key| !allowed.contains(&key)) {
        return Err("unknown profile argument".into());
    }
    Ok(())
}

pub(super) fn catalog(args: Args<'_>) -> HandlerResult {
    use std::borrow::Cow;
    fields(&args, &["text", "url", "file", "qx_options"])?;
    let qx = args
        .0
        .get("qx_options")
        .map_or(Some(false), Value::as_bool)
        .ok_or("qx_options must be boolean")?;
    let input = match optional(&args, "url")? {
        Some(_) if optional(&args, "text")?.is_some() || optional(&args, "file")?.is_some() => {
            return Err("select one catalog input".into());
        }
        Some(url) if resources::qx_install_link(url) => Cow::Borrowed(url),
        Some(_) if qx => return Err("expected a local Quantumult X catalog or install link".into()),
        Some(url) => {
            let index = resources::catalog_url(url).map_err(|e| e.to_string())?;
            Cow::Owned(
                resources::download(index, &DialContext::current()).map_err(|e| e.to_string())?,
            )
        }
        None => input_document(&args)?,
    };
    if qx {
        value(&resources::parse_qx_catalog(&input).map_err(|e| e.to_string())?)
    } else {
        value(&resources::parse_catalog(&input).map_err(|e| e.to_string())?)
    }
}

// A selection comes from the local host. Check the complete record before
// opening any supplied file or contacting a server, even for disabled rows.
fn qx_selection(args: &Args<'_>) -> Result<Option<resources::QxResource>, String> {
    let device = optional(args, "qx_device")?;
    let Some(row) = args.0.get("qx_resource") else {
        if device.is_some() {
            return Err("qx_device requires qx_resource".into());
        }
        return Ok(None);
    };
    let keys = [
        "name",
        "kind",
        "url",
        "enabled",
        "update_interval",
        "force_policy",
        "require_devices",
    ];
    fields(&Args(row), &keys)?;
    if keys.iter().any(|key| row.get(key).is_none())
        || row
            .get("require_devices")
            .and_then(Value::as_array)
            .is_none_or(|d| d.len() > 64)
    {
        return Err("incomplete or invalid qx_resource".into());
    }
    let selected: resources::QxResource =
        nextjson::from_value(row.clone()).map_err(|_| "invalid qx_resource")?;
    if !selected.permits(device) || optional(args, "url")?.is_some_and(|url| url != selected.url) {
        return Err("ineligible Quantumult X resource or mismatched URL".into());
    }
    Ok(Some(selected))
}

pub(super) fn system_proxy(args: Args<'_>) -> HandlerResult {
    use crate::engine::SystemProxyEdits;
    fields(&args, &["prepend", "base", "append", "host"])?;
    let list = |name: &str| -> Result<Vec<String>, String> {
        let Some(values) = args.0.get(name) else {
            return Ok(Vec::new());
        };
        let values = values
            .as_array()
            .filter(|a| a.len() <= SystemProxyEdits::MAX_ENTRIES)
            .ok_or_else(|| format!("invalid {name} list"))?;
        values
            .iter()
            .map(|v| {
                v.as_str()
                    .filter(|s| s.len() <= 255)
                    .map(str::to_owned)
                    .ok_or_else(|| format!("invalid {name} entry"))
            })
            .collect()
    };
    let edits = SystemProxyEdits {
        prepend: list("prepend")?,
        append: list("append")?,
    };
    let policy = edits.compile(&list("base")?).map_err(|e| e.to_string())?;
    let bypass = optional(&args, "host")?
        .map(|host| policy.bypass(host))
        .transpose()
        .map_err(|e| e.to_string())?;
    Ok(nextjson::json!({"entries":policy.entries(), "bypass":bypass}))
}

pub(super) fn module_arguments(args: Args<'_>) -> HandlerResult {
    fields(&args, &["text", "url", "file"])?;
    let input = input_document(&args)?;
    value(&crate::engine::http_module::module_arguments(&input).map_err(|e| e.to_string())?)
}

fn input_document<'a>(args: &Args<'a>) -> Result<std::borrow::Cow<'a, str>, String> {
    use std::borrow::Cow;
    match (
        optional(args, "text")?,
        optional(args, "url")?,
        optional(args, "file")?,
    ) {
        (Some(text), None, None) => Ok(Cow::Borrowed(text)),
        (None, Some(url), None) => resources::download(url, &DialContext::current())
            .map(Cow::Owned)
            .map_err(|e| e.to_string()),
        (None, None, Some(path)) => {
            let bytes = crate::engine::config::codec::read_bounded(path.as_ref())
                .map_err(|e| e.to_string())?;
            String::from_utf8(bytes)
                .map(Cow::Owned)
                .map_err(|_| "expected UTF-8 module".into())
        }
        _ => Err("select one module input".into()),
    }
}

#[cfg(feature = "tls-mitm")]
fn validate_listener<'a>(
    config: &Config,
    tag: &str,
    tls: bool,
    mut hosts: impl Iterator<Item = &'a str>,
) -> crate::engine::error::Result<()> {
    use crate::engine::{Error, InboundType, config::inspection};
    let listener = config
        .inbounds
        .iter()
        .find(|v| {
            v.tag == tag
                && (v.inbound_type == InboundType::Mitm
                    || (!tls
                        && matches!(
                            v.inbound_type,
                            InboundType::Http | InboundType::Mixed | InboundType::Socks5
                        )))
        })
        .ok_or_else(|| Error::config("Missing inspection listener"))?;
    let allowed = inspection::inspection_hosts(listener, config.general.authentication.as_deref())?;
    if hosts.any(|h| {
        allowed
            .as_ref()
            .map_or_else(|| h.contains('_'), |list| !list.contains(h))
    }) {
        return Err(Error::config("Host outside listener scope"));
    }
    Ok(())
}

fn replacements<'a>(
    args: &Args<'_>,
    name: &str,
    ids: impl Iterator<Item = &'a str>,
    limit: usize,
    mut budget: usize,
) -> Result<std::collections::HashMap<String, Vec<u8>>, String> {
    let mut expected: std::collections::HashSet<_> = ids.collect();
    let mut result = std::collections::HashMap::new();
    if let Some(values) = args.0.get(name) {
        for (id, encoded) in values
            .as_object()
            .ok_or_else(|| format!("expected {name} map"))?
            .iter()
        {
            if !expected.remove(id) {
                return Err(format!("unknown {name} identifier"));
            }
            let max = limit.min(budget);
            let bytes = encoded
                .as_str()
                .filter(|s| s.len() <= max.div_ceil(3) * 4)
                .and_then(crate::crypto::codec::base64_decode)
                .filter(|b| b.len() <= max)
                .ok_or_else(|| format!("invalid or oversized {name} data"))?;
            budget -= bytes.len();
            result.insert(id.to_owned(), bytes);
        }
    }
    if !expected.is_empty() {
        return Err(format!("missing {name} data"));
    }
    Ok(result)
}

// Compiling a guest and running it can take much longer than looking up the
// instance. Keep lifecycle writers independent and discard stale results.
fn with_tasks<T>(
    call: impl FnOnce(&crate::engine::module_tasks::TaskRegistry) -> crate::engine::error::Result<T>,
) -> Result<T, String> {
    with_task_context(|_| (), |registry, ()| call(registry))
}

fn with_task_context<C, T>(
    capture: impl FnOnce(&crate::engine::Corduit) -> C,
    call: impl FnOnce(&crate::engine::module_tasks::TaskRegistry, C) -> crate::engine::error::Result<T>,
) -> Result<T, String> {
    use crate::runtime::with_instance;
    use std::sync::Arc;
    let (registry, context) =
        with_instance(|engine| Ok((Arc::clone(engine.module_tasks()), capture(engine))))
            .map_err(|e| e.to_string())?;
    let result = call(&registry, context).map_err(|e| e.to_string())?;
    let current = with_instance(|engine| Ok(Arc::ptr_eq(engine.module_tasks(), &registry)))
        .map_err(|e| e.to_string())?;
    if !current {
        return Err("Module task instance changed".into());
    }
    Ok(result)
}

fn measure(args: &Args<'_>) -> HandlerResult {
    use crate::engine::module_tasks::Measurement;
    let offset =
        || i16::try_from(args.i32("offset_minutes")?).map_err(|_| "invalid UTC offset".to_owned());
    let measurement = match optional(args, "kind")? {
        Some("warp") => {
            fields(args, &["action", "kind", "proxy", "timeout_ms"])?;
            Measurement::Warp {
                proxy: optional(args, "proxy")?
                    .ok_or("missing loopback HTTP proxy")?
                    .parse()
                    .map_err(|_| "invalid loopback proxy")?,
            }
        }
        Some("dns") => {
            fields(args, &["action", "kind", "host", "flush", "timeout_ms"])?;
            Measurement::Dns {
                host: optional(args, "host")?.ok_or("missing DNS host")?,
                flush: args.bool("flush")?,
            }
        }
        Some("subscription") => {
            fields(
                args,
                &["action", "kind", "url", "offset_minutes", "timeout_ms"],
            )?;
            Measurement::Subscription {
                url: optional(args, "url")?.ok_or("missing subscription URL")?,
                offset_minutes: offset()?,
            }
        }
        Some("speed") => {
            fields(
                args,
                &["action", "kind", "mib", "offset_minutes", "timeout_ms"],
            )?;
            Measurement::Speed {
                mib: args.u32("mib")?,
                offset_minutes: offset()?,
            }
        }
        Some("connectivity") => {
            fields(args, &["action", "kind", "timeout_ms"])?;
            Measurement::Connectivity
        }
        _ => return Err("unknown panel measurement".into()),
    };
    let timeout = std::time::Duration::from_millis(args.u64("timeout_ms")?);
    with_task_context(
        |engine| (engine.dial_context().snapshot(), engine.dns_resolver()),
        |tasks, (dial, resolver)| tasks.measure(measurement, &dial, resolver, timeout),
    )
}

pub(super) fn tasks(args: Args<'_>) -> HandlerResult {
    use crate::engine::module_tasks::{TaskManifest, Trigger};
    let action = optional(&args, "action")?;
    match action {
        Some("measure") => return measure(&args),
        Some("interfaces") => {
            fields(&args, &["action", "counters"])?;
            return with_tasks(|tasks| tasks.sample_interfaces(args.0.get("counters")));
        }
        _ => (),
    }
    let tag = args.string("tag")?;
    let clock = || -> Result<_, String> {
        let offset =
            i16::try_from(args.i32("offset_minutes")?).map_err(|_| "invalid UTC offset")?;
        Ok((args.u64("unix_seconds")?, offset))
    };
    match action {
        Some("bind") => {
            fields(&args, &["action", "tag", "text", "wasm"])?;
            let manifest =
                TaskManifest::parse(optional(&args, "text")?.ok_or("missing reviewed task text")?)
                    .map_err(|e| e.to_string())?;
            let wasm = replacements(&args, "wasm", manifest.paths(), 4 << 20, 8 << 20)?;
            with_tasks(|tasks| tasks.bind(&tag, manifest, &wasm))?;
            Ok(Value::Bool(true))
        }
        Some("remove") => {
            fields(&args, &["action", "tag"])?;
            with_tasks(|tasks| Ok(Value::Bool(tasks.remove(&tag))))
        }
        Some("next") => {
            fields(
                &args,
                &["action", "tag", "name", "unix_seconds", "offset_minutes"],
            )?;
            let name = args.string("name")?;
            let (at, offset) = clock()?;
            let next = with_tasks(|tasks| tasks.next(&tag, &name, at, offset))?;
            value(&next)
        }
        Some("run") => {
            let name = args.string("name")?;
            let trigger = match optional(&args, "trigger")? {
                Some("cron") => {
                    fields(
                        &args,
                        &[
                            "action",
                            "tag",
                            "name",
                            "trigger",
                            "context",
                            "unix_seconds",
                            "offset_minutes",
                        ],
                    )?;
                    let (unix_seconds, offset_minutes) = clock()?;
                    Trigger::Cron {
                        unix_seconds,
                        offset_minutes,
                    }
                }
                Some(other) => {
                    fields(&args, &["action", "tag", "name", "trigger", "context"])?;
                    match other {
                        "manual" => Trigger::Manual,
                        "auto-interval" => Trigger::Panel,
                        "button" => Trigger::Refresh,
                        "cached" => Trigger::Cached,
                        event => Trigger::Event(event),
                    }
                }
                None => return Err("missing task trigger".into()),
            };
            let context = args.0.get("context").unwrap_or(&Value::Null);
            let output = with_tasks(|tasks| tasks.run(&tag, &name, trigger, context))?;
            value(&output)
        }
        _ => Err("invalid module task action".into()),
    }
}

#[cfg(feature = "tls-mitm")]
fn http_origin(args: &Args<'_>) -> Result<(bool, u16), String> {
    let tls = match optional(args, "scheme")? {
        None | Some("https") => true,
        Some("http") => false,
        _ => return Err("expected http or https".into()),
    };
    let port = args
        .0
        .get("port")
        .map_or(Some(if tls { 443 } else { 80 }), super::exact_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p != 0)
        .ok_or("invalid port")?;
    Ok((tls, port))
}

#[cfg(feature = "tls-mitm")]
fn bind(args: Args<'_>) -> HandlerResult {
    use crate::engine::{
        config::inspection,
        http_module::{BODY_LIMIT, FILE_BUDGET, HttpModule, RpcCondition},
    };
    fields(
        &args,
        &[
            "action",
            "tag",
            "hosts",
            "scheme",
            "port",
            "text",
            "wasm",
            "files",
            "script_arguments",
            "wasm_aliases",
            "allow_body",
            "allow_state",
            "allow_rpc_method",
            "rpc_conditions",
            "query_conditions",
            "apollo_ad_operations",
            "response_redirect",
            "qx_http_response",
            "qx_response_scripts",
            "qx_binary_scripts",
            "allow_h2",
            "redirect_origins",
            "allow_app_searches",
        ],
    )?;
    let tag = args.string("tag")?;
    let (tls, port) = http_origin(&args)?;
    let hosts = args
        .get("hosts")?
        .as_array()
        .filter(|a| (1..=1024).contains(&a.len()))
        .ok_or("expected exact hosts")?
        .iter()
        .map(|v| {
            v.as_str()
                .and_then(if tls {
                    inspection::tls_host
                } else {
                    inspection::canonical_host
                })
                .ok_or("invalid host")
        })
        .collect::<Result<Vec<_>, _>>()?;
    if optional(&args, "action")? == Some("tunnel") {
        fields(&args, &["action", "tag", "hosts", "port", "text"])?;
        let text = optional(&args, "text")?.ok_or("missing reviewed exclusion list")?;
        let module = HttpModule::parse(text).map_err(|e| e.to_string())?;
        return crate::runtime::with_instance(|engine| {
            validate_listener(
                engine.config(),
                &tag,
                true,
                hosts.iter().map(String::as_str),
            )?;
            engine
                .proxy_manager()
                .inbound_manager()
                .mitm_scripts()
                .install_tunnel(&tag, &hosts, port, &module)?;
            Ok(Value::Bool(true))
        })
        .map_err(|e| e.to_string());
    }
    let allow_body = args
        .0
        .get("allow_body")
        .map_or(Some(false), Value::as_bool)
        .ok_or("allow_body must be boolean")?;
    let text = optional(&args, "text")?.ok_or("missing reviewed HTTP module text")?;
    let module = if let Some(selection) = args.0.get("qx_response_scripts") {
        if !tls || !allow_body || args.0.get("qx_http_response").is_some() {
            return Err("QX response selection requires HTTPS response body access".into());
        }
        let scripts = selection
            .as_array()
            .filter(|ids| (1..=64).contains(&ids.len()))
            .ok_or("expected 1..=64 QX response script URLs")?
            .iter()
            .map(|v| v.as_str().ok_or("expected a script URL"))
            .collect::<Result<Vec<_>, _>>()?;
        HttpModule::parse_qx_responses(text, &scripts)
    } else {
        HttpModule::parse(text)
    }
    .map_err(|e| e.to_string())?;
    let module = if let Some(entry) = args.0.get("qx_http_response") {
        let selection = Args(entry);
        fields(&selection, &["script", "user_agent_contains"])?;
        if tls || hosts.len() != 1 || !allow_body {
            return Err("QX HTTP response requires one cleartext origin and body access".into());
        }
        let agents = selection
            .get("user_agent_contains")?
            .as_array()
            .filter(|a| (1..=16).contains(&a.len()))
            .ok_or("expected 1..=16 User-Agent literals")?
            .iter()
            .map(|v| v.as_str().ok_or("expected a User-Agent literal"))
            .collect::<Result<Vec<_>, _>>()?;
        module
            .qx_http_response(
                selection
                    .get("script")?
                    .as_str()
                    .ok_or("expected script URL")?,
                &hosts[0],
                port,
                &agents,
            )
            .map_err(|e| e.to_string())?
    } else {
        module
    };
    let mut module = module;
    if let Some(entries) = args.0.get("qx_binary_scripts") {
        if !tls || !allow_body {
            return Err("QX binary scripts require HTTPS response body access".into());
        }
        for entry in entries
            .as_array()
            .filter(|a| (1..=32).contains(&a.len()))
            .ok_or("expected 1..=32 QX script URLs")?
        {
            module = module
                .with_qx_binary_response(entry.as_str().ok_or("expected script URL")?)
                .map_err(|e| e.to_string())?;
        }
    }
    if let Some(aliases) = args.0.get("wasm_aliases") {
        let entries = aliases
            .as_object()
            .filter(|map| (1..=64).contains(&map.len()))
            .ok_or("expected 1..=64 WASM aliases")?;
        for (alias, source) in entries.iter() {
            module = module
                .with_wasm_alias(
                    alias,
                    source.as_str().ok_or("expected a WASM source identifier")?,
                )
                .map_err(|e| e.to_string())?;
        }
    }
    let manifest = module.manifest();
    let wasm = replacements(
        &args,
        "wasm",
        module.wasm_inputs().map(|(_, key)| key),
        4 << 20,
        8 << 20,
    )?;
    let files = replacements(
        &args,
        "files",
        manifest.files.iter().map(|file| file.url.as_str()),
        BODY_LIMIT,
        FILE_BUDGET,
    )?;
    let module = module.with_files(files).map_err(|e| e.to_string())?;
    let module = match args.0.get("allow_h2") {
        None => module,
        Some(Value::Bool(false)) if !module.inspect_h2 => module,
        Some(Value::Bool(false)) => return Err("module requires HTTP/2 inspection".into()),
        Some(Value::Bool(true)) => module.with_http2().map_err(|e| e.to_string())?,
        _ => return Err("allow_h2 must be boolean".into()),
    };
    let module = match args.0.get("allow_state") {
        None | Some(Value::Bool(false)) => module,
        Some(Value::Bool(true)) => module.with_response_state(),
        _ => return Err("allow_state must be boolean".into()),
    };
    let mut module = match args.0.get("allow_rpc_method") {
        None | Some(Value::Bool(false)) => module,
        Some(Value::Bool(true)) => module.with_rpc_method(),
        _ => return Err("allow_rpc_method must be boolean".into()),
    };
    if let Some(conditions) = args.0.get("rpc_conditions") {
        let conditions = conditions
            .as_array()
            .filter(|v| (1..=32).contains(&v.len()))
            .ok_or("expected 1..=32 RPC conditions")?;
        for value in conditions {
            let entry = Args(value);
            fields(
                &entry,
                &["script", "method", "user_agent_prefix", "empty_env"],
            )?;
            let condition = match (value.get("user_agent_prefix"), value.get("empty_env")) {
                (Some(Value::String(s)), None) => RpcCondition::UserAgentPrefix(s.as_str().into()),
                (None, Some(Value::Bool(true))) => RpcCondition::EmptyEnv,
                _ => return Err("expected one user_agent_prefix or empty_env test".into()),
            };
            module = module
                .with_rpc_condition(
                    entry.get("script")?.as_str().ok_or("expected script URL")?,
                    entry.get("method")?.as_str().ok_or("expected RPC method")?,
                    condition,
                )
                .map_err(|e| e.to_string())?;
        }
    }
    if let Some(condition) = args.0.get("apollo_ad_operations") {
        if !tls || !allow_body {
            return Err("Apollo operations require HTTPS response body access".into());
        }
        let entry = Args(condition);
        fields(&entry, &["script", "names"])?;
        let names = entry
            .get("names")?
            .as_array()
            .filter(|names| (1..=32).contains(&names.len()))
            .ok_or("expected 1..=32 Apollo operations")?
            .iter()
            .map(|name| name.as_str().ok_or("expected an Apollo operation name"))
            .collect::<Result<Vec<_>, _>>()?;
        module = module
            .with_apollo_ad_operations(
                entry.get("script")?.as_str().ok_or("expected script URL")?,
                &names,
            )
            .map_err(|e| e.to_string())?;
    }
    if let Some(condition) = args.0.get("response_redirect") {
        if !tls || !allow_body {
            return Err("Script redirects require HTTPS response body access".into());
        }
        let entry = Args(condition);
        fields(&entry, &["script", "origins"])?;
        let origins = entry
            .get("origins")?
            .as_array()
            .filter(|a| (1..=16).contains(&a.len()))
            .ok_or("expected 1..=16 HTTPS origins")?
            .iter()
            .map(|v| v.as_str().ok_or("expected an HTTPS origin"))
            .collect::<Result<Vec<_>, _>>()?;
        module = module
            .with_response_redirect(
                entry.get("script")?.as_str().ok_or("expected script URL")?,
                &origins,
            )
            .map_err(|e| e.to_string())?;
    }
    if let Some(conditions) = args.0.get("query_conditions") {
        for value in conditions
            .as_array()
            .filter(|v| (1..=32).contains(&v.len()))
            .ok_or("expected 1..=32 query conditions")?
        {
            let entry = Args(value);
            fields(&entry, &["script", "name", "values"])?;
            let values = match value.get("values") {
                None => Vec::new(),
                Some(items) => items
                    .as_array()
                    .filter(|a| (1..=16).contains(&a.len()))
                    .ok_or("expected 1..=16 query constants")?
                    .iter()
                    .map(|v| v.as_str().ok_or("expected a query constant"))
                    .collect::<Result<Vec<_>, _>>()?,
            };
            module = module
                .with_query_condition(
                    entry.get("script")?.as_str().ok_or("expected script URL")?,
                    entry.get("name")?.as_str().ok_or("expected query name")?,
                    &values,
                )
                .map_err(|e| e.to_string())?;
        }
    }
    if let Some(arguments) = args.0.get("script_arguments") {
        let arguments = arguments
            .as_object()
            .filter(|map| map.len() <= module.manifest().scripts.len())
            .ok_or("expected script_arguments keyed by declared script URL")?;
        for (id, value) in arguments.iter() {
            module = module
                .with_script_argument(
                    id,
                    value.as_str().ok_or("expected a string script argument")?,
                )
                .map_err(|e| e.to_string())?;
        }
    }
    for (key, max) in [("redirect_origins", 64), ("allow_app_searches", 2)] {
        let Some(values) = args.0.get(key) else {
            continue;
        };
        let values = values
            .as_array()
            .filter(|a| (1..=max).contains(&a.len()))
            .ok_or_else(|| format!("expected 1..={max} entries for {key}"))?
            .iter()
            .map(|v| {
                v.as_str()
                    .ok_or_else(|| format!("expected strings for {key}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        module = if key == "redirect_origins" {
            module.with_redirect_origins(&values)
        } else {
            module.with_app_searches(&values)
        }
        .map_err(|e| e.to_string())?;
    }
    crate::runtime::with_instance(|engine| {
        validate_listener(engine.config(), &tag, tls, hosts.iter().map(String::as_str))?;
        let manager = engine.proxy_manager();
        let scripts = manager.inbound_manager().mitm_scripts();
        if tls {
            scripts.install_module(&tag, &hosts, port, module, &wasm, allow_body)?;
        } else {
            scripts.install_cleartext_module(&tag, &hosts, port, module, &wasm, allow_body)?;
        }
        Ok(Value::Bool(true))
    })
    .map_err(|e| e.to_string())
}

#[cfg(feature = "tls-mitm")]
pub(super) fn http_module(args: Args<'_>) -> HandlerResult {
    use crate::engine::inbound::HttpModule;
    use crate::runtime::with_instance;
    match optional(&args, "action")? {
        Some("bind" | "tunnel") => return bind(args),
        Some("fetch") => {
            fields(&args, &["action", "url"])?;
            let bytes = resources::download_map_file(&args.string("url")?, &DialContext::current())
                .map_err(|e| e.to_string())?;
            return Ok(Value::String(
                courierust::courierust_crypto::base64::encode(&bytes),
            ));
        }
        _ => (),
    }
    let host = optional(&args, "host")?.ok_or("missing host")?;
    let (tls, port) = http_origin(&args)?;
    let tag = || {
        optional(&args, "tag")?
            .filter(|tag| !tag.trim().is_empty())
            .ok_or_else(|| String::from("missing listener tag"))
    };
    let install = match optional(&args, "action")?.unwrap_or("preview") {
        "remove" => {
            fields(&args, &["action", "host", "port", "tag", "scheme"])?;
            let tag = tag()?;
            return with_instance(|engine| {
                let manager = engine.proxy_manager();
                let scripts = manager.inbound_manager().mitm_scripts();
                Ok(Value::Bool(if tls {
                    scripts.remove(tag, host, port)
                } else {
                    scripts.remove_cleartext(tag, host, port)
                }))
            })
            .map_err(|e| e.to_string());
        }
        "install" => Some(tag()?),
        "preview" => None,
        _ => return Err("invalid HTTP module action".into()),
    };
    fields(
        &args,
        &[
            "action", "host", "port", "tag", "extract", "text", "file", "url",
        ],
    )?;
    let extract = args
        .0
        .get("extract")
        .map_or(Some(false), Value::as_bool)
        .ok_or("extract must be boolean")?;
    let text = input_document(&args)?;
    let module = HttpModule::compile(&text, host, port, extract).map_err(|e| e.to_string())?;
    let report = value(module.report())?;
    if let Some(tag) = install {
        with_instance(|engine| {
            validate_listener(engine.config(), tag, true, std::iter::once(module.host()))?;
            engine
                .proxy_manager()
                .inbound_manager()
                .mitm_scripts()
                .install_http(tag, module)?;
            Ok(())
        })
        .map_err(|e| e.to_string())?;
    }
    Ok(report)
}

pub(super) fn copy(args: Args<'_>) -> HandlerResult {
    fields(
        &args,
        &[
            "source",
            "text",
            "file",
            "url",
            "routes_only",
            "rule_format",
            "target",
            "outbound_map",
            "dns",
            "rule_presets",
            "wasm_base64",
            "module",
            "arguments",
            "skip_general",
            "skip_empty_jq",
            "repair_qx_encoding",
            "syntax_repairs",
            "system_dns",
            "qx_resource",
            "qx_device",
        ],
    )?;
    let source = optional(&args, "source")?.ok_or("missing source")?;
    let routes_only = match args.0.get("routes_only") {
        None => false,
        Some(Value::Bool(b)) => *b,
        _ => return Err("routes_only must be a boolean".into()),
    };
    let target = optional(&args, "target")?;
    let selection = qx_selection(&args)?;
    let format = optional(&args, "rule_format")?;
    if format.is_some()
        && (selection.is_some()
            || routes_only
            || args.0.get("module").and_then(Value::as_bool) == Some(true))
    {
        return Err("rule_format requires a strict rule document".into());
    }
    let rewrite = selection.as_ref().is_some_and(|s| s.kind == "rewrite");
    let module = args
        .0
        .get("module")
        .map_or(Some(rewrite), Value::as_bool)
        .ok_or("module must be boolean")?;
    if let Some(row) = &selection
        && (module != rewrite
            || routes_only
            || row.force_policy.is_some()
                && (target.is_some() || args.0.get("outbound_map").is_some()))
    {
        return Err("incompatible Quantumult X selection and import options".into());
    }
    let mut http = None;
    let mut edits = if module {
        if routes_only || target.is_some() {
            return Err("module import cannot override targets or skip actions".into());
        }
        let mut arguments = std::collections::HashMap::new();
        if let Some(values) = args.0.get("arguments") {
            for (key, v) in values
                .as_object()
                .filter(|v| v.len() <= 128)
                .ok_or("expected at most 128 named module arguments")?
                .iter()
            {
                let value = v.as_str().ok_or("expected string argument")?;
                if key.len() > 128 || value.len() > 4096 {
                    return Err("module argument exceeds byte limit".into());
                }
                arguments.insert(key.to_owned(), value.to_owned());
            }
        }
        let option = |key: &str| {
            args.0.get(key).map_or(Ok(false), |v| {
                v.as_bool().ok_or_else(|| format!("{key} must be boolean"))
            })
        };
        let mut system_dns = Vec::new();
        let physical = args.0.get("system_dns").and_then(Value::as_str) == Some("physical");
        if let Some(values) = args.0.get("system_dns")
            && !physical
        {
            let values = values
                .as_array()
                .filter(|items| (1..=16).contains(&items.len()))
                .ok_or("system_dns requires 'physical' or 1 to 16 IP addresses")?;
            for item in values {
                let value = item.as_str().ok_or("expected a DNS address")?;
                let addr = value
                    .parse::<std::net::IpAddr>()
                    .map(|ip| std::net::SocketAddr::new(ip, 53))
                    .or_else(|_| value.parse())
                    .map_err(|_| "invalid system DNS address")?;
                system_dns.push(addr);
            }
        }
        let mut repairs = std::collections::BTreeMap::new();
        if let Some(values) = args.0.get("syntax_repairs") {
            use crate::engine::ModuleRepair;
            let values = values
                .as_object()
                .filter(|v| (1..=32).contains(&v.len()))
                .ok_or("syntax_repairs requires 1 to 32 source lines")?;
            for (key, value) in values.iter() {
                let line = key
                    .parse::<usize>()
                    .ok()
                    .filter(|n| *n > 0 && key == n.to_string())
                    .ok_or("invalid syntax repair line")?;
                let kind = match value.as_str() {
                    Some("qx-script-https") => ModuleRepair::QxScriptHttps,
                    Some("cron-argument-quote") => ModuleRepair::CronArgumentQuote,
                    Some("qx-redirect") => ModuleRepair::QxRedirect,
                    Some("jq-prune-object-values") => ModuleRepair::JqPruneObjectValues,
                    _ => return Err("unknown module syntax repair".into()),
                };
                repairs.insert(line, kind);
            }
        }
        let options = crate::engine::ModuleImportOptions {
            skip_general: option("skip_general")?,
            skip_empty_jq: option("skip_empty_jq")?,
            repair_qx_encoding: option("repair_qx_encoding")?,
        };
        let text = input_document(&args)?;
        let (edits, compiled) = if physical {
            ProfileEdits::parse_module_with_physical_dns(&text, &arguments, options, &repairs)
        } else {
            ProfileEdits::parse_module_with_repairs(
                &text,
                &arguments,
                options,
                &system_dns,
                &repairs,
            )
        }
        .map_err(|e| e.to_string())?;
        if rewrite && (compiled.is_none() || edits.has_non_http_edits()) {
            return Err("expected only HTTP actions in rewrite_remote".into());
        }
        http = compiled;
        edits
    } else {
        if [
            "arguments",
            "skip_general",
            "skip_empty_jq",
            "repair_qx_encoding",
            "syntax_repairs",
            "system_dns",
        ]
        .iter()
        .any(|key| args.0.get(key).is_some())
        {
            return Err(
                "arguments, skip_general, skip_empty_jq, repair_qx_encoding, syntax_repairs and system_dns require module import"
                    .into(),
            );
        }
        if let Some(format) = format {
            ProfileEdits::parse_rules(&input_document(&args)?, format, target)
        } else if let Some(row) = &selection {
            ProfileEdits::parse_qx_filter(
                &input_document(&args)?,
                target,
                row.force_policy.as_deref(),
            )
        } else {
            match (
                optional(&args, "text")?,
                optional(&args, "file")?,
                optional(&args, "url")?,
            ) {
                (Some(text), None, None) => ProfileEdits::parse(text, target, routes_only),
                (None, Some(path), None) => ProfileEdits::from_file(path, target, routes_only),
                (None, None, Some(link)) => {
                    ProfileEdits::from_url(link, target, routes_only, &DialContext::current())
                }
                (None, None, None) if target.is_none() && !routes_only => {
                    Ok(ProfileEdits::default())
                }
                _ => return Err("select one rule input".into()),
            }
        }
        .map_err(|e| e.to_string())?
    };
    if let Some(name) = optional(&args, "dns")? {
        edits.dns_preset(name).map_err(|e| e.to_string())?;
    }
    if let Some(rules) = args.0.get("rule_presets") {
        let rules = rules.as_array().ok_or("expected rule_presets array")?;
        let mut seen = std::collections::HashSet::new();
        for row in rules {
            let row = Args(row);
            fields(&row, &["name", "target"])?;
            let name = optional(&row, "name")?.ok_or("missing rule preset name")?;
            if !seen.insert(name) {
                return Err("duplicate rule preset".into());
            }
            edits
                .rule_preset(
                    name,
                    optional(&row, "target")?.ok_or("missing rule preset target")?,
                )
                .map_err(|e| e.to_string())?;
        }
    }
    let (profile, usage) = if let Some(encoded) = optional(&args, "wasm_base64")? {
        if encoded.len() > (4usize * 1024 * 1024).div_ceil(3) * 4 {
            return Err("oversized WASM module".into());
        }
        let bytes = crate::crypto::codec::base64_decode(encoded).ok_or("invalid WASM base64")?;
        let (profile, usage) = ProfileScript::compile(&bytes)
            .and_then(|script| script.apply_metered(source))
            .map_err(|e| e.to_string())?;
        (profile, Some(usage))
    } else {
        (
            Config::import_portable_text(source).map_err(|_| "invalid portable source")?,
            None,
        )
    };
    let mut mappings = std::collections::HashMap::new();
    if let Some(map) = args.0.get("outbound_map") {
        let map = map
            .as_object()
            .filter(|m| m.len() <= 128)
            .ok_or("invalid outbound_map")?;
        for (name, target) in map.iter() {
            let target = target
                .as_str()
                .filter(|s| s.len() <= 255 && name.len() <= 255)
                .ok_or("invalid outbound_map entry")?;
            mappings.insert(name.to_owned(), target.to_owned());
        }
    }
    let (profile, report) = edits
        .apply_with_outbound_map(profile, &mappings)
        .map_err(|_| "merged profile failed validation, check targets, hosts and provider names")?;
    let json = nextjson::to_string(&profile).map_err(|_| "profile encoding failed")?;
    if json.len() > Config::MAX_PROFILE_BYTES {
        return Err("profile copy exceeds 16 MiB".into());
    }
    let mut result = Map::new();
    if let Some(module) = http {
        result.insert("http".into(), value(module.manifest())?);
    }
    result.insert("json".into(), Value::String(json));
    result.insert("report".into(), value(&report)?);
    result.insert("usage".into(), value(&usage)?);
    Ok(Value::Object(result))
}
