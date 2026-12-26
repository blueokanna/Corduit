//! Offline HTTP module compiler. Only explicitly installed, exact origins can run a plan.
#![cfg_attr(not(feature = "tls-mitm"), allow(dead_code))]
mod app_search;
mod arguments;
mod json_filter;
mod loon;
mod pattern;
mod request_test;
mod syntax;
use super::{
    config::inspection::{canonical_host, tls_host},
    error::{Error, Result},
};
use crate::common::domain::{host_glob, host_matches};
use app_search::AppSearch;
pub(super) use arguments::argument_references;
pub use arguments::{ModuleArgument, module_arguments};
use courierust::courierust_http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use request_test::RequestTest;
use std::collections::HashMap;
use std::sync::Arc;
#[cfg(feature = "tls-mitm")]
pub(crate) use syntax::header_allowed;
pub(super) use syntax::{
    fields as module_fields, flag, numeric_query_redirect, panel_fields, payload, token,
};

pub(crate) const BODY_LIMIT: usize = 1 << 20;
pub(crate) const TINY_GIF: &[u8] = b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff!\xf9\x04\x01\0\0\0\0,\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0;";
pub(crate) const FILE_BUDGET: usize = 8 << 20;
const MAX_SOURCE: usize = 2 << 20;
const MAX_ACTIONS: usize = 2048;

/// The HTTP part of an import. Keep this separate from the portable profile.
/// `scripts` contains identifiers, never instructions to fetch executable code.
#[derive(nextjson::NsonSerialize)]
pub struct HttpManifest {
    pub text: String,
    pub hosts: Vec<String>,
    /// Only an explicit tunnel installation may use this exclusion list.
    pub tunnel_only: bool,
    /// Explicit MITM preference. An absent setting leaves the choice to the host.
    pub h2: Option<bool>,
    /// Also inspect eligible TCP connections from an explicitly linked TUN bridge.
    pub tcp_connection: bool,
    /// Exact HTTPS origins removed from inspection by hostname-disabled.
    pub disabled_hosts: Vec<HttpHost>,
    /// Ordered cleartext selectors. No entry here authorizes TLS interception.
    pub force_http_hosts: Vec<HttpHost>,
    pub scripts: Vec<String>,
    pub files: Vec<MapFile>,
    /// Declared mobile search handlers. The host has to approve each separately.
    pub app_searches: Vec<String>,
    pub actions: usize,
    pub script_body: bool,
    pub binary_body: bool,
}

#[derive(Debug, PartialEq, Eq, nextjson::NsonSerialize)]
pub struct HttpHost {
    pub pattern: String,
    /// Zero matches any port. A bare force-http-engine-hosts entry uses 80.
    pub port: u16,
    pub exclude: bool,
}

impl HttpHost {
    fn parse(value: &str, default_port: u16) -> Option<Self> {
        let exclude = value.starts_with('-');
        let name = value.strip_prefix('-').unwrap_or(value);
        let (name, port) = if let Some(rest) = name.strip_prefix('[') {
            let (ip, suffix) = rest.split_once(']')?;
            ip.parse::<std::net::Ipv6Addr>().ok()?;
            (
                ip,
                if suffix.is_empty() {
                    None
                } else {
                    Some(suffix.strip_prefix(':')?)
                },
            )
        } else if name.matches(':').count() == 1 {
            let (host, port) = name.split_once(':')?;
            (host, Some(port))
        } else {
            (name, None)
        };
        // Standalone QX hostname lists historically allow bare names at
        // any reviewed port, and only accept port suffixes on exact names.
        if default_port == 0 && port.is_some() && (port == Some("0") || name.contains(['*', '?'])) {
            return None;
        }
        let port = match port {
            None => default_port,
            Some("0") => 0,
            Some(n) if n.bytes().all(|b| b.is_ascii_digit()) => {
                n.parse().ok().filter(|p| *p != 0)?
            }
            _ => return None,
        };
        let pattern = if default_port != 0
            && matches!(
                name,
                "<ip-address>" | "<ipv4-address>" | "<ipv6-address>" | "<simple-hostname>"
            ) {
            name.to_owned()
        } else if name.contains(['*', '?']) {
            host_glob(name).ok()?
        } else if default_port == 0 {
            tls_host(name)?
        } else {
            canonical_host(name)?
        };
        Some(Self {
            pattern,
            port,
            exclude,
        })
    }

    fn matches(&self, host: &str, port: u16) -> bool {
        if self.port != 0 && self.port != port {
            return false;
        }
        match self.pattern.as_str() {
            "<ip-address>" => host.parse::<std::net::IpAddr>().is_ok(),
            "<ipv4-address>" => host.parse::<std::net::Ipv4Addr>().is_ok(),
            "<ipv6-address>" => host.parse::<std::net::Ipv6Addr>().is_ok(),
            "<simple-hostname>" => !host.contains(['.', ':']),
            pattern => host_matches(pattern, host),
        }
    }
}

/// The host controls acquisition and refresh. A negative interval disables refresh.
#[derive(Clone, nextjson::NsonSerialize)]
pub struct MapFile {
    /// HTTPS for a remote asset, `qx-data:<name>` for host-supplied QX data.
    /// The latter is an opaque identifier. It must never be opened as a path.
    pub url: String,
    pub update_interval: i32,
}

pub struct HttpModule {
    pub(crate) manifest: HttpManifest,
    // A host capability. Never restored from module text or its manifest.
    pub(crate) response_state: bool,
    pub(crate) rpc_method: bool,
    #[cfg(feature = "tls-mitm")]
    pub(crate) rpc_conditions: HashMap<Box<str>, (usize, RpcCondition)>,
    #[cfg(feature = "tls-mitm")]
    query_conditions: HashMap<usize, QueryCondition>,
    #[cfg(feature = "tls-mitm")]
    apollo_ads: Option<ApolloAds>,
    #[cfg(feature = "tls-mitm")]
    response_redirect: Option<ResponseRedirect>,
    #[cfg(feature = "tls-mitm")]
    wasm_aliases: Vec<(usize, usize)>,
    qx_http: Option<QxHttpResponse>,
    pub(crate) inspect_h2: bool,
    redirect_origins: Vec<String>,
    allowed_searches: Vec<AppSearch>,
    https_hosts: Vec<HttpHost>,
    qx_hosts: bool,
    pub(crate) patterns: RegexSet,
    pub(crate) rules: Vec<Rule>,
}

#[cfg(feature = "tls-mitm")]
struct QueryCondition {
    name: Box<str>,
    values: Vec<Box<str>>,
}

#[cfg(feature = "tls-mitm")]
struct ApolloAds {
    script: usize,
    operations: Vec<Box<str>>,
}

#[cfg(feature = "tls-mitm")]
struct ResponseRedirect {
    script: usize,
    origins: Vec<String>,
}

struct QxHttpResponse {
    host: String,
    port: u16,
}

/// A host-approved request test for one HTTPS text response script and RPC.
/// Only a successful test can add metadata to the guest input.
#[cfg(feature = "tls-mitm")]
#[derive(Clone)]
pub enum RpcCondition {
    /// Case-insensitive prefix of the single User-Agent value.
    UserAgentPrefix(Arc<str>),
    /// The env header is absent or a single empty field.
    EmptyEnv,
}

#[cfg(feature = "tls-mitm")]
pub(crate) fn valid_rpc_method(value: &str) -> bool {
    let identifier = |s: &str| {
        s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
    };
    value.len() <= 128
        && value
            .split_once('.')
            .is_some_and(|(service, method)| identifier(service) && identifier(method))
}

pub(crate) struct Rule {
    pub response: bool,
    pub action: Action,
    request: Option<Box<RequestTest>>,
    exclusion: Option<Box<pattern::Exclusion>>,
    terminal: Option<Box<pattern::Terminal>>,
}

impl Rule {
    fn new(response: bool, action: Action) -> Self {
        Self {
            response,
            action,
            request: None,
            exclusion: None,
            terminal: None,
        }
    }
}

pub(crate) enum Action {
    Local(Local),
    File(MapFile, Local),
    Rewrite(Substitution, Option<StatusCode>),
    AppSearch(Substitution, AppSearch),
    Header(HeaderName, HeaderEdit),
    Body(Vec<Substitution>),
    Json(json_filter::Filter),
    Script {
        index: usize,
        body: Option<ScriptBody>,
        argument: Option<Arc<str>>,
        kind: ScriptKind,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScriptKind {
    /// First matching [Script] declaration in each direction.
    Surge,
    Qx,
    /// A QX echo must terminate the request locally, including on errors.
    Echo,
}

impl Action {
    pub fn needs_body(&self) -> bool {
        matches!(
            self,
            Self::Body(_) | Self::Json(_) | Self::Script { body: Some(_), .. }
        )
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ScriptBody {
    pub binary: bool,
    pub max_bytes: usize,
}

pub(crate) enum HeaderEdit {
    Add(HeaderValue),
    Delete,
    Replace(HeaderValue),
    Substitute(Substitution),
}

#[derive(Clone)]
pub(crate) struct Local {
    pub code: StatusCode,
    pub body: std::sync::Arc<[u8]>,
    pub fields: Vec<(HeaderName, HeaderValue)>,
}

pub(crate) struct Substitution {
    pattern: Regex,
    replacement: String,
    // (offset of '$', capture index, offset after its digits) in the template.
    groups: Vec<(usize, usize, usize)>,
}

impl Substitution {
    fn new(pattern: &str, replacement: &str, multiline: bool) -> Option<Self> {
        if replacement.len() > 4096 || replacement.matches('$').count() > 16 {
            return None;
        }
        let pattern = RegexBuilder::new(pattern)
            .size_limit(128 << 10)
            .dfa_size_limit(128 << 10)
            .multi_line(multiline)
            .build()
            .ok()?;
        // Surge parses `$2name` as group 2 followed by the literal `name`.
        let mut groups = Vec::new();
        for (offset, _) in replacement.match_indices('$') {
            let part = &replacement[offset + 1..];
            let count = part.bytes().take_while(u8::is_ascii_digit).count();
            let group = part[..count].parse::<usize>().ok()?;
            if group >= pattern.captures_len() {
                return None;
            }
            groups.push((offset, group, offset + 1 + count));
        }
        Some(Self {
            pattern,
            replacement: replacement.to_owned(),
            groups,
        })
    }

    /// Bound both capture expansion and repeated searches. URL rewrites only replace once.
    pub fn apply(&self, text: &str, limit: usize, once: bool) -> Option<String> {
        if text.len() > limit {
            return None;
        }
        // Check *before* copying. A 1 MiB capture referenced sixteen times
        // must not temporarily allocate sixteen times the body allowance.
        let mut out = String::new();
        let mut append = |s: &str| {
            if s.len() > limit - out.len() {
                return None;
            }
            out.push_str(s);
            Some(())
        };
        let mut offset = 0;
        for (i, caps) in self.pattern.captures_iter(text).enumerate() {
            if i >= 1024 {
                return None;
            }
            let found = caps.get(0)?;
            append(&text[offset..found.start()])?;
            let mut from = 0;
            for &(start, group, end) in &self.groups {
                append(&self.replacement[from..start])?;
                if let Some(value) = caps.get(group) {
                    append(value.as_str())?;
                }
                from = end;
            }
            append(&self.replacement[from..])?;
            offset = found.end();
            if once {
                break;
            }
        }
        append(&text[offset..])?;
        Some(out)
    }
}

#[test]
fn cleartext_selectors_obey_order_and_keep_https_separate() {
    let source = "[General]\nforce-http-engine-hosts = %APPEND% -private.test, *.test, -after.test, *:8080, [::1]:9090, exact.example:0\n[URL Rewrite]\n^http:// - reject";
    let plan = HttpModule::parse(source).unwrap();
    for (host, port, expected) in [
        ("private.test", 80, false),
        ("after.test", 80, true),
        ("private.test", 8080, true),
        ("www.test", 80, true),
        ("www.test", 443, false),
        ("test", 80, false),
        ("::1", 9090, true),
        ("::1", 80, false),
        ("exact.example", 443, true),
    ] {
        assert_eq!(
            plan.permits_cleartext(host, port),
            expected,
            "{host}:{port}"
        );
        assert!(!plan.permits(host, port));
    }
    let plan = HttpModule::parse(&format!(
        "{source}\n[MITM]\nhostname = %APPEND%, secure.test"
    ))
    .unwrap();
    assert!(plan.permits("secure.test", 443));
    assert!(!plan.permits("www.test", 443));
    assert!(!plan.permits_cleartext("secure.test", 443));
    let restored = HttpModule::parse(&plan.manifest().text).unwrap();
    assert_eq!(
        restored.manifest().force_http_hosts,
        plan.manifest().force_http_hosts
    );
    for bad in [
        "-private.test",
        "",
        "name:",
        "name:00",
        "name:+1",
        "name:65536",
        "[name]:80",
        "name:80:80",
        "*,",
        "a,,b",
        "*.t**.test",
        "bad host",
        "-",
        "http://example.org",
    ] {
        let text = format!(
            "[General]\nforce-http-engine-hosts = %INSERT% {bad}\n[URL Rewrite]\n^http:// - reject"
        );
        assert!(HttpModule::parse(&text).is_err(), "{bad}");
    }
    assert!(HttpModule::parse(&source.replace("%APPEND%", "")).is_err());
    assert!(
        HttpModule::parse(&source.replace("force-http-engine-hosts", "always-raw-tcp-hosts"))
            .is_err()
    );
    assert!(HttpModule::parse(&format!("{source}\n{source}")).is_err());
}

#[test]
fn tunnel_authorization_is_limited_to_prepended_exclusions_and_disabled_origins() {
    let text = "[MITM]\nhostname = %INSERT% -*.test, -<ipv4-address>:8443, -<ipv6-address>:0\nhostname-disabled = %APPEND% api.example:9443";
    let plan = HttpModule::parse(text).unwrap();
    assert!(plan.manifest.tunnel_only);
    assert_eq!(plan.manifest.actions, 0);
    for (host, port, expected) in [
        ("api.test", 443, true),
        ("test", 443, false),
        ("api.test", 8443, false),
        ("api.example", 9443, true),
        ("api.example", 443, false),
        ("a.api.example", 9443, false),
        ("192.0.2.1", 8443, true),
        ("192.0.2.1", 443, false),
        ("::1", 443, true),
    ] {
        assert_eq!(plan.permits_tunnel(host, port), expected, "{host}:{port}");
        assert!(!plan.permits(host, port) && !plan.permits_cleartext(host, port));
    }
    for bad in [
        "hostname = %APPEND% -*.test",
        "hostname = %INSERT% -a.test, b.test",
        "hostname-disabled = %APPEND% *.test",
        "hostname-disabled = %INSERT% -a.test",
        "hostname-disabled = %APPEND% a.test:0",
        "hostname-disabled = a.test",
        "hostname-disabled = %APPEND% a.test\n[URL Rewrite]\n^https:// - reject",
        "hostname = %INSERT% -bad_name.test",
    ] {
        assert!(
            HttpModule::parse(&format!("[MITM]\n{bad}")).is_err(),
            "{bad}"
        );
    }
    let plan = HttpModule::parse("[General]\nforce-http-engine-hosts = %APPEND% -<ip-address>, *\n[URL Rewrite]\n^http:// - reject").unwrap();
    assert!(!plan.permits_cleartext("127.0.0.1", 80));
    assert!(!plan.permits_cleartext("::1", 80));
    assert!(plan.permits_cleartext("example.test", 80));
}

#[test]
fn surge_uses_the_first_matching_host_and_qx_exclusions_take_precedence() {
    let names = HttpModule::parse(
        "[URL Rewrite]\n^https:// - reject\n[MITM]\nhostname = %APPEND% a.test，b.test, -b.test",
    )
    .unwrap();
    assert!(names.permits("a.test", 443));
    assert!(!names.permits("a.test", 8443));
    assert!(names.permits("b.test", 443));
    let ports = HttpModule::parse("[URL Rewrite]\n^https:// - reject\n[MITM]\nhostname = *.test:8443, -private.test:0, [::1]:9443, wide.example:0").unwrap();
    assert!(ports.permits("a.test", 8443));
    assert!(!ports.permits("a.test", 443));
    assert!(ports.permits("private.test", 8443));
    assert!(!ports.permits("private.test", 443));
    assert!(ports.permits("::1", 9443));
    assert!(ports.permits("wide.example", 443));
    assert!(ports.permits("wide.example", 8443));
    let ordered = HttpModule::parse(
        "[URL Rewrite]\n^https:// - reject\n[MITM]\nhostname = %INSERT% -private.test, *.test:0",
    )
    .unwrap();
    for plan in [
        &ordered,
        &HttpModule::parse(&ordered.manifest().text).unwrap(),
    ] {
        assert!(!plan.permits("private.test", 443));
        assert!(plan.permits("private.test", 8443));
        assert!(plan.permits("public.test", 443));
        assert!(!plan.permits("outside.example", 443));
    }
    assert!(HttpModule::parse("hostname=a.test，,b.test\n^https:// url reject").is_err());
    let plan = HttpModule::parse("hostname=api*.example.test, *-cdn.*.test, *amap.com, -api-private*.example.test, -no.amap.com\n^https:// url reject").unwrap();
    for host in [
        "api.example.test",
        "api123.example.test",
        "a-cdn.b.test",
        "amap.com",
        "m.amap.com",
    ] {
        assert!(plan.permits(host, 443), "{host}");
    }
    for host in [
        "cdn.b.test",
        "a.api.example.test",
        "api.example.test.other",
        "api-private2.example.test",
        "no.amap.com",
        "amap.com.other",
    ] {
        assert!(!plan.permits(host, 443), "{host}");
    }
    for bad in [
        "x**.test",
        "a.*..test",
        "*\\.test",
        "-",
        "ex*ample:443",
        "a.test:0",
        "a.test:65536",
        "a.test:+80",
    ] {
        assert!(HttpModule::parse(&format!("hostname={bad}\n^https:// url reject")).is_err());
    }
    let scoped = HttpModule::parse("hostname = api?.test *-?.cdn.test, -api1.test:443, 192.0.2.1:9100, 2001:db8::1,\n^https:// url reject").unwrap();
    assert!(scoped.permits("api2.test", 443));
    assert!(!scoped.permits("api1.test", 443));
    assert!(scoped.permits("api1.test", 8443));
    assert!(scoped.permits("web-a.cdn.test", 443));
    assert!(scoped.permits("192.0.2.1", 9100));
    assert!(scoped.permits("2001:db8::1", 443));
    for host in [
        "api.test",
        "api11.test",
        "api..test",
        "web-ab.cdn.test",
        "192.0.2.1",
    ] {
        assert!(!scoped.permits(host, 443));
    }
}

#[test]
fn compact_map_text_keeps_the_original_bytes_and_field_boundaries() {
    let data = r#"data="{"msg":"原文","nested":{"count":1}""#;
    let parse = |fields: &str| HttpModule::parse(&format!("[Map Local]\n^https://a/test {fields}"));
    let plan = parse(&format!(
        "{data} status-code=201 data-type=text header=Content-Type:application/json"
    ))
    .unwrap();
    let Action::Local(local) = &plan.rules[0].action else {
        panic!()
    };
    assert_eq!(local.code.as_u16(), 201);
    assert_eq!(
        local.body.as_ref(),
        r#"{"msg":"原文","nested":{"count":1}"#.as_bytes()
    );
    for fields in [
        format!("{data} data-type=file"),
        format!("{data} data-type=base64"),
        format!("{data} data-type=text header=Content-Type:text/html"),
        format!("{data} data-type=text data=again"),
        format!("{data} data-type=text header=Set-Cookie:private"),
        format!("{data} data-type=text unexpected=value"),
        format!("{data}status-code=201 data-type=text"),
        format!("{} data-type=text", data.trim_end_matches('"')),
        r#"data-type=text data="{"a":"broken}""#.to_string(),
        r#"data-type=text data="{"a":1" header="status-code=204}""#.to_string(),
        r#"data-type=text data="{"a":1"header="bad}""#.to_string(),
    ] {
        assert!(parse(&fields).is_err(), "{fields}");
    }
    let script = format!(
        "[Script]\ntest = type=http-response, pattern=^https://a, argument={}, script-path=https://a.test/a.js",
        &data[5..]
    );
    assert!(HttpModule::parse(&script).is_err());
}

#[test]
fn map_local_html_requires_an_inert_inline_json_document() {
    let text = r#"[Map Local]
^https://a/test data-type=text data="{"data":[],"ext":{}}" header="Content-Type:text/html""#;
    let plan = HttpModule::parse(text).unwrap();
    let Action::Local(local) = &plan.rules[0].action else {
        panic!()
    };
    assert!(
        local
            .fields
            .iter()
            .any(|(key, value)| key.as_str() == "content-security-policy"
                && value.as_bytes() == b"default-src 'none'; sandbox")
    );
    for data in [
        r#"data-type=text data="{"v":"<script>alert(1)</script>"}""#,
        r#"data-type=text data="<img src=x>""#,
        r#"data-type=text data="ordinary text""#,
        r#"data-type=base64 data=PHNjcmlwdD4="#,
        "data-type=file data=https://a/third-party.json",
    ] {
        let source = format!(
            r#"[Map Local]
^https://a/test {data} header="Content-Type:text/html""#
        );
        assert!(HttpModule::parse(&source).is_err(), "{data}");
    }
    assert!(
        HttpModule::parse(&text.replace("text/html", "text/html|content-type:image/png")).is_err()
    );
}

#[test]
fn empty_http_script_ability_grants_no_network_access() {
    let input = "[Script]\njob=type=http-request,pattern=^https://a,script-path=https://a.test/a.js,ability=";
    let plan = HttpModule::parse(&format!("{input}\"\"")).unwrap();
    assert!(plan.manifest().text.contains("ability=\"\""));
    for setting in [
        "http-client-policy",
        "\"http-client-policy\"",
        "unknown",
        "\" \",debug=false",
        "\"\",ability=\"\"",
    ] {
        assert!(
            HttpModule::parse(&format!("{input}{setting}")).is_err(),
            "{setting}"
        );
    }
}

#[test]
fn script_debug_can_only_be_explicitly_disabled() {
    let input = "[Script]\njob = type=http-response, pattern=^https://a, requires-body=1, max-size=0, script-path=https://a.test/a.js, debug=";
    for setting in ["0", "false"] {
        let plan = HttpModule::parse(&format!("{input}{setting}")).unwrap();
        assert!(plan.manifest().script_body);
    }
    for setting in ["1", "true", "yes", "0, debug=0"] {
        assert!(HttpModule::parse(&format!("{input}{setting}")).is_err());
    }
}

#[test]
fn standalone_notes_are_removed_before_expansion_and_preserve_line_numbers() {
    let notes = "\u{feff}#!name=Search\r\n/*\r\n#!arguments=ignored:{{{unused}}}\r\n*/\r\n/*\nexample\n*/\n";
    let rule = "^https://a[.]test/search url reject";
    let text = format!("{notes}{rule}");
    let expanded = expand_arguments(&text, &Default::default()).unwrap();
    assert_eq!(expanded.lines().nth(7), Some(rule));
    assert_eq!(HttpModule::parse(&text).unwrap().manifest.text.trim(), rule);
    let error = HttpModule::parse(&format!("{notes}oops")).err().unwrap();
    assert!(error.to_string().contains("line 8"));
    for bad in [
        "/*\nunterminated",
        "/*\n/*\n*/",
        "/*\nx */ action\n*/",
        "/* inline */",
    ] {
        assert!(HttpModule::parse(&format!("{bad}\n{rule}")).is_err());
    }
    assert!(HttpModule::parse(&format!("{rule}\n/*\ntext\n*/")).is_err());
}

#[test]
fn quoted_arguments_and_literal_map_data_round_trip_without_losing_escapes() {
    let text = r##"#!arguments=service.lang:"en,zh",mode-name:"",Device ID:ios
[Script]
test = type=http-response, pattern=^https://a, requires-body=1, max-size=-1, argument="{"lang":"{{{service.lang}}}","mode":"{{{mode-name}}}","id":"{{{Device ID}}}"}", script-path=https://example.test/edit.js
[Map Local]
^https://a/test data-type=text data="{"msg":"a\"b", "nested":[{"key":"} header=fake"}]}" header="application/json" status-code=201"##;
    let expanded = expand_arguments(text, &Default::default()).unwrap();
    let plan = HttpModule::parse(&expanded).unwrap();
    let Action::Script {
        argument: Some(arg),
        body: Some(body),
        ..
    } = &plan.rules[0].action
    else {
        panic!()
    };
    assert_eq!(arg.as_ref(), r#"{"lang":"en,zh","mode":"","id":"ios"}"#);
    assert_eq!(body.max_bytes, BODY_LIMIT);
    let Action::Local(local) = &plan.rules[1].action else {
        panic!()
    };
    assert_eq!(
        local.body.as_ref(),
        br#"{"msg":"a\"b", "nested":[{"key":"} header=fake"}]}"#
    );
    assert_eq!(local.code.as_u16(), 201);
    for bad in [
        "#!arguments=a:\"x\"junk",
        "#!arguments=a:'x",
        "#!arguments=a:b,",
        "#!arguments=a:x,a:y",
    ] {
        assert!(expand_arguments(bad, &Default::default()).is_err());
    }
    assert!(
        HttpModule::parse(&expanded.replace("status-code=201", "status-code=201 data=bad"))
            .is_err()
    );
    assert!(HttpModule::parse(&expanded.replace("max-size=-1", "max-size=-2")).is_err());
}

#[test]
fn qx_header_replacements_are_scoped_to_one_permitted_field() {
    let parse = |key: &str, replacement: &str| {
        HttpModule::parse(&format!(
            r"^https://a url request-header (\r\n){key}:.+(\r\n) request-header {replacement}"
        ))
    };
    let plan = parse("User-Agent", "$1User-Agent: Mobile Browser$2").unwrap();
    let Action::Header(name, HeaderEdit::Replace(value)) = &plan.rules[0].action else {
        panic!()
    };
    assert_eq!(name.as_str(), "user-agent");
    assert_eq!(value.as_bytes(), b"Mobile Browser");
    assert!(parse("Accept-Encoding", "$1Accept-Encoding: identity$2").is_ok());
    assert!(parse("Accept-Encoding", "$1Accept-Encoding: gzip, deflate, br$2").is_ok());
    for (key, value) in [
        ("User-Agent", "$1Host: a.test$2"),
        ("Host", "$1Host: a.test$2"),
        ("Authorization", "$1Authorization: x$2"),
        ("User-Agent", "$1User-Agent: test$2Host: b$2"),
        ("Accept-Encoding", "$1Accept-Encoding: gzip, gzip$2"),
        ("Accept-Encoding", "$1Accept-Encoding: gzip;q=1$2"),
        ("Accept-Encoding", "$1Accept-Encoding: br,*$2"),
        ("Accept-Encoding", "$1Accept-Encoding: zstd$2"),
        ("User-Agent", r"$1User-Agent: test\r\nHost: b$2"),
    ] {
        assert!(parse(key, value).is_err());
    }
}

#[test]
fn terminal_assertions_preserve_independent_json_conditions_and_scope() {
    let document = r#"[Body Rewrite]
http-response-jq ^https://a[.]test/(?!.*skip) '.first=true'
http-response-jq ^https://a[.]test/(?!.*hide) '.second=true'
http-response-jq ^https://a[.]test/ '.third=true'
[MITM]
hostname=a.test"#;
    let plan = HttpModule::parse(document).unwrap();
    assert_eq!(plan.rules.len(), 3);
    for (path, expected) in [
        ("/skip", vec![1, 2]),
        ("/hide", vec![0, 2]),
        ("/hide?skip", vec![2]),
        ("/ok", vec![0, 1, 2]),
    ] {
        assert_eq!(
            plan.matching(
                &format!("https://a.test{path}"),
                path,
                "GET",
                &HeaderMap::new()
            ),
            expected
        );
    }
    assert!(!plan.permits("a.test", 8443));
    assert!(!plan.permits("b.test", 443));
    let row = "^https://a[.]test/(?!.*skip) - reject\n";
    let at_limit = format!("[URL Rewrite]\n{}", row.repeat(96));
    assert_eq!(HttpModule::parse(&at_limit).unwrap().manifest.actions, 96);
    assert!(HttpModule::parse(&(at_limit + row)).is_err());
    let rewrite = "[URL Rewrite]\n^https://a[.]test/(.*)(?!.*skip) /x/$1 header";
    assert!(HttpModule::parse(rewrite).is_err());
}

#[test]
fn nested_json_regex_limits_apply_across_batches_and_directions() {
    let row = "http-response-jq ^https://a 'if .items then .items |= map(select(.id | test(\"ok\"))) else . end'\n";
    let text = format!("[Body Rewrite]\n{}", row.repeat(32));
    assert_eq!(HttpModule::parse(&text).unwrap().manifest.actions, 32);
    assert!(HttpModule::parse(&(text + &row.replace("response", "request"))).is_err());
    let nested = r#"http-response-jq ^https://a '.rows |= map(select((.name | test("^a")) or (.tags | any(test("^b")))))'
"#;
    let text = format!("[Body Rewrite]\n{}", nested.repeat(16));
    assert_eq!(HttpModule::parse(&text).unwrap().manifest.actions, 16);
    assert!(HttpModule::parse(&(text + row)).is_err());
}

#[test]
fn adjacent_surge_deletions_share_a_pass_but_keep_the_manifest() {
    use std::fmt::Write;
    let mut text = String::from("[Body Rewrite]\n");
    for i in 0..703 {
        writeln!(
            text,
            r#"http-response-jq ^https://a[.]test/config 'delpaths([["result","slot_{i}"]])'"#
        )
        .unwrap();
    }
    text.push_str("http-request-jq ^https://a[.]test/config '.keep=true'\n[MITM]\nhostname=a.test");
    let plan = HttpModule::parse(&text).unwrap();
    assert_eq!(plan.manifest.actions, 704);
    assert_eq!(plan.rules.len(), 2);
    assert_eq!(
        HttpModule::parse(&plan.manifest.text)
            .unwrap()
            .manifest
            .actions,
        704
    );
    let Action::Json(filter) = &plan.rules[0].action else {
        panic!()
    };
    let body = br#"{"result":{"slot_0":1,"slot_350":1,"keep":2,"slot_702":1,"slot_703":1}}"#;
    assert_eq!(
        filter.apply(body).unwrap(),
        br#"{"result":{"keep":2,"slot_703":1}}"#
    );
}

#[test]
fn bounded_substitution_handles_adjacent_and_missing_captures() {
    let sub = Substitution::new(r"(a)(b)?", "$2name$1$1", false).unwrap();
    assert_eq!(sub.apply("ab", 7, true).as_deref(), Some("bnameaa"));
    assert_eq!(sub.apply("a", 6, false).as_deref(), Some("nameaa"));
    assert!(sub.apply("abb", 7, true).is_none());
    assert!(Substitution::new("(x)", "$2", false).is_none());
    let repeat = Substitution::new("(.+)", &"$1".repeat(16), false).unwrap();
    assert!(
        repeat
            .apply(&"x".repeat(BODY_LIMIT), BODY_LIMIT, false)
            .is_none()
    );
}

#[test]
fn query_suffix_keeps_the_complete_first_capture_and_rejects_inner_references() {
    let pattern = r"^https:\/\/duckduckgo.com\/\?q=((.(?!bd))+)\+bd.+";
    let source = format!("{pattern} url 302 https://www.baidu.com/s?wd=$1");
    let plan = HttpModule::parse(&source).unwrap();
    let Action::Rewrite(sub, _) = &plan.rules[0].action else {
        panic!()
    };
    for (query, expected) in [
        ("bd+bd&x", Some("bd")),
        ("abb+bd&x", Some("abb")),
        ("茶+bd&x", Some("茶")),
        ("a+bd+b+bd&x", Some("a")),
        ("abbd+bd&x", None),
        ("a+bd", None),
        ("+bd&x", None),
    ] {
        let path = format!("/?q={query}");
        let url = format!("https://duckduckgo.com{path}");
        assert_eq!(
            !plan
                .matching(&url, &path, "GET", &HeaderMap::new())
                .is_empty(),
            expected.is_some(),
            "{query}"
        );
        assert_eq!(
            sub.pattern
                .captures(&url)
                .and_then(|m| m.get(1))
                .map(|m| m.as_str()),
            expected,
            "{query}"
        );
    }
    assert!(HttpModule::parse(&source.replace("$1", "$2")).is_err());
    assert!(HttpModule::parse(&source.replace(r"\+bd", r"\+xy")).is_err());
}

impl HttpModule {
    pub(crate) fn matching(
        &self,
        url: &str,
        path: &str,
        method: &str,
        headers: &HeaderMap,
    ) -> Vec<usize> {
        let mut selected = [false; 2];
        self.patterns
            .matches(url)
            .into_iter()
            .filter(|&i| {
                let rule = &self.rules[i];
                rule.exclusion.as_deref().is_none_or(|e| e.permits(path))
                    && rule
                        .terminal
                        .as_deref()
                        .is_none_or(|check| check.permits(url))
                    && rule.request.as_deref().is_none_or(|test| test.matches(method, path, headers))
                    // Resolve overlapping declarations before deciding whether
                    // to buffer an upload. A skipped script cannot see it.
                    && (!matches!(rule.action, Action::Script { kind: ScriptKind::Surge, .. })
                        || !std::mem::replace(&mut selected[usize::from(rule.response)], true))
            })
            .collect()
    }

    pub fn parse(text: &str) -> Result<Self> {
        Self::parse_source(text)?
            .finish()?
            .ok_or_else(|| Error::config("Expected HTTP actions"))
    }

    fn parse_source(text: &str) -> Result<Builder> {
        if text.len() > MAX_SOURCE || text.contains('\0') {
            return Err(Error::config("Invalid HTTP module document"));
        }
        let text = strip_preamble_notes(text)?;
        let mut builder = Builder::default();
        let mut section = String::new();
        for (i, raw) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with(['#', ';']) || line.starts_with("//") {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                section = name.trim().to_ascii_lowercase();
                if section != "general" && !Builder::section(&section) {
                    return Err(Error::config(format!(
                        "Unsupported HTTP section at line {}",
                        i + 1
                    )));
                }
            } else {
                builder.push(&section, line, i + 1)?;
            }
        }
        Ok(builder)
    }

    pub fn manifest(&self) -> &HttpManifest {
        &self.manifest
    }

    /// Select all declarations of the specified QX HTTPS response-body
    /// scripts. Keep static actions, host exclusions and header conditions.
    /// The default parser still requires replacements for every script.
    #[cfg(feature = "tls-mitm")]
    pub fn parse_qx_responses(text: &str, scripts: &[&str]) -> Result<Self> {
        let invalid = || Error::config("Invalid QX HTTPS response script selection");
        let source = Self::parse_source(text)?;
        if !source.qx_hosts
            || !source.force_http_hosts.is_empty()
            || !(1..=64).contains(&scripts.len())
            || scripts.iter().enumerate().any(|(i, id)| {
                scripts[..i].contains(id) || !source.scripts.iter().any(|name| name == id)
            })
        {
            return Err(invalid());
        }
        // Use the compiler's source locations. One rule can represent several
        // adjacent jq actions, and a script can occur on multiple lines.
        let mut omitted = Vec::new();
        for (rule, &line) in source.rules.iter().zip(&source.lines) {
            if let Action::Script {
                index,
                kind,
                ref body,
                ..
            } = rule.action
            {
                if !rule.response || kind != ScriptKind::Qx || body.is_none() {
                    return Err(invalid());
                }
                if !scripts.contains(&source.scripts[index].as_str()) {
                    omitted.push(line);
                }
            }
        }
        // Compile the complete input first, including the omitted patterns.
        let full = source.finish()?.ok_or_else(invalid)?;
        if omitted.is_empty() {
            return Ok(full);
        }
        drop(full);
        let text = strip_preamble_notes(text)?;
        let mut selected = String::with_capacity(text.len());
        let mut omitted = omitted.into_iter().peekable();
        for (i, line) in text
            .trim_start_matches('\u{feff}')
            .split_inclusive('\n')
            .enumerate()
        {
            if omitted.next_if_eq(&(i + 1)).is_none() {
                selected.push_str(line);
            }
        }
        Self::parse(&selected)
    }

    /// Isolate one QX plaintext body script for an explicitly reviewed origin.
    /// This projection is binary-only and has no request actions or TLS scope.
    /// The request must contain one User-Agent matching a host-supplied literal.
    #[cfg(feature = "tls-mitm")]
    pub fn qx_http_response(
        &self,
        script: &str,
        host: &str,
        port: u16,
        user_agent_contains: &[&str],
    ) -> Result<Self> {
        let invalid = || Error::config("Invalid QX HTTP response selection");
        let host = canonical_host(host).ok_or_else(invalid)?;
        if !self.qx_hosts
            || port == 0
            || self.qx_http.is_some()
            || !self.manifest.force_http_hosts.is_empty()
            || self
                .https_hosts
                .iter()
                .any(|h| h.exclude && h.matches(&host, port))
            || !(1..=16).contains(&user_agent_contains.len())
            || user_agent_contains.iter().enumerate().any(|(i, token)| {
                !(1..=64).contains(&token.len())
                    || !token.bytes().all(|b| b.is_ascii_graphic())
                    || user_agent_contains[..i].contains(token)
            })
        {
            return Err(invalid());
        }
        // Recompile only an unambiguous four-token declaration from the
        // reviewed manifest. Never copy neighbouring rules into this binding.
        let mut candidates = self.manifest.text.lines().filter(|line| {
            let mut words = line.split_ascii_whitespace();
            words
                .next()
                .is_some_and(|s| s.starts_with(r"^http:\/\/") || s.starts_with("^http://"))
                && words.next() == Some("url")
                && words.next() == Some("script-response-body")
                && words.next() == Some(script)
                && words.next().is_none()
        });
        let line = candidates.next().ok_or_else(invalid)?;
        if candidates.next().is_some() || !self.manifest.scripts.iter().any(|id| id == script) {
            return Err(invalid());
        }
        let mut plan = Self::parse(line)?;
        let [
            Rule {
                response: true,
                action:
                    Action::Script {
                        body: Some(spec),
                        kind: ScriptKind::Qx,
                        ..
                    },
                ..
            },
        ] = plan.rules.as_mut_slice()
        else {
            return Err(invalid());
        };
        spec.binary = true;
        plan.manifest.binary_body = true;
        let pattern = user_agent_contains
            .iter()
            .map(|s| regex::escape(s))
            .collect::<Vec<_>>()
            .join("|");
        let agents = RegexBuilder::new(&pattern)
            .size_limit(256 << 10)
            .build()
            .map_err(|_| invalid())?;
        plan.rules[0].request = Some(Box::new(RequestTest::Field {
            name: "user-agent".into(),
            pattern: agents,
        }));
        plan.qx_http = Some(QxHttpResponse { host, port });
        Ok(plan)
    }

    #[cfg(feature = "tls-mitm")]
    pub(crate) fn is_qx_http_response(&self) -> bool {
        self.qx_http.is_some()
    }

    /// QX response declarations do not specify the wire format. Opt in per
    /// script on a reviewed HTTPS binding, without changing the source text.
    #[cfg(feature = "tls-mitm")]
    pub fn with_qx_binary_response(mut self, script: &str) -> Result<Self> {
        let invalid = || Error::config("Expected a unique QX HTTPS response-body script");
        if !self.qx_hosts || self.qx_http.is_some() || !self.manifest.force_http_hosts.is_empty() {
            return Err(invalid());
        }
        let index = self
            .manifest
            .scripts
            .iter()
            .position(|s| s == script)
            .ok_or_else(invalid)?;
        if self.rpc_conditions.values().any(|(i, _)| *i == index)
            || self.apollo_ads.as_ref().is_some_and(|a| a.script == index)
            || self.response_redirect_script() == Some(index)
        {
            return Err(invalid());
        }
        let mut changed = false;
        for rule in &mut self.rules {
            if let Action::Script {
                index: id,
                kind,
                body,
                ..
            } = &mut rule.action
                && *id == index
            {
                let spec = body.as_mut().ok_or_else(invalid)?;
                if !rule.response || *kind != ScriptKind::Qx || spec.binary {
                    return Err(invalid());
                }
                spec.binary = true;
                changed = true;
            }
        }
        if !changed {
            return Err(invalid());
        }
        self.manifest.binary_body = true;
        Ok(self)
    }

    /// Override the argument of every declaration with this exact script ID
    /// for the current binding. The exported source retains its own defaults.
    #[cfg(feature = "tls-mitm")]
    pub fn with_script_argument(mut self, script: &str, value: &str) -> Result<Self> {
        let index = self
            .manifest
            .scripts
            .iter()
            .position(|id| id == script)
            .ok_or_else(|| Error::config("Unknown HTTP script identifier"))?;
        if value.len() > 4096 || value.contains(char::is_control) {
            return Err(Error::config("Invalid HTTP script argument"));
        }
        let value: Arc<str> = value.into();
        for rule in &mut self.rules {
            if let Action::Script {
                index: id,
                argument,
                ..
            } = &mut rule.action
                && *id == index
            {
                *argument = Some(value.clone());
            }
        }
        Ok(self)
    }

    /// Reuse an explicitly supplied WASM program for another declared script.
    /// The alias keeps its own script ID, rule, parameters and permissions.
    #[cfg(feature = "tls-mitm")]
    pub fn with_wasm_alias(mut self, alias: &str, source: &str) -> Result<Self> {
        let invalid =
            || Error::config("Expected distinct declared WASM identifiers without alias chains");
        let id = |key: &str| {
            self.manifest
                .scripts
                .iter()
                .position(|s| s == key)
                .ok_or_else(invalid)
        };
        let alias = id(alias)?;
        let source = id(source)?;
        if alias == source
            || self.wasm_aliases.len() >= 64
            || self
                .wasm_aliases
                .iter()
                .any(|&(a, s)| a == alias || a == source || s == alias)
        {
            return Err(invalid());
        }
        self.wasm_aliases.push((alias, source));
        Ok(self)
    }

    #[cfg(feature = "tls-mitm")]
    pub(crate) fn wasm_inputs(&self) -> impl Iterator<Item = (usize, &str)> {
        self.manifest
            .scripts
            .iter()
            .enumerate()
            .filter_map(|(i, id)| {
                (!self.wasm_aliases.iter().any(|&(alias, _)| alias == i))
                    .then_some((i, id.as_str()))
            })
    }

    #[cfg(feature = "tls-mitm")]
    pub(crate) fn wasm_aliases(&self) -> &[(usize, usize)] {
        &self.wasm_aliases
    }

    /// Opt a reviewed HTTPS binding into HTTP/2 when the source leaves it to
    /// the host. This does not add any origin or modify the exported text.
    #[cfg(feature = "tls-mitm")]
    pub fn with_http2(mut self) -> Result<Self> {
        if self.manifest.h2 == Some(false)
            || self.manifest.tunnel_only
            || !self.https_hosts.iter().any(|entry| !entry.exclude)
        {
            return Err(Error::config("HTTP/2 requires an eligible MITM host list"));
        }
        self.inspect_h2 = true;
        Ok(self)
    }

    /// Allow reviewed response-body programs to keep private data between
    /// requests on the same inspected TLS connection. Disabled by default.
    #[cfg(feature = "tls-mitm")]
    pub fn with_response_state(mut self) -> Self {
        self.response_state = true;
        self
    }

    /// Pass a single validated `methodname` request header to reviewed HTTPS
    /// text response scripts. The capability is local to this binding.
    #[cfg(feature = "tls-mitm")]
    pub fn with_rpc_method(mut self) -> Self {
        self.rpc_method = true;
        self
    }

    /// Register a binding-local condition after enabling RPC method access.
    /// A method can disclose one result to one declared text response script.
    #[cfg(feature = "tls-mitm")]
    pub fn with_rpc_condition(
        mut self,
        script: &str,
        method: &str,
        condition: RpcCondition,
    ) -> Result<Self> {
        let invalid = || Error::config("Invalid or duplicate RPC response condition");
        if !self.rpc_method
            || !valid_rpc_method(method)
            || self.rpc_conditions.len() >= 32
            || self.rpc_conditions.contains_key(method)
            || matches!(&condition, RpcCondition::UserAgentPrefix(p) if !(1..=32).contains(&p.len()) || !p.bytes().all(|b| b.is_ascii_graphic() && b != b','))
        {
            return Err(invalid());
        }
        let index = self
            .manifest
            .scripts
            .iter()
            .position(|id| id == script)
            .ok_or_else(invalid)?;
        if !self.rules.iter().any(|rule| rule.response && matches!(rule.action,
            Action::Script { index: id, body: Some(ScriptBody { binary: false, .. }), .. } if id == index)) {
            return Err(invalid());
        }
        self.rpc_conditions
            .insert(method.into(), (index, condition));
        Ok(self)
    }

    /// Match exact, case-sensitive Apollo operation names for one reviewed
    /// HTTPS text response script. Never pass the request header to the guest.
    #[cfg(feature = "tls-mitm")]
    pub fn with_apollo_ad_operations(mut self, script: &str, names: &[&str]) -> Result<Self> {
        let invalid =
            || Error::config("Expected distinct Apollo ad operations for one HTTPS text script");
        let index = self
            .manifest
            .scripts
            .iter()
            .position(|id| id == script)
            .ok_or_else(invalid)?;
        if self.apollo_ads.is_some() || self.qx_http.is_some() || !(1..=32).contains(&names.len())
            || names.iter().enumerate().any(|(i, name)| {
                name.len() > 128 || !name.starts_with(|c: char| c == '_' || c.is_ascii_alphabetic())
                    || !name.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric())
                    || !name.as_bytes().windows(3).any(|s| s.eq_ignore_ascii_case(b"ads"))
                    || names[..i].contains(name)
            })
            || !self.rules.iter().any(|rule| rule.response && matches!(rule.action,
                Action::Script { index: id, body: Some(ScriptBody { binary: false, .. }), .. } if id == index))
        {
            return Err(invalid());
        }
        self.apollo_ads = Some(ApolloAds {
            script: index,
            operations: names.iter().copied().map(Into::into).collect(),
        });
        Ok(self)
    }

    #[cfg(feature = "tls-mitm")]
    pub(crate) fn has_apollo_ads(&self) -> bool {
        self.apollo_ads.is_some()
    }

    // Compare both indices across request rewrites, even when the replacement
    // is another approved name. Retain no request bytes in the exchange.
    #[cfg(feature = "tls-mitm")]
    pub(crate) fn apollo_match(&self, headers: &HeaderMap) -> Option<(usize, usize)> {
        let ads = self.apollo_ads.as_ref()?;
        let mut values = headers.get_all("x-apollo-operation-name");
        let value = values.next()?.as_bytes();
        if values.next().is_some() || value.len() > 128 {
            return None;
        }
        let selected = ads
            .operations
            .iter()
            .position(|name| name.as_bytes() == value)?;
        Some((ads.script, selected))
    }

    /// Test a single literal query key for a reviewed HTTPS response script.
    /// An empty set tests only for a nonempty value. Otherwise disclose just
    /// the matched host constant. This capability is never imported from text.
    #[cfg(feature = "tls-mitm")]
    pub fn with_query_condition(
        mut self,
        script: &str,
        name: &str,
        values: &[&str],
    ) -> Result<Self> {
        let invalid = || Error::config("Invalid or duplicate query response condition");
        let valid = |s: &str| {
            (1..=64).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        };
        let index = self
            .manifest
            .scripts
            .iter()
            .position(|id| id == script)
            .ok_or_else(invalid)?;
        if !valid(name) || self.query_conditions.len() >= 32 || self.query_conditions.contains_key(&index)
            || values.len() > 16 || values.iter().enumerate().any(|(i, v)| !valid(v) || values[..i].contains(v))
            || !self.rules.iter().any(|r| r.response && matches!(r.action, Action::Script { index: id, body: Some(_), .. } if id == index))
        {
            return Err(invalid());
        }
        self.query_conditions.insert(
            index,
            QueryCondition {
                name: name.into(),
                values: values.iter().copied().map(Into::into).collect(),
            },
        );
        Ok(self)
    }

    #[cfg(feature = "tls-mitm")]
    pub(crate) fn has_query_conditions(&self) -> bool {
        !self.query_conditions.is_empty()
    }

    #[cfg(feature = "tls-mitm")]
    pub(crate) fn query_match(&self, index: usize, path: &str) -> Option<(&str, Option<&str>)> {
        let condition = self.query_conditions.get(&index)?;
        let (_, query) = path.split_once('?')?;
        let mut matched = None;
        for field in query.split('&') {
            let (key, value) = field.split_once('=').unwrap_or((field, ""));
            if key == condition.name.as_ref()
                && (value.is_empty() || matched.replace(value).is_some())
            {
                return None;
            }
        }
        let value = matched?;
        let constant = if condition.values.is_empty() {
            None
        } else {
            Some(
                condition
                    .values
                    .iter()
                    .find(|v| v.as_ref() == value)?
                    .as_ref(),
            )
        };
        Some((&condition.name, constant))
    }

    /// Enable only the selected, declared search forms on reviewed HTTPS
    /// bindings. This does not authorize a general application URL scheme.
    #[cfg(feature = "tls-mitm")]
    pub fn with_app_searches(mut self, schemes: &[&str]) -> Result<Self> {
        let invalid = || Error::config("Expected distinct declared app search schemes");
        if schemes.is_empty() || schemes.len() > self.manifest.app_searches.len() {
            return Err(invalid());
        }
        self.allowed_searches.clear();
        for &scheme in schemes {
            let app = self
                .rules
                .iter()
                .find_map(|rule| match &rule.action {
                    Action::AppSearch(_, app) if app.scheme() == scheme => Some(*app),
                    _ => None,
                })
                .ok_or_else(invalid)?;
            if self.allowed_searches.contains(&app) {
                return Err(invalid());
            }
            self.allowed_searches.push(app);
        }
        Ok(self)
    }

    pub(crate) fn has_app_searches(&self) -> bool {
        !self.allowed_searches.is_empty()
    }

    pub(crate) fn permits_app_search(&self, app: AppSearch) -> bool {
        self.allowed_searches.contains(&app)
    }

    /// Allow one reviewed HTTPS text response program to propose a local 302.
    /// The browser receives only destinations on explicitly named HTTPS origins.
    #[cfg(feature = "tls-mitm")]
    pub fn with_response_redirect(mut self, script: &str, origins: &[&str]) -> Result<Self> {
        let invalid =
            || Error::config("Expected one text response script and 1..=16 distinct HTTPS origins");
        let index = self
            .manifest
            .scripts
            .iter()
            .position(|s| s == script)
            .ok_or_else(invalid)?;
        if self.response_redirect.is_some()
            || self.qx_http.is_some()
            || !(1..=16).contains(&origins.len())
            || !self.https_hosts.iter().any(|host| !host.exclude)
            || !self.rules.iter().any(|r| {
                r.response
                    && matches!(r.action, Action::Script {
                index: i, body: Some(ScriptBody { binary: false, .. }), ..
            } if i == index)
            })
            || origins.iter().any(|s| !s.starts_with("https://"))
        {
            return Err(invalid());
        }
        self.response_redirect = Some(ResponseRedirect {
            script: index,
            origins: Self::checked_redirect_origins(origins)?,
        });
        Ok(self)
    }

    #[cfg(feature = "tls-mitm")]
    pub(crate) fn response_redirect_script(&self) -> Option<usize> {
        self.response_redirect.as_ref().map(|r| r.script)
    }

    #[cfg(feature = "tls-mitm")]
    pub(crate) fn permits_response_redirect(&self, index: usize, location: &str) -> bool {
        self.response_redirect.as_ref().is_some_and(|r| {
            r.script == index && Self::matches_redirect_origin(&r.origins, location)
        })
    }

    /// Authorize local 302/307 replies to specific web origins. The listener
    /// never follows the redirect or forwards request headers to that origin.
    #[cfg(feature = "tls-mitm")]
    pub fn with_redirect_origins(mut self, origins: &[&str]) -> Result<Self> {
        if !self
            .rules
            .iter()
            .any(|rule| matches!(rule.action, Action::Rewrite(_, Some(_))))
        {
            return Err(Error::config("Missing HTTP redirect rule"));
        }
        self.redirect_origins = Self::checked_redirect_origins(origins)?;
        Ok(self)
    }

    #[cfg(feature = "tls-mitm")]
    fn checked_redirect_origins(origins: &[&str]) -> Result<Vec<String>> {
        use crate::common::http::{authority, routing_url};
        let invalid = || Error::config("Expected 1..=64 distinct canonical HTTP redirect origins");
        if !(1..=64).contains(&origins.len()) {
            return Err(invalid());
        }
        let mut checked = Vec::with_capacity(origins.len());
        for &origin in origins {
            let (scheme, address) = origin.split_once("://").ok_or_else(invalid)?;
            let tls = match scheme {
                "https" => true,
                "http" => false,
                _ => return Err(invalid()),
            };
            let (host, port) =
                authority(address, Some(if tls { 443 } else { 80 })).ok_or_else(invalid)?;
            let host = canonical_host(host).ok_or_else(invalid)?;
            // Avoid browser-specific numeric address spellings such as 127.1.
            if host.parse::<std::net::IpAddr>().is_err() {
                let last = host.rsplit('.').next().ok_or_else(invalid)?;
                if last.bytes().all(|c| c.is_ascii_digit())
                    || last
                        .strip_prefix("0x")
                        .is_some_and(|s| s.bytes().all(|c| c.is_ascii_hexdigit()))
                {
                    return Err(invalid());
                }
            }
            let mut canonical = routing_url(tls, &host, port, "/").ok_or_else(invalid)?;
            canonical.pop();
            if canonical != origin || checked.contains(&canonical) {
                return Err(invalid());
            }
            checked.push(canonical);
        }
        Ok(checked)
    }

    /// Compare the complete wire authority after capture expansion. A path
    /// separator is mandatory so a capture cannot extend a reviewed hostname.
    pub(crate) fn permits_redirect(&self, location: &str) -> bool {
        Self::matches_redirect_origin(&self.redirect_origins, location)
    }

    fn matches_redirect_origin(origins: &[String], location: &str) -> bool {
        let Some((_, rest)) = location.split_once("://") else {
            return false;
        };
        let Some((_, path)) = rest.split_once('/') else {
            return false;
        };
        let origin = &location[..location.len() - path.len() - 1];
        origins.iter().any(|allowed| allowed == origin)
    }

    /// Supply reviewed Map Local and QX echo data before installation. One allocation per key is
    /// shared by all its rules. No URL or path embedded in a module is opened here.
    pub fn with_files(mut self, files: HashMap<String, Vec<u8>>) -> Result<Self> {
        let bad = || Error::config("Expected the exact set of bounded Map Local files");
        if files.len() != self.manifest.files.len()
            || files.values().any(|v| v.len() > BODY_LIMIT)
            || files.values().map(Vec::len).sum::<usize>() > FILE_BUDGET
        {
            return Err(bad());
        }
        let files: HashMap<_, std::sync::Arc<[u8]>> = files
            .into_iter()
            .map(|(url, bytes)| (url, bytes.into()))
            .collect();
        let mut used = false;
        for rule in &mut self.rules {
            if let Action::File(file, reply) = &rule.action {
                let body = files.get(&file.url).ok_or_else(bad)?;
                if !body.is_empty() && matches!(reply.code.as_u16(), 204 | 205 | 304) {
                    return Err(Error::config("Map Local status forbids a body"));
                }
                rule.action = Action::Local(Local {
                    body: body.clone(),
                    ..reply.clone()
                });
                used = true;
            }
        }
        if !used && !files.is_empty() {
            return Err(bad());
        }
        Ok(self)
    }

    pub(crate) fn permits_cleartext(&self, host: &str, port: u16) -> bool {
        if let Some(rule) = &self.qx_http {
            return rule.host == host && rule.port == port;
        }
        self.manifest
            .force_http_hosts
            .iter()
            .find(|entry| entry.matches(host, port))
            .is_some_and(|entry| !entry.exclude)
    }

    pub(crate) fn permits_tunnel(&self, host: &str, port: u16) -> bool {
        self.manifest.tunnel_only
            && !host.contains('_')
            && self
                .https_hosts
                .iter()
                .chain(&self.manifest.disabled_hosts)
                .any(|entry| entry.matches(host, port))
    }

    pub(crate) fn permits(&self, host: &str, port: u16) -> bool {
        if self.manifest.tunnel_only || self.qx_http.is_some() {
            return false;
        }
        if host.contains('_')
            && !(self.qx_hosts
                && self.https_hosts.iter().any(|entry| {
                    !entry.exclude && entry.pattern == host && entry.matches(host, port)
                }))
        {
            return false;
        }
        if self.https_hosts.is_empty() {
            return self.manifest.force_http_hosts.is_empty();
        }
        // This only narrows an exact origin supplied by the host. Surge
        // evaluates its ordered list once. QX exclusions apply to the list.
        let mut matching = self
            .https_hosts
            .iter()
            .filter(|entry| entry.matches(host, port));
        matching.next().is_some_and(|first| !first.exclude)
            && (!self.qx_hosts || !matching.any(|entry| entry.exclude))
    }
}

#[derive(Default)]
pub(crate) struct Builder {
    text: String,
    section: String,
    prepend_mitm: bool,
    h2: Option<bool>,
    tcp_connection: Option<bool>,
    qx_hosts: bool,
    disabled_hosts: Vec<HttpHost>,
    hosts: Vec<String>,
    https_hosts: Vec<HttpHost>,
    force_http_hosts: Vec<HttpHost>,
    patterns: Vec<String>,
    lines: Vec<usize>,
    rules: Vec<Rule>,
    scripts: Vec<String>,
    actions: usize,
    json_edits: usize,
    json_patterns: usize,
    exclusions: usize,
    terminal_count: usize,
    request_tests: usize,
    assertion_bytes: usize,
    substitutions: usize,
    pattern_bytes: usize,
    header_bytes: usize,
}

impl Builder {
    pub fn section(name: &str) -> bool {
        matches!(
            name,
            "map local"
                | "url rewrite"
                | "rewrite"
                | "rewrite_local"
                | "header rewrite"
                | "body rewrite"
                | "mitm"
                | "script"
        )
    }

    pub fn push(&mut self, section: &str, line: &str, number: usize) -> Result<()> {
        self.push_inner(section, line, number, None)
    }

    #[cfg(feature = "tls-mitm")]
    pub(crate) fn push_static(
        &mut self,
        section: &str,
        line: &str,
        number: usize,
        origin: &str,
    ) -> Result<()> {
        self.push_inner(section, line, number, Some(origin))
    }

    fn push_inner(
        &mut self,
        section: &str,
        line: &str,
        number: usize,
        origin: Option<&str>,
    ) -> Result<()> {
        let invalid = || {
            Error::config(format!(
                "Invalid or unsupported HTTP action at module line {number}"
            ))
        };
        if self.text.len() + line.len() + 32 > MAX_SOURCE
            || (section != "map local" && line.len() > 65536)
            || line.contains("{{{")
        {
            return Err(invalid());
        }
        if section == "general" {
            let (key, value) = line.split_once('=').ok_or_else(invalid)?;
            if !self.force_http_hosts.is_empty()
                || !key.trim().eq_ignore_ascii_case("force-http-engine-hosts")
            {
                return Err(invalid());
            }
            let value = value.trim();
            let entries = value
                .strip_prefix("%APPEND%")
                .or_else(|| value.strip_prefix("%INSERT%"))
                .ok_or_else(invalid)?;
            for entry in entries.split([',', '，']) {
                if self.force_http_hosts.len() >= 4096 {
                    return Err(invalid());
                }
                self.force_http_hosts
                    .push(HttpHost::parse(entry.trim(), 80).ok_or_else(invalid)?);
            }
            if self.force_http_hosts.iter().all(|entry| entry.exclude) {
                return Err(invalid());
            }
            self.record(section, line);
            return Ok(());
        }
        if section == "mitm"
            && let Some((key, value)) = line.split_once('=')
            && (key.trim().eq_ignore_ascii_case("h2")
                || key.trim().eq_ignore_ascii_case("tcp-connection"))
        {
            let field = if key.trim().eq_ignore_ascii_case("h2") {
                &mut self.h2
            } else {
                &mut self.tcp_connection
            };
            if field.is_some() {
                return Err(invalid());
            }
            *field = Some(syntax::flag(value.trim()).ok_or_else(invalid)?);
            self.record(section, line);
            return Ok(());
        }
        if section == "mitm"
            && let Some((key, values)) = line.split_once('=')
            && key.trim().eq_ignore_ascii_case("hostname-disabled")
        {
            if !self.disabled_hosts.is_empty() {
                return Err(invalid());
            }
            let values = values.trim();
            let entries = values
                .strip_prefix("%INSERT%")
                .or_else(|| values.strip_prefix("%APPEND%"))
                .ok_or_else(invalid)?;
            // Only disable exact entries on an explicit host binding. Never
            // extrapolate from a disabled wildcard to the names it covers.
            for raw in entries.split([',', '，']) {
                if self.disabled_hosts.len() >= 1024 {
                    return Err(invalid());
                }
                let entry = HttpHost::parse(raw.trim(), 443).ok_or_else(invalid)?;
                if entry.exclude || entry.port == 0 || entry.pattern.contains(['*', '?', '<']) {
                    return Err(invalid());
                }
                self.disabled_hosts.push(entry);
            }
            self.record(section, line);
            return Ok(());
        }
        if section == "mitm"
            || (matches!(section, "" | "rewrite_local")
                && line
                    .split_once('=')
                    .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("hostname")))
        {
            let (key, values) = line.split_once('=').ok_or_else(invalid)?;
            if !self.hosts.is_empty() || !key.trim().eq_ignore_ascii_case("hostname") {
                return Err(invalid());
            }
            let values = values.trim();
            self.prepend_mitm = section == "mitm" && values.starts_with("%INSERT%");
            let values = values
                .strip_prefix("%APPEND%")
                .or_else(|| values.strip_prefix("%INSERT%"))
                .map_or(values, |list| list.strip_prefix(',').unwrap_or(list));
            let qx = matches!(section, "" | "rewrite_local");
            self.qx_hosts = qx;
            let values = if qx {
                values.strip_suffix(',').unwrap_or(values)
            } else {
                values
            };
            // Some Chinese-language modules mix ASCII and fullwidth commas.
            // Split only this list. Every item still needs its own scope check.
            let mut entries = values.split([',', '，']);
            if entries.clone().any(|s| s.trim().is_empty()) {
                return Err(invalid());
            }
            for host in entries.clone().flat_map(str::split_ascii_whitespace) {
                if self.hosts.len() >= 4096 {
                    return Err(invalid());
                }
                let selector =
                    HttpHost::parse(host, if qx { 0 } else { 443 }).ok_or_else(invalid)?;
                let mut name = selector.pattern.clone();
                if host.matches(':').count() == 1 || host.contains("]:") {
                    if name.contains(':') {
                        name = format!("[{name}]");
                    }
                    name.push_str(&format!(":{}", selector.port));
                }
                if selector.exclude {
                    name.insert(0, '-');
                }
                self.hosts.push(name);
                self.https_hosts.push(selector);
            }
            if !qx && entries.any(|s| s.trim().contains(char::is_whitespace)) {
                return Err(invalid());
            }
            self.record(section, line);
            return Ok(());
        }
        if self.actions >= MAX_ACTIONS {
            return Err(invalid());
        }
        let scripts = self.scripts.len();
        let (pattern, mut rule) = self.action(section, line).ok_or_else(invalid)?;
        if rule.request.is_some() && self.request_tests >= 32 {
            return Err(invalid());
        }
        if let Some(origin) = origin {
            match &rule.action {
                Action::Header(name, HeaderEdit::Replace(value))
                    if name.as_str() == "accept-encoding" && value.as_bytes() != b"identity" =>
                {
                    return Err(invalid());
                }
                Action::Script { .. }
                | Action::Body(_)
                | Action::Json(_)
                | Action::File(..)
                | Action::AppSearch(..) => {
                    self.scripts.truncate(scripts);
                    return Err(invalid());
                }
                Action::Rewrite(sub, _) => {
                    let path = sub
                        .replacement
                        .strip_prefix(origin)
                        .unwrap_or(&sub.replacement);
                    if !path.starts_with('/')
                        || path.starts_with("//")
                        || path.contains(['#', '\\'])
                        || !path.bytes().all(|b| b.is_ascii_graphic())
                    {
                        return Err(invalid());
                    }
                }
                _ => (),
            }
        }
        let substitutions = match &rule.action {
            Action::Rewrite(..)
            | Action::AppSearch(..)
            | Action::Header(_, HeaderEdit::Substitute(_)) => 1,
            Action::Body(pairs) => pairs.len(),
            _ => 0,
        };
        if self.substitutions + substitutions > 128 || pattern.is_empty() || pattern.len() > 4096 {
            return Err(invalid());
        }
        let rewrite = matches!(rule.action, Action::Rewrite(..) | Action::AppSearch(..));
        let mut assertion_bytes = 0;
        let normalized = pattern::path_exclusion(pattern, rewrite);
        let pattern = if let Some((simple, exclusion)) = normalized {
            if self.exclusions >= 32 {
                return Err(invalid());
            }
            if origin.is_some() {
                pattern::compile(&simple, false).ok_or_else(invalid)?;
            }
            rule.exclusion = Some(Box::new(exclusion));
            simple
        } else if rewrite && let Some(simple) = pattern::query_suffix(pattern) {
            simple
        } else if !rewrite && let Some((simple, check)) = pattern::terminal_assertion(pattern) {
            assertion_bytes = check.cost();
            if self.terminal_count >= 96 || self.assertion_bytes + assertion_bytes > 2 << 20 {
                return Err(invalid());
            }
            if origin.is_some() {
                pattern::compile(&simple, false).ok_or_else(invalid)?;
            }
            rule.terminal = Some(Box::new(check));
            simple
        } else if origin.is_some() || pattern.contains("(?!") {
            pattern::compile(pattern, !rewrite)
                .ok_or_else(invalid)?
                .0
                .into_owned()
        } else {
            pattern.into()
        };
        if let Action::Json(filter) = &rule.action {
            self.json_edits += filter.cost();
            self.json_patterns += filter.patterns();
            if self.json_edits > MAX_ACTIONS || self.json_patterns > 32 {
                return Err(invalid());
            }
            // Keep the original manifest and its source action count. Parse a body
            // only once for adjacent JSON rules sharing a URL and direction.
            if self.patterns.last() == Some(&pattern)
                && let Some(previous) = self.rules.last_mut()
                && previous.response == rule.response
                && previous.exclusion == rule.exclusion
                && previous.terminal.is_none()
                && rule.terminal.is_none()
                && previous.request.is_none()
                && rule.request.is_none()
                && let Action::Json(batch) = &mut previous.action
                && let Action::Json(next) = rule.action
            {
                batch.append(next);
                self.actions += 1;
                self.record(section, line);
                return Ok(());
            }
        }
        let extra = match &rule.action {
            Action::Header(_, HeaderEdit::Add(v)) => v.as_bytes().len() + 32,
            _ => 0,
        };
        if self.header_bytes + extra > 16384 || self.pattern_bytes + pattern.len() > 128 << 10 {
            return Err(invalid());
        }
        self.pattern_bytes += pattern.len();
        self.header_bytes += extra;
        self.exclusions += usize::from(rule.exclusion.is_some());
        self.terminal_count += usize::from(rule.terminal.is_some());
        self.request_tests += usize::from(rule.request.is_some());
        self.assertion_bytes += assertion_bytes;
        self.substitutions += substitutions;
        self.actions += 1;
        self.record(section, line);
        self.patterns.push(pattern);
        self.lines.push(number);
        self.rules.push(rule);
        Ok(())
    }

    fn record(&mut self, section: &str, line: &str) {
        if self.section != section {
            self.section = section.to_owned();
            self.text.push_str(&format!("[{section}]\n"));
        }
        self.text.push_str(line);
        self.text.push('\n');
    }

    pub fn finish(self) -> Result<Option<HttpModule>> {
        if self.text.is_empty() {
            return Ok(None);
        }
        // Only prepended negative selectors can exempt an origin regardless
        // of the existing host list. No positive scope may be inferred here.
        let tunnel_only = self.rules.is_empty()
            && (self.prepend_mitm || self.https_hosts.is_empty())
            && self.force_http_hosts.is_empty()
            && (!self.https_hosts.is_empty() || !self.disabled_hosts.is_empty())
            && self.https_hosts.iter().all(|entry| entry.exclude);
        if !tunnel_only && !self.disabled_hosts.is_empty() {
            return Err(Error::config(
                "hostname-disabled requires an exclusion-only module",
            ));
        }
        if (self.h2 == Some(true) || self.tcp_connection == Some(true))
            && (tunnel_only
                || self.qx_hosts
                || !self.https_hosts.iter().any(|entry| !entry.exclude))
        {
            return Err(Error::config(
                "TLS inspection requires a positive MITM host list",
            ));
        }
        if self.rules.is_empty() && !tunnel_only {
            return Err(Error::config("MITM host declarations need HTTP actions"));
        }
        let patterns = RegexSetBuilder::new(self.patterns.iter().map(|s| pattern::url_classes(s)))
            .size_limit(4 << 20)
            .dfa_size_limit(2 << 20)
            .build()
            .map_err(|e| {
                if matches!(e, regex::Error::Syntax(_))
                    && let Some(i) = self.patterns.iter().position(|s| {
                        RegexBuilder::new(&pattern::url_classes(s))
                            .size_limit(4 << 20)
                            .build()
                            .is_err()
                    })
                {
                    return Error::config(format!(
                        "Unsupported URL pattern at module line {}",
                        self.lines[i]
                    ));
                }
                Error::config("HTTP module URL patterns exceed compiler limits")
            })?;
        let mut files = Vec::<MapFile>::new();
        let mut app_searches = Vec::new();
        for rule in &self.rules {
            if let Action::AppSearch(_, app) = &rule.action
                && !app_searches.iter().any(|s| s == app.scheme())
            {
                app_searches.push(app.scheme().to_owned());
            }
            if let Action::File(file, _) = &rule.action
                && !files.iter().any(|entry| entry.url == file.url)
            {
                if files.len() == 64 {
                    return Err(Error::config("Too many distinct Map Local files"));
                }
                files.push(file.clone());
            }
        }
        let manifest = HttpManifest {
            text: self.text,
            hosts: self.hosts,
            tunnel_only,
            h2: self.h2,
            tcp_connection: self.tcp_connection.unwrap_or(false),
            disabled_hosts: self.disabled_hosts,
            force_http_hosts: self.force_http_hosts,
            actions: self.actions,
            scripts: self.scripts,
            files,
            app_searches,
            script_body: self
                .rules
                .iter()
                .any(|r| matches!(r.action, Action::Script { body: Some(_), .. })),
            binary_body: self.rules.iter().any(|r| {
                matches!(
                    r.action,
                    Action::Script {
                        body: Some(ScriptBody { binary: true, .. }),
                        ..
                    }
                )
            }),
        };
        Ok(Some(HttpModule {
            manifest,
            response_state: false,
            rpc_method: false,
            #[cfg(feature = "tls-mitm")]
            rpc_conditions: HashMap::new(),
            #[cfg(feature = "tls-mitm")]
            query_conditions: HashMap::new(),
            #[cfg(feature = "tls-mitm")]
            apollo_ads: None,
            #[cfg(feature = "tls-mitm")]
            response_redirect: None,
            #[cfg(feature = "tls-mitm")]
            wasm_aliases: Vec::new(),
            qx_http: None,
            inspect_h2: self.h2.unwrap_or(false),
            redirect_origins: Vec::new(),
            allowed_searches: Vec::new(),
            https_hosts: self.https_hosts,
            qx_hosts: self.qx_hosts,
            patterns,
            rules: self.rules,
        }))
    }
}

/// Some standalone QX rewrites put usage notes between lines containing
/// only `/*` and `*/`. Strip them before expanding arguments, retaining line
/// numbers. Inside a rule, these characters can be part of the URL pattern.
pub(in crate::engine) fn strip_preamble_notes(text: &str) -> Result<std::borrow::Cow<'_, str>> {
    use std::borrow::Cow;
    if !text.contains("/*") {
        return Ok(Cow::Borrowed(text));
    }
    let mut notes = false;
    let mut output = None;
    let mut offset = 0;
    for (i, raw) in text.split_inclusive('\n').enumerate() {
        let line = raw.trim_start_matches('\u{feff}').trim();
        if notes {
            if line == "*/" {
                notes = false;
            } else if line.contains("/*") || line.contains("*/") {
                return Err(Error::config(format!(
                    "Ambiguous module comment at line {}",
                    i + 1
                )));
            }
        } else if line == "/*" {
            notes = true;
            output.get_or_insert_with(|| text[..offset].to_owned());
        } else if line.is_empty() || line.starts_with(['#', ';']) || line.starts_with("//") {
            if let Some(s) = &mut output {
                s.push_str(raw);
            }
            offset += raw.len();
            continue;
        } else {
            break;
        }
        if let Some(s) = &mut output {
            s.push('\n');
        }
        offset += raw.len();
    }
    if notes {
        return Err(Error::config("Unterminated module comment"));
    }
    Ok(match output {
        None => Cow::Borrowed(text),
        Some(mut out) => {
            out.push_str(&text[offset..]);
            Cow::Owned(out)
        }
    })
}

fn argument_name(key: &str) -> bool {
    if key.len() > 128 {
        return false;
    }
    // Indexed names are literal argument identifiers, never expressions.
    let name = if let Some((name, suffix)) = key.split_once('[') {
        let Some(index) = suffix.strip_suffix(']') else {
            return false;
        };
        if index.is_empty() || !index.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        name
    } else {
        key
    };
    !name.is_empty()
        && name
            .chars()
            .all(|ch| ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.' | ' ' | '↓'))
}

/// Expand declared Surge or Loon arguments once. For task-only placeholders in
/// documents without a declaration, restrict expansion to typed task fields.
pub fn expand_arguments(text: &str, overrides: &HashMap<String, String>) -> Result<String> {
    let invalid = || Error::config("Invalid, unknown or unset module argument");
    if overrides.len() > 128 {
        return Err(invalid());
    }
    let stripped = arguments::source(text)?;
    let text = stripped.as_ref();
    let mut values = HashMap::new();
    let loon = arguments::declarations(text, |_, key, default| {
        let value = overrides.get(key).map(String::as_str);
        value.is_none_or(arguments::valid_value) && values.insert(key, value.or(default)).is_none()
    })?;
    if loon {
        return loon::expand(text, overrides, None);
    }
    if values.is_empty() && !overrides.is_empty() {
        return super::module_tasks::expand_task_arguments(text, overrides).ok_or_else(invalid);
    }
    if overrides.keys().any(|k| !values.contains_key(k.as_str())) {
        return Err(invalid());
    }
    let mut out = String::with_capacity(text.len());
    let mut consumed = 0;
    arguments::references(text, |start, key| {
        let before = text.get(consumed..start).ok_or_else(invalid)?;
        let value = values.get(key).copied().flatten().ok_or_else(invalid)?;
        if out.len() + before.len() + value.len() > super::Config::MAX_PROFILE_BYTES {
            return Err(invalid());
        }
        out.push_str(before);
        out.push_str(value);
        consumed = start + key.len() + 6;
        Ok(())
    })?;
    let rest = &text[consumed..];
    if out.len() + rest.len() > super::Config::MAX_PROFILE_BYTES {
        return Err(invalid());
    }
    out.push_str(rest);
    Ok(out)
}

#[test]
fn indexed_arguments_are_distinct_literal_names() {
    let text =
        "#!arguments=Languages[0]:AUTO,Languages[1]:ZH\n{{{Languages[0]}}}/{{{Languages[1]}}}";
    let overrides = HashMap::from([("Languages[1]".into(), "EN".into())]);
    assert!(
        expand_arguments(text, &overrides)
            .unwrap()
            .ends_with("\nAUTO/EN")
    );
    for bad in [
        "Lang[]",
        "Lang[1][2]",
        "Lang[-1]",
        "Lang[x]",
        "[1]",
        "Lang[2]x",
    ] {
        assert!(expand_arguments(&format!("#!arguments={bad}:x"), &Default::default()).is_err());
    }
}
