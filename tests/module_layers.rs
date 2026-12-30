//! Production dependencies, including branches the host compiler would discard.
//! Run with `cargo test --locked --no-default-features --test module_layers`.
//! This scans explicit paths. It does not expand macros or perform type inference.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[path = "module_layers/scan.rs"]
mod scan;
#[path = "module_layers/tokens.rs"]
mod tokens;
use scan::scan;

// Insert each new top-level module after its direct dependencies, then grant
// access to its callers. Nested modules inherit their parent's policy.
const LAYERS: &[(&str, &[&str])] = &[
    ("crypto", &[]),
    ("signal", &[]),
    ("platform", &["signal"]),
    ("tun_config", &[]),
    ("wintun", &[]),
    ("common", &["platform", "signal"]),
    ("rule_index", &["common"]),
    ("geodata", &["common", "rule_index"]),
    // QUIC Initial parsing uses the shared RFC 9001 primitives.
    ("flow", &["common", "crypto"]),
    ("nat", &["common", "crypto"]),
    ("protocol", &["common", "crypto"]),
    ("dns", &["common", "crypto", "geodata"]),
    (
        "netstack",
        &[
            "common",
            "crypto",
            "dns",
            "flow",
            "platform",
            "tun_config",
            "wintun",
        ],
    ),
    (
        "engine",
        &[
            "common",
            "crypto",
            "dns",
            "flow",
            "geodata",
            "nat",
            "protocol",
            "rule_index",
            "tun_config",
        ],
    ),
    ("error", &["common", "engine"]),
    ("logging", &["common", "engine"]),
    ("types", &["common", "dns", "engine"]),
    ("android_jni", &["netstack", "platform"]),
    ("<root>", &[]),
    (
        "runtime",
        &[
            "android_jni",
            "common",
            "crypto",
            "dns",
            "engine",
            "error",
            "logging",
            "netstack",
            "platform",
            "tun_config",
            "types",
        ],
    ),
    (
        "rpc",
        &[
            "common", "crypto", "engine", "error", "protocol", "runtime", "types",
        ],
    ),
    ("api", &["rpc", "runtime"]),
    (
        "ffi",
        &["api", "common", "engine", "netstack", "rpc", "runtime"],
    ),
];

fn layer(name: &str) -> Option<&'static [&'static str]> {
    LAYERS
        .iter()
        .find_map(|&(module, deps)| (name == module).then_some(deps))
}

#[derive(Default)]
struct Graph {
    exports: BTreeMap<String, BTreeSet<String>>,
    references: BTreeSet<(String, String, PathBuf, usize)>,
    errors: Vec<String>,
}

impl Graph {
    fn export(&mut self, name: String, module: &str) {
        self.exports
            .entry(name)
            .or_default()
            .insert(module.to_owned());
    }

    fn violations(mut self) -> Vec<String> {
        let facade = BTreeSet::from(["<root>".to_owned()]);
        for (from, name, file, line) in self.references {
            let Some(allowed) = layer(&from) else {
                continue;
            };
            for to in self.exports.get(&name).unwrap_or(&facade) {
                if &from != to && !allowed.contains(&to.as_str()) {
                    self.errors.push(format!(
                        "{}:{line}: {from} -> {to} via `{name}` (allowed: {allowed:?})",
                        file.display()
                    ));
                }
            }
        }
        self.errors
    }
}

#[test]
fn module_layers() {
    let mut seen = BTreeSet::new();
    for &(name, allowed) in LAYERS {
        for dep in allowed {
            assert!(seen.contains(dep), "{name} must follow {dep} in LAYERS");
        }
        assert!(seen.insert(name), "duplicate module {name}");
    }
    let file = Path::new("src").join("lib.rs");
    let errors = scan(&file, &fs::read_to_string(&file).unwrap()).violations();
    assert!(
        errors.is_empty(),
        "forbidden module dependencies:\n{}",
        errors.join("\n")
    );
}

fn fixture(text: &str) -> Vec<String> {
    scan(Path::new("fixture.rs"), text).violations()
}

#[test]
fn rejects_upward_edges() {
    for code in [
        "use crate::{crypto, engine::{self as e, Config}};",
        "pub use super::engine as e;",
        "use ::corduit::engine::*;",
        "use crate as root; fn f() { root::engine::start(); }",
        "use crate::{self as root}; type T = self::root::engine::Config;",
        "use crate as root; mod nested { use super::root::engine::Config; }",
        "use ::this_crate::engine as hidden;",
        "fn f() { use crate as other; use other::engine as e; }",
        "const T: u8 = ::corduit::engine::VALUE;",
        "pub use crate::r#engine::Config as Alias;",
        "wrapper! { pub use crate::{engine as e}; }",
        "fn f() { crate::engine::m!(); }",
        "#[cfg(all(feature = \"std\", not(test)))] use crate::engine as _;",
        "mod inner { type T = super::super::engine::Config; }",
        "fn f() { <T as crate::engine::Run>::run(); }",
        "type T = Option<Vec<crate::engine::Config>>;",
        "#[cfg(any(test, target_os = \"ios\"))] use crate::engine;",
        "#[cfg(not(feature = \"std\"))] pub use crate::engine::*;",
        "fn f() { log!(\"{}\", wrap!(crate::engine::get())); }",
        "macro_rules! bad { () => { $crate::engine::run() } }",
        "use crate::Front;",
        "fn f() { let _ = '🦀'; /* a /* b */ c */ crate::engine::go(); }",
        "#[cfg(test)] fn helper() {} fn f() { crate::engine::go(); }",
        "fn f() { { use external::engine; engine::go(); } crate::engine::go(); }",
    ] {
        let errors = fixture(&format!(
            "extern crate self as this_crate; mod engine {{}} mod crypto {{}} \
             pub use engine::Config as Front; mod common {{ {code} }}"
        ));
        assert!(
            errors.iter().any(|e| e.contains("common -> engine")),
            "{code}: {errors:?}"
        );
    }
}

#[test]
fn config_validation_is_independent_of_runtime_services() {
    for (target, body) in [
        (
            "inbound",
            "use crate::engine::{inbound::Service, config::Config};",
        ),
        ("inbound", "mod nested { use super::super::inbound; }"),
        (
            "outbound",
            "fn validate() { crate::engine::outbound::validate_leaf(); }",
        ),
        (
            "outbound",
            "#[cfg(feature = \"quic\")] pub use super::outbound as protocols;",
        ),
        (
            "inbound",
            "use crate::engine as e; fn check() { e::inbound::validate(); }",
        ),
        (
            "inbound",
            "#[cfg(target_os = \"android\")] use super::inbound::Settings;",
        ),
        (
            "routing",
            "mod rules { use super::super::routing::Router; }",
        ),
        (
            "routing",
            "use crate::engine as e; fn check() { e::routing::Router::validate(); }",
        ),
        (
            "script",
            "use crate::engine::{script as transform, predicate};",
        ),
    ] {
        let errors = fixture(&format!(
            "mod engine {{ mod config {{ {body} }} mod {target} {{}} }}"
        ));
        assert!(
            errors
                .iter()
                .any(|e| e.contains(&format!("engine::config -> engine::{target}"))),
            "{body}: {errors:?}"
        );
    }
    let errors = fixture(
        "mod engine { mod config { #[cfg(test)] use super::inbound; use super::predicate; use recurse_x::routing; } mod inbound { use super::config; } mod routing { use super::config; } mod predicate {} }",
    );
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn rejects_unknown_modules_and_missing_conditional_files() {
    let errors = fixture(
        r#"
        #[cfg(target_os = "android")] mod unclassified {}
        mod common {
            #[cfg_attr(windows, path = "unavailable_win.rs")]
            #[cfg_attr(unix, path = "unavailable_unix.rs")]
            #[cfg_attr(test, path = "test_double.rs")]
            mod implementation;
        }
    "#,
    );
    assert!(errors.iter().any(|e| e.contains("unclassified")));
    assert!(errors.iter().any(|e| e.contains("unavailable_win.rs")));
    assert!(errors.iter().any(|e| e.contains("unavailable_unix.rs")));
    assert!(!errors.iter().any(|e| e.contains("test_double.rs")));
}

#[test]
fn tun_configuration_stays_independent_of_its_callers() {
    let errors = fixture(
        r#"
        mod runtime { use crate::tun_config::FakeIpMatcher; }
        mod engine { use crate::tun_config::FakeIpRule; }
        mod netstack { use crate::tun_config::FakeIpMatcher; }
        mod tun_config { use crate::{engine, netstack, runtime}; }
        "#,
    );
    assert_eq!(errors.len(), 3, "{errors:?}");
    for caller in ["engine", "netstack", "runtime"] {
        let reverse = format!("tun_config -> {caller}");
        assert!(
            errors.iter().any(|error| error.contains(&reverse)),
            "{errors:?}"
        );
    }
}

#[test]
fn rejects_reverse_edges_in_separate_target_branches() {
    let errors = fixture(
        r#"
        mod engine { #[cfg(windows)] use crate::netstack; }
        mod netstack { #[cfg(target_os = "android")] pub use crate::engine::*; }
        mod dns { #[cfg(not(feature = "std"))] use crate::engine::Config as Profile; }
        mod protocol { #[cfg(feature = "tailscale")] use crate::engine; }
        mod api { pub use crate::runtime::*; }
        mod runtime { use crate::{api, rpc}; }
        mod rpc { use crate::api; }
    "#,
    );
    for edge in [
        "engine -> netstack",
        "netstack -> engine",
        "dns -> engine",
        "protocol -> engine",
        "runtime -> api",
        "runtime -> rpc",
        "rpc -> api",
    ] {
        assert!(
            errors.iter().any(|e| e.contains(edge)),
            "{edge}: {errors:?}"
        );
    }
}

#[test]
fn ignores_tests_literals_and_local_names() {
    let errors = fixture(
        r##"
        mod engine {}
        mod common {
            //! See [`crate::engine`].
            #[cfg(all(test, windows))] mod outside;
            #[cfg(test)] use crate::engine;
            #[cfg(not(not(test)))] pub type Test = crate::engine::Config;
            #[cfg_attr(not(test), cfg(test))] mod only_in_tests;
            wrapper! { #[cfg(test)] pub use crate::engine; }
            struct S { #[cfg(test)] field: crate::engine::Config }
            impl S { #[cfg(test)] fn test() { crate::engine::go(); } }
            mod inner { mod engine {} use self::engine::X; use engine::Y; }
            use some_crate::other as engine;
            fn f() {
                engine::go();
                #[cfg(test)] { crate::engine::go(); }
                show!("crate::engine::Config", r"crate::engine");
                show!(br#"crate::engine \""#, b"\"crate::engine", '\'', '"');
                stringify!(crate::engine::Config);
                /* /* */ crate::engine::go(); */
            }
        }
        mod protocol { use crate::common::*; }
    "##,
    );
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn follows_conditional_path_attributes_and_reports_the_source_line() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("lib.rs");
    fs::write(
        dir.path().join("common.rs"),
        "#![cfg(test)] use crate::engine;",
    )
    .unwrap();
    fs::write(dir.path().join("other.rs"), "/*\n*/\nuse crate::engine;").unwrap();
    let graph = scan(
        &file,
        r#"mod engine {} #[cfg_attr(windows, path="other.rs")] mod common;"#,
    );
    let errors = graph.violations();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("other.rs:3: common -> engine"));
}
