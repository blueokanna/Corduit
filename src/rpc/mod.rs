//! Shared RPC dispatch layer for the Corduit engine.
//!
//! The dispatcher checks the transport before handling process-local operations.
//!
//! * the hand-written C ABI (`crate::ffi`) — used by Flutter / Kotlin / Swift
//!   native hosts;
//! * the localhost HTTP + WebSocket JSON-RPC server (`crate::rpc::server`) —
//!   used by web dashboards and any language with an HTTP stack. Process-local
//!   VPN descriptor methods are reserved for the C ABI and are rejected here.
//!
//! The wire contract is intentionally tiny and format-neutral:
//!
//! * request: a JSON object `{ "method": "<name>", "params": { ... } }`;
//! * success: `{ "code": 0, "data": <value> }`;
//! * error:   `{ "code": 1, "error": "<message>" }`.
//!
//! All argument types are validated at the boundary (`Args`), so the engine's
//! interior code always sees typed, already-checked values. `nextjson` is the
//! only serialization technology involved (JSON for humans, `rustbinary` for
//! the compact binary FFI channel).

use nextjson::NsonSerialize;

use crate::common::json_map::{exact_i64, exact_u64};
use crate::runtime;
pub(crate) mod lifecycle;

pub mod controller;
mod http1;
mod paths;
mod profiles;
pub mod server;

// ---------------------------------------------------------------------------
// Argument decoding
// ---------------------------------------------------------------------------

/// Named-argument view over a `nextjson::Value` object.
struct Args<'a>(&'a nextjson::Value);

impl<'a> Args<'a> {
    fn only(&self, allowed: &[&str]) -> Result<(), String> {
        if let Some(map) = self.0.as_object()
            && let Some(key) = map.keys().find(|key| !allowed.contains(key))
        {
            return Err(format!("unknown argument {key:?}"));
        }
        Ok(())
    }

    fn get(&self, key: &str) -> Result<&'a nextjson::Value, String> {
        self.0
            .get(key)
            .ok_or_else(|| format!("missing argument '{key}'"))
    }

    fn string(&self, key: &str) -> Result<String, String> {
        self.get(key)?
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| format!("argument '{key}' must be a string"))
    }

    fn opt_string(&self, key: &str) -> Result<Option<String>, String> {
        match self.0.get(key) {
            None => Ok(None),
            Some(v) if v.is_null() => Ok(None),
            Some(v) => v
                .as_str()
                .map(str::to_string)
                .map(Some)
                .ok_or_else(|| format!("argument '{key}' must be a string")),
        }
    }

    fn u16(&self, key: &str) -> Result<u16, String> {
        exact_u64(self.get(key)?)
            .and_then(|v| u16::try_from(v).ok())
            .ok_or_else(|| format!("argument '{key}' must be an integer in u16 range"))
    }

    fn u32(&self, key: &str) -> Result<u32, String> {
        exact_u64(self.get(key)?)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| format!("argument '{key}' must be an integer in u32 range"))
    }

    fn opt_u32(&self, key: &str) -> Result<Option<u32>, String> {
        match self.0.get(key) {
            None => Ok(None),
            Some(v) if v.is_null() => Ok(None),
            Some(_) => self.u32(key).map(Some),
        }
    }

    fn u64(&self, key: &str) -> Result<u64, String> {
        exact_u64(self.get(key)?)
            .ok_or_else(|| format!("argument '{key}' must be an unsigned integer"))
    }

    fn i32(&self, key: &str) -> Result<i32, String> {
        exact_i64(self.get(key)?)
            .and_then(|v| i32::try_from(v).ok())
            .ok_or_else(|| format!("argument '{key}' must be an integer in i32 range"))
    }

    fn bool(&self, key: &str) -> Result<bool, String> {
        self.get(key)?
            .as_bool()
            .ok_or_else(|| format!("argument '{key}' must be a boolean"))
    }

    /// Decode `Vec<(server, port)>` for the batch latency API.
    fn proxies(&self, key: &str) -> Result<Vec<(String, u16)>, String> {
        let array = self
            .get(key)?
            .as_array()
            .ok_or_else(|| format!("argument '{key}' must be an array of objects"))?;
        let mut out = Vec::with_capacity(array.len());
        for item in array {
            Args(item).only(&["server", "port"])?;
            let server = item
                .get("server")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "proxy entry missing string 'server'".to_string())?
                .to_string();
            let port = item
                .get("port")
                .and_then(exact_u64)
                .and_then(|v| u16::try_from(v).ok())
                .ok_or_else(|| format!("proxy '{server}' missing 'port' in u16 range"))?;
            out.push((server, port));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Result plumbing
// ---------------------------------------------------------------------------

/// Result of a dispatch call: the encoded value or a human-readable error.
pub type HandlerResult = Result<nextjson::Value, String>;

/// Fold a typed synchronous API call into a `nextjson::Value`.
fn call<T, E>(res: Result<T, E>) -> HandlerResult
where
    T: NsonSerialize,
    E: std::fmt::Display,
{
    match res {
        Ok(value) => nextjson::to_value(&value).map_err(|e| format!("response encode failed: {e}")),
        Err(e) => Err(format!("{e}")),
    }
}

/// Encode an already-computed value.
fn value<T: NsonSerialize>(v: &T) -> HandlerResult {
    nextjson::to_value(v).map_err(|e| format!("response encode failed: {e}"))
}

fn ok_null() -> HandlerResult {
    Ok(nextjson::Value::Null)
}

/// Dispatch an HTTP or WebSocket request without access to process-local descriptors.
pub fn dispatch(method: &str, args: &nextjson::Value) -> HandlerResult {
    dispatch_with_context(method, args, false)
}

/// Dispatch a call from the in-process C ABI. Process-local descriptor methods
/// are intentionally available only through this boundary.
pub(crate) fn dispatch_trusted(method: &str, args: &nextjson::Value) -> HandlerResult {
    dispatch_with_context(method, args, true)
}

// Keep each fixed argument contract beside the route it protects. Profile
// tools validate their action-specific argument sets inside profiles.rs.
macro_rules! dispatch_named {
    ($method:expr, $args:ident, { $($name:literal $([$($field:literal),*])? => $run:expr,)* }) => {
        match $method {
            $($name => {
                $args.only(&[$($($field),*)?])?;
                $run
            })*
            _ => Err(format!("unknown method '{}'", $method)),
        }
    };
}

fn dispatch_with_context(
    method: &str,
    args: &nextjson::Value,
    trusted_process: bool,
) -> HandlerResult {
    if !trusted_process
        && (method.ends_with("_vpn_fd")
            || method == "set_protect_socket_callback_enabled"
            || method == "notify_network_change"
            || matches!(
                method,
                "enable_system_proxy"
                    | "disable_system_proxy"
                    | "is_system_proxy_enabled"
                    | "generate_mesh_key"
                    | "mesh_status"
            )
            || profiles::is_local(method))
    {
        return Err("method is available only through the in-process FFI boundary".into());
    }
    if !args.is_null() && !args.is_object() {
        return Err("arguments must be an object or null".into());
    }
    let args = Args(args);
    match method {
        #[cfg(feature = "tailscale")]
        "generate_mesh_key" => return paths::generate_mesh_key(args),
        #[cfg(feature = "tailscale")]
        "mesh_status" => return paths::mesh_status(args),
        "generate_age_key" => return profiles::generate_age_key(args),
        "age_recipient" => return profiles::age_recipient(args),
        "profile_catalog" => return profiles::catalog(args),
        "profile_module_arguments" => return profiles::module_arguments(args),
        "profile_copy" => return profiles::copy(args),
        "profile_system_proxy" => return profiles::system_proxy(args),
        "profile_tasks" => return profiles::tasks(args),
        #[cfg(feature = "tls-mitm")]
        "profile_http_module" => return profiles::http_module(args),
        _ => (),
    }
    dispatch_named!(method, args, {
        "profile_presets" => profiles::presets(),
        // ---- lifecycle ----
        "init_app" => {
            runtime::init_app();
            ok_null()
        },

        // ---- proxy control ----
        "start_proxy_from_yaml" ["yaml_config"] => {
            let yaml = args.string("yaml_config")?;
            call(lifecycle::start_proxy_from_yaml(yaml))
        },
        "start_proxy_from_toml" ["toml_config"] => call(lifecycle::start_proxy_from_toml(
            args.string("toml_config")?,
        )),
        "start_proxy_from_file" ["config_path"] => {
            let path = args.string("config_path")?;
            call(lifecycle::start_proxy_from_file(path))
        },
        "stop_proxy" => call(lifecycle::stop_proxy()),
        "is_proxy_running" => call(lifecycle::is_proxy_running()),
        "reload_config_from_yaml" ["yaml_config"] => {
            let yaml = args.string("yaml_config")?;
            call(lifecycle::reload_config_from_yaml(yaml))
        },
        "reload_config_from_toml" ["toml_config"] => call(lifecycle::reload_config_from_toml(
            args.string("toml_config")?,
        )),
        "reload_config_from_file" ["config_path"] => {
            let path = args.string("config_path")?;
            call(lifecycle::reload_config_from_file(path))
        },

        // ---- dashboard / DTOs ----
        "get_traffic_stats_dto" => call(runtime::get_traffic_stats_dto()),
        "get_connections_dto" => call(runtime::get_connections_dto()),
        "close_connection_by_id" ["id"] => {
            let id = args.string("id")?;
            call(runtime::close_connection_by_id(id))
        },
        "close_all_connections_dto" => call(runtime::close_all_connections_dto()),
        "get_proxies" => call(runtime::get_proxies()),
        "measure_speed" ["path", "tag"] => paths::measure_speed(args),
        "get_proxy_groups" => call(runtime::get_proxy_groups()),
        "select_proxy" ["group_tag", "proxy_tag"] => {
            let group = args.string("group_tag")?;
            let proxy = args.string("proxy_tag")?;
            call(runtime::select_proxy(group, proxy))
        },
        "test_proxy_latency_dto" ["tag", "test_url", "timeout_ms"] => {
            let tag = args.string("tag")?;
            let url = args.string("test_url")?;
            let timeout = args.u64("timeout_ms")?;
            call(runtime::test_proxy_latency_dto(tag, url, timeout))
        },
        "test_all_proxies_latency" ["test_url", "timeout_ms"] => {
            let url = args.string("test_url")?;
            let timeout = args.u64("timeout_ms")?;
            call(runtime::test_all_proxies_latency(url, timeout))
        },
        "get_rules" => call(runtime::get_rules()),
        "explain_route" ["domain","ip","port","network","process_name","process_path"] => paths::explain_route(args),
        "get_dns_config" => call(runtime::get_dns_config()),
        "get_dns_stats" => value(&runtime::get_dns_stats()),
        "notify_network_change" ["system_dns"] => {
            runtime::notify_network_change(args.0.get("system_dns"))?;
            ok_null()
        },
        "persist_dns_cache" => call(runtime::persist_dns_cache()),
        "set_proxy_mode" ["mode"] => {
            let mode = args.i32("mode")?;
            call(runtime::set_proxy_mode(mode))
        },
        "get_proxy_mode" => call(runtime::get_proxy_mode()),
        "enable_system_proxy" ["port"] => call(runtime::enable_system_proxy(args.u16("port")?)),
        "disable_system_proxy" => call(runtime::disable_system_proxy()),
        "is_system_proxy_enabled" => call(runtime::is_system_proxy_enabled()),

        // ---- TUN / VPN (legacy Windows entry points) ----
        "start_tun_mode" ["tun_name", "tun_address", "tun_netmask"] => {
            let name = args.string("tun_name")?;
            let address = args.string("tun_address")?;
            let netmask = args.string("tun_netmask")?;
            call(runtime::start_tun_mode(name, address, netmask))
        },
        "stop_tun_mode" => call(runtime::stop_tun_mode()),

        // ---- modern engine API ----
        "initialize_corduit" ["config_json"] => {
            let config = args.string("config_json")?;
            call(lifecycle::initialize_corduit(config))
        },
        "start_corduit" => call(lifecycle::start_corduit()),
        "stop_corduit" => call(lifecycle::stop_corduit()),
        "reload_corduit" ["config_json"] => {
            let config = args.string("config_json")?;
            call(lifecycle::reload_corduit(config))
        },
        "get_corduit_status" => call(runtime::get_corduit_status()),
        "get_traffic_stats" => call(runtime::get_traffic_stats()),
        "test_config" ["config_json"] => {
            let config = args.string("config_json")?;
            call(runtime::test_config(config))
        },
        "get_connections" => call(runtime::get_connections()),
        "close_connection" ["connection_id"] => {
            let id = args.string("connection_id")?;
            call(runtime::close_connection(id))
        },
        "clear_logs" => call(runtime::clear_logs()),
        "get_logs" ["lines"] => {
            let lines = args.opt_u32("lines")?;
            call(runtime::get_logs(lines))
        },
        "set_log_level" ["level"] => {
            let level = args.string("level")?;
            call(runtime::set_log_level(level))
        },
        "get_system_info" => call(runtime::get_system_info()),
        "get_version" => value(&runtime::get_version()),
        "get_build_info" => value(&runtime::get_build_info()),

        // ---- latency testing ----
        "test_proxy_latency" ["server", "port", "timeout_ms"] => {
            let server = args.string("server")?;
            let port = args.u16("port")?;
            let timeout = args.u32("timeout_ms")?;
            call(runtime::test_proxy_latency(server, port, timeout))
        },
        "test_outbound_latency" ["outbound_name", "timeout_ms"] => {
            let name = args.string("outbound_name")?;
            let timeout = args.u32("timeout_ms")?;
            call(runtime::test_outbound_latency(name, timeout))
        },
        "test_tcp_connectivity" ["server", "port", "timeout_ms"] => {
            let server = args.string("server")?;
            let port = args.u16("port")?;
            let timeout = args.u32("timeout_ms")?;
            call(runtime::test_tcp_connectivity(server, port, timeout))
        },
        "test_shadowsocks_latency" ["server", "port", "password", "cipher", "timeout_ms"] => {
            let server = args.string("server")?;
            let port = args.u16("port")?;
            let password = args.string("password")?;
            let cipher = args.string("cipher")?;
            let timeout = args.u32("timeout_ms")?;
            call(runtime::test_shadowsocks_latency(
                server, port, password, cipher, timeout,
            ))
        },
        "test_proxies_latency" ["proxies", "timeout_ms"] => {
            let proxies = args.proxies("proxies")?;
            let timeout = args.u32("timeout_ms")?;
            call(runtime::test_proxies_latency(proxies, timeout))
        },

        // ---- proxy group selection ----
        "select_proxy_in_group" ["group_name", "proxy_name"] => {
            let group = args.string("group_name")?;
            let proxy = args.string("proxy_name")?;
            call(runtime::select_proxy_in_group(group, proxy))
        },
        "get_selected_proxy_in_group" ["group_name"] => {
            let group = args.string("group_name")?;
            call(runtime::get_selected_proxy_in_group(group))
        },

        // ---- connection tracking ----
        "get_active_connections" => call(runtime::get_active_connections()),
        "close_active_connection" ["connection_id"] => {
            let id = args.string("connection_id")?;
            call(runtime::close_active_connection(id))
        },
        "close_all_connections" => call(runtime::close_all_connections()),
        "get_connection_stats" => call(runtime::get_connection_stats()),

        // ---- wintun / TUN status ----
        "is_wintun_available" => value(&runtime::is_wintun_available()),
        "get_wintun_dll_path" => value(&runtime::get_wintun_dll_path()),
        "ensure_wintun_dll" => call(runtime::ensure_wintun_dll()),
        "enable_tun_mode" => call(runtime::enable_tun_mode()),
        "enable_tun_mode_with_mode" ["mode"] => {
            let mode = args.string("mode")?;
            call(runtime::enable_tun_mode_with_mode(mode))
        },
        "disable_tun_mode" => call(runtime::disable_tun_mode()),
        "get_tun_status" => call(runtime::get_tun_status()),
        "set_windows_proxy_mode" ["mode"] => {
            let mode = args.string("mode")?;
            call(runtime::set_windows_proxy_mode(mode))
        },
        "get_windows_proxy_mode_str" => value(&runtime::get_windows_proxy_mode_str()),
        "get_windows_tun_stats" => call(runtime::get_windows_tun_stats()),
        "get_windows_tun_io_stats" => {
            #[cfg(windows)]
            { value(&runtime::get_windows_tun_io_stats()) }
            #[cfg(not(windows))]
            { ok_null() }
        },
        "list_uwp_loopback" => call(runtime::list_uwp_loopback()),
        "set_uwp_loopback" ["family", "exempt"] => {
            let family = args.string("family")?;
            let exempt = args.bool("exempt")?;
            call(runtime::set_uwp_loopback(&family, exempt))
        },

        // ---- Android ----
        "set_android_vpn_fd" ["fd"] => {
            let fd = args.i32("fd")?;
            runtime::set_android_vpn_fd(fd);
            ok_null()
        },
        "get_android_vpn_fd" => value(&runtime::get_android_vpn_fd()),
        "clear_android_vpn_fd" => {
            runtime::clear_android_vpn_fd();
            ok_null()
        },
        "set_android_proxy_mode" ["mode"] => {
            let mode = args.string("mode")?;
            runtime::set_android_proxy_mode(mode);
            ok_null()
        },
        "get_android_proxy_mode" => value(&runtime::get_android_proxy_mode()),
        "start_android_vpn" => call(runtime::start_android_vpn()),
        "stop_android_vpn" => call(runtime::stop_android_vpn()),

        // ---- iOS ----
        "set_ios_vpn_fd" ["fd"] => {
            let fd = args.i32("fd")?;
            runtime::set_ios_vpn_fd(fd);
            ok_null()
        },
        "get_ios_vpn_fd" => value(&runtime::get_ios_vpn_fd()),
        "clear_ios_vpn_fd" => {
            runtime::clear_ios_vpn_fd();
            ok_null()
        },

        // ---- HarmonyOS ----
        "set_ohos_vpn_fd" ["fd"] => {
            runtime::set_ohos_vpn_fd(args.i32("fd")?);
            ok_null()
        },
        "get_ohos_vpn_fd" => value(&runtime::get_ohos_vpn_fd()),
        "clear_ohos_vpn_fd" => {
            runtime::clear_ohos_vpn_fd();
            ok_null()
        },
        "start_ohos_vpn" => call(runtime::start_ohos_vpn()),
        "stop_ohos_vpn" => call(runtime::stop_ohos_vpn()),

        // ---- Host-supplied VPN descriptors ----
        "set_vpn_fd" ["fd"] => {
            let fd = args.i32("fd")?;
            runtime::set_vpn_fd(fd);
            ok_null()
        },
        "clear_vpn_fd" => {
            runtime::clear_vpn_fd();
            ok_null()
        },
        "set_protect_socket_callback_enabled" ["enabled"] => {
            let enabled = args.bool("enabled")?;
            runtime::set_protect_socket_callback_enabled(enabled);
            ok_null()
        },

        // ---- local RPC server control (web dashboards) ----
        "start_rpc_server" ["port", "token"] => {
            let port = args.u16("port")?;
            let token = args.opt_string("token")?;
            call(lifecycle::start_rpc_server(port, token))
        },
        "stop_rpc_server" => call(lifecycle::stop_rpc_server()),
        "get_rpc_server_status" => call(lifecycle::get_rpc_server_status()),

        // ---- External controller ----
        "start_external_controller" ["external_controller", "secret"] => {
            let addr = args.string("external_controller")?;
            let secret = args.opt_string("secret")?;
            call(lifecycle::start_external_controller(&addr, secret))
        },
        "stop_external_controller" => call(lifecycle::stop_external_controller()),
        "get_external_controller_status" => call(lifecycle::get_external_controller_status()),
    })
}

// ---------------------------------------------------------------------------
// Bridge metadata
// ---------------------------------------------------------------------------

/// Bridge ABI version, derived from the crate version so the wire contract
/// and the manifest can never drift. `corduit_api_version()` and the RPC
/// surface report this value; a breaking dispatch change therefore goes out
/// with a manifest version bump and nothing else to update.
pub const CORDUIT_API_VERSION: &str = env!("CARGO_PKG_VERSION");

/// In-process method inventory for native binding discovery. Web clients have
/// no access to the VPN descriptor and socket-protection methods.
pub const CORDUIT_METHODS: &[&str] = &[
    #[cfg(feature = "tailscale")]
    "generate_mesh_key",
    #[cfg(feature = "tailscale")]
    "mesh_status",
    "generate_age_key",
    "age_recipient",
    "profile_catalog",
    "profile_module_arguments",
    "profile_copy",
    "profile_system_proxy",
    "profile_tasks",
    "profile_presets",
    #[cfg(feature = "tls-mitm")]
    "profile_http_module",
    // lifecycle
    "init_app",
    // proxy control
    "start_proxy_from_yaml",
    "start_proxy_from_toml",
    "start_proxy_from_file",
    "stop_proxy",
    "is_proxy_running",
    "reload_config_from_yaml",
    "reload_config_from_toml",
    "reload_config_from_file",
    // dashboard / DTOs
    "get_traffic_stats_dto",
    "get_connections_dto",
    "close_connection_by_id",
    "close_all_connections_dto",
    "get_proxies",
    "measure_speed",
    "get_proxy_groups",
    "select_proxy",
    "test_proxy_latency_dto",
    "test_all_proxies_latency",
    "get_rules",
    "explain_route",
    "get_dns_config",
    "get_dns_stats",
    "notify_network_change",
    "persist_dns_cache",
    "set_proxy_mode",
    "get_proxy_mode",
    "enable_system_proxy",
    "disable_system_proxy",
    "is_system_proxy_enabled",
    // TUN / VPN
    "start_tun_mode",
    "stop_tun_mode",
    // modern engine API
    "initialize_corduit",
    "start_corduit",
    "stop_corduit",
    "reload_corduit",
    "get_corduit_status",
    "get_traffic_stats",
    "test_config",
    "get_connections",
    "close_connection",
    "get_logs",
    "clear_logs",
    "set_log_level",
    "get_system_info",
    "get_version",
    "get_build_info",
    // latency testing
    "test_proxy_latency",
    "test_outbound_latency",
    "test_tcp_connectivity",
    "test_shadowsocks_latency",
    "test_proxies_latency",
    // proxy group selection
    "select_proxy_in_group",
    "get_selected_proxy_in_group",
    // connection tracking
    "get_active_connections",
    "close_active_connection",
    "close_all_connections",
    "get_connection_stats",
    // wintun / TUN status
    "is_wintun_available",
    "get_wintun_dll_path",
    "ensure_wintun_dll",
    "enable_tun_mode",
    "enable_tun_mode_with_mode",
    "disable_tun_mode",
    "get_tun_status",
    "set_windows_proxy_mode",
    "get_windows_proxy_mode_str",
    "get_windows_tun_stats",
    "get_windows_tun_io_stats",
    "list_uwp_loopback",
    "set_uwp_loopback",
    // android
    "set_android_vpn_fd",
    "get_android_vpn_fd",
    "clear_android_vpn_fd",
    "set_android_proxy_mode",
    "get_android_proxy_mode",
    "start_android_vpn",
    "stop_android_vpn",
    "set_ios_vpn_fd",
    "get_ios_vpn_fd",
    "clear_ios_vpn_fd",
    "set_ohos_vpn_fd",
    "get_ohos_vpn_fd",
    "clear_ohos_vpn_fd",
    "start_ohos_vpn",
    "stop_ohos_vpn",
    "set_vpn_fd",
    "clear_vpn_fd",
    "set_protect_socket_callback_enabled",
    // local RPC server control
    "start_rpc_server",
    "stop_rpc_server",
    "get_rpc_server_status",
    "start_external_controller",
    "stop_external_controller",
    "get_external_controller_status",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_rejects_unknown_method() {
        let value = nextjson::Value::Null;
        let result = dispatch("no_such_method", &value);
        assert!(result.is_err());
    }

    #[test]
    fn args_parse_named_arguments() {
        let value: nextjson::Value = nextjson::from_str(
            r#"{"tag":"proxy-1","test_url":"http://example.com","timeout_ms":1000}"#,
        )
        .unwrap();
        let args = Args(&value);
        assert_eq!(args.string("tag").unwrap(), "proxy-1");
        assert_eq!(args.u64("timeout_ms").unwrap(), 1000);
        assert!(args.string("missing").is_err());
        assert!(args.u16("tag").is_err());
    }

    #[test]
    fn integer_arguments_reject_fractions_without_changing_integral_values() {
        let values = nextjson::json!({"n":443.75,"signed":-1.25,"port":65535.0,"proxies":[{"server":"a.test","port":80.5}]});
        let args = Args(&values);
        assert!(args.u16("n").is_err());
        assert!(args.u32("n").is_err());
        assert!(args.opt_u32("n").is_err());
        assert!(args.u64("n").is_err());
        assert!(args.i32("signed").is_err());
        assert!(args.proxies("proxies").is_err());
        assert_eq!(args.u16("port").unwrap(), 65535);
    }

    #[test]
    fn args_parse_proxies_array() {
        let value: nextjson::Value = nextjson::from_str(
            r#"{"proxies":[{"server":"a.com","port":443},{"server":"b.com","port":80}]}"#,
        )
        .unwrap();
        let args = Args(&value);
        let proxies = args.proxies("proxies").unwrap();
        assert_eq!(proxies, vec![("a.com".into(), 443), ("b.com".into(), 80)]);
    }

    #[test]
    fn json_roundtrip_of_dto() {
        let dto = crate::TrafficStatsDto::new();
        let json = nextjson::to_string(&dto).expect("encode");
        let back: crate::TrafficStatsDto = nextjson::from_str(&json).expect("decode");
        assert_eq!(back.upload, dto.upload);
    }

    #[test]
    fn binary_roundtrip_via_rustbinary() {
        let value: nextjson::Value = nextjson::from_str(r#"{"mode":1}"#).unwrap();
        let encoded = rustbinary::serialize(&value).expect("binary encode");
        let decoded: nextjson::Value = rustbinary::deserialize(&encoded).expect("binary decode");
        assert_eq!(decoded.get("mode").and_then(|v| v.as_i64()), Some(1));
    }

    #[test]
    fn api_version_is_semver_like() {
        assert!(
            CORDUIT_API_VERSION.split('.').count() >= 2,
            "expected semver-ish string"
        );
    }
}
