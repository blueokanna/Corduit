# Profile import, WebAssembly and WebDAV

[简体中文](Profile-Workflows.zh-CN.md) · [Integration guide](Home.en.md)

These interfaces describe the 0.4.9 source tree. `std` includes profile transforms and WebDAV. Loading a document, accepting its policy and opening listeners are separate operations. Keep the last working profile until all three succeed.

## Import and activation

Proxy subscriptions, WebDAV transfers and the default WASM transform reject endpoint references to local certificate files, private key files, Tailscale state and inbound tailnet services. This check precedes credential parsing. Local VPN profiles can read certificate and key files during validation, before the engine creates an outbound. Use inline PEM for supported tunnel credentials and keep TLS listeners that require local files in the host configuration. Review provider paths, DNS persistence, listeners and routes separately before activation. Inline credentials travel with the document.

`Config::import_json`, `import_yaml`, `import_toml`, `import_binary` and `import_file` return `ImportedConfig`. Keep the entire value when a document declares providers. `Corduit::from_profile` builds an instance and `reload_profile` replaces its configuration. Reading only `.config` drops the provider declarations. The document limit is 16 MiB. Validation checks references and local configuration. It cannot prove that a proxy accepts the credentials or that a remote provider is reachable.

ArcadiaPlus accepts a Clash document, plain share links separated by newlines and Base64 lists. Supported link schemes are `ss`, `vmess`, `vless`, `trojan`, `socks5`, `hy2` and `hysteria2`. Link options cover a subset of the corresponding outbound configurations. Unsupported entries invalidate the replacement. A converted list has a manual `Proxy` group and a final `MATCH,Proxy` rule. A single node URL is local input and never goes through HTTP. Only HTTP(S) subscriptions support scheduled refresh.

On HarmonyOS the app reads the temporary document grant immediately and closes its descriptor. It stores the content locally. The original URI may expire. A picker cancellation makes no changes. Check HTTP status, certificate verification, content size and UTF-8 decoding separately. A successful HTTP response containing an HTML login page is still an invalid profile.

ArcadiaPlus checks process regular expressions and WASM routing conditions against the linked engine before saving an import. The check uses a separate rule table without proxy credentials. The 0.4.8 build accepts the original integer predicates. Process regular expressions, general WASM predicates and the local profile transformation menu require the newer integration. The menu creates a local copy and leaves the source subscription unchanged.

## Build the local policy

Run from the Corduit repository root with the standard Cargo target directory.

```sh
rustup target add wasm32-unknown-unknown
cargo build --locked --manifest-path scripts/profile-policy/Cargo.toml --target wasm32-unknown-unknown --release
cargo build --locked --manifest-path scripts/profile-policy/Cargo.toml --target wasm32-unknown-unknown --release --example route
RUST_MIN_STACK=16777216 cargo test --locked --all-features --test profile_policy -- --ignored --test-threads=1
```

In PowerShell, set `$env:RUST_MIN_STACK = '16777216'` before running the test command.

The artifact is `scripts/profile-policy/target/wasm32-unknown-unknown/release/corduit_profile_policy.wasm`. Build it from reviewed source before running the ignored tests. They load it through the production ABI and check groups, chains, DNS policy, providers and the final route. The default runtime test verifies all 512 endpoints and their order. A separate `TrustedProfileScript` test checks the module's own limit of 10,000 endpoints and rejection of 10,001. The default execution budget can stop a large transform earlier. To verify local rule files, set `CORDUIT_POLICY_MRS_DIR` to the directory containing `geoip/` and `geosite/`. Tests never fetch rules from the network.

The [policy file](../scripts/profile-policy/policy.json) is part of the compiled module. Rebuild after changes. The module reads the `proxies` list and builds a new profile with a loopback listener. It normalizes labels, drops informational entries, rejects conflicting normalized names, and only creates populated regional, cost and residential groups. Identical duplicates collapse into one entry. `custom-proxies` adds local nodes. `exclude-groups` takes category names. Treat a module containing private node credentials as a secret.

`dialer-proxy` references are resolved after label normalization. The public exit name points to a static relay. Cycles, missing hops and chains longer than eight nodes fail. Corduit checks the transport allowed at each hop. An eligible exit that explicitly enables UoT also carries UDP over the generated chain. [Relay transport rules](Transports.md#failover-and-ordered-chains)

| Policy option | Effect |
| --- | --- |
| `region-flags`, `regional-auto`, `regional-smart` | Prefix recognized flags and select which regional subgroups to generate. |
| `remote-rules` | Generate MRS declarations from `appshubcc/bett-rules` via jsDelivr. When disabled, only the local rules in `profile` remain. Review the source and cache paths before activation. |
| `minimal`, `include-all-in-services` | Omit regional and service groups in minimal mode, or include individual nodes in the generated service selectors. |
| `block-foreign-quic` | With remote rules enabled, add a UDP port 443 rejection rule using the CN domain and IP sets. Other protocols using UDP 443 are affected too. |
| `import-node-dns` | Off by default. Expands subscription hosts and grouped DNS selectors only for retained server names. Local endpoint hosts and DNS selectors take precedence. Literal upstreams can retain a qualified TLS identity. |

This Rust policy adapts the reference script to Corduit. It adds Fake-IP exclusions for domain providers present in the generated profile. Imported endpoint DNS uses domain patterns. The engine also accepts `rule-set:` and `geosite:` in both nameserver policy maps. [Reference script](https://github.com/AIsouler/MyClash/blob/main/Script/concordScript.js)

Imported DNS uses the reference script's label semantics. `+.example` includes the apex and descendants. `.example` includes descendants. Each `*` in `node.*.example` or `*.edge.test` replaces one label. The module emits only exact names for retained nodes and preserves the operator's existing Corduit endpoint matches.

## WebAssembly interfaces

| Property | Profile transformation | Routing condition |
| --- | --- | --- |
| Invocation | Explicit host call before activation | `WASM,<hex>,<outbound>` or `SCRIPT,<name>,<outbound>` |
| Input | UTF-8 JSON | 14 `i32` values or UTF-8 JSON up to 64 KiB |
| Result | Validated profile JSON | `matches` or `matches_json` returns `i32`, zero for a miss |
| Default budget | 4 MiB module, 64 MiB linear memory, 100,000,000 fuel plus 4,096 per input JSON byte, capped at 600,000,000 | 64 modules totaling 4 MiB across the main table and all subrules, 4 MiB per instance, 250,000 shared fuel per decision |
| Failure | `ScriptError`, no activation | Invalid modules prevent installation. A runtime trap rejects the connection, including inside `NOT` |

`ProfileScript::compile` accepts a self-contained Wasm binary. Each `apply` or `apply_json` creates a fresh store. The host parses JSON or YAML, calls `alloc(len: i32) -> i32`, writes the input into exported `memory`, then calls `transform(ptr: i32, len: i32) -> i64`. The upper 32 bits are the unsigned result offset and the lower 32 are the byte count. The result may overlap the input. Empty output, out-of-bounds access, invalid UTF-8 and invalid profiles fail. `apply` returns `ImportedConfig`. `apply_json` preserves the validated document's field names for profile editors.

Corduit's [wasm32 interpreter](../src/engine/wasm_vm.rs) validates code before execution and uses an explicit call stack. It supports scalar integers and floats, structured control flow, direct and indirect calls, mutable globals, one linear memory and bulk memory operations. It runs without a JIT. WASI, SIMD, threads, `externref` and memory64 are unsupported. Unknown instructions fail validation.

One `funcref` table supports active, passive and declarative element segments, `ref.null`, `ref.func`, `ref.is_null`, typed `select` and table operations including `table.init`, `elem.drop`, `table.copy`, `table.fill` and `table.grow`. Each instance owns its table and segment state. A null or mismatched indirect call traps. Host imports accept only scalar values.

`apply_with_limits(source, memory_bytes, fuel)` can lower the default limits. Initialization, calls, growth and bulk copies consume fuel. Routing predicates share one budget, including short integer predicates. Their forward-only code reserves its compiled length before execution. Fuel measures work within this interpreter and can change between versions.

Use `ProfileScript::apply_trusted` only for reviewed code controlled by the operator. The callback receives `engine::script::Linker` and `Store`. `Linker::define` binds a typed function with caller-owned state, a temporary memory borrow and scalar bit patterns. `Store::set_limits` can bound memory, table elements and fuel. Without it, the default execution and module byte limits are disabled. Decoder limits and profile validation still apply. Use a worker process with OS resource limits if you need to terminate runaway code. A subscription cannot opt into this path.

For repeated trusted transforms, call `engine::script::TrustedProfileScript::compile(&bytes)` once. Share the result across workers and call `apply` or `apply_metered` with the source, host state and a configuration callback each time. The host grants imports and sets any limits separately for each call. Guest memory, globals and tables start fresh.

`apply_metered` and `apply_trusted_metered` return the validated profile and a `ScriptUsage` record. Fuel includes instance setup, the start function, `alloc` and `transform`. Linear memory reports the guest's final byte length. These counters exclude host memory, host calls and profile validation.

Add `--nocapture` to the policy test command to display the fuel and memory measurements. The 0.4.9 interpreter produced the following results on Windows x64 using synthetic SOCKS5 nodes and policy SHA-256 `c0ed6370ffad212e5479b4f1693e27bb417c286910044def1bedee69256529f0`. [Test source](../tests/profile_policy.rs)

| Nodes | Execution | Input JSON bytes | Output JSON bytes | Fuel | Guest memory bytes |
| ---: | --- | ---: | ---: | ---: | ---: |
| 512 | Default | 38,193 | 163,779 | 30,888,500 | 2,621,440 |
| 10,000 | Trusted | 767,793 | 3,023,787 | 667,382,429 | 25,493,504 |

The larger fixture exceeds the default 600,000,000 fuel ceiling. Node counts alone cannot predict whether a different subscription fits. Keep downloaded modules on the bounded path.

`matches` receives protocol number (TCP 6, UDP 17), destination port, source port, listener port, destination family, source family, four destination words and four source words. Families are 4 and 6. Each address uses network byte order. IPv4 occupies the first word. Missing values are zero. Predicate evaluation never requests DNS. Short integer-only modules can use a statically bounded evaluator. Other predicates run in a fresh interpreter instance with no imports.

Define reusable predicates in `wasm-scripts` as a map of case-sensitive names to hexadecimal binaries. Each definition counts once, even when referenced by multiple rules. Unused definitions are validated. Each inline `WASM` counts separately. A valid `matches` export takes precedence.

The [Rust example](../scripts/profile-policy/examples/route.rs) reads JSON with NextJson. It matches GET or HEAD under `https://example.org/assets/` from a `Demo/` user agent. After building the example, the following command prints the hexadecimal value for `wasm-scripts.asset`. Quote it in YAML and reference it with `SCRIPT,asset,DIRECT`.

```sh
python -c "from pathlib import Path; print(Path('scripts/profile-policy/target/wasm32-unknown-unknown/release/examples/route.wasm').read_bytes().hex())"
```

For text input, export `memory`, `alloc(i32) -> i32` and `matches_json(i32, i32) -> i32`. The engine allocates and writes one JSON object, then passes the offset and byte count. Each input byte costs one fuel unit. Oversized documents reject the route. Version 1 includes `version`, `network`, `mode`, `domain`, `dst_ip`, `src_ip`, `dst_port`, `src_port`, `inbound_name`, `inbound_type`, `inbound_user`, `inbound_port`, `process_name`, `process_path`, `rematch_name`, `uid`, `dscp`, `method`, `url` and `user_agent`. Missing fields are `null`. Review predicates before use because URLs can include sensitive query parameters.

## WebDAV concurrency

`WebDavProfile::new` takes the URL of a single file. The Rust client allows anonymous HTTP only for a literal loopback address. Use HTTPS for remote requests and all credentials. Pass `.basic(user, password)` or `.bearer(token)` separately. Redirects are returned as errors. The default timeout is 30 seconds.

| Operation | Condition | Result |
| --- | --- | --- |
| `fetch(None)` | GET | Parsed document and optional strong revision |
| `fetch(Some(&rev))` | `If-None-Match` | `None` on HTTP 304 |
| `store(&profile, None)` | `If-None-Match: *` | Create only, canonical native JSON |
| `store(&profile, Some(&rev))` | `If-Match` | Update only the version that supplied the revision |

A revision is scoped to one resource. Missing, weak or ambiguous ETags cannot authorize an overwrite. On 412 fetch again, compare the changes and resolve the conflict before retrying. A successful PUT can omit the new revision. A server must honor conditional requests for this protection to work.

ArcadiaPlus backs up the stored source document using its own HTTPS client so that a Clash file remains editable. It prompts before replacement and saves imports as new local copies. Credentials live only in the dialog. Backups can contain cleartext node passwords, access keys and provider URLs. TLS protects transit. Restrict access to the remote file and its backups.

## Authorized TLS inspection

Use `mitm` with `tls-mitm` enabled. Configure exact `allowed-hosts` and a loopback listener. A non-loopback bind requires both the host list and `general.authentication`. Provide a PEM pair (`ca-cert`, `ca-key`), persistent files (`ca-cert-file`, `ca-key-file`) or neither for an ephemeral CA. Protect the key directory. Install only the public CA certificate on authorized test clients. Remove it when testing ends.

The client signs in to the proxy with CONNECT. The proxy checks any TLS SNI, the inner `Host` and the absolute request authority against the tunnel. Upstream verification uses its own trust roots plus `upstream-ca-cert` if specified. The issuing CA does not confer origin trust. The relay handles HTTP/1.1, validates message framing, regenerates chunk lengths and limits each body to 4 GiB. Protocol upgrades, HTTP/2 and HTTP/3 inspection are outside this path. Certificate pinning can cause the client to reject interception.

### HTTP policies

The Rust host obtains `engine.proxy_manager().inbound_manager().mitm_scripts()` and calls `install(tag, host, port, wasm)` with reviewed module bytes. The key includes the exact inbound tag, normalized DNS name or unbracketed IP, and origin port. The listener still enforces its own host list. Bindings belong to one engine and survive profile reloads. Call `remove(tag, host, port)` before reusing a tag for a different purpose. A failed compilation leaves the previous binding intact. The request and its final response share a module revision, even if it changes during the exchange.

The [HTTP policy interface](../src/engine/inbound/mitm/policy.rs) uses the same `memory`, `alloc` and `transform` exports as the profile ABI. The request runs before dialing. The response runs before delivery of the final headers. While a policy is active, the proxy suppresses upstream informational responses and handles `100-continue` locally. Each invocation receives a new JSON object with `phase` (`request` or `response`), `method`, `host`, `port`, `path`, `user_agent`, `content_type` and `status`. Status is zero for requests. User agent is empty for responses. The path excludes the query string. The guest receives no cookies, authorization fields or bodies. Paths and user agents can still be sensitive.

| Action | Output fields and behavior |
| --- | --- |
| `forward` | Optional `path` replaces the request path and preserves the original query. It must start with a single slash and contain visible ASCII without a query, fragment or backslash. Optional `headers` maps a lowercase field name to a printable ASCII value of at most 4,096 bytes or `null` for removal. |
| `respond` | Required numeric `status` and UTF-8 string `body`. Allowed codes are 200, 400, 403, 404, 410, 429, 451, 500, 502 and 503. The proxy returns plain text with `no-store`, suppresses the body for HEAD and closes the connection. |

Request header changes are limited to `user-agent`, `accept`, `accept-language`, `dnt` and `sec-gpc`. Response changes cover `cache-control`, `referrer-policy`, `x-robots-tag` and `server`. The guest cannot change the method, authority, credentials or framing. An unchanged message uses `{"action":"forward"}`. A local response uses a document such as `{"action":"respond","status":403,"body":"Blocked"}`.

Each invocation has 16 MiB of linear memory and 10 million fuel. The module limit is 4 MiB and the result limit is 64 KiB. Up to four invocations run concurrently per engine. Traps, invalid decisions and exhausted capacity return HTTP 502. The proxy never buffers an entire upstream body for a script.
