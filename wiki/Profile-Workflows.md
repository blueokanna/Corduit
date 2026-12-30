# Profile import, WebAssembly and WebDAV

[简体中文](Profile-Workflows.zh-CN.md) · [Integration guide](Home.en.md)

The `std` feature includes profile transforms and WebDAV. The host validates imported policy and controls when it takes effect. [Rule files, chains, and policy trees](Paths-and-Mesh.md)

## Import and activation

```mermaid
flowchart LR
    Source["Local file or subscription"] --> Import["Import and validate"]
    Import -->|Accepted| Review["Review routes, listeners, and providers"]
    Review -->|Approved| Apply["Start or reload the engine"]
    Import -->|Rejected| Error["Report field or policy errors"]
    Apply -->|Activated| Save["Save the active profile"]
```

Keep the last working profile until the replacement activates. The host can apply a metered WASM transform before validating the replacement.

Proxy subscriptions, WebDAV transfers and the default WASM transform reject endpoint references to local certificate files, private key files, Tailscale state and inbound tailnet services. This check precedes credential parsing. Local VPN profiles can read certificate and key files during validation, before the engine creates an outbound. Use inline PEM for supported tunnel credentials and keep TLS listeners that require local files in the host configuration. Review provider paths, DNS persistence, listeners and routes separately before activation. Inline credentials travel with the document.

`Config::import_json`, `import_yaml`, `import_toml`, `import_binary` and `import_file` return `ImportedConfig`. Keep the entire value when a document declares providers. `Corduit::from_profile` builds an instance and `reload_profile` replaces its configuration. Reading only `.config` drops the provider declarations. The document limit is 16 MiB. Validation checks references and local configuration. It cannot prove that a proxy accepts the credentials or that a remote provider is reachable.

ArcadiaPlus accepts Clash documents, newline-separated share links and Base64 lists. Common schemes include `ss`, `vmess`, `vless`, `trojan`, `socks5`, `anytls`, `hy2`, `hysteria2` and `tuic`. TUIC v5 uses a UUID and password. The engine supports NewReno congestion control. A converted list has a manual `Proxy` group and a final `MATCH,Proxy` rule. A single node URL is local input and never goes through HTTP. Only HTTP(S) subscriptions support scheduled refresh.

On first import, ArcadiaPlus reports the position and affected field of an invalid VLESS node. If the remaining nodes and routes pass validation, you can confirm a partial import. Import stops if removing a node would empty a group, shorten a relay chain, break a rule reference or change the default proxy to a direct connection. Refreshes validate the full subscription and keep the previous profile on failure. Corduit's standalone importer and proxy providers always validate the entire input.

Copy the full subscription URL from the provider dashboard. If it returns a sign-in page, check that the address is complete and the token is current. Treat both subscription URLs and share links as credentials.

### Custom nodes

In ArcadiaPlus, open **Profiles → + → Custom nodes**. Choose a protocol and enter the endpoint, credentials and transport, or paste a Clash node, a YAML list, a JSON array or one share link per line. Both `socks://` and `socks5://` accept plain user information, Base64 credentials and a Base64 authority.

Choose an exit from the new profile’s `Proxy` selector. Use **Edit** to change its name or node definitions and **Delete** to remove the local profile. Refreshing a provider replaces only its own document.

### OpenVPN clients

Open an `.ovpn` or `.conf` file, paste the client document, or import an HTTP(S) URL that returns the profile. Each `remote` becomes a selectable node in declaration order. A port or protocol on a remote overrides the global setting. The defaults are UDP and port 1194.

| Setting | Supported values |
| --- | --- |
| Tunnel | `client` or `tls-client`, TUN, UDP or client TCP, AES-128-GCM and AES-256-GCM |
| Authentication | Two lines inside `<auth-user-pass>`, a matching `<cert>` and `<key>`, or both |
| Server certificate | The engine verifies the server name. An inline `<ca>` replaces the system roots. |
| Control channel | One inline `<tls-auth>` or `<tls-crypt>` key. Only `tls-auth` accepts `key-direction`. |

For a bare `auth-user-pass`, ArcadiaPlus shows the destination servers before asking for credentials and saves them with the local profile. Manual refresh can prompt again. A background refresh that needs a login keeps the previous revision. Corduit’s offline importer requires self-contained credentials. Scripts, plugins, file references, compression and unsupported certificate constraints fail import. The client applies its own routing policy and DNS settings.

### Share links and client fingerprints

`client-fingerprint: ios` in Clash and `fp=ios` in a link select an iOS-compatible TLS 1.3 parameter set. The engine advertises only negotiable versions and verifies the certificate or REALITY server identity. This option requires an engine build that recognizes `ios`.

`Config::import_portable_text` and proxy providers accept one share link per line, as plain text, standard Base64 or URL-safe Base64. A standalone list of common share links gets a `Proxy` selector and `MATCH,Proxy`. A provider loads only the nodes. Clash profiles keep their groups and rules.

VLESS REALITY Vision uses `security=reality`, `flow=xtls-rprx-vision` and raw TCP (`type=tcp` or `type=raw`). Supply the public key in `pbk` and an even number of hex digits (0 to 16) in `sid`. Quote short IDs in Clash `reality-opts` to preserve leading zeroes, for example `short-id: '0012'`. Corduit treats `spx` as metadata and closes the connection if authentication fails.

VLESS links require an explicit `security` value. Plain TCP, WebSocket and HTTPUpgrade accept `security=none`, which leaves the transport without TLS protection. gRPC, HTTP/2 and XHTTP require TLS or REALITY. The `mode=multi` option selects the gRPC request mode. XBoard also emits this default on transports such as TCP, where it has no effect. If both `sni` and `servername` are present, they must identify the same host. A Clash node with `network: ws` and `ws-opts.v2ray-http-upgrade: true` uses HTTPUpgrade.

The importer accepts the boolean `reality-opts.support-x25519mlkem768` capability flag. Corduit uses X25519 and verifies the REALITY server proof. It does not offer hybrid X25519MLKEM768 key exchange.

Primary TCP DNS, DoT, DoH, DoQ and DoH3 resolvers can use a declared proxy group. Clash accepts `tcp://[2001:db8::53]:5353#Exit`, `tls://1.1.1.1#Exit` or `https://1.1.1.1/dns-query#Exit`. Native profiles use `#proxy=Exit` with an optional TLS identity before the selector, as in `quic://192.0.2.53#resolver.example#proxy=Exit`. Endpoints require IP literals. The importer maps common Google and Cloudflare DoH aliases to their IPs.

Select the same group on up to 16 primary endpoints and configure separate `proxy-server-nameserver` entries for node addresses. The resolver retries endpoints in order. Keep plaintext TCP separate from encrypted transports. DoQ and DoH3 require `quic` and an outbound that supports UDP. Each QUIC connection uses one node and UDP association. This mode rejects `fallback`, local DNSSEC validation and `respect-rules: true` without explicit group selection. Failed tunnels never trigger a direct retry. `nameserver-policy` retains independent per-domain upstreams, can group declared providers as `rule-set:ads,trackers` and can use `rcode://success` to return an empty answer locally.

Each resolver and listener has a separate volatile cache keyed by endpoint, selected node and network generation. Automatic TCP groups and Relay choose a route on each dial and bypass this cache. It holds up to `min(cache_size, 1024)` positive A or AAAA sets of at most eight records each. DoH and DoH3 subtract `Age`, cap the lifetime at `max-age` and return zero TTL for `no-store`. Proxied answers never enter snapshots or serve stale queries.

Classical provider entries support `no-resolve` on `IP-CIDR` and `IP-ASN`. For ASN rules, put `ASN.mmdb`, `GeoLite2-ASN.mmdb` or `GeoIP2-ASN.mmdb` next to the executable or set `CORDUIT_ASN_DB` to the file path. A country database alone cannot activate these rules.

On HarmonyOS the app reads the temporary document grant immediately and closes its descriptor. It stores the content locally. The original URI may expire. A picker cancellation makes no changes. Check HTTP status, certificate verification, content size and UTF-8 decoding separately. A successful HTTP response containing an HTML login page is still an invalid profile.

ArcadiaPlus checks process regular expressions and WASM routing conditions against the linked engine before saving an import. The check uses a separate rule table without proxy credentials. The 0.4.8 build accepts the original integer predicates. Process regular expressions, general WASM predicates and the local profile transformation menu require the newer integration. The menu creates a local copy and leaves the source subscription unchanged.

## Modules, rules and local copies

HarmonyOS, iOS and Android hosts can call these synchronous methods through `corduit_call` or `corduit_call_binary` on a worker thread. Remote RPC rejects them. Read temporary document URIs while the picker grant is active and supply the UTF-8 contents in `text`.

| Method | Contract |
| --- | --- |
| `profile_presets` | Pass `{}` for `catalogs`, `dns` pairs of name and DoT address, `rules` triples of name, HTTPS URL and behavior, and `applications` triples of name, domain suffixes and process names. |
| `profile_catalog` | Select one input with `url`, `text` or `file`. Results include the resource kind, name, description, URL and tags. Listing deduplicates URLs without downloading individual resources. |
| `profile_module_arguments` | Supply one of `text`, `file` or `url` to list up to 128 module inputs in source order. This call neither installs a module nor runs a script. |
| `profile_copy` | Supply JSON or YAML configuration text in `source`. The result contains native profile text `json`, an import `report` and optional WASM `usage`. The call leaves files and the running engine unchanged. |
| `profile_system_proxy` | Merge `prepend`, `base` and `append` exception lists, optionally checking a single `host`. Returns ordered `entries` and a boolean `bypass` or `null` if no host was supplied. |
| `profile_http_module` | With `tls-mitm`, preview or install static actions, bind a reviewed HTTP module, or remove a binding for an exact origin. |
| `profile_tasks` | Bind task declarations and reviewed WASM, calculate a cron deadline, run a task or read a panel. |

`https://son.zhiaon.top/` and `https://son.zhiaon.top/rules` select the module and rule set indexes. `https://0x0021.github.io/ClashModule/` reads `SNAPSHOT.lists`, `SNAPSHOT.qx.modules` and `EXTRA_MODS` from the page without running JavaScript. The separate `qingr.json` URL selects the shorter index. When direct access is restricted, the host can supply the response body from its own HTTPS client. Built-in downloads require verified HTTPS and HTTP 200 without redirects. Each document is limited to 16 MiB.

For `profile_copy`, choose at most one of `text`, local `file` and `url`. The latter accepts HTTPS, `surge:///install-module?url=…` and `loon://import?plugin=…`. Percent-encode nested URLs. Supply a JSON/YAML array, a `rules` or `payload` list, or one rule per line. TOML accepts one nonempty `rules` or `payload` array, including arrays of tables. For example, `rules = ["DOMAIN,example.org,DIRECT"]` preserves the same order as the YAML form. `target` provides the outbound for bare domains, `+.` suffixes, IP addresses, CIDRs and conditions without an action. Explicit actions take priority.

Local rule files select JSON, YAML, TOML, CSV, NDJSON, JSON5 or HJSON by extension. Set `rule_format` for pasted text, a direct HTTPS URL or to override the extension. A parse error in the selected format rejects the entire document. See [website and application routing](Paths-and-Mesh.md) for the supported columns, limits and application presets.

```toml
[[rules]]
match = "DOMAIN-SUFFIX,example.org"
action = "reject"

[[rules]]
match = "IP-CIDR,192.0.2.0/24"
action = "direct"
no-resolve = true
```

If an imported policy name is missing, `"outbound_map": {"PROXY": "pool"}` explicitly maps it to an existing outbound named `pool`. Names are case sensitive. All mappings must be used, with a maximum of 128 entries. The importer rejects chains, unknown destinations and attempts to override existing names or built-in actions. Sub-rule table names and existing routes are unchanged. `report.mapped_rules` counts affected top-level routes. The Rust API is `ProfileEdits::apply_with_outbound_map`.

Surge and Loon imports handle `[Rule]`, `[Host]`, HTTPS `RULE-SET` and `DOMAIN-SET`. The importer also accepts `[filter_local]` and a single Quantumult X `filter_remote` or `rewrite_remote` installation link. Unsupported sections, actions and unresolved arguments fail strict import. `routes_only: true` extracts compatible routes. Review the one-based `skipped_sections`, `skipped_rules` and `adapted_rules` lines. An empty extraction fails.

For a Quantumult X bundle, pass the `quantumult-x:///add-resource?remote-resource=…` link to `profile_catalog` as `url` or `text`. A UTF-8 `file` or `text` can also contain the decoded JSON object or standalone `[filter_remote]` and `[rewrite_remote]` sections. Preview works offline. Direct downloads require a single resource.

Set `qx_options: true` to retain resource options. Pass the complete selected row as `qx_resource` to `profile_copy` with the matching `url` or a downloaded `text` or `file`. Disabled rows fail import. When `require_devices` is populated, the host supplies a matching `qx_device` for local checks only. `force_policy` replaces all actions in a flat filter, including direct and reject. It conflicts with `target` and `outbound_map`. The host schedules refreshes using `update_interval` in seconds. The default is 86,400 and a negative value disables automatic updates.

The catalog lists `filter_remote` rules first, followed by `rewrite_remote` rewrites, preserving order within each array. The combined limit is 1,024 rows before deduplication. An optional `, tag=` supplies the display name (up to 1,024 UTF-8 bytes). Otherwise the host name is displayed. A conflicting kind or tag for the same URL, a nested wrapper, an unsupported option or an invalid row rejects the entire bundle. The outer link is percent-decoded once, preserving `+` and escapes in the inner URL.

In `HOST`, `DOMAIN` and their suffix forms, `*` and `?` stay within one DNS label. `DOMAIN-SUFFIX,cas.*.example.org,REJECT` matches `cdn.cas.a.example.org.` and excludes `cas.a.b.example.org`. One trailing DNS root dot is allowed. Explicit `HOST-WILDCARD` and `DOMAIN-WILDCARD` match the entire hostname and can span labels.

ArcadiaPlus saves single-policy `classical` conditions as a `qx-filter` provider. Each provider requires exactly one top-level `RULE-SET` with the same policy. Mixed policies, device restrictions, negative intervals, `USER-AGENT` and `GEOIP` require confirmation for a one-time copy in source order. Refresh checks the actions, modifiers and local policy. A normalized file omits the original actions, so an expired validation version requires a fresh download. See the [snapshot replay](Verification.md#module-imports-and-http-actions).

`REJECT-DROP` and `REJECT-NO-DROP` use the `REJECT` outbound with `reject_drop` set to `true` and `false` respectively. Omitting the field enables automatic feedback limits. A silent rejection withholds the application response. An explicit reply bypasses the per-destination limit. TUN still limits SYN resets and ICMP errors. `REJECT-TINYGIF` is a separate URL action for visible HTTP requests.

In `[Host]`, use `api.example.org = 192.0.2.1, 2001:db8::1` for static answers or `*.example.org = server:https://dns.example.net/dns-query` for a resolver policy. The wildcard requires at least one subdomain label. Static lists accept up to 128 IP literals and keep the first occurrence of each address. `report.hosts` counts static entries and `report.dns_policies` counts source policies before grouping.

A module can set up to 256 resolver policies in at most 128 groups of 16 endpoints each. Use an IP literal for UDP or a `tcp://`, `tls://`, `https://`, `h3://` (DoH3) or `quic://` (DoQ) URL. TCP alone provides no encryption. An exact IP mapping for the resolver in the same module supplies its bootstrap addresses while preserving the TLS identity, port and path. Review these addresses before activation.

Simple policies export `*.example.org` as `*.*.example.org` for RecurseX. The importer uses numbered `host-glob:` selectors for embedded wildcards such as `stun?.example.org`, batches over 128 policies and cases where a broader policy must win over a later child. A second batch appends to the existing numbered list. The first match wins, even when several selectors share an upstream group. Duplicate selectors and static mappings that would override an earlier resolver policy fail import.

For [enhanced-mode DNS](https://manual.nssurge.com/dns/local-dns-mapping.md), pass `module: true` to `profile_copy`. `server:system`, `server:syslib` and `[dns]` entries such as `server=/lan.example/system` require the host to select `system_dns`. `report.system_dns_lines` lists the affected lines. Missing or unused selections and `force-syslib` fail import.

- `"system_dns":"physical"` or `ProfileEdits::parse_module_with_physical_dns` stores `system://physical` in the copy. Use the in-process `notify_network_change` method to publish addresses. A split group with no current address fails without retrying the default group.
- An array or `ProfileEdits::parse_module_with_system_dns` stores 1–16 distinct unicast addresses with optional UDP ports (default 53). Rebuild this copy after a network change. Both modes require the host to exclude tunnel resolvers and local listeners.

Quantumult X `[dns]` adds the physical DNS servers to ordinary `server` defaults. `no-system` requires a default server and conflicts with system selectors. `doh-server` and `doq-server` take precedence over ordinary defaults. Multiple encrypted defaults run concurrently. `no-ipv6` suppresses AAAA address lookups while retaining IPv6 transport.

`alias=/entry.example/target.example` adds an exact `dns.aliases` mapping. The target uses its own DNS policy. Proxy connections and TLS keep the original name. Alias sources cannot overlap static pins or resolver policies. The listener preserves the question and returns the CNAME chain. In Fake-IP mode TUN answers aliases with real addresses and records the original name. `report.dns_aliases` counts imported mappings.

`[General] use-local-host-item-for-proxy = true` applies to all enabled static `dns.hosts` entries in the copy, including existing ones. Review the combined table before activation. Routing still sees the original domain. Only the final destination sent through a proxy changes. For multiple addresses, each TCP dial picks one at random. A UDP association retains the choice per name and port for up to 256 recent destinations. `server:` assignments and `proxy-server-hosts` cannot replace payload destinations. The default is off.

`encrypted-dns-follow-outbound-mode = true` routes connections to the primary and policy resolvers by the current outbound mode. In rule mode, match the resolver's name, IP, port or `PROTOCOL` (`DNS` for TCP, `DOT`, `DOH`, and with `quic`, `DOH3` and `DOQ`). Ordinary UDP resolvers stay direct. A named upstream needs a static address or an independent bootstrap resolver. A rejected route fails the query. Setting the option to `false` disables rule-based DNS routing. `report.use_local_host_item_for_proxy` and `report.encrypted_dns_follow_outbound_mode` show the explicit values. An absent declaration yields `null`.

`[General] encrypted-dns-server` sets the primary list. `dns-server` supplies literal UDP servers for bootstrap and for ordinary queries when the primary list uses UDP. Named endpoints use static `[Host]` mappings first. Corduit fails a recursive proxy hostname lookup instead of using Surge's implicit direct retry. Configure `proxy-server-nameserver` or a static node address to break the cycle.

Keep plain UDP, plain TCP and encrypted servers in separate groups. Routing supports up to 16 endpoints per group and 1,024 in total. Local DNSSEC validation, a fallback list and an explicit primary `#proxy=` group conflict with this mode. Review the existing DNS policies in the copy before enabling it.

On a cache miss, the group queries endpoints in parallel. The first validated `NOERROR` or `NXDOMAIN` ends the race. A `SERVFAIL` or `REFUSED` leaves other queries running. If all endpoints finish unsuccessfully before the deadline, a wire client receives the first valid error response, or `SERVFAIL` if none arrived. Each endpoint divides its remaining time among its remaining IP addresses. Blocked operations retain their share of the resolver's 32 exchange slots until they exit. Clearing the engine cache replaces its bootstrap resolver and leaves independent listener caches intact.

When a specific resolver precedes a broader wildcard, the exact name keeps its own resolver and cache. `[General]` accepts positive `always-real-ip` lists with `%APPEND%` or `%INSERT%`. The copy uses `host-glob:` entries in `fake-ip-filter` and counts additions in `report.real_ip_hosts`. Matching covers the entire name. `*` can cross dots and `?` matches one non-dot character. These entries bypass Fake-IP allocation without changing the upstream policy.

DNS patterns accept service labels such as `_msdcs`. These labels cannot authorize HTTP inspection or system proxy exceptions.

With `module: true`, additive [Surge `skip-proxy`](https://manual.nssurge.com/profile/general.md) lists appear in `report.system_proxy`. Pass its `prepend` and `append` arrays to `profile_system_proxy` along with the host's existing `base` list. The first matching entry decides, and a leading `-` keeps the request on the system proxy. The combined list accepts up to 256 host patterns, IP literals, CIDRs and the selectors `<ip-address>`, `<ipv4-address>`, `<ipv6-address>` and `<simple-hostname>`. Pass the original hostname or bare IP without a port. The check never resolves a name. Rust hosts can reuse `SystemProxyEdits::compile` and `SystemProxyExceptions::bypass`.

The host applies these settings to system proxy capture. A bypassed request can still enter the tunnel and follow proxy rules. The copy leaves TUN routes and outbounds unchanged. Review exceptions before applying them, especially on devices without tunnel capture.

```json
{
  "source": "rules: ['MATCH,DIRECT']",
  "text": "[Rule]\nDOMAIN-SUFFIX,ads.example,REJECT",
  "dns": "Quad9",
  "rule_presets": [{"name": "private", "target": "DIRECT"}]
}
```

With `wasm_base64`, the default metered policy transforms `source` before the merge. Imported rules and then selected presets precede the original rules. `dns` replaces the default upstream list while preserving policies and listeners. `rule_presets` accepts names from both catalogs. Entries from `applications` such as `airlane` expand offline. Entries from `rules` reference MetaCubeX MRS files on jsDelivr, fetched on activation. Review precedence, providers and skipped lines before saving. Keep returned credentials out of logs. Rust hosts can use `Config::import_portable_text`, `ProfileEdits` and `engine::resources` directly.

`pre-matching` rejections run before ordinary rules. On the TUN path an eligible rule can reject a DNS question before Fake-IP allocation or a TCP SYN before the connection is established. Missing ports stay undecided during DNS handling. `extended-matching` can check an observed hostname or the visible URL of an HTTP request inside a tunnel. The original dial target stays unchanged. TLS SNI alone provides no path. A missing protocol observation cannot satisfy a negated protocol test on that transport.

### Reviewing HTTP actions

Set `module: true` on `profile_copy` to compile a mixed document, optionally passing string overrides for declared `#!arguments` in `arguments`. Omit `routes_only` and `target`. The separate `http` result contains the reviewed text, host restrictions, action count, script identifiers and body requirements. Creating a copy never installs a listener, issues a certificate or downloads code.

To build an input form, pass the same `text` to `profile_module_arguments` and `profile_copy`. This keeps the reviewed document stable across both calls. Rust callers can use `engine::http_module::module_arguments`. Each entry gives the exact `name`, one-based `line`, `kind`, `required`, `has_default` and `choices`. Omit an override to retain a default, including an empty string. Free-text defaults stay in the source. Treat names and options as untrusted display text. Never fill credentials from a matching field name alone.

Surge declarations use `text`. A referenced name without a default is required. Loon exposes `input`, `switch` and `select`, with the default select option first in `choices`. Undeclared task inputs use `cron`, `interval` or `argument` and point to the first matching task field. A successful lookup does not establish that all actions or script capabilities will pass import.

Preview and expansion share the same limits of 128 fields, 128 bytes per name and 4,096 bytes per value. Both check source defaults even when the host supplies overrides. Ordinary full-line comments do not create inputs or receive substitutions. Undeclared tasks may reference at most 1,024 slots. All uses of one name must have the same type.

Loon `[Argument]` accepts `switch`, `input` and `select`. Pass overrides by name in `arguments`. A placeholder must fill the entire HTTP script `argument` or an item in a positional list such as `argument="[{kk},{jg}]"`. The compiler accepts up to 128 declarations, 64 choices per declaration and 4,096 bytes per expanded argument. Unknown, repeated or unused declarations and mixed Surge and Loon declarations fail import. In Loon `[Rewrite]`, `mock-response-body` creates a local response for a request rule with no explicit phase.

An empty or comment-only `[General]` section needs no option. To retain the host's global settings, set `skip_general: true`. The importer records each `[General]` heading in `report.skipped_sections` and validates all other sections. For `twitter-3`, this omits `always-raw-tcp-hosts` and `tcp-fast-open`. The source profile still needs an outbound named `國際互聯`.

An empty jq program fails strict import. With `module: true`, `skip_empty_jq: true` can omit up to 32 literal `''` programs with valid URL patterns. Review their one-based line numbers in `report.skipped_rules`. Whitespace inside the quotes, malformed patterns and unsupported expressions still fail. Rust callers can pass `ModuleImportOptions` to `ProfileEdits::parse_module_with_options`.

Quantumult X request header rules with a missing closing capture and a `$Accept-Encoding:` replacement fail strict import. Set `repair_qx_encoding: true` to repair this specific spelling on up to 32 lines in the module copy. Review the one-based source lines in `report.repaired_encoding_lines` and the complete field replacements in `http.text`. The URL pattern stays unchanged. The option never repairs other fields or response headers.

For individual corrections, pass `syntax_repairs` with `module: true` to `profile_copy`. For example, `{"syntax_repairs":{"7":"qx-script-https"}}` selects line 7 in the original document. Use 1–32 decimal line numbers without leading zeros. Each correction must match the section and the declaration after argument expansion. A mismatch, an unused entry or a failed validation rejects the entire copy. Check `report.repaired_syntax_lines` in source order and review `http.text` or `report.tasks.text` before binding. Rust hosts use `ProfileEdits::parse_module_with_repairs` and `ModuleRepair`.

| Value | Effect on the selected declaration |
| --- | --- |
| `qx-script-https` | Changes `hhttps://` to `https://` in a QX request or response script identifier. |
| `qx-redirect` | Restores `url 302 $1$3` in a three-capture numeric query rule ending in `-302$1$3`. The host list stays unchanged. |
| `cron-argument-quote` | Closes a final quoted `argument` containing query pairs on a named cron job. |
| `jq-prune-object-values` | Rewrites the malformed `namesToRemove` and `removeParentIfNameMatches` filter. This explicitly selects a behavior. Drop child objects whose `name` matches one of 1–8 listed strings, then recurse into surviving objects. Keep the root and leave arrays intact. |

HTTP scripts can disable an optional ability with `ability=""`. For the Sub-Store archive that declares this argument, pass `arguments: {ability: ""}`. WASM replacements have no network imports. Any nonempty `ability`, including `http-client-policy`, fails import.

For static rules call `profile_http_module` with one of `text`, `file` or `url`, an exact `host` and optional `port` (default 443). `action: preview` is the default. `extract: true` reports compatible lines in `accepted` and lists skipped rules and sections. Supported actions include same-origin URL rewrites and redirects, selected header edits, rejection responses and Map Local text, base64 or tiny GIF data. A header rule without a direction applies to the request. Use `action: install` with the listener `tag` and the reviewed text to install the result. Use `action: remove` with `tag`, `host` and `port` to retire that binding.

For mixed HTTP actions use `action: bind`, `tag`, `hosts` (exact names), `port` and the returned `http.text` as `text`. Map each selected identifier to a reviewed Base64 program in `wasm` or to a supplied identifier in `wasm_aliases`. The engine does not execute remote JavaScript. `allow_body: true` is required for scripts requesting a body. A binding replaces the prior policy for each selected origin only after all scopes and replacements pass validation. A failed install leaves the previous policy active.

Use `script_arguments` on `bind` or `HttpModule::with_script_argument()` to override every declaration with the same exact script URL in this binding. Values are strings of up to 4,096 bytes without control characters. The exported `http.text` stays unchanged. Rebinding from that text without overrides restores its defaults. Identical WASM programs compile once per installation. Each entry in `wasm` counts toward the code limit. Aliases have independent parameters and every invocation gets a fresh instance.

`bind` and `remove` default to `scheme: https` and port 443. The first matching entry in a [Surge `[MITM]` list](https://manual.nssurge.com/http/mitm.md) decides whether the host is eligible. Place exceptions before a broader match. A bare name applies to 443, a port suffix selects one port and `:0` matches every port. In a standalone Quantumult X list, exclusions take precedence and bare names match any port. Each binding still requires an exact host and a single nonzero port.

An exclusion-only document can contain `hostname = %INSERT% -*.example.org` and exact `hostname-disabled` entries with `%INSERT%` or `%APPEND%`. The manifest sets `http.tunnel_only` and lists disabled entries in `http.disabled_hosts`. Review `http.text`, then supply it as `text` to `profile_http_module` with `action: tunnel`, the `mitm` listener `tag`, exact `hosts` and one `port`. Each origin must match an exclusion or a disabled entry. Installation replaces the selected HTTPS bindings. New CONNECT requests still pass authentication, `allowed-hosts` and routing. The client negotiates TLS with the origin. `remove` retires the binding for future connections. The Rust API is `MitmScripts::install_tunnel`.

For cleartext inspection, import `[General] force-http-engine-hosts` with `%APPEND%` or `%INSERT%`. The ordered `http.force_http_hosts` entries expose `pattern`, `port` and `exclude`. The first match decides. Bare names use port 80. Specify `scheme: http` for both `bind` and `remove`. The Rust methods are `install_cleartext_module` and `remove_cleartext`.

| Listener | Cleartext processing with `tls-mitm` |
| --- | --- |
| `mitm` | Send an absolute `http://` target. Each request must authenticate and match a binding. Only this listener accepts HTTPS inspection and `action: tunnel`. |
| `http`, `mixed` | HTTP/1.1, HTTP/2 prior knowledge and h2c upgrades authenticate each request. An unbound origin follows ordinary routing. CONNECT authenticates at tunnel setup. |
| `socks5`, `mixed` | SOCKS5 authenticates at setup. The destination and HTTP `Host` must agree for an inspected tunnel. A TUN flow through the internal SOCKS bridge retains its original destination IP, source, DSCP and process identity. |

Bindings are specific to the listener tag, scheme, exact host and port. Non-loopback inspection requires `general.authentication` and `allowed-hosts`. On ordinary listeners the host list limits inspection. Reloading the profile rechecks the scope. A request and its response share one policy revision. New requests can use a replacement.

For eligible CONNECT and SOCKS5 tunnels the engine examines up to 16 KiB over at most 150 ms. Only a complete HTTP request head with an origin-form target enters the cleartext handler. Other traffic continues through the tunnel unless the internal TUN bridge has a separate [TLS inspection binding](#authorized-tls-inspection). HTTP/1.1 CONNECT requires a matching `Host` and rejects `Content-Length` and `Transfer-Encoding`. The ordinary HTTP/1 proxy closes after forwarding an origin HEAD response to preserve its representation length without buffering a body.

Standalone Quantumult X documents can mix `host`, `host-suffix`, `host-keyword`, `host-wildcard` and IP filters with `hostname` and URL rules. Space-separated `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD` and `IP-CIDR` lines accept `DIRECT` and `REJECT`. The copy keeps the routes in order and returns the HTTP rules separately. Host patterns support `*` and `?`. An exact hostname may include a port. Exclusions take precedence. The listener must authorize each exact origin independently. A matching URL expression cannot extend the module's declared scope.

Whole-field `request-header` and `response-header` replacements must preserve the permitted field name. Some anchored expressions can exclude literal prefixes or substrings at a fixed path offset. HTTP scripts may explicitly disable debugging with `debug=0` or `debug=false`. Standalone usage notes can precede the first directive between separate `/*` and `*/` lines.

Response body inspection requests `Accept-Encoding: identity` by default. A `bind` rule can replace an existing request field with a list of `gzip`, `deflate` and `br` when the final URL requires response decoding. HEAD, requests with `Range` and scripts that can pass through oversized responses still use `identity`. Without body inspection, the client keeps its original negotiation unless a rule explicitly selects `identity`. Static `install` accepts only `identity`. Duplicate codings, wildcards and quality parameters are unsupported.

URL rewrites preserve the origin. Local 302 and 307 replies also default to the same origin. To authorize other destinations for GET and HEAD requests without an upload, pass `redirect_origins` to `action: bind` or call `HttpModule::with_redirect_origins`. Supply up to 64 distinct canonical origins such as `https://search.example.org` or `https://search.example.org:8443`. Omit the default port and trailing slash. Each expanded URL must match an approved origin exactly before the path. A denied redirect returns 502. The proxy returns `Location` to the client and never follows it. Review captured query data carefully, especially before approving a plaintext `http://` destination. Binding permissions stay out of exported module text.

For app searches, review `http.app_searches` and authorize each template through `allow_app_searches` on `bind` or `HttpModule::with_app_searches`. The supported identifiers are `openapp.jdmobile` for JD product search and `taobao` for Taobao search. Only HTTPS GET requests without an upload qualify. The capture must cover the whole search term in the first `q` field, with a `jd+` or `tb+` prefix or a `+jd` or `+tb` suffix. The proxy decodes once, rejects control characters and nested escapes, then encodes the term for the fixed app URL. The client decides whether to open the app. Rebinding without the list removes authorization.

URL predicates also accept a fixed-width positive lookbehind immediately before `$`, and selected terminal negative lookaheads where each alternative starts with `.*`. The latter check the suffix after the last possible end of the prefix. For instance, `/search\?(?!.*apps=)` excludes a query containing `apps=`, while `/search\?.*(?!.*apps=)` can consume the entire query first. These checks cannot supply rewrite captures.

For [Quantumult X echo actions](https://github.com/crossutility/Quantumult-X/blob/4da01f5ba55ff52693e4eeb7b192e3ca1f67c545/sample.conf), bind a reviewed WASM replacement to the HTTPS script identifier. `script-echo-response` takes request headers only. `script-analyze-echo-response` requires `allow_body: true` and waits for a bounded UTF-8 body. Both require a local `respond` decision. A guest error or a `forward` decision returns 502 without contacting the origin. An oversized declared upload for analysis receives 413 before `100 Continue`.

Quantumult X `jsonjq-request-body` and `jsonjq-response-body` share a restricted parser with Surge `http-request-jq` and `http-response-jq`. Single-quoted pipelines support literal assignments, `del`, `delpaths`, selected conditional updates and nested array filters such as `.groups[].rows |= map(select(.type!=42))`. Predicates include scalar equality, `and`, `or`, `has`, `IN`, string `contains` and bounded `test` patterns. Unsupported expressions fail during import. No shell or jq executable is invoked.

Each expression allows 16 KiB of source and 64 edits. A module allows 2,048 edits and 32 JSON regexes. Adjacent actions with identical URL patterns and direction share a single parse and retain their source order and manifest count. Up to four matching batches run per direction, each with a budget of 262,144 operations. Decoded bodies and output are each limited to 1 MiB. Invalid JSON, duplicate keys, a type error or an exceeded execution budget returns HTTP 502.

Grouped conditions short-circuit in source order. A selection can test a field's type before reading it, as in `select((.name | type == "string") and (.name | contains("news")))`. `any` stops at the first match and charges for each visited child. Optional access on an incompatible value emits no result. A missing object key yields `null`. Conditional updates accept up to eight `if`/`elif` branches. An omitted `else` preserves the input. Each literal assignment or object merge in a loop consumes budget on every copy.

The parser accepts optional keys inside a deletion list and selections such as `select(.target?.kind? // "" | tostring | contains("paid") | not)`. Empty output, `null` and `false` select the fallback. In this form only, the archived `?//` spelling is read as `? //`. Use the spaced form with jq, which assigns a different meaning to `?//`.

`del(.. | select(.marker?))` tests each parent before its children. A matching root becomes `null`. Only a missing marker, `false` or `null` keeps the object. Inside `map`, a second `select` runs only on rows accepted by the first. `all(.items[]?.kind; . != "ad")` stops at the first counterexample and accepts an empty iterator.

After a literal array enters a pipeline, `index(.)` searches for that array itself. Use `as $name` to retain a field from the preceding row. An array argument matches a contiguous subsequence. Subscripts must be integral. A negative index counts from the end and an out-of-range index yields `null`.

The restricted `walk` visits children before their parent. An object guard may remove the object, delete a field, clear a matching field or remove a named field from objects in a list. A sequence of up to eight guarded steps can change checked booleans, clear checked arrays or remove the object. Each step sees previous changes. A filter that removes the root fails the exchange.

The JSON subset also handles same-name object projections, filtering keys with `with_entries(select(.key | test(...)))`, optional traversal, and `as $name` inside one selection for scalar comparisons or `index` against a literal list. An indexed condition may select a literal assignment to an object field. `fromjson | .field = false | tojson` can change a boolean inside an encoded JSON string.

`map(select(.items[].kind != "ad"))` emits the parent once per matching child. Every extra copy is charged against the execution budget before allocation. One restricted `def` form filters a tree with `map`. It discards matching parents before descending into a single named child collection. Both calls must use the same function and child name. Other recursive functions and general jq programs fail import.

Object constants in a program accept identifier keys and a trailing object comma. JSON operations require valid JSON message bodies. `startswith` tests a string prefix. `to_entries | map(select(...)) | from_entries` can filter by key or a value field while preserving keys. The supported `reduce` form checks and writes the same path for up to eight constant path/value pairs.

Map Local `data-type=text` returns UTF-8 text. A `Content-Type` of `application/json` leaves the bytes unchanged even when the source contains incomplete JSON. Review the actual body before binding a module. For compact text with unescaped inner quotes, the importer requires unambiguous field boundaries and never adds missing braces.

Some API fixtures label JSON as `text/html`. Map Local accepts this type only for an inline JSON array or object without a literal `<` byte. It adds a sandboxed content security policy. HTML templates and file bindings with this type fail import.

For an HTTPS Map Local file, use mixed import. `data-type=file` is the default. `http.files` lists each URL once with the first rule's `update_interval` in seconds, defaulting to 86,400. A negative value disables refresh. The host controls the cache and refresh schedule. Import never opens a path or downloads a dependency.

After reviewing a URL, the host can supply the bytes directly or call `profile_http_module` with `action: fetch` and that `url` for a Base64 string. Pass `files` to `bind` as a map from every listed URL to its Base64 content. Limits are 64 URLs, 1 MiB per file and 8 MiB total. Repeated rules share one copy. Refresh by binding a new complete snapshot. Missing data, extra keys or invalid bodies leave the previous binding active.

### Tasks and panels

With `module: true`, `profile_copy` separates non-HTTP `[Script]` entries and `[Panel]` into `report.tasks`. Review the arguments before binding. They may contain credentials. The host controls wakeups, clock changes, events, networking and the optional `context` object. The engine neither polls for events nor downloads code from `script-path`.

For exports without `#!arguments`, pass string values in `arguments` for a whole cron field such as `cronexp={when}`, its bracketed argument list such as `argument="[{user},{password}]"`, or a panel's `update-interval={{{seconds}}}`. Supply every referenced value. These substitutions leave URLs, patterns and rules untouched. List values cannot contain delimiters, quotes, backslashes, control characters or surrounding whitespace. Protect the expanded manifest as sensitive data.

The `#!PROFILE-VERSION-REQUIRED` prefix is supported for `generic` scripts with a minimum profile version from 1 through 10. The job retains this number in `profile_version_required`. Other versions and guarded script types fail strict import.

| `profile_tasks` action | Inputs and result |
| --- | --- |
| `bind` | Pass `tag`, `report.tasks.text` as `text` and a `wasm` map of each distinct script path to Base64 bytes. A static panel needs no code. Successful replacement starts a new cache. A failed bind leaves the old one active. |
| `next` | Pass `tag`, cron job `name`, `unix_seconds` and the signed local UTC `offset_minutes` (−840 to 840). The result is the next Unix timestamp or `null`. Recalculate after a time zone or daylight saving change. |
| `run` | Pass `tag`, `name`, `trigger` and optional `context`. For `cron`, supply both clock fields. An execution returns `output` and metering `usage`. An ineligible or repeated cron tick returns `null`. |
| `remove` | Pass `tag`. The result indicates whether the binding existed. |
| `interfaces` | Return traffic counters, current rates and peaks as a panel context. Omit `counters` to sample the OS or provide a map such as `{"wlan0":{"in":1024,"out":512}}` with cumulative byte counts. |
| `measure` | Request one measurement with a `kind` and `timeout_ms` from 1 to 30,000. The host passes the result to `run` as `context`. |

`interfaces` and `measure` require an explicit local call without a binding tag. A module cannot start them. The sampler keeps OS and host data separate and coalesces intervals shorter than 250 ms. Supply counters through the host where platform permissions limit access.

Each engine runs one measurement at a time. The requests in one measurement share a deadline. A timed-out blocking DNS lookup keeps the slot until the worker exits. HTTPS requests verify the peer and do not follow redirects. `flush: true` replaces volatile dial caches for general, direct and proxy lookups, including fallback and dynamic policies. A busy cache leaves all roles unchanged. Persistent plans and hosts-only configurations reject a flush. Listener caches are independent.

| Measurement | Inputs and scope |
| --- | --- |
| `dns` | Pass `host` and a boolean `flush`. Setting it to `true` clears the engine's volatile DNS cache before resolving. The resolver has its own I/O timeouts. |
| `subscription` | Pass an HTTPS `url` and `offset_minutes`. The client reads one `Subscription-Userinfo` header from a successful HEAD request. Protect URLs that contain access tokens. |
| `speed` | Pass `mib` from 1 to 4 and `offset_minutes`. This downloads the requested number of MiB from Cloudflare and measures a separate 204 request. |
| `connectivity` | Probe the five fixed sites in [measure.rs](../src/engine/module_tasks/measure.rs) in parallel. An HTTP error response can still provide a latency sample. |
| `warp` | Pass `proxy` as a loopback HTTP proxy address with a port. The two Cloudflare trace requests use CONNECT through that proxy. One address family may fail. Both failing returns an error. There is no direct fallback. |

Use `manual` for an explicit invocation or pass the declared event name (`network-changed`, `notification`, `engine-started` or `profile-reloaded`). Five-field cron accepts a wakeup within the matching minute. Six-field cron checks seconds. A failed run leaves the slot available for retry.

For panels use the panel name. `auto-interval` reuses the cached result until the positive interval expires. A nonpositive interval disables automatic execution. `button` requests a refresh and `cached` reads the last validated or initial fields. Cache hits return `usage: null`. A script may return up to 1,024 bytes of private string `state` for the next invocation. Failure leaves the previous output and state intact.

The host schedules wakeups and reviews replacements using `wake_system` and `script_update_interval`. The declared `timeout` in seconds is host metadata. WASM runs synchronously with a fuel limit. Network measurements have a separate `timeout_ms`.

Build the six renderers together with `cargo build --locked --manifest-path scripts/traffic-panel/Cargo.toml --target wasm32-unknown-unknown --release --jobs 1`. Encode `scripts/traffic-panel/target/wasm32-unknown-unknown/release/corduit_traffic_panel.wasm` as Base64. Bind it to the exact supported script path in the task manifest. The guest dispatches on `script_path` and receives the original panel fields in `input.initial`.

| Panel | Fields in `run.context` |
| --- | --- |
| Traffic | `interface` maps up to 64 names to cumulative `in` and `out` bytes and rates in bytes per second in `inCurrentSpeed`, `outCurrentSpeed`, `inMaxSpeed` and `outMaxSpeed`. |
| DNS | `latency_ms`, `flushed`. A button refresh requires `flushed: true`. Add a `servers` array of up to 32 names unless `server=false`. |
| Subscription | `subscription_userinfo`, `unix_seconds`, `offset_minutes`. |
| Download | `bytes`, `elapsed_ms`, `latency_ms`, `unix_seconds`, `offset_minutes`. |
| Connectivity | `latency_ms` maps `Baidu`, `Bilibili`, `Github`, `Google` and `Youtube` to milliseconds. |
| WARP | Each available `ipv4` or `ipv6` trace contains `ip`, `loc`, `colo` and `warp`. Optional `account` includes `account_type`. For `free` and `limited`, supply total `premium_data` and remaining `quota` in bytes. |

Each engine holds up to 32 bindings, 8 MiB of task WASM and four concurrent execution slots. Each task manifest allows 32 scripts and 32 panels in 256 KiB. The local API accepts up to 4 MiB per WASM replacement. Each invocation has 16 MiB of linear memory, 10 million fuel and 64 KiB each for JSON input and output. The [panel WASM](../scripts/traffic-panel/src/lib.rs) selects the renderer by script path for traffic, DNS, subscription usage, connectivity, download speed or WARP status. The WARP renderer takes optional account metadata from the host. It needs no registration token or private key.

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
| `block-foreign-quic` | With remote rules enabled, reject recognized QUIC traffic on any port when both CN domain and IP sets miss. Unclassified UDP continues to subsequent rules. |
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

`TrustedProfileScript::apply_json` checks portable endpoints and returns the original validated JSON so an editor can keep Clash field names. The desktop example `profile_worker --reviewed-stdio-v1` accepts one reviewed module without host imports. Write two little-endian `u32` byte counts, the WASM bytes, then the UTF-8 source to stdin. Each field is limited to 16 MiB. Keep the pipe open while reading stdout and waiting for a successful exit. Closing stdin cancels the worker. These pipes avoid storing private profiles in arguments or temporary files. The worker has no configured instruction or linear-memory budget, so a script can still exhaust system resources.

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

The client opens a tunnel with CONNECT. The proxy checks TLS SNI when present, the inner `Host` or `:authority` and any absolute request target against the tunnel. Upstream verification uses its own trust roots plus `upstream-ca-cert` if specified. The issuing CA does not confer origin trust. HTTP/1.1 streaming validates framing, regenerates chunk lengths and limits each body to 4 GiB. Protocol upgrades and HTTP/3 inspection are unsupported. Certificate pinning can cause the client to reject interception.

Some Quantumult X origins have embedded underscores in the first label, such as `api_dq.example.test`. The exact name must appear in the QX `hostname` list, the `mitm` listener's `allowed-hosts` and the HTTPS binding. A matching SNI is required. Wildcards cannot grant this exception. It does not apply to cleartext, TUN inspection, opaque tunnels or DNS service labels. Client certificate validation still depends on the platform's support for such names.

#### HTTP/2 negotiation

Surge `[MITM]` accepts `h2 = true` for a positive host list. When `h2` is absent, a reviewed HTTPS binding can enable it with `allow_h2: true` or `HttpModule::with_http2()`. The host override lasts for that binding and leaves the exported text unchanged. Explicit `h2 = false` prevents the override. A conflicting `allow_h2: false` or the combination of HTTP/2 and `allow_state` fails the bind.

The client and origin negotiate ALPN independently. Each HTTP/2 stream must use HTTPS and the approved host and port. Removing the binding denies later streams with 403. An exchange already in progress keeps its policy through the response.

Corduit buffers complete messages. Each inspected HTTP/2 connection admits up to 128 streams sharing a 64 MiB body budget. Up to four exchanges run concurrently per connection, with 128 workers across the process. Resetting a stream cancels its queued or active work. Each origin request opens a fresh verified connection using HTTP/2 or HTTP/1.1. Corduit never retries a sent POST on another protocol. HTTP/2 responses can carry `grpc-status`, `grpc-message` and `grpc-status-details-bin` trailers. Bidirectional streaming RPCs are unsupported.

An inspected HTTP/2 upload may end with one `Content-Digest` trailer of up to 256 bytes. Use `sha-256`, `sha-512` or both in an [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530) dictionary without parameters. Each digest must match the received body before decoding. An invalid digest or a matching request body transform returns HTTP 400 before dialing the origin. Other trailer names, repeated fields and a digest in both the headers and trailers reset the stream. The digest stays in a trailing header block over HTTP/2 and follows the final chunk over HTTP/1.1.

For an inspected HTTP/2 client, Corduit also verifies `Content-Digest` trailers from HTTP/2 and chunked HTTP/1.1 origins. The same length and algorithm limits apply. Corduit checks the encoded bytes before decompression. An invalid or duplicate trailer, or a digest in both the response headers and trailers, returns HTTP 502. Unchanged bodies retain the verified trailer. Body processing removes it. A regular `Content-Digest` header alone does not trigger trailer verification.

#### TUN connections

To apply a reviewed Surge module with [`tcp-connection = true`](https://manual.nssurge.com/book/understanding-surge/cn/) to an internal TUN flow, set `tun-mitm` on the `socks5` or `mixed` bridge to the tag of a `mitm` listener in the same profile. Bind the exact HTTPS host and port on that listener. Both `allowed-hosts` lists apply. The module cannot choose the bridge or the signing CA.

Only a registered in-process flow with a complete ClientHello, matching SNI and compatible `http/1.1` or `h2` ALPN can enter inspection. A domain supplied by the bridge must agree with SNI. External SOCKS connections and ineligible flows keep their original TLS session. The route retains the TUN source, DSCP and process information. Literal destination IPs stay pinned for dialing. Each request checks the current binding, including on an existing TLS connection.

### HTTP policies

The Rust host obtains `engine.proxy_manager().inbound_manager().mitm_scripts()` and calls `install(tag, host, port, wasm)` with reviewed module bytes. The key includes the exact inbound tag, normalized DNS name or unbracketed IP, and origin port. The listener still enforces its own host list. Bindings belong to one engine and survive profile reloads. Call `remove(tag, host, port)` before reusing a tag for a different purpose. A failed compilation leaves the previous binding intact. The request and its final response share a module revision, even if it changes during the exchange.

The [HTTP policy interface](../src/engine/inbound/mitm/policy.rs) uses the same `memory`, `alloc` and `transform` exports as the profile ABI. The request runs before dialing. The response runs before delivery of the final headers. While a policy is active, the proxy suppresses upstream informational responses and handles `100-continue` locally. Each invocation receives a new JSON object with `phase` (`request` or `response`), `method`, `host`, `port`, `path`, `user_agent`, `content_type` and `status`. Status is zero for requests. User agent is empty for responses. Module scripts also receive `script_path`, `has_query` and any declared `argument`. The path excludes the query string. Cookie and authorization headers stay private to the proxy. Paths, user agents and script arguments may contain sensitive data.

| Action | Output fields and behavior |
| --- | --- |
| `forward` | Optional `path` replaces the request path and preserves the original query. It must start with a single slash and contain visible ASCII without a query, fragment or backslash. Optional `headers` maps a lowercase field name to a printable ASCII value of at most 4,096 bytes or `null` for removal. |
| `respond` | Required numeric `status` and UTF-8 string `body`. Allowed codes are 200, 400, 403, 404, 410, 429, 451, 500, 502 and 503. The default is plain text. The only optional `content_type` is `application/json`, which requires a valid JSON body. Responses use `no-store` and `nosniff`. HEAD omits the body. |
| `redirect` | Requires `response_redirect: true` in the input metadata. The sole additional output field is `location`, an absolute HTTPS URL with a path and up to 8,192 visible ASCII bytes. The host checks the exact origin before issuing an empty 302 with `no-store` and `Referrer-Policy: no-referrer`. |

Request header changes are limited to `user-agent`, `accept`, `accept-language`, `dnt` and `sec-gpc`. Response changes cover `cache-control`, `referrer-policy`, `x-robots-tag` and `server`. The guest cannot change the method, authority, credentials or framing. An unchanged message uses `{"action":"forward"}`. A local response uses a document such as `{"action":"respond","status":403,"body":"Blocked"}`.

Each invocation has 16 MiB of linear memory and 10 million fuel. The module limit is 4 MiB and the result limit for header-only policies is 64 KiB. Up to four invocations run concurrently per engine. Traps, invalid decisions and exhausted execution capacity return HTTP 502.

The standalone `install` API streams bodies. The `bind` path buffers matching transforms and caps both encoded and decoded input at 1 MiB. Each message can use one coding from identity, gzip, zlib-wrapped deflate and Brotli (`br`). Brotli and deflate require a complete stream with no trailing bytes. Text substitutions require UTF-8. With `requires-body=true`, a script receives `body` or, for `binary-body-mode=true`, `body_base64`. It may return the same field with `forward`. The engine regenerates framing and clears stale validators after transformation.

For [Surge scripts](https://manual.nssurge.com/scripting/overview.md), the first matching declaration in each direction wins before buffering starts. With `requires-body=1`, a positive `max-size` can lower the byte limit. Zero and `-1` retain the engine cap. With `requires-body=0`, a nonnegative `max-size` is accepted but grants no body access and imposes no upload limit. Oversized uploads to body scripts receive 413. An oversized response skips the selected script without trying a later one. When only that script needs the body, the original encoding and validators survive and header rules still run. Other required body edits remain subject to the cap. Quantumult X scripts can run in sequence.

### Response filters

For authorized UTF-8 responses, a module may also export `transform_http_text_v1(ptr: i32, metadata_len: i32, body_len: i32) -> i64`. One `alloc` call reserves space for the JSON metadata followed immediately by the unescaped body. The metadata omits `body`. The return value packs the pointer and length as for `transform`. A JSON decision alone preserves the body. To replace it, return a `forward` decision followed by a NUL byte and the raw UTF-8 replacement, which may be empty. A second body in the decision is invalid.

Responses with `binary-body-mode=true` can use `transform_http_binary_v1` with the same signature. The raw bytes follow the metadata, which omits `body_base64`. A single byte `00` retains the original body. Byte `01` introduces a replacement of zero or more bytes. Any other output format or a replacement exceeding the declared limit is invalid. This export can only edit the body. Requests and modules without a matching export use the JSON interface.

Build the [Rust filters](../scripts/response-filter/src/lib.rs) with `cargo build --locked --manifest-path scripts/response-filter/Cargo.toml --target wasm32-unknown-unknown --release`. Use `profile_copy` with `module: true`, review the returned HTTP instructions and bind `http.text` on the `mitm` listener with `allow_body: true`. Set `wasm[script_path]` to the Base64 encoding of `scripts/response-filter/target/wasm32-unknown-unknown/release/corduit_response_filter.wasm`. Use the exact identifier in `http.scripts`. This guest handles the following HTTPS responses on port 443.

| Archived module | Script identifier | Response handling |
| --- | --- | --- |
| `amappure` | `https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Amap/AmapPure.v7.js` | Home events on `ai.amap.com`, taxi cards, profile ordering, map overlays and notifications on `m5.amap.com` and `m5-zb.amap.com`. |
| `xiaohongshu-adblock` | `https://github.com/fmz200/wool_scripts/raw/main/Scripts/xiaohongshu/xiaohongshu.js` | Search, launch, widgets, feeds, comment and media responses on `edith`, `rec` and `www` under `xiaohongshu.com`. The filter uses the default 2160 image setting and retains only HTTPS media locations. |
| `xiaocanpure` | `https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xiaocan/XiaocanPure.v13.js` | Selected `gw.xiaocantech.com/rpc` placements, theme, experiments, popups and marketing fields. The `kk` and `jg` arguments control home icons and their order. The declaration caps the body at 512 KiB. |
| `xiaocanpure` | `https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xiaocan/XiaocanPure.v14.js` | Adds the `ks` switch. By default the filter removes group 480 in `ExperimentService.CheckUserInGroup` and the group of experiment 182 in `ExperimentService.IndexTracking`. Both versions use Gate v13. |
| `xiaocanpure` | `https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xiaocan/XiaocanPure.Gate.v13.js` | Local JSON replies to matching SDK requests on the declared strategy, mediation and ad endpoints. |
| `xianyupure` | `https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xianyu/XianyuPure.v8.js` | Selected MTOP responses on `acs.m.goofish.com` and `g-acs.m.goofish.com`, including home tabs, search, item details and profile. The kernel caps bodies at 1 MiB even when the module requests 2 MiB. |
| `xianyupure` | `https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xianyu/XianyuPure.v9.js` | Uses the same MTOP filters and body limit. The settings request accepts a timestamp query and requires no body access. |
| `sg-212` | `https://raw.githubusercontent.com/app2smile/rules/master/js/adsense.js` | Handles Pangolin, Tencent GDT and Kuaishou SDK responses. Checks the request method and the expected reply field before applying the SDK's empty-ad response. |
| `sg-230` | `https://raw.githubusercontent.com/Maasea/sgmodule/master/Script/WeRead/weread.js` | Handles seven WeRead paths on `i.weread.qq.com`, including both spellings of the reading statistics path. The group entrance response uses the host timestamp as `synckey`. |
| `sg-400` | `https://raw.githubusercontent.com/app2smile/rules/master/js/qq-news.js` | Removes `ad_list` widgets from channel and event feeds. Clears `adList` on the four other declared Tencent News endpoints. |
| `sg-437` | `https://raw.githubusercontent.com/app2smile/rules/master/js/tieba-json.js` | Handles Tieba splash and batch ads, sync settings, picture pages, forums, recommendations, posts and lists. Preserves application errors. |
| `sg-437` | `https://raw.githubusercontent.com/app2smile/rules/master/js/tieba-proto.js` | Removes live promotions, ads, goods and novel cards from HTTP 200 Protobuf responses. `per_filter_video=1` also excludes video threads in personalized recommendations. |
| `sg-438` | `https://raw.githubusercontent.com/app2smile/rules/master/js/qidian.js` | Handles Qidian launch, deep links, daily recommendations, bookshelf promotions, the iOS tab and reader configuration. Preserves `CloudSetting.TeenShowFreq`. |
| `qx-0` | `https://github.com/ddgksf2013/Scripts/raw/master/caixinads.js` | On `gg.caixin.com/s`, adjusts `sday`, `eday` and single-digit `intval` in compact JSON. Requires the query constant `c=3362`. |
| `qx-0` | `https://github.com/ddgksf2013/Scripts/raw/master/coolapk.js` | Filters Coolapk home and data lists, reply rows and product promotion fields on `api.coolapk.com`. Only the four archived paths under `/v6/` apply. |
| `qx-0` | `https://github.com/ddgksf2013/Scripts/raw/master/xiaohongshu.js` | On `edith.xiaohongshu.com`, adjusts splash group and creative times, removes `is_ads` feed items and drops `store`, `splash` and `loading_img` from startup configuration. |
| `qx-0` | `https://github.com/ddgksf2013/Scripts/raw/master/fly.js` | On `47.100.65.202`, clears six ad fields under `Variables.data.threaddetail` for `threadpost` with `page=1`. |
| `qx-0` | `https://github.com/ddgksf2013/Scripts/raw/master/startup.js` | Changes the display window of `data.materialList` on `api.m.jd.com/api` with `functionId=delivery_show`. |
| `qx-0` | `https://github.com/ddgksf2013/Scripts/raw/master/jd_json.js` | On `api.m.jd.com/client.action`, clears hot words and tabs or search suggestions according to `functionId=hotWords` or `functionId=hotSearchTerms`. |
| `qx-0` | `https://github.com/ddgksf2013/Scripts/raw/master/shunfeng_json.js` | Retains SF Express `queryInfoFlow` entries with `adverId` 2833 on `ccsp-egmas.sf-express.com`. |
| `qx-0` | `https://github.com/ddgksf2013/Scripts/raw/master/stay.js` | Removes `promoted` entries from the Stay featured list at `api.shenyin.name/stay-fork/browse/featured` without a query string. |
| `qx-97` | `https://raw.githubusercontent.com/NobyDa/Script/master/QuantumultX/File/Wechat.js` | At `mp.weixin.qq.com/mp/getappmsgad`, clears `advertisement_num` and `advertisement_info` and removes the top-level `appid`. Requires at least one placement field and preserves WeChat errors. |
| `qx-98` | `https://raw.githubusercontent.com/zmqcherish/proxy-script/main/weibo_main.js` | Uses v0515.1 defaults for selected `/2/` timelines, cards, search channels, messages, comments, profiles, post menus, reminders, check-in and live entries on `api.weibo.cn` and `mapi.weibo.com`. Preserves skin permissions and rewards. Persistent preferences are unavailable. |
| `qx-98` | `https://raw.githubusercontent.com/zmqcherish/proxy-script/main/weibo_launch.js` | On `sdkapp.uve.weibo.com` and `wbapp.uve.weibo.com`, clears Lua `cached_ad.ads` or PHP `ads`. For PHP, sets a nonzero background delay to 86,400,000, disables an active splash flag and emits one `OK` terminator. |
| `qx-151` | `https://raw.githubusercontent.com/irenemsIrenes/profiles/master/Quantumult/X/js/people-news.js` | On `app.peopleapp.com/Api/<digits>/HomeApi/getContentList`, drops `data` entries whose `view_type` starts with the case-sensitive prefix `advert`. |
| `qx-236` | `https://github.com/ddgksf2013/Scripts/raw/master/amap.js` | Handles splash timing, home cards, messages, profile cards and search suggestions on explicitly bound subdomains of `amap.com`. |
| `qx-266` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/amap.js` | Adds notice lists, promotion resources, nearby recommendations and selected settings on the five archived hosts. Bind the cleartext AMDC rule separately. |
| `qx-267` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/zhangshanggongjiao.js` | Clears numeric `1` flags on keys ending in `Ad` or `Ad_ab` at `wx.mygolbs.com/WxBusServer/ApiData.do`. |
| `qx-267` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/applet.js` | Handles WordPress post lists and numeric post IDs on bound hosts from the archive. Clears ad flags, placement IDs and `adunit` suffixes in JSON values. |
| `qx-269` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/bing.js` | Filters `data.apps` by category and name at `sapphire.api.microsoftapp.net/config/api/v1/get`. |
| `qx-270` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/caiyun_json.js` | Handles activities, discovery feeds, feature links, banners, campaigns, home features, messages and popups on the three declared content hosts. The archived host list excludes `biz.cyapi.cn`. Account responses stay intact. |
| `qx-271` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/cainiao_json.js` | Filters profile, home, merged home slots `@0` through `@3` and advertised keywords on bound Cainiao subdomains. Preserves MTOP errors and the original bytes of untouched fields. |
| `qx-272` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/chelaile.js` | Filters `jsonr.data.cityList` in a single `YGKJ` frame on the five declared Chelaile hosts. Keeps `首页`, `我的` and `路线规划` and removes their `picUrl` and `clickIconUrl` fields. |
| `qx-276` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/keepStyle.js` | Handles the Keep profile, `/config/v3/basic` and `/twins/v4/feed/course` on `api.gotokeep.com`. Accepts arrays and keyed objects for tabs and course modules. |
| `qx-281` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/reddit.js` | Filters Reddit `data.*.elements.edges` on `https://gql-fed.reddit.com/` with no query. Removes `AdPost` nodes, truthy `adPayload` and nodes containing an `AdMetadataCell`. Clears the two ad personalization flags in `data`. |
| `qx-282` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/smzdm_json.js` | Handles ten SMZDM paths for launch ads, homepage components, deals, article suggestions, search, tags, encyclopedia entries and banners. The deal list and encyclopedia use different rules for empty `ad_banner_id` values. |
| `qx-284` | `https://raw.githubusercontent.com/app2smile/rules/master/js/tieba-proto.js` | Handles forum pages, lists, post details and recommendations on `tiebac.baidu.com`. Requires binary mode at binding time. |
| `qx-288` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/ximalaya_json.js` | Handles categories, two carousel formats, discovery feeds and service entrances on explicitly bound subdomains of `ximalaya.com`. A two-element feed header keeps its second entry at index 1. |
| `qx-286` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/weibo_json.js` | Filters selected timelines, videos, comments, cards, search results, profiles, Super Topics, post menus, live entries, launch ads, reminders and international app responses. Preserves error responses and the SDK's `OK` terminator. |
| `qx-286` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/weibo_search_info.json` | Returns the archived search box template for `a=get_searching_info`. |
| `qx-286` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/weibo_search_topic.json` | Returns the archived topic template for the feed form of `a=search_topic`. |
| `qx-290` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/bilibili_cc.js` | Converts Traditional Chinese captions in `body[].content` on `aisubtitle.hdslb.com` and `i0.hdslb.com` under `/bfs/subtitle/` for `.json` files. |
| `qx-294` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/weixin110.js` | Returns a local 302 for selected WeChat confirmation pages with explicit `response_redirect` authorization. |
| `qx-296` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/douban.js` | Filters mobile HTML on `m.douban.com` under `home_guide`, `movie`, `tv`, `book`, `group` and `music`. The optional search link requires `search=1`. |
| `qx-313` | `https://raw.githubusercontent.com/id77/QuantumultX/master/Script/zhihu.js` | Removes the iOS app banner and adds local reading styles on `www.zhihu.com/question/<id>`, its `/answer/<id>` pages and `zhuanlan.zhihu.com/p/<id>`. IDs must be decimal digits. |

The `sg-` and `qx-` IDs refer to the pinned ClashModule catalog. The filters omit console logs and system notifications. The host evaluates the URL pattern, including `?positions=iOS_tab`, before calling the guest. For authorized text bodies on successful module responses, the host adds `unix_seconds` to the metadata when the system clock is available. This field contains one integer timestamp for the invocation. The WASM module has no clock import.

By default, every script in the manifest requires a WASM replacement. To select a subset, pass `qx_response_scripts` to `bind` or use `HttpModule::parse_qx_responses(text, scripts)`. The source must have QX `hostname` rules, only QX response-body scripts and no forced HTTP hosts. The compiler validates the full source before retaining every declaration for the 1 to 64 distinct selected URLs. All static actions, header tests and host exclusions remain in force. Review these actions before binding exact HTTPS hosts. Supply `allow_body: true` and cover each selected identifier exactly once.

When one WASM program handles several identifiers, put its Base64 bytes in `wasm` under one declared URL. Map each additional URL to that key in `wasm_aliases`, or call `HttpModule::with_wasm_alias(alias, source)`. Both URLs must appear in the selected manifest. Alias chains, cycles, missing programs and extra entries fail the entire bind. The 8 MiB code limit applies to the supplied programs. Aliases share compiled code while retaining their own `script_path`, arguments, body mode, request conditions, permissions and session slots. Exporting the manifest omits these binding options.

For the two JD operations in `qx-0`, supply `wasm` under the `jd_json.js` URL and add the following fields to `bind`.

```json
{
  "qx_response_scripts": ["https://github.com/ddgksf2013/Scripts/raw/master/jd_json.js", "https://github.com/ddgksf2013/Scripts/raw/master/startup.js"],
  "wasm_aliases": {"https://github.com/ddgksf2013/Scripts/raw/master/startup.js": "https://github.com/ddgksf2013/Scripts/raw/master/jd_json.js"},
  "query_conditions": [
    {"script":"https://github.com/ddgksf2013/Scripts/raw/master/jd_json.js","name":"functionId","values":["hotWords","hotSearchTerms"]},
    {"script":"https://github.com/ddgksf2013/Scripts/raw/master/startup.js","name":"functionId","values":["delivery_show"]}
  ]
}
```

For the JD search script in `qx-0`, add these fields to a binding for `api.m.jd.com`. The archived URL expression and the separate `query_conditions` authorization must both match. This selection omits the JD launch script and the eight other scripts in the bundle.

```json
{
  "qx_response_scripts": ["https://github.com/ddgksf2013/Scripts/raw/master/jd_json.js"],
  "query_conditions": [{"script":"https://github.com/ddgksf2013/Scripts/raw/master/jd_json.js","name":"functionId","values":["hotWords","hotSearchTerms"]}]
}
```

The Amap QX filters use the readable V1.0.31 field names and selected V1.0.34 behavior. The settings filter recognizes the prefixes `gd_notch_logo`, `home_business_position_config`, `his_input_tip`, `operation_layer`, `aiNative` and `ai_`. Unknown settings remain unchanged. The launch filter edits only the first creative per placement. Invalid placement data cancels the entire edit.

The `qx-0` Xiaohongshu URL refers to V1.0.2, last published at that path in commit `adb0c712503bbb20a5579db6e5bc2c656a78c4b7`. It uses string timestamps and leaves `ads_info` alone. It does not share the Surge filter's media state. Coolapk uses the readable V1.0.11 rules and the matching fields from the September 2025 version. The archived declaration excludes `/v6/main/init`. Bind the two scripts to their own hosts, separately from JD and the other bundle entries.

The archived `12306.js` response rule cannot read a request. It leaves the origin response intact. To enable the request behavior from V1.0.23, bind the following reviewed rule separately to `ad.12306.cn:443` with `allow_body: true` and the exact WASM identifier below. Omit `qx_response_scripts`. The guest reads the POST JSON `placementNo` and returns one of the local responses for `0007`, `G0054` or other placements. Invalid JSON or duplicate `placementNo` fails the echo request locally.

```ini
hostname = ad.12306.cn
^https://ad\.12306\.cn/ad/ser/getAdList(\?|$) ^POST /ad/ser/getAdList url-and-header script-analyze-echo-response https://github.com/ddgksf2013/Scripts/raw/master/12306.js
```

The WeChat scripts in `qx-0` and `qx-294` require the `html` feature. Bind only `weixin110.qq.com` and `security.wechat.com` on port 443. The following fields authorize one destination for `qx-0`. Replace `links.example` with an approved site. For `qx-294`, use the exact `weixin110.js` URL from the table in both fields and as the WASM identifier.

```json
{
  "qx_response_scripts": ["https://raw.githubusercontent.com/zZPiglet/Task/master/asset/UnblockURLinWeChat.js"],
  "response_redirect": {"script":"https://raw.githubusercontent.com/zZPiglet/Task/master/asset/UnblockURLinWeChat.js","origins":["https://links.example"]}
}
```

`response_redirect` or `HttpModule::with_response_redirect` authorizes one text response script and 1 to 16 canonical HTTPS origins. The host requires an unchanged GET target, no upload or range and an HTTP 200 response. The guest sees a boolean. The host retains the list and ignores destinations outside it. The proxy never follows the link. Static `redirect_origins` and script arguments grant no such access.

The guest reads one inline `var cgiData` assignment from a UTF-8 HTML confirmation page up to 64 KiB. It accepts `gray`, `newgray` and `empty`, decodes entities, and uses `url` or a link in `desc`. A `spotify.link` wrapper must contain a unique `$full_url`. `qx-294` requires the literal key. `qx-0` also accepts `%24full_url`. Both decode the value once. Only HTTPS destinations on the default port qualify. The filter leaves `block` and Alipay pages intact. It does not use export keys, contact an archive, open other apps or send OS notifications. A build without `html` forwards these pages and Douban responses unchanged.

The Bilibili CC mapping follows the first match in the character lists published by [ddgksf2013](https://github.com/ddgksf2013/Scripts/blob/master/bilibili_cc.js). It applies 2,591 ideograph and four punctuation substitutions in a single pass. For example, `疊` becomes `叠` and an original `叠` becomes `迭`. Avoid applying this filter twice. Missing, duplicate or non-string caption fields cancel the entire edit. Timestamps, unrelated fields and unchanged rows retain their original encoding.

The Weibo filter checks the archived URL before selecting a card, search channel, profile, following list or topic layout. Trending results at `/2/page` require a query string. The static rejection on `api.weibo.cn` takes precedence over the live response filter. The archive's `0flowpage` spelling differs from the reference path `/2/flowpage`. Neither is included in the replay results.

For Weibo International (`qx-286`), bind `weibointl.api.weibo.cn` or `weibointl.api.weibo.com` explicitly. Each `/portal.php` operation requires its own script's `query_conditions` entry with `name` set to `a`. The `weibo_json.js` values are `get_coopen_ads`, `trends` and, on `.cn` only, `open_app`, `user_center` and `search_topic`. The two `.json` identifiers accept the single values in the table. The full archived URL expression must match and the response must contain `retcode` zero. Search templates are verified separately from dynamic filters. Profile skins, account privileges and the remaining unported operations are left unchanged by the guest.

For `qx-267`, supply the same WASM for both identifiers. The filters validate a complete JSON object or array before applying the compact `"key":value` substitutions. They preserve `10`, unrelated flags such as `download`, malformed JSON and HTTP errors. The generic `Ad` pattern matches a literal `d` after JavaScript string parsing. Only `excitationAd` matches a quoted digit. The two local 200 responses and the `mp.weixin.qq.com` body rewrite run independently of these scripts.

Chelaile accepts `/goocity/city!` paths. The filter normalizes the wrapper to `**YGKJ…YGKJ**`, preserves unedited JSON bytes and skips malformed or concatenated frames. The archive lists `124.70.194.16` only in URL rules, so the HTTPS binding excludes that address.

Reddit preserves GraphQL errors, account roles, membership and content warnings. To replace an entire successful ad response with `{}`, supply `apollo_ad_operations` in `bind` with the exact `script` URL and a `names` array, or use `HttpModule::with_apollo_ad_operations()`. Review each operation before authorizing it. The reference substring test also matches names such as `Threads`. Corduit requires an exact case-sensitive match against 1 to 32 distinct GraphQL names of at most 128 ASCII bytes containing `ads` in any case. The single `X-Apollo-Operation-Name` must match the same entry before and after request edits. Only the selected HTTPS text response script receives `apollo_ad_operation: true`, with `allow_body: true`. The guest never sees the header. Without this option the ordinary feed filter remains active.

Douban requires an HTTP 200 `text/html` page with explicit `html`, `head` and `body` tags. An explicit charset must be UTF-8. The guest inserts local CSS and replaces quoted `src` URLs for `at3.doubanio.com` on images, scripts and frames with `data:,`. It leaves inline JavaScript and comments intact. The original vendor section stays in place by default. With `search=1`, the filter can replace a single `div.sub-vendor` with a link to `soupian.icu` using the URL-encoded `sub-title` text. Following the link sends the title to that service. No external image is added. Build with `--no-default-features` to omit the `html` feature and its tokenizer.

Zhihu requires `html`, a GET request and a 200 UTF-8 HTML response. The opening `body` tag must occur in the first 64 KiB, with explicit closing `body` and `html` tags at the end. The head must contain a single `apple-itunes-app` meta tag or identify 知乎 via `og:site_name`. The filter removes the banner and inserts CSS for app prompts, line clamping and scrolling. It preserves the body, scripts and Content Security Policy. Only a consistent nonce on existing `style` elements can be carried into the new style. The browser may block inline styles. The filter does not run delayed DOM operations. Disabling `html` leaves the response intact. The archived User-Agent rule and local recommendation responses operate independently.

The following fragments apply to separate `bind` calls for Reddit and Douban. Both require `allow_body: true` and a matching WASM entry.

```json
{"apollo_ad_operations":{"script":"https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/reddit.js","names":["TreeAds"]}}
```

```json
{"script_arguments":{"https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/douban.js":"search=1"}}
```

For `sg-437`, bind the same WASM to both Tieba identifiers on `tiebac.baidu.com:443`. The optional `query_conditions` array in `bind` enables the batch ad filter and two post detail formats. These responses stay intact without authorization. The binary filter compacts known message fields in place and preserves unknown fields byte for byte. Invalid framing or a group wire type leaves the whole body unchanged.

```json
[
  {"script":"https://raw.githubusercontent.com/app2smile/rules/master/js/tieba-json.js","name":"adcmd"},
  {"script":"https://raw.githubusercontent.com/app2smile/rules/master/js/tieba-proto.js","name":"cmd","values":["302001","309751"]}
]
```

Each binding accepts up to 32 conditions, one per response body script. Rust callers use `HttpModule::with_query_condition()`. Names and constants allow 1 to 64 ASCII letters, digits, dots, underscores or hyphens. The host splits fields on `&` and requires a unique, nonempty parameter. Matching is literal and case sensitive without URL decoding. Omit `values` to disclose only the configured `query_key`. With 1 to 16 distinct constants, a match also supplies the configured `query_value`. Only authorized 2xx HTTPS body responses receive these fields. Rewrites that change the query suppress the result. Importing or rebuilding a manifest grants no access.

For Caiyun, bind `wrapper.cyapi.cn` and `api.caiyunapp.com` for activities and `starplucker.cyapi.cn` for discovery and configuration. An activity request without a query uses the default activity response. For a request with a query, add `{"script":"https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/caiyun_json.js","name":"type_id","values":["A03","A05"]}` to `query_conditions`. `A03` selects the chat tab response. Other reviewed values select the default. Unknown or repeated types leave the body unchanged. The banner and campaign replacements contain the reference script's fixed links. The guest makes no requests.

`qx-284` declares only the Protobuf script. Use the second query condition above and set `qx_binary_scripts: ["https://raw.githubusercontent.com/app2smile/rules/master/js/tieba-proto.js"]` in `bind`. Rust callers can use `HttpModule::with_qx_binary_response()`. This option requires HTTPS and body access. Supply 1 to 32 distinct identifiers used exclusively by QX response body actions. Each corresponding WASM module must export `transform_http_binary_v1`. Exported source text carries no binding permissions.

The `qx-271` HTTPS binding requires entries in `wasm` for both `amdc.js` and `cainiao_json.js`. They can share one guest. AMDC runs only on a separate plaintext binding, also used by `qx-266`, `qx-275` and `qx-283`. For this binding set `scheme: http`, `allow_body: true`, one exact host and port authorized by the listener, and the reviewed `http.text` as `text`. In `wasm`, supply only the response filter keyed by the `amdc.js` identifier. Pass the following object as `qx_http_response` or use `HttpModule::qx_http_response()` in Rust.

```json
{
  "script": "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/amdc.js",
  "user_agent_contains": ["AMap", "Cainiao", "%E9%97%B2%E9%B1%BC", "%E9%A3%9E%E7%8C%AA%E6%97%85%E8%A1%8C", "%E5%96%B5%E8%A1%97", "%E5%A4%A9%E7%8C%AB", "Alibaba", "MovieApp", "Hema4iPhone", "Moon", "DMPortal"]
}
```

This binding selects one `url script-response-body` declaration beginning with `^http://` or its slash-escaped equivalent and excludes neighbouring actions. `qx-275` targets `/amdc/mobileDispatch`. The other three target `amdc.m.taobao.com`. `user_agent_contains` accepts 1 to 16 distinct visible ASCII literals of 1 to 64 bytes. Exactly one `User-Agent` field must contain a literal with matching case. A miss skips body inspection. On a match, the binary export receives `qx_user_agent_match: true` for complete 2xx responses and replaces the body with `ddgksf2013`. Errors, 206 responses and responses with `Content-Range` retain their contents and validators. The request header stays private. This binding grants no HTTPS access. The separate `amap.js` in `qx-266` remains unsupported.

For Xianyu, set `script_arguments` for the exact v8 or v9 URL to a string such as `home_tabs=新发/数码&clean_search=1&show_market=1`. The filter accepts up to 2,048 bytes and 32 custom tabs including the fixed 关注 and 推荐 entries. `home_tabs=all` selects the built-in list. The same binding handles `h5.m.goofish.com/hey-xianyu-settings` as read-only JSON. Saving through `/hey-xianyu-settings/api/save` returns 403. Invalid preferences return 400 on the settings page and leave business responses unchanged. Update preferences by rebinding from the host.

The Amap Loon plugin uses the v7 identifier for a local JSON response to `m5.amap.com/ws/valueadded/alimama/splash_screen`. The Xiaocan Loon plugin passes the icon choices as a switch and a slash-separated list. `[false,淘宝红包/京东红包]` selects and orders two icons. For v14, `[false,淘宝红包/京东红包,false]` also disables the launch experiment edits, equivalent to `kk=0&jg=淘宝红包/京东红包&ks=0` in Surge.

Bind the same WASM to both Xiaocan identifiers. Enable `allow_body: true` and `allow_rpc_method: true` or use `HttpModule::with_rpc_method()` with body access. Only 2xx HTTPS text response scripts receive `rpc_method`. The request must have one `methodname` header in `Service.Method` form, at most 128 bytes. Each component starts with an ASCII letter and contains only ASCII letters, digits and underscores. The binding grants no access to arbitrary request headers. Missing or invalid names, unknown methods and login errors leave the response intact.

The optional `rpc_conditions` array in `bind` accepts up to 32 entries. Each method can target one text response script with one condition. The following array applies to Xiaocan v14. For v13, replace both script URLs with the v13 identifier.

```json
[
  {"script":"https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xiaocan/XiaocanPure.v14.js","method":"SilkwormFreeOrderClient.UserBeenInvited","user_agent_prefix":"XC;"},
  {"script":"https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xiaocan/XiaocanPure.v14.js","method":"VipRightsService.UserSignInDays","empty_env":true}
]
```

`user_agent_prefix` matches the single `User-Agent` field using ASCII case folding. `empty_env` accepts an absent `env` header or one empty value. Both the original and forwarded request must pass. Only the selected response script receives the configured constant `rpc_user_agent_prefix` or the flag `rpc_env_empty: true`. The first condition hides invitation prompts. The second changes `is_today_signed` from `false` to `true` for local display without submitting a sign-in request. Both edits default to off.

The Xiaocan filter returns the SDK reply immediately. It does not share launch timestamps across origins, inspect login tokens or suppress risk warnings. The icon selector accepts up to 64 keywords. The filter expands at most four theme entries per response. Bind `web.xinyifm.cn` for the module's local header image.

Set `allow_state: true` at bind time or call `HttpModule::with_response_state()` before installation to support home fallback on error `60001` and media lookups across responses. This requires explicit body access. Only HTTPS text responses with a 2xx status receive `state`, initially `null`. A `forward` decision can return a string of up to 128 KiB. Omitting it keeps the old value and an empty string clears it. Updates apply after all response rules succeed and the proxy flushes the response to the client. Each script has a separate slot within one TLS connection. A change to `Cookie`, `Authorization` or the binding invalidates the slots. Values expire after 12 hours. All connections share an 8 MiB budget per engine. A failed reservation clears the superseded entry.

The proxy retains no state across client connections or restarts. A client using several connections can miss the prior response. The WASM budget applies independently of the body size limit. Validate representative payloads before deployment.
