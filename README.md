# Silvroute V1

A TUN-first cross-platform Shadowsocks network client with automatic IPv4 and opt-in IPv6 system capture, adaptive routing, optional native HTTP/SOCKS5 ingress, independent DNS routing, [shadowsocks-rust](https://github.com/shadowsocks/shadowsocks-rust) transport, and an [Iced](https://github.com/iced-rs/iced) desktop interface.

Silvroute is a client-only project. It connects to standard, independently deployed Shadowsocks servers. It does not develop, modify, test as a standalone product, package or distribute server implementations or server deployment services. An unmodified official peer is used only as a disposable loopback fixture for client interoperability and performance tests.

## Features

- Connect/disconnect system tunnel with automatic route and DNS leases, automatically selected egress (optional explicit override), and in-process Shadowsocks transport; no external sslocal process.
- Optional native HTTP/SOCKS5 frontend, disabled for new profiles.
- Iced with the tiny-skia software renderer; no WebView2, .NET, or Electron.
- Standard Shadowsocks AEAD and AEAD-2022 encryption methods.
- Manual server configuration and SIP002 share URL import (no external plugins).
- Loopback SOCKS5 (TCP/UDP), HTTP (TCP), and opt-in DNS (TCP/UDP) listeners.
- Windows system tray with show and quit actions.
- Explicit connect, disconnect, and shutdown states.
- Multiple named proxies with stable IDs, editing, selection, duplication, removal, ordering, and batch SIP002 import.
- A single portable TOML configuration with opt-in automatic saving.
- Opt-in Windows LAN proxy management with ownership checks and crash recovery.
- Live proxy transport byte totals and transfer rates.
- Opt-in Windows logon registration, tray startup, and automatic proxy startup.
- Encrypted tunnel connectivity timing, share URL export, HTTPS subscription import, and verified routing database downloads.
- Credentials and share URLs are excluded from application debug output.

## Platforms

Silvroute targets Windows, Linux and macOS using one Iced desktop frontend, one configuration format and one native proxy worker. Platform-specific desktop integration is not part of the routing core.

| Capability | Windows | Linux | macOS |
| --- | --- | --- | --- |
| Native HTTP/SOCKS5, UDP, authentication | Shared | Shared | Shared |
| Routing, DNS/ECS, subscriptions, GeoSite/GeoIP | Shared | Shared | Shared |
| GUI, configuration, traffic and route diagnostics | Shared | Shared | Shared |
| Network identity and automatic learned direct promotion | Windows implementation | Pending | Pending |
| Automatic OS proxy, tray, login registration, private bytes | Windows implementation | Pending | Pending |

The initial Linux GUI uses the X11 backend (including XWayland on Wayland desktops); a native Wayland backend is not yet enabled. Linux and macOS use the existing conservative unknown-network policy until reliable platform network identity is implemented: explicit routing and DNS selection still work; learned direct promotion is not authorized. The default system tunnel does not require application proxy settings. Use `silvroute --startup` with the desktop's own launcher and enable the corresponding configuration option to start the worker automatically. Closing the window stops the proxy when there is no tray.

Native validation targets Windows x64, Linux x64/ARM64 and macOS ARM64. Platform support is subject to successful native builds and tests; macOS desktop behavior still needs interactive validation.

## Build

Git and the pinned Rust toolchain are required on all platforms. Python 3 is needed for validation fixtures and release packaging, not ordinary client builds. On Windows 10/11 use MSVC and Visual Studio Build Tools with the Desktop development with C++ workload.

    cargo build --release --target x86_64-pc-windows-msvc

The executable is produced at:

    target/x86_64-pc-windows-msvc/release/silvroute.exe

On Linux install a native C toolchain and the desktop development libraries (fontconfig, XKB including libxkbcommon-x11, and X11; see Platform Validation). On macOS install Xcode Command Line Tools. Use the native target on either platform:

    cargo build --locked --release

The native executable is `target/release/silvroute`. Keep the executable in a writable portable directory alongside its configuration and resources.

The MSVC C runtime is configured for static linking. Tokio and the GUI renderer are linked into the application; they do not require a separately installed runtime. Verify native DLL dependencies with dumpbin /DEPENDENTS and test the release on a clean Windows VM before distribution.

Silvroute V1 depends directly on the unmodified official Shadowsocks git revision selected in Cargo.toml and Cargo.lock. No patches, source overrides, separate fork, compatibility layer or source preparation are used for client builds. Silvroute owns the service generation, inbound listeners, route decisions, DNS/ECS, candidate resolution, provenance and passive observation; it explicitly invokes official public transport and session APIs. Candidate tags can be validated via Platform Validation's upstream_tag input; a weekly run checks the latest official stable release. Promote a tested candidate by updating both Cargo dependency revisions and the reviewed application lockfile together. Validation and release workflows use scripts/fetch-official-source.py to check out the exact pinned client dependency and obtain its license. Client interoperability tests use an unmodified official peer from that source only as a fixture. Selected-version CI and release builds use the pinned Rust toolchain; candidate checks use current stable.

The [Platform Validation workflow](.github/workflows/platform-validation.yml) checks formatting, runs Clippy and tests, and verifies standalone executable linking in the debug profile. The Windows job uses x86_64-pc-windows-msvc, while Linux x64/ARM64 and macOS ARM64 jobs compile and test the same application natively. Linux exercises the loopback regression under Xvfb; macOS currently checks native linking and shared tests. Optimized Windows release compilation also runs on main for functional loopback validation. Each platform verifies the official commit against Cargo.toml and Cargo.lock (or the resolved candidate commit for isolated candidate checks); no Actions artifacts are used. The tests exercise configuration replacement, resource generation activation, and the worker lifecycle with ephemeral loopback listeners. The worker test does not modify Windows proxy or DNS settings or require a remote Shadowsocks server. The existing optimized-client loopback integration regression separately counts Direct DNS, Proxy DNS relay, and standalone-server hostname DNS. It verifies named SOCKS5 TCP/UDP, HTTP CONNECT and ordinary HTTP origin forwarding (including Host rewriting, proxy credential removal and hop-by-hop header handling) under explicit/default rules, independent ECS settings, shared and separate proxy ports with authentication enabled or disabled, rejected missing/wrong credentials and closed UDP control connections, and server-stop isolation (Direct continues, Proxy fails without fallback). The client DNS relay does not impose fixed TCP connection or UDP query admission quotas. Functional regression tests verify concurrent TCP connections and independent Direct and Proxy UDP DNS, preserving source isolation and normal connection reuse. The official test peer is not an independent test target or a release artifact. The fixture uses only loopback and reserved synthetic names. The committed client Cargo.lock is required for selected-version validation and tagged builds.

## Releases

Version tags matching `v*` trigger the [Release Packaging workflow](.github/workflows/release-packaging.yml). After selected-version client validation succeeds, the workflow creates an explicitly incomplete draft GitHub Release. Each platform builds and uploads only Silvroute client assets directly to that draft; a final job checks the exact asset set, archive contents, PE/ELF/Mach-O architectures and license files before generating checksums and marking the draft complete. It never publishes automatically. The completed draft contains:

- `silvroute-windows-x64.zip` (portable Windows x64 client with licenses and example configuration; extract it to a writable directory before running `silvroute.exe`).
- `silvroute-linux-x64.tar.gz`, `silvroute-linux-arm64.tar.gz` and `silvroute-macos-arm64.tar.gz` (native desktop clients with licenses and example configuration; Linux packages are native glibc builds, and the macOS package is a portable executable, not a signed/notarized app bundle).
- `SHA256SUMS.txt` (checksums of all four client archives).

GitHub Actions artifact storage is prohibited. Independent jobs enforce the exact official Git revision and committed Cargo.lock; a candidate tag must resolve to the same commit in every candidate job. The draft remains unpublished if packaging or verification fails. No server binaries, server deployment files or separately packaged upstream source archives are published. The exact upstream source is available at the official revision pinned in Cargo.toml and Cargo.lock at the release tag; users obtain servers independently from the upstream project. Review client binaries and all third-party license materials before publishing. The committed application Cargo.lock is enforced, as is the official lockfile for the disposable test peer. Selected validation and packaging use the exact Rust version in upstream/rust-toolchain.txt; candidate validation may use current stable.

Published downloads will be available under [Releases](https://github.com/roseshot/Silvroute/releases).

## Usage

1. Enter a name, server address, password/key and encryption method, then select **Add**, or import whitespace-separated ss:// URLs.
2. Select a proxy, choose shared or separate local ports, and select **Start proxy**. Use **Apply edits** to commit editor changes. Switching while running rebuilds the local service generation without releasing the system proxy lease. Existing connections must reconnect.
3. Configure an application to use SOCKS5 at 127.0.0.1:1080 or HTTP at 127.0.0.1:1081, using your selected ports if different.
4. On Windows, optionally enable automatic system proxy before starting. On Linux and macOS configure your application or desktop proxy manually and restore it before stopping.
5. Use **Quit** to stop the service and exit. On Windows, closing the window hides it to the tray if available; on other platforms it quits.

Local readiness does not prove that the remote server is reachable or that its credentials are correct. Test with a trusted server, for example:

    curl --proxy socks5h://127.0.0.1:1080 https://example.com
    curl --proxy http://127.0.0.1:1081 https://example.com

## Configuration

The only application configuration is config.toml beside the executable. Copy [config.example.toml](config.example.toml) or select **Save configuration** in the UI to create it and enable auto-save. Existing configuration is loaded at startup. **Delete saved configuration** removes the file and disables auto-save without clearing the in-memory list. Unapplied editor changes are discarded when changing selection. Manual edits require loading the configuration again or restarting the application.

```text
Silvroute/
  silvroute.exe (Windows) or silvroute (Linux/macOS)
  config.toml
  resources/
    geosite.dat
```

```toml
[proxy]
selected = 1
socks_port = 1080
http_port = 1081
system_proxy = false
start_minimized = false
start_proxy_on_login = false

[routing]
enabled = false
default = "proxy"
direct_geoip = false
direct = ["geosite:cn"]
proxy = []

[routing.adaptive]
enabled = false
allow_direct_unknown = false

[dns]
enabled = false
port = 1053
direct = "223.5.5.5:53"
remote = "1.1.1.1:53"
direct_ecs = ""
proxy_ecs = ""

[[proxies]]
id = 1
name = "Example"
address = "example.org:8388"
password = "your-password"
method = "aes-256-gcm"
```

IDs are unique within the list and selection is independent of order. All proxies share the local ports. An empty list omits selected. Invalid selections, duplicate IDs, unknown fields and missing required settings are rejected. V1 uses only the current configuration schema; there is no migration or legacy configuration support. Passwords, subscription URLs and server information are stored in plain text. Keep config.toml private. Saves replace the file atomically and may reformat or remove comments. The executable directory must be writable.

## GeoSite routing

General IP-only GeoIP remains outside the initial TUN data-plane scope. The opt-in
`[routing].direct_geoip = true` option is a narrow exception for explicit Direct
domain targets in SOCKS5 TCP/UDP and HTTP. It queries only the configured Direct
DNS endpoint, prefers a public CN candidate from geoip-only-cn-private.dat, otherwise sends a
public numeric candidate through the proxy without remote DNS. Invalid or empty
answers fail rather than switching resolver. Explicit Proxy, unknown domains
and IP-only destinations retain their original policy. DNS relay still selects
a source by domain rule and does not authorize subsequent IP-only requests.
Ordinary explicit Direct domain targets also use bounded CNAME-aware Direct DNS resolution when routing is enabled, even with direct_geoip disabled. With GeoIP off, local unicast candidates remain eligible for direct access; a Proxy alias permits only public numeric candidates. With GeoIP on, only public candidates are eligible and the CN gate remains. Direct TCP can retry eligible numerical addresses before payload; UDP pins the first address for the association. Candidate resolution, ordinary local DNS and the local side of DNS relay share UDP-first transport with same-endpoint TCP fallback after truncation or transport/correlation failure. Both local and remote relay validate the upstream transaction ID and question before returning a response. Valid negative responses and rejected alias chains do not trigger another query. Ordinary direct resolution and candidate resolution share CNAME-chain validation: index answer owners once, follow only reachable records, reject actual cycles and conflicts without a fixed hop limit, and retain the shortest TTL of duplicate addresses and traversed aliases. Unrelated answer records cannot become dial targets. Candidate resolution distinguishes NXDOMAIN, server failures, malformed answers, empty responses and policy-filtered addresses; a usable family remains eligible if the other fails. The candidate cache limits retained inactive results, not concurrent queries. Every in-flight key remains registered so concurrent requests for the same name, resolver and policy share a single resolution even under cache pressure. Waiting for the shared result has no independent admission deadline. Inactive results are reclaimed on subsequent lookups; cache pressure never denies resolution. Unmatched domain targets under Default Direct also use CNAME-aware resolution, but are not subject to the explicit-domain GeoIP CN gate. Numeric IP targets and initially proxied names do not enter this path. A validated CNAME chain participates in outbound splitting: any explicit Proxy alias takes precedence over CN membership, including across A/AAAA answers. A Direct alias does not override the enabled GeoIP gate or authorize an originally proxied domain to use Direct DNS. Adaptive direct candidate resolution also honors a Proxy alias by using the already resolved numeric proxy target. DNS relay records Proxy alias restrictions on reachable IPs, never authorizes direct from an IP hint. No new query is issued for an alias. GeoIP is not DNS authentication. The option defaults off, requires geoip-only-cn-private.dat
with a non-inverted CN category when routing is enabled, and does not change
protocols or general IP ACL rules.

Download the upstream [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat)
GeoSite database into the resources directory beside the executable, as described in
[resources/README.md](resources/README.md). Select **Update routing databases** to download the database
over HTTPS, verify its upstream SHA-256 checksum and atomically activate a new resource generation.
The compact GeoIP database is downloaded from [Loyalsoldier/geoip](https://github.com/Loyalsoldier/geoip) only when the Direct domain GeoIP option is enabled. Each asset and checksum are pinned to its own upstream release before the resource set is activated. Only CN membership is retained as merged, sorted IPv4 `u32` and IPv6 `u128` intervals; PRIVATE does not grant Direct access.

The routing table in config.toml controls split routing. Edit direct and proxy categories in the UI,
then select **Apply categories** before starting. Categories are case-insensitive; positive GeoSite
attribute selectors such as geosite:steam@cn are supported. Domain rules support substring, suffix,
exact matching and compatible regular expressions. The compiler streams GeoSite categories, decodes domains only for selected categories, and retains only selected rules. The database limit is 64 MiB and individual encoded categories are limited to 8 MiB; oversized inputs fail explicitly. Download validation decodes one category at a time. Missing or invalid referenced GeoSite data
prevents startup. Disabled routing retains proxy-all behavior. Explicit proxy domain rules take
precedence over direct domain rules; unmatched domains use the default without a local DNS lookup
for classification. Stop the service and reload the configuration before applying manual edits.
This is not system-wide routing or DNS leak prevention.

See [ROADMAP.md](ROADMAP.md) for implementation scope and release criteria.

## Adaptive routing (experimental)

Adaptive routing is implemented entirely in Silvroute. The official Shadowsocks packages remain unmodified and the wire protocol is unchanged. The native routing engine always selects the egress before issuing a DNS query or invoking a transport connector, even when adaptive learning is disabled.
Enable routing with a proxy default and set `[routing.adaptive]` `enabled = true` in config.toml.
Existing explicit domain ACL rules take precedence over learned decisions. The optional Direct-domain GeoIP policy is independent of learning.
By default unknown destinations remain proxied. `allow_direct_unknown = true` explicitly permits
occasional direct attempts on otherwise unmatched destinations; this may disclose the destination
and client address. The route is selected before DNS. An adaptive direct attempt queries only
`dns.direct`. A bounded cache coalesces concurrent queries for the same hostname and resolver,
retains all eligible distinct A/AAAA candidates and honors their minimum DNS TTL, including
CNAME TTLs. There is no separate global DNS query-count limit. Unsuccessful lookups receive a
three-second retry suppression interval, not an authoritative negative DNS cache. Numeric
candidates are attempted in selected order using official transport and normal network
connection outcomes, without a separate aggregate or per-candidate Silvroute deadline.
Application data is sent only after a connection is selected.
A missing candidate or failed dial returns an error, never an automatic cross-egress DNS fallback.
Typed DNS failures pause direct exploration for five or thirty seconds without training the
TCP model as a dial failure. A proxy attempt preserves the domain for
resolution on the Shadowsocks server. DNS responses remain untrusted;
there is no joint lookup or cross-resolver comparison. Do not enable exploration if direct access
is not acceptable. The learner uses separate direct/proxy logistic models with AdaGrad, exact canonical host/port history (2048 LRU entries), bounded fractional Bayesian transport-reward evidence, and direct-dial EWMA latency. Weights and optimizer arrays total 64 KiB when allocated. If direct exploration is not authorized (including unknown network identity), only aggregate feedback counters are maintained; no model or destination history is allocated. Authorized learning allocates its state lazily on the first eligible observation, not at idle or on a cold decision. Unknown targets initially use proxy; exploration requires at least two observed two-way proxy exchanges, with one probe per 10 seconds globally and per 60 seconds per target. Direct promotion requires at least eight effective direct observations and a conservative reward score, not a calibrated application-success probability. Dial failures cool down for two minutes. The learner ages all model/history state in 30-minute epochs measured from generation creation or the last reset/rollover. On the next learning activity after expiry, the old model and history are released without allocating a replacement. DNS failure, direct dial and tunnel feedback carry the epoch captured before route selection or connection establishment; stale feedback cannot train the new model or change its cooldowns. Aggregate diagnostic counts survive automatic aging but not manual reset. It does not infer proxy RTT or verified TLS/application success. Passive TLS ClientHello SNI and the first cleartext HTTP/1.x Host in SOCKS5 or HTTP CONNECT tunnels are inspected only after connection
establishment, for feedback. The parser handles TCP segmentation and fragmented TLS records,
uses the ClientHello field-length limits rather than an arbitrary byte or record count,
releases the handshake buffer when finished, and ignores ECH, oversized and unsupported messages. The HTTP observer reads an origin-form request and waits for complete, unambiguous headers; it retains only the Host value, not paths, other header values or bodies. A valid SNI or Host mismatch suppresses learned direct routing for five minutes even without a server reply; matching metadata is not an extra reward. Neither hint authorizes direct access, rewrites a target, or participates in first-connection routing. The aggregate learner reports host mismatches. Numeric targets and names ineligible for learning use the original TCP forwarding path without a metadata observer; routing policy and aggregate route counters are unchanged. Retained history and recency keys share canonical hostname storage, and fixed-size feature extraction uses stack storage rather than allocating a vector per decision. A connection that began before a manual learning reset or automatic aging boundary cannot train the new model, even if the connection establishment completed afterward. No MITM, TLS termination,
certificate installation, application payload logging, destination rewriting, or request replay.
Adaptive selection is restricted to TCP; UDP uses rule/default decisions pinned per association and destination (idle destination pins expire using the existing association timeout; active pins are not evicted by a destination count).
Models and DNS caches are reset when the service stops, when the proxy node changes, and when a sustained local network fingerprint changes. The fingerprint is sampled every five seconds with two consecutive matching changed samples required. Windows uses adapter network IDs, addresses, gateways, DNS and metrics. Linux/macOS use operational interface addresses, masks and indices; Linux additionally fingerprints default routes from procfs without volatile counters. The owned TUN interface is excluded. No external probes are sent. Linux/macOS continue to disable learned Direct promotion; the detector is not an authenticated network identity. Only one generation is retained. Unknown adapter identity disables learned direct access; explicit rules remain unchanged. Rebuilding the worker closes existing TCP/UDP connections and resets traffic counters; clients must reconnect. The system proxy lease stays active during reconstruction. After a detected network change, the worker releases its old runtime and retries connection at 1, 2, 4, 8, 15 and 15 second intervals, rediscovering egress and allocating a new address plan. Disconnect cancels the recovery timer. After six failed attempts, the worker stops and restores the system proxy lease. Initial connection failures and unrelated listener failures remain terminal. macOS detection does not yet include gateway-only or DNS-only changes; Linux DNS-only changes are not detected. Without the optional Linux Kill Switch, the interval between TUN generations is unprotected. The fingerprint is best-effort, not an authenticated network identity. The optional DNS relay selects one resolver before the
query, using explicit domain rules, bootstrap handling and the default route (proxy for unmatched
names in adaptive mode). Cryptographic DNS validation and per-network persistent learning
are not implemented.
DNS relay provenance retains live IP observations according to answer TTL (with the existing 300-second advisory lifetime ceiling), without dropping new observations at a fixed entry count. An expiration index removes stale records on access and update. Remote or ambiguous shared-IP observations may tighten routing to proxy, but never authorize direct access or rewrite a destination. Missing/expired observations use configured policy; explicit IP rules take precedence. This is not proof of DNS-to-flow identity. No claim of DNS hijack protection is made.

## DNS relay

The `[dns]` direct endpoint configures local name resolution for direct connections and server bootstrap even when the optional relay is disabled. Enable DNS relay before starting the service. The optional native loopback DNS listener uses the same routing engine, Direct resolver and official transport context as the other inbounds. Proxy DNS uses the official encrypted UDP association transport and retries TCP only at the same configured remote resolver. Queries use exactly one resolver selected before sending the query; response-based joint lookup and cross-resolver fallback are disabled. Without an ACL, queries use the proxied resolver except for upstream server bootstrap lookups. The example endpoints are explicit, configurable IP:port values; use resolvers appropriate to your network and trust preferences.

Direct DNS and Proxy DNS have independent optional EDNS Client Subnet (ECS) overrides in the GUI and TOML: `direct_ecs` and `proxy_ecs`. Leave either empty to send no ECS option and retain that resolver's default behavior; enter an IPv4 or IPv6 CIDR (for example `192.0.2.0/24` or `2001:db8::/56`) to send the specified subnet instead. Host bits are masked, scope prefix is zero, and UDP/TCP retries retain the selected source's override. Apply while stopped; the next start uses the saved settings. Direct ECS also applies to local named-target and bootstrap lookups. Proxy ECS applies to requests sent through the proxy to the configured remote DNS relay resolver, not to the Shadowsocks server's independent hostname resolution. ECS can disclose the configured network prefix to upstream DNS servers; it does not alter the source IP or routing decision. No automatic subnet detection is performed.

The default listener is 127.0.0.1:1053 (TCP and UDP). Point a DNS-capable application at this listener explicitly. Windows adapter DNS settings are not changed, and ordinary application DNS requests may still use system DNS. This is not system-wide interception or DNS leak prevention. REJECT routing is not implemented.

QUIC v1/v2 client Initial observation uses rustls's existing public Initial key derivation and packet protection implementation. It is enabled in Silvroute’s existing rustls build and reports aggregate Direct/Proxy Initial packet counts, visible SNI and named-target mismatches in route diagnostics. It does not authenticate the peer, recover any session/application keys, inspect encrypted application traffic, train TCP models, or change UDP routing. Only the first Initial in a client datagram is inspected; a complete ClientHello may span multiple CRYPTO frames within that packet. Cross-packet CRYPTO reassembly, packet-number reconstruction and ECH inner names are not supported. Retransmitted Initials may be counted again. No destination history or payload is retained for this diagnostic, and original datagrams are forwarded unchanged.

## Native inbound architecture

The application owns `src/inbound/`: loopback binding, mixed protocol dispatch, HTTP semantics, SOCKS5 negotiation, local credentials and UDP association lifetime. Hyper handles HTTP framing and the official SOCKS codecs are reused. A Silvroute-owned generation initializes the public Shadowsocks context and balancers, binds every listener before readiness, and runs them on one Tokio runtime. The native routing engine selects the egress and target before TCP or UDP transport is invoked. TCP CONNECT uses the official encryption-aware copy primitive with a native server-first handshake and passive SNI/Host feedback. Initial client EOF sends the destination handshake and preserves reverse-direction traffic; both SOCKS5 and HTTP CONNECT exercise this half-close behavior in the loopback regression. Ordinary HTTP and HTTPS use separate native Hyper connection pools and the official TLS stream wrapper. Each request selects its route before consulting the pool. A cached connection is reusable only for the same original destination, selected egress and resolved targets; an unsent-request retry retains that same route plan. UDP ASSOCIATE owns one private relay and two explicit egress association managers, with native destination pins; the official managers retain AEAD-2022 session and packet handling. DNS relay is native. No extra process, IPC, local forwarding hop, fork, patch, migration or compatibility implementation is used.

HTTP Basic authentication scheme matching is case-insensitive and the challenge includes a realm. Proxy credentials and hop-by-hop headers are removed before origin forwarding, and absolute-form authority determines Host. SOCKS5 supports CONNECT and UDP ASSOCIATE, not BIND or GSSAPI; FRAG reassembly and HTTP CONNECT-UDP/MASQUE are not implemented. This is a documented protocol subset, not a claim of complete RFC conformance. Performance and memory must be remeasured after the frontend change. UDP now owns a socket and receive buffer per live control association rather than sharing a listener across unauthenticated clients; this is a deliberate resource-lifetime tradeoff for RFC semantics, not an extra forwarding hop.

## Local HTTP/SOCKS5 listeners and authentication

Set the SOCKS5 and HTTP ports to the same value for a single mixed TCP listener; different values retain the separate HTTP listener. The Silvroute-owned mixed TCP listener dispatches SOCKS5 and HTTP directly, with an optional dedicated HTTP listener when ports differ. Both bind to loopback. SOCKS5 UDP relay endpoints are allocated by UDP ASSOCIATE, not exposed as a shared unauthenticated UDP listener.

Configure the same optional local username/password for HTTP Basic and SOCKS5 RFC 1929 under Local listeners. Apply while stopped, then save the configuration. The credentials are independent of the remote Shadowsocks password and are not included in exported node URLs. In TOML:

```toml
[proxy.local_auth]
username = ""
password = ""
```

Both empty disables authentication. Both populated requires authentication for both protocols, including HTTP on the SOCKS port. SOCKS5 UDP, authenticated or not, uses an independent loopback relay socket allocated after successful UDP ASSOCIATE. The reply supplies its dynamically allocated BND.PORT. RFC 1928 all-zero client addresses and ports are accepted; an unknown port is pinned to the first well-formed UDP datagram from the TCP peer's IP. A declared nonzero source port is enforced from the start. The private relay and its forwarding associations are released when the TCP control connection closes, including during an in-flight destination lookup. Destination route pins follow the association idle lifetime without a fixed destination-count quota or forced eviction of active pins. SOCKS5 UDP does not cryptographically authenticate individual datagrams: a local process that discovers a private relay port could race the first datagram when the source port is unknown. Credentials are stored in plaintext alongside the existing configuration; Basic and RFC 1929 are not encryption. Automatic Windows proxy settings only configure the endpoint; each application must support and supply proxy credentials.

## Windows system proxy

Automatic system proxy is disabled by default. Enable it before starting the local service. The current user's WinINet LAN proxy is changed only after local listeners are constructed, and the original flags and server are restored on shutdown. Existing bypass exclusions and the PAC URL are left unchanged; PAC and automatic detection are inactive while Silvroute owns the proxy. A global mutex prevents competing Silvroute instances from acquiring the same lease. A durable per-user registry recovery record (not application configuration) is flushed before modifying Windows settings. Restart Silvroute after an unexpected exit to recover the original settings, provided the current settings still match the values Silvroute applied. External changes are not overwritten. If recovery reports an error, inspect Windows proxy settings before continuing. This is not WinHTTP, VPN, TUN, or a system-wide kill switch.

## Memory and learner diagnostics

The GUI samples the current process once per second. Private committed bytes, working set and peak working set are reported separately. Around 32 MB of private committed memory is a soft design reference, not a runtime or release limit. The private peak is the maximum sampled value, not the OS lifetime peak. The learner display reports only calls reaching adaptive routing and accepted feedback callbacks, not global ACL/UDP route totals or verified application successes. Counters are aggregate, in-memory and reset per service generation. No hostname or payload is logged.

Use [the Windows memory test procedure](docs/memory-validation.md) to compare repeatable samples and investigate sustained growth. Windows client memory, decision-latency and paired TCP throughput diagnostics run only on explicit manual Platform Validation dispatch with memory_baseline enabled (default false). They reuse the release executable and official test peer. Normal pushes, pull requests, scheduled checks and release validation do not run performance diagnostics. The job summary distinguishes successful, failed and skipped diagnostic phases; measurements and failures remain diagnostic and do not impose a performance threshold on releases.

## Startup and traffic

Use **Launch on login** to register the current executable with the current user's Windows Run key. The registration is an operating-system setting, not a second application configuration. A different executable copy's registration is not overwritten. If the executable is moved, disable the previous registration before moving it. **Hide to tray on login** and **Start proxy on login** are opt-in settings in config.toml and apply only to launches with the startup flag. Save the configuration before signing out. Automatic proxy startup is skipped after a recovery error or without a valid saved selection.

The traffic display uses the upstream shared transport counters. It shows upload and download rates and per-generation cumulative bytes. Starting, switching nodes or detecting a network change resets the counters. These are transport-level values, not application payload, per-destination usage, or total system traffic.

## Node tools

Use **Tunnel test** to measure the time for a Shadowsocks TCP connection and HTTP response from detectportal.firefox.com. It tests the selected node directly, without changing active listeners or using routing ACLs. The HTTP endpoint is not TLS-authenticated; this is a connectivity check, not a security guarantee. **Copy URL** exports credentials to the clipboard. HTTPS subscription import accepts plain or Base64-encoded Shadowsocks URL lists and SIP008 version 1 JSON; it synchronizes nodes belonging to the same HTTPS source without changing manually managed nodes. Select a managed node and use **Refresh selected** to fetch its source again. Unchanged connection profiles retain their local IDs; removed nodes disappear. SIP008 remarks and SIP002 fragments are imported as node names. Provider IDs are validated for uniqueness but are not used as local identity keys. External plugins are unsupported. An invalid or empty response does not replace the list. Manually editing or duplicating a managed node makes it independent. The source URL may contain credentials and is saved in the same plaintext configuration. Stop the local service before importing subscriptions or updating resources.

## Application instance

Only one Silvroute instance may run per interactive Windows session. A second launch displays a native message directing the user to the existing tray instance. The mutex is held for the GUI lifetime and is released by Windows after process termination. This does not replace the separate system proxy recovery lock.

## Architecture

- src/app.rs: Iced message-driven UI and lifecycle state.
- src/config.rs: validation and translation into upstream service configuration.
- src/service.rs and src/generation.rs: dedicated Tokio runtime, listener readiness, cancellation, and lifecycle events.
- src/tray.rs: native Windows tray integration.
- src/proxy.rs: proxy identity, selection, ordering, and batch import.
- src/storage.rs: executable-relative TOML configuration persistence and validation.
- src/routing.rs: protobuf geodata decoding and native ACL compilation.
- src/downloads.rs: bounded HTTPS downloads, subscription decoding, and checksum verification.
- src/system_proxy.rs: recoverable WinINet LAN proxy lease.
- src/startup.rs: opt-in Windows logon registration.
- src/instance.rs: session-scoped application instance guard.
- src/traffic.rs: shared upstream traffic counters and rate sampling.
- src/memory.rs: Windows process memory diagnostics.
- src/probe.rs: bounded encrypted tunnel connectivity timing.
- src/dns.rs and src/dns_engine/: independent DNS configuration, transport, relay, ECS, CNAME validation, cache and provenance.
- src/routing_engine.rs and src/route_policy.rs: native route selection, typed plans and feedback.
- src/outbound/: explicit Direct/Proxy transport, TCP tunnel and HTTP pools over public upstream APIs.
- src/observe/: passive TLS, HTTP Host and QUIC Initial observation.
- src/resources.rs: atomic geodata generation activation.

The UI owns the active worker and allows edits only while it is stopped. A dedicated runtime isolates networking from the GUI, and shutdown disposes of the runtime before another worker can start. Local listeners are loopback-only by design.

## Dependency maintenance

Dependabot checks Cargo and GitHub Actions dependencies every Tuesday at 05:00 UTC, grouping routine updates by ecosystem. All Dependabot updates are eligible for automatic squash merging once the required Validate Windows x64 check passes and the branch is up to date. See the [dependency maintenance policy](.github/dependency-policy.md) for repository settings and rulesets.

## Development

    cargo fmt --package silvroute
    cargo clippy --target x86_64-pc-windows-msvc --all-targets -- -D warnings
    cargo test --target x86_64-pc-windows-msvc --all-targets
    cargo build --target x86_64-pc-windows-msvc

Use English for source code, comments, documentation, and commit messages. Comments should explain invariants, ownership, safety constraints, and non-obvious decisions rather than restating the code. Never log passwords, keys, or share URLs.

## Scope

This is the native V1 client architecture. TUN ingress initially supports manual routing; automatic system routes and DNS ownership need further platform integration and testing.

## License

Silvroute is licensed under the GNU Affero General Public License v3.0 only (AGPL-3.0-only). See [LICENSE](LICENSE). Upstream projects retain their respective licenses; their copyright and license notices must be preserved when distributing binaries.

### TUN ingress

New configurations enable the automatic system tunnel by default. Choose a
Shadowsocks profile and Connect; Disconnect releases the generation. No local
HTTP/SOCKS5 listener is needed. To run a local proxy, explicitly enable
`[proxy].local_proxy`; optionally disable the system tunnel. The selected
configuration must have at least one of these two ingress types. The V1 TOML
schema requires both the local_proxy flag and the tun section. The virtual interface is owned by the same generation as HTTP,
SOCKS5 and DNS. TCP and UDP IP flows enter the native routing engine and
unmodified official Shadowsocks transport directly, without an internal
SOCKS hop or a second policy engine. Captured TCP/UDP port 53 queries always
use the generation's DNS relay, configured Direct/Proxy resolvers, ECS and
provenance state, even when the separate loopback DNS listener is disabled.
The original packet's destination is retained as the response source; it
does not select an arbitrary upstream resolver. The loopback listener toggle
only controls binding of its local TCP/UDP port. Other DNS transports (such
as DoH or DoT) remain ordinary routed traffic.

The generation's synthetic IPv4 DNS peer is the single configured resolver for both
A and AAAA queries. No separate IPv6 DNS configuration is required.
Windows owns IPv6 addresses through IP Helper and waits for preferred DAD
state; macOS owns the utun IPv6 address and temporary service state.
Closing the generation removes owned routes and addresses. Existing
more-specific routes and policy routes can still bypass capture; this is
not a kill switch. For the existing elevated Windows/macOS lease fixtures,
set SILVROUTE_TEST_IPV6=1 on a disposable VM with native IPv6 egress.

Opt in to `[tun].ipv6 = true` to accept native IPv6 TCP/UDP packets with
MTU at least 1280. Automatic mode generates a fresh random /30 from
198.18.0.0/15 and, with IPv6 enabled, a random locally assigned ULA /64
(40-bit global ID). The two usable IPv4 hosts and IPv6 ::1/::2 are the
client and peer. The address plan is generation-owned, never persisted,
and shared by the interface, DNS, ICMP and route lease. Before creating
an interface, existing non-default routes to candidate endpoints cause a
bounded retry (up to eight candidates); route lookup errors fail connection.
This is endpoint conflict detection, not an exhaustive overlapping-subnet
or concurrent-route-change guarantee. IPv6 installs add-only ::/1 and
8000::/1 capture routes.
The selected physical interface must support both IPv4 and IPv6 bound route
lookups; otherwise connection fails without falling back to IPv4-only mode.
Manual mode requires an explicit IPv4 address and, when IPv6 is enabled,
an explicit ULA /64 host ::1 or ::2 in ipv6_address, with operator-owned
IPv6 interface addresses and routes. IPv6 UDP uses the same pinned
routing policy and preserves native IPv6 endpoints; mapped IPv4 replies are
accepted only for IPv4 pins. DNS reply limits account for the actual IP
header (20 bytes for IPv4, 40 for IPv6) and UDP header. Oversized UDP replies
are dropped rather than fragmented. IPv6 extension headers, jumbograms,
link-local scoped endpoints and packets with a zero UDP checksum are not
supported. IPv6 multicast and unspecified endpoints are excluded.

Leave `outbound_interface` empty in automatic mode. Before installing
capture routes, Silvroute selects the same IPv4 egress for two route lookups
and checks interface-bound routing. An ambiguous or unavailable route fails
connection rather than silently choosing another interface. Set an explicit
physical interface override when needed (required in manual mode).
Administrator/root privileges are required. Windows requires
an official signed x64 `wintun.dll` installed beside the executable; it is not
bundled. Linux uses /dev/net/tun; macOS uses an utun device. Automatic
interface addresses are generated on every connection. Manual mode leaves system routes and
DNS settings operator-owned. Route selected IPv4 destinations into the interface
using the OS route manager and remove those routes before stopping or switching.

On Linux, the default `[tun].automatic = true` enables automatic IPv4 capture and
systemd-resolved per-link DNS. Requires root, iproute2, coreutils timeout and a
running systemd-resolved instance used by the system resolver. Leave name empty,
omit address and ipv6_address, retain prefix 30 and MTU at least 576. The kernel allocates a fresh
nonpersistent silvroute interface. Two /1 routes capture ordinary IPv4 traffic
without replacing the physical default; existing more-specific routes take
precedence. The client verifies physical-interface-bound route lookups before
and after installation, and configures the new link's DNS server as the generated IPv4 peer
with the route-only root domain. No resolv.conf edit or other link mutation.
Failure, stop, reconnect and process exit close the device, removing its
routes and per-link resolver settings. A node switch rebuilds the interface;
direct system access can resume during that interval. Other resolver links with
more-specific or equal routing domains may still receive queries. Automatic
mode does not cover application-controlled DNS, policy routing or a
kill switch.

Windows automatic mode uses the same unnamed default IPv4 configuration.
A generation-specific Wintun alias and GUID are generated; its IPv4/IPv6
interface metric is set to 1 and its DNS server to the synthetic IPv4 peer.
Native IP Helper adds two active-store on-link /1 routes, identified by the
adapter LUID. Bound physical egress is checked before and after capture.
The route lease deletes only successfully added entries on failure or stop,
and the fresh adapter is closed with its generation. No physical route or
other adapter DNS configuration is replaced. Windows DNS selection may still
use other adapters or policies; this is not an exclusive resolver guarantee.
The driver must be installed as described above.

macOS automatic mode uses a kernel-allocated utun and the same synthetic
IPv4 peer. It adds two on-link /1 routes using the system route tool and
checks scoped physical route lookups before and after acquisition. A unique
temporary SystemConfiguration Dynamic Store session publishes IPv4 and DNS
service dictionaries without changing persistent preferences or global DNS.
The session removes its temporary keys when closed; the utun descriptor owns
its routes. Readiness requires the synthetic resolver to appear in scutil
--dns. Resolver visibility does not establish exclusive DNS selection.
No automatic fallback to manual mode.

Local ICMP Echo uses the native smoltcp 0.14 IP/ICMP wire representations,
including IPv4 header and ICMP checksums and IPv6 pseudo-header checksums.
The generation's synthetic IPv4 peer answers Echo Requests from its
assigned client address. With IPv6 ingress enabled, the generated IPv6
peer answers Echo Requests from the assigned IPv6 client address. These replies indicate only
local tunnel ingress health, not remote reachability.

Direct ICMP Echo uses kernel ICMP datagram sockets on Linux and raw ICMP
sockets on Windows/macOS, bound to the selected physical interface before
sending. Windows uses IP_UNICAST_IF/IPV6_UNICAST_IF, macOS uses
IP_BOUND_IF/IPV6_BOUND_IF. Raw sockets use randomized wire identifiers and
sequences, with no external ping process or unbound fallback. Numeric targets use the shared
non-TCP routing policy, including conservative DNS provenance. Proxy targets
are never sent via this path. Native smoltcp verifies the reply's checksum,
identifier, sequence, payload and address family; the kernel socket's actual
remote source must match the target. The original TUN identifier is restored
only after a matching reply. A three-second deadline and bounded control
queue keep ping requests from blocking TCP/UDP; overload drops ICMP requests.
IPv6 requires the virtual address described above (automatic or manual).
The reconstructed packet has a local hop limit, not the remote TTL. Linux
CI exercises the kernel ping socket in an isolated namespace using loopback,
not a public internet endpoint. Windows/macOS have packet correlation
tests and an opt-in elevated kernel loopback test. Set
SILVROUTE_ICMP_TEST_INTERFACE to the actual loopback interface name
(macOS lo0; Windows name accepted by if_nametoindex), then run
`cargo test --locked --bin silvroute tun_ingress::icmp::direct::tests::privileged_raw_echo_uses_bound_kernel_socket -- --ignored --exact --nocapture`
with administrator/root privileges. On Linux the isolated namespace test
enables ping sockets only for its own effective group; production never
changes ping_group_range. Linux installations must already permit ping
sockets for the client process.

Ingress and egress enforce the actual generation TUN MTU. For oversized
valid packets addressed from the designated virtual client, the local
gateway reports IPv4 Fragmentation Needed (DF set) or IPv6 Packet Too Big
with the actual local link MTU. Errors quote the original packet and are
bounded to 576/1280 bytes, respectively (or the smaller IPv4 interface MTU).
Invalid packets, other ICMP errors, unsupported fragments and ambiguous
addresses are dropped, not answered. This is local MTU feedback, not
end-to-end remote PMTUD. Remote transport errors and oversized inbound UDP
responses do not establish a trustworthy remote path MTU; no fabricated
remote error or Direct fallback is emitted.
Standard Shadowsocks cannot carry raw ICMP. The netstack adapter continues
to serve TCP/UDP, without blanket ICMP auto-replies.

System proxy mode and TUN mode are mutually exclusive. The optional local
listeners may coexist with TUN without enabling system proxy. This is an
OpenVPN-like client experience over Shadowsocks TCP/UDP, not a raw IP
tunneling protocol or an OpenVPN server-compatible client. Other non-TCP/UDP traffic,
fragmentation, zero-length UDP responses (the IP stack currently omits them),
Windows driver packaging remains outside this stage.
Linux CI exercises IPv4 and dual-stack route ownership in disposable network namespaces
and unit-tests the per-link DNS command sequence. Desktop systemd-resolved
integration and privileged Windows/macOS device operation still require
interactive validation. Windows CI checks native route construction and
transaction rollback without changing runner routes. For the real Windows
lease test, use an elevated disposable VM with an absolute path to a trusted
official x64 Wintun DLL:

```powershell
$env:SILVROUTE_DISPOSABLE_WINDOWS_VM = "1"
$env:SILVROUTE_WINTUN_DLL = "C:\path\to\wintun.dll"
cargo test --locked --bin silvroute tun_windows::tests::privileged_windows_capture_lease -- --ignored --exact --nocapture
```

The privileged test modifies the VM's active routes and must not run on a
normal desktop or CI host. It checks repeated acquisition and cleanup, not
end-to-end system resolver preference. On an elevated disposable macOS VM,
the analogous test checks route acquisition, resolver publication and cleanup:

```sh
sudo env SILVROUTE_DISPOSABLE_MACOS_VM=1 "$(command -v cargo)" test --locked --bin silvroute tun_macos::tests::privileged_macos_capture_lease -- --ignored --exact --nocapture
```

Build and run only inside a disposable VM with a working physical IPv4 route.
Ordinary macOS CI tests the dictionary and route parsing without modifying
system settings.


### Linux Kill Switch (opt-in)

Set `[tun].kill_switch = true` with automatic TUN enabled, or enable it in the
Linux desktop controls. Requires root/CAP_NET_ADMIN, nftables, and a kernel
supporting inet output base chains. Windows and macOS reject this option.
Before connection starts, Silvroute atomically creates its own
`inet silvroute_guard` table with a default-drop local output chain. It never
flushes other tables. Ordinary IPv4 and IPv6 output is permitted only over
loopback, the current owned TUN index with its Silvroute interface-name
prefix, or sockets carrying the worker's random
nonzero firewall mark. Official transport, native DNS/bootstrap and Direct
ICMP use that mark; this preserves explicit Direct routing, not a proxy-only
policy. Narrow DHCPv4/v6 and IPv6 neighbor discovery/router solicitation
exceptions allow network configuration. Neither established connections nor
a UID-wide exception bypasses the filter.

The filter outlives each generation. The permitted TUN index is cleared
before runtime shutdown and installed only after the next generation binds.
Exhausted reconnect or other terminal failure keeps the filter active until
Disconnect/Quit; no automatic unprotected fallback. Normal disconnect
removes the owned table after transport shutdown. A crash, SIGKILL, failed
cleanup, or ambiguous nft command outcome may leave the table installed.
An existing table prevents acquiring another guard. After confirming that
no Silvroute worker is running, inspect and remove **only** the owned table:

    sudo nft list table inet silvroute_guard
    sudo nft delete table inet silvroute_guard

This is local IP output protection in the client's network namespace, not a
system-wide security boundary against privileged processes, packet sockets,
other namespaces, forwarded traffic or administrator firewall changes.
Existing firewall rules may independently block permitted traffic; rules or
policy routing that rewrite/reuse the mark can interfere with protection.
Loopback traffic and the listed network-control exceptions remain permitted.
The test runs in a disposable namespace; real desktop firewall coexistence
and Windows/macOS protection remain separate acceptance work.
