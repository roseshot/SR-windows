# Development roadmap

SR Windows is pre-release. Milestones are implementation/verification order, not staged releases. Keep the original upstream version and wire protocol. Commit and push coherent work packages directly to SR Windows. The core is sourced from an independently selected official upstream tag and a repository-owned patch series. Validate candidate releases using the unchanged series and record the resulting build tree; promote only tested selections. Do not maintain a separate fork dependency. Patch only additive routing modules, narrow explicit opt-in hooks and regression tests; the only manifest exception is the opt-in routing feature. Do not change existing upstream implementations or public signatures for unrelated fixes. Leave upstream dependency versions, deployment units and unrelated packaging unchanged. Validate the pinned core before considering a package complete. Do not add legacy SR Windows configuration migration or dead configuration fields.

## Invariants

- The general-purpose core retains its pre-extension behavior when the feature or runtime extension is not enabled. The patch set exposes opt-in generic hooks; the application owns learning and product policy.
- Select the egress before DNS. No dual-source lookup, cross-source DNS racing or automatic cross-source retry for a resolution. Direct uses the configured local source, proxy preserves the target hostname for server resolution. A/AAAA requests and retries to the same source are allowed. Bootstrap is separate from target resolution.
- DNS answers are not assumed authentic, including DoH/DoT answers. A difference between CDN addresses is not evidence of hijacking.
- No TLS termination, root certificate installation, ECH downgrade, application payload decryption or replay. Passive metadata only.
- GeoIP belongs to a future TUN-only inbound. No GeoIP in SOCKS, HTTP or DNS relay configuration or resources. GeoSite is optional.
- Local bounded learning only; no external ML runtime, telemetry upload or persistent hostname history by default.

## Implementation and acceptance

| Workstream | State | Acceptance |
| --- | --- | --- |
| M0 Core compatibility | Verified at previous baseline | Original constructor and ACL behavior with feature off/on; minimal local build and Windows tests. Re-run on every pinned core revision. |
| M1 Routing and DNS ownership | In progress | Typed per-connection decision and reason, consistent default policy, unified DNS endpoint configuration, bounded per-destination UDP egress pin. Conservative TTL-bounded DNS provenance now prevents direct promotion by shared IP; adaptive candidate unavailability and numeric TCP failure are separate signals. Remaining: authenticated flow identity is unavailable, detailed DNS outcomes and route diagnostics. |
| M2 Passive metadata | Partial | Bounded TLS ClientHello across TCP segments/records, early buffer release, ECH exclusion and parser tests implemented. Remaining: HTTP Host and QUIC Initial metadata, meaningful SNI feedback and global sniff memory budget. First-connection sniffing only with a documented handshake contract; never rewrite a destination silently. |
| M3 Single-source resolver | Partial | Adaptive direct path now has resolver-scoped singleflight slots, bounded A/AAAA candidates, TTL-positive cache, short failure suppression, typed failures and bounded same-source pre-payload dials. Remaining: unify ordinary direct and relay caching, authoritative negative caching, detailed response error semantics and optional DNSSEC validation without assuming unsigned answers authentic. |
| M4 Local adaptive policy | CI verified | Separate 4096-weight AdaGrad logistic models, exact host/port LRU history with TTL and aging epochs, bounded fractional Bayesian reward evidence, direct dial EWMA, evidence-gated rate-limited exploration, SNI mismatch restriction, DNS/transport separation. Model/history allocation is lazy and disabled entirely when exploration is unauthorized. Remaining: empirical calibration, workload benchmarks and time-epoch tagging of observations within a network generation. |
| M5 Network lifecycle | CI verified | Best-effort local Windows adapter fingerprint, unknown-network direct-learning gate, one active runtime/model generation, full cache/UDP/observer disposal on network or node change, system proxy lease continuity, UI flow reset. Remaining: real network transition and memory benchmarks, finer identity detection. Existing connections must reconnect; no inactive models retained. |
| M6 TUN / GeoIP | Optional scope, not implemented | Dedicated TUN inbound, routing loop prevention, IPv4/IPv6, DNS handling and rollback, privilege/driver/distribution review. Do not add GeoIP before TUN. |
| M7 UI / diagnostics | Partial | Process private bytes, sampled private peak, working set and OS peak; aggregate adaptive decisions and DNS/dial/two-way feedback counters; generation-reset traffic display. Remaining: explicit ACL/DNS/UDP route explanations, cache statistics and manual history reset. |
| M8 Release validation | Not complete | Coordinated tagged release of the client, patched Windows/Linux services and exact patched source;  Real-network DNS interference/CDN/ECH/QUIC/IPv6 tests, compatibility matrix, throughput and memory benchmarks, packaging/security review. |

## Current architecture boundary

TCP learns only on explicitly enabled policy; UDP uses rules/default with an association-local egress pin. DNS relay resolves by rule/default, not a port-specific exploratory model. A separate application DNS request cannot currently be reliably tied to a subsequent IP-only connection. Extension mode no longer uses the legacy last-answer reverse IP hint. TTL-bounded provenance only tightens routing to proxy for a remote or ambiguous answer; it does not authorize direct access or recover a hostname. Explicit IP rules still take precedence. Expired or absent hints fall back to configured policy. This is not a guarantee of DNS-to-flow identity or DNS authenticity. No DNS authenticity or application success can be inferred solely from transport observations.

## Engineering budgets (targets, not measurements)

- Local decision P99 <= 100 microseconds, cache hit <= 1 microsecond.
- Windows client process memory budget: 32 MB (32,000,000 bytes) of private committed memory in representative steady-state operation, including GUI, embedded core, routing resources, models, caches and connection buffers. Report working set and peak private bytes separately. This is a performance acceptance target, not a hard OS allocation limit.
- Retain the current 64 KiB model/optimizer footprint as a baseline; prefer compact indexes, lazy allocation, shared immutable data, bounded caches and prompt buffer release. Prioritize measurement and reduce retained history, DNS cache and inactive network/model state as necessary to meet the total process budget. Do not expand capacity without measured headroom. Preserve correctness and routing/privacy invariants under memory pressure.
- M5/M7/M8 must measure memory at idle, after rules load, during representative concurrent TCP/UDP traffic, after network/node switches, and after repeated start/stop cycles. Record workload, duration, steady-state and peak values; investigate sustained growth and bound per-connection/per-network retained state. TUN requires separate workload measurements when implemented. Standalone server/service programs are outside the client budget.
- Steady-state forwarding throughput loss <= 1%.
- Zero cross-source DNS lookups per resolution, zero non-TUN GeoIP loading, zero MITM/replay.
- CI: formatting, Clippy, tests, Windows x64 link and opt-in/default core isolation.

Current focus: M4/M5/M7 passed full CI at 9b83dce. Measure release GUI/core idle and 16-connection synthetic direct TCP baselines automatically on main, without cancelling a running main measurement on new pushes. The compiler reads GeoSite by category rather than materializing the whole database. Representative rules/traffic, transition peaks and 32 MB acceptance remain unmeasured. Continue memory profiling and M1/M3 integration. Continue M1/M3 resolver and diagnostics integration without cross-source lookups. TUN is not assumed mandatory for the first release.
