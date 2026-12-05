# Development roadmap

SR Windows is pre-release. Milestones are implementation/verification order, not staged releases. Keep the original upstream version and wire protocol. Commit and push directly to the respective branches. Do not add legacy SR Windows configuration migration or dead configuration fields.

## Invariants

- The general-purpose core retains its pre-extension behavior when the feature or runtime extension is not enabled. The fork exposes opt-in generic hooks; the application owns learning and product policy.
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
| M2 Passive metadata | Partial | Robust bounded ClientHello across TCP segments/records; ECH outer-name handling; HTTP Host and QUIC Initial metadata. First-connection sniffing only with a documented handshake contract; never rewrite a destination silently. |
| M3 Single-source resolver | Partial | One configured source per route and both address families retained, per-source cache/TTL, same-source address selection, request coalescing, negative cache and failure classification. Preserve local CDN placement. Optional DNSSEC validation without assuming unsigned answers authentic. |
| M4 Local adaptive policy | Partial | Independent lightweight models, contextual feature hashing, calibrated uncertainty and restricted exploration; use only actual path evidence, separate transport/DNS failures from application unknowns. LRU/TTL history, EWMA and bounded optimizer state. |
| M5 Network lifecycle | Not implemented | Network and node identity, epoch-scoped cache/model invalidation, no stale observations following node switch. |
| M6 TUN / GeoIP | Optional scope, not implemented | Dedicated TUN inbound, routing loop prevention, IPv4/IPv6, DNS handling and rollback, privilege/driver/distribution review. Do not add GeoIP before TUN. |
| M7 UI / diagnostics | Partial | Explain route reason, aggregate direct/proxy traffic and DNS/cache/model counters, editable current schema, reset history/model. |
| M8 Release validation | Not complete | Real-network DNS interference/CDN/ECH/QUIC/IPv6 tests, compatibility matrix, throughput and memory benchmarks, packaging/security review. |

## Current architecture boundary

TCP learns only on explicitly enabled policy; UDP uses rules/default with an association-local egress pin. DNS relay resolves by rule/default, not a port-specific exploratory model. A separate application DNS request cannot currently be reliably tied to a subsequent IP-only connection. Extension mode no longer uses the legacy last-answer reverse IP hint. TTL-bounded provenance only tightens routing to proxy for a remote or ambiguous answer; it does not authorize direct access or recover a hostname. Explicit IP rules still take precedence. Expired or absent hints fall back to configured policy. This is not a guarantee of DNS-to-flow identity or DNS authenticity. No DNS authenticity or application success can be inferred solely from transport observations.

## Engineering budgets (targets, not measurements)

- Local decision P99 <= 100 microseconds, cache hit <= 1 microsecond.
- Extra adaptive engine memory <= 16 MiB, weight/optimizer state <= 64 KiB.
- Steady-state forwarding throughput loss <= 1%.
- Zero cross-source DNS lookups per resolution, zero non-TUN GeoIP loading, zero MITM/replay.
- CI: formatting, Clippy, tests, Windows x64 link and opt-in/default core isolation.

Current focus: finish M1/M3 failure classification and resolver cache/coalescing, then extend bounded passive metadata and learning. TUN is not assumed mandatory for the first release.
