# Silvroute V1 — native architecture

Silvroute is exclusively a TUN-first desktop Shadowsocks network client with
an OpenVPN-like connection lifecycle, not an OpenVPN-compatible protocol.
Server implementation,
modification, standalone validation, packaging and deployment are out of scope.
Official upstream peers are disposable fixtures for client interoperability,
not products maintained or distributed by Silvroute.

The single V1 delivery goal is zero upstream modifications. Silvroute owns the
routing engine, resolution, DNS relay, inbound protocol handling, egress
selection, observation and service lifecycle. Use unmodified official
Shadowsocks protocol, cryptography, transport and session primitives through
public APIs. Never apply source patches, dependency overrides, forks or
Silvroute-specific upstream features. Do not maintain legacy execution,
migration or compatibility layers. Deliver the coherent V1 implementation,
tests, documentation and build changes in one direct main commit, without
intermediate commits, pull requests or development branches.

## Architecture

- One application crate, one process, one active networking runtime and one
  service generation. Bind all listeners before reporting readiness. Node
  changes and network identity changes discard the old runtime and its tasks.
- The primary ingress is the generation-owned system tunnel. Native HTTP,
  SOCKS5 and DNS loopback listeners are optional. Local authentication and
  UDP control connection ownership stay within Silvroute.
- Try all eligible Direct TCP candidates in plan order until connected, using
  native transport outcomes rather than artificial dial budgets. Preserve TCP
  half-close semantics, including EOF before encrypted payload. Reuse official
  encrypted TCP copy, UDP association/session handling and flow counters,
  without an extra forwarding hop.
- Native DNS candidate resolver, ECS, CNAME validation, cache, relay and
  provenance. Bootstrap uses the selected Direct resolver independently.
- Native passive TLS ClientHello, first HTTP Host and QUIC Initial observation.
  Adaptive feedback uses generation and epoch checks. No packet rewriting,
  TLS termination, application decryption, payload retention or telemetry.
- Native Hyper HTTP connection pools with official TLS transport. Select a route
  before each request; reuse only a matching egress and target plan, and retry
  unsent requests with the original plan.

## Invariants

- Decide before DNS; no joint lookup, racing DNS sources, or cross-source
  retry. Direct A/AAAA and retries use only the configured Direct endpoint.
  Initially proxied domains remain names for the remote server to resolve.
  Authorized Direct candidate lookups may produce a numeric proxy target
  through explicit Proxy CNAME aliases or the optional GeoIP CN gate.
- Validate complete DNS transactions consistently. Traverse the finite CNAME
  answer graph without a fixed hop limit; reject cycles and conflicts, and
  merge duplicate addresses using the shortest TTL.
- Candidate DNS singleflight tracks every live key regardless of cache retention
  pressure. Waiters share the actual resolution outcome, with no separate
  lock-wait admission deadline. Only inactive cached results may be evicted.
- Keep DNS provenance TTL-managed without dropping live observations at a fixed
  IP count; expired records are reclaimed on access and update.
- Rule priority is explicit domain rules, conservative IP provenance, then
  authorized TCP adaptive decision or default. The optional CN gate loads the
  upstream compact DAT as merged IPv4 `u32` and IPv6 `u128` intervals and
  uses allocation-free binary search; PRIVATE is not a Direct authorization.
  Explicit Proxy aliases
  override Direct candidates; DNS observations cannot authorize Direct.
- UDP uses immutable route pins for live association destinations. Closing
  the control stream cancels outstanding route resolution. DNS TCP and UDP
  progress independently using normal asynchronous socket backpressure.
  No artificial connection, request, destination, or throughput quotas.
  Retain protocol validation, user-configured routing policy, and ordinary
  network I/O and idle-lifecycle semantics. No TCP learner decisions for UDP
  or DNS relay.
- Unknown network identity never authorizes learned Direct access. Models,
  DNS caches, UDP pins and observations are scoped to the active generation.
  Retain Windows system proxy lease continuity and rollback on errors.
- TUN is the primary system network ingress; new configurations default to
  automatic IPv4 route/DNS ownership with automatic egress selection before
  each generation. HTTP/SOCKS5 listeners are explicitly optional and disabled
  by default. Connect/disconnect owns the generation; do not silently fall
  back to local proxy mode when system capture fails.
  TUN shares the same routing engine, DNS relay and
  transport as SOCKS5/HTTP. Captured TCP/UDP port 53 always uses the shared
  generation DNS relay, independently of loopback DNS listener enablement;
  its selected upstream is never the arbitrary captured destination. The IP
  stack terminates TCP/UDP only; it does not own policy. Explicit physical-interface binding protects egress from capture.
  Native IPv6 TCP/UDP ingress is opt-in with MTU >= 1280. Automatic mode
  generates a random IPv4 /30 and IPv6 ULA /64 per generation, shares
  the address plan with DNS and ICMP, retries endpoint route conflicts, and
  owns two add-only IPv6 /1 routes on all three
  platforms; require physical IPv6 route availability and verify capture.
  Manual mode uses operator-owned IPv6 addresses/routes. Reject unsupported extension headers, fragments,
  jumbograms and scoped link-local endpoints before stack dispatch.
  Normalize IPv4-mapped UDP responses only into IPv4 pins; preserve native
  IPv6 pins and reject cross-family, unrelated and wrong-egress replies.
  DNS UDP truncation and reply limits account for the actual IP family.
  Native smoltcp IP/ICMP wire representations terminate Echo Requests
  only at the designated local virtual peers, with verified checksums.
  Never fabricate remote ping success or fall back from Proxy to Direct.
  Direct Echo uses interface-bound Linux kernel ping sockets or Windows/macOS
  raw ICMP sockets after the shared numeric non-TCP policy decision; reply
  correlation precedes reconstruction with smoltcp. Raw sockets use
  independent randomized wire identities. Bound only ICMP control work, not
  TCP/UDP admission. Enforce the actual TUN MTU on both packet directions.
  Generate local IPv4 DF/Fragmentation Needed and IPv6 Packet Too Big only
  from validated oversized ingress frames, quoting the original packet.
  No ICMP errors in response to ICMP errors; never invent a remote PMTU.
  Privileged Windows/macOS Echo and end-to-end PMTU error propagation remain
  separate acceptance work.
  Linux automatic IPv4 capture is the default and owns a fresh nonpersistent TUN
  link, two add-only /1 routes and systemd-resolved per-link DNS. Closing the
  link removes its routes and DNS state; the physical default and other links
  are never overwritten. Check physical bound egress before and after capture.
  Windows automatic capture owns a generation-specific Wintun adapter, its
  interface DNS and two active-store IPv4 /1 routes. Native IP Helper adds
  routes and the lease removes only successfully created rows by LUID.
  Physical egress is checked before and after acquisition. macOS automatic
  capture owns a new utun, add-only IPv4 routes and temporary Dynamic Store
  service keys; resolver publication is checked before readiness. Manual
  routing remains available on all three platforms. Linux privileged namespace
  tests cover acquisition, conflict rollback and repeated device lifetimes.
  Windows and macOS have unprivileged contract tests and opt-in privileged
  disposable VM tests. Real desktop DNS validation, privileged Windows/macOS dual-stack capture
  and driver packaging remain separate acceptance work. General IP-only GeoIP remains out of scope. No claim of
  DNS authenticity, full-system leak prevention or verified application success.
- Existing configuration schema only; no legacy migration.

- Optional Linux output protection uses an independent nftables lease across
  generations, a random worker socket mark, an atomically updated TUN index
  set with a Silvroute name-prefix constraint and default-drop IPv4/IPv6 output. Preserve explicit Direct routing and
  narrow network configuration exceptions. Terminal failures stay blocked
  until disconnect; crash recovery is explicit owned-table removal.
  Windows/macOS protection and real firewall coexistence remain unverified.

## V1 acceptance

The architecture is complete only when the source tree contains no upstream
patches or source overrides; Cargo resolves the exact official dependency and
the official checkout used by fixture and packaging jobs remains clean.
Preserve native Windows x64, Linux x64/ARM64 and macOS ARM64 builds and tests.
Run formatting, Clippy, shared unit tests, native linking and named loopback
HTTP/SOCKS5 TCP/UDP/DNS regressions, including independent ECS, authentication,
CNAME, same-source retries, server-stop isolation and association lifetime.
Run client memory, decision-latency and paired throughput diagnostics only
when explicitly requested via manual workflow dispatch with memory_baseline.
Keep development, scheduled and release validation free of performance runs.
Report actual phase outcomes separately from functional validation;
failed or skipped measurements do not establish performance. Earlier patched-core
measurements are historical and do not establish V1 performance. Optimize only
against measured bottlenecks; no hard performance threshold on shared runners.

Cross-platform best-effort network change detection excludes the generation's
TUN adapter, debounces two matching samples, and performs bounded cancellable
recovery with fresh egress and addresses. Linux/macOS learned Direct promotion
remains disabled; macOS gateway/DNS-only changes and Linux DNS-only changes
are not detected. Desktop integration remains conservative where not implemented; X11/XWayland is the initial Linux backend. macOS desktop
behavior still needs interactive testing. Future features must extend native
modules without reintroducing upstream source changes.

## Official dependency and release

The exact official Git revision is pinned in Cargo.toml and Cargo.lock. Candidate validation uses an isolated checkout and can
update only the disposable client manifest/lockfile; never modify official
source. Promote candidates deliberately after testing. Tagged packaging requires
the full validation workflow, exact client asset sets, matching archive metadata and
PE/ELF/Mach-O architecture checks. Publish only Silvroute client archives (Windows ZIP, Linux/macOS TAR.GZ),
with licenses and example configuration embedded, plus checksums. Users obtain
standard Shadowsocks servers independently. No Actions artifacts are stored;
upload only to an incomplete draft release and never publish automatically.
