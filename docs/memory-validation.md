# Windows client memory validation

Approximately 32 MB of private committed memory in representative steady-state
operation is a soft reference for the entire Silvroute process, not a runtime
limit or release criterion. Record actual samples, not model-size estimates.
Working set and transient peaks are reported separately. Investigate sustained
growth and regressions when useful.

## Procedure

Build an optimized Windows x64 client, fetch the pinned dependency with scripts/fetch-official-source.py, build an unmodified official peer only for the client workload, and
run the executable on a real Windows desktop. Use a test profile and a controlled
server and resource data set. Do not enable the system proxy merely to benchmark.

In PowerShell, find the PID using `Get-Process silvroute`, then run:

```powershell
./scripts/measure-memory.ps1 -ProcessId 1234 -Phase idle -WarmupSeconds 15 -Samples 60
```

Replace 1234 with the actual PID. The sampler writes per-phase CSV and JSON in
memory-results/; private bytes, sampled maximum, P95 and kernel peak working set
are separate. First, last, minimum and last-minus-first private bytes are
reported alongside P95 and maximum; the delta describes the sampled interval,
not an allocator leak. The same sampler is used for all phases; it reports actual
measurements without imposing a memory threshold.
Use a distinct phase name per run; the script overwrites a phase's previous files.

| Phase | Workload |
| --- | --- |
| idle | GUI visible, no worker, 60 seconds |
| tray | GUI hidden, no worker, 60 seconds |
| core-idle | Worker started, no traffic, 60 seconds |
| rules | Worker with representative GeoSite categories loaded, 60 seconds |
| active | Controlled concurrent TCP and UDP workload, 120 seconds after warm-up |
| switches | Repeated node/network switches; sample through transitions |
| post-switch | After reconnect and steady workload, 60 seconds |
| post-stop | After repeated start/stop cycles, worker stopped, 60 seconds |

Keep the workload details (OS, build commit, official dependency revision, GeoSite file size
and selected categories, connection counts, traffic duration, concurrency,
adaptive/DNS flags) alongside results. Check both direct and proxied flows
without creating cross-source DNS requests. Do not record real domain history,
credentials or payload. Compare post-stop/post-switch memory against earlier
phases to detect sustained growth. Use a controlled server and an externally
driven workload; this sampler does not generate network traffic.

Windows client performance diagnostics are strictly opt-in: manually dispatch
Platform Validation with memory_baseline enabled (default false). Pushes, pull
requests, scheduled checks and release validation do not run these diagnostics.
The diagnostic steps reuse the optimized client and official loopback test peer
already built by functional validation, including a sampler smoke test against PowerShell. It builds
an optimized release client and samples isolated processes: unconfigured GUI
idle, configured core idle with adaptive learning enabled and exploration off,
and a third idle process with 20,000 selected synthetic GeoSite rules (10,000
suffix direct and 10,000 exact proxy) out of 100,000 domains. The deterministic
fixture's size, SHA-256 and category counts are recorded alongside samples.
The test confirms the configured TCP listeners belong to the sampled process.
No system proxy setting is changed; the synthetic profile targets loopback. The
results and the selected dependency revision are printed in the CI job log. The
job summary records the client commit, dependency revision, Rust version, runner
architecture, logical CPU count and actual outcome of every diagnostic step.
Each step has a finite execution deadline. Failed or skipped diagnostics are
reported explicitly and are not evidence of an achieved performance target.
CSV/JSON samples stay on the runner; no Actions artifacts are created. These are
baselines only: CI desktop behavior, representative rules and real traffic differ
from actual use. Diagnostic step failures are visible in the log but do not
block release packaging. Main and tagged validation keep functional tests and
the exclusive DNS-source loopback regression.

The same CI run also starts a separate, unconfigured-directory release instance
with explicit default direct routing and no adaptive learning or DNS relay. A
Python standard-library loopback echo fixture exercises 16 simultaneous SOCKS5
TCP connections, verifies both directions on every exchange, and records actual
process memory during traffic. The workload JSON records counts, bytes and
duration. This is a controlled direct TCP regression, not a representative
proxy/UDP workload or a production memory claim.

An additional mixed proxy workload uses a standalone ssserver built from the same verified upstream tree (server feature only, debug build; only client memory is measured). It runs 16 SOCKS TCP connections and 8 UDP associations concurrently through AEAD aes-256-gcm to loopback echo fixtures. Every exchange checks returned payload and UDP source address. Stopping ssserver while both echo fixtures remain alive must break a new TCP tunnel and an existing UDP association; the SOCKS listener must still answer. This negative control checks that the workload did not bypass the server. The release-proxy-tcp-udp summaries are printed in the job log. No joint DNS lookup, real credentials, remote targets or system proxy changes are used. It does not cover domain resolution, AEAD-2022, real-network loss or representative GeoSite loads.

The lifecycle regression also exercises three worker start/stop cycles and three
node switches per cycle. Weak flow-counter references must become unreachable
when a generation is replaced or stopped. This is an ownership regression, not
proof of allocator or full-process memory reclamation. Real network transitions,
production GeoSite categories and post-stop private bytes still require desktop
measurements.

## DNS source isolation integration

The release client is tested against a disposable official ssserver with two independently
counted loopback DNS fixtures. Explicit direct/proxy selectors and unmatched
names under both defaults, A/AAAA, inbound TCP/UDP, NXDOMAIN, SERVFAIL and
delayed answers are exercised. Each fixture returns a distinct reserved IP.
The test checks response ID, question, type, answer and RCODE, requires at least
one query at the selected source and zero at the other, and checks again for
late requests after client shutdown. Same-source UDP/TCP retry is permitted. The functional concurrency regression crosses the former fixed TCP limits,
verifies both Direct and Proxy UDP queries retain source isolation, and checks
TCP reuse and recovery after EOF. The test count is not a runtime quota or
performance target; it runs with ordinary functional validation.
The test records 16 synthetic cases in dns-source-validation.json. This does not
authenticate public DNS or cover real network interference, DNS candidate
timeouts, or direct exploration; those remain separate validation items.

## Explicit Direct domain GeoIP validation

A feature-on core regression queries a real loopback TCP DNS fixture and asserts
numeric outbound selections for mixed CN/non-CN candidates, foreign-only IPv4,
CN IPv6, cached results across ports, private-only answers, disabled policy,
explicit proxy and unknown/IP-only targets. It verifies the GeoIP-only policy
does not enter the ML decision path or change the configured default route.
No public destination is dialed. This verifies the selection boundary, not
actual public-network forwarding or SOCKS/HTTP UDP/TCP payload delivery.

A fourth release idle measurement uses the existing synthetic GeoSite fixture
and 10,000 disjoint synthetic CN /24 prefixes, with direct_geoip enabled.
Fixture hashes, counts and sample results are saved. No destination traffic is
generated by this phase. Actual GeoIP active traffic and production database
compatibility remain to be measured.

## AEAD-2022 combined memory workload and candidate response safety

The existing encrypted workload additionally runs with 2022-blake3-aes-256-gcm,
a freshly generated random 32-byte fixture key, 20,000 synthetic GeoSite rules, 10,000
synthetic GeoIP CN prefixes, DNS relay enabled and adaptive enabled with
exploration disabled. TCP/UDP payload and server-stop negative controls are
unchanged. Targets remain numeric loopback; this measures the loaded feature
combination, not named GeoIP traffic, actual learning or DNS resolver traffic.

The candidate parser indexes DNS answer owners and accepts a non-cyclic single
CNAME path and terminal reachable A/AAAA records, without a fixed hop limit.
It caps TTL by traversed aliases and duplicate records, rejects conflicting
aliases and alias/address coexistence, and retains every eligible distinct
address. It never follows an alias with a new query. Validated aliases are checked against explicit domain ACL rules; any
Proxy hit forces numeric proxy egress for the authorized direct candidate
path, including a CN result. A Direct alias cannot override GeoIP or promote
an initially proxied target. Relay provenance can tighten but never authorize
direct. Cached candidate answers retain the Proxy decision bit, not alias
names. Ordinary explicit Direct rules also use this path without GeoIP; the
cache separates local-eligible and public-only resolution modes, and a Proxy
alias always requires a public candidate. Alias-only response TTL also limits
the combined cache entry. The real TCP DNS fixture tests both modes and
private-only Proxy alias rejection. Default-direct unmatched domains now use the same CNAME-aware candidate path without applying GeoIP. The resolver uses a connected UDP socket first (350 ms budget) and falls back to TCP at the same endpoint on truncation, transport or response-correlation failure, within the existing total family timeout. Valid DNS error responses and rejected alias chains are not retried. A local UDP/TCP fixture tests successful UDP-only resolution and truncated-response fallback, and the explicit-domain fixture now tests unmatched default-direct names. New tests exercise explicit alias matches, conflicts, unrelated aliases
and repeated cached port selection. Wire-format regressions cover these cases; this is not DNS authenticity
or DNSSEC verification.

## Recorded baseline (historical, before the zero-patch V1 architecture)

Commit c074ff6 (Windows Validation run 47520394098) measured 7,798,784 private
bytes at GUI idle and 8,646,656 at core idle, both sampled maxima and P95.
Peak working sets were 27,480,064 and 28,811,264 bytes respectively. Both pass
the 32,000,000-byte private budget for those isolated idle phases. These values
are not representative active-load or production GeoSite measurements.

Commit 53e3616 (Windows Validation run 47521586699) passed all 50 client tests,
feature isolation and Linux x64/arm64. Maximum sampled Private Bytes: GUI
7,786,496; core 8,486,912; 20,000 synthetic GeoSite rules 11,259,904; 16 direct TCP
9,158,656; 16 encrypted TCP + 8 UDP 10,620,928. All five isolated phases were
within 32,000,000 bytes, and the server-stop negative control passed.

## Build identity and historical measurements

The reusable validation workflow resolves the application lockfile once and uses
--locked for its subsequent builds. It records the lockfile hash, dependency revision and compiler versions in the CI log. The committed client
Cargo.lock was recovered from two successful independent no-artifact runs
47525191821 and 47525499405; both copies were byte-identical and independently
hashed to ea4f7406fb3177d293db7be5d36bcbead826dbb83dc7c10f8c9387428fd37dff.
It contains 484 package entries. Selected CI and release builds require it
and use --locked; candidate upstream checks may resolve a new lockfile only
in their isolated checkout. No automatic lockfile changes on main. GitHub Actions artifacts are not used. Each validation
job independently verifies the unmodified official upstream checkout against the pinned or resolved candidate revision
against the prepare job output. Candidate dependency resolution differences
cause a failure, not silent divergence.

Performance reports are diagnostic only. The standalone evidence checker and
mandatory memory phases have been removed; the workloads themselves still check
payloads, DNS ownership and server dependency. No memory or throughput number
blocks packaging. The selected-version validation and tagged release builds use
the exact Rust version in upstream/rust-toolchain.txt; candidate checks may use
current stable. Runner and native linker versions are not pinned, so
bit-for-bit reproducibility is not claimed.

Commit 465b5dc (run 47523082289) passed all 52 client tests, six controlled
memory phases and the 16 DNS cases with zero cross-source queries. GeoSite idle
was 11,124,736 private bytes; GeoSite+GeoIP idle 11,583,488. The observed
difference between these isolated runs was 458,752 bytes.

## Local decision latency

The ignored route_latency_benchmark test is run explicitly in an optimized
Windows test binary. Each case warms up with 2,000 decisions and records
20,000 individual samples (P50, P95, P99 and maximum in nanoseconds), including
clock overhead, with no external network or Actions artifact. It covers the
clock floor, exploration disabled, cold authorized learner, known destination
with all 2,048 history slots populated, a full-history miss and the exact
history-cache touch including recency-index maintenance. Synthetic feedback
populates the learner; no real hostname history is stored. Decisions are
checked for stability during sampling. The known destination's actual
decision is logged rather than forced to Direct.

Compare decision P99 against 100 microseconds, and history cache touch P99
against the 1 microsecond target. These are diagnostic benchmarks, not a
hard timing gate on shared runners. The history cache measurement is not the
DNS candidate cache, whole ACL path, contention, or end-to-end throughput.
Two successful independent runs (47525977994 and 47527113751) measured P99
respectively: clock floor 100/100 ns, exploration disabled 100/100 ns, cold
model 200/100 ns, full-history known 900/500 ns, full-history miss 400/200 ns,
history touch 400/300 ns. Both meet the local goals, not the whole-route
or throughput target. The latter run used committed Cargo.lock and passed
all five jobs and seven controlled memory phases (maximum 18,014,208 private
bytes), with zero cross-source DNS queries.

Commit d069668 passed complete CI (run 47524105167), including 52 client
tests, 16 exclusive-source DNS cases and zero cross-source queries. The
AEAD-2022 combined workload maximum was 17,924,096 private bytes (within
the 32,000,000-byte budget).

The no-artifact workflow at e44e126 (run 47525191821) passed all five jobs and
the controlled evidence checker: seven phases within budget, combined maximum
17,743,872 private bytes, 16 DNS cases and zero cross-source queries. Run
47525499405 independently passed the same gate with a combined maximum of
17,801,216 private bytes. Neither run uploaded Actions artifacts.

## Route diagnostics

With routing enabled, the GUI reports generation-scoped aggregate selected
Direct/Proxy transport routes, rule/default/ML/DNS-history/CNAME/GeoIP reasons,
completed relay lookups by selected DNS source, positive and negative
candidate-cache hits, misses and candidate rejections. Counts represent
selection or lookup completion, not successful destination connections or
individual DNS packets. UDP counts new target pins, not packets; no-server
direct shortcuts outside the native routing engine are not counted. Candidate
misses are counted before acquisition of the query permit; busy failures
before cache lookup are reflected only in rejections. The existing ML
counters remain separate from final route selection. Counters reset at worker
generation changes. Only fixed-size atomic counters are retained; no new
hostname/IP history, telemetry or persistent log. The local-only fixture
checks exact expected route, CNAME/GeoIP, cache and rejection counts. Routing
disabled retains the previous behavior without allocating these counters.

## Manual learner reset

The running client exposes Reset learning history only when adaptive is
enabled and no node switch is pending. The GUI queues a bounded worker
request, and the owning single-thread runtime clears the model, history,
cooldowns and learner counters before acknowledging. The server and
network watcher futures remain pinned; listeners, system proxy lease,
DNS caches and route counters are not reset. Feedback epoch checks discard
completed stream observations started before reset and pending dial/DNS
feedback from an older epoch. Existing data transfer is unchanged; new
observations may start training immediately. A stream observer created after
reset can train even if its initial connection attempt began before reset.
The runtime-local serialization is required for epoch checking; the trait
defaults retain old behavior for other clients. A worker regression checks
reset acknowledgment and retained flow ownership, a learner regression checks
actual state release and lazy recreation, and a duplex stream regression
checks payload continuity and stale observation suppression. Full-process
memory reclamation during live traffic and repeated network transitions
remain unmeasured. No Actions artifacts are created.

## Named feedback workload (release executable)

The named-feedback phase warms up with 2,304 unique SOCKS domain targets
under the reserved example.com suffix, then eight workers continue creating
new names during the standard 10-second warmup and 30-second sampling
window. Each worker waits half a second before opening another tunnel
to reduce short-lived connection churn across the three TCP legs.
There is no separate admission controller or connection quota. The standalone
AEAD server uses its explicitly configured loopback
UDP DNS fixture, built with the upstream hickory-dns feature. The client
Direct DNS endpoint is a separate counted negative resolver. Every
completed tunnel verifies bidirectional bytes and closes before counting.
Every completed name must be observed at the server resolver, with zero
Direct DNS requests. Stopping the server must prevent a fresh numeric tunnel,
while a new TCP connection to the client SOCKS listener must still succeed.
Local connection allocation errors cannot satisfy the server-stop control.
The workload reports completed tunnels per worker.
The entire release GUI/core client process is sampled; echo server, resolvers
and ssserver are excluded. A payload mismatch cannot satisfy the negative
control.

Adaptive and exploration are configured on; no repeated domain targets are
used, so the learner should not authorize exploratory Direct DNS. This
exercises actual named feedback, but does not prove internal occupancy or
that the runner's network snapshot enabled learning. The optimized separate
learner benchmark proves 2,048-entry capacity; neither measurement proves
simultaneous full model occupancy with all resources or real-network learning
quality. This is an optional diagnostic. Baseline ac170d8 failed
this workload with WinError 10048 during local TCP connect; the sampled
named phase peak was 10,891,264 private bytes, but its workload evidence
was incomplete. The paced workload requires a new successful Windows run.
No new client runtime instrumentation or Actions Artifact is used.
The previous reset commit failed Windows formatting only; the exact geoip.rs
rustfmt difference was corrected in this change. New workload and reset
regressions require CI verification.

## Learner occupancy and worker lifecycle benchmark

The GUI learner summary now includes current retained history entries out
of 2,048. The counter is set from the real map size under the existing state
lock, after feedback and after a decision that changes size, and cleared on
reset or generation change. It is a fixed atomic counter, not a new history.
The optimized learner benchmark checks the counter against the full map.
This does not automatically read the GUI from the separate Python named
workload; the release named-feedback phase still does not prove occupancy.

A separate ignored optimized Windows test samples private committed bytes
using the same Win32 counter as the GUI. It runs six Worker start/stop cycles,
three node switches per cycle (18 total) and one manual learning reset per
cycle, all in one test process. It checks previous flow-owner release after
switch and stop, retained ownership after reset, and actual acknowledgments.
Samples are taken while waiting for events (20 ms polling) and during
one-second settled windows (100 ms polling). Initial, ready, switched,
stopped and observed peak bytes are logged. This is an idle worker lifecycle
diagnostic in the release test executable, not a GUI process or real network
change/active-traffic measurement. The last-minus-first value is not assumed
to be a leak. No Actions artifacts are used.

## Paired forwarding throughput diagnostic

measure-throughput.py uses the same release GUI binary and shared loopback
AEAD server for six paired trials. Strict single-source mode remains enabled
in both configurations. Baseline disables routing and adaptive observation;
routed enables GeoSite ACL (20,000 selected rules), adaptive observation and
route counters, with exploration off. Four warmed-up SOCKS TCP connections
each transfer and verify 16 MiB in each direction per trial (64 MiB total
per direction). AB/BA order alternates; connection setup is outside the timed
region. The script records per-trial echo goodput in decimal Mbps, every
paired loss (100 * (1 - routed / baseline)), its median and range. Both
configurations must fail new encrypted exchanges after the server stops,
without the client exiting. No new runtime hooks, system proxy changes,
external network or Actions artifact.

The 1% threshold is a diagnostic comparison of the incremental configured
routing cost only. The shared debug server, Python echo and localhost may
limit throughput; repeated echo is not one-way saturation, and numeric
targets do not exercise DNS or adaptive named-target selection. Neither
this paired median nor a single shared-runner result is evidence of
sub-1% overhead relative to the official standalone upstream client or real traffic. Do not
enforce the noisy performance threshold as a hard gate. Diagnostic failures
are reported without blocking release packaging. The V1 baseline must come from
a completed diagnostic run on the current zero-patch client; earlier patched-core
results are historical and cannot establish V1 memory or throughput.

## Final release archive verification

The no-artifact draft finalization job additionally validates native PE32+
x64 and little-endian ELF64 x64/arm64 headers, executable mode on Linux,
exact ZIP/TAR archive member sets (no links, traversal or duplicates), embedded
client and upstream licenses and example configuration (allowing Windows checkout
newline conversion for client text files), and the exact client-only asset set
before creating SHA256SUMS. Server
binaries, deployment files and standalone upstream archives are rejected. The standalone checker reads archive members
without extracting paths, and ordinary Windows validation runs synthetic
positive and negative archive tests. Header validation is not a substitute
for running the packaged executables or auditing all third-party licenses.
The release pipeline still builds independently after validation; no claim
of identical compiled binaries is made. No new Actions Artifact is used.

Loopback fixtures generate disposable cryptographically random credentials for each
run. Peer and client receive the same generated value; AEAD-2022 receives a
base64-encoded key of the required size. Configuration files remain in private
temporary directories and are not included in logs, artifacts or reports.
The existing plaintext configuration formats remain unchanged.
