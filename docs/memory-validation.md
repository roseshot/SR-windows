# Windows client memory validation

The target is 32,000,000 private committed bytes in representative steady-state
operation for the **entire SR Windows process**. Working set is not the budget.
Record actual samples, not model-size estimates. Transient peaks are reported
separately and must be investigated; there is no hard OS allocation limit.

## Procedure

Build an optimized Windows x64 client, prepare the selected upstream source, and
run the executable on a real Windows desktop. Use a test profile and a controlled
server and resource data set. Do not enable the system proxy merely to benchmark.

In PowerShell, find the PID using `Get-Process sr-windows`, then run:

```powershell
./scripts/measure-memory.ps1 -ProcessId 1234 -Phase idle -WarmupSeconds 15 -Samples 60 -EnforceBudget
```

Replace 1234 with the actual PID. The sampler writes per-phase CSV and JSON in
memory-results/; private bytes, sampled maximum, P95 and kernel peak working set
are separate. The same sampler is used for all phases. EnforceBudget checks the
maximum sampled private bytes after warm-up, not the working set or lifetime peak.
Use a distinct phase name per run; the script overwrites a phase's previous files.

| Phase | Workload |
| --- | --- |
| idle | GUI visible, no worker, 60 seconds |
| tray | GUI hidden, no worker, 60 seconds |
| core-idle | Worker started, no traffic, 60 seconds |
| rules | Worker with representative GeoSite categories loaded, 60 seconds |
| active | Controlled concurrent TCP and UDP workload, 120 seconds after warm-up |
| switches | Repeated node/network switches; sample through transitions without enforcing a steady-state limit |
| post-switch | After reconnect and steady workload, 60 seconds |
| post-stop | After repeated start/stop cycles, worker stopped, 60 seconds |

Keep the workload details (OS, build commit, upstream receipt, GeoSite file size
and selected categories, connection counts, traffic duration, concurrency,
adaptive/DNS flags) alongside results. Check both direct and proxied flows
without creating cross-source DNS requests. Do not record real domain history,
credentials or payload. Compare post-stop/post-switch memory against earlier
phases to detect sustained growth. Use a controlled server and an externally
driven workload; this sampler does not generate network traffic.

The Windows Validation workflow tests sampler mechanics against PowerShell.
On main pushes (or with the optional memory_baseline dispatch input), it builds
an optimized release client and samples isolated processes: unconfigured GUI
idle, configured core idle with adaptive learning enabled and exploration off,
and a third idle process with 20,000 selected synthetic GeoSite rules (10,000
suffix direct and 10,000 exact proxy) out of 100,000 domains. The deterministic
fixture's size, SHA-256 and category counts are recorded alongside samples.
The test confirms the configured TCP listeners belong to the sampled process.
No system proxy setting is changed; the synthetic profile targets loopback. The
results and build receipt are uploaded as windows-memory-samples. These are
baselines only: CI desktop behavior, representative rules and real traffic differ
from local acceptance. A sample above budget is reported, not a release gate.
Failure to start or sample the process fails the baseline step.

The same CI run also starts a separate, unconfigured-directory release instance
with explicit default direct routing and no adaptive learning or DNS relay. A
Python standard-library loopback echo fixture exercises 16 simultaneous SOCKS5
TCP connections, verifies both directions on every exchange, and records actual
process memory during traffic. The workload JSON records counts, bytes and
duration. This is a controlled direct TCP regression, not a representative
proxy/UDP workload or proof of the full 32 MB budget. The CI workflow uses a distinct concurrency group per main commit, so running and pending main measurements are not replaced by later pushes.

An additional mixed proxy workload uses a standalone ssserver built from the same verified upstream tree (server feature only, debug build; only client memory is measured). It runs 16 SOCKS TCP connections and 8 UDP associations concurrently through AEAD aes-256-gcm to loopback echo fixtures. Every exchange checks returned payload and UDP source address. Stopping ssserver while both echo fixtures remain alive must break a new TCP tunnel and an existing UDP association; the SOCKS listener must still answer. This negative control checks that the workload did not bypass the server. The release-proxy-tcp-udp CSV/JSON and workload summary are uploaded. No joint DNS lookup, real credentials, remote targets or system proxy changes are used. It does not cover domain resolution, AEAD-2022, real-network loss or representative GeoSite loads.

The lifecycle regression also exercises three worker start/stop cycles and three
node switches per cycle. Weak flow-counter references must become unreachable
when a generation is replaced or stopped. This is an ownership regression, not
proof of allocator or full-process memory reclamation. Real network transitions,
production GeoSite categories and post-stop private bytes still require desktop
measurements.

## DNS source isolation integration

The release client and standalone ssserver are tested with two independently
counted loopback DNS fixtures. Explicit direct/proxy selectors and unmatched
names under both defaults, A/AAAA, inbound TCP/UDP, NXDOMAIN, SERVFAIL and
delayed answers are exercised. Each fixture returns a distinct reserved IP.
The test checks response ID, question, type, answer and RCODE, requires at least
one query at the selected source and zero at the other, and checks again for
late requests after client shutdown. Same-source UDP/TCP retry is permitted.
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

## Recorded baseline

Commit c074ff6 (Windows Validation run 47520394098) measured 7,798,784 private
bytes at GUI idle and 8,646,656 at core idle, both sampled maxima and P95.
Peak working sets were 27,480,064 and 28,811,264 bytes respectively. Both pass
the 32,000,000-byte private budget for those isolated idle phases. These values
are not representative active-load or production GeoSite measurements.
