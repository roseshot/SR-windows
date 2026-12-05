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
Its optional memory_baseline dispatch input also builds a release client and
samples a fresh, unconfigured instance at idle on the CI runner. This is a
baseline only; CI desktop behavior, rules and real traffic differ from local
acceptance. The idle baseline is intentionally not a release gate. Report failed
or unavailable samples rather than claiming a pass.

No representative workload measurements have yet been recorded.
