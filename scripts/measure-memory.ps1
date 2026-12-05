# Measure an existing process. Does not start traffic or modify proxy settings.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateRange(1, 2147483647)]
    [int]$ProcessId,
    [Parameter(Mandatory)]
    [ValidatePattern('^[a-zA-Z0-9_-]+$')]
    [string]$Phase,
    [ValidateRange(0, 3600)]
    [int]$WarmupSeconds = 10,
    [ValidateRange(1, 3600)]
    [int]$Samples = 30,
    [ValidateRange(100, 60000)]
    [int]$IntervalMilliseconds = 1000,
    [string]$OutputDirectory = 'memory-results',
    [switch]$EnforceBudget
)

$ErrorActionPreference = 'Stop'
$budget = 32000000
$process = Get-Process -Id $ProcessId -ErrorAction Stop
$started = $process.StartTime
$processName = $process.ProcessName
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
Start-Sleep -Seconds $WarmupSeconds
$clock = [System.Diagnostics.Stopwatch]::StartNew()
$rows = [System.Collections.Generic.List[object]]::new()
for ($index = 0; $index -lt $Samples; $index++) {
    $process.Refresh()
    if ($process.HasExited -or $process.StartTime -ne $started) {
        throw "Target process exited or changed before sampling completed."
    }
    $rows.Add([pscustomobject]@{
        elapsed_ms = $clock.ElapsedMilliseconds
        private_bytes = $process.PrivateMemorySize64
        working_set_bytes = $process.WorkingSet64
        peak_working_set_bytes = $process.PeakWorkingSet64
    })
    if ($index -lt $Samples - 1) {
        Start-Sleep -Milliseconds $IntervalMilliseconds
    }
}
$private = @($rows | ForEach-Object { $_.private_bytes } | Sort-Object)
$p95Index = [Math]::Max(0, [int][Math]::Ceiling(0.95 * $private.Count) - 1)
$peakPrivate = [long]$private[-1]
$summary = [ordered]@{
    phase = $Phase
    process = $processName
    pid = $ProcessId
    samples = $Samples
    interval_ms = $IntervalMilliseconds
    warmup_seconds = $WarmupSeconds
    duration_ms = $clock.ElapsedMilliseconds
    budget_bytes = $budget
    p95_private_bytes = [long]$private[$p95Index]
    max_sampled_private_bytes = $peakPrivate
    peak_working_set_bytes = [long](($rows | Measure-Object -Property peak_working_set_bytes -Maximum).Maximum)
    within_budget = ($peakPrivate -le $budget)
    note = 'Private peak is sampled, not a kernel lifetime peak; workload is supplied externally.'
}
$rows | Export-Csv -NoTypeInformation -Encoding utf8 (Join-Path $OutputDirectory "$Phase.csv")
$summary | ConvertTo-Json | Set-Content -Encoding utf8 (Join-Path $OutputDirectory "$Phase.json")
$summary | ConvertTo-Json
$process.Dispose()
if ($EnforceBudget -and -not $summary.within_budget) {
    throw "The sampled steady-state private bytes exceed 32 MB."
}
