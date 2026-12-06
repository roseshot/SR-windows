# CI-only release-process baseline. Use a fresh executable directory and
# synthetic local profile; never enable system proxy or use a remote target.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$Executable,
    [string]$OutputDirectory = 'memory-results'
)
$ErrorActionPreference = 'Stop'
$Executable = (Resolve-Path $Executable).Path
$OutputDirectory = [System.IO.Path]::GetFullPath($OutputDirectory)
$folder = Join-Path ([System.IO.Path]::GetTempPath()) ("silvroute-baseline-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $folder, $OutputDirectory -Force | Out-Null
$binary = Join-Path $folder 'silvroute.exe'
Copy-Item $Executable $binary

function Invoke-Sample([string]$Phase, [switch]$StartCore, [int[]]$Ports = @()) {
    $arguments = @{
        FilePath = $binary
        WorkingDirectory = $folder
        PassThru = $true
    }
    if ($StartCore) {
        $arguments.ArgumentList = '--startup'
    }
    $client = Start-Process @arguments
    try {
        if ($StartCore) {
            $ready = $false
            for ($attempt = 0; $attempt -lt 60; $attempt++) {
                $client.Refresh()
                if ($client.HasExited) {
                    throw "Client exited before listener readiness."
                }
                $listeners = @(Get-NetTCPConnection -OwningProcess $client.Id -State Listen -ErrorAction SilentlyContinue |
                    ForEach-Object { $_.LocalPort })
                if (@($Ports | Where-Object { $_ -notin $listeners }).Count -eq 0) {
                    $ready = $true
                    break
                }
                Start-Sleep -Seconds 1
            }
            if (-not $ready) {
                throw "Configured local listeners were not observed in the client process."
            }
        }
        & "$PSScriptRoot/measure-memory.ps1" -ProcessId $client.Id -Phase $Phase -WarmupSeconds 15 -Samples 30 -OutputDirectory $OutputDirectory
    } finally {
        $client.Refresh()
        if (-not $client.HasExited) {
            # Isolated CI process with system_proxy=false; never terminate an
            # existing user process or an application that owns a proxy lease.
            Stop-Process -Id $client.Id -Force
            $client.WaitForExit()
        }
        $client.Dispose()
    }
}

try {
    Invoke-Sample -Phase release-idle
    $reserved = @()
    try {
        for ($index = 0; $index -lt 3; $index++) {
            $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
            $listener.Start()
            $reserved += $listener
        }
        $socks = $reserved[0].LocalEndpoint.Port
        $http = $reserved[1].LocalEndpoint.Port
        $server = $reserved[2].LocalEndpoint.Port
    } finally {
        foreach ($listener in $reserved) {
            $listener.Stop()
        }
    }
    $fixturePassword = [Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    @"
[proxy]
selected = 1
socks_port = $socks
http_port = $http
local_proxy = true
system_proxy = false
start_minimized = false
start_proxy_on_login = true

[tun]
enabled = false

[routing]
enabled = true
default = "proxy"
direct = []
proxy = []

[routing.adaptive]
enabled = true
allow_direct_unknown = false

[dns]
enabled = false
port = 1053
direct = "223.5.5.5:53"
remote = "1.1.1.1:53"

[[proxies]]
id = 1
name = "CI loopback"
address = "127.0.0.1:$server"
password = "$fixturePassword"
method = "aes-256-gcm"
"@ | Set-Content -Encoding utf8 (Join-Path $folder 'config.toml')
    Invoke-Sample -Phase release-core-idle -StartCore -Ports @($socks, $http)

    # Same profile, with deterministic selected and unselected categories.
    # No real domains, rule downloads or network traffic are needed.
    python "$PSScriptRoot/generate-geosite-fixture.py" --destination "$folder/resources/geosite.dat" --metadata "$OutputDirectory/geosite-fixture.json"
    if ($LASTEXITCODE -ne 0) {
        throw "GeoSite fixture generation failed."
    }
    $config = Get-Content -Raw (Join-Path $folder 'config.toml')
    $config = $config.Replace('direct = []', 'direct = ["geosite:direct"]').Replace('proxy = []', 'proxy = ["geosite:proxy"]')
    $config | Set-Content -Encoding utf8 (Join-Path $folder 'config.toml')
    Invoke-Sample -Phase release-geosite-idle -StartCore -Ports @($socks, $http)

    $config = $config.Replace('default = "proxy"', 'default = "proxy"' + "`n" + 'direct_geoip = true')
    $config | Set-Content -Encoding utf8 (Join-Path $folder 'config.toml')
    Invoke-Sample -Phase release-geosite-geoip-idle -StartCore -Ports @($socks, $http)
} finally {
    Remove-Item -LiteralPath $folder -Recurse -Force
}
