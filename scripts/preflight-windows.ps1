param(
    [string]$Config = ".\config\deployment.example.json"
)

$ErrorActionPreference = "Stop"
$failures = 0
$warnings = 0

function Write-Check {
    param(
        [string]$Level,
        [string]$Message
    )

    Write-Host ("[{0}] {1}" -f $Level, $Message)
    if ($Level -eq "FAIL") {
        $script:failures++
    }
    elseif ($Level -eq "WARN") {
        $script:warnings++
    }
}

function Test-PortAvailable {
    param([int]$Port)

    try {
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $Port)
        $listener.Start()
        $listener.Stop()
        return $true
    }
    catch {
        return $false
    }
}

if ((Test-Path ".\go.mod") -and (Test-Path ".\cmd") -and (Test-Path ".\internal")) {
    Write-Check "PASS" "Current directory looks like the project root."
}
else {
    Write-Check "FAIL" "Run this script from the Go_Nats project root."
}

$requiredBinaries = @(
    ".\dist\windows\sender.exe",
    ".\dist\windows\receiver.exe",
    ".\dist\windows\agent.exe",
    ".\dist\windows\coordinator.exe"
)
foreach ($binary in $requiredBinaries) {
    if (Test-Path $binary) {
        Write-Check "PASS" "Found $binary."
    }
    else {
        Write-Check "FAIL" "Missing $binary. Run .\scripts\build-windows.ps1."
    }
}

if (Get-Command nats-server -ErrorAction SilentlyContinue) {
    Write-Check "PASS" "nats-server is available on PATH."
}
else {
    Write-Check "FAIL" "nats-server is not available on PATH."
}

foreach ($port in @(4222, 8222, 9000, 9001)) {
    if (Test-PortAvailable -Port $port) {
        Write-Check "PASS" "Local TCP port $port appears available."
    }
    else {
        Write-Check "WARN" "Local TCP port $port appears in use. This may be fine for remote/VM runs, but local live tests may conflict."
    }
}

if (Test-Path $Config) {
    Write-Check "PASS" "Found deployment config $Config."
    try {
        Get-Content $Config -Raw | ConvertFrom-Json | Out-Null
        Write-Check "PASS" "Deployment config parses as JSON."
    }
    catch {
        Write-Check "FAIL" "Deployment config did not parse as JSON: $($_.Exception.Message)"
    }
}
else {
    Write-Check "FAIL" "Missing deployment config $Config."
}

try {
    New-Item -ItemType Directory -Force -Path ".\results\stage5-live" | Out-Null
    Write-Check "PASS" "Results directory can be created."
}
catch {
    Write-Check "FAIL" "Could not create results directory: $($_.Exception.Message)"
}

Write-Host ""
Write-Host ("Preflight complete: {0} failure(s), {1} warning(s)." -f $failures, $warnings)
if ($failures -gt 0) {
    exit 1
}
