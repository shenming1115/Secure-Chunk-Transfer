param([string]$OutFile = ".\results\crash-point-matrix.json")
$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$cases = @(
    @{ name="manifest_atomic_replace"; package="./internal/manifest"; pattern="Save" },
    @{ name="checkpoint_restore"; package="./internal/scheduler"; pattern="Checkpoint|Resume" },
    @{ name="receiver_ledger_recovery"; package="./internal/receiver"; pattern="Ledger|Restore|Replay" },
    @{ name="audit_chain_restart_validation"; package="./internal/metrics"; pattern="Event|Audit" }
)
$rows = @()
Push-Location $root
try {
    foreach ($case in $cases) {
        $started = Get-Date
        & go test $case.package -run $case.pattern -count=1
        $rows += [ordered]@{ point=$case.name; package=$case.package; test_pattern=$case.pattern; passed=($LASTEXITCODE -eq 0); duration_ms=((Get-Date)-$started).TotalMilliseconds }
        if ($LASTEXITCODE -ne 0) { throw "crash-point case failed: $($case.name)" }
    }
} finally { Pop-Location }
$report = [ordered]@{ generated_utc=(Get-Date).ToUniversalTime().ToString("o"); scope="component crash-recovery matrix; VM kill injection is intentionally excluded"; cases=$rows }
New-Item -ItemType Directory -Force (Split-Path -Parent $OutFile) | Out-Null
$report | ConvertTo-Json -Depth 8 | Set-Content $OutFile -Encoding UTF8
Write-Host "Crash-point matrix: $((Resolve-Path $OutFile).Path)"
