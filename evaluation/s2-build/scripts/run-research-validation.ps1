param(
    [switch]$RunLive,
    [int]$Repeat = 20,
    [int]$FileSizeMB = 16,
    [int]$ChunkSizeKB = 256,
    [switch]$SkipBuild
)
$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Push-Location $root
try {
    go test ./internal/scheduler ./internal/receiver ./internal/manifest ./internal/agent ./internal/crypto
    if ($LASTEXITCODE -ne 0) { throw "component/adversarial validation failed" }
    if (-not $RunLive) {
        Write-Host "Component fault matrix passed. Use -RunLive for the isolated JetStream live matrix."
        return
    }
    $scenarios = (Get-Content .\config\fault-matrix.json -Raw | ConvertFrom-Json).live_scenarios -join ","
    $arguments = @("-FullMatrix", "-Scenarios", $scenarios, "-Mode", "proposal-all", "-Repeat", $Repeat, "-FileSizesMB", $FileSizeMB, "-ChunkSizesKB", $ChunkSizeKB, "-JetStream")
    if ($SkipBuild) { $arguments += "-SkipBuild" }
    & .\scripts\run-stage5-live-windows.ps1 @arguments
    if ($LASTEXITCODE -ne 0) { throw "live fault matrix failed" }
}
finally {
    Pop-Location
}
