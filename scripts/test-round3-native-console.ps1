<# Uses prebuilt local binaries and an existing Playwright/Chromium installation.
   Each run creates new evidence and owned localhost child processes; credentials
   remain in its private directories. Does not replace earlier smoke evidence. #>
param(
    [Parameter(Mandatory=$true)][string]$BinaryDirectory,
    [Parameter(Mandatory=$true)][string]$OutputRoot,
    [Parameter(Mandatory=$true)][string]$PlaywrightPackage,
    [Parameter(Mandatory=$true)][string]$BrowserCache,
    [string]$NatsServer = ''
)
$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$bin = (Resolve-Path -LiteralPath $BinaryDirectory).Path
foreach ($name in @('transfer-batch.exe','transferctl.exe','agent.exe')) {
    if (-not (Test-Path -LiteralPath (Join-Path $bin $name))) { throw "Missing prebuilt binary: $name" }
}
if (-not $NatsServer) { $NatsServer = (Get-Command nats-server -ErrorAction Stop).Source }
$NatsServer = (Resolve-Path -LiteralPath $NatsServer).Path
$PlaywrightPackage = (Resolve-Path -LiteralPath $PlaywrightPackage).Path
$BrowserCache = (Resolve-Path -LiteralPath $BrowserCache).Path
$null = Get-Command node -ErrorAction Stop
$out = [IO.Path]::GetFullPath($OutputRoot)
New-Item -ItemType Directory -Force -Path $out | Out-Null
$log = Join-Path $out ('native-console-' + (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssfffffffZ') + '.log')
if (Test-Path -LiteralPath $log) { throw "Refusing to overwrite evidence: $log" }
$names = @('TRANSFER_LIFECYCLE_SMOKE','TRANSFER_SMOKE_BIN','TRANSFER_SMOKE_OUTPUT','TRANSFER_SMOKE_NATS','TRANSFER_PLAYWRIGHT_PACKAGE','TRANSFER_ROUND3_BROWSER_SCRIPT','PLAYWRIGHT_BROWSERS_PATH')
$previous = @{}
foreach ($name in $names) { $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
Push-Location $projectRoot
try {
    $env:TRANSFER_LIFECYCLE_SMOKE = '1'
    $env:TRANSFER_SMOKE_BIN = $bin
    $env:TRANSFER_SMOKE_OUTPUT = $out
    $env:TRANSFER_SMOKE_NATS = $NatsServer
    $env:TRANSFER_PLAYWRIGHT_PACKAGE = $PlaywrightPackage
    $env:TRANSFER_ROUND3_BROWSER_SCRIPT = Join-Path $PSScriptRoot 'test-transfer-console-round3.cjs'
    $env:PLAYWRIGHT_BROWSERS_PATH = $BrowserCache
    & go test ./internal/lifecycleintegration -run '^TestRoundThreeNativeConsole$' -v -count=1 -timeout 6m 2>&1 | Tee-Object -FilePath $log
    if ($LASTEXITCODE -ne 0) { throw "Round-three native console smoke failed; all evidence retained at $out" }
    Write-Host "Native console browser checks passed. Fresh evidence: $out"
} finally {
    Pop-Location
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process') }
}
