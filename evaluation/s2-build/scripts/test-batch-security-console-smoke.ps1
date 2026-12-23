<#
.SYNOPSIS
    Runs opt-in localhost batch-security, incremental, and browser checks.
.DESCRIPTION
    Uses existing command binaries, NATS and Playwright/Chromium installations.
    Creates fresh runtime directories; no downloads or formal campaign runners.
    Runtime credentials remain private and must not be shared with evidence.
#>
param(
    [Parameter(Mandatory=$true)][string]$BinaryDirectory,
    [Parameter(Mandatory=$true)][string]$OutputRoot,
    [Parameter(Mandatory=$true)][string]$PlaywrightPackage,
    [Parameter(Mandatory=$true)][string]$BrowserCache,
    [string]$NatsServer = '',
    [string]$TestPattern = '^Test(RoundTwo|Short)'
)
$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$bin = (Resolve-Path -LiteralPath $BinaryDirectory).Path
foreach ($name in @('sender.exe','receiver.exe','coordinator.exe','agent.exe','transfer-batch.exe','transferctl.exe')) {
    if (-not (Test-Path -LiteralPath (Join-Path $bin $name))) { throw "Missing prebuilt binary: $name" }
}
if (-not $NatsServer) { $NatsServer = (Get-Command nats-server -ErrorAction Stop).Source }
$NatsServer = (Resolve-Path -LiteralPath $NatsServer).Path
$PlaywrightPackage = (Resolve-Path -LiteralPath $PlaywrightPackage).Path
$BrowserCache = (Resolve-Path -LiteralPath $BrowserCache).Path
$null = Get-Command node -ErrorAction Stop
$out = [IO.Path]::GetFullPath($OutputRoot)
New-Item -ItemType Directory -Force -Path $out | Out-Null
$log = Join-Path $out ('smoke-' + (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssfffffffZ') + '.log')
if (Test-Path -LiteralPath $log) { throw "Refusing to overwrite evidence: $log" }
$tempDir = Join-Path $out 'tmp'
New-Item -ItemType Directory -Force -Path $tempDir | Out-Null
$names = @('TRANSFER_LIFECYCLE_SMOKE','TRANSFER_SMOKE_BIN','TRANSFER_SMOKE_OUTPUT','TRANSFER_SMOKE_NATS','TRANSFER_PLAYWRIGHT_PACKAGE','TRANSFER_CONSOLE_BROWSER_SCRIPT','PLAYWRIGHT_BROWSERS_PATH','TMP','TEMP','GOPROXY','GOFLAGS')
$previous = @{}
foreach ($name in $names) { $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
Push-Location $projectRoot
try {
    $env:TRANSFER_LIFECYCLE_SMOKE = '1'
    $env:TRANSFER_SMOKE_BIN = $bin
    $env:TRANSFER_SMOKE_OUTPUT = $out
    $env:TRANSFER_SMOKE_NATS = $NatsServer
    $env:TRANSFER_PLAYWRIGHT_PACKAGE = $PlaywrightPackage
    $env:TRANSFER_CONSOLE_BROWSER_SCRIPT = Join-Path $PSScriptRoot 'test-transfer-console-browser.cjs'
    $env:PLAYWRIGHT_BROWSERS_PATH = $BrowserCache
    $env:TMP = $tempDir
    $env:TEMP = $tempDir
    $env:GOPROXY = 'off'
    $env:GOFLAGS = '-mod=readonly'
    & go test ./internal/lifecycleintegration -run $TestPattern -v -count=1 -timeout 4m 2>&1 | Tee-Object -FilePath $log
    if ($LASTEXITCODE -ne 0) { throw "Batch security/console smoke failed; evidence retained at $out" }
    Write-Host "Batch security/console smoke passed. Evidence: $out"
} finally {
    Pop-Location
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process') }
}
