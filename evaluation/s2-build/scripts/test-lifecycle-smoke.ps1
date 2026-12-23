<#
.SYNOPSIS
    Runs short, opt-in localhost lifecycle checks using prebuilt binaries.
.DESCRIPTION
    Creates a new evidence folder, uses random loopback ports, and terminates
    only the child processes owned by the Go test fixture. No formal campaign
    runners or historical result summaries are used. Runtime private keys stay
    in each run's private directory and should not be distributed as evidence.
#>
param(
    [Parameter(Mandatory=$true)][string]$BinaryDirectory,
    [Parameter(Mandatory=$true)][string]$OutputRoot,
    [string]$NatsServer = ''
)
$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$bin = (Resolve-Path -LiteralPath $BinaryDirectory).Path
foreach ($name in @('sender.exe','receiver.exe','coordinator.exe','agent.exe','transfer-batch.exe')) {
    if (-not (Test-Path -LiteralPath (Join-Path $bin $name))) { throw "Missing prebuilt binary: $name" }
}
if (-not $NatsServer) { $NatsServer = (Get-Command nats-server -ErrorAction Stop).Source }
$NatsServer = (Resolve-Path -LiteralPath $NatsServer).Path
$out = [IO.Path]::GetFullPath($OutputRoot)
New-Item -ItemType Directory -Force -Path $out | Out-Null
$log = Join-Path $out ('smoke-' + (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssfffffffZ') + '.log')
if (Test-Path -LiteralPath $log) { throw "Refusing to overwrite evidence: $log" }
$tempDir = Join-Path $out 'tmp'
New-Item -ItemType Directory -Force -Path $tempDir | Out-Null
$names = @('TRANSFER_LIFECYCLE_SMOKE','TRANSFER_SMOKE_BIN','TRANSFER_SMOKE_OUTPUT','TRANSFER_SMOKE_NATS','TMP','TEMP','GOPROXY','GOFLAGS')
$previous = @{}
foreach ($name in $names) { $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
Push-Location $projectRoot
try {
    $env:TRANSFER_LIFECYCLE_SMOKE = '1'
    $env:TRANSFER_SMOKE_BIN = $bin
    $env:TRANSFER_SMOKE_OUTPUT = $out
    $env:TRANSFER_SMOKE_NATS = $NatsServer
    $env:TMP = $tempDir
    $env:TEMP = $tempDir
    $env:GOPROXY = 'off'
    $env:GOFLAGS = '-mod=readonly'
    & go test ./internal/lifecycleintegration -run '^TestShort' -v -count=1 -timeout 2m 2>&1 | Tee-Object -FilePath $log
    if ($LASTEXITCODE -ne 0) { throw "Lifecycle smoke checks failed; evidence retained at $out" }
    Write-Host "Lifecycle smoke checks passed. Evidence: $out"
} finally {
    Pop-Location
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process') }
}
