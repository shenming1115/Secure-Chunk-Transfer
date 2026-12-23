<# Read-only real archived audit evidence in the native Go console handler.
   Uses existing credentials, Playwright and Chromium. A fresh private copy is
   shortened only for digest-conflict testing. Original archives are untouched. #>
param(
    [Parameter(Mandatory=$true)][string]$StateDirectory,
    [Parameter(Mandatory=$true)][string]$SecretFile,
    [Parameter(Mandatory=$true)][string]$ControlTokenFile,
    [Parameter(Mandatory=$true)][string]$CoordinatorKeyring,
    [Parameter(Mandatory=$true)][string]$AgentKeyring,
    [Parameter(Mandatory=$true)][string]$ReceiverEvidenceKeyring,
    [Parameter(Mandatory=$true)][string]$OutputRoot,
    [Parameter(Mandatory=$true)][string]$PlaywrightPackage,
    [Parameter(Mandatory=$true)][string]$BrowserCache
)
$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$values = @{
    TRANSFER_REPLAY_BROWSER = '1'
    TRANSFER_REPLAY_ARTIFACT = (Resolve-Path -LiteralPath $StateDirectory).Path
    TRANSFER_REPLAY_SECRET_FILE = (Resolve-Path -LiteralPath $SecretFile).Path
    TRANSFER_REPLAY_TOKEN_FILE = (Resolve-Path -LiteralPath $ControlTokenFile).Path
    TRANSFER_REPLAY_COORDINATOR_KEYS = (Resolve-Path -LiteralPath $CoordinatorKeyring).Path
    TRANSFER_REPLAY_AGENT_KEYS = (Resolve-Path -LiteralPath $AgentKeyring).Path
    TRANSFER_REPLAY_RECEIVER_KEYS = (Resolve-Path -LiteralPath $ReceiverEvidenceKeyring).Path
    TRANSFER_REPLAY_OUTPUT = [IO.Path]::GetFullPath($OutputRoot)
    TRANSFER_REPLAY_BROWSER_SCRIPT = Join-Path $PSScriptRoot 'test-transfer-console-replay.cjs'
    TRANSFER_PLAYWRIGHT_PACKAGE = (Resolve-Path -LiteralPath $PlaywrightPackage).Path
    PLAYWRIGHT_BROWSERS_PATH = (Resolve-Path -LiteralPath $BrowserCache).Path
}
New-Item -ItemType Directory -Force -Path $values.TRANSFER_REPLAY_OUTPUT | Out-Null
$log = Join-Path $values.TRANSFER_REPLAY_OUTPUT ('replay-check-' + [Guid]::NewGuid().ToString('N') + '.log')
$previous = @{}
foreach ($name in $values.Keys) { $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
Push-Location $projectRoot
try {
    foreach ($name in $values.Keys) { [Environment]::SetEnvironmentVariable($name, $values[$name], 'Process') }
    & go test ./internal/transferctl -run '^TestConsoleReplayHistoricalBrowser$' -count=1 -v -timeout 2m 2>&1 | Tee-Object -FilePath $log
    if ($LASTEXITCODE -ne 0) { throw "Historical replay browser failed; retained evidence: $log" }
    Write-Host "Historical replay browser passed. Evidence: $($values.TRANSFER_REPLAY_OUTPUT)"
} finally {
    Pop-Location
    foreach ($name in $values.Keys) { [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process') }
}
