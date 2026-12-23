<#
.SYNOPSIS
    Reproducible bounded real-process fault drills with authenticated saved Replay.
.DESCRIPTION
    Uses a fresh evidence directory and an isolated loopback NATS process per
    case. Only fixture-owned processes and small local payloads are affected.
    All attempted success/failure/skip cases are retained in summary.json.
    Private credentials and raw capability-bearing results must not be published.
#>
param(
    [Parameter(Mandatory=$true)][string]$EvidenceDir,
    [string]$SourceRoot = '',
    [string]$BinaryPath = '',
    [string]$NatsServer = '',
    [ValidateRange(1,10)][int]$Rounds = 1,
    [string]$IdentityRoot = '',
    [string]$PayloadArchive = '',
    [string]$ControlTokenFile = '',
    [switch]$FixtureOnly
)
$ErrorActionPreference = 'Stop'
if (-not $SourceRoot) { $SourceRoot = Join-Path $PSScriptRoot '..' }
$project = (Resolve-Path -LiteralPath $SourceRoot).Path
$out = [IO.Path]::GetFullPath($EvidenceDir)
if (Test-Path -LiteralPath $out) { throw "Refusing to overwrite retained evidence: $out" }
# Temporary identities must stay in the checkout's validation directory or the
# OS temporary directory; inspect every existing component for junctions.
$validationRoot = [IO.Path]::GetFullPath((Join-Path $project '..\validation'))
$tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\','/')
$allowedRoot = @($validationRoot, $tempRoot) | Where-Object {
    $out.StartsWith($_.TrimEnd('\','/') + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)
} | Select-Object -First 1
if (-not $allowedRoot) { throw 'EvidenceDir must be a new child directory under this checkout sibling validation directory or OS temporary directory.' }
$candidate = $out
while ($candidate -and $candidate.Length -ge $allowedRoot.Length) {
    if (Test-Path -LiteralPath $candidate) {
        $item = Get-Item -LiteralPath $candidate -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Evidence path cannot traverse a junction or symlink: $candidate" }
    }
    if ($candidate -eq $allowedRoot) { break }
    $candidate = Split-Path -Path $candidate -Parent
}
New-Item -ItemType Directory -Path $out -Force | Out-Null
$attempts = [Collections.Generic.List[object]]::new()
$summary = [ordered]@{ status='running'; started_at=(Get-Date).ToUniversalTime().ToString('o'); source_root=$project; evidence_root=$out; rounds=$Rounds; scope='temporary isolated real processes; random loopback ports; no host security/network changes'; public_evidence_excludes='private directories and raw capability-bearing result records'; attempts=$attempts }
function Save-Summary {
    $summary.attempts = @($attempts.ToArray())
    $summary | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath (Join-Path $out 'summary.json') -Encoding utf8
}
Save-Summary
$prerequisites = [Collections.Generic.List[string]]::new()
if (-not (Get-Command go -ErrorAction SilentlyContinue)) { $prerequisites.Add('Go executable unavailable') }
if (-not $FixtureOnly) {
    if (-not $NatsServer) {
        $installed = Get-Command nats-server -ErrorAction SilentlyContinue
        if ($installed) { $NatsServer = $installed.Source }
        elseif (Test-Path -LiteralPath 'C:\Users\you\go\bin\nats-server.exe') { $NatsServer = 'C:\Users\you\go\bin\nats-server.exe' }
    }
    if (-not $NatsServer -or -not (Test-Path -LiteralPath $NatsServer -PathType Leaf)) { $prerequisites.Add('existing nats-server executable unavailable') }
}
if ($BinaryPath -and -not $FixtureOnly) {
    foreach ($exe in @('transfer-batch.exe','agent.exe')) {
        if (-not (Test-Path -LiteralPath (Join-Path $BinaryPath $exe) -PathType Leaf)) { $prerequisites.Add("prebuilt $exe unavailable") }
    }
}
if ($PayloadArchive -and -not (Test-Path -LiteralPath $PayloadArchive -PathType Container)) { $prerequisites.Add('explicit original payload archive unavailable') }
if ($IdentityRoot -and -not (Test-Path -LiteralPath $IdentityRoot -PathType Container)) { $prerequisites.Add('explicit shared identity fixture unavailable') }
if ($ControlTokenFile -and -not (Test-Path -LiteralPath $ControlTokenFile -PathType Leaf)) { $prerequisites.Add('explicit existing private control token unavailable') }
$cases = @('delay','dropped-chunk','tamper','process-restart')
if ($prerequisites.Count -gt 0) {
    if ($FixtureOnly) { $cases = @('isolated-identity-fixture') }
    for ($round=1; $round -le $Rounds; $round++) {
        foreach ($scenario in $cases) { $attempts.Add([ordered]@{ round=$round; scenario=$scenario; status='skipped'; executed=$false; reason=($prerequisites -join '; '); artifacts=@() }) }
    }
    $summary.status='skipped'
    $summary.completed_at=(Get-Date).ToUniversalTime().ToString('o')
    Save-Summary
    Write-Host "Fault drills skipped with retained reasons: $out"
    return
}
$names = @('TRANSFER_LIFECYCLE_SMOKE','TRANSFER_SMOKE_BIN','TRANSFER_SMOKE_OUTPUT','TRANSFER_SMOKE_NATS','TRANSFER_ROUND5_CREATE_ISOLATED_FIXTURE','TRANSFER_ROUND5_IDENTITY_ROOT','TRANSFER_ROUND5_PAYLOAD_ARCHIVE','TRANSFER_ROUND5_FAULT_DRILL','TRANSFER_ROUND5_SCENARIO','TRANSFER_ROUND4_CONTROL_TOKEN_FILE','GOPROXY','GOFLAGS','GOMODCACHE','GOPATH','GOCACHE','TMP','TEMP')
$previous = @{}
foreach ($name in $names) { $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
$phase='setup'
Push-Location $project
try {
    $env:GOPROXY='off'
    $env:GOFLAGS='-mod=readonly'
    if (-not $env:GOMODCACHE) { $env:GOMODCACHE='C:\Users\you\Desktop\Capstone_Implementation\Go_Nats\.gomodcache' }
    if (-not $env:GOPATH) { $env:GOPATH='C:\Users\you\Desktop\Capstone_Implementation\Go_Nats\.gopath' }
    if (-not $env:GOCACHE) { $env:GOCACHE=Join-Path (Split-Path $project -Parent) 'gocache' }
    $temp = Join-Path $out 'tmp'
    New-Item -ItemType Directory -Path $temp | Out-Null
    $env:TMP=$temp
    $env:TEMP=$temp
    if (-not $BinaryPath) {
        $BinaryPath=Join-Path $out 'bin'
        New-Item -ItemType Directory -Path $BinaryPath | Out-Null
        $commands=@('transfer-batch','agent')
        if ($FixtureOnly) { $commands=@() }
        foreach ($command in $commands) {
            $phase='offline-build-'+$command
            & go build -o (Join-Path $BinaryPath ($command+'.exe')) ('./cmd/'+$command) 2>&1 | Tee-Object -FilePath (Join-Path $out ('build-'+$command+'.log'))
            if ($LASTEXITCODE -ne 0) { throw "offline build failed for $command" }
        }
    }
    $BinaryPath=(Resolve-Path -LiteralPath $BinaryPath).Path
    $summary.binary_path=$BinaryPath
    $summary.binary_sha256=@(Get-ChildItem -LiteralPath $BinaryPath -File | Where-Object Name -In @('transfer-batch.exe','agent.exe') | ForEach-Object { @{ name=$_.Name; sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash } })
    $env:TRANSFER_LIFECYCLE_SMOKE='1'
    $env:TRANSFER_SMOKE_BIN=$BinaryPath
    $env:TRANSFER_SMOKE_OUTPUT=$out
    $env:TRANSFER_SMOKE_NATS=$NatsServer
    $env:TRANSFER_ROUND5_CREATE_ISOLATED_FIXTURE='1'
    $env:TRANSFER_ROUND5_PAYLOAD_ARCHIVE=$PayloadArchive
    $env:TRANSFER_ROUND4_CONTROL_TOKEN_FILE=$ControlTokenFile
    if (-not $IdentityRoot) {
        $phase='isolated-identity-fixture'
        $fixtureLog=Join-Path $out 'identity-fixture.log'
        & go test ./internal/lifecycleintegration -run '^TestRoundFiveCreateIsolatedIdentityFixture$' -v -count=1 -timeout 45s 2>&1 | Tee-Object -FilePath $fixtureLog
        $fixtureExit=$LASTEXITCODE
        $metadata=@(Get-ChildItem -LiteralPath $out -Directory -Filter 'round5-shared-identity-*' | ForEach-Object { Join-Path $_.FullName 'shared-fixture.json' } | Where-Object { Test-Path -LiteralPath $_ })
        if ($fixtureExit -ne 0 -or $metadata.Count -ne 1) { throw "isolated identity fixture failed; see $fixtureLog" }
        $shared=Get-Content -LiteralPath $metadata[0] -Raw | ConvertFrom-Json
        $IdentityRoot=$shared.identity_root
        $ControlTokenFile=$shared.control_token_file
        $attempts.Add([ordered]@{ round=0; scenario='isolated-identity-fixture'; status='passed'; executed=$true; reason='existing temporary integration identity helper; one-hour validity'; artifacts=@($metadata[0],$fixtureLog) })
    }
    $summary.shared_identity_root=$IdentityRoot
    $summary.shared_control_token_file=$ControlTokenFile
    $env:TRANSFER_ROUND5_IDENTITY_ROOT=$IdentityRoot
    $env:TRANSFER_ROUND4_CONTROL_TOKEN_FILE=$ControlTokenFile
    Save-Summary
    if (-not $FixtureOnly) {
        for ($round=1; $round -le $Rounds; $round++) {
            foreach ($scenario in $cases) {
                $phase='round-'+$round+'-'+$scenario
                $caseDir=Join-Path $out ('round-'+$round+'-'+$scenario)
                New-Item -ItemType Directory -Path $caseDir | Out-Null
                $env:TRANSFER_SMOKE_OUTPUT=$caseDir
                $env:TRANSFER_ROUND5_FAULT_DRILL='1'
                $env:TRANSFER_ROUND5_SCENARIO=$scenario
                $log=Join-Path $caseDir 'go-test.log'
                & go test ./internal/lifecycleintegration -run '^TestRoundFiveIsolatedFaultDrill$' -v -count=1 -timeout 3m 2>&1 | Tee-Object -FilePath $log
                $testExit=$LASTEXITCODE
                $records=@(Get-ChildItem -LiteralPath $caseDir -Directory | ForEach-Object { Join-Path $_.FullName 'result.json' } | Where-Object { Test-Path -LiteralPath $_ })
                $record=$null
                if ($records.Count -eq 1) { $record=Get-Content -LiteralPath $records[0] -Raw | ConvertFrom-Json }
                $status='failed'
                $reason="test exit $testExit; result artifact unavailable"
                if ($record) { $status=$record.status; $reason=$record.reason }
                if ($testExit -ne 0) { $status='failed' }
                $attempts.Add([ordered]@{ round=$round; scenario=$scenario; status=$status; executed=$true; reason=$reason; exit_code=$testExit; artifacts=@($log)+$records; result=$record })
                Save-Summary
            }
        }
    }
    $summary.status='passed'
    if (@($attempts | Where-Object status -EQ 'failed').Count -gt 0) { $summary.status='failed' }
} catch {
    $failureReason=$_.Exception.Message
    $attempts.Add([ordered]@{ round=0; scenario=$phase; status='failed'; executed=$true; reason=$failureReason; artifacts=@() })
    # Preserve the entire requested denominator when setup, build, identity
    # creation, or runner I/O fails before later cases can be attempted.
    if (-not $FixtureOnly) {
        for ($round=1; $round -le $Rounds; $round++) {
            foreach ($scenario in $cases) {
                if (@($attempts | Where-Object { $_.round -eq $round -and $_.scenario -eq $scenario }).Count -eq 0) {
                    $attempts.Add([ordered]@{ round=$round; scenario=$scenario; status='skipped'; executed=$false; reason=('not executed because runner failed in '+$phase+': '+$failureReason); artifacts=@() })
                }
            }
        }
    }
    $summary.status='failed'
} finally {
    $summary.completed_at=(Get-Date).ToUniversalTime().ToString('o')
    Save-Summary
    Pop-Location
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process') }
}
if ($summary.status -eq 'failed') { throw "Fault drills failed; every attempted case retained in $out\summary.json" }
Write-Host "Fault drills $($summary.status). Evidence: $out\summary.json"
