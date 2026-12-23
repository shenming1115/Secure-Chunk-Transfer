param(
    [int]$Repeat = 20,
    [int64]$Seed = 24018566,
    [int]$FileSizeMB = 64,
    [int]$ChunkSizeKB = 256,
    [int]$AgentCount = 4,
    [switch]$JetStream,
    [switch]$SkipBuild,
    [string]$ExistingCampaignID = ''
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'fault-schedule.ps1')
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if ($Repeat -lt 1 -or $FileSizeMB -lt 1 -or $ChunkSizeKB -lt 1 -or $AgentCount -lt 4) { throw 'Invalid ablation parameters; four Agents are required' }
$campaignID = if ($ExistingCampaignID) { $ExistingCampaignID } else { "shared-awareness-$(Get-Date -Format yyyyMMdd-HHmmss)-seed$Seed" }
if ($campaignID -notmatch '^shared-awareness-[0-9]{8}-[0-9]{6}-seed[0-9]+$') { throw 'Invalid campaign ID' }
$outDir = Join-Path $root "results\shared-network-ablation\$campaignID"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$planPath = Join-Path $outDir 'ablation-plan.json'
$configs = [ordered]@{
    full = 'config/scheduler.example.json'
    no_shared_awareness = 'config/ablation.no-shared-network-awareness.json'
}
$configHashes = [ordered]@{}
foreach ($variant in $configs.Keys) {
    $configHashes[$variant] = (Get-FileHash -LiteralPath (Join-Path $root $configs[$variant]) -Algorithm SHA256).Hash
}
$plan = [ordered]@{
    schema_version = 1; campaign_id = $campaignID; scenario = 'shared-network-malicious-control'; mode = 'dual-trust-adaptive'
    repeat = $Repeat; seed_base = $Seed; file_size_mb = $FileSizeMB; chunk_size_kb = $ChunkSizeKB; agent_count = $AgentCount
    jetstream = [bool]$JetStream; variants = $configs; scheduler_config_sha256 = $configHashes
    topology = 'local_windows_jetstream_agent_fault_emulation'; vm_evidence = $false
    interpretation = 'Shared-awareness ablation only; not a fixed-threshold baseline. Schedule paired by repetition and randomized across variants.'
}
if ($ExistingCampaignID) {
    if (-not (Test-Path -LiteralPath $planPath)) { throw 'Cannot resume without the original plan' }
    $old = Get-Content -LiteralPath $planPath -Raw | ConvertFrom-Json
    foreach ($field in @('repeat','seed_base','file_size_mb','chunk_size_kb','agent_count','jetstream')) {
        if ($old.$field -ne $plan[$field]) { throw "Resume setting changed: $field" }
    }
    foreach ($variant in $configs.Keys) {
        if ($old.scheduler_config_sha256.$variant -ne $configHashes[$variant]) { throw "Config changed since campaign creation: $variant" }
    }
} else {
    $plan | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $planPath -Encoding UTF8
}
$schedule = [System.Collections.ArrayList]::new()
for ($repetition = 1; $repetition -le $Repeat; $repetition++) {
    $fault = New-FaultSchedule -ScenarioName 'shared-network-malicious-control' -RunSeed ($Seed + [int64]$repetition * 1000)
    foreach ($variant in $configs.Keys) {
        [void]$schedule.Add([pscustomobject]@{
            repetition = $repetition; variant = $variant; scheduler_config = $configs[$variant]
            fault_schedule_digest_sha256 = $fault.Digest
            experiment_id = "$campaignID-$variant"
        })
    }
}
$rng = [Random]::new([int]($Seed % [int]::MaxValue))
for ($i = $schedule.Count - 1; $i -gt 0; $i--) {
    $j = $rng.Next($i + 1); $swap = $schedule[$i]; $schedule[$i] = $schedule[$j]; $schedule[$j] = $swap
}
$schedulePath = Join-Path $outDir 'randomized-schedule.csv'
if ($ExistingCampaignID) {
    $oldSchedule = @(Import-Csv -LiteralPath $schedulePath)
    if ($oldSchedule.Count -ne $schedule.Count) { throw 'Stored schedule length differs' }
    for ($i = 0; $i -lt $schedule.Count; $i++) {
        foreach ($field in @('repetition','variant','fault_schedule_digest_sha256','experiment_id')) {
            if ([string]$oldSchedule[$i].$field -ne [string]$schedule[$i].$field) { throw "Stored schedule changed at row ${i}: $field" }
        }
    }
} else {
    $schedule | Export-Csv -LiteralPath $schedulePath -NoTypeInformation -Encoding UTF8
}
if (-not $SkipBuild) {
    $previousCache = $env:GOCACHE; $previousModules = $env:GOMODCACHE
    try {
        $env:GOCACHE = Join-Path $root '.gocache'; $env:GOMODCACHE = Join-Path $root '.gomodcache'
        & (Join-Path $PSScriptRoot 'build-windows.ps1')
        if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { throw 'Build failed' }
    } finally { $env:GOCACHE = $previousCache; $env:GOMODCACHE = $previousModules }
    $SkipBuild = $true
}
$binaryHashes = [ordered]@{}
foreach ($name in @('sender.exe','receiver.exe','agent.exe','coordinator.exe','analyze.exe','analyze-study.exe')) {
    $path = Join-Path $root "dist\windows\$name"
    if (-not (Test-Path -LiteralPath $path)) { throw "Required binary missing: $path" }
    $binaryHashes[$name] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
}
$binaryManifest = Join-Path $outDir 'campaign-binaries.json'
if ($ExistingCampaignID) {
    $oldHashes = (Get-Content -LiteralPath $binaryManifest -Raw | ConvertFrom-Json).sha256
    foreach ($name in $binaryHashes.Keys) { if ($oldHashes.$name -ne $binaryHashes[$name]) { throw "Binary changed since campaign creation: $name" } }
} else {
    [ordered]@{schema_version=1;sha256=$binaryHashes;captured_at_utc=[DateTime]::UtcNow.ToString('o')} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $binaryManifest -Encoding UTF8
}
$statusPath = Join-Path $outDir 'run-status.json'
$status = [System.Collections.ArrayList]::new()
if ($ExistingCampaignID -and (Test-Path -LiteralPath $statusPath)) {
    foreach ($item in @(Get-Content -LiteralPath $statusPath -Raw | ConvertFrom-Json)) { [void]$status.Add($item) }
}
$runNumber = 0
foreach ($run in $schedule) {
    $runNumber++
    if (@($status | Where-Object { $_.experiment_id -eq $run.experiment_id -and $_.repetition -eq $run.repetition }).Count) { continue }
    Write-Host "SHARED ABLATION $runNumber/$($schedule.Count) variant=$($run.variant) repetition=$($run.repetition)"
    $arguments = @{
        Scenario='shared-network-malicious-control';Mode='dual-trust-adaptive';Repeat=1;RunIndexStart=$run.repetition
        FileSizeMB=$FileSizeMB;ChunkSizeKB=$ChunkSizeKB;AgentCount=$AgentCount;Seed=$Seed;ExperimentID=$run.experiment_id
        TimeoutSeconds=120;SkipBuild=[bool]$SkipBuild;JetStream=[bool]$JetStream;SchedulerConfig=$run.scheduler_config
    }
    $launcherStatus = 'completed'; $exitCode = 0; $errorMessage = ''
    try {
        & (Join-Path $PSScriptRoot 'run-stage5-live-windows.ps1') @arguments *>&1 | Tee-Object -FilePath (Join-Path $outDir 'runner.log') -Append | Out-Null
        if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { $exitCode = [int]$LASTEXITCODE; $launcherStatus = 'failed' }
    } catch {
        $launcherStatus = 'failed'; $exitCode = 1; $errorMessage = $_.Exception.Message
        Write-Warning "Retained launcher failure: $($run.experiment_id) repetition=$($run.repetition)"
    }
    [void]$status.Add([pscustomobject]@{
        experiment_id=$run.experiment_id;variant=$run.variant;scenario='shared-network-malicious-control';mode='dual-trust-adaptive';repetition=$run.repetition;planned_repeats=1
        launcher_status=$launcherStatus;launcher_exit_code=$exitCode;error=$errorMessage
    })
    @($status.ToArray()) | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $statusPath -Encoding UTF8
}
foreach ($variant in $configs.Keys) {
    $prefix = "$campaignID-$variant"
    $variantOut = Join-Path $outDir $variant
    & (Join-Path $PSScriptRoot 'analyze-fault-campaign.ps1') -ExperimentPrefix $prefix -ResultsRoot (Join-Path $root 'results/stage5-live') -OutDirectory $variantOut -StatusFile $statusPath
}
Write-Host "Shared-awareness ablation: $outDir"
