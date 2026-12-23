param(
    [Parameter(Mandatory=$true)][string]$Scenario,
    [string]$OutputRoot = "results/controlled",
    [int]$RepetitionThreshold = 20,
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$scenarioPath = (Resolve-Path $Scenario).Path
$outputPath = if ([IO.Path]::IsPathRooted($OutputRoot)) { $OutputRoot } else { Join-Path $root $OutputRoot }
$evaluate = Join-Path $root 'dist/windows/evaluate.exe'
$planPath = Join-Path ([IO.Path]::GetTempPath()) ("cp2-runtime-plan-" + [guid]::NewGuid().ToString('N') + '.json')
$runtimeDirectories = [System.Collections.Generic.List[string]]::new()
$previousGoCache = $env:GOCACHE
$previousGoModCache = $env:GOMODCACHE
$env:GOCACHE = Join-Path $root '.gocache'
$env:GOMODCACHE = Join-Path $root '.gomodcache'
New-Item -ItemType Directory -Force $env:GOCACHE, $env:GOMODCACHE | Out-Null

function Invoke-Evaluate {
    param([string[]]$Arguments)
    & $evaluate @Arguments
    if ($LASTEXITCODE -ne 0) { throw "evaluate failed with exit code $LASTEXITCODE" }
}

try {
    if (-not $SkipBuild -or -not (Test-Path -LiteralPath $evaluate)) {
        New-Item -ItemType Directory -Force (Split-Path -Parent $evaluate) | Out-Null
        & go build -mod=readonly -o $evaluate ./cmd/evaluate
        if ($LASTEXITCODE -ne 0) { throw "failed to build evaluate.exe" }
    }
    Invoke-Evaluate -Arguments @('validate-scenario','-scenario',$scenarioPath)
    Invoke-Evaluate -Arguments @('plan','-scenario',$scenarioPath,'-out',$planPath)
    $plan = Get-Content -LiteralPath $planPath -Raw | ConvertFrom-Json

    foreach ($run in @($plan.runs)) {
        if (($run.input_file.size_bytes % 1MB) -ne 0) { throw "Stage 5 real runner requires input size divisible by 1 MiB" }
        if (($run.chunk_size_bytes % 1KB) -ne 0) { throw "Stage 5 real runner requires chunk size divisible by 1 KiB" }
        $fileMB = [int]($run.input_file.size_bytes / 1MB)
        $chunkKB = [int]($run.chunk_size_bytes / 1KB)
        $timeoutSeconds = [Math]::Max(1, [int][Math]::Ceiling($run.runtime.timeout_ms / 1000.0))
        $runtimeDirectory = Join-Path ([IO.Path]::GetTempPath()) ("cp2-controlled-runtime-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Force $runtimeDirectory | Out-Null
        [void]$runtimeDirectories.Add($runtimeDirectory)
        $schedulerConfig = Join-Path $runtimeDirectory 'scheduler.json'
        $schedulerJSON = [ordered]@{
            enable_predictive_scheduling = [bool]$run.prediction_enabled
            enable_diversity_scheduling = [bool]$run.features.diversity_enabled
            diversity_replica_set_size = [Math]::Max(1, [int]$run.features.diversity_replica_set_size)
            diversity_max_per_domain = [int]$run.features.diversity_max_per_domain
            diversity_allow_relaxation = [bool]$run.features.diversity_allow_relaxation
        } | ConvertTo-Json -Depth 5
        [IO.File]::WriteAllText($schedulerConfig, $schedulerJSON, [Text.UTF8Encoding]::new($false))
        $inventoryArguments = @()
        if ([bool]$run.features.diversity_enabled) {
            $inventorySign = Join-Path $root 'dist/windows/inventory-sign.exe'
            if (-not (Test-Path -LiteralPath $inventorySign)) {
                & go build -mod=readonly -o $inventorySign ./cmd/inventory-sign
                if ($LASTEXITCODE -ne 0) { throw "failed to build inventory-sign.exe" }
            }
            $unsignedInventory = Join-Path $runtimeDirectory 'inventory-unsigned.json'
            $signedInventory = Join-Path $runtimeDirectory 'inventory.json'
            $inventorySecret = Join-Path $runtimeDirectory 'inventory-secret'
            [IO.File]::WriteAllText($inventorySecret, [guid]::NewGuid().ToString('N'), [Text.Encoding]::UTF8)
            $inventoryAgents = @($run.agents | ForEach-Object { [ordered]@{ agent_id=[string]$_.agent_id; failure_domain=[string]$_.failure_domain; host_group=[string]$_.failure_domain; network_segment='loopback'; storage_class=[string]$run.features.storage_profile } })
            $inventoryJSON = [ordered]@{ version=1; generation=1; agents=$inventoryAgents; hmac_sha256='' } | ConvertTo-Json -Depth 8
            [IO.File]::WriteAllText($unsignedInventory, $inventoryJSON, [Text.UTF8Encoding]::new($false))
            & $inventorySign '-in' $unsignedInventory '-out' $signedInventory '-secret-file' $inventorySecret
            if ($LASTEXITCODE -ne 0) { throw "failed to authenticate controlled Agent inventory" }
            $inventoryArguments = @('-AgentInventory',$signedInventory,'-AgentInventorySecretFile',$inventorySecret)
        }
        $experimentID = "controlled-$($run.scenario_id)-$($run.mode)-seed$($run.seed)-" + [guid]::NewGuid().ToString('N')
        # The legacy live runner derives run seed as BaseSeed + 1000 for run 1.
        $baseSeed = [int64]$run.seed - 1000
        $stageArguments = @(
            '-NoProfile','-ExecutionPolicy','Bypass','-File',(Join-Path $root 'scripts/run-stage5-live-windows.ps1'),
            '-ProjectRoot',$root,'-Scenario',[string]$run.campaign,'-Mode',[string]$run.scheduler_mode,
            '-Repeat','1','-FileSizeMB',"$fileMB",'-ChunkSizeKB',"$chunkKB",'-AgentCount',"$(@($run.agents).Count)",
            '-Seed',"$baseSeed",'-ExperimentID',$experimentID,'-TimeoutSeconds',"$timeoutSeconds",
            '-LeaseMilliseconds',"$($run.runtime.lease_ms)",'-RetryLimit',"$($run.runtime.retry_limit)",
            '-TickMilliseconds',"$($run.runtime.tick_ms)",'-AgentWorkers',"$($run.runtime.concurrency)",
            '-SchedulerConfig',$schedulerConfig,'-StorageProfile',[string]$run.features.storage_profile,
            '-VerificationMode',[string]$run.features.merkle_mode,'-ErasureDataShards',"$([Math]::Max(1, [int]$run.features.erasure_data_shards))",
            '-ErasureParityShards',"$([Math]::Max(1, [int]$run.features.erasure_parity_shards))",'-InputContentSeed',"$($run.input_file.content_seed)",'-JetStream','-DeterministicFaultTrigger'
        )
        $stageArguments += $inventoryArguments
        $knownRunDirectories = @{}
        Get-ChildItem (Join-Path $root 'results/stage5-live') -Directory -ErrorAction SilentlyContinue | ForEach-Object { $knownRunDirectories[$_.FullName] = $true }
        $stageError = $null
        try {
            & powershell.exe @stageArguments
            if ($LASTEXITCODE -ne 0) { $stageError = "Stage 5 exited $LASTEXITCODE" }
        } catch {
            $stageError = $_.Exception.Message
        }

        $rawRun = Get-ChildItem (Join-Path $root 'results/stage5-live') -Directory -ErrorAction SilentlyContinue |
            Where-Object {
                $profile = Join-Path $_.FullName 'experiment-profile.json'
                if (-not (Test-Path -LiteralPath $profile)) { return $false }
                try { return ((Get-Content -LiteralPath $profile -Raw | ConvertFrom-Json).experiment_id -eq $experimentID) } catch { return $false }
            } | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
        if ($null -eq $rawRun) {
            $rawRun = Get-ChildItem (Join-Path $root 'results/stage5-live') -Directory -ErrorAction SilentlyContinue |
                Where-Object { -not $knownRunDirectories.ContainsKey($_.FullName) } |
                Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
        }
        if ($null -eq $rawRun) {
            throw "No raw run directory was produced for $experimentID. Stage error: $stageError"
        }
        $finalize = @('finalize','-scenario',$scenarioPath,'-raw-run',$rawRun.FullName,'-output-root',$outputPath,'-mode',[string]$run.mode,'-seed',"$($run.seed)",'-repetition',"$($run.repetition)")
        if ([bool]$run.prediction_enabled) { $finalize += '-prediction' }
        if ([bool]$run.warmup) { $finalize += '-warmup' }
        try {
            Invoke-Evaluate -Arguments $finalize
        } catch {
            # Raw evidence remains preserved even when strict finalization fails.
            Write-Warning "Finalization failed for $experimentID; raw run retained at $($rawRun.FullName): $($_.Exception.Message)"
        }
    }

    $summaryPrefix = Join-Path $outputPath ("summary-" + (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssfffffffZ'))
    Invoke-Evaluate -Arguments @('aggregate','-results',$outputPath,'-out-prefix',$summaryPrefix,'-repetition-threshold',"$RepetitionThreshold")
    $scanPath = Join-Path $outputPath ("evidence-scan-" + (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssfffffffZ') + '.json')
    Invoke-Evaluate -Arguments @('scan-evidence','-results',$outputPath,'-out',$scanPath)
    Write-Host "Controlled experiment complete. Append-only bundles: $outputPath"
    Write-Host "Aggregate outputs: $summaryPrefix.json, $summaryPrefix.csv, $summaryPrefix.md"
    Write-Host "Evidence scan: $scanPath"
} finally {
    if (Test-Path -LiteralPath $planPath) { Remove-Item -LiteralPath $planPath -Force }
    foreach ($directory in $runtimeDirectories) { if (Test-Path -LiteralPath $directory) { Remove-Item -LiteralPath $directory -Recurse -Force } }
    $env:GOCACHE = $previousGoCache
    $env:GOMODCACHE = $previousGoModCache
}
