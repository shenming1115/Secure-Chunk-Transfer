param(
    [switch]$ProvenanceLiveGate,
    [string]$ProvenancePlan = '',
    [string]$ProvenanceGates = '',
    [string]$ProvenancePath = 'v3-encrypted-merkle-root',
    [string]$ProvenanceScenario = 'clean',
    [string]$ProvenancePolicy = 'dual-trust-provenance-v2',
    [int]$Repeat = 20,
    [string]$Scenarios = "normal,slow-honest,temporary-timeout,shared-network-degradation,persistent-malicious,on-off-malicious",
    [string]$RequestedModes = "performance-only,verification-only,verification-driven-fixed,dual-trust-adaptive",
    [int]$FileSizeMB = 4,
    [int]$ChunkSizeKB = 256,
    [int]$AgentCount = 2,
    [int64]$Seed = 24018566,
    [switch]$JetStream,
    [switch]$SkipBuild,
    [string]$ExistingMatrixID = ""
)

$ErrorActionPreference = "Stop"
if ($ProvenancePlan) {
    & (Join-Path $PSScriptRoot 'run-provenance-confirmation.ps1') -Plan $ProvenancePlan -Gates $ProvenanceGates
    return
}
if ($ProvenanceLiveGate) {
    & (Join-Path $PSScriptRoot 'run-stage5-live-windows.ps1') -ProvenanceLive -ProvenancePath $ProvenancePath -ProvenanceScenario $ProvenanceScenario -ProvenancePolicy $ProvenancePolicy -Seed $Seed -SkipBuild:$SkipBuild
    return
}
. (Join-Path $PSScriptRoot 'fault-schedule.ps1')
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$matrixID = if ($ExistingMatrixID) { $ExistingMatrixID } else { "formal-$(Get-Date -Format yyyyMMdd-HHmmss)-seed$Seed" }
if ($matrixID -notmatch '^formal-[0-9]{8}-[0-9]{6}-seed[0-9]+$') { throw 'ExistingMatrixID is invalid' }
$matrixDir = Join-Path $root "results\formal-matrix\$matrixID"
New-Item -ItemType Directory -Force -Path $matrixDir | Out-Null
$scenarioSet = @($Scenarios -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if ($Repeat -lt 1 -or $FileSizeMB -lt 1 -or $ChunkSizeKB -lt 1 -or $AgentCount -lt 1 -or $scenarioSet.Count -eq 0) {
    throw "Repeat, file/chunk/agent sizes, and scenarios must be positive"
}

$availableModes = [ordered]@{
    "performance-only" = ""
    "verification-only" = ""
    "verification-driven-fixed" = "config/ablation.fixed-threshold.json"
    "dual-trust-adaptive" = "config/scheduler.example.json"
    "dual-trust-adaptive-repeat3" = "config/scheduler.repeat3-candidate.json"
}
$modes = [ordered]@{}
foreach ($requestedMode in ($RequestedModes -split ',' | ForEach-Object { $_.Trim() })) {
    if (-not $availableModes.Contains($requestedMode)) { throw "Unknown formal-matrix mode: $requestedMode" }
    if ($modes.Contains($requestedMode)) { throw "Duplicate formal-matrix mode: $requestedMode" }
    $modes[$requestedMode] = $availableModes[$requestedMode]
}
if ($modes.Count -eq 0) { throw 'At least one mode is required' }
$configHashes = [ordered]@{}
foreach ($modeName in $modes.Keys) {
    $configHashes[$modeName] = if ($modes[$modeName]) { (Get-FileHash -LiteralPath (Join-Path $root $modes[$modeName]) -Algorithm SHA256).Hash } else { '' }
}
$plan = [ordered]@{
    matrix_id = $matrixID
    repeat = $Repeat
    seed_base = $Seed
    scenarios = $scenarioSet
    modes = @($modes.Keys)
    scheduler_config_sha256 = $configHashes
    file_size_mb = $FileSizeMB
    chunk_size_kb = $ChunkSizeKB
    agent_count = $AgentCount
    agent_count_semantics = 'minimum requested runner parameter; scenario definitions may add Agents or runner may fill with healthy extras'
    actual_agent_count_by_scenario = [ordered]@{
        'temporary-timeout-recovery' = [Math]::Max(3,$AgentCount)
        'shared-network-malicious-control' = [Math]::Max(4,$AgentCount)
    }
    jetstream = [bool]$JetStream
    fixed_variables = [ordered]@{
        source_file_generated_per_run = $true
        source_digest_recorded = $true
        malicious_identity_by_scenario = $true
        network_condition = "local runner; no VM claim"
        policy_config_digest = $true
        event_hash_chain = $true
        event_audit_mac = $true
        fault_schedule_schema = 1
        fault_schedule_oracle = 'evaluation_only_not_coordinator_input'
    }
    vm_validation = "not included; requires independent VMs and tc/netem"
}
$planPath=Join-Path $matrixDir 'matrix-plan.json'
if ($ExistingMatrixID) {
    if (-not (Test-Path -LiteralPath $planPath)) { throw "Existing matrix plan not found: $planPath" }
    $oldPlan=Get-Content -LiteralPath $planPath -Raw | ConvertFrom-Json
    if ($oldPlan.repeat -ne $Repeat -or $oldPlan.seed_base -ne $Seed -or $oldPlan.file_size_mb -ne $FileSizeMB -or $oldPlan.chunk_size_kb -ne $ChunkSizeKB -or $oldPlan.agent_count -ne $AgentCount -or $oldPlan.jetstream -ne [bool]$JetStream -or (@($oldPlan.scenarios) -join ',') -ne ($scenarioSet -join ',') -or (@($oldPlan.modes) -join ',') -ne (@($modes.Keys) -join ',')) {
        throw 'Resume settings differ from the original matrix plan'
    }
    if ($null -ne $oldPlan.scheduler_config_sha256) {
        foreach ($modeName in $modes.Keys) {
            if ([string]$oldPlan.scheduler_config_sha256.$modeName -ne [string]$configHashes[$modeName]) { throw "Resume config digest changed for $modeName" }
        }
    }
} else {
    $plan | ConvertTo-Json -Depth 8 | Set-Content $planPath -Encoding UTF8
}
if (-not $SkipBuild) {
    $buildCache=$env:GOCACHE;$buildModules=$env:GOMODCACHE
    try {
        $env:GOCACHE=Join-Path $root '.gocache'
        $env:GOMODCACHE=Join-Path $root '.gomodcache'
        & (Join-Path $PSScriptRoot 'build-windows.ps1')
        if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { throw 'Windows binary build failed before formal matrix' }
    } finally { $env:GOCACHE=$buildCache;$env:GOMODCACHE=$buildModules }
    $SkipBuild=$true
}
$binaryManifestPath=Join-Path $matrixDir 'matrix-binaries.json'
if (-not $ExistingMatrixID -and -not (Test-Path -LiteralPath $binaryManifestPath)) {
    $binaryHashes=[ordered]@{}
    foreach($binaryName in @('sender.exe','receiver.exe','agent.exe','coordinator.exe','analyze.exe','analyze-study.exe')) {
        $binaryPath=Join-Path $root "dist\windows\$binaryName"
        $binaryHashes[$binaryName]=if(Test-Path -LiteralPath $binaryPath){(Get-FileHash -LiteralPath $binaryPath -Algorithm SHA256).Hash}else{$null}
    }
    [ordered]@{schema_version=1;environment='local_windows_jetstream';captured_at_utc=[DateTime]::UtcNow.ToString('o');sha256=$binaryHashes}|ConvertTo-Json -Depth 5|Set-Content $binaryManifestPath -Encoding UTF8
}
$schedule = [System.Collections.ArrayList]::new()
for ($repetition = 1; $repetition -le $Repeat; $repetition++) {
    foreach ($modeEntry in $modes.GetEnumerator()) {
        foreach ($scenario in $scenarioSet) {
            $fault=New-FaultSchedule -ScenarioName $scenario -RunSeed ($Seed + ([int64]$repetition * 1000))
            $faultDigest=if ($null -ne $fault) { $fault.Digest } else { '' }
            [void]$schedule.Add([pscustomobject]@{ repetition=$repetition; mode=$modeEntry.Key; scenario=$scenario; scheduler_config=$modeEntry.Value; fault_schedule_digest_sha256=$faultDigest; experiment_id="$matrixID-$($modeEntry.Key)-$scenario" })
        }
    }
}
$rng = [Random]::new([int]($Seed % [int]::MaxValue))
for ($i = $schedule.Count - 1; $i -gt 0; $i--) {
    $j = $rng.Next($i + 1)
    $item = $schedule[$i]; $schedule[$i] = $schedule[$j]; $schedule[$j] = $item
}
$schedule | Select-Object repetition,mode,scenario,fault_schedule_digest_sha256,experiment_id | Export-Csv (Join-Path $matrixDir 'randomized-schedule.csv') -NoTypeInformation -Encoding UTF8
$statusPath = Join-Path $matrixDir 'run-status.json'
$statusRows = [System.Collections.ArrayList]::new()
if ($ExistingMatrixID -and (Test-Path -LiteralPath $statusPath)) {
    foreach ($existing in @(Get-Content -LiteralPath $statusPath -Raw | ConvertFrom-Json)) { [void]$statusRows.Add($existing) }
}
$existingRaw=@{}
if ($ExistingMatrixID) {
    foreach ($directory in Get-ChildItem (Join-Path $root 'results/stage5-live') -Directory) {
        $profilePath=Join-Path $directory.FullName 'experiment-profile.json'
        $resultPath=Join-Path $directory.FullName 'result.json'
        if (-not (Test-Path -LiteralPath $profilePath) -or -not (Test-Path -LiteralPath $resultPath)) { continue }
        try {
            $profile=Get-Content -LiteralPath $profilePath -Raw | ConvertFrom-Json
            $result=Get-Content -LiteralPath $resultPath -Raw | ConvertFrom-Json
            if (([string]$profile.experiment_id).StartsWith($matrixID)) {
                $existingRaw["$($profile.experiment_id)|$($result.run_index)"]=$directory.FullName
            }
        } catch { continue }
    }
}
$previousCache=$env:GOCACHE; $previousModules=$env:GOMODCACHE
try {
    $env:GOCACHE=Join-Path $root '.gocache'
    $env:GOMODCACHE=Join-Path $root '.gomodcache'
    $runNumber=0
    foreach ($run in $schedule) {
        $runNumber++
        if (@($statusRows | Where-Object { $_.experiment_id -eq $run.experiment_id -and $_.repetition -eq $run.repetition }).Count -gt 0) { continue }
        $runKey="$($run.experiment_id)|$($run.repetition)"
        if ($existingRaw.ContainsKey($runKey)) {
            [void]$statusRows.Add([pscustomobject]@{experiment_id=$run.experiment_id;mode=$run.mode;scenario=$run.scenario;repetition=$run.repetition;planned_repeats=1;launcher_exit_code=0;launcher_status='recovered_raw_result';raw_directory=$existingRaw[$runKey]})
            @($statusRows.ToArray()) | ConvertTo-Json -Depth 8 | Set-Content $statusPath -Encoding UTF8
            continue
        }
        Write-Host "FORMAL MATRIX $runNumber/$($schedule.Count) mode=$($run.mode) scenario=$($run.scenario) repetition=$($run.repetition)"
        $arguments = @{ Scenario=$run.scenario; Mode=$run.mode; Repeat=1; RunIndexStart=$run.repetition; FileSizeMB=$FileSizeMB; ChunkSizeKB=$ChunkSizeKB; AgentCount=$AgentCount; Seed=$Seed; ExperimentID=$run.experiment_id; TimeoutSeconds=120; SkipBuild=[bool]$SkipBuild; JetStream=[bool]$JetStream }
        if ($run.scheduler_config) { $arguments.SchedulerConfig = $run.scheduler_config }
        $exitCode=0; $launcherStatus='completed'; $errorMessage=''
        try {
            & (Join-Path $PSScriptRoot 'run-stage5-live-windows.ps1') @arguments *>&1 | Tee-Object -FilePath (Join-Path $matrixDir 'runner.log') -Append | Out-Null
            if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { $exitCode=[int]$LASTEXITCODE; $launcherStatus='failed' }
        } catch {
            $exitCode=1; $launcherStatus='failed'; $errorMessage=$_.Exception.Message
            Write-Warning "retained launcher failure: $($run.experiment_id) repetition=$($run.repetition)"
        }
        [void]$statusRows.Add([pscustomobject]@{ experiment_id=$run.experiment_id; mode=$run.mode; scenario=$run.scenario; repetition=$run.repetition; planned_repeats=1; launcher_exit_code=$exitCode; launcher_status=$launcherStatus; error=$errorMessage })
        @($statusRows.ToArray()) | ConvertTo-Json -Depth 8 | Set-Content $statusPath -Encoding UTF8
    }
} finally {
    $env:GOCACHE=$previousCache; $env:GOMODCACHE=$previousModules
}

$analysisExe = Join-Path $root "dist\windows\analyze-study.exe"
$studyOut = Join-Path $matrixDir "formal-study-analysis.json"
$svgOut = Join-Path $matrixDir "formal-throughput-chart.svg"
& $analysisExe -results (Join-Path $root "results\stage5-live") -experiment-prefix $matrixID -out $studyOut -svg $svgOut
if ($LASTEXITCODE -ne 0) { throw "formal study analysis failed" }
& (Join-Path $PSScriptRoot 'generate-final-statistics.ps1') -ExperimentPrefix $matrixID -ResultsRoot (Join-Path $root 'results/stage5-live') -OutDirectory $matrixDir -StatusFile $statusPath
if (@($scenarioSet | Where-Object { $_ -in @('temporary-timeout-recovery','shared-network-malicious-control') }).Count -gt 0) {
    & (Join-Path $PSScriptRoot 'analyze-fault-campaign.ps1') -ExperimentPrefix $matrixID -ResultsRoot (Join-Path $root 'results/stage5-live') -OutDirectory $matrixDir -StatusFile $statusPath
}
Write-Host "Formal matrix plan: $matrixDir\matrix-plan.json"
Write-Host "Formal matrix analysis: $studyOut"
Write-Host "Formal matrix chart: $svgOut"
Write-Host "Formal matrix run status: $matrixDir\run-status.json"
