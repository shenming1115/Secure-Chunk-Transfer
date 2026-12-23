param(
    [int]$Repeat = 20,
    [string]$Scenarios = "slow-honest,temporary-timeout,shared-network-degradation,on-off-malicious",
    [int]$FileSizeMB = 4,
    [int]$ChunkSizeKB = 256,
    [int]$AgentCount = 2,
    [int64]$Seed = 24018566,
    [switch]$SkipBuild,
    [string]$Profiles = "",
    [string]$Combinations = "",
    [string]$RetryOf = ""
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$runID = "core-ablation-$(Get-Date -Format yyyyMMdd-HHmmss)-seed$Seed"
$profiles = [ordered]@{
    full_proposed = "config/scheduler.example.json"
    without_dual_trust_separation = "config/ablation.no-dual-trust.json"
    without_adaptive_threshold = "config/ablation.no-adaptive-threshold.json"
    without_on_off_pattern_detection = "config/ablation.no-on-off-pattern.json"
    without_shared_network_awareness = "config/ablation.no-shared-network-awareness.json"
    without_probation_recovery = "config/ablation.no-probation-recovery.json"
}
$profileNames = @('full_proposed','without_dual_trust_separation','without_adaptive_threshold','without_on_off_pattern_detection','without_shared_network_awareness','without_probation_recovery')
$planDir = Join-Path $root "results\core-ablation\$runID"
New-Item -ItemType Directory -Force $planDir | Out-Null
$statusRows = @()
[ordered]@{
    run_id = $runID
    repeat = $Repeat
    seed_base = $Seed
    scenarios = @($Scenarios -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    profiles = $profiles
    fixed_file_size_mb = $FileSizeMB
    fixed_chunk_size_kb = $ChunkSizeKB
    fixed_agent_count = $AgentCount
    vm_validation = "not included"
} | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $planDir "ablation-plan.json") -Encoding UTF8

if ($Combinations) {
    $jobs = @($Combinations -split ',' | ForEach-Object {
        $parts = $_.Trim() -split ':', 2
        if ($parts.Count -ne 2 -or $profileNames -notcontains ([string]$parts[0]).Trim()) { throw "invalid ablation combination '$($_)'; expected profile:scenario" }
        [ordered]@{ profile=$parts[0]; scenario=$parts[1] }
    })
} else {
    $selectedProfiles = if ($Profiles) { @($Profiles -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @($profiles.Keys) }
    $jobs = @()
    foreach ($selectedProfile in $selectedProfiles) {
        if ($profileNames -notcontains $selectedProfile) { throw "unknown ablation profile '$selectedProfile'" }
        foreach ($scenario in (@($Scenarios -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }))) {
            $jobs += [ordered]@{ profile=$selectedProfile; scenario=$scenario }
        }
    }
}
foreach ($job in $jobs) {
    $profileKey = [string]$job.profile
    $profilePath = [string]$profiles[$profileKey]
    $scenario = $job.scenario
    $experimentID = "$runID-$profileKey-$scenario"
    $arguments = @{ Scenario=$scenario; Mode="dual-trust-adaptive"; Repeat=$Repeat; FileSizeMB=$FileSizeMB; ChunkSizeKB=$ChunkSizeKB; AgentCount=$AgentCount; Seed=$Seed; ExperimentID=$experimentID; SchedulerConfig=$profilePath; TimeoutSeconds=120; SkipBuild=[bool]$SkipBuild }
    try {
        & (Join-Path $PSScriptRoot "run-stage5-live-windows.ps1") @arguments
        $exitCode = if ($null -eq $LASTEXITCODE) { 0 } else { [int]$LASTEXITCODE }
        $statusRows += [ordered]@{ experiment_id=$experimentID; profile=$profileKey; scenario=$scenario; planned_repeats=$Repeat; launcher_exit_code=$exitCode; launcher_status=if($exitCode -eq 0){"completed"}else{"failed"}; retry_of=$RetryOf }
    } catch {
        $statusRows += [ordered]@{ experiment_id=$experimentID; profile=$profileKey; scenario=$scenario; planned_repeats=$Repeat; launcher_exit_code=1; launcher_status="failed"; error=$_.Exception.Message; retry_of=$RetryOf }
        Write-Warning "core ablation failed but will be retained: $experimentID"
    }
}
$statusRows | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $planDir "run-status.json") -Encoding UTF8

$analysis = Join-Path $planDir "ablation-study-analysis.json"
& (Join-Path $root "dist\windows\analyze-study.exe") -results (Join-Path $root "results\stage5-live") -experiment-prefix $runID -out $analysis -svg (Join-Path $planDir "ablation-throughput-chart.svg")
& (Join-Path $PSScriptRoot "analyze-honest-fp.ps1") -ResultsRoot (Join-Path $root "results\stage5-live") -OutFile (Join-Path $planDir "honest-false-positive-analysis.json")
Write-Host "Core ablation plan: $planDir\ablation-plan.json"
Write-Host "Core ablation analysis: $analysis"
Write-Host "Core ablation run status: $planDir\run-status.json"
