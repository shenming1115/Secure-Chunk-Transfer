param(
    [int]$Repeat = 20,
    [string]$Scenarios = "slow-honest,temporary-timeout,shared-network-degradation",
    [int]$FileSizeMB = 1,
    [int]$ChunkSizeKB = 256,
    [int]$AgentCount = 2,
    [int64]$Seed = 24018566,
    [switch]$DeterministicFaultTrigger
)
$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$id = "honest-fp-$(Get-Date -Format yyyyMMdd-HHmmss)-seed$Seed"
$out = Join-Path $root "results\honest-fp\$id"
New-Item -ItemType Directory -Force $out | Out-Null
$status = @()
foreach ($scenario in (@($Scenarios -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) ) {
    $eid = "$id-dual-trust-adaptive-$scenario"
    $args = @{ Scenario=$scenario; Mode="dual-trust-adaptive"; Repeat=$Repeat; FileSizeMB=$FileSizeMB; ChunkSizeKB=$ChunkSizeKB; AgentCount=$AgentCount; Seed=$Seed; ExperimentID=$eid; TimeoutSeconds=120; DeterministicFaultTrigger=[bool]$DeterministicFaultTrigger }
    try { & (Join-Path $PSScriptRoot "run-stage5-live-windows.ps1") @args; $code=if($null -eq $LASTEXITCODE){0}else{[int]$LASTEXITCODE}; $status += [ordered]@{experiment_id=$eid;scenario=$scenario;planned_repeats=$Repeat;launcher_exit_code=$code;launcher_status=if($code -eq 0){"completed"}else{"failed"}} }
    catch { $status += [ordered]@{experiment_id=$eid;scenario=$scenario;planned_repeats=$Repeat;launcher_exit_code=1;launcher_status="failed";error=$_.Exception.Message}; Write-Warning "honest FP run failed but retained: $eid" }
}
$status | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $out "run-status.json") -Encoding UTF8
$analysis = Join-Path $out "honest-false-positive-analysis.json"
& (Join-Path $PSScriptRoot "analyze-honest-fp.ps1") -ResultsRoot (Join-Path $root "results\stage5-live") -ExperimentPrefix $id -OutFile $analysis
Write-Host "Honest FP experiment: $out"
