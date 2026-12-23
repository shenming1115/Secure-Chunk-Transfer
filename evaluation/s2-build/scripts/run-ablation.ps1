param(
    [string]$Scenario = "tamper",
    [int]$FileSizeMB = 16,
    [int]$ChunkSizeKB = 256,
    [int]$Repeat = 20,
    [switch]$SkipBuild
)
$ErrorActionPreference = "Stop"
$profiles = [ordered]@{
    full = "config/scheduler.example.json"
    no_quarantine = "config/ablation.no-quarantine.json"
    no_ewma = "config/ablation.no-ewma.json"
    no_exploration = "config/ablation.no-exploration.json"
    no_fairness = "config/ablation.no-fairness.json"
    no_security_trust = "config/ablation.no-security-trust.json"
    no_operational_trust = "config/ablation.no-operational-trust.json"
    fixed_threshold = "config/ablation.fixed-threshold.json"
    no_probation = "config/ablation.no-probation.json"
    no_shared_network = "config/ablation.no-shared-network.json"
    no_selective_reassignment = "config/ablation.no-selective-reassignment.json"
    no_evidence_decay = "config/ablation.no-evidence-decay.json"
    no_pattern_detection = "config/ablation.no-pattern-detection.json"
}
foreach ($entry in $profiles.GetEnumerator()) {
    $arguments = @("-Scenario",$Scenario,"-Mode","dual-trust-adaptive","-FileSizeMB",$FileSizeMB,"-ChunkSizeKB",$ChunkSizeKB,"-Repeat",$Repeat,"-SchedulerConfig",$entry.Value)
    if ($SkipBuild) { $arguments += "-SkipBuild" }
    & "$PSScriptRoot/run-stage5-live-windows.ps1" @arguments
    if ($LASTEXITCODE -ne 0) { throw "ablation $($entry.Key) failed" }
    $latest = Get-ChildItem "$PSScriptRoot/../results/stage5-live" -Directory | Sort-Object LastWriteTime -Descending | Select-Object -First $Repeat
    foreach ($folder in $latest) { Set-Content (Join-Path $folder.FullName "ablation-label.txt") $entry.Key; Copy-Item $entry.Value (Join-Path $folder.FullName "scheduler-config.json") -Force }
}
& "$PSScriptRoot/../dist/windows/analyze-study.exe" -results "$PSScriptRoot/../results/stage5-live"
