param(
    [string]$ResultsRoot = ".\results\stage5-live",
    [string]$OutFile = ".\results\stage5-live\honest-false-positive-analysis.json",
    [string]$ExperimentPrefix = ""
)

$ErrorActionPreference = "Stop"
$honestScenarios = @("slow-honest", "temporary-timeout", "shared-network-degradation")
$rows = @()
function Get-Median([double[]]$Values) {
    $v = @($Values | Where-Object { $_ -gt 0 } | Sort-Object)
    if ($v.Count -eq 0) { return 0 }
    $mid = [int][Math]::Floor($v.Count / 2)
    if (($v.Count % 2) -eq 1) { return [double]$v[$mid] }
    return ([double]$v[$mid - 1] + [double]$v[$mid]) / 2.0
}
foreach ($resultFile in Get-ChildItem $ResultsRoot -Recurse -Filter result.json -File) {
    $result = Get-Content $resultFile.FullName -Raw | ConvertFrom-Json
    if ($honestScenarios -notcontains [string]$result.scenario) { continue }
    $analysisPath = Join-Path $resultFile.DirectoryName "analysis.json"
    if (-not (Test-Path $analysisPath)) { continue }
    $analysis = Get-Content $analysisPath -Raw | ConvertFrom-Json
    $profile = $null
    $profilePath = Join-Path $resultFile.DirectoryName "experiment-profile.json"
    if (Test-Path $profilePath) { $profile = Get-Content $profilePath -Raw | ConvertFrom-Json }
    if ($ExperimentPrefix -and (-not $profile -or -not ([string]$profile.experiment_id).StartsWith($ExperimentPrefix))) { continue }
    $rows += [pscustomobject]@{
        experiment_id = if ($profile) { $profile.experiment_id } else { "" }
        scenario = $result.scenario
        mode = $result.mode
        run_index = $result.run_index
        passed = [bool]($result.result -eq "PASS")
        false_positive = [int]$analysis.classification.false_positive
        false_positive_rate = [double]$analysis.classification.false_positive_rate
        honest_quarantine_events = [int]$analysis.quarantines
        recovery_latency_ms = [double]$analysis.recovery_latency_ms.median
        unnecessary_retries = [int]$analysis.unnecessary_retries
        duration_ms = [double]$result.duration_ms
        completion_impact = if ($result.result -eq "PASS") { "completed" } else { "failed" }
        audit_chain_valid = [bool]$analysis.event_chain_valid
        audit_mac_valid = [bool]$analysis.audit_mac_valid
    }
}
if ($rows.Count -eq 0) { throw "No honest-agent analysis rows found under $ResultsRoot" }
$groups = foreach ($group in ($rows | Group-Object scenario, mode)) {
    $g = @($group.Group)
    $first = $g[0]
    [ordered]@{
        scenario = $first.scenario
        mode = $first.mode
        runs = $g.Count
        passes = @($g | Where-Object passed).Count
        false_positive_total = ($g | Measure-Object false_positive -Sum).Sum
        false_positive_rate_mean = ($g | Measure-Object false_positive_rate -Average).Average
        honest_quarantine_events_total = ($g | Measure-Object honest_quarantine_events -Sum).Sum
        unnecessary_retries_total = ($g | Measure-Object unnecessary_retries -Sum).Sum
        recovery_latency_ms_median = Get-Median @($g | ForEach-Object { [double]$_.recovery_latency_ms })
        completion_failure_rate = if ($g.Count -gt 0) { @($g | Where-Object { -not $_.passed }).Count / $g.Count } else { 0 }
        all_audit_chains_valid = @($g | Where-Object { $_.audit_chain_valid -and $_.audit_mac_valid }).Count -eq $g.Count
    }
}
$report = [ordered]@{
    definition = "honest false positive means a non-malicious ground-truth agent identified as quarantined"
    honest_scenarios = $honestScenarios
    rows = $rows
    groups = $groups
}
$parent = Split-Path -Parent $OutFile
if ($parent) { New-Item -ItemType Directory -Force $parent | Out-Null }
$report | ConvertTo-Json -Depth 10 | Set-Content $OutFile -Encoding UTF8
Write-Host "Honest-agent analysis: $((Resolve-Path $OutFile).Path)"
