param(
    [string]$OriginalExperiment = 'core-ablation-20260810-093531-seed24018566',
    [int]$Repeat = 1,
    [int64]$Seed = 24018566,
    [switch]$SkipBuild
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$combinations = 'without_on_off_pattern_detection:temporary-timeout,without_probation_recovery:shared-network-degradation'
$started = (Get-Date).ToUniversalTime()
$args = @{ Repeat=$Repeat; Scenarios='temporary-timeout,shared-network-degradation'; FileSizeMB=1; ChunkSizeKB=256; AgentCount=2; Seed=$Seed; Profiles=''; Combinations=$combinations; RetryOf=$OriginalExperiment; SkipBuild=[bool]$SkipBuild }
& (Join-Path $PSScriptRoot 'run-core-ablation.ps1') @args
$retryRoot = Get-ChildItem (Join-Path $root 'results\core-ablation') -Directory | Where-Object { $_.Name -match "^core-ablation-.*-seed$Seed$" } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $retryRoot) { throw 'retry result directory was not created' }
$originalStatusPath = Join-Path (Join-Path $root 'results\core-ablation' $OriginalExperiment) 'run-status.json'
$originalRows = if (Test-Path $originalStatusPath) { @(Get-Content $originalStatusPath -Raw | ConvertFrom-Json) } else { @() }
$dispositions = @()
foreach ($pair in @(@('without_on_off_pattern_detection','temporary-timeout'), @('without_probation_recovery','shared-network-degradation'))) {
    $profile = $pair[0]; $scenario = $pair[1]
    $old = @($originalRows | Where-Object { $_.profile -eq $profile -and $_.scenario -eq $scenario })
    $newID = "$($retryRoot.Name)-$profile-$scenario"
    $new = @(Get-Content (Join-Path $retryRoot.FullName 'run-status.json') -Raw | ConvertFrom-Json | Where-Object { $_.profile -eq $profile -and $_.scenario -eq $scenario })
    $dispositions += [ordered]@{ original_experiment_id=$OriginalExperiment; original_profile=$profile; original_scenario=$scenario; original_launcher_status=if($old.Count -gt 0){$old[0].launcher_status}else{'MISSING'}; retry_experiment_id=$newID; retry_status=if($new.Count -gt 0){$new[0].launcher_status}else{'MISSING'}; retry_reason='recover exactly two missing raw ablation combinations without overwriting original evidence'; started_utc=$started.ToString('o'); completed_utc=(Get-Date).ToUniversalTime().ToString('o') }
}
$dispositions | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $retryRoot.FullName 'retry-disposition.json') -Encoding UTF8
Write-Host "Recovered ablation evidence: $($retryRoot.FullName)"
