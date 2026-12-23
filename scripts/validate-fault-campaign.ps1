param(
    [Parameter(Mandatory=$true)][string]$ScheduleCsv,
    [Parameter(Mandatory=$true)][string]$StatusJson,
    [Parameter(Mandatory=$true)][string]$RunLevelCsv,
    [Parameter(Mandatory=$true)][string]$SummaryJson,
    [string]$ExperimentPrefix = '',
    [nullable[int64]]$SeedBase = $null,
    [string]$OutFile = ''
)
$ErrorActionPreference = 'Stop'
$schedule = @(Import-Csv -LiteralPath (Resolve-Path -LiteralPath $ScheduleCsv).Path)
$status = @((Get-Content -LiteralPath (Resolve-Path -LiteralPath $StatusJson).Path -Raw | ConvertFrom-Json))
$runs = @(Import-Csv -LiteralPath (Resolve-Path -LiteralPath $RunLevelCsv).Path)
$summary = Get-Content -LiteralPath (Resolve-Path -LiteralPath $SummaryJson).Path -Raw | ConvertFrom-Json
if ($ExperimentPrefix) {
    $schedule = @($schedule | Where-Object { ([string]$_.experiment_id).StartsWith($ExperimentPrefix) })
    $status = @($status | Where-Object { ([string]$_.experiment_id).StartsWith($ExperimentPrefix) })
    $runs = @($runs | Where-Object { ([string]$_.experiment_id).StartsWith($ExperimentPrefix) })
}
$errors = [System.Collections.Generic.List[string]]::new()
if ($schedule.Count -eq 0 -or $status.Count -ne $schedule.Count) { [void]$errors.Add('missing schedule or status rows') }
if ($summary.planned_runs -ne $schedule.Count -or $summary.observed_runs -ne $runs.Count) { [void]$errors.Add('summary denominator mismatch') }
$scheduleByKey = @{}; $statusByKey = @{}; $runByKey = @{}
foreach ($item in $schedule) {
    $repetition = if ($item.PSObject.Properties['repetition']) { [int]$item.repetition } else { 0 }
    $key = "$($item.experiment_id)|$repetition"
    if ($scheduleByKey.ContainsKey($key)) { [void]$errors.Add("duplicate scheduled run $key") }
    $scheduleByKey[$key] = $item
}
foreach ($item in $status) {
    $key = "$($item.experiment_id)|$([int]$item.repetition)"
    if ($statusByKey.ContainsKey($key)) { [void]$errors.Add("duplicate status $key") }
    if (-not $scheduleByKey.ContainsKey($key)) { [void]$errors.Add("unscheduled status $key") }
    if ($item.launcher_status -notin @('completed','failed','recovered_raw_result')) { [void]$errors.Add("invalid launcher status $key") }
    $statusByKey[$key] = $item
}
foreach ($item in $runs) {
    $key = "$($item.experiment_id)|$([int]$item.run_index)"
    if ($runByKey.ContainsKey($key)) { [void]$errors.Add("duplicate raw run $key") }
    if (-not $scheduleByKey.ContainsKey($key)) { [void]$errors.Add("unscheduled raw run $key"); continue }
    $planned = $scheduleByKey[$key]
    if ($item.schedule_digest -ne $planned.fault_schedule_digest_sha256) { [void]$errors.Add("fault digest mismatch $key") }
    if ($null -ne $SeedBase -and [int64]$item.seed -ne ([int64]$SeedBase + 1000 * [int64]$item.run_index)) { [void]$errors.Add("unexpected run seed $key") }
    foreach ($field in @('source_sha256','config_digest','schedule_digest')) {
        if ([string]$item.$field -notmatch '^[a-fA-F0-9]{64}$') { [void]$errors.Add("invalid $field for $key") }
    }
    if ($item.topology -ne 'local_windows_jetstream_agent_fault_emulation') { [void]$errors.Add("unexpected topology $key") }
    if ([string]::IsNullOrWhiteSpace([string]$item.started_at) -or [string]::IsNullOrWhiteSpace([string]$item.ended_at) -or [string]::IsNullOrWhiteSpace([string]$item.trace_directory)) { [void]$errors.Add("missing timing or trace reference $key") }
    $runByKey[$key] = $item
}
foreach ($group in $schedule | Group-Object scenario,repetition) {
    $unique = @($group.Group | Select-Object -ExpandProperty fault_schedule_digest_sha256 -Unique)
    if ($unique.Count -ne 1) { [void]$errors.Add("unpaired schedule digest $($group.Name)") }
}
$report = [ordered]@{
    schema = 'fault-campaign-validation-v1'; generated_utc = [DateTime]::UtcNow.ToString('o')
    planned = $schedule.Count; status_rows = $status.Count; raw_rows = $runs.Count
    missing_raw = $schedule.Count - $runs.Count
    launcher_failed = @($status | Where-Object launcher_status -eq 'failed').Count
    incomplete = @($runs | Where-Object completed -ne 'True').Count
    insufficient_exposure = @($runs | Where-Object fault_exposure_status -ne 'EXPOSED_WITH_RECOVERY').Count
    invalid_audit = @($runs | Where-Object audit_valid -ne 'True').Count
    valid = $errors.Count -eq 0; errors = @($errors)
}
if ($OutFile) { $report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutFile -Encoding UTF8 }
$report | ConvertTo-Json -Depth 8
if ($errors.Count) { exit 1 }
