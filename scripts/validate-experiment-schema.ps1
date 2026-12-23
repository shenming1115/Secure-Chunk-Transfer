param(
    [Parameter(Mandatory=$true)][string]$ResultsJson
)
$ErrorActionPreference = 'Stop'
$allowedHarness = @('PASS','FAIL','ERROR')
$allowedOutcome = @('COMPLETED','REJECTED_AS_EXPECTED','QUARANTINED_AS_EXPECTED','FAILED_UNEXPECTEDLY','NOT_EXECUTED')
if (-not (Test-Path -LiteralPath $ResultsJson)) { throw "results file not found: $ResultsJson" }
$parsed = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $ResultsJson -Raw)
$rows = @($parsed)
if ($rows.Count -eq 0) { throw 'results file contains no records' }
$errors = [System.Collections.Generic.List[string]]::new()
foreach ($row in $rows) {
    foreach ($name in @('run_id','scenario','status','harness_status','system_outcome','expected_outcome','security_classification','operational_classification')) {
        if (-not ($row.PSObject.Properties.Name -contains $name) -or [string]::IsNullOrWhiteSpace([string]$row.$name)) { [void]$errors.Add("$($row.run_id): missing $name") }
    }
    if ($row.harness_status -notin $allowedHarness) { [void]$errors.Add("$($row.run_id): invalid harness_status '$($row.harness_status)'") }
    if ($row.system_outcome -notin $allowedOutcome) { [void]$errors.Add("$($row.run_id): invalid system_outcome '$($row.system_outcome)'") }
    if ($row.status -eq 'PASS' -and $row.harness_status -ne 'PASS') { [void]$errors.Add("$($row.run_id): PASS requires harness_status PASS") }
    if ($row.harness_status -eq 'ERROR' -and $row.system_outcome -ne 'NOT_EXECUTED') { [void]$errors.Add("$($row.run_id): ERROR must be NOT_EXECUTED") }
    if (-not ($row.PSObject.Properties.Name -contains 'expectation_matched')) { [void]$errors.Add("$($row.run_id): missing expectation_matched") }
    if ([bool]$row.expectation_matched -ne [bool]($row.harness_status -eq 'PASS' -and $row.system_outcome -eq $row.expected_outcome)) { [void]$errors.Add("$($row.run_id): inconsistent expectation_matched") }
    foreach ($name in @('hash_match','audit_valid')) { if (-not ($row.PSObject.Properties.Name -contains $name)) { [void]$errors.Add("$($row.run_id): missing $name") } }
}
$report = [ordered]@{ schema='experiment-result-v2'; source=(Resolve-Path -LiteralPath $ResultsJson).Path; records=$rows.Count; valid=($errors.Count -eq 0); errors=@($errors); generated_utc=(Get-Date).ToUniversalTime().ToString('o') }
$out = Join-Path (Split-Path -Parent (Resolve-Path -LiteralPath $ResultsJson)) 'schema-validation.json'
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $out -Encoding UTF8
$report | ConvertTo-Json -Depth 8
if ($errors.Count -gt 0) { exit 1 }
