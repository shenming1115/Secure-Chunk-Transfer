param([Parameter(Mandatory)][string]$MatrixDirectory)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $root
$matrix=(Resolve-Path -LiteralPath $MatrixDirectory).Path
$plan=Get-Content (Join-Path $matrix 'matrix-plan.json') -Raw|ConvertFrom-Json
$schedule=@(Import-Csv (Join-Path $matrix 'randomized-schedule.csv'))
$analyzer=Join-Path $root 'dist/provenance-live/analyze.exe'
if((Get-FileHash $analyzer -Algorithm SHA256).Hash.ToLowerInvariant() -ne $plan.binary_sha256.'analyze.exe'){throw 'Analyzer differs from frozen binary'}
$rows=[Collections.Generic.List[object]]::new()
foreach($cell in $schedule){
    $dir=Join-Path $root "results/provenance-live/$($cell.run_id)"
    $private=Join-Path $root ".private-live/$($cell.run_id)"
    $errors=[Collections.Generic.List[string]]::new()
    $record=[ordered]@{run_id=$cell.run_id;schema_valid=$false;coordinator_audit_valid=$false;receiver_audit_valid=$false;secret_scan_valid=$false;actual_receipt_protocol_counts=[ordered]@{};actual_result_protocol_counts=[ordered]@{};actual_content_proof_protocol_counts=[ordered]@{};wire_protocol_valid=$false;errors=$errors}
    if(-not (Test-Path (Join-Path $dir 'result.json'))){$errors.Add('missing_result');$rows.Add([pscustomobject]$record);continue}
    foreach($kind in @('coordinator','receiver')){
        $events=if($kind -eq 'coordinator'){'events.jsonl'}else{'receiver-events.jsonl'}
        $validation=Join-Path $dir "independent-$kind-audit.json"
        if(Test-Path $validation){throw 'Independent verification output already exists; do not overwrite'}
        & $analyzer -events (Join-Path $dir $events) -audit-secret-file (Join-Path $private 'audit.secret') -require-event-chain -require-audit-mac -out $validation 2>$null
        $record["${kind}_audit_valid"]=$LASTEXITCODE -eq 0
        if($LASTEXITCODE -ne 0){$errors.Add("${kind}_audit_invalid")}
    }
    $schema=Join-Path $dir 'schema-validation.json'
    if(-not (Test-Path $schema)){& (Join-Path $PSScriptRoot 'validate-experiment-schema.ps1') -ResultsJson (Join-Path $dir 'result.json')|Out-Null}
    if(Test-Path $schema){$record.schema_valid=[bool](Get-Content $schema -Raw|ConvertFrom-Json).valid}
    if(-not $record.schema_valid){$errors.Add('schema_invalid')}
    $actual=[ordered]@{};$results=[ordered]@{};$proofs=[ordered]@{}
    foreach($wire in Get-ChildItem $private -Filter '*-wire.jsonl' -File){foreach($line in Get-Content $wire.FullName){
        $r=$line|ConvertFrom-Json;$rv=[string]$r.protocol_version;if(-not $results.Contains($rv)){$results[$rv]=0};$results[$rv]++
        if($null -ne $r.receipt){$v=[string]$r.receipt.protocol_version;if(-not $actual.Contains($v)){$actual[$v]=0};$actual[$v]++;$pv=if($null -ne $r.receipt.content_proof){[string]$r.receipt.content_proof.protocol_version}else{'absent'};if(-not $proofs.Contains($pv)){$proofs[$pv]=0};$proofs[$pv]++}
    }}
    $expected=if($cell.policy -eq 'dual-trust-provenance-v2'){'4'}elseif($cell.path -eq 'v4-encrypted-erasure-merkle-root'){'2'}else{'1'}
    $expectedProof=if($cell.policy -eq 'dual-trust-provenance-v2'){'3'}else{'absent'}
    $record.actual_receipt_protocol_counts=$actual;$record.actual_result_protocol_counts=$results;$record.actual_content_proof_protocol_counts=$proofs
    $record.wire_protocol_valid=$actual.Count -eq 1 -and $actual.Contains($expected) -and $results.Count -eq 1 -and $results.Contains('2') -and $proofs.Count -eq 1 -and $proofs.Contains($expectedProof)
    if(-not $record.wire_protocol_valid){$errors.Add('effective_wire_protocol_mismatch_or_missing')}
    $secrets=@(Get-ChildItem $private -File|Where-Object {$_.Extension -in @('.key','.secret')}|ForEach-Object {[IO.File]::ReadAllText($_.FullName).Trim()})
    $safe=$true
    foreach($file in Get-ChildItem $dir -Recurse -File){$text=[IO.File]::ReadAllText($file.FullName);foreach($secretValue in $secrets){if($secretValue.Length -ge 16 -and $text.Contains($secretValue)){$safe=$false}};if($text.Contains('abcdefghabcdefgh')){$safe=$false}}
    $record.secret_scan_valid=$safe;if(-not $safe){$errors.Add('secret_or_plaintext_match_content_suppressed')}
    $rows.Add([pscustomobject]$record)
}
$out=Join-Path $matrix 'independent-evidence-validation.json'
if(Test-Path $out){throw 'Campaign validation already exists; retain rather than overwrite'}
[ordered]@{schema='independent-provenance-campaign-validation-v1';verifier_sha256=(Get-FileHash $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant();planned=$schedule.Count;checked=$rows.Count;valid=@($rows|Where-Object {$_.errors.Count -eq 0}).Count;rows=$rows.ToArray();note='Receipt/content/result signatures and MACs were verified by the frozen Go live adapter; this postprocessor independently rechecks both audit files, result schema, observed protocol versions and exact secret/plaintext leakage. No secret contents are output.'}|ConvertTo-Json -Depth 12|Set-Content $out -Encoding utf8
Write-Host "Independent campaign validation: $out"
if(@($rows|Where-Object {$_.errors.Count -gt 0}).Count){throw 'One or more evidence checks failed; all outcomes retained'}
