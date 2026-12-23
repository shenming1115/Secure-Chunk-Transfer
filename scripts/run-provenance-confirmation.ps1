param([Parameter(Mandatory)][string]$Plan,[Parameter(Mandatory)][string]$Gates)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $root
$p=Get-Content -LiteralPath $Plan -Raw | ConvertFrom-Json
if($p.schema -ne 'frozen-provenance2-confirmation-v2'){throw 'An adapter-compatible new frozen revision is required; original plan is preserved'}
$count=@($p.paths).Count*@($p.conditions).Count*@($p.scenarios).Count*[int]$p.repetitions_per_cell
if($count -ne $p.planned_runs -or $count -ne 400 -or $p.repetitions_per_cell -ne 20){throw 'Frozen plan cardinality mismatch'}
foreach($property in $p.frozen_files_sha256.PSObject.Properties) {
    if((Get-FileHash -LiteralPath (Join-Path $root $property.Name) -Algorithm SHA256).Hash.ToLowerInvariant() -ne $property.Value){throw "Frozen source/config drift: $($property.Name)"}
}
$binary=[ordered]@{}
foreach($name in @('coordinator.exe','receiver.exe','sender.exe','analyze.exe','live.test.exe')){$binary[$name]=(Get-FileHash -LiteralPath (Join-Path $root "dist/provenance-live/$name") -Algorithm SHA256).Hash.ToLowerInvariant()}
$g=Get-Content -LiteralPath $Gates -Raw | ConvertFrom-Json
if(-not $g.focused_key_lifecycle_passed -or -not $g.required_checks_passed){throw 'Focused lifecycle and required verification gates must pass'}
foreach($path in $p.paths){foreach($scenario in @('clean','gate-corruption','forged-victim','gate-restart','gate-rotation')){
    $matches=@($g.runs|Where-Object {$_.path -eq $path -and $_.scenario -eq $scenario})
    if($matches.Count -ne 1){throw "Missing/ambiguous live gate: $path $scenario"}
    $dir=Join-Path $root "results/provenance-live/$($matches[0].run_id)"
    $r=Get-Content -LiteralPath (Join-Path $dir 'result.json') -Raw|ConvertFrom-Json
    $eff=Get-Content -LiteralPath (Join-Path $dir 'requested-effective.json') -Raw|ConvertFrom-Json
    if($r.status -ne 'PASS' -or -not $r.hash_match -or -not $r.audit_valid -or -not $r.effective_verified -or $r.post_quarantine_assignments -ne 0){throw 'Live evidence gate failed'}
    foreach($name in $binary.Keys){if($eff.binary_sha256.$name -ne $binary[$name]){throw 'Smoke/build fingerprint mismatch'}}
}}
$matrixID='formal-provenance2-'+(Get-Date -Format 'yyyyMMdd-HHmmss')+'-seed24018566'
$out=Join-Path $root "results/formal-matrix/$matrixID"
if(Test-Path -LiteralPath $out){throw 'Matrix ID already exists; never overwrite or silently resume'}
New-Item -ItemType Directory -Path $out|Out-Null
$schedule=[Collections.ArrayList]::new()
for($rep=0;$rep -lt $p.repetitions_per_cell;$rep++){foreach($path in $p.paths){foreach($condition in $p.conditions){foreach($scenario in $p.scenarios){
    [void]$schedule.Add([pscustomobject]@{path=$path;condition=$condition.id;policy=$condition.policy;scenario=$scenario.id;repetition=($rep+1);seed=([long]$p.seed_pairing.first+$rep)})
}}}}
$rng=[Random]::new([int]$p.seed_pairing.schedule_shuffle_seed)
for($i=$schedule.Count-1;$i -gt 0;$i--){$j=$rng.Next($i+1);$item=$schedule[$i];$schedule[$i]=$schedule[$j];$schedule[$j]=$item}
$index=0
foreach($row in $schedule){$index++;$row|Add-Member NoteProperty order $index;$row|Add-Member NoteProperty run_id "live-provenance2-$matrixID-cell$('{0:D3}' -f $index)"}
$schedule | Export-Csv (Join-Path $out 'randomized-schedule.csv') -NoTypeInformation -Encoding utf8
[ordered]@{matrix_id=$matrixID;frozen_plan=(Resolve-Path $Plan).Path;frozen_plan_sha256=(Get-FileHash $Plan -Algorithm SHA256).Hash.ToLowerInvariant();planned_runs=$count;binary_sha256=$binary;gates_sha256=(Get-FileHash $Gates -Algorithm SHA256).Hash.ToLowerInvariant();powershell=$PSVersionTable.PSVersion.ToString();dotnet=[Environment]::Version.ToString();runtime=[Runtime.InteropServices.RuntimeInformation]::OSDescription;execution='sequential';vm_validation=$false}|ConvertTo-Json -Depth 8|Set-Content (Join-Path $out 'matrix-plan.json') -Encoding utf8
foreach($row in $schedule){
    Write-Host "PROVENANCE MATRIX $($row.order)/$count $($row.path) $($row.policy) $($row.scenario) seed=$($row.seed)"
    $exitCode=0
    try {
        foreach($property in $p.frozen_files_sha256.PSObject.Properties){if((Get-FileHash -LiteralPath (Join-Path $root $property.Name) -Algorithm SHA256).Hash.ToLowerInvariant() -ne $property.Value){throw 'Frozen source/config drift during matrix'}}
        foreach($name in $binary.Keys){if((Get-FileHash -LiteralPath (Join-Path $root "dist/provenance-live/$name") -Algorithm SHA256).Hash.ToLowerInvariant() -ne $binary[$name]){throw 'Frozen binary drift during matrix'}}
        & pwsh -NoProfile -File (Join-Path $PSScriptRoot 'run-stage5-live-windows.ps1') -ProvenanceLive -ProvenancePath $row.path -ProvenancePolicy $row.policy -ProvenanceScenario $row.scenario -ProvenanceRunID $row.run_id -Seed $row.seed -SkipBuild *>&1 | Tee-Object -FilePath (Join-Path $out 'runner.log') -Append | Out-Null
        $exitCode=$LASTEXITCODE
    } catch {$exitCode=1}
    $resultPath=Join-Path $root "results/provenance-live/$($row.run_id)/result.json"
    $status=[ordered]@{order=$row.order;run_id=$row.run_id;launcher_exit_code=$exitCode;observed=(Test-Path -LiteralPath $resultPath);result_path=$resultPath;recorded_utc=[DateTime]::UtcNow.ToString('o')}
    $status|ConvertTo-Json -Compress|Add-Content (Join-Path $out 'run-status.jsonl') -Encoding utf8
}
Write-Host "Matrix complete (including retained failures): $matrixID"
Write-Host "All scheduled outcomes: $out/run-status.jsonl"
& (Join-Path $PSScriptRoot 'summarize-provenance-confirmation.ps1') -MatrixDirectory $out
