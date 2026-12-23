param(
    [Parameter(Mandatory=$true)][string]$ExperimentPrefix,
    [string]$ResultsRoot = ".\results\stage5-live",
    [Parameter(Mandatory=$true)][string]$OutDirectory,
    [string]$StatusFile = ""
)
$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$resultsPath = (Resolve-Path $ResultsRoot).Path
$outPath = [IO.Path]::GetFullPath($OutDirectory)
New-Item -ItemType Directory -Force $outPath | Out-Null

function Get-Stats([double[]]$Values) {
    $v = @($Values | Sort-Object)
    if ($v.Count -eq 0) { return [ordered]@{ count=0; median=$null; iqr=$null; mean=$null; sd=$null; ci95_low=$null; ci95_high=$null } }
    $mean = ($v | Measure-Object -Average).Average
    $sum = 0.0; foreach($x in $v){$sum += ([double]$x-$mean)*([double]$x-$mean)}
    $sd = if($v.Count -gt 1){[Math]::Sqrt($sum/($v.Count-1))}else{0}
    $median = if(($v.Count%2)-eq 1){[double]$v[[int]($v.Count/2)]}else{([double]$v[$v.Count/2-1]+[double]$v[$v.Count/2])/2}
    $q1 = [double]$v[[int][Math]::Floor(($v.Count-1)*0.25)]
    $q3 = [double]$v[[int][Math]::Floor(($v.Count-1)*0.75)]
    $margin = 1.96*$sd/[Math]::Sqrt($v.Count)
    return [ordered]@{ count=$v.Count; median=$median; iqr=($q3-$q1); mean=[double]$mean; sd=$sd; ci95_low=([double]$mean-$margin); ci95_high=([double]$mean+$margin) }
}

$rows = @()
foreach($rf in Get-ChildItem $resultsPath -Recurse -Filter result.json -File){
    try {$r=Get-Content $rf.FullName -Raw|ConvertFrom-Json;$p=Get-Content (Join-Path $rf.DirectoryName 'experiment-profile.json') -Raw|ConvertFrom-Json;$a=Get-Content (Join-Path $rf.DirectoryName 'analysis.json') -Raw|ConvertFrom-Json} catch { continue }
    if(-not ([string]$p.experiment_id).StartsWith($ExperimentPrefix)){continue}
    $c=$a.classification
    $cryptoMs=$null
    if ($a.event_chain_valid -and $a.audit_mac_valid) {
        $eventPath=Join-Path $rf.DirectoryName 'events.jsonl'
        if (Test-Path -LiteralPath $eventPath) {
            try {
                $final=Get-Content -LiteralPath $eventPath -Tail 1 | ConvertFrom-Json
                $m=$final.metrics
                if ($final.type -eq 'final' -and $final.status -eq 'verified' -and $m.receiver_crypto_timing_complete -eq $true -and $m.receiver_crypto_timing_scope -eq 'v2_chunk_payload_blake3_chunk_hmac_final_blake3_excludes_io') {
                    $cryptoMs=([double]$m.receiver_chunk_hash_nanoseconds+[double]$m.receiver_chunk_auth_nanoseconds+[double]$m.receiver_final_hash_nanoseconds)/1e6
                }
            } catch { $cryptoMs=$null }
        }
    }
    $rows += [pscustomobject]@{experiment_id=$p.experiment_id;scenario=$r.scenario;mode=$r.mode;run_index=[int]$r.run_index;result=$r.result;duration_ms=[double]$r.duration_ms;throughput_mbps=[double]$r.throughput_mbps;crypto_verification_ms=$cryptoMs;true_positive=[int]$c.true_positive;true_negative=[int]$c.true_negative;false_positive=[int]$c.false_positive;false_negative=[int]$c.false_negative;precision=[double]$c.precision;recall=[double]$c.recall;f1=[double]$c.f1;fpr=[double]$c.false_positive_rate;event_chain_valid=[bool]$a.event_chain_valid;audit_mac_valid=[bool]$a.audit_mac_valid}
}
if($rows.Count -eq 0){throw "No result rows found for experiment prefix $ExperimentPrefix"}
$groups=@()
foreach($g in ($rows|Group-Object scenario,mode)){
    $x=@($g.Group);$tp=($x|Measure-Object true_positive -Sum).Sum;$tn=($x|Measure-Object true_negative -Sum).Sum;$fp=($x|Measure-Object false_positive -Sum).Sum;$fn=($x|Measure-Object false_negative -Sum).Sum;$den=$tp+$tn+$fp+$fn
    $groups += [ordered]@{scenario=$x[0].scenario;mode=$x[0].mode;runs=$x.Count;passes=@($x|?{$_.result -eq 'PASS'}).Count;failures=@($x|?{$_.result -ne 'PASS'}).Count;duration_ms=Get-Stats @($x|% duration_ms);throughput_mbps=Get-Stats @($x|% throughput_mbps);crypto_verification_ms=Get-Stats @($x|?{$null -ne $_.crypto_verification_ms}|% crypto_verification_ms);classification=[ordered]@{true_positive=$tp;true_negative=$tn;false_positive=$fp;false_negative=$fn;precision=if(($tp+$fp)-gt 0){$tp/($tp+$fp)}else{$null};recall=if(($tp+$fn)-gt 0){$tp/($tp+$fn)}else{$null};f1=if((2*$tp+$fp+$fn)-gt 0){2*$tp/(2*$tp+$fp+$fn)}else{$null};fpr=if(($fp+$tn)-gt 0){$fp/($fp+$tn)}else{$null};undefined_reason=if(($tp+$fn)-eq 0){'no_malicious_agent_ground_truth'}elseif(($tp+$fp)-eq 0){'no_positive_predictions'}else{$null}};audit=[ordered]@{all_event_chains_valid=@($x|?{-not $_.event_chain_valid}).Count -eq 0;all_audit_macs_valid=@($x|?{-not $_.audit_mac_valid}).Count -eq 0}}
}
$planned=0;$launcherFailed=0;$statusRows=@()
if($StatusFile -and (Test-Path $StatusFile)){$statusData=Get-Content $StatusFile -Raw|ConvertFrom-Json;$statusRows=@($statusData|ForEach-Object {$_});$planned=($statusRows|Measure-Object planned_repeats -Sum).Sum;$launcherFailed=@($statusRows|?{$_.launcher_status -eq 'failed'}).Count}
$observed=$rows.Count;$missing=[Math]::Max(0,[int]$planned-$observed)
$systemFailures=@($rows|Where-Object {$_.result -ne 'PASS'}).Count
$studyExe=Join-Path $root 'dist\windows\analyze-study.exe';$studyOut=Join-Path $outPath 'study-analysis.json';$svg=Join-Path $outPath 'throughput.svg'
& $studyExe -results $resultsPath -experiment-prefix $ExperimentPrefix -out $studyOut -svg $svg
$report=[ordered]@{experiment_prefix=$ExperimentPrefix;planned_runs=[int]$planned;observed_runs=$observed;system_failed_runs=$systemFailures;missing_runs=$missing;failed_or_skipped_runs=($systemFailures+$missing);launcher_failed_groups=$launcherFailed;groups=$groups;study_analysis=(Get-Content $studyOut -Raw|ConvertFrom-Json)}
$report|ConvertTo-Json -Depth 20|Set-Content (Join-Path $outPath 'final-statistics.json') -Encoding UTF8
$rows|Export-Csv (Join-Path $outPath 'run-level-statistics.csv') -NoTypeInformation -Encoding UTF8
$md=@('# Final statistical summary','',"Experiment prefix: $ExperimentPrefix",'',"Planned runs: $planned | Observed: $observed | System failures: $systemFailures | Missing/skipped: $missing | Launcher failures: $launcherFailed",'', '| Scenario | Mode | Runs | Passes | Failures | Median ms | IQR ms | Mean ms | SD ms | 95% CI ms | Timed crypto ms | F1 | FPR | Audit valid |','|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|')
foreach($g in $groups){$d=$g.duration_ms;$cl=$g.classification;$crypto=if($g.crypto_verification_ms.count -gt 0){[math]::Round($g.crypto_verification_ms.median,3)}else{'N/A'};$f1=if($null -eq $cl.f1){'N/A'}else{[math]::Round($cl.f1,4)};$fpr=if($null -eq $cl.fpr){'N/A'}else{[math]::Round($cl.fpr,4)};$md += "| $($g.scenario) | $($g.mode) | $($g.runs) | $($g.passes) | $($g.failures) | $([math]::Round($d.median,3)) | $([math]::Round($d.iqr,3)) | $([math]::Round($d.mean,3)) | $([math]::Round($d.sd,3)) | $([math]::Round($d.ci95_low,3))..$([math]::Round($d.ci95_high,3)) | $crypto | $f1 | $fpr | $($g.audit.all_event_chains_valid -and $g.audit.all_audit_macs_valid) |"}
$md += 'N/A means the relevant detection denominator is absent; see `final-statistics.json` for `undefined_reason`.'
$md += @('','Mann-Whitney U and Cliffs delta are in `study-analysis.json` under `comparisons_vs_performance_only`.','')
$md -join "`n"|Set-Content (Join-Path $outPath 'final-statistics.md') -Encoding UTF8
Write-Host "Final statistics: $outPath"
