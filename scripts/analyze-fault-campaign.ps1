param(
    [Parameter(Mandatory=$true)][string]$ExperimentPrefix,
    [string]$ResultsRoot = ".\results\stage5-live",
    [Parameter(Mandatory=$true)][string]$OutDirectory,
    [string]$StatusFile = ""
)
$ErrorActionPreference = 'Stop'
$resultsPath=(Resolve-Path -LiteralPath $ResultsRoot).Path
New-Item -ItemType Directory -Force -Path $OutDirectory | Out-Null
$outPath=(Resolve-Path -LiteralPath $OutDirectory).Path

function ConvertTo-UtcDateTime($Value) {
    if ($Value -is [DateTimeOffset]) { return $Value.UtcDateTime }
    if ($Value -is [DateTime]) { return $Value.ToUniversalTime() }
    return [DateTimeOffset]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime
}

function Get-Distribution([double[]]$Values) {
    $v=@($Values|Sort-Object)
    if($v.Count -eq 0){return [ordered]@{count=0;median=$null;iqr=$null;mean=$null;sd=$null;ci95_low=$null;ci95_high=$null}}
    $mean=[double](($v|Measure-Object -Average).Average)
    $sum=0.0;foreach($n in $v){$sum+=([double]$n-$mean)*([double]$n-$mean)}
    $sd=if($v.Count -gt 1){[Math]::Sqrt($sum/($v.Count-1))}else{0.0}
    $mid=if($v.Count%2){[double]$v[[int]($v.Count/2)]}else{([double]$v[$v.Count/2-1]+[double]$v[$v.Count/2])/2}
    $q1=[double]$v[[int][Math]::Floor(($v.Count-1)*0.25)]
    $q3=[double]$v[[int][Math]::Floor(($v.Count-1)*0.75)]
    $margin=1.96*$sd/[Math]::Sqrt($v.Count)
    return [ordered]@{count=$v.Count;median=$mid;iqr=($q3-$q1);mean=$mean;sd=$sd;ci95_low=($mean-$margin);ci95_high=($mean+$margin)}
}

$rows=[System.Collections.ArrayList]::new()
foreach($file in Get-ChildItem -LiteralPath $resultsPath -Filter result.json -File -Recurse){
    $dir=$file.DirectoryName
    $profilePath=Join-Path $dir 'experiment-profile.json'
    $analysisPath=Join-Path $dir 'analysis.json'
    $schedulePath=Join-Path $dir 'fault-schedule.json'
    if(-not(Test-Path -LiteralPath $profilePath)){continue}
    try {$profile=Get-Content -LiteralPath $profilePath -Raw|ConvertFrom-Json} catch {continue}
    if(-not([string]$profile.experiment_id).StartsWith($ExperimentPrefix)){continue}
    try {$result=Get-Content -LiteralPath $file.FullName -Raw|ConvertFrom-Json} catch {continue}
    $analysis=$null;$schedule=$null
    try {if(Test-Path -LiteralPath $analysisPath){$analysis=Get-Content -LiteralPath $analysisPath -Raw|ConvertFrom-Json}} catch {}
    try {if(Test-Path -LiteralPath $schedulePath){$schedule=Get-Content -LiteralPath $schedulePath -Raw|ConvertFrom-Json}} catch {}
    $affected=@(if($null -ne $schedule){$schedule.definition.affected_agents})
    $windowEnd=$null
    if($null -ne $schedule){$windowEnd=(ConvertTo-UtcDateTime $schedule.actual_start_utc).AddMilliseconds([int]$schedule.definition.duration_ms)}
    $firstScore=@{};$lastScore=@{};$minimumScore=@{};$assignments=@{};$faultAssignments=@{};$postSuccess=@{};$firstRecovery=@{};$firstInvalid=$null;$firstDetection=$null;$firstAffectedTimeout=$null;$firstSharedRecognition=$null;$honestQuarantine=0
    foreach($id in $affected){$assignments[$id]=0;$faultAssignments[$id]=0;$postSuccess[$id]=0}
    $maliciousID=if($null -ne $schedule -and $null -ne $schedule.definition.malicious_control){[string]$schedule.definition.malicious_control.agent_id}else{''}
    if (-not $maliciousID -and $null -ne $profile.agent_ground_truth) {
        foreach ($property in $profile.agent_ground_truth.PSObject.Properties) {
            if ([string]$property.Value -match 'malicious') { $maliciousID = [string]$property.Name; break }
        }
    }
    $eventPath=Join-Path $dir 'events.jsonl'
    if(Test-Path -LiteralPath $eventPath){
        foreach($line in [IO.File]::ReadLines($eventPath)){
            try {$event=$line|ConvertFrom-Json} catch {continue}
            $agentID=[string]$event.agent_id
            $stamp=$null
            try {$stamp=ConvertTo-UtcDateTime $event.timestamp} catch {}
            if($event.type -eq 'assignment'){
                if($assignments.ContainsKey($agentID)){
                    $assignments[$agentID]++
                    if($null -ne $windowEnd -and $stamp -lt $windowEnd){$faultAssignments[$agentID]++}
                }
                if($null -ne $event.metrics.causal_trace){
                    if($event.metrics.causal_trace.shared_network_degraded -eq $true -and $null -eq $firstSharedRecognition){$firstSharedRecognition=$stamp}
                    foreach($candidate in @($event.metrics.causal_trace.candidates)){
                        $candidateID=[string]$candidate.agent_id
                        if($candidateID -in $affected){
                            $point=[ordered]@{timestamp=$event.timestamp;security_trust=$candidate.security_trust;operational_reliability=$candidate.operational_reliability;performance_score=$candidate.performance_score}
                            if(-not $firstScore.ContainsKey($candidateID)){$firstScore[$candidateID]=$point}
                            $lastScore[$candidateID]=$point
                            if(-not $minimumScore.ContainsKey($candidateID)){$minimumScore[$candidateID]=[ordered]@{security_trust=[double]$candidate.security_trust;operational_reliability=[double]$candidate.operational_reliability}}
                            $minimumScore[$candidateID].security_trust=[Math]::Min([double]$minimumScore[$candidateID].security_trust,[double]$candidate.security_trust)
                            $minimumScore[$candidateID].operational_reliability=[Math]::Min([double]$minimumScore[$candidateID].operational_reliability,[double]$candidate.operational_reliability)
                        }
                    }
                }
            }
            if($event.type -eq 'timeout' -and $agentID -in $affected -and $null -eq $firstAffectedTimeout){$firstAffectedTimeout=$stamp}
            if($event.type -eq 'result'){
                if($agentID -eq $maliciousID -and $event.status -eq 'rejected' -and $null -eq $firstInvalid){$firstInvalid=$stamp}
                if($event.status -eq 'completed' -and $postSuccess.ContainsKey($agentID) -and $null -ne $windowEnd -and $stamp -ge $windowEnd){
                    $postSuccess[$agentID]++
                    if(-not $firstRecovery.ContainsKey($agentID)){$firstRecovery[$agentID]=[Math]::Max(0,[Math]::Round(($stamp-$windowEnd).TotalMilliseconds))}
                }
            }
            if($event.type -eq 'agent_state_transition' -and $event.status -eq 'quarantined'){
                if($agentID -ne $maliciousID){$honestQuarantine++}
                if($agentID -eq $maliciousID -and $null -eq $firstDetection){$firstDetection=$stamp}
            }
        }
    }
    $scoreChanges=[ordered]@{}
    foreach($id in $affected){
        $first=$firstScore[$id];$last=$lastScore[$id];$minimum=$minimumScore[$id]
        $scoreChanges[$id]=[ordered]@{first=$first;minimum=$minimum;last=$last;delta_security=if($null -ne $first -and $null -ne $last){[double]$last.security_trust-[double]$first.security_trust}else{$null};delta_operational=if($null -ne $first -and $null -ne $last){[double]$last.operational_reliability-[double]$first.operational_reliability}else{$null};trough_security_change=if($null -ne $first -and $null -ne $minimum){[double]$minimum.security_trust-[double]$first.security_trust}else{$null};trough_operational_change=if($null -ne $first -and $null -ne $minimum){[double]$minimum.operational_reliability-[double]$first.operational_reliability}else{$null}}
    }
    $classification=if($null -ne $analysis){$analysis.classification}else{$null}
    $detectionLatency=if($null -ne $firstInvalid -and $null -ne $firstDetection){[Math]::Max(0,[Math]::Round(($firstDetection-$firstInvalid).TotalMilliseconds))}else{$null}
    $sharedRecognitionLatency=if($null -ne $firstAffectedTimeout -and $null -ne $firstSharedRecognition){[Math]::Max(0,[Math]::Round(($firstSharedRecognition-$firstAffectedTimeout).TotalMilliseconds))}else{$null}
    $auditValid=$null -ne $analysis -and $analysis.event_chain_valid -eq $true -and $analysis.audit_mac_valid -eq $true
    $row=[pscustomobject][ordered]@{
        experiment_id=$profile.experiment_id;scenario=$profile.scenario;mode=$profile.mode;run_index=[int]$result.run_index
        result=$result.result;system_outcome=$result.system_outcome;completed=[bool]($result.completed_all -and $result.failed_zero -and $result.hash_match)
        duration_ms=[double]$result.duration_ms;throughput_mbps=[double]$result.throughput_mbps
        fault_exposure_status=$result.fault_exposure_status;fault_exposure_count=$result.fault_exposure_count
        seed=$profile.random_seed;schedule_digest=$profile.fault_schedule_digest_sha256;config_digest=$profile.configuration_digest_sha256
        source_sha256=$profile.test_file_sha256;file_size_mb=$profile.file_size_mb;chunk_size_kb=$profile.chunk_size_kb;agent_count=$profile.agent_count
        git_commit=$profile.git_commit;topology='local_windows_jetstream_agent_fault_emulation';started_at=$result.started_at;ended_at=$result.ended_at
        audit_valid=[bool]$auditValid;trace_directory=$dir
        true_positive=if($null -ne $classification){[int]$classification.true_positive}else{$null}
        true_negative=if($null -ne $classification){[int]$classification.true_negative}else{$null}
        false_positive=if($null -ne $classification){[int]$classification.false_positive}else{$null}
        false_negative=if($null -ne $classification){[int]$classification.false_negative}else{$null}
        honest_quarantines=$honestQuarantine;malicious_detection_latency_ms=$detectionLatency;shared_network_recognition_latency_ms=$sharedRecognitionLatency
        timeouts=if($null -ne $analysis){$analysis.timeouts}else{$result.timeouts}
        retries=if($null -ne $analysis){$analysis.retry_attempts}else{$null}
        unnecessary_retries=if($null -ne $analysis){$analysis.unnecessary_retries}else{$null}
        retransmitted_bytes=if($null -ne $analysis){$analysis.retransmitted_bytes}else{$null}
        retry_amplification_ratio=if($null -ne $analysis){$analysis.retry_amplification_ratio}else{$null}
        shared_network_detections=if($null -ne $analysis){$analysis.correlated_degradation_detections}else{$null}
        scheduler_median_us=if($null -ne $analysis){$analysis.scheduler_decision_us.median}else{$null}
        affected_assignment_counts=($assignments|ConvertTo-Json -Compress)
        affected_fault_window_assignment_counts=($faultAssignments|ConvertTo-Json -Compress)
        post_fault_completions=($postSuccess|ConvertTo-Json -Compress)
        recovery_latency_ms=($firstRecovery|ConvertTo-Json -Compress)
        score_trajectories=($scoreChanges|ConvertTo-Json -Depth 6 -Compress)
        score_trace_reference='events.jsonl:assignment.metrics.causal_trace.candidates'
    }
    [void]$rows.Add($row)
}
if($rows.Count -eq 0){throw "No matching fault-campaign runs for $ExperimentPrefix"}
$statusRows=@();if($StatusFile -and(Test-Path -LiteralPath $StatusFile)){$statusRows=@((Get-Content -LiteralPath $StatusFile -Raw|ConvertFrom-Json)|Where-Object {([string]$_.experiment_id).StartsWith($ExperimentPrefix)})}
$planned=if($statusRows.Count){[int](($statusRows|Measure-Object planned_repeats -Sum).Sum)}else{$rows.Count}
$groups=@()
foreach($group in $rows|Group-Object scenario,mode){
    $items=@($group.Group);$success=@($items|Where-Object completed);$tp=($items|Measure-Object true_positive -Sum).Sum;$tn=($items|Measure-Object true_negative -Sum).Sum;$fp=($items|Measure-Object false_positive -Sum).Sum;$fn=($items|Measure-Object false_negative -Sum).Sum
    $groupPlanned=if($statusRows.Count){@($statusRows|Where-Object {$_.scenario -eq $items[0].scenario -and ($_.mode -eq $items[0].mode -or -not $_.PSObject.Properties['mode'])}).Count}else{$items.Count}
    $recoveryValues=@();$securityDeltas=@();$operationalDeltas=@();$securityTroughs=@();$operationalTroughs=@()
    foreach($item in $items){
        try { $recovery=($item.recovery_latency_ms|ConvertFrom-Json);foreach($property in $recovery.PSObject.Properties){$recoveryValues += [double]$property.Value} } catch {}
        try { $trajectories=($item.score_trajectories|ConvertFrom-Json);foreach($property in $trajectories.PSObject.Properties){if($null -ne $property.Value.delta_security){$securityDeltas += [double]$property.Value.delta_security};if($null -ne $property.Value.delta_operational){$operationalDeltas += [double]$property.Value.delta_operational};if($null -ne $property.Value.trough_security_change){$securityTroughs += [double]$property.Value.trough_security_change};if($null -ne $property.Value.trough_operational_change){$operationalTroughs += [double]$property.Value.trough_operational_change}} } catch {}
    }
    $precision=if(($tp+$fp)-gt 0){$tp/($tp+$fp)}else{$null}
    $recall=if(($tp+$fn)-gt 0){$tp/($tp+$fn)}else{$null}
    $f1=if((2*$tp+$fp+$fn)-gt 0){2*$tp/(2*$tp+$fp+$fn)}else{$null}
    $fpr=if(($fp+$tn)-gt 0){$fp/($fp+$tn)}else{$null}
    $groups += [ordered]@{
        scenario=$items[0].scenario;mode=$items[0].mode;planned=$groupPlanned;completed=$success.Count;failed_or_incomplete=$groupPlanned-$success.Count
        sufficient_exposure=@($items|Where-Object fault_exposure_status -eq 'EXPOSED_WITH_RECOVERY').Count
        conditional_completion_duration_ms=Get-Distribution @($success|ForEach-Object duration_ms)
        all_run_duration_ms=Get-Distribution @($items|ForEach-Object duration_ms)
        conditional_throughput_mbps=Get-Distribution @($success|ForEach-Object throughput_mbps)
        scheduler_median_us=Get-Distribution @($items|Where-Object {$null -ne $_.scheduler_median_us}|ForEach-Object scheduler_median_us)
        retransmitted_bytes=Get-Distribution @($items|Where-Object {$null -ne $_.retransmitted_bytes}|ForEach-Object retransmitted_bytes)
        affected_security_trust_delta=Get-Distribution @($securityDeltas)
        affected_operational_reliability_delta=Get-Distribution @($operationalDeltas)
        affected_security_trust_trough_change=Get-Distribution @($securityTroughs)
        affected_operational_reliability_trough_change=Get-Distribution @($operationalTroughs)
        affected_recovery_latency_ms=Get-Distribution @($recoveryValues)
        malicious_detection_latency_ms=Get-Distribution @($items|Where-Object {$null -ne $_.malicious_detection_latency_ms}|ForEach-Object malicious_detection_latency_ms)
        shared_network_recognition_latency_ms=Get-Distribution @($items|Where-Object {$null -ne $_.shared_network_recognition_latency_ms}|ForEach-Object shared_network_recognition_latency_ms)
        completion_probability=if($groupPlanned -gt 0){$success.Count/$groupPlanned}else{$null}
        honest_quarantines=($items|Measure-Object honest_quarantines -Sum).Sum
        retries=Get-Distribution @($items|Where-Object {$null -ne $_.retries}|ForEach-Object retries)
        classification=[ordered]@{tp=$tp;tn=$tn;fp=$fp;fn=$fn;precision=$precision;recall=$recall;f1=$f1;fpr=$fpr;undefined_reason=if($null -eq $precision -or $null -eq $recall){'no_positive_predictions_or_no_positive_ground_truth'}else{$null}}
        audit_valid=@($items|Where-Object {-not $_.audit_valid}).Count -eq 0
    }
}
$report=[ordered]@{
    schema_version=1;experiment_prefix=$ExperimentPrefix;planned_runs=$planned;observed_runs=$rows.Count;missing_runs=[Math]::Max(0,$planned-$rows.Count)
    launcher_failed_runs=@($statusRows|Where-Object launcher_status -eq 'failed').Count
    groups=$groups
    limitations=@('Local Agent transport fault emulation is not a real shared network or VM result.','Conditional completion time excludes failures; completion probability retains them.','Score trajectories are sampled at scheduler decisions, not continuous telemetry.','Undefined detection denominators are null, not zero.','This report is descriptive; unadjusted approximate Mann-Whitney results from the generic study are exploratory and not a superiority claim.')
}
$rows|ConvertTo-Json -Depth 12|Set-Content (Join-Path $outPath 'fault-run-level.json') -Encoding UTF8
$rows|Export-Csv (Join-Path $outPath 'fault-run-level.csv') -NoTypeInformation -Encoding UTF8
$report|ConvertTo-Json -Depth 14|Set-Content (Join-Path $outPath 'fault-campaign-summary.json') -Encoding UTF8
$markdown=@('# Fault campaign summary','',"Experiment prefix: $ExperimentPrefix",'',"Planned: $planned | Observed: $($rows.Count) | Missing: $($report.missing_runs) | Launcher failed: $($report.launcher_failed_runs)",'', '| Scenario | Mode | Completed/planned | Sufficient exposure | Conditional median ms | Honest quarantines | Precision | Recall | F1 | FPR | Audit valid |','|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|')
foreach($group in $groups){$cl=$group.classification;$markdown+="| $($group.scenario) | $($group.mode) | $($group.completed)/$($group.planned) | $($group.sufficient_exposure) | $($group.conditional_completion_duration_ms.median) | $($group.honest_quarantines) | $(if($null -eq $cl.precision){'N/A'}else{$cl.precision}) | $(if($null -eq $cl.recall){'N/A'}else{$cl.recall}) | $(if($null -eq $cl.f1){'N/A'}else{$cl.f1}) | $(if($null -eq $cl.fpr){'N/A'}else{$cl.fpr}) | $($group.audit_valid) |"}
$markdown+=@('','Completion-time statistics are conditional on completion; failed/incomplete runs remain in the completion denominator and run-level files.','Detection ratios with no denominator are N/A, not zero. Local fault injection is not VM/netem evidence.','Generic approximate Mann-Whitney p-values are exploratory, unpaired, unadjusted for multiple comparisons, and include failed-run wall times; do not interpret them as transfer-speed superiority.','')
$markdown -join "`n"|Set-Content (Join-Path $outPath 'fault-campaign-summary.md') -Encoding UTF8
Write-Host "Fault campaign analysis: $outPath"
