param([Parameter(Mandatory)][string]$MatrixDirectory)
$ErrorActionPreference='Stop'
$schedule=@(Import-Csv (Join-Path $MatrixDirectory 'randomized-schedule.csv'))
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$rows=[Collections.Generic.List[object]]::new()
function EventTime($value){if($value -is [DateTimeOffset]){return $value};if($value -is [DateTime]){return [DateTimeOffset]$value};return [DateTimeOffset]::Parse([string]$value,[Globalization.CultureInfo]::InvariantCulture)}
function Distribution($values){
    $x=@($values|Sort-Object);if($x.Count -eq 0){return $null}
    function Q($q){$p=($x.Count-1)*$q;$i=[int][Math]::Floor($p);$j=[Math]::Min($i+1,$x.Count-1);return [double]$x[$i]+($p-$i)*([double]$x[$j]-[double]$x[$i])}
    $mean=($x|Measure-Object -Average).Average;$sd=$null;$ci=$null
    if($x.Count -gt 1){$ss=0.;foreach($v in $x){$ss+=([double]$v-$mean)*([double]$v-$mean)};$sd=[Math]::Sqrt($ss/($x.Count-1));$ci=@(($mean-1.96*$sd/[Math]::Sqrt($x.Count)),($mean+1.96*$sd/[Math]::Sqrt($x.Count)))}
    return [ordered]@{n=$x.Count;median=(Q .5);q1=(Q .25);q3=(Q .75);iqr=((Q .75)-(Q .25));mean=$mean;sd=$sd;normal_approximation_mean_ci95=$ci}
}
foreach($cell in $schedule){
    $dir=Join-Path $root "results/provenance-live/$($cell.run_id)";$file=Join-Path $dir 'result.json'
    $r=if(Test-Path $file){Get-Content $file -Raw|ConvertFrom-Json}else{$null}
    $completed=$null -ne $r -and $r.hash_match -and $r.coordinator_exit_ok
    $evidenceValid=$null -ne $r -and $r.audit_valid -and $r.effective_verified -and $r.status -eq 'PASS'
    $honest=0;$falsePositive=0;$malicious=0;$detected=0;$minimumS=1.;$agentSummaries=@()
    if($null -ne $r.agents){foreach($property in $r.agents.PSObject.Properties){$a=$property.Value;$isMalicious=$cell.scenario -eq 'authenticated-intermittent-malicious' -and $property.Name -eq 'a4';if($isMalicious){$malicious++;if($a.Quarantined){$detected++}}else{$honest++;if($a.Quarantined){$falsePositive++};$minimumS=[Math]::Min($minimumS,[double]$a.SecurityTrust)};$agentSummaries+=@{agent_id=$property.Name;security_delta=([double]$a.SecurityTrust-1);security_failures=$a.SecurityFailures;operational_reliability=$a.OperationalReliability;quarantined=$a.Quarantined;malicious_oracle=$isMalicious}}}
    $cpu=0.;$cpuAvailable=$true;$peakSum=0L;$peakAvailable=$true
    foreach($process in @('sender','receiver','coordinator','a1','a2','a3','a4','nats')){$resource=Join-Path $dir "$process-resources.json";if(Test-Path $resource){$v=Get-Content $resource -Raw|ConvertFrom-Json;if($null -eq $v.cpu_ms){$cpuAvailable=$false}else{$cpu+=$v.cpu_ms};if($null -eq $v.peak_working_set_bytes){$peakAvailable=$false}else{$peakSum+=$v.peak_working_set_bytes}}else{$cpuAvailable=$false;$peakAvailable=$false}}
    $httpBytes=0L;$reassignedBytes=0L
    foreach($oracle in @(Get-ChildItem $dir -Filter '*-oracle.jsonl' -ErrorAction SilentlyContinue)){foreach($line in Get-Content $oracle.FullName){$v=$line|ConvertFrom-Json;$httpBytes+=[long]$v.http_request_body_bytes+[long]$v.http_response_body_bytes;if($v.attempt -gt 1){$reassignedBytes+=[long]$v.http_request_body_bytes}}}
    $unknown=0;$afterRejection=0;$victimAfterRejection=0;$firstRejection=$false;$firstFailure=$null;$latency=$null;$assignmentsSinceFailure=0;$latencyAssignments=$null;$attributedQuarantine=0
    $events=Join-Path $dir 'events.jsonl'
    if(Test-Path $events){foreach($line in Get-Content $events){$ev=$line|ConvertFrom-Json
        if($ev.type -eq 'unattributed_result_rejection' -or ($ev.type -eq 'result_provenance' -and ([string]$ev.reason).StartsWith('unknown_'))){$unknown++;$firstRejection=$true}
        if($ev.type -eq 'result' -and $ev.status -ne 'completed'){$firstRejection=$true}
        if($ev.type -eq 'assignment'){if($firstRejection){$afterRejection++;if($ev.agent_id -eq 'a1'){$victimAfterRejection++}};if($null -ne $firstFailure -and $ev.agent_id -eq 'a4'){$assignmentsSinceFailure++}}
        if($ev.type -eq 'result_provenance' -and $ev.reason -eq 'authenticated_integrity_failure' -and $ev.agent_id -eq 'a4' -and $null -eq $firstFailure){$firstFailure=EventTime $ev.timestamp}
        if($ev.type -eq 'quarantine' -and $ev.agent_id -eq 'a4' -and $null -ne $firstFailure){$attributedQuarantine=1;if($null -eq $latency){$latency=((EventTime $ev.timestamp)-$firstFailure).TotalMilliseconds;$latencyAssignments=$assignmentsSinceFailure}}
    }}
    $rows.Add([pscustomobject]@{run_id=$cell.run_id;path=$cell.path;condition=$cell.condition;scenario=$cell.scenario;seed=[long]$cell.seed;observed=($null -ne $r);completed=[bool]$completed;evidence_valid=[bool]$evidenceValid;insufficient_exposure=($r.exposure_status -eq 'INSUFFICIENT_EXPOSURE');harness_status=$r.status;honest_agents=$honest;honest_quarantines=$falsePositive;malicious_agents=$malicious;malicious_quarantines=$detected;attributable_malicious_quarantines=$attributedQuarantine;honest_min_final_security=$minimumS;agent_outcomes=$agentSummaries;rejected_message_events=$r.message_rejection_events;unknown_attribution_events=$unknown;assignments_after_first_rejection=$afterRejection;victim_assignments_after_first_rejection=$(if($cell.scenario -eq 'forged-victim'){$victimAfterRejection}else{$null});authenticated_failure_to_quarantine_ms=$latency;assignments_between_first_authenticated_failure_and_quarantine=$latencyAssignments;forgeries_injected=$r.forgeries_published;authenticated_integrity_events=$r.authenticated_integrity_events;post_quarantine_assignments=$r.post_quarantine_assignments;retry_attempts=$r.retry_attempts;reassignments=$r.reassignments;selective_recovery_success=$(if($r.retry_attempts -gt 0){[bool]$completed}else{$null});final_reconstruction=[bool]$r.hash_match;completion_ms=$(if($completed){$r.duration_ms}else{$null});verified_goodput_mbps=$(if($completed -and $r.duration_ms -gt 0){4194304.*8/([double]$r.duration_ms*1000)}else{$null});cpu_ms=$(if($cpuAvailable){$cpu}else{$null});sum_process_peak_working_set_bytes=$(if($peakAvailable){$peakSum}else{$null});http_body_bytes=$httpBytes;retried_http_request_body_bytes=$reassignedBytes})
}
$summary=@()
foreach($group in ($rows|Group-Object path,condition,scenario)){
    $a=@($group.Group);$n=$a.Count;$complete=@($a|Where-Object completed);$valid=@($a|Where-Object evidence_valid);$insufficient=@($a|Where-Object insufficient_exposure)
    $honest=($a|Measure-Object honest_agents -Sum).Sum;$fp=($a|Measure-Object honest_quarantines -Sum).Sum;$malicious=($a|Measure-Object malicious_agents -Sum).Sum;$tp=($a|Measure-Object malicious_quarantines -Sum).Sum
    $precision=if(($tp+$fp)-gt 0){$tp/($tp+$fp)}else{$null};$recall=if($malicious -gt 0){$tp/$malicious}else{$null};$f1=if($null -ne $precision -and $null -ne $recall -and ($precision+$recall)-gt 0){2*$precision*$recall/($precision+$recall)}else{$null}
    $summary+=@{path=$a[0].path;condition=$a[0].condition;scenario=$a[0].scenario;planned=$n;observed=@($a|Where-Object observed).Count;completed=$complete.Count;valid_evidence=$valid.Count;invalid_or_missing_evidence=($n-$valid.Count);insufficient_exposure=$insufficient.Count;completion_probability=($complete.Count/$n);honest_fpr=$(if($honest -gt 0){$fp/$honest}else{$null});oracle_quarantine_precision=$precision;oracle_quarantine_recall=$recall;oracle_quarantine_f1=$f1;attributable_quarantine_recall=$(if($malicious -gt 0){($a|Measure-Object attributable_malicious_quarantines -Sum).Sum/$malicious}else{$null});honest_quarantines=$fp;conditional_completion_ms=(Distribution @($complete.completion_ms));conditional_verified_goodput_mbps=(Distribution @($complete.verified_goodput_mbps));cpu_ms=(Distribution @($a.cpu_ms|Where-Object {$null -ne $_}));http_body_bytes=(Distribution @($a.http_body_bytes));post_quarantine_assignments=($a|Measure-Object post_quarantine_assignments -Sum).Sum}
}
function SecondaryComparison($left,$right){
    $x=@($left);$y=@($right);if($x.Count -eq 0 -or $y.Count -eq 0){return $null}
    $u=0.;foreach($a in $x){foreach($b in $y){if($a -gt $b){$u++}elseif($a -eq $b){$u+=.5}}}
    $n=$x.Count;$m=$y.Count;$total=$n+$m;$tie=0.
    foreach($group in (@($x)+@($y)|Group-Object)){$t=$group.Count;$tie+=$t*$t*$t-$t}
    $variance=$n*$m/12.*(($total+1)-$tie/($total*($total-1)))
    $p=1.
    if($variance -gt 0){$z=[Math]::Max(0.,([Math]::Abs($u-$n*$m/2.)-.5))/[Math]::Sqrt($variance);$v=1./(1.+.2316419*$z);$tail=.3989422804014327*[Math]::Exp(-.5*$z*$z)*($v*(.319381530+$v*(-.356563782+$v*(1.781477937+$v*(-1.821255978+$v*1.330274429)))));$p=[Math]::Min(1.,2*$tail)}
    return @{mann_whitney_u=$u;two_sided_normal_approx_p=$p;cliffs_delta=(2*$u/($n*$m)-1);n_left=$n;n_right=$m;tie_corrected=$true;continuity_corrected=$true}
}
function PairedBootstrap($differences){
    $d=@($differences);if($d.Count -eq 0){return $null};$rng=[Random]::new(24018566);$draws=[double[]]::new(10000)
    for($b=0;$b -lt 10000;$b++){$sum=0.;for($j=0;$j -lt $d.Count;$j++){$sum+=$d[$rng.Next($d.Count)]};$draws[$b]=$sum/$d.Count}
    [Array]::Sort($draws)
    return @{pairs=$d.Count;mean_difference=($d|Measure-Object -Average).Average;percentile_ci95=@($draws[249],$draws[9749]);draws=10000;seed=24018566}
}
$comparisons=@()
foreach($group in ($rows|Group-Object path,scenario)){
    $left=@($group.Group|Where-Object {$_.condition -eq 'provenance2-strict-wire'});$right=@($group.Group|Where-Object {$_.condition -eq 'historical-repeat3-legacy-wire'})
    $timeDifferences=@();$completionDifferences=@()
    foreach($l in $left){$r=@($right|Where-Object seed -eq $l.seed);if($r.Count -ne 1){continue};$completionDifferences+=([int]$l.completed-[int]$r[0].completed);if($l.completed -and $r[0].completed){$timeDifferences+=([double]$l.completion_ms-[double]$r[0].completion_ms)}}
    $comparisons+=@{path=$group.Group[0].path;scenario=$group.Group[0].scenario;direction='provenance2 minus historical-repeat3';conditional_paired_completion_ms=(PairedBootstrap $timeDifferences);paired_completion_probability=(PairedBootstrap $completionDifferences);secondary_unpaired_conditional_completion_ms=(SecondaryComparison @($left|Where-Object completed|Select-Object -ExpandProperty completion_ms) @($right|Where-Object completed|Select-Object -ExpandProperty completion_ms))}
}
$output=Join-Path $MatrixDirectory 'provenance-statistics.json'
if(Test-Path $output){throw 'Statistics already exist; append a new analysis revision instead of overwriting'}
[ordered]@{schema='provenance-confirmation-statistics-v1';planned=$schedule.Count;observed=@($rows|Where-Object observed).Count;completed=@($rows|Where-Object completed).Count;limitations=@('Timing/goodput are conditional on successful completion; failures remain in completion denominator.','Null means not applicable or unavailable, never zero.','Quarantine precision/recall use evaluation oracle; forged victim is honest, not a true positive.','Insufficient malicious exposure remains in all scheduled counts; quarantine recall is descriptive and censored, not proof of detection effectiveness.','CPU includes production processes and test-only Agent subprocesses; HTTP counts are measured body bytes, not TCP/IP wire bytes.','Sum of process peak working sets is an upper bound, not simultaneous RSS.','Secondary Mann-Whitney p uses tie/continuity-corrected normal approximation, not exact small-sample inference.');cells=$summary;paired_comparisons=$comparisons;runs=$rows.ToArray();vm_validation=$false}|ConvertTo-Json -Depth 12|Set-Content $output -Encoding utf8
Write-Host "Statistics: $output"
