# Shared, side-effect-free reporting helpers. Dot-source from the acceptance runner.
Set-StrictMode -Version Latest

function Protect-Round5Text {
    param([AllowNull()][string]$Text, [string[]]$SecretValues = @())
    if ($null -eq $Text) { return '' }
    $value = $Text
    foreach ($secret in $SecretValues) {
        if ($secret -and $secret.Length -ge 8) { $value = $value.Replace($secret, '[REDACTED]') }
    }
    $value = [regex]::Replace($value, '(?i)(\b(?:https?|nats|tls)://)[^\s/@:]+:[^\s/@]+@', '$1[REDACTED]@')
    $value = [regex]::Replace($value, '(?i)(\bAuthorization\s*[:=]\s*(?:Bearer|Basic)\s+)\S+', '$1[REDACTED]')
    $value = [regex]::Replace($value, '(?i)((?:--?|\b)(?:secret|token|password|credential|private[-_]?key|data[-_]?key)(?![-_](?:file|id|path))\s*(?:=|:)\s*)[^\s,;]+', '$1[REDACTED]')
    $value = [regex]::Replace($value, '(?i)("(?:secret|token|password|credential|private_key|data_key|seed)"\s*:\s*")[^"]*(")', '$1[REDACTED]$2')
    return $value
}

function Get-Round5Property {
    param($Object, [string]$Name, $Default = $null)
    if ($null -eq $Object) { return $Default }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }; return $Default
    }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -ne $property) { return $property.Value }
    return $Default
}

function Get-Round5Stats {
    param([double[]]$Values = @())
    $v = @($Values | Where-Object { -not [double]::IsNaN($_) -and -not [double]::IsInfinity($_) } | Sort-Object)
    if ($v.Count -eq 0) { return [ordered]@{ measured_count=0; median=$null; q1=$null; q3=$null; iqr=$null; mean=$null; sample_sd=$null; approximate_mean_ci95_low=$null; approximate_mean_ci95_high=$null } }
    $mean = [double](($v | Measure-Object -Average).Average)
    $sum = 0.0; foreach ($x in $v) { $sum += ($x-$mean)*($x-$mean) }
    $sd = if ($v.Count -gt 1) { [math]::Sqrt($sum/($v.Count-1)) } else { $null }
    $median = if ($v.Count % 2) { $v[[int][math]::Floor($v.Count/2)] } else { ($v[$v.Count/2-1]+$v[$v.Count/2])/2 }
    # Same lower-order quartile definition as generate-final-statistics.ps1.
    $q1 = $v[[int][math]::Floor(($v.Count-1)*0.25)]; $q3 = $v[[int][math]::Floor(($v.Count-1)*0.75)]
    $margin = if ($null -ne $sd) { 1.96*$sd/[math]::Sqrt($v.Count) } else { $null }
    return [ordered]@{ measured_count=$v.Count; median=$median; q1=$q1; q3=$q3; iqr=($q3-$q1); mean=$mean; sample_sd=$sd; approximate_mean_ci95_low=if($null -ne $margin){$mean-$margin}else{$null}; approximate_mean_ci95_high=if($null -ne $margin){$mean+$margin}else{$null} }
}

function Get-Round5Performance {
    param([object[]]$Attempts = @())
    $groups = @()
    foreach ($group in @($Attempts | Where-Object { (Get-Round5Property $_ 'category') -eq 'browser-performance' } | Group-Object -Property {Get-Round5Property $_ 'variant'})) {
        $rows = @($group.Group)
        $elapsed = @($rows | ForEach-Object { $p=Get-Round5Property $_ 'performance'; $n=Get-Round5Property $p 'fixture_elapsed_seconds'; if($null -ne $n){[double]$n} })
        $browser = @($rows | ForEach-Object { $p=Get-Round5Property $_ 'performance'; $n=Get-Round5Property $p 'final_browser_wait_ms'; if($null -ne $n){[double]$n} })
        $verified = @($rows | Where-Object { (Get-Round5Property $_ 'status') -eq 'passed' })
        $successTimes = @($verified | ForEach-Object { $n=Get-Round5Property (Get-Round5Property $_ 'performance') 'fixture_elapsed_seconds'; if($null -ne $n){[double]$n} })
        $groups += [ordered]@{ variant=$group.Name; planned_attempts=$rows.Count; executed_attempts=@($rows|Where-Object{Get-Round5Property $_ 'executed' $false}).Count; passed_attempts=$verified.Count; failed_attempts=@($rows|Where-Object{(Get-Round5Property $_ 'status') -eq 'failed'}).Count; skipped_attempts=@($rows|Where-Object{(Get-Round5Property $_ 'status') -eq 'skipped'}).Count; not_executed_attempts=@($rows|Where-Object{(Get-Round5Property $_ 'status') -eq 'not_executed'}).Count; success_rate_all_planned=if($rows.Count){$verified.Count/$rows.Count}else{$null}; attempts_with_no_fixture_time=($rows.Count-$elapsed.Count); all_observed_attempt_fixture_elapsed_seconds=Get-Round5Stats $elapsed; passed_attempt_fixture_elapsed_seconds=Get-Round5Stats $successTimes; observed_final_browser_wait_ms=Get-Round5Stats $browser; notes='Every planned attempt remains in the denominator. Failed-run wall time is not completed-transfer latency. Missing measurements remain null; the passed subset is labeled separately.' }
    }
    return @($groups)
}

function Get-Round5GoSummary {
    param([string]$JsonLines)
    $passed=@(); $failed=@(); $skipped=@(); $packages=@(); $invalid=0; $reasons=@{}
    foreach ($line in ($JsonLines -split '\r?\n')) {
        if (-not $line.Trim()) { continue }
        try { $row = $line | ConvertFrom-Json -ErrorAction Stop } catch { $invalid++; continue }
        $test=Get-Round5Property $row 'Test'; $package=Get-Round5Property $row 'Package'; $action=Get-Round5Property $row 'Action'
        $key="$package/$test"
        if ($test -and $action -eq 'output') {
            $output=[string](Get-Round5Property $row 'Output')
            if($output -notmatch '^\s*(?:===|---|PASS\s*$|FAIL\s*$)'){$reasons[$key]=$output}
        }
        if ($test -and $action -in @('pass','fail','skip')) {
            $item=[ordered]@{ package=$package; test=$test; reason=if($action -eq 'skip' -and $reasons.ContainsKey($key)){$reasons[$key].Trim()}else{$null} }
            switch ($action) { 'pass'{$passed+=$item}; 'fail'{$failed+=$item}; 'skip'{$skipped+=$item} }
        }
        if (-not $test -and $action -in @('pass','fail','skip')) { $packages += [ordered]@{package=$package;status=$action} }
    }
    return [ordered]@{ packages=$packages; package_pass_count=@($packages|Where-Object{$_.status -eq 'pass'}).Count; package_fail_count=@($packages|Where-Object{$_.status -eq 'fail'}).Count; passed_cases_including_subtests=$passed.Count; failed_cases_including_subtests=$failed.Count; skipped_case_count=$skipped.Count; failed_cases=$failed; skipped_cases=$skipped; non_json_line_count=$invalid }
}

function Get-Round5SourceInventory {
    param([string]$Root)
    $rows=@(); $extensions=@('.go','.ps1','.cjs','.js','.json','.yaml','.yml','.toml','.md','.mod','.sum','.html','.css','.sh')
    # Explicit source trees exclude runtime archives, module/build caches and credentials.
    foreach ($name in @('cmd','internal','scripts','docs','config','deploy','.github')) {
        $directory=Join-Path $Root $name
        if (-not (Test-Path -LiteralPath $directory)) { continue }
        foreach ($file in Get-ChildItem -LiteralPath $directory -Recurse -File) {
            if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Source inventory refuses reparse file: $($file.FullName)" }
            if ($file.Extension -notin $extensions -or $file.FullName -match '[\\/](?:private|\.private[^\\/]*|node_modules)[\\/]') { continue }
            $rows += [ordered]@{path=[IO.Path]::GetRelativePath($Root,$file.FullName).Replace('\','/');bytes=$file.Length;sha256=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}
        }
    }
    foreach ($name in @('go.mod','go.sum','README.md','Dockerfile','compose.yaml','.gitignore')) {
        $file=Join-Path $Root $name
        if(Test-Path -LiteralPath $file){$rows += [ordered]@{path=$name;bytes=(Get-Item -LiteralPath $file).Length;sha256=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()}}
    }
    return @($rows | Sort-Object -Property {Get-Round5Property $_ 'path'})
}

function Compare-Round5Inventory {
    param([object[]]$Before,[object[]]$After)
    $a=@{}; $b=@{}; foreach($row in $Before){$a[$row.path]=$row.sha256}; foreach($row in $After){$b[$row.path]=$row.sha256}
    $changes=@(); foreach($path in @(@($a.Keys)+@($b.Keys)|Sort-Object -Unique)){if(-not $a.ContainsKey($path) -or -not $b.ContainsKey($path) -or $a[$path] -ne $b[$path]){$changes += $path}}
    return @($changes)
}

function Get-Round5HistoricalEvidence {
    param([string[]]$Roots=@(), [string[]]$SecretValues=@())
    $records=@(); $inventory=@(); $missing=@(); $seen=@{}
    foreach($root in $Roots){
        if(-not (Test-Path -LiteralPath $root -PathType Container)){$missing+=$root;continue}
        $full=(Resolve-Path -LiteralPath $root).Path
        foreach($file in Get-ChildItem -LiteralPath $full -Recurse -File){
            if($file.FullName -match '[\\/](?:private|\.private[^\\/]*|bin|verified-bin|node_modules)[\\/]' -or $file.Extension -in @('.key','.pem','.exe','.bin','.png','.zip')){continue}
            if($seen.ContainsKey($file.FullName)){continue}; $seen[$file.FullName]=$true
            $hash=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            $inventory += [ordered]@{source=$file.FullName;bytes=$file.Length;sha256=$hash;archive_modified=$false}
            # Keep each authoritative record. Different record families have distinct
            # denominators; linked invocation/result artifacts must not be added together.
            if($file.Name -match '(?:^result\.json$|(?:invocation|result|summary)\.json$)' -and $file.Length -lt 20MB){
                try{$data=Get-Content -LiteralPath $file.FullName -Raw|ConvertFrom-Json -ErrorAction Stop}catch{$records += [ordered]@{source=$file.FullName;family='unparseable';status='unknown';reason='JSON parse failed';sha256=$hash};continue}
                $family=if($file.Name -match 'invocation\.json$'){'invocation'}elseif($file.Name -eq 'result.json'){'fixture-result'}elseif($file.Name -match 'result\.json$'){'command-result'}else{'summary'}
                $items=if($null -ne (Get-Round5Property $data 'attempts')){@(Get-Round5Property $data 'attempts')}elseif($data -is [array]){@($data)}else{@($data)}
                $index=0
                foreach($item in $items){
                    $index++;$status='unknown';$raw=Get-Round5Property $item 'status';$passed=Get-Round5Property $item 'passed';$exit=Get-Round5Property $item 'exit_code' (Get-Round5Property $item 'raw_test_exit_code');$changed=@(Get-Round5Property $item 'source_changed' @())
                    if($raw -in @('passed','failed','skipped','not_executed')){$status=$raw}elseif($null -ne $passed){$status=if([bool]$passed -and $changed.Count -eq 0){'passed'}else{'failed'}}elseif($null -ne $exit){$status=if([int]$exit -eq 0){'passed'}else{'failed'}}
                    $records += [ordered]@{source=$file.FullName;record_index=$index;family=$family;status=$status;label=Protect-Round5Text ([string](Get-Round5Property $item 'label' (Get-Round5Property $item 'source_label' (Get-Round5Property $item 'command' (Get-Round5Property $item 'kind'))))) $SecretValues;exit_code=$exit;blocked_before_transfer=Get-Round5Property $item 'blocked_before_transfer';elapsed_seconds=Get-Round5Property $item 'elapsed_seconds';source_changed=$changed;sha256=$hash;claim_scope='historical record; not current-source acceptance or unique-run count'}
                }
            }
        }
    }
    $families=@();foreach($g in @($records|Group-Object -Property {Get-Round5Property $_ 'family'})){$families += [ordered]@{family=$g.Name;records=$g.Count;passed=@($g.Group|Where-Object{$_.status -eq 'passed'}).Count;failed=@($g.Group|Where-Object{$_.status -eq 'failed'}).Count;skipped=@($g.Group|Where-Object{$_.status -eq 'skipped'}).Count;not_executed=@($g.Group|Where-Object{$_.status -eq 'not_executed'}).Count;unknown=@($g.Group|Where-Object{$_.status -eq 'unknown'}).Count}}
    return [ordered]@{roots=$Roots;missing_roots=$missing;records=$records;record_family_denominators=$families;artifact_inventory=$inventory;denominator_note='Artifact families may describe the same run. Family counts are never summed into a unique-experiment denominator. All supplied artifacts, including failure logs without a machine outcome, remain inventoried. No latest-success selection or inferred zero timing.'}
}

function ConvertTo-Round5Markdown {
    param($Report)
    $md=@('# Round 5 local acceptance','',"Generated UTC: $($Report.completed_utc)","Current acceptance: **$($Report.status)**",'',"Source: $($Report.source_root)","Source files: $($Report.source_file_count); source stable: $($Report.source_stable)",'',"Planned command attempts: $($Report.counts.planned); passed: $($Report.counts.passed); failed: $($Report.counts.failed); skipped: $($Report.counts.skipped); not executed: $($Report.counts.not_executed).",'', '| Check | Variant / repeat | Status | Exit | Reason |','|---|---|---|---:|---|')
    foreach($a in $Report.attempts){$reason=([string]$a.reason).Replace('|','/').Replace("`r",' ').Replace("`n",' ');$md += "| $($a.id) | $($a.variant) / $($a.repeat) | $($a.status) | $($a.exit_code) | $reason |"}
    $md += @('','## Repeated browser performance','','All planned repeats are included in success-rate denominators. Timing of a failed attempt is not successful-transfer latency. Missing timing is unmeasured.','', '| Variant | Planned | Executed | Passed | Failed | Skipped / not executed | Measured fixture times | Median observed seconds | IQR observed seconds |','|---|---:|---:|---:|---:|---:|---:|---:|---:|')
    foreach($g in $Report.performance){$s=$g.all_observed_attempt_fixture_elapsed_seconds;$med=if($null -eq $s.median){'N/A'}else{[math]::Round($s.median,4)};$iqr=if($null -eq $s.iqr){'N/A'}else{[math]::Round($s.iqr,4)};$md += "| $($g.variant) | $($g.planned_attempts) | $($g.executed_attempts) | $($g.passed_attempts) | $($g.failed_attempts) | $($g.skipped_attempts+$g.not_executed_attempts) | $($s.measured_count) | $med | $iqr |"}
    $md += @('','The JSON includes separately labeled passed-attempt statistics, standard deviations and approximate normal mean intervals. Small local samples do not establish a general speedup or VM performance.','', '## Actual isolated fault scenarios','','Durations retain their scenario-specific measurement definitions. Retry bytes count logical/plaintext bytes of republished assignments; they are not measured network-interface traffic. Expected fault-phase process failure is shown separately from final recovery acceptance.','', '| Scenario / round | Status | Recovery ms | Duration definition | Retry publications | Republished logical bytes | Honest security penalties | Expected fault-phase failure |','|---|---|---:|---|---:|---:|---:|---|')
    $faultRows=@(Get-Round5Property (Get-Round5Property $Report 'fault_drills') 'attempts' @())
    foreach($a in $faultRows){
        if((Get-Round5Property $a 'scenario') -eq 'isolated-identity-fixture'){continue}
        $r=Get-Round5Property $a 'result';$duration=Get-Round5Property $r 'recovery_duration_ms' 'N/A';$definition=([string](Get-Round5Property $r 'recovery_duration_definition' 'Unmeasured')).Replace('|','/');$failure=([string](Get-Round5Property $r 'expected_fault_phase_failure' 'Not recorded')).Replace('|','/')
        $retry=Get-Round5Property $r 'retry_publications' 'N/A';$bytes=Get-Round5Property $r 'retransmitted_logical_bytes' 'N/A';$penalty=Get-Round5Property $r 'honest_agent_false_security_penalties' 'N/A'
        $phaseStatus=Get-Round5Property $r 'fault_phase_status';$phaseExit=Get-Round5Property $r 'fault_phase_exit_code';$completionExit=Get-Round5Property $r 'completion_phase_exit_code'
        if($null -ne $phaseStatus -or $null -ne $phaseExit){$failure += "; observed phase status=$phaseStatus, exit=$phaseExit; completion exit=$completionExit"}
        $md += "| $(Get-Round5Property $a 'scenario') / $(Get-Round5Property $a 'round') | $(Get-Round5Property $a 'status') | $duration | $definition | $retry | $bytes | $penalty | $failure |"
    }
    if($faultRows.Count -eq 0){$md += '| Unavailable | Not executed or no machine summary | N/A | Unmeasured | N/A | N/A | N/A | Unknown |'}
    $md += @('','Honest Agent counters are taken from each recorded Agent checkpoint; missing counters remain unmeasured.','', '| Scenario / round | Honest Agent | Security failures | Security trust | Timeouts | Reliability penalty | Quarantined |','|---|---|---:|---:|---:|---:|---|')
    foreach($a in $faultRows){
        $r=Get-Round5Property $a 'result';$stats=Get-Round5Property $r 'all_honest_agent_stats';if($null -eq $stats){continue}
        $names=if($stats -is [Collections.IDictionary]){@($stats.Keys)}else{@($stats.PSObject.Properties.Name)}
        foreach($name in $names){$s=Get-Round5Property $stats $name;$md += "| $(Get-Round5Property $a 'scenario') / $(Get-Round5Property $a 'round') | $name | $(Get-Round5Property $s 'security_failures' 'N/A') | $(Get-Round5Property $s 'security_trust' 'N/A') | $(Get-Round5Property $s 'timeouts' 'N/A') | $(Get-Round5Property $s 'reliability_penalty' 'N/A') | $(Get-Round5Property $s 'quarantined' 'N/A') |"}
    }
    $md += @('','## Historical evidence','','Historical record families have separate denominators because invocation, fixture result and summary artifacts may describe the same attempt. They are not added to current-source success counts.','', '| Record family | Records | Passed | Failed | Skipped | Not executed | Unknown |','|---|---:|---:|---:|---:|---:|---:|')
    foreach($g in $Report.historical.record_family_denominators){$md += "| $($g.family) | $($g.records) | $($g.passed) | $($g.failed) | $($g.skipped) | $($g.not_executed) | $($g.unknown) |"}
    $md += @('','## Limits','')
    foreach($limit in $Report.limitations){$md += "- $limit"}
    $md += @('','`acceptance-report.json` is the machine report; `effective-configuration.json`, source inventories, per-attempt logs and per-attempt JSON contain supporting detail. Private test identities stay in their private fixture directory and are excluded from public artifact inventories.','')
    return ($md -join "`n")
}
