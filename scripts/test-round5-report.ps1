#requires -Version 7.0
[CmdletBinding()]
param([string]$OutputRoot='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'round5-report-lib.ps1')
if(-not $OutputRoot){$OutputRoot=Join-Path ([IO.Path]::GetTempPath()) ('round5-report-test-'+[guid]::NewGuid().ToString('N'))}
$OutputRoot=[IO.Path]::GetFullPath($OutputRoot)
if(Test-Path -LiteralPath $OutputRoot){throw 'Report tests require a fresh output directory'}
New-Item -ItemType Directory -Path $OutputRoot|Out-Null
$checks=[Collections.Generic.List[object]]::new()
function Assert-Report([bool]$Condition,[string]$Name){if(-not $Condition){throw "Report test failed: $Name"};$checks.Add([ordered]@{name=$Name;passed=$true})}
$rows=@(
    [pscustomobject]@{category='browser-performance';variant='current';status='passed';executed=$true;performance=@{fixture_elapsed_seconds=10;final_browser_wait_ms=7}},
    [pscustomobject]@{category='browser-performance';variant='current';status='failed';executed=$true;performance=@{fixture_elapsed_seconds=2}},
    [pscustomobject]@{category='browser-performance';variant='current';status='failed';executed=$true;performance=$null},
    [pscustomobject]@{category='browser-performance';variant='current';status='skipped';executed=$false;performance=$null},
    [pscustomobject]@{category='browser-performance';variant='current';status='not_executed';executed=$false;performance=$null}
)
$groups=@(Get-Round5Performance $rows);$g=$groups[0]
Assert-Report ($g.variant -eq 'current') 'Variant names survive reporting'
$dictionaryGroups=@(Get-Round5Performance @([ordered]@{category='browser-performance';variant='baseline';status='skipped';executed=$false},[ordered]@{category='browser-performance';variant='current';status='skipped';executed=$false}))
Assert-Report ($dictionaryGroups.Count -eq 2 -and @($dictionaryGroups.variant|Sort-Object) -join ',' -eq 'baseline,current') 'Runner ordered-dictionary variants remain distinct'
Assert-Report ($g.planned_attempts -eq 5 -and $g.executed_attempts -eq 3 -and $g.failed_attempts -eq 2 -and $g.skipped_attempts -eq 1 -and $g.not_executed_attempts -eq 1) 'All planned/failure/skip/no-execution denominators retained'
Assert-Report ($g.success_rate_all_planned -eq 0.2 -and $g.attempts_with_no_fixture_time -eq 3) 'Missing timing never becomes zero or disappears from denominator'
Assert-Report ($g.all_observed_attempt_fixture_elapsed_seconds.mean -eq 6 -and $g.passed_attempt_fixture_elapsed_seconds.mean -eq 10) 'Failed wall time and passed latency subsets separately labeled'
Assert-Report ($null -eq (Get-Round5Stats @()).median -and $null -eq (Get-Round5Stats @(4)).sample_sd) 'Absent measurement and single-sample uncertainty null'
$raw='Authorization: Bearer private-test-secret nats://tester:password@localhost secret=private-test-secret {"private_key":"identity-secret"}'
$safe=Protect-Round5Text $raw @('private-test-secret')
Assert-Report ($safe -notmatch 'private-test-secret|tester:password|identity-secret' -and $safe -match '\[REDACTED\]') 'Credential-bearing text redacted'
$lines=@(
    '{"Action":"output","Package":"p","Test":"TestOptIn","Output":"    opt_test.go:9: explicit integration gate absent\n"}',
    '{"Action":"output","Package":"p","Test":"TestOptIn","Output":"--- SKIP: TestOptIn (0.00s)\n"}',
    '{"Action":"skip","Package":"p","Test":"TestOptIn"}',
    '{"Action":"pass","Package":"p","Test":"TestGood"}',
    '{"Action":"fail","Package":"p","Test":"TestBad"}',
    '{"Action":"fail","Package":"p"}',
    'compile error is not valid JSON'
) -join "`n"
$summary=Get-Round5GoSummary $lines
Assert-Report ($summary.skipped_case_count -eq 1 -and $summary.skipped_cases[0].reason -match 'explicit integration gate absent') 'Go skip carries actual reason, not final marker'
Assert-Report ($summary.failed_cases_including_subtests -eq 1 -and $summary.package_fail_count -eq 1 -and $summary.non_json_line_count -eq 1) 'Go failures and non-JSON output recorded'
$archive=Join-Path $OutputRoot 'archive';New-Item -ItemType Directory -Path $archive|Out-Null
[IO.File]::WriteAllText((Join-Path $archive 'failed-invocation.json'),'{"label":"compile-failed","passed":false,"raw_test_exit_code":1}')
[IO.File]::WriteAllText((Join-Path $archive 'passed-result.json'),'{"kind":"normal","passed":true,"exit_code":0}')
[IO.File]::WriteAllText((Join-Path $archive 'broken-result.json'),'{broken')
[IO.File]::WriteAllText((Join-Path $archive 'failure-without-machine-record.log'),'retained launch failure')
$before=(Get-FileHash -LiteralPath (Join-Path $archive 'failed-invocation.json')).Hash
$history=Get-Round5HistoricalEvidence @($archive,$archive,(Join-Path $OutputRoot 'missing'))
Assert-Report ($history.records.Count -eq 3 -and $history.artifact_inventory.Count -eq 4 -and $history.missing_roots.Count -eq 1) 'Historical failures, unparseable records and unlinked logs preserved with duplicate roots deduplicated'
Assert-Report ($history.record_family_denominators.Count -eq 3) 'Historical artifact family denominators remain distinct'
Assert-Report ((Get-FileHash -LiteralPath (Join-Path $archive 'failed-invocation.json')).Hash -eq $before) 'Historical input remains byte-for-byte unchanged'
$changes=@(Compare-Round5Inventory @(@{path='a';sha256='old'},@{path='removed';sha256='old'}) @(@{path='a';sha256='new'},@{path='added';sha256='new'}))
Assert-Report ($changes.Count -eq 3) 'Source freeze detects added, changed and removed files'
# Exercise the actual runner's unavailable-prerequisite path without starting Go,
# network services or browsers. The child gets an empty PATH; parent stays intact.
$runtime=(Get-Process -Id $PID).Path;$runner=Join-Path $PSScriptRoot 'run-round5-acceptance.ps1';$out=Join-Path $OutputRoot 'no-go'
$info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=$runtime;$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true;$info.Environment['PATH']=''
foreach($arg in @('-NoLogo','-NoProfile','-File',$runner,'-EvidenceDir',$out,'-GoCache',(Join-Path $OutputRoot 'cache'),'-SkipBrowser','-SkipFaultDrills','-PerformanceRepeat','2')){$info.ArgumentList.Add($arg)}
$p=[Diagnostics.Process]::new();$p.StartInfo=$info;$null=$p.Start();$stdout=$p.StandardOutput.ReadToEndAsync();$stderr=$p.StandardError.ReadToEndAsync();$p.WaitForExit();$code=$p.ExitCode;$log=$stdout.GetAwaiter().GetResult()+$stderr.GetAwaiter().GetResult();$p.Dispose();[IO.File]::WriteAllText((Join-Path $OutputRoot 'no-go.log'),$log)
Assert-Report ($code -eq 2) 'Actual runner returns incomplete exit2 when required checks cannot execute'
$report=Get-Content -LiteralPath (Join-Path $out 'acceptance-report.json') -Raw|ConvertFrom-Json
Assert-Report ($report.status -eq 'incomplete' -and $report.performance[0].planned_attempts -eq 2 -and $report.performance[0].skipped_attempts -eq 2 -and $report.source_stable) 'Actual report retains every unexecuted browser repeat and source freeze'
# A colliding directory must be rejected before modifying its contents.
$sentinel=Join-Path $out 'sentinel.txt';[IO.File]::WriteAllText($sentinel,'keep archive unchanged')
$p=[Diagnostics.Process]::new();$p.StartInfo=$info;$null=$p.Start();$stdout=$p.StandardOutput.ReadToEndAsync();$stderr=$p.StandardError.ReadToEndAsync();$p.WaitForExit();$collisionCode=$p.ExitCode;$collisionLog=$stdout.GetAwaiter().GetResult()+$stderr.GetAwaiter().GetResult();$p.Dispose();[IO.File]::WriteAllText((Join-Path $OutputRoot 'collision.log'),$collisionLog)
Assert-Report ($collisionCode -ne 0 -and [IO.File]::ReadAllText($sentinel) -eq 'keep archive unchanged' -and $collisionLog -match 'collision') 'Evidence collision fails without overwriting archive'
[ordered]@{passed=$true;checks=$checks.ToArray();output_root=$OutputRoot;claim_scope='Targeted reporter and unavailable-prerequisite checks, not live acceptance'}|ConvertTo-Json -Depth 12|Set-Content -LiteralPath (Join-Path $OutputRoot 'summary.json') -Encoding utf8
Write-Host "Round5 report checks passed: $($checks.Count). Evidence: $OutputRoot"
