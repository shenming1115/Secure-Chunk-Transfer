param([Parameter(Mandatory=$true)][string]$Summary)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$report=Get-Content -LiteralPath $Summary -Raw | ConvertFrom-Json
$checks=@()
foreach($run in $report.runs){
 $dir=$run.raw_directory
 $events=@(Get-Content -LiteralPath (Join-Path $dir 'events.jsonl') | ForEach-Object {$_|ConvertFrom-Json})
 & (Join-Path $root 'dist/windows/analyze.exe') -events (Join-Path $dir 'events.jsonl') -audit-secret dev-secret -require-event-chain -require-audit-mac | Out-Null
 if($LASTEXITCODE -ne 0){throw "Audit failed: $dir"}
 $excluded=@{};$violations=0
 foreach($event in $events){
  if($event.type -eq 'quarantine' -or $event.type -eq 'agent_revocation_enforced' -or ($event.type -eq 'agent_state_transition' -and $event.status -eq 'quarantined')){$excluded[$event.agent_id]=$true}
  if($event.type -eq 'agent_state_transition' -and $event.status -in @('probation','recovered','healthy')){$excluded.Remove($event.agent_id)}
  if($event.type -eq 'assignment' -and $excluded.ContainsKey($event.agent_id)){$violations++}
 }
 $honestSafety=$null
 if($run.mode -eq 'dual-trust-adaptive' -and $run.scenario -in @('normal','slow-honest')){
  $cp=Get-Content -LiteralPath (Join-Path $dir 'coordinator-checkpoint.json') -Raw | ConvertFrom-Json
  $honestSafety=$true
  foreach($agent in $cp.state.Agents.PSObject.Properties){if($agent.Value.SecurityTrust -lt 0.999999 -or $agent.Value.Quarantined){$honestSafety=$false}}
 }
 $verified=(@($events|Where-Object {$_.type -eq 'final' -and $_.status -eq 'verified'}).Count -gt 0)
 $maliciousEvidence=(@($events|Where-Object {$_.type -eq 'result' -and $_.reason -eq 'hash_mismatch'}).Count -gt 0)
 $baselineVariable=($run.expected_outcome -eq 'BASELINE_VARIABLE' -and $maliciousEvidence -and (($run.result -eq 'FAIL' -and -not $run.hash_match -and -not $verified) -or ($run.result -eq 'PASS' -and $run.hash_match -and $verified)))
 $completed=($run.expected_outcome -eq 'COMPLETED' -and $run.result -eq 'PASS' -and $run.hash_match -and $verified)
 $checks+=[pscustomobject]@{scenario=$run.scenario;mode=$run.mode;expected_outcome=$run.expected_outcome;final_verified=$verified;assignments_while_excluded=$violations;honest_security_preserved=$honestSafety;passed=(($baselineVariable -or $completed) -and $violations -eq 0 -and $honestSafety -ne $false)}
}
$checks | Format-Table -AutoSize
if(@($checks|Where-Object {-not $_.passed}).Count -gt 0 -or $checks.Count -ne $report.expected_runs){throw 'Invariant verification failed or runs missing'}
Write-Host "PASS: $($checks.Count) runs independently verified. Local demo only."
