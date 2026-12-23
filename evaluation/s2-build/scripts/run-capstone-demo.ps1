param([int]$Repeat=1,[int]$FileSizeMB=4,[switch]$SkipBuild,[string]$ExistingCampaign='')
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$campaign=if($ExistingCampaign){$ExistingCampaign}else{'demo-'+(Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssfffffffZ')}
if($campaign -notmatch '^demo-[0-9]{8}T[0-9]{7,}Z$'){throw 'ExistingCampaign must be a generated demo campaign ID'}
$out=Join-Path $root ('results/demo/'+$campaign)
$previousCache=$env:GOCACHE;$previousModules=$env:GOMODCACHE
Push-Location $root
try {
 $env:GOCACHE=Join-Path $root '.gocache';$env:GOMODCACHE=Join-Path $root '.gomodcache'
 if($Repeat -lt 1 -or $FileSizeMB -lt 1){throw 'Repeat and FileSizeMB must be positive'}
 if(-not $ExistingCampaign){foreach($port in @(4222,8222,9000,9001)) {
  $listener=New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback,$port)
  try{$listener.Start()}catch{throw "Port $port is busy; stop your existing demo before retrying."}finally{$listener.Stop()}
 }}
 New-Item -ItemType Directory -Path $out -Force | Out-Null
 $stageExit=0
 if($ExistingCampaign -and (Test-Path -LiteralPath (Join-Path $out 'demo-summary.json'))){
  $previousSummary=Get-Content -LiteralPath (Join-Path $out 'demo-summary.json') -Raw | ConvertFrom-Json
  $stageExit=[int]$previousSummary.launcher_exit
 }
 if(-not $ExistingCampaign){
  $stage=@('-NoProfile','-ExecutionPolicy','Bypass','-File',(Join-Path $PSScriptRoot 'run-stage5-live-windows.ps1'),'-ProjectRoot',$root,'-Matrix','-Scenarios','normal,persistent-malicious,slow-honest','-Repeat',"$Repeat",'-FileSizeMB',"$FileSizeMB",'-ChunkSizeKB','256','-AgentCount','2','-Seed','24018566','-ExperimentID',$campaign,'-TimeoutSeconds','120','-JetStream','-DeterministicFaultTrigger')
  if($SkipBuild){$stage+='-SkipBuild'}else{$stage+='-Rebuild'}
  & powershell.exe @stage 2>&1 | Tee-Object -FilePath (Join-Path $out 'runner.txt')
  $stageExit=$LASTEXITCODE
 }
 $rows=@()
 foreach($dir in Get-ChildItem (Join-Path $root 'results/stage5-live') -Directory){
  $profilePath=Join-Path $dir.FullName 'experiment-profile.json'
  if(-not(Test-Path -LiteralPath $profilePath)){continue}
  $profile=Get-Content -LiteralPath $profilePath -Raw | ConvertFrom-Json
  if($profile.experiment_id -ne $campaign){continue}
  $resultPath=Join-Path $dir.FullName 'result.json'
  $result=if(Test-Path -LiteralPath $resultPath){Get-Content -LiteralPath $resultPath -Raw | ConvertFrom-Json}else{$null}
  $auditOut=Join-Path $out ($dir.Name+'-audit.json')
  # Public development-only key used by the existing isolated loopback harness.
  & (Join-Path $root 'dist/windows/analyze.exe') -events (Join-Path $dir.FullName 'events.jsonl') -audit-secret dev-secret -require-event-chain -require-audit-mac -out $auditOut
  $auditExit=$LASTEXITCODE
  $expectedOutcome=if($result.scenario -eq 'persistent-malicious' -and $result.mode -eq 'performance-only'){'BASELINE_VARIABLE'}else{'COMPLETED'}
  $completed=($result.result -eq 'PASS' -and $result.hash_match -and $auditExit -eq 0)
  $baselineFailure=($result.result -eq 'FAIL' -and -not $result.hash_match -and $auditExit -eq 0)
  $matched=if($expectedOutcome -eq 'COMPLETED'){$completed}else{($completed -or $baselineFailure) -and $result.security_classification -eq 'SECURITY_EVIDENCE_DETECTED' -and $result.requeues -gt 0}
  $rows+= [pscustomobject]@{run=$dir.Name;raw_directory=$dir.FullName;scenario=$result.scenario;mode=$result.mode;result=$result.result;expected_outcome=$expectedOutcome;expectation_matched=$matched;hash_match=$result.hash_match;audit_valid=($auditExit -eq 0);duration_ms=$result.duration_ms}
 }
 $expected=12*$Repeat
 $matchedCount=@($rows|Where-Object {$_.expectation_matched}).Count
 $completedCount=@($rows|Where-Object {$_.result -eq 'PASS' -and $_.hash_match}).Count
 [ordered]@{campaign=$campaign;evidence_class='local demo, not a formal statistical evaluation';expected_runs=$expected;observed_runs=$rows.Count;completed_runs=$completedCount;expectation_matched_runs=$matchedCount;launcher_exit=$stageExit;runs=$rows} | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $out 'demo-summary.json') -Encoding UTF8
 $rows | Format-Table scenario,mode,result,expected_outcome,expectation_matched,hash_match,audit_valid
 Write-Host "Evidence: $out"
 if($stageExit -ne 0 -or $rows.Count -ne $expected -or $matchedCount -ne $expected){throw "Demo has unexpected/missing runs: $matchedCount/$expected matched expectations. All outputs retained at $out"}
} finally {Pop-Location;$env:GOCACHE=$previousCache;$env:GOMODCACHE=$previousModules}
