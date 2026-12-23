param([int]$Repeat=5,[string]$AgentCounts="2,4,8",[int]$FileSizeMB=16,[int]$ChunkSizeKB=256,[switch]$JetStream,[switch]$SkipBuild)
$ErrorActionPreference="Stop"
$root=(Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$previousCache=$env:GOCACHE;$previousModules=$env:GOMODCACHE
try {
$env:GOCACHE=Join-Path $root '.gocache';$env:GOMODCACHE=Join-Path $root '.gomodcache'
$id="scaling-$(Get-Date -Format yyyyMMdd-HHmmss)"
$out=Join-Path $root "results\scaling\$id"; New-Item -ItemType Directory -Force $out | Out-Null
$rows=@()
foreach($n in (@($AgentCounts -split ',' | % { [int]$_.Trim() }))){
  $eid="$id-agents$n"
  $args=@{Scenario="normal";Mode="dual-trust-adaptive";Repeat=$Repeat;FileSizeMB=$FileSizeMB;ChunkSizeKB=$ChunkSizeKB;AgentCount=$n;Seed=24018566;ExperimentID=$eid;TimeoutSeconds=120;SkipBuild=[bool]$SkipBuild;JetStream=[bool]$JetStream}
  & (Join-Path $PSScriptRoot "run-stage5-live-windows.ps1") @args
  if($LASTEXITCODE -ne 0){throw "scaling run failed: agents=$n"}
  $rows += [ordered]@{agent_count=$n; experiment_id=$eid; repeat=$Repeat}
}
$rows | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $out "scaling-plan.json") -Encoding UTF8
& (Join-Path $root "dist\windows\analyze-study.exe") -results (Join-Path $root "results\stage5-live") -experiment-prefix $id -out (Join-Path $out "scaling-analysis.json") -svg (Join-Path $out "scaling.svg")
Write-Host "Scaling evidence: $out"
} finally {$env:GOCACHE=$previousCache;$env:GOMODCACHE=$previousModules}
