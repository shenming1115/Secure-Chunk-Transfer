param([int]$Repeat=5,[string]$ChunkSizesKB="64,256,1024,4096",[int]$FileSizeMB=16,[switch]$JetStream,[switch]$SkipBuild)
$ErrorActionPreference="Stop"
$root=(Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$previousCache=$env:GOCACHE;$previousModules=$env:GOMODCACHE
try {
$env:GOCACHE=Join-Path $root '.gocache';$env:GOMODCACHE=Join-Path $root '.gomodcache'
$id="chunk-sensitivity-$(Get-Date -Format yyyyMMdd-HHmmss)"; $out=Join-Path $root "results\chunk-sensitivity\$id"; New-Item -ItemType Directory -Force $out | Out-Null
foreach($chunk in (@($ChunkSizesKB -split ',' | % { [int]$_.Trim() }))){
  $eid="$id-chunk$chunk"; $args=@{Scenario="normal";Mode="dual-trust-adaptive";Repeat=$Repeat;FileSizeMB=$FileSizeMB;ChunkSizeKB=$chunk;AgentCount=2;Seed=24018566;ExperimentID=$eid;TimeoutSeconds=120;SkipBuild=[bool]$SkipBuild;JetStream=[bool]$JetStream}; & (Join-Path $PSScriptRoot "run-stage5-live-windows.ps1") @args
  if($LASTEXITCODE -ne 0){throw "chunk sensitivity run failed: chunk=$chunk"}
}
& (Join-Path $root "dist\windows\analyze-study.exe") -results (Join-Path $root "results\stage5-live") -experiment-prefix $id -out (Join-Path $out "chunk-sensitivity-analysis.json") -svg (Join-Path $out "chunk-sensitivity.svg")
Write-Host "Chunk sensitivity evidence: $out"
} finally {$env:GOCACHE=$previousCache;$env:GOMODCACHE=$previousModules}
