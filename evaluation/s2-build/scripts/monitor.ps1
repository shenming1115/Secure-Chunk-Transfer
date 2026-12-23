param([string]$RunDirectory, [switch]$Once, [string]$SecretFile, [ValidateRange(1,5)][int]$View=1, [switch]$DemoKey)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$oldCache=$env:GOCACHE
$oldModules=$env:GOMODCACHE
Push-Location $root
try {
 $env:GOCACHE=Join-Path $root '.gocache'
 $env:GOMODCACHE=Join-Path $root '.gomodcache'
 if (-not $RunDirectory) {
  $bundle=Get-ChildItem -LiteralPath (Join-Path $root 'results/controlled-smoke') -Recurse -Filter result-bundle.json | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
  if (-not $bundle) { throw 'No bundle found. Supply -RunDirectory.' }
  $RunDirectory=$bundle.DirectoryName
 }
 $run=(Resolve-Path -LiteralPath $RunDirectory).Path
 $cli=@('run','./cmd/transferctl','monitor','--offline','--evidence',$run,'--view',"$View")
 $raw=if(Test-Path -LiteralPath (Join-Path $run 'raw')){Join-Path $run 'raw'}else{$run}
 $manifest=Join-Path $raw 'transfer-manifest.json'
 if(Test-Path -LiteralPath $manifest){$cli+=@('--manifest',$manifest)}
 $checkpoint=Join-Path $raw 'coordinator-checkpoint.json'
 if(Test-Path -LiteralPath $checkpoint){$cli+=@('--checkpoint',$checkpoint)}
 if($SecretFile){$cli+=@('--secret-file',(Resolve-Path -LiteralPath $SecretFile).Path,'--events',(Join-Path $raw 'events.jsonl'))}elseif($DemoKey){$cli+=@('--secret','dev-secret','--events',(Join-Path $raw 'events.jsonl'))}
 if($Once){$cli+=@('--once','--no-color')}
 & go @cli
 if($LASTEXITCODE -ne 0){throw "Monitor failed: $LASTEXITCODE"}
} finally {Pop-Location;$env:GOCACHE=$oldCache;$env:GOMODCACHE=$oldModules}
