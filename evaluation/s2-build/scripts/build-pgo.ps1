param([Parameter(Mandatory=$true)][string]$Profile,[ValidateSet("agent","coordinator","receiver","sender")][string]$Component="agent")
$ErrorActionPreference="Stop"
$outDir=Join-Path (Get-Location) "dist/pgo"
New-Item -ItemType Directory -Force $outDir|Out-Null
go build -pgo=$Profile -o (Join-Path $outDir "$Component.exe") "./cmd/$Component"
if($LASTEXITCODE-ne 0){throw "PGO build failed"}

