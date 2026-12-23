param([string]$OutFile="results/experiment-fingerprint.json")
$ErrorActionPreference="Stop"
$commit=git rev-parse HEAD 2>$null
$dirty=[bool](git status --porcelain)
$natsVersion=(& nats-server -v 2>$null)-join " "
$fingerprint=[ordered]@{timestamp_utc=(Get-Date).ToUniversalTime().ToString("o");git_commit=$commit;git_dirty=$dirty;go_version=(& go version);nats_version=$natsVersion;os=[System.Environment]::OSVersion.VersionString;processors=$env:NUMBER_OF_PROCESSORS;machine=$env:COMPUTERNAME}
New-Item -ItemType Directory -Force (Split-Path $OutFile)|Out-Null
$fingerprint|ConvertTo-Json|Set-Content $OutFile -Encoding UTF8

