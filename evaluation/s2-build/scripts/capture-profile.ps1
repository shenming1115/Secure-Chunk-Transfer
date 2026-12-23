param([string]$DebugBaseUrl="http://127.0.0.1:6060",[string]$OutDir="results/profiles",[int]$CPUSeconds=30)
$ErrorActionPreference="Stop"
New-Item -ItemType Directory -Force $OutDir | Out-Null
Invoke-WebRequest "$DebugBaseUrl/debug/pprof/profile?seconds=$CPUSeconds" -OutFile (Join-Path $OutDir "cpu.pprof")
Invoke-WebRequest "$DebugBaseUrl/debug/pprof/heap" -OutFile (Join-Path $OutDir "heap.pprof")
Invoke-WebRequest "$DebugBaseUrl/debug/pprof/goroutine" -OutFile (Join-Path $OutDir "goroutine.pprof")
Invoke-WebRequest "$DebugBaseUrl/metrics" -OutFile (Join-Path $OutDir "metrics.txt")
Write-Host "Profiles written to $OutDir; inspect with: go tool pprof <binary> $OutDir/cpu.pprof"

