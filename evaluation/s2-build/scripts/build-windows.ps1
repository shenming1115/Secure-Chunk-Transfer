$ErrorActionPreference = "Stop"

$outDir = Join-Path (Get-Location) "dist\windows"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$commands = @(
    @{ Name = "sender"; Path = "./cmd/sender" },
    @{ Name = "receiver"; Path = "./cmd/receiver" },
    @{ Name = "agent"; Path = "./cmd/agent" },
    @{ Name = "coordinator"; Path = "./cmd/coordinator" },
    @{ Name = "transfer-batch"; Path = "./cmd/transfer-batch" },
    @{ Name = "analyze"; Path = "./cmd/analyze" },
    @{ Name = "analyze-study"; Path = "./cmd/analyze-study" },
    @{ Name = "evaluate"; Path = "./cmd/evaluate" },
    @{ Name = "inventory-sign"; Path = "./cmd/inventory-sign" }
)

foreach ($cmd in $commands) {
    $name = $cmd["Name"]
    $path = $cmd["Path"]
    $output = Join-Path $outDir ($name + ".exe")
    Write-Host "Building $path -> $output"
    go build -o $output $path
    if ($LASTEXITCODE -ne 0) {
        throw "go build failed for $path"
    }
}

Write-Host "Windows binaries built:"
foreach ($cmd in $commands) {
    $output = Join-Path $outDir ($cmd["Name"] + ".exe")
    Write-Host "  $output"
}
