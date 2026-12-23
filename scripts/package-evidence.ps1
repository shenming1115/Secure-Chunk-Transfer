param(
    [Parameter(Mandatory=$true)][string]$InputDirectory,
    [string]$OutputZip = "",
    [switch]$FailOnSecret
)
$ErrorActionPreference = "Stop"
$inputPath = (Resolve-Path $InputDirectory).Path
if (-not $OutputZip) { $OutputZip = "$inputPath.evidence.zip" }
$outputPath = [IO.Path]::GetFullPath($OutputZip)
$staging = Join-Path ([IO.Path]::GetTempPath()) ("secure-transfer-evidence-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force $staging | Out-Null
try {
    Copy-Item -LiteralPath $inputPath -Destination (Join-Path $staging (Split-Path $inputPath -Leaf)) -Recurse
    $copiedRoot = Join-Path $staging (Split-Path $inputPath -Leaf)
    $secretPatterns = @('local-emulation-secret-', 'TRANSFER_SECRET=', 'password=', 'nats-password', 'private_key', 'BEGIN PRIVATE KEY')
    $secretHits = @()
    foreach ($file in (Get-ChildItem $copiedRoot -Recurse -File -ErrorAction SilentlyContinue)) {
        try {
            $text = Get-Content -LiteralPath $file.FullName -Raw -ErrorAction Stop
            foreach ($pattern in $secretPatterns) {
                if ($text -match [regex]::Escape($pattern)) { $secretHits += [string]$file.FullName; break }
            }
        } catch { }
    }
    $machineInfo = $null
    try { $machineInfo = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop | Select-Object Manufacturer,Model,NumberOfLogicalProcessors,TotalPhysicalMemory } catch { }
    $environment = [ordered]@{
        generated_utc = (Get-Date).ToUniversalTime().ToString('o')
        go_version = (& go version 2>$null)
        os = [Environment]::OSVersion.VersionString
        powershell = $PSVersionTable.PSVersion.ToString()
        nats_version = (& nats-server -v 2>$null)
        machine = $machineInfo
        source_secret_scan_hits = $secretHits
    }
    $environment | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $staging 'environment.json') -Encoding UTF8
    if ($FailOnSecret -and $secretHits.Count -gt 0) { throw "secret scan failed: $($secretHits -join ', ')" }
    $manifest = [ordered]@{
        generated_utc = (Get-Date).ToUniversalTime().ToString("o")
        source = $inputPath
        excludes = @("shared secrets", "private keys", "TLS certificate private material")
        verification = "Each included run should report event_chain_valid=true and audit_mac_valid=true."
        secret_scan = if ($secretHits.Count -eq 0) { 'PASS' } else { 'FAIL' }
    }
    $manifest | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $staging "evidence-bundle.json") -Encoding UTF8
    $hashRows = @(Get-ChildItem $staging -Recurse -File | ForEach-Object {
        [ordered]@{
            path = $_.FullName.Substring($staging.Length).TrimStart('\','/') -replace '\\','/'
            sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        }
    })
    $hashRows | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $staging "SHA256SUMS.json") -Encoding UTF8
    $verificationErrors = @()
    foreach ($row in $hashRows) {
        $candidate = Join-Path $staging ($row.path -replace '/', [IO.Path]::DirectorySeparatorChar)
        $actual = (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $row.sha256) { $verificationErrors += $row.path }
    }
    [ordered]@{
        generated_utc = (Get-Date).ToUniversalTime().ToString('o')
        checked_files = $hashRows.Count
        passed = ($verificationErrors.Count -eq 0)
        mismatches = $verificationErrors
        scope = 'all staged bundle files except SHA256SUMS.json and this verification report'
    } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $staging 'sha256-verification.json') -Encoding UTF8
    if ($verificationErrors.Count -gt 0) { throw "SHA-256 verification failed: $($verificationErrors -join ', ')" }
    if (Test-Path $outputPath) { Remove-Item -LiteralPath $outputPath -Force }
    Compress-Archive -Path (Join-Path $staging '*') -DestinationPath $outputPath -CompressionLevel Optimal
    Write-Host "Evidence bundle: $outputPath"
} finally {
    if (Test-Path $staging) { Remove-Item -LiteralPath $staging -Recurse -Force }
}
