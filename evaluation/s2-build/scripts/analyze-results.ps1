param(
    [string]$ResultsRoot = ".\results\stage5-live",
    [string]$OutFile = ".\results\stage5-live\statistical-summary.json"
)

$ErrorActionPreference = "Stop"

function Get-Percentile {
    param([double[]]$Sorted, [double]$Fraction)
    if ($Sorted.Count -eq 1) { return $Sorted[0] }
    $position = $Fraction * ($Sorted.Count - 1)
    $lower = [Math]::Floor($position)
    $upper = [Math]::Ceiling($position)
    if ($lower -eq $upper) { return $Sorted[$lower] }
    $weight = $position - $lower
    return $Sorted[$lower] * (1 - $weight) + $Sorted[$upper] * $weight
}

function Get-Distribution {
    param([object[]]$Values)
    $numbers = @($Values | Where-Object { $null -ne $_ } | ForEach-Object { [double]$_ } | Sort-Object)
    if ($numbers.Count -eq 0) {
        return [ordered]@{ count = 0; median = 0; iqr_low = 0; iqr_high = 0; mean = 0; standard_deviation = 0 }
    }
    $mean = ($numbers | Measure-Object -Average).Average
    $sumSquares = 0.0
    foreach ($number in $numbers) { $sumSquares += [Math]::Pow($number - $mean, 2) }
    return [ordered]@{
        count = $numbers.Count
        median = Get-Percentile -Sorted $numbers -Fraction 0.5
        iqr_low = Get-Percentile -Sorted $numbers -Fraction 0.25
        iqr_high = Get-Percentile -Sorted $numbers -Fraction 0.75
        mean = $mean
        standard_deviation = [Math]::Sqrt($sumSquares / $numbers.Count)
    }
}

$records = @()
foreach ($resultFile in (Get-ChildItem $ResultsRoot -Recurse -Filter result.json -File)) {
    $result = Get-Content $resultFile.FullName -Raw | ConvertFrom-Json
    if ([string]::IsNullOrWhiteSpace([string]$result.mode) -or $null -eq $result.file_size_mb -or $null -eq $result.chunk_size_kb -or $null -eq $result.throughput_mbps) {
        continue
    }
    $analysisPath = Join-Path $resultFile.DirectoryName "analysis.json"
    $analysis = if (Test-Path $analysisPath) { Get-Content $analysisPath -Raw | ConvertFrom-Json } else { $null }
    $records += [pscustomobject]@{
        scenario = $result.scenario
        mode = $result.mode
        file_size_mb = $result.file_size_mb
        chunk_size_kb = $result.chunk_size_kb
        duration_ms = $result.duration_ms
        throughput_mbps = $result.throughput_mbps
        requeues = $result.requeues
        timeouts = $result.timeouts
        retransmission_ratio = if ($analysis) { $analysis.retransmission_ratio } else { $null }
        detection_latency_ms = if ($analysis) { $analysis.detection_latency_ms.median } else { $null }
        recovery_latency_ms = if ($analysis -and $analysis.recovery_latency_ms.count -gt 0) { $analysis.recovery_latency_ms.median } else { $null }
        passed = $result.result -eq "PASS"
    }
}

$summary = foreach ($group in ($records | Group-Object scenario, mode, file_size_mb, chunk_size_kb)) {
    $first = $group.Group[0]
    [ordered]@{
        scenario = $first.scenario
        mode = $first.mode
        file_size_mb = $first.file_size_mb
        chunk_size_kb = $first.chunk_size_kb
        runs = $group.Count
        passes = @($group.Group | Where-Object passed).Count
        completion_time_ms = Get-Distribution @($group.Group.duration_ms)
        throughput_mbps = Get-Distribution @($group.Group.throughput_mbps)
        requeues = Get-Distribution @($group.Group.requeues)
        timeouts = Get-Distribution @($group.Group.timeouts)
        retransmission_ratio = Get-Distribution @($group.Group.retransmission_ratio)
        detection_latency_ms = Get-Distribution @($group.Group.detection_latency_ms)
        recovery_latency_ms = Get-Distribution @($group.Group.recovery_latency_ms)
    }
}

$parent = Split-Path -Parent $OutFile
if ($parent) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
$summary | ConvertTo-Json -Depth 8 | Set-Content -Path $OutFile -Encoding UTF8
Write-Host "Statistical summary: $((Resolve-Path $OutFile).Path)"
