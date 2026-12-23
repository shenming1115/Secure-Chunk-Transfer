param(
    [Parameter(Mandatory=$true)][string[]]$Inputs,
    [string]$OutputDirectory = '',
    [string]$OutputZip = ''
)
$ErrorActionPreference = 'Stop'
$Inputs = @($Inputs | ForEach-Object { [string]$_ -split ',' } | Where-Object { $_ })
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location $root
try {
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
    if (-not $OutputDirectory) { $OutputDirectory = Join-Path $root ("results\local-multiprocess\final-evidence-$stamp") }
    $OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
    New-Item -ItemType Directory -Force $OutputDirectory | Out-Null
    $runsRoot = Join-Path $OutputDirectory 'input-bundles'
    New-Item -ItemType Directory -Force $runsRoot | Out-Null
    $index = [ordered]@{
        evidence_type = 'local multi-process distributed-node emulation'
        vm_claim = 'not VM-to-VM deployment; independent cross-VM validation remains future work'
        generated_utc = (Get-Date).ToUniversalTime().ToString('o')
        inputs = @()
        failed_runs_retained = $true
    }
    $indexNumber = 0
    foreach ($input in $Inputs) {
        $path = (Resolve-Path $input).Path
        $leaf = Split-Path $path -Leaf
        $bundleName = 'bundle-' + $indexNumber
        $destination = Join-Path $runsRoot $bundleName
        New-Item -ItemType Directory -Force $destination | Out-Null
        # JetStream's internal store contains transient lock/meta paths and is
        # not needed to reproduce or verify the experiment; retain logs/results.
        $robocopyArgs = @($path, $destination, '/E')
        foreach ($excludedStore in @(Get-ChildItem -LiteralPath $path -Directory -Recurse -Filter nats -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName)) {
            $robocopyArgs += @('/XD', $excludedStore)
        }
        $robocopyArgs += @('/NFL','/NDL','/NJH','/NJS','/NP')
        & robocopy.exe @robocopyArgs | Out-Null
        if ($LASTEXITCODE -gt 7) { throw "copy failed for $path (robocopy=$LASTEXITCODE)" }
        $index.inputs += [ordered]@{ source=$path; original_name=$leaf; copied_to=(Join-Path 'input-bundles' $bundleName) }
        $indexNumber++
    }
    $index | ConvertTo-Json -Depth 12 | Set-Content (Join-Path $OutputDirectory 'evidence-index.json') -Encoding UTF8
    if (-not $OutputZip) { $OutputZip = "$OutputDirectory.evidence.zip" }
    & (Join-Path $PSScriptRoot 'package-evidence.ps1') -InputDirectory $OutputDirectory -OutputZip $OutputZip -FailOnSecret
    if ($LASTEXITCODE -ne 0) { throw 'evidence packaging failed' }
    Write-Host "Evidence bundle: $OutputZip"
} finally {
    Pop-Location
}
