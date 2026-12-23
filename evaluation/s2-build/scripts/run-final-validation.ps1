param([string]$OutputDirectory = '.\results\validation-final')
$ErrorActionPreference = 'Continue'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location $root
try {
    $env:GOCACHE = Join-Path $root '.gocache'
    $env:GOPATH = Join-Path $root '.gopath'
    $env:GOPROXY = 'off'
    New-Item -ItemType Directory -Force $OutputDirectory | Out-Null
    $rows = @()
    function Run-Captured([string]$Name, [scriptblock]$Command) {
        & $Command 2>&1 | Tee-Object (Join-Path $OutputDirectory ($Name + '.out.txt'))
        $code = $LASTEXITCODE
        $script:rows += [ordered]@{ command=$Name; exit_code=$code; passed=($code -eq 0) }
    }
    Run-Captured 'go-test' { go test ./... -count=1 }
    Run-Captured 'go-race' { go test -race ./... -count=1 }
    Run-Captured 'go-vet' { go vet ./... }
    Run-Captured 'go-build' { go build ./cmd/... }
    $raceCompiler = Get-Command gcc,clang -ErrorAction SilentlyContinue | Select-Object -First 1
    [ordered]@{ cgo_enabled=$env:CGO_ENABLED; compiler=if($raceCompiler){$raceCompiler.Source}else{$null}; go_version=((go version 2>$null) -join ''); race_expected=([bool]$raceCompiler) } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $OutputDirectory 'race-environment.json') -Encoding UTF8
    $parseErrors = @()
    foreach ($file in (Get-ChildItem (Join-Path $root 'scripts') -Filter *.ps1 -Recurse)) {
        $tokens=$null;$errors=$null
        [System.Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$tokens,[ref]$errors)|Out-Null
        if ($errors.Count) { $parseErrors += $file.FullName }
    }
    $scriptFiles = @(Get-ChildItem (Join-Path $root 'scripts') -Filter *.ps1 -Recurse)
    $rows += [ordered]@{ command='powershell-syntax'; exit_code=if($parseErrors.Count){1}else{0}; passed=($parseErrors.Count -eq 0); files_checked=$scriptFiles.Count }
    $latestResult = Get-ChildItem (Join-Path $root 'results\local-multiprocess') -Recurse -Filter results.json -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($latestResult) {
        & (Join-Path $PSScriptRoot 'validate-experiment-schema.ps1') -ResultsJson $latestResult.FullName | Tee-Object (Join-Path $OutputDirectory 'schema-validation.out.txt') | Out-Null
        $schemaCode = $LASTEXITCODE
        $rows += [ordered]@{ command='experiment-schema'; exit_code=$schemaCode; passed=($schemaCode -eq 0); source=$latestResult.FullName }
    }
    $rows | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $OutputDirectory 'validation-summary.json') -Encoding UTF8
    Write-Host (Join-Path (Resolve-Path $OutputDirectory) 'validation-summary.json')
} finally { Pop-Location }
