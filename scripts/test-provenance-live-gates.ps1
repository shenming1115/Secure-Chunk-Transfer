param()
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $root
$env:GOCACHE=Join-Path $root '.gocache';$env:GOMODCACHE=Join-Path $root '.gomodcache'
$out=Join-Path $root ('results/provenance-live-validation-'+(Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path $out|Out-Null
$checks=[Collections.Generic.List[object]]::new()
function Invoke-Check([string]$Name,[scriptblock]$Action){
    Write-Host "VERIFY $Name"
    $global:LASTEXITCODE=0
    & $Action *>&1 | Tee-Object -FilePath (Join-Path $out "$Name.log")
    $code=$LASTEXITCODE
    $checks.Add([pscustomobject]@{name=$Name;exit_code=$code;passed=($code -eq 0)})
    if($code -ne 0){throw "Required check failed: $Name; evidence retained at $out"}
}
Invoke-Check 'gofmt' { $changed=@('cmd/receiver/main.go','internal/evidence/bound.go','internal/scheduler/evidence_policy.go','internal/scheduler/scheduler.go','internal/scheduler/invariants.go','internal/agent/receiver_key_lifecycle_test.go')+@(Get-ChildItem internal/liveexperiment -Filter '*.go'|Select-Object -ExpandProperty FullName); & gofmt -w @changed; $remaining=& gofmt -l @changed;if($remaining){throw 'gofmt check failed'} }
Invoke-Check 'focused' { & go test ./internal/agent ./internal/liveexperiment -run 'TestReceiverReceiptKeyCheckpointOverlapRetirement|TestBoundErasureReconstructionRuntimeInvariant|TestComparisonDigestMasksOnlyDeclaredTreatment' -count=1 -v }
Invoke-Check 'go-test' { & go test ./... -count=1 }
Invoke-Check 'go-race' { $env:GOCACHE=Join-Path $root '.gocache-race';try {& go test -race ./... -count=1}finally{$env:GOCACHE=Join-Path $root '.gocache'} }
Invoke-Check 'go-vet' { & go vet -mod=readonly ./... }
Invoke-Check 'go-build' { & go build -mod=readonly ./... }
Invoke-Check 'git-diff-check' { & git diff --check }
Invoke-Check 'powershell-syntax' {
    foreach($file in @('run-provenance-live-cell.ps1','run-provenance-confirmation.ps1','run-stage5-live-windows.ps1','run-formal-matrix.ps1','test-provenance-live-gates.ps1','summarize-provenance-confirmation.ps1')) {
        $tokens=$null;$errors=$null
        [void][Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $file),[ref]$tokens,[ref]$errors)
        if($errors.Count){throw "PowerShell syntax failure: $file"}
        Write-Output "$file PASS"
    }
}
Invoke-Check 'audit-evidence-secret-tests' { & go test ./internal/metrics ./internal/evidence ./internal/crypto ./internal/identity ./internal/evaluation ./internal/transferctl ./internal/agent -run 'Audit|Secret|Redact|Provenance|Bound|ReceiverReceipt|Key' -count=1 }
$runs=[Collections.Generic.List[object]]::new()
$build=$true
foreach($path in @('v3-encrypted-merkle-root','v4-encrypted-erasure-merkle-root')){foreach($scenario in @('clean','gate-corruption','forged-victim','gate-restart','gate-rotation')) {
    $id='live-provenance2-'+(Get-Date -Format 'yyyyMMdd-HHmmss-fff')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8)
    & pwsh -NoProfile -File (Join-Path $PSScriptRoot 'run-stage5-live-windows.ps1') -ProvenanceLive -ProvenancePath $path -ProvenanceScenario $scenario -ProvenanceRunID $id -Seed 24018566 -SkipBuild:(!$build) *>&1 | Tee-Object -FilePath (Join-Path $out "$id.log")
    $exitCode=$LASTEXITCODE;$build=$false
    $runs.Add([pscustomobject]@{path=$path;scenario=$scenario;run_id=$id;exit_code=$exitCode})
    $dir=Join-Path $root "results/provenance-live/$id"
    if($exitCode -ne 0){$runs|ConvertTo-Json -Depth 6|Set-Content (Join-Path $out 'failed-gates.json');throw "Live gate failed: $id"}
    & pwsh -NoProfile -File (Join-Path $PSScriptRoot 'validate-experiment-schema.ps1') -ResultsJson (Join-Path $dir 'result.json') | Out-Null
    if($LASTEXITCODE -ne 0){throw "Result schema gate failed: $id"}
    # Exact-value scan against ephemeral secrets, without printing any match.
    $private=Join-Path $root ".private-live/$id"
    $secrets=@(Get-ChildItem $private -File|Where-Object {$_.Extension -in @('.key','.secret')}|ForEach-Object {[IO.File]::ReadAllText($_.FullName).Trim()})
    foreach($file in Get-ChildItem $dir -Recurse -File){$text=[IO.File]::ReadAllText($file.FullName);foreach($secretValue in $secrets){if($secretValue.Length -ge 16 -and $text.Contains($secretValue)){throw "Secret scan failed (content suppressed): $id"}};if($text.Contains('abcdefghabcdefgh')){throw "Plaintext scan failed: $id"}}
}}
[ordered]@{schema='provenance-live-gates-v1';focused_key_lifecycle_passed=$true;required_checks_passed=$true;checks=$checks.ToArray();runs=$runs.ToArray();schema_audit_evidence_secret_scans_passed=$true;vm_validation=$false}|ConvertTo-Json -Depth 8|Set-Content (Join-Path $out 'gates.json') -Encoding utf8
Write-Host "All gates passed: $out/gates.json"
