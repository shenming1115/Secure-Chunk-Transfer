param(
    [ValidateSet('v3-encrypted-merkle-root','v4-encrypted-erasure-merkle-root')][string]$ProtocolPath='v3-encrypted-merkle-root',
    [ValidateSet('dual-trust-provenance-v2','dual-trust-adaptive-repeat3')][string]$Policy='dual-trust-provenance-v2',
    [ValidateSet('clean','slow-honest','temporary-network-fault','forged-victim','authenticated-intermittent-malicious','gate-corruption','gate-restart','gate-rotation')][string]$Scenario='clean',
    [ValidateRange(24018566,24018585)][long]$Seed=24018566,
    [ValidatePattern('^$|^live-provenance2-[a-zA-Z0-9-]+$')][string]$RunID='',
    [switch]$SkipBuild
)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $root
$env:GOCACHE=Join-Path $root '.gocache'
$env:GOMODCACHE=Join-Path $root '.gomodcache'
$bin=Join-Path $root 'dist/provenance-live'
New-Item -ItemType Directory -Force -Path $bin | Out-Null
if (-not $SkipBuild) {
    foreach($name in @('coordinator','receiver','sender','analyze')) {
        & go build -mod=readonly -o (Join-Path $bin "$name.exe") "./cmd/$name"
        if($LASTEXITCODE -ne 0){throw "Build failed: $name"}
    }
    & go test -mod=readonly -c -o (Join-Path $bin 'live.test.exe') ./internal/liveexperiment
    if($LASTEXITCODE -ne 0){throw 'Test-only adapter build failed'}
}
$private=Join-Path $root '.private-live'
New-Item -ItemType Directory -Force -Path $private | Out-Null
# Restrict the external runtime to the current principal; it contains plaintext,
# private keys, checkpoints and JetStream wire storage, none of which is bundled.
$principal=[Security.Principal.WindowsIdentity]::GetCurrent().Name
& icacls $private /inheritance:r /grant:r "${principal}:(OI)(CI)F" | Out-Null
if($LASTEXITCODE -ne 0){throw 'Cannot secure private runtime directory'}
$id=if($RunID){$RunID}else{'live-provenance2-'+(Get-Date -Format 'yyyyMMdd-HHmmss-fff')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8)}
$parent=Join-Path $root 'results/provenance-live'
New-Item -ItemType Directory -Force -Path $parent | Out-Null
$out=Join-Path $parent $id
$config=if($Policy -eq 'dual-trust-provenance-v2'){'config/scheduler.provenance-v2.json'}else{'config/scheduler.repeat3-candidate.json'}
$hashes=[ordered]@{}
foreach($name in @('coordinator.exe','receiver.exe','sender.exe','analyze.exe','live.test.exe')){$hashes[$name]=(Get-FileHash -LiteralPath (Join-Path $bin $name) -Algorithm SHA256).Hash.ToLowerInvariant()}
$cell=[ordered]@{root=$root;output=$out;runtime=(Join-Path $private $id);path=$ProtocolPath;policy=$Policy;scenario=$Scenario;seed=$Seed;config=$config;config_sha256=(Get-FileHash -LiteralPath (Join-Path $root $config) -Algorithm SHA256).Hash.ToLowerInvariant();binary_sha256=$hashes}
$cellFile=Join-Path $parent "$id.cell.json"
if(Test-Path -LiteralPath $cellFile){throw 'Run ID collision'}
[IO.File]::WriteAllText($cellFile,($cell|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
$env:CP2_LIVE_CELL=$cellFile
try {
    & (Join-Path $bin 'live.test.exe') '-test.run=^TestLiveProvenanceCell$' '-test.v' '-test.timeout=240s' *>&1 | Tee-Object -FilePath (Join-Path $parent "$id.test.log")
    $testExit=$LASTEXITCODE
} finally { Remove-Item Env:CP2_LIVE_CELL -ErrorAction SilentlyContinue }
Write-Host "Live run ID: $id"
Write-Host "Result: $out/result.json"
if($testExit -ne 0){throw "Live gate failed; retained run $id"}
