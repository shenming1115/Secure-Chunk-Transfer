#requires -Version 7.0
<#
.SYNOPSIS
Runs preserved local acceptance and produces a CP2 machine and human report.
.DESCRIPTION
No VM, deployment or historical archive mutation. Exit 0 means every planned
required check passed on stable source; 1 means failure; 2 means incomplete.
Browser/performance requires explicit unchanged payload and installed browser
inputs. Fault fixture creates only temporary isolated test identities.
#>
[CmdletBinding()]
param(
    [string]$EvidenceDir = '',
    [string]$SourceRoot = '',
    [string]$OfflineCacheRoot = '',
    [string]$GoCache = '',
    [ValidateRange(1,100)][int]$PerformanceRepeat = 3,
    [string]$BaselineBinaryDirectory = '',
    [string]$BrowserFixtureRoot = '',
    [string]$PayloadArchive = '',
    [string]$ControlTokenFile = '',
    [string]$PlaywrightPackage = '',
    [string]$BrowserCache = '',
    [string]$NatsServer = '',
    [string[]]$ExperimentResultsJson = @(),
    [string[]]$AdditionalEvidenceRoots = @(),
    [switch]$SkipBrowser,
    [switch]$SkipFaultDrills,
    [switch]$IncludeLinuxBuild,
    [ValidateRange(30,3600)][int]$CommandTimeoutSeconds = 900
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'round5-report-lib.ps1')
if(-not $SourceRoot){$SourceRoot=Join-Path $PSScriptRoot '..'}
$SourceRoot=(Resolve-Path -LiteralPath $SourceRoot).Path
if(-not $OfflineCacheRoot){$OfflineCacheRoot=$SourceRoot}
$OfflineCacheRoot=[IO.Path]::GetFullPath($OfflineCacheRoot)
if(-not $EvidenceDir){$EvidenceDir=Join-Path ([IO.Path]::GetDirectoryName($SourceRoot)) ('validation/round5-acceptance-'+[datetime]::UtcNow.ToString('yyyyMMddTHHmmssfffffffZ')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8))}
$EvidenceDir=[IO.Path]::GetFullPath($EvidenceDir)
if(-not $GoCache){$GoCache=Join-Path ([IO.Path]::GetDirectoryName($EvidenceDir)) 'round5-go-cache'}
$GoCache=[IO.Path]::GetFullPath($GoCache)
if(Test-Path -LiteralPath $EvidenceDir){throw "Refusing evidence directory collision: $EvidenceDir"}
# Reject existing reparse components before any writes. This also prevents an
# evidence/cache directory from redirecting writes into an archive or source tree.
function Assert-PlainRound5Path([string]$Path){
    $component=[IO.Path]::GetFullPath($Path)
    while($component){
        if(Test-Path -LiteralPath $component){$item=Get-Item -LiteralPath $component -Force;if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw "Refusing reparse path component: $component"}}
        $parent=[IO.Path]::GetDirectoryName($component);if($parent -eq $component){break};$component=$parent
    }
}
Assert-PlainRound5Path $EvidenceDir; Assert-PlainRound5Path $GoCache
foreach($archive in $AdditionalEvidenceRoots){
    $archivePath=[IO.Path]::GetFullPath($archive).TrimEnd([IO.Path]::DirectorySeparatorChar)+[IO.Path]::DirectorySeparatorChar
    if(($EvidenceDir+[IO.Path]::DirectorySeparatorChar).StartsWith($archivePath,[StringComparison]::OrdinalIgnoreCase) -or ($GoCache+[IO.Path]::DirectorySeparatorChar).StartsWith($archivePath,[StringComparison]::OrdinalIgnoreCase)){throw 'Evidence and build cache must be outside supplied historical archives'}
}
New-Item -ItemType Directory -Path $EvidenceDir | Out-Null
New-Item -ItemType Directory -Path $GoCache -Force | Out-Null
$started=[datetime]::UtcNow.ToString('o');$session=[guid]::NewGuid().ToString('N');$secretValues=[Collections.Generic.List[string]]::new()
function Write-Round5Json([string]$Path,$Value){$json=$Value|ConvertTo-Json -Depth 60;[IO.File]::WriteAllText($Path,(Protect-Round5Text $json @($secretValues)),[Text.UTF8Encoding]::new($false))}
function Remember-Round5Secrets([string]$Root){
    if(-not $Root -or -not (Test-Path -LiteralPath $Root -PathType Container)){return}
    foreach($file in Get-ChildItem -LiteralPath $Root -Recurse -File){
        if($file.Length -gt 64KB){continue}
        if($file.Extension -eq '.key'){try{$v=[IO.File]::ReadAllText($file.FullName).Trim();if($v.Length -ge 8){$secretValues.Add($v)}}catch{}}
        elseif($file.Name -match '(?:private|secret|token)' -and $file.Extension -eq '.json'){
            try{$raw=[IO.File]::ReadAllText($file.FullName);foreach($m in [regex]::Matches($raw,'"(?:private_key|key|seed|secret|token|data_key)"\s*:\s*"([^"]+)"')){if($m.Groups[1].Value.Length -ge 8){$secretValues.Add($m.Groups[1].Value)}}}catch{}
        }
    }
}
if($BrowserFixtureRoot){Remember-Round5Secrets (Join-Path $BrowserFixtureRoot 'private')}
if($PayloadArchive){Remember-Round5Secrets (Join-Path $PayloadArchive 'private')}
if($ControlTokenFile -and (Test-Path -LiteralPath $ControlTokenFile)){try{$secretValues.Add([IO.File]::ReadAllText($ControlTokenFile).Trim())}catch{}}
$attempts=[Collections.Generic.List[object]]::new()
function Add-Round5Plan([string]$Id,[string]$Category,[string]$Variant='',[int]$Repeat=1){
    $row=[ordered]@{id=$Id;category=$Category;variant=$Variant;repeat=$Repeat;status='not_executed';executed=$false;reason='Runner has not reached this planned check';exit_code=$null;started_utc=$null;completed_utc=$null;wall_seconds=$null;command=$null;stdout=$null;stderr=$null;go_summary=$null;performance=$null;evidence=$null}
    $attempts.Add($row);return $row
}
function Save-Round5Attempts{Write-Round5Json (Join-Path $EvidenceDir 'attempts.json') @($attempts)}
function Skip-Round5Attempt($Row,[string]$Reason){$Row.status='skipped';$Row.reason=$Reason;$Row.completed_utc=[datetime]::UtcNow.ToString('o');Save-Round5Attempts}
function Invoke-Round5Native($Row,[string]$Executable,[string[]]$Arguments,[int]$Timeout=$CommandTimeoutSeconds,[hashtable]$Environment=@{}){
    $Row.started_utc=[datetime]::UtcNow.ToString('o');$Row.executed=$true;$Row.reason=$null
    $Row.command=[ordered]@{executable=$Executable;arguments=$Arguments;working_directory=$SourceRoot}
    $Row.stdout="$($Row.id).stdout.log";$Row.stderr="$($Row.id).stderr.log";$timer=[Diagnostics.Stopwatch]::StartNew()
    $process=$null;$out='';$err=''
    try{
        $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=$Executable;$info.WorkingDirectory=$SourceRoot;$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
        foreach($arg in $Arguments){$info.ArgumentList.Add($arg)}
        foreach($name in $Environment.Keys){$info.Environment[$name]=$Environment[$name]}
        $process=[Diagnostics.Process]::new();$process.StartInfo=$info
        if(-not $process.Start()){throw 'Process did not start'}
        $stdout=$process.StandardOutput.ReadToEndAsync();$stderr=$process.StandardError.ReadToEndAsync()
        $timedOut=$false
        while(-not $process.WaitForExit(250)){
            if($timer.Elapsed.TotalSeconds -ge $Timeout){$timedOut=$true;try{$process.Kill($true)}catch{};break}
        }
        if(-not $process.WaitForExit(5000)){throw 'Process termination did not complete within five seconds; outcome failed and output may be incomplete'}
        if(-not $stdout.Wait(5000) -or -not $stderr.Wait(5000)){throw 'Output pipes did not close within five seconds; outcome failed and output may be incomplete'}
        $out=$stdout.GetAwaiter().GetResult();$err=$stderr.GetAwaiter().GetResult();$Row.exit_code=$process.ExitCode
        $Row.status=if($Row.exit_code -eq 0 -and -not $timedOut){'passed'}else{'failed'}
        if($timedOut){$Row.reason="Process timeout after $Timeout seconds"}elseif($Row.status -eq 'failed'){$Row.reason="Process exited $($Row.exit_code); retained stdout/stderr"}
    }catch{$Row.status='failed';$Row.reason=Protect-Round5Text $_.Exception.Message @($secretValues);$err += "`n"+$Row.reason}
    finally{
        $timer.Stop();$Row.wall_seconds=$timer.Elapsed.TotalSeconds;$Row.completed_utc=[datetime]::UtcNow.ToString('o')
        [IO.File]::WriteAllText((Join-Path $EvidenceDir $Row.stdout),(Protect-Round5Text $out @($secretValues)),[Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText((Join-Path $EvidenceDir $Row.stderr),(Protect-Round5Text $err @($secretValues)),[Text.UTF8Encoding]::new($false))
        if($process){$process.Dispose()};Save-Round5Attempts
    }
    return [ordered]@{stdout=$out;stderr=$err}
}
$normal=Add-Round5Plan 'go-normal' 'go-suite';$race=Add-Round5Plan 'go-race' 'go-suite';$vet=Add-Round5Plan 'go-vet' 'go-static';$build=Add-Round5Plan 'go-build' 'go-build'
$receiverHelp=Add-Round5Plan 'receiver-effective-defaults' 'executable-config'
$browserVersion=Add-Round5Plan 'browser-version' 'executable-config'
$linux=if($IncludeLinuxBuild){Add-Round5Plan 'go-build-linux' 'go-build' 'linux-amd64'}else{$null}
$syntax=Add-Round5Plan 'powershell-syntax' 'script-static'
$fixture=Add-Round5Plan 'isolated-fixture' 'fixture'
$browserPlans=@();for($i=1;$i -le $PerformanceRepeat;$i++){if($BaselineBinaryDirectory){$browserPlans+=Add-Round5Plan "browser-baseline-$i" 'browser-performance' 'baseline' $i};$browserPlans+=Add-Round5Plan "browser-current-$i" 'browser-performance' 'current' $i}
$fault=Add-Round5Plan 'fault-drills' 'fault-drills'
$replayPlans=@();foreach($case in @('delay','dropped-chunk','tamper','process-restart')){$replayPlans+=Add-Round5Plan ('replay-'+$case) 'replay-browser' $case}
$schemaPlans=@();for($i=0;$i -lt $ExperimentResultsJson.Count;$i++){$schemaPlans+=Add-Round5Plan ('experiment-schema-'+($i+1)) 'experiment-schema'}
Save-Round5Attempts
Write-Round5Json (Join-Path $EvidenceDir 'session.json') ([ordered]@{session_id=$session;started_utc=$started;source_root=$SourceRoot;archive_overwrite_allowed=$false})
$envNames=@(@('GOCACHE','GOMODCACHE','GOPATH','GOPROXY','GOTOOLCHAIN','GOFLAGS','CGO_ENABLED','GOOS','GOARCH','TRANSFER_LIFECYCLE_SMOKE','TRANSFER_SMOKE_BIN','TRANSFER_SMOKE_OUTPUT','TRANSFER_SMOKE_NATS','TRANSFER_ROUND4_IDENTITY_ARCHIVE','TRANSFER_ROUND4_PAYLOAD_ARCHIVE','TRANSFER_ROUND4_CONTROL_TOKEN_FILE','TRANSFER_ROUND4_128_BROWSER_SCRIPT','TRANSFER_ROUND4_SOURCE_LABEL','TRANSFER_ROUND4_CREATE_ISOLATED_FIXTURE','TRANSFER_ROUND5_FAULT_DRILL','TRANSFER_ROUND5_CREATE_ISOLATED_FIXTURE','TRANSFER_ROUND5_IDENTITY_ROOT','TRANSFER_ROUND5_PAYLOAD_ARCHIVE','TRANSFER_ROUND5_SCENARIO','TRANSFER_PLAYWRIGHT_PACKAGE','PLAYWRIGHT_BROWSERS_PATH')+@(Get-ChildItem Env:|Where-Object{$_.Name -like 'TRANSFER_*'}|ForEach-Object{$_.Name})|Sort-Object -Unique)
$previous=@{};foreach($name in $envNames){$previous[$name]=[Environment]::GetEnvironmentVariable($name,'Process')}
$sourceBefore=@();$sourceAfter=@();$sourceChanged=@();$fatal=$null;$config=$null;$historical=$null;$faultSummary=$null;$binariesBefore=@();$binaryChanges=@();$baselineBefore=@();$baselineChanges=@();$payloadBefore=@();$payloadChanges=@()
$limitations=[Collections.Generic.List[string]]::new()
$limitations.Add('Local loopback processes only. No VM-to-VM execution, deployment, physical disk exhaustion or cross-host claim.')
$limitations.Add('Where executed, Receiver quota tests use bounded budgets or injected capacity; physical disk exhaustion is not executed. Historical audit replay proves an available authenticated prefix; terminal completeness is unknown without an independent trusted tail commitment.')
$limitations.Add('No general speed multiplier is inferred. Browser timing covers authenticated controls, pauses, crash/restart and durable I/O as well as payload transfer.')
if(-not $BaselineBinaryDirectory){$limitations.Add('No baseline binary directory was supplied; current repeats cannot establish comparative improvement.')}
if($ExperimentResultsJson.Count -eq 0){$limitations.Add('No experiment schema inputs were supplied; standalone experiment-result-v2 schema validation was not executed.')}
try{
    $env:GOCACHE=$GoCache;$env:GOMODCACHE=Join-Path $OfflineCacheRoot '.gomodcache';$env:GOPATH=Join-Path $OfflineCacheRoot '.gopath';$env:GOPROXY='off';$env:GOTOOLCHAIN='local';$env:GOFLAGS='-mod=readonly'
    # Clear opt-in gates inherited from another terminal so whole-suite scope is
    # reproducible and cannot accidentally launch an unrecorded integration.
    foreach($name in $envNames|Where-Object{$_ -like 'TRANSFER_*' -or $_ -eq 'PLAYWRIGHT_BROWSERS_PATH'}){[Environment]::SetEnvironmentVariable($name,$null,'Process')}
    $go=Get-Command go -ErrorAction SilentlyContinue;$pwsh=(Get-Process -Id $PID).Path;$node=Get-Command node -ErrorAction SilentlyContinue
    if(-not $NatsServer){$natsCommand=Get-Command nats-server -ErrorAction SilentlyContinue;if($natsCommand){$NatsServer=$natsCommand.Source}}
    $compiler=Get-Command gcc,clang -ErrorAction SilentlyContinue|Select-Object -First 1
    $version=if($go){(& $go.Source version 2>&1)-join ' '}else{'unavailable'}
    $goEnv=if($go){(& $go.Source env -json GOOS GOARCH GOVERSION GOCACHE GOMODCACHE GOPATH GOPROXY CGO_ENABLED CC GOTOOLCHAIN GOFLAGS 2>$null|Out-String)|ConvertFrom-Json}else{$null}
    $natsVersion=if($NatsServer -and (Test-Path -LiteralPath $NatsServer)){(& $NatsServer -v 2>&1)-join ' '}else{'unavailable'}
    $nodeVersion=if($node){(& $node.Source --version 2>&1)-join ' '}else{'unavailable'}
    $git=Get-Command git -ErrorAction SilentlyContinue;$commit=$null;$dirty=$null
    if($git -and (Test-Path -LiteralPath (Join-Path $SourceRoot '.git'))){$commit=(& $git.Source -C $SourceRoot rev-parse HEAD 2>$null)-join '';$dirty=[bool]((& $git.Source -C $SourceRoot status --porcelain 2>$null)-join '')}
    $config=[ordered]@{schema='round5-effective-configuration-v1';started_utc=$started;source_root=$SourceRoot;git_commit=$commit;git_dirty=$dirty;git_unknown_reason=if($null -eq $commit){'No readable Git metadata; content hashes identify source instead'}else{$null};versions=[ordered]@{go=$version;powershell=$PSVersionTable.PSVersion.ToString();node=$nodeVersion;nats_server=$natsVersion};environment=$goEnv;compiler_path=if($compiler){$compiler.Source}else{$null};os=[Environment]::OSVersion.VersionString;processor_count=[Environment]::ProcessorCount;command_timeout_seconds=$CommandTimeoutSeconds;performance_repeat=$PerformanceRepeat;baseline_binary_directory=$BaselineBinaryDirectory;playwright_package=$PlaywrightPackage;browser_cache=$BrowserCache;nats_server_path=$NatsServer;fixture_selection=if($BrowserFixtureRoot){'Explicit existing identity root'}else{'Temporary isolated round5 fixture, when supported'};payload_archive=$PayloadArchive;credential_contents='redacted, not included';browser_workload=[ordered]@{files=2;logical_bytes=4194304;chunk_bytes=32768;total_unique_chunks=128;maximum_inflight=1;sender_rate_bytes_per_second=262144;sender_burst_bytes=4096;coordinator_rate_role='lease budget only';tick_ms=25;chunk_timeout_seconds=5;owner_timeout_seconds=100;final_browser_wait_ms=65000;manifest_version=3;encrypted=$true;require_agent_signatures=$true;require_provenance_v2=$true};historical_roots=$AdditionalEvidenceRoots;schema_input_files=$ExperimentResultsJson;reuse=[ordered]@{go_checks='run-final-validation.ps1 command set, corrected explicit schema selection and offline environment';fingerprint='experiment-fingerprint.ps1 fields plus actual source/binary inventories';schema='validate-experiment-schema.ps1, run against fresh evidence copies';statistics='generate-final-statistics.ps1 lower-order quartiles with all planned repeats and null missing measurements';browser='TestRoundFour128BrowserControls and test-round4-128-browser.cjs';fault_drills='run-round5-fault-drills.ps1 isolated real loopback fixture'}}
    Write-Round5Json (Join-Path $EvidenceDir 'effective-configuration.json') $config
    $sourceBefore=@(Get-Round5SourceInventory $SourceRoot);Write-Round5Json (Join-Path $EvidenceDir 'source-before.json') $sourceBefore
    if($sourceBefore.Count -eq 0){throw 'No source files found; source acceptance cannot be established'}
    if($PayloadArchive){
        foreach($name in @('foreground.bin','background.bin')){
            $path=Join-Path $PayloadArchive ('source/'+$name)
            if(Test-Path -LiteralPath $path){$payloadBefore += [ordered]@{path=$name;bytes=(Get-Item -LiteralPath $path).Length;sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()}}
        }
        Write-Round5Json (Join-Path $EvidenceDir 'original-payload-before.json') $payloadBefore
    }
    if($BaselineBinaryDirectory -and (Test-Path -LiteralPath $BaselineBinaryDirectory -PathType Container)){
        Assert-PlainRound5Path $BaselineBinaryDirectory
        $baselineBefore=@(Get-ChildItem -LiteralPath $BaselineBinaryDirectory -Recurse -File|ForEach-Object{[ordered]@{path=[IO.Path]::GetRelativePath($BaselineBinaryDirectory,$_.FullName).Replace('\','/');bytes=$_.Length;sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}})
        Write-Round5Json (Join-Path $EvidenceDir 'baseline-binary-before.json') $baselineBefore
        $limitations.Add('Baseline binaries are content-hashed and checked for mutation. Their source provenance is unknown unless a supplied historical artifact independently establishes it.')
    }
    if($go){
        $r=Invoke-Round5Native $normal $go.Source @('test','-json','./...','-count=1','-timeout',($CommandTimeoutSeconds.ToString()+'s'));$normal.go_summary=Get-Round5GoSummary $r.stdout
        if($normal.go_summary.package_fail_count -gt 0){$normal.status='failed';$normal.reason='Go JSON includes failed packages'}
        if(-not $compiler -or (Get-Round5Property $goEnv 'CGO_ENABLED') -ne '1'){Skip-Round5Attempt $race 'Race test not executed: no supported C compiler or CGO_ENABLED is not 1'}
        else{$r=Invoke-Round5Native $race $go.Source @('test','-race','-json','./...','-count=1','-timeout',($CommandTimeoutSeconds.ToString()+'s'));$race.go_summary=Get-Round5GoSummary $r.stdout;if($race.go_summary.package_fail_count -gt 0){$race.status='failed';$race.reason='Go race JSON includes failed packages'}}
        $null=Invoke-Round5Native $vet $go.Source @('vet','./...')
        $bin=Join-Path $EvidenceDir 'bin';New-Item -ItemType Directory -Path $bin|Out-Null
        $nativeBin=Join-Path $bin 'windows';New-Item -ItemType Directory -Path $nativeBin|Out-Null
        $null=Invoke-Round5Native $build $go.Source @('build','-o',($nativeBin+[IO.Path]::DirectorySeparatorChar),'./cmd/...')
        $expected=@(Get-ChildItem -LiteralPath (Join-Path $SourceRoot 'cmd') -Directory|ForEach-Object{$_.Name+'.exe'})
        $missing=@($expected|Where-Object{-not (Test-Path -LiteralPath (Join-Path $nativeBin $_))})
        $build.evidence=[ordered]@{expected_commands=$expected;missing_binaries=$missing;directory=$nativeBin;execution_scope='Windows binaries; runtime evidence comes from separate browser/fault checks'}
        if($missing.Count -gt 0){$build.status='failed';$build.reason='Build output is missing expected command binaries'}
        if($linux){$linuxBin=Join-Path $bin 'linux-amd64';New-Item -ItemType Directory -Path $linuxBin|Out-Null;$null=Invoke-Round5Native $linux $go.Source @('build','-o',($linuxBin+[IO.Path]::DirectorySeparatorChar),'./cmd/...') $CommandTimeoutSeconds @{GOOS='linux';GOARCH='amd64';CGO_ENABLED='0'};$linux.evidence=[ordered]@{directory=$linuxBin;execution_scope='Cross-built, not executed'};$limitations.Add('Linux binaries were cross-built only; Linux runtime behavior was not executed.')}
        $binariesBefore=@(Get-ChildItem -LiteralPath $bin -Recurse -File|ForEach-Object{[ordered]@{path=[IO.Path]::GetRelativePath($EvidenceDir,$_.FullName).Replace('\','/');bytes=$_.Length;sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}});Write-Round5Json (Join-Path $EvidenceDir 'binary-before.json') $binariesBefore
    }else{foreach($a in @($normal,$race,$vet,$build,$linux)|Where-Object{$null -ne $_}){Skip-Round5Attempt $a 'Go executable unavailable; check not executed'};$nativeBin=$null}
    $receiverExecutable=if($nativeBin){Join-Path $nativeBin 'transfer-batch.exe'}else{$null}
    if($receiverExecutable -and (Test-Path -LiteralPath $receiverExecutable) -and $build.status -eq 'passed'){
        $r=Invoke-Round5Native $receiverHelp $receiverExecutable @('serve-receiver','--help') 30
        $help=$r.stdout+"`n"+$r.stderr;$defaults=[ordered]@{}
        foreach($flag in @('max-chunk-bytes','max-transfer-bytes','max-temporary-bytes','max-concurrent-writes','min-free-disk-bytes')){
            $match=[regex]::Match($help,'(?ms)^\s*-'+[regex]::Escape($flag)+'(?:\s+\S+)?\s*\r?\n(?<description>.*?)(?=^\s*-\w|\z)')
            $valueMatch=[regex]::Match($match.Groups['description'].Value,'\(default (\d+)\)')
            $defaults[$flag]=if($valueMatch.Success){[int64]$valueMatch.Groups[1].Value}else{$null}
        }
        $receiverHelp.evidence=[ordered]@{defaults_observed_from_compiled_help=$defaults;fixture_resource_flag_overrides=@();unknown_defaults=@($defaults.Keys|Where-Object{$null -eq $defaults[$_]});scope='Compiled flag defaults; fixture uses no resource-flag override. Runtime quota outcomes are separate Go test evidence.'}
        $config.receiver_resources=$receiverHelp.evidence
        if(@($defaults.Values|Where-Object{$null -eq $_}).Count -gt 0){$receiverHelp.status='failed';$receiverHelp.reason='Compiled Receiver help did not expose all requested resource defaults'}
    }else{Skip-Round5Attempt $receiverHelp 'Compiled transfer-batch binary unavailable; effective Receiver defaults unknown'}
    if($SkipBrowser){Skip-Round5Attempt $browserVersion 'Browser explicitly skipped by caller; Chromium runtime version unmeasured'}
    elseif(-not $node -or -not $PlaywrightPackage -or -not $BrowserCache -or -not (Test-Path -LiteralPath $PlaywrightPackage) -or -not (Test-Path -LiteralPath $BrowserCache)){Skip-Round5Attempt $browserVersion 'Installed browser prerequisites unavailable; Playwright/Chromium runtime version unmeasured'}
    else{
        $probe='const fs=require("node:fs"),path=require("node:path"),crypto=require("node:crypto");const p=process.env.TRANSFER_PLAYWRIGHT_PACKAGE;const {chromium}=require(p);(async()=>{const b=await chromium.launch({headless:true});const exe=chromium.executablePath();console.log(JSON.stringify({playwright_version:require(path.join(p,"package.json")).version,chromium_version:b.version(),chromium_executable:exe,chromium_executable_sha256:crypto.createHash("sha256").update(fs.readFileSync(exe)).digest("hex"),package_json_sha256:crypto.createHash("sha256").update(fs.readFileSync(path.join(p,"package.json"))).digest("hex")}));await b.close()})().catch(e=>{console.error(e.message);process.exitCode=1});'
        $r=Invoke-Round5Native $browserVersion $node.Source @('--preserve-symlinks','--preserve-symlinks-main','-e',$probe) 60 @{TRANSFER_PLAYWRIGHT_PACKAGE=$PlaywrightPackage;PLAYWRIGHT_BROWSERS_PATH=$BrowserCache}
        if($browserVersion.status -eq 'passed'){try{$browserVersion.evidence=$r.stdout|ConvertFrom-Json -ErrorAction Stop;$config.browser_runtime=$browserVersion.evidence}catch{$browserVersion.status='failed';$browserVersion.reason='Browser runtime probe returned invalid version JSON'}}
    }
    Write-Round5Json (Join-Path $EvidenceDir 'effective-configuration.json') $config
    $syntax.started_utc=[datetime]::UtcNow.ToString('o');$syntax.executed=$true;$parseErrors=@();$scriptFiles=@(Get-ChildItem -LiteralPath (Join-Path $SourceRoot 'scripts') -Filter '*.ps1' -Recurse -File)
    foreach($file in $scriptFiles){$tokens=$null;$errors=$null;[Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$tokens,[ref]$errors)|Out-Null;foreach($e in $errors){$parseErrors += [ordered]@{source=$file.FullName;line=$e.Extent.StartLineNumber;message=$e.Message}}}
    $syntax.status=if($parseErrors.Count){'failed'}else{'passed'};$syntax.exit_code=if($parseErrors.Count){1}else{0};$syntax.reason=if($parseErrors.Count){'PowerShell parse errors'}else{$null};$syntax.completed_utc=[datetime]::UtcNow.ToString('o');$syntax.evidence=[ordered]@{files_checked=$scriptFiles.Count;errors=$parseErrors};Save-Round5Attempts
    $faultScript=Join-Path $SourceRoot 'scripts/run-round5-fault-drills.ps1'
    if($BrowserFixtureRoot){Skip-Round5Attempt $fixture 'Existing explicitly selected fixture reused; no identity creation required'}
    elseif($SkipFaultDrills -and $SkipBrowser){Skip-Round5Attempt $fixture 'Browser and fault drills explicitly skipped'}
    elseif(-not $go -or $build.status -ne 'passed' -or -not (Test-Path -LiteralPath $faultScript)){Skip-Round5Attempt $fixture 'Fixture creation unavailable: Go build or isolated round5 helper unavailable'}
    else{
        $fixtureOut=Join-Path $EvidenceDir 'isolated-fixture';$args=@('-NoLogo','-NoProfile','-File',$faultScript,'-FixtureOnly','-EvidenceDir',$fixtureOut,'-SourceRoot',$SourceRoot,'-BinaryPath',$nativeBin)
        if($PayloadArchive){$args+=@('-PayloadArchive',$PayloadArchive)};if($ControlTokenFile){$args+=@('-ControlTokenFile',$ControlTokenFile)};if($NatsServer){$args+=@('-NatsServer',$NatsServer)}
        $null=Invoke-Round5Native $fixture $pwsh $args
        $summaryPath=Join-Path $fixtureOut 'summary.json'
        if(Test-Path -LiteralPath $summaryPath){$s=Get-Content -LiteralPath $summaryPath -Raw|ConvertFrom-Json;$BrowserFixtureRoot=Get-Round5Property $s 'shared_identity_root';if(-not $ControlTokenFile){$ControlTokenFile=Get-Round5Property $s 'shared_control_token_file'};$fixture.evidence=[ordered]@{summary=$summaryPath;identity_root=$BrowserFixtureRoot};if((Get-Round5Property $s 'status') -in @('skipped','not_executed')){Skip-Round5Attempt $fixture ([string](Get-Round5Property $s 'reason' 'Fixture prerequisite unavailable'))};if(-not $BrowserFixtureRoot -and $fixture.status -eq 'passed'){$fixture.status='failed';$fixture.reason='Fixture helper did not return shared_identity_root'}}else{$fixture.status='failed';$fixture.reason='Fixture helper produced no summary.json'}
        if($BrowserFixtureRoot){Remember-Round5Secrets (Join-Path $BrowserFixtureRoot 'private')}
    }
    $config.resolved_fixture_root=$BrowserFixtureRoot;$config.resolved_control_token_file=$ControlTokenFile;Write-Round5Json (Join-Path $EvidenceDir 'effective-configuration.json') $config
    foreach($a in $browserPlans){
        $browserBin=if($a.variant -eq 'baseline'){$BaselineBinaryDirectory}else{$nativeBin}
        $missingPrereqs=@();foreach($pair in @(@('identity root',$BrowserFixtureRoot),@('payload archive',$PayloadArchive),@('Playwright package',$PlaywrightPackage),@('browser cache',$BrowserCache),@('binary directory',$browserBin),@('NATS server',$NatsServer))){if(-not $pair[1] -or -not (Test-Path -LiteralPath $pair[1])){$missingPrereqs+=$pair[0]}}
        if($SkipBrowser){Skip-Round5Attempt $a 'Browser explicitly skipped by caller';continue}
        if(-not $go -or -not $node -or $missingPrereqs.Count -gt 0){Skip-Round5Attempt $a ('Browser not executed; unavailable: '+($missingPrereqs -join ', '));continue}
        if($a.variant -eq 'current' -and $build.status -ne 'passed'){Skip-Round5Attempt $a 'Current browser not executed because frozen-source command build failed';continue}
        $output=Join-Path $EvidenceDir $a.id;New-Item -ItemType Directory -Path $output|Out-Null
        $environment=@{TRANSFER_LIFECYCLE_SMOKE='1';TRANSFER_SMOKE_BIN=$browserBin;TRANSFER_SMOKE_OUTPUT=$output;TRANSFER_SMOKE_NATS=$NatsServer;TRANSFER_ROUND4_IDENTITY_ARCHIVE=$BrowserFixtureRoot;TRANSFER_ROUND4_PAYLOAD_ARCHIVE=$PayloadArchive;TRANSFER_ROUND4_128_BROWSER_SCRIPT=(Join-Path $SourceRoot 'scripts/test-round4-128-browser.cjs');TRANSFER_ROUND4_SOURCE_LABEL=$a.id;TRANSFER_PLAYWRIGHT_PACKAGE=$PlaywrightPackage;PLAYWRIGHT_BROWSERS_PATH=$BrowserCache}
        if($ControlTokenFile){$environment.TRANSFER_ROUND4_CONTROL_TOKEN_FILE=$ControlTokenFile}
        $r=Invoke-Round5Native $a $go.Source @('test','-json','./internal/lifecycleintegration','-run','^TestRoundFour128BrowserControls$','-count=1','-timeout','4m') 270 $environment
        $a.go_summary=Get-Round5GoSummary $r.stdout
        $results=@(Get-ChildItem -LiteralPath $output -Recurse -File -Filter 'result.json')
        if($results.Count -ne 1){$a.status='failed';$a.reason="Browser must produce exactly one result; observed $($results.Count)";continue}
        $result=Get-Content -LiteralPath $results[0].FullName -Raw|ConvertFrom-Json
        $checks=[ordered]@{passed=(Get-Round5Property $result 'passed') -eq $true;event_chain_verified=(Get-Round5Property $result 'event_chain_verified') -eq $true;event_audit_mac_verified=(Get-Round5Property $result 'event_audit_mac_verified') -eq $true;final_receiver_attestation_and_exact_bytes_verified=(Get-Round5Property $result 'final_receiver_attestation_and_exact_bytes_verified') -eq $true;unique_chunks_are_128=(Get-Round5Property $result 'independently_verified_unique_chunks') -eq 128;total_chunks_are_128=(Get-Round5Property $result 'total_chunks') -eq 128;logical_bytes_are_4_mib=(Get-Round5Property $result 'logical_bytes') -eq 4194304;chunk_bytes_are_32768=(Get-Round5Property $result 'chunk_bytes') -eq 32768;maximum_inflight_is_1=(Get-Round5Property $result 'maximum_inflight') -eq 1;sender_rate_is_original=(Get-Round5Property $result 'sender_rate_bytes_per_second') -eq 262144;sender_burst_is_original=(Get-Round5Property $result 'sender_burst_bytes') -eq 4096;browser_deadline_is_original=(Get-Round5Property $result 'final_browser_completion_deadline_seconds') -eq 65;owner_crash_restart_preserved_pause=(Get-Round5Property $result 'owner_crash_restart_preserved_pause') -eq $true;duplicate_owner_and_control_omission_rejected=(Get-Round5Property $result 'duplicate_owner_and_control_omission_rejected') -eq $true}
        $outputHashes=@();foreach($original in $payloadBefore){$path=Join-Path $results[0].DirectoryName ('destination/'+$original.path);$actual=if(Test-Path -LiteralPath $path){(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()}else{$null};$outputHashes += [ordered]@{file=$original.path;expected_sha256=$original.sha256;actual_sha256=$actual;matches=($null -ne $actual -and $actual -eq $original.sha256)}}
        $checks.destination_sha256_matches_original=($outputHashes.Count -eq 2 -and @($outputHashes|Where-Object{-not $_.matches}).Count -eq 0)
        $browserResultPath=Join-Path $results[0].DirectoryName 'browser/browser-result.json';$browserResult=$null
        if(Test-Path -LiteralPath $browserResultPath){try{$browserResult=Get-Content -LiteralPath $browserResultPath -Raw|ConvertFrom-Json}catch{}}
        $checks.browser_passed=(Get-Round5Property $browserResult 'passed') -eq $true
        $checks.browser_has_no_page_errors=($null -ne $browserResult -and @(Get-Round5Property $browserResult 'page_errors' @()).Count -eq 0)
        $checks.browser_deadline_is_65000=(Get-Round5Property $browserResult 'final_completion_deadline_ms') -eq 65000
        $a.evidence=[ordered]@{result=$results[0].FullName;browser_result=$browserResultPath;destination_hashes=$outputHashes;checks=$checks;blocked_before_transfer=Get-Round5Property $result 'blocked_before_transfer';scope='same-scale local process/browser; independent chunk signatures, final attestation and exact destination bytes'}
        $stageFile=Join-Path $results[0].DirectoryName 'browser/browser-stage-timings.json';$finalWait=$null
        if(Test-Path -LiteralPath $stageFile){try{$stage=Get-Content -LiteralPath $stageFile -Raw|ConvertFrom-Json;$finalWait=Get-Round5Property $stage 'final_completion_wait_ms' (Get-Round5Property $stage 'final_browser_completion_wait_ms');if($null -eq $finalWait){$completedStages=@(Get-Round5Property $stage 'stages' @()|Where-Object{(Get-Round5Property $_ 'label') -eq 'completed' -and (Get-Round5Property $_ 'reached') -eq $true});if($completedStages.Count -eq 1){$finalWait=Get-Round5Property $completedStages[0] 'wait_ms'}}}catch{}}
        $a.evidence.verified_owner_denial_check_count=if($checks.duplicate_owner_and_control_omission_rejected){2}else{$null};$a.evidence.denial_count_scope='Exactly one duplicate-owner and one missing-token launch independently inspected by the Go fixture; other denial counts are not inferred.'
        $a.performance=[ordered]@{fixture_elapsed_seconds=Get-Round5Property $result 'elapsed_seconds';final_browser_wait_ms=$finalWait;all_checks_passed=(@($checks.Values|Where-Object{-not $_}).Count -eq 0);stage_file=if(Test-Path -LiteralPath $stageFile){$stageFile}else{$null};missing_timing_reason=if($null -eq $finalWait){'Browser stage file or recognized final-wait field absent; not assumed zero'}else{$null}}
        if(@($checks.Values|Where-Object{-not $_}).Count -gt 0 -or $a.go_summary.skipped_case_count -gt 0){$a.status='failed';$a.reason='Browser independent output/security/workload checks incomplete or failed; retained all attempts'}
        Save-Round5Attempts
    }
    if($SkipFaultDrills){Skip-Round5Attempt $fault 'Fault drills explicitly skipped by caller'}
    elseif(-not $go -or $build.status -ne 'passed' -or -not (Test-Path -LiteralPath $faultScript)){Skip-Round5Attempt $fault 'Fault drills not executed: Go build or isolated round5 helper unavailable'}
    else{
        $faultOut=Join-Path $EvidenceDir 'fault-drills';$args=@('-NoLogo','-NoProfile','-File',$faultScript,'-EvidenceDir',$faultOut,'-SourceRoot',$SourceRoot,'-BinaryPath',$nativeBin)
        if($NatsServer){$args+=@('-NatsServer',$NatsServer)};if($BrowserFixtureRoot){$args+=@('-IdentityRoot',$BrowserFixtureRoot)};if($PayloadArchive){$args+=@('-PayloadArchive',$PayloadArchive)};if($ControlTokenFile){$args+=@('-ControlTokenFile',$ControlTokenFile)}
        $null=Invoke-Round5Native $fault $pwsh $args $CommandTimeoutSeconds
        $path=Join-Path $faultOut 'summary.json'
        if(Test-Path -LiteralPath $path){$faultSummary=Get-Content -LiteralPath $path -Raw|ConvertFrom-Json;$fault.evidence=[ordered]@{summary=$path;attempts=Get-Round5Property $faultSummary 'attempts' @()};$status=Get-Round5Property $faultSummary 'status';if($status -eq 'skipped'){Skip-Round5Attempt $fault ([string](Get-Round5Property $faultSummary 'reason' 'Fault prerequisites unavailable'))}elseif($status -ne 'passed'){$fault.status='failed';$fault.reason='Fault summary does not confirm all actual drills passed'}}else{$fault.status='failed';$fault.reason='No machine fault summary produced'}
    }
    foreach($a in $replayPlans){
        if($SkipBrowser){Skip-Round5Attempt $a 'Replay browser explicitly skipped by caller';continue}
        if(-not $go -or -not $node -or -not $PlaywrightPackage -or -not $BrowserCache -or -not (Test-Path -LiteralPath $PlaywrightPackage) -or -not (Test-Path -LiteralPath $BrowserCache)){Skip-Round5Attempt $a 'Replay browser prerequisites unavailable; check not executed';continue}
        $caseRows=@(Get-Round5Property $faultSummary 'attempts' @()|Where-Object{(Get-Round5Property $_ 'scenario') -eq $a.variant -and (Get-Round5Property $_ 'status') -eq 'passed'})
        if($caseRows.Count -ne 1){Skip-Round5Attempt $a "No unique passed fresh fault case for $($a.variant); saved-chain browser not executed";continue}
        $root=Get-Round5Property (Get-Round5Property $caseRows[0] 'result') 'artifact_root'
        $metadataPath=if($root){Join-Path $root 'replay-fixture.json'}else{$null}
        if(-not $metadataPath -or -not (Test-Path -LiteralPath $metadataPath)){Skip-Round5Attempt $a 'Fresh fault case lacks replay-fixture metadata; browser not executed';continue}
        $metadata=Get-Content -LiteralPath $metadataPath -Raw|ConvertFrom-Json
        $mapping=[ordered]@{StateDirectory='state_root';SecretFile='secret_file';ControlTokenFile='control_token_file';CoordinatorKeyring='coordinator_keyring';AgentKeyring='agent_keyring';ReceiverEvidenceKeyring='receiver_evidence_keyring'}
        $out=Join-Path $EvidenceDir $a.id;$replayArguments=@('-NoLogo','-NoProfile','-File',(Join-Path $SourceRoot 'scripts/test-console-replay-browser.ps1'),'-OutputRoot',$out,'-PlaywrightPackage',$PlaywrightPackage,'-BrowserCache',$BrowserCache);$missing=@()
        foreach($name in $mapping.Keys){$value=Get-Round5Property $metadata $mapping[$name];if(-not $value -or -not (Test-Path -LiteralPath $value)){$missing+=$mapping[$name]}else{$replayArguments+=@(('-'+$name),[string]$value)}}
        if($missing.Count){Skip-Round5Attempt $a ('Fresh replay metadata has missing prerequisites: '+($missing -join ', '));continue}
        $r=Invoke-Round5Native $a $pwsh $replayArguments 150
        $records=@(Get-ChildItem -LiteralPath $out -Recurse -File -Filter 'result.json' -ErrorAction SilentlyContinue)
        if($records.Count -ne 1){$a.status='failed';$a.reason="Replay browser did not produce a unique machine result ($($records.Count) observed)";continue}
        $record=Get-Content -LiteralPath $records[0].FullName -Raw|ConvertFrom-Json;$browserPath=Join-Path $records[0].DirectoryName 'browser/replay-browser-result.json';$browserRecord=$null
        if(Test-Path -LiteralPath $browserPath){$browserRecord=Get-Content -LiteralPath $browserPath -Raw|ConvertFrom-Json}
        $checks=@(Get-Round5Property $browserRecord 'checks' @());$expectedChecks=@('diagnosis-root-cause-unknown-with-authenticated-source-references','diagnosis-API-matches-full-audit-UI-counts','selected-event-diagnostic-signals-and-whole-function-timing-limits-rendered')
        $missingChecks=@($expectedChecks|Where-Object{$_ -notin $checks})
        $a.evidence=[ordered]@{metadata=$metadataPath;result=$records[0].FullName;browser_result=$browserPath;original_archive_unchanged=Get-Round5Property $record 'original_archive_unchanged';diagnosis_checks=$checks;missing_diagnosis_checks=$missingChecks;scope='Fresh saved authenticated fault chain; browser diagnosis API and DOM, no new transfer'}
        if((Get-Round5Property $record 'passed') -ne $true -or (Get-Round5Property $record 'original_archive_unchanged') -ne $true -or (Get-Round5Property $browserRecord 'passed') -ne $true -or $missingChecks.Count -gt 0){$a.status='failed';$a.reason='Replay browser/archive-preservation/diagnosis checks incomplete or failed'}
        Save-Round5Attempts
    }
    for($i=0;$i -lt $schemaPlans.Count;$i++){
        $a=$schemaPlans[$i];$input=$ExperimentResultsJson[$i]
        if(-not (Test-Path -LiteralPath $input -PathType Leaf)){Skip-Round5Attempt $a "Explicit experiment input unavailable: $input";continue}
        $dir=Join-Path $EvidenceDir $a.id;New-Item -ItemType Directory -Path $dir|Out-Null;$copy=Join-Path $dir 'results.json';$hash=(Get-FileHash -LiteralPath $input -Algorithm SHA256).Hash.ToLowerInvariant()
        [IO.File]::WriteAllText($copy,(Protect-Round5Text ([IO.File]::ReadAllText($input)) @($secretValues)),[Text.UTF8Encoding]::new($false))
        $null=Invoke-Round5Native $a $pwsh @('-NoLogo','-NoProfile','-File',(Join-Path $SourceRoot 'scripts/validate-experiment-schema.ps1'),'-ResultsJson',$copy)
        $a.evidence=[ordered]@{original=$input;original_sha256=$hash;fresh_evidence_copy=$copy;source_unchanged=((Get-FileHash -LiteralPath $input -Algorithm SHA256).Hash.ToLowerInvariant() -eq $hash)}
        if(-not $a.evidence.source_unchanged){$a.status='failed';$a.reason='Original schema input changed during read-only validation'}
    }
}catch{$fatal=Protect-Round5Text $_.Exception.Message @($secretValues);$limitations.Add("Runner exception: $fatal")}
finally{
    try{$sourceAfter=@(Get-Round5SourceInventory $SourceRoot);$sourceChanged=@(Compare-Round5Inventory $sourceBefore $sourceAfter);Write-Round5Json (Join-Path $EvidenceDir 'source-after.json') $sourceAfter}catch{$fatal=Protect-Round5Text $_.Exception.Message @($secretValues);$sourceChanged=@('source inventory unavailable')}
    if($binariesBefore.Count -gt 0){try{$after=@(Get-ChildItem -LiteralPath (Join-Path $EvidenceDir 'bin') -Recurse -File|ForEach-Object{[ordered]@{path=[IO.Path]::GetRelativePath($EvidenceDir,$_.FullName).Replace('\','/');bytes=$_.Length;sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}});$binaryChanges=@(Compare-Round5Inventory $binariesBefore $after);Write-Round5Json (Join-Path $EvidenceDir 'binary-after.json') $after}catch{$binaryChanges=@('binary inventory unavailable')}}
    if($baselineBefore.Count -gt 0){try{$after=@(Get-ChildItem -LiteralPath $BaselineBinaryDirectory -Recurse -File|ForEach-Object{[ordered]@{path=[IO.Path]::GetRelativePath($BaselineBinaryDirectory,$_.FullName).Replace('\','/');bytes=$_.Length;sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}});$baselineChanges=@(Compare-Round5Inventory $baselineBefore $after);Write-Round5Json (Join-Path $EvidenceDir 'baseline-binary-after.json') $after}catch{$baselineChanges=@('baseline binary inventory unavailable')}}
    if($payloadBefore.Count -gt 0){try{$after=@();foreach($original in $payloadBefore){$path=Join-Path $PayloadArchive ('source/'+$original.path);if(Test-Path -LiteralPath $path){$after += [ordered]@{path=$original.path;bytes=(Get-Item -LiteralPath $path).Length;sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()}}};$payloadChanges=@(Compare-Round5Inventory $payloadBefore $after);Write-Round5Json (Join-Path $EvidenceDir 'original-payload-after.json') $after}catch{$payloadChanges=@('payload inventory unavailable')}}
    try{$historical=Get-Round5HistoricalEvidence $AdditionalEvidenceRoots @($secretValues)}catch{$historical=[ordered]@{roots=$AdditionalEvidenceRoots;missing_roots=@();records=@();record_family_denominators=@();artifact_inventory=@();error=Protect-Round5Text $_.Exception.Message @($secretValues)};$limitations.Add('Historical evidence inventory could not complete; see machine error')}
    foreach($name in $envNames){[Environment]::SetEnvironmentVariable($name,$previous[$name],'Process')}
}
if($sourceChanged.Count -gt 0){$limitations.Add('Source changed during acceptance; results are not frozen-source acceptance. Changed paths are listed in JSON.')}
if($binaryChanges.Count -gt 0){$limitations.Add('Built binary contents changed during acceptance; binary changes are listed in JSON.')}
if($baselineChanges.Count -gt 0){$limitations.Add('Baseline binary contents changed during acceptance; comparison is invalid.')}
if($payloadChanges.Count -gt 0){$limitations.Add('Original payload archive contents changed during acceptance; same-payload comparison is invalid.')}
Save-Round5Attempts
$counts=[ordered]@{planned=$attempts.Count;executed=@($attempts|Where-Object{$_.executed}).Count;passed=@($attempts|Where-Object{$_.status -eq 'passed'}).Count;failed=@($attempts|Where-Object{$_.status -eq 'failed'}).Count;skipped=@($attempts|Where-Object{$_.status -eq 'skipped'}).Count;not_executed=@($attempts|Where-Object{$_.status -eq 'not_executed'}).Count}
# Reusing an explicitly selected fixture is a planned informational skip, not a
# missing acceptance check. Other skips make required acceptance incomplete.
$requiredSkipped=@($attempts|Where-Object{$_.status -in @('skipped','not_executed') -and $_.category -ne 'fixture'}).Count
$status=if($fatal -or $counts.failed -gt 0 -or $sourceChanged.Count -gt 0 -or $binaryChanges.Count -gt 0 -or $baselineChanges.Count -gt 0 -or $payloadChanges.Count -gt 0){'failed'}elseif($requiredSkipped -gt 0){'incomplete'}else{'passed'}
$report=[ordered]@{schema='round5-acceptance-v1';session_id=$session;started_utc=$started;completed_utc=[datetime]::UtcNow.ToString('o');status=$status;source_root=$SourceRoot;source_file_count=$sourceBefore.Count;source_stable=($sourceChanged.Count -eq 0 -and $sourceBefore.Count -gt 0);source_changed=$sourceChanged;binary_stable=($binaryChanges.Count -eq 0);binary_changed=$binaryChanges;baseline_binary_stable=if($baselineBefore.Count){$baselineChanges.Count -eq 0}else{$null};baseline_binary_changed=$baselineChanges;original_payload_stable=if($payloadBefore.Count){$payloadChanges.Count -eq 0}else{$null};original_payload_changed=$payloadChanges;fatal_error=$fatal;counts=$counts;attempts=@($attempts);performance=@(Get-Round5Performance @($attempts));fault_drills=$faultSummary;historical=$historical;limitations=@($limitations);artifact_inventory_scope='Public evidence only; private fixture credentials and payloads excluded';evidence_directory=$EvidenceDir}
Write-Round5Json (Join-Path $EvidenceDir 'acceptance-report.json') $report
[IO.File]::WriteAllText((Join-Path $EvidenceDir 'acceptance-report.md'),(Protect-Round5Text (ConvertTo-Round5Markdown $report) @($secretValues)),[Text.UTF8Encoding]::new($false))
$inventory=@(Get-ChildItem -LiteralPath $EvidenceDir -Recurse -File|Where-Object{$_.FullName -notmatch '[\\/]private[\\/]' -and $_.Extension -notin @('.key','.pem','.bin') -and $_.Name -ne 'artifact-inventory.json'}|ForEach-Object{[ordered]@{path=[IO.Path]::GetRelativePath($EvidenceDir,$_.FullName).Replace('\','/');bytes=$_.Length;sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}})
Write-Round5Json (Join-Path $EvidenceDir 'artifact-inventory.json') $inventory
Write-Host "Round5 acceptance: $status. Report: $(Join-Path $EvidenceDir 'acceptance-report.md')"
if($status -eq 'failed'){exit 1};if($status -eq 'incomplete'){exit 2};exit 0
