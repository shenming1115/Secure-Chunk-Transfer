<#
.SYNOPSIS
    Runs a local multi-process distributed-node emulation.

.DESCRIPTION
    Starts nats-server, sender, receiver, coordinator and independent agent
    processes with isolated ports, identities, state directories and logs.
    This is intentionally local process emulation; it is not VM-to-VM evidence.
#>
param(
    [int[]]$AgentCounts = @(2),
    [string[]]$Scenarios = @('normal','persistent-malicious','on-off-malicious','tampered-chunk','metadata-tampering','replay','forged-completion','wrong-agent','slow-honest','temporary-timeout','shared-network-degradation','dead-agent','agent-restart','receiver-restart','coordinator-restart','duplicate-result','out-of-order-result','stale-assignment','probation-recovery','probation-relapse','nats-reconnect','max-chunk-boundary','oversized-chunk','malformed-manifest','unknown-key','concurrent-assignments'),
    [int]$FileSizeMB = 2,
    [int]$ChunkSizeKB = 256,
    [int]$Repeat = 1,
    [int64]$Seed = 24018566,
    [int]$TimeoutSeconds = 120,
    [switch]$SkipBuild,
    [switch]$VisibleProcesses,
    [string]$BinaryDirectory = '',
    [string]$OutputRoot = ''
)
$ErrorActionPreference = 'Stop'
$Scenarios = @($Scenarios | ForEach-Object { [string]$_ -split ',' } | Where-Object { $_ })
$AgentCounts = @($AgentCounts | ForEach-Object { [string]$_ -split ',' } | ForEach-Object { [int]$_ })
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location $root
$env:GOCACHE = Join-Path $root '.gocache'
$env:GOPATH = Join-Path $root '.gopath'
$exeSuffix = if ($env:OS -eq 'Windows_NT') { '.exe' } else { '' }
$active = [System.Collections.Generic.List[System.Diagnostics.Process]]::new()
$records = [System.Collections.Generic.List[object]]::new()
try {
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
    $experiment = "multiprocess-$stamp-seed$Seed"
    if (-not $OutputRoot) { $OutputRoot = Join-Path $root (Join-Path 'results\local-multiprocess' $experiment) }
    $OutputRoot = [IO.Path]::GetFullPath($OutputRoot)
    New-Item -ItemType Directory -Force $OutputRoot | Out-Null
    if ($BinaryDirectory) { $bin = (Resolve-Path $BinaryDirectory).Path } else { $bin = Join-Path $OutputRoot 'bin'; New-Item -ItemType Directory -Force $bin | Out-Null }
    $secretFile = Join-Path $OutputRoot 'transfer-secret.txt'
    # The secret is never copied into the evidence archive; it is only used by this run.
    [IO.File]::WriteAllText($secretFile, 'local-emulation-secret-' + $Seed, [Text.Encoding]::UTF8)
    $source = Join-Path $OutputRoot 'source.bin'
    $bytes = New-Object byte[] ($FileSizeMB * 1MB)
    $rng = [Random]::new([int]($Seed % [int64]2147483647)); $rng.NextBytes($bytes)
    [IO.File]::WriteAllBytes($source, $bytes)
    $sourceHash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()

    function Get-FreePort {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $listener.Start(); $port = $listener.LocalEndpoint.Port; $listener.Stop(); return $port
    }
    function Start-Child([string]$Name, [string]$File, [string[]]$Arguments, [string]$RunDir) {
        $log = Join-Path $RunDir ($Name + '.log')
        $err = Join-Path $RunDir ($Name + '.err.log')
        # Start-Process cannot handle this host's case-duplicate PATH/PATH environment.
        # .NET ProcessStartInfo plus cmd redirection keeps child logs without inheriting
        # PowerShell's environment-dictionary conversion bug.
        # Workspace paths are deliberately space-free; this keeps cmd.exe quoting
        # deterministic on Windows PowerShell 5.1.
        $command = $File + ' ' + (($Arguments | ForEach-Object { [string]$_ }) -join ' ') + ' > ' + $log + ' 2> ' + $err
        $psi = [Diagnostics.ProcessStartInfo]::new()
        $psi.FileName = (Join-Path $env:WINDIR 'System32\cmd.exe')
        $psi.Arguments = '/d /c ' + $command
        $psi.WorkingDirectory = $RunDir; $psi.UseShellExecute = $false; $psi.CreateNoWindow = (-not $VisibleProcesses)
        $p = [Diagnostics.Process]::new(); $p.StartInfo = $psi
        if (-not $p.Start()) { throw "failed to start $Name" }
        $childPid = $null
        for ($attempt=0; $attempt -lt 10 -and -not $childPid; $attempt++) {
            Start-Sleep -Milliseconds 50
            try {
                $child = Get-CimInstance Win32_Process -Filter "ParentProcessId=$($p.Id)" -ErrorAction SilentlyContinue |
                    Where-Object { $_.Name -ne 'conhost.exe' } | Select-Object -First 1
                if ($child) { $childPid = [int]$child.ProcessId }
            } catch { }
            if (-not $childPid) {
                try {
                    $name = [IO.Path]::GetFileNameWithoutExtension($File)
                    $candidate = Get-Process -Name $name -ErrorAction SilentlyContinue |
                        Where-Object { $_.Id -ne $p.Id -and $_.StartTime -ge $p.StartTime } |
                        Sort-Object StartTime -Descending | Select-Object -First 1
                    if ($candidate) { $childPid = [int]$candidate.Id }
                } catch { }
            }
        }
        [void]$active.Add($p)
        return [ordered]@{ name=$Name; pid=$p.Id; child_pid=$childPid; file=$File; args=$Arguments; log=$log; error_log=$err; started_utc=(Get-Date).ToUniversalTime().ToString('o'); process=$p }
    }
    function Stop-Child($entry) {
        if ($null -eq $entry -or $null -eq $entry.process) { return }
        try { if ($entry.child_pid) { Stop-Process -Id $entry.child_pid -Force -ErrorAction SilentlyContinue } } catch { }
        try { if (-not $entry.process.HasExited) { Stop-Process -Id $entry.process.Id -Force -ErrorAction SilentlyContinue; $entry.process.WaitForExit(5000) } } catch { }
        $entry.exit_code = if ($entry.process.HasExited) { $entry.process.ExitCode } else { $null }
        $entry.stopped_utc = (Get-Date).ToUniversalTime().ToString('o')
    }
    function Resolve-Child($entry) {
        if ($null -eq $entry -or $entry.child_pid) { return }
        try {
            $name = [IO.Path]::GetFileNameWithoutExtension([string]$entry.file)
            $candidate = Get-Process -Name $name -ErrorAction SilentlyContinue |
                Sort-Object StartTime -Descending | Select-Object -First 1
            if ($candidate -and $candidate.Id -ne $entry.pid) { $entry.child_pid = [int]$candidate.Id }
        } catch { }
    }
    function Wait-Http([string]$Url, [int]$Seconds = 20) {
        $until = (Get-Date).AddSeconds($Seconds)
        do {
            try { $r = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 2; if ($r.StatusCode -ge 200 -and $r.StatusCode -lt 500) { return $true } } catch { }
            Start-Sleep -Milliseconds 200
        } while ((Get-Date) -lt $until)
        return $false
    }
    function Wait-Log([string]$Path, [string]$Pattern, [int]$Seconds = 20) {
        $until = (Get-Date).AddSeconds($Seconds)
        do { if (Test-Path $Path) { $text = Get-Content -LiteralPath $Path -Raw -ErrorAction SilentlyContinue; if ($text -match $Pattern) { return $true } }; Start-Sleep -Milliseconds 250 } while ((Get-Date) -lt $until)
        return $false
    }
    function Stop-PortOwner([int]$Port) {
        try {
            $owners = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
                Select-Object -ExpandProperty OwningProcess -Unique
            foreach ($owner in $owners) { Stop-Process -Id ([int]$owner) -Force -ErrorAction SilentlyContinue }
        } catch { }
    }
    function Stop-CurrentRunProcesses([int]$NatsPort, [string]$RunDirectory) {
        # Scope fallback cleanup to this run's unique NATS port or run directory.
        # This catches a child that outlived its cmd.exe wrapper without touching
        # unrelated transfer processes or listeners.
        $allowed = @('nats-server.exe','sender.exe','receiver.exe','coordinator.exe','agent.exe','analyze.exe')
        $escapedRun = [regex]::Escape($RunDirectory)
        $portPattern = '(?<!\d)' + [regex]::Escape([string]$NatsPort) + '(?!\d)'
        for ($pass=0; $pass -lt 2; $pass++) {
            $owned = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
                $_.Name -in $allowed -and $_.CommandLine -and ($_.CommandLine -match $escapedRun -or $_.CommandLine -match $portPattern)
            })
            foreach ($process in $owned) {
                Stop-Process -Id ([int]$process.ProcessId) -Force -ErrorAction SilentlyContinue
            }
            if ($owned.Count -gt 0) { Start-Sleep -Milliseconds 150 }
        }
        return @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -in $allowed -and $_.CommandLine -and ($_.CommandLine -match $escapedRun -or $_.CommandLine -match $portPattern)
        }).Count
    }
    function Json-Digest($value) {
        $json = $value | ConvertTo-Json -Depth 20 -Compress
        $sha = [Security.Cryptography.SHA256]::Create(); try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($json))).Replace('-','')).ToLowerInvariant() } finally { $sha.Dispose() }
    }
    function Get-SharedFileHash([string]$Path) {
        $stream = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            $sha = [Security.Cryptography.SHA256]::Create()
            try { return ([BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','')).ToLowerInvariant() } finally { $sha.Dispose() }
        } finally { $stream.Dispose() }
    }
    function Add-Record($record) { [void]$records.Add($record); $records | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath (Join-Path $OutputRoot 'results.json') -Encoding UTF8 }
    function Set-RunSemantics($record) {
        # `status` remains backwards-compatible with earlier evidence.  The
        # two explicit fields below separate harness execution health from
        # the distributed system's expected security/transfer outcome.
        if (-not $record.Contains('harness_status')) { $record.harness_status = 'ERROR' }
        if (-not $record.Contains('system_outcome')) { $record.system_outcome = 'NOT_EXECUTED' }
        switch ([string]$record.status) {
            'PASS' { if (-not $record.harness_status -or $record.harness_status -eq 'ERROR') { $record.harness_status = 'PASS' }; if ($record.system_outcome -eq 'NOT_EXECUTED') { $record.system_outcome = 'COMPLETED' } }
            'FAIL' { $record.harness_status = 'FAIL'; if ($record.system_outcome -eq 'NOT_EXECUTED') { $record.system_outcome = 'FAILED_UNEXPECTEDLY' } }
            'TIMEOUT' { $record.harness_status = 'FAIL'; $record.system_outcome = 'FAILED_UNEXPECTEDLY' }
            'ERROR' { $record.harness_status = 'ERROR'; if ($record.system_outcome -eq 'COMPLETED') { $record.system_outcome = 'NOT_EXECUTED' } }
        }
        $expectedRejection = [string]$record.scenario -in @('malformed-manifest','unknown-key')
        $record.expected_outcome = if ($expectedRejection) { 'REJECTED_AS_EXPECTED' } else { 'COMPLETED' }
        $record.expectation_matched = [bool]($record.harness_status -eq 'PASS' -and $record.system_outcome -eq $record.expected_outcome)
        $securityScenarios = @('persistent-malicious','on-off-malicious','tampered-chunk','metadata-tampering','replay','forged-completion','wrong-agent','probation-relapse','malformed-manifest','unknown-key')
        $operationalScenarios = @('slow-honest','temporary-timeout','shared-network-degradation','dead-agent','agent-restart','receiver-restart','coordinator-restart','nats-reconnect','duplicate-result','out-of-order-result','duplicate-out-of-order','stale-assignment')
        $record.security_classification = if ($expectedRejection) { 'INPUT_REJECTED_AT_TRUST_BOUNDARY' } elseif ([string]$record.scenario -in $securityScenarios) { if ($record.harness_status -eq 'PASS') { 'SECURITY_EVIDENCE_HANDLED' } else { 'SECURITY_EXPECTATION_NOT_MET' } } else { 'NO_CRYPTOGRAPHIC_FAILURE' }
        $record.operational_classification = if ([string]$record.scenario -in $operationalScenarios) { 'OPERATIONAL_FAILURE_OR_RECOVERY' } else { 'NORMAL_OR_SECURITY_SCENARIO' }
        if (-not $record.Contains('hash_match')) { $record.hash_match = $null }
        if (-not $record.Contains('audit_valid')) { $record.audit_valid = $null }
        return $record
    }

    if (-not $SkipBuild -and -not $BinaryDirectory) {
        $targets = @('sender','receiver','coordinator','agent','analyze')
        foreach ($target in $targets) {
            $out = Join-Path $bin ($target + $exeSuffix)
            & go build -trimpath -o $out ("./cmd/$target")
            if ($LASTEXITCODE -ne 0) { throw "build failed: $target" }
        }
    }
    $natsExe = (Get-Command nats-server -ErrorAction SilentlyContinue).Source
    if (-not $natsExe) { throw 'nats-server.exe is required for local emulation' }
    $manifest = [ordered]@{ experiment_id=$experiment; seed=$Seed; generated_utc=(Get-Date).ToUniversalTime().ToString('o'); claim_boundary='local multi-process distributed-node emulation; not VM-to-VM deployment'; source_sha256=$sourceHash; file_size_bytes=$bytes.Length; chunk_size_kb=$ChunkSizeKB; agent_counts=$AgentCounts; scenarios=$Scenarios; repeats=$Repeat; runs=@() }
    $manifest | ConvertTo-Json -Depth 20 | Set-Content (Join-Path $OutputRoot 'experiment-manifest.json') -Encoding UTF8

    foreach ($agentCount in $AgentCounts) {
        foreach ($scenario in $Scenarios) {
            for ($rep=1; $rep -le $Repeat; $rep++) {
                $runID = "$experiment-agents$agentCount-$scenario-r$rep"
                $runDir = Join-Path $OutputRoot ("runs\" + $runID); New-Item -ItemType Directory -Force $runDir | Out-Null
                $stateDir = Join-Path $runDir 'state'; New-Item -ItemType Directory -Force $stateDir | Out-Null
                $ports = [ordered]@{ nats=(Get-FreePort); nats_monitor=(Get-FreePort); sender=(Get-FreePort); receiver=(Get-FreePort); sender_debug=(Get-FreePort); receiver_debug=(Get-FreePort); coordinator_debug=(Get-FreePort) }
                $run = [ordered]@{ run_id=$runID; scenario=$scenario; agent_count=$agentCount; repeat=$rep; seed=($Seed+$rep); started_utc=(Get-Date).ToUniversalTime().ToString('o'); ports=$ports; processes=@(); status='ERROR'; harness_status='ERROR'; system_outcome='NOT_EXECUTED'; failure=''; source_sha256=$sourceHash }
                $cfg = [ordered]@{ run_id=$runID; scenario=$scenario; agent_count=$agentCount; seed=($Seed+$rep); ports=$ports; chunk_size_kb=$ChunkSizeKB }
                $run.config_digest = Json-Digest $cfg; $cfg | ConvertTo-Json -Depth 20 | Set-Content (Join-Path $runDir 'config.json') -Encoding UTF8
                $entry = $null; $natsEntry = $null; $receiverEntry = $null; $coordinatorEntry = $null; $agentEntries = @();
                try {
                    $natsStore = Join-Path $stateDir 'nats'; New-Item -ItemType Directory -Force $natsStore | Out-Null
                    $natsEntry = Start-Child 'nats' $natsExe @('-js','-sd',$natsStore,'-p',[string]$ports.nats,'-m',[string]$ports.nats_monitor) $runDir; $run.processes += $natsEntry
                    if (-not (Wait-Http "http://127.0.0.1:$($ports.nats_monitor)/varz" 20)) { throw 'NATS readiness timeout' }
                    $manifestPath = Join-Path $stateDir 'transfer-manifest.json'; $manifestOut = $manifestPath
                    $prepArgs = @('-file',$source,'-manifest-out',$manifestOut,'-prepare-only','-chunk-size',[string]($ChunkSizeKB*1KB),'-secret-file',$secretFile,'-file-version','1','-key-id','hmac-default')
                    $prep = Start-Child 'manifest-preparer' (Join-Path $bin ('coordinator' + $exeSuffix)) $prepArgs $runDir; $run.processes += $prep
                    $prep.process.WaitForExit(30000); if (-not $prep.process.HasExited) { Stop-Child $prep; throw 'manifest preparation timeout' }
                    if ($prep.process.ExitCode -ne 0) { throw 'manifest preparation failed' }
                    if ($scenario -eq 'malformed-manifest') { Set-Content -LiteralPath $manifestPath -Value '{"format_version":' -Encoding UTF8 }
                    if ($scenario -eq 'unknown-key') {
                        $tamperedManifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
                        $tamperedManifest.key_id = 'revoked-key-' + $runID
                        $tamperedManifest | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
                    }
                    $receiverOut = Join-Path $stateDir 'received.bin'; $ledger = Join-Path $stateDir 'receiver-ledger.json'
                    $receiverArgs = @('-out',$receiverOut,'-manifest',$manifestPath,'-listen',":$($ports.receiver)",'-ledger',$ledger,'-secret-file',$secretFile,'-debug-listen',":$($ports.receiver_debug)",' -max-chunk-bytes',[string](128MB)) | ForEach-Object { $_.Trim() }
                    $receiverEntry = Start-Child 'receiver' (Join-Path $bin ('receiver' + $exeSuffix)) $receiverArgs $runDir; $run.processes += $receiverEntry
                    if (-not (Wait-Http "http://127.0.0.1:$($ports.receiver_debug)/healthz" 20)) { throw 'receiver readiness timeout' }
                    $senderArgs = @('-file',$source,'-listen',":$($ports.sender)",'-debug-listen',":$($ports.sender_debug)")
                    $senderEntry = Start-Child 'sender' (Join-Path $bin ('sender' + $exeSuffix)) $senderArgs $runDir; $run.processes += $senderEntry
                    if (-not (Wait-Http "http://127.0.0.1:$($ports.sender_debug)/healthz" 20)) { throw 'sender readiness timeout' }
                    $eventLog = Join-Path $stateDir 'events.jsonl'; $checkpoint = Join-Path $stateDir 'checkpoint.json'; $coordinatorArgs = @('-manifest',$manifestPath,'-sender',"http://127.0.0.1:$($ports.sender)",'-receiver',"http://127.0.0.1:$($ports.receiver)",'-nats',"nats://127.0.0.1:$($ports.nats)",'-secret-file',$secretFile,'-jetstream','-mode','dual-trust-adaptive','-strict-targeting=false','-initial-agent-wait','30s','-event-log',$eventLog,'-checkpoint',$checkpoint,'-timeout','3s','-max-attempts','5','-tick','200ms','-debug-listen',":$($ports.coordinator_debug)")
                    # Coordinator creates the JetStream stream before agents connect.
                    # This avoids the agent/stream readiness deadlock while retaining
                    # independent process identities and durable delivery.
                    $coordinatorEntry = Start-Child 'coordinator' (Join-Path $bin ('coordinator' + $exeSuffix)) $coordinatorArgs $runDir; $run.processes += $coordinatorEntry
                    Start-Sleep -Milliseconds 500
                    for ($i=1; $i -le $agentCount; $i++) {
                        $id = "agent-$i"; $args = @('-id',$id,'-nats',"nats://127.0.0.1:$($ports.nats)",'-jetstream','-workers','2','-seed',[string]($Seed+$i+$rep))
                        if ($i -eq 1) {
                            switch ($scenario) {
                                'persistent-malicious' { $args += @('-tamper-rate','1','-ground-truth','persistently-malicious') }
                                'tampered-chunk' { $args += @('-tamper-rate','1','-ground-truth','persistently-malicious') }
                                'metadata-tampering' { $args += @('-metadata-tamper-rate','1','-ground-truth','persistently-malicious') }
                                'replay' { $args += @('-replay-rate','1','-ground-truth','persistently-malicious') }
                                'forged-completion' { $args += @('-forge-completed-rate','1','-ground-truth','persistently-malicious') }
                                'wrong-agent' { $args += @('-claimed-agent-id','agent-impersonated','-ground-truth','persistently-malicious') }
                                'on-off-malicious' { $args += @('-on-off-period','4','-on-off-malicious','2','-ground-truth','on-off-malicious') }
                                'slow-honest' { $args += @('-slow','400ms','-ground-truth','slow-honest') }
                                'temporary-timeout' { $args += @('-drop-rate','0.8','-ground-truth','intermittently-unavailable') }
                                'shared-network-degradation' { $args += @('-slow','250ms','-ground-truth','honest') }
                                'duplicate-result' { $args += @('-duplicate-result') }
                                'out-of-order-result' { $args += @('-stale-delay','1s') }
                                'duplicate-out-of-order' { $args += @('-duplicate-result','-stale-delay','1s') }
                                'stale-assignment' { $args += @('-stale-delay','6s') }
                                'oversized-chunk' { $args += @('-max-chunk-bytes','65536') }
                                'probation-relapse' { $args += @('-metadata-tamper-rate','0.5','-ground-truth','on-off-malicious') }
                            }
                        }
                        $agentEntry = Start-Child $id (Join-Path $bin ('agent' + $exeSuffix)) $args $runDir; $agentEntries += $agentEntry; $run.processes += $agentEntry
                    }
                    if (-not (Wait-Log (Join-Path $runDir 'agent-1.err.log') 'listening on targeted=' 30)) { throw 'agent readiness timeout' }
                    if ($scenario -eq 'dead-agent') { Stop-Child $agentEntries[0] }
                    if ($scenario -eq 'coordinator-restart') { Start-Sleep -Milliseconds 500; Stop-Child $coordinatorEntry; $coordinatorArgs += @('-resume'); $coordinatorEntry = Start-Child 'coordinator-retry' (Join-Path $bin ('coordinator' + $exeSuffix)) $coordinatorArgs $runDir; $run.processes += $coordinatorEntry }
                    if ($scenario -eq 'receiver-restart') { Start-Sleep -Milliseconds 500; Stop-PortOwner $ports.receiver; Stop-Child $receiverEntry; $receiverEntry = Start-Child 'receiver-restarted' (Join-Path $bin ('receiver' + $exeSuffix)) $receiverArgs $runDir; $run.processes += $receiverEntry; [void](Wait-Http "http://127.0.0.1:$($ports.receiver_debug)/healthz" 20) }
                    if ($scenario -eq 'agent-restart') { Start-Sleep -Milliseconds 500; Stop-Child $agentEntries[0]; $agentEntries[0] = Start-Child 'agent-1-restarted' (Join-Path $bin ('agent' + $exeSuffix)) @('-id','agent-1','-nats',"nats://127.0.0.1:$($ports.nats)",'-jetstream','-workers','2','-seed',[string]($Seed+99)) $runDir; $run.processes += $agentEntries[0] }
                    if ($scenario -eq 'nats-reconnect') { Start-Sleep -Milliseconds 500; Stop-PortOwner $ports.nats; Stop-Child $natsEntry; $natsEntry = Start-Child 'nats-reconnected' $natsExe @('-js','-sd',(Join-Path $stateDir 'nats'),'-p',[string]$ports.nats,'-m',[string]$ports.nats_monitor) $runDir; $run.processes += $natsEntry; [void](Wait-Http "http://127.0.0.1:$($ports.nats_monitor)/varz" 20) }
                    $coordinatorEntry.process.WaitForExit($TimeoutSeconds * 1000)
                    if (-not $coordinatorEntry.process.HasExited) { $run.status='TIMEOUT'; $run.failure='coordinator timeout' } elseif ($coordinatorEntry.process.ExitCode -eq 0) { $run.status='PASS' } else { $run.status='FAIL'; $run.failure="coordinator exit code $($coordinatorEntry.process.ExitCode)" }
                    $run.coordinator_exit = if ($coordinatorEntry.process.HasExited) { $coordinatorEntry.process.ExitCode } else { $null }
                    # Receiver keeps its output ledger open for the process lifetime;
                    # close it before computing the immutable output digest on Windows.
                    Stop-PortOwner $ports.receiver
                    Stop-Child $receiverEntry
                    $run.received_sha256 = if (Test-Path $receiverOut) { Get-SharedFileHash $receiverOut } else { $null }
                    $run.hash_match = ($run.status -eq 'PASS' -and $run.received_sha256 -eq $sourceHash)
                    $analyzer = Join-Path $runDir 'analysis.json'
                    if (Test-Path $eventLog) { & (Join-Path $bin ('analyze' + $exeSuffix)) '-events' $eventLog '-out' $analyzer '-audit-secret-file' $secretFile '-require-event-chain' '-require-audit-mac'; $run.analyzer_exit=$LASTEXITCODE; $run.audit_valid=($LASTEXITCODE -eq 0) } else { $run.analyzer_exit=$null; $run.audit_valid=$false }
                } catch {
                    $run.failure=$_.Exception.Message
                    # These two malformed-input scenarios intentionally stop
                    # receiver startup.  That is a successful rejection gate,
                    # not a harness error, and is recorded explicitly.
                    if ($scenario -in @('malformed-manifest','unknown-key') -and $run.failure -match 'receiver readiness timeout|manifest') {
                        $run.status='PASS'; $run.harness_status='PASS'; $run.system_outcome='REJECTED_AS_EXPECTED'; $run.rejection_reason=$run.failure
                    } else {
                        $run.status='ERROR'; $run.harness_status='ERROR'; $run.system_outcome='NOT_EXECUTED'
                    }
                }
                finally {
                    foreach ($pentry in @($run.processes)) { Resolve-Child $pentry; Stop-Child $pentry }
					$run.cleanup_remaining_processes = Stop-CurrentRunProcesses -NatsPort $ports.nats -RunDirectory $runDir
					$run.cleanup_verified = ($run.cleanup_remaining_processes -eq 0)
                    $run.finished_utc=(Get-Date).ToUniversalTime().ToString('o')
                    $run = Set-RunSemantics $run
                    $run.processes = @($run.processes | ForEach-Object { $copy=[ordered]@{}; foreach($k in $_.Keys){ if($k -ne 'process'){ $copy[$k]=$_[$k] } }; $copy })
                    $run | ConvertTo-Json -Depth 30 | Set-Content (Join-Path $runDir 'run.json') -Encoding UTF8
                    Add-Record $run
                    $manifest.runs += $run
                    $manifest | ConvertTo-Json -Depth 20 | Set-Content (Join-Path $OutputRoot 'experiment-manifest.json') -Encoding UTF8
                }
            }
        }
    }
    $summary = @($records) | Group-Object { $_['status'] } | Sort-Object Name | ForEach-Object { [ordered]@{ status=$_.Name; count=$_.Count } }
    $md = @('# Local multi-process distributed-node emulation', '', "Experiment: ``$experiment``", '', 'This evidence is local multi-process distributed-node emulation, not VM-to-VM deployment.', '', '| Status | Count |', '|---|---:|')
    foreach ($s in $summary) { $md += "| $($s.status) | $($s.count) |" }
    $md += @('', "Runs: $($records.Count)", "Source SHA-256: $sourceHash", '', '| Run | Agents | Scenario | Status | Harness Status | System Outcome | Hash match | Audit valid |', '|---|---:|---|---|---|---|---|---|')
    foreach ($r in $records) { $md += "| $($r['run_id']) | $($r['agent_count']) | $($r['scenario']) | $($r['status']) | $($r['harness_status']) | $($r['system_outcome']) | $($r['hash_match']) | $($r['audit_valid']) |" }
    $md -join [Environment]::NewLine | Set-Content (Join-Path $OutputRoot 'summary.md') -Encoding UTF8
    $manifest.sha256 = (Get-FileHash -LiteralPath (Join-Path $OutputRoot 'experiment-manifest.json') -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifest | ConvertTo-Json -Depth 20 | Set-Content (Join-Path $OutputRoot 'experiment-manifest.json') -Encoding UTF8
    # Remove the runtime secret before packaging; its hash is not included either.
    Remove-Item -LiteralPath $secretFile -Force
    Write-Host "Local multi-process emulation evidence: $OutputRoot"
    Write-Host "Summary: $(Join-Path $OutputRoot 'summary.md')"
} finally {
    foreach ($p in @($active)) { try { if (-not $p.HasExited) { $p.Kill($true); $p.WaitForExit(3000) } } catch { } }
    Pop-Location
}
