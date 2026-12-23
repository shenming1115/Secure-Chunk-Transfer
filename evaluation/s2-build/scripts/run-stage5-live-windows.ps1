param(
    [switch]$ProvenanceLive,
    [string]$ProvenancePath = 'v3-encrypted-merkle-root',
    [string]$ProvenanceScenario = 'clean',
    [string]$ProvenancePolicy = 'dual-trust-provenance-v2',
    [string]$ProvenanceRunID = '',
    [string]$Config = "",

    [ValidateSet("normal", "persistent-malicious", "on-off-malicious", "tampered-chunk", "modified-metadata", "stale-chunk", "receipt-replay", "forged-completion", "agent-impersonation", "slow-honest", "temporary-timeout", "shared-network-degradation", "temporary-timeout-recovery", "shared-network-malicious-control", "delayed-result", "mixed-fault", "slow-malicious", "domain-loss", "coordinator-restart", "tamper", "drop", "forge", "slow", "stale", "replay", "all")]
    [string]$Scenario = "normal",

    [switch]$Matrix,

    [switch]$FullMatrix,

    [string]$Scenarios = "",

    [ValidateSet("dual-trust-adaptive", "dual-trust-adaptive-repeat3", "verification-driven-fixed", "verification-driven", "performance-only", "verification-only", "proposal-all", "adaptive-targeted", "baseline-shared", "both")]
    [string]$Mode = "dual-trust-adaptive",

    [int]$Repeat = 1,
    [int]$RunIndexStart = 1,

    [int]$FileSizeMB = 4,

    [int]$ChunkSizeKB = 256,

    [string]$FileSizesMB = "",

    [string]$ChunkSizesKB = "",

    [int]$AgentCount = 2,

    [string]$AgentCounts = "",

    [switch]$JetStream,

    [string]$SchedulerConfig = "",

    [switch]$LargeSmoke,

    [string]$ProjectRoot = ".",

    [string]$NatsUrl = "nats://127.0.0.1:4222",

    [string]$ReceiverListen = ":9001",

    [string]$ReceiverUrl = "http://localhost:9001",

    [string]$Secret = "dev-secret",

    [switch]$SkipBuild,

    [switch]$Rebuild,

    [switch]$DeterministicFaultTrigger,

    [int64]$Seed = 20260809,

    [string]$ExperimentID = "",

    [int]$TimeoutSeconds = 60,
    [int]$LeaseMilliseconds = 0,

    [int]$RetryLimit = 8,

    [int]$TickMilliseconds = 250,

    [int]$AgentWorkers = 2,
    [ValidateSet("replicated", "erasure-coded")][string]$StorageProfile = "replicated",

    [ValidateSet("full-list", "merkle-root")][string]$VerificationMode = "full-list",

    [int]$ErasureDataShards = 4,

    [int]$ErasureParityShards = 2,
    [string]$AgentInventory = "",

    [string]$AgentInventorySecretFile = "",
    [int64]$InputContentSeed = 0
)

$ErrorActionPreference = "Stop"
if ($ProvenanceLive) {
    & (Join-Path $PSScriptRoot 'run-provenance-live-cell.ps1') -ProtocolPath $ProvenancePath -Scenario $ProvenanceScenario -Policy $ProvenancePolicy -Seed $Seed -SkipBuild:$SkipBuild -RunID $ProvenanceRunID
    return
}
. (Join-Path $PSScriptRoot 'fault-schedule.ps1')

# Some managed Windows shells expose both `Path` and `PATH`. .NET treats the
# process environment as case-insensitive and Start-Process then fails while
# materialising the child environment. Normalize it before launching NATS and
# the transfer binaries so live experiments are reproducible in those shells.
$processPath = $env:Path
if ($processPath) {
    [Environment]::SetEnvironmentVariable("PATH", $null, "Process")
    [Environment]::SetEnvironmentVariable("Path", $processPath, "Process")
}

function Resolve-ProjectRoot {
    param([string]$Root)
    return (Resolve-Path $Root).Path
}

function Set-FromConfigIfMissing {
    param(
        [hashtable]$BoundParameters,
        [object]$ConfigObject,
        [string]$ConfigName,
        [string]$ParameterName,
        [scriptblock]$Setter
    )

    if ($BoundParameters.ContainsKey($ParameterName)) {
        return
    }
    if ($null -eq $ConfigObject.PSObject.Properties[$ConfigName]) {
        return
    }
    $value = $ConfigObject.$ConfigName
    if ($null -ne $value -and "$value" -ne "") {
        & $Setter $value
    }
}

function Import-DeploymentConfig {
    param(
        [string]$Path,
        [hashtable]$BoundParameters
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return
    }
    $resolved = Resolve-Path $Path
    $configObject = Get-Content $resolved.Path -Raw | ConvertFrom-Json

    Set-FromConfigIfMissing -BoundParameters $BoundParameters -ConfigObject $configObject -ConfigName "nats_url" -ParameterName "NatsUrl" -Setter { param($v) $script:NatsUrl = [string]$v }
    Set-FromConfigIfMissing -BoundParameters $BoundParameters -ConfigObject $configObject -ConfigName "receiver_listen" -ParameterName "ReceiverListen" -Setter { param($v) $script:ReceiverListen = [string]$v }
    Set-FromConfigIfMissing -BoundParameters $BoundParameters -ConfigObject $configObject -ConfigName "receiver_url" -ParameterName "ReceiverUrl" -Setter { param($v) $script:ReceiverUrl = [string]$v }
    Set-FromConfigIfMissing -BoundParameters $BoundParameters -ConfigObject $configObject -ConfigName "secret" -ParameterName "Secret" -Setter { param($v) $script:Secret = [string]$v }
    Set-FromConfigIfMissing -BoundParameters $BoundParameters -ConfigObject $configObject -ConfigName "scenario" -ParameterName "Scenario" -Setter { param($v) $script:Scenario = [string]$v }
    Set-FromConfigIfMissing -BoundParameters $BoundParameters -ConfigObject $configObject -ConfigName "mode" -ParameterName "Mode" -Setter { param($v) $script:Mode = [string]$v }
    Set-FromConfigIfMissing -BoundParameters $BoundParameters -ConfigObject $configObject -ConfigName "file_size_mb" -ParameterName "FileSizeMB" -Setter { param($v) $script:FileSizeMB = [int]$v }
    Set-FromConfigIfMissing -BoundParameters $BoundParameters -ConfigObject $configObject -ConfigName "chunk_size_kb" -ParameterName "ChunkSizeKB" -Setter { param($v) $script:ChunkSizeKB = [int]$v }
    Set-FromConfigIfMissing -BoundParameters $BoundParameters -ConfigObject $configObject -ConfigName "timeout_seconds" -ParameterName "TimeoutSeconds" -Setter { param($v) $script:TimeoutSeconds = [int]$v }
    Set-FromConfigIfMissing -BoundParameters $BoundParameters -ConfigObject $configObject -ConfigName "agent_count" -ParameterName "AgentCount" -Setter { param($v) $script:AgentCount = [int]$v }
    Set-FromConfigIfMissing -BoundParameters $BoundParameters -ConfigObject $configObject -ConfigName "jetstream" -ParameterName "JetStream" -Setter { param($v) $script:JetStream = [bool]$v }
    Set-FromConfigIfMissing -BoundParameters $BoundParameters -ConfigObject $configObject -ConfigName "scheduler_config" -ParameterName "SchedulerConfig" -Setter { param($v) $script:SchedulerConfig = [string]$v }
}

function Ensure-Binaries {
    param([string]$Root)

    $required = @(
        "dist\windows\sender.exe",
        "dist\windows\receiver.exe",
        "dist\windows\agent.exe",
        "dist\windows\coordinator.exe",
        "dist\windows\analyze.exe"
    )

    $missing = @()
    foreach ($rel in $required) {
        $path = Join-Path $Root $rel
        if (-not (Test-Path $path)) {
            $missing += $rel
        }
    }

    $newestSource = Get-ChildItem -Path (Join-Path $Root "cmd"), (Join-Path $Root "internal") -Recurse -Filter *.go | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    $oldestBinary = $required | ForEach-Object { Get-Item (Join-Path $Root $_) -ErrorAction SilentlyContinue } | Sort-Object LastWriteTime | Select-Object -First 1
    $stale = $Rebuild -or ($null -ne $newestSource -and ($null -eq $oldestBinary -or $newestSource.LastWriteTime -gt $oldestBinary.LastWriteTime))

    if ($missing.Count -eq 0 -and -not $stale) {
        return
    }

    if ($SkipBuild) {
        throw "Binaries are missing or stale. Run .\scripts\build-windows.ps1 or omit -SkipBuild."
    }

    Write-Host "Missing or stale binaries found. Building Windows binaries..."
    powershell -ExecutionPolicy Bypass -File (Join-Path $Root "scripts\build-windows.ps1")
    if ($LASTEXITCODE -ne 0) {
        throw "build-windows.ps1 failed"
    }
}

function Ensure-NatsServer {
    if (-not (Get-Command nats-server -ErrorAction SilentlyContinue)) {
        throw "nats-server is not available on PATH. Please install NATS Server or add it to PATH before running live tests."
    }
}

function Start-LoggedProcess {
    param(
        [string]$Name,
        [string]$FilePath,
        [string[]]$Arguments,
        [string]$LogDir
    )

    $outLog = Join-Path $LogDir "$Name.log"
    $errLog = Join-Path $LogDir "$Name.err.log"
    $argLine = ($Arguments | ForEach-Object {
        if ($_ -match "\s") { '"' + $_ + '"' } else { $_ }
    }) -join " "

    Add-Content -Path $outLog -Value "COMMAND: $FilePath $argLine"
    return Start-Process -FilePath $FilePath -ArgumentList $Arguments -WorkingDirectory $LogDir -WindowStyle Hidden -RedirectStandardOutput $outLog -RedirectStandardError $errLog -PassThru
}

function Invoke-LoggedCommand {
    param(
        [string]$Name,
        [string]$FilePath,
        [string[]]$Arguments,
        [string]$LogDir
    )

    $outLog = Join-Path $LogDir "$Name.log"
    $errLog = Join-Path $LogDir "$Name.err.log"
    $argLine = ($Arguments | ForEach-Object {
        if ($_ -match "\s") { '"' + $_ + '"' } else { $_ }
    }) -join " "
    Add-Content -Path $outLog -Value "COMMAND: $FilePath $argLine"
    $proc = Start-Process -FilePath $FilePath -ArgumentList $Arguments -WorkingDirectory $LogDir -WindowStyle Hidden -RedirectStandardOutput $outLog -RedirectStandardError $errLog -Wait -PassThru
    if ($proc.ExitCode -ne 0) {
        throw "$Name failed with exit code $($proc.ExitCode)"
    }
}

function Stop-TrackedProcesses {
    param([System.Collections.ArrayList]$Processes)

    foreach ($proc in @($Processes)) {
        try {
            if ($null -ne $proc -and -not $proc.HasExited) {
                Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
                [void]$proc.WaitForExit(3000)
                $proc.Refresh()
            }
        }
        catch {
            Write-Warning "Failed to stop process $($proc.Id): $_"
        }
    }
}

function Get-RelativePath {
    param(
        [string]$Root,
        [string]$Path
    )

    $rootFull = [System.IO.Path]::GetFullPath($Root).TrimEnd("\", "/")
    $pathFull = [System.IO.Path]::GetFullPath($Path)
    if ($pathFull.StartsWith($rootFull, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $pathFull.Substring($rootFull.Length).TrimStart("\", "/")
    }
    return $Path
}

function Test-LogContains {
    param([string[]]$Paths, [string]$Pattern)
    foreach ($path in $Paths) {
        if ((Test-Path $path) -and (Select-String -Path $path -Pattern $Pattern -Quiet)) {
            return $true
        }
    }
    return $false
}

function Count-LogMatches {
    param([string[]]$Paths, [string]$Pattern)

    $count = 0
    foreach ($path in $Paths) {
        if (Test-Path $path) {
            $matches = Select-String -Path $path -Pattern $Pattern -AllMatches
            foreach ($match in @($matches)) {
                $count += $match.Matches.Count
            }
        }
    }
    return $count
}

function Get-CoordinatorSummary {
    param([string[]]$Paths)

    foreach ($path in $Paths) {
        if (-not (Test-Path $path)) {
            continue
        }
        $matches = Select-String -Path $path -Pattern "summary total=(\d+) completed=(\d+) rejected=(\d+) failed=(\d+) stale=(\d+) timeouts=(\d+) unattributed_timeouts=(\d+) requeues=(\d+) max_attempt_failures=(\d+)" -AllMatches
        if ($matches) {
            $last = $matches[-1].Matches[0]
            return @{
                Seen = $true
                Total = [int]$last.Groups[1].Value
                Completed = [int]$last.Groups[2].Value
                Rejected = [int]$last.Groups[3].Value
                Failed = [int]$last.Groups[4].Value
                Stale = [int]$last.Groups[5].Value
                Timeouts = [int]$last.Groups[6].Value
                UnattributedTimeouts = [int]$last.Groups[7].Value
                Requeues = [int]$last.Groups[8].Value
                MaxAttemptFailures = [int]$last.Groups[9].Value
            }
        }

        $legacyMatches = Select-String -Path $path -Pattern "summary total=(\d+) completed=(\d+) rejected=(\d+) failed=(\d+) stale=(\d+) timeouts=(\d+).*requeues=(\d+)" -AllMatches
        if ($legacyMatches) {
            $last = $legacyMatches[-1].Matches[0]
            return @{
                Seen = $true
                Total = [int]$last.Groups[1].Value
                Completed = [int]$last.Groups[2].Value
                Rejected = [int]$last.Groups[3].Value
                Failed = [int]$last.Groups[4].Value
                Stale = [int]$last.Groups[5].Value
                Timeouts = [int]$last.Groups[6].Value
                UnattributedTimeouts = 0
                Requeues = [int]$last.Groups[7].Value
                MaxAttemptFailures = 0
            }
        }
    }

    return @{ Seen = $false }
}

function Get-AgentSummaries {
    param([string[]]$Paths)

    $summaries = @()
    foreach ($path in $Paths) {
        if (-not (Test-Path $path)) {
            continue
        }

        $matches = Select-String -Path $path -Pattern "agent summary agent=(\S+) assigned=(\d+) completed=(\d+) rejected=(\d+) failed=(\d+) timeout=(\d+) stale=(\d+) avg_duration_ms=(\d+) penalty=(\d+) suspicious=(\w+) quarantined=(\w+)" -AllMatches
        foreach ($match in @($matches)) {
            foreach ($m in @($match.Matches)) {
                $summaries += [pscustomobject]@{
                    agent = $m.Groups[1].Value
                    assigned = [int]$m.Groups[2].Value
                    completed = [int]$m.Groups[3].Value
                    rejected = [int]$m.Groups[4].Value
                    failed = [int]$m.Groups[5].Value
                    timeout = [int]$m.Groups[6].Value
                    stale = [int]$m.Groups[7].Value
                    avg_duration_ms = [int]$m.Groups[8].Value
                    penalty = [int]$m.Groups[9].Value
                    suspicious = [System.Convert]::ToBoolean($m.Groups[10].Value)
                    quarantined = [System.Convert]::ToBoolean($m.Groups[11].Value)
                }
            }
        }
    }

    return $summaries
}

function Write-ScenarioEvidenceFiles {
    param(
        [pscustomobject]$Record,
        [string]$SummaryPath,
        [string]$ResultPath
    )

    $agentLines = @()
    foreach ($agent in @($Record.agent_summaries)) {
        $agentLines += "  - $($agent.agent): assigned=$($agent.assigned) completed=$($agent.completed) rejected=$($agent.rejected) failed=$($agent.failed) timeout=$($agent.timeout) stale=$($agent.stale) avg_duration_ms=$($agent.avg_duration_ms) penalty=$($agent.penalty) suspicious=$($agent.suspicious) quarantined=$($agent.quarantined)"
    }
    if ($agentLines.Count -eq 0) {
        $agentLines = @("  - none found")
    }

    $notes = @($Record.notes)
    if ($notes.Count -eq 0) {
        $notes = @("none")
    }

    @(
        "Scenario: $($Record.scenario)",
        "Mode: $($Record.mode)",
        "Run Index: $($Record.run_index)",
        "Result: $($Record.result)",
        "Started At: $($Record.started_at)",
        "Ended At: $($Record.ended_at)",
        "Duration Ms: $($Record.duration_ms)",
        "File Size Bytes: $($Record.file_size_bytes)",
        "File Size MB: $($Record.file_size_mb)",
        "Chunk Size Bytes: $($Record.chunk_size_bytes)",
        "Chunk Size KB: $($Record.chunk_size_kb)",
        "Chunk Count: $($Record.chunk_count)",
        "Throughput Mbps: $($Record.throughput_mbps)",
        "Log Folder: $($Record.log_folder)",
        "",
        "Evidence Gates:",
        "  Summary Seen: $($Record.summary_seen)",
        "  Completed All: $($Record.completed_all)",
        "  Failed Zero: $($Record.failed_zero)",
        "  Hash Match: $($Record.hash_match)",
        "  Scenario Evidence: $($Record.scenario_evidence)",
        "  Manual Check Required: $($Record.manual_check_required)",
        "",
        "Coordinator Metrics:",
        "  Total Chunks: $($Record.total_chunks)",
        "  Completed Chunks: $($Record.completed_chunks)",
        "  Failed Chunks: $($Record.failed_chunks)",
        "  Rejected Chunks: $($Record.rejected_chunks)",
        "  Stale Results: $($Record.stale_results)",
        "  Timeouts: $($Record.timeouts)",
        "  Unattributed Timeouts: $($Record.unattributed_timeouts)",
        "  Requeues: $($Record.requeues)",
        "  Max Attempt Failures: $($Record.max_attempt_failures)",
        "",
        "Security Evidence:",
        "  Verification Failures: $($Record.verification_failures)",
        "  Invalid Receipts: $($Record.invalid_receipts)",
        "  Targeted Assignments: $($Record.targeted_assignments)",
        "  Avoided Assignments: $($Record.avoided_assignments)",
        "  Quarantine Events: $($Record.quarantine_events)",
        "  Reassigned After Failure: $($Record.reassigned_after_failure)",
        "  Forged Completion Prevented: $($Record.forged_completion_prevented)",
        "  Replay Detected Or Prevented: $($Record.replay_detected_or_prevented)",
        "  Suspicious Agents: $(@($Record.suspicious_agents) -join ', ')",
        "  Quarantined Agents: $(@($Record.quarantined_agents) -join ', ')",
        "",
        "Agent Summaries:"
    ) + $agentLines + @(
        "",
        "Important Logs:",
        "  - coordinator.log",
        "  - coordinator.err.log",
        "  - receiver.log",
        "  - receiver.err.log",
        "  - agent*.log",
        "  - agent*.err.log",
        "",
        "Notes:"
    ) + ($notes | ForEach-Object { "  - $_" }) | Set-Content -Path $SummaryPath

    $Record | ConvertTo-Json -Depth 8 | Set-Content -Path $ResultPath
}

function Write-ExperimentProfile {
    param(
        [string]$Path,
        [string]$ScenarioName,
        [string]$ModeName,
        [int]$RunFileSizeMB,
        [int]$RunChunkSizeKB,
        [int]$ChunkCount,
        [string]$Nats,
        [string]$ReceiverListenAddress,
        [string]$ReceiverBaseUrl,
        [int]$ProfileAgentCount,
        [bool]$ProfileJetStream,
        [string]$ProfileSchedulerConfig,
        [string]$ProfileTestFile,
        [int]$ProfileRunIndex,
        [int64]$ProfileSeed,
        [string]$ProfileExperimentID,
        [string]$FaultScheduleDigest = ""
    )
    $testFileHash = if (Test-Path $ProfileTestFile) { (Get-FileHash $ProfileTestFile -Algorithm SHA256).Hash } else { "unavailable" }
    $configMaterial = "default:dual-trust-v2"
    $policyVersion = "dual-trust-v2"
    if (-not [string]::IsNullOrWhiteSpace($ProfileSchedulerConfig)) {
        $resolved = if ([IO.Path]::IsPathRooted($ProfileSchedulerConfig)) { $ProfileSchedulerConfig } else { Join-Path (Get-Location) $ProfileSchedulerConfig }
        if (Test-Path $resolved) {
            $configMaterial = Get-Content $resolved -Raw
            $parsedSchedulerConfig = $configMaterial | ConvertFrom-Json
            if ($parsedSchedulerConfig.policy_version) { $policyVersion = [string]$parsedSchedulerConfig.policy_version }
        }
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $configDigest = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($configMaterial))) -replace '-', '').ToLowerInvariant() } finally { $sha.Dispose() }
    $groundTruth = Get-AgentGroundTruth -ScenarioName $ScenarioName
    $fingerprintMaterial = "$ProfileExperimentID|$ScenarioName|$ModeName|$ProfileRunIndex|$ProfileSeed|$RunFileSizeMB|$RunChunkSizeKB|$ProfileAgentCount|$ProfileJetStream|$configDigest|$testFileHash"
    if ($FaultScheduleDigest) { $fingerprintMaterial += "|$FaultScheduleDigest" }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $fingerprint = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($fingerprintMaterial))) -replace '-', '').ToLowerInvariant() } finally { $sha.Dispose() }
    [pscustomobject][ordered]@{
        runner_stage = "stage-13-dual-trust"
        policy_version = $policyVersion
        configuration_digest_sha256 = $configDigest
        experiment_fingerprint_sha256 = $fingerprint
        random_seed = $ProfileSeed
        experiment_id = $ProfileExperimentID
        timestamp = (Get-Date).ToString("o")
        scenario = $ScenarioName
        mode = $ModeName
        scheduling_mode = $ModeName
        file_size_mb = $RunFileSizeMB
        chunk_size_kb = $RunChunkSizeKB
        chunk_count = $ChunkCount
        nats_url = $Nats
        receiver_listen = $ReceiverListenAddress
        receiver_url = $ReceiverBaseUrl
        agent_count = $ProfileAgentCount
        jetstream = $ProfileJetStream
        scheduler_config = $ProfileSchedulerConfig
        fault_trigger_policy = if ($FaultScheduleDigest) { 'seed_derived_bounded_fault_window_v1' } elseif ($DeterministicFaultTrigger) { 'deterministic-first-fault-then-configured-rate' } else { 'configured-probability-only' }
        fault_schedule_digest_sha256 = $FaultScheduleDigest
        test_file_sha256 = $testFileHash
        agent_ground_truth = $groundTruth
        crypto = [ordered]@{ chunk_digest="BLAKE3"; manifest_authentication="HMAC-SHA256"; merkle_root="BLAKE3"; transport_mtls=$false }
        platform = [ordered]@{ os=$PSVersionTable.OS; architecture=$env:PROCESSOR_ARCHITECTURE; powershell=$PSVersionTable.PSVersion.ToString() }
        git_commit = ((git -c safe.directory=$((Get-Location).Path.Replace('\','/')) rev-parse HEAD 2>$null) -join "")
        git_dirty = [bool](git -c safe.directory=$((Get-Location).Path.Replace('\','/')) status --porcelain 2>$null)
        go_version = ((go version 2>$null) -join "")
        nats_version = ((nats-server -v 2>$null) -join "")
        secret = "redacted"
    } | ConvertTo-Json -Depth 4 | Set-Content -Path $Path
}

function New-ScenarioRecord {
    param(
        [string]$Root,
        [string]$ScenarioName,
        [string]$ModeName,
        [int]$RunIndex,
        [int64]$FileSizeBytes,
        [int]$FileSizeMB,
        [int64]$ChunkSizeBytes,
        [int]$ChunkSizeKB,
        [int]$ChunkCount,
        [string]$Result,
        [datetime]$StartedAt,
        [datetime]$EndedAt,
        [string]$LogDir,
        [hashtable]$Summary,
        [bool]$SummarySeen,
        [bool]$CompletedAll,
        [bool]$FailedZero,
        [bool]$HashMatch,
        [bool]$ScenarioEvidence,
        [object[]]$AgentSummaries,
        [int]$VerificationFailures,
        [int]$InvalidReceipts,
        [int]$TargetedAssignments,
        [int]$AvoidedAssignments,
        [int]$QuarantineEvents,
        [int]$ReassignedAfterFailure,
        [object]$ForgedCompletionPrevented,
        [object]$ReplayDetectedOrPrevented,
        [string[]]$Notes
    )

    $suspiciousAgents = @($AgentSummaries | Where-Object { $_.suspicious } | ForEach-Object { $_.agent } | Sort-Object -Unique)
    $quarantinedAgents = @($AgentSummaries | Where-Object { $_.quarantined } | ForEach-Object { $_.agent } | Sort-Object -Unique)
    $durationMS = [int][Math]::Round(($EndedAt - $StartedAt).TotalMilliseconds)
    $throughputMbps = Get-ThroughputMbps -FileSizeBytes $FileSizeBytes -DurationMS $durationMS
    $recordNotes = @($Notes)
    if ($null -eq $throughputMbps) {
        $recordNotes += "Throughput could not be calculated because duration_ms was zero or missing."
    }

    return [pscustomobject][ordered]@{
        scenario = $ScenarioName
        mode = $ModeName
        run_index = $RunIndex
        result = $Result
        started_at = $StartedAt.ToString("o")
        ended_at = $EndedAt.ToString("o")
        duration_ms = $durationMS
        file_size_bytes = $FileSizeBytes
        file_size_mb = $FileSizeMB
        chunk_size_bytes = $ChunkSizeBytes
        chunk_size_kb = $ChunkSizeKB
        chunk_count = $ChunkCount
        throughput_mbps = $throughputMbps
        log_folder = Get-RelativePath -Root $Root -Path $LogDir
        summary_seen = $SummarySeen
        completed_all = $CompletedAll
        failed_zero = $FailedZero
        hash_match = $HashMatch
        scenario_evidence = $ScenarioEvidence
        total_chunks = if ($SummarySeen) { [int]$Summary.Total } else { 0 }
        completed_chunks = if ($SummarySeen) { [int]$Summary.Completed } else { 0 }
        failed_chunks = if ($SummarySeen) { [int]$Summary.Failed } else { 0 }
        rejected_chunks = if ($SummarySeen) { [int]$Summary.Rejected } else { 0 }
        stale_results = if ($SummarySeen) { [int]$Summary.Stale } else { 0 }
        timeouts = if ($SummarySeen) { [int]$Summary.Timeouts } else { 0 }
        unattributed_timeouts = if ($SummarySeen) { [int]$Summary.UnattributedTimeouts } else { 0 }
        requeues = if ($SummarySeen) { [int]$Summary.Requeues } else { 0 }
        max_attempt_failures = if ($SummarySeen) { [int]$Summary.MaxAttemptFailures } else { 0 }
        verification_failures = $VerificationFailures
        invalid_receipts = $InvalidReceipts
        targeted_assignments = $TargetedAssignments
        avoided_assignments = $AvoidedAssignments
        quarantine_events = $QuarantineEvents
        reassigned_after_failure = $ReassignedAfterFailure
        forged_completion_prevented = $ForgedCompletionPrevented
        replay_detected_or_prevented = $ReplayDetectedOrPrevented
        suspicious_agents = $suspiciousAgents
        quarantined_agents = $quarantinedAgents
        agent_summaries = @($AgentSummaries)
        manual_check_required = ($Result -eq "MANUAL_CHECK")
        notes = @($recordNotes)
    }
}

function Write-AggregateEvidenceFiles {
    param(
        [string]$Root,
        [object[]]$Records
    )

    $baseDir = Join-Path $Root "results\stage5-live"
    New-Item -ItemType Directory -Force -Path $baseDir | Out-Null

    $csvPath = Join-Path $baseDir "latest-summary.csv"
    $mdPath = Join-Path $baseDir "experiment-summary.md"

    $Records | Select-Object `
        scenario, mode, run_index, result, started_at, ended_at, duration_ms,
        file_size_bytes, file_size_mb, chunk_size_bytes, chunk_size_kb, chunk_count, throughput_mbps,
        log_folder,
        summary_seen, completed_all, failed_zero, hash_match, scenario_evidence,
        total_chunks, completed_chunks, failed_chunks, rejected_chunks, stale_results,
        timeouts, unattributed_timeouts, requeues, max_attempt_failures,
        verification_failures, invalid_receipts, forged_completion_prevented,
        replay_detected_or_prevented, targeted_assignments, avoided_assignments,
        quarantine_events, reassigned_after_failure,
        @{Name = "suspicious_agents"; Expression = { @($_.suspicious_agents) -join ";" } },
        @{Name = "quarantined_agents"; Expression = { @($_.quarantined_agents) -join ";" } },
        manual_check_required | Export-Csv -Path $csvPath -NoTypeInformation

    $lines = @(
        "# Stage 6 Experiment Summary",
        "",
        "Generated: $((Get-Date).ToString("o"))",
        "",
        "| Scenario | Mode | Run | Result | File MB | Chunk KB | Chunks | Throughput Mbps | CompletedAll | FailedZero | HashMatch | Evidence | Targeted | Avoided | Quarantine | Reassigned | Timeouts | Requeues | Suspicious | Quarantined | Log Folder |",
        "|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|---|"
    )
    foreach ($record in $Records) {
        $lines += "| $($record.scenario) | $($record.mode) | $($record.run_index) | $($record.result) | $($record.file_size_mb) | $($record.chunk_size_kb) | $($record.chunk_count) | $($record.throughput_mbps) | $($record.completed_all) | $($record.failed_zero) | $($record.hash_match) | $($record.scenario_evidence) | $($record.targeted_assignments) | $($record.avoided_assignments) | $($record.quarantine_events) | $($record.reassigned_after_failure) | $($record.timeouts) | $($record.requeues) | $(@($record.suspicious_agents) -join ', ') | $(@($record.quarantined_agents) -join ', ') | $($record.log_folder) |"
    }
    $lines += @(
        "",
        "PASS requires summary_seen, completed_all, failed_zero, hash_match, and scenario_evidence to all be true.",
        "MANUAL_CHECK means the run completed but the script could not confidently classify the evidence."
    )
    $lines | Set-Content -Path $mdPath

    return [pscustomobject]@{
        CsvPath = $csvPath
        MarkdownPath = $mdPath
    }
}

function Get-Average {
    param([object[]]$Rows, [string]$Property)

    if ($Rows.Count -eq 0) {
        return 0
    }
    $sum = 0.0
    foreach ($row in $Rows) {
        $sum += [double]$row.$Property
    }
    return [Math]::Round($sum / $Rows.Count, 2)
}

function Get-ThroughputMbps {
    param(
        [int64]$FileSizeBytes,
        [int]$DurationMS
    )

    if ($DurationMS -le 0) {
        return $null
    }
    $seconds = [double]$DurationMS / 1000.0
    return [Math]::Round((([double]$FileSizeBytes * 8.0) / $seconds / 1000000.0), 2)
}

function Write-BenchmarkFiles {
    param(
        [string]$Root,
        [object[]]$Records,
        [string]$BenchmarkID
    )

    $baseDir = Join-Path $Root "results\stage5-live"
    New-Item -ItemType Directory -Force -Path $baseDir | Out-Null

    $csvPath = Join-Path $baseDir "benchmark-summary.csv"
    $historyPath = Join-Path $baseDir "benchmark-history.csv"
    $mdPath = Join-Path $baseDir "benchmark-summary.md"

    $benchmarkRows = $Records | Select-Object `
        @{Name = "benchmark_id"; Expression = { $BenchmarkID } },
        @{Name = "timestamp"; Expression = { $_.started_at } },
        scenario, mode, run_index, result, duration_ms,
        file_size_bytes, file_size_mb, chunk_size_bytes, chunk_size_kb, chunk_count, throughput_mbps,
        summary_seen, completed_all, failed_zero, hash_match, scenario_evidence,
        total_chunks, completed_chunks, failed_chunks, rejected_chunks, stale_results,
        timeouts, unattributed_timeouts, requeues,
        verification_failures, invalid_receipts,
        targeted_assignments, avoided_assignments, quarantine_events, reassigned_after_failure,
        @{Name = "suspicious_agents"; Expression = { @($_.suspicious_agents) -join ";" } },
        @{Name = "quarantined_agents"; Expression = { @($_.quarantined_agents) -join ";" } },
        log_folder,
        @{Name = "notes"; Expression = { @($_.notes) -join " | " } }

    $benchmarkRows | Export-Csv -Path $csvPath -NoTypeInformation
    if (Test-Path $historyPath) {
        $benchmarkRows | Export-Csv -Path $historyPath -NoTypeInformation -Append -Force
    }
    else {
        $benchmarkRows | Export-Csv -Path $historyPath -NoTypeInformation
    }

    $lines = @(
        "# Stage 8 Benchmark Summary",
        "",
        "Generated: $((Get-Date).ToString("o"))",
        "Benchmark ID: $BenchmarkID",
        "",
        "| Benchmark ID | Scenario | Mode | Runs | Passes | Fails | File MB | Chunk KB | Avg Duration (ms) | Avg Throughput Mbps | Avg Requeues | Avg Timeouts | Avg Targeted | Avg Avoided | Avg Quarantine | Avg Reassigned |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
    )

    $groups = $Records | Group-Object -Property scenario, mode
    foreach ($group in $groups) {
        $rows = @($group.Group)
        $scenarioName = $rows[0].scenario
        $modeName = $rows[0].mode
        $passes = @($rows | Where-Object { $_.result -eq "PASS" }).Count
        $fails = @($rows | Where-Object { $_.result -eq "FAIL" }).Count
        $lines += "| $BenchmarkID | $scenarioName | $modeName | $($rows.Count) | $passes | $fails | $($rows[0].file_size_mb) | $($rows[0].chunk_size_kb) | $(Get-Average -Rows $rows -Property duration_ms) | $(Get-Average -Rows $rows -Property throughput_mbps) | $(Get-Average -Rows $rows -Property requeues) | $(Get-Average -Rows $rows -Property timeouts) | $(Get-Average -Rows $rows -Property targeted_assignments) | $(Get-Average -Rows $rows -Property avoided_assignments) | $(Get-Average -Rows $rows -Property quarantine_events) | $(Get-Average -Rows $rows -Property reassigned_after_failure) |"
    }

    $lines += @(
        "",
        "Interpretation notes:",
        "- PASS still requires summary_seen, completed_all, failed_zero, hash_match, and scenario_evidence.",
        "- adaptive-targeted uses coordinator-selected targeted subjects and reliability-aware avoidance.",
        "- baseline-shared keeps receiver and receipt verification enabled, but publishes work to the shared queue without targeted assignment.",
        "- Similar baseline/adaptive numbers are valid experimental outcomes; this report does not fabricate performance differences."
    )
    $lines | Set-Content -Path $mdPath

    return [pscustomobject]@{
        CsvPath = $csvPath
        HistoryPath = $historyPath
        MarkdownPath = $mdPath
    }
}

function Write-MatrixFiles {
    param(
        [string]$Root,
        [object[]]$Records,
        [string]$MatrixID
    )

    $baseDir = Join-Path $Root "results\stage5-live"
    New-Item -ItemType Directory -Force -Path $baseDir | Out-Null

    $csvPath = Join-Path $baseDir "matrix-summary.csv"
    $historyPath = Join-Path $baseDir "matrix-history.csv"
    $mdPath = Join-Path $baseDir "matrix-summary.md"

    $matrixRows = $Records | Select-Object `
        @{Name = "matrix_id"; Expression = { $MatrixID } },
        @{Name = "timestamp"; Expression = { $_.started_at } },
        scenario, mode, run_index, result, duration_ms,
        file_size_bytes, file_size_mb, chunk_size_bytes, chunk_size_kb, chunk_count, throughput_mbps,
        summary_seen, completed_all, failed_zero, hash_match, scenario_evidence,
        total_chunks, completed_chunks, failed_chunks, rejected_chunks, stale_results,
        timeouts, unattributed_timeouts, requeues,
        verification_failures, invalid_receipts,
        targeted_assignments, avoided_assignments, quarantine_events, reassigned_after_failure,
        @{Name = "suspicious_agents"; Expression = { @($_.suspicious_agents) -join ";" } },
        @{Name = "quarantined_agents"; Expression = { @($_.quarantined_agents) -join ";" } },
        log_folder,
        @{Name = "notes"; Expression = { @($_.notes) -join " | " } }

    $matrixRows | Export-Csv -Path $csvPath -NoTypeInformation
    if (Test-Path $historyPath) {
        $matrixRows | Export-Csv -Path $historyPath -NoTypeInformation -Append -Force
    }
    else {
        $matrixRows | Export-Csv -Path $historyPath -NoTypeInformation
    }

    $groups = @($Records | Group-Object -Property scenario, mode)
    $lines = @(
        "# Stage 9 Matrix Summary",
        "",
        "Generated: $((Get-Date).ToString("o"))",
        "Matrix ID: $MatrixID",
        "",
        "| Scenario | Mode | Runs | Passes | Failures | Manual Check | File MB | Chunk KB | Avg Duration (ms) | Avg Throughput Mbps | Avg Requeues | Avg Timeouts | Avg Targeted | Avg Avoided | Avg Quarantine | Avg Reassigned |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
    )

    foreach ($group in $groups) {
        $rows = @($group.Group)
        $scenarioName = $rows[0].scenario
        $modeName = $rows[0].mode
        $passes = @($rows | Where-Object { $_.result -eq "PASS" }).Count
        $failures = @($rows | Where-Object { $_.result -eq "FAIL" }).Count
        $manual = @($rows | Where-Object { $_.result -eq "MANUAL_CHECK" }).Count
        $lines += "| $scenarioName | $modeName | $($rows.Count) | $passes | $failures | $manual | $($rows[0].file_size_mb) | $($rows[0].chunk_size_kb) | $(Get-Average -Rows $rows -Property duration_ms) | $(Get-Average -Rows $rows -Property throughput_mbps) | $(Get-Average -Rows $rows -Property requeues) | $(Get-Average -Rows $rows -Property timeouts) | $(Get-Average -Rows $rows -Property targeted_assignments) | $(Get-Average -Rows $rows -Property avoided_assignments) | $(Get-Average -Rows $rows -Property quarantine_events) | $(Get-Average -Rows $rows -Property reassigned_after_failure) |"
    }

    $lines += @(
        "",
        "Interpretation notes:"
    )

    $scenarioNames = @($Records | Select-Object -ExpandProperty scenario -Unique | Sort-Object)
    foreach ($scenarioName in $scenarioNames) {
        $adaptiveRows = @($Records | Where-Object { $_.scenario -eq $scenarioName -and $_.mode -eq "adaptive-targeted" })
        $baselineRows = @($Records | Where-Object { $_.scenario -eq $scenarioName -and $_.mode -eq "baseline-shared" })
        if ($adaptiveRows.Count -eq 0 -or $baselineRows.Count -eq 0) {
            continue
        }
        $adaptivePasses = @($adaptiveRows | Where-Object { $_.result -eq "PASS" }).Count
        $baselinePasses = @($baselineRows | Where-Object { $_.result -eq "PASS" }).Count
        $adaptiveRequeues = Get-Average -Rows $adaptiveRows -Property requeues
        $baselineRequeues = Get-Average -Rows $baselineRows -Property requeues
        $adaptiveDuration = Get-Average -Rows $adaptiveRows -Property duration_ms
        $baselineDuration = Get-Average -Rows $baselineRows -Property duration_ms

        if ($adaptivePasses -gt $baselinePasses) {
            $lines += "- ${scenarioName}: adaptive-targeted improved recovery reliability in this local run ($adaptivePasses/$($adaptiveRows.Count) passes vs $baselinePasses/$($baselineRows.Count))."
        }
        elseif ($adaptivePasses -lt $baselinePasses) {
            $lines += "- ${scenarioName}: baseline-shared had a higher pass count in this local run ($baselinePasses/$($baselineRows.Count) vs $adaptivePasses/$($adaptiveRows.Count)); inspect logs before drawing broader conclusions."
        }
        else {
            $lines += "- ${scenarioName}: both modes had the same pass count in this local run ($adaptivePasses/$($adaptiveRows.Count))."
        }

        if ($adaptiveRequeues -lt $baselineRequeues) {
            $lines += "  adaptive-targeted reduced repeated reassignment on average ($adaptiveRequeues requeues vs $baselineRequeues)."
        }
        elseif ($adaptiveRequeues -gt $baselineRequeues) {
            $lines += "  adaptive-targeted used more requeues on average ($adaptiveRequeues vs $baselineRequeues)."
        }
        else {
            $lines += "  average requeues were similar across modes ($adaptiveRequeues)."
        }

        if ($adaptiveDuration -gt $baselineDuration -and $adaptivePasses -ge $baselinePasses) {
            $lines += "  adaptive-targeted was slower on average ($adaptiveDuration ms vs $baselineDuration ms), which may indicate a speed/recovery tradeoff in this small local test."
        }
        elseif ($adaptiveDuration -lt $baselineDuration) {
            $lines += "  adaptive-targeted was faster on average in this run ($adaptiveDuration ms vs $baselineDuration ms)."
        }
        else {
            $lines += "  average duration did not show a major difference in this local test."
        }
    }

    $lines += @(
        "- These are small local prototype experiments. Do not overclaim; repeat with larger files and VM-to-VM deployments for stronger conclusions.",
        "- PASS still requires summary_seen, completed_all, failed_zero, hash_match, and scenario_evidence."
    )
    $lines | Set-Content -Path $mdPath

    return [pscustomobject]@{
        CsvPath = $csvPath
        HistoryPath = $historyPath
        MarkdownPath = $mdPath
    }
}

function Write-LargeSmokeFiles {
    param(
        [string]$Root,
        [object[]]$Records
    )

    $baseDir = Join-Path $Root "results\stage5-live"
    New-Item -ItemType Directory -Force -Path $baseDir | Out-Null

    $csvPath = Join-Path $baseDir "large-smoke-summary.csv"
    $mdPath = Join-Path $baseDir "large-smoke-summary.md"

    $Records | Select-Object `
        scenario, mode, run_index, result, started_at, ended_at, duration_ms,
        file_size_bytes, file_size_mb, chunk_size_bytes, chunk_size_kb, chunk_count, throughput_mbps,
        summary_seen, completed_all, failed_zero, hash_match, scenario_evidence,
        total_chunks, completed_chunks, failed_chunks, rejected_chunks, stale_results,
        timeouts, unattributed_timeouts, requeues,
        targeted_assignments, avoided_assignments, quarantine_events, reassigned_after_failure,
        log_folder,
        @{Name = "notes"; Expression = { @($_.notes) -join " | " } } |
        Export-Csv -Path $csvPath -NoTypeInformation

    $lines = @(
        "# Stage 10 Large-File Smoke Summary",
        "",
        "Generated: $((Get-Date).ToString("o"))",
        "",
        "| Scenario | Mode | File MB | Chunk KB | Chunks | Result | Duration (ms) | Throughput Mbps | CompletedAll | FailedZero | HashMatch |",
        "|---|---|---:|---:|---:|---|---:|---:|---:|---:|---:|"
    )
    foreach ($record in $Records) {
        $lines += "| $($record.scenario) | $($record.mode) | $($record.file_size_mb) | $($record.chunk_size_kb) | $($record.chunk_count) | $($record.result) | $($record.duration_ms) | $($record.throughput_mbps) | $($record.completed_all) | $($record.failed_zero) | $($record.hash_match) |"
    }
    $lines += @(
        "",
        "Throughput Mbps is calculated as `(file_size_bytes * 8) / duration_seconds / 1,000,000`.",
        "PASS remains strict: summary_seen, completed_all, failed_zero, hash_match, and scenario_evidence must all be true."
    )
    $lines | Set-Content -Path $mdPath

    return [pscustomobject]@{
        CsvPath = $csvPath
        MarkdownPath = $mdPath
    }
}

function Get-AgentDefinitions {
    param([string]$ScenarioName)

    switch ($ScenarioName) {
        "normal" {
            return @(
                @{ Name = "agent-good"; Args = @("-id", "agent-good", "-ground-truth", "honest") },
                @{ Name = "agent-good-2"; Args = @("-id", "agent-good-2", "-ground-truth", "honest") }
            )
        }
        { $_ -in @("tamper", "persistent-malicious", "tampered-chunk") } {
            return @(
                @{ Name = "agent-faulty"; Args = @("-id", "evil-agent", "-tamper-rate", "1.0", "-ground-truth", "persistently-malicious") },
                @{ Name = "agent-good"; Args = @("-id", "normal-agent", "-ground-truth", "honest") }
            )
        }
        "drop" {
            return @(
                @{ Name = "agent-faulty"; Args = @("-id", "drop-agent", "-drop-rate", "1.0", "-ground-truth", "intermittently-unavailable") },
                @{ Name = "agent-good"; Args = @("-id", "normal-agent", "-ground-truth", "honest") }
            )
        }
        { $_ -in @("forge", "forged-completion") } {
            return @(
                @{ Name = "agent-faulty"; Args = @("-id", "forged-agent", "-forge-completed-rate", "1.0", "-ground-truth", "persistently-malicious") },
                @{ Name = "agent-good"; Args = @("-id", "normal-agent", "-ground-truth", "honest") }
            )
        }
        { $_ -in @("slow", "slow-honest") } {
            return @(
                @{ Name = "agent-faulty"; Args = @("-id", "slow-agent", "-slow", "8s", "-ground-truth", "slow-honest") },
                @{ Name = "agent-good"; Args = @("-id", "normal-agent", "-ground-truth", "honest") }
            )
        }
        { $_ -in @("stale", "stale-chunk", "delayed-result") } {
            return @(
                @{ Name = "agent-faulty"; Args = @("-id", "stale-agent", "-stale-delay", "8s", "-ground-truth", "intermittently-unavailable") },
                @{ Name = "agent-good"; Args = @("-id", "normal-agent", "-ground-truth", "honest") }
            )
        }
        { $_ -in @("replay", "receipt-replay") } {
            return @(
                @{ Name = "agent-faulty"; Args = @("-id", "replay-agent", "-replay-rate", "1.0", "-ground-truth", "persistently-malicious") },
                @{ Name = "agent-good"; Args = @("-id", "normal-agent", "-ground-truth", "honest") }
            )
        }
        "on-off-malicious" {
            return @(
                @{ Name = "agent-on-off"; Args = @("-id", "on-off-agent", "-on-off-period", "4", "-on-off-malicious", "2", "-ground-truth", "on-off-malicious") },
                @{ Name = "agent-good"; Args = @("-id", "normal-agent", "-ground-truth", "honest") }
            )
        }
        "modified-metadata" {
            return @(
                @{ Name = "agent-metadata"; Args = @("-id", "metadata-agent", "-metadata-tamper-rate", "1.0", "-ground-truth", "persistently-malicious") },
                @{ Name = "agent-good"; Args = @("-id", "normal-agent", "-ground-truth", "honest") }
            )
        }
        "agent-impersonation" {
            return @(
                @{ Name = "agent-impersonator"; Args = @("-id", "impersonator-agent", "-claimed-agent-id", "normal-agent", "-ground-truth", "persistently-malicious") },
                @{ Name = "agent-good"; Args = @("-id", "normal-agent", "-ground-truth", "honest") }
            )
        }
        "temporary-timeout" {
            $temporaryArgs = @("-id", "temporary-agent", "-drop-rate", "0.5", "-ground-truth", "intermittently-unavailable")
            if ($DeterministicFaultTrigger) { $temporaryArgs += @('-drop-first','1') }
            return @(
                @{ Name = "agent-temporary"; Args = $temporaryArgs },
                @{ Name = "agent-good"; Args = @("-id", "normal-agent", "-ground-truth", "honest") }
            )
        }
        "temporary-timeout-recovery" {
            return @(
                @{ Name = "agent-temporary"; Args = @("-id", "temporary-agent", "-ground-truth", "intermittently-unavailable") },
                @{ Name = "agent-good"; Args = @("-id", "normal-agent", "-ground-truth", "honest") },
                @{ Name = "agent-good-2"; Args = @("-id", "second-honest-agent", "-ground-truth", "honest") }
            )
        }
        "shared-network-malicious-control" {
            return @(
                @{ Name = "agent-network-a"; Args = @("-id", "network-agent-a", "-ground-truth", "intermittently-unavailable") },
                @{ Name = "agent-network-b"; Args = @("-id", "network-agent-b", "-ground-truth", "intermittently-unavailable") },
                @{ Name = "agent-on-off"; Args = @("-id", "on-off-agent", "-on-off-period", "4", "-on-off-malicious", "1", "-ground-truth", "on-off-malicious") },
                @{ Name = "agent-good"; Args = @("-id", "normal-agent", "-ground-truth", "honest") }
            )
        }
        "shared-network-degradation" {
            return @(
                @{ Name = "agent-network-a"; Args = @("-id", "network-agent-a", "-drop-rate", "1.0", "-ground-truth", "intermittently-unavailable") },
                @{ Name = "agent-network-b"; Args = @("-id", "network-agent-b", "-drop-rate", "1.0", "-ground-truth", "intermittently-unavailable") },
                @{ Name = "agent-good"; Args = @("-id", "normal-agent", "-ground-truth", "honest") }
            )
        }
        "mixed-fault" {
            return @(
                @{ Name = "agent-mixed-security"; Args = @("-id", "mixed-security-agent", "-tamper-rate", "1.0", "-replay-rate", "1.0", "-ground-truth", "persistently-malicious") },
                @{ Name = "agent-mixed-operational"; Args = @("-id", "mixed-operational-agent", "-slow", "8s", "-ground-truth", "slow-honest") },
                @{ Name = "agent-mixed-good"; Args = @("-id", "mixed-honest-agent", "-ground-truth", "honest") }
            )
        }
        "slow-malicious" {
            return @(
                @{ Name = "agent-mixed-security"; Args = @("-id", "mixed-security-agent", "-tamper-rate", "1.0", "-ground-truth", "persistently-malicious") },
                @{ Name = "agent-mixed-operational"; Args = @("-id", "mixed-operational-agent", "-slow", "8s", "-ground-truth", "slow-honest") },
                @{ Name = "agent-mixed-good"; Args = @("-id", "mixed-honest-agent", "-ground-truth", "honest") }
            )
        }
        "domain-loss" {
            return @(
                @{ Name = "agent-domain-loss-a"; Args = @("-id", "domain-loss-agent-a", "-drop-rate", "1.0", "-ground-truth", "intermittently-unavailable") },
                @{ Name = "agent-domain-loss-b"; Args = @("-id", "domain-loss-agent-b", "-drop-rate", "1.0", "-ground-truth", "intermittently-unavailable") },
                @{ Name = "agent-domain-good-a"; Args = @("-id", "domain-good-agent-a", "-ground-truth", "honest") },
                @{ Name = "agent-domain-good-b"; Args = @("-id", "domain-good-agent-b", "-ground-truth", "honest") }
            )
        }
    }
}

function Get-AgentGroundTruth {
    param([string]$ScenarioName)
    switch ($ScenarioName) {
        { $_ -in @("tamper", "persistent-malicious", "tampered-chunk") } { return [ordered]@{ "evil-agent"="persistently_malicious"; "normal-agent"="honest" } }
        "on-off-malicious" { return [ordered]@{ "on-off-agent"="on_off_malicious"; "normal-agent"="honest" } }
        "modified-metadata" { return [ordered]@{ "metadata-agent"="persistently_malicious"; "normal-agent"="honest" } }
        { $_ -in @("forge", "forged-completion") } { return [ordered]@{ "forged-agent"="persistently_malicious"; "normal-agent"="honest" } }
        "agent-impersonation" { return [ordered]@{ "impersonator-agent"="persistently_malicious"; "normal-agent"="honest" } }
        { $_ -in @("slow", "slow-honest") } { return [ordered]@{ "slow-agent"="slow_honest"; "normal-agent"="honest" } }
        { $_ -in @("drop", "temporary-timeout") } { return [ordered]@{ "drop-agent"="intermittently_unavailable"; "temporary-agent"="intermittently_unavailable"; "normal-agent"="honest" } }
        "shared-network-degradation" { return [ordered]@{ "network-agent-a"="intermittently_unavailable"; "network-agent-b"="intermittently_unavailable"; "normal-agent"="honest" } }
        "temporary-timeout-recovery" { return [ordered]@{ "temporary-agent"="intermittently_unavailable"; "normal-agent"="honest"; "second-honest-agent"="honest" } }
        "shared-network-malicious-control" { return [ordered]@{ "network-agent-a"="intermittently_unavailable"; "network-agent-b"="intermittently_unavailable"; "on-off-agent"="on_off_malicious"; "normal-agent"="honest" } }
        { $_ -in @("mixed-fault", "slow-malicious") } { return [ordered]@{ "mixed-security-agent"="persistently_malicious"; "mixed-operational-agent"="slow_honest"; "mixed-honest-agent"="honest" } }
        "domain-loss" { return [ordered]@{ "domain-loss-agent-a"="intermittently_unavailable"; "domain-loss-agent-b"="intermittently_unavailable"; "domain-good-agent-a"="honest"; "domain-good-agent-b"="honest" } }
        { $_ -in @("replay", "receipt-replay") } { return [ordered]@{ "replay-agent"="persistently_malicious"; "normal-agent"="honest" } }
        default { return [ordered]@{ "agent-good"="honest"; "agent-good-2"="honest" } }
    }
}

function New-BenchmarkID {
    param(
        [string]$ScenarioName,
        [string]$ModeName,
        [int]$RepeatCount
    )

    $timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
    return "$timestamp-$ScenarioName-$ModeName-repeat$RepeatCount"
}

function New-MatrixID {
    param([int]$RepeatCount)

    $timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
    return "$timestamp-matrix-repeat$RepeatCount"
}

function Get-MatrixScenarios {
    param([string]$ScenarioList)

    $allowed = @("normal", "persistent-malicious", "on-off-malicious", "tampered-chunk", "modified-metadata", "stale-chunk", "receipt-replay", "forged-completion", "agent-impersonation", "slow-honest", "temporary-timeout", "shared-network-degradation", "delayed-result")
    if ([string]::IsNullOrWhiteSpace($ScenarioList)) {
        foreach ($scenarioName in $allowed) {
            $scenarioName
        }
        return
    }

    $selected = @()
    foreach ($item in ($ScenarioList -split ",")) {
        $scenarioName = $item.Trim()
        if ($scenarioName -eq "") {
            continue
        }
        if ($allowed -notcontains $scenarioName) {
            throw "Invalid matrix scenario '$scenarioName'. Allowed values: $($allowed -join ', ')"
        }
        $selected += $scenarioName
    }
    if ($selected.Count -eq 0) {
        throw "-Scenarios did not contain any valid scenario names"
    }
    foreach ($scenarioName in @($selected | Select-Object -Unique)) {
        $scenarioName
    }
}

function New-SampleFile {
    param(
        [string]$Path,
        [int64]$SizeBytes,
        [int64]$ContentSeed
    )

    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $buffer = New-Object byte[] 65536
        for ($i = 0; $i -lt $buffer.Length; $i++) {
            $buffer[$i] = [byte](($i * 31 + 17 + ($ContentSeed % 251)) % 256)
        }
        [int64]$remaining = $SizeBytes
        while ($remaining -gt 0) {
            $count = [Math]::Min($buffer.Length, $remaining)
            $stream.Write($buffer, 0, $count)
            $remaining -= $count
        }
    }
    finally {
        $stream.Close()
    }
}

function Invoke-Scenario {
    param(
        [string]$Root,
        [string]$ScenarioName,
        [string]$ModeName,
        [int]$RunIndex,
        [int]$RunFileSizeMB,
        [int]$RunChunkSizeKB,
        [string]$Nats,
        [string]$ReceiverListenAddress,
        [string]$ReceiverBaseUrl,
        [string]$SharedSecret,
        [int]$Timeout,
        [bool]$UseJetStream,
        [int]$RequestedAgentCount,
        [int64]$BaseSeed,
        [string]$RunExperimentID,
        [int]$RunLeaseMilliseconds,
        [int]$RunRetryLimit,
        [int]$RunTickMilliseconds,
        [int]$RunAgentWorkers,
        [string]$RunStorageProfile,
        [string]$RunVerificationMode,
        [int]$RunErasureDataShards,
        [int]$RunErasureParityShards,
        [string]$RunAgentInventory,
        [string]$RunAgentInventorySecretFile,
        [int64]$RunInputContentSeed
    )

    $timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $startedAt = Get-Date
    $runSuffix = "run{0:D2}" -f $RunIndex
    $logDir = Join-Path $Root "results\stage5-live\$timestamp-$ScenarioName-$ModeName-$runSuffix"
    New-Item -ItemType Directory -Force -Path $logDir | Out-Null

    $summaryPath = Join-Path $logDir "summary.txt"
    $resultPath = Join-Path $logDir "result.json"
    $profilePath = Join-Path $logDir "experiment-profile.json"
    $analysisPath = Join-Path $logDir "analysis.json"
    $processes = New-Object System.Collections.ArrayList
    $faultSchedule = $null

    $senderExe = Join-Path $Root "dist\windows\sender.exe"
    $receiverExe = Join-Path $Root "dist\windows\receiver.exe"
    $agentExe = Join-Path $Root "dist\windows\agent.exe"
    $coordinatorExe = Join-Path $Root "dist\windows\coordinator.exe"
    $analyzeExe = Join-Path $Root "dist\windows\analyze.exe"

    $sample = Join-Path $logDir "sample.bin"
    $received = Join-Path $logDir "received.bin"
    $manifest = Join-Path $logDir "transfer-manifest.json"
    [int64]$fileSizeBytes = [int64]$RunFileSizeMB * 1024 * 1024
    [int64]$chunkSizeBytes = [int64]$RunChunkSizeKB * 1024
    $chunkCount = [int][Math]::Ceiling([double]$fileSizeBytes / [double]$chunkSizeBytes)

    $result = "MANUAL_CHECK"
    $summary = @{ Seen = $false }
    $summarySeen = $false
    $completedAll = $false
    $failedZero = $false
    $hashMatch = $false
    $scenarioEvidence = $false
    $agentSummaries = @()
    $verificationFailures = 0
    $invalidReceipts = 0
    $targetedAssignments = 0
    $avoidedAssignments = 0
    $quarantineEvents = 0
    $reassignedAfterFailure = 0
    $forgedCompletionPrevented = $null
    $replayDetectedOrPrevented = $null
    $notes = @()
    $scenarioRecord = $null
    $ephemeralDataKey = $null

    try {
        New-SampleFile -Path $sample -SizeBytes $fileSizeBytes -ContentSeed $RunInputContentSeed
        $runSeed = $BaseSeed + ([int64]$RunIndex * 1000)
        $faultSchedule = New-FaultSchedule -ScenarioName $ScenarioName -RunSeed $runSeed
        $agentDefinitions = @(Get-AgentDefinitions -ScenarioName $ScenarioName)
        for ($extra = $agentDefinitions.Count; $extra -lt $RequestedAgentCount; $extra++) {
            $agentDefinitions += @{ Name = "agent-extra-$extra"; Args = @("-id", "healthy-extra-$extra", "-ground-truth", "honest") }
        }
        $scheduleDigest = if ($null -ne $faultSchedule) { $faultSchedule.Digest } else { '' }
        Write-ExperimentProfile -Path $profilePath -ScenarioName $ScenarioName -ModeName $ModeName -RunFileSizeMB $RunFileSizeMB -RunChunkSizeKB $RunChunkSizeKB -ChunkCount $chunkCount -Nats $Nats -ReceiverListenAddress $ReceiverListenAddress -ReceiverBaseUrl $ReceiverBaseUrl -ProfileAgentCount $agentDefinitions.Count -ProfileJetStream $UseJetStream -ProfileSchedulerConfig $SchedulerConfig -ProfileTestFile $sample -ProfileRunIndex $RunIndex -ProfileSeed $runSeed -ProfileExperimentID $RunExperimentID -FaultScheduleDigest $scheduleDigest

        $manifestVersion = if ($RunStorageProfile -eq "erasure-coded") { 4 } elseif ($RunVerificationMode -eq "merkle-root") { 3 } else { 2 }
        $prepareArgs = @("-file", $sample, "-secret", $SharedSecret, "-chunk-size", "$chunkSizeBytes", "-manifest-out", $manifest, "-prepare-only", "-manifest-version", "$manifestVersion", "-verification-mode", $RunVerificationMode, "-storage-profile", $RunStorageProfile, "-erasure-data-shards", "$RunErasureDataShards", "-erasure-parity-shards", "$RunErasureParityShards")
        if ($RunStorageProfile -eq "erasure-coded") {
            $ephemeralDataKey = Join-Path ([IO.Path]::GetTempPath()) ("cp2-erasure-key-" + [guid]::NewGuid().ToString("N"))
            $prepareArgs += @("-data-key-file", $ephemeralDataKey, "-generate-data-key")
        }
        Invoke-LoggedCommand -Name "prepare-manifest" -FilePath $coordinatorExe -Arguments $prepareArgs -LogDir $logDir

        $natsStoreDir = Join-Path $logDir "nats-data"
        New-Item -ItemType Directory -Force $natsStoreDir | Out-Null
        [void]$processes.Add((Start-LoggedProcess -Name "nats" -FilePath "nats-server" -Arguments @("-js", "-sd", $natsStoreDir, "-m", "8222") -LogDir $logDir))
        Start-Sleep -Seconds 1

        $senderArgs = @("-file", $sample, "-listen", ":9000")
        $receiverArgs = @("-out", $received, "-listen", $ReceiverListenAddress, "-secret", $SharedSecret, "-manifest", $manifest)
        if ($manifestVersion -ge 3) { $senderArgs += @("-manifest", $manifest) }
        if ($null -ne $ephemeralDataKey) { $senderArgs += @("-data-key-file", $ephemeralDataKey); $receiverArgs += @("-data-key-file", $ephemeralDataKey) }
        [void]$processes.Add((Start-LoggedProcess -Name "sender" -FilePath $senderExe -Arguments $senderArgs -LogDir $logDir))
        [void]$processes.Add((Start-LoggedProcess -Name "receiver" -FilePath $receiverExe -Arguments $receiverArgs -LogDir $logDir))
        Start-Sleep -Seconds 1

        $groundTruthPath = Join-Path $logDir "ground-truth.json"
        (Get-AgentGroundTruth -ScenarioName $ScenarioName) | ConvertTo-Json | Set-Content $groundTruthPath -Encoding UTF8
        $faultStartAt = $null
        if ($null -ne $faultSchedule) {
            $faultStartAt = [DateTime]::UtcNow.AddMilliseconds([int]$faultSchedule.Definition.onset_ms)
            [pscustomobject][ordered]@{
                definition = $faultSchedule.Definition
                digest_sha256 = $faultSchedule.Digest
                actual_start_utc = $faultStartAt.ToString('o')
                oracle_boundary = 'evaluation_only_not_coordinator_input'
            } | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $logDir 'fault-schedule.json') -Encoding UTF8
        }
        for ($agentIndex = 0; $agentIndex -lt $agentDefinitions.Count; $agentIndex++) {
            $agent = $agentDefinitions[$agentIndex]
            $args = @($agent["Args"]) + @("-nats", $Nats, "-seed", ([int64]($runSeed + $agentIndex + 1)), "-workers", $RunAgentWorkers)
            if ($null -ne $faultSchedule -and ($agent['Args'][1] -in $faultSchedule.Definition.affected_agents)) {
                $args += @('-fault-window-start', $faultStartAt.ToString('o'), '-fault-window-duration', "$($faultSchedule.Definition.duration_ms)ms", '-fault-window-drop-rate', '1')
            }
            if ($UseJetStream) { $args += "-jetstream" }
            [void]$processes.Add((Start-LoggedProcess -Name $agent["Name"] -FilePath $agentExe -Arguments $args -LogDir $logDir))
        }
        Start-Sleep -Seconds 1

        $leaseTimeout = if ($RunLeaseMilliseconds -gt 0) { "$($RunLeaseMilliseconds)ms" } elseif ($ScenarioName -in @("slow", "slow-honest", "stale", "stale-chunk", "delayed-result", "temporary-timeout", "shared-network-degradation", "temporary-timeout-recovery", "shared-network-malicious-control")) { "2s" } else { "10s" }
        $coordArgs = @(
            "-file", $sample,
            "-manifest", $manifest,
            "-sender", "http://localhost:9000",
            "-receiver", $ReceiverBaseUrl,
            "-nats", $Nats,
            "-secret", $SharedSecret,
            "-timeout", $leaseTimeout,
            "-max-attempts", "$RunRetryLimit",
            "-tick", "$($RunTickMilliseconds)ms",
            "-mode", $ModeName,
            "-checkpoint", (Join-Path $logDir "coordinator-checkpoint.json"),
            "-event-log", (Join-Path $logDir "events.jsonl")
        )
        if ($UseJetStream) { $coordArgs += "-jetstream" }
        if (-not [string]::IsNullOrWhiteSpace($SchedulerConfig)) {
            $resolvedSchedulerConfig = if ([System.IO.Path]::IsPathRooted($SchedulerConfig)) { $SchedulerConfig } else { Join-Path $Root $SchedulerConfig }
            $coordArgs += @("-scheduler-config", $resolvedSchedulerConfig)
        }
        if (-not [string]::IsNullOrWhiteSpace($RunAgentInventory)) {
            $coordArgs += @("-agent-inventory", $RunAgentInventory, "-agent-inventory-secret-file", $RunAgentInventorySecretFile, "-agent-inventory-reload-interval", "0")
        }
        $coordProc = Start-LoggedProcess -Name "coordinator" -FilePath $coordinatorExe -Arguments $coordArgs -LogDir $logDir
        [void]$processes.Add($coordProc)

        if ($ScenarioName -eq "coordinator-restart") {
            Start-Sleep -Milliseconds 500
            $coordProc.Refresh()
            if (-not $coordProc.HasExited) {
                Stop-Process -Id $coordProc.Id -Force -ErrorAction Stop
                [void]$coordProc.WaitForExit(3000)
                $resumeArgs = @($coordArgs) + @("-resume")
                $coordProc = Start-LoggedProcess -Name "coordinator-restarted" -FilePath $coordinatorExe -Arguments $resumeArgs -LogDir $logDir
                [void]$processes.Add($coordProc)
            } else {
                $notes += "Coordinator completed before the deterministic restart point; restart evidence is not attributable."
            }
        }

        if (-not $coordProc.WaitForExit($Timeout * 1000)) {
            $result = "FAIL"
            $notes += "Coordinator did not exit within $Timeout seconds. Inspect coordinator.log and coordinator.err.log."
            $scenarioRecord = New-ScenarioRecord -Root $Root -ScenarioName $ScenarioName -ModeName $ModeName -RunIndex $RunIndex -FileSizeBytes $fileSizeBytes -FileSizeMB $RunFileSizeMB -ChunkSizeBytes $chunkSizeBytes -ChunkSizeKB $RunChunkSizeKB -ChunkCount $chunkCount -Result $result -StartedAt $startedAt -EndedAt (Get-Date) -LogDir $logDir -Summary $summary -SummarySeen $summarySeen -CompletedAll $completedAll -FailedZero $failedZero -HashMatch $hashMatch -ScenarioEvidence $scenarioEvidence -AgentSummaries $agentSummaries -VerificationFailures $verificationFailures -InvalidReceipts $invalidReceipts -TargetedAssignments $targetedAssignments -AvoidedAssignments $avoidedAssignments -QuarantineEvents $quarantineEvents -ReassignedAfterFailure $reassignedAfterFailure -ForgedCompletionPrevented $forgedCompletionPrevented -ReplayDetectedOrPrevented $replayDetectedOrPrevented -Notes $notes
            return $scenarioRecord
        }
        $coordProc.Refresh()

        Stop-TrackedProcesses -Processes $processes

        Invoke-LoggedCommand -Name "analyze" -FilePath $analyzeExe -Arguments @("-events", (Join-Path $logDir "events.jsonl"), "-ground-truth", $groundTruthPath, "-audit-secret", $SharedSecret, "-require-event-chain", "-require-audit-mac", "-out", $analysisPath) -LogDir $logDir

        $coordinatorLogs = @((Join-Path $logDir "coordinator.log"), (Join-Path $logDir "coordinator.err.log"), (Join-Path $logDir "coordinator-restarted.log"), (Join-Path $logDir "coordinator-restarted.err.log"))
        $receiverLogs = @((Join-Path $logDir "receiver.log"), (Join-Path $logDir "receiver.err.log"))
        $agentLogs = Get-ChildItem $logDir -Filter "agent*.log" | ForEach-Object { $_.FullName }
        $agentErrLogs = Get-ChildItem $logDir -Filter "agent*.err.log" | ForEach-Object { $_.FullName }
        $allLogs = @($coordinatorLogs + $receiverLogs + $agentLogs + $agentErrLogs)

        $summary = Get-CoordinatorSummary -Paths $coordinatorLogs
        $summarySeen = [bool]$summary.Seen
        $completedAll = $summarySeen -and $summary.Completed -eq $summary.Total
        $failedZero = $summarySeen -and $summary.Failed -eq 0
        $agentSummaries = @(Get-AgentSummaries -Paths $coordinatorLogs)
        $verificationFailures = Count-LogMatches -Paths $allLogs -Pattern "hash_mismatch(?!\=0)|invalid_hmac|wrong_chunk_size|wrong_chunk_offset|wrong_file_version|replay_nonce|receipt does not match|metadata_mismatch(?!\=0)"
        $invalidReceipts = Count-LogMatches -Paths $coordinatorLogs -Pattern "missing receiver receipt|invalid receiver receipt|receipt does not match expected chunk|receipt does not match"
        $targetedAssignments = Count-LogMatches -Paths $coordinatorLogs -Pattern "ASSIGN .*subject=transfer\.task\.[^\s]+"
        $avoidedAssignments = Count-LogMatches -Paths $coordinatorLogs -Pattern "ASSIGN .*avoid=\[[^\]]+\]"
        $quarantineEvents = Count-LogMatches -Paths $coordinatorLogs -Pattern "QUARANTINE agent="
        $reassignedAfterFailure = Count-LogMatches -Paths $coordinatorLogs -Pattern "ASSIGN .*reason=healthy_registered_avoiding_prior_failure"

        if ((Test-Path $sample) -and (Test-Path $received)) {
            $sourceHash = Get-FileHash $sample -Algorithm SHA256
            $receivedHash = Get-FileHash $received -Algorithm SHA256
            $hashMatch = $sourceHash.Hash -eq $receivedHash.Hash
            $notes += "Source SHA256: $($sourceHash.Hash)"
            $notes += "Received SHA256: $($receivedHash.Hash)"
        }
        else {
            $notes += "sample.bin or received.bin was missing when hashing was attempted."
        }

        $scenarioEvidence = switch ($ScenarioName) {
            "normal" { $true }
            { $_ -in @("tamper", "persistent-malicious", "tampered-chunk", "on-off-malicious", "mixed-fault", "slow-malicious") } { (Test-LogContains -Paths $allLogs -Pattern "hash_mismatch") -or (Test-LogContains -Paths $coordinatorLogs -Pattern "receiver rejected: hash_mismatch|requeues=[1-9]") }
            "drop" { $summarySeen -and ($summary.Timeouts -gt 0 -or $summary.Requeues -gt 0) }
            "temporary-timeout" { $summarySeen -and ($summary.Timeouts -gt 0 -or $summary.Requeues -gt 0) }
            "shared-network-degradation" { $summarySeen -and ($summary.Timeouts -gt 1 -or (Test-LogContains -Paths $coordinatorLogs -Pattern "shared_network_degraded")) }
            "temporary-timeout-recovery" { $summarySeen -and ($summary.Timeouts -gt 0 -or $summary.Requeues -gt 0) }
            "shared-network-malicious-control" { $summarySeen -and ($summary.Timeouts -gt 1 -or (Test-LogContains -Paths $coordinatorLogs -Pattern "shared_network_degraded")) }
            "domain-loss" { $summarySeen -and ($summary.Timeouts -gt 1 -or $summary.Requeues -gt 1) }
            { $_ -in @("forge", "forged-completion") } { Test-LogContains -Paths $coordinatorLogs -Pattern "missing receiver receipt|invalid receiver receipt|STALE/FAILED" }
            { $_ -in @("slow", "slow-honest") } { $summarySeen -and ($summary.Timeouts -gt 0 -or $summary.Stale -gt 0 -or $summary.Requeues -gt 0) }
            { $_ -in @("stale", "stale-chunk", "delayed-result") } { $summarySeen -and ($summary.Stale -gt 0 -or $summary.Timeouts -gt 0 -or $summary.Requeues -gt 0 -or (Test-LogContains -Paths $coordinatorLogs -Pattern "stale result ignored")) }
            { $_ -in @("replay", "receipt-replay") } { Test-LogContains -Paths $allLogs -Pattern "receipt does not match|replay|STALE/FAILED|replay_nonce" }
            "modified-metadata" { Test-LogContains -Paths $allLogs -Pattern "wrong_chunk_offset|metadata_mismatch|modified authenticated chunk metadata" }
            "agent-impersonation" { Test-LogContains -Paths $allLogs -Pattern "identity_mismatch|assigned agent|assignment" }
            "coordinator-restart" { Test-LogContains -Paths $coordinatorLogs -Pattern "resumed checkpoint=" }
        }

        if ($ScenarioName -eq "forge") {
            $forgedCompletionPrevented = [bool]$scenarioEvidence
        }
        if ($ScenarioName -eq "replay") {
            $replayDetectedOrPrevented = [bool]$scenarioEvidence
        }

        if (-not $summarySeen -or -not (Test-Path $received)) {
            $result = "MANUAL_CHECK"
        }
        elseif ($completedAll -and $failedZero -and $hashMatch -and $scenarioEvidence) {
            $result = "PASS"
        }
        elseif (-not $hashMatch -or -not $completedAll -or -not $failedZero) {
            $result = "FAIL"
        }
        else {
            $result = "MANUAL_CHECK"
        }

        $exitCode = if ($null -eq $coordProc.ExitCode -or "$($coordProc.ExitCode)" -eq "") { "unknown" } else { "$($coordProc.ExitCode)" }
        $notes += "Coordinator exit code: $exitCode."
        if (-not $summarySeen) {
            $notes += "Coordinator summary was not found."
        }
        if (-not $scenarioEvidence) {
            $notes += "Scenario evidence was not confidently detected from logs."
        }
        if (-not $completedAll) {
            $notes += "Coordinator did not report completed == total."
        }
        if (-not $failedZero) {
            $notes += "Coordinator reported one or more failed chunks."
        }
        if (-not $hashMatch) {
            $notes += "Final SHA256 hashes did not match or could not be compared."
        }

        $scenarioRecord = New-ScenarioRecord -Root $Root -ScenarioName $ScenarioName -ModeName $ModeName -RunIndex $RunIndex -FileSizeBytes $fileSizeBytes -FileSizeMB $RunFileSizeMB -ChunkSizeBytes $chunkSizeBytes -ChunkSizeKB $RunChunkSizeKB -ChunkCount $chunkCount -Result $result -StartedAt $startedAt -EndedAt (Get-Date) -LogDir $logDir -Summary $summary -SummarySeen $summarySeen -CompletedAll $completedAll -FailedZero $failedZero -HashMatch $hashMatch -ScenarioEvidence $scenarioEvidence -AgentSummaries $agentSummaries -VerificationFailures $verificationFailures -InvalidReceipts $invalidReceipts -TargetedAssignments $targetedAssignments -AvoidedAssignments $avoidedAssignments -QuarantineEvents $quarantineEvents -ReassignedAfterFailure $reassignedAfterFailure -ForgedCompletionPrevented $forgedCompletionPrevented -ReplayDetectedOrPrevented $replayDetectedOrPrevented -Notes $notes
        return $scenarioRecord
    }
    catch {
        $result = "FAIL"
        $notes += $_.Exception.Message
        $scenarioRecord = New-ScenarioRecord -Root $Root -ScenarioName $ScenarioName -ModeName $ModeName -RunIndex $RunIndex -FileSizeBytes $fileSizeBytes -FileSizeMB $RunFileSizeMB -ChunkSizeBytes $chunkSizeBytes -ChunkSizeKB $RunChunkSizeKB -ChunkCount $chunkCount -Result $result -StartedAt $startedAt -EndedAt (Get-Date) -LogDir $logDir -Summary $summary -SummarySeen $summarySeen -CompletedAll $completedAll -FailedZero $failedZero -HashMatch $hashMatch -ScenarioEvidence $scenarioEvidence -AgentSummaries $agentSummaries -VerificationFailures $verificationFailures -InvalidReceipts $invalidReceipts -TargetedAssignments $targetedAssignments -AvoidedAssignments $avoidedAssignments -QuarantineEvents $quarantineEvents -ReassignedAfterFailure $reassignedAfterFailure -ForgedCompletionPrevented $forgedCompletionPrevented -ReplayDetectedOrPrevented $replayDetectedOrPrevented -Notes $notes
        return $scenarioRecord
    }
    finally {
        Stop-TrackedProcesses -Processes $processes
        if ($null -eq $scenarioRecord) {
            $scenarioRecord = New-ScenarioRecord -Root $Root -ScenarioName $ScenarioName -ModeName $ModeName -RunIndex $RunIndex -FileSizeBytes $fileSizeBytes -FileSizeMB $RunFileSizeMB -ChunkSizeBytes $chunkSizeBytes -ChunkSizeKB $RunChunkSizeKB -ChunkCount $chunkCount -Result $result -StartedAt $startedAt -EndedAt (Get-Date) -LogDir $logDir -Summary $summary -SummarySeen $summarySeen -CompletedAll $completedAll -FailedZero $failedZero -HashMatch $hashMatch -ScenarioEvidence $scenarioEvidence -AgentSummaries $agentSummaries -VerificationFailures $verificationFailures -InvalidReceipts $invalidReceipts -TargetedAssignments $targetedAssignments -AvoidedAssignments $avoidedAssignments -QuarantineEvents $quarantineEvents -ReassignedAfterFailure $reassignedAfterFailure -ForgedCompletionPrevented $forgedCompletionPrevented -ReplayDetectedOrPrevented $replayDetectedOrPrevented -Notes $notes
        }
        $maliciousScenarios = @('persistent-malicious','tampered-chunk','on-off-malicious','modified-metadata','forged-completion','forge','replay','receipt-replay','agent-impersonation','tamper','mixed-fault','slow-malicious','shared-network-malicious-control')
        $honestOperationalScenarios = @('slow','slow-honest','drop','temporary-timeout','shared-network-degradation','temporary-timeout-recovery','shared-network-malicious-control','stale','stale-chunk','delayed-result','coordinator-restart','domain-loss','mixed-fault','slow-malicious')
        $harnessStatus = if ($scenarioRecord.result -eq 'PASS') { 'PASS' } elseif ($scenarioRecord.result -eq 'FAIL') { 'FAIL' } else { 'ERROR' }
        $systemOutcome = if ($scenarioRecord.completed_all -and $scenarioRecord.failed_zero -and $scenarioRecord.hash_match) { 'COMPLETED' } else { 'FAILED_UNEXPECTEDLY' }
        $expectationMatched = [bool]($scenarioRecord.result -eq 'PASS' -and $systemOutcome -eq 'COMPLETED')
        $securityClassification = if ($ScenarioName -in $maliciousScenarios) { if ($scenarioRecord.scenario_evidence) { 'SECURITY_EVIDENCE_DETECTED' } else { 'SECURITY_EVIDENCE_MISSING' } } else { 'NO_CRYPTOGRAPHIC_FAILURE' }
        $operationalClassification = if ($ScenarioName -in $honestOperationalScenarios) { 'OPERATIONAL_FAILURE_OR_DEGRADATION' } else { 'NORMAL_OR_SECURITY_SCENARIO' }
        $scenarioRecord | Add-Member NoteProperty harness_status $harnessStatus -Force
        $scenarioRecord | Add-Member NoteProperty system_outcome $systemOutcome -Force
        $scenarioRecord | Add-Member NoteProperty expected_outcome 'COMPLETED' -Force
        $scenarioRecord | Add-Member NoteProperty expectation_matched $expectationMatched -Force
        $scenarioRecord | Add-Member NoteProperty security_classification $securityClassification -Force
        $scenarioRecord | Add-Member NoteProperty operational_classification $operationalClassification -Force
        if ($null -ne $faultSchedule) {
            $exposures = Count-LogMatches -Paths @(Get-ChildItem -LiteralPath $logDir -Filter 'agent*.err.log' -File | Select-Object -ExpandProperty FullName) -Pattern 'dropping chunk=.*due to fault injection'
            $postRecoveryCompletions = 0
            $postByAgent = [ordered]@{}
            $timeoutByAgent = [ordered]@{}
            foreach ($affectedID in $faultSchedule.Definition.affected_agents) { $postByAgent[$affectedID] = 0; $timeoutByAgent[$affectedID] = 0 }
            $eventFile = Join-Path $logDir 'events.jsonl'
            if ($null -ne $faultStartAt -and (Test-Path -LiteralPath $eventFile)) {
                $windowEnd = $faultStartAt.AddMilliseconds([int]$faultSchedule.Definition.duration_ms)
                foreach ($eventLine in Get-Content -LiteralPath $eventFile) {
                    try {
                        $eventRecord = $eventLine | ConvertFrom-Json
                        $recordAgent = [string]$eventRecord.agent_id
                        if ($postByAgent.Contains($recordAgent)) {
                            if ($eventRecord.type -eq 'timeout') { $timeoutByAgent[$recordAgent]++ }
                            if ($eventRecord.type -eq 'result' -and $eventRecord.status -eq 'completed') {
                                $eventTime = if ($eventRecord.timestamp -is [DateTime]) { $eventRecord.timestamp.ToUniversalTime() } elseif ($eventRecord.timestamp -is [DateTimeOffset]) { $eventRecord.timestamp.UtcDateTime } else { [DateTimeOffset]::Parse([string]$eventRecord.timestamp, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime }
                                if ($eventTime -ge $windowEnd) { $postByAgent[$recordAgent]++; $postRecoveryCompletions++ }
                            }
                        }
                    } catch { continue }
                }
            }
            $scenarioRecord | Add-Member NoteProperty fault_schedule_digest_sha256 $faultSchedule.Digest -Force
            $scenarioRecord | Add-Member NoteProperty fault_exposure_count $exposures -Force
            $scenarioRecord | Add-Member NoteProperty post_fault_completions $postRecoveryCompletions -Force
            $scenarioRecord | Add-Member NoteProperty fault_timeouts_by_agent $timeoutByAgent -Force
            $scenarioRecord | Add-Member NoteProperty post_fault_completions_by_agent $postByAgent -Force
            $allTimedOut = @($timeoutByAgent.Values | Where-Object { $_ -eq 0 }).Count -eq 0
            $allRecovered = @($postByAgent.Values | Where-Object { $_ -eq 0 }).Count -eq 0
            $exposureStatus = if ($exposures -eq 0 -or -not $allTimedOut) { 'INSUFFICIENT_EXPOSURE' } elseif (-not $allRecovered) { 'EXPOSED_NO_RECOVERY_OBSERVED' } else { 'EXPOSED_WITH_RECOVERY' }
            $scenarioRecord | Add-Member NoteProperty fault_exposure_status $exposureStatus -Force
        }
        if (Test-Path $analysisPath) {
            try {
                $canonical = Get-Content $analysisPath -Raw | ConvertFrom-Json
                $scenarioRecord | Add-Member NoteProperty audit_valid ([bool]($canonical.event_chain_valid -and $canonical.audit_mac_valid)) -Force
                foreach ($metricName in @('original_assignments','retry_attempts','unique_chunks_retried','unnecessary_retries','duplicate_retry_attempts_prevented','cooldown_activations','correlated_degradation_detections','retry_amplification_ratio','retry_duplication_ratio','late_results_received','late_results_accepted','late_results_rejected','agent_eligibility_recoveries')) {
                    if ($canonical.PSObject.Properties.Name -contains $metricName) { $scenarioRecord | Add-Member NoteProperty $metricName $canonical.$metricName -Force }
                }
            } catch { $scenarioRecord | Add-Member NoteProperty audit_valid $false -Force }
        } else { $scenarioRecord | Add-Member NoteProperty audit_valid $false -Force }
        if ($null -ne $ephemeralDataKey -and (Test-Path -LiteralPath $ephemeralDataKey)) { Remove-Item -LiteralPath $ephemeralDataKey -Force }
        Write-ScenarioEvidenceFiles -Record $scenarioRecord -SummaryPath $summaryPath -ResultPath $resultPath
    }
}

$root = Resolve-ProjectRoot -Root $ProjectRoot
Set-Location $root
Import-DeploymentConfig -Path $Config -BoundParameters $PSBoundParameters

$validScenarios = @("normal", "persistent-malicious", "on-off-malicious", "tampered-chunk", "modified-metadata", "stale-chunk", "receipt-replay", "forged-completion", "agent-impersonation", "slow-honest", "temporary-timeout", "shared-network-degradation", "temporary-timeout-recovery", "shared-network-malicious-control", "delayed-result", "mixed-fault", "slow-malicious", "domain-loss", "coordinator-restart", "tamper", "drop", "forge", "slow", "stale", "replay", "all")
$validModes = @("dual-trust-adaptive", "dual-trust-adaptive-repeat3", "verification-driven-fixed", "verification-driven", "performance-only", "verification-only", "proposal-all", "adaptive-targeted", "baseline-shared", "both")
if ($validScenarios -notcontains $Scenario) {
    throw "Invalid scenario '$Scenario'. Allowed values: $($validScenarios -join ', ')"
}
if ($validModes -notcontains $Mode) {
    throw "Invalid mode '$Mode'. Allowed values: $($validModes -join ', ')"
}

if ($FullMatrix -and -not $PSBoundParameters.ContainsKey("Repeat")) {
    $Repeat = 20
} elseif ($Matrix -and -not $PSBoundParameters.ContainsKey("Repeat")) {
    $Repeat = 3
}
if ($Repeat -lt 1) {
    throw "-Repeat must be 1 or greater"
}
if ($RunIndexStart -lt 1) { throw "-RunIndexStart must be positive" }
if ($FileSizeMB -lt 1) {
    throw "-FileSizeMB must be 1 or greater"
}
if ($ChunkSizeKB -lt 1) {
    throw "-ChunkSizeKB must be 1 or greater"
}
if ($AgentCount -lt 1) {
    throw "-AgentCount must be 1 or greater"
}
if ($RetryLimit -lt 1 -or $TickMilliseconds -lt 1 -or $AgentWorkers -lt 1 -or $LeaseMilliseconds -lt 0) {
    throw "-RetryLimit, -TickMilliseconds and -AgentWorkers must be positive; -LeaseMilliseconds cannot be negative"
}
if ($ErasureDataShards -lt 1 -or $ErasureParityShards -lt 1) { throw "erasure shard counts must be positive" }

function ConvertTo-PositiveIntList {
    param([string]$Value, [string]$Name)
    $items = @()
    foreach ($raw in ($Value -split ",")) {
        if ([string]::IsNullOrWhiteSpace($raw)) { continue }
        $parsed = 0
        if (-not [int]::TryParse($raw.Trim(), [ref]$parsed) -or $parsed -lt 1) {
            throw "$Name must be a comma-separated list of positive integers"
        }
        $items += $parsed
    }
    return $items
}

Ensure-Binaries -Root $root
Ensure-NatsServer

$scenarioSet = if ($LargeSmoke) {
    @("normal")
} elseif ($Matrix -or $FullMatrix) {
    Get-MatrixScenarios -ScenarioList $Scenarios
} elseif ($Scenario -eq "all") {
    @("normal", "persistent-malicious", "on-off-malicious", "tampered-chunk", "modified-metadata", "stale-chunk", "receipt-replay", "forged-completion", "agent-impersonation", "slow-honest", "temporary-timeout", "shared-network-degradation", "delayed-result")
} else {
    @($Scenario)
}

$modes = if ($LargeSmoke) {
    @("dual-trust-adaptive")
} elseif ($Matrix -or $FullMatrix -or $Mode -eq "proposal-all") {
    @("performance-only", "verification-only", "verification-driven-fixed", "dual-trust-adaptive")
} elseif ($Mode -eq "both") {
    @("adaptive-targeted", "baseline-shared")
} else {
    @($Mode)
}

$fileSizesMB = if (-not [string]::IsNullOrWhiteSpace($FileSizesMB)) {
    @(ConvertTo-PositiveIntList -Value $FileSizesMB -Name "-FileSizesMB")
} elseif ($FullMatrix) {
    @(64, 256, 1024)
} elseif ($LargeSmoke) {
    @(16, 64)
} else {
    @($FileSizeMB)
}
$chunkSizesKB = if (-not [string]::IsNullOrWhiteSpace($ChunkSizesKB)) {
    @(ConvertTo-PositiveIntList -Value $ChunkSizesKB -Name "-ChunkSizesKB")
} elseif ($FullMatrix) {
    @(64, 256, 1024, 4096)
} else {
    @($ChunkSizeKB)
}
$agentCountSet = if (-not [string]::IsNullOrWhiteSpace($AgentCounts)) {
    @(ConvertTo-PositiveIntList -Value $AgentCounts -Name "-AgentCounts")
} elseif ($FullMatrix) {
    @(2, 4, 8)
} else {
    @($AgentCount)
}
$effectiveRepeat = if ($LargeSmoke) { 1 } else { $Repeat }

$benchmarkID = New-BenchmarkID -ScenarioName $Scenario -ModeName $Mode -RepeatCount $Repeat
$matrixID = if ($Matrix -or $FullMatrix) { New-MatrixID -RepeatCount $Repeat } else { "" }
$results = @()
foreach ($modeName in $modes) {
    foreach ($scenarioName in $scenarioSet) {
        foreach ($sizeMB in $fileSizesMB) {
            foreach ($runChunkSizeKB in $chunkSizesKB) {
                foreach ($runAgentCount in $agentCountSet) {
                    for ($runIndex = $RunIndexStart; $runIndex -lt ($RunIndexStart + $effectiveRepeat); $runIndex++) {
                        Write-Host "Running Stage 5 live scenario: $scenarioName mode=$modeName run=$runIndex/$effectiveRepeat file=${sizeMB}MB chunk=${runChunkSizeKB}KB agents=$runAgentCount jetstream=$JetStream"
                        $results += Invoke-Scenario -Root $root -ScenarioName $scenarioName -ModeName $modeName -RunIndex $runIndex -RunFileSizeMB $sizeMB -RunChunkSizeKB $runChunkSizeKB -Nats $NatsUrl -ReceiverListenAddress $ReceiverListen -ReceiverBaseUrl $ReceiverUrl -SharedSecret $Secret -Timeout $TimeoutSeconds -UseJetStream ([bool]$JetStream) -RequestedAgentCount $runAgentCount -BaseSeed $Seed -RunExperimentID $ExperimentID -RunLeaseMilliseconds $LeaseMilliseconds -RunRetryLimit $RetryLimit -RunTickMilliseconds $TickMilliseconds -RunAgentWorkers $AgentWorkers -RunStorageProfile $StorageProfile -RunVerificationMode $VerificationMode -RunErasureDataShards $ErasureDataShards -RunErasureParityShards $ErasureParityShards -RunAgentInventory $AgentInventory -RunAgentInventorySecretFile $AgentInventorySecretFile -RunInputContentSeed $InputContentSeed
                    }
                }
            }
        }
    }
}

Write-Host ""
Write-Host "Scenario | Mode | Run | Result | FileMB | ChunkKB | Chunks | CompletedAll | FailedZero | HashMatch | Evidence | DurationMs | ThroughputMbps | Requeues | Timeouts | Log Folder"
Write-Host "---------|------|-----|--------|--------|---------|--------|--------------|------------|-----------|----------|------------|----------------|----------|----------|-----------"
foreach ($row in $results) {
    Write-Host ("{0,-8} | {1,-17} | {2,-3} | {3,-12} | {4,-6} | {5,-7} | {6,-6} | {7,-12} | {8,-10} | {9,-9} | {10,-8} | {11,-10} | {12,-14} | {13,-8} | {14,-8} | {15}" -f $row.scenario, $row.mode, $row.run_index, $row.result, $row.file_size_mb, $row.chunk_size_kb, $row.chunk_count, $row.completed_all, $row.failed_zero, $row.hash_match, $row.scenario_evidence, $row.duration_ms, $row.throughput_mbps, $row.requeues, $row.timeouts, $row.log_folder)
}

$aggregatePaths = Write-AggregateEvidenceFiles -Root $root -Records $results
Write-Host ""
Write-Host "CSV summary: $($aggregatePaths.CsvPath)"
Write-Host "Markdown summary: $($aggregatePaths.MarkdownPath)"

if (-not ($Matrix -or $FullMatrix) -and ($Repeat -gt 1 -or $Mode -eq "both" -or $Mode -eq "proposal-all")) {
    $benchmarkPaths = Write-BenchmarkFiles -Root $root -Records $results -BenchmarkID $benchmarkID
    Write-Host ""
    Write-Host "Benchmark ID: $benchmarkID"
    Write-Host "Benchmark CSV: $($benchmarkPaths.CsvPath)"
    Write-Host "Benchmark history: $($benchmarkPaths.HistoryPath)"
    Write-Host "Benchmark report: $($benchmarkPaths.MarkdownPath)"
}

if ($Matrix -or $FullMatrix) {
    $matrixPaths = Write-MatrixFiles -Root $root -Records $results -MatrixID $matrixID
    Write-Host ""
    Write-Host "Matrix ID: $matrixID"
    Write-Host "Matrix CSV: $($matrixPaths.CsvPath)"
    Write-Host "Matrix history: $($matrixPaths.HistoryPath)"
    Write-Host "Matrix report: $($matrixPaths.MarkdownPath)"
    Write-Host ""
    Write-Host "Matrix Aggregate"
    Write-Host "Scenario | Mode | Runs | Passes | Failures | Manual | AvgRequeues | AvgTimeouts"
    Write-Host "---------|------|------|--------|----------|--------|-------------|------------"
    foreach ($group in ($results | Group-Object -Property scenario, mode)) {
        $rows = @($group.Group)
        $passes = @($rows | Where-Object { $_.result -eq "PASS" }).Count
        $failures = @($rows | Where-Object { $_.result -eq "FAIL" }).Count
        $manual = @($rows | Where-Object { $_.result -eq "MANUAL_CHECK" }).Count
        Write-Host ("{0,-8} | {1,-17} | {2,-4} | {3,-6} | {4,-8} | {5,-6} | {6,-11} | {7}" -f $rows[0].scenario, $rows[0].mode, $rows.Count, $passes, $failures, $manual, (Get-Average -Rows $rows -Property requeues), (Get-Average -Rows $rows -Property timeouts))
    }
}

if ($LargeSmoke) {
    $largeSmokePaths = Write-LargeSmokeFiles -Root $root -Records $results
    Write-Host ""
    Write-Host "Large smoke CSV: $($largeSmokePaths.CsvPath)"
    Write-Host "Large smoke report: $($largeSmokePaths.MarkdownPath)"
}
