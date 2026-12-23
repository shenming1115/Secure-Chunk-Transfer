function New-FaultSchedule {
    param([string]$ScenarioName, [int64]$RunSeed)
    if ($ScenarioName -notin @('temporary-timeout-recovery','shared-network-malicious-control')) { return $null }
    $duration = 2500 + (200 * [int]($RunSeed % 3))
    $affected = if ($ScenarioName -eq 'temporary-timeout-recovery') { @('temporary-agent') } else { @('network-agent-a','network-agent-b') }
    $definition = [ordered]@{
        schema_version = 1
        scenario = $ScenarioName
        seed = $RunSeed
        onset_ms = 1500
        duration_ms = $duration
        affected_agents = $affected
        drop_rate = 1.0
        tamper_rate = 0.0
        malicious_control = if ($ScenarioName -eq 'shared-network-malicious-control') { [ordered]@{agent_id='on-off-agent';period=4;malicious_tasks=1} } else { $null }
        boundary = 'local_agent_transport_fault_emulation_not_real_network_loss'
    }
    $canonical = ConvertTo-Json -InputObject $definition -Depth 6 -Compress
    $sha=[Security.Cryptography.SHA256]::Create()
    try { $digest=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($canonical))) -replace '-','').ToLowerInvariant() } finally { $sha.Dispose() }
    return [pscustomobject]@{ Definition=$definition; Digest=$digest }
}
