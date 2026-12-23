param([string]$PilotMatrix = '')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'fault-schedule.ps1')
foreach($scenario in @('temporary-timeout-recovery','shared-network-malicious-control')){
    $a=New-FaultSchedule -ScenarioName $scenario -RunSeed 24019566
    $b=New-FaultSchedule -ScenarioName $scenario -RunSeed 24019566
    $c=New-FaultSchedule -ScenarioName $scenario -RunSeed 24020566
    if($a.Digest -ne $b.Digest -or $a.Digest -eq $c.Digest){throw "non-deterministic or unpaired schedule for $scenario"}
    if($a.Definition.duration_ms -le 0 -or $a.Definition.onset_ms -lt 0 -or $a.Definition.drop_rate -ne 1){throw "invalid fault schedule for $scenario"}
    if($a.Definition.boundary -ne 'local_agent_transport_fault_emulation_not_real_network_loss'){throw 'missing local-only boundary'}
}
if($PilotMatrix){
    $matrix=(Resolve-Path -LiteralPath $PilotMatrix).Path
    $schedule=Import-Csv (Join-Path $matrix 'randomized-schedule.csv')
    foreach($group in $schedule|Group-Object scenario,repetition){
        if(@($group.Group|Select-Object -ExpandProperty fault_schedule_digest_sha256 -Unique).Count -ne 1){throw "mode schedule mismatch: $($group.Name)"}
        if(@($group.Group).Count -ne 4){throw "missing original mode: $($group.Name)"}
    }
    $runs=Import-Csv (Join-Path $matrix 'fault-run-level.csv')
    foreach($run in $runs){
        $planned=@($schedule|Where-Object {$_.scenario -eq $run.scenario -and $_.mode -eq $run.mode -and $_.repetition -eq $run.run_index})
        if($planned.Count -ne 1 -or $planned[0].fault_schedule_digest_sha256 -ne $run.schedule_digest){throw "raw schedule mismatch: $($run.scenario) $($run.mode) $($run.run_index)"}
    }
}
Write-Host 'Fault schedule determinism, pairing, and pilot raw-digest checks passed.'
