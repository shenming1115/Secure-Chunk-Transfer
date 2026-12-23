param(
    [Parameter(Mandatory=$true)][string]$Config,
    [switch]$Probe,
    [string]$ExpectedBinaryManifest = '',
    [string]$OutFile = ''
)
$ErrorActionPreference='Stop'
$configPath=(Resolve-Path -LiteralPath $Config).Path
$vm=Get-Content -LiteralPath $configPath -Raw|ConvertFrom-Json
if($vm.schema_version -ne 1 -or $vm.environment -ne 'independent-linux-vms'){throw 'VM campaign schema/environment mismatch'}
if(@($vm.agents).Count -lt 3){throw 'At least three independent Agent VMs are required'}
$nodes=@($vm.sender_coordinator,$vm.receiver,$vm.nats)+@($vm.agents)
$hosts=@()
foreach($node in $nodes){
    $dataHost=[string]$node.data_host;$sshTarget=[string]$node.ssh_target
    if($dataHost -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]*$' -or $sshTarget -notmatch '^[A-Za-z0-9_.-]+@[A-Za-z0-9][A-Za-z0-9.-]*$') {throw 'Invalid VM data host or SSH target'}
    if($dataHost -match '(^|\.)(localhost|example|invalid)(\.|$)|^127\.|^0\.|^169\.254\.|^::1$' -or $dataHost -like '*.example.invalid'){throw "Unprovisioned or loopback VM host: $dataHost"}
    $hosts+=$dataHost
    if(($sshTarget -split '@')[-1] -ne $dataHost){throw "SSH and data-plane host differ for $dataHost"}
}
if(@($hosts|Select-Object -Unique).Count -ne $hosts.Count){throw 'Every listed VM role must have an independent data host'}
if(@($vm.agents|Select-Object -ExpandProperty agent_id -Unique).Count -ne @($vm.agents).Count){throw 'Agent identities must be unique'}
foreach($agentNode in @($vm.agents)){if([string]$agentNode.agent_id -notmatch '^[A-Za-z0-9][A-Za-z0-9_-]{1,63}$'){throw 'Unsafe or missing Agent ID'}}
foreach($pair in @(@('sender_url','https',$vm.sender_coordinator.data_host),@('receiver_url','https',$vm.receiver.data_host),@('nats_url','tls',$vm.nats.data_host))){
    $uri=[uri]([string]$vm.($pair[0]))
    if($uri.Scheme -ne $pair[1] -or $uri.Host -ne $pair[2] -or $uri.UserInfo){throw "Insecure or mismatched $($pair[0])"}
}
if([string]$vm.remote_binary_dir -notmatch '^/[A-Za-z0-9/._-]+$' -or [string]$vm.remote_ca_file -notmatch '^/[A-Za-z0-9/._-]+$' -or [string]$vm.remote_data_interface -notmatch '^[A-Za-z0-9_.:-]+$'){throw 'Unsafe remote binary/CA path or data interface'}
$report=[ordered]@{schema_version=1;validated_at_utc=[DateTime]::UtcNow.ToString('o');configuration=$configPath;environment='independent-linux-vms';structural_validation='passed';probe_status='not_requested';nodes=@()}
if($Probe){
    if(-not $ExpectedBinaryManifest){throw 'ExpectedBinaryManifest is required for a remote probe'}
    $expected=(Get-Content -LiteralPath (Resolve-Path -LiteralPath $ExpectedBinaryManifest).Path -Raw|ConvertFrom-Json).sha256
    $report.probe_status='running'
    for($nodeIndex=0;$nodeIndex -lt $nodes.Count;$nodeIndex++){
        $node=$nodes[$nodeIndex]
        $target=[string]$node.ssh_target
        $binaryNames=if($nodeIndex -eq 0){@('sender','coordinator')}elseif($nodeIndex -eq 1){@('receiver')}elseif($nodeIndex -eq 2){@('nats-server')}else{@('agent')}
        $binaryPaths=@($binaryNames|ForEach-Object {if($_ -eq 'nats-server'){'/usr/local/bin/nats-server'}else{"$($vm.remote_binary_dir)/$_"}})
        foreach($binaryName in $binaryNames){if([string]$expected.$binaryName -notmatch '^[A-Fa-f0-9]{64}$'){throw "Expected binary hash missing for $binaryName"}}
        $remote="hostname -f; cat /etc/machine-id; date -u +%Y-%m-%dT%H:%M:%S.%NZ; timedatectl show -p NTPSynchronized --value; test -r $($vm.remote_ca_file) && sha256sum $($binaryPaths -join ' ')"
        $before=[DateTime]::UtcNow
        $lines=@(& ssh -o BatchMode=yes -o ConnectTimeout=5 -- $target $remote 2>&1)
        $after=[DateTime]::UtcNow
        if($LASTEXITCODE -ne 0 -or $lines.Count -lt (4+$binaryNames.Count)){throw "SSH, CA, or binary preflight failed for $target; no VM evidence was created"}
        $machineID=[string]$lines[1]
        if($machineID -notmatch '^[a-fA-F0-9]{32}$'){throw "Missing valid Linux machine ID on $target"}
        if(@($report.nodes|Where-Object machine_id -eq $machineID).Count){throw "Two configured roles report the same machine ID: $target"}
        $binaryHashes=[ordered]@{}
        for($binaryIndex=0;$binaryIndex -lt $binaryNames.Count;$binaryIndex++){
            $binaryName=$binaryNames[$binaryIndex];$got=([string]$lines[4+$binaryIndex] -split '\s+')[0]
            if($got -ne [string]$expected.$binaryName){throw "Binary hash mismatch for $binaryName on $target"}
            $binaryHashes[$binaryName]=$got
        }
        if([string]$lines[3] -ne 'yes'){throw "UTC synchronization unavailable on $target"}
        $remoteUTC=([DateTime]::Parse([string]$lines[2])).ToUniversalTime()
        $midpoint=$before.AddTicks([int64](($after-$before).Ticks/2))
        $report.nodes+=@([ordered]@{ssh_target=$target;data_host=$node.data_host;reported_hostname=$lines[0];machine_id=$machineID;remote_utc=$lines[2];ntp_synchronized=$lines[3];round_trip_ms=[Math]::Round(($after-$before).TotalMilliseconds);clock_offset_ms=[Math]::Round(($remoteUTC-$midpoint).TotalMilliseconds);clock_uncertainty_ms=[Math]::Round(($after-$before).TotalMilliseconds/2);binary_sha256=$binaryHashes})
    }
    $report.probe_status='passed'
}
if($OutFile){$report|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $OutFile -Encoding UTF8}
Write-Host "VM preflight: $($report.structural_validation); remote probe: $($report.probe_status)"
