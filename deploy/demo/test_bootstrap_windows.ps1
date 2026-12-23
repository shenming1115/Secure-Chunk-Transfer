# Pure local tests: no host configuration is read or changed. A public test key is
# constructed from fixed non-secret bytes; no private key is generated or opened.
param([string] $BootstrapScript)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
. $BootstrapScript
$count=0
function Assert-Equal($A,$B,[string]$Why) { if ($A -cne $B) { throw "ASSERT: $Why" }; $script:count++ }
function Assert-True([bool]$A,[string]$Why) { if (-not $A) { throw "ASSERT: $Why" }; $script:count++ }
function Assert-Throws([scriptblock]$Body,[string]$Why) { $thrown=$false; try { & $Body | Out-Null } catch { $thrown=$true }; Assert-True $thrown $Why }
$alg=[Text.Encoding]::ASCII.GetBytes('ssh-ed25519')
$blob=New-Object byte[] (4+$alg.Length+4+32)
$blob[3]=$alg.Length; [Array]::Copy($alg,0,$blob,4,$alg.Length); $blob[7+$alg.Length]=32
for ($i=0;$i -lt 32;$i++) { $blob[8+$alg.Length+$i]=[byte]($i+1) }
$key='ssh-ed25519 '+[Convert]::ToBase64String($blob)
$c=[pscustomobject]@{version=1;id='r3';host='192.0.2.33';dc_ip='192.0.2.10';ssh_port=2222;receiver_port=9101;user='capdemo';workdir='C:\CapstoneDemo\receivers\r3';authorized_public_key_files=@('C:\PublicInput\demo.pub');administrator_public_key_files=@();rdp_tunnel_only=$false;host_public_keys=@($key);enrollment_verified=$false}
Assert-Equal (ConvertTo-PublicKey ($key+' harmless-comment')) $key 'public key canonicalization'
Assert-Throws { ConvertTo-PublicKey ('command="echo nope" '+$key) } 'authorized_keys options rejected'
Assert-Throws { ConvertTo-PublicKey 'ssh-rsa !!!!' } 'bad public base64 rejected'
Assert-Throws { ConvertTo-PublicKey ($key.Replace('ssh-ed25519','ssh-rsa')) } 'blob type mismatch rejected'
Assert-True ((Get-PublicFingerprint $key) -cmatch '^SHA256:[A-Za-z0-9+/]{43}$') 'unpadded SHA256 fingerprint'
foreach ($ip in @('127.0.0.1','0.0.0.0','224.0.0.1','169.254.0.1','192.0.2.033','::1')) { Assert-Throws { Assert-IPv4 $ip } ('bad address '+$ip) }
Assert-IPv4 '192.0.2.33'; $count++
$code=Get-Registration $c @($key)
$envelope=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($code.Substring(9)))|ConvertFrom-Json
Assert-Equal ((@($envelope.PSObject.Properties.Name)|Sort-Object)-join ',') 'payload,sha256,version' 'exact envelope schema'
$payload=[Convert]::FromBase64String($envelope.payload)
$sha=[Security.Cryptography.SHA256]::Create(); try {$h=([BitConverter]::ToString($sha.ComputeHash($payload))).Replace('-','').ToLowerInvariant()} finally {$sha.Dispose()}
Assert-Equal $h $envelope.sha256 'checksum of raw UTF8 payload'
$data=[Text.Encoding]::UTF8.GetString($payload)|ConvertFrom-Json
Assert-Equal ((@($data.PSObject.Properties.Name)|Sort-Object)-join ',') 'host,host_keys,id,os,receiver_port,ssh_port,user,workdir' 'exact data schema'
Assert-Equal $data.host_keys[0].public_key $key 'registration uses only supplied public blob'
Assert-Equal $data.host_keys[0].fingerprint (Get-PublicFingerprint $key) 'registration fingerprint'
Assert-Throws { Get-Registration $c @($key,$key) } 'duplicate host keys rejected'
$before="# existing manual setup`r`nPort 22`r`nPort 2222`r`nMatch User capdemo`r`n    AuthorizedKeysFile __PROGRAMDATA__/ssh/capdemo_authorized_keys`r`n"
$same=Get-SshCandidate $before $c 'prepare'
Assert-Equal $same $before 'manual matching SSH config unchanged'
Assert-Equal (Get-SshCandidate $same $c 'prepare') $same 'prepare candidate idempotent'
$fresh=Get-SshCandidate '# fresh OpenSSH defaults' $c 'prepare'
Assert-True ($fresh.IndexOf('Port 22') -lt $fresh.IndexOf('Match User')) 'original implicit port retained globally'
Assert-True ($fresh.IndexOf('Port 2222') -lt $fresh.IndexOf('Match User')) 'new port outside Match block'
Assert-Equal ([regex]::Matches($fresh,'(?m)^Match User capdemo\r?$').Count) 1 'exactly one Match block'
$locked=Get-SshCandidate $before $c 'lockdown'
Assert-True ($locked -notmatch '(?m)^Port 22\r?$') 'lockdown removes old listener'
Assert-True ($locked -match '(?m)^PasswordAuthentication no\r?$') 'lockdown disables passwords'
Assert-Equal (Get-SshCandidate $locked $c 'lockdown') $locked 'lockdown candidate idempotent'
Assert-Throws { Get-SshCandidate ($before.Replace('capdemo_authorized_keys','different_keys')) $c 'prepare' } 'conflicting existing Match rejected'
Assert-Throws { Get-SshCandidate ($before+"Match User capdemo`r`n AuthorizedKeysFile __PROGRAMDATA__/ssh/capdemo_authorized_keys`r`n") $c 'prepare' } 'duplicate Match rejected'
Assert-Throws { Get-SshCandidate "Include C:\other.conf`r`n" $c 'prepare' } 'opaque included config rejected'
Assert-Throws { Get-SshCandidate "Match User capdemo,other`r`n AuthorizedKeysFile __PROGRAMDATA__/ssh/capdemo_authorized_keys`r`n" $c 'prepare' } 'ambiguous Match rejected'
Assert-Throws { Get-SshCandidate "Port 2222`r`nMatch User someoneelse`r`n PasswordAuthentication yes`r`n" $c 'lockdown' } 'password-enabling Match blocks cannot bypass lockdown'
$owner='S-1-5-21-101-102-103-1001'
$good=[Security.AccessControl.RawSecurityDescriptor]::new(('O:'+$owner+'D:P(A;OICI;FA;;;'+$owner+')(A;OICI;FA;;;SY)'))
$bad=[Security.AccessControl.RawSecurityDescriptor]::new(('O:'+$owner+'D:P(A;OICI;FA;;;'+$owner+')(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'))
$inherited=[Security.AccessControl.RawSecurityDescriptor]::new(('O:'+$owner+'D:AI(A;OICI;FA;;;'+$owner+')(A;OICI;FA;;;SY)'))
$meta=[pscustomobject]@{Exists=$true;Attributes=[IO.FileAttributes]::Directory}
Assert-True (Test-Descriptor $good @($owner,'S-1-5-18') $owner $true) 'matching protected workdir descriptor accepted'
Assert-True (-not(Test-Descriptor $bad @($owner,'S-1-5-18') $owner $true)) 'extra administrator ACE rejected without rewriting ACL'
Assert-True (-not(Test-Descriptor $inherited @($owner,'S-1-5-18') $owner $true)) 'unprotected descriptor rejected'
Assert-Equal (Get-WorkdirDecision $meta $true (Test-Descriptor $good @($owner,'S-1-5-18') $owner $true)) 'SKIP' 'manual correct workdir yields no write action'
Assert-Throws { Get-WorkdirDecision $meta $true (Test-Descriptor $bad @($owner,'S-1-5-18') $owner $true) } 'manual differing workdir stops rather than rewriting'
$trustedAdmin='S-1-5-21-101-102-103-2001'
$trustedOwners=@('S-1-5-18','S-1-5-32-544',$trustedAdmin)
foreach ($authOwner in $trustedOwners) {
    $authDescriptor=[Security.AccessControl.RawSecurityDescriptor]::new(('O:'+$authOwner+'D:P(A;;FA;;;SY)(A;;FA;;;BA)'))
    Assert-True (Test-Descriptor $authDescriptor @('S-1-5-18','S-1-5-32-544') $trustedOwners $false) 'matching authorization file accepts trusted SID owner without rewriting it'
}
$untrustedAuth=[Security.AccessControl.RawSecurityDescriptor]::new(('O:'+$owner+'D:P(A;;FA;;;SY)(A;;FA;;;BA)'))
Assert-True (-not(Test-Descriptor $untrustedAuth @('S-1-5-18','S-1-5-32-544') $trustedOwners $false)) 'dedicated nonadmin owner of authorization file rejected'
Assert-True (-not(Test-Descriptor $good @($owner,'S-1-5-18') $trustedOwners $true)) 'workdir does not inherit authorization owner relaxation'
$savedMetadata=${function:Get-CheckedPathMetadata}
function Get-CheckedPathMetadata([string] $Path) { return [pscustomobject]@{Exists=($Path -eq 'C:\');Attributes=[IO.FileAttributes]::Directory} }
Assert-Equal ((@(Get-ParentCreationPlan $c.workdir)) -join '|') 'C:\CapstoneDemo|C:\CapstoneDemo\receivers' 'missing parents planned from outermost to innermost without mutations'
function Get-CheckedPathMetadata([string] $Path) { return [pscustomobject]@{Exists=$true;Attributes=[IO.FileAttributes]::Directory} }
Assert-Equal (@(Get-ParentCreationPlan $c.workdir).Count) 0 'existing parent tree has no creation or ACL actions'
Set-Item -Path Function:Get-CheckedPathMetadata -Value $savedMetadata
$savedAssert=${function:Assert-NoReparse}
function Assert-NoReparse([string] $Path) { return $Path }
function Get-CheckedPathMetadata([string] $Path) { return [pscustomobject]@{Exists=$false;Attributes=0} }
Assert-Equal (Get-HostKeyPairPlan '# fresh defaults' 'C:\PublicFixture') 'GENERATE' 'fresh missing host keys planned for local generation'
function Get-CheckedPathMetadata([string] $Path) { return [pscustomobject]@{Exists=$true;Attributes=0} }
Assert-Equal (Get-HostKeyPairPlan '# manual existing defaults' 'C:\PublicFixture') 'RETAIN' 'existing host keys retained without generation'
function Get-CheckedPathMetadata([string] $Path) { return [pscustomobject]@{Exists=(-not $Path.EndsWith('.pub'));Attributes=0} }
Assert-Throws { Get-HostKeyPairPlan '# incomplete defaults' 'C:\PublicFixture' } 'private without public counterpart stops without reading private bytes'
Set-Item -Path Function:Get-CheckedPathMetadata -Value $savedMetadata
Set-Item -Path Function:Assert-NoReparse -Value $savedAssert
# Compile the read-only native inspection code without invoking any API or token
# privilege change on this workstation. Actual privileged inspection requires VM.
Add-Type -TypeDefinition $BootstrapReadOnlyNativeSource
Assert-True ([bool]('CapstoneBootstrap.ReadOnlyBackupInspection' -as [type])) 'read-only backup inspector compiles on Windows PowerShell5.1'
$publicConfig=Join-Path ([IO.Path]::GetTempPath()) ('capdemo-public-sshd-test-'+[Guid]::NewGuid().ToString('N')+'.conf')
$originalBytes=[byte[]]@(35,32,111,108,100,13,10)
function Test-SshdReject { $global:LASTEXITCODE=19 }
try {
    [IO.File]::WriteAllBytes($publicConfig,$originalBytes)
    Assert-Throws { Write-ValidatedSshConfig $publicConfig ([Text.Encoding]::ASCII.GetString($originalBytes)) 'proposed public configuration' 'Test-SshdReject' } 'failed sshd validator stops without service restart'
    Assert-Equal ([Convert]::ToBase64String([IO.File]::ReadAllBytes($publicConfig))) ([Convert]::ToBase64String($originalBytes)) 'failed validation restores original raw bytes including CRLF'
} finally { if (Test-Path -LiteralPath $publicConfig) { Remove-Item -LiteralPath $publicConfig -Force } }
# Exercise production descriptor construction with in-memory doubles. Neither
# icacls nor SetAccessControl reaches the filesystem; inspect Framework flags.
$savedAcl=${function:Test-PrivateAcl}; $savedAssert=${function:Assert-NoReparse}
$fakeItem=[pscustomobject]@{}
$fakeItem|Add-Member ScriptMethod SetAccessControl { param($Descriptor) $script:CapturedDescriptor=$Descriptor }
$script:OwnerMockCalls=0
function Get-Item { param([string]$LiteralPath,[switch]$Force) return $fakeItem }
function icacls.exe { param([Parameter(ValueFromRemainingArguments=$true)][object[]]$Arguments) $script:OwnerMockCalls++; $global:LASTEXITCODE=0 }
function Assert-NoReparse([string] $Path) { return $Path }
function Test-PrivateAcl { return $true }
$binding=[Reflection.BindingFlags]::Instance -bor [Reflection.BindingFlags]::NonPublic
$ownerFlag=[Security.AccessControl.ObjectSecurity].GetField('_ownerModified',$binding)
$accessFlag=[Security.AccessControl.ObjectSecurity].GetField('_daclModified',$binding)
try {
    foreach ($directory in @($false,$true)) {
        Set-FreshPrivateAcl 'C:\PublicFixture\unused' @($owner,'S-1-5-18') $owner $directory
        Assert-True (-not [bool]$ownerFlag.GetValue($script:CapturedDescriptor)) 'production fresh descriptor leaves OwnerModified false after owner-first icacls'
        Assert-True ([bool]$accessFlag.GetValue($script:CapturedDescriptor)) 'production fresh descriptor marks DACL modified'
    }
    Set-FreshParentAcl 'C:\PublicFixture\unused' $owner
    Assert-True (-not [bool]$ownerFlag.GetValue($script:CapturedDescriptor)) 'new parent DACL descriptor does not redundantly reassign owner'
    Assert-Equal $script:OwnerMockCalls 3 'one owner-first call per fresh file/directory/parent action'
} finally {
    Remove-Item Function:Get-Item
    Remove-Item Function:icacls.exe
    Set-Item -Path Function:Test-PrivateAcl -Value $savedAcl
    Set-Item -Path Function:Assert-NoReparse -Value $savedAssert
}
$rule=[pscustomobject]@{Direction='Inbound';Action='Allow';Enabled='True';Profile='Any'}
$port=[pscustomobject]@{Protocol='TCP';LocalPort='9101'}; $address=[pscustomobject]@{RemoteAddress='192.0.2.10'}
Assert-True (Test-FirewallSpec $rule $port $address 9101 '192.0.2.10') 'matching existing manual firewall accepted'
$address.RemoteAddress='Any'; Assert-True (-not(Test-FirewallSpec $rule $port $address 9101 '192.0.2.10')) 'broad receiver rule rejected'
$address.RemoteAddress='192.0.2.10'; $port.LocalPort=9999; Assert-True (-not(Test-FirewallSpec $rule $port $address 9101 '192.0.2.10')) 'different port rejected'
$port.LocalPort=2222; Assert-True (Test-FirewallSpec $rule $port $address 2222 'Any' '192.0.2.10') 'DC-restricted manual SSH rule adopted without broadening'
Assert-True (Test-PortContains @('9000-9200') 9101) 'broad receiver port range detected'
Assert-True (Test-PortContains @('Any') 9101) 'Any receiver port exposure detected'
Assert-True (-not(Test-PortContains @('22','3389') 9101)) 'unrelated ports do not match receiver'
$icmp=[pscustomobject]@{Protocol='ICMPv4';IcmpType='8'}
Assert-True (Test-IcmpSpec $rule $icmp $address '192.0.2.10') 'DC-only MTU echo rule accepted'
$icmp.IcmpType='Any'; Assert-True (-not(Test-IcmpSpec $rule $icmp $address '192.0.2.10')) 'broad ICMP type rejected'
$icmp.IcmpType='8'; $address.RemoteAddress='Any'; Assert-True (-not(Test-IcmpSpec $rule $icmp $address '192.0.2.10')) 'broad ICMP source rejected'
# Override ALL host-facing operations with throw-only test doubles. Preview must
# complete both phases without reaching them, even as a non-administrator.
foreach ($name in @('Get-Service','Get-LocalUser','Get-WindowsCapability','Get-NetFirewallRule','Set-Service','Restart-Service','Start-Service','New-LocalUser','New-NetFirewallRule','Set-ItemProperty','Set-FreshPrivateAcl','Get-HostPublicKeys')) {
    Set-Item -Path ('Function:'+ $name) -Value { throw 'Host operation reached by dry-run' }
}
$prepare=@(Invoke-Bootstrap $c 'prepare' $true $false)
$lockdown=@(Invoke-Bootstrap $c 'lockdown' $true $false)
Assert-True (($prepare -join "`n") -match 'retaining existing login') 'prepare dry-run retains previous access'
Assert-True (($lockdown -join "`n") -match 'YES') 'lockdown dry-run shows confirmation'
Assert-True (($prepare -join "`n") -match 'DRY_RUN_REGISTRATION_NOT_FOR_ENROLL') 'dry-run fixture clearly not actual registration'
Write-Output ('WINDOWS_BOOTSTRAP_PURE_TESTS_PASS '+$count)
