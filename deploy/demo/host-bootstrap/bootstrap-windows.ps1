# Run locally from an elevated Windows PowerShell 5.1 console. Never via demo.py.
# Dry-run reads only this JSON configuration and explicitly supplied public fixtures.
[CmdletBinding()]
param(
    [string] $Config,
    [ValidateSet('prepare','lockdown')][string] $Phase = 'prepare',
    [Alias('dry-run','-dry-run')][switch] $DryRun,
    [switch] $Yes
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# Read-only inspection lets an elevated administrator verify an existing workdir
# whose DACL intentionally excludes Administrators. No ownership/DACL is changed.
# The token privilege is scoped to each read and restored even after a failure.
$BootstrapReadOnlyNativeSource = @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
namespace CapstoneBootstrap {
    public sealed class ReadOnlyMetadata {
        public byte[] Descriptor;
        public uint Attributes;
    }
    public static class ReadOnlyBackupInspection {
        [StructLayout(LayoutKind.Sequential)] struct LUID { public uint Low; public int High; }
        [StructLayout(LayoutKind.Sequential)] struct PRIVILEGES { public uint Count; public LUID Id; public uint Attributes; }
        [StructLayout(LayoutKind.Sequential)] struct FILETIME { public uint Low; public uint High; }
        [StructLayout(LayoutKind.Sequential)] struct FILEINFO {
            public uint Attributes; public FILETIME Creation, Access, Write;
            public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }
        [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", SetLastError=true)] static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
        [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr p, uint access, out IntPtr token);
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool LookupPrivilegeValue(string system, string name, out LUID id);
        [DllImport("advapi32.dll", SetLastError=true)] static extern bool AdjustTokenPrivileges(IntPtr token, bool disable, ref PRIVILEGES requested, int size, out PRIVILEGES previous, out int returned);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h, out FILEINFO info);
        [DllImport("advapi32.dll")] static extern uint GetSecurityInfo(SafeFileHandle h, int type, uint information, out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
        [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
        public static ReadOnlyMetadata Read(string path) {
            IntPtr token=IntPtr.Zero, descriptor=IntPtr.Zero;
            PRIVILEGES previous=new PRIVILEGES(); bool adjusted=false;
            Exception failure=null; ReadOnlyMetadata result=null;
            try {
                if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) throw new Win32Exception();
                LUID id; if (!LookupPrivilegeValue(null,"SeBackupPrivilege",out id)) throw new Win32Exception();
                PRIVILEGES enabled=new PRIVILEGES {Count=1, Id=id, Attributes=2}; int returned;
                if (!AdjustTokenPrivileges(token,false,ref enabled,Marshal.SizeOf(typeof(PRIVILEGES)),out previous,out returned)) throw new Win32Exception();
                adjusted=true;
                int error=Marshal.GetLastWin32Error(); if (error!=0) throw new Win32Exception(error);
                // READ_CONTROL | FILE_READ_ATTRIBUTES, never write, never follow
                // a reparse point, and support directories via BACKUP_SEMANTICS.
                using (SafeFileHandle file=CreateFile(path,0x00020080,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero)) {
                    if (file.IsInvalid) throw new Win32Exception();
                    FILEINFO info; if (!GetFileInformationByHandle(file,out info)) throw new Win32Exception();
                    if ((info.Attributes & 0x400)!=0) throw new InvalidOperationException("Reparse point rejected during read-only backup inspection");
                    IntPtr owner,group,dacl,sacl;
                    uint status=GetSecurityInfo(file,1,5,out owner,out group,out dacl,out sacl,out descriptor);
                    if (status!=0) throw new Win32Exception((int)status);
                    uint length=GetSecurityDescriptorLength(descriptor);
                    if (length==0 || length>1048576) throw new InvalidOperationException("Invalid security descriptor length");
                    byte[] bytes=new byte[(int)length]; Marshal.Copy(descriptor,bytes,0,bytes.Length);
                    result=new ReadOnlyMetadata {Descriptor=bytes,Attributes=info.Attributes};
                }
            } catch (Exception ex) { failure=ex; }
            finally {
                if (descriptor!=IntPtr.Zero) LocalFree(descriptor);
                if (adjusted) {
                    PRIVILEGES unused; int returned;
                    bool restored=AdjustTokenPrivileges(token,false,ref previous,Marshal.SizeOf(typeof(PRIVILEGES)),out unused,out returned);
                    int error=Marshal.GetLastWin32Error();
                    if (!restored || error!=0) {
                        Exception restore=new Win32Exception(error,"Restoring SeBackupPrivilege failed");
                        failure=failure==null ? restore : new AggregateException(failure,restore);
                    }
                }
                if (token!=IntPtr.Zero) CloseHandle(token);
            }
            if (failure!=null) throw failure;
            return result;
        }
    }
}
'@

function Read-BackupMetadata([string] $Path) {
    if (-not ('CapstoneBootstrap.ReadOnlyBackupInspection' -as [type])) { Add-Type -TypeDefinition $BootstrapReadOnlyNativeSource }
    return [CapstoneBootstrap.ReadOnlyBackupInspection]::Read($Path)
}

function Get-CheckedPathMetadata([string] $Path,[bool] $AllowBackup=$true) {
    # Do not treat access denied as absence. The backup read itself also opens
    # the object without following reparse points and never requests write access.
    try {
        $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        return [pscustomobject]@{ Exists=$true; Attributes=$item.Attributes; Backup=$null }
    } catch {
        if (-not $AllowBackup) { throw }
        try {
            $m=Read-BackupMetadata $Path
            return [pscustomobject]@{ Exists=$true; Attributes=$m.Attributes; Backup=$m }
        } catch {
            $cause=$_.Exception.GetBaseException()
            if ($cause -is [ComponentModel.Win32Exception] -and $cause.NativeErrorCode -in @(2,3)) {
                return [pscustomobject]@{ Exists=$false; Attributes=0; Backup=$null }
            }
            throw
        }
    }
}

function Assert-NoReparse([string] $Path,[bool] $AllowBackup=$true) {
    $full = [IO.Path]::GetFullPath($Path)
    $cursor = $full
    while ($cursor) {
        $item=Get-CheckedPathMetadata $cursor $AllowBackup
        if ($item.Exists) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Reparse point rejected: $cursor"
            }
        }
        $parentInfo = [IO.Directory]::GetParent($cursor)
        $parent = $null; if ($parentInfo) { $parent=$parentInfo.FullName }
        if ($parent -eq $cursor) { break }
        $cursor = $parent
    }
    return $full
}

function ConvertTo-PublicKey([string] $Line) {
    # authorized_keys options (commands, forwarding, environment) are not accepted.
    $parts = $Line.Trim() -split '\s+'
    if ($parts.Count -lt 2 -or $parts[0] -notin @('ssh-ed25519','ssh-rsa','ecdsa-sha2-nistp256','ecdsa-sha2-nistp384','ecdsa-sha2-nistp521')) {
        throw 'Expected an ordinary OpenSSH public key, without options'
    }
    try { $blob = [Convert]::FromBase64String($parts[1]) } catch { throw 'Invalid public key base64' }
    if ($blob.Length -lt 12 -or $blob.Length -gt 16384) { throw 'Invalid public key length' }
    $n = [int]$blob[0]*16777216 + [int]$blob[1]*65536 + [int]$blob[2]*256 + [int]$blob[3]
    if ($n -le 0 -or $n -gt $blob.Length-4 -or [Text.Encoding]::ASCII.GetString($blob,4,$n) -cne $parts[0]) {
        throw 'Public key algorithm/blob mismatch'
    }
    return "$($parts[0]) $([Convert]::ToBase64String($blob))"
}

function Get-PublicFingerprint([string] $Key) {
    $canonical = ConvertTo-PublicKey $Key
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $digest = $sha.ComputeHash([Convert]::FromBase64String(($canonical -split ' ')[1])) }
    finally { $sha.Dispose() }
    return 'SHA256:' + [Convert]::ToBase64String($digest).TrimEnd('=')
}

function Assert-IPv4([string] $Value) {
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($Value,[ref]$ip) -or $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $ip.ToString() -cne $Value) {
        throw 'Only canonical IPv4 addresses are accepted'
    }
    $b=$ip.GetAddressBytes()
    if ($b[0] -eq 0 -or $b[0] -eq 127 -or $b[0] -ge 224 -or ($b[0] -eq 169 -and $b[1] -eq 254)) { throw 'Expected a unicast non-loopback host address' }
}

function Read-BootstrapConfig([string] $Path) {
    if (-not $Path) { throw '-Config must name a JSON bootstrap.conf; values are not accepted on the command line' }
    $resolved = Assert-NoReparse $Path $false
    $item = Get-Item -LiteralPath $resolved -Force
    if ($item.PSIsContainer -or $item.Length -gt 65536) { throw 'Configuration must be a bounded regular JSON file' }
    $c = [IO.File]::ReadAllText($resolved) | ConvertFrom-Json
    $required = @('version','id','host','dc_ip','ssh_port','receiver_port','user','workdir','authorized_public_key_files')
    $optional = @('administrator_public_key_files','rdp_tunnel_only','host_public_keys','enrollment_verified')
    foreach ($p in $required) { if ($p -notin $c.PSObject.Properties.Name) { throw "Missing configuration field: $p" } }
    foreach ($p in $c.PSObject.Properties.Name) { if ($p -notin ($required+$optional)) { throw "Unknown configuration field: $p" } }
    if (($c.version -isnot [int] -and $c.version -isnot [long]) -or $c.version -ne 1 -or $c.id -cne 'r3') { throw 'Invalid version or receiver id (Windows must be r3)' }
    Assert-IPv4 $c.host; Assert-IPv4 $c.dc_ip
    foreach ($p in @('ssh_port','receiver_port')) {
        if (($c.$p -isnot [int] -and $c.$p -isnot [long]) -or $c.$p -lt 1024 -or $c.$p -gt 65535) { throw 'Ports must be distinct integers in 1024..65535' }
    }
    if ($c.ssh_port -eq $c.receiver_port) { throw 'SSH and Receiver ports must differ' }
    if ($c.user -cnotmatch '^[a-z][a-z0-9_-]{0,19}$' -or $c.user -in @('administrator','guest','defaultaccount','wdagutilityaccount','system')) { throw 'Invalid dedicated non-administrator account' }
    if ($c.workdir -cnotmatch '^[A-Za-z]:\\[^\x00-\x1f:"*?<>|]+$' -or $c.workdir -match '(?:^|\\)\.\.?($|\\)' -or $c.workdir.EndsWith('\')) { throw 'Expected a dedicated absolute local work directory' }
    $segments=@($c.workdir.Substring(3) -split '\\')
    if ($segments.Count -lt 3) { throw 'Workdir must have at least three dedicated path components below its drive' }
    foreach ($segment in $segments) {
        if (-not $segment -or $segment.EndsWith('.') -or $segment.EndsWith(' ') -or $segment -imatch '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)') { throw 'Unsafe Windows path component' }
    }
    $c.workdir = [IO.Path]::GetFullPath($c.workdir)
    $forbidden = @($env:windir, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:USERPROFILE) | Where-Object { $_ }
    foreach ($p in $forbidden) {
        if ($c.workdir.TrimEnd('\') -ieq $p.TrimEnd('\') -or $c.workdir.StartsWith($p.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)) { throw 'Workdir must be outside system/profile trees' }
    }
    foreach ($p in @('authorized_public_key_files','administrator_public_key_files')) {
        if ($p -notin $c.PSObject.Properties.Name) { $c | Add-Member NoteProperty $p @() }
        if ($c.$p -isnot [Array] -or ($p -eq 'authorized_public_key_files' -and $c.$p.Count -eq 0)) { throw 'Public key paths must be a non-empty array for the dedicated account' }
        foreach ($file in $c.$p) {
            if ($file -isnot [string] -or $file -cnotmatch '^[A-Za-z]:\\[^\x00-\x1f:"*?<>|]+\.pub$') { throw 'Only absolute .pub file paths are accepted' }
        }
    }
    if ('rdp_tunnel_only' -notin $c.PSObject.Properties.Name) { $c | Add-Member NoteProperty rdp_tunnel_only $false }
    if ($c.rdp_tunnel_only -isnot [bool]) { throw 'rdp_tunnel_only must be a boolean' }
    if ('enrollment_verified' -notin $c.PSObject.Properties.Name) { $c | Add-Member NoteProperty enrollment_verified $false }
    if ($c.enrollment_verified -isnot [bool]) { throw 'enrollment_verified must be a boolean operator attestation' }
    if ('host_public_keys' -notin $c.PSObject.Properties.Name) { $c | Add-Member NoteProperty host_public_keys @() }
    if ($c.host_public_keys -isnot [Array]) { throw 'host_public_keys must be an array of public fixtures for dry-run only' }
    foreach ($key in $c.host_public_keys) { [void](ConvertTo-PublicKey $key) }
    return $c
}

function Get-Registration([object] $C, [string[]] $Keys) {
    if (-not $Keys.Count) { throw 'No configured host public keys; registration cannot be issued' }
    $seen = @{}
    $records = @()
    foreach ($line in $Keys) {
        $key = ConvertTo-PublicKey $line
        if ($seen.ContainsKey($key)) { throw 'Duplicate host public key' }
        $seen[$key] = $true
        $records += [ordered]@{ public_key=$key; fingerprint=(Get-PublicFingerprint $key) }
    }
    $data = [ordered]@{ id=$C.id; host=$C.host; ssh_port=$C.ssh_port; os='windows'; user=$C.user; workdir=$C.workdir; receiver_port=$C.receiver_port; host_keys=$records }
    $bytes = [Text.Encoding]::UTF8.GetBytes(($data | ConvertTo-Json -Compress -Depth 10))
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hex = ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLowerInvariant() } finally { $sha.Dispose() }
    $envelope = [ordered]@{ version=1; payload=[Convert]::ToBase64String($bytes); sha256=$hex }
    return 'CAPDEMO1:'+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($envelope | ConvertTo-Json -Compress)))
}

function Get-DryRunPlan([object] $C, [string] $WhichPhase) {
    # Deliberately no Get-Service/Get-LocalUser, registry, real key reads, or mutation.
    @('DRY_RUN: no host state inspected or changed; no trust claim is made',
      'Preflight: reject reparse paths, conflicting account/configuration/ACL/firewall state; matching manual configuration is adopted')
    if ($WhichPhase -eq 'prepare') {
        @('Install OpenSSH Server if absent; create a dedicated non-administrator account if absent (random password stays only in memory)',
          'Read ONLY configured .pub authorization files; create/adopt exact public-key file with SYSTEM/Administrators protected DACL',
          'Fresh OpenSSH only: if no default host-key pair exists, validate fixed paths and run local ssh-keygen -A; never open private-key contents; matching existing host keys are retained',
          "Add SSH port $($C.ssh_port), retaining existing login methods, existing ports and existing firewall rules",
          "Add Receiver TCP $($C.receiver_port) allow rule restricted to DC $($C.dc_ip)",
          "Add ICMPv4 echo-request type 8 allow rule restricted to DC $($C.dc_ip), for DF MTU probing; no broad ICMP rule",
          "Create/adopt private workdir $($C.workdir): set owner to $($C.user) BEFORE protected DACL ($($C.user) + SYSTEM)",
          'Validate proposed sshd configuration using sshd -t; on failure restore prior bytes and never restart; on success start/restart sshd',
          'CurrentUser RemoteSigned is deferred to enroll under the dedicated account; never modify the administrator CurrentUser hive')
        if ($C.rdp_tunnel_only) { 'Optional RDP: require NLA, disable direct TCP/UDP RDP firewall rules; SSH tunnel only' }
    } else {
        @('Require successful enroll receipt confirmed locally by the operator; refuse unattended production --yes',
          'Show exact old SSH ports and broad firewall rules proposed for removal; require literal YES',
          'Validate PasswordAuthentication no configuration with sshd -t; rollback prior bytes on failure and do not restart',
          'Remove only explicitly displayed old SSH rules and disable the default OpenSSH firewall rule after validated activation')
    }
    'Print all configured host public-key fingerprints and the single CAPDEMO1 registration line (public information only)'
}

function Get-GlobalSshLines([string] $Text) {
    $result = @()
    foreach ($line in ($Text -split '\r?\n')) {
        if ($line -match '^\s*Match\s+') { break }
        if ($line -notmatch '^\s*(#|$)') { $result += $line.Trim() }
    }
    return $result
}

function Get-SshCandidate([string] $Text, [object] $C, [string] $WhichPhase) {
    $lines = @($Text -split '\r?\n')
    $matchAt = $lines.Count
    for ($i=0; $i -lt $lines.Count; $i++) { if ($lines[$i] -match '^\s*Match\s+') { $matchAt=$i; break } }
    $global = @(); $tail = @()
    if ($matchAt -gt 0) { $global = @($lines[0..($matchAt-1)]) }
    if ($matchAt -lt $lines.Count) { $tail = @($lines[$matchAt..($lines.Count-1)]) }
    $targetPath = '__PROGRAMDATA__/ssh/'+$C.user+'_authorized_keys'
    if ($WhichPhase -eq 'lockdown' -and (($tail -join "`n") -match '(?im)^\s*PasswordAuthentication\s+(?!no(?:\s|$))')) {
        throw 'A Match block can still enable passwords; operator must resolve it before lockdown'
    }
    $inTarget = $false; $targetFound = $false; $keyFound = $false
    foreach ($line in $tail) {
        if ($line -match '^\s*Match\s+(.+?)\s*$') {
            if ($inTarget -and -not $keyFound) { throw 'Existing dedicated-account Match block has no matching AuthorizedKeysFile' }
            $inTarget = $false
            $condition=$Matches[1]
            if ($condition -imatch ('\b'+[regex]::Escape($C.user)+'\b') -and $condition -inotmatch ('^User\s+'+[regex]::Escape($C.user)+'$')) { throw 'Ambiguous existing Match condition involving the dedicated account' }
            if ($condition -imatch ('^User\s+'+[regex]::Escape($C.user)+'$')) {
                if ($targetFound) { throw 'Duplicate dedicated-account Match block' }
                $targetFound=$true; $inTarget=$true; $keyFound=$false
            }
        } elseif ($inTarget -and $line -match '^\s*AuthorizedKeysFile\s+(.+?)\s*$') {
            if ($keyFound -or $Matches[1] -ine $targetPath) { throw 'Existing AuthorizedKeysFile differs; refusing overwrite' }
            $keyFound=$true
        } elseif ($inTarget -and $line -notmatch '^\s*(#|$)') { throw 'Unexpected existing dedicated-account Match directive; operator review required' }
    }
    if ($inTarget -and -not $keyFound) { throw 'Existing dedicated-account Match block has no matching AuthorizedKeysFile' }
    $ports=@(); $hasDesired=$false
    foreach ($line in $global) {
        if ($line -match '^\s*Port\s+(\d+)\s*$') { $ports += [int]$Matches[1]; if ([int]$Matches[1] -eq $C.ssh_port) { $hasDesired=$true } }
        elseif ($line -match '^\s*(Include|ListenAddress)\s+') { throw 'Included SSH files or ListenAddress need manual inspection; no automatic rewrite' }
    }
    if ($WhichPhase -eq 'prepare') {
        if (-not $hasDesired) {
            if (-not $ports.Count) { $global += 'Port 22' } # retain implicit default listener
            $global += 'Port '+$C.ssh_port
        }
    } else {
        $kept=@()
        foreach ($line in $global) {
            if ($line -match '^\s*Port\s+') { continue }
            if ($line -match '^\s*PasswordAuthentication\s+(.+?)\s*$') { continue }
            $kept += $line
        }
        $global=$kept+@(('Port '+$C.ssh_port),'PasswordAuthentication no')
    }
    if (-not $targetFound) { $tail += @('', ('Match User '+$C.user), ('    AuthorizedKeysFile '+$targetPath)) }
    return (($global+$tail) -join "`r`n").TrimEnd("`r","`n")+"`r`n"
}

function Get-KeyFileText([string[]] $Paths) {
    $keys=@()
    foreach ($p in $Paths) {
        $resolved=Assert-NoReparse $p
        $item=Get-Item -LiteralPath $resolved -Force
        if ($item.PSIsContainer -or $item.Length -gt 65536) { throw 'Expected bounded .pub file' }
        foreach ($line in [IO.File]::ReadAllLines($resolved)) {
            if ($line.Trim() -and $line -notmatch '^\s*#') { $keys += ConvertTo-PublicKey $line }
        }
    }
    if (-not $keys.Count) { throw 'No authorization public keys supplied' }
    if (@($keys | Select-Object -Unique).Count -ne $keys.Count) { throw 'Duplicate authorization public key' }
    return (($keys | Sort-Object) -join "`r`n")+"`r`n"
}

function Test-Descriptor([Security.AccessControl.RawSecurityDescriptor] $Descriptor,[string[]] $Sids,[string[]] $Owner,[bool] $Directory) {
    if (-not ($Descriptor.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -or
        $Descriptor.Owner.Value -notin $Owner -or -not $Descriptor.DiscretionaryAcl) { return $false }
    $seen=@{}
    foreach ($r in $Descriptor.DiscretionaryAcl) {
        $flags=0; if ($Directory) { $flags=3 }
        if ($r -isnot [Security.AccessControl.CommonAce] -or $r.AceType -ne [Security.AccessControl.AceType]::AccessAllowed -or
            [int]$r.AceFlags -ne $flags -or $r.SecurityIdentifier.Value -notin $Sids -or
            $r.AccessMask -ne [int][Security.AccessControl.FileSystemRights]::FullControl) { return $false }
        $seen[$r.SecurityIdentifier.Value]=$true
    }
    foreach ($sid in $Sids) { if (-not $seen.ContainsKey($sid)) { return $false } }
    return $true
}

function Test-PrivateAcl([string] $Path,[string[]] $Sids,[string[]] $Owner) {
    # Reading ACL is safe. Never reapply an existing Get-Acl descriptor: that can
    # request SeSecurityPrivilege through SACL sections on the second invocation.
    $m=Get-CheckedPathMetadata $Path
    if (-not $m.Exists) { return $false }
    try { $a=Get-Acl -LiteralPath $Path; $bytes=$a.GetSecurityDescriptorBinaryForm() }
    catch { $bytes=(Read-BackupMetadata $Path).Descriptor }
    $descriptor=[Security.AccessControl.RawSecurityDescriptor]::new($bytes,0)
    return Test-Descriptor $descriptor $Sids $Owner ([bool]($m.Attributes -band [IO.FileAttributes]::Directory))
}

function Get-WorkdirDecision([object] $Metadata,[bool] $HasUser,[bool] $AclMatches) {
    if (-not $Metadata.Exists) { return 'CREATE' }
    if (-not ($Metadata.Attributes -band [IO.FileAttributes]::Directory)) { throw 'Workdir exists as a non-directory' }
    if (-not $HasUser -or -not $AclMatches) { throw 'Existing workdir owner/DACL differs; refusing overwrite' }
    return 'SKIP'
}

function Get-ParentCreationPlan([string] $Workdir) {
    $missing=@(); $cursor=[IO.Directory]::GetParent($Workdir).FullName
    while ($cursor) {
        $pm=Get-CheckedPathMetadata $cursor
        if ($pm.Exists) {
            if (-not ($pm.Attributes -band [IO.FileAttributes]::Directory)) { throw 'A workdir parent is not a directory' }
            return $missing
        }
        $missing=@($cursor)+$missing
        $pi=[IO.Directory]::GetParent($cursor); $cursor=$null; if ($pi) {$cursor=$pi.FullName}
    }
    throw 'Workdir volume does not exist'
}

function Set-FreshParentAcl([string] $Path,[string] $UserSid) {
    # Only newly created parents: retain administration and permit the dedicated
    # account to inspect/traverse ancestors, without granting parent write access.
    Set-FreshPrivateAcl $Path @('S-1-5-32-544','S-1-5-18') 'S-1-5-32-544' $true
    [void](Assert-NoReparse $Path)
    $security=[Security.AccessControl.DirectorySecurity]::new()
    $security.SetAccessRuleProtection($true,$false)
    $inherit=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach ($sid in @('S-1-5-32-544','S-1-5-18',$UserSid)) {
        $rights=[Security.AccessControl.FileSystemRights]::FullControl
        if ($sid -eq $UserSid) { $rights=[Security.AccessControl.FileSystemRights]::ReadAndExecute }
        $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),$rights,$inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))
    }
    (Get-Item -LiteralPath $Path -Force).SetAccessControl($security)
}

function Set-FreshPrivateAcl([string] $Path,[string[]] $Sids,[string] $Owner,[bool] $Directory) {
    [void](Assert-NoReparse $Path)
    $item=Get-Item -LiteralPath $Path -Force
    # Owner first, before removing administrator access; SID avoids localized names.
    & icacls.exe $Path /setowner ('*'+$Owner) /q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Setting work directory/file owner failed' }
    if ($Directory) {
        $d=[Security.AccessControl.DirectorySecurity]::new()
        $inherit=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    } else { $d=[Security.AccessControl.FileSecurity]::new(); $inherit=[Security.AccessControl.InheritanceFlags]::None }
    # icacls already set the owner. Keep OwnerModified=false so SetAccessControl
    # persists only this fresh DACL, without a redundant owner/SACL write.
    $d.SetAccessRuleProtection($true,$false)
    foreach ($sid in $Sids) {
        $d.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),[Security.AccessControl.FileSystemRights]::FullControl,$inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))
    }
    $item.SetAccessControl($d)
    if (-not (Test-PrivateAcl $Path $Sids $Owner)) { throw 'Post-write DACL verification failed' }
}

function Get-TrustedAuthorizationOwners {
    # This runs only after Invoke-Bootstrap verifies elevation. Names, including
    # administrator account names containing spaces, never decide trust.
    $sids=@('S-1-5-18','S-1-5-32-544',[Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
    foreach ($member in @(Get-LocalGroupMember -SID 'S-1-5-32-544')) { $sids += $member.SID.Value }
    return @($sids | Sort-Object -Unique)
}

function Assert-SameExistingKeyFile([string] $Path,[string] $Wanted,[string[]] $TrustedOwners) {
    [void](Assert-NoReparse $Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $actual=@()
    foreach ($line in [IO.File]::ReadAllLines($Path)) { if ($line.Trim() -and $line -notmatch '^\s*#') { $actual += ConvertTo-PublicKey $line } }
    $expected=@($Wanted.Trim() -split '\r?\n')
    if ((@($actual | Sort-Object) -join "`n") -cne (@($expected | Sort-Object) -join "`n") -or $actual.Count -ne $expected.Count) { throw 'Existing authorization public keys differ; refusing overwrite' }
    if (-not (Test-PrivateAcl $Path @('S-1-5-18','S-1-5-32-544') $TrustedOwners)) { throw 'Existing authorization ACL or trusted owner differs; refusing overwrite' }
}

function Test-FirewallSpec([object] $Rule,[object] $Port,[object] $Address,[int] $WantedPort,[string] $Remote,[string] $AdditionalRemote='') {
    return $Rule.Direction -eq 'Inbound' -and $Rule.Action -eq 'Allow' -and $Rule.Enabled -eq 'True' -and
        $Rule.Profile -eq 'Any' -and $Port.Protocol -in @('TCP','6') -and
        (@($Port.LocalPort).Count -eq 1) -and [string]$Port.LocalPort -eq [string]$WantedPort -and
        (@($Address.RemoteAddress).Count -eq 1) -and ([string]$Address.RemoteAddress -eq $Remote -or
            ($AdditionalRemote -and [string]$Address.RemoteAddress -in @($AdditionalRemote,($AdditionalRemote+'/32'))))
}

function Test-PortContains([object[]] $Ports,[int] $Wanted) {
    foreach ($value in $Ports) {
        foreach ($part in ([string]$value -split ',')) {
            if ($part -eq 'Any' -or $part -eq [string]$Wanted) { return $true }
            if ($part -match '^(\d+)-(\d+)$' -and $Wanted -ge [int]$Matches[1] -and $Wanted -le [int]$Matches[2]) { return $true }
        }
    }
    return $false
}

function Test-IcmpSpec([object] $Rule,[object] $Port,[object] $Address,[string] $DC) {
    return $Rule.Direction -eq 'Inbound' -and $Rule.Action -eq 'Allow' -and $Rule.Enabled -eq 'True' -and
        $Rule.Profile -eq 'Any' -and [string]$Port.Protocol -in @('ICMPv4','1') -and
        @($Port.IcmpType).Count -eq 1 -and [string]$Port.IcmpType -in @('8','8:*') -and
        @($Address.RemoteAddress).Count -eq 1 -and [string]$Address.RemoteAddress -in @($DC,($DC+'/32'))
}

function Get-HostPublicKeys([string] $SshText,[string] $SshDir) {
    $paths=@()
    foreach ($line in (Get-GlobalSshLines $SshText)) {
        if ($line -match '^HostKey\s+(.+?)\s*$') {
            $path=$Matches[1].Trim('"').Replace('__PROGRAMDATA__',$env:ProgramData).Replace('/','\')+'.pub'
            $paths += $path
        }
    }
    if (-not $paths.Count) { $paths=@((Join-Path $SshDir 'ssh_host_ed25519_key.pub'),(Join-Path $SshDir 'ssh_host_ecdsa_key.pub'),(Join-Path $SshDir 'ssh_host_rsa_key.pub')) }
    $keys=@()
    foreach ($p in $paths) {
        if (Test-Path -LiteralPath $p) {
            [void](Assert-NoReparse $p)
            $keys += ConvertTo-PublicKey ([IO.File]::ReadAllText($p))
        } elseif ($SshText -match '(?im)^\s*HostKey\s+') { throw 'A configured host public key is missing; do not read its private counterpart' }
    }
    if (-not $keys.Count) { throw 'OpenSSH has not produced host public keys; retry after locally inspecting service startup' }
    return $keys
}

function Get-HostKeyPairPlan([string] $SshText,[string] $SshDir) {
    $custom=@()
    foreach ($line in (Get-GlobalSshLines $SshText)) {
        if ($line -match '^HostKey\s+(.+?)\s*$') { $custom += $Matches[1].Trim('"').Replace('__PROGRAMDATA__',$env:ProgramData).Replace('/','\') }
    }
    $paths=$custom
    if (-not $paths.Count) { $paths=@((Join-Path $SshDir 'ssh_host_ed25519_key'),(Join-Path $SshDir 'ssh_host_ecdsa_key'),(Join-Path $SshDir 'ssh_host_rsa_key')) }
    $complete=0
    foreach ($privatePath in $paths) {
        # Metadata only: private bytes are never opened by this script.
        [void](Assert-NoReparse $privatePath); [void](Assert-NoReparse ($privatePath+'.pub'))
        $private=Get-CheckedPathMetadata $privatePath; $public=Get-CheckedPathMetadata ($privatePath+'.pub')
        if ($private.Exists -ne $public.Exists) { throw 'Incomplete host-key pair; operator must repair it locally, no private key is read' }
        if ($private.Exists) { $complete++ }
        elseif ($custom.Count) { throw 'Configured custom host-key pair missing; refusing implicit generation or replacement' }
    }
    if ($complete) { return 'RETAIN' }
    if ($custom.Count) { throw 'No complete custom host-key pairs' }
    return 'GENERATE'
}

function Ensure-HostPublicKeyPairs([string] $SshText,[string] $SshDir,[string] $SshKeygen) {
    $plan=Get-HostKeyPairPlan $SshText $SshDir
    if ($plan -eq 'RETAIN') { Write-Host 'SKIP: existing host-key pairs retained unchanged'; return }
    if (-not (Test-Path -LiteralPath $SshKeygen -PathType Leaf)) { throw 'OpenSSH ssh-keygen executable missing' }
    & $SshKeygen -A
    if ($LASTEXITCODE -ne 0) { throw 'Fresh local host-key generation failed; configuration not activated' }
    foreach ($privatePath in @((Join-Path $SshDir 'ssh_host_ed25519_key'),(Join-Path $SshDir 'ssh_host_ecdsa_key'),(Join-Path $SshDir 'ssh_host_rsa_key'))) {
        [void](Assert-NoReparse $privatePath); [void](Assert-NoReparse ($privatePath+'.pub'))
        if (-not (Get-CheckedPathMetadata $privatePath).Exists -or -not (Get-CheckedPathMetadata ($privatePath+'.pub')).Exists) { throw 'Generated host-key pair missing' }
    }
}

function Write-ValidatedSshConfig([string] $Path,[string] $Before,[string] $After,[string] $Sshd) {
    [void](Assert-NoReparse $Path)
    if ($Before -ceq $After) { Write-Host 'SKIP: SSH configuration already matches'; return $false }
    $existed=Test-Path -LiteralPath $Path
    $bytes=$null; if ($existed) { $bytes=[IO.File]::ReadAllBytes($Path) }
    try {
        [IO.File]::WriteAllText($Path,$After,[Text.UTF8Encoding]::new($false))
        & $Sshd -t -f $Path
        if ($LASTEXITCODE -ne 0) { throw 'sshd -t rejected proposed configuration' }
    } catch {
        if ($existed) { [IO.File]::WriteAllBytes($Path,$bytes) } else { Remove-Item -LiteralPath $Path -Force }
        throw # never restart after failed validation
    }
    return $true
}

function Invoke-Bootstrap([object] $C,[string] $WhichPhase,[bool] $Preview,[bool] $AssumeYes) {
    if ($Preview) {
        Get-DryRunPlan $C $WhichPhase | Write-Output
        if ($C.host_public_keys.Count) {
            foreach ($key in $C.host_public_keys) { Write-Output ('DRY_RUN PUBLIC FIXTURE '+(Get-PublicFingerprint $key)) }
            Write-Output ('DRY_RUN_REGISTRATION_NOT_FOR_ENROLL '+(Get-Registration $C $C.host_public_keys))
        } else { Write-Output 'DRY_RUN: registration not emitted because real host public keys were deliberately not read' }
        return
    }
    if ($C.host_public_keys.Count) { throw 'host_public_keys fixtures are only allowed with -DryRun' }
    if ($WhichPhase -eq 'lockdown' -and -not $C.enrollment_verified) { throw 'Set enrollment_verified=true only after DC enroll actually succeeded; no host changes made' }
    $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run actual bootstrap locally as an administrator; dry-run needs no elevation' }
    if ($AssumeYes) { throw '-Yes is reserved for isolated test harnesses; production lockdown requires interactive YES' }
    $adminSid='S-1-5-32-544'; $systemSid='S-1-5-18'; $usersSid='S-1-5-32-545'
    $sshDir=Join-Path $env:ProgramData 'ssh'; $sshPath=Join-Path $sshDir 'sshd_config'
    $sshd=Join-Path $env:windir 'System32\OpenSSH\sshd.exe'
    [void](Assert-NoReparse $sshDir); [void](Assert-NoReparse $C.workdir)
    $missingParents=@(Get-ParentCreationPlan $C.workdir)
    $user=Get-LocalUser -Name $C.user -ErrorAction SilentlyContinue
    $userSid=$null
    if ($user) {
        $userSid=$user.SID.Value
        if (-not $user.Enabled) { throw 'Existing dedicated account is disabled; refusing account changes' }
        $admins=@(Get-LocalGroupMember -SID $adminSid)
        if ($userSid -in @($admins | ForEach-Object {$_.SID.Value})) { throw 'Dedicated account must not be an administrator' }
        $members=@(Get-LocalGroupMember -SID $usersSid)
        if ($userSid -notin @($members | ForEach-Object {$_.SID.Value})) { throw 'Existing dedicated account lacks Users membership; operator review required' }
    }
    $workMetadata=Get-CheckedPathMetadata $C.workdir
    $aclMatches=$false
    if ($workMetadata.Exists -and $userSid) { $aclMatches=Test-PrivateAcl $C.workdir @($userSid,$systemSid) $userSid }
    $workDecision=Get-WorkdirDecision $workMetadata ([bool]$userSid) $aclMatches
    $before=''; if (Test-Path -LiteralPath $sshPath) { $before=[IO.File]::ReadAllText((Assert-NoReparse $sshPath)) }
    $candidate=Get-SshCandidate $before $C $WhichPhase
    $hostKeyPlan=Get-HostKeyPairPlan $candidate $sshDir
    $authText=Get-KeyFileText $C.authorized_public_key_files
    $authPath=Join-Path $sshDir ($C.user+'_authorized_keys')
    $authOwners=@(Get-TrustedAuthorizationOwners)
    Assert-SameExistingKeyFile $authPath $authText $authOwners
    $adminPath=Join-Path $sshDir 'administrators_authorized_keys'; $adminText=$null
    if ($C.administrator_public_key_files.Count) {
        $adminText=Get-KeyFileText $C.administrator_public_key_files
        Assert-SameExistingKeyFile $adminPath $adminText $authOwners
    }
    $ruleSpecs=@(
        [pscustomobject]@{Name='CapstoneDemo-SSH-'+$C.user;Port=$C.ssh_port;Remote='Any'},
        [pscustomobject]@{Name='CapstoneDemo-Receiver-'+$C.user;Port=$C.receiver_port;Remote=$C.dc_ip})
    # Refuse an effective generic/Receiver-specific broader allow, including Any
    # and port ranges. Unrelated service/program-specific rules are not rewritten.
    $broadReceiverRules=@()
    foreach ($rule in @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True)) {
        $p=$rule|Get-NetFirewallPortFilter; $a=$rule|Get-NetFirewallAddressFilter
        if ([string]$p.Protocol -notin @('TCP','6','Any','256') -or -not(Test-PortContains @($p.LocalPort) $C.receiver_port)) { continue }
        $app=$rule|Get-NetFirewallApplicationFilter; $service=$rule|Get-NetFirewallServiceFilter
        $receiver=Join-Path $C.workdir 'receiver.exe'
        $applies=([string]$app.Program -eq 'Any' -and [string]$service.Service -eq 'Any') -or [string]$app.Program -ieq $receiver
        $onlyDC=@($a.RemoteAddress).Count -eq 1 -and [string]$a.RemoteAddress -in @($C.dc_ip,($C.dc_ip+'/32'))
        if ($applies -and -not $onlyDC) {
            if ($WhichPhase -eq 'prepare') { throw 'An existing allow rule exposes the Receiver port beyond DC; operator review required' }
            $broadReceiverRules += $rule
        }
    }
    $adopted=@{}
    foreach ($spec in $ruleSpecs) {
        $named=@(Get-NetFirewallRule -Name $spec.Name -ErrorAction SilentlyContinue)
        if ($named.Count -gt 1) { throw 'Duplicate named firewall rule' }
        if ($named.Count) {
            $additional=''; if ($spec.Remote -eq 'Any') { $additional=$C.dc_ip }
            if (-not (Test-FirewallSpec $named[0] ($named[0]|Get-NetFirewallPortFilter) ($named[0]|Get-NetFirewallAddressFilter) $spec.Port $spec.Remote $additional)) { throw 'Existing named firewall rule differs; refusing overwrite' }
            $adopted[$spec.Name]=$true
        } else {
            foreach ($rule in @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True)) {
                $p=$rule|Get-NetFirewallPortFilter; $a=$rule|Get-NetFirewallAddressFilter
                $additional=''; if ($spec.Remote -eq 'Any') { $additional=$C.dc_ip }
                if (Test-FirewallSpec $rule $p $a $spec.Port $spec.Remote $additional) { $adopted[$spec.Name]=$true; continue }
                if ([string]$p.LocalPort -eq [string]$C.ssh_port -and [string]$p.Protocol -in @('TCP','6')) { throw 'Existing new-SSH-port rule differs; refusing to broaden access' }
                if ($WhichPhase -eq 'prepare' -and [string]$p.LocalPort -eq [string]$C.receiver_port -and [string]$p.Protocol -in @('TCP','6') -and [string]$a.RemoteAddress -ne $C.dc_ip) { throw 'Receiver port has a broader existing allow rule; operator must resolve before prepare' }
            }
        }
    }
    $icmpName='CapstoneDemo-MTU-Echo-'+$C.user
    $icmpAdopted=$false
    $icmpNamed=@(Get-NetFirewallRule -Name $icmpName -ErrorAction SilentlyContinue)
    if ($icmpNamed.Count -gt 1) { throw 'Duplicate named MTU echo firewall rule' }
    if ($icmpNamed.Count) {
        if (-not(Test-IcmpSpec $icmpNamed[0] ($icmpNamed[0]|Get-NetFirewallPortFilter) ($icmpNamed[0]|Get-NetFirewallAddressFilter) $C.dc_ip)) { throw 'Existing MTU echo rule differs; refusing overwrite' }
        $icmpAdopted=$true
    } else {
        foreach ($rule in @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True)) {
            if (Test-IcmpSpec $rule ($rule|Get-NetFirewallPortFilter) ($rule|Get-NetFirewallAddressFilter) $C.dc_ip) { $icmpAdopted=$true }
        }
    }
    $rdpRules=@()
    if ($C.rdp_tunnel_only) {
        # Avoid localized display group names: inspect service + TCP/UDP port filters.
        foreach ($rule in @(Get-NetFirewallRule -Direction Inbound -Enabled True)) {
            $p=$rule|Get-NetFirewallPortFilter; $s=$rule|Get-NetFirewallServiceFilter
            if ($rule.Name -like 'RemoteDesktop-*' -or [string]$s.Service -eq 'TermService' -or [string]$p.LocalPort -eq '3389') { $rdpRules += $rule }
        }
    }
    if ($WhichPhase -eq 'lockdown') {
        if (-not $user -or -not (Test-Path -LiteralPath $sshd) -or -not (Get-Service sshd -ErrorAction SilentlyContinue)) { throw 'prepare must complete before lockdown' }
        $oldPorts=@()
        foreach ($line in (Get-GlobalSshLines $before)) { if ($line -match '^Port\s+(\d+)$' -and [int]$Matches[1] -ne $C.ssh_port) { $oldPorts += [int]$Matches[1] } }
        if (-not ($before -match '(?im)^\s*Port\s+')) { $oldPorts+=22 }
        $removeRules=@($broadReceiverRules)
        foreach ($rule in @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True)) {
            $p=$rule|Get-NetFirewallPortFilter; $a=$rule|Get-NetFirewallAddressFilter
            if ($rule.Name -eq 'OpenSSH-Server-In-TCP' -or ([string]$p.Protocol -in @('TCP','6') -and [string]$p.LocalPort -in @($oldPorts | ForEach-Object {[string]$_}))) { $removeRules += $rule }
            elseif ([string]$p.LocalPort -eq [string]$C.receiver_port -and [string]$a.RemoteAddress -ne $C.dc_ip) { $removeRules += $rule }
        }
        Write-Output 'Confirm that DC enroll completed with the dedicated public key. Keep this local console open.'
        Write-Output ('Old SSH listeners to remove: '+($oldPorts -join ','))
        foreach ($r in $removeRules) { Write-Output ('Firewall rule to disable: '+$r.Name+' ('+$r.DisplayName+')') }
        if ((Read-Host 'After successful enroll, type YES to activate lockdown') -cne 'YES') { throw 'Lockdown cancelled without changes' }
        $changed=Write-ValidatedSshConfig $sshPath $before $candidate $sshd
        # Even a byte-identical rerun validates before any service transition.
        & $sshd -t -f $sshPath; if ($LASTEXITCODE -ne 0) { throw 'Current sshd configuration invalid; no restart or firewall change' }
        if ($changed) { Restart-Service sshd }
        foreach ($r in $removeRules) { $r|Disable-NetFirewallRule|Out-Null }
    } else {
        # All existing-state conflicts above are checked before the first mutation.
        $cap=Get-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0'
        if ($cap.State -ne 'Installed') {
            $installation=Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0'
            if ($installation.RestartNeeded) { throw 'RESTART_NEEDED: OpenSSH capability servicing requested a reboot; reboot manually before rerunning prepare; no registration issued' }
        }
        if (-not (Test-Path -LiteralPath $sshd)) { throw 'OpenSSH Server executable missing after capability installation' }
        if (-not $user) {
            $rng=[Security.Cryptography.RandomNumberGenerator]::Create(); $random=New-Object byte[] 48
            try {
                $rng.GetBytes($random)
                $alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#%_-+'
                $secure=[Security.SecureString]::new()
                foreach ($b in $random) { $secure.AppendChar($alphabet[[int]$b % $alphabet.Length]) }
                foreach ($character in @('a','A','1','!')) { $secure.AppendChar([char]$character) }
                $secure.MakeReadOnly()
            }
            finally { $rng.Dispose(); [Array]::Clear($random,0,$random.Length) }
            try { $user=New-LocalUser -Name $C.user -Password $secure -Description 'Dedicated capstone demo account' -PasswordNeverExpires -UserMayNotChangePassword }
            finally { if ($secure) { $secure.Dispose() }; $secure=$null }
            Add-LocalGroupMember -SID $usersSid -Member $user
            $userSid=$user.SID.Value
        } else { Write-Output 'SKIP: dedicated non-administrator account already matches' }
        if (-not (Test-Path -LiteralPath $sshDir)) { New-Item -ItemType Directory -Path $sshDir|Out-Null }
        foreach ($entry in @(@{Path=$authPath;Text=$authText},@{Path=$adminPath;Text=$adminText})) {
            if ($entry.Text -and -not (Test-Path -LiteralPath $entry.Path)) {
                [void](Assert-NoReparse $entry.Path)
                $stream=[IO.File]::Open($entry.Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
                try { $b=[Text.UTF8Encoding]::new($false).GetBytes($entry.Text); $stream.Write($b,0,$b.Length) } finally { $stream.Dispose() }
                Set-FreshPrivateAcl $entry.Path @($systemSid,$adminSid) $adminSid $false
            } elseif ($entry.Text) { Write-Output 'SKIP: authorization public keys and protected ACL already match' }
        }
        if ($workDecision -eq 'CREATE') {
            foreach ($directory in $missingParents) {
                [void](Assert-NoReparse $directory)
                New-Item -ItemType Directory -Path $directory|Out-Null
                Set-FreshParentAcl $directory $userSid
            }
            [void](Assert-NoReparse $C.workdir)
            New-Item -ItemType Directory -Path $C.workdir|Out-Null
            Set-FreshPrivateAcl $C.workdir @($userSid,$systemSid) $userSid $true
        } else { Write-Output 'SKIP: workdir owner and protected DACL already match' }
        Ensure-HostPublicKeyPairs $candidate $sshDir (Join-Path $env:windir 'System32\OpenSSH\ssh-keygen.exe')
        $changed=Write-ValidatedSshConfig $sshPath $before $candidate $sshd
        & $sshd -t -f $sshPath; if ($LASTEXITCODE -ne 0) { throw 'Current sshd configuration invalid; no restart' }
        $startup=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\sshd' -Name Start
        if ($startup.Start -eq 2) { Write-Output 'SKIP: sshd startup already Automatic' }
        else { Set-Service -Name sshd -StartupType Automatic }
        $svc=Get-Service sshd
        if ($svc.Status -eq 'Running') { if ($changed) { Restart-Service sshd } } else { Start-Service sshd }
        foreach ($spec in $ruleSpecs) {
            if (-not $adopted.ContainsKey($spec.Name)) { New-NetFirewallRule -Name $spec.Name -DisplayName $spec.Name -Direction Inbound -Action Allow -Enabled True -Profile Any -Protocol TCP -LocalPort $spec.Port -RemoteAddress $spec.Remote|Out-Null }
            else { Write-Output ('SKIP: equivalent firewall rule already matches '+$spec.Name) }
        }
        if (-not $icmpAdopted) {
            New-NetFirewallRule -Name $icmpName -DisplayName $icmpName -Direction Inbound -Action Allow -Enabled True -Profile Any -Protocol ICMPv4 -IcmpType 8 -RemoteAddress $C.dc_ip|Out-Null
        } else { Write-Output 'SKIP: DC-only ICMPv4 echo rule already matches' }
        if ($C.rdp_tunnel_only) {
            Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0
            Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication -Value 1
            foreach ($r in $rdpRules) { $r|Disable-NetFirewallRule|Out-Null }
        }
    }
    # Job Object process ownership belongs to remote_windows.ps1; do not use WMI.
    # Windows silently drops closed Receiver ports; reachability is tested from DC.
    # Win11 Restricted policy is not changed in an administrator's CurrentUser hive.
    Write-Output 'CurrentUser RemoteSigned: enroll applies it as the dedicated user if needed; existing RemoteSigned is retained.'
    $keys=@(Get-HostPublicKeys $candidate $sshDir)
    foreach ($key in $keys) { Write-Output ('HOST KEY '+(Get-PublicFingerprint $key)+' '+(($key -split ' ')[0])) }
    Write-Output 'No reboot is requested by the completed bootstrap; any capability RestartNeeded result stops prepare before enrollment.'
    Write-Output (Get-Registration $C $keys)
}

if ($MyInvocation.InvocationName -ne '.') {
    try { $settings=Read-BootstrapConfig $Config; Invoke-Bootstrap $settings $Phase ([bool]$DryRun) ([bool]$Yes); exit 0 }
    catch { [Console]::Error.WriteLine('BOOTSTRAP_STOP: '+$_.Exception.Message); exit 20 }
}
