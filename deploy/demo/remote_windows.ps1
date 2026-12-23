# Windows OpenSSH helper: one stdin JSON request, one stdout JSON response.
# No SSH, firewall, service or machine configuration is changed here.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$DemoRoles = @{
    receiver = 'receiver.exe'; sender = 'sender.exe'; nats = 'nats-server.exe'
    coordinator = 'coordinator.exe'; 'agent-a1' = 'agent.exe'; 'agent-a2' = 'agent.exe'
    'agent-a3' = 'agent.exe'; 'agent-a4' = 'agent.exe'
}
$DemoBinaries = @('receiver.exe','sender.exe','nats-server.exe','coordinator.exe','agent.exe',
                  'receiver-keygen.exe','agent-keygen.exe','transferctl.exe')
$DemoFixedNames = $DemoBinaries + @('SHA256SUMS','build-info.txt','remote_linux.py','remote_windows.ps1',
    'manifest.json','source.bin','output.bin','output.bin.ledger.json','transfer-secret.txt',
    'receivers.public.json','agents.public.json','nats.conf','nats-store','agent-locks','evidence',
    'coordinator-checkpoint.json','events.jsonl','demo-state.json','prepare-receipt.json',
    'run-receipt.json','demo-report.json','push-receipt.json','check-receipt.json',
    'public-ring-receipt.json','commands.jsonl')
$DemoFileFlags = @('-file','-out','-manifest','-manifest-out','-secret-file','-ledger','-staging-file',
    '-receiver-public-keyring','-receiver-private-keyring','-agent-public-keyring','-agent-key-file',
    '-heartbeat-key-file','-preflight-coordinator-public-keyring','-instance-lock-dir',
    '-event-log','-checkpoint','-checkpoint-file','-keyring','-c','--config','-sd','--store_dir')
$DemoForbiddenFlags = @('-secret','--secret','-nats-password','-nats-token','--pass',
    '--password','--auth','--user','-nats-creds','-data-key-file')
$DemoSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

$DemoNativeSource = @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace DemoDeploy.Native
{
    internal static class Kernel
    {
        [StructLayout(LayoutKind.Sequential)]
        internal struct FILETIME { internal uint Low; internal uint High; }

        [StructLayout(LayoutKind.Sequential)]
        internal struct STARTUPINFO
        {
            internal uint cb;
            internal IntPtr lpReserved, lpDesktop, lpTitle;
            internal uint dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars;
            internal uint dwFillAttribute, dwFlags;
            internal ushort wShowWindow, cbReserved2;
            internal IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct STARTUPINFOEX
        {
            internal STARTUPINFO StartupInfo;
            internal IntPtr lpAttributeList;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct PROCESS_INFORMATION
        {
            internal IntPtr hProcess, hThread;
            internal uint dwProcessId, dwThreadId;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct SECURITY_ATTRIBUTES
        {
            internal uint nLength;
            internal IntPtr lpSecurityDescriptor;
            [MarshalAs(UnmanagedType.Bool)] internal bool bInheritHandle;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        internal static extern SafeFileHandle CreateFileW(string lpFileName, uint dwDesiredAccess,
            uint dwShareMode, ref SECURITY_ATTRIBUTES lpSecurityAttributes, uint dwCreationDisposition,
            uint dwFlagsAndAttributes, IntPtr hTemplateFile);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CreateProcessW(string lpApplicationName, StringBuilder lpCommandLine,
            IntPtr lpProcessAttributes, IntPtr lpThreadAttributes,
            [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles, uint dwCreationFlags,
            IntPtr lpEnvironment, string lpCurrentDirectory, ref STARTUPINFOEX lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool InitializeProcThreadAttributeList(IntPtr lpAttributeList,
            uint dwAttributeCount, uint dwFlags, ref IntPtr lpSize);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool UpdateProcThreadAttribute(IntPtr lpAttributeList, uint dwFlags,
            UIntPtr attribute, IntPtr lpValue, UIntPtr cbSize, IntPtr lpPreviousValue, IntPtr lpReturnSize);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        internal static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool SetHandleInformation(IntPtr hObject, uint dwMask, uint dwFlags);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        internal static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetProcessTimes(IntPtr hProcess, out FILETIME creation,
            out FILETIME exit, out FILETIME kernel, out FILETIME user);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags,
            StringBuilder lpExeName, ref uint lpdwSize);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        internal static extern IntPtr OpenProcess(uint dwDesiredAccess,
            [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

        internal static Win32Exception Error(string operation)
        {
            int code = Marshal.GetLastWin32Error();
            return new Win32Exception(code, operation + " failed (Win32 " + code.ToString() + ")");
        }
    }

    public sealed class ProcessIdentity
    {
        public int Pid { get; internal set; }
        public long CreationFiletime { get; internal set; }
        public string Exe { get; internal set; }
    }

    public sealed class ProcessHandle : IDisposable
    {
        private IntPtr hProcess;
        public int Pid { get; private set; }

        internal ProcessHandle(IntPtr handle, int pid)
        {
            hProcess = handle;
            Pid = pid;
        }

        private IntPtr Held()
        {
            if (hProcess == IntPtr.Zero) throw new ObjectDisposedException("ProcessHandle");
            return hProcess;
        }

        public bool IsAlive()
        {
            uint result = Kernel.WaitForSingleObject(Held(), 0);
            if (result == 0x00000102) return true; // WAIT_TIMEOUT
            if (result == 0x00000000) return false; // WAIT_OBJECT_0
            if (result == 0xFFFFFFFF) throw Kernel.Error("WaitForSingleObject");
            throw new InvalidOperationException("unexpected process wait result " + result.ToString());
        }

        public ProcessIdentity Identity()
        {
            Kernel.FILETIME created, exited, kernel, user;
            if (!Kernel.GetProcessTimes(Held(), out created, out exited, out kernel, out user))
                throw Kernel.Error("GetProcessTimes");
            uint length = 32768;
            StringBuilder path = new StringBuilder((int)length);
            if (!Kernel.QueryFullProcessImageNameW(Held(), 0, path, ref length))
                throw Kernel.Error("QueryFullProcessImageNameW");
            return new ProcessIdentity {
                Pid = Pid,
                CreationFiletime = ((long)created.High << 32) | created.Low,
                Exe = path.ToString()
            };
        }

        public void TerminateAndWait(uint milliseconds)
        {
            IntPtr held = Held();
            if (IsAlive() && !Kernel.TerminateProcess(held, 1))
                throw Kernel.Error("TerminateProcess");
            uint result = Kernel.WaitForSingleObject(held, milliseconds);
            if (result == 0x00000000) return;
            if (result == 0x00000102) throw new TimeoutException("owned process did not exit within 10 seconds");
            if (result == 0xFFFFFFFF) throw Kernel.Error("WaitForSingleObject");
            throw new InvalidOperationException("unexpected process wait result " + result.ToString());
        }

        public void Dispose()
        {
            IntPtr closing = hProcess;
            hProcess = IntPtr.Zero;
            if (closing != IntPtr.Zero && !Kernel.CloseHandle(closing))
                throw Kernel.Error("CloseHandle(hProcess)");
            GC.SuppressFinalize(this);
        }

        ~ProcessHandle()
        {
            if (hProcess != IntPtr.Zero) Kernel.CloseHandle(hProcess);
        }
    }

    public sealed class StandardHandles : IDisposable
    {
        private SafeFileHandle stdin, stdout, stderr;
        private bool disposed;
        private const uint GENERIC_READ = 0x80000000;
        private const uint GENERIC_WRITE = 0x40000000;
        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint CREATE_NEW = 0x00000001;
        private const uint OPEN_EXISTING = 0x00000003;
        private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;

        private StandardHandles() { }

        private static Kernel.SECURITY_ATTRIBUTES InheritableSecurity()
        {
            Kernel.SECURITY_ATTRIBUTES attributes = new Kernel.SECURITY_ATTRIBUTES();
            attributes.nLength = (uint)Marshal.SizeOf(typeof(Kernel.SECURITY_ATTRIBUTES));
            attributes.lpSecurityDescriptor = IntPtr.Zero;
            attributes.bInheritHandle = true;
            return attributes;
        }

        private static SafeFileHandle OpenNullInput()
        {
            Kernel.SECURITY_ATTRIBUTES attributes = InheritableSecurity();
            SafeFileHandle handle = Kernel.CreateFileW("NUL", GENERIC_READ, FILE_SHARE_READ,
                ref attributes, OPEN_EXISTING, 0, IntPtr.Zero);
            if (handle.IsInvalid) {
                Win32Exception error = Kernel.Error("CreateFileW(NUL)");
                handle.Dispose();
                throw error;
            }
            return handle;
        }

        private static SafeFileHandle OpenRoleLog(string path, string label)
        {
            Kernel.SECURITY_ATTRIBUTES attributes = InheritableSecurity();
            SafeFileHandle handle = Kernel.CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ,
                ref attributes, CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
            if (handle.IsInvalid) {
                Win32Exception error = Kernel.Error("CreateFileW(" + label + ")");
                handle.Dispose();
                throw error;
            }
            return handle;
        }

        public static StandardHandles Open(string stdoutPath, string stderrPath)
        {
            StandardHandles handles = new StandardHandles();
            try {
                handles.stdin = OpenNullInput();
                handles.stdout = OpenRoleLog(stdoutPath, "stdout");
                handles.stderr = OpenRoleLog(stderrPath, "stderr");
                return handles;
            } catch {
                // Close previous successful opens, preserving every created log as evidence.
                handles.Dispose();
                throw;
            }
        }

        internal IntPtr[] Inherited()
        {
            if (disposed || stdin == null || stdout == null || stderr == null)
                throw new ObjectDisposedException("StandardHandles");
            if (stdin.IsInvalid || stdin.IsClosed || stdout.IsInvalid || stdout.IsClosed ||
                stderr.IsInvalid || stderr.IsClosed)
                throw new InvalidOperationException("standard handle is not open");
            return new IntPtr[] { stdin.DangerousGetHandle(), stdout.DangerousGetHandle(), stderr.DangerousGetHandle() };
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            try { if (stderr != null) stderr.Dispose(); }
            finally {
                try { if (stdout != null) stdout.Dispose(); }
                finally { if (stdin != null) stdin.Dispose(); }
            }
        }
    }

    public static class ProcessApi
    {
        public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x00001000;
        public const uint SYNCHRONIZE = 0x00100000;
        public const uint PROCESS_TERMINATE = 0x00000001;
        public const uint CREATE_BREAKAWAY_FROM_JOB = 0x01000000;
        public const uint CREATE_NO_WINDOW = 0x08000000;
        public const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
        private const uint STARTF_USESTDHANDLES = 0x00000100;
        private const uint HANDLE_FLAG_INHERIT = 0x00000001;
        private const uint PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002;

        public static ProcessHandle Open(int pid, bool forStop)
        {
            if (pid <= 0) throw new ArgumentException("invalid PID");
            uint rights = PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE;
            if (forStop) rights |= PROCESS_TERMINATE;
            IntPtr handle = Kernel.OpenProcess(rights, false, (uint)pid);
            if (handle == IntPtr.Zero) {
                int error = Marshal.GetLastWin32Error();
                if (error == 87) return null; // ERROR_INVALID_PARAMETER: no such process
                throw new Win32Exception(error, "OpenProcess failed (Win32 " + error.ToString() + ")");
            }
            return new ProcessHandle(handle, pid);
        }

        private static void TerminateRawAndWait(IntPtr held)
        {
            uint state = Kernel.WaitForSingleObject(held, 0);
            if (state == 0xFFFFFFFF) throw Kernel.Error("WaitForSingleObject");
            if (state == 0x00000102 && !Kernel.TerminateProcess(held, 1))
                throw Kernel.Error("TerminateProcess");
            if (state != 0x00000102 && state != 0x00000000)
                throw new InvalidOperationException("unexpected process wait result " + state.ToString());
            uint result = Kernel.WaitForSingleObject(held, 10000);
            if (result == 0x00000000) return;
            if (result == 0x00000102) throw new TimeoutException("spawned-child cleanup timed out");
            if (result == 0xFFFFFFFF) throw Kernel.Error("WaitForSingleObject");
            throw new InvalidOperationException("unexpected process wait result " + result.ToString());
        }

        public static ProcessHandle Launch(string exe, string commandLine, string workdir,
            StandardHandles standard)
        {
            if (standard == null) throw new ArgumentNullException("standard");
            ProcessHandle process = null;
            IntPtr rawProcess = IntPtr.Zero;
            IntPtr rawThread = IntPtr.Zero;
            IntPtr attributeList = IntPtr.Zero;
            IntPtr handleList = IntPtr.Zero;
            bool initialized = false;
            try {
                    // Never use the helper's own channel handles as child standard handles.
                    IntPtr[] inherited = standard.Inherited();
                    foreach (IntPtr handle in inherited) {
                        if (!Kernel.SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT))
                            throw Kernel.Error("SetHandleInformation");
                    }
                    IntPtr bytes = IntPtr.Zero;
                    bool first = Kernel.InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref bytes);
                    int initialError = Marshal.GetLastWin32Error();
                    if (first || initialError != 122 || bytes.ToInt64() <= 0)
                        throw new Win32Exception(initialError, "attribute-list size query failed");
                    attributeList = Marshal.AllocHGlobal(bytes);
                    if (!Kernel.InitializeProcThreadAttributeList(attributeList, 1, 0, ref bytes))
                        throw Kernel.Error("InitializeProcThreadAttributeList");
                    initialized = true;
                    handleList = Marshal.AllocHGlobal(3 * IntPtr.Size);
                    for (int index = 0; index < 3; index++)
                        Marshal.WriteIntPtr(handleList, index * IntPtr.Size, inherited[index]);
                    if (!Kernel.UpdateProcThreadAttribute(attributeList, 0,
                        new UIntPtr(PROC_THREAD_ATTRIBUTE_HANDLE_LIST), handleList,
                        new UIntPtr((uint)(3 * IntPtr.Size)), IntPtr.Zero, IntPtr.Zero))
                        throw Kernel.Error("UpdateProcThreadAttribute(HANDLE_LIST)");
                    Kernel.STARTUPINFOEX startup = new Kernel.STARTUPINFOEX();
                    startup.StartupInfo.cb = (uint)Marshal.SizeOf(typeof(Kernel.STARTUPINFOEX));
                    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
                    startup.StartupInfo.hStdInput = inherited[0];
                    startup.StartupInfo.hStdOutput = inherited[1];
                    startup.StartupInfo.hStdError = inherited[2];
                    startup.lpAttributeList = attributeList;
                    Kernel.PROCESS_INFORMATION information;
                    uint flags = CREATE_BREAKAWAY_FROM_JOB | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT;
                    bool started = Kernel.CreateProcessW(exe, new StringBuilder(commandLine),
                        IntPtr.Zero, IntPtr.Zero, true, flags, IntPtr.Zero, workdir,
                        ref startup, out information);
                    int createError = started ? 0 : Marshal.GetLastWin32Error();
                    if (started) { rawProcess = information.hProcess; rawThread = information.hThread; }
                    // Child inheritance has completed: immediately close the parent's three copies.
                    standard.Dispose();
                    if (!started) {
                        if (createError == 5) throw new Win32Exception(createError, "job breakaway not permitted");
                        throw new Win32Exception(createError, "CreateProcessW failed (Win32 " + createError.ToString() + ")");
                    }
                    if (!Kernel.CloseHandle(rawThread)) throw Kernel.Error("CloseHandle(hThread)");
                    rawThread = IntPtr.Zero;
                    process = new ProcessHandle(rawProcess, unchecked((int)information.dwProcessId));
                    rawProcess = IntPtr.Zero; // Ownership moved to ProcessHandle.
                    if (process.Pid <= 0) throw new InvalidOperationException("native PID is outside the supported integer range");
                return process;
            } catch (Exception error) {
                Exception cleanupError = null;
                if (process != null) {
                    try { process.TerminateAndWait(10000); }
                    catch (Exception cleanup) { cleanupError = cleanup; }
                    try { process.Dispose(); }
                    catch (Exception release) { cleanupError = cleanupError == null ? release : new AggregateException(cleanupError, release); }
                }
                if (rawProcess != IntPtr.Zero) {
                    try { TerminateRawAndWait(rawProcess); }
                    catch (Exception cleanup) { cleanupError = cleanup; }
                    if (!Kernel.CloseHandle(rawProcess)) {
                        Exception release = Kernel.Error("CloseHandle(hProcess)");
                        cleanupError = cleanupError == null ? release : new AggregateException(cleanupError, release);
                    }
                    rawProcess = IntPtr.Zero;
                }
                if (rawThread != IntPtr.Zero && !Kernel.CloseHandle(rawThread)) {
                    Exception release = Kernel.Error("CloseHandle(hThread)");
                    cleanupError = cleanupError == null ? release : new AggregateException(cleanupError, release);
                }
                if (cleanupError != null)
                    throw new AggregateException("launch failed and same-hProcess cleanup failed", error, cleanupError);
                throw;
            } finally {
                standard.Dispose();
                if (initialized) Kernel.DeleteProcThreadAttributeList(attributeList);
                if (handleList != IntPtr.Zero) Marshal.FreeHGlobal(handleList);
                if (attributeList != IntPtr.Zero) Marshal.FreeHGlobal(attributeList);
            }
        }
    }
}
'@

function Initialize-DemoNative {
    if (-not ('DemoDeploy.Native.ProcessApi' -as [type])) {
        Add-Type -TypeDefinition $DemoNativeSource -Language CSharp -ErrorAction Stop
    }
}

function Open-DemoStandardHandles([string] $StdoutPath, [string] $StderrPath) {
    Initialize-DemoNative
    return [DemoDeploy.Native.StandardHandles]::Open($StdoutPath,$StderrPath)
}

function Assert-Demo([bool] $Condition, [string] $Message) {
    if (-not $Condition) { throw [ArgumentException]::new($Message) }
}

function Test-DemoName([string] $Name) {
    if ($Name -cin $DemoFixedNames) { return $true }
    if ($Name -cmatch '^r[123]\.(public|private)\.json$' -or
        $Name -cmatch '^a[1234]\.(public\.json|private\.key)$') { return $true }
    foreach ($role in $DemoRoles.Keys) {
        foreach ($suffix in @('.pid.json','.stdout.log','.stderr.log','.events.jsonl')) {
            if ($Name -ceq "$role$suffix") { return $true }
        }
    }
    return $false
}

function Assert-NoReparse([string] $Path) {
    $current = $Path
    while (-not [string]::IsNullOrEmpty($current)) {
        if (Test-Path -LiteralPath $current) {
            $item = Get-Item -LiteralPath $current -Force
            Assert-Demo (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'reparse path is forbidden'
        }
        $parent = [IO.Path]::GetDirectoryName($current)
        if ($parent -eq $current) { break }
        $current = $parent
    }
}

function Assert-PrivateAcl([string] $Path) {
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    Assert-Demo ($owner -eq $DemoSid) 'workdir/file must be owned by this account'
    Assert-Demo $acl.AreAccessRulesProtected 'workdir/file ACL inheritance must be disabled'
    foreach ($rule in $acl.Access) {
        $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        Assert-Demo ($sid -in @($DemoSid, 'S-1-5-18')) 'ACL permits an account other than current account or SYSTEM'
        Assert-Demo ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow) 'unexpected deny ACL'
    }
}

function Set-PrivateAcl([string] $Path, [bool] $Directory = $false) {
    # Build a fresh descriptor (owner + protected DACL only); never write the SACL.
    $item = Get-Item -LiteralPath $Path -Force
    if ($Directory) {
        $security = [Security.AccessControl.DirectorySecurity]::new()
        $inherit = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
                   [Security.AccessControl.InheritanceFlags]::ObjectInherit
    } else {
        $security = [Security.AccessControl.FileSecurity]::new()
        $inherit = [Security.AccessControl.InheritanceFlags]::None
    }
    $security.SetOwner([Security.Principal.SecurityIdentifier]::new($DemoSid))
    $security.SetAccessRuleProtection($true, $false)
    foreach ($sidText in @($DemoSid,'S-1-5-18')) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sidText),
            [Security.AccessControl.FileSystemRights]::FullControl, $inherit,
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow)
        $security.AddAccessRule($rule)
    }
    $item.SetAccessControl($security)
    Assert-PrivateAcl $Path
}

function Get-DemoWorkdir([object] $Request) {
    Assert-Demo ($Request.workdir -is [string]) 'workdir must be a string'
    $base = [IO.Path]::GetFullPath($Request.workdir)
    Assert-Demo ([IO.Path]::IsPathRooted($Request.workdir) -and
                 $base.TrimEnd('\') -eq $Request.workdir.TrimEnd('\')) 'workdir must be canonical and absolute'
    Assert-Demo ($base.TrimEnd('\') -eq $PSScriptRoot.TrimEnd('\')) 'helper must run from the dedicated workdir'
    Assert-NoReparse $base
    Assert-Demo (Test-Path -LiteralPath $base -PathType Container) 'workdir does not exist'
    Assert-PrivateAcl $base
    return $base
}

function Get-DemoChild([string] $Base, [string] $Name, [bool] $Required = $false) {
    Assert-Demo (Test-DemoName $Name) 'file name is outside the helper allowlist'
    $path = [IO.Path]::Combine($Base,$Name)
    Assert-NoReparse $path
    if (Test-Path -LiteralPath $path) {
        $isDirectory = $Name -cin @('nats-store','agent-locks','evidence')
        Assert-Demo ((Test-Path -LiteralPath $path -PathType Leaf) -or
                    ($isDirectory -and (Test-Path -LiteralPath $path -PathType Container))) 'non-regular file is forbidden'
    }
    if ($Required) { Assert-Demo (Test-Path -LiteralPath $path -PathType Leaf) 'required file is missing' }
    return $path
}

function Convert-DemoArg([string] $Value) {
    # Microsoft CRT argument quoting for the single CreateProcessW command line.
    $buffer = [Text.StringBuilder]::new()
    [void] $buffer.Append('"')
    $slashes = 0
    foreach ($character in $Value.ToCharArray()) {
        if ($character -eq '\') { $slashes++; continue }
        if ($character -eq '"') {
            [void] $buffer.Append(('\' * (2 * $slashes + 1)))
            [void] $buffer.Append('"')
        } else {
            [void] $buffer.Append(('\' * $slashes))
            [void] $buffer.Append($character)
        }
        $slashes = 0
    }
    [void] $buffer.Append(('\' * (2 * $slashes)))
    [void] $buffer.Append('"')
    return $buffer.ToString()
}

function Get-DemoArgv([string] $Base, [object] $Argv) {
    Assert-Demo ($Argv -is [array] -and $Argv.Count -le 128) 'argv must be a bounded list'
    $output = [Collections.Generic.List[string]]::new()
    for ($index = 0; $index -lt $Argv.Count; $index++) {
        $token = $Argv[$index]
        Assert-Demo ($token -is [string] -and $token.Length -gt 0 -and $token.Length -le 4096 -and
                    $token.IndexOfAny([char[]]@([char]0,[char]13,[char]10)) -lt 0) 'invalid argv token'
        Assert-Demo ($token -notmatch '://[^/?#]*@') 'credential-bearing URLs are forbidden'
        $parts = $token -split '=',2
        $flag = $parts[0]
        Assert-Demo ($flag -cnotin $DemoForbiddenFlags) 'inline credentials and compatibility keys are forbidden'
        Assert-Demo (-not ($flag.ToLowerInvariant().Contains('secret') -and $flag -cne '-secret-file')) 'secret must use -secret-file'
        if ($flag -cin $DemoFileFlags) {
            if ($parts.Count -eq 2) { $value = $parts[1] }
            else {
                $index++
                Assert-Demo ($index -lt $Argv.Count) 'file option has no value'
                $value = $Argv[$index]
            }
            Assert-Demo ($value -is [string] -and [IO.Path]::IsPathRooted($value)) 'file option must be absolute'
            $full = [IO.Path]::GetFullPath($value)
            Assert-Demo ($full -eq $value -and [IO.Path]::GetDirectoryName($full) -eq $Base) 'argv file path escapes workdir'
            $checked = Get-DemoChild $Base ([IO.Path]::GetFileName($full))
            $output.Add($flag); $output.Add($checked)
        } else {
            Assert-Demo (-not [IO.Path]::IsPathRooted($token)) 'unclassified absolute argv path is forbidden'
            $output.Add($token)
        }
    }
    return ,$output.ToArray()
}

function Get-DemoCommandLine([string] $Exe, [object] $Argv) {
    Assert-Demo (-not [string]::IsNullOrEmpty($Exe)) 'executable path is required'
    Assert-Demo ($Argv -is [array]) 'argv must be a list'
    $parts = [Collections.Generic.List[string]]::new()
    $parts.Add((Convert-DemoArg $Exe))
    foreach ($value in $Argv) {
        Assert-Demo ($value -is [string]) 'argv item must be a string'
        $parts.Add((Convert-DemoArg $value))
    }
    return $parts.ToArray() -join ' '
}

function Convert-DemoIdentity([object] $NativeIdentity) {
    $created = [long]$NativeIdentity.CreationFiletime
    return @{ pid = [int]$NativeIdentity.Pid; creation_filetime = $created;
              creation_utc = [DateTime]::FromFileTimeUtc($created).ToString('o'); exe = $NativeIdentity.Exe }
}

function Get-DemoIdentity([int] $ProcessId) {
    Initialize-DemoNative
    $process = [DemoDeploy.Native.ProcessApi]::Open($ProcessId,$false)
    if ($null -eq $process) { return $null }
    try {
        if (-not $process.IsAlive()) { return $null }
        return Convert-DemoIdentity ($process.Identity())
    } finally { $process.Dispose() }
}

function Test-DemoIdentity([object] $Record, [object] $Current) {
    return ($Record.pid -eq $Current.pid -and $Record.creation_filetime -eq $Current.creation_filetime -and
            $Record.exe -eq $Current.exe)
}

function Get-OwnedProcess([string] $Base, [string] $Role, [bool] $ForStop = $false) {
    Assert-Demo ($DemoRoles.ContainsKey($Role)) 'unknown process role'
    $path = Get-DemoChild $Base "$Role.pid.json"
    if (-not (Test-Path -LiteralPath $path)) { return @{ record = $null; current = $null; process = $null } }
    Assert-PrivateAcl $path
    $record = [IO.File]::ReadAllText($path) | ConvertFrom-Json
    $exe = Get-DemoChild $Base $DemoRoles[$Role] $true
    Assert-Demo ($record.role -ceq $Role -and $record.workdir -eq $Base -and
                 $record.exe -eq $exe -and $record.cwd -eq $Base) 'PID receipt scope mismatch'
    Assert-Demo (($record.pid -is [int] -or $record.pid -is [long]) -and $record.pid -gt 0 -and
                 $record.creation_filetime -is [long] -and $record.creation_filetime -gt 0) 'invalid PID identity receipt'
    Initialize-DemoNative
    $process = [DemoDeploy.Native.ProcessApi]::Open($record.pid,$ForStop)
    if ($null -eq $process) { return @{ record = $record; current = $null; process = $null } }
    try {
        $current = $null
        if ($process.IsAlive()) { $current = Convert-DemoIdentity ($process.Identity()) }
        Assert-Demo ($null -eq $current -or (Test-DemoIdentity $record $current)) 'PID identity mismatch; no process was stopped'
        return @{ record = $record; current = $current; process = $process }
    } catch {
        $process.Dispose()
        throw
    }
}

function Write-DemoReceipt([string] $Path, [object] $Value) {
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($Value | ConvertTo-Json -Depth 16 -Compress) + "`n")
    $stream = [IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    Assert-NoReparse $Path
    Set-PrivateAcl $Path
}

function Invoke-DemoCheck([string] $Base, [object] $Request) {
    Assert-Demo ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) 'Windows helper requires Windows'
    $product = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name ProductName).ProductName
    Assert-Demo ($product -is [string] -and $product -match 'Windows') 'Windows ProductName was not confirmed'
    $unused = $null
    if ($Request.PSObject.Properties.Name -contains 'receiver_listen' -and $Request.receiver_listen) {
        $listen = $Request.receiver_listen
        Assert-Demo ($listen -cmatch '^(127\.0\.0\.1|0\.0\.0\.0):([0-9]+)$') 'invalid IPv4 listen address'
        $address = $Matches[1]; $port = [int]$Matches[2]
        Assert-Demo ($port -ge 1024 -and $port -le 65535) 'invalid receiver port'
        $listeners = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
        foreach ($endpoint in $listeners) { Assert-Demo ($endpoint.Port -ne $port) 'receiver port occupied' }
        $unused = $true
    }
    return @{ os = 'windows'; product_name = $product; writable = $true; receiver_port_unused = $unused }
}

function Invoke-DemoVerify([string] $Base, [object] $Request) {
    Assert-Demo ($Request.files -is [array] -and $Request.files.Count -gt 0) 'nonempty files list is required'
    $seen = @{}; $result = @()
    $artifacts = $DemoBinaries + @('SHA256SUMS','build-info.txt','remote_linux.py','remote_windows.ps1',
        'manifest.json','transfer-secret.txt','receivers.public.json','agents.public.json')
    foreach ($entry in $Request.files) {
        Assert-Demo ($entry.name -cin $artifacts -and -not $seen.ContainsKey($entry.name)) 'invalid/duplicate artifact name'
        $seen[$entry.name] = $true
        Assert-Demo ($entry.sha256 -cmatch '^[0-9a-f]{64}$') 'invalid expected SHA256'
        $path = Get-DemoChild $Base $entry.name $true
        $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        Assert-Demo ($actual -ceq $entry.sha256) "SHA256 mismatch: $($entry.name)"
        $result += @{ name = $entry.name; sha256 = $actual }
    }
    foreach ($entry in $result) { Set-PrivateAcl (Get-DemoChild $Base $entry.name) }
    return @{ files = @($result) }
}

function Invoke-DemoKeygen([string] $Base, [object] $Request) {
    Assert-Demo ($Request.receiver_id -cin @('r1','r2','r3') -and
                 $Request.key_id -cmatch '^[A-Za-z0-9_-]{1,64}$') 'invalid Receiver/key ID'
    $public = Get-DemoChild $Base "$($Request.receiver_id).public.json"
    $private = Get-DemoChild $Base "$($Request.receiver_id).private.json"
    Assert-Demo (-not (Test-Path -LiteralPath $public) -and -not (Test-Path -LiteralPath $private)) 'key files already exist; never overwrite'
    Assert-NoReparse $Base
    Set-PrivateAcl $Base $true
    $exe = Get-DemoChild $Base 'receiver-keygen.exe' $true
    # Key material is generated by the native program and is never read by this helper.
    $lines = & $exe '-receiver-id' $Request.receiver_id '-key-id' $Request.key_id '-public-out' $public '-private-out' $private 2>&1
    Assert-Demo ($LASTEXITCODE -eq 0) 'Receiver key generation failed'
    Assert-NoReparse $private
    Set-PrivateAcl $private
    Assert-NoReparse $public
    Set-PrivateAcl $public
    return @{ public_name = [IO.Path]::GetFileName($public); receiver_id = $Request.receiver_id; key_id = $Request.key_id }
}

function Invoke-DemoStart([string] $Base, [object] $Request) {
    $role = $Request.role
    Assert-Demo ($DemoRoles.ContainsKey($role) -and $Request.exe -ceq $DemoRoles[$role]) 'role/executable mismatch'
    $exe = Get-DemoChild $Base $DemoRoles[$role] $true
    $argv = Get-DemoArgv $Base $Request.argv
    $pidPath = Get-DemoChild $Base "$role.pid.json"
    $stdout = Get-DemoChild $Base "$role.stdout.log"
    $stderr = Get-DemoChild $Base "$role.stderr.log"
    foreach ($path in @($pidPath,$stdout,$stderr)) {
        Assert-Demo (-not (Test-Path -LiteralPath $path)) 'process evidence already exists; use a fresh demo workdir'
    }
    $commandLine = Get-DemoCommandLine $exe $argv
    Initialize-DemoNative
    $standard = $null
    $process = $null
    try {
        $standard = Open-DemoStandardHandles $stdout $stderr
        # Check the created directory entries again; never spawn after a reparse/path failure.
        $checkedStdout = Get-DemoChild $Base "$role.stdout.log" $true
        $checkedStderr = Get-DemoChild $Base "$role.stderr.log" $true
        Assert-Demo ($checkedStdout -eq $stdout -and $checkedStderr -eq $stderr) 'opened log paths changed'
        Set-PrivateAcl $stdout; Set-PrivateAcl $stderr
        $process = [DemoDeploy.Native.ProcessApi]::Launch($exe,$commandLine,$Base,$standard)
        # Every check and failure cleanup uses this same returned hProcess.
        $identity = Convert-DemoIdentity ($process.Identity())
        Assert-Demo ($identity.exe -eq $exe) 'spawned process identity could not be verified'
        $identity.role = $role; $identity.workdir = $Base; $identity.cwd = $Base
        $identity.started_utc = [DateTime]::UtcNow.ToString('o')
        Assert-Demo ($process.IsAlive()) 'process exited before its PID receipt could be written'
        Write-DemoReceipt $pidPath $identity
        return @{ role = $role; pid = $process.Pid; alive = $true; stdout = [IO.Path]::GetFileName($stdout); stderr = [IO.Path]::GetFileName($stderr) }
    } catch {
        $originalError = $_.Exception
        try {
            if ($null -ne $process) { $process.TerminateAndWait(10000) }
        } catch {
            throw [InvalidOperationException]::new(('startup failed and spawned-child cleanup failed: ' +
                $originalError.Message + '; ' + $_.Exception.Message),$originalError)
        }
        throw $originalError
    } finally {
        try { if ($null -ne $process) { $process.Dispose() } }
        finally { if ($null -ne $standard) { $standard.Dispose() } }
    }
}

function Invoke-DemoStatus([string] $Base, [object] $Request) {
    $owned = Get-OwnedProcess $Base $Request.role
    try {
        return @{ role = $Request.role; recorded = $null -ne $owned.record; alive = $null -ne $owned.current;
                  record = $owned.record; returncode = $null }
    } finally { if ($null -ne $owned.process) { $owned.process.Dispose() } }
}

function Invoke-DemoStop([string] $Base, [object] $Request) {
    $owned = Get-OwnedProcess $Base $Request.role $true
    try {
        if ($null -eq $owned.current) {
            $state = 'not_started'; if ($null -ne $owned.record) { $state = 'already_exited' }
            return @{ role = $Request.role; state = $state }
        }
        if (-not $owned.process.IsAlive()) { return @{ role = $Request.role; state = 'already_exited' } }
        $current = Convert-DemoIdentity ($owned.process.Identity())
        Assert-Demo (Test-DemoIdentity $owned.record $current) 'PID changed before stop; no process was stopped'
        $owned.process.TerminateAndWait(10000)
        return @{ role = $Request.role; state = 'stopped' }
    } finally { if ($null -ne $owned.process) { $owned.process.Dispose() } }
}

function Invoke-DemoHash([string] $Base, [object] $Request) {
    if ($Request.PSObject.Properties.Name -contains 'name') { Assert-Demo ($Request.name -ceq 'output.bin') 'only Receiver output hashing is allowed' }
    $path = Get-DemoChild $Base 'output.bin'
    if (-not (Test-Path -LiteralPath $path)) { return @{ name = 'output.bin'; exists = $false; sha256 = $null } }
    return @{ name = 'output.bin'; exists = $true; sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant(); bytes = (Get-Item -LiteralPath $path).Length }
}

function Invoke-DemoCollect([string] $Base, [object] $Request) {
    $allowed = @('receiver.stdout.log','receiver.stderr.log','receiver.events.jsonl','output.bin.ledger.json')
    $names = $allowed[0,1,3]
    if ($Request.PSObject.Properties.Name -contains 'names') { $names = $Request.names }
    Assert-Demo ($names -is [array]) 'collection names must be a list'
    $seen = @{}; $files = @()
    foreach ($name in $names) {
        Assert-Demo ($name -cin $allowed -and -not $seen.ContainsKey($name)) 'collection is restricted to Receiver logs and ledger'
        $seen[$name] = $true
        $path = Get-DemoChild $Base $name
        $entry = @{ name = $name; exists = (Test-Path -LiteralPath $path) }
        if ($entry.exists) {
            $entry.sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
            $entry.bytes = (Get-Item -LiteralPath $path).Length
        }
        $files += $entry
    }
    return @{ files = @($files) }
}

try {
    $raw = [Console]::In.ReadToEnd()
    Assert-Demo ($raw.Length -le 1048576) 'request is too large'
    $request = $raw | ConvertFrom-Json
    $operations = @('check','verify','keygen','start','status','stop','hash','collect')
    Assert-Demo ($request.op -cin $operations) 'unknown operation'
    $base = Get-DemoWorkdir $request
    switch -CaseSensitive ($request.op) {
        'check' { $result = Invoke-DemoCheck $base $request }
        'verify' { $result = Invoke-DemoVerify $base $request }
        'keygen' { $result = Invoke-DemoKeygen $base $request }
        'start' { $result = Invoke-DemoStart $base $request }
        'status' { $result = Invoke-DemoStatus $base $request }
        'stop' { $result = Invoke-DemoStop $base $request }
        'hash' { $result = Invoke-DemoHash $base $request }
        'collect' { $result = Invoke-DemoCollect $base $request }
    }
    $result.ok = $true
    [Console]::Out.WriteLine(($result | ConvertTo-Json -Depth 16 -Compress))
    exit 0
} catch {
    $result = @{ ok = $false; error = $_.Exception.GetType().Name; reason = $_.Exception.Message }
    [Console]::Out.WriteLine(($result | ConvertTo-Json -Depth 16 -Compress))
    exit 20
}
