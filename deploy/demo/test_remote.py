"""Offline tests for remote-helper policy. No helper process or SSH is launched."""

import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("demo_remote_linux_offline", HERE / "remote_linux.py")
remote = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(remote)


class RemotePolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="demo-helper-offline-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.record = {"role": "receiver", "workdir": str(self.base), "pid": 31,
                       "start_ticks": "98765", "exe": str(self.base / "receiver"),
                       "cwd": str(self.base), "started_utc": "2026-01-01T00:00:00+00:00"}
        self.current = {key: self.record[key] for key in ("pid", "start_ticks", "exe", "cwd")}

    def test_flat_allowlist_rejects_escape_and_unlisted_credentials(self):
        for name in ("../receiver", "receiver/child", "/receiver", "id_ed25519", "password.txt", "r1.private.json/child"):
            with self.subTest(name=name):
                self.assertFalse(remote.allowed_name(name))
        self.assertTrue(remote.allowed_name("r1.public.json"))
        self.assertTrue(remote.allowed_name("receiver.pid.json"))

    def test_file_arguments_remain_absolute_scoped_paths(self):
        path = str(self.base / "transfer-secret.txt")
        with patch.object(remote, "child", return_value=self.base / "transfer-secret.txt"):
            self.assertEqual(remote.checked_argv(self.base, ["-secret-file", path]), ["-secret-file", path])
        self.assertNotIn("dev-secret", path)

    def test_secret_value_flags_never_reach_spawn(self):
        for flag in ("-secret", "-secret=value", "-nats-password", "-nats-token", "--password=value"):
            with self.subTest(flag=flag), patch.object(remote.subprocess, "Popen") as spawn:
                with self.assertRaises(ValueError):
                    remote.checked_argv(self.base, [flag, "not-a-secret-test-marker"])
                spawn.assert_not_called()

    def test_file_arguments_reject_outside_workdir(self):
        with self.assertRaises(ValueError):
            remote.checked_argv(self.base, ["-manifest", str(self.base.parent / "manifest.json")])

    def test_file_arguments_reject_relative_name(self):
        with self.assertRaises(ValueError):
            remote.checked_argv(self.base, ["-secret-file", "transfer-secret.txt"])

    def test_url_credentials_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "credential-bearing URLs"):
            remote.checked_argv(self.base, ["-nats", "nats://name:offline-marker@127.0.0.1:4222"])

    def test_verification_mismatch_stops_without_chmod(self):
        process = SimpleNamespace(stdout="b" * 64 + "  receiver\n")
        with patch.object(remote, "child", return_value=self.base / "receiver"), \
                patch.object(remote.subprocess, "run", return_value=process) as run, \
                patch.object(remote.os, "chmod") as chmod:
            with self.assertRaisesRegex(ValueError, "SHA256 mismatch"):
                remote.verified_files(self.base, {"files": [{"name": "receiver", "sha256": "a" * 64}]})
            self.assertEqual(run.call_args.args[0], ["sha256sum", "--", str(self.base / "receiver")])
            chmod.assert_not_called()

    def test_verification_success_sets_binary_mode_0700(self):
        with patch.object(remote, "child", return_value=self.base / "receiver"), \
                patch.object(remote.subprocess, "run", return_value=SimpleNamespace(stdout="a" * 64 + "  receiver\n")), \
                patch.object(remote.os, "chmod") as chmod:
            self.assertEqual(remote.verified_files(self.base, {"files": [{"name": "receiver", "sha256": "a" * 64}]}),
                             {"files": [{"name": "receiver", "sha256": "a" * 64}]})
            chmod.assert_called_once_with(self.base / "receiver", 0o700)

    def test_public_transfer_artifact_verification_sets_mode_0600(self):
        for name in ("manifest.json", "transfer-secret.txt", "receivers.public.json", "agents.public.json"):
            with self.subTest(name=name), patch.object(remote, "child", return_value=self.base / name), \
                    patch.object(remote.subprocess, "run", return_value=SimpleNamespace(stdout="a" * 64 + "  artifact\n")), \
                    patch.object(remote.os, "chmod") as chmod:
                remote.verified_files(self.base, {"files": [{"name": name, "sha256": "a" * 64}]})
                chmod.assert_called_once_with(self.base / name, 0o600)

    def test_verification_rejects_duplicate_entries(self):
        with patch.object(remote.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                remote.verified_files(self.base, {"files": [{"name": "receiver", "sha256": "a" * 64}] * 2})
            run.assert_not_called()

    def test_verification_cannot_read_private_key_files(self):
        with patch.object(remote.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "public deployment artifacts"):
                remote.verified_files(self.base, {"files": [{"name": "r1.private.json", "sha256": "a" * 64}]})
            run.assert_not_called()

    def test_existing_key_files_are_not_overwritten_or_read(self):
        public, private = Mock(), Mock()
        public.exists.return_value = False
        private.exists.return_value = True
        with patch.object(remote, "child", side_effect=[public, private]), \
                patch.object(remote.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "never overwrite"):
                remote.keygen(self.base, {"receiver_id": "r1", "key_id": "r1-key"})
            run.assert_not_called()
            public.read_text.assert_not_called()
            private.read_text.assert_not_called()

    def test_keygen_returns_only_public_filename(self):
        public, private, executable = Mock(), Mock(), self.base / "receiver-keygen"
        for path in (public, private):
            path.exists.return_value = False
            path.is_file.return_value = True
            path.is_symlink.return_value = False
            path.stat.return_value = SimpleNamespace(st_mode=stat.S_IFREG | 0o600)
        public.name = "r1.public.json"
        with patch.object(remote, "child", side_effect=[public, private, executable]), \
                patch.object(remote.subprocess, "run") as run:
            value = remote.keygen(self.base, {"receiver_id": "r1", "key_id": "r1-key"})
            self.assertEqual(value, {"public_name": "r1.public.json", "receiver_id": "r1", "key_id": "r1-key"})
            self.assertNotIn("private_key", json.dumps(value))
            self.assertIn("-private-out", run.call_args.args[0])
            public.read_text.assert_not_called()
            private.read_text.assert_not_called()

    def owned(self, receipt=None, identity=None, exists=True):
        path = Mock()
        path.exists.return_value = exists
        path.stat.return_value = SimpleNamespace(st_mode=stat.S_IFREG | 0o600)
        path.read_text.return_value = json.dumps(receipt if receipt is not None else self.record)
        return (patch.object(remote, "child", side_effect=[path, self.base / "receiver"]),
                patch.object(remote, "process_identity", return_value=identity if identity is not None else self.current))

    def test_missing_pid_receipt_does_not_accept_supplied_pid(self):
        path = Mock()
        path.exists.return_value = False
        with patch.object(remote, "child", return_value=path), patch.object(remote, "process_identity") as identity:
            self.assertEqual(remote.owned_process(self.base, "receiver"), (None, None))
            identity.assert_not_called()

    def test_invalid_pid_receipt_refuses_without_reading_process(self):
        path = Mock()
        path.exists.return_value = True
        path.stat.return_value = SimpleNamespace(st_mode=stat.S_IFREG | 0o600)
        path.read_text.return_value = "invalid-json"
        with patch.object(remote, "child", return_value=path), patch.object(remote, "process_identity") as identity:
            with self.assertRaises(json.JSONDecodeError):
                remote.owned_process(self.base, "receiver")
            identity.assert_not_called()

    def test_foreign_workdir_receipt_refused(self):
        record = {**self.record, "workdir": "another-directory"}
        children, identity = self.owned(receipt=record)
        with children, identity as query:
            with self.assertRaisesRegex(ValueError, "scope mismatch"):
                remote.owned_process(self.base, "receiver")
            query.assert_not_called()

    def test_live_reused_pid_refused(self):
        children, identity = self.owned(identity={**self.current, "start_ticks": "new-process"})
        with children, identity:
            with self.assertRaisesRegex(ValueError, "identity mismatch"):
                remote.owned_process(self.base, "receiver")

    def test_stop_already_exited_does_not_signal(self):
        with patch.object(remote, "owned_process", return_value=(self.record, None)), \
                patch.object(remote.os, "pidfd_open", create=True) as open_pid:
            self.assertEqual(remote.stop(self.base, {"role": "receiver", "pid": 999})["state"], "already_exited")
            open_pid.assert_not_called()

    def test_stop_only_signals_pid_from_owned_receipt(self):
        with patch.object(remote, "owned_process", return_value=(self.record, self.current)), \
                patch.object(remote.os, "pidfd_open", return_value=77, create=True) as open_pid, \
                patch.object(remote.signal, "pidfd_send_signal", create=True) as send, \
                patch.object(remote, "process_identity", side_effect=[self.current, None]), \
                patch.object(remote.os, "close") as close:
            self.assertEqual(remote.stop(self.base, {"role": "receiver", "pid": 999})["state"], "stopped")
            open_pid.assert_called_once_with(31, 0)
            send.assert_called_once_with(77, remote.signal.SIGTERM)
            close.assert_called_once_with(77)

    def test_pid_changes_after_pidfd_open_no_signal(self):
        with patch.object(remote, "owned_process", return_value=(self.record, self.current)), \
                patch.object(remote.os, "pidfd_open", return_value=77, create=True), \
                patch.object(remote.signal, "pidfd_send_signal", create=True) as send, \
                patch.object(remote, "process_identity", return_value={**self.current, "start_ticks": "different"}), \
                patch.object(remote.os, "close") as close:
            with self.assertRaisesRegex(ValueError, "PID changed"):
                remote.stop(self.base, {"role": "receiver"})
            send.assert_not_called()
            close.assert_called_once_with(77)

    def test_collection_never_reads_private_or_output_files(self):
        for name in ("r1.private.json", "output.bin", "transfer-secret.txt"):
            with self.subTest(name=name), patch.object(remote, "file_hash") as digest:
                with self.assertRaises(ValueError):
                    remote.collect(self.base, {"names": [name]})
                digest.assert_not_called()

    def test_hash_cannot_target_private_files(self):
        with patch.object(remote, "file_hash") as digest:
            with self.assertRaises(ValueError):
                remote.output_hash(self.base, {"name": "r1.private.json"})
            digest.assert_not_called()

    def test_linux_start_uses_nohup_detached_and_private_pid_receipt(self):
        process = Mock(pid=31)
        with patch.object(remote, "child", side_effect=lambda base, name, **kw: base / name), \
                patch.object(remote.shutil, "which", return_value="/usr/bin/nohup"), \
                patch.object(remote.subprocess, "Popen", return_value=process) as spawn, \
                patch.object(remote, "process_identity", return_value=self.current), \
                patch.object(remote, "private_json") as receipt, \
                patch.object(remote.os, "pidfd_open", return_value=77, create=True), \
                patch.object(remote.signal, "pidfd_send_signal", create=True) as send, \
                patch.object(remote.os, "close") as close:
            result = remote.start(self.base, {"role": "receiver", "exe": "receiver", "argv": ["-listen", "0.0.0.0:19002"]})
            self.assertEqual(spawn.call_args.args[0], ["/usr/bin/nohup", str(self.base / "receiver"), "-listen", "0.0.0.0:19002"])
            self.assertTrue(spawn.call_args.kwargs["start_new_session"])
            self.assertEqual(spawn.call_args.kwargs["stdin"], remote.subprocess.DEVNULL)
            self.assertEqual(receipt.call_args.args[0], self.base / "receiver.pid.json")
            self.assertEqual(result["pid"], 31)
            self.assertIs(remote.CHILDREN["receiver"], process)
            send.assert_not_called()
            close.assert_called_once_with(77)
        remote.CHILDREN.clear()

    def test_start_receipt_failure_terminates_only_new_child(self):
        process = Mock(pid=31)
        process.poll.return_value = None
        with patch.object(remote, "child", side_effect=lambda base, name, **kw: base / name), \
                patch.object(remote.shutil, "which", return_value="/usr/bin/nohup"), \
                patch.object(remote.subprocess, "Popen", return_value=process), \
                patch.object(remote, "process_identity", return_value=self.current), \
                patch.object(remote, "private_json", side_effect=OSError("offline receipt write failure")), \
                patch.object(remote.os, "pidfd_open", return_value=77, create=True), \
                patch.object(remote.signal, "pidfd_send_signal", create=True) as send, \
                patch.object(remote.os, "close") as close:
            with self.assertRaisesRegex(OSError, "receipt write failure"):
                remote.start(self.base, {"role": "receiver", "exe": "receiver", "argv": []})
            send.assert_called_once_with(77, remote.signal.SIGTERM)
            process.wait.assert_called_once_with(timeout=10)
            close.assert_called_once_with(77)
            self.assertNotIn("receiver", remote.CHILDREN)

    def test_start_identity_failure_terminates_new_child(self):
        process = Mock(pid=31)
        process.poll.return_value = None
        with patch.object(remote, "child", side_effect=lambda base, name, **kw: base / name), \
                patch.object(remote.shutil, "which", return_value="/usr/bin/nohup"), \
                patch.object(remote.subprocess, "Popen", return_value=process), \
                patch.object(remote, "process_identity", side_effect=OSError("offline identity unavailable")), \
                patch.object(remote, "private_json") as receipt, \
                patch.object(remote.os, "pidfd_open", return_value=77, create=True), \
                patch.object(remote.signal, "pidfd_send_signal", create=True) as send, \
                patch.object(remote.os, "close"):
            with self.assertRaisesRegex(OSError, "identity unavailable"):
                remote.start(self.base, {"role": "receiver", "exe": "receiver", "argv": []})
            send.assert_called_once_with(77, remote.signal.SIGTERM)
            process.wait.assert_called_once_with(timeout=10)
            receipt.assert_not_called()

    def test_start_safe_handle_failure_reaps_only_its_popen_child(self):
        process = Mock(pid=31)
        process.poll.return_value = None
        with patch.object(remote, "child", side_effect=lambda base, name, **kw: base / name), \
                patch.object(remote.shutil, "which", return_value="/usr/bin/nohup"), \
                patch.object(remote.subprocess, "Popen", return_value=process), \
                patch.object(remote, "process_identity") as identity, \
                patch.object(remote.os, "pidfd_open", side_effect=OSError("offline pidfd unavailable"), create=True), \
                patch.object(remote.signal, "pidfd_send_signal", create=True) as send:
            with self.assertRaisesRegex(OSError, "pidfd unavailable"):
                remote.start(self.base, {"role": "receiver", "exe": "receiver", "argv": []})
            process.terminate.assert_called_once_with()
            process.wait.assert_called_once_with(timeout=10)
            identity.assert_not_called()
            send.assert_not_called()

    def test_start_rejects_role_binary_mismatch(self):
        with patch.object(remote.subprocess, "Popen") as spawn:
            with self.assertRaises(ValueError):
                remote.start(self.base, {"role": "receiver", "exe": "sender", "argv": []})
            spawn.assert_not_called()

    def test_windows_source_has_hidden_process_and_private_acl_policy(self):
        source = (HERE / "remote_windows.ps1").read_text(encoding="utf-8")
        self.assertIn("[DemoDeploy.Native.ProcessApi]::Launch($exe,$commandLine,$Base,$standard)", source)
        self.assertIn("CREATE_BREAKAWAY_FROM_JOB | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT", source)
        self.assertIn("CREATE_NEW", source)
        self.assertIn("Kernel.CreateFileW", source)
        self.assertIn("PROC_THREAD_ATTRIBUTE_HANDLE_LIST", source)
        self.assertIn("3 * IntPtr.Size", source)
        self.assertIn("STARTF_USESTDHANDLES", source)
        self.assertIn("startup.StartupInfo.hStdInput = inherited[0]", source)
        self.assertIn("startup.StartupInfo.hStdOutput = inherited[1]", source)
        self.assertIn("startup.StartupInfo.hStdError = inherited[2]", source)
        self.assertIn("function Convert-DemoArg", source)
        self.assertIn("2 * $slashes + 1", source)
        self.assertIn("2 * $slashes", source)
        self.assertIn("$item.SetAccessControl($security)", source)
        self.assertIn("S-1-5-18", source)
        self.assertIn("Assert-NoReparse $base", source)
        self.assertIn("Get-FileHash -LiteralPath $path -Algorithm SHA256", source)

    def test_windows_stop_is_bound_to_receipt_and_rechecks_identity(self):
        source = (HERE / "remote_windows.ps1").read_text(encoding="utf-8")
        stop = source.split("function Invoke-DemoStop", 1)[1].split("function Invoke-DemoHash", 1)[0]
        self.assertIn("Get-OwnedProcess $Base $Request.role $true", stop)
        self.assertIn("$owned.process.Identity()", stop)
        self.assertLess(stop.index("Test-DemoIdentity $owned.record $current"),
                        stop.index("$owned.process.TerminateAndWait(10000)"))
        self.assertIn("$owned.process.Dispose()", stop)
        self.assertNotIn("ProcessApi]::Open", stop)
        self.assertNotIn("Stop" + "-Process", source)
        self.assertNotIn("$Request.pid", source)
        identity = source.split("function Test-DemoIdentity", 1)[1].split("function Get-OwnedProcess", 1)[0]
        for field in ("pid", "creation_filetime", "exe"):
            self.assertIn("$Record." + field, identity)
            self.assertIn("$Current." + field, identity)
        self.assertNotIn("command_line", source)

    def test_windows_start_cleanup_uses_fresh_process_object(self):
        source = (HERE / "remote_windows.ps1").read_text(encoding="utf-8")
        start = source.split("function Invoke-DemoStart", 1)[1].split("function Invoke-DemoStatus", 1)[0]
        self.assertIn("$process = [DemoDeploy.Native.ProcessApi]::Launch", start)
        self.assertIn("$process.TerminateAndWait(10000)", start)
        self.assertIn("$process.Dispose()", start)
        self.assertIn("$process.Identity()", start)
        self.assertLess(start.index("$process.IsAlive()"), start.index("Write-DemoReceipt $pidPath"))
        self.assertNotIn("GetProcessById", start)
        self.assertNotIn("ProcessApi]::Open", start)
        self.assertIn("spawned-child cleanup failed", start)

    def test_windows_identity_lookup_does_not_hide_query_errors(self):
        source = (HERE / "remote_windows.ps1").read_text(encoding="utf-8")
        identity = source.split("function Get-DemoIdentity", 1)[1].split("function Test-DemoIdentity", 1)[0]
        self.assertIn("$ErrorActionPreference = 'Stop'", source)
        self.assertIn("[DemoDeploy.Native.ProcessApi]::Open($ProcessId,$false)", identity)
        self.assertIn("if ($null -eq $process) { return $null }", identity)
        self.assertIn("finally { $process.Dispose() }", identity)
        self.assertNotIn("catch", identity)
        self.assertNotIn("SilentlyContinue", identity)
        self.assertNotIn("-ErrorAction Ignore", identity)
        native_open = source.split("public static ProcessHandle Open", 1)[1].split("public static ProcessHandle Launch", 1)[0]
        self.assertIn("PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE", native_open)
        self.assertIn("if (forStop) rights |= PROCESS_TERMINATE", native_open)
        self.assertIn("if (error == 87) return null", native_open)
        self.assertIn("throw new Win32Exception(error", native_open)

    def test_windows_code_paths_have_no_forbidden_cmdlets(self):
        import demo
        source = (HERE / "remote_windows.ps1").read_text(encoding="utf-8")
        forbidden = ("Get" + "-CimInstance", "Invoke" + "-CimMethod", "Get" + "-WmiObject",
                     "Get" + "-NetTCPConnection", "Start" + "-Process", "Set" + "-Acl")
        for command in forbidden:
            with self.subTest(command=command):
                self.assertNotIn(command.casefold(), source.casefold())
                self.assertNotIn(command.casefold(), demo.READONLY_WINDOWS.casefold())
        for text in (source, demo.READONLY_WINDOWS):
            self.assertIn("[Environment]::OSVersion.Platform", text)
            self.assertIn("ProductName", text)
            self.assertIn("GetActiveTcpListeners()", text)

    def test_windows_breakaway_denial_has_no_launch_fallback(self):
        source = (HERE / "remote_windows.ps1").read_text(encoding="utf-8")
        launch = source.split("public static ProcessHandle Launch", 1)[1].split("function Initialize-DemoNative", 1)[0]
        capture = "int createError = started ? 0 : Marshal.GetLastWin32Error();"
        deny = 'if (createError == 5) throw new Win32Exception(createError, "job breakaway not permitted")'
        self.assertIn(capture, launch)
        self.assertIn(deny, launch)
        self.assertEqual(launch.count("Kernel.CreateProcessW("), 1)
        self.assertLess(launch.index("Kernel.CreateProcessW("), launch.index(capture))
        self.assertLess(launch.index(capture), launch.index("standard.Dispose();"))
        self.assertLess(launch.index("standard.Dispose();"), launch.index(deny))
        self.assertIn("process.TerminateAndWait(10000)", launch)
        self.assertIn("if (started) { rawProcess = information.hProcess; rawThread = information.hThread; }", launch)
        self.assertIn("Kernel.CloseHandle(rawThread)", launch)
        cleanup = launch.split("} catch (Exception error) {", 1)[1]
        self.assertIn("TerminateRawAndWait(rawProcess)", cleanup)
        self.assertIn("if (rawThread != IntPtr.Zero && !Kernel.CloseHandle(rawThread))", cleanup)
        self.assertNotIn("Kernel.OpenProcess(", launch)

    def test_windows_createfile_roles_are_exclusive_and_failures_keep_native_error(self):
        source = (HERE / "remote_windows.ps1").read_text(encoding="utf-8")
        standard = source.split("class StandardHandles", 1)[1].split("public static class ProcessApi", 1)[0]
        null_open = standard.split("private static SafeFileHandle OpenNullInput", 1)[1].split("private static SafeFileHandle OpenRoleLog", 1)[0]
        log_open = standard.split("private static SafeFileHandle OpenRoleLog", 1)[1].split("public static StandardHandles Open", 1)[0]
        self.assertIn('"NUL"', null_open)
        self.assertIn("GENERIC_READ", null_open)
        self.assertIn("OPEN_EXISTING", null_open)
        self.assertNotIn("CREATE_NEW", null_open)
        self.assertIn("GENERIC_WRITE", log_open)
        self.assertIn("CREATE_NEW", log_open)
        self.assertIn("FILE_FLAG_OPEN_REPARSE_POINT", log_open)
        self.assertNotIn("OPEN_EXISTING", log_open)
        self.assertNotIn("CREATE_ALWAYS", standard)
        self.assertNotIn("OPEN_ALWAYS", standard)
        self.assertIn("Kernel.CreateFileW", standard)
        self.assertIn("SetLastError = true", source)
        self.assertIn("Marshal.GetLastWin32Error()", source)
        self.assertIn("new Win32Exception(code", source)
        self.assertIn("Dispose()", standard)

    def test_windows_createfile_failure_and_existing_log_never_write_receipt(self):
        # AST-selected orchestration functions plus mocks; no native DLL or helper entry runs.
        executable = shutil.which("powershell.exe") or shutil.which("pwsh")
        if executable is None:
            self.skipTest("PowerShell unavailable: pure CreateFile failure mock not executed")
        path_literal = str(HERE / "remote_windows.ps1").replace("'", "''")
        script = r"""
$ErrorActionPreference='Stop'
$parseTokens=$null;$parseErrors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile('__PATH__',[ref]$parseTokens,[ref]$parseErrors)
if($parseErrors.Count -gt 0){throw ($parseErrors|Out-String)}
foreach($name in @('Assert-Demo','Convert-DemoArg','Get-DemoCommandLine','Invoke-DemoStart')){
 $selected=$ast.Find({param($node)$node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name},$true)
 if($null -eq $selected){throw 'required pure startup function missing'}
 . ([scriptblock]::Create($selected.Extent.Text))
}
$DemoRoles=@{receiver='receiver.exe'}
$script:openCalls=0;$script:receiptCalls=0;$script:aclCalls=0;$script:existingPath=$null
function Initialize-DemoNative {}
function Get-DemoChild {param([string]$Base,[string]$Name,[bool]$Required=$false) return [IO.Path]::Combine($Base,$Name)}
function Get-DemoArgv {param([string]$Base,[object]$Argv) return ,@($Argv)}
function Test-Path {param([string]$LiteralPath) return ($null -ne $script:existingPath -and $LiteralPath -eq $script:existingPath)}
function Set-PrivateAcl {$script:aclCalls++}
function Write-DemoReceipt {$script:receiptCalls++}
function Open-DemoStandardHandles {
 param([string]$Stdout,[string]$Stderr)
 $script:openCalls++
 throw [ComponentModel.Win32Exception]::new(80,'CreateFileW(stdout) failed (Win32 80)')
}
$base='C:\offline-demo';$request=[pscustomobject]@{role='receiver';exe='receiver.exe';argv=@('-n','30','127.0.0.1')}
$nativeCode=$null;$nativeMessage=$null
try {[void](Invoke-DemoStart $base $request);throw 'startup unexpectedly succeeded'}
catch {$errorObject=$_.Exception;while($null -ne $errorObject.InnerException){$errorObject=$errorObject.InnerException};
 if($errorObject -is [ComponentModel.Win32Exception]){$nativeCode=$errorObject.NativeErrorCode};$nativeMessage=$errorObject.Message}
$first=@{code=$nativeCode;message=$nativeMessage;open_calls=$script:openCalls;receipt_calls=$script:receiptCalls;acl_calls=$script:aclCalls}
$script:openCalls=0;$script:receiptCalls=0;$script:aclCalls=0;$script:existingPath=[IO.Path]::Combine($base,'receiver.stdout.log')
$existingRejected=$false;$existingMessage=$null
try {[void](Invoke-DemoStart $base $request)}catch {$existingRejected=$true;$existingMessage=$_.Exception.Message}
$second=@{rejected=$existingRejected;message=$existingMessage;open_calls=$script:openCalls;receipt_calls=$script:receiptCalls;acl_calls=$script:aclCalls}
[Console]::Out.WriteLine((@{native_failure=$first;existing_log=$second}|ConvertTo-Json -Depth 4 -Compress))
""".replace("__PATH__", path_literal)
        options = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}
        result = subprocess.run([executable, "-NoProfile", "-NonInteractive", "-Command", script],
                                check=True, text=True, capture_output=True, timeout=30, **options)
        value = json.loads(result.stdout.strip())
        self.assertEqual(value["native_failure"], {"code": 80, "message": "CreateFileW(stdout) failed (Win32 80)",
                                                  "open_calls": 1, "receipt_calls": 0, "acl_calls": 0})
        self.assertEqual({k: value["existing_log"][k] for k in ("rejected", "open_calls", "receipt_calls", "acl_calls")},
                         {"rejected": True, "open_calls": 0, "receipt_calls": 0, "acl_calls": 0})
        self.assertIn("process evidence already exists", value["existing_log"]["message"])

    def test_windows_private_acl_pure_function_sets_account_owner(self):
        # Fresh descriptors remain in memory; the item's SetAccessControl method is mocked.
        if os.name != "nt":
            self.skipTest("Windows ACL objects unavailable on this platform")
        executable = shutil.which("powershell.exe") or shutil.which("pwsh")
        if executable is None:
            self.skipTest("PowerShell unavailable: in-memory Windows ACL test not executed")
        path_literal = str(HERE / "remote_windows.ps1").replace("'", "''")
        script = r"""
$ErrorActionPreference = 'Stop'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile('__PATH__',[ref]$tokens,[ref]$errors)
if ($errors.Count -gt 0) { throw ($errors | Out-String) }
foreach ($functionName in @('Assert-Demo','Assert-PrivateAcl','Set-PrivateAcl')) {
    $selected = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $functionName },$true)
    if ($null -eq $selected) { throw 'selected pure ACL function missing' }
    . ([scriptblock]::Create($selected.Extent.Text))
}
$DemoSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$script:acl = [Security.AccessControl.DirectorySecurity]::new()
$adminSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$script:acl.SetOwner($adminSid)
$adminRule = [Security.AccessControl.FileSystemAccessRule]::new($adminSid,[Security.AccessControl.FileSystemRights]::FullControl,[Security.AccessControl.AccessControlType]::Allow)
[void] $script:acl.AddAccessRule($adminRule)
$auditRule = [Security.AccessControl.FileSystemAuditRule]::new($adminSid,[Security.AccessControl.FileSystemRights]::FullControl,[Security.AccessControl.AuditFlags]::Success)
[void] $script:acl.AddAuditRule($auditRule)
$script:descriptors = [Collections.Generic.List[object]]::new()
$script:getItemCalls = 0
function Get-Acl { param([string]$LiteralPath) return $script:acl }
function Get-Item {
 param([string]$LiteralPath,[switch]$Force)
 $script:getItemCalls++
 $item=[pscustomobject]@{path=$LiteralPath}
 $item|Add-Member -MemberType ScriptMethod -Name SetAccessControl -Value {
  param($Security)
  $script:descriptors.Add($Security)
  $script:acl=$Security
 }
 return $item
}
Set-PrivateAcl 'C:\offline-demo\file.txt' $false
Set-PrivateAcl 'C:\offline-demo\file.txt' $false
Set-PrivateAcl 'C:\offline-demo\directory' $true
Set-PrivateAcl 'C:\offline-demo\directory' $true
$rows=@()
foreach($descriptor in $script:descriptors){
 $rules=@($descriptor.Access)
 $ids=@($rules|ForEach-Object{$_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value})
 $rows+=@{owner_is_current=($descriptor.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $DemoSid);
          protected=$descriptor.AreAccessRulesProtected;
          exactly_private=($ids.Count -eq 2 -and $DemoSid -in $ids -and 'S-1-5-18' -in $ids);
          only_allow=(@($rules|Where-Object AccessControlType -ne 'Allow').Count -eq 0);
          no_inherited=(@($rules|Where-Object IsInherited).Count -eq 0);
          full_control=(@($rules|Where-Object{($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -ne [Security.AccessControl.FileSystemRights]::FullControl}).Count -eq 0);
          no_audit_rules=($descriptor.GetAuditRules($true,$true,[Security.Principal.SecurityIdentifier]).Count -eq 0);
          kind=$descriptor.GetType().Name;
          inheritance=@($rules|ForEach-Object{$_.InheritanceFlags.ToString()})}
}
$fresh=$true
for($i=0;$i -lt $script:descriptors.Count;$i++){for($j=$i+1;$j -lt $script:descriptors.Count;$j++){
 if([object]::ReferenceEquals($script:descriptors[$i],$script:descriptors[$j])){$fresh=$false}}}
$result=@{get_item_calls=$script:getItemCalls;write_calls=$script:descriptors.Count;fresh_every_call=$fresh;rows=$rows}
[Console]::Out.WriteLine(($result | ConvertTo-Json -Depth 8 -Compress))
""".replace("__PATH__", path_literal)
        result = subprocess.run([executable, "-NoProfile", "-NonInteractive", "-Command", script],
                                check=True, text=True, capture_output=True, timeout=30,
                                creationflags=subprocess.CREATE_NO_WINDOW)
        value = json.loads(result.stdout.strip())
        self.assertEqual({k: value[k] for k in ("get_item_calls", "write_calls", "fresh_every_call")},
                         {"get_item_calls": 4, "write_calls": 4, "fresh_every_call": True})
        self.assertEqual(len(value["rows"]), 4)
        for index, row in enumerate(value["rows"]):
            for key in ("owner_is_current", "protected", "exactly_private", "only_allow", "no_inherited",
                        "full_control", "no_audit_rules"):
                self.assertIs(row[key], True, (index, key))
            self.assertEqual(row["kind"], "FileSecurity" if index < 2 else "DirectorySecurity")
            self.assertEqual(row["inheritance"], ["None", "None"] if index < 2 else
                             ["ContainerInherit, ObjectInherit", "ContainerInherit, ObjectInherit"])

    def test_windows_acl_setter_builds_fresh_owner_and_dacl_without_audit_writes(self):
        source = (HERE / "remote_windows.ps1").read_text(encoding="utf-8")
        setter = source.split("function Set-PrivateAcl", 1)[1].split("function Get-DemoWorkdir", 1)[0]
        self.assertIn("[Security.AccessControl.DirectorySecurity]::new()", setter)
        self.assertIn("[Security.AccessControl.FileSecurity]::new()", setter)
        self.assertIn("$security.SetOwner", setter)
        self.assertIn("$security.SetAccessRuleProtection($true, $false)", setter)
        self.assertIn("$item.SetAccessControl($security)", setter)
        self.assertNotIn("Get-Acl", setter)
        self.assertNotIn("Set" + "-Acl", setter)
        self.assertNotIn("icacls", setter.casefold())
        self.assertNotIn(".AddAuditRule", setter)
        self.assertNotIn(".SetAuditRule", setter)
        self.assertLess(setter.index("$item.SetAccessControl($security)"), setter.index("Assert-PrivateAcl $Path"))

    def test_windows_pure_quoting_ast_extraction(self):
        # Run only the selected pure quoting function; the helper's entry point is never run.
        executable = shutil.which("powershell.exe") or shutil.which("pwsh")
        if executable is None:
            self.skipTest("PowerShell unavailable: pure Windows quoting function not executed")
        path_literal = str(HERE / "remote_windows.ps1").replace("'", "''")
        script = r"""
$parseTokens = $null; $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile('__PATH__',[ref]$parseTokens,[ref]$parseErrors)
if ($parseErrors.Count -gt 0) { throw ($parseErrors | Out-String) }
$quoteAst = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Convert-DemoArg' },$true)
if ($null -eq $quoteAst) { throw 'pure quoting function not found' }
. ([scriptblock]::Create($quoteAst.Extent.Text))
$values = @('plain','a b','C:\demo space\','a"b','')
$result = @($values | ForEach-Object { Convert-DemoArg $_ })
[Console]::Out.WriteLine(($result | ConvertTo-Json -Compress))
""".replace("__PATH__", path_literal)
        options = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}
        result = subprocess.run([executable, "-NoProfile", "-NonInteractive", "-Command", script],
                                check=True, text=True, capture_output=True, timeout=30, **options)
        self.assertEqual(json.loads(result.stdout.strip()),
                         ['"plain"', '"a b"', '"C:\\demo space\\\\"', '"a\\"b"', '""'])

    def test_windows_createprocess_command_line_quotes_executable_and_every_argument(self):
        # Only these pure AST functions run; Add-Type and the helper entry point do not run.
        executable = shutil.which("powershell.exe") or shutil.which("pwsh")
        if executable is None:
            self.skipTest("PowerShell unavailable: pure command-line construction not executed")
        path_literal = str(HERE / "remote_windows.ps1").replace("'", "''")
        script = r"""
$ErrorActionPreference = 'Stop'
$parseTokens=$null;$parseErrors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile('__PATH__',[ref]$parseTokens,[ref]$parseErrors)
if($parseErrors.Count -gt 0){throw ($parseErrors|Out-String)}
foreach($name in @('Assert-Demo','Convert-DemoArg','Get-DemoCommandLine')){
 $selected=$ast.Find({param($node)$node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name},$true)
 if($null -eq $selected){throw 'required pure command-line function missing'}
 . ([scriptblock]::Create($selected.Extent.Text))
}
$exe='C:\demo space\receiver.exe'
$normal=Get-DemoCommandLine $exe @('-n','30','127.0.0.1')
$special=Get-DemoCommandLine $exe @('a"b','C:\path with space\','')
$empty=Get-DemoCommandLine $exe @()
[Console]::Out.WriteLine((@{normal=$normal;special=$special;empty=$empty}|ConvertTo-Json -Compress))
""".replace("__PATH__", path_literal)
        options = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}
        result = subprocess.run([executable, "-NoProfile", "-NonInteractive", "-Command", script],
                                check=True, text=True, capture_output=True, timeout=30, **options)
        self.assertEqual(json.loads(result.stdout.strip()), {
            "normal": '"C:\\demo space\\receiver.exe" "-n" "30" "127.0.0.1"',
            "special": '"C:\\demo space\\receiver.exe" "a\\"b" "C:\\path with space\\\\" ""',
            "empty": '"C:\\demo space\\receiver.exe"',
        })


if __name__ == "__main__":
    unittest.main()
