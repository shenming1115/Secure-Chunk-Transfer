"""Explicit opt-in Windows localhost integration; discovery performs no actions.

Run only after review with --execute --evidence-dir <new absolute directory>.
The stand-ins are a private Windows PING copy and a public-data dummy keygen,
never a deployed Receiver or real key material.
"""

import argparse
import ctypes
from ctypes import wintypes
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time
import traceback
import unittest


PUBLIC_DUMMY_KEYGEN = r'''using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
public static class DemoPublicDummyKeygen {
    public static int Main(string[] args) {
        try {
            var flags = new Dictionary<string,string>(StringComparer.Ordinal);
            if (args.Length != 8) throw new ArgumentException("exactly four public fixture options required");
            for (int i = 0; i < args.Length; i += 2) flags.Add(args[i], args[i + 1]);
            foreach (string flag in new string[] { "-receiver-id", "-key-id", "-public-out", "-private-out" })
                if (!flags.ContainsKey(flag)) throw new ArgumentException("fixture option missing");
            string publicPath = Path.GetFullPath(flags["-public-out"]);
            string privatePath = Path.GetFullPath(flags["-private-out"]);
            if (!String.Equals(Path.GetDirectoryName(publicPath), Path.GetDirectoryName(privatePath), StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("fixture outputs must share the test directory");
            byte[] payload = Encoding.UTF8.GetBytes("{\"public_demo_dummy\":true,\"not_a_key\":true}\n");
            using (var file = new FileStream(privatePath, FileMode.CreateNew, FileAccess.Write))
                file.Write(payload, 0, payload.Length);
            using (var file = new FileStream(publicPath, FileMode.CreateNew, FileAccess.Write))
                file.Write(payload, 0, payload.Length);
            Console.WriteLine("public dummy keygen fixture; no cryptographic keys generated");
            return 0;
        } catch (Exception error) {
            Console.Error.WriteLine(error.ToString());
            return 3;
        }
    }
}
'''


KILL_ON_CLOSE = 0x00002000
BREAKAWAY_OK = 0x00000800
CREATE_SUSPENDED = 0x00000004
CREATE_NO_WINDOW = 0x08000000
EXTENDED_STARTUPINFO = 0x00080000
STARTF_USESTDHANDLES = 0x00000100
HANDLE_LIST = 0x00020002
QUERY_LIMITED = 0x00001000
SYNCHRONIZE = 0x00100000
TERMINATE = 0x00000001
WAIT_OBJECT_0 = 0
WAIT_TIMEOUT = 258


def utc():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def ps_quote(value):
    return "'" + str(value).replace("'", "''") + "'"


class FILETIME(ctypes.Structure):
    _fields_ = [("low", wintypes.DWORD), ("high", wintypes.DWORD)]


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("length", wintypes.DWORD), ("descriptor", ctypes.c_void_p),
                ("inherit", wintypes.BOOL)]


class STARTUPINFO(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("reserved", wintypes.LPWSTR),
                ("desktop", wintypes.LPWSTR), ("title", wintypes.LPWSTR),
                ("x", wintypes.DWORD), ("y", wintypes.DWORD),
                ("x_size", wintypes.DWORD), ("y_size", wintypes.DWORD),
                ("x_count", wintypes.DWORD), ("y_count", wintypes.DWORD),
                ("fill", wintypes.DWORD), ("flags", wintypes.DWORD),
                ("show", wintypes.WORD), ("reserved_count", wintypes.WORD),
                ("reserved_bytes", ctypes.c_void_p), ("stdin", wintypes.HANDLE),
                ("stdout", wintypes.HANDLE), ("stderr", wintypes.HANDLE)]


class STARTUPINFOEX(ctypes.Structure):
    _fields_ = [("info", STARTUPINFO), ("attributes", ctypes.c_void_p)]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [("process", wintypes.HANDLE), ("thread", wintypes.HANDLE),
                ("pid", wintypes.DWORD), ("tid", wintypes.DWORD)]


class BASIC_LIMITS(ctypes.Structure):
    _fields_ = [("process_time", ctypes.c_int64), ("job_time", ctypes.c_int64),
                ("flags", wintypes.DWORD), ("min_working", ctypes.c_size_t),
                ("max_working", ctypes.c_size_t), ("active_limit", wintypes.DWORD),
                ("affinity", ctypes.c_size_t), ("priority", wintypes.DWORD),
                ("scheduling", wintypes.DWORD)]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in
                ("read_ops", "write_ops", "other_ops", "read_bytes", "write_bytes", "other_bytes")]


class EXTENDED_LIMITS(ctypes.Structure):
    _fields_ = [("basic", BASIC_LIMITS), ("io", IO_COUNTERS),
                ("process_memory", ctypes.c_size_t), ("job_memory", ctypes.c_size_t),
                ("peak_process_memory", ctypes.c_size_t), ("peak_job_memory", ctypes.c_size_t)]


class ACCOUNTING(ctypes.Structure):
    _fields_ = [("user_time", ctypes.c_int64), ("kernel_time", ctypes.c_int64),
                ("period_user_time", ctypes.c_int64), ("period_kernel_time", ctypes.c_int64),
                ("faults", wintypes.DWORD), ("total", wintypes.DWORD),
                ("active", wintypes.DWORD), ("terminated", wintypes.DWORD)]


class Native:
    """Only initialized by the opt-in test, with explicit 64-bit handle types."""
    def __init__(self):
        self.k = ctypes.WinDLL("kernel32", use_last_error=True)
        self.bind("CreateJobObjectW", [ctypes.c_void_p, wintypes.LPCWSTR], wintypes.HANDLE)
        self.bind("SetInformationJobObject", [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                             wintypes.DWORD], wintypes.BOOL)
        self.bind("QueryInformationJobObject", [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                               wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)], wintypes.BOOL)
        self.bind("AssignProcessToJobObject", [wintypes.HANDLE, wintypes.HANDLE], wintypes.BOOL)
        self.bind("IsProcessInJob", [wintypes.HANDLE, wintypes.HANDLE,
                                     ctypes.POINTER(wintypes.BOOL)], wintypes.BOOL)
        self.bind("GetCurrentProcess", [], wintypes.HANDLE)
        self.bind("CreatePipe", [ctypes.POINTER(wintypes.HANDLE), ctypes.POINTER(wintypes.HANDLE),
                                 ctypes.POINTER(SECURITY_ATTRIBUTES), wintypes.DWORD], wintypes.BOOL)
        self.bind("SetHandleInformation", [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD], wintypes.BOOL)
        self.bind("InitializeProcThreadAttributeList", [ctypes.c_void_p, wintypes.DWORD,
                  wintypes.DWORD, ctypes.POINTER(ctypes.c_size_t)], wintypes.BOOL)
        self.bind("UpdateProcThreadAttribute", [ctypes.c_void_p, wintypes.DWORD, ctypes.c_size_t,
                  ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p], wintypes.BOOL)
        self.bind("DeleteProcThreadAttributeList", [ctypes.c_void_p], None)
        self.bind("CreateProcessW", [wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p,
                  ctypes.c_void_p, wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p,
                  wintypes.LPCWSTR, ctypes.POINTER(STARTUPINFOEX),
                  ctypes.POINTER(PROCESS_INFORMATION)], wintypes.BOOL)
        self.bind("ResumeThread", [wintypes.HANDLE], wintypes.DWORD)
        self.bind("ReadFile", [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                               ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p], wintypes.BOOL)
        self.bind("WriteFile", [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                                ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p], wintypes.BOOL)
        self.bind("CloseHandle", [wintypes.HANDLE], wintypes.BOOL)
        self.bind("WaitForSingleObject", [wintypes.HANDLE, wintypes.DWORD], wintypes.DWORD)
        self.bind("TerminateProcess", [wintypes.HANDLE, wintypes.UINT], wintypes.BOOL)
        self.bind("GetExitCodeProcess", [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)], wintypes.BOOL)
        self.bind("OpenProcess", [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD], wintypes.HANDLE)
        self.bind("GetProcessTimes", [wintypes.HANDLE, ctypes.POINTER(FILETIME), ctypes.POINTER(FILETIME),
                                      ctypes.POINTER(FILETIME), ctypes.POINTER(FILETIME)], wintypes.BOOL)
        self.bind("QueryFullProcessImageNameW", [wintypes.HANDLE, wintypes.DWORD,
                                                 wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)], wintypes.BOOL)

    def bind(self, name, args, result):
        function = getattr(self.k, name)
        function.argtypes, function.restype = args, result

    def require(self, result, operation):
        if not result:
            code = ctypes.get_last_error()
            raise ctypes.WinError(code, operation)

    def close(self, handle):
        if handle:
            self.require(self.k.CloseHandle(handle), "CloseHandle")

    def in_job(self, process, job=None):
        result = wintypes.BOOL()
        self.require(self.k.IsProcessInJob(process, job, ctypes.byref(result)), "IsProcessInJob")
        return bool(result.value)

    def pipe(self):
        reader, writer = wintypes.HANDLE(), wintypes.HANDLE()
        security = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), None, True)
        self.require(self.k.CreatePipe(ctypes.byref(reader), ctypes.byref(writer),
                                      ctypes.byref(security), 0), "CreatePipe")
        return reader.value, writer.value

    def write(self, handle, data):
        offset = 0
        while offset < len(data):
            buffer = ctypes.create_string_buffer(data[offset:])
            written = wintypes.DWORD()
            self.require(self.k.WriteFile(handle, buffer, len(data) - offset,
                                          ctypes.byref(written), None), "WriteFile")
            if not written.value:
                raise RuntimeError("WriteFile returned zero bytes")
            offset += written.value

    def read_all(self, handle, on_chunk=None):
        chunks = []
        while True:
            buffer, read = ctypes.create_string_buffer(65536), wintypes.DWORD()
            ok = self.k.ReadFile(handle, buffer, len(buffer), ctypes.byref(read), None)
            if not ok:
                code = ctypes.get_last_error()
                if code == 109:  # ERROR_BROKEN_PIPE is EOF, all other errors are failures.
                    return b"".join(chunks)
                raise ctypes.WinError(code, "ReadFile")
            if not read.value:
                return b"".join(chunks)
            chunk = buffer.raw[:read.value]
            chunks.append(chunk)
            if on_chunk is not None:
                on_chunk(chunk)

    def process(self, pid, terminate=False):
        rights = QUERY_LIMITED | SYNCHRONIZE | (TERMINATE if terminate else 0)
        handle = self.k.OpenProcess(rights, False, pid)
        if not handle:
            code = ctypes.get_last_error()
            if code == 87:
                return None
            raise ctypes.WinError(code, "OpenProcess")
        return Process(self, handle, pid)


class Process:
    def __init__(self, native, handle, pid):
        self.native, self.handle, self.pid = native, handle, pid

    def identity(self):
        created, ended, kernel, user = FILETIME(), FILETIME(), FILETIME(), FILETIME()
        self.native.require(self.native.k.GetProcessTimes(self.handle, ctypes.byref(created),
            ctypes.byref(ended), ctypes.byref(kernel), ctypes.byref(user)), "GetProcessTimes")
        size, image = wintypes.DWORD(32768), ctypes.create_unicode_buffer(32768)
        self.native.require(self.native.k.QueryFullProcessImageNameW(self.handle, 0, image,
                                                                    ctypes.byref(size)), "QueryFullProcessImageNameW")
        filetime = (created.high << 32) | created.low
        stamp = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(microseconds=filetime // 10)
        return {"pid": self.pid, "creation_filetime": filetime, "creation_utc": stamp.isoformat(), "exe": image.value}

    def wait(self, milliseconds):
        result = self.native.k.WaitForSingleObject(self.handle, milliseconds)
        if result not in (WAIT_OBJECT_0, WAIT_TIMEOUT):
            raise ctypes.WinError(ctypes.get_last_error(), "WaitForSingleObject")
        return result

    def code(self):
        code = wintypes.DWORD()
        self.native.require(self.native.k.GetExitCodeProcess(self.handle, ctypes.byref(code)), "GetExitCodeProcess")
        return code.value

    def terminate(self):
        if self.wait(0) == WAIT_TIMEOUT:
            self.native.require(self.native.k.TerminateProcess(self.handle, 93), "TerminateProcess(test-owned handle)")
            if self.wait(10000) != WAIT_OBJECT_0:
                raise RuntimeError("test-owned process did not exit within 10 seconds")

    def close(self):
        if self.handle:
            self.native.close(self.handle)
            self.handle = None


class Job:
    def __init__(self, native, allow_breakaway):
        self.native = native
        self.handle = native.k.CreateJobObjectW(None, None)
        native.require(self.handle, "CreateJobObjectW")
        self.flags = KILL_ON_CLOSE | (BREAKAWAY_OK if allow_breakaway else 0)
        limits = EXTENDED_LIMITS()
        limits.basic.flags = self.flags
        try:
            native.require(native.k.SetInformationJobObject(self.handle, 9, ctypes.byref(limits),
                                                            ctypes.sizeof(limits)), "SetInformationJobObject")
        except BaseException:
            self.close()
            raise

    def accounting(self):
        result, length = ACCOUNTING(), wintypes.DWORD()
        self.native.require(self.native.k.QueryInformationJobObject(self.handle, 1, ctypes.byref(result),
                              ctypes.sizeof(result), ctypes.byref(length)), "QueryInformationJobObject")
        return {"active": result.active, "total": result.total, "terminated": result.terminated,
                "flags": self.flags}

    def close(self):
        if self.handle:
            self.native.close(self.handle)
            self.handle = None


class HelperInvocation:
    """Suspended child -> assign this test job -> resume, with an exact pipe list."""
    def __init__(self, owner, name, workdir, request, job):
        self.owner, self.name, self.job = owner, name, job
        self.process = None
        self.handles, self.threads, self.output, self.read_errors = [], [], {}, []
        owner.invocations.append(self)
        owner.report["invocations"][name] = {"utc": utc(), "request": request, "job_flags": job.flags,
            "creation_flags": CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO, "status": "STARTING"}
        native = owner.native
        child_in, parent_in = native.pipe()
        self.handles.extend((child_in, parent_in))
        parent_out, child_out = native.pipe()
        self.handles.extend((parent_out, child_out))
        parent_err, child_err = native.pipe()
        self.handles.extend((parent_err, child_err))
        for handle in (parent_in, parent_out, parent_err):
            native.require(native.k.SetHandleInformation(handle, 1, 0), "SetHandleInformation(parent pipe)")
        attributes = None
        attribute_ready = False
        thread = None
        try:
            size = ctypes.c_size_t()
            native.k.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
            if ctypes.get_last_error() != 122 or not size.value:
                raise ctypes.WinError(ctypes.get_last_error(), "attribute list size")
            attributes = ctypes.create_string_buffer(size.value)
            native.require(native.k.InitializeProcThreadAttributeList(attributes, 1, 0, ctypes.byref(size)),
                           "InitializeProcThreadAttributeList")
            attribute_ready = True
            inherited = (wintypes.HANDLE * 3)(child_in, child_out, child_err)
            native.require(native.k.UpdateProcThreadAttribute(attributes, 0, HANDLE_LIST,
                inherited, ctypes.sizeof(inherited), None, None), "UpdateProcThreadAttribute(handle list)")
            startup = STARTUPINFOEX()
            startup.info.cb = ctypes.sizeof(startup)
            startup.info.flags = STARTF_USESTDHANDLES
            startup.info.stdin, startup.info.stdout, startup.info.stderr = child_in, child_out, child_err
            startup.attributes = ctypes.cast(attributes, ctypes.c_void_p)
            command = [str(owner.powershell), "-NoProfile", "-NonInteractive", "-File",
                       str(workdir / "remote_windows.ps1")]
            mutable = ctypes.create_unicode_buffer(subprocess.list2cmdline(command))
            info = PROCESS_INFORMATION()
            native.require(native.k.CreateProcessW(str(owner.powershell), mutable, None, None, True,
                CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO, None, str(workdir),
                ctypes.byref(startup), ctypes.byref(info)), "CreateProcessW(test helper)")
            self.process = Process(native, info.process, info.pid)
            owner.processes.append(self.process)
            thread = info.thread
            # No test request is consumed until this exact held process is assigned to the job.
            native.require(native.k.AssignProcessToJobObject(job.handle, info.process), "AssignProcessToJobObject")
            owner.report["invocations"][name] = {"utc": utc(), "request": request,
                "helper_identity": self.process.identity(), "helper_in_job": native.in_job(info.process, job.handle),
                "job_flags": job.flags, "creation_flags": CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO}
            if native.k.ResumeThread(thread) == 0xFFFFFFFF:
                raise ctypes.WinError(ctypes.get_last_error(), "ResumeThread")
            for handle in (child_in, child_out, child_err):
                self.close_handle(handle)
            for kind, handle in (("stdout", parent_out), ("stderr", parent_err)):
                reader = threading.Thread(target=self.read, args=(kind, handle), daemon=True)
                self.threads.append(reader)
                reader.start()
            native.write(parent_in, (json.dumps(request) + "\n").encode("utf-8"))
            self.close_handle(parent_in)
        except BaseException:
            if self.process is not None:
                self.process.terminate()
            raise
        finally:
            if thread:
                native.close(thread)
            if attribute_ready:
                native.k.DeleteProcThreadAttributeList(attributes)
            # The three child-side copies must close even when assignment/resume fails.
            for handle in (child_in, child_out, child_err):
                self.close_handle(handle)

    def close_handle(self, handle):
        if handle in self.handles:
            self.owner.native.close(handle)
            self.handles.remove(handle)

    def read(self, kind, handle):
        self.output[kind] = bytearray()
        try:
            self.output[kind] = self.owner.native.read_all(handle, self.output[kind].extend)
        except BaseException:
            self.read_errors.append({"kind": kind, "traceback": traceback.format_exc()})

    def finish(self):
        started = time.monotonic()
        if self.process.wait(15000) != WAIT_OBJECT_0:
            raise AssertionError("helper did not exit within 15 seconds while stand-in remained alive")
        for thread in self.threads:
            thread.join(3)
        eof = not any(thread.is_alive() for thread in self.threads)
        self.owner.report["invocations"][self.name].update({"helper_returncode": self.process.code(),
            "helper_elapsed_seconds": time.monotonic() - started, "pipe_eof": eof,
            "read_errors": self.read_errors})
        self.save_raw()
        if self.read_errors:
            raise AssertionError("pipe read failed; raw evidence records the exception")
        if not eof:
            raise AssertionError("helper exited but pipe EOF did not arrive; a child may have inherited SSH-like pipes")
        raw = self.output.get("stdout", b"")
        value = json.loads(raw.decode("utf-8-sig"))
        self.owner.report["invocations"][self.name]["response"] = value
        self.owner.persist()
        return value

    def save_raw(self):
        for kind in ("stdout", "stderr"):
            raw = bytes(self.output.get(kind, b""))
            (self.owner.evidence / (self.name + "." + kind + ".bin")).write_bytes(raw)
            (self.owner.evidence / (self.name + "." + kind + ".txt")).write_text(
                raw.decode("utf-8-sig", errors="replace"), encoding="utf-8")

    def close(self):
        # Receivers are cleaned up first so inherited-pipe failures can also reach EOF.
        if self.process is not None:
            self.process.terminate()
        for thread in self.threads:
            thread.join(3)
        self.owner.report["invocations"][self.name].update({"cleanup_pipe_eof":
            not any(thread.is_alive() for thread in self.threads), "read_errors": self.read_errors})
        if self.process is not None:
            self.owner.report["invocations"][self.name]["cleanup_helper_returncode"] = self.process.code()
        self.save_raw()
        for handle in list(self.handles):
            self.close_handle(handle)


def build_integration_case():
    class WindowsLocalIntegration(unittest.TestCase):
        opt_in = False
        evidence_argument = None
        helper_argument = None

        @classmethod
        def setUpClass(cls):
            if not cls.opt_in:
                raise unittest.SkipTest("explicit --execute opt-in is required; no helper or stand-in was started")
            if os.name != "nt":
                raise unittest.SkipTest("Windows localhost integration requires Windows")
            cls.evidence = Path(cls.evidence_argument)
            if not cls.evidence.is_absolute():
                raise ValueError("evidence directory must be absolute")
            cls.evidence.mkdir(parents=True, exist_ok=False)
            cls.report = {"started_utc": utc(), "platform": sys.platform, "python": sys.version,
                          "checks": {}, "invocations": {}, "cleanup": [], "setup_errors": []}
            cls.processes, cls.jobs, cls.invocations, cls.receiver = [], [], [], None
            cls.owned_dummy_outputs = []
            cls.native = Native()
            cls.powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
            cls.addClassCleanup(cls.cleanup)
            try:
                cls.report["python_in_outer_job"] = cls.native.in_job(cls.native.k.GetCurrentProcess())
                cls.capture_account()
                cls.allowed = cls.prepare_workdir("allowed workdir")
                cls.denied = cls.prepare_workdir("denied workdir")
                cls.persist()
            except BaseException:
                cls.report["setup_errors"].append({"utc": utc(), "traceback": traceback.format_exc()})
                cls.persist()
                raise

        @classmethod
        def persist(cls):
            (cls.evidence / "integration-report.json").write_text(
                json.dumps(cls.report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

        @classmethod
        def powershell_json(cls, name, script):
            # Metadata may contain localized account text. The helper invocation
            # itself remains an unchanged -File call that simulates the SSH channel.
            utf8_script = ("$ProgressPreference='SilentlyContinue';"
                           "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
                           "$OutputEncoding=[Text.UTF8Encoding]::new($false);" + script)
            result = subprocess.run([str(cls.powershell), "-NoProfile", "-NonInteractive", "-Command", utf8_script],
                capture_output=True, timeout=30, check=False, creationflags=CREATE_NO_WINDOW)
            for kind in ("stdout", "stderr"):
                raw = getattr(result, kind)
                (cls.evidence / (name + "." + kind + ".bin")).write_bytes(raw)
                (cls.evidence / (name + "." + kind + ".txt")).write_text(
                    raw.decode("utf-8-sig", errors="replace"), encoding="utf-8")
            cls.report.setdefault("local_acl_calls", {})[name] = {"utc": utc(), "returncode": result.returncode,
                                                                 "stdout_encoding": "UTF-8 explicitly selected"}
            cls.persist()
            if result.returncode:
                raise AssertionError(name + " failed; original stdout/stderr preserved")
            return json.loads(result.stdout.decode("utf-8-sig"))

        @classmethod
        def capture_account(cls):
            script = ("$ErrorActionPreference='Stop';$i=[Security.Principal.WindowsIdentity]::GetCurrent();"
                      "$p=[Security.Principal.WindowsPrincipal]::new($i);"
                      "@{name=$i.Name;sid=$i.User.Value;authentication=$i.AuthenticationType;"
                      "administrator_token=$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator);"
                      "administrator_group_in_token=(@($i.Groups|ForEach-Object{$_.Value}) -contains 'S-1-5-32-544');"
                      "powershell=$PSVersionTable.PSVersion.ToString()}|ConvertTo-Json -Compress")
            cls.report["account"] = cls.powershell_json("account", script)

        @classmethod
        def prepare_workdir(cls, name):
            work = cls.evidence / name
            work.mkdir()
            # Only this newly created test directory is changed, with current account ownership.
            script = ("$ErrorActionPreference='Stop';$p=" + ps_quote(work) + ";"
                "$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;"
                "$item=Get-Item -LiteralPath $p -Force;"
                "$a=[Security.AccessControl.DirectorySecurity]::new();"
                "$a.SetOwner($sid);$a.SetAccessRuleProtection($true,$false);"
                "$inh=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor "
                "[Security.AccessControl.InheritanceFlags]::ObjectInherit;"
                "foreach($s in @($sid,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))){"
                "$r=[Security.AccessControl.FileSystemAccessRule]::new($s,'FullControl',$inh,'None','Allow');"
                "[void]$a.AddAccessRule($r)};$item.SetAccessControl($a);"
                "$read=Get-Acl -LiteralPath $p;"
                "$ids=@($read.Access|ForEach-Object{$_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value});"
                "$owner=$read.GetOwner([Security.Principal.SecurityIdentifier]).Value;"
                "if($owner -ne $sid.Value -or -not $read.AreAccessRulesProtected -or $ids.Count -ne 2 -or "
                "$sid.Value -notin $ids -or 'S-1-5-18' -notin $ids){throw 'private test workdir ACL verification failed'};"
                "@{path=$p;sid=$sid.Value;owner=$owner;protected=$read.AreAccessRulesProtected;rules=$ids}|ConvertTo-Json -Compress")
            cls.report.setdefault("workdirs", {})[name] = cls.powershell_json(name.replace(" ", "-") + "-acl", script)
            shutil.copyfile(Path(cls.helper_argument), work / "remote_windows.ps1")
            ping = Path(os.environ["SystemRoot"]) / "System32/PING.EXE"
            shutil.copyfile(ping, work / "receiver.exe")
            return work

        @classmethod
        def compile_public_dummy_keygen(cls, work):
            source = work / "public-dummy-keygen.cs"
            source.write_text(PUBLIC_DUMMY_KEYGEN, encoding="utf-8")
            executable = work / "receiver-keygen.exe"
            if executable.exists():
                raise AssertionError("dummy keygen output already exists; never overwrite")
            framework = Path(os.environ["SystemRoot"]) / "Microsoft.NET"
            candidates = [framework / "Framework64/v4.0.30319/csc.exe", framework / "Framework/v4.0.30319/csc.exe"]
            compiler = next((p for p in candidates if p.is_file()), None)
            if compiler is None:
                raise AssertionError("local .NET Framework C# compiler unavailable; native D7 cannot execute")
            environment = os.environ.copy()
            temp = work / "compiler-temp"
            temp.mkdir()
            environment["TEMP"] = str(temp)
            environment["TMP"] = str(temp)
            command = [str(compiler), "/nologo", "/target:exe", "/platform:anycpu", "/out:" + str(executable), str(source)]
            result = subprocess.run(command, cwd=work, env=environment, capture_output=True, timeout=60,
                                    check=False, creationflags=CREATE_NO_WINDOW)
            for kind in ("stdout", "stderr"):
                raw = getattr(result, kind)
                (cls.evidence / ("dummy-keygen-compile." + kind + ".bin")).write_bytes(raw)
                (cls.evidence / ("dummy-keygen-compile." + kind + ".txt")).write_text(
                    raw.decode("utf-8-sig", errors="replace"), encoding="utf-8")
            row = {"utc": utc(), "compiler": str(compiler), "returncode": result.returncode,
                   "source": str(source), "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                   "public_fixture_only": True, "real_key_material_generated": False}
            cls.report["dummy_keygen_compiler"] = row
            cls.persist()
            if result.returncode or not executable.is_file():
                raise AssertionError("public dummy keygen compilation failed; original outputs preserved")
            row["exe_sha256"] = hashlib.sha256(executable.read_bytes()).hexdigest()
            return executable

        @classmethod
        def helper(cls, label, work, request, job=None):
            if job is None:
                job = Job(cls.native, True)
                cls.jobs.append(job)
            invocation = HelperInvocation(cls, label, work, {**request, "workdir": str(work)}, job)
            return invocation, invocation.finish()

        def check(self, name, function):
            type(self).report["checks"][name] = {"started_utc": utc(), "status": "RUNNING"}
            try:
                function()
            except BaseException:
                type(self).report["checks"][name].update({"status": "FAIL", "finished_utc": utc(),
                                                         "traceback": traceback.format_exc()})
                type(self).persist()
                raise
            type(self).report["checks"][name].update({"status": "PASS", "finished_utc": utc()})
            type(self).persist()

        def test_01_helper_returns_and_pipes_reach_eof_while_child_alive(self):
            def run():
                cls = type(self)
                cls.allowed_job = Job(cls.native, True)
                cls.jobs.append(cls.allowed_job)
                invocation, value = cls.helper("allowed-start", cls.allowed,
                    {"op": "start", "role": "receiver", "exe": "receiver.exe",
                     "argv": ["-n", "120", "127.0.0.1"]}, cls.allowed_job)
                self.assertEqual(invocation.process.code(), 0)
                self.assertIs(value.get("ok"), True)
                self.assertTrue(value.get("alive"))
                record = json.loads((cls.allowed / "receiver.pid.json").read_text(encoding="utf-8-sig"))
                cls.report["pid_receipt"] = record
                cls.receiver = cls.native.process(record["pid"], terminate=True)
                self.assertIsNotNone(cls.receiver)
                cls.processes.append(cls.receiver)
                identity = cls.receiver.identity()
                cls.report["receiver_identity"] = identity
                for key in ("pid", "creation_filetime", "exe"):
                    self.assertEqual(identity[key], record[key])
                self.assertEqual(Path(identity["exe"]).resolve(), (cls.allowed / "receiver.exe").resolve())
                self.assertEqual(cls.receiver.wait(0), WAIT_TIMEOUT)
                self.assertFalse(cls.native.in_job(cls.receiver.handle, cls.allowed_job.handle))
                self.assertTrue(cls.report["invocations"]["allowed-start"]["pipe_eof"])
            self.check("D1_HELPER_EOF_CHILD_ALIVE", run)

        def test_02_child_survives_job_close(self):
            def run():
                cls = type(self)
                self.assertIsNotNone(cls.receiver)
                cls.report["allowed_job_before_close"] = cls.allowed_job.accounting()
                cls.allowed_job.close()
                self.assertEqual(cls.receiver.wait(0), WAIT_TIMEOUT)
                self.assertEqual(cls.receiver.identity()["creation_filetime"], cls.report["receiver_identity"]["creation_filetime"])
            self.check("D2_CHILD_SURVIVES_JOB_CLOSE", run)

        def test_03_status_then_receipt_stop_then_status_exited(self):
            def run():
                cls = type(self)
                _, before = cls.helper("status-before", cls.allowed, {"op": "status", "role": "receiver"})
                self.assertIs(before.get("ok"), True)
                self.assertIs(before.get("alive"), True)
                self.assertEqual(before["record"]["creation_filetime"], cls.report["receiver_identity"]["creation_filetime"])
                _, stopped = cls.helper("stop", cls.allowed, {"op": "stop", "role": "receiver"})
                self.assertIs(stopped.get("ok"), True)
                self.assertEqual(stopped.get("state"), "stopped")
                self.assertEqual(cls.receiver.wait(10000), WAIT_OBJECT_0)
                _, after = cls.helper("status-after", cls.allowed, {"op": "status", "role": "receiver"})
                self.assertIs(after.get("ok"), True)
                self.assertIs(after.get("alive"), False)
            self.check("D3_STATUS_STOP_STATUS", run)

        def test_04_job_without_breakaway_refuses_without_leftover_process(self):
            def run():
                cls = type(self)
                denied_job = Job(cls.native, False)
                cls.jobs.append(denied_job)
                invocation, value = cls.helper("denied-start", cls.denied,
                    {"op": "start", "role": "receiver", "exe": "receiver.exe",
                     "argv": ["-n", "120", "127.0.0.1"]}, denied_job)
                self.assertEqual(invocation.process.code(), 20)
                self.assertIs(value.get("ok"), False)
                self.assertIn("job breakaway not permitted", str(value.get("reason", "")))
                accounting = denied_job.accounting()
                cls.report["denied_job_after_helper_exit"] = accounting
                self.assertEqual(accounting["active"], 0)
                self.assertFalse((cls.denied / "receiver.pid.json").exists())
                denied_job.close()
            self.check("D4_BREAKAWAY_DENIED_NO_LEFTOVER", run)

        def test_05_receipt_and_logs_have_exact_private_identity_and_acl(self):
            def run():
                cls = type(self)
                record = cls.report["pid_receipt"]
                self.assertNotIn("command_line", record)
                self.assertIs(type(record["creation_filetime"]), int)
                self.assertGreater(record["creation_filetime"], 0)
                self.assertIn("creation_utc", record)
                script = ("$ErrorActionPreference='Stop';$p=" + ps_quote(cls.allowed) + ";$rows=@();"
                    "foreach($n in @('receiver.pid.json','receiver.stdout.log','receiver.stderr.log')){"
                    "$a=Get-Acl -LiteralPath (Join-Path $p $n);$rules=@();foreach($r in $a.Access){"
                    "$rules+=@{sid=$r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value;"
                    "type=$r.AccessControlType.ToString();rights=[int64]$r.FileSystemRights;"
                    "inherited=$r.IsInherited;inheritance=$r.InheritanceFlags.ToString()}};"
                    "$rows+=@{name=$n;owner=$a.GetOwner([Security.Principal.SecurityIdentifier]).Value;"
                    "protected=$a.AreAccessRulesProtected;rules=$rules}};@{files=$rows}|ConvertTo-Json -Depth 8 -Compress")
                response = cls.powershell_json("log-and-receipt-acl", script)
                cls.report["file_acl"] = response
                expected = {cls.report["account"]["sid"], "S-1-5-18"}
                for row in response["files"]:
                    self.assertEqual(row["owner"], cls.report["account"]["sid"])
                    self.assertIs(row["protected"], True)
                    self.assertEqual({rule["sid"] for rule in row["rules"]}, expected)
                    for rule in row["rules"]:
                        self.assertEqual(rule["type"], "Allow")
                        self.assertFalse(rule["inherited"])
                        self.assertEqual(rule["rights"] & 0x1F01FF, 0x1F01FF)
            self.check("D5_RECEIPT_AND_LOG_ACL", run)

        def test_06_same_file_and_directory_acl_setter_twice(self):
            def run():
                cls = type(self)
                public_file = cls.allowed / "manifest.json"
                private_directory = cls.allowed / "evidence"
                if public_file.exists() or private_directory.exists():
                    raise AssertionError("D6 public fixture paths already exist; never overwrite")
                public_file.write_text('{"public_acl_fixture":true}\n', encoding="utf-8")
                private_directory.mkdir()
                helper = cls.allowed / "remote_windows.ps1"
                script = r"""
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile('__HELPER__',[ref]$tokens,[ref]$errors)
if($errors.Count -gt 0){throw ($errors|Out-String)}
foreach($name in @('Assert-Demo','Assert-NoReparse','Assert-PrivateAcl','Set-PrivateAcl')){
 $selected=$ast.Find({param($node)$node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name},$true)
 if($null -eq $selected){throw 'required ACL function missing'}
 . ([scriptblock]::Create($selected.Extent.Text))
}
$DemoSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$paths=@(@{path=__FILE__;directory=$false;kind='file'},@{path=__DIRECTORY__;directory=$true;kind='directory'})
$rows=@()
for($round=1;$round -le 2;$round++){
 foreach($entry in $paths){
  Assert-NoReparse $entry.path
  Set-PrivateAcl $entry.path $entry.directory
  $a=Get-Acl -LiteralPath $entry.path;$rules=@()
  foreach($r in $a.Access){$rules+=@{sid=$r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value;
   type=$r.AccessControlType.ToString();rights=[int64]$r.FileSystemRights;inherited=$r.IsInherited;inheritance_flags=[int]$r.InheritanceFlags}}
  $rows+=@{path=$entry.path;kind=$entry.kind;round=$round;owner=$a.GetOwner([Security.Principal.SecurityIdentifier]).Value;
   protected=$a.AreAccessRulesProtected;rules=$rules}
 }
}
@{attempts=$rows}|ConvertTo-Json -Depth 8 -Compress
""".replace("__HELPER__", str(helper).replace("'", "''")).replace(
                    "__FILE__", ps_quote(public_file)).replace("__DIRECTORY__", ps_quote(private_directory))
                value = cls.powershell_json("acl-repeat-file-and-directory", script)
                cls.report["repeated_acl_setter"] = value
                self.assertEqual(len(value["attempts"]), 4)
                self.assertEqual([(row["kind"], row["round"]) for row in value["attempts"]],
                                 [("file", 1), ("directory", 1), ("file", 2), ("directory", 2)])
                for row in value["attempts"]:
                    self.assertEqual(row["owner"], cls.report["account"]["sid"])
                    self.assertIs(row["protected"], True)
                    self.assertEqual(len(row["rules"]), 2)
                    self.assertEqual({r["sid"] for r in row["rules"]}, {cls.report["account"]["sid"], "S-1-5-18"})
                    for rule in row["rules"]:
                        self.assertEqual(rule["type"], "Allow")
                        self.assertFalse(rule["inherited"])
                        self.assertEqual(rule["rights"] & 0x1F01FF, 0x1F01FF)
                        self.assertEqual(rule["inheritance_flags"], 0 if row["kind"] == "file" else 3)
            self.check("D6_REPEATED_FILE_DIRECTORY_ACL", run)

        def test_07_verify_twice_then_public_dummy_keygen(self):
            def run():
                cls = type(self)
                work = cls.prepare_workdir("protocol workdir")
                cls.dummy_workdir = work
                executable = cls.compile_public_dummy_keygen(work)
                expected = hashlib.sha256(executable.read_bytes()).hexdigest()
                request = {"op": "verify", "files": [{"name": "receiver-keygen.exe", "sha256": expected}]}
                for index in (1, 2):
                    invocation, value = cls.helper("protocol-verify-" + str(index), work, request)
                    self.assertEqual(invocation.process.code(), 0)
                    self.assertIs(value.get("ok"), True)
                    self.assertEqual(value.get("files"), [{"name": "receiver-keygen.exe", "sha256": expected}])
                public = work / "r3.public.json"
                private = work / "r3.private.json"
                self.assertFalse(public.exists())
                self.assertFalse(private.exists())
                # These two absent paths can only receive constant PUBLIC dummy data from this compiled fixture.
                cls.owned_dummy_outputs.extend((public, private))
                invocation, value = cls.helper("protocol-public-dummy-keygen", work,
                    {"op": "keygen", "receiver_id": "r3", "key_id": "r3-key"})
                self.assertEqual(invocation.process.code(), 0)
                self.assertIs(value.get("ok"), True)
                self.assertEqual(value.get("public_name"), "r3.public.json")
                self.assertTrue(public.is_file())
                self.assertTrue(private.is_file())
                self.assertEqual(json.loads(public.read_text(encoding="utf-8")),
                                 {"public_demo_dummy": True, "not_a_key": True})
                # Read only owner/DACL metadata of the dummy-private file, never any real private-key data.
                script = ("$ErrorActionPreference='Stop';$rows=@();foreach($p in @(" + ps_quote(public) + "," + ps_quote(private) + ")){"
                    "$a=Get-Acl -LiteralPath $p;$rules=@();foreach($r in $a.Access){"
                    "$rules+=@{sid=$r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value;"
                    "type=$r.AccessControlType.ToString();rights=[int64]$r.FileSystemRights;inherited=$r.IsInherited}};"
                    "$rows+=@{path=$p;owner=$a.GetOwner([Security.Principal.SecurityIdentifier]).Value;"
                    "protected=$a.AreAccessRulesProtected;rules=$rules}};@{files=$rows}|ConvertTo-Json -Depth 8 -Compress")
                acls = cls.powershell_json("public-dummy-output-acl", script)
                cls.report["dummy_keygen_output_acl"] = acls
                cls.report["dummy_keygen_flow"] = {"sequence": ["verify", "verify", "keygen"],
                    "public_fixture_only": True, "private_file_content_read": False,
                    "real_key_material_generated": False, "exe_sha256": expected}
                self.assertEqual(len(acls["files"]), 2)
                for row in acls["files"]:
                    self.assertEqual(row["owner"], cls.report["account"]["sid"])
                    self.assertIs(row["protected"], True)
                    self.assertEqual(len(row["rules"]), 2)
                    self.assertEqual({r["sid"] for r in row["rules"]}, {cls.report["account"]["sid"], "S-1-5-18"})
                    for rule in row["rules"]:
                        self.assertEqual(rule["type"], "Allow")
                        self.assertFalse(rule["inherited"])
                        self.assertEqual(rule["rights"] & 0x1F01FF, 0x1F01FF)
                for output in (public, private):
                    if output.is_symlink() or output.parent != work:
                        raise AssertionError("refuse cleanup outside the owned dummy fixture workdir")
                    output.unlink()
                    cls.report.setdefault("dummy_fixture_cleanup", []).append({"utc": utc(), "file": str(output), "status": "deleted owned public dummy"})
                    cls.owned_dummy_outputs.remove(output)
                self.assertFalse(public.exists())
                self.assertFalse(private.exists())
            self.check("D7_VERIFY_VERIFY_PUBLIC_DUMMY_KEYGEN", run)

        @classmethod
        def cleanup(cls):
            # Every manual termination below acts on an already held test-owned handle.
            # A failed EOF/launch assertion can occur before the test opens its Receiver handle.
            # Only this run's fresh private receipt and exact image/creation time may be adopted.
            for work in (getattr(cls, "allowed", None), getattr(cls, "denied", None)):
                if work is None:
                    continue
                receipt = work / "receiver.pid.json"
                if not receipt.exists():
                    continue
                candidate = None
                try:
                    record = json.loads(receipt.read_text(encoding="utf-8-sig"))
                    if record.get("role") != "receiver" or record.get("workdir") != str(work):
                        raise AssertionError("cleanup refuses a receipt outside this test's role/workdir")
                    if any(p.pid == record.get("pid") and p.handle is not None for p in cls.processes):
                        # This Receiver is already held and will be cleaned through that handle.
                        continue
                    expected = work / "receiver.exe"
                    if Path(record["exe"]).resolve() != expected.resolve():
                        raise AssertionError("cleanup refuses a different recorded executable")
                    candidate = cls.native.process(record["pid"], terminate=True)
                    if candidate is None:
                        continue
                    if candidate.wait(0) == WAIT_OBJECT_0:
                        # No termination or identity read is needed for an already exited object.
                        candidate.close()
                        candidate = None
                        continue
                    identity = candidate.identity()
                    if identity["creation_filetime"] != record["creation_filetime"] or Path(identity["exe"]).resolve() != expected.resolve():
                        raise AssertionError("cleanup refuses a reused PID or changed image")
                    cls.processes.append(candidate)
                    candidate = None
                except BaseException:
                    cls.report["cleanup"].append({"utc": utc(), "status": "FAIL", "receipt": str(receipt),
                                                "traceback": traceback.format_exc()})
                finally:
                    if candidate is not None:
                        candidate.close()
            for process in reversed(cls.processes):
                try:
                    process.terminate()
                    cls.report["cleanup"].append({"utc": utc(), "pid": process.pid, "status": "owned handle exited"})
                except BaseException:
                    cls.report["cleanup"].append({"utc": utc(), "pid": process.pid,
                        "status": "FAIL", "traceback": traceback.format_exc()})
            for invocation in cls.invocations:
                try:
                    invocation.close()
                except BaseException:
                    cls.report["cleanup"].append({"utc": utc(), "status": "FAIL",
                                                "traceback": traceback.format_exc()})
            for job in cls.jobs:
                try:
                    if job.handle:
                        cls.report["cleanup"].append({"utc": utc(), "job_accounting": job.accounting()})
                    job.close()
                except BaseException:
                    cls.report["cleanup"].append({"utc": utc(), "status": "FAIL",
                                                "traceback": traceback.format_exc()})
            for process in cls.processes:
                try:
                    process.close()
                except BaseException:
                    cls.report["cleanup"].append({"utc": utc(), "status": "FAIL",
                                                "traceback": traceback.format_exc()})
            for output in list(cls.owned_dummy_outputs):
                try:
                    if output.parent != getattr(cls, "dummy_workdir", None) or output.name not in ("r3.public.json", "r3.private.json") or output.is_symlink():
                        raise AssertionError("refuse cleanup outside this run's owned public dummy outputs")
                    if output.exists():
                        output.unlink()
                    cls.report.setdefault("dummy_fixture_cleanup", []).append({"utc": utc(), "file": str(output), "status": "deleted or absent owned public dummy"})
                    cls.owned_dummy_outputs.remove(output)
                except BaseException:
                    cls.report["cleanup"].append({"utc": utc(), "status": "FAIL", "file": str(output),
                                                "traceback": traceback.format_exc()})
            cls.report["finished_utc"] = utc()
            for name in ("D1_HELPER_EOF_CHILD_ALIVE", "D2_CHILD_SURVIVES_JOB_CLOSE", "D3_STATUS_STOP_STATUS",
                         "D4_BREAKAWAY_DENIED_NO_LEFTOVER", "D5_RECEIPT_AND_LOG_ACL",
                         "D6_REPEATED_FILE_DIRECTORY_ACL", "D7_VERIFY_VERIFY_PUBLIC_DUMMY_KEYGEN"):
                cls.report["checks"].setdefault(name, {"status": "NOT_EXECUTED"})
            cls.persist()


    return WindowsLocalIntegration


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", "--run-native", action="store_true", help="explicitly authorize this local-only integration run")
    parser.add_argument("--evidence-dir", required=True)
    parser.add_argument("--helper", default=str(Path(__file__).with_name("remote_windows.ps1")))
    supplied = sys.argv[1:] if argv is None else argv
    if not supplied:
        parser.print_help()
        return 0
    args = parser.parse_args(supplied)
    if not args.execute:
        parser.error("--execute is required; discovery never starts the helper")
    if os.name != "nt":
        parser.error("Windows is required")
    helper = Path(args.helper)
    if not helper.is_absolute() or helper.is_symlink() or not helper.is_file():
        parser.error("helper must be an absolute regular non-symlink file")
    WindowsLocalIntegration = build_integration_case()
    WindowsLocalIntegration.opt_in = True
    WindowsLocalIntegration.evidence_argument = args.evidence_dir
    WindowsLocalIntegration.helper_argument = str(helper)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(WindowsLocalIntegration)
    result = unittest.TextTestRunner(verbosity=2, failfast=True).run(suite)
    report = getattr(WindowsLocalIntegration, "report", None)
    if report is not None:
        report["unittest"] = {"run": result.testsRun, "failures": len(result.failures),
                              "errors": len(result.errors), "skipped": len(result.skipped)}
        WindowsLocalIntegration.persist()
        print("Evidence:", WindowsLocalIntegration.evidence)
        cleanup_failed = any(row.get("status") == "FAIL" for row in report["cleanup"])
    else:
        cleanup_failed = True
    return 0 if result.wasSuccessful() and result.testsRun == 7 and not result.skipped and not cleanup_failed else 20


if __name__ == "__main__":
    sys.exit(main())
