#!/usr/bin/env python3
"""Private-workdir helper. Read one request on stdin; emit one JSON response.

Importing this module has no side effects. This helper never prints key material.
"""

import hashlib
import datetime
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time


ROLES = {"receiver": "receiver", "sender": "sender", "nats": "nats-server",
         "coordinator": "coordinator", "dashboard": "transferctl", **{"agent-a%d" % n: "agent" for n in range(1, 5)}}
BINARIES = set(ROLES.values()) | {"receiver-keygen", "agent-keygen"}
ARTIFACTS = BINARIES | {"SHA256SUMS", "build-info.txt", "remote_linux.py", "remote_windows.ps1",
                        "manifest.json", "transfer-secret.txt", "receivers.public.json", "agents.public.json"}
FIXED_FILES = BINARIES | {"SHA256SUMS", "build-info.txt", "remote_linux.py", "remote_windows.ps1",
                        "manifest.json", "source.bin", "output.bin", "output.bin.ledger.json",
                        "transfer-secret.txt", "receivers.public.json", "agents.public.json",
                        "nats.conf", "nats-store", "agent-locks", "evidence",
                        "coordinator-checkpoint.json", "events.jsonl", "demo-state.json",
                        "prepare-receipt.json", "run-receipt.json", "demo-report.json",
                        "push-receipt.json", "check-receipt.json", "public-ring-receipt.json",
                        "commands.jsonl", "session-control-token.txt", "dashboard-receipt.json", "session-view-current.json"}
FILE_FLAGS = {"-file", "-out", "-manifest", "-manifest-out", "-secret-file", "-ledger",
              "-staging-file", "-receiver-public-keyring", "-receiver-private-keyring",
              "-agent-public-keyring", "-agent-key-file", "-heartbeat-key-file",
              "-preflight-coordinator-public-keyring", "-instance-lock-dir", "-event-log",
              "-checkpoint", "-checkpoint-file",
              "-keyring", "-c", "--config", "-sd", "--store_dir"}
FORBIDDEN_FLAGS = {"-secret", "--secret", "-nats-password", "-nats-token", "--pass",
                   "--password", "--auth", "--user", "-nats-creds", "-data-key-file"}
CHILDREN = {}


def require(value, message):
    if not value:
        raise ValueError(message)


def allowed_name(name):
    return (isinstance(name, str) and (name in FIXED_FILES
            or re.fullmatch(r"r[123]\.(?:public|private)\.json", name) is not None
            or re.fullmatch(r"a[1234]\.(?:public\.json|private\.key)", name) is not None
            or any(name == role + suffix for role in ROLES
                   for suffix in (".pid.json", ".stdout.log", ".stderr.log", ".events.jsonl"))))


def checked_workdir(value, helper_parent=None):
    require(isinstance(value, str), "workdir must be a string")
    path = Path(value)
    require(path.is_absolute(), "workdir must be absolute")
    require(all(not p.is_symlink() for p in (path, *path.parents)), "symlink workdir is forbidden")
    require(path.is_dir() and str(path.resolve()) == str(path), "workdir must be a real directory")
    expected = Path(helper_parent) if helper_parent is not None else Path(__file__).resolve().parent
    require(path == expected, "helper must run from the dedicated workdir")
    info = path.stat()
    require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
            "workdir must be owned by this account and mode 0700")
    return path


def child(base, name, must_exist=False):
    require(allowed_name(name), "file name is outside the helper allowlist")
    path = base / name
    require(not path.is_symlink(), "symlink files are forbidden")
    if path.exists():
        require(path.is_file() or (name in {"nats-store", "agent-locks", "evidence"} and path.is_dir()),
                "non-regular file is forbidden")
        require(path.stat().st_uid == os.geteuid(), "file owner differs from helper account")
    if must_exist:
        require(path.is_file(), "required file is missing")
    return path


def private_json(path, value):
    data = (json.dumps(value, sort_keys=True) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def process_identity(pid):
    """Return immutable process identity, or None only for a disappeared process."""
    require(type(pid) is int and pid > 0, "invalid PID")
    proc = Path("/proc") / str(pid)
    try:
        text = (proc / "stat").read_text(encoding="ascii")
        fields = text[text.rfind(")") + 2:].split()
        return {"pid": pid, "start_ticks": fields[19], "exe": os.readlink(proc / "exe"),
                "cwd": os.readlink(proc / "cwd")}
    except FileNotFoundError:
        return None


def owned_process(base, role):
    require(role in ROLES, "unknown process role")
    record_path = child(base, role + ".pid.json")
    if not record_path.exists():
        return None, None
    require(stat.S_IMODE(record_path.stat().st_mode) == 0o600, "PID receipt must have mode 0600")
    record = json.loads(record_path.read_text(encoding="utf-8"))
    require(record.get("role") == role and record.get("workdir") == str(base), "PID receipt scope mismatch")
    expected = {"pid": record.get("pid"), "start_ticks": record.get("start_ticks"),
                "exe": str(child(base, ROLES[role], must_exist=True)), "cwd": str(base)}
    require(record.get("exe") == expected["exe"] and record.get("cwd") == expected["cwd"],
            "PID receipt executable/directory mismatch")
    current = process_identity(expected["pid"])
    require(current is None or current == expected, "PID identity mismatch; no signal was sent")
    return record, current


def checked_argv(base, argv):
    require(isinstance(argv, list) and len(argv) <= 128, "argv must be a bounded list")
    output = []
    index = 0
    while index < len(argv):
        token = argv[index]
        require(isinstance(token, str) and 0 < len(token) <= 4096
                and not any(c in token for c in "\x00\r\n"), "invalid argv token")
        require(re.search(r"://[^/?#]*@", token) is None, "credential-bearing URLs are forbidden")
        flag, separator, inline = token.partition("=")
        require(flag not in FORBIDDEN_FLAGS, "inline credentials and compatibility keys are forbidden")
        require(not ("secret" in flag.lower() and flag != "-secret-file"), "secret must use -secret-file")
        if flag in FILE_FLAGS:
            if separator:
                value = inline
            else:
                index += 1
                require(index < len(argv), "file option has no value")
                value = argv[index]
            require(isinstance(value, str), "file option value must be a string")
            target = Path(value)
            require(target.is_absolute() and target.parent == base and allowed_name(target.name),
                    "argv file path must be an allowed direct child of workdir")
            child(base, target.name)
            output.extend((flag, str(target)))
        else:
            require(not token.startswith("/") or "://" in token,
                    "unclassified absolute argv path is forbidden")
            output.append(token)
        index += 1
    return output


def checked_dashboard_argv(base, argv):
    """Dashboard gets a separate read-only allowlist; transfer role validation stays strict."""
    require(isinstance(argv, list) and argv and argv[0] == "session" and len(argv) <= 25,
            "dashboard may only invoke the read-only session command")
    require((len(argv) - 1) % 2 == 0, "dashboard arguments must be flag/value pairs")
    allowed = {"-listen", "-control-token-file", "-events", "-checkpoint-dir", "-replay", "-receipt-file", "-secret-file", "-hosts-file",
               "-follow-dir", "-session-ttl", "-session-idle-timeout"}
    options = {}
    for index in range(1, len(argv), 2):
        flag, value = argv[index:index + 2]
        require(flag in allowed and flag not in options, "unknown or duplicate dashboard flag")
        require(isinstance(value, str) and 0 < len(value) <= 4096 and not any(c in value for c in "\x00\r\n"),
                "invalid dashboard argument value")
        options[flag] = value
    require(options.get("-listen") == "127.0.0.1:8788", "dashboard listener must be fixed loopback")
    # A scenario owns its binary/PID/cwd; only its fixed observation token and
    # public metadata may live in the private BASE ancestor. Transfer roles keep
    # the original direct-child-only checked_argv policy.
    control = base
    if base.parent.name == "scenario-runs" and re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}", base.name):
        control = base.parent.parent
        require(all(not p.is_symlink() for p in (control, *control.parents))
                and control.is_dir() and control.stat().st_uid == os.geteuid()
                and stat.S_IMODE(control.stat().st_mode) == 0o700,
                "dashboard base must be private and owned")
    token = child(control, "session-control-token.txt", must_exist=True)
    require(options.get("-control-token-file") == str(token), "dashboard token path must be fixed")
    token_info = token.stat()
    require(token_info.st_uid == os.geteuid() and stat.S_IMODE(token_info.st_mode) == 0o600,
            "dashboard token must have owner-only permissions")
    for flag in ("-session-ttl", "-session-idle-timeout"):
        if flag in options:
            value = re.fullmatch(r"([1-9][0-9]*)(s|m|h)", options[flag])
            require(value is not None and int(value[1]) * {"s": 1, "m": 60, "h": 3600}[value[2]] <= 86400,
                    "session duration must be positive whole s/m/h and at most 24h")
    replay, follow = "-replay" in options, "-follow-dir" in options
    require((follow and not any(flag in options for flag in ("-replay", "-events", "-checkpoint-dir", "-receipt-file", "-hosts-file"))) or
            (not follow and replay and "-events" not in options and "-checkpoint-dir" not in options) or
            (not follow and not replay and "-events" in options and "-checkpoint-dir" in options),
            "dashboard needs exactly one live or replay data source")
    if follow:
        require(options["-follow-dir"] == str(control), "follow directory must be the fixed private base")
        pointer = child(control, "session-view-current.json", must_exist=True)
        require(stat.S_IMODE(pointer.stat().st_mode) == 0o600, "follow pointer must be private")
    target = base if follow else Path(options["-replay"] if replay else options["-checkpoint-dir"])
    require(target.is_absolute() and (target == base or
            (target.parent == base / "scenario-runs" and re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}", target.name))),
            "dashboard session must be in this workdir")
    require(target.is_dir() and all(not p.is_symlink() for p in (target, *target.parents)),
            "dashboard session must have no symlink components")
    require(target.stat().st_uid == os.geteuid() and stat.S_IMODE(target.stat().st_mode) == 0o700,
            "dashboard session must be private and owned")
    for flag, expected in (("-events", target / "events.jsonl"),
                           ("-secret-file", target / "transfer-secret.txt"),
                           ("-receipt-file", control / "scenario-records" / (target.name + ".receipt.json")),
                           ("-hosts-file", control / "scenario-records" / (target.name + ".hosts.json"))):
        if flag not in options:
            continue
        path = Path(options[flag])
        require(path == expected and all(not p.is_symlink() for p in (path, *path.parents)),
                "dashboard input is not the fixed session file")
        if not path.exists():
            require(not replay and flag in {"-events", "-receipt-file"},
                    "required dashboard input is missing")
            require(path.parent.is_dir() and path.parent.stat().st_uid == os.geteuid()
                    and stat.S_IMODE(path.parent.stat().st_mode) == 0o700,
                    "future dashboard input parent must be private and owned")
        else:
            require(path.is_file() and path.stat().st_uid == os.geteuid(), "dashboard input owner/type mismatch")
    return list(argv)


def check(base, request):
    require(sys.platform.startswith("linux"), "Linux helper requires Linux")
    require(os.access(base, os.W_OK | os.X_OK), "workdir is not writable")
    listen = request.get("receiver_listen")
    if listen:
        require(isinstance(listen, str) and listen.count(":") == 1, "IPv4 listen address is required")
        address, port = listen.split(":")
        require(address in {"127.0.0.1", "0.0.0.0"} and port.isdigit() and 1024 <= int(port) <= 65535,
                "invalid receiver listen address")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind((address, int(port)))
    return {"os": "linux", "writable": True, "receiver_port_unused": bool(listen)}


def verified_files(base, request):
    items = request.get("files")
    require(isinstance(items, list) and items, "nonempty files list is required")
    names = [item.get("name") for item in items if isinstance(item, dict)]
    require(len(names) == len(items) and len(set(names)) == len(names), "duplicate/invalid verification entries")
    result = []
    for item in items:
        name, expected = item["name"], item.get("sha256", "")
        require(name in ARTIFACTS, "verification is restricted to public deployment artifacts")
        require(re.fullmatch(r"[0-9a-f]{64}", expected) is not None, "invalid expected SHA256")
        path = child(base, name, must_exist=True)
        command = subprocess.run(["sha256sum", "--", str(path)], capture_output=True, text=True,
                                 check=True, timeout=60, stdin=subprocess.DEVNULL)
        actual = command.stdout.split()[0].lower()
        require(actual == expected, "SHA256 mismatch: " + name)
        result.append({"name": name, "sha256": actual})
    for item in result:
        os.chmod(child(base, item["name"]), 0o700 if item["name"] in BINARIES else 0o600)
    return {"files": result}


def keygen(base, request):
    receiver_id, key_id = request.get("receiver_id"), request.get("key_id")
    require(receiver_id in {"r1", "r2", "r3"} and isinstance(key_id, str)
            and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", key_id) is not None, "invalid Receiver/key ID")
    public = child(base, receiver_id + ".public.json")
    private = child(base, receiver_id + ".private.json")
    require(not public.exists() and not private.exists(), "key files already exist; never overwrite")
    executable = child(base, "receiver-keygen", must_exist=True)
    subprocess.run([str(executable), "-receiver-id", receiver_id, "-key-id", key_id,
                    "-public-out", str(public), "-private-out", str(private)],
                   cwd=base, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.PIPE, check=True, timeout=60)
    for path in (public, private):
        require(path.is_file() and not path.is_symlink()
                and stat.S_IMODE(path.stat().st_mode) == 0o600, "key file permissions are not 0600")
    return {"public_name": public.name, "receiver_id": receiver_id, "key_id": key_id}


def start(base, request):
    role = request.get("role")
    require(role in ROLES and request.get("exe") == ROLES[role], "role/executable mismatch")
    executable = child(base, ROLES[role], must_exist=True)
    argv = (checked_dashboard_argv(base, request.get("argv")) if role == "dashboard"
            else checked_argv(base, request.get("argv")))
    receipt = child(base, role + ".pid.json")
    stdout_path = child(base, role + ".stdout.log")
    stderr_path = child(base, role + ".stderr.log")
    require(not any(p.exists() for p in (receipt, stdout_path, stderr_path)),
            "process evidence already exists; use a fresh demo workdir")
    nohup = shutil.which("nohup")
    require(nohup is not None, "nohup is required")
    require(hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"),
            "safe startup cleanup requires Linux pidfd support")
    with stdout_path.open("xb") as output, stderr_path.open("xb") as errors:
        process = subprocess.Popen([nohup, str(executable), *argv], cwd=base,
                                   stdin=subprocess.DEVNULL, stdout=output, stderr=errors,
                                   start_new_session=True, close_fds=True)
    held_fd = None
    try:
        held_fd = os.pidfd_open(process.pid, 0)
        identity = None
        for _ in range(50):
            identity = process_identity(process.pid)
            if identity is not None and identity["exe"] == str(executable) and identity["cwd"] == str(base):
                break
            require(process.poll() is None, "process exited before its identity could be recorded")
            time.sleep(0.1)
        require(identity is not None and identity["exe"] == str(executable)
                and identity["cwd"] == str(base), "spawned process identity could not be verified")
        private_json(receipt, {**identity, "role": role, "workdir": str(base), "argv": argv,
                               "started_utc": datetime.datetime.now(datetime.timezone.utc).isoformat()})
    except BaseException as error:
        try:
            if process.poll() is None:
                # This handle belongs to this Popen child, not a caller-supplied PID.
                try:
                    if held_fd is not None:
                        signal.pidfd_send_signal(held_fd, signal.SIGTERM)
                    else:
                        # Only this unreaped Popen child is eligible for this fallback.
                        process.terminate()
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    if held_fd is not None:
                        signal.pidfd_send_signal(held_fd, signal.SIGKILL)
                    else:
                        process.kill()
                    process.wait(timeout=10)
        except BaseException as cleanup_error:
            raise RuntimeError("startup failed and spawned-child cleanup failed: "
                               + type(error).__name__ + ": " + str(error) + "; "
                               + type(cleanup_error).__name__ + ": " + str(cleanup_error)) from error
        raise
    finally:
        if held_fd is not None:
            os.close(held_fd)
    CHILDREN[role] = process
    return {"role": role, "pid": process.pid, "alive": True,
            "stdout": stdout_path.name, "stderr": stderr_path.name}


def status(base, request):
    role = request.get("role")
    record, current = owned_process(base, role)
    return {"role": role, "recorded": record is not None, "alive": current is not None,
            "record": record, "returncode": CHILDREN[role].poll() if role in CHILDREN else None}


def stop(base, request):
    role = request.get("role")
    record, current = owned_process(base, role)
    if current is None:
        return {"role": role, "state": "already_exited" if record else "not_started"}
    require(hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"),
            "safe stop requires Linux pidfd support; no signal was sent")
    try:
        fd = os.pidfd_open(record["pid"], 0)
    except ProcessLookupError:
        return {"role": role, "state": "already_exited"}
    try:
        require(process_identity(record["pid"]) == current, "PID changed before stop; no signal was sent")
        signal.pidfd_send_signal(fd, signal.SIGTERM)
        for _ in range(100):
            identity = process_identity(record["pid"])
            if identity is None or identity != current:
                return {"role": role, "state": "stopped"}
            time.sleep(0.1)
        raise TimeoutError("owned process did not exit within 10 seconds; no other process was signalled")
    finally:
        os.close(fd)


def file_hash(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for data in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(data)
    return digest.hexdigest()


def output_hash(base, request):
    require(request.get("name", "output.bin") == "output.bin", "only Receiver output hashing is allowed")
    path = child(base, "output.bin")
    if not path.exists():
        return {"name": path.name, "exists": False, "sha256": None}
    return {"name": path.name, "exists": True, "sha256": file_hash(path), "bytes": path.stat().st_size}


def collect(base, request):
    names = request.get("names", ["receiver.stdout.log", "receiver.stderr.log", "output.bin.ledger.json"])
    allowed = {"receiver.stdout.log", "receiver.stderr.log", "receiver.events.jsonl", "output.bin.ledger.json"}
    require(isinstance(names, list) and len(set(names)) == len(names)
            and set(names) <= allowed, "collection is restricted to Receiver logs and ledger")
    result = []
    for name in names:
        path = child(base, name)
        item = {"name": name, "exists": path.exists()}
        if path.exists():
            item.update(sha256=file_hash(path), bytes=path.stat().st_size)
        result.append(item)
    return {"files": result}


OPERATIONS = {"check": check, "verify": verified_files, "keygen": keygen, "start": start,
              "status": status, "stop": stop, "hash": output_hash, "collect": collect}


def execute(request, helper_parent=None):
    require(isinstance(request, dict) and request.get("op") in OPERATIONS, "unknown operation")
    base = checked_workdir(request.get("workdir"), helper_parent)
    old_mask = os.umask(0o077)
    try:
        return {"ok": True, **OPERATIONS[request["op"]](base, request)}
    finally:
        os.umask(old_mask)


def dispatch(request):
    """In-process DC API; CHILDREN retains spawned Popen handles for real exit codes."""
    return execute(request)


def main():
    try:
        raw = sys.stdin.buffer.read(1024 * 1024 + 1)
        require(len(raw) <= 1024 * 1024, "request is too large")
        result = dispatch(json.loads(raw.decode("utf-8")))
        code = 0
    except Exception as error:
        # Exception classes and operation failures suffice; never echo argv or request contents.
        result = {"ok": False, "error": type(error).__name__, "reason": str(error)}
        code = 20
    sys.stdout.write(json.dumps(result, sort_keys=True) + "\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
