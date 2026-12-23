"""Public, out-of-band enrollment data and atomic local configuration updates.

The SHA-256 envelope detects corruption, not a forged trust anchor. Only the
operator's target-console copy authenticates the keys; network scans cannot.
Importing this module performs no I/O or network operations.
"""
import base64
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat
import struct
import tempfile


PREFIX = "CAPDEMO1:"
MAX_CODE_BYTES = 131072
DATA_FIELDS = {"id", "host", "ssh_port", "os", "user", "workdir", "receiver_port", "host_keys"}
KEY_TYPES = {"ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"}


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def strict_json(data):
    return json.loads(data, object_pairs_hook=_object)


def _b64(value):
    if not isinstance(value, str) or not value or len(value) > MAX_CODE_BYTES:
        raise ValueError("invalid base64 field")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, UnicodeError) as exc:
        raise ValueError("invalid base64 field") from exc
    if base64.b64encode(decoded).decode("ascii") != value:
        raise ValueError("noncanonical base64 field")
    return decoded


def public_key(line):
    if not isinstance(line, str) or len(line) > 32768:
        raise ValueError("invalid public host key")
    fields = line.split(" ")
    if len(fields) != 2 or fields[0] not in KEY_TYPES:
        raise ValueError("host public key must be exactly type and base64 blob")
    blob = _b64(fields[1])
    if len(blob) < 8 or len(blob) > 16384:
        raise ValueError("invalid SSH public blob size")
    size = struct.unpack(">I", blob[:4])[0]
    if size > len(blob) - 4 or blob[4:4 + size] != fields[0].encode("ascii"):
        raise ValueError("SSH public blob type mismatch")
    if fields[0] == "ssh-ed25519":
        tail = blob[4 + size:]
        if len(tail) != 36 or tail[:4] != struct.pack(">I", 32):
            raise ValueError("invalid Ed25519 public blob")
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return line, fingerprint


def validate_registration_data(data):
    if not isinstance(data, dict) or set(data) != DATA_FIELDS:
        raise ValueError("unexpected or missing enrollment fields")
    if data["id"] not in ("r2", "r3") or data["os"] != ("linux" if data["id"] == "r2" else "windows"):
        raise ValueError("r2 must be Linux; r3 must be Windows")
    try:
        address = ipaddress.IPv4Address(data["host"])
    except (ValueError, TypeError) as exc:
        raise ValueError("enrollment requires a literal IPv4 host") from exc
    if str(address) != data["host"] or address.is_loopback or address.is_unspecified or address.is_multicast or address.is_link_local:
        raise ValueError("invalid enrollment host")
    for name in ("ssh_port", "receiver_port"):
        if type(data[name]) is not int or not 1 <= data[name] <= 65535:
            raise ValueError("invalid enrollment port")
    if data["ssh_port"] == data["receiver_port"]:
        raise ValueError("SSH and Receiver ports must differ")
    user = data["user"]
    if not isinstance(user, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", user) or user.lower() in ("root", "administrator", "system"):
        raise ValueError("bootstrap enrollment requires the dedicated non-administrator account")
    work = data["workdir"]
    if not isinstance(work, str) or any(ord(c) < 32 for c in work) or any(c in work for c in "\"'`$;&|<>*") or ".." in work.replace("\\", "/").split("/"):
        raise ValueError("unsafe enrollment workdir")
    path = PurePosixPath(work) if data["os"] == "linux" else PureWindowsPath(work)
    if not path.is_absolute() or len(path.parts) < 4:
        raise ValueError("dedicated absolute workdir required")
    if data["os"] == "linux" and ("\\" in work or ":" in work or str(path) != work):
        raise ValueError("canonical Linux workdir required")
    if data["os"] == "windows" and (not re.fullmatch(r"[A-Za-z]:", path.drive) or str(path) != work):
        raise ValueError("canonical drive-qualified Windows workdir required")
    keys = data["host_keys"]
    if not isinstance(keys, list) or not 1 <= len(keys) <= 8:
        raise ValueError("one to eight public host keys required")
    seen, types = set(), set()
    for key in keys:
        if not isinstance(key, dict) or set(key) != {"public_key", "fingerprint"}:
            raise ValueError("only public key and fingerprint may be enrolled")
        line, fingerprint = public_key(key["public_key"])
        if fingerprint != key["fingerprint"] or line in seen or line.split(" ", 1)[0] in types:
            raise ValueError("host fingerprint mismatch or duplicate algorithm/key")
        seen.add(line)
        types.add(line.split(" ", 1)[0])
    return data


def encode_registration(data):
    validate_registration_data(data)
    payload = json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")
    envelope = {"version": 1, "payload": base64.b64encode(payload).decode("ascii"), "sha256": hashlib.sha256(payload).hexdigest()}
    return PREFIX + base64.b64encode(json.dumps(envelope, separators=(",", ":")).encode("utf-8")).decode("ascii")


def decode_registration(code):
    if not isinstance(code, str) or len(code) > MAX_CODE_BYTES or not code.startswith(PREFIX):
        raise ValueError("invalid CAPDEMO1 registration")
    envelope = strict_json(_b64(code[len(PREFIX):]).decode("utf-8"))
    if not isinstance(envelope, dict) or set(envelope) != {"version", "payload", "sha256"} or type(envelope["version"]) is not int or envelope["version"] != 1:
        raise ValueError("invalid registration envelope schema")
    payload = _b64(envelope["payload"])
    if not isinstance(envelope["sha256"], str) or hashlib.sha256(payload).hexdigest() != envelope["sha256"]:
        raise ValueError("registration corruption detected")
    return validate_registration_data(strict_json(payload.decode("utf-8")))


def host_row(data):
    validate_registration_data(data)
    return {"id": data["id"], "os": data["os"], "ssh_host": data["host"], "ssh_port": data["ssh_port"],
            "ssh_user": data["user"], "receiver_listen": "0.0.0.0:" + str(data["receiver_port"]),
            "public_url": "http://" + data["host"] + ":" + str(data["receiver_port"]), "workdir": data["workdir"]}


def scan_command(data):
    validate_registration_data(data)
    return ["ssh-keyscan", "-T", "10", "-p", str(data["ssh_port"]), "-t", "rsa,ecdsa,ed25519", data["host"]]


def compare_scan(data, output):
    validate_registration_data(data)
    endpoint = "[" + data["host"] + "]:" + str(data["ssh_port"])
    observed = set()
    if not isinstance(output, str) or len(output) > MAX_CODE_BYTES:
        raise ValueError("invalid host key comparison response")
    for line in output.splitlines():
        if not line or line.startswith("#"):
            continue
        columns = line.split()
        if len(columns) != 3 or columns[0] not in (endpoint, data["host"]):
            raise ValueError("unexpected scanned host-key record")
        key, _ = public_key(columns[1] + " " + columns[2])
        if key in observed:
            raise ValueError("duplicate scanned host key")
        observed.add(key)
    expected = {row["public_key"] for row in data["host_keys"]}
    if observed != expected:
        raise ValueError("ALARM: live host keys differ from the out-of-band registration")
    return sorted(endpoint + " " + key for key in expected)


def _regular(path, absent=False):
    path = Path(path)
    if not path.is_absolute() or any(parent.is_symlink() for parent in (path, *path.parents)):
        raise ValueError("absolute non-symlink configuration path required")
    if not path.exists() and absent:
        return path
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or (os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o022)):
        raise ValueError("configuration must be a regular owned file, not group/world writable")
    return path


@contextlib.contextmanager
def config_lock(path):
    path = _regular(Path(path).absolute(), absent=True)
    lock = path.with_name(path.name + ".enroll-lock")
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lock, flags, 0o600)
    except FileExistsError as exc:
        raise ValueError("another enrollment owns this configuration; inspect stale lock manually") from exc
    try:
        os.write(fd, str(os.getpid()).encode("ascii"))
        os.fsync(fd)
        yield
    finally:
        os.close(fd)
        lock.unlink()


def atomic_bytes(path, content):
    path = _regular(Path(path).absolute(), absent=True)
    parent = path.parent
    if not parent.is_dir() or parent.is_symlink():
        raise ValueError("configuration parent must already exist")
    fd, name = tempfile.mkstemp(prefix="." + path.name + ".", dir=parent)
    temporary = Path(name)
    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        if os.name == "posix":
            directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        if temporary.exists():
            temporary.unlink()


def pin_known_hosts(path, data, scanned_output):
    lines = compare_scan(data, scanned_output)
    endpoint = "[" + data["host"] + "]:" + str(data["ssh_port"])
    path = Path(path).absolute()
    with config_lock(path):
        original = _regular(path, absent=True).read_text(encoding="utf-8") if path.exists() else ""
        existing = []
        for line in original.splitlines():
            if not line or line.startswith("#"):
                continue
            columns = line.split()
            if len(columns) != 3 or columns[0].startswith(("|", "@")) or any(c in columns[0] for c in "*,!?"):
                raise ValueError("dedicated known_hosts requires explicit unmarked [IPv4]:port records")
            if any(endpoint in value.split(",") or data["host"] in value.split(",") for value in columns[:2]):
                if len(columns) != 3 or columns[0] != endpoint:
                    raise ValueError("existing host pin has a different endpoint format")
                public_key(columns[1] + " " + columns[2])
                existing.append(line)
        if existing:
            if len(existing) != len(set(existing)) or set(existing) != set(lines):
                raise ValueError("existing different host pin; refusing replacement")
            return False
        updated = original + ("\n" if original and not original.endswith("\n") else "") + "\n".join(lines) + "\n"
        atomic_bytes(path, updated.encode("utf-8"))
        return True


def update_hosts(path, row, validate):
    path = Path(path).absolute()
    with config_lock(path):
        original = _regular(path, absent=True).read_bytes() if path.exists() else None
        document = strict_json(original.decode("utf-8")) if original is not None else {"hosts": []}
        validate(document)
        matches = [current for current in document["hosts"] if current["id"] == row["id"]]
        if matches:
            if matches != [row]:
                raise ValueError("existing different host entry; refusing replacement")
            return False
        document["hosts"].append(row)
        document["hosts"].sort(key=lambda item: item["id"])
        validate(document)
        if (path.read_bytes() if path.exists() else None) != original:
            raise ValueError("hosts configuration changed during enrollment")
        atomic_bytes(path, (json.dumps(document, indent=2) + "\n").encode("utf-8"))
        return True
