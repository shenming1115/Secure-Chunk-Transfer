"""Offline, fail-closed public replay publication preparation; never deploys."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import session_export


class PublishError(ValueError):
    pass


FILES = {"snapshot.json", "events.jsonl", "export-attestation.json"}
APPS = ("sender", "receiver", "agent", "coordinator", "receiver-keygen", "agent-keygen", "transferctl")
SCHEMA = "capstone-replay-index-v1"


def require(condition, code):
    if not condition:
        raise PublishError(code)


def _regular(path, directory=False):
    try:
        return session_export.safe_path(Path(path), directory=directory)
    except (OSError, ValueError) as error:
        raise PublishError("public replay path is unavailable or linked") from error


def _read(path, limit=32 << 20):
    try:
        return session_export.read_public(Path(path), limit)
    except (OSError, ValueError) as error:
        raise PublishError("public replay artifact is unavailable or changed") from error


def _json(data):
    try:
        return session_export.decode(data)
    except (ValueError, TypeError) as error:
        raise PublishError("invalid public replay JSON") from error


def validated_binary(binary, *, contents=False):
    """Check the supplied new dist binary, never a stale scenario executable."""
    binary = _regular(Path(binary).absolute())
    platform = binary.parent.name
    require(platform in {"linux", "windows"}, "public export requires a dist executable")
    member = platform + "/transferctl" + (".exe" if platform == "windows" else "")
    require(binary.name == member.split("/")[1], "invalid public export executable")
    dist = _regular(binary.parent.parent, directory=True)
    allowed = {"build-info.txt"}
    for target in ("linux", "windows"):
        allowed.update(target + "/" + app + (".exe" if target == "windows" else "") for app in APPS)
    rows = _read(dist / "SHA256SUMS", 65536).decode("ascii").splitlines()
    manifest = {}
    for row in rows:
        match = re.fullmatch(r"([0-9a-f]{64})  ([a-zA-Z0-9./-]+)", row)
        require(match is not None, "invalid dist digest manifest")
        digest, name = match.groups()
        require(name in allowed and name not in manifest, "dist digest manifest membership mismatch")
        manifest[name] = digest
    require(set(manifest) == allowed, "dist digest manifest is incomplete")
    data = _read(binary, 64 << 20)
    require(hashlib.sha256(data).hexdigest() == manifest[member], "public export executable digest mismatch")
    return (binary, data) if contents else binary


def _stage_binary(binary, data, temporary):
    """Execute only an owned copy of the exact digest-checked bytes.

    ZIP extraction can remove executable bits. The dist file's permissions and
    contents remain unchanged, and no second unpinned source read is needed.
    """
    destination = temporary / binary.name
    try:
        descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o700)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if os.name != "nt":
            destination.chmod(0o700)
        require(hashlib.sha256(_read(destination, 64 << 20)).digest() == hashlib.sha256(data).digest(),
                "public export executable staging digest mismatch")
    except OSError as error:
        raise PublishError("public export executable staging failed") from error
    return destination


def _copy_data(existing, staging):
    """Only already-public catalog and exact scenario members can be staged."""
    staging.mkdir(mode=0o700)
    if not existing.exists():
        return {"schema": SCHEMA, "scenarios": []}
    existing = _regular(existing, directory=True)
    catalog = _json(_read(existing / "index.json", 1 << 20))
    require(set(catalog) == {"schema", "scenarios"} and catalog["schema"] == SCHEMA
            and isinstance(catalog["scenarios"], list) and len(catalog["scenarios"]) <= 64,
            "invalid existing public replay catalog")
    ids = []
    for entry in catalog["scenarios"]:
        require(isinstance(entry, dict) and isinstance(entry.get("id"), str), "invalid existing public replay entry")
        try:
            scenario = session_export.checked_scenario(entry["id"])
        except ValueError as error:
            raise PublishError("invalid existing public replay identity") from error
        require(scenario not in ids, "duplicate existing public replay identity")
        ids.append(scenario)
    require({entry.name for entry in existing.iterdir()} == {"index.json", *ids}, "unexpected existing public replay file")
    for scenario in ids:
        source = _regular(existing / scenario, directory=True)
        require({entry.name for entry in source.iterdir()} == FILES, "unexpected existing scenario member")
        destination = staging / scenario
        destination.mkdir(mode=0o700)
        for name in sorted(FILES):
            with (destination / name).open("xb") as stream:
                stream.write(_read(source / name))
    return catalog


def _catalog_entry(scenario, directory, title, description, kind=None, order=None):
    import replay_site
    snapshot = _json(_read(directory / "snapshot.json"))
    lanes = snapshot.get("lanes")
    require(isinstance(lanes, list) and len(lanes) == 3 and {lane.get("id") for lane in lanes} == {"r1", "r2", "r3"},
            "invalid public replay lanes")
    require(type(snapshot.get("verified")) is int and 0 <= snapshot["verified"] <= 3, "invalid public replay result")
    try:
        date = dt.datetime.fromisoformat(snapshot["started_at"].replace("Z", "+00:00"))
        require(date.tzinfo is not None, "public replay date must have a timezone")
        date = date.astimezone(dt.timezone.utc).date().isoformat()
    except (TypeError, ValueError, KeyError) as error:
        raise PublishError("invalid public replay date") from error
    result = "recorded_failure"
    if snapshot["verified"] == 3:
        result = "all_verified"
    elif any(lane.get("reason") == "receiver_unreachable" for lane in lanes):
        result = "receiver_unreachable"
    elif any(item.get("code") == "receiver_write_failed" for item in snapshot.get("diagnostics", [])):
        result = "storage_limit"
    require(isinstance(title, str) and isinstance(description, str) and len(title) <= 120 and len(description) <= 400,
            "public replay title or description is too long")
    receivers = [{"id": lane["id"], "os": lane.get("os", "not_recorded")} for lane in lanes]
    require(all(row["os"] in {"linux", "windows", "not_recorded"} for row in receivers), "invalid public replay OS")
    kind, order = replay_site.narrative_metadata(snapshot, kind, order)
    return {"id": scenario, "title": title or "Recorded transfer session", "description": description or "Recorded multi-receiver transfer.",
            "date": date, "receivers": receivers, "verified": snapshot["verified"], "total": 3, "result": result,
            "kind": kind, "order": order}


def publish_requests(scenario, title="", description="", kind=None, order=None):
    """A fixed batch schema prevents positional metadata from drifting across IDs."""
    rows = [{"id": scenario, "title": title, "description": description, "kind": kind, "order": order}] if isinstance(scenario, str) else scenario
    require(isinstance(rows, list) and 1 <= len(rows) <= 32, "public replay batch must contain one to 32 scenarios")
    result, seen = [], set()
    for row in rows:
        require(isinstance(row, dict) and {"id"} <= set(row) <= {"id", "title", "description", "kind", "order"},
                "invalid public replay batch entry")
        try:
            identity = session_export.checked_scenario(row["id"])
        except (ValueError, TypeError) as error:
            raise PublishError("invalid recorded scenario identity") from error
        require(identity not in seen, "duplicate public replay batch identity")
        seen.add(identity)
        caption, detail = row.get("title", ""), row.get("description", "")
        category, position = row.get("kind"), row.get("order")
        require(isinstance(caption, str) and len(caption) <= 120 and isinstance(detail, str) and len(detail) <= 400,
                "invalid public replay batch labels")
        require(category is None or isinstance(category, str) and category in {"demo", "debugging-case"}, "invalid public replay batch kind")
        require(position is None or type(position) is int and 0 <= position <= 3, "invalid public replay batch order")
        if category is not None and position is not None:
            require((category == "debugging-case") == (position == 3), "debugging cases must follow demonstrations")
        result.append({"id": identity, "title": caption, "description": detail, "kind": category, "order": position})
    return result


def load_batch(path):
    value = _json(_read(_regular(Path(path).absolute()), 1 << 20))
    require(isinstance(value, dict) and set(value) == {"schema", "scenarios"}
            and value["schema"] == "capstone-publish-batch-v1", "invalid public replay batch schema")
    return publish_requests(value["scenarios"])


def _scan_receipt(work, scenario, report):
    """Persist scanner evidence privately, excluding output paths or requests."""
    fields = {"schema", "exit_code", "files_scanned", "total_bytes", "findings", "code_exceptions", "all_files_scanned", "files"}
    safe = {name: value for name, value in report.items() if name in fields}
    safe.update(scenario=scenario, recorded_utc=dt.datetime.now(dt.timezone.utc).isoformat(), deployed=False)
    name = "publish-replay-" + scenario + "-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + ".scan.json"
    descriptor = os.open(work / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write((json.dumps(safe, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode())
        stream.flush()
        os.fsync(stream.fileno())
    return name, safe


def publish_replay(workdir, scenario, site, title="", description="", transferctl=None, kind=None, order=None):
    """Verify private evidence locally, then build a scanned public static tree.

    The caller must pass the freshly built, digest-checked dist executable if
    its default dist has not yet been rebuilt. No networking is performed.
    Existing different scenario entries are rejected; remove one explicitly via
    the documented offline workflow before exporting a replacement.
    """
    import replay_site

    requests = publish_requests(scenario, title, description, kind, order)
    scenario = requests[0]["id"]
    work = _regular(Path(workdir).absolute(), directory=True)
    sources = {}
    for request in requests:
        source = _regular(work / "scenario-runs" / request["id"], directory=True)
        _regular(source / "events.jsonl")
        manifest = source / "manifest.json"
        if not manifest.exists():
            manifest = source / "manifest.public.json"
        _regular(manifest)
        sources[request["id"]] = (source, _regular(source / "transfer-secret.txt"))
    repository = Path(__file__).resolve().parents[2]
    if transferctl is None:
        platform = "windows" if os.name == "nt" else "linux"
        transferctl = repository / "deploy" / "demo" / "dist" / platform / ("transferctl.exe" if platform == "windows" else "transferctl")
    binary, binary_data = validated_binary(transferctl, contents=True)
    site = Path(site).absolute()
    parent = _regular(site.parent, directory=True)
    require(site != parent and site.name not in {"", ".", ".."}, "invalid public replay output")
    if site.exists():
        _regular(site, directory=True)
    lock = work / ".publish-replay.lock"
    descriptor = None
    temporary = None
    try:
        descriptor = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        # The owned sibling staging root is private and never part of site/.
        temporary = Path(tempfile.mkdtemp(prefix=".publish-replay-", dir=parent))
        if os.name != "nt":
            temporary.chmod(0o700)
        executable = _stage_binary(binary, binary_data, temporary)
        data = temporary / "data"
        catalog = _copy_data(site / "data", data)
        require(not {row["id"] for row in catalog["scenarios"]} & {row["id"] for row in requests},
                "public replay already exists; explicit removal is required")
        new_entries = []
        for request in requests:
            identity = request["id"]
            source, authentication = sources[identity]
            candidate = data / identity
            argv = [str(executable), "publish-replay", "-replay", str(source), "-secret-file", str(authentication), "-out", str(candidate)]
            for flag, path in (("-hosts-file", work / "scenario-records" / (identity + ".hosts.json")),
                               ("-receipt-file", work / "scenario-records" / (identity + ".receipt.json")),
                               ("-read-only-file", source / "check-receipt.json")):
                if path.exists():
                    argv.extend([flag, str(_regular(path))])
            try:
                result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, check=False, timeout=180)
            except (OSError, subprocess.TimeoutExpired) as error:
                raise PublishError("offline public replay export could not complete") from error
            # Requests and private artifact paths are never echoed on failure.
            require(result.returncode == 0, "offline public replay authentication or export failed")
            response = _json(result.stdout)
            require(response.get("ok") is True and response.get("original_chain") == "verified"
                    and response.get("original_mac") == "verified_at_export", "offline public replay did not verify original authentication")
            require({entry.name for entry in _regular(candidate, directory=True).iterdir()} == FILES, "unexpected public replay output")
            new_entries.append(_catalog_entry(identity, candidate, request["title"], request["description"], request["kind"], request["order"]))
        catalog["scenarios"].extend(new_entries)
        for row in catalog["scenarios"]:
            snapshot = _json(_read(data / row["id"] / "snapshot.json"))
            row["kind"], row["order"] = replay_site.narrative_metadata(snapshot, row.get("kind"), row.get("order"))
        catalog["scenarios"].sort(key=lambda row: (row["order"], row["id"]))
        with (data / "index.json").open("xb") as stream:
            stream.write((json.dumps(catalog, ensure_ascii=True, indent=2) + "\n").encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())
        # build_site validates the entire staged public data and generated code
        # before a guarded promotion. A failed scan preserves any previous site.
        report = replay_site.build_site(repository, data, site)
        receipt, safe_scan = _scan_receipt(work, scenario, report)
        require(report.get("exit_code") == 0, "public replay site did not pass release checks")
        response = {"ok": True, "scenarios": [row["id"] for row in requests], "entries": new_entries,
                    "scan": safe_scan, "scan_receipt": receipt, "deployed": False}
        if len(new_entries) == 1:
            response.update(scenario=scenario, entry=new_entries[0])
        return response
    except FileExistsError as error:
        raise PublishError("public replay export is already running or output exists") from error
    except replay_site.SiteError as error:
        scan = getattr(error, "scan_report", None)
        if not isinstance(scan, dict):
            scan = {"schema": "capstone-publication-scan-v1", "exit_code": 20, "all_files_scanned": False,
                    "findings": [{"kind": "release_validation_failed_before_complete_scan"}], "files": {}}
        _scan_receipt(work, scenario, scan)
        raise PublishError("public replay release validation failed") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)
            lock.unlink()
        if temporary is not None:
            resolved = temporary.absolute()
            # One shell-independent cleanup, restricted to this exact owned
            # unique staging root; never follow a swapped symlink/reparse root.
            require(resolved.parent == parent and resolved.name.startswith(".publish-replay-"), "staging cleanup path escaped")
            _regular(resolved, directory=True)
            shutil.rmtree(resolved)
