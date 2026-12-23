#!/usr/bin/env python3
"""Publish only the pinned real local-run fixtures; no SSH or actual keys."""
import argparse
import datetime as dt
import gzip
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "deploy/demo"))
import replay_publish


def generate(site, binary):
    source = REPO / "internal/transferctl/testdata/session"
    provenance = json.loads((source / "provenance.json").read_text(encoding="utf-8"))
    pins = {row["id"]: row for row in provenance["fixtures"]}
    assert set(pins) == {"normal", "malicious", "blackhole", "before84"}
    captions = {
        "normal": ("Normal", "Three lanes verify the same file in a real local integration run."),
        "malicious": ("Malicious agent", "An agent is quarantined after authenticated hash mismatches; all lanes verify."),
        "blackhole": ("Receiver failure isolation", "Two healthy lanes verify while the third Receiver becomes unreachable."),
        "before84": ("Before the ledger budget fix", "A real local regression run reproduces matching storage failure boundaries."),
    }
    rows, requests = [], []
    # Only public fixture bytes and the already-public demo authenticator are
    # staged. The temporary tree is never copied into the output site.
    with tempfile.TemporaryDirectory(prefix="capstone-public-fixture-") as temporary:
        work = Path(temporary)
        work.chmod(0o700)
        (work / "scenario-runs").mkdir(mode=0o700)
        records = work / "scenario-records"
        records.mkdir(mode=0o700)
        for order, name in enumerate(("normal", "malicious", "blackhole", "before84")):
            pin = pins[name]
            compressed = (source / (name + ".events.jsonl.gz")).read_bytes()
            assert hashlib.sha256(compressed).hexdigest() == pin["gzip_sha256"]
            data = gzip.decompress(compressed)
            assert len(data) == pin["events_bytes"] and hashlib.sha256(data).hexdigest() == pin["events_sha256"]
            manifest = (source / (name + ".manifest.public.json")).read_bytes()
            assert hashlib.sha256(manifest).hexdigest() == pin["manifest_sha256"]
            first = json.loads(data.splitlines()[0])["timestamp"]
            date = dt.datetime.fromisoformat(first.replace("Z", "+00:00")).astimezone(dt.timezone.utc)
            identity = date.strftime("%Y%m%dT%H%M%SZ-") + pin["events_sha256"][:8]
            scene = work / "scenario-runs" / identity
            scene.mkdir(mode=0o700)
            for filename, content in (("events.jsonl", data), ("manifest.public.json", manifest),
                                      ("transfer-secret.txt", b"dev-secret\n")):
                descriptor = os.open(scene / filename, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(descriptor, "wb") as stream:
                    stream.write(content)
            # Provenance identifies genuine local Linux/WSL integration runs,
            # not the three different operating systems used in the DC demo.
            hosts = {"hosts": [{"id": rid, "os": "linux"} for rid in ("r1", "r2", "r3")]}
            (records / (identity + ".hosts.json")).write_text(json.dumps(hosts), encoding="utf-8")
            requests.append({"id": identity, "title": captions[name][0], "description": captions[name][1],
                             "kind": "debugging-case" if name == "before84" else "demo", "order": order})
            rows.append({"fixture": name, "scenario": identity, "source_events_sha256": pin["events_sha256"],
                         "original_event_lines": pin["events_lines"]})
        result = replay_publish.publish_replay(work, requests, site, transferctl=binary)
    return {"schema": "capstone-public-fixture-build-v1", "exit_code": 0, "fixtures": rows,
            "batch_result": result, "single_atomic_batch": True,
            "data_origin": "pinned real local Linux integration runs; no actual field captures", "deployed": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", required=True)
    parser.add_argument("--transferctl", required=True)
    parser.add_argument("--evidence", required=True, help="new report outside the public site")
    args = parser.parse_args()
    site, evidence = Path(args.site).absolute(), Path(args.evidence).absolute()
    assert site not in evidence.parents and site != evidence
    assert not evidence.exists(), "Preserve previous build evidence"
    began = dt.datetime.now(dt.timezone.utc).isoformat()
    try:
        result = generate(site, Path(args.transferctl).absolute())
    except Exception as error:
        result = {"exit_code": 20, "error_type": type(error).__name__, "error": "Public fixture build stopped; inspect local test evidence", "deployed": False}
    result.update(started_utc=began, finished_utc=dt.datetime.now(dt.timezone.utc).isoformat())
    with evidence.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(json.dumps({"exit_code": result["exit_code"], "fixtures": len(result.get("fixtures", [])), "deployed": False}))
    return result["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
