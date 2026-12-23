"""Internal resource barrier: same PID execs frozen binary after verified release."""
import argparse
import os
import sys
import time
from pathlib import Path
from common import *

p = argparse.ArgumentParser()
p.add_argument("--run-dir", required=True)
p.add_argument("--role", required=True)
a = p.parse_args()
root = None
try:
    root = private_dir(a.run_dir)
    # S2: preparestale (STB stale manifest; letters and digits only, as unit names
    # require) and up to eight Agents (G07). sender: the DC Sender of the CP1
    # topology kinds only (lock record 13.21-T); the formal Sender runs on SG.
    need(a.role in ("prepare", "preparestale", "natsversion", "nats", "receiver",
                    "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "coordinator", "sender"),
         "unknown bound-exec role")
    payload = read_json(root / ("payload-" + a.role + ".json"))
    need(payload["role"] == a.role, "payload role mismatch")
    deadline = time.monotonic() + 30
    release = root / ("release-" + a.role + ".json")
    while not release.exists():
        need(time.monotonic() < deadline, "resource barrier deadline")
        time.sleep(0.05)  # Poll only, readiness always requires exact verified release.
    token = read_json(release)
    need(token["payload_sha256"] == sha(root / ("payload-" + a.role + ".json"))
         and token["pid"] == os.getpid() and token["proc_start_ticks"] == process_start(os.getpid()),
         "resource release not tied to this process")
    need(sha(trusted_file(payload["argv"][0])) == payload["binary_sha256"], "binary changed before exec")
    write_json(root / ("exec-" + a.role + ".json"),
               {"utc": utc(), "pid": os.getpid(), "proc_start_ticks": process_start(os.getpid()),
                "argv": payload["argv"], "binary_sha256": payload["binary_sha256"]})
    env = os.environ.copy()
    for key in list(env):
        if key.lower().endswith("_proxy") or key == "TRANSFER_SECRET":
            del env[key]
    env["TZ"] = "UTC"
    env["NO_PROXY"] = "*"
    os.execve(payload["argv"][0], payload["argv"], env)
except Exception as e:
    failure(root, "bound_exec", "verified own process exec", 2, str(e))
    sys.exit(2)

