"""Public fixture generator for BOTH hosts; stdlib + existing OpenSSL only."""
import argparse
import sys
import os
import time
import math
import shutil
import uuid
from pathlib import Path
from common import (FIXTURE_BYTES, CHUNK_BYTES, PUBLIC_KEY, PUBLIC_IV, FROZEN,
                    need, new_dir, private_dir, command, write_json, sha, utc, failure, positive,
                    load_profile, trusted_file, verify_delivery, resource_properties,
                    unit_show, identity, verify_resources, snapshot, throttle_delta)

import s2_support  # noqa: E402  S2 fixtures (pre-registration S2 v0.2.2)


def create(out, host, timeout, name):
    positive(timeout, "fixture timeout")
    spec = s2_support.FIXTURES[name]
    size, iv = spec["size_bytes"], spec["iv"]
    root = private_dir(out)
    try:
        zero = root / "fixture-zero-input.bin"
        with zero.open("xb") as f:
            import os
            os.chmod(zero, 0o600)
            for _ in range(size // 1048576):
                f.write(bytes(1048576))
            f.flush()
            os.fsync(f.fileno())
        command(root, ["openssl", "version"], timeout)
        command(root, ["openssl", "enc", "-aes-256-ctr", "-K", PUBLIC_KEY, "-iv", iv,
                       "-nosalt", "-in", str(zero), "-out", str(root / "source.bin")], timeout)
        import os
        os.chmod(root / "source.bin", 0o600)
        need((root / "source.bin").stat().st_size == size, "fixture length mismatch")
        zero.unlink()  # S2: the zero input of a 1 GiB fixture would double its disk use
        samples = []
        with (root / "source.bin").open("rb") as f:
            import hashlib
            for offset in (0, size // 2, size - CHUNK_BYTES):
                f.seek(offset)
                data = f.read(CHUNK_BYTES)
                need(len(data) == CHUNK_BYTES, "sample length mismatch")
                samples.append({"offset": offset, "size": CHUNK_BYTES,
                                "sha256": hashlib.sha256(data).hexdigest()})
        receipt = {"schema": "public-fixture-s2-v1", "created_utc": utc(), "host": host, "fixture": name,
                   "size_bytes": size, "source_sha256": sha(root / "source.bin"),
                   "recipe": {"cipher": "aes-256-ctr", "input": str(size // 1048576) + "MiB zeros", "key_hex": PUBLIC_KEY,
                              "iv_hex": iv, "nosalt": True, "kdf": False},
                   "samples": samples, "classification": "PUBLIC_TEST_ONLY",
                   "execution_evidence": "OPERATOR_GENERATED_ONLY"}
        need(receipt["source_sha256"] == spec["sha256"], "S2 fixture SHA differs from the pre-registered value")
        write_json(root / "fixture.json", receipt)
        print(str(root / "fixture.json"), receipt["source_sha256"])
        return receipt
    except Exception as e:
        failure(root, "fixture64.create", "public fixture generation", 2, str(e))
        raise

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--out-dir", required=True)
    p.add_argument("--host", choices=("DC", "SG"), required=True)
    p.add_argument("--profile", required=True)
    p.add_argument("--worker-unit")
    p.add_argument("--s2-fixture", choices=sorted(s2_support.FIXTURES), required=True)
    a = p.parse_args()
    root = None
    try:
        need(os.geteuid() == 0, "manual approved root required; never implicit sudo")
        role = "sg_fixture" if a.host == "SG" else "dc_fixture"
        profile = load_profile(a.profile, (role,))
        s2_support.verify_s2_delivery(Path(__file__).resolve().parent)
        timeout = profile["timeouts"]["fixture_seconds"]
        if a.worker_unit:
            root = private_dir(a.out_dir)
            saved = identity(root, a.worker_unit, "FORMAL_REVIEW:fixture:" + a.host,
                             profile["timeouts"]["command_seconds"], "/usr/bin/python3")
            verify_resources(root, saved, profile["resources"][role],
                             profile["timeouts"]["command_seconds"])
            begin = snapshot(saved["cgroup"])
            write_json(root / "fixture-counters-start.json", begin)
            create(root, a.host, timeout, a.s2_fixture)
            end = snapshot(saved["cgroup"])
            write_json(root / "fixture-throttle-delta.json", throttle_delta(begin, end))
        else:
            root = new_dir(a.out_dir)
            shutil.copyfile(trusted_file(a.profile), root / "profile.json")
            os.chmod(root / "profile.json", 0o600)
            unit = "fl2fixture" + uuid.uuid4().hex + ".service"
            need(unit_show(root, unit, profile["timeouts"]["command_seconds"])["LoadState"] == "not-found",
                 "fixture unit collision")
            properties = resource_properties(profile["resources"][role]) + [
                "Description=FORMAL_REVIEW:fixture:" + a.host, "RemainAfterExit=yes",
                "RuntimeMaxSec=" + str(math.ceil(timeout + profile["timeouts"]["teardown_seconds"])),
                "NoNewPrivileges=yes", "CapabilityBoundingSet=",
                "StandardOutput=append:" + str(root / "fixture-worker.log"), "StandardError=inherit"]
            command(root, ["systemd-run", "--no-ask-password", "--service-type=exec",
                          "--unit=" + unit] + ["--property=" + s for s in properties]
                    + ["/usr/bin/python3", str(Path(__file__).resolve()),
                       "--host", a.host, "--out-dir", str(root), "--profile", str(root / "profile.json"),
                       "--s2-fixture", a.s2_fixture,
                       "--worker-unit", unit], profile["timeouts"]["command_seconds"])
            deadline = time.monotonic() + timeout + profile["timeouts"]["teardown_seconds"]
            while time.monotonic() < deadline:
                state = unit_show(root, unit, profile["timeouts"]["command_seconds"])
                if state["ActiveState"] == "active" and state["SubState"] == "exited":
                    need(state["ExecMainStatus"] == "0"
                         and (root / "fixture-throttle-delta.json").exists(), "fixture worker evidence missing")
                    print("PUBLIC_FIXTURE_READY", root / "fixture.json", sha(root / "source.bin"))
                    break
                need(state["ActiveState"] != "failed", "bounded fixture worker failed")
                time.sleep(profile["guard"]["poll_seconds"])
            else:
                raise RuntimeError("fixture worker deadline; independent RuntimeMax limits own load")
    except Exception as e:
        failure(root, "fixture64.main", "bounded public fixture", 2, str(e))
        sys.exit(2)

