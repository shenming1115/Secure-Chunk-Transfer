"""S2 argv check with the real binaries (workstation only; no systemd, no network
beyond 127.0.0.1). Not an S2 delivery member: it is not deployed and not used
at run time. Run it after every orchestration change (pilot findings
2026-11-07: the STB unit name and the round-robin prepare were both missed
because the offline checks never ran the binaries).

For every S2 condition (first planned repetition from plan.csv) and every
registered pilot it builds each argv exactly as the orchestration does and
runs it against a real local chain:

  nats-server  -> Coordinator prepare (and the STB stale prepare) -> JetStream
  precreate    -> Sender -> Receiver -> every Agent -> Coordinator run

The argv are not retyped here. Executor.coordinator_args, s2_support.agents,
s2_support.stale_prepare_args, s2_support.receiver_extra and dc_support.fault_at
are called directly; the inline argv lists of dc_single.Executor.run (nats,
receiver, Agent argv and its fault-window extension) and of sg_batch (Sender)
are taken from the source with ast and evaluated. The only substitution is
the SG address (127.0.0.1); ports 4222/9000/9001 are the production ones.

A role passes when it reaches its readiness point:
  prepare / preparestale  exit 0 and the manifest file exists
  nats                    "Server is ready"
  sender / receiver       "<role> listening on" (Receiver also /health == ok)
  agent                   "agent <id> listening on targeted=" (the dc_single gate)
  coordinator             at least one record in events.jsonl (written only after
                          every flag check, the NATS/JetStream setup, the scheduler
                          configuration and the S2 mode setup)
and an Agent that passed must still be running when the Coordinator check ends.
Because every endpoint is real, an exit before the readiness point is an
argument/validation error (ARG). Messages that look like an environment
problem (port in use, connection refused, no servers) are reported as ENV;
they mean the check itself must be rerun, never that the argv is fine.

usage:
  python s2_argv_check.py --orch DIR --go-repo DIR --commit 48e12c3 --out DIR
  python s2_argv_check.py --orch DIR --bin-dir DIR --frozen-source DIR --out DIR
  (--rows K10,G07,pilot52 limits the rows; --keep keeps the per-row directories)
Exit status 0 only when every row and role passes.
"""
import argparse
import ast
import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import io
import time
import types
import urllib.request
from pathlib import Path

ENV_PATTERNS = re.compile(r"address already in use|only one usage of each socket address|connection refused|"
                          r"no servers available|actively refused|i/o timeout|no route to host", re.I)
EXE = ".exe" if os.name == "nt" else ""


def build(go_repo, commit, out):
    """git archive <commit> | go build (offline, -trimpath) the four S2 binaries and
    nats-server v2.14.2 from the module cache. Returns (bin_dir, frozen_source)."""
    src = out / "src"
    src.mkdir(parents=True)
    data = subprocess.run(["git", "-c", "core.autocrlf=false", "-C", str(go_repo), "archive", commit], capture_output=True, check=True).stdout
    tarfile.open(fileobj=io.BytesIO(data)).extractall(src)
    env = dict(os.environ, GOPROXY="off", GOSUMDB="off", GOFLAGS="-mod=mod", CGO_ENABLED="0")
    bin_dir = out / "bin"
    bin_dir.mkdir()
    for name in ("coordinator", "agent", "receiver", "sender"):
        subprocess.run(["go", "build", "-trimpath", "-o", str(bin_dir / (name + EXE)), "./cmd/" + name], cwd=src, env=env, check=True)
    nb = out / "natsbuild"
    nb.mkdir()
    (nb / "go.mod").write_text("module natsbuild\n\ngo 1.25\n\nrequire github.com/nats-io/nats-server/v2 v2.14.2\n")
    (nb / "tools.go").write_text('package main\n\nimport _ "github.com/nats-io/nats-server/v2/server"\n\nfunc main() {}\n')
    subprocess.run(["go", "mod", "tidy"], cwd=nb, env=env, capture_output=True)
    subprocess.run(["go", "build", "-trimpath", "-o", str(bin_dir / ("nats-server" + EXE)), "github.com/nats-io/nats-server/v2"],
                   cwd=nb, env=env, check=True)
    return bin_dir, src


def load_orchestration(orch):
    """Import the orchestration from DIR. Off Linux, fcntl is stubbed. The owner and
    mode checks of trusted_file/private_dir are Linux file-identity checks and are
    bypassed here, as in the other offline tests; precreate's evidence record is
    written with a plain JSON write (write_json's O_NOFOLLOW/directory fsync are
    Linux-only). None of this touches an argv."""
    sys.path.insert(0, str(orch))
    if "fcntl" not in sys.modules:
        try:
            import fcntl  # noqa: F401
        except ImportError:
            sys.modules["fcntl"] = types.ModuleType("fcntl")
    import common
    import dc_support
    import dc_single
    import s2_conditions as C
    import s2_support as S
    for mod in (common, dc_support, dc_single):
        mod.trusted_file = lambda p: Path(p)
        mod.private_dir = lambda p: Path(p)
    dc_support.write_json = lambda path, data, **kw: Path(path).write_text(json.dumps(data), encoding="utf-8")
    dc_single.SG = "127.0.0.1"
    return dc_single, dc_support, C, S


class Templates:
    """The inline argv expressions of dc_single.Executor.run and sg_batch.start."""

    def __init__(self, orch):
        dc = ast.parse((orch / "dc_single.py").read_text(encoding="utf-8"))
        run = next(n for c in dc.body if isinstance(c, ast.ClassDef) and c.name == "Executor"
                   for n in c.body if isinstance(n, ast.FunctionDef) and n.name == "run")
        self.launch, self.agent, self.fault = {}, None, None
        for node in ast.walk(run):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "launch"
                    and node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value in ("nats", "receiver")):
                self.launch[node.args[0].value] = self._compile(node.args[1])
            if isinstance(node, ast.Assign) and [ast.unparse(t) for t in node.targets] == ["argv"]:
                assert self.agent is None, "more than one Agent argv assignment in Executor.run"
                self.agent = self._compile(node.value)
            if isinstance(node, ast.AugAssign) and ast.unparse(node.target) == "argv":
                assert self.fault is None, "more than one Agent argv extension in Executor.run"
                self.fault = self._compile(node.value)
        assert set(self.launch) == {"nats", "receiver"} and self.agent and self.fault, "dc_single argv templates not found"
        sg = ast.parse((orch / "sg_batch.py").read_text(encoding="utf-8"))
        lists = [n for n in ast.walk(sg) if isinstance(n, ast.List) and n.elts
                 and ast.unparse(n.elts[0]) == "cfg['sender_binary']"]
        assert len(lists) == 1, "sg_batch Sender argv not found"
        self.sender = self._compile(lists[0])

    @staticmethod
    def _compile(node):
        return compile(ast.Expression(body=node), "<orchestration argv>", "eval")


def popen(argv, log):
    f = open(log, "wb")
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    return subprocess.Popen([str(a) for a in argv], stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                            creationflags=flags), f


def text(path):
    return Path(path).read_text(encoding="utf-8", errors="replace") if Path(path).exists() else ""


def last_lines(path, n=3):
    lines = [l for l in text(path).splitlines() if l.strip()]
    return " | ".join(lines[-n:])[-400:]


def wait_for(proc, log, marker, seconds, extra=None):
    """('ok', '') when the marker appears (and extra() holds), or (status, message)
    when the process exits first or the time runs out."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if marker in text(log) and (extra is None or extra()):
            return "ok", ""
        if proc.poll() is not None:
            msg = last_lines(log)
            return ("ENV" if ENV_PATTERNS.search(msg) else "ARG"), f"exit {proc.returncode}: {msg}"
        time.sleep(0.05)
    return "TIMEOUT", "no readiness after %ss: %s" % (seconds, last_lines(log))


def health():
    try:
        with urllib.request.urlopen("http://127.0.0.1:9001/health", timeout=1) as r:
            return r.read() == b"ok\n"
    except Exception:
        return False


def run_row(label, row, specs, ctx, row_dir):
    dc_single, dc_support, C, S, T, bins, src, src_file, stale_dir = ctx
    row_dir.mkdir(parents=True)
    shutil.copyfile(src_file, row_dir / "source.bin")
    (row_dir / "secret.txt").write_text("TEMPORARY_PUBLIC_TEST_ONLY_" + "0" * 64 + "\n", encoding="ascii")
    config = ""
    if row["scheduler_config"]:
        config = str(src / row["scheduler_config"])
        assert hashlib.sha256(Path(config).read_bytes()).hexdigest() == row["scheduler_config_sha256"], "config SHA"
    req = json.loads(json.dumps({"row": row, "s2": {"agents": specs},
                                 "binaries": {k: str(bins / (k + EXE)) for k in ("coordinator", "agent", "receiver", "sender")},
                                 "config_absolute": config, "nats_binary": str(bins / ("nats-server" + EXE))}))
    fake = types.SimpleNamespace(req=req, root=row_dir)
    results, procs = [], []

    def record(role, argv, status, message=""):
        results.append({"row": label, "role": role, "status": "PASS" if status == "ok" else status,
                        "message": message, "argv": [str(a).replace(str(row_dir), "<run>").replace(str(bins), "<bin>")
                                                     .replace(str(stale_dir), "<stale>").replace(str(src), "<src>") for a in argv]})
        return status == "ok"

    def start(role, argv, marker, seconds, extra=None):
        p, f = popen(argv, row_dir / (role + ".log"))
        procs.append((role, p, f, argv))
        return p, record(role, argv, *wait_for(p, row_dir / (role + ".log"), marker, seconds, extra))

    try:
        g = dict(vars(dc_single))
        store = row_dir / "nats-data"
        store.mkdir()
        nats_argv = eval(T.launch["nats"], g, {"self": fake, "store": store})
        _, ok = start("nats", nats_argv, "Server is ready", 15)
        if not ok:
            return results
        prep = dc_single.Executor.coordinator_args(fake, True)
        p, f = popen(prep, row_dir / "prepare.log")
        p.wait(120)
        f.close()
        okp = p.returncode == 0 and (row_dir / "manifest.json").exists()
        msg = "" if okp else f"exit {p.returncode}: {last_lines(row_dir / 'prepare.log')}"
        if not record("prepare", prep, "ok" if okp else ("ENV" if ENV_PATTERNS.search(msg) else "ARG"), msg):
            return results
        if row["scenario"] == C.STB:
            stale = S.stale_prepare_args(req["binaries"]["coordinator"], row_dir, stale_dir)
            p, f = popen(stale, row_dir / "preparestale.log")
            p.wait(120)
            f.close()
            oks = p.returncode == 0 and (row_dir / "manifest-v1.json").exists()
            msg = "" if oks else f"exit {p.returncode}: {last_lines(row_dir / 'preparestale.log')}"
            if not record("preparestale", stale, "ok" if oks else "ARG", msg):
                return results
        dc_support.precreate(row_dir, time.monotonic() + 15)
        sender_argv = eval(T.sender, {"str": str, "SG": "127.0.0.1"},
                           {"cfg": {"sender_binary": req["binaries"]["sender"]}, "root": row_dir})
        _, ok = start("sender", sender_argv, "sender listening on", 15)
        if not ok:
            return results
        recv_argv = eval(T.launch["receiver"], g, {"self": fake})
        _, ok = start("receiver", recv_argv, "receiver listening on", 15, health)
        if not ok:
            return results
        anchor = dc_support.datetime.datetime.now(dc_support.datetime.timezone.utc)
        fault = (dc_support.fault_at(row["scenario"], row["seed"], anchor, S.fault_schedule(row))
                 if S.has_fault_window(row["scenario"]) else None)
        agents_ok = True
        for index, (agent_id, truth, extras) in enumerate(tuple(x) for x in req["s2"]["agents"]):
            loc = {"self": fake, "agent_id": agent_id, "index": index, "truth": truth, "extras": extras}
            argv = eval(T.agent, g, loc)
            if fault and agent_id in fault["affected_agents"]:
                argv = argv + eval(T.fault, g, dict(loc, fault=fault))
            _, ok = start("a%d" % index, argv, "agent " + agent_id + " listening on targeted=", 15)
            agents_ok &= ok
        if not agents_ok:
            return results
        coord = dc_single.Executor.coordinator_args(fake)
        events = row_dir / "events.jsonl"
        _, ok = start("coordinator", coord, "", 45, lambda: events.exists() and events.stat().st_size > 0)
        if ok:
            time.sleep(2)  # attack/slow Agents act on their first tasks
            for role, p, f, argv in procs:
                if role.startswith("a") and p.poll() is not None:
                    record(role + "-during-run", argv, "ARG", f"Agent exited during the run: exit {p.returncode}: {last_lines(row_dir / (role + '.log'))}")
        return results
    finally:
        for role, p, f, argv in reversed(procs):
            if p.poll() is None:
                p.kill()
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                pass
            f.close()


def rows_to_check(orch, C, S, locked, stale_dir, run_dir):
    plan = orch / "plan.csv"
    plan_sha = hashlib.sha256(plan.read_bytes()).hexdigest()
    seen, out = set(), []
    with plan.open(encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            if r["condition_id"] not in seen:
                seen.add(r["condition_id"])
                out.append((r["condition_id"], r["run_id"]))
    rows = []
    for cid, rid in sorted(out):
        row = C.validate_plan(str(plan), plan_sha, rid)
        rows.append((cid, row, None))
    for p in C.pilot_list():
        rate = p["het_rate"] or None
        row = S.pilot_row(p["pilot_class"], p["repetition"], p["pilot_index"], rate)
        rows.append((f"pilot{p['pilot_index']}-{p['pilot_class']}", row, rate))
    return rows


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--orch", required=True)
    a.add_argument("--out", required=True)
    a.add_argument("--go-repo")
    a.add_argument("--commit", default="48e12c3")
    a.add_argument("--bin-dir")
    a.add_argument("--frozen-source")
    a.add_argument("--rows", default="")
    a.add_argument("--keep", action="store_true")
    args = a.parse_args()
    orch, out = Path(args.orch).resolve(), Path(args.out).resolve()
    out.mkdir(parents=True)
    if args.bin_dir:
        bins, src = Path(args.bin_dir).resolve(), Path(args.frozen_source).resolve()
    else:
        bins, src = build(Path(args.go_repo), args.commit, out / "build")
    dc_single, dc_support, C, S = load_orchestration(orch)
    T = Templates(orch)
    locked = S.load_locked(orch)
    work = out / "rows"
    work.mkdir()
    src_file = out / "source-8mib.bin"
    src_file.write_bytes(hashlib.shake_256(b"s2 argv check source").digest(8 << 20))
    stale_dir = out / "stale"
    stale_dir.mkdir()
    (stale_dir / "source.bin").write_bytes(hashlib.shake_256(b"s2 argv check stale").digest(8 << 20))
    ctx = (dc_single, dc_support, C, S, T, bins, src, src_file, stale_dir)
    wanted = {x for x in args.rows.split(",") if x}
    results = []
    started = time.time()
    for label, row, rate in rows_to_check(orch, C, S, locked, stale_dir, work):
        if wanted and label not in wanted and label.split("-")[0] not in wanted:
            continue
        try:
            S.phase_allowed(row)
            S.het_allowed(row, locked)
        except Exception as e:
            results.append({"row": label, "role": "-", "status": "REFUSED", "message": "orchestration refuses this row: " + str(e), "argv": []})
            print(f"{label:<28} REFUSED  {e}", flush=True)
            continue
        try:
            # As the launcher (dc_single.py: stale_dir only for STC/STB, else None).
            specs = S.agents(row, work / label, stale_dir if row["scenario"] in (C.STC, C.STB) else None, locked,
                             int(rate) if rate else None)
            res = run_row(label, row, specs, ctx, work / label)
        except Exception as e:
            res = [{"row": label, "role": "launcher", "status": "LAUNCHER",
                    "message": f"orchestration raised while building the run: {type(e).__name__}: {e}", "argv": []}]
        results += res
        bad = [r for r in res if r["status"] != "PASS"]
        summary = "PASS" if not bad else "FAIL " + "; ".join(f"{r['role']} {r['status']} {r['message']}" for r in bad)
        print(f"{label:<28} {row['mode']:<28} roles {len(res):>2}  {summary[:300]}", flush=True)
        if not args.keep:
            shutil.rmtree(work / label, ignore_errors=True)
    (out / "results.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    with (out / "results.md").open("w", encoding="utf-8") as f:
        f.write("| row | role | status | message |\n|---|---|---|---|\n")
        for r in results:
            f.write(f"| {r['row']} | {r['role']} | {r['status']} | {r['message'].replace('|', '/')[:300]} |\n")
    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    failed_rows = sorted({r["row"] for r in results if r["status"] not in ("PASS", "REFUSED")})
    print(f"\nrole results: {counts}; rows checked: {len({r['row'] for r in results})}; "
          f"failing rows: {len(failed_rows)}; {time.time() - started:.0f} s")
    if failed_rows:
        print("failing rows: " + ", ".join(failed_rows))
    print("S2_ARGV_CHECK", "PASS" if not failed_rows else "FAIL")
    return 0 if not failed_rows else 1


if __name__ == "__main__":
    sys.exit(main())
