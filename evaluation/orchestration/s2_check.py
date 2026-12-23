"""Offline review checks for the S2 orchestration source delivery.

Runs on any OS with Python 3; executes nothing of the system under test and
touches no host. Usage: python3 s2_check.py   (prints CHECK lines; exit 1 on
the first failure)."""
import ast
import hashlib
import json
import sys
import tempfile
from pathlib import Path

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))

import s2_conditions as C  # noqa: E402
import s2_support as S  # noqa: E402


FAILED = []


def check(name, ok):
    """Review G9: record and continue; main() exits 1 after every check ran."""
    print(("CHECK ok   " if ok else "CHECK FAIL ") + name)
    if not ok:
        FAILED.append(name)


def raises(fn):
    try:
        fn()
    except Exception:
        return True
    return False


def function_source(text, name):
    tree = ast.parse(text)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name == name:
            return ast.get_source_segment(text, node)
    raise KeyError(name)


def launched_roles(dc_source):
    """Role names dc_single.py passes to self.launch(): {literal first argument:
    scenario constant name or None}, plus the count of non-literal launches (the
    Agents, "a" + str(index)). A launch inside
    `if self.req["row"]["scenario"] == s2_conditions.X:` maps to "X" (only rows
    of that scenario launch it); any other enclosing `if` is not modelled and is
    reported as "?": such a role is then counted for every row, and the check
    below that names the conditional roles fails so that the model is revisited."""
    literal, other = {}, 0

    def scenario_of(test):
        if (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq)
                and ast.unparse(test.left) == "self.req['row']['scenario']"
                and isinstance(test.comparators[0], ast.Attribute)
                and ast.unparse(test.comparators[0].value) == "s2_conditions"):
            return test.comparators[0].attr
        return "?"

    def visit(node, cond):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "launch"
                and isinstance(node.func.value, ast.Name) and node.func.value.id == "self" and node.args):
            nonlocal other
            if isinstance(node.args[0], ast.Constant):
                literal[node.args[0].value] = cond
            else:
                other += 1
        for field, value in ast.iter_fields(node):
            children = value if isinstance(value, list) else [value]
            for child in children:
                if isinstance(child, ast.AST):
                    inner = cond
                    if isinstance(node, ast.If) and field == "body":
                        inner = scenario_of(node.test) if cond is None else "?"
                    elif isinstance(node, ast.If) and field == "orelse":
                        inner = "?"
                    visit(child, inner)

    for top in ast.parse(dc_source).body:
        if isinstance(top, ast.ClassDef) and top.name == "Executor":
            visit(top, None)
    return literal, other


def bound_exec_roles(bound_source):
    """The role whitelist tuple in bound_exec.py (the `a.role in (...)` check)."""
    for node in ast.walk(ast.parse(bound_source)):
        if (isinstance(node, ast.Compare) and isinstance(node.left, ast.Attribute) and node.left.attr == "role"
                and isinstance(node.ops[0], ast.In) and isinstance(node.comparators[0], ast.Tuple)):
            return {e.value for e in node.comparators[0].elts}
    raise KeyError("bound_exec role whitelist")


def unit_name_checks(dc_source, bound_source, pilots):
    """Every unit name the orchestration builds must pass common.unit_show's
    namespace regex, and every DC role must be in the bound_exec whitelist.
    No systemd: unit_show is called with a fake runner that answers
    "not-found", so only its name check can fail (pilot finding 2026-11-07:
    the STB role "prepare_stale" failed this check)."""
    import datetime
    import uuid
    import common
    keys = ("Id", "LoadState", "ActiveState", "SubState", "Description", "InvocationID", "MainPID", "ExecMainPID",
            "ExecMainStartTimestampMonotonic", "ControlGroup", "ExecMainCode", "ExecMainStatus", "Result")
    fake = lambda root, argv, timeout: (0, "".join(k + "=not-found\n" for k in keys), "")

    def accepted(name):
        try:
            common.unit_show(None, name, 1, runner=fake)
            return True
        except common.EvidenceError:
            return False

    literal, other = launched_roles(dc_source)
    check("dc_single launches exactly one non-literal role (the Agents)", other == 1)
    check("only the STB stale-manifest prepare is launched conditionally (scenario == STB); every other literal role always",
          {r: c for r, c in literal.items() if c is not None} == {"preparestale": "STB"}
          or {r: c for r, c in literal.items() if c is not None} == {"prepare_stale": "STB"})
    check("the Agent role is built as \"a\" + str(index)", '"a" + str(index)' in dc_source)
    whitelist = bound_exec_roles(bound_source)
    # Unit-name constructions, as in the source (checked so a change there is noticed).
    check("DC unit names: <tag>-<role>.service, <tag>-executor.service, <tag>.slice, tag fl2dc + uuid4 hex",
          'unit = self.req["tag"] + "-" + role + ".service"' in dc_source and '"executor": tag + "-executor.service"' in dc_source
          and '"slice": tag + ".slice"' in dc_source and 'tag = "fl2dc" + uuid.uuid4().hex' in dc_source)
    sg_source = (BASE / "sg_batch.py").read_text(encoding="utf-8")
    fx_source = (BASE / "fixture64.py").read_text(encoding="utf-8")
    check("SG unit names: fl2sg + UTC time + 8 hex, -guard/-sender.service; fixture: fl2fixture + uuid4 hex",
          'tag = "fl2sg" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S") + uuid.uuid4().hex[:8]' in sg_source
          and '"guard_unit": tag + "-guard.service", "sender_unit": tag + "-sender.service"' in sg_source
          and 'unit = "fl2fixture" + uuid.uuid4().hex + ".service"' in fx_source)
    tag = "fl2dc" + uuid.uuid4().hex
    sg_tag = "fl2sg" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S") + uuid.uuid4().hex[:8]
    for name in (tag + "-executor.service", tag + ".slice", sg_tag + "-guard.service", sg_tag + "-sender.service",
                 "fl2fixture" + uuid.uuid4().hex + ".service"):
        check(f"unit name accepted by unit_show: {name.replace(tag, '<dc-tag>').replace(sg_tag, '<sg-tag>')}", accepted(name))
    for role in sorted(set(literal)):
        check(f"DC role {role!r}: unit name accepted by unit_show", accepted(tag + "-" + role + ".service"))
        check(f"DC role {role!r}: in the bound_exec whitelist", role in whitelist)
    # Every S2 condition and every registered pilot: its Agents a0..a(n-1) and the literal roles.
    stale = Path("/stale")
    locked = {"het_rate_limit_bytes_per_second": 393216}
    rows = [(c["condition_id"], c) for c in C.CONDITIONS]
    rows += [(f"pilot {p['pilot_index']} {p['pilot_class']}", S.pilot_row(p["pilot_class"], p["repetition"], p["pilot_index"], p["het_rate"] or None))
             for p in pilots]
    bad = []
    for label, row in rows:
        roles = {r for r, c in literal.items() if c in (None, "?") or row["scenario"] == getattr(C, c)}
        roles |= {"a" + str(i) for i in range(len(S.agents(row, Path("/run"), stale, locked)))}
        for role in roles:
            if not accepted(tag + "-" + role + ".service") or role not in whitelist:
                bad.append(f"{label}:{role}")
    check(f"all {len(rows)} conditions and pilots (incl. STB, STC, G07's 8 Agents): every unit name and role passes",
          not bad)
    if bad:
        print("    failing (condition or pilot : role): " + ", ".join(sorted(set(bad))))
    check("G07 launches 8 Agents a0..a7, all whitelisted",
          len(S.agents(C.condition("G07"), Path("/run"), stale, locked)) == 8 and {f"a{i}" for i in range(8)} <= whitelist)


def coordinator_argv_checks(pilots):
    """Pilot finding 2026-11-07 (het-static K05: "round-robin modes require
    -round-robin-agents" in the prepare). The real Executor.coordinator_args for
    every condition and pilot: the prepare and the run share the same base
    arguments; round-robin modes carry the same -round-robin-agents (the Agents in
    launch order) in both; no other mode carries it. The binaries themselves are
    exercised by s2_argv_check.py (workstation, real binaries)."""
    import types
    if "fcntl" not in sys.modules:
        try:
            import fcntl  # noqa: F401
        except ImportError:
            sys.modules["fcntl"] = types.ModuleType("fcntl")  # off Linux only; coordinator_args does not use it
    import dc_single
    locked = {"het_rate_limit_bytes_per_second": 1048576}
    rows = [(c["condition_id"], c) for c in C.CONDITIONS]
    rows += [(f"pilot {p['pilot_index']} {p['pilot_class']}", S.pilot_row(p["pilot_class"], p["repetition"], p["pilot_index"], p["het_rate"] or None))
             for p in pilots]
    # The launcher passes the stale fixture directory only to STC/STB (else None).
    launcher = function_source((BASE / "dc_single.py").read_text(encoding="utf-8"), "launcher")
    check("launcher sets stale_dir only for STC/STB and passes None otherwise",
          'if row["scenario"] in (s2_conditions.STC, s2_conditions.STB):' in launcher
          and 'Path(stale_dir) if stale_dir else None' in launcher)
    bad, rr, raised = [], [], []
    for label, row in rows:
        try:
            specs = S.agents(row, Path("/run"), Path("/stale") if row["scenario"] in (C.STC, C.STB) else None, locked)
        except Exception as e:
            raised.append(f"{label} ({type(e).__name__})")
            continue
        fake = types.SimpleNamespace(root=Path("/run"), req={
            "row": row, "s2": {"agents": [list(x) for x in specs]}, "binaries": {"coordinator": "/bin/coordinator"},
            "config_absolute": "/cfg.json" if row["scheduler_config"] else ""})
        prep = dc_single.Executor.coordinator_args(fake, True)
        run = dc_single.Executor.coordinator_args(fake)
        base = prep[:prep.index("-prepare-only")]
        order = ",".join(a for a, _, _ in specs)
        if row["mode"] in S.ROUND_ROBIN_MODES:
            rr.append(label)
            ok = (base[-2:] == ["-round-robin-agents", order] and run[run.index("-round-robin-agents") + 1] == order
                  and run[:len(base) - 2] == base[:-2] and run.count("-round-robin-agents") == 1)
        else:
            ok = "-round-robin-agents" not in prep and "-round-robin-agents" not in run and run[:len(base)] == base
        ok &= prep[-3:] == ["-prepare-only", "-manifest-out", str(Path("/run") / "manifest.json")] and prep[prep.index("-mode") + 1] == row["mode"]
        if not ok:
            bad.append(label)
    check(f"Agent specs build for all {len(rows)} conditions and pilots with stale_dir as the launcher passes it", not raised)
    if raised:
        print("    raising: " + ", ".join(raised))
    check(f"Coordinator prepare and run argv for all {len(rows)} conditions and pilots: same base; the {len(rr)} round-robin "
          "rows carry -round-robin-agents (launch order) in both, no other row does", not bad and not raised and len(rr) > 0)
    if bad:
        print("    failing: " + ", ".join(bad))
    check("s2_argv_check.py (real-binary argv check) is present", (BASE / "s2_argv_check.py").is_file())


def port_ready_checks():
    """Review 2026-11-09 (rows 198, 332, 379: "foreign/nonloopback listener" while
    ss listed the fresh 4222 listener without users:(...)). The real
    Executor.port_ready with ss, the unit identity check and /proc readlink
    replaced (no systemd): only a single loopback line without users:(...) means
    "not ready yet"; everything else keeps the original decision."""
    import types
    import common
    if "fcntl" not in sys.modules:
        try:
            import fcntl  # noqa: F401
        except ImportError:
            sys.modules["fcntl"] = types.ModuleType("fcntl")
    import dc_single
    fake = types.SimpleNamespace(registry={"nats": {"pid": 4242}, "receiver": {"pid": 4242}}, root=Path("/run"), timeout=1,
                                 req={"nats_binary": "/opt/s2/nats-server", "binaries": {"receiver": "/opt/s2/receiver"}})
    saved = (dc_single.assert_identity, dc_single.command, dc_single.os.readlink)

    def outcome(out, role="nats", port=4222):
        exe = fake.req["nats_binary"] if role == "nats" else fake.req["binaries"]["receiver"]
        dc_single.assert_identity = lambda *a, **k: None
        dc_single.command = lambda root, argv, timeout, check=True: (0, out, "")
        dc_single.os.readlink = lambda p: str(Path(exe).resolve())
        try:
            return dc_single.Executor.port_ready(fake, role, port)
        except common.EvidenceError as e:
            return "refused: " + str(e)
        finally:
            dc_single.assert_identity, dc_single.command, dc_single.os.readlink = saved

    ok_line = 'LISTEN 0 4096 127.0.0.1:4222 0.0.0.0:* users:(("nats-server",pid=4242,fd=5))\n'
    cases = [
        ("one loopback line, users with the saved pid -> ready", ok_line, "nats", 4222, True),
        ("one loopback line without users:(...) -> not ready yet, poll again", "LISTEN 0 4096 127.0.0.1:4222 0.0.0.0:*\n", "nats", 4222, False),
        ("Receiver 9001 without users:(...) -> not ready yet", "LISTEN 0 4096 127.0.0.1:9001 0.0.0.0:*\n", "receiver", 9001, False),
        ("users with another pid -> refused", ok_line.replace("pid=4242", "pid=999"), "nats", 4222, "refused"),
        ("non-loopback address with the saved pid -> refused", ok_line.replace("127.0.0.1:4222", "0.0.0.0:4222"), "nats", 4222, "refused"),
        ("non-loopback address without users:(...) -> refused, not polled", "LISTEN 0 4096 0.0.0.0:4222 0.0.0.0:*\n", "nats", 4222, "refused"),
        ("two lines (one of them without users) -> refused", ok_line + "LISTEN 0 4096 127.0.0.1:4222 0.0.0.0:*\n", "nats", 4222, "refused"),
        ("another port 42220 without users -> refused", "LISTEN 0 4096 127.0.0.1:42220 0.0.0.0:*\n", "nats", 4222, "refused"),
        ("no listener yet -> not ready", "", "nats", 4222, False),
    ]
    for name, out, role, port, want in cases:
        got = outcome(out, role, port)
        check("port_ready: " + name, got == want if want != "refused" else str(got).startswith("refused: foreign/nonloopback listener"))
    gate = function_source((BASE / "dc_single.py").read_text(encoding="utf-8"), "gate")
    check("startup gates stay bounded: gate() still raises 'startup timeout' after its deadline",
          'need(time.monotonic() < deadline, "startup timeout: " + name)' in gate)
    # Review 2026-11-09 (s2f-d2): the sealed-unverifiable mapping of sg_reconcile is opt-in and guarded
    # (behaviour: lock-kit tests/test_reconcile_unverifiable.py, old vs new reconcile on synthetic batches).
    rec = (BASE / "sg_reconcile.py").read_text(encoding="utf-8")
    check("sg_reconcile: unverifiable mapping only with --sealed-unverifiable-approval, only for PENDING batches with verified "
          "sealed receipts; selection cleared, superseded map archived, mapped batch not overwritten by a plain reconcile",
          'r.add_argument("--sealed-unverifiable-approval"' in rec
          and 'need(pending, "the SG batch verifies; the unverifiable mapping applies only to PENDING_SG_BATCH_VERIFICATION")' in rec
          and "unverifiable = sealed_receipts(args, [r for _, r in matched])" in rec
          and 'selected and (selected["affected"] or selected.get("unverifiable"))' in rec
          and "archive_bytes(target, archived)" in rec
          and '"batch already mapped " + UNVERIFIABLE' in rec)


class FakeNetemHost:
    """Offline stand-in for the DC commands s2_netem runs (no host touched).
    Models what matters for ownership: the ingress qdisc and its one filter,
    ifbs2 and its netem qdisc, GRO and rx-gro-hw (on and switchable by default,
    as on DC's virtio_net), rx-gro-list and LRO, loaded modules (ifb auto-load
    with the default numifbs=2 creates ifb0/ifb1), the watchdog timer and
    counters."""

    def __init__(self, sg, dc):
        self.sg, self.dc = sg, dc
        self.ingress = self.filter = self.ifb = self.netem = self.timer = False
        self.gro, self.ethtool_ok = "on", True
        self.gro_hw, self.gro_hw_fixed, self.gro_hw_listed = "on", False, True
        self.gro_list, self.lro = "off", "off"
        self.gro_hw_stuck = False       # ethtool -K exits 0 but rx-gro-hw does not change
        self.gro_hw_needs_gro = False   # kernels that drop rx-gro-hw while GRO is off
        self.modules, self.ifb_auto = {"ext4"}, []
        self.foreign_filter = False
        self.route_extra = ""
        self.mirred = (70000000, 50000)
        self.netem_sent = (70000000, 50000)
        self.fail = set()
        self.log = []

    def run(self, argv, check):
        import s2_netem
        argv = [str(a) for a in argv]
        self.log.append(argv)
        code, out = self._run(argv)
        if code and check:
            raise s2_netem.NetemError("command failed: " + " ".join(argv))
        return code, out, "" if code == 0 else "error"

    def _run(self, a):
        if tuple(a) in self.fail:
            return 2, ""
        sg, dc = self.sg, self.dc

        def stats(b_p):
            return "Sent %d bytes %d pkt (dropped 0, overlimits 0 requeues 0)\n" % b_p
        if a == ["ip", "-4", "-j", "route", "get", sg]:
            return 0, json.dumps([{"dst": sg, "dev": "eth0", "prefsrc": dc, "flags": []}])
        if a == ["ip", "-4", "route", "show", sg]:
            return 0, self.route_extra
        if a == ["ip", "-4", "route", "get", sg]:
            return 0, sg + " via gw dev eth0 src " + dc + " uid 0 \n    cache mtu lock 1400 advmss 1360 " + self.route_extra + "\n"
        if a[:4] == ["tc", "qdisc", "show", "dev"] or a[:4] == ["tc", "-s", "qdisc", "show"]:
            s, dev = a[1] == "-s", a[-1]
            if dev == "eth0":
                out = "qdisc fq_codel 0: root refcnt 2 limit 10240p\n" + (stats((1, 1)) if s else "")
                if self.ingress:
                    out += "qdisc ingress ffff: parent ffff:fff1 ----------------\n" + (stats((0, 0)) if s else "")
                return 0, out
            if dev == "ifbs2":
                if not self.ifb:
                    return 1, ""
                if not self.netem:
                    return 0, "qdisc noqueue 0: root refcnt 2\n"
                return 0, "qdisc netem 1: root refcnt 2 limit 1000 delay 50ms  5ms\n" + (stats(self.netem_sent) if s else "")
        if (a[:2] == ["tc", "filter"] or a[:3] == ["tc", "-s", "filter"]) and "show" in a:
            s = a[1] == "-s"
            if not self.ingress:
                return 1, ""
            out = ""
            if self.filter:
                out += ("filter parent ffff: protocol ip pref 10 u32 chain 0 fh 800::800 order 2048 key ht 800 bkt 0 terminal flowid not_in_hw "
                        + ("(rule hit 9 success 9)" if s else "") + "\n  match 00000000/ffffffff at 12\n  match 23280000/ffff0000 at 20\n"
                        "\taction order 1: mirred (Egress Redirect to device ifbs2) stolen\n\tindex 1 ref 1 bind 1"
                        + (" installed 12 sec used 0 sec\n\tAction statistics:\n\t" + stats(self.mirred) if s else "\n"))
            if self.foreign_filter:
                out += "filter parent ffff: protocol ip pref 20 u32 chain 0 fh 801::800 foreign\n"
            return 0, out
        if a[:3] == ["tc", "filter", "add"]:
            if not self.ingress:
                return 2, ""
            self.filter = True
            return 0, ""
        if a[:3] == ["tc", "qdisc", "add"]:
            if a[4] == "eth0" and not self.ingress:
                self.ingress = True
                return 0, ""
            if a[4] == "ifbs2" and self.ifb:
                self.netem = True
                return 0, ""
            return 2, ""
        if a[:3] == ["tc", "qdisc", "del"]:
            if a[4] == "eth0" and self.ingress:
                self.ingress = self.filter = self.foreign_filter = False
                return 0, ""
            return 2, ""
        if a == ["ip", "link", "add", "ifbs2", "type", "ifb"]:
            if self.ifb:
                return 2, ""
            if "ifb" not in self.modules:  # kernel auto-load with the default numifbs=2
                self.modules.add("ifb")
                self.ifb_auto = ["ifb0", "ifb1"]
            self.ifb = True
            return 0, ""
        if a == ["ip", "link", "set", "dev", "ifbs2", "up"]:
            return (0, "") if self.ifb else (1, "")
        if a == ["ip", "link", "del", "ifbs2"]:
            if not self.ifb:
                return 1, ""
            self.ifb = self.netem = False
            return 0, ""
        if a == ["ip", "-j", "link", "show", "type", "ifb"]:
            return 0, json.dumps([{"ifname": n} for n in self.ifb_auto + (["ifbs2"] if self.ifb else [])])
        if a[:1] == ["modprobe"]:
            if a[1] == "ifb" and "ifb" not in self.modules and "numifbs=0" not in a:
                self.ifb_auto = ["ifb0", "ifb1"]
            self.modules.add(a[1])
            return 0, ""
        if a == ["lsmod"]:
            return 0, "Module                  Size  Used by\n" + "".join(m + " 16384 0\n" for m in sorted(self.modules))
        if a == ["ethtool", "-k", "eth0"]:
            if not self.ethtool_ok:
                return 1, ""
            return 0, ("Features for eth0:\ngeneric-receive-offload: " + self.gro
                       + "\nlarge-receive-offload: " + self.lro + " [fixed]\n"
                       + ("rx-gro-hw: " + self.gro_hw + (" [fixed]" if self.gro_hw_fixed else "") + "\n" if self.gro_hw_listed else "")
                       + "rx-gro-list: " + self.gro_list + "\n")
        if a[:3] == ["ethtool", "-K", "eth0"] and len(a) > 3 and len(a) % 2 == 1:
            pairs = list(zip(a[3::2], a[4::2]))
            if any(k not in ("gro", "rx-gro-hw") or v not in ("on", "off") for k, v in pairs):
                return 99, ""
            if any(k == "rx-gro-hw" for k, _ in pairs) and self.gro_hw_fixed:
                return 1, ""  # "Could not change any device features"
            for k, v in pairs:
                if k == "gro":
                    self.gro = v
                    if v == "off" and self.gro_hw_needs_gro:
                        self.gro_hw = "off"
                elif not self.gro_hw_stuck and not (v == "on" and self.gro_hw_needs_gro and self.gro == "off"):
                    self.gro_hw = v
            return 0, ""
        if a == ["nstat", "-asz"]:
            n = len(self.log)
            return 0, "#kernel\nTcpRetransSegs %d 0.0\nTcpExtTCPSACKReorder %d 0.0\n" % (n, n // 2)
        if a[:3] == ["systemctl", "show", "--property=LoadState"]:
            return 0, "LoadState=" + ("loaded" if self.timer else "not-found") + "\n"
        if a[:1] == ["systemd-run"]:
            self.timer = True
            return 0, ""
        if a[:2] == ["systemctl", "stop"]:
            self.timer = False
            return 0, ""
        return 99, ""


def supplement_checks():
    """S2 supplement (lock record 13.21): netem X32-X34 as their own kinds,
    attempt root and appendix; the formal path unchanged; the netem lifecycle
    on a fake host (no command reaches a real host)."""
    import re
    import s2_netem as N
    import s2_supplement as U
    dc_src = (BASE / "dc_single.py").read_text(encoding="utf-8")
    sgr = (BASE / "sg_reconcile.py").read_text(encoding="utf-8")
    sg = ".".join(["198", "51", "100", "7"])   # documentation addresses, built at run time
    dc = ".".join(["203", "0", "113", "9"])
    plan = C.plan_rows()
    check("supplement kinds are s2-supplement and s2-supplement-pilot, separate from the formal kinds",
          U.KINDS == ("s2-supplement", "s2-supplement-pilot") and not set(U.KINDS) & set(S.S2_KINDS))
    for cid in ("X32", "X33", "X34"):
        row = next(r for r in plan if r["condition_id"] == cid)
        check(f"{cid}: supplement plan row allowed, formal kinds still refuse it",
              U.allowed(row, "s2-supplement") is None and raises(lambda row=row: S.phase_allowed(row))
              and raises(lambda row=row: U.allowed(row, "s2-supplement-pilot")))
    for p in [p for p in C.pilot_list() if p["pilot_class"].startswith("netem-")]:
        row = S.pilot_row(p["pilot_class"], p["repetition"], p["pilot_index"])
        check(f"netem pilot {p['pilot_index']} allowed only as s2-supplement-pilot",
              U.allowed(row, "s2-supplement-pilot") is None and raises(lambda row=row: U.allowed(row, "s2-supplement")))
    for cid in ("T01", "T02"):
        row = next(r for r in plan if r["condition_id"] == cid)
        check(f"{cid} (CP1 topology) still refused as a supplement", raises(lambda row=row: U.allowed(row, "s2-supplement")))
    other = [p for p in C.pilot_list() if not p["pilot_class"].startswith("netem-")][0]
    check("a non-netem pilot is refused as a supplement pilot",
          raises(lambda: U.allowed(S.pilot_row(other["pilot_class"], other["repetition"], other["pilot_index"],
                                               other["het_rate"] or None), "s2-supplement-pilot")))
    check("plan rows 401-415 are the 15 netem rows (phase 5-netem), seeds 26110000 + rep*1000",
          [r["phase"] for r in plan[400:415]] == ["5-netem"] * 15
          and all(int(r["seed"]) == 26110000 + int(r["repetition"]) * 1000 for r in plan[400:415]))
    check("netem pilots are indices 42-50 with seeds 26100420-26100500",
          [(p["pilot_index"], p["seed"]) for p in C.pilot_list() if p["pilot_class"].startswith("netem-")]
          == [(i, 26100000 + 10 * i) for i in range(42, 51)])
    check("supplement kinds only under attempts-supplement; formal kinds never there",
          U.check_attempt_parent("/x/attempts-supplement", "s2-supplement") is None
          and raises(lambda: U.check_attempt_parent("/x/attempts", "s2-supplement-pilot"))
          and raises(lambda: U.check_attempt_parent("/x/attempts-supplement", "s2"))
          and U.check_attempt_parent("/x/attempts", "s2-pilot") is None)
    delivered = U.load_parameters(BASE)
    check("supplement appendix lists the three netem classes with s2_netem's profiles",
          delivered["status"] in ("TBD", "locked") and sorted(delivered["budgets_seconds"]) == U.IMPLEMENTED_BUDGET_CLASSES)
    row32 = C.condition("X32")
    tbd = dict(delivered, status="TBD", budgets_seconds={k: None for k in U.IMPLEMENTED_BUDGET_CLASSES})
    check("supplement plan rows refuse until the appendix is locked", raises(lambda: U.budget_seconds(tbd, {}, row32, "s2-supplement")))
    full = dict(delivered, status="locked", budgets_seconds={k: 120 for k in U.IMPLEMENTED_BUDGET_CLASSES},
                budget_proposal_sha256={k: "a" * 64 for k in U.IMPLEMENTED_BUDGET_CLASSES})
    check("locked supplement appendix accepted and read",
          U.check_parameters(full) is full and U.budget_seconds(full, {}, row32, "s2-supplement") == 120)
    check("locked supplement appendix with a missing proposal SHA refused",
          raises(lambda: U.check_parameters(dict(full, budget_proposal_sha256=dict(full["budget_proposal_sha256"], **{"netem-rate20": None})))))
    check("appendix with other netem parameters refused",
          raises(lambda: U.check_parameters(dict(full, netem_profiles=dict(N.PROFILES, **{"netem-loss05": ["loss", "1%"]})))))
    check("supplement pilot budget from s2_supplement_pilot_budgets_seconds only",
          U.budget_seconds(tbd, {"s2_supplement_pilot_budgets_seconds": {"netem-delay50": 600}}, row32, "s2-supplement-pilot", "netem-delay50") == 600
          and raises(lambda: U.budget_seconds(tbd, {"s2_pilot_budgets_seconds": {"netem-delay50": 600}}, row32, "s2-supplement-pilot", "netem-delay50")))
    # The pre-registered qdisc (section 4.4): DC ingress only, u32 src SG/32 sport 9000, ifb redirect.
    expected = {"netem-delay50": "delay 50ms 5ms", "netem-loss05": "loss random 0.5%", "netem-rate20": "rate 20mbit limit 1000"}
    for prof, params in expected.items():
        flat = [" ".join(x) for x in N.plan("eth0", sg, prof)["apply"]]
        check(f"{prof}: exact apply commands (ifbs2, ingress ffff:, one u32 src SG/32 sport 9000 redirect, netem {params})",
              flat == ["ip link add ifbs2 type ifb", "ip link set dev ifbs2 up", "tc qdisc add dev eth0 handle ffff: ingress",
                       "tc filter add dev eth0 parent ffff: protocol ip prio 10 u32 match ip src " + sg + "/32 match ip sport 9000 0xffff "
                       "action mirred egress redirect dev ifbs2",
                       "tc qdisc add dev ifbs2 root handle 1: netem " + params])
    cmds = N.plan("eth0", sg, "netem-delay50")
    check("no command adds a root/egress qdisc on the WAN device or touches routes",
          not any(x[:3] == ["tc", "qdisc", "add"] and x[4] == "eth0" and "root" in x for x in cmds["apply"])
          and not any(x[:2] == ["ip", "route"] for x in cmds["apply"] + cmds["clear"]))
    check("offload: one ethtool -K switches GRO and rx-gro-hw off; clear restores both to the recorded state",
          cmds["gro_off"] == [["ethtool", "-K", "eth0", "gro", "off", "rx-gro-hw", "off"]]
          and cmds["clear"][-1] == ["ethtool", "-K", "eth0", "gro", "<recorded state>", "rx-gro-hw", "<recorded state>"]
          and N.RECEIPT_SCHEMA == "s2-netem-receipt-v3" and N.MUST_BE_OFF == ("rx-gro-list", "large-receive-offload"))
    check("modules: modprobe ifb numifbs=0, then sch_netem, act_mirred, cls_u32 (explicit)",
          cmds["modprobe"] == [["modprobe", "ifb", "numifbs=0"], ["modprobe", "sch_netem"], ["modprobe", "act_mirred"], ["modprobe", "cls_u32"]])
    check("invalid device or SG refused", raises(lambda: N.plan("eth0;x", sg, "netem-delay50"))
          and raises(lambda: N.plan("eth0", "::1", "netem-delay50")) and raises(lambda: N.plan("ifbs2", sg, "netem-delay50")))
    check("netem watchdog unit name passes the delivery namespace",
          re.fullmatch(r"fl2[a-zA-Z0-9]+(?:-[a-zA-Z0-9]+)?\.(?:service|slice)", "fl2dc" + "0" * 32 + "-netemwd.service") is not None)
    check("normalize_tc drops counters and timers only",
          N.normalize_tc("x (rule hit 9 success 9) y installed 12 sec used 0 sec z") == N.normalize_tc("x (rule hit 1 success 1) y installed 1 sec used 5 sec z")
          and N.normalize_tc("delay 50ms") != N.normalize_tc("delay 60ms"))

    def lifecycle(tmp, host, file_bytes=64 << 20):
        written = {}

        def write(path, data, replace):
            path = Path(path)
            if path.exists() and not replace:
                raise FileExistsError(str(path))
            path.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
            written[path.name] = data
        ticks = []
        n = N.Netem(tmp, "netem-loss05", sg, dc, file_bytes, "fl2dc" + "0" * 32, 900, BASE, host.run, write,
                    connect=lambda: {"median_ms": 1.0, "samples_ms": [1.0], "failed": 0, "attempts": 1}, tick=lambda: ticks.append(1))
        return n, written, ticks

    def no_write(*a):
        raise AssertionError("rewrite")

    with tempfile.TemporaryDirectory() as tmp:
        host = FakeNetemHost(sg, dc)
        n, written, ticks = lifecycle(tmp, host)
        n.apply()
        check("apply: ingress + one filter + ifbs2/netem, GRO and rx-gro-hw off, watchdog started, no ifb0/ifb1",
              host.ingress and host.filter and host.ifb and host.netem and host.gro == "off" and host.gro_hw == "off"
              and host.timer and host.ifb_auto == [])
        order = [" ".join(a) for a in host.log]
        check("order: watchdog before modprobe; modprobe ifb numifbs=0 before ip link add; GRO + rx-gro-hw off before tc",
              order.index("modprobe ifb numifbs=0") < order.index("ip link add ifbs2 type ifb")
              and order.index("ethtool -K eth0 gro off rx-gro-hw off") < order.index("tc qdisc add dev eth0 handle ffff: ingress")
              and next(i for i, x in enumerate(order) if x.startswith("systemd-run")) < order.index("modprobe ifb numifbs=0"))
        wd = next(a for a in host.log if a[0] == "systemd-run")
        check("watchdog: transient timer running python3 -I -B s2_netem.py clear --receipt <receipt>",
              "--on-active=900" in wd and wd[-6:] == ["-I", "-B", str(BASE / "s2_netem.py"), "clear", "--receipt", str(n.receipt)])
        receipt = json.loads(n.receipt.read_text(encoding="utf-8"))
        before = written["netem-before.json"]
        check("receipt (v3) records GRO and rx-gro-hw before, the commands, the route and lsmod; status applied",
              receipt["status"] == "applied" and receipt["schema"] == "s2-netem-receipt-v3"
              and receipt["offload_switched_before"] == {"generic-receive-offload": "on", "rx-gro-hw": "on"}
              and (receipt["gro_before"], receipt["rx_gro_hw_before"]) == ("on", "on") and "modprobe" in receipt["commands"]
              and receipt["route_before"]["get"] and "ext4" in receipt["lsmod_before"] and "jitter" in receipt)
        check("evidence before: offload (GRO, rx-gro-hw, rx-gro-list, LRO), nstat, ifb devices, lsmod, connect time",
              before["offload"]["generic-receive-offload"] == "on" and before["offload"]["large-receive-offload"] == "off"
              and before["offload"]["rx-gro-hw"] == "on" and before["offload"]["rx-gro-list"] == "off"
              and "TcpRetransSegs" in before["nstat"] and before["ifb_devices"] == [] and before["connect_to_sg"]["median_ms"] == 1.0)
        check("the guard observation runs between apply steps", len(ticks) >= 3)
        summary = n.finish()
        check("finish: valid run, everything removed, GRO and rx-gro-hw restored on, watchdog stopped, modules kept",
              summary["effective"] and not (host.ingress or host.filter or host.ifb or host.netem or host.timer)
              and host.gro == "on" and host.gro_hw == "on" and {"ifb", "sch_netem", "act_mirred", "cls_u32"} <= host.modules
              and summary["validity_checks"]["rx_gro_hw_off_during_run"] is True)
        check("summary: mirred/netem counters, mean packet length, nstat delta, lsmod added, GRO before/end/after, jitter",
              summary["mirred"]["bytes"] == 70000000 and abs(summary["mean_packet_bytes"] - 1400) < 1e-9
              and "TcpRetransSegs" in summary["nstat_delta_host"] and summary["lsmod_added"] == ["act_mirred", "cls_u32", "ifb", "sch_netem"]
              and (summary["gro_before"], summary["gro_end_of_run"], summary["gro_after_clear"]) == ("on", "off", "on")
              and (summary["rx_gro_hw_before"], summary["rx_gro_hw_end_of_run"], summary["rx_gro_hw_after_clear"]) == ("on", "off", "on")
              and summary["offload_end_of_run"]["rx-gro-list"] == "off" and "uniform" in summary["jitter"])
        check("clear is idempotent (second call returns the recorded result)",
              N.clear(n.receipt, host.run, no_write) == written["netem-cleared.json"])
    for label, setup, failed in (
            ("GRO-merged packets (mean > 1500)", lambda h: setattr(h, "netem_sent", (70000000, 20000)), "mean_packet_le_1500"),
            ("mirred bytes below the file size", lambda h: setattr(h, "mirred", (1000, 10)), "mirred_effective"),
            ("route changed during the run", lambda h: setattr(h, "route_extra", "proto static"), "route_unchanged"),
            ("GRO switched back on during the run", lambda h: setattr(h, "gro", "on"), "gro_off_during_run"),
            ("rx-gro-hw switched back on during the run", lambda h: setattr(h, "gro_hw", "on"), "rx_gro_hw_off_during_run")):
        with tempfile.TemporaryDirectory() as tmp:
            host = FakeNetemHost(sg, dc)
            n, written, _ = lifecycle(tmp, host)
            n.apply()
            setup(host)
            try:
                n.finish()
                outcome = None
            except N.NetemInvalid as e:
                outcome = str(e)
            check(f"validity: {label} -> NetemInvalid ({failed}); configuration still cleared, GRO and rx-gro-hw restored",
                  outcome is not None and failed in outcome and not (host.ingress or host.ifb or host.timer)
                  and host.gro == "on" and host.gro_hw == "on")
    with tempfile.TemporaryDirectory() as tmp:
        host = FakeNetemHost(sg, dc)
        host.ingress = True
        n, written, _ = lifecycle(tmp, host)
        check("an existing ingress qdisc is refused before any change (no receipt, GRO untouched)",
              raises(n.apply) and not n.receipt.exists() and host.gro == "on" and not host.ifb)
    with tempfile.TemporaryDirectory() as tmp:
        host = FakeNetemHost(sg, dc)
        host.ifb = True
        n, written, _ = lifecycle(tmp, host)
        check("an existing ifbs2 is refused before any change", raises(n.apply) and not n.receipt.exists() and not host.ingress)
    with tempfile.TemporaryDirectory() as tmp:
        host = FakeNetemHost(sg, dc)
        host.ethtool_ok = False
        n, written, _ = lifecycle(tmp, host)
        check("ethtool unavailable: refused before any change", raises(n.apply) and not n.receipt.exists() and not host.ingress)
    with tempfile.TemporaryDirectory() as tmp:
        host = FakeNetemHost(sg, dc)
        host.fail.add(tuple(N.plan("eth0", sg, "netem-loss05")["apply"][3]))  # the filter add fails
        n, written, _ = lifecycle(tmp, host)
        check("partial apply failure is undone exactly (ingress, ifbs2 removed, GRO restored), recorded by executor_apply_failure",
              raises(n.apply) and not (host.ingress or host.ifb) and host.gro == "on"
              and json.loads((Path(tmp) / "netem-cleared.json").read_text(encoding="utf-8"))["by"] == "executor_apply_failure")
    with tempfile.TemporaryDirectory() as tmp:
        host = FakeNetemHost(sg, dc)
        n, written, _ = lifecycle(tmp, host)
        n.apply()
        host.foreign_filter = True
        check("clear refuses (nothing removed) when the live filters differ from the receipt",
              raises(lambda: N.clear(n.receipt, host.run, lambda p, d, r: None)) and host.ingress and host.ifb)
    with tempfile.TemporaryDirectory() as tmp:
        host = FakeNetemHost(sg, dc)
        host.gro, host.gro_hw = "off", "off"
        n, written, _ = lifecycle(tmp, host)
        n.apply()
        summary = n.finish()
        check("GRO and rx-gro-hw already off: not switched, stay off", summary["effective"] and host.gro == "off"
              and host.gro_hw == "off" and not any(a[:2] == ["ethtool", "-K"] for a in host.log))
    with tempfile.TemporaryDirectory() as tmp:
        host = FakeNetemHost(sg, dc)
        host.gro = "off"  # only rx-gro-hw on
        n, written, _ = lifecycle(tmp, host)
        n.apply()
        summary = n.finish()
        ks = [a for a in host.log if a[:2] == ["ethtool", "-K"]]
        check("only rx-gro-hw on: switched off alone, restored alone, GRO untouched",
              summary["effective"] and (host.gro, host.gro_hw) == ("off", "on")
              and ks == [["ethtool", "-K", "eth0", "rx-gro-hw", "off"], ["ethtool", "-K", "eth0", "rx-gro-hw", "on"]])
    with tempfile.TemporaryDirectory() as tmp:
        host = FakeNetemHost(sg, dc)
        host.gro_hw, host.gro_hw_fixed = "off", True
        n, written, _ = lifecycle(tmp, host)
        n.apply()
        summary = n.finish()
        check("rx-gro-hw off [fixed]: accepted, never switched; GRO switched and restored",
              summary["effective"] and host.gro == "on" and host.gro_hw == "off"
              and not any("rx-gro-hw" in a for a in host.log if a[:2] == ["ethtool", "-K"]))
    for label, setup in (
            ("rx-gro-hw on [fixed] (cannot be switched off)", lambda h: setattr(h, "gro_hw_fixed", True)),
            ("rx-gro-list on", lambda h: setattr(h, "gro_list", "on")),
            ("large-receive-offload on", lambda h: setattr(h, "lro", "on")),
            ("rx-gro-hw not reported by ethtool", lambda h: setattr(h, "gro_hw_listed", False))):
        with tempfile.TemporaryDirectory() as tmp:
            host = FakeNetemHost(sg, dc)
            setup(host)
            n, written, _ = lifecycle(tmp, host)
            check(f"{label}: refused before any change (no receipt, no watchdog, nothing switched)",
                  raises(n.apply) and not n.receipt.exists() and not (host.ingress or host.ifb or host.timer)
                  and host.gro == "on" and not any(a[:2] == ["ethtool", "-K"] or a[0] == "modprobe" for a in host.log))
    with tempfile.TemporaryDirectory() as tmp:
        host = FakeNetemHost(sg, dc)
        host.fail.add(("ethtool", "-K", "eth0", "gro", "off", "rx-gro-hw", "off"))
        n, written, _ = lifecycle(tmp, host)
        check("ethtool -K gro off rx-gro-hw off fails: undone exactly (nothing applied, both on, cleared by executor_apply_failure)",
              raises(n.apply) and not (host.ingress or host.ifb) and (host.gro, host.gro_hw) == ("on", "on")
              and json.loads((Path(tmp) / "netem-cleared.json").read_text(encoding="utf-8"))["by"] == "executor_apply_failure")
    with tempfile.TemporaryDirectory() as tmp:
        host = FakeNetemHost(sg, dc)
        host.gro_hw_stuck = True
        n, written, _ = lifecycle(tmp, host)
        try:
            n.apply()
            err = ""
        except N.NetemError as e:
            err = str(e)
        check("rx-gro-hw still on after ethtool -K (exit 0): apply failure, undone (GRO restored, no tc change)",
              "rx-gro-hw" in err and not (host.ingress or host.ifb) and host.gro == "on"
              and not any(a[:3] == ["tc", "qdisc", "add"] for a in host.log)
              and json.loads((Path(tmp) / "netem-cleared.json").read_text(encoding="utf-8"))["by"] == "executor_apply_failure")
    with tempfile.TemporaryDirectory() as tmp:
        host = FakeNetemHost(sg, dc)
        n, written, _ = lifecycle(tmp, host)
        n.apply()
        host.fail.add(("ethtool", "-K", "eth0", "gro", "on", "rx-gro-hw", "on"))
        try:
            n.finish()
            kind = None
        except N.NetemInvalid:
            kind = "invalid"
        except N.NetemError:
            kind = "clear"
        check("restore failure (ethtool -K fails) is a clear failure, not validity: watchdog stays armed, no cleared record",
              kind == "clear" and host.timer and not (Path(tmp) / "netem-cleared.json").exists()
              and not (host.ingress or host.ifb) and (host.gro, host.gro_hw) == ("off", "off"))
        host.fail.clear()
        result = N.clear(n.receipt, host.run, lambda p, d, r: None, by="operator_or_watchdog")
        check("a later watchdog/operator clear completes the restore from the receipt",
              (host.gro, host.gro_hw) == ("on", "on") and (result["gro_after"], result["rx_gro_hw_after"]) == ("on", "on"))
    with tempfile.TemporaryDirectory() as tmp:
        host = FakeNetemHost(sg, dc)
        n, written, _ = lifecycle(tmp, host)
        n.apply()
        host.gro_hw_stuck = True
        check("restore silently ineffective (rx-gro-hw stays off): clear failure, watchdog armed",
              raises(n.finish) and host.timer and host.gro_hw == "off" and not (Path(tmp) / "netem-cleared.json").exists())
    with tempfile.TemporaryDirectory() as tmp:
        host = FakeNetemHost(sg, dc)
        host.gro_hw_needs_gro = True
        n, written, _ = lifecycle(tmp, host)
        n.apply()
        summary = n.finish()
        check("kernel coupling rx-gro-hw to GRO: one ethtool -K restores both exactly",
              summary["effective"] and (host.gro, host.gro_hw) == ("on", "on"))
    with tempfile.TemporaryDirectory() as tmp:
        host = FakeNetemHost(sg, dc)
        n, written, _ = lifecycle(tmp, host)
        n.apply()
        old = json.loads(n.receipt.read_text(encoding="utf-8"))
        old["schema"] = "s2-netem-receipt-v2"
        del old["offload_switched_before"]
        n.receipt.write_text(json.dumps(old), encoding="utf-8")
        check("a v2 receipt (no rx-gro-hw record) is refused by clear (nothing removed)",
              raises(lambda: N.clear(n.receipt, host.run, lambda p, d, r: None)) and host.ingress and host.ifb)
    with tempfile.TemporaryDirectory() as tmp:
        host = FakeNetemHost(sg, dc)
        n, written, _ = lifecycle(tmp, host)
        n.apply()
        result = N.clear(n.receipt, host.run, lambda p, d, r: None, by="operator_or_watchdog")
        check("watchdog/operator clear restores everything from the receipt alone (GRO and rx-gro-hw too)",
              result["by"] == "operator_or_watchdog" and not (host.ingress or host.ifb) and host.gro == "on"
              and host.gro_hw == "on" and result["rx_gro_hw_after"] == "on" and result["route_unchanged"])
    run_src = function_source(dc_src, "run")
    cleanup = function_source(dc_src, "cleanup")
    finalize = function_source(dc_src, "finalize")
    launcher = function_source(dc_src, "launcher")
    check("executor applies netem only for supplement kinds, after the fixture probe and before the first Agent",
          's2_supplement.is_supplement(self.req["kind"])' in run_src
          and run_src.index('"sg_http_fixture"') < run_src.index("self.netem.apply()") < run_src.index("anchor = datetime"))
    check("cleanup: netem finish after roles and slice stop; validity -> INCOMPLETE, clear failure -> teardown failure",
          cleanup.index("stop_slice(") < cleanup.index("netem.finish()") and 'errors.append("netem:"' in cleanup
          and cleanup.index("except s2_netem.NetemInvalid") < cleanup.index('errors.append("netem:"')
          and 'self.data["outcome"] = "INCOMPLETE"' in cleanup)
    check("finalizer clears a leftover netem receipt and stops the watchdog",
          's2_netem.clear(root / "netem-ownership.json"' in finalize and "-netemwd.timer" in finalize)
    check("launcher: supplement kinds use s2_supplement (appendix, budget, attempt root); formal kinds keep phase_allowed",
          "s2_supplement.check_attempt_parent(args.attempt_parent, args.kind)" in launcher and "s2_support.phase_allowed(row)" in launcher
          and "s2_supplement.allowed(row, args.kind)" in launcher and "s2_supplement.load_parameters(BASE)" in launcher)
    check("sg_reconcile: supplement budget proposal wired; formal proposal still requires kind s2-pilot",
          "s2-supplement-budget-proposal" in sgr and 'req["kind"] == "s2-pilot" and s2["pilot_class"] in classes' in sgr
          and 'req["kind"] in ("s2", "s2-supplement")' in sgr)
    # Review C (2026-11-10): per-role memory peak, supplement kinds only, evidence only.
    with tempfile.TemporaryDirectory() as tmp:
        cg = Path(tmp)
        for name, value in (("s.slice/a.service", "1000"), ("s.slice/b.service", "5000"), ("s.slice", "9000")):
            (cg / name).mkdir(parents=True, exist_ok=True)
            (cg / name / "memory.peak").write_text(value + "\n")
        m = U.MemoryPeaks(cgroup_root=tmp)
        registry = {"a0": {"cgroup": "/s.slice/a.service", "unit": "x-a0.service"},
                    "coordinator": {"cgroup": "/s.slice/b.service", "unit": "x-coordinator.service"}}
        m.sample_all(registry, {"cgroup": "/s.slice", "unit": "s.slice"})
        (cg / "s.slice/a.service/memory.peak").write_text("3000\n")
        m.sample_all(registry, {"cgroup": "/s.slice", "unit": "s.slice"})
        (cg / "s.slice/b.service/memory.peak").unlink()  # short-lived role exited: cgroup gone
        m.final("a0", "/s.slice/a.service", "x-a0.service", lambda u: "1")
        m.final("coordinator", "/s.slice/b.service", "x-coordinator.service", lambda u: "7000")
        m.final("prepare", "/s.slice/gone.service", "x-prepare.service", lambda u: "[not set]")
        m.final("bad", "/../etc", "x-bad.service", lambda u: (_ for _ in ()).throw(RuntimeError("no systemd")))
        r = m.result()["roles"]
        check("memory peak: max over guard samples and the read before stop (cgroup memory.peak)",
              r["a0"]["peak_bytes"] == 3000 and r["a0"]["samples"] == 2 and r["slice"]["peak_bytes"] == 9000)
        check("memory peak: exited role falls back to systemd MemoryPeak, keeping the larger value",
              r["coordinator"]["peak_bytes"] == 7000 and "systemd MemoryPeak (before stop)" in r["coordinator"]["sources"])
        check("memory peak: unreadable -> null with the reason recorded; never raises",
              r["prepare"]["peak_bytes"] is None and any("not set" in e for e in r["prepare"]["errors"])
              and r["bad"]["peak_bytes"] is None and r["bad"]["errors"])
    observe_src = function_source(dc_src, "observe")
    check("memory sampling: one gated line in observe(), sampler created only for supplement kinds",
          observe_src.count("self.memory.sample_all(self.registry, self.slice)") == 1
          and 'if getattr(self, "memory", None) is not None:' in observe_src
          and "if s2_supplement.is_supplement(self.req[\"kind\"]):\n            self.memory = s2_supplement.MemoryPeaks()" in run_src)
    check("memory peak written by cleanup before the units stop, outside the teardown error list",
          cleanup.index("memory.final(role") < cleanup.index("stop_owned(self.root, saved")
          and 'write_json(self.root / "memory-peak.json", memory.result())' in cleanup
          and "errors.append(\"memory" not in cleanup)
    check("formal phase_allowed is unchanged (still refuses every netem and topology row)",
          'UNIMPLEMENTED_CONDITIONS = {"X32", "X33", "X34", "T01", "T02"}' in (BASE / "s2_support.py").read_text(encoding="utf-8"))


def topology_checks():
    """S2 supplement CP1 topology (lock record 13.21-T): T01/T02 as their own
    kinds, attempt root and appendix; the CP2222 controller whitelist; the NATS
    configuration and validity criteria; the formal and netem paths unchanged.
    Offline: no SSH, no systemd, no socket."""
    import re
    import cp2_agents as P
    import s2_supplement as U
    import topology_support as T
    dc_src = (BASE / "dc_single.py").read_text(encoding="utf-8")
    plan = C.plan_rows()
    dc = ".".join(["203", "0", "113", "9"])   # documentation address, built at run time
    check("topology kinds are separate from the formal and netem kinds",
          T.KINDS == ("s2-supplement-topology", "s2-supplement-topology-pilot")
          and not set(T.KINDS) & (set(S.S2_KINDS) | set(U.KINDS)))
    for cid in ("T01", "T02"):
        for row in [r for r in plan if r["condition_id"] == cid]:
            check(f"{row['run_id']}: topology kind allows it; formal and netem kinds refuse it",
                  T.allowed(row, T.KIND) is None and raises(lambda row=row: T.allowed(row, T.PILOT_KIND))
                  and raises(lambda row=row: S.phase_allowed(row)) and raises(lambda row=row: U.allowed(row, "s2-supplement")))
    check("plan rows 416-425 are the 10 topology rows (phase 6-cp1-topology)",
          sorted(r["condition_id"] for r in plan[415:425]) == ["T01"] * 5 + ["T02"] * 5
          and {r["phase"] for r in plan[415:425]} == {"6-cp1-topology"})
    for cid in ("X32", "B01", "K01"):
        row = next(r for r in plan if r["condition_id"] == cid)
        check(f"{cid} refused by the topology kinds", raises(lambda row=row: T.allowed(row, T.KIND)))
    pilot_seeds = {p["seed"] for p in C.pilot_list()}
    check("topology pilots 63-68: T01 r1-3, T02 r1-3, seeds 26100630-26100680, not in pilots.csv",
          [(p["pilot_index"], p["condition_id"], p["repetition"], p["seed"]) for p in T.TOPOLOGY_PILOTS]
          == [(63 + i, c, r, 26100630 + 10 * i) for i, (c, r) in enumerate([("T01", 1), ("T01", 2), ("T01", 3),
                                                                           ("T02", 1), ("T02", 2), ("T02", 3)])]
          and not pilot_seeds & {p["seed"] for p in T.TOPOLOGY_PILOTS} and len(C.pilot_list()) == 62)
    check("topology pilots are allowed only as the topology pilot kind",
          all(T.allowed(T.pilot_row(p["repetition"], p["pilot_index"]), T.PILOT_KIND) is None
              and raises(lambda p=p: T.allowed(T.pilot_row(p["repetition"], p["pilot_index"]), T.KIND)) for p in T.TOPOLOGY_PILOTS))
    expected_table = {r["run_id"]: (r["condition_id"], int(r["seed"])) for r in plan if r["condition_id"] in ("T01", "T02")}
    expected_table.update({p["run_id"]: (p["condition_id"], p["seed"]) for p in T.TOPOLOGY_PILOTS})
    check("CP2222 controller RUN_TABLE = plan rows 416-425 and pilots 63-68 (16 run IDs)",
          P.RUN_TABLE == expected_table and len(P.RUN_TABLE) == 16)
    check("CP2222 controller Agent order = s2_support.agents for T01 and T02",
          all(P.CONDITION_AGENTS[cid] == tuple((a, t) for a, t, _ in S.agents(C.condition(cid), Path("/run"), None, {}))
              for cid in ("T01", "T02")))
    ident = {"planned_run_id": plan[415]["run_id"], "attempt": 0, "tag": "fl2dc" + "0" * 32}
    good = dict(ident, action="status")
    check("CP2222 whitelist accepts a well-formed status request", P.parse_request(json.dumps(good).encode()) == good)
    for label, bad in (("unknown action", dict(good, action="exec")), ("extra key", dict(good, path="/etc")),
                       ("run ID not in the table", dict(good, planned_run_id="S2-B01-r1")),
                       ("tag shape", dict(good, tag="fl2dc; rm")), ("attempt range", dict(good, attempt=10)),
                       ("probe with a key", {"action": "probe", "tag": ident["tag"]})):
        check(f"CP2222 whitelist refuses: {label}", raises(lambda b=bad: P.parse_request(json.dumps(b).encode())))
    check("CP2222 whitelist refuses duplicate keys and non-JSON",
          raises(lambda: P.parse_request(b'{"action":"probe","action":"probe"}')) and raises(lambda: P.parse_request(b"probe")))
    saved_dc = T.DC
    T.DC = dc
    try:
        pki = {k: Path("/p") / k for k in ("ca", "server_cert", "server_key", "coordinator_cert", "coordinator_key")}
        conf = T.nats_config(Path("/run/nats-data").as_posix(), {k: v.as_posix() for k, v in pki.items()})
        check("NATS config: listens on the DC address only, TLS verify_and_map, no password or token",
              'listen: "' + dc + ':4222"' in conf and conf.count("listen") == 1 and "verify_and_map: true" in conf
              and not re.search(r"password|token|pass:", conf, re.I) and "127.0.0.1" not in conf)
        check("NATS config refuses quotes, backslashes and newlines in values",
              raises(lambda: T.nats_config('/x" }', {k: v.as_posix() for k, v in pki.items()})))
        line = "LISTEN 0 4096 " + dc + ":9000 0.0.0.0:* users:((\"sender\",pid=4242,fd=3))"
        check("topology listener: ready / not yet / listed without users / foreign PID / non-DC address",
              T.listener_ready_topology(line, 9000, 4242) is True and T.listener_ready_topology("", 9000, 4242) is False
              and T.listener_ready_topology("LISTEN 0 4096 " + dc + ":9000 0.0.0.0:*", 9000, 4242) is False
              and raises(lambda: T.listener_ready_topology(line, 9000, 4243))
              and raises(lambda: T.listener_ready_topology(line.replace(dc, "0.0.0.0"), 9000, 4242))
              and raises(lambda: T.listener_ready_topology(line, 4223, 4242)))
    finally:
        T.DC = saved_dc
    check("violation count: Publish/Subscription Violation (server log) and Permissions Violation (client text)",
          T.count_violations("a Publish Violation b\nSubscription Violation\n-ERR 'Permissions Violation for Publish'") == 3
          and T.count_violations("normal log\n") == 0)
    cp2 = "192.0.2.80"
    facts = T.route_facts(cp2 + " dev eth0 src " + dc + " uid 0 \n    cache mtu lock 1400 expires 300sec", cp2)
    check("route criterion: mtu lock 1400 and no via; via or another mtu fails",
          T.route_ok(facts) and not T.route_ok(T.route_facts(cp2 + " via 192.0.2.1 dev eth0 mtu lock 1400", cp2))
          and not T.route_ok(T.route_facts(cp2 + " dev eth0 mtu 1400", cp2)))
    check("attempt roots: topology only under attempts-topology, netem only under attempts-supplement, formal under neither",
          U.check_attempt_parent("/x/attempts-topology", T.KIND) is None
          and U.check_attempt_parent("/x/attempts-topology", T.PILOT_KIND) is None
          and raises(lambda: U.check_attempt_parent("/x/attempts-supplement", T.KIND))
          and raises(lambda: U.check_attempt_parent("/x/attempts-topology", "s2-supplement"))
          and raises(lambda: U.check_attempt_parent("/x/attempts-topology", "s2"))
          and raises(lambda: U.check_attempt_parent("/x/attempts-topology", "s2-pilot")))
    params = T.load_parameters(BASE)
    check("topology appendix S2-TOPOLOGY-PARAMETERS.json: one class cp1-topology, TBD or locked",
          set(params["budgets_seconds"]) == {"cp1-topology"} and params["status"] in ("TBD", "locked"))
    check("topology plan rows refuse while the topology appendix is TBD",
          params["status"] == "locked" or raises(lambda: T.budget_seconds(params, {}, T.KIND)))
    check("topology pilot budget from the pilot profile (cp1-topology)",
          T.budget_seconds(params, {"s2_supplement_pilot_budgets_seconds": {"cp1-topology": 600}}, T.PILOT_KIND) == 600
          and raises(lambda: T.budget_seconds(params, {}, T.PILOT_KIND)))
    run_src = function_source(dc_src, "run")
    topo_src = function_source(dc_src, "run_topology")
    cleanup = function_source(dc_src, "cleanup")
    finalize = function_source(dc_src, "finalize")
    launcher = function_source(dc_src, "launcher")
    check("Executor.run dispatches topology kinds to run_topology once, after the slice and before the SG route check",
          run_src.count("return self.run_topology()") == 1
          and run_src.index("create_slice(") < run_src.index("return self.run_topology()") < run_src.index('"route", "get", SG]'))
    check("run_topology: no loopback NATS/Receiver, TLS NATS from nats_config, DC Sender as role sender, CP2222 Agents only",
          "127.0.0.1" not in topo_src and 'self.launch("nats", [self.req["nats_binary"], "-c", str(conf)]' in topo_src
          and 'self.launch("sender"' in topo_src and '"sg_sender"' in topo_src and "self.cp2(start)" in topo_src
          and '"a" + str(index)' not in topo_src)
    check("run_topology: route and the three ports before any launch; probe criteria before start",
          topo_src.index('self.topology_route("before")') < topo_src.index("for port in T.PORTS") < topo_src.index('self.launch("prepare"')
          and topo_src.index("T.check_probe(") < topo_src.index('need(verdict["ok"]') < topo_src.index("self.cp2(start)")
          and topo_src.index('"cp2-start.json"') < topo_src.index("self.cp2(start)"))
    check("cleanup: CP2222 stop and collect before the DC roles stop; ports 4222/9000/9001; validity after",
          cleanup.index("self.topology_teardown(errors)") < cleanup.index("reversed(list(self.registry))")
          and "topology_support.PORTS if topology else (4222, 9001)" in cleanup
          and cleanup.index("for port in") < cleanup.index("self.topology_validity(collected)") < cleanup.index("if errors:"))
    check("finalize: ports 4222/9000/9001 for topology, CP2222 stop by tag when the executor died after start",
          "topology_support.PORTS if topology else (4222, 9001)" in finalize
          and '(root / "cp2-start.json").exists() and not (root / "cp2-stopped.json").exists()' in finalize)
    check("launcher: topology kinds use topology_support (rows, appendix, budget, batch receipt); formal path unchanged",
          "topology_support.allowed(row, args.kind)" in launcher and "topology_support.load_parameters(BASE)" in launcher
          and "topology_support.check_batch_start(" in launcher and "s2_support.phase_allowed(row)" in launcher
          and 'sg["schema"] == "sg-batch-start-v1"' in launcher)
    bound = (BASE / "bound_exec.py").read_text(encoding="utf-8")
    check("bound_exec whitelists the DC Sender role", '"sender"' in bound)
    check("delivery members include the five topology files",
          {"topology_support.py", "cp2_agents.py", "topology_batch.py", "topology_reconcile.py",
           "S2-TOPOLOGY-PARAMETERS.json"} <= S.S2_DELIVERY_MEMBERS)


def main():
    for f in sorted(BASE.glob("*.py")):
        ast.parse(f.read_text(encoding="utf-8"))
    check("every .py file parses", True)

    with tempfile.TemporaryDirectory() as tmp:
        C.write_plan(Path(tmp) / "plan.csv")
        C.write_pilots(Path(tmp) / "pilots.csv")
        for name in ("plan.csv", "pilots.csv"):
            check(f"{name} regenerates byte-for-byte", (Path(tmp) / name).read_bytes() == (BASE / name).read_bytes())
    plan_sha = hashlib.sha256((BASE / "plan.csv").read_bytes()).hexdigest()
    check("validate_plan accepts the delivered plan", C.validate_plan(BASE / "plan.csv", plan_sha) is None)
    check("validate_plan rejects a wrong SHA", raises(lambda: C.validate_plan(BASE / "plan.csv", "0" * 64)))

    # A1: X07 removed; labels unique; 425 rows.
    rows = C.plan_rows()
    ids = {c["condition_id"] for c in C.CONDITIONS}
    check("425 plan rows", len(rows) == 425)
    check("X07 (= K05) is not a condition; its ID stays reserved", "X07" not in ids and C.RESERVED_CONDITION_IDS == {"X07": "K05"})
    check("no two conditions share (scenario, mode, variant)", C.condition_labels_unique())
    check("descriptive phase has 155 rows, netem 15", sum(r["phase"] == "4-descriptive" for r in rows) == 155
          and sum(r["phase"] == "5-netem" for r in rows) == 15)
    check("every run ID starts with S2-<condition_id>-", all(r["run_id"].startswith("S2-" + r["condition_id"] + "-") for r in rows))
    check("no plan run ID looks like a pilot", not any(r["run_id"].startswith("S2-PILOT-") for r in rows))
    check("seed ranges do not overlap (incl. smoke and config/experiments)", C.seeds_do_not_overlap())
    check("smoke agent seeds 26100001-26100004 are listed as occupied",
          any(first <= 26100001 and last >= 26100004 for first, last, _ in C.OCCUPIED_SEED_RANGES))
    check("all plan seeds are 26110000 + rep*1000", all(r["seed"] == 26110000 + r["repetition"] * 1000 for r in rows))

    # A5: order by phase, then fixture group (1 GiB last), then SHA-256.
    check("phase order confirmatory -> bridging -> scale -> descriptive -> netem -> CP1 topology",
          [r["phase"] for r in rows] == sorted(r["phase"] for r in rows))
    scale = [r for r in rows if r["phase"] == "3-scale"]
    check("scale phase grouped by fixture: 64 MiB, then 256 MiB (G01), then 1 GiB (G02) last",
          [r["file_mib"] for r in scale] == sorted(r["file_mib"] for r in scale) and scale[-1]["condition_id"] == "G02"
          and {r["condition_id"] for r in scale[-5:]} == {"G02"})
    for phase in C.PHASES:
        fx = [r["fixture"] for r in rows if r["phase"] == phase]
        changes = sum(1 for a, b in zip(fx, fx[1:]) if a != b)
        check(f"{phase}: each fixture forms one contiguous block", changes == len(set(fx)) - 1)
    check("stale fixture column only for STC/STB", all((r["stale_fixture"] == "64mib-v1") == (r["scenario"] in (C.STC, C.STB)) for r in rows))

    leases = {c["condition_id"]: c["lease_seconds"] for c in C.CONDITIONS}
    check("lease PM and attack scenarios 10 s, others 2 s",
          all(c["lease_seconds"] == (10 if c["scenario"] in C.LEASE_10S else 2) for c in C.CONDITIONS if c["chunk_kib"] == 256))
    check("scale leases G03 10 s, G04 40 s, G05 160 s", (leases["G03"], leases["G04"], leases["G05"]) == (10, 40, 160))
    check("every condition has at most 4096 chunks",
          all(-(-c["file_mib"] * 1024 // c["chunk_kib"]) <= 4096 for c in C.CONDITIONS))
    check("S2 flag set exactly on B02 and G01-G07",
          {c["condition_id"] for c in C.CONDITIONS if c["flag_set"] == "S"} == {"B02", "G01", "G02", "G03", "G04", "G05", "G06", "G07"})

    stale = Path("/stale")
    root = Path("/run")
    locked = {"schema": S.LOCKED_SCHEMA, "status": "locked", "het_rate_limit_bytes_per_second": 393216,
              "budgets_seconds": {k: 60 for k in S.LOCKED_BUDGET_CLASSES}}
    injecting = {"persistently_malicious", "on_off_malicious"}
    for c in C.CONDITIONS:
        specs = S.agents(c, root, stale, locked)
        check(f"{c['condition_id']} agent count", len(specs) == c["agents"])
        agent_ids = [a for a, _, _ in specs]
        check(f"{c['condition_id']} unique agent IDs", len(agent_ids) == len(set(agent_ids)))
        # B11: every injecting Agent writes a fault log, nobody else does.
        check(f"{c['condition_id']} -fault-log exactly on injecting Agents",
              all(("-fault-log" in extra) == (truth in injecting) for _, truth, extra in specs))
        args = S.coordinator_args(c, agent_ids)
        check(f"{c['condition_id']} coordinator timeout = lease", args["timeout"] == f"{c['lease_seconds']}s")
        check(f"{c['condition_id']} S2 flags iff flag set S", (c["flag_set"] == "S") == ("-dispatch-saturation-break" in args["extra"]))
        check(f"{c['condition_id']} round-robin agents iff round-robin mode",
              (c["mode"] in S.ROUND_ROBIN_MODES) == ("-round-robin-agents" in args["extra"]))
        # A12: -strict-targeting keeps the Coordinator default (true); never passed.
        check(f"{c['condition_id']} no -strict-targeting override", not any("strict-targeting" in x for x in args["extra"]))
        check(f"{c['condition_id']} fault window only TEMP/SH", S.has_fault_window(c["scenario"]) == (c["scenario"] in (C.TEMP, C.SH)))
        check(f"{c['condition_id']} TEMP uses the S1 schedule", (S.fault_schedule(c) == "s1") == (c["scenario"] == C.TEMP))
    het = S.agents(C.condition("K04"), root, stale, locked)
    check("HET slow agent token bucket from the lock appendix, burst one chunk",
          het[0][2] == ["-rate-limit-bytes-per-second", "393216", "-rate-limit-burst-bytes", "262144"])
    check("het_rate_of reads the rate passed to the slow Agent", S.het_rate_of(het) == 393216 and S.het_rate_of(S.agents(C.condition("K06"), root, stale, locked)) is None)
    unlocked = dict(locked, het_rate_limit_bytes_per_second=None)
    check("HET without a locked rate refuses", raises(lambda: S.agents(C.condition("K04"), root, stale, unlocked)))
    check("STB uses this run's stale manifest", str(root / "manifest-v1.json") in S.agents(C.condition("K10"), root, stale, locked)[0][2])
    check("G02 manifest: 1 GiB, 4096 chunks", S.manifest_expectation(C.condition("G02")) == {"total_file_size": 1 << 30, "chunk_size": 262144, "total_chunks": 4096})
    check("G05 manifest: 16 chunks of 4 MiB", S.manifest_expectation(C.condition("G05"))["total_chunks"] == 16)
    check("receiver -async-finalize only for flag set S",
          S.receiver_extra(C.condition("B02")) == ["-async-finalize"] and S.receiver_extra(C.condition("B01")) == [])

    # A4: netem and CP1 topology refused in code, for plan rows and pilots, whatever the profile says.
    open_profile = {"s2_approvals": {"netem_script_review": "approved", "cp1_topology_review": "approved"}}
    for cid in ("X32", "X33", "X34", "T01", "T02"):
        check(f"{cid} refused even with profile approval strings", raises(lambda cid=cid: S.phase_allowed(C.condition(cid), open_profile)))
    pilots = C.pilot_list()
    netem_pilots = [p for p in pilots if p["pilot_class"].startswith("netem-")]
    check("9 netem pilots registered", len(netem_pilots) == 9)
    for p in netem_pilots:
        row = S.pilot_row(p["pilot_class"], p["repetition"], p["pilot_index"])
        check(f"netem pilot {p['pilot_index']} refused (phase 'pilot')", row["phase"] == "pilot" and raises(lambda row=row: S.phase_allowed(row)))
    check("every other pilot is allowed", all(S.phase_allowed(S.pilot_row(p["pilot_class"], p["repetition"], p["pilot_index"],
                                                                     p["het_rate"] or None)) is None
                                             for p in pilots if not p["pilot_class"].startswith("netem-")))
    check("profile template has no approval strings", "s2_approvals" not in json.loads((BASE / "profile.s2.TBD.json").read_text(encoding="utf-8")))

    # A6 / B8: lock appendix and per-class pilot budgets.
    delivered = S.load_locked(BASE)
    check("lock appendix lists every implemented budget class", sorted(delivered["budgets_seconds"]) == S.LOCKED_BUDGET_CLASSES)
    # G2: a "locked" appendix must be complete.
    sha_a, sha_b = "a" * 64, "b" * 64
    full = dict(delivered, status="locked", het_executable=True, het_rate_limit_bytes_per_second=786432,
                het_rate_ratio_median_duration_ms=1.8, het_rate_slow_assignment_to_result_p95_seconds=0.85,
                het_rate_slow_lease_timeouts=0, het_rate_proposal_sha256=sha_a,
                budgets_seconds={k: 60 for k in S.LOCKED_BUDGET_CLASSES},
                budget_proposal_sha256={k: sha_b for k in S.LOCKED_BUDGET_CLASSES if k != "centre"})
    check("complete locked appendix accepted", S.check_locked(full) is full)
    for broken, label in ((dict(full, het_rate_slow_assignment_to_result_p95_seconds=None), "missing p95"),
                          (dict(full, het_rate_proposal_sha256=None), "missing HET proposal SHA"),
                          (dict(full, budgets_seconds=dict(full["budgets_seconds"], g02=None)), "null budget"),
                          (dict(full, budget_proposal_sha256=dict(full["budget_proposal_sha256"], g05=None)), "missing budget proposal SHA"),
                          (dict(full, het_executable=None), "het_executable unset"),
                          (dict(full, het_executable=False), "HET not executable but rate filled")):
        check(f"locked appendix refused: {label}", raises(lambda b=broken: S.check_locked(b)))
    not_exec = dict(full, het_executable=False, het_rate_limit_bytes_per_second=None, het_rate_ratio_median_duration_ms=None,
                    het_rate_slow_assignment_to_result_p95_seconds=None, het_rate_slow_lease_timeouts=None,
                    budgets_seconds=dict(full["budgets_seconds"], het=None),
                    budget_proposal_sha256=dict(full["budget_proposal_sha256"], het=None))
    check("locked appendix with HET not executable accepted", S.check_locked(not_exec) is not_exec)
    check("HET rows refused when HET is not executable", raises(lambda: S.het_allowed(C.condition("K04"), not_exec))
          and S.het_allowed(C.condition("K06"), not_exec) is None and S.het_allowed(C.condition("K04"), full) is None)
    # The delivered appendix is filled in two reviewed stages (pre-registration
    # section 9): after the HET calibration pilots the HET part (status stays
    # TBD, budgets null), after the budget pilots every budget (status locked;
    # load_locked above has then already applied check_locked).
    def hex64(v):
        return isinstance(v, str) and len(v) == 64 and all(ch in "0123456789abcdef" for ch in v)
    het_part = ("het_executable", "het_rate_proposal_sha256") + S.HET_RESULT_FIELDS
    if delivered["status"] == "TBD":
        check("lock appendix TBD: every budget except centre and every budget proposal still null",
              all(v is None for k, v in delivered["budgets_seconds"].items() if k != "centre")
              and all(v is None for v in delivered["budget_proposal_sha256"].values()))
        if delivered["het_rate_proposal_sha256"] is None:
            check("lock appendix TBD and empty: the HET part is null", all(delivered[f] is None for f in het_part))
        else:
            executable = delivered["het_executable"]
            check("lock appendix TBD with the HET part filled: proposal SHA-256, and either executable with a "
                  "calibration rate and its ratio, p95 and timeouts, or not executable with no rate",
                  hex64(delivered["het_rate_proposal_sha256"]) and isinstance(executable, bool)
                  and ((executable and all(delivered[f] is not None for f in S.HET_RESULT_FIELDS)
                        and delivered["het_rate_limit_bytes_per_second"] in C.HET_CALIBRATION_RATES
                        and delivered["het_rate_slow_lease_timeouts"] == 0
                        and 0 < delivered["het_rate_slow_assignment_to_result_p95_seconds"]
                        and delivered["het_rate_ratio_median_duration_ms"] > 0)
                       or (not executable and all(delivered[f] is None for f in S.HET_RESULT_FIELDS))))
    else:
        check("lock appendix locked: every value filled (check_locked)", delivered["status"] == "locked")
    # The analysis copies the appendix into hypotheses-s2.json s2_locked_parameters
    # (same values); checked when that file is next to this directory.
    analysis_cfg = [f for f in (BASE.parent / "s2-analysis" / "analysis" / "hypotheses-s2.json",
                                BASE.parent / "analysis" / "hypotheses-s2.json") if f.is_file()]
    if analysis_cfg:
        lp = json.loads(analysis_cfg[0].read_text(encoding="utf-8"))["s2_locked_parameters"]
        check("analysis s2_locked_parameters equal the lock appendix (het_executable, HET rate, every budget)",
              lp["het_executable"] == delivered["het_executable"]
              and lp["het_rate_limit_bytes_per_second"] == delivered["het_rate_limit_bytes_per_second"]
              and lp["budgets_seconds"] == delivered["budgets_seconds"])
    else:
        print("NOTE analysis hypotheses-s2.json not found next to this directory; appendix/analysis agreement not checked here")
    null_g02 = dict(delivered, budgets_seconds=dict(delivered["budgets_seconds"], g02=None))  # independent of the fill stage
    check("budget for a null class refuses", raises(lambda: S.budget_seconds(null_g02, {}, C.condition("G02"), "s2")))
    check("budget for a locked class reads the appendix", S.budget_seconds(locked, {}, C.condition("G02"), "s2") == 60)
    pilot_profile = {"s2_pilot_budgets_seconds": {"g02": 900}}
    check("pilot budget per pilot class", S.budget_seconds(locked, pilot_profile, C.condition("G02"), "s2-pilot", "g02") == 900)
    check("pilot budget for an unset pilot class refuses", raises(lambda: S.budget_seconds(locked, pilot_profile, C.condition("G05"), "s2-pilot", "g05")))
    profile_tbd = json.loads((BASE / "profile.s2.TBD.json").read_text(encoding="utf-8"))
    check("profile template has a pilot budget slot for every implemented pilot class",
          set(profile_tbd["s2_pilot_budgets_seconds"]) == {c for c in C.PILOT_CLASSES if not c.startswith("netem-")}
          and "s2_budgets" not in profile_tbd and "s2_het_rate_limit_bytes_per_second" not in profile_tbd)
    check("budget pilots: 3 per class; STC and STB Linux checks: 1 each",
          all(sum(p["pilot_class"] == k for p in pilots) == C.PILOT_REPETITIONS.get(k, 3) for k in C.PILOT_CLASSES if k != "het-calibration"))
    check("62 registered pilots, seeds 26100000 + 10 x index",
          len(pilots) == 62 and [p["seed"] for p in pilots] == [26100000 + 10 * i for i in range(1, 63)])
    # F1: nine HET calibration rates, two pilots each; the v0.3 pilots keep their indices.
    calibration = [p for p in pilots if p["pilot_class"] == "het-calibration"]
    check("18 HET calibration pilots over 9 rates, 2 each",
          len(calibration) == 18 and sorted({p["het_rate"] for p in calibration}) == sorted(C.HET_CALIBRATION_RATES)
          and all(sum(p["het_rate"] == r for p in calibration) == 2 for r in C.HET_CALIBRATION_RATES))
    check("new calibration rates appended after the v0.3 pilots (indices 1-52 unchanged)",
          [p["het_rate"] for p in pilots[:8]] == [r for r in C.HET_CALIBRATION_RATES_V02 for _ in (1, 2)]
          and pilots[51]["pilot_class"] == "stb-check"
          and [p["het_rate"] for p in pilots[52:]] == [r for r in C.HET_CALIBRATION_RATES_V031 for _ in (1, 2)])
    check("calibration rates span 2 MiB/s down to 256 KiB/s",
          max(C.HET_CALIBRATION_RATES) == 2097152 and min(C.HET_CALIBRATION_RATES) == 262144)
    # G6: pilots.csv grouped by fixture, by index inside a group.
    import csv
    with (BASE / "pilots.csv").open(encoding="utf-8", newline="") as f:
        file_rows = list(csv.DictReader(f))
    mib = {"64mib-v2": 64, "256mib": 256, "1gib": 1024}
    keys = [(mib[r["fixture"]], int(r["pilot_index"])) for r in file_rows]
    check("pilots.csv grouped by fixture (64 MiB, 256 MiB, 1 GiB), by index inside a group", keys == sorted(keys) and len(keys) == 62)
    check("every pilot run ID starts with S2-PILOT-", all(p["run_id"].startswith("S2-PILOT-") for p in pilots))
    first = pilots[0]
    check("calibration pilot needs its registered rate",
          raises(lambda: S.pilot_row("het-calibration", first["repetition"], first["pilot_index"], 1)))
    check("registered calibration pilot builds", S.pilot_row("het-calibration", first["repetition"], first["pilot_index"], first["het_rate"])["seed"] == 26100010)

    # A13: payload deletion only after a matching SHA-256 in run.json on disk.
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "source.bin").write_bytes(b"source")
        (t / "received.bin").write_bytes(b"received")
        (t / "nats-data").mkdir()
        (t / "nats-data" / "x").write_bytes(b"x")
        (t / "run.json").write_text(json.dumps({"source_sha256": hashlib.sha256(b"source").hexdigest(), "received_sha256": ""}))
        r = S.delete_payloads(t, t / "run.json")
        check("received.bin kept when its SHA-256 is empty", (t / "received.bin").exists() and "received.bin" in r["kept"])
        check("source.bin deleted when run.json holds its SHA-256", not (t / "source.bin").exists() and "source.bin" in r["deleted"])
        check("nats-data deleted after the run", not (t / "nats-data").exists() and "nats-data" in r["deleted"])
        (t / "received.bin").write_bytes(b"changed")
        (t / "run.json").write_text(json.dumps({"source_sha256": "", "received_sha256": hashlib.sha256(b"received").hexdigest()}))
        check("payload kept when it differs from the recorded SHA-256",
              "received.bin" in S.delete_payloads(t, t / "run.json")["kept"] and (t / "received.bin").exists())
        check("unreadable run.json keeps every payload and does not raise",
              (t / "received.bin").exists() and "run.json" in S.delete_payloads(t, t / "missing.json")["kept"])
    # G3: only OSError/ValueError are caught; a SIGTERM EvidenceError propagates.
    deleter = function_source((BASE / "s2_support.py").read_text(encoding="utf-8"), "delete_payloads")
    check("delete_payloads catches only OSError/ValueError", "except Exception" not in deleter and "need(" not in deleter)
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "source.bin").write_bytes(b"source")
        (t / "run.json").write_text(json.dumps({"source_sha256": hashlib.sha256(b"source").hexdigest(), "received_sha256": ""}))
        original_unlink = Path.unlink

        def interrupted(self, *a, **k):
            raise RuntimeError("infrastructure: executor interrupted 15")
        Path.unlink = interrupted
        try:
            check("an EvidenceError-like interruption during deletion propagates", raises(lambda: S.delete_payloads(t, t / "run.json")))
        finally:
            Path.unlink = original_unlink
    # G4: the executor gate counts this run's payload back.
    check("disk_free_ok counts reserved bytes back", S.disk_free_ok(BASE, 1 << 50)[0] is True)

    dc = (BASE / "dc_single.py").read_text(encoding="utf-8")
    observe = function_source(dc, "observe")
    cleanup = function_source(dc, "cleanup")
    # A2 / A3: short-lived roles and every registered role.
    check("preparestale is a short-lived role", '"preparestale"' in dc.split("SHORT_LIVED_ROLES = ", 1)[1].split("\n", 1)[0])
    check("observe() uses SHORT_LIVED_ROLES in both places", observe.count("SHORT_LIVED_ROLES") == 2 and '"natsversion"' not in observe)
    check("cleanup() walks every registered role in reverse", "reversed(list(self.registry))" in cleanup and '"a3"' not in cleanup)
    bound = (BASE / "bound_exec.py").read_text(encoding="utf-8")
    check("bound_exec accepts preparestale and a0-a7", '"preparestale"' in bound and all(f'"a{i}"' in bound for i in range(8)))
    check("no role named prepare_stale is launched or whitelisted any more", 'launch("prepare_stale"' not in dc and '"prepare_stale"' not in bound)
    # A14: the disk gate seals INCOMPLETE with a batch STOP marker.
    launcher = function_source(dc, "launcher")
    check("launcher disk gate seals INCOMPLETE, writes a STOP marker, before the payload copy",
          "disk_free_ok(parent)" in launcher and "batch_stop(root, request" in launcher
          and launcher.index("disk_free_ok(parent)") < launcher.index('copy_file(source, root / "source.bin")'))
    check("executor re-checks the disk gate, counting the payload copy back",
          "s2_support.disk_gate(self.root, source.stat().st_size" in function_source(dc, "run"))
    finalize = function_source(dc, "finalize")
    check("finalize treats a missing effective_outcome as INCOMPLETE with a STOP marker",
          'outer.get("effective_outcome") not in ("PASS", "FAIL", "INCOMPLETE")' in finalize
          and finalize.index('outer.get("effective_outcome") not in') < finalize.index("batch_stop(root, req"))
    check("launcher refuses HET when the appendix says not executable", "s2_support.het_allowed(row, locked)" in launcher)
    check("launcher reads budgets and the HET rate from the lock appendix", "load_locked(BASE)" in launcher and 'locked.get("status") == "locked"' in launcher)
    check("request.json records the HET rate and the lock appendix SHA", '"het_rate_bytes_per_second"' in launcher and '"locked_parameters_sha256"' in launcher)

    # B9: HET rate proposal on synthetic calibration samples.
    import sg_reconcile as R  # noqa: E402
    check("p95 nearest rank", R.p95_nearest_rank(list(range(1, 21))) == 19 and R.p95_nearest_rank([5]) == 5)
    check("HET rate proposal command is wired", "s2-het-rate-proposal" in (BASE / "sg_reconcile.py").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "run.json").write_text(json.dumps({"ground_truth": {"slow-agent": "slow_honest", "normal-agent": "honest",
                                                                  "healthy-extra-2": "honest", "healthy-extra-3": "honest"}}))
        ev = [{"type": "assignment", "timestamp": "2026-11-04T00:00:00Z", "agent_id": "slow-agent"},  # chunk 0 attempt 0 (omitempty)
              {"type": "result", "timestamp": "2026-11-04T00:00:00.800Z", "agent_id": "slow-agent", "status": "completed", "duration_ms": 780},
              {"type": "assignment", "timestamp": "2026-11-04T00:00:01Z", "chunk_index": 1, "attempt": 1, "agent_id": "normal-agent"},
              {"type": "result", "timestamp": "2026-11-04T00:00:01.2Z", "chunk_index": 1, "attempt": 1, "agent_id": "normal-agent",
               "status": "completed", "duration_ms": 200},
              {"type": "timeout", "timestamp": "2026-11-04T00:00:03Z", "chunk_index": 2, "attempt": 1, "agent_id": "slow-agent"}]
        (t / "events.jsonl").write_text("\n".join(json.dumps(e) for e in ev) + "\n")
        # Offline (any OS): read_json's Linux ownership check is replaced for this synthetic directory only.
        trusted_read_json = R.read_json
        R.read_json = lambda path: json.loads(Path(path).read_text(encoding="utf-8"))
        try:
            s = R.het_calibration_sample(t)
        finally:
            R.read_json = trusted_read_json
        check("HET calibration sample: durations, Coordinator-side latency (chunk 0 omitted), timeouts",
              s["slow_duration_ms"] == [780] and s["normal_duration_ms"] == [200]
              and abs(s["slow_assignment_to_result_seconds"][0] - 0.8) < 1e-9 and s["slow_lease_timeouts"] == 1)
        # G1: a completed result without duration_ms > 0 is an error, never 0.
        for bad in ({k: v for k, v in ev[3].items() if k != "duration_ms"}, dict(ev[3], duration_ms=0)):
            (t / "events.jsonl").write_text("\n".join(json.dumps(e) for e in ev[:3] + [bad] + ev[4:]) + "\n")
            R.read_json = lambda path: json.loads(Path(path).read_text(encoding="utf-8"))
            try:
                check("completed result without duration_ms > 0 refused (" + ("missing" if "duration_ms" not in bad else "0") + ")",
                      raises(lambda: R.het_calibration_sample(t)))
            finally:
                R.read_json = trusted_read_json
    pooled = {655360: {"slow_duration_ms": [600], "normal_duration_ms": [200], "slow_assignment_to_result_seconds": [0.6], "slow_lease_timeouts": 0},
              524288: {"slow_duration_ms": [780], "normal_duration_ms": [200], "slow_assignment_to_result_seconds": [0.8], "slow_lease_timeouts": 0},
              393216: {"slow_duration_ms": [800], "normal_duration_ms": [200], "slow_assignment_to_result_seconds": [1.0], "slow_lease_timeouts": 0},
              262144: {"slow_duration_ms": [810], "normal_duration_ms": [200], "slow_assignment_to_result_seconds": [0.9], "slow_lease_timeouts": 1}}
    _, best = R.choose_het_rate(pooled, 2)
    check("HET rule: p95 must be < 1 s and timeouts 0, then ratio closest to 4",
          best["rate_bytes_per_second"] == 524288)
    _, none = R.choose_het_rate({k: dict(v, slow_lease_timeouts=1) for k, v in pooled.items()}, 2)
    check("HET rule: no eligible rate gives no proposal", none is None)
    # F1 fallback: when no eligible rate reaches 4x, the slowest eligible rate is chosen.
    below = {2097152: dict(pooled[655360], slow_duration_ms=[240], slow_assignment_to_result_seconds=[0.3]),
             786432: dict(pooled[655360], slow_duration_ms=[700], slow_assignment_to_result_seconds=[0.85]),
             655360: dict(pooled[655360], slow_duration_ms=[830], slow_assignment_to_result_seconds=[1.05])}
    _, slowest = R.choose_het_rate(below, 2)
    check("HET fallback: slowest eligible rate when none reaches 4x", slowest["rate_bytes_per_second"] == 786432)
    proposal_src = function_source((BASE / "sg_reconcile.py").read_text(encoding="utf-8"), "s2_het_rate_proposal")
    check("HET proposal disqualifies a rate with a FAIL pilot and reports het_executable",
          'raw["outcome"] == "FAIL"' in proposal_src and '"het_executable": best is not None' in proposal_src
          and "calibration pilot FAIL" in proposal_src)

    sg = (BASE / "sg_batch.py").read_text(encoding="utf-8")
    check("sg_batch imports s2_support only inside start()", "\nimport s2_support" not in sg and "import s2_support" in function_source(sg, "start"))

    unit_name_checks(dc, bound, pilots)
    coordinator_argv_checks(pilots)
    port_ready_checks()
    supplement_checks()
    topology_checks()

    check("fixture registry has 64-hex SHA-256 values", all(len(f["sha256"]) == 64 for f in S.FIXTURES.values()))
    check("64 MiB v2 fixture is the formal fixture", S.FIXTURES["64mib-v2"]["sha256"] == "4926336c9b04cfb2123acf02fff6d5f3156896b19c2f031ee63ed3627d26f92b")
    # verify_s2_delivery itself also checks ownership/permissions (Linux,
    # trusted_file); offline, compare the hashes and the member set.
    listed = {}
    for line in (BASE / "S2-SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, member = line.split("  ", 1)
        listed[member] = digest
    check("S2-SHA256SUMS lists exactly the delivery members", set(listed) == S.S2_DELIVERY_MEMBERS)
    check("S2-SHA256SUMS matches every delivery member",
          all(hashlib.sha256((BASE / m).read_bytes()).hexdigest() == d for m, d in listed.items()))
    check("dc_single offers only the S2 kinds", 'choices=s2_support.S2_KINDS' in dc and '"formal"' not in dc.split("def main")[1])
    if FAILED:
        print(f"{len(FAILED)} CHECK(S) FAILED:")
        for name in FAILED:
            print("  - " + name)
        sys.exit(1)
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
