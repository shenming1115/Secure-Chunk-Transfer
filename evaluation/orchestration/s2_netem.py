"""S2 supplement: netem on DC for X32-X34 (pre-registration v0.3.1 section 4.4,
line 229: "only DC ingress, u32 matches only src SG/32 sport 9000"; delay50
50+-5 ms, loss05 0.5%, rate20 20 Mbit/s). Post-lock implementation, reviewed
2026-11-10 (lock record 13.21). SG is never touched.

Scope: an ingress qdisc on the DC WAN device holds exactly one u32 filter that
redirects IPv4 packets with source <SG>/32 and source port 9000 (the Sender's
payload and SYN-ACKs) to the ifb device ifbs2; the netem qdisc sits on ifbs2.
Nothing else passes through netem; DC egress, IPv6 and routes are not touched.
The u32 "ip sport" match reads the fixed offset of a 20-byte IPv4 header.

Reviewed decisions (2026-11-10):
  * GRO (decision 1, option i): GRO on the WAN device is switched off for the
    run and restored to its recorded state at clear (also by the watchdog),
    because the pre-registered "loss 0.5%" is per packet; with GRO on, netem
    would drop merged packets. Validity: the netem qdisc's mean packet length
    (sent bytes / packets) must be <= 1500, and GRO must still be off at the end.
  * rx-gro-hw (fix after pilot 42, 2026-11-10): on virtio_net the host merges
    packets before the guest sees them (rx-gro-hw, the guest offloads), so
    switching off generic GRO alone left a mean ingress packet of ~5.3 KB.
    rx-gro-hw is treated exactly like GRO: recorded in the receipt (schema v3),
    switched off in the same ethtool -K call, verified off, restored and
    verified at every clear (executor, finalizer, watchdog, operator); "on
    [fixed]" is refused before any change, and it must still be off at the end.
    rx-gro-list and large-receive-offload are only recorded and must be off
    (refused when on); s2_netem never changes them.
  * Modules (decision 2): explicit `modprobe ifb numifbs=0` (no ifb0/ifb1) and
    explicit `modprobe sch_netem`, `act_mirred`, `cls_u32` (deterministic and
    recorded, instead of tc's implicit loading). Modules stay loaded; lsmod is
    recorded before and after.
  * nstat (decision C): the host's reordering/retransmission counters are read
    with `nstat -asz` (absolute, history file untouched) before and after.
    netem's jitter is uniformly distributed (netem default, no distribution
    table) and may reorder packets; as pre-registered, nothing changes that.

Lifecycle per run (dc_single.Executor): preflight (refuses an existing ingress
or clsact qdisc and an existing ifbs2), evidence, ownership receipt, watchdog
transient timer, modprobe, GRO and rx-gro-hw off, apply; a partial failure is
undone by the same exact clear. At cleanup: evidence, exact clear of what the
receipt records (refuses when the live configuration differs), GRO and
rx-gro-hw restore, verification, watchdog stop, validity. Validity (written
before the code): mirred > 0 packets and >= the file size in bytes; mean netem
packet length <= 1500; GRO off and rx-gro-hw off at the end of the run;
`ip -4 route show <SG>` and normalized `ip -4 route get <SG>` identical before
and after. Any failure makes the run INCOMPLETE.

CLI (operator, root): plan (dry run, prints commands), status (read only),
clear --receipt FILE (exact owned removal and GRO/rx-gro-hw restore; the
watchdog's entry).
"""
import argparse
import ipaddress
import json
import re
import socket
import statistics
import sys
import time
from pathlib import Path

IFB = "ifbs2"
PRIO = "10"
SPORT = 9000
MAX_MEAN_PACKET_BYTES = 1500
PROFILES = {
    "netem-delay50": ["delay", "50ms", "5ms"],
    "netem-loss05": ["loss", "random", "0.5%"],
    "netem-rate20": ["rate", "20mbit", "limit", "1000"],
}
JITTER_NOTE = "netem default: uniform jitter distribution (no distribution table); reordering possible"
MODULES = ("ifb", "sch_netem", "act_mirred", "cls_u32")
MODPROBE = (["modprobe", "ifb", "numifbs=0"], ["modprobe", "sch_netem"], ["modprobe", "act_mirred"], ["modprobe", "cls_u32"])
NSTAT_KEYS = ("TcpRetransSegs", "TcpExtTCPSACKReorder", "TcpExtTCPRenoReorder", "TcpExtTCPTSReorder",
              "TcpExtTCPLostRetransmit", "TcpExtTCPFastRetrans", "TcpExtTCPSlowStartRetrans",
              "TcpExtTCPSackRecovery", "TcpExtTCPRenoRecovery", "TcpExtTCPTimeouts")
SENT = re.compile(r"Sent (\d+) bytes (\d+) pkt \(dropped (\d+), overlimits (\d+) requeues (\d+)\)")
DEV = re.compile(r"[A-Za-z0-9._-]{1,15}")
GRO = "generic-receive-offload"
GRO_HW = "rx-gro-hw"
# Switched off for the run and restored at clear: feature -> `ethtool -K` name (fixed order).
SWITCHED = {GRO: "gro", GRO_HW: "rx-gro-hw"}
# Recorded and required off; never changed by s2_netem.
MUST_BE_OFF = ("rx-gro-list", "large-receive-offload")
OFFLOAD_KEYS = (GRO, GRO_HW) + MUST_BE_OFF
RECEIPT_SCHEMA = "s2-netem-receipt-v3"


class NetemError(Exception):
    """Apply/clear could not be completed exactly (cleanup failure)."""


class NetemInvalid(NetemError):
    """The configuration was applied and cleared, but a validity criterion failed."""


def need(cond, msg, cls=NetemError):
    if not cond:
        raise cls(msg)


def profile_of(row):
    """The netem profile of a row (X32-X34 and their pilots), else None."""
    return row.get("budget_class") if row.get("budget_class") in PROFILES else None


def check_target(dev, sg):
    need(DEV.fullmatch(dev or "") is not None and dev != IFB, "invalid WAN device name")
    addr = ipaddress.ip_address(sg)
    need(addr.version == 4 and not addr.is_loopback, "SG must be one IPv4 address")


def plan(dev, sg, budget_class):
    """Every command a run executes, in order (argv lists, no shell)."""
    check_target(dev, sg)
    need(budget_class in PROFILES, "unknown netem profile")
    apply = [["ip", "link", "add", IFB, "type", "ifb"],
             ["ip", "link", "set", "dev", IFB, "up"],
             ["tc", "qdisc", "add", "dev", dev, "handle", "ffff:", "ingress"],
             ["tc", "filter", "add", "dev", dev, "parent", "ffff:", "protocol", "ip", "prio", PRIO, "u32",
              "match", "ip", "src", sg + "/32", "match", "ip", "sport", str(SPORT), "0xffff",
              "action", "mirred", "egress", "redirect", "dev", IFB],
             ["tc", "qdisc", "add", "dev", IFB, "root", "handle", "1:", "netem"] + PROFILES[budget_class]]
    return {"modprobe": [list(x) for x in MODPROBE],
            "gro_off": [offload_set_argv(dev, {k: "off" for k in SWITCHED})],
            "apply": apply,
            "clear": [["tc", "qdisc", "del", "dev", dev, "handle", "ffff:", "ingress"],
                      ["ip", "link", "del", IFB],
                      offload_set_argv(dev, {k: "<recorded state>" for k in SWITCHED})],
            "evidence": [["tc", "-s", "qdisc", "show", "dev", dev], ["tc", "-s", "filter", "show", "dev", dev, "ingress"],
                         ["tc", "-s", "qdisc", "show", "dev", IFB], ["ip", "-4", "route", "show", sg],
                         ["ip", "-4", "route", "get", sg]]}


def parse_sent(text, after=None):
    """(bytes, packets, dropped, overlimits, requeues) of the first 'Sent' line,
    after the first occurrence of `after` when given; None when absent."""
    if after is not None:
        i = text.find(after)
        if i < 0:
            return None
        text = text[i:]
    m = SENT.search(text)
    return tuple(int(x) for x in m.groups()) if m else None


def parse_nstat(text):
    out = {}
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 2 and f[0] in NSTAT_KEYS and f[1].isdigit():
            out[f[0]] = int(f[1])
    return out


def parse_offload(text):
    out = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            k, v = k.strip(), v.strip()
            if k in OFFLOAD_KEYS:
                out[k] = v.split()[0] if v else ""
                if "[fixed]" in v:
                    out[k + ".fixed"] = True
    return out


def parse_lsmod(text):
    return sorted(line.split()[0] for line in text.splitlines()[1:] if line.split())


def normalize_route_get(text):
    """ip route get output without per-query tokens (expires N sec, uid N)."""
    t = re.sub(r"\bexpires \S+", "", text)
    t = re.sub(r"\buid \d+", "", t)
    return " ".join(t.split())


def normalize_tc(text):
    """tc show output without counters or timers, for the ownership comparison."""
    t = re.sub(r"\((?:rule hit \d+ )?success \d+ ?\)", "", text)
    t = re.sub(r"\b(installed|used|firstused|expires) \d+ sec", "", t)
    return " ".join(t.split())


def ifb_names(link_json):
    try:
        return sorted(x.get("ifname", "") for x in json.loads(link_json or "[]"))
    except ValueError:
        raise NetemError("ip -j link output unreadable")


def connect_ms(sg, dc, n=5, timeout=2.0, tick=None):
    """TCP connect times (ms) from the DC address to SG:9000 (the SYN-ACK
    passes the netem once it is applied)."""
    samples, failed = [], 0
    for _ in range(n):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            if dc:
                s.bind((dc, 0))
            t = time.monotonic()
            s.connect((sg, SPORT))
            samples.append(round((time.monotonic() - t) * 1000, 3))
        except OSError:
            failed += 1
        finally:
            s.close()
        if tick:
            tick()
    return {"samples_ms": samples, "failed": failed, "attempts": n,
            "median_ms": statistics.median(samples) if samples else None}


def offload_set_argv(dev, states):
    """One `ethtool -K` for {feature: state}, GRO first. Restoring both in one
    call also works on kernels that couple rx-gro-hw to GRO."""
    argv = ["ethtool", "-K", dev]
    for k in SWITCHED:
        if k in states:
            argv += [SWITCHED[k], states[k]]
    return argv


def _offload(run, dev, required=OFFLOAD_KEYS):
    code, out, err = run(["ethtool", "-k", dev], False)
    need(code == 0, "ethtool -k failed: " + (err or "").strip()[:200])
    off = parse_offload(out)
    for k in required:
        need(off.get(k) in ("on", "off"), k + " state unreadable")
    return off


def offload_preflight(off):
    """Refusals before any change; returns the recorded states of SWITCHED."""
    for k in SWITCHED:
        need(not (off[k] == "on" and off.get(k + ".fixed")),
             k + " is on [fixed] and cannot be switched off; netem refused before any change")
    for k in MUST_BE_OFF:
        need(off[k] == "off", k + " is on; netem refused before any change (s2_netem does not change it)")
    return {k: off[k] for k in SWITCHED}


class Netem:
    """One run's netem. `run(argv, check)` returns (code, stdout, stderr) and
    raises when check is true and the command fails; `write(path, data,
    replace)` writes JSON evidence; `connect()` measures; `tick()` is the
    executor's guard observation, called between steps."""

    def __init__(self, root, budget_class, sg, dc, file_bytes, tag, watchdog_seconds, orch_dir,
                 run, write, connect=None, tick=None):
        need(budget_class in PROFILES, "unknown netem profile")
        self.root, self.profile, self.sg, self.dc = Path(root), budget_class, sg, dc
        self.file_bytes, self.tag, self.watchdog_seconds = int(file_bytes), tag, int(watchdog_seconds)
        self.orch, self.run, self.write = Path(orch_dir), run, write
        self.tick = tick or (lambda: None)
        self.connect = connect or (lambda: connect_ms(sg, dc, tick=self.tick))
        self.receipt = self.root / "netem-ownership.json"
        self.timer = tag + "-netemwd.timer"
        self.dev, self.applied = None, False

    def out(self, argv):
        return self.run(argv, True)[1]

    def snapshot(self, label):
        cmds = plan(self.dev, self.sg, self.profile)["evidence"]
        snap = {"label": label, "outputs": {" ".join(c): self.run(c, False)[1] for c in cmds}}
        snap["nstat"] = parse_nstat(self.run(["nstat", "-asz"], False)[1])
        code, eth, err = self.run(["ethtool", "-k", self.dev], False)
        snap["offload"] = parse_offload(eth) if code == 0 else {"unavailable": (err or "ethtool failed").strip()[:200]}
        snap["ifb_devices"] = ifb_names(self.run(["ip", "-j", "link", "show", "type", "ifb"], False)[1])
        snap["lsmod_netem_modules"] = [m for m in parse_lsmod(self.run(["lsmod"], False)[1]) if m in MODULES]
        return snap

    def route_state(self):
        return {"show": self.out(["ip", "-4", "route", "show", self.sg]),
                "get": normalize_route_get(self.out(["ip", "-4", "route", "get", self.sg]))}

    def apply(self):
        routes = json.loads(self.out(["ip", "-4", "-j", "route", "get", self.sg]))
        need(len(routes) == 1 and routes[0].get("dev"), "route to SG not unique")
        self.dev = routes[0]["dev"]
        cmds = plan(self.dev, self.sg, self.profile)
        qdisc = self.out(["tc", "qdisc", "show", "dev", self.dev])
        need("qdisc ingress" not in qdisc and "qdisc clsact" not in qdisc and "ffff:" not in qdisc,
             "an ingress/clsact qdisc already exists on " + self.dev + "; not touched")
        need(IFB not in ifb_names(self.out(["ip", "-j", "link", "show", "type", "ifb"])), IFB + " already exists; not touched")
        need(self.out(["systemctl", "show", "--property=LoadState", self.timer]).strip() == "LoadState=not-found",
             "netem watchdog unit name collision")
        lsmod_before = parse_lsmod(self.out(["lsmod"]))
        offload_before = _offload(self.run, self.dev)
        switched_before = offload_preflight(offload_before)
        before = self.snapshot("before")
        before["route"] = self.route_state()
        before["lsmod"] = lsmod_before
        before["connect_to_sg"] = self.connect()
        self.tick()
        self.write(self.root / "netem-before.json", before, False)
        self.write(self.receipt, {"schema": RECEIPT_SCHEMA, "status": "applying", "dev": self.dev, "ifb": IFB,
                                  "sg": self.sg, "profile": self.profile, "netem": PROFILES[self.profile],
                                  "commands": cmds, "ingress_absent_before": True, "ifb_absent_before": True,
                                  "gro_before": switched_before[GRO], "rx_gro_hw_before": switched_before[GRO_HW],
                                  "offload_switched_before": switched_before, "offload_before": offload_before,
                                  "watchdog_timer": self.timer, "route_before": before["route"],
                                  "lsmod_before": lsmod_before, "jitter": JITTER_NOTE}, False)
        self.run(["systemd-run", "--no-ask-password", "--on-active=" + str(self.watchdog_seconds),
                  "--unit=" + self.tag + "-netemwd", "--description=FORMAL_REVIEW:" + self.tag + ":netemwd",
                  "/usr/bin/python3", "-I", "-B", str(self.orch / "s2_netem.py"), "clear", "--receipt", str(self.receipt)], True)
        try:
            for argv in cmds["modprobe"]:
                self.run(argv, True)
            to_off = {k: "off" for k, v in switched_before.items() if v == "on"}
            if to_off:
                self.run(offload_set_argv(self.dev, to_off), True)
            now = _offload(self.run, self.dev)
            still = [k for k in OFFLOAD_KEYS if now[k] != "off"]
            need(not still, "offload still on after ethtool -K: " + ", ".join(still))
            self.tick()
            for argv in cmds["apply"]:
                self.run(argv, True)
            config = {"filter": self.out(["tc", "filter", "show", "dev", self.dev, "ingress"]),
                      "ifb_qdisc": self.out(["tc", "qdisc", "show", "dev", IFB])}
            need(config["filter"].count("mirred") == 1 and IFB in config["filter"] and "netem" in config["ifb_qdisc"],
                 "applied netem configuration not visible")
        except Exception as e:
            try:
                clear(self.receipt, self.run, self.write, by="executor_apply_failure")
            except Exception as c:
                raise NetemError("netem apply failed (" + str(e) + ") and its undo failed (" + str(c) + ")") from e
            raise
        receipt = json.loads(self.receipt.read_text(encoding="utf-8"))
        receipt.update(status="applied", config={k: normalize_tc(v) for k, v in config.items()},
                       config_raw=config, lsmod_after_apply=parse_lsmod(self.out(["lsmod"])))
        self.write(self.receipt, receipt, True)
        self.applied = True
        self.tick()
        self.write(self.root / "netem-applied.json", {"connect_to_sg": self.connect(), "config": config}, False)
        self.tick()
        return receipt

    def stop_watchdog(self):
        self.run(["systemctl", "stop", self.timer], False)

    def finish(self):
        """Evidence, exact clear and GRO/rx-gro-hw restore, watchdog stop, then validity
        (NetemInvalid). A clear failure raises NetemError."""
        after = self.snapshot("after")
        filt = after["outputs"][" ".join(["tc", "-s", "filter", "show", "dev", self.dev, "ingress"])]
        ifbq = after["outputs"][" ".join(["tc", "-s", "qdisc", "show", "dev", IFB])]
        keys = ("bytes", "packets", "dropped", "overlimits", "requeues")
        mirred, netem = parse_sent(filt, after="mirred"), parse_sent(ifbq, after="netem")
        after["mirred"] = dict(zip(keys, mirred)) if mirred else None
        after["netem_qdisc"] = dict(zip(keys, netem)) if netem else None
        after["mean_packet_bytes"] = (netem[0] / netem[1]) if netem and netem[1] else None
        try:
            after["connect_to_sg"] = self.connect()
        except Exception as e:  # evidence only
            after["connect_to_sg"] = {"error": str(e)}
        self.write(self.root / "netem-after.json", after, False)
        cleared = clear(self.receipt, self.run, self.write, by="executor")
        self.stop_watchdog()  # only after an exact clear; otherwise it stays armed (last resort)
        before = json.loads((self.root / "netem-before.json").read_text(encoding="utf-8"))
        applied = json.loads((self.root / "netem-applied.json").read_text(encoding="utf-8"))
        receipt = json.loads(self.receipt.read_text(encoding="utf-8"))
        nstat_delta = {k: after["nstat"][k] - before["nstat"][k] for k in NSTAT_KEYS
                       if k in after["nstat"] and k in before["nstat"]}
        gro_during = after["offload"].get(GRO)
        hw_during = after["offload"].get(GRO_HW)
        summary = {"schema": "s2-netem-summary-v2", "profile": self.profile, "netem": PROFILES[self.profile],
                   "jitter": JITTER_NOTE, "dev": self.dev, "file_bytes": self.file_bytes,
                   "mirred": after["mirred"], "netem_qdisc": after["netem_qdisc"],
                   "mean_packet_bytes": after["mean_packet_bytes"],
                   "gro_before": receipt["gro_before"], "gro_end_of_run": gro_during, "gro_after_clear": cleared["gro_after"],
                   "rx_gro_hw_before": receipt["rx_gro_hw_before"], "rx_gro_hw_end_of_run": hw_during,
                   "rx_gro_hw_after_clear": cleared["rx_gro_hw_after"],
                   "offload_before": before["offload"], "offload_end_of_run": after["offload"],
                   "offload_after_clear": cleared["offload_after"], "nstat_delta_host": nstat_delta,
                   "lsmod_before": receipt["lsmod_before"], "lsmod_after": cleared["lsmod_after"],
                   "lsmod_added": sorted(set(cleared["lsmod_after"]) - set(receipt["lsmod_before"])),
                   "ifb_devices_before": before["ifb_devices"], "ifb_devices_after": cleared["ifb_devices_after"],
                   "connect_ms_before": before["connect_to_sg"]["median_ms"],
                   "connect_ms_applied": applied["connect_to_sg"]["median_ms"],
                   "route_unchanged": cleared["route_after"] == before["route"]}
        checks = {
            "mirred_effective": bool(after["mirred"] and after["mirred"]["packets"] > 0
                                     and after["mirred"]["bytes"] >= self.file_bytes),
            "mean_packet_le_1500": after["mean_packet_bytes"] is not None and after["mean_packet_bytes"] <= MAX_MEAN_PACKET_BYTES,
            "gro_off_during_run": gro_during == "off",
            "rx_gro_hw_off_during_run": hw_during == "off",
            "route_unchanged": summary["route_unchanged"],
        }
        summary["validity_checks"] = checks
        summary["effective"] = all(checks.values())
        self.write(self.root / "netem-summary.json", summary, False)
        failed = [k for k, ok in checks.items() if not ok]
        need(not failed, "netem_invalid:" + ",".join(failed) + f" (mirred {after['mirred']}, mean packet "
             f"{after['mean_packet_bytes']}, GRO {gro_during}, rx-gro-hw {hw_during}, file {self.file_bytes} bytes)", NetemInvalid)
        return summary


def clear(receipt_path, run, write, by="operator"):
    """Remove exactly the configuration the receipt records and restore GRO and
    rx-gro-hw to their recorded states. Refuses (raises) when the live configuration differs
    from the recorded one; idempotent (an existing netem-cleared.json returns)."""
    receipt_path = Path(receipt_path)
    done = receipt_path.parent / "netem-cleared.json"
    if done.exists():
        return json.loads(done.read_text(encoding="utf-8"))
    r = json.loads(receipt_path.read_text(encoding="utf-8"))
    need(r.get("schema") == RECEIPT_SCHEMA and r.get("ifb") == IFB, "not an s2 netem receipt")
    dev, sg = r["dev"], r["sg"]
    check_target(dev, sg)
    out = lambda argv: run(argv, False)[1]
    ingress = "qdisc ingress" in out(["tc", "qdisc", "show", "dev", dev])
    ifb = IFB in ifb_names(out(["ip", "-j", "link", "show", "type", "ifb"]))
    filt = out(["tc", "filter", "show", "dev", dev, "ingress"]) if ingress else ""
    ifbq = out(["tc", "qdisc", "show", "dev", IFB]) if ifb else ""
    if r.get("status") == "applied":
        need(not ingress or normalize_tc(filt) == r["config"]["filter"], "ingress filters differ from the receipt; not removed (manual review)")
        need(not ifb or normalize_tc(ifbq) == r["config"]["ifb_qdisc"], IFB + " qdisc differs from the receipt; not removed (manual review)")
    else:  # partial apply: only our filter (or none) may be present
        need(not filt.strip() or (filt.count("mirred") == 1 and IFB in filt), "unexpected ingress filters; not removed")
    steps = []
    if ingress:
        run(["tc", "qdisc", "del", "dev", dev, "handle", "ffff:", "ingress"], True)
        steps.append("ingress removed")
    if ifb:
        run(["ip", "link", "del", IFB], True)
        steps.append(IFB + " removed")
    recorded = r.get("offload_switched_before")
    need(isinstance(recorded, dict) and set(recorded) == set(SWITCHED)
         and all(v in ("on", "off") for v in recorded.values()), "receipt has no recorded GRO/rx-gro-hw state")
    now = _offload(run, dev, tuple(SWITCHED))
    differ = {k: v for k, v in recorded.items() if now[k] != v}
    if differ:
        run(offload_set_argv(dev, differ), True)
        steps.append("restored " + ", ".join(k + " " + v for k, v in differ.items()))
    offload_after = _offload(run, dev, tuple(SWITCHED))
    wrong = [k for k in SWITCHED if offload_after[k] != recorded[k]]
    need(not wrong, "not restored to the recorded state: "
         + ", ".join(k + " " + offload_after[k] + " (recorded " + recorded[k] + ")" for k in wrong))
    need("qdisc ingress" not in out(["tc", "qdisc", "show", "dev", dev]), "ingress qdisc still present")
    need(IFB not in ifb_names(out(["ip", "-j", "link", "show", "type", "ifb"])), IFB + " still present")
    route_after = {"show": out(["ip", "-4", "route", "show", sg]), "get": normalize_route_get(out(["ip", "-4", "route", "get", sg]))}
    result = {"schema": "s2-netem-cleared-v2", "by": by, "steps": steps, "receipt_status": r.get("status"),
              "route_after": route_after, "route_unchanged": route_after == r.get("route_before"),
              "gro_before": recorded[GRO], "gro_after": offload_after[GRO],
              "rx_gro_hw_before": recorded[GRO_HW], "rx_gro_hw_after": offload_after[GRO_HW],
              "offload_after": offload_after,
              "qdisc_after": out(["tc", "qdisc", "show", "dev", dev]),
              "ifb_devices_after": ifb_names(out(["ip", "-j", "link", "show", "type", "ifb"])),
              "lsmod_after": parse_lsmod(out(["lsmod"]))}
    write(done, result, False)
    return result


def _cli_run(argv, check=True):
    import subprocess
    p = subprocess.run([str(a) for a in argv], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    out, err = p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
    if check and p.returncode:
        raise NetemError("command failed: " + " ".join(map(str, argv)) + ": " + err.strip()[:200])
    return p.returncode, out, err


def _cli_write(path, data, replace=False):
    import os
    p = Path(path)
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if replace else os.O_EXCL) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(p, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(data, indent=1, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())


def main(argv=None):
    a = argparse.ArgumentParser(description="S2 supplement netem (DC only)")
    sub = a.add_subparsers(dest="action", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--profile", required=True, choices=sorted(PROFILES))
    p.add_argument("--dev", required=True)
    p.add_argument("--sg", required=True)
    c = sub.add_parser("clear")
    c.add_argument("--receipt", required=True)
    s = sub.add_parser("status")
    s.add_argument("--dev", required=True)
    s.add_argument("--sg", required=True)
    args = a.parse_args(argv)
    try:
        if args.action == "plan":
            cmds = plan(args.dev, args.sg, args.profile)
            for k in ("modprobe", "gro_off", "apply", "evidence", "clear"):
                print("#", k)
                for argv_ in cmds[k]:
                    print(" ".join(argv_))
            return 0
        if args.action == "status":
            check_target(args.dev, args.sg)
            for argv_ in (["tc", "qdisc", "show", "dev", args.dev], ["tc", "filter", "show", "dev", args.dev, "ingress"],
                          ["ip", "-j", "link", "show", "type", "ifb"], ["ethtool", "-k", args.dev],
                          ["ip", "-4", "route", "get", args.sg], ["lsmod"]):
                print("$", " ".join(argv_))
                print(_cli_run(argv_, False)[1], end="")
            return 0
        result = clear(args.receipt, _cli_run, _cli_write, by="operator_or_watchdog")
        print("NETEM_CLEARED", json.dumps(result.get("steps")), "gro", result.get("gro_after"),
              "rx-gro-hw", result.get("rx_gro_hw_after"),
              "route_unchanged", result.get("route_unchanged"))
        return 0
    except (NetemError, OSError, ValueError, KeyError) as e:
        print("NETEM_ERROR " + str(e), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
