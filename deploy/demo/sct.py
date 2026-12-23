#!/usr/bin/env python3
"""sct - short, human-friendly commands for the Secure Chunk Transfer multi-host demo.

sct is a thin front end for demo.py. It adds no transfer behaviour of its own:
every transfer, check and clean-up is still done by demo.py, with the same
hosts file, pinned known_hosts and evidence rules.

Setup (once):  sct init      -> finds demo.py, hosts.json, known_hosts, the
                                public key and nats-server, then writes a config
Daily use:     sct doctor | sct prepare | sct run normal|attack|kill | sct hash
"""
import datetime
import glob
import json
import os
import shlex
import shutil
import subprocess
import sys

VERSION = "1.1.0"
CONFIG_KEYS = ["DEMO_DIR", "HOSTS", "KNOWN_HOSTS", "IDENTITY_PUBLIC", "DIST",
               "NATS_SERVER", "SOURCE", "KILL_AFTER_CHUNKS", "MTU_SERVICE"]
TTY = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
def c(code, s): return "\033[%sm%s\033[0m" % (code, s) if TTY else s
OK, BAD, WARN, BOLD = (lambda s: c("32", s)), (lambda s: c("31", s)), (lambda s: c("33", s)), (lambda s: c("1", s))
TICK, CROSS = OK("✓"), BAD("✗")

HELP_ROWS = [
    ("sct init", "find your demo files and write a config (run this first)"),
    ("sct doctor", "check that everything is ready (SSH key, every Receiver, disk)"),
    ("sct prepare [file]", "start the Sender and all Receivers and keep them waiting"),
    ("sct run normal", "send one file to every Receiver"),
    ("sct run attack", "agent a4 tampers with every chunk it uploads"),
    ("sct run kill", "the third Receiver (r3) is stopped mid-transfer"),
    ("sct hash [run-id]", "re-check SHA-256 on every machine, without demo.py"),
    ("sct status", "recent runs and their outcome"),
    ("sct discard", "cancel a prepared session"),
    ("sct config", "show the config in use"),
    ("sct clean-shell", 'open a shell with a plain "$" prompt (for screen recording)'),
]

# ---------------------------------------------------------------- config
def config_paths():
    p = []
    if os.environ.get("SCT_CONFIG"):
        p.append(os.environ["SCT_CONFIG"])
    p += [os.path.join(os.getcwd(), "sct.conf"),
          os.path.expanduser("~/.config/sct/sct.conf"), "/etc/sct.conf"]
    return p

def load_config(required=True):
    for path in config_paths():
        if os.path.isfile(path):
            cfg = {}
            with open(path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    cfg[k.strip()] = v.strip().strip('"')
            cfg["_path"] = path
            cfg.setdefault("DIST", os.path.join(cfg.get("DEMO_DIR", ""), "dist"))
            cfg.setdefault("KILL_AFTER_CHUNKS", "4")
            return cfg
    if required:
        print(BAD("no sct config found.") + " Run " + BOLD("sct init") + " first.")
        sys.exit(2)
    return None

def hosts_of(cfg):
    with open(cfg["HOSTS"], encoding="utf-8") as f:
        return json.load(f)["hosts"]

def local_host(cfg):
    hs = hosts_of(cfg)
    return next((h for h in hs if h.get("id") == "r1"), hs[0])

def records_dir(cfg):
    return os.path.join(local_host(cfg)["workdir"], "scenario-records")

LABELS = os.path.expanduser("~/.cache/sct/labels.json")

def label(h):
    try:
        with open(LABELS, encoding="utf-8") as f:
            name = json.load(f).get(h["id"])
        if name:
            return "%s (%s)" % (h["id"], name)
    except Exception:
        pass
    return "%s (%s)" % (h["id"], "Windows" if h.get("os") == "windows" else "Linux")

# ---------------------------------------------------------------- demo.py
def demo_args(cfg):
    return [sys.executable, os.path.join(cfg["DEMO_DIR"], "demo.py"),
            "--hosts", cfg["HOSTS"], "--known-hosts", cfg["KNOWN_HOSTS"],
            "--identity-public", cfg["IDENTITY_PUBLIC"], "--dist", cfg["DIST"]]

def demo(cfg, *args, capture=False):
    cmd = demo_args(cfg) + list(args)
    if capture:
        return subprocess.run(cmd, cwd=cfg["DEMO_DIR"], capture_output=True, text=True)
    return subprocess.call(cmd, cwd=cfg["DEMO_DIR"])

def prepared_exists(cfg):
    wd = local_host(cfg)["workdir"]
    return bool(glob.glob(os.path.join(wd, "prepared-current.json")) +
                glob.glob(os.path.join(wd, "*", "prepared-current.json")))

def receipts(cfg):
    rs = sorted(glob.glob(os.path.join(records_dir(cfg), "*.receipt.json")))
    return [r for r in rs if not r.endswith(".prepare.receipt.json")]

# ---------------------------------------------------------------- commands
def cmd_init(args):
    print(BOLD("sct init") + " - looking for your demo files\n")
    home = os.path.expanduser("~")
    def newest(pattern_list):
        found = []
        for pat in pattern_list:
            found += glob.glob(pat, recursive=True)
        found = [f for f in found if os.path.isfile(f)]
        return max(found, key=os.path.getmtime) if found else ""
    here = os.path.dirname(os.path.realpath(__file__))
    demo_py = (os.path.join(here, "demo.py") if os.path.isfile(os.path.join(here, "demo.py"))
               else newest([home + "/*/demo.py", home + "/*/*/demo.py", home + "/*/*/*/demo.py",
                            home + "/*/*/*/*/demo.py", home + "/*/*/*/*/*/demo.py", "/opt/*/demo.py",
                            "/opt/*/*/demo.py", "/opt/*/*/*/*/demo.py"]))
    d = {"DEMO_DIR": os.path.dirname(demo_py) if demo_py else ""}
    ups = []
    p = d["DEMO_DIR"]
    for _ in range(6):
        if not p:
            break
        ups.append(p)
        p = os.path.dirname(p)
    def near(names):
        for u in ups:
            for n in names:
                hit = sorted(glob.glob(os.path.join(u, n)))
                if hit:
                    return hit[0]
        return ""
    d["HOSTS"] = near(["hosts.json"])
    d["KNOWN_HOSTS"] = near(["known_hosts*"])
    d["IDENTITY_PUBLIC"] = near(["*.pub"]) or newest([home + "/.ssh/*.pub"])
    d["DIST"] = os.path.join(d["DEMO_DIR"], "dist") if d["DEMO_DIR"] else ""
    d["NATS_SERVER"] = ""
    if d["HOSTS"]:
        try:
            wd = local_host({"HOSTS": d["HOSTS"]})["workdir"]
            d["NATS_SERVER"] = next((x for x in [os.path.join(wd, "nats-server"),
                                                 shutil.which("nats-server") or ""] if x and os.path.isfile(x)), "")
        except Exception:
            pass
    d["SOURCE"] = ""
    d["KILL_AFTER_CHUNKS"] = "4"
    d["MTU_SERVICE"] = ""
    if shutil.which("systemctl"):
        try:
            units = subprocess.run(["systemctl", "list-unit-files", "--type=service", "--no-legend", "*mtu*"],
                                   capture_output=True, text=True, timeout=10).stdout.split()
            d["MTU_SERVICE"] = next((u for u in units if u.endswith(".service")), "")
        except Exception:
            pass
    explain = {
        "DEMO_DIR": "folder that contains demo.py",
        "HOSTS": "hosts.json (the Receivers)",
        "KNOWN_HOSTS": "pinned known_hosts file",
        "IDENTITY_PUBLIC": "public half of the SSH key used for the Receivers",
        "DIST": "folder with the built binaries",
        "NATS_SERVER": "nats-server executable",
        "SOURCE": "file to send (empty = demo.py's public test file)",
        "KILL_AFTER_CHUNKS": "chunks before r3 is stopped in 'sct run kill'",
        "MTU_SERVICE": "optional systemd unit to check in 'sct doctor' (empty = skip)",
    }
    interactive = sys.stdin.isatty() and "--yes" not in args
    must_exist = {"DEMO_DIR", "HOSTS", "KNOWN_HOSTS", "IDENTITY_PUBLIC", "DIST", "NATS_SERVER"}
    if interactive:
        print("  Press Enter to keep the value in [brackets], or type a new one.\n")
    for k in CONFIG_KEYS:
        print("  " + WARN(explain[k]))
        while interactive:
            v = os.path.expanduser(input("  %s [%s]: " % (BOLD(k), d[k])).strip()) or d[k]
            if k in must_exist and not os.path.exists(v):
                print("    " + CROSS + " not found: " + (v or "(empty)") + ", try again")
                continue
            if k == "SOURCE" and v and not os.path.isfile(v):
                print("    " + CROSS + " not a file: " + v + ", try again")
                continue
            if k == "KILL_AFTER_CHUNKS" and not v.isdigit():
                print("    " + CROSS + " must be a whole number, try again")
                continue
            if k == "MTU_SERVICE" and v and shutil.which("systemctl") and subprocess.run(
                    ["systemctl", "cat", v], capture_output=True).returncode != 0:
                print("    " + CROSS + " no such systemd unit: " + v + ", try again (or leave empty)")
                continue
            d[k] = v
            break
        if not interactive:
            print("  %s = %s" % (k, d[k] or "(empty)"))
        print()
    missing = [k for k in ["DEMO_DIR", "HOSTS", "KNOWN_HOSTS", "IDENTITY_PUBLIC", "DIST", "NATS_SERVER"]
               if not d[k] or not os.path.exists(d[k])]
    if missing:
        print("\n" + CROSS + " not found: " + ", ".join(missing) + ". Run 'sct init' again and type the paths.")
        return 1
    target = os.environ.get("SCT_CONFIG") or os.path.expanduser("~/.config/sct/sct.conf")
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "w", encoding="utf-8") as f:
        f.write("# sct config - written by 'sct init' on %s\n" % datetime.date.today())
        for k in CONFIG_KEYS:
            f.write("%s=%s\n" % (k, d[k]))
    os.chmod(target, 0o600)
    print("\n" + TICK + " config saved to " + target + "\n  next: " + BOLD("sct doctor"))
    return 0

def cmd_doctor(cfg):
    print(BOLD("doctor"))
    ok = True
    agent = subprocess.run(["ssh-add", "-l"], capture_output=True, text=True) if shutil.which("ssh-add") else None
    if agent and agent.returncode == 0:
        print("  %s SSH key available (agent)" % TICK)
    else:
        print("  %s no SSH key in the agent: start ssh-agent / turn on agent forwarding, then retry" % WARN("!"))
    r = demo(cfg, "check", capture=True)
    t = r.stdout + r.stderr
    try:
        hosts = json.loads(t[t.index("{"):])["hosts"]
        names = {}
        for hid in sorted(hosts):
            h = hosts[hid]
            if h.get("os") == "windows":
                b = str(h.get("build", "0"))
                names[hid] = "Windows 11" if b.isdigit() and int(b) >= 22000 else "Windows"
            else:
                names[hid] = str(h.get("distro", "linux")).capitalize()
            print("  %s %-18s %s" % (TICK if h.get("ok") else CROSS, "%s (%s)" % (hid, names[hid]),
                                     "reachable" if h.get("ok") else BAD("NOT reachable")))
            ok &= bool(h.get("ok"))
        try:
            os.makedirs(os.path.dirname(LABELS), exist_ok=True)
            with open(LABELS, "w", encoding="utf-8") as f:
                json.dump(names, f)
        except Exception:
            pass
    except Exception:
        print("  %s Receiver check failed:\n%s" % (CROSS, "\n".join("      " + l for l in t.strip().splitlines()[-5:])))
        ok = False
    free = shutil.disk_usage(local_host(cfg)["workdir"]).free / 2**30
    print("  %s disk: %.1f GB free" % (TICK if free >= 2 else CROSS, free))
    ok &= free >= 2
    if cfg.get("MTU_SERVICE"):
        active = subprocess.run(["systemctl", "is-active", "--quiet", cfg["MTU_SERVICE"]]).returncode == 0
        print("  %s %s %s" % (TICK if active else CROSS, cfg["MTU_SERVICE"], "active" if active else "NOT active"))
        ok &= active
    print("  %s %s" % (OK("●") if prepared_exists(cfg) else WARN("○"),
                       "a prepared session is waiting" if prepared_exists(cfg) else "no prepared session yet: 'sct prepare'"))
    print(OK("ready") if ok else BAD("not ready"))
    return 0 if ok else 1

def cmd_prepare(cfg, args):
    src = args[0] if args else cfg.get("SOURCE", "")
    extra = ["--source", src] if src else []
    return demo(cfg, "--present", "scenario", "prepare", "--nats-server", cfg["NATS_SERVER"], *extra)

def cmd_run(cfg, args):
    kinds = {"normal": ("normal", []), "attack": ("malicious", []), "malicious": ("malicious", []),
             "kill": ("kill-r3", ["--after-chunks", cfg["KILL_AFTER_CHUNKS"]]),
             "kill-r3": ("kill-r3", ["--after-chunks", cfg["KILL_AFTER_CHUNKS"]])}
    if not args or args[0] not in kinds:
        print("usage: sct run normal|attack|kill")
        return 2
    kind, extra = kinds[args[0]]
    if not prepared_exists(cfg):
        print(WARN("no prepared session: preparing first"))
        rc = cmd_prepare(cfg, [])
        if rc:
            return rc
    return demo(cfg, "--present", "scenario", kind, "--prepared", *extra, "--nats-server", cfg["NATS_SERVER"])

def cmd_hash(cfg, args):
    rs = receipts(cfg)
    if args:
        rs = [r for r in rs if os.path.basename(r).startswith(args[0])]
    else:
        normal = [r for r in rs if json.load(open(r)).get("scenario") == "normal"]
        rs = normal or rs
    if not rs:
        print("no matching run")
        return 1
    rec = json.load(open(rs[-1]))
    sid = os.path.basename(rs[-1]).split(".")[0]
    print(BOLD("independent SHA-256 check") + "  (scenario: %s, run %s)" % (rec.get("scenario"), sid))
    src = subprocess.check_output(["sha256sum", rec["source"]], text=True).split()[0]
    print("  %-16s %s" % ("source file", src))
    ssh_opts = ["-o", "UserKnownHostsFile=" + cfg["KNOWN_HOSTS"], "-o", "StrictHostKeyChecking=yes",
                "-o", "BatchMode=yes", "-o", "ConnectTimeout=15"]
    allok = True
    for h in hosts_of(cfg):
        lp = h["workdir"] + "/scenario-runs/" + sid + "/output.bin"
        wp = h["workdir"] + "\\scenario-runs\\" + sid + "\\output.bin"
        ssh = ["ssh"] + ssh_opts + ["-p", str(h.get("ssh_port", 22)), h.get("ssh_user", "root") + "@" + h["ssh_host"]]
        if h is local_host(cfg) or h.get("id") == local_host(cfg).get("id"):
            cmd = ["sha256sum", lp]
        elif h.get("os") == "windows":
            cmd = ssh + ['powershell -NoProfile -Command "(Get-FileHash -LiteralPath \'%s\' -Algorithm SHA256).Hash.ToLower()"' % wp]
        else:
            cmd = ssh + ["sha256sum " + shlex.quote(lp)]
        try:
            v = (subprocess.run(cmd, capture_output=True, text=True, timeout=180).stdout.split() or [""])[0]
        except Exception:
            v = ""
        if not v:
            expected_gap = rec.get("scenario") == "kill-r3" and h.get("id") == "r3"
            print("  %-16s %s" % (label(h), "no output file (expected: this Receiver was stopped)" if expected_gap else BAD("unavailable")))
            allok &= expected_gap
            continue
        same = v == src
        allok &= same
        print("  %-16s %s  %s" % (label(h), v, OK("✓ identical") if same else BAD("✗ DIFFERENT")))
    print(OK("all copies identical to the source") if allok else BAD("mismatch or missing copy"))
    return 0 if allok else 1

def cmd_status(cfg):
    print("  %-14s %-10s %-12s %s" % ("time (UTC)", "scenario", "outcome", "run id"))
    for r in receipts(cfg)[-8:]:
        d = json.load(open(r))
        sid = os.path.basename(r).split(".")[0]
        try:
            t = datetime.datetime.strptime(sid[:16], "%Y%m%dT%H%M%SZ").strftime("%d %b %H:%M")
        except Exception:
            t = "?"
        o = OK("as expected".ljust(12)) if d.get("expected_outcome") else BAD("FAILED".ljust(12))
        print("  %-14s %-10s %s %s" % (t, d.get("scenario", "?"), o, sid))
    print("  %s" % ("● a prepared session is waiting" if prepared_exists(cfg) else "○ no prepared session"))
    return 0

def cmd_config(cfg):
    print("config: " + cfg["_path"])
    for k in CONFIG_KEYS:
        print("  %-18s %s" % (k, cfg.get(k, "")))
    return 0

def cmd_clean_shell():
    if os.name == "nt" or not shutil.which("bash"):
        print("clean-shell needs bash")
        return 1
    print("\033[2J\033[Hplain prompt for recording; type 'exit' to leave")
    env = dict(os.environ, PS1="$ ", PROMPT_COMMAND="")
    os.execvpe("bash", ["bash", "--noprofile", "--norc", "-i"], env)

def main(argv):
    if not argv or argv[0] in ("help", "-h", "--help"):
        print(BOLD("sct") + " - Secure Chunk Transfer live demo  (v%s)\n" % VERSION)
        for cmd_, desc in HELP_ROWS:
            print("  " + BOLD(cmd_.ljust(20)) + " " + desc)
        print("\n'sct run' uses the prepared session if there is one; otherwise it prepares first.")
        print("Config: $SCT_CONFIG, ./sct.conf, ~/.config/sct/sct.conf or /etc/sct.conf")
        return 0
    cmd, args = argv[0], argv[1:]
    if cmd in ("--version", "version"):
        print("sct " + VERSION)
        return 0
    if cmd == "init":
        return cmd_init(args)
    if cmd == "clean-shell":
        return cmd_clean_shell()
    cfg = load_config()
    table = {"doctor": lambda: cmd_doctor(cfg), "prepare": lambda: cmd_prepare(cfg, args),
             "run": lambda: cmd_run(cfg, args), "hash": lambda: cmd_hash(cfg, args),
             "status": lambda: cmd_status(cfg), "config": lambda: cmd_config(cfg),
             "discard": lambda: demo(cfg, "scenario", "discard", "--nats-server", cfg["NATS_SERVER"])}
    if cmd not in table:
        print("unknown command '%s'. Try: sct help" % cmd)
        return 2
    return table[cmd]()

if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(130)
