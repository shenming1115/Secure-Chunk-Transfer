"""Display-only progress for demo.py. Importing this module performs no I/O.

Every public entry point is guarded: a display failure degrades live -> plain
-> off and never raises into the caller and never changes a return value.
Event logs are read append-only with plain reads (no lock, no write). The only
file this module writes is the optional console log: in live (or --present)
mode on a terminal, the tool's existing stdout output is appended byte for
byte to demo-console.json.log (0600) instead of being drawn over the panel.
Displayed text is redacted: IPv4/IPv6 addresses other than loopback, URLs and
credential-like key=value pairs never reach the terminal; --present also hides
paths, user names, host names and scenario directory names.
"""
import collections
import contextlib
import datetime as dt
import json
import os
from pathlib import Path
import re
import shutil
import sys
import threading
import time
import unicodedata

MODES = ("auto", "live", "plain", "off")
PLAIN_INTERVAL = 5.0
PANEL_INTERVAL = 1.0
RATE_WINDOW = 10.0
MAX_READ_PER_TICK = 16 << 20
MIB = 1 << 20
CONSOLE_LOG = "demo-console.json.log"
RECENT_SHOWN = 5
# Event classes that always keep a row in the recent-events area once seen.
CRITICAL = ("hash_mismatch", "quarantine", "receiver_unreachable", "lane_failed", "paused")

_IPV4 = re.compile(r"(?<![\d.])(?!127\.0\.0\.1(?![\d.]))\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
_IPV4_ANY = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
_IPV6 = re.compile(r"(?<![0-9A-Za-z:])(?:(?:[0-9A-Fa-f]{1,4}:){3,7}[0-9A-Fa-f]{1,4}"
                   r"|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{1,4})*::(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?)(?![0-9A-Za-z:])")
_URL = re.compile(r"\b[a-z][a-z0-9+.-]*://([^/\s:]*)\S*", re.I)
_CREDENTIAL = re.compile(r"(?i)\b(\w*(?:secret|token|password|passwd|credential|authorization|bearer|private|mac)\w*)\s*[=:]\s*\S+")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_POSIX_PATH = re.compile(r"(?<![\w.~])(?:~|\.{1,2})?(?:/[\w.@+%-]+){2,}/?")
_WINDOWS_PATH = re.compile(r"(?<![\w])(?:[A-Za-z]:|\\\\[\w.$-]+)(?:\\[^\s\\\"']*)+")
_SESSION_DIR = re.compile(r"\b\d{8}T\d{6}Z-[0-9a-f]{8}\b")
_USER_AT = re.compile(r"\b[\w.-]+@(?=[\w.<-])")
_LOG_FINALIZING = re.compile(r"\bLANE_FINALIZING receiver=(r[0-9]+)\b")
_LOG_AGENT = re.compile(r"agent summary agent=(\w+) state=(\w+) .*?completed=(\d+) .*?security_trust=([0-9.]+) operational_reliability=([0-9.]+)")
_COLORS = (("quarantined", "\x1b[1;31m"), ("deprioritized", "\x1b[33m"), ("failed", "\x1b[31m"))


def redact(text, limit=None):
    """Remove addresses, URLs, credential values and control bytes from display text."""
    text = _CONTROL.sub(" ", _ANSI.sub("", str(text)))
    text = _URL.sub(lambda m: m.group(0) if m.group(1) in ("127.0.0.1", "localhost") else "<url>", text)
    text = _CREDENTIAL.sub(lambda m: m.group(1) + "=<redacted>", text)
    text = _IPV6.sub("<ip>", _IPV4.sub("<ip>", text))
    if limit is not None and len(text) > limit:
        text = text[:max(0, limit - 1)] + "~"
    return text


def present_redact(text, sensitive=()):
    """Presentation mode: additionally hide every address, path, user/host name and scenario ID."""
    text = _CONTROL.sub(" ", _ANSI.sub("", str(text)))
    text = _URL.sub("<url>", text)
    text = _CREDENTIAL.sub(lambda m: m.group(1) + "=<redacted>", text)
    text = _WINDOWS_PATH.sub("<path>", text)
    text = _POSIX_PATH.sub("<path>", text)
    text = _SESSION_DIR.sub("<session>", text)
    text = _USER_AT.sub("<user>@", text)
    text = _IPV6.sub("<ip>", _IPV4_ANY.sub("<ip>", text))
    for value in sensitive:
        text = re.sub(r"(?<![\w.-])" + re.escape(value) + r"(?![\w-])", "<hidden>", text)
    return text


def os_label(os_name, distro=None, build=None):
    """Presentation OS name. Windows 11 still reports ProductName 'Windows 10', so use the build number."""
    if os_name == "windows":
        try:
            number = int(str(build).strip())
        except (TypeError, ValueError):
            return "Windows"
        return "Windows 11" if number >= 22000 else "Windows 10"
    if os_name == "linux":
        known = {"debian": "Debian", "ubuntu": "Ubuntu", "fedora": "Fedora", "rhel": "RHEL", "centos": "CentOS",
                 "rocky": "Rocky Linux", "almalinux": "AlmaLinux", "arch": "Arch Linux", "opensuse-leap": "openSUSE"}
        if isinstance(distro, str) and re.fullmatch(r"[A-Za-z0-9._-]{1,32}", distro):
            return known.get(distro.lower(), distro)
        return "Linux"
    return "?"


def display_width(text):
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 0 if unicodedata.combining(c) else 1 for c in text)


def clip(text, width):
    if width <= 0:
        return ""
    if display_width(text) <= width:
        return text
    out, used = [], 0
    for c in text:
        w = display_width(c)
        if used + w > width - 1:
            break
        out.append(c)
        used += w
    return "".join(out) + "~"


def colorize(line):
    """Live-only emphasis of agent/lane states; applied after clipping so widths stay exact."""
    for word, code in _COLORS:
        line = re.sub(r"\b" + word + r"\b", code + word + "\x1b[0m", line)
    return line


def fmt_duration(seconds):
    if seconds is None or seconds < 0 or seconds != seconds:
        return "--:--"
    seconds = int(round(seconds))
    hours, rest = divmod(seconds, 3600)
    return (f"{hours}:" if hours else "") + f"{rest // 60:02d}:{rest % 60:02d}"


def fmt_bytes(value):
    if value is None:
        return "-"
    if value >= 1 << 30:
        return f"{value / (1 << 30):.2f} GiB"
    if value >= MIB:
        return f"{value / MIB:.1f} MiB"
    if value >= 1024:
        return f"{value / 1024:.1f} KiB"
    return f"{value} B"


def fmt_rate(value):
    return "-" if value is None else f"{value / MIB:.1f} MiB/s"


def parse_time(value):
    try:
        value = re.sub(r"\.(\d{6})\d+", r".\1", str(value)).replace("Z", "+00:00")
        stamp = dt.datetime.fromisoformat(value)
        return stamp if stamp.tzinfo else stamp.replace(tzinfo=dt.timezone.utc)
    except (ValueError, TypeError):
        return None


def lane_of(event):
    metrics = event.get("metrics")
    if isinstance(metrics, dict) and isinstance(metrics.get("receiver_id"), str):
        return metrics["receiver_id"]
    return None


class _Lane:
    def __init__(self, lane_id):
        self.id = lane_id
        self.completed = set()
        self.rejected = 0
        self.hash_rejections = 0
        self.retransmits = 0
        self.timeouts = 0
        self.started = None
        self.ended = None
        self.status = "waiting"
        self.reason = ""
        self.paused = False
        self.finalizing_logged = False
        self.history = collections.deque()


class _Agent:
    def __init__(self, agent_id):
        self.id = agent_id
        self.security = None
        self.operational = None
        self.status = "-"
        self.completed = 0
        self.rejected = 0


class TransferModel:
    """Pure state derived from Coordinator events; no I/O."""

    def __init__(self, lane_ids, agent_ids, total_chunks, chunk_size, total_bytes):
        self.lane_ids, self.agent_ids = list(lane_ids), list(agent_ids)
        self.total_chunks = max(1, int(total_chunks))
        self.chunk_size = max(1, int(chunk_size))
        self.total_bytes = max(1, int(total_bytes))
        self.lanes = {rid: _Lane(rid) for rid in self.lane_ids}
        self.agents = {aid: _Agent(aid) for aid in self.agent_ids}
        # (sequence, stamp, text, category); trimmed by recent_view's selection, not by age.
        self.recent = collections.deque(maxlen=400)
        self.sequence = 0
        self.session_start = None
        self.session_final = None
        self.last_event = None
        self.events_seen = 0

    def _note(self, stamp, text, category="info"):
        self.sequence += 1
        self.recent.append((self.sequence, stamp or self.last_event, redact(text, 90), category))

    def recent_view(self, count=RECENT_SHOWN):
        """Newest events, but the latest of every critical class seen so far always keeps a row."""
        rows = list(self.recent)
        chosen = {}
        for row in reversed(rows):
            if row[3] in CRITICAL and row[3] not in chosen:
                chosen[row[3]] = row
        picked = sorted(chosen.values())[-count:]
        for row in reversed(rows):
            if len(picked) >= count:
                break
            if row not in picked:
                picked.append(row)
        return [(stamp, text) for _, stamp, text, _ in sorted(picked)]

    def _agent(self, agent_id):
        if not isinstance(agent_id, str) or not agent_id:
            return None
        if agent_id not in self.agents:
            if len(self.agents) >= 16:
                return None
            self.agents[agent_id] = _Agent(agent_id)
        return self.agents[agent_id]

    def lane_bytes(self, lane):
        return min(len(lane.completed) * self.chunk_size, self.total_bytes)

    def feed(self, event):
        if not isinstance(event, dict):
            return
        self.events_seen += 1
        kind = event.get("type")
        stamp = parse_time(event.get("timestamp"))
        if stamp is not None and (self.last_event is None or stamp > self.last_event):
            self.last_event = stamp
        lane = self.lanes.get(lane_of(event))
        agent = self._agent(event.get("agent_id"))
        metrics = event.get("metrics") if isinstance(event.get("metrics"), dict) else {}
        status, reason = event.get("status"), event.get("reason") or ""
        if kind == "multi_receiver_session":
            self.session_start = stamp
            self._note(stamp, f"session started: {len(self.lane_ids)} receiver lanes")
        elif kind == "assignment" and lane is not None:
            if lane.started is None:
                lane.started = stamp
            if lane.status == "waiting":
                lane.status = "transferring"
            if isinstance(event.get("attempt"), int) and event["attempt"] > 1:
                lane.retransmits += 1
        elif kind == "result" and lane is not None:
            if lane.started is None:
                lane.started = stamp
            if status == "completed":
                index = event.get("chunk_index", 0)
                if isinstance(index, int) and 0 <= index < self.total_chunks:
                    lane.completed.add(index)
                if agent is not None:
                    agent.completed += 1
                if stamp is not None:
                    lane.history.append((stamp, len(lane.completed)))
            elif status == "rejected":
                lane.rejected += 1
                hashed = "hash_mismatch" in reason
                lane.hash_rejections += hashed
                if agent is not None:
                    agent.rejected += 1
                self._note(stamp, f"{lane.id} chunk {event.get('chunk_index', 0)} rejected from {event.get('agent_id', '?')} ({reason})",
                           "hash_mismatch" if hashed else "rejected")
            if lane.status in ("waiting", "transferring") and len(lane.completed) >= self.total_chunks:
                lane.status = "finalizing"
            elif lane.status == "waiting":
                lane.status = "transferring"
        elif kind == "timeout" and lane is not None:
            lane.timeouts += 1
            self._note(stamp, f"{lane.id} chunk {event.get('chunk_index', 0)} lease timeout ({event.get('agent_id', '?')}), {status or 'requeued'}", "timeout")
        elif kind in ("receiver_lane_paused", "receiver_lane_resumed") and lane is not None:
            lane.paused = kind == "receiver_lane_paused"
            self._note(stamp, f"{lane.id} lane {'paused' if lane.paused else 'resumed'}" + (f" ({reason})" if reason else ""),
                       "paused" if lane.paused else "info")
        elif kind == "receiver_lane_final" and lane is not None:
            lane.status = "verified" if status == "verified" else "failed"
            lane.reason = reason if lane.status == "failed" else ""
            lane.ended = stamp
            lane.paused = False
            category = "info" if lane.status == "verified" else "receiver_unreachable" if reason == "receiver_unreachable" else "lane_failed"
            self._note(stamp, f"{lane.id} lane " + ("verified (whole-file hash confirmed)" if lane.status == "verified" else f"FAILED: {reason or 'unknown'}"), category)
        elif kind == "multi_receiver_final":
            self.session_final = (status, metrics.get("verified_receivers"), metrics.get("receivers"))
            self._note(stamp, f"session {status}: {metrics.get('verified_receivers', '?')}/{metrics.get('receivers', '?')} receivers verified")
        elif kind == "agent_trust_snapshot" and agent is not None:
            agent.security = metrics.get("security_trust", agent.security)
            agent.operational = metrics.get("operational_reliability", agent.operational)
            agent.status = status or agent.status
        elif kind == "agent_state_transition" and agent is not None:
            agent.security = metrics.get("security_trust", agent.security)
            agent.operational = metrics.get("operational_reliability", agent.operational)
            agent.status = status or agent.status
            self._note(stamp, f"{agent.id} {metrics.get('from', '?')} -> {status} ({reason})",
                       "quarantine" if status == "quarantined" else "agent_state")
        elif kind == "quarantine" and agent is not None:
            agent.status = "quarantined"
            self._note(stamp, f"{agent.id} quarantined ({reason})" + (f" on {lane.id}" if lane else ""), "quarantine")
        elif kind in ("capability_rejection", "agent_identity_rejection", "unrouted_result"):
            self._note(stamp, f"{kind.replace('_', ' ')} {event.get('agent_id', '')} ({reason})", "rejected")

    def feed_log_line(self, line, stamp=None):
        found = _LOG_FINALIZING.search(line)
        if found and found[1] in self.lanes:
            lane = self.lanes[found[1]]
            if not lane.finalizing_logged:
                lane.finalizing_logged = True
                if lane.status not in ("verified", "failed"):
                    lane.status = "finalizing"
                self._note(stamp, f"{lane.id} finalizing: verifying whole file (LANE_FINALIZING)")
            return
        found = _LOG_AGENT.search(line)
        if found:
            agent = self._agent(found[1])
            if agent is not None:
                agent.status = found[2]
                agent.security, agent.operational = float(found[4]), float(found[5])

    def lane_rate(self, lane, now):
        """Bytes/s over the last RATE_WINDOW seconds of event time; 0 when stalled."""
        history = lane.history
        while len(history) > 1 and (now - history[0][0]).total_seconds() > RATE_WINDOW:
            history.popleft()
        if not history:
            return None
        first_time, first_count = history[0]
        span = max((now - first_time).total_seconds(), 1.0)
        return (len(lane.completed) - first_count) * self.chunk_size / span

    def lane_view(self, lane, now):
        done = len(lane.completed)
        state = lane.status
        if state in ("transferring", "waiting") and lane.paused:
            state = "paused"
        rate = self.lane_rate(lane, now) if state in ("transferring", "paused") else None
        remaining = self.total_bytes - self.lane_bytes(lane)
        eta = remaining / rate if rate and rate > 0 and state == "transferring" else None
        if state == "finalizing":
            eta = None
        start = lane.started or self.session_start
        end = lane.ended or now
        elapsed = (end - start).total_seconds() if start else None
        average = self.lane_bytes(lane) / elapsed if elapsed and elapsed > 0 else None
        return {"id": lane.id, "done": done, "total": self.total_chunks, "fraction": min(1.0, done / self.total_chunks),
                "state": state, "reason": redact(lane.reason, 40), "rate": rate, "eta": eta, "elapsed": elapsed,
                "average": average, "rejected": lane.rejected, "hash_rejections": lane.hash_rejections,
                "retransmits": lane.retransmits, "timeouts": lane.timeouts,
                "finalizing_source": "LANE_FINALIZING" if lane.finalizing_logged else "inferred"}

    def snapshot(self, now):
        lanes = [self.lane_view(self.lanes[rid], now) for rid in self.lane_ids]
        done = sum(v["done"] for v in lanes)
        return {"lanes": lanes, "agents": [vars(self.agents[a]).copy() for a in self.agents],
                "recent": self.recent_view(), "fraction": done / (self.total_chunks * max(1, len(lanes))),
                "all_terminal": all(v["state"] in ("verified", "failed") for v in lanes),
                "transfer_done": all(v["state"] in ("verified", "failed", "finalizing") for v in lanes),
                "session_final": self.session_final, "events": self.events_seen}


class _Tail:
    """Append-only reader: open, seek, read, close. Never locks or writes."""

    def __init__(self, path):
        self.path, self.offset, self.partial = Path(path), 0, b""

    def lines(self, limit=MAX_READ_PER_TICK):
        try:
            with open(self.path, "rb") as stream:
                size = os.fstat(stream.fileno()).st_size
                if size < self.offset:
                    self.offset, self.partial = 0, b""
                stream.seek(self.offset)
                data = stream.read(limit)
        except FileNotFoundError:
            return []
        self.offset += len(data)
        data = self.partial + data
        parts = data.split(b"\n")
        self.partial = parts.pop()
        return [p for p in parts if p.strip()]


# -------------------------------------------------------------------- rendering

class _Glyphs:
    def __init__(self, unicode_ok):
        if unicode_ok:
            self.ok, self.fail, self.run, self.wait = "✓", "✗", "…", "·"
            self.spin = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
            self.full, self.empty, self.arrow = "█", "░", "▶"
        else:
            self.ok, self.fail, self.run, self.wait = "OK", "X", "..", "."
            self.spin = "|/-\\"
            self.full, self.empty, self.arrow = "#", "-", ">"


def bar(fraction, width, glyphs):
    width = max(1, width)
    filled = int(round(max(0.0, min(1.0, fraction)) * width))
    return glyphs.full * filled + glyphs.empty * (width - filled)


def _score(value):
    return "-" if value is None else f"{float(value):.2f}"


def agent_text(agent, compact=False):
    """e.g. 'a4 S 0.23 O 1.00 quarantined 66 done 3 rejected'."""
    text = f"{agent['id']} S {_score(agent['security'])} O {_score(agent['operational'])} {agent['status']}"
    if compact:
        return text
    return text + f" {agent['completed']} done" + (f" {agent['rejected']} rejected" if agent["rejected"] else "")


def render_panel(snap, width, rows, glyphs, elapsed, phase_label, spin, labels=None):
    """Return display lines for the live transfer panel (pure).

    Height priority: header and lanes always; the recent-events area keeps at least
    its header plus one row (critical classes first); agents shrink to one line first.
    """
    labels = labels or {}
    compact = width < 72
    head = [f"{spin} {phase_label}  total {snap['fraction'] * 100:5.1f}%  elapsed {fmt_duration(elapsed)}  events {snap['events']}"]
    pad = max(display_width(labels.get(lane["id"], lane["id"])) for lane in snap["lanes"]) if snap["lanes"] else 2
    states = []
    for lane in snap["lanes"]:
        state = lane["state"]
        if state == "failed":
            states.append("failed: " + (lane["reason"] or "unknown"))
        elif state == "finalizing":
            states.append("finalizing: verifying whole file" + ("" if lane["finalizing_source"] == "LANE_FINALIZING" else " (inferred)"))
        else:
            states.append(state)
    # The bar gives up columns first so long labels (--present) keep the state text readable; when even
    # the shortest bar cannot fit, lanes switch to the compact row instead of clipping the state.
    longest = max((display_width(s) for s in states), default=0)
    # A full lane row is pad + 45 + bar + state columns and must fit in width - 1.
    bar_width = max(8, min(20, width - 1 - (pad + 45 + longest)))
    lane_compact = compact or width - 1 < pad + 53 + longest
    for lane, state_text in zip(snap["lanes"], states):
        name = labels.get(lane["id"], lane["id"])
        name += " " * (pad - display_width(name))
        counts = f"{lane['done']}/{lane['total']}"
        pct = f"{lane['fraction'] * 100:5.1f}%"
        if lane_compact:
            speed = f"{fmt_rate(lane['rate'])} ETA {fmt_duration(lane['eta'])} " if lane["rate"] else ""
            head.append(f" {name} {pct} {counts} {speed}{state_text}")
        else:
            head.append(f" {name} {bar(lane['fraction'], bar_width, glyphs)} {counts:>11} {pct} {fmt_rate(lane['rate']):>11} "
                        f"ETA {fmt_duration(lane['eta'])}  {state_text}")
    texts = [agent_text(agent, compact) for agent in snap["agents"]]
    agents_full = [] if not texts else ([" agents  " + " | ".join(texts)] if compact
                                        else [" agents  " + "   ".join(texts[i:i + 2]) for i in range(0, len(texts), 2)])
    agents_short = [" agents  " + " | ".join(agent_text(a, True) for a in snap["agents"])] if texts else []
    recent = [("  " + (stamp.strftime("%H:%M:%S") + " " if stamp else "") + text) for stamp, text in snap["recent"]]
    recent = recent[-(3 if compact else RECENT_SHOWN):] or ["  (none yet)"]
    limit = max(4, rows - 2)
    agents = agents_full
    if len(head) + len(agents) + 1 + len(recent) > limit:
        agents = agents_short
    room = limit - len(head) - len(agents) - 1
    if room < 1:
        agents = []
        room = limit - len(head) - 1
    if room < len(recent):
        recent = recent[-max(1, room):]
    lines = head + agents + [" recent events:"] + recent
    return [clip(line, width - 1) for line in lines[:max(limit, len(head) + 2)]]


def plain_transfer_line(snap, elapsed, phase_label, labels=None):
    labels = labels or {}
    parts = [f"{phase_label} {fmt_duration(elapsed)} total {snap['fraction'] * 100:.1f}%"]
    for lane in snap["lanes"]:
        text = f"{labels.get(lane['id'], lane['id'])} {lane['done']}/{lane['total']} {lane['fraction'] * 100:.0f}% {lane['state']}"
        if lane["state"] == "failed":
            text += ":" + (lane["reason"] or "unknown")
        if lane["rate"]:
            text += " " + fmt_rate(lane["rate"])
        if lane["eta"] is not None:
            text += " eta " + fmt_duration(lane["eta"])
        parts.append(text)
    return " | ".join(parts)


class _Phase:
    def __init__(self, owner, name):
        self.owner, self.name = owner, name
        self.started = time.monotonic()
        self.failed = None
        self.hosts = collections.OrderedDict()

    def done(self, code=0):
        """Record a nonzero tool return code as a visible failure (display only)."""
        try:
            if type(code) is int and code != 0:
                self.failed = f"exit {code}"
        except Exception:
            pass

    def __enter__(self):
        self.owner._call("_phase_start", self)
        return self

    def __exit__(self, kind, value, traceback):
        if kind is not None:
            self.failed = "interrupted" if issubclass(kind, KeyboardInterrupt) else kind.__name__
        self.owner._call("_phase_end", self)
        return False


class _FileBatch:
    def __init__(self, owner, host_id, paths):
        self.owner, self.host_id, self.paths = owner, host_id, list(paths)

    def __enter__(self):
        self.owner._call("_files_start", self.host_id, self.paths)
        return self

    def __exit__(self, kind, value, traceback):
        self.owner._call("_files_end", self.host_id, kind is None)
        return False


class _Transfer:
    def __init__(self, owner, work, lane_ids, agent_ids, dashboard):
        self.owner, self.work, self.lane_ids, self.agent_ids, self.dashboard = owner, Path(work), lane_ids, agent_ids, dashboard

    def __enter__(self):
        self.owner._call("_transfer_start", self)
        return self

    def __exit__(self, kind, value, traceback):
        self.owner._call("_transfer_end", kind)
        return False


class Progress:
    """Facade used by demo.py. Methods never raise and never return data used by the caller."""

    def __init__(self, mode="auto", stream=None, clock=time.monotonic, interval=0.25, present=False):
        self.stream = stream if stream is not None else sys.stderr
        self.clock, self.interval = clock, interval
        self.lock = threading.RLock()
        self.mode = self._resolve(mode)
        self.present = bool(present)
        encoding = (getattr(self.stream, "encoding", None) or "").lower().replace("-", "")
        self.glyphs = _Glyphs(self.mode == "live" and "utf8" in encoding)
        self.phase = None
        self.transfer = None
        self.model = None
        self.live_lines = 0
        self.spin_index = 0
        self.last_plain = 0.0
        self.last_ingest = 0.0
        self.phase_label = "transfer"
        self.transfer_phase = None
        self.thread = None
        self.stop_event = threading.Event()
        self.saved_streams = None
        self.closed = False
        self.errors = 0
        self.partial_output = False
        self.labels = {}
        self.sensitive = []
        self.divert = False
        self.passing = 0
        self.console_path = None
        self.console_fallback = None
        self.console_buffer = []
        self.console_file = None
        self.console_used = False

    # ------------------------------------------------------------ setup
    def _resolve(self, mode):
        if mode not in MODES:
            mode = "auto"
        if mode == "auto":
            try:
                tty = self.stream.isatty() and os.environ.get("TERM", "xterm") != "dumb"
            except Exception:
                tty = False
            mode = "live" if tty else "plain"
        return mode

    def _call(self, name, *args):
        if self.mode == "off" or self.closed:
            return None
        try:
            with self.lock:
                return getattr(self, name)(*args)
        except Exception as error:
            self._degrade(error)
            return None

    def _degrade(self, error):
        try:
            with self.lock:
                self.errors += 1
                previous = self.mode
                if previous == "live":
                    self._clear_live()
                    self._write("\x1b[?25h")
                    self.mode = "plain"
                    self.glyphs = _Glyphs(False)
                    if not self.present:
                        self._restore_streams()
                    self._line(f"progress display error ({type(error).__name__}); continuing with plain output")
                else:
                    self.mode = "off"
                    self._restore_streams()
        except Exception:
            self.mode = "off"

    def _ensure_thread(self):
        if self.thread is None and self.mode != "off":
            if self.mode == "live" or self.present:
                self._install_streams()
            if self.mode == "live":
                self._write("\x1b[?25l")
            self.thread = threading.Thread(target=self._loop, name="demo-progress", daemon=True)
            self.thread.start()

    def _install_streams(self):
        if self.saved_streams is not None:
            return
        self.saved_streams = (sys.stdout, sys.stderr)
        try:
            stdout_tty = sys.stdout.isatty()
        except Exception:
            stdout_tty = False
        # Redirected stdout is left verbatim: only a terminal stdout is moved into the console log.
        self.divert = stdout_tty
        sys.stdout = _Proxy(sys.stdout, self, "out")
        sys.stderr = _Proxy(sys.stderr, self, "err")

    def _restore_streams(self):
        if self.console_buffer or self.console_file is not None:
            self._console_finish()
        self.divert = False
        if self.saved_streams is not None:
            out, err = self.saved_streams
            if isinstance(sys.stdout, _Proxy):
                sys.stdout = out
            if isinstance(sys.stderr, _Proxy):
                sys.stderr = err
            self.saved_streams = None

    # ------------------------------------------------------------ console log (existing stdout, verbatim)
    def _console_write(self, text):
        self.console_used = True
        if self.console_path is None:
            self.console_buffer.append(text)
            return
        if self.console_file is None:
            self.console_file = _open_append_private(self.console_path)
            for pending in self.console_buffer:
                self.console_file.write(pending.encode("utf-8", "surrogateescape"))
            self.console_buffer = []
        self.console_file.write(text.encode("utf-8", "surrogateescape"))
        self.console_file.flush()

    def _console_finish(self):
        """Flush and close; nothing is ever dropped: without a usable file the text goes to stdout."""
        if self.console_path is None and self.console_buffer and self.console_fallback is not None:
            self.console_path = self.console_fallback
        try:
            if self.console_buffer and self.console_path is not None:
                self._console_write("")
        except Exception:
            pass
        if self.console_buffer:
            target = self.saved_streams[0] if self.saved_streams else sys.__stdout__
            target.write("".join(self.console_buffer))
            target.flush()
            self.console_buffer = []
            self.console_path = None
        if self.console_file is not None:
            try:
                self.console_file.close()
            finally:
                self.console_file = None

    def _set_console_log(self, path, fallback):
        if fallback:
            self.console_fallback = Path(path)
        elif self.console_path is None or self.console_path != Path(path):
            if self.console_file is not None:
                self.console_file.close()
                self.console_file = None
            self.console_path = Path(path)
            if self.console_buffer:
                self._console_write("")

    # ------------------------------------------------------------ output primitives
    def _write(self, text):
        self.stream.write(text)
        self.stream.flush()

    def _redact(self, text, limit=None):
        if self.present:
            text = present_redact(text, self.sensitive)
            return text if limit is None or len(text) <= limit else text[:limit - 1] + "~"
        return redact(text, limit)

    def label(self, host_id):
        return self.labels.get(host_id, host_id) if self.present else host_id

    def _line(self, text):
        """A permanent line above the live area (plain: timestamped, no ANSI)."""
        text = self._redact(text)
        if self.mode == "live":
            self._clear_live()
            if self.partial_output:
                self._write("\n")
                self.partial_output = False
            # Permanent lines may wrap; only the redrawn live area must fit one row per line.
            self._write(text + "\n")
            self._draw()
        elif self.mode == "plain":
            self._write(f"[demo {time.strftime('%H:%M:%S')}] {text}\n")

    def _size(self):
        size = shutil.get_terminal_size((80, 24))
        return max(20, size.columns), max(6, size.lines)

    def _clear_live(self):
        if self.mode == "live" and self.live_lines:
            self._write("\r" + (f"\x1b[{self.live_lines - 1}A" if self.live_lines > 1 else "") + "\x1b[J")
            self.live_lines = 0

    def _panel_labels(self):
        return {rid: self.label(rid) for rid in (self.transfer.lane_ids if self.transfer else [])}

    def _frame(self):
        width, rows = self._size()
        spin = self.glyphs.spin[self.spin_index % len(self.glyphs.spin)]
        if self.transfer is not None and self.model is not None:
            lines = render_panel(self.model.snapshot(dt.datetime.now(dt.timezone.utc)), width, rows, self.glyphs,
                                 self.clock() - self.transfer_started, self.phase_label, spin, self._panel_labels())
            return [clip(self._redact(line), width - 1) for line in lines]
        if self.phase is None:
            return []
        lines = [f"{spin} {self.phase.name}  {fmt_duration(self.clock() - self.phase.started)}"]
        for host_id, row in self.phase.hosts.items():
            lines.append("   " + self._host_text(host_id, row, spin))
        return [clip(self._redact(line), width - 1) for line in lines[:max(2, rows - 2)]]

    def _host_text(self, host_id, row, spin):
        mark = {"ok": self.glyphs.ok, "fail": self.glyphs.fail, "run": spin, "wait": self.glyphs.wait}.get(row["state"], "?")
        text = f"{mark} {self.label(host_id)} {row['detail']}".rstrip()
        if row.get("files_total"):
            elapsed = (row.get("finished") or self.clock()) - row["started"]
            rate = row["bytes_done"] / elapsed if elapsed > 0 and row["bytes_done"] else None
            text += (f"  files {row['files_done']}/{row['files_total']}  {fmt_bytes(row['bytes_done'])}/{fmt_bytes(row['bytes_total'])}"
                     + (f"  {fmt_rate(rate)}" if rate and row["state"] != "run" else "")
                     + ("" if row["state"] != "run" else f"  {fmt_duration(elapsed)}"))
        return text

    def _draw(self):
        # Never draw over a caller line that has not ended yet (print writes text and a newline separately).
        if self.mode != "live" or self.partial_output:
            return
        lines = self._frame()
        if not lines and not self.live_lines:
            return
        out = "\r" + (f"\x1b[{self.live_lines - 1}A" if self.live_lines > 1 else "")
        out += "\n".join(colorize(line) + "\x1b[K" for line in lines) + "\x1b[J"
        self._write(out)
        self.live_lines = len(lines)

    # ------------------------------------------------------------ background loop
    def _loop(self):
        while not self.stop_event.wait(self.interval):
            try:
                with self.lock:
                    if self.closed or self.mode == "off":
                        return
                    self._tick()
            except Exception as error:
                self._degrade(error)

    def _tick(self):
        now = self.clock()
        self.spin_index += 1
        if self.transfer is not None and now - self.last_ingest >= PANEL_INTERVAL:
            self.last_ingest = now
            self._ingest()
            self._transfer_transitions()
        if self.mode == "live":
            if self.transfer is None or self.spin_index % 2 == 0:
                self._draw()
        elif self.mode == "plain" and now - self.last_plain >= PLAIN_INTERVAL:
            self.last_plain = now
            self._plain_heartbeat()

    def _plain_heartbeat(self):
        if self.transfer is not None and self.model is not None:
            snap = self.model.snapshot(dt.datetime.now(dt.timezone.utc))
            self._line(plain_transfer_line(snap, self.clock() - self.transfer_started, self.phase_label, self._panel_labels()))
        elif self.phase is not None:
            running = [f"{self.label(h)}: {r['detail']}" for h, r in self.phase.hosts.items() if r["state"] == "run"]
            self._line(f"{self.phase.name} running {fmt_duration(self.clock() - self.phase.started)}"
                       + (" (" + "; ".join(running) + ")" if running else ""))

    # ------------------------------------------------------------ phases and hosts
    def _phase_start(self, phase):
        self._ensure_thread()
        self.phase = phase
        self.last_plain = self.clock()
        self._line(f"{self.glyphs.arrow} {phase.name}")

    def _phase_end(self, phase):
        subphase = self.transfer_phase is not None
        if subphase:
            self._close_transfer_phase(phase.failed)
        elapsed = self.clock() - phase.started
        if self.phase is phase:
            self.phase = None
        mark = self.glyphs.fail if phase.failed else self.glyphs.ok
        if phase.failed:
            for row in phase.hosts.values():
                if row["state"] == "run":
                    row["state"] = "fail"
        if self.mode == "plain":
            for host_id, row in phase.hosts.items():
                self._line("   " + self._host_text(host_id, row, "").replace("  ", " "))
        else:
            self._clear_live()
            for host_id, row in phase.hosts.items():
                self._write(self._redact("   " + self._host_text(host_id, row, self.glyphs.run)) + "\n")
        if not subphase:
            self._line(f"{mark} {phase.name} {elapsed:.1f}s" + (f" ({phase.failed})" if phase.failed else ""))

    def _host(self, host_id, state, detail):
        if self.phase is None:
            return
        row = self.phase.hosts.setdefault(host_id, {"state": "wait", "detail": "", "started": self.clock()})
        if state == "run" and row["state"] != "run":
            row["started"] = self.clock()
        row["state"] = state
        row["detail"] = self._redact(detail, 60)
        if state in ("ok", "fail"):
            row["finished"] = self.clock()
        if self.mode == "plain" and state == "fail":
            self._line(f"   {self.glyphs.fail} {self.label(host_id)} {row['detail']}")

    def _host_os(self, host_id, os_name, distro, build):
        if isinstance(host_id, str) and re.fullmatch(r"r[0-9]{1,2}", host_id):
            self.labels[host_id] = f"{host_id} ({os_label(os_name, distro, build)})"

    def _set_sensitive(self, values):
        clean = {str(v) for v in values if isinstance(v, str) and len(v) >= 3 and not re.fullmatch(r"r[0-9]{1,2}", v)}
        self.sensitive = sorted(clean, key=len, reverse=True)

    def _files_start(self, host_id, paths):
        if self.phase is None:
            return
        total = 0
        for path in paths:
            total += os.stat(path).st_size
        row = self.phase.hosts.setdefault(host_id, {"state": "wait", "detail": ""})
        row.update(state="run", detail="uploading", started=self.clock(), finished=None,
                   files_total=len(paths), files_done=0, bytes_total=total, bytes_done=0)

    def _file_done(self, host_id, path):
        row = self.phase.hosts.get(host_id) if self.phase else None
        if row and row.get("files_total"):
            row["files_done"] = min(row["files_total"], row["files_done"] + 1)
            row["bytes_done"] = min(row["bytes_total"], row["bytes_done"] + os.stat(path).st_size)

    def _files_end(self, host_id, ok):
        row = self.phase.hosts.get(host_id) if self.phase else None
        if not row or not row.get("files_total"):
            return
        row["finished"] = self.clock()
        if ok:
            row.update(files_done=row["files_total"], bytes_done=row["bytes_total"], state="run", detail="uploaded; verifying SHA-256")
        else:
            row.update(state="fail", detail="upload failed")

    # ------------------------------------------------------------ transfer panel
    def _transfer_start(self, transfer):
        self._ensure_thread()
        self.transfer = transfer
        self.transfer_started = self.clock()
        self.events = _Tail(transfer.work / "events.jsonl")
        self.logs = [_Tail(transfer.work / ("coordinator" + suffix)) for suffix in (".stderr.log", ".stdout.log")]
        self.model = None
        self.phase_label = "transfer"
        self.transfer_phase = None
        if transfer.dashboard:
            self._line("live dashboard: available through the operator's SSH tunnel" if self.present else
                       "live dashboard: ssh -L 8788:127.0.0.1:8788 <DC-SSH-account> then open http://127.0.0.1:8788/")

    def _load_model(self):
        manifest = json.loads((self.transfer.work / "manifest.json").read_text(encoding="utf-8"))
        self.model = TransferModel(self.transfer.lane_ids, self.transfer.agent_ids, manifest["total_chunks"],
                                   manifest["chunk_size"], manifest["total_file_size"])

    def _ingest(self):
        if self.model is None:
            if not (self.transfer.work / "manifest.json").is_file():
                return
            self._load_model()
        for raw in self.events.lines():
            try:
                event = json.loads(raw)
            except ValueError:
                continue
            self.model.feed(event)
        for tail in self.logs:
            for raw in tail.lines(1 << 20):
                line = raw.decode("utf-8", "replace")
                if "LANE_FINALIZING" in line or "agent summary" in line:
                    self.model.feed_log_line(line, dt.datetime.now(dt.timezone.utc))

    def _transfer_transitions(self):
        if self.model is None:
            return
        snap = self.model.snapshot(dt.datetime.now(dt.timezone.utc))
        if self.phase_label == "transfer" and snap["transfer_done"] and not snap["all_terminal"]:
            elapsed = self.clock() - self.transfer_started
            self._line(f"{self.glyphs.ok} transfer {elapsed:.1f}s (all chunks verified on every live lane)")
            self.phase_label = "finalizing"
            self.transfer_phase = self.clock()
            self._line(f"{self.glyphs.arrow} finalizing")
            for lane in snap["lanes"]:
                if lane["state"] == "finalizing":
                    self._line(f"   {self.label(lane['id'])} finalizing: verifying whole file...")

    def _close_transfer_phase(self, failed):
        elapsed = self.clock() - self.transfer_phase
        mark = self.glyphs.fail if failed else self.glyphs.ok
        self._line(f"{mark} finalizing {elapsed:.1f}s" + (f" ({failed})" if failed else ""))
        self.transfer_phase = None

    def _transfer_end(self, kind):
        try:
            self._ingest()
            self._transfer_transitions()
        finally:
            if self.mode == "live":
                self._clear_live()
                if self.model is not None:
                    snap = self.model.snapshot(dt.datetime.now(dt.timezone.utc))
                    for line in render_panel(snap, self._size()[0], 60, self.glyphs, self.clock() - self.transfer_started,
                                             self.phase_label, " ", self._panel_labels())[:1 + len(snap["lanes"])]:
                        self._write(self._redact(line) + "\n")
            elif self.mode == "plain" and self.model is not None:
                snap = self.model.snapshot(dt.datetime.now(dt.timezone.utc))
                self._line(plain_transfer_line(snap, self.clock() - self.transfer_started, self.phase_label, self._panel_labels()))
            self.transfer = None

    # ------------------------------------------------------------ summary
    def _summary(self, work, lane_ids, agent_ids):
        work = Path(work)
        report = {}
        if (work / "demo-report.json").is_file():
            report = json.loads((work / "demo-report.json").read_text(encoding="utf-8"))
        if self.model is None and (work / "manifest.json").is_file():
            self.transfer = _Transfer(self, work, lane_ids, agent_ids, False)
            self.events = _Tail(work / "events.jsonl")
            self.logs = [_Tail(work / ("coordinator" + s)) for s in (".stderr.log", ".stdout.log")]
            self._ingest()
            self.transfer = None
        for name in ("coordinator.stderr.log", "coordinator.stdout.log"):
            if self.model is not None and (work / name).is_file():
                for raw in _Tail(work / name).lines(64 << 20):
                    line = raw.decode("utf-8", "replace")
                    if "agent summary" in line:
                        self.model.feed_log_line(line)
        labels = {rid: self.label(rid) for rid in lane_ids}
        for line in summary_lines(self.model, report, lane_ids, work, labels, self.present):
            self._line(line)

    # ------------------------------------------------------------ public API
    def stage(self, name):
        return _Phase(self, name)

    def host(self, host_id, state, detail=""):
        self._call("_host", host_id, state, detail)

    def host_os(self, host_id, os_name, distro=None, build=None):
        self._call("_host_os", host_id, os_name, distro, build)

    def sensitive_values(self, values):
        self._call("_set_sensitive", list(values))

    def files(self, host_id, paths):
        return _FileBatch(self, host_id, paths)

    def file_done(self, host_id, path):
        self._call("_file_done", host_id, path)

    def transfer_panel(self, work, lane_ids, agent_ids, dashboard=False):
        return _Transfer(self, work, list(lane_ids), list(agent_ids), dashboard)

    def console_log(self, directory, fallback=False):
        self._call("_set_console_log", Path(directory) / CONSOLE_LOG, fallback)

    @contextlib.contextmanager
    def passthrough(self):
        """Caller output inside this block goes to the terminal, never into the console log (e.g. a credential)."""
        with self.lock:
            self.passing += 1
        try:
            yield
        finally:
            with self.lock:
                self.passing -= 1

    def note(self, text):
        self._call("_line", text)

    def summary(self, work, lane_ids, agent_ids):
        self._call("_summary", work, lane_ids, agent_ids)

    def close(self):
        try:
            self.stop_event.set()
            with self.lock:
                if self.closed:
                    return
                if self.console_used and self.mode != "off":
                    try:
                        self._console_finish()
                        path = self.console_path
                        if path is not None:
                            self._line(f"full output: {CONSOLE_LOG} saved in the run directory" if self.present
                                       else f"full output: {path}")
                    except Exception:
                        pass
                self.closed = True
                if self.mode == "live":
                    self._clear_live()
                    self._write("\x1b[?25h")
                self._restore_streams()
        except Exception:
            pass
        thread = self.thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=1)


def _open_append_private(path):
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        import stat
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise OSError("console log must be a regular file")
    except Exception:
        os.close(descriptor)
        raise
    return os.fdopen(descriptor, "ab")


def summary_lines(model, report, lane_ids, work, labels=None, present=False):
    labels = labels or {}
    lanes = report.get("lanes", {}) if isinstance(report, dict) else {}
    source = report.get("source_sha256") if isinstance(report, dict) else None
    now = dt.datetime.now(dt.timezone.utc)
    # final rejected / requeues come from Coordinator LANE_SUMMARY; hash rejections are counted from events.jsonl.
    rows = [("lane", "result", "time", "avg speed", "hash rejections", "final rejected", "requeues", "SHA-256")]
    for rid in lane_ids:
        view = model.lane_view(model.lanes[rid], model.last_event or now) if model is not None and rid in model.lanes else None
        row = lanes.get(rid, {}) if isinstance(lanes.get(rid), dict) else {}
        summary = row.get("lane_summary") or {}
        result = row.get("status") or (view["state"] if view else "?")
        if summary.get("status") == "failed" or (view and view["state"] == "failed"):
            result += " (" + redact(summary.get("reason") or (view or {}).get("reason") or "failed", 28) + ")"
        elapsed = row.get("elapsed_seconds") if isinstance(row.get("elapsed_seconds"), (int, float)) else (view or {}).get("elapsed")
        average = None
        if view is not None and elapsed:
            average = model.lane_bytes(model.lanes[rid]) / elapsed
        hashed = view["hash_rejections"] if view else "-"
        final_rejected = summary.get("rejected", "-")
        requeues = summary.get("requeues", "-")
        if source and isinstance(row.get("sha256"), str):
            sha = "match" if row["sha256"] == source else "MISMATCH"
        else:
            sha = "not checked"
        rows.append((labels.get(rid, rid), result, fmt_duration(elapsed), fmt_rate(average), str(hashed), str(final_rejected),
                     str(requeues), sha))
    widths = [max(display_width(str(r[i])) for r in rows) for i in range(len(rows[0]))]
    out = ["summary"]
    for row in rows:
        out.append("  " + "  ".join(str(v) + " " * (widths[i] - display_width(str(v))) for i, v in enumerate(row)).rstrip())
    if model is not None and model.agents:
        out.append("  agents:")
        for agent in model.agents.values():
            s = "-" if agent.security is None else f"{float(agent.security):.3f}"
            o = "-" if agent.operational is None else f"{float(agent.operational):.3f}"
            out.append(f"    {agent.id}  S {s}  O {o}  {agent.status}  {agent.completed} done"
                       + (f"  {agent.rejected} rejected" if agent.rejected else ""))
    out.append("  evidence saved" if present else "  run directory: " + str(work))
    return out


class _Proxy:
    """Routes caller output: the live area is cleared first so existing prints keep their exact text.

    stdout on a terminal in live/--present mode goes verbatim into the console log
    (except inside passthrough); stderr always stays on the terminal.
    """

    def __init__(self, inner, owner, kind):
        self._inner, self._owner, self._kind = inner, owner, kind

    def write(self, text):
        owner = self._owner
        try:
            owner.lock.acquire()
        except Exception:
            return self._inner.write(text)
        try:
            if self._kind == "out" and owner.divert and not owner.passing:
                try:
                    owner._console_write(text)
                    return len(text)
                except Exception:
                    pass
            shown = text
            try:
                if owner.mode == "live":
                    owner._clear_live()
                if owner.present:
                    shown = present_redact(text, owner.sensitive) if text.strip() else text
                    shown = shown + ("\n" if text.endswith("\n") and not shown.endswith("\n") else "")
            except Exception:
                shown = text
            self._inner.write(shown)
            self._inner.flush()
            if text:
                owner.partial_output = not str(text).endswith("\n")
            return len(text)
        finally:
            owner.lock.release()

    def __getattr__(self, name):
        return getattr(self._inner, name)


class _Null:
    """Display disabled: identical behaviour to the tool without progress."""

    class _Context:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def done(self, code=0):
            pass

    def stage(self, name):
        return self._Context()

    def files(self, host_id, paths):
        return self._Context()

    def transfer_panel(self, *args, **kwargs):
        return self._Context()

    def passthrough(self):
        return self._Context()

    def host(self, *args, **kwargs):
        pass

    def host_os(self, *args, **kwargs):
        pass

    def sensitive_values(self, *args, **kwargs):
        pass

    def file_done(self, *args, **kwargs):
        pass

    def console_log(self, *args, **kwargs):
        pass

    def note(self, *args, **kwargs):
        pass

    def summary(self, *args, **kwargs):
        pass

    def close(self):
        pass


NULL = _Null()


def create(mode, present=False):
    """Never raises: an unusable display becomes the null display."""
    try:
        if mode == "off":
            return NULL
        return Progress(mode, present=present)
    except Exception:
        return NULL
