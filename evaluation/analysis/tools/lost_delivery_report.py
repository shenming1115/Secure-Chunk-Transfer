#!/usr/bin/env python3
"""Correlate a NATS protocol trace (nats-server -V -T) with agent logs.

For each agent: when its targeted durable consumer agent-target-v2-<id>
(deliver_policy=new) was requested and acknowledged by the server, and for
every task the coordinator published to transfer.task.<id>: when the server
received the payload, when JetStream acknowledged storing it (the PubAck the
coordinator waits for in js.PublishMsg), and whether the agent ever logged
processing it.

NATS-side delivery: the stream SECURE_TRANSFER stores transfer.task,
transfer.task.*, transfer.result and transfer.dlq; stream sequences are
assigned here in the order the server received those publishes. Every
JetStream push delivery carries the reply subject
$JS.ACK.<stream>.<consumer>.<delivered>.<stream_seq>.<consumer_seq>..., so
the trace shows which stream sequences each consumer was ever given. The
mapping is checked: every delivered sequence of agent-target-v2-<id> must be
a task published to transfer.task.<id>.

A consumer with deliver_policy=new starts after the last message stored when
it is created, so a task whose PubAck precedes the consumer CREATE request
was stored before the consumer existed and is never delivered to it."""

import json
import re
import sys
from datetime import datetime
from pathlib import Path

LINE = re.compile(r"^\[\d+\] (\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+) \[TRC\] (.*?) - (?:cid:(\d+) - )?(<<-|->>) (.*)$")
CREATE = re.compile(r"\$JS\.API\.CONSUMER\.CREATE\.[^.]+\.agent-target-v2-(.+?)\.transfer\.task\.")
MSG_ID = re.compile(r"Nats-Msg-Id: task:[^:]+:[^:]+:(\d+):(\d+)")
STREAM_SUBJECT = re.compile(r"transfer\.(task|task\..+|result|dlq)$")
ACK = re.compile(r"\$JS\.ACK\.[^.]+\.agent-target-v2-(.+?)\.(\d+)\.(\d+)\.(\d+)\.")


def stamp(text: str) -> datetime:
    return datetime.strptime(text, "%Y/%m/%d %H:%M:%S.%f")


def parse(trace_path: Path):
    """Returns ({agent: consumer record}, [task records], {agent: delivered
    stream sequences})."""
    consumers, tasks, delivered = {}, [], {}
    sequence = 0
    pending_pub = {}  # cid -> (subject, reply inbox, header time)
    awaiting_reply = {}  # reply inbox -> record whose server response is pending
    for raw in trace_path.read_text(errors="replace").splitlines():
        m = LINE.match(raw)
        if not m:
            continue
        when, cid, direction, body = stamp(m.group(1)), m.group(3), m.group(4), m.group(5)
        if direction == "->>":
            ack = ACK.search(body)
            if ack:
                delivered.setdefault(ack.group(1), set()).add(int(ack.group(3)))
            r = re.match(r"\[MSG (\S+) ", body)
            if r and r.group(1) in awaiting_reply:
                awaiting_reply.pop(r.group(1))["reply_at"] = when
            continue
        pub = re.match(r"\[H?PUB (\S+) (\S+) ", body)
        if pub:
            pending_pub[cid] = (pub.group(1), pub.group(2), when)
            continue
        if not body.startswith("MSG_PAYLOAD:") or cid not in pending_pub:
            continue
        subject, reply, header_at = pending_pub.pop(cid)
        stream_seq = None
        if STREAM_SUBJECT.match(subject):
            sequence += 1
            stream_seq = sequence
        create = CREATE.match(subject)
        if create:
            record = {"request_at": when, "reply_at": None}
            if create.group(1) not in consumers:
                consumers[create.group(1)] = record
                awaiting_reply[reply] = record
            continue
        target = re.fullmatch(r"transfer\.task\.(.+)", subject)
        if not target:
            continue
        try:
            payload = json.loads(body[len("MSG_PAYLOAD: "):])[0]
        except (ValueError, IndexError):
            payload = ""
        ident = MSG_ID.search(payload)
        record = {"agent": target.group(1), "header_at": header_at, "payload_at": when, "reply_at": None, "seq": stream_seq,
                  "chunk": int(ident.group(1)) if ident else None, "attempt": int(ident.group(2)) if ident else None}
        tasks.append(record)
        awaiting_reply[reply] = record
    return consumers, tasks, delivered


def processed(out: Path):
    seen = {}
    for log in out.glob("agent-*.log"):
        agent = log.stem[len("agent-"):]
        seen[agent] = {(int(c), int(a)) for c, a in re.findall(r"processing chunk=(\d+) attempt=(\d+)", log.read_text())}
    return seen


def classify(task, consumer):
    stored = task["reply_at"] or task["payload_at"]
    if consumer is None:
        return "no consumer create seen"
    if stored < consumer["request_at"]:
        return "STORED BEFORE consumer create"
    if consumer["reply_at"] and stored > consumer["reply_at"]:
        return "stored after consumer created"
    return "stored during consumer create"


def fmt(t):
    return t.strftime("%H:%M:%S.%f") if t else "-"


def core_report(out: Path) -> int:
    """Core NATS (no JetStream): a message published before the agent's
    SUB is simply not delivered. Per agent: time of its SUB to
    transfer.task.<id>, tasks published there before / after it, server
    deliveries (->> MSG transfer.task.<id>), and coordinator ASSIGNs the
    agent never logged as processing."""
    subs, published, delivered = {}, {}, {}
    for raw in (out / "nats-trace.log").read_text(errors="replace").splitlines():
        m = LINE.match(raw)
        if not m:
            continue
        when, direction, body = stamp(m.group(1)), m.group(4), m.group(5)
        sub = re.match(r"\[SUB transfer\.task\.(\S+) ", body)
        if direction == "<<-" and sub:
            subs.setdefault(sub.group(1), when)
        pub = re.match(r"\[H?PUB transfer\.task\.(\S+) ", body)
        if direction == "<<-" and pub:
            published.setdefault(pub.group(1), []).append(when)
        msg = re.match(r"\[MSG transfer\.task\.(\S+) ", body)
        if direction == "->>" and msg:
            delivered[msg.group(1)] = delivered.get(msg.group(1), 0) + 1
    assigns = re.findall(r"ASSIGN chunk=(\d+) attempt=(\d+) target=(\S+)", (out / "coordinator.log").read_text(errors="replace"))
    done = processed(out)
    print(f"run: {out}  ({(out / 'exit.txt').read_text().strip()})  transport: core NATS")
    lost = []
    for agent in sorted(set(subs) | set(published)):
        times = published.get(agent, [])
        before = sum(1 for t in times if agent not in subs or t < subs[agent])
        print(f"\nagent {agent}: SUB {fmt(subs.get(agent))}; published {len(times)} (before SUB: {before}); delivered by server {delivered.get(agent, 0)}")
    for chunk, attempt, target in assigns:
        if target in done and (int(chunk), int(attempt)) not in done[target]:
            lost.append((target, chunk, attempt))
    print(f"\nSUMMARY never_processed={len(lost)} mapping_inconsistencies=0 "
          + " ".join(f"{a}:chunk{c}/att{n}[core]" for a, c, n in lost))
    return len(lost)


def main(out: Path) -> int:
    if "CONSUMER.CREATE" not in (out / "nats-trace.log").read_text(errors="replace"):
        return core_report(out)
    consumers, tasks, delivered = parse(out / "nats-trace.log")
    done = processed(out)
    print(f"run: {out}  ({(out / 'exit.txt').read_text().strip()})")
    lost, inconsistent = [], 0
    for agent in sorted({t["agent"] for t in tasks} | set(consumers)):
        c = consumers.get(agent)
        mine = [t for t in tasks if t["agent"] == agent]
        got = delivered.get(agent, set())
        foreign = sorted(got - {t["seq"] for t in mine})
        inconsistent += len(foreign)
        print(f"\nagent {agent}: consumer CREATE request {fmt(c and c['request_at'])}, server reply {fmt(c and c['reply_at'])}; "
              f"first delivered stream_seq={min(got) if got else '-'}; delivered seqs not mapped to its tasks: {foreign or 'none'}")
        for t in mine:
            ok = (t["chunk"], t["attempt"]) in done.get(agent, set())
            nats = "delivered" if t["seq"] in got else "NOT DELIVERED"
            order = classify(t, c)
            if not ok:
                lost.append((agent, t["chunk"], t["attempt"], order, nats, t["seq"]))
            print(f"  seq={t['seq']!s:<4} chunk={t['chunk']!s:<3} attempt={t['attempt']}  payload {fmt(t['payload_at'])}  "
                  f"puback {fmt(t['reply_at'])}  {order:<30} nats:{nats:<13} -> {'processed' if ok else 'NEVER PROCESSED'}")
    print(f"\nSUMMARY never_processed={len(lost)} mapping_inconsistencies={inconsistent} "
          + " ".join(f"{a}:chunk{c}/att{n}/seq{q}[{o}; nats {d}]" for a, c, n, o, d, q in lost))
    return len(lost)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
