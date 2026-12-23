#!/usr/bin/env python3
"""Create the SECURE_TRANSFER JetStream stream before any stage0 process
starts (harness-side, no Go changes).

Agents block in waitForTransferStream (cmd/agent/main.go:161) until the
stream exists, and normally only the coordinator creates it
(cmd/coordinator/main.go:223). Pre-creating it lets a harness start the
agents, wait for each agent's "listening on targeted=" line and only then
start the coordinator. The configuration is the one AddStream uses in
internal/natsutil/jetstream.go:24-32; the coordinator's
EnsureTransferStream then finds the stream and updates it with the same
subjects and duplicate window.

usage: precreate_stream.py HOST:PORT        (plain NATS, no auth)
"""

import json
import socket
import sys

CONFIG = {
    "name": "SECURE_TRANSFER",
    "subjects": ["transfer.task", "transfer.task.*", "transfer.result", "transfer.dlq"],
    "retention": "limits",
    "storage": "file",
    "max_age": 24 * 3600 * 10**9,
    "duplicate_window": 10 * 60 * 10**9,
    "discard": "old",
    "num_replicas": 1,
}
INBOX = "_INBOX.precreate.1"


def main(address: str) -> int:
    host, port = address.rsplit(":", 1)
    with socket.create_connection((host, int(port)), timeout=10) as sock:
        reader = sock.makefile("rb")
        if not reader.readline().startswith(b"INFO"):
            raise SystemExit("not a NATS server")
        body = json.dumps(CONFIG).encode()
        sock.sendall(b'CONNECT {"verbose":false,"pedantic":false}\r\n'
                     + f"SUB {INBOX} 1\r\n".encode()
                     + f"PUB $JS.API.STREAM.CREATE.{CONFIG['name']} {INBOX} {len(body)}\r\n".encode() + body + b"\r\n")
        while True:
            line = reader.readline()
            if not line:
                raise SystemExit("connection closed before the JetStream reply")
            if line.startswith(b"PING"):
                sock.sendall(b"PONG\r\n")
            elif line.startswith(b"-ERR"):
                raise SystemExit(line.decode().strip())
            elif line.startswith(b"MSG"):
                size = int(line.split()[-1])
                reply = json.loads(reader.read(size + 2)[:size])
                if "error" in reply:
                    raise SystemExit(f"stream create failed: {reply['error']}")
                print(f"stream {reply['config']['name']} created")
                return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
