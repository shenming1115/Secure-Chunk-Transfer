#!/usr/bin/env bash
# Read-only diagnosis of "targeted task never delivered" on stage0 (no Go
# changes). Runs one 2- or 4-agent persistent-malicious dual-trust-adaptive transfer
# with NATS protocol tracing, then reports, per agent, when its targeted
# JetStream consumer was created versus when tasks were published to its
# subject, and which published chunks the agent never processed.
# usage: [TRANSPORT=jetstream|core] analysis/tools/diagnose_lost_delivery.sh OUT_DIR [AGENTS] [START]
#   AGENTS: "2" (evil + normal, default) or "4" (evil + three honest)
#   START:  how the processes are started
#     sleep1  agents, fixed 1 s sleep, coordinator (stage5 launcher order,
#             scripts/run-stage5-live-windows.ps1:1267-1294; default)
#     winemu  coordinator first (it creates the stream), 0.5 s, agents, then
#             wait for the first agent's "listening on targeted=" line while
#             the coordinator already runs (the Windows emulation script
#             scripts/run-local-multiprocess-emulation.ps1:228-257)
#     gate    stream pre-created by tools/precreate_stream.py, agents, wait
#             until EVERY agent logged "listening on targeted=" (printed after
#             its consumers were created, cmd/agent/main.go:363-387), then
#             coordinator (with TRANSPORT=core no stream is needed: this is
#             the order of the DC bash script)
#   TRANSPORT: jetstream (default) or core (Core NATS, no -jetstream)
set -euo pipefail
OUT=${1:?output dir}; AGENTS=${2:-2}; START=${3:-sleep1}
TRANSPORT=${TRANSPORT:-jetstream}
case $START in sleep1|winemu|gate) ;; *) echo "unknown START $START" >&2; exit 2;; esac
case $TRANSPORT in jetstream|core) ;; *) echo "unknown TRANSPORT $TRANSPORT" >&2; exit 2;; esac
[[ $TRANSPORT == core && $START == winemu ]] && { echo "winemu needs JetStream" >&2; exit 2; }
js=(); natsjs=(); if [[ $TRANSPORT == jetstream ]]; then js=(-jetstream); natsjs=(-js -sd "$OUT/js"); fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
NATS_SERVER=${NATS_SERVER:-$(command -v nats-server)}
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd); BIN="$OUT/.bin"; mkdir -p "$BIN"
(cd "$REPO" && go build -o "$BIN/" ./cmd/coordinator ./cmd/sender ./cmd/receiver ./cmd/agent)
umask 077; pids=()
cleanup() { for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done; wait 2>/dev/null || true; pids=(); }
trap cleanup EXIT
for port in 34822 39800 39801; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then echo "port $port already in use" >&2; exit 1; fi
done
"$NATS_SERVER" -a 127.0.0.1 -p 34822 "${natsjs[@]}" -V -T -l "$OUT/nats-trace.log" & pids+=($!)
head -c $((4 << 20)) /dev/urandom >"$OUT/source.bin"
export TRANSFER_SECRET; TRANSFER_SECRET=$(head -c 32 /dev/urandom | base64)
"$BIN/coordinator" -file "$OUT/source.bin" -chunk-size 262144 -manifest-out "$OUT/manifest.json" -prepare-only -manifest-version 2 >/dev/null 2>&1
"$BIN/sender" -file "$OUT/source.bin" -listen 127.0.0.1:39800 >"$OUT/sender.log" 2>&1 & pids+=($!)
"$BIN/receiver" -out "$OUT/received.bin" -listen 127.0.0.1:39801 -manifest "$OUT/manifest.json" >"$OUT/receiver.log" 2>&1 & pids+=($!)
sleep 0.5
for pid in "${pids[@]}"; do kill -0 "$pid" 2>/dev/null || { echo "a server exited at start-up (see $OUT)" >&2; exit 1; }; done
nats=nats://127.0.0.1:34822
names=(normal-agent); [[ $AGENTS == 4 ]] && names=(normal-agent second-honest-agent third-honest-agent)
start_agents() {
  "$BIN/agent" -id evil-agent -nats $nats "${js[@]}" -workers 2 -ground-truth persistently-malicious -tamper-rate 1 -seed 1 >"$OUT/agent-evil-agent.log" 2>&1 & pids+=($!)
  local i=2 n
  for n in "${names[@]}"; do "$BIN/agent" -id "$n" -nats $nats "${js[@]}" -workers 2 -ground-truth honest -seed $i >"$OUT/agent-$n.log" 2>&1 & pids+=($!); i=$((i+1)); done
}
wait_listening() { # agent ids...: poll each log for the readiness line, 30 s limit
  local deadline=$((SECONDS + 30)) id
  for id in "$@"; do
    until grep -q "listening on targeted=" "$OUT/agent-$id.log" 2>/dev/null; do
      (( SECONDS < deadline )) || { echo "agent $id not ready within 30 s" >&2; exit 1; }
      sleep 0.05
    done
  done
}
coordinator=("$BIN/coordinator" -manifest "$OUT/manifest.json" -sender http://127.0.0.1:39800 -receiver http://127.0.0.1:39801 -nats $nats "${js[@]}"
  -mode dual-trust-adaptive -timeout 2s -event-log "$OUT/events.jsonl" -checkpoint "$OUT/checkpoint.json")
set +e
case $START in
  sleep1)
    start_agents; sleep 1
    timeout 75 "${coordinator[@]}" >"$OUT/coordinator.log" 2>&1; code=$? ;;
  winemu)
    timeout 75 "${coordinator[@]}" >"$OUT/coordinator.log" 2>&1 & coord=$!
    sleep 0.5; start_agents; wait_listening evil-agent
    wait $coord; code=$? ;;
  gate)
    if [[ $TRANSPORT == jetstream ]]; then
      python3 "$(dirname "$0")/precreate_stream.py" 127.0.0.1:34822 >"$OUT/precreate.log" 2>&1 || { echo "stream pre-creation failed" >&2; exit 1; }
    fi
    start_agents; wait_listening evil-agent "${names[@]}"
    timeout 75 "${coordinator[@]}" >"$OUT/coordinator.log" 2>&1; code=$? ;;
esac
set -e
echo "start=$START transport=$TRANSPORT" >"$OUT/start.txt"
cleanup
echo "coordinator_exit=$code" >"$OUT/exit.txt"
rm -rf "$BIN" "$OUT/js" "$OUT/source.bin" "$OUT/received.bin"
python3 "$(dirname "$0")/lost_delivery_report.py" "$OUT"
