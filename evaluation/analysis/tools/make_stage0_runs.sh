#!/usr/bin/env bash
# Generates genuine stage0 runs on Linux for pipeline smoke testing.
# NOT research data: one host, loopback, few repetitions. Each run directory
# receives the coordinator's events.jsonl, checkpoint.json, the agent logs and
# a run.json in the formal-data format: this script plays the Linux
# orchestration and writes the outcome (PASS / FAIL / INCOMPLETE) itself.
#
# Start-up follows the decided gate (2026-10-08), never a fixed sleep:
#   servers (each polled until its port accepts connections)
#   -> JetStream only: stream pre-created (precreate_stream.py)
#   -> agents -> every agent alive and logged "listening on targeted="
#      (printed after its consumers/subscriptions exist, cmd/agent/main.go:387)
#   -> coordinator.
#
# usage: analysis/tools/make_stage0_runs.sh OUT_DIR [REPEATS]
#   TRANSPORT=jetstream (default) | core
#   ONLY=<scenario>[,<scenario>...]  restrict the matrix (e.g. for trigger-rate batches)
#   FAULT_MIB=<MiB>     file size of the two fault scenarios
#   ONLY_MODES=<mode>[,<mode>...]  restrict the matrix to these -mode values
#   EXTRA_REPEAT3=1     also run the exploratory dual-trust-adaptive-repeat3
#                       control on the shared-network scenario (frozen config
#                       config/scheduler.repeat3-candidate.json, as in
#                       scripts/run-formal-matrix.ps1:45)
#   PM_AGENTS=2|4       persistent-malicious agents: 2 (evil + normal, default)
#                       or 4 (padded with healthy-extra-2/3 as the Windows
#                       runner pads to -AgentCount, run-stage5-live-windows.ps1:1221-1222)
#   PM_MIB=<MiB>        persistent-malicious file size (default 4)
#
# Fault schedule (hypotheses.json fault_schedule):
#   anchor   orchestration clock immediately before the first agent process is
#            launched (servers ready, stream pre-created); the same point as the
#            Windows runner (scripts/run-stage5-live-windows.ps1:1250-1253). The
#            agents take the window as launch flags, so no later point (gate
#            pass, coordinator start) can serve as anchor without Go changes.
#   onset    anchor + 1500 ms (scripts/fault-schedule.ps1:10)
#   duration shared-network-fault-with-malicious-control: 6000 + 200*(seed%3) ms
#            (pre-registered deviation from fault-schedule.ps1:4, see README);
#            every other fault scenario: 2500 + 200*(seed%3) ms (unchanged)
# needs: go, python3, nats-server on PATH (or NATS_SERVER=...)
set -euo pipefail
OUT=${1:?output directory}
REPEATS=${2:-2}
TRANSPORT=${TRANSPORT:-jetstream}
ONLY=${ONLY:-}
FAULT_MIB=${FAULT_MIB:-64}
ONLY_MODES=${ONLY_MODES:-}
EXTRA_REPEAT3=${EXTRA_REPEAT3:-0}
PM_AGENTS=${PM_AGENTS:-2}
PM_MIB=${PM_MIB:-4}
ONSET_MS=1500
SHARED_BASE_MS=6000   # design rule: >= 3 lease periods of 2 s
DEFAULT_BASE_MS=2500
case $TRANSPORT in jetstream|core) ;; *) echo "TRANSPORT must be jetstream or core" >&2; exit 2;; esac
REPO=$(cd "$(dirname "$0")/../.." && pwd)
TOOLS=$(cd "$(dirname "$0")" && pwd)
NATS_SERVER=${NATS_SERVER:-$(command -v nats-server)}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
BIN="$OUT/.bin"
mkdir -p "$BIN"
(cd "$REPO" && go build -o "$BIN/" ./cmd/coordinator ./cmd/sender ./cmd/receiver ./cmd/agent)
umask 077

PORT_NATS=34622 PORT_SENDER=39600 PORT_RECEIVER=39601
READY_TIMEOUT=30  # seconds for any start-up gate
BUDGET=120        # seconds the coordinator may run

# Children of the current run; killed on any exit so an aborted script never
# leaves servers holding the ports for the next invocation.
pids=()
cleanup() { for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done; wait 2>/dev/null || true; pids=(); }
trap cleanup EXIT

port_open() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
for port in $PORT_NATS $PORT_SENDER $PORT_RECEIVER; do
  ! port_open $port || { echo "port $port already in use; stop the process holding it first" >&2; exit 1; }
done

GATE_ERROR=""
wait_port() { # name pid port: process alive and port accepting connections
  local deadline=$((SECONDS + READY_TIMEOUT))
  until port_open "$3"; do
    kill -0 "$2" 2>/dev/null || { GATE_ERROR="$1 exited at start-up"; return 1; }
    (( SECONDS < deadline )) || { GATE_ERROR="$1 not listening on port $3 within ${READY_TIMEOUT}s"; return 1; }
    sleep 0.05
  done
}
wait_agents() { # dir name=pid...: every agent alive and logged its readiness line
  local dir=$1 deadline=$((SECONDS + READY_TIMEOUT)) entry name pid
  shift
  for entry in "$@"; do
    name=${entry%%=*} pid=${entry#*=}
    until grep -q "listening on targeted=" "$dir/agent-$name.log" 2>/dev/null; do
      kill -0 "$pid" 2>/dev/null || { GATE_ERROR="agent $name exited before it was ready"; return 1; }
      (( SECONDS < deadline )) || { GATE_ERROR="agent $name not ready within ${READY_TIMEOUT}s"; return 1; }
      sleep 0.05
    done
  done
  for entry in "$@"; do  # still alive once all are ready
    kill -0 "${entry#*=}" 2>/dev/null || { GATE_ERROR="agent ${entry%%=*} exited after it was ready"; return 1; }
  done
}

iso_ms() { # epoch milliseconds -> RFC 3339 UTC with milliseconds
  date -u -d "@$(( $1 / 1000 )).$(printf '%03d' $(( $1 % 1000 )))" +%Y-%m-%dT%H:%M:%S.%3NZ
}

run_one() { # scenario mode variant scheduler_config rep
  local scenario=$1 mode=$2 variant=$3 cfg=$4 rep=$5
  local id="$scenario-$mode-$variant-r$rep" dir="$OUT/$scenario-$mode-$variant-r$rep"
  rm -rf "$dir"; mkdir -p "$dir"
  pids=()
  local seed=$((24018566 + rep * 1000))
  local js=() ; [[ $TRANSPORT == jetstream ]] && js=(-jetstream)
  local natsjs=() ; [[ $TRANSPORT == jetstream ]] && natsjs=(-js -sd "$dir/js")
  local mib=4
  [[ $scenario == persistent-malicious ]] && mib=$PM_MIB
  [[ $scenario == temporary-timeout-and-recovery || $scenario == shared-network-fault-with-malicious-control ]] && mib=$FAULT_MIB
  head -c $((mib << 20)) /dev/urandom >"$dir/source.bin"
  head -c 32 /dev/urandom | base64 >"$dir/secret.txt"
  local cfgargs=() ; [[ -n "$cfg" ]] && cfgargs=(-scheduler-config "$REPO/$cfg")
  "$BIN/coordinator" -file "$dir/source.bin" -secret-file "$dir/secret.txt" -chunk-size 262144 -manifest-out "$dir/manifest.json" -prepare-only -manifest-version 2 >/dev/null 2>&1

  local outcome=INCOMPLETE reason="" code=-1 started=""
  "$NATS_SERVER" -a 127.0.0.1 -p $PORT_NATS "${natsjs[@]}" >"$dir/nats.log" 2>&1 & pids+=($!)
  local nats_pid=$!
  "$BIN/sender" -file "$dir/source.bin" -listen 127.0.0.1:$PORT_SENDER >"$dir/sender.log" 2>&1 & pids+=($!)
  local sender_pid=$!
  TRANSFER_SECRET=$(cat "$dir/secret.txt") "$BIN/receiver" -out "$dir/received.bin" -listen 127.0.0.1:$PORT_RECEIVER -manifest "$dir/manifest.json" >"$dir/receiver.log" 2>&1 & pids+=($!)
  local receiver_pid=$!
  GATE_ERROR=""
  if wait_port nats-server $nats_pid $PORT_NATS && wait_port sender $sender_pid $PORT_SENDER && wait_port receiver $receiver_pid $PORT_RECEIVER; then
    if [[ $TRANSPORT == jetstream ]] && ! python3 "$TOOLS/precreate_stream.py" 127.0.0.1:$PORT_NATS >"$dir/precreate.log" 2>&1; then
      GATE_ERROR="stream pre-creation failed"
    fi
  fi

  local gt fault_json="null" agents=() faulted="" base_ms=$DEFAULT_BASE_MS
  [[ $scenario == shared-network-fault-with-malicious-control ]] && base_ms=$SHARED_BASE_MS
  local fault_ms=$((base_ms + 200 * (seed % 3)))
  # %WINDOW% is replaced with the window flags once the anchor is taken.
  local window="%WINDOW%"
  case $scenario in
    normal)
      gt='{"agent-good":"honest","agent-good-2":"honest"}'
      agents=("agent-good|-ground-truth honest" "agent-good-2|-ground-truth honest") ;;
    persistent-malicious)
      gt='{"evil-agent":"persistently_malicious","normal-agent":"honest"}'
      agents=("evil-agent|-ground-truth persistently-malicious -tamper-rate 1" "normal-agent|-ground-truth honest")
      if [[ $PM_AGENTS == 4 ]]; then
        gt='{"evil-agent":"persistently_malicious","normal-agent":"honest","healthy-extra-2":"honest","healthy-extra-3":"honest"}'
        agents+=("healthy-extra-2|-ground-truth honest" "healthy-extra-3|-ground-truth honest")
      fi ;;
    temporary-timeout-and-recovery)
      # Four agents as in the formal campaign (docs/fault-campaign-method-20260923.md).
      gt='{"temporary-agent":"intermittently_unavailable","normal-agent":"honest","second-honest-agent":"honest","healthy-extra-3":"honest"}'
      agents=("temporary-agent|-ground-truth intermittently-unavailable -slow 300ms $window" "normal-agent|-ground-truth honest -slow 300ms" "second-honest-agent|-ground-truth honest -slow 300ms" "healthy-extra-3|-ground-truth honest -slow 300ms")
      faulted='"temporary-agent"' ;;
    shared-network-fault-with-malicious-control)
      # scripts/run-stage5-live-windows.ps1:1007-1012 and fault-schedule.ps1:
      # two honest agents fail in the same window, one on-off malicious agent
      # tampers with one task in four, one healthy honest agent.
      gt='{"network-agent-a":"intermittently_unavailable","network-agent-b":"intermittently_unavailable","on-off-agent":"on_off_malicious","normal-agent":"honest"}'
      agents=("network-agent-a|-ground-truth intermittently-unavailable -slow 300ms $window" "network-agent-b|-ground-truth intermittently-unavailable -slow 300ms $window" "on-off-agent|-ground-truth on-off-malicious -on-off-period 4 -on-off-malicious 1 -slow 300ms" "normal-agent|-ground-truth honest -slow 300ms")
      faulted='"network-agent-a","network-agent-b"' ;;
  esac

  local gate_passed=""
  if [[ -z $GATE_ERROR ]]; then
    # Fault anchor: immediately before the first agent is launched.
    local anchor_ms start_ms flags=""
    anchor_ms=$(date -u +%s%3N)
    start_ms=$((anchor_ms + ONSET_MS))
    if [[ -n $faulted ]]; then
      flags="-fault-window-start $(iso_ms $start_ms) -fault-window-duration ${fault_ms}ms -fault-window-drop-rate 1"
      fault_json="{\"affected_agents\":[$faulted],\"anchor_utc\":\"$(iso_ms $anchor_ms)\",\"anchor\":\"before_first_agent_launch\",\"onset_ms\":$ONSET_MS,\"duration_ms\":$fault_ms,\"duration_rule\":\"$base_ms + 200*(seed%3)\",\"start_utc\":\"$(iso_ms $start_ms)\",\"end_utc\":\"$(iso_ms $((start_ms + fault_ms)))\"}"
    fi
    local i=0 ready=() spec name extra
    for spec in "${agents[@]}"; do
      i=$((i + 1))
      name=${spec%%|*} extra=${spec#*|}
      extra=${extra//%WINDOW%/$flags}
      # shellcheck disable=SC2086
      "$BIN/agent" -id "$name" -nats nats://127.0.0.1:$PORT_NATS "${js[@]}" -workers 2 -seed $((seed + i)) $extra >"$dir/agent-$name.log" 2>&1 & pids+=($!)
      ready+=("$name=$!")
    done
    wait_agents "$dir" "${ready[@]}" || true
    gate_passed=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)
  fi
  if [[ -n $GATE_ERROR ]]; then
    reason="harness_failure: $GATE_ERROR"
  else
    started=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)
    set +e
    TRANSFER_SECRET=$(cat "$dir/secret.txt") timeout $BUDGET "$BIN/coordinator" -manifest "$dir/manifest.json" -sender http://127.0.0.1:$PORT_SENDER -receiver http://127.0.0.1:$PORT_RECEIVER \
      -nats nats://127.0.0.1:$PORT_NATS "${js[@]}" -mode "$mode" "${cfgargs[@]}" -timeout 2s -event-log "$dir/events.jsonl" -checkpoint "$dir/checkpoint.json" >"$dir/coordinator.log" 2>&1
    code=$?
    set -e
    outcome=FAIL
    if [[ $code -eq 0 ]] && cmp -s "$dir/source.bin" "$dir/received.bin"; then outcome=PASS; fi
  fi
  cleanup
  # Integrity of the output, recorded for every run (the receiver has
  # stopped, so received.bin is final if it exists).
  local src_sha rcv_sha="" matches=null
  src_sha=$(sha256sum "$dir/source.bin" | cut -d' ' -f1)
  if [[ -f "$dir/received.bin" ]]; then
    rcv_sha=$(sha256sum "$dir/received.bin" | cut -d' ' -f1)
    if [[ $rcv_sha == "$src_sha" ]]; then matches=true; else matches=false; fi
  fi
  # Failure sub-reason. FAIL stays FAIL: these are behaviours of the system
  # under test, not harness problems (those are INCOMPLETE above).
  local failure=""
  # tools/classify_failure.py names the sub-reason (budget_exceeded,
  # coordinator_invariant_late_redelivery, ...) from coordinator.log, the
  # checkpoint and the receiver ledger.
  if [[ $outcome == FAIL ]]; then failure=$(python3 "$TOOLS/classify_failure.py" "$dir" "$code"); fi
  printf '{"run_id":"%s","outcome":"%s","incomplete_reason":"%s","failure_reason":"%s","source_sha256":"%s","received_sha256":"%s","received_matches_source":%s,"mode":"%s","scenario":"%s","variant":"%s","repetition":%d,"seed":%d,"budget_seconds":%d,"scheduler_config":"%s","transport":"%s","startup":"gate","gate_passed_utc":"%s","coordinator_started_utc":"%s","coordinator_exit_code":%d,"file_size_mb":%d,"chunk_size_kb":256,"ground_truth":%s,"fault":%s}\n' \
    "$id" "$outcome" "$reason" "$failure" "$src_sha" "$rcv_sha" "$matches" "$mode" "$scenario" "$variant" "$rep" "$seed" "$BUDGET" "$cfg" "$TRANSPORT" "$gate_passed" "$started" "$code" "$mib" "$gt" "$fault_json" >"$dir/run.json"
  rm -rf "$dir/js" "$dir/source.bin" "$dir/received.bin" "$dir"/*.partial "$dir/secret.txt"
  echo "$id: $outcome${reason:+ ($reason)}${failure:+ [$failure]} (coordinator exit $code, output matches source: $matches)"
}

wanted() { [[ -z $ONLY ]] || [[ ",$ONLY," == *",$1,"* ]]; }
wanted_mode() { [[ -z $ONLY_MODES ]] || [[ ",$ONLY_MODES," == *",$1,"* ]]; }
maybe() { if wanted "$1" && wanted_mode "$2"; then run_one "$@"; fi; }

SHARED=shared-network-fault-with-malicious-control
for rep in $(seq 1 "$REPEATS"); do
  for mode in dual-trust-adaptive verification-driven-fixed; do
    # scripts/run-formal-matrix.ps1 configures the fixed mode with this file.
    cfg=""; [[ $mode == verification-driven-fixed ]] && cfg=config/ablation.fixed-threshold.json
    maybe normal "$mode" full "$cfg" "$rep"
    maybe persistent-malicious "$mode" full "$cfg" "$rep"
    maybe temporary-timeout-and-recovery "$mode" full "$cfg" "$rep"
  done
  maybe $SHARED dual-trust-adaptive full "" "$rep"
  maybe $SHARED dual-trust-adaptive no-shared-network-awareness config/ablation.no-shared-network-awareness.json "$rep"
  if [[ $EXTRA_REPEAT3 == 1 ]]; then
    maybe $SHARED dual-trust-adaptive-repeat3 full config/scheduler.repeat3-candidate.json "$rep"
  fi
  maybe persistent-malicious verification-only full "" "$rep"
done
rm -rf "$BIN"
