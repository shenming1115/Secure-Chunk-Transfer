#!/usr/bin/env bash
# Local one-to-many demo: 1 Sender, N Receivers, M Agents, NATS JetStream, all
# on 127.0.0.1. Transfers a random file once to every Receiver and checks each
# Receiver's output against the source SHA-256.
#
# Usage: scripts/multi-receiver-demo.sh [options]
#   -r N        number of receivers (default 3, minimum 2)
#   -a N        number of agents (default 3)
#   -s MiB      random file size in MiB (default 8)
#   -c KiB      chunk size in KiB (default 256)
#   -k          failure isolation: kill the last receiver mid-transfer; the
#               other receivers must still complete and verify
#   -R          resume: kill the coordinator mid-transfer, then restart it
#               with -resume (per-receiver checkpoints + receiver ledgers)
#   -m          the last agent is malicious (tampers every chunk it uploads);
#               every receiver's rejection receipt feeds the one shared trust
#               ledger, so it is quarantined for all receivers
#   -e          erasure-coded v4 manifest (RS 4+2) instead of replicated v3
#   -S          strict identity: Agent Ed25519 signatures everywhere plus
#               Coordinator-issued scoped capabilities for fetch/deliver/result
#   -C          disable the Agent chunk cache (every lane task fetches from
#               the Sender), for comparison
#   -w DIR      work directory (default: a fresh mktemp directory)
#
# Secrets (manifest HMAC secret, receiver X25519 private keyrings) are created
# inside the work directory and passed only as file paths or via
# TRANSFER_SECRET-style files, never as command-line values.
# Requires: go, jq, sha256sum, and nats-server on PATH (or NATS_SERVER=/path).
set -euo pipefail

RECEIVERS=3
AGENTS=3
SIZE_MIB=8
CHUNK_KIB=256
KILL_ONE=0
RESUME=0
MALICIOUS=0
ERASURE=0
STRICT=0
CACHE_ARGS=()
WORK=""
while getopts "r:a:s:c:kRmeSCw:" opt; do
  case "$opt" in
    r) RECEIVERS=$OPTARG ;;
    a) AGENTS=$OPTARG ;;
    s) SIZE_MIB=$OPTARG ;;
    c) CHUNK_KIB=$OPTARG ;;
    k) KILL_ONE=1 ;;
    R) RESUME=1 ;;
    m) MALICIOUS=1 ;;
    e) ERASURE=1 ;;
    S) STRICT=1 ;;
    C) CACHE_ARGS=(-chunk-cache-bytes 0) ;;
    w) WORK=$OPTARG ;;
    *) sed -n '2,20p' "$0"; exit 2 ;;
  esac
done
if (( RECEIVERS < 2 )); then echo "need at least 2 receivers" >&2; exit 2; fi

REPO=$(cd "$(dirname "$0")/.." && pwd)
WORK=${WORK:-$(mktemp -d -t multi-receiver-demo.XXXXXX)}
mkdir -p "$WORK"
WORK=$(cd "$WORK" && pwd)
BIN="$WORK/bin"
NATS_SERVER=${NATS_SERVER:-$(command -v nats-server || true)}
if [[ -z "$NATS_SERVER" ]]; then
  echo "nats-server not found; install it (go install github.com/nats-io/nats-server/v2@latest) or set NATS_SERVER" >&2
  exit 2
fi

NATS_PORT=${NATS_PORT:-24222}
SENDER_PORT=${SENDER_PORT:-29000}
RECEIVER_BASE_PORT=${RECEIVER_BASE_PORT:-29001}
NATS_URL="nats://127.0.0.1:$NATS_PORT"
PIDS=()
cleanup() {
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT

log() { printf '[demo %s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }

wait_http() {  # wait until a TCP port accepts connections
  local port=$1 i
  for i in $(seq 1 100); do
    (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && return 0
    sleep 0.1
  done
  echo "port $port did not open" >&2; return 1
}

log "work directory: $WORK"
log "building binaries"
mkdir -p "$BIN"
(cd "$REPO" && go build -o "$BIN/" ./cmd/sender ./cmd/receiver ./cmd/agent ./cmd/coordinator ./cmd/receiver-keygen ./cmd/agent-keygen)

log "starting NATS JetStream on 127.0.0.1:$NATS_PORT"
"$NATS_SERVER" -a 127.0.0.1 -p "$NATS_PORT" -js -sd "$WORK/jetstream" >"$WORK/nats.log" 2>&1 &
PIDS+=($!)
wait_http "$NATS_PORT"

log "creating ${SIZE_MIB} MiB random source file"
head -c $((SIZE_MIB * 1024 * 1024)) /dev/urandom >"$WORK/source.bin"
SOURCE_SHA=$(sha256sum "$WORK/source.bin" | cut -d' ' -f1)
log "source sha256=$SOURCE_SHA"

# Shared manifest HMAC secret: a private file, read via -secret-file.
umask 077
head -c 32 /dev/urandom | base64 >"$WORK/transfer-secret.txt"

IDS=(); KEYIDS=(); LANES=()
for i in $(seq 1 "$RECEIVERS"); do
  id="r$i"
  "$BIN/receiver-keygen" -receiver-id "$id" -key-id "$id-k1" -public-out "$WORK/$id.public.json" -private-out "$WORK/$id.private.json" >/dev/null
  IDS+=("$id"); KEYIDS+=("$id-k1")
  LANES+=("$id=http://127.0.0.1:$((RECEIVER_BASE_PORT + i - 1))")
done
# One public keyring holding every receiver's X25519 public key.
jq -s '{version: .[0].version, generation: 1, keys: [.[].keys[]]}' "$WORK"/r*.public.json >"$WORK/receivers.public.json"
join() { local IFS=,; echo "$*"; }

SENDER_STRICT=(); RECEIVER_STRICT=(); COORD_STRICT=()
if (( STRICT )); then
  # Agent Ed25519 identities and a Coordinator capability-issuer key. All
  # private keys stay in files; only their paths appear on command lines.
  for i in $(seq 1 "$AGENTS"); do
    "$BIN/agent-keygen" -agent-id "a$i" -key-id "a$i-k1" -private-out "$WORK/a$i.ed25519.key" -keyring-out "$WORK/a$i.ring.json" >/dev/null
  done
  jq -s '{version: .[0].version, generation: 1, keys: [.[].keys[]]}' "$WORK"/a*.ring.json >"$WORK/agents.ring.json"
  "$BIN/agent-keygen" -agent-id coordinator -key-id cap-1 -private-out "$WORK/capability-issuer.key" -keyring-out "$WORK/capability-issuer.ring.json" >/dev/null
  SENDER_STRICT=(-capability-public-keyring "$WORK/capability-issuer.ring.json" -capability-agent-keyring "$WORK/agents.ring.json" -require-capabilities)
  RECEIVER_STRICT=(-agent-public-keyring "$WORK/agents.ring.json" -require-agent-signatures -capability-public-keyring "$WORK/capability-issuer.ring.json" -require-capabilities)
  COORD_STRICT=(-agent-public-keyring "$WORK/agents.ring.json" -require-agent-signatures -capability-signing-key-file "$WORK/capability-issuer.key" -capability-signing-key-id cap-1 -capability-public-keyring "$WORK/capability-issuer.ring.json" -require-capabilities)
  log "strict identity: Agent signatures + scoped capabilities enabled"
fi

SENDER_PROFILE=()
if (( ERASURE )); then SENDER_PROFILE=(-manifest-version 4 -storage-profile erasure-coded -erasure-data-shards 4 -erasure-parity-shards 2); fi
log "starting sender (key envelopes for: $(join "${IDS[@]}"))"
"$BIN/sender" "${SENDER_PROFILE[@]}" "${SENDER_STRICT[@]}" -file "$WORK/source.bin" -listen "127.0.0.1:$SENDER_PORT" -secret-file "$WORK/transfer-secret.txt" \
  -receiver-public-keyring "$WORK/receivers.public.json" -receiver-id "$(join "${IDS[@]}")" -receiver-key-id "$(join "${KEYIDS[@]}")" \
  -manifest-out "$WORK/manifest.json" -chunk-size $((CHUNK_KIB * 1024)) >"$WORK/sender.log" 2>&1 &
PIDS+=($!)
wait_http "$SENDER_PORT"
for _ in $(seq 1 50); do [[ -s "$WORK/manifest.json" ]] && break; sleep 0.1; done
log "manifest recipients: $(jq -c '.recipients' "$WORK/manifest.json")  envelopes: $(jq '.key_envelopes | length' "$WORK/manifest.json")  chunks: $(jq '.total_chunks' "$WORK/manifest.json")"

RECEIVER_PIDS=()
for i in $(seq 1 "$RECEIVERS"); do
  id="r$i"; port=$((RECEIVER_BASE_PORT + i - 1))
  mkdir -p "$WORK/$id"
  "$BIN/receiver" -out "$WORK/$id/output.bin" -listen "127.0.0.1:$port" -secret-file "$WORK/transfer-secret.txt" \
    -manifest "$WORK/manifest.json" -receiver-id "$id" -receiver-private-keyring "$WORK/$id.private.json" -require-key-envelope "${RECEIVER_STRICT[@]}" \
    >"$WORK/$id/receiver.log" 2>&1 &
  RECEIVER_PIDS+=($!); PIDS+=($!)
  wait_http "$port"
done
log "started $RECEIVERS receivers"

for i in $(seq 1 "$AGENTS"); do
  FAULT=()
  if (( MALICIOUS && i == AGENTS )); then FAULT=(-tamper-rate 1 -ground-truth persistently-malicious); fi
  if (( STRICT )); then FAULT+=(-agent-key-file "$WORK/a$i.ed25519.key" -agent-key-id "a$i-k1"); fi
  "$BIN/agent" -id "a$i" -nats "$NATS_URL" -jetstream -workers 2 "${CACHE_ARGS[@]}" "${FAULT[@]}" >"$WORK/agent-a$i.log" 2>&1 &
  PIDS+=($!)
done
if (( MALICIOUS )); then log "agent a$AGENTS is malicious (tamper-rate 1)"; fi
log "started $AGENTS agents"
sleep 1

if (( KILL_ONE )); then
  victim=${RECEIVER_PIDS[$((RECEIVERS - 1))]}
  # Kill the last receiver once it has accepted a few chunks (mid-transfer).
  (
    for _ in $(seq 1 600); do
      if grep -qE "progress receiver=r$RECEIVERS completed=([3-9]|[1-9][0-9]+) " "$WORK/coordinator.log" 2>/dev/null; then break; fi
      sleep 0.05
    done
    kill "$victim" 2>/dev/null && echo "[demo] killed receiver r$RECEIVERS (pid $victim) mid-transfer to test failure isolation"
  ) &
fi

COORD_ARGS=(-manifest "$WORK/manifest.json" -sender "http://127.0.0.1:$SENDER_PORT" -receivers "$(join "${LANES[@]}")"
  -nats "$NATS_URL" -jetstream -secret-file "$WORK/transfer-secret.txt" -mode dual-trust-adaptive
  -checkpoint "$WORK/coordinator-checkpoint.json" -event-log "$WORK/events.jsonl" -receiver-unreachable-timeout 6s "${COORD_STRICT[@]}")
log "starting coordinator: -receivers $(join "${LANES[@]}")"
set +e
if (( RESUME )); then
  "$BIN/coordinator" "${COORD_ARGS[@]}" >"$WORK/coordinator-run1.log" 2>&1 &
  CPID=$!
  for _ in $(seq 1 600); do
    if grep -qE "progress receiver=r1 completed=([5-9]|[1-9][0-9]+) " "$WORK/coordinator-run1.log" 2>/dev/null; then break; fi
    sleep 0.05
  done
  kill -9 "$CPID" 2>/dev/null; wait "$CPID" 2>/dev/null
  log "coordinator killed (SIGKILL) mid-transfer; per-receiver progress before restart:"
  for id in "${IDS[@]}"; do
    n=$(grep -cE "RESULT receiver=$id status=completed" "$WORK/coordinator-run1.log")
    echo "  $id: $n chunks completed in first run; checkpoint $(ls "$WORK/coordinator-checkpoint.json.$id" 2>/dev/null || echo missing)"
  done
  log "restarting coordinator with -resume"
  "$BIN/coordinator" "${COORD_ARGS[@]}" -resume >"$WORK/coordinator.log" 2>&1
  COORD_EXIT=$?
  grep -E 'LANE_RESUME' "$WORK/coordinator.log" | sed 's/^[0-9/]* [0-9:]* /  /'
else
  "$BIN/coordinator" "${COORD_ARGS[@]}" >"$WORK/coordinator.log" 2>&1
  COORD_EXIT=$?
fi
set -e
log "coordinator exit code: $COORD_EXIT"
grep -E 'MULTI_RECEIVER|LANE_(PAUSED|RESUMED|FAILED|FINAL|SUMMARY)|agent summary' "$WORK/coordinator.log" | sed 's/^[0-9/]* [0-9:]* /  /'

hits=0; misses=0
for i in $(seq 1 "$AGENTS"); do
  last=$(grep -oE 'chunk_cache hits=[0-9]+ misses=[0-9]+' "$WORK/agent-a$i.log" | tail -1 || true)
  h=$(sed -nE 's/.*hits=([0-9]+).*/\1/p' <<<"$last"); m=$(sed -nE 's/.*misses=([0-9]+).*/\1/p' <<<"$last")
  hits=$((hits + ${h:-0})); misses=$((misses + ${m:-0}))
done
lane_tasks=$(grep -cE '^.*ASSIGN receiver=' "$WORK/coordinator.log" || true)
if (( ${#CACHE_ARGS[@]} )); then
  echo "agent chunk cache: disabled; Sender fetches = lane assignments = $lane_tasks"
else
  echo "agent chunk cache: hits=$hits misses(Sender fetches)=$misses lane_assignments=$lane_tasks"
fi

echo
printf '%-6s %-10s %-66s %s\n' RECV STATUS SHA256 MATCH
ok=0
for id in "${IDS[@]}"; do
  out="$WORK/$id/output.bin"
  if [[ -f "$out" ]]; then sha=$(sha256sum "$out" | cut -d' ' -f1); else sha="(missing)"; fi
  if [[ "$sha" == "$SOURCE_SHA" ]]; then match=YES; ok=$((ok + 1)); else match=NO; fi
  status=$(grep -oE "LANE_SUMMARY receiver=$id status=[a-z]+" "$WORK/coordinator.log" | sed 's/.*status=//' || true)
  printf '%-6s %-10s %-66s %s\n' "$id" "${status:-?}" "$sha" "$match"
done
echo "source sha256: $SOURCE_SHA"
echo "receivers with matching SHA-256: $ok/$RECEIVERS"

if (( KILL_ONE )); then
  # Failure isolation: every receiver except the killed one must match.
  if (( ok == RECEIVERS - 1 )); then echo "RESULT: PASS (failure isolated to r$RECEIVERS)"; exit 0; fi
  echo "RESULT: FAIL"; exit 1
fi
if (( ok == RECEIVERS && COORD_EXIT == 0 )); then echo "RESULT: PASS"; exit 0; fi
echo "RESULT: FAIL"; exit 1
