#!/usr/bin/env bash
set -euo pipefail

# Run on a dedicated data interface only. Never replace an existing custom
# qdisc: a generic tc dump cannot safely reconstruct arbitrary prior state.
interface="${1:?usage: netem-data-window.sh IFACE DELAY_MS JITTER_MS LOSS_PERCENT RATE_MBIT DURATION_SECONDS EVIDENCE_DIR}"
delay_ms="${2:?missing delay}"
jitter_ms="${3:?missing jitter}"
loss_percent="${4:?missing loss}"
rate_mbit="${5:?missing rate}"
duration_seconds="${6:?missing duration}"
evidence_dir="${7:?missing evidence directory}"

[[ "$interface" =~ ^[a-zA-Z0-9_.:-]+$ ]] || { echo 'invalid interface' >&2; exit 2; }
[[ "$delay_ms" =~ ^[0-9]+$ && "$jitter_ms" =~ ^[0-9]+$ && "$loss_percent" =~ ^([0-9]|[0-9][0-9]|100)(\.[0-9]+)?$ && "$rate_mbit" =~ ^[0-9]+$ && "$duration_seconds" =~ ^[0-9]+$ ]] || { echo 'invalid netem parameters' >&2; exit 2; }
(( duration_seconds > 0 && rate_mbit > 0 )) || { echo 'duration and rate must be positive' >&2; exit 2; }
awk -v loss="$loss_percent" 'BEGIN { exit !(loss >= 0 && loss <= 100) }' || { echo 'loss percentage must be 0..100' >&2; exit 2; }
ip link show dev "$interface" >/dev/null
if ip route show default | awk -v want="$interface" '{ for (i=1; i<NF; i++) if ($i == "dev" && $(i+1) == want) found=1 } END { exit !found }'; then
  echo 'refusing netem on the default-route/control interface' >&2
  exit 3
fi
mkdir -p -- "$evidence_dir"
tc qdisc show dev "$interface" >"$evidence_dir/tc-before.txt"
if grep -Eq 'qdisc (netem|htb|tbf|cake|prio) ' "$evidence_dir/tc-before.txt"; then
  echo 'refusing to replace an existing custom qdisc' >&2
  exit 3
fi

applied=0
cleanup() {
  if (( applied )); then
    if tc qdisc show dev "$interface" | grep -Eq '^qdisc netem 77:'; then
      tc qdisc del dev "$interface" root || true
    else
      echo 'owned netem qdisc no longer present; refusing to delete a replacement' >&2
    fi
    applied=0
  fi
  tc qdisc show dev "$interface" >"$evidence_dir/tc-after.txt" || true
}
trap cleanup EXIT INT TERM
tc qdisc add dev "$interface" root handle 77: netem \
  delay "${delay_ms}ms" "${jitter_ms}ms" distribution normal \
  loss "${loss_percent}%" rate "${rate_mbit}mbit"
applied=1
tc qdisc show dev "$interface" >"$evidence_dir/tc-applied.txt"
date -u +%Y-%m-%dT%H:%M:%S.%NZ >"$evidence_dir/fault-start-utc.txt"
sleep "$duration_seconds"
date -u +%Y-%m-%dT%H:%M:%S.%NZ >"$evidence_dir/fault-end-utc.txt"
