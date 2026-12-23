#!/usr/bin/env bash
set -euo pipefail

interface="${1:?usage: apply-netem.sh INTERFACE [delay_ms] [jitter_ms] [loss_percent] [rate_mbit]}"
delay_ms="${2:-50}"
jitter_ms="${3:-5}"
loss_percent="${4:-0}"
rate_mbit="${5:-100}"

if [[ ! "$interface" =~ ^[a-zA-Z0-9_.:-]+$ ]]; then
  echo "invalid interface name" >&2
  exit 2
fi

sudo tc qdisc replace dev "$interface" root handle 1: netem \
  delay "${delay_ms}ms" "${jitter_ms}ms" distribution normal \
  loss "${loss_percent}%" rate "${rate_mbit}mbit"
sudo tc qdisc show dev "$interface"

