#!/usr/bin/env bash
set -euo pipefail

interface="${1:?usage: clear-netem.sh INTERFACE}"
if [[ ! "$interface" =~ ^[a-zA-Z0-9_.:-]+$ ]]; then
  echo "invalid interface name" >&2
  exit 2
fi

sudo tc qdisc del dev "$interface" root 2>/dev/null || true
sudo tc qdisc show dev "$interface"

