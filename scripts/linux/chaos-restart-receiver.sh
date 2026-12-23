#!/usr/bin/env bash
set -euo pipefail
service_name="${1:-secure-transfer-receiver}"
iterations="${2:-3}"
delay_seconds="${3:-5}"
for ((i=1;i<=iterations;i++)); do
  sleep "$delay_seconds"
  sudo systemctl restart "$service_name"
  sudo systemctl is-active --quiet "$service_name"
  printf 'receiver restart %d/%d complete\n' "$i" "$iterations"
done

