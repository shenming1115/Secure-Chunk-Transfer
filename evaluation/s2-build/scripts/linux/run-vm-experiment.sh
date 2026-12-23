#!/usr/bin/env bash
set -euo pipefail

: "${NATS_URL:?set NATS_URL, for example tls://10.0.0.10:4222}"
: "${AGENT_ID:?set AGENT_ID}"
: "${NATS_CREDS_FILE:?set per-Agent NATS_CREDS_FILE on this VM}"

bin_dir="${BIN_DIR:-./dist/linux}"
ca_file="${NATS_CA_FILE:-./certs/ca.crt}"
[[ "$NATS_URL" == tls://* ]] || { echo 'VM Agent requires tls:// NATS URL' >&2; exit 2; }
[[ "${NATS_CREDS_FILE}" == /* ]] || { echo 'NATS_CREDS_FILE must be absolute' >&2; exit 2; }
[[ -r "$NATS_CREDS_FILE" ]] || { echo 'NATS credential file is unreadable' >&2; exit 2; }

exec "$bin_dir/agent" \
  -id "$AGENT_ID" \
  -nats "$NATS_URL" \
  -nats-creds "$NATS_CREDS_FILE" \
  -nats-ca "$ca_file" \
  -http-ca "${HTTP_CA_FILE:-./certs/ca.crt}" \
  -http-cert "${HTTP_CERT_FILE:-./certs/$AGENT_ID.crt}" \
  -http-key "${HTTP_KEY_FILE:-./certs/$AGENT_ID.key}" \
  -jetstream \
  -workers "${AGENT_WORKERS:-4}" \
  -max-chunk-bytes "${MAX_CHUNK_BYTES:-8388608}"
