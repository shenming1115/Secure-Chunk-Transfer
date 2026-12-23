#!/bin/sh
# Operator-run on DC. Never reads a private key or contacts an SSH server.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
exec python3 -E -B "$SCRIPT_DIR/dc_bootstrap.py" "$@"
