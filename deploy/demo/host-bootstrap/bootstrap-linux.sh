#!/bin/sh
# Operator-run locally. Configuration values are read only from a JSON file.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
exec python3 -E -B "$SCRIPT_DIR/linux_bootstrap.py" "$@"
