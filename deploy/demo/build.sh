#!/usr/bin/env bash
# Source-only demo packaging tool. It never starts a service or contacts a host.
set -euo pipefail
umask 077

DEMO_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
REPO=$(git -C "$DEMO_DIR" rev-parse --show-toplevel)
BRANCH=$(git -C "$REPO" symbolic-ref --quiet --short HEAD)
# Set DEMO_BUILD_BRANCH to pin builds to one branch (development used feature/demo-deploy).
if [[ -n "${DEMO_BUILD_BRANCH:-}" && "$BRANCH" != "$DEMO_BUILD_BRANCH" ]]; then
  printf 'Refusing build on branch %s; expected %s.\n' "$BRANCH" "$DEMO_BUILD_BRANCH" >&2
  exit 20
fi
if [[ ${1:-} == static ]]; then
  shift
  command -v python3 >/dev/null || { printf 'Required local tool missing: python3\n' >&2; exit 20; }
  exec python3 "$DEMO_DIR/replay_site.py" "$@"
fi
if [[ $# -ne 0 ]]; then
  printf 'Usage: build.sh [static [--data-source DIR] [--out DIR]]\n' >&2
  exit 20
fi
if [[ -n $(git -C "$REPO" status --porcelain --untracked-files=normal -- '*.go' go.mod go.sum internal/transferctl/consoleui/assets) ]]; then
  printf 'Refusing build: Go sources, go.mod/go.sum or embedded console assets are dirty/untracked.\n' >&2
  exit 20
fi
for tool in go python3; do
  command -v "$tool" >/dev/null || { printf 'Required local tool missing: %s\n' "$tool" >&2; exit 20; }
done

DIST="$DEMO_DIR/dist"
if [[ -e "$DIST" || -L "$DIST" ]]; then
  printf 'Refusing to overwrite %s; retain or move the previous package first.\n' "$DIST" >&2
  exit 20
fi
COMMIT=$(git -C "$REPO" rev-parse --verify HEAD)
export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOWORK=off CGO_ENABLED=0
unset GOFLAGS
GO_VERSION=$(go version)
STAGE=$(mktemp -d "$DEMO_DIR/.dist-build.XXXXXXXX")
trap 'printf "Build failed; retained staging evidence: %s\n" "$STAGE" >&2' ERR
mkdir -- "$STAGE/linux" "$STAGE/windows"

COMMANDS=(sender receiver agent coordinator receiver-keygen agent-keygen transferctl)
for target_os in linux windows; do
  suffix=""
  [[ "$target_os" != windows ]] || suffix=".exe"
  for command_name in "${COMMANDS[@]}"; do
    printf 'Building %s/%s (%s/amd64)\n' "$target_os" "$command_name$suffix" "$target_os"
    (
      cd -- "$REPO"
      GOOS="$target_os" GOARCH=amd64 go build -mod=readonly -trimpath -buildvcs=false \
        -o "$STAGE/$target_os/$command_name$suffix" "./cmd/$command_name"
    )
  done
done

# Freeze source identity again before publication; demo files may be untracked.
if [[ $(git -C "$REPO" rev-parse --verify HEAD) != "$COMMIT" ||
      $(git -C "$REPO" symbolic-ref --quiet --short HEAD) != "$BRANCH" ||
      -n $(git -C "$REPO" status --porcelain --untracked-files=normal -- '*.go' go.mod go.sum internal/transferctl/consoleui/assets) ]]; then
  printf 'Source identity changed during build; package not published.\n' >&2
  exit 20
fi
python3 - "$STAGE" "$COMMIT" "$BRANCH" "$GO_VERSION" <<'PY'
import datetime
import hashlib
from pathlib import Path
import sys

stage, commit, branch, go_version = Path(sys.argv[1]), *sys.argv[2:]
info = (
    "schema=capstone-demo-build-v1\n"
    f"source_commit={commit}\n"
    f"source_branch={branch}\n"
    f"go_version={go_version}\n"
    f"built_utc={datetime.datetime.now(datetime.timezone.utc).isoformat()}\n"
    "linux_GOOS=linux\nlinux_GOARCH=amd64\n"
    "windows_GOOS=windows\nwindows_GOARCH=amd64\n"
    "CGO_ENABLED=0\n"
    "build_flags=-mod=readonly -trimpath -buildvcs=false\n"
    "GOTOOLCHAIN=local\nGOPROXY=off\nGOSUMDB=off\nGOWORK=off\n"
    "tracked_go_sources_clean=true\n"
    "embedded_console_assets_clean=true\n"
    "session_metadata_flags=hosts-file,read-only-file\n"
    "session_follow_v1=true\n"
    "coordinator_multi_options=checkpoint-min-interval,dispatch-saturation-break (default off; demo.py passes -checkpoint-min-interval 1s -dispatch-saturation-break)\n"
    "untracked_go_sources_absent=true\n"
)
with (stage / "build-info.txt").open("xb") as output:
    output.write(info.encode("utf-8"))
files = sorted((p for p in stage.rglob("*") if p.is_file()),
               key=lambda p: p.relative_to(stage).as_posix())
if len(files) != 15:
    raise ValueError("expected fourteen binaries and one build-info.txt")
rows = []
for path in files:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    rows.append(f"{digest.hexdigest()}  {path.relative_to(stage).as_posix()}\n")
with (stage / "SHA256SUMS").open("xb") as output:
    output.write("".join(rows).encode("ascii"))
PY
if [[ -e "$DIST" || -L "$DIST" ]]; then
  printf 'Destination appeared during build; retained staging evidence: %s\n' "$STAGE" >&2
  exit 20
fi
mv -T -- "$STAGE" "$DIST"
trap - ERR
printf 'Built local package: %s\n' "$DIST"
printf 'No deployment or service startup was performed.\n'
