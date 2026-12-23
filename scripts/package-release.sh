#!/usr/bin/env bash
# Build release archives for every supported platform.
# Usage: scripts/package-release.sh VERSION [OUTPUT_DIR]
set -euo pipefail

VERSION=${1:?usage: scripts/package-release.sh VERSION [OUTPUT_DIR]}
[[ "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "version must look like v1.0.0" >&2; exit 2; }
REPO=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "${2:-$REPO/dist/release}"
OUT=$(cd "${2:-$REPO/dist/release}" && pwd)
STAGE=$(mktemp -d)
trap 'rm -rf -- "$STAGE"' EXIT

PROGRAMS=(sender receiver agent coordinator transferctl transfer-batch transfer-status
          agent-keygen receiver-keygen inventory-sign analyze)
PLATFORMS=(linux/amd64 linux/arm64 windows/amd64 darwin/amd64 darwin/arm64)

cd "$REPO"

# The programs are statically linked, so ship the licence of every linked module.
mkdir "$STAGE/licenses"
cp internal/transferctl/consoleui/assets/vendor/three/LICENSE "$STAGE/licenses/three.js.txt"
cp "$(go env GOROOT)/LICENSE" "$STAGE/licenses/go.txt"
while IFS=$'\t' read -r module dir; do
  [[ -n "$module" ]] || continue
  cp "$dir/LICENSE" "$STAGE/licenses/${module//\//_}.txt"
done < <(go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}}{{"\t"}}{{.Dir}}{{end}}{{end}}' ./cmd/... | sort -u)
chmod -R u+w "$STAGE/licenses"
for platform in "${PLATFORMS[@]}"; do
  os=${platform%/*}; arch=${platform#*/}; suffix=""
  [[ "$os" == windows ]] && suffix=".exe"
  name="secure-chunk-transfer_${VERSION#v}_${os}_${arch}"
  mkdir -p "$STAGE/$name/config"
  for program in "${PROGRAMS[@]}"; do
    CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w" \
      -o "$STAGE/$name/$program$suffix" "./cmd/$program"
  done
  cp README.md LICENSE THIRD_PARTY.md "$STAGE/$name/"
  cp -r "$STAGE/licenses" "$STAGE/$name/licenses"
  cp config/*.example.json config/*.example.conf "$STAGE/$name/config/"
  if [[ "$os" == windows ]]; then
    (cd "$STAGE" && zip -qr -X "$OUT/$name.zip" "$name")
  else
    tar -C "$STAGE" --owner=0 --group=0 --numeric-owner -czf "$OUT/$name.tar.gz" "$name"
  fi
  echo "packaged $name"
done
(cd "$OUT" && sha256sum secure-chunk-transfer_"${VERSION#v}"_* > SHA256SUMS)
