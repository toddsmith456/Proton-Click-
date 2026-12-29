#!/bin/sh
# Build the userspace WireGuard binary for the architecture being packaged.
#
# Ubuntu Touch devices mostly run kernels older than 5.6 (Halium ports, 4.4-4.9),
# so the kernel's WireGuard module is usually absent. wireguard-go covers that
# case; it is built here rather than committed as a binary so the build is
# reproducible from a pinned upstream commit.
#
# Requires Go >= 1.23 (not needed if src/vendor already has the binary).
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
ARCH=${ARCH:-arm64}
WIREGUARD_GO_COMMIT=${WIREGUARD_GO_COMMIT:-b3bc704ef0ee21a36298601a9e1e5ff90377ac52}
TARGET="$ROOT/src/vendor/wireguard-go-$ARCH"

case "$ARCH" in
    arm64) GOARCH=aarch64 ;;
    armhf) GOARCH=arm ;;
    amd64) GOARCH=amd64 ;;
    *) echo "unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

if [ -x "$TARGET" ]; then
    echo "wireguard-go for $ARCH already present: $TARGET"
    exit 0
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

echo "building wireguard-go ($WIREGUARD_GO_COMMIT) for $ARCH"
git clone --quiet https://github.com/WireGuard/wireguard-go.git "$WORK/src"
git -C "$WORK/src" checkout --quiet "$WIREGUARD_GO_COMMIT"
mkdir -p "$ROOT/src/vendor"
(cd "$WORK/src" && CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" \
    go build -trimpath -ldflags="-s -w" -o "$TARGET" .)
chmod 0755 "$TARGET"
echo "wrote $TARGET"
