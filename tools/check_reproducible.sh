#!/bin/sh
# Rebuild the committed click from this tree and compare the bytes.
#
#   tools/check_reproducible.sh          # rebuild into a temp dir and compare
#   tools/check_reproducible.sh DIR      # rebuild into DIR and compare
#
# Exit status: 0 if the rebuild is byte-identical to dist/*.click, 1 if it is
# not, 2 if there is nothing to compare. Prints a one-line verdict either way, so
# a release log records whether the published hash is reproducible.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=${1:-}
CLEANUP=no
if [ -z "$WORK" ]; then
    WORK=$(mktemp -d)
    CLEANUP=yes
fi
trap '[ "$CLEANUP" = yes ] && rm -rf "$WORK"' EXIT

# Newest version wins, so a leftover older click in dist/ cannot mask the real
# artefact (that is one way a stale file hides in a release).
committed=$(ls "$ROOT"/dist/*.click 2>/dev/null | sort -V | tail -1 || true)
if [ -z "$committed" ]; then
    echo "reproducibility: no committed click in dist/ to compare against"
    exit 2
fi

python3 "$ROOT/tools/build_click.py" \
    --arch arm64 --framework ubuntu-touch-24.04-1.x \
    --output "$WORK/" --quiet
rebuilt=$(ls "$WORK"/*.click | sort -V | tail -1)

if cmp "$rebuilt" "$committed"; then
    echo "reproducibility: identical ($(basename "$committed"))"
    exit 0
fi
echo "reproducibility: differs"
echo "  committed: $(sha256sum "$committed")"
echo "  rebuilt:   $(sha256sum "$rebuilt")"
exit 1
