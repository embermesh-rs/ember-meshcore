#!/usr/bin/env bash
# Fetch the three pinned C++ oracle trees (all public) into <dir>/meshcore, <dir>/zephcore and <dir>/fluxcore, and
# print the lines that point the build at them (for $GITHUB_ENV).
#
#   UPSTREAM_URL, UPSTREAM_SHA, ZEPHCORE_URL, ZEPHCORE_SHA, FLUXCORE_URL, FLUXCORE_SHA=... \
#     .github/scripts/fetch-oracle.sh <dir>
#
# The generated vectors do not depend on line endings (the source digests fold CRLF to LF), so a
# plain checkout is right for both.
set -euo pipefail
dir="${1:?usage: fetch-oracle.sh <dir>}"

fetch() { # dir url sha
  git init -q "$1"
  git -C "$1" remote add origin "$2"
  git -C "$1" fetch -q --depth 1 origin "$3"
  git -C "$1" -c advice.detachedHead=false checkout -q FETCH_HEAD
  test "$(git -C "$1" rev-parse HEAD)" = "$3"
}

fetch "$dir/meshcore" "$UPSTREAM_URL" "$UPSTREAM_SHA"
fetch "$dir/zephcore" "$ZEPHCORE_URL" "$ZEPHCORE_SHA"
fetch "$dir/fluxcore" "$FLUXCORE_URL" "$FLUXCORE_SHA"
echo "MESHCORE_UPSTREAM=$dir/meshcore"
echo "ZEPHCORE_UPSTREAM=$dir/zephcore"
echo "FLUXCORE_UPSTREAM=$dir/fluxcore"
