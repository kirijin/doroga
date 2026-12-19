#!/bin/sh
# release-tarball builder — ALWAYS use git archive (never raw tar over
# the worktree: the worktree carries git-ignored junk — __pycache__,
# staged secrets — that raw tar silently ships; found by the 2026-12-20
# deep audit when v1.11.0's tarball contained windows/__pycache__).
set -eu
REF="${1:-HEAD}"
OUT="${2:-doroga.tar.gz}"
cd "$(dirname "$0")"
git archive --format=tar.gz -o "$OUT" "$REF"
n=$(tar tzf "$OUT" | grep -c pycache || true)
echo "built $OUT from $REF ($(stat -c %s "$OUT") bytes); pycache entries: ${n:-0}"
