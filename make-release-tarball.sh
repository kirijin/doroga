#!/bin/sh
# release-tarball builder — ALWAYS use git archive (never raw tar over
# the worktree: the worktree carries git-ignored junk — __pycache__,
# staged secrets — that raw tar silently ships; found by the 2026-12-20
# deep audit when v1.11.0's tarball contained windows/__pycache__).
# Emits doroga.tar.gz + doroga.tar.gz.sha256 (the installer sidecar
# verification contract: every release asset is verified from its
# .sha256 sidecar on macOS; Windows verifies core exes the same way).
set -eu
REF="${1:-HEAD}"
OUT="${2:-doroga.tar.gz}"
cd "$(dirname "$0")"
git archive --format=tar.gz -o "$OUT" "$REF"
# the sidecar must record the BASENAME (the installer may verify with
# sha256sum -c, and a build-machine absolute path breaks every other box
# — found live: v1.13.19's fresh installs died on /tmp/... not existing)
( cd "$(dirname "$OUT")" && shasum -a 256 "$(basename "$OUT")" | awk '{print $1"  "$2}' ) > "$OUT.sha256"
n=$(tar tzf "$OUT" | grep -c pycache || true)
echo "built $OUT from $REF ($(stat -c %s "$OUT") bytes); pycache entries: ${n:-0}"
echo "sidecar: $OUT.sha256"
