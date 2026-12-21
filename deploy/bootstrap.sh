#!/bin/sh
# doroga bootstrap — curl -fsSL doroga.cache-node.online | sh
#
# The bare-domain one-liner entry point (the frs-style client sniff puts
# this script behind plain curl; PowerShell clients are served /win by
# nginx). Branches on the OS at runtime:
#   Linux  -> the systemd/nft installer (/install.sh)
#   Darwin -> the mac installer (/mac)
#
# Pipe-safe by design: the real installer is downloaded to a temp file
# and executed with stdin detached, so no piped script bytes can ever be
# consumed by an interactive prompt downstream.
#
# Env passthrough works as usual (DOROGA_AWG=1, DOROGA_TAG=latest, ...).

set -u
BASE="https://doroga.cache-node.online"

TMP="$(mktemp -d)" || { echo "FAIL: mktemp -d not available" >&2; exit 1; }

case "$(uname -s)" in
  Darwin)
    echo "==> macOS detected: fetching the mac installer"
    curl -fsSL "$BASE/mac" -o "$TMP/doroga-mac.sh" || { rm -rf "$TMP"; exit 1; }
    bash "$TMP/doroga-mac.sh" </dev/null
    rc=$?
    ;;
  Linux)
    echo "==> Linux detected: fetching the installer"
    curl -fsSL "$BASE/install.sh" -o "$TMP/install.sh" || { rm -rf "$TMP"; exit 1; }
    sh "$TMP/install.sh" </dev/null
    rc=$?
    ;;
  *)
    echo "This one-liner targets Linux and macOS." >&2
    echo "Windows: powershell -ExecutionPolicy Bypass -Command \"irm $BASE | iex\"" >&2
    rm -rf "$TMP"
    exit 1
    ;;
esac

rm -rf "$TMP"
exit $rc
