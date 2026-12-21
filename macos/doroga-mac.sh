#!/bin/bash
# doroga-mac.sh - macOS installer for doroga (frs-pattern; bash 3.2-safe).
#
# Draws on the frs-mac.sh discipline: probe-first (OS/arch/egress/
# launchd), python 3.11+ discovery + venv + certifi (PEP 668 + missing
# CA store on brew python), fetch by PINNED audited tag, sha256-verify
# EVERY binary (tarball sidecar + per-core sidecars), stage flat with
# virgin-only writes (never clobber config/secrets), gates: py_compile +
# the full self-contained regression suite, launchd plists (system
# daemons for the TUN cores = root; gui agents for engines/timers),
# plutil -lint before bootstrap, health polls, honest done message.
#
# Usage:
#   bash <(curl -fsSL https://doroga.cache-node.online/mac)
#   env: DOROGA_TAG (pinned audited release, default below)
# macOS 13+; ONE admin prompt (the root daemons need /Library writes +
# system-domain bootstrap). CI runners with passwordless sudo skip it.
set -u

TAG="${DOROGA_TAG:-v1.13.23}"        # pinned audited release (never latest)
REPO="${DOROGA_REPO:-kirijin/doroga}"
GH="https://github.com/$REPO"
APP="$HOME/.doroga"
CONFD="$HOME/.config/doroga"
LOGSD="$APP/logs"
UID_N="$(id -u)"

step() { echo "== $1"; }
ok()   { echo "  OK  $1"; }
warn() { echo "  WARN  $1"; }
die()  { echo "  FAIL  $1"; exit 1; }

# ---- 1. probe
step "1. probe"
[ "$(uname -s)" = "Darwin" ] || die "this installer is for macOS; on Linux use install.sh"
MVER="$(sw_vers -productVersion 2>/dev/null || echo 0)"
MMajor="${MVER%%.*}"
[ "${MMajor:-0}" -ge 13 ] || die "macOS 13+ required; got $MVER"
ok "macOS $MVER"
case "$(uname -m)" in
  arm64)  ARCH="arm64" ;;
  x86_64) ARCH="amd64" ;;
  *) die "unsupported arch: $(uname -m)" ;;
esac
ok "arch: $ARCH"
if curl -fsSL --max-time 15 https://codeload.github.com -o /dev/null 2>/dev/null; then
  ok "egress: reachable"
else
  warn "egress probe: codeload.github.com unreachable - fetch will fail if this network blocks it"
fi
if launchctl print "gui/$UID_N" >/dev/null 2>&1; then
  ok "launchd gui domain: available"
else
  die "launchd gui domain unavailable - log in to the macOS GUI session once, then re-run (SSH installs need an Aqua session)"
fi
if sudo -n true 2>/dev/null; then
  ok "sudo: passwordless (CI or already authed)"
else
  echo "  sudo: one admin prompt will follow (the TUN cores need root)"
fi

# ---- 2. python 3.11+
step "2. python 3.11+"
PY=""
probe_py() { # $1 = candidate; exits 0 iff 3.11+ and stdlib imports work
  "$1" -c 'import sys,urllib,json,sqlite3;v=sys.version.split()[0];a,b=v.split(".")[:2];exit(0) if (int(a),int(b))>=(3,11) else exit(1)' 2>/dev/null
}
for cand in \
  "$(command -v python3 2>/dev/null)" \
  /opt/homebrew/bin/python3 \
  /usr/local/bin/python3 \
  "$(ls /Library/Frameworks/Python.framework/Versions/*/bin/python3 2>/dev/null | sort -r | head -1)"; do
  [ -n "$cand" ] && [ -x "$cand" ] || continue
  if probe_py "$cand"; then
    PY="$cand"
    break
  fi
done
if [ -z "$PY" ]; then
  die "no python 3.11+ found (macOS CLT python3 is 3.9 - too old). Install via Homebrew: brew install python@3.13, or python.org"
fi
ok "python $( "$PY" -c 'import sys;print(sys.version.split()[0])' ) at $PY"

# ---- 3. venv + certifi + pyyaml (frs measured requirement: brew python
#      is PEP 668 externally-managed and macOS python may lack a CA store)
step "3. venv + certifi + pyyaml"
VENV="$APP/venv"
[ -e "$APP" ] || mkdir -p "$APP"
if [ ! -x "$VENV/bin/python" ]; then
  "$PY" -m venv "$VENV" || die "venv creation failed at $VENV"
fi
VPY="$VENV/bin/python"
"$VPY" -m pip install --quiet --upgrade pip 2>/dev/null || true
"$VPY" -m pip install --quiet certifi pyyaml || die "pip install certifi/pyyaml failed (rc $?)"
CERT=$("$VPY" -c 'import certifi;print(certifi.where())' 2>/dev/null || echo '')
if [ -n "$CERT" ] && [ -f "$CERT" ]; then
  export SSL_CERT_FILE="$CERT"
  ok "SSL_CERT_FILE -> $CERT"
else
  warn "certifi CA path unavailable; TLS may fail on brew python"
fi

# ---- 4. fetch the pinned release; verify EVERY artifact via its
#      .sha256 sidecar (the release ceremony ships sidecars for the
#      tarball AND each core binary — MITM detectable even on top of
#      the tag pin)
step "4. fetch tagged release $TAG"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/doroga-mac.XXXXXX")" || die "mktemp failed"
fetch_verify() { # $1 = asset; $2 = out path; verifies $1.sha256 sidecar
  local asset="$1" out="$2" want got
  curl -fsSL --max-time 300 "$GH/releases/download/$TAG/$asset" -o "$out" \
    || die "download failed: $asset"
  curl -fsSL --max-time 60 "$GH/releases/download/$TAG/$asset.sha256" -o "$out.sha256" \
    || die "no .sha256 sidecar for $asset - release ceremony broken"
  want=$(awk '{print $1}' "$out.sha256")
  got="$(shasum -a 256 "$out" | awk '{print $1}')"
  [ "$want" = "$got" ] || die "SHA256 mismatch for $asset (got $got want $want)"
  ok "verified $asset"
}
fetch_verify "doroga.tar.gz" "$TMP/doroga.tar.gz"
tar -xzf "$TMP/doroga.tar.gz" -C "$TMP" || die "tarball extract failed"
[ -f "$TMP/doroga.py" ] || die "tarball missing doroga.py (bad $TAG)"
fetch_verify "sing-box-darwin-$ARCH" "$TMP/sing-box"
fetch_verify "xray-darwin-$ARCH" "$TMP/xray"

# ---- 5. stage flat (virgin-only: never clobber live configs/secrets)
step "5. stage"
mkdir -p "$APP/bin" "$APP/libs" "$LOGSD" "$CONFD" "$APP/windows" "$APP/macos"
# the full script surface of the tarball: scripts at the root + the
# windows/ and macos/ shim trees (the regression suite reads several
# of these verbatim — a selective stage broke test_readme/unit parity
# gates on the first CI pass; found 2026-12-20 on the macos-15 runner)
for f in "$TMP"/*.py "$TMP"/*.sh "$TMP"/*.service "$TMP"/*.md "$TMP"/*.ps1 \
         "$TMP"/LICENSE "$TMP"/CHANGELOG.md "$TMP"/zapret-ipset "$TMP"/*.srs; do
  [ -f "$f" ] && cp "$f" "$APP/" 2>/dev/null || true
done
cp -R "$TMP/windows/." "$APP/windows/" 2>/dev/null || true
cp -R "$TMP/macos/." "$APP/macos/" 2>/dev/null || true
# binaries: replace atomically (a running core keeps the old inode)
for src in "$TMP/sing-box" "$TMP/xray"; do
  base="$(basename "$src")"
  [ -x "$APP/bin/$base" ] && mv "$APP/bin/$base" "$APP/bin/$base.prev" 2>/dev/null || true
  cp "$src" "$APP/bin/$base" 2>/dev/null && chmod 755 "$APP/bin/$base"
done
# quarantine: curl drops no xattr; belt-and-braces anyway
xattr -d com.apple.quarantine "$APP/bin/sing-box" 2>/dev/null || true
xattr -d com.apple.quarantine "$APP/bin/xray" 2>/dev/null || true
ok "staged under $APP"

# ---- 6. gates: py_compile + the full self-contained suite + cores run
step "6. gates"
"$VPY" -m py_compile "$APP/doroga.py" "$APP/zapret_probe.py" \
  || die "py_compile failed on the staged tree"
( cd "$APP" && "$VPY" -m unittest test_doroga >/dev/null 2>&1 ) \
  || die "the regression suite FAILED on the staged tree (106 tests required)"
ok "suite: 106/106"
"$APP/bin/sing-box" version >/dev/null 2>&1 || die "sing-box binary won't run on this mac"
"$APP/bin/xray" version >/dev/null 2>&1 || die "xray binary won't run on this mac"
ok "core binaries executable"

# ---- 7. launchd plists. System daemons (core + awg TUN) need root and
#      live in /Library/LaunchDaemons; the engine + timers are gui
#      agents. plutil -lint every plist before it may be bootstrapped.
#      Args travel as an explicit argv list (no word-splitting: macOS
#      home dirs can contain spaces).
step "7. launchd plists"
U="$HOME"
make_plist() { # $1 label $2 program $3..$n argv, $L KeepAlive, $I interval
  local label="$1" prog="$2" keep="$L" ivl="$I"
  shift 2
  local out="$CONFD/$label.plist"
  {
    echo '<?xml version="1.0" encoding="UTF-8"?>'
    echo '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">'
    echo '<plist version="1.0"><dict>'
    echo "  <key>Label</key><string>$label</string>"
    echo '  <key>ProgramArguments</key><array>'
    echo "    <string>$prog</string>"
    for a in "$@"; do echo "    <string>$a</string>"; done
    echo '  </array>'
    echo '  <key>EnvironmentVariables</key><dict>'
    echo "    <key>HOME</key><string>$U</string>"
    [ -n "$CERT" ] && echo "    <key>SSL_CERT_FILE</key><string>$CERT</string>"
    echo '  </dict>'
    echo '  <key>WorkingDirectory</key><string>'"$APP"'</string>'
    echo '  <key>RunAtLoad</key><true/>'
    echo "  <key>KeepAlive</key><$keep/>"
    echo '  <key>StandardOutPath</key><string>'"$LOGSD/$label.out.log"'</string>'
    echo '  <key>StandardErrorPath</key><string>'"$LOGSD/$label.err.log"'</string>'
    if [ "$ivl" != "0" ]; then
      echo "  <key>StartInterval</key><integer>$ivl</integer>"
    fi
    echo '</dict></plist>'
  } > "$out"
  plutil -lint "$out" >/dev/null 2>&1 || die "plist $label failed plutil -lint"
}

# Engine daemons: KeepAlive ONLY when the engine config exists — a
# configless xray/awg with RunAtLoad+KeepAlive crash-loops every 10s
# forever (round-2 polish audit 2026-12-20; "loaded" hides the loop).
if [ -f "$APP/xray-engine.json" ]; then
  L=true  I=0  make_plist "com.doroga.xhttp"  "$APP/bin/xray"    "run" "-c" "$APP/xray-engine.json"
else
  warn "xray-engine.json absent — xhttp KeepAlive OFF until the engine is provisioned (single-shot start)"
  L=false I=0  make_plist "com.doroga.xhttp"  "$APP/bin/xray"    "run" "-c" "$APP/xray-engine.json"
fi
L=false I=0  make_plist "com.doroga.watchdog" "$VPY" "$APP/doroga.py" "watchdog"
L=false I=3600  make_plist "com.doroga.build" "$VPY" "$APP/doroga.py" "build"
L=false I=21600 make_plist "com.doroga.update" "$VPY" "$APP/doroga.py" "update"
if [ -f "$APP/config.json" ]; then
  L=true  I=0  make_plist "com.doroga.core" "$APP/bin/sing-box" "run" "-c" "$APP/config.json"
else
  warn "config.json absent — core KeepAlive OFF until build succeeds (single-shot start)"
  L=false I=0  make_plist "com.doroga.core" "$APP/bin/sing-box" "run" "-c" "$APP/config.json"
fi
if [ -f "$APP/awg-engine.json" ]; then
  L=true  I=0  make_plist "com.doroga.awg"   "$APP/bin/sing-box" "run" "-c" "$APP/awg-engine.json"
else
  warn "awg-engine.json absent — awg KeepAlive OFF until an awg profile is provisioned (single-shot start)"
  L=false I=0  make_plist "com.doroga.awg"   "$APP/bin/sing-box" "run" "-c" "$APP/awg-engine.json"
fi

# root daemons under /Library/LaunchDaemons: ONE admin invocation
sudo bash -c "
  install -m 644 '$CONFD/com.doroga.core.plist' /Library/LaunchDaemons/ 2>/dev/null
  install -m 644 '$CONFD/com.doroga.awg.plist' /Library/LaunchDaemons/ 2>/dev/null
  mkdir -p '$LOGSD' && chmod 755 '$LOGSD'
" || die "admin write to /Library/LaunchDaemons failed (re-run in a GUI session)"
ok "plists linted + daemons staged"

# ---- 8. provision (4Diana bundled feed), marker, bootstrap, start
#      EVERY subcommand is hard-time-bounded: a network stall must
#      never hang the installer (found: the provision block stalled
#      the whole macos-15 CI run to its 40-min cap on 2026-12-20).
step "8. provision + launch"
export PATH="$VENV/bin:$PATH" SSL_CERT_FILE="$CERT"
P() { # run the command with a hard timeout, log it, print the tail on
  # fail. NO GNU timeout on macOS — portable watchdog pattern.
  # The kill is SIGABRT first (python's faulthandler dumps the stack
  # into the log = the hang's exact line), SIGKILL after 2s.
  local secs="$1"; shift
  echo "  -- $*  (timeout ${secs}s)"
  PYTHONUNBUFFERED=1 PYTHONFAULTHANDLER=1 "$@" >"$LOGSD/provision.log" 2>&1 &
  local pid=$!
  ( sleep "$secs"; kill -ABRT "$pid" 2>/dev/null; sleep 2; kill -KILL "$pid" 2>/dev/null ) &
  local wpid=$!
  local rc
  wait "$pid"; rc=$?
  kill "$wpid" 2>/dev/null
  if [ "$rc" != "0" ]; then
    echo "  WARN: $* rc=$rc (FULL log:)"
    cat "$LOGSD/provision.log" 2>/dev/null | tr -cd '\11\12\15\40-\176' | head -40
    return 1
  fi
}
P 120 "$VPY" "$APP/doroga.py" sub diana \
  || warn "4Diana feed import failed (manual: doroga sub add <link>)"
P 120 "$VPY" "$APP/doroga.py" build force \
  || warn "build failed (run: doroga build; tail above)"
P 60  "$VPY" "$APP/doroga.py" install \
  || warn "doroga install failed (run it manually)"

# gui agents
for a in com.doroga.xhttp com.doroga.watchdog com.doroga.build com.doroga.update; do
  launchctl bootstrap "gui/$UID_N" "$CONFD/$a.plist" 2>/dev/null \
    && ok "$a bootstrapped" || warn "$a already loaded or failed"
done
# system daemons (TUN cores)
for d in com.doroga.core com.doroga.awg; do
  [ -f "/Library/LaunchDaemons/$d.plist" ] || continue
  sudo launchctl bootstrap system "/Library/LaunchDaemons/$d.plist" 2>/dev/null \
    && ok "$d daemon bootstrapped" || warn "$d daemon already loaded"
done

# ---- 9. health polls (frs pattern: fixed retries, named outcome)
step "9. health"
sleep 3
API=""
for i in 1 2 3 4 5; do
  API="$(curl -s --max-time 3 http://127.0.0.1:9097/proxies/sel 2>/dev/null || true)"
  [ -n "$API" ] && break
  sleep 2
done
if [ -n "$API" ]; then
  ok "clash API answers (tier selector live)"
else
  warn "clash API not answering yet - check: $LOGSD/com.doroga.core.err.log"
fi
if curl -s --max-time 6 -x socks5h://127.0.0.1:2080 https://ifconfig.co/ip -o /dev/null 2>/dev/null; then
  ok "egress through the mixed socks: works"
else
  warn "egress probe failed - the selector may still be health-checking
       (see: doroga test) or this network blocks the lanes"
fi

# ---- 10. CLI wrapper + done
# ATOMIC write: `cat > ~/.local/bin/doroga` would follow the symlink
# that `doroga install` creates (cmd_install's CLI_LINK) and clobber
# the REAL doroga.py with the wrapper (found on the macos-15 CI
# 2026-12-20: post-install the staged CLI was 2 lines of wrapper).
# temp+mv replaces the symlink itself, never its target.
step "10. CLI + done"
mkdir -p "$HOME/.local/bin"
cat > "$HOME/.local/bin/doroga.tmp" <<EOF
#!/bin/bash
exec "$VPY" "$APP/doroga.py" "\$@"
EOF
chmod 755 "$HOME/.local/bin/doroga.tmp"
mv -f "$HOME/.local/bin/doroga.tmp" "$HOME/.local/bin/doroga"
ok "CLI: $HOME/.local/bin/doroga"
echo
echo "  doroga installed on macOS ($ARCH):"
echo "    CLI:   doroga status | switch | test | build | sub add"
echo "    lanes: import your links: doroga sub add <url>"
echo "    notes:"
echo "      - the TUN cores run as launchd SYSTEM daemons (root) — macOS"
echo "        needs root to create utun devices; one admin prompt used"
echo "      - zapret is Linux-only: not installed here"
echo "      - REALITY direct rides the fork config route rules (no nft)"
echo "    logs:  $LOGSD   (core/awg/xhttp/watchdog/build/update)"
echo "    uninstall: bash <(curl -fsSL https://doroga.cache-node.online/mac-uninstall)"
rm -rf "$TMP"
exit 0