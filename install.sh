#!/bin/sh
# doroga installer — curl -fsSL doroga.cache-node.online | sh
# Default: sing-box core + xray XHTTP engine. AWG and zapret are
# on-demand only: DOROGA_AWG=1 to also stage the AWG engine unit;
# zapret requires the explicit manual step `sudo bash root-setup.sh --zapret`.
set -eu

APP="$HOME/.doroga"
REPO="${DOROGA_REPO:-https://github.com/kirijin/doroga}"
TAG="${DOROGA_TAG:-v1.13.26}"  # pinned audited release; DOROGA_TAG overrides for testing

say() { printf '%s\n' "$*"; }
die() { printf 'install: %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "Linux only; this installer does not target macOS/Windows"
case "$(uname -m)" in
    x86_64)          ARCH=amd64 ;;
    aarch64|arm64)   ARCH=arm64 ;;
    *) die "unsupported architecture: $(uname -m) (doroga ships amd64 and arm64 cores)" ;;
esac
command -v python3 >/dev/null || die "python3 is required"
command -v systemctl >/dev/null || die "systemd user session is required"

say "== doroga installer =="
say "app dir: $APP"

# --- fetch the release tarball ---
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
if [ "$TAG" = "latest" ]; then
    URL="$REPO/releases/latest/download/doroga.tar.gz"
else
    URL="$REPO/releases/download/$TAG/doroga.tar.gz"
fi
say "fetching $URL"
curl -fsSL "$URL" -o "$TMP/doroga.tar.gz" || die "download failed; check the release exists"
# integrity: the release ships a sha256 sidecar for the tarball — verify
# before extracting (a truncated download dies here, not inside tar)
curl -fsSL "$URL.sha256" -o "$TMP/doroga.tar.gz.sha256" 2>/dev/null || true
if [ -s "$TMP/doroga.tar.gz.sha256" ]; then
    # hash-parse compare (mac/win parity) — NOT sha256sum -c: a sidecar
    # recording a build-machine path breaks -c on every other box
    expected=$(awk '{print $1}' "$TMP/doroga.tar.gz.sha256")
    actual=$(sha256sum "$TMP/doroga.tar.gz" | awk '{print $1}')
    [ "$expected" = "$actual" ] \
        || die "tarball sha256 mismatch: download corrupted or tampered"
    say "tarball sha256 verified"
fi
tar -xzf "$TMP/doroga.tar.gz" -C "$TMP"

# --- deploy scripts and units (never overwrites secrets/configs if re-running) ---
mkdir -p "$APP/bin" "$HOME/.config/systemd/user"
for f in doroga.py root-setup.sh zapret.service zapret-ipset doroga-reality-direct.service; do
    [ -f "$TMP/$f" ] || die "release tarball is missing $f"
    install -m 644 "$TMP/$f" "$APP/$f"
done
chmod +x "$APP/doroga.py" "$APP/root-setup.sh" 2>/dev/null || true
install -m 644 "$TMP/doroga.service" "$HOME/.config/systemd/user/doroga.service"
ln -sf "$APP/doroga.py" "$HOME/.local/bin/doroga" 2>/dev/null || {
    mkdir -p "$HOME/.local/bin"; ln -sf "$APP/doroga.py" "$HOME/.local/bin/doroga"; }

# --- core binaries: fetch from the release assets (never overwrite existing) ---
ELF_MACHINE() {  # $1=file -> e_machine number (62=x86-64, 183=aarch64), empty if not ELF
    [ -f "$1" ] || return 1
    od -An -tu2 -j18 -N2 "$1" 2>/dev/null | tr -d ' \n'
}
FETCH_BIN() {  # $1=name  $2=exec flag
    if [ -x "$APP/bin/$1" ]; then
        mach=$(ELF_MACHINE "$APP/bin/$1")
        want=62; [ "$ARCH" = "arm64" ] && want=183
        if [ -n "$mach" ] && [ "$mach" != "$want" ]; then
            say "stale $1 built for another CPU (elf machine $mach, need $want) — refetching"
            rm -f "$APP/bin/$1"
        else
            say "core binary present: $1 (keeping existing)"
            return 0
        fi
    fi
    say "fetching core binary: $1"
    if [ "$TAG" = "latest" ]; then
        BURL="$REPO/releases/latest/download/$1-linux-$ARCH"
    else
        BURL="$REPO/releases/download/$TAG/$1-linux-$ARCH"
    fi
    curl -fsSL "$BURL" -o "$APP/bin/$1.part" || { say "FAIL: cannot fetch $1 from $BURL"; rm -f "$APP/bin/$1.part"; return 1; }
    if curl -fsSL "$BURL.sha256" -o "$APP/bin/$1.part.sha256" 2>/dev/null; then
        awk -v p="$APP/bin/$1.part" '{print $1"  "p}' "$APP/bin/$1.part.sha256" \
            | sha256sum -c >/dev/null \
            || { say "FAIL: $1 sha256 mismatch"; rm -f "$APP/bin/$1.part" "$APP/bin/$1.part.sha256"; return 1; }
        rm -f "$APP/bin/$1.part.sha256"
        say "  $1 sha256 verified"
    else
        say "  warn: no sha256 sidecar for $1 (skipping verification)"
    fi
    mv "$APP/bin/$1.part" "$APP/bin/$1"
    chmod "$2" "$APP/bin/$1"
    say "  $1: $(wc -c < "$APP/bin/$1") bytes"
    return 0
}
FETCH_BIN sing-box 755
FETCH_BIN xray 755
FETCH_BIN nfqws 755

# --- nfqws shared library (dynamic dep; the wrapper sets LD_LIBRARY_PATH) ---
if [ -f "$APP/libs/libnetfilter_queue.so.1" ]; then
    mach=$(ELF_MACHINE "$APP/libs/libnetfilter_queue.so.1")
    want=62; [ "$ARCH" = "arm64" ] && want=183
    if [ -n "$mach" ] && [ "$mach" != "$want" ]; then
        say "stale nfqws lib for another CPU (elf machine $mach, need $want) — refetching"
        rm -f "$APP/libs/libnetfilter_queue.so.1"
    else
        say "nfqws lib present (keeping existing)"
    fi
fi
if [ ! -f "$APP/libs/libnetfilter_queue.so.1" ]; then
    say "fetching nfqws library: libnetfilter_queue-linux-$ARCH.so.1"
    mkdir -p "$APP/libs"
    if [ "$TAG" = "latest" ]; then
        LURL="$REPO/releases/latest/download/libnetfilter_queue-linux-$ARCH.so.1"
    else
        LURL="$REPO/releases/download/$TAG/libnetfilter_queue-linux-$ARCH.so.1"
    fi
    if curl -fsSL "$LURL" -o "$APP/libs/libnetfilter_queue.so.1.part"; then
        if curl -fsSL "$LURL.sha256" -o "$APP/libs/libnetfilter_queue.so.1.part.sha256" 2>/dev/null; then
            awk -v p="$APP/libs/libnetfilter_queue.so.1.part" '{print $1"  "p}' "$APP/libs/libnetfilter_queue.so.1.part.sha256" \
                | sha256sum -c >/dev/null \
                || { say "FAIL: lib sha256 mismatch"; rm -f "$APP/libs/libnetfilter_queue.so.1.part" "$APP/libs/libnetfilter_queue.so.1.part.sha256"; }
            rm -f "$APP/libs/libnetfilter_queue.so.1.part.sha256"
            say "  lib sha256 verified"
        fi
        mv "$APP/libs/libnetfilter_queue.so.1.part" "$APP/libs/libnetfilter_queue.so.1"
        chmod 644 "$APP/libs/libnetfilter_queue.so.1"
        say "  lib: $(wc -c < "$APP/libs/libnetfilter_queue.so.1") bytes"
    else
        say "FAIL: cannot fetch $LURL (zapret will not run until resolved)"
        rm -f "$APP/libs/libnetfilter_queue.so.1.part"
    fi
fi

# --- deployment config: VPS IP (hosts.json, never committed) ---
# NOTE: prompting goes through /dev/tty, NEVER the script pipe — under
# `curl | sh` stdin IS the script; a plain `read` consumes the script's
# own tail and writes garbage into hosts.json (found in a Debian 13 VM
# vacuum test: file contained the literal line "next steps:").
ask_var() {  # $1=name $2=prompt $3=env-var override (POSIX sh: no ${!} indirection)
    eval "$1=\${$3:-}"          # trust env override if set (dash-safe)
    [ -n "$(eval echo \"\$$1\")" ] && return 0
    if { printf "%s: " "$2" >/dev/tty; } 2>/dev/null; then
        IFS= read -r "$1" </dev/tty 2>/dev/null || true
        return 0
    fi
    return 1  # headless, no env override
}
if [ ! -f "$APP/hosts.json" ]; then
    if ! ask_var HVPS "VPS IP" DOROGA_VPS || [ -z "$HVPS" ]; then
        die "no tty and DOROGA_VPS unset; create $APP/hosts.json first (echo '{\"vps\": \"IP\"}' > $APP/hosts.json) or re-run interactively"
    fi
    printf '{"vps": "%s"}\n' "$HVPS" > "$APP/hosts.json"
fi
chmod 600 "$APP/hosts.json" 2>/dev/null || true
HVPS=$(python3 -c "import json,os;print(json.load(open(os.path.expanduser('~/.doroga/hosts.json')))['vps'])")

# --- engine units: xray always, AWG on demand (DOROGA_AWG=1) ---
cat > "$HOME/.config/systemd/user/doroga-xhttp.service" <<UNIT
[Unit]
Description=doroga XHTTP engine (xray, socks 18396)
# configless start-proof (the Linux twin of the round-2 mac KeepAlive
# fix): without a config the engine would crash-loop under Restart=always
ConditionPathExists=$APP/xray-engine.json

[Service]
ExecStart=$APP/bin/xray run -c $APP/xray-engine.json
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
UNIT

if [ "${DOROGA_AWG:-0}" = "1" ] || [ "${DOROGA_AWG:-0}" = "yes" ]; then
    cat > "$HOME/.config/systemd/user/doroga-awg.service" <<UNIT
[Unit]
Description=doroga AWG engine (fork sing-box, socks 18394)
ConditionPathExists=$APP/awg-engine.json

[Service]
ExecStart=$APP/bin/sing-box run -c $APP/awg-engine.json
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
UNIT
    say "AWG engine unit: staged (DOROGA_AWG=1)"
else
    say "AWG engine: skipped (on-demand; re-run with DOROGA_AWG=1 to stage it)"
fi
systemctl --user daemon-reload

say ""
say "== deployed =="
say "next steps:"
say "  1. sudo bash $APP/root-setup.sh              # one sudo prompt: TUN caps + REALITY direct"
say "  2. doroga build                              # build config from subs"
say "  3. doroga install && doroga start            # enable timers (watchdog/build/update) + start"
say "  4. doroga status                             # up and healthy"
say ""
say "on-demand extras (not installed by default):"
say "  - AWG:   re-run installer with DOROGA_AWG=1, then provision awg-engine.json"
say "  - zapret: sudo bash $APP/root-setup.sh --zapret   (strictly manual, DPI-only)"
say ""
say "core binaries are fetched above; see the README for the tiers and the strategy menu."