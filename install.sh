#!/bin/sh
# doroga installer — curl -fsSL doroga.cache-node.online | sh
set -eu

APP="$HOME/.doroga"
REPO="${DOROGA_REPO:-https://github.com/kirijin/doroga}"
TAG="${DOROGA_TAG:-latest}"

say() { printf '%s\n' "$*"; }
die() { printf 'install: %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "Linux only; this installer does not target macOS/Windows"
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
tar -xzf "$TMP/doroga.tar.gz" -C "$TMP"

# --- deploy scripts and units (never overwrites secrets/configs if re-running) ---
mkdir -p "$APP" "$HOME/.config/systemd/user"
for f in doroga.py root-setup.sh zapret.service zapret-ipset; do
    [ -f "$TMP/$f" ] && install -m 644 "$TMP/$f" "$APP/$f"
done
chmod +x "$APP/doroga.py" "$APP/root-setup.sh" 2>/dev/null || true
install -m 644 "$TMP/doroga.service" "$HOME/.config/systemd/user/doroga.service"
ln -sf "$APP/doroga.py" "$HOME/.local/bin/doroga" 2>/dev/null || {
    mkdir -p "$HOME/.local/bin"; ln -sf "$APP/doroga.py" "$HOME/.local/bin/doroga"; }

# --- deployment config: VPS IP (hosts.json, never committed) ---
if [ ! -f "$APP/hosts.json" ]; then
    printf "VPS IP: "
    IFS= read -r HVPS
    [ -n "$HVPS" ] || die "VPS IP is required"
    printf '{"vps": "%s"}\n' "$HVPS" > "$APP/hosts.json"
fi
chmod 600 "$APP/hosts.json" 2>/dev/null || true
HVPS=$(python3 -c "import json,os;print(json.load(open(os.path.expanduser('~/.doroga/hosts.json')))['vps'])")

# --- secrets: prompt only if absent (re-runs keep existing config) ---
if [ ! -f "$APP/aeza_sub_url" ]; then
    printf "aeza subscription URL (the cdn7-.../s/<token>/aeza-sb.json link): "
    IFS= read -r SUB
    [ -n "$SUB" ] && printf '%s\n' "$SUB" > "$APP/aeza_sub_url" || die "sub URL is required for first install"
fi
if [ ! -f "$APP/aeza_identity.json" ]; then
    printf "client UUID (from your VPS x-ui client entry): "
    IFS= read -r UUID
    printf '{"uuid": "%s"}\n' "$UUID" > "$APP/aeza_identity.json"
fi
if [ ! -f "$APP/shadowtls_pass" ]; then
    printf "ShadowTLS password (the one set in the VPS server config): "
    stty_orig=$(stty -g 2>/dev/null || true); stty -echo 2>/dev/null || true
    IFS= read -r STPASS
    [ -n "$stty_orig" ] && stty "$stty_orig"
    [ -n "$STPASS" ] && printf '%s\n' "$STPASS" > "$APP/shadowtls_pass" || die "ShadowTLS password is required"
fi
chmod 600 "$APP"/aeza_sub_url "$APP"/aeza_identity.json "$APP"/shadowtls_pass 2>/dev/null || true

# --- engines: generate configs locally (bins are fetched by first build/update) ---
if [ ! -f "$APP/stls-engine.json" ]; then
python3 - <<'PY' 2>/dev/null || true
import json, os
app = os.path.expanduser('~/.doroga')
pw = open(os.path.join(app, 'shadowtls_pass')).read().strip()
stls = {
  "log": {"level": "warn"}, "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 18395}],
  "outbounds": [{"type": "shadowtls", "tag": "shadowtls-aeza", "server": "__VPS_IP__", "server_port": 9443,
                  "version": 3, "password": pw, "tls": {"enabled": True, "utls": {"enabled": True, "fingerprint": "chrome"}}},
                 {"type": "direct", "tag": "direct"}],
  "dns": {"servers": [{"type": "udp", "tag": "dns-udp", "server": "1.1.1.1"}], "final": "dns-udp"},
  "route": {"rules": [{"port": 53, "outbound": "direct"}], "final": "shadowtls-aeza"}}
json.dump(stls, open(os.path.join(app, 'stls-engine.json'), 'w'), indent=1); os.chmod(os.path.join(app, 'stls-engine.json'), 0o600)
PY
sed -i "s/__VPS_IP__/$HVPS/g" "$APP/stls-engine.json"
fi

# --- systemd user units for the engines ---
cat > "$HOME/.config/systemd/user/doroga-stls.service" <<UNIT
[Unit]
Description=doroga ShadowTLS engine (fork sing-box, socks 18395)

[Service]
ExecStart=$APP/bin/sing-box run -c $APP/stls-engine.json
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
UNIT
cat > "$HOME/.config/systemd/user/doroga-awg.service" <<UNIT
[Unit]
Description=doroga AWG engine (fork sing-box, socks 18394)

[Service]
ExecStart=$APP/bin/sing-box run -c $APP/awg-engine.json
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
UNIT
systemctl --user daemon-reload

say ""
say "== deployed =="
say "next steps:"
say "  1. sudo bash $APP/root-setup.sh     # one sudo prompt: caps, nfqws, libs, zapret"
say "  2. doroga build                     # fetch core binary + build config"
say "  3. doroga start && doroga status    # up and healthy"
say ""
say "the binary is fetched on first build; see the README for the tiers and the strategy menu."
