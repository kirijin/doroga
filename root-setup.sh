#!/bin/bash
# doroga root-setup — ONE sudo prompt for all root matters
# Run: sudo bash ~/.doroga/root-setup.sh                (core: TUN caps only)
#      sudo bash ~/.doroga/root-setup.sh --zapret       (core + zapret, strictly manual)
set -euo pipefail

APP="$HOME/.doroga"
WANT_ZAPRET=0
for a in "$@"; do
    case "$a" in
        --zapret) WANT_ZAPRET=1 ;;
        *) echo "unknown arg: $a (known: --zapret)"; exit 1 ;;
    esac
done

VPS_IP=$(python3 -c "import json,os;print(json.load(open(os.path.expanduser('~/.doroga/hosts.json')))['vps'])" 2>/dev/null || true)
if [ -z "$VPS_IP" ]; then
    printf "VPS IP: "
    read -r VPS_IP
fi
FAILS=0

echo "=== doroga root-setup: all root matters in one pass ==="

# --- 1. file capabilities on the VPN core (TUN) ---
echo "--- 1. file capabilities on the sing-box core ---"
if getcap "$APP/bin/sing-box" 2>/dev/null | grep -q cap_net_admin; then
    echo "  caps already present"
else
    setcap cap_net_admin,cap_net_raw+ep "$APP/bin/sing-box"
    echo "  caps set: $(getcap "$APP/bin/sing-box")"
fi

if [ "$WANT_ZAPRET" = "0" ]; then
    echo ""
    echo "=== core done: TUN caps only ==="
    echo "zapret NOT installed (strictly manual). To enable DPI desync:"
    echo "  sudo bash $APP/root-setup.sh --zapret"
    echo "note: with zapret off, doroga relies on transport obfuscation alone."
    exit 0
fi

# --- 2. nfqws wrapper (resolves binary+libs from the doroga dir) ---
echo "--- 2. nfqws wrapper ---"
cat > /usr/local/bin/doroga-nfqws <<'WRAPPER'
#!/bin/bash
# doroga nfqws wrapper - resolves paths from the actual filesystem
for base in /home /var/home; do
    [ -d "$base" ] || continue
    for d in "$base"/*/; do
        DOROGA="${d}.doroga"
        [ -f "$DOROGA/bin/nfqws" ] && [ -f "$DOROGA/libs/libnetfilter_queue.so.1" ] && {
            export LD_LIBRARY_PATH="$DOROGA/libs"
            exec "$DOROGA/bin/nfqws" "$@"
        }
    done
done
echo "doroga nfqws not found" >&2
exit 1
WRAPPER
chmod 755 /usr/local/bin/doroga-nfqws
echo "  wrapper installed: /usr/local/bin/doroga-nfqws"

# --- 2b. ipset file (VPS IPs the desync applies to) ---
echo "--- 2b. ipset file ---"
if [ -f "$APP/zapret-ipset" ]; then
    install -m 644 "$APP/zapret-ipset" /usr/local/bin/doroga-ipset
    echo "  ipset installed: /usr/local/bin/doroga-ipset ($(wc -l < "$APP/zapret-ipset") IPs)"
else
    echo "  WARN: no $APP/zapret-ipset (add VPS IPs to it, then re-run)"; FAILS=$((FAILS+1))
fi

# --- 2c. zapret service (iptables NFQUEUE redirect + nfqws daemon) ---
echo "--- 2c. zapret service ---"
install -m 644 "$APP/zapret.service" /etc/systemd/system/zapret.service
systemctl daemon-reload
if systemctl is-enabled zapret 2>/dev/null | grep -q enabled; then
    echo "  zapret service already enabled"
else
    systemctl enable zapret
fi
systemctl restart zapret
sleep 2
echo "  zapret: $(systemctl is-active zapret)"

# --- 3. verification ---
echo "--- 3. verification ---"
systemctl is-active zapret >/dev/null && echo "  zapret service: active" || { echo "  zapret service: NOT ACTIVE"; FAILS=$((FAILS+1)); }
iptables -t mangle -S OUTPUT 2>/dev/null | grep -q NFQUEUE && echo "  NFQUEUE redirect: present" || { echo "  NFQUEUE redirect: MISSING"; FAILS=$((FAILS+1)); }
getcap "$APP/bin/sing-box" | grep -q cap_net_admin && echo "  TUN caps: present" || { echo "  TUN caps: MISSING"; FAILS=$((FAILS+1)); }

echo "=== root-setup done: $FAILS failure(s) ==="
exit $FAILS