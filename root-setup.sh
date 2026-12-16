#!/bin/bash
# doroga root-setup — ONE sudo prompt for all root matters
# Run: sudo bash ~/.doroga/root-setup.sh
set -euo pipefail

APP="$HOME/.doroga"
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

# --- 2. nfqws binary (zapret userspace DPI engine) ---
echo "--- 2. nfqws binary ---"
if [ -x /usr/local/bin/nfqws ]; then
    echo "  nfqws already installed: $(/usr/local/bin/nfqws --help 2>&1 | head -1 | cut -c1-60)"
else
    if [ -f "$APP/bin/nfqws" ]; then
        install -m 755 "$APP/bin/nfqws" /usr/local/bin/nfqws
        echo "  nfqws installed from the app dir"
    else
        echo "  FAIL: no nfqws binary at $APP/bin/nfqws (stage it first)"; FAILS=$((FAILS+1))
    fi
    sed "s/__VPS_IP__/$VPS_IP/g" "$APP/zapret-ipset" > /var/lib/zapret/ipset
    sed "s/__VPS_IP__/$VPS_IP/g" "$APP/zapret.service" > /etc/systemd/system/zapret.service 2>/dev/null || true
fi

# --- 2b. runtime libs for nfqws (Fedora-native, no package install) ---
echo "--- 2b. runtime libs ---"
install -m 644 "$APP"/libs/libnetfilter_queue.so.1* /usr/local/lib/
install -m 644 "$APP"/libs/libnfnetlink.so.0* /usr/local/lib/
install -m 644 "$APP"/libs/libmnl.so.0* /usr/local/lib/
ldconfig
echo "  libs installed to /usr/local/lib + ldconfig"

# --- 3. zapret service (iptables NFQUEUE redirect + nfqws daemon) ---
echo "--- 3. zapret service ---"
if systemctl is-enabled zapret 2>/dev/null | grep -q enabled; then
    echo "  zapret service already enabled"
else
    mkdir -p /var/lib/zapret
    install -m 644 "$APP/zapret-ipset" /var/lib/zapret/ipset
    systemctl daemon-reload
    systemctl enable --now zapret
    sleep 2
    echo "  zapret: $(systemctl is-active zapret)"
fi

# --- 4. verify ---
echo "--- 4. verification ---"
systemctl is-active zapret >/dev/null && echo "  zapret service: active" || { echo "  zapret service: NOT ACTIVE"; FAILS=$((FAILS+1)); }
iptables -t mangle -S OUTPUT 2>/dev/null | grep -q NFQUEUE && echo "  NFQUEUE redirect: present" || { echo "  NFQUEUE redirect: MISSING"; FAILS=$((FAILS+1)); }
getcap "$APP/bin/sing-box" | grep -q cap_net_admin && echo "  TUN caps: present" || { echo "  TUN caps: MISSING"; FAILS=$((FAILS+1)); }

echo "=== root-setup done: $FAILS failure(s) ==="
exit $FAILS
