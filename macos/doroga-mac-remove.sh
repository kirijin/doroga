#!/bin/bash
# doroga-mac-uninstall.sh - total teardown on macOS (same contract as
# the Linux uninstaller: user config backed up FIRST, --purge removes
# the backup too = leave-no-traces).
#   bash <(curl -fsSL https://doroga.cache-node.online/mac-uninstall)
set -u
PURGE="${DOROGA_PURGE:-0}"
[ "${1:-}" = "--purge" ] && PURGE=1
UID_N="$(id -u)"
APP="$HOME/.doroga"
CONFD="$HOME/.config/doroga"
LOGSD="$APP/logs"
step() { echo "== $1"; }
ok()   { echo "  OK  $1"; }
warn() { echo "  WARN  $1"; }

# 1. stop + unload every agent/daemon
step "1. stop launchd services"
for label in com.doroga.core com.doroga.awg com.doroga.xhttp \
             com.doroga.watchdog com.doroga.build com.doroga.update; do
  sudo launchctl bootout "system/$label" 2>/dev/null
  launchctl bootout "gui/$UID_N/$label" 2>/dev/null
done
sleep 2
ok "services stopped"

# 2. backup FIRST (keys + configs), then remove
step "2. backup"
BAK="$HOME/doroga-config-backup-$(date +%Y%m%d-%H%M%S).tar.gz"
if [ -d "$APP" ]; then
  tar -czf "$BAK" -C "$HOME" .doroga 2>/dev/null && ok "backup: $BAK"
else
  warn "no $APP - nothing to back up"
fi

# 3. remove plists + daemon state
step "3. remove plists"
for d in com.doroga.core com.doroga.awg; do
  sudo rm -f "/Library/LaunchDaemons/$d.plist" 2>/dev/null
done
sudo launchctl remove com.doroga.core 2>/dev/null
sudo launchctl remove com.doroga.awg 2>/dev/null
launchctl remove com.doroga.xhttp 2>/dev/null
launchctl remove com.doroga.watchdog 2>/dev/null
launchctl remove com.doroga.build 2>/dev/null
launchctl remove com.doroga.update 2>/dev/null
rm -f "$CONFD"/com.doroga.*.plist 2>/dev/null
ok "plists removed"

# 4. remove app files + CLI
step "4. remove files"
if [ "$PURGE" = "1" ]; then
  rm -f "$HOME/.local/bin/doroga" 2>/dev/null
  rm -rf "$APP" "$CONFD" 2>/dev/null
  rm -f "$BAK" 2>/dev/null
  ok "--purge: app dir + CLI + backup removed (no traces)"
else
  rm -rf "$LOGSD" 2>/dev/null
  ok "app dir + config + CLI kept at $APP (same contract as the Linux
      plain uninstall: the CLI survives so `doroga install` can re-arm;
      run with --purge for a complete leave-no-traces)"
fi
echo "  uninstall complete"
exit 0