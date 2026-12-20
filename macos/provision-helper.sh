P() { # run the command with a hard timeout, log it, print the tail on
  # fail. NO GNU timeout on macOS — portable watchdog pattern:
  # run in its OWN PROCESS GROUP so the kill takes the whole tree
  # (a plain `kill $!` orphans python — seen on the macos-15 CI:
  # sub diana hung only inside this wrapper while the standalone
  # invocation succeeded in seconds).
  local secs="$1"; shift
  echo "  -- $*  (timeout ${secs}s)"
  PYTHONUNBUFFERED=1 "$@" >"$LOGSD/provision.log" 2>&1 &
  local pid=$!
  ( sleep "$secs"; kill "$pid" 2>/dev/null; sleep 1; kill -9 "$pid" 2>/dev/null ) &
  local wpid=$!
  local rc
  wait "$pid"; rc=$?
  kill "$wpid" 2>/dev/null
  if [ "$rc" != "0" ]; then
    echo "  WARN: $* rc=$rc (tail:)"
    tail -8 "$LOGSD/provision.log" 2>/dev/null
    echo "  (running orphans:)"
    pgrep -af "doroga.py|sing-box run" | head -3
    return 1
  fi
}