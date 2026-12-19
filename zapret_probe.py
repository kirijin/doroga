#!/usr/bin/env python3
"""zapret_probe — zapret strategy auto-detector + prober (Linux + Windows).

What it does:
  Phase 0 (detector): with the live zapret STOPPED, run the real AWG
    engine (fork core, awg-engine.json) on an ISOLATED test port and
    probe the exit IP end-to-end. Verdicts:
      clean      — lane works without desync (no zapret needed)
      corrupt    — lane stalls (DPI eats the AWG handshake)
      unreachable— VPS lane not reachable at all (network/egress; the
                   sweep cannot help)
  Phase 1 (sweep): for each candidate strategy, start the platform
    zapret driver scoped to udp 51820 ONLY (the AWG lane). Never TCP
    8443/8444 — the REALITY ports (desync on them poisons raw
    ClientHellos; that is THE zapret lesson of this project). Re-run
    the e2e probe for each candidate, score exit-IP match + latency.
  Phase 2 (apply): persist the best working strategy as the zapret
    preset (Linux: zapret.service via `doroga strategy zapret set`;
    Windows: writes the doroga-zapret task rule) — or report that
    nothing is needed (clean lane).

Safety invariants:
  - the probe engine binds a TEST port (mixed 18401) and never touches
    a running real engine; only ONE engine runs at a time
  - the live zapret is stopped for the whole probe and restored
    (applied-best or the previous) afterwards
  - every candidate is scoped to udp 51820; anything else is refused
  - probe timeouts are bounded (handshake 12s, exit 8s per candidate)

CLI:  python3 zapret_probe.py [--apply] [--candidate name[,name...]]
Used by: doroga zapret probe  (see doroga.py)
"""
import json
import os
import re
import subprocess
import sys
import time

# ---- platform-agnostic state (mirrors doroga.py, patched by the CLI) ----
APP = os.path.expanduser('~/.doroga')
CONF = os.path.join(APP, 'config.json')
ENG_CFG = os.path.join(APP, 'awg-engine.json')
BIN = os.path.join(APP, 'bin', 'sing-box')
NFQWS = '/usr/local/bin/doroga-nfqws'          # linux
WINWS2 = os.path.join(APP, 'zapret', 'winws2.exe')  # windows (Flowseal build)
TEST_PORT = 18401
VPS_IP = None

# candidate strategies for the AWG lane (the udp-51820 scope). Ordered
# cheap -> aggressive. `plain` = no desync (tests the bare lane).
CANDIDATES = [
    ('plain',      ''),
    ('fake',       '--dpi-desync=fake --dpi-desync-fooling=badseq --dpi-desync-autottl'),
    ('disorder',   '--dpi-desync=disorder2 --dpi-desync-autottl'),
    ('default',    '--dpi-desync=fake,disorder2 --dpi-desync-fooling=badseq --dpi-desync-autottl --dpi-desync-split-pos=1'),
    ('split',      '--dpi-desync=split2 --dpi-desync-autottl --dpi-desync-split-pos=1'),
    ('ttl',        '--dpi-desync=fake,disorder2 --dpi-desync-fooling=ttl --dpi-desync-ttl=3'),
]

WINDOWS = (os.name == 'nt')


def _log(msg):
    print(msg, flush=True)


# ---------------------------------------------------------------- engine

def _engine_cfg(port):
    """Load awg-engine.json and re-bind the mixed inbound to `port`.
    The endpoint (tunnel identity) is untouched — same peer, test sink."""
    eng = json.load(open(ENG_CFG))
    for ib in eng.get('inbounds', []):
        if ib.get('type') == 'mixed':
            ib['listen_port'] = port
    return eng


def probe_lane(port=TEST_PORT, handshake_s=12, exit_s=8):
    """Run the real AWG engine on a test port and e2e-probe the exit.
    Returns (ok, exit_ip, latency_s) — exit_ip == VPS_IP means the
    lane E2E works under the current desync conditions.

    The fork's engine cannot resolve DNS (its internal resolver is
    broken — the same defect the Linux core routes around with
    IP-only destinations) — so the probe resolves LOCALLY and hands
    the engine an IP via --resolve + --socks5."""
    tmp = os.path.join(APP, f'probe-engine-{port}.json')
    with open(tmp, 'w') as f:
        json.dump(_engine_cfg(port), f)
    os.chmod(tmp, 0o600)  # the probe config embeds the AWG private key —
    # default 0644 in a world-readable app dir would leak it (B-find,
    # deep audit 2026-12-20: probe-engine-*.json was world-readable)
    # probe targets: hostname -> known-good IP (resolved locally).
    # Cloudflare-fronted IP-echo services reset mid-body over the
    # tunnel (MTU) — pick non-CF endpoints (ifconfig.co; measured live).
    targets = [('ifconfig.co', '104.21.24.55'), ('ifconfig.me', '52.48.2.8')]
    try:
        exe = BIN + ('.exe' if WINDOWS else '')
        proc = subprocess.Popen([exe, 'run', '-c', tmp],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            # give the handshake a bounded window
            time.sleep(handshake_s)
            t0 = time.time()
            for host, ip in targets:
                r = subprocess.run(
                    ['curl', '-s', '--max-time', str(exit_s),
                     '--socks5', f'127.0.0.1:{port}',
                     '--resolve', f'{host}:80:{ip}',
                     f'http://{host}/ip'],
                    capture_output=True, text=True, timeout=exit_s + 2)
                out = (r.stdout or '').strip()
                if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', out):
                    return (True, out, round(time.time() - t0, 2))
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        # engine ran but exit probe failed -> corrupt or unreachable
        return (False, '', None)
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


# ----------------------------------------------------------- drivers

def _linux_start(args):
    """DEPRECATED per-candidate driver. Kept for the Windows-neutral
    sweep() contract (single probe under one strategy); the real sweep
    uses _linux_sweep_unit() so ONE root prompt covers the whole run."""
    if not args:
        return lambda: None
    script = ("iptables -t mangle -D OUTPUT -p udp --dport 51820 "
              "-j NFQUEUE --queue-num 201 2>/dev/null; "
              "iptables -t mangle -I OUTPUT -p udp --dport 51820 "
              "-j NFQUEUE --queue-num 201 && "
              f"{NFQWS} --qnum=201 {args} "
              "& WPID=$!; "
              "trap 'kill $WPID 2>/dev/null; "
              "iptables -t mangle -D OUTPUT -p udp --dport 51820 "
              "-j NFQUEUE --queue-num 201 2>/dev/null' EXIT TERM INT; "
              "sleep 900")
    proc = subprocess.Popen(
        ['systemd-run', '--unit', 'doroga-zpret-probe', '--pipe', '--wait',
         '-p', 'User=root', 'sh', '-c', script],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)

    def stop():
        subprocess.run(['systemctl', 'stop', 'doroga-zpret-probe'],
                       capture_output=True, text=True, timeout=60)
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        subprocess.run(
            ['systemd-run', '--pipe', '--wait', '-p', 'User=root',
             'sh', '-c',
             "iptables -t mangle -D OUTPUT -p udp --dport 51820 "
             "-j NFQUEUE --queue-num 201 2>/dev/null"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
    return stop


def linux_sweep_unit(candidates, marker_dir):
    """ONE root unit drives the ENTIRE sweep: stop zapret, then for
    each candidate add the 51820-only rule, start nfqws, wait for the
    user-side probe (ready-i / go-i marker files), tear down, and
    finally restart zapret. The unit exits when the last go-i lands or
    a watchdog expires — all in a single `systemd-run`, so the whole
    probe costs ONE password prompt.

    candidates: list of (name, args). marker_dir: user-created temp dir
    (root can read it). The unit writes ready-N, python writes go-N.
    """
    if WINDOWS:
        raise RuntimeError('linux_sweep_unit is Linux-only')
    if not candidates:
        raise ValueError('no candidates')
    md = marker_dir
    # candidate args file: one per line (root reads it)
    with open(os.path.join(md, 'candidates'), 'w') as f:
        for _name, args in candidates:
            # 'plain' carries no desync args: bare nfqws on the queue is
            # a pass-through (measured: exit IP intact through it) — the
            # sweep's baseline must not desync anything
            f.write((args or '') + '\n')
    # the unit script as a PLAIN string (braces are literal shell);
    # {MD} and {NFQ} placeholders substituted after
    script = """#!/bin/sh
set -e
stop_zapret() { systemctl stop zapret.service 2>/dev/null || true; }
start_zapret() { systemctl start zapret.service 2>/dev/null || true; }
cleanup() {
  [ -n "$WPID" ] && kill "$WPID" 2>/dev/null || true
  iptables -t mangle -D OUTPUT -p udp --dport 51820 -j NFQUEUE --queue-num 201 2>/dev/null || true
}
trap cleanup EXIT TERM INT
systemctl stop doroga-zprobe 2>/dev/null || true   # stale unit from a crashed run
stop_zapret
touch {MD}/ready-0
# WAIT for the user's phase-0 (bare-lane) verdict: go-0 = sweep,
# go-abort = clean/unreachable -> skip the sweep entirely
n=0; while [ ! -f {MD}/go-0 ] && [ ! -f {MD}/go-abort ] && [ $n -lt 300 ]; do sleep 0.2; n=$((n+1)); done
[ -f {MD}/go-abort ] && { start_zapret; touch {MD}/done; exit 0; }
i=0
WPID=
while IFS= read -r args; do
  i=$((i+1))
  iptables -t mangle -I OUTPUT -p udp --dport 51820 -j NFQUEUE --queue-num 201
  {NFQ} --qnum=201 $args &
  WPID=$!
  touch {MD}/ready-$i
  n=0; while [ ! -f {MD}/go-$i ] && [ ! -f {MD}/go-abort ] && [ $n -lt 300 ]; do sleep 0.2; n=$((n+1)); done
  [ -f {MD}/go-abort ] && break
  kill "$WPID" 2>/dev/null || true
  WPID=
  iptables -t mangle -D OUTPUT -p udp --dport 51820 -j NFQUEUE --queue-num 201 2>/dev/null || true
done < {MD}/candidates
start_zapret
touch {MD}/done
exit 0
"""
    script = script.replace('{MD}', md).replace('{NFQ}', NFQWS)
    proc = subprocess.Popen(
        ['systemd-run', '--unit', 'doroga-zprobe', '--pipe', '--wait',
         '-p', 'User=root', 'sh', '-c', script],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return proc


def _win_start(args):
    """winws2 (Flowseal zapret) scoped to udp 51820 (--wf-udp scope +
    --filter-udp profile). Returns a stop callable."""
    if not args:
        return lambda: None
    cmd = [WINWS2, '--wf-udp=51820', '--filter-udp=51820', *args.split(), '--new']
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)

    def stop():
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    return stop


def _start_driver(args):
    return _win_start(args) if WINDOWS else _linux_start(args)


# ------------------------------------------------------------- sweep

def sweep(candidates=None, vps_ip=None):
    """Phase 1: probe each candidate, score by exit-IP match then
    latency. Returns (results, best).

    LINUX: ONE root unit (linux_sweep_unit) drives rule+desync for the
    whole sweep; the user side only starts/stops the probe engine and
    flips marker files — ONE password prompt for the entire run.
    WINDOWS: per-candidate winws2 (no root prompts on Windows)."""
    cands = candidates or CANDIDATES
    if vps_ip:
        global VPS_IP
        VPS_IP = vps_ip
    results = []
    best = None
    if WINDOWS:
        for name, args in cands:
            _log(f"  probe [{name}] ...")
            stop = _win_start(args)
            try:
                ok, ip, lat = probe_lane()
            finally:
                if stop:
                    stop()
            results.append((name, ok, ip, lat))
            _report(results, best, lat, ip, ok)
            if results[-1][1] and VPS_IP and results[-1][2] == VPS_IP and \
               (best is None or (results[best[0]][3] or 99) > (lat or 99)):
                best = (len(results) - 1, name, lat)
        return results, best
    # ---- linux: single root unit, marker protocol ----
    import tempfile as _tf
    md = _tf.mkdtemp(prefix='doroga-probe-', dir='/tmp')
    proc = linux_sweep_unit(cands, md)
    try:
        # wait for the unit: zapret stopped (the engine is user-side;
        # phase 0 ran in main() BEFORE the sweep, under the stopped rule)
        for _ in range(150):
            if os.path.exists(os.path.join(md, 'ready-0')):
                break
            if proc.poll() is not None:
                raise RuntimeError('probe unit exited prematurely')
            time.sleep(0.1)
        i = 1
        for name, args in cands:
            # the unit starts candidate i's nfqws + rule; probe under it
            rdy = os.path.join(md, f'ready-{i}')
            for _ in range(100):
                if os.path.exists(rdy) or proc.poll() is not None:
                    break
                time.sleep(0.1)
            ok, ip, lat = probe_lane()
            results.append((name, ok, ip, lat))
            _report(results, best, lat, ip, ok)
            if ok and VPS_IP and ip == VPS_IP and \
               (best is None or (results[best[0]][3] or 99) > (lat or 99)):
                best = (len(results) - 1, name, lat)
            open(os.path.join(md, f'go-{i}'), 'w').close()
            i += 1
        # wait for the unit to finish (restart zapret + done marker)
        for _ in range(150):
            if os.path.exists(os.path.join(md, 'done')) or proc.poll() is not None:
                break
            time.sleep(0.1)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        import shutil as _sh
        _sh.rmtree(md, ignore_errors=True)
    return results, best


def _report(results, best, lat, ip, ok):
    match = bool(ok and VPS_IP and ip == VPS_IP)
    verdict = 'MATCH' if match else ('exit ' + ip if ok else 'fail')
    _log(f"    -> {verdict}" + (f" ({lat}s)" if lat else ""))


# ---------------------------------------------------------------- main

def main():
    apply_best = '--apply' in sys.argv
    cand_arg = None
    if '--candidate' in sys.argv:
        i = sys.argv.index('--candidate')
        cand_arg = sys.argv[i + 1].split(',')
    if not os.path.exists(ENG_CFG):
        print("no awg-engine.json — provision the AWG engine first (doroga sub add <awg-profile>)")
        sys.exit(1)
    if not (os.path.exists(BIN) or os.path.exists(BIN + '.exe')):
        print("no core binary — install first")
        sys.exit(1)
    vps = VPS_IP
    if not vps and os.path.exists(os.path.join(APP, 'hosts.json')):
        try:
            vps = json.load(open(os.path.join(APP, 'hosts.json'))).get('vps')
        except Exception:
            pass
    if not vps:
        print("no VPS IP (hosts.json) — the probe needs the expected exit")
        sys.exit(1)

    _log("== zapret strategy auto-detector ==")
    _log("  scope: AWG lane udp/51820 only (REALITY ports 8443/8444 are NEVER desynced)")
    _log(f"  expected exit: {vps}")

    # one root unit for the WHOLE run (Linux): stops live zapret, sweeps,
    # restarts zapret — ONE password prompt, not one per candidate
    cands = [c for c in CANDIDATES if cand_arg is None or c[0] in cand_arg]
    unit_proc = None
    md = None
    if not WINDOWS:
        import tempfile as _tf
        md = _tf.mkdtemp(prefix='doroga-probe-', dir='/tmp')
        unit_proc = linux_sweep_unit(cands, md)
        for _ in range(150):
            if os.path.exists(os.path.join(md, 'ready-0')) or \
               unit_proc.poll() is not None:
                break
            time.sleep(0.1)

    # phase 0: bare-lane detector (no desync) — the unit has stopped zapret
    _log("  phase 0: bare-lane probe (no desync) ...")
    ok, ip, lat = probe_lane()
    if ok and ip == vps:
        _log(f"    -> CLEAN lane (exit {ip}, {lat}s) — zapret not needed; nothing to sweep")
        print("DETECTOR: clean (keep zapret off; the AWG lane already works)")
        rc = 0
        if md is not None:
            open(os.path.join(md, 'go-abort'), 'w').close()
    elif not ok and not ip:
        _log("    -> lane UNREACHABLE (no exit response) — egress or VPS-side fault;")
        _log("       a desync strategy cannot fix an unreachable lane")
        print("DETECTOR: unreachable — sweep meaningless; fix connectivity first")
        rc = 2
        if md is not None:
            open(os.path.join(md, 'go-abort'), 'w').close()
    else:
        _log(f"    -> lane CORRUPT (exit {ip or 'none'}) — DPI interfering; sweeping strategies")
        _log(f"  phase 1: {len(cands)} candidates")
        if md is not None:
            open(os.path.join(md, 'go-0'), 'w').close()  # tell the unit: sweep
        if WINDOWS:
            results, best = sweep(cands, vps_ip=vps)
        else:
            results, best = _sweep_under_unit(cands, vps, unit_proc, md)
        if best is None:
            print("SWEEP: no strategy beat the DPI (all fail) — the lane is blocked at a"
                  " level desync cannot reach (ISP-level UDP drop). Manual check advised.")
            rc = 3
        else:
            name, lat = best[1], best[2]
            print(f"SWEEP: best = [{name}] (exit matched, {lat}s)")
            if apply_best:
                print(f"APPLY: doroga strategy zapret set {name}")
                r = subprocess.run([sys.executable, os.path.join(APP, 'doroga.py'),
                                    'strategy', 'zapret', 'set', name],
                                   capture_output=True, text=True, timeout=120)
                print((r.stdout or r.stderr).strip()[:400])
            rc = 0

    # finalize: if the sweep was skipped (clean/unreachable), signal the
    # unit to abort now; then wait for it to restart zapret and exit
    if unit_proc is not None and md is not None:
        try:
            if md and os.path.exists(os.path.join(md, 'done')):
                pass  # unit already finished its loop
            else:
                open(os.path.join(md, 'go-abort'), 'w').close()
        except OSError:
            pass
        try:
            unit_proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            unit_proc.terminate()
            try:
                unit_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                unit_proc.kill()
        import shutil as _sh
        _sh.rmtree(md, ignore_errors=True)
        _log("live zapret restarted (previous rule)")
    return rc


def _sweep_under_unit(cands, vps, unit_proc, md):
    """Sweep candidates while the root unit holds the rule+desync.
    Returns (results, best) — same scoring as sweep()."""
    results = []
    best = None
    i = 1
    for name, args in cands:
        _log(f"  probe [{name}] ...")
        rdy = os.path.join(md, f'ready-{i}')
        for _ in range(100):
            if os.path.exists(rdy) or unit_proc.poll() is not None:
                break
            time.sleep(0.1)
        ok, ip, lat = probe_lane()
        results.append((name, ok, ip, lat))
        global VPS_IP
        match = bool(ok and VPS_IP and ip == VPS_IP)
        verdict = 'MATCH' if match else ('exit ' + ip if ok else 'fail')
        _log(f"    -> {verdict}" + (f" ({lat}s)" if lat else ""))
        if match and (best is None or (results[best[0]][3] or 99) > (lat or 99)):
            best = (len(results) - 1, name, lat)
        try:
            open(os.path.join(md, f'go-{i}'), 'w').close()
        except OSError:
            pass
        i += 1
    return results, best


if __name__ == '__main__':
    sys.exit(main())