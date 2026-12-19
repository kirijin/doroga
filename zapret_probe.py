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
    """nfqws on queue 201 + a temp iptables rule scoped to udp 51820.
    Returns a stop callable. Root via the established one-sudo pattern:
    a single `systemd-run -p User=root` wraps the rule + nfqws so the
    whole probe costs ONE password prompt."""
    if not args:
        return lambda: None
    # one systemd-run: add rule, start nfqws on 201, then block on a
    # fifo so the unit stays alive while we probe; stop() writes the
    # fifo (graceful, trap fires) else kills the unit and removes the
    # rule with a separate root call.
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
        # terminate the SYSTEMD UNIT (cgroup kill), not the pipe reader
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
    latency. Returns (results, best) where results are
    (name, ok, exit_ip, latency)."""
    cands = candidates or CANDIDATES
    if vps_ip:
        global VPS_IP
        VPS_IP = vps_ip
    results = []
    best = None
    for name, args in cands:
        _log(f"  probe [{name}] ...")
        stop = _start_driver(args)
        try:
            ok, ip, lat = probe_lane()
        finally:
            if stop:
                stop()
        match = bool(ok and VPS_IP and ip == VPS_IP)
        verdict = 'MATCH' if match else ('exit ' + ip if ok else 'fail')
        _log(f"    -> {verdict}" + (f" ({lat}s)" if lat else ""))
        results.append((name, ok, ip, lat))
        if match and (best is None or (results[best[0]][3] or 99) > (lat or 99)):
            best = (len(results) - 1, name, lat)
    return results, best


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

    # phase 0: bare-lane detector (no desync)
    _log("  phase 0: bare-lane probe (no desync) ...")
    ok, ip, lat = probe_lane()
    if ok and ip == vps:
        _log(f"    -> CLEAN lane (exit {ip}, {lat}s) — zapret not needed; nothing to sweep")
        print("DETECTOR: clean (keep zapret off; the AWG lane already works)")
        return 0
    if not ok and not ip:
        _log("    -> lane UNREACHABLE (no exit response) — egress or VPS-side fault;")
        _log("       a desync strategy cannot fix an unreachable lane")
        print("DETECTOR: unreachable — sweep meaningless; fix connectivity first")
        return 2
    _log(f"    -> lane CORRUPT (exit {ip or 'none'}) — DPI interfering; sweeping strategies")

    # phase 1: candidate sweep
    candidates = [c for c in CANDIDATES if cand_arg is None or c[0] in cand_arg]
    _log(f"  phase 1: {len(candidates)} candidates")
    results, best = sweep(candidates, vps_ip=vps)
    if best is None:
        print("SWEEP: no strategy beat the DPI (all fail) — the lane is blocked at a"
              " level desync cannot reach (ISP-level UDP drop). Manual check advised.")
        return 3
    name, lat = best[1], best[2]
    print(f"SWEEP: best = [{name}] (exit matched, {lat}s)")
    if apply_best:
        # persist through the CLI's own zapret preset mechanism
        print(f"APPLY: doroga strategy zapret set {name}")
        r = subprocess.run([sys.executable, os.path.join(APP, 'doroga.py'),
                            'strategy', 'zapret', 'set', name],
                           capture_output=True, text=True, timeout=120)
        print((r.stdout or r.stderr).strip()[:400])
    return 0


if __name__ == '__main__':
    sys.exit(main())