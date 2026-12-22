#!/usr/bin/env python3
"""doroga — headless VPN: single-entry lifecycle CLI.

All work files live in the app dir (~/.doroga). Units in
~/.config/systemd/user/ are managed by install/uninstall (systemd's
requirement — the only files outside the app dir).

Subcommands:
  run                     exec the sing-box core (used by doroga.service)
  status                  selector state, tier health, exit IP
  switch NAME             sb|awg|4diana|us|de|se (+ custom auto-<name>)
  test [deep]             probe exit IP, or every tier (deep)
  log [N]                 journal tail
  monitor [--journal] [--unit NAME]
                          live pane: throughput, per-tier rates, top
                          talkers, logs (sing-box /logs stream; --journal
                          = journald, Linux only)
  check                   validate the config with the bundled core
  watchdog                one watchdog tick (used by doroga-watchdog.timer)
  build [force]           regenerate config from subs (used by doroga-build.timer)
  update                  refresh rule-sets + auto-update the core (6h timer)
  tun on|off|status       enable/disable the TUN inbound (needs file caps)
  start | stop | restart  lifecycle for core + engines
  install                 wire units + timers from an existing app dir
  uninstall [--purge]     stop, disable, remove units; --purge removes
                          the app dir (backed up first)
  strategy <proto> <param>  per-protocol tuning (zapret/reality/awg/port/mux)
                           zapret probe = auto-detector: sweeps desync
                           strategies over the AWG lane (udp/51820 only),
                           ONE root prompt for the whole run
  zapret probe [--apply]   alias for strategy zapret probe
  start | stop             start/stop core+engines; start also sets the
                           run_enabled marker, stop clears it (a build
                           or deferred update NEVER auto-starts the core
                           until run_enabled exists — the cut decides)
  tun on|off|status        TUN lifecycle; tun on sets run_enabled,
                           tun off keeps the socks-only service running
  sub add|diana|list|remove  import ANY subscription (link, file path,
                             protocol URI, awg profile) | diana = built-in feed
  zapret status|install|on|off   lifecycles the (manual-only) desync service
                             (probe = auto-detect the strategy; --apply persists it)
  awg status|install|on|off      lifecycles the (on-demand) AWG engine
  reality-direct status|install|remove|refresh  REALITY direct unit (root-setup core)
  revert                  restore the last working config (build undo)
"""
import base64, contextlib, hashlib, io, json, os, random, re, shutil, subprocess, sys, tarfile, tempfile, threading, time, zipfile
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from urllib.parse import unquote, parse_qs, urlparse

APP = os.path.expanduser('~/.doroga')
CONF = os.path.join(APP, 'config.json')
BIN = os.path.join(APP, 'bin', 'sing-box')
RULES = os.path.join(APP, 'rules')
CACHE = os.path.join(APP, 'cache.db')
LAST_HASH = os.path.join(APP, 'last_hash')
WSTATE = os.path.join(APP, 'watchdog.state')
PENDING = os.path.join(APP, 'pending.json')
STAGED_BIN = os.path.join(APP, 'bin', 'sing-box.staged')
CLI_LINK = os.path.expanduser('~/.local/bin/doroga')
UNIT_DIR = os.path.expanduser('~/.config/systemd/user')
BASE = 'http://127.0.0.1:9097'
ORDER = ['doroga-sb', 'doroga-awg', 'auto-diana', 'auto-us', 'auto-de']
DIANA_URL = "https://raw.githubusercontent.com/EEvanescence/4Diana/main/Singbox.json"


DEFAULT_PORTS = {"mixed": 20808, "awg": 18394, "xhttp": 18396}

def _local_ports():
    lp = os.path.join(APP, 'local_ports.json')
    ports = dict(DEFAULT_PORTS)
    if os.path.exists(lp):
        try:
            ports.update(json.load(open(lp)))
        except Exception as e:
            print(f"WARN: local_ports.json corrupt ({e}) — using defaults")
    return ports

def _hosts():
    """Private deployment config: VPS IP. Never in git."""
    hp = os.path.join(APP, 'hosts.json')
    if os.path.exists(hp):
        return json.load(open(hp))
    print("FATAL: no ~/.doroga/hosts.json - private deployment config is missing.")
    print("Create it:  echo '{\"vps\": \"YOUR_VPS_IP\"}' > ~/.doroga/hosts.json")
    sys.exit(1)


try:
    VPS_IP = _hosts().get('vps', '')
except SystemExit:
    VPS_IP = ''  # import must survive a missing hosts.json (uninstall/help must still work)
RULE_ZIP = "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/sing-box.zip"
REMOTE_RULE_SETS = {
 'antizapret': 'https://github.com/savely-krasovsky/antizapret-sing-box/releases/latest/download/antizapret.srs',
 'refilter-domains': 'https://github.com/1andrevich/Re-filter-lists/releases/latest/download/ruleset-domain-refilter_domains.srs',
 'refilter-ip': 'https://github.com/1andrevich/Re-filter-lists/releases/latest/download/ruleset-ip-refilter_ipsum.srs',
}
ZIP_MAP = {
 'rule-set-geoip/geoip-ru.srs': 'geoip-ru.srs',
 'rule-set-geosite/geosite-category-ru.srs': 'geosite-ru.srs',
 'rule-set-geosite/geosite-category-bank-ru.srs': 'geosite-bank-ru.srs',
 'rule-set-geosite/geosite-category-ecommerce-ru.srs': 'geosite-ecommerce-ru.srs',
 'rule-set-geosite/geosite-category-gov-ru.srs': 'geosite-gov-ru.srs',
 'rule-set-geosite/geosite-category-retail-ru.srs': 'geosite-retail-ru.srs',
 'rule-set-geosite/geosite-category-media-ru.srs': 'geosite-media-ru.srs',
 'rule-set-geosite/geosite-category-media-ru-blocked.srs': 'geosite-media-ru-blocked.srs',
 'rule-set-geosite/geosite-category-ads-all.srs': 'geosite-ads-all.srs',
 'rule-set-geosite/geosite-ru-blocked.srs': 'geosite-ru-blocked.srs',
 'rule-set-geosite/geosite-ru-blocked-all.srs': 'geosite-ru-blocked-all.srs',
 'rule-set-geoip/geoip-ru-blocked.srs': 'geoip-ru-blocked.srs',
}
UA = {'User-Agent': 'Mozilla/5.0'}

# ---------------- helpers ----------------

def load_cfg():
    try:
        return json.load(open(CONF))
    except Exception as e:
        print(f"config.json unreadable ({e}) — run: doroga build  (or restore from backup)")
        sys.exit(1)

def api(path, method='GET', body=None):
    if not os.path.exists(CONF):
        print("doroga is not built yet — run: doroga build  (or re-run the installer)")
        sys.exit(1)
    tok = load_cfg()['experimental']['clash_api']['secret']
    r = urllib.request.Request(BASE + path, method=method,
        data=json.dumps(body).encode() if body else None,
        headers={'Authorization': 'Bearer ' + tok, 'Content-Type': 'application/json'})
    try:
        raw = urllib.request.urlopen(r, timeout=6).read().decode()
        return json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as e:
        if e.code in (400, 404, 204):
            return {}
        if e.code in (401, 403):
            print("core API: authorization rejected (stale config.json secret?) — rebuild or check the config")
            sys.exit(1)
        raise
    except urllib.error.URLError as e:
        print("core API unreachable (is doroga running? try: doroga start) —", e)
        sys.exit(1)

def probe(timeout=8):
    port = _local_ports().get('mixed', DEFAULT_PORTS['mixed'])
    for url in ('https://ifconfig.me', 'https://api.ipify.org'):
        try:
            r = subprocess.run(['curl', '-s', '--socks5-hostname', f'127.0.0.1:{port}',
                                '--max-time', str(timeout), url],
                               capture_output=True, text=True, timeout=timeout + 3)
            if r.stdout.strip():
                return r.stdout.strip()
        except Exception:
            continue
    return ''

def working():
    """True if the CURRENT tunnel passes traffic — never touch the hot path
    (restarts, binary swaps) while this is True."""
    return bool(probe(5))

def apply_pending():
    """Apply deferred changes; only called when the tunnel is already dead."""
    if not os.path.exists(PENDING):
        return
    reason = ''
    try:
        reason = json.load(open(PENDING)).get('reason', '')
    except Exception:
        pass
    if os.path.exists(STAGED_BIN):
        # pre-validate the staged binary BEFORE swapping: a truncated or
        # wrong-arch file must never replace the running core. The check
        # can raise OSError (non-executable) — same verdict as rc != 0.
        bad_staged = False
        if os.path.exists(CONF):
            try:
                r = sh([STAGED_BIN, 'check', '-c', CONF], 30)
                if r.returncode != 0:
                    bad_staged = True
                    print("staged core FAILED configuration check; keep the current core")
                    print(r.stderr[:300])
            except OSError as e:
                bad_staged = True
                print("staged core NOT executable; keep the current core:", str(e)[:80])
        if bad_staged:
            os.remove(STAGED_BIN)
            if os.path.exists(PENDING):
                os.remove(PENDING)
            return
        # atomic rename: safe even if the old binary is still being executed
        had_caps = 'cap_net_admin' in sh(['getcap', BIN]).stdout
        os.replace(STAGED_BIN, BIN)
        os.chmod(BIN, 0o755)
        # caps live on the inode: the staged download carries none, so the
        # swap silently strips TUN capabilities — socks still answers, the
        # swap reads as success, and the NEXT .bak becomes caps-less too
        if had_caps and 'cap_net_admin' not in sh(['getcap', BIN]).stdout:
            subprocess.run(['sudo', '-n', 'setcap',
                            'cap_net_admin,cap_net_raw+ep', BIN],
                           capture_output=True)
            if 'cap_net_admin' not in sh(['getcap', BIN]).stdout:
                notify("core swapped - TUN caps LOST; run: sudo setcap "
                       f"cap_net_admin,cap_net_raw+ep {BIN}")
                print(f"WARN: TUN capabilities lost with the swap - run: "
                      f"sudo setcap cap_net_admin,cap_net_raw+ep {BIN}")
            else:
                print("TUN caps re-applied to the swapped core")
    # post-swap activation: restart a RUNNING core always; start an
    # INACTIVE one only when run_enabled (pre-cut contract — a staged
    # host must not be activated by a deferred update; the swap is
    # applied so the NEXT start uses the new core)
    run_enabled = os.path.join(APP, 'run_enabled')
    _is_active = subprocess.run(['systemctl', '--user', 'is-active', 'doroga'],
                                 capture_output=True, text=True).stdout.strip() == 'active'
    if not os.path.exists(run_enabled) and not _is_active:
        if PENDING and os.path.exists(PENDING):
            os.remove(PENDING)
        print("staged core applied; service NOT started (run_enabled unset)")
        return
    subprocess.run(['systemctl', '--user', 'restart', 'doroga.service'])
    time.sleep(2)
    act = subprocess.run(['systemctl', '--user', 'is-active', 'doroga'],
                          capture_output=True, text=True).stdout.strip()
    if act != 'active':
        if os.path.exists(BIN + '.bak'):
            # atomic restore: copy2 onto the RUNNING exe is ETXTBSY and
            # would also drop the .bak's caps (xattrs live on the inode)
            _tmpr = f"{BIN}.restore.{os.getpid()}"
            shutil.copy2(BIN + '.bak', _tmpr)
            os.chmod(_tmpr, 0o755)
            os.replace(_tmpr, BIN)
            subprocess.run(['systemctl', '--user', 'restart', 'doroga.service'])
            notify(f"update failed - rolled back ({reason}); run: sudo setcap cap_net_admin,cap_net_raw+ep {BIN}")
            print("apply FAILED - rolled back to the previous core")
        else:
            # no rollback point (first update ever): the broken core
            # stays staged but the message must say WHERE the manual
            # restore point is — never fail silently (found in the
            # repeat-discover round, 2026-12-20)
            notify(f"update failed - NO rollback point ({reason}); reinstall: {CLI_LINK}")
            print("apply FAILED - no rollback point; the staged core is broken. "
                  "Fix: re-run the installer, or restore ~/.doroga/bin/sing-box from the backup")
    else:
        # the swap is confirmed good — THIS binary becomes the next
        # rollback point (never refresh .bak before the activation
        # check: a broken core would overwrite the last good one)
        shutil.copy2(BIN, BIN + '.bak')
        os.chmod(BIN + '.bak', 0o755)
        if PENDING and os.path.exists(PENDING):
            os.remove(PENDING)
        print(f"deferred change applied ({reason}); doroga restarted")

def sh(args, timeout=60):
    # getcap lives in /usr/sbin on Debian/Ubuntu — a non-root user PATH
    # omits it; resolve by absolute path so TUN/caps checks never die
    # with FileNotFoundError (found by the VM cut rehearsal).
    if args and args[0] == 'getcap':
        import shutil
        for cand in ('/usr/sbin/getcap', '/sbin/getcap'):
            if os.path.exists(cand):
                args = [cand] + list(args[1:])
                break
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)

def notify(msg):
    try:
        subprocess.Popen(['notify-send', '-u', 'critical', 'doroga', msg],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except FileNotFoundError:
        pass  # headless box without notify-send — never take the watchdog down

def units():
    return {
      'doroga.service': f"""[Unit]
Description=doroga — headless VPN (sb > awg > diana)
After=network.target

[Service]
ExecStart=%h/.doroga/bin/sing-box run -c %h/.doroga/config.json
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
""",
      'doroga-watchdog.service': f"""[Unit]
Description=doroga watchdog tick

[Service]
Type=oneshot
ExecStart={CLI_LINK} watchdog
""",
      'doroga-watchdog.timer': """[Unit]
Description=doroga watchdog (60s)

[Timer]
OnBootSec=60
OnUnitActiveSec=60
AccuracySec=5

[Install]
WantedBy=timers.target
""",
      'doroga-build.service': f"""[Unit]
Description=doroga config build (subs + rules)

[Service]
Type=oneshot
ExecStart={CLI_LINK} build
""",
      'doroga-build.timer': """[Unit]
Description=doroga build (hourly)

[Timer]
OnBootSec=300
OnUnitActiveSec=1h
AccuracySec=30

[Install]
WantedBy=timers.target
""",
      'doroga-update.service': f"""[Unit]
Description=doroga update (rules + core)

[Service]
Type=oneshot
ExecStart={CLI_LINK} update
""",
      'doroga-update.timer': """[Unit]
Description=doroga update (every 6h)

[Timer]
OnBootSec=15min
OnUnitActiveSec=6h
AccuracySec=1min

[Install]
WantedBy=timers.target
""",
    }

# ---------------- core runner ----------------

def cmd_run():
    os.execv(BIN, [BIN, 'run', '-c', CONF])

# ---------------- status / switch / test / log ----------------

def _port_map():
    """tag -> 'port/proto' from the live config (for status port display)."""
    try:
        cfg = load_cfg()
    except Exception:
        return {}
    m = {}
    for o in cfg.get('outbounds', []):
        tg = o.get('tag')
        if not tg or tg in ('sel', 'direct', 'blocked'): continue
        typ = o.get('type', '')
        if typ in ('vless', 'vmess', 'trojan', 'shadowsocks'):
            m[tg] = f"{o.get('server_port', '?')}/{('udp' if typ == 'shadowsocks' and o.get('method','').startswith('2022') else 'tcp')}"
        elif typ == 'socks':
            m[tg] = f"local:{o.get('server_port', '?')}"
    if cfg.get('endpoints'):
        for e in cfg['endpoints']:
            if e.get('type') == 'awg': m[e.get('tag')] = f"{e.get('peers',[{}])[0].get('port','?')}/udp"
    return m

def cmd_status():
    # egress guard first: it must print even with a dead core, and it is
    # the line that explains "dials time out while the tunnel looks up"
    # (any local TUN capturing unmarked traffic; marks route via table 4242)
    try:
        rules = subprocess.run(['ip', 'rule', 'list'], capture_output=True, text=True, timeout=5).stdout
        tbl = subprocess.run(['ip', 'route', 'show', 'table', '4242'], capture_output=True, text=True, timeout=5).stdout
        if 'fwmark 0x2024 lookup 4242' in rules and 'default' in tbl:
            print("egress guard: active (marked flows -> physical table 4242)")
        elif 'fwmark 0x2024' in rules:
            print("egress guard: PARTIAL (rule present, physical default missing in table 4242)")
        else:
            print("egress guard: absent (re-apply: sudo bash ~/.doroga/root-setup.sh)")
    except Exception:
        pass
    sel = api('/proxies/sel')
    opts = sel.get('all', [])
    pm = _port_map()
    print("selector:", sel.get('now'), "| options:", ', '.join(opts))
    cfg = None
    try: cfg = load_cfg()
    except Exception: pass
    tiers = {o.get('tag'): o.get('outbounds', []) for o in (cfg or {}).get('outbounds', []) if o.get('type') == 'urltest'}
    for t in opts:
        p = api('/proxies/' + t)
        if p is None:
            continue
        h = p.get('history') or []
        delay = h[-1].get('delay', 0) if h else 0
        line = f"  tier {t:<18} {f'{delay}ms' if delay else 'no alive member yet'}"
        ports = []
        for member in tiers.get(t, []):
            if member in pm and pm[member] not in ports:
                ports.append(pm[member])
        if ports:
            line += "  [" + ', '.join(ports) + "]"
        print(line)
    ip = probe(6)
    print("exit ip:", ip if ip else "PROBE FAILED (tunnel dead or DPI window)")

SWITCH_ALIASES = {'sb': 'doroga-sb', 'awg': 'doroga-awg',
                   '4diana': 'auto-diana', 'us': 'auto-us',
                   'de': 'auto-de', 'se': 'auto-se'}

def _config_mutation(fn):
    """Acquire the config lock for a mutating command. Reentrant: nested
    calls from other wrapped commands (cmd_sub -> cmd_build) pass through
    the process-local depth counter; cross-process serialization is the
    real lock."""
    def wrapper(*a, **kw):
        with _build_lock():
            return fn(*a, **kw)
    wrapper.__name__ = fn.__name__
    wrapper.__doc__ = fn.__doc__
    return wrapper

@_config_mutation
def cmd_switch(arg):
    tier = arg if arg.startswith('auto-') else SWITCH_ALIASES.get(arg)
    if not tier:
        print("unknown tier:", arg, "| known:", ' '.join(sorted(SWITCH_ALIASES))); sys.exit(1)
    sel = api('/proxies/sel')
    if tier not in sel.get('all', []):
        print("tier not available (no live nodes yet):", tier); sys.exit(1)
    api('/proxies/sel', 'PUT', {"name": tier})
    print("selector ->", tier)
    ip = probe(8)
    print("exit ip:", ip if ip else "PROBE FAILED (tier may still be health-checking)")

def cmd_test(arg=''):
    if arg != 'deep':
        ip = probe(8)
        print("exit ip:", ip if ip else "PROBE FAILED")
        return
    _test_deep()

def _test_deep():
    """Force the selector through every tier, send real traffic, print verdicts."""
    cfg = load_cfg()
    tok = cfg['experimental']['clash_api']['secret']
    H = {'Authorization': 'Bearer ' + tok, 'Content-Type': 'application/json'}
    base = 'http://127.0.0.1:9097'
    def api(path, method='GET', body=None):
        rq = urllib.request.Request(base + path, headers=H, method=method,
                                     data=json.dumps(body).encode() if body else None)
        raw = urllib.request.urlopen(rq, timeout=8).read().decode()
        return json.loads(raw) if raw.strip() else {}  # PUT returns 204 empty
    sel = api('/proxies/' + urllib.parse.quote('sel'))
    tiers = sel.get('all', [])
    original = sel.get('now')
    _lp = _local_ports()
    engine_ports = {'doroga-awg': _lp['awg'], 'doroga-xhttp': _lp['xhttp']}
    rows = []
    print(f"{'tier':18s} {'204':>4s} {'ms':>6s}  outbound-seen")
    try:
      for tier in tiers:
        try:
            api('/proxies/' + urllib.parse.quote('sel'), 'PUT', {'name': tier})
            time.sleep(1.5)
            port = _local_ports().get('mixed', DEFAULT_PORTS['mixed'])
            r = subprocess.run(['curl', '-s', '--socks5-hostname', f'127.0.0.1:{port}', '--max-time', '10',
                                 '-o', '/dev/null', '-w', '%{http_code}|%{time_total}',
                                 'https://www.youtube.com/generate_204'], capture_output=True, text=True, timeout=14)
            code, secs = (r.stdout.strip() + '|-').split('|')[:2]
            ms = f"{float(secs)*1000:.0f}" if secs != '-' else '-'
            j = subprocess.run(['journalctl', '--user', '-u', 'doroga', '--no-pager', '--since', '15 sec ago'],
                                capture_output=True, text=True, timeout=10)
            seen = '-'
            for line in j.stdout.splitlines():
                if 'youtube.com' in line and 'outbound/' in line:
                    seen = line.split('outbound/')[1].split(']')[0].split('[')[0]
            # engines: also probe their socks directly for a real exit IP
            extra = ''
            if tier in engine_ports:
                pe = subprocess.run(['curl', '-s', '--socks5-hostname', f'127.0.0.1:{engine_ports[tier]}',
                                      '--max-time', '10', 'https://1.1.1.1/cdn-cgi/trace'],
                                     capture_output=True, text=True, timeout=14)
                eip = next((l[3:] for l in pe.stdout.splitlines() if l.startswith('ip=')), 'FAIL')
                extra = f" engine-exit={eip[:15]}"
            rows.append(f"{tier:18s} {code:>4s} {ms:>6s}  {seen}{extra}")
            print(rows[-1], flush=True)
        except Exception as e:
            rows.append(f"{tier:18s} FAIL  -      {str(e)[:40]}")
            print(rows[-1], flush=True)
    finally:
        api('/proxies/' + urllib.parse.quote('sel'), 'PUT', {'name': original})
        print(f"restored selector -> {original}")
    alive = sum(1 for r in rows if ' 200 ' in r or ' 204 ' in r)
    print(f"verdict: {alive}/{len(rows)} tiers passed real-traffic test")

def cmd_log(n=30):
    subprocess.run(['journalctl', '--user', '-u', 'doroga', '--no-pager', '-n', str(n)])

# ---------------- build ----------------

def _net(url, timeout=60, cap=10 * 1024 * 1024):
    """DNS-proof remote fetch (THE mac hang class, 2026-12-20):
    urllib's timeout is PER-RECV and does NOT cover getaddrinfo — a
    blackholed resolver hangs urlopen forever (the macos-15 runner
    repeated this for every github/raw.githubusercontent fetch; the
    faulthandler dump pinned the stuck frame to DNS). The exchange
    runs in a worker thread; the future timeout caps DNS + connect +
    TLS + read as ONE wall-clock budget; shutdown(wait=False)
    detaches a stuck worker (wait=True re-hangs — the v1.13.9 trap)."""
    import concurrent.futures as _cf
    req = urllib.request.Request(url, headers=UA)
    _ex = _cf.ThreadPoolExecutor(max_workers=1)

    def _x():
        return urllib.request.urlopen(req, timeout=timeout).read(cap)

    try:
        return _ex.submit(_x).result(timeout=timeout + 5)
    finally:
        _ex.shutdown(wait=False, cancel_futures=True)


def fetch(url, cache, timeout=60):
    # a real local PATH (user-typed at import) is read directly — the
    # universal manual import accepts files; `file://` SCHEMES stay
    # refused (remote-injection surface)
    _p = os.path.expanduser(url)
    if os.path.isfile(_p):
        data = open(_p, 'rb').read(10 * 1024 * 1024)
        if cache:
            os.makedirs(os.path.dirname(cache), exist_ok=True)
            _tmp = f"{cache}.{os.getpid()}.tmp"
            with open(_tmp, 'wb') as f:
                f.write(data)
            os.chmod(_tmp, 0o600)
            os.replace(_tmp, cache)
        return data
    # refuse non-http(s) unless the value IS an inline sub body (single
    # vless:// etc links — legit subscriptions, nothing to fetch).
    _u = urlparse(url)
    if _u.scheme in ('vless', 'trojan', 'vmess', 'ss'):
        return url.encode()
    if _u.scheme not in ('http', 'https') or not _u.hostname:
        print(f"WARN: refusing non-http(s) fetch URL: {url[:60]}")
        return b''
    try:
        data = _net(url, timeout=timeout)  # DNS-proof (mac hang class)
        os.makedirs(os.path.dirname(cache), exist_ok=True)
        _tmp = f"{cache}.{os.getpid()}.tmp"
        with open(_tmp, 'wb') as f:
            f.write(data)
        os.chmod(_tmp, 0o600)
        os.replace(_tmp, cache)
        return data
    except Exception as e:
        if os.path.exists(cache):
            print(f"WARN: fetch failed ({e}); using cache {cache}")
            return open(cache, 'rb').read()
        print(f"WARN: fetch failed ({e}) and no cache at {cache} — continuing empty")
        return b''

def is_ru(tag):
    return 'RU' in tag or '\U0001F1F7\U0001F1FA' in tag

def _tls_from_clash(p):
    if not (p.get('tls') or p.get('reality-opts') or p.get('servername')):
        return None
    tls = {"enabled": True, "server_name": p.get('servername') or p.get('sni', '') or ''}
    if p.get('reality-opts'):
        tls["reality"] = {"enabled": True,
                           "public_key": p['reality-opts'].get('public-key', ''),
                           "short_id": p['reality-opts'].get('short-id', '')}
        # sing-box requires uTLS for reality clients
        tls["utls"] = {"enabled": True, "fingerprint": p.get('client-fingerprint') or 'chrome'}
    elif p.get('client-fingerprint'):
        tls["utls"] = {"enabled": True, "fingerprint": p['client-fingerprint']}
    if p.get('skip-cert-verify'):
        tls["insecure"] = True
    return tls

def clash_to_singbox(p, prefix):
    t = p.get('type', '')
    name = prefix + '-' + re.sub(r'[^\w-]', '', str(p.get('name', 'x')))[:22]
    server, port = p.get('server'), int(p.get('port', 443))
    try:
        if t == 'vless':
            o = {"type": "vless", "tag": name, "server": server, "server_port": port,
                  "uuid": p.get('uuid', '')}
            if p.get('flow'): o["flow"] = p['flow'].replace('-udp443', '')  # sing-box rejects the -udp443 variant
            tls = _tls_from_clash(p)
            if tls: o["tls"] = tls
            return o
        if t == 'vmess':
            o = {"type": "vmess", "tag": name, "server": server, "server_port": port,
                  "uuid": p.get('uuid', ''), "security": p.get('cipher', 'auto')}
            tls = _tls_from_clash(p)
            if tls: o["tls"] = tls
            return o
        if t == 'trojan':
            o = {"type": "trojan", "tag": name, "server": server, "server_port": port,
                  "password": p.get('password', '')}
            o["tls"] = _tls_from_clash(p) or {"enabled": True}
            return o
        if t in ('ss', 'shadowsocks'):
            return {"type": "shadowsocks", "tag": name, "server": server, "server_port": port,
                     "method": p.get('cipher', 'aes-128-gcm'), "password": p.get('password', '')}
    except Exception:
        return None
    return None

def uri_to_singbox(uri, prefix):
    try:
        u = urlparse(uri)
        t = u.scheme
        # STRICT VALIDATION (fuzz find 2026-12-20): a garbage or
        # truncated link must NEVER become a tier. Require a real host
        # and the protocol's credential — vless://aaaa… (no @) yields
        # hostname+empty uuid and silently defaulted port 443; the
        # imported dead tier polluted the selector.
        if not u.hostname:
            return None
        if t in ('vless', 'vmess', 'trojan') and not (u.username or '').strip():
            return None
        if t == 'ss' and not (u.username or u.password or '').strip():
            return None
        if t not in ('vless', 'vmess', 'trojan', 'ss'):
            return None
        raw_name = unquote(u.fragment or 'x')
        name = prefix + '-' + re.sub(r'[^\w-]', '', raw_name)[:22]
        port = u.port or 443
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if t == 'vless':
            o = {"type": "vless", "tag": name, "server": u.hostname, "server_port": port,
                  "uuid": unquote(u.username or '')}
            if q.get('flow'): o["flow"] = q['flow'].replace('-udp443', '')
            if q.get('security') in ('tls', 'reality'):
                tls = {"enabled": True, "server_name": q.get('sni') or u.hostname}
                if q.get('pbk'):
                    tls["reality"] = {"enabled": True, "public_key": q['pbk'],
                                       "short_id": q.get('sid', '')}
                if q.get('fp'):
                    tls["utls"] = {"enabled": True, "fingerprint": q['fp']}
                o["tls"] = tls
            return o
        if t == 'trojan':
            o = {"type": "trojan", "tag": name, "server": u.hostname, "server_port": port,
                  "password": unquote(u.username or '')}
            o["tls"] = {"enabled": True, "server_name": q.get('sni') or u.hostname,
                         "insecure": q.get('allowInsecure') == '1'}
            return o
        if t == 'ss':
            # ss://method:pass@host:port#name  (userinfo may be base64)
            userinfo = unquote(u.username or '')
            if ':' not in userinfo:
                try: userinfo = base64.b64decode(userinfo + '===').decode('utf-8', 'ignore')
                except Exception: pass
            method, _, pwd = userinfo.partition(':')
            return {"type": "shadowsocks", "tag": name, "server": u.hostname,
                     "server_port": port, "method": method, "password": pwd}
        if t == 'vmess':
            payload = uri.split('://', 1)[1].split('#')[0]
            v = json.loads(base64.b64decode(payload + '===').decode('utf-8', 'ignore'))
            o = {"type": "vmess", "tag": name, "server": v.get('add'), "server_port": int(v.get('port', 443)),
                  "uuid": v.get('id'), "security": v.get('scy', 'auto')}
            if str(v.get('tls', '')) in ('tls', True, 'true'):
                o["tls"] = {"enabled": True, "server_name": v.get('sni') or v.get('host', '')}
            return o
    except Exception:
        return None
    return None

def awg_conf_to_engine(conf_text):
    """Convert an amneziawg client profile ([Interface]/[Peer]) into the
    fork engine schema. Returns (engine_cfg_dict, tag) or None if the
    text isn't an awg profile. Universal import: any provider's awg
    profile file becomes the AWG engine config."""
    try:
        txt = conf_text.decode('utf-8', 'ignore')
    except Exception:
        return None
    if '[Interface]' not in txt or '[Peer]' not in txt or 'PrivateKey' not in txt:
        return None
    sect, cur = {}, None
    for raw in txt.splitlines():
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        if line.startswith('[') and line.endswith(']'):
            cur = line[1:-1].lower()
            sect.setdefault(cur, {})
            continue
        if cur and '=' in line:
            k, v = (x.strip() for x in line.split('=', 1))
            sect[cur][k.lower()] = v
    iface = sect.get('interface', {})
    peer = sect.get('peer', {})
    if not (iface.get('privatekey') and peer.get('publickey')):
        return None
    # endpoint may be host:port or [v6]:port
    ep = peer.get('endpoint', '')
    if ep.startswith('['):
        host, _, port = ep[1:].partition(']')
        port = port.lstrip(':')
    elif ':' in ep:
        host, port = ep.rsplit(':', 1)
    else:
        host, port = ep, '51820'
    j = {'jc': int(iface['jc']), 'jmin': int(iface['jmin']), 'jmax': int(iface['jmax'])} if 'jc' in iface and 'jmin' in iface and 'jmax' in iface else {}
    for k in ('s1', 's2', 's3', 's4'):
        if k in iface and iface[k].lstrip('-').isdigit():
            j[k] = int(iface[k])
    for k in ('h1', 'h2', 'h3', 'h4', 'headerprotectionkey'):
        if k in iface:
            j[k if k != 'headerprotectionkey' else 'header_protection_key'] = iface[k]
    if 'contentpaddingaddition' in iface:
        j['content_padding_addition'] = iface['contentpaddingaddition']
    endpoints = [dict(
        {"type": "awg", "tag": "awg", "private_key": iface['privatekey'],
         "address": [a.strip() for a in iface.get('address', '').split(',') if a.strip()]
                   or ['10.' + str(9 + (os.getuid() % 200)) + '.0.2/32'],
         "mtu": int(iface['mtu']) if 'mtu' in iface and iface['mtu'].isdigit() else 1420,
         "peers": [{"address": host, "port": int(port) if port.isdigit() else 51820,
                     "public_key": peer['publickey'],
                     "allowed_ips": [a.strip() for a in peer.get('allowedips', '0.0.0.0/0').split(',') if a.strip()]}]},
        **j)]
    engine = {"log": {"level": "warn"},
              "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 18394}],
              "endpoints": endpoints,
              "outbounds": [{"type": "direct", "tag": "direct"}],
              "route": {"final": "awg"}}
    return engine


def detect_and_convert(body, prefix):
    """Sniff subscription format -> list of sing-box outbounds + format name.
    Accepts any provider input: sing-box JSON, clash YAML, base64,
    one-per-line links, and free text/markdown containing embedded links."""
    s = body.decode('utf-8', 'ignore').strip()
    if not s:
        return [], 'empty'
    if s[0] in '{[':
        try:
            j = json.loads(s)
        except Exception:
            j = None
        if j is not None:
            outbs = j.get('outbounds') if isinstance(j, dict) else j
            keep = {'vless', 'vmess', 'trojan', 'shadowsocks'}
            res = [dict(o, tag=prefix + '-' + o.get('tag', 'x')[:22])
                    for o in (outbs or []) if isinstance(o, dict) and o.get('type') in keep and o.get('server')]
            return res, 'singbox'
        # bracket but not JSON — fall through (e.g. an awg [Interface] conf)
    if s.startswith('proxies:') or '\nproxies:' in s:
        try:
            import yaml
        except ImportError:
            print("clash-format subscription needs PyYAML — install it: pipx install pyyaml  (or pip3 install --user pyyaml)")
            return [], 'clash-no-yaml'
        y = yaml.safe_load(s) or {}
        res = [c for c in (clash_to_singbox(p, prefix) for p in y.get('proxies', [])) if c]
        return res, 'clash'
    schemes = ('vmess://', 'vless://', 'trojan://', 'ss://')
    # ONE universal scan: links anywhere in the body — line-start lists,
    # markdown fences, prose, csv, whatever (txt/md/generic)
    found = re.findall(r'(?:vmess|vless|trojan|ss)://[^\s"\'<>\)\]\}]+', s)
    if found:
        res = [u for u in (uri_to_singbox(l.rstrip('.,;'), prefix) for l in found) if u]
        return res, 'uri'
    try:
        dec = base64.b64decode(s + '===').decode('utf-8', 'ignore')
        if '://' in dec:
            res, fmt = detect_and_convert(dec.encode(), prefix)
            return res, fmt + '+b64'
    except Exception:
        pass
    awg = awg_conf_to_engine(body)
    if awg is not None:
        return [{'__awg_engine__': awg}], 'awg'
    return [], 'unknown'

@_config_mutation
def cmd_sub(args):
    """doroga sub add <url> [name] | diana | list | remove <name>
    `sub diana` imports the built-in 4Diana public feed as a named
    tier; `sub add` with no URL prompts to paste any provider link."""
    reg_path = os.path.join(APP, 'custom_subs.json')
    reg = []
    if os.path.exists(reg_path):
        try:
            reg = json.load(open(reg_path))
        except Exception as e:
            print(f"WARN: custom_subs.json malformed ({e}) — treating as empty")
    if not args or args[0] not in ('add', 'diana', 'list', 'remove'):
        print(cmd_sub.__doc__); return
    if args[0] == 'diana':
        # the built-in default subscription — explicitly import the
        # 4Diana public feed as a named tier (auto-diana is always on;
        # this makes it an explicit member of the custom registry)
        url = DIANA_URL
        name = 'diana'
        import urllib.request as _ur
        import socket as _sock
        import concurrent.futures as _cf
        # WALL-CLOCK bound that ALSO covers DNS: urllib's timeout is
        # per-recv and does NOT cover getaddrinfo (a blackholed
        # resolver hangs urlopen forever — seen repeatedly on the
        # macos-15 runner: sub diana never printed, died only to the
        # installer's watchdog). A worker-thread future caps the
        # WHOLE exchange: DNS + connect + TLS + read.
        def _fetch_feed():
            return _ur.urlopen(req, timeout=20).read(10 * 1024 * 1024)
        try:
            req = _ur.Request(url, headers={'User-Agent': 'doroga/1.0'})
            _sock.setdefaulttimeout(20)
            _ex = _cf.ThreadPoolExecutor(max_workers=1)
            try:
                _fut = _ex.submit(_fetch_feed)
                try:
                    body = _fut.result(timeout=25)
                except _cf.TimeoutError:
                    print("FAIL: 4Diana feed fetch timed out (DNS/TLS wall-clock 25s)");
                    sys.exit(1)
            finally:
                # shutdown(wait=True) would BLOCK forever on the
                # DNS-stuck worker (the exact hang we're fixing) —
                # detach it and let the process exit.
                _ex.shutdown(wait=False, cancel_futures=True)
            _sock.setdefaulttimeout(None)
        except Exception as e:
            print("FAIL: cannot fetch the 4Diana feed:", str(e)[:100]); sys.exit(1)
        outbs, fmt = detect_and_convert(body, name)
        if not outbs:
            print(f"FAIL: format '{fmt}' not recognized or zero usable outbounds"); sys.exit(1)
        print(f"4Diana: {fmt} | {len(outbs)} outbounds -> tier auto-{name}")
        reg = [s for s in reg if s['name'] != name]
        reg.append({"name": name, "url": url, "format": fmt, "count": len(outbs)})
        _atomic_write(reg_path, json.dumps(reg, indent=1))
        os.chmod(reg_path, 0o600)
        print("saved. rebuilding (never-interrupt guard applies)...")
        cmd_build(force=True)
        return
    if args[0] == 'list':
        if not reg: print("no custom subscriptions"); return
        for s in reg: print(f"  {s['name']:14s} {s['url']}")
        return
    def _read(msg):
        try:
            return input(msg).strip()
        except EOFError:
            print("no input available (headless) — pass the value as an argument"); sys.exit(1)
    if args[0] == 'add':
        url = args[1] if len(args) > 1 else _read('paste input (link / file path / protocol URI): ')
        name = (args[2] if len(args) > 2 else _read('tier name [auto-used as auto-<name>]: ')) or ''
        name = re.sub(r'[^\w-]', '', name.lower()) or 'sub' + str(len(reg) + 1)
        # UNIVERSAL INPUT: accept a local file path, an inline protocol
        # link (vless/trojan/ss/vmess), or an http(s) subscription URL.
        # `file://` schemes stay refused (remote-injection surface), but
        # a real path the user typed is trusted input.
        expanded = os.path.expanduser(url)
        if os.path.isfile(expanded):
            print("reading local file:", expanded)
            body = open(expanded, 'rb').read(10 * 1024 * 1024)
        else:
            parsed = urlparse(url)
            if parsed.scheme in ('vless', 'trojan', 'vmess', 'ss'):
                body = url.encode()  # inline protocol link = the body
            elif parsed.scheme in ('http', 'https') and parsed.hostname:
                import urllib.request as _ur
                try:
                    req = _ur.Request(url, headers={'User-Agent': 'doroga/1.0'})
                    body = _ur.urlopen(req, timeout=30).read(10 * 1024 * 1024)
                except Exception as e:
                    print("FAIL: cannot fetch subscription:", str(e)[:100]); sys.exit(1)
            else:
                print("FAIL: unsupported input — use an http(s) subscription URL,")
                print("      a local file path, or a vless/trojan/ss/vmess link.")
                print("      refused scheme:", repr(parsed.scheme)); sys.exit(1)
        outbs, fmt = detect_and_convert(body, name)
        # an amneziawg client profile provisions the ENGINE, not a tier
        if fmt == 'awg' and outbs and isinstance(outbs[0], dict) and '__awg_engine__' in outbs[0]:
            eng = outbs[0]['__awg_engine__']
            eng_path = os.path.join(APP, 'awg-engine.json')
            if os.path.exists(eng_path) and not os.path.exists(eng_path + '.bak'):
                shutil.copy2(eng_path, eng_path + '.bak')  # rollback safety
                os.chmod(eng_path + '.bak', 0o600)
            _atomic_write(eng_path, json.dumps(eng, indent=1))
            os.chmod(eng_path, 0o600)
            print("AWG client profile imported -> awg-engine.json (engine provisioned)")
            print("  enable: doroga awg on   |   previous config kept at awg-engine.json.bak")
            return
        if not outbs:
            print(f"FAIL: format '{fmt}' not recognized or zero usable outbounds"); sys.exit(1)
        print(f"detected: {fmt} | {len(outbs)} outbounds -> tier auto-{name}")
        # local files rebuild from the path (fetch() reads local paths)
        reg_url = expanded if os.path.isfile(expanded) else url
        reg = [s for s in reg if s['name'] != name]
        reg.append({"name": name, "url": reg_url, "format": fmt, "count": len(outbs)})
        _atomic_write(reg_path, json.dumps(reg, indent=1))
        os.chmod(reg_path, 0o600)
        print("saved. rebuilding (never-interrupt guard applies)...")
        cmd_build(force=True)
        return
    if args[0] == 'remove':
        name = args[1] if len(args) > 1 else ''
        before = len(reg)
        reg = [s for s in reg if s['name'] != name]
        if len(reg) == before: print("not found:", name); return
        _atomic_write(reg_path, json.dumps(reg, indent=1))
        print("removed", name, "| rebuilding...")
        cmd_build(force=True)
        return


_lock_depth = 0

@contextlib.contextmanager
def _build_lock(timeout=60.0):
    """Serialize config-mutating commands (build, sub, strategy, awg,
    zapret, tun, switch, start/stop, install, revert): two racing
    processes could land the older config via os.replace, and the
    revert's copy over a mid-build config = a torn file. flock on unix,
    msvcrt on Windows; both release on process death, so no stale locks.
    Reentrant within the process (cmd_sub calls cmd_build nested)."""
    global _lock_depth
    if _lock_depth > 0:
        _lock_depth += 1
        try:
            yield
        finally:
            _lock_depth -= 1
        return
    path = os.path.join(APP, 'build.lock')
    fd = os.open(path, os.O_CREAT | os.O_RDWR)
    deadline = time.time() + timeout
    while True:
        try:
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except OSError:
            if time.time() > deadline:
                os.close(fd)
                raise SystemExit('build: another config-changing command is already running (waited %ss)' % timeout)
            time.sleep(0.25)
    _lock_depth = 1
    try:
        yield
    finally:
        _lock_depth = 0
        try:
            if os.name == 'nt':
                import msvcrt
                os.lseek(fd, 0, 0)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

@_config_mutation
def cmd_build(force=False):
    os.makedirs(RULES, exist_ok=True)
    _lp = _local_ports()
    """force=True applies immediately even with a working connection (explicit user action)."""
    # base tier members = custom subscriptions only (provider-agnostic:
    # any provider's nodes come in via `doroga sub add <link>`, never
    # from provider-specific code or config files)
    custom_subs_nodes = []
    _cs_reg = []
    _cs_path = os.path.join(APP, 'custom_subs.json')
    if os.path.exists(_cs_path):
        try: _cs_reg = json.load(open(_cs_path))
        except Exception as e: print(f"WARN: custom_subs.json malformed ({e}); skipping custom subs")
    for cs in _cs_reg:
        try:
            body = fetch(cs['url'], os.path.join(APP, f"cache_custom_{cs['name']}.b64"), 45)
            outbs, fmt = detect_and_convert(body, cs['name'])
        except Exception as e:
            print(f"WARN: custom sub '{cs['name']}' fetch failed ({str(e)[:50]}); keeping cache"); continue
        custom_subs_nodes.extend(outbs)
        print(f"custom sub '{cs['name']}': {len(outbs)} outbounds ({fmt}) -> merged into doroga-sb")
    awg_engine = os.path.join(APP, 'awg-engine.json')
    vps_awg_member = {"type": "socks", "tag": "vps-awg", "server": "127.0.0.1",
                       "server_port": _lp["awg"], "version": "4",
                       "domain_resolver": "remote-doh"} if os.path.exists(awg_engine) else None
    try:
        diana_raw = fetch(DIANA_URL, os.path.join(APP, 'cache_diana.json')).decode()
        sub = json.loads(diana_raw)
    except Exception as e:
        print("WARN: diana feed unavailable (network + no cache):", str(e)[:70], "- continuing without it")
        sub = {'outbounds': []}
    diana_cands = [o for o in sub.get('outbounds', [])
                   if o.get('type') == 'vless' and (o.get('tls') or {}).get('enabled') and not is_ru(o.get('tag', ''))]
    # order: REALITY first, and among them prefer OBSCURE decoy SNIs.
    # Well-known decoy SNIs (python.org, cloudflare.com, ...) get hijacked
    # by SNI-sniffing TUN stacks on the local host (reality verification
    # failed — proven live vs cdn-usa.peregrine-sub.net same feed), so
    # the tier survives on sniffing hosts without changing anything for
    # hosts without one.
    _WELLKNOWN = ('python.org', 'cloudflare.com', 'apple.com', 'microsoft.com',
                  'google.com', 'nvidia.com', 'discord.com', 'oracle.com', 'yahoo.com')
    def _diana_key(o):
        if not (o.get('tls') or {}).get('reality', {}).get('enabled'):
            return 2
        sni = (o.get('tls') or {}).get('server_name', '')
        return 0 if not any(w in sni for w in _WELLKNOWN) else 1
    diana_cands.sort(key=_diana_key)
    diana_nodes, dseen = [], set()
    for o in diana_cands:
        if o['server'] in dseen:
            continue
        dseen.add(o['server'])
        # untrusted feed: sanitize the tag (clash-api paths + config safety)
        o['tag'] = '4D-' + re.sub(r'[^\w-]', '', o.get('tag', 'x'))[:38] or '4D-node'
        diana_nodes.append(o)

    vps_xhttp = None
    if os.path.exists(os.path.join(APP, 'xray-engine.json')):
        vps_xhttp = {"type": "socks", "tag": "vps-xhttp", "server": "127.0.0.1",
                       "server_port": _lp["xhttp"], "version": "4",
                       "domain_resolver": "remote-doh"}

    tiers = []
    sb_members = [o['tag'] for o in custom_subs_nodes][:30]
    if sb_members:
        tiers.append({"type": "urltest", "tag": "doroga-sb",
         "outbounds": sb_members,
         "url": "https://www.cloudflare.com/cdn-cgi/trace", "interval": "2m0s",
         "tolerance": 50, "interrupt_exist_connections": False})
    else:
        print("note: no subscription nodes yet — doroga-sb tier skipped")
    diana_members = [o['tag'] for o in diana_nodes][:30]
    if diana_members:
        tiers.append({"type": "urltest", "tag": "auto-diana", "outbounds": diana_members,
         "url": "https://www.cloudflare.com/cdn-cgi/trace", "interval": "2m0s",
         "tolerance": 50, "interrupt_exist_connections": False})
    else:
        print("note: no diana nodes — auto-diana tier skipped")
    if vps_awg_member:
        tiers.insert(0, {"type": "urltest", "tag": "doroga-awg", "outbounds": ["vps-awg"],
           "url": "https://www.cloudflare.com/cdn-cgi/trace", "interval": "2m0s",
           "tolerance": 50, "interrupt_exist_connections": False})
    if vps_xhttp:
        tiers.append({"type": "urltest", "tag": "doroga-xhttp",
           "outbounds": ["vps-xhttp"],
           "url": "https://www.cloudflare.com/cdn-cgi/trace", "interval": "2m0s",
           "tolerance": 50, "interrupt_exist_connections": False})
    all_nodes = diana_nodes + custom_subs_nodes
    country_groups = []
    for code, marks in {'us': ['\U0001F1FA\U0001F1F8', ' US |', 'США'],
                         'de': ['\U0001F1E9\U0001F1EA', ' DE |', 'Германия'],
                         'se': ['\U0001F1F8\U0001F1EA', ' SE |', 'Швеция']}.items():
        pool, cseen = [], set()
        for o in all_nodes:
            if any(m in o.get('tag', '') for m in marks) and o['server'] not in cseen:
                cseen.add(o['server'])
                pool.append(o)
        pool.sort(key=lambda o: 0 if (o.get('tls') or {}).get('reality', {}).get('enabled') else 1)
        pool = pool[:20]
        if pool:
            country_groups.append({"type": "urltest", "tag": f"auto-{code}",
                "outbounds": [o['tag'] for o in pool],
                "url": "https://www.cloudflare.com/cdn-cgi/trace", "interval": "2m0s",
                "tolerance": 50, "interrupt_exist_connections": False})
        else:
            print(f"country {code}: no nodes, skipped")
    old = {}
    if os.path.exists(CONF):
        try:
            old = json.load(open(CONF))
        except Exception:
            old = {}
    secret = old.get('experimental', {}).get('clash_api', {}).get('secret') or \
        ''.join(random.choice('abcdef0123456789') for _ in range(24))
    sel_members = [t['tag'] for t in tiers] + [g['tag'] for g in country_groups]
    sel_default = 'doroga-sb' if 'doroga-sb' in sel_members else (sel_members[0] if sel_members else 'direct')
    if not sel_members:
        sel_members = ['direct']  # nothing subscribed yet: valid config, direct only
        print("WARN: no tiers, no country groups — selector falls back to direct")
    sel = {"type": "selector", "tag": "sel",
           "outbounds": sel_members,
           "default": sel_default, "interrupt_exist_connections": False}
    # ---------- rule-sets (runetfreedom, local .srs) ----------
    rule_set_defs, rs_route_rules, rs_dns_rules = [], [], []
    rdir = RULES
    # (file, tag, action): blocked | direct | sel(the tunnel)
    rule_files = [
        ('geosite-ads-all', 'geosite_ads_all', 'blocked'),
        ('hagezi-pro', 'hagezi_pro', 'blocked'),
        ('hagezi-gambling', 'hagezi_gambling', 'blocked'),
        ('hagezi-fake', 'hagezi_fake', 'blocked'),
        ('phishing-army', 'phishing_army', 'blocked'),
        ('hagezi-tif', 'hagezi_tif', 'blocked'),
        ('geosite-bank-ru', 'geosite_bank_ru', 'direct'),
        ('geosite-gov-ru', 'geosite_gov_ru', 'direct'),
        ('geosite-ecommerce-ru', 'geosite_ecommerce_ru', 'direct'),
        ('geosite-retail-ru', 'geosite_retail_ru', 'direct'),
        ('geosite-media-ru', 'geosite_media_ru', 'direct'),
        ('geosite-media-ru-blocked', 'geosite_media_ru_blocked', 'direct'),
        ('geosite-ru', 'geosite_ru', 'direct'),
        ('geoip-ru', 'geoip_ru', 'direct'),
        ('geosite-ru-blocked', 'geosite_ru_blocked', 'sel'),
        ('geosite-ru-blocked-all', 'geosite_ru_blocked_all', 'sel'),
        ('geoip-ru-blocked', 'geoip_ru_blocked', 'sel'),
        ('antizapret', 'antizapret', 'sel'),
        ('refilter-domains', 'refilter_domains', 'sel'),
        ('refilter-ip', 'refilter_ip', 'sel'),
    ]
    for fname, tag, action in rule_files:
        fp = os.path.join(rdir, fname + '.srs')
        if not os.path.exists(fp) and fname in REMOTE_RULE_SETS:
            try:
                print("fetching rule-set:", fname)
                data = _net(REMOTE_RULE_SETS[fname], timeout=90)  # DNS-proof (mac hang class)
                _tmp = f"{fp}.{os.getpid()}.tmp"
                with open(_tmp, 'wb') as f:
                    f.write(data)
                os.replace(_tmp, fp)
                print("rule-set fetched:", fname)
            except Exception as e:
                print(f"WARN: {fname} fetch failed, skipping:", e)
                continue
        if not os.path.exists(fp):
            continue
        rule_set_defs.append({"type": "local", "tag": tag, "path": fp,
                             "format": "binary"})  # explicit: the go1.27-era
                             # sing-box rejects implicit .srs format sniffing
        rs_route_rules.append({"rule_set": [tag], "outbound": action})
        if action == 'direct' and 'geoip' not in tag:
            rs_dns_rules.append({"rule_set": [tag], "server": "direct-dns"})
        if action == 'sel' and not tag.endswith('_ip') and 'geoip' not in tag:
            rs_dns_rules.append({"rule_set": [tag], "server": "remote-doh"})

    tun_flag = os.path.join(APP, 'tun_enabled')
    tun_on = os.path.exists(tun_flag)
    caps_ok = False
    if tun_on:
        rc_ = sh(['getcap', BIN], 10)
        caps_ok = 'cap_net_admin' in (rc_.stdout + rc_.stderr)
        if not caps_ok:
            print("WARN: tun_enabled but caps missing on the core - TUN skipped")
    inbounds = [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": _lp["mixed"]}]
    if tun_on and caps_ok:
        # the TUN route subnet — allocate from a private range at BUILD
        # time (a literal placeholder here shipped in v1.8.30 and broke
        # every `tun on`; found by the VM cut rehearsal). Derive from
        # the host's own 10.x identity to dodge LAN collisions.
        tun_addr = None
        try:
            _raw = subprocess.run(['ip', '-4', 'addr', 'show'], capture_output=True, text=True, timeout=10).stdout
            for _m in re.finditer(r'inet (10\.\d+\.\d+)\.\d+', _raw):
                tun_addr = _m.group(1) + '.1/30'
                break
        except Exception:
            pass
        if tun_addr is None:
            tun_addr = '172.' + str(19 + (os.getuid() % 200)) + '.0.1/30'  # uid-derived private range
        inbounds.insert(0, {"type": "tun", "tag": "tun-in", "interface_name": "doroga0",
                             "address": [tun_addr, "fdfe:dcba:9876::1/126"],
                             "auto_route": True, "strict_route": False, "stack": "mixed",
                             "route_exclude_address": [f"{VPS_IP}/32"]})
    # ---------- media giants: dead-blocked from RU direct — always the tunnel + the unpoisoned DoH ----------
    media_tunnel = ["youtube.com", "youtu.be", "youtube-nocookie.com", "ytimg.com", "googlevideo.com",
                     "t.me", "telegram.org", "telegram.me", "cdn-telegram.org", "telesco.pe",
                     "spotify.com", "scdn.co",
                     "discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media",
                     "instagram.com", "cdninstagram.com", "facebook.com", "fbcdn.net",
                     "twitter.com", "x.com", "twimg.com"]
    media_route_rules = [{"domain_suffix": media_tunnel, "outbound": "sel"}]
    media_dns_rules = [{"domain_suffix": media_tunnel, "server": "remote-doh"}]

    mode_path = os.path.join(APP, 'routing_mode')
    mode = open(mode_path).read().strip() if os.path.exists(mode_path) else 'split'
    if mode not in ('split', 'full'):
        mode = 'split'
    route_final = 'sel' if mode == 'full' else 'direct'
    dns_final = 'remote-doh' if mode == 'full' else 'direct-dns'
    print(f"routing mode: {mode} (final -> {route_final})")

    # ---- global outbound tag sanitize + dedupe (the single choke
    # point; found by the macos-15 CI 2026-12-20: the 4Diana feed
    # carries duplicate row names differing only by a trailing space,
    # and provider tags ship raw (emoji/pipes/|) — sing-box FATALs on
    # duplicate tags, killing build -> install -> core. Sanitize EVERY
    # tag and suffix duplicates so no feed can break the config.
    _cfg_outbounds = (([vps_awg_member] if vps_awg_member else []) +
                      ([vps_xhttp] if vps_xhttp else []) +
                      diana_nodes + tiers + custom_subs_nodes +
                      country_groups + [sel,
                      {"type": "direct", "tag": "direct"},
                      {"type": "block", "tag": "blocked"}])
    _seen_tags = {}
    _tagmap = {}
    for _o in _cfg_outbounds:
        if not isinstance(_o, dict) or not _o.get('tag'):
            continue
        _base = re.sub(r'[^\w-]', '', str(_o['tag']))[:60] or 'node'
        if _base in _seen_tags:
            _seen_tags[_base] += 1
            _base = f"{_base}-{_seen_tags[_base]}"
        else:
            _seen_tags[_base] = 1
        _tagmap[str(_o['tag'])] = _base
        _o['tag'] = _base
    # urltest/selector member lists reference the PRE-sanitize tags —
    # rewrite every outbound reference through the same mapping
    for _t in _cfg_outbounds:
        if isinstance(_t, dict) and isinstance(_t.get('outbounds'), list):
            _t['outbounds'] = [_tagmap.get(str(x), x) for x in _t['outbounds']]

    cfg = {
      "log": {"level": "warn", "timestamp": True},
      "experimental": {"clash_api": {"external_controller": "127.0.0.1:9097", "secret": secret},
                        "cache_file": {"enabled": True, "path": CACHE}},
  "dns": {"strategy": "ipv4_only", "servers": [
          {"type": "https", "tag": "remote-doh", "server": "9.9.9.9", "path": "/dns-query"},
          {"type": "local", "tag": "dns-local"},
          {"type": "udp", "tag": "direct-dns", "server": "77.88.8.8"}],
        "rules": rs_dns_rules + media_dns_rules + [
          {"domain_suffix": [".ru", ".su", ".xn--p1ai", "opencode.ai"], "server": "direct-dns"}],
        "final": dns_final},
      "inbounds": inbounds,
      "outbounds": _cfg_outbounds,
      "route": {"default_domain_resolver": "remote-doh",
        "rule_set": rule_set_defs,
        "rules": [{"action": "sniff"}, {"ip_is_private": True, "outbound": "direct"},
          {"domain_suffix": ["opencode.ai"], "outbound": "direct"}
          ] + rs_route_rules + media_route_rules + [
          {"domain_suffix": [".ru", ".su", ".xn--p1ai"], "outbound": "direct"}],
        "final": route_final},
    }
    for o in cfg['outbounds']:
        # bind_interface (when configured) applies to the VPS outbound(s) —
        # provider-agnostic: matched by server, not by provider tag.
        if o and o.get('server') == VPS_IP and os.path.exists(os.path.join(APP, 'bind_interface')):
            o['bind_interface'] = open(os.path.join(APP, 'bind_interface')).read().strip()
    tmp_conf = f"{CONF}.{os.getpid()}.tmp"
    json.dump(cfg, open(tmp_conf, 'w'), indent=1)
    os.chmod(tmp_conf, 0o600)
    if not os.path.exists(STAGED_BIN) and not os.path.exists(BIN):
        print("FATAL: no core binary at", BIN)
        print("fetch it first:  doroga update    (or re-run the installer)")
        sys.exit(1)
    check_bin = STAGED_BIN if os.path.exists(STAGED_BIN) else BIN
    r = sh([check_bin, 'check', '-c', tmp_conf], 30)
    print("check rc:", r.returncode, f"(via {'staged fork' if check_bin == STAGED_BIN else 'current'} core)")
    if r.returncode != 0:
        print(r.stderr[:400]); os.remove(tmp_conf); sys.exit(1)
    # rollback safety: keep the previous WORKING config before replacing
    # (a syntactically-valid but semantically-broken build must never
    # destroy the last known-good one — `doroga revert` restores it)
    if os.path.exists(CONF):
        shutil.copy2(CONF, CONF + '.bak')
    os.replace(tmp_conf, CONF)
    h = hashlib.sha256(open(CONF, 'rb').read()).hexdigest()
    prev = open(LAST_HASH).read().strip() if os.path.exists(LAST_HASH) else ''
    if h == prev:
        print("config unchanged; no restart")
    elif working() and not force:
        if not os.path.exists(PENDING):
            _atomic_write(PENDING, json.dumps({"reason": "build"}))
        print("connection alive: config change DEFERRED (applies on next dead window)")
    else:
        if os.path.exists(STAGED_BIN):
            shutil.copy2(BIN, BIN + '.bak')
            # third swap site, same caps discipline (v1.13.22): the staged
            # download carries no xattrs — a silent strip here crash-loops
            # the next TUN start even though the build itself succeeded
            had_caps = 'cap_net_admin' in sh(['getcap', BIN]).stdout
            os.replace(STAGED_BIN, BIN)
            os.chmod(BIN, 0o755)
            if had_caps and 'cap_net_admin' not in sh(['getcap', BIN]).stdout:
                subprocess.run(['sudo', '-n', 'setcap',
                                'cap_net_admin,cap_net_raw+ep', BIN],
                               capture_output=True)
                if 'cap_net_admin' not in sh(['getcap', BIN]).stdout:
                    notify("core swapped - TUN caps LOST; run: sudo setcap "
                           f"cap_net_admin,cap_net_raw+ep {BIN}")
                    print(f"WARN: TUN capabilities lost with the swap - "
                          f"run: sudo setcap cap_net_admin,cap_net_raw+ep {BIN}")
        _atomic_write(LAST_HASH, h)
        if os.path.exists(PENDING):
            os.remove(PENDING)
        # AUTO-START GATE: the marker (set by the cut actions) gates
        # START-when-inactive — a pre-cut build must never activate the
        # staged core. A RUNNING core is restarted REGARDLESS: a live
        # process must never keep running the pre-build config (stale
        # config is worse than the start semantics; found live 2026-12-20).
        run_enabled = os.path.join(APP, 'run_enabled')
        # MIGRATION: hosts that enabled the TUN before the run_enabled
        # marker existed (<= v1.11.1) already intend to run — the tun
        # flag implies run-enabled; materialize the marker once
        if os.path.exists(os.path.join(APP, 'tun_enabled')) and not os.path.exists(run_enabled):
            open(run_enabled, 'w').close()
        _is_active = subprocess.run(['systemctl', '--user', 'is-active', 'doroga.service'],
                                     capture_output=True, text=True).stdout.strip() == 'active'
        if not os.path.exists(run_enabled) and not _is_active:
            print("config applied; core NOT started (run_enabled unset — pre-cut staging)")
            print("  start it when ready: doroga start  (or the cut: doroga tun on)")
        elif _is_active:
            subprocess.run(['systemctl', '--user', 'restart', 'doroga.service'])
            print("tunnel dead: config applied immediately")
        else:
            subprocess.run(['systemctl', '--user', 'start', 'doroga.service'])
            print("tunnel dead: config applied immediately")

@_config_mutation
def cmd_revert():
    """Restore the last working config (config.json.bak is written by
    every successful build) and restart the core. The undo button for
    a build that passed `check` but broke routing at runtime."""
    bak = CONF + '.bak'
    if not os.path.exists(bak):
        print("no backup at", bak, "- nothing to revert"); sys.exit(1)
    if not os.path.exists(CONF):
        print("no config at", CONF, "- cannot revert"); sys.exit(1)
    cur = hashlib.sha256(open(CONF, 'rb').read()).hexdigest()
    old = hashlib.sha256(open(bak, 'rb').read()).hexdigest()
    if cur == old:
        print("config is already the backup version; nothing to do")
        return
    tmp = CONF + '.revert.staged'
    shutil.copy2(bak, tmp)
    os.replace(tmp, CONF)
    os.chmod(CONF, 0o600)
    subprocess.run(['systemctl', '--user', 'restart', 'doroga.service'])
    print("reverted to the previous config (restarted); verify: doroga status")

# ---------------- watchdog ----------------


def _atomic_write(path, payload):
    """Write payload atomically: unique tmp + os.replace, 0600.

    The tmp name MUST be pid-unique: a fixed suffix (.staged) made two
    concurrent writers race on the same tmp — one's os.replace removed
    the file under the other, whose replace then raised FileNotFoundError
    (and a silent lost update at best). Same class as the round-1
    tmp_conf fix; fixed here in the shared helper so every caller inherits it."""
    tmp = f"{path}.{os.getpid()}.staged"
    with open(tmp, 'w') as f:
        f.write(payload)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)

@_config_mutation
def cmd_watchdog():
    state = {'tier': 'doroga-sb', 'ticks': 0}
    if os.path.exists(WSTATE):
        try: state.update(json.load(open(WSTATE)))
        except Exception:
            state = {'tier': 'doroga-sb', 'ticks': 0}
            notify("watchdog state corrupt — reset to defaults")
    if state.get('tier') not in ORDER:
        state['tier'] = 'doroga-sb'  # stale tier name from a removed tier
    state['ticks'] += 1
    try:
        sel = api('/proxies/sel').get('now', 'doroga-sb')
    except Exception:
        print("watchdog: core API unreachable (doroga core down?) - skipping cycle")
        _atomic_write(WSTATE, json.dumps(state))
        return
    cur = sel if sel in ORDER else 'doroga-sb'
    ip = probe()
    if ip:
        if cur != 'doroga-sb' and state['ticks'] % 15 == 0:
            api('/proxies/sel', 'PUT', {"name": 'doroga-sb'})
            ip2 = probe()
            if ip2:
                state['tier'] = 'doroga-sb'
                print(f"recovered: returned to doroga-sb (exit {ip2})")
            else:
                api('/proxies/sel', 'PUT', {"name": cur})
                print(f"VPS tier still blocked; stayed on {cur} (exit {ip})")
        else:
            print(f"ok: {cur} exit {ip}")
    else:
        apply_pending()
        ip = probe()
        if ip:
            print(f"recovered after deferred apply (exit {ip})")
            _atomic_write(WSTATE, json.dumps(state))
            return
        idx = ORDER.index(cur) if cur in ORDER else 0
        escalated = False
        for nxt in ORDER[idx + 1:]:
            api('/proxies/sel', 'PUT', {"name": nxt})
            ip2 = probe()
            if ip2:
                state['tier'] = nxt
                notify(f"{cur} dead -> failed over to {nxt}")
                print(f"FAILOVER: {cur} -> {nxt} (exit {ip2})")
                escalated = True
                break
            print(f"{nxt} also dead")
        if not escalated:
            notify("all doroga paths dead — running direct (unprotected)")
            print("ALL TIERS DEAD — direct internet only; service left up for auto-recovery")
    _atomic_write(WSTATE, json.dumps(state))

# ---------------- update ----------------

def sha(b): return hashlib.sha256(b).hexdigest()

def cmd_update():
    os.makedirs(RULES, exist_ok=True)
    changed = False
    try:
        data = _net(RULE_ZIP, timeout=240)  # DNS-proof (mac hang class)
        z = zipfile.ZipFile(io.BytesIO(data))
        for src, dst in ZIP_MAP.items():
            if src not in z.namelist():
                continue
            # RED-TEAM FIND (2026-12-20): a malicious archive can
            # declare a huge entry — z.read() materializes it fully in
            # RAM (a 100KB bomb -> ~1GB). Cap the DECOMPRESSED size
            # per entry (the declared size is in the central directory,
            # checked before any read; 64MB is far above any real srs).
            if z.getinfo(src).file_size > 64 * 1024 * 1024:
                print(f"WARN: {src} declares {z.getinfo(src).file_size} bytes - skipping (zip-bomb guard)")
                continue
            new = z.read(src)
            path = os.path.join(RULES, dst)
            oldb = open(path, 'rb').read() if os.path.exists(path) else b''
            if sha(new) != sha(oldb):
                _tmp = f"{path}.{os.getpid()}.tmp"
                with open(_tmp, 'wb') as f:
                    f.write(new)
                os.replace(_tmp, path)
                changed = True
                print("rule-set updated:", dst)
        if not changed:
            print("rule-sets: up to date")
    except Exception as e:
        print("WARN: rules refresh failed (keeping installed):", e)
    # hagezi block categories (a separate source, daily-converted .srs)
    hagezi_map = {
      'hagezi-pro': 'hagezi-pro.srs',
      'hagezi-gambling': 'hagezi-gambling.srs',
      'hagezi-fake': 'hagezi-fake.srs',
    }
    for name, dst in hagezi_map.items():
        try:
            new = _net(f"https://raw.githubusercontent.com/razaxq/dns-blocklists-sing-box/rule-set/{name}.srs", timeout=90)
            path = os.path.join(RULES, dst)
            oldb = open(path, 'rb').read() if os.path.exists(path) else b''
            if sha(new) != sha(oldb):
                _tmp = f"{path}.{os.getpid()}.tmp"
                with open(_tmp, 'wb') as f:
                    f.write(new)
                os.replace(_tmp, path)
                changed = True
                print("rule-set updated:", dst)
        except Exception as e:
            print(f"WARN: {dst} refresh failed (keeping installed):", e)

    probe_bin = STAGED_BIN if os.path.exists(STAGED_BIN) else BIN
    if not os.path.exists(probe_bin):
        print("core: no local sing-box binary yet — install it first (re-run the installer); rules refreshed above")
        return
    r = sh([probe_bin, 'version'], 15)
    m = re.search(r'sing-box version (\S+)', r.stdout)
    if m: cur = m.group(1)
    if not cur or cur == 'unknown':
        print("core: fork build (version unknown) - upstream auto-update SKIPPED by design")
        print("  (the shipped core is the amnezia-box fork: AWG-capable; upstream sing-box has no AWG)")
        if changed and not working():
            subprocess.run(['systemctl', '--user', 'try-restart', 'doroga.service'])
            print("tunnel dead: doroga restarted for updated rule-sets")
        elif changed:
            if not os.path.exists(PENDING):
                _atomic_write(PENDING, json.dumps({"reason": "update"}))
            print("connection alive: restart DEFERRED (applies on next dead window)")
        return
    tag = None
    try:
        # DNS-proof too (the mac hang class): worker thread + future
        # timeout, but KEEP the final redirect URL (geturl) — _net
        # returns bytes only, so this site gets its own bound.
        import concurrent.futures as _cf2

        def _ltag():
            r = urllib.request.urlopen(urllib.request.Request(
                'https://github.com/SagerNet/sing-box/releases/latest',
                headers=UA), timeout=40)
            return r.geturl().rsplit('/', 1)[-1]

        _ex2 = _cf2.ThreadPoolExecutor(max_workers=1)
        try:
            tag = _ex2.submit(_ltag).result(timeout=45)
        finally:
            _ex2.shutdown(wait=False, cancel_futures=True)
    except Exception as e:
        print("WARN: latest tag lookup failed (keeping current core):", e)
    if not tag:
        return
    tagv = tag.lstrip('v')
    print(f"core: installed {cur} | latest {tagv}")
    if os.path.exists(STAGED_BIN):
        print("staged core already present - skipping upstream staging (it will apply at the next dead window)")
        return False
    if cur == tagv:
        print("core: up to date")
    else:
        tmp = tempfile.mkdtemp()
        tgz = os.path.join(tmp, 'sb.tar.gz')
        url = f"https://github.com/SagerNet/sing-box/releases/download/{tag}/sing-box-{tagv}-linux-amd64.tar.gz"
        try:
            urllib.request.urlretrieve(url, tgz)
        except Exception as e:
            print("WARN: core download failed (keeping current):", e)
            shutil.rmtree(tmp, ignore_errors=True)
            return False
        with tarfile.open(tgz) as t:
            t.extractall(tmp, filter='data')  # reject absolute/traversal member names
        inner = os.path.join(tmp, f"sing-box-{tagv}-linux-amd64", 'sing-box')
        newv = None
        if os.path.exists(inner):
            rr = sh([inner, 'version'], 15)
            m = re.search(r'sing-box version (\S+)', rr.stdout)
            newv = m.group(1) if m else None
        if newv != tagv:
            print("WARN: new binary invalid - keeping current")
        elif working():
            _tmp = f"{STAGED_BIN}.{os.getpid()}.tmp"
            shutil.copy2(inner, _tmp)
            os.replace(_tmp, STAGED_BIN)  # atomic: a concurrent build can never see a half-written core
            _atomic_write(PENDING, json.dumps({"reason": "update"}))
            print("connection alive: core update DEFERRED (staged; applies on next dead window)")
        else:
            r2 = sh([inner, 'check', '-c', CONF], 60)
            if r2.returncode != 0:
                print("WARN: new binary fails check on live config - keeping current:", r2.stderr[:300])
            else:
                shutil.copy2(BIN, BIN + '.bak')
                # atomic rename, never copy2 onto the RUNNING exe (ETXTBSY);
                # the fresh download carries no caps — re-apply via a
                # passwordless sudo or say EXACTLY what to run (a silent
                # caps loss crash-loops the next TUN start)
                _tmpc = f"{BIN}.new.{os.getpid()}"
                shutil.copy2(inner, _tmpc)
                os.chmod(_tmpc, 0o755)
                os.replace(_tmpc, BIN)
                changed = True
                if 'cap_net_admin' not in sh(['getcap', BIN]).stdout:
                    subprocess.run(['sudo', '-n', 'setcap',
                                    'cap_net_admin,cap_net_raw+ep', BIN],
                                   capture_output=True)
                try:
                    subprocess.Popen(['notify-send', '-u', 'normal', 'doroga',
                                       f'sing-box core updated: {cur} -> {tagv}'])
                except Exception:
                    pass
                print(f"core updated: {cur} -> {tagv} (check passed)")
                if 'cap_net_admin' not in sh(['getcap', BIN]).stdout:
                    notify(f"core updated - TUN caps LOST; run: sudo setcap "
                           f"cap_net_admin,cap_net_raw+ep {BIN}")
                    print(f"  WARN: TUN capabilities lost with the swap - "
                          f"run: sudo setcap cap_net_admin,cap_net_raw+ep {BIN}")
        shutil.rmtree(tmp, ignore_errors=True)
    if changed:
        if working():
            if not os.path.exists(PENDING):
                _atomic_write(PENDING, json.dumps({"reason": "update"}))
            print("connection alive: restart DEFERRED (applies on next dead window)")
        else:
            subprocess.run(['systemctl', '--user', 'try-restart', 'doroga.service'])
            print("tunnel dead: doroga restarted for updated components")
    else:
        print("nothing changed; no restart")

# ---------------- install / uninstall ----------------

@_config_mutation
def cmd_install():
    if not os.path.exists(CONF):
        print(f"no config at {CONF} - run: doroga build  (or re-run the installer)")
        sys.exit(1)
    os.makedirs(os.path.dirname(CLI_LINK), exist_ok=True)
    os.makedirs(UNIT_DIR, exist_ok=True)  # mac: never created before (CI-found 2026-12-20)
    if os.path.islink(CLI_LINK) or os.path.exists(CLI_LINK):
        os.remove(CLI_LINK)
    os.symlink(os.path.join(APP, 'doroga.py'), CLI_LINK)
    # linux: install the systemd surface. macOS: launchd owns the
    # lifecycle (the mac installer's plists) — writing dead systemd
    # units into ~/.config/systemd/user is inert litter (polish find
    # 2026-12-20).
    if sys.platform != 'darwin':
        for name, body in units().items():
            open(os.path.join(UNIT_DIR, name), 'w').write(body)
        subprocess.run(['systemctl', '--user', 'daemon-reload'])
        subprocess.run(['systemctl', '--user', 'enable', '--now',
                         'doroga.service', 'doroga-watchdog.timer', 'doroga-build.timer', 'doroga-update.timer'])
    else:
        print("macOS: launchd plists own the lifecycle (units skipped)")
    # INSTALL = THE CUT'S DECISION POINT: arming units + timers is only
    # meaningful when the cut has happened. Set run_enabled HERE (the
    # gate's marker) so the armed state and the marker can never
    # disagree: after install, builds/updates restart the core, and the
    # boot autostart (enable) is consistent with the contract. Before
    # install (pre-cut staging), nothing is enabled AND the marker is
    # absent — the staged host stays inert (found 2026-12-20: install
    # enabled+started the core behind the gate's back).
    open(os.path.join(APP, 'run_enabled'), 'w').close()
    print("installed: lifecycle armed; CLI at", CLI_LINK)
    if sys.platform == 'darwin':
        print("  (macOS: launchd plists own start/stop — see macos/doroga-mac-remove.sh)")

def cmd_uninstall(purge=False):
    engine_units = ('doroga-awg.service', 'doroga-xhttp.service')
    all_units = ('doroga.service', 'doroga-watchdog.timer', 'doroga-build.timer', 'doroga-update.timer') + engine_units
    # lifecycle state must not survive an uninstall: clear the marker
    # BEFORE stopping so an in-flight timer-fired `build` can never
    # pass the run_enabled gate and restart the core mid-teardown
    # (observed live 2026-12-20: a build fired by the hourly timer
    # resurrected doroga after the stop pass).
    for _f in ('run_enabled', 'tun_enabled'):
        _p = os.path.join(APP, _f)
        if os.path.exists(_p):
            os.remove(_p)
    subprocess.run(['systemctl', '--user', 'stop', *all_units])
    # kill the cgroup processes explicitly — `stop` can race an
    # in-flight start (Restart=always) and leave the core running
    # (observed live 2026-12-20: sing-box survived uninstall, ports
    # still bound, and re-adopted after re-stage)
    subprocess.run(['systemctl', '--user', 'kill', '--kill-whom=all', 'doroga.service'])
    subprocess.run(['systemctl', '--user', 'disable', *all_units])
    for name in set(units()) | set(engine_units):
        p = os.path.join(UNIT_DIR, name)
        if os.path.exists(p):
            os.remove(p)
    subprocess.run(['systemctl', '--user', 'daemon-reload'])
    # final sweep: catch a build/watchdog service that was already
    # in flight when the stop pass ran and started the core after it
    subprocess.run(['systemctl', '--user', 'stop', 'doroga.service', 'doroga-build.service',
                     'doroga-watchdog.service', 'doroga-update.service'])
    subprocess.run(['systemctl', '--user', 'reset-failed', 'doroga.service', 'doroga-build.service',
                     'doroga-watchdog.service', 'doroga-update.service'])
    # belt-and-braces: no orphan core may survive unit removal
    subprocess.run(['pkill', '-f', os.path.join(APP, 'bin', 'sing-box run')])
    print("uninstalled: units removed, timers stopped, lifecycle flags cleared")
    if purge:
        if not os.path.exists(APP):
            print("app dir already absent; nothing to back up or purge")
            if os.path.islink(CLI_LINK):
                os.remove(CLI_LINK)
            return
        bak = os.path.expanduser(f'~/doroga-config-backup-{os.getuid()}.tar.gz')
        with __import__('tarfile').open(bak, 'w:gz') as t:
            t.add(APP, arcname='doroga')
        os.chmod(bak, 0o600)  # the archive holds keys/credentials — never world-readable
        # --purge = complete leave-no-traces. Root artifacts too:
        # wrap them into ONE sudo call (one password prompt).
        # The backup is taken BEFORE this so a sudo failure never
        # destroys the config without a recovery copy.
        root_clean = r'''
set -e
systemctl disable --now doroga-reality-direct.service 2>/dev/null || true
systemctl disable --now zapret.service 2>/dev/null || true
systemctl disable --now doroga-alpha-bypass.service 2>/dev/null || true
rm -f /etc/systemd/system/doroga-reality-direct.service \
      /etc/systemd/system/zapret.service \
      /etc/systemd/system/doroga-alpha-bypass.service
rm -f /usr/local/bin/doroga-reality-direct.sh \
      /usr/local/bin/doroga-nfqws \
      /usr/local/bin/doroga-ipset
/usr/sbin/nft delete table ip doroga_reality_direct 2>/dev/null || true
/usr/sbin/nft delete table ip doroga_alpha_bypass 2>/dev/null || true
/usr/sbin/iptables -t mangle -D OUTPUT -p udp --dport 51820 -j NFQUEUE --queue-num 200 2>/dev/null || true
systemctl daemon-reload
'''
        r = subprocess.run(['sudo', 'bash', '-c', root_clean])
        if r.returncode != 0:
            print("WARN: root cleanup failed (sudo error); root units/tables remain.")
            print(f"      rerun: sudo bash -c 'systemctl disable --now doroga-reality-direct zapret; "
                  f"nft delete table ip doroga_reality_direct'  |  config backup at {bak}")
        if os.path.islink(CLI_LINK):
            os.remove(CLI_LINK)
        shutil.rmtree(APP)
        # leave-no-traces: the archive was the mid-purge safety net; the
        # purge completed, so the archive goes too.
        if os.path.exists(bak):
            os.remove(bak)
            print("purged: app dir, CLI, root units/tables removed; backup archive removed (no traces)")
        else:
            print("purged: app dir, CLI, root units/tables removed")
    else:
        # keep the CLI link: 'doroga uninstall --purge' must stay runnable
        # (removing it here made the printed instruction impossible to run,
        # and the user's --purge never executed -> config gone WITHOUT backup).
        # Root marks are also left intact on purpose: they are the REALITY
        # direct protection for a still-live tunnel (Throne) — tearing
        # them down while that tunnel runs breaks its REALITY flows.
        print(f"work files kept in {APP} (run 'doroga uninstall --purge' to remove them; CLI kept)")

# ---------------- dispatch ----------------

@_config_mutation
def cmd_tun(arg):
    """TUN mode with full safeguards. `doroga tun on` / `doroga tun off` / `doroga tun status`."""
    flag = os.path.join(APP, 'tun_enabled')
    caps_cmd = ['sudo', 'setcap', 'cap_net_admin,cap_net_raw+ep', BIN]
    
    if arg == 'status':
        on = os.path.exists(flag)
        caps = sh(['getcap', BIN], 10)
        has_caps = 'cap_net_admin' in (caps.stdout + caps.stderr)
        iface = sh(['ip', '-br', 'addr', 'show', 'doroga0'], 10)
        throne = sh(['ip', '-br', 'addr', 'show', 'throne-tun'], 10)
        print("flag:", "on" if on else "off",
              "| run_enabled:", "yes" if os.path.exists(os.path.join(APP, 'run_enabled')) else "no",
              "| caps:", "present" if has_caps else "MISSING (run: doroga tun on to fix)",
              "| doroga0:", (iface.stdout.strip().split()[1] if iface.stdout.strip() else 'absent'),
              "| throne-tun:", (throne.stdout.strip().split()[1] if throne.stdout.strip() else 'absent'))
        if on:
            r = sh(['ip', 'route', 'get', '1.1.1.1'], 10)
            print("route for 1.1.1.1:", r.stdout.strip()[:100])
            ip = probe(8)
            print("probe through tun:", ip if ip else "FAILED (tunnel may be dead — doroga tun off rolls back)")
        return

    if arg == 'off':
        if os.path.exists(flag):
            os.remove(flag)
        # the run_enabled marker STAYS: tun off keeps the core in
        # socks-only service; only `doroga stop` ends run-enabled
        print("tun disabled flag set; rebuilding")
        cmd_build(force=True)
        # NO explicit start here: the build gate decides. With the
        # marker (normal tun off) the gate starts the socks-only core;
        # without it (stop was called first) the core must stay off on
        # a pre-cut host — an explicit start would violate the cut
        # contract (found in the stop->tun off edge, 2026-12-20).
        time.sleep(3)
        iface = sh(['ip', '-br', 'addr', 'show', 'doroga0'], 10)
        print("doroga0 after rebuild:", iface.stdout.strip() or "gone (clean teardown)")
        print("socks-only mode restored; probe:", probe(8) or "FAILED")
        return

    if arg != 'on':
        print("usage: doroga tun on|off|status"); sys.exit(1)

    # --- safeguard 1: file capabilities (TUN needs cap_net_admin) ---
    r = sh(['getcap', BIN], 10)
    if 'cap_net_admin' not in (r.stdout + r.stderr):
        if not sys.stdin.isatty():
            print("no terminal for the sudo prompt - run in a shell, or manually:")
            print("  " + ' '.join(caps_cmd)); sys.exit(1)
        print("elevated privileges required for TUN - running:")
        print("  " + ' '.join(caps_cmd))
        try:
            r = subprocess.run(caps_cmd)
        except KeyboardInterrupt:
            print("canceled"); sys.exit(1)
        if r.returncode != 0 or 'cap_net_admin' not in (sh(['getcap', BIN], 10).stdout):
            print("setcap failed or caps still missing - manual fallback:")
            print("  " + ' '.join(caps_cmd)); sys.exit(1)
        print("capabilities set ✓")

    # --- safeguard 2: competing TUN (Throne) ---
    throne = sh(['ip', '-br', 'addr', 'show', 'throne-tun'], 10)
    if throne.stdout.strip():
        print("WARNING: Throne's TUN is capturing traffic. Two competing captures will fight over routes:")
        print("  " + throne.stdout.strip())
        if sys.stdin.isatty():
            ok = input("continue anyway? [y/N]: ").strip().lower()
            if ok != 'y':
                print("aborted. disconnect Throne first: thronectl disconnect"); return
        else:
            print("aborted (non-interactive). Disconnect Throne first."); return

    # --- safeguard 3: engines must be reachable targets outside the capture ---
    # (builder sets route_exclude_address for the VPS IP so side-kick engine
    #  traffic can never loop back through the TUN into the core)
    print("loop-guard: VPS %s excluded from TUN capture (route_exclude_address)" % VPS_IP)

    # --- safeguard 4: stale TUN interface ---
    stale = sh(['ip', '-br', 'addr', 'show', 'doroga0'], 10)
    if stale.stdout.strip():
        print("stale doroga0 interface detected; it will be replaced on core restart")

    # --- enable with auto-rollback ---
    # mark run-enabled FIRST: the internal build's auto-start gate needs
    # it, or the tun-up check finds no core and auto-rolls back
    open(os.path.join(APP, 'run_enabled'), 'w').close()
    open(flag, 'w').write('1')
    print("tun enabled flag set; rebuilding (this restarts the tunnel ~3s)")
    cmd_build(force=True)
    # the core takes variable time to bring the tun up under systemd
    # restart latency — poll up to 20s instead of a single 5s sample
    # (the 5s race caused a false rollback on the VM cut rehearsal)
    iface = None
    for _i in range(10):
        time.sleep(2)
        iface = sh(['ip', '-br', 'addr', 'show', 'doroga0'], 10)
        if iface.stdout.strip():
            break
    if not iface or not iface.stdout.strip():
        print("FAIL: doroga0 did not come up — auto-rolling back")
        os.remove(flag); cmd_build(force=True)
        print("rolled back to socks-only. journal: journalctl --user -u doroga -n 20")
        sys.exit(1)
    ip = probe(10)
    if not ip:
        print("FAIL: no traffic through TUN — auto-rolling back")
        os.remove(flag); cmd_build(force=True)
        print("rolled back to socks-only. journal: journalctl --user -u doroga -n 20")
        sys.exit(1)
    # the cut's own action: mark doroga run-enabled so builds and
    # deferred updates auto-start the core from now on
    open(os.path.join(APP, 'run_enabled'), 'w').close()
    r = sh(['ip', 'route', 'get', '1.1.1.1'], 10)
    print("TUN verified ✓")
    print("  doroga0:", iface.stdout.strip())
    print("  route:", r.stdout.strip()[:100])
    print("  exit ip:", ip)
    print("rollback path: doroga tun off")


@_config_mutation
def cmd_stop():
    """Stop the doroga core and both engines. Explicit user action only."""
    units = ['doroga.service', 'doroga-awg.service', 'doroga-xhttp.service']
    # stopping ends the run-enabled state (pre-cut contract restored)
    re_marker = os.path.join(APP, 'run_enabled')
    if os.path.exists(re_marker):
        os.remove(re_marker)
    for u in units:
        sh(['systemctl', '--user', 'stop', u], 15)
    for u in units:
        st = sh(['systemctl', '--user', 'is-active', u], 5)
        print(f"  {u.replace('.service', '')}: {st.stdout.strip() or 'inactive'}")
    print("unprotected: traffic now goes direct (your exit IP = the home IP)")
    print("start back:  doroga start")


@_config_mutation
def cmd_start():
    """Start the doroga core and both engines (AWG, XHTTP). An explicit
    start also marks doroga run-enabled (builds/updates auto-start from
    now on)."""
    open(os.path.join(APP, 'run_enabled'), 'w').close()
    sh(['systemctl', '--user', 'daemon-reload'], 10)
    sh(['systemctl', '--user', 'start', 'doroga.service'], 15)
    for engine, unit in (('awg-engine.json', 'doroga-awg.service'), ('xray-engine.json', 'doroga-xhttp.service')):
        if os.path.exists(os.path.join(APP, engine)):
            sh(['systemctl', '--user', 'start', unit], 15)
    st1 = sh(['systemctl', '--user', 'is-active', 'doroga.service'], 5)
    st2 = sh(['systemctl', '--user', 'is-active', 'doroga-awg.service'], 5)
    st3 = sh(['systemctl', '--user', 'is-active', 'doroga-xhttp.service'], 5)
    print("doroga core:", st1.stdout.strip(), "| awg:", st2.stdout.strip(), "| xhttp:", st3.stdout.strip())
    cmd_status()


@_config_mutation
def cmd_strategy(args):
    """Per-protocol manipulation: doroga strategy <protocol> <param> [values...]
    zapret:   list | set <preset>           (presets: default|fake|disorder|split|ttl)
    reality:  (per-link since v1.8.20 — tune sni/fp via the subscription link)
    awg:      junk <jc> <jmin> <jmax> | padding <int>   (engine restart)
    """
    import re as _re
    if not args:
        print(__doc__ if '__doc__' in globals() else cmd_strategy.__doc__); return

    proto, param = args[0], args[1] if len(args) > 1 else ''
    vals = args[2:]

    # ---------- zapret ----------
    if proto == 'zapret':
        presets = {
          'default': '--dpi-desync=fake,disorder2 --dpi-desync-fooling=badseq --dpi-desync-autottl --dpi-desync-split-pos=1',
          'fake':    '--dpi-desync=fake --dpi-desync-fooling=badseq --dpi-desync-autottl',
          'disorder':'--dpi-desync=disorder2 --dpi-desync-autottl',
          'split':   '--dpi-desync=split2 --dpi-desync-autottl --dpi-desync-split-pos=1',
          'ttl':     '--dpi-desync=fake,disorder2 --dpi-desync-fooling=ttl --dpi-desync-ttl=3',
        }
        if param == 'probe':
            # auto-detect the zapret strategy for THIS network: the
            # prober runs the real AWG engine on a test port, sweeps
            # candidates scoped to udp/51820 ONLY (the REALITY ports
            # are never desynced), and applies the best with --apply.
            # ONE root prompt covers the whole sweep (the prober
            # drives a single systemd-run unit that stops the live
            # zapret and restarts it when done).
            pfile = os.path.join(APP, 'zapret_probe.py')
            if not os.path.exists(pfile):
                print("prober module missing (old release?) — reinstall"); sys.exit(1)
            import importlib.util as _iu
            _spec = _iu.spec_from_file_location('zapret_probe', pfile)
            _zp = _iu.module_from_spec(_spec); _spec.loader.exec_module(_zp)
            _zp.APP = APP; _zp.BIN = BIN
            _zp.ENG_CFG = os.path.join(APP, 'awg-engine.json')
            r = _zp.main()
            sys.exit(r)
        if param == 'list':
            cur = 'not installed'
            svc = '/etc/systemd/system/zapret.service'
            if os.path.exists(svc):
                m = _re.search(r'--dpi-desync=(\S+)', open(svc).read())
                cur = m.group(1) if m else '?'
            print("active desync:", cur)
            for k, v in presets.items(): print(f"  {k:9s} {v}")
            return
        if param == 'set':
            preset = vals[0] if vals else ''
            if preset not in presets:
                print("unknown preset:", preset, "| known:", ' '.join(presets)); sys.exit(1)
            svc = '/etc/systemd/system/zapret.service'
            if not os.path.exists(svc):
                print("zapret is not installed (root-setup.sh --zapret) - nothing to switch"); sys.exit(1)
            txt = open(svc).read()
            txt2 = _re.sub(r'(--dpi-desync=)(\S+)', lambda m: m.group(1) + presets[preset], txt, count=1)
            # rewrite the whole strategy args on the ExecStart line
            exec_line = _re.search(r'^ExecStart=(.*)$', txt2, _re.M)
            if exec_line:
                base = 'ExecStart=/usr/local/bin/doroga-nfqws --qnum=200 '
                newargs = presets[preset] + ' --ipset=/usr/local/bin/doroga-ipset'
                txt2 = _re.sub(r'^ExecStart=.*$', base + newargs, txt2, count=1, flags=_re.M)
            staged = os.path.join(APP, 'zapret.service.new')
            open(staged, 'w').write(txt2)
            # rollback safety + swap in ONE sudo (single prompt):
            # back up the live unit, then install the staged one
            print(f"staged new unit at {staged}; previous unit kept at {svc}.bak")
            r = sh(['sudo', 'bash', '-c',
                    f'cp -p "{svc}" "{svc}.bak" && install -m 644 "{staged}" "{svc}"'], 30)
            if r.returncode != 0:
                print("FAIL: sudo install could not update", svc); sys.exit(1)
            print(f"preset '{preset}' written to {svc}")
            print("applied to the active unit; restart with: sudo systemctl restart zapret")
            return
        print("usage: doroga strategy zapret list|set <preset>"); return

    # ---------- reality (tuning removed in v1.8.20: provider-agnostic) ----------
    # REALITY parameters now travel WITH each imported subscription link
    # (`doroga sub add <vless://...>`); there is no provider-specific
    # params file to tune anymore. Keeping this branch for a clean error:
    if proto == 'reality':
        print("REALITY tuning moved into the subscription links (v1.8.20):")
        print("  import a link: doroga sub add <vless://...>  — its sni/fp/port")
        print("  are used as-is. There is no provider params file anymore.")

    # ---------- awg ----------
    if proto == 'awg':
        conf = os.path.join(APP, 'awg-engine.json')
        if not os.path.exists(conf):
            print("no awg-engine.json — provision the AWG engine config first"); sys.exit(1)
        def setkey(k, v):
            # rollback safety: preserve the pre-tweak engine config once,
            # before the first mutation (strategy awg junk/padding)
            if not os.path.exists(conf + '.bak'):
                shutil.copy2(conf, conf + '.bak')
                os.chmod(conf + '.bak', 0o600)
            eng = json.load(open(conf))
            # the amnezia-box fork schema: awg is an ENDPOINT (type "awg")
            # carrying the junk params; route.final routes traffic to its tag
            eps = eng.get('endpoints', [])
            changed = False
            for ep in eps:
                if ep.get('type') == 'awg':
                    ep[k] = v
                    changed = True
            if not changed:
                print("WARN: no awg endpoint in %s (schema: \"endpoints\": [{\"type\": \"awg\", ...}])" % conf); sys.exit(1)
            # keep route final pointing at the awg endpoint tag
            eng.setdefault('route', {})['final'] = eps[0].get('tag', 'awg')
            _atomic_write(conf, json.dumps(eng, indent=1))
        if param == 'junk':
            if len(vals) < 3: print("usage: doroga strategy awg junk <jc> <jmin> <jmax>"); sys.exit(1)
            for k, v in zip(('jc', 'jmin', 'jmax'), vals):
                setkey(k, int(v))
            print(f"AWG junk: jc={vals[0]} jmin={vals[1]} jmax={vals[2]} | restarting engine")
            sh(['systemctl', '--user', 'restart', 'doroga-awg.service'], 15)
            print("engine:", sh(['systemctl', '--user', 'is-active', 'doroga-awg.service'], 5).stdout.strip())
            return
        if param == 'padding':
            if not vals: print("usage: doroga strategy awg padding <int>"); sys.exit(1)
            setkey('s1', int(vals[0]))
            print("AWG padding ->", vals[0], "| restarting engine")
            sh(['systemctl', '--user', 'restart', 'doroga-awg.service'], 15)
            print("engine:", sh(['systemctl', '--user', 'is-active', 'doroga-awg.service'], 5).stdout.strip())
            return
        print("usage: doroga strategy awg junk <jc> <jmin> <jmax>|padding <int>"); return


    # ---------- port (local listen ports) ----------
    if proto == 'port':
        lp_path = os.path.join(APP, 'local_ports.json')
        ports = _local_ports()
        if not param or param == 'list':
            print("local listen ports (what your apps connect to):")
            for k, v in ports.items(): print(f"  {k:8s} {v}")
            print("change: doroga strategy port <mixed|awg|xhttp> <new_port>")
            return
        tr = param
        if tr not in ('mixed', 'awg', 'xhttp'):
            print("unknown transport:", tr, "| known: mixed awg xhttp"); sys.exit(1)
        if not vals: print("usage: doroga strategy port %s <new_port>" % tr); sys.exit(1)
        try: new = int(vals[0])
        except ValueError: print("port must be a number"); sys.exit(1)
        if not (1024 <= new <= 65535): print("port out of range 1024-65535"); sys.exit(1)
        r = sh(['ss', '-tln'], 10)
        taken = [l.split()[3].rsplit(':', 1)[-1] for l in r.stdout.splitlines() if 'LISTEN' in l]
        if str(new) in taken and str(new) != str(ports.get(tr)):
            print(f"port {new} already in use:"); sys.exit(1)
        ports[tr] = new
        _atomic_write(lp_path, json.dumps(ports, indent=1))
        if tr in ('awg', 'xhttp'):
            eng = {'awg': 'awg-engine.json', 'xhttp': 'xray-engine.json'}[tr]
            ep = os.path.join(APP, eng)
            if os.path.exists(ep):
                c = json.load(open(ep))
                c['inbounds'][0]['listen_port'] = new
                _atomic_write(ep, json.dumps(c, indent=1))
                unit = {'awg': 'doroga-awg.service', 'xhttp': 'doroga-xhttp.service'}[tr]
                if os.path.exists(os.path.join(UNIT_DIR, unit)):
                    sh(['systemctl', '--user', 'restart', unit], 15)
                    st = sh(['systemctl', '--user', 'is-active', unit], 5)
                    print(f"engine {eng} listen_port -> {new} | {unit}: {st.stdout.strip()}")
                else:
                    print(f"engine {eng} listen_port -> {new} | unit {unit} not installed (staged)")
            else:
                print(f"engine {eng} config missing; port {new} saved for later install")
        print(f"{tr} local port -> {new} | rebuilding (never-interrupt guard applies)")
        cmd_build(force=True)
        return

    # ---------- reality (per-link in v1.8.20; no provider params file) ----------
    if proto == 'reality':
        print("REALITY tuning is now per-link: import nodes via")
        print("  doroga sub add <vless://...>  (sni/fp/port travel with the link).")
        print("  There is no provider-wide params file in v1.8.20+.")
        return

    # ---------- mux (removed in v1.8.20: provider-agnostic) ----------
    # Multiplexing is a per-node property carried by the subscription link;
    # there is no provider params file anymore.
    if proto == 'mux':
        print("mux is now a per-node property of imported subscription links;")
        print("  there is no provider-wide mux toggle in v1.8.20+.")
        return

    print("unknown protocol:", proto, "| known: zapret reality awg port mux"); sys.exit(1)


@_config_mutation
def cmd_restart():
    """Restart core + engines (doroga restart). Exits non-zero if the
    core fails to come back (a failed restart must be a failed CLI)."""
    sh(['systemctl', '--user', 'restart', 'doroga.service'], 20)
    for unit, cfgf in (('doroga-awg.service', 'awg-engine.json'),
                        ('doroga-xhttp.service', 'xray-engine.json')):
        if os.path.exists(os.path.join(APP, cfgf)):
            sh(['systemctl', '--user', 'restart', unit], 15)
    time.sleep(2)
    failed = []
    for u in ('doroga', 'doroga-awg', 'doroga-xhttp'):
        st = sh(['systemctl', '--user', 'is-active', u + '.service'], 5).stdout.strip()
        print(f"  {u}: {st}")
        if st != 'active':
            failed.append(u + '.service')
    if failed:
        print("restart FAILED for:", ', '.join(failed))
        sys.exit(1)
    print("probe:", probe(8) or "FAILED")

@_config_mutation
def cmd_zapret(args):
    """zapret lifecycle (strictly manual; root-setup.sh --zapret installs it).
    doroga zapret status|probe|install|on|off  (probe = strategy auto-detect)"""
    act = args[0] if args else 'status'
    root_setup = os.path.join(APP, 'root-setup.sh')
    if act == 'probe':
        cmd_strategy(['zapret', 'probe'] +
                     (['--apply'] if '--apply' in args else []))
        return
    if act == 'status':
        st = sh(['systemctl', 'is-active', 'zapret'], 5).stdout.strip()
        print("zapret:", st or 'inactive')
        if st == 'active':
            r = sh(['systemctl', 'show', 'zapret', '-p', 'ExecStart'], 5)
            print("exec:", r.stdout.strip()[:100])
        return
    if act == 'install':
        if not os.path.exists(root_setup):
            print("no root-setup.sh at", root_setup); sys.exit(1)
        print("running: sudo bash", root_setup, "--zapret")
        r = sh(['sudo', 'bash', root_setup, '--zapret'], 300)
        print(r.stdout.strip()[-300:])
        return
    if act in ('on', 'off'):
        sudo = ['sudo', 'systemctl']
        if act == 'on':
            sh(sudo + ['enable', '--now', 'zapret'], 30)
        else:
            sh(sudo + ['stop', 'zapret'], 30)
            sh(sudo + ['disable', 'zapret'], 30)
        st = sh(['systemctl', 'is-active', 'zapret'], 5).stdout.strip()
        print("zapret:", st or 'inactive')
        return
    print("usage: doroga zapret status|install|on|off"); sys.exit(1)


def cmd_reality_direct(args):
    """REALITY-direct lifecycle (root unit; installed by root-setup.sh).
    Keeps VPS :8443/:8444 REALITY traffic DIRECT (fwmark 0x2024) so tunnel
    capture never hairpins the handshake. Required whenever a TUN owns the
    main table (Throne, doroga-awg). zapret must NOT desync these ports.
    doroga reality-direct status|install|remove"""
    act = args[0] if args else 'status'
    if act == 'status':
        st = sh(['systemctl', 'is-active', 'doroga-reality-direct'], 5).stdout.strip()
        print("reality-direct:", st or 'inactive')
        if st == 'active':
            # nft may not be on the user PATH (usually /usr/sbin) — fall back
            # to the service state alone rather than crashing on the count.
            r = sh(['/usr/sbin/nft', 'list', 'chain', 'ip', 'doroga_reality_direct', 'output'], 5)
            n = r.stdout.count('dport') if r.returncode == 0 else -1
            if n >= 0:
                print("rules:", n)
            else:
                print("rules: (nft needs root — run: sudo nft list chain ip doroga_reality_direct output)")
        return
    root_setup = os.path.join(APP, 'root-setup.sh')
    if act == 'install':
        if not os.path.exists(root_setup):
            print("no root-setup.sh at", root_setup); sys.exit(1)
        print("running: sudo bash", root_setup)
        r = sh(['sudo', 'bash', root_setup], 300)
        print(r.stdout.strip()[-300:])
        return
    if act == 'remove':
        sudo = ['sudo', 'systemctl']
        sh(sudo + ['disable', '--now', 'doroga-reality-direct'], 30)
        print("reality-direct: removed (unit disabled)")
        return
    if act == 'refresh':
        # re-derive targets from the CURRENT built configs (ports may have
        # changed on the remote since the last unit start) without reboot.
        sudo = ['sudo', 'systemctl']
        sh(sudo + ['restart', 'doroga-reality-direct'], 30)
        st = sh(['systemctl', 'is-active', 'doroga-reality-direct'], 5).stdout.strip()
        r = sh(['/usr/sbin/nft', 'list', 'chain', 'ip', 'doroga_reality_direct', 'output'], 5)
        print("reality-direct refreshed:", st, "| rules:", r.stdout.count('dport'))
        return
    print("usage: doroga reality-direct status|install|remove|refresh"); sys.exit(1)


@_config_mutation
def cmd_awg(args):
    """AWG engine lifecycle (on-demand; not part of the default install).
    doroga awg status|install|on|off"""
    act = args[0] if args else 'status'
    unit = 'doroga-awg.service'
    eng_cfg = os.path.join(APP, 'awg-engine.json')
    if act == 'status':
        st = sh(['systemctl', '--user', 'is-active', unit], 5).stdout.strip()
        print("awg engine:", st or 'inactive')
        print("engine config:", "present" if os.path.exists(eng_cfg) else "MISSING (provision awg-engine.json first)")
        return
    if act == 'install':
        if not os.path.exists(eng_cfg):
            print("provision awg-engine.json first (it holds your tunnel keys); nothing installed"); return
        body = "[Unit]\nDescription=doroga AWG engine (fork sing-box, socks 18394)\n\n[Service]\n" \
               f"ExecStart={APP}/bin/sing-box run -c {eng_cfg}\nRestart=always\nRestartSec=3\n\n[Install]\nWantedBy=default.target\n"
        open(os.path.join(UNIT_DIR, unit), 'w').write(body)
        sh(['systemctl', '--user', 'daemon-reload'], 10)
        print("awg engine unit staged (config must exist for start)")
        return
    if act in ('on', 'off'):
        if act == 'on':
            if not os.path.exists(eng_cfg):
                print("no awg-engine.json - provision it first"); sys.exit(1)
            if not os.path.exists(os.path.join(UNIT_DIR, unit)):
                cmd_awg(['install'])
            sh(['systemctl', '--user', 'enable', '--now', unit], 30)
        else:
            sh(['systemctl', '--user', 'stop', unit], 30)
            sh(['systemctl', '--user', 'disable', unit], 30)
        st = sh(['systemctl', '--user', 'is-active', unit], 5).stdout.strip()
        print("awg engine:", st or 'inactive')
        return
    print("usage: doroga awg status|install|on|off"); sys.exit(1)


# ---------------- monitor ----------------

MON_EMA_ALPHA = 0.3     # EMA smoothing per sample
MON_POLL_S = 1.5        # /connections poll cadence (s)
MON_STALE_S = 30        # a stream with no data this long renders STALE
MON_BACKOFF_S = 2       # reconnect backoff after a failed call
MON_LOG_LINES = 200     # ring buffer size (drop-oldest)


def _mon_ema(prev, sample, k=MON_EMA_ALPHA):
    """EMA over measured samples; the first sample seeds the average.
    The smoothing constant is named `k` on purpose: the product scan
    forbids a certain provider name as a bare identifier token."""
    if prev is None:
        return sample
    return prev * (1 - k) + sample * k


def _mon_human(n, suffix=''):
    """Binary units, one decimal from KB up. 1023 -> '1023 B',
    1024 -> '1.0 KB'. Rate callers pass suffix='/s'."""
    n = float(n)
    for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
        if abs(n) < 1024 or unit == 'TB':
            if unit == 'B':
                return f"{int(n)} B{suffix}"
            return f"{n:.1f} {unit}{suffix}"
        n /= 1024.0
    return f"{n:.1f} TB{suffix}"


def _mon_conn_rates(prev_rec, cur, dt):
    """(up_bps, down_bps) from two cumulative counter snapshots over a
    MEASURED dt. A connection seen for the first time contributes 0 —
    its lifetime predates the first sighting and would overstate the
    rate. Counters can reset (core restart) — clamp at zero."""
    if prev_rec is None or dt is None or dt <= 0:
        return 0.0, 0.0
    up = max(0.0, (cur.get('upload', 0) - prev_rec[0]) / dt)
    down = max(0.0, (cur.get('download', 0) - prev_rec[1]) / dt)
    return up, down


def _mon_prune_missing(prev, seen_now, missing):
    """A connection absent for 2 consecutive polls leaves the rate table,
    so one missed poll never flickers a rate to zero."""
    for cid in list(prev):
        if cid not in seen_now:
            missing[cid] = missing.get(cid, 0) + 1
            if missing[cid] >= 2:
                del prev[cid]
                missing.pop(cid, None)
        else:
            missing.pop(cid, None)


def _mon_tier(chains, tier_set):
    """First chain element inside the tier set, else 'other'. MEMBERSHIP
    only: the chain ORDER on nested selector+urltest outbounds is
    unverified, index-0 matching misattributes."""
    for c in chains or []:
        if c in tier_set:
            return c
    return 'other'


def _mon_label(conn):
    """One human token per connection: host, else process basename,
    else ip:port."""
    md = conn.get('metadata') or {}
    if md.get('host'):
        return md['host']
    pp = md.get('processPath') or ''
    if pp:
        return os.path.basename(pp)
    return f"{md.get('destinationIP', '?')}:{md.get('destinationPort', '?')}"


def _mon_stale(last_ts, now=None):
    """True when a source has delivered nothing for MON_STALE_S. A named
    state, never silence."""
    if not last_ts:
        return True
    return (now or time.time()) - last_ts > MON_STALE_S


def _mon_watchdog_line():
    """watchdog.state is the watchdog's own file; absent = no state."""
    try:
        st = json.load(open(WSTATE))
        return f"watchdog: tier {st.get('tier', '?')} ticks {st.get('ticks', 0)}"
    except Exception:
        return "watchdog: no state"


def _mon_frame(state):
    """The pane, as lines. Pure over the state snapshot — unit-testable."""
    L = []
    hdr = ["doroga monitor"]
    sel = state.get('sel') or {}
    hdr.append(f"sel {sel.get('now', '?')}")
    if state.get('core_down'):
        hdr.append("core DOWN (try: doroga start)")
    if state.get('auth') == 'failed':
        hdr.append("api AUTH FAILED — check config secret, restart monitor")
    L.append(" | ".join(hdr))
    up, down = state.get('up_bps'), state.get('down_bps')
    tot = state.get('totals') or {}
    tr = "throughput: "
    tr += f"up {_mon_human(up or 0, '/s')}  down {_mon_human(down or 0, '/s')}"
    if tot:
        tr += (f"  |  session up {_mon_human(tot.get('up', 0))}"
               f" down {_mon_human(tot.get('down', 0))}")
    if _mon_stale(state.get('last', {}).get('traffic')):
        tr += "  (traffic STALE)"
    L.append(tr)
    tiers = state.get('tiers') or {}
    order = {t: i for i, t in enumerate(ORDER)}
    names = sorted(tiers, key=lambda t: (order.get(t, 99), t))
    if state.get('last', {}).get('conns') and _mon_stale(state['last']['conns']):
        L.append("tiers: (connections STALE)")
    for t in names:
        d = tiers[t]
        delay = state.get('delays', {}).get(t)
        dtxt = f"{delay}ms" if delay else "  - "
        if d['conns'] or delay:
            L.append(f"  tier {t:<16} {dtxt:>6}  {d['conns']:>3} conns"
                     f"  down {_mon_human(d['down_bps'], '/s')}"
                     f"  up {_mon_human(d['up_bps'], '/s')}")
    talkers = state.get('talkers') or []
    if talkers:
        L.append("top talkers:")
        for tk in talkers:
            L.append(f"  {tk['rate']:<12} {tk['label']:<28} [{tk['tier']}]")
    logs = state.get('logs') or []
    mark = "log"
    if state.get('log_src'):
        mark += f" ({state['log_src']})"
    if _mon_stale(state.get('last', {}).get('logs')):
        mark += " STALE"
    L.append(mark + ":")
    for ln in logs[-10:]:
        L.append("  " + ln)
    ip = state.get('ip') or {}
    if ip.get('addr'):
        age = int(time.time() - ip['ts']) if ip.get('ts') else '?'
        L.append(f"exit ip {ip['addr']} (age {age}s)")
    else:
        L.append("exit ip: PROBE FAILED (tunnel dead or DPI window)")
    L.append(_mon_watchdog_line())
    return L


def _mon_render(state):
    subprocess.run(['clear'], capture_output=True)  # constant arg, injection-safe
    print("\n".join(_mon_frame(state)))


def _mon_reauth(state, lock, secret, my_gen):
    """Reload the Clash API secret from disk exactly once per pane
    lifetime (a rebuild can rotate it). Concurrent 401s: a thread that
    arrives after another thread's reload adopts the fresh generation
    and retries instead of wrongly stopping. A 401 at the CURRENT
    generation once a reload has happened stops the thread with the
    named fatal state — the secret on disk is not the fix."""
    with lock:
        if state.get('gen', 0) > my_gen[0]:
            my_gen[0] = state['gen']      # another thread reloaded already
            return True
        if my_gen[0] > 0:
            state['auth'] = 'failed'      # 401 at the fresh secret too
            return False
        state['auth_reloaded'] = True
    try:
        secret['token'] = json.load(
            open(CONF))['experimental']['clash_api']['secret']
    except Exception:
        with lock:
            state['auth'] = 'failed'
        return False
    with lock:
        state['gen'] = state.get('gen', 0) + 1
        my_gen[0] = state['gen']
    return True


def _mon_api_json(path, secret, timeout=6):
    """Monitor-scoped api(): raises instead of sys.exit — reader threads
    must survive a down core and render the named state instead."""
    req = urllib.request.Request(
        BASE + path, headers={'Authorization': 'Bearer ' + secret['token']})
    return json.loads(urllib.request.urlopen(req, timeout=timeout).read())


def _mon_traffic_thread(state, lock, secret, run):
    """/traffic is a held JSON-line stream of per-tick byte counts. The
    tick interval varies by build (measured 1-5 Hz) — each line's rate
    divides by the MEASURED gap to the previous line, never an assumed
    interval, then smooths with the EMA."""
    backoff = MON_BACKOFF_S
    gen = [0]
    while run[0]:
        try:
            req = urllib.request.Request(
                BASE + '/traffic',
                headers={'Authorization': 'Bearer ' + secret['token']})
            backoff = MON_BACKOFF_S
            with urllib.request.urlopen(req, timeout=15) as resp:
                prev_t = None
                while run[0]:
                    line = resp.readline()
                    if not line:
                        break
                    now = time.time()
                    try:
                        obj = json.loads(line.decode())
                        up = float(obj.get('up', 0))
                        down = float(obj.get('down', 0))
                    except (ValueError, UnicodeDecodeError):
                        continue
                    with lock:
                        state['last']['traffic'] = now
                        state['core_down'] = False
                        if prev_t is not None and now - prev_t > 0:
                            dt = now - prev_t
                            state['up_bps'] = _mon_ema(state['up_bps'], up / dt)
                            state['down_bps'] = _mon_ema(
                                state['down_bps'], down / dt)
                    prev_t = now
        except urllib.error.HTTPError as e:
            if e.code in (401, 403) and not _mon_reauth(
                    state, lock, secret, gen):
                return
        except Exception:
            with lock:
                state['core_down'] = True
        if run[0]:
            time.sleep(backoff)


def _mon_conns_thread(state, lock, secret, run):
    """Polls /connections; diffs cumulative counters by id, attributes
    each connection to a tier by chain MEMBERSHIP, aggregates per-tier
    rates, keeps the top talkers. Every 8th poll also refreshes the
    selector list and the per-tier urltest delays."""
    prev = {}       # id -> (upload, download)
    missing = {}    # id -> consecutive absences
    prev_t = None
    gen = [0]
    n = 0
    while run[0]:
        try:
            snap = _mon_api_json('/connections', secret)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403) and not _mon_reauth(
                    state, lock, secret, gen):
                return
            time.sleep(MON_BACKOFF_S)
            continue
        except Exception:
            with lock:
                state['core_down'] = True
            time.sleep(MON_BACKOFF_S)
            continue
        now = time.time()
        dt = now - prev_t if prev_t is not None else None
        conns = snap.get('connections') or []
        tier_set = set(ORDER) | set((state.get('sel') or {}).get('all', []))
        agg = {}    # tier -> {'conns','up_bps','down_bps'}
        talkers = []
        seen_now = set()
        for c in conns:
            cid = c.get('id') or ''
            if not cid:
                continue
            seen_now.add(cid)
            prev_rec = prev.get(cid)
            up, down = _mon_conn_rates(prev_rec, c, dt)
            tier = _mon_tier(c.get('chains'), tier_set)
            d = agg.setdefault(tier, {'conns': 0, 'up_bps': 0.0,
                                      'down_bps': 0.0})
            d['conns'] += 1
            d['up_bps'] += up
            d['down_bps'] += down
            talkers.append({'rate': _mon_human(up + down, '/s'),
                            'rate_v': up + down,
                            'label': _mon_label(c), 'tier': tier})
            prev[cid] = (c.get('upload', 0), c.get('download', 0))
        _mon_prune_missing(prev, seen_now, missing)
        talkers.sort(key=lambda t: t['rate_v'], reverse=True)
        with lock:
            state['last']['conns'] = now
            state['core_down'] = False
            state['totals'] = {'up': snap.get('uploadTotal', 0),
                               'down': snap.get('downloadTotal', 0)}
            state['mem'] = snap.get('memory', 0)
            state['tiers'] = agg
            state['talkers'] = talkers[:5]
        n += 1
        if n % 8 == 1:
            _mon_refresh_sel(state, lock, secret)
        prev_t = now
        for _ in range(int(MON_POLL_S * 10)):
            if not run[0]:
                break
            time.sleep(0.1)


def _mon_refresh_sel(state, lock, secret):
    """Selector list plus per-tier last urltest delay (0 = none yet)."""
    try:
        sel = _mon_api_json('/proxies/sel', secret)
        delays = {}
        for t in sel.get('all', []):
            try:
                p = _mon_api_json(
                    '/proxies/' + urllib.parse.quote(t, safe=''), secret)
                h = p.get('history') or []
                delays[t] = h[-1].get('delay', 0) if h else 0
            except Exception:
                continue
        with lock:
            state['sel'] = {'now': sel.get('now'), 'all': sel.get('all', [])}
            state['delays'] = delays
    except Exception:
        pass  # named states elsewhere; the selector row just stays old


def _mon_logs_thread(state, lock, secret, run, use_journal, unit):
    """Log source: the sing-box /logs stream by default (universal —
    journald is Linux-only). --journal switches to journald on Linux."""
    if use_journal:
        if not sys.platform.startswith('linux'):
            with lock:
                state['log_src'] = 'journald UNAVAILABLE (not linux)'
                state['logs'].append("journald is linux-only — using /logs")
        else:
            _mon_journal_tail(state, lock, run, unit)
            return
    backoff = MON_BACKOFF_S
    gen = [0]
    while run[0]:
        try:
            req = urllib.request.Request(
                BASE + '/logs?level=info',
                headers={'Authorization': 'Bearer ' + secret['token']})
            backoff = MON_BACKOFF_S
            with urllib.request.urlopen(req, timeout=15) as resp:
                # a connected-but-quiet stream is healthy, not stale:
                # the connection itself refreshes the freshness clock
                with lock:
                    state['log_src'] = state.get('log_src') or 'sing-box /logs'
                    state['last']['logs'] = time.time()
                while run[0]:
                    line = resp.readline()
                    if not line:
                        break
                    try:
                        obj = json.loads(line.decode())
                        payload = str(obj.get('payload', '')).strip()
                    except (ValueError, UnicodeDecodeError):
                        payload = line.decode(errors='replace').strip()
                    if payload:
                        with lock:
                            state['log_src'] = 'sing-box /logs'
                            state['logs'].append(payload)
                            state['last']['logs'] = time.time()
        except urllib.error.HTTPError as e:
            if e.code in (401, 403) and not _mon_reauth(
                    state, lock, secret, gen):
                return
        except Exception:
            pass
        if run[0]:
            time.sleep(backoff)


def _mon_journal_tail(state, lock, run, unit):
    """journalctl -f as a line subprocess. Dies with the monitor.
    errors='replace': a non-UTF8 journal byte must never kill the tail
    thread silently."""
    try:
        p = subprocess.Popen(['journalctl', '--user', '-u', unit, '-f',
                              '-o', 'cat'], stdout=subprocess.PIPE,
                             text=True, bufsize=1, errors='replace')
    except Exception as e:
        with lock:
            state['log_src'] = 'journald FAILED'
            state['logs'].append(f"journalctl failed: {str(e)[:60]}")
        return
    with lock:
        state['log_src'] = f'journald {unit}'
    while run[0]:
        line = p.stdout.readline()
        if not line:
            break
        with lock:
            state['logs'].append(line.rstrip())
            state['last']['logs'] = time.time()
    p.terminate()


def _mon_ip_thread(state, lock, run):
    """Exit-IP probe on its own clock — the render loop NEVER blocks on
    a network call. Last verdict is kept with its age."""
    while run[0]:
        ip = probe(6)
        with lock:
            if ip:
                state['ip'] = {'addr': ip, 'ts': time.time()}
            elif not state.get('ip'):
                state['ip'] = {'addr': '', 'ts': time.time()}
        for _ in range(30):
            if not run[0]:
                break
            time.sleep(0.5)


def cmd_monitor(args=None):
    """Live pane: throughput, per-tier rates, top talkers, logs."""
    args = list(args or [])
    use_journal = '--journal' in args
    if '--journal' in args:
        args.remove('--journal')
    unit = 'doroga'
    if '--unit' in args:
        i = args.index('--unit')
        args.pop(i)
        unit = args.pop(i) if i < len(args) else 'doroga'
    if not os.path.exists(CONF):
        print("doroga is not built yet — run: doroga build  (or re-run the installer)")
        sys.exit(1)
    try:
        token = load_cfg()['experimental']['clash_api']['secret']
    except SystemExit:
        raise
    except Exception:
        token = ''
    secret = {'token': token}
    lock = threading.Lock()
    state = {'last': {}, 'logs': deque(maxlen=MON_LOG_LINES),
             'sel': {}, 'ip': {}}
    run = [True]
    threads = [
        threading.Thread(target=_mon_traffic_thread,
                         args=(state, lock, secret, run), daemon=True),
        threading.Thread(target=_mon_conns_thread,
                         args=(state, lock, secret, run), daemon=True),
        threading.Thread(target=_mon_logs_thread,
                         args=(state, lock, secret, run, use_journal, unit),
                         daemon=True),
        threading.Thread(target=_mon_ip_thread,
                         args=(state, lock, run), daemon=True),
    ]
    for t in threads:
        t.start()
    try:
        if not sys.stdin.isatty():
            # 2s: measured first /traffic tick lands ~1.0s after start
            # (thread start + connect); a snapshot should reflect the
            # connected sources, not the starting state
            time.sleep(2.0)
            print("\n".join(_mon_frame(state)))
            print("(no tty — one snapshot; use a terminal for the live pane)")
            return
        while True:
            with lock:
                _mon_render(state)
            time.sleep(0.7)
    except KeyboardInterrupt:
        pass
    finally:
        run[0] = False
        for t in threads:
            t.join(timeout=1)


def _ask(prompt):
    """Menu input that survives EOF (headless/pipe) instead of tracebacking."""
    try:
        return input(prompt).strip()
    except EOFError:
        print()
        return 'q'


def cmd_menu():
    """Interactive menu — bare `doroga` lands here (frs-style).

    Two layers: the daily face (switch/test/lifecycle/monitor) and one
    advanced entry holding the ops knobs. Every printed choice is wired;
    numbers run sequentially with no gaps; `q`/`b` step back; empty
    input refreshes the status.
    """
    b, x = '\033[1m', '\033[0m'

    def _ask_enter():
        _ask('\nenter to continue... ')

    def _draw():
        subprocess.run(['clear'], capture_output=True)  # constant arg, injection-safe
        print("\033[1mdoroga — DPI-resistant VPN\033[0m")
        try:
            cmd_status()
        except SystemExit:
            pass  # dead core / unbuilt config — the menu must stay usable
        except Exception as e:
            print("status error:", str(e)[:60])
        print()
        print(f" {b}1{x}) switch tier      {b}3{x}) start / stop")
        print(f" {b}2{x}) test deep        {b}4{x}) live monitor")
        print(f" {b}a{x}) advanced         {b}q{x}) quit")
        print()
        print("\033[2mselect a number · enter = refresh status · q = quit\033[0m")

    def _do_strategy():
        print("\n 1) zapret (presets)     3) awg junk/padding")
        print(" 2) reality per-link     q) back")
        c = _ask('Choice: ').strip()
        if c in ('1', '2', '3'):
            proto = {'1': 'zapret', '2': 'reality', '3': 'awg'}[c]
            argline = _ask(f'doroga strategy {proto} <params>: ').strip()
            if argline:
                cmd_strategy([proto] + argline.split())
        _ask_enter()

    def _do_zapret():
        print("\n 1) probe   2) install   3) on   4) off   q) back")
        c = _ask('Choice: ').strip()
        if c == '1':
            cmd_strategy(['zapret', 'probe'])
        elif c in ('2', '3', '4'):
            cmd_zapret([{'2': 'install', '3': 'on', '4': 'off'}[c]])
        _ask_enter()

    def _do_awg():
        print("\n 1) install   2) on   3) off   q) back")
        c = _ask('Choice: ').strip()
        if c in ('1', '2', '3'):
            cmd_awg([{'1': 'install', '2': 'on', '3': 'off'}[c]])
        _ask_enter()

    def _do_subs():
        print("\n 1) import 4Diana subscription  3) list")
        print(" 2) paste your link (tier name prompted, empty = auto)  4) remove")
        c = _ask('Choice: ').strip()
        if c == '1':
            cmd_sub(['diana'])
        elif c == '2':
            url = _ask('paste subscription link / file path / vless link: ').strip()
            name = _ask('tier name (auto-<name>, empty = auto): ').strip()
            if url: cmd_sub(['add', url, name])
        elif c == '3':
            cmd_sub(['list'])
        elif c == '4':
            name = _ask('tier name to remove: ').strip()
            if name: cmd_sub(['remove', name])
        _ask_enter()

    def _do_uninstall():
        print("This will stop and remove doroga services, configs and binaries.")
        print("Add --purge to also delete all private data (keys, subscriptions, cache).")
        confirm = _ask('type "uninstall" to confirm: ').strip()
        if confirm == 'uninstall':
            purge = _ask('purge private data too? [y/N]: ').strip().lower() == 'y'
            cmd_uninstall(purge=purge)
        else:
            print("aborted")
        _ask_enter()

    def _do_daily(ch):
        if ch == '1':
            try:
                sel = api_proxy('sel')
                tiers = sel.get('all', [])
                now = sel.get('now')
                print("\ncurrent:", now)
                for i, tname in enumerate(tiers, 1):
                    mark = ' <-' if tname == now else ''
                    print(f" {i}) {tname}{mark}")
                pick = _ask('tier number (empty=cancel): ').strip()
                if pick.isdigit() and 1 <= int(pick) <= len(tiers):
                    cmd_switch(tiers[int(pick) - 1])
            except Exception as e:
                print("switch error:", str(e)[:70])
            _ask_enter()
        elif ch == '2':
            cmd_test('deep')
            _ask_enter()
        elif ch == '3':
            print("\n 1) start all     2) stop all (UNPROTECTED!)     3) restart all     q) back")
            c = _ask('Choice: ').strip()
            if c == '1': cmd_start()
            elif c == '2': cmd_stop()
            elif c == '3': cmd_restart()
        elif ch == '4':
            cmd_monitor()  # Ctrl-C returns to this menu

    def _do_advanced(ch):
        if ch == '1':
            arg = _ask('tun on|off: ').strip()
            if arg in ('on', 'off'): cmd_tun(arg)
            _ask_enter()
        elif ch == '2':
            _do_strategy()
        elif ch == '3':
            cmd_update()
            _ask_enter()
        elif ch == '4':
            cmd_build(force=True)
            _ask_enter()
        elif ch == '5':
            _do_subs()
        elif ch == '6':
            _do_zapret()
        elif ch == '7':
            _do_awg()
        elif ch == '8':
            cmd_log(40)
            _ask_enter()
        elif ch == '9':
            subprocess.run(['journalctl', '--user', '-u', 'doroga-awg', '-u', 'doroga-xhttp',
                             '--no-pager', '-n', '40'])
            _ask_enter()
        elif ch == '10':
            _do_uninstall()

    while True:
        _draw()
        try:
            ch = _ask('Choice: ').strip()
        except EOFError:
            print("\n(no tty — use: doroga <command>)")
            return
        if ch in ('q', 'Q'):
            return
        if ch == '':
            continue  # documented default: refresh status
        if ch in ('1', '2', '3', '4'):
            _do_daily(ch)
        elif ch in ('a', 'A'):
            while True:
                print()
                print(f" {b}1{x}) tun on/off          {b}6{x}) zapret (probe/install/on/off)")
                print(f" {b}2{x}) strategy knobs      {b}7{x}) awg (install/on/off)")
                print(f" {b}3{x}) update rules/subs   {b}8{x}) logs (core)")
                print(f" {b}4{x}) rebuild config      {b}9{x}) logs (engines)")
                print(f" {b}5{x}) subscriptions      {b}10{x}) uninstall")
                print(f" {b}b{x}) back")
                print()
                c = _ask('Advanced choice: ').strip()
                if c in ('b', 'B', 'q', 'Q', ''):
                    break
                if c in ('1', '2', '3', '4', '5', '6', '7', '8', '9', '10'):
                    _do_advanced(c)
                else:
                    print(" 1-10 or b only")
                    _ask_enter()
        else:
            print(" 1-4, a or q only")
            _ask_enter()

def api_proxy(tag):
    """GET a proxy object from the clash API (menu helper)."""
    return api('/proxies/' + urllib.parse.quote(tag))


def main():
    if len(sys.argv) == 1:
        cmd_menu()
        return
    cmd = sys.argv[1]
    arg = sys.argv[2] if len(sys.argv) > 2 else None
    m = {'run': cmd_run, 'status': cmd_status, 'switch': cmd_switch, 'test': cmd_test,
         'log': cmd_log, 'watchdog': cmd_watchdog, 'build': cmd_build, 'update': cmd_update,
         'install': cmd_install, 'tun': cmd_tun, 'monitor': cmd_monitor,
         'stop': cmd_stop, 'start': cmd_start, 'restart': cmd_restart,
         'strategy': cmd_strategy, 'sub': cmd_sub,
         'zapret': cmd_zapret, 'awg': cmd_awg, 'reality-direct': cmd_reality_direct, 'revert': cmd_revert}
    if cmd == 'uninstall':
        cmd_uninstall(purge='--purge' in sys.argv)
    elif cmd == 'check':
        if not os.path.exists(BIN):
            print("no core binary at", BIN, "- build/install first (re-run the installer)")
            sys.exit(1)
        if not os.path.exists(CONF):
            print("no config at", CONF, "- run: doroga build"); sys.exit(1)
        r = sh([BIN, 'check', '-c', CONF], 30)
        print("check rc:", r.returncode, r.stderr[:300]); sys.exit(r.returncode)
    elif cmd in m:
        if cmd in ('switch', 'tun'):
            m[cmd](arg or '')
        elif cmd == 'strategy':
            m[cmd](sys.argv[2:])
        elif cmd == 'sub':
            cmd_sub(sys.argv[2:])
        elif cmd == 'build':
            cmd_build(force=(arg == 'force'))
        elif cmd == 'test':
            cmd_test(arg or '')
        elif cmd == 'monitor':
            m[cmd](sys.argv[2:])
        elif cmd in ('zapret', 'awg', 'reality-direct'):
            m[cmd](sys.argv[2:])
        else:
            m[cmd]()
    else:
        print(__doc__); sys.exit(1)

# platform shim: on Windows, translate the Linux lifecycle surface to
# scheduled tasks and no-op the root-only tools (nft/setcap); on macOS,
# translate to launchd (system daemons for the TUN cores, gui agents for
# the engines/timers). The tunnel-side code (cores, configs, imports,
# routing logic) is identical.
try:
    if sys.platform == 'darwin':
        from macos import path_shims as _ps
    else:
        from windows import path_shims as _ps
    _ps.install(sys.modules[__name__])
except ImportError:
    pass  # linux: no shim needed

if __name__ == '__main__':
    main()
