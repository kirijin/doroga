#!/usr/bin/env python3
"""doroga — headless VPN: single-entry lifecycle CLI.

All work files live in the app dir (~/.doroga). Units in
~/.config/systemd/user/ are managed by install/uninstall (systemd's
requirement — the only files outside the app dir).

Subcommands:
  run                     exec the sing-box core (used by doroga.service)
  status                  selector state, tier health, exit IP
  switch NAME             aeza|blanc|4diana|us|de|se
  test                    probe current tier exit
  log [N]                 journal tail
  check                   validate the config with the bundled core
  watchdog                one watchdog tick (used by doroga-watchdog.timer)
  build                   regenerate config from subs (used by doroga-build.timer)
  update                  refresh rule-sets + auto-update the core (6h timer)
  tun on|off              enable/disable the TUN inbound (needs the file caps)
  install                 wire units + timers from an existing app dir
  uninstall [--purge]     stop, disable, remove units; --purge also removes
                          the app dir (backed up first)
"""
import base64, hashlib, io, json, os, re, shutil, subprocess, sys, tarfile, tempfile, time, zipfile
import urllib.error
import urllib.parse
import urllib.request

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
SOCKS = 'socks5h://127.0.0.1:20808'
ORDER = ['auto-aeza', 'auto-blanc', 'auto-diana']
TIERS_EXTRA = {'us': 'auto-us', 'de': 'auto-de', 'se': 'auto-se'}
DIANA_URL = "https://raw.githubusercontent.com/EEvanescence/4Diana/main/Singbox.json"


def _local_ports():
    lp = os.path.join(APP, 'local_ports.json')
    ports = {"mixed": 20808, "awg": 18394, "stls": 18395}
    if os.path.exists(lp):
        ports.update(json.load(open(lp)))
    return ports

def _hosts():
    """Private deployment config: VPS IP, blanc URL. Never in git."""
    hp = os.path.join(APP, 'hosts.json')
    if os.path.exists(hp):
        return json.load(open(hp))
    print("FATAL: no ~/.doroga/hosts.json - private deployment config is missing.")
    print("Create it:  echo '{\"vps\": \"YOUR_VPS_IP\"}' > ~/.doroga/hosts.json")
    print("(blanc: echo '<blanc sub url>' > ~/.doroga/blanc_sub_url  if you have one)")
    sys.exit(1)


VPS_IP = _hosts().get("vps", "")
def _blanc_url():
    bp = os.path.join(APP, 'blanc_sub_url')
    return open(bp).read().strip() if os.path.exists(bp) else None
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
    return json.load(open(CONF))

def api(path, method='GET', body=None):
    tok = load_cfg()['experimental']['clash_api']['secret']
    r = urllib.request.Request(BASE + path, method=method,
        data=json.dumps(body).encode() if body else None,
        headers={'Authorization': 'Bearer ' + tok, 'Content-Type': 'application/json'})
    try:
        raw = urllib.request.urlopen(r, timeout=6).read().decode()
        return json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as e:
        if e.code in (404, 204):
            return {}
        raise

def probe(timeout=8):
    r = subprocess.run(['curl', '-s', '--socks5-hostname', '127.0.0.1:20808',
                        '--max-time', str(timeout), 'https://ifconfig.me'],
                       capture_output=True, text=True, timeout=timeout + 3)
    return r.stdout.strip()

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
        # atomic rename: safe even if the old binary is still being executed
        os.replace(STAGED_BIN, BIN)
        os.chmod(BIN, 0o755)
    subprocess.run(['systemctl', '--user', 'restart', 'doroga.service'])
    time.sleep(2)
    act = subprocess.run(['systemctl', '--user', 'is-active', 'doroga'],
                          capture_output=True, text=True).stdout.strip()
    if act != 'active':
        if os.path.exists(BIN + '.bak'):
            shutil.copy2(BIN + '.bak', BIN)
            subprocess.run(['systemctl', '--user', 'restart', 'doroga.service'])
            notify(f"update failed - rolled back ({reason}); run: sudo setcap cap_net_admin,cap_net_raw+ep {BIN}")
            print("apply FAILED - rolled back to the previous core")
    else:
        os.remove(PENDING)
        print(f"deferred change applied ({reason}); doroga restarted")

def sh(args, timeout=60):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)

def notify(msg):
    subprocess.Popen(['notify-send', '-u', 'critical', 'doroga', msg],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def units():
    return {
      'doroga.service': f"""[Unit]
Description=doroga — headless VPN (aeza > blanc > 4diana)
After=network.target

[Service]
ExecStart={CLI_LINK} run
Restart=always
RestartSec=3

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
        elif typ == 'shadowtls':
            m[tg] = f"{o.get('server_port', '?')}/tcp"
    if cfg.get('endpoints'):
        for e in cfg['endpoints']:
            if e.get('type') == 'awg': m[e.get('tag')] = f"{e.get('peers',[{}])[0].get('port','?')}/udp"
    return m

def cmd_status():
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

def cmd_switch(arg):
    tier = arg if arg.startswith('auto-') else {k: v for k, v in
        {'aeza': 'auto-aeza', 'blanc': 'auto-blanc', '4diana': 'auto-diana',
         'us': 'auto-us', 'de': 'auto-de', 'se': 'auto-se', 'awg': 'aeza-awg',
         'aeza-awg': 'aeza-awg', 'shadowtls': 'shadowtls-aeza',
         'shadowtls-aeza': 'shadowtls-aeza'}.items()}.get(arg)
    if not tier:
        print("unknown tier:", arg); sys.exit(1)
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
    import urllib.request, urllib.parse, time as _t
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
    engine_ports = {'aeza-awg': 18394, 'shadowtls-aeza': 18395}
    rows = []
    print(f"{'tier':18s} {'204':>4s} {'ms':>6s}  outbound-seen")
    for tier in tiers:
        try:
            api('/proxies/' + urllib.parse.quote('sel'), 'PUT', {'name': tier})
            _t.sleep(1.5)
            r = subprocess.run(['curl', '-s', '--socks5-hostname', '127.0.0.1:20808', '--max-time', '10',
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
    api('/proxies/' + urllib.parse.quote('sel'), 'PUT', {'name': original})
    print(f"restored selector -> {original}")
    alive = sum(1 for r in rows if ' 200 ' in r or ' 204 ' in r)
    print(f"verdict: {alive}/{len(rows)} tiers passed real-traffic test")

def cmd_log(n=30):
    subprocess.run(['journalctl', '--user', '-u', 'doroga', '--no-pager', '-n', str(n)])

# ---------------- build ----------------

def fetch(url, cache, timeout=60):
    try:
        data = urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout).read()
        os.makedirs(os.path.dirname(cache), exist_ok=True)
        open(cache, 'wb').write(data)
        return data
    except Exception as e:
        print(f"WARN: fetch failed ({e}); using cache {cache}")
        return open(cache, 'rb').read()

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
    from urllib.parse import urlparse, parse_qs, unquote
    try:
        u = urlparse(uri)
        t = u.scheme
        raw_name = unquote(u.fragment or 'x')
        name = prefix + '-' + re.sub(r'[^\w-]', '', raw_name)[:22]
        port = u.port or 443
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if t == 'vless':
            o = {"type": "vless", "tag": name, "server": u.hostname, "server_port": port,
                  "uuid": unquote(u.username or '')}
            if q.get('flow'): o["flow"] = q['flow']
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
                import base64 as b64
                try: userinfo = b64.b64decode(userinfo + '===').decode('utf-8', 'ignore')
                except Exception: pass
            method, _, pwd = userinfo.partition(':')
            return {"type": "shadowsocks", "tag": name, "server": u.hostname,
                     "server_port": port, "method": method, "password": pwd}
        if t == 'vmess':
            import base64 as b64
            payload = uri.split('://', 1)[1].split('#')[0]
            v = json.loads(b64.b64decode(payload + '===').decode('utf-8', 'ignore'))
            o = {"type": "vmess", "tag": name, "server": v.get('add'), "server_port": int(v.get('port', 443)),
                  "uuid": v.get('id'), "security": v.get('scy', 'auto')}
            if str(v.get('tls', '')) in ('tls', True, 'true'):
                o["tls"] = {"enabled": True, "server_name": v.get('sni') or v.get('host', '')}
            return o
    except Exception:
        return None
    return None

def detect_and_convert(body, prefix):
    """Sniff subscription format -> list of sing-box outbounds + format name."""
    import base64 as b64
    s = body.decode('utf-8', 'ignore').strip()
    if not s:
        return [], 'empty'
    if s[0] in '{[':
        j = json.loads(s)
        outbs = j.get('outbounds') if isinstance(j, dict) else j
        keep = {'vless', 'vmess', 'trojan', 'shadowsocks'}
        res = [dict(o, tag=prefix + '-' + o.get('tag', 'x')[:22])
                for o in (outbs or []) if isinstance(o, dict) and o.get('type') in keep and o.get('server')]
        return res, 'singbox'
    if s.startswith('proxies:') or '\nproxies:' in s:
        import yaml
        y = yaml.safe_load(s) or {}
        res = [c for c in (clash_to_singbox(p, prefix) for p in y.get('proxies', [])) if c]
        return res, 'clash'
    schemes = ('vmess://', 'vless://', 'trojan://', 'ss://')
    if s.startswith(schemes) or any(('\n' + sc) in s for sc in schemes):
        res = [u for u in (uri_to_singbox(l.strip(), prefix)
                            for l in s.splitlines() if l.strip().startswith(schemes)) if u]
        return res, 'uri'
    try:
        dec = b64.b64decode(s + '===').decode('utf-8', 'ignore')
        if '://' in dec:
            res, fmt = detect_and_convert(dec.encode(), prefix)
            return res, fmt + '+b64'
    except Exception:
        pass
    return [], 'unknown'

def cmd_sub(args):
    """doroga sub add <url> [name] | list | remove <name>"""
    reg_path = os.path.join(APP, 'custom_subs.json')
    reg = json.load(open(reg_path)) if os.path.exists(reg_path) else []
    if not args or args[0] not in ('add', 'list', 'remove'):
        print(cmd_sub.__doc__); return
    if args[0] == 'list':
        if not reg: print("no custom subscriptions"); return
        for s in reg: print(f"  {s['name']:14s} {s['url']}")
        return
    if args[0] == 'add':
        url = args[1] if len(args) > 1 else input('subscription URL: ').strip()
        name = (args[2] if len(args) > 2 else input('tier name [auto-used as auto-<name>]: ').strip()) or ''
        name = re.sub(r'[^\w-]', '', name.lower()) or 'sub' + str(len(reg) + 1)
        # probe + detect before saving
        try:
            body = fetch(url, os.path.join(APP, 'cache_probe.tmp'), 30)
            outbs, fmt = detect_and_convert(body, name)
        except Exception as e:
            print("FAIL: cannot fetch/parse:", str(e)[:80]); sys.exit(1)
        if not outbs:
            print(f"FAIL: format '{fmt}' not recognized or zero usable outbounds"); sys.exit(1)
        print(f"detected: {fmt} | {len(outbs)} outbounds -> tier auto-{name}")
        reg = [s for s in reg if s['name'] != name]
        reg.append({"name": name, "url": url, "format": fmt, "count": len(outbs)})
        json.dump(reg, open(reg_path, 'w'), indent=1)
        os.chmod(reg_path, 0o600)
        print("saved. rebuilding (never-interrupt guard applies)...")
        cmd_build(force=True)
        return
    if args[0] == 'remove':
        name = args[1] if len(args) > 1 else ''
        before = len(reg)
        reg = [s for s in reg if s['name'] != name]
        if len(reg) == before: print("not found:", name); return
        json.dump(reg, open(reg_path, 'w'), indent=1); os.chmod(reg_path, 0o600)
        print("removed", name, "| rebuilding...")
        cmd_build(force=True)
        return


def cmd_build(force=False):
    _lp = _local_ports()
    """force=True applies immediately even with a working connection (explicit user action)."""
    # ---------- aeza: prefer the sub URL, fall back to static identity ----------
    aeza = None
    sub_url_path = os.path.join(APP, 'aeza_sub_url')
    if os.path.exists(sub_url_path):
        try:
            aurl = open(sub_url_path).read().strip()
            d = json.loads(urllib.request.urlopen(
                urllib.request.Request(aurl, headers=UA), timeout=25).read().decode())
            cands = [o for o in d.get('outbounds', []) if o.get('type') == 'vless']
            if cands:
                aeza = cands[0]
                aeza['tag'] = 'aeza-reality'
                print("aeza tier: fetched from subscription URL")
        except Exception as e:
            print("WARN: aeza sub fetch failed, using static identity:", e)
    if aeza is None:
        srv = json.load(open(os.path.join(APP, 'aeza_params.json')))
        uuid = json.load(open(os.path.join(APP, 'aeza_identity.json')))['uuid']
        _sp = json.load(open(os.path.join(APP, 'aeza_params.json')))
        aeza = {"type": "vless", "tag": "aeza-reality", "server": "VPS_IP",
                "server_port": _sp.get('port', 8443), "uuid": uuid, "flow": "xtls-rprx-vision",
                "tls": {"enabled": True, "server_name": _sp.get('sni', 'www.nvidia.com'),
                         "utls": {"enabled": True, "fingerprint": _sp.get('fingerprint', 'firefox')},
                         "reality": {"enabled": True, "public_key": srv['pub'],
                                      "short_id": srv['sids'][0]}}}
        if _sp.get('mux'):
            aeza["multiplex"] = {"enabled": True, "protocol": "h2mux", "max_connections": 4,
                                  "padding": True}
    # ---------- shadowtls tier (aeza VPS: cover-site handshake, v3, via the side-kick engine) ----------
    st_out = None
    st_engine_cfg = os.path.join(APP, 'stls-engine.json')
    if os.path.exists(st_engine_cfg):
        st_out = {"type": "socks", "tag": "shadowtls-aeza", "server": "127.0.0.1", "server_port": _lp["stls"],
                   "version": "4", "domain_resolver": "remote-doh"}
        print("shadowtls tier: via the side-kick engine (socks 18395)")
    else:
        st_pass_path = os.path.join(APP, 'shadowtls_pass')
        if os.path.exists(st_pass_path):
            st_pass = open(st_pass_path).read().strip()
            if len(st_pass) >= 24:
                st_out = {"type": "shadowtls", "tag": "shadowtls-aeza", "server": "VPS_IP",
                           "server_port": 9443, "version": 3, "password": st_pass,
                           "tls": {"enabled": True, "utls": {"enabled": True, "fingerprint": "chrome"}}}
                print("shadowtls tier: configured (aeza:9443 v3, in-process)")
    blanc_url = _blanc_url()
    if not blanc_url:
        print("blanc: no blanc_sub_url - skipping tier")
        blanc_nodes, blanc_ok = [], False
        raw = ''
    else:
        raw = fetch(blanc_url, os.path.join(APP, 'cache_blanc.b64')).decode('ascii', 'ignore').strip()
    raw += '=' * (-len(raw) % 4)
    try:
        blanc_text = base64.b64decode(raw).decode('utf-8', 'ignore')
    except Exception:
        blanc_text = open(os.path.join(APP, 'cache_blanc.txt')).read()
    blanc_nodes, bseen = [], set()
    for line in blanc_text.splitlines():
        if not line.strip().startswith('vless://'):
            continue
        p = urllib.parse.urlparse(line.strip())
        q = {k: v[0] for k, v in urllib.parse.parse_qs(p.query).items()}
        name = urllib.parse.unquote(p.fragment) or p.hostname
        if is_ru(name):
            continue
        if p.hostname in bseen:
            continue
        bseen.add(p.hostname)
        _sp = json.load(open(os.path.join(APP, 'aeza_params.json')))
        tls = {"enabled": q.get('security') in ('tls', 'reality'),
                "server_name": _sp.get('sni') or q.get('sni', p.hostname)}
        if _sp.get('fingerprint'):
            tls["utls"] = {"enabled": True, "fingerprint": _sp['fingerprint']}
        if q.get('fp'):
            tls["utls"] = {"enabled": True, "fingerprint": q['fp']}
        if q.get('security') == 'reality':
            tls["reality"] = {"enabled": True, "public_key": q.get('pbk', ''), "short_id": q.get('sid', '')}
        blanc_nodes.append({"type": "vless", "tag": f"B: {name[:36]}", "server": p.hostname,
            "server_port": p.port or 443, "uuid": p.username, "flow": q.get('flow', ''), "tls": tls})
    diana_raw = fetch(DIANA_URL, os.path.join(APP, 'cache_diana.json')).decode()
    sub = json.loads(diana_raw)
    diana_cands = [o for o in sub.get('outbounds', [])
                   if o.get('type') == 'vless' and (o.get('tls') or {}).get('enabled') and not is_ru(o.get('tag', ''))]
    diana_cands.sort(key=lambda o: 0 if (o.get('tls') or {}).get('reality', {}).get('enabled') else 1)
    diana_nodes, dseen = [], set()
    for o in diana_cands:
        if o['server'] in dseen:
            continue
        dseen.add(o['server'])
        o['tag'] = '4D: ' + o.get('tag', '')[:40]
        diana_nodes.append(o)
    awg_engine = os.path.join(APP, 'awg-engine.json')
    awg_socks_member = {"type": "socks", "tag": "aeza-awg", "server": "127.0.0.1",
                         "server_port": _lp["awg"], "version": "4",
                         "domain_resolver": "remote-doh"} if os.path.exists(awg_engine) else None
    custom_subs_nodes, custom_tiers = [], []
    for cs in json.load(open(os.path.join(APP, 'custom_subs.json'))) if os.path.exists(os.path.join(APP, 'custom_subs.json')) else []:
        try:
            body = fetch(cs['url'], os.path.join(APP, f"cache_custom_{cs['name']}.b64"), 45)
            outbs, fmt = detect_and_convert(body, cs['name'])
        except Exception as e:
            print(f"WARN: custom sub '{cs['name']}' fetch failed ({str(e)[:50]}); keeping cache"); continue
        tags = [o['tag'] for o in outbs]
        custom_subs_nodes.extend(outbs)
        custom_tiers.append({"type": "urltest", "tag": f"auto-{cs['name']}", "outbounds": tags,
                              "url": "https://www.cloudflare.com/cdn-cgi/trace", "interval": "2m0s",
                              "tolerance": 50, "interrupt_exist_connections": False})
        print(f"custom sub '{cs['name']}': {len(tags)} outbounds ({fmt})")

    tiers = [
      {"type": "urltest", "tag": "auto-aeza",
       "outbounds": ["aeza-reality"] + (["aeza-awg"] if awg_socks_member else []),
       "url": "https://www.cloudflare.com/cdn-cgi/trace", "interval": "2m0s",
       "tolerance": 50, "interrupt_exist_connections": False},
      {"type": "urltest", "tag": "auto-blanc", "outbounds": [o['tag'] for o in blanc_nodes][:30],
       "url": "https://www.cloudflare.com/cdn-cgi/trace", "interval": "2m0s",
       "tolerance": 50, "interrupt_exist_connections": False},
      {"type": "urltest", "tag": "auto-diana", "outbounds": [o['tag'] for o in diana_nodes][:30],
       "url": "https://www.cloudflare.com/cdn-cgi/trace", "interval": "2m0s",
       "tolerance": 50, "interrupt_exist_connections": False},
    ]
    all_nodes = blanc_nodes + diana_nodes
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
    sel = {"type": "selector", "tag": "sel",
           "outbounds": ["auto-aeza"] + (["aeza-awg"] if awg_socks_member else []) +
                        ["auto-blanc", "auto-diana"] + [g['tag'] for g in country_groups] +
                        [ct["tag"] for ct in custom_tiers] +
                        (["shadowtls-aeza"] if st_out else []),
           "default": "auto-aeza", "interrupt_exist_connections": False}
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
                data = urllib.request.urlopen(urllib.request.Request(REMOTE_RULE_SETS[fname], headers=UA), timeout=90).read()
                open(fp, 'wb').write(data)
                print("rule-set fetched:", fname)
            except Exception as e:
                print(f"WARN: {fname} fetch failed, skipping:", e)
                continue
        if not os.path.exists(fp):
            continue
        rule_set_defs.append({"type": "local", "tag": tag, "path": fp})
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
        inbounds.insert(0, {"type": "tun", "tag": "tun-in", "interface_name": "doroga0",
                             "inet4_address": ["[IP]/30"], "inet6_address": ["fdfe:dcba:9876::1/126"],
                             "auto_route": True, "strict_route": False, "stack": "mixed",
                             "route_exclude_address": ["VPS_IP/32"]})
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
      "endpoints": [],
      "outbounds": [aeza] + ([awg_socks_member] if awg_socks_member else []) + ([st_out] if st_out else []) + blanc_nodes + diana_nodes + tiers + custom_tiers + custom_subs_nodes + country_groups + [sel,
        {"type": "direct", "tag": "direct"}, {"type": "block", "tag": "blocked"}],
      "route": {"default_domain_resolver": "remote-doh",
        "rule_set": rule_set_defs,
        "rules": [{"action": "sniff"}, {"ip_is_private": True, "outbound": "direct"},
          {"domain_suffix": ["opencode.ai"], "outbound": "direct"}
          ] + rs_route_rules + media_route_rules + [
          {"domain_suffix": [".ru", ".su", ".xn--p1ai"], "outbound": "direct"}],
        "final": route_final},
    }
    for o in cfg['outbounds']:
        if o.get('tag') == 'aeza-reality' and os.path.exists(os.path.join(APP, 'bind_interface')):
            o['bind_interface'] = open(os.path.join(APP, 'bind_interface')).read().strip()
    tmp_conf = CONF + '.tmp'
    json.dump(cfg, open(tmp_conf, 'w'), indent=1)
    os.chmod(tmp_conf, 0o600)
    os.replace(tmp_conf, CONF)
    check_bin = STAGED_BIN if os.path.exists(STAGED_BIN) else BIN
    r = sh([check_bin, 'check', '-c', CONF], 30)
    print("check rc:", r.returncode, f"(via {'staged fork' if check_bin == STAGED_BIN else 'current'} core)")
    if r.returncode != 0:
        print(r.stderr[:400]); sys.exit(1)
    h = hashlib.sha256(open(CONF, 'rb').read()).hexdigest()
    prev = open(LAST_HASH).read().strip() if os.path.exists(LAST_HASH) else ''
    if h == prev:
        print("config unchanged; no restart")
    elif working() and not force:
        if not os.path.exists(PENDING):
            json.dump({"reason": "build"}, open(PENDING, 'w'))
        print("connection alive: config change DEFERRED (applies on next dead window)")
    else:
        if os.path.exists(STAGED_BIN):
            shutil.copy2(BIN, BIN + '.bak')
            os.replace(STAGED_BIN, BIN)
            os.chmod(BIN, 0o755)
        open(LAST_HASH, 'w').write(h)
        if os.path.exists(PENDING):
            os.remove(PENDING)
        subprocess.run(['systemctl', '--user', 'try-restart', 'doroga.service'])
        print("tunnel dead: config applied immediately")

# ---------------- watchdog ----------------

def cmd_watchdog():
    state = {'tier': 'auto-aeza', 'ticks': 0}
    if os.path.exists(WSTATE):
        try: state.update(json.load(open(WSTATE)))
        except Exception: pass
    state['ticks'] += 1
    sel = api('/proxies/sel').get('now', 'auto-aeza')
    cur = sel if sel in ORDER else 'auto-aeza'
    ip = probe()
    if ip:
        if cur != 'auto-aeza' and state['ticks'] % 15 == 0:
            api('/proxies/sel', 'PUT', {"name": 'auto-aeza'})
            ip2 = probe()
            if ip2:
                state['tier'] = 'auto-aeza'
                print(f"recovered: returned to auto-aeza (exit {ip2})")
            else:
                api('/proxies/sel', 'PUT', {"name": cur})
                print(f"aeza still blocked; stayed on {cur} (exit {ip})")
        else:
            print(f"ok: {cur} exit {ip}")
    else:
        apply_pending()
        ip = probe()
        if ip:
            print(f"recovered after deferred apply (exit {ip})")
            json.dump(state, open(WSTATE, 'w'))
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
    json.dump(state, open(WSTATE, 'w'))

# ---------------- update ----------------

def sha(b): return hashlib.sha256(b).hexdigest()

def cmd_update():
    changed = False
    try:
        data = urllib.request.urlopen(urllib.request.Request(RULE_ZIP, headers=UA), timeout=240).read()
        z = zipfile.ZipFile(io.BytesIO(data))
        for src, dst in ZIP_MAP.items():
            if src not in z.namelist():
                continue
            new = z.read(src)
            path = os.path.join(RULES, dst)
            oldb = open(path, 'rb').read() if os.path.exists(path) else b''
            if sha(new) != sha(oldb):
                open(path, 'wb').write(new)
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
            new = urllib.request.urlopen(urllib.request.Request(
                f"https://raw.githubusercontent.com/razaxq/dns-blocklists-sing-box/rule-set/{name}.srs",
                headers=UA), timeout=90).read()
            path = os.path.join(RULES, dst)
            oldb = open(path, 'rb').read() if os.path.exists(path) else b''
            if sha(new) != sha(oldb):
                open(path, 'wb').write(new)
                changed = True
                print("rule-set updated:", dst)
        except Exception as e:
            print(f"WARN: {dst} refresh failed (keeping installed):", e)

    cur = None
    r = sh([BIN, 'version'], 15)
    m = re.search(r'sing-box version (\S+)', r.stdout)
    if m: cur = m.group(1)
    if not cur or cur == 'unknown':
        print("core: version unknown (fork/local build?) - core auto-update skipped")
        if changed and not working():
            subprocess.run(['systemctl', '--user', 'try-restart', 'doroga.service'])
            print("tunnel dead: doroga restarted for updated rule-sets")
        elif changed:
            if not os.path.exists(PENDING):
                json.dump({"reason": "update"}, open(PENDING, 'w'))
            print("connection alive: restart DEFERRED (applies on next dead window)")
        return
    tag = None
    try:
        with urllib.request.urlopen(urllib.request.Request(
                'https://github.com/SagerNet/sing-box/releases/latest', headers=UA), timeout=40) as resp:
            tag = resp.geturl().rsplit('/', 1)[-1]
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
        import tempfile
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
            t.extractall(tmp)
        inner = os.path.join(tmp, f"sing-box-{tagv}-linux-amd64", 'sing-box')
        newv = None
        if os.path.exists(inner):
            rr = sh([inner, 'version'], 15)
            m = re.search(r'sing-box version (\S+)', rr.stdout)
            newv = m.group(1) if m else None
        if newv != tagv:
            print("WARN: new binary invalid - keeping current")
        elif working():
            shutil.copy2(inner, STAGED_BIN)
            json.dump({"reason": "update"}, open(PENDING, 'w'))
            print("connection alive: core update DEFERRED (staged; applies on next dead window)")
        else:
            r2 = sh([inner, 'check', '-c', CONF], 60)
            if r2.returncode != 0:
                print("WARN: new binary fails check on live config - keeping current:", r2.stderr[:300])
            else:
                shutil.copy2(BIN, BIN + '.bak')
                shutil.copy2(inner, BIN)
                os.chmod(BIN, 0o755)
                changed = True
                try:
                    subprocess.Popen(['notify-send', '-u', 'normal', 'doroga',
                                       f'sing-box core updated: {cur} -> {tagv}'])
                except Exception:
                    pass
                print(f"core updated: {cur} -> {tagv} (check passed)")
        shutil.rmtree(tmp, ignore_errors=True)
    if changed:
        if working():
            if not os.path.exists(PENDING):
                json.dump({"reason": "update"}, open(PENDING, 'w'))
            print("connection alive: restart DEFERRED (applies on next dead window)")
        else:
            subprocess.run(['systemctl', '--user', 'try-restart', 'doroga.service'])
            print("tunnel dead: doroga restarted for updated components")
    else:
        print("nothing changed; no restart")

# ---------------- install / uninstall ----------------

def cmd_install():
    assert os.path.exists(CONF), f"no config at {CONF} - populate the app dir first"
    os.makedirs(os.path.dirname(CLI_LINK), exist_ok=True)
    if os.path.islink(CLI_LINK) or os.path.exists(CLI_LINK):
        os.remove(CLI_LINK)
    os.symlink(os.path.join(APP, 'doroga.py'), CLI_LINK)
    for name, body in units().items():
        open(os.path.join(UNIT_DIR, name), 'w').write(body)
    subprocess.run(['systemctl', '--user', 'daemon-reload'])
    subprocess.run(['systemctl', '--user', 'enable', '--now',
                     'doroga.service', 'doroga-watchdog.timer', 'doroga-build.timer', 'doroga-update.timer'])
    print("installed: units + timers enabled; CLI at", CLI_LINK)

def cmd_uninstall(purge=False):
    subprocess.run(['systemctl', '--user', 'stop',
                     'doroga.service', 'doroga-watchdog.timer', 'doroga-build.timer', 'doroga-update.timer'])
    subprocess.run(['systemctl', '--user', 'disable',
                     'doroga.service', 'doroga-watchdog.timer', 'doroga-build.timer', 'doroga-update.timer'])
    for name in units():
        p = os.path.join(UNIT_DIR, name)
        if os.path.exists(p):
            os.remove(p)
    if os.path.islink(CLI_LINK):
        os.remove(CLI_LINK)
    subprocess.run(['systemctl', '--user', 'daemon-reload'])
    print("uninstalled: units removed, timers stopped")
    if purge:
        bak = os.path.expanduser(f'~/doroga-config-backup-{os.getuid()}.tar.gz')
        with __import__('tarfile').open(bak, 'w:gz') as t:
            t.add(APP, arcname='doroga')
        shutil.rmtree(APP)
        print(f"purged: app dir removed; config backed up to {bak}")
    else:
        print(f"work files kept in {APP} (use 'doroga uninstall --purge' to remove them)")

# ---------------- dispatch ----------------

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
        print("tun disabled flag set; rebuilding")
        cmd_build(force=True)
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
    print("loop-guard: VPS %s excluded from TUN capture (route_exclude_address)" % VPS)

    # --- safeguard 4: stale TUN interface ---
    stale = sh(['ip', '-br', 'addr', 'show', 'doroga0'], 10)
    if stale.stdout.strip():
        print("stale doroga0 interface detected; it will be replaced on core restart")

    # --- enable with auto-rollback ---
    open(flag, 'w').write('1')
    print("tun enabled flag set; rebuilding (this restarts the tunnel ~3s)")
    cmd_build(force=True)
    time.sleep(5)
    iface = sh(['ip', '-br', 'addr', 'show', 'doroga0'], 10)
    if not iface.stdout.strip():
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
    r = sh(['ip', 'route', 'get', '1.1.1.1'], 10)
    print("TUN verified ✓")
    print("  doroga0:", iface.stdout.strip())
    print("  route:", r.stdout.strip()[:100])
    print("  exit ip:", ip)
    print("rollback path: doroga tun off")


def cmd_stop():
    """Stop the doroga core and the AWG engine. Explicit user action only."""
    units = ['doroga.service', 'doroga-awg.service', 'doroga-stls.service']
    for u in units:
        sh(['systemctl', '--user', 'stop', u], 15)
    for u in units:
        st = sh(['systemctl', '--user', 'is-active', u], 5)
        print(f"  {u.replace('doroga', 'doroga').replace('.service', '')}: {st.stdout.strip() or 'inactive'}")
    print("unprotected: traffic now goes direct (your exit IP = the home IP)")
    print("start back:  doroga start")


def cmd_start():
    """Start the doroga core and the AWG engine."""
    sh(['systemctl', '--user', 'daemon-reload'], 10)
    sh(['systemctl', '--user', 'start', 'doroga.service'], 15)
    for engine, unit in (('awg-engine.json', 'doroga-awg.service'),
                          ('stls-engine.json', 'doroga-stls.service')):
        if os.path.exists(os.path.join(APP, engine)):
            sh(['systemctl', '--user', 'start', unit], 15)
    st1 = sh(['systemctl', '--user', 'is-active', 'doroga.service'], 5)
    st2 = sh(['systemctl', '--user', 'is-active', 'doroga-awg.service'], 5)
    print("doroga core:", st1.stdout.strip(), "| awg engine:", st2.stdout.strip())
    cmd_status()


def cmd_shadowtls_config():
    """Emit the standalone ShadowTLS v3 client config (phones, other devices)."""
    st_pass_path = os.path.join(APP, 'shadowtls_pass')
    if not os.path.exists(st_pass_path):
        print("no shadowtls password at", st_pass_path); sys.exit(1)
    pw = open(st_pass_path).read().strip()
    cfg = {
      "log": {"level": "warn"},
      "inbounds": [{"type": "mixed", "tag": "in", "listen": "0.0.0.0", "listen_port": 20809}],
      "outbounds": [{"type": "shadowtls", "tag": "shadowtls-aeza", "server": "VPS_IP",
                      "server_port": 9443, "version": 3, "password": pw,
                      "tls": {"enabled": True, "utls": {"enabled": True, "fingerprint": "chrome"}}}],
      "route": {"final": "shadowtls-aeza"}
    }
    out = os.path.join(APP, 'shadowtls-client.json')
    json.dump(cfg, open(out, 'w'), indent=1)
    os.chmod(out, 0o600)
    print("written:", out)
    print("this device: socks 127.0.0.1:20809 -> ShadowTLS v3 -> VPS:9443 -> cover-handshake (www.apple.com)")
    print("other devices: copy the file, replace 'listen': '0.0.0.0' port 20809 with their local socks port;")
    print("the outbound block (server/port/version/password/tls) is what they need")


def cmd_strategy(args):
    """Per-protocol manipulation: doroga strategy <protocol> <param> [values...]
    zapret:   list | set <preset>           (presets: default|fake|disorder|split|ttl)
    reality:  sni <domain> | fingerprint <chrome|firefox|safari|ios|random|none>
    awg:      junk <jc> <jmin> <jmax> | padding <int>   (engine restart)
    stls:     fingerprint <chrome|firefox|...>          (engine restart; cover site is server-side)
    mux:      on | off                                   (aeza REALITY tier, off by default)
    """
    import re as _re, subprocess as _sp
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
        if param == 'list':
            cur = ''
            svc = os.path.expanduser('~/.doroga/zapret.service')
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
            svc = os.path.expanduser('~/.doroga/zapret.service')
            txt = open(svc).read()
            txt2 = _re.sub(r'(--dpi-desync=)(\S+)', lambda m: m.group(1) + presets[preset], txt, count=1)
            # rewrite the whole strategy args on the ExecStart line
            exec_line = _re.search(r'^ExecStart=(.*)$', txt2, _re.M)
            if exec_line:
                base = 'ExecStart=/usr/local/bin/nfqws --qnum=200 '
                newargs = presets[preset] + ' --ipset=/var/lib/zapret/ipset'
                txt2 = _re.sub(r'^ExecStart=.*$', base + newargs, txt2, count=1, flags=_re.M)
            open(svc, 'w').write(txt2)
            print(f"preset '{preset}' written to {svc}")
            print("apply with:  sudo systemctl daemon-reload && sudo systemctl restart zapret")
            return
        print("usage: doroga strategy zapret list|set <preset>"); return

    # ---------- reality ----------
    if proto == 'reality':
        pj = os.path.join(APP, 'aeza_params.json')
        params = json.load(open(pj)) if os.path.exists(pj) else {}
        if param == 'sni':
            if not vals: print("usage: doroga strategy reality sni <domain>"); sys.exit(1)
            params['sni'] = vals[0]; json.dump(params, open(pj, 'w'), indent=1)
            print("REALITY SNI ->", vals[0], "| rebuilding (never-interrupt guard applies)")
            cmd_build(force=True); return
        if param == 'port':
            if not vals: print("usage: doroga strategy reality port <num>"); sys.exit(1)
            params['port'] = int(vals[0]); json.dump(params, open(pj, 'w'), indent=1)
            print(f"REALITY client port -> {vals[0]} | rebuilding")
            print("NOTE: the VPS xray inbound must listen on the same port (x-ui panel -> inbound -> port).")
            print("      Client and server ports must match or the tier dies.")
            cmd_build(force=True); return
        if param == 'fingerprint':
            fp = vals[0] if vals else 'chrome'
            if fp == 'none': fp = ''
            params['fingerprint'] = fp; json.dump(params, open(pj, 'w'), indent=1)
            print("REALITY uTLS fingerprint ->", fp or 'default', "| rebuilding")
            cmd_build(force=True); return
        print("usage: doroga strategy reality sni <domain>|fingerprint <fp>"); return

    # ---------- awg ----------
    if proto == 'awg':
        conf = os.path.join(APP, 'awg-client1.conf')
        def setkey(k, v):
            txt = open(conf).read()
            if _re.search(rf'^{k}\s*=', txt, _re.M):
                txt = _re.sub(rf'^({k}\s*=\s*).*$', rf'\g<1>{v}', txt, count=1, flags=_re.M)
            else:
                txt += f"\n{k} = {v}\n"
            open(conf, 'w').write(txt)
        if param == 'junk':
            if len(vals) < 3: print("usage: doroga strategy awg junk <jc> <jmin> <jmax>"); sys.exit(1)
            for k, v in zip(('Jc', 'Jmin', 'Jmax'), vals): setkey(k, v)
            print(f"AWG junk: Jc={vals[0]} Jmin={vals[1]} Jmax={vals[2]} | restarting engine")
            sh(['systemctl', '--user', 'restart', 'doroga-awg.service'], 15)
            print("engine:", sh(['systemctl', '--user', 'is-active', 'doroga-awg.service'], 5).stdout.strip())
            return
        if param == 'padding':
            if not vals: print("usage: doroga strategy awg padding <int>"); sys.exit(1)
            setkey('ContentPaddingAddition', vals[0])
            print("AWG padding ->", vals[0], "| restarting engine")
            sh(['systemctl', '--user', 'restart', 'doroga-awg.service'], 15)
            print("engine:", sh(['systemctl', '--user', 'is-active', 'doroga-awg.service'], 5).stdout.strip())
            return
        print("usage: doroga strategy awg junk <jc> <jmin> <jmax>|padding <int>"); return

    # ---------- stls ----------
    if proto == 'stls':
        p = os.path.join(APP, 'stls-engine.json')
        cfg = json.load(open(p))
        if param == 'fingerprint':
            fp = vals[0] if vals else 'chrome'
            ob = next(o for o in cfg['outbounds'] if o.get('type') == 'shadowtls')
            ob.setdefault('tls', {'enabled': True}).setdefault('utls', {'enabled': True})['fingerprint'] = fp
            json.dump(cfg, open(p, 'w'), indent=1); os.chmod(p, 0o600)
            print("ShadowTLS uTLS fingerprint ->", fp, "| restarting engine")
            sh(['systemctl', '--user', 'restart', 'doroga-stls.service'], 15)
            print("engine:", sh(['systemctl', '--user', 'is-active', 'doroga-stls.service'], 5).stdout.strip())
            return
        if param == 'cover':
            # the cover site lives server-side on the VPS
            if not vals: print("usage: doroga strategy stls cover <domain>"); sys.exit(1)
            dom = vals[0]
            r = subprocess.run(['ssh', '-o', 'ConnectTimeout=10', '-o', 'BatchMode=yes', 'Aeza-SWE',
                f'''python3 -c "
import json
p='/etc/doroga-sb/config.json'
c=json.load(open(p))
c['inbounds'][0]['handshake']['server']='{dom}'
json.dump(c, open(p,'w'), indent=1)
print('cover -> {dom}')
" && systemctl restart doroga-sb && systemctl is-active doroga-sb'''],
                capture_output=True, text=True, timeout=60)
            print((r.stdout or r.stderr).strip()[:200])
            return
        print("usage: doroga strategy stls fingerprint <fp>|cover <domain>"); return

    # ---------- port (local listen ports) ----------
    if proto == 'port':
        lp_path = os.path.join(APP, 'local_ports.json')
        ports = {"mixed": 20808, "awg": 18394, "stls": 18395}
        if os.path.exists(lp_path): ports.update(json.load(open(lp_path)))
        if not param or param == 'list':
            print("local listen ports (what your apps connect to):")
            for k, v in ports.items(): print(f"  {k:8s} {v}")
            print("change: doroga strategy port <mixed|awg|stls> <new_port>")
            return
        tr = param
        if tr not in ('mixed', 'awg', 'stls'):
            print("unknown transport:", tr, "| known: mixed awg stls"); sys.exit(1)
        if not vals: print("usage: doroga strategy port %s <new_port>" % tr); sys.exit(1)
        try: new = int(vals[0])
        except ValueError: print("port must be a number"); sys.exit(1)
        if not (1024 <= new <= 65535): print("port out of range 1024-65535"); sys.exit(1)
        r = sh(['ss', '-tln'], 10)
        taken = [l.split()[3].rsplit(':', 1)[-1] for l in r.stdout.splitlines() if 'LISTEN' in l]
        if str(new) in taken and str(new) != str(ports.get(tr)):
            print(f"port {new} already in use:"); sys.exit(1)
        ports[tr] = new
        json.dump(ports, open(lp_path, 'w'), indent=1); os.chmod(lp_path, 0o600)
        if tr in ('awg', 'stls'):
            eng = 'awg-engine.json' if tr == 'awg' else 'stls-engine.json'
            ep = os.path.join(APP, eng)
            if os.path.exists(ep):
                c = json.load(open(ep))
                c['inbounds'][0]['listen_port'] = new
                json.dump(c, open(ep, 'w'), indent=1); os.chmod(ep, 0o600)
            unit = 'doroga-awg.service' if tr == 'awg' else 'doroga-stls.service'
            sh(['systemctl', '--user', 'restart', unit], 15)
            st = sh(['systemctl', '--user', 'is-active', unit], 5)
            print(f"engine {eng} listen_port -> {new} | {unit}: {st.stdout.strip()}")
        print(f"{tr} local port -> {new} | rebuilding (never-interrupt guard applies)")
        cmd_build(force=True)
        return

    # ---------- mux ----------
    if proto == 'mux':
        want = param  # on/off
        if want not in ('on', 'off'): print("usage: doroga strategy mux on|off"); sys.exit(1)
        pj = os.path.join(APP, 'aeza_params.json')
        params = json.load(open(pj)) if os.path.exists(pj) else {}
        params['mux'] = (want == 'on')
        json.dump(params, open(pj, 'w'), indent=1)
        print("REALITY mux ->", want, "| rebuilding (never-interrupt guard applies)")
        cmd_build(force=True); return

    print("unknown protocol:", proto, "| known: zapret reality awg stls mux"); sys.exit(1)


def cmd_restart():
    """Restart core + engines (doroga restart)."""
    sh(['systemctl', '--user', 'restart', 'doroga.service'], 20)
    for unit, cfgf in (('doroga-awg.service', 'awg-engine.json'),
                        ('doroga-stls.service', 'stls-engine.json')):
        if os.path.exists(os.path.join(APP, cfgf)):
            sh(['systemctl', '--user', 'restart', unit], 15)
    time.sleep(2)
    for u in ('doroga', 'doroga-awg', 'doroga-stls'):
        st = sh(['systemctl', '--user', 'is-active', u + '.service'], 5)
        print(f"  {u}: {st.stdout.strip()}")
    print("probe:", probe(8) or "FAILED")

def cmd_menu():
    """Interactive menu — bare `doroga` lands here (frs-style)."""
    while True:
        subprocess.run(['clear'], capture_output=True)  # constant arg, injection-safe
        print("\033[1mdoroga — DPI-resistant VPN\033[0m")
        try:
            cmd_status()
        except Exception as e:
            print("status error:", str(e)[:60])
        print()
        b, x = '\033[1m', '\033[0m'
        print(f" {b}1{x}) switch tier     {b}5{x}) tun on/off        {b}9{x})  logs (core)")
        print(f" {b}2{x}) test deep        {b}6{x}) update rules/subs {b}10{x}) logs (engines)")
        print(f" {b}3{x}) start / stop     {b}7{x}) rebuild config    {b}11{x}) device config")
        print(f" {b}4{x}) strategy         {b}8{x}) health check      {b}12{x}) subscriptions")
        print(f" {b}4{x}) strategy         {b}8{x}) health check      {b}q{x})  quit")
        print()
        print("\033[2mselect a number · enter = refresh status · q = quit\033[0m")
        try:
            ch = input('Choice: ').strip()
        except EOFError:
            print("\n(no tty — use: doroga <command>)")
            return
        if ch == '1':
            try:
                sel = api_proxy('sel')
                tiers = sel.get('all', [])
                now = sel.get('now')
                print("\ncurrent:", now)
                for i, tname in enumerate(tiers, 1):
                    mark = ' <-' if tname == now else ''
                    print(f" {i}) {tname}{mark}")
                pick = input('tier number (empty=cancel): ').strip()
                if pick.isdigit() and 1 <= int(pick) <= len(tiers):
                    cmd_switch(tiers[int(pick) - 1])
            except Exception as e:
                print("switch error:", str(e)[:70])
            input('\nenter to continue... ')
        elif ch == '2':
            cmd_test('deep')
            input('\nenter to continue... ')
        elif ch == '3':
            print(" 1) start all     2) stop all (UNPROTECTED!)     3) restart all     q) back")
            c = input('Choice: ').strip()
            if c == '1': cmd_start()
            elif c == '2': cmd_stop()
            elif c == '3': cmd_restart()
        elif ch == '4':
            print("\n 1) zapret (presets)   3) awg (junk/padding)   5) mux on/off")
            print(" 2) reality (sni/fp)   4) stls (fingerprint)   q) back")
            c = input('Choice: ').strip()
            protos = {'1': 'zapret', '2': 'reality', '3': 'awg', '4': 'stls', '5': 'mux'}
            if c in protos:
                proto = protos[c]
                argline = input(f'doroga strategy {proto} <params>: ').strip()
                if argline:
                    cmd_strategy([proto] + argline.split())
            input('\nenter to continue... ')
        elif ch == '5':
            arg = input('tun on|off: ').strip()
            if arg in ('on', 'off'): cmd_tun(arg)
            input('\nenter to continue... ')
        elif ch == '6':
            cmd_update()
            input('\nenter to continue... ')
        elif ch == '7':
            cmd_build(force=True)
            input('\nenter to continue... ')
        elif ch == '8':
            cmd_test('deep')
            input('\nenter to continue... ')
        elif ch == '9':
            cmd_log(40)
            input('\nenter to continue... ')
        elif ch == '10':
            subprocess.run(['journalctl', '--user', '-u', 'doroga-awg', '-u', 'doroga-stls',
                             '--no-pager', '-n', '40'])
            input('\nenter to continue... ')
        elif ch == '11':
            cmd_shadowtls_config()
            input('\nenter to continue... ')
        elif ch == '12':
            print(" 1) add subscription    2) list    3) remove")
            c = input('Choice: ').strip()
            if c == '1':
                url = input('subscription URL: ').strip()
                name = input('tier name (auto-<name>): ').strip()
                if url: cmd_sub(['add', url, name])
            elif c == '2': cmd_sub(['list'])
            elif c == '3':
                name = input('tier name to remove: ').strip()
                if name: cmd_sub(['remove', name])
            input('\nenter to continue... ')
        elif ch in ('q', 'Q'):
            return
        elif ch == '':
            continue  # documented default: refresh status
        else:
            print(" 1-12 or q only")
            input('\nenter to continue... ')

def api_proxy(tag):
    """GET a proxy object from the clash API (menu helper)."""
    import urllib.request, urllib.parse
    cfg = load_cfg()
    tok = cfg['experimental']['clash_api']['secret']
    rq = urllib.request.Request('http://127.0.0.1:9097/proxies/' + urllib.parse.quote(tag),
                                 headers={'Authorization': 'Bearer ' + tok})
    return json.loads(urllib.request.urlopen(rq, timeout=8).read().decode())


def main():
    if len(sys.argv) == 1:
        cmd_menu()
        return
    cmd = sys.argv[1]
    arg = sys.argv[2] if len(sys.argv) > 2 else None
    m = {'run': cmd_run, 'status': cmd_status, 'switch': cmd_switch, 'test': cmd_test,
         'log': cmd_log, 'watchdog': cmd_watchdog, 'build': cmd_build, 'update': cmd_update,
         'install': cmd_install, 'tun': cmd_tun,
         'stop': cmd_stop, 'start': cmd_start, 'restart': cmd_restart, 'shadowtls-config': cmd_shadowtls_config,
         'strategy': cmd_strategy, 'sub': cmd_sub}
    if cmd == 'uninstall':
        cmd_uninstall(purge='--purge' in sys.argv)
    elif cmd == 'check':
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
        else:
            m[cmd]()
    else:
        print(__doc__); sys.exit(1)

if __name__ == '__main__':
    main()
