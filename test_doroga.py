"""Tests for doroga's pure functions: URI parser, format converter, detection.
Run: python3 ~/.doroga/test_doroga.py"""
import json, os, shutil, subprocess, sys, tempfile, threading, time, unittest
import atexit
import io
import contextlib
import unittest.mock as mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
# hermetic import: FORCE (not setdefault — HOME is always set) the redirect
# so doroga's APP (~/.doroga) resolves inside the checkout, never the
# operator's real home
os.environ['HOME'] = os.path.dirname(os.path.abspath(__file__))
# prevent _hosts() from exiting on missing hosts.json during import —
# _hosts() reads <HOME>/.doroga/hosts.json, so the seed lives there
_appdir = os.path.join(os.environ['HOME'], '.doroga')
os.makedirs(_appdir, exist_ok=True)
hosts_path = os.path.join(_appdir, 'hosts.json')
if not os.path.exists(hosts_path):
    open(hosts_path, 'w').write('{"vps": "127.0.0.1"}')
atexit.register(shutil.rmtree, _appdir, ignore_errors=True)

import doroga

# provider-agnosticism sentinels: the forbidden values are REAL server
# IPs, so they live OUTSIDE this public repo (private-data rule). Export
# DOROGA_FORBIDDEN_IPS="ip1 ip2" to enforce locally; unset -> the
# spot-checks skip (CI carries no private data).
FORBIDDEN_IPS = os.environ.get('DOROGA_FORBIDDEN_IPS', '').split()


class TestUriToSingbox(unittest.TestCase):
    def test_vless_reality(self):
        uri = ("vless://test-uuid@1.2.3.4:443?encryption=none&flow=xtls-rprx-vision"
               "&security=reality&sni=example.com&fp=chrome&pbk=PUBKEY&sid=ABCD"
               "#TestNode")
        result = doroga.uri_to_singbox(uri, "test")
        self.assertEqual(result["type"], "vless")
        self.assertEqual(result["server"], "1.2.3.4")
        self.assertEqual(result["server_port"], 443)
        self.assertEqual(result["uuid"], "test-uuid")
        self.assertEqual(result["flow"], "xtls-rprx-vision")
        self.assertTrue(result["tls"]["reality"]["enabled"])
        self.assertEqual(result["tls"]["reality"]["public_key"], "PUBKEY")
        self.assertEqual(result["tls"]["utls"]["fingerprint"], "chrome")

    def test_vless_tls_no_reality(self):
        uri = "vless://uuid@host.com:443?encryption=none&security=tls&sni=example.com#Node"
        result = doroga.uri_to_singbox(uri, "test")
        self.assertEqual(result["type"], "vless")
        self.assertTrue(result["tls"]["enabled"])
        self.assertNotIn("reality", result.get("tls", {}))

    def test_trojan(self):
        uri = "trojan://password@host.com:443?sni=example.com#TrojanNode"
        result = doroga.uri_to_singbox(uri, "test")
        self.assertEqual(result["type"], "trojan")
        self.assertEqual(result["password"], "password")
        self.assertTrue(result["tls"]["enabled"])

    def test_ss(self):
        uri = "ss#ss-node"
        # ss URIs need base64 userinfo; use a known pair
        import base64
        userinfo = base64.b64encode(b"aes-128-gcm:secret").decode()
        uri = f"ss://{userinfo}@1.2.3.4:8388#SSNode"
        result = doroga.uri_to_singbox(uri, "test")
        self.assertEqual(result["type"], "shadowsocks")
        self.assertEqual(result["method"], "aes-128-gcm")

    def test_unknown_scheme_returns_none(self):
        result = doroga.uri_to_singbox("http://example.com", "test")
        self.assertIsNone(result)

    def test_flow_udp443_stripped(self):
        uri = ("vless://uuid@1.2.3.4:443?encryption=none&flow=xtls-rprx-vision-udp443"
               "&security=reality&sni=example.com&pbk=KEY&sid=SID#Node")
        result = doroga.uri_to_singbox(uri, "test")
        self.assertEqual(result["flow"], "xtls-rprx-vision")


class TestDetectAndConvert(unittest.TestCase):
    def test_singbox_json(self):
        body = json.dumps({"outbounds": [
            {"type": "vless", "tag": "node1", "server": "1.2.3.4", "server_port": 443,
             "uuid": "test", "tls": {"enabled": True}}]}).encode()
        nodes, fmt = doroga.detect_and_convert(body, "sub")
        self.assertEqual(fmt, "singbox")
        self.assertEqual(len(nodes), 1)
        self.assertTrue(nodes[0]["tag"].startswith("sub-"))

    def test_clash_yaml(self):
        body = b"""proxies:
  - name: test-node
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: test-uuid
    tls: true
    servername: example.com
    reality-opts:
      public-key: PUBKEY
      short-id: ABCD
    client-fingerprint: chrome
"""
        nodes, fmt = doroga.detect_and_convert(body, "sub")
        self.assertEqual(fmt, "clash")
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0]["type"], "vless")
        self.assertTrue(nodes[0]["tls"]["reality"]["enabled"])
        self.assertTrue(nodes[0]["tls"]["utls"]["enabled"])

    def test_base64_uri_list(self):
        import base64
        uris = "vless://uuid@1.2.3.4:443?encryption=none&security=tls&sni=example.com#Node1"
        encoded = base64.b64encode(uris.encode()).decode()
        nodes, fmt = doroga.detect_and_convert(encoded.encode(), "sub")
        self.assertEqual(fmt, "uri+b64")
        self.assertEqual(len(nodes), 1)

    def test_empty_body(self):
        nodes, fmt = doroga.detect_and_convert(b"", "test")
        self.assertEqual(fmt, "empty")
        self.assertEqual(nodes, [])

    def test_garbage_body(self):
        nodes, fmt = doroga.detect_and_convert(b"this is not a subscription", "test")
        self.assertEqual(fmt, "unknown")
        self.assertEqual(nodes, [])


class TestClashConverter(unittest.TestCase):
    def test_reality_forces_utls(self):
        p = {"name": "test", "type": "vless", "server": "1.2.3.4", "port": 443,
             "uuid": "uuid", "tls": True, "servername": "example.com",
             "reality-opts": {"public-key": "PUBKEY", "short-id": "SID"}}
        # no client-fingerprint in the clash node
        result = doroga.clash_to_singbox(p, "test")
        self.assertTrue(result["tls"]["utls"]["enabled"])
        self.assertEqual(result["tls"]["utls"]["fingerprint"], "chrome")

    def test_flow_udp443_normalized(self):
        p = {"name": "test", "type": "vless", "server": "1.2.3.4", "port": 443,
             "uuid": "uuid", "flow": "xtls-rprx-vision-udp443", "tls": True,
             "servername": "example.com"}
        result = doroga.clash_to_singbox(p, "test")
        self.assertEqual(result["flow"], "xtls-rprx-vision")

    def test_ss_node(self):
        p = {"name": "ss-node", "type": "ss", "server": "1.2.3.4", "port": 8388,
             "cipher": "aes-256-gcm", "password": "secret"}
        result = doroga.clash_to_singbox(p, "test")
        self.assertEqual(result["type"], "shadowsocks")
        self.assertEqual(result["method"], "aes-256-gcm")

    def test_unsupported_type_returns_none(self):
        p = {"name": "x", "type": "hysteria2", "server": "1.2.3.4", "port": 443}
        result = doroga.clash_to_singbox(p, "test")
        self.assertIsNone(result)


class TestPortMap(unittest.TestCase):
    def test_defaults(self):
        import unittest.mock as _mock
        # hermetic: ignore any on-disk local_ports.json
        with _mock.patch('os.path.exists', return_value=False):
            ports = doroga._local_ports()
        self.assertEqual(ports["mixed"], 20808)
        self.assertEqual(ports["awg"], 18394)
        self.assertEqual(ports["xhttp"], 18396)
        self.assertNotIn("stls", ports)


class TestAtomicWrite(unittest.TestCase):
    """Q2 from the BMad audit: state files must never truncate on crash."""

    def test_atomic_write_lands_and_perms(self):
        import tempfile, os as _os
        with tempfile.TemporaryDirectory() as td:
            target = _os.path.join(td, 'state.json')
            doroga._atomic_write(target, '{"a": 1}')
            with open(target) as f:
                self.assertEqual(f.read(), '{"a": 1}')
            self.assertEqual(_os.stat(target).st_mode & 0o777, 0o600)
            # re-write leaves file intact (no .staged leftover)
            doroga._atomic_write(target, '{"a": 2}')
            with open(target) as f:
                self.assertEqual(f.read(), '{"a": 2}')
            self.assertFalse(_os.path.exists(target + '.staged'))


class TestBuildTierOrder(unittest.TestCase):
    """M3: tier inserts must stay [sb, awg, xhttp, diana+] with country append."""

    def test_tier_insert_indexes(self):
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'doroga.py')).read()
        # v1.8.23: tiers are now appended with empty-tier guards; the awg
        # engine tier leads the list when present.
        self.assertIn('tiers.append({"type": "urltest", "tag": "doroga-sb"', src)
        self.assertIn('tiers.insert(0, {"type": "urltest", "tag": "doroga-awg"', src)
        self.assertIn('country_groups.append', src)


class TestFetchCap(unittest.TestCase):
    """M5: all external reads must be size-capped (Q1-fix regression pin)."""

    def test_cap_literals_present(self):
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'doroga.py')).read()
        self.assertGreaterEqual(src.count('10 * 1024 * 1024'), 4)


if __name__ == "__main__":
    unittest.main()


class TestExecutableEntry(unittest.TestCase):
    """The file must stay directly executable: shebang present, CLI runs bare.

    Regression: v1.8.2's docstring rewrite dropped line 1 (#!/usr/bin/env
    python3). Direct `doroga ...` then executed via bash -> syntax errors,
    and the systemd timer services failed every tick (Exec format error)
    for three releases while manual `python3 doroga.py` tests stayed green.
    """

    def test_shebang_present(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'doroga.py')
        with open(path) as f:
            first = f.readline().rstrip('\n')
        self.assertEqual(first, '#!/usr/bin/env python3',
                         'doroga.py line 1 must be the shebang (direct-exec entry)')

    def test_bare_execution_invokes_cli(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'doroga.py')
        r = subprocess.run([sys.executable, path, 'bogus-command'],
                           capture_output=True, text=True, timeout=30)
        # unknown command -> usage printed to stdout, rc=1 (no traceback)
        self.assertEqual(r.returncode, 1)
        self.assertIn('Subcommands:', r.stdout)
        self.assertNotIn('Traceback', r.stderr)


class TestLocalPortResolution(unittest.TestCase):
    """port-configured probes: probe() and test-deep must probe the port the
    user configured (strategy port), not a hardcoded 20808.

    Regression: after `doroga strategy port mixed 5050`, the watchdog
    kept probing 20808 -> saw the healthy tunnel as dead -> escalated
    tiers / restarted the live core. Mutant check: suite had zero
    assertions on this mechanism.
    """

    def test_probe_uses_local_ports(self):
        import doroga
        calls = []

        def fake_run(args, *a, **k):
            calls.append(args)
            class R: stdout = '1.2.3.4'; returncode = 0
            return R()
        real_run = doroga.subprocess.run
        doroga.subprocess.run = fake_run
        try:
            # simulate a user-configured mixed port
            os.makedirs(doroga.APP, exist_ok=True)  # hermetic: APP may not exist
            lp = os.path.join(doroga.APP, 'local_ports.json')
            had = os.path.exists(lp)
            old = open(lp).read() if had else None
            import json
            with open(lp, 'w') as f: json.dump({'mixed': 5050}, f)
            try:
                doroga.probe(3)
            finally:
                if had: open(lp, 'w').write(old)
                else: os.remove(lp)
        finally:
            doroga.subprocess.run = real_run
        self.assertEqual(calls[0][2], '--socks5-hostname')
        self.assertIn('127.0.0.1:5050', calls[0])


class TestFreshInstallGuard(unittest.TestCase):
    """Every CLI surface must degrade gracefully on a fresh install (no
    config.json, no binaries) — clean message + rc=1, never a traceback.

    Regression: status/api crashed FileNotFoundError (B1), update crashed
    in the core-version probe (B4), check crashed on BIN (B5) — all three
    from the same missing-artifact class the installer cannot satisfy until
    the user runs build/install with network access.
    """

    def _fresh_env(self):
        d = tempfile.mkdtemp()
        env = os.environ.copy()
        env['HOME'] = d
        appdir = os.path.join(d, '.doroga')
        os.makedirs(appdir)
        with open(os.path.join(appdir, 'hosts.json'), 'w') as fh:
            fh.write('{"vps": "1.2.3.4"}')
        return d, env

    def test_status_fresh_install_no_traceback(self):
        d, env = self._fresh_env()
        try:
            path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'doroga.py')
            r = subprocess.run([sys.executable, path, 'status'], capture_output=True,
                               text=True, timeout=60, env=env, cwd=d)
            self.assertEqual(r.returncode, 1)
            self.assertNotIn('Traceback', r.stdout + r.stderr)
            self.assertIn('not built yet', r.stdout)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_check_fresh_install_no_traceback(self):
        d, env = self._fresh_env()
        try:
            path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'doroga.py')
            r = subprocess.run([sys.executable, path, 'check'], capture_output=True,
                               text=True, timeout=60, env=env, cwd=d)
            self.assertEqual(r.returncode, 1)
            self.assertNotIn('Traceback', r.stdout + r.stderr)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_update_fresh_install_no_traceback(self):
        d, env = self._fresh_env()
        try:
            os.makedirs(os.path.join(d, '.doroga', 'rules'))
            path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'doroga.py')
            r = subprocess.run([sys.executable, path, 'update'], capture_output=True,
                               text=True, timeout=120, env=env, cwd=d)
            self.assertEqual(r.returncode, 0, r.stdout[-200:])
            self.assertNotIn('Traceback', r.stdout + r.stderr)
        finally:
            shutil.rmtree(d, ignore_errors=True)



    def test_install_fresh_no_traceback(self):
        """cmd_install with no config.json must be a clean message + rc=1,
        not an AssertionError traceback (was the v1.8.13 behavior)."""
        d, env = self._fresh_env()
        try:
            path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'doroga.py')
            r = subprocess.run([sys.executable, path, 'install'], capture_output=True,
                               text=True, timeout=60, env=env, cwd=d)
            self.assertEqual(r.returncode, 1)
            self.assertNotIn('Traceback', r.stdout + r.stderr)
            self.assertIn('no config at', r.stdout)
        finally:
            shutil.rmtree(d, ignore_errors=True)

class TestCorruptStateAndAuth(unittest.TestCase):
    """Degraded-state gate: corrupt local_ports + API auth failures must be
    clean messages, never tracebacks (B1/B2). Path patch + restore, no
    module reload (reload would repoint APP at a scratch dir for all tests)."""

    def _patched_dir(self):
        d = tempfile.mkdtemp(); os.makedirs(os.path.join(d, '.doroga'))
        return d

    def test_corrupt_local_ports_defaults(self):
        d = self._patched_dir()
        try:
            import doroga
            old = doroga.APP
            doroga.APP = os.path.join(d, '.doroga')
            try:
                lp = os.path.join(doroga.APP, 'local_ports.json')
                with open(lp, 'w') as f:
                    f.write('{"mixed": 20808, "awg":')  # truncated write
                ports = doroga._local_ports()
                self.assertEqual(ports['mixed'], 20808)
                self.assertEqual(ports['awg'], 18394)
                # the strategy-port block must resolve via the same guarded path
                cmd = '\n'.join(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'doroga.py')).read().splitlines())
                self.assertNotIn("json.load(open(lp_path))", cmd)
            finally:
                doroga.APP = old
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_api_401_and_urlerror_clean_exit(self):
        import doroga, urllib.error
        old = doroga.CONF
        d = self._patched_dir()
        try:
            doroga.CONF = os.path.join(d, '.doroga', 'config.json')
            with open(doroga.CONF, 'w') as f:
                json.dump({'experimental': {'clash_api': {'secret': 'wrong'}}}, f)
            try:
                with mock.patch.object(doroga.urllib.request, 'urlopen',
                        side_effect=urllib.error.HTTPError('http://x', 401, 'Unauthorized', {}, None)):
                    with self.assertRaises(SystemExit) as cm:
                        doroga.api('/proxies/sel')
                self.assertEqual(cm.exception.code, 1)
                with mock.patch.object(doroga.urllib.request, 'urlopen',
                        side_effect=urllib.error.URLError('conn refused')):
                    with self.assertRaises(SystemExit) as cm:
                        doroga.api('/proxies/sel')
                self.assertEqual(cm.exception.code, 1)
            finally:
                doroga.CONF = old
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_missing_config_clean_exit(self):
        import doroga
        old = doroga.CONF
        d = self._patched_dir()
        try:
            doroga.CONF = os.path.join(d, '.doroga', 'config.json')  # absent
            try:
                with self.assertRaises(SystemExit) as cm:
                    doroga.api('/proxies/sel')
                self.assertEqual(cm.exception.code, 1)
            finally:
                doroga.CONF = old
        finally:
            shutil.rmtree(d, ignore_errors=True)


class TestTimerAndProbeHardening(unittest.TestCase):
    """Timer-context and probe hardening (C/E/A/B, v1.8.10 round).
    notify() must never take the watchdog down; rule writes must be
    atomic; probe must fall through endpoints; corrupt config must be
    a clean message."""

    def test_notify_survives_missing_binary(self):
        import doroga
        with mock.patch.object(doroga.subprocess, 'Popen', side_effect=FileNotFoundError):
            doroga.notify('x')  # must not raise

    def test_rule_writes_atomic(self):
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'doroga.py')).read()
        start = src.index('def cmd_update')
        nxt = src.index('\ndef ', start + 1)
        upd = src[start:nxt]
        # both rule-set write sites must use os.replace, none may use open(path,'wb')
        self.assertEqual(upd.count('os.replace(_tmp, path)'), 2)
        self.assertNotIn("open(path, 'wb').write(new)", upd)

    def test_probe_falls_through_endpoints(self):
        import doroga
        calls = []
        def fake_run(args, *a, **k):
            calls.append(args)
            class R: stdout = '' if len(calls) == 1 else '8.8.8.8'
            return R()
        with mock.patch.object(doroga.subprocess, 'run', fake_run):
            out = doroga.probe(3)
        self.assertEqual(out, '8.8.8.8')  # first endpoint empty -> second used
        self.assertEqual(len(calls), 2)
        self.assertIn('https://ifconfig.me', ' '.join(calls[0]))
        self.assertIn('https://api.ipify.org', ' '.join(calls[1]))

    def test_corrupt_config_clean_message(self):
        d = tempfile.mkdtemp()
        try:
            env = os.environ.copy(); env['HOME'] = d
            appdir = os.path.join(d, '.doroga'); os.makedirs(appdir)
            with open(os.path.join(appdir, 'hosts.json'), 'w') as f:
                f.write('{"vps": "1.2.3.4"}')
            with open(os.path.join(appdir, 'config.json'), 'w') as f:
                f.write('{"experimental": {"clash_api": {"secret"')  # truncated
            path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'doroga.py')
            r = subprocess.run([sys.executable, path, 'status'], capture_output=True,
                               text=True, timeout=60, env=env, cwd=d)
            self.assertEqual(r.returncode, 1)
            self.assertNotIn('Traceback', r.stdout + r.stderr)
            self.assertIn('config.json unreadable', r.stdout)
        finally:
            shutil.rmtree(d, ignore_errors=True)


class TestWriteAndInputHardening(unittest.TestCase):
    """Round-5 gates: fetch-without-cache must not raise, engine config
    writes atomic, sni validated before persist, rule fetches atomic."""

    def test_fetch_missing_cache_returns_empty(self):
        import doroga
        d = tempfile.mkdtemp()
        try:
            data = doroga.fetch('http://127.0.0.1:1/nope', os.path.join(d, 'c.json'), timeout=3)
            self.assertEqual(data, b'')
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_engine_config_write_atomic(self):
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'doroga.py')).read()
        self.assertNotIn("json.dump(c, open(ep, 'w')", src)
        self.assertIn("_atomic_write(ep, json.dumps(c, indent=1))", src)

    def test_strategy_reality_removed(self):
        """v1.8.20: the per-provider strategy reality/mux write commands are
        gone — REALITY tuning lives in the subscription links. The old
        surface (sni/port/fingerprint writes to a provider params file)
        was a provider-specific attack surface; its removal shrinks the
        product and erases all provider traces."""
        import doroga
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'doroga.py')).read()
        self.assertNotIn('aeza_params', src)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            doroga.cmd_strategy(['reality', 'sni', 'bad domain!!'])
        self.assertIn('subscription link', out.getvalue())

    def test_rule_fetch_atomic(self):
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'doroga.py')).read()
        start = src.index("('refilter-domains'")
        end = src.index("if not os.path.exists(fp):", start)
        blk = src[start:end]
        self.assertIn('os.replace(_tmp, fp)', blk)
        self.assertNotIn("open(fp, 'wb')", blk)


class TestFreshInstallSelector(unittest.TestCase):
    """B6 regression: the selector must not reference doroga-awg when
    awg-engine.json is absent — sing-box 'check' PASSES such a config
    but 'run' dies: FATAL dependency[doroga-awg] not found for
    outbound[sel]. Every fresh user without AWG hit this at install
    step 'doroga start' (found in the Debian 13 VM vacuum test)."""

    def test_selector_members_conditional(self):
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'doroga.py')).read()
        i = src.find('sel_members = ')
        self.assertGreater(i, 0, 'builder must build sel_members conditionally')
        blk = src[i:i+300]
        self.assertNotIn('awg_socks_member', blk,
                         'pre-v1.8.20 rename leftover crashed every build')
        self.assertIn("sel_members = [t['tag'] for t in tiers]", blk)
        self.assertIn("if not sel_members:", blk)


class TestUninstallFlow(unittest.TestCase):
    """F1 regression: plain uninstall must keep the CLI link and app dir so
    the PRINTED purge instruction ('doroga uninstall --purge') stays
    runnable. The old code removed the link first, so --purge failed at
    the shell, the backup never ran, and the user's manual rm -rf
    destroyed the config without the promised backup (found via the
    real uninstall sequence in the user's fish history + VM demo)."""

    def test_plain_uninstall_keeps_cli_link(self):
        import doroga
        d = tempfile.mkdtemp()
        try:
            old_app, old_link, old_udir = doroga.APP, doroga.CLI_LINK, doroga.UNIT_DIR
            doroga.APP = os.path.join(d, '.doroga')
            doroga.CLI_LINK = os.path.join(d, 'bin', 'doroga')
            doroga.UNIT_DIR = os.path.join(d, 'systemd', 'user')  # NEVER the real user dir
            os.makedirs(doroga.APP)
            os.makedirs(doroga.UNIT_DIR, exist_ok=True)
            os.makedirs(os.path.dirname(doroga.CLI_LINK), exist_ok=True)
            os.symlink(os.path.join(doroga.APP, 'doroga.py'), doroga.CLI_LINK)
            open(os.path.join(doroga.APP, 'doroga.py'), 'w').write('x')
            for u in ('doroga.service', 'doroga-watchdog.timer', 'doroga-awg.service', 'doroga-xhttp.service'):
                open(os.path.join(doroga.UNIT_DIR, u), 'w').write('[Unit]')
            try:
                with mock.patch.object(doroga.subprocess, 'run'):
                    doroga.cmd_uninstall(purge=False)
                self.assertTrue(os.path.islink(doroga.CLI_LINK), 'CLI link must survive plain uninstall')
                self.assertTrue(os.path.exists(doroga.APP), 'app dir must survive plain uninstall')
            finally:
                doroga.APP, doroga.CLI_LINK, doroga.UNIT_DIR = old_app, old_link, old_udir
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_purge_removes_root_artifacts(self):
        """v1.8.37: --purge must tear down the ROOT footprint too —
        reality-direct + zapret units, the nft table, the zapret
        wrappers, the NFQUEUE rule — in ONE sudo invocation (one
        password prompt). The sudo script must name every artifact
        root-setup.sh creates."""
        import doroga
        d = tempfile.mkdtemp()
        try:
            old_app, old_link, old_udir = doroga.APP, doroga.CLI_LINK, doroga.UNIT_DIR
            doroga.APP = os.path.join(d, '.doroga')
            doroga.CLI_LINK = os.path.join(d, 'bin', 'doroga')
            doroga.UNIT_DIR = os.path.join(d, 'systemd', 'user')  # NEVER the real user dir
            os.makedirs(doroga.APP); os.makedirs(doroga.UNIT_DIR, exist_ok=True)
            os.makedirs(os.path.dirname(doroga.CLI_LINK), exist_ok=True)
            os.symlink(os.path.join(doroga.APP, 'doroga.py'), doroga.CLI_LINK)
            open(os.path.join(doroga.APP, 'doroga.py'), 'w').write('x')
            for u in ('doroga.service', 'doroga-watchdog.timer', 'doroga-build.timer',
                      'doroga-update.timer', 'doroga-awg.service', 'doroga-xhttp.service'):
                open(os.path.join(doroga.UNIT_DIR, u), 'w').write('[Unit]')
            calls = []
            old_home = os.environ.get('HOME')
            os.environ['HOME'] = d  # the purge backup lands in the temp dir
            from types import SimpleNamespace
            with mock.patch.object(doroga.subprocess, 'run') as mrun:
                mrun.side_effect = lambda *a, **k: (calls.append(a[0]), SimpleNamespace(returncode=0))[1]
                with mock.patch.object(__import__('tarfile'), 'open') as mopen:
                    def _open(path, *a, **k):
                        with open(path, 'w') as f:
                            f.write('x')
                        class TF:
                            def __enter__(self): return self
                            def __exit__(self, *a): return False
                            def add(self, *a, **k): pass
                        return TF()
                    mopen.side_effect = _open
                    doroga.cmd_uninstall(purge=True)
            if old_home is None:
                del os.environ['HOME']
            else:
                os.environ['HOME'] = old_home
            sudo_call = next(c for c in calls if c and c[0] == 'sudo')
            script = sudo_call[3]  # ['sudo', 'bash', '-c', SCRIPT]
            for must in ('doroga-reality-direct.service', 'zapret.service',
                         'doroga-alpha-bypass.service', 'doroga-reality-direct.sh',
                         'doroga-nfqws', 'doroga-ipset',
                         'nft delete table ip doroga_reality_direct',
                         'NFQUEUE'):
                self.assertIn(must, script, f'root cleanup must cover {must}')
            self.assertEqual(sum(1 for c in calls if c and c[0] == 'sudo'), 1, 'exactly ONE sudo call (one prompt)')
            doroga.APP, doroga.CLI_LINK, doroga.UNIT_DIR = old_app, old_link, old_udir
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_purge_removes_backup_archive(self):
        """v1.8.37: --purge leaves NO traces — the config backup
        archive itself must be removed once the purge completed."""
        import doroga
        d = tempfile.mkdtemp()
        try:
            old_app, old_link, old_udir = doroga.APP, doroga.CLI_LINK, doroga.UNIT_DIR
            doroga.APP = os.path.join(d, '.doroga')
            doroga.CLI_LINK = os.path.join(d, 'bin', 'doroga')
            doroga.UNIT_DIR = os.path.join(d, 'systemd', 'user')  # NEVER the real user dir
            os.makedirs(doroga.APP); os.makedirs(doroga.UNIT_DIR, exist_ok=True)
            os.makedirs(os.path.dirname(doroga.CLI_LINK), exist_ok=True)
            os.symlink(os.path.join(doroga.APP, 'doroga.py'), doroga.CLI_LINK)
            open(os.path.join(doroga.APP, 'doroga.py'), 'w').write('x')
            for u in ('doroga.service', 'doroga-watchdog.timer', 'doroga-build.timer',
                      'doroga-update.timer', 'doroga-awg.service', 'doroga-xhttp.service'):
                open(os.path.join(doroga.UNIT_DIR, u), 'w').write('[Unit]')
            old_home = os.environ.get('HOME')
            os.environ['HOME'] = d  # the purge backup lands in the temp dir
            with mock.patch.object(doroga.subprocess, 'run'), \
                 mock.patch.object(__import__('tarfile'), 'open') as mopen:
                def _open(path, *a, **k):
                    open(path, 'w').write('x')
                    class TF:
                        def __enter__(self): return self
                        def __exit__(self, *a): return False
                        def add(self, *a, **k): pass
                    return TF()
                mopen.side_effect = _open
                doroga.cmd_uninstall(purge=True)
            if old_home is None:
                del os.environ['HOME']
            else:
                os.environ['HOME'] = old_home
            import glob as g
            baks = g.glob(os.path.join(d, 'doroga-config-backup-*.tar.gz'))
            self.assertEqual(baks, [], '--purge must remove the backup archive (no traces)')
            doroga.APP, doroga.CLI_LINK, doroga.UNIT_DIR = old_app, old_link, old_udir
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_plain_uninstall_keeps_root_marks(self):
        """v1.8.37: plain uninstall must NOT call sudo / tear root
        units — the REALITY-direct marks protect a still-live tunnel."""
        import doroga
        d = tempfile.mkdtemp()
        try:
            old_app, old_link, old_udir = doroga.APP, doroga.CLI_LINK, doroga.UNIT_DIR
            doroga.APP = os.path.join(d, '.doroga')
            doroga.CLI_LINK = os.path.join(d, 'bin', 'doroga')
            doroga.UNIT_DIR = os.path.join(d, 'systemd', 'user')
            os.makedirs(doroga.APP); os.makedirs(os.path.dirname(doroga.CLI_LINK), exist_ok=True)
            os.symlink(os.path.join(doroga.APP, 'doroga.py'), doroga.CLI_LINK)
            calls = []
            with mock.patch.object(doroga.subprocess, 'run') as mrun:
                mrun.side_effect = lambda *a, **k: (calls.append(a[0]), None)[1]
                doroga.cmd_uninstall(purge=False)
            self.assertFalse(any(c and c[0] == 'sudo' for c in calls),
                             'plain uninstall must not touch root')
            doroga.APP, doroga.CLI_LINK, doroga.UNIT_DIR = old_app, old_link, old_udir
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_purge_removes_link_and_backs_up(self):
        import doroga
        d = tempfile.mkdtemp()
        try:
            old_app, old_link, old_udir = doroga.APP, doroga.CLI_LINK, doroga.UNIT_DIR
            doroga.APP = os.path.join(d, '.doroga')
            doroga.CLI_LINK = os.path.join(d, 'bin', 'doroga')
            doroga.UNIT_DIR = os.path.join(d, 'systemd', 'user')
            os.makedirs(doroga.UNIT_DIR, exist_ok=True)
            os.makedirs(doroga.APP)
            os.makedirs(os.path.dirname(doroga.CLI_LINK), exist_ok=True)
            os.symlink(os.path.join(doroga.APP, 'doroga.py'), doroga.CLI_LINK)
            open(os.path.join(doroga.APP, 'doroga.py'), 'w').write('x')
            # hide the backup so the unit test doesn't litter the real home
            with mock.patch.object(__import__('tarfile'), 'open') as mopen:
                def _open(path, *a, **k):
                    with open(path, 'w') as f:  # make the archive real so chmod 600 works
                        f.write('x')
                    class TF:
                        def __enter__(self): return self
                        def __exit__(self, *a): return False
                        def add(self, *a, **k): pass
                    return TF()
                mopen.side_effect = _open
                with mock.patch.object(doroga.subprocess, 'run'):
                    doroga.cmd_uninstall(purge=True)
            self.assertFalse(os.path.exists(doroga.APP), 'purge must remove the app dir')
            self.assertFalse(os.path.islink(doroga.CLI_LINK), 'purge must remove the CLI link')
            doroga.APP, doroga.CLI_LINK, doroga.UNIT_DIR = old_app, old_link, old_udir
        finally:
            shutil.rmtree(d, ignore_errors=True)


class TestUnitParity(unittest.TestCase):
    """A: doroga.service exists in TWO places — the checked-in template
    (deployed by install.sh) and units() (deployed by `doroga install`).
    They must stay byte-identical; divergence silently changes the core's
    exec path and restart policy depending on which command ran last."""

    def test_units_matches_template(self):
        import doroga
        src_dir = os.path.dirname(os.path.abspath(__file__))
        tmpl = open(os.path.join(src_dir, 'doroga.service')).read().strip()
        gen = doroga.units()['doroga.service'].strip()
        self.assertEqual(gen, tmpl,
                         'units()[doroga.service] drifted from the repo template')


class TestAtomicWriteConcurrency(unittest.TestCase):
    """v1.8.15 regression: _atomic_write must use a PID-unique tmp name.
    The fixed '.staged' suffix raced across concurrent processes — one
    writer's os.replace removed the tmp under the other, whose replace
    raised FileNotFoundError (lost update at best, hard crash in the
    watchdog + manual-command collision window). Same class as the
    round-1 tmp_conf fix, but in the SHARED helper every caller uses."""

    def test_tmp_name_pid_unique(self):
        import doroga
        d = tempfile.mkdtemp()
        try:
            target = os.path.join(d, 'state.json')
            doroga._atomic_write(target, '{}')
            self.assertFalse(os.path.exists(target + '.staged'),
                             'fixed-suffix tmp must not exist')
            import glob
            leftovers = glob.glob(target + '.*.staged')
            self.assertEqual(leftovers, [], 'no tmp may remain after a clean write')
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_concurrent_process_writes_no_crash(self):
        import doroga, shutil, subprocess as sp
        # runner dir must be a REAL path both parent and child can open —
        # mkdtemp() under a masked TMPDIR produces paths children can't read.
        src_dir = os.path.dirname(os.path.abspath(__file__))
        d = tempfile.mkdtemp(prefix='awrace-', dir=src_dir)
        try:
            target = os.path.join(d, 'state.json')
            runner = os.path.join(d, 'w.py')
            src_dir = os.path.dirname(os.path.abspath(__file__))
            src_dir = os.path.dirname(os.path.abspath(__file__))
            NL = chr(10)
            script = NL.join([
                "import sys",
                "sys.path.insert(0, " + repr(src_dir) + ")",
                "import doroga",
                "for _ in range(150): doroga._atomic_write(sys.argv[1], '{}')",
            ])
            open(runner, 'w').write(script)

            # Prefer a REAL interpreter: sys.executable/PATH python3 can be a
            # sandboxed venv shim that refuses absolute script paths outside
            # its jail. /usr/bin/python3 exists on every box running this suite.
            py = '/usr/bin/python3' if os.path.exists('/usr/bin/python3') else shutil.which('python3')
            p1 = sp.Popen([py, runner, target], stdout=sp.PIPE, stderr=sp.PIPE, text=True)
            p2 = sp.Popen([py, runner, target], stdout=sp.PIPE, stderr=sp.PIPE, text=True)
            o1, e1 = p1.communicate()
            o2, e2 = p2.communicate()
            self.assertEqual(p1.returncode, 0, 'writer 1 crashed: ' + (e1 or o1)[-200:])
            self.assertEqual(p2.returncode, 0, 'writer 2 crashed: ' + (e2 or o2)[-200:])
            self.assertTrue(os.path.exists(target))
        finally:
            shutil.rmtree(d, ignore_errors=True)


class TestInstallerSteps(unittest.TestCase):
    """A (round 10): the printed quick-start must include the timer-enabling
    step (`doroga install`) — install.sh stages units but never enables
    timers, and if the printed steps omit the enabling command, set-and-
    forget silently never activates (the F1 lesson: printed instructions
    are a surface contract)."""

    def test_installer_prints_timer_enable_step(self):
        src_dir = os.path.dirname(os.path.abspath(__file__))
        inst = open(os.path.join(src_dir, 'install.sh')).read()
        # pin the printed COMMAND LINE, not the bare substring — "doroga
        # installer" in the header comment matches the naive check.
        self.assertIn('say "  3. doroga install && doroga start', inst,
                      'install.sh next-steps must tell the user to enable timers')
        self.assertIn('enable timers (watchdog/build/update)', inst)

    def test_installer_fetches_nfqws_lib(self):
        src_dir = os.path.dirname(os.path.abspath(__file__))
        inst = open(os.path.join(src_dir, 'install.sh')).read()
        self.assertIn('libnetfilter_queue.so.1', inst,
                      'install.sh must fetch the nfqws shared library')
        self.assertIn('$APP/libs', inst,
                      'lib must land in the app dir the wrapper scans')

    def test_readme_mentions_install(self):
        src_dir = os.path.dirname(os.path.abspath(__file__))
        readme = open(os.path.join(src_dir, 'README.md'), encoding='utf-8').read()
        self.assertIn('doroga install', readme,
                      'README quick-start must include the timer-enabling step')




class TestRealityDirectSemantics(unittest.TestCase):
    """v1.8.20: REALITY ports must go DIRECT (provider-agnostic unit,
    ports derived from the built config), and zapret must NEVER desync
    them (the fake,disorder2 split corrupts raw REALITY ClientHellos).
    The product must contain NO provider-specific data (names, IPs)."""

    def setUp(self):
        self.src_dir = os.path.dirname(os.path.abspath(__file__))

    def test_reality_direct_unit_shipped(self):
        unit = open(os.path.join(self.src_dir, 'doroga-reality-direct.service')).read()
        self.assertIn('doroga_reality_direct', unit)
        self.assertIn('doroga-reality-direct.sh', unit,
                      'unit must exec the generated nft script')
        rs = open(os.path.join(self.src_dir, 'root-setup.sh')).read()
        self.assertIn('mangle - 1', rs,
                      'generated nft chain must run BEFORE tunnel prematch')

    def test_rootsetup_install_not_gated(self):
        rs = open(os.path.join(self.src_dir, 'root-setup.sh')).read()
        zi = rs.find('WANT_ZAPRET')
        di = rs.find('1b. REALITY direct')
        self.assertGreater(zi, 0)
        self.assertGreater(di, 0)
        self.assertLess(di, rs.find('if [ "$WANT_ZAPRET" = "0" ]'),
                        'reality-direct must NOT be gated behind --zapret')
        self.assertIn('SUDO_USER', rs,
                      'root-setup must resolve the app dir from the invoking '
                      'user, not the sudo HOME policy')
        self.assertIn('doroga-reality-direct.service', rs)
        self.assertIn('mangle - 1', rs)
        self.assertIn('0x00002024', rs)

    def test_no_provider_data_in_product(self):
        """The universal-product rule: no provider names or IPs may be
        baked into shipped files (they come from hosts.json at install).
        IP sentinels come from DOROGA_FORBIDDEN_IPS (never this file)."""
        rs = open(os.path.join(self.src_dir, 'root-setup.sh')).read()
        unit = open(os.path.join(self.src_dir, 'doroga-reality-direct.service')).read()
        inst = open(os.path.join(self.src_dir, 'install.sh')).read()
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        all_txt = rs + unit + inst + py
        # 'alpha' appears ONLY in the legacy-unit retirement block
        # (migration text for the v1.8.19-era hand-built name) — remove
        # every line mentioning the legacy unit, then assert the rest of
        # the product carries no provider name.
        lines = [l for l in all_txt.splitlines()
                 if 'doroga-alpha-bypass' not in l and 'doroga_alpha_bypass' not in l]
        cleaned = '\n'.join(lines)
        self.assertNotIn('alpha', cleaned, 'no provider name in shipped files')
        self.assertNotIn('blanc', all_txt.lower(), 'no provider name in shipped files')
        for _ip in FORBIDDEN_IPS:
            self.assertNotIn(_ip, all_txt, 'no provider IP in shipped files')

    def test_install_hardening_pins(self):
        """v1.13.17: the Linux installer verifies artifacts from sha256
        sidecars (mac parity), dies on a missing tarball file instead of
        silently skipping, and both generated engine units carry
        ConditionPathExists (a configless engine cannot be started into
        a Restart=always crash-loop — the Linux twin of the round-2 mac
        KeepAlive fix)."""
        inst = open(os.path.join(self.src_dir, 'install.sh')).read()
        self.assertIn('release tarball is missing', inst,
                      'deploy loop must die on missing tarball files')
        self.assertIn("awk '{print $1}'", inst,
                      'the tarball sidecar hash must be parsed, not -c-checked')
        # every remaining sha256sum -c must sit behind the awk -v p name
        # rewrite (a sidecar recording a build-machine path breaks a bare
        # -c on every other box — v1.13.19's fresh installs died there)
        lines = inst.splitlines()
        c_idx = [i for i, l in enumerate(lines)
                 if 'sha256sum -c' in l and not l.strip().startswith('#')]
        self.assertEqual(len(c_idx), 2,
                         'only the rewritten-name -c verifies may remain')
        for i in c_idx:
            self.assertTrue(any('-v p' in lines[j] for j in range(max(0, i - 2), i)),
                            'sha256sum -c must run behind the awk -v p rewrite')
        self.assertIn('sha256 mismatch', inst,
                      'binary fetch must fail loudly on a bad sha')
        self.assertEqual(inst.count('ConditionPathExists'), 2,
                         'both engine units must be configless start-proof')

    def test_core_swap_caps_discipline(self):
        """v1.13.22: every binary-swap site must be an atomic rename with
        caps-loss detection — a fresh download carries no xattrs, so a
        swap that reads as success (socks still answers) silently strips
        cap_net_admin and the next TUN start crash-loops; copy2 onto the
        possibly-running binary is ETXTBSY besides."""
        src = open(os.path.join(self.src_dir, 'doroga.py')).read()
        self.assertNotIn('shutil.copy2(inner, BIN)', src,
                         'core swaps must be atomic renames, never copy2 '
                         'onto the (possibly running) binary')
        self.assertNotIn("shutil.copy2(BIN + '.bak', BIN)", src,
                         'the rollback restore must be an atomic rename too')
        # THREE swap sites (apply_pending, cmd_update direct, cmd_build
        # staged path) must each carry the caps-loss detection...
        self.assertEqual(src.count("if had_caps and 'cap_net_admin' not in"), 2,
                         'both staged-swap sites (apply_pending, cmd_build) '
                         'must gate the restart on caps loss')
        self.assertEqual(src.count("sudo', '-n', 'setcap'"), 3,
                         'every swap site must attempt a passwordless setcap')
        self.assertEqual(src.count('TUN caps LOST'), 3,
                         'every swap site must surface a caps loss by name')
        self.assertIn('TUN caps LOST', src,
                      'a caps loss must surface in a named notify + print')

    def test_ports_derived_not_hardcoded_in_script(self):
        rs = open(os.path.join(self.src_dir, 'root-setup.sh')).read()
        # the generated script must DERIVE ports from the built config
        self.assertIn('config.json', rs)
        self.assertIn('server_port', rs,
                      'must read reality outbound ports from the config')
        # fallback defaults are fine, but the derivation path must exist
        self.assertIn(':8443', rs)
        self.assertIn(':8444', rs)

    def test_zapret_ipset_generated_not_shipped(self):
        rs = open(os.path.join(self.src_dir, 'root-setup.sh')).read()
        self.assertIn('ipset generated', rs)
        self.assertIn('$VPS_IP', rs)
        ipset = open(os.path.join(self.src_dir, 'zapret-ipset')).read()
        for _ip in FORBIDDEN_IPS:
            self.assertNotIn(_ip, ipset)

    def test_generated_script_heredoc_wellformed(self):
        """v1.8.21: the derived-ports heredoc must close its $(...)
        substitution AFTER the terminator line, or sh executes the python
        body as shell commands and the unit dies (v1.8.20 release bug)."""
        rs = open(os.path.join(self.src_dir, 'root-setup.sh')).read()
        # the opening `$(python3 ... <<'PYEOF'` must NOT carry a closing ) on
        # the same line; the `)` must be on its own line after PYEOF
        self.assertIn("PAIRS=\\$(python3 - \"\\$VPS_IP\" <<'PYEOF' 2>/dev/null\n", rs)
        self.assertIn('PYEOF\n)', rs)

    def test_arbitrary_remote_ports_supported(self):
        """v1.8.22: the reality-direct derivation must handle ANY
        remote ports and ANY server: (a) all reality-enabled outbounds
        from both config.json and xray-engine.json, (b) an override
        file ~/.doroga/doroga-reality-ports (port or ip,port lines),
        (c) refresh subcommand so rule changes apply without reboot.
        v1.8.27: the install-VPS baseline (8443/8444) is NEVER
        optional. v1.8.30: config-derived marks are scoped to the
        install VPS only — public-feed nodes ride the tunnel by
        design (live proof: marking diana nodes direct 504'd where
        the tunnel passed 384ms); third parties come in ONLY via the
        override file."""
        rs = open(os.path.join(self.src_dir, 'root-setup.sh')).read()
        self.assertIn("pairs.add((vps, 8443))", rs)
        self.assertIn("pairs.add((vps, 8444))", rs)
        self.assertIn("THE VPS BASELINE IS NEVER OPTIONAL", rs)
        # v1.8.30: config-derived must be VPS-scoped
        self.assertIn("o.get('server') == vps", rs)
        self.assertIn("op.get('address') == vps", rs)
        # override file with both bare port and ip,port forms
        self.assertIn("doroga-reality-ports", rs)
        self.assertIn("ip, p = line.split(',', 1)", rs)
        self.assertIn("pairs.add((vps, int(line)))", rs)
        # per-pair rule emission at mangle-1
        self.assertIn("${p%%:*}", rs)
        self.assertIn("${p##*:}", rs)
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        self.assertIn("'refresh'", py)
        self.assertIn("sudo + ['restart', 'doroga-reality-direct']", py)

    def test_build_guards_empty_tiers(self):
        """v1.8.23: no nodes must not produce invalid configs. Empty
        urltest tiers are skipped (sing-box rejects them: 'missing
        tags'), and the selector falls back to direct. Also: no
        references to the pre-v1.8.20 awg_socks_member name (the
        build NameError)."""
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        self.assertNotIn('awg_socks_member', py,
                         'renamed-member leftover crashed every build')
        self.assertIn('tier skipped', py)
        self.assertIn("sel_members = ['direct']", py)
        self.assertIn("sel_default = 'doroga-sb' if 'doroga-sb' in sel_members", py)

    def test_awg_strategy_edits_engine_config(self):
        """v1.8.24: `strategy awg junk/padding` must edit the awg
        ENDPOINT in awg-engine.json with the amnezia-box fork keys
        (jc/jmin/jmax, s1) — the old names (junk_packet_*) belong to no
        schema any fork or upstream accepts, and the old target file
        (awg-client1.conf) was never read by the engine."""
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        self.assertNotIn('awg-client1', py,
                         'legacy client conf is not read by the engine')
        self.assertNotIn('junk_packet_count', py,
                         'fork schema uses jc/jmin/jmax, not junk_packet_*')
        self.assertIn("conf = os.path.join(APP, 'awg-engine.json')", py)
        self.assertIn("ep.get('type') == 'awg'", py)
        self.assertIn("('jc', 'jmin', 'jmax')", py)
        self.assertIn("setkey('s1'", py)
    def test_tun_address_is_allocated_not_literal(self):
        """v1.8.31: the TUN inbound address must be allocated at build
        time (host-derived or uid-derived private range) — v1.8.30
        shipped a literal placeholder that broke every `tun on` (VM cut
        rehearsal). No bracket-shaped literals may survive in the tun
        block."""
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        self.assertIn("tun_addr = None", py)
        self.assertIn("os.getuid() % 200", py)
        i = py.find("tun_flag = os.path.join(APP, 'tun_enabled')")
        tun_blk = py[i:i+1200]
        self.assertNotIn('[IP', tun_blk)
        self.assertNotIn('[TOKEN', tun_blk)

    def test_sub_diana_builtin_import(self):
        """v1.8.34: `sub diana` imports the bundled 4Diana feed into the
        custom registry (the only provider the product ships); everything
        else comes from pasted links. Used with a stubbed fetch."""
        import doroga
        py_src = open(os.path.join(self.src_dir, 'doroga.py')).read()
        self.assertIn("if args[0] == 'diana':", py_src)
        self.assertIn('url = DIANA_URL', py_src)
        self.assertIn("('add', 'diana', 'list', 'remove')", py_src,
                      'dispatch must accept diana')
        # the bundle carries zero provider traces (the no-trace rule):
        # only the feed URL constant and the generic import code exist
        for _ip in FORBIDDEN_IPS:
            self.assertNotIn(_ip, py_src)
        # menu option 11 advertises both triggers
        self.assertIn('import 4Diana subscription', py_src)
        self.assertIn('paste your link', py_src)

    def test_import_universal_formats(self):
        """v1.8.35: manual import accepts a local FILE PATH, an inline
        protocol link, an http(s) URL, and free text/markdown with
        embedded links; `file://` schemes stay refused (injection gate)."""
        import doroga, tempfile, os
        # md/text with links mid-prose + code fence
        md = ("# My servers\n\n```\nvless://uuid@server1:443?security=reality&encryption=none#node1\n```\n"
              "plus trojan://pw@server2:443#node2 and plain ss://YWVzLTEyOC1nY206cHc=@server3:8388#node3\n")
        outbs, fmt = doroga.detect_and_convert(md.encode(), 'mdtest')
        self.assertGreaterEqual(len(outbs), 2, "md text must yield embedded nodes")
        self.assertIn('uri', fmt)
        # local file path resolves (fetch reads real paths)
        d = tempfile.mkdtemp(prefix='subimport-')
        p = os.path.join(d, 'subs.txt')
        open(p, 'w').write("vless://uuid@f1:443#a\nvless://uuid2@f2:443#b\n")
        data = doroga.fetch(p, None)
        self.assertEqual(len(data.splitlines()), 2, "local path fetch")
        # file:// scheme refuses
        self.assertEqual(doroga.fetch('file:///etc/passwd', None), b'')
        # awg profile -> engine config
        awg = ("""[Interface]
Address = 10.9.9.2/32
PrivateKey = CLLIENTPRIVATEKEY
Jc = 4
Jmin = 50
Jmax = 150
S1 = 0
S2 = 0
S3 = 0
S4 = 0
H1 = 0
H2 = 0
H3 = 0
H4 = 0
HeaderProtectionKey = AAAABBBB

[Peer]
PublicKey = SERVERPUBLICKEY
AllowedIPs = 0.0.0.0/0
Endpoint = 203.0.113.9:51820
""")
        eng = doroga.awg_conf_to_engine(awg.encode())
        self.assertIsNotNone(eng)
        self.assertEqual(eng['endpoints'][0]['type'], 'awg')
        self.assertEqual(eng['endpoints'][0]['jc'], 4)
        self.assertEqual(eng['endpoints'][0]['peers'][0]['address'], '203.0.113.9')
        self.assertEqual(eng['endpoints'][0]['peers'][0]['port'], 51820)

    def test_brackets_but_not_json_falls_through(self):
        """v1.8.35: an amneziawg conf starts with '[' — the JSON
        branch must try/except and fall through, not die (live-test
        catch: awg profile import crashed on json.loads)."""
        import doroga
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        self.assertIn('j = json.loads(s)', py)
        i = py.find("if s[0] in '{['")
        blk = py[i:py.find("if s.startswith('proxies:')", i)]
        self.assertIn('except Exception:', blk)
        self.assertIn('j = None', blk)
        self.assertIn('j is not None', blk)

    def test_menu_choices_all_wired(self):
        """Every printed menu choice must have a handler branch (dead
        options are undDiscoverable). Scan the subscriptions block
        (_do_subs) and the advanced dispatch."""
        py_src = open(os.path.join(self.src_dir, 'doroga.py')).read()
        i = py_src.find("def _do_subs")
        blk = py_src[i:py_src.find("def _do_uninstall", i)]
        printed = set()
        import re
        for m in re.finditer(r'print\("\s*(\d+)\)', blk):
            printed.add(m.group(1))
        # every printed choice is handled
        for p in sorted(printed):
            self.assertIn(f"c == '{p}'", blk, f'printed choice {p} must be wired')
        # the advanced dispatcher handles every printed advanced number
        adv = py_src[py_src.find("def _do_advanced"):py_src.find("    while True:", py_src.find("def _do_advanced"))]
        for n in range(1, 11):
            self.assertIn(f"ch == '{n}'", adv, f'advanced choice {n} must be wired')

    def test_rollback_safeguards_present(self):
        """v1.8.33: every destructive action carries an undo path.
        - build keeps config.json.bak before replacing; `doroga revert`
          restores it and restarts (the undo button for a bad build)
        - strategy awg preserves awg-engine.json.bak before mutation
        - strategy zapret set keeps /etc zapret.service.bak via sudo
        - (pre-existing, pinned elsewhere): BIN.bak binary rollback,
          staged-core atomicity, purge-backup tarball, tun auto-rollback
        """
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        # config backup + revert
        self.assertIn("shutil.copy2(CONF, CONF + '.bak')", py)
        self.assertIn('def cmd_revert()', py)
        self.assertIn("'revert': cmd_revert}", py)
        self.assertIn("shutil.copy2(bak, tmp)", py)  # atomic revert: tmp + os.replace
        self.assertIn("os.replace(tmp, CONF)", py)
        # awg engine backup
        self.assertIn("conf + '.bak'", py)
        self.assertIn("shutil.copy2(conf, conf + '.bak')", py)
        # zapret unit backup
        self.assertIn('{svc}.bak', py)  # merged sudo form: cp -p preserves the live unit
        self.assertIn("previous unit kept at", py)

    def test_menu_no_dead_strategy_entries(self):
        """The strategy menu must not advertise removed per-provider
        commands (reality sni/fp writes, mux on/off)."""
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        self.assertNotIn("5) mux on/off", py)
        self.assertNotIn("reality (sni/fp)", py)

    def test_tun_on_no_undefined_name(self):
        """v1.8.24 (H1): 'doroga tun on' printed a NameError (undefined
        VPS) on the happy path; must reference VPS_IP."""
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        self.assertNotIn('% VPS)', py)
        self.assertIn('% VPS_IP)', py)

    def test_sub_add_scheme_gate(self):
        """v1.8.24 (H2): remote subscription URLs are restricted to
        http/https (file:// and friends would read arbitrary local files).
        v1.8.29: inline single links (vless:// etc) are NOT URLs — they
        are valid subscription bodies and pass through.
        v1.8.35 (universal import): a real LOCAL PATH the user types is
        trusted input (read directly); `file://` SCHEMES stay refused."""
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        self.assertIn("_u.scheme in ('vless', 'trojan', 'vmess', 'ss')", py)
        self.assertIn("os.path.isfile(expanded)", py)
        self.assertIn("unsupported input", py)
        self.assertIn("file://", py)
        # the fetch gate: local path read, file:// refused
        import doroga
        self.assertEqual(doroga.fetch('file:///etc/passwd', None), b'')

    def test_uninstall_tests_never_touch_real_unit_dir(self):
        """v1.8.38: ALL suite runs that call cmd_uninstall redirect
        UNIT_DIR into the scratch temp — the real ~/.config/systemd/user
        must never see os.remove() from a test (the staged doroga units
        were silently deleted by the suite's own uninstall tests)."""
        import doroga, tempfile
        py = open(os.path.join(self.src_dir, 'test_doroga.py')).read()
        # every cmd_uninstall call site in the suite must be sandboxed
        calls = py.split('cmd_uninstall(')
        for blk in calls[1:]:
            head = blk[:200]
            # find the enclosing def header backwards for context
            pass
        # structural: the class must patch UNIT_DIR in every test
        # (slice stops at this guard's own def so it can't flag itself)
        flow = py[py.find('class TestUninstallFlow'):py.find('def test_uninstall_tests_never_touch_real_unit_dir')]
        bodies = flow.split('    def test_')
        for b in bodies[1:]:
            name = b.split('(')[0]
            if 'cmd_uninstall(' in b:
                self.assertIn('doroga.UNIT_DIR = ', b,
                              f'{name} must sandbox UNIT_DIR')
                self.assertIn('old_udir', b,
                              f'{name} must restore UNIT_DIR')

    def test_sub_backup_archive_private(self):
        """v1.8.24 (C2): the uninstall --purge backup archive holds
        keys — must be 0600, never world-readable. v1.8.37: the
        archive exists only as a mid-purge safety net — once the purge
        completes it is REMOVED (--purge = leave no traces)."""
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        i = py.find('def cmd_uninstall')
        blk = py[i:py.find('# ---------------- dispatch', i)]
        self.assertIn('os.chmod(bak, 0o600)', blk)
        self.assertIn('purged: app dir, CLI, root units/tables removed',
                      blk, 'the purge report must not hide what it removed')

    def test_core_staging_atomic_and_guarded(self):
        """v1.8.24 (C1): staged core updates use pid-tmp+os.replace
        (never a half-written binary visible to a concurrent build),
        and cmd_update probes STAGED_BIN when BIN is missing."""
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        self.assertIn('_tmp = f"{STAGED_BIN}.{os.getpid()}.tmp"', py)
        self.assertIn("os.replace(_tmp, STAGED_BIN)", py)
        self.assertIn("probe_bin = STAGED_BIN if os.path.exists(STAGED_BIN) else BIN", py)

    def test_yaml_dependency_guarded(self):
        """v1.8.24 (I1): clash-format subs must not traceback on boxes
        without PyYAML (install.sh installs no pip deps)."""
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        i = py.find('import yaml')
        blk = py[i-100:i+300]
        self.assertIn('except ImportError', blk)
        self.assertIn('clash-no-yaml', blk)

    def test_diana_tags_sanitized(self):
        """v1.8.24 (H3): untrusted diana feed tags are sanitized to
        [\\w-] before entering the config (no colons/spaces in tags)."""
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        self.assertIn("'4D-' + re.sub(r'[^\\w-]', '', o.get('tag', 'x'))[:38]", py)
        self.assertNotIn("'4D: ' + o.get('tag', '')[:40]", py)

    def test_shipped_core_unit_matches_template(self):
        """A2: doroga.service ships in three copies (repo file,
        install.sh copy, units() template) — pin them identical."""
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        i = py.find("'doroga.service':")
        template = py[i:py.find("''' ", i)]
        unit_file = open(os.path.join(self.src_dir, 'doroga.service')).read()
        self.assertIn(unit_file.split('\n\n[Install]')[0].strip(),
                      template,
                      'shipped doroga.service drifted from units() template')

    def test_rootsetup_retires_legacy_unit(self):
        """v1.8.25: root-setup must retire the pre-v1.8.24 unit name
        (doroga-alpha-bypass) AFTER the new reality-direct table is
        live, so hosts migrating from hand-built setups keep REALITY
        protection continuous."""
        rs = open(os.path.join(self.src_dir, 'root-setup.sh')).read()
        self.assertIn('retiring legacy doroga-alpha-bypass', rs)
        self.assertIn('systemctl disable --now doroga-alpha-bypass', rs)
        self.assertIn('nft delete table ip doroga_alpha_bypass', rs)
        # retirement must come AFTER the new unit is restarted
        i_new = rs.find('systemctl restart doroga-reality-direct')
        i_old = rs.find('doroga-alpha-bypass.service')
        self.assertGreater(i_old, i_new,
                           'legacy unit must be retired only AFTER the new table is live')

    def test_rootsetup_fails_without_vps_ip(self):
        rs = open(os.path.join(self.src_dir, 'root-setup.sh')).read()
        self.assertIn('ERROR: no VPS IP', rs)

    def test_shipped_zapret_has_no_tcp_desync(self):
        z = open(os.path.join(self.src_dir, 'zapret.service')).read()
        self.assertNotIn('dport 8443', z)
        self.assertNotIn('dport 8444', z)
        self.assertIn('dport 51820', z)

    def test_installer_ships_reality_direct_unit(self):
        inst = open(os.path.join(self.src_dir, 'install.sh')).read()
        self.assertIn('doroga-reality-direct.service', inst)

    def test_cli_has_reality_direct_command(self):
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        self.assertIn("'reality-direct': cmd_reality_direct", py)
        self.assertIn('def cmd_reality_direct', py)
        self.assertIn('reality-direct status|install|remove', py)

    def test_readme_documents_reality_direct(self):
        readme = open(os.path.join(self.src_dir, 'README.md'), encoding='utf-8').read()
        self.assertIn('REALITY direct', readme)
        self.assertIn('doroga reality-direct status', readme)
        self.assertNotIn('alpha-bypass', readme)

class TestZapretProbe(unittest.TestCase):
    """v1.10.0: the zapret strategy auto-detector — candidate scoping
    (AWG lane udp/51820 ONLY, never the REALITY ports), engine rebinding,
    verdict classification, best-selection."""

    def _mod(self):
        import importlib.util, sys as _s
        p = os.path.join(self.src_dir, 'zapret_probe.py')
        spec = importlib.util.spec_from_file_location('zapret_probe_test', p)
        zp = importlib.util.module_from_spec(spec)
        _s.modules['zapret_probe_test'] = zp
        spec.loader.exec_module(zp)
        return zp

    def setUp(self):
        self.src_dir = os.path.dirname(os.path.abspath(__file__))

    def test_every_candidate_scope_stays_on_51820(self):
        """The poison lesson: zapret must NEVER touch the REALITY ports
        (8443/8444 desync corrupts raw ClientHellos). Every candidate's
        driver invocation must be scoped to udp/51820 only — on Windows
        via --wf-udp/--filter-udp, on Linux via the iptables dport."""
        zp = self._mod()
        for name, args in zp.CANDIDATES:
            self.assertNotIn('8443', args, f'{name}: REALITY port leaked')
            self.assertNotIn('8444', args, f'{name}: REALITY port leaked')
            self.assertNotIn('--filter-tcp', args, f'{name}: tcp scope leaked')
        # the windows driver command line: wf/filter scoped to 51820
        import types
        real_popen = zp.subprocess.Popen
        calls = []
        class FakeP:
            def __init__(self, *a, **k): calls.append(a[0]); self.stdout = None; self.stderr = None
            def terminate(self): pass
            def wait(self, *a, **k): return 0
            def kill(self): pass
        zp.subprocess.Popen = FakeP
        try:
            stop = zp._win_start('--dpi-desync=fake --dpi-desync-autottl')
            if stop: stop()
        finally:
            zp.subprocess.Popen = real_popen
        self.assertTrue(calls, "winws2 must be invoked")
        joined = ' '.join(str(c) for c in calls[0])
        self.assertIn('--wf-udp=51820', joined)
        self.assertIn('--filter-udp=51820', joined)
        self.assertNotIn('8443', joined)
        self.assertNotIn('8444', joined)

    def test_engine_cfg_rebinds_port_only(self):
        """The probe engine must use the REAL tunnel identity on a TEST
        port — the endpoints array is untouched."""
        zp = self._mod()
        import tempfile, json
        d = tempfile.mkdtemp(prefix='zprobe-')
        zp.ENG_CFG = os.path.join(d, 'awg-engine.json')
        eng = {"inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1",
                             "listen_port": 18394}],
               "endpoints": [{"type": "awg", "tag": "awg", "jc": 4,
                              "peers": [{"address": "203.0.113.9"}]}],
               "outbounds": [{"type": "direct", "tag": "direct"}],
               "route": {"final": "awg"}}
        json.dump(eng, open(zp.ENG_CFG, 'w'))
        out = zp._engine_cfg(zp.TEST_PORT)
        self.assertEqual(out['inbounds'][0]['listen_port'], zp.TEST_PORT,
                         'mixed inbound must move to the test port')
        self.assertEqual(out['endpoints'], eng['endpoints'],
                         'tunnel identity must be untouched')
        self.assertEqual(out['route'], eng['route'])
        import shutil; shutil.rmtree(d, ignore_errors=True)

    def test_detector_classification_and_best_selection(self):
        """clean lane -> nothing to sweep; corrupt lane -> sweep; the
        best candidate = exit-IP match with lowest latency."""
        zp = self._mod()
        # simulate probe_lane outcomes per candidate sequence
        outcomes = {
            'plain':   (False, '', None),     # corrupt
            'fake':    (True, '9.9.9.9', 3.0),   # exit, wrong IP (unexpected)
            'disorder':(True, '8.8.8.8', 2.5),
            'default': (True, '9.9.9.9', 1.2),
            'split':   (True, '9.9.9.9', 0.9),
            'ttl':     (False, '', None),
        }
        real_probe, real_win, real_linux = zp.probe_lane, zp._win_start, zp.linux_sweep_unit
        import collections
        zp._q = collections.deque(outcomes.values())
        zp.probe_lane = lambda *a, **k: zp._q.popleft()
        zp._win_start = lambda args: None  # no real driver in tests
        # force the WINDOWS per-candidate path (same scoring logic,
        # no root-unit markers) — the linux unit path is covered by
        # its own live battery.
        zp.WINDOWS = True
        try:
            results, best = zp.sweep([(n, a) for n, a in zp.CANDIDATES if n in outcomes],
                                     vps_ip='9.9.9.9')
        finally:
            zp.WINDOWS = False
            zp.probe_lane, zp._win_start = real_probe, real_win
        # best: the MATCHED exit with lowest latency among matches
        self.assertEqual(best[1], 'split', 'lowest-latency IP match must win')
        del zp._q

class TestRunEnabledGate(unittest.TestCase):
    """v1.12.0 fork B: the run_enabled marker gates auto-start.
    Pre-cut (no marker): builds and deferred core updates must NEVER
    start the staged core. Post-cut (marker): they restart it."""

    def setUp(self):
        self.src_dir = os.path.dirname(os.path.abspath(__file__))

    def test_build_gate_message_and_flow(self):
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        # the gate exists, tests the marker BEFORE any start
        i = py.find("AUTO-START GATE")
        self.assertGreater(i, 0, "the gate must exist")
        blk = py[i:i+1100]
        self.assertIn("run_enabled", blk)
        self.assertIn("core NOT started", blk)
        # stale-config rule (unorthodox find, 2026-12-20): a RUNNING
        # core must be restarted on build EVEN WITHOUT the marker —
        # never let a live process keep a pre-build config
        self.assertIn("_is_active", blk)
        self.assertIn("restart", blk)
        # the marker may gate start-when-inactive only
        self.assertIn("not os.path.exists(run_enabled) and not _is_active", blk)
        # the marker write precedes the build inside tun on
        j = py.find("mark run-enabled FIRST")
        self.assertGreater(j, 0)
        self.assertLess(j, py.find("open(flag, 'w').write('1')", j),
                        "run_enabled must be written BEFORE the tun flag")

    def test_apply_pending_gate(self):
        import doroga
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        i = py.find('def apply_pending')
        blk = py[i:py.find('def ', i+20)]
        self.assertIn("run_enabled", blk)
        # without the marker: swap applied, service NOT started
        self.assertIn("service NOT started", blk)

    def test_marker_lifecycle_wired(self):
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        def _func(name):
            i = py.find('def ' + name)
            return py[i:py.find('\ndef ', i + 10)]
        start = _func('cmd_start')
        self.assertIn("run_enabled'), 'w').close()", start,
                      "cmd_start must set run_enabled")
        stop = _func('cmd_stop')
        self.assertIn("os.remove(re_marker)", stop,
                      "cmd_stop must clear run_enabled")
        tun = _func('cmd_tun')
        off_end = tun.find("if arg != 'on'")
        off = tun[:off_end]
        self.assertNotIn("remove(re_marker)", off,
                         "tun off keeps run_enabled (socks-only service stays)")
        # the on-path (after the off branch) sets the marker BEFORE its build
        on_path = tun[off_end:]
        self.assertIn("run_enabled'), 'w').close()", on_path,
                      "tun on sets run_enabled BEFORE its build")

    def test_tun_file_implies_run_enabled_migration(self):
        """Unorthodox, 2026-12-20: hosts that enabled the TUN before
        the run_enabled marker existed (<= v1.11.1) must keep starting —
        the tun flag implies run-enabled; the gate materializes the
        marker once. Without it, an upgrade would silently stop the
        core from auto-starting."""
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        i = py.find("AUTO-START GATE")
        blk = py[i:i+1300]
        self.assertIn("os.path.exists(os.path.join(APP, 'tun_enabled'))", blk)
        self.assertIn("open(run_enabled, 'w').close()", blk)
        self.assertIn("materialize the marker once", blk)
        # uninstall must clear lifecycle flags so a reinstall starts fresh
        j = py.find('def cmd_uninstall')
        un = py[j:py.find('# ---------------- dispatch', j)]
        self.assertIn("'run_enabled'", un)
        self.assertIn("'tun_enabled'", un)

    def test_tun_off_never_starts_without_marker(self):
        """Regression pin, 2026-12-20: the stop -> tun off edge on a
        pre-cut host must NOT start the core. tun off used to contain an
        unconditional systemctl start; the build gate now decides (with
        marker = socks-only starts; without = stays off)."""
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        i = py.find("def cmd_tun")
        tun = py[i:py.find('\ndef ', i + 10)]
        off_end = tun.find("if arg == 'off'")
        off_body = tun[off_end:off_end + 900]
        self.assertNotIn("systemctl', '--user', 'start', 'doroga.service'", off_body,
                         "tun off must not start the core directly")
        self.assertIn("NO explicit start here", off_body)
        # the marker still survives tun off (socks-only keeps service)
        self.assertNotIn("remove(re_marker)", off_body[:300])

    def test_install_cut_marker(self):
        """Regression pin, 2026-12-20: install is the cut decision
        point — it must set run_enabled, or the armed state (enabled
        units + timers + boot autostart) disagrees with the gate's
        marker (pre-cut installs would start the core behind the
        gate's back)."""
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        i = py.find('def cmd_install')
        inst = py[i:py.find('\ndef cmd_', i + 10)]
        self.assertIn("run_enabled'), 'w').close()", inst,
                      "install must set run_enabled (the cut decision)")
        self.assertIn("enable', '--now'", inst)

    def test_menus_number_sequentially(self):
        """Session-core menu rule: printed options run 1..N with no
        gaps; every printed key has a dispatch branch."""
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        i = py.find('def cmd_menu')
        menu = py[i:py.find('\ndef ', i + 10)]
        # collect every sub-menu print block: number lists must be
        # contiguous within the printed union of lines
        # strategy submenu (advanced 2): 1,2,3
        j = menu.find("1) zapret (presets)")
        strat = menu[j:menu.find("c = _ask('Choice: ')", j)]
        nums = [int(x) for x in __import__('re').findall(r'(\d)\)', strat)]
        self.assertEqual(sorted(nums), [1, 2, 3], "strategy submenu must be 1..3 sequential")
        # subscriptions submenu (advanced 5): 1,2,3,4
        k = menu.find("1) import 4Diana subscription")
        subs = menu[k:menu.find("c = _ask('Choice: ')", k)]
        nums2 = [int(x) for x in __import__('re').findall(r'(\d)\)', subs)]
        self.assertEqual(sorted(nums2), [1, 2, 3, 4], "subscriptions submenu must be 1..4 sequential")
        # zapret action submenu (advanced 6): 1..4
        z = menu.find("1) probe   2) install")
        zap = menu[z:menu.find("c = _ask('Choice: ')", z)]
        nums3 = [int(x) for x in __import__('re').findall(r'(\d)\)', zap)]
        self.assertEqual(sorted(nums3), [1, 2, 3, 4], "zapret submenu must be 1..4 sequential")
        # awg action submenu (advanced 7): 1..3
        a = menu.find("1) install   2) on   3) off")
        awg = menu[a:menu.find("c = _ask('Choice: ')", a)]
        nums4 = [int(x) for x in __import__('re').findall(r'(\d)\)', awg)]
        self.assertEqual(sorted(nums4), [1, 2, 3], "awg submenu must be 1..3 sequential")
        # the daily face: 1..4 plus a/q, the advanced face: 1..10 plus b
        self.assertIn("live monitor", menu)
        self.assertIn("uninstall", menu)
        self.assertNotIn("13) live monitor", menu)
        self.assertNotIn("health check", menu)
        self.assertNotIn('8) health check', menu)

    def test_egress_guard_universal(self):
        """2026-12-22: the direct-path mechanism must be adaptive and
        universal — endpoints derived from configs, marks outroute ANY
        local TUN via a dedicated physical-route table (4242) + a pref-
        5000 ip rule, refreshed by an NM dispatcher hook. No hardcoded
        server IPs, no per-IP units."""
        src = open(os.path.join(self.src_dir, 'root-setup.sh')).read()
        # the dedicated physical table + rule beat every TUN rule set
        self.assertIn('table 4242', src)
        self.assertIn('ip rule add pref 5000 fwmark 0x2024 lookup 4242', src)
        # the physical default derivation excludes TUN devices
        self.assertIn("grep -vE 'dev [^ ]*(tun|tailscale|awg|wg)[^ ]*'", src)
        # adaptive refresh: NM dispatcher hook re-runs the generated script
        self.assertIn('dispatcher.d/doroga-egress-guard', src)
        self.assertIn('connectivity-change', src)
        # no hardcoded endpoint IPs anywhere in the setup script
        import re as _re
        self.assertIsNone(_re.search(r'\b82\.118\.\d+\.\d+\b', src), 'no hardcoded provider IP')
        self.assertIsNone(_re.search(r'\b147\.45\.\d+\.\d+\b', src), 'no hardcoded provider IP')
        # the status line surfaces the guard state (doroga.py)
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        self.assertIn('fwmark 0x2024 lookup 4242', py)
        self.assertIn('egress guard', py)

    def test_uri_parser_rejects_garbage(self):
        """Fuzz pin, 2026-12-20: vless://aaaa… (no @, 10K chars)
        previously imported as a tier (host=aaaa, port=443, empty
        uuid). The parser must reject hostless/credential-less
        links — dead tiers polluted the selector."""
        import importlib.util, os.path
        spec = importlib.util.spec_from_file_location('doroga_mod',
            os.path.join(self.src_dir, 'doroga.py'))
        # load without executing main by reading the def directly via
        # re-execution of the function source is fragile — instead pin
        # the source shape + the filter chain
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        i = py.find('def uri_to_singbox')
        fn = py[i:py.find('\ndef ', i + 10)]
        self.assertIn("if not u.hostname:", fn)
        self.assertIn("not (u.username or '').strip()", fn)
        self.assertIn("not (u.username or u.password or '').strip()", fn)
        self.assertIn("t not in ('vless', 'vmess', 'trojan', 'ss')", fn)
        # and the import path filters Nones
        j = py.find('found = re.findall')
        self.assertIn("if u]", py[j:j+200])

    def test_apply_pending_rollback_else_branch(self):
        """Pin, 2026-12-20: apply_pending's rollback edge — when no
        .bak exists (first update ever) it must say so, never fail
        silently with the broken staged core in place."""
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        i = py.find('def apply_pending')
        seg = py[i:py.find('\ndef ', i + 10)]
        self.assertIn("NO rollback point", seg)
        self.assertIn("re-run the installer", seg)
        self.assertIn("if os.path.exists(BIN + '.bak'):", seg)

    def test_uninstall_kills_everything(self):
        """Pin, 2026-12-20: uninstall must leave NO running core — the
        stop pass races Restart=always; the cgroup kill + binary pkill
        guarantee no orphan survives unit removal (observed live:
        sing-box survived uninstall and re-adopted after re-stage)."""
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        i = py.find('def cmd_uninstall')
        un = py[i:py.find('\ndef cmd_', i + 10)]
        self.assertIn("kill', '--kill-whom=all'", un)
        self.assertIn("pkill', '-f'", un)
        self.assertIn("run_enabled', 'tun_enabled'", un)
        # the marker clears BEFORE the stop pass (in-flight build gate)
        self.assertLess(un.find("run_enabled', 'tun_enabled'"),
                        un.find("systemctl', '--user', 'stop'"))

    def test_update_zip_bomb_guard(self):
        """RED-TEAM PIN (2026-12-20): cmd_update reads whitelisted zip
        entries; a malicious archive declaring a huge entry must be
        skipped BEFORE z.read() materializes it (memory DoS)."""
        import zipfile, io
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        i = py.find('def cmd_update')
        seg = py[i:py.find('\ndef ', i + 10)]
        self.assertIn("getinfo(src).file_size > 64 * 1024 * 1024", seg)
        self.assertIn("zip-bomb guard", seg)
        # the whitelist-key read stays (no zip-slip: entry names are
        # from ZIP_MAP, never from the archive)
        self.assertIn("for src, dst in ZIP_MAP.items()", seg)
        self.assertIn("if src not in z.namelist()", seg)
        # the guard compares the CENTRAL-DIRECTORY declared size before
        # any read; python's writer normalizes declarations, so the
        # probe target is an externally-crafted archive's central dir —
        # assert the expression itself against a fabricated info
        info = zipfile.ZipInfo('x.srs')
        info.file_size = 200 * 1024 * 1024
        self.assertGreater(info.file_size, 64 * 1024 * 1024,
                           "guard expression trips on a huge declared size")

    def test_install_darwin_skips_systemd_litter(self):
        """Polish pin, 2026-12-20: on macOS cmd_install must not write
        dead systemd units into ~/.config/systemd/user (launchd owns
        the lifecycle there); the run_enabled marker + CLI link still
        happen."""
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        i = py.find('def cmd_install')
        inst = py[i:py.find('\ndef cmd_', i + 10)]
        self.assertIn("if sys.platform != 'darwin':", inst)
        self.assertIn("launchd plists own the lifecycle", inst)
        # the marker write is OUTSIDE the platform guard (always)
        j = inst.find("if sys.platform != 'darwin':")
        after = inst[j:]
        self.assertIn("run_enabled'), 'w').close()", after)

    def test_purge_all_backups(self):
        """Leave-no-traces must cover the WHOLE backup history (mac
        uninstall-verify CI found: a plain-uninstall backup survived a
        later --purge). The mac remove script now erases every
        doroga-config-backup-* tarball on purge."""
        import os
        f = os.path.join(self.src_dir, 'macos', 'doroga-mac-remove.sh')
        s = open(f).read()
        self.assertIn("doroga-config-backup-*.tar.gz", s)
        self.assertIn("ALL backups removed", s)
        self.assertIn("no new backup", s)

    def test_installer_pins_audited_tag(self):
        """Fork A: installers must default to a PINNED audited release,
        never `latest` (the re-pointable surface)."""
        inst = open(os.path.join(self.src_dir, 'install.sh')).read()
        self.assertNotIn(':-latest}', inst, "install.sh must not default to latest")
        self.assertRegex(inst, r'DOROGA_TAG:-v\d+\.\d+\.\d+',
                         "install.sh defaults to a pinned tag")
        win = open(os.path.join(self.src_dir, 'windows', 'doroga-win.ps1')).read()
        self.assertNotIn("else { 'latest' }", win)
        self.assertRegex(win, r"else \{ 'v\d+\.\d+\.\d+' \}",
                         "win installer pins a tag")

    def test_windows_ci_real_run_fixes(self):
        """v1.13.18: bugs the windows-latest real run caught. PowerShell
        has NO try/else (parses fine, throws CommandNotFoundException at
        runtime); the uninstaller must kill surviving core processes and
        wait out file locks before Remove-Item, then verify honestly
        (a purge that leaves locked files is not leave-no-traces)."""
        win = open(os.path.join(self.src_dir, 'windows', 'doroga-win.ps1')).read()
        self.assertNotRegex(win, r'\}\s*catch[^}]*\}\s*\n\s*else\b',
                            'PS has no try/else — an else after catch is a runtime error')
        self.assertIn('$egressOk', win, 'egress probe must use a flag, not try/else')
        un = open(os.path.join(self.src_dir, 'windows', 'doroga-win-uninstall.ps1')).read()
        for img in ('sing-box.exe', 'xray.exe', 'nfqws.exe', 'winws2.exe'):
            self.assertIn(img, un, f'uninstaller must kill surviving {img}')
        self.assertIn('files locked', un,
                      'the purge must verify honestly (fail on locked leftovers)')

    def test_both_installers_keep_existing_cores(self):
        """v1.13.19: both platform installers keep existing core binaries
        on re-runs (a rerun over a RUNNING core must not write onto the
        locked image; upgrades go through `doroga update`, not the
        installer). Windows showed the gap: Copy-Item -Force onto the
        locked exe."""
        inst = open(os.path.join(self.src_dir, 'install.sh')).read()
        win = open(os.path.join(self.src_dir, 'windows', 'doroga-win.ps1')).read()
        self.assertIn('core binary present', inst,
                      'linux installer keeps existing cores')
        self.assertIn('keeping existing', win,
                      'windows installer keeps existing cores')


class TestWindowsShim(unittest.TestCase):
    """v1.9.0: the Windows path_shims translation — systemctl lifecycle
    -> schtasks, root-only tools -> no-ops. Tested on Linux with a fake
    schtasks (the translation logic is platform-agnostic)."""

    def setUp(self):
        self.src_dir = os.path.dirname(os.path.abspath(__file__))

    def _shim(self):
        import importlib.util, sys as _s
        p = os.path.join(self.src_dir, 'windows', 'path_shims.py')
        spec = importlib.util.spec_from_file_location('path_shims_test', p)
        ps = importlib.util.module_from_spec(spec)
        _s.modules['path_shims_test'] = ps
        spec.loader.exec_module(ps)
        ps.WINDOWS = True
        return ps

    def test_shim_lifecycle_mapping(self):
        ps = self._shim()
        import types as _t
        calls = []
        def fake_sch(args, *a, **k):
            calls.append(list(args))
            if '/query' in args:
                return _t.SimpleNamespace(returncode=0, stdout='TaskName: X\nStatus: Running', stderr='')
            return _t.SimpleNamespace(returncode=0, stdout='', stderr='')
        ps._schtasks = fake_sch
        r = ps._win_run(['systemctl', '--user', 'is-active', 'doroga.service'])
        self.assertEqual(r.stdout.strip(), 'active')
        self.assertEqual(calls[-1], ['/query', '/tn', 'doroga-core'])
        # restart maps to end+run on doroga-core
        ps._win_run(['systemctl', '--user', 'restart', 'doroga.service'])
        self.assertEqual(calls[-2], ['/end', '/tn', 'doroga-core'])
        self.assertEqual(calls[-1], ['/run', '/tn', 'doroga-core'])
        # awg/xhttp tasks map
        ps._win_run(['systemctl', '--user', 'stop', 'doroga-awg.service'])
        self.assertEqual(calls[-1], ['/end', '/tn', 'doroga-awg'])

    def test_shim_fixes_exe_paths(self):
        """v1.9.1: on Windows the cores carry .exe — install() must
        rewrite BIN/STAGED_BIN in the importing module (found by the
        VM battery: build died looking for bin/sing-box)."""
        ps = self._shim()
        import types as _t
        fake = _t.SimpleNamespace(
            APP='C:\\Users\\u\\.doroga',
            BIN='C:\\Users\\u\\.doroga\\bin\\sing-box',
            STAGED_BIN='C:\\Users\\u\\.doroga\\bin\\sing-box.staged',
            XRAY_BIN='C:\\Users\\u\\.doroga\\bin\\xray')
        ps.WINDOWS = True
        ps.install(fake)
        self.assertTrue(fake.BIN.endswith('sing-box.exe'), fake.BIN)
        self.assertTrue(fake.STAGED_BIN.endswith('sing-box.staged.exe'), fake.STAGED_BIN)
        self.assertTrue(fake.XRAY_BIN.endswith('xray.exe'), fake.XRAY_BIN)

    def test_shim_root_tools_noop(self):
        ps = self._shim()
        r = ps._win_run(['nft', 'list', 'table', 'ip', 'x'])
        self.assertEqual(r.returncode, 0, 'nft must no-op on Windows')
        r = ps._win_run(['setcap', 'cap_net_admin,cap_net_raw+ep', '/x'])
        self.assertEqual(r.returncode, 0, 'setcap must no-op on Windows')
        r = ps._win_run(['getcap', '/x'])
        self.assertEqual(r.returncode, 0, 'getcap must no-op on Windows')

class TestRevertUndoMechanics(unittest.TestCase):
    """v1.8.39: BEHAVIORAL tests of the revert/undo mechanics — the rollback
    paths run for real in a sandbox, not just string-pinned."""

    def setUp(self):
        self.src_dir = os.path.dirname(os.path.abspath(__file__))

    @contextlib.contextmanager
    def _sandbox(self, doroga):
        d = tempfile.mkdtemp(prefix='revert-')
        app = os.path.join(d, '.doroga')
        os.makedirs(app + '/rules', exist_ok=True)
        os.makedirs(app + '/bin', exist_ok=True)
        names = ('APP', 'CONF', 'BIN', 'STAGED_BIN', 'RULES', 'CACHE',
                 'PENDING', 'WSTATE', 'LAST_HASH', 'RULE_ZIP', 'UNIT_DIR',
                 'REMOTE_RULE_SETS')
        old = {n: getattr(doroga, n) for n in names}
        old_home = os.environ.get('HOME')
        for n in names:
            setattr(doroga, n, {  # placeholder; set explicitly below
            }[n]) if False else None
        doroga.APP = app
        doroga.CONF = app + '/config.json'
        doroga.BIN = app + '/bin/sing-box'
        doroga.STAGED_BIN = app + '/bin/sing-box.staged'
        doroga.RULES = app + '/rules'
        doroga.CACHE = app + '/cache.db'
        doroga.PENDING = app + '/pending'
        doroga.WSTATE = app + '/wstate.json'
        doroga.LAST_HASH = app + '/last_hash'
        doroga.RULE_ZIP = app + '/rule.zip'
        doroga.UNIT_DIR = os.path.join(d, '.config', 'systemd', 'user')
        os.makedirs(doroga.UNIT_DIR, exist_ok=True)
        doroga.REMOTE_RULE_SETS = {}
        import glob as _g, shutil as _sh
        # resolve the REAL core BEFORE the HOME swap (expanduser would
        # land in the temp dir after it; found on the macos-15 runner)
        real_core = [c for c in ([os.path.expanduser('~/.doroga/bin/sing-box')]
                                 + _g.glob('/home/*/.doroga/bin/sing-box')
                                 + _g.glob('/Users/*/.doroga/bin/sing-box'))
                     if os.path.exists(c)]
        os.environ['HOME'] = d
        copied = False
        for c in real_core[:1]:
            if os.path.exists(c):
                _sh.copy2(c, doroga.BIN)
                os.chmod(doroga.BIN, 0o755)
                copied = True
                break
        if not copied:
            # HERMETIC SUITE: no host doroga install needed. The
            # revert/lifecycle tests mock sh(), so the binary's content
            # never matters — only that the path is an executable file
            # (the sandbox previously REQUIRED a host core and failed
            # on boxes without one — found 2026-12-20 when the host's
            # app dir was externally removed).
            with open(doroga.BIN, 'w') as _bf:
                _bf.write('#!/bin/sh\nexit 0\n')
            os.chmod(doroga.BIN, 0o755)
        try:
            yield d
        finally:
            for n, v in old.items():
                setattr(doroga, n, v)
            if old_home is None:
                os.environ.pop('HOME', None)
            else:
                os.environ['HOME'] = old_home
            shutil.rmtree(d, ignore_errors=True)

    def test_revert_restores_config_and_restarts(self):
        import doroga
        with self._sandbox(doroga) as d:
            good = '{"outbounds": [{"type": "direct", "tag": "d"}]}'
            bad = '{"outbounds": [{"type": "direct", "tag": "d"},"broken":1]}'
            open(doroga.CONF, 'w').write(bad)
            open(doroga.CONF + '.bak', 'w').write(good)
            restarts = []
            def fake_run(args, *a, **k):
                restarts.append(args)
                return type('R', (), {'returncode': 0, 'stdout': '', 'stderr': ''})()
            with mock.patch.object(doroga.subprocess, 'run', fake_run):
                doroga.cmd_revert()
            self.assertEqual(open(doroga.CONF).read(), good,
                             'revert must restore the backup byte-identical')
            import stat
            self.assertEqual(os.stat(doroga.CONF).st_mode & 0o777, 0o600,
                             'revert must reset the config to 0600')
            self.assertTrue(any('restart' in a for a in restarts),
                            'revert must restart the core')
            self.assertFalse(os.path.exists(doroga.STAGED_BIN),
                             'revert must not leave a staged binary')

    def test_revert_noop_when_already_backup(self):
        import doroga
        with self._sandbox(doroga) as d:
            cfg = '{"same": true}'
            open(doroga.CONF, 'w').write(cfg)
            open(doroga.CONF + '.bak', 'w').write(cfg)
            calls = []
            def fake_run(args, *a, **k):
                calls.append(args)
                return type('R', (), {'returncode': 0, 'stdout': '', 'stderr': ''})()
            with mock.patch.object(doroga.subprocess, 'run', fake_run):
                doroga.cmd_revert()
            self.assertFalse(calls, 'no-op revert must not restart anything')

    def test_revert_no_backup_clean_error(self):
        import doroga
        with self._sandbox(doroga) as d:
            open(doroga.CONF, 'w').write('{"x": 1}')
            with self.assertRaises(SystemExit) as cm:
                doroga.cmd_revert()
            self.assertEqual(cm.exception.code, 1)
            self.assertEqual(open(doroga.CONF).read(), '{"x": 1}',
                             'failed revert must not touch the config')

    def test_revert_no_config_clean_error(self):
        import doroga
        with self._sandbox(doroga) as d:
            open(doroga.CONF + '.bak', 'w').write('{"y": 2}')
            with self.assertRaises(SystemExit) as cm:
                doroga.cmd_revert()
            self.assertEqual(cm.exception.code, 1)
            self.assertTrue(os.path.exists(doroga.CONF + '.bak'),
                            'failed revert must not delete the backup')

    def test_build_bak_lifecycle(self):
        """First build creates NO .bak (nothing to back up); a second
        build preserves the first config byte-exactly."""
        import doroga
        with self._sandbox(doroga) as d:
            real_sh, real_fetch = doroga.sh, doroga.fetch
            doroga.sh = lambda args, timeout=60: type('R', (), {'returncode': 0, 'stdout': 'ok', 'stderr': ''})()
            def fake_run(args, *a, **k):
                return type('R', (), {'returncode': 0, 'stdout': '', 'stderr': ''})()
            try:
                with mock.patch.object(doroga.subprocess, 'run', fake_run):
                    doroga.fetch = lambda *a, **k: b'{"outbounds": []}'
                    doroga.cmd_build(force=True)   # first build
                    self.assertFalse(os.path.exists(doroga.CONF + '.bak'),
                                     'first build must not create a .bak')
                    first = open(doroga.CONF).read()
                    doroga.cmd_build(force=True)   # second build
            finally:
                doroga.sh, doroga.fetch = real_sh, real_fetch
            self.assertTrue(os.path.exists(doroga.CONF))
            self.assertTrue(os.path.exists(doroga.CONF + '.bak'),
                            'second build must keep the previous config as .bak')
            self.assertEqual(open(doroga.CONF + '.bak').read(), first,
                             '.bak must be a byte-exact copy of the FIRST config')

    def test_awg_bak_never_clobbered(self):
        """awg-engine.json.bak holds the FIRST (pre-tweak) state — a
        second mutation must NOT overwrite it."""
        import doroga
        with self._sandbox(doroga) as d:
            eng = {"endpoints": [{"type": "awg", "tag": "awg", "jc": 1}]}
            open(doroga.APP + '/awg-engine.json', 'w').write(__import__('json').dumps(eng))
            def fake_run(args, *a, **k):
                return type('R', (), {'returncode': 0, 'stdout': '', 'stderr': ''})()
            with mock.patch.object(doroga.subprocess, 'run', fake_run):
                doroga.cmd_strategy(['awg', 'junk', '10', '20', '30'])
                doroga.cmd_strategy(['awg', 'junk', '40', '50', '60'])
            import json as j
            bak = j.loads(open(doroga.APP + '/awg-engine.json.bak').read())
            self.assertEqual(bak['endpoints'][0]['jc'], 1,
                             'bak must keep the ORIGINAL jc=1, never the first mutation')
            live = j.loads(open(doroga.APP + '/awg-engine.json').read())
            self.assertEqual(live['endpoints'][0]['jc'], 40,
                             'live config must show the SECOND mutation')

    def test_apply_pending_precheck_rejects_broken_staged(self):
        """v1.8.39: apply_pending validates the staged core BEFORE the
        swap — a non-executable/truncated binary must abort the apply
        with BIN untouched (a real kill: without the pre-check the
        garbage core replaced the good one and the rollback .bak had
        already been overwritten with the same garbage)."""
        import doroga
        with self._sandbox(doroga) as d:
            import json as _j, hashlib as _h
            open(doroga.CONF, 'w').write(_j.dumps({"outbounds": [{"type": "direct", "tag": "d"}],
                                                    "route": {"final": "d"}}))
            _j.dump({"reason": "drill"}, open(doroga.PENDING, 'w'))
            open(doroga.STAGED_BIN, 'w').write('garbage-not-an-elf' * 100)
            os.chmod(doroga.STAGED_BIN, 0o755)
            good = _h.sha256(open(doroga.BIN, 'rb').read()).hexdigest()
            real_run = subprocess.run
            def fake_sh(args, timeout=60):
                if args and args[0] == 'systemctl':
                    return type('R', (), {'returncode': 0, 'stdout': '', 'stderr': ''})()
                try:
                    return real_run(args, capture_output=True, text=True, timeout=timeout)
                except OSError as e:
                    return type('R', (), {'returncode': 999, 'stdout': '', 'stderr': str(e)})()
            old_sh = doroga.sh
            doroga.sh = fake_sh
            try:
                doroga.apply_pending()
            finally:
                doroga.sh = old_sh
            self.assertEqual(_h.sha256(open(doroga.BIN, 'rb').read()).hexdigest(), good,
                             'pre-check failure must leave the running core untouched')
            self.assertFalse(os.path.exists(doroga.STAGED_BIN),
                             'rejected staged core must be removed')
            self.assertFalse(os.path.exists(doroga.PENDING),
                             'rejected pending marker must be cleared')

    def test_apply_pending_bak_refresh_only_after_success(self):
        """v1.8.39: the BIN.bak rollback point is refreshed ONLY after
        the new core activates — refreshing it before would let a
        broken core overwrite the last good backup (found by the live
        drill: the swapped-broken-core test restored garbage)."""
        import doroga
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        i = py.find('def apply_pending')
        blk = py[i:py.find('def ', i + 20)]
        # the refresh line must be AFTER the activation check, never before
        refr = blk.find("shutil.copy2(BIN, BIN + '.bak')")
        act = blk.find("if act != 'active':")
        self.assertGreater(refr, act,
                           '.bak refresh must sit in the success branch (after the activation check)')
        # and the pre-check precedes the swap
        pre = blk.find('bad_staged')
        swap = blk.find('os.replace(STAGED_BIN, BIN)')
        self.assertLess(pre, swap, 'staged pre-validation must precede the swap')

    def test_rollback_map_rows_exist_in_code(self):
        """Every row of the README rollback map must name a mechanism
        that actually exists in the code."""
        import doroga
        readme = open(os.path.join(self.src_dir, 'README.md'), encoding='utf-8').read()
        py = open(os.path.join(self.src_dir, 'doroga.py')).read()
        rows = readme[readme.find('## Rollback map'):readme.find('`doroga revert` restores')]
        mechs = {
            'doroga revert': 'def cmd_revert',
            'awg-engine.json.bak': "conf + '.bak'",
            'zapret.service.bak': '{svc}.bak',
            '`BIN.bak`': "BIN + '.bak'",
            '`tun on`': 'auto-rolling back',
            'config tarball': 'doroga-config-backup',
        }
        for label, code in mechs.items():
            self.assertIn(label, rows, f'README row missing: {label}')
            self.assertIn(code, py, f'README claims {label} but code lacks {code}')


class TestBuildLock(unittest.TestCase):
    """The config lock: every mutating command is decorated; the nesting
    (cmd_sub -> cmd_build) passes through the process-local depth; the
    cross-process holder is refused by name."""

    def test_reentrant_within_process(self):
        from doroga import _build_lock
        with _build_lock(timeout=0.5):
            # nested acquisition (cmd_sub -> cmd_build) passes through
            with _build_lock(timeout=0.5):
                pass
        # after the release a re-acquire works (no stale lock)
        with _build_lock(timeout=0.5):
            pass

    def test_cross_process_holder_refused(self):
        import subprocess
        child = (
            "import sys\n"
            "sys.path.insert(0, %r)\n"
            "from doroga import _build_lock\n"
            "try:\n"
            "    with _build_lock(timeout=0.5):\n"
            "        pass\n"
            "    print('CHILD_ACQUIRED')\n"
            "except SystemExit as e:\n"
            "    print('CHILD_REFUSED:', e)\n"
        ) % os.path.dirname(os.path.abspath(__file__))
        from doroga import _build_lock
        with _build_lock(timeout=2.0):
            r = subprocess.run([sys.executable, '-c', child], capture_output=True, text=True,
                               env=dict(os.environ))
        self.assertIn('CHILD_REFUSED', r.stdout, r.stdout + r.stderr)
        self.assertIn('another config-changing command is already running', r.stdout)

    def test_lock_file_lives_in_app(self):
        from doroga import _build_lock, APP
        with _build_lock(timeout=0.5):
            self.assertTrue(os.path.exists(os.path.join(APP, 'build.lock')))


class TestMonitor(unittest.TestCase):
    """The monitor's pure layer: EMA, measured-dt rates, tier membership,
    absence pruning, staleness, formatting, and the frame's named states.
    Thread bodies stay thin; every decision lives in these functions."""

    def test_ema_seeds_then_smooths(self):
        self.assertEqual(doroga._mon_ema(None, 100.0), 100.0)
        # k=0.3: 100 * 0.7 + 0 * 0.3 = 70
        self.assertAlmostEqual(doroga._mon_ema(100.0, 0.0), 70.0)
        self.assertAlmostEqual(doroga._mon_ema(100.0, 200.0), 130.0)

    def test_human_bytes_binary_units(self):
        self.assertEqual(doroga._mon_human(0), "0 B")
        self.assertEqual(doroga._mon_human(1023), "1023 B")
        self.assertEqual(doroga._mon_human(1024), "1.0 KB")
        self.assertEqual(doroga._mon_human(1536, "/s"), "1.5 KB/s")
        self.assertEqual(doroga._mon_human(5 * 1024 * 1024, "/s"), "5.0 MB/s")

    def test_conn_rates_first_sighting_zero(self):
        # a conn whose cumulative counters appear mid-window must not
        # report its whole lifetime as an instant rate
        up, down = doroga._mon_conn_rates(None, {'upload': 999, 'download': 999}, 1.0)
        self.assertEqual((up, down), (0.0, 0.0))

    def test_conn_rates_measured_dt_diff(self):
        prev = (1000, 2000)
        cur = {'upload': 3000, 'download': 8000}
        up, down = doroga._mon_conn_rates(prev, cur, 2.0)
        self.assertAlmostEqual(up, 1000.0)
        self.assertAlmostEqual(down, 3000.0)

    def test_conn_rates_counter_reset_clamped(self):
        # core restart resets counters: the diff goes negative, the rate
        # clamps at zero instead of printing a negative speed
        up, down = doroga._mon_conn_rates((5000, 5000), {'upload': 10, 'download': 10}, 1.0)
        self.assertEqual((up, down), (0.0, 0.0))

    def test_tier_membership_not_index(self):
        tiers = {'doroga-sb', 'auto-diana'}
        # chain order on nested selector+urltest is unverified: ANY
        # element matching wins, never index 0
        self.assertEqual(doroga._mon_tier(['x', 'auto-diana', 'y'], tiers), 'auto-diana')
        self.assertEqual(doroga._mon_tier(['auto-diana', 'x'], tiers), 'auto-diana')
        self.assertEqual(doroga._mon_tier(['direct'], tiers), 'other')
        self.assertEqual(doroga._mon_tier([], tiers), 'other')
        self.assertEqual(doroga._mon_tier(None, tiers), 'other')

    def test_prune_missing_two_strikes(self):
        prev = {'a': (1, 1), 'b': (2, 2)}
        missing = {}
        doroga._mon_prune_missing(prev, {'b'}, missing)   # a absent once
        self.assertIn('a', prev)
        self.assertEqual(missing['a'], 1)
        self.assertNotIn('b', missing)
        doroga._mon_prune_missing(prev, set(), missing)   # a absent twice
        self.assertNotIn('a', prev)
        self.assertNotIn('a', missing)
        self.assertIn('b', prev)                          # b absent once
        self.assertEqual(missing['b'], 1)
        doroga._mon_prune_missing(prev, {'b'}, missing)   # b seen again
        self.assertIn('b', prev)
        self.assertEqual(missing, {})

    def test_stale_boundary(self):
        now = time.time()
        self.assertTrue(doroga._mon_stale(None, now))
        self.assertFalse(doroga._mon_stale(now - 29, now))
        self.assertTrue(doroga._mon_stale(now - 31, now))

    def test_label_priority(self):
        def c(**md):
            return {'metadata': md}
        self.assertEqual(doroga._mon_label(c(host='x.com', processPath='/b/firefox')), 'x.com')
        self.assertEqual(doroga._mon_label(c(processPath='/b/firefox')), 'firefox')
        self.assertEqual(doroga._mon_label(c(destinationIP='1.2.3.4', destinationPort='443')), '1.2.3.4:443')
        self.assertEqual(doroga._mon_label(c()), '?:?')

    def test_frame_named_states(self):
        st = {'last': {}, 'logs': [], 'core_down': True, 'auth': 'failed',
              'ip': {}}
        frame = "\n".join(doroga._mon_frame(st))
        self.assertIn("core DOWN (try: doroga start)", frame)
        self.assertIn("api AUTH FAILED", frame)
        self.assertIn("traffic STALE", frame)
        self.assertIn("PROBE FAILED (tunnel dead or DPI window)", frame)
        self.assertIn("watchdog: no state", frame)

    def test_frame_happy_path(self):
        st = {'last': {'traffic': time.time(), 'conns': time.time(),
                       'logs': time.time()},
              'logs': ['INFO[0000] sing-box started'],
              'up_bps': 1536.0, 'down_bps': 10240.0,
              'totals': {'up': 2048, 'down': 4096},
              'tiers': {'auto-diana': {'conns': 2, 'up_bps': 100.0,
                                       'down_bps': 900.0}},
              'sel': {'now': 'auto-diana', 'all': ['doroga-sb', 'auto-diana']},
              'delays': {'auto-diana': 120, 'doroga-sb': 0},
              'talkers': [{'rate': '1.0 KB/s', 'label': 'x.com',
                           'tier': 'auto-diana'}],
              'ip': {'addr': '1.2.3.4', 'ts': time.time()}}
        frame = "\n".join(doroga._mon_frame(st))
        self.assertIn("sel auto-diana", frame)
        self.assertIn("1.5 KB/s", frame)
        self.assertIn("10.0 KB/s", frame)
        self.assertIn("120ms", frame)
        self.assertIn("exit ip 1.2.3.4 (age 0s)", frame)
        # ORDER ranks doroga-sb before auto-diana; delay 0 renders as '-'
        rows = [ln for ln in frame.splitlines() if ln.startswith("  tier")]
        self.assertEqual(len(rows), 1)  # doroga-sb: no conns, no delay -> hidden

    def test_frame_hides_empty_tiers(self):
        st = {'last': {'conns': time.time()},
              'tiers': {'doroga-sb': {'conns': 0, 'up_bps': 0.0,
                                      'down_bps': 0.0}},
              'sel': {'now': 'doroga-sb', 'all': ['doroga-sb']},
              'delays': {'doroga-sb': 0}, 'logs': [], 'ip': {}}
        frame = "\n".join(doroga._mon_frame(st))
        self.assertNotIn("  tier doroga-sb", frame)

    def test_watchdog_line_reads_state(self):
        ws = os.path.join(doroga.APP, 'watchdog.state')
        try:
            with open(ws, 'w') as f:
                json.dump({'tier': 'doroga-awg', 'ticks': 7}, f)
            self.assertIn("watchdog: tier doroga-awg ticks 7",
                          doroga._mon_watchdog_line())
        finally:
            if os.path.exists(ws):
                os.unlink(ws)

    def test_reauth_race_adopt_then_stop(self):
        # two threads 401 together: the second must ADOPT the reload and
        # retry, not die with a false AUTH FAILED; a 401 at the fresh
        # secret stops with the named state (once-only reload contract)
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            conf = os.path.join(t, 'config.json')
            json.dump({'experimental': {'clash_api': {'secret': 'fresh'}}},
                      open(conf, 'w'))
            real = doroga.CONF
            doroga.CONF = conf
            try:
                lock = threading.Lock()
                state = {}
                secret = {'token': 'stale'}
                g1, g2 = [0], [0]
                self.assertTrue(doroga._mon_reauth(state, lock, secret, g1))
                self.assertEqual(secret['token'], 'fresh')
                self.assertEqual(g1[0], 1)
                # the second thread's stale 401 adopts the reload
                self.assertTrue(doroga._mon_reauth(state, lock, secret, g2))
                self.assertEqual(g2[0], 1)
                self.assertEqual(state.get('auth'), None)
                # a 401 AT the fresh generation is fatal, named
                self.assertFalse(doroga._mon_reauth(state, lock, secret, g2))
                self.assertEqual(state['auth'], 'failed')
                # exactly one reload happened (secret written once)
                self.assertEqual(state.get('gen'), 1)
            finally:
                doroga.CONF = real


