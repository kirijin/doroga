#!/usr/bin/env python3
"""macOS platform shim for doroga.

doroga.py is Linux-first (systemd units, nft, caps). On macOS the
lifecycle maps to launchd (gui domain + system domain); everything
tunnel-related (cores, engines, configs, imports) is identical code.

The shim installs a wrapper around subprocess.run AND sh() that
translates the Linux command surface:
  systemctl --user is-active X   -> launchctl print <domain>/com.doroga.X
  systemctl --user start|restart X -> launchctl kickstart -k <domain>/<label>
                                     (bootout+bootstrap first for user
                                     agents; root daemons need admin —
                                     one prompt via osascript, sudo -n on CI)
  systemctl --user stop X        -> launchctl kill SIGTERM <domain>/<label>
  systemctl --user enable/disable/daemon-reload -> no-op (the installer
                                      owns plist bootstrapping)
  nft / iptables / setcap / getcap -> named no-op (Linux-kernel tools;
                                      macOS REALITY direct rides the
                                      fork's config route rules)
Anything else passes through untouched.
"""
import os
import subprocess
import sys

DARWIN = (sys.platform == 'darwin')

_ORIG_RUN = subprocess.run

# unit name -> (launchd label, domain)
# core + awg run as ROOT daemons: their TUN (utun) devices require root.
# xhttp engine + timers are user agents (no TUN; gui domain).
_LABEL_MAP = {
    'doroga': ('com.doroga.core', 'system'),
    'doroga.service': ('com.doroga.core', 'system'),
    'doroga-awg.service': ('com.doroga.awg', 'system'),
    'doroga-xhttp.service': ('com.doroga.xhttp', 'gui'),
    'doroga-watchdog.timer': ('com.doroga.watchdog', 'gui'),
    'doroga-build.timer': ('com.doroga.build', 'gui'),
    'doroga-update.timer': ('com.doroga.update', 'gui'),
}


def _label_for(unit):
    if unit in _LABEL_MAP:
        return _LABEL_MAP[unit]
    # unknown unit: derivate a gui label (timers/services not in the map)
    u = unit.replace('.service', '').replace('.timer', '')
    return (f'com.doroga.{u}', 'gui')


def _domain(label, dom):
    return f'{dom}/{os.getuid()}' if dom == 'gui' else f'{dom}/{label}'


def _launchctl(args, root=False):
    """launchctl invocation; root daemons need admin.
    EVERY call is wall-clock bounded (15s): `launchctl print` on an
    unloaded gui-domain service can hang on the per-user launchd
    socket when invoked from a non-Aqua context (found live on the
    macos-15 CI: build's is-active check deadlocked in
    subprocess.communicate/select for 120s until the watchdog). A
    stalled launchctl must fail the check, not freeze the caller."""
    base = ['launchctl']
    if root:
        # CI runners / passwordless sudo: try sudo -n first; on a
        # desktop fall back to one osascript admin prompt per op.
        try:
            r = subprocess.run(['sudo', '-n'] + base + args,
                               capture_output=True, text=True, timeout=15)
        except subprocess.TimeoutExpired:
            r = type('R', (), {'returncode': 1, 'stdout': '', 'stderr':
                               'launchctl timed out'})()
        if r.returncode == 0:
            return r
        try:
            joined = ' '.join(["'" + a.replace("'", "'\\''") + "'"
                               for a in base + args])
            script = f'do shell script "{joined}" with administrator privileges'
            return subprocess.run(['osascript', '-e', script],
                                  capture_output=True, text=True, timeout=20)
        except subprocess.TimeoutExpired:
            return type('R', (), {'returncode': 1, 'stdout': '', 'stderr':
                                  'osascript timed out'})()
        except FileNotFoundError:
            return r
    try:
        return subprocess.run(base + args, capture_output=True, text=True,
                              timeout=15)
    except subprocess.TimeoutExpired:
        return type('R', (), {'returncode': 1, 'stdout': '', 'stderr':
                              'launchctl timed out'})()


def _mac_run(args, *a, **k):
    if not args:
        return _ORIG_RUN(args, *a, **k)
    cmd0 = os.path.basename(args[0]) if '/' in args[0] else args[0]
    if cmd0 == 'systemctl':
        unit = None
        action = None
        for x in args[1:]:
            if x in ('is-active', 'start', 'restart', 'stop',
                     'enable', 'disable', 'daemon-reload'):
                action = x
            elif action is not None and unit is None and not x.startswith('-') \
                    and x not in ('--user',):
                unit = x
        if unit is None:
            # is-active with no unit (daemon-reload style probes)
            return type('R', (), {'returncode': 0, 'stdout': '',
                                  'stderr': ''})()
        label, dom = _label_for(unit)
        target = _domain(label, dom)
        root = (dom == 'system')
        if action == 'is-active':
            # `launchctl list <label>` is the fast existence check
            # (exit 0 loaded / 3 not-found); `print` on an unloaded
            # gui-domain label hangs on the per-user socket (seen on
            # the macos-15 CI — the 120s build freeze).
            r = _launchctl(['list', label], root=root)
            if r.returncode == 0:
                return type('R', (), {'returncode': 0, 'stdout': 'active\n',
                                      'stderr': ''})()
            return type('R', (), {'returncode': 1, 'stdout': 'inactive\n',
                                  'stderr': ''})()
        if action in ('restart', 'start'):
            r = _launchctl(['kickstart', '-k', target], root=root)
            if r.returncode != 0:
                # not loaded yet: bootstrap the plist (user agents only;
                # root daemons are bootstrapped by the installer)
                plist = os.path.expanduser(
                    f'~/Library/LaunchAgents/{label}.plist')
                if os.path.exists(plist):
                    _launchctl(['bootout', target], root=root)
                    _launchctl(['bootstrap',
                                f'gui/{os.getuid()}', plist], root=root)
                    r = _launchctl(['kickstart', target], root=root)
            return type('R', (), {'returncode': r.returncode, 'stdout': '',
                                  'stderr': r.stderr if r.stderr else ''})()
        if action == 'stop':
            r = _launchctl(['kill', 'SIGTERM', target], root=root)
            return type('R', (), {'returncode': r.returncode, 'stdout': '',
                                  'stderr': r.stderr if r.stderr else ''})()
        # enable/disable/daemon-reload: no-op (installer owns plists)
        return type('R', (), {'returncode': 0, 'stdout': '',
                              'stderr': ''})()
    if cmd0 in ('nft', 'iptables') or cmd0.endswith('/nft') \
            or cmd0.endswith('/iptables'):
        # Linux-kernel marking; macOS REALITY direct is handled inside
        # the fork config's route rules. Named no-op.
        return type('R', (), {'returncode': 0, 'stdout': '', 'stderr':
                              'macOS: nft/iptables not applicable '
                              '(REALITY direct rides the config)'})()
    if cmd0 in ('setcap', 'getcap'):
        if cmd0 == 'getcap':
            return type('R', (), {'returncode': 0, 'stdout': '',
                                  'stderr': ''})()
        return type('R', (), {'returncode': 0, 'stdout': '', 'stderr':
                              'macOS: setcap not applicable (launchd '
                              'daemons run as root)'})()
    if cmd0 in ('systemctl',):
        return _ORIG_RUN(args, *a, **k)
    return _ORIG_RUN(args, *a, **k)


def install(doroga_module=None):
    if not DARWIN:
        return
    subprocess.run = _mac_run
    if doroga_module is not None:
        # mac binaries have no extension; launchd needs the full python
        if hasattr(doroga_module, 'CLI_LINK'):
            doroga_module.CLI_LINK = os.path.expanduser(
                '~/.local/bin/doroga')


def _mac_sh(args, timeout=60):
    """macOS-safe sh(): same signature as doroga.sh."""
    return _mac_run(args, capture_output=True, text=True, timeout=timeout)