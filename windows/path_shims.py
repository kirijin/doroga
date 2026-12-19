#!/usr/bin/env python3
"""Windows platform shim for doroga.

doroga.py is Linux-first (systemd units, nft, caps). On Windows the
headless lifecycle maps to scheduled tasks; everything tunnel-related
(cores, engines, configs, imports) is identical code.

The shim installs a wrapper around subprocess.run AND sh() that
translates the Linux command surface:
  systemctl --user is-active X   -> schtasks /query (task exists+running)
  systemctl --user start|restart X -> schtasks /run /tn doroga-X
  systemctl --user stop X        -> schtasks /end /tn doroga-X
  systemctl --user disable/enable -> no-op (tasks don't autostart via
                                      systemd; the installer owns tasks)
  nft / iptables / setcap / getcap -> named no-op (root-setup only;
                                      not applicable on Windows)
Anything else passes through untouched.
"""
import os
import sys
import subprocess

WINDOWS = (os.name == 'nt')

_ORIG_RUN = subprocess.run

_TASK_MAP = {
    'doroga': 'doroga-core',
    'doroga.service': 'doroga-core',
    'doroga-awg.service': 'doroga-awg',
    'doroga-xhttp.service': 'doroga-xhttp',
    'doroga-watchdog.timer': 'doroga-watchdog',
    'doroga-build.timer': 'doroga-build',
    'doroga-update.timer': 'doroga-update',
}


def _task_name(unit):
    return _TASK_MAP.get(unit, 'doroga-' + unit.replace('.service', '').replace('.timer', ''))


def _schtasks(args):
    """Run schtasks.exe, honoring the same positional contract as
    subprocess.run([...], capture_output=True, text=True)."""
    return subprocess.run(['schtasks'] + args, capture_output=True, text=True)


def _win_run(args, *a, **k):
    if not args:
        return _ORIG_RUN(args, *a, **k)
    cmd0 = args[0]
    if cmd0 == 'systemctl':
        unit = None
        action = None
        for i in range(len(args)):
            x = args[i]
            if x in ('is-active', 'start', 'restart', 'stop', 'enable', 'disable', 'daemon-reload'):
                action = x
            elif action is not None and unit is None and not x.startswith('-') and x not in ('--user', 'is-active'):
                unit = x
        # doroga.py calls systemctl with the unit as the last arg; the
        # 'doroga' shorthand (no suffix) maps to the core task
        if unit is None:
            unit = 'doroga' if 'doroga' not in args else 'doroga'
        if action == 'is-active':
            tn = _task_name(unit) if unit else 'doroga-core'
            r = _schtasks(['/query', '/tn', tn])
            if r.returncode == 0 and 'RUNNING' in r.stdout.upper():
                return type('R', (), {'returncode': 0, 'stdout': 'active\n', 'stderr': ''})()
            if r.returncode == 0:
                return type('R', (), {'returncode': 0, 'stdout': 'inactive\n', 'stderr': ''})()
            # task missing == not running (the installer created it; query fail = absent)
            return type('R', (), {'returncode': 1, 'stdout': 'inactive\n', 'stderr': ''})()
        if action in ('restart', 'start'):
            tn = _task_name(unit) if unit else 'doroga-core'
            _schtasks(['/end', '/tn', tn])
            r = _schtasks(['/run', '/tn', tn])
            return type('R', (), {'returncode': r.returncode, 'stdout': '', 'stderr': ''})()
        if action == 'stop':
            tn = _task_name(unit) if unit else 'doroga-core'
            r = _schtasks(['/end', '/tn', tn])
            return type('R', (), {'returncode': 0, 'stdout': '', 'stderr': ''})()
        # enable/disable/daemon-reload: no-op on Windows (installer owns tasks)
        return type('R', (), {'returncode': 0, 'stdout': '', 'stderr': ''})()
    if cmd0 == 'nft' or cmd0 == 'iptables' or '/nft' in cmd0 or 'iptables' in cmd0:
        # root-setup-only; not applicable on Windows
        return type('R', (), {'returncode': 0, 'stdout': '', 'stderr': ''})()
    if cmd0 in ('setcap', 'getcap'):
        if cmd0 == 'getcap':
            return type('R', (), {'returncode': 0, 'stdout': '', 'stderr': ''})()
        return type('R', (), {'returncode': 0, 'stdout': '', 'stderr': ''})()
    if 'sing-box' in cmd0.lower() or 'xray' in cmd0.lower():
        # on Windows binaries carry .exe; resolve natively
        return _ORIG_RUN(args, *a, **k)
    return _ORIG_RUN(args, *a, **k)


def install(doroga_module=None):
    if not WINDOWS:
        return
    # build a shim that keeps the same signature; doroga's sh() already
    # calls subprocess.run, so wrapping subprocess.run covers both paths
    subprocess.run = _win_run
    if doroga_module is not None:
        # Windows cores carry .exe — fix the binary constants in the
        # importing module (found by the v1.9.0 VM battery: build died
        # looking for bin/sing-box while the file is bin/sing-box.exe)
        if hasattr(doroga_module, 'BIN'):
            doroga_module.BIN = os.path.join(doroga_module.APP, 'bin', 'sing-box.exe')
        if hasattr(doroga_module, 'STAGED_BIN'):
            doroga_module.STAGED_BIN = os.path.join(doroga_module.APP, 'bin', 'sing-box.staged.exe')
        if hasattr(doroga_module, 'XRAY_BIN'):
            doroga_module.XRAY_BIN = os.path.join(doroga_module.APP, 'bin', 'xray.exe')
        if hasattr(doroga_module, 'CLI_LINK'):
            doroga_module.CLI_LINK = os.path.join(os.path.expanduser('~'), '.local', 'bin', 'doroga')


def _win_sh(args, timeout=60):
    """Windows-safe sh(): same signature as doroga.sh."""
    return _win_run(args, capture_output=True, text=True, timeout=timeout)