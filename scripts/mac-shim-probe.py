#!/usr/bin/env python3
"""Diagnostic: show the platform + shim state of the staged doroga."""
import sys, os

os.chdir(os.path.expanduser('~/.doroga'))
sys.path.insert(0, '.')
import doroga  # noqa: E402

print('platform:', sys.platform)
print('subprocess.run module:', getattr(doroga.subprocess.run, '__module__', 'orig'))
print('APP:', doroga.APP)
print('BIN:', doroga.BIN)
print('CLI_LINK:', getattr(doroga, 'CLI_LINK', '?'))