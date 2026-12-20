#!/usr/bin/env python3
"""macOS diag: fetch the 4Diana feed with urllib under the SAME env
the installer uses; report progress so a hang is visible."""
import os, sys, time

os.environ.setdefault('SSL_CERT_FILE', os.path.expanduser(
    '~/.doroga/venv/lib/python3.15/site-packages/certifi/cacert.pem'))
import urllib.request

URL = 'https://raw.githubusercontent.com/EEvanescence/4Diana/main/Singbox.json'
print('fetching', URL, flush=True)
t0 = time.time()
try:
    req = urllib.request.Request(URL, headers={'User-Agent': 'Mozilla/5.0'})
    d = urllib.request.urlopen(req, timeout=45).read()
    print(f'fetch OK {len(d)} bytes in {time.time()-t0:.1f}s', flush=True)
except KeyboardInterrupt:
    print('fetch INTERRUPTED by the watchdog at', round(time.time()-t0, 1), 's', flush=True)
    sys.exit(143)
except Exception as e:
    print('fetch FAIL', type(e).__name__, str(e)[:100], flush=True)
    sys.exit(1)