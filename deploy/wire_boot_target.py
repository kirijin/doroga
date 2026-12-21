#!/usr/bin/env python3
"""Wire the doroga bare-domain client sniff into the Aeza nginx vhost.

- Replaces both `location = /` blocks: default -> /bootstrap.sh,
  PowerShell UA -> rewrite to /win.
- Adds nothing at http level (the UA regex runs inline in the location).
- Guards: every pattern must be found exactly the expected number of
  times; nginx -t must pass; reload only on a clean test.
"""
import re
import subprocess
import sys

VHOST = "/etc/nginx/sites-enabled/doroga-install"

NEW_LOC = (
    "    location = / { root /var/www/doroga; "
    "if ($http_user_agent ~* PowerShell) { rewrite ^ /win break; } "
    "try_files /bootstrap.sh =404; default_type text/plain; }"
)

OLD_LOC = re.compile(
    r"    location = / \{ root /var/www/doroga; "
    r"try_files /install\.sh =404; default_type text/plain; \}"
)

with open(VHOST) as f:
    cfg = f.read()

n = len(OLD_LOC.findall(cfg))
if n != 2:
    sys.exit(f"ABORT: expected exactly 2 location = / blocks, found {n}")
new_cfg = OLD_LOC.sub(NEW_LOC, cfg)

with open(VHOST + ".pre-boot", "w") as f:
    f.write(cfg)
with open(VHOST, "w") as f:
    f.write(new_cfg)

t = subprocess.run(["nginx", "-t"], capture_output=True, text=True)
print(t.stdout, t.stderr)
if t.returncode != 0:
    subprocess.run(["cp", VHOST + ".pre-boot", VHOST])
    sys.exit("ABORT: nginx -t failed — restored the previous config")

r = subprocess.run(["systemctl", "reload", "nginx"])
sys.exit(r.returncode)
