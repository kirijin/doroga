#!/usr/bin/env python3
"""Retarget the PowerShell-UA sniff to the TLS bootstrap and add the
/win-boot location. Guarded: nginx -t, restore on failure."""
import re
import subprocess
import sys

VHOST = "/etc/nginx/sites-enabled/doroga-install"

with open(VHOST) as f:
    cfg = f.read()

OLD_LOC = ("    location = / { root /var/www/doroga; "
           "if ($http_user_agent ~* PowerShell) { rewrite ^ /win break; } "
           "try_files /bootstrap.sh =404; default_type text/plain; }")
NEW_LOC = ("    location = / { root /var/www/doroga; "
           "if ($http_user_agent ~* PowerShell) { rewrite ^ /win-boot break; } "
           "try_files /bootstrap.sh =404; default_type text/plain; }")
BOOT_LOC = ("    location = /win-boot { alias /var/www/doroga/win-boot; "
            "default_type text/plain; }")

n = cfg.count(OLD_LOC)
if n != 2:
    sys.exit(f"ABORT: expected exactly 2 bare-domain locations, found {n}")
if "win-boot" in cfg:
    sys.exit("ABORT: win-boot already wired")
new_cfg = cfg.replace(OLD_LOC, NEW_LOC)
# insert the boot location after each existing `location = /win` line
anchor = "    location = /win { alias /var/www/doroga/win; default_type text/plain; }"
m = new_cfg.count(anchor)
if m != 2:
    sys.exit(f"ABORT: expected exactly 2 /win locations, found {m}")
new_cfg = new_cfg.replace(anchor, anchor + "\n" + BOOT_LOC)

with open("/root/doroga-install.pre-boot2.bak", "w") as f:
    f.write(cfg)
with open(VHOST, "w") as f:
    f.write(new_cfg)

t = subprocess.run(["nginx", "-t"], capture_output=True, text=True)
print(t.stdout, t.stderr)
if t.returncode != 0:
    subprocess.run(["cp", "/root/doroga-install.pre-boot2.bak", VHOST])
    sys.exit("ABORT: nginx -t failed — restored")

r = subprocess.run(["systemctl", "reload", "nginx"])
sys.exit(r.returncode)
