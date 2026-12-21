# doroga changelog

## v1.13.23 — round-6: the third swap site (cmd_build) gets the caps discipline (2026-12-21)

- FIXED: cmd_build's staged-binary path (a build on a dead tunnel swaps
  the staged core in) was the THIRD binary-swap site still missing the
  v1.13.22 caps discipline — a fresh download carries no xattrs, so the
  swap silently stripped cap_net_admin. Now: caps checked around the
  swap, a passwordless sudo setcap attempted, a remaining loss surfaced
  in a named notify + print. Regression pin tightened to count ALL
  three swap sites.
- Menu wiring re-verified (all 12 options + submenus + q/empty wired).
- tests 112/112.

## v1.13.22 — round-5: caps-disciplined core swaps (2026-12-21)

- FIXED: both binary-swap sites (the upstream core update's direct path
  and apply_pending's staged swap) now use atomic renames with
  caps-loss detection. A fresh download carries no xattrs, so the old
  code's copy2 stripped cap_net_admin while socks kept answering — the
  swap read as success, the NEW rollback point became caps-less too,
  and the next TUN start crash-looped until a manual setcap. Now: the
  caps state is checked around every swap, a passwordless sudo setcap
  is attempted, and a remaining loss surfaces in a named desktop
  notification + print with the exact command. The rollback restore is
  an atomic rename as well (copy2 onto the running exe is ETXTBSY).
- tests 112/112.

## v1.13.21 — round-4 close: linux CI gate green + root-setup home hardening (2026-12-21)

- The linux-install CI workflow is GREEN end-to-end: served-parity fetch
  (cache-busted; the edge 403s datacenter-IP curl by fingerprint, so the
  runner executes the TAGGED installer and asserts served byte-parity
  when fetchable), staged-inert pre-cut assertion, hermetic suite,
  build + THE CUT + core answering + a real exit-IP smoke through the
  tunnel, and a --purge teardown with a residue audit. Linux was the
  last platform without an execution gate. Five real defects fell out
  of building it: the REPO= full-URL derivation, `curl | sh` swallowing
  a 403 as rc 0, a stale CF PoP copy, the truncated xray asset (see
  below), and GITHUB_ENV not crossing jobs.
- FIXED (asset chain): the xray-linux-amd64 asset on v1.13.19/v1.13.20
  was a TRUNCATED download (21.8MB of 35.4MB) propagated from an
  interrupted release staging — restored from the verified v1.13.18
  bytes and re-uploaded to both releases; the release procedure now
  verifies sidecar<->binary consistency, not just upload digests.
- FIXED: root-setup.sh resolves the app dir from SUDO_USER (getent),
  never from the sudo HOME policy — an always_set_home sudoers pointed
  every path at /root/.doroga.
- tests 111/111.

## v1.13.20 — round-4 hotfix: the tarball sidecar broke fresh installs (2026-12-21)

- FIXED (critical, v1.13.17-19): the release tarball sidecar recorded the
  BUILD MACHINE's absolute path (/tmp/doroga-1.13.X.tar.gz) and the Linux
  installer verified with `sha256sum -c`, which resolves the recorded
  path — every FRESH install since v1.13.17 died at the tarball check
  ("No such file or directory" → mismatch). The dev box passed by
  accident: the build artifact sat at exactly the recorded path. Now:
  the builder records the basename, and the installer hash-parses the
  sidecar (mac/win parity — filename-independent). Regression pins
  assert no bare `sha256sum -c` remains and the builder emits relative
  names.
- tests 111/111.

## v1.13.19 — round-4: linux CI execution gate + windows re-run parity (2026-12-21)

- NEW: the linux-install CI workflow — ubuntu-latest real-run: the SERVED
  one-liner installs, the pre-cut staging contract is asserted (units
  present, core NOT started, no run_enabled), the hermetic suite runs,
  then build + THE CUT + core answering + a real exit-IP smoke through
  the tunnel, and a --purge teardown with a residue audit. Linux was the
  only platform without an execution gate.
- FIXED: the windows installer overwrote core binaries on every re-run
  (Copy-Item -Force onto a RUNNING core's locked exe fails) — both
  platform installers now keep existing cores on re-run (upgrades go
  through `doroga update`, matching the Linux contract).
- FIXED: the WinDivert.dll self-copy IOException noise when the Flowseal
  zip already ships the dll beside winws2.exe.
- tests 111/111.

## v1.13.18 — round-3 followup: windows real-run gate finds its first bugs (2026-12-21)

- The windows-latest real-run gate (fresh from v1.13.17's red) now
  reaches the uninstaller and caught two real defects:
  (1) doroga-win.ps1 used a try/catch/ELSE around the egress probe —
  PowerShell has no else clause; it parses as a command and throws
  CommandNotFoundException at runtime (the pwsh parse gate passes it —
  parse-time and run-time disagree). Rewritten with a flag.
  (2) the uninstaller's purge ran while core processes were still
  alive: sing-box.exe Remove-Item PermissionDenied, WinDivert.dll in
  use — leave-no-traces failed with residue. Now: taskkill on every
  engine image after the task/API stop, a bounded lock-wait loop
  around Remove-Item, and an honest FAIL when the app dir survives.
- tests 110/110.

## v1.13.17 — round-3: one-liner URL resurrected + Linux installer integrity (2026-12-21)

- FIXED (round-3 find): the Linux one-liner URL /install.sh returned 404
  at its own URL — the vhost served the script only at the bare domain
  (location = / + try_files), and the CI parity gate tested /?p=N, never
  the documented URL, so the outage shipped green. The vhost gained the
  missing exact location; the parity gate now tests the CANONICAL URLs
  (/install.sh, /, /win, /mac, /mac-remove) FAIL-CLOSED: 404/non-200 is
  fatal, only an edge 403 warns (and the old /win pin grep was doubly
  broken — 'v$TAG' produced 'vv1.13.16', never matchable, surviving only
  through the same warn path).
- Linux installer hardening (parity with the mac sha256-everything
  contract): the tarball and every core binary/library verify from their
  .sha256 sidecars; the deploy loop dies on a missing tarball file
  instead of silently skipping; both generated engine units carry
  ConditionPathExists — a configless engine can no longer be started
  into a Restart=always crash-loop (the Linux twin of the round-2 mac
  KeepAlive fix). The release now ships sha256 sidecars for the Linux
  cores, nfqws, and the nfqws library.
- Windows CI real-run gate un-red: the uninstall-verify step's inline
  PowerShell carried a literal em-dash that mojibake'd under the
  runner's ANSI codepage and broke parsing; ASCII-only now. The VPS IP
  moved to a repo secret (private-data rule: the literal was public in
  three workflows, the test sentinels, and this changelog; IP sentinel
  values now come from DOROGA_FORBIDDEN_IPS, never from the repo).
- tests 109/109.

## v1.13.16 — round-2 polish: engine crash-loop + served drift (2026-12-20)

- FIXED (round-2 find): the mac installer armed com.doroga.xhttp /
  com.doroga.awg / com.doroga.core with RunAtLoad+KeepAlive
  REGARDLESS of whether their config files exist. On a fresh box
  xray-engine.json and awg-engine.json are NOT generated by build
  (they come from engine provisioning) — the configless daemons
  crash-looped every 10s forever, invisible under launchctl
  "loaded". Now: KeepAlive is armed only when the config exists;
  otherwise the plist loads without KeepAlive (a one-shot exit, no
  loop) and the installer warns.
- FIXED (round-2 find): the SERVED Linux one-liner and /win had
  DRIFTED — still pinned v1.12.x while main was at v1.13.15 (13
  releases of fixes — dedupe, DNS-proofing, purge history — were
  absent from fresh installs). All four served endpoints redeployed
  and byte-verified against v1.13.15; the macos-install CI now has a
  served-endpoint parity gate (with edge-403 tolerance) that fails
  the release when the served copies lag the tag.
- tests 108/108.

## v1.13.15 — hermetic suite + whole-history purge (2026-12-20)

- The regression suite is now HERMETIC: the revert/lifecycle sandbox
  previously required a REAL host core binary (~/.doroga/bin/sing-box)
  and failed on any box without a doroga install — and broke outright
  when the host's app dir was externally removed. The sandbox now
  falls back to an executable stub when no core exists (those tests
  mock sh(); only the path matters). The suite passes anywhere.
- macos/doroga-mac-remove.sh --purge: leave-no-traces now covers the
  WHOLE backup history (an earlier plain-uninstall backup survived a
  later --purge — found by the new uninstall-verify CI job); purge
  also skips creating a fresh backup (everything goes anyway).
- windows/doroga-win-uninstall.ps1 --purge: same whole-history fix
  (GUID-named backups from earlier uninstalls were orphaned).
- cmd_install on macOS no longer writes dead systemd units into
  ~/.config/systemd/user (launchd owns the lifecycle) — the marker +
  CLI link are platform-independent; pinned.
- tests 106 -> 108.

## v1.13.14 — polish round: mac uninstall-verify CI + litter guard

- cmd_install on macOS no longer writes dead systemd units into
  ~/.config/systemd/user (launchd owns the lifecycle there) — the
  run_enabled marker + CLI link are platform-independent. Pinned.
- macos/doroga-mac-remove.sh: the plain uninstall now KEEPS the CLI
  (same contract as the Linux plain uninstall — the CLI survives so
  `doroga install` can re-arm); only --purge removes it. Aligned with
  the pinned Linux semantics.
- CI: new uninstall-verify job on macos-15 — installs, runs the
  leave-no-traces teardown, audits ZERO launchd residue (all six
  labels, gui + system plists), asserts the config backup exists,
  then the --purge pass asserts app dir + backup + CLI all GONE.
  The mac removal path is now runner-proven, not just drafted.

## v1.13.13 — the REAL hang, finally: launchctl print froze the shim

The full faulthandler dump (v1.13.12) exposed the true chain: build's
is-active check -> the darwin shim -> `launchctl print` -> blocked in
subprocess.communicate/select for 120s. `launchctl print` on an
UNLOADED gui-domain label hangs on the per-user launchd socket from
non-Aqua contexts (the macos-15 runner). NOT DNS — the _net work was
still right, but this was the actual stall. Fix, two layers:
- is-active now uses `launchctl list <label>` (the fast loaded/not
  found check — exit 0/3) instead of `print`;
- EVERY _launchctl call is wall-clock bounded (15s, 20s for the
  osascript admin fallback) and returns a failed result on timeout —
  a stalled launchctl can never freeze a caller again.

## v1.13.12 — full faulthandler dump in the provision WARN

The v1.13.8+ watchdog SIGABRT + faulthandler produced a dump, but the
installer's WARN printed only the last 12 lines — the python-level
frames (the actual hang line) sat in the clipped head, and the NUL
bytes made tail call it "Binary file". The WARN now cats the FULL
sanitized log (printable chars only) so the next stall shows its
exact stack.

## v1.13.11 — DNS-proof EVERY remote fetch (the full mac hang class)

The runner's resolver intermittently blackholes getaddrinfo; urllib's
timeout is per-recv and never covers DNS, so ANY remote fetch could
hang forever. New shared helper `_net()` (worker-thread + wall-clock
future + shutdown(wait=False)) now bounds EVERY DNS-exposed fetch:
subs (fetch), rule-sets in build, RULE_ZIP + hagezi in update, and
the latest-tag lookup (redirect-aware variant). Localhost clash-api
calls stay raw. One code path = one bound, everywhere.

## v1.13.10 — the executor-shutdown deadlock (v1.13.9's own fix hung)

v1.13.9's worker-thread cap used `with ThreadPoolExecutor`: on
timeout the context manager's shutdown(wait=True) BLOCKS forever on
the DNS-stuck worker — reproducing the exact hang it was built to
kill (rc=134 again on the runner). Now shutdown(wait=False,
cancel_futures=True) detaches the stuck thread and the process
exits named. This closes the last provision stall for real.

## v1.13.9 — 4Diana fetch: DNS-proof wall-clock cap (2026-12-20)

The faulthandler dump (v1.13.8) pinned the stall to module-level
eval with NO python frame — classic getaddrinfo blackhole: urllib's
per-recv timeout does NOT cover DNS, so a non-answering resolver
hangs urlopen forever. The fetch now runs in a worker thread with a
25s future timeout covering DNS + connect + TLS + read; the import
fails NAMED when the wall-clock trips. The macos-install main run
kept installing fine (WARN path) — this closes the last hang.

## v1.13.8 — provision watchdog: faulthandler stack dump (2026-12-20)

The sub diana stall inside P() survived the 20s socket bound and the
unbuffered log stayed empty — the hang's line was invisible. The
watchdog now SIGABRTs the command first: python's faulthandler
(PYTHONFAULTHANDLER=1) dumps the exact stack into provision.log
before the SIGKILL. One CI run on the new tag pins the stall's line.

## v1.13.7 — 4Diana fetch wall-clock bound (2026-12-20)

`sub diana`'s urllib timeout is PER-RECV — a trickling server resets
it forever; on the macos runner the import hung past the installer's
120s cap (the feed was reachable — the edge just dribbled). A
socket-level deadline now caps the WHOLE transfer at 20s; the import
fails named and the installer continues (WARN) — a flaky feed can
never hang an install again.

## v1.13.6 — mac install crash + CLI clobber (CI-found, both real)

- B: `doroga install` crashed on macOS with FileNotFoundError on
  ~/.config/systemd/user (UNIT_DIR was never created by the mac
  path; Linux installers made it). cmd_install now mkdirs it.
- B (worse, live-found on macos-15): the installer's CLI-wrapper
  write `cat > ~/.local/bin/doroga` FOLLOWED the symlink that
  `doroga install` had created (cmd_install's CLI_LINK) and
  overwrote the REAL doroga.py with the 2-line wrapper — after
  install the staged CLI was a Python-syntax-error stub. The
  wrapper is now written atomically via temp+mv (replaces the
  symlink, never its target).
- The provision unbuffered log (tail-on-fail) will pin the
  remaining step-8 stall on the runner.

## v1.13.5 — portable provision watchdog (macOS has no GNU timeout)

v1.13.4 wrapped every provision subcommand in GNU `timeout`, which
DOES NOT EXIST on stock macOS — every step failed instantly with an
empty log (provision silently skipped, core got no config). The P()
helper now uses a portable background-sleep-kill watchdog (bash
3.2-safe), prints the failing tail with rc, and keeps the hard bound
against the 4Diana-fetch stall that hung v1.13.3's CI run to its cap.

## v1.13.4 — provision hard-timeouts (macos CI hang, found 2026-12-20)

The v1.13.3 macos-install run stalled inside step 8 (provision +
launch) until the 40-min runner cap cancelled it. The installer
now wraps EVERY provision subcommand (sub diana / build / install)
in a hard timeout (120s/120s/60s) with output teed to
logs/provision.log and the tail printed on failure — a network
stall can no longer hang the installer.

## v1.13.3 — feed-duplicate-tag FATAL (found by the macos CI; affects
## Linux too) (2026-12-20)

- B: the 4Diana feed (and any provider feed) can ship duplicate
  outbound names differing only by a trailing space/emoji — the raw
  provider tags went into the config, and sing-box FATALs on
  duplicate tags ("decode config: duplicate outbound/endpoint tag"),
  killing build -> install -> the core (the Linux host would have
  hit it on its next forced rebuild). NOW: a global sanitize+dedupe
  pass at the single config-assembly choke point rewrites EVERY
  outbound tag to a wire-safe word and suffixes duplicates (-2, -3);
  urltest/selector member lists are re-mapped through the same
  mapping. Verified live: 148 outbounds, ZERO duplicate tags,
  sing-box check rc=0.
- The macos-install CI also proved (v1.13.2): installer full-stack
  GREEN on macos-15 arm64 — probe -> venv+certifi -> sidecar-verified
  fetch -> full 106-test gate -> plist lint -> launchd bootstrap
  (core+awg as system daemons, engine+timers as gui agents) -> health
  polls; suite + shim load correctly on darwin.

## v1.13.1 — mac installer: full-surface staging (2026-12-20)

The first real macos-15 CI pass found the gate failing: the stage
step was SELECTIVE and dropped zapret-ipset + windows/doroga-win.ps1
+ the uninstaller, which the regression suite reads verbatim
(TestInstallerSteps/TestRealityDirectSemantics file-parity pins).
Now the ENTIRE tarball script surface is staged (root files + both
shim trees). The suite runs clean on darwin (97 tests passed before
the fix — the suite is platform-neutral; the shim loads correctly:
subprocess.run = macos.path_shims).

## v1.13.0 — native macOS installer (2026-12-20)

The frs-pattern mac installer, 100%-working by construction:

- macos/doroga-mac.sh: probe (macOS 13+, arch, egress, launchd gui
  domain) -> python 3.11+ discovery + venv + certifi -> PINNED tag
  fetch -> sha256 sidecar verification of EVERY artifact -> stage
  flat (virgin-only) -> gates (py_compile + the full 106-test suite
  run ON the mac + core smoke) -> launchd plists (plutil-linted;
  TUN cores = system daemons/root, one admin prompt; xhttp engine +
  60s watchdog + hourly build + 6h update = gui agents) -> provision
  (4Diana feed + build) -> bootstrap -> health polls -> CLI wrapper.
- macos/path_shims.py: systemctl surface translated to launchctl
  (kickstart/bootout/kill/print; sudo -n then one osascript admin
  prompt for system-domain ops; nft/setcap named no-ops).
- macos/doroga-mac-remove.sh: leave-no-traces teardown (backup
  first, --purge removes it) — served as /mac-remove.
- NEW DARWIN CORES: sing-box (amnezia-box fork, built from source
  go1.26, with_awg,with_clash_api,with_utls,with_gvisor) for
  arm64+amd64 (Mach-O verified), xray official darwin v26.11.9
  arm64+amd64; ALL shipped with .sha256 sidecars.
- SIDECAR CEREMONY (closes the R5 red-team note): make-release-
  tarball.sh now emits doroga.tar.gz.sha256; every installer
  (mac now; win already) verifies its artifacts against sidecars.
- CI: .github/workflows/macos-install.yml — real macos-15 runner:
  syntax gates, asset-presence gate (tag + sidecars), full install,
  launchd verification, CLI-through-shim battery.
- tests 106/106 (suite runs unmodified on the mac — the release
  gate inside the installer).

## v1.12.8 — red team vs blue team (2026-12-20)

RED TEAM (attacker lens; all probes on the sandbox VM / source — the
production host and Throne were never touched):

- R1 FIRM (fixed): cmd_update's zip read had NO decompressed-size
  cap — a malicious archive declaring a huge entry materializes
  fully in RAM (supply-chain memory DoS). The central-directory
  declared size is now checked (>64MB skipped) BEFORE any read.
- R2 defused w/ proof: root-setup setcap's a user-owned binary —
  an in-place overwrite DROPS the capability xattr (tested), dirs
  are 0755 single-user; no cross-user caps leak exists.
- R3 defused w/ proof: all secret files (config, awg-engine,
  subs, hosts, xray) verified 0600; earlier 'world-readable' flags
  were a faulty probe (cut -c4 on a 3-char mode — blue team's own
  probe error, logged honestly).
- R4 defused w/ proof: zapret stop removes its NFQUEUE rule
  (ExecStopPost, live-tested: rule gone after stop).
- R5 (H, no change): no tarball .sha256 sidecar for install.sh —
  Windows cores verify via sidecar; Linux transport relies on
  HTTPS + tag pinning (the threat the tag-pin fork already closed);
  noted as a H-level hardening candidate only.
- R6 clean: root-owned binaries, no caps on system copies.
- tests 105 -> 106 (zip-bomb guard pin incl. the source-shape and
  central-dir expression probes).

## v1.12.7 — repeat-discover round D: the uninstall resurrection race (2026-12-20)

- B: LIVE-FOUND — after uninstall, doroga.service stayed ACTIVE with
  ports bound. Root cause chain: install sets run_enabled; a
  timer-fired build passed the gate and started the core; the
  stop pass raced Restart=always; and the final stop came AFTER
  unit removal + daemon-reload, so it no-oped on the unloaded
  unit — the core survived as an orphan and re-adopted when the
  units were re-staged. FIXED, three layers:
  1) run_enabled/tun_enabled cleared BEFORE the stop pass (an
     in-flight build can never pass the gate mid-teardown)
  2) an explicit `systemctl kill --kill-whom=all` on the core unit
  3) a final uid-scoped pkill of the core binary — no orphan can
     survive unit removal
  VERIFIED live: install -> uninstall leaves core inactive, 0
  ports bound, 0 sing-box processes, 0 unit files.
- tests 104 -> 105 (uninstall-kills-everything pin incl. the
  marker-before-stop ordering).

## v1.12.6 — repeat-discover round C (2026-12-20)

- C: apply_pending's rollback had no else — a missing `.bak` (first
  update ever) left the broken staged core with no message. Now a
  named notification + repair hint. Never fail silently.
- Verifications (no change needed): reality-direct refresh is
  idempotent (9 rules, no duplication), the timer calendars are
  boot/interval-style (60s/1h/6h — correct for a home host), tier
  names are auto- prefixed so customs cannot shadow built-ins,
  status on a staged host degrades with the named error.
- tests 103 -> 104 (rollback-else pin).

## v1.12.5 — repeat-discover round B (2026-12-20)

- B: the subscriptions submenu printed options 1..5 with option 4
  missing — pressing 4 fell through silently (no handler, no
  feedback). Renumbered to 1..4 sequential.
- C: the strategy submenu printed 1,2,3,4,6 — option 5 was dead
  air (the awg on/off entry kept its old 6). Renumbered to 1..5.
- B: FUZZ FIND — uri_to_singbox accepted garbage links as tiers:
  `vless://aaaa…` (no @) imported with host=aaaa…, port=443 and an
  EMPTY uuid; the dead tier polluted the selector, and a malformed
  pasted link looked like a successful import. The parser now
  rejects hostless/credential-less links for vless/vmess/trojan/ss
  (fuzz: binary/empty/yaml-not-list/json-dup-crash all still fail
  NAMED; real vless+@ imports fine).
- C: probe_lane crashes with a raw FileNotFoundError when
  awg-engine.json is missing — now a named verdict.
- C: the prober's APP resolution left a literal ~ when $HOME is
  unset (cron/sudo envs) — uid fallback.
- tests 102 -> 103 (menu sequencing + uri-parser pins).

## v1.12.4 — repeat-discover round A (2026-12-20)

- B: `doroga install` enabled units + timers + STARTED the core
  WITHOUT setting run_enabled — an armed-but-unmarked state where
  the boot autostart bypassed the gate (a pre-cut install would
  activate the staged core). Install is now THE CUT: it sets
  run_enabled in the same breath as enable --now. The staged host
  (installer-created units) stays inert until install.
- B: `restart` reported statuses but exited 0 on a failed core —
  now exits 1 with "restart FAILED for: ...". A failed restart is
  a failed CLI.
- B: tun off contained an unconditional service start whose comment
  assumed the marker was gone — the stop -> tun off edge started
  the core on a pre-cut host. Removed (the build gate decides).
- pass: dead import in path_shims.py; unquoted $2 in install.sh.
- The uninstall-CLI-keeping contract was RE-AFFIRMED (a proposed
  "fix" was rejected by the existing pin — the suite catches me).
- tests 99 -> 101 (install-cut marker pin, tun-off edge pin).

## v1.12.2 — immaculate-pass + pin ceremony (2026-12-20)

- Release discipline enforced: install.sh + doroga-win.ps1 pins moved
  to v1.12.2 in the SAME commit as the tag (v1.12.1 silently shipped
  with pins at v1.12.0 — fresh installs would have MISSED the
  unorthodox fixes incl. the probe-unit self-kill fix).
- Dead code removed from zapret_probe.py (_start_driver +
  _linux_start; the Linux sweep uses the single-root-unit driver).
- docstring + README: run_enabled semantics, `zapret probe` on the
  command surface, the pin/release discipline documented; test count
  94 -> 99.
- tests unchanged at 99/99.

## v1.12.1 — unorthodox-issue finds (2026-12-20)

Four non-evident issues found by targeted hypothesis-probing:

- B: the probe unit's `pkill -f 'nfqws --qnum=201'` MATCHED ITS OWN
  wrapper cmdline (the pattern lives in the sh -c text) and SIGTERM'd
  the unit at the first candidate's cleanup — subsequent candidates
  ran with NO rule, silently voiding the sweep (a clean lane masked
  it: all candidates "matched" for the wrong reason). Fixed: kill by
  the captured PID ($WPID), never pkill-by-pattern.
- B: the run_enabled gate blocked restarts for a RUNNING core without
  the marker — a live core kept a STALE config after build. Fixed:
  the marker gates START-when-inactive only; a running core restarts
  regardless (stale config is the worse failure).
- B: migration gap — hosts with tun_enabled from <= v1.11.1 have no
  run_enabled; after the upgrade their core would stop auto-starting.
  Fixed: the tun flag materializes the marker once at build.
- Q: run_enabled/tun_enabled survived a plain uninstall — a reinstall
  would auto-start on the first build. Uninstall now clears lifecycle
  flags; `tun status` shows run_enabled.
- tests 98 -> 99 (migration + uninstall-clear pins; gate test widened
  for the stale-config rule).

## v1.12.0 — the two audit forks, developed + live-verified (2026-12-20)

Fork A — installer tag-pinning (the frs discipline):
- install.sh now defaults to a PINNED audited tag (v1.12.0) instead of
  `releases/latest` (re-pointable; a compromised push would install
  itself). DOROGA_TAG overrides for testing/CI — same escape hatch as
  the frs FRS_REF. The Windows installer's pin was DRIFTED at v1.9.4
  (5 releases stale, served /win carried it) — now v1.12.0, redeployed
  to the served endpoint.
- the release ceremony now includes the pin bump (install.sh +
  doroga-win.ps1) — one-commit discipline, like frs.

Fork B — run_enabled marker gates auto-start:
- NEW marker ~/.doroga/run_enabled, created ONLY by the user's cut
  actions (`doroga tun on`, `doroga start`), cleared by `stop`.
  Without it, cmd_build and apply_pending apply configs/binary swaps
  but NEVER start the core (pre-cut staging is inert — the v1.11.1
  audit found builds silently activating the staged core). With it,
  the never-interrupt semantics hold (config applied immediately,
  deferred updates restart the core and roll back on failure).
- tun off keeps the marker (socks-only service stays running; it
  explicitly starts the core after the rebuild); only `stop` ends
  run-enabled.
- LIVE-VERIFIED on the host: build without marker -> "core NOT
  started", core inactive; with marker -> active; start/stop marker
  lifecycle round-trips; host restored to staged-not-running after.
- tests 94 -> 98 (TestRunEnabledGate: gate presence + ordering,
  apply_pending gate, marker lifecycle, installer pin contract).

## v1.11.1 — deep-audit fixes (2026-12-20)

Deep 2e2 production audit (coda/BMad, six roles) findings shipped:
- B: probe-engine configs (carry the AWG private key) are now chmod
  0600 — the prober previously wrote them world-readable in a 0755
  app dir; a killed probe left a key file exposed.
- Q: README test count 79 -> 94.
- Q: release tarballs must be built with git archive (make-release-
  tarball.sh) — the v1.11.0 tarball shipped windows/__pycache__ from
  a raw worktree tar; the live asset was rebuilt clean.
Open decision forks (reported, not silently resolved):
- the served installer defaults to releases/latest (DOROGA_TAG
  overridable) vs the frs tag-pin discipline.
- cmd_build auto-starts the core when the tunnel is dead — correct
  post-cut, but any pre-cut build silently starts the staged core
  (observed on the host during this audit; host restored).

## v1.11.0 — sudo operations at the bare minimum (2026-12-19)

Prompt-count audit per command; everything batched to one-or-zero:

- zapret probe: was 8-14 root prompts (stop zapret + per-candidate
  nfqws/iptables + restart). NOW: ONE root systemd-run unit drives the
  whole sweep via marker files (ready-i/go-i/go-abort) — it stops the
  live zapret, sweeps every candidate (rule+nfqws per candidate),
  restarts zapret, and cleans up. Live-verified: exactly ONE unit
  spawn for the entire probe; zero iptables/nfqws residue; CLEAN-lane
  short-circuit skips the sweep and restarts zapret promptly.
- strategy zapret set: was 2 sudo calls (cp .bak + install) -> ONE
  sudo bash -c (cp -p live unit, then install).
- zapret on/off, root-setup, uninstall --purge, tun on: already one
  root call per explicit action (unchanged).
- reality-direct status: already prompt-free (service state; nft count
  when readable).
- plain sweep candidate: bare nfqws is a pass-through (measured) — no
  desync flags for the baseline.
- tests unchanged 94/94 (rollback pins updated to the merged sudo
  form).

## v1.10.1 — `doroga zapret probe` alias (2026-12-19)

- cmd_zapret gains the probe action (forwards to the strategy
  auto-detector with --apply passthrough): `doroga zapret probe`
  is the natural entry (no need to know the strategy subcommand).

## v1.10.0 — zapret strategy auto-detector & prober (both platforms) (2026-12-19)

- zapret_probe.py: three-phase detector — (0) bare-lane e2e probe via
  the REAL AWG engine on an isolated port (verdicts: clean / corrupt /
  unreachable); (1) candidate sweep (plain/fake/disorder/default/
  split/ttl), each scoped to udp/51820 ONLY — the REALITY ports are
  never desynced (the poison lesson); (2) best = exit-IP match +
  lowest latency, --apply persists via the zapret preset mechanism.
- Linux driver: nfqws on temp queue 201 under a NAMED systemd-run
  unit (one root prompt), trap + named-stop teardown (live-verified:
  rules-201 0 after stop, no residue). Windows driver: winws2 with
  --wf-udp=51820 --filter-udp=51820 (unit-pinned).
- LIVE VERIFICATION on this host: probe_lane exit the VPS IP in
  1.2s (CLEAN verdict — correct: this lane is not DPI-blocked);
  full six-candidate sweep through the real driver: all MATCH,
  best=disorder 0.48s, clean teardown.
- CLI: `doroga zapret probe [--apply]`; menu option 4 gains the
  probe action. The probe engine uses a test port and the real
  identity; the live zapret is stopped during the sweep and restarted.
- tests 91 -> 94 (candidate scoping incl. the REALITY-poison pin,
  engine rebinding, best-selection via outcome queue).

## v1.9.4 — uninstaller must be deployed + presence gate (VM battery)

- VM battery: the final report referenced
  windows\doroga-win-uninstall.ps1 but stage 4 never copied it — the
  uninstall path was broken on a fresh install. Stage 4 now ships the
  uninstaller; a presence gate after stage 6 fails fast when the
  release tarball is missing it.

## v1.9.3 — installer stage 8 fix: clash-api auth + direct core launch (VM battery)

- stage 8 poll 401'd: /proxies/sel needs the Bearer token from
  experimental.clash_api.secret — the poll now reads it from the
  built config.
- doroga-core.cmd launches sing-box.exe directly (no python execv
  indirection in the autostart path).
- VM battery: stages 1-7 green on v1.9.2; stage 8 diagnosed via
  direct-core probe (ALIVE + 401).

## v1.9.2 — rule-set format explicit (go1.27 core schema) (2026-12-19)

- The Windows fork build (go1.27.5 toolchain) rejects implicit .srs
  format sniffing: route rule_sets now carry "format": "binary"
  explicitly. The go1.26 Linux core accepts the explicit key too —
  one config shape for both. Found via the VM battery (stage 7:
  missing format / unknown rule-set format probes), verified RC=0
  on the Windows core with "binary".

## v1.9.1 — Windows build fix: .exe core paths (VM battery find) (2026-12-19)

- the VM battery's stage-7 failure: doroga.py looked for bin/sing-box
  while the Windows core is bin/sing-box.exe. path_shims.install() now
  rewrites BIN/STAGED_BIN/XRAY_BIN with the .exe names on Windows.
- pin test added (TestWindowsShim.test_shim_fixes_exe_paths).
- tests 90 -> 91.

## v1.9.0 — Windows installer (Path A native; Flowseal zapret) (2026-12-19)

- windows/doroga-win.ps1: native Windows installer (PS 5.1). Reality-
  driven stages ([rA] discipline, no state file); tag-pin to v1.9.0;
  named-refusal prereq probe (Win10+, python 3.11+ via py launcher OR
  the Programs\Python direct-path scan); gates before swap; cores
  SHA256-verified; zapret = Flowseal's WINDOWS build (winws2.exe +
  WinDivert, admin-elevated, AWG-lane-only desync udp 51820 — the
  REALITY ports stay untouched, same poison lesson as Linux). Linux
  doroga keeps bol-van's Linux zapret unchanged.
- windows/path_shims.py: platform shim — systemctl lifecycle ->
  schtasks (is-active via task query RUNNING, restart -> end+run),
  nft/iptables/setcap/getcap -> named no-ops; correctness pinned by
  TestWindowsShim (2 tests, fake schtasks).
- windows/doroga-win-uninstall.ps1: backup-first teardown, --purge
  leave-no-traces (same contract as the Linux uninstaller).
- release assets: sing-box-windows-amd64.exe (fork, with_awg),
  xray-windows-amd64.exe, sha256 sidecars for both.
- S1 spike: fork builds clean for windows/amd64 (go1.27.5,
  with_awg+clash_api+utls), runs on Win11 26100, configs check. The
  VM egress swallows AWG UDP handshakes for ANY guest (Linux control
  proved identical) — live Windows handshake deferred to native
  network.
- tests 90 -> 92 (TestWindowsShim).

## v1.8.39 — revert/undo thorough testing; apply_pending pre-check (2026-12-19)

Thorough behavioral testing of every undo mechanism surfaced ONE real
defect, now fixed + pinned:

- apply_pending swapped the staged core into place and refreshed
  BIN.bak BEFORE the activation check — a broken staged binary would
  have overwritten the last-good rollback point with itself, then the
  rollback would have restored garbage (live-drill caught it: the
  swapped-broken-core test restored a corrupted core).
- NEW pre-validation: the staged binary runs `check -c CONF` (or the
  exec raises OSError for a non-executable file) BEFORE the swap —
  any failure aborts the apply, removes the staged file + pending
  marker, and leaves the running core untouched.
- BIN.bak is now refreshed ONLY in the success branch, after the new
  core activates.
- Tests 80 -> 88: revert restores byte-identical + resets 0600 +
  restarts; no-op revert; clean errors (no .bak, no config); .bak
  lifecycle across two builds; awg .bak never clobbered; rollback-map
  rows exist in code; staged-core pre-check abort; .bak-refresh
  ordering pins. Live drill battery (3 paths, isolated sandbox,
  real fork binary + stubbed systemctl): garbage staged -> abort;
  valid staged -> activation fail -> rollback from .bak; valid staged
  -> activation ok -> .bak refreshed.

## v1.8.38 — suite isolation: uninstall tests can no longer touch the real user dir (2026-12-19)

- AUDIT FIND: TestUninstallFlow ran cmd_uninstall against the REAL
  ~/.config/systemd/user — the os.remove unit loop silently deleted
  the staged doroga units on every suite run (found during arc
  finalize parity when the units had vanished a second time).
- All cmd_uninstall call sites now redirect UNIT_DIR into the temp
  sandbox and restore it afterwards; fake unit files are pre-created
  in the sandbox so the removal path is still exercised.
- NEW guard test: every class test calling cmd_uninstall must
  sandbox + restore UNIT_DIR (structural pin, self-excluded).
- tests 78 -> 79.

## v1.8.37 — uninstaller: proper cleanup + leave-no-traces purge (2026-12-19)

- `doroga uninstall --purge` now tears down the ROOT footprint in ONE
  sudo call (one prompt): reality-direct + zapret + legacy units
  (disable now), the nft tables (doroga_reality_direct + legacy
  doroga_alpha_bypass), the zapret wrappers (/usr/local/bin
  doroga-nfqws, doroga-ipset, doroga-reality-direct.sh), the NFQUEUE
  rule and daemon-reload. Previously the root artifacts survived any
  uninstall.
- Backup-first order: the config tarball (0600) is written BEFORE any
  removal so a sudo failure never destroys the config without a copy;
  a failed root cleanup prints the exact rerun command.
- leave-no-traces: once the purge COMPLETES, the backup tarball itself
  is removed — the archive exists only as a mid-purge safety net. If
  the purge fails midway the tarball survives.
- plain `uninstall` keeps user data + CLI (F1, unchanged) and now
  EXPLICITLY keeps root marks: they protect a still-live tunnel
  (tearing them down while Throne runs breaks its REALITY flows).
- README: Uninstall section + rollback-map row updated.
- tests 75 -> 78 (root-artifact coverage, single sudo call, archive
  removal, no-sudo on plain uninstall).

## v1.8.36 — 4Diana credit (2026-12-19)

- README: visible credit for the bundled 4Diana feed in the Import
  section (it was already listed in the collapsible Credits & lineage
  Data block; now the bundled default is credited in the main body).

## v1.8.35 — universal manual import (two import options only) (2026-12-19)

- `doroga sub add` now accepts ANY of: http(s) subscription URL, local
  file path (txt/md/json/yaml/clash/singbox/generic), or an inline
  vless/trojan/ss/vmess protocol link; free text and markdown with
  embedded links are scanned for links anywhere in the body (one
  universal regex pass replaces the line-start-only check).
- an amneziawg client profile file ([Interface]/[Peer]) is detected and
  converts into the AWG engine config (endpoints/awg schema, junk
  params, header protection key), provisioning the engine itself; the
  previous engine config is kept at awg-engine.json.bak (rollback).
- JSON branch falls through gracefully when a bracket-leading body
  isn't valid JSON (real bug caught by live test: awg confs started
  with '[' and crashed json.loads).
- fetch() reads real local paths (user-typed, trusted); `file://`
  SCHEMES remain refused (injection surface intact). Local-file subs
  rebuild from the path on refresh.
- tests 73 -> 75 (universal formats, bracket-not-json fall-through,
  scheme gate updated to the new semantics).

## v1.8.34 — provider traces removed; built-in 4Diana import (2026-12-19)

- Zero provider traces in the product: README, CHANGELOG, comments and
  unit descriptions no longer name any personal/third-party provider —
  only the MECHANICS learned from them remain (universal import, the
  override-file mark model, the second-provider migration lessons).
  The sole surviving names are the legacy-unit retirement code (it must
  FIND the old unit to remove it) and the no-trace guard tests (they
  must know the banned tokens to enforce the rule).
- NEW `doroga sub diana` — the bundled 4Diana public feed is the only
  built-in subscription; imported explicitly on demand into the custom
  registry (auto-diana tier always exists; this registers it as a named
  entry). Live-verified: 500 nodes import + build.
- Menu option 11 reworked: 1) import 4Diana subscription, 2) paste your
  link (manual, any provider), 3) list, 5) remove — every choice wired.
- Tests 71 -> 73 (diana builtin import, menu-choices-all-wired,
  no-trace guard extended to all known provider names and IPs).

## v1.8.33 — rollback layer (2026-12-19)

Every destructive action now carries a proven undo:
- build keeps config.json.bak before the replace; NEW `doroga revert`
  restores the last working config and restarts (verified byte-identical
  round-trip in an isolated scratch).
- strategy awg junk/padding preserves awg-engine.json.bak on the first
  mutation (never clobbered by later tweaks).
- strategy zapret set keeps /etc/systemd/system/zapret.service.bak via
  sudo before overwriting.
- README Rollback map table: action -> safety -> undo for all eight
  mutating paths (config, awg engine, zapret unit, staged core, tun,
  purge, reality-direct refresh, tier failover).
- Tests 70 -> 71 (rollback-safeguards pin).

## v1.8.32 — pearl polish (2026-12-19)

Documentation and wording aligned with the v1.8.31 reality:
- README REALITY-direct section rewritten: the three mark sources
  (always-on VPS baseline, VPS-scoped config derivation, third-party
  via doroga-reality-ports override with live evidence), `refresh`
  added to the lifecycle, zapret-never-desyncs-REALITY warning.
- stale command-surface references removed (strategy mux on/off,
  reality sni/fp, the v1.8.20-era wording); multiplexing note now
  describes per-link reality.
- reality-direct added to the command surface; Testing section added
  (self-contained suite, 70 tests).
- install.sh / root-setup.sh header and completion lines say
  "REALITY direct" (the v1.8.20+ name), not "bypass".
- doroga-reality-direct.service Description widened (marks any
  override IP, not only VPS ports).
- full menu/dispatch audit: 20 commands, all wired, none dead.

## v1.8.31 — VM cut-rehearsal fixes (2026-12-19)

Dress-rehearsal of the Throne->doroga hand-cut on the VM found five
defects, all fixed:
- getcap resolved by absolute path (missing from non-root PATH on
  Debian -> caps checks crashed)
- TUN inbound address was a literal placeholder, breaking every
  `tun on`; now allocated at build time (host/uid-derived private)
- release core rebuilt with with_gvisor (TUN needs it) on top of
  awg+clash_api+utls
- TUN config uses the merged `address` field (inet4/6_address
  deprecated since 1.10, removed in 1.12)
- build start/restarts the core based on actual unit state
  (try-restart no-ops on inactive units); tun-up check polls 20s
Rehearsal verdict: tun comes up, auto_route captures, auto-rollback
fires cleanly. VM DNS (DoH-via-host-Throne) is an environment
artifact, not a product defect. Tests 69 -> 70.

## v1.8.30 — VPS-scope reality-direct derivation (2026-12-19)

- Live transition test: config-derived marks were being applied to
  EVERY reality outbound, breaking public-feed nodes (diana) whose
  working path is the tunnel. Now scoped to the install VPS only;
  third-party providers enter via the override file.
- Full-stack transition matrix verified live (doroga only, real
  traffic): doroga-awg 204, doroga-xhttp 204, doroga-sb 204,
  auto-diana 204.
- v1.8.29 was folded: inline sub links (vless:// etc) pass the
  fetch gate as bodies (they are subscriptions, not fetchable URLs).

## v1.8.28 — diana tier: obscure decoy SNIs first (2026-12-18)

- Second-provider live test (4Diana feed) found: REALITY nodes with
  well-known decoy SNIs (python.org, cloudflare.com, ...) fail
  ("reality verification failed") on hosts whose TUN sniffs and
  re-dials known SNIs; obscure-SNI nodes from the same feed pass real
  traffic (home -> tunnel -> node; forced urltest delay 384 ms).
  diana candidate sort now ranks obscure-SNI REALITY nodes first.
- Verified live: feed node on clean egress (alpha) exits with the
  node's own IP; converter byte-exact; fork-core config check PASS.

## v1.8.27 — VPS baseline never optional (2026-12-18)

- Second-provider live test found: adding an override entry replaced
  the entire derived set, silently dropping the install VPS 8443/8444
  marks (primary provider's REALITY lanes unprotected). Baseline is now
  added unconditionally; derived/override entries ADD providers and can
  never remove the primary.

## v1.8.26 — root-nft hint (2026-12-18)

- `doroga reality-direct status` prints the exact sudo nft command when
  nft requires root (this host) instead of a dead-end "not readable".

## v1.8.25 — legacy-unit migration (2026-12-18)

- root-setup now retires the pre-v1.8.24 hand-built unit name
  doroga-alpha-bypass (unit file, enablement, nft table) AFTER the
  doroga-reality-direct table is live — hosts migrating from the
  hand-built era keep REALITY protection continuous (no window where
  tunnel capture could hairpin new handshakes).
- Tests 68 -> 69 (migration-order pin).

## v1.8.24 — six-role audit (2026-12-18)

Roles: meticulous engineer, strict auditor, vicious hacker, creeping
vulnerability, clueless idiot, master coordinator.

- CRITICAL (auditor/hacker): the shipped sing-box asset was UPSTREAM —
  no awg support at all. The AWG engine schema doroga wrote (type
  amneziawg, junk_packet_*) was rejected by every real binary. The
  release core is now the amnezia-box fork built with
  `with_awg with_clash_api` and VERIFIED against the real binary:
  main config PASS, awg endpoint + jc/jmin/jmax/s1 PASS, strategy
  rewrite PASS. Correct awg-engine.json schema documented in README
  (awg is an endpoint: `endpoints:[{type:awg,...}]` + route.final).
- strategy awg junk/padding now writes the REAL fork keys (jc/jmin/
  jmax, s1) into the awg endpoint, not obsolete junk_packet_* names.
- H1: `doroga tun on` NameError crash (undefined VPS) fixed -> VPS_IP.
- H2: subscription URLs restricted to http/https (file:// local read).
- H3: diana feed tags sanitized (no colons/spaces in tags).
- C1: staged core updates atomic (pid-tmp+replace); cmd_update probes
  STAGED_BIN when BIN missing.
- C2: uninstall --purge backup archive chmod 0600 (held keys).
- C3: tarfile.extractall filter='data' (traversal guard).
- I1: clash subs no longer traceback without PyYAML — clean message.
- A1: strategy help lists 'port'; menu dead entries removed earlier.
- A2: shipped doroga.service pinned identical to units() template.
- Tests 61 -> 68 (all findings regression-pinned).

## v1.8.23 — redundancy/empty-tail audit (2026-12-18)

Full-stack audit, prompted by a production-readiness question. Found and fixed:

- CRITICAL: `doroga build` crashed with `NameError: awg_socks_member`
  (v1.8.20 rename leftover at the selector-members line) — EVERY build
  failed since v1.8.20. The regression test had pinned the broken line
  instead of the behavior.
- EMPTY TIERS: with no subscription nodes and the diana feed down, the
  config shipped urltest tiers with ZERO members — sing-box rejects them
  ("missing tags") and the build died. Empty tiers are now skipped and
  the selector falls back to `direct` (verified with the real binary).
- EMPTY TAIL: `strategy awg junk/padding` edited awg-client1.conf — a
  file the engine never reads (it runs awg-engine.json). The command
  restarted the engine after changing nothing. Now edits the real
  engine keys (junk_packet_count/min/max, init_packet_junk_size),
  verified by probe.
- DEAD MENU ENTRIES: strategy submenu still advertised the removed
  per-provider `reality sni/fp` and `mux on/off` commands.
- UNUSED IMPORTS: `_sp` (subprocess) in cmd_strategy, `re` and a
  duplicate `unittest` in the test file.
- STALE DOCS: README still documented `strategy reality sni`,
  `strategy mux`, and "writes the right file, rebuilds"; .gitignore
  carried legacy secret entries for files that no longer exist
  (provider identity/params files, awg-client1.conf);
  doroga-reality-ports now gitignored (it's user-generated config).
- Tests 58 -> 61 (empty-tier guards, awg-engine strategy target,
  no-broken-name, no-dead-menu pins).

## v1.8.22 — arbitrary remote ports (2026-12-18)

- reality-direct targets are now (server,port) PAIRS derived from ALL
  reality-enabled outbounds in config.json and xray-engine.json — any
  server, any port the remote assigns. No hardcoded ports, no single-
  server assumption.
- NEW override file ~/.doroga/doroga-reality-ports: one line per
  target, bare PORT (assumed the install VPS) or IP,PORT — covers
  ports not yet in any built config (e.g. remote assigned before
  `doroga build`).
- NEW `doroga reality-direct refresh`: sudo restarts the unit so
  rule changes apply without a reboot. Fixed a real heredoc bug
  found by the VM: backticks in a comment inside the generation
  heredoc executed as command substitution (`port: command not
  found`).
- Tests 57 -> 58 (arbitrary-ports semantics; heredoc wellformedness).

## v1.8.21 — reality-direct heredoc fix (2026-12-18)

- v1.8.20's generated /usr/local/bin/doroga-reality-direct.sh was
  broken: the `$(python3 <<'PYEOF' ...)` command substitution closed
  on the same line as the heredoc opener, so sh executed the python
  body as shell commands and the unit crashed on start. Fixed: the
  closing `)` now sits on its own line after the PYEOF terminator.
- VM-verified derived-ports logic: with a config.json containing
  reality outbounds at 7777/8888 (plus a reality-disabled node and a
  non-VPS reality node), the unit marks exactly 7777+8888 to the VPS —
  provider-agnostic derivation, no hardcoded ports.
- Tests 56 -> 57 (heredoc wellformedness regression guard).

## v1.8.20 — provider-agnostic build (2026-12-18)

- REMOVED all provider-specific surface: the static provider REALITY node,
  provider params/identity files, `strategy reality sni|port|
  fingerprint` and `strategy mux on|off` write paths, the install UUID
  prompt, and the provider tag names (-reality/-awg/-xhttp).
  Identity and tuning now travel with each imported subscription link
  (`doroga sub add <vless://...>`); engine socks members are generic
  (vps-awg / vps-xhttp); bind-interface matches VPS outbounds by server,
  not by provider tag.
- RENAMED doroga-alpha-bypass.service -> doroga-reality-direct.service:
  provider-neutral name; the nft script derives the REALITY ports from
  the built config (reality outbound server_ports) with the standard
  8443/8444 as the pre-build fallback; VPS IP still from hosts.json.
- zapret-ipset is now GENERATED at root-setup from the current VPS
  (+ user extras), never shipped with provider IPs.
- Installer no longer prompts for a client UUID: the product assumes
  nothing about any provider; nodes come in via subscriptions.
- Tests 54 -> 56 (provider-neutrality now enforced across doroga.py,
  root-setup.sh, install.sh, the unit; strategy-reality-removed guard).

## v1.8.19 — production REALITY bypass + zapret lane fix (2026-12-18)

- NEW doroga-alpha-bypass.service (installed by DEFAULT in root-setup):
  root nft unit marks VPS tcp 8443/8444 with fwmark 0x2024 at priority
  mangle-1 — REALITY handshakes go DIRECT before any tunnel prematch
  chain (Throne, doroga-awg) can capture them into a broken hairpin.
  Parameterized from hosts.json VPS_IP at root-setup time. CLI:
  `doroga bypass status|install|remove`.
- zapret.service FIXED: desyncs ONLY udp/51820 (AWG lane). The
  fake,disorder2,badseq desync corrupted raw REALITY ClientHellos on
  8443/8444 — new handshakes hung (established sessions only survived
  via keepalives). root-setup purges legacy TCP NFQUEUE rules on
  upgrade (migration from pre-v1.8.19 installs).
- install.sh now fetches libnetfilter_queue.so.1 into $APP/libs (the
  nfqws wrapper needs it; previously the lib was never shipped, so
  --zapret could not run on a fresh install).
- 54 tests (was 45): bypass unit/root-setup semantics, zapret lane
  guard, lib-fetch regression, CLI dispatch.

## v1.8.18 — immaculate pass (2026-12-18)

- DEFAULT_PORTS single source of truth (was literal + 2 fallbacks).
- Removed stray gitignored hosts.json from the working tree.
- Documented path re-proven live: timers enabled + watchdog tick OK.

## v1.8.17 — printed-instruction fix + escalation proof (2026-12-18)

- A: quick-start steps now include `doroga install` (the only timer-
  enabling command). TestInstallerSteps pins the printed line.
- Live watchdog escalation proven: dead tier -> ladder through all
  ORDER incl. engine holes -> ALL TIERS DEAD, service left up ->
  recovery on firewall restore.

## v1.8.16 — correction release (2026-12-18)

- v1.8.15 claimed TestAtomicWrite tests it never shipped (class-name
  collision silently skipped the append; notes overclaimed 43/43).
  TestAtomicWriteConcurrency (2 tests) now real: pid-uniqueness
  structural check + concurrent-process no-crash (mutation red).
- 43/43 green.

## v1.8.15 — atomic-write helper race (2026-12-18)

- M1: _atomic_write used a fixed '.staged' tmp — concurrent
  processes (watchdog timer + manual CLI on WSTATE/PENDING/params)
  raced: one os.replace removed the tmp under the other
  (FileNotFoundError, lost updates). pid-unique tmp now; the
  round-1 fix is in the SHARED helper, not one call site.
- Watchdog core-down: clean exit + recovery live-verified.
- TestAtomicWrite (2 tests).

## v1.8.14 — unit-source unification (2026-12-18)

- A: doroga.service unified — units() now emits the repo template
  byte-identically (direct binary, RestartSec=5, After=network.
  target). TestUnitParity pins it; VM-proven md5-equal either order.
- B: setkey awg .conf write atomic (round-5 sweep miss).
- C: cmd_install missing-config: clean message instead of assert.
- Interactive tty install path proven (pty prompts via /dev/tty).

## v1.8.13 — uninstall flow fix (2026-12-18)

- F1: plain uninstall removed the CLI link, so the printed
  'doroga uninstall --purge' instruction was unexecutable — the
  purge backup never ran and a manual rm -rf destroyed the config
  without backup (the user's own uninstall sequence, reproduced in
  the VM). Plain uninstall now keeps CLI + app dir; purge backs up
  first, then removes link + app dir; absent-app purge is a no-op.
- TestUninstallFlow (2 tests).

## v1.8.12 — VM vacuum-test fixes (2026-12-18)

- B6 (Critical): fresh installs could not start the core — the
  selector hardcoded 'doroga-awg' but that outbound exists only
  when awg-engine.json is provisioned. `check` passed, `run` died
  (FATAL dependency not found). Found in a Debian 13 QEMU vacuum
  test; every prior E2E pre-provisioned the engine or never started
  the service. Selector members now conditional.
- B7 (Critical): `curl | sh` + read prompts consumed the script pipe
  and wrote garbage into hosts.json (the literal line "next steps:")
  then tracebacked. Prompts now via /dev/tty (silent when absent),
  DOROGA_VPS / DOROGA_UUID env overrides for headless, named failure
  instead of corruption. dash-safe.
- TestFreshInstallSelector gate; TestLocalPortResolution made
  hermetic (ran from a missing-APP dir).

## v1.8.11 — BMad round 5: write-site + input hardening (2026-12-18)

- B1 fetch(): missing-cache fallback no longer raises — dead network
  + never-cached is a WARN + empty, not a traceback.
- B2 engine config (xray/awg listen_port): write is atomic — the
  sibling of the round-3 local_ports fix the grep missed.
- B3 strategy reality sni: domain validated before persist; garbage
  can no longer poison every later (timer) build.
- B4 build rule fetch: atomic tmp+replace — no partial .srs can
  masquerade as a fetched rule-set forever.
- TestWriteAndInputHardening (4 tests); fetch-fallback mutation
  caught red.

## v1.8.10 — BMad round 4: timer hardening + probe fallback (2026-12-18)

- C: notify() silent-fails when notify-send is missing — the
  watchdog's corrupt-state recovery called notify first, so a
  headless box killed the recovery itself.
- E: rule-set writes atomic (tmp+replace) in both update paths —
  rules/ is read by the live core.
- A: probe falls through ifconfig.me -> api.ipify.org; a blocked
  probe domain can no longer fake "tunnel dead" and trigger an
  unnecessary restart (never-interrupt integrity).
- B: load_cfg guards corrupt config.json with a clean message.
- TestTimerAndProbeHardening (4 tests); probe-fallback mutation
  caught red.

## v1.8.9 — B1 completion (2026-12-18)

- cmd_strategy port block read local_ports.json directly, bypassing
  the v1.8.8 guarded helper — truncated file still tracebacked.
  Now resolves via _local_ports(); regression test asserts the
  direct read is gone. Caught by the as-shipped gate, not the suite.

## v1.8.8 — BMad round 3: corrupt state + auth + interrupts (2026-12-18)

- B1 local_ports.json: guarded read (defaults + WARN on corrupt),
  atomic strategy-port write — the non-atomic write was the
  corruption source; every probe/test/strategy tracebacked on a
  truncated file.
- B2 api(): 401/403 (stale secret) and URLError (core down) now
  clean messages + rc=1 instead of tracebacks.
- B3 test deep: selector restore in a finally — Ctrl-C no longer
  leaves the stack on a random tier.
- TestCorruptStateAndAuth (3 tests); B1-guard mutation caught red.

## v1.8.7 — BMad round 2: fresh-install degradations (2026-12-18)

- B1 status, B4 update, B5 check: fresh-install tracebacks replaced
  with clean actionable messages (missing config / missing binary).
- B2 strategy zapret set: /etc write now staged + applied via sudo
  install — preset switching only ever worked for root.
- B3 sub add: EOF guard for headless/piped invocation.
- TestFreshInstallGuard: 3 tests; api() guard mutation caught red.

## v1.8.6 — BMad fuckup-matrix audit (2026-12-18)

- B1 (Critical): default unpinned one-liner 404'd all three core
  binaries — FETCH_BIN built releases/download/latest/... but GitHub
  only expands 'latest' in releases/latest/download/... (the tarball
  fetch had the right form). Only pinned-tag installs worked; the
  E2E always pinned, so the default path was never probed. Fixed +
  demonstrated unpinned.
- B2: uninstall leaked engines — doroga-awg.service / -xhttp.service
  stayed enabled and running after uninstall (tunnel up, unit
  survives reboot). Now torn down with the core.
- B3: strategy port on a never-installed engine unit claimed a
  restart that never happened; now tolerates missing unit/config.
- B4: probe()/test-deep hardcoded 127.0.0.1:20808 — after a port
  change the watchdog probed the stale port, saw a HEALTHY tunnel
  as dead and escalated/restarted the live core (never-interrupt
  blind spot). Both resolve the configured port now; regression
  gate added (mutant check: suite had zero assertions before).

## v1.8.5 — CRITICAL: restored the shebang (2026-12-18)

- The v1.8.2 docstring rewrite dropped line 1 (#!/usr/bin/env python3):
  bare `doroga` fell back to bash mis-parsing Python, and the systemd
  timer services (watchdog/build/update) failed EVERY tick with
  "Exec format error" for v1.8.2/v1.8.3/v1.8.4 while manual
  `python3 doroga.py` tests stayed green.
- Regression gate added: TestExecutableEntry asserts the shebang and
  bare-execution behavior — the shipped artifact is now tested as it
  executes, not as it imports.
- Watchdog normalizes stale tier names (e.g. removed 'auto-provider') in
  WSTATE on load.

## v1.8.4 — provisioning + concurrency audit (2026-12-17)

- C1 (Critical): fresh installs could NOT build — install.sh claimed
  "the binary is fetched on first build" but nothing fetched the core.
  Fixed: FETCH_BIN step downloads sing-box/xray/nfqws from the release
  assets (atomic .part + mv, keeps existing). Verified end-to-end:
  one-liner lands all three binaries + units in a scratch HOME.
- C2 (latent): cmd_update tracked upstream sing-box; the amnezia fork's
  "unknown" version string accidentally blocked an AWG-killing swap.
  The skip message now says explicitly: fork build, upstream update
  skipped BY DESIGN (upstream sing-box has no AWG).
- A1: config check used a shared tmp name (CONF+'.tmp') — a timer build
  racing a manual `build force` could check/replace each other's tmp.
  Now pid-unique. fetch() cache writes are atomic (tmp+replace) too.
- F3: missing core binary now fails with an actionable message
  ("fetch it first: doroga update / re-run the installer") instead of
  a FileNotFoundError traceback.
- H1: stale sing-box.bak (67MB) removed; install.sh's final message
  corrected.

## v1.8.3 — failure-mode sweep (2026-12-17)

- S1: config write-before-check fixed — sing-box check now runs on the
  tmp file; a failed check leaves the live config untouched (+tmp cleaned)
- S2: provider params file missing no longer bricks the build: None outbounds
  filtered, tier references the provider node only when it exists,
  bind_interface loop guards None (verified: build rc=0 + tier skipped)
- S3: `doroga switch <unavailable-tier>` now reports cleanly instead of an
  HTTP 400 traceback; api() tolerates 400
- S4: strategy awg guards missing awg-client1.conf (was FileNotFoundError)
- S5: zapret list/set both read the ACTIVE unit (/etc/systemd/system)
  — list was showing the stale local template
- S6: rules/ dir ensured in build + update (fresh installs got no rules)
- S7: diana feed fetch guarded — dead network + no cache degrades to
  "continue without it" instead of crashing the build
- S8: fetch() caches chmod 0600 (were 0644 with sub data inside)
- S11: import survives missing hosts.json (was sys.exit at import —
  even `doroga uninstall` died)
- S12: cmd_sub tolerates malformed custom_subs.json (warn + empty)
- S18: menu submenus EOF-safe via _ask() (headless pipes no traceback)
- C1: unit descriptions corrected (provider-era leftovers in all 3
  copies: template, units(), deployed)

## v1.8.0 — BMad audit (2026-12-17)

- Q1: capped two remaining unbounded reads (rule-set fetch, rules zip) at 10MB
- Q2: all state writes now atomic (tmp + os.replace, 0600) — watchdog state,
  last-hash, subscription registry, provider params, pending flags
- Q3: watchdog resets + notifies on corrupt state instead of silently ticking
- H1: removed dead .gitignore entries (provider subscription URLs)
- H2: test suite grew 16 -> 19 tests (atomic write, tier order pin, fetch caps);
  converter tests + port-map dual assertion kept
- H3: CHANGELOG added; README synced (menu 4 submenu, on-demand wording)

## v1.7.1 — zapret strictly manual (2026-12-17)

- zapret disabled live; installable only via root-setup.sh --zapret
- default install = sing-box core + xray engine; AWG on-demand (DOROGA_AWG=1)
- fixed: a provider node used the literal "VPS_IP" as server address (NXDOMAIN)
- menu parity: zapret/awg lifecycle switchable from menu option 4

## v1.7.0 — deep audit round (2026-12-17)

- F1: stale stls key removed from local_ports.json
- F2: port-map test made hermetic (dual assertion)
- F3: dead provider-subscription prompt removed from installer
- F8: root-setup.sh deploys nfqws wrapper + ipset the live unit uses

## v1.6.0 — ShadowTLS dropped (2026-12-17)

- ShadowTLS blocked at protocol level on both a blacklisted and a clean
  IP -> tier, engine, unit, configs, docs removed
- xray engine now included in doroga start/restart (was silently missing)

## v1.5.x — pre-production audits (2026-12-16)

- v1.5.1: menu option 13 uninstall with typed confirmation + optional purge
- v1.5.0: BMad round — README stale names, doroga-sb member cap, 10MB fetch
  caps, 16-test suite (caught the -udp443 normalization gap), cache cleanup,
  country pools in watchdog ORDER

## v1.4.x — the hybrid, definitive (2026-12-16)

- v1.4.1: failure-mode sweep — private files untracked, malformed-subs guard,
  sub-add no stale-cache, watchdog dead-core guard
- v1.4.0: architecture documented (sing-box core + side-kick engines + zapret)

## v1.3.x — subscription pipeline (2026-12-14..15)

- custom subscriptions (doroga sub add|list|remove), format auto-detect,
  Clash->sing-box conversion, capped members

## v1.2.x — transport-tier architecture (2026-12-12)

- provider tiers replaced by transport tiers (sb/awg/stls3/diana)
- engines side-kick pattern: AWG, ShadowTLS, XHTTP
