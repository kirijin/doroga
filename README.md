# doroga

[Русский](README_RU.md) | [中文](README_ZH.md)

<p align="center">
  <img src="assets/icon.svg" width="128" alt="doroga">
</p>

**Headless VPN stack that survives Russian DPI.** One control plane routes
your traffic across three transports: REALITY, AmneziaWG, and upstream
providers. It picks whichever transport works right now. It blocks ads,
scam, and malware before they reach any app on the machine.

Block lists update themselves. Subscriptions refresh hourly. When a transport
dies to censorship, the watchdog escalates to the next alive one and returns
when the first recovers. Emergency tuning lives in a strategy menu, not in
config files.

## Install

One command per platform. Each link detects the OS and the CPU. The
installer pins an audited release tag.

Linux and macOS (amd64, arm64 — Raspberry Pi-class hosts included):

```console
curl -fsSL https://doroga.cache-node.online | sh
```

Windows (PowerShell, amd64 cores, ARM64 via x64 emulation):

```console
irm doroga.cache-node.online | iex
```

The bare link serves a bootstrap that branches on the OS. PowerShell
clients get a TLS 1.2 bootstrap that runs the installer in-process.
`DOROGA_TAG=latest` (Linux) or `DOROGA_REF=latest` (Windows) tracks main
instead of the audited tag. zapret is never installed by default: stage
the AWG engine with `DOROGA_AWG=1 bash install.sh`, add zapret with
`sudo bash ~/.doroga/root-setup.sh --zapret`.

## Interactive menu

Run **`doroga`** with no arguments for a full-screen menu — live tier health
on top, numbered actions below (switch, deep test, strategy, engines, logs,
live monitor).
`q` quits. Empty input refreshes the status. Every option is wired.

## Quick start

The default install is **sing-box + XHTTP (xray)**. AmneziaWG and zapret are
**on-demand only** — installed explicitly, never by default.

The only root matter in the default path is TUN file capabilities, one
sudo prompt:

```console
sudo bash ~/.doroga/root-setup.sh
```

Everything else runs as your user:

```console
doroga start          # core + engines (AWG if provisioned, XHTTP)
doroga switch sb      # pick a tier: sb, awg, 4diana, us, de
doroga status         # selector, tier health, engines
```

> [!IMPORTANT]
> run_enabled — who may start the core
> `doroga start`, `doroga tun on` and the cut sequence are the ONLY
> actions that set `~/.doroga/run_enabled`. Until it exists, `build`
> and deferred core updates apply configs/binary swaps but NEVER start
> the core (pre-cut staging stays inert). `doroga stop` clears it.
> A core that is already RUNNING is always restarted by a build — a
> live process must never keep a stale config.

On-demand extras (never auto-installed):

```console
DOROGA_AWG=1 bash install.sh     # stage the AWG engine unit
sudo bash ~/.doroga/root-setup.sh --zapret   # zapret nfqws + NFQUEUE (strictly manual)
```

> [!IMPORTANT]
> `doroga stop` leaves the machine **unprotected**: traffic goes direct with
> your real IP.

## Command surface

```console
doroga status                # selector, tier health, exit IP
doroga switch sb             # tiers: sb, awg, 4diana, us, de, se, auto-<sub>
doroga test deep             # real-traffic matrix through every tier
doroga build force           # regenerate config (subs, rules, tiers)
doroga install               # THE CUT: enables units + timers (watchdog/
                             # build/update), sets run_enabled, starts the
                             # core — run ONLY at the cut; a pre-cut run
                             # IS the commit moment
doroga update                # rule-sets; auto-updates the core when possible
doroga start | stop | restart
doroga tun on | off | status
doroga strategy <proto> <param>   # zapret presets, awg junk/padding,
                                   # port map — per-link REALITY tuning
                                   # lives in subscription links (per-node
                                   # since v1.8.20), not in a global
                                   # strategy file
doroga zapret probe [--apply]  # AUTO-DETECT the best desync strategy
                                   # (sweeps udp/51820-only candidates,
                                   # ONE root prompt for the whole run)
doroga reality-direct status|refresh|install|remove
doroga sub add <url> [name]  # auto-detect format, convert, import
doroga monitor [--journal]   # live pane: throughput, per-tier rates,
                             # top talkers, logs (the sing-box /logs
                             # stream by default, every platform;
                             # --journal = journald, Linux only)
doroga zapret status|install|on|off
doroga awg status|install|on|off
doroga log [N] | check | watchdog | install | uninstall [--purge]
```

The interactive menu can do anything the CLI can do. Option 4 covers
strategy plus the zapret and AWG lifecycles. Subscriptions live under
option 11. Uninstall is option 12 with a typed confirmation. The live
monitor is option 13.

## Live monitor

`doroga monitor` opens a full-screen pane. It shows throughput, per-tier
rates, top talkers, a log window, and the watchdog state. The default log
source is the sing-box `/logs` stream. It works on every platform.
`--journal` switches to journald on Linux. A quiet core shows `STALE` —
the stream emits nothing until the first event. Every value that can go
stale prints its age. `Ctrl-C` returns to the menu.

## How it routes

The main sing-box process classifies every connection:

- **RU domains and geosite categories** (banks, government, retail, media) go
  **direct**: fast, and they work without a tunnel.
- **Block categories** (ads, scam, phishing, malware, gambling, fake news)
  are blackholed at the routing layer. `curl` to a blocked host dies in
  **4 milliseconds**.
- **Dead-blocked services** (YouTube, Telegram, Discord, Instagram, X) and
  anything on the censored-lists go through the tunnel. DNS resolves
  through Quad9 over that tunnel, so ISP DNS poisoning never applies.
- **Everything else** goes direct. Split-tunnel is the default mode.

Transport selection runs through a selector with per-tier health checks.
Tiers are **per-transport**, not per-provider: `doroga-sb` (REALITY plus
every sing-box-protocol node imported from your custom subscriptions),
`doroga-awg` (AmneziaWG engine),
`auto-diana` and country pools from public subscriptions. Adding a
subscription with `doroga sub add` auto-classifies its nodes into the
matching transport tier. zapret (when manually installed) is a packet-layer
under everything, not a selectable tier.

## The side-kick engines

Transports that sing-box 1.14 can't host as urltest members run as their
own processes, each exposing a local SOCKS port the main core references.
xray ships by default. The AWG engine is on-demand:

Engine                 Port              Transport
doroga-awg.service     127.0.0.1:18394   AmneziaWG → VPS UDP 51820
doroga-xhttp.service   127.0.0.1:18396   XHTTP (xray) → VPS 8443

The main core itself serves **mixed SOCKS/HTTP on 127.0.0.1:20808** and the
Clash API on **127.0.0.1:9097** (the control plane). The three engine/core
ports are movable via `doroga strategy port`. 9097 is fixed.

The engines carry **IP-only destinations**. The main core resolves every
hostname through Quad9 DoH first — the amnezia-box fork's internal DNS
resolver is broken. SOCKS v4 enforces that contract by protocol.

**The AWG engine config (`awg-engine.json`) uses the amnezia-box fork
schema** — AWG is an `endpoint`, not an outbound type:

```json
{
  "endpoints": [{
    "type": "awg", "tag": "awg",
    "private_key": "<client-private-key>",
    "address": ["<client-ip>/24"], "mtu": 1408,
    "jc": 10, "jmin": 1, "jmax": 3,
    "peers": [{"address": "<vps-ip>", "port": 51820,
                "public_key": "<server-public-key>",
                "allowed_ips": ["0.0.0.0/0"]}]
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {"final": "awg"}
}
```

`doroga strategy awg junk <jc> <jmin> <jmax>` and `padding <s1>` rewrite
these endpoint fields and restart the engine. The shipped core is the
amnezia-box fork built with `with_awg` + `with_clash_api` — a stock
upstream sing-box rejects this config (no awg endpoint type).

> [!NOTE]
> v1.6.0 dropped ShadowTLS v3: Rostelecom's DPI blocked it at the
> protocol level, not by IP reputation. AWG rides UDP, which the DPI leaves alone.

## Strategy menu

Per-protocol tuning without editing config files:

```console
doroga strategy zapret list                     # 5 desync presets
doroga strategy zapret set disorder             # switch strategy
doroga strategy awg junk 10 1 3                 # junk packet profile
doroga strategy awg padding 512                 # init junk size
```

REALITY tuning (sni/fingerprint/mux) is per-link since v1.8.20: it travels
inside each imported subscription link (`doroga sub add <vless://...>`). There
is no provider-wide `strategy reality`/`strategy mux` surface anymore.

Each command writes its engine config and applies it immediately.
Zapret presets re-render the service file and print the apply one-liner.
AWG junk/padding rewrite the engine config and restart the engine.

## Local ports

```console
doroga strategy port list              # what your apps connect to
doroga strategy port awg 2040          # move any transport's local port
doroga strategy port mixed 8080        # main socks, AWG engine, XHTTP engine
```
Dependent references (tier members pointing at engine socks) re-wire
automatically. The builder rejects port collisions.

## Import (only two options)

**1. Manual — universal.** `doroga sub add` accepts, auto-detects, and
converts ANY of these into a tier (plus `doroga sub list` / `remove`):

```console
doroga sub add <http(s) subscription URL> [name]
doroga sub add <local file path> [name]     # txt, md, json, yaml, clash, ...,
doroga sub add <vless:// or trojan/ss/vmess link> [name]
doroga sub add                              # prompts: paste link/file path
```

Free text and Markdown with embedded links work too. Unless the text is
a JSON array/object or `proxies:` YAML, the importer takes every
`vless:// / trojan:// / ss:// / vmess://` link in the body.
The importer detects an **amneziawg profile file** ([Interface]/[Peer]
conf) and provisions the AWG ENGINE itself, not a tier. The previous
engine config stays at `awg-engine.json.bak`. `file://` URLs stay
refused (remote-injection surface). The importer trusts a real path
you type.

**2. 4Diana — built-in.** The 4Diana public feed ships as the bundled
default (the `auto-diana` tier is always built).
`doroga sub diana` registers it explicitly in the custom registry.
*Free nodes credit: [EEvanescence/4Diana](https://github.com/EEvanescence/4Diana).*

Both options are menu-fronted: menu 11 = 1) import 4Diana subscription,
2) manual import.

## zapret integration (strictly manual)

zapret is **never installed by default**: the packet-level desync is
on-demand only. To enable it:

```console
sudo bash ~/.doroga/root-setup.sh --zapret
```

`nfqws` (bol-van zapret v72.13, built from source) then runs as a system
service and steers **UDP 51820 (the AWG lane)** through an NFQUEUE.
Fake packets poison the DPI's inspection. `disorder2` defeats
reassembly. `autottl` adapts to your hop distance.

> [!IMPORTANT]
> zapret desyncs **only** the AWG udp lane. The REALITY ports (8443 XHTTP
> / 8444 TCP) are deliberately excluded. The `fake,disorder2+badseq`
> split corrupts the raw REALITY ClientHello. New handshakes then fall
> back to the dest and hang (established sessions survive on keepalives).
> REALITY inbound traffic is instead kept direct by the **reality-direct
> unit** (see below). Do not re-add `--dport 8443/8444` to the desync.

> [!WARNING]
> zapret is a system-wide packet filter. While it is active, it also
> affects **other VPN clients on the same machine** (their tunnels to the
> VPS IPs get desynced too). That is why it is manual, not default. Run
> it only on machines dedicated to doroga, or stop it
> (`sudo systemctl stop zapret`) before testing another client.

## REALITY direct (installed by default)

`root-setup.sh` (the one-sudo-prompt step, no flags) always installs
`doroga-reality-direct.service`. The unit is a root nft marker for REALITY
flows: fwmark `0x2024` at priority mangle-1. Traffic goes **direct** before
any tunnel's prematch chain can capture it.

Why: a TUN whose own endpoint is the VPS (Throne, doroga's AWG engine)
would otherwise capture unmarked REALITY flows. The flow lands in a
hairpin that can never complete the handshake.

What gets marked (three sources, never optional-first):

1. **The install VPS baseline** — hosts.json IP on 8443 (XHTTP) and
   8444 (TCP) is ALWAYS marked. This pair can never be dropped by
   adding other providers.
2. **VPS-scoped config derivation** — the build marks reality
   outbounds inside the built config only when their server IS the
   install VPS. This covers config.json and xray-engine.json
   (non-standard VPS ports).
3. **The override file `~/.doroga/doroga-reality-ports`** — one line
   per target: a bare `PORT` (assumed the install VPS) or an
   `IP,PORT` pair. This is how ANY third-party REALITY provider gets
   marked direct (proven with third-party providers, 3/3 live). Public
   feed nodes (auto-diana) deliberately ride the tunnel — marking
   them direct broke their working path (504s vs 384 ms tunnel).

```console
doroga reality-direct status     # unit state + live rule count
doroga reality-direct refresh    # re-derive rules NOW (no reboot)
doroga reality-direct install    # (re)run root-setup.sh
doroga reality-direct remove     # sudo systemctl disable --now the unit
```

## Architecture

Three layers, each with one job:

**sing-box** (the core, one process) handles everything that is *routing*:
transparent TUN, split-tunnel rules, DNS with per-domain strategy, and
rule-set enforcement (ads/scam/malware/gambling/fake-news blackholed).
It also runs tier selection via urltest groups, plus the Clash API that
doroga's control plane talks to.

**Side-kick engines** (one process per transport sing-box can't speak)
handle everything that is *protocol*: the amnezia-box fork for AmneziaWG,
and xray for XHTTP and ML-KEM.
Each exposes a local SOCKS port (v4, IP-only) that the main core
references as a plain socks member. That bridge lets sing-box route
traffic through protocols it doesn't natively understand.

**zapret** (nfqws, system-level, **optional/manual**) handles everything
that is *packet-level*: fake packets, desync, fragmentation. Transparent
to every app and every transport — it operates underneath the entire stack.

```
app -> sing-box core (TUN/socks) -> tier selector -> transport
                                                     |-- sing-box: REALITY, ws, etc (native)
                                                     |-- xray engine: XHTTP, ML-KEM (socks)
                                                     |-- AWG engine: AmneziaWG (socks)
                                                     \-- direct (RU, unlisted)
zapret (nfqws, optional) sits at the packet layer for all of the above
```

## Design decisions

- **IPv6 stays on.** Russian DPI enforcement is weaker on v6. That is an escape
  hatch, not a leak to plug.
- **Multiplexing is off.** It starves rate-based triggers, but its traffic
  pattern is itself fingerprintable. Not exposed as a global toggle:
  multiplexing now travels per-node inside imported subscription links.
- **Fragmentation lives in zapret**, not the cores. One layer does packet
  surgery for the whole machine.

## Requirements

Linux with a standard kernel (NFQUEUE, virtio), systemd user session,
python3. The core binary is the sing-box amnezia-box fork (AWG-capable).
The container builds it from source. The host needs no build toolchain.
The xray engine ships as a release asset. Runs on any Linux where you
have a user account. The only root matter in the default path is one
sudo prompt for TUN caps.

## Rollback map (every destructive action has an undo)

| Action | Safe by | Undo |
|---|---|---|
| `build` (config replace) | `config.json.bak` written before replace | `doroga revert` |
| `strategy awg junk/padding` | `awg-engine.json.bak` (first mutation, never clobbered) | copy .bak back + engine restart |
| `strategy zapret set` | `/etc/systemd/system/zapret.service.bak` via sudo | `sudo cp` back + restart |
| core update (staged) | `STAGED_BIN` applied only when tunnel dead. `BIN.bak` kept | auto-rollback in `apply_pending` |
| `tun on` | auto-rollback on failed interface/traffic check | automatic, or `doroga tun off` |
| `uninstall --purge` | config tarball `~/doroga-config-backup-<uid>.tar.gz` (0600) created BEFORE any removal — the mid-purge safety net | the tarball exists only if the purge itself failed midway. A COMPLETED purge removes it (leave-no-traces) |
| `reality-direct refresh` | idempotent re-derivation | re-run root-setup or refresh |
| tier failover | selector returns to best tier | watchdog auto-recovers |

`doroga revert` restores the last known-good config and restarts
the core — the undo button for a build that passed `check` but broke
routing at runtime (proven byte-identical round-trip).

## zapret strategy auto-detector

`doroga strategy zapret probe` (both platforms) tells you whether this
network's DPI breaks the AWG lane and which desync strategy fixes it:

1. stops the live zapret, runs the REAL AWG engine on a test port
2. probes the exit IP end-to-end — CLEAN (no zapret needed) /
   CORRUPT (sweeping) / UNREACHABLE (connectivity fault)
3. sweeps the candidate strategies, each scoped to udp/51820 ONLY —
   the REALITY ports 8443/8444 are never desynced (the poison lesson)
4. reports the best (exit-IP match + lowest latency). `--apply`
   persists it via the normal zapret preset mechanism

Linux driver: nfqws on a temp NFQUEUE (one root prompt). Windows
driver: winws2 with --wf-udp/--filter-udp 51820.

## Uninstall

```console
doroga uninstall            # remove user units + timers; keeps ~/.doroga
                            # and the CLI so `--purge` stays runnable.
                            # Root marks are INTENTIONALLY kept: they are
                            # the REALITY-direct protection of a still-
                            # live tunnel (tearing them down breaks it).
doroga uninstall --purge    # complete leave-no-traces: user units +
                            # root units (reality-direct, zapret) + nft
                            # tables + zapret wrappers + NFQUEUE rule +
                            # app dir + CLI + the config backup archive
                            # itself. ONE sudo prompt for the root part.
```

`--purge` order: config tarball first (mid-purge safety net), then the
root teardown (one sudo call), then app dir + CLI. The tarball itself
goes last — only after everything succeeded. If the purge fails midway,
the tarball survives at `~/doroga-config-backup-<uid>.tar.gz`.

## macOS

The explicit form, `bash <(curl -fsSL https://doroga.cache-node.online/mac)`,
is a native installer built on the frs-mac discipline:

- pinned audited release + **sha256 sidecar verification for EVERY
  artifact** (tarball, sing-box fork darwin build, xray darwin)
- python 3.11+ discovery, venv + certifi (PEP 668 / CA-store safe)
- gates: py_compile + the full 112-test regression suite runs ON the
  mac before any plist exists
- launchd: the TUN cores (utun needs root) run as SYSTEM daemons
  (com.doroga.core / com.doroga.awg, one admin prompt). The xhttp
  engine + timers are gui agents. Every plist passes plutil -lint.
  Engine daemons arm KeepAlive only when their config file exists.
  A configless daemon would crash-loop launchd's restart throttle.
  A missing engine config is a WARN, not a half-dead service.
- health polls after bootstrap (clash API + socks egress)
- teardown: `bash <(curl -fsSL https://doroga.cache-node.online/mac-remove)`
  (config backup first. --purge removes it = leave-no-traces)
- macOS notes: zapret is Linux-only (not installed). The REALITY-direct
  nft table is Linux-only (the fork config's route rules keep REALITY
  flows direct on macOS).

The darwin sing-box binary is the amnezia-box fork compiled from source
(go1.26, tags with_awg,with_clash_api,with_utls,with_gvisor), arm64 +
amd64. Xray is the official darwin build, pinned, digest-matched.

## Windows

Native Windows installer (PowerShell 5.1+, no admin required for the
core, one UAC prompt only for the optional zapret WinDivert driver).
Cores ship amd64-only. On ARM64 Windows they install and run via
Windows x64 emulation. From cmd.exe, use the wrapped form
`powershell -ExecutionPolicy Bypass -Command "irm ... | iex"`.
The path `/win` targets the installer directly.

What it delivers: fork sing-box.exe (AWG-capable) + xray.exe, the full
universal-import and tier surface, and scheduled tasks instead of
systemd units. For the DPI layer it ships Flowseal's Windows zapret
(winws2.exe + WinDivert). It desyncs ONLY the AWG udp lane, never the
REALITY ports. Linux doroga keeps bol-van's Linux zapret unchanged.

What it does NOT: the Linux-only layers (nfqws/NFQUEUE, reality-direct
nft marks, TUN auto-route) map differently on Windows. Not applicable
components are no-ops with explicit messages. A Windows VM proved the
AWG live handshake up to the egress path. The VM's upstream network
swallows AWG UDP for ANY guest — the Linux control behaved
identically. The final handshake proof belongs to a machine on a
normal network.

Uninstall: `powershell -File %USERPROFILE%\.doroga\windows\doroga-win-uninstall.ps1`
(`--purge` removes the config backup too — leave-no-traces).

## Testing

The regression suite is self-contained (no network, no root):

```console
python3 ~/.doroga/test_doroga.py     # or: python3 test_doroga.py in the repo
```

112 tests cover the URI/converter pipeline, universal import (paths,
protocol links, markdown, awg profiles), tier building, and atomic
writes. A separate group covers the reality-direct derivation (VPS
baseline + override semantics), the fork-core wiring, and rollback
safeguards. It also pins the Windows shim, the run_enabled gate, and
the zapret prober — every release-regression pin.

## Release discipline

- Installers pin an **audited release tag**, never `latest` (a
  re-pointable target would let a compromised push install itself).
  `DOROGA_TAG` (Linux) / `DOROGA_REF` (Windows) override for testing.
- Every release bumps the pin in `install.sh` + `windows/doroga-win.ps1`
  in the same commit that cuts the tag. A fresh install or an upgrade
  always serves the release it names.
- `./make-release-tarball.sh <tag>` builds the release tarballs
  (git archive), so git-ignored worktree junk can never enter an
  artifact.

CHANGELOG.md holds the version history.

## Troubleshooting

`doroga monitor` shows the live picture: throughput, per-tier rates, logs.
`doroga test` probes every tier and prints per-tier verdicts.
`journalctl --user -u doroga -f` follows the core. The engines log to their
own units: `doroga-awg`, `doroga-xhttp`.

<details>
<summary><strong>Credits &amp; lineage</strong> — what doroga borrows, adapts and builds on</summary>

**Cores**

The main core is upstream [sing-box](https://github.com/SagerNet/sing-box). The
[amnezia-vpn/amnezia-box](https://github.com/amnezia-vpn/amnezia-box)
fork builds the shipped binary for AmneziaWG support. The XHTTP side-kick
engine is [XTLS/Xray-core](https://github.com/XTLS/Xray-core). Packet-level
DPI evasion is [bol-van/zapret](https://github.com/bol-van/zapret) (`nfqws`,
built from source).

**Protocols**

AmneziaWG obfuscation comes from [AmneziaVPN/AmneziaWG](https://github.com/AmneziaVPN/AmneziaWG).
REALITY comes from [XTLS/REALITY](https://github.com/XTLS/REALITY).

**Data**

Free-tier nodes come from [EEvanescence/4Diana](https://github.com/EEvanescence/4Diana).
Block lists come from [hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists),
[runetfreedom/russia-v2ray-rules-dat](https://github.com/runetfreedom/russia-v2ray-rules-dat)
and the sing-box rule-set conversions by [razaxq](https://github.com/razaxq/dns-blocklists-sing-box).

**Research**

The TSPU/DPI state-tracking that shapes strategy defaults comes from
[DanielLavrushin/tspu-docs](https://github.com/DanielLavrushin/tspu-docs),
[MarkSinD/freeze-check](https://github.com/MarkSinD/freeze-check) and
[net4people/bbs](https://github.com/net4people/bbs).

**Built with**

Built and maintained with [Hermes Agent](https://github.com/NousResearch/hermes-agent)
under human direction.

</details>
