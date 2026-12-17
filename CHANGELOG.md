# doroga changelog

## v1.8.0 — BMad audit (2026-12-17)

- Q1: capped two remaining unbounded reads (rule-set fetch, rules zip) at 10MB
- Q2: all state writes now atomic (tmp + os.replace, 0600) — watchdog state,
  last-hash, subscription registry, aeza params, pending flags
- Q3: watchdog resets + notifies on corrupt state instead of silently ticking
- H1: removed dead .gitignore entries (aeza_sub_url, blanc_sub_url)
- H2: test suite grew 16 -> 19 tests (atomic write, tier order pin, fetch caps);
  converter tests + port-map dual assertion kept
- H3: CHANGELOG added; README synced (menu 4 submenu, on-demand wording)

## v1.7.1 — zapret strictly manual (2026-12-17)

- zapret disabled live; installable only via root-setup.sh --zapret
- default install = sing-box core + xray engine; AWG on-demand (DOROGA_AWG=1)
- fixed: aeza-reality used the literal "VPS_IP" as server address (NXDOMAIN)
- menu parity: zapret/awg lifecycle switchable from menu option 4

## v1.7.0 — deep audit round (2026-12-17)

- F1: stale stls key removed from local_ports.json
- F2: port-map test made hermetic (dual assertion)
- F3: dead aeza_sub_url prompt removed from installer
- F8: root-setup.sh deploys nfqws wrapper + ipset the live unit uses

## v1.6.0 — ShadowTLS dropped (2026-12-17)

- ShadowTLS blocked at protocol level on both aeza (blacklisted) and alpha
  (clean) IPs -> tier, engine, unit, configs, docs removed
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
