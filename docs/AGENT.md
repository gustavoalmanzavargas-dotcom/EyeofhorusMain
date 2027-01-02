# Cyverax Horus Shield endpoint agent

Real cross-platform daemon (`agent/eyeofhorus-agent.mjs`, Node ≥ 18, zero
dependencies) with a console command channel, AV scanner, and tamper lock.

## Deploy (auto-enroll / auto-promote)

Console → **Agents → Deploy Agent** registers the host and shows a
one-command installer. The installer downloads the daemon from the console
(`GET /api/agent-bundle/eyeofhorus-agent.mjs`, registration-key
authenticated), installs it as a service, enrolls, and the host appears in
Agents with its real hostname/OS/IP/version and starts heartbeating
(server marks it **Disconnected** after `AGENT_OFFLINE_AFTER_SEC`, default
90s, without a heartbeat).

- Linux: systemd unit `eyeofhorus-agent` (`Restart=always`) when root;
  user-prefix + background process otherwise (weaker, stated at install).
- macOS: launchd daemon `com.eyeofhorus.agent` (script built/inspected;
  **not live-tested on a real Mac**; unsigned/un-notarized).
- Windows: download `EyeofhorusAgentSetup.cmd` from Deploy Agent,
  double-click it, approve the admin (UAC) prompt — no PowerShell.
  It downloads the installer with chain-to-root TLS verification and
  SHA-256 check (fail-closed; a failed download runs nothing), then
  installs the `EyeOfHorusAgent` service under the pinned WinSW
  wrapper, enrolls, auto-configures ClamAV/YARA, and reports the real
  AV state. Delete the .cmd afterwards (it contains the key).
  Unsigned: SmartScreen may prompt (More info → Run anyway).
  Deleting an agent in the console removes it everywhere immediately
  and tombstones it: the daemon self-uninstalls on its next contact
  (410 Gone) and cannot re-enroll itself; re-deploy needs a fresh
  Deploy Agent pre-registration.
  (built/inspected; **not live-tested on real Windows**; unsigned).
- **No pre-installed Node is required.** Offline packages bundle a pinned
  Node.js 24.22.1 runtime (official nodejs.org artifact, SHA-256 verified
  at build time) and the service/launchd/systemd unit runs it directly.
  The console Deploy Agent one-liner uses a system Node >= 18 when present,
  otherwise downloads the same pinned runtime from nodejs.org, verifies
  its SHA-256 against the value pinned in the installer, and installs it
  under the agent install dir (`runtime/node/`) before enrolling.

Offline packages (all self-contained, bundled Node):
`agent/packaging/build-linux-tarball.sh` (linux-x64/arm64) and
`build-linux-deb.sh` (amd64/arm64; Linux live-tested),
`build-windows-exe.sh` (Windows NSIS setup, inspected only, unsigned;
`/S /SERVER=... /KEY=...` enrolls + creates the service),
`build-macos-pkg.sh` (macos-arm64/x64 tarballs built/inspected anywhere;
`.pkg` built on a Mac, unsigned/un-notarized until an Apple Developer ID
is available).

Local status UI (tray/desktop presence): `http://127.0.0.1:8917` —
protection state, signature freshness, last scan, FIM + persistence
state, **Scan now**; `/api/status` also serves `state`
(protected|attention), real `alerts[]`, `consoleUrl` and
`lastHeartbeatAt` for the desktop apps. The **Horus logo is always
visible** in the Windows system tray (`eyeofhorus-tray.ps1`, HKLM Run
at install + HKCU self-heal, single instance), the macOS menu bar
(`eyeofhorus-menubar.js` via the `com.eyeofhorus.agent.tray`
LaunchAgent, notification-poller fallback) and the Linux tray
(`eyeofhorus-tray.py`, autostart `.desktop`; launcher
`Icon=eyeofhorus`), with a status dot on the logo (green Protected /
amber Attention / red Offline), a clean status popover/menu (device,
last heartbeat/scan, agent version, alerts) and Scan now / Open
console / View alerts. No tray can stop/uninstall the agent (tamper
lock). See [DESKTOP_TRAY.md](DESKTOP_TRAY.md). Tray GUIs are
built/inspected on Linux and **not live-tested on real
Windows/Mac/desktop**; unsigned/un-notarized.

## What the agent does

- Heartbeat + telemetry (version, IP, OS, uptime, load, memory,
  signatures, protection, last scan, quarantine count).
- Inventory: hardware, network interfaces, installed packages
  (dpkg/rpm/apk/brew/Windows uninstall registry), running processes.
- Command channel (agent polls; operator queues): `scan`,
  `quarantine_file` / `quarantine_restore` / `quarantine_delete` /
  `quarantine_list`, `kill_process`, `isolate` / `release_isolation`,
  `block_ip`, `flush_dns`, `live_query`, `collect_inventory`,
  `update_signatures`, `sca_scan`, `dns_block` / `dns_unblock` /
  `dns_status`, `fim_baseline` / `fim_check` / `fim_status`,
  `persistence_scan`, `foothold_quarantine`, `unblock_ip`,
  `prevention_scan`, `prevention_action`, `prevention_policy`,
  `deep_scan`, `script_log_scan`, `removable_scan`, `realtime_status`,
  `uninstall` (console-initiated only).
  Console endpoints: `POST /api/agents/:id/scan|isolate|xdr-action`,
  `POST /api/live-query/execute`, `POST /api/agents/:id/commands`,
  `GET /api/agents/:id/commands[/:commandId]`,
  `GET|POST /api/agents/:id/quarantine[/:id/restore|delete]`.
  Offline agents: commands queue and run on reconnect (stated in the
  response, never silently swallowed).
- Host isolation uses nftables (Linux), Windows Firewall, or pf (macOS):
  default-drop except loopback, established traffic, and the console
  endpoint so the operator can release it. If the host does not permit
  firewall changes, the command **fails honestly** with the OS error.
- Live query is an honest osquery-style subset — tables `processes`,
  `packages`, `services`, `listening_ports`, `network_connections`,
  `process_open_sockets`, `users`, `system_info`, `interfaces`,
  `routes`, `mounts`, `logged_in_users`, `persistence` (alias
  `startup_items`), `scheduled_tasks`, `quarantine`, `fim_status`,
  `fim_events`, `hash` + `file` (require `WHERE path = '…'`; file
  contents are never returned, metadata + SHA-256 only),
  `shadow_copies`, `dns_cache`. Grammar: `SELECT cols|*|COUNT(*) FROM
  table [WHERE col op value [AND …]] [ORDER BY col] [LIMIT n]
  [OFFSET n]`, op `= != <> > >= < <= LIKE IN (…)`. Anything else
  returns an explicit unsupported error. Built-in packs:
  `GET /api/live-query/packs`; table catalog:
  `GET /api/live-query/tables`.
- **File integrity monitoring (FIM):** the agent baselines critical
  paths (SHA-256, mode, owner; defaults per OS, configurable
  `fimPaths`) and re-checks every `fimIntervalSec` (default 300s).
  Changes (modified/added/removed) are reported to the console
  (`GET /api/fim`) with SOC alerts, queued offline if needed, and the
  baseline entry is updated after reporting so each change alerts once.
  Console: `POST /api/agents/:id/fim/baseline` (admin),
  `/fim/check`, `/fim/status` (operator). Polling-based, not kernel
  real-time — a change made and reverted between checks is missed.
- **Offline event queues:** FIM, DNS, tamper, and real-time prevention
  events that cannot reach the console are queued on disk in the agent
  state directory (`fim-queue.json`, `dns-events-queue.json`,
  `tamper-queue.json`, `realtime-queue.json`) and delivered on
  reconnect/restart. State writes are atomic (temp file + fsync +
  rename), a flush removes exactly the events the console accepted
  (events queued mid-flush survive), and queue caps drop the oldest
  events only with a counted record in `<queue>.meta.json` plus a log
  line — drops are never silent. A corrupt state file is quarantined
  to `<name>.corrupt-<timestamp>` instead of being treated as empty.
- **Persistence / footholds:** the agent inventories autostart entries
  (systemd units, cron, shell profiles, XDG autostart on Linux;
  Run/RunOnce keys, scheduled tasks, services, Startup folder on
  Windows; LaunchAgents/Daemons, cron, login items on macOS) every
  `persistenceIntervalHours` (default 24) and on console scan
  (`POST /api/huntress/footholds/scan`). Entries get a heuristic threat
  score; suspicious ones raise alerts + a case and appear in
  `GET /api/huntress/footholds`. **Quarantine**
  (`POST /api/huntress/footholds/:id/quarantine`, admin) runs on the
  endpoint: it disables/removes the persistence entry (backup kept in
  the agent state dir) and quarantines the executable when it is not a
  system binary; the record flips to Quarantined only on agent
  confirmation, and a foothold that reappears re-alerts. The agent
  refuses to quarantine its own persistence.

- **Behavioral prevention (NGAV):** the agent polls the process table
  every policy `pollSec` (default 5s; Linux `/proc` with pid/ppid/exe/
  cmdline/uid/start-time, Windows `Win32_Process` CIM, macOS `ps` —
  Windows/macOS implemented + syntax-validated, untested on real
  machines, unsigned), tracks parent-child lineage, and evaluates:
  shell spawned by a non-shell, download-pipe-to-shell chains
  (curl|sh, encoded PowerShell, certutil/BITS LOLBins), credential
  access (cmdline patterns + Linux open-fd checks for `/etc/shadow`,
  SSH keys; LSASS/mimikatz/SAM/ntds patterns on Windows), and
  mass-rename/high-entropy bursts in canary + policy watch dirs.
  Exploit-mitigation posture (ASLR, NX, ELF PIE/RELRO/stack-canary on
  Linux; `Get-Mitigation` DEP/ASLR/CFG on Windows; SIP/Gatekeeper on
  macOS) is reported hourly and included in SCA checks. Policy is
  per-instance (`GET|PUT /api/prevention/policy`, console: Advanced
  Protection Additions → Behavioral Prevention) and **defaults to
  monitor + dry-run**: detections alert through the SOC pipeline
  (severity 1–6 AI-handled, 7+ escalates + auto-case) and would-be
  actions are audit-logged, but nothing is killed/quarantined until
  an operator sets `mode=prevent`, `dryRun=false` and enables
  kill-tree and/or quarantine-executable (severity floor applies;
  system binaries and the agent/its ancestors are never acted on).
  Manual actions: `POST /api/prevention/action` (dry-run unless the
  request and policy both allow live), scan now:
  `POST /api/prevention/scan`, events/posture:
  `GET /api/prevention/events|posture|status`. Agent CLI:
  `prevention-scan [--include-existing]`, `prevention-posture`.
  Honest limit: userland polling, not a kernel driver/minifilter/ESF
  client — short-lived processes between polls can be missed and a
  local admin/root can tamper with the agent.

- **NGAV depth (Phase 6A):** on top of behavioral polling the agent
  runs a **real-time file monitor** (`fs.watch`: inotify on Linux —
  live-tested; ReadDirectoryChangesW on Windows / FSEvents on macOS —
  implemented, untested on real machines, unsigned) over policy
  `realtimeDirs` (default: temp drop zones + canary/watch dirs),
  reporting only suspicious shapes (executable drops in temp/download
  locations, ransomware extensions, browser credential-store files
  outside their profile, high-entropy bursts, deep-scan hits);
  ordinary churn is counted locally, never shipped. **Deep scanning**
  (`deep_scan` command, `POST /api/prevention/deep-scan`, CLI
  `deep-scan <file>`) applies transparent string rules (EICAR,
  credential-dumping, browser-stealer, LSASS-dump, reverse-shell,
  download-exec, ransom-note, shadow-delete, AMSI-bypass, injection
  APIs, persistence writes, encoded payloads) over ASCII + UTF-16LE
  text plus YARA when the binary/rules are present; only rule ids,
  labels and the SHA-256 ship, never file content. **Browser
  credential-store access** (Chrome/Edge/Brave/Firefox/Safari profile
  stores) is detected from command lines and, on Linux, open file
  descriptors held by non-browser processes. **Script-log ingestion**
  tails shell history/audit logs on Linux/macOS (first run baselines;
  matched lines only, redacted/truncated) and reads PowerShell
  ScriptBlock Event 4104 on Windows when the host has it enabled
  (untested; no AMSI provider is registered). **Removable-media**
  mount/remove events come from mount-table polling on Linux
  (`/media`, `/run/media`, `/mnt`, or sysfs-removable devices; EFI/
  system partitions excluded) with autorun/root-executable inspection
  + deep scan; Windows (`Win32_LogicalDisk` DriveType=2) and macOS
  (`/Volumes`) paths are implemented, untested. **Process-memory
  anomalies** (Linux `/proc` maps: deleted executable image, memfd
  executable mapping, temp-dir exe with RWX anonymous memory) and
  **PID-reuse-safe verified kill-tree** (start-identity check before
  acting, post-kill verification with survivor reporting) round out
  detection/response. A **mutual watchdog** restarts the daemon if it
  dies or hangs without console authorization (budget 5/hour,
  tamper-reported) and the daemon respawns the watchdog; authorized
  shutdown (console uninstall / unlock token / update restart) stops
  both, and a single-instance lock prevents systemd + watchdog double
  daemons. Policy rules `realtimeFile`, `deepScan`,
  `browserCredential`, `scriptLogging`, `removableMedia` plus
  `realtimeDirs`/`scriptLogPaths` are per-instance like the rest of
  the prevention policy; console: Advanced Protection Additions →
  Behavioral Prevention (deep-scan / script-log / removable /
  realtime-status buttons, events-by-kind, deep-scan verdicts in the
  event list). Agent CLI: `deep-scan`, `script-log-scan`,
  `removable-scan`, `realtime-watch`, `prevention-action`.
  Honest limits: still userland — no kernel driver/minifilter/ESF
  client, no AMSI provider; file events can coalesce under burst
  load and a file created+deleted between notification and inspection
  is reported as vanished, not scanned; short-lived processes between
  polls can be missed; history-disabled shells are invisible to
  script-log tailing; a device mounted+removed between removable
  polls is missed; root/admin can kill agent + watchdog (the watchdog
  raises the bar and alarms, it is not kernel protection).

## AV scanner and signatures

Engines, all reported truthfully in the console (version, DB date,
stale warning after 48h):

1. **ClamAV** — `clamscan` with the freshclam-maintained database
   (official `database.clamav.net` feed) when installed. The Deploy flow
   tries to install ClamAV+YARA via apt/dnf/apk/brew/winget; if that
   fails the agent reports ClamAV **not-installed** instead of pretending.
   Bundle/download path: install your OS ClamAV package, or set
   `EOH_SKIP_AV_INSTALL=1` and manage it yourself; the agent uses
   `<stateDir>/signatures/clamav` (freshclam) or `/var/lib/clamav`.
2. **Hash IOCs** — abuse.ch MalwareBazaar SHA-256 hashes. Since Oct 2026
   abuse.ch requires a free Auth-Key (https://auth.abuse.ch/); set
   `ABUSE_CH_AUTH_KEY` in the agent config/env. Without it the feed is
   reported **not configured** — no hashes are invented.
3. **YARA** — bundled `agent/yara/eyeofhorus.yar` plus rules downloaded
   from Neo23x0/signature-base, run when the `yara` binary exists.
4. Built-in **EICAR** test-file signature (SHA-256), so the standard AV
   test file is detected even before ClamAV signatures land.

Scans: on-demand from the console, **Scan now** in the status UI, and
scheduled whole-host scans (`scanIntervalHours`, default 24;
`scanPaths` configurable; pseudo-filesystems and the quarantine vault
are excluded; 512MB per-file cap). Signature updates run on
`signatureIntervalHours` (default 6) and on console command.
Detections create SOC alerts (level 12–14) and an incident case;
quarantine moves the file into a locked vault (`chmod 000`) with
console restore/delete.

### Native scan sidecar (phases 18-19, Rust)

Agent packages and the console Deploy Agent flow install
`native/horus-scan[.exe]` beside the daemon: a small Rust sidecar
(source `native/horus-scan`, design + benchmarks `native/README.md`)
that runs the parallel walk+SHA-256, neural feature extraction,
deep string scan, and (phase 19) batch SHA-256 of named files for
FIM baselines/checks, canary checks, and snapshot/rollback
verification (~2.3x the sequential JS loop at 2,000 files; results
record `hashEngine`). Its output is golden-tested identical to the JS
implementation; measured speedups on a 3,009-file/160 MiB corpus were
~6.7× (hash walk), ~6.7× (features), and ~7.5× (deep scan), and it
removes a quadratic-regex worst case in the JS deep scanner. It is an
accelerator only: missing/wrong-arch/tampered (INTEGRITY.json hash
mismatch) sidecars are refused and the agent falls back to the JS
scanner automatically, recording the engine that actually ran in each
scan result (`nativeScan`). `EOH_NATIVE_SCAN=off` forces JS. Linux x64
is live-tested; linux-arm64/Windows/macOS sidecars are cross-compiled
and architecture-inspected but not yet run on real hardware, and are
unsigned like the rest of the agent.

## Tamper lock

- Local `uninstall`/`stop` (CLI, package removal, SIGTERM/SIGINT) is
  **refused** without console authorization, and every attempt raises a
  SOC alert + case. The service manager restarts a killed agent.
- Uninstall paths that work: **console → remove device** (online agent
  gets an uninstall command, removes its service/files, acks, and the
  console record is deleted), or a **console-issued one-time unlock
  token** (`POST /api/agents/:id/unlock-token`, then locally
  `eyeofhorus-agent.mjs uninstall --unlock-token <token>`).
- Removing an **offline** device from the console requires explicit
  `force=true` and is record-only — the daemon remains on the host and
  will re-enroll if it reconnects. The UI says so.
- **Honest limit:** without kernel-level protection, a local root/admin
  can ultimately kill/remove any userland agent (SIGKILL, deleting
  files, disabling the service). The lock stops casual/accidental and
  non-admin removal, forces the console path, and alarms on attempts;
  it is not absolute tamper-proofing.

### Break-glass recovery

If the console is permanently gone and the agent must come off a host:
as root/admin, stop the service manager from restarting it
(`systemctl disable --now eyeofhorus-agent` after `systemctl mask
eyeofhorus-agent`, `launchctl bootout system/com.eyeofhorus.agent`, or
`sc.exe stop/delete EyeOfHorusAgent`), then delete the install/config
directories (`/opt/eyeofhorus-agent`, `/etc/eyeofhorus-agent`, or the
per-OS equivalents). Expect a tamper alert if the console is still
reachable, and a Disconnected agent in the console until its record is
force-removed. This is deliberately a root-only, noisy path.

## SCA/CIS hardening scans and DNS blocking

- **SCA scan** (`sca_scan` command, `eyeofhorus-agent sca` CLI, or
  scheduled every `scaIntervalHours`, default 24, console-configurable
  via `PUT /api/wazuh/sca/schedule`): evidence-based CIS-style checks run
  on the endpoint host itself — SSH configuration, password policy,
  host firewall, automatic updates, auditd/persistent logging, time
  sync, kernel sysctls (read from `/proc/sys`), critical file
  permissions, account hygiene, `/tmp` mount options, MAC
  (SELinux/AppArmor), file-integrity tooling and legacy clear-text
  services on Linux; firewall/Guest/SMBv1/RDP subsets on Windows and
  firewall/FileVault/SIP on macOS (implemented, pending real-machine
  tests). Every check reports PASSED / FAILED / **NOT ASSESSED** with
  the measured evidence; NOT ASSESSED means the check could not run on
  that host and is excluded from the score. Results persist in the
  console (`GET /api/wazuh/sca`, history at `/api/wazuh/sca/scans`).
- **DNS blocking** (`dns_block` / `dns_unblock` / `dns_status`, console
  `POST /api/webroot/dns-block|dns-unblock`): the agent maintains a
  managed section in the OS hosts file sinkholing blocked domains
  (exact host + `www`) to `0.0.0.0`/`::`, verifies resolution after
  applying, and removes the entries on unblock (rollback; a one-time
  backup of the original hosts file is kept in the agent state dir).
  The console blocklist syncs to agents every minute, so blocks queued
  while an agent was offline apply on reconnect and unblocks propagate.
  **Enforcement limits, stated plainly:** hosts-file blocking covers
  system-resolver lookups only — DNS-over-HTTPS, direct-IP traffic and
  subdomains other than `www` bypass it. Writing the hosts file needs
  root/Administrator; without it the command fails honestly and the
  console shows the domain as not enforced on that host. DNS logs come
  from agent verification lookups and, where a dnsmasq log exists, from
  parsing it — a userland agent cannot observe other processes' DNS
  queries without a resolver log, so none are invented.
