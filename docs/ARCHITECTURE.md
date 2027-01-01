# Architecture

## System context

The desktop application is one macOS `rumps` process, polling on timers. The
current repository also contains an optional headless monitor and a separate
signed-UDP fleet report server. Those roles reuse the diagnostic modules; they
are not an HTTP service embedded in the menu-bar app. Runtime state uses local
files. The optional developer Chroma index is a separate tool profile.

The desktop process can reach outside the machine in several ways.

- It probes the configured targets and domains.
- It exchanges UDP messages with other copies of itself on the LAN
  when discovery is enabled.
- If configured, it calls Anthropic, posts to Slack and sends email.
- Optional active performance checks time a DNS lookup, connect to configured
  IPv4 and IPv6 addresses and check for a captive portal at Apple.
- Signed direct editions can contact the storefront for release metadata and
  disk images. The App Store edition uses Apple's update channel.

`python3 -m netdnsmonitor.app` starts the menu-bar role.
`python3 -m netdnsmonitor.cli` exposes command-line operations, including
`headless`, `server`, and `fleet`. The [fleet guide](FLEET.md) documents their
distinct processes, enrollment, signatures, acknowledgements, outbox and file
stores. [Editable remediation](REMEDIATION_SCRIPTS.md) supplies the existing
injected-context check/repair scripts and direct-build editor.
`docs/SCRIPTS.md` inventories the commands.

```mermaid
flowchart LR
    Menu[Menu bar process] --> Modules[Shared diagnostic modules]
    CLI[Command-line entry] --> Modules
    CLI --> Headless[Optional headless monitor]
    Headless --> Modules
    Headless --> Reporter[Signed event reporter]
    Reporter -->|UDP events and acknowledgements| Server[Separate fleet server]
    Server --> Files[Local event, state and key files]
    CLI --> Files
```

The menu bar and AppKit windows run on the main thread. A timer schedules one
incident poll at a time. A queue carries the incident onset and the completed
result back to the UI timer in order. The heartbeat, DNS retry batch and
dashboard jobs have separate workers so those paths can still report while a
diagnosis is pending. See [known issues](known-issues.md) for the remaining
limits on a slow poll.

A delayed poll or explicit stall marker can start a read-only worker
through `Capture`. Only one supplemental connection check runs at once.
Results return through a bounded queue. The timer discards stale readings
and checks the sleep generation and available network identity. Supplemental
checks never enter the incident state machine or advance regular alerts.

## Module map — the incident core

This map follows the actual imports (`grep -n '^from netdnsmonitor'
netdnsmonitor/*.py`). An arrow `──►` means "imports". `state_machine.py` does
not import the modules in the `build_state_machine()` box: `app.py` builds them
and passes them into `StateMachine.__init__` as callables.

```
 app.py  (rumps shell: menu, windows, six recurring timers and a one-shot launch timer)
   │
   │  distribution.detect() -> Capabilities, then
   │  build_state_machine() builds and injects:
   │  ┌────────────────────────────────────────────────────────────────────────
   │  │ prober           prober.py, fed its domain list by domain_learner.py
   │  │                  domain_learner.py ──► log_watcher.py, report_storage.py
   │  │ log_watcher      log_watcher.py (`/usr/bin/log show`, error-like lines)
   │  │                  or a one-line "unavailable" watcher (store build)
   │  │ repair_executor  repair_executor.py ──► dns_query.py, privileges.py,
   │  │                                         ladder.py
   │  │                  failover_fn = NetworkFailover.attempt_failover
   │  │                                (failover.py, built by build_failover)
   │  │ escalator        build_escalator(): anthropic_escalator.py with the key
   │  │                  from credentials.CredentialStore; wrapped by
   │  │                  ai_consent.gate_escalator in the store build
   │  └────────────────────────────────────────────────────────────────────────
   │
   │  schedule_poll() → worker → _collect_poll()
   ▼
 state_machine.py ──► classifier.py
                  ──► flap_gate.py
                  ──► ladder.py ──► classifier.py
                  ──► escalation.py        (should_escalate, redact)
                  ──► report.py ──► classifier.py
   │
   │  returns a report only on the healthy -> incident edge
   ▼
 app.py then uses:
   report_storage.py ──► report.py         writes a timestamped .json + .md
   escalation.redact, notifications.py     Slack and email, sent on a worker thread
   forensic_log.py ──► report_storage.py   folds the incident into the open episode
   status.py                               menu bar title from the live gate state
```

`failover.py` imports `failover_policy.py`, `service_order.py`,
`interface_probe.py`, `throughput.py` and `report_storage.py`. `throughput.py`
imports `interface_probe.py`.

## Data flow — one incident

1. The `rumps` timer calls `schedule_poll()`. While a poll is running or waiting
   for the main thread to collect its result, the next interval skips that poll.
   The synchronous `app.tick()` entry point remains available for one-shot checks.
2. On the worker, `StateMachine.tick()` calls the injected prober.
   `classifier.classify()` returns `healthy`, `network`, `dns` or `unclassified`.
   Either missing reading gives `unclassified`. Without an actual negative
   reading, an incomplete check sets `monitor_error` and leaves the gate alone.
3. `FlapGate` opens an incident at `failure_threshold` consecutive failures and
   clears it at `success_threshold` consecutive successes. On the opening
   transition, the state machine takes its repair lock and queues the start
   time, classification and probe. The UI opens the forensic episode and can
   ask peers about a DNS failure even if ping still works.
4. The worker runs the diagnostic ladder under the recovery policy and probes
   again. An unclassified incident has no ladder. A skipped action, a partial
   repair and a failed command each retain their own outcome. An incomplete
   recheck with no negative reading confirms neither failure nor recovery.
5. When the escalation gate allows it, the worker redacts configured strings
   from the evidence, including nested dictionary keys. It caps the latest
   200 log lines at 300 characters each. The local report retains raw evidence.
   A failed escalation records an error. A recheck that raises leaves the
   outcome unknown and can still lead to escalation.
6. The worker builds the report and attempts to save it. The UI consumes
   the completed result, updates the title and records the ladder and recheck.
   Even if saving fails, it can send a redacted notification through the
   separate delivery worker. A poll that produces no report can consider
   automatic failback where the edition, policy and current readings allow it.
7. Once the gate clears and the ping detector is no longer down, the episode
   closes. The optional recovery notice uses the observed episode duration.
   The report duration measures the diagnosis. Neither duration establishes
   that a particular action caused recovery.

## Recovery policy

`RecoveryPolicy` controls the direct Premium monitor's ladder. **Observe**
permits checks only. **Assist** waits for the user to review a proposed step
in Overview, checks that the incident and diagnosis still match, then attempts
one approved repair and rechecks. **Automatic** allows repairs without automatic
switching. **Resilient** also allows configured failover and failback, subject
to the existing link and service-order checks. A maintenance window uses local
time. The monitor counts attempted repairs against a rolling hourly session
budget and enforces a cooldown per step.

Rollback requires confirmation of the saved service order. The failover
controller refreshes its store under the switch lock, checks the live service
set and enabled routes, then uses the guarded write and read-back path.
Direct Free and App Store editions retain their own capability limits.

## Key design decisions

- **All external effects are injected callables.** `prober`, `repair_executor`,
  `escalator` and `log_watcher` are passed into `StateMachine.__init__`. The
  decision modules import no `socket` and no `subprocess`. This makes every
  decision path unit-testable with fakes. See `docs/TESTING.md`.
- **Escalation fires only after the loop closes**, never on first detection.
  The ladder and the recheck run first. See the docstring of `state_machine.py`.
- **A privileged repair is either attempted or reported as not attempted.** It is
  never silently skipped. `flush_dns_cache` reports `partial` when the
  `mDNSResponder` HUP fails. `renew_dhcp_lease` runs only under the sudoers grant
  in `privileges.py` and reports `NEEDS_PRIVILEGE` without it.
  `toggle_network_service` returns `NOT_AUTOMATED`. `failover.py` attempts the
  switch and reads the service order back before it claims anything.
- **One function writes the network service order.**
  `failover.apply_service_order` builds the `networksetup -ordernetworkservices`
  argv. It refuses any order that `service_order.is_order_intact` rejects. It
  re-lists the order right before the write and reads the order back afterwards.
  The CLI calls the same function.
- **No auto-detected targets, with one bounded exception.** `domains` and
  `internal_targets` are explicit, user-supplied config (`config.yaml`, which is
  the shipped default rather than a sample). The app never reads browser history
  or other app data. `domain_learner.py` learns only from *failed* resolutions in
  the unified log. Every learned name is validated, capped, and pruned once it is
  shown to be dead.

## ADRs (informal)

| Decision | Status |
|---|---|
| `rumps` instead of a native Swift menu bar app | Current |
| Stub every privileged repair; an `SMAppService` helper is follow-up work | **Superseded** by the narrow sudoers grant |
| Narrow sudoers grant for the two repairs that need root | Current |
| Failover builders live in `failover.py`, not `app.py` | Current |
| Mac App Store edition gated by `distribution.py` in the same codebase | Current |

- **Why `rumps`?** It is fast to build and test in Python, it matches the rest of
  the codebase, and a menu bar utility needs little of a full app bundle.
- **Why stub privileged repairs? (superseded)** The MVP stubbed every repair that
  needed root and named an `SMAppService` privileged helper as the follow-up.
  That helper does not exist. The sudoers grant replaced the stubs for
  `flush_dns_cache` and `renew_dhcp_lease`. `toggle_network_service` stays
  unautomated for a different reason: down and up cannot be one command.
- **Why a narrow sudoers grant?** After one macOS admin dialog, `privileges.py`
  writes `/etc/sudoers.d/net-dns-monitor`. The file lists two complete command
  lines: `/usr/bin/killall -HUP mDNSResponder`, and
  `/usr/sbin/ipconfig set <interface> DHCP` for each interface present at grant
  time. It has no wildcard and no shell. `visudo -cf` validates the file before
  it is moved into place. The Revoke button deletes it. The grant has never been
  exercised live; see `docs/known-issues.md`.
- **Why failover builders in `failover.py`?** `build_failover` and the
  `failover_*` config helpers moved out of `app.py`. `cli.py` can then build the
  same failover without importing `rumps` and AppKit. `app.py` re-exports the
  names, so imports from `netdnsmonitor.app` still work.
- **Why one codebase for the Mac App Store edition?** See "Distribution" below.

## Beyond the core

Everything below hangs off the same `app.py` shell. This section is a map, not a
second diagram. Each module's own docstring is the authority on why it is shaped
the way it is.

**Surfaces.** `DashboardWindow` hosts scrollable Overview, History and
Diagnostics pages through `DashboardPages`. Overview shows a diagnosis,
confidence, evidence, next step, reading time, incident age and network map.
The first-run guide links checks, permissions and Settings. Diagnostics keeps
the graphs, action grid and system-log pane. `mini_window.py` provides the
compact view. `settings_window.py` edits the configuration. `dock_icon.py`
draws the Dock tile and `graphs.py` renders historical measurements offscreen.

**Background work.** `ReliabilityController` owns the dashboard job queue.
It permits one job of each kind at a time, remembers the latest pending history
request and applies results on the main thread. Where the fleet server is
enabled in a supported build, Overview reads its local state file, including
the age of reported machines. The server still runs separately.

**Performance.** Optional monitoring compares fresh heartbeat samples with
local per-network ranges. It tracks latency, jitter, packet loss, throughput
and DNS timing when available. It compares latency during traffic with idle
readings to flag possible queueing. Network identity is stored as a salted
fingerprint. Local route, tunnel and radio context depends on the edition and
what macOS exposes. Active probes need a second opt-in and share a deadline.
Missing readings stay unknown. Performance warnings do not declare outages.

**Heartbeat and alert.** `app.ping_heartbeat` tries the configured ICMP
targets in order under one deadline. `ping_monitor.py` tracks misses and
decides when to warn. `net_stats.py` reads interface byte counters. On
repeated misses, `alert.py` posts **Ping unavailable** without bouncing
the Dock icon. The app requests a connectivity poll. Only the independent
incident gate can confirm an outage. A ping warning alone appears in amber.

**The console.** `console.py` holds the decisions of an arbitrary-shell console:
built-ins, `cd`, and a runner guarded by a timeout, a process-group kill, a
`/dev/null` stdin and an output cap. `console_window.py` (imports `console.py`)
is its AppKit shell and holds no decisions. It opens from the menu bar and from a
dashboard button. Both go through the one controller at `App.console`, so the two
share a working directory and a history. `app.py` registers
`console.kill_running` to run before quit.

**The CLI.** `cli.py` is the `netdns` entry point. `commands.py` is its catalogue
of diagnostic commands, each marked for whether it mutates. `cli_console.py`
(imports `cli.py` and `commands.py`) is the REPL behind `netdns console`. This is
a terminal surface and is *not* the GUI console: it offers a vetted catalogue,
where the GUI console offers a shell. `cli.py` does not import `rumps`.

**Failover.** `failover.py` switches to a backup network service and back, and
builds the failover from config. `failover_policy.py` decides whether a switch is
allowed (cooldowns, rate caps, which classifications qualify).
`service_order.py` parses the service order and checks that a new order is a
permutation of the current one. `interface_probe.py` measures a specific
interface with `IP_BOUND_IF`. `throughput.py` ranks candidate backups.

**Notifications.** `notifications.py` builds the Slack and email channels. Each
channel is opt-in by its credential being present. `app.build_notifier` reads the
credentials through `CredentialStore.as_env()`, so a value comes from the
environment or, failing that, the Keychain. `app.py` redacts on the run loop and
sends on a worker, because a timer callback must not wait on network I/O while the
network is known to be broken.

**History and export.** `forensic_log.py` records episodes and the event
journal. `history.py` preserves a rolling window of heartbeat samples for
graphs and pre-incident context. `incident_history.py` joins episodes to
matching reports by exact start time and includes standalone actions from the
journal. Legacy events can show a single nearby report as a possible match. The day, week and month filters use rolling windows of 1, 7 and 30
days. Overlapping intervals count once within the selected period. Unobserved
time cannot support an uptime percentage. The export contains only fixed
labels, parsed times and measured values. Search changes invalidate a preview.
Export writes the reviewed text locally and sends nothing.

`Activity` queues measurements and timeline events for serialized SQLite
writes. Service samples supply response charts and transitions. Regular
connection samples supply measured downtime and trend outcomes.
`network_health` compares adjacent weeks, groups checks by connection
and correlates problems with available radio measurements. A weekly
snapshot can include local labels. Provider previews use a separate
measurement query. A selected network excludes other identities and
unattributed episodes. Changing scope clears the text and PDF approval.

**Explanations.** `insights.py` compares retained incidents from the past
month on demand. A direct user can select an installed Ollama model for an
extra hypothesis over loopback. Only counts, a category and elapsed times
enter the prompt. The separate Anthropic path can optionally keep up to eight
redacted requests in memory for 24 hours after connection failures. A healthy
poll can retry one pending request once through the current credential and
consent checks. Quitting discards the queue.

**Resolution monitoring.** The retry batch combines previously stalled
domains with the configured DNS anchors, in that order, removing duplicates.
The first batch therefore runs even with an empty resolution log.
`domain_learner.py` independently learns failed targets from the unified log
and prunes dead ones. `system_log.py` and `query_log.py` read macOS logs.
`privileges.py` manages the sudoers grant and the admin dialog.

**LAN peers.** Discovery starts disabled. Direct builds also check trust
and the current subnet before sharing. Discovery uses signed `ndm-peer/2` messages when a
shared key is present. The listener checks HMAC-SHA256, a 30-second clock
window and a bounded nonce cache. With `peer_require_auth` enabled, a missing
key prevents startup of discovery. Unsigned legacy peers carry low confidence.
The network map distinguishes recent replies from remembered peers.
`localize.py` compares those replies with the Mac's readings. Fleet reporting
uses its own protocol and individual machine keys.

## Router

The repository holds two router implementations. They conflict: both want UDP
port 67, and both set `net.inet.ip.forwarding`. The owner keeps both (decided
2026-09-14). They must not run at the same time, which is why `Router` refuses to
start while the `router/` LaunchDaemon is installed.

| | App router mode | `router/` stack |
|---|---|---|
| Code | `netdnsmonitor/router.py`, `netdnsmonitor/router_window.py` | `router/scripts/`, `dnsmasq/`, `unbound/` |
| DHCP and DNS | macOS `bootpd` | `dnsmasq` and `unbound` |
| LAN | `192.168.10.1/24` by default (`router.DEFAULTS`) | `192.168.4.0/24` |
| NAT | pf anchor `com.apple/netdnsmonitor_nat` | pf anchor `com.apple/custom_nat` |
| Installed as | nothing persistent; started from the menu | LaunchDaemon `com.custom.router.nat` |
| Documentation | module docstrings | `router/docs/ROUTER.md` |

**`router.py`** (imports `privileges.py`) validates every interface name and
address before any of it reaches the root script. It builds the script inline
and runs it through `privileges._osascript_admin`, so nothing is staged in
`/tmp`. `Router.start()` and `Router.stop()` return an outcome string that starts
with `ok:`, `cancelled:`, `refused:` or `failed:`. Both read the result back
before they report `ok:`. `stop` flushes only its own anchor and never disables
pf. Both refuse while `/Library/LaunchDaemons/com.custom.router.nat.plist`
exists.

**`app.py`** builds a `Router` only when `router_enabled` is true and the build
includes the router (not the Mac App Store edition). It never starts the router at
launch. The Router menu's Start and Stop run on a worker thread,
because they wait on the macOS admin dialog.

**`router_window.py`** is the Router Management Console window. It imports
`router.py`, and imports `settings_window.py`, `escalation.py` and
`anthropic_escalator.py` lazily. Its decisions are plain functions. Every
subprocess, the Anthropic client and the hop back to the main thread are
injected. The AI config check redacts its prompt with `escalation.redact` and
calls Claude through `anthropic_escalator`. Save writes only the router keys,
through `settings_window.save_config`.

The test suite never executes the `router/` shell scripts.
`tests/test_router_scripts.py` and `tests/test_router_configs.py` check them as
text.

## Distribution — direct editions

The [direct release builder](DIRECT_RELEASE.md) creates separate Free and
Premium disk images with an embedded Python runtime. A signed release needs
Developer ID signing and notarization. Local ad hoc images exercise packaging
and copying without publishing an update. A signed direct installation can
request release notes or opt in to automatic updates. `updates.py` checks the
edition, build, checksum, signatures and Gatekeeper assessment before staging
the app. It revalidates the candidate on normal quit and atomically exchanges
the two app directories. App Store and source runs do not use this updater.

## Distribution — Mac App Store edition

`docs/APP_STORE_SUBMISSION.md` is the authoritative document for the store build.
This section only places the modules.

- **`distribution.py`** reads the environment and returns `Capabilities`.
  `APP_SANDBOX_CONTAINER_ID` (set by the sandbox) or
  `NETDNS_DISTRIBUTION=appstore` selects the App Store edition. That edition
  switches off the shell console, the privileged repairs, the service-order
  write, the unified log readers, the router and the LaunchAgent login item. A
  switched-off feature reports text starting `UNAVAILABLE_IN_APP_STORE_BUILD`,
  never `ok` and never a silent no-op. The module imports nothing from the
  package.
- **`credentials.py`** checks the environment before the Keychain. It handles
  the model, notification and shared peer credentials. The fleet machine key
  and Premium order key serve separate direct-build features. A sandboxed app
  launched by LaunchServices has no shell environment. Keychain errors carry
  the OSStatus number only.
- **`credentials_prompt.py`** holds the modal dialogs behind the Credentials and
  Claude-permission menu items. Monitoring pauses while one is open, because a
  modal session does not service the run loop mode the `rumps` timers use.
- **`ai_consent.py`** (imports `report_storage.py`) records explicit, versioned
  permission before any incident data goes to Anthropic. The record lives in
  `~/Library/Application Support/net-dns-monitor/ai-consent.json`, not in
  `config.yaml`.
- **`scripts/appstore/`** holds `build_appstore.py` (builds, fixes and signs the
  bundle), `make_icon.py` (draws a placeholder icon) and `sandbox_probe.py`
  (measures sandbox behaviour from inside the sandbox; imports `distribution.py`
  and `credentials.py`). The entitlements live in `packaging/appstore/`.

`app.py` imports all four modules. `NetDnsMonitorApp.__init__` calls
`distribution.detect()` once, unless a `capabilities` argument is passed, and
builds the state machine and the menu from the result:

- `build_state_machine` swaps in the one-line unavailable log watcher, turns off
  domain learning, passes `unavailable_fn` to `make_repair_executor`, and makes
  the failover step report the service-order write as unavailable.
- `build_escalator` takes the Anthropic key from the `CredentialStore`. In the
  store build it wraps the escalator in `ai_consent.gate_escalator`, which sends
  nothing until the user grants permission in the app.
- The menu leaves out the items for switched-off features rather than greying
  them out. Every build has a Credentials submenu. The store build adds the
  Claude-permission items and a Privacy Policy item.
