# Components

One entry per module in `netdnsmonitor/`. Each entry gives the module's purpose,
the names other modules import from it, its imports, its side effects and how
they are injected, and the tests that cover it.

How the fields were derived, on 2026-09-14 at commit `a6aab33`:

- **Used by** lists every `from netdnsmonitor.<module> import <name>` and every
  `<module>.<name>` attribute access in another package module, found by parsing
  the source with `ast`. A name that starts with `_` is private but still
  crosses a module boundary; changing it breaks the importer.
- **Imports** lists package modules, third-party packages, and the standard
  library modules that carry a side effect (`subprocess`, `socket`, `threading`
  and similar). Pure standard library imports are left out.
- **Tests** lists every file in `tests/` that names the module
  (`netdnsmonitor.<module>` or `from netdnsmonitor import <module>`). App wiring
  tests appear under the modules they reach through `app.py`.
- **Side effects** follows the project rule: every effect enters as a parameter
  with a real default. The parameter names are given so a test can find the seam.

`docs/external-calls.md` lists each external call with file and line.
`docs/ARCHITECTURE.md` shows how the modules fit together during an incident.

### `netdnsmonitor/__init__.py`

Empty package marker. No imports, no side effects.

## Incident core

### `netdnsmonitor/state_machine.py`

Runs one poll: probe, classify, feed the anti-flap gate, and on the healthy-to-incident edge run the ladder, recheck, read log excerpts, escalate if still failing, and build the report. Holds `lock` (an `RLock`) around the pipeline. Incomplete readings without a measured failure leave the gate unchanged. An optional in-memory queue retries transport failures once after recovery through the current escalator.

- **Used by:** `app` (`StateMachine`).
- **Imports:** package: `classifier`, `escalation`, `flap_gate`, `ladder`, `report`; stdlib with effects: `threading`.
- **Side effects** The monitor injects `prober`, `repair_executor`, `escalator`, `log_watcher` and the retry clock. The outer poll guard handles probe exceptions. A step exception records its class, and a failed recheck leaves recovery unknown. Outbound evidence is redacted and log excerpts are capped at 200 lines of 300 characters each.
- **Tests:** `tests/test_state_machine.py`, `tests/test_insights.py`, `tests/test_reliability.py`.

### `netdnsmonitor/classifier.py`

`classify(external_reachable, dns_ok)` returns `Classification.HEALTHY`, `NETWORK`, `DNS` or `UNCLASSIFIED`. `None` in either input gives `UNCLASSIFIED`.

- **Used by:** `app` (`Classification`, `classify`); `cli` (`classify`); `ladder` (`Classification`); `report` (`Classification`); `state_machine` (`Classification`, `classify`).
- **Imports:** package: none.
- **Side effects:** Pure.
- **Tests:** `tests/test_app_failover_wiring.py`, `tests/test_classifier.py`, `tests/test_ladder.py`, `tests/test_report.py`, `tests/test_report_storage.py`.

### `netdnsmonitor/flap_gate.py`

`FlapGate` counts consecutive failures and successes and moves between `healthy` and `incident` only at the configured thresholds.

- **Used by:** `state_machine` (`FlapGate`).
- **Imports:** package: none.
- **Side effects:** Pure. Coerces each threshold with `int()` and clamps it to at least 1; `None` raises `TypeError` at construction.
- **Tests:** `tests/test_flap_gate.py`.

### `netdnsmonitor/recovery.py`

Controls the monitor’s repair modes. Checks can run during a maintenance window. Repair attempts use a per-step cooldown and rolling hourly budget. Assist mode verifies that the incident, proposed step and diagnosis still match before running a confirmed action.

- **Used by** `app` (`RecoveryPolicy`). The state machine and dashboard use the injected policy.
- **Imports** `classifier`, `config`, `ladder`.
- **Side effects** In-memory pending steps and attempt history. Time comes from `clock` and `local_time`. Approval uses the state machine’s lock, prober and repair executor.
- **Tests** `tests/test_reliability.py`.

### `netdnsmonitor/ladder.py`

The ordered troubleshooting steps per classification (`NETWORK_LADDER`, `DNS_LADDER`, `FAILOVER_STEP`) as `LadderStep` data; `ladder_for` and `step_by_name` look them up.

- **Used by:** `app` (`ladder_for`, `step_by_name`); `cli` (`ladder_for`); `repair_executor` (`LadderStep`); `state_machine` (`DEFAULT_FAILOVER_CLASSIFICATIONS`, `LadderStep`, `ladder_for`).
- **Imports:** package: `classifier`.
- **Side effects:** Pure data.
- **Tests:** `tests/test_app_appstore_wiring.py`, `tests/test_app_dashboard_wiring.py`, `tests/test_app_failover_wiring.py`, `tests/test_app_privilege_wiring.py`, `tests/test_ladder.py`, `tests/test_repair_executor.py`.

### `netdnsmonitor/repair_executor.py`

`make_repair_executor` returns `executor(step, classification)`, which maps each ladder step name to a macOS action and returns an outcome string (`ok`, `partial:`, `failed:`, `NEEDS_PRIVILEGE:`, `NOT_AUTOMATED:`, `cannot renew:`, or unavailable text). Before a DHCP renewal it reads `ipconfig getpacket` and renews only an interface that holds a lease.

- **Used by:** `app` (`make_repair_executor`); `cli` (`make_repair_executor`).
- **Imports:** package: `dns_query`, `ladder`, `privileges`; stdlib with effects: `subprocess`.
- **Side effects:** Subprocesses through `run_fn` (default `subprocess.run`, 5 s each). UDP DNS through `query_fn` (default `dns_query.query_public_dns`). `/etc/resolver` reads through `resolver_dir_exists_fn` and `resolver_listdir_fn`. Privilege answers through `is_granted_fn`, `primary_interface_fn`, `dhcp_granted_fn`, which default to "not granted". `failover_fn` and `unavailable_fn` come from `app.build_state_machine`.
- **Tests:** `tests/test_app_failover_wiring.py`, `tests/test_cli.py`, `tests/test_repair_executor.py`.

### `netdnsmonitor/escalation.py`

`should_escalate` decides whether an incident goes to Claude (ladder done, repair attempted or not applicable, recheck still failing). `redact` replaces every `sensitive_strings` entry, longest first, in nested values.

- **Used by:** `app` (`redact`); `router_window` (`redact`); `state_machine` (`redact`, `should_escalate`).
- **Imports:** package: none.
- **Side effects:** Pure.
- **Tests:** `tests/test_escalation.py`.

### `netdnsmonitor/anthropic_escalator.py`

`make_escalator(client)` returns the escalator: it builds a tagged, escaped evidence prompt (`build_prompt`), sends it with `SYSTEM_PROMPT`, and returns `{"model", "analysis"}` or `{"error", "model"}`. `default_client` builds an `anthropic.Anthropic` with `max_retries=0`.

- **Used by:** `app` (`default_client`, `make_escalator`); `router_window` (`DEFAULT_MODEL`, `DEFAULT_TIMEOUT_SECONDS`, `default_client`).
- **Imports:** package: none; third-party: `anthropic`.
- **Side effects:** Network call through the injected `client`. `anthropic` is imported only inside `default_client`. Errors keep the class name and HTTP status only.
- **Tests:** `tests/test_anthropic_escalator.py`, `tests/test_router_window.py`.

### `netdnsmonitor/insights.py`

Compares the latest detection with earlier incidents of the same kind. It can show a repeated UTC hour and suggest a follow-up check. Optional local model output is labeled as a hypothesis.

- **Used by** `reliability` (`explain`).
- **Imports** `http.client` for the optional local model.
- **Side effects** With an explicitly selected model, an injected `connection` targets loopback, verifies local model metadata and sends only counts, category and durations. No prompts are sent for an empty selection.
- **Tests** `tests/test_insights.py`.

### `netdnsmonitor/report.py`

`build_report` assembles the incident report dict; `render_markdown` renders it for a human.

- **Used by:** `report_storage` (`render_markdown`); `state_machine` (`build_report`).
- **Imports:** package: `classifier`.
- **Side effects:** Pure.
- **Tests:** `tests/test_app_failover_wiring.py`, `tests/test_report.py`, `tests/test_report_storage.py`.

### `netdnsmonitor/report_storage.py`

`save_report` writes `<started_at>.json` and `.md` into `reports_dir`. `_atomic_write` (temp file, UTF-8, `os.replace`, mode 0600) is also the writer for every state file in the package.

- **Used by:** `ai_consent` (`_atomic_write`); `app` (`save_report`); `domain_learner` (`_atomic_write`); `failover` (`_atomic_write`); `forensic_log` (`_atomic_write`); `history` (`_atomic_write`); `peers` (`_atomic_write`); `settings_window` (`_atomic_write`).
- **Imports:** package: `report`; stdlib with effects: `tempfile`.
- **Side effects:** File writes. No seam; tests pass a `tmp_path` directory.
- **Tests:** `tests/test_report_storage.py`.

## Probes and measurements

### `netdnsmonitor/prober.py`

`make_prober` returns `prober()`, which races TCP connects to the external and internal targets and resolves every domain against one shared deadline. Returns `external_reachable`, `internal_reachable`, `dns_ok` (`None` when unmeasured or inconclusive) and per-domain `domain_results`. Per-name results distinguish negative answers from timeouts. The classifier requires corroboration to attribute failure to DNS. A name that never starts is omitted so the learner keeps it. When the deadline prevents a conclusion, `deadline_skipped` names the affected fields and their values stay `None`.

- **Used by:** `app` (`make_prober`); `cli` (`make_prober`).
- **Imports:** package: none; stdlib with effects: `socket`, `threading`.
- **Side effects:** Sockets and `getaddrinfo` through `connect_fn` and `resolve_fn` (defaults `default_connect`, `default_resolve`), on daemon threads. Raises `ValueError` at construction for a timeout that is not above 0.
- **Tests:** `tests/test_prober.py`.

### `netdnsmonitor/dns_query.py`

`query_public_dns(domain)` sends one A query to a public resolver (default `1.1.1.1:53`). A matching, complete reply with a usable A answer, including a CNAME chain, returns `True`. A valid negative or NODATA reply returns `False`. A malformed, mismatched, truncated or missing reply returns `None`. Unsupported input names return `False`. This direct-server result does not establish native scoped resolver behavior.

- **Used by:** `repair_executor` (`query_public_dns`).
- **Imports:** package: none; stdlib with effects: `socket`.
- **Side effects:** UDP socket through `send_recv_fn` (default `_default_send_recv`).
- **Tests:** `tests/test_dns_query.py`.

### `netdnsmonitor/interface_probe.py`

`make_interface_prober(targets)` returns `probe(device)`: TCP reachability through one named interface with `IP_BOUND_IF` (25) or `IPV6_BOUND_IF` (125). Returns `None` when the device is absent or nothing could be tried.

- **Used by:** `cli` (`make_interface_prober`); `failover` (`make_interface_prober`); `throughput` (`IPV6_BOUND_IF`, `IP_BOUND_IF`, `default_device_index`).
- **Imports:** package: none; stdlib with effects: `socket`.
- **Side effects:** Sockets through `connect_fn` (default `default_bound_connect`) and `index_fn` (default `default_device_index`).
- **Tests:** `tests/test_interface_probe.py`.

### `netdnsmonitor/throughput.py`

`make_throughput_meter` returns a per-interface Mbps meter: a bounded HTTPS download from `speed.cloudflare.com` pinned to the interface. `measure_all` runs several meters under one deadline. An unmeasurable link reads `None`, never 0.

- **Used by:** `cli` (`make_throughput_meter`); `failover` (`make_throughput_meter`, `measure_all`).
- **Imports:** package: `interface_probe`; stdlib with effects: `socket`, `ssl`, `threading`.
- **Side effects:** DNS, sockets and TLS through `getaddrinfo_fn`, `socket_factory`, `tls_wrap`, `device_index_fn`, `clock`; the meter takes `measure_fn` and `resolve_fn`.
- **Tests:** `tests/test_throughput.py`.

### `netdnsmonitor/ping.py`

`ping_once(host)` sends one ICMP echo with `/sbin/ping` and returns `{"ok", "rtt_ms", "error"}` (plus `"probed": False` when the name did not resolve). It raises `ValueError` for a host `config.host_problem` refuses, before running anything; `app.ping_heartbeat` records that per host and tries the next.

- **Used by:** `app` (`ping_once`).
- **Imports:** package: none; stdlib with effects: `subprocess`.
- **Side effects:** Subprocess through `run_fn` (default `subprocess.run`).
- **Tests:** `tests/test_ping.py`.

### `netdnsmonitor/ping_monitor.py`

`PingMonitor.record` turns a stream of ping results into down state, loss percentage over a window, and whether an alert fires now.

- **Used by:** `app` (`PingMonitor`).
- **Imports:** package: none.
- **Side effects:** Pure; time passed in as `now`.
- **Tests:** `tests/test_app_dashboard_wiring.py`, `tests/test_app_ping_wiring.py`, `tests/test_ping_monitor.py`.

### `netdnsmonitor/net_stats.py`

`read_interface_counters` sums `en*` byte counters from `netstat -ibn`; `ThroughputMeter.sample` turns two readings into bits per second.

- **Used by:** `app` (`ThroughputMeter`, `read_interface_counters`).
- **Imports:** package: none; stdlib with effects: `subprocess`.
- **Side effects:** Subprocess through `run_fn` (default `subprocess.run`).
- **Tests:** `tests/test_net_stats.py`.

### `netdnsmonitor/performance.py`

Tracks fresh heartbeat and DNS readings by network. Learns medians for enabled metrics, reports sustained changes and compares loaded latency with idle latency. A performance warning does not advance the incident gate.

- **Used by** `reliability` (`PerformanceMonitor`).
- **Imports** `distribution`, `performance_probe`, `report_storage`.
- **Side effects** Reads and atomically updates a bounded local baseline file using salted network fingerprints. Accepts `local_fn`, `active_fn`, `clock` and `writer`.
- **Tests** `tests/test_performance.py`.

### `netdnsmonitor/performance_probe.py`

Reads local route, tunnel and Wi-Fi context where supported. Active checks separately measure DNS and address-family connectivity and look for captive portal interception under a shared deadline.

- **Used by** `performance` (`local_context`, `ActiveProbes`).
- **Imports** `http.client`, `socket`, `subprocess`, `threading` and lazy CoreWLAN access through `objc`.
- **Side effects** Local commands and radio queries use `run_fn` and `wifi_fn`. Active workers use `resolve_fn`, `connect_fn` and `captive_fn`. The portal check contacts Apple without following redirects.
- **Tests** `tests/test_performance_probe.py`, `tests/test_performance.py`.

### `netdnsmonitor/resolution_prober.py`

`resolve_domains_parallel` resolves a batch of domains in a thread pool under one batch deadline and returns per-domain findings with elapsed time. Each worker pulls the next name only while time remains. Results stay in input order, including abandoned entries for late and unstarted lookups.

- **Used by:** `app` (`resolve_domains_parallel`).
- **Imports:** package: none; stdlib with effects: `concurrent`, `socket`, `threading`.
- **Side effects:** `getaddrinfo` through `resolve_fn` (default `default_resolve`, which applies no per-lookup timeout). Thread pool.
- **Tests:** `tests/test_resolution_prober.py`.

### `netdnsmonitor/resolution_log.py`

`append_resolution_findings` appends one JSONL line per finding, all with one `checked_at`.

- **Used by:** `app` (`append_resolution_findings`).
- **Imports:** package: `report_storage`, `stall_log`.
- **Side effects:** File append and, above 50,000 lines, atomic compaction retaining the slowest completed lookup and newest completed timestamp per domain. The reader and writer skip malformed lines using the same parser. No seam; tests pass a path.
- **Tests:** `tests/test_resolution_log.py`.

### `netdnsmonitor/stall_log.py`

`select_stalled_domains` reads the resolution log and returns every domain that has ever stalled, least recently checked first. The app adds configured DNS anchors so the retry batch can start without historical stalls.

- **Used by:** `app` (`select_stalled_domains`).
- **Imports:** package: none.
- **Side effects:** File read through `opener` (default `_open_lenient`).
- **Tests:** `tests/test_stall_log.py`.

## System log

### `netdnsmonitor/log_watcher.py`

`make_log_watcher(lookback)` returns `watcher()`: error-like lines from `log show`, or one `[net-dns-monitor] no log evidence: ...` line when the log could not be read.

- **Used by:** `app` (`NO_EVIDENCE_PREFIX`, `make_log_watcher`); `domain_learner` (`NO_EVIDENCE_PREFIX`).
- **Imports:** package: none; stdlib with effects: `subprocess`.
- **Side effects:** Subprocess through `run_fn` (default `subprocess.run`, 10 s).
- **Tests:** `tests/test_app_appstore_wiring.py`, `tests/test_domain_learner.py`, `tests/test_log_watcher.py`.

### `netdnsmonitor/system_log.py`

Reads the network parts of the unified log for the dashboard pane: `make_log_reader`, `parse_lines`, `coalesce`, `summarize`, noise filtering, and `LogBuffer`, an in-memory de-duplicating buffer.

- **Used by:** `app` (`LogBuffer`, `coalesce`, `format_entry`, `is_error`, `is_noise`, `make_log_reader`, `summarize`); `config` (`DEFAULT_NOISE_PATTERNS`).
- **Imports:** package: none; stdlib with effects: `subprocess`.
- **Side effects:** Subprocess through `run_fn` (default `subprocess.run`, 45 s). `tests/conftest.py` stubs `make_log_reader` outside `test_system_log.py`.
- **Tests:** `tests/conftest.py`, `tests/test_app_log_wiring.py`, `tests/test_system_log.py`.

### `netdnsmonitor/query_log.py`

`make_query_log_reader` returns raw DNS query lines from `log show`, `[]` for a successful empty read, or `None` when the log could not be read; `extract_top_domains` counts the most-queried names. Used by the dashboard's prewarm action.

- **Used by:** `app` (`extract_top_domains`, `make_query_log_reader`).
- **Imports:** package: none; stdlib with effects: `subprocess`.
- **Side effects:** Subprocess through `run_fn` (default `subprocess.run`, 10 s).
- **Tests:** `tests/test_query_log.py`.

### `netdnsmonitor/domain_learner.py`

Learns monitored domains from failed resolutions in the unified log. `extract_failed_domains` and `is_probeable_domain` validate names; `LearnedDomainStore` persists at most `max_learned_domains`; `prune_dead_domains` evicts a learned name that fails while an anchor resolves; `make_domain_learner` returns the prober's domain source.

- **Used by:** `app` (`LearnedDomainStore`, `make_domain_learner`, `prune_dead_domains`).
- **Imports:** package: `log_watcher`, `report_storage`; stdlib with effects: `threading`.
- **Side effects:** The log scan runs through `spawn` (default a daemon thread) and the injected `log_watcher`. File writes through `report_storage._atomic_write`. Time through `clock`.
- **Tests:** `tests/test_domain_learner.py`.

## Failover and privilege

### `netdnsmonitor/failover.py`

Executes failover by rewriting the service order. `apply_service_order` is the only writer of `networksetup -ordernetworkservices` (permutation guard, re-list, read-back). `NetworkFailover` runs automatic failover, failback and manual `switch_now`, and builds `snapshot` for the menu. `FailoverStore` persists the pre-failover order and switch times. `build_failover` reads the config.

- **Used by:** `app` (`BACKUP`, `PREFERRED`, `build_failover`, `failover_backup_names`, `failover_probe_targets`, `failover_probe_timeout`, `failover_trigger_classifications`); `cli` (`BACKUP`, `PREFERRED`, `apply_service_order`, `build_failover`, `default_run`, `failover_probe_targets`, `failover_probe_timeout`).
- **Imports:** package: `failover_policy`, `interface_probe`, `report_storage`, `service_order`, `throughput`; stdlib with effects: `subprocess`, `threading`.
- **Side effects:** Subprocesses through `run_fn` (default `default_run`, 5 s). Interface probes through `interface_prober`, all services under one deadline (`_probe_all`, using `throughput.measure_all`); throughput through `throughput_meter`. Time through `time_fn`. State file through `_atomic_write`.
- **Tests:** `tests/test_app_failover_wiring.py`, `tests/test_cli.py`, `tests/test_failover.py`.

### `netdnsmonitor/failover_policy.py`

`decide` chooses failover, failback or nothing from reachability, streaks, cooldown and the hourly switch budget. `rank_candidates` and `best_candidate` order backups by reachability and measured throughput.

- **Used by:** `failover` (`BACKUP`, `Candidate`, `FAILBACK`, `FAILOVER`, `PREFERRED`, `best_candidate`, `decide`, `next_preferred_streak`).
- **Imports:** package: none.
- **Side effects:** Pure.
- **Tests:** `tests/test_failover_policy.py`, `tests/test_throughput.py`.

### `netdnsmonitor/service_order.py`

`parse_service_order` parses `networksetup -listnetworkserviceorder`; `promote` builds a new order; `is_order_intact` refuses any order that is not a permutation of the current one.

- **Used by:** `cli` (`parse_service_order`, `promote`); `failover` (`find_service`, `is_order_intact`, `parse_service_order`, `promote`).
- **Imports:** package: none.
- **Side effects:** Pure.
- **Tests:** `tests/test_cli_console.py`, `tests/test_failover.py`, `tests/test_service_order.py`.

### `netdnsmonitor/privileges.py`

The sudoers grant: builds and validates `/etc/sudoers.d/net-dns-monitor` (`sudoers_body`), installs or removes it behind the admin dialog (`grant`, `revoke`), and reads what is granted from `sudo -n -k -l` (`granted_commands_now`, `covers`, `is_granted`, `own_rule_listed`). Also `dhcp_interfaces`, `primary_interface` and the window's `status_rows`. `_osascript_admin` is the one admin-dialog wrapper, also used by `router`.

- **Used by:** `app` (`IPCONFIG`, `MDNS_HUP`, `SUDO`, `covers`, `dhcp_interfaces`, `explanation`, `grant`, `granted_commands_now`, `granted_interfaces_from`, `is_granted`, `own_rule_listed`, `primary_interface`, `revoke`, `status_rows`); `cli` (`IPCONFIG`, `covers`, `granted_commands_now`, `is_granted`, `primary_interface`); `repair_executor` (`IPCONFIG`, `MDNS_HUP`, `SUDO`); `router` (`_CANCELLED_RE`, `_osascript_admin`).
- **Imports:** package: none; stdlib with effects: `subprocess`.
- **Side effects:** Subprocesses through `run_fn` (default `subprocess.run`). `tests/conftest.py` stubs the four probes outside `test_privileges.py`.
- **Tests:** `tests/conftest.py`, `tests/test_app_appstore_wiring.py`, `tests/test_app_privilege_wiring.py`, `tests/test_cli.py`, `tests/test_privileges.py`.

## Alerts, records and peers

### `netdnsmonitor/notifications.py`

`format_notification` builds the short alert text (no probe results, no log excerpts). `make_slack_notifier`, `make_email_notifier` and `make_notifier` send it and return per-channel result dicts.

- **Used by:** `app` (`format_notification`, `make_email_notifier`, `make_notifier`, `make_slack_notifier`).
- **Imports:** package: none; stdlib with effects: `http`, `smtplib`, `ssl`, `urllib`.
- **Side effects:** HTTPS through `post_fn` (default `_post_json`, `urllib`). SMTP through `smtp_factory` (default `smtplib.SMTP`). Errors carry status codes or class names only.
- **Tests:** `tests/test_notifications.py`.

### `netdnsmonitor/alert.py`

`network_failed` and `network_recovered`: report missed ping replies and log recovery. A failed heartbeat requests a separate confirmation check.

- **Used by:** `app` (`network_failed`, `network_recovered`).
- **Imports:** package: none; third-party: `AppKit`, `rumps`; stdlib with effects: `subprocess`.
- **Side effects:** AppKit through `app_fn`. Notification through `user_notify.post` (UNUserNotificationCenter), with an osascript fallback through `run_fn` when it reports `no-bundle`, `unavailable` or `failed:*` (never `denied`). stderr lines.
- **Tests:** `tests/test_alert.py`, `tests/test_app_ping_wiring.py`.

### `netdnsmonitor/user_notify.py`

- **Role:** Posts a banner through `UNUserNotificationCenter`. Returns `queued` (handed to the framework, not proof of a drawn banner), `denied`, `no-bundle`, `unavailable` or `failed:<ExceptionClassName>`. Never raises.
- **Side effects:** `objc.loadBundle` of `/System/Library/Frameworks/UserNotifications.framework` and the center calls, both behind injected `backend_fn` and `bundle_fn`. The center is not called without an `.app` bundle identifier.
- **Tests:** `tests/test_user_notify.py`; `tests/conftest.py` stubs `post`, the loader and the bundle probe for every other test.

### `netdnsmonitor/forensic_log.py`

`ForensicRecorder.note` appends every down, up, step, observation, recheck and escalation event to a JSONL journal and writes an episode document when the network recovers. `render_episode_markdown` renders it. Rotates the journal above 50 MiB and caps observations per episode at 5000.

- **Used by:** `app` (`DOWN`, `ESCALATION`, `ForensicRecorder`, `OBSERVATION`, `RECHECK`, `STEP`, `UP`).
- **Imports:** package: `report_storage`.
- **Side effects:** File writes through `writer` (default `_atomic_write`) and direct appends. Time through `clock`. One stderr line per journal failure edge (`journal_error`).
- **Tests:** `tests/test_app_dashboard_wiring.py`, `tests/test_app_log_wiring.py`, `tests/test_forensic_log.py`.

### `netdnsmonitor/history.py`

`SampleHistory` keeps the last `max_samples` heartbeat samples for the graphs, appends each to JSONL, compacts the file, and reloads it at start with a gap marker.

- **Used by:** `app` (`SampleHistory`).
- **Imports:** package: `report_storage`.
- **Side effects:** File appends and `_atomic_write`. Time through `clock`. Write failures are silent.
- **Tests:** `tests/test_history.py`.

### `netdnsmonitor/incident_history.py`

Searches retained episodes and standalone actions for the last 1, 7 or 30 days. Exact start times join incident reports. A unique legacy time match appears only as a possible report. Downtime counts overlapping intervals once. Shareable output uses fixed labels, times and numbers.

- **Used by** `reliability` (`summarize`).
- **Imports** `pathlib` for local file access.
- **Side effects** Reads the supplied episode, report and journal paths. An in-progress episode and a reference time can be supplied in memory. The caller handles export.
- **Tests** `tests/test_incident_history.py`, `tests/test_insights.py`, `tests/test_reliability.py`.

### `netdnsmonitor/peers.py`

`PeerRegistry` records other copies of the app, buckets them by recency, and gives `localization_view` and `addresses_to_probe`. `save_record` and `load_record` persist it. `sanitise` cleans received strings.

- **Used by:** `app` (`PeerRegistry`, `load_record`, `save_record`); `peer_net` (`PeerRegistry`, `sanitise`).
- **Imports:** package: `report_storage`; stdlib with effects: `threading`.
- **Side effects:** Thread lock. Time through `clock`. File writes through `writer`.
- **Tests:** `tests/test_app_peer_wiring.py`, `tests/test_localize.py`, `tests/test_peer_net.py`, `tests/test_peers.py`.

### `netdnsmonitor/peer_net.py`

`PeerNetwork` announces this instance over UDP broadcast, probes known peers, answers pongs and feeds `PeerRegistry`. Unsigned compatibility mode uses `ndm-peer/1`. A shared key selects `ndm-peer/2` with HMAC-SHA256, a 30-second clock window and a bounded replay cache. Signed listeners reject unsigned messages.

- **Used by:** `app` (`PeerNetwork`, `broadcast_addresses`).
- **Imports:** package: `peers`; stdlib with effects: `socket`, `subprocess`, `threading`.
- **Side effects:** UDP socket and a daemon reader thread (tests run it over loopback). `ifconfig` through `run_fn`. Seams: `broadcast_fn`, `local_networks_fn`, `status_fn`, `state_fn`, `on_change`, `shared_key`, `clock`.
- **Tests:** `tests/test_app_peer_wiring.py`, `tests/test_peer_net.py`, `tests/test_reliability.py`.

### `netdnsmonitor/localize.py`

`localize` compares this machine's probe with fresh peer readings and returns a verdict (`local_machine`, `local_network`, `local_dns`, `dns_outage`, `upstream_outage`, `inconclusive`) with confidence and reason.

- **Used by:** `app` (`localize`).
- **Imports:** package: none.
- **Side effects:** Pure.
- **Tests:** `tests/test_localize.py`, `tests/test_peers.py`.

## Configuration, credentials and distribution

### `netdnsmonitor/config.py`

`load_config` merges `config.yaml` over `DEFAULT_CONFIG`, expands `PATH_KEYS`, and validates (`validate_config`, `normalize_config`, `target_problem`). Raises `ConfigError` (a `ValueError` with `.key`).

- **Used by:** `app` (`ConfigError`, `load_config`); `cli` (`load_config`); `settings_window` (`ConfigError`, `DEFAULT_CONFIG`, `PATH_KEYS`, `normalize_config`, `target_problem`, `validate_config`).
- **Imports:** package: `system_log`; third-party: `yaml`.
- **Side effects:** Reads the YAML file. Otherwise pure.
- **Tests:** `tests/test_app_appstore_wiring.py`, `tests/test_app_failover_wiring.py`, `tests/test_app_privilege_wiring.py`, `tests/test_app_settings_wiring.py`, `tests/test_cli.py`, `tests/test_config.py`, `tests/test_settings_window.py`.

### `netdnsmonitor/credentials.py`

`CredentialStore` checks the environment before the Keychain for `ANTHROPIC_API_KEY`, `SLACK_WEBHOOK_URL`, `SMTP_PASSWORD`, `FLEET_MACHINE_KEY`, `NETDNS_PEER_KEY` and `NETDNS_PREMIUM_ORDER_KEY`. `describe` reports only where a value came from. `make_keychain_backend` loads the `SecItem*` functions from Security.framework through PyObjC.

- **Used by:** `app` (`CredentialStore`, `NAMES`, `make_keychain_backend`).
- **Imports:** package: none; third-party: `Foundation`, `objc`.
- **Side effects:** Keychain through `backend_factory` (default `make_keychain_backend`). Environment through `env`. `tests/conftest.py` replaces the backend with an in-memory Keychain.
- **Tests:** `tests/conftest.py`, `tests/test_app_appstore_wiring.py`, `tests/test_app_router_wiring.py`, `tests/test_credentials.py`.

### `netdnsmonitor/credentials_prompt.py`

`prompt_for_secret` and `confirm`: the modal dialogs behind the Credentials and Claude-permission menu items.

- **Used by:** `app` (`confirm`, `prompt_for_secret`).
- **Imports:** package: none; third-party: `AppKit`.
- **Side effects:** Modal `NSAlert`. The app takes both as constructor arguments (`secret_prompt`, `choice_prompt`), so no test opens one.
- **Tests:** None.

### `netdnsmonitor/ai_consent.py`

`ConsentStore` records explicit, versioned, revocable permission to send incident data to Anthropic. `gate_escalator` wraps an escalator so it sends nothing without a current grant. `DISCLOSURE` is the text shown before asking.

- **Used by:** `app` (`ConsentStore`, `DISCLOSURE`, `gate_escalator`).
- **Imports:** package: `report_storage`.
- **Side effects:** JSON file through `_atomic_write`. Time through `clock`.
- **Tests:** `tests/test_ai_consent.py`, `tests/test_app_appstore_wiring.py`.

### `netdnsmonitor/distribution.py`

`detect` returns `Capabilities` for this process. The App Store edition disables features the sandbox cannot support and requires AI consent. Direct Free keeps diagnostics and logging while disabling repairs, network service writes, the router and the shell console. Direct Premium keeps the full direct feature set. `Capabilities.unavailable` identifies the edition in a refusal.

- **Used by:** `app`, `alert`, `cli` and `headless` (edition detection and capability gates).
- **Imports:** package: `_direct_edition`.
- **Side effects:** Reads the environment through `env`.
- **Tests:** `tests/test_app_appstore_wiring.py`, `tests/test_app_settings_wiring.py`, `tests/test_cli.py`, `tests/test_distribution.py`, `tests/test_repair_executor.py`.

### `netdnsmonitor/updates.py`

Checks and stages updates for signed direct installations. The offered edition, version, build, checksum and signing identity must match. A normal quit rechecks the staged app and consent before exchanging directories.

- **Used by** `reliability` (`is_supported`, `check_for_updates`, `apply_pending`).
- **Imports** `credentials`, `distribution`, `http.client`, `subprocess`, `tempfile`, `threading`, `ctypes`.
- **Side effects** HTTPS requests to the storefront, a temporary disk image, signature and Gatekeeper checks, a read-only mount and an atomic directory exchange. Tests inject `running`, `fetch`, `verify`, `copy_image`, `order_key`, `consent` and `swap`.
- **Tests** `tests/test_updates.py`, `tests/test_direct_release.py`.

### `netdnsmonitor/_direct_edition.py`

Supplies the direct edition marker. The release builder sets this value for each website package and self-contained disk image.

- **Used by:** `distribution` (`EDITION`).
- **Imports:** None.
- **Side effects:** None.
- **Tests:** `tests/test_distribution.py`.

## Menu bar app and windows

### `netdnsmonitor/app.py`

The rumps menu bar app (`NetDnsMonitorApp`, `main`). Wires every module to six timers plus a one-shot launch tick, builds the state machine, notifier, failover and escalator (`build_state_machine`, `build_notifier`, `build_escalator`), gates features on `distribution.Capabilities`, and owns the menu, the Start at Login agent and the worker queues. The timer calls `schedule_poll`. The main thread drains incident onset and completion events in order while diagnosis, report storage and automatic failback run on the poll worker.

- **Used by:** No other module imports it.
- **Imports:** package: `ai_consent`, `alert`, `anthropic_escalator`, `classifier`, `config`, `console`, `console_window`, `credentials`, `credentials_prompt`, `dashboard`, `distribution`, `dock_icon`, `domain_learner`, `escalation`, `failover`, `forensic_log`, `history`, `ladder`, `localize`, `log_watcher`, `mini_window`, `net_stats`, `notifications`, `peer_net`, `peers`, `ping`, `ping_monitor`, `privileges`, `prober`, `query_log`, `recovery`, `reliability`, `repair_executor`, `report_storage`, `resolution_log`, `resolution_prober`, `router`, `router_window`, `settings_window`, `stall_log`, `state_machine`, `status`, `system_log`; third-party: `AppKit`, `Foundation`, `rumps`, `yaml`; stdlib with effects: `plistlib`, `pwd`, `socket`, `subprocess`, `threading`.
- **Side effects:** Everything, through module seams: `router_factory`, `capabilities`, `credential_store`, `consent_store`, `secret_prompt`, `choice_prompt`, `url_opener`, `privacy_policy_url_fn`, `router_run_fn`; `main` takes `app_factory` and `startup_alert`. Direct `subprocess.run` for `/usr/bin/open`. `tests/conftest.py` patches the module-level lookups it cannot inject.
- **Tests:** `tests/conftest.py`, `tests/test_app_appstore_wiring.py`, `tests/test_app_console_wiring.py`, `tests/test_app_dashboard_wiring.py`, `tests/test_app_failover_wiring.py`, `tests/test_app_log_wiring.py`, `tests/test_app_notification_wiring.py`, `tests/test_app_peer_wiring.py`, `tests/test_app_ping_wiring.py`, `tests/test_app_privilege_wiring.py`, `tests/test_app_resolution_wiring.py`, `tests/test_app_router_wiring.py`, `tests/test_app_settings_wiring.py`, `tests/test_app_status_wiring.py`.

### `netdnsmonitor/reliability.py`

Connects the main-thread overview to background work. Manages setup, current readings, the network map, fleet state, performance, history, explanations, approval, rollback and direct updates. A changed filter invalidates export of the old preview.

- **Used by** `app` (`ReliabilityController`).
- **Imports** `forensic_log`, `incident_history`, `performance`, `report_storage`, `threading`, and lazy `fleet_store`, `insights`, `updates` and `rumps`.
- **Side effects** Starts one worker per job kind and queues results. Writes the setup marker and reviewed summary through `_atomic_write`. Uses the supplied app’s capabilities, consent prompts and services.
- **Tests** `tests/test_reliability.py`.

### `netdnsmonitor/status.py`

Menu bar title and status text: `status_state`, `build_title`, `format_stats`, `format_rate`, `build_status_report`, `build_failover_lines`.

- **Used by:** `app` (`STATS_UNKNOWN`, `build_failover_lines`, `build_status_report`, `build_title`, `format_stats`, `status_state`); `cli` (`REACHABILITY`); `graphs` (`format_rate`).
- **Imports:** package: none.
- **Side effects:** Pure.
- **Tests:** `tests/test_app_ping_wiring.py`, `tests/test_app_status_wiring.py`, `tests/test_status.py`.

### `netdnsmonitor/dashboard.py`

`DashboardWindow` hosts the navigable pages. Diagnostics keeps the statistics, settings in force, graphs, log pane and buttons for each troubleshooting step. `dashboard_sections` and `render_dashboard_text` are the testable text; `install_main_menu` builds the application menu and a standard Edit menu.

- **Used by:** `app` (`DashboardWindow`, `dashboard_sections`, `install_main_menu`, `render_dashboard_text`); `settings_window` (`_label`, `_make_button_target`).
- **Imports:** package: `graphs`, `overview`, `peers`, `status`, `ui_catalog`, `ui_style`; third-party: `AppKit`, `objc`.
- **Side effects:** AppKit windows. Click failures print the class name and frames to stderr.
- **Tests:** `tests/test_app_appstore_wiring.py`, `tests/test_app_console_wiring.py`, `tests/test_app_dashboard_wiring.py`, `tests/test_app_log_wiring.py`, `tests/test_app_peer_wiring.py`, `tests/test_app_privilege_wiring.py`, `tests/test_dashboard.py`.

### `netdnsmonitor/overview.py`

Builds scrollable Overview, History and Diagnostics pages with Settings access. Displays confidence, current evidence and next steps. Keeps filter and preview state in sync and exposes only the actions enabled by the controller.

- **Used by** `dashboard` (`DashboardPages`).
- **Imports** `ui_style`, `AppKit`.
- **Side effects** Creates, arranges and updates native controls on the main thread. Actions are dispatched through the supplied callback.
- **Tests** `tests/test_overview.py`, `tests/test_reliability.py`.

### `netdnsmonitor/graphs.py`

`render_series_graph` draws a history series as an `NSImage`; `scale`, `latest_label` and `format_bits` are the pure parts.

- **Used by:** `dashboard` (`format_bits`, `render_series_graph`).
- **Imports:** package: `status`; third-party: `AppKit`, `Foundation`.
- **Side effects:** AppKit drawing, offscreen.
- **Tests:** `tests/test_graphs.py`.

### `netdnsmonitor/mini_window.py`

`MiniWindow`: the small always-on-top panel. `mini_text` is its testable text.

- **Used by:** `app` (`MiniWindow`, `mini_text`).
- **Imports:** package: none; third-party: `AppKit`.
- **Side effects:** AppKit panel.
- **Tests:** `tests/test_mini_window.py`.

### `netdnsmonitor/dock_icon.py`

`set_dock_icon` draws the Dock tile from the status and round-trip time; `build_status_icon` and `dock_text` render it.

- **Used by:** `app` (`set_dock_icon`).
- **Imports:** package: none; third-party: `AppKit`.
- **Side effects:** AppKit `setApplicationIconImage_`, about 2 s per call; skipped when the tile would not change. `tests/conftest.py` stubs `set_dock_icon`.
- **Tests:** `tests/conftest.py`, `tests/test_dock_icon.py`.

### `netdnsmonitor/settings_recovery.py`

Stores owner-only drafts of supported typed edits, checks the saved values
before recovery and validates the latest configuration backup for preview.
Used by the settings window. Covered by `tests/test_settings_recovery.py`.

### `netdnsmonitor/settings_window.py`

`SettingsWindow` edits every configurable key. `collect`, `format_field` and `parse_field` convert values; `save_config` validates, backs up and writes `config.yaml`; `restart_note` lists keys that need a restart.

- **Used by:** `app` (`NEEDS_RESTART`, `SERVICE_RESTART_HINT`, `STORE_RESTART_HINT`, `SettingsWindow`, `collect`, `restart_note`, `save_config`); `router_window` (`save_config`).
- **Imports:** package: `config`, `dashboard`, `report_storage`; third-party: `AppKit`, `yaml`; stdlib with effects: `shutil`.
- **Side effects:** AppKit window. `save_config` writes through `writer` (default `_atomic_write`) with `clock`, and copies a backup with `shutil.copyfile`.
- **Tests:** `tests/test_app_settings_wiring.py`, `tests/test_settings_window.py`.

### `netdnsmonitor/console.py`

The GUI console's logic with no window: `handle` takes a typed line (the built-ins `:help`, `:clear`, `:pwd`, `:history`, `:status`, `cd`, or a shell command), `run_command` runs it in `/bin/sh` with a timeout, output cap and process-group kill, `kill_running` ends live commands at quit.

- **Used by:** `app` (`kill_running`); `console_window` (`BANNER`, `CLEAR`, `ConsoleState`, `PROMPT`, `handle`, `run_command`).
- **Imports:** package: none; stdlib with effects: `signal`, `subprocess`, `threading`.
- **Side effects:** Subprocess (`subprocess.Popen`, shell) and signals. `handle` takes `runner` (default `run_command`); `child_env` takes `environ`.
- **Tests:** `tests/test_app_console_wiring.py`, `tests/test_console.py`, `tests/test_console_window.py`.

### `netdnsmonitor/console_window.py`

`ConsoleWindowController`: the arbitrary-shell console window, shared by the menu item and the dashboard button through `App.console`.

- **Used by:** `app` (`ConsoleWindowController`).
- **Imports:** package: `console`; third-party: `AppKit`, `Foundation`, `objc`; stdlib with effects: `threading`.
- **Side effects:** AppKit window; commands on a worker thread through `runner` (default `console.run_command`).
- **Tests:** `tests/test_app_console_wiring.py`, `tests/test_console_window.py`.

### `netdnsmonitor/router.py`

The app's own router mode. `Router.start` and `Router.stop` validate settings (`validate`), build a root script (`start_script`, `stop_script`, `bootpd_plist`, `pf_rule`) and run it behind the admin dialog. Both refuse while the `router/` stack's LaunchDaemon exists.

- **Used by:** `app` (`PF_ANCHOR`, `Router`); `router_window` (`DEFAULTS`).
- **Imports:** package: `privileges`; stdlib with effects: `logging`, `plistlib`, `subprocess`, `threading`.
- **Side effects:** Subprocess through `run_fn` (default `subprocess.run`, 180 s); file check through `exists_fn`. Uses `logging.getLogger` for two `info` records that no handler receives.
- **Tests:** `tests/test_router.py`.

### `netdnsmonitor/router_window.py`

The Router Management Console window (`RouterWindowController`): interface pickers, start and stop, ping, diagnostics (`collect_diagnostics`, `get_interfaces`, `bootpd_status`) and an AI config check (`ai_config_check`).

- **Used by:** `app` (`RouterWindowController`, `collect_diagnostics`, `get_interfaces`).
- **Imports:** package: `anthropic_escalator`, `escalation`, `router`, `settings_window`; third-party: `AppKit`, `Foundation`, `PyObjCTools`, `objc`, `yaml`; stdlib with effects: `subprocess`, `threading`.
- **Side effects:** Subprocesses through `run_fn`; Anthropic through `client_factory`; main-thread hop through `post`; workers through `spawn`; key through `api_key_getter` (default: `environ`). AppKit imported lazily.
- **Tests:** `tests/test_app_router_wiring.py`, `tests/test_router_window.py`.

## Command line

### `netdnsmonitor/cli.py`

The `python3 -m netdnsmonitor.cli` entry point (`main`, `build_parser`): `status`, `interfaces`, `bench`, `failover`, `priority`, `ladder`, `commands`, `run`, `guide`, `console`. `render_*` functions return text.

- **Used by:** `cli_console` (`build_context`, `interface_rows`, `list_services`, `promote_service`, `render_catalog`, `render_failover_status`, `render_interfaces`, `render_usage_guide`).
- **Imports:** package: `classifier`, `cli_console`, `commands`, `config`, `failover`, `interface_probe`, `ladder`, `privileges`, `prober`, `repair_executor`, `service_order`, `status`, `throughput`; third-party: `yaml`; stdlib with effects: `subprocess`.
- **Side effects:** Subprocesses through `run_fn` (default `failover.default_run` or `subprocess.run`); probes through `probe_fn`; ladder through `executor_factory`; config through `load_config_fn`; output through `out`.
- **Tests:** `tests/test_app_failover_wiring.py`, `tests/test_cli.py`, `tests/test_cli_console.py`.

### `netdnsmonitor/cli_console.py`

The `netdns console` REPL. `handle` is a pure function of line and state; `run_console` is the I/O loop. Asks for `yes` before a mutating catalogue command, `promote`, `switch` or `preferred`.

- **Used by:** `cli` (`run_console`).
- **Imports:** package: `cli`, `commands`; stdlib with effects: `subprocess`.
- **Side effects:** Subprocesses through `runner`; input through `input_fn`; output through `out`.
- **Tests:** `tests/test_cli_console.py`.

### `netdnsmonitor/commands.py`

`CATALOG` of `DiagnosticCommand` entries (argv, what it answers, `mutates`, `needs_admin`, `timeout`, notes); `resolve` fills placeholders.

- **Used by:** `cli` (`BY_KEY`, `CATALOG`, `missing_placeholder`, `resolve`); `cli_console` (`BY_KEY`, `CATALOG`, `missing_placeholder`, `resolve`).
- **Imports:** package: none.
- **Side effects:** Pure data.
- **Tests:** `tests/test_cli_console.py`.

## Fleet, editable remediation and shared UI surfaces

These modules are maintained parts of the current repository. The fleet server is a separate headless role; it is not started by importing the menu-bar app. The shipped remediation scripts use injected context operations; the editor runs a script only after its explicit Run action.

### `netdnsmonitor/fleet_client.py`

The reporting side of fleet monitoring: send this machine's events to the central server and keep trying until it acknowledges them.

Public source symbols: `default_transport`, `FleetReporter`.

See the source module and the dedicated [fleet](FLEET.md), [remediation](REMEDIATION_SCRIPTS.md), or [UI](USER_INTERFACE.md) contract as applicable.

### `netdnsmonitor/fleet_keys.py`

The server's list of enrolled machines and the key each one signs with.

Public source symbols: `EnrollmentError`, `KeyRegistry`.

See the source module and the dedicated [fleet](FLEET.md), [remediation](REMEDIATION_SCRIPTS.md), or [UI](USER_INTERFACE.md) contract as applicable.

### `netdnsmonitor/fleet_protocol.py`

The wire format between a reporting machine and the central fleet server.

Public source symbols: `clean`, `canonical`, `sign`, `build_message`, `parse_message`, `step_summaries`.

See the source module and the dedicated [fleet](FLEET.md), [remediation](REMEDIATION_SCRIPTS.md), or [UI](USER_INTERFACE.md) contract as applicable.

### `netdnsmonitor/fleet_server.py`

The central server: listen for fleet reports on the local network, log them.

Public source symbols: `FleetServer`.

See the source module and the dedicated [fleet](FLEET.md), [remediation](REMEDIATION_SCRIPTS.md), or [UI](USER_INTERFACE.md) contract as applicable.

### `netdnsmonitor/fleet_store.py`

What the central server remembers: an append-only event log and a per-machine state file, plus the text that answers "which machines have problems, what are they, and what was done about them".

Public source symbols: `FleetStore`, `read_state`, `read_events`, `machine_status`, `render_fleet`, `render_events`.

See the source module and the dedicated [fleet](FLEET.md), [remediation](REMEDIATION_SCRIPTS.md), or [UI](USER_INTERFACE.md) contract as applicable.

### `netdnsmonitor/headless.py`

The monitor with no windows: detect, repair, report to the fleet server.

Public source symbols: `HeadlessMonitor`, `default_credentials`, `store_key_from_environment`, `fleet_key`, `build_reporter`, `machine_identity`, `run_headless`, `start_server`, `agent_path`, `agent_plist`, `install_agent`, `uninstall_agent`.

See the source module and the dedicated [fleet](FLEET.md), [remediation](REMEDIATION_SCRIPTS.md), or [UI](USER_INTERFACE.md) contract as applicable.

### `netdnsmonitor/remediation_editor.py`

What the remediation-script editor does, apart from drawing it.

Public source symbols: `ScriptRow`, `utf16_length`, `highlight_spans`, `format_run`, `EditorSession`.

See the source module and the dedicated [fleet](FLEET.md), [remediation](REMEDIATION_SCRIPTS.md), or [UI](USER_INTERFACE.md) contract as applicable.

### `netdnsmonitor/remediation_scripts.py`

Where remediation scripts live, how they are checked, and how one is run.

Public source symbols: `builtin_steps`, `ScriptInfo`, `inspect_source`, `RunResult`, `execute`, `ScriptStore`, `new_script_template`.

See the source module and the dedicated [fleet](FLEET.md), [remediation](REMEDIATION_SCRIPTS.md), or [UI](USER_INTERFACE.md) contract as applicable.

### `netdnsmonitor/remediation_window.py`

The remediation-script editor as a macOS window: a small Python IDE.

Public source symbols: `RemediationWindowController`.

See the source module and the dedicated [fleet](FLEET.md), [remediation](REMEDIATION_SCRIPTS.md), or [UI](USER_INTERFACE.md) contract as applicable.

### `netdnsmonitor/remediations/__init__.py`

The shipped remediation scripts, one Python file per troubleshooting-ladder step.

See the source module and the dedicated [fleet](FLEET.md), [remediation](REMEDIATION_SCRIPTS.md), or [UI](USER_INTERFACE.md) contract as applicable.

### `netdnsmonitor/remediations/check_configured_dns_servers.py`

check_configured_dns_servers -- which resolvers is the system using?

Public source symbols: `run`.

See the source module and the dedicated [fleet](FLEET.md), [remediation](REMEDIATION_SCRIPTS.md), or [UI](USER_INTERFACE.md) contract as applicable.

### `netdnsmonitor/remediations/check_default_route.py`

check_default_route -- does the machine have a default route?

Public source symbols: `run`.

See the source module and the dedicated [fleet](FLEET.md), [remediation](REMEDIATION_SCRIPTS.md), or [UI](USER_INTERFACE.md) contract as applicable.

### `netdnsmonitor/remediations/check_interface_state.py`

check_interface_state -- is the link itself up?

Public source symbols: `run`.

See the source module and the dedicated [fleet](FLEET.md), [remediation](REMEDIATION_SCRIPTS.md), or [UI](USER_INTERFACE.md) contract as applicable.

### `netdnsmonitor/remediations/check_resolver_overrides.py`

check_resolver_overrides -- are there /etc/resolver files redirecting domains?

Public source symbols: `run`.

See the source module and the dedicated [fleet](FLEET.md), [remediation](REMEDIATION_SCRIPTS.md), or [UI](USER_INTERFACE.md) contract as applicable.

### `netdnsmonitor/remediations/flush_dns_cache.py`

flush_dns_cache -- clear the DNS cache, and signal mDNSResponder if permitted.

Public source symbols: `run`.

See the source module and the dedicated [fleet](FLEET.md), [remediation](REMEDIATION_SCRIPTS.md), or [UI](USER_INTERFACE.md) contract as applicable.

### `netdnsmonitor/remediations/renew_dhcp_lease.py`

renew_dhcp_lease -- ask the DHCP server to renew the primary interface's lease.

Public source symbols: `run`.

See the source module and the dedicated [fleet](FLEET.md), [remediation](REMEDIATION_SCRIPTS.md), or [UI](USER_INTERFACE.md) contract as applicable.

### `netdnsmonitor/remediations/resolve_against_public_resolver.py`

resolve_against_public_resolver -- does a public resolver answer for a known name?

Public source symbols: `run`.

See the source module and the dedicated [fleet](FLEET.md), [remediation](REMEDIATION_SCRIPTS.md), or [UI](USER_INTERFACE.md) contract as applicable.

### `netdnsmonitor/remediations/switch_to_backup_network.py`

switch_to_backup_network -- move the machine to the backup network.

Public source symbols: `run`.

See the source module and the dedicated [fleet](FLEET.md), [remediation](REMEDIATION_SCRIPTS.md), or [UI](USER_INTERFACE.md) contract as applicable.

### `netdnsmonitor/remediations/toggle_network_service.py`

toggle_network_service -- never automated, and says so.

Public source symbols: `run`.

See the source module and the dedicated [fleet](FLEET.md), [remediation](REMEDIATION_SCRIPTS.md), or [UI](USER_INTERFACE.md) contract as applicable.

### `netdnsmonitor/ui_catalog.py`

What the windows say about their own controls, apart from drawing them.

Public source symbols: `group_actions`, `action_tip`, `app_options`.

See the source module and the dedicated [fleet](FLEET.md), [remediation](REMEDIATION_SCRIPTS.md), or [UI](USER_INTERFACE.md) contract as applicable.

### `netdnsmonitor/ui_style.py`

The look of every window: Liquid Glass where the system has it, and tooltips.

Public source symbols: `glass_available`, `tip`, `apply_window_glass`, `style_button`, `make_pulldown`, `style_pane`, `window_content`, `iter_views`, `controls_without_tip`.

See the source module and the dedicated [fleet](FLEET.md), [remediation](REMEDIATION_SCRIPTS.md), or [UI](USER_INTERFACE.md) contract as applicable.

## Connection insights in 1.2

### `netdnsmonitor/activity.py`

Coordinates the five-minute recap, sleep boundaries, scheduled service jobs,
manual retests, committed incident selection and local chart snapshots.

Used by reliability. Entry points include `Activity`. Covered by `tests/test_connection_review.py`.

### `netdnsmonitor/incident_evidence.py`

Compares individual DNS results, describes changes to the active link and validates saved context for incident previews.

Covered by `tests/test_incident_evidence.py`.

### `netdnsmonitor/freeze_evidence.py`

Compares measured symptoms before, during and after a reported freeze and summarizes the evidence and next step. Covered by `tests/test_freeze_evidence.py`.

### `netdnsmonitor/freeze_tags.py`

Stores voluntary local application labels, revalidates the originating symptom and summarizes recurring reports without copying names to saved weekly snapshots. Covered by `tests/test_freeze_review.py`.

### `netdnsmonitor/freeze_shortcut.py`

Registers and releases the freeze shortcut. The menu remains available on a registration conflict.

Covered by `tests/test_freeze_shortcut.py`.

### `netdnsmonitor/manual_checks.py`

Binds setup checks to the active connection and probe configuration. Checks each configured DNS result and expires stale measurements.

Covered by `tests/test_manual_checks.py`.

### `netdnsmonitor/service_alerts.py`

Describes effective application alert availability and groups failures and recoveries from a single scheduled round.

Covered by `tests/test_notification_links.py` and `tests/test_guided_settings.py`.

### `netdnsmonitor/weekly_applications.py`

Ranks recurring application incidents and compares scheduled recovery, reported freezes and nearby network changes across two weeks.

Covered by `tests/test_weekly_applications.py`.

### `netdnsmonitor/notification_links.py`

Resolves opaque notification identifiers against the private measurement database and revalidates each member of a grouped alert.

Covered by `tests/test_notification_links.py`.

### `netdnsmonitor/monitoring_profiles.py`

Validates named groups, renders current readings and selects enabled dependencies for explicit read-only profile tests.

Covered by `tests/test_monitoring_profiles.py`.

### `netdnsmonitor/application_health.py`

Reads bounded endpoint timing references per network and outcome. Formats
the application status, sustained warnings and before-and-after retests.
Used by activity. Covered by `tests/test_application_health.py`.

### `netdnsmonitor/activity_chart.py`

Renders the native activity calendar and zoomable synchronized chart. A shared
cursor aligns network readings, application failures and repair attempts.

Used by overview. Entry points include `Reading`. Covered by `tests/test_activity_chart.py`.

### `netdnsmonitor/isp_pdf.py`

Paginates the reviewed fixed-vocabulary incident summary into a local PDF. Writes privately after review.

Used by reliability. Entry points include `render`, `write`. Covered by `tests/test_connection_review.py`.

### `netdnsmonitor/network_profiles.py`

Reads macOS dynamic network state. Applies trust, recovery choices and per-network measurements without sending a probe.

Used by app, headless. Entry points include `network_context`, `NetworkProfiles`. Covered by `tests/test_network_profiles.py`.

### `netdnsmonitor/observations.py`

Keeps bounded local SQLite measurements, splits observed and unknown time and evaluates earlier warnings.

Used by activity, reliability. Entry points include `Log`, `coverage_report`, `track_record`. Covered by `tests/test_connection_review.py`.

### `netdnsmonitor/profile_state.py`

Serializes private profile edits and persists rolling repair budgets across restarts.

Used by network_profiles, recovery. Entry points include `AttemptLedger`, `edit_record`. Covered by `tests/test_network_profiles.py`.

### `netdnsmonitor/replay.py`

Formats recent observations, available before and after measurements and menu trends. No I/O.

Used by activity, app. Entry points include `recap`, `compare`, `sparkline`. Covered by `tests/test_connection_review.py`.

### `netdnsmonitor/service_monitor.py`

Runs opt-in bounded DNS, TCP, TLS and HTTP checks on workers. Network functions are injectable.

Used by activity, config. Entry points include `ServiceMonitor`, `validate_checks`, `vpn_guidance`. Covered by `tests/test_service_monitor.py`.

## Incident review in 1.3

### `netdnsmonitor/capture.py`

Keeps one read-only check in flight while diagnosis is busy or a one-minute capture is active.

Used by app. Entry points include `Capture`, `LimitedResolver`. Covered by `tests/test_capture.py`.

### `netdnsmonitor/health_panel.py`

Links timeline navigation, response charts and weekly reports to the selected local network.

Used by overview. Entry points include `HealthPanel`, `scoped_rows`. Covered by `tests/test_health_panel.py`.

### `netdnsmonitor/incident_timeline.py`

Persists service transitions, diagnostic observations and weekly snapshots in the private history database.

Used by activity. Entry points include `Timeline`, `Event`, `weekly_snapshot`. Covered by `tests/test_incident_timeline.py`.

### `netdnsmonitor/network_health.py`

Compares reliability across networks, scores warnings and suggests Wi-Fi checks from observed conditions.

Used by activity. Entry points include `weekly_report`, `warning_summary`, `wifi_advice`. Covered by `tests/test_network_health.py`.

### `netdnsmonitor/incident_replay.py`

Reads individual interruptions, paired application failures and bounded
capture windows in the local measurement database. Builds a redacted
single-incident report with fixed labels.

Used by activity and reliability. Entry points include `retain` and `read`. Covered by `tests/test_incident_timeline.py`.

### `netdnsmonitor/inspection.py`

Combines current observations with readiness estimates. Checks bundle metadata, installed copies and startup configuration locally on request. The Store build reads its own bundle only.

Used by app and reliability. Entry points include `add_guidance` and `check_installation`. Covered by `tests/test_inspection.py`.

### `netdnsmonitor/readiness.py`

Estimates suitability for calls, games, browsing and remote work from existing checks. Explains competing evidence, confidence and suggested action without network or model access.

Used by inspection. Entry point is `assess`. Covered by `tests/test_readiness.py`.

### `netdnsmonitor/repair_history.py`

Groups measured follow-up by network and fixed repair category. Separates unobserved outcomes from complete windows and makes no causal claim.

Used by activity and the History panel. Entry points include `describe_repairs` and `repair_summary`. Covered by `tests/test_inspection.py`.
