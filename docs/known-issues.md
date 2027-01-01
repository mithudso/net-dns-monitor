# Known issues

This page separates intended behavior, unverified integrations, measured
limitations and resolved issues. The 2026-12-31 reliability changes address
earlier findings about UI blocking, empty probes, peer authentication, DNS
seeding and small displays. The new live checks are listed under Unproven.

The original App Store readiness review was 2026-09-17 (`a78fa0f`). The source
maintenance review on 2026-11-12 preserves the historical measurements and live
verification gaps below; it does not re-measure them or activate the app.

Measurements below are dated where they were taken. The masked-log counts, the
`log_watcher` timing, the `IP_BOUND_IF` tunnel finding and the `scselect`
privilege evidence come from earlier sessions and were not re-taken in this
review. Treat them as priors, and re-measure before relying on any of them.

## By design (not bugs)

- **The DNS cache flush is partial without the grant, and says so.**
  `dscacheutil -flushcache` runs fine unprivileged. `killall -HUP mDNSResponder`
  does not, because mDNSResponder runs as another user, and the system rejects a
  signal to a process you do not own regardless of the command's own permissions.
  Confirmed empirically. `repair_executor.py` reports `"partial: ..."` rather
  than a false `"ok"`. With the `privileges.py` grant installed, the executor
  retries the HUP through `sudo -n` and reports `ok` only if that succeeds.
- **`toggle_network_service` is never automated.** It returns
  `NOT_AUTOMATED: ...`, not `NEEDS_PRIVILEGE`, because the grant would not help.
  Down-then-up cannot be one command, and two commands risk leaving the machine
  offline with no network to fix it over.
- **`renew_dhcp_lease` runs only under the grant.** Without the grant it returns
  `NEEDS_PRIVILEGE: ...` and runs nothing. With the grant it runs
  `sudo -n /usr/sbin/ipconfig set <interface> DHCP` on the interface that holds
  the default route. If no Ethernet or Wi-Fi interface holds that route (for
  example a VPN holds it on `utun`), it returns `cannot renew: ...`.
- **`None` is not `False` anywhere in a probe result.** `None` means *not
  probed*. `classify` maps it to `unclassified` rather than guessing, and an
  absent network interface reads `None` rather than "unreachable". An unplugged
  cable is not a dead link, and reporting it as one sends someone after the wrong
  fault.
- **An unreadable log is reported, not hidden.** If `log show` times out, exits
  nonzero or cannot run, `log_watcher` returns one line starting
  `[net-dns-monitor] no log evidence: log show ...`. `[]` means the log was read
  and no line matched. `domain_learner` skips the sentinel line.
- **The incident report is generated once per opening transition.** Recovery
  closes the forensic episode without generating another diagnosis. The
  optional recovery notification reports observed time down. A passing
  recheck cannot establish which action, if any, restored connectivity.
- **Auto-learned domains are the one exception to "no auto-detected targets",
  and a narrow one.** `domain_learner.py` learns only from *failed* resolutions
  already in the unified log. It never reads browser history or another app's
  data. Every learned name is validated, capped, and pruned once shown to be dead.
- **`app.py` is wiring.** The `test_app_*_wiring.py` files exercise it, but no
  test runs the `rumps` run loop itself, and none can. New decision logic belongs
  in a testable module.

## Unproven

- **Direct releases and upgrades.** The Free and Premium disk images can be
  built and checked locally. Ad hoc images cannot prove Developer ID signing,
  notarization, acceptance of a quarantined download by Gatekeeper or an
  upgrade between two signed releases. See the [direct release guide](DIRECT_RELEASE.md).
- **Dashboard and recovery.** Offline tests cover page layout, filtering,
  preview invalidation and worker results. Check the running menu bar on a
  small screen and verify banner delivery on a signed installation. Approval
  and rollback tests use fakes for system changes.
- **Performance and model output.** A captive portal, radio congestion or
  rising latency under traffic can each have several explanations. Local
  route and Wi-Fi information can be missing because of the edition, hardware
  or permissions. No live model result or deferred API delivery follows from
  the offline tests. Model explanations are hypotheses.
- **Peer trust.** A shared key authenticates membership in the group. It
  cannot establish that an individual Mac's readings are correct. Check
  signed discovery between two Macs under real Local Network permissions.

- **A denied Local Network permission reads like a LAN fault.** macOS 15 and later
  ask before an app sends to local-network addresses (Apple TN3179), and this
  app's peer announcement and gateway probe do exactly that. If the user
  declines, those sends fail, the app has no API to learn that the permission is
  the cause, and a gateway probe that fails for that reason is indistinguishable
  from an unreachable router. Neither build has been observed under a denial
  (added 2026-09-17; `setup.py` now carries the `NSLocalNetworkUsageDescription`
  the prompt shows). Until it is measured, read a report that blames the local
  network on macOS 15 or later with the permission state in mind (System
  Settings → Privacy & Security → Local Network).

- **The privileged network-order write has never been executed.**
  `networksetup -ordernetworkservices` is covered only by fakes. Adjacent
  evidence says it should work unprompted on this machine: `scselect -n` wrote to
  a root-owned `preferences.plist` from a non-root admin account with no password
  prompt, using the same `system.services.systemconfiguration.network` right.
  That is a prior, not proof. The menu bar's "Switch to backup now" is the
  intended way to find out.
- **The sudoers grant has never been exercised live.** Grant, Revoke, the
  mDNSResponder restart under the grant, and `renew_dhcp_lease` through
  `sudo -n` are covered only by tests with an injected `run_fn`. No test writes
  `/etc/sudoers.d/net-dns-monitor`.
- **No live Slack or SMTP delivery has been confirmed.** Both channels are
  covered with injected transports. Neither has been observed delivering a real
  message.
- **App Review questioned the incoming network entitlement in 1.0 (5).**
  On November 18, 2026, Apple requested an explanation of the listener or
  removal of the entitlement. Optional LAN peer discovery receives unsolicited
  UDP announcements and answers incoming health checks. The archived code
  passed a loopback exchange. Verification on two physical Macs and Apple's
  decision remain open. See the [reply and Notes](APP_STORE_REVIEW_RESPONSE.md)
  and [submission checklist](APP_STORE_CHECKLIST.md) step 9.
- **The app's router mode is covered only as text.** `b07eee5` rewrote
  `router.py`. `tests/test_router.py` asserts on the generated root script as a
  string and never runs it. UNVERIFIED: whether the rewritten start and stop
  scripts have run against a real machine.

## Confirmed limitations

Measured, reproducible, and currently unfixed.

- **An interface-bound probe cannot reach an internet target while a tunnel is
  up.** Measured 2026-08-08 on this machine: an ordinary unbound connect to
  `1.1.1.1:443` and `8.8.8.8:443` succeeds, while the same targets bound to `en9`
  or `en0` with `IP_BOUND_IF` fail. Ten `utun` interfaces were up. A socket pinned
  to a physical NIC bypasses the tunnel and reaches nothing.

  This is a property of the setup, not a defect, and it is why
  `failover_probe_targets` exists: aim the interface probe at something reachable
  off-tunnel, normally each link's own gateway. Configured that way on this
  machine, the probe reports Wi-Fi reachable, and automatic failover works.

  Do **not** solve it by repointing `external_targets`. That list also drives
  incident detection, and a gateway answers straight through an ISP outage, so
  the app would stop reporting the outages it exists to report.

  Two things to know when choosing targets. An off-link gateway *blackholes*
  rather than refusing (measured at a flat 2.00s), so the probe budget must cover
  every listed target; `failover_probe_timeout_seconds` sets it. And TCP/53 is
  open on one gateway here but not guaranteed anywhere; check that the port
  answers before trusting it.

- **Auto-learned domains find nothing on a stock macOS install.** The unified log
  masks hostnames by default. mDNSResponder's resolver lines carry
  `<mask.hash: '...'>` or an opaque token where the queried name would be.
  Measured on this machine: 758 error-like lines, 198 explicitly masked, 0
  learnable domains. Unmasking (`sudo log config --mode "private_data:on"`) is a
  system-wide privacy change and is not recommended lightly. Treat `domains` as
  the real probe list and this feature as opportunistic.

- **A long `log_lookback` produces no log evidence.** `log show` runs with a
  fixed 10s timeout (`log_watcher.LOG_SHOW_TIMEOUT_SECONDS`, not configurable). A
  30m lookback measured 10.15s. When the read times out, the report carries the
  line `[net-dns-monitor] no log evidence: log show timed out after 10s (lookback
  30m)` instead of excerpts. The default `5m` measured 2.25s.

- **`external_targets: []` gives a permanent `unclassified` state.** With no
  external target, the prober reports `external_reachable: None`, so every tick
  classifies as `unclassified`. A negative DNS result still counts as a failure.
  A positive or missing DNS result leaves the gate unchanged and reports an
  incomplete monitor check. `load_config` accepts the empty list. None of
  these readings can establish external reachability or clear a latched
  incident without a complete successful check.

- **Banner delivery through `UNUserNotificationCenter` is unverified.**
  Alerts no longer use the deprecated `NSUserNotificationCenter`: `user_notify.py`
  loads `UserNotifications` with `objc.loadBundle`, asks for authorization once
  per launch and posts a `UNNotificationRequest`. The offline tests cover granted,
  denied, no-bundle, unavailable and exception-class-name paths with a fake
  backend. Nobody has run it from the signed app bundle. The result is a status
  (`queued`, `denied`, `no-bundle`, `unavailable`, `failed:<Class>`), and `queued`
  means handed to the framework, not drawn on screen. Running from plain `python3`
  reports `no-bundle` (measured: the interpreter's own `org.python.python`
  launcher bundle does not count), and the direct build then falls back to
  `osascript`. The menu's "Test network alert" item is the check.

## Interpretation and timing limits

- **A slow diagnosis can delay the next poll.** The timer skips an interval
  if the prior worker or its UI delivery is still outstanding. In particular,
  the Anthropic SDK's request timeout does not bound the resolver lookup.
  The independent heartbeat and extra read-only checks can still run.
  Extra results supply timeline evidence only. They cannot establish
  downtime or authorize a repair. A modal credentials dialog can also pause
  timer delivery.
- **The cause can remain undetermined.** A peer can answer on the LAN yet
  report no external reading. When fresh peers disagree or have no usable
  answer, their replies alone cannot separate a route or VPN problem on this
  Mac from a router or provider fault. Unsigned discovery is available for
  compatibility and gives low-confidence evidence. Require authentication
  and configure the same private key on each trusted Mac for signed discovery.
- **History has gaps.** Episode spans can include time the monitor missed.
  The [provider report](RELIABILITY.md#prepare-a-provider-report) counts
  downtime only between eligible readings on the same connection. Changing
  the incident search leaves those measurements unchanged. Sleep, long gaps
  and unconfirmed failures give no evidence of downtime.
- **Test on a second Mac before distribution.** Verify a move to an unfamiliar
  network, VPN reconnection, wake during a pending failure, VoiceOver reading
  order, notifications and an upgrade from the prior signed build. The offline
  fixtures cannot establish those outcomes.

## Decided

Owner decisions that are now implemented, with what they leave open.

- **Both router stacks are kept (2026-09-14).** The app's router mode (`router.py`,
  `bootpd` on `192.168.10.0/24`) and the `router/` stack (`dnsmasq` and `unbound`
  on `192.168.4.0/24`) are both supported. They conflict when both run, so
  `Router` refuses to start or stop while
  `/Library/LaunchDaemons/com.custom.router.nat.plist` exists. See
  `docs/ARCHITECTURE.md` → Router.

- **A manual switch to a backup pauses automatic failback.** With gateway
  `failover_probe_targets`, a good preferred probe proves only the LAN, so after a
  manual switch the failback moved the machine back onto a dead ISP link (blind
  re-audit, 2026-09-14). Implemented after `dae8e98`: a manual switch to a backup
  sets `failback_paused` in `failover.json`, and while it is set
  `attempt_failback` spends no subprocess and no probe. A confirmed manual switch
  back to preferred ends it, as does finding the preferred service already at the
  head of the order on a manual request or the incident path. An automatic
  failover sets no pause, and an old file without the key loads unpaused. The
  menu row and `netdns failover status` name the pause. The refusal that said
  "the outage is not specific to this path" now says the preferred probe targets
  still answer, which with gateway targets proves only the local network.
  Still open: failback after an *automatic* failover still trusts gateway probes.
  A separate target set beyond the preferred link's gateway remains a possible
  future improvement. See `docs/runbooks/manual-failover.md`.

## Gaps

- **Documentation checking has a bounded scope.** `scripts/check_docs.py`
  validates retrieval-index paths, the partial dossier's filemap/manifest parity,
  and published test totals/per-file counts against collection. CI runs it after
  pytest. It does not validate arbitrary prose, current network state, or App
  Store Connect status; those still need source review or a dated live check.
- **`prober.default_resolve` and `prober.default_connect` are never exercised
  against a real socket.** Every prober test injects `resolve_fn` or
  `connect_fn`. That keeps the suite offline and fast. It also means only the
  one-shot invocations in `docs/SCRIPTS.md` catch a change to the real resolver
  path.

## No longer issues

- The poll timer now schedules one background diagnosis. The UI drains onset
  and completion events in order, including failures to persist the report.
- Blank probe pairs no longer advance the outage counter or trigger paid
  escalation. A missing reading alongside an actual failure is still useful.
- Optional `ndm-peer/2` discovery signs messages and checks timestamps and
  replayed nonces. An invalid key prevents discovery. With authentication
  required, a missing key also prevents discovery.
- The dashboard now uses scrollable pages with controls that adapt to the
  available width. Diagnostics retains the troubleshooting grid and log pane.
- The resolution batch now adds configured anchor domains to the stalled
  history on every run. A new installation can collect results immediately
  from the first scheduled batch.
- `resolution_log` was described as growing without bound. The writer now
  compacts after the `COMPACT_AT_LINES` trigger (50,000) to one completed aggregate per
  domain, preserving the slowest elapsed value and newest completed check.
  The selector still streams the retained file. Compaction removes detailed
  historical rows. The batch deadline limits waiting but cannot interrupt a
  resolver call already in progress.

Earlier revisions of this file listed these. They no longer apply.

- Failover status labeled the first enabled service as "Active". The menu and
  CLI now name the service's priority and show reachability separately. The
  snapshot retains the compatibility key `active_service`.
- Restoring a recorded service order headed by a third service now names the
  restored head. It reports that the configured preferred service was not promoted.
- The supervised installer could start a second monitor after **Start at Login**
  had registered its own agent. It now refuses while that agent is installed or
  loaded. See [Installation](INSTALLATION.md) for the migration.
- `log_watcher` returned `[]` on a timeout, indistinguishable from "no errors
  found". Fixed in `b07eee5`: it now returns the `no log evidence` sentinel line.
- `renew_dhcp_lease` and `toggle_network_service` were listed as doing nothing.
  The first runs under the grant; the second returns `NOT_AUTOMATED`.
- `mini_window.py` was listed as having no test coverage. Commit `02c40dd` added
  `tests/test_mini_window.py`, which covers `mini_text`.

## Found by the repo dossier

The repo dossier (`crawl-repo-to-llms`, generated at `22b52bf`) flagged these.
Each was re-checked against the code on 2026-09-14.

- **`unbound/pf_unbound.conf` is applied by nothing, and it contradicts
  `unbound/unbound.conf`.** The file holds two `rdr pass` rules that send UDP
  and TCP port 53 on `192.168.4.1` to port 53535. No script, doc or test
  references it: `git grep pf_unbound` finds only the file itself.
  `unbound/unbound.conf` listens on `interface: 192.168.4.1`, `port: 53`, and
  nothing listens on 53535. If someone loaded these rules, every DNS query from
  a `router/` stack client would go to a closed port. `unbound/install.sh`
  flushes the anchor `com.apple/unbound_dns` and loads nothing into it. Whether
  to delete or fix the file belongs to the router-stack owner decision above.
- **`netdns failover backup|preferred` and `netdns priority --promote` rewrite
  the service order without `--yes`.** `cli.cmd_run` refuses a catalogue
  command marked `mutates` unless `--yes` is given. `cli.cmd_failover` calls
  `NetworkFailover.switch_now`, and `cli.cmd_priority` calls `promote_service`,
  with no confirmation; `build_parser` gives neither subcommand a `--yes`
  option. The `netdns console` REPL asks for `yes` before `promote`, `switch`
  and `preferred`. The write is still guarded by `service_order.is_order_intact`
  and the read-back. Whether one-shot switches should require `--yes` waits for
  the owner; `docs/runbooks/manual-failover.md` documents the commands as they
  are.

Resolution compaction retains one record per historical domain. It is not a hard
line or byte bound; a strict retention policy still needs an owner decision about
preserving ever-stalled evidence. See `docs/caching-and-optimization.md`.
