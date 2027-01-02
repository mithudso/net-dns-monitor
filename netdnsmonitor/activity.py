"""Coordinate bounded local observations without scheduling network activity."""

from __future__ import annotations

import sqlite3
import threading
import time
from collections import deque

from netdnsmonitor import (
    application_health,
    freeze_evidence,
    freeze_tags,
    incident_evidence,
    incident_replay,
    notification_links,
    replay,
    service_alerts,
    weekly_applications,
)
from netdnsmonitor import incident_timeline as timeline
from netdnsmonitor import observations as obs
from netdnsmonitor.monitoring_profiles import ProfileTest, present_profiles
from netdnsmonitor.repair_history import describe_repairs, repair_label
from netdnsmonitor.service_monitor import ServiceMonitor, vpn_guidance


def _profile(app):
    return getattr(app, "profiles", None)


def _identity(app):
    return getattr(_profile(app), "key", None)


def _can_sample(app):
    profile = _profile(app)
    return bool(profile and profile.can_check_services())


def _vpn_flags(store):
    context = {}
    if not store:
        from netdnsmonitor.performance_probe import local_context

        context = local_context()
    return {key: context.get(key) for key in ("vpn_connected", "tunnel_default")}


def assess_services(
    monitor, items, network, store, probe, *, diagnostic=False, selected=None, flags=None
):
    if flags is None:
        flags = _vpn_flags(store)
    subset = {"selected": selected} if selected is not None else {}
    rows = monitor.sample(items, network_id=network, diagnostic=diagnostic, **flags, **subset)
    return rows, vpn_guidance(probe, rows, **flags)


def repair_event(report):
    attempted = [
        s
        for s in (report or {}).get("ladder_results", [])
        if s.get("kind") == "repair"
        and not str(s.get("outcome", ""))
        .lower()
        .startswith(("skipped", "pending", "not_automated", "unavailable"))
    ]
    if not attempted:
        return ""
    result = (report or {}).get("recheck_ok")
    return (
        f"Repair · {len(attempted)} attempted · "
        + (
            "recheck passed"
            if result is True
            else "recheck failed"
            if result is False
            else "recheck unknown"
        )
        + " · "
        + repair_label(attempted)
    )


class Activity:
    def __init__(self, directory):
        self.log = obs.Log(directory / "connection-checks.sqlite3")
        self.timeline = timeline.Timeline(self.log)
        self.aliases = {}
        self.labels = {}
        self.insights = {}
        self.last_scope = None
        self.weekly = ""
        self.weekly_links = []
        self.comparison = ""
        self.service_stats = {}
        self.service_refresh = 0
        self.service_revision = 0
        self.service_refresh_pending = False
        self.capture_start = None
        self.capture_network = None
        self.repairs = {}
        self.recent = deque(maxlen=3600)
        self.waiting = deque(maxlen=512)
        self.archive = []
        self.revision = 0
        self.reload_at = 0
        self.scores = {}
        self.forecast = self.recap = self.comparisons = self.service_note = ""
        self.service_monitor = ServiceMonitor()
        self._service_slot = threading.Lock()
        self.services = []
        self.service_at = 0
        self.service_key = None
        self.references = {}
        self.comparisons_by_app = {}
        self.slow = {}
        self.retest = None
        self.retest_profile: ProfileTest | None = None
        self.failure_starts = {}
        self._saved_failures = {}
        self.generation = 0
        self.notified = {}
        self.freeze = None
        self.freeze_review = None
        self.freeze_counts = ""
        self.tag_revision = 0
        self._last_end = self._pending_review = None
        self._followups = deque(maxlen=64)
        self.link_state = {}
        self.last_roam = None
        self._notice_links = deque(maxlen=512)
        self._service_notices = {}
        self._network_notice = None
        self.awaiting_poll = None
        self._saving_notices = set()
        self._selected_notice = None
        self.awake = True
        self.last_wake = 0
        self.sleep_observers = []
        self.latest_action = ""
        self.action_network = None
        self._chart = []
        self._event_revision = -1
        self._event_snapshot = []

    def invalidate_services(self):
        self.generation += 1
        self.timeline.reset()
        self.services = []
        self.service_key = None
        self.service_at = self.reload_at = 0
        self.service_note = ""
        self.references = {}
        self.comparisons_by_app = {}
        self.slow = {}
        self.retest = None
        self.retest_profile = None
        self.failure_starts.clear()
        self._saved_failures.clear()
        self._service_notices.clear()

    def power_events(self, app):
        """Use wall time for dates, explicit power notifications for sleep."""
        import AppKit
        from Foundation import NSOperationQueue

        center = AppKit.NSWorkspace.sharedWorkspace().notificationCenter()
        for event, wake in [
            (AppKit.NSWorkspaceWillSleepNotification, False),
            (AppKit.NSWorkspaceDidWakeNotification, True),
        ]:

            def change(_note, awake=wake):
                app.reliability.results.put(("power", awake, time.time(), None))

            self.sleep_observers.append(
                center.addObserverForName_object_queue_usingBlock_(
                    event, None, NSOperationQueue.mainQueue(), change
                )
            )

    def power(self, app, wake, now):
        self.invalidate_services()
        self.awake = wake
        self.link_state = {}
        if not wake:
            self.end_freeze(app, now, interrupted=True)
        app.state_machine.interrupt_observations()
        self.latest_action = ""
        app.fault_verdict = None
        app._confirm_ping = False
        self.forecast = self.service_note = self.recap = ""
        self.add(app, obs.marker(now, "unknown" if wake else "sleep", "Wake" if wake else "Asleep"))
        if wake:
            self.last_wake = now
            app._last_poll_at = None
            app.reset_heartbeat()
            app.reliability.performance_at = 0
            app.reliability.performance = {}
            app.schedule_poll()

    def add(self, app, row):
        tail = list(self.recent)[-512:]
        if row.get("cadence"):
            row["tracking"] = int(bool(app.config.get("performance_enabled")))
        row["risk"] = obs.risk_signal([*tail, row]) if app.config.get("performance_enabled") else ""
        self.recent.append(row)
        self.waiting.append(row)
        self._refresh_chart(row["at"])
        self.flush(app)

    def _refresh_chart(self, now):
        self.revision += 1
        recent = list(self.recent)
        after = recent[0]["at"] if recent else now
        self._chart = [
            r for r in self.archive if now - 30 * obs.DAY <= r["at"] < after
        ] + obs.compact(recent, now)
        self.comparisons = replay.compare(self._chart)

    def flush(self, app):
        if (not self.waiting and not self.timeline.waiting) or "record" in app.reliability.running:
            return
        batch = list(self.waiting)
        events = list(self.timeline.waiting)
        links = list(self._notice_links)
        now = time.time()
        reload = now >= self.reload_at
        profile = _profile(app)
        network = _identity(app)
        known = dict(getattr(profile, "labels", {}) or {})
        if network and getattr(profile, "profile", None):
            known[network] = profile.profile.get("label") or known.get(network, "")
        enabled = app.config.get("weekly_reports", True)
        aliases = timeline.service_ids(app.config.get("service_checks", [])) if reload else {}
        tag_revision = self.tag_revision
        generation = self.generation
        tokens = ()
        if (
            reload
            and network
            and app.config.get("performance_enabled")
            and app.config.get("performance_baseline_apps", True)
        ):
            tokens = tuple(aliases)
        closing = [
            e
            for e in events
            if e.result in ("Capture complete", "Capture stopped")
            or (e.name == "Symptom" and e.incident_at is not None)
        ]
        # Revisit the saved window once there has been time to measure
        # the return to service. Do not duplicate the user's closing event.
        last_poll = max((row["at"] for row in batch if row.get("cadence")), default=0)
        due = [e for e in self._followups if last_poll >= e.at + freeze_evidence.AFTER_SECONDS]
        closing.extend(e for e in due if e not in closing)
        beats = list(app.history.samples) if closing else []

        def write():
            self.log.append(batch)
            saved = self.timeline.save(events, now, reload=reload)
            for key, marker, _ in links:
                try:
                    if not isinstance(marker, tuple):
                        marker = notification_links.network_marker(self.log, marker)
                    if marker is not None:
                        notification_links.save(self.log, key, marker, now)
                except (sqlite3.Error, OSError, ValueError):
                    # A failed shortcut cannot invalidate the recorded measurements.
                    continue
            if closing or reload:
                incident_replay.retain(self.log, closing, beats, now)
            if not reload:
                return None
            from netdnsmonitor import network_health as health

            # Only network labels need the older comparison period.
            labels = timeline.names(self.log.network_keys(now), known)
            rows = self.log.read(now, 30)
            week = ""
            weekly_links = []
            if enabled:
                week = weekly_applications.report(self.log, now, aliases, links=weekly_links)
                if rows:
                    week = health.weekly_report(rows, now, labels=labels) + "\n\n" + week
                week = timeline.weekly_snapshot(self.log, now, week)
            advice = health.wifi_advice(rows, network) if network else ""
            warnings = health.warning_summary(rows, network) if network else ""
            return (
                obs.compact(rows, now),
                obs.track_record(rows),
                saved,
                labels,
                week,
                weekly_links,
                (tag_revision, freeze_tags.summary(self.log, now) if enabled else ""),
                health.compare_networks(rows, now, labels=labels),
                network,
                advice,
                warnings,
                describe_repairs(rows, now, labels),
                generation,
                application_health.references(self.log, now, network, tokens),
            )

        # Keep the button hidden until the worker commits the exact failure
        # pair. An earlier pending batch may still be writing the first one.
        confirmed = {
            e.service: self.failure_starts[e.service]
            for e in events
            if e.prior_failures == 1
            and timeline.failed_service_result(e.result)
            and e.service in self.failure_starts
            and e.incident_at == self.failure_starts[e.service]
            and e.at > self.failure_starts[e.service]
        }
        if app.reliability._start("record", write, (bool(events), confirmed, links, closing)):
            for event in due:
                self._followups.remove(event)
            self._saving_notices.update(key for key, _, _ in links)
            self._notice_links.clear()
            self.waiting.clear()
            self.timeline.waiting.clear()
            if reload:
                self.reload_at = now + 600

    def settings_changed(self, app):
        self.invalidate_services()
        self.recap = self.forecast = self.service_note = ""
        self.service_revision += 1
        self.aliases = timeline.service_ids(app.config.get("service_checks", []))
        self.service_stats = {}
        self.service_refresh += 1
        self.weekly = ""
        self.weekly_links = []
        self.insights.clear()
        if getattr(getattr(app, "_dashboard", None), "current_page", None) == "history":
            self.load_services(app, self.last_scope)

    def load_services(self, app, scope):
        aliases = timeline.service_ids(app.config.get("service_checks", []))
        self.aliases = aliases
        if self.last_scope != scope:
            self.service_stats = {}
        self.last_scope = scope
        self.service_refresh += 1
        if not aliases:
            self.service_stats = {}
            return
        generation = self.service_refresh

        def read():
            return self.timeline.service_stats(time.time(), scope, aliases)

        if not app.reliability._start("service_stats", read, generation):
            self.service_refresh_pending = True

    def capture(self, app, at, probe, event, cadence):
        """Diagnostic samples share neither the incident gate nor the downtime clock."""
        opening = event in ("Stall marked", "Automatic capture")
        closing = event in ("Capture complete", "Capture stopped")
        if (not self.awake or at < self.last_wake) and not closing:
            return
        if closing and self.capture_start is None:
            return
        network = self.capture_network if closing else _identity(app)
        if event == "Stall marked":
            self._reset_freeze()
        if opening:
            self.capture_start = at
            self.capture_network = network
        self.timeline.add(timeline.observer_event(at, network, probe, event))
        self.flush(app)
        if event == "Stall capture":
            self._services(app, probe or {}, extra=True)
        if opening or closing:
            if (
                self.awake
                and network == _identity(app)
                and (not closing or not self._last_end or self._last_end.at < self.capture_start)
            ):
                self.explain(app, marker=self.capture_start, navigate=False)
            if closing:
                self.capture_start = self.capture_network = None

    def complete(self, app, name, result, meta, error):
        if name == "freeze_review":
            if meta == self._last_end:
                tag = (result or {}).get("freeze_tag")
                if (
                    not error
                    and tag
                    and tag[0][:2] == (meta.incident_at, meta.network)
                    and result.get("freeze_summary")
                ):
                    self.freeze_review = (meta, result["freeze_summary"])
                elif not self.freeze_review:
                    app.reliability.message = (
                        "Could not review this freeze. Check History for saved readings."
                    )
            self._review_freeze(app)
        elif name == "notification":
            if meta != self._selected_notice:
                self._resolve_notice(app)
            else:
                self._selected_notice = None
                app.show_notice_incident(result if not error else None)
        elif name == "power":
            self.power(app, result, meta)
        elif name == "retest":
            self._finish_retest(app, result, meta, error)
        elif name == "record":
            has_events, confirmed, links, closing = meta
            for key, _, message in links:
                self._saving_notices.discard(key)
                if self._selected_notice == key:
                    self._resolve_notice(app)
                if (
                    message
                    and message[:2] == (self.generation, _identity(app))
                    and service_alerts.availability(app).active
                ):
                    app._notify("Application health", message[2], identifier=key)
            if error:
                self.failure_starts.clear()
                self._saved_failures.clear()
                app.reliability.message = (
                    "Local monitoring history unavailable. Coverage may be incomplete."
                )
                self.reload_at = 0
            elif result:
                (
                    self.archive,
                    self.scores,
                    saved,
                    self.labels,
                    self.weekly,
                    self.weekly_links,
                    tag_summary,
                    self.comparison,
                    scope,
                    advice,
                    warnings,
                    self.repairs,
                    generation,
                    references,
                ) = result
                if self.tag_revision == tag_summary[0]:
                    self.freeze_counts = tag_summary[1]
                if (generation, scope) == (self.generation, _identity(app)):
                    self.references = references
                self.insights = {scope: (advice, warnings)}
                self.timeline.restore(saved)
                self._refresh_chart(time.time())
            if not error:
                if self._last_end and self._last_end in closing:
                    self._pending_review = self._last_end
                    self._review_freeze(app)
                self._saved_failures.update(
                    (key, start)
                    for key, start in confirmed.items()
                    if self.failure_starts.get(key) == start
                )
            self.flush(app)
            if (
                has_events
                and not error
                and getattr(getattr(app, "_dashboard", None), "current_page", None) == "history"
            ):
                self.load_services(app, self.last_scope)
        elif name == "service_stats":
            if meta == self.service_refresh:
                self.service_stats = result or {}
                self.service_revision += 1
                if error:
                    app.reliability.message = "Application history unavailable."
            if getattr(self, "service_refresh_pending", False):
                self.service_refresh_pending = False
                self.load_services(app, self.last_scope)
        elif name == "services":
            items = tuple(app.config.get("service_checks", []))
            if (
                meta[:2] != (self.generation, _identity(app))
                or (len(meta) > 2 and meta[2] != items)
                or not _can_sample(app)
            ):
                return True
            extra = len(meta) > 3 and meta[3]
            if error and not extra:
                self.timeline.reset()
            rows, note = ([], "Service checks unavailable.") if error else result
            at = time.time()
            aliases = timeline.service_ids(app.config.get("service_checks", []))
            if aliases != self.aliases:
                self.timeline.reset()
            cadence = app.config["poll_interval_seconds"]
            if not extra:
                prior = (
                    self.services
                    if self.service_key == meta[1]
                    and aliases == self.aliases
                    and 0 < at - self.service_at <= 1.6 * cadence
                    else []
                )
                self.comparisons_by_app, self.slow = application_health.compare(
                    self.references,
                    aliases,
                    rows,
                    prior,
                    app.config.get("performance_sensitivity", 1),
                )
                self.aliases = aliases
                self.services, self.service_note = rows, note
                self.service_at, self.service_key = at, meta[1]
            uncertain = {token for token, state in self.timeline.streaks.items() if state.uncertain}
            self.timeline.samples(
                at,
                meta[1],
                aliases,
                rows,
                cadence,
                extra=extra,
            )
            if not extra:
                self.failure_starts = self.timeline.failure_starts()
                markers = self.timeline.notice_markers
                if markers and service_alerts.availability(app, permitted=True).active:
                    for members, message in service_alerts.batches(
                        markers, self.failure_starts, uncertain, aliases, rows
                    ):
                        key = self._service_notices.get(members) or notification_links.identifier()
                        self._service_notices[members] = key
                        target = members[0] if len(members) == 1 else members
                        self._notice_links.append((key, target, (*meta[:2], message)))
                self._service_notices = {
                    members: key
                    for members, key in self._service_notices.items()
                    if all(self.failure_starts.get(token) == start for start, token in members)
                }
            self.flush(app)
        else:
            return False
        return True

    def open_notice(self, app, identifier):
        self._selected_notice = identifier
        self._resolve_notice(app)

    def _resolve_notice(self, app):
        key = self._selected_notice
        if (
            key == self.awaiting_poll
            or key in self._saving_notices
            or any(pending == key for pending, _, _ in self._notice_links)
        ):
            return
        app.reliability._start(
            "notification", lambda: notification_links.resolve(self.log, key, time.time()), key
        )

    def current_freeze(self):
        if self.freeze_review and not self.freeze:
            end, _ = self.freeze_review
            if 0 <= time.time() - end.incident_at <= 30 * obs.DAY:
                return end.incident_at, "Reported freeze", end.network
        return None

    def _reset_freeze(self) -> None:
        self.freeze_review = self._last_end = self._pending_review = None
        self.recap = ""

    def _review_freeze(self, app) -> None:
        end = self._pending_review
        if not end or "freeze_review" in app.reliability.running:
            return
        aliases = timeline.service_ids(app.config.get("service_checks", []))
        labels = dict(self.labels)

        def review():
            return incident_replay.read(
                self.log,
                time.time(),
                30,
                end.network,
                end.incident_at,
                labels,
                aliases,
                preview=False,
            )

        if app.reliability._start("freeze_review", review, end):
            self._pending_review = None

    def end_freeze(self, app, at: float, *, interrupted: bool = False) -> None:
        if not self.freeze:
            return
        start, network = self.freeze
        self.freeze = None
        if interrupted or network != _identity(app) or not 0 <= at - start <= 30 * obs.DAY:
            result = "End unconfirmed"
        else:
            result = f"Working again · {at - start:.0f} s reported"
        self._reset_freeze()
        end = timeline.Event(at, network, "Symptom", result, incident_at=start)
        self.timeline.add(end)
        if result != "End unconfirmed":
            self._last_end = end
            self._followups.append(end)
        app.reliability.message = f"{result}. Scheduled checks determine recovery."
        self.flush(app)

    def mark_during_capture(self, app, at: float) -> None:
        # Keep an existing sampling window and its close event intact.
        if self.awake and not self.freeze:
            self._reset_freeze()
            self.freeze = (at, _identity(app))
            self.timeline.add(timeline.Event(at, _identity(app), "Symptom", "Freeze reported"))
            self.flush(app)

    def menu_issues(self, app) -> int:
        if (
            not app.config.get("service_checks")
            or not self.awake
            or self.service_key != _identity(app)
        ):
            return 0
        if (
            not 0
            <= time.time() - self.service_at
            <= max(60, 2 * app.config["poll_interval_seconds"])
        ):
            return 0
        if not _can_sample(app):
            return 0
        return sum(
            row.get("ok") is False or token in self.slow
            for token, row in zip(self.aliases, self.services, strict=False)
        )

    def note_repair(self, network, report):
        """Bind to the path at execution. Never move an action to another profile."""
        event = repair_event(report)
        if not event:
            return
        if self.latest_action and self.action_network == network:
            event = "Repair · multiple attempted · recheck unknown · Several repairs together"
        self.latest_action = event
        self.action_network = network
        self.reload_at = 0

    def poll(self, app, probe, ping):
        now = app._last_poll_at or time.time()
        if not self.awake or now < self.last_wake:
            return
        cfg = app.config
        network = _identity(app)
        peers = peers_failed = None
        if ping.get("network", network) != network:
            ping = {}
        if app.peer_network and cfg["peer_discovery_enabled"]:
            replies = [
                p.get("external_reachable")
                for p in app.peer_registry.localization_view(fresh_seconds=15)
                if p["answered"]
            ]
            peers = sum(value is True for value in replies)
            peers_failed = sum(value is False for value in replies)
        if getattr(app.reliability, "performance_key", network) != network:
            app.reliability.performance = {}
            app.reliability.performance_at = 0
        metrics = app.reliability.performance.get("metrics", {})
        if (
            not cfg.get("performance_enabled")
            or not 0
            <= time.time() - app.reliability.performance_at
            <= 2 * cfg["poll_interval_seconds"]
        ):
            metrics = {}
        row = obs.reading(
            now,
            cfg["poll_interval_seconds"],
            probe,
            ping,
            metrics,
            confirmed=app.state_machine.flap_gate.state == "incident",
            network=network,
            peers=peers,
            peers_failed=peers_failed,
            event=self.latest_action if self.action_network == network else "",
        )
        row["ping_at"] = ping.get("at")
        self.latest_action = ""
        if self.recent and self.recent[-1].get("network") != network:
            if self.recent[-1]["status"] in obs.OBSERVED:
                row["event"] = row["event"] or "Network changed"
            self.invalidate_services()
            self.notified.clear()
            self.recap = ""
        if self.freeze and self.freeze[1] != network:
            self.end_freeze(app, now, interrupted=True)
        if row["status"] in obs.INTERRUPTED:
            key = getattr(app, "_notice_id", None)
            if key and key != self._network_notice:
                self._notice_links.append((key, now, None))
                self._network_notice = key
        self.finish_notice_poll(app)
        self._record_changes(app, now, metrics)
        if metrics.get("roamed"):
            row["event"] = row["event"] or "Wi-Fi access point changed"
        self.add(app, row)
        self.forecast = obs.forecast(row, self.scores) if cfg.get("performance_enabled") else ""
        if self.forecast:
            key = (network, row["risk"])
            if now - self.notified.get(key, 0) >= obs.HORIZON:
                app._notify("Connection trend", self.forecast)
                self.notified[key] = now
        self._services(app, probe)

    def finish_notice_poll(self, app):
        pending, self.awaiting_poll = self.awaiting_poll, None
        if pending and self._selected_notice == pending:
            self._resolve_notice(app)

    def _record_changes(self, app, at, metrics):
        current = incident_evidence.link_state(_profile(app), metrics)
        measured = getattr(app.reliability, "performance_at", None)
        roamed = bool(metrics.get("roamed") and self.last_roam != measured)
        if roamed:
            self.last_roam = measured
        prior = self.link_state
        if prior and not 0 < at - prior["at"] <= 1.6 * app.config["poll_interval_seconds"]:
            prior = {}
        changes = incident_evidence.changes(prior, current, roamed)
        if self.last_wake and not self.link_state and 0 <= at - self.last_wake <= 300:
            self.timeline.add(
                timeline.Event(
                    self.last_wake, current["network"], "Network change", "Woke from sleep"
                )
            )
        for label in changes:
            self.timeline.add(timeline.Event(at, current["network"], "Network change", label))
        self.link_state = dict(current, at=at)

    def _services(self, app, probe, *, extra=False):
        cfg = app.config
        network = _identity(app)
        items = list(cfg.get("service_checks", []))
        if items and _can_sample(app):
            context = (self.generation, network, tuple(items))

            def sample():
                return self._measure(app, context, probe, extra)

            app.reliability._start("services", sample, (*context, extra))
        else:
            self.services = []
            self.timeline.reset()
            self.service_note = (
                "Trust this network before checking configured services." if items else ""
            )

    def _measure(self, app, context, probe, diagnostic, selected=None, flags=None):
        # Two worker slots (manual and automatic), never block AppKit.
        # A collision at the monitor's nonblocking lock would otherwise
        # erase a regular failure streak with a spurious missing reading.
        with self._service_slot:
            if not self._current_retest(app, context) or not _can_sample(app):
                return [], "Checks paused on this network."
            return assess_services(
                self.service_monitor,
                list(context[2]),
                context[1],
                app.capabilities.is_app_store,
                probe,
                diagnostic=diagnostic,
                selected=selected,
                flags=flags,
            )

    def start_retest(self, app, before: dict, *, profile: ProfileTest | None = None) -> None:
        """Take a diagnostic snapshot without submitting a regular poll."""
        if not self.awake or "retest" in app.reliability.running:
            return
        network = _identity(app)
        generation = self.generation
        items = tuple(app.config.get("service_checks", ()))
        allowed = bool(items and (not profile or profile.services) and _can_sample(app))
        aliases = timeline.service_ids(list(items)) if allowed else {}
        previous = {}
        if (
            self.service_key == network
            and 0
            <= time.time() - self.service_at
            <= max(60, 2 * app.config["poll_interval_seconds"])
            and aliases == self.aliases
        ):
            previous = dict(zip(aliases, self.services, strict=False))
        affected = {
            token for token, row in previous.items() if row.get("ok") is False or token in self.slow
        }
        requested = profile.services if profile else (affected or aliases)
        targets = {k: v for k, v in aliases.items() if k in requested}
        selected = tuple(
            item for token, item in zip(aliases, items, strict=False) if token in targets
        )
        context = (generation, network, items)
        if profile:
            context = (*context, profile)

        def run():
            flags = None
            if profile:
                if not self._current_retest(app, context):
                    return {}, []
                probe = app.profile_probe(profile.path_checks) if profile.path_checks else {}
                if "vpn" in profile.dependencies:
                    flags = _vpn_flags(app.capabilities.is_app_store)
                    probe.update(flags)
            else:
                probe = app.setup_probe()
            rows = []
            if targets:
                rows, _ = self._measure(app, context, probe, True, selected, flags)
            return probe, rows

        self.retest = None
        self.retest_profile = profile
        app.reliability._start("retest", run, (context, before, targets, previous))

    def _current_retest(self, app, context):
        if len(context) > 3 and not context[3].current(app):
            return False
        return self.awake and context[:3] == (
            self.generation,
            _identity(app),
            tuple(app.config.get("service_checks", ())),
        )

    def _finish_retest(self, app, result, meta, error):
        context, before, targets, previous = meta
        if not self._current_retest(app, context) or (targets and not _can_sample(app)):
            return
        at = time.time()
        network = context[1]
        profile = context[3] if len(context) > 3 else None
        verdict, profile_details = "Test unavailable", []
        if error:
            text = (
                f"{profile.name} · " if profile else ""
            ) + "Test unavailable. No change confirmed."
            details = ["Test unavailable"]
        else:
            probe, rows = result
            dependencies = profile.path_checks if profile else frozenset({"internet", "dns"})
            text = application_health.retest_result(
                before,
                probe,
                targets,
                previous,
                rows,
                self.references,
                config=app.config,
                dependencies=dependencies,
            )
            details = incident_evidence.diagnostic_lines(
                before, probe, app.config, dependencies=dependencies
            )
            if profile:
                text, verdict, profile_details = profile.describe(
                    text, probe, targets, rows, app.capabilities.is_app_store
                )
            elif context[2] and not targets:
                text += "\nApplication checks paused on this network."
            if not network:
                text += "\nNetwork unidentified. The connection may have changed."
            if rows:
                self.timeline.samples(
                    at, network, targets, rows, app.config["poll_interval_seconds"], extra=True
                )
            for i, token in enumerate(targets):
                prior = timeline.service_result(previous.get(token) or {})
                current = timeline.service_result(rows[i] if i < len(rows) else {})
                self.timeline.add(
                    timeline.Event(
                        at,
                        network,
                        "Test again",
                        f"{prior} → {current}",
                        token,
                        sample_kind="diagnostic",
                    )
                )
        if profile:
            self.timeline.add(
                timeline.Event(
                    at, network, "Profile test", verdict, profile.token, sample_kind="diagnostic"
                )
            )
            for token, reason in profile_details:
                self.timeline.add(
                    timeline.Event(
                        at, network, "Profile check", reason, token, sample_kind="diagnostic"
                    )
                )
        for line in details:
            self.timeline.add(
                timeline.Event(at, network, "Test again", line, sample_kind="diagnostic")
            )
        self.flush(app)
        self.retest = (network, at, text)

    def service_status(self, app):
        if not app.config.get("service_checks"):
            return "Off", "Choose optional application checks in Settings."
        if not _can_sample(app):
            return "Paused", "Service checks paused on this network."
        if (
            not self.awake
            or self.service_key != _identity(app)
            or not 0
            <= time.time() - self.service_at
            <= max(60, 2 * app.config["poll_interval_seconds"])
        ):
            return "Pending", "Waiting for service readings."
        label = timeline.service_summary(self.services)
        lines = [self.service_note]
        for token, row in zip(self.aliases, self.services, strict=False):
            lines.append(row["summary"])
            if token in self.comparisons_by_app:
                lines.append("Usual response · " + self.comparisons_by_app[token])
        return label, "\n".join(filter(None, lines))

    def explain(self, app, *, marker=None, navigate=True):
        now = time.time()
        start = (marker if marker is not None else now) - 300
        rows = [r for r in self._chart if start <= r["at"] <= now]
        beats = list(app.history.samples)[-360:]
        profile = _identity(app)
        aliases = (
            timeline.service_ids(app.config.get("service_checks", [])) if _can_sample(app) else {}
        )
        details = self.timeline.recap(
            now, profile, aliases, start=start, switch_times=replay.boundaries(rows)
        )
        if (
            not details
            and profile == self.service_key
            and _can_sample(app)
            and 0 <= now - self.service_at <= 300
        ):
            details = "\n".join(
                filter(
                    None,
                    [
                        self.service_note,
                        *(r["summary"] for r in self.services if r["ok"] is not True),
                    ],
                )
            )
        notice = ""
        current = (
            app._last_poll_at
            and 0 <= now - app._last_poll_at <= 300
            and rows
            and rows[-1].get("network") == profile
            and rows[-1]["at"] == app._last_poll_at
        )
        if current:
            notice = (getattr(app.state_machine, "last_probe", None) or {}).get("dns_notice", "")
        self.recap = replay.recap(
            rows,
            beats,
            now,
            service=details,
            notice=notice,
            verdict=app.fault_verdict if current and profile else None,
            start=start,
            network=profile,
            labels=self.labels,
        )
        if navigate and hasattr(app._dashboard, "select_overview"):
            app._dashboard.select_overview()

    def present(self, app, data, actions, policy):
        actions += ["what_happened", "export_pdf", "working_again" if self.freeze else "mark_stall"]
        data.update(freeze_summary="", completed_freeze=self.current_freeze())
        if data["completed_freeze"]:
            end, summary = self.freeze_review
            actions.append("view_freeze")
            if 0 <= time.time() - end.at <= 300:
                data["freeze_summary"] = (
                    f"Last reported freeze · {time.strftime('%X', time.localtime(end.at))}\n{summary}"
                )
        profile = _profile(app)
        profile_text = profile.summary() if profile else ""
        if profile and not app.capabilities.is_app_store:
            if profile.key:
                actions.append("profile_private" if profile.trusted else "profile_trust")
            if profile.trusted and policy and not app.capabilities.is_free:
                actions += [
                    "choose_observe",
                    "choose_assist",
                    "choose_automatic",
                    "choose_resilient",
                ]
        application, services = self.service_status(app)
        alert_status = service_alerts.availability(app, permitted=application != "Paused")
        data["app_health"] = ""
        data["affected"] = {}
        data["current_incident"] = None
        data["retest"] = ""
        data["retesting"] = "retest" in app.reliability.running
        data["profile_tests_enabled"] = self.awake and not data["retesting"]
        data["service_current"] = application not in ("Off", "Pending", "Paused", "Unavailable")
        if self.awake:
            actions.append("test_again")
        if data["retesting"]:
            data["retest"] = (
                f"Testing {self.retest_profile.name}…"
                if self.retest_profile
                else "Testing the connection and permitted applications…"
            )
        elif self.retest:
            network, at, text = self.retest
            current = not self.retest_profile or self.retest_profile.current(app)
            if current and network == _identity(app) and 0 <= time.time() - at <= 300:
                stamp = time.strftime("%X", time.localtime(at))
                data["retest"] = f"Diagnostic test at {stamp} · Previous → Retest\n{text}"
            else:
                self.retest = self.retest_profile = None
        if data["service_current"]:
            data["app_health"], data["affected"] = application_health.describe(
                self.aliases, self.services, self.slow, self.timeline.streaks
            )
            for token, start in self.failure_starts.items():
                if self._saved_failures.get(token) == start and token in self.aliases:
                    data["current_incident"] = (
                        (start, token),
                        self.aliases[token],
                        self.service_key,
                    )
                    actions.append("view_incident")
                    break
            if data["next_step"].startswith("No action needed."):
                if any(row.get("ok") is False for row in self.services):
                    data["next_step"] = (
                        "Choose Test again to recheck the affected services. Compare with another device before changing network settings."
                    )
                elif self.slow:
                    data["next_step"] = (
                        "Test again to compare application response times with the last check."
                    )
        elif application != "Off":
            data["app_health"] = f"Applications · {application}"
        metrics = app.reliability.performance.get("metrics", {})
        signal = metrics.get("rssi_dbm")
        link = f"{signal:g} dBm" if signal is not None else "No radio reading"
        data["network"].insert(1, ("Wi-Fi / link", link))
        data["network"].append(("Applications", application))
        advice, warnings = self.insights.get(_identity(app), ("", ""))
        if app.config.get("performance_enabled"):
            data["details"] = "\n".join(filter(None, (advice, warnings, data.get("details", ""))))
        status = getattr(app, "_capture", None)
        capture = status.status() if status else ""
        aliases = timeline.service_ids(app.config.get("service_checks", []))
        if self.timeline.revision != self._event_revision:
            self._event_snapshot = list(self.timeline.recent)
            self._event_revision = self.timeline.revision
        data.update(
            review_data=dict(
                labels=self.labels,
                repairs=self.repairs,
                current=_identity(app),
                events=self._event_snapshot,
                revision=(self.revision, self.timeline.revision, self.service_revision),
                aliases=aliases,
                stats=self.service_stats,
                stat_scope=self.last_scope,
                comparison=self.comparison,
                weekly="\n\n".join(filter(None, (self.freeze_counts, self.weekly)))
                if app.config.get("weekly_reports", True)
                else "",
                weekly_links=self.weekly_links if app.config.get("weekly_reports", True) else [],
                alerts=alert_status.active,
                alert_status=alert_status,
                current_health="\n".join(filter(None, ("Current network", warnings, advice)))
                if app.config.get("performance_enabled")
                else "",
            ),
            samples=self._chart,
            sample_revision=self.revision,
            forecast=self.forecast,
            comparisons=self.comparisons,
            recap="\n".join(filter(None, (capture, self.recap))),
            services=services,
            profile_status=profile_text,
        )
        present_profiles(app, data)
