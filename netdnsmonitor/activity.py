"""Coordinate bounded local observations without scheduling network activity."""

from __future__ import annotations

import time
from collections import deque

from netdnsmonitor import incident_replay, replay
from netdnsmonitor import incident_timeline as timeline
from netdnsmonitor import observations as obs
from netdnsmonitor.repair_history import describe_repairs, repair_label
from netdnsmonitor.service_monitor import ServiceMonitor, vpn_guidance


def _profile(app):
    return getattr(app, "profiles", None)


def _identity(app):
    return getattr(_profile(app), "key", None)


def _can_sample(app):
    profile = _profile(app)
    return bool(profile and profile.can_check_services())


def assess_services(monitor, items, network, store, probe, *, diagnostic=False):
    context = {}
    if not store:
        from netdnsmonitor.performance_probe import local_context

        context = local_context()
    flags = {key: context.get(key) for key in ("vpn_connected", "tunnel_default")}
    rows = monitor.sample(items, network_id=network, diagnostic=diagnostic, **flags)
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
        self.services = []
        self.service_at = 0
        self.service_key = None
        self.generation = 0
        self.notified = {}
        self.awake = True
        self.last_wake = 0
        self.sleep_observers = []
        self.latest_action = ""
        self.action_network = None
        self._chart = []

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
        self.timeline.streaks.clear()
        self.awake = wake
        app.state_machine.interrupt_observations()
        self.latest_action = ""
        app.fault_verdict = None
        app._confirm_ping = False
        self.generation += 1
        self.services = []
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
        now = time.time()
        reload = now >= self.reload_at
        profile = _profile(app)
        network = _identity(app)
        known = dict(getattr(profile, "labels", {}) or {})
        if network and getattr(profile, "profile", None):
            known[network] = profile.profile.get("label") or known.get(network, "")
        enabled = app.config.get("weekly_reports", True)
        closing = [e for e in events if e.result in ("Capture complete", "Capture stopped")]
        beats = list(app.history.samples)[-360:] if closing else []

        def write():
            self.log.append(batch)
            saved = self.timeline.save(events, now, reload=reload)
            if closing or reload:
                incident_replay.retain(self.log, closing, beats, now)
            if not reload:
                return None
            from netdnsmonitor import network_health as health

            retained = self.log.read(now, 60)
            labels = timeline.names(retained, known)
            rows = [r for r in retained if now - r["at"] <= 30 * obs.DAY]
            week = ""
            if enabled and rows:
                week = health.weekly_report(rows, now, labels=labels)
                week = timeline.weekly_snapshot(self.log, now, week)
            advice = health.wifi_advice(rows, network) if network else ""
            warnings = health.warning_summary(rows, network) if network else ""
            return (
                obs.compact(rows, now),
                obs.track_record(rows),
                saved,
                labels,
                week,
                health.compare_networks(rows, now, labels=labels),
                network,
                advice,
                warnings,
                describe_repairs(rows, now, labels),
            )

        if app.reliability._start("record", write, bool(events)):
            self.waiting.clear()
            self.timeline.waiting.clear()
            if reload:
                self.reload_at = now + 600

    def settings_changed(self, app):
        self.generation += 1
        self.timeline.streaks.clear()
        self.recap = self.forecast = self.service_note = ""
        self.services = []
        self.service_key = None
        self.service_at = self.reload_at = 0
        self.service_revision += 1
        self.aliases = timeline.service_ids(app.config.get("service_checks", []))
        self.service_stats = {}
        self.service_refresh += 1
        self.weekly = ""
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
        if opening:
            self.capture_start = at
            self.capture_network = network
        self.timeline.add(timeline.observer_event(at, network, probe, event))
        self.flush(app)
        if event == "Stall capture":
            self._services(app, probe or {}, extra=True)
        if opening or closing:
            if self.awake and network == _identity(app):
                self.explain(app, marker=self.capture_start, navigate=False)
            if closing:
                self.capture_start = self.capture_network = None

    def complete(self, app, name, result, meta, error):
        if name == "power":
            self.power(app, result, meta)
        elif name == "record":
            if error:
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
                    self.comparison,
                    scope,
                    advice,
                    warnings,
                    self.repairs,
                ) = result
                self.insights = {scope: (advice, warnings)}
                self.timeline.restore(saved)
                self._refresh_chart(time.time())
            self.flush(app)
            if (
                meta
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
                self.timeline.streaks.clear()
            self.services, self.service_note = (
                ([], "Service checks unavailable.") if error else result
            )
            self.service_at = time.time()
            self.service_key = meta[1]
            aliases = timeline.service_ids(app.config.get("service_checks", []))
            if aliases != self.aliases:
                self.timeline.streaks.clear()
            self.aliases = aliases
            notices = self.timeline.samples(
                self.service_at,
                meta[1],
                aliases,
                self.services,
                app.config["poll_interval_seconds"],
                extra=extra,
            )
            self.flush(app)
            if app.config.get("service_alerts") and notices:
                app._notify("Application health", " ".join(notices))
        else:
            return False
        return True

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
        peers = None
        if ping.get("network", network) != network:
            ping = {}
        if app.peer_network and cfg["peer_discovery_enabled"]:
            peers = sum(
                1
                for p in app.peer_registry.localization_view(fresh_seconds=15)
                if p["answered"] and p.get("external_reachable") is True
            )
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
            event=self.latest_action if self.action_network == network else "",
        )
        row["ping_at"] = ping.get("at")
        self.latest_action = ""
        if self.recent and self.recent[-1].get("network") != network:
            if self.recent[-1]["status"] in obs.OBSERVED:
                row["event"] = row["event"] or "Network changed"
            self.services = []
            self.service_note = ""
            self.timeline.streaks.clear()
            self.reload_at = 0
            self.generation += 1
            self.notified.clear()
            self.recap = ""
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

    def _services(self, app, probe, *, extra=False):
        cfg = app.config
        network = _identity(app)
        items = list(cfg.get("service_checks", []))
        if items and _can_sample(app):
            generation = self.generation

            def sample():
                if (
                    generation != self.generation
                    or network != _identity(app)
                    or items != app.config.get("service_checks")
                    or not _can_sample(app)
                ):
                    return [], "Checks paused on this network."
                return assess_services(
                    self.service_monitor,
                    items,
                    network,
                    app.capabilities.is_app_store,
                    probe,
                    diagnostic=extra,
                )

            app.reliability._start("services", sample, (generation, network, tuple(items), extra))
        else:
            self.services = []
            self.service_note = (
                "Trust this network before checking configured services." if items else ""
            )

    def service_status(self, app):
        if not app.config.get("service_checks"):
            return "Off", "Choose optional application checks in Settings."
        if not _can_sample(app):
            return "Paused", "Service checks paused on this network."
        if self.service_key != _identity(app) or time.time() - self.service_at > max(
            60, 2 * app.config["poll_interval_seconds"]
        ):
            return "Pending", "Waiting for service readings."
        label = timeline.service_summary(self.services)
        return label, "\n".join(
            filter(None, [self.service_note, *(r["summary"] for r in self.services)])
        )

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
        actions += ["what_happened", "export_pdf", "mark_stall"]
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
        data.update(
            review_data=dict(
                labels=self.labels,
                repairs=self.repairs,
                current=_identity(app),
                events=list(self.timeline.recent),
                revision=(self.revision, self.timeline.revision, self.service_revision),
                aliases=aliases,
                stats=self.service_stats,
                stat_scope=self.last_scope,
                comparison=self.comparison,
                weekly=self.weekly if app.config.get("weekly_reports", True) else "",
                alerts=app.config.get("service_alerts", False),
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
