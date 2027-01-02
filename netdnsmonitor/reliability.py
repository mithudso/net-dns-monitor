"""Coordinate the native overview with the monitor without blocking AppKit.

The UI owns snapshots, dialogs and job completions. Threads see plain data and
return results through a queue. A slow task cannot cause a backlog of polls.
"""

from __future__ import annotations

import queue
import sys
import threading
import time
import uuid
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path

from netdnsmonitor import (
    forensic_log,
    freeze_tags,
    incident_replay,
    incident_timeline,
    isp_pdf,
    observations,
)
from netdnsmonitor.activity import Activity
from netdnsmonitor.incident_history import summarize
from netdnsmonitor.inspection import add_guidance
from netdnsmonitor.manual_checks import Scope, SetupResult, dns_status
from netdnsmonitor.monitoring_profiles import profile_for_action, profile_ids
from netdnsmonitor.performance import PerformanceMonitor
from netdnsmonitor.report_storage import _atomic_write


def _reading(value):
    return "Passed" if value is True else "Failed" if value is False else "No reading"


def _dns_reading(probe: dict) -> str:
    state = dns_status(probe)
    return state.capitalize() if state != "unknown" else "No reading"


def _write(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(str(path), text)
    return path


def _duration(episode):
    if not episode:
        return ""
    try:
        start = datetime.fromisoformat(episode["started_at"])
        seconds = max(0, int((datetime.now(timezone.utc) - start).total_seconds()))
        return f" · Open {seconds // 60}m {seconds % 60}s"
    except (KeyError, ValueError, TypeError):
        return " · Open incident"


def _stale(app):
    return app._last_poll_at is not None and not 0 <= time.time() - app._last_poll_at <= max(
        60, 2 * app.config["poll_interval_seconds"]
    )


def _ping(app):
    when = app.ping_stats.get("at")
    if when is not None and not 0 <= time.time() - when <= 3 * app.config["ping_interval_seconds"]:
        return {}
    return app.ping_stats


def _summary(app, performance):
    machine = app.state_machine
    probe = getattr(machine, "last_probe", None) or {}
    if app._last_poll_at is None:
        probe = {}
    external, dns = probe.get("external_reachable"), probe.get("dns_ok")
    ping = _ping(app)
    evidence = f"Internet by address · {_reading(external)}   DNS · {_dns_reading(probe)}"
    if ping.get("loss_pct") is not None:
        evidence += f"   Ping loss · {ping['loss_pct']:g}%"
    verdict = app.fault_verdict
    confidence = "Measured"
    stale = _stale(app)
    error = getattr(machine, "monitor_error", None) or app._tick_failures
    if error or stale:
        headline = "Monitoring needs attention"
        confidence = "Current state unknown"
        evidence = (
            str(error) if isinstance(error, str) else "Latest check failed or is overdue"
        ) + ". Last readings may be stale."
        step = "Check setup and review Diagnostics before changing network settings."
    elif external is False:
        headline = "The internet reachability check failed"
        step = "Check the active link and router. Compare another device before switching networks."
    elif dns is False:
        headline = "Name resolution failed"
        step = "Check DNS settings and VPN status. Compare another device using the same resolver."
    elif ping.get("down"):
        headline = "The ping target stopped replying"
        step = (
            "Compare the address and DNS checks. A blocked ping alone cannot establish an outage."
        )
    elif external is None or dns is None or app._last_poll_at is None:
        headline, confidence = "Waiting for the first complete check", "Unknown"
        step = "Check setup to confirm that address and DNS targets are configured."
    elif machine.flap_gate.state == "incident":
        headline, confidence = "Checking that recovery holds", "Pending confirmation"
        step = "Wait for consecutive successful checks before making changes."
    elif performance.get("warnings"):
        headline = "Connected, with reduced performance"
        step = "Compare the readings with the usual range for this network below."
    else:
        headline = "Internet and DNS checks passed"
        step = "No action needed. Open History to review interruptions."
    if (
        verdict
        and not error
        and not stale
        and (dns is False or external is False or ping.get("down"))
    ):
        confidence = "Cause confidence · " + verdict["confidence"]
        evidence += "\n" + verdict["summary"] + ". " + verdict["reason"]
    if probe.get("dns_notice") and not stale and not error:
        evidence += "\n" + probe["dns_notice"]
    if (
        not stale
        and not error
        and external is True
        and dns is True
        and dns_status(probe) != "passed"
    ):
        headline = "Internet works · individual names need attention"
        step = "Review the affected names below and compare on another device."
    stamp = (
        time.strftime("%X", time.localtime(app._last_poll_at))
        if app._last_poll_at is not None
        else "Pending"
    )
    if app._poll_thread is not None:
        stamp += " · Checking…"
    return dict(
        headline=headline,
        confidence=confidence,
        evidence=evidence,
        next_step=step,
        updated="Last check · " + stamp + _duration(app.forensic.episode),
    )


def _network(app):
    probe = getattr(app.state_machine, "last_probe", None) or {}
    if (
        app._last_poll_at is None
        or _stale(app)
        or app._tick_failures
        or getattr(app.state_machine, "monitor_error", None)
    ):
        probe = {}
    ping = _ping(app)
    peer = "Discovery off"
    if app.config["peer_discovery_enabled"]:
        fresh = max(15, app.config["peer_probe_wait_seconds"] * 3)
        replies = app.peer_registry.localization_view(fresh_seconds=fresh)
        count = sum(p["answered"] for p in replies)
        auth = "signed" if getattr(app.peer_network, "authenticated", False) else "unsigned"
        peer = app.peer_error or (
            f"{count}/{len(replies)} heard in {fresh}s · {auth}"
            if app.peer_network
            else "Waiting for discovery"
        )
    snapshot = app._last_snapshot or {}
    if time.time() - app._snapshot_at > 300:
        snapshot = {}
    backup = (snapshot.get("backup") or {}).get("reachable")
    return [
        (
            "This Mac",
            "Ping failed"
            if ping.get("down")
            else "Ping answered"
            if ping.get("rtt_ms") is not None
            else "Awaiting ping",
        ),
        ("LAN peers", peer),
        ("Router / LAN target", _reading(probe.get("internal_reachable"))),
        ("Internet", _reading(probe.get("external_reachable"))),
        ("DNS", _dns_reading(probe)),
        ("Backup", _reading(backup) if app.failover else "Not configured"),
    ]


def _fleet(config):
    from netdnsmonitor.fleet_store import read_state, render_fleet

    return render_fleet(
        read_state(config["fleet_server_state_path"]), time.time(), config["fleet_stale_seconds"]
    )


def _explain(data, model):
    from netdnsmonitor.insights import explain

    return explain(data["preview"], data["patterns"], model)


def _search_results(choices, episodes=None):
    """Keep local matches visible and require an exact selection for export."""
    entries = choices["captures"]
    status = choices.get("history_status") or (
        f"{len(entries)} saved replays shown · Select one above to preview or export."
        if entries
        else "No matching replays on this network."
    )
    lines = [title for _, title in entries]
    if episodes:
        lines.extend(
            ("", "Episode and action records · " + episodes["history_status"], episodes["history"])
        )
    return dict(choices, history_status=status, history="\n".join(lines) or status, preview="")


class ReliabilityController:
    def __init__(self, app):
        directory = Path(app.config["history_path"]).expanduser().parent
        self.marker = directory / "setup-v1"
        self.first_run = not self.marker.is_file()
        self.activity = Activity(directory)
        self.monitor = PerformanceMonitor(directory / "performance.json")
        self.performance = {}
        self.results = queue.Queue()
        self.running = set()
        self.pending_history = None
        self.generation = 0
        self.review = None
        self.summary = self.explanation = self.analysis = self.message = ""
        self.fleet = self.previous = None
        self.summary_due = self.update_due = 0.0
        self.summary_revision = 0
        self.setup_status = ""
        self.setup_result: SetupResult | None = None
        self.probe_restart = False
        self.performance_at = 0.0
        self.performance_key = None
        self.performance_due = 0.0
        self.performance_context = None
        self.updater = None
        if not app.capabilities.is_app_store and getattr(sys, "frozen", False):
            from netdnsmonitor import updates

            if updates.is_supported():
                import rumps

                self.updater = updates
                rumps.events.before_quit.register(updates.apply_pending)

    def invalidate_summary(self):
        self.summary_revision += 1
        self.summary = ""
        self.summary_due = 0.0

    def _start(self, name, fn, meta=None):
        if name in self.running:
            return False
        self.running.add(name)

        def run():
            try:
                result = fn()
            except Exception as exc:  # noqa: BLE001 - marshal worker failures without sensitive details
                self.results.put((name, None, meta, type(exc).__name__))
            else:
                self.results.put((name, result, meta, None))

        try:
            threading.Thread(target=run, name=f"overview-{name}", daemon=True).start()
        except Exception as exc:  # noqa: BLE001 - release the job slot even on thread startup failure
            self.results.put((name, None, meta, type(exc).__name__))
        return True

    def _sample(self, app):
        stats = dict(app.ping_stats)
        probe = dict(getattr(app.state_machine, "last_probe", None) or {})
        config = app.config.copy()
        return self._start(
            "performance",
            lambda: self.monitor.sample(stats, probe, config, capabilities=app.capabilities),
            (self.activity.generation, getattr(getattr(app, "profiles", None), "key", None)),
        )

    def poll(self, app):
        cfg = app.config
        probe = dict(getattr(app.state_machine, "last_probe", None) or {})
        self.activity.poll(app, probe, _ping(app))
        context = (self.activity.generation, getattr(getattr(app, "profiles", None), "key", None))
        due = self.performance_context != context or time.monotonic() >= self.performance_due
        if (
            cfg["performance_enabled"]
            and (due or not cfg.get("low_power_mode"))
            and self._sample(app)
        ):
            self.performance_context = context
            self.performance_due = time.monotonic() + 300
        if cfg["fleet_server_enabled"] and app.capabilities.fleet_reporting:
            self._start("fleet", lambda: _fleet(cfg))
        if (
            self.updater
            and cfg["automatic_updates"]
            and "updates" not in self.running
            and time.monotonic() >= self.update_due
        ):
            self.update_due = time.monotonic() + 86400
            self._start(
                "updates",
                lambda: self.updater.check_for_updates(
                    automatic=True,
                    install=True,
                    consent=lambda: bool(app.config["automatic_updates"]),
                ),
                "auto",
            )
        machine = app.state_machine
        if (
            cfg["deferred_analysis"]
            and getattr(machine, "deferred_analysis", False)
            and not getattr(machine, "monitor_error", None)
            and machine.flap_gate.state == "healthy"
        ):
            self._start("deferred", machine.retry_deferred)

    def _history(self, app, filters, *, preview=False, include_replays=False):
        directory = Path(app.forensic.episodes_dir)
        episode = deepcopy(app.forensic.episode)
        reports = Path(app.config["reports_dir"])
        journal = Path(app.forensic.journal_path)
        marker = filters[3] if len(filters) > 3 else None
        labels = dict(self.activity.labels)
        aliases = incident_timeline.service_ids(app.config.get("service_checks", []))
        aliases.update(profile_ids(app.config.get("monitoring_profiles", [])))

        def read():
            now = datetime.now(timezone.utc)
            scope = filters[2] if len(filters) > 2 else None
            days = {"day": 1, "week": 7, "month": 30}[filters[1]]
            end = now.timestamp()
            choices = {}
            query = filters[0].strip()
            if include_replays or marker is not None:
                try:
                    choices = incident_replay.read(
                        self.activity.log,
                        end,
                        days,
                        scope,
                        marker,
                        labels,
                        aliases,
                        preview=preview,
                        query=query,
                    )
                except Exception:  # noqa: BLE001 - keep the legacy search usable but never fall back for an export
                    choices = {"captures": [], "history_status": "Measurement history unavailable."}
                    if marker is not None:
                        choices.update(history="Cannot read this incident.", preview="")
                if marker is not None:
                    if not query and choices.get("related"):
                        related = {key: f"Related · {title}" for key, title in choices["related"]}
                        remaining = {
                            key: title for key, title in choices["captures"] if key not in related
                        }
                        choices["captures"] = list((related | remaining).items())
                    return choices
                if scope and query:
                    # Older episode files lack a network identity. A scoped
                    # search must never return those or export the entire period.
                    return _search_results(choices)
            data = summarize(
                directory, *filters[:2], episode, reports_dir=reports, journal_path=journal, now=now
            )
            data.update(choices)
            if query and choices.get("captures"):
                return _search_results(choices, data)
            if scope:
                # Old episode files have no profile identity. Never assign one
                # by guessing from a timestamp or a private search term.
                data["history_status"] = (
                    "Incident search spans all networks. Preview includes only the selected network's measurements."
                )
                data["preview"] = ""
            preview_blocked = False
            if preview and (scope or data["preview"] or not filters[0].strip()):
                try:
                    rows = self.activity.log.read(end, 2 * days, predecessor=True)
                    identities = {
                        r.get("network")
                        for r in rows
                        if r.get("cadence") and r["at"] >= end - 2 * days * observations.DAY
                    }
                    if scope:
                        if scope in identities:
                            data["preview"] = observations.coverage_report(
                                rows, end, days, network=scope
                            )
                        else:
                            preview_blocked = True
                            data["history_status"] = "No readings on this network in either period."
                    elif len(identities) > 1:
                        preview_blocked = True
                        data["history_status"] = (
                            "Choose one network above the timeline before preparing a provider report."
                        )
                    elif rows:
                        coverage = observations.coverage_report(rows, end, days)
                        if identities == {None}:
                            coverage = (
                                "Network unidentified. Measurements can span multiple connections.\n"
                                + coverage
                            )
                        data["preview"] = (
                            coverage
                            + "\n\n"
                            + data["preview"].replace(
                                "Matching retained incidents only. Monitoring coverage is unknown.",
                                "Matching retained episodes. Elapsed spans can include unobserved time.",
                            )
                        )
                except Exception:  # noqa: BLE001 - never export an unverified scope
                    preview_blocked = True
                    data["history_status"] += " · Measurement history unavailable"
            if preview_blocked:
                data["preview"] = ""
            elif preview and not data["preview"]:
                data["history_status"] = "No matching incidents to export."
            return data

        return read

    def _request_history(self, app, preview):
        self.generation += 1
        self.review = None
        filters = app._dashboard.history_filters()
        if not preview:
            self.activity.load_services(app, filters[2] if len(filters) > 2 else None)
        request = (
            self._history(app, filters, preview=preview, include_replays=True),
            (self.generation, filters, preview),
        )
        if not self._start("history", *request):
            self.pending_history = request

    def _save_freeze_tag(self, app):
        pages = app._dashboard.pages
        marker = pages.tag_key
        if not marker or marker[0] != pages._marker() or "freeze_tag" in self.running:
            return
        try:
            label = freeze_tags.normalize(str(pages.app_name.stringValue()))
        except ValueError:
            pages.history_status.setStringValue_(
                "Enter an app name of up to 48 characters without a URL or path."
            )
            return
        log = self.activity.log

        def write():
            now = time.time()
            freeze_tags.save(log, marker, label, now)
            return freeze_tags.summary(log, now)

        self.review = None
        self.generation += 1
        pages.filters_changed()
        pages.history_status.setStringValue_("Saving this freeze on this Mac…")
        self._start("freeze_tag", write, pages.history_filters())

    def handle(self, app, action):
        cfg = app.config
        policy = getattr(app.state_machine, "policy", None)
        if action in ("history_refresh", "history_preview"):
            self._request_history(app, action == "history_preview")
        elif action == "save_freeze_tag":
            self._save_freeze_tag(app)
        elif action == "test_again" or action.startswith("test_profile_"):
            profile = None
            if action != "test_again":
                profile = profile_for_action(app, action)
                if profile is None:
                    return True
            valid = (
                app._last_poll_at is not None
                and not _stale(app)
                and not app._tick_failures
                and not getattr(app.state_machine, "monitor_error", None)
            )
            previous = app.state_machine.last_probe if valid else None
            self.activity.start_retest(app, dict(previous or {}), profile=profile)
        elif action in ("mark_stall", "working_again"):
            if (action == "working_again") == bool(self.activity.freeze):
                app.mark_stall()
        elif action == "what_happened":
            self.activity.explain(app)
        elif action in {
            "profile_trust",
            "profile_private",
            "choose_observe",
            "choose_assist",
            "choose_automatic",
            "choose_resilient",
        }:
            profile = getattr(app, "profiles", None)
            if not profile or not profile.key or app.capabilities.is_app_store:
                return True
            key = profile.key
            if action.startswith("choose_") and (
                not profile.trusted or not policy or app.capabilities.is_free
            ):
                return True
            sharing = (
                "Announce this Mac’s name and health to peers."
                if cfg["peer_discovery_enabled"]
                else "Nearby sharing stays off. Enable it in Settings only for trusted networks."
            )
            mode = cfg["recovery_mode"] if not app.capabilities.is_free else "observe"
            info = {
                "profile_trust": f"Allow configured service checks here. Recovery starts in {mode} mode. {sharing}",
                "profile_private": "Pause peer sharing, service checks and automatic repairs on this network.",
                "choose_observe": "Only watch and diagnose this connection.",
                "choose_assist": "Ask before each built-in repair. A check runs again before approval.",
                "choose_automatic": "Allow eligible local repairs, including DNS flush and DHCP renewal. Switching stays manual.",
                "choose_resilient": "Allow eligible repairs, configured network switching and automatic return.",
            }
            if "profile" not in self.running and app.choice_prompt(
                "Change this network profile?", info[action], "Apply", "Cancel"
            ):
                self._start("profile", lambda: profile.choose(action, key))
        elif action in ("history_export", "export_pdf"):
            if self.review and self.review[0] == app._dashboard.history_filters():
                text = self.review[1]
                pdf = action == "export_pdf"
                path = (
                    Path(cfg["reports_dir"])
                    / f"connection-summary-{uuid.uuid4().hex}.{'pdf' if pdf else 'txt'}"
                )
                self._start(
                    "export", lambda: isp_pdf.write(path, text) if pdf else _write(path, text)
                )
        elif action == "setup_check":
            if not self.activity.awake or "setup" in self.running or self.probe_restart:
                return True
            app._refresh_privilege_status()
            self.setup_result = None
            self.setup_status = "Checking configured targets…"
            self._start(
                "setup",
                lambda: (app.setup_probe(), app.failover.snapshot() if app.failover else None),
                (Scope.capture(app), time.time()),
            )
        elif action == "setup_done":
            self._start("finish", lambda: _write(self.marker, "1\n"))
        elif action == "performance_check":
            if cfg["performance_enabled"]:
                self._sample(app)
        elif action == "insights":
            model = "" if app.capabilities.is_app_store else cfg["local_ai_model"]
            read = self._history(app, ("", "month"))
            self._start("insights", lambda: _explain(read(), model))
        elif action == "approve_repair":
            expected = next(iter(policy.pending), None) if policy else None
            if expected and "repair" not in self.running and not app._poll_thread:
                step = expected[0]
                if app.choice_prompt(
                    "Run this repair?",
                    step.name.replace("_", " ")
                    + "\n"
                    + step.reason
                    + "\n"
                    + {
                        "flush_dns_cache": "Clear cached DNS answers. This cannot be undone.",
                        "renew_dhcp_lease": "Request a new IP lease. Current connections may drop.",
                        "switch_to_backup_network": "Change service priority. Restore the saved order with Roll back.",
                    }.get(
                        step.name,
                        "Review this action before proceeding. It may change local connectivity.",
                    ),
                    "Run once",
                    "Cancel",
                ):
                    network = getattr(getattr(app, "profiles", None), "key", None)
                    self._start(
                        "repair",
                        lambda: policy.approve(app.state_machine, expected),
                        (step.name, network),
                    )
        elif action == "rollback":
            order = self._order(app)
            if (
                order
                and "repair" not in self.running
                and app.choice_prompt(
                    "Restore saved network order?", " → ".join(order), "Restore", "Cancel"
                )
            ):

                def restore():
                    with app.state_machine.lock:
                        return app.failover.rollback(order)

                self._start("repair", restore, "Restore service order")
        elif action == "check_updates":
            if self.updater:
                self._start("updates", self.updater.check_for_updates, "manual")
        else:
            return False
        return True

    def _order(self, app):
        policy = getattr(app.state_machine, "policy", None)
        if (
            (policy and policy.mode == "observe")
            or not app.capabilities.network_order_write
            or not app.failover
        ):
            return ()
        return tuple(getattr(getattr(app.failover, "store", None), "original_order", None) or ())

    def drain(self, app):
        while True:
            try:
                name, result, meta, error = self.results.get_nowait()
            except queue.Empty:
                break
            self.running.discard(name)
            if name == "installation":
                self.installation = (
                    result or "Could not read installation details. Check setup and try again."
                )
                continue
            if self.activity.complete(app, name, result, meta, error):
                if name == "services" and hasattr(app, "_refresh_title"):
                    app._refresh_title()
                continue
            if name == "freeze_tag":
                if not error:
                    self.activity.tag_revision += 1
                    self.activity.freeze_counts = result
                if app._dashboard.history_filters() == meta:
                    if error:
                        app._dashboard.set_overview(
                            {
                                "history_status": "Could not save the app. Refresh this incident and try again."
                            }
                        )
                    else:
                        self._request_history(app, False)
                continue
            if name == "repair" and isinstance(meta, tuple):
                meta, network = meta
                # Policy returns the named step and its outcome only if approval
                # was still valid. A refusal, changed diagnosis or expiry is not a repair.
                prefix = f"{meta} — "
                if not error and isinstance(result, str) and result.startswith(prefix):
                    self.activity.note_repair(
                        network,
                        {
                            "ladder_results": [
                                dict(name=meta, kind="repair", outcome=result[len(prefix) :])
                            ]
                        },
                    )
            if name == "performance" and meta is not None:
                current = getattr(getattr(app, "profiles", None), "key", None)
                if meta != (self.activity.generation, current):
                    continue
                self.performance_key = current
            if name == "history":
                if self.pending_history:
                    self._start("history", *self.pending_history)
                    self.pending_history = None
                generation, filters, preview = meta
                if generation != self.generation or filters != app._dashboard.history_filters():
                    continue
                data = {
                    "history_status": f"History unavailable ({error})",
                    "preview": None,
                    "freeze_tag": None,
                    "preview_filters": filters,
                }
                if not error:
                    data.update(
                        history=result["history"],
                        history_status=result["history_status"],
                        captures=result.get("captures", []),
                        freeze_tag=result.get("freeze_tag"),
                    )
                    if preview and result["preview"]:
                        data["preview"] = result["preview"]
                        self.review = (filters, result["preview"])
                app._dashboard.set_overview(data)
            elif error:
                if name == "setup":
                    self.setup_status = "Setup check unavailable."
                if name == "performance":
                    self.performance = {"summary": "Latest performance check unavailable."}
                elif name == "fleet":
                    self.fleet = "Fleet state unavailable."
                self.message = f"{name.capitalize()} failed ({error})."
                if name == "export":
                    app._dashboard.set_overview({"history_status": self.message})
                if name == "repair":
                    app.forensic.note(
                        forensic_log.STEP, "dashboard", detail=meta, result=self.message
                    )
            elif name == "summary":
                if meta == self.summary_revision:
                    self.summary = result["summary"]
            elif name == "export":
                app._dashboard.set_overview({"history_status": f"Saved to {result}"})
                app._open_path(str(result))
            elif name == "performance":
                if not app.config["performance_enabled"]:
                    continue
                self.performance = result
                self.performance_at = time.time()
                if result["alert"]:
                    app._notify("Network performance", result["alert"])
                if result.get("metrics", {}).get("roamed") or result["alert"]:
                    app.forensic.note(
                        forensic_log.OBSERVATION,
                        "performance",
                        detail=result["summary"],
                        result=result["alert"] or "Roaming observed",
                    )
            elif name == "fleet":
                self.fleet = result
            elif name == "profile":
                self.message = result
                if app.peer_network and not app.profiles.can_share():
                    app.peer_network.stop()
                    app.peer_network = None
                self.activity.invalidate_services()
                app.schedule_poll()
            elif name == "finish":
                self.first_run = False
                self.message = "Setup guide dismissed. You can run checks again at any time."
            elif name == "setup":
                probe, snapshot = result
                scope, at = meta
                check = SetupResult.from_probe(scope, at, probe)
                if check.fresh(app):
                    self.setup_result = check
                    self.setup_status = check.describe()
                    if snapshot is not None:
                        app._paint_failover(snapshot)
                else:
                    self.setup_status = "Setup check expired. Run Check setup again."
            elif name == "insights":
                self.explanation = result
            elif name == "deferred" and result:
                self.analysis = result
                app.forensic.note(forensic_log.ESCALATION, "deferred", result=result)
            elif name == "repair":
                self.message = result
                app.forensic.note(forensic_log.STEP, "dashboard", detail=meta, result=result)
                if app.failover:
                    self._start("snapshot", app.failover.snapshot)
                app.schedule_poll()
            elif name == "snapshot":
                app._paint_failover(result)
            elif name == "updates":
                self.message = "\n".join(filter(None, [result.message, result.notes]))
                if (
                    meta == "manual"
                    and result.status == "available"
                    and app.choice_prompt(
                        f"Install {result.version} at quit?",
                        self.message,
                        "Install at quit",
                        "Cancel",
                    )
                ):
                    self._start(
                        "updates",
                        lambda offer=result: self.updater.check_for_updates(
                            install=True, expected=offer
                        ),
                        "install",
                    )
                elif result.status == "ready":
                    app._notify("Update ready", result.message)

    def refresh(self, app, force=False):
        if (
            time.monotonic() >= self.summary_due
            and "summary" not in self.running
            and self._start("summary", self._history(app, ("", "week")), self.summary_revision)
        ):
            self.summary_due = time.monotonic() + 300
        if (
            self.performance
            and self.performance_at
            and time.time() - self.performance_at > max(60, 2 * app.config["poll_interval_seconds"])
        ):
            self.performance = {"summary": "Waiting for fresh performance measurements."}
        data = _summary(app, self.performance)
        if self.summary:
            data["evidence"] += "\n" + self.summary
        policy = getattr(app.state_machine, "policy", None)
        mode = policy.mode.capitalize() if policy else "Read-only"
        actions = ["insights", "setup_done"]
        proposed = next(iter(policy.pending), None) if policy else None
        if proposed and not app._poll_thread:
            actions.append("approve_repair")
            data["next_step"] = "Review the proposed repair · " + proposed[0].name.replace("_", " ")
        if self._order(app) and policy and policy.mode != "observe":
            actions.append("rollback")
        if self.updater:
            actions.append("check_updates")
        if app.config["performance_enabled"]:
            actions.append("performance_check")
        setup = f"Recovery · {mode}"
        if self.setup_result and not self.setup_result.fresh(app):
            self.setup_result = None
            self.setup_status = "Setup check expired. Run Check setup again."
        if policy and policy.maintenance():
            setup += " · Maintenance window active"
        if self.first_run:
            setup += (
                "\nCheck setup, review permissions and choose whether to trust this connection."
            )
            if not self.probe_restart:
                setup += "\n" + (
                    "✓ Setup check complete" if self.setup_result else "○ Run Check setup"
                )
                setup += " · " + (
                    "✓ Both checks passed"
                    if self.setup_result and self.setup_result.passed
                    else "○ Verify internet and DNS"
                )
            if not app.capabilities.is_app_store:
                setup += "\n" + (
                    "✓ Trusted network"
                    if getattr(getattr(app, "profiles", None), "trusted", False)
                    else "Private network mode · automatic repairs and nearby sharing paused"
                )
            setup += "\nNearby sharing announces your Mac’s name and health. Review peer discovery in Settings."
        if self.probe_restart:
            setup += (
                "\nRestart to check the saved targets. Monitoring still uses the previous settings."
            )
        elif self.setup_status:
            setup += "\n" + self.setup_status
        if app._privilege_status_thread and app._privilege_status_thread.is_alive():
            setup += "\nChecking permissions…"
        else:
            setup += "\n" + " · ".join(
                f"{label} · {value}" for label, value in app._permission_rows()
            )
        if app.peer_error:
            setup += "\n" + app.peer_error
        details = [
            "Working · " + ", ".join(sorted(self.running)) if self.running else "",
            self.message,
            self.summary,
            self.performance.get(
                "summary",
                "Enable performance monitoring in Settings to learn this network’s usual range.",
            ),
            *self.performance.get("diagnostics", []),
            *self.performance.get("warnings", []),
            *[
                f"{host} · {reason}"
                for host, reason in (getattr(app.state_machine, "last_probe", None) or {})
                .get("dns_details", {})
                .items()
                if reason != "resolved"
            ],
            self.explanation,
            self.analysis,
        ]
        data.update(
            network=_network(app),
            actions=actions,
            first_run=self.first_run,
            setup=setup,
            setup_enabled=self.activity.awake
            and "setup" not in self.running
            and not self.probe_restart,
            details="\n".join(filter(None, details)),
            fleet=self.fleet,
        )
        self.activity.present(app, data, actions, policy)
        add_guidance(app, data)
        if force or self.previous != data:
            app._dashboard.set_overview(data)
            self.previous = data
