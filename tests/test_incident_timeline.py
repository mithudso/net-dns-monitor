"""Exercise the recap and provider report through the actual SQLite journal."""

import json
import time
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from netdnsmonitor import activity, incident_timeline, observations
from netdnsmonitor.config import DEFAULT_CONFIG
from netdnsmonitor.reliability import ReliabilityController
from netdnsmonitor.service_monitor import ServiceMonitor

HOME = "a" * 64
HOTSPOT = "b" * 64


class Dashboard:
    filters = ("", "day")

    def __init__(self):
        self.view = {}

    def history_filters(self):
        return self.filters

    def set_overview(self, data):
        self.view.update(data)


@pytest.fixture
def app(tmp_path):
    config = dict(
        DEFAULT_CONFIG,
        history_path=str(tmp_path / "history"),
        reports_dir=str(tmp_path / "reports"),
        service_checks=["teams"],
        weekly_reports=False,
        service_alerts=False,
    )
    owner = SimpleNamespace(
        config=config,
        capabilities=SimpleNamespace(is_app_store=True),
        profiles=SimpleNamespace(key=HOME, can_check_services=lambda: True),
        state_machine=SimpleNamespace(),
        history=SimpleNamespace(samples=[]),
        forensic=SimpleNamespace(
            episode=None, episodes_dir=tmp_path, journal_path=tmp_path / "journal"
        ),
        fault_verdict=None,
        _last_poll_at=None,
        _dashboard=Dashboard(),
        _notify=lambda *_: pytest.fail("Unexpected notification"),
        _open_path=lambda *_: pytest.fail("Unexpected export"),
    )
    controller = owner.reliability = ReliabilityController(owner)

    def enqueue(name, work, meta=None):
        # Run the real read/write closure but deliver only on explicit drain.
        assert name in {"record", "history", "service_stats"}
        controller.running.add(name)
        controller.results.put((name, work(), meta, None))
        return True

    controller._start = enqueue
    return owner


def reading(at, network=HOME, *, down=False):
    return observations.reading(
        at,
        30,
        {"external_reachable": not down, "dns_ok": True},
        {"rtt_ms": 1234 if network == HOTSPOT else 25},
        {},
        confirmed=down,
        network=network,
    )


def test_teams_timeout_and_recovery_survive_the_latest_healthy_reading(app, monkeypatch):
    monitor = app.reliability.activity
    at = time.time() - 100
    monkeypatch.setattr(activity, "time", SimpleNamespace(time=lambda: at))
    checks = iter(
        [
            {"ok": False, "stage": "TCP", "description": "Timed out"},
            {"ok": True, "stage": "HTTP", "description": "Responded"},
            {"ok": True, "stage": "HTTP", "description": "Responded"},
        ]
    )
    service = ServiceMonitor(check=lambda *_: next(checks))
    monitor.add(app, reading(at))
    app.reliability.drain(app)
    for _ in range(3):
        at += 30
        result = service.sample(["teams"], network_id=HOME)
        assert monitor.complete(app, "services", (result, ""), (monitor.generation, HOME), None)
        app.reliability.drain(app)
    assert monitor.services[0]["ok"] is True
    monitor.explain(app)
    text = monitor.recap
    assert "Teams" in text and "TCP" in text
    assert "timed out" in text.lower()
    assert text.index("Teams") < text.index("Responding again")
    assert text.count("Responding again") == 1
    assert "No interruption was detected" not in text

    # Start from a different object so no in-memory streak can supply the recap.
    reopened = activity.Activity(monitor.log.path.parent)
    reopened.timeline.restore(reopened.timeline.save([], at, reload=True))
    reopened.explain(app)
    assert "Teams" in reopened.recap and "Responding again" in reopened.recap
    assert "timed out" in reopened.recap.lower()
    stats = reopened.timeline.service_stats(at, HOME, incident_timeline.service_ids(["teams"]))
    result = next(iter(stats.values()))
    assert (result["total"], result["passed"], result["unknown"]) == (3, 2, 0)
    assert len(reopened.log.read(at)) == 1
    app.profiles.key = HOTSPOT
    reopened.explain(app)
    assert "Teams" not in reopened.recap


def test_unknown_or_stale_service_readings_cannot_create_a_recovery(app):
    monitor = app.reliability.activity
    for meta in [(monitor.generation, HOTSPOT), (monitor.generation + 1, HOME)]:
        failed = {"ok": False, "stage": "TCP", "description": "Timed out"}
        monitor.complete(app, "services", ([failed], ""), meta, None)
    assert not monitor.timeline.recent
    for ok in (None, True):
        row = {"ok": ok, "stage": "Check", "description": "", "summary": "No reading"}
        monitor.complete(app, "services", ([row], ""), (monitor.generation, HOME), None)
        app.reliability.drain(app)
    monitor.explain(app)
    assert "Responding again" not in monitor.recap


@pytest.fixture
def mixed(app, tmp_path):
    at = time.time() - 600
    rows = [reading(at + n) for n in (0, 30, 60, 90)]
    rows += [reading(at + n, HOTSPOT, down=n != 180) for n in (120, 150, 180)]
    rows += [reading(at + n) for n in (210, 240)]
    app.reliability.activity.log.append(rows)
    episode = {
        "started_at": datetime.fromtimestamp(at + 120, UTC).isoformat(),
        "ended_at": datetime.fromtimestamp(at + 180, UTC).isoformat(),
        "trigger_detector": "ping",
        "trigger_reason": "Private hotspot episode",
        "prior_measurements": [{"rtt_ms": 9876}],
    }
    (tmp_path / "other-episode.json").write_text(json.dumps(episode))
    return app


def test_provider_preview_requires_one_network_and_excludes_the_hotspot_minute(mixed):
    controller = mixed.reliability
    dashboard = mixed._dashboard
    controller.handle(mixed, "history_preview")
    controller.drain(mixed)
    assert "Private hotspot episode" in dashboard.view["history"]
    assert "Choose one network" in dashboard.view["history_status"]
    assert not dashboard.view["preview"] and controller.review is None

    dashboard.filters = ("", "day", HOME)
    controller.handle(mixed, "history_preview")
    controller.drain(mixed)
    text = dashboard.view["preview"]
    assert controller.review == (dashboard.filters, text)
    assert "Selected network" in text
    assert "2.0 min measured" in text
    assert "Confirmed interruptions 0 · measured downtime 0.0 min" in text
    assert "median latency 25 ms" in text
    assert all(s not in text for s in ("1234", "9876", HOME, HOTSPOT, "Private hotspot episode"))
    assert "Matching retained episodes" not in text

    dashboard.filters = ("", "day", HOTSPOT)
    controller.handle(mixed, "history_preview")
    controller.drain(mixed)
    other = dashboard.view["preview"]
    assert "1.0 min measured" in other
    assert "Confirmed interruptions 1 · measured downtime 1.0 min" in other
    assert "median latency 1234 ms" in other
    assert "9876" not in other


def test_failed_measurement_read_keeps_incidents_and_blocks_export(mixed):
    controller = mixed.reliability
    dashboard = mixed._dashboard
    dashboard.filters = ("", "day", HOME)
    controller.handle(mixed, "history_preview")
    controller.drain(mixed)
    assert controller.review and dashboard.view["preview"]

    controller.activity.log.path.write_bytes(b"invalid SQLite database")
    dashboard.filters = ("", "day")
    controller.handle(mixed, "history_preview")
    controller.drain(mixed)
    assert "Private hotspot episode" in dashboard.view["history"]
    assert "Measurement history unavailable" in dashboard.view["history_status"]
    assert dashboard.view["preview"] is None and controller.review is None
    for action in ("history_export", "export_pdf"):
        controller.handle(mixed, action)
    assert not controller.running


def test_network_switch_blocks_export_and_discards_pending_preview(mixed):
    controller = mixed.reliability
    dashboard = mixed._dashboard
    dashboard.filters = ("", "day", HOME)
    controller.handle(mixed, "history_preview")
    controller.drain(mixed)
    assert controller.review
    dashboard.filters = ("", "day", HOTSPOT)
    for action in ("history_export", "export_pdf"):
        controller.handle(mixed, action)
    assert not controller.running

    dashboard.view.clear()
    controller.handle(mixed, "history_preview")
    dashboard.filters = ("", "day", HOME)
    controller.drain(mixed)
    assert controller.review is None and "preview" not in dashboard.view
    for action in ("history_export", "export_pdf"):
        controller.handle(mixed, action)
    assert not controller.running


def test_offscreen_network_picker_invalidates_text_and_pdf_buttons(mixed):
    from netdnsmonitor.dashboard import DashboardWindow

    controller = mixed.reliability
    window = mixed._dashboard = DashboardWindow(on_action=lambda key: controller.handle(mixed, key))
    pages = window.pages
    window.set_overview(
        {
            "samples": controller.activity.log.read(time.time()),
            "review_data": {"labels": {HOME: "Private office", HOTSPOT: "Phone"}},
            "actions": ["export_pdf"],
        }
    )
    picker = pages.health.network
    picker.selectItemWithTitle_("Private office")
    window._target.invoke_(picker)
    controller.drain(mixed)
    assert window.history_filters() == ("", "week", HOME)
    assert "Private office" in pages.health.view.string()
    assert "Phone" not in pages.health.view.string()
    window._target.invoke_(pages.buttons["history_preview"])
    controller.drain(mixed)
    preview = pages.preview.string()
    assert "Selected network" in preview
    assert "Private office" not in preview
    buttons = [pages.buttons[key] for key in ("history_export", "export_pdf")]
    assert all(button.isEnabled() for button in buttons)

    picker.selectItemWithTitle_("Phone")
    window._target.invoke_(picker)
    assert all(not button.isEnabled() for button in buttons)
    assert preview not in pages.preview.string()
    assert controller.review is None
    window.set_overview({"preview": preview, "preview_filters": ("", "week", HOME)})
    assert all(not button.isEnabled() for button in buttons)
    assert preview not in pages.preview.string()
    controller.drain(mixed)
    assert not window.window.isVisible()


def test_journal_keeps_only_structured_diagnostics_and_expires_old_events(app):
    monitor = app.reliability.activity
    timeline = monitor.timeline
    now = time.time()
    aliases = incident_timeline.service_ids(["https://private.example"])
    row = {"ok": False, "stage": "private.example", "description": "private.example"}
    for when in (now - 31 * observations.DAY, now - 30):
        timeline.samples(when, HOME, aliases, [row], 30)
    timeline.add(
        incident_timeline.observer_event(
            now, HOME, {"dns_details": {"private.example": 0}}, "Check"
        )
    )
    timeline.save(list(timeline.waiting), now)
    saved = incident_timeline.Timeline(monitor.log).save([], now, reload=True)
    assert [event.at for event in saved] == [now - 30, now]
    assert "private.example" not in repr(saved)
    assert b"private.example" not in monitor.log.path.read_bytes()
    with monitor.log._db() as db:
        assert db.execute("SELECT count(*) FROM timeline").fetchone()[0] == 2
    assert not timeline.service_stats(now, HOTSPOT, aliases)
    assert not monitor.log.read(now)


@pytest.fixture
def service_feed(app, monkeypatch):
    monitor = app.reliability.activity
    origin = time.time() - 600
    now = origin
    monkeypatch.setattr(activity, "time", SimpleNamespace(time=lambda: now))

    def deliver(offset, ok, *, extra=False, meta=None):
        nonlocal now
        now = origin + offset
        items = tuple(app.config["service_checks"])
        metadata = meta or (monitor.generation, HOME, items, extra)
        row = {
            "ok": ok,
            "stage": "TCP",
            "description": "Responded" if ok else "Timed out",
            "summary": "Teams responded" if ok else "Teams timed out",
        }
        assert monitor.complete(app, "services", ([row], ""), metadata, None)
        app.reliability.drain(app)

    return deliver


def test_settings_change_invalidates_pending_checks_even_after_reselecting_teams(app, service_feed):
    monitor = app.reliability.activity
    old = (monitor.generation, HOME, ("teams",), False)
    service_feed(0, False)
    assert monitor.services and monitor.timeline.streaks
    for selected in ("zoom", "teams"):
        app.config["service_checks"] = [selected]
        monitor.settings_changed(app)
    assert not monitor.timeline.streaks and not monitor.services
    service_feed(30, False, meta=old)
    service_feed(60, False, meta=(monitor.generation, HOME, ("zoom",), False))
    assert not monitor.services and not monitor.timeline.streaks
    assert len(monitor.timeline.recent) == 1
    service_feed(90, True)
    assert monitor.services[0]["ok"] is True
    assert len(monitor.timeline.recent) == 2


@pytest.mark.parametrize("enabled", [False, True])
def test_only_two_regular_failures_then_recovery_can_alert(app, service_feed, enabled):
    alerts = []
    app.capabilities.is_app_store = False
    app.profiles.trusted = True
    app._notify = lambda title, body, **kwargs: alerts.append((title, body))
    app.config["service_alerts"] = enabled
    service_feed(0, False)
    # A supplemental failure cannot complete the pair. A supplemental
    # success cannot break the pair, or later issue a recovery notification.
    service_feed(5, False, extra=True)
    service_feed(10, True, extra=True)
    assert not alerts
    service_feed(30, False)
    assert len(alerts) == int(enabled)
    service_feed(35, True, extra=True)
    service_feed(40, False, extra=True)
    service_feed(60, False)
    assert len(alerts) == int(enabled)
    service_feed(90, True)
    service_feed(120, True)
    assert len(app.reliability.activity.timeline.recent) == 9
    if enabled:
        assert len(alerts) == 2
        assert alerts[0][0] == alerts[1][0] == "Application health"
        assert "Teams failed two checks" in alerts[0][1]
        assert "Teams responded again" in alerts[1][1]
    else:
        assert not alerts


def test_capture_recap_preserves_five_minutes_before_the_marker(app, monkeypatch):
    monitor = app.reliability.activity
    marker = time.time() - 80
    now = marker
    monkeypatch.setattr(activity, "time", SimpleNamespace(time=lambda: now))
    for offset in (-330, -300, -270):
        monitor.add(app, reading(marker + offset, down=offset <= -300))
        app.reliability.drain(app)
    aliases = incident_timeline.service_ids(["teams"])
    monitor.timeline.samples(
        marker - 295, HOME, aliases, [{"ok": False, "stage": "TCP", "description": "Timed out"}], 30
    )
    monitor.timeline.samples(marker - 265, HOME, aliases, [{"ok": True}], 30)
    monitor.capture(app, marker, None, "Stall marked", 5)
    app.reliability.drain(app)
    now += 60
    monitor.capture(app, now, None, "Capture complete", 5)
    app.reliability.drain(app)
    text = monitor.recap
    assert "5 min before marker and capture" in text
    assert "1 failed check" in text and "Checks passed again" in text
    assert "Teams" in text and "Timed out" in text and "Responding again" in text
    assert (
        text.index("Responding again") < text.index("Stall marked") < text.index("Capture complete")
    )
    # An ordinary recap after completion uses the rolling five-minute period.
    monitor.explain(app)
    assert "Last 5 min" in monitor.recap
    assert "1 failed check" not in monitor.recap and "Timed out" not in monitor.recap


def test_delayed_alert_and_supplemental_recovery(app):
    timeline = app.reliability.activity.timeline
    for at in (100, 114):
        assert not timeline.samples(at, HOME, {"id": "Teams"}, [{"ok": False}], 1)
    for at, ok in [(115, False), (120, True), (125, True)]:
        probe = {"external_reachable": ok, "dns_ok": ok}
        timeline.add(incident_timeline.observer_event(at, HOME, probe, "Stall capture"))
    recap = timeline.recap(130, HOME, {})
    assert recap.index("Address failed") < recap.index("Address passed")
    assert recap.count("Address passed") == 1


@pytest.mark.parametrize("opening", ["Stall marked", "Automatic capture"])
def test_selected_capture_survives_restart_rollover_and_exports_reviewed_pdf(
    app, tmp_path, opening
):
    from netdnsmonitor import isp_pdf

    controller = app.reliability
    monitor = controller.activity
    at = time.time() - 7200
    app._dashboard.select_overview = lambda: pytest.fail("Capture changed the current tab")
    old = dict(reading(at - 301), rtt_ms=7111)
    last = dict(reading(at + 60), rtt_ms=44, event="private.example")
    monitor.log.append([old, reading(at - 300, down=True), reading(at - 270), last])
    alias = next(iter(incident_timeline.service_ids(["teams"])))
    monitor.timeline.add(incident_timeline.Event(at - 290, HOME, "Service", "TCP failed", alias))
    monitor.timeline.add(incident_timeline.Event(at - 260, HOME, "Service", "Passed", alias))
    monitor.timeline.add(
        incident_timeline.Event(at - 110, HOME, "Service", "private.example", alias)
    )
    monitor.capture(app, at, None, opening, 5)
    controller.drain(app)
    for offset, key, latency in [
        (-300, HOME, 17),
        (60, HOME, 42),
        (61, HOME, 8123),
        (0, HOTSPOT, 9234),
    ]:
        app.history.samples.append(
            dict(
                at=datetime.fromtimestamp(at + offset, UTC).isoformat(),
                network=key,
                rtt_ms=latency,
                private="secret.example",
            )
        )
    monitor.timeline.add(
        incident_timeline.observer_event(
            at + 55, HOME, {"dns_ok": False, "external_reachable": True}, "Stall capture"
        )
    )
    monitor.capture(app, at + 60.3, None, "Capture complete", 5)
    controller.drain(app)
    assert "secret.example" not in monitor.log.path.read_bytes().decode("latin-1")
    with monitor.log._db() as db, db:
        db.execute("DELETE FROM timeline")
        db.execute("DELETE FROM samples")
    controller.activity = activity.Activity(monitor.log.path.parent)
    controller.activity.labels = {HOME: "Private Wi-Fi"}
    app.history.samples.clear()
    app.profiles.key = HOTSPOT
    dashboard = app._dashboard
    controller.handle(app, "history_refresh")
    controller.drain(app)
    [(marker, title)] = dashboard.view["captures"]
    assert marker == at and opening in title
    dashboard.filters = ("", "day", None, marker)
    controller.handle(app, "history_preview")
    controller.drain(app)
    replay = dashboard.view["history"]
    assert "Teams" in replay and "Responding again" in replay
    text = dashboard.view["preview"]
    assert "3 routine readings" in text and "2 heartbeats" in text
    assert "17–44 ms" in text and "30 s measured downtime" in text
    assert "Checks passed again" in text and "Address passed · DNS failed" in text
    assert all(
        word in text
        for word in (
            "Symptoms",
            "Timeline",
            "Evidence",
            "Recovery",
            "Next step",
            "Capture complete",
        )
    )
    assert all(
        word not in text
        for word in (
            "7111",
            "8123",
            "9234",
            "Private Wi-Fi",
            "Teams",
            "private.example",
            "secret.example",
            HOME,
            HOTSPOT,
            alias,
        )
    )
    writes = []
    controller._start = lambda name, worker, *args: writes.append(worker())
    dashboard.filters = ("", "day", None, marker + 1)
    controller.handle(app, "export_pdf")
    assert not writes
    dashboard.filters = ("", "day", None, marker)
    controller.handle(app, "export_pdf")
    assert len(writes) == 1
    assert writes[0].parent == tmp_path / "reports"
    assert writes[0].read_bytes() == isp_pdf.render(text)


def test_switched_network_stops_capture_without_reassigning_failure_or_recovery(app):
    controller = app.reliability
    at = time.time() - 90
    monitor = controller.activity
    monitor.log.append(
        [
            reading(at - 20, down=True),
            reading(at - 10, HOTSPOT),
            reading(at + 10, HOTSPOT),
            reading(at + 20),
        ]
    )
    monitor.capture(app, at, None, "Stall marked", 5)
    controller.drain(app)
    app.profiles.key = HOTSPOT
    monitor.capture(app, at + 21, None, "Capture stopped", 5)
    controller.drain(app)
    assert monitor.timeline.recent[-1].network == HOME
    app._dashboard.filters = ("", "day", HOME, at)
    controller.handle(app, "history_preview")
    controller.drain(app)
    text = app._dashboard.view["preview"]
    assert "20 s on other networks" in text and "0 s measured downtime" in text
    assert "Capture stopped" in text and "Recovery unconfirmed" in text
    assert "1234" not in text and "passed again" not in text
    app._dashboard.filters = ("", "day", HOTSPOT, at)
    controller.handle(app, "history_preview")
    controller.drain(app)
    assert not app._dashboard.view["preview"] and not controller.review
    assert not app._dashboard.view["captures"]


@pytest.mark.parametrize("network", [HOME, None])
def test_replay_selects_confirmed_interruption_and_respects_missing_identity(app, network):
    at = time.time() - 120
    controller = app.reliability
    controller.activity.log.append(
        [
            reading(at, network, down=True),
            reading(at + 30, network, down=True),
            reading(at + 60, network),
        ]
    )
    app._dashboard.filters = ("", "day", None, at)
    controller.handle(app, "history_preview")
    controller.drain(app)
    text = app._dashboard.view["preview"]
    if network:
        assert len(app._dashboard.view["captures"]) == 1
        assert "60 s measured downtime" in text and "Checks passed again" in text
    else:
        assert len(app._dashboard.view["captures"]) == 1
        assert "Unidentified network" in text and "downtime unavailable" in text
        assert "2 routine readings" in text and "s measured" not in text
        assert "passed again" not in text and "Recovery unconfirmed" in text


def test_rolling_recap_and_repair_comparison_keep_network_evidence_separate(app):
    from netdnsmonitor import replay

    at = time.time() - 60
    monitor = app.reliability.activity
    monitor._chart = [
        reading(at, HOME, down=True),
        reading(at + 10, HOTSPOT, down=True),
        dict(reading(at + 20), event="Repair · attempted"),
        reading(at + 30),
    ]
    app.history.samples = [
        dict(
            at=datetime.fromtimestamp(at, UTC).isoformat(), network=HOTSPOT, down=True, loss_pct=99
        ),
        dict(at=datetime.fromtimestamp(at, UTC).isoformat(), down=True, loss_pct=98),
    ]
    monitor.explain(app)
    assert "1 failed check" in monitor.recap and "0 heartbeats" in monitor.recap
    assert "1234" not in monitor.recap and "Checks passed again" not in monitor.recap
    assert "Need measured checks" in replay.compare(monitor._chart)
    assert "Checks passed again" not in replay.recap(
        [reading(at, None, down=True), reading(at + 30, None)], [], at + 60
    )
    assert "Checks passed again" not in replay.recap(
        [reading(at, down=True), reading(at + 55)], [], at + 60
    )


def test_low_power_limits_only_scheduled_performance_samples(app, monkeypatch):
    from netdnsmonitor import reliability

    controller = app.reliability
    now = 10
    monkeypatch.setattr(reliability, "time", SimpleNamespace(monotonic=lambda: now))
    samples, polls = [], []
    controller._sample = lambda owner: samples.append(now) or True
    controller.activity.poll = lambda *_: polls.append(now)
    app.config.update(low_power_mode=True, performance_enabled=True, deferred_analysis=False)
    app.ping_stats = {}
    for when in (10, 100, 200):
        now = when
        controller.poll(app)
    controller.handle(app, "performance_check")
    now = 310
    controller.poll(app)
    app.profiles.key = HOTSPOT
    now += 30
    controller.poll(app)
    app.config["low_power_mode"] = False
    now += 30
    controller.poll(app)
    assert samples == [10, 200, 310, 340, 370]
    assert polls == [10, 100, 200, 310, 340, 370]


def test_single_interruption_keeps_late_recovery_and_excludes_neighboring_interruptions(app):
    controller = app.reliability
    at = time.time() - 240
    rows = [
        dict(reading(at - 60, down=True), rtt_ms=7111),
        reading(at - 30),
        *(reading(at + sec, down=True) for sec in (0, 30, 60, 90)),
        reading(at + 120),
        dict(reading(at + 150, down=True), rtt_ms=8123),
    ]
    controller.activity.log.append(rows)
    app._dashboard.filters = ("", "day", HOME, at)
    controller.handle(app, "history_preview")
    controller.drain(app)
    text = app._dashboard.view["preview"]
    assert len(app._dashboard.view["captures"]) == 3
    assert "120 s measured downtime" in text and "Checks passed again" in text
    assert "7111" not in text and "8123" not in text


def test_unidentified_network_keeps_checks_without_estimating_incidents_or_downtime(app):
    from netdnsmonitor import network_health

    at = time.time() - 120
    rows = [reading(at + i, None, down=True) for i in (0, 30, 60)]
    report = observations.coverage_report(rows, at + 90, 1)
    week = network_health.weekly_report(rows, at + 90)
    assert "address 3" in report and "Monitoring coverage unavailable" in report
    assert "Confirmed interruptions" not in report and "measured downtime" not in report
    assert "3 unidentified checks" in week and "3 interruptions" not in week
    assert "count and coverage unavailable" in week

    controller = app.reliability
    monitor = controller.activity
    app.profiles.key = None
    monitor.log.append(rows)
    monitor.capture(app, at, None, "Stall marked", 5)
    controller.drain(app)
    stamp = datetime.fromtimestamp(at, UTC).isoformat()
    app.history.samples = [
        dict(at=stamp, network=None, rtt_ms=87),
        dict(at=stamp, network=HOME, rtt_ms=9555),
        dict(at=stamp, rtt_ms=8666),
    ]
    monitor.capture(app, at + 60, None, "Capture complete", 5)
    controller.drain(app)
    app._dashboard.filters = ("", "day", None, at)
    controller.handle(app, "history_preview")
    controller.drain(app)
    text = app._dashboard.view["preview"]
    assert "87 ms" in text and "9555" not in text and "8666" not in text
    assert "downtime unavailable" in text and "Unidentified network" in text
