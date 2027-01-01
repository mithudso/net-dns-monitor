"""Exercise the dashboard, archive, diagnostic worker and scheduled checks offline."""

import time
from types import SimpleNamespace

import AppKit
import pytest

from netdnsmonitor import application_health as health
from netdnsmonitor import incident_timeline as timeline
from netdnsmonitor import observations
from netdnsmonitor.app import NetDnsMonitorApp
from netdnsmonitor.service_monitor import ServiceMonitor


@pytest.fixture
def owner(tmp_path):
    app = NetDnsMonitorApp(config_path=str(tmp_path / "none"))
    app.config.update(
        service_checks=["teams", "zoom"],
        service_alerts=False,
        weekly_reports=False,
        peer_discovery_enabled=False,
    )
    app.profiles = SimpleNamespace(
        key="home",
        trusted=True,
        can_check_services=lambda: True,
        summary=lambda: "Home",
        labels={"home": "Home"},
    )
    controller = app.reliability
    controller.summary_due = float("inf")
    activity = controller.activity
    now = time.time()
    app._last_poll_at = now
    app.state_machine.last_probe = {"external_reachable": True, "dns_ok": True, "dns_ms": 12}
    app.ping_stats.update(at=now, rtt_ms=15, loss_pct=0, down=False, network="home")
    for i in range(6):
        activity.recent.append(
            observations.reading(
                now - 30 * (5 - i),
                30,
                app.state_machine.last_probe,
                app.ping_stats,
                {},
                network="home",
                confirmed=False,
            )
        )
    activity._refresh_chart(now)
    activity.log.append(list(activity.recent))
    app._ensure_dashboard()
    app.setup_probe = lambda: dict(external_reachable=True, dns_ok=True)

    def enqueue(name, work, meta=None):
        if name in controller.running:
            return False
        controller.running.add(name)
        try:
            result = work()
        except RuntimeError as exc:
            controller.results.put((name, None, meta, type(exc).__name__))
        else:
            controller.results.put((name, result, meta, None))
        return True

    controller._start = enqueue
    return app


def deliver(app, rows, extra=False):
    activity = app.reliability.activity
    activity.complete(
        app,
        "services",
        (rows, ""),
        (activity.generation, app.profiles.key, tuple(app.config["service_checks"]), extra),
        None,
    )
    app.reliability.drain(app)


def conflict(app):
    rows = [
        dict(ok=False, stage="TLS", summary="TLS failure"),
        dict(ok=True, stage="HTTP", summary="Zoom passed"),
    ]
    deliver(app, rows)
    deliver(app, rows)
    app.reliability.refresh(app, force=True)
    return app._dashboard.pages


def click(owner, button):
    window = owner._dashboard
    window._target.invoke_(window.pages.buttons[button])
    owner.reliability.drain(owner)
    owner.reliability.refresh(owner)


def test_active_failure_overrides_use_tile_and_opens_exact_reviewable_replay(owner):
    p = conflict(owner)
    assert "passed" in p.headline.stringValue()
    assert "Teams · TLS failed · 2 checks" in p.app_health.stringValue()
    calls, games, browsing, work = [v.stringValue() for v in p.readiness]
    assert all("Teams" in v and "100/100" not in v for v in (calls, work))
    assert all("100/100" in v for v in (games, browsing))
    assert "Path estimate · 100/100" in p.rating_detail.stringValue()
    for width in (560, 825, 1250):
        owner._dashboard.window.setContentSize_((width, 500))
        for child in p.overview.subviews():
            if not child.isHidden():
                assert AppKit.NSContainsRect(p.overview.bounds(), child.frame())
    assert not p.buttons["view_incident"].isHidden()
    marker = p.current_incident[0]
    click(owner, "view_incident")
    assert p.page == "history" and p.history_filters()[-1] == marker
    assert "Teams" in p.history.string()
    assert not p.buttons["focus_incident"].isHidden()
    assert not p.buttons["export_pdf"].isEnabled()
    click(owner, "focus_incident")
    click(owner, "history_preview")
    assert "Service 1" in p.preview.string() and "Teams" not in p.preview.string()
    assert p.buttons["export_pdf"].isEnabled()
    assert not owner.forensic.episode


def test_targeted_retest_preserves_normal_checks_and_incident(owner, monkeypatch):
    p = conflict(owner)
    activity = owner.reliability.activity
    normal = list(activity.services)
    before = dict(activity.timeline.streaks)
    checked = []

    def check(target, timeout):
        checked.append(target.label)
        return dict(ok=True, stage="HTTP", description="HTTP 200")

    monkeypatch.setattr("netdnsmonitor.performance_probe.local_context", lambda: {})
    activity.service_monitor = ServiceMonitor(check=check)
    click(owner, "test_again")
    assert checked == ["Teams"]
    assert "TLS failed → Passed" in p.retest.stringValue()
    assert "Internet passed → passed" in p.retest.stringValue()
    assert activity.timeline.recent[-1].sample_kind == "diagnostic"
    assert activity.services == normal
    assert activity.timeline.streaks == before
    assert not p.buttons["view_incident"].isHidden()
    assert not owner.forensic.episode
    assert len(activity.log.read(time.time())) == 6
    deliver(owner, normal[1:] * 2)
    owner.reliability.refresh(owner)
    assert p.buttons["view_incident"].isHidden()
    assert "100/100" in p.readiness[0].stringValue()


@pytest.mark.parametrize("change", ["network", "sleep", "trust", "settings"])
def test_changed_context_during_retest_discards_result_and_skips_endpoints(owner, change):
    conflict(owner)
    a = owner.reliability.activity

    def probe():
        if change == "network":
            owner.profiles.key = "hotel"
        elif change == "sleep":
            a.awake = False
        elif change == "settings":
            owner.config["service_checks"] = ["zoom"]
        else:
            owner.profiles.can_check_services = lambda: False
        return {"external_reachable": True, "dns_ok": True}

    owner.setup_probe = probe
    a.service_monitor = SimpleNamespace(sample=lambda *_a, **_kw: pytest.fail("untrusted service"))
    click(owner, "test_again")
    assert a.retest is None


def test_manual_failure_is_redacted_and_busy_click_does_not_queue(owner):
    def fail():
        raise RuntimeError("private-host")

    owner.setup_probe = fail
    controller = owner.reliability
    controller.handle(owner, "test_again")
    controller.handle(owner, "test_again")
    assert controller.results.qsize() == 1
    controller.refresh(owner)
    assert not owner._dashboard.pages.buttons["test_again"].isEnabled()
    controller.drain(owner)
    controller.refresh(owner)
    assert "Test unavailable" in owner._dashboard.pages.retest.stringValue()
    assert "private-host" not in repr(controller.activity.retest)


def test_paused_services_and_stale_path_are_unknown(owner):
    p = conflict(owner)
    owner.profiles.can_check_services = lambda: False
    owner._last_poll_at -= 1000
    owner.setup_probe = lambda: dict(external_reachable=False)
    click(owner, "test_again")
    assert "Internet unknown → failed" in p.retest.stringValue()
    assert "DNS unknown → unknown" in p.retest.stringValue()
    assert "paused" in p.retest.stringValue()
    assert "Teams" not in p.app_health.stringValue()
    assert p.buttons["view_incident"].isHidden()


def test_no_private_origin_in_endpoint_message():
    labels = timeline.service_ids(["https://private.example"])
    text, affected = health.describe(labels, [dict(ok=False, stage="untrusted")], {}, {})
    assert "Custom service 1 · Check failed" in text
    assert "private" not in text and not affected


def test_comparable_baselines_and_sustained_warning(tmp_path):
    now = time.time()
    log = observations.Log(tmp_path / "history")
    journal = timeline.Timeline(log)
    events = [
        timeline.Event(now - i, "a", "Service", "Passed", "teams", 20.0, "regular")
        for i in range(3, 23)
    ]
    for network, result, kind in [
        ("b", "Passed", "regular"),
        ("a", "Passed", "diagnostic"),
        ("a", "TLS failed", "regular"),
        ("a", "HTTP 401 · Authentication required", "regular"),
    ]:
        events.extend(
            timeline.Event(now - i, network, "Service", result, "teams", 1000.0, kind)
            for i in range(30, 60)
        )
    events += [
        timeline.Event(now - i, "a", "Service", "Passed", "teams", 999.0, "regular") for i in (1, 2)
    ]
    journal.save(events, now)
    assert not health.references(log, now, None, ("teams",))
    assert not health.references(log, now + 8 * observations.DAY, "a", ("teams",))
    refs = health.references(log, now, "a", ("teams",))
    assert refs["teams", "Passed"] == health.Reference(20.0, 100, 20)
    assert refs["teams", "HTTP 401 · Authentication required"].typical == 1000
    aliases = {"teams": "Teams"}
    rows = [dict(ok=True, elapsed_ms=300)]
    details, slow = health.compare(refs, aliases, rows, [], 1)
    assert not slow and "usually 20 ms" in details["teams"]
    assert health.compare(refs, aliases, rows, rows, 1)[1]
    assert not health.compare(refs, aliases, rows, [dict(ok=False, elapsed_ms=500)], 1)[1]


def test_live_baseline_warning_ignores_diagnostic_replies(owner):
    a = owner.reliability.activity
    owner.config["performance_enabled"] = True
    token = next(iter(timeline.service_ids(["teams"])))
    a.reload_at = time.time() + 120
    a.references = {(token, "Passed"): health.Reference(50, 100, 24)}
    slow = [dict(ok=True, stage="HTTP", summary="Teams passed", elapsed_ms=500)] * 2
    deliver(owner, slow)
    deliver(owner, slow, extra=True)
    assert not a.slow
    deliver(owner, slow)
    owner.reliability.refresh(owner)
    p = owner._dashboard.pages
    assert "Teams slower than usual" in p.app_health.stringValue()
    assert "usually 50 ms" in p.services.stringValue()
    assert "Test again" in p.next_step.stringValue()
    a.settings_changed(owner)
    assert not a.slow and not a.references


def test_archive_keeps_older_labels_and_precise_repairs(tmp_path):
    now = time.time()
    log = observations.Log(tmp_path / "db")

    def row(at, network, event=""):
        return observations.reading(
            at,
            30,
            dict(external_reachable=True, dns_ok=True),
            {},
            {},
            confirmed=False,
            network=network,
            event=event,
        )

    at = (int(now // 900) - 6) * 900
    log.append(
        [
            row(now - 50 * observations.DAY, "earlier"),
            row(at, "home", "Repair · 1 attempted · DHCP renewal"),
            row(at + 30, "home", "Network changed"),
            row(at + 60, "home"),
            row(now, "home"),
        ]
    )
    assert timeline.names(log.network_keys(now), {}) == {
        "earlier": "Network 1",
        "home": "Network 2",
    }
    assert len(log.read(now)) == 4
    assert any(r["at"] == at for r in observations.compact(log.read(now), now))


def test_delayed_disk_ack_does_not_offer_incident_before_commit(owner):
    controller = owner.reliability
    a = controller.activity
    pending = []

    def hold(name, work, meta=None):
        assert name == "record"
        controller.running.add(name)
        pending.append((work, meta))
        return True

    controller._start = hold
    p = conflict(owner)
    assert p.buttons["view_incident"].isHidden()
    for expected in (True, False):
        work, meta = pending.pop(0)
        controller.results.put(("record", work(), meta, None))
        controller.drain(owner)
        controller.refresh(owner)
        assert bool(p.buttons["view_incident"].isHidden()) is expected
    assert not pending and a.failure_starts


def test_retry_and_poll_share_one_permitted_worker(owner, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    monkeypatch.setattr("netdnsmonitor.performance_probe.local_context", lambda: {})
    a = owner.reliability.activity
    entered = Event()
    release = Event()

    def check(target, timeout):
        if target.label == "Teams":
            entered.set()
            assert release.wait(2)
        return dict(ok=True, stage="HTTP", description="HTTP 200")

    a.service_monitor = ServiceMonitor(check=check)
    context = (a.generation, "home", ("teams", "zoom"))
    with ThreadPoolExecutor(max_workers=2) as pool:
        retry = pool.submit(a._measure, owner, context, {}, True, ("teams",))
        assert entered.wait(2)
        regular = pool.submit(a._measure, owner, context, {}, False)
        try:
            assert not regular.done()
        finally:
            release.set()
        assert [row["label"] for row in retry.result()[0]] == ["Teams"]
        assert [row["label"] for row in regular.result()[0]] == ["Teams", "Zoom"]


def test_app_guidance_survives_stale_heartbeat_and_search_clears_timeline_link(owner):
    owner.ping_stats["at"] -= 500
    p = conflict(owner)
    assert "Test again" in p.next_step.stringValue()
    click(owner, "view_incident")
    assert not p.buttons["focus_incident"].isHidden()
    p.query.setStringValue_("new search")
    p.host.controlTextDidChange_(None)
    assert p.buttons["focus_incident"].isHidden() and p._marker() is None


def test_baseline_reload_is_scoped_and_switchable(owner):
    a = owner.reliability.activity
    owner.config["performance_enabled"] = True
    token = next(iter(timeline.service_ids(["teams"])))
    now = time.time()
    a.timeline.save(
        [
            timeline.Event(now - i, "home", "Service", "Passed", token, 54, "regular")
            for i in range(1, 25)
        ],
        now,
    )
    for enabled in (True, False):
        owner.config["performance_baseline_apps"] = enabled
        a.settings_changed(owner)
        a.add(owner, a.recent[-1].copy())
        owner.reliability.drain(owner)
        assert bool(a.references) == enabled
        if enabled:
            assert a.references[token, "Passed"].typical == 54
