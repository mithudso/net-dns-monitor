"""Read-only installation, guidance, rendering and follow-up integration."""

import plistlib
import time
from types import SimpleNamespace

import AppKit
import pytest

from netdnsmonitor import inspection, observations
from netdnsmonitor.activity import repair_event
from netdnsmonitor.app import NetDnsMonitorApp
from netdnsmonitor.dashboard import DashboardWindow
from netdnsmonitor.repair_history import describe_repairs, repair_summary


def test_local_installation_distinguishes_current_duplicate_and_wrong_startup(tmp_path):
    app = tmp_path / "Net-DNS-Monitor.app"
    app.mkdir()
    alias = tmp_path / "Net-DNS-Monitor linked.app"
    alias.symlink_to(app)
    info = {"CFBundleShortVersionString": "1.4", "CFBundleVersion": "6"}
    second = tmp_path / "Net-DNS-Monitor old.app" / "Contents"
    second.mkdir(parents=True)
    (second / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "CFBundleIdentifier": "com.mitchhudson.netdnsmonitor",
                "CFBundleShortVersionString": "1.0",
                "CFBundleVersion": "1",
            }
        )
    )
    exe = app / "binary"
    exe.touch()
    jobs = [("login", tmp_path / "login"), ("service", tmp_path / "service")]
    flag = tmp_path / "enabled"
    for name, path in jobs:
        path.write_bytes(
            plistlib.dumps(
                dict(
                    Label=name,
                    ProgramArguments=[
                        str(exe if name == "login" else tmp_path / "private-argument"),
                        "secret",
                    ],
                    KeepAlive={"PathState": {str(flag): True}},
                    RunAtLoad=True,
                )
            )
        )
    flag.touch()
    text = inspection.installation_report(
        app, exe, info, "Premium", False, jobs, flag, [tmp_path], "login"
    )
    assert "Premium 1.4 (build 6)" in text and "Store build 1.0 (build 1)" in text
    assert (
        "launched this session" in text and "different or missing" in text and "Two startup" in text
    )
    assert all(x not in text for x in ("secret", "private-argument", "linked.app"))


def test_sandbox_installation_never_opens_another_application_or_agent(tmp_path):
    text = inspection.installation_report(
        tmp_path, None, {}, "App Store", True, None, None, None, None
    )
    assert "sandbox" in text and str(tmp_path) in text


def test_missing_and_unreadable_startup_are_not_treated_as_enabled(tmp_path):
    bad = tmp_path / "broken"
    bad.write_bytes(b"malformed")
    result = inspection.installation_report(
        None,
        tmp_path,
        {},
        "Source",
        False,
        [("a", bad), ("b", tmp_path / "missing")],
        None,
        [],
        None,
    )
    assert "check configuration" in result and "No enabled" in result


def test_installation_action_runs_off_main_thread_and_returns_to_dashboard(monkeypatch, tmp_path):
    owner = NetDnsMonitorApp(config_path=str(tmp_path / "none"))
    owner.reliability.summary_due = float("inf")
    window = owner._ensure_dashboard()
    monkeypatch.setattr(inspection, "check_installation", lambda *args: "Premium build 6")
    window._target.invoke_(window.pages.buttons["installation_check"])
    deadline = time.monotonic() + 5
    while "installation" in owner.reliability.running and time.monotonic() < deadline:
        owner.reliability.drain(owner)
        time.sleep(0.002)
    owner.reliability.refresh(owner, force=True)
    assert window.pages.installation.stringValue() == "Premium build 6"
    assert not window.window.isVisible()


def _guidance(network, ping, status="healthy", services=()):
    now = time.time()
    rows = [
        dict(
            at=now - 30 * i,
            cadence=30,
            status=status,
            network=network,
            rtt_ms=12,
            loss_pct=0,
            dns_ms=10,
        )
        for i in range(5, -1, -1)
    ]
    activity = SimpleNamespace(
        recent=rows, awake=True, service_key=network, service_at=now, services=services
    )
    owner = SimpleNamespace(
        reliability=SimpleNamespace(activity=activity),
        profiles=SimpleNamespace(key=network, can_check_services=lambda: True),
        config={"ping_interval_seconds": 5, "poll_interval_seconds": 30},
        capabilities=SimpleNamespace(is_app_store=network is None),
        ping_stats=dict(down=ping, at=now, network=network),
    )
    data = {"next_step": "No action needed."}
    inspection.add_guidance(owner, data)
    return data


def test_new_ping_warning_overrides_old_scores_and_stale_ping_cause_clears():
    data = _guidance("home", True)
    assert all(row[1] is None for row in data["readiness"])
    assert "Ping" in data["cause"]
    assert "Last two checks" in data["recap"]
    assert "Ping" not in _guidance("home", False, "ping")["cause"]


def test_store_service_failure_can_explain_a_healthy_link():
    data = _guidance(None, False, services=[{"ok": False, "stage": "TLS"}])
    assert "Comparisons are paused" in data["recap"]
    assert "Service" in data["cause"] and "TLS" in data["reasoning"]


def test_expanded_details_fit_and_replay_selection_invalidates_preview():
    actions = []
    window = DashboardWindow(on_action=actions.append)
    p = window.pages
    data = _guidance("home", False)
    data.update(
        installation="Local check completed",
        captures=[(10.0, "Marked stall"), (20.0, "DNS")],
        actions=["export_pdf"],
    )
    window.set_overview(data)
    for name in ("toggle_readiness", "toggle_reasoning"):
        window._target.invoke_(p.buttons[name])
    assert "confidence" in p.cause.stringValue() and not p.rating_detail.isHidden()
    for width in (560, 825, 1250):
        window.window.setContentSize_((width, 500))
        for child in p.overview.subviews():
            if not child.isHidden():
                assert AppKit.NSContainsRect(p.overview.bounds(), child.frame())
    p.query.setStringValue_("prior search")
    p.replay.selectItemAtIndex_(1)
    window._target.invoke_(p.replay)
    assert window.history_filters() == ("", "week", None, 10.0)
    window._target.invoke_(p.buttons["history_preview"])
    window.set_overview({"preview": "reviewed text", "preview_filters": window.history_filters()})
    assert p.buttons["export_pdf"].isEnabled()
    p.replay.selectItemAtIndex_(2)
    window._target.invoke_(p.replay)
    assert not p.buttons["export_pdf"].isEnabled()
    assert "reviewed text" not in p.preview.string()
    p.query.setStringValue_("new search")
    p.host.controlTextDidChange_(None)
    assert window.history_filters() == ("new search", "week")
    window.set_overview(
        {"preview_filters": ("", "week", None, 20.0), "preview": "stale", "captures": []}
    )
    assert p.replay.isEnabled() and "stale" not in p.preview.string()


def test_graph_images_are_reused_until_the_measured_series_changes(monkeypatch):
    from netdnsmonitor import graphs

    calls = []
    draw = graphs.render_series_graph

    def render(values, **kw):
        calls.append(kw["title"])
        return draw(values, **kw)

    monkeypatch.setattr(graphs, "render_series_graph", render)
    window = DashboardWindow(on_action=lambda _: None)
    data = {"rtt_ms": [10]}
    window.set_graphs(data)
    for _ in range(10):
        window.set_graphs(data)
    assert len(calls) == 3
    data["rtt_ms"].append(12)
    window.set_graphs(data)
    assert len(calls) == 4


def _row(at, status="healthy", key="a", event=""):
    return dict(at=at, status=status, network=key, cadence=30, event=event)


def _event(name):
    return repair_event({"ladder_results": [dict(name=name, kind="repair", outcome="ok")]})


@pytest.mark.parametrize(
    "barrier",
    [
        _row(30, key="b"),
        _row(30, "sleep"),
        _row(30, "unknown"),
        _row(30, event=_event("renew_dhcp_lease")),
        _row(90),
    ],
)
def test_repairs_need_two_adjacent_checks_on_same_network(barrier):
    rows = [_row(0, "dns", event=_event("flush_dns_cache")), barrier, _row(120), _row(150)]
    text = describe_repairs(rows, 150, {"a": "Home"})["a"]
    assert "Home · DNS flush · 0 followed by recovery" in text and "1 incomplete" in text


def test_repair_summary_distinguishes_recovery_missing_and_failed_checks():
    rows = [
        _row(0, "dns", event=_event("flush_dns_cache")),
        _row(30),
        _row(60),
        _row(90, "network", "b", _event("custom-private-name")),
    ]
    rows.extend(_row(t, "network", "b") for t in range(120, 391, 30))
    groups = describe_repairs(rows, 390, {"a": "Home", "b": "Office"})
    assert "1 followed by recovery" in groups["a"] and "Office" not in groups["a"]
    assert "1 without confirmed recovery" in groups["b"] and "Home" not in groups["b"]
    assert "custom-private-name" not in repr(groups)
    assert "cannot establish" in repair_summary(groups, None)
    assert "No recorded" in repair_summary(groups, "missing")
    assert not describe_repairs(rows, 31 * observations.DAY, {})
