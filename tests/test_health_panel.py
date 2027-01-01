"""Offscreen checks for the four History views and retained local reports."""

import time

import AppKit
import pytest

from netdnsmonitor import incident_timeline as history
from netdnsmonitor import observations, replay, ui_style
from netdnsmonitor.dashboard import DashboardWindow
from netdnsmonitor.health_panel import scoped_rows


def test_list_chart_network_scope_and_weekly_report_move_independently():
    actions = []
    window = DashboardWindow(on_action=actions.append)
    pages = window.pages
    panel = pages.health
    now = time.time()
    rows = [
        {"at": now - 45, "network": "a", "status": "healthy"},
        {"at": now - 30, "network": "b", "status": "dns"},
        {"at": now, "network": "a", "status": "healthy"},
    ]
    events = [
        history.Event(now - 44, "a", "Service", "TCP failed", "t"),
        history.Event(now - 34, "a", "Service", "Passed", "t", 80),
    ]
    data = dict(
        labels={"a": "Home", "b": "Office"},
        events=events,
        aliases={"t": "Teams", "z": "Zoom"},
        revision=(1, 2, 3),
        comparison="Two local networks",
        weekly="Report for last week",
        stats={"t": dict(passed=1, total=2, unknown=0, points=[None] * 167 + [80])},
    )
    window.set_overview(
        dict(samples=rows, sample_revision=1, review_data=data, actions=["mark_stall"])
    )
    window._target.invoke_(pages.buttons["mark_stall"])
    assert actions == ["mark_stall"]
    assert "DNS interruption" in panel.view.string()
    assert "Responding again" in panel.view.string()
    panel.tabs.setSelectedSegment_(1)
    window._target.invoke_(panel.tabs)
    assert "1 failed" in panel.view.string()
    assert "All networks" in panel.view.string()
    assert "80 ms in 1 measured hour" in panel.view.string()
    assert not panel.chart.isHidden() and panel.chart.image()
    assert not ui_style.controls_without_tip(AppKit, pages.timeline)
    panel.service.selectItemAtIndex_(1)
    window._target.invoke_(panel.service)
    assert panel.chart.isHidden()
    panel.network.selectItemAtIndex_(1)
    window._target.invoke_(panel.network)
    assert "1 failed" not in panel.view.string()
    assert pages.history_filters() == ("", "week", "a")
    assert pages.activity.activity.times == [now - 45, now]
    for tab, text in [(2, "Two local networks"), (3, "Report for last week"), (0, "Teams")]:
        panel.tabs.setSelectedSegment_(tab)
        window._target.invoke_(panel.tabs)
        assert text in panel.view.string()
    assert "DNS interruption" not in panel.view.string()
    assert scoped_rows(rows, "a")[0]["cadence"] == 0
    assert "cadence" not in rows[0]
    past = [dict(r, at=9000 + i * 30, cadence=30, event="") for i, r in enumerate(rows)]
    assert {r["network"] for r in observations.compact(past, 18000)} == {"a", "b"}


def test_weekly_reports_replace_same_week_and_remove_expired_rows(tmp_path):
    log = observations.Log(tmp_path / "data.db")
    now = time.time()
    for age, report in [(65, "expired"), (7, "previous"), (0, "superseded"), (0, "fresh")]:
        text = history.weekly_snapshot(log, now - age * observations.DAY, report)
    assert "expired" not in text and "superseded" not in text
    assert text.index("fresh") < text.index("previous")


@pytest.mark.parametrize("status", ["degraded", "dns", "network"])
def test_recovery_from_dns_and_address_problems_is_visible(status):
    rows = [
        dict(at=100, status=status, network="a", cadence=30),
        dict(at=130, status="healthy", network="a", cadence=30),
    ]
    assert "Checks passed again" in replay.recap(rows, [], 135)


def test_previous_week_service_changes_survive_a_full_day_of_success(tmp_path):
    log = observations.Log(tmp_path / "data.db")
    timeline = history.Timeline(log)
    now = time.time()
    events = [history.Event(now - 2 * observations.DAY, "a", "Service", "DNS failed", "t")]
    events += [history.Event(now - i, "a", "Service", "Passed", "t") for i in range(9000, 0, -1)]
    restored = timeline.save(events, now, reload=True)
    changes = history.describe_history([], restored, {"t": "Teams"}, None, {})
    assert len(changes) == 2
    assert "DNS failed" in changes[0][1] and "Responding again" in changes[1][1]
