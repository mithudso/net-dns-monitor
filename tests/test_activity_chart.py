"""Offscreen native checks with recorded data and no live monitor."""

from datetime import date, datetime, time

import AppKit
import pytest

from netdnsmonitor.activity_chart import Activity, render
from netdnsmonitor.dashboard import DashboardWindow
from netdnsmonitor.overview import RECOVERY
from netdnsmonitor.ui_style import controls_without_tip


def reading(at, status="healthy", **more):
    return dict(at=at, status=status, rtt_ms=24, dns_ms=9, loss_pct=0) | more


def today():
    return datetime.combine(date.today(), time(12)).timestamp()


@pytest.fixture
def pages():
    actions = []
    window = DashboardWindow(on_action=actions.append)
    at = today()
    rows = [
        reading(at - 86400, "sleep", event="Sleep"),
        reading(at - 150),
        reading(at - 120, "dns", event="DNS failed", rtt_ms=None, dns_ms=None),
        reading(at - 90, "dns", rtt_ms=41),
        reading(at - 60, event="Recovery"),
        reading(at - 30),
        reading(at),
    ]
    window.set_overview(
        dict(
            samples=rows,
            sample_revision=1,
            actions=["what_happened", "profile_private", "profile_trust", *RECOVERY, "export_pdf"],
        )
    )
    return window, window.pages, actions, rows


def test_calendar_keeps_worst_state_and_latest_sample():
    t = today()
    model = Activity([reading(t + 60), reading(t, "network"), reading(t + 30, "degraded")])
    assert model.times == [t, t + 30, t + 60]
    assert model.rows[model.days[date.today()]].status == "network"
    assert model.selected == 2
    assert model.adjacent(-1) == 1
    assert model.adjacent(1) is None
    assert model.closest(t + 100) == 2
    assert model.closest(t - 100) == 0
    assert model.closest(t + 34) == 1
    assert model.closest(t + 56) == 2


def test_bad_samples_are_skipped_and_missing_metrics_remain_unknown():
    rows = [
        {},
        None,
        reading(float("nan")),
        reading(float("inf")),
        reading(-1),
        reading(True),
        reading(1, "unrecognized", rtt_ms=-1, loss_pct=101, dns_ms=float("nan")),
    ]
    model = Activity(rows)
    assert len(model.rows) == 1
    assert model.rows[0].status == "unknown"
    assert model.rows[0].values == (None, None, None)
    assert "Unknown" in model.rows[0].describe()
    assert "Latency —" in model.rows[0].describe()
    assert "nan" not in model.rows[0].describe()


@pytest.mark.parametrize(
    ("status", "at", "network", "connects"),
    [
        ("healthy", 30, "home", True),
        ("degraded", 45, "home", True),
        ("healthy", 60, "home", False),
        ("healthy", 30, "hotel", False),
        ("unknown", 30, "home", False),
        ("sleep", 30, "home", False),
    ],
)
def test_chart_does_not_draw_across_unobserved_time_or_changed_networks(
    status, at, network, connects
):
    a, b = Activity([reading(0, network="home"), reading(at, status, network=network)]).rows
    assert b.connects_to(a) == connects
    assert not b.connects_to(None)
    assert "home" not in b.describe()


def test_calendar_day_does_not_include_next_midnight():
    t = datetime.combine(date.today(), time()).timestamp()
    model = Activity([reading(t - 1, "network"), reading(t)])
    model.selected = 0
    bounds = model.interval(2)
    assert bounds[1] == t
    assert model.window_stop(bounds) == 1


def test_calendar_selects_day_and_preserves_incident_filters(pages):
    window, p, seen, rows = pages
    window.show_page("history")
    p.query.setStringValue_("home")
    p.period.setSelectedSegment_(1)
    p.action("history_preview")
    window.set_overview({"preview": "reviewed"})
    panel = p.activity
    assert not panel.cells[0].isEnabled()
    assert panel.cells[-1].isEnabled()
    assert "DNS failure" in panel.cells[-1].accessibilityLabel()
    assert "Asleep" in panel.cells[-2].toolTip()
    window._target.invoke_(panel.cells[-1])
    assert panel.zoom.selectedSegment() == 2
    assert panel.activity.times[panel.activity.selected] == rows[3]["at"]
    assert "41 ms" in panel.readout.stringValue()
    assert panel.tiles[-1].borderWidth() == 2
    window._target.invoke_(panel.cells[-2])
    assert "Asleep" in panel.readout.stringValue()
    assert panel.tiles[-2].borderWidth() == 2
    assert panel.tiles[-1].borderWidth() == 0
    assert window.history_filters() == ("home", "week")
    assert p.preview.string() == "reviewed"
    assert seen == ["history_refresh"]


def test_timeline_navigation_preserves_selected_event_across_refresh(pages):
    window, p, seen, rows = pages
    panel = p.activity
    before = panel.image.image()
    window._target.invoke_(p.buttons["activity_previous"])
    assert "Recovery" in panel.readout.stringValue()
    window._target.invoke_(p.buttons["activity_previous"])
    assert "DNS failed" in panel.readout.stringValue()
    window._target.invoke_(p.buttons["activity_next"])
    assert "Recovery" in panel.readout.stringValue()
    assert panel.image.image() != before
    window.set_overview(
        {"samples": rows + [reading(today() + 30, rtt_ms=66)], "sample_revision": 2}
    )
    assert "Recovery" in panel.readout.stringValue()
    window._target.invoke_(p.buttons["activity_latest"])
    assert "66 ms" in panel.readout.stringValue()
    assert not p.buttons["activity_latest"].isEnabled()
    assert seen == []


def test_timeline_slider_and_metric_overlay_stay_in_window(pages):
    window, p, seen, rows = pages
    panel = p.activity
    panel.zoom.setSelectedSegment_(0)
    window._target.invoke_(panel.zoom)
    start, end = panel.interval
    assert end - start == 600
    panel.slider.setDoubleValue_(0)
    window._target.invoke_(panel.slider)
    assert panel.activity.selected == 1
    panel.slider.setDoubleValue_(0.8)
    window._target.invoke_(panel.slider)
    assert panel.activity.selected == 2
    assert "DNS failed" in panel.image.accessibilityLabel()
    assert not panel.follow
    old = panel.image.image()
    panel.metric.setSelectedSegment_(1)
    window._target.invoke_(panel.metric)
    assert old != panel.image.image()
    assert panel.interval == (start, end)
    assert seen == []


def test_chart_rendering_covers_empty_windows_and_sparse_readings():
    for model in (Activity([]), Activity([reading(1), reading(2, "sleep"), reading(3, "network")])):
        frame = render(model, (0, 4), 1, 504, 138)
        assert frame.size() == (504, 138)
        rep = AppKit.NSBitmapImageRep.imageRepWithData_(frame.TIFFRepresentation())
        assert rep is not None


def test_pdf_uses_current_review_and_capability(pages):
    window, p, seen, _ = pages
    pdf = p.buttons["export_pdf"]
    assert not pdf.isHidden() and not pdf.isEnabled()
    window._target.invoke_(pdf)
    assert seen == []
    window._target.invoke_(p.buttons["history_preview"])
    window.set_overview({"preview": "Reviewed", "preview_filters": ("", "week")})
    assert pdf.isEnabled()
    window._target.invoke_(pdf)
    assert seen == ["history_preview", "export_pdf"]
    p.query.setStringValue_("changed")
    window._target.invoke_(pdf)
    assert not pdf.isEnabled()
    window.set_overview({"actions": []})
    assert pdf.isHidden()
    assert seen == ["history_preview", "export_pdf"]


def test_setup_and_recap_actions_follow_controller_availability(pages):
    window, p, seen, _ = pages
    window.set_overview(
        {
            "first_run": True,
            "services": "Website responded",
            "profile_status": "Local only",
            "forecast": "Latency rose.",
            "recap": "No outage observed.",
        }
    )
    assert p.services.stringValue() == "Website responded"
    assert p.forecast.stringValue() == "Latency rose."
    assert p.recap.stringValue() == "No outage observed."
    assert p.profile_status.stringValue() == "Local only"
    for action in ["profile_trust", "profile_private", *RECOVERY, "what_happened"]:
        assert not p.buttons[action].isHidden()
        window._target.invoke_(p.buttons[action])
    assert seen == ["profile_trust", "profile_private", *RECOVERY, "what_happened"]
    window.set_overview({"actions": [], "forecast": "", "services": "", "first_run": False})
    assert p.forecast.isHidden() and p.services.isHidden()
    assert p.mode_title.isHidden()
    for action in RECOVERY:
        assert p.buttons[action].isHidden()
        assert p.action(action) is None
    window.show_page("history")
    window.select_overview()
    assert window.current_page == "overview"
    assert p.overview.visibleRect().origin.y == pytest.approx(0)


def test_collapsible_cards_retain_current_data(pages):
    window, p, seen, _ = pages
    window.set_overview({"comparisons": "Before 20 ms · After 10 ms"})
    assert not p.buttons["toggle_comparisons"].isHidden()
    assert p.comparisons.isHidden()
    window._target.invoke_(p.buttons["toggle_comparisons"])
    assert not p.comparisons.isHidden()
    for key, view in [("toggle_advice", p.next_step), ("toggle_evidence", p.evidence)]:
        window._target.invoke_(p.buttons[key])
        assert view.isHidden()
        window.set_overview({"evidence": "New evidence", "next_step": "New advice"})
        assert view.isHidden()
        window._target.invoke_(p.buttons[key])
        assert view.stringValue().startswith("New")
        assert not view.isHidden()
    window.set_overview({"comparisons": ""})
    assert p.comparisons.isHidden() and p.buttons["toggle_comparisons"].isHidden()
    assert seen == []


def test_path_context_and_layout_with_all_controls(pages):
    window, p, _, _ = pages
    window.set_overview(
        {
            "network": [
                ("This Mac", "Ping answered"),
                ("LAN peers", "Signed"),
                ("Wi-Fi / link", "No reading"),
                ("Router / LAN target", None),
                ("Internet", "Passed"),
                ("DNS", "Failed"),
                ("Applications", "No reading"),
                ("Backup", "Available"),
            ],
            "services": "Service name and response time " * 12,
            "profile_status": "Network identity unknown",
            "first_run": True,
            "comparisons": "Before 20 ms after 10 ms",
            "forecast": "Four worsening measurements.",
        }
    )
    assert len(p.nodes) == 6
    assert "Backup" in p.auxiliary.stringValue()
    assert "LAN peers" in p.auxiliary.stringValue()
    assert p.nodes[2][2].stringValue() == "Not measured"
    for w in (560, 840, 974, 1260):
        window.window.setContentSize_((w, 400))
        for doc in (p.timeline, p.overview):
            for view in doc.subviews():
                if not view.isHidden():
                    assert AppKit.NSContainsRect(doc.bounds(), view.frame()), (
                        w,
                        view,
                        doc.bounds(),
                    )
        assert controls_without_tip(AppKit, p.host) == []
        assert all(item.accessibilityLabel() for item in p.buttons.values())
    assert not window.window.isVisible()


@pytest.mark.parametrize("fallback", [False, True])
def test_native_controller_recap_and_first_run_with_offline_observations(
    tmp_path, monkeypatch, fallback
):
    import time as clock

    from netdnsmonitor import app, ui_style
    from netdnsmonitor.observations import reading as observation

    if fallback:
        monkeypatch.setattr(ui_style, "glass_available", lambda _: False)
    controller = app.NetDnsMonitorApp(config_path=str(tmp_path / "none"))
    window = controller._ensure_dashboard()
    assert not window.window.isVisible()
    if fallback:
        assert window.glass_kind == "vibrancy"
    controller.reliability.summary_due = float("inf")
    active = controller.reliability.activity
    stamp = clock.time()
    for i in (2, 1, 0):
        active.recent.append(
            observation(
                stamp - 30 * i,
                30,
                {"external_reachable": True, "dns_ok": i != 1},
                {"rtt_ms": 18, "loss_pct": 0},
                {},
                confirmed=i == 1,
            )
        )
    active._refresh_chart(stamp)
    controller.reliability.refresh(controller, force=True)
    pages = window.pages
    assert pages.first_run
    assert "setup" in pages.setup.stringValue().lower()
    assert not pages.buttons["what_happened"].isHidden()
    assert not pages.buttons["export_pdf"].isHidden()
    assert not pages.buttons["export_pdf"].isEnabled()
    assert len(pages.nodes) == 6
    assert len(pages.activity.activity.rows) == 3
    window.show_page("diagnostics")
    controller.handle_dashboard_action("what_happened")
    controller.reliability.refresh(controller, force=True)
    assert window.current_page == "overview"
    assert "DNS" in pages.recap.stringValue()
    assert "18" in pages.recap.stringValue()
    assert not pages.recap.isHidden()
    assert not window.window.isVisible()


def test_instructions_keep_readable_dynamic_label_ink(pages):
    _, p, _, _ = pages
    # Fading a resolved NSColor freezes its appearance. Keep the semantic
    # foreground so switching from Dark Aqua to Aqua still changes the ink.
    for label in (
        p.updated,
        p.activity.caption,
        p.activity.legend,
        p.activity.key,
        *p.activity.weekdays,
    ):
        assert label.textColor() == AppKit.NSColor.labelColor()
        assert label.alphaValue() >= 0.75
