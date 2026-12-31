"""Build the native dashboard offscreen. All inputs are synthetic readings."""

import AppKit
import pytest

from netdnsmonitor.dashboard import DashboardWindow


@pytest.fixture
def dashboard():
    actions = []
    return DashboardWindow(on_action=actions.append), actions


def invoke(dashboard, control):
    dashboard._target.invoke_(control)


def test_overview_starts_unknown_and_accepts_independent_updates(dashboard):
    window, _ = dashboard
    pages = window.pages
    assert window.current_page == "overview"
    assert "Waiting" in pages.headline.stringValue()
    window.set_overview(
        {
            "headline": "DNS did not answer",
            "confidence": "Moderate",
            "evidence": "External connection succeeded.",
            "next_step": "Try the configured resolver.",
            "network": [("Internet", "Reachable"), ("DNS", "No answer")],
            "details": "Latency 18 ms",
            "fleet": "desk-7 • silent",
        }
    )
    window.set_overview({"updated": "Just now"})
    assert pages.headline.stringValue() == "DNS did not answer"
    assert "Moderate" in pages.confidence.stringValue()
    assert "External" in pages.evidence.stringValue()
    assert "resolver" in pages.next_step.stringValue()
    assert "Latency" in pages.details.string()
    assert "silent" in pages.fleet.string()
    assert not pages.fleet.enclosingScrollView().isHidden()
    assert not pages.details.isEditable()
    assert not window.window.isVisible()


def test_history_actions_are_bound_to_the_reviewed_filters(dashboard):
    window, seen = dashboard
    pages = window.pages
    assert window.history_filters() == ("", "week")
    pages.navigation.setSelectedSegment_(1)
    invoke(window, pages.navigation)
    assert window.current_page == "history"
    assert seen == ["history_refresh"]
    pages.query.setStringValue_("office")
    pages.period.setSelectedSegment_(2)
    invoke(window, pages.period)
    assert window.history_filters() == ("office", "month")
    assert seen[-1] == "history_refresh"
    export = pages.buttons["history_export"]
    assert not export.isEnabled()
    invoke(window, export)
    assert "history_export" not in seen
    window.set_overview({"history": "Two outages"})
    assert pages.history.string() == "Two outages"
    invoke(window, pages.buttons["history_preview"])
    assert seen[-1] == "history_preview"
    window.set_overview({"preview": "Redacted text", "preview_filters": ("office", "month")})
    assert pages.preview.string() == "Redacted text"
    assert not pages.preview.isEditable()
    assert export.isEnabled()
    invoke(window, export)
    assert seen[-1] == "history_export"
    pages.query.setStringValue_("school")
    invoke(window, export)
    assert seen.count("history_export") == 1
    pages.host.controlTextDidChange_(None)
    assert not export.isEnabled()
    assert "Redacted text" not in pages.preview.string()
    window.set_overview({"preview": "Stale", "preview_filters": ("office", "month")})
    assert "Stale" not in pages.preview.string()
    assert not export.isEnabled()


def test_history_daily_and_preview_invalidation(dashboard):
    window, seen = dashboard
    window.show_page("history")
    pages = window.pages
    pages.period.setSelectedSegment_(0)
    invoke(window, pages.period)
    assert window.history_filters() == ("", "day")
    invoke(window, pages.buttons["history_preview"])
    window.set_overview({"preview": "Current"})
    assert pages.buttons["history_export"].isEnabled()
    invoke(window, pages.query)
    assert seen[-1] == "history_refresh"
    assert not pages.buttons["history_export"].isEnabled()


def test_optional_actions_only_when_offered(dashboard):
    window, seen = dashboard
    buttons = window.pages.buttons
    optional = [
        "approve_repair",
        "rollback",
        "performance_check",
        "check_updates",
        "insights",
        "setup_done",
    ]
    for name in optional:
        assert buttons[name].isHidden()
        invoke(window, buttons[name])
    assert seen == []
    window.set_overview({"actions": optional, "first_run": True})
    for name in optional:
        assert not buttons[name].isHidden()
        invoke(window, buttons[name])
    invoke(window, buttons["setup_check"])
    invoke(window, buttons["open_settings"])
    assert seen == optional + ["setup_check", "open_settings"]
    window.set_overview({"actions": [], "first_run": False})
    assert all(buttons[name].isHidden() for name in optional)


def test_no_fleet_or_update_link_by_default_in_reduced_build():
    window = DashboardWindow(on_action=lambda action: None, actions=[], log_column=False)
    assert window.pages.fleet.enclosingScrollView().isHidden()
    assert window.pages.buttons["check_updates"].isHidden()
    assert window.pages.buttons["open_settings"].isHidden()


def test_content_remains_reachable_at_small_sizes(dashboard):
    window, _ = dashboard
    pages = window.pages
    window.set_overview(
        {
            "first_run": True,
            "headline": "Network changing " * 6,
            "evidence": "The probes were incomplete. " * 12,
            "next_step": "Wait for a new reading.",
            "network": [("This Mac", "Unknown"), ("Gateway", "Unknown"), ("Resolver", "Unknown")],
            "actions": [
                "setup_done",
                "approve_repair",
                "rollback",
                "performance_check",
                "insights",
                "check_updates",
            ],
            "fleet": "Offline",
        }
    )
    for size in [(620, 410), (1300, 850), (720, 550)]:
        window.window.setContentSize_(size)
        for name, scroll in pages.scrolls.items():
            window.show_page(name)
            assert not scroll.isHidden()
            assert all(s.isHidden() for key, s in pages.scrolls.items() if key != name)
            assert AppKit.NSContainsRect(pages.host.bounds(), scroll.frame())
            doc = scroll.documentView()
            for view in doc.subviews():
                if not view.isHidden():
                    assert AppKit.NSContainsRect(doc.bounds(), view.frame()), (
                        name,
                        view.frame(),
                        doc.bounds(),
                    )
            if size[1] <= 410:
                assert scroll.hasVerticalScroller()
                assert doc.bounds().size.height > scroll.contentSize().height
        stats = window.stats_view.enclosingScrollView().frame()
        log = window.log_view.enclosingScrollView().frame()
        if size[0] < 1000:
            assert AppKit.NSMaxY(log) < AppKit.NSMinY(stats)
        else:
            assert AppKit.NSMinX(log) >= AppKit.NSMaxX(stats)


def test_dashboard_accessibility_labels(dashboard):
    window, _ = dashboard
    pages = window.pages
    for control in [
        pages.query,
        pages.period,
        pages.navigation,
        pages.preview,
        pages.history,
        pages.details,
        pages.fleet,
        window.stats_view,
        window.output_view,
        window.log_search_field,
        window.log_view,
        *pages.buttons.values(),
        *window.graph_views.values(),
    ]:
        assert control.accessibilityLabel()


def test_history_callback_failure_is_visible_without_leaking_its_text(capsys):
    def failed(action):
        raise OSError("synthetic private detail")

    window = DashboardWindow(on_action=failed)
    window.show_page("history")
    pages = window.pages
    invoke(window, pages.buttons["history_preview"])
    assert "OSError" in pages.history_status.stringValue()
    assert "synthetic private" not in pages.history_status.stringValue()
    assert "Preparing" not in pages.preview.string()
    assert not pages.buttons["history_export"].isEnabled()


def test_stale_history_response_cannot_overwrite_current_rows_or_status(dashboard):
    window, _ = dashboard
    window.show_page("history")
    pages = window.pages
    window.set_overview({"history": "Current", "history_status": "Available"})
    window.set_overview(
        {
            "history": "Stale",
            "history_status": "Stale",
            "preview": "Stale",
            "preview_filters": ("old", "month"),
        }
    )
    assert pages.history.string() == "Current"
    assert pages.history_status.stringValue() == "Available"


def test_legacy_scrollbars_fit_wide_and_narrow_diagnostics(dashboard):
    window, _ = dashboard
    pages = window.pages
    for scroll in pages.scrolls.values():
        scroll.setScrollerStyle_(AppKit.NSScrollerStyleLegacy)
    for size in ((560, 360), (970, 600), (1360, 740)):
        window.window.setContentSize_(size)
        window.show_page("diagnostics")
        for key in ("overview", "history"):
            scroll = pages.scrolls[key]
            assert scroll.documentView().bounds().size.width <= scroll.contentSize().width
        log = window.log_view.enclosingScrollView()
        # Scaling the log frame can round its right edge by one floating-point step.
        assert AppKit.NSMaxX(log.frame()) == pytest.approx(
            pages.diagnostics.bounds().size.width, rel=0, abs=1e-12
        )
        assert AppKit.NSMaxX(log.frame()) >= size[0] - 50
