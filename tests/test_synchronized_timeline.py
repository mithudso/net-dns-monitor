"""Exercise the native timeline with local synthetic observations only."""

from datetime import date, datetime, time
from types import SimpleNamespace

import AppKit
import pytest

from netdnsmonitor import observations, replay
from netdnsmonitor.activity_chart import HEIGHT, LEFT, RIGHT, Activity
from netdnsmonitor.dashboard import DashboardWindow
from netdnsmonitor.incident_timeline import Event


def _poll(at, **fields):
    return (
        dict(
            at=at,
            network="a",
            status="healthy",
            cadence=30,
            signal=-62,
            rtt_ms=22,
            loss_pct=1,
            dns_ms=16,
        )
        | fields
    )


def _event(at, result="TLS failed", network="a", token="t", kind="regular"):
    return Event(at, network, "Service", result, token, sample_kind=kind)


def test_saved_polls_without_event_text_preserve_repair_comparison(tmp_path):
    log = observations.Log(tmp_path / "archive.sqlite3")
    log.append([_poll(100, status="dns"), _poll(130, event="Repair · DNS flush"), _poll(160)])
    rows = log.read(160)
    assert "Before → after · dns → healthy" in replay.compare(rows)
    assert replay.compare(rows[-1:]) == "No recent repair attempt to compare."


@pytest.fixture
def timeline():
    window = DashboardWindow(on_action=lambda _: None)
    at = datetime.combine(date.today(), time(12)).timestamp()
    rows = [
        _poll(at - 90),
        _poll(at - 60, event="Repair · 1 attempted · recheck unknown"),
        _poll(at - 49, network="b"),
        _poll(at - 30),
        _poll(at),
    ]
    data = dict(
        aliases={"t": "Teams", "z": "Zoom"},
        labels={"a": "Home", "b": "Guest"},
        revision=(1, 2, 3),
        events=[
            _event(at - 60.5),
            _event(at - 48, network="b", token="z"),
            _event(at - 29),
            _event(at - 29, "DNS failed", token="z", kind="diagnostic"),
            _event(at, "Passed"),
        ],
    )
    window.set_overview(dict(samples=rows, sample_revision=1, review_data=data))
    window.show_page("history")
    return window, at, rows, data


def test_focus_is_precise_and_preserves_review_and_search(timeline):
    window, at, _, _ = timeline
    pages = window.pages
    pages.health.tabs.setSelectedSegment_(2)
    filters = window.history_filters()
    assert pages.health.focus_incident(at - 29, "a")
    assert window.history_filters() == filters
    assert pages.health.tabs.selectedSegment() == 0
    assert pages.activity.zoom.selectedSegment() == 0
    assert pages.activity.interval == (at - 329, at + 271)
    assert pages.activity.activity.at == at - 29
    text = pages.activity.readout.stringValue()
    assert "Teams · TLS failed" in text and "Zoom · Diagnostic · DNS failed" in text
    assert "Previous connection check" in text
    assert "Wi-Fi -62 dBm" in text and "Loss 1 %" in text and "DNS 16 ms" in text
    assert text in pages.activity.image.accessibilityLabel()
    assert "Selected reading" in pages.health.view.string()
    assert not pages.health.focus_incident(at - 3600)
    assert not pages.health.focus_incident(float("nan"))
    assert pages.activity.activity.at == at - 29


def test_network_changes_do_not_leak_markers_or_cross_a_measurement_gap(timeline):
    window, at, _, _ = timeline
    pages = window.pages
    pages.health.network.selectItemAtIndex_(1)
    window._target.invoke_(pages.health.network)
    model = pages.activity.activity
    assert model.failure_times == [at - 60.5, at - 29]
    assert model.repair_times == [at - 60]
    assert not model.rows[2].connects_to(model.rows[1])
    assert not pages.health.focus_incident(at - 48, "b")
    window._target.invoke_(pages.buttons["activity_previous"])
    assert model.at == at - 29
    window._target.invoke_(pages.buttons["activity_previous"])
    assert "Repair · 1 attempted" in pages.activity.readout.stringValue()
    window._target.invoke_(pages.buttons["activity_previous"])
    assert model.at == at - 60.5
    window._target.invoke_(pages.buttons["activity_latest"])
    assert model.at == at and pages.activity.follow


def test_native_click_takes_priority_over_nearby_poll_and_drag_reuses_plot(timeline):
    window, at, _, _ = timeline
    panel = window.pages.activity
    view = panel.image
    start, end = panel.interval
    width = view.bounds().size.width
    base = view.image()
    x = LEFT + (at - 60 - start) / (end - start) * (width - LEFT - RIGHT)
    for y, expected in ((70, at - 60.5), (51, at - 60)):
        point = view.convertPoint_toView_((x, y), None)
        event = SimpleNamespace(locationInWindow=lambda pos=point: pos)
        callback = view.mouseDown_ if y == 70 else view.mouseDragged_
        callback(event)
        assert panel.activity.at == expected
        assert view.image() == base
        assert panel.slider.doubleValue() == pytest.approx((expected - start) / (end - start))
    image = AppKit.NSImage.alloc().initWithSize_(view.bounds().size)
    image.lockFocus()
    try:
        view.drawRect_(view.bounds())
    finally:
        image.unlockFocus()
    assert image.size().height == HEIGHT
    assert image.TIFFRepresentation()
    assert not window.window.isVisible()


def test_service_only_update_invalidates_markers_without_rebuilding_poll_samples(timeline):
    window, at, rows, data = timeline
    panel = window.pages.activity
    model = panel.activity
    original = panel.image.image()
    events = list(data["events"]) + [_event(at + 1, "Passed")]
    for rev, result in enumerate(("Passed", "HTTP failed · 503"), start=3):
        events.append(_event(at + rev, result))
        window.set_overview(
            dict(
                samples=rows,
                sample_revision=1,
                review_data=dict(data, events=events, revision=(1, rev, 3)),
            )
        )
        assert panel.activity is model
        if rev == 3:
            assert panel.image.image() == original
    assert panel.image.image() != original
    assert model.at == at + 4
    assert "HTTP failed · 503" in panel.readout.stringValue()


def test_service_only_day_has_a_selectable_marker_without_inventing_a_poll():
    window = DashboardWindow(on_action=lambda _: None)
    at = datetime.combine(date.today(), time(11)).timestamp()
    data = dict(
        events=[
            _event(at),
            _event(at + 1, "unknown failed"),
            _event(at + 2, "Paused · VPN unconfirmed"),
            _event(at + 3, "Unmeasured"),
        ],
    )
    window.set_overview(dict(samples=[], review_data=data))
    panel = window.pages.activity
    window._target.invoke_(panel.cells[-1])
    assert panel.activity.times == [] and panel.activity.moments == [at]
    assert panel.slider.isEnabled() and panel.cells[-1].isEnabled()
    assert "Failed application check" in panel.cells[-1].accessibilityLabel()
    assert "No connection reading" in panel.readout.stringValue()
    assert "Custom service · TLS failed" in panel.readout.stringValue()
    assert panel.zoom.selectedSegment() == 2


def test_day_zoom_excludes_failure_at_next_midnight():
    midnight = datetime.combine(date.today(), time()).timestamp()
    model = Activity([_poll(midnight - 40), _poll(midnight + 1)])
    model.set_failures([_event(midnight - 1), _event(midnight)], {}, {}, None)
    model.select(midnight - 40)
    assert model.snap(midnight, model.interval(2)) == midnight - 1


@pytest.mark.parametrize("signal", [0, 10, -128, True, float("nan"), None])
def test_signal_missing_or_unknown_path_remains_unmeasured(signal):
    model = Activity([_poll(0, network=None), _poll(30, network=None, signal=signal)])
    previous, current = model.rows
    assert not current.connects_to(previous)
    assert "Wi-Fi —" in current.describe()
    assert current.measurements() == (22, 1, 16, None)
