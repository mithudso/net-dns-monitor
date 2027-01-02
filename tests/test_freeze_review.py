"""The exact saved freeze, user-assigned labels and anonymous exports."""

import json
import time
from datetime import datetime

import AppKit
import pytest

from netdnsmonitor import freeze_tags, incident_replay, isp_pdf, observations
from netdnsmonitor.incident_timeline import Event
from tests.test_application_health import click
from tests.test_application_health import owner as owner
from tests.test_service_replay import HOME, NOW, poll
from tests.test_service_replay import timeline as timeline


def finish(owner, start):
    ctrl = owner.reliability
    activity = ctrl.activity
    # Replace the fixture's overlapping healthy polls with this exact trace.
    activity.recent.clear()
    with activity.log._db() as db, db:
        db.execute("DELETE FROM samples")
    rows = [
        poll(start + n, network="home", status="network" if n in (90, 120) else "healthy")
        for n in range(0, 151, 30)
    ]
    activity.waiting.extend(rows)
    activity.timeline.add(Event(start, "home", "Capture", "Stall marked"))
    activity.freeze = start, "home"
    activity.recap = "Earlier minute only"
    activity.end_freeze(owner, start + 150)
    ctrl.drain(owner)
    ctrl.refresh(owner, force=True)
    return owner._dashboard.pages


def test_completed_freeze_uses_final_scheduled_evidence_and_navigates_to_exact_report(owner):
    ctrl = owner.reliability
    start = time.time() - 175
    p = finish(owner, start)
    assert not p.buttons["view_freeze"].isHidden()
    summary = p.freeze_summary.stringValue()
    assert "150 s reported" in summary and "60 s measured downtime" in summary
    assert "Earlier minute" not in p.recap.stringValue()
    owner._capture_tick()
    assert not owner._freeze_review_item._menuitem.isHidden()
    # A more recent automatic capture must never retarget a completed freeze.
    ctrl.activity.timeline.save(
        [Event(start + 160, "home", "Capture", "Automatic capture")], time.time()
    )
    click(owner, "view_freeze")
    assert p.page == "history" and p.history_filters()[-1] == start
    assert "Working again" in p.history.string()
    assert not p.app_name.isHidden()
    for width in (560, 825, 1250):
        owner._dashboard.window.setContentSize_((width, 500))
        for item in (p.app_label, p.app_name, p.buttons["save_freeze_tag"]):
            assert AppKit.NSContainsRect(item.superview().bounds(), item.frame())
        assert not AppKit.NSIntersectsRect(p.app_name.frame(), p.buttons["save_freeze_tag"].frame())


def test_save_and_clear_label_updates_search_weekly_and_review_without_exporting_it(owner):
    owner.config["weekly_reports"] = True
    start = time.time() - 190
    p = finish(owner, start)
    click(owner, "view_freeze")
    click(owner, "history_preview")
    safe = p.preview.string()
    p.app_name.setStringValue_("Private Video App")
    click(owner, "save_freeze_tag")
    activity = owner.reliability.activity
    assert not p.buttons["export_pdf"].isEnabled()
    assert "Private Video App" in p.history.string()
    assert "Private Video App · 1 reported" in activity.freeze_counts
    assert "Private Video App" not in activity.weekly
    click(owner, "history_preview")
    assert p.preview.string() == safe and "Private Video App" not in safe
    assert b"Private Video App" not in isp_pdf.render(safe)
    log = observations.Log(activity.log.path)
    matches = incident_replay.read(
        log, time.time(), 1, None, None, {}, {}, preview=False, query="viDEo freeze"
    )
    assert len(matches["captures"]) == 1 and matches["captures"][0][0] == start
    assert not incident_replay.read(
        log, time.time(), 1, "away", None, {}, {}, preview=False, query="Private Video"
    )["captures"]
    p.app_name.setStringValue_("")
    click(owner, "save_freeze_tag")
    assert not activity.freeze_counts
    assert "Private Video App" not in p.history.string()
    assert not incident_replay.read(
        log, time.time(), 1, None, None, {}, {}, preview=False, query="Private Video"
    )["captures"]


def test_newer_mark_or_failed_writer_never_points_at_previous_freeze(owner):
    ctrl = owner.reliability
    start = time.time() - 260
    p = finish(owner, start)
    old, _ = ctrl.activity.freeze_review
    assert ctrl.activity.current_freeze()
    ctrl.activity.mark_during_capture(owner, start + 180)
    ctrl.drain(owner)
    assert not ctrl.activity.current_freeze()
    ctrl.activity.complete(
        owner,
        "freeze_review",
        {"freeze_summary": "stale", "freeze_tag": ((start, "home", "Stall marked"), "")},
        old,
        None,
    )
    assert not ctrl.activity.current_freeze()

    def fail(name, work, meta=None):
        assert name == "record"
        ctrl.running.add(name)
        ctrl.results.put((name, None, meta, "OperationalError"))
        return True

    ctrl._start = fail
    ctrl.activity.end_freeze(owner, start + 220)
    ctrl.drain(owner)
    ctrl.refresh(owner, force=True)
    assert p.buttons["view_freeze"].isHidden() and p.freeze_summary.isHidden()
    assert "unavailable" in ctrl.message


def test_after_readings_refresh_retained_heartbeats_once_without_new_symptom(owner):
    ctrl = owner.reliability
    activity = ctrl.activity
    start = time.time() - 250
    finish(owner, start)
    owner.history.samples.append(
        {
            "at": datetime.fromtimestamp(start + 180).astimezone().isoformat(),
            "network": "home",
            "rtt_ms": 87,
        }
    )
    activity.add(owner, poll(start + 220, network="home"))
    ctrl.drain(owner)
    assert not activity._followups
    with activity.log._db() as db:
        assert (
            db.execute(
                "SELECT count(*) FROM timeline WHERE name='Symptom' AND incident_at=?", (start,)
            ).fetchone()[0]
            == 1
        )
        beats = json.loads(
            db.execute("SELECT observations FROM marked_windows WHERE at=?", (start,)).fetchone()[0]
        )[2]
        assert any(b["rtt_ms"] == 87 for b in beats)


def test_repeated_tagged_freezes_exclude_stale_and_wrong_network_records(timeline):
    log = timeline.log
    points = [NOW - 100, NOW - 400, NOW - 8 * observations.DAY]
    timeline.save([Event(at, HOME, "Symptom", "Freeze reported") for at in points], NOW)
    incident_replay.retain(log, [], [], NOW)
    for at in points:
        freeze_tags.save(
            log, (at, HOME, "Freeze reported"), "Zoom" if at == points[0] else "zoom", NOW
        )
    assert "Zoom · 2 reported · 1 previous" in freeze_tags.summary(log, NOW)
    with pytest.raises(ValueError):
        freeze_tags.save(log, (points[0], "wrong", "Freeze reported"), "Zoom", NOW)
    with log._db() as db, db:
        db.execute("DELETE FROM timeline")
    assert not freeze_tags.summary(log, NOW)
    with pytest.raises(ValueError):
        freeze_tags.save(log, (points[0], HOME, "Freeze reported"), "Zoom", NOW)
    incident_replay.retain(log, [], [], NOW)
    with log._db() as db:
        assert not db.execute("SELECT 1 FROM freeze_apps").fetchone()


@pytest.mark.parametrize(
    "text", ["https://private.example/", "A" * 49, "/Applications/Zoom.app", "foo@bar", "a\u202eb"]
)
def test_tag_is_only_a_short_app_name(text):
    with pytest.raises(ValueError):
        freeze_tags.normalize(text)
