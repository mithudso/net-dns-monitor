"""Scheduled application patterns and separate, user-reported durations."""

import json
import time
from dataclasses import asdict

import pytest

from netdnsmonitor import incident_replay, observations
from netdnsmonitor import incident_timeline as timeline
from netdnsmonitor.weekly_applications import report
from tests.test_application_health import owner as owner

NOW = 50 * observations.DAY
AT = NOW - 600
WEEK = 7 * observations.DAY
HOME = "private-network-id"
ALIASES = {"private-a": "Zoom", "private-b": "Teams"}
FAIL = {"ok": False, "stage": "TLS"}
OK = {"ok": True}


@pytest.fixture
def events(tmp_path):
    return timeline.Timeline(observations.Log(tmp_path / "weekly.db"))


def save(events):
    events.save(list(events.waiting), NOW)
    events.waiting.clear()
    return report(events.log, NOW, ALIASES)


def test_rank_confirmed_incidents_separate_retests_and_compare_equal_weeks(events):
    for at in (AT - WEEK, AT, AT + 120):
        rows = [FAIL if at == AT else OK, FAIL]
        events.samples(at, HOME, ALIASES, rows, 30)
        events.samples(at + 30, HOME, ALIASES, rows, 30)
        events.samples(at + 40, HOME, ALIASES, [OK, OK], 30, extra=True)
        events.samples(at + 60, HOME, ALIASES, [OK, OK], 30)
    events.add(timeline.Event(AT - 1, HOME, "Network change", "VPN connected"))
    events.add(timeline.Event(AT - 2, HOME, "Network change", "do-not-share.internal"))
    events.add(timeline.Event(AT - 3, "other", "Network change", "Gateway changed"))
    text = save(events)
    assert text.index("Teams") < text.index("Zoom")
    assert "Teams · 2 incidents · 4 failed checks of 6 scheduled" in text
    assert "Zoom · 1 incident · 2 failed checks of 6 scheduled" in text
    assert "TLS 2 · median to next pass 60 s (2 observed)" in text
    assert "Previous · 1 incident · 2 failed checks of 3 scheduled" in text
    assert "VPN connected (1)" in text
    assert not any(s in text for s in ("private-", "Gateway changed", "do-not-share"))


def test_earlier_period_cannot_borrow_pass_from_next_week(events):
    for at, row in [(NOW - WEEK - 60, FAIL), (NOW - WEEK - 30, FAIL), (NOW - WEEK, OK)]:
        events.samples(at, HOME, ALIASES, [row], 30)
    text = save(events)
    assert "Zoom · 0 incidents · 0 failed checks of 1 scheduled" in text
    assert "Previous · 1 incident · 2 failed checks of 2 scheduled" in text
    assert "without a confirmed recovery" in text and "median to next pass" not in text


def test_redirect_and_sleep_do_not_supply_recovery_or_correlation(events):
    for at, rows in [
        (AT, [FAIL, FAIL]),
        (AT + 30, [FAIL, FAIL]),
        (AT + 60, [dict(ok=None, stage="HTTP", status=302)]),
        (AT + 90, [OK, OK]),
    ]:
        events.samples(at, HOME, ALIASES, rows, 30)
    events.log.append(
        [
            dict(at=AT - 10, status="sleep", network=HOME),
            dict(at=AT + 75, status="sleep", network=HOME),
        ]
    )
    events.add(timeline.Event(AT - 20, HOME, "Network change", "VPN connected"))
    text = save(events)
    assert "without a confirmed recovery" in text
    assert "VPN connected" not in text and "median to next pass" not in text
    # Repeat without a break after the HTTP response.
    with events.log._db() as db, db:
        db.execute("DELETE FROM samples WHERE at>?", (AT,))
    text = save(events)
    assert "1 uncertain after HTTP replies" in text
    assert "median to next pass" not in text


def test_reported_freezes_survive_rolloff_and_never_establish_uptime(events):
    opening = timeline.Event(AT, HOME, "Capture", "Stall marked")
    end = timeline.Event(
        AT + 150, HOME, "Symptom", "Working again · 150 s reported", incident_at=AT
    )
    events.add(opening)
    events.add(end)
    events.add(timeline.Event(AT + 160, HOME, "Symptom", "Freeze reported"))
    events.add(
        timeline.Event(
            AT + 180, HOME, "Symptom", "Working again · 150 s reported", incident_at=AT + 160
        )
    )
    text = save(events)
    assert "2 reported freezes · median reported duration 150 s · 1 with no confirmed end" in text
    with events.log._db() as db, db:
        db.execute("DELETE FROM timeline")
        db.execute(
            "INSERT INTO marked_windows VALUES(?,?,?,?)",
            (AT, HOME, opening.result, json.dumps([[], [asdict(end)], []])),
        )
        db.execute(
            "INSERT INTO marked_windows VALUES(?,?,?,?)",
            (AT + 160, HOME, "Freeze reported", "damaged"),
        )
    assert save(events) == text


def test_unknown_coverage_and_unidentified_failures_cannot_be_claimed_as_incidents(events):
    assert "No scheduled application checks recorded" in report(events.log, NOW, {})
    for at in (AT, AT + 30):
        events.samples(at, None, ALIASES, [FAIL, dict(ok=None)], 30)
    text = save(events)
    assert "0 incidents · 2 failed checks of 2 scheduled · 2 on unidentified networks" in text
    assert "2 inconclusive" in text
    assert "Previous · no scheduled readings" in text


def test_snapshot_uses_service_aliases_when_performance_sampling_is_off(owner):
    activity = owner.reliability.activity
    owner.config.update(weekly_reports=True, performance_enabled=False)
    aliases = timeline.service_ids(owner.config["service_checks"])
    at = time.time() - 100
    for delta in (0, 30):
        activity.timeline.samples(at + delta, "home", aliases, [FAIL, OK], 30)
    activity.reload_at = 0
    activity.flush(owner)
    owner.reliability.drain(owner)
    assert "Teams · 1 incident" in activity.weekly
    with activity.log._db() as db:
        assert "Teams · 1 incident" in db.execute("SELECT report FROM weekly_health").fetchone()[0]


def test_weekly_incident_count_is_independent_of_picker_limit(events):
    for i in range(110):
        for offset, row in ((0, FAIL), (30, FAIL), (60, OK)):
            events.samples(NOW - 20000 + 100 * i + offset, HOME, ALIASES, [row], 30)
    assert "Zoom · 110 incidents" in save(events)
    assert (
        len(
            incident_replay.read(events.log, NOW, 1, None, None, {}, ALIASES, preview=False)[
                "captures"
            ]
        )
        == 100
    )
