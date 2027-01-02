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


@pytest.mark.parametrize("offset", [0, 15])
@pytest.mark.parametrize("age", [1, 2])
def test_confirmations_straddling_either_week_have_one_replay(events, offset, age):
    second = NOW - age * WEEK + offset
    first = second - 30
    for at, row in ((first, FAIL), (second, FAIL), (second + 30, OK)):
        events.samples(at, HOME, ALIASES, [row], 30)
    events.save(list(events.waiting), NOW)
    links = []
    text = report(events.log, NOW, ALIASES, links=links)
    assert text.count("1 incident · 1 failed check of 2 scheduled") == 1
    assert text.count("1 confirmed after starting in the prior period") == 1
    assert "median to next pass 60 s (1 observed)" in text
    assert "private-a" not in text and HOME not in text
    if age == 1:
        assert "Previous · 0 incidents · 1 failed check of 1 scheduled" in text
    else:
        assert "Previous · 1 incident" in text
    [link] = links
    assert link == (first, "private-a", HOME, second)
    data = incident_replay.read(events.log, NOW, 7 * age, HOME, link, {}, ALIASES, preview=True)
    assert [key for key, _ in data["captures"]] == [link]
    assert "60 s between first failure and next scheduled pass" in data["preview"]
    assert not any(s in data["preview"] for s in ("Zoom", HOME, "private-a"))
    assert not incident_replay.read(events.log, NOW, 1, HOME, link, {}, ALIASES, preview=True)[
        "preview"
    ]


@pytest.mark.parametrize("boundary", ["network", "sleep", "reset", "diagnostic", "missing"])
def test_weekly_boundary_never_stitches_disconnected_failures(events, boundary):
    cutoff = NOW - WEEK
    events.samples(cutoff - 15, HOME, ALIASES, [FAIL], 30)
    if boundary == "sleep":
        events.log.append([observations.marker(cutoff, "sleep", "Asleep")])
    if boundary == "reset":
        events.reset()
    events.samples(
        cutoff + 15,
        "elsewhere" if boundary == "network" else HOME,
        ALIASES,
        [FAIL],
        30,
        extra=boundary == "diagnostic",
    )
    if boundary == "missing":
        events.waiting.popleft()
    text = save(events)
    assert "1 incident" not in text and "Continued from earlier" not in text


def test_carry_over_pass_does_not_rewrite_prior_week_or_count_twice(events):
    cutoff = NOW - WEEK
    for delta, row in ((-60, FAIL), (-30, FAIL), (0, FAIL), (30, OK)):
        events.samples(cutoff + delta, HOME, ALIASES, [row], 30)
    events.save(list(events.waiting), NOW)
    links = []
    text = report(events.log, NOW, ALIASES, links=links)
    assert len(links) == 1
    assert "Zoom · 0 incidents · 1 failed check of 2 scheduled" in text
    assert "Continued from earlier · 1 incident · scheduled pass after 90 s" in text
    assert (
        "Previous · 1 incident · 2 failed checks of 2 scheduled · 1 without a confirmed recovery by period end"
        in text
    )
    assert "median to next pass" not in text


def test_weekly_link_anchors_network_and_exact_confirmation(events):
    for delta, row in ((0, FAIL), (30, FAIL), (60, OK)):
        events.samples(AT + delta, HOME, ALIASES, [row], 30)
    events.save(list(events.waiting), NOW)
    links = []
    report(events.log, NOW, ALIASES, links=links)
    [link] = links

    def read(scope):
        return incident_replay.read(events.log, NOW, 30, scope, link, {}, ALIASES, preview=True)

    assert read(None)["preview"]
    assert not read("other")["preview"]
    with events.log._db() as db, db:
        db.execute("UPDATE timeline SET network='other'")
    assert not read(None)["preview"]
    with events.log._db() as db, db:
        db.execute("UPDATE timeline SET network=?", (HOME,))
        db.execute("UPDATE timeline SET at=at+1 WHERE at=?", (AT + 30,))
    assert not read(None)["preview"]


@pytest.mark.parametrize("network", [None, HOME])
def test_freeze_button_beyond_general_picker_remains_exact(events, network):
    for i in range(105):
        events.add(timeline.Event(AT + i, network, "Symptom", "Freeze reported"))
    events.save(list(events.waiting), NOW)

    def read(scope, query=""):
        return incident_replay.read(
            events.log, NOW, 7, scope, AT, {}, ALIASES, preview=True, query=query
        )

    assert "Freeze reported" in read(network)["preview"]
    assert not read("elsewhere")["preview"]
    assert not read(network, "Teams")["preview"]
    with events.log._db() as db, db:
        db.execute("DELETE FROM timeline WHERE at=?", (AT,))
    assert not read(network)["preview"]


def test_weekly_picker_opens_exact_older_incident_and_reviewed_export(owner):
    owner.config.update(weekly_reports=True)
    controller = owner.reliability
    activity = controller.activity
    aliases = timeline.service_ids(owner.config["service_checks"])
    start = time.time() - 20000
    for i in range(105):
        for offset, row in ((0, FAIL), (30, FAIL), (60, OK)):
            activity.timeline.samples(start + i * 100 + offset, "home", aliases, [row], 30)
    activity.reload_at = 0
    activity.flush(owner)
    controller.drain(owner)
    controller.refresh(owner, force=True)
    window = owner._dashboard
    pages = window.pages
    panel = pages.health
    pages.show_page("history")
    controller.drain(owner)
    panel.tabs.setSelectedSegment_(3)
    window._target.invoke_(panel.tabs)
    assert not panel.weekly.isHidden() and panel.weekly.isEnabled()
    assert panel.weekly.numberOfItems() == 102
    panel.weekly.selectItemAtIndex_(101)
    window._target.invoke_(panel.weekly)
    assert panel.weekly.numberOfItems() == 7
    panel.weekly.selectItemAtIndex_(6)
    window._target.invoke_(panel.weekly)
    controller.drain(owner)
    assert pages.history_filters()[-1] == (start, next(iter(aliases)), "home", start + 30)
    assert "Teams" in pages.history.string() and "TLS failed" in pages.history.string()
    assert not pages.buttons["export_pdf"].isEnabled()
    window._target.invoke_(pages.buttons["history_preview"])
    controller.drain(owner)
    assert pages.buttons["export_pdf"].isEnabled()
    assert "TLS failed" in pages.preview.string()
    assert not any(term in pages.preview.string() for term in ("Home", "Teams", *aliases))
