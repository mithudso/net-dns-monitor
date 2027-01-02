"""History reads synthetic files only. No timer, app, probes or monitor."""

import json
import time
from datetime import UTC, datetime, timedelta

import pytest

from netdnsmonitor import incident_replay, incident_timeline, observations
from netdnsmonitor.incident_history import summarize

NOW = datetime(2026, 11, 15, 10, tzinfo=UTC)


def at(**kwargs):
    return (NOW - timedelta(**kwargs)).isoformat()


def save(directory, name, data):
    directory.mkdir(exist_ok=True)
    (directory / f"{name}-episode.json").write_text(json.dumps(data))


def test_joins_report_and_exposes_evidence_only_in_local_view(tmp_path):
    directory = tmp_path / "episodes"
    started = at(minutes=36)
    reports = tmp_path / "reports"
    reports.mkdir()
    path = reports / (started.replace(":", "-") + ".md")
    path.write_text(
        "# Network/DNS Incident Report\n\n"
        f"**Started:** {started}\n**Duration:** 1s\n**Resolved:** True\n\n"
        "## Classification\ndns\n\n## Summary\nPrivate report notes\n\n## Log Excerpts\nraw log"
    )
    event = {
        "started_at": at(minutes=35),
        "ended_at": at(minutes=30),
        "trigger_detector": "flap_gate",
        "trigger_reason": "Private reason",
        "prior_measurements": [{"loss_pct": 3}, {"loss_pct": 12.5, "rtt_ms": 105}],
        "events": [
            {"kind": "down", "report_started_at": started},
            {"kind": "observation", "detector": "peers", "detail": "desk7", "result": "offline"},
            {"kind": "step", "detail": "Flush DNS", "result": "exit 0"},
            {"kind": "up", "reason": "Probes succeeded"},
        ],
    }
    save(directory, "first", event)
    save(directory, "second", dict(event, started_at=at(days=1), ended_at=at(days=1, minutes=-1)))
    result = summarize(directory, "DeSK7", "week", now=NOW)
    for word in [
        "desk7",
        "Flush DNS",
        "exit 0",
        "Probes succeeded",
        path.name,
        "Private report notes",
        "3%",
        "12.5%",
    ]:
        assert word in result["history"]
    assert "raw log" not in result["history"]
    assert "DNS" in result["preview"] and "12.5%" in result["preview"]
    assert "2" in result["patterns"]
    for word in ["Private", "desk7", "exit", "Flush", "raw log", path.name]:
        assert word not in result["preview"]
    assert not summarize(directory, "absent", "week", now=NOW)["preview"]


def test_export_never_copies_event_text_or_unvalidated_metrics(tmp_path):
    secret = "192.0.2.1 private.example PRIVATE"
    bad = {
        "trigger_detector": secret,
        "started_at": at(minutes=1),
        "prior_measurements": [{"loss_pct": secret, "rtt_ms": float("inf"), "up_bps": True}],
        "events": [
            {"kind": "down", "report_started_at": "../../PRIVATE", "detail": secret},
            {"kind": "step", "detector": secret, "result": secret},
        ],
    }
    result = summarize(tmp_path, episode=bad, now=NOW)
    assert result["preview"] and "ongoing" in result["preview"].lower()
    assert not any(s in result["preview"] for s in [*secret.split(), "True", "inf", "nan"])
    assert "PRIVATE" not in result["summary"] + result["patterns"]


@pytest.mark.parametrize(("period", "count"), [("day", 1), ("week", 2), ("month", 3)])
def test_periods_include_overlaps_and_open_episodes(tmp_path, period, count):
    for days in (2, 8, 31):
        save(tmp_path, days, {"started_at": at(days=days), "ended_at": at(days=days, minutes=-1)})
    result = summarize(tmp_path, "", period, {"started_at": at(hours=26)}, now=NOW)
    assert f"{count} incident" in result["summary"]
    if period == "day":
        assert "24h" in result["summary"]


def test_downtime_is_union_not_sum_and_no_false_uptime_claim(tmp_path):
    save(tmp_path, "one", {"started_at": at(minutes=10), "ended_at": at(minutes=2)})
    save(tmp_path, "two", {"started_at": at(minutes=5), "ended_at": at(minutes=1)})
    result = summarize(tmp_path, now=NOW)
    assert "9m" in result["summary"]
    assert "100%" not in summarize(tmp_path / "missing", now=NOW)["summary"]


def test_corrupt_inputs_are_counted_and_do_not_mask_valid_episodes(tmp_path):
    (tmp_path / "bad-episode.json").write_bytes(b"\xff")
    save(tmp_path, "future", {"started_at": at(minutes=-1), "ended_at": at(minutes=-2)})
    save(tmp_path, "badtime", {"started_at": "secret date"})
    save(
        tmp_path,
        "good",
        {"started_at": at(minutes=4), "ended_at": at(minutes=1), "events": [1, {}]},
    )
    result = summarize(tmp_path, now=NOW)
    assert "1 incident" in result["summary"]
    assert "skipped" in result["history_status"].lower()
    assert "secret" not in str(result)


def test_standalone_actions_include_rotated_records_and_no_outage_totals(tmp_path):
    journal = tmp_path / "log"
    event = {"kind": "step", "detector": "dashboard", "detail": "Set Wi-Fi", "at": at(minutes=1)}
    journal.write_text(json.dumps({**event, "episode_started_at": at(minutes=5)}))
    (tmp_path / "log.1").write_text("broken\n" + json.dumps(event))
    result = summarize(tmp_path, now=NOW, journal_path=journal)
    assert result["history"].count("Set Wi-Fi") == 1
    assert "0 incidents" in result["summary"]
    assert not result["preview"]


def test_legacy_gate_event_labels_a_single_time_match_but_never_exports_the_guess(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    save(
        tmp_path,
        "old",
        {
            "started_at": at(minutes=5),
            "ended_at": at(minutes=1),
            "events": [{"kind": "down", "detector": "flap_gate", "at": at(minutes=5)}],
        },
    )

    def write(seconds):
        stamp = at(minutes=5, seconds=seconds)
        (reports / (stamp.replace(":", "-") + ".md")).write_text(
            "# Network/DNS Incident Report\n\n"
            f"**Started:** {stamp}\n**Duration:** {seconds}s\n**Resolved:** False\n\n"
            "## Classification\ndns\n\n## Summary\nPrivate notes"
        )

    write(3)
    result = summarize(tmp_path, reports_dir=reports, now=NOW)
    assert "Possible report" in result["history"]
    assert "Private notes" in result["history"]
    assert "DNS" not in result["preview"]
    write(4)
    assert "Private notes" not in summarize(tmp_path, reports_dir=reports, now=NOW)["history"]


@pytest.mark.parametrize(
    ("zone", "moment", "local"),
    [
        ("America/New_York", "2027-01-02T04:30:00+00:00", "2027-01-01 23:30:00 -0500"),
        ("America/New_York", "2026-07-02T03:30:00+00:00", "2026-07-01 23:30:00 -0400"),
        ("Asia/Tokyo", "2026-12-31T15:45:00+00:00", "2027-01-01 00:45:00 +0900"),
    ],
)
def test_search_uses_local_opening_date_even_with_utc_report_references(
    tmp_path, monkeypatch, zone, moment, local
):
    started = datetime.fromisoformat(moment)
    now = started + timedelta(minutes=5)
    date, clock, _ = local.split()
    reports = tmp_path / "reports"
    reports.mkdir()
    name = moment.replace(":", "-") + ".md"
    (reports / name).write_text(
        "# Network/DNS Incident Report\n\n"
        f"**Started:** {moment}\n**Duration:** 1s\n**Resolved:** True\n\n"
        "## Classification\ndns\n\n## Summary\nPrivate report notes\n"
    )
    episodes = tmp_path / "episodes"
    save(
        episodes,
        "example",
        {
            "started_at": moment,
            "ended_at": (now - timedelta(minutes=1)).isoformat(),
            "events": [{"kind": "down", "report_started_at": moment}],
        },
    )
    event = {"kind": "step", "detector": "dashboard", "detail": "Private manual", "at": moment}
    (tmp_path / "forensic-log.jsonl").write_text(json.dumps(event))
    log = observations.Log(tmp_path / "measurements.db")
    incident_timeline.Timeline(log).save(
        [incident_timeline.Event(started.timestamp(), "home", "Symptom", "Freeze reported")],
        now.timestamp(),
    )
    try:
        with monkeypatch.context() as env:
            env.setenv("TZ", zone)
            time.tzset()
            for query, found in [(f"{date} {clock}", True), (moment[:10], False)]:
                result = summarize(episodes, query, now=now)
                replay = incident_replay.read(
                    log, now.timestamp(), 1, None, None, {}, {}, preview=False, query=query
                )
                assert bool(replay["captures"]) is found
                assert (name in result["history"]) is found
                assert ("Private manual" in result["history"]) is found
                assert (local in result["history"]) is found
                assert (f"{started:%Y-%m-%d %H:%M:%S UTC}" in result["preview"]) is found
                assert "Private" not in result["preview"]
    finally:
        time.tzset()
