"""Application-only incidents from real saved measurements, with no probes."""

import pytest

from netdnsmonitor import incident_replay as replay
from netdnsmonitor import incident_timeline as events
from netdnsmonitor import isp_pdf, observations

NOW = 36 * observations.DAY
AT = NOW - 300
HOME = "home-network-key"
TEAM = {"token1": "Teams"}
FAIL = dict(ok=False, stage="TLS", summary="private.example")
OK = dict(ok=True, elapsed_ms=13)


@pytest.fixture
def timeline(tmp_path):
    return events.Timeline(observations.Log(tmp_path / "measurements.db"))


def poll(at, network=HOME, status="healthy", **values):
    return dict(network=network, at=at, cadence=30, status=status, **values)


def read(timeline, marker=None, scope=None, aliases=TEAM, preview=True):
    timeline.save(list(timeline.waiting), NOW)
    timeline.waiting.clear()
    return replay.read(
        timeline.log, NOW, 1, scope, marker, {HOME: "Private Wi-Fi"}, aliases, preview=preview
    )


def test_application_only_incident_is_exportable_with_path_context_and_no_downtime(timeline):
    timeline.log.append(
        [
            poll(AT - 31, rtt_ms=8976),
            poll(AT - 1, rtt_ms=70),
            poll(AT + 29, dns_ms=42),
            poll(AT + 59),
            poll(AT + 89),
            poll(AT + 119, rtt_ms=3456),
        ]
    )
    assert not timeline.samples(AT, HOME, TEAM, [FAIL], 30)
    assert not read(timeline)["captures"]
    assert timeline.samples(AT + 30, HOME, TEAM, [FAIL], 30) == [
        "Teams failed two checks. Open History for details."
    ]
    assert not timeline.samples(AT + 60, HOME, TEAM, [dict(ok=False, stage="HTTP", status=503)], 30)
    assert timeline.samples(AT + 90, HOME, TEAM, [OK], 30) == ["Teams responded again."]
    assert not timeline.samples(AT + 120, HOME, TEAM, [dict(ok=False, stage="TCP")], 30)
    [(key, title)] = read(timeline)["captures"]
    assert key == (AT, "token1")
    assert "Teams" in title and "Private Wi-Fi" in title
    assert not read(timeline, key, preview=False)["preview"]
    selected = read(timeline, key, scope=HOME)
    assert "Teams" in selected["history"]
    preview = selected["preview"]
    assert "Application incident" in preview
    assert "Service 1 · 3 consecutive failed regular checks" in preview
    assert "4 routine readings" in preview
    assert "Checks passed" in preview and "Latency 70 ms" in preview and "DNS 42 ms" in preview
    assert preview.count("TLS failed") == 2 and "HTTP failed · 503" in preview
    assert "Service 1 responded again" in preview
    assert "measured downtime" not in preview
    assert all(
        word not in preview
        for word in (
            "Teams",
            "token1",
            HOME,
            "private.example",
            "Private Wi-Fi",
            "8976",
            "3456",
            "TCP failed",
        )
    )
    assert isp_pdf.render(preview).startswith(b"%PDF")
    assert not read(timeline, key, scope="other")["preview"]
    assert not read(timeline, (AT, "other"))["preview"]
    assert observations.periods(timeline.log.read(NOW), AT - 31, NOW)[None].durations["down"] == 0


def test_parallel_applications_and_capture_are_distinct_and_diagnostic_subset_does_not_change_alerts(
    timeline,
):
    aliases = events.service_ids(["teams", "https://private.example"])
    teams, custom = aliases
    rows = [FAIL, dict(ok=False, stage="TCP")]
    timeline.add(events.observer_event(AT, HOME, None, "Stall marked"))
    timeline.samples(AT, HOME, aliases, rows, 30)
    streaks = dict(timeline.streaks)
    timeline.samples(AT + 5, HOME, {teams: "Teams"}, [OK], 30, extra=True)
    assert timeline.streaks == streaks
    assert len(timeline.samples(AT + 30, HOME, aliases, rows, 30)) == 2
    timeline.samples(AT + 45, HOME, aliases, [OK, OK], 30, extra=True)
    choices = dict(read(timeline, aliases=aliases)["captures"])
    assert set(choices) == {AT, (AT, teams), (AT, custom)}
    assert "Teams" in choices[AT, teams] and "Custom service" in choices[AT, custom]
    assert "Stall marked" in choices[AT]
    assert "private.example" not in str(choices)
    archived = read(timeline, (AT, custom), aliases={})
    assert "Archived service" in archived["history_status"]
    assert len({title for _, title in archived["captures"]}) == 3
    assert "TLS failed" not in archived["preview"] and "TCP failed" in archived["preview"]
    assert "No concurrent address or DNS readings available" in archived["preview"]
    assert (
        "Recovery unconfirmed" in archived["preview"]
        and "responded again" not in archived["preview"]
    )
    assert "private.example" not in str(archived)
    assert b"private.example" not in timeline.log.path.read_bytes()


@pytest.mark.parametrize(
    "reason",
    [
        "gap",
        "unknown",
        "change",
        "pause",
        "redirect",
        "diagnostic",
        "reset",
        "sleep",
        "roundtrip",
        "missing",
    ],
)
def test_broken_streak_cannot_confirm_a_failure(timeline, reason):
    key = None if reason == "unknown" else HOME
    timeline.samples(AT, key, TEAM, [FAIL], 30)
    if reason == "pause":
        timeline.samples(AT + 10, key, TEAM, [dict(ok=None, stage="VPN")], 30)
    elif reason == "redirect":
        timeline.samples(AT + 10, key, TEAM, [dict(ok=None, stage="HTTP", status=301)], 30)
    elif reason == "reset":
        timeline.streaks.clear()
    elif reason == "missing":
        timeline.samples(AT + 10, key, TEAM, [], 30)
    elif reason == "sleep":
        timeline.log.append(
            [
                observations.marker(AT + 10, "sleep", "Asleep"),
                observations.marker(AT + 20, "unknown", "Wake"),
            ]
        )
    elif reason == "roundtrip":
        timeline.log.append([poll(AT + 10, "other"), poll(AT + 20)])
    timeline.samples(
        AT + (50 if reason == "gap" else 30),
        "other" if reason == "change" else key,
        TEAM,
        [FAIL],
        30,
        extra=reason == "diagnostic",
    )
    assert not read(timeline)["captures"]


@pytest.mark.parametrize("reason", ["gap", "pause", "sleep", "reset", "change", "diagnostic"])
def test_recovery_requires_continuous_regular_positive_evidence(timeline, reason):
    for at in [AT, AT + 30]:
        timeline.samples(at, HOME, TEAM, [FAIL], 30)
    if reason == "pause":
        timeline.samples(AT + 40, HOME, TEAM, [dict(ok=None, stage="VPN")], 30)
    elif reason == "sleep":
        timeline.log.append([observations.marker(AT + 40, "sleep", "Asleep")])
    elif reason == "reset":
        timeline.streaks.clear()
    timeline.samples(
        AT + (80 if reason == "gap" else 60),
        "other" if reason == "change" else HOME,
        TEAM,
        [OK],
        30,
        extra=reason == "diagnostic",
    )
    text = read(timeline, (AT, "token1"))["preview"]
    assert "Recovery unconfirmed" in text and "responded again" not in text
    if reason in {"gap", "reset"}:
        assert "Responding again" not in timeline.recap(NOW, HOME, TEAM)


def test_14_migration_uses_recorded_cadence_excludes_legacy_and_rejects_unknown_outcomes(timeline):
    with timeline.log._db() as db, db:
        db.execute("""CREATE TABLE timeline(
            at REAL, network TEXT, name TEXT, result TEXT, service TEXT, elapsed REAL,
            sample_kind TEXT NOT NULL DEFAULT 'legacy', dns_ms REAL, tcp_ms REAL, tls_ms REAL, http_ms REAL)""")
        for kind in ("regular", "legacy"):
            db.executemany(
                """INSERT INTO timeline(at, network, name, result, service, sample_kind)
                   VALUES(?, ?, 'Service', ?, ?, ?)""",
                [
                    (AT + i * 30, HOME, outcome, kind, kind)
                    for i, outcome in enumerate(
                        [
                            "DNS failed",
                            "DNS failed",
                            "TLS failed",
                            "Passed",
                            "TLS failed · private.example",
                            "TCP failed",
                            "TCP failed",
                        ]
                    )
                ],
            )
    assert not read(timeline)["captures"]
    timeline.log.append([poll(AT + i * 30 - 1) for i in range(6)])
    [(marker, _title)] = read(timeline)["captures"]
    assert marker == (AT, "regular")
    preview = read(timeline, marker)["preview"]
    assert "3 consecutive failed regular checks" in preview and "responded again" in preview
    assert "private.example" not in preview
    timeline.log.append([poll(AT + 179)])
    assert len(read(timeline)["captures"]) == 2


def test_only_latest_hundred_application_incidents_are_selectable(timeline):
    for i in range(103):
        at = NOW - 9000 + 70 * i
        for seconds, result in [(0, FAIL), (30, FAIL), (60, OK)]:
            timeline.samples(at + seconds, HOME, TEAM, [result], 30)
    choices = read(timeline)["captures"]
    assert len(choices) == 100
    assert choices[0][0] == (NOW - 9000 + 70 * 102, "token1")
    assert not read(timeline, (NOW - 9000, "token1"))["preview"]


@pytest.mark.parametrize("status", [302, 401, 403, 405])
def test_intermediate_http_reply_keeps_one_pending_recovery(timeline, status):
    marker = (AT, "token1")
    assert not timeline.samples(AT, HOME, TEAM, [FAIL], 30)
    assert timeline.failure_starts() == {"token1": AT}
    assert timeline.samples(AT + 30, HOME, TEAM, [FAIL], 30)
    assert timeline.notice_markers == [marker]
    reply = dict(ok=None, stage="HTTP", status=status)
    assert not timeline.samples(AT + 60, HOME, TEAM, [reply], 30)
    assert timeline.streaks["token1"].failures == 0
    assert timeline.failure_starts() == {"token1": AT}
    assert not timeline.samples(AT + 70, HOME, TEAM, [OK], 30, extra=True)
    pending = read(timeline, marker)["preview"]
    assert "Recovery unconfirmed" in pending and f"HTTP {status}" in pending
    # Repeated inconclusive replies and further failures are not a new incident.
    for offset, row in [(90, reply), (120, FAIL), (150, FAIL)]:
        assert not timeline.samples(AT + offset, HOME, TEAM, [row], 30)
    assert timeline.samples(AT + 180, HOME, TEAM, [OK], 30) == [
        "Teams responded again. Recovery time uncertain."
    ]
    assert timeline.notice_markers == [marker]
    assert not timeline.failure_starts()
    assert not timeline.samples(AT + 210, HOME, TEAM, [OK], 30)
    assert not timeline.notice_markers
    assert timeline.recap(NOW, HOME, TEAM).count("Recovery time uncertain") == 1
    history = read(timeline, marker)
    assert [key for key, _ in history["captures"]] == [marker]
    assert history["preview"] == read(events.Timeline(timeline.log), marker)["preview"]
    for text in (history["history"], history["preview"]):
        assert f"HTTP {status}" in text
        assert "4 failed regular checks" in text
        assert "responded again" in text and "Recovery time uncertain" in text
        assert "consecutive failed regular checks" not in text
        assert "measured downtime" not in text


def test_redirect_then_pass_keeps_correct_marker_for_parallel_services(timeline):
    aliases = {**TEAM, "token2": "Zoom"}
    reply = dict(ok=None, stage="HTTP", status=302)
    for offset, rows in [(0, [FAIL, OK]), (30, [FAIL, OK]), (60, [reply, FAIL])]:
        timeline.samples(AT + offset, HOME, aliases, rows, 30)
    notices = timeline.samples(AT + 90, HOME, aliases, [OK, FAIL], 30)
    assert notices[0] == "Teams responded again. Recovery time uncertain."
    assert "Zoom failed two checks" in notices[1]
    assert timeline.notice_markers == [(AT, "token1"), (AT + 60, "token2")]
    assert timeline.failure_starts() == {"token2": AT + 60}
    assert "Recovery time uncertain" in timeline.recap(NOW, HOME, aliases)
    preview = read(timeline, (AT, "token1"))["preview"]
    assert "HTTP 302" in preview and "Recovery time uncertain" in preview
    assert "Recovery unconfirmed" in read(timeline, (AT + 60, "token2"))["preview"]


@pytest.mark.parametrize("reason", ["pause", "missing", "unmeasured", "reset", "change", "gap"])
def test_neutral_reply_does_not_bridge_sampling_breaks(timeline, reason):
    for offset, row in [(0, FAIL), (30, FAIL), (60, dict(ok=None, stage="HTTP", status=401))]:
        timeline.samples(AT + offset, HOME, TEAM, [row], 30)
    if reason == "reset":
        timeline.reset()
    elif reason in {"pause", "missing", "unmeasured"}:
        stage = "VPN" if reason == "pause" else "Check"
        rows = [] if reason == "missing" else [dict(ok=None, stage=stage)]
        timeline.samples(AT + 75, HOME, TEAM, rows, 30)
    at = AT + (110 if reason == "gap" else 90)
    assert not timeline.samples(at, "other" if reason == "change" else HOME, TEAM, [OK], 30)
    assert not timeline.notice_markers
    assert "Responding again" not in timeline.recap(NOW, HOME, TEAM)
    assert "Recovery unconfirmed" in read(timeline, (AT, "token1"))["preview"]


@pytest.mark.parametrize("boundary", ["sleep", "other network", "legacy"])
def test_saved_follow_up_requires_an_uninterrupted_visit_and_explicit_link(timeline, boundary):
    reply = dict(ok=None, stage="HTTP", status=302)
    for i, row in enumerate((FAIL, FAIL, reply, OK)):
        timeline.samples(AT + 30 * i, HOME, TEAM, [row], 30)
    read(timeline)
    if boundary == "legacy":
        # Version 1.5 did not save whether a reset occurred after the redirect.
        with timeline.log._db() as db, db:
            db.execute("UPDATE timeline SET incident_at=NULL")
    elif boundary == "sleep":
        timeline.log.append([observations.marker(AT + 70, "sleep", "Asleep")])
    else:
        timeline.log.append([poll(AT + 70, "other"), poll(AT + 80)])
    preview = read(timeline, (AT, "token1"))["preview"]
    assert "Recovery unconfirmed" in preview
    assert "responded again" not in preview
