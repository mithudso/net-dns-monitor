"""Offline service history, including the in-place upgrade from version 1.3."""

from types import SimpleNamespace

import pytest

from netdnsmonitor import incident_timeline as history
from netdnsmonitor.health_panel import HealthPanel
from netdnsmonitor.observations import DAY, Log
from netdnsmonitor.service_monitor import ServiceMonitor

NOW = 40 * DAY
ALIASES = {"t": "Teams"}


@pytest.fixture
def timeline(tmp_path):
    return history.Timeline(Log(tmp_path / "measurements.db"))


def applications(stats, aliases=ALIASES):
    panel = SimpleNamespace(
        data={"aliases": aliases, "stats": stats, "labels": {"a": "Home"}, "stat_scope": "a"},
        tokens=list(aliases),
        service=SimpleNamespace(indexOfSelectedItem=lambda: 0),
        points=[],
        scope="a",
    )
    return HealthPanel._applications(panel), panel.points


@pytest.mark.parametrize("read_first", [True, False])
def test_old_database_preserves_unknown_outcomes_and_prior_timings(timeline, read_first):
    with timeline.log._db() as db, db:
        db.execute("""CREATE TABLE timeline(
            at REAL, network TEXT, name TEXT, result TEXT, service TEXT, elapsed REAL)""")
        db.executemany(
            "INSERT INTO timeline VALUES(?, 'a', 'Service', ?, 't', ?)",
            [(NOW - 60, "Passed", 85), (NOW - 30, "Unavailable", 900)],
        )
    if read_first:
        assert timeline.service_stats(NOW, "a", ALIASES)["t"]["unknown"] == 1
    timeline.samples(NOW, "a", ALIASES, [dict(ok=True, elapsed_ms=32, dns_ms=0, tcp_ms=31)], 30)
    timeline.save(list(timeline.waiting), NOW)
    reopened = history.Timeline(timeline.log)
    saved = reopened.save([], NOW, reload=True)
    assert [e.sample_kind for e in saved] == ["legacy", "legacy", "regular"]
    assert saved[0].dns_ms is None and saved[-1].dns_ms == 0
    stats = reopened.service_stats(NOW, "a", ALIASES)
    old = stats["t"]["groups"]["legacy"]
    assert old["counts"] == {"passed": 1, "unavailable": 1}
    assert old["timings"] == {"elapsed": {"count": 1, "median": 85, "p95": 85}}
    text, points = applications(stats)
    assert "sampling mode unknown" in text and "1 unavailable" in text
    assert points[-1] == 32
    assert stats["t"]["points"][-1] == (85 + 32) / 2


def test_http_replies_pauses_and_missing_readings_are_distinct_and_private(timeline):
    aliases = history.service_ids(["https://private.example"])
    token = next(iter(aliases))
    rows = [
        dict(ok=None, stage="HTTP", status=code, http_ms=12, elapsed_ms=90)
        for code in (302, 401, 403, 405)
    ]
    rows += [
        dict(ok=False, stage="HTTP", status=503, http_ms=15, elapsed_ms=100),
        dict(ok=None, stage="VPN"),
        dict(ok=None, stage="Check"),
        dict(
            ok=None,
            stage="HTTP",
            status="401 private.example",
            dns_ms="private.example",
            tls_ms=-1,
            tcp_ms=float("inf"),
            http_ms=True,
        ),
    ]
    for i, row in enumerate(rows):
        row.update(description="private.example", summary="private.example")
        assert not timeline.samples(NOW - 30 * (len(rows) - i), "a", aliases, [row], 30)
    stored = timeline.save(list(timeline.waiting), NOW, reload=True)
    assert [event.result for event in stored] == [
        "HTTP 302 · Redirect",
        "HTTP 401 · Authentication required",
        "HTTP 403 · Access denied",
        "HTTP 405 · Endpoint replied",
        "HTTP failed · 503",
        "Paused · VPN unconfirmed",
        "Unmeasured",
        "Unmeasured",
    ]
    assert all(history.safe_service_result(e.result) == e.result for e in stored)
    assert history.safe_service_result("HTTP 401 · private.example") is None
    assert history.safe_service_result("DNS failed · private.example") is None
    assert b"private.example" not in timeline.log.path.read_bytes()
    stats = timeline.service_stats(NOW, "a", aliases)
    assert (stats[token]["total"], stats[token]["passed"], stats[token]["unknown"]) == (1, 0, 7)
    group = stats[token]["groups"]["regular"]
    assert group["counts"] == dict(
        redirected=1, auth=1, denied=1, replied=1, failed=1, paused=1, unmeasured=2
    )
    assert set(group["timings"]) == {"http_ms", "elapsed"}
    assert group["timings"]["http_ms"]["count"] == 5
    text, points = applications(stats, aliases)
    assert "private.example" not in text
    assert history.service_summary(rows) in text
    assert "redirected" in text and "authentication required" in text and "access denied" in text
    assert "1 paused" in text and "2 unmeasured" in text and "1 failed" in text
    assert points[-1] == 92


def test_percentiles_use_individual_samples_within_the_selected_service_network_and_mode(timeline):
    aliases = dict(ALIASES, z="Zoom")
    for i in range(20):
        row = dict(
            ok=True, dns_ms=i, tcp_ms=i + 10, tls_ms=i + 20, http_ms=i + 30, elapsed_ms=60 + 4 * i
        )
        timeline.samples(NOW - i, "a", aliases, [row, dict(ok=True, dns_ms=300)], 30)
    other = dict(ok=True, dns_ms=500, elapsed_ms=700)
    timeline.samples(NOW, "a", ALIASES, [other], 30, extra=True)
    timeline.samples(NOW, "b", ALIASES, [other], 30)
    timeline.samples(NOW - 7 * DAY, "a", ALIASES, [other], 30)
    timeline.samples(NOW + 1, "a", ALIASES, [other], 30)
    timeline.save(list(timeline.waiting), NOW)
    stats = timeline.service_stats(NOW, "a", aliases)
    groups = stats["t"]["groups"]
    assert groups["diagnostic"]["timings"]["elapsed"] == {"count": 1, "median": 700, "p95": 700}
    assert groups["regular"]["timings"] == {
        "dns_ms": {"count": 20, "median": 9.5, "p95": 18},
        "tcp_ms": {"count": 20, "median": 19.5, "p95": 28},
        "tls_ms": {"count": 20, "median": 29.5, "p95": 38},
        "http_ms": {"count": 20, "median": 39.5, "p95": 48},
        "elapsed": {"count": 20, "median": 98, "p95": 132},
    }
    assert stats["z"]["groups"]["regular"]["timings"]["dns_ms"]["median"] == 300
    assert timeline.service_stats(NOW, "b", aliases)["t"]["total"] == 1
    assert timeline.service_stats(NOW, None, ALIASES)["t"]["total"] == 22
    text, points = applications(stats, aliases)
    assert points == [None] * 167 + [98]
    assert "Home" in text and "Regular · 20 passed" in text and "Diagnostic · 1 passed" in text
    assert "DNS · median 9.5 ms · p95 18.0 ms · 20 readings" in text
    assert "Response · median 700.0 ms" in text


def test_failed_connection_preserves_only_the_completed_stages(timeline):
    attempt = dict(ok=False, stage="TLS", dns_ms=0, tcp_ms=50, elapsed_ms=80)
    timeline.samples(NOW, "a", ALIASES, [attempt], 30)
    timeline.save(list(timeline.waiting), NOW)
    stats = timeline.service_stats(NOW, "a", ALIASES)
    group = stats["t"]["groups"]["regular"]
    assert set(group["timings"]) == {"dns_ms", "tcp_ms"}
    assert group["timings"]["dns_ms"]["median"] == 0
    assert applications(stats)[1] == []


def test_service_recovery_needs_a_failure_in_the_same_uninterrupted_visit_and_mode(timeline):
    failed = dict(ok=False, stage="TCP")
    passed = dict(ok=True)
    for at, network, row, extra in [
        (1, None, failed, False),
        (2, None, passed, False),
        (3, "a", failed, False),
        (4, "a", passed, True),
        (5, "b", failed, False),
        (6, "a", passed, False),
        (7, "a", dict(ok=None, stage="HTTP", status=401), False),
        (8, "a", passed, False),
        (9, "a", failed, False),
        (11, "a", passed, False),
    ]:
        assert not timeline.samples(at, network, ALIASES, [row], 30, extra=extra)
    assert "Responding again" not in timeline.recap(11, None, ALIASES)
    assert "Responding again" not in timeline.recap(11, "a", ALIASES, switch_times=[10])
    assert timeline.recap(11, "a", ALIASES).count("Responding again") == 1
    changes = history.describe_history(
        [{"network": "a", "at": 9}, {"network": "b", "at": 10}, {"network": "a", "at": 11}],
        list(timeline.recent),
        ALIASES,
        "a",
        {},
    )
    assert all("Responding again" not in text for _, text in changes)


def test_live_tcp_jitter_and_failure_pct_do_not_mix_diagnostic_bursts():
    samples = iter([(True, 10), (False, 900), (True, 20)])

    def check(*_):
        ok, ms = next(samples)
        return dict(ok=ok, stage="TCP", description="Check", tcp_ms=ms)

    monitor = ServiceMonitor(check=check)
    first, diagnostic, last = [
        monitor.sample(["teams"], network_id="a", diagnostic=extra)[0]
        for extra in (False, True, False)
    ]
    assert first["failed_pct"] == last["failed_pct"] == 0
    assert diagnostic["failed_pct"] == 100 and "Diagnostic" in diagnostic["summary"]
    assert last["jitter_ms"] == 10 and "jitter_ms" not in diagnostic
