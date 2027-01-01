"""Readiness uses ordinary measurements and never infers an application session."""

from collections import deque

import pytest

from netdnsmonitor import observations as obs
from netdnsmonitor.readiness import assess


def checks(*times, network="a", loss=0, dns=10):
    return deque(
        obs.reading(
            1000 - (len(times) - i - 1) * 30,
            30,
            {"external_reachable": True, "dns_ok": True, "dns_ms": dns},
            {"rtt_ms": rtt, "loss_pct": loss},
            {},
            confirmed=False,
            network=network,
        )
        for i, rtt in enumerate(times)
    )


def test_scores_are_specific_to_the_activity_and_show_the_limiting_factor():
    rows = checks(115, 115, 115, 115, 115)
    result = assess(rows, "a", 1000)
    calls, games, web, work = result.scores
    assert [item.label for item in result.scores] == [
        "Video calls",
        "Gaming",
        "Browsing",
        "Remote work",
    ]
    assert all(item.confidence == "Medium" and "/100" in item.text for item in result.scores)
    assert 0 <= games.score < work.score < calls.score < web.score <= 100
    assert "Latency above 40 ms" in games.detail
    assert "Within measured targets" in web.detail
    assert "115 ms" in result.evidence


@pytest.mark.parametrize(
    ("times", "loss", "dns", "limiter"),
    [
        ((12, 75, 12), 0, 8, "Variation"),
        ((12, 12, 12), 8, 8, "Loss"),
        ((12, 12, 12), 0, 350, "DNS time"),
    ],
)
def test_poor_metrics_cannot_be_offset_by_other_good_readings(times, loss, dns, limiter):
    result = assess(checks(*times, loss=loss, dns=dns), "a", 1000)
    assert all(item.confidence == "Low" for item in result.scores)
    assert any(item.score < 80 and limiter in item.detail for item in result.scores)
    assert "No clear fault" not in result.cause
    assert "passed" in result.conflicts


def test_continuity_or_optional_timing_unavailable_keeps_confidence_low():
    rows = checks(*[15] * 8, network=None)
    result = assess(rows, None, 1000)
    assert "continuity unknown" in result.scores[0].detail
    assert all(item.confidence == "Low" for item in result.scores)
    rows = checks(*[15] * 8, dns=None)
    result = assess(rows, "a", 1000)
    assert "DNS timing unavailable" in result.scores[0].detail
    assert all(item.confidence == "Low" for item in result.scores)


def test_unidentified_store_network_scores_only_the_most_recent_snapshot():
    rows = checks(1200, 200, 999, 10, network=None)
    result = assess(rows, None, 1000)
    assert result == assess([rows[-1]], None, 1000)
    assert all(item.score == 100 and "variation unknown" in item.detail for item in result.scores)
    rows[-1]["rtt_ms"] = None
    assert all(item.score is None for item in assess(rows, None, 1000).scores)


def test_explanation_confidence_is_separate_from_score_coverage():
    rows = checks(10, 10)
    for row in rows:
        row["status"] = "dns"
    result = assess(rows, "a", 1000)
    assert result.cause_confidence == "Medium"
    assert "Medium confidence" in result.lines[0]
    assert all(item.confidence == "Unknown" for item in result.scores)
    rows[0]["network"] = "other"
    assert assess(rows, "a", 1000).cause_confidence == "Low"
    assert assess([], "a", 1000).cause_confidence == "Unknown"


@pytest.mark.parametrize("value", [None, True, float("nan"), float("inf"), -1])
@pytest.mark.parametrize("key", ["rtt_ms", "loss_pct"])
def test_missing_or_invalid_ping_is_never_scored_as_a_good_reading(key, value):
    rows = checks(*[15] * 5)
    rows[-1][key] = value
    result = assess(rows, "a", 1000)
    assert all(item.score is None and item.confidence == "Unknown" for item in result.scores)


def test_reused_heartbeat_cannot_establish_confidence():
    rows = checks(10, 10, 10, 10)
    for row in rows:
        row["ping_at"] = 900
    assert all(item.score is None for item in assess(rows, "a", 1000).scores)


@pytest.mark.parametrize("gap", ["sleep", "network", "marker", "gap", "interruption"])
def test_wait_for_new_evidence_after_an_interruption(gap):
    rows = checks(15, 20, 10, 15, 20, 10)
    if gap == "network":
        rows[-2]["network"] = "other"
    elif gap == "gap":
        rows[-2]["at"] = 940
    elif gap == "marker":
        rows[-2] = obs.marker(970, "unknown", "Wake")
    else:
        rows[-2]["status"] = "network" if gap == "interruption" else "sleep"
    result = assess(rows, "a", 1000)
    assert all(item.score is None for item in result.scores)
    if gap == "interruption":
        assert "recent failure" in result.conflicts


@pytest.mark.parametrize(
    ("now", "key", "awake"),
    [(900, "a", True), (1200, "a", True), (1000, "b", True), (1000, "a", False)],
)
def test_ineligible_latest_check_withholds_old_explanations_and_scores(now, key, awake):
    result = assess(checks(150, 200, 150), key, now, awake=awake)
    assert "unknown" in result.cause
    assert all(item.score is None for item in result.scores)
    assert "150" not in repr(result)


@pytest.mark.parametrize(
    ("status", "reason", "counterpoint"),
    [
        ("dns", "Name resolution", "address check passed"),
        ("network", "external", "nearby Mac"),
        ("ping", "filtering", "Address and DNS checks passed"),
        ("degraded", "Partial DNS", "address check passed"),
    ],
)
def test_cross_checks_explain_uncertainty_instead_of_claiming_a_provider_outage(
    status, reason, counterpoint
):
    rows = checks(15, 20, 15, 10)
    rows[-1].update(status=status, peers=1, lan=1)
    result = assess(rows, "a", 1000)
    assert reason in result.cause
    assert counterpoint in result.conflicts
    assert result.next_step and len(result.lines) == 4
    assert all(item.score is None for item in result.scores)


def test_service_failures_use_only_allowlisted_stages_and_do_not_lower_generic_scores():
    rows = checks(10, 10, 10)
    services = [
        {"ok": False, "stage": "TLS", "description": "private.test"},
        {"ok": None, "stage": "DNS"},
        {"ok": False, "stage": "private.test"},
    ]
    result = assess(rows, "a", 1000, services=services)
    assert "2 service checks failed" in result.evidence
    assert "TLS" in result.evidence and "DNS" not in result.evidence
    assert "private.test" not in repr(result)
    assert result.scores == assess(rows, "a", 1000).scores


def test_signal_alone_is_not_a_diagnosis():
    rows = checks(15, 15, 15)
    rows[-1]["signal"] = -80
    assert "Wi-Fi" not in assess(rows, "a", 1000).cause
    rows[-1]["loss_pct"] = 5
    result = assess(rows, "a", 1000)
    assert "may contribute" in result.cause
    assert "-80 dBm" in result.evidence
