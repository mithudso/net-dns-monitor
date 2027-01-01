"""Synthetic periods with profile changes and partial warning follow-up."""

import sqlite3
from contextlib import closing
from datetime import datetime

import pytest

from netdnsmonitor import isp_pdf
from netdnsmonitor import network_health as health
from netdnsmonitor import observations as obs

NOW = 1_800_000_000
WEEK = 7 * obs.DAY
HOME = "private-home-suppressed"
OTHER = "private-hotspot-suppressed"


def check(offset, network=HOME, *, status="healthy", rtt=30, risk="", radio=None):
    row = obs.reading(
        NOW + offset, 30, {}, {"rtt_ms": rtt}, radio or {}, confirmed=False, network=network
    )
    row.update(status=status, risk=risk, tracking=1)
    return row


def test_provider_scope_hides_other_network_downtime_labels_and_latencies():
    rows = [
        check(-150),
        check(-120, rtt=40),
        check(-90, OTHER, status="network", rtt=400),
        check(-60, OTHER, status="network"),
        check(-30, OTHER),
    ]
    home = obs.coverage_report(rows, NOW, 1, network=HOME)
    other = obs.coverage_report(rows, NOW, 1, network=OTHER)
    assert "Selected network" in home and "measured downtime 0.0 min" in home
    assert "0.5 min measured" in home and "35 ms" in home and "400 ms" not in home
    assert "Confirmed interruptions 1" in other and "measured downtime 1.0 min" in other
    assert "100.0% reliability" in home and "0.0% reliability" in other
    for text in [home, other]:
        assert HOME not in text and OTHER not in text
        assert isp_pdf.render(text).startswith(b"%PDF")


def test_profile_filter_preserves_nonadjacency_and_reports_no_denominator():
    # Filtering first would join two samples of the same path within 30 seconds.
    rows = [check(-45, status="dns"), check(-30, OTHER), check(-15, status="dns")]
    text = obs.coverage_report(rows, NOW, 1, network=HOME)
    assert "Confirmed interruptions 2" in text and "0.0 min measured" in text
    assert "reliability unavailable" in text
    assert "100.0% reliability" not in text


def test_one_minute_crossing_does_not_double_charge_profile_or_week():
    rows = [
        check(-WEEK - 15, status="network"),
        check(-WEEK + 15),
        check(-WEEK + 45),
        check(-10, OTHER),
    ]
    summary = health.weekly_report(rows, NOW, network=HOME)
    assert "Previous 7 days" in summary and "Last 7 days" in summary
    assert "66.7% reliability" in summary and "0.0% reliability" in summary
    assert "66.7 percentage points" in summary and HOME not in summary


def test_weekly_breakdown_keeps_labels_local_and_shows_recurring_checks():
    rows = [
        check(-WEEK - 240),
        check(-WEEK - 210),
        check(-240, status="dns"),
        check(-210),
        check(-180, status="dns"),
        check(-150),
        check(-120, OTHER, rtt=150),
        check(-90, OTHER, rtt=130),
        check(-60, None, rtt=122),
        check(-30, None),
    ]
    labels = {HOME: "House", OTHER: "Airport"}
    text = health.weekly_report(rows, NOW, labels=labels)
    assert "House" in text and "Airport" in text
    assert "DNS" in text and "2 interruptions" in text
    assert datetime.fromtimestamp(NOW - 240).strftime("%H:00") in text
    assert "Next step" in text and "140 ms" in text
    assert "Unidentified" in text
    assert HOME not in text and OTHER not in text
    assert "House" not in health.weekly_report(rows, NOW)
    selected = health.weekly_report(rows, NOW, labels=labels, network=HOME)
    assert "Airport" not in selected and "140 ms" not in selected


def test_no_network_or_history_does_not_claim_perfect_uptime():
    assert "No" in health.compare_networks([], NOW)
    assert "100.0% reliability" not in health.weekly_report([], NOW)
    assert "No" in health.compare_networks([check(-90, None)], NOW)


def test_adaptation_needs_enough_prior_healthy_samples_on_same_network():
    recent = [check(i * 30, rtt=t) for i, t in enumerate((45, 70, 90, 110))]
    baseline = [check(i * 30, rtt=100) for i in range(-30, 0)]
    assert obs.risk_signal(recent) == "Latency"
    assert not obs.risk_signal(baseline + recent)
    for changes in [
        {"network": OTHER},
        {"status": "network"},
        {"tracking": 0},
        {"at": NOW + 200},
    ]:
        assert obs.risk_signal([dict(r, **changes) for r in baseline] + recent) == "Latency"
    assert obs.risk_signal(baseline[-3:] + recent) == "Latency"
    assert obs.risk_signal(baseline + recent[:-1] + [check(90, rtt=161)]) == "Latency"


def test_outcomes_count_missed_interruptions_once_and_exclude_unmeasured_windows():
    rows = [check(i * 30) for i in range(88)]
    rows[0]["risk"] = rows[1]["risk"] = rows[22]["risk"] = rows[84]["risk"] = "Latency"
    rows[4].update(status="unknown", event="Failed check awaiting confirmation")
    rows[5]["status"] = rows[6]["status"] = "dns"
    rows[52]["status"] = rows[53]["status"] = "network"
    assert obs.track_record(rows) == {(HOME, "Latency"): (1, 2)}
    summary = health.warning_summary(rows, HOME)
    assert "1 hit" in summary and "1 false alarm" in summary
    assert "1 missed" in summary and "1 incomplete" in summary
    assert "No" in health.warning_summary(rows, OTHER)
    assert "1 missed" not in health.warning_summary([dict(r, tracking=0) for r in rows], HOME)
    rows[43]["network"] = OTHER
    assert "1 missed" not in health.warning_summary(rows, HOME)


def test_gap_censors_a_miss_and_an_earlier_warning():
    rows = [check(i * 30) for i in range(22)]
    rows[0]["risk"] = "DNS time"
    rows[9] = obs.marker(NOW + 270, "sleep", "Asleep")
    rows[20]["status"] = "network"
    text = health.warning_summary(rows, HOME)
    assert "1 incomplete" in text and "1 missed" not in text and "1 false alarm" not in text


@pytest.mark.parametrize(
    ("issue", "expected"),
    [
        ({"rssi_dbm": -80}, "Weak signal"),
        ({"rssi_dbm": -60, "noise_dbm": -69}, "noise"),
        ({"channel_load_pct": 81}, "Busy channel"),
        ({"roamed": True}, "Roaming"),
        ({"loaded_delay_ms": 140}, "traffic"),
    ],
)
def test_wifi_advice_pairs_measured_conditions_and_problems_without_blame(issue, expected):
    good = dict(rssi_dbm=-57, noise_dbm=-90, channel_load_pct=21, roamed=False, loaded_delay_ms=0)
    rows = [
        check(-180, status="dns", radio={**good, **issue}),
        check(-150, radio=good),
        check(-120, status="degraded", radio={**good, **issue}),
        check(-90, radio=good),
        check(-60, OTHER, radio={**good, **issue}),
        check(-30, status="unknown", radio=issue),
    ]
    text = health.wifi_advice(rows, HOME)
    assert expected in text and "2/2" in text and "0/2" in text
    assert "cause" in text and "Next step" in text
    assert not health.wifi_advice(rows, OTHER)
    assert not health.wifi_advice([check(-30, status="dns")], HOME)


def test_legacy_store_upgrades_without_assuming_old_telemetry(tmp_path):
    path = tmp_path / "legacy.sqlite3"
    path.touch(mode=0o600)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("""CREATE TABLE samples(
                at REAL PRIMARY KEY, status TEXT, cadence REAL, network TEXT,
                rtt_ms REAL, loss_pct REAL, dns_ms REAL, signal REAL, lan INTEGER,
                peers INTEGER, event TEXT, risk TEXT)""")
        db.execute(
            "INSERT INTO samples (at, status, cadence, network) VALUES(?,?,?,?)",
            (NOW - 60, "healthy", 30, HOME),
        )
    log = obs.Log(path)
    assert log.read(NOW)[0]["tracking"] is None
    recent = check(
        -30,
        radio=dict(
            rssi_dbm=-75,
            noise_dbm=-90,
            channel_load_pct=88,
            roamed=True,
            loaded_delay_ms=52,
            bssid="hidden.example",
        ),
    )
    log.append([recent])
    earlier, later = obs.Log(path).read(NOW)
    assert earlier["noise"] is None and earlier["roamed"] is None and later == recent
    assert b"hidden.example" not in path.read_bytes()


def test_censored_warning_does_not_hide_new_warning_after_switch():
    rows = [
        check(0, risk="Latency"),
        check(30, OTHER),
        check(60),
        check(90, risk="Latency"),
        check(120, status="dns"),
    ]
    assert obs.track_record(rows) == {(HOME, "Latency"): (1, 1)}
    summary = health.warning_summary(rows, HOME)
    assert "1 hit" in summary and "1 incomplete" in summary


def test_future_samples_cannot_establish_current_coverage_or_warning_outcomes():
    rows = [check(-15, risk="Latency"), check(15, status="network")]
    for text in (
        obs.coverage_report(rows, NOW, 7),
        health.weekly_report(rows, NOW),
        health.compare_networks(rows, NOW),
    ):
        assert "100.0% reliability" not in text
        assert "reliability unavailable" in text
    assert "1 incomplete" in health.weekly_report(rows, NOW)


def test_warning_before_week_prevents_false_miss_inside_week():
    rows = [check(i * 30) for i in range(-25, 4)]
    rows[-5]["risk"] = "DNS time"
    rows[-2]["status"] = "dns"
    assert "1 missed" not in health.warning_summary(rows, HOME, since=NOW)
    rows[-5]["risk"] = ""
    assert "1 missed" in health.warning_summary(rows, HOME, since=NOW)


def test_previous_networks_and_weekly_wifi_names_remain_consistent():
    rows = [
        check(-WEEK - 60, OTHER),
        check(-WEEK - 30, OTHER, rtt=50),
        check(-150, None),
        check(-120, radio={"rssi_dbm": -80}, status="dns"),
        check(-90, radio={"rssi_dbm": -80}, status="dns"),
        check(-60),
        check(-30),
    ]
    named = health.weekly_report(rows, NOW, labels={HOME: "Desk", OTHER: "Cabin"})
    assert "Cabin" in named and "40 ms" in named
    assert "Desk" in named
    anonymous = health.weekly_report(rows, NOW)
    affected = next(
        line.split(" · ")[0] for line in anonymous.splitlines() if "Weak signal" in line
    )
    assert any(
        line.startswith(affected) and "1 interruption" in line for line in anonymous.splitlines()
    )


def test_no_radio_no_wifi_diagnosis_even_during_loaded_delay():
    rows = [check(i * 30, status="dns", radio={"loaded_delay_ms": 90}) for i in range(5)]
    assert not health.wifi_advice(rows, HOME)


def test_flat_condition_rate_does_not_blame_radio_for_every_problem():
    rows = [
        check(-90, status="dns", radio={"rssi_dbm": -80}),
        check(-60, status="dns", radio={"rssi_dbm": -55}),
        check(-30, radio={"rssi_dbm": -80}),
    ]
    assert not health.wifi_advice(rows, HOME)


def test_threshold_can_fall_on_stable_network_only_after_24_eligible_samples():
    recent = [check(30 * i, rtt=rtt) for i, rtt in enumerate([10, 25, 45, 61])]
    baseline = [check(30 * i, rtt=10) for i in range(-24, 0)]
    assert not obs.risk_signal(baseline[1:] + recent)
    assert obs.risk_signal(baseline + recent) == "Latency"
    assert not obs.risk_signal([dict(r, at=r["at"] - WEEK) for r in baseline] + recent)
    baseline[0]["risk"] = "Latency"
    assert not obs.risk_signal(baseline + recent)


def test_short_downtime_and_partial_coverage_remain_visible_after_rounding():
    assert obs.percent(1 - 1 / 70_000) == ">99.9%"
    assert obs.percent(0) == "0.0%"
    assert obs.percent(1 / 70_000) == "<0.1%"
    assert obs.percent(1) == "100.0%"
