"""Synthetic observation sequences exercise the customer's complete review and export flow."""

import os
import time
from datetime import UTC, datetime

import pytest

from netdnsmonitor import isp_pdf, replay
from netdnsmonitor import observations as obs
from netdnsmonitor.activity import repair_event
from netdnsmonitor.app import NetDnsMonitorApp

NOW = 1_800_000_000


def sample(t=0, rtt=40, status="healthy", network="home"):
    row = obs.reading(
        NOW + t,
        30,
        {"external_reachable": True, "dns_ok": True, "dns_ms": 19},
        {"rtt_ms": rtt, "loss_pct": 0},
        {"rssi_dbm": -50},
        confirmed=False,
        network=network,
    )
    row["status"] = status
    return row


@pytest.mark.parametrize(
    ("addr", "dns", "confirmed", "expected"),
    [
        (True, False, True, "dns"),
        (False, None, True, "network"),
        (False, True, False, "unknown"),
        (None, None, True, "unknown"),
        (True, True, False, "ping"),
        (True, None, True, "unknown"),
    ],
)
def test_only_confirmed_failures_count(addr, dns, confirmed, expected):
    row = obs.reading(
        NOW,
        30,
        {"external_reachable": addr, "dns_ok": dns},
        {"down": True},
        {},
        confirmed=confirmed,
    )
    assert row["status"] == expected


def test_log_persists_no_network_names_and_refuses_links(tmp_path):
    log = obs.Log(tmp_path / "test.db")
    assert not log.read(NOW)
    log.append([dict(sample(), hostname="secret.example", domain_results={"secret": False})])
    assert log.read(NOW) == [sample()]
    assert not os.stat(log.path).st_mode & 0o077
    assert b"secret.example" not in log.path.read_bytes()
    link = tmp_path / "link"
    link.symlink_to(log.path)
    with pytest.raises(OSError):
        obs.Log(link).append([sample(20)])


def test_gaps_never_extend_confirmed_outages_or_train_forecasts():
    rows = [
        sample(0, status="dns"),
        sample(30, status="network"),
        obs.marker(NOW + 60, "sleep", "Asleep"),
        obs.marker(NOW + 660, "unknown", "Wake"),
        sample(700, status="ping"),
        sample(730),
        sample(1100),
    ]
    summary = obs.coverage_report(rows, NOW + 1150, 1)
    assert "10.0 min asleep" in summary
    assert "measured downtime 0.5 min" in summary and "ping-only loss 0.5 min" in summary
    assert "1.0 min measured" in summary
    assert {"Last 1 day", "Previous 1 day"} <= set(summary.splitlines())
    week = obs.coverage_report(rows, NOW + 1150, 7)
    assert {"Last 7 days", "Previous 7 days"} <= set(week.splitlines())
    assert "Monitoring gap" in [r["event"] for r in obs.compact(rows, NOW + 1150)]
    assert "home" not in summary


def test_risk_requires_identifiable_contiguous_network_with_increasing_values():
    rows = [sample(i * 30, 20 + 30 * i) for i in range(4)]
    assert obs.risk_signal(rows) == "Latency"
    for last in [
        sample(90, 100, network=None),
        sample(300, 200),
        sample(90, 40),
        sample(90, 150, "network"),
        sample(90, 200, network="work"),
    ]:
        assert not obs.risk_signal([*rows[:3], last])


def test_historical_success_rate_uses_completed_windows_only():
    rows = [sample(30 * i) for i in range(49)]
    for i in (0, 1, 22, 47):
        rows[i]["risk"] = "Latency"
    rows[5]["status"] = "dns"
    scores = obs.track_record(rows)
    assert scores == {("home", "Latency"): (1, 2)}
    assert "1 of 2" in obs.forecast(rows[47], scores)
    rows[24]["status"] = "sleep"
    assert obs.track_record(rows) == {("home", "Latency"): (1, 1)}


def test_five_minute_recap_and_comparison_respect_evidence():
    rows = [sample(-400, 99, "network"), sample(-90, 200), sample(-60, 140, "dns"), sample(-30, 40)]
    rows[2]["event"] = repair_event(
        {"ladder_results": [{"kind": "repair", "outcome": "partial"}], "recheck_ok": False}
    )
    text = replay.recap(rows, [], NOW)
    assert "DNS failed" in text and "1 failed check" in text and "recheck failed" in text
    assert "200 → 40" in replay.compare(rows)
    assert "alone" in replay.recap(
        [], [{"at": datetime.fromtimestamp(NOW, UTC).isoformat(), "down": True}], NOW
    )
    assert "No observations" in replay.recap([], [], NOW)
    assert "·" in replay.sparkline([{"rtt_ms": None, "loss_pct": 100}])
    assert not repair_event(
        {"ladder_results": [{"kind": "repair", "outcome": "skipped: observe mode"}]}
    )


def test_pdf_valid_offsets_escaping_and_private_write(tmp_path):
    path = tmp_path / "summary.pdf"
    isp_pdf.write(path, "DNS (failure) · 1m\n" * 100)
    data = path.read_bytes()
    assert data.startswith(b"%PDF-1.4") and b"/Count 3" in data
    assert not os.stat(path).st_mode & 0o077
    offset = int(data.split(b"startxref\n")[-1].splitlines()[0])
    entries = data[offset:].splitlines()
    assert entries[0] == b"xref"
    for idx, entry in enumerate(entries[3:13], 1):
        assert data[int(entry[:10]) :].startswith(f"{idx} 0 obj".encode())


class Dashboard:
    filters = ("", "day")

    def __init__(self):
        self.view = {}

    def history_filters(self):
        return self.filters

    def set_overview(self, values):
        self.view.update(values)


def drain(app):
    limit = time.monotonic() + 5
    while app.reliability.running and time.monotonic() < limit:
        app.reliability.drain(app)
        time.sleep(0.005)
    assert not app.reliability.running


def test_readonly_recap_review_and_filtered_pdf_export(tmp_path):
    app = NetDnsMonitorApp(config_path=str(tmp_path / "none"))
    app._dashboard = Dashboard()
    app.state_machine.prober = lambda: {
        "external_reachable": True,
        "dns_ok": True,
        "dns_notice": "One name failed",
        "dns_details": {"private.example": "timeout"},
    }
    app.config["reports_dir"] = str(tmp_path)
    paths = []
    app._open_path = paths.append
    app.tick()
    drain(app)
    app.reliability.handle(app, "what_happened")
    app.reliability.refresh(app)
    drain(app)
    assert "One name failed" in app._dashboard.view["recap"]
    assert "private.example" in app._dashboard.view["details"]
    app.reliability.handle(app, "history_preview")
    drain(app)
    text = app._dashboard.view["preview"]
    assert "Monitoring coverage" in text and "private.example" not in text
    app._dashboard.filters = ("other", "week")
    app.reliability.handle(app, "export_pdf")
    assert not paths
    app._dashboard.filters = ("", "day")
    app.reliability.handle(app, "export_pdf")
    drain(app)
    assert len(paths) == 1
    assert next(tmp_path.glob("*.pdf")).read_bytes() == isp_pdf.render(text)


def test_power_transition_clears_stale_observations_and_requests_poll(tmp_path):
    app = NetDnsMonitorApp(config_path=str(tmp_path / "none"))
    requested = []
    app.schedule_poll = lambda: requested.append(1)
    activity = app.reliability.activity
    now = time.time()
    activity.power(app, False, now - 10)
    activity.power(app, True, now)
    drain(app)
    assert requested == [1] and app._last_poll_at is None
    assert [r["status"] for r in activity.recent] == ["sleep", "unknown"]


def test_period_boundaries_clip_sleep_and_measured_intervals(tmp_path):
    log = obs.Log(tmp_path / "history.db")
    log.append(
        [
            obs.marker(NOW - 25 * 3600, "sleep", "Asleep"),
            obs.marker(NOW - 23 * 3600, "unknown", "Wake"),
        ]
    )
    rows = log.read(NOW, 1, predecessor=True)
    assert obs.coverage_report(rows, NOW, 1).count("60.0 min asleep") == 2
    crossing = [sample(-86415, status="network"), sample(-86385)]
    assert obs.coverage_report(crossing, NOW, 1).count("0.2 min measured") == 2


def test_missing_and_failed_checks_cannot_use_a_previous_dns_notice(tmp_path):
    from netdnsmonitor.reliability import _network, _summary

    app = NetDnsMonitorApp(config_path=str(tmp_path / "settings"))
    app.state_machine.last_probe = dict(
        external_reachable=True, dns_ok=True, dns_notice="One name failed"
    )
    assert "Waiting" in _summary(app, {})["headline"]
    assert dict(_network(app))["Internet"] == "No reading"
    app._last_poll_at = time.time()
    app._tick_failures = 1
    assert _summary(app, {})["headline"] == "Monitoring needs attention"
    app._tick_failures = 0
    assert "One name failed" in _summary(app, {})["evidence"]


def test_sleep_resets_streak_without_claiming_recovery():
    from netdnsmonitor.state_machine import StateMachine

    state = StateMachine(
        lambda: dict(external_reachable=True, dns_ok=False),
        lambda *_: pytest.fail(),
        lambda *_: pytest.fail(),
    )
    state.tick()
    state.interrupt_observations()
    state.tick()
    assert state.flap_gate.state == "healthy" and state.flap_gate.consecutive_failures == 1
    state.flap_gate.record(False)
    state.flap_gate.record(True)
    state.interrupt_observations()
    state.prober = lambda: dict(external_reachable=True, dns_ok=True)
    state.tick()
    assert state.flap_gate.state == "incident" and state.flap_gate.consecutive_successes == 1


def test_default_gate_pending_check_preserves_warning_outcome_but_not_downtime(tmp_path):
    from netdnsmonitor.flap_gate import FlapGate

    rows = [sample(i * 30, 20 + 30 * i) for i in range(4)]
    rows[-1]["risk"] = obs.risk_signal(rows)
    gate = FlapGate()
    for at in (120, 150):
        rows.append(
            obs.reading(
                NOW + at,
                30,
                {"external_reachable": True, "dns_ok": False},
                {},
                {},
                confirmed=gate.record(False) == "incident",
                network="home",
            )
        )
    log = obs.Log(tmp_path / "history.db")
    log.append(rows)
    saved = log.read(NOW + 180)
    assert [r["status"] for r in saved[-2:]] == ["unknown", "dns"]
    assert "measured downtime 0.0 min" in obs.coverage_report(saved, NOW + 180, 1)
    assert obs.track_record(saved) == {("home", "Latency"): (1, 1)}
    for interrupted in [
        obs.marker(NOW + 120, "unknown", "Check unavailable"),
        dict(saved[-2], network="work"),
        dict(saved[-2], at=NOW + 144),
        dict(saved[-2], event=""),
    ]:
        assert not obs.track_record([*saved[:-2], interrupted, saved[-1]])


def test_only_report_preview_reads_the_measurement_archive(tmp_path):
    app = NetDnsMonitorApp(config_path=str(tmp_path / "none"))
    app._dashboard = Dashboard()
    reads = []
    controller = app.reliability
    controller.activity.log.read = lambda *args, **kwargs: reads.append((args, kwargs))
    controller.refresh(app)
    drain(app)
    controller.handle(app, "history_refresh")
    drain(app)
    assert not reads
    controller.handle(app, "history_preview")
    drain(app)
    assert len(reads) == 1 and reads[0][0][1] == 2 and reads[0][1] == {"predecessor": True}
