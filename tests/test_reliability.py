"""Product contracts exercised with local journal files, fakes and no network."""

import threading
from unittest.mock import patch

import pytest

from netdnsmonitor import app
from netdnsmonitor.config import DEFAULT_CONFIG, ConfigError, validate_config
from netdnsmonitor.state_machine import StateMachine


def test_no_measurements_hold_the_gate():
    machine = StateMachine(lambda: {}, lambda _: pytest.fail(), lambda _: pytest.fail())
    for _ in range(4):
        assert machine.tick() is None
    assert machine.monitor_error
    assert machine.flap_gate.consecutive_failures == 0
    machine.prober = lambda: {"external_reachable": True, "dns_ok": True}
    machine.tick()
    assert machine.monitor_error is None


def test_fresh_resolution_starts_with_configured_anchors(tmp_path):
    config = dict(
        DEFAULT_CONFIG, resolution_log_path=str(tmp_path / "retry"), domains=["a.test", "a.test"]
    )
    with patch.object(app, "resolve_domains_parallel", return_value=[]) as resolve:
        app.build_resolution_job(config)()
    assert resolve.call_args.args[0] == [
        "a.test",
        config["control_domain"],
        *config["dns_controls"],
    ]


@pytest.mark.parametrize(
    "key,value",
    [
        ("recovery_mode", "weird"),
        ("maintenance_window", "34:30-22:00"),
        ("repair_budget", True),
        ("performance_sensitivity", 3),
        ("local_ai_model", "my model\n"),
    ],
)
def test_reliability_settings_validation(key, value):
    with pytest.raises(ConfigError):
        validate_config({key: value})


def test_timer_runs_only_one_poll_and_drains_on_main(tmp_path):
    controller = app.NetDnsMonitorApp(config_path=str(tmp_path / "none"))
    release = threading.Event()
    calls = []

    def probe():
        calls.append(threading.current_thread())
        release.wait(3)
        return {"external_reachable": True, "dns_ok": True}

    controller.state_machine.prober = probe
    controller.schedule_poll()
    controller.schedule_poll()
    release.set()
    controller._poll_thread.join(4)
    controller._drain_polls()
    assert len(calls) == 1 and calls[0] != threading.current_thread()
    assert controller._last_poll_at is not None


def _machine(mode="automatic", **overrides):
    from netdnsmonitor.recovery import RecoveryPolicy

    ran = []
    machine = StateMachine(
        lambda: {"external_reachable": True, "dns_ok": False},
        lambda step, *_: ran.append(step) or "attempted",
        lambda _: None,
        failure_threshold=1,
        success_threshold=1,
    )
    machine.policy = RecoveryPolicy(dict(overrides, recovery_mode=mode))
    return machine, ran


@pytest.mark.parametrize("mode", ["observe", "assist"])
def test_only_checks_without_approval(mode):
    machine, ran = _machine(mode)
    report = machine.tick()
    assert ran and all(step.kind == "check" for step in ran)
    assert report["recheck_ok"] is False
    assert bool(machine.policy.pending) == (mode == "assist")


def test_approval_covers_a_single_attempt_and_is_invalidated_by_recovery():
    machine, ran = _machine("assist")
    machine.tick()
    approval = machine.policy.pending[0]
    assert "attempted" in machine.policy.approve(machine, approval)
    assert "Expired" in machine.policy.approve(machine, approval)
    assert sum(step.kind == "repair" for step in ran) == 1
    machine, ran = _machine("assist")
    machine.tick()
    approval = machine.policy.pending[0]
    machine.prober = lambda: {"external_reachable": True, "dns_ok": True}
    assert "diagnosis changed" in machine.policy.approve(machine, approval)
    assert not machine.policy.pending
    assert all(step.kind == "check" for step in ran)


def test_maintenance_budget_cooldown_and_switching_are_independent():
    from datetime import datetime

    from netdnsmonitor.ladder import FAILOVER_STEP, NETWORK_LADDER
    from netdnsmonitor.recovery import RecoveryPolicy

    now = [0.0]
    hour = [23]
    p = RecoveryPolicy(
        dict(
            recovery_mode="resilient",
            maintenance_window="22:00-06:00",
            repair_budget=1,
            repair_cooldown_seconds=7200,
        ),
        clock=lambda: now[0],
        local_time=lambda: datetime(2026, 1, 1, hour[0]),
    )
    assert not p.allow_failback()
    assert "maintenance" in p.hold(FAILOVER_STEP, "network")
    hour[0] = 2
    assert p.maintenance()
    hour[0] = 6
    assert p.allow_failback()
    assert p.hold(FAILOVER_STEP, "network") is None
    assert "budget" in p.hold(NETWORK_LADDER[2], "network")
    now[0] = 3601
    assert "cooling" in p.hold(FAILOVER_STEP, "network")
    now[0] = 7200
    assert p.hold(FAILOVER_STEP, "network") is None
    assert "observe" in RecoveryPolicy({}).hold(FAILOVER_STEP, "network")
    assert "resilient" in RecoveryPolicy({"recovery_mode": "automatic"}).hold(
        FAILOVER_STEP, "network"
    )


def test_existing_failover_choice_survives_config_upgrade(tmp_path):
    from netdnsmonitor.config import load_config

    path = tmp_path / "settings"
    path.write_text("failover_enabled: true\n")
    assert load_config(str(path))["recovery_mode"] == "resilient"
    path.write_text("failover_enabled: true\nrecovery_mode: observe\n")
    assert load_config(str(path))["recovery_mode"] == "observe"


class _Dashboard:
    def __init__(self):
        self.view = {}
        self.filters = ("", "day")

    def set_overview(self, values):
        assert threading.current_thread() is threading.main_thread()
        self.view.update(values)

    def history_filters(self):
        return self.filters


def _drain(controller):
    import time

    end = time.monotonic() + 4
    while controller.reliability.running and time.monotonic() < end:
        controller.reliability.drain(controller)
        time.sleep(0.01)
    assert not controller.reliability.running


def test_worker_declares_dns_during_slow_checks_then_recovers_and_exports(tmp_path):
    import time
    from pathlib import Path

    controller = app.NetDnsMonitorApp(config_path=str(tmp_path / "none"))
    controller._dashboard = _Dashboard()
    controller.state_machine, _ = _machine("observe")
    calls, notices, opened = [], [], []
    controller._begin_localization = lambda: calls.append("compare")
    controller._notify = lambda title, msg: notices.append(msg)
    controller._send_notification = lambda msg: None
    controller._open_path = opened.append
    started, release = threading.Event(), threading.Event()

    def slow(*args):
        started.set()
        release.wait(5)
        return "private.example"

    controller.state_machine.repair_executor = slow
    controller.schedule_poll()
    try:
        assert started.wait(3)
        controller._drain_polls()
        assert controller.forensic.is_open and calls == ["compare"]
        assert controller._poll_thread.is_alive()
    finally:
        release.set()
    controller._poll_thread.join(3)
    controller._drain_polls()
    assert len(controller.forensic.episode["events"]) > 1
    assert calls == ["compare"]
    controller.state_machine.prober = lambda: {"external_reachable": True, "dns_ok": True}
    controller.tick()
    controller.tick()
    assert len(notices) == 1 and "seconds" in notices[0]
    assert not controller.forensic.is_open
    controller.reliability.refresh(controller)
    _drain(controller)
    view = controller._dashboard.view
    assert "passed" in view["headline"]
    controller.handle_dashboard_action("history_preview")
    _drain(controller)
    assert "private.example" in view["history"] and "Report ·" in view["history"]
    assert "private.example" not in view["preview"]
    controller._dashboard.filters = ("different", "week")
    controller.handle_dashboard_action("history_export")
    assert not opened
    controller._dashboard.filters = ("", "day")
    controller.handle_dashboard_action("history_preview")
    _drain(controller)
    controller.handle_dashboard_action("history_export")
    _drain(controller)
    assert Path(opened[0]).read_text() == view["preview"]
    controller.handle_dashboard_action("insights")
    _drain(controller)
    assert "Latest detection · DNS" in controller.reliability.explanation
    controller.handle_dashboard_action("setup_done")
    _drain(controller)
    assert controller.reliability.marker.exists()
    assert not controller.reliability.first_run
    controller._last_poll_at = time.time() - 10000
    controller.reliability.refresh(controller)
    assert "unknown" in view["confidence"]


def test_auth_required_and_key_rotation_forget_persisted_sightings(tmp_path):
    controller = app.NetDnsMonitorApp(config_path=str(tmp_path / "none"))
    controller.config["peer_require_auth"] = True
    controller._read_peer_key()
    assert not controller._start_peer_network()
    assert controller.peer_error
    controller.peer_registry.observe("old", address="192.0.2.2")
    controller.credentials.set("NETDNS_PEER_KEY", "x" * 32)
    controller._read_peer_key()
    assert not controller.peer_error
    assert not controller.peer_registry.addresses_to_probe()


def test_new_selection_replaces_a_slow_history_request(tmp_path):
    controller = app.NetDnsMonitorApp(config_path=str(tmp_path / "none"))
    controller._dashboard = _Dashboard()
    controller.handle_dashboard_action("history_preview")
    controller._dashboard.filters = ("changed", "month")
    controller.handle_dashboard_action("history_refresh")
    _drain(controller)
    assert "30 days" in controller._dashboard.view["history_status"]
    assert controller._dashboard.view["preview"] is None
    assert controller.reliability.review is None


def test_monitor_failure_is_visible_and_not_a_network_outage(tmp_path):
    controller = app.NetDnsMonitorApp(config_path=str(tmp_path / "none"))
    controller._dashboard = _Dashboard()
    controller.state_machine.prober = lambda: {}
    controller.tick()
    controller.reliability.refresh(controller)
    _drain(controller)
    assert "Monitoring needs attention" in controller._dashboard.view["headline"]
    assert not controller.forensic.is_open


def test_setup_check_cannot_trigger_poll_or_repairs(tmp_path):
    controller = app.NetDnsMonitorApp(config_path=str(tmp_path / "none"))
    controller._dashboard = _Dashboard()
    controller._refresh_privilege_status = lambda: None
    controller.setup_probe = lambda: {"external_reachable": True, "dns_ok": False}
    controller.handle_dashboard_action("setup_check")
    _drain(controller)
    assert controller._poll_thread is None
    assert controller._last_poll_at is None
    assert controller.state_machine.flap_gate.consecutive_failures == 0
    assert "DNS Failed" in controller.reliability.setup_status


def test_stale_samples_cannot_repaint_healthy_cards(tmp_path):
    import time

    controller = app.NetDnsMonitorApp(config_path=str(tmp_path / "none"))
    controller._dashboard = _Dashboard()
    controller.ping_stats.update(at=time.time() - 100, rtt_ms=30, loss_pct=0)
    controller.state_machine.last_probe = {"external_reachable": True, "dns_ok": True}
    controller.state_machine.observed_at = time.time() - 1000
    controller._complete_poll((None, None, None, None, None))
    controller.reliability.refresh(controller)
    _drain(controller)
    view = controller._dashboard.view
    assert "unknown" in view["confidence"]
    assert "Ping loss" not in view["evidence"]
    assert dict(view["network"])["Internet"] == "No reading"
    assert dict(view["network"])["This Mac"] == "Awaiting ping"


def test_summary_cannot_overwrite_a_later_incident(tmp_path):
    controller = app.NetDnsMonitorApp(config_path=str(tmp_path / "none"))
    controller._dashboard = _Dashboard()
    reliability = controller.reliability
    reliability.refresh(controller)
    reliability.invalidate_summary()
    reliability.refresh(controller)
    _drain(controller)
    assert not reliability.summary
    assert reliability.summary_due == 0
    reliability.refresh(controller)
    _drain(controller)
    assert reliability.summary
