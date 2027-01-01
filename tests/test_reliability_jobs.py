"""Controller jobs with a deterministic worker queue, temporary storage and no services."""

import json
import time
from collections import deque
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from netdnsmonitor import forensic_log, reliability
from netdnsmonitor.config import DEFAULT_CONFIG
from netdnsmonitor.updates import UpdateResult


@pytest.fixture
def jobs(tmp_path, monkeypatch):
    # Run the real job wrapper and completion queue, but choose exactly when
    # workers start so a settings change in flight never races a sleep.
    pending = deque()

    def thread(*, target, **kwargs):
        return SimpleNamespace(start=lambda: pending.append(target))

    clock = Mock(wraps=time)
    clock.time.return_value = 1_800_000_000
    clock.monotonic.return_value = 100
    monkeypatch.setattr(reliability, "time", clock)
    monkeypatch.setattr(reliability, "threading", SimpleNamespace(Thread=thread))
    app = SimpleNamespace(
        config=dict(
            DEFAULT_CONFIG,
            history_path=str(tmp_path / "history.jsonl"),
            fleet_server_state_path=str(tmp_path / "fleet.json"),
            peer_discovery_enabled=False,
        ),
        capabilities=SimpleNamespace(
            is_app_store=False, fleet_reporting=True, network_order_write=False
        ),
        state_machine=SimpleNamespace(
            monitor_error=None,
            flap_gate=SimpleNamespace(state="healthy"),
            last_probe={"external_reachable": True, "dns_ok": True},
            deferred_analysis=False,
            retry_deferred=Mock(return_value=None),
        ),
        forensic=SimpleNamespace(episode=None, note=Mock()),
        ping_stats={},
        fault_verdict=None,
        failover=None,
        peer_network=None,
        peer_error=None,
        choice_prompt=Mock(return_value=False),
        _notify=Mock(),
        _last_snapshot=None,
        _snapshot_at=clock.time(),
        _privilege_status_thread=None,
        _last_poll_at=clock.time(),
        _tick_failures=0,
        _poll_thread=None,
        _dashboard=Mock(),
        _permission_rows=lambda: [],
    )
    controller = reliability.ReliabilityController(app)
    app.reliability = controller
    controller.summary_due = float("inf")
    controller.monitor = Mock()
    controller.updater = Mock()

    def finish():
        while pending:
            pending.popleft()()
            controller.drain(app)
        assert not controller.running

    return app, controller, finish


def test_daily_updates_check_current_consent_and_wait_a_full_day(jobs):
    app, controller, finish = jobs
    check = controller.updater.check_for_updates
    check.return_value = UpdateResult("current", "Up to date")
    controller.poll(app)
    finish()
    check.assert_not_called()

    app.config["automatic_updates"] = True
    controller.poll(app)
    controller.poll(app)
    finish()
    check.assert_called_once()
    consent = check.call_args.kwargs["consent"]
    assert check.call_args == call(automatic=True, install=True, consent=consent)
    assert consent() is True
    app.config["automatic_updates"] = False
    assert consent() is False

    app.config["automatic_updates"] = True
    reliability.time.monotonic.return_value += 86399
    controller.poll(app)
    finish()
    check.assert_called_once()
    reliability.time.monotonic.return_value += 1
    controller.poll(app)
    finish()
    assert check.call_count == 2
    app.choice_prompt.assert_not_called()


@pytest.mark.parametrize("accept", [False, True])
def test_manual_update_requires_confirmation_of_the_reviewed_offer(jobs, accept):
    app, controller, finish = jobs
    app.choice_prompt.return_value = accept
    offer = UpdateResult("available", "Release available", "Improved diagnostics", "2.0", 42)
    ready = UpdateResult("ready", "Install at quit")
    check = controller.updater.check_for_updates
    check.side_effect = [offer, ready]
    assert controller.handle(app, "check_updates")
    finish()
    app.choice_prompt.assert_called_once()
    title, details, *_ = app.choice_prompt.call_args.args
    assert offer.version in title and offer.notes in details
    if accept:
        assert check.call_args_list == [call(), call(install=True, expected=offer)]
        app._notify.assert_called_once_with("Update ready", ready.message)
    else:
        check.assert_called_once_with()
        app._notify.assert_not_called()
    assert not app.config["automatic_updates"]


def test_no_updates_when_no_supported_updater(jobs):
    app, controller, finish = jobs
    controller.updater = None
    app.config["automatic_updates"] = True
    controller.poll(app)
    controller.handle(app, "check_updates")
    controller.refresh(app)
    finish()
    assert "check_updates" not in app._dashboard.set_overview.call_args.args[0]["actions"]
    app.choice_prompt.assert_not_called()


def test_deferred_analysis_waits_for_both_opt_ins_and_a_healthy_monitor(jobs):
    app, controller, finish = jobs
    machine = app.state_machine
    retry = machine.retry_deferred
    retry.return_value = "Historical incident analysis"
    machine.deferred_analysis = True
    controller.poll(app)
    app.config["deferred_analysis"] = True
    machine.deferred_analysis = False
    controller.poll(app)
    machine.deferred_analysis = True
    machine.flap_gate.state = "incident"
    controller.poll(app)
    machine.flap_gate.state = "healthy"
    machine.monitor_error = "No measurements"
    controller.poll(app)
    finish()
    retry.assert_not_called()
    app.forensic.note.assert_not_called()

    machine.monitor_error = None
    controller.poll(app)
    controller.poll(app)
    finish()
    retry.assert_called_once_with()
    assert controller.analysis == retry.return_value
    app.forensic.note.assert_called_once_with(
        forensic_log.ESCALATION, "deferred", result=retry.return_value
    )
    retry.return_value = None
    controller.poll(app)
    finish()
    assert app.forensic.note.call_count == 1


def test_failed_performance_job_removes_stale_warning_and_error_details(jobs):
    app, controller, finish = jobs
    app.config["performance_enabled"] = True
    warning = {"warnings": ["Loss rising"], "alert": "Loss rising", "summary": "Watch"}
    controller.monitor.sample.side_effect = [warning, PermissionError("sensitive.example")]
    controller.poll(app)
    finish()
    controller.refresh(app)
    assert "reduced performance" in app._dashboard.set_overview.call_args.args[0]["headline"]
    controller.handle(app, "performance_check")
    finish()
    controller.refresh(app)
    view = app._dashboard.set_overview.call_args.args[0]
    assert "passed" in view["headline"]
    assert "performance check unavailable" in view["details"]
    assert "Loss rising" not in view["details"] and "sensitive.example" not in view["details"]
    app._notify.assert_called_once_with("Network performance", "Loss rising")
    assert app.forensic.note.call_count == 1


def test_performance_disabled_before_delivery_suppresses_alert(jobs):
    app, controller, finish = jobs
    app.config["performance_enabled"] = True
    controller.monitor.sample.return_value = {"summary": "Watch", "alert": "Loss rising"}
    controller.poll(app)
    app.config["performance_enabled"] = False
    finish()
    assert not controller.performance
    app._notify.assert_not_called()
    app.forensic.note.assert_not_called()


def test_fleet_requires_capability_and_reports_silence_and_worker_failure(
    jobs, tmp_path, monkeypatch
):
    app, controller, finish = jobs
    state = {"host": "office", "last_seen_epoch": reliability.time.time(), "status": "healthy"}
    (tmp_path / "fleet.json").write_text(json.dumps({"machines": {"id": state}}))
    controller.poll(app)
    finish()
    assert controller.fleet is None
    app.config["fleet_server_enabled"] = True
    app.capabilities.fleet_reporting = False
    controller.poll(app)
    finish()
    assert controller.fleet is None
    app.capabilities.fleet_reporting = True
    controller.poll(app)
    finish()
    assert "office" in controller.fleet and "[healthy]" in controller.fleet
    reliability.time.time.return_value += app.config["fleet_stale_seconds"] + 1
    controller.poll(app)
    finish()
    assert "[silent]" in controller.fleet
    monkeypatch.setattr(reliability, "_fleet", Mock(side_effect=PermissionError("private")))
    controller.poll(app)
    finish()
    controller.refresh(app)
    view = app._dashboard.set_overview.call_args.args[0]
    assert view["fleet"] == "Fleet state unavailable."
    assert "private" not in view["details"]


def test_setup_marker_requires_successful_write_and_survives_relaunch(jobs, monkeypatch):
    app, controller, finish = jobs
    assert controller.first_run
    with monkeypatch.context() as patch:
        patch.setattr(reliability, "_atomic_write", Mock(side_effect=OSError("private")))
        controller.handle(app, "setup_done")
        finish()
    assert controller.first_run and not controller.marker.exists()
    assert "OSError" in controller.message and "private" not in controller.message
    controller.handle(app, "setup_done")
    finish()
    assert controller.marker.read_text() == "1\n"
    assert not reliability.ReliabilityController(app).first_run


def test_manual_check_in_progress_does_not_skip_the_daily_check(jobs):
    app, controller, finish = jobs
    check = controller.updater.check_for_updates
    check.return_value = UpdateResult("current", "Up to date")
    controller.handle(app, "check_updates")
    app.config["automatic_updates"] = True
    controller.poll(app)
    assert controller.update_due == 0
    finish()
    controller.poll(app)
    finish()
    assert check.call_count == 2
    assert check.call_args.kwargs["automatic"]
