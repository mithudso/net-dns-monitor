"""A measurement on a different network cannot prove a previous recovery."""

import json
import threading

import pytest

from netdnsmonitor import forensic_log, incident_history
from netdnsmonitor.app import NetDnsMonitorApp
from netdnsmonitor.state_machine import StateMachine

PASS = {"external_reachable": True, "dns_ok": True}
FAIL = {"external_reachable": True, "dns_ok": False}


@pytest.fixture
def controller(tmp_path, monkeypatch):
    app = NetDnsMonitorApp(config_path=str(tmp_path / "empty"))
    app.forensic = forensic_log.ForensicRecorder(
        str(tmp_path / "events.jsonl"), str(tmp_path / "episodes")
    )
    app.state_machine = StateMachine(lambda: FAIL, lambda *_: "skipped", lambda *_: {})
    app.failover = None
    app.profiles.key = app._peer_profile = "original"
    app.profiles.refresh = lambda: None
    app.profiles.observe = lambda *_: None
    app.reliability.poll = lambda *_: None
    app._begin_localization = lambda: None
    app._refresh_title = lambda: None
    app._send_notification = lambda _: None
    app.notices = []
    app._notify = lambda title, text: app.notices.append(title)
    monkeypatch.setattr("netdnsmonitor.app.save_report", lambda *_: {"markdown_path": "saved"})
    return app


def test_network_change_does_not_announce_or_export_recovery(controller, tmp_path):
    app = controller
    app.forensic.note(forensic_log.DOWN, "ping")
    app.ping_stats["down"] = True
    app._notice_id = "old"
    app.profiles.refresh = lambda: setattr(app.profiles, "key", "new")
    app.state_machine.prober = lambda: PASS
    app.tick()
    assert not app.forensic.is_open
    assert not app.notices and app._notice_id is None
    assert not app.ping_stats.get("reply")
    directory = tmp_path / "episodes"
    episode = json.loads(next(directory.glob("*.json")).read_text())
    assert episode["recovery_unconfirmed"] and "recovered_detector" not in episode
    assert [e["kind"] for e in episode["events"]] == ["down", "interrupted"]
    markdown = next(directory.glob("*.md")).read_text()
    assert "Recovery unconfirmed" in markdown
    assert "Back up at" not in markdown and "outage cleared" not in markdown
    summary = incident_history.summarize(directory)
    assert "0 recovered" in summary["summary"]
    for field in ("history", "preview"):
        assert "Recovery unconfirmed" in summary[field]
        assert "Recovered " not in summary[field]


def test_network_change_rearms_gate_with_same_thresholds(controller):
    app = controller
    app.tick()
    app.tick()
    assert app.forensic.is_open
    first = app._notice_id
    app.profiles.refresh = lambda: setattr(app.profiles, "key", "new")
    app.tick()
    assert not app.forensic.is_open
    assert app.state_machine.flap_gate.consecutive_failures == 1
    app.tick()
    assert app.forensic.is_open and app._notice_id != first
    current = app._notice_id
    app.tick()
    assert app.forensic.is_open and app._notice_id == current
    app.state_machine.prober = lambda: PASS
    app.tick()
    assert app.forensic.is_open and not app.notices
    app.tick()
    assert not app.forensic.is_open and app.notices == ["Connection recovered"]


def test_pending_worker_boundary_is_applied_before_new_incident(controller):
    app = controller
    app.forensic.note(forensic_log.DOWN, "ping")
    old = app.forensic.episode
    app.profiles.refresh = lambda: setattr(app.profiles, "key", "new")
    app.state_machine.flap_gate.failure_threshold = 1
    started, resume = threading.Event(), threading.Event()

    def slow(*_):
        started.set()
        resume.wait(4)
        return "skipped"

    app.state_machine.repair_executor = slow
    app.schedule_poll()
    try:
        assert started.wait(3)
        assert not app._network_is_up()
        app._drain_polls()
        assert old["recovery_unconfirmed"]
        assert app.forensic.is_open and app.forensic.episode is not old
        assert app.forensic.episode["trigger_detector"] == "flap_gate"
    finally:
        resume.set()
        app._poll_thread.join(3)
    app._drain_polls()
    assert app.forensic.is_open and not app.notices
    assert sum(e["kind"] == "down" for e in app.forensic.episode["events"]) == 1


def test_unmeasured_ping_and_unconfirmed_poll_cannot_clear_ping_episode(controller):
    app = controller
    app.forensic.note(forensic_log.DOWN, "ping")
    app.reset_heartbeat()
    app._note_gate_recovery()
    assert app.forensic.is_open
    app.ping_stats["reply"] = True
    app.profiles.key = "other"
    assert not app._network_is_up()
    app.profiles.key = "original"
    app.tick()
    assert app.forensic.is_open and not app.notices
    app.state_machine.prober = lambda: PASS
    app.tick()
    assert not app.forensic.is_open and app.notices == ["Connection recovered"]


@pytest.mark.parametrize("key", ["original", None])
@pytest.mark.parametrize("boundary", [{}, {"network": "other"}])
def test_prior_measurements_stop_at_first_break(controller, key, boundary):
    app = controller
    app.profiles.key = app._peer_profile = key
    app.forensic.note(forensic_log.DOWN, "ping")
    app.history.samples.extend(
        [{"rtt_ms": 91, "network": key}, boundary, {"rtt_ms": 19, "network": key}]
    )
    app._capture_prior()
    assert app.forensic.episode["prior_measurements"] == [{"rtt_ms": 19}]
